// PSTerm - FileTransfer.cs
// XMODEM (checksum, CRC and 1K) and YMODEM (batch) over any byte link. These are the protocols
// that still move files over a serial console when a switch has no address yet - firmware for a
// ROMMON, a configuration in or out - so they have to be exact. The protocol code only knows a
// link that reads and writes bytes; the terminal session supplies one that is taken out of the
// screen for the time a transfer runs (see TerminalSession.BeginTransfer).
//
// C# 5 only - see Cell.cs for why.

using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Threading;

namespace PSTerm.Transfer
{
    /// <summary>A byte link a transfer can run over.</summary>
    public interface ITransferLink
    {
        void Write(byte[] data, int offset, int count);
        /// <summary>The next byte; -1 when nothing arrived within the time, -2 when the link is closed.</summary>
        int ReadByte(int timeoutMs);
        /// <summary>Throw away what has arrived and not been read yet.</summary>
        void Discard();
    }

    /// <summary>
    /// A link fed from outside: the session pushes what the device sent with Feed(), the transfer
    /// reads it, and what the transfer writes goes to the delegate that sends to the device.
    /// </summary>
    public sealed class QueueLink : ITransferLink
    {
        private readonly Queue<byte> _queue = new Queue<byte>();
        private readonly object _gate = new object();
        private readonly Action<byte[], int, int> _writer;
        private bool _closed;

        public QueueLink(Action<byte[], int, int> writer)
        {
            if (writer == null) throw new ArgumentNullException("writer");
            _writer = writer;
        }

        public void Feed(byte[] buffer, int offset, int count)
        {
            lock (_gate)
            {
                for (int i = 0; i < count; i++) _queue.Enqueue(buffer[offset + i]);
                Monitor.PulseAll(_gate);
            }
        }

        public void Close()
        {
            lock (_gate) { _closed = true; Monitor.PulseAll(_gate); }
        }

        public void Write(byte[] data, int offset, int count) { _writer(data, offset, count); }

        public int ReadByte(int timeoutMs)
        {
            DateTime end = DateTime.UtcNow.AddMilliseconds(timeoutMs);
            lock (_gate)
            {
                while (true)
                {
                    if (_queue.Count > 0) return _queue.Dequeue();
                    if (_closed) return -2;
                    double left = (end - DateTime.UtcNow).TotalMilliseconds;
                    if (left <= 0) return -1;
                    Monitor.Wait(_gate, (int)Math.Min(left, 250));
                }
            }
        }

        public void Discard() { lock (_gate) { _queue.Clear(); } }
    }

    public sealed class TransferProgress
    {
        public string FileName = "";
        public long Bytes;
        public long Total;      // -1 when the length is not known
        public int Block;
        public int Retries;
        public string Message = "";
    }

    public sealed class TransferOptions
    {
        /// <summary>How long to wait for the other side to start (its first NAK or C, or the first block).</summary>
        public int StartTimeoutMs = 60000;
        /// <summary>How long to wait for an answer to a block, and for each byte of a block that is arriving.</summary>
        public int TimeoutMs = 10000;
        public int MaxRetries = 10;
        /// <summary>Send: blocks of 1024 bytes (XMODEM-1K) instead of 128. YMODEM always uses them.</summary>
        public bool Use1K = true;
        /// <summary>Send: wait for the receiver's C and use CRC-16; false answers a NAK with the one-byte checksum.</summary>
        public bool AllowChecksum = true;
        /// <summary>Receive XMODEM: remove the Ctrl-Z padding after the last block (right for text, wrong for a file that really ends in Ctrl-Z).</summary>
        public bool TrimPadding = false;
        /// <summary>Called on the transfer's own thread.</summary>
        public Action<TransferProgress> OnProgress;
        /// <summary>For diagnosing a device that does not follow the protocol: when set, every control byte sent and received is noted here.</summary>
        public List<string> TraceLog;
        /// <summary>Set to true from another thread to cancel.</summary>
        public volatile bool Cancel;
    }

    public sealed class TransferResult
    {
        public bool Success;
        public string Error = "";
        public long Bytes;
        public int Retries;
        public int Blocks;
        public List<string> Files = new List<string>();
    }

    /// <summary>Where received files go. A name sent by the other side is never trusted: see DirectorySink.</summary>
    public interface ITransferSink
    {
        Stream Open(string name, long size);
        /// <summary>The file opened last arrived whole.</summary>
        void Done();
    }

    public sealed class DirectorySink : ITransferSink
    {
        private readonly string _folder;
        private readonly bool _overwrite;
        public readonly List<string> Paths = new List<string>();
        /// <summary>The file being written, until Done() says it is whole: after a failure that one is not worth keeping.</summary>
        public string Partial;
        private string _final;

        public DirectorySink(string folder, bool overwrite)
        {
            if (string.IsNullOrEmpty(folder)) throw new ArgumentNullException("folder");
            _folder = folder; _overwrite = overwrite;
        }

        /// <summary>
        /// A file name from the wire, made safe: only the last part of the path, no characters the
        /// file system refuses, no device names, never empty.
        /// </summary>
        public static string SafeName(string name)
        {
            string n = name == null ? "" : name.Replace('\\', '/');
            int slash = n.LastIndexOf('/');
            if (slash >= 0) n = n.Substring(slash + 1);
            StringBuilder sb = new StringBuilder();
            char[] bad = Path.GetInvalidFileNameChars();
            foreach (char c in n)
            {
                if (c < 32 || Array.IndexOf(bad, c) >= 0) sb.Append('_'); else sb.Append(c);
            }
            n = sb.ToString().Trim().TrimEnd('.', ' ');
            if (n.Length == 0 || n == "." || n == "..") n = "received.bin";
            string stem = n.Contains(".") ? n.Substring(0, n.IndexOf('.')) : n;
            string[] devices = { "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9", "LPT1", "LPT2", "LPT3" };
            if (Array.IndexOf(devices, stem.ToUpperInvariant()) >= 0) n = "_" + n;
            if (n.Length > 120) n = n.Substring(0, 120);
            return n;
        }

        public Stream Open(string name, long size)
        {
            string safe = SafeName(name);
            string path = Path.Combine(_folder, safe);
            if (!_overwrite)
            {
                string stem = Path.GetFileNameWithoutExtension(safe);
                string ext = Path.GetExtension(safe);
                int i = 1;
                while (File.Exists(path)) { path = Path.Combine(_folder, stem + " (" + (++i) + ")" + ext); }
            }
            // Written beside the real name and moved into place when the file is whole: a transfer that fails must not
            // have destroyed the file it was going to replace.
            string temp = path + ".part";
            Stream s = new FileStream(temp, FileMode.Create, FileAccess.Write, FileShare.Read);
            Paths.Add(path);
            _final = path;
            Partial = temp;
            return s;
        }

        public void Done()
        {
            if (Partial != null && _final != null)
            {
                if (File.Exists(_final)) File.Delete(_final);
                File.Move(Partial, _final);
            }
            Partial = null;
        }
    }

    public static class Crc16
    {
        /// <summary>CRC-16/XMODEM (polynomial 0x1021, start value 0), the one XMODEM-CRC and YMODEM use.</summary>
        public static int Compute(byte[] data, int offset, int count)
        {
            int crc = 0;
            for (int i = 0; i < count; i++)
            {
                crc ^= data[offset + i] << 8;
                for (int b = 0; b < 8; b++) crc = (crc & 0x8000) != 0 ? ((crc << 1) ^ 0x1021) : (crc << 1);
                crc &= 0xFFFF;
            }
            return crc;
        }
    }

    public static class FileTransfer
    {
        private const int SOH = 0x01, STX = 0x02, EOT = 0x04, ACK = 0x06, NAK = 0x15, CAN = 0x18, SUB = 0x1A, CHAR_C = 0x43, CHAR_G = 0x47;

        // =================================================================
        // helpers
        // =================================================================

        [ThreadStatic] private static List<string> _trace;

        private static void Trace(string text)
        {
            List<string> t = _trace;
            if (t != null) { lock (t) { if (t.Count < 5000) t.Add(text); } }
        }

        private static void Put(ITransferLink link, int b)
        {
            Trace("send " + b.ToString("X2"));
            link.Write(new byte[] { (byte)b }, 0, 1);
        }

        /// <summary>Tell the other side the transfer is over (CAN), for a failure the protocol code did not see coming.</summary>
        public static void AbortLink(ITransferLink link) { Abort(link); }

        private static void Abort(ITransferLink link)
        {
            // Two CANs, as the protocol says; a few more for a link that drops a byte.
            byte[] can = new byte[] { CAN, CAN, CAN, CAN, CAN, 0x08, 0x08, 0x08, 0x08, 0x08 };
            try { link.Write(can, 0, can.Length); } catch (Exception) { }
        }

        private static void Report(TransferOptions o, string name, long bytes, long total, int block, int retries, string message)
        {
            if (o.OnProgress == null) return;
            TransferProgress p = new TransferProgress();
            p.FileName = name; p.Bytes = bytes; p.Total = total; p.Block = block; p.Retries = retries; p.Message = message;
            try { o.OnProgress(p); } catch (Exception) { }
        }

        private static TransferResult Fail(ITransferLink link, TransferResult r, string error, bool abort)
        {
            if (abort) Abort(link);
            r.Success = false; r.Error = error;
            return r;
        }

        /// <summary>Wait up to the time for one byte, looking at Cancel every quarter second.</summary>
        private static int Read(ITransferLink link, TransferOptions o, int timeoutMs)
        {
            DateTime end = DateTime.UtcNow.AddMilliseconds(timeoutMs);
            while (true)
            {
                if (o.Cancel) return -3;
                double left = (end - DateTime.UtcNow).TotalMilliseconds;
                if (left <= 0) return -1;
                int b = link.ReadByte((int)Math.Min(left, 250));
                if (b == ACK || b == NAK || b == CAN || b == EOT || b == CHAR_C || b == CHAR_G) Trace("recv " + b.ToString("X2"));
                if (b != -1) return b;
            }
        }

        // Two CANs in a row are an abort; a single one is line noise.
        private static bool IsCancelled(ITransferLink link, TransferOptions o, int first)
        {
            if (first != CAN) return false;
            return Read(link, o, 1000) == CAN;
        }

        private static byte[] BuildBlock(int header, int number, byte[] payload, int size, bool crc)
        {
            byte[] block = new byte[3 + size + (crc ? 2 : 1)];
            block[0] = (byte)header;
            block[1] = (byte)(number & 0xFF);
            block[2] = (byte)(~number & 0xFF);
            Array.Copy(payload, 0, block, 3, size);
            if (crc)
            {
                int c = Crc16.Compute(payload, 0, size);
                block[3 + size] = (byte)(c >> 8);
                block[4 + size] = (byte)(c & 0xFF);
            }
            else
            {
                int sum = 0;
                for (int i = 0; i < size; i++) sum += payload[i];
                block[3 + size] = (byte)(sum & 0xFF);
            }
            return block;
        }

        // =================================================================
        // sending
        // =================================================================

        // Sends one block until it is acknowledged. Returns null on success, an error text otherwise.
        private static string SendBlock(ITransferLink link, TransferOptions o, TransferResult r, byte[] block, string what, ref bool cancelled)
        {
            int attempts = 0;
            while (true)
            {
                Trace("block " + what + " (" + block.Length + " bytes)");
                link.Write(block, 0, block.Length);
                int reply;
                // One deadline for the answer: stray bytes (log lines, an echo) do not start the wait over.
                DateTime answerBy = DateTime.UtcNow.AddMilliseconds(o.TimeoutMs);
                while (true)
                {
                    int left = (int)Math.Max(1, (answerBy - DateTime.UtcNow).TotalMilliseconds);
                    reply = (DateTime.UtcNow >= answerBy) ? -1 : Read(link, o, left);
                    if (reply == -1) Trace("timeout waiting for the answer to " + what);
                    if (reply == -3) { cancelled = true; return "Cancelled."; }
                    if (reply == ACK) return null;
                    if (reply == CAN && IsCancelled(link, o, reply)) return "The other side cancelled the transfer.";
                    if (reply == -2) return "The connection closed.";
                    if (reply == NAK || reply == -1) break;
                    // Anything else (a stray C the receiver sent before it saw our block, an echo) is skipped.
                }
                attempts++; r.Retries++;
                if (attempts > o.MaxRetries) return "Too many errors on " + what + ".";
            }
        }

        /// <summary>Send a stream with XMODEM (128-byte blocks, or 1024 with Use1K).</summary>
        public static TransferResult SendXModem(ITransferLink link, Stream data, string name, TransferOptions o)
        {
            _trace = o.TraceLog;
            TransferResult r = new TransferResult();
            long total = -1;
            try { total = data.Length; } catch (Exception) { }
            Report(o, name, 0, total, 0, 0, "Waiting for the receiver to start...");

            // The receiver starts the transfer: C asks for CRC-16, NAK for the one-byte checksum.
            bool crc = true;
            DateTime end = DateTime.UtcNow.AddMilliseconds(o.StartTimeoutMs);
            bool started = false;
            while (!started)
            {
                int b = Read(link, o, (int)Math.Max(1, Math.Min(1000, (end - DateTime.UtcNow).TotalMilliseconds)));
                if (b == -3) return Fail(link, r, "Cancelled.", true);
                if (b == -2) return Fail(link, r, "The connection closed.", false);
                if (b == CHAR_C) { crc = true; started = true; }
                else if (b == NAK)
                {
                    if (o.AllowChecksum) { crc = false; started = true; }
                    else if (DateTime.UtcNow >= end) return Fail(link, r, "The receiver asked for the one-byte checksum (NAK) and only CRC is allowed.", true);
                }
                else if (b == CAN && IsCancelled(link, o, b)) return Fail(link, r, "The other side cancelled the transfer.", false);
                else if (DateTime.UtcNow >= end) return Fail(link, r, "The other side did not start the transfer (no C or NAK arrived).", true);
            }

            // More C or NAK may have arrived while the first one was being read: they are not answers to a block.
            link.Discard();
            int blockNo = 1;
            long sent = 0;
            byte[] buffer = new byte[1024];
            while (true)
            {
                int want = (o.Use1K && crc) ? 1024 : 128;
                int got = ReadFully(data, buffer, want);
                if (got == 0) break;
                int size = want;
                // A short tail goes in a small block: less padding.
                if (want == 1024 && got <= 128) size = 128;
                for (int i = got; i < size; i++) buffer[i] = SUB;
                byte[] block = BuildBlock(size == 1024 ? STX : SOH, blockNo, buffer, size, crc);
                bool cancelled = false;
                string error = SendBlock(link, o, r, block, "block " + blockNo, ref cancelled);
                if (error != null) return Fail(link, r, error, cancelled || error.StartsWith("Too many"));
                sent += got; r.Blocks++;
                Report(o, name, sent, total, blockNo, r.Retries, "");
                blockNo = (blockNo + 1) & 0xFF;
            }

            // End of file.
            int tries = 0;
            while (true)
            {
                Put(link, EOT);
                int reply = Read(link, o, o.TimeoutMs);
                if (reply == -3) return Fail(link, r, "Cancelled.", true);
                if (reply == ACK) break;
                tries++;
                if (tries > o.MaxRetries) return Fail(link, r, "The receiver did not acknowledge the end of the file.", true);
            }
            r.Success = true; r.Bytes = sent; r.Files.Add(name);
            Report(o, name, sent, total, blockNo, r.Retries, "Done.");
            return r;
        }

        private static int ReadFully(Stream s, byte[] buffer, int count)
        {
            int got = 0;
            while (got < count)
            {
                int n = s.Read(buffer, got, count - got);
                if (n <= 0) break;
                got += n;
            }
            return got;
        }

        /// <summary>Send one file with YMODEM: a header block with the name and length, 1024-byte blocks, an empty header to end the batch.</summary>
        public static TransferResult SendYModem(ITransferLink link, Stream data, string name, DateTime modified, TransferOptions o)
        {
            _trace = o.TraceLog;
            TransferResult r = new TransferResult();
            long total = data.Length;
            Report(o, name, 0, total, 0, 0, "Waiting for the receiver to start...");

            // The receiver asks with C. (YMODEM-G, which asks with G and sends no acknowledgements, is not supported.)
            DateTime end = DateTime.UtcNow.AddMilliseconds(o.StartTimeoutMs);
            while (true)
            {
                int b = Read(link, o, (int)Math.Max(1, Math.Min(1000, (end - DateTime.UtcNow).TotalMilliseconds)));
                if (b == -3) return Fail(link, r, "Cancelled.", true);
                if (b == -2) return Fail(link, r, "The connection closed.", false);
                if (b == CHAR_C) break;
                if (b == CHAR_G) return Fail(link, r, "The receiver asked for YMODEM-G, which is not supported.", true);
                if (b == CAN && IsCancelled(link, o, b)) return Fail(link, r, "The other side cancelled the transfer.", false);
                if (DateTime.UtcNow >= end) return Fail(link, r, "The other side did not start the transfer (no C arrived).", true);
            }

            // Block 0: "name\0length modtime mode\0", padded with zeros.
            string safeName = Path.GetFileName(name);
            long unix = (long)(modified.ToUniversalTime() - new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc)).TotalSeconds;
            string meta = total.ToString(System.Globalization.CultureInfo.InvariantCulture) + " " + Convert.ToString(Math.Max(0, unix), 8) + " 100644";
            byte[] nameBytes = Encoding.UTF8.GetBytes(safeName);
            byte[] metaBytes = Encoding.ASCII.GetBytes(meta);
            int headerLen = nameBytes.Length + 1 + metaBytes.Length + 1;
            int headerSize = headerLen <= 128 ? 128 : 1024;
            if (headerLen > 1024) return Fail(link, r, "The file name is too long for a YMODEM header.", true);
            byte[] header = new byte[headerSize];
            Array.Copy(nameBytes, 0, header, 0, nameBytes.Length);
            Array.Copy(metaBytes, 0, header, nameBytes.Length + 1, metaBytes.Length);
            bool cancelled = false;
            string error = SendBlock(link, o, r, BuildBlock(headerSize == 1024 ? STX : SOH, 0, header, headerSize, true), "the header", ref cancelled);
            if (error != null) return Fail(link, r, error, cancelled || error.StartsWith("Too many"));
            // After the header the receiver asks again for the data.
            int c = Read(link, o, o.TimeoutMs);
            if (c == -3) return Fail(link, r, "Cancelled.", true);
            if (c != CHAR_C && c != -1) { /* a receiver that does not ask again: go on */ }
            link.Discard();

            int blockNo = 1;
            long sent = 0;
            byte[] buffer = new byte[1024];
            while (true)
            {
                int got = ReadFully(data, buffer, 1024);
                if (got == 0) break;
                int size = got <= 128 ? 128 : 1024;
                for (int i = got; i < size; i++) buffer[i] = SUB;
                byte[] block = BuildBlock(size == 1024 ? STX : SOH, blockNo, buffer, size, true);
                error = SendBlock(link, o, r, block, "block " + blockNo, ref cancelled);
                if (error != null) return Fail(link, r, error, cancelled || error.StartsWith("Too many"));
                sent += got; r.Blocks++;
                Report(o, name, sent, total, blockNo, r.Retries, "");
                blockNo = (blockNo + 1) & 0xFF;
            }

            // End of file: the first EOT is answered with NAK, the second with ACK (a receiver may ACK at once).
            int tries = 0;
            bool done = false;
            while (!done)
            {
                Put(link, EOT);
                int reply = Read(link, o, o.TimeoutMs);
                if (reply == -3) return Fail(link, r, "Cancelled.", true);
                if (reply == ACK) done = true;
                else if (reply == NAK) { Put(link, EOT); int again = Read(link, o, o.TimeoutMs); if (again == ACK) done = true; }
                if (!done) { tries++; if (tries > o.MaxRetries) return Fail(link, r, "The receiver did not acknowledge the end of the file.", true); }
            }

            // The end of the batch: an empty header block.
            // The file itself is acknowledged by now, so this is courtesy: a receiver that has already finished (lrzsz's rb
            // leaves after one file) does not answer, and that must not turn a good transfer into a failure.
            int ask = Read(link, o, Math.Min(o.TimeoutMs, 3000));
            if (ask == -3) return Fail(link, r, "Cancelled.", true);
            if (ask == CHAR_C)
            {
                byte[] endBlock = BuildBlock(SOH, 0, new byte[128], 128, true);
                for (int attempt = 0; attempt < 3; attempt++)
                {
                    Trace("block the end of the batch (" + endBlock.Length + " bytes)");
                    link.Write(endBlock, 0, endBlock.Length);
                    int answer = Read(link, o, Math.Min(o.TimeoutMs, 3000));
                    if (answer == ACK || answer == -3 || answer == -2) break;
                }
            }
            r.Success = true; r.Bytes = sent; r.Files.Add(name);
            Report(o, name, sent, total, blockNo, r.Retries, "Done.");
            return r;
        }

        // =================================================================
        // receiving
        // =================================================================

        // What a block read ended as.
        private enum BlockKind { Data, End, Cancelled, Closed, Timeout, Bad }

        private sealed class Packet
        {
            public BlockKind Kind;
            public int Number;
            public byte[] Data;
            public int Size;
        }

        // Read one block, the header byte first. 'crc' says whether it ends in two bytes of CRC-16 or one of checksum.
        private static Packet ReadPacket(ITransferLink link, TransferOptions o, bool crc, int waitMs)
        {
            Packet p = new Packet();
            int h = Read(link, o, waitMs);
            if (h == -3) { p.Kind = BlockKind.Cancelled; return p; }
            if (h == -2) { p.Kind = BlockKind.Closed; return p; }
            if (h == -1) { p.Kind = BlockKind.Timeout; return p; }
            if (h == EOT) { p.Kind = BlockKind.End; return p; }
            if (h == CAN) { p.Kind = IsCancelled(link, o, h) ? BlockKind.Cancelled : BlockKind.Bad; return p; }
            if (h != SOH && h != STX) { p.Kind = BlockKind.Bad; return p; }

            int size = h == STX ? 1024 : 128;
            int need = 2 + size + (crc ? 2 : 1);
            byte[] body = new byte[need];
            for (int i = 0; i < need; i++)
            {
                int b = Read(link, o, o.TimeoutMs);
                if (b == -3) { p.Kind = BlockKind.Cancelled; return p; }
                if (b == -2) { p.Kind = BlockKind.Closed; return p; }
                if (b < 0) { p.Kind = BlockKind.Timeout; return p; }
                body[i] = (byte)b;
            }
            p.Number = body[0];
            p.Size = size;
            p.Data = new byte[size];
            Array.Copy(body, 2, p.Data, 0, size);
            bool numberOk = (body[0] ^ body[1]) == 0xFF;
            bool sumOk;
            if (crc)
            {
                int c = Crc16.Compute(p.Data, 0, size);
                sumOk = body[2 + size] == (byte)(c >> 8) && body[3 + size] == (byte)(c & 0xFF);
            }
            else
            {
                int sum = 0;
                for (int i = 0; i < size; i++) sum += p.Data[i];
                sumOk = body[2 + size] == (byte)(sum & 0xFF);
            }
            p.Kind = (numberOk && sumOk) ? BlockKind.Data : BlockKind.Bad;
            return p;
        }

        // Wait until the line has been quiet for a moment, so that the rest of a damaged block is not read as the next one.
        private static void Settle(ITransferLink link, TransferOptions o)
        {
            // Quiet for 400 ms - but a device that never goes quiet does not hold the transfer for ever.
            DateTime until = DateTime.UtcNow.AddSeconds(5);
            while (DateTime.UtcNow < until)
            {
                int b = Read(link, o, 400);
                if (b < 0) return;
            }
        }

        // Start a transfer from the receiving side: C (CRC) every few seconds, then NAK (checksum) when an
        // XMODEM sender does not answer to it. Returns the first packet, or one with Kind Timeout.
        private static Packet StartReceiving(ITransferLink link, TransferOptions o, bool allowChecksumFallback, out bool crc)
        {
            crc = true;
            DateTime end = DateTime.UtcNow.AddMilliseconds(o.StartTimeoutMs);
            int attempt = 0;
            while (DateTime.UtcNow < end)
            {
                if (allowChecksumFallback && attempt >= 6) crc = false;
                Put(link, crc ? CHAR_C : NAK);
                attempt++;
                Packet p = ReadPacket(link, o, crc, 3000);
                if (p.Kind == BlockKind.Timeout) continue;
                if (p.Kind == BlockKind.Bad) { Settle(link, o); continue; }
                return p;
            }
            Packet t = new Packet(); t.Kind = BlockKind.Timeout;
            return t;
        }

        /// <summary>Receive a file with XMODEM into the stream.</summary>
        public static TransferResult ReceiveXModem(ITransferLink link, Stream output, string name, TransferOptions o)
        {
            _trace = o.TraceLog;
            TransferResult r = new TransferResult();
            Report(o, name, 0, -1, 0, 0, "Asking the sender to start...");
            bool crc;
            Packet p = StartReceiving(link, o, o.AllowChecksum, out crc);
            if (p.Kind == BlockKind.Timeout) return Fail(link, r, "The sender did not start the transfer.", true);
            int expected = 1;
            long received = 0;
            byte[] lastBlock = null; int lastSize = 0;
            int errors = 0;

            while (true)
            {
                if (p.Kind == BlockKind.Cancelled) return Fail(link, r, o.Cancel ? "Cancelled." : "The other side cancelled the transfer.", o.Cancel);
                if (p.Kind == BlockKind.Closed) return Fail(link, r, "The connection closed.", false);
                if (p.Kind == BlockKind.End)
                {
                    Put(link, ACK);
                    break;
                }
                if (p.Kind == BlockKind.Data && p.Number == expected)
                {
                    output.Write(p.Data, 0, p.Size);
                    received += p.Size; r.Blocks++;
                    lastBlock = p.Data; lastSize = p.Size;
                    expected = (expected + 1) & 0xFF;
                    errors = 0;
                    Put(link, ACK);
                    Report(o, name, received, -1, r.Blocks, r.Retries, "");
                }
                else if (p.Kind == BlockKind.Data && p.Number == ((expected - 1) & 0xFF))
                {
                    // Our ACK was lost and the sender sent the block again: acknowledge it, keep it once.
                    Put(link, ACK);
                }
                else
                {
                    // A damaged block, a block out of order, or silence: ask again.
                    errors++; r.Retries++;
                    if (errors > o.MaxRetries) return Fail(link, r, p.Kind == BlockKind.Timeout ? "The sender stopped sending." : "Too many errors.", true);
                    if (p.Kind != BlockKind.Timeout) Settle(link, o);
                    Put(link, NAK);
                }
                p = ReadPacket(link, o, crc, o.TimeoutMs);
            }

            if (o.TrimPadding && lastBlock != null)
            {
                // Remove the Ctrl-Z padding of the last block.
                long length = output.Length;
                int trim = 0;
                for (int i = lastSize - 1; i >= 0 && lastBlock[i] == SUB; i--) trim++;
                if (trim > 0) output.SetLength(length - trim);
                received -= trim;
            }
            r.Success = true; r.Bytes = received; r.Files.Add(name);
            Report(o, name, received, received, r.Blocks, r.Retries, "Done.");
            return r;
        }

        /// <summary>Receive files with YMODEM (a batch of one or more) into the sink.</summary>
        public static TransferResult ReceiveYModem(ITransferLink link, ITransferSink sink, TransferOptions o)
        {
            _trace = o.TraceLog;
            TransferResult r = new TransferResult();
            Report(o, "", 0, -1, 0, 0, "Asking the sender to start...");

            while (true)
            {
                // The header block of the next file (or the empty one that ends the batch).
                bool crc;
                Packet p = StartReceiving(link, o, false, out crc);
                int errors = 0;
                while (p.Kind != BlockKind.Data || p.Number != 0)
                {
                    if (p.Kind == BlockKind.Cancelled) return Fail(link, r, o.Cancel ? "Cancelled." : "The other side cancelled the transfer.", o.Cancel);
                    if (p.Kind == BlockKind.Closed) return Fail(link, r, "The connection closed.", false);
                    if (p.Kind == BlockKind.End) { Put(link, ACK); p = ReadPacket(link, o, true, o.TimeoutMs); continue; }
                    errors++; r.Retries++;
                    if (errors > o.MaxRetries) return Fail(link, r, "No header block arrived.", true);
                    Settle(link, o);
                    Put(link, p.Kind == BlockKind.Timeout ? CHAR_C : NAK);
                    p = ReadPacket(link, o, true, o.TimeoutMs);
                }

                if (p.Data[0] == 0)
                {
                    // The empty header: the batch is over.
                    Put(link, ACK);
                    r.Success = true;
                    return r;
                }

                int nameEnd = Array.IndexOf(p.Data, (byte)0);
                if (nameEnd < 0) nameEnd = p.Size;
                string name = Encoding.UTF8.GetString(p.Data, 0, nameEnd);
                long size = -1;
                if (nameEnd + 1 < p.Size)
                {
                    int metaEnd = Array.IndexOf(p.Data, (byte)0, nameEnd + 1);
                    if (metaEnd < 0) metaEnd = p.Size;
                    string meta = Encoding.ASCII.GetString(p.Data, nameEnd + 1, metaEnd - nameEnd - 1).Trim();
                    string first = meta.Split(' ')[0];
                    long parsed;
                    if (first.Length > 0 && long.TryParse(first, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out parsed)) size = parsed;
                }

                Stream output;
                try { output = sink.Open(name, size); }
                catch (Exception ex) { return Fail(link, r, "The file '" + name + "' could not be created: " + ex.Message, true); }
                try
                {
                    Put(link, ACK);
                    Put(link, CHAR_C);
                    long received = 0;
                    int expected = 1;
                    int fileErrors = 0;
                    Report(o, name, 0, size, 0, r.Retries, "");
                    while (true)
                    {
                        Packet d = ReadPacket(link, o, true, o.TimeoutMs);
                        if (d.Kind == BlockKind.Cancelled) return Fail(link, r, o.Cancel ? "Cancelled." : "The other side cancelled the transfer.", o.Cancel);
                        if (d.Kind == BlockKind.Closed) return Fail(link, r, "The connection closed.", false);
                        if (d.Kind == BlockKind.End)
                        {
                            // The first EOT is refused with NAK so that a stray byte cannot end a file; the second is accepted.
                            Put(link, NAK);
                            int again = Read(link, o, o.TimeoutMs);
                            if (again == EOT) { Put(link, ACK); break; }
                            fileErrors++;
                            if (fileErrors > o.MaxRetries) return Fail(link, r, "The sender did not finish the file.", true);
                            continue;
                        }
                        if (d.Kind == BlockKind.Data && d.Number == expected)
                        {
                            int take = d.Size;
                            if (size >= 0 && received + take > size) take = (int)(size - received);
                            if (take > 0) output.Write(d.Data, 0, take);
                            received += take; r.Blocks++;
                            expected = (expected + 1) & 0xFF;
                            fileErrors = 0;
                            Put(link, ACK);
                            Report(o, name, received, size, r.Blocks, r.Retries, "");
                        }
                        else if (d.Kind == BlockKind.Data && d.Number == ((expected - 1) & 0xFF))
                        {
                            Put(link, ACK);
                        }
                        else
                        {
                            fileErrors++; r.Retries++;
                            if (fileErrors > o.MaxRetries) return Fail(link, r, "Too many errors.", true);
                            Settle(link, o);
                            Put(link, NAK);
                        }
                    }
                    if (size >= 0 && received != size)
                    {
                        output.Dispose();
                        return Fail(link, r, "The file '" + name + "' arrived short: " + received + " of " + size + " bytes.", true);
                    }
                    r.Bytes += received;
                    r.Files.Add(name);
                }
                finally { output.Dispose(); }
                sink.Done();
                // The next pass asks for the next file of the batch (StartReceiving sends the C).
            }
        }
    }
}
