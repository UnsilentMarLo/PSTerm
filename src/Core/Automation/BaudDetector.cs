// PSTerm - BaudDetector.cs
// Finds the speed of a serial console that shows garbage: at each common speed one Enter is sent, the
// reply is judged by how much of it is readable text, and the best speed is set - or the old one put
// back when nothing was convincing. The session takes the line away from the screen and the log for
// the time this runs (the same hand-over a file transfer uses), so none of it is seen or recorded.
//
// C# 5 only - see Cell.cs for why.

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Threading;
using PSTerm.Backends;
using PSTerm.Transfer;

namespace PSTerm.Backends
{
    /// <summary>A transport whose line speed can be changed while it is open: what speed detection needs
    /// beside the transport itself.</summary>
    public interface ILineSpeed
    {
        int BaudRate { get; }
        /// <summary>False when the speed is not taken.</summary>
        bool SetBaudRate(int baudRate);
        /// <summary>Framing, parity and overrun errors reported so far; stays 0 where the driver does not
        /// report them.</summary>
        int LineErrors { get; }
    }
}

namespace PSTerm.Automation
{
    /// <summary>What came back at one speed, and how much it looks like text.</summary>
    public sealed class BaudReading
    {
        public int Rate;
        public int Bytes;
        public int Errors;
        /// <summary>0 to 1: the share of the reply that is readable, framing errors counting against it.</summary>
        public double Quality;
        /// <summary>For choosing between speeds: a longer readable reply beats a shorter one.</summary>
        public double Score;
        /// <summary>Good enough to set this speed.</summary>
        public bool Convincing;
        /// <summary>So plainly right that the other speeds need not be tried.</summary>
        public bool Clear;
    }

    public sealed class BaudResult
    {
        public bool Found;
        public bool Cancelled;
        /// <summary>The speed the line is left at: the one found, else the old one.</summary>
        public int Rate;
        public int OldRate;
        /// <summary>Why it could not go on (the line was lost), or empty.</summary>
        public string Error = "";
        public readonly List<BaudReading> Readings = new List<BaudReading>();
    }

    public sealed class BaudDetector
    {
        /// <summary>The speeds tried, the likeliest first.</summary>
        public static int[] CommonRates()
        {
            return new int[] { 9600, 115200, 38400, 19200, 57600, 4800, 2400, 1200 };
        }

        /// <summary>After a change of speed: what was still on its way at the old one is let in and thrown away.</summary>
        public int SettleMs = 150;
        /// <summary>How long to wait for the first byte of a reply.</summary>
        public int FirstReplyMs = 1000;
        /// <summary>A reply has ended after this much silence.</summary>
        public int QuietMs = 250;
        /// <summary>The longest one speed is listened to.</summary>
        public int ListenMs = 2000;
        public int[] Rates = CommonRates();

        private volatile bool _cancel;
        private volatile int _currentRate;
        private volatile int _step;

        public bool Cancelled { get { return _cancel; } }
        /// <summary>The speed being tried now; 0 before the first.</summary>
        public int CurrentRate { get { return _currentRate; } }
        /// <summary>1-based number of the speed being tried.</summary>
        public int Step { get { return _step; } }
        public int Steps { get { return Rates.Length; } }

        public void Cancel() { _cancel = true; }

        // ---- judging -----------------------------------------------------------

        /// <summary>
        /// How much a reply looks like text from a device. At a wrong speed the bytes are mostly zeros,
        /// high bytes and control codes; the few printable ones are scattered among them and seldom come
        /// with a line break, which every device sends back for Enter.
        /// </summary>
        public static BaudReading Judge(int rate, byte[] data, int count, int errors)
        {
            BaudReading r = new BaudReading();
            r.Rate = rate;
            r.Bytes = data == null ? 0 : Math.Max(0, Math.Min(count, data.Length));
            r.Errors = Math.Max(0, errors);
            if (r.Bytes == 0) return r;

            double weight = 0;
            int readable = 0, letters = 0, spaces = 0;
            bool lineBreak = false;
            for (int i = 0; i < r.Bytes; i++)
            {
                byte b = data[i];
                if (b == 13 || b == 10) { lineBreak = true; weight += 1; readable++; }
                // Tab, backspace, bell, and Escape (colour and cursor sequences).
                else if (b == 9 || b == 8 || b == 7 || b == 27) { weight += 1; readable++; }
                else if (b >= 32 && b <= 126)
                {
                    // { | } ~ ^ ` \ are rare in what a device says, and common in garbage.
                    if (b == 92 || b == 94 || b == 96 || (b >= 123 && b <= 126)) weight += 0.5;
                    else { weight += 1; readable++; }
                    if ((b >= 48 && b <= 57) || (b >= 65 && b <= 90) || (b >= 97 && b <= 122)) letters++;
                    else if (b == 32) spaces++;
                }
                else
                {
                    int length = Utf8Length(data, i, r.Bytes);
                    if (length > 0) { weight += length; readable += length; i += length - 1; }
                }
            }

            r.Quality = weight / (r.Bytes + 2.0 * r.Errors);
            r.Score = r.Quality * (0.5 + 0.5 * Math.Min(1.0, readable / 16.0)) + (lineBreak ? 0.05 : 0);
            bool shaped = lineBreak ? readable >= 2 : (readable >= 8 && letters >= 4 && spaces >= 1);
            r.Convincing = shaped && r.Quality >= 0.8;
            r.Clear = r.Convincing && r.Errors == 0 && r.Quality >= 0.95 && lineBreak && readable >= 4 && letters >= 2;
            return r;
        }

        // The length of a whole UTF-8 sequence of two or three bytes at this place, or 0.
        private static int Utf8Length(byte[] data, int at, int count)
        {
            byte lead = data[at];
            int length = lead >= 0xC2 && lead <= 0xDF ? 2 : (lead >= 0xE0 && lead <= 0xEF ? 3 : 0);
            if (length == 0 || at + length > count) return 0;
            for (int k = 1; k < length; k++)
                if ((data[at + k] & 0xC0) != 0x80) return 0;
            return length;
        }

        // ---- the sequence ------------------------------------------------------

        /// <summary>
        /// Try the speeds on a line whose bytes come through the link. Blocks, so it belongs on a thread of
        /// its own. The line is left at the speed found, or at the one it had.
        /// </summary>
        public BaudResult Run(ITransferLink link, ILineSpeed line, Func<bool> connected)
        {
            if (link == null) throw new ArgumentNullException("link");
            if (line == null) throw new ArgumentNullException("line");

            BaudResult result = new BaudResult();
            result.OldRate = line.BaudRate;
            result.Rate = result.OldRate;
            BaudReading best = null;
            bool lost = false;
            try
            {
                for (int i = 0; i < Rates.Length && !_cancel && !lost; i++)
                {
                    if (connected != null && !connected()) { lost = true; break; }
                    _step = i + 1;
                    _currentRate = Rates[i];
                    if (!line.SetBaudRate(Rates[i])) continue;

                    Pause(SettleMs);
                    if (_cancel) break;
                    link.Discard();
                    int before = line.LineErrors;
                    link.Write(new byte[] { 13 }, 0, 1);
                    byte[] reply = new byte[4096];
                    int count = Listen(link, reply, out lost);
                    if (_cancel) break;
                    // A line that went away while it was listened to says nothing about the speed.
                    if (lost || (connected != null && !connected())) { lost = true; break; }

                    BaudReading reading = Judge(Rates[i], reply, count, line.LineErrors - before);
                    result.Readings.Add(reading);
                    if (reading.Convincing && (best == null || reading.Score > best.Score)) best = reading;
                    if (reading.Clear) { best = reading; break; }
                }

                if (lost) result.Error = "The connection was lost.";
                if (!_cancel && !lost && best != null && line.SetBaudRate(best.Rate))
                {
                    result.Found = true;
                    result.Rate = best.Rate;
                }
            }
            finally
            {
                result.Cancelled = _cancel;
                if (!result.Found) line.SetBaudRate(result.OldRate);
                // What the device is still saying belongs to the probing, not to the screen.
                if (!lost) Drain(link);
            }
            return result;
        }

        private int Listen(ITransferLink link, byte[] reply, out bool lost)
        {
            lost = false;
            int count = 0;
            Stopwatch clock = Stopwatch.StartNew();
            long last = 0;
            while (!_cancel)
            {
                int b = link.ReadByte(20);
                long now = clock.ElapsedMilliseconds;
                if (b == -2) { lost = true; break; }
                if (b >= 0)
                {
                    if (count < reply.Length) reply[count++] = (byte)b;
                    last = now;
                }
                else if (count == 0 ? now >= FirstReplyMs : now - last >= QuietMs) break;
                if (now >= ListenMs) break;
            }
            return count;
        }

        private void Drain(ITransferLink link)
        {
            Stopwatch clock = Stopwatch.StartNew();
            long last = 0;
            while (clock.ElapsedMilliseconds < ListenMs)
            {
                int b = link.ReadByte(20);
                if (b == -2) break;
                if (b >= 0) last = clock.ElapsedMilliseconds;
                else if (clock.ElapsedMilliseconds - last >= QuietMs) break;
            }
            link.Discard();
        }

        private void Pause(int ms)
        {
            Stopwatch clock = Stopwatch.StartNew();
            while (!_cancel && clock.ElapsedMilliseconds < ms) Thread.Sleep(10);
        }
    }

    /// <summary>
    /// One speed detection on a terminal session, on a thread of its own: the window looks at it (the speed
    /// being tried, finished, result) and can cancel it, and never waits.
    /// </summary>
    public sealed class BaudDetectionJob
    {
        private readonly BaudDetector _detector;
        private volatile BaudResult _result;

        private BaudDetectionJob(BaudDetector detector) { _detector = detector; }

        public bool Done { get { return _result != null; } }
        public BaudResult Result { get { return _result; } }
        public int CurrentRate { get { return _detector.CurrentRate; } }
        public int Step { get { return _detector.Step; } }
        public int Steps { get { return _detector.Steps; } }
        public bool Cancelled { get { return _detector.Cancelled; } }
        public void Cancel() { _detector.Cancel(); }

        public static BaudDetectionJob Start(TerminalSession session) { return Start(session, null); }

        /// <summary>Throws when the connection has no speed to change, is not open, or its line is in use.</summary>
        public static BaudDetectionJob Start(TerminalSession session, BaudDetector detector)
        {
            if (session == null) throw new ArgumentNullException("session");
            ILineSpeed line = session.Backend as ILineSpeed;
            if (line == null) throw new InvalidOperationException("Only a serial connection has a speed to detect.");
            if (!session.IsConnected || session.HasClosed) throw new InvalidOperationException("The port is not open.");
            if (session.TransferActive) throw new InvalidOperationException("The line is in use by a file transfer or another speed detection.");

            BaudDetectionJob job = new BaudDetectionJob(detector != null ? detector : new BaudDetector());
            QueueLink link = session.BeginTransfer();
            Thread thread = new Thread(delegate()
            {
                BaudResult result;
                int old = line.BaudRate;
                try
                {
                    result = job._detector.Run(link, line, delegate { return session.IsConnected && !session.HasClosed; });
                }
                catch (Exception ex)
                {
                    result = new BaudResult();
                    result.OldRate = old;
                    result.Rate = line.BaudRate;
                    result.Error = ex.Message;
                }
                finally { session.EndTransfer(); }
                job._result = result;
            });
            thread.IsBackground = true;
            thread.Name = "PSTerm speed detection";
            try { thread.Start(); }
            catch (Exception) { session.EndTransfer(); throw; }
            return job;
        }
    }
}
