// Two ends of a byte link for testing file transfers, with faults that can be switched on:
// a byte flipped or dropped every Nth byte one end writes.
using System;
using System.Collections.Generic;
using System.IO;
using System.Threading;
using PSTerm.Transfer;

public sealed class LoopbackEnd : ITransferLink
{
    private readonly Queue<byte> _in = new Queue<byte>();
    private readonly object _gate = new object();
    public LoopbackEnd Peer;
    public int CorruptEvery;   // flip a bit in every Nth byte this end writes (0 = never)
    public int DropEvery;      // lose every Nth byte this end writes (0 = never)
    public int FaultsAfter;    // faults only start after this many bytes (so a start-up can succeed)
    public int Written;

    public static LoopbackEnd[] Pair()
    {
        LoopbackEnd a = new LoopbackEnd(), b = new LoopbackEnd();
        a.Peer = b; b.Peer = a;
        return new LoopbackEnd[] { a, b };
    }

    public void Write(byte[] data, int offset, int count)
    {
        for (int i = 0; i < count; i++)
        {
            byte v = data[offset + i];
            Written++;
            if (Written > FaultsAfter)
            {
                if (DropEvery > 0 && Written % DropEvery == 0) continue;
                if (CorruptEvery > 0 && Written % CorruptEvery == 0) v ^= 0x10;
            }
            Peer.Enqueue(v);
        }
    }

    private void Enqueue(byte v) { lock (_gate) { _in.Enqueue(v); Monitor.PulseAll(_gate); } }

    public int ReadByte(int timeoutMs)
    {
        DateTime end = DateTime.UtcNow.AddMilliseconds(timeoutMs);
        lock (_gate)
        {
            while (true)
            {
                if (_in.Count > 0) return _in.Dequeue();
                double left = (end - DateTime.UtcNow).TotalMilliseconds;
                if (left <= 0) return -1;
                Monitor.Wait(_gate, (int)Math.Min(left, 100));
            }
        }
    }

    public void Discard() { lock (_gate) { _in.Clear(); } }
}

public sealed class DuoResult
{
    public TransferResult Send;
    public TransferResult Receive;
    public byte[] Received;
    public string[] ReceivedNames;
    public LoopbackEnd Sender;
    public LoopbackEnd Receiver;
}

public static class Duo
{
    private static TransferOptions Quick()
    {
        TransferOptions o = new TransferOptions();
        o.StartTimeoutMs = 4000; o.TimeoutMs = 600; o.MaxRetries = 10;
        return o;
    }

    public static DuoResult XModem(byte[] data, bool use1K, int corruptEvery, int dropEvery, bool trim)
    {
        LoopbackEnd[] pair = LoopbackEnd.Pair();
        pair[0].CorruptEvery = corruptEvery; pair[0].DropEvery = dropEvery;
        DuoResult d = new DuoResult(); d.Sender = pair[0]; d.Receiver = pair[1];
        TransferOptions so = Quick(); so.Use1K = use1K; so.TimeoutMs = 1500;
        TransferOptions ro = Quick(); ro.TrimPadding = trim; ro.TimeoutMs = 500;
        Thread t = new Thread(delegate () { d.Send = FileTransfer.SendXModem(pair[0], new MemoryStream(data), "file.bin", so); });
        t.Start();
        MemoryStream outStream = new MemoryStream();
        d.Receive = FileTransfer.ReceiveXModem(pair[1], outStream, "file.bin", ro);
        t.Join(30000);
        d.Received = outStream.ToArray();
        return d;
    }

    // An old receiver that only knows the one-byte checksum: it asks with NAK, never with C.
    public static DuoResult XModemChecksumOnly(byte[] data)
    {
        LoopbackEnd[] pair = LoopbackEnd.Pair();
        DuoResult d = new DuoResult(); d.Sender = pair[0]; d.Receiver = pair[1];
        TransferOptions so = Quick();
        Thread t = new Thread(delegate () { d.Send = FileTransfer.SendXModem(pair[0], new MemoryStream(data), "file.bin", so); });
        t.Start();
        MemoryStream outStream = new MemoryStream();
        pair[1].Write(new byte[] { 0x15 }, 0, 1);
        int expected = 1;
        while (true)
        {
            int h = pair[1].ReadByte(3000);
            if (h == 0x04) { pair[1].Write(new byte[] { 0x06 }, 0, 1); break; }
            if (h != 0x01 && h != 0x02) break;
            int size = h == 0x02 ? 1024 : 128;
            byte[] body = new byte[2 + size + 1];
            for (int i = 0; i < body.Length; i++) body[i] = (byte)pair[1].ReadByte(1000);
            int sum = 0;
            for (int i = 0; i < size; i++) sum += body[2 + i];
            if (body[0] == expected && (byte)(sum & 0xFF) == body[2 + size])
            {
                outStream.Write(body, 2, size);
                expected = (expected + 1) & 0xFF;
                pair[1].Write(new byte[] { 0x06 }, 0, 1);
            }
            else pair[1].Write(new byte[] { 0x15 }, 0, 1);
        }
        t.Join(10000);
        d.Received = outStream.ToArray();
        d.Receive = new TransferResult();
        d.Receive.Success = true;
        return d;
    }

    public static DuoResult YModem(byte[] data, string name, string folder, int corruptEvery, bool overwrite)
    {
        LoopbackEnd[] pair = LoopbackEnd.Pair();
        pair[0].CorruptEvery = corruptEvery;
        DuoResult d = new DuoResult(); d.Sender = pair[0]; d.Receiver = pair[1];
        TransferOptions so = Quick(); so.TimeoutMs = 1500;
        TransferOptions ro = Quick(); ro.TimeoutMs = 500;
        Thread t = new Thread(delegate () { d.Send = FileTransfer.SendYModem(pair[0], new MemoryStream(data), name, DateTime.UtcNow, so); });
        t.Start();
        DirectorySink sink = new DirectorySink(folder, overwrite);
        d.Receive = FileTransfer.ReceiveYModem(pair[1], sink, ro);
        t.Join(30000);
        d.ReceivedNames = sink.Paths.ToArray();
        return d;
    }

    // The sender is cancelled from outside part-way; the receiver should see the abort.
    public static DuoResult CancelledSend(byte[] data)
    {
        LoopbackEnd[] pair = LoopbackEnd.Pair();
        DuoResult d = new DuoResult(); d.Sender = pair[0]; d.Receiver = pair[1];
        TransferOptions so = Quick();
        so.OnProgress = delegate (TransferProgress p) { if (p.Block >= 3) so.Cancel = true; };
        TransferOptions ro = Quick();
        Thread t = new Thread(delegate () { d.Send = FileTransfer.SendXModem(pair[0], new MemoryStream(data), "file.bin", so); });
        t.Start();
        MemoryStream outStream = new MemoryStream();
        d.Receive = FileTransfer.ReceiveXModem(pair[1], outStream, "file.bin", ro);
        t.Join(20000);
        d.Received = outStream.ToArray();
        return d;
    }

    public static TransferResult NobodyAnswers()
    {
        LoopbackEnd[] pair = LoopbackEnd.Pair();
        TransferOptions so = Quick(); so.StartTimeoutMs = 1200;
        return FileTransfer.SendXModem(pair[0], new MemoryStream(new byte[10]), "x", so);
    }
}
