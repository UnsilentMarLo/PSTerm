// A TFTP client for the tests of src/Core/Tftp: options, faults on the way (a lost or doubled packet, a
// stranger on the port, a device that stops answering) and what came back. C# 5, loopback only.

using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;

public sealed class TftpFaults
{
    public long LoseData = -1;       // pretend this block (counted from 1) did not arrive, once
    public long LoseAck = -1;        // do not acknowledge this block the first time
    public bool LoseOackAck;         // do not answer the options the first time
    public long DoubleAck = -1;      // acknowledge this block twice
    public long StrangerAt = -1;     // at this block, acknowledge from another port
    public long SilentAt = -1;       // stop answering from this block on
    public long AbortAt = -1;        // send an error at this block
}

public sealed class TftpReply
{
    public bool Done;
    public int ErrorCode = -1;
    public string ErrorText = "";
    public byte[] Data = new byte[0];
    public string Options = "";      // "name=value;" as the server answered them
    public long DataPackets;         // DATA datagrams received, repeats included
    public long Blocks;
    public int StrangerError = -1;
}

public sealed class TftpTestClient : IDisposable
{
    private readonly Socket _socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
    private readonly IPEndPoint _server;
    private EndPoint _peer;
    private readonly byte[] _buffer = new byte[66000];

    public TftpTestClient(int port)
    {
        _server = new IPEndPoint(IPAddress.Loopback, port);
        _socket.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        _socket.ReceiveTimeout = 8000;
        _socket.ReceiveBufferSize = 1 << 20;
    }

    public void Dispose() { _socket.Close(); }

    public void Request(int opcode, byte[] name, string mode, string[] options)
    {
        MemoryStream m = new MemoryStream();
        m.WriteByte(0); m.WriteByte((byte)opcode);
        m.Write(name, 0, name.Length); m.WriteByte(0);
        List<string> fields = new List<string>();
        fields.Add(mode);
        if (options != null) fields.AddRange(options);
        foreach (string f in fields)
        {
            byte[] b = Encoding.ASCII.GetBytes(f);
            m.Write(b, 0, b.Length); m.WriteByte(0);
        }
        _socket.SendTo(m.ToArray(), _server);
    }

    /// <summary>The next datagram from the server; its opcode, or -1 when none comes.</summary>
    public int Next(out int length)
    {
        length = 0;
        try
        {
            EndPoint from = new IPEndPoint(IPAddress.Any, 0);
            length = _socket.ReceiveFrom(_buffer, ref from);
            _peer = from;
            return (_buffer[0] << 8) | _buffer[1];
        }
        catch (SocketException) { return -1; }
    }

    public int BlockNumber { get { return (_buffer[2] << 8) | _buffer[3]; } }

    public void Ack(int block)
    {
        _socket.SendTo(new byte[] { 0, 4, (byte)(block >> 8), (byte)block }, _peer);
    }

    public string ErrorOf(int length) { return Encoding.ASCII.GetString(_buffer, 4, Math.Max(0, length - 5)); }

    public static TftpReply Get(int port, string name, string mode, string[] options, TftpFaults faults)
    {
        return GetBytes(port, Encoding.UTF8.GetBytes(name), mode, options, faults);
    }

    public static TftpReply GetBytes(int port, byte[] name, string mode, string[] options, TftpFaults faults)
    {
        if (faults == null) faults = new TftpFaults();
        TftpReply reply = new TftpReply();
        MemoryStream data = new MemoryStream();
        using (TftpTestClient c = new TftpTestClient(port))
        {
            c.Request(1, name, mode, options);
            int blockSize = 512;
            long expected = 1;
            bool lostData = false, lostAck = false, lostOack = false;
            DateTime deadline = DateTime.UtcNow.AddSeconds(120);
            while (DateTime.UtcNow < deadline)
            {
                int length;
                int op = c.Next(out length);
                if (op < 0) break;
                if (op == 5)
                {
                    reply.ErrorCode = c.BlockNumber;
                    reply.ErrorText = c.ErrorOf(length);
                    break;
                }
                if (op == 6)
                {
                    string[] parts = Encoding.ASCII.GetString(c._buffer, 2, length - 2).Split('\0');
                    StringBuilder b = new StringBuilder();
                    for (int i = 0; i + 1 < parts.Length; i += 2)
                    {
                        b.Append(parts[i]).Append('=').Append(parts[i + 1]).Append(';');
                        if (parts[i] == "blksize") blockSize = int.Parse(parts[i + 1], CultureInfo.InvariantCulture);
                    }
                    reply.Options = b.ToString();
                    if (faults.LoseOackAck && !lostOack) { lostOack = true; continue; }
                    c.Ack(0);
                    continue;
                }
                if (op != 3) continue;
                reply.DataPackets++;
                if (c.BlockNumber != (int)(expected & 0xFFFF))
                {
                    // A repeat of the block before: its acknowledgement was lost.
                    if (c.BlockNumber == (int)((expected - 1) & 0xFFFF)) c.Ack(c.BlockNumber);
                    continue;
                }
                if (faults.SilentAt >= 0 && expected >= faults.SilentAt) continue;
                if (faults.AbortAt == expected)
                {
                    byte[] stop = { 0, 5, 0, 0, (byte)'n', (byte)'o', 0 };
                    c._socket.SendTo(stop, c._peer);
                    break;
                }
                if (faults.LoseData == expected && !lostData) { lostData = true; continue; }
                if (faults.StrangerAt == expected)
                {
                    using (TftpTestClient other = new TftpTestClient(port))
                    {
                        other._peer = c._peer;
                        other.Ack(c.BlockNumber);
                        int n;
                        if (other.Next(out n) == 5) reply.StrangerError = other.BlockNumber;
                    }
                }
                data.Write(c._buffer, 4, length - 4);
                bool last = length - 4 < blockSize;
                if (faults.LoseAck == expected && !lostAck) lostAck = true;
                else
                {
                    c.Ack(c.BlockNumber);
                    if (faults.DoubleAck == expected) c.Ack(c.BlockNumber);
                }
                expected++;
                if (!last) continue;
                reply.Done = true;
                // Linger as a client does, in case the last acknowledgement was the lost one.
                if (faults.LoseAck == expected - 1)
                {
                    int n;
                    if (c.Next(out n) == 3) { reply.DataPackets++; c.Ack(c.BlockNumber); }
                }
                break;
            }
            reply.Blocks = expected - 1;
        }
        reply.Data = data.ToArray();
        return reply;
    }
}
