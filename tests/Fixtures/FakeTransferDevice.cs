// A device on the other end of a terminal session that speaks XMODEM or YMODEM: the session's backend.
using System;
using System.Collections.Generic;
using System.IO;
using System.Threading;
using PSTerm.Backends;
using PSTerm.Transfer;

public sealed class FakeTransferDevice : ITerminalBackend
{
    public event EventHandler<DataReceivedEventArgs> DataReceived;
    public event EventHandler<BackendClosedEventArgs> Closed;
    public event EventHandler<BackendStatusEventArgs> Status;

    private readonly string _mode;
    private readonly byte[] _data;
    private readonly string _name;
    private readonly string _folder;
    private readonly QueueLink _peer;
    private Thread _thread;
    private bool _up;

    public byte[] Received = new byte[0];
    public string[] ReceivedPaths = new string[0];
    public TransferResult PeerResult;
    /// <summary>What the session wrote while no transfer was running on the device's side.</summary>
    public readonly List<byte> FromHost = new List<byte>();

    public FakeTransferDevice(string mode, byte[] data, string name, string folder)
    {
        _mode = mode; _data = data; _name = name; _folder = folder;
        _peer = new QueueLink(delegate (byte[] b, int o, int c)
        {
            EventHandler<DataReceivedEventArgs> h = DataReceived;
            if (h != null) { byte[] copy = new byte[c]; Array.Copy(b, o, copy, 0, c); h(this, new DataReceivedEventArgs(copy, 0, c)); }
        });
    }

    public bool IsConnected { get { return _up; } }
    public string Description { get { return "fake transfer device"; } }

    public void Connect()
    {
        _up = true;
        EventHandler<BackendStatusEventArgs> h = Status;
        if (h != null) h(this, new BackendStatusEventArgs("up", true));
    }

    /// <summary>The device starts its side of the transfer (as if the user had typed the command on it).</summary>
    public void StartPeer()
    {
        TransferOptions o = new TransferOptions();
        o.StartTimeoutMs = 8000; o.TimeoutMs = 1500;
        _thread = new Thread(delegate ()
        {
            if (_mode == "receive-xmodem")
            {
                MemoryStream ms = new MemoryStream();
                PeerResult = FileTransfer.ReceiveXModem(_peer, ms, "x", o);
                Received = ms.ToArray();
            }
            else if (_mode == "send-xmodem")
            {
                PeerResult = FileTransfer.SendXModem(_peer, new MemoryStream(_data), _name, o);
            }
            else if (_mode == "receive-ymodem")
            {
                DirectorySink sink = new DirectorySink(_folder, true);
                PeerResult = FileTransfer.ReceiveYModem(_peer, sink, o);
                ReceivedPaths = sink.Paths.ToArray();
            }
            else if (_mode == "send-ymodem")
            {
                PeerResult = FileTransfer.SendYModem(_peer, new MemoryStream(_data), _name, DateTime.UtcNow, o);
            }
        });
        _thread.IsBackground = true;
        _thread.Start();
    }

    public void WaitPeer(int ms) { if (_thread != null) _thread.Join(ms); }

    public void Write(byte[] data, int offset, int count)
    {
        if (_thread != null && _thread.IsAlive) _peer.Feed(data, offset, count);
        else lock (FromHost) { for (int i = 0; i < count; i++) FromHost.Add(data[offset + i]); }
    }

    public void Emit(string text)
    {
        byte[] b = System.Text.Encoding.ASCII.GetBytes(text);
        EventHandler<DataReceivedEventArgs> h = DataReceived;
        if (h != null) h(this, new DataReceivedEventArgs(b, 0, b.Length));
    }

    public void Drop()
    {
        _up = false;
        EventHandler<BackendClosedEventArgs> h = Closed;
        if (h != null) h(this, new BackendClosedEventArgs("the line dropped", null));
    }

    public void Resize(int cols, int rows) { }
    public void Disconnect() { if (_up) Drop(); }
    public void Dispose() { _peer.Close(); }
}
