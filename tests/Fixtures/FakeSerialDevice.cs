// A console on the other end of a serial line that has a speed of its own: at that speed it answers Enter
// with its prompt, at any other what comes back is garbage. The session's backend in the tests of speed
// detection.
using System;
using System.Collections.Generic;
using System.Text;
using System.Threading;
using PSTerm.Backends;

public sealed class FakeSerialDevice : ITerminalBackend, ILineSpeed
{
    public event EventHandler<DataReceivedEventArgs> DataReceived;
    public event EventHandler<BackendClosedEventArgs> Closed;
    public event EventHandler<BackendStatusEventArgs> Status;

    public int DeviceRate = 9600;
    public string Reply = "\r\nSwitch>";
    /// <summary>At a wrong speed: say nothing instead of garbage.</summary>
    public bool SilentWhenWrong;
    public bool Silent;
    public int ErrorsWhenWrong;
    /// <summary>The line drops when the speed is set to this.</summary>
    public int DropAtRate;
    /// <summary>A speed the driver does not take.</summary>
    public int RefusedRate;

    /// <summary>"rate:hex" for every write from the program.</summary>
    public readonly List<string> Written = new List<string>();

    private int _rate = 9600;
    private int _errors;
    private volatile bool _up;

    public int BaudRate { get { return _rate; } }
    public int LineErrors { get { return _errors; } }
    public bool IsConnected { get { return _up; } }
    public string Description { get { return "fake serial device"; } }

    public bool SetBaudRate(int baudRate)
    {
        if (baudRate <= 0 || baudRate == RefusedRate) return false;
        _rate = baudRate;
        if (baudRate == DropAtRate) Drop();
        return true;
    }

    public void Connect()
    {
        _up = true;
        EventHandler<BackendStatusEventArgs> h = Status;
        if (h != null) h(this, new BackendStatusEventArgs("up", true));
    }

    public void Write(byte[] data, int offset, int count)
    {
        byte[] sent = new byte[count];
        Array.Copy(data, offset, sent, 0, count);
        lock (Written) Written.Add(_rate + ":" + BitConverter.ToString(sent));
        if (!_up || Silent) return;
        bool right = _rate == DeviceRate;
        if (!right && SilentWhenWrong) return;
        // What reading a signal at the wrong speed gives: zeros, high bytes, control codes, a few letters.
        byte[] reply = right ? Encoding.UTF8.GetBytes(Reply) : new byte[] { 0x00, 0xE6, 0x66, 0x98, 0x1E, 0x78, 0x80, 0xF8, 0x7E, 0x00 };
        if (!right) Interlocked.Add(ref _errors, ErrorsWhenWrong);
        ThreadPool.QueueUserWorkItem(delegate { Thread.Sleep(20); Emit(reply); });
    }

    public void Emit(string text) { Emit(Encoding.UTF8.GetBytes(text)); }

    public void Emit(byte[] data)
    {
        EventHandler<DataReceivedEventArgs> h = DataReceived;
        if (h != null) h(this, new DataReceivedEventArgs(data, 0, data.Length));
    }

    public void Drop()
    {
        _up = false;
        EventHandler<BackendClosedEventArgs> h = Closed;
        if (h != null) h(this, new BackendClosedEventArgs("unplugged", null));
    }

    public void Resize(int cols, int rows) { }
    public void Disconnect() { _up = false; }
    public void Dispose() { _up = false; }
}
