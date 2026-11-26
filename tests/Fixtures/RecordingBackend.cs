// A backend that passes everything through to another one and keeps a timed transcript of both
// directions, so a test (or a person) can see exactly what a device said and when PSTerm answered.
// C# 5 only, like the core.

using System;
using System.Collections.Generic;

using System.Text;
using PSTerm.Backends;

public class RecordingBackend : ITerminalBackend
{
    private readonly ITerminalBackend _inner;
    private readonly System.Diagnostics.Stopwatch _clock = System.Diagnostics.Stopwatch.StartNew();
    private readonly List<string> _log = new List<string>();

    public RecordingBackend(ITerminalBackend inner)
    {
        _inner = inner;
        _inner.DataReceived += delegate(object s, DataReceivedEventArgs e)
        {
            Add("<<", Encoding.GetEncoding(28591).GetString(e.Buffer, e.Offset, e.Count));
            if (DataReceived != null) DataReceived(this, e);
        };
        _inner.Closed += delegate(object s, BackendClosedEventArgs e) { Add("##", "closed " + e.Reason); if (Closed != null) Closed(this, e); };
        _inner.Status += delegate(object s, BackendStatusEventArgs e) { Add("--", e.Message); if (Status != null) Status(this, e); };
    }

    private void Add(string dir, string text)
    {
        StringBuilder sb = new StringBuilder();
        foreach (char c in text)
        {
            if (c == '\r') sb.Append("\\r");
            else if (c == '\n') sb.Append("\\n");
            else if (c == 0) sb.Append("\\0");
            else if (c < 32 || c > 126) sb.Append("\\x" + ((int)c).ToString("x2"));
            else sb.Append(c);
        }
        lock (_log) { _log.Add(_clock.ElapsedMilliseconds.ToString().PadLeft(6) + " ms " + dir + " " + sb); }
    }

    public string[] Transcript { get { lock (_log) { return _log.ToArray(); } } }

    public event EventHandler<DataReceivedEventArgs> DataReceived;
    public event EventHandler<BackendClosedEventArgs> Closed;
    public event EventHandler<BackendStatusEventArgs> Status;
    public bool IsConnected { get { return _inner.IsConnected; } }
    public string Description { get { return _inner.Description; } }
    public void Connect() { _inner.Connect(); }
    public void Write(byte[] data, int offset, int count) { Add(">>", Encoding.GetEncoding(28591).GetString(data, offset, count)); _inner.Write(data, offset, count); }
    public void Resize(int cols, int rows) { _inner.Resize(cols, rows); }
    public void Disconnect() { _inner.Disconnect(); }
    public void Dispose() { _inner.Dispose(); }
}
