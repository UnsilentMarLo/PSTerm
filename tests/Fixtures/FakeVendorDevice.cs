// A simulated device of another maker, for the drivers that only read: a prompt, answers for
// exact commands, a pager, and everything it was sent. No modes and no configuration: a test
// fails if something of that kind reaches it.
using System;
using System.Collections.Generic;
using System.Text;
using System.Threading;
using PSTerm.Backends;

public class FakeVendorDevice : ITerminalBackend
{
    public event EventHandler<DataReceivedEventArgs> DataReceived;
    public event EventHandler<BackendClosedEventArgs> Closed;
    public event EventHandler<BackendStatusEventArgs> Status;

    public string Prompt = "switch# ";
    public string Unknown = "% Unknown command.";
    /// <summary>Lines of a page before the pager text is shown; 0 for no pager.</summary>
    public int PageLength = 0;
    public string PagerText = "--More--";
    /// <summary>A command that turns the pager off, as on a real device.</summary>
    public string PagerOffCommand = "";
    public int PagerKeys = 0;
    public readonly List<string> Received = new List<string>();
    public readonly Dictionary<string, string> Canned = new Dictionary<string, string>();

    private readonly StringBuilder _line = new StringBuilder();
    private readonly object _gate = new object();
    private Queue<string> _page;
    private bool _up;

    public bool IsConnected { get { return _up; } }
    public string Description { get { return "fake device"; } }

    public void Connect()
    {
        _up = true;
        if (Status != null) Status(this, new BackendStatusEventArgs("up", true));
        Emit("\r\n" + Prompt);
    }

    private void Emit(string s)
    {
        byte[] b = Encoding.ASCII.GetBytes(s);
        ThreadPool.QueueUserWorkItem(delegate
        {
            lock (_gate) { if (DataReceived != null) DataReceived(this, new DataReceivedEventArgs(b, 0, b.Length)); }
        });
    }

    public void Write(byte[] data, int offset, int count)
    {
        StringBuilder output = new StringBuilder();
        for (int i = 0; i < count; i++)
        {
            char c = (char)data[offset + i];
            if (_page != null)
            {
                PagerKeys++;
                output.Append('\r').Append(new string(' ', PagerText.Length)).Append('\r');
                NextPage(output);
                continue;
            }
            if (c == '\r')
            {
                string text = _line.ToString().Trim();
                _line.Length = 0;
                lock (Received) { Received.Add(text); }
                output.Append("\r\n");
                Answer(text, output);
            }
            else if (c >= 0x20 && c < 0x7f) { _line.Append(c); output.Append(c); }
        }
        if (output.Length > 0) Emit(output.ToString());
    }

    private void Answer(string text, StringBuilder output)
    {
        if (text.Length == 0) { output.Append(Prompt); return; }
        if (text == PagerOffCommand) { PageLength = 0; output.Append(Prompt); return; }
        string canned;
        if (!Canned.TryGetValue(text, out canned)) { output.Append(Unknown + "\r\n" + Prompt); return; }
        _page = new Queue<string>(canned.Replace("\r", "").Split('\n'));
        NextPage(output);
    }

    private void NextPage(StringBuilder output)
    {
        int shown = 0;
        while (_page.Count > 0 && (PageLength <= 0 || shown < PageLength)) { output.Append(_page.Dequeue() + "\r\n"); shown++; }
        if (_page.Count > 0) { output.Append(PagerText); return; }
        _page = null;
        output.Append(Prompt);
    }

    public void Resize(int cols, int rows) { }

    public void Disconnect()
    {
        if (!_up) return;
        _up = false;
        if (Closed != null) Closed(this, new BackendClosedEventArgs("closed", null));
    }

    public void Dispose() { Disconnect(); }
}
