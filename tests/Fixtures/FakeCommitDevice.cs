// A small simulated device with a candidate configuration, behaving like VyOS where the commit model can tell the
// difference (checked against a real VyOS rolling release): "configure", "set" (refused when the line says bogus),
// "commit", "commit-confirm N" with its "Proceed ? [Y/n]" question, "confirm", "discard", "exit" (refused while
// the candidate differs from what is committed) and "exit discard", "save" (configuration mode only).
using System;
using System.Collections.Generic;
using System.Text;
using System.Threading;
using PSTerm.Backends;

public class FakeCommitDevice : ITerminalBackend
{
    public event EventHandler<DataReceivedEventArgs> DataReceived;
    public event EventHandler<BackendClosedEventArgs> Closed;
    public event EventHandler<BackendStatusEventArgs> Status;

    public readonly List<string> Received = new List<string>();
    public readonly List<string> Committed = new List<string>();
    public readonly List<string> Candidate = new List<string>();
    public bool ConfirmPending;
    public int ConfirmMinutes;
    public bool Saved;
    /// <summary>Lines saved by "save": what the device returns to after a reboot.</summary>
    public readonly List<string> SavedLines = new List<string>();

    private bool _config;
    private string _stage = "";            // "", proceed
    private int _pendingMinutes;
    private readonly StringBuilder _line = new StringBuilder();
    private readonly object _gate = new object();
    private bool _up;

    public bool IsConnected { get { return _up; } }
    public string Description { get { return "fake commit device"; } }

    private string Prompt { get { return _config ? "user@fake# " : "user@fake:~$ "; } }
    private bool Modified { get { return !SameLines(Candidate, Committed); } }

    private static bool SameLines(List<string> a, List<string> b)
    {
        if (a.Count != b.Count) return false;
        for (int i = 0; i < a.Count; i++) if (a[i] != b[i]) return false;
        return true;
    }

    public void Connect()
    {
        _up = true;
        if (Status != null) Status(this, new BackendStatusEventArgs("up", true));
        Emit("\r\n" + Prompt);
    }

    public void Emit(string s)
    {
        byte[] b = Encoding.ASCII.GetBytes(s);
        ThreadPool.QueueUserWorkItem(delegate
        {
            lock (_gate) { if (DataReceived != null) DataReceived(this, new DataReceivedEventArgs(b, 0, b.Length)); }
        });
    }

    public void Write(byte[] data, int offset, int count)
    {
        StringBuilder echo = new StringBuilder();
        for (int i = 0; i < count; i++)
        {
            char c = (char)data[offset + i];
            if (c == '\r')
            {
                string text = _line.ToString().Trim();
                _line.Length = 0;
                lock (Received) { Received.Add(text); }
                echo.Append("\r\n");
                Dispatch(text, echo);
            }
            else if (c >= 0x20 && c < 0x7f) { _line.Append(c); echo.Append(c); }
        }
        if (echo.Length > 0) Emit(echo.ToString());
    }

    private void Dispatch(string text, StringBuilder o)
    {
        if (_stage == "proceed")
        {
            _stage = "";
            string a = text.ToLowerInvariant();
            if (a == "y" || a == "yes" || a == "") { ConfirmPending = true; ConfirmMinutes = _pendingMinutes; Committed.Clear(); Committed.AddRange(Candidate); }
            else o.Append("commit-confirm canceled\r\n");
            o.Append("[edit]\r\n" + Prompt);
            return;
        }

        string[] w = text.Split(new char[] { ' ' }, StringSplitOptions.RemoveEmptyEntries);
        string cmd = w.Length > 0 ? w[0] : "";

        if (!_config)
        {
            switch (cmd)
            {
                case "": break;
                case "configure": _config = true; Candidate.Clear(); Candidate.AddRange(Committed); o.Append("[edit]\r\n"); break;
                case "show":
                    if (text == "show configuration commands") foreach (string l in Committed) o.Append(l + "\r\n");
                    else if (text == "show version") o.Append("Version:          VyOS fake\r\n");
                    else o.Append("\r\n  Invalid command: [" + text + "]\r\n\r\n");
                    break;
                case "set":
                    if (w.Length > 1 && w[1] == "terminal") break;
                    o.Append("\r\n  Invalid command: [set]\r\n\r\n"); break;
                case "exit": case "logout": o.Append("logout\r\n"); break;
                default: o.Append("\r\n  Invalid command: [" + cmd + "]\r\n\r\n"); break;
            }
            o.Append(Prompt);
            return;
        }

        switch (cmd)
        {
            case "": break;
            case "set":
                if (text.IndexOf("bogus", StringComparison.Ordinal) >= 0) o.Append("\r\n  Configuration path: [bogus] is not valid\r\n\r\n  Set failed\r\n\r\n");
                else if (!Candidate.Contains(text)) Candidate.Add(text);
                break;
            case "delete":
                Candidate.RemoveAll(delegate(string l) { return l == "set" + text.Substring(6); });
                break;
            case "commit":
                Committed.Clear(); Committed.AddRange(Candidate);
                break;
            case "commit-confirm":
                if (!Modified) { o.Append("No changes to commit\r\n"); break; }
                _pendingMinutes = w.Length > 1 ? int.Parse(w[1]) : 10;
                o.Append("commit-confirm will automatically reboot in " + _pendingMinutes + " minutes unless changes\r\nare confirmed.\r\nProceed ? [Y/n] ");
                _stage = "proceed";
                return;
            case "confirm":
                if (ConfirmPending) { ConfirmPending = false; o.Append("Reboot timer stopped\r\n"); } else o.Append("No confirm pending\r\n");
                break;
            case "discard":
                Candidate.Clear(); Candidate.AddRange(Committed);
                o.Append("  Changes have been discarded\r\n\r\n");
                break;
            case "save":
                SavedLines.Clear(); SavedLines.AddRange(Committed); Saved = true;
                o.Append("Saving configuration to '/config/config.boot'...\r\nDone\r\n");
                break;
            case "show":
                foreach (string l in Candidate) o.Append(l + "\r\n");
                break;
            case "exit":
                if (w.Length > 1 && w[1] == "discard") { Candidate.Clear(); Candidate.AddRange(Committed); _config = false; o.Append("exit\r\n"); break; }
                if (Modified) { o.Append("Cannot exit: configuration modified.\r\nUse 'exit discard' to discard the changes and exit.\r\n[edit]\r\n"); break; }
                _config = false; o.Append("exit\r\n"); break;
            default:
                o.Append("\r\n  Invalid command: [" + cmd + "]\r\n\r\n"); break;
        }
        if (_config && cmd != "exit") o.Append("[edit]\r\n");
        o.Append(Prompt);
    }

    public void Resize(int cols, int rows) { }
    public void Disconnect() { if (!_up) return; _up = false; if (Closed != null) Closed(this, new BackendClosedEventArgs(null, null)); }
    public void Dispose() { Disconnect(); }
}
