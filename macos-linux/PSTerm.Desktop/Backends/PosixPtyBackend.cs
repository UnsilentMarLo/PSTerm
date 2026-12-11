// PSTerm for macOS - PosixPtyBackend.cs
// The macOS counterpart of ConPtyBackend: runs a program (ssh, a login shell) on a
// pseudo-terminal of its own. The fork and exec are done by the small C library in
// Native/psterm_pty.c; this class reads and writes the terminal and reports the end.
//
// Three threads per session:
//   reader  - reads the terminal until nothing has it open, or until woken;
//   writer  - writes what Write queued, so a program that is not reading its input never
//             blocks the caller (the UI thread, or the reader answering a terminal query);
//   waiter  - waits for the program to end without reaping it, wakes the other two, and only
//             then reaps it, under the same lock that sending a signal takes: a signal can
//             never reach a process that took over a reused process ID.
// A background job that keeps the terminal open after the program ended does not keep the
// tab open: the terminal is closed once the program has ended, as Terminal.app does.

using System;
using System.Collections;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Threading;
using PSTerm.Backends;

namespace PSTerm.Desktop.Backends;

public sealed class PosixPtyBackend : ITerminalBackend
{
    private const string Lib = "psterm_pty";
    private const int SIGHUP = 1;
    private const int SIGKILL = 9;
    private const int EIO = 5;
    private const int ECANCELED = 89;

    [DllImport(Lib)] private static extern int psterm_pty_spawn(string file, string?[] argv, string?[] envp, string? cwd, int cols, int rows, out int masterFd);
    [DllImport(Lib)] private static extern int psterm_pty_resize(int fd, int cols, int rows);
    [DllImport(Lib)] private static extern unsafe int psterm_pty_read(int fd, int wakeFd, byte* buffer, int count);
    [DllImport(Lib)] private static extern unsafe int psterm_pty_write(int fd, int wakeFd, byte* buffer, int count);
    [DllImport(Lib)] private static extern int psterm_pty_pipe(out int readFd, out int writeFd);
    [DllImport(Lib)] private static extern int psterm_pty_notify(int fd);
    [DllImport(Lib)] private static extern int psterm_pty_wait_exit(int pid);
    [DllImport(Lib)] private static extern int psterm_pty_close(int fd);
    [DllImport(Lib)] private static extern int psterm_pty_wait(int pid);
    [DllImport(Lib)] private static extern int psterm_pty_kill(int pid, int signal);

    private readonly string _file;
    private readonly string[] _argv;
    private readonly string? _cwd;
    private readonly string _description;
    private readonly Dictionary<string, string> _extraEnv = new();

    private int _fd = -1;
    private int _wakeRead = -1, _wakeWrite = -1;
    private int _pid = -1;
    private int _cols = 80, _rows = 24;
    private volatile bool _closing;
    private int _closeRaised;
    private int _woken;
    private long _wokenAt;

    // _pidLock: signals and the reap. _fdLock: resize and the close of the terminal.
    private readonly object _pidLock = new();
    private bool _reaped;
    private readonly object _fdLock = new();
    private readonly Queue<byte[]> _writes = new();
    private Thread? _reader, _writer;

    public event EventHandler<DataReceivedEventArgs>? DataReceived;
    public event EventHandler<BackendClosedEventArgs>? Closed;
    public event EventHandler<BackendStatusEventArgs>? Status;

    /// <param name="file">The program: a full path, or a name looked for on PATH.</param>
    /// <param name="argv">Its whole argument vector, argv[0] included (a login shell's is "-zsh").</param>
    public PosixPtyBackend(string file, IReadOnlyList<string> argv, string? workingDirectory, string description)
    {
        if (string.IsNullOrEmpty(file)) throw new ArgumentNullException(nameof(file));
        _file = file;
        _argv = argv.Count > 0 ? new List<string>(argv).ToArray() : new[] { file };
        _cwd = workingDirectory;
        _description = string.IsNullOrEmpty(description) ? file : description;
    }

    public bool IsConnected => _fd >= 0 && !_closing;
    public string Description => _description;
    public int ProcessId => _pid;

    /// <summary>Environment entries set for the program on top of this process's own.</summary>
    public IDictionary<string, string> Environment => _extraEnv;

    public void SetInitialSize(int cols, int rows)
    {
        if (cols > 0) _cols = cols;
        if (rows > 0) _rows = rows;
    }

    public void Connect()
    {
        if (_fd >= 0) return;

        string?[] argv = new string?[_argv.Length + 1];
        Array.Copy(_argv, argv, _argv.Length);

        List<string?> env = BuildEnvironment();
        env.Add(null);

        int r = psterm_pty_pipe(out int wakeRead, out int wakeWrite);
        if (r < 0) throw new InvalidOperationException("Could not start " + _file + ": " + Marshal.GetPInvokeErrorMessage(-r));

        int pid = psterm_pty_spawn(_file, argv, env.ToArray(), _cwd, _cols, _rows, out int fd);
        if (pid < 0)
        {
            psterm_pty_close(wakeRead);
            psterm_pty_close(wakeWrite);
            throw new InvalidOperationException("Could not start " + _file + ": " + Marshal.GetPInvokeErrorMessage(-pid));
        }

        _pid = pid;
        _fd = fd;
        _wakeRead = wakeRead;
        _wakeWrite = wakeWrite;

        _reader = new Thread(ReadLoop) { IsBackground = true, Name = "PSTerm pty reader " + _description };
        _writer = new Thread(WriteLoop) { IsBackground = true, Name = "PSTerm pty writer " + _description };
        var waiter = new Thread(WaitLoop) { IsBackground = true, Name = "PSTerm pty waiter " + _description };
        _reader.Start();
        _writer.Start();
        waiter.Start();

        Status?.Invoke(this, new BackendStatusEventArgs("Started " + _description, true));
    }

    private List<string?> BuildEnvironment()
    {
        var vars = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (DictionaryEntry e in System.Environment.GetEnvironmentVariables())
            vars[(string)e.Key] = (string?)e.Value ?? "";

        // What this terminal is, whatever launched the app (Terminal.app sets its own values).
        vars["TERM"] = "xterm-256color";
        vars["COLORTERM"] = "truecolor";
        vars["TERM_PROGRAM"] = "PSTerm";
        vars.Remove("TERM_PROGRAM_VERSION");
        vars.Remove("TERM_SESSION_ID");
        // An app started from the Finder has no locale, and ssh and the shell then fall back to ASCII.
        if (!vars.ContainsKey("LANG") && !vars.ContainsKey("LC_ALL") && !vars.ContainsKey("LC_CTYPE"))
            vars["LANG"] = "en_US.UTF-8";

        foreach (var kv in _extraEnv) vars[kv.Key] = kv.Value;

        var list = new List<string?>(vars.Count + 1);
        foreach (var kv in vars) list.Add(kv.Key + "=" + kv.Value);
        return list;
    }

    private string? _readError;

    private unsafe void ReadLoop()
    {
        byte[] buffer = new byte[16384];
        try
        {
            for (;;)
            {
                int n;
                fixed (byte* p = buffer) n = psterm_pty_read(_fd, _wakeRead, p, buffer.Length);
                if (n == 0) break;   // woken and nothing left to read
                if (n < 0)
                {
                    // EIO is how the master reports that nothing has the terminal open any more.
                    if (-n != EIO && !_closing) _readError = "Read failed: " + Marshal.GetPInvokeErrorMessage(-n);
                    break;
                }
                DataReceived?.Invoke(this, new DataReceivedEventArgs(buffer, 0, n));
                // Once woken, what is already there is still shown, but a background job that keeps
                // writing does not hold the session open.
                if (Volatile.Read(ref _woken) != 0 && System.Environment.TickCount64 - Volatile.Read(ref _wokenAt) > 1000) break;
            }
        }
        catch (Exception ex)
        {
            _readError = ex.Message;
        }
    }

    private unsafe void WriteLoop()
    {
        for (;;)
        {
            byte[] data;
            lock (_writes)
            {
                while (_writes.Count == 0 && Volatile.Read(ref _woken) == 0) Monitor.Wait(_writes);
                if (Volatile.Read(ref _woken) != 0) return;
                data = _writes.Dequeue();
            }
            int r;
            fixed (byte* p = data) r = psterm_pty_write(_fd, _wakeRead, p, data.Length);
            if (r == -ECANCELED) return;
            if (r < 0 && !_closing)
                Status?.Invoke(this, new BackendStatusEventArgs("Write failed: " + Marshal.GetPInvokeErrorMessage(-r)));
        }
    }

    private void WaitLoop()
    {
        int pid = _pid;
        psterm_pty_wait_exit(pid);   // the program has ended (or cannot be waited for, which ends it here too)
        Wake();
        _reader?.Join();
        _writer?.Join();

        int code;
        lock (_pidLock)
        {
            code = psterm_pty_wait(pid);
            _reaped = true;
        }
        lock (_fdLock)
        {
            int fd = Interlocked.Exchange(ref _fd, -1);
            if (fd >= 0) psterm_pty_close(fd);
        }
        psterm_pty_close(_wakeRead);
        psterm_pty_close(_wakeWrite);

        int? exit = code >= 0 ? code : null;
        string? reason = _readError;
        if (reason == null && exit is > 0 && !_closing) reason = DescribeExit(exit.Value);
        RaiseClosed(reason, exit);
    }

    /// <summary>Stops the reader (once it has read what is there) and the writer.</summary>
    private void Wake()
    {
        if (Interlocked.Exchange(ref _woken, 1) != 0) return;
        Volatile.Write(ref _wokenAt, System.Environment.TickCount64);
        psterm_pty_notify(_wakeWrite);
        lock (_writes) Monitor.PulseAll(_writes);
    }

    /// <summary>Sends a signal, unless the program has been reaped and its process ID may belong to another.</summary>
    private void Signal(int signal)
    {
        lock (_pidLock)
        {
            if (!_reaped && _pid > 0) psterm_pty_kill(_pid, signal);
        }
    }

    private static string DescribeExit(int code)
    {
        if (code == 127) return "The program could not be started (exit code 127).";
        if (code > 128 && code < 160) return "The program was ended by signal " + (code - 128) + ".";
        return "The program ended with exit code " + code + ".";
    }

    public void Write(byte[] data, int offset, int count)
    {
        if (data == null || count <= 0 || _fd < 0 || _closing) return;
        if (offset < 0 || count > data.Length - offset) throw new ArgumentOutOfRangeException(nameof(count));
        byte[] copy = new byte[count];
        Buffer.BlockCopy(data, offset, copy, 0, count);
        lock (_writes)
        {
            if (Volatile.Read(ref _woken) != 0) return;
            _writes.Enqueue(copy);
            Monitor.Pulse(_writes);
        }
    }

    public void Resize(int cols, int rows)
    {
        if (cols <= 0 || rows <= 0) return;
        _cols = cols;
        _rows = rows;
        lock (_fdLock)
        {
            if (_fd >= 0 && !_closing) psterm_pty_resize(_fd, cols, rows);
        }
    }

    public void Disconnect()
    {
        if (_closing) return;
        _closing = true;
        if (_pid <= 0 || Volatile.Read(ref _closeRaised) != 0) return;
        // Hang up as a closed terminal window does; a program that ignores it is ended after a grace period.
        Signal(SIGHUP);
        ThreadPool.QueueUserWorkItem(_ =>
        {
            Thread.Sleep(3000);
            Signal(SIGKILL);
        });
    }

    private void RaiseClosed(string? reason, int? exitCode)
    {
        if (Interlocked.Exchange(ref _closeRaised, 1) != 0) return;
        Closed?.Invoke(this, new BackendClosedEventArgs(reason, exitCode));
    }

    public void Dispose()
    {
        Disconnect();
    }
}
