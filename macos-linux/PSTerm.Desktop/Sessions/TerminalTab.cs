// PSTerm for macOS - TerminalTab.cs
// One tab: a terminal view, and the session behind it. The view and its
// scrollback outlive the session, so a reconnect continues in the same tab.

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using Avalonia.Threading;
using PSTerm.Backends;
using PSTerm.Io;
using PSTerm.Desktop.Profiles;
using PSTerm.Desktop.Terminal;
using PSTerm.Vt;

namespace PSTerm.Desktop.Sessions;

public enum TabState { Waiting, Connecting, Connected, Closed }

public sealed class TerminalTab
{
    private TerminalSession? _session;
    private SessionLogger? _logger;
    private string? _hostTitle;

    public Profile Profile { get; }
    public TerminalView View { get; }
    public TabState State { get; private set; } = TabState.Waiting;
    public string Status { get; private set; } = "";
    public string? LogPath => _logger?.Path;

    /// <summary>On the UI thread, whenever the title, state or status changes.</summary>
    public event Action<TerminalTab>? Changed;

    public TerminalTab(Profile profile)
    {
        Profile = profile;
        var t = profile.Section("terminal");
        int scrollback = Math.Clamp(Profile.Int(t, "scrollback", 10000), 100, 200000);
        var term = new TerminalEmulator(80, 24, scrollback);
        View = new TerminalView(term, SessionFactory.KeySettings(profile))
        {
            CtrlCAbort = Profile.Bool(t, "ctrlCAbort", true),
        };
        View.Input += OnInput;
        View.Reply += text => _session?.Send(text);
        View.Pasted += OnPasted;
        View.GridResized += (c, r) => _session?.Resize(c, r);
        View.Ready += Connect;
    }

    public string Title
    {
        get
        {
            string name = string.IsNullOrWhiteSpace(Profile.Name) ? Profile.Summary : Profile.Name;
            // A local shell names itself after what it is running; a device keeps its saved name.
            if (Profile.Type == "Shell" && !string.IsNullOrWhiteSpace(_hostTitle)) return _hostTitle!;
            return name;
        }
    }

    public string Description => _session?.Description ?? Profile.Summary;

    private void OnInput(string text)
    {
        TerminalSession? s = _session;
        if (State != TabState.Closed && s != null && !s.HasClosed)
        {
            // Typing while a paste is being fed in means the operator wants it stopped.
            if (s.IsPacing) s.CancelPaced();
            _typed.Feed(text);
            s.Send(text);
            return;
        }
        // After the end: Enter opens the connection again in the same tab.
        if (State == TabState.Closed && (text == "\r" || text == "\r\n")) Dispatcher.UIThread.Post(Reconnect);
    }

    /// <summary>
    /// As on Windows with "Paced paste" on Auto: a block pasted into a serial console, or at a prompt that
    /// looks like a switch's or router's, is fed in a line at a time, each line waiting for the device's
    /// answer. A console has no flow control to speak of, and pasted at full speed a configuration can
    /// arrive with characters missing.
    /// </summary>
    private void OnPasted(string text)
    {
        TerminalSession? s = _session;
        if (State == TabState.Closed || s == null || s.HasClosed) return;
        SendMaybePaced(s, text);
    }

    /// <summary>Settings > Terminal > Paced paste: Auto (serial, and at a switch's or router's prompt), Off, Serial or All.</summary>
    public static string PacePaste = "Auto";
    /// <summary>How many lines go out together before waiting for the device.</summary>
    public static int PaceLines = 1;
    /// <summary>The SSH user where neither the connection nor its folders name one (Settings > General).</summary>
    public static string DefaultSshUser = "";

    private void SendMaybePaced(TerminalSession s, string text)
    {
        bool pace = PacePaste switch
        {
            "Off" => false,
            "All" => true,
            "Serial" => Profile.Type == "Serial",
            _ => Profile.Type == "Serial" || NetworkPrompt(s),
        };
        if (s.IsPacing || (pace && PSTerm.Vt.PasteText.CountLines(text) > 1)) s.SendPaced(text, Math.Max(1, PaceLines));
        else s.Send(text);
    }

    private static bool NetworkPrompt(TerminalSession s)
    {
        try { return s.LooksLikeNetworkDevice(); } catch { return false; }
    }

    /// <summary>Connect now (the first time, or by hand): a reconnect that was waiting is called off.</summary>
    public void Connect()
    {
        CancelReconnect();
        _attempt = 0;
        _helps = 0;
        Start();
    }

    private void Start()
    {
        if (State == TabState.Connecting || State == TabState.Connected || _disposed) return;
        Dispose(false);
        View.ResetRemoteModes();
        State = TabState.Connecting;
        Failed = false;
        AuthFailed = false;
        _byUser = false;
        _startLine = AbsoluteLine();
        _connectedAt = null;
        _typed = new TypedLine();
        Status = "Connecting...";
        _hostTitle = null;
        Raise();

        // The login, read now: a password changed in the editor applies at the next connect.
        Login login;
        try { login = Logins.Resolve(Store, Profile); }
        catch (Exception) { login = new Login(); }
        if (Profile.Type == "SSH" && login.User.Length == 0 && DefaultSshUser.Trim().Length > 0) login.User = DefaultSshUser.Trim();
        LoginUser = login.User;

        // An unknown host key is asked about in a dialog, before the session exists, so the question
        // never lands in the middle of a login in the terminal. A jump host is ssh's to ask about.
        var target = FolderSettings.ConnectProfile(Store, Profile);
        if (Profile.Type == "SSH" && AskHostKey != null && !FolderSettings.TrustsNewHostKeys(Store, Profile)
            && Profile.Str(Profile.Section("ssh"), "proxyJump").Trim().Length == 0
            && SshHelp.WouldAsk(Profile.StrList(Profile.Section("ssh"), "extraOptions")))
        {
            _ = CheckHostKeyThenConnect(target, login);
            return;
        }
        Complete(target, login);
    }

    private async Task CheckHostKeyThenConnect(Profile target, Login login)
    {
        string host = Profile.Str(target.Section("ssh"), "host").Trim();
        View.WriteLocal("\r\n\x1b[0;90m  Checking the host key of " + host + "...\x1b[0m\r\n");
        Status = "Checking the host key of " + host + "...";
        Raise();
        (bool Known, List<KnownKey> Keys, string Error) probe;
        var options = SessionFactory.SshOptions(target, login.User);
        try { probe = await SshHelp.ProbeHostKey(options); }
        catch (Exception ex) { probe = (false, new List<KnownKey>(), ex.Message); }
        if (_disposed || State != TabState.Connecting) return;
        if (!probe.Known && probe.Keys.Count > 0)
        {
            string answer = await AskHostKey!(this, host, probe.Keys);
            if (_disposed || State != TabState.Connecting) return;
            if (answer == "Reject")
            {
                Ended("the host key of " + host + " was not trusted.", null, force: true);
                return;
            }
            try { SshHelp.Trust(probe.Keys, SshHelp.KnownHostsFileFor(options.ExtraOptions)); }
            catch (Exception ex) { View.WriteLocal("\x1b[0;33m[The key could not be saved in known_hosts: " + ex.Message + "]\x1b[0m\r\n"); }
            if (answer == "Always")
            {
                Profile.Section("ssh")["autoAcceptHostKey"] = true;
                ProfileChanged?.Invoke(this);
            }
        }
        // Not read (a timeout, an algorithm ssh will not speak): ssh asks itself, and the safety net below answers.
        Complete(target, login);
    }

    private void Complete(Profile target, Login login)
    {
        ITerminalBackend backend;
        try
        {
            backend = SessionFactory.CreateBackend(target, View.Columns, View.Rows, login.User);
        }
        catch (Exception ex)
        {
            Ended(ex.Message, null);
            return;
        }

        var session = new TerminalSession(backend, View, View.Terminal, new StreamDecoder(SessionFactory.Encoding(Profile)))
        {
            SynchronizingObject = UiThreadInvoker.Instance,
        };
        session.Connected += (_, e) => { if (ReferenceEquals(_session, session)) OnConnected(); };
        session.StatusChanged += (_, e) => { if (!string.IsNullOrEmpty(e.Message)) { Status = e.Message; Raise(); } };
        session.TitleChanged += (_, e) => { _hostTitle = e.Message; Raise(); };
        session.SessionClosed += (_, e) =>
        {
            if (!ReferenceEquals(_session, session)) return;
            Ended(e.Reason, e.ExitCode);
        };

        try { AddAutomation(session, login); }
        catch (Exception ex) { View.WriteLocal("\x1b[0;33m[Automatic login is off for this session: " + ex.Message + "]\x1b[0m\r\n"); }

        _logger = SessionFactory.CreateLogger(FolderSettings.LoggingProfile(Store, Profile), out string? logFailure);
        if (logFailure != null) View.WriteLocal("\x1b[0;33m[Logging could not start: " + logFailure + "]\x1b[0m\r\n");
        session.Logger = _logger;
        _session = session;
        if (_baudRate > 0 && backend is SerialBackend line) line.Settings.BaudRate = _baudRate;

        try
        {
            session.PacingMessage += (_, e) => { if (!string.IsNullOrEmpty(e.Message)) { Status = e.Message; Raise(); } };
            session.Connect();
            session.Resize(View.Columns, View.Rows);
            // A program on a pseudo-terminal is running as soon as it has started.
            if (backend.IsConnected && State == TabState.Connecting && backend is PSTerm.Desktop.Backends.PosixPtyBackend)
                OnConnected();
        }
        catch (Exception ex)
        {
            // The session never got going: release it (and its log file), so Enter starts a new one.
            Dispose(false);
            // The shared words for a serial port are Windows ones, and .NET here reports a missing port as "access denied".
            string why = ex is SerialOpenException { Cause: var cause } && backend is SerialBackend serial && !OperatingSystem.IsWindows()
                ? SerialProblem(serial.Settings.PortName, cause, System.IO.File.Exists)
                : ex.Message;
            Ended(why + SerialPermissionHint(ex), null);
        }
    }

    // ---- connected ----------------------------------------------------------------

    private DateTime? _connectedAt;
    private TypedLine _typed = new();
    private int _attempt, _helps;
    private bool _disposed, _byUser;
    private int _startLine;

    private int AbsoluteLine()
    {
        try { lock (View.SyncRoot) return View.Terminal.Screen.HistoryCount + View.Terminal.CursorY; }
        catch (Exception) { return 0; }
    }
    private CancellationTokenSource? _reconnect;

    /// <summary>The device refused the login during this session (never reconnected automatically then).</summary>
    public bool AuthFailed { get; private set; }

    /// <summary>Asked before an SSH connection to a host whose key is not known: "Trust", "Always" or "Reject".</summary>
    public Func<TerminalTab, string, List<KnownKey>, Task<string>>? AskHostKey;

    /// <summary>Asked when ssh itself asks about a key (the check before could not read it): true to answer yes.
    /// The text is the fingerprint ssh showed, or "".</summary>
    public Func<TerminalTab, string, Task<bool>>? AskHostKeyPrompt;

    /// <summary>
    /// Asked when an SSH session failed in a way the window can help with (no common algorithm, a host key that
    /// changed). True: it was fixed, connect again.
    /// </summary>
    public Func<TerminalTab, Task<bool>>? EndHelp;

    /// <summary>The connection's settings were changed by the tab (a host key trusted for good, a name found).</summary>
    public event Action<TerminalTab>? ProfileChanged;

    /// <summary>The device's prompt gave a name for a connection that is only called by its address.</summary>
    public event Action<TerminalTab, string>? NameFound;

    private void OnConnected()
    {
        if (State == TabState.Connected) return;
        // "Connected" for ssh only means that ssh runs; the tab turns green when the login is through.
        if (Profile.Type == "SSH" && _session is { } waiting)
        {
            if (ReferenceEquals(_watched, waiting)) return;
            _watched = waiting;
            _ = WaitForLogin(waiting);
        }
        else MarkConnected();
        // Lines to send once connected; auto-enable gets the prompt first.
        var lines = Profile.StrList(Profile.Node, "autoInput").Where(l => l.Trim().Length > 0).ToList();
        if (lines.Count > 0 && _session is { } s)
        {
            int hold = Profile.Node["autoEnable"] is System.Text.Json.Nodes.JsonObject e && Profile.Bool(e, "enabled", false) ? Profile.Int(e, "delayMs", 500) + 3000 : 0;
            _ = SendAutoInput(s, lines, hold);
        }
        if (Profile.Bool(Profile.Node, "autoName", false) && Profile.Type is "SSH" or "Telnet" or "Serial") _ = WatchPromptForName();
    }

    private TerminalSession? _watched;

    private void MarkConnected()
    {
        State = TabState.Connected;
        Status = "Connected";
        _connectedAt = DateTime.UtcNow;
        Raise();
        // A console says nothing until it is asked to, and at the wrong speed it says nonsense.
        if (Profile.Type == "Serial") Automated?.Invoke("Connected - press Enter if nothing appears; garbled text means the speed is wrong (right-click the tab, Detect speed).");
    }

    /// <summary>Marks an SSH tab connected once its login is through (Wait-PSTermLogin).</summary>
    private async Task WaitForLogin(TerminalSession session)
    {
        var since = System.Diagnostics.Stopwatch.StartNew();
        while (ReferenceEquals(_session, session) && !session.HasClosed && State == TabState.Connecting)
        {
            if (session.LooksLoggedIn((int)since.ElapsedMilliseconds)) { MarkConnected(); return; }
            await Task.Delay(200);
        }
    }

    /// <summary>
    /// The saved lines, one at a time, each only at a command prompt: a quiet device may just be slow to check a
    /// password. A silent serial console or terminal server is sent one Enter. Without a prompt nothing is sent
    /// (Start-PSTermAutoInput).
    /// </summary>
    private async Task SendAutoInput(TerminalSession session, List<string> lines, int initialDelayMs)
    {
        if (initialDelayMs > 0) await Task.Delay(initialDelayMs);
        string type = Profile.Type;
        bool first = true, woken = false;
        int sent = 0, seen = session.DataChunks;
        foreach (var line in lines)
        {
            var clock = System.Diagnostics.Stopwatch.StartNew();
            while (true)
            {
                if (!ReferenceEquals(_session, session) || session.HasClosed) return;
                bool quiet = session.IdleMilliseconds >= 400;
                long waited = clock.ElapsedMilliseconds;
                if (quiet && (first || session.DataChunks > seen))
                {
                    if (type == "Shell"
                        ? (!session.ScreenIsEmpty() && session.QuestionAtCursor() == null) || waited >= 4000
                        : session.AtCommandPrompt()) break;
                }
                if (!woken && type != "SSH" && type != "Shell"
                    && ((session.ScreenIsEmpty() && waited >= (type == "Serial" ? 4000 : 8000)) || (quiet && session.AsksForReturn())))
                {
                    woken = true;
                    session.Send("\r");
                }
                if (waited >= 90000)
                {
                    Status = "No command prompt appeared, so " + (lines.Count - sent) + " of the commands to send after connecting were not sent.";
                    Raise();
                    return;
                }
                await Task.Delay(100);
            }
            // Counted before sending: the answer can arrive before Send has returned.
            seen = session.DataChunks;
            session.Send(line + "\r");
            sent++;
            first = false;
        }
    }

    /// <summary>Name a connection after the device, read from its prompt (a switch's prompt is its host name and > or #).</summary>
    private async Task WatchPromptForName()
    {
        var session = _session;
        string last = "";
        int stable = 0;
        for (int tick = 0; tick < 75; tick++)
        {
            await Task.Delay(800);
            if (!ReferenceEquals(_session, session) || !Profile.Bool(Profile.Node, "autoName", false)) return;
            var m = Regex.Match(CursorLine(), @"^(?<name>[A-Za-z0-9][A-Za-z0-9._-]{1,62})(\((?:config[^)]*)\))?[>#]\s*$");
            if (!m.Success) { stable = 0; continue; }
            if (last == m.Groups["name"].Value) stable++; else { last = m.Groups["name"].Value; stable = 1; }
            if (stable >= 2) { NameFound?.Invoke(this, last); return; }
        }
    }

    /// <summary>The text of the last lines of the screen, a wrapped line joined again.</summary>
    public string ScreenText(int lines = 40)
    {
        try
        {
            lock (View.SyncRoot)
            {
                var t = View.Terminal;
                var s = t.Screen;
                int last = s.HistoryCount + t.CursorY;
                return s.GetText(Math.Max(0, last - lines), 0, last, s.Cols, false);
            }
        }
        catch (Exception) { return ""; }
    }

    private void CancelReconnect()
    {
        _reconnect?.Cancel();
        _reconnect = null;
    }

    /// <summary>True while an automatic reconnect is waiting.</summary>
    public bool ReconnectPending => _reconnect != null;

    private void ScheduleReconnect(int attempt, int delaySeconds)
    {
        CancelReconnect();
        _attempt = attempt;
        var cts = new CancellationTokenSource();
        _reconnect = cts;
        _ = Task.Delay(TimeSpan.FromSeconds(delaySeconds), cts.Token).ContinueWith(t =>
        {
            if (t.IsCanceled) return;
            Dispatcher.UIThread.Post(() =>
            {
                if (cts.IsCancellationRequested || !ReferenceEquals(_reconnect, cts)) return;
                _reconnect = null;
                // The tab may have been closed, or connected by hand, while waiting.
                if (_disposed || State != TabState.Closed) return;
                View.WriteLocal("\r\n\x1b[0;90m  --- Reconnecting (attempt " + attempt + " of " + AutoReconnect.MaxAttempts + ")... ---\x1b[0m\r\n");
                Start();
            });
        }, TaskScheduler.Default);
    }

    /// <summary>Why a serial port could not be opened on macOS or Linux, in plain English.
    /// <paramref name="exists"/> tells whether there is such a device file.</summary>
    public static string SerialProblem(string port, Exception error, Func<string, bool> exists)
    {
        if (!exists(port)) return "The port " + port + " does not exist on this computer.";
        // The system's own reason is inside the exception .NET throws.
        string reason = "";
        for (var e = error; e != null; e = e.InnerException) reason += e.Message + "\n";
        bool Says(string text) => reason.Contains(text, StringComparison.OrdinalIgnoreCase);
        if (Says("busy") || Says("temporarily unavailable")) return port + " is in use by another program.";
        if (error is ArgumentOutOfRangeException || Says("invalid argument")) return port + " does not accept these settings (speed, data bits, parity or stop bits).";
        if (error is UnauthorizedAccessException || Says("denied") || Says("not permitted")) return "Access to " + port + " was denied.";
        return port + " could not be opened. Check the adapter and its driver, then try again.";
    }

    /// <summary>Linux: serial devices belong to a group (dialout, or uucp on Arch) that a new user is not in.</summary>
    private string SerialPermissionHint(Exception ex)
    {
        if (Platform.IsMac || Profile.Type != "Serial") return "";
        // .NET reports a port that does not exist as "access denied" too: only a real device is a group question.
        string port = Profile.Str(Profile.Section("serial"), "portName").Trim();
        if (port.Length == 0 || !System.IO.File.Exists(port)) return "";
        bool denied = ex is UnauthorizedAccessException || ex.InnerException is UnauthorizedAccessException
            || ex.Message.IndexOf("denied", StringComparison.OrdinalIgnoreCase) >= 0;
        return denied
            ? " Serial ports belong to the 'dialout' group (on some systems 'uucp'): run  sudo usermod -aG dialout $USER  and sign out and in again."
            : "";
    }

    private void Ended(string? reason, int? exitCode, bool force = false)
    {
        // A session that ends before it was ever connected failed (refused, no such port, wrong host).
        // (A clean exit before a prompt was recognised is a session that did its work.)
        bool neverConnected = State != TabState.Connected && exitCode != 0;
        Failed = neverConnected;
        State = TabState.Closed;
        Status = string.IsNullOrEmpty(reason) ? "Session ended" : reason!;
        string note = !string.IsNullOrEmpty(reason) ? "Session ended: " + reason : exitCode is int code && code != 0 ? "Session ended (exit code " + code + ")." : "Session ended.";
        Raise();
        if (force || _disposed || _byUser) { Closing(note, ""); return; }
        _ = AfterEnd(note, neverConnected, exitCode);
    }

    private void Closing(string note, string why)
        => View.WriteLocal("\r\n\x1b[0;1m[" + note + why + "  Press Enter to connect again, " + Platform.Label(Avalonia.Input.Key.W) + " to close the tab.]\x1b[0m\r\n");

    /// <summary>What happens after a session ended: help with what ssh could not do, or reconnect by itself, or wait for Enter.</summary>
    private async Task AfterEnd(string note, bool neverConnected, int? exitCode)
    {
        // ssh on a pseudo-terminal counts as connected once it has started: it exits with 255 when it fails.
        if (Profile.Type == "SSH" && (neverConnected || exitCode == 255) && EndHelp != null && _helps < 4)
        {
            bool fixedIt;
            try { fixedIt = await EndHelp(this); }
            catch (Exception) { fixedIt = false; }
            if (fixedIt && !_disposed && State == TabState.Closed)
            {
                _helps++;
                View.WriteLocal("\r\n\x1b[0;90m  --- " + note + " Connecting again with the changed settings. ---\x1b[0m\r\n");
                ScheduleReconnect(1, 1);
                return;
            }
        }
        if (_disposed || State != TabState.Closed) return;
        // The rule only sees a line still waiting for an answer: a device that prints its refusal and the next
        // "Username:" at once is caught here, in what this session showed.
        if (!AuthFailed && Profile.Type is "SSH" or "Telnet")
        {
            int lines = Math.Clamp(AbsoluteLine() - _startLine + 1, 1, 500);
            if (Regex.IsMatch(ScreenText(lines), AutoReconnect.AuthFailedPattern, RegexOptions.IgnoreCase)) AuthFailed = true;
        }
        double uptime = _connectedAt is { } at ? (DateTime.UtcNow - at).TotalSeconds : 0;
        _connectedAt = null;
        var decision = AutoReconnect.Decide(Profile, _attempt, uptime, neverConnected, exitCode, AuthFailed, _typed.Last);
        if (decision.Reconnect)
        {
            View.WriteLocal("\r\n\x1b[0;1m  --- " + note + " Reconnecting in " + decision.DelaySeconds + " s (attempt " + decision.Attempt + " of " + AutoReconnect.MaxAttempts + "). Press Enter to connect now, " + Platform.Label(Avalonia.Input.Key.W) + " to close the tab. ---\x1b[0m\r\n");
            ScheduleReconnect(decision.Attempt, decision.DelaySeconds);
            return;
        }
        string why = Profile.Bool(Profile.Node, "autoReconnect", false) && decision.Why.Length > 0 ? " " + decision.Why : "";
        Closing(note, why);
    }

    /// <summary>The saved connections, for logins that come from a saved credential or a folder. May be null.</summary>
    public ProfileStore? Store { get; set; }

    /// <summary>The user name the last connect logged in as ("" when the device asks).</summary>
    public string LoginUser { get; private set; } = "";

    /// <summary>What was sent for the operator, for the status bar: "Password sent", "Enable".</summary>
    public event Action<string>? Automated;

    /// <summary>
    /// Teach the session to answer its login and enable prompts (Add-PSTermAutomation on Windows): the
    /// user name at a Telnet login prompt, the key file's passphrase, the password once at the first
    /// password prompt, and the enable command and its password at the first user-mode prompt.
    /// </summary>
    private void AddAutomation(TerminalSession session, Login login)
    {
        string type = Profile.Type;
        if (type != "SSH" && type != "Telnet" && type != "Serial") return;

        // What a device says when it refuses a login: seen once, it ends automatic reconnection for good.
        if (type is "SSH" or "Telnet" && Profile.Bool(Profile.Node, "autoReconnect", false))
            session.AddRule("auth-failed", AutoReconnect.AuthFailedPattern, null, 0, false, true, 0, null, true);

        // ssh asking about a key it does not know. The check before normally settles this; this is the safety net.
        if (type == "SSH" && AskHostKeyPrompt != null && !FolderSettings.TrustsNewHostKeys(Store, Profile)
            && SshHelp.WouldAsk(Profile.StrList(Profile.Section("ssh"), "extraOptions")))
            session.AddRule("hostkey-prompt", @"\(yes/no(/\[fingerprint\])?\)\?", null, 0, true, true, 60000, null, true);

        // Telnet has no way to hand over a user name, so it is typed at the prompt for it.
        if (type == "Telnet" && login.User.Length > 0)
            session.AddRule("login-user", @"(user ?name|login)[^:\r\n]*:\s*$", login.User + "\r", 150, true, true, 90000, null, false);

        // The saved passphrase of the key file, at ssh's question for it.
        string? passphrase = Logins.KeyPassphrase(Store, Profile);
        if (!string.IsNullOrEmpty(passphrase))
            session.AddRule("key-passphrase", @"Enter passphrase for key '[^']*':\s*$", passphrase + "\r", 200, true, true, 90000, null, false);

        // The login password, once, at the first password prompt.
        if (!string.IsNullOrEmpty(login.Password) && type != "Serial")
        {
            string prompt = string.IsNullOrEmpty(passphrase) ? @"(password|passphrase)[^:\r\n]*:\s*$" : @"password[^:\r\n]*:\s*$";
            session.AddRule("login-password", prompt, login.Password + "\r", 200, true, true, 90000, null, true);
        }

        // Privileged mode: at the user prompt (ending in >) send the command, then answer the password prompt.
        if (Profile.Node["autoEnable"] is System.Text.Json.Nodes.JsonObject enable && Profile.Bool(enable, "enabled", false))
        {
            var credential = Store == null ? null : Logins.CredentialById(Store, Profile.Str(enable, "credentialId"));
            string? secret = credential == null ? null : SecretStore.Get(Profile.Str(credential, "secretKey"));
            string command = Profile.Str(enable, "command") is { Length: > 0 } c ? c : "enable";
            int delay = Profile.Int(enable, "delayMs", 0);
            string credentialUser = credential == null ? "" : Profile.Str(credential, "username");
            bool sendUser = Profile.Bool(enable, "useUsername", false) && credentialUser.Length > 0;
            var arms = new List<string> { "enable-password" };
            if (sendUser) arms.Add("enable-user");
            session.AddRule("enable-start", @"^[\w.\-/()]+>\s*$", command + "\r", delay, true, true, 0, arms.ToArray(), true);
            if (sendUser)
                session.AddRule("enable-user", @"(user ?name|login)[^:\r\n]*:\s*$", credentialUser + "\r", 150, true, false, 20000, null, false);
            if (secret != null)
                session.AddRule("enable-password", @"(password|passcode)[^:\r\n]*:\s*$", secret + "\r", 150, true, false, 20000, null, false);
        }

        session.RuleMatched += (_, e) =>
        {
            if (e.Message == "auth-failed") { AuthFailed = true; return; }
            if (e.Message == "hostkey-prompt")
            {
                Dispatcher.UIThread.Post(async () =>
                {
                    if (!ReferenceEquals(_session, session) || AskHostKeyPrompt == null) return;
                    var m = Regex.Match(ScreenText(12), @"(SHA256:[A-Za-z0-9+/=]+|MD5:[0-9a-fA-F:]+)");
                    bool yes = await AskHostKeyPrompt(this, m.Success ? m.Value : "");
                    if (ReferenceEquals(_session, session) && !session.HasClosed) session.Send(yes ? "yes\r" : "no\r");
                });
                return;
            }
            string what = e.Message switch
            {
                "login-password" => "Saved password sent.",
                "enable-start" => "Entering privileged mode.",
                _ => "",
            };
            if (what.Length > 0) Dispatcher.UIThread.Post(() => Automated?.Invoke(what));
        };
    }

    /// <summary>Connected and able to take input.</summary>
    public bool IsLive => State == TabState.Connected && _session is { HasClosed: false };

    /// <summary>Type text into the session (as if typed). False when there is no live session.</summary>
    public bool Send(string text)
    {
        var s = _session;
        if (!IsLive || s == null) return false;
        s.Send(text);
        return true;
    }

    /// <summary>Send several lines the way a paste is sent: a line at a time on a serial console or at a
    /// network device's prompt, which have no flow control to speak of.</summary>
    public bool SendBlock(string text)
    {
        var s = _session;
        if (!IsLive || s == null) return false;
        SendMaybePaced(s, text);
        return true;
    }

    /// <summary>The text of the line the cursor is on (to tell whether the tab is at a password prompt).</summary>
    public string CursorLine()
    {
        try
        {
            lock (View.SyncRoot)
            {
                var t = View.Terminal;
                return t.Screen.GetLineText(t.Screen.HistoryCount + t.CursorY);
            }
        }
        catch (Exception) { return ""; }
    }

    /// <summary>The last lines of the screen, up to the cursor, for a snippet that waits for a prompt.</summary>
    public List<string> ScreenTail(int count = 24)
    {
        var lines = new List<string>();
        try
        {
            lock (View.SyncRoot)
            {
                var t = View.Terminal;
                int last = t.Screen.HistoryCount + t.CursorY;
                for (int abs = Math.Max(0, last - count + 1); abs <= last; abs++) lines.Add(t.Screen.GetLineText(abs));
            }
        }
        catch (Exception) { }
        return lines;
    }

    /// <summary>The last session ended without ever being connected.</summary>
    /// <summary>True while an XMODEM or YMODEM transfer owns the line.</summary>
    public bool TransferActive => _session?.TransferActive == true;

    /// <summary>Send a file: protocol is xmodem, xmodem-1k or ymodem. Throws when it cannot start.</summary>
    public PSTerm.Transfer.TransferJob StartSend(string protocol, string path, PSTerm.Transfer.TransferOptions? options = null)
    {
        var s = _session;
        if (s == null || !IsLive) throw new System.InvalidOperationException("There is no open connection in this tab.");
        return PSTerm.Transfer.TransferJob.StartSend(s, protocol, path, options ?? new PSTerm.Transfer.TransferOptions());
    }

    /// <summary>Receive: xmodem into the file named by path, ymodem into the folder named by path.</summary>
    public PSTerm.Transfer.TransferJob StartReceive(string protocol, string path, bool overwrite, PSTerm.Transfer.TransferOptions? options = null)
    {
        var s = _session;
        if (s == null || !IsLive) throw new System.InvalidOperationException("There is no open connection in this tab.");
        return PSTerm.Transfer.TransferJob.StartReceive(s, protocol, path, overwrite, options ?? new PSTerm.Transfer.TransferOptions());
    }

    public bool Failed { get; private set; }

    /// <summary>A serial break (serial connections only). Asynchronous: the break is held for 300 ms and
    /// the driver call can stall.</summary>
    public bool SendBreak()
    {
        if (_session?.Backend is PSTerm.Backends.SerialBackend serial && State == TabState.Connected)
        {
            serial.SendBreakAsync(300);
            return true;
        }
        return false;
    }

    // A line speed found on this tab, kept over a reconnect; 0 takes the connection's.
    private int _baudRate;

    /// <summary>A serial connection whose port is open: its speed can be detected.</summary>
    public bool CanDetectSpeed => Profile.Type == "Serial" && IsLive;

    /// <summary>Try the common speeds on the line (BaudDetector). Throws when it cannot start.</summary>
    public PSTerm.Automation.BaudDetectionJob StartSpeedDetection()
    {
        var s = _session;
        if (s == null || !CanDetectSpeed) throw new InvalidOperationException("There is no open serial port in this tab.");
        return PSTerm.Automation.BaudDetectionJob.Start(s);
    }

    /// <summary>Keep a speed for this tab; 0 goes back to the connection's.</summary>
    public void KeepSpeed(int baudRate) => _baudRate = baudRate;

    /// <summary>A tab that is not in the saved list (typed in the connect box, or a detected port).</summary>
    public bool Temporary { get; set; }

    public void Reconnect()
    {
        if (State == TabState.Connecting && !ReconnectPending) return;
        if (State == TabState.Connected) Dispose(false);
        State = TabState.Closed;
        View.WriteLocal("\r\n");
        Connect();
    }

    public bool IsLogging => _logger != null && _logger.IsOpen;

    public void Disconnect()
    {
        // Closed on purpose: not reconnected automatically.
        _byUser = true;
        CancelReconnect();
        _session?.Disconnect();
    }

    private void Raise() => Changed?.Invoke(this);

    public void Dispose() => Dispose(true);

    private void Dispose(bool final)
    {
        if (final) { _disposed = true; CancelReconnect(); }
        TerminalSession? s = _session;
        _session = null;
        _logger = null; // the session closes it
        if (s != null) s.DisposeInBackground();
        if (final) State = TabState.Closed;
    }
}
