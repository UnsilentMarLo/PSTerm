// PSTerm - DeviceSession.cs
// A session with a network device that is driven by code rather than by a person:
// send a command, wait for the device to finish, get its output back as text.
//
// It sits on any transport (a serial port, Telnet, or ssh in a pseudo-console), so
// the same script works on all of them. Nothing here draws anything: the output is
// read into lines the way a log would be (see LineAssembler), and the device's own
// prompt, which the driver describes, is what says a command has finished.
//
// What makes it dependable rather than merely working:
//  * "Finished" is the prompt AND a short quiet period, so a line that merely looks
//    like a prompt in the middle of output does not end a command early.
//  * The pager is switched off at the start and answered if it appears anyway.
//  * A command that never finishes returns what it has, flagged as timed out,
//    instead of hanging the script.
//  * Login is answered at most once per prompt: a wrong password is not retried.
//
// C# 5 only - see Cell.cs for why.

using System;
using System.Collections.Generic;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using PSTerm.Backends;
using PSTerm.Io;
using PSTerm.Vt;

namespace PSTerm.Automation
{
    /// <summary>What a family of devices looks like from outside. Plain data, loaded
    /// from a JSON file so a new vendor needs no code.</summary>
    public sealed class DeviceDriver
    {
        public string Name = "generic";

        /// <summary>
        /// The platform name the ntc-templates collection uses for this kind of device (cisco_ios, juniper_junos, ...),
        /// which is how the output of a show command finds its TextFSM template. Empty when there is none.
        /// </summary>
        public string Platform = "";

        /// <summary>The unfinished last line is a prompt when this matches it.</summary>
        public string PromptPattern = @"^[\w.\-/()+@:~ ]*[>#$]\s*$";
        public string UserPromptPattern = @">\s*$";
        public string PrivilegedPromptPattern = @"#\s*$";
        public string ConfigPromptPattern = @"\(config[^)]*\)#\s*$";

        public string PagerPattern = @"--More--\s*$";
        public string PagerKey = " ";
        public string DisablePagerCommand = "";

        /// <summary>A line of output that means the device refused the command.</summary>
        // "%" starts IOS errors, but also plain information: key generation, warnings, hints. Those are not errors.
        public string ErrorPattern = @"^%\s(?!(Generating\s|The key modulus size|Warning:|Use '|Key pair was generated|Applying\s))";

        /// <summary>Questions a command can end in: answered when asked to.</summary>
        /// <summary>"[confirm]": answered with Enter when the caller allows it.</summary>
        public string ConfirmPattern = @"\[confirm\]\s*$";
        /// <summary>"[yes/no]": answered with YesNoReply, which is "no" unless the caller
        /// says otherwise - a device asking whether to save before reloading must not be
        /// told yes by accident.</summary>
        public string YesNoPattern = @"\[yes/no\]:?\s*$";

        /// <summary>
        /// A line the device prints by itself, not in answer to anything (a console log
        /// message, a shutdown banner). It can land straight after a prompt and, left
        /// unconsidered, hides the prompt from whoever is waiting for it.
        /// </summary>
        public string NoisePattern = @"^(\d+:\s*)?\*?\.?[A-Za-z]{3}\s+\d+\s+(\d{4}\s+)?[\d:.]+(\s+[A-Za-z]{2,5})?:\s*%|^\*{3}|^%\S";

        public string PasswordPromptPattern = @"(password|passphrase|passcode)[^:\r\n]*:\s*$";
        public string UserNamePromptPattern = @"(user ?name|login)[^:\r\n]*:\s*$";

        /// <summary>
        /// What a read-only session may send: commands that only look. Anything else is
        /// refused before it reaches the device. The deny pattern catches the ways a
        /// "show" can still write (piping its output to a file on the device).
        /// </summary>
        public string ReadOnlyPattern = @"^\s*(s(h(o(w)?)?)?|ping|traceroute|terminal\s+(length|width)\s+\d+|dir|more|verify)(\s|$)";
        public string ReadOnlyDenyPattern = @"\|\s*(redirect|tee|append)\b|[\x00-\x1f]";

        public string EnableCommand = "enable";
        public string ConfigureCommand = "configure terminal";
        public string EndConfigCommand = "end";
        public string SaveCommand = "write memory";
        /// <summary>{minutes} is replaced.</summary>
        public string ReloadInCommand = "reload in {minutes}";
        public string ReloadCancelCommand = "reload cancel";

        /// <summary>
        /// How a change is undone when the way in is lost: "reload" (the device is told to reload in a few minutes, before
        /// anything is changed: IOS, ASA), "commit" (a candidate configuration is committed with a timer and confirmed
        /// when all is well, otherwise the device takes it back by itself: Junos, VyOS, EOS sessions) or "none" (the
        /// device has no timer: NX-OS).
        /// </summary>
        public string RollbackModel = "reload";
        /// <summary>The commit model: put the candidate in force, {minutes} or {hhmmss} until it must be confirmed.</summary>
        public string CommitConfirmedCommand = "commit confirmed {minutes}";
        /// <summary>The commit model: put the candidate in force for good (without a timer).</summary>
        public string CommitCommand = "commit";
        /// <summary>The commit model: confirm a commit that has a timer running (in configuration mode).</summary>
        public string ConfirmCommitCommand = "commit";
        /// <summary>The commit model: throw away a candidate that was not committed.</summary>
        public string DiscardCommand = "rollback 0";
        /// <summary>The commit model: leave configuration mode and drop the candidate in one go, for a device that refuses a plain exit after a failed line (VyOS: "exit discard"). Empty when not needed.</summary>
        public string ExitDiscardCommand = "";
        /// <summary>The commit model: "config" when the save command is a configuration-mode command (VyOS), "exec" when it is given after leaving configuration mode.</summary>
        public string SaveMode = "exec";

        /// <summary>A harmless command a second login runs to prove that the way in still works after a change.</summary>
        public string VerifyCommand = "show clock";

        /// <summary>The command that prints the running configuration.</summary>
        public string ShowConfigCommand = "show running-config";
        /// <summary>
        /// Lines of the configuration listing that change by themselves (timestamps, checksums), one regular
        /// expression: a saved copy leaves them out, so two copies differ only where the configuration did.
        /// </summary>
        public string VolatileConfigPattern = @"^(Building configuration|Current configuration\s*:|! Last configuration change|! NVRAM config last updated|! No configuration change since|ntp clock-period)";
        /// <summary>Parts of a configuration line that are different at every look (re-encrypted passwords), one regular expression; a saved copy shows a placeholder instead. Empty when there are none.</summary>
        public string VolatileValuePattern = "";

        /// <summary>"none" for a driver that only reads: its sessions are read-only and no configuration is ever sent. Empty otherwise.</summary>
        public string ConfigChanges = "";
        /// <summary>Added to the user name at login (RouterOS "+ct": no colors, no terminal detection). Empty otherwise.</summary>
        public string LoginSuffix = "";

        /// <summary>
        /// For a prompt of two lines (LANCOM LCOS: "root@name:/", then "> "): what the upper one looks like.
        /// PromptPattern is then about the lower line only, the upper one is left out of a command's output,
        /// and Prompt gives both. Empty for a prompt of one line.
        /// </summary>
        public string PromptHeaderPattern = "";
        /// <summary>A pager the built-in forms do not cover; the unfinished last line is matched. Empty when not needed.</summary>
        public string ExtraPagerPattern = "";
        /// <summary>What a configuration listing must contain, so that an error text is never kept as a configuration. Empty: not checked.</summary>
        public string ConfigMarkerPattern = "";
        /// <summary>
        /// A command matching GuardedPattern goes out only after the answer to GuardCommand matched GuardPattern
        /// (LCOS LX: old versions restart on readscript). Otherwise it is refused with GuardMessage.
        /// </summary>
        public string GuardedPattern = "";
        public string GuardCommand = "";
        public string GuardPattern = "";
        public string GuardMessage = "";

        public bool IsLookOnly { get { return string.Equals(ConfigChanges, "none", StringComparison.OrdinalIgnoreCase); } }
    }

    public sealed class CommandResult
    {
        public string Command = "";
        public string[] Lines = new string[0];
        public string Prompt = "";
        public bool TimedOut;
        /// <summary>
        /// A message the device printed on its own (a log line) arrived while the command ran, so the
        /// output may have a line cut in two. Harmless for most commands; a configuration copy is
        /// taken again when it happens.
        /// </summary>
        public bool NoiseSeen;
        /// <summary>The first line of output that matched the driver's error pattern.</summary>
        public string Error = "";
        public bool Succeeded { get { return !TimedOut && Error.Length == 0; } }
        public string Text { get { return string.Join("\n", Lines); } }
    }

    public sealed class DeviceSession : IDisposable
    {
        // A pattern from a driver file that backtracks badly must cost a moment, not hang the reader thread.
        private static readonly TimeSpan MatchTimeout = TimeSpan.FromSeconds(1);

        private static bool Hit(Regex rx, string text)
        {
            try { return rx.IsMatch(text); }
            catch (RegexMatchTimeoutException) { return false; }
        }

        private readonly ITerminalBackend _backend;
        private readonly StreamDecoder _decoder;
        private readonly DeviceDriver _driver;
        private readonly Regex _readOnlyAllow, _readOnlyDeny;
        private readonly List<string> _sent = new List<string>();
        private volatile bool _readOnly;
        private readonly Regex _noise, _prompt, _user, _privileged, _config, _pager, _error, _confirm, _yesNo, _passwordPrompt, _userPrompt;
        private readonly Regex _header, _extraPager, _guarded, _guard;
        private bool _guardPassed;
        // ssh's own question for a key file; its path may hold a colon, so it is not the device's password prompt.
        private static readonly Regex _passphrasePrompt = new Regex(@"Enter passphrase for key '[^']*':\s*$", RegexOptions.IgnoreCase, MatchTimeout);
        // A question for a one-time code, which only a person with their token or phone can answer.
        private static readonly Regex _secondFactorPrompt = new Regex(@"(verification code|one[- ]time (password|passcode|code)|passcode|token code|OTP)[^:\r\n]*:\s*$", RegexOptions.IgnoreCase, MatchTimeout);
        /// <summary>The passphrase of the SSH key file, when one is saved.</summary>
        public string KeyPassphrase;

        private readonly object _gate = new object();
        private readonly LineAssembler _assembler = new LineAssembler();
        private readonly List<string> _lines = new List<string>();
        private readonly List<string> _scratch = new List<string>();
        private int _lastDataTick = Environment.TickCount;
        private readonly ManualResetEvent _signal = new ManualResetEvent(false);
        private volatile bool _closed;
        private int _seq;      // counts chunks received, so "something arrived since" can be asked
        private string _closeReason = "";

        public event EventHandler Closed;

        /// <summary>
        /// How long a connection may say nothing before a bare Enter is sent to wake it, and how long
        /// between two of them. A serial console that shows nothing is waiting for a key, so the default
        /// is short. A network device that is slow to show its login prompt is not: an Enter sent at
        /// that moment becomes an empty user name, and the real password then goes to the wrong prompt.
        /// The caller sets longer times for SSH and Telnet.
        /// </summary>
        /// <summary>The height of the screen a pseudo-console draws on, so that its cursor moves between rows
        /// are read as line breaks. 0 (the default) for transports that send real line breaks.</summary>
        public int ScreenRows { get { return _assembler.ScreenRows; } set { _assembler.ScreenRows = value; } }

        public int WakeAfterMs = 400;
        public int WakeEveryMs = 1500;

        public DeviceSession(ITerminalBackend backend, DeviceDriver driver, TerminalEncoding encoding)
        {
            if (backend == null) throw new ArgumentNullException("backend");
            _backend = backend;
            _driver = driver ?? new DeviceDriver();
            _decoder = new StreamDecoder(encoding);

            RegexOptions o = RegexOptions.IgnoreCase | RegexOptions.CultureInvariant;
            _noise = new Regex(_driver.NoisePattern, RegexOptions.None, MatchTimeout);
            _prompt = new Regex(_driver.PromptPattern, o, MatchTimeout);
            _user = new Regex(_driver.UserPromptPattern, o, MatchTimeout);
            _privileged = new Regex(_driver.PrivilegedPromptPattern, o, MatchTimeout);
            _config = new Regex(_driver.ConfigPromptPattern, o, MatchTimeout);
            _pager = new Regex(_driver.PagerPattern, o, MatchTimeout);
            _error = new Regex(_driver.ErrorPattern, RegexOptions.None, MatchTimeout);
            _confirm = new Regex(_driver.ConfirmPattern, o, MatchTimeout);
            _yesNo = new Regex(_driver.YesNoPattern, o, MatchTimeout);
            _passwordPrompt = new Regex(_driver.PasswordPromptPattern, o, MatchTimeout);
            _userPrompt = new Regex(_driver.UserNamePromptPattern, o, MatchTimeout);
            _readOnlyAllow = new Regex(_driver.ReadOnlyPattern, o, MatchTimeout);
            _readOnlyDeny = new Regex(_driver.ReadOnlyDenyPattern, RegexOptions.IgnoreCase, MatchTimeout);
            if (_driver.PromptHeaderPattern.Length > 0) _header = new Regex(_driver.PromptHeaderPattern, o, MatchTimeout);
            if (_driver.ExtraPagerPattern.Length > 0) _extraPager = new Regex(_driver.ExtraPagerPattern, o, MatchTimeout);
            if (_driver.GuardedPattern.Length > 0)
            {
                _guarded = new Regex(_driver.GuardedPattern, o, MatchTimeout);
                _guard = new Regex(_driver.GuardPattern, o, MatchTimeout);
            }

            _readOnly = _driver.IsLookOnly;

            _backend.DataReceived += OnData;
            _backend.Closed += OnClosed;
        }

        public DeviceDriver Driver { get { return _driver; } }
        public bool IsClosed { get { return _closed; } }
        public string CloseReason { get { return _closeReason; } }

        /// <summary>
        /// The prompt the device is at: the line being written when it is one, otherwise
        /// the last real line before any messages the device printed on its own.
        /// </summary>
        private string EffectivePrompt()
        {
            lock (_gate)
            {
                string pending = _assembler.Pending.Trim();
                if (pending.Length > 0 && !Hit(_noise, pending)) return pending;

                for (int i = _lines.Count - 1; i >= 0 && i >= _lines.Count - 12; i--)
                {
                    string line = _lines[i].Trim();
                    if (line.Length == 0 || Hit(_noise, line)) continue;
                    return Hit(_prompt, line) ? line : "";
                }
                return pending;
            }
        }

        /// <summary>
        /// The last line that is not console noise, and where it is: the line being written,
        /// or the newest finished one. A question the device asked can be followed by a log
        /// line it printed on its own, so the question is not always the line under the cursor.
        /// </summary>
        private string LastRealLine(out int index)
        {
            lock (_gate)
            {
                string pending = _assembler.Pending.Trim();
                index = _lines.Count;
                if (pending.Length > 0 && !Hit(_noise, pending)) return pending;
                for (int i = _lines.Count - 1; i >= 0 && i >= _lines.Count - 12; i--)
                {
                    string line = _lines[i].Trim();
                    if (line.Length == 0 || Hit(_noise, line)) continue;
                    index = i;
                    return line;
                }
                index = -1;
                return pending;
            }
        }

        /// <summary>The prompt the device is showing (or last showed), with its upper line when it has two.</summary>
        public string Prompt
        {
            get
            {
                string prompt = EffectivePrompt();
                if (_header == null || prompt.Length == 0) return prompt;
                lock (_gate)
                {
                    for (int i = _lines.Count - 1; i >= 0 && i >= _lines.Count - 4; i--)
                    {
                        string line = _lines[i].Trim();
                        if (line.Length == 0) continue;
                        return Hit(_header, line) ? line + " " + prompt : prompt;
                    }
                }
                return prompt;
            }
        }

        /// <summary>User, Privileged, Config or Unknown, from the prompt.</summary>
        public string Mode
        {
            get
            {
                string p = Prompt;
                if (p.Length == 0) return "Unknown";
                if (Hit(_config, p)) return "Config";
                if (Hit(_privileged, p)) return "Privileged";
                if (Hit(_user, p)) return "User";
                return "Unknown";
            }
        }

        // =====================================================================
        // Wire side
        // =====================================================================

        private void OnData(object sender, DataReceivedEventArgs e)
        {
            int count;
            char[] chars;
            lock (_gate)
            {
                chars = _decoder.Decode(e.Buffer, e.Offset, e.Count, out count);
                if (count > 0)
                {
                    _scratch.Clear();
                    _assembler.Feed(new string(chars, 0, count), _scratch);
                    _lines.AddRange(_scratch);
                    _lastDataTick = Environment.TickCount;
                    _seq++;
                }
            }
            _signal.Set();
        }

        private void OnClosed(object sender, BackendClosedEventArgs e)
        {
            _closed = true;
            _closeReason = e.Reason ?? "";
            _signal.Set();
            EventHandler h = Closed;
            if (h != null) h(this, EventArgs.Empty);
        }

        public void Connect()
        {
            _backend.Connect();
        }

        private void Write(string text)
        {
            byte[] bytes = _decoder.Encode(text);
            _backend.Write(bytes, 0, bytes.Length);
        }

        /// <summary>Send text exactly as given, with no wait.</summary>
        /// <summary>
        /// A read-only session sends only commands that look and never change anything:
        /// the check is here, in the engine, so a script cannot talk its way around it.
        /// It can be turned on, never off again.
        /// </summary>
        public bool ReadOnly { get { return _readOnly; } }
        public void MakeReadOnly() { _readOnly = true; }

        /// <summary>
        /// Whether a command only looks at the device. It must start like a look-only command, hold nothing but
        /// printable ASCII (no control characters that edit the line on the device, no look-alike letters), and
        /// pipe only into the filters that change what is shown (begin, include, exclude, section, count - or an
        /// abbreviation of one). Everything else is refused: IOS accepts abbreviated words, so a list of
        /// forbidden words can always be talked around, while a list of allowed ones cannot.
        /// </summary>
        public bool CommandIsReadOnly(string command)
        {
            if (command == null) return false;
            if (!Hit(_readOnlyAllow, command) || Hit(_readOnlyDeny, command)) return false;
            foreach (char c in command) { if (c < ' ' || c > '~') return false; }

            int bar = command.IndexOf('|');
            if (bar < 0) return true;
            string[] parts = command.Substring(bar).Split('|');
            for (int i = 1; i < parts.Length; i++)
            {
                string text = parts[i].Trim();
                int space = text.IndexOf(' ');
                string word = (space < 0 ? text : text.Substring(0, space)).ToLowerInvariant();
                if (word.Length == 0) return false;
                if (!IsPrefixOf(word, "begin") && !IsPrefixOf(word, "include") && !IsPrefixOf(word, "exclude")
                    && !IsPrefixOf(word, "section") && !IsPrefixOf(word, "count")) return false;
            }
            return true;
        }

        private static bool IsPrefixOf(string word, string full)
        {
            return word.Length <= full.Length && full.StartsWith(word, StringComparison.Ordinal);
        }

        /// <summary>Every command this session sent through Invoke, in order (for an audit log).</summary>
        public string[] SentCommands { get { lock (_sent) { return _sent.ToArray(); } } }

        public void SendRaw(string text)
        {
            if (_readOnly) throw new InvalidOperationException("This session is read-only: raw input is not allowed.");
            Write(text);
        }

        // =====================================================================
        // Waiting
        // =====================================================================

        private int QuietMs { get { lock (_gate) { return unchecked(Environment.TickCount - _lastDataTick); } } }

        private string PendingNow { get { lock (_gate) { return _assembler.Pending; } } }

        private int Seq { get { lock (_gate) { return _seq; } } }

        private bool PendingIsPager { get { lock (_gate) { return _assembler.PendingIsPager || (_extraPager != null && Hit(_extraPager, _assembler.Pending)); } } }

        /// <summary>
        /// Wait until the device is showing a prompt and has gone quiet. Returns false
        /// on timeout or when the session closes.
        /// </summary>
        public bool WaitForPrompt(int timeoutMs)
        {
            return WaitForPromptCore(timeoutMs, false, 0);
        }

        private bool WaitForPromptCore(int timeoutMs, bool autoConfirm, int minSeq)
        {
            return WaitForPromptCore(timeoutMs, autoConfirm, minSeq, "no");
        }

        private bool WaitForPromptCore(int timeoutMs, bool autoConfirm, int minSeq, string yesNoReply)
        {
            int start = Environment.TickCount;
            int lastNudge = start;
            int answeredIndex = -2;             // the line of the question we last answered
            bool nudgedAfterAnswer = false;
            while (unchecked(Environment.TickCount - start) < timeoutMs)
            {
                if (_closed) return false;

                // Right after a command goes out the old prompt is still on the line.
                // Nothing counts until the device has said something new (its echo).
                if (minSeq >= 0 && Seq <= minSeq) { WaitForChange(30); continue; }

                string pending = PendingNow;
                int quiet = QuietMs;

                if (PendingIsPager)
                {
                    if (quiet >= 60) { Write(_driver.PagerKey); WaitForChange(400); }
                    continue;
                }

                int questionIndex = -1;
                string question = "";
                if (autoConfirm) question = LastRealLine(out questionIndex);
                if (autoConfirm && quiet >= 150 && questionIndex != answeredIndex)
                {
                    if (Hit(_confirm, question)) { answeredIndex = questionIndex; Write("\r"); WaitForChange(400); continue; }
                    if (Hit(_yesNo, question)) { answeredIndex = questionIndex; Write(yesNoReply + "\r"); WaitForChange(400); continue; }
                }

                // Some commands (reload in N) answer a confirmation with a banner and do not draw
                // the prompt again. If nothing but console noise has followed the question we
                // answered, the command is over: one bare Enter brings the prompt back.
                if (autoConfirm && answeredIndex != -2 && !nudgedAfterAnswer && quiet >= 1500 && questionIndex == answeredIndex)
                {
                    nudgedAfterAnswer = true;
                    Write("\r");
                    WaitForChange(400);
                    continue;
                }

                // Before a command goes out, a screen left blank by an asynchronous message
                // (a syslog line, a "SHUTDOWN ABORTED" banner) gets a bare Enter to redraw the
                // prompt. Never while a command is running: there a blank line is just a
                // command that has nothing to say yet.
                if (minSeq < 0 && quiet >= 700 && EffectivePrompt().Length == 0 &&
                    unchecked(Environment.TickCount - lastNudge) > 1500)
                {
                    lastNudge = Environment.TickCount;
                    Write("\r");
                    WaitForChange(300);
                    continue;
                }

                // A prompt ends the command only once the device has stopped talking.
                string effective = EffectivePrompt();
                if (quiet >= 120 && effective.Length > 0 && Hit(_prompt, effective)) return true;

                WaitForChange(50);
            }
            return false;
        }

        private void WaitForChange(int ms)
        {
            try
            {
                _signal.Reset();
                _signal.WaitOne(ms);
            }
            catch (ObjectDisposedException) { _closed = true; }
        }

        // =====================================================================
        // Login
        // =====================================================================

        /// <summary>
        /// Get to a usable prompt: answer a user name and password prompt (each at
        /// most once), wake a console that is waiting for a key, and optionally enter
        /// privileged mode. Returns an empty string on success, otherwise why not.
        /// </summary>
        public string Open(string user, string password, string enablePassword, bool enter, int timeoutMs)
        {
            bool sentPassphrase = false;
            int start = Environment.TickCount;
            bool sentUser = false, sentPassword = false, sentEnable = false, enableAsked = false, answeredLeftover = false;
            int secretSeq = -1;                 // what had arrived when a password was last sent
            int secretTick = unchecked(start - 60000);
            int lastWake = unchecked(start - 10000);

            while (unchecked(Environment.TickCount - start) < timeoutMs)
            {
                if (_closed) return "The connection closed" + (_closeReason.Length > 0 ? ": " + _closeReason : ".");

                // A console left in the middle of paged output is waiting for a key.
                if (PendingIsPager && QuietMs >= 100) { Write(_driver.PagerKey); WaitForChange(300); continue; }

                string pending = EffectivePrompt();

                // Only act on what the device has finished saying.
                if (QuietMs < 150) { WaitForChange(60); continue; }

                // A question left unanswered by whoever was here before. "No" is the answer that
                // changes nothing.
                if ((Hit(_yesNo, pending) || Hit(_confirm, pending)) && !answeredLeftover)
                {
                    // For a [confirm] anything but a bare Enter declines, so "n" cancels.
                    answeredLeftover = true;
                    Write(Hit(_yesNo, pending) ? "no\r" : "n\r");
                    WaitForChange(400);
                    continue;
                }

                // ssh asking for the passphrase of the key file, before any login.
                if (!string.IsNullOrEmpty(KeyPassphrase) && !sentPassword && Hit(_passphrasePrompt, pending))
                {
                    if (sentPassphrase && Seq == secretSeq) { WaitForChange(200); continue; }
                    if (sentPassphrase) return "The key passphrase was refused.";
                    sentPassphrase = true; secretSeq = Seq; secretTick = Environment.TickCount; Write(KeyPassphrase + "\r"); WaitForChange(300); continue;
                }

                // A second factor: asked after the password was sent, or with words no password prompt has.
                // Sending the password again would count as a failed attempt at the login server.
                if (!enableAsked && Hit(_secondFactorPrompt, pending) && (sentPassword || !Hit(_passwordPrompt, pending)))
                {
                    if (sentPassword && Seq == secretSeq) { WaitForChange(200); continue; }
                    return "The device asks for a second factor (a one-time code), which a script cannot answer. Open the connection in a tab and log in there.";
                }

                if (Hit(_passwordPrompt, pending))
                {
                    // A password the device has not answered yet is not a refusal. Checking it against a
                    // RADIUS or TACACS+ server can take seconds, and the old prompt stays on the line
                    // meanwhile. Only a prompt that came back after new output counts as "asked again".
                    if ((sentPassword || sentEnable) && Seq == secretSeq) { WaitForChange(200); continue; }

                    if (!sentPassword && !enableAsked)
                    {
                        if (string.IsNullOrEmpty(password)) return "The device asks for a password and none is saved.";
                        sentPassword = true; secretSeq = Seq; secretTick = Environment.TickCount; Write(password + "\r"); WaitForChange(300); continue;
                    }
                    if (enableAsked && !sentEnable)
                    {
                        if (string.IsNullOrEmpty(enablePassword)) return "The device asks for an enable password and none is saved.";
                        sentEnable = true; secretSeq = Seq; secretTick = Environment.TickCount; Write(enablePassword + "\r"); WaitForChange(300); continue;
                    }
                    // Asked again after an answer: it was refused, and is not tried twice.
                    return enableAsked ? "The enable password was refused." : "The password was refused.";
                }

                if (Hit(_userPrompt, pending) && !sentUser && !string.IsNullOrEmpty(user))
                {
                    sentUser = true; Write(user + "\r"); WaitForChange(300); continue;
                }

                if (Hit(_prompt, pending))
                {
                    if (enter && !enableAsked && Hit(_user, pending))
                    {
                        enableAsked = true;
                        Write(_driver.EnableCommand + "\r");
                        WaitForChange(400);
                        continue;
                    }
                    break;
                }

                // Never while a password is being checked: that Enter would be taken as an answer to whatever comes next.
                // A line of console noise alone (a %SYS-5-CONFIG_I that IOS prints after the prompt without redrawing it,
                // seen by a session opened a moment after a change) is no prompt either: it needs the same key.
                if ((pending.Length == 0 || Hit(_noise, pending)) && QuietMs >= WakeAfterMs && unchecked(Environment.TickCount - lastWake) >= WakeEveryMs &&
                    unchecked(Environment.TickCount - secretTick) >= 10000)
                {
                    // A serial console showing nothing is usually waiting for a key. Asked again
                    // every so often: the first key can arrive before the console is listening
                    // (a USB console prints its "media type" message after it is opened), and a
                    // message the device prints by itself does not bring the prompt back.
                    lastWake = Environment.TickCount;
                    Write("\r");
                    WaitForChange(500);
                    continue;
                }

                WaitForChange(60);
            }

            string mode = Mode;
            if (mode == "Unknown") return "No prompt appeared (the last line was: " + Prompt + ").";
            if (enter && mode == "User") return "Could not enter privileged mode.";
            return "";
        }
        // =====================================================================
        // Commands
        // =====================================================================

        /// <summary>Send a command and return what it printed.</summary>
        public CommandResult Invoke(string command, int timeoutMs)
        {
            return Invoke(command, timeoutMs, false);
        }

        public CommandResult Invoke(string command, int timeoutMs, bool autoConfirm)
        {
            return Invoke(command, timeoutMs, autoConfirm, "no");
        }

        /// <summary>
        /// With <paramref name="autoConfirm"/>, a "[confirm]" is answered with Enter and a
        /// "[yes/no]" with <paramref name="yesNoReply"/>.
        /// </summary>
        public CommandResult Invoke(string command, int timeoutMs, bool autoConfirm, string yesNoReply)
        {
            if (command == null) command = "";

            if (_readOnly && !CommandIsReadOnly(command))
            {
                CommandResult refused = new CommandResult();
                refused.Command = command;
                refused.Error = _driver.IsLookOnly
                    ? "% Refused: PSTerm's driver for this kind of device (" + _driver.Name + ") only reads. Make changes in a tab."
                    : "% Refused: this session is read-only and only sends commands that look at the device.";
                lock (_sent) { _sent.Add("(refused) " + command); }
                return refused;
            }
            if (_guarded != null && !_guardPassed && Hit(_guarded, command))
            {
                CommandResult look = Invoke(_driver.GuardCommand, 30000);
                _guardPassed = look.Succeeded && Hit(_guard, look.Text);
                if (!_guardPassed)
                {
                    CommandResult held = new CommandResult();
                    held.Command = command;
                    held.Error = "% Refused: " + _driver.GuardMessage;
                    lock (_sent) { _sent.Add("(refused) " + command); }
                    return held;
                }
            }
            lock (_sent) { _sent.Add(command); }
            int first;

            // Let the device finish whatever it was doing before the command goes in.
            WaitForPromptCore(3000, false, -1);
            int seq;
            lock (_gate) { first = _lines.Count; seq = _seq; }

            Write(command + "\r");
            bool finished = WaitForPromptCore(timeoutMs, autoConfirm, seq, yesNoReply);

            CommandResult result = new CommandResult();
            result.Command = command;
            result.TimedOut = !finished;

            lock (_gate)
            {
                List<string> output = new List<string>();
                for (int i = first; i < _lines.Count; i++) output.Add(_lines[i]);

                // The first line is the prompt with the command echoed after it.
                if (output.Count > 0) output.RemoveAt(0);
                // The upper line of a two-line prompt, and the empty line a device puts before it, end the output.
                if (_header != null)
                {
                    int n = output.Count;
                    while (n > 0 && output[n - 1].Trim().Length == 0) n--;
                    if (n > 0 && Hit(_header, output[n - 1].Trim())) output.RemoveRange(n - 1, output.Count - n + 1);
                }

                result.Lines = output.ToArray();
                result.Prompt = Prompt;
            }

            foreach (string line in result.Lines)
            {
                if (Hit(_noise, line.Trim())) result.NoiseSeen = true;
                if (result.Error.Length == 0 && Hit(_error, line)) result.Error = line.Trim();
            }

            // Output is trimmed of the blank lines a device puts around it.
            int s = 0, e = result.Lines.Length - 1;
            while (s <= e && result.Lines[s].Trim().Length == 0) s++;
            while (e >= s && result.Lines[e].Trim().Length == 0) e--;
            if (s > 0 || e < result.Lines.Length - 1)
            {
                string[] trimmed = new string[Math.Max(0, e - s + 1)];
                Array.Copy(result.Lines, s, trimmed, 0, trimmed.Length);
                result.Lines = trimmed;
            }
            return result;
        }

        /// <summary>Turn the pager off, as the driver says.</summary>
        public void DisablePager()
        {
            if (_driver.DisablePagerCommand.Length > 0) Invoke(_driver.DisablePagerCommand, 5000);
        }

        /// <summary>
        /// Let go of the session without waiting. Whoever is blocked on it is woken at once and
        /// sees it closed; the transport itself is closed on another thread, because closing a
        /// serial port or a pseudo-console can take a long time and must not hold up a window.
        /// </summary>
        public void Abandon()
        {
            _closed = true;
            try { _signal.Set(); } catch (ObjectDisposedException) { }
            ThreadPool.QueueUserWorkItem(delegate { try { Dispose(); } catch (Exception) { } });
        }

        public void Dispose()
        {
            _backend.DataReceived -= OnData;
            _backend.Closed -= OnClosed;
            try { _backend.Dispose(); } catch (Exception) { }
            _signal.Close();
        }
    }
}
