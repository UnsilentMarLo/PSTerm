// PSTerm - ScpUpload.cs
// Runs the Windows scp.exe in a pseudo-console to copy one file to a device, answering
// its password question the way a tab answers ssh's. scp only asks a terminal, so it
// cannot be given the password any other way without writing it somewhere.
//
// C# 5 only - see Cell.cs for why.

using System;
using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;
using PSTerm.Backends;
using PSTerm.Vt;

namespace PSTerm.Automation
{
    public sealed class ScpUpload : IDisposable
    {
        private static readonly Regex PasswordAsk = new Regex(@"password[^:]*:\s*$", RegexOptions.IgnoreCase);
        private static readonly Regex PassphraseAsk = new Regex(@"passphrase for key [^:]*:\s*$", RegexOptions.IgnoreCase);
        private static readonly Regex PercentDone = new Regex(@"\s(\d{1,3})%\s");

        private readonly ConPtyBackend _backend;
        private readonly TerminalEmulator _term = new TerminalEmulator(250, 50, 200);
        private readonly Decoder _decoder = Encoding.UTF8.GetDecoder();
        private readonly object _sync = new object();
        private readonly string _password, _passphrase, _onlyHost;
        private bool _sentPassword, _sentPassphrase;
        private volatile bool _done;
        private int _exitCode = -1;
        private int _percent = -1;
        private string _problem = "";

        /// <param name="onlyHost">With a jump host set: the device's host name. The password is then given
        /// only to a question that names it. Empty without one.</param>
        public ScpUpload(string commandLine, string password, string passphrase, string onlyHost)
        {
            _onlyHost = onlyHost ?? "";
            _backend = new ConPtyBackend(commandLine, null, "scp");
            _backend.SetInitialSize(250, 50);
            _password = password;
            _passphrase = passphrase;
        }

        public bool Done { get { return _done; } }
        public int ExitCode { get { return _exitCode; } }
        /// <summary>How far the copy is, or -1 while scp has not said.</summary>
        public int Percent { get { return _percent; } }
        /// <summary>Why it was stopped, or empty.</summary>
        public string Problem { get { return _problem; } }

        /// <summary>What scp printed: the reason, when it failed.</summary>
        public string Output
        {
            get
            {
                lock (_sync)
                {
                    StringBuilder all = new StringBuilder();
                    ScreenBuffer screen = _term.Screen;
                    for (int i = 0; i < screen.TotalLines; i++)
                    {
                        string line = screen.GetLineText(i).Trim();
                        if (line.Length > 0 && !PasswordAsk.IsMatch(line)) all.AppendLine(line);
                    }
                    return all.ToString().Trim();
                }
            }
        }

        public void Start()
        {
            _backend.DataReceived += OnData;
            _backend.Closed += delegate(object sender, BackendClosedEventArgs e)
            {
                _exitCode = e.ExitCode.HasValue ? e.ExitCode.Value : -1;
                _done = true;
            };
            _backend.Connect();
        }

        public void Cancel()
        {
            if (_done) return;
            if (_problem.Length == 0) _problem = "Cancelled.";
            _backend.Disconnect();
            _done = true;
        }

        private void OnData(object sender, DataReceivedEventArgs e)
        {
            string answer = null, stop = null;
            lock (_sync)
            {
                char[] chars = new char[e.Count + 4];
                int count = _decoder.GetChars(e.Buffer, e.Offset, e.Count, chars, 0);
                _term.Write(new string(chars, 0, count));

                ScreenBuffer screen = _term.Screen;
                int asked = 0;
                for (int i = 0; i < screen.TotalLines; i++)
                {
                    string line = screen.GetLineText(i).TrimEnd();
                    if (line.Length == 0) continue;
                    if (PasswordAsk.IsMatch(line)) asked++;
                    Match percent = PercentDone.Match(line);
                    if (percent.Success) _percent = Math.Min(100, int.Parse(percent.Groups[1].Value, CultureInfo.InvariantCulture));
                }

                string last = screen.GetLineText(screen.HistoryCount + _term.CursorY).TrimEnd();
                if (PassphraseAsk.IsMatch(last))
                {
                    if (!_sentPassphrase && !string.IsNullOrEmpty(_passphrase)) { _sentPassphrase = true; answer = _passphrase; }
                    else if (!_sentPassphrase) stop = "The key file has a passphrase that is not saved with the connection.";
                }
                else if (PasswordAsk.IsMatch(last))
                {
                    if (!_sentPassword && _onlyHost.Length > 0 && last.IndexOf("@" + _onlyHost, StringComparison.OrdinalIgnoreCase) < 0)
                        stop = "Something other than the device asks for a password (the jump host?). The device's password was not sent; set up a key for the jump host first.";
                    else if (!_sentPassword && !string.IsNullOrEmpty(_password)) { _sentPassword = true; answer = _password; }
                    else if (!_sentPassword) stop = "The device asks for a password and none is saved.";
                }
                if (_sentPassword && asked > 1) stop = "The device did not take the password.";
                if (last.IndexOf("(yes/no", StringComparison.OrdinalIgnoreCase) >= 0)
                    stop = "The device's host key is not trusted yet. Connect to it in a tab and accept the key first.";
            }

            if (stop != null)
            {
                if (_problem.Length == 0) _problem = stop;
                // Not from this thread: closing waits for it.
                System.Threading.ThreadPool.QueueUserWorkItem(delegate { Cancel(); });
            }
            else if (answer != null)
            {
                byte[] bytes = Encoding.UTF8.GetBytes(answer + "\r");
                _backend.Write(bytes, 0, bytes.Length);
            }
        }

        public void Dispose()
        {
            Cancel();
            _backend.Dispose();
        }
    }
}
