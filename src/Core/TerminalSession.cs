// PSTerm - TerminalSession.cs
// Wires a transport to a terminal: bytes in, decoded and parsed; keys out,
// encoded and written. Logging taps the same path.
//
// This class exists so that no PowerShell code ever sits in the data path.
// Backends raise DataReceived on their own reader thread, and a PowerShell
// script block invoked as a delegate from a native background thread has no
// runspace to run in - it hangs or is dropped. Everything between the wire and
// the screen is therefore C#, and the events PSTerm exposes to the UI layer are
// marshalled onto the UI thread first.
//
// C# 5 only - see Cell.cs for why.

using System;
using System.ComponentModel;
using System.Collections.Generic;
using System.Text;
using System.Threading;
using System.Text.RegularExpressions;
using PSTerm.Automation;
using PSTerm.Backends;
using PSTerm.Io;
using PSTerm.Vt;

namespace PSTerm
{
    /// <summary>Anything that can accept decoded characters. Implemented by the
    /// terminal control, and by a bare emulator for headless use and tests.</summary>
    public interface ITerminalSink
    {
        void Feed(char[] buffer, int offset, int count);
        object SyncRoot { get; }
    }

    /// <summary>A sink backed by an emulator with no UI, for tests and scripted sessions.</summary>
    public sealed class EmulatorSink : ITerminalSink
    {
        private readonly TerminalEmulator _term;
        private readonly object _sync = new object();

        public EmulatorSink(TerminalEmulator term)
        {
            if (term == null) throw new ArgumentNullException("term");
            _term = term;
        }

        public TerminalEmulator Terminal { get { return _term; } }
        public object SyncRoot { get { return _sync; } }

        public void Feed(char[] buffer, int offset, int count)
        {
            lock (_sync) { _term.Write(buffer, offset, count); }
        }
    }

    public class SessionClosedEventArgs : EventArgs
    {
        public readonly string Reason;
        public readonly int? ExitCode;
        public SessionClosedEventArgs(string reason, int? exitCode) { Reason = reason; ExitCode = exitCode; }
    }

    public class SessionMessageEventArgs : EventArgs
    {
        public readonly string Message;
        public SessionMessageEventArgs(string message) { Message = message; }
    }

    public sealed class TerminalSession : IDisposable
    {
        private readonly ITerminalBackend _backend;
        private readonly ITerminalSink _sink;
        private readonly StreamDecoder _decoder;
        private readonly TerminalEmulator _term;

        private SessionLogger _logger;
        private ISynchronizeInvoke _marshal;
        private volatile bool _hasClosed;
        private int? _exitCode;
        private string _closeReason;
        private string _title;
        private readonly ManualResetEvent _closedEvent = new ManualResetEvent(false);
        private int _disposed;
        private int _lastDataTick = Environment.TickCount;
        private int _dataChunks;

        /// <summary>Raised on the UI thread when the session ends.</summary>
        public event EventHandler<SessionClosedEventArgs> SessionClosed;
        /// <summary>Raised on the UI thread when the link comes up. A transport that
        /// connects in the background raises it some time after Connect() returns.</summary>
        public event EventHandler<SessionMessageEventArgs> Connected;
        /// <summary>Raised on the UI thread for progress messages.</summary>
        public event EventHandler<SessionMessageEventArgs> StatusChanged;
        /// <summary>Raised on the UI thread when the host sets the window title.</summary>
        public event EventHandler<SessionMessageEventArgs> TitleChanged;

        public TerminalSession(ITerminalBackend backend, ITerminalSink sink,
                               TerminalEmulator term, StreamDecoder decoder)
        {
            if (backend == null) throw new ArgumentNullException("backend");
            if (sink == null) throw new ArgumentNullException("sink");
            if (term == null) throw new ArgumentNullException("term");

            _backend = backend;
            _sink = sink;
            _term = term;
            _decoder = decoder != null ? decoder : new StreamDecoder(TerminalEncoding.Utf8);

            _backend.DataReceived += OnBackendData;
            _backend.Closed += OnBackendClosed;
            _backend.Status += OnBackendStatus;
            _term.TitleChanged += OnTitle;
        }

        public ITerminalBackend Backend { get { return _backend; } }
        public TerminalEmulator Terminal { get { return _term; } }
        public StreamDecoder Decoder { get { return _decoder; } }
        public bool IsConnected { get { return _backend.IsConnected; } }
        public string Description { get { return _backend.Description; } }

        /// <summary>True once the session has ended.</summary>
        public bool HasClosed { get { return _hasClosed; } }
        /// <summary>Exit code of the hosted process, when there was one.</summary>
        public int? ExitCode { get { return _exitCode; } }
        /// <summary>Why the session ended, or null for a clean close.</summary>
        public string CloseReason { get { return _closeReason; } }
        /// <summary>How many chunks of host output have arrived. Lets a script tell
        /// whether anything has been heard since it last sent something.</summary>
        public int DataChunks { get { return Volatile.Read(ref _dataChunks); } }
        /// <summary>Milliseconds since the host last sent anything.</summary>
        public int IdleMilliseconds { get { return unchecked(Environment.TickCount - _lastDataTick); } }
        /// <summary>The most recent title the host asked for.</summary>
        public string Title { get { return _title; } }

        /// <summary>
        /// The object used to marshal events onto the UI thread. Set this to the
        /// terminal control (or the form) before connecting when there is a UI.
        /// </summary>
        public ISynchronizeInvoke SynchronizingObject
        {
            get { return _marshal; }
            set { _marshal = value; }
        }

        public SessionLogger Logger
        {
            get { return _logger; }
            set
            {
                if (value != null) value.DeviceEncoding = _decoder.Kind;
                _logger = value;
                // One attached to a running session needs the height as much as one given before Connect.
                TellLoggerTheScreenHeight(_term.Rows);
            }
        }

        public void Connect()
        {
            TellLoggerTheScreenHeight(_term.Rows);
            _backend.Connect();
        }

        // A pseudo-console moves to the next line with an absolute cursor position, not a line break; the
        // logger needs the screen height to read that as the line break it is (see LineAssembler).
        private void TellLoggerTheScreenHeight(int rows)
        {
            SessionLogger logger = _logger;
            if (logger != null && _backend is PSTerm.Backends.IScreenAddressedOutput) logger.ScreenRows = rows;
        }

        // =====================================================================
        // Wire -> screen
        // =====================================================================

        private void OnBackendData(object sender, DataReceivedEventArgs e)
        {
            // A chunk that was already on its way when the session was let go of: its screen may be gone.
            if (Volatile.Read(ref _disposed) != 0) return;

            _lastDataTick = Environment.TickCount;
            Interlocked.Increment(ref _dataChunks);

            // During a file transfer the bytes are the file's, not the screen's.
            PSTerm.Transfer.QueueLink transfer = _transferLink;
            if (transfer != null) { transfer.Feed(e.Buffer, e.Offset, e.Count); return; }

            SessionLogger logger = _logger;
            if (logger != null) logger.WriteFromHost(e.Buffer, e.Offset, e.Count);

            int charCount;
            char[] chars = _decoder.Decode(e.Buffer, e.Offset, e.Count, out charCount);
            if (charCount > 0)
            {
                _sink.Feed(chars, 0, charCount);

                StringBuilder capture = _paceCapture;
                if (capture != null)
                {
                    lock (capture)
                    {
                        if (capture.Length > 65536) capture.Remove(0, capture.Length - 32768);
                        capture.Append(chars, 0, charCount);
                    }
                }

                ExpectEngine expect = _expect;
                if (expect != null) expect.Feed(chars, 0, charCount);
            }
        }

        // =====================================================================
        // File transfer
        // =====================================================================

        private volatile PSTerm.Transfer.QueueLink _transferLink;

        /// <summary>True while an XMODEM or YMODEM transfer owns the line.</summary>
        public bool TransferActive { get { return _transferLink != null; } }

        /// <summary>
        /// Take the line for a file transfer: what the device sends no longer reaches the screen, it is
        /// read from the returned link, and what the link writes goes to the device. Typing and pasting
        /// are ignored meanwhile, since a stray key would damage a block. EndTransfer gives the line back.
        /// </summary>
        public PSTerm.Transfer.QueueLink BeginTransfer()
        {
            PSTerm.Transfer.QueueLink link = new PSTerm.Transfer.QueueLink(
                delegate (byte[] data, int offset, int count) { _backend.Write(data, offset, count); });
            lock (_pacingGate)
            {
                if (_transferLink != null) throw new InvalidOperationException("A file transfer is already running on this connection.");
                if (IsPacing) throw new InvalidOperationException("A paste is still being sent to this connection.");
                _transferLink = link;
            }
            return link;
        }

        public void EndTransfer()
        {
            PSTerm.Transfer.QueueLink link = _transferLink;
            _transferLink = null;
            if (link != null) link.Close();
        }

        private readonly object _pacingGate = new object();

        // =====================================================================
        // Paced sending
        // =====================================================================

        private int _pacing;
        private volatile bool _cancelPacing;
        private volatile StringBuilder _paceCapture;   // what the device says while a paste is fed to it

        private sealed class PendingPaste
        {
            public List<string> Lines;
            public bool LastLineEnds;
            public int Block;
        }
        // Pastes made while one is still going out, oldest first. Guarded by _pacingGate, as _pacing is.
        private readonly Queue<PendingPaste> _waiting = new Queue<PendingPaste>();

        /// <summary>True while a pasted block is being fed to the device line by line.</summary>
        public bool IsPacing { get { return Volatile.Read(ref _pacing) != 0; } }

        /// <summary>Raised on the UI thread with a progress or result message.</summary>
        public event EventHandler<SessionMessageEventArgs> PacingMessage;

        /// <summary>Stop a paced paste after the line in flight.</summary>
        public void CancelPaced() { _cancelPacing = true; }

        /// <summary>
        /// Send several lines one at a time, waiting for the device to answer each one
        /// before the next goes out. A serial console has no flow control to speak of:
        /// pasted at full speed, a block of configuration can overrun it and arrive with
        /// characters missing - silently, and in a configuration. Returns at once; the
        /// work runs on a worker thread.
        /// </summary>
        public void SendPaced(string text) { SendPaced(text, 1); }

        /// <summary>
        /// As above, but <paramref name="blockLines"/> lines go out together before the device is
        /// waited for: 1 is line by line, 5 or 10 trade a little safety for speed.
        /// </summary>
        public void SendPaced(string text, int blockLines)
        {
            if (string.IsNullOrEmpty(text)) return;
            if (blockLines < 1) blockLines = 1;

            List<string> lines = new List<string>(text.Replace("\r\n", "\r").Replace("\n", "\r").Split(new char[] { (char)13 }));
            // Ordinal: a culture-sensitive EndsWith("\n") is false for text that ends in "\r\n" under ICU (PowerShell 7).
            bool endsWithBreak = text.EndsWith("\r", StringComparison.Ordinal) || text.EndsWith("\n", StringComparison.Ordinal);
            if (endsWithBreak && lines.Count > 0) lines.RemoveAt(lines.Count - 1);

            // A file transfer owns the line; nothing typed or pasted may reach it.
            if (_transferLink != null) return;

            PendingPaste paste = new PendingPaste();
            paste.Lines = lines;
            paste.LastLineEnds = endsWithBreak;
            paste.Block = blockLines;

            bool queued = false;
            lock (_pacingGate)
            {
                if (IsPacing)
                {
                    // A paste is already running: this one, of one line or many, waits its turn behind it.
                    _waiting.Enqueue(paste);
                    queued = true;
                }
                else if (lines.Count > 1)
                {
                    _cancelPacing = false;
                    Interlocked.Exchange(ref _pacing, 1);
                }
            }
            if (queued) { RaisePacing("This paste goes out after the one being sent."); return; }
            if (lines.Count <= 1)
            {
                Send(text);
                return;
            }
            ThreadPool.QueueUserWorkItem(delegate { RunPaced(paste); });
        }

        private void RunPaced(PendingPaste paste)
        {
            bool textEntry = false, waited = false;
            while (paste != null)
            {
                bool clean;
                string outcome = SendOnePaste(paste, waited, ref textEntry, out clean);
                PendingPaste next = null;
                int dropped = 0;
                lock (_pacingGate)
                {
                    if (clean && !_cancelPacing && !_hasClosed && _waiting.Count > 0) next = _waiting.Dequeue();
                    else
                    {
                        // What was meant to follow would land in a password prompt, a question or the
                        // wrong configuration mode. It is not sent, and said so.
                        foreach (PendingPaste left in _waiting) dropped += left.Lines.Count;
                        _waiting.Clear();
                    }
                    if (next == null) Interlocked.Exchange(ref _pacing, 0);
                }
                if (dropped > 0) outcome += " The paste waiting behind it (" + dropped.ToString() + (dropped == 1 ? " line) was not sent." : " lines) was not sent.");
                RaisePacing(outcome);
                paste = next;
                waited = true;
            }
        }

        // One paste, line by line. Clean: every line went out and the device took them.
        private string SendOnePaste(PendingPaste paste, bool waited, ref bool textEntry, out bool clean)
        {
            List<string> lines = paste.Lines;
            bool lastLineEnds = paste.LastLineEnds;
            int block = paste.Block;
            clean = false;
            int sent = 0;
            bool refused = false;
            string outcome = null;
            StringBuilder capture = new StringBuilder();
            try
            {
                if (waited && !textEntry && !PlainAnswer.IsMatch(lines[0]))
                {
                    string open = QuestionAtCursor();
                    if (open != null) return "The paste that was waiting (" + lines.Count.ToString() + " lines) was not sent: the device asks \"" + Shorten(open) + "\".";
                }
                for (int i = 0; i < lines.Count; i += block)
                {
                    if (_cancelPacing) { outcome = "Paste stopped after " + sent.ToString() + " of " + lines.Count.ToString() + " lines."; break; }
                    if (_hasClosed) { outcome = "The session ended after " + sent.ToString() + " of " + lines.Count.ToString() + " lines."; break; }

                    int end = Math.Min(i + block, lines.Count);
                    bool last = (end == lines.Count);
                    StringBuilder chunk = new StringBuilder();
                    for (int k = i; k < end; k++)
                    {
                        chunk.Append(lines[k]);
                        bool lastOfAll = (k == lines.Count - 1);
                        if (!lastOfAll || lastLineEnds) chunk.Append("\r");
                    }

                    lock (capture) capture.Length = 0;
                    _paceCapture = capture;
                    int seq = Volatile.Read(ref _dataChunks);
                    Send(chunk.ToString());
                    sent = end;

                    if (!last || lastLineEnds) WaitForDevice(seq, textEntry);
                    string said;
                    lock (capture) said = capture.ToString();
                    string progress = sent.ToString() + " of " + lines.Count.ToString();

                    // A refused line changes what the lines after it would apply to (an "interface" that
                    // was not accepted leaves them in the interface before). The echo of a pasted line
                    // that itself holds a % is not taken for one.
                    // While a banner is typed in, nothing the device prints refuses a command.
                    if (!textEntry && IsRefusal(said, chunk.ToString()))
                    {
                        refused = true;
                        if (!last) { outcome = "Paste stopped after " + progress + " lines: the device refused a command. Check it, then paste the rest."; break; }
                    }

                    // While a banner or a certificate is being typed in, nothing at the cursor is a question.
                    if (TextEntryStart.IsMatch(said)) textEntry = true;
                    if (textEntry && AtCommandPrompt()) textEntry = false;

                    // A question would take the next line as its answer. Only a line that can only be
                    // an answer (empty, yes, no, a number) is sent into it.
                    if (!last && !textEntry)
                    {
                        string question = QuestionAtCursor();
                        if (question != null && !PlainAnswer.IsMatch(lines[end]))
                        {
                            outcome = "Paste stopped after " + progress + " lines: the device asks \"" + Shorten(question) + "\". Answer it, then paste the rest.";
                            break;
                        }
                    }
                    if (!last) RaisePacing("Pasting: " + progress + " lines...");
                }
                if (outcome == null)
                {
                    outcome = "Pasted " + lines.Count.ToString() + (lines.Count == 1 ? " line" : " lines") + (refused ? "; the device refused a command." : ".");
                    clean = !refused;
                }
            }
            catch (Exception ex) { outcome = "The paste failed: " + ex.Message; }
            finally { _paceCapture = null; }
            return outcome;
        }

        // Cisco, Arista and (with its %) AOS-CX.
        private static readonly Regex RefusedLine = new Regex(@"% (Invalid input|Incomplete command|Ambiguous command|Invalid command|Command incomplete|Unknown command)", RegexOptions.None, TimeSpan.FromSeconds(1));
        // Other vendors. Each is matched as a whole line in a form that ordinary output does not have.
        private static readonly Regex RefusedOther = new Regex(
            @"^\s*(?:Error:\s*[A-Z][A-Za-z ]{2,40} found at '\^' position\.$" +        // Huawei VRP
            @"|[Cc]ommand parse error before '" +                                      // FortiOS
            @"|Command fail\. Return code -?\d+\s*$" +
            @"|Unknown action \d+\s*$" +
            @"|(?:bad command name|syntax error|expected [a-z ]{3,40})\b[^\r\n]{0,80}\(line \d+ column \d+\)\s*$" +   // MikroTik
            @"|input does not match any value of \S" +
            @"|failure: \S" +
            @"|no such item\b" +
            @"|Invalid input: \S)",                                                    // AOS-CX
            RegexOptions.None, TimeSpan.FromSeconds(1));
        // Junos says it under a line with a caret; without the caret the words are ordinary output.
        private static readonly Regex CaretLine = new Regex(@"^\s*\^\s*$", RegexOptions.None, TimeSpan.FromSeconds(1));
        private static readonly Regex RefusedUnderCaret = new Regex(
            @"^\s*(?:syntax error(?:\.|, expecting [^\r\n]{1,80})|unknown command\.|missing argument\.?|'[^'\r\n]{1,80}' is ambiguous\.)\s*$",
            RegexOptions.None, TimeSpan.FromSeconds(1));
        private static readonly Regex Escapes = new Regex(@"\x1b(?:\[[0-9;?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[()][A-Za-z0-9]|[=>78DEHM])", RegexOptions.None, TimeSpan.FromSeconds(1));

        /// <summary>
        /// True when what the device printed after some lines says that it did not accept one of
        /// them (Cisco, Arista, Junos, MikroTik, Huawei, FortiOS and AOS-CX forms). Text that is
        /// itself among the lines sent is their echo and does not count.
        /// </summary>
        public static bool IsRefusal(string said, string sent)
        {
            if (string.IsNullOrEmpty(said)) return false;
            sent = sent ?? "";
            try
            {
                string plain = Escapes.Replace(said, "");
                if (sent.IndexOf('%') < 0 && RefusedLine.IsMatch(plain)) return true;
                string above = "";
                foreach (string line in plain.Split(new char[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
                {
                    string t = line.Trim();
                    if (t.Length == 0) continue;
                    bool hit = RefusedOther.IsMatch(line) || (CaretLine.IsMatch(above) && RefusedUnderCaret.IsMatch(line));
                    if (hit && sent.IndexOf(t, StringComparison.OrdinalIgnoreCase) < 0) return true;
                    above = line;
                }
                return false;
            }
            catch (RegexMatchTimeoutException) { return false; }
        }

        private static readonly Regex TextEntryStart = new Regex(@"Enter TEXT message|End with the character|End with a blank line|quit.? on a line by itself", RegexOptions.IgnoreCase, TimeSpan.FromSeconds(1));
        private static readonly Regex PlainAnswer = new Regex(@"^\s*(|y|yes|n|no|\d{1,5})\s*$", RegexOptions.IgnoreCase, TimeSpan.FromSeconds(1));

        private static string Shorten(string text)
        {
            text = text.Trim();
            return text.Length > 70 ? "..." + text.Substring(text.Length - 67) : text;
        }

        /// <summary>
        /// Wait for the device to answer the line just sent: some output, then quiet, then
        /// a cursor line that looks like a prompt or a question. A command that takes a while
        /// to finish (generating a key) shows nothing at the cursor until it does, so it is
        /// waited for, up to a limit, rather than answered by the next line piling in.
        /// </summary>
        private void WaitForDevice(int seq, bool textEntry)
        {
            int start = Environment.TickCount;

            // The echo of what was just sent.
            while (Volatile.Read(ref _dataChunks) == seq && unchecked(Environment.TickCount - start) < 4000)
            {
                if (_cancelPacing || _hasClosed) return;
                Thread.Sleep(10);
            }

            while (unchecked(Environment.TickCount - start) < 45000)
            {
                if (_cancelPacing || _hasClosed) return;
                if (IdleMilliseconds >= 200 && IsAtPrompt()) return;
                // Banner and certificate text has no prompt after each line.
                if (textEntry && IdleMilliseconds >= 300) return;
                // A device that has said nothing for a while and whose last real line is a prompt is
                // waiting, even if a message of a kind we do not recognise was printed after it.
                if (IdleMilliseconds >= 2500 && LastRealLineLooksLikePrompt()) return;
                // It has only just asked to be given text.
                if (IdleMilliseconds >= 1000 && _paceCapture != null && SaidTextEntry()) return;
                Thread.Sleep(20);
            }
        }

        private bool SaidTextEntry()
        {
            StringBuilder capture = _paceCapture;
            if (capture == null) return false;
            string said;
            lock (capture) said = capture.ToString();
            return TextEntryStart.IsMatch(said);
        }

        // =====================================================================
        // What the line at the cursor is
        // =====================================================================

        private static readonly Regex CommandPrompt = new Regex(
            @"^(\[[^\]]*\]\s*)?[^\s]{0,80}\s?[>#$%]$" +                                  // Router#, sw(config-if)#, <HUAWEI>, [admin@tik] >, $
            @"|^[\w.\-]+@[\w.\-]+[ :].{0,120}[>#$%]$" +                                  // user@host ~ %, user@host:~/my dir$
            @"|^(PS )?[A-Za-z]:\\.*>$" +                                                 // cmd and PowerShell
            @"|^\[[^\]@\s]{1,64}@[^\]]{1,64}\] (/[^>]{0,100})?>$" +                      // MikroTik in a menu: [admin@tik] /ip address>
            @"|^[\w.\-~]{1,64} \([\w.\-]{1,64}\) [#$]$" +                                // FortiGate in a sub-context: FGT (global) #
            @"|^\([\w.\-]{1,64}\) ?(\([\w.\-/ ]{1,40}\) ?)?[>#]$" +                      // LANCOM LCOS SX: (Routing) (Config) #
            @"|^(HRP_[MSA])?\[(?!confirm\b|yes\b|no\b|y/n\b|edit\b)[~*]?[A-Za-z][\w.\-/]*\]$",   // a Huawei system view
            RegexOptions.IgnoreCase, TimeSpan.FromSeconds(1));
        private static readonly Regex Ruler = new Regex(@"^[#*=\-]{2,}$|\d%$", RegexOptions.None, TimeSpan.FromSeconds(1));
        private static readonly Regex Asks = new Regex(@"[?:]$|(\[confirm\]|\(y/n\)|\[y/n\]|\[yes/no\]|\(yes/no(/\[fingerprint\])?\))$|\s\[[^\]]*\]$", RegexOptions.IgnoreCase, TimeSpan.FromSeconds(1));
        private static readonly Regex PressKey = new Regex(@"press (return|enter|any key)( to (continue|get started|activate|log ?in|begin|connect)\b|[\s.!:]*$)", RegexOptions.IgnoreCase, TimeSpan.FromSeconds(1));

        /// <summary>True for a line that waits for a command: a device's or a shell's prompt, never a login or a question.</summary>
        public static bool IsCommandPromptLine(string line)
        {
            if (line == null) return false;
            string t = line.Trim();
            if (t.Length == 0 || t.Length > 160) return false;
            try { return !Ruler.IsMatch(t) && CommandPrompt.IsMatch(t); }
            catch (RegexMatchTimeoutException) { return false; }
        }

        /// <summary>True for a line that asks for something: a login, a password, a yes or no, a file name.</summary>
        public static bool IsQuestionLine(string line)
        {
            if (line == null) return false;
            string t = line.Trim();
            if (t.Length == 0 || IsCommandPromptLine(t)) return false;
            try { return Asks.IsMatch(t); }
            catch (RegexMatchTimeoutException) { return false; }
        }

        /// <summary>True when the device or shell is waiting for a command, so that a saved line may be typed.</summary>
        public bool AtCommandPrompt() { return IsCommandPromptLine(PromptCandidate()); }

        /// <summary>What the device is asking at the cursor, or null when it asks nothing.</summary>
        public string QuestionAtCursor()
        {
            string line = PromptCandidate();
            return IsQuestionLine(line) ? line : null;
        }

        /// <summary>True when the screen asks for a key to be pressed to go on ("Press RETURN to get started").</summary>
        public bool AsksForReturn()
        {
            string line = LastRealLine();
            try { return line != null && PressKey.IsMatch(line); }
            catch (RegexMatchTimeoutException) { return false; }
        }

        /// <summary>
        /// Whether an SSH session has got past its login. ssh is running from the first moment, so
        /// that says nothing: a command prompt does, and so does a session that has lived half a
        /// minute, has said something and is not waiting for an answer.
        /// </summary>
        public bool LooksLoggedIn(int aliveMs)
        {
            if (_hasClosed || IdleMilliseconds < 300) return false;
            if (AtCommandPrompt()) return true;
            return aliveMs >= 30000 && !ScreenIsEmpty() && QuestionAtCursor() == null;
        }

        /// <summary>True while nothing at all has appeared on the screen.</summary>
        public bool ScreenIsEmpty() { return LastRealLine() == null; }

        private static readonly Regex NoiseLine = new Regex(new DeviceDriver().NoisePattern, RegexOptions.None, TimeSpan.FromSeconds(1));

        private static bool NoiseHit(string text)
        {
            try { return NoiseLine.IsMatch(text); }
            catch (RegexMatchTimeoutException) { return false; }
        }

        /// <summary>
        /// True when the device is waiting at a prompt. A device may print a log message
        /// straight after its prompt without drawing the prompt again, so a cursor sitting
        /// on such a line counts if the last real line above it looks like a prompt.
        /// </summary>
        public bool IsAtPrompt()
        {
            string line = PromptCandidate();
            return line != null && EndsLikePrompt(line);
        }

        /// <summary>The line the device waits on: the cursor's, or the one above its own log messages. Null while it works.</summary>
        private string PromptCandidate()
        {
            lock (_sink.SyncRoot)
            {
                ScreenBuffer screen = _term.Screen;
                int abs = screen.HistoryCount + _term.CursorY;
                bool blankCursor = false, sawMessage = false;
                for (int k = 0; k < 10 && abs - k >= 0; k++)
                {
                    int row = abs - k;
                    if (row >= screen.TotalLines) continue;
                    string line = screen.GetLineText(row).TrimEnd();
                    if (line.Length == 0)
                    {
                        // An empty cursor line is a device still working - unless a log message
                        // was printed there on its own: the device does not always draw the
                        // prompt again after one. An empty line above a message is just spacing.
                        if (k == 0) blankCursor = true;
                        continue;
                    }
                    if (IsMessageRow(screen, row, false)) { sawMessage = true; continue; }
                    if (blankCursor && !sawMessage) return null;
                    return line;
                }
                return null;
            }
        }

        /// <summary>The newest line that is neither empty nor a message beginning with %, or null.</summary>
        private string LastRealLine()
        {
            lock (_sink.SyncRoot)
            {
                ScreenBuffer screen = _term.Screen;
                int abs = screen.HistoryCount + _term.CursorY;
                for (int k = 0; k < 12 && abs - k >= 0; k++)
                {
                    int row = abs - k;
                    if (row >= screen.TotalLines) continue;
                    string line = screen.GetLineText(row).TrimEnd();
                    if (line.Length == 0) continue;
                    if (IsMessageRow(screen, row, true)) continue;
                    return line;
                }
                return null;
            }
        }

        /// <summary>Whether that line ends like a prompt.</summary>
        private bool LastRealLineLooksLikePrompt()
        {
            string line = LastRealLine();
            return line != null && EndsLikePrompt(line);
        }

        private static readonly Regex NetworkPrompt = new Regex(
            @"^(?:[A-Za-z0-9][A-Za-z0-9._-]{0,62}(\((config[^)]*|cfg[^)]*)\))?[#>]" +      // Cisco, Arista, AOS-CX
            @"|[A-Za-z_][\w.\-]{0,31}@[A-Za-z0-9][\w.\-]{0,62}[>#]" +                       // Junos (and VyOS)
            @"|\[[^\]@\s]{1,64}@[^\]]{1,64}\] (?:(?:/[^>]{0,100})?>|<SAFE>)" +              // MikroTik
            @"|(?:HRP_[MSA])?<(?!(?i:br|p|b|i|a|li|ul|tr|td|div|span|html|head|body)>)[A-Za-z0-9][\w.\-]{0,62}>" +      // Huawei user view
            @"|(?:HRP_[MSA])?\[(?!(?i:confirm|yes|no|y|n|ok|done|edit|failed)\])[~*]?[A-Za-z][\w.\-/]{0,80}\]" +        // Huawei system view
            @"|\([A-Za-z0-9][\w.\-]{0,62}\) ?(?:\([\w.\-/ ]{1,40}\) ?)?[>#]" +             // LANCOM LCOS SX
            @"|[A-Za-z0-9][\w.\-~]{0,62}(?: \([\w.\-]{1,64}\))? \#)$",                       // FortiGate
            RegexOptions.None, TimeSpan.FromSeconds(1));
        // LANCOM LCOS draws its prompt on two lines: "root@name:/path", then "> ". A lone ">" is also a shell
        // waiting for the rest of a line, so it counts only under that upper line.
        private static readonly Regex LancomHeader = new Regex(@"^(?:\[Test\])?[\w.\-+]*@[\w.\-+]{0,64}:/[^>#$\s]{0,200}$",
            RegexOptions.None, TimeSpan.FromSeconds(1));

        /// <summary>
        /// True when the cursor is on the prompt of a switch, router or firewall (the forms of
        /// Cisco, Arista, AOS-CX, Junos, MikroTik, Huawei, FortiGate and LANCOM). Such a device prints log
        /// messages of its own into whatever is being typed, so a pasted block is better fed to it
        /// a line at a time. A shell prompt (user@host:~$) does not look like this.
        /// </summary>
        public bool LooksLikeNetworkDevice()
        {
            lock (_sink.SyncRoot)
            {
                ScreenBuffer screen = _term.Screen;
                int abs = screen.HistoryCount + _term.CursorY;
                for (int k = 0; k < 12 && abs - k >= 0; k++)
                {
                    int row = abs - k;
                    if (row >= screen.TotalLines) continue;
                    string line = screen.GetLineText(row).Trim();
                    if (line.Length == 0) continue;
                    if (IsMessageRow(screen, row, true)) continue;
                    try
                    {
                        if (line != ">") return NetworkPrompt.IsMatch(line);
                        return row > 0 && LancomHeader.IsMatch(screen.GetLineText(row - 1).Trim());
                    }
                    catch (RegexMatchTimeoutException) { return false; }
                }
                return false;
            }
        }

        /// <summary>
        /// True when this screen row is part of a log message: the row the message starts on looks like
        /// one. A long message wraps onto further rows, and those rows begin with whatever text was
        /// left over ("ssword. However, ..."), so the row is followed back to where its line began.
        /// </summary>
        private static bool IsMessageRow(ScreenBuffer screen, int row, bool broad)
        {
            int start = row;
            while (start > 0 && screen.GetAbsolute(start - 1).Wrapped) start--;
            string t = screen.GetLineText(start).TrimStart();
            if (NoiseHit(t)) return true;
            return broad && (t.StartsWith("%", StringComparison.Ordinal) || t.StartsWith("*", StringComparison.Ordinal));
        }

        private static bool EndsLikePrompt(string line)
        {
            char c = line[line.Length - 1];
            // > # ] : ? ) $
            return c == (char)62 || c == (char)35 || c == (char)93 || c == (char)58 || c == (char)63 || c == (char)41 || c == (char)36;
        }

        private void RaisePacing(string message)
        {
            RaiseOnUi(new Action(delegate
            {
                EventHandler<SessionMessageEventArgs> h = PacingMessage;
                if (h != null) h(this, new SessionMessageEventArgs(message));
            }));
        }

        // =====================================================================
        // Prompt automation
        // =====================================================================

        private ExpectEngine _expect;

        /// <summary>Raised on the UI thread when a rule added with notify set matches.
        /// The message is the rule's name.</summary>
        public event EventHandler<SessionMessageEventArgs> RuleMatched;

        /// <summary>The prompt-answering engine, created on first use.</summary>
        public ExpectEngine Expect
        {
            get
            {
                if (_expect == null) _expect = new ExpectEngine(Send);
                return _expect;
            }
        }

        /// <summary>
        /// Answer a prompt. <paramref name="pattern"/> is a regular expression matched
        /// against the line the host is waiting on; <paramref name="reply"/> is sent
        /// after <paramref name="delayMs"/>. Written for PowerShell callers, which
        /// cannot construct a rule with a callback of their own.
        /// </summary>
        public void AddRule(string name, string pattern, string reply, int delayMs, bool once,
                            bool armed, int expireAfterMs, string[] arms, bool notify)
        {
            ExpectRule rule = new ExpectRule();
            rule.Name = name;
            rule.Pattern = new Regex(pattern, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1));
            rule.Reply = reply;
            rule.DelayMs = delayMs;
            rule.Once = once;
            rule.Armed = armed;
            rule.ExpireAfterMs = expireAfterMs;
            rule.Arms = arms ?? new string[0];

            if (notify)
            {
                rule.OnMatch = delegate(ExpectRule r, string line)
                {
                    string ruleName = r.Name;
                    RaiseOnUi(new Action(delegate
                    {
                        EventHandler<SessionMessageEventArgs> h = RuleMatched;
                        if (h != null) h(this, new SessionMessageEventArgs(ruleName));
                    }));
                };
            }

            Expect.Add(rule);
        }

        // =====================================================================
        // Keyboard -> wire
        // =====================================================================

        /// <summary>Send text to the host. Used by the control's Input event and by
        /// scripted input such as a profile's login sequence.</summary>
        public void Send(string text)
        {
            if (string.IsNullOrEmpty(text)) return;
            byte[] bytes = _decoder.Encode(text);
            SendBytes(bytes, 0, bytes.Length);
        }

        public void SendBytes(byte[] data, int offset, int count)
        {
            if (data == null || count <= 0) return;
            if (_transferLink != null) return;

            SessionLogger logger = _logger;
            if (logger != null) logger.WriteFromUser(data, offset, count);

            if (Array.IndexOf(data, (byte)13, offset, count) >= 0) _term.NoteCommandSent(DateTime.Now);

            _backend.Write(data, offset, count);
        }

        public void Resize(int cols, int rows)
        {
            TellLoggerTheScreenHeight(rows);
            _backend.Resize(cols, rows);
        }

        // =====================================================================
        // Lifecycle
        // =====================================================================

        private void OnBackendStatus(object sender, BackendStatusEventArgs e)
        {
            bool connected = e.Connected;
            RaiseOnUi(new Action(delegate
            {
                EventHandler<SessionMessageEventArgs> h = StatusChanged;
                if (h != null) h(this, new SessionMessageEventArgs(e.Message));

                if (connected)
                {
                    EventHandler<SessionMessageEventArgs> up = Connected;
                    if (up != null) up(this, new SessionMessageEventArgs(e.Message));
                }
            }));
        }

        private void OnTitle(string title)
        {
            _title = title;
            RaiseOnUi(new Action(delegate
            {
                EventHandler<SessionMessageEventArgs> h = TitleChanged;
                if (h != null) h(this, new SessionMessageEventArgs(title));
            }));
        }

        private void OnBackendClosed(object sender, BackendClosedEventArgs e)
        {
            PSTerm.Transfer.QueueLink transfer = _transferLink;
            if (transfer != null) transfer.Close();
            SessionLogger logger = _logger;
            if (logger != null) logger.Close();

            // Record the outcome before signalling, so anything woken by
            // WaitForClose can read it immediately rather than racing the event.
            _exitCode = e.ExitCode;
            _closeReason = e.Reason;
            _hasClosed = true;

            _closedEvent.Set();

            RaiseOnUi(new Action(delegate
            {
                EventHandler<SessionClosedEventArgs> h = SessionClosed;
                if (h != null) h(this, new SessionClosedEventArgs(e.Reason, e.ExitCode));
            }));
        }

        /// <summary>
        /// Invoke on the UI thread when there is one. Handlers written in PowerShell
        /// can only run there, so this must not be bypassed.
        /// </summary>
        private void RaiseOnUi(Action action)
        {
            ISynchronizeInvoke target = _marshal;
            if (target != null && target.InvokeRequired)
            {
                try { target.BeginInvoke(action, null); return; }
                catch (ObjectDisposedException) { return; }
                catch (InvalidOperationException) { return; }
            }
            try { action.DynamicInvoke(null); }
            catch (Exception) { }
        }

        /// <summary>Block until the session closes. Returns false on timeout.</summary>
        public bool WaitForClose(int millisecondsTimeout)
        {
            return _closedEvent.WaitOne(millisecondsTimeout);
        }

        public void Disconnect()
        {
            try { _backend.Disconnect(); }
            catch (Exception) { }
        }

        private static int _teardowns;

        public void Dispose()
        {
            if (Detach()) Release();
        }

        /// <summary>
        /// Dispose without making the caller wait: the session is cut off from the screen at once and the
        /// transport is closed on a worker thread. Closing one can take seconds (a pseudo-console that
        /// waits for its client, a USB serial driver, a reader thread to finish), and a window that does
        /// that itself stands still meanwhile.
        /// </summary>
        public void DisposeInBackground()
        {
            if (!Detach()) return;
            Interlocked.Increment(ref _teardowns);
            Thread t = new Thread(delegate()
            {
                try { Release(); }
                catch (Exception) { }
                finally { Interlocked.Decrement(ref _teardowns); }
            });
            t.IsBackground = true;
            t.Name = "PSTerm session teardown";
            t.Start();
        }

        /// <summary>Wait for the sessions closed with DisposeInBackground, so a program that is ending does
        /// not cut one off half way (a log still being written, an ssh not yet ended). False on timeout.</summary>
        public static bool WaitForTeardowns(int millisecondsTimeout)
        {
            int start = Environment.TickCount;
            while (Volatile.Read(ref _teardowns) > 0)
            {
                if (unchecked(Environment.TickCount - start) >= millisecondsTimeout) return false;
                Thread.Sleep(20);
            }
            return true;
        }

        private bool Detach()
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0) return false;

            _cancelPacing = true;
            _backend.DataReceived -= OnBackendData;
            _backend.Closed -= OnBackendClosed;
            _backend.Status -= OnBackendStatus;
            _term.TitleChanged -= OnTitle;
            // A transfer still running ends now: its backend is about to go, and the closed event that would
            // have ended it is no longer heard. Without this it waited out its timeout on a dead line.
            PSTerm.Transfer.QueueLink transfer = _transferLink;
            if (transfer != null) transfer.Close();
            return true;
        }

        private void Release()
        {
            try { _backend.Dispose(); }
            catch (Exception) { }

            SessionLogger logger = _logger;
            if (logger != null) { logger.Close(); _logger = null; }

            _closedEvent.Close();
        }
    }
}
