// PSTerm - SerialBackend.cs
// Serial port transport.
//
// v1 used SerialPort's DataReceived event via Register-ObjectEvent and wrote to
// the console from the event handler. That put a PowerShell runspace in the hot
// path and interleaved badly with the input loop. This uses a dedicated reader
// thread and hands raw bytes to the session, which decodes them.
//
// Also adds what console work actually needs and v1 did not have: a working
// handshake and DTR/RTS setting (RTSEnable was in the profile but never read),
// a break signal, and recovery when a USB serial adapter is unplugged and
// plugged back in mid-session.
//
// C# 5 only - see Cell.cs for why.

using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Ports;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

namespace PSTerm.Backends
{
    public sealed class SerialSettings
    {
        public string PortName = "COM1";
        public int BaudRate = 9600;
        public int DataBits = 8;
        public Parity Parity = Parity.None;
        public StopBits StopBits = StopBits.One;
        public Handshake Handshake = Handshake.None;

        /// <summary>Assert DTR. Many USB console adapters need this to transmit.</summary>
        public bool DtrEnable = true;
        /// <summary>Assert RTS. Required by some devices even without RTS/CTS flow control.</summary>
        public bool RtsEnable = true;

        /// <summary>Reopen the port automatically if the adapter disappears and returns.</summary>
        public bool ReconnectOnDisconnect = true;
        public int ReconnectIntervalMs = 1000;
        /// <summary>For "first available port": if the adapter comes back under another name (another
        /// USB socket), carry on with the port that appeared.</summary>
        public bool FollowNewPort = false;

        public string Describe()
        {
            string parity;
            switch (Parity)
            {
                case Parity.Even: parity = "E"; break;
                case Parity.Odd: parity = "O"; break;
                case Parity.Mark: parity = "M"; break;
                case Parity.Space: parity = "S"; break;
                default: parity = "N"; break;
            }
            string stop;
            switch (StopBits)
            {
                case StopBits.Two: stop = "2"; break;
                case StopBits.OnePointFive: stop = "1.5"; break;
                default: stop = "1"; break;
            }
            return PortName + " " + BaudRate.ToString() + " " +
                   DataBits.ToString() + parity + stop;
        }
    }

    /// <summary>A port that could not be opened. The message says why; what .NET said is in Cause.</summary>
    public sealed class SerialOpenException : IOException
    {
        // Not an inner exception: whoever shows the base message of an exception is to get the plain one.
        public readonly Exception Cause;

        public SerialOpenException(string message, Exception cause) : base(message) { Cause = cause; }
    }

    public sealed class SerialBackend : ITerminalBackend, ILineSpeed
    {
        private readonly SerialSettings _settings;
        private SerialPort _port;
        private Thread _readerThread;
        private volatile bool _closing;
        private int _closeRaised;
        private volatile bool _portOpen;
        private int _lineErrors;

        public event EventHandler<DataReceivedEventArgs> DataReceived;
        public event EventHandler<BackendClosedEventArgs> Closed;
        public event EventHandler<BackendStatusEventArgs> Status;

        public SerialBackend(SerialSettings settings)
        {
            if (settings == null) throw new ArgumentNullException("settings");
            _settings = settings;
        }

        public bool IsConnected { get { return _portOpen && !_closing; } }
        public string Description { get { return _settings.Describe(); } }
        public SerialSettings Settings { get { return _settings; } }
        public int BaudRate { get { return _settings.BaudRate; } }
        /// <summary>Framing, parity and overrun errors the driver has reported.</summary>
        public int LineErrors { get { return Volatile.Read(ref _lineErrors); } }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern uint QueryDosDevice(string deviceName, StringBuilder targetPath, uint maxChars);

        /// <summary>Port names currently present, newest adapters included. Windows lists
        /// a port in the registry for as long as some drivers keep it there, which is
        /// past the cable being pulled, and a replugged adapter can be listed twice.
        /// The list is cleaned of both.</summary>
        public static string[] GetPortNames()
        {
            string[] names;
            try { names = SerialPort.GetPortNames(); }
            catch (Exception) { return new string[0]; }
            return Normalize(names, PortExists);
        }

        /// <summary>Each name once (any case), and only those the system still has a
        /// device for. Order is kept.</summary>
        public static string[] Normalize(string[] names, Predicate<string> exists)
        {
            List<string> result = new List<string>();
            HashSet<string> seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            if (names == null) return result.ToArray();
            foreach (string raw in names)
            {
                string name = raw == null ? "" : raw.Trim();
                if (name.Length == 0 || !seen.Add(name)) continue;
                bool present = true;
                try { present = exists == null || exists(name); }
                catch (Exception) { present = true; }
                if (present) result.Add(name);
            }
            return result.ToArray();
        }

        /// <summary>Is there still a device behind COMn? The name of a port that was
        /// unplugged is removed from the system's device names even where the registry
        /// entry stays. Asking for the name opens nothing, so a Bluetooth port is not
        /// made to connect. Any answer but "not found" counts as present.</summary>
        private static bool PortExists(string name)
        {
            try
            {
                StringBuilder target = new StringBuilder(260);
                if (QueryDosDevice(name, target, (uint)target.Capacity) != 0) return true;
                int error = Marshal.GetLastWin32Error();
                return error != 2 && error != 3;
            }
            catch (Exception) { return true; }
        }

        public void Connect()
        {
            if (_port != null) return;

            OpenPort();

            _readerThread = new Thread(ReadLoop);
            _readerThread.IsBackground = true;
            _readerThread.Name = "PSTerm serial reader";
            _readerThread.Start();
        }

        /// <summary>
        /// Why a port could not be opened, in one plain sentence or two. The messages of .NET come in the
        /// language of Windows and speak of files and paths; these say what to do about it.
        /// </summary>
        /// <param name="present">The ports Windows lists now, or null when that is not known.</param>
        public static string DescribeOpenFailure(string portName, Exception error, string[] present)
        {
            string name = portName == null ? "" : portName.Trim();
            if (name.Length == 0) return "No serial port is set for this connection.";

            // The Windows error number, where the exception carries one (an HRESULT of the Win32 facility).
            int code = 0;
            if (error != null && ((uint)error.HResult & 0xFFFF0000u) == 0x80070000u) code = error.HResult & 0xFFFF;

            if (error is UnauthorizedAccessException || code == 5)
                return "Access to " + name + " was denied. Another program is probably using the port.";
            if (code == 32 || code == 170) return name + " is in use by another program.";
            if (error is ArgumentOutOfRangeException || code == 87)
                return name + " does not accept these settings (speed, data bits, parity or stop bits).";
            if (error is ArgumentException) return name + " is not the name of a serial port.";

            bool listed = present == null ||
                Array.Exists(present, delegate(string p) { return string.Equals(p, name, StringComparison.OrdinalIgnoreCase); });
            if (!listed || error is FileNotFoundException || code == 2 || code == 3)
                return "The port " + name + " does not exist on this computer.";

            return name + " could not be opened. Check the adapter and its driver, then try again." +
                   (code == 0 ? "" : " (Windows error " + code.ToString() + ")");
        }

        private SerialOpenException OpenFailure(Exception error)
        {
            return new SerialOpenException(DescribeOpenFailure(_settings.PortName, error, GetPortNames()), error);
        }

        private void OpenPort()
        {
            SerialPort port = null;
            try
            {
                port = new SerialPort(
                    _settings.PortName, _settings.BaudRate, _settings.Parity,
                    _settings.DataBits, _settings.StopBits);

                port.Handshake = _settings.Handshake;
                port.DtrEnable = _settings.DtrEnable;
                port.RtsEnable = _settings.RtsEnable;

                // A read timeout is what lets the reader thread notice _closing and a
                // vanished adapter instead of blocking forever.
                port.ReadTimeout = 250;
                port.WriteTimeout = 2000;
                port.ReadBufferSize = 16384;
                port.ErrorReceived += OnPortError;

                // A port that was closed a moment ago can still be held by the driver ("access
                // denied") while the last blocking read unwinds. Reconnecting right away is
                // routine, so give it a couple of seconds before reporting the failure.
                for (int attempt = 0; ; attempt++)
                {
                    if (_closing) { port.Dispose(); return; }
                    try { port.Open(); break; }
                    catch (UnauthorizedAccessException)
                    {
                        if (attempt >= 20) throw;
                        Thread.Sleep(100);
                    }
                }
            }
            catch (Exception error)
            {
                if (port != null) port.Dispose();
                throw OpenFailure(error);
            }

            // Disconnect may have run while the port was being opened: closing it now is the only way it is
            // ever closed (the caller has already let go of the reader thread).
            if (_closing)
            {
                try { port.Close(); } catch (Exception) { }
                try { port.Dispose(); } catch (Exception) { }
                return;
            }

            _port = port;
            _portOpen = true;
            RaiseConnected("Connected to " + _settings.Describe());
        }

        private void OnPortError(object sender, SerialErrorReceivedEventArgs e)
        {
            // Not TXFull: that is about sending, not about what arrives.
            if (e.EventType != SerialError.TXFull) Interlocked.Increment(ref _lineErrors);
        }

        private void ReadLoop()
        {
            byte[] buffer = new byte[4096];

            while (!_closing)
            {
                try
                {
                    SerialPort port = _port;
                    if (port == null) throw new IOException("The serial port is closed.");
                    int read = port.Read(buffer, 0, buffer.Length);
                    if (read > 0)
                    {
                        EventHandler<DataReceivedEventArgs> handler = DataReceived;
                        // A fault in whatever consumes the data (screen, logger, rules) is not a lost cable:
                        // it must not make the port close and reopen.
                        try { if (handler != null) handler(this, new DataReceivedEventArgs(buffer, 0, read)); }
                        catch (Exception) { }
                    }
                }
                catch (TimeoutException)
                {
                    // Normal: the line was simply idle.
                }
                catch (Exception ex)
                {
                    if (_closing) break;

                    // The adapter was unplugged, or the driver faulted. Unplugging a
                    // USB console cable mid-session is routine in the field, so the
                    // session waits for it to come back rather than dying.
                    _portOpen = false;
                    ClosePortQuietly();

                    if (!_settings.ReconnectOnDisconnect)
                    {
                        RaiseClosed("The serial port was disconnected: " + ex.Message, null);
                        return;
                    }

                    RaiseStatus("Lost " + _settings.PortName + "; waiting for it to return...");
                    if (!WaitForPortAndReopen()) return;
                }
            }

            RaiseClosed(null, null);
        }

        /// <summary>
        /// The port to reopen after a loss: the same one when it is back, otherwise - only when following new
        /// ports - one that was not there when the cable was lost. Null while there is nothing to open.
        /// </summary>
        public static string ChooseReturningPort(string wanted, string[] present, ICollection<string> before, bool followNew)
        {
            if (present == null) return null;
            foreach (string name in present)
                if (string.Equals(name, wanted, StringComparison.OrdinalIgnoreCase)) return name;
            if (!followNew || before == null) return null;
            foreach (string name in present)
                if (!before.Contains(name)) return name;
            return null;
        }

        private bool WaitForPortAndReopen()
        {
            HashSet<string> before = new HashSet<string>(GetPortNames(), StringComparer.OrdinalIgnoreCase);
            before.Add(_settings.PortName);
            while (!_closing)
            {
                Thread.Sleep(_settings.ReconnectIntervalMs);
                if (_closing) return false;

                string[] present = GetPortNames();
                string next = ChooseReturningPort(_settings.PortName, present, before, _settings.FollowNewPort);
                // A port that went away and came back counts as new from then on.
                before.IntersectWith(present);
                before.Add(_settings.PortName);
                if (next == null) continue;
                _settings.PortName = next;

                try
                {
                    OpenPort();
                    if (_closing) return false;
                    RaiseConnected("Reconnected to " + _settings.PortName);
                    return true;
                }
                catch (Exception)
                {
                    // The device node is back but not ready yet; keep waiting.
                }
            }
            return false;
        }

        public void Write(byte[] data, int offset, int count)
        {
            // Take the port once: the reader thread nulls _port when the adapter
            // vanishes, and that can happen between the check and the write.
            SerialPort port = _port;
            if (!_portOpen || _closing || count <= 0 || port == null) return;
            try
            {
                port.Write(data, offset, count);
            }
            catch (TimeoutException)
            {
                // A full hardware buffer with flow control asserted. Dropping the
                // keystroke is better than blocking the UI thread.
                RaiseStatus("Write timed out; the device is not accepting data (check flow control).");
            }
            catch (InvalidOperationException) { }
            catch (UnauthorizedAccessException)
            {
                // Windows reports a yanked USB adapter this way. The reader thread
                // notices the same fault and handles the recovery.
            }
            catch (IOException ex)
            {
                RaiseStatus("Write failed: " + ex.Message);
            }
        }

        /// <summary>
        /// Send a serial break. Some equipment uses it to interrupt a boot sequence
        /// or drop to a ROM monitor, and there is no other way to produce it.
        /// </summary>
        public void SendBreak(int milliseconds)
        {
            SerialPort port = _port;
            if (!_portOpen || port == null) return;
            try
            {
                port.BreakState = true;
                Thread.Sleep(milliseconds > 0 ? milliseconds : 250);
                port.BreakState = false;
            }
            catch (InvalidOperationException) { }
            catch (UnauthorizedAccessException) { }
            catch (IOException) { }
        }

        /// <summary>
        /// SendBreak on a worker thread. The break is held for its full duration and
        /// the driver call can stall on a USB adapter, so calling it from a click
        /// handler froze the window. Returns at once.
        /// </summary>
        public void SendBreakAsync(int milliseconds)
        {
            ThreadPool.QueueUserWorkItem(delegate { SendBreak(milliseconds); });
        }

        /// <summary>Change the speed of the open line. False when the driver does not take it.</summary>
        public bool SetBaudRate(int baudRate)
        {
            if (baudRate <= 0) return false;
            SerialPort port = _port;
            if (_portOpen && port != null)
            {
                try { port.BaudRate = baudRate; }
                catch (ArgumentException) { return false; }
                catch (InvalidOperationException) { return false; }
                catch (UnauthorizedAccessException) { return false; }
                catch (IOException) { return false; }
            }
            // Also what a replugged adapter is opened with.
            _settings.BaudRate = baudRate;
            return true;
        }

        /// <summary>Raise or drop DTR.</summary>
        public bool SetDtr(bool on)
        {
            SerialPort port = _port;
            if (_portOpen && port != null)
            {
                try { port.DtrEnable = on; }
                catch (InvalidOperationException) { return false; }
                catch (UnauthorizedAccessException) { return false; }
                catch (IOException) { return false; }
            }
            _settings.DtrEnable = on;
            return true;
        }

        /// <summary>Raise or drop RTS. False with RTS/CTS flow control, where the driver runs the line.</summary>
        public bool SetRts(bool on)
        {
            if (_settings.Handshake == Handshake.RequestToSend || _settings.Handshake == Handshake.RequestToSendXOnXOff) return false;
            SerialPort port = _port;
            if (_portOpen && port != null)
            {
                try { port.RtsEnable = on; }
                catch (InvalidOperationException) { return false; }
                catch (UnauthorizedAccessException) { return false; }
                catch (IOException) { return false; }
            }
            _settings.RtsEnable = on;
            return true;
        }

        /// <summary>Current modem status lines, for a status bar.</summary>
        public bool TryGetSignals(out bool cts, out bool dsr, out bool cd)
        {
            cts = dsr = cd = false;
            SerialPort port = _port;
            if (!_portOpen || port == null) return false;
            try
            {
                cts = port.CtsHolding;
                dsr = port.DsrHolding;
                cd = port.CDHolding;
                return true;
            }
            catch (InvalidOperationException) { return false; }
            catch (UnauthorizedAccessException) { return false; }
            catch (IOException) { return false; }
        }

        /// <summary>A serial line has no window size; nothing to report.</summary>
        public void Resize(int cols, int rows) { }

        public void Disconnect()
        {
            if (_closing) return;
            _closing = true;

            ClosePortQuietly();

            if (_readerThread != null && _readerThread.IsAlive)
                _readerThread.Join(1000);

            RaiseClosed(null, null);
        }

        private void ClosePortQuietly()
        {
            SerialPort port = _port;
            if (port == null) return;
            try { if (port.IsOpen) port.Close(); }
            catch (Exception) { }
            try { port.Dispose(); }
            catch (Exception) { }
            _port = null;
            _portOpen = false;
        }

        private void RaiseStatus(string message)
        {
            EventHandler<BackendStatusEventArgs> h = Status;
            if (h != null) h(this, new BackendStatusEventArgs(message));
        }

        private void RaiseConnected(string message)
        {
            EventHandler<BackendStatusEventArgs> h = Status;
            if (h != null) h(this, new BackendStatusEventArgs(message, true));
        }

        private void RaiseClosed(string reason, int? exitCode)
        {
            if (Interlocked.Exchange(ref _closeRaised, 1) != 0) return;
            _closing = true;
            EventHandler<BackendClosedEventArgs> h = Closed;
            if (h != null) h(this, new BackendClosedEventArgs(reason, exitCode));
        }

        public void Dispose()
        {
            Disconnect();
        }
    }
}
