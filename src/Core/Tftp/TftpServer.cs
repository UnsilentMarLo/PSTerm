// PSTerm - TftpServer.cs
// A small TFTP server for firmware upgrades and ROMMON recovery: RFC 1350, with the blksize, timeout
// and tsize options of RFC 2347 to 2349.
//
// It only ever reads: every write request is refused. It serves the files of one folder (TftpPaths
// decides what a requested name may reach) on one address of this computer, to a few devices at a time,
// and stops by itself after a period without a request. Nothing starts it but Start().

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;
using System.Threading;

namespace PSTerm.Tftp
{
    public enum TftpState { Sending, Done, Failed, Refused }

    /// <summary>One request, as it stood when it was asked for.</summary>
    public sealed class TftpTransfer
    {
        public int Id { get; internal set; }
        public DateTime Time { get; internal set; }
        /// <summary>The device: address and port.</summary>
        public string Client { get; internal set; }
        /// <summary>The name it asked for (with control characters replaced).</summary>
        public string FileName { get; internal set; }
        /// <summary>Bytes of the file the device has confirmed.</summary>
        public long Bytes { get; internal set; }
        /// <summary>The size of the file, or -1 before it is known.</summary>
        public long Total { get; internal set; }
        /// <summary>Packets that had to be sent again.</summary>
        public int Repeated { get; internal set; }
        public TftpState State { get; internal set; }
        public string Message { get; internal set; }

        internal TftpTransfer Copy() { return (TftpTransfer)MemberwiseClone(); }
    }

    /// <summary>An IPv4 address of this computer.</summary>
    public sealed class TftpAddress
    {
        public string Address { get; internal set; }
        /// <summary>The network mask, or "" when the system does not say.</summary>
        public string Mask { get; internal set; }
        public string Adapter { get; internal set; }
    }

    public sealed class TftpServer : IDisposable
    {
        public const int DefaultPort = 69;
        public const int DefaultIdleMinutes = 15;
        public const int MaxBlockSize = 65464;
        private const int HistoryLimit = 200;

        private const int ErrorNotDefined = 0;
        private const int ErrorNotFound = 1;
        private const int ErrorAccess = 2;
        private const int ErrorIllegal = 4;
        private const int ErrorUnknownId = 5;

        /// <summary>A request being answered.</summary>
        private sealed class Job
        {
            public IPEndPoint Client;
            public string Request;
            public List<string> Fields;
            public TftpTransfer Entry;
            public volatile bool Cancel;
            public volatile string Dropped;    // why the server gave the transfer up, when it did
            private long _heard;    // when the last acknowledgement came, 0 before the first one

            public void Acknowledged() { Interlocked.Exchange(ref _heard, Stopwatch.GetTimestamp()); }

            public bool Engaged { get { return Interlocked.Read(ref _heard) != 0; } }

            /// <summary>It was being served and has said nothing for a second: a request from the same port is a new start.</summary>
            public bool Silent
            {
                get
                {
                    long heard = Interlocked.Read(ref _heard);
                    return heard != 0 && Stopwatch.GetTimestamp() - heard > Stopwatch.Frequency;
                }
            }
        }

        private readonly object _gate = new object();
        private readonly string _folder;
        private readonly IPAddress _address;
        private readonly int _requestedPort;
        private readonly List<TftpTransfer> _history = new List<TftpTransfer>();
        private readonly Dictionary<string, Job> _jobs = new Dictionary<string, Job>();    // by client address and port
        private readonly List<Thread> _threads = new List<Thread>();
        private readonly Stopwatch _quiet = new Stopwatch();
        private Socket _socket;
        private Thread _listener;
        private volatile bool _stop;
        private bool _anyAddress;
        private string _stopReason = "";
        private int _nextId;

        /// <param name="folder">The folder whose files may be read.</param>
        /// <param name="address">The IPv4 address of this computer to listen on.</param>
        /// <param name="port">69; 0 lets the system pick one (for the tests).</param>
        public TftpServer(string folder, string address, int port)
        {
            if (folder == null || folder.Trim().Length == 0) throw new InvalidOperationException("Choose the folder with the files to send.");
            if (!Path.IsPathRooted(folder) || !Directory.Exists(folder)) throw new InvalidOperationException("The folder does not exist: " + folder);
            IPAddress ip;
            if (!IPAddress.TryParse(address ?? "", out ip) || ip.AddressFamily != AddressFamily.InterNetwork || ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.Broadcast))
                throw new InvalidOperationException("Choose one of this computer's IPv4 addresses to listen on.");
            if (port < 0 || port > 65535) throw new InvalidOperationException("The port must be between 1 and 65535.");
            _folder = Path.GetFullPath(folder);
            _address = ip;
            _requestedPort = port;
            IdleTimeout = TimeSpan.FromMinutes(DefaultIdleMinutes);
            MaxTransfers = 4;
            MaxPerDevice = 2;
            UnansweredMilliseconds = 30000;
            RetryMilliseconds = 3000;
            Retries = 5;
        }

        public string Folder { get { return _folder; } }
        public string Address { get { return _address.ToString(); } }
        /// <summary>The port listened on, once started.</summary>
        public int Port { get; private set; }
        /// <summary>Stop after this long without a request; zero never does.</summary>
        public TimeSpan IdleTimeout { get; set; }
        /// <summary>Transfers at the same time; a further request is told to try again.</summary>
        public int MaxTransfers { get; set; }
        /// <summary>Transfers one address may have at a time.</summary>
        public int MaxPerDevice { get; set; }
        /// <summary>How long a request that never answers may hold its place, whatever timeout it asked for.</summary>
        public int UnansweredMilliseconds { get; set; }
        /// <summary>How long to wait for an answer before sending again, unless the device asks for its own.</summary>
        public int RetryMilliseconds { get; set; }
        /// <summary>How often a packet is sent again before the device is given up.</summary>
        public int Retries { get; set; }

        public bool Running { get { return !_stop && _listener != null && _listener.IsAlive; } }

        /// <summary>Why it is no longer running; "" while it is, or before it was started.</summary>
        public string StopReason { get { lock (_gate) return _stopReason; } }

        /// <summary>Transfers in progress.</summary>
        public int ActiveCount { get { lock (_gate) return _stop ? 0 : _jobs.Count; } }

        /// <summary>Seconds until it stops for lack of requests; -1 when it will not.</summary>
        public int SecondsUntilIdleStop
        {
            get
            {
                if (!Running || IdleTimeout <= TimeSpan.Zero) return -1;
                lock (_gate) return (int)Math.Max(0, Math.Ceiling((IdleTimeout - _quiet.Elapsed).TotalSeconds));
            }
        }

        /// <summary>The requests so far, oldest first.</summary>
        public TftpTransfer[] Snapshot()
        {
            lock (_gate)
            {
                TftpTransfer[] copy = new TftpTransfer[_history.Count];
                for (int i = 0; i < copy.Length; i++) copy[i] = _history[i].Copy();
                return copy;
            }
        }

        private static bool OnWindows { get { return Environment.OSVersion.Platform == PlatformID.Win32NT; } }

        /// <summary>Open the port. Throws InvalidOperationException with a message for the user when that cannot be done.</summary>
        public void Start()
        {
            lock (_gate)
            {
                if (_listener != null) throw new InvalidOperationException("This server has been started already.");
                try { _socket = Open(_address, _requestedPort); }
                catch (SocketException ex)
                {
                    // macOS gives an ordinary program a port below 1024 only on all addresses at once. Then
                    // listen that way, and answer only what was sent to the chosen address.
                    if (ex.SocketErrorCode == SocketError.AccessDenied && !OnWindows && _requestedPort > 0 && _requestedPort < 1024)
                    {
                        try { _socket = Open(IPAddress.Any, _requestedPort); _anyAddress = true; }
                        catch (SocketException again) { throw new InvalidOperationException(Explain(again.SocketErrorCode, Address, _requestedPort, false)); }
                    }
                    else throw new InvalidOperationException(Explain(ex.SocketErrorCode, Address, _requestedPort, OnWindows));
                }
                Port = ((IPEndPoint)_socket.LocalEndPoint).Port;
                _quiet.Start();
                _listener = new Thread(Listen);
                _listener.IsBackground = true;
                _listener.Name = "TFTP server";
                _listener.Start();
            }
        }

        private static Socket Open(IPAddress address, int port)
        {
            Socket s = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
            try
            {
                if (OnWindows) s.ExclusiveAddressUse = true;
                // Tells which address a request was sent to.
                s.SetSocketOption(SocketOptionLevel.IP, SocketOptionName.PacketInformation, true);
                s.Bind(new IPEndPoint(address, port));
                return s;
            }
            catch { s.Close(); throw; }
        }

        /// <summary>Why the port could not be opened, in words.</summary>
        public static string Explain(SocketError error, string address, int port, bool windows)
        {
            string what = "UDP port " + port.ToString(CultureInfo.InvariantCulture);
            if (error == SocketError.AddressAlreadyInUse)
                return what + " is already in use on " + address + ": another TFTP server is probably running (Tftpd64, SolarWinds, a TFTP service, or a second PSTerm). Stop it, then press Start again.";
            if (error == SocketError.AddressNotAvailable)
                return address + " is not an address of this computer any more. Pick another one.";
            if (error == SocketError.AccessDenied)
            {
                if (windows) return "Windows refused " + what + " on " + address + ": usually another program has it already (another TFTP server?). Stop it, then press Start again.";
                return "This computer does not let an ordinary program listen on " + what + ". On Linux, allow it until the next restart with:  sudo sysctl net.ipv4.ip_unprivileged_port_start=" + port.ToString(CultureInfo.InvariantCulture) + "  and press Start again.";
            }
            return what + " could not be opened on " + address + " (" + error + ").";
        }

        /// <summary>The IPv4 addresses of this computer that a device could reach: adapters with a gateway first.</summary>
        public static TftpAddress[] LocalAddresses()
        {
            List<TftpAddress> first = new List<TftpAddress>();
            List<TftpAddress> others = new List<TftpAddress>();
            List<TftpAddress> last = new List<TftpAddress>();    // self-assigned (169.254)
            try
            {
                foreach (NetworkInterface adapter in NetworkInterface.GetAllNetworkInterfaces())
                {
                    try
                    {
                        if (adapter.OperationalStatus != OperationalStatus.Up || adapter.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
                        IPInterfaceProperties properties = adapter.GetIPProperties();
                        bool gateway = false;
                        try { gateway = properties.GatewayAddresses.Count > 0; }
                        catch (PlatformNotSupportedException) { }
                        foreach (UnicastIPAddressInformation info in properties.UnicastAddresses)
                        {
                            if (info.Address.AddressFamily != AddressFamily.InterNetwork || IPAddress.IsLoopback(info.Address)) continue;
                            TftpAddress a = new TftpAddress();
                            a.Address = info.Address.ToString();
                            a.Adapter = adapter.Name;
                            a.Mask = "";
                            try { if (info.IPv4Mask != null && !info.IPv4Mask.Equals(IPAddress.Any)) a.Mask = info.IPv4Mask.ToString(); }
                            catch (NotImplementedException) { }
                            catch (PlatformNotSupportedException) { }
                            byte[] b = info.Address.GetAddressBytes();
                            if (b[0] == 169 && b[1] == 254) last.Add(a);
                            else if (gateway) first.Add(a);
                            else others.Add(a);
                        }
                    }
                    catch (NetworkInformationException) { }
                }
            }
            catch (NetworkInformationException) { }
            first.AddRange(others);
            first.AddRange(last);
            return first.ToArray();
        }

        // ------------------------------------------------------------- listening --

        private void Listen()
        {
            byte[] buffer = new byte[65536];
            int failures = 0;
            try
            {
                while (!_stop)
                {
                    try
                    {
                        if (_socket.Poll(100000, SelectMode.SelectRead))
                        {
                            EndPoint from = new IPEndPoint(IPAddress.Any, 0);
                            SocketFlags flags = SocketFlags.None;
                            IPPacketInformation info;
                            int length = _socket.ReceiveMessageFrom(buffer, 0, buffer.Length, ref flags, ref from, out info);
                            if (!_anyAddress || _address.Equals(info.Address)) Request(buffer, length, (IPEndPoint)from);
                        }
                        failures = 0;
                    }
                    catch (SocketException ex)
                    {
                        // A datagram too large, or an "unreachable" that came back: not the end of the server.
                        if (++failures > 100) { lock (_gate) _stopReason = "Stopped: " + ex.Message; break; }
                        Thread.Sleep(20);
                    }
                    StopWhenQuiet();
                }
            }
            catch (ObjectDisposedException) { }
            catch (Exception ex) { lock (_gate) _stopReason = "Stopped: " + ex.Message; }
            finally
            {
                _stop = true;
                _socket.Close();
            }
        }

        private void StopWhenQuiet()
        {
            lock (_gate)
            {
                // The quiet time starts when the last transfer has ended.
                if (_jobs.Count > 0) { _quiet.Restart(); return; }
                if (_stop || IdleTimeout <= TimeSpan.Zero || _quiet.Elapsed < IdleTimeout) return;
                double seconds = IdleTimeout.TotalSeconds;
                double count = seconds >= 60 ? Math.Round(seconds / 60) : Math.Ceiling(seconds);
                string time = count.ToString(CultureInfo.InvariantCulture) + (seconds >= 60 ? " minute" : " second") + (count == 1 ? "" : "s");
                _stopReason = "Stopped: no request for " + time + ".";
                _stop = true;
            }
        }

        /// <summary>The zero-terminated strings of a request.</summary>
        private static List<string> Strings(byte[] data, int start, int length)
        {
            List<string> list = new List<string>();
            int at = start;
            for (int i = start; i < length; i++)
            {
                if (data[i] != 0) continue;
                list.Add(Encoding.UTF8.GetString(data, at, i - at));
                at = i + 1;
            }
            return list;    // text without its closing zero is not a field
        }

        private void Request(byte[] data, int length, IPEndPoint client)
        {
            if (length < 2 || client.Port == 0) return;
            byte first = client.Address.GetAddressBytes()[0];
            if (first == 0 || first >= 224) return;    // multicast and broadcast senders are never answered
            int operation = (data[0] << 8) | data[1];
            if (operation != 1 && operation != 2) return;

            List<string> fields = Strings(data, 2, length);
            string name = fields.Count > 0 ? fields[0] : "";
            lock (_gate)
            {
                if (_stop) return;
                _quiet.Reset();
                _quiet.Start();
                string key = client.ToString();
                string text = Convert.ToBase64String(data, 0, length);
                Job old;
                if (_jobs.TryGetValue(key, out old))
                {
                    // The same request again while it is being answered: the answer is on its way.
                    if (old.Request == text && !old.Silent) return;
                    old.Cancel = true;
                    _jobs.Remove(key);
                }
                if (operation == 2) { Refuse(client, name, ErrorAccess, "Write request refused: this server only sends files.", "This server is read-only"); return; }
                string mode = fields.Count > 1 ? fields[1].ToLowerInvariant() : "";
                if (mode != "octet" && mode != "netascii") { Refuse(client, name, ErrorIllegal, "Unknown transfer mode.", "Only octet and netascii"); return; }
                // A device that rebooted asks again from a new port and leaves a request behind that nobody
                // will answer: that one makes room. Four such packets must not shut out everybody else.
                int same = 0;
                string unanswered = null;
                foreach (KeyValuePair<string, Job> pair in _jobs)
                {
                    if (!pair.Value.Client.Address.Equals(client.Address)) continue;
                    same++;
                    if (unanswered == null && !pair.Value.Engaged) unanswered = pair.Key;
                }
                if (same >= Math.Max(1, MaxPerDevice))
                {
                    if (unanswered == null) { Refuse(client, name, ErrorNotDefined, "Busy: " + same + " transfers to this device are running already.", "Server busy, try again"); return; }
                    _jobs[unanswered].Dropped = "Dropped: the device never answered and sent the request again.";
                    _jobs[unanswered].Cancel = true;
                    _jobs.Remove(unanswered);
                }
                if (_jobs.Count >= Math.Max(1, MaxTransfers)) { Refuse(client, name, ErrorNotDefined, "Busy: " + _jobs.Count + " transfers are running already.", "Server busy, try again"); return; }

                Job job = new Job();
                job.Client = client;
                job.Request = text;
                job.Fields = fields;
                job.Entry = Add(client, name, TftpState.Sending, "Starting");
                _jobs[key] = job;
                _threads.RemoveAll(delegate(Thread t) { return !t.IsAlive; });
                Thread thread = new Thread(delegate() { Serve(job); });
                thread.IsBackground = true;
                thread.Name = "TFTP transfer";
                _threads.Add(thread);
                thread.Start();
            }
        }

        private static string Printable(string text)
        {
            StringBuilder b = new StringBuilder();
            for (int i = 0; i < text.Length && b.Length < 200; i++) b.Append(char.IsControl(text[i]) ? '?' : text[i]);
            return b.ToString();
        }

        /// <summary>A new line in the list. Call with the lock held.</summary>
        private TftpTransfer Add(IPEndPoint client, string name, TftpState state, string message)
        {
            TftpTransfer t = new TftpTransfer();
            t.Id = ++_nextId;
            t.Time = DateTime.Now;
            t.Client = client.ToString();
            t.FileName = Printable(name);
            t.Total = -1;
            t.State = state;
            t.Message = message;
            _history.Add(t);
            for (int i = 0; _history.Count > HistoryLimit && i < _history.Count; )
            {
                if (_history[i].State != TftpState.Sending) _history.RemoveAt(i);
                else i++;
            }
            return t;
        }

        /// <summary>Answer a request with an error from a port of its own. Call with the lock held.</summary>
        private void Refuse(IPEndPoint client, string name, int code, string message, string wire)
        {
            Add(client, name, TftpState.Refused, message);
            try
            {
                using (Socket s = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp))
                {
                    s.Bind(new IPEndPoint(_address, 0));
                    SendError(s, client, code, wire);
                }
            }
            catch (SocketException) { }
        }

        private static void SendError(Socket socket, IPEndPoint to, int code, string message)
        {
            byte[] text = Encoding.ASCII.GetBytes(message);
            byte[] packet = new byte[5 + text.Length];
            packet[1] = 5;
            packet[3] = (byte)code;
            Buffer.BlockCopy(text, 0, packet, 4, text.Length);
            try { socket.SendTo(packet, to); }
            catch (SocketException) { }
        }

        // --------------------------------------------------------------- sending --

        private void End(Job job, TftpState state, string message)
        {
            lock (_gate)
            {
                job.Entry.State = state;
                job.Entry.Message = Printable(message);
            }
        }

        private void Serve(Job job)
        {
            Socket socket = null;
            try
            {
                // A port of its own for each transfer (its "transfer ID").
                socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
                socket.Bind(new IPEndPoint(_address, 0));
                Send(job, socket);
            }
            catch (Exception ex)    // never let a thread take the program down
            {
                End(job, TftpState.Failed, ex.Message);
                if (socket != null) SendError(socket, job.Client, ErrorNotDefined, "The server could not send the file");
            }
            finally
            {
                if (socket != null) socket.Close();
                lock (_gate)
                {
                    Job current;
                    string key = job.Client.ToString();
                    if (_jobs.TryGetValue(key, out current) && current == job) _jobs.Remove(key);
                    _quiet.Reset();
                    _quiet.Start();
                }
            }
        }

        private void Send(Job job, Socket socket)
        {
            string reason;
            bool missing;
            string path = TftpPaths.Resolve(_folder, job.Fields[0], out reason, out missing);
            if (path == null)
            {
                SendError(socket, job.Client, missing ? ErrorNotFound : ErrorAccess, missing ? "File not found" : "Access violation");
                End(job, TftpState.Refused, reason);
                return;
            }

            FileStream file;
            // Shared for reading only: a file that is still being written (a download) is not sent half.
            try { file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 65536); }
            catch (UnauthorizedAccessException)
            {
                SendError(socket, job.Client, ErrorAccess, "Access violation");
                End(job, TftpState.Failed, "PSTerm is not allowed to read this file.");
                return;
            }
            catch (IOException ex)
            {
                SendError(socket, job.Client, ErrorNotDefined, "The file cannot be read");
                End(job, TftpState.Failed, "The file cannot be read (still being written?): " + ex.Message);
                return;
            }
            using (file) Transmit(job, socket, file);
        }

        private void Transmit(Job job, Socket socket, FileStream file)
        {
            long size = file.Length;
            bool netascii = string.Equals(job.Fields[1], "netascii", StringComparison.OrdinalIgnoreCase);
            int blockSize = 512;
            int wait = Math.Max(10, RetryMilliseconds);
            List<string> accepted = new List<string>();    // name, value, name, value

            for (int i = 2; i + 1 < job.Fields.Count; i += 2)
            {
                string option = job.Fields[i].ToLowerInvariant();
                long value;
                if (accepted.Contains(option) || !long.TryParse(job.Fields[i + 1], NumberStyles.None, CultureInfo.InvariantCulture, out value)) continue;
                if (option == "blksize" && value >= 8) { blockSize = (int)Math.Min(value, MaxBlockSize); value = blockSize; }
                else if (option == "timeout" && value >= 1 && value <= 255) wait = (int)value * 1000;
                else if (option == "tsize" && !netascii) value = size;    // the size on the wire is not the file's in netascii
                else continue;
                accepted.Add(option);
                accepted.Add(value.ToString(CultureInfo.InvariantCulture));
            }

            lock (_gate) job.Entry.Total = size;
            // macOS will not send a datagram larger than the send buffer.
            if (socket.SendBufferSize < blockSize + 1024) socket.SendBufferSize = blockSize + 1024;

            if (accepted.Count > 0)
            {
                byte[] body = Encoding.ASCII.GetBytes(string.Join("\0", accepted.ToArray()) + "\0");
                byte[] answer = new byte[2 + body.Length];
                answer[1] = 6;
                Buffer.BlockCopy(body, 0, answer, 2, body.Length);
                if (!Exchange(job, socket, answer, answer.Length, 0, wait, "the options")) return;
            }

            Netascii text = netascii ? new Netascii(file) : null;
            byte[] packet = new byte[4 + blockSize];
            int block = 1;
            long sent = 0;
            while (true)
            {
                int count = text != null ? text.Read(packet, 4, blockSize) : Fill(file, packet, 4, blockSize);
                packet[1] = 3;
                packet[2] = (byte)(block >> 8);
                packet[3] = (byte)block;
                bool last = count < blockSize;    // a shorter (or empty) block ends the transfer
                if (!Exchange(job, socket, packet, 4 + count, block, wait, last ? "the last block" : "a block")) return;
                sent += count;
                lock (_gate)
                {
                    job.Entry.Bytes = netascii ? file.Position : sent;
                    job.Entry.Message = "Sending";
                }
                if (last) break;
                block = (block + 1) & 0xFFFF;    // past 65535 blocks the number starts again at 0
            }
            End(job, TftpState.Done, "Sent");
        }

        private static int Fill(Stream file, byte[] buffer, int offset, int count)
        {
            int total = 0;
            while (total < count)
            {
                int n = file.Read(buffer, offset + total, count - total);
                if (n <= 0) break;
                total += n;
            }
            return total;
        }

        /// <summary>Send a packet until the device acknowledges it. False when the transfer is over instead.</summary>
        private bool Exchange(Job job, Socket socket, byte[] packet, int length, int block, int wait, string what)
        {
            byte[] reply = new byte[2048];
            Stopwatch asked = Stopwatch.StartNew();
            for (int attempt = 0; attempt <= Retries; attempt++)
            {
                if (!job.Engaged)
                {
                    // Nothing has come back yet: the request may be a stray or a hostile one, so the timeout it
                    // asked for does not decide how long it keeps its place.
                    long left = UnansweredMilliseconds - asked.ElapsedMilliseconds;
                    if (left <= 0) break;
                    wait = (int)Math.Min(wait, left);
                }
                if (attempt > 0) lock (_gate) job.Entry.Repeated++;
                try { socket.SendTo(packet, 0, length, SocketFlags.None, job.Client); }
                catch (SocketException) { }    // a cable just pulled: try again like a lost packet
                Stopwatch since = Stopwatch.StartNew();
                while (since.ElapsedMilliseconds < wait)
                {
                    if (_stop)
                    {
                        SendError(socket, job.Client, ErrorNotDefined, "Server stopped");
                        End(job, TftpState.Failed, "The server was stopped before the file was sent.");
                        return false;
                    }
                    if (job.Cancel) { End(job, TftpState.Failed, job.Dropped ?? "The device asked again from the start."); return false; }
                    int left = (int)Math.Max(1, Math.Min(100, wait - since.ElapsedMilliseconds));
                    if (!socket.Poll(left * 1000, SelectMode.SelectRead)) continue;

                    EndPoint from = new IPEndPoint(IPAddress.Any, 0);
                    int n;
                    try { n = socket.ReceiveFrom(reply, ref from); }
                    catch (SocketException) { Thread.Sleep(5); continue; }
                    if (!from.Equals(job.Client)) { SendError(socket, (IPEndPoint)from, ErrorUnknownId, "Unknown transfer ID"); continue; }
                    if (n < 4 || reply[0] != 0) continue;
                    if (reply[1] == 5)
                    {
                        string said = Encoding.UTF8.GetString(reply, 4, n - 4).TrimEnd('\0');
                        End(job, TftpState.Failed, "The device ended the transfer" + (said.Length > 0 ? ": " + said : "."));
                        return false;
                    }
                    // An acknowledgement of an earlier block is not answered: answering it would send
                    // every later block twice.
                    if (reply[1] == 4 && ((reply[2] << 8) | reply[3]) == block) { job.Acknowledged(); return true; }
                }
            }
            End(job, TftpState.Failed, "No answer from the device to " + what + ": " +
                (what == "the last block" ? "check the file on the device." : "it gave up, or something between the two drops the packets."));
            return false;
        }

        /// <summary>A file as netascii: line feeds become CR LF, a carriage return becomes CR NUL.</summary>
        private sealed class Netascii
        {
            private readonly Stream _file;
            private int _pending = -1;

            public Netascii(Stream file) { _file = file; }

            public int Read(byte[] buffer, int offset, int count)
            {
                int n = 0;
                while (n < count)
                {
                    if (_pending >= 0) { buffer[offset + n++] = (byte)_pending; _pending = -1; continue; }
                    int b = _file.ReadByte();
                    if (b < 0) break;
                    if (b == '\n') { buffer[offset + n++] = (byte)'\r'; _pending = '\n'; }
                    else if (b == '\r') { buffer[offset + n++] = (byte)'\r'; _pending = 0; }
                    else buffer[offset + n++] = (byte)b;
                }
                return n;
            }
        }

        // -------------------------------------------------------------- stopping --

        /// <summary>Stop listening and end the transfers. Returns when the port is free again.</summary>
        public void Stop()
        {
            Thread listener;
            Thread[] transfers;
            lock (_gate)
            {
                if (!_stop && _listener != null) _stopReason = "Stopped.";
                _stop = true;
                listener = _listener;
                transfers = _threads.ToArray();
            }
            Stopwatch since = Stopwatch.StartNew();
            if (listener != null) listener.Join(2000);
            foreach (Thread t in transfers) t.Join((int)Math.Max(0, 2000 - since.ElapsedMilliseconds));
        }

        public void Dispose() { Stop(); }
    }
}
