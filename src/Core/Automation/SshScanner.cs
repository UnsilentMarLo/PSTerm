// Looks for SSH servers in an address range: a TCP connection to the port and the server's greeting line,
// nothing else. No login is attempted and nothing is sent.
using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;

namespace PSTerm.Automation
{
    public sealed class SshHost
    {
        private readonly string _address;
        private readonly int _port;
        private readonly string _banner;
        private readonly string _name;

        public SshHost(string address, int port, string banner, string name)
        {
            _address = address;
            _port = port;
            _banner = banner;
            _name = name;
        }

        /// <summary>The address or name that was scanned.</summary>
        public string Address { get { return _address; } }
        public int Port { get { return _port; } }
        /// <summary>The server's greeting ("SSH-2.0-..."), empty when the port answered without one.</summary>
        public string Banner { get { return _banner; } }
        /// <summary>The name DNS gives the address, or empty.</summary>
        public string Name { get { return _name; } }

        /// <summary>The software part of the greeting, such as "OpenSSH_9.6" or "Cisco-1.25".</summary>
        public string Software
        {
            get
            {
                if (_banner.Length == 0) return "";
                int dash = _banner.IndexOf('-', 4);
                string rest = dash < 0 ? "" : _banner.Substring(dash + 1);
                int space = rest.IndexOf(' ');
                return space < 0 ? rest : rest.Substring(0, space);
            }
        }
    }

    public sealed class SshScanner : IDisposable
    {
        public const int MaxAddresses = 4096;
        public const int MaxPorts = 8;

        private readonly string[] _targets;
        private readonly int[] _ports;
        private readonly int _timeout;
        private readonly int _parallel;
        private readonly Queue<SshHost> _found = new Queue<SshHost>();
        private int _next;
        private int _done;
        private int _active;
        private volatile bool _cancel;

        public SshScanner(string[] targets, int[] ports, int timeoutMilliseconds, int parallel)
        {
            if (targets == null || targets.Length == 0) throw new ArgumentException("Nothing to scan.");
            if (ports == null || ports.Length == 0) throw new ArgumentException("No port to scan.");
            _targets = targets;
            _ports = ports;
            _timeout = Math.Max(200, timeoutMilliseconds);
            _parallel = Math.Max(1, Math.Min(128, parallel));
        }

        public int Total { get { return _targets.Length * _ports.Length; } }
        public int Done { get { return Interlocked.CompareExchange(ref _done, 0, 0); } }
        public bool Running { get { return Interlocked.CompareExchange(ref _active, 0, 0) > 0; } }

        public void Start()
        {
            int workers = Math.Min(_parallel, Total);
            _active = workers;
            for (int i = 0; i < workers; i++)
            {
                Thread t = new Thread(Work, 256 * 1024);
                t.IsBackground = true;
                t.Start();
            }
        }

        public void Cancel() { _cancel = true; }
        public void Dispose() { _cancel = true; }

        /// <summary>What was found since the last call.</summary>
        public SshHost[] TakeFound()
        {
            lock (_found)
            {
                SshHost[] taken = _found.ToArray();
                _found.Clear();
                return taken;
            }
        }

        private void Work()
        {
            try
            {
                while (!_cancel)
                {
                    int index = Interlocked.Increment(ref _next) - 1;
                    if (index >= Total) break;
                    try
                    {
                        SshHost host = Probe(_targets[index / _ports.Length], _ports[index % _ports.Length], _timeout);
                        if (host != null && !_cancel)
                        {
                            lock (_found) _found.Enqueue(host);
                        }
                    }
                    catch (Exception) { }
                    Interlocked.Increment(ref _done);
                }
            }
            finally { Interlocked.Decrement(ref _active); }
        }

        /// <summary>One port of one host: null when nothing accepts the connection.</summary>
        public static SshHost Probe(string target, int port, int timeoutMilliseconds)
        {
            IPAddress address;
            bool byAddress = IPAddress.TryParse(target, out address);
            if (!byAddress)
            {
                try
                {
                    foreach (IPAddress a in Dns.GetHostAddresses(target))
                    {
                        if (address == null) address = a;
                        if (a.AddressFamily == AddressFamily.InterNetwork) { address = a; break; }
                    }
                }
                catch (SocketException) { return null; }
                if (address == null) return null;
            }

            string banner = "";
            using (Socket socket = new Socket(address.AddressFamily, SocketType.Stream, ProtocolType.Tcp))
            {
                try
                {
                    IAsyncResult pending = socket.BeginConnect(address, port, null, null);
                    if (!pending.AsyncWaitHandle.WaitOne(timeoutMilliseconds)) return null;
                    socket.EndConnect(pending);
                }
                catch (SocketException) { return null; }

                try { banner = ReadGreeting(socket, timeoutMilliseconds); }
                catch (SocketException) { }
            }

            string name = "";
            if (byAddress)
            {
                try
                {
                    string found = Dns.GetHostEntry(address).HostName;
                    if (!string.IsNullOrEmpty(found) && found != address.ToString()) name = found.TrimEnd('.');
                }
                catch (Exception) { }
            }
            return new SshHost(target, port, banner, name);
        }

        // A server may send other lines before the one that starts with "SSH-" (RFC 4253, 4.2).
        private static string ReadGreeting(Socket socket, int timeoutMilliseconds)
        {
            StringBuilder text = new StringBuilder();
            byte[] buffer = new byte[512];
            DateTime until = DateTime.UtcNow.AddMilliseconds(timeoutMilliseconds);
            while (text.Length < 8192)
            {
                int left = (int)(until - DateTime.UtcNow).TotalMilliseconds;
                if (left <= 0) break;
                socket.ReceiveTimeout = left;
                int read = socket.Receive(buffer);
                if (read <= 0) break;
                for (int i = 0; i < read; i++)
                {
                    char c = (char)buffer[i];
                    // Shown in a list: nothing but printable characters and line ends.
                    if (c == '\n' || (c >= ' ' && c < (char)127)) text.Append(c);
                }
                Match line = Regex.Match(text.ToString(), "(?m)^SSH-[^\n]*(?=\n)");
                if (line.Success) return line.Value.Length > 120 ? line.Value.Substring(0, 120) : line.Value;
            }
            return "";
        }

        /// <summary>"22" or "22, 2222".</summary>
        public static int[] ParsePorts(string text)
        {
            List<int> ports = new List<int>();
            foreach (string part in (text ?? "").Split(new char[] { ',', ';', ' ' }, StringSplitOptions.RemoveEmptyEntries))
            {
                int port;
                if (!int.TryParse(part, out port) || port < 1 || port > 65535) throw new FormatException("'" + part + "' is not a port number.");
                if (!ports.Contains(port)) ports.Add(port);
            }
            if (ports.Count == 0) throw new FormatException("Enter the port to look at (SSH uses 22).");
            if (ports.Count > MaxPorts) throw new FormatException("At most " + MaxPorts + " ports at once.");
            return ports.ToArray();
        }

        /// <summary>
        /// "10.1.1.0/24", "10.1.1.10-10.1.1.40", "10.1.1.10-40", single addresses and host names, separated by
        /// commas, spaces or lines.
        /// </summary>
        public static string[] ParseTargets(string text)
        {
            List<string> targets = new List<string>();
            Dictionary<string, bool> seen = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
            string tidy = Regex.Replace(text ?? "", @"\s*([-/])\s*(?=\d)", "$1");
            foreach (string part in tidy.Split(new char[] { ',', ';', ' ', '\t', '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
            {
                uint first, last;
                Match m;
                if ((m = Regex.Match(part, @"^(\d+\.\d+\.\d+\.\d+)/(\d+)$")).Success)
                {
                    int bits = int.Parse(m.Groups[2].Value.Length > 3 ? "99" : m.Groups[2].Value);
                    if (!TryIPv4(m.Groups[1].Value, out first) || bits > 32) throw Bad(part);
                    if (bits < 20) throw TooMany();
                    uint mask = bits == 0 ? 0 : uint.MaxValue << (32 - bits);
                    first = first & mask;
                    last = first | ~mask;
                    // Without the network and the broadcast address.
                    if (bits < 31) { first++; last--; }
                }
                else if ((m = Regex.Match(part, @"^(\d+\.\d+\.\d+\.\d+)-(\d+\.\d+\.\d+\.\d+|\d{1,3})$")).Success)
                {
                    if (!TryIPv4(m.Groups[1].Value, out first)) throw Bad(part);
                    string end = m.Groups[2].Value;
                    if (end.IndexOf('.') < 0) end = m.Groups[1].Value.Substring(0, m.Groups[1].Value.LastIndexOf('.') + 1) + end;
                    if (!TryIPv4(end, out last) || last < first) throw Bad(part);
                }
                else
                {
                    IPAddress six;
                    bool name = Regex.IsMatch(part, @"^[A-Za-z0-9]([A-Za-z0-9_.-]*[A-Za-z0-9])?$") && !Regex.IsMatch(part, @"^[\d.-]+$");
                    if (TryIPv4(part, out first) || name || (part.IndexOf(':') >= 0 && IPAddress.TryParse(part, out six)))
                    {
                        Add(targets, seen, part);
                        continue;
                    }
                    throw Bad(part);
                }

                if ((long)last - first >= MaxAddresses) throw TooMany();
                for (uint a = first; ; a++)
                {
                    Add(targets, seen, (a >> 24) + "." + ((a >> 16) & 255) + "." + ((a >> 8) & 255) + "." + (a & 255));
                    if (a == last) break;
                }
            }
            if (targets.Count == 0) throw new FormatException("Enter the addresses to look at, for example 192.168.1.0/24.");
            return targets.ToArray();
        }

        private static void Add(List<string> targets, Dictionary<string, bool> seen, string target)
        {
            if (seen.ContainsKey(target)) return;
            if (targets.Count >= MaxAddresses) throw TooMany();
            seen[target] = true;
            targets.Add(target);
        }

        private static bool TryIPv4(string text, out uint value)
        {
            value = 0;
            string[] parts = text.Split('.');
            if (parts.Length != 4) return false;
            foreach (string part in parts)
            {
                byte b;
                if (part.Length > 3 || !byte.TryParse(part, out b)) return false;
                value = (value << 8) | b;
            }
            return true;
        }

        private static FormatException Bad(string part)
        {
            return new FormatException("'" + part + "' is not an address, a range or a host name.");
        }

        private static FormatException TooMany()
        {
            return new FormatException("That is more than " + MaxAddresses + " addresses. Scan a smaller range (a /20 or less).");
        }
    }
}
