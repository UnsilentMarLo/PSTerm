// PSTerm - SshArguments.cs
// The options of an SSH connection, and the ssh arguments they become.
//
// Shared by every platform: Windows joins the arguments into one command line for
// the pseudo-console (ConPtyCommands), macOS and Linux hand them to the process
// as they are. The checks that keep a shared profile from running a program on
// this computer live here, once, so no platform can skip them.
//
// C# 5 only - see Cell.cs for why.

using System;
using System.Collections.Generic;
using System.Text.RegularExpressions;

namespace PSTerm.Backends
{
    public sealed class SshLaunchOptions
    {
        public string Host;
        public string User;
        public int Port = 22;
        public string IdentityFile;
        public string CertificateFile;
        public bool IdentitiesOnly;
        public bool RsaSha1;
        public string ProxyJump;
        public string RemoteCommand;
        public bool ForwardAgent;
        public bool Compression;
        public bool AllowLegacyAlgorithms;
        /// <summary>The ssh program that will get these arguments, so only what it knows is asked for.</summary>
        public string SshProgram;
        public int KeepAliveSeconds;
        /// <summary>-L and -R: [bind:]port:host:hostport. -D: [bind:]port.</summary>
        public System.Collections.Generic.List<string> LocalForwards = new System.Collections.Generic.List<string>();
        public System.Collections.Generic.List<string> RemoteForwards = new System.Collections.Generic.List<string>();
        public System.Collections.Generic.List<string> DynamicForwards = new System.Collections.Generic.List<string>();
        public System.Collections.Generic.List<string> ExtraOptions =
            new System.Collections.Generic.List<string>();
    }

    public static class SshArguments
    {
        private static readonly string[] BannedOptions = new string[]
        {
            "ProxyCommand", "LocalCommand", "PermitLocalCommand", "KnownHostsCommand", "SecurityKeyProvider", "PKCS11Provider",
            "XAuthLocation"
        };

        /// <summary>The name HostKeyAlias gives in these options (ssh takes the first one), or "".</summary>
        public static string HostKeyAliasIn(IEnumerable<string> options)
        {
            foreach (string option in options)
            {
                if (option == null) continue;
                Match m = Regex.Match(option, "^\\s*HostKeyAlias(?:\\s*=\\s*|\\s+)\"?([^\\s\"]+)", RegexOptions.IgnoreCase);
                if (m.Success) return m.Groups[1].Value;
            }
            return "";
        }

        /// <summary>
        /// Keep the host key of a connection under a name of its own instead of under the address, for
        /// networks that reuse addresses. An alias typed into the connection's options wins.
        /// </summary>
        public static void UseOwnHostKey(SshLaunchOptions options, string connectionId)
        {
            string id = Regex.Replace(connectionId ?? "", "[^A-Za-z0-9-]", "");
            if (id.Length == 0 || HostKeyAliasIn(options.ExtraOptions).Length > 0) return;
            options.ExtraOptions.Add("HostKeyAlias=psterm-" + id);
            // Older ssh clients would also note the key under the address, which another network shares.
            options.ExtraOptions.Add("CheckHostIP=no");
        }

        /// <summary>
        /// The arguments that follow the ssh program, up to and including the destination. The remote
        /// command (SshLaunchOptions.RemoteCommand) is not among them: Windows passes it on as typed and
        /// a Unix caller adds it as one more argument. Options are passed with -o so a saved profile can
        /// override ~/.ssh/config without editing it.
        /// </summary>
        public static List<string> Build(SshLaunchOptions options)
        {
            if (options == null) throw new ArgumentNullException("options");

            if (string.IsNullOrEmpty(options.Host))
                throw new ArgumentException("An SSH connection needs a host.");

            // A destination that starts with '-' would be read by ssh as an option -
            // "-oProxyCommand=..." runs a program - and profiles are plain files that
            // get shared, imported and edited by hand.
            if (options.Host.StartsWith("-", StringComparison.Ordinal) || (options.User != null && options.User.StartsWith("-", StringComparison.Ordinal)))
                throw new ArgumentException("The SSH host and user name cannot start with '-'.");

            // ssh refuses a whole argument list for one character of this kind in some versions and
            // passes it on to a shell in others; no real host or user name has one.
            if (HasControlCharacter(options.Host) || HasControlCharacter(options.User))
                throw new ArgumentException("The SSH host and user name cannot contain control characters.");

            List<string> args = new List<string>();

            // Force a PTY: without it, a device that offers only a shell channel
            // will not give a usable interactive session.
            args.Add("-t");
            args.Add("-t");

            if (options.Port > 0 && options.Port != 22)
            {
                args.Add("-p");
                args.Add(options.Port.ToString());
            }

            if (!string.IsNullOrEmpty(options.IdentityFile))
            {
                args.Add("-i");
                args.Add(options.IdentityFile);
            }

            // The quotes inside are for ssh's own reading of the option, so a path with spaces stays one.
            if (!string.IsNullOrEmpty(options.CertificateFile))
                AddOption(args, "CertificateFile=\"" + options.CertificateFile.Replace("\"", "") + "\"");

            // Without this ssh also offers every key of the agent and of .ssh, and a server that counts
            // each of them as a failed login hangs up before the right one has had its turn.
            if (options.IdentitiesOnly)
                AddOption(args, "IdentitiesOnly=yes");

            if (!string.IsNullOrEmpty(options.ProxyJump))
            {
                args.Add("-J");
                args.Add(options.ProxyJump);
            }

            if (options.ForwardAgent)
                args.Add("-A");

            AddForwards(args, "-L", options.LocalForwards, false);
            AddForwards(args, "-R", options.RemoteForwards, false);
            AddForwards(args, "-D", options.DynamicForwards, true);

            if (options.Compression)
                args.Add("-C");

            // Older network equipment often speaks only legacy algorithms. These are
            // off by default and enabled per-profile, so the default stays modern.
            if (options.AllowLegacyAlgorithms)
            {
                AddOption(args, "KexAlgorithms=+diffie-hellman-group1-sha1,diffie-hellman-group14-sha1,diffie-hellman-group-exchange-sha1");
                // OpenSSH 10 removed DSA, and naming a key type it does not know stops it before it connects.
                AddOption(args, "HostKeyAlgorithms=+ssh-rsa" + (OffersKeyType(options.SshProgram, "ssh-dss") ? ",ssh-dss" : ""));
                AddOption(args, "PubkeyAcceptedAlgorithms=+ssh-rsa");
                AddOption(args, "Ciphers=+aes128-cbc,aes192-cbc,aes256-cbc,3des-cbc");
                AddOption(args, "MACs=+hmac-sha1");
            }

            if (options.KeepAliveSeconds > 0)
            {
                AddOption(args, "ServerAliveInterval=" + options.KeepAliveSeconds.ToString());
                AddOption(args, "ServerAliveCountMax=3");
            }

            foreach (string extra in options.ExtraOptions)
            {
                if (string.IsNullOrEmpty(extra)) continue;
                // These make ssh run a program on this computer. A profile is a file that gets shared and
                // imported, so it may not carry them (ProxyJump is the way to reach a device through another).
                string key = OptionKeyword(extra);
                foreach (string banned in BannedOptions)
                {
                    if (string.Equals(key, banned, StringComparison.OrdinalIgnoreCase))
                        throw new ArgumentException("The SSH option '" + key + "' can run a program on this computer and is not allowed in a connection.");
                }
                AddOption(args, extra);
            }

            // Old devices sign RSA with SHA-1 only. After the connection's own options: ssh takes the first
            // value of an option, so a list typed there wins.
            if (options.RsaSha1)
            {
                AddOption(args, "PubkeyAcceptedAlgorithms=+ssh-rsa");
                AddOption(args, "HostKeyAlgorithms=+ssh-rsa");
            }

            // "--" ends option parsing, so nothing after it can be taken for a flag.
            args.Add("--");
            if (!string.IsNullOrEmpty(options.User))
                args.Add(options.User + "@" + options.Host);
            else
                args.Add(options.Host);

            return args;
        }

        private static readonly Dictionary<string, string[]> KeyTypes = new Dictionary<string, string[]>(StringComparer.OrdinalIgnoreCase);

        /// <summary>
        /// Whether this ssh program knows a key type ("ssh -Q key"). Asked once per program; false when
        /// no program is named or it cannot be asked.
        /// </summary>
        public static bool OffersKeyType(string sshPath, string name)
        {
            if (string.IsNullOrEmpty(sshPath)) return false;
            string[] types;
            lock (KeyTypes)
            {
                if (!KeyTypes.TryGetValue(sshPath, out types))
                {
                    types = QueryKeyTypes(sshPath);
                    if (types != null) KeyTypes[sshPath] = types;
                }
            }
            return types != null && Array.IndexOf(types, name) >= 0;
        }

        private static string[] QueryKeyTypes(string sshPath)
        {
            try
            {
                System.Diagnostics.ProcessStartInfo info = new System.Diagnostics.ProcessStartInfo(sshPath, "-Q key");
                info.UseShellExecute = false;
                info.CreateNoWindow = true;
                info.RedirectStandardOutput = true;
                using (System.Diagnostics.Process process = System.Diagnostics.Process.Start(info))
                {
                    // The list is far smaller than the pipe's buffer, so waiting first cannot lock up.
                    if (!process.WaitForExit(5000))
                    {
                        process.Kill();
                        return null;
                    }
                    return process.StandardOutput.ReadToEnd().Split(new char[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
                }
            }
            catch (Exception)
            {
                return null;
            }
        }

        private static bool HasControlCharacter(string value)
        {
            if (value == null) return false;
            foreach (char c in value)
            {
                if (char.IsControl(c)) return true;
            }
            return false;
        }

        /// <summary>
        /// The keyword of a "-o" option, read no more loosely than ssh reads it. ssh also takes a keyword in
        /// double quotes and splits at CR and LF, so "\"ProxyCommand\" cmd" or "ProxyCommand\ncmd" would
        /// get past a plain split. A keyword is letters and digits only; anything else is refused.
        /// </summary>
        private static string OptionKeyword(string option)
        {
            foreach (char c in option)
            {
                if (c < ' ' && c != '\t')
                    throw new ArgumentException("An SSH option in this connection contains a control character (line break or similar) and is not allowed.");
            }
            string trimmed = option.Trim();
            int end = 0;
            while (end < trimmed.Length && ((trimmed[end] >= 'A' && trimmed[end] <= 'Z') || (trimmed[end] >= 'a' && trimmed[end] <= 'z') || (trimmed[end] >= '0' && trimmed[end] <= '9')))
                end++;
            if (end == 0 || (end < trimmed.Length && trimmed[end] != '=' && trimmed[end] != ' ' && trimmed[end] != '\t'))
                throw new ArgumentException("The SSH option '" + trimmed + "' is not in the form Keyword=value.");
            return trimmed.Substring(0, end);
        }

        /// <summary>
        /// The arguments of scp for copying one local file to a device with the same connection settings:
        /// the old SCP protocol (-O), which network devices speak, and no terminal, agent or forwardings.
        /// </summary>
        public static List<string> BuildScp(SshLaunchOptions options, string localPath, string remotePath)
        {
            if (string.IsNullOrEmpty(localPath)) throw new ArgumentException("No file to copy.");
            if (string.IsNullOrEmpty(remotePath)) throw new ArgumentException("No destination on the device.");

            List<string> ssh = Build(options);
            List<string> args = new List<string>();
            args.Add("-O");
            for (int i = 0; i < ssh.Count && ssh[i] != "--"; i++)
            {
                switch (ssh[i])
                {
                    case "-t": case "-A": break;
                    case "-L": case "-R": case "-D": i++; break;
                    case "-p": args.Add("-P"); args.Add(ssh[++i]); break;
                    case "-i": case "-J": case "-o": args.Add(ssh[i]); args.Add(ssh[++i]); break;
                    default: args.Add(ssh[i]); break;
                }
            }
            args.Add("--");
            args.Add(localPath);
            // An IPv6 address needs brackets, or scp takes its colons for the start of the path.
            string host = options.Host.IndexOf(':') >= 0 && !options.Host.StartsWith("[", StringComparison.Ordinal) ? "[" + options.Host + "]" : options.Host;
            args.Add((string.IsNullOrEmpty(options.User) ? "" : options.User + "@") + host + ":" + remotePath);
            return args;
        }

        private static void AddForwards(List<string> args, string flag, List<string> forwards, bool socks)
        {
            if (forwards == null) return;
            foreach (string text in forwards)
            {
                if (string.IsNullOrEmpty(text) || text.Trim().Length == 0) continue;
                string spec;
                string problem = CheckForward(text, socks, out spec);
                if (problem != null) throw new ArgumentException(problem);
                args.Add(flag);
                args.Add(spec);
            }
        }

        private const string ForwardBind = @"(?:(?:\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9._\-]+|\*)?:)?";
        private static readonly Regex PortForward = new Regex("^" + ForwardBind + @"(?<from>[0-9]{1,5}):(?:\[[0-9A-Fa-f:.%A-Za-z]+\]|[A-Za-z0-9._\-]+):(?<to>[0-9]{1,5})\z", RegexOptions.CultureInvariant);
        private static readonly Regex SocksForward = new Regex("^" + ForwardBind + @"(?<from>[0-9]{1,5})\z", RegexOptions.CultureInvariant);

        /// <summary>
        /// Whether a forward can be used: null, or why not. <paramref name="spec"/> is the form ssh takes;
        /// "8080 10.0.0.5:80", as ssh_config writes it, is taken as well.
        /// </summary>
        public static string CheckForward(string text, bool socks, out string spec)
        {
            spec = Regex.Replace((text ?? "").Trim(), "[ \t]+", ":");
            Match m = (socks ? SocksForward : PortForward).Match(spec);
            if (m.Success && IsPort(m.Groups["from"].Value) && (socks || IsPort(m.Groups["to"].Value))) return null;
            return "'" + (text ?? "").Trim() + "' is not a port forwarding. " + (socks
                ? "Give a port, for example 1080."
                : "Give it as port:host:port, for example 8443:10.0.0.5:443.");
        }

        private static bool IsPort(string digits)
        {
            int port = int.Parse(digits, System.Globalization.CultureInfo.InvariantCulture);
            return port >= 1 && port <= 65535;
        }

        private static void AddOption(List<string> args, string option)
        {
            args.Add("-o");
            args.Add(option);
        }
    }
}
