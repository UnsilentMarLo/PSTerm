// PSTerm for macOS and Linux - SshHelp.cs
// Help with the two ways an SSH connection to a network device most often fails, and the check of an
// unknown host key before a session starts. Ported from the Windows build:
//   src/SshNegotiation.ps1  "Unable to negotiate ... Their offer: ...": allow exactly what the device offers
//   src/HostKeyChange.ps1   "REMOTE HOST IDENTIFICATION HAS CHANGED": show both keys, forget the old one
//   src/Core/Automation/HostKeyProbe.cs  read the key first, with a throwaway known_hosts file
// and the Advanced SSH page of the connection editor (the algorithm fields and the other options).

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using PSTerm.Backends;
using PSTerm.Desktop.Profiles;

namespace PSTerm.Desktop.Sessions;

public sealed class NegotiationError
{
    public string Kind = "", Option = "", Address = "";
    public int Port;
    public List<string> Offer = new();
}

public sealed class NegotiationFix
{
    public string Option = "";
    public List<string> Allowed = new(), Missing = new(), Weak = new();
    public bool Fixable => Allowed.Count > 0;
}

public sealed class HostKeyChange
{
    public string Pattern = "", KeyType = "", NewFingerprint = "", File = "";
    public int Line;
}

public sealed class KnownKey
{
    public string KeyType = "", Fingerprint = "", Bits = "", KnownHostsLine = "";
    public int Line;
}

public static class SshHelp
{
    // ---- no common algorithm ----

    public static NegotiationError? ParseNegotiation(string? text)
    {
        if (string.IsNullOrEmpty(text)) return null;
        var all = Regex.Matches(text, @"Unable to negotiate with (?<address>\S+) port (?<port>\d+):\s*no matching (?<what>key exchange method|host key type|cipher|MAC)(?: found)?\.\s*Their offer:\s*(?<offer>[^\r\n]+)", RegexOptions.IgnoreCase);
        if (all.Count == 0) return null;
        var last = all[all.Count - 1];
        var (kind, option) = last.Groups["what"].Value.ToLowerInvariant() switch
        {
            "key exchange method" => ("kex", "KexAlgorithms"),
            "host key type" => ("hostkey", "HostKeyAlgorithms"),
            "cipher" => ("cipher", "Ciphers"),
            _ => ("mac", "MACs"),
        };
        return new NegotiationError
        {
            Kind = kind,
            Option = option,
            Address = last.Groups["address"].Value,
            Port = int.Parse(last.Groups["port"].Value),
            // kex-strict-s-v00@openssh.com and ext-info-s are markers in the offer, not algorithms that can be chosen.
            Offer = Regex.Split(last.Groups["offer"].Value.Trim(), @"[,\s]+").Where(o => o.Length > 0 && !Regex.IsMatch(o, "^(kex-strict-|ext-info-)")).ToList(),
        };
    }

    /// <summary>Old enough to be a real weakness (what a device that cannot be updated still offers).</summary>
    public static bool IsWeak(string name)
        => Regex.IsMatch(name, @"(^|-)(sha1|md5|cbc|3des|arcfour|rc4|blowfish|cast128|dss)(-|$)|group1-|group-exchange-sha1|^ssh-rsa$|^ssh-rsa-cert|none$|hmac-sha1|umac-64|^rsa1024");

    private static readonly Dictionary<string, List<string>> _supported = new();

    /// <summary>What the installed ssh can speak for one kind (ssh -Q kex|key|cipher|mac).</summary>
    public static List<string> Supported(string kind)
    {
        lock (_supported)
            if (_supported.TryGetValue(kind, out var known)) return known;
        var list = new List<string>();
        string? ssh = SessionFactory.FindProgram("ssh");
        if (ssh != null && Run(ssh, new[] { "-Q", kind }, 8000, out string text) == 0)
            list = text.Split('\n').Select(l => l.Trim()).Where(l => l.Length > 0).ToList();
        lock (_supported) _supported[kind] = list;
        return list;
    }

    private static string? _version;

    /// <summary>The version line of the installed ssh ("OpenSSH_9.9p2, LibreSSL 3.3.6"), or "".</summary>
    public static string Version()
    {
        if (_version != null) return _version;
        string? ssh = SessionFactory.FindProgram("ssh");
        string text = "";
        if (ssh != null) Run(ssh, new[] { "-V" }, 5000, out text);
        return _version = text.Split('\n').FirstOrDefault()?.Trim() ?? "";
    }

    public static NegotiationFix Fix(NegotiationError error, IEnumerable<string> supported)
    {
        var known = new HashSet<string>(supported.Select(s => s.ToLowerInvariant()));
        var fix = new NegotiationFix();
        foreach (var o in error.Offer)
            (known.Contains(o.ToLowerInvariant()) ? fix.Allowed : fix.Missing).Add(o);
        fix.Weak = fix.Allowed.Where(IsWeak).ToList();
        if (fix.Allowed.Count > 0) fix.Option = error.Option + "=+" + string.Join(",", fix.Allowed);
        return fix;
    }

    /// <summary>
    /// Put an "Option=+a,b" setting into a connection's extra ssh options, joining it with one for the same option
    /// that is already there. True when something changed.
    /// </summary>
    public static bool AddOption(JsonObject ssh, string option)
    {
        var m = Regex.Match(option, @"^(?<key>\w+)=\+(?<list>.+)$");
        if (!m.Success) throw new ArgumentException("Not an option that adds algorithms: " + option);
        string key = m.Groups["key"].Value;
        var added = m.Groups["list"].Value.Split(',', StringSplitOptions.RemoveEmptyEntries);
        var result = new List<string>();
        bool changed = false, done = false;
        foreach (var line in Profile.StrList(ssh, "extraOptions"))
        {
            var e = Regex.Match(line, "^" + key + @"\s*=\s*\+(?<list>.+)$", RegexOptions.IgnoreCase);
            if (e.Success && !done)
            {
                var have = e.Groups["list"].Value.Split(',', StringSplitOptions.RemoveEmptyEntries).ToList();
                var merged = have.Concat(added.Where(a => !have.Contains(a))).ToList();
                if (merged.Count != have.Count) changed = true;
                result.Add(key + "=+" + string.Join(",", merged));
                done = true;
            }
            else result.Add(line);
        }
        if (!done) { result.Add(key + "=+" + string.Join(",", added)); changed = true; }
        ssh["extraOptions"] = new JsonArray(result.Select(r => (JsonNode?)r).ToArray());
        return changed;
    }

    // ---- the Advanced SSH page: algorithms and the other options ----

    public static readonly string[] AlgorithmKeys = { "KexAlgorithms", "HostKeyAlgorithms", "PubkeyAcceptedAlgorithms", "Ciphers", "MACs" };

    private static readonly string[] Banned = { "ProxyCommand", "LocalCommand", "PermitLocalCommand", "KnownHostsCommand", "SecurityKeyProvider", "PKCS11Provider", "XAuthLocation" };

    /// <summary>Names separated by commas, optionally starting with + - or ^, * as a wildcard. Empty is fine (not set).</summary>
    public static bool IsAlgorithmList(string? value)
        => (value ?? "").Trim().Length == 0 || Regex.IsMatch(value!.Trim(), @"^[+\-^]?[A-Za-z0-9@.*_-]+(,[A-Za-z0-9@.*_-]+)*$");

    /// <summary>What is wrong with one line of "other options", or "" when it is fine.</summary>
    public static string OptionLineProblem(string? line)
    {
        string text = (line ?? "").Trim();
        if (text.Length == 0) return "";
        var m = Regex.Match(text, @"^(?<key>[A-Za-z][A-Za-z0-9]*)(?:\s*=\s*|\s+)(?<value>\S.*)$");
        if (!m.Success) return "'" + text + "' is not an option: write it as Key=value.";
        string key = m.Groups["key"].Value;
        if (Banned.Any(b => b.Equals(key, StringComparison.OrdinalIgnoreCase))) return key + " can run a program on this computer and is not allowed in a connection.";
        if (AlgorithmKeys.Any(k => k.Equals(key, StringComparison.OrdinalIgnoreCase)) && !IsAlgorithmList(m.Groups["value"].Value))
            return key + " takes a list of algorithm names separated by commas, e.g. +aes128-cbc,3des-cbc.";
        return "";
    }

    /// <summary>A connection's extra options as the algorithm fields and the remaining lines.</summary>
    public static (Dictionary<string, string> Algorithms, List<string> Other) SplitOptions(IEnumerable<string> options)
    {
        var algorithms = new Dictionary<string, string>();
        var other = new List<string>();
        foreach (var raw in options)
        {
            string text = raw.Trim();
            if (text.Length == 0) continue;
            var m = Regex.Match(text, @"^(?<key>[A-Za-z][A-Za-z0-9]*)(?:\s*=\s*|\s+)(?<value>\S.*)$");
            string? canonical = m.Success ? AlgorithmKeys.FirstOrDefault(k => k.Equals(m.Groups["key"].Value, StringComparison.OrdinalIgnoreCase)) : null;
            if (canonical != null && !algorithms.ContainsKey(canonical)) algorithms[canonical] = m.Groups["value"].Value.Trim();
            else other.Add(text);
        }
        return (algorithms, other);
    }

    public static List<string> JoinOptions(IDictionary<string, string> algorithms, IEnumerable<string> other)
    {
        var result = new List<string>();
        foreach (var key in AlgorithmKeys)
            if (algorithms.TryGetValue(key, out var value) && value.Trim().Length > 0) result.Add(key + "=" + value.Trim());
        result.AddRange(other.Select(o => o.Trim()).Where(o => o.Length > 0));
        return result;
    }

    // ---- a host key that changed ----

    public static HostKeyChange? ParseHostKeyChange(string? text)
    {
        const string marker = "REMOTE HOST IDENTIFICATION HAS CHANGED";
        if (string.IsNullOrEmpty(text) || !text.Contains(marker, StringComparison.Ordinal)) return null;
        // The last warning on the screen is the one that just ended the connection.
        string tail = text.Substring(text.LastIndexOf(marker, StringComparison.Ordinal));
        var change = new HostKeyChange();
        var m = Regex.Match(tail, @"The fingerprint for the (?<t>\S+) key sent by the remote host is\s+(?<f>SHA256:[A-Za-z0-9+/=]+|MD5:[0-9a-fA-F:]+)", RegexOptions.Singleline);
        if (m.Success) { change.KeyType = m.Groups["t"].Value; change.NewFingerprint = m.Groups["f"].Value; }
        m = Regex.Match(tail, @"Offending (?<t>\S+) key in (?<file>[^\r\n]+?):(?<line>\d+)\s*$", RegexOptions.Multiline);
        if (m.Success) { change.File = m.Groups["file"].Value; change.Line = int.Parse(m.Groups["line"].Value); if (change.KeyType.Length == 0) change.KeyType = m.Groups["t"].Value; }
        m = Regex.Match(tail, @"Host key for (?<h>\S+) has changed");
        if (m.Success) change.Pattern = m.Groups["h"].Value;
        return change;
    }

    /// <summary>How known_hosts names a host: the name alone on port 22, [name]:port on any other.</summary>
    public static string KnownHostsPattern(string host, int port) => port <= 0 || port == 22 ? host : "[" + host + "]:" + port;

    /// <summary>What goes to ssh-keygen as a host must be a plain name or address (with [..]:port): no wildcard, no option.</summary>
    public static bool IsKnownHostsPattern(string? pattern)
        => Regex.IsMatch(pattern ?? "", @"^(\[[A-Za-z0-9.:_-]{1,253}\]:\d{1,5}|[A-Za-z0-9][A-Za-z0-9.:_-]{0,252})$");

    /// <summary>~/.ssh/known_hosts, or the file the tests point at (PSTERM_KNOWN_HOSTS).</summary>
    public static string KnownHostsFile
        => Environment.GetEnvironmentVariable("PSTERM_KNOWN_HOSTS") is { Length: > 0 } test ? test
           : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".ssh", "known_hosts");

    private static string? Keygen => SessionFactory.FindProgram("ssh-keygen");

    private static string? OptionValue(IEnumerable<string> options, string key)
    {
        foreach (var line in options)
        {
            var m = Regex.Match(line.Trim(), "^" + key + @"(?:\s*=\s*|\s+)(?<value>\S.*)$", RegexOptions.IgnoreCase);
            if (m.Success) return m.Groups["value"].Value.Trim().Trim('"');
        }
        return null;
    }

    /// <summary>
    /// Whether ssh would ask about an unknown key: not when the connection's own options already say what to do
    /// (StrictHostKeyChecking=accept-new, no, yes).
    /// </summary>
    public static bool WouldAsk(IEnumerable<string> options) => OptionValue(options, "StrictHostKeyChecking") == null;

    /// <summary>The known_hosts file ssh uses for a connection: its UserKnownHostsFile option, else the usual one.</summary>
    public static string KnownHostsFileFor(IEnumerable<string> options)
    {
        string? own = OptionValue(options, "UserKnownHostsFile")?.Split(' ', StringSplitOptions.RemoveEmptyEntries).FirstOrDefault();
        if (string.IsNullOrEmpty(own) || own == "/dev/null") return KnownHostsFile;
        if (own.StartsWith("~/", StringComparison.Ordinal)) own = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), own.Substring(2));
        return own;
    }

    /// <summary>The keys known_hosts holds for a host. Empty when there are none.</summary>
    public static List<KnownKey> KnownKeys(string pattern, string? file = null)
    {
        var keys = new List<KnownKey>();
        file ??= KnownHostsFile;
        if (!IsKnownHostsPattern(pattern) || Keygen is not { } keygen || !File.Exists(file)) return keys;
        if (Run(keygen, new[] { "-F", pattern, "-l", "-f", file }, 10000, out string text) != 0) return keys;
        int line = 0;
        foreach (var l in text.Split('\n'))
        {
            var found = Regex.Match(l, @"^#\s*Host .* found: line (\d+)");
            if (found.Success) { line = int.Parse(found.Groups[1].Value); continue; }
            var m = Regex.Match(l, @"^\s*\S+\s+(?<t>[A-Za-z][A-Za-z0-9-]*)\s+(?<f>(SHA256|MD5):\S+)\s*$");
            if (!m.Success) m = Regex.Match(l, @"^\s*\d+\s+(?<f>(SHA256|MD5):\S+)\s+.*\((?<t>[A-Za-z0-9-]+)\)\s*$");
            if (m.Success) keys.Add(new KnownKey { KeyType = m.Groups["t"].Value, Fingerprint = m.Groups["f"].Value, Line = line });
        }
        return keys;
    }

    /// <summary>Remove every key known_hosts holds for a host (ssh-keygen -R; the old file is kept as known_hosts.old).</summary>
    public static (bool Removed, string Text) ForgetKey(string pattern, string? file = null)
    {
        file ??= KnownHostsFile;
        if (!IsKnownHostsPattern(pattern)) return (false, "'" + pattern + "' is not a host name or address.");
        if (Keygen is not { } keygen) return (false, "ssh-keygen was not found.");
        if (!File.Exists(file)) return (false, file + " does not exist.");
        int code = Run(keygen, new[] { "-R", pattern, "-f", file }, 10000, out string text);
        return (code == 0 && text.Contains("updated", StringComparison.OrdinalIgnoreCase), text.Trim());
    }

    /// <summary>A program with its arguments as a list (nothing is split by a shell); the exit code and all it wrote.</summary>
    internal static int Run(string exe, IEnumerable<string> args, int timeoutMs, out string output)
    {
        var psi = new ProcessStartInfo(exe) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true, RedirectStandardInput = true };
        foreach (var a in args) psi.ArgumentList.Add(a);
        try
        {
            using var p = Process.Start(psi)!;
            p.StandardInput.Close();
            var o = p.StandardOutput.ReadToEndAsync();
            var e = p.StandardError.ReadToEndAsync();
            if (!p.WaitForExit(timeoutMs)) { try { p.Kill(true); } catch (Exception) { } output = "It did not finish."; return -1; }
            output = (o.Result + e.Result).Trim();
            return p.ExitCode;
        }
        catch (Exception ex) { output = ex.Message; return -1; }
    }

    // ---- reading an unknown host key before the session starts ----

    /// <summary>
    /// Read a server's host keys the way the Windows probe does: the real ssh, with the connection's own
    /// options, pointed at an empty known_hosts file that it may fill. ssh writes the key there as soon as the
    /// key exchange is done, before any login is tried; it is stopped right then.
    /// Known: known_hosts already has a key for this host (nothing to ask). Error: why no key could be read.
    /// </summary>
    public static Task<(bool Known, List<KnownKey> Keys, string Error)> ProbeHostKey(SshLaunchOptions options, CancellationToken cancel = default)
        => Task.Run(() => Probe(options, cancel), cancel);

    private static (bool, List<KnownKey>, string) Probe(SshLaunchOptions options, CancellationToken cancel)
    {
        var keys = new List<KnownKey>();
        string? ssh = SessionFactory.FindProgram("ssh");
        string? keygen = Keygen;
        if (ssh == null || keygen == null) return (false, keys, "ssh or ssh-keygen was not found.");
        // With HostKeyAlias ssh keeps the key under that name, without a port.
        string pattern = SshArguments.HostKeyAliasIn(options.ExtraOptions);
        if (pattern.Length == 0) pattern = KnownHostsPattern(options.Host, options.Port);
        string known = KnownHostsFileFor(options.ExtraOptions);
        if (File.Exists(known) && IsKnownHostsPattern(pattern)
            && Run(keygen, new[] { "-F", pattern, "-f", known }, 8000, out string found) == 0 && found.Trim().Length > 0)
            return (true, keys, "");

        string temp = Path.Combine(Path.GetTempPath(), "psterm-knownhosts-" + Guid.NewGuid().ToString("N"));
        try
        {
            var probe = new SshLaunchOptions
            {
                Host = options.Host, User = options.User, Port = options.Port, IdentityFile = options.IdentityFile, CertificateFile = options.CertificateFile,
                IdentitiesOnly = options.IdentitiesOnly, RsaSha1 = options.RsaSha1, ProxyJump = options.ProxyJump,
                AllowLegacyAlgorithms = options.AllowLegacyAlgorithms, SshProgram = ssh,
            };
            // Known-hosts settings of the connection's own would undo the probe's.
            probe.ExtraOptions.AddRange(options.ExtraOptions.Where(o => !Regex.IsMatch(o.TrimStart(), "^(StrictHostKeyChecking|UserKnownHostsFile|GlobalKnownHostsFile)", RegexOptions.IgnoreCase)));
            probe.ExtraOptions.AddRange(new[]
            {
                "UserKnownHostsFile=" + temp, "GlobalKnownHostsFile=/dev/null", "StrictHostKeyChecking=no", "BatchMode=yes",
                "PasswordAuthentication=no", "KbdInteractiveAuthentication=no", "ConnectTimeout=8", "LogLevel=ERROR",
            });
            var args = SshArguments.Build(probe).Where(a => a != "-t").ToList();
            var psi = new ProcessStartInfo(ssh) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true };
            psi.ArgumentList.Add("-T");
            foreach (var a in args) psi.ArgumentList.Add(a);
            var errors = new StringBuilder();
            using (var p = Process.Start(psi)!)
            {
                p.ErrorDataReceived += (_, e) => { if (e.Data != null) lock (errors) errors.AppendLine(e.Data); };
                p.OutputDataReceived += (_, _) => { };
                p.BeginErrorReadLine();
                p.BeginOutputReadLine();
                var clock = Stopwatch.StartNew();
                while (clock.ElapsedMilliseconds < 14000 && !cancel.IsCancellationRequested)
                {
                    if (File.Exists(temp) && new FileInfo(temp).Length > 0) break;
                    if (p.HasExited) break;
                    Thread.Sleep(60);
                }
                // A moment for ssh to write every key it was offered.
                if (File.Exists(temp) && new FileInfo(temp).Length > 0) Thread.Sleep(120);
                if (!p.HasExited) { try { p.Kill(true); } catch (Exception) { } }
                p.WaitForExit(2000);
            }
            if (!File.Exists(temp) || new FileInfo(temp).Length == 0)
            {
                string text; lock (errors) text = errors.ToString().Trim();
                return (false, keys, text.Length > 0 ? text : "The server did not offer a host key.");
            }
            foreach (var raw in File.ReadAllLines(temp))
            {
                string line = raw.Trim();
                if (line.Length == 0 || line.StartsWith('#')) continue;
                if (Describe(keygen, line) is { } key) keys.Add(key);
            }
            return (false, keys, keys.Count == 0 ? "The host key could not be read." : "");
        }
        catch (Exception ex) { return (false, keys, ex.Message); }
        finally { try { if (File.Exists(temp)) File.Delete(temp); } catch (Exception) { } }
    }

    private static KnownKey? Describe(string keygen, string knownHostsLine)
    {
        string temp = Path.Combine(Path.GetTempPath(), "psterm-hostkey-" + Guid.NewGuid().ToString("N") + ".pub");
        try
        {
            File.WriteAllText(temp, knownHostsLine + "\n", new UTF8Encoding(false));
            if (Run(keygen, new[] { "-l", "-f", temp }, 8000, out string output) != 0) return null;
            // "3072 SHA256:abc... host (RSA)"
            var parts = output.Trim().Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length < 2) return null;
            return new KnownKey { Bits = parts[0], Fingerprint = parts[1], KeyType = parts[^1].Trim('(', ')'), KnownHostsLine = knownHostsLine };
        }
        finally { try { File.Delete(temp); } catch (Exception) { } }
    }

    /// <summary>Trust the keys that were shown: they are added to known_hosts, so the connection that follows does not ask.</summary>
    public static void Trust(IEnumerable<KnownKey> keys, string? file = null)
    {
        file ??= KnownHostsFile;
        Directory.CreateDirectory(Path.GetDirectoryName(file)!);
        var sb = new StringBuilder();
        if (File.Exists(file) && File.ReadAllText(file) is { Length: > 0 } existing && !existing.EndsWith('\n')) sb.Append('\n');
        foreach (var key in keys) sb.Append(key.KnownHostsLine).Append('\n');
        File.AppendAllText(file, sb.ToString(), new UTF8Encoding(false));
    }
}
