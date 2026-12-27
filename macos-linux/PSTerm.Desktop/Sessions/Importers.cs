// PSTerm for macOS and Linux - Importers.cs
// The file-based importers of the Windows build, with the same parsing rules, the same
// "left out" messages and the same folder names:
//
//     PuTTY      a .reg file exported with regedit     (src/Profiles.ps1, Read-PSTermPuttyRegFile,
//                                                      ConvertFrom-PSTermPuttySession, Import-PuttySessions -Path)
//     ssh_config ~/.ssh/config and its Include files   (src/Profiles.ps1, Import-SshConfigHosts,
//                                                      Expand-PSTermSshConfigIncludes, ConvertFrom-PSTermSshConfig)
//     SecureCRT  the Sessions folder (or one file)     (src/Importers.ps1, Import-PSTermSecureCrt)
//     MobaXterm  a .mxtsessions export or MobaXterm.ini (src/Importers.ps1, Import-PSTermMobaXterm)
//     CSV        any table with an address column      (src/Store.ps1, Read-PSTermCsv, Get-PSTermCsvGuess,
//                                                      ConvertFrom-PSTermCsvRows)
//     mRemoteNG  confCons.xml or an XML export         (src/Importers.ps1, Import-PSTermMRemoteNG)
//
// These only read. What comes out is a list of connections (not yet saved) and a list of what was
// left out. Passwords are never read. PuTTY's registry (the import without a file) exists only on Windows.
//
// PowerShell compares text without regard to case (-eq, -match, -like, hashtable keys); so does
// everything here that stands in for one of those.

using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using System.Xml;
using System.Xml.Linq;
using PSTerm.Desktop.Profiles;

namespace PSTerm.Desktop.Sessions;

/// <summary>Connections read from another tool (not yet saved), and what was not taken over, as lines for the user.</summary>
public sealed class ImportResult
{
    public List<Profile> Profiles { get; } = new();
    public List<string> Left { get; } = new();
    /// <summary>One more thing to tell the user about what was read, or "".</summary>
    public string Note { get; set; } = "";
}

public static class Importers
{
    private const RegexOptions I = RegexOptions.IgnoreCase | RegexOptions.CultureInvariant;

    // =========================================================================
    // PuTTY (.reg file)
    // =========================================================================

    /// <summary>
    /// The PuTTY sessions in a .reg file (regedit's export of HKCU\Software\SimonTatham\PuTTY\Sessions), as
    /// connections. "Default Settings" is not a session. Throws when the file cannot be read or is not a .reg file.
    /// </summary>
    public static ImportResult PuttyRegFile(string path, string folderName = "PuTTY")
    {
        var result = new ImportResult();
        foreach (var (name, values) in ReadPuttyRegFile(path))
        {
            if (string.Equals(name, "Default Settings", StringComparison.OrdinalIgnoreCase)) continue;
            try
            {
                var (profile, left) = ConvertPuttySession(name, values, folderName);
                result.Profiles.Add(profile);
                result.Left.AddRange(left);
            }
            catch (Exception e) { result.Left.Add($"{name} - {e.Message}"); }
        }
        return result;
    }

    /// <summary>The sessions in a .reg file: the session's own name (unescaped) and its string and dword values.</summary>
    internal static List<(string Name, Dictionary<string, object> Values)> ReadPuttyRegFile(string path)
    {
        byte[] bytes = File.ReadAllBytes(path);
        // regedit writes UTF-16 with a byte order mark; REGEDIT4 files are ANSI.
        string text;
        if (bytes.Length >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE) text = Encoding.Unicode.GetString(bytes, 2, bytes.Length - 2);
        else if (bytes.Length >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF) text = Encoding.UTF8.GetString(bytes, 3, bytes.Length - 3);
        else text = AnsiEncoding().GetString(bytes);
        if (!Regex.IsMatch(text, @"^\s*(Windows Registry Editor Version 5\.00|REGEDIT4)", I))
            throw new InvalidDataException("This is not a registry file (.reg) exported by regedit.");

        var sessions = new List<(string, Dictionary<string, object>)>();
        Dictionary<string, object>? current = null;
        string pending = "";
        foreach (string raw in Regex.Split(text, "\r?\n"))
        {
            // A value can go on over several lines, each but the last ending in a backslash (hex values).
            string line = pending + raw;
            if (line.EndsWith('\\') && !Regex.IsMatch(line, "\"\\s*$")) { pending = line.Substring(0, line.Length - 1).TrimEnd(); continue; }
            pending = "";
            line = line.Trim();
            if (line.Length == 0 || line.StartsWith(';')) continue;
            Match m = Regex.Match(line, @"^\[(?<key>[^\]]+)\]$", I);
            if (m.Success)
            {
                current = null;
                Match s = Regex.Match(m.Groups["key"].Value, @"^HKEY_CURRENT_USER\\Software\\SimonTatham\\PuTTY\\Sessions\\(?<name>[^\\]+)$", I);
                if (s.Success)
                {
                    current = new Dictionary<string, object>(StringComparer.OrdinalIgnoreCase);
                    sessions.Add((Uri.UnescapeDataString(s.Groups["name"].Value), current));
                }
                continue;
            }
            if (current == null) continue;
            m = Regex.Match(line, "^\"(?<name>(?:[^\"\\\\]|\\\\.)*)\"=(?<value>.*)$", I);
            if (!m.Success) continue;
            string valueName = Regex.Replace(m.Groups["name"].Value, @"\\(.)", "$1");
            string value = m.Groups["value"].Value;
            Match sv = Regex.Match(value, "^\"(?<s>(?:[^\"\\\\]|\\\\.)*)\"$", I);
            if (sv.Success) { current[valueName] = Regex.Replace(sv.Groups["s"].Value, @"\\(.)", "$1"); continue; }
            Match dv = Regex.Match(value, "^dword:(?<d>[0-9a-fA-F]{1,8})$", I);
            if (dv.Success) current[valueName] = unchecked((int)Convert.ToUInt32(dv.Groups["d"].Value, 16));
        }
        return sessions;
    }

    /// <summary>One PuTTY session as a connection, plus what was left out (ConvertFrom-PSTermPuttySession).</summary>
    internal static (Profile Profile, List<string> Left) ConvertPuttySession(string name, Dictionary<string, object> values, string folderName = "PuTTY")
    {
        var left = new List<string>();
        bool Has(string key) => values.TryGetValue(key, out object? v) && v != null && PsString(v).Length > 0;
        string Get(string key) => values.TryGetValue(key, out object? v) ? PsString(v) : "";
        int GetInt(string key) => PsInt(values[key]);

        string type = Get("Protocol").ToLowerInvariant() switch
        {
            "telnet" => "Telnet",
            "serial" => "Serial",
            "raw" => "Telnet",
            _ => "SSH",
        };
        var p = Profile.Create(name, type);
        var ssh = p.Section("ssh");
        var telnet = p.Section("telnet");
        var serial = p.Section("serial");
        // KiTTY and some session managers keep a folder with the session.
        string sub = Has("Folder") ? Get("Folder") : "";
        var segments = new List<string>();
        if (folderName.Length > 0) segments.Add(folderName);
        segments.AddRange(sub.Split('\\', '/').Where(s => s.Trim().Length > 0));
        p.Folder = ProfileStore.JoinFolder(segments);

        string hostName = Get("HostName");
        // "user@host" in the host field is how many people save their PuTTY sessions.
        Match m = Regex.Match(hostName, @"^(?<u>[^@\s]+)@(?<h>.+)$", I);
        if (m.Success) { hostName = m.Groups["h"].Value; if (!Has("UserName")) values["UserName"] = m.Groups["u"].Value; }
        ssh["host"] = hostName;
        telnet["host"] = hostName;
        ssh["user"] = Get("UserName");

        if (Has("PortNumber"))
        {
            int port = GetInt("PortNumber");
            if (type == "Telnet") telnet["port"] = port; else ssh["port"] = port;
        }
        if (Has("SerialLine")) serial["portName"] = Get("SerialLine");
        if (Has("SerialSpeed")) serial["baudRate"] = GetInt("SerialSpeed");
        if (Has("SerialDataBits")) serial["dataBits"] = GetInt("SerialDataBits");
        if (Has("SerialStopHalfbits")) serial["stopBits"] = GetInt("SerialStopHalfbits") >= 4 ? "Two" : "One";
        if (Has("SerialParity"))
            serial["parity"] = GetInt("SerialParity") switch { 1 => "Odd", 2 => "Even", 3 => "Mark", 4 => "Space", _ => "None" };
        if (Has("SerialFlowControl"))
            serial["handshake"] = GetInt("SerialFlowControl") switch { 1 => "XOnXOff", 2 => "RequestToSend", _ => "None" };
        // PuTTY's BackspaceIsDelete: 1 means the key sends 0x7F.
        if (Has("BackspaceIsDelete")) p.Section("terminal")["backspace"] = GetInt("BackspaceIsDelete") == 0 ? "Backspace" : "Delete";

        if (Has("PublicKeyFile"))
        {
            string key = Get("PublicKeyFile");
            // OpenSSH cannot read PuTTY's own key format.
            if (key.EndsWith(".ppk", StringComparison.OrdinalIgnoreCase))
                left.Add($"{name} - key file {WindowsFileName(key)}: PuTTY keys (.ppk) have to be converted to OpenSSH format with PuTTYgen first");
            else ssh["identityFile"] = key;
        }
        if (type != "Serial" && hostName.Length == 0) left.Add($"{name} - no host name");
        return (p, left);
    }

    // =========================================================================
    // OpenSSH config
    // =========================================================================

    /// <summary>
    /// The Host entries of an OpenSSH config file (default ~/.ssh/config) as connections, with its Include files
    /// followed. A missing file gives an empty result. Only the fields PSTerm shows are lifted out: ssh reads the
    /// file itself at connect time, so everything else keeps working.
    /// </summary>
    public static ImportResult SshConfig(string? path = null, string folderName = "ssh_config")
    {
        path ??= Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".ssh", "config");
        var result = new ImportResult();
        if (!File.Exists(path) && !Directory.Exists(path)) return result;
        string full = Path.GetFullPath(path);
        var lines = ReadLinesQuietly(full);
        lines = ExpandSshConfigIncludes(lines, Path.GetDirectoryName(full) ?? "/", new List<string> { full }, 0);
        result.Profiles.AddRange(ConvertSshConfig(lines, folderName));
        return result;
    }

    private static readonly StringComparison PathComparison =
        OperatingSystem.IsLinux() ? StringComparison.Ordinal : StringComparison.OrdinalIgnoreCase;

    /// <summary>
    /// The lines of a config file with every "Include" line replaced by the lines it names
    /// (Expand-PSTermSshConfigIncludes): relative patterns next to the config file, "~" the home folder, the files
    /// of one pattern in ssh's order, a file already being read skipped (a loop), at most 16 levels, and a pattern
    /// with a "%" token or no matching file ignored.
    /// </summary>
    internal static List<string> ExpandSshConfigIncludes(IEnumerable<string> lines, string baseDir, List<string> visited, int depth)
    {
        var output = new List<string>();
        foreach (string line in lines)
        {
            Match inc = Regex.Match(line.Trim(), @"^include(?:\s*=\s*|\s+)(?<value>.+)$", I);
            if (!inc.Success) { output.Add(line); continue; }
            if (depth >= 16) continue;

            foreach (Match m in Regex.Matches(inc.Groups["value"].Value.Trim(), "\"([^\"]*)\"|(\\S+)"))
            {
                string pattern = m.Groups[1].Success ? m.Groups[1].Value : m.Groups[2].Value;
                if (pattern.Length == 0 || pattern.Contains('%')) continue;
                if (pattern == "~" || pattern.StartsWith("~/") || pattern.StartsWith("~\\"))
                    pattern = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile) + pattern.Substring(1);
                if (!Path.IsPathRooted(pattern)) pattern = Path.Combine(baseDir, pattern);
                // "dir/../x" as the full path it names, so a loop through ".." is still seen as one.
                try { pattern = Path.GetFullPath(pattern); } catch (Exception) { continue; }

                List<string> files;
                try { files = Glob(pattern); }
                catch (Exception) { files = new List<string>(); }

                foreach (string file in files)
                {
                    if (visited.Any(v => string.Equals(v, file, PathComparison))) continue;
                    var inner = ReadLinesQuietly(file);
                    var chain = new List<string>(visited) { file };
                    output.AddRange(ExpandSshConfigIncludes(inner, baseDir, chain, depth + 1));
                }
            }
        }
        return output;
    }

    /// <summary>
    /// The connectable hosts in the lines of a config file (ConvertFrom-PSTermSshConfig): "Key value" and
    /// "Key=value", quoted values, several aliases on one Host line, the first value of a keyword wins, Host
    /// patterns and negations are not hosts, and a Match block's settings are not applied.
    /// </summary>
    internal static List<Profile> ConvertSshConfig(IEnumerable<string> lines, string folderName = "ssh_config")
    {
        var result = new List<Profile>();
        var known = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var block = new List<Profile>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (string line in lines)
        {
            string trimmed = line.Trim();
            if (trimmed.Length == 0 || trimmed.StartsWith('#')) continue;

            // Keywords may be separated by whitespace or by '=' (with or without spaces around it).
            Match km = Regex.Match(trimmed, @"^(?<key>[A-Za-z0-9]+)(?:\s*=\s*|\s+)(?<value>.*)$", I);
            if (!km.Success) continue;
            string key = km.Groups["key"].Value.ToLowerInvariant();
            string value = km.Groups["value"].Value.Trim();
            if (value.Length == 0) continue;

            if (key == "host")
            {
                block = new List<Profile>(); seen.Clear();
                foreach (Match m in Regex.Matches(value, "\"([^\"]*)\"|(\\S+)"))
                {
                    string alias = m.Groups[1].Success ? m.Groups[1].Value : m.Groups[2].Value;
                    // Patterns, negations and tokens are not names that can be connected to.
                    if (alias.Length == 0 || alias.IndexOfAny(new[] { '*', '?', '!', '%' }) >= 0) continue;
                    if (!known.Add(alias)) continue;
                    var p = Profile.Create(alias, "SSH");
                    p.Folder = folderName;
                    p.Section("ssh")["host"] = alias;
                    result.Add(p);
                    block.Add(p);
                }
                continue;
            }

            if (key == "match") { block = new List<Profile>(); seen.Clear(); continue; }
            if (block.Count == 0) continue;

            // ssh uses the first value it finds for a keyword.
            if (seen.Contains(key)) continue;
            string unquoted = value;
            if (unquoted.Length >= 2 && unquoted.StartsWith('"') && unquoted.EndsWith('"')) unquoted = unquoted.Substring(1, unquoted.Length - 2);

            void Set(string field, JsonNode? v) { seen.Add(key); foreach (var p in block) p.Section("ssh")[field] = v?.DeepClone(); }
            bool YesTrue() => Regex.IsMatch(unquoted, "^(yes|true)$", I);
            switch (key)
            {
                case "hostname":
                    if (!unquoted.Contains('%')) Set("host", unquoted);
                    break;
                case "user": Set("user", unquoted); break;
                case "port":
                    if (int.TryParse(unquoted, NumberStyles.Integer, CultureInfo.InvariantCulture, out int port) && port >= 1 && port <= 65535) Set("port", port);
                    break;
                case "identityfile": Set("identityFile", unquoted); break;
                case "proxyjump": Set("proxyJump", unquoted); break;
                case "forwardagent": Set("forwardAgent", YesTrue()); break;
                case "compression": Set("compression", YesTrue()); break;
            }
        }
        return result;
    }

    // =========================================================================
    // SecureCRT
    // =========================================================================

    /// <summary>
    /// SecureCRT's Sessions folder (or one session file) as connections, its folder tree under "SecureCRT".
    /// __FolderData__.ini and Default.ini are not sessions. A session that goes through another
    /// ("Firewall Name"=Session:name) gets that one as its jump host when it is in the same import.
    /// </summary>
    public static ImportResult SecureCrt(string sessionsFolder) => SecureCrt(sessionsFolder, "SecureCRT");

    internal static ImportResult SecureCrt(string path, string baseFolder)
    {
        bool isDir = Directory.Exists(path);
        if (!isDir && !File.Exists(path)) throw new FileNotFoundException($"'{path}' does not exist.");
        string full = TrimDirSeparators(Path.GetFullPath(path));
        string root = isDir ? full : (Path.GetDirectoryName(full) ?? "/");
        List<string> files = isDir
            ? VisibleFiles(root).Where(f => f.EndsWith(".ini", StringComparison.OrdinalIgnoreCase)).OrderBy(f => f, StringComparer.OrdinalIgnoreCase).ToList()
            : new List<string> { full };

        var left = new Notes();
        var profiles = new List<Profile>();
        var jumps = new Dictionary<Profile, string>();
        foreach (string file in files)
        {
            string fileName = Path.GetFileName(file);
            if (fileName.Equals("__FolderData__.ini", StringComparison.OrdinalIgnoreCase) || fileName.Equals("Default.ini", StringComparison.OrdinalIgnoreCase)) continue;
            string dirName = Path.GetDirectoryName(file) ?? "";
            string relative = dirName.Substring(Math.Min(root.Length, dirName.Length)).Trim('\\', '/');
            var segments = new List<string>();
            if (baseFolder.Length > 0) segments.Add(baseFolder);
            segments.AddRange(relative.Split('\\', '/').Where(s => s.Length > 0));
            string folder = ProfileStore.JoinFolder(segments);

            string[] lines;
            try { lines = File.ReadAllLines(file, Encoding.UTF8); }
            catch (Exception) { left.Add("files that could not be read"); continue; }
            var settings = ParseSecureCrtIni(lines);
            if (settings.Count == 0) { left.Add("files that are not session files"); continue; }

            var p = ConvertSecureCrtSession(settings, Path.GetFileNameWithoutExtension(fileName), folder, left, out string jump);
            if (p == null) continue;
            profiles.Add(p);
            jumps[p] = jump;
        }

        // "Session:Name" or "Session:Folder/Name": the last part is the session.
        foreach (var p in profiles)
        {
            string jump = jumps[p];
            if (jump.Length == 0 || p.Type != "SSH") continue;
            string leaf = jump.Split('\\', '/')[^1];
            var via = profiles.FirstOrDefault(o => string.Equals(o.Name, leaf, StringComparison.OrdinalIgnoreCase) && o.Type == "SSH" && !ReferenceEquals(o, p));
            if (via != null)
            {
                var v = via.Section("ssh");
                p.Section("ssh")["proxyJump"] = FormatJumpHost(Profile.Str(v, "user"), Profile.Str(v, "host"), Profile.Int(v, "port", 22));
            }
            else left.Add("jump hosts that are not in this folder");
        }

        var result = new ImportResult();
        result.Profiles.AddRange(profiles);
        result.Left.AddRange(left.Lines());
        return result;
    }

    /// <summary>
    /// The settings of one SecureCRT session file (ConvertFrom-PSTermSecureCrtIni): S strings as text, D values
    /// (eight hex digits) as numbers; Z lists and B binary values are not returned.
    /// </summary>
    internal static Dictionary<string, object> ParseSecureCrtIni(IEnumerable<string> lines)
    {
        var values = new Dictionary<string, object>(StringComparer.OrdinalIgnoreCase);
        foreach (string line in lines)
        {
            Match m = Regex.Match(line, "^\\s*(?<t>[SDZBsdzb]):\"(?<k>[^\"]*)\"=(?<v>.*)$", I);
            if (!m.Success) continue;
            string type = m.Groups["t"].Value.ToUpperInvariant();
            string key = m.Groups["k"].Value;
            string value = m.Groups["v"].Value.TrimEnd('\r', '\n');
            if (type == "S") values[key] = value;
            else if (type == "D" && Regex.IsMatch(value, "^[0-9A-Fa-f]{1,8}$"))
            {
                uint number = Convert.ToUInt32(value, 16);
                values[key] = number > int.MaxValue ? int.MaxValue : (int)number;
            }
        }
        return values;
    }

    /// <summary>One SecureCRT session as a connection, or null for a kind PSTerm has no connection for (counted in left).</summary>
    internal static Profile? ConvertSecureCrtSession(Dictionary<string, object> settings, string name, string folder, Notes left, out string jumpName)
    {
        jumpName = "";
        string Get(string key) => settings.TryGetValue(key, out object? v) ? PsString(v) : "";
        bool Number(string key, out int n) { n = 0; return settings.TryGetValue(key, out object? v) && TryPsInt(v, out n); }

        string protocol = Get("Protocol Name");
        string hostName = Get("Hostname");
        Profile p;
        if (Regex.IsMatch(protocol, "^SSH", I))
        {
            if (hostName.Length == 0) { left.Add("sessions with no host name"); return null; }
            p = Profile.Create(name, "SSH");
            var ssh = p.Section("ssh");
            ssh["host"] = hostName;
            int port = settings.ContainsKey("[SSH2] Port") ? (Number("[SSH2] Port", out int n) ? n : 0) : 22;
            if (port > 0 && port < 65536) ssh["port"] = port;
            if (Get("Username").Length > 0) ssh["user"] = Get("Username");
        }
        else if (Regex.IsMatch(protocol, "^Telnet$", I))
        {
            if (hostName.Length == 0) { left.Add("sessions with no host name"); return null; }
            p = Profile.Create(name, "Telnet");
            var telnet = p.Section("telnet");
            telnet["host"] = hostName;
            if (Number("Port", out int port) && port > 0 && port < 65536) telnet["port"] = port;
        }
        else if (Regex.IsMatch(protocol, "^Serial$", I))
        {
            string line = Get("Com Port");
            if (line.Length == 0) { left.Add("serial sessions with no port"); return null; }
            p = Profile.Create(name, "Serial");
            var serial = p.Section("serial");
            serial["portName"] = line;
            if (Number("Baud Rate", out int baud) && baud > 0) serial["baudRate"] = baud;
            if (Number("Data Bits", out int bits) && bits >= 5 && bits <= 8) serial["dataBits"] = bits;
            if (settings.ContainsKey("Parity"))
                serial["parity"] = (Number("Parity", out int parity) ? parity : 0) switch { 1 => "Odd", 2 => "Even", 3 => "Mark", 4 => "Space", _ => "None" };
            if (settings.ContainsKey("Stop Bits")) serial["stopBits"] = Number("Stop Bits", out int stop) && stop >= 2 ? "Two" : "One";
            if (settings.ContainsKey("Flow Control"))
            {
                int flow = Number("Flow Control", out int f) ? f : 0;
                serial["handshake"] = (flow & 4) != 0 ? "XOnXOff" : (flow & 2) != 0 ? "RequestToSend" : "None";
            }
        }
        else
        {
            left.Add(protocol.Length > 0 ? $"{protocol} sessions" : "sessions of an unknown protocol");
            return null;
        }

        p.Folder = folder;
        Match jm = Regex.Match(Get("Firewall Name"), "^Session:(?<n>.+)$", I);
        if (jm.Success) jumpName = jm.Groups["n"].Value.Trim();
        return p;
    }

    // =========================================================================
    // MobaXterm
    // =========================================================================

    /// <summary>
    /// A MobaXterm export (.mxtsessions, or MobaXterm.ini with its [Bookmarks] sections) as connections, its
    /// folders under "MobaXterm". Throws when the file is missing or has no [Bookmarks] section.
    /// </summary>
    public static ImportResult MobaXterm(string path) => MobaXterm(path, "MobaXterm");

    internal static ImportResult MobaXterm(string path, string baseFolder)
    {
        if (!File.Exists(path)) throw new FileNotFoundException($"'{path}' does not exist.");
        string text = ReadMobaXtermText(path);
        if (!Regex.IsMatch(text, @"^\s*\[Bookmarks", I | RegexOptions.Multiline))
            throw new InvalidDataException("This is not a MobaXterm sessions export (no [Bookmarks] section).");
        return ConvertMobaXtermSessions(Regex.Split(text, "\r?\n"), baseFolder);
    }

    /// <summary>The export is Windows-1252 text; one that was saved as UTF-8 is read as that.</summary>
    internal static string ReadMobaXtermText(string path)
    {
        byte[] bytes = File.ReadAllBytes(path);
        try { return new UTF8Encoding(false, true).GetString(bytes).TrimStart('﻿'); }
        catch (DecoderFallbackException) { }
        Encoding? cp1252 = null;
        try { cp1252 = CodePagesEncodingProvider.Instance.GetEncoding(1252); } catch (Exception) { }
        return (cp1252 ?? Encoding.Latin1).GetString(bytes);
    }

    /// <summary>
    /// The sessions in the lines of a MobaXterm export (ConvertFrom-PSTermMobaXtermSessions). [Bookmarks] and
    /// [Bookmarks_N] are folders (SubRep is the path), each line below is a session:
    ///     Name=#109#0%host%22%user%%...#MobaFont%10%...#0#comment#-1
    /// SSH (type 0) and Telnet (type 1) are read; other kinds are counted.
    /// </summary>
    internal static ImportResult ConvertMobaXtermSessions(IEnumerable<string> lines, string baseFolder = "MobaXterm")
    {
        var left = new Notes();
        var result = new ImportResult();
        string folder = baseFolder;
        bool inBookmarks = false;
        foreach (string raw in lines)
        {
            string line = raw.TrimEnd('\r', '\n');
            // MobaXterm.ini has many other sections ([Misc] holds LastSession=..., a copy of a session line): only
            // the bookmark folders are session lists. An .mxtsessions export holds nothing else.
            Match sm = Regex.Match(line, @"^\s*\[(?<s>[^\]]*)\]\s*$", I);
            if (sm.Success) { folder = baseFolder; inBookmarks = Regex.IsMatch(sm.Groups["s"].Value, @"^Bookmarks(_\d+)?$", I); continue; }
            if (!inBookmarks) continue;
            Match kv = Regex.Match(line, "^(?<k>[^=]+)=(?<v>.*)$", I);
            if (!kv.Success) continue;
            string key = kv.Groups["k"].Value.Trim();
            string value = kv.Groups["v"].Value;

            if (key.Equals("SubRep", StringComparison.OrdinalIgnoreCase))
            {
                var segments = new List<string>();
                if (baseFolder.Length > 0) segments.Add(baseFolder);
                segments.AddRange(value.Split('\\', '/').Where(s => s.Trim().Length > 0));
                folder = ProfileStore.JoinFolder(segments);
                continue;
            }
            if (key.Equals("ImgNum", StringComparison.OrdinalIgnoreCase)) continue;

            // A session value holds the icon and type behind its first '#'.
            Match m = Regex.Match(value, "#(?<icon>\\d+)#(?<g1>[^#]*)(?:#(?<g2>[^#]*))?(?:#(?<mode>[^#]*))?(?:#(?<comment>[^#]*))?", I);
            if (!m.Success) continue;
            string[] fields = m.Groups["g1"].Value.Split('%');
            string comment = m.Groups["comment"].Value.Replace("__DIEZE__", "#").Trim();
            if (fields.Length < 2 || !Regex.IsMatch(fields[0], @"^\d+$")) continue;

            bool PortField(out int port) =>
                int.TryParse(fields.Length > 2 && Regex.IsMatch(fields[2], @"^\d+$") ? fields[2] : "", NumberStyles.None, CultureInfo.InvariantCulture, out port) && port > 0 && port < 65536;

            // Telnet (type 1) has the host, port and user where SSH has them.
            if (fields[0] == "1")
            {
                string telnetHost = fields[1].Trim();
                if (telnetHost.Length == 0) { left.Add("sessions with no host name"); continue; }
                var t = Profile.Create(key.Trim(), "Telnet");
                t.Folder = folder;
                t.Section("telnet")["host"] = telnetHost;
                if (PortField(out int telnetPort)) t.Section("telnet")["port"] = telnetPort;
                if (comment.Length > 0) t.Node["notes"] = comment;
                result.Profiles.Add(t);
                continue;
            }
            if (fields[0] != "0")
            {
                left.Add(fields[0] switch
                {
                    "4" => "RDP sessions",
                    "5" => "VNC sessions",
                    "7" => "SFTP sessions",
                    "10" => "local shell and command sessions",
                    "11" => "browser sessions",
                    "8" => "serial sessions",
                    _ => "sessions of other kinds (FTP, X11, ...)",
                });
                continue;
            }

            string hostName = fields[1].Trim();
            if (hostName.Length == 0) { left.Add("sessions with no host name"); continue; }
            var p = Profile.Create(key.Trim(), "SSH");
            p.Folder = folder;
            var ssh = p.Section("ssh");
            ssh["host"] = hostName;
            if (PortField(out int sshPort)) ssh["port"] = sshPort;
            if (fields.Length > 3 && fields[3].Length > 0 && !fields[3].Equals("<default>", StringComparison.OrdinalIgnoreCase)) ssh["user"] = fields[3].Trim();
            if (comment.Length > 0) p.Node["notes"] = comment;

            // Gateway lists (host, port, user), several hops separated by __PIPE__.
            if (fields.Length > 10 && fields[8].Trim().Length > 0)
            {
                string[] hosts = fields[8].Split("__PIPE__").Where(h => h.Trim().Length > 0).ToArray();
                string[] ports = fields[9].Split("__PIPE__");
                string[] users = fields[10].Split("__PIPE__");
                var hops = new List<string>();
                for (int i = 0; i < hosts.Length; i++)
                {
                    int hopPort = i < ports.Length && Regex.IsMatch(ports[i], @"^\d+$") && int.TryParse(ports[i], NumberStyles.None, CultureInfo.InvariantCulture, out int hp) ? hp : 22;
                    string hopUser = i < users.Length ? users[i].Trim() : "";
                    hops.Add(FormatJumpHost(hopUser, hosts[i].Trim(), hopPort));
                }
                if (hops.Count > 0) ssh["proxyJump"] = string.Join(",", hops);
            }
            result.Profiles.Add(p);
        }
        result.Left.AddRange(left.Lines());
        return result;
    }

    // =========================================================================
    // mRemoteNG
    // =========================================================================

    /// <summary>
    /// An mRemoteNG connection file (confCons.xml, or an XML export) as connections, its folders under "mRemoteNG"
    /// (Import-PSTermMRemoteNG). SSH (1 and 2) and Telnet are read, the other protocols counted; passwords are not
    /// read. Throws when the file is missing, is not such a file, or is completely encrypted.
    /// </summary>
    public static ImportResult MRemoteNG(string path) => MRemoteNG(path, "mRemoteNG");

    internal static ImportResult MRemoteNG(string path, string baseFolder)
    {
        if (!File.Exists(path)) throw new FileNotFoundException($"'{path}' does not exist.");
        XElement top;
        try
        {
            // No DTD and no external entities: the file may come from anywhere.
            var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null };
            using var stream = File.OpenRead(path);
            using var reader = XmlReader.Create(stream, settings);
            top = XDocument.Load(reader).Root!;
        }
        catch (XmlException e)
        {
            throw new InvalidDataException("This file could not be read as XML, so it is not an mRemoteNG connection file (or an old version saved it completely encrypted: export it again without that). " + e.Message, e);
        }
        if (top.Name.LocalName != "Connections")
            throw new InvalidDataException("This is not an mRemoteNG connection file (confCons.xml): it has no <Connections> at the top.");
        if (Attr(top, "FullFileEncryption").Equals("true", StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("This connection file is completely encrypted, so it cannot be read. In mRemoteNG, turn off \"Completely encrypt connection file\" (Tools > Options > Security), then save the connection file again or export it (File > Export to File, as XML) and import that file.");

        var left = new Notes();
        var result = new ImportResult();
        int ssh1 = 0;
        foreach (var node in top.Descendants().Where(e => e.Name.LocalName == "Node"))     // in the order of the file
        {
            if (Attr(node, "Type").Equals("Container", StringComparison.OrdinalIgnoreCase)) continue;

            string protocol = MRemoteNGValue(node, "Protocol");
            if (!Regex.IsMatch(protocol, "^(SSH1|SSH2|Telnet)$", I))
            {
                left.Add(protocol.Length > 0 ? $"{protocol} connections" : "connections of an unknown protocol");
                continue;
            }
            string hostName = Attr(node, "Hostname").Trim();     // mRemoteNG has no inheritance for the address
            if (hostName.Length == 0) { left.Add("connections with no host name"); continue; }
            string name = Attr(node, "Name").Trim();
            if (name.Length == 0) name = hostName;

            string type = protocol.Equals("Telnet", StringComparison.OrdinalIgnoreCase) ? "Telnet" : "SSH";
            var p = Profile.Create(name, type);
            var section = p.Section(type == "Telnet" ? "telnet" : "ssh");
            section["host"] = hostName;
            if (int.TryParse(MRemoteNGValue(node, "Port"), NumberStyles.Integer, CultureInfo.InvariantCulture, out int port) && port > 0 && port < 65536) section["port"] = port;
            if (type == "SSH") section["user"] = MRemoteNGValue(node, "Username");
            p.Node["notes"] = MRemoteNGValue(node, "Descr", "InheritDescription");

            // A "/" in a folder's name would make two folders of it.
            var segments = node.Ancestors().Where(a => a.Name.LocalName == "Node").Reverse()
                .Select(a => Regex.Replace(Attr(a, "Name").Trim(), @"[\\/]", "-")).Prepend(baseFolder).Where(s => s.Length > 0);
            p.Folder = ProfileStore.JoinFolder(segments);
            if (protocol.Equals("SSH1", StringComparison.OrdinalIgnoreCase)) ssh1++;
            result.Profiles.Add(p);
        }
        result.Left.AddRange(left.Lines());
        if (ssh1 > 0) result.Note = $"{ssh1} {(ssh1 == 1 ? "connection" : "connections")} used SSH version 1 in mRemoteNG. PSTerm connects with SSH version 2, so a device that only knows version 1 will refuse.";
        return result;
    }

    private static string Attr(XElement e, string name) => (string?)e.Attribute(name) ?? "";

    /// <summary>A setting of one node. With InheritX="True" it is the folder's above, which may inherit it in turn
    /// (Inherit="True", from very old versions, is all settings at once). At the top a node keeps its own.</summary>
    private static string MRemoteNGValue(XElement node, string name, string? flag = null)
    {
        flag ??= "Inherit" + name;
        bool True(string attribute) => Attr(node, attribute).Equals("true", StringComparison.OrdinalIgnoreCase);
        while (node.Parent?.Name.LocalName == "Node" && (True(flag) || True("Inherit"))) node = node.Parent;
        return Attr(node, name).Trim();
    }

    // =========================================================================
    // Shared helpers
    // =========================================================================

    /// <summary>What was left out, counted by kind, in the order first seen (Add-PSTermImportNote, Get-PSTermImportNoteText).</summary>
    internal sealed class Notes
    {
        private readonly List<string> _order = new();
        private readonly Dictionary<string, int> _counts = new(StringComparer.OrdinalIgnoreCase);

        public void Add(string what)
        {
            if (_counts.TryGetValue(what, out int n)) _counts[what] = n + 1;
            else { _counts[what] = 1; _order.Add(what); }
        }

        public IEnumerable<string> Lines() => _order.Select(k => $"{k} ({_counts[k]})");
    }

    /// <summary>user@host:port as ProxyJump writes it; the port only when it is not 22 (Format-PSTermJumpHost).</summary>
    internal static string FormatJumpHost(string user, string hostName, int port)
    {
        string text = hostName;
        if (user.Length > 0) text = user + "@" + text;
        if (port > 0 && port != 22) text = text + ":" + port.ToString(CultureInfo.InvariantCulture);
        return text;
    }

    /// <summary>A value as PowerShell's [string] would write it.</summary>
    private static string PsString(object? v) => v switch
    {
        null => "",
        string s => s,
        IFormattable f => f.ToString(null, CultureInfo.InvariantCulture),
        _ => v.ToString() ?? "",
    };

    /// <summary>A value as PowerShell's [int] makes it: numbers as they are, text trimmed, "" is 0, "0x1F" is hex,
    /// "22.5" is rounded to even.</summary>
    internal static bool TryPsInt(object? v, out int result)
    {
        result = 0;
        switch (v)
        {
            case null: return true;
            case int i: result = i; return true;
            case long l when l >= int.MinValue && l <= int.MaxValue: result = (int)l; return true;
            case string s:
                s = s.Trim();
                if (s.Length == 0) return true;
                if (int.TryParse(s, NumberStyles.Integer, CultureInfo.InvariantCulture, out result)) return true;
                if (s.StartsWith("0x", StringComparison.OrdinalIgnoreCase) &&
                    int.TryParse(s.AsSpan(2), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out result)) return true;
                if (double.TryParse(s, NumberStyles.Float, CultureInfo.InvariantCulture, out double d))
                {
                    d = Math.Round(d, MidpointRounding.ToEven);
                    if (d >= int.MinValue && d <= int.MaxValue) { result = (int)d; return true; }
                }
                return false;
            default: return false;
        }
    }

    private static int PsInt(object? v)
    {
        if (TryPsInt(v, out int n)) return n;
        string s = PsString(v);
        throw new InvalidCastException($"Cannot convert value \"{s}\" to type \"System.Int32\". Error: \"The input string '{s}' was not in a correct format.\"");
    }

    /// <summary>The file name of a path written on Windows or here: both separators count.</summary>
    private static string WindowsFileName(string path)
    {
        int cut = path.LastIndexOfAny(new[] { '\\', '/' });
        return cut >= 0 ? path.Substring(cut + 1) : path;
    }

    /// <summary>The ANSI code page of the current culture (Windows-1252 for most of Western Europe), else Latin-1.</summary>
    private static Encoding AnsiEncoding()
    {
        try
        {
            int cp = CultureInfo.CurrentCulture.TextInfo.ANSICodePage;
            Encoding? e = cp == 28591 ? Encoding.Latin1 : CodePagesEncodingProvider.Instance.GetEncoding(cp);
            if (e != null) return e;
        }
        catch (Exception) { }
        return Encoding.Latin1;
    }

    private static List<string> ReadLinesQuietly(string path)
    {
        try { return File.ReadAllLines(path).ToList(); }
        catch (Exception) { return new List<string>(); }
    }

    private static string TrimDirSeparators(string path)
    {
        string trimmed = path.TrimEnd('/', Path.DirectorySeparatorChar);
        return trimmed.Length == 0 ? path : trimmed;
    }

    /// <summary>Every file below a folder, leaving out hidden ones (a leading dot), as Get-ChildItem does without -Force.</summary>
    private static IEnumerable<string> VisibleFiles(string dir)
    {
        IEnumerable<string> files, dirs;
        try { files = Directory.GetFiles(dir); dirs = Directory.GetDirectories(dir); }
        catch (Exception) { yield break; }
        foreach (string f in files) if (!Path.GetFileName(f).StartsWith('.')) yield return f;
        foreach (string d in dirs)
            if (!Path.GetFileName(d).StartsWith('.'))
                foreach (string f in VisibleFiles(d)) yield return f;
    }

    private static bool HasWildcard(string s) => s.IndexOfAny(new[] { '*', '?', '[' }) >= 0;

    /// <summary>The files an absolute path pattern names, sorted as ssh sorts them (byte order). Wildcards (* ? [abc])
    /// may stand in any part; they match as PowerShell's -like does, without regard to case, and a wildcard does
    /// not match a hidden name (a leading dot) unless the pattern starts with a dot itself.</summary>
    private static List<string> Glob(string pattern)
    {
        string[] parts = pattern.Split('/', StringSplitOptions.RemoveEmptyEntries);
        var current = new List<string> { pattern.StartsWith('/') ? "/" : Directory.GetCurrentDirectory() };
        for (int i = 0; i < parts.Length; i++)
        {
            bool last = i == parts.Length - 1;
            string part = parts[i];
            var next = new List<string>();
            foreach (string dir in current)
            {
                if (!Directory.Exists(dir)) continue;
                if (!last && !HasWildcard(part))
                {
                    string d = Path.Combine(dir, part);
                    if (Directory.Exists(d)) next.Add(d);
                    continue;
                }
                Regex? like = LikeRegex(part);
                if (like == null) continue;
                bool hiddenToo = part.StartsWith('.') || !HasWildcard(part);
                foreach (string entry in last ? Directory.GetFiles(dir) : Directory.GetDirectories(dir))
                {
                    string name = Path.GetFileName(entry);
                    if (name.StartsWith('.') && !hiddenToo) continue;
                    if (like.IsMatch(name)) next.Add(entry);
                }
            }
            current = next;
        }
        current.Sort(StringComparer.Ordinal);
        return current;
    }

    /// <summary>A PowerShell -like pattern as a regular expression (* ? [set] and ` to escape), or null for a broken pattern.</summary>
    private static Regex? LikeRegex(string pattern)
    {
        var sb = new StringBuilder("^");
        for (int i = 0; i < pattern.Length; i++)
        {
            char c = pattern[i];
            if (c == '`' && i + 1 < pattern.Length) { sb.Append(Regex.Escape(pattern[++i].ToString())); continue; }
            if (c == '*') { sb.Append(".*"); continue; }
            if (c == '?') { sb.Append('.'); continue; }
            if (c == '[')
            {
                int end = pattern.IndexOf(']', i + 1);
                if (end < 0) return null;
                string set = pattern.Substring(i + 1, end - i - 1);
                if (set.Length == 0) return null;
                sb.Append('[').Append(set.Replace("\\", "\\\\").Replace("[", "\\[").Replace("^", "\\^")).Append(']');
                i = end;
                continue;
            }
            sb.Append(Regex.Escape(c.ToString()));
        }
        sb.Append('$');
        try { return new Regex(sb.ToString(), I | RegexOptions.Singleline); }
        catch (ArgumentException) { return null; }
    }
}

// =============================================================================
// CSV
// =============================================================================

/// <summary>A CSV file read as PowerShell's ConvertFrom-Csv reads it: the column names and one row per record
/// (column name -> value, without regard to case; a value the record does not have is "").</summary>
public sealed class CsvTable
{
    public List<string> Columns { get; } = new();
    public List<Dictionary<string, string>> Rows { get; } = new();
}

public static class CsvImport
{
    private const RegexOptions I = RegexOptions.IgnoreCase | RegexOptions.CultureInvariant;

    /// <summary>
    /// Read a CSV file, working out the delimiter (, ; tab |) from the header line (Read-PSTermCsv). UTF-8 if it is
    /// UTF-8, else Latin-1: an Excel "CSV" saved on a German Windows is not UTF-8.
    /// </summary>
    public static CsvTable Read(string path)
    {
        byte[] bytes = File.ReadAllBytes(path);
        string text;
        try { text = new UTF8Encoding(false, true).GetString(bytes); }
        catch (DecoderFallbackException) { text = Encoding.Latin1.GetString(bytes); }
        text = text.TrimStart('﻿');
        string firstLine = Regex.Split(text, "\r?\n")[0];
        char delimiter = ',';
        int best = -1;
        foreach (char candidate in new[] { ',', ';', '\t', '|' })
        {
            int count = firstLine.Count(ch => ch == candidate);
            if (count > best) { best = count; delimiter = candidate; }
        }

        var table = new CsvTable();
        var parser = new CsvParser(text, delimiter);
        List<string>? header = parser.ReadHeader();
        if (header != null)
        {
            List<string>? values;
            while ((values = parser.ReadRecord()) != null)
            {
                if (values.Count == 1 && values[0].Length == 0) continue;     // a blank line
                table.Rows.Add(BuildRow(header, values));
            }
        }
        if (table.Rows.Count > 0) table.Columns.AddRange(table.Rows[0].Keys);
        else table.Columns.AddRange(firstLine.Split(delimiter));
        return table;
    }

    // The properties ConvertFrom-Csv makes from one record: a blank column name becomes H1, H2, ... ; values past the
    // last column are dropped; a column the record has no value for gets none ("" here).
    private static Dictionary<string, string> BuildRow(List<string> header, List<string> values)
    {
        var row = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        int unnamed = 1;
        for (int i = 0; i < header.Count; i++)
        {
            string name = header[i];
            if (name.Length == 0) name = "H" + unnamed++;
            if (!row.ContainsKey(name)) row[name] = i < values.Count ? values[i] : "";
        }
        return row;
    }

    /// <summary>Guess which column holds what, from the header names, English or German (Get-PSTermCsvGuess).</summary>
    public static (string Host, string Name, string Notes, string Folder) Guess(IReadOnlyList<string> columns)
    {
        string Find(params string[] patterns)
        {
            foreach (string pattern in patterns)
                foreach (string c in columns)
                    if (Regex.IsMatch(c ?? "", pattern, I)) return c ?? "";
            return "";
        }
        return (
            Find("^ip[- ]?adress", "^ip[- ]?address", "^address", "^host(name)?$", "^ip$", "adress"),
            Find("^dns[- ]?name", "^name$", "^hostname$", "^device", "^bezeichnung"),
            Find("^beschreibung", "^description", "^comment", "^notes?$", "^kommentar"),
            Find("^folder$", "^ordner$", "^group$", "^gruppe$", "^site$", "^standort$", "^rolle$", "^role$"));
    }

    /// <summary>
    /// The rows as connections, not yet saved (ConvertFrom-PSTermCsvRows). A row without an address is skipped; one
    /// without a name is named by its address and marked for automatic naming. The values of the groupBy column
    /// become subfolders of baseFolder. Each connection starts from its folder's default settings.
    /// </summary>
    public static List<Profile> ToProfiles(ProfileStore store, CsvTable table, string hostColumn, string nameColumn, string notesColumn,
        string type, string baseFolder, string groupBy, bool stripPrefixLength)
    {
        type ??= "";
        if (type.Length > 0)
        {
            string? known = new[] { "SSH", "Telnet", "Serial", "Shell" }.FirstOrDefault(t => t.Equals(type, StringComparison.OrdinalIgnoreCase));
            type = known ?? throw new ArgumentException($"'{type}' is not a connection type (SSH, Telnet, Serial or Shell).", nameof(type));
        }
        baseFolder ??= "";

        var profiles = new List<Profile>();
        foreach (var row in table.Rows)
        {
            string Value(string? column) =>
                !string.IsNullOrEmpty(column) && row.TryGetValue(column, out string? v) ? (v ?? "").Trim() : "";

            string address = Value(hostColumn);
            if (address.Length == 0) continue;
            // NetBox exports 10.0.0.5/24; the prefix length is not part of the address.
            if (stripPrefixLength) address = Regex.Replace(address, @"/\d+$", "", I);

            string name = Value(nameColumn);
            string notes = Value(notesColumn);
            string folder = baseFolder;
            string group = Value(groupBy);
            if (group.Length > 0) folder = ProfileStore.JoinFolder(new[] { folder, Regex.Replace(group, @"[\\/]", "-") });

            var p = NewInFolder(store, folder, name.Length > 0 ? name : address, type);
            if (type == "Telnet") p.Section("telnet")["host"] = address;
            else p.Section("ssh")["host"] = address;
            if (name.Length == 0) p.Node["autoName"] = true;
            p.Node["notes"] = notes;
            profiles.Add(p);
        }
        return profiles;
    }

    // ---- a new connection that starts from its folder's defaults (New-PSTermProfileInFolder) ----

    private static Profile NewInFolder(ProfileStore store, string folder, string name, string type)
    {
        JsonObject? defaults = FolderDefaults(store, folder);
        string chosen = type.Length > 0 ? type : defaults != null ? Profile.Str(defaults, "type", "SSH") : "SSH";
        var p = Profile.Create(name, chosen);
        p.Folder = folder;
        if (defaults == null) return p;

        var copy = (JsonObject)defaults.DeepClone();
        // What makes a connection itself (its address, port name, command line) is not copied.
        foreach (var (section, keep) in new[] { ("ssh", "host"), ("telnet", "host"), ("serial", "portName"), ("shell", "commandLine") })
        {
            if (copy[section] is not JsonObject from) continue;
            var to = p.Section(section);
            foreach (var kv in from.ToList())
                if (!kv.Key.Equals(keep, StringComparison.OrdinalIgnoreCase)) to[kv.Key] = kv.Value?.DeepClone();
        }
        // Colours, highlighting and the width are not copied: they follow the folder.
        var followFolder = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "theme", "scheme", "foreground", "background", "cursor", "highlight", "columns" };
        foreach (string section in new[] { "terminal", "logging", "autoEnable" })
        {
            if (copy[section] is not JsonObject from) continue;
            var to = p.Section(section);
            foreach (var kv in from.ToList())
                if (!(section == "terminal" && followFolder.Contains(kv.Key))) to[kv.Key] = kv.Value?.DeepClone();
        }
        var autoInput = new JsonArray();
        if (copy["autoInput"] is JsonArray inputs) foreach (var n in inputs) autoInput.Add(n?.DeepClone());
        else if (copy["autoInput"] is JsonNode single) autoInput.Add(single.DeepClone());
        p.Node["autoInput"] = autoInput;
        p.Node["mark"] = Profile.Str(copy, "mark");
        p.Node["autoReconnect"] = Profile.Bool(copy, "autoReconnect", false);
        if (copy.ContainsKey("devicePreset")) p.Node["devicePreset"] = Profile.Str(copy, "devicePreset");
        p.Section("ssh")["autoAcceptHostKey"] = false;
        return p;
    }

    /// <summary>The defaults of the nearest folder at or above a path that has any, or null (Get-PSTermFolderDefaults).</summary>
    private static JsonObject? FolderDefaults(ProfileStore store, string path)
    {
        string current = ProfileStore.JoinFolder(ProfileStore.SplitFolder(path));
        while (current.Length > 0)
        {
            if (store.RootRecord["folders"] is JsonArray folders)
                foreach (var n in folders)
                    if (n is JsonObject record && string.Equals(Profile.Str(record, "path"), current, StringComparison.OrdinalIgnoreCase))
                    {
                        if (record["defaults"] is JsonObject d) return d;
                        break;
                    }
            current = ProfileStore.ParentFolder(current);
        }
        return null;
    }

    /// <summary>The reader of PowerShell's ConvertFrom-Csv (ImportCsvHelper), rule for rule.</summary>
    private sealed class CsvParser
    {
        private readonly string _text;
        private readonly char _delimiter;
        private int _pos;

        public CsvParser(string text, char delimiter) { _text = text; _delimiter = delimiter; }

        private bool Eof => _pos >= _text.Length;
        private char ReadChar() => _text[_pos++];
        private bool Peek(char c) => !Eof && _text[_pos] == c;

        private bool IsNewLine(char ch, out string newLine)
        {
            newLine = "";
            if (ch == '\r') { if (Peek('\n')) { ReadChar(); newLine = "\r\n"; } else newLine = "\r"; return true; }
            if (ch == '\n') { newLine = "\n"; return true; }
            return false;
        }

        private void ReadLine()
        {
            while (!Eof) if (IsNewLine(ReadChar(), out _)) return;
        }

        /// <summary>
        /// The column names: a first line starting with '#' is type information and passed over, and so is every record
        /// before the header whose first field starts with '#' ("#Fields: a,b" is a W3C header: the names follow).
        /// Trailing empty names are dropped. Two columns with one name (without regard to case) are an error.
        /// </summary>
        public List<string>? ReadHeader()
        {
            if (Peek('#')) ReadLine();
            List<string>? header = null;
            while (header == null && !Eof)
            {
                var values = ReadRecord();
                if (values == null) break;
                while (values.Count > 1 && values[^1].Length == 0) values.RemoveAt(values.Count - 1);
                if (values.Count > 0 && values[0].StartsWith("#Fields: ", StringComparison.Ordinal)) { values[0] = values[0].Substring(9); header = values; }
                else if (values.Count > 0 && values[0].StartsWith('#')) continue;
                else header = values;
            }
            if (header != null)
            {
                var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                foreach (string name in header)
                    if (name.Length > 0 && !names.Add(name)) throw new InvalidDataException($"The member \"{name}\" is already present.");
            }
            return header;
        }

        /// <summary>
        /// The fields of the next record, or null at the end. Quotes as in RFC 4180 (a field may run over several
        /// lines); blanks before a field are skipped, blanks after it only when nothing but blanks follows the first
        /// one; a quote inside an unquoted field is kept as it is.
        /// </summary>
        public List<string>? ReadRecord()
        {
            if (Eof) return null;
            var result = new List<string>();
            var current = new StringBuilder();
            bool inQuote = false;
            while (!Eof)
            {
                char ch = ReadChar();
                if (ch == _delimiter)
                {
                    if (inQuote) current.Append(ch);
                    else { result.Add(current.ToString()); current.Clear(); }
                }
                else if (ch == '"')
                {
                    if (inQuote)
                    {
                        if (Peek('"')) { ReadChar(); current.Append('"'); }
                        else
                        {
                            inQuote = false;
                            bool end = ReadTillNextDelimiter(current, true);
                            result.Add(current.ToString()); current.Clear();
                            if (end) break;
                        }
                    }
                    else if (current.Length == 0) inQuote = true;
                    else
                    {
                        current.Append(ch);
                        bool end = ReadTillNextDelimiter(current, false);
                        result.Add(current.ToString()); current.Clear();
                        if (end) break;
                    }
                }
                else if (ch == ' ' || ch == '\t')
                {
                    if (inQuote) current.Append(ch);
                    else if (current.Length == 0) continue;
                    else
                    {
                        current.Append(ch);
                        bool end = ReadTillNextDelimiter(current, true);
                        result.Add(current.ToString()); current.Clear();
                        if (end) break;
                    }
                }
                else if (IsNewLine(ch, out string newLine))
                {
                    if (inQuote) current.Append(newLine);
                    else { result.Add(current.ToString()); current.Clear(); break; }
                }
                else current.Append(ch);
            }
            if (current.Length != 0) result.Add(current.ToString());
            return result;
        }

        // The rest of a field up to the delimiter or the end of the line; returns true at the end of the record.
        private bool ReadTillNextDelimiter(StringBuilder current, bool eatTrailingBlanks)
        {
            var temp = new StringBuilder();
            bool nonBlank = false;
            bool endOfRecord = false;
            while (true)
            {
                if (Eof) { endOfRecord = true; break; }
                char ch = ReadChar();
                if (ch == _delimiter) break;
                if (IsNewLine(ch, out _)) { endOfRecord = true; break; }
                temp.Append(ch);
                if (ch != ' ' && ch != '\t') nonBlank = true;
            }
            if (!(eatTrailingBlanks && !nonBlank)) current.Append(temp);
            return endOfRecord;
        }
    }
}
