// PSTerm for macOS - ProfileStore.cs
// Saved connections, in the same profiles.json the Windows build writes
// (src/Profiles.ps1, schema version 2). Every field this build does not use yet is
// kept as it was read, so a store copied between a PC and a Mac loses nothing.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace PSTerm.Desktop.Profiles;

public static class DataPaths
{
    /// <summary>
    /// Where PSTerm keeps its data: $PSTERM_HOME when set, otherwise
    /// ~/Library/Application Support/PSTerm. (The Windows build keeps it beside the program,
    /// which a signed macOS app bundle cannot do.)
    /// </summary>
    public static string Root
    {
        get
        {
            string? home = Environment.GetEnvironmentVariable("PSTERM_HOME");
            if (!string.IsNullOrWhiteSpace(home)) return home;
            return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "PSTerm");
        }
    }

    public static string ProfilesFile => Path.Combine(ProfileFolder, "profiles.json");
    public static string LogsFolder => Path.Combine(Root, "Logs");

    // ---- the profile folder (src/Settings.ps1: Get-PSTermProfileFolder and the list of Menu > Profile) ----

    /// <summary>profile-location.txt in the PSTerm folder names another profile folder, as on Windows.</summary>
    public static string PointerFile => Path.Combine(Root, "profile-location.txt");
    public static string ListFile => Path.Combine(Root, "profile-folders.json");
    public static string DefaultProfileFolder => Path.Combine(Root, "Profiles");

    /// <summary>The files that belong to a profile, taken along when a new folder is started with a copy.</summary>
    public static readonly string[] ProfileFiles = { "profiles.json", "credentials.dat", "settings.json", "snippets.json", "highlights.json", "mac-settings.json" };

    /// <summary>The profile folder as typed in Settings ("" = the Profiles folder in the PSTerm folder).</summary>
    public static string ProfileFolderText
    {
        get
        {
            try
            {
                if (File.Exists(PointerFile))
                    foreach (string line in File.ReadAllLines(PointerFile))
                    {
                        string text = line.Trim().Trim('"');
                        if (text.Length > 0 && !text.StartsWith('#')) return text;
                    }
            }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
            return "";
        }
    }

    /// <summary>The folder with the user's own files: connections, settings, snippets, highlight rules.</summary>
    public static string ProfileFolder => Resolve(ProfileFolderText);

    /// <summary>A profile folder as typed: %VARIABLES% and ~ are expanded, a relative path counts from the PSTerm folder.</summary>
    public static string Resolve(string text)
    {
        text = (text ?? "").Trim().Trim('"');
        if (text.Length == 0) return DefaultProfileFolder;
        text = Environment.ExpandEnvironmentVariables(text);
        string home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        if (text == "~") text = home;
        else if (text.StartsWith("~/")) text = Path.Combine(home, text.Substring(2));
        try { return Path.GetFullPath(Path.Combine(Root, text)); }
        catch (Exception) { return text; }
    }

    public static bool SameFolder(string a, string b)
        => string.Equals(a.TrimEnd('/', '\\'), b.TrimEnd('/', '\\'), OperatingSystem.IsLinux() ? StringComparison.Ordinal : StringComparison.OrdinalIgnoreCase);

    /// <summary>Point PSTerm at another profile folder ("" = back to the Profiles folder), as Set-PSTermProfileFolder does.</summary>
    public static void SetProfileFolder(string text)
    {
        text = (text ?? "").Trim();
        if (text.Length == 0 || SameFolder(Resolve(text), DefaultProfileFolder))
        {
            if (File.Exists(PointerFile)) File.Delete(PointerFile);
            return;
        }
        Directory.CreateDirectory(Root);
        File.WriteAllText(PointerFile, "# Where PSTerm keeps connections, credentials, settings and snippets (Settings > General).\n" +
            "# Delete this file to use the Profiles folder in the PSTerm folder again.\n" + text + "\n", new System.Text.UTF8Encoding(false));
    }

    /// <summary>Copy the profile's files to another folder; a file already there is left as it is.</summary>
    public static void CopyProfileFiles(string from, string to)
    {
        Directory.CreateDirectory(to);
        foreach (string name in ProfileFiles)
        {
            string source = Path.Combine(from, name), target = Path.Combine(to, name);
            if (File.Exists(source) && !File.Exists(target)) File.Copy(source, target);
        }
    }

    public sealed record ProfileEntry(string Name, string Folder, bool Current);

    /// <summary>
    /// The profile folders to switch between, Default first (Get-PSTermProfileList). The one in use is marked;
    /// one in use that is not on the list is added to what is returned unless <paramref name="saved"/>.
    /// </summary>
    public static List<ProfileEntry> ProfileList(bool saved = false)
    {
        var raw = new List<(string Name, string Folder)> { ("Default", "") };
        try
        {
            if (File.Exists(ListFile) && JsonNode.Parse(File.ReadAllText(ListFile).TrimStart('\uFEFF')) is JsonArray arr)
                foreach (var n in arr)
                {
                    string folder = (n?["folder"]?.GetValue<string>() ?? "").Trim();
                    if (folder.Length == 0) continue;
                    string name = (n?["name"]?.GetValue<string>() ?? "").Trim();
                    if (name.Length == 0) name = folder.TrimEnd('/', '\\').Split('/', '\\').Last();
                    raw.Add((name, folder));
                }
        }
        catch (Exception) { }
        string current = ProfileFolder;
        bool found = false;
        var list = new List<ProfileEntry>();
        foreach (var (name, folder) in raw)
        {
            bool isCurrent = !found && SameFolder(Resolve(folder), current);
            found |= isCurrent;
            list.Add(new ProfileEntry(name, folder, isCurrent));
        }
        if (!found && !saved) list.Add(new ProfileEntry(Path.GetFileName(current.TrimEnd('/')), current, true));
        return list;
    }

    /// <summary>Keep the list (Default is not written: it is always there), as Save-PSTermProfileList does.</summary>
    public static void SaveProfileList(IEnumerable<ProfileEntry> list)
    {
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var arr = new JsonArray();
        foreach (var e in list)
        {
            if (e.Folder.Trim().Length == 0 || !seen.Add(Resolve(e.Folder).TrimEnd('/'))) continue;
            arr.Add(new JsonObject { ["name"] = e.Name, ["folder"] = e.Folder.Trim() });
        }
        Directory.CreateDirectory(Root);
        File.WriteAllText(ListFile, arr.ToJsonString(new JsonSerializerOptions { WriteIndented = true }), new System.Text.UTF8Encoding(false));
    }

    /// <summary>The name of the profile in use: "" for Default.</summary>
    public static string ProfileName => ProfileList().FirstOrDefault(e => e.Current) is { Folder.Length: > 0 } c ? c.Name : "";
}

public sealed class ProfileStore
{
    public const int SchemaVersion = 2;

    private readonly string _path;
    private JsonObject _root;

    public List<Profile> Profiles { get; } = new();

    private ProfileStore(string path, JsonObject root)
    {
        _path = path;
        _root = root;
        if (_root["profiles"] is JsonArray arr)
            foreach (JsonNode? n in arr)
                if (n is JsonObject o) Profiles.Add(new Profile(o));
    }

    public string FilePath => _path;

    public static ProfileStore Load(string? path = null)
    {
        path ??= DataPaths.ProfilesFile;
        JsonObject? root = null;
        if (File.Exists(path))
        {
            string text = File.ReadAllText(path);
            // PowerShell may write a byte order mark.
            if (text.Length > 0 && text[0] == '﻿') text = text.Substring(1);
            JsonNode? parsed = JsonNode.Parse(text, documentOptions: new JsonDocumentOptions { AllowTrailingCommas = true, CommentHandling = JsonCommentHandling.Skip });
            // Anything but a v2 store is refused rather than read as empty: the first save would replace it.
            if (parsed is JsonArray || (parsed is JsonObject o && o["version"] == null))
                throw new InvalidDataException("This connection list is in the format of PSTerm 1.x. Open it once with PSTerm on Windows, which updates it, then copy it here again.");
            root = parsed as JsonObject;
            if (parsed != null && root == null)
                throw new InvalidDataException("The connection list is not a JSON object.");
            // A file edited by hand may hold one connection as an object rather than a list (Windows reads that too).
            if (root != null && root["profiles"] is JsonObject single)
            {
                root.Remove("profiles");
                root["profiles"] = new JsonArray(single);
            }
            else if (root != null && root["profiles"] != null && root["profiles"] is not JsonArray)
                throw new InvalidDataException("\"profiles\" in the connection list is not a list.");
        }
        root ??= new JsonObject
        {
            ["version"] = SchemaVersion,
            ["folders"] = new JsonArray(),
            ["pinned"] = new JsonArray(),
            ["credentials"] = new JsonArray(),
            ["profiles"] = new JsonArray(),
        };
        return new ProfileStore(path, root);
    }

    // ---- folders, pins and separators: the same records as the Windows build (src/Store.ps1) ----

    private JsonArray RootArray(string key)
    {
        if (_root[key] is not JsonArray arr) { arr = new JsonArray(); _root[key] = arr; }
        return arr;
    }

    /// <summary>The saved credentials (name, username, secretKey), as the Windows build keeps them.</summary>
    public IEnumerable<JsonObject> Credentials() => RootArray("credentials").OfType<JsonObject>();

    /// <summary>Add or change a saved credential (Set-PSTermCredential). The password goes to the system's
    /// password store; an empty one on an existing credential means "unchanged", so a rename needs no retyping.</summary>
    public JsonObject SetCredential(string? id, string name, string username, string? secret, out string? problem)
    {
        problem = null;
        JsonObject? existing = string.IsNullOrEmpty(id) ? null : Credentials().FirstOrDefault(c => Profile.Str(c, "id") == id);
        bool isNew = existing == null;
        if (existing == null)
        {
            existing = new JsonObject { ["id"] = Guid.NewGuid().ToString("N"), ["name"] = name, ["username"] = username, ["secretKey"] = "" };
            RootArray("credentials").Add(existing);
        }
        existing["name"] = name;
        existing["username"] = username;
        existing["secretKey"] = "cred:" + Profile.Str(existing, "id");
        if (!string.IsNullOrEmpty(secret) || (isNew && secret != null))
            problem = SecretStore.Set(Profile.Str(existing, "secretKey"), secret);
        return existing;
    }

    /// <summary>Everything that logs in or enables with a credential: the connections and the folders' settings.</summary>
    private IEnumerable<JsonObject> LoginHolders()
    {
        foreach (var p in Profiles) yield return p.Node;
        if (_root["folders"] is JsonArray arr)
            foreach (var f in arr.OfType<JsonObject>())
                if (f["defaults"] is JsonObject d) yield return d;
    }

    private static bool Uses(JsonObject p, string id)
        => Profile.Str(p, "loginCredentialId") == id
           || (p["autoEnable"] is JsonObject e && Profile.Str(e, "credentialId") == id)
           || (p["ssh"] is JsonObject s && Profile.Str(s, "passphraseCredentialId") == id);

    /// <summary>How many connections and folders point at a saved credential.</summary>
    public (int Connections, int Folders) CredentialUse(string id)
        => (Profiles.Count(p => Uses(p.Node, id)),
            _root["folders"] is JsonArray arr ? arr.OfType<JsonObject>().Count(f => f["defaults"] is JsonObject d && Uses(d, id)) : 0);

    /// <summary>Delete a saved credential and its password. What pointed at it no longer does; a user name
    /// is not a secret and stays where it was used.</summary>
    public void RemoveCredential(string id)
    {
        var credential = Credentials().FirstOrDefault(c => Profile.Str(c, "id") == id);
        if (credential == null) return;
        SecretStore.Remove(Profile.Str(credential, "secretKey"));
        RootArray("credentials").Remove(credential);
        foreach (var p in LoginHolders())
        {
            if (p["autoEnable"] is JsonObject e && Profile.Str(e, "credentialId") == id) e["credentialId"] = "";
            if (p["ssh"] is JsonObject s && Profile.Str(s, "passphraseCredentialId") == id) s["passphraseCredentialId"] = "";
            if (Profile.Str(p, "loginCredentialId") == id)
            {
                p["loginCredentialId"] = "";
                string user = Profile.Str(credential, "username");
                if (user.Length > 0)
                {
                    if (p["ssh"] is not JsonObject ssh) { ssh = new JsonObject(); p["ssh"] = ssh; }
                    if (Profile.Str(ssh, "user").Length == 0) ssh["user"] = user;
                }
            }
        }
    }

    /// <summary>A store with nothing in it, for code that may run without one.</summary>
    public static ProfileStore Empty => new ProfileStore(System.IO.Path.Combine(System.IO.Path.GetTempPath(), "psterm-none.json"), new JsonObject());

    /// <summary>The top level of the store: it carries the top level's sort choice.</summary>
    public JsonObject RootRecord => _root;

    /// <summary>The names of the saved passwords the list refers to: each connection's, folder's and credential's.</summary>
    public IEnumerable<string> SecretKeys()
    {
        IEnumerable<string> Walk(JsonNode? node)
        {
            if (node is JsonObject o)
            {
                foreach (var (k, v) in o)
                {
                    if ((k == "credentialKey" || k == "secretKey") && v is JsonValue jv && jv.TryGetValue<string>(out var s) && s.Length > 0) yield return s;
                    foreach (var inner in Walk(v)) yield return inner;
                }
            }
            else if (node is JsonArray a)
                foreach (var n in a) foreach (var inner in Walk(n)) yield return inner;
        }
        foreach (var p in Profiles) foreach (var k in Walk(p.Node)) yield return k;
        foreach (var k in Walk(_root)) yield return k;
    }

    /// <summary>The folder record for a path (sort choice, place number, defaults), or null.</summary>
    public JsonObject? FolderRecord(string path)
    {
        if (_root["folders"] is JsonArray arr)
            foreach (JsonNode? n in arr)
                if (n is JsonObject o && string.Equals(Profile.Str(o, "path"), path, StringComparison.Ordinal)) return o;
        return null;
    }

    public static string[] SplitFolder(string? path) => (path ?? "").Split(new[] { '/', '\\' }, StringSplitOptions.RemoveEmptyEntries);
    public static string JoinFolder(IEnumerable<string> segments) => string.Join("/", segments.Where(s => s.Length > 0));

    public static string ParentFolder(string path)
    {
        var parts = SplitFolder(path);
        return parts.Length <= 1 ? "" : JoinFolder(parts.Take(parts.Length - 1));
    }

    /// <summary>Make sure a folder and its parents exist as records (Add-PSTermFolder).</summary>
    public JsonObject? AddFolder(string path)
    {
        var parts = SplitFolder(path);
        if (parts.Length == 0) return null;
        for (int i = 1; i <= parts.Length; i++)
        {
            string current = JoinFolder(parts.Take(i));
            if (FolderRecord(current) == null) RootArray("folders").Add(new JsonObject { ["path"] = current, ["defaults"] = null });
        }
        return FolderRecord(JoinFolder(parts));
    }

    /// <summary>Delete an empty folder record (and the empty ones below it).</summary>
    public void RemoveEmptyFolder(string path)
    {
        bool Inside(string p) => string.Equals(p, path, StringComparison.Ordinal) || p.StartsWith(path + "/", StringComparison.Ordinal);
        var arr = RootArray("folders");
        foreach (var n in arr.ToList())
            if (n is JsonObject o && Inside(Profile.Str(o, "path"))) arr.Remove(n);
        if (_root["separators"] is JsonArray seps)
            foreach (var n in seps.ToList())
                if (n is JsonObject o && Inside(Profile.Str(o, "folder"))) seps.Remove(n);
    }

    /// <summary>Every folder that exists: recorded ones, ones connections sit in, and their parents.</summary>
    public SortedSet<string> AllFolderPaths()
    {
        var set = new SortedSet<string>(StringComparer.OrdinalIgnoreCase);
        void Add(string p)
        {
            var parts = SplitFolder(p);
            for (int i = 1; i <= parts.Length; i++) set.Add(JoinFolder(parts.Take(i)));
        }
        if (_root["folders"] is JsonArray arr)
            foreach (JsonNode? n in arr)
                if (n is JsonObject o) Add(Profile.Str(o, "path"));
        foreach (var p in Profiles) Add(p.Folder);
        return set;
    }

    public List<string> Pinned()
    {
        var list = new List<string>();
        if (_root["pinned"] is JsonArray arr)
            foreach (JsonNode? n in arr)
                if (n is JsonValue v && v.TryGetValue(out string? id) && !string.IsNullOrEmpty(id)) list.Add(id);
        return list;
    }

    public bool IsPinned(string id) => Pinned().Contains(id);

    public void SetPinned(string id, bool pinned)
    {
        var rest = Pinned().Where(i => i != id).ToList();
        if (pinned) rest.Add(id);
        var arr = new JsonArray();
        foreach (var i in rest) arr.Add(i);
        _root["pinned"] = arr;
    }

    public List<JsonObject> Separators()
    {
        var list = new List<JsonObject>();
        if (_root["separators"] is JsonArray arr)
            foreach (JsonNode? n in arr)
                if (n is JsonObject o) list.Add(o);
        return list;
    }

    public IEnumerable<string> Folders()
    {
        var set = new SortedSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var p in Profiles) if (!string.IsNullOrEmpty(p.Folder)) set.Add(p.Folder);
        if (_root["folders"] is JsonArray arr)
            foreach (JsonNode? n in arr)
                if (n is JsonObject o && o["path"]?.GetValue<string>() is string s && s.Length > 0) set.Add(s);
        return set;
    }

    public void Add(Profile p)
    {
        Profiles.Add(p);
        Array().Add(p.Node);
    }

    public void Remove(Profile p)
    {
        Profiles.Remove(p);
        Array().Remove(p.Node);
        if (IsPinned(p.Id)) SetPinned(p.Id, false);
    }

    private JsonArray Array()
    {
        if (_root["profiles"] is not JsonArray arr) { arr = new JsonArray(); _root["profiles"] = arr; }
        return arr;
    }

    /// <summary>Write the store: to a temporary file first, then over the old one, so a crash
    /// half way through never leaves a damaged file.</summary>
    public void Save()
    {
        Directory.CreateDirectory(Path.GetDirectoryName(_path)!);
        string temp = _path + ".tmp";
        string json = _root.ToJsonString(new JsonSerializerOptions { WriteIndented = true });
        File.WriteAllText(temp, json, new System.Text.UTF8Encoding(false));
        File.Move(temp, _path, true);
    }
}

/// <summary>One saved connection: a typed view of its JSON record.</summary>
public sealed class Profile
{
    public JsonObject Node { get; }

    public Profile(JsonObject node) { Node = node; }

    /// <summary>A new connection with every field defaulted, as New-PSTermProfile makes it.</summary>
    public static Profile Create(string name, string type)
    {
        var o = new JsonObject
        {
            ["id"] = Guid.NewGuid().ToString("N"),
            ["name"] = name,
            ["folder"] = "",
            ["type"] = type,
            ["notes"] = "",
            ["autoName"] = false,
            ["dnsDomain"] = "",
            ["mark"] = "",
            ["autoReconnect"] = false,
            ["devicePreset"] = "",
            ["ssh"] = new JsonObject
            {
                ["host"] = "", ["user"] = "", ["port"] = 22, ["identityFile"] = "", ["certificateFile"] = "",
                ["passphraseCredentialId"] = "", ["identitiesOnly"] = false, ["rsaSha1"] = false, ["proxyJump"] = "",
                ["forwardAgent"] = false, ["compression"] = false, ["allowLegacyAlgorithms"] = false,
                ["autoAcceptHostKey"] = false, ["keepAliveSeconds"] = 30, ["remoteCommand"] = "", ["extraOptions"] = new JsonArray(),
            },
            ["telnet"] = new JsonObject
            {
                ["host"] = "", ["port"] = 23, ["terminalType"] = "xterm-256color", ["activeNegotiation"] = true, ["binary"] = true, ["keepAliveSeconds"] = 0,
            },
            ["serial"] = new JsonObject
            {
                ["portName"] = "", ["baudRate"] = 9600, ["dataBits"] = 8, ["parity"] = "None", ["stopBits"] = "One",
                ["handshake"] = "None", ["dtrEnable"] = true, ["rtsEnable"] = true, ["reconnect"] = true,
            },
            ["shell"] = new JsonObject { ["commandLine"] = "", ["workingDirectory"] = "" },
            ["terminal"] = new JsonObject
            {
                ["scheme"] = "", ["foreground"] = "", ["background"] = "", ["cursor"] = "", ["highlight"] = "", ["columns"] = "",
                ["encoding"] = "Utf8", ["scrollback"] = 10000, ["backspace"] = "Delete", ["functionKeys"] = "Xterm",
                ["altSendsEscape"] = true, ["ctrlCAbort"] = true, ["enterSendsCrLf"] = false, ["theme"] = "Dark",
                ["fontFamily"] = "Consolas", ["fontSize"] = 10.5,
            },
            ["logging"] = new JsonObject
            {
                ["enabled"] = false, ["pathTemplate"] = "Logs\\{name}-{date}.log", ["format"] = "PlainText",
                ["includeInput"] = false, ["maskPasswords"] = true, ["maxBytes"] = 0, ["append"] = true,
            },
            ["autoInput"] = new JsonArray(),
            ["autoEnable"] = new JsonObject { ["enabled"] = false, ["command"] = "enable", ["delayMs"] = 500, ["credentialId"] = "", ["useUsername"] = false },
            ["credentialKey"] = "",
            ["loginCredentialId"] = "",
        };
        return new Profile(o);
    }

    public string Id => Str(Node, "id");
    public string Name { get => Str(Node, "name"); set => Node["name"] = value; }
    public string Folder { get => Str(Node, "folder"); set => Node["folder"] = value; }
    /// <summary>SSH, Telnet, Serial or Shell.</summary>
    public string Type { get => Str(Node, "type", "SSH"); set => Node["type"] = value; }

    public JsonObject Section(string name)
    {
        if (Node[name] is JsonObject o) return o;
        o = new JsonObject();
        Node[name] = o;
        return o;
    }

    public string Summary => Type switch
    {
        "SSH" => (Str(Section("ssh"), "user") is { Length: > 0 } u ? u + "@" : "") + Str(Section("ssh"), "host") + PortSuffix(Int(Section("ssh"), "port", 22), 22),
        "Telnet" => "telnet " + Str(Section("telnet"), "host") + PortSuffix(Int(Section("telnet"), "port", 23), 23),
        "Serial" => Str(Section("serial"), "portName") + " @ " + Int(Section("serial"), "baudRate", 9600),
        _ => "local shell",
    };

    /// <summary>The host or port the connection goes to, as the Windows session list shows it
    /// (Get-PSTermProfileTarget).</summary>
    public string Target => Type switch
    {
        "SSH" => (Str(Section("ssh"), "user") is { Length: > 0 } u ? u + "@" : "") + Str(Section("ssh"), "host") + PortSuffix(Int(Section("ssh"), "port", 22), 22),
        "Telnet" => Str(Section("telnet"), "host") + PortSuffix(Int(Section("telnet"), "port", 23), 23),
        "Serial" => Str(Section("serial"), "portName") + " @ " + Int(Section("serial"), "baudRate", 9600),
        "Shell" => Str(Section("shell"), "commandLine"),
        _ => "",
    };

    private static string PortSuffix(int port, int standard) => port > 0 && port != standard ? ":" + port : "";

    // ---- tolerant readers: the file is edited by hand and written by PowerShell ----

    public static string Str(JsonObject o, string key, string fallback = "")
    {
        JsonNode? n = o[key];
        if (n is JsonValue v)
        {
            if (v.TryGetValue(out string? s)) return s ?? fallback;
            return v.ToString();
        }
        return fallback;
    }

    public static int Int(JsonObject o, string key, int fallback)
    {
        JsonNode? n = o[key];
        if (n is JsonValue v)
        {
            if (v.TryGetValue(out int i)) return i;
            if (v.TryGetValue(out long l)) return (int)l;
            if (v.TryGetValue(out double d)) return (int)d;
            if (v.TryGetValue(out string? s) && int.TryParse(s, out int p)) return p;
        }
        return fallback;
    }

    public static double Double(JsonObject o, string key, double fallback)
    {
        JsonNode? n = o[key];
        if (n is JsonValue v)
        {
            if (v.TryGetValue(out double d)) return d;
            // A value set in memory keeps its own type: an int is not handed out as a double.
            if (v.TryGetValue(out long l)) return l;
            if (v.TryGetValue(out int i)) return i;
            if (v.TryGetValue(out decimal m)) return (double)m;
            if (v.TryGetValue(out float f)) return f;
            if (v.TryGetValue(out string? s) && double.TryParse(s, System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out double p)) return p;
        }
        return fallback;
    }

    public static bool Bool(JsonObject o, string key, bool fallback)
    {
        JsonNode? n = o[key];
        if (n is JsonValue v)
        {
            if (v.TryGetValue(out bool b)) return b;
            if (v.TryGetValue(out string? s) && bool.TryParse(s, out bool p)) return p;
        }
        return fallback;
    }

    public static List<string> StrList(JsonObject o, string key)
    {
        var list = new List<string>();
        JsonNode? n = o[key];
        if (n is JsonArray a) list.AddRange(a.Select(x => x?.ToString() ?? "").Where(x => x.Length > 0));
        else if (n is JsonValue v && v.TryGetValue(out string? s) && !string.IsNullOrEmpty(s)) list.Add(s);
        return list;
    }
}
