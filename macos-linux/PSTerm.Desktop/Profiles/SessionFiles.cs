// PSTerm for macOS and Linux - SessionFiles.cs
// PSTerm session files (.psterm): connections and their folders written to a file that can be shared, and
// read back on any PC, Windows included (src/Store.ps1, Export-PSTermSessions / Import-PSTermSessions).
// Passwords never travel. A file somebody else wrote is not trusted: whatever in it would run a command,
// reach a file or use a stored secret on this computer is left out, and the user is told what.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace PSTerm.Desktop.Profiles;

public sealed class SessionImport
{
    public List<Profile> Profiles { get; } = new();
    /// <summary>Folder records: path, defaults.</summary>
    public List<JsonObject> Folders { get; } = new();
    /// <summary>What the file asked for that was not taken over: "kind (count)".</summary>
    public List<string> Left { get; } = new();
}

public static class SessionFiles
{
    public const string Format = "psterm-sessions";

    /// <summary>Write connections and the folders they are in (with their default settings) to a file.</summary>
    public static int Export(ProfileStore store, string path, IEnumerable<Profile> profiles, IEnumerable<string>? folderPaths = null)
    {
        JsonObject Strip(JsonObject p)
        {
            var copy = (JsonObject)p.DeepClone();
            // A saved credential stays behind; its user name travels like a typed one.
            string loginId = Profile.Str(copy, "loginCredentialId");
            var login = loginId.Length > 0 ? store.Credentials().FirstOrDefault(c => Profile.Str(c, "id") == loginId) : null;
            if (login != null && Profile.Str(login, "username").Length > 0 && copy["ssh"] is JsonObject ssh) ssh["user"] = Profile.Str(login, "username");
            copy["loginCredentialId"] = "";
            copy["credentialKey"] = "";
            if (copy["autoEnable"] is JsonObject ae) ae["credentialId"] = "";
            if (copy["ssh"] is JsonObject s && s.ContainsKey("passphraseCredentialId")) s["passphraseCredentialId"] = "";
            return copy;
        }

        var list = profiles.Select(p => Strip(p.Node)).ToList();

        // Folders travel with their default settings, and so do the folders above.
        var wanted = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var p in list) { string f = Profile.Str(p, "folder"); if (f.Length > 0) wanted.Add(f); }
        foreach (var f in folderPaths ?? Array.Empty<string>()) if (!string.IsNullOrEmpty(f)) wanted.Add(f);
        foreach (var f in wanted.ToList())
            for (string parent = ProfileStore.ParentFolder(f); parent.Length > 0; parent = ProfileStore.ParentFolder(parent)) wanted.Add(parent);

        var folders = new JsonArray();
        if (store.RootRecord["folders"] is JsonArray records)
            foreach (var n in records)
                if (n is JsonObject r && wanted.Contains(Profile.Str(r, "path")))
                    folders.Add(new JsonObject { ["path"] = Profile.Str(r, "path"), ["defaults"] = r["defaults"] is JsonObject d ? Strip(d) : null });

        var document = new JsonObject
        {
            ["format"] = Format,
            ["version"] = 1,
            ["exported"] = DateTime.Now.ToString("s"),
            ["note"] = "PSTerm sessions. Passwords are not included.",
            ["folders"] = folders,
            ["profiles"] = new JsonArray(list.Select(p => (JsonNode)p).ToArray()),
        };
        File.WriteAllText(path, document.ToJsonString(new JsonSerializerOptions { WriteIndented = true }), new UTF8Encoding(false));
        return list.Count;
    }

    /// <summary>Read a session file: profiles with new ids and the folder records, ready to be merged.</summary>
    public static SessionImport Read(string path)
    {
        string raw = File.ReadAllText(path, Encoding.UTF8);
        if (raw.Length > 0 && raw[0] == '﻿') raw = raw.Substring(1);
        JsonNode? data;
        try { data = JsonNode.Parse(raw, documentOptions: new JsonDocumentOptions { AllowTrailingCommas = true }); }
        catch (JsonException ex) { throw new InvalidDataException("This is not a PSTerm session file: " + ex.Message); }
        if (data is not JsonObject doc || Profile.Str(doc, "format") != Format) throw new InvalidDataException("This is not a PSTerm session file.");
        int version = Profile.Int(doc, "version", 1);
        if (version > 1) throw new InvalidDataException("This file was written by a newer PSTerm (format version " + version + ").");

        var left = new Dictionary<string, int>();
        var result = new SessionImport();
        foreach (var n in Items(doc["profiles"]))
        {
            if (n is not JsonObject o) continue;
            var copy = WithDefaults((JsonObject)o.DeepClone());
            copy["id"] = Guid.NewGuid().ToString("N");
            Protect(copy, left);
            result.Profiles.Add(new Profile(copy));
        }
        foreach (var n in Items(doc["folders"]))
        {
            JsonObject record;
            if (n is JsonValue v && v.TryGetValue<string>(out var s)) record = new JsonObject { ["path"] = s, ["defaults"] = null };
            else if (n is JsonObject f)
            {
                JsonObject? defaults = f["defaults"] is JsonObject d ? WithDefaults((JsonObject)d.DeepClone()) : null;
                if (defaults != null) Protect(defaults, left);
                record = new JsonObject { ["path"] = Profile.Str(f, "path"), ["defaults"] = defaults };
            }
            else continue;
            if (Profile.Str(record, "path").Length > 0) result.Folders.Add(record);
        }
        foreach (var kv in left) result.Left.Add(kv.Key + " (" + kv.Value + ")");
        return result;
    }

    // A single object where a list belongs (a file edited by hand) is read as a list of one, as on Windows.
    private static IEnumerable<JsonNode?> Items(JsonNode? node) => node switch
    {
        JsonArray a => a,
        JsonObject o => new JsonNode?[] { o },
        _ => Array.Empty<JsonNode?>(),
    };

    /// <summary>Fill in what a profile lacks from a fresh default one (Merge-PSTermProfileDefaults); what it has stays.</summary>
    public static JsonObject WithDefaults(JsonObject p)
    {
        var fresh = Profile.Create("", "SSH").Node;
        foreach (var (name, value) in fresh.ToList())
        {
            if (!p.ContainsKey(name)) { p[name] = value?.DeepClone(); continue; }
            if (value is JsonObject section && p[name] is JsonObject have)
                foreach (var (field, fv) in section)
                    if (!have.ContainsKey(field)) have[field] = fv?.DeepClone();
        }
        if (string.IsNullOrWhiteSpace(Profile.Str(p, "id"))) p["id"] = Guid.NewGuid().ToString("N");
        return p;
    }

    private static bool IsNetworkPath(string s) => Regex.IsMatch(s, @"^\s*[\\/]{2}");

    /// <summary>
    /// Take out of a profile from a shared file what would act on this computer or on a stored secret without
    /// the user having looked at it (Protect-PSTermImportedProfile). <paramref name="left"/> counts what went.
    /// </summary>
    public static void Protect(JsonObject p, Dictionary<string, int> left)
    {
        void Note(string what) => left[what] = left.TryGetValue(what, out int n) ? n + 1 : 1;
        var template = Profile.Create("", "SSH").Node;

        // Only fields the schema knows; a section that is not a section is replaced by the default one.
        foreach (var name in p.Select(kv => kv.Key).ToList())
            if (!template.ContainsKey(name)) p.Remove(name);
        foreach (var (name, value) in template)
            if (value is JsonObject && p[name] is not JsonObject) p[name] = value.DeepClone();

        if (Profile.Str(p, "credentialKey").Length > 0) Note("stored password references");
        p["credentialKey"] = "";
        var ae = (JsonObject)p["autoEnable"]!;
        if (Profile.Str(ae, "credentialId").Length > 0) Note("stored password references");
        ae["credentialId"] = "";
        if (Profile.Str(p, "loginCredentialId").Length > 0) Note("stored password references");
        p["loginCredentialId"] = "";
        var ssh = (JsonObject)p["ssh"]!;
        if (Profile.Str(ssh, "passphraseCredentialId").Length > 0) { Note("stored password references"); ssh["passphraseCredentialId"] = ""; }

        // A domain would quietly send every short host name somewhere else (sw1 -> sw1.their.example).
        if (Profile.Str(p, "dnsDomain").Trim().Length > 0) { Note("DNS domains"); p["dnsDomain"] = ""; }

        var shell = (JsonObject)p["shell"]!;
        if (Profile.Str(shell, "commandLine").Length > 0) { Note("shell command lines"); shell["commandLine"] = ""; }
        if (IsNetworkPath(Profile.Str(shell, "workingDirectory"))) { Note("network paths"); shell["workingDirectory"] = ""; }

        if (ssh["extraOptions"] is JsonArray extra && extra.Count > 0) { Note("extra ssh options"); ssh["extraOptions"] = new JsonArray(); }
        else if (ssh["extraOptions"] is not JsonArray) ssh["extraOptions"] = new JsonArray();
        if (Profile.Str(ssh, "remoteCommand").Length > 0) { Note("remote commands"); ssh["remoteCommand"] = ""; }
        if (Profile.Bool(ssh, "forwardAgent", false)) { Note("agent forwarding"); ssh["forwardAgent"] = false; }
        if (Profile.Bool(ssh, "autoAcceptHostKey", false)) { Note("automatic host key acceptance"); ssh["autoAcceptHostKey"] = false; }
        if (Profile.Bool(ssh, "allowLegacyAlgorithms", false)) { Note("legacy algorithm switches"); ssh["allowLegacyAlgorithms"] = false; }
        if (IsNetworkPath(Profile.Str(ssh, "identityFile"))) { Note("network paths"); ssh["identityFile"] = ""; }
        if (IsNetworkPath(Profile.Str(ssh, "certificateFile"))) { Note("network paths"); ssh["certificateFile"] = ""; }

        // A log may only be written below the logs folder: no drive, no root, no '..'.
        var logging = (JsonObject)p["logging"]!;
        string log = Profile.Str(logging, "pathTemplate");
        if (Regex.IsMatch(log, @"^\s*([A-Za-z]:|[\\/~])") || Regex.IsMatch(log, @"(^|[\\/])\.\.([\\/]|$)"))
        {
            Note("log locations");
            logging["pathTemplate"] = "Logs\\{name}-{date}.log";
        }
    }

    /// <summary>
    /// Move what an importer read from its own folder (<paramref name="from"/>, e.g. "PuTTY") into the one chosen
    /// (<paramref name="to"/>, "" = the top level). With <paramref name="flatten"/> the source's subfolders go.
    /// </summary>
    public static void MoveIntoFolder(IEnumerable<Profile> profiles, string from, string to, bool flatten)
    {
        var fromParts = ProfileStore.SplitFolder(from);
        var toParts = ProfileStore.SplitFolder(to);
        foreach (var p in profiles)
        {
            var parts = ProfileStore.SplitFolder(p.Folder);
            bool same = parts.Length >= fromParts.Length && fromParts.Select((s, i) => s == parts[i]).All(x => x);
            var rest = same ? parts.Skip(fromParts.Length) : parts;
            if (flatten) rest = Array.Empty<string>();
            p.Folder = ProfileStore.JoinFolder(toParts.Concat(rest));
        }
    }

    /// <summary>A connection name no other connection uses: the name, or "name (2)", "name (3)" ...</summary>
    public static string UniqueName(ProfileStore store, string name, string exceptId = "")
    {
        var taken = new HashSet<string>(store.Profiles.Where(p => p.Id != exceptId).Select(p => p.Name), StringComparer.OrdinalIgnoreCase);
        if (!taken.Contains(name)) return name;
        int i = 2;
        while (taken.Contains(name + " (" + i + ")")) i++;
        return name + " (" + i + ")";
    }

    /// <summary>
    /// Add imported connections and folders to the store (Merge-PSTermImportedSessions). A connection that is
    /// already in the same folder under the same name is skipped. Returns how many were added.
    /// </summary>
    public static int Merge(ProfileStore store, IEnumerable<Profile> profiles, IEnumerable<JsonObject>? folders = null)
    {
        foreach (var record in folders ?? Array.Empty<JsonObject>())
        {
            string path = Profile.Str(record, "path");
            if (path.Length == 0) continue;
            var existing = store.AddFolder(path);
            // Defaults from the file never replace ones that are already set up here.
            if (existing != null && existing["defaults"] is not JsonObject && record["defaults"] is JsonObject d) existing["defaults"] = d.DeepClone();
        }
        int added = 0;
        foreach (var p in profiles)
        {
            if (store.Profiles.Any(x => x.Name == p.Name && x.Folder == p.Folder)) continue;
            if (p.Folder.Length > 0) store.AddFolder(p.Folder);
            // The same name in another folder is a different connection; it gets a number so names stay unique.
            p.Name = UniqueName(store, p.Name, p.Id);
            store.Add(p);
            added++;
        }
        return added;
    }

    /// <summary>A file name made from a folder or connection name.</summary>
    public static string SafeFileName(string name) => Regex.Replace(name, "[\\\\/:*?\"<>|]", "-");
}
