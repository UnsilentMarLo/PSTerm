// PSTerm for macOS and Linux - Workspaces.cs
// Named workspaces: the open sessions with their tab groups and split layout, kept under a name
// (src/Workspaces.ps1). workspaces.json in the profile folder has the same form as on Windows, so one
// folder serves both. Every change reads the file again under its lock and changes only the one
// workspace it is about, so what another computer saved stays. No password is kept.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace PSTerm.Desktop.Profiles;

/// <summary>One record of workspaces.json. What is not understood stays in it.</summary>
public sealed class Workspace
{
    public JsonObject Node { get; }

    public Workspace(JsonObject node) => Node = node;

    public Workspace(string name, string layout, IEnumerable<int> panes, int selected, IEnumerable<JsonObject> sessions)
    {
        Node = new JsonObject
        {
            ["id"] = Guid.NewGuid().ToString("N"),
            ["name"] = name.Trim(),
            ["layout"] = layout,
            ["panes"] = new JsonArray(panes.Select(p => (JsonNode?)JsonValue.Create(p)).ToArray()),
            ["selected"] = selected,
            ["sessions"] = new JsonArray(sessions.Select(s => (JsonNode?)s.DeepClone()).ToArray()),
        };
    }

    public string Id { get => Profile.Str(Node, "id"); set => Node["id"] = value; }
    public string Name { get => Profile.Str(Node, "name"); set => Node["name"] = value; }
    public string Layout => Profile.Str(Node, "layout");
    public int Selected => Profile.Int(Node, "selected", 0);

    public IReadOnlyList<int> Panes
        => Items(Node["panes"]).Select(n => n is JsonValue v && v.TryGetValue(out int i) ? i : -1).ToList();

    public IReadOnlyList<JsonObject> Sessions => Items(Node["sessions"]).OfType<JsonObject>().ToList();

    // Windows PowerShell can write a list of one as the value itself.
    private static IEnumerable<JsonNode?> Items(JsonNode? n) => n is JsonArray a ? a : n == null ? Array.Empty<JsonNode?>() : new[] { n };

    /// <summary>A saved connection as a workspace keeps it.</summary>
    public static JsonObject SavedSession(string id, string name) => new() { ["id"] = id, ["name"] = name };

    /// <summary>A connection that was typed in, as its settings, with nothing that could be a password.</summary>
    public static JsonObject TypedSession(Profile profile)
    {
        var p = (JsonObject)profile.Node.DeepClone();
        foreach (string secret in new[] { "credentialKey", "password" })
            if (p.ContainsKey(secret)) p[secret] = "";
        p.Remove("askPassword");
        // Lines typed after connecting: nothing stops a password being one of them.
        if (p.ContainsKey("autoInput")) p["autoInput"] = new JsonArray();
        // "user:password@host" typed into the connect box: only the user name stays.
        if (p["ssh"] is JsonObject ssh && Profile.Str(ssh, "user") is var user && user.IndexOf(':') >= 0)
        {
            string kept = user.Substring(0, user.IndexOf(':'));
            ssh["user"] = kept;
            p["name"] = Profile.Str(p, "name").Replace(user, kept);
        }
        return new JsonObject { ["profileJson"] = p.ToJsonString() };
    }

    /// <summary>The connection a typed-in session describes, every field there; null when it cannot be read.</summary>
    public static Profile? TypedProfile(string profileJson)
    {
        try
        {
            if (JsonNode.Parse(profileJson) is not JsonObject stored) return null;
            var profile = Profile.Create(Profile.Str(stored, "name"), Profile.Str(stored, "type", "SSH"));
            Overlay(profile.Node, stored);
            return profile;
        }
        catch (Exception ex) when (ex is JsonException or ArgumentException or InvalidOperationException) { return null; }
    }

    private static void Overlay(JsonObject target, JsonObject source)
    {
        foreach (var (name, value) in source.ToList())
        {
            if (value is JsonObject v && target[name] is JsonObject t) Overlay(t, v);
            else if (value != null) target[name] = value.DeepClone();
        }
    }
}

public enum RenameResult { Renamed, Taken, Gone }

public static class Workspaces
{
    public static string FilePath => Path.Combine(DataPaths.ProfileFolder, "workspaces.json");

    private static List<JsonObject> Parse(string text)
    {
        text = text.TrimStart('\uFEFF');
        if (string.IsNullOrWhiteSpace(text)) return new List<JsonObject>();
        if (JsonNode.Parse(text) is not JsonArray list) throw new JsonException("It is not a list of workspaces.");
        return list.OfType<JsonObject>()
            .Where(o => o.ContainsKey("id") && o.ContainsKey("name") && o.ContainsKey("sessions"))
            .Select(o => (JsonObject)o.DeepClone()).ToList();
    }

    private static bool NotUnderstood(Exception ex) => ex is JsonException or ArgumentException or InvalidOperationException;

    /// <summary>The saved workspaces, by name. Throws when the file cannot be opened or read: that is not the
    /// same as having none. Nothing is written.</summary>
    public static List<Workspace> Load()
    {
        string path = FilePath;
        if (!File.Exists(path)) return new List<Workspace>();
        return Parse(SharedFile.Read(path)).Select(o => new Workspace(o)).OrderBy(w => w.Name, StringComparer.CurrentCultureIgnoreCase).ToList();
    }

    public static Workspace? Find(IEnumerable<Workspace> workspaces, string name)
        => workspaces.FirstOrDefault(w => string.Equals(w.Name.Trim(), name.Trim(), StringComparison.OrdinalIgnoreCase));

    /// <summary>What is wrong with a name for a workspace, or "".</summary>
    public static string NameProblem(string name)
    {
        if (string.IsNullOrWhiteSpace(name)) return "The workspace needs a name.";
        if (name.Trim().Length > 80) return "The name is longer than 80 characters.";
        if (name.Any(char.IsControl)) return "The name holds a line break or another control character.";
        return "";
    }

    /// <summary>Add a workspace. False when there is one of that name and <paramref name="replace"/> was not
    /// given; with it, the new one takes that one's place.</summary>
    public static bool Save(Workspace workspace, bool replace = false)
        => Change((records, write) =>
        {
            var same = Find(records.Select(r => new Workspace(r)), workspace.Name);
            if (same != null && same.Id != workspace.Id)
            {
                if (!replace) return false;
                workspace.Id = same.Id;
            }
            Put(records, workspace);
            write(records);
            return true;
        });

    /// <summary>Put these sessions and layout into the saved workspace <paramref name="id"/>, which keeps the
    /// name it has in the file (another computer may have renamed it). One deleted meanwhile is added again.
    /// Returns the name.</summary>
    public static string UpdateSessions(string id, Workspace workspace)
        => Change((records, write) =>
        {
            workspace.Id = id;
            var disk = records.FirstOrDefault(r => Profile.Str(r, "id") == id);
            if (disk != null) workspace.Name = Profile.Str(disk, "name");
            Put(records, workspace);
            write(records);
            return workspace.Name;
        });

    public static RenameResult Rename(string id, string name)
        => Change((records, write) =>
        {
            var mine = records.FirstOrDefault(r => Profile.Str(r, "id") == id);
            if (mine == null) return RenameResult.Gone;
            var same = Find(records.Select(r => new Workspace(r)), name);
            if (same != null && same.Id != id) return RenameResult.Taken;
            mine["name"] = name.Trim();
            write(records);
            return RenameResult.Renamed;
        });

    /// <summary>False when it was not there any more.</summary>
    public static bool Remove(string id)
        => Change((records, write) =>
        {
            if (records.RemoveAll(r => Profile.Str(r, "id") == id) == 0) return false;
            write(records);
            return true;
        });

    private static void Put(List<JsonObject> records, Workspace workspace)
    {
        int at = records.FindIndex(r => Profile.Str(r, "id") == workspace.Id);
        if (at >= 0) records[at] = workspace.Node; else records.Add(workspace.Node);
    }

    /// <summary>Read the file again under its lock, change it, write it. A file that cannot be opened is not
    /// touched (this throws); one that cannot be understood is copied aside first, and only then started over.</summary>
    private static T Change<T>(Func<List<JsonObject>, Action<List<JsonObject>>, T> change)
    {
        string path = FilePath;
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        using var held = SharedFile.Lock(path);
        var records = new List<JsonObject>();
        if (File.Exists(path))
        {
            string text = SharedFile.Read(path);
            try { records = Parse(text); }
            catch (Exception ex) when (NotUnderstood(ex))
            {
                if (!SharedFile.KeepUnreadable(path)) throw new IOException("workspaces.json cannot be read and could not be copied aside, so it was left as it is.");
            }
        }
        return change(records, list => SharedFile.Write(path,
            new JsonArray(list.Select(r => (JsonNode?)r.DeepClone()).ToArray()).ToJsonString(new JsonSerializerOptions { WriteIndented = true })));
    }
}
