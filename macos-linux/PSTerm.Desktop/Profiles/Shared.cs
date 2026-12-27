// PSTerm for macOS and Linux - Shared.cs
// A profile folder used by more than one computer (src/Settings.ps1, "two PCs on one profile folder").
// PSTerm holds its files in memory and writes them whole, so what a file held when it was read is
// remembered and a save merges: what changed here since then, on top of what is in the file now.
// Where both changed the same value, the one saving wins.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading;

namespace PSTerm.Desktop.Profiles;

/// <summary>Three states of a JSON value merged into one.</summary>
public static class JsonMerge
{
    private static bool Empty(JsonNode? n)
        => n == null
           || (n is JsonArray a && a.Count == 0)
           || (n is JsonObject o && o.Count == 0)
           || (n is JsonValue v && v.GetValueKind() == JsonValueKind.String && v.GetValue<string>().Length == 0);

    private static string Scalar(JsonValue v) => v.GetValueKind() switch
    {
        JsonValueKind.String => v.GetValue<string>(),
        JsonValueKind.True => "true",
        JsonValueKind.False => "false",
        _ => v.ToJsonString(),
    };

    /// <summary>The same value, however it is written: 22 and "22", nothing and "", properties in any order.
    /// <paramref name="ignore"/>: a property of an object left out of the comparison.</summary>
    public static bool Same(JsonNode? a, JsonNode? b, string? ignore = null)
    {
        if (Empty(a) || Empty(b)) return Empty(a) && Empty(b);
        if (a is JsonArray || b is JsonArray)
        {
            if (a is not JsonArray x || b is not JsonArray y || x.Count != y.Count) return false;
            for (int i = 0; i < x.Count; i++) if (!Same(x[i], y[i])) return false;
            return true;
        }
        if (a is JsonObject || b is JsonObject)
        {
            if (a is not JsonObject m || b is not JsonObject n) return false;
            foreach (string name in m.Select(p => p.Key).Union(n.Select(p => p.Key)).ToList())
                if (name != ignore && !Same(m[name], n[name])) return false;
            return true;
        }
        return string.Equals(Scalar((JsonValue)a!), Scalar((JsonValue)b!), StringComparison.Ordinal);
    }

    /// <summary>What was read (<paramref name="was"/>), what is here (<paramref name="mine"/>) and what the file has now
    /// (<paramref name="theirs"/>), as one new value.</summary>
    public static JsonNode? Merge(JsonNode? was, JsonNode? mine, JsonNode? theirs)
    {
        if (Same(mine, was)) return theirs?.DeepClone();
        if (Same(theirs, was)) return mine?.DeepClone();
        if (mine is not JsonObject m || theirs is not JsonObject t) return mine?.DeepClone();

        // Both changed an object: property by property.
        var b = was as JsonObject;
        var result = new JsonObject();
        foreach (string name in m.Select(p => p.Key).Union(t.Select(p => p.Key)).ToList())
        {
            bool here = m.ContainsKey(name), there = t.ContainsKey(name), before = b != null && b.ContainsKey(name);
            if (here && there) result[name] = Merge(before ? b![name] : null, m[name], t[name]);
            else if (here) { if (!(before && Same(m[name], b![name]))) result[name] = m[name]?.DeepClone(); }
            else if (!(before && Same(t[name], b![name]))) result[name] = t[name]?.DeepClone();
        }
        return result;
    }

    /// <summary>Make an object hold what <paramref name="source"/> holds, keeping the objects that are there:
    /// what holds on to one (a tab) keeps working.</summary>
    public static void Apply(JsonObject target, JsonObject source)
    {
        foreach (string name in target.Select(p => p.Key).ToList())
            if (!source.ContainsKey(name)) target.Remove(name);
        foreach (var (name, value) in source.ToList())
        {
            bool has = target.TryGetPropertyValue(name, out JsonNode? have);
            if (has && (have?.ToJsonString() ?? "null") == (value?.ToJsonString() ?? "null")) continue;
            if (have is JsonObject h && value is JsonObject v) Apply(h, v);
            else target[name] = value?.DeepClone();
        }
    }

    /// <summary>A list of records told apart by one property: added and deleted records on either side count, one
    /// both kept is merged field by field, and one deleted on one side but changed on the other stays.</summary>
    public static List<JsonObject> Records(IEnumerable<JsonObject> was, IEnumerable<JsonObject> mine, IEnumerable<JsonObject> theirs, string key)
    {
        static Dictionary<string, JsonObject> Index(IEnumerable<JsonObject> list, string key)
        {
            var map = new Dictionary<string, JsonObject>(StringComparer.Ordinal);
            foreach (var r in list) if (Profile.Str(r, key).Length > 0) map[Profile.Str(r, key)] = r;
            return map;
        }
        var b = Index(was, key);
        var t = Index(theirs, key);
        var taken = new HashSet<string>(StringComparer.Ordinal);
        var result = new List<JsonObject>();
        foreach (var m in mine)
        {
            string id = Profile.Str(m, key);
            if (id.Length == 0 || !taken.Add(id)) continue;
            b.TryGetValue(id, out var before);
            if (t.TryGetValue(id, out var other)) result.Add((JsonObject)Merge(before, m, other)!);
            else if (before == null || !Same(m, before)) result.Add((JsonObject)m.DeepClone());
        }
        foreach (var other in theirs)
        {
            string id = Profile.Str(other, key);
            if (id.Length == 0 || !taken.Add(id)) continue;
            if (!b.TryGetValue(id, out var before) || !Same(other, before)) result.Add((JsonObject)other.DeepClone());
        }
        return result;
    }

    /// <summary>An id made from a text, for a record that has none: the same text, the same id.</summary>
    public static string ContentId(string text)
        => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(text)), 0, 16).ToLowerInvariant();
}

/// <summary>Reading and writing a file that another computer may read or write at the same moment.</summary>
public static class SharedFile
{
    /// <summary>The file's text. A file someone holds is tried again for a few seconds; then it fails,
    /// which is not the same as a file that cannot be understood.</summary>
    public static string Read(string path)
    {
        var until = DateTime.UtcNow.AddSeconds(3);
        while (true)
        {
            try
            {
                using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                using var reader = new StreamReader(stream, Encoding.UTF8, true);
                return reader.ReadToEnd();
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException && ex is not FileNotFoundException and not DirectoryNotFoundException && DateTime.UtcNow < until)
            {
                Thread.Sleep(80);
            }
        }
    }

    /// <summary>Hold "file.lock" while a file is read and written again, so two computers do not do it at
    /// once. Null when it cannot be had: the save then goes ahead without.</summary>
    public static IDisposable? Lock(string path)
    {
        string? folder = Path.GetDirectoryName(path);
        if (!string.IsNullOrEmpty(folder) && !Directory.Exists(folder)) return null;
        var until = DateTime.UtcNow.AddSeconds(5);
        while (true)
        {
            try { return new FileStream(path + ".lock", FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None, 1, FileOptions.DeleteOnClose); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                if (DateTime.UtcNow >= until) return null;
                Thread.Sleep(100);
            }
        }
    }

    /// <summary>Replace a file in one step: written next to it first, so a crash never leaves half a file.</summary>
    public static void Write(string path, string text)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        // Named for this computer and process: two writing to one share must not use the same temporary file.
        string temp = path + "." + Environment.MachineName + "-" + Environment.ProcessId + ".tmp";
        File.WriteAllText(temp, text, new UTF8Encoding(false));
        var until = DateTime.UtcNow.AddSeconds(5);
        while (true)
        {
            try { File.Move(temp, path, true); return; }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                if (DateTime.UtcNow >= until)
                {
                    try { File.Delete(temp); } catch (Exception) { }
                    throw;
                }
                Thread.Sleep(80);
            }
        }
    }

    /// <summary>Keep a copy of a file that could not be understood, before it is written over.
    /// False when the copy could not be made.</summary>
    public static bool KeepUnreadable(string path)
    {
        try { File.Copy(path, path + ".corrupt-" + DateTime.Now.ToString("yyyyMMdd-HHmmss", System.Globalization.CultureInfo.InvariantCulture), true); return true; }
        catch (Exception) { return false; }
    }

    /// <summary>What tells that a file was written since it was last looked at.</summary>
    public static (long Time, long Length) Stamp(string path)
    {
        try
        {
            var info = new FileInfo(path);
            return info.Exists ? (info.LastWriteTimeUtc.Ticks, info.Length) : (0, -1);
        }
        catch (Exception) { return (0, -1); }
    }
}
