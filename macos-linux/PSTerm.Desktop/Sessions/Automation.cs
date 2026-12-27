// PSTerm for macOS and Linux - Automation.cs
// Snippets, snippet scripts, broadcasting and the paste warning, ported from the Windows build:
//   src/PasteGuard.ps1     lines that can take a device out of service
//   src/Snippets.ps1       named blocks of commands with {{variables}}, kept in Profiles/snippets.json
//   src/SnippetScript.ps1  @wait / @timeout / @sleep / @secret / @type lines in a snippet
//   src/Broadcast.ps1      one line to several tabs, never to one waiting for a password
// The same snippets.json is read and written on every system.

using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using PSTerm.Desktop.Profiles;

namespace PSTerm.Desktop.Sessions;

// =========================================================================
// Paste guard
// =========================================================================

public static class PasteGuard
{
    private static readonly (Regex Rx, string Why)[] Rules =
    {
        (new Regex(@"^(do\s+)?reload\b(?!\s+cancel)", RegexOptions.IgnoreCase), "reloads the device"),
        (new Regex(@"^(do\s+)?(write\s+erase|erase\s+(startup-config|nvram:|flash:|/all)|erase\b)", RegexOptions.IgnoreCase), "erases the configuration or storage"),
        (new Regex(@"^(do\s+)?(delete|format|squeeze)\b", RegexOptions.IgnoreCase), "deletes or formats files"),
        (new Regex(@"^(do\s+)?copy\s+\S+\s+startup-config\b", RegexOptions.IgnoreCase), "overwrites the startup configuration"),
        (new Regex(@"^no\s+vlan\b", RegexOptions.IgnoreCase), "removes a VLAN"),
        (new Regex(@"^crypto\s+key\s+zeroize\b", RegexOptions.IgnoreCase), "deletes the device's keys"),
        (new Regex(@"^(do\s+)?(clear\s+(arp|ip\s+route|mac\s+address-table)\b|clear\s+configuration)", RegexOptions.IgnoreCase), "clears tables the network is using"),
    };
    private static readonly Regex Management = new(@"^(Vlan\d+|Management\S*|Mgmt\S*|MGMT\S*|FastEthernet0|GigabitEthernet0/0|Gi0/0|Fa0)$", RegexOptions.IgnoreCase);

    /// <summary>The lines that reload, erase, delete, remove a VLAN, wipe keys, overwrite the startup
    /// configuration or shut down a management interface: (1-based line, text, why).</summary>
    public static List<(int Line, string Text, string Why)> RiskyLines(string? text)
    {
        var found = new List<(int, string, string)>();
        if (string.IsNullOrEmpty(text)) return found;
        string iface = "";
        int number = 0;
        foreach (string raw in Regex.Split(text, "\r\n|\n|\r"))
        {
            number++;
            string line = raw.Trim();
            if (line.Length == 0 || line.StartsWith('!')) continue;
            var m = Regex.Match(line, @"^interface\s+(\S+)", RegexOptions.IgnoreCase);
            if (m.Success) { iface = m.Groups[1].Value; continue; }
            if (Regex.IsMatch(line, @"^(exit|end)$", RegexOptions.IgnoreCase) || Regex.IsMatch(line, @"^(router|line|vlan)\s", RegexOptions.IgnoreCase)) iface = "";
            foreach (var (rx, why) in Rules)
                if (rx.IsMatch(line)) { found.Add((number, line, why)); break; }
            if (iface.Length > 0 && Regex.IsMatch(line, @"^shutdown\b", RegexOptions.IgnoreCase) && Management.IsMatch(iface))
                found.Add((number, line, "shuts down " + iface + ", which may be the way you are connected"));
        }
        return found;
    }

    private static readonly (Regex Rx, string What)[] OddKinds =
    {
        (new Regex("[\u2018\u2019\u201A\u201C\u201D\u201E]"), "curly quotes"),
        (new Regex("[\u2013\u2014\u2212]"), "a long dash instead of a hyphen"),
        (new Regex("[\u00A0\u202F\u2007]"), "a non-breaking space"),
        (new Regex("[\u200B-\u200F\u2060\u00AD\uFEFF\u202A-\u202E\u2066-\u2069]"), "an invisible character"),
    };

    public static bool HasOddCharacters(string text) => OddKinds.Any(k => k.Rx.IsMatch(text));

    /// <summary>What to say about a paste: the risky lines, and lines with characters that look like
    /// ordinary ones but are not (documents and chat programs put them in). "" when there is nothing.</summary>
    public static string PasteWarning(string? text, int show = 4)
    {
        var parts = new List<string>();
        string risky = Warning(text, show);
        if (risky.Length > 0) parts.Add(risky);
        var odd = new List<string>();
        int number = 0;
        foreach (string line in Regex.Split(text ?? "", "\r\n|\n|\r"))
        {
            number++;
            var found = OddKinds.Where(k => k.Rx.IsMatch(line)).Select(k => k.What).ToList();
            if (found.Count > 0) odd.Add("  line " + number + ": " + string.Join(", ", found));
        }
        if (odd.Count > 0)
            parts.Add("Some characters are not the ones they look like, and a device may refuse or misread them:\n"
                + string.Join("\n", odd.Take(show)) + (odd.Count > show ? "\n  and " + (odd.Count - show) + " more lines" : ""));
        return string.Join("\n\n", parts);
    }

    /// <summary>The sentence to add to a send question, or "" when nothing looks risky.</summary>
    public static string Warning(string? text, int show = 4)
    {
        var found = RiskyLines(text);
        if (found.Count == 0) return "";
        var lines = found.Take(show).Select(f => "  line " + f.Line + ": " + f.Text + "  (" + f.Why + ")");
        string more = found.Count > show ? "\n  and " + (found.Count - show) + " more" : "";
        return "This paste contains commands that can interrupt service:\n" + string.Join("\n", lines) + more;
    }
}

// =========================================================================
// Snippets
// =========================================================================

public sealed class Snippet
{
    public string Id = Guid.NewGuid().ToString("N");
    public string Name = "";
    public string Text = "";
}

public enum PinAction { Pin, Unpin, Left, Right }

public static class Snippets
{
    private static readonly Regex Variable = new(@"\{\{\s*([A-Za-z][A-Za-z0-9_-]*)\s*\}\}");

    public static string FilePath => Path.Combine(DataPaths.ProfileFolder, "snippets.json");

    /// <summary>The distinct variable names, in the order they first appear.</summary>
    public static List<string> Variables(string? text)
    {
        var seen = new List<string>();
        if (string.IsNullOrEmpty(text)) return seen;
        foreach (Match m in Variable.Matches(text))
            if (!seen.Contains(m.Groups[1].Value)) seen.Add(m.Groups[1].Value);
        return seen;
    }

    /// <summary>The text with every {{variable}} replaced. A missing value, or one holding a line break or
    /// another control character, is an error (it would add commands the preview did not show).</summary>
    public static string Expand(string text, IDictionary<string, string> value)
    {
        var values = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var kv in value) values[kv.Key] = kv.Value;
        foreach (string name in Variables(text))
        {
            if (!values.TryGetValue(name, out string? v) || string.IsNullOrEmpty(v)) throw new InvalidOperationException("The variable '" + name + "' has no value.");
            if (Regex.IsMatch(v, @"[\x00-\x1f\x7f]")) throw new InvalidOperationException("The value of '" + name + "' contains a line break or another control character, which is not allowed.");
        }
        // One pass: a value is never searched for further variables.
        return Variable.Replace(text, m => values[m.Groups[1].Value]);
    }

    /// <summary>The lines to send: trailing blanks removed, empty lines and comments (!) dropped.</summary>
    public static List<string> Lines(string? text)
    {
        if (string.IsNullOrEmpty(text)) return new List<string>();
        return Regex.Split(text, "\r\n|\n|\r").Select(l => l.TrimEnd()).Where(l => l.Trim().Length > 0 && !l.TrimStart().StartsWith('!')).ToList();
    }

    /// <summary>{{name}} and {{host}} of the connection a snippet is sent to.</summary>
    public static Dictionary<string, string> Builtins(Profile p)
    {
        string address = p.Type switch
        {
            "SSH" => Profile.Str(p.Section("ssh"), "host"),
            "Telnet" => Profile.Str(p.Section("telnet"), "host"),
            "Serial" => Profile.Str(p.Section("serial"), "portName"),
            _ => "",
        };
        var known = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["name"] = p.Name };
        if (address.Length > 0) known["host"] = address;
        return known;
    }

    /// <summary>An id made from a snippet's content, for one that has none: the same on every computer.</summary>
    private static Snippet Identified(Snippet s)
    {
        s.Id = IdFor(s.Name, s.Text, 1);
        return s;
    }

    /// <summary>As ConvertFrom-PSTermSnippetText: the n-th snippet of this name and text.</summary>
    private static string IdFor(string name, string text, int n) => JsonMerge.ContentId(name + "\n" + text + "\n" + n);

    public static List<Snippet> Samples() => new List<Snippet>
    {
        new Snippet { Name = "Show interface status", Text = "terminal length 0\nshow interfaces status" },
        new Snippet { Name = "Day 0: name and management address", Text = "! A switch out of its box: a name and an address to reach it by.\nhostname {{hostname}}\ninterface Vlan1\n ip address {{address}} {{mask}}\n no shutdown\nexit\nip default-gateway {{gateway}}" },
        new Snippet { Name = "Label this connection", Text = "! {{name}} ({{host}})" },
    }.Select(Identified).ToList();

    /// <summary>The snippets that have a button on the snippet bar, in the order of the buttons
    /// (Get-PSTermPinnedSnippets). <paramref name="pinned"/>: their ids, from the settings.</summary>
    public static List<Snippet> Pinned(IReadOnlyList<Snippet> snippets, IEnumerable<string> pinned)
    {
        var taken = new HashSet<string>(StringComparer.Ordinal);
        var result = new List<Snippet>();
        foreach (string id in pinned)
            if (!string.IsNullOrEmpty(id) && taken.Add(id) && snippets.FirstOrDefault(s => s.Id == id) is { } snippet) result.Add(snippet);
        return result;
    }

    /// <summary>The ids of the buttons after pinning, unpinning or moving one (Edit-PSTermSnippetPins).
    /// <paramref name="existing"/>: the ids of the snippets there are, so that a button moves past one whose
    /// snippet is not there (that one's pin is kept).</summary>
    public static List<string> EditPins(IEnumerable<string> pinned, string id, PinAction action, IEnumerable<string>? existing = null)
    {
        var list = pinned.Where(x => !string.IsNullOrEmpty(x)).Distinct(StringComparer.Ordinal).ToList();
        if (action == PinAction.Pin) { if (!list.Contains(id)) list.Add(id); }
        else if (action == PinAction.Unpin) list.Remove(id);
        else
        {
            var there = existing?.ToHashSet(StringComparer.Ordinal);
            var shown = list.Where(x => there == null || there.Contains(x)).ToList();
            int at = shown.IndexOf(id), to = at + (action == PinAction.Left ? -1 : 1);
            if (at >= 0 && to >= 0 && to < shown.Count)
            {
                int a = list.IndexOf(id), b = list.IndexOf(shown[to]);
                (list[a], list[b]) = (list[b], list[a]);
            }
        }
        return list;
    }

    /// <summary>The saved snippets (a few examples the first time). A file that cannot be read is kept
    /// aside, so the next save cannot destroy it.</summary>
    public static List<Snippet> Load()
    {
        string path = FilePath;
        if (!File.Exists(path)) return Samples();
        try
        {
            return Records(SharedFile.Read(path)).Select(FromRecord).ToList();
        }
        catch (Exception)
        {
            try { File.Copy(path, path + ".unreadable-" + DateTime.Now.ToString("yyyyMMdd-HHmmss"), true); } catch (Exception) { }
            return Samples();
        }
    }

    private static IEnumerable<JsonObject> Records(string raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return Enumerable.Empty<JsonObject>();
        var node = JsonNode.Parse(raw.TrimStart('\uFEFF'));
        // PowerShell writes a single object for a list of one.
        IEnumerable<JsonNode?> items = node is JsonArray a ? a : new[] { node };
        var records = items.OfType<JsonObject>().Where(o => o["name"] != null && o["text"] != null).Select(o => (JsonObject)o.DeepClone()).ToList();
        var seen = new Dictionary<string, int>(StringComparer.Ordinal);
        foreach (var o in records.Where(o => Profile.Str(o, "id").Length == 0))
        {
            string content = Profile.Str(o, "name") + "\n" + Profile.Str(o, "text");
            seen[content] = seen.GetValueOrDefault(content) + 1;
            o["id"] = IdFor(Profile.Str(o, "name"), Profile.Str(o, "text"), seen[content]);
        }
        return records;
    }

    private static Snippet FromRecord(JsonObject o) => new() { Id = Profile.Str(o, "id"), Name = Profile.Str(o, "name"), Text = Profile.Str(o, "text") };

    private static JsonObject ToRecord(Snippet s) => new() { ["id"] = s.Id, ["name"] = s.Name, ["text"] = s.Text.Replace("\r\n", "\n") };

    /// <summary>Save the snippets. <paramref name="was"/> is the list the changes were made to: what another
    /// computer saved to the file since then is kept. Returns what was written.</summary>
    public static List<Snippet> Save(IEnumerable<Snippet> snippets, IEnumerable<Snippet> was)
    {
        string path = FilePath;
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        using var held = SharedFile.Lock(path);
        var records = snippets.Select(ToRecord).ToList();
        string raw = File.Exists(path) ? SharedFile.Read(path) : "";
        // A blank file (cut off while it was written) is not a list with everything deleted.
        if (!string.IsNullOrWhiteSpace(raw))
        {
            try { records = JsonMerge.Records(was.Select(ToRecord), records, Records(raw), "id"); }
            // What is there cannot be read: a copy is kept before it is written over.
            catch (JsonException) { SharedFile.KeepUnreadable(path); }
        }
        var arr = new JsonArray(records.Select(r => (JsonNode?)r).ToArray());
        SharedFile.Write(path, arr.ToJsonString(new JsonSerializerOptions { WriteIndented = true }));
        return records.Select(FromRecord).ToList();
    }
}

// =========================================================================
// Snippet scripts: @wait, @timeout, @sleep, @secret, @type
// =========================================================================

public sealed class SnippetStep
{
    public string Kind = "send";            // send, type, wait, sleep, secret
    public string[] Lines = Array.Empty<string>();
    public string Text = "";                // type: the text; wait: the pattern; secret: the credential's name
    public double Seconds;
}

public sealed class SnippetRun
{
    public string Name = "snippet";
    public List<SnippetStep> Steps = new();
    public int Index;
    public string Status = "Running";       // Running, Done, Failed, Stopped
    public string Message = "";
    public long? StepStartMs;
    public bool SentSinceWait;
    public long ChunksAtSend;

    private static readonly Regex Directive = new(@"^\s*@(?<name>[A-Za-z][A-Za-z-]*)(?:\s+(?<arg>.*?))?\s*$");

    /// <summary>Any line starting with @ makes it a script: well written or not, it is never text for the device.</summary>
    public static bool HasDirective(string? text)
        => !string.IsNullOrEmpty(text) && Regex.Split(text, "\r\n|\n|\r").Any(l => l.TrimStart().StartsWith('@'));

    /// <summary>The steps of a snippet as written (directives are decided before values are filled in).
    /// Throws, naming the line, on anything not understood.</summary>
    public static List<SnippetStep> Parse(string text, IDictionary<string, string> value)
    {
        var escaped = value.ToDictionary(kv => kv.Key, kv => Regex.Escape(kv.Value), StringComparer.OrdinalIgnoreCase);
        var steps = new List<SnippetStep>();
        var lines = new List<string>();
        double timeout = 30;
        void Flush()
        {
            if (lines.Count == 0) return;
            steps.Add(new SnippetStep { Kind = "send", Lines = lines.ToArray() });
            lines.Clear();
        }
        int number = 0;
        foreach (string raw in Regex.Split(text ?? "", "\r\n|\n|\r"))
        {
            number++;
            string line = raw.TrimEnd();
            if (line.Trim().Length == 0 || line.TrimStart().StartsWith('!')) continue;
            var m = Directive.Match(line);
            if (!m.Success)
            {
                if (line.TrimStart().StartsWith('@')) throw new InvalidOperationException("Line " + number + ": '" + line.Trim() + "' starts with @ but is not a directive. Write the name, a space and the rest: @wait Password:");
                lines.Add(Snippets.Expand(line, value));
                continue;
            }
            string name = m.Groups["name"].Value.ToLowerInvariant();
            string arg = name == "wait" ? Snippets.Expand(m.Groups["arg"].Value, escaped) : Snippets.Expand(m.Groups["arg"].Value, value);
            switch (name)
            {
                case "wait":
                    if (arg.Length == 0) throw new InvalidOperationException("Line " + number + ": @wait needs a pattern, for example: @wait Password:");
                    try { _ = new Regex(arg, RegexOptions.IgnoreCase, TimeSpan.FromMilliseconds(50)); }
                    catch (ArgumentException ex) { throw new InvalidOperationException("Line " + number + ": the pattern '" + arg + "' is not a valid regular expression (" + ex.Message + ")."); }
                    Flush();
                    steps.Add(new SnippetStep { Kind = "wait", Text = arg, Seconds = timeout });
                    break;
                case "timeout":
                    if (!int.TryParse(arg, out int n) || n < 1 || n > 3600) throw new InvalidOperationException("Line " + number + ": @timeout needs a number of seconds from 1 to 3600.");
                    timeout = n;
                    break;
                case "sleep":
                    if (!double.TryParse(arg, NumberStyles.Float, CultureInfo.InvariantCulture, out double d) || d <= 0 || d > 600) throw new InvalidOperationException("Line " + number + ": @sleep needs a number of seconds above 0 and up to 600.");
                    Flush();
                    steps.Add(new SnippetStep { Kind = "sleep", Seconds = d });
                    break;
                case "secret":
                    if (arg.Length == 0) throw new InvalidOperationException("Line " + number + ": @secret needs the name of a saved credential.");
                    Flush();
                    steps.Add(new SnippetStep { Kind = "secret", Text = arg });
                    break;
                case "type":
                    if (Regex.IsMatch(arg, @"[\x00-\x1f\x7f]")) throw new InvalidOperationException("Line " + number + ": @type text may not hold control characters.");
                    Flush();
                    steps.Add(new SnippetStep { Kind = "type", Text = arg });
                    break;
                default:
                    throw new InvalidOperationException("Line " + number + ": '@" + name + "' is not a directive (the ones there are: @wait, @timeout, @sleep, @secret, @type).");
            }
        }
        Flush();
        return steps;
    }

    /// <summary>What the person is asked to approve: the lines as typed, the directives as they act, a secret never shown.</summary>
    public static IEnumerable<string> Describe(IEnumerable<SnippetStep> steps)
    {
        foreach (var s in steps)
        {
            switch (s.Kind)
            {
                case "send": foreach (var l in s.Lines) yield return l; break;
                case "type": yield return "(types '" + s.Text + "' without Enter)"; break;
                case "secret": yield return "(types the secret of '" + s.Text + "' and Enter)"; break;
                case "sleep": yield return "(waits " + s.Seconds.ToString(CultureInfo.InvariantCulture) + " s)"; break;
                case "wait": yield return "(waits up to " + s.Seconds + " s for: " + s.Text + ")"; break;
            }
        }
    }

    /// <summary>Do what can be done now; call it from a timer. Never blocks.</summary>
    /// <param name="screen">The last lines of the terminal.</param>
    /// <param name="chunks">How much output has arrived so far (a wait right after a send only counts new output).</param>
    public void Step(IReadOnlyList<string> screen, long chunks, long nowMs, Action<string> send, Func<string, string?> getSecret)
    {
        while (Status == "Running")
        {
            if (Index >= Steps.Count) { Status = "Done"; Message = "Finished."; break; }
            var step = Steps[Index];
            switch (step.Kind)
            {
                case "send":
                    send(string.Join("\r", step.Lines) + "\r");
                    SentSinceWait = true; ChunksAtSend = chunks; Index++;
                    break;
                case "type":
                    send(step.Text);
                    SentSinceWait = true; ChunksAtSend = chunks; Index++;
                    break;
                case "secret":
                    string? secret = getSecret(step.Text);
                    if (string.IsNullOrEmpty(secret)) { Status = "Failed"; Message = "The credential '" + step.Text + "' has no password that can be read."; break; }
                    send(secret + "\r");
                    SentSinceWait = true; ChunksAtSend = chunks; Index++;
                    break;
                case "sleep":
                    if (StepStartMs == null) { StepStartMs = nowMs; Message = "Waiting " + step.Seconds.ToString(CultureInfo.InvariantCulture) + " s..."; }
                    if (nowMs - StepStartMs >= step.Seconds * 1000) { StepStartMs = null; Index++; }
                    else return;
                    break;
                case "wait":
                    if (StepStartMs == null) { StepStartMs = nowMs; Message = "Waiting for: " + step.Text; }
                    string tail = string.Join("\n", screen.Where(l => l.Trim().Length > 0).TakeLast(15));
                    bool matched;
                    try { matched = Regex.IsMatch(tail, step.Text, RegexOptions.IgnoreCase, TimeSpan.FromMilliseconds(50)); }
                    catch (RegexMatchTimeoutException)
                    {
                        Status = "Failed";
                        Message = "The pattern '" + step.Text + "' takes too long to match the screen; write it simpler. Nothing after that line was sent.";
                        return;
                    }
                    // Right after sending, only output that arrived since counts: the pattern may be left on the screen.
                    if (matched && SentSinceWait && chunks <= ChunksAtSend) matched = false;
                    if (matched) { StepStartMs = null; SentSinceWait = false; Index++; }
                    else if (nowMs - StepStartMs >= step.Seconds * 1000)
                    {
                        Status = "Failed";
                        Message = "Waited " + step.Seconds + " s for '" + step.Text + "' and it did not appear. Nothing after that line was sent.";
                    }
                    else return;
                    break;
            }
        }
    }
}

// =========================================================================
// Broadcast
// =========================================================================

public static class Broadcast
{
    /// <summary>True when the text (the line at a terminal's cursor) is a password prompt.</summary>
    public static bool IsPasswordPrompt(string? text)
        => !string.IsNullOrEmpty(text) && Regex.IsMatch(text.TrimEnd(), @"(password|passphrase|passcode|secret)[^:\r\n]*:\s*$", RegexOptions.IgnoreCase);

    /// <summary>"" when the line may be sent, otherwise why not.</summary>
    public static string CheckLine(string? line)
    {
        if (string.IsNullOrWhiteSpace(line)) return "There is nothing to send.";
        if (Regex.IsMatch(line, @"[\x00-\x1f\x7f]")) return "Only one line of ordinary characters can be sent.";
        return "";
    }

    /// <summary>Which of the ticked tabs get the line, and which are skipped and why.</summary>
    public static (List<T> Send, List<(string Name, string Why)> Skipped) Plan<T>(IEnumerable<T> ticked, Func<T, string> name, Func<T, bool> live, Func<T, string> cursorLine)
    {
        var send = new List<T>();
        var skipped = new List<(string, string)>();
        foreach (var t in ticked)
        {
            if (!live(t)) { skipped.Add((name(t), "is not connected")); continue; }
            if (IsPasswordPrompt(cursorLine(t))) { skipped.Add((name(t), "is waiting for a password")); continue; }
            send.Add(t);
        }
        return (send, skipped);
    }

    public static string Result(int sent, IEnumerable<(string Name, string Why)> skipped)
    {
        string text = "Sent to " + sent + " tab" + (sent != 1 ? "s" : "") + ".";
        foreach (var s in skipped) text += " " + s.Name + " " + s.Why + " - skipped.";
        return text;
    }
}
