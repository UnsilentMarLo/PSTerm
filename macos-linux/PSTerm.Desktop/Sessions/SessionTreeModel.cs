// PSTerm for macOS and Linux - SessionTreeModel.cs
// What the session list shows, built the way the Windows build builds it (src/Ui/SessionTree.ps1,
// Update-PSTermTree, and src/Store.ps1, Sort-PSTermEntries): pinned connections first, then the
// serial adapters plugged in right now, then folders (empty ones too) with their connections and
// separator lines, each folder in the order chosen for it (by name, host, type or by hand).

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Text.Json.Nodes;
using PSTerm.Desktop.Profiles;

namespace PSTerm.Desktop.Sessions;

public enum NodeKind { PinnedSection, PortsSection, Folder, Profile, Port, Separator }

public sealed class SessionNode
{
    public NodeKind Kind;
    /// <summary>What the node is, as text: "p:id", "f:path", "pin:", "ports:", "com:name", "s:id" (as on Windows).</summary>
    public string Tag = "";
    public string Text = "";
    public string Tip = "";
    /// <summary>The folder path, profile id, port name or separator id.</summary>
    public string Value = "";
    public Profile? Profile;
    public SessionNode? Parent;
    public int Level;
    public bool Expanded = true;
    public readonly List<SessionNode> Children = new();

    public bool IsSection => Kind is NodeKind.PinnedSection or NodeKind.PortsSection;
}

public static class SessionTreeModel
{
    /// <summary>Text that sorts "sw2" before "sw10": every run of digits padded to the same width.</summary>
    public static string NaturalKey(string? text)
    {
        if (string.IsNullOrEmpty(text)) return "";
        var key = new StringBuilder(text.Length + 16);
        int i = 0;
        while (i < text.Length)
        {
            char c = text[i];
            if (c >= '0' && c <= '9')
            {
                int start = i;
                while (i < text.Length && text[i] >= '0' && text[i] <= '9') i++;
                int first = start;
                while (first < i - 1 && text[first] == '0') first++;
                int digits = i - first;
                if (digits < 12) key.Append('0', 12 - digits);
                key.Append(text, first, digits);
            }
            else
            {
                key.Append(char.ToLowerInvariant(c));
                i++;
            }
        }
        return key.ToString();
    }

    private static readonly string[] SortChoices = { "name", "host", "ip", "type", "manual" };

    /// <summary>What the names of connections sorted by IP address were looked up as, by connection id.</summary>
    public static readonly Dictionary<string, (string Host, string Address)> Addresses = new(StringComparer.Ordinal);
    /// <summary>Connections whose name the sort needs looked up (the window does that and sorts again).</summary>
    public static readonly HashSet<string> Wanted = new(StringComparer.Ordinal);

    /// <summary>An address as text that sorts by its numbers ("" when the text is no address): IPv4 before IPv6.</summary>
    public static string AddressKey(string? text)
    {
        var m = System.Text.RegularExpressions.Regex.Match(text ?? "", @"^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$");
        if (m.Success) return "0|" + string.Join(".", Enumerable.Range(1, 4).Select(i => int.Parse(m.Groups[i].Value).ToString("000")));
        if (text != null && text.Contains(':') && System.Net.IPAddress.TryParse(text, out var six)) return "1|" + Convert.ToHexString(six.GetAddressBytes());
        return "";
    }

    /// <summary>Sorts by IP address: the address entered, else the one its host name was looked up as.
    /// Connections without a known address follow, by host name.</summary>
    private static string IpKey(Profile p)
    {
        string host = p.Type switch
        {
            "SSH" => Profile.Str(p.Section("ssh"), "host").Trim(),
            "Telnet" => Profile.Str(p.Section("telnet"), "host").Trim(),
            _ => "",
        };
        string name = NaturalKey(p.Name);
        if (host.Length == 0) return "3|" + name;
        string key = AddressKey(host);
        if (key.Length == 0)
        {
            if (Addresses.TryGetValue(p.Id, out var known) && known.Host == host) key = AddressKey(known.Address);
            else Wanted.Add(p.Id);
        }
        return key.Length > 0 ? key + "|" + name : "2|" + NaturalKey(host) + "|" + name;
    }

    /// <summary>How a folder (or "" for the top level) is ordered: its own choice, or the nearest folder above it.</summary>
    public static (string By, bool Descending) FolderSort(ProfileStore store, string path)
    {
        string at = path;
        while (true)
        {
            JsonObject? record = at.Length > 0 ? store.FolderRecord(at) : store.RootRecord;
            string by = record == null ? "" : Profile.Str(record, "sort");
            if (Array.IndexOf(SortChoices, by) >= 0)
                return (by, record != null && Profile.Bool(record, "descending", false));
            if (at.Length == 0) return ("name", false);
            at = ProfileStore.ParentFolder(at);
        }
    }

    private static double Order(JsonObject? o) => o != null && o["order"] != null ? Profile.Double(o, "order", double.MaxValue) : double.MaxValue;

    private static string HostKey(Profile p)
    {
        string host = p.Type switch
        {
            "SSH" => Profile.Str(p.Section("ssh"), "host"),
            "Telnet" => Profile.Str(p.Section("telnet"), "host"),
            "Serial" => Profile.Str(p.Section("serial"), "portName"),
            _ => "",
        };
        string name = NaturalKey(p.Name);
        var m = System.Text.RegularExpressions.Regex.Match(host, @"^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$");
        if (m.Success) return "0|" + string.Join(".", Enumerable.Range(1, 4).Select(i => int.Parse(m.Groups[i].Value).ToString("000"))) + "|" + name;
        if (host.Length > 0) return "1|" + NaturalKey(host) + "|" + name;
        return "2|" + name;
    }

    internal sealed class Entry
    {
        public char Kind;          // f, p or s
        public string Value = "";
        public string Name = "";
        public JsonObject? Object;
        public Profile? Profile;
    }

    internal static List<Entry> Sort(ProfileStore store, string path, List<Entry> entries)
    {
        if (entries.Count < 2) return entries;
        var (by, descending) = FolderSort(store, path);
        int Rank(Entry e) => e.Kind == 'f' ? 0 : e.Kind == 'p' ? 1 : 2;
        if (by == "manual")
            return entries.OrderBy(e => Order(e.Object)).ThenBy(Rank).ThenBy(e => NaturalKey(e.Name), StringComparer.Ordinal).ToList();

        // Separators cut the list into parts; each part is sorted on its own, folders before connections.
        var separators = entries.Where(e => e.Kind == 's').OrderBy(e => Order(e.Object)).ThenBy(e => e.Value, StringComparer.Ordinal).ToList();
        var limits = separators.Select(e => Order(e.Object)).ToList();
        var parts = Enumerable.Range(0, separators.Count + 1).Select(_ => new List<Entry>()).ToList();
        foreach (var e in entries)
        {
            if (e.Kind == 's') continue;
            int part = 0;
            double order = limits.Count > 0 ? Order(e.Object) : 0;
            while (part < limits.Count && limits[part] < order) part++;
            parts[part].Add(e);
        }
        Func<Entry, string> key = by switch
        {
            "host" => e => e.Kind == 'p' && e.Profile != null ? HostKey(e.Profile) : NaturalKey(e.Name),
            "ip" => e => e.Kind == 'p' && e.Profile != null ? IpKey(e.Profile) : NaturalKey(e.Name),
            "type" => e => e.Kind == 'p' && e.Profile != null ? e.Profile.Type + "|" + NaturalKey(e.Name) : NaturalKey(e.Name),
            _ => e => NaturalKey(e.Name),
        };
        var sorted = new List<Entry>();
        for (int i = 0; i < parts.Count; i++)
        {
            foreach (char kind in new[] { 'f', 'p' })
            {
                var these = parts[i].Where(e => e.Kind == kind);
                sorted.AddRange(descending ? these.OrderByDescending(key, StringComparer.Ordinal) : these.OrderBy(key, StringComparer.Ordinal));
            }
            if (i < separators.Count) sorted.Add(separators[i]);
        }
        return sorted;
    }

    private static SessionNode ProfileNode(Profile p)
    {
        string text = p.Name;
        string target = p.Target;
        if (target.Length > 0 && target != text) text = text + "   -   " + target;
        return new SessionNode { Kind = NodeKind.Profile, Tag = "p:" + p.Id, Value = p.Id, Text = text, Profile = p, Tip = p.Type + ": " + target + (CloudImport.Summary(p) is { Length: > 0 } cloud ? "\n" + cloud : "") + (NotesTip(Profile.Str(p.Node, "notes")) is { Length: > 0 } notes ? "\n" + notes : "") };
    }

    /// <summary>A connection's notes as its tooltip shows them: at most six lines, none of them endless (Get-PSTermNotesTip).</summary>
    public static string NotesTip(string notes)
    {
        notes = notes.Trim();
        if (notes.Length == 0) return "";
        var lines = notes.Split('\n').Select(l => l.TrimEnd('\r')).Select(l => l.Length > 90 ? l[..87] + "..." : l).ToList();
        if (lines.Count > 6) lines = lines.Take(5).Append("...").ToList();
        return string.Join("\n", lines);
    }

    /// <summary>Build the list. <paramref name="collapsed"/> holds the tags of folded folders;
    /// <paramref name="ports"/> the serial adapters plugged in now.</summary>
    public static List<SessionNode> Build(ProfileStore store, string filter, ISet<string> collapsed, IReadOnlyList<string> ports, int detectedBaud)
    {
        var roots = new List<SessionNode>();
        filter = filter.Trim();
        IEnumerable<Profile> profiles = store.Profiles;
        if (filter.Length > 0)
            profiles = profiles.Where(p => p.Name.Contains(filter, StringComparison.OrdinalIgnoreCase)
                || p.Target.Contains(filter, StringComparison.OrdinalIgnoreCase)
                || p.Folder.Contains(filter, StringComparison.OrdinalIgnoreCase)
                || Profile.Str(p.Node, "notes").Contains(filter, StringComparison.OrdinalIgnoreCase));
        var list = profiles.ToList();

        // Pinned connections come first.
        var pinned = store.Pinned().Select(id => list.FirstOrDefault(p => p.Id == id)).Where(p => p != null).ToList();
        if (pinned.Count > 0)
        {
            var section = new SessionNode { Kind = NodeKind.PinnedSection, Tag = "pin:", Text = "Pinned" };
            foreach (var p in pinned) Attach(section, ProfileNode(p!));
            roots.Add(section);
        }

        // Serial adapters that are plugged in right now.
        if (ports.Count > 0 && (filter.Length == 0 || "serial ports".Contains(filter, StringComparison.OrdinalIgnoreCase) || ports.Any(p => p.Contains(filter, StringComparison.OrdinalIgnoreCase))))
        {
            var section = new SessionNode { Kind = NodeKind.PortsSection, Tag = "ports:", Text = "Detected serial ports" };
            foreach (var port in ports)
                Attach(section, new SessionNode { Kind = NodeKind.Port, Tag = "com:" + port, Value = port, Text = PortLabel(port), Tip = "Not saved. Double-click to open " + port + " at " + detectedBaud + " baud." });
            roots.Add(section);
        }

        // Folders, empty ones too, and the connections inside them.
        var folderPaths = store.AllFolderPaths().ToList();
        if (filter.Length > 0)
        {
            var needed = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var p in list)
                for (string path = p.Folder; path.Length > 0 && needed.Add(path); path = ProfileStore.ParentFolder(path)) { }
            folderPaths = folderPaths.Where(needed.Contains).ToList();
        }
        var folderSet = new HashSet<string>(folderPaths, StringComparer.OrdinalIgnoreCase);
        var contents = new Dictionary<string, List<Entry>>(StringComparer.OrdinalIgnoreCase);
        List<Entry> At(string key) => contents.TryGetValue(key, out var l) ? l : contents[key] = new List<Entry>();
        foreach (var path in folderPaths)
        {
            int cut = path.LastIndexOf('/');
            At(cut > 0 ? path.Substring(0, cut) : "").Add(new Entry { Kind = 'f', Value = path, Object = store.FolderRecord(path), Name = path.Substring(cut + 1) });
        }
        foreach (var p in list)
        {
            string key = folderSet.Contains(p.Folder) ? p.Folder : "";
            At(key).Add(new Entry { Kind = 'p', Value = p.Id, Object = p.Node, Profile = p, Name = p.Name });
        }
        // A search shows only what matches: no separators then.
        if (filter.Length == 0)
            foreach (var s in store.Separators())
            {
                string key = Profile.Str(s, "folder");
                if (key.Length > 0 && !folderSet.Contains(key)) continue;
                At(key).Add(new Entry { Kind = 's', Value = Profile.Str(s, "id"), Object = s, Name = Profile.Str(s, "label") });
            }

        void AddLevel(SessionNode? parent, string folder)
        {
            if (!contents.TryGetValue(folder, out var entries)) return;
            foreach (var e in Sort(store, folder, entries))
            {
                SessionNode node;
                switch (e.Kind)
                {
                    case 'f':
                        node = new SessionNode { Kind = NodeKind.Folder, Tag = "f:" + e.Value, Value = e.Value, Text = e.Name };
                        node.Expanded = filter.Length > 0 || !collapsed.Contains(node.Tag);
                        Add(parent, node);
                        AddLevel(node, e.Value);
                        break;
                    case 'p':
                        Add(parent, ProfileNode(e.Profile!));
                        break;
                    default:
                        Add(parent, new SessionNode { Kind = NodeKind.Separator, Tag = "s:" + e.Value, Value = e.Value, Text = e.Name });
                        break;
                }
            }
        }
        void Add(SessionNode? parent, SessionNode node)
        {
            if (parent == null) roots.Add(node);
            else Attach(parent, node);
        }
        AddLevel(null, "");

        // The sections fold like folders.
        foreach (var r in roots) if (r.IsSection) r.Expanded = filter.Length > 0 || !collapsed.Contains(r.Tag);
        SetLevels(roots, 0);
        return roots;
    }

    private static void Attach(SessionNode parent, SessionNode child)
    {
        child.Parent = parent;
        parent.Children.Add(child);
    }

    private static void SetLevels(List<SessionNode> nodes, int level)
    {
        foreach (var n in nodes) { n.Level = level; SetLevels(n.Children, level + 1); }
    }

    /// <summary>A port as the list shows it: the device name without /dev/ and the cu. prefix.</summary>
    public static string PortLabel(string port)
    {
        string name = port.StartsWith("/dev/", StringComparison.Ordinal) ? port.Substring(5) : port;
        if (name.StartsWith("cu.", StringComparison.Ordinal)) name = name.Substring(3);
        return name;
    }
}
