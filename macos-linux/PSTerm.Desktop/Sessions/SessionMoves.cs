// PSTerm for macOS and Linux - SessionMoves.cs
// Moving connections, folders and separator lines in the session list: by dragging, by Alt+Up and Alt+Down,
// and by Move to folder (src/Store.ps1 Move-PSTermEntry / Move-PSTermEntryTo / Rename-PSTermFolder, and the
// drop rules of src/Ui/SessionTree.ps1). The records are the Windows build's: an "order" number on
// connections, folder records and separators, and a folder's "sort" choice.

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json.Nodes;
using PSTerm.Desktop.Profiles;

namespace PSTerm.Desktop.Sessions;

public enum DropPosition { Into, Before, After }

public static class SessionMoves
{
    private static bool Same(string a, string b) => string.Equals(a, b, StringComparison.OrdinalIgnoreCase);

    /// <summary>True when a folder path lies inside another one ("Lab/Core" is below "Lab").</summary>
    public static bool IsBelow(string path, string parent)
        => path.Length > 0 && parent.Length > 0 && path.StartsWith(parent + "/", StringComparison.OrdinalIgnoreCase);

    private static Profile? ProfileById(ProfileStore store, string id) => store.Profiles.FirstOrDefault(p => p.Id == id);
    private static JsonObject? SeparatorById(ProfileStore store, string id) => store.Separators().FirstOrDefault(s => Profile.Str(s, "id") == id);

    /// <summary>What a folder ("" the top level) holds, in the order the session list shows it (Get-PSTermFolderEntries).</summary>
    internal static List<SessionTreeModel.Entry> FolderEntries(ProfileStore store, string path)
    {
        var entries = new List<SessionTreeModel.Entry>();
        foreach (var folder in store.AllFolderPaths())
            if (Same(ProfileStore.ParentFolder(folder), path))
                entries.Add(new SessionTreeModel.Entry { Kind = 'f', Value = folder, Object = store.FolderRecord(folder), Name = ProfileStore.SplitFolder(folder).Last() });
        foreach (var p in store.Profiles)
            if (Same(p.Folder, path)) entries.Add(new SessionTreeModel.Entry { Kind = 'p', Value = p.Id, Object = p.Node, Profile = p, Name = p.Name });
        foreach (var s in store.Separators())
            if (Same(Profile.Str(s, "folder"), path)) entries.Add(new SessionTreeModel.Entry { Kind = 's', Value = Profile.Str(s, "id"), Object = s, Name = Profile.Str(s, "label") });
        return SessionTreeModel.Sort(store, path, entries);
    }

    /// <summary>The folder an entry (kind f, p or s) is in; null when there is no such entry.</summary>
    public static string? EntryFolder(ProfileStore store, char kind, string value) => kind switch
    {
        'p' => ProfileById(store, value)?.Folder,
        'f' => ProfileStore.ParentFolder(value),
        's' => SeparatorById(store, value) is { } s ? Profile.Str(s, "folder") : null,
        _ => null,
    };

    /// <summary>Number entries 1, 2, 3... in the order given.</summary>
    private static void SetOrder(ProfileStore store, IEnumerable<SessionTreeModel.Entry> entries)
    {
        int n = 0;
        foreach (var e in entries)
        {
            n++;
            var target = e.Object ?? (e.Kind == 'f' ? store.AddFolder(e.Value) : null);
            if (target != null) target["order"] = n;
        }
    }

    /// <summary>Set how a folder is ordered: name, host, type or manual; "" like the folder above it.</summary>
    public static void SetFolderSort(ProfileStore store, string path, string by, bool descending)
    {
        var record = path.Length > 0 ? store.AddFolder(path)! : store.RootRecord;
        record["sort"] = by;
        record["descending"] = descending;
    }

    private static int Part(IList<SessionTreeModel.Entry> entries, int index) => entries.Take(index).Count(e => e.Kind == 's');

    /// <summary>Put a connection into a folder ("" the top level); in the new one it comes last until it is placed.</summary>
    public static bool MoveProfileToFolder(ProfileStore store, string id, string path)
    {
        var p = ProfileById(store, id);
        if (p == null) return false;
        path = ProfileStore.JoinFolder(ProfileStore.SplitFolder(path));
        if (p.Folder != path) p.Node.Remove("order");
        p.Folder = path;
        if (path.Length > 0) store.AddFolder(path);
        return true;
    }

    /// <summary>Rename or move a folder, taking its subfolders, connections and separator lines with it.</summary>
    public static bool RenameFolder(ProfileStore store, string oldPath, string newPath)
    {
        oldPath = ProfileStore.JoinFolder(ProfileStore.SplitFolder(oldPath));
        newPath = ProfileStore.JoinFolder(ProfileStore.SplitFolder(newPath));
        if (oldPath.Length == 0 || oldPath == newPath) return false;
        // A folder cannot be moved into itself.
        if (IsBelow(newPath, oldPath)) return false;

        string Remap(string p)
        {
            if (p == oldPath) return newPath;
            if (IsBelow(p, oldPath)) return newPath + p.Substring(oldPath.Length);
            return p;
        }

        store.AddFolder(oldPath);
        // A folder that moves to another parent comes last there until it is placed.
        bool moved = ProfileStore.ParentFolder(oldPath) != ProfileStore.ParentFolder(newPath);
        var folders = (JsonArray)store.RootRecord["folders"]!;
        foreach (var n in folders)
        {
            if (n is not JsonObject f) continue;
            string path = Profile.Str(f, "path");
            if (moved && path == oldPath) f.Remove("order");
            f["path"] = Remap(path);
        }
        foreach (var p in store.Profiles) if (p.Folder.Length > 0) p.Folder = Remap(p.Folder);
        foreach (var s in store.Separators()) { string f = Profile.Str(s, "folder"); if (f.Length > 0) s["folder"] = Remap(f); }
        if (newPath.Length > 0) store.AddFolder(newPath);

        // Two records can now share a path; keep the one that carries defaults.
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var kept = folders.OfType<JsonObject>().OrderByDescending(f => f["defaults"] is JsonObject).Where(f => seen.Add(Profile.Str(f, "path"))).ToList();
        var order = folders.OfType<JsonObject>().Where(kept.Contains).ToList();
        folders.Clear();
        foreach (var f in order) folders.Add(f);
        return true;
    }

    /// <summary>Add a separator line to a folder, below the entry given (or at the end). Returns its id
    /// (Add-PSTermSeparator).</summary>
    public static string AddSeparator(ProfileStore store, string path, char afterKind = '\0', string afterValue = "", string label = "")
    {
        var entries = FolderEntries(store, path);
        var line = store.AddSeparator(path, label);
        string id = Profile.Str(line, "id");
        int at = entries.FindIndex(e => e.Kind == afterKind && e.Value == afterValue);
        entries.Insert(at < 0 ? entries.Count : at + 1, new SessionTreeModel.Entry { Kind = 's', Value = id, Object = line, Name = label });
        SetOrder(store, entries);
        return id;
    }

    /// <summary>
    /// Move an entry one place up (-1) or down (1) in its folder (Alt+Up / Alt+Down). Returns "moved", "manual"
    /// (moved, and the folder now keeps the order arranged by hand) or "" (nothing to move past).
    /// </summary>
    public static string MoveEntry(ProfileStore store, char kind, string value, int delta)
    {
        var path = EntryFolder(store, kind, value);
        if (path == null) return "";
        var entries = FolderEntries(store, path);
        int index = entries.FindIndex(e => e.Kind == kind && e.Value == value);
        int other = index + Math.Sign(delta);
        if (index < 0 || other < 0 || other >= entries.Count) return "";
        string result = "moved";
        var sort = SessionTreeModel.FolderSort(store, path);
        // In a sorted folder a move past a separator only changes the part; any other move arranges it by hand.
        if (sort.By != "manual" && kind != 's' && entries[other].Kind != 's')
        {
            SetFolderSort(store, path, "manual", sort.Descending);
            result = "manual";
        }
        (entries[index], entries[other]) = (entries[other], entries[index]);
        SetOrder(store, entries);
        return result;
    }

    /// <summary>
    /// Put an entry just before or after another one, in that entry's folder (Move-PSTermEntryTo). Returns the
    /// result ("moved", "manual" or "") and the entry's value afterwards (a moved folder's new path).
    /// </summary>
    public static (string Result, string Value) MoveEntryTo(ProfileStore store, char kind, string value, char targetKind, string targetValue, DropPosition position)
    {
        var none = ("", value);
        if (kind == targetKind && value == targetValue) return none;
        var from = EntryFolder(store, kind, value);
        var to = EntryFolder(store, targetKind, targetValue);
        if (from == null || to == null) return none;

        var before = FolderEntries(store, to);
        int oldIndex = before.FindIndex(e => e.Kind == kind && e.Value == value);

        if (from != to)
        {
            switch (kind)
            {
                case 'p': MoveProfileToFolder(store, value, to); break;
                case 'f':
                    if (to == value || IsBelow(to, value)) return none;
                    string newPath = ProfileStore.JoinFolder(new[] { to, ProfileStore.SplitFolder(value).Last() });
                    if (!RenameFolder(store, value, newPath)) return none;
                    value = newPath;
                    break;
                case 's': SeparatorById(store, value)!["folder"] = to; break;
            }
        }

        var entries = FolderEntries(store, to);
        var moving = entries.FirstOrDefault(e => e.Kind == kind && e.Value == value);
        if (moving == null) return none;
        entries.Remove(moving);
        int at = entries.FindLastIndex(e => e.Kind == targetKind && e.Value == targetValue);
        if (at < 0) return none;
        if (position == DropPosition.After) at++;
        entries.Insert(at, moving);

        string result = "moved";
        if (from == to)
        {
            if (at == oldIndex) return none;
            var sort = SessionTreeModel.FolderSort(store, to);
            if (sort.By != "manual" && kind != 's' && Part(before, oldIndex) == Part(entries, at))
            {
                SetFolderSort(store, to, "manual", sort.Descending);
                result = "manual";
            }
        }
        SetOrder(store, entries);
        return (result, value);
    }

    // ---- the drop rules of the session list (Test-PSTermDrop / Complete-PSTermDrop) ----

    /// <summary>A row of the list as a drag source or target: kind p, f, s or 'n' (the Pinned section), and its value.</summary>
    public static (char Kind, string Value)? Info(SessionNode? node)
    {
        if (node == null) return null;
        // A row in the Pinned section stands for the section.
        if (node.Kind == NodeKind.PinnedSection || node.Parent?.Kind == NodeKind.PinnedSection) return ('n', "");
        return node.Kind switch
        {
            NodeKind.Profile => ('p', node.Value),
            NodeKind.Folder => ('f', node.Value),
            NodeKind.Separator => ('s', node.Value),
            _ => null,
        };
    }

    /// <summary>Whether a row may be dragged at all: connections, folders and separators in their own place.</summary>
    public static bool CanDrag(SessionNode node)
        => node.Kind is NodeKind.Profile or NodeKind.Folder or NodeKind.Separator && node.Parent?.IsSection != true;

    /// <summary>Whether <paramref name="source"/> may be dropped on <paramref name="target"/> (null: the empty space, the top level).</summary>
    public static bool CanDrop(ProfileStore store, SessionNode source, SessionNode? target, DropPosition position)
    {
        if (Info(source) is not { } s) return false;
        var t = Info(target);
        if (target != null && t == null) return false;

        // In the gap above or below a row: that place in the row's folder.
        if (t is { } g && position != DropPosition.Into && g.Kind is 'p' or 'f' or 's' && s.Kind is 'p' or 'f' or 's')
        {
            if (g.Kind == s.Kind && g.Value == s.Value) return false;
            if (s.Kind == 'f')
            {
                var to = EntryFolder(store, g.Kind, g.Value);
                if (to == null || to == s.Value || IsBelow(to, s.Value)) return false;
            }
            return true;
        }

        switch (s.Kind)
        {
            case 'p':
                var profile = ProfileById(store, s.Value);
                if (profile == null) return false;
                if (t == null) return profile.Folder.Length > 0;
                return t.Value.Kind switch
                {
                    'f' => profile.Folder != t.Value.Value,
                    'p' => ProfileById(store, t.Value.Value) is { } other && other.Id != profile.Id && other.Folder != profile.Folder,
                    'n' => !store.IsPinned(s.Value),
                    _ => false,
                };
            case 'f':
                if (t == null) return ProfileStore.ParentFolder(s.Value).Length > 0;
                if (t.Value.Kind != 'f') return false;
                if (t.Value.Value == s.Value || IsBelow(t.Value.Value, s.Value)) return false;
                return ProfileStore.ParentFolder(s.Value) != t.Value.Value;
            case 's':
                var folder = EntryFolder(store, 's', s.Value);
                if (folder == null) return false;
                if (t == null) return folder.Length > 0;
                return t.Value.Kind == 'f' && t.Value.Value != folder;
        }
        return false;
    }

    /// <summary>
    /// Carry out a drop. Returns the tag of the row to select afterwards (a moved folder's new place) or null,
    /// and the folder that now keeps its order by hand, or null.
    /// </summary>
    public static (string? Select, string? Manual, string? OldFolder, string? NewFolder) Drop(ProfileStore store, SessionNode source, SessionNode? target, DropPosition position)
    {
        if (Info(source) is not { } s) return (null, null, null, null);
        var t = Info(target);
        string? select = null, manual = null, oldFolder = null, newFolder = null;

        if (t is { } g && position != DropPosition.Into && g.Kind is 'p' or 'f' or 's' && s.Kind is 'p' or 'f' or 's')
        {
            var moved = MoveEntryTo(store, s.Kind, s.Value, g.Kind, g.Value, position);
            if (s.Kind == 'f' && moved.Value != s.Value) { select = "f:" + moved.Value; oldFolder = s.Value; newFolder = moved.Value; }
            if (moved.Result == "manual") manual = EntryFolder(store, s.Kind, moved.Value);
        }
        else if (s.Kind == 'p')
        {
            if (t?.Kind == 'n') store.SetPinned(s.Value, true);
            else
            {
                string destination = t?.Kind == 'f' ? t.Value.Value : t?.Kind == 'p' ? ProfileById(store, t.Value.Value)?.Folder ?? "" : "";
                MoveProfileToFolder(store, s.Value, destination);
            }
            select = "p:" + s.Value;
        }
        else if (s.Kind == 'f')
        {
            string leaf = ProfileStore.SplitFolder(s.Value).Last();
            string destination = t?.Kind == 'f' ? ProfileStore.JoinFolder(new[] { t.Value.Value, leaf }) : leaf;
            if (RenameFolder(store, s.Value, destination)) { select = "f:" + destination; oldFolder = s.Value; newFolder = destination; }
        }
        else if (s.Kind == 's' && SeparatorById(store, s.Value) is { } separator)
        {
            separator["folder"] = t?.Kind == 'f' ? t.Value.Value : "";
            separator.Remove("order");
        }
        return (select, manual, oldFolder, newFolder);
    }
}
