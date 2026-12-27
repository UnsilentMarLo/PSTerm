// PSTerm for macOS and Linux - MainWindow.Workspaces.cs
// Named workspaces (src/Ui/Workspaces.ps1) and the snippet button bar (src/Ui/SnippetBar.ps1) in the
// window. Reading a workspace to open it, and every change to workspaces.json, runs off the UI thread:
// on a file share another computer may be holding the file.

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Interactivity;
using Avalonia.Media;
using Avalonia.Threading;
using PSTerm.Desktop.Chrome;
using PSTerm.Desktop.Dialogs;
using PSTerm.Desktop.Profiles;
using PSTerm.Desktop.Sessions;
using PSTerm.Layout;

namespace PSTerm.Desktop;

public sealed partial class MainWindow
{
    // =====================================================================
    // Workspaces
    // =====================================================================

    private static string CountText(int count, string what) => count + " " + what + (count != 1 ? "s" : "");

    /// <summary>A name as a menu header: an underscore would mark an access key.</summary>
    private static string MenuText(string name) => name.Replace("_", "__");

    /// <summary>What is open now, as a workspace of this name.</summary>
    internal Workspace Snapshot(string name)
    {
        SyncTabOrder();
        var listed = _tabs.ToList();
        var sessions = new List<JsonObject>();
        var keys = new Dictionary<TabGroup, string>();
        foreach (var tab in listed)
        {
            var entry = _store.Profiles.Any(p => p.Id == tab.Profile.Id)
                ? Workspace.SavedSession(tab.Profile.Id, tab.Profile.Name)
                : Workspace.TypedSession(tab.Profile);
            if (_items.TryGetValue(tab, out var item) && item.Group is { } group)
            {
                if (!keys.TryGetValue(group, out var key)) keys[group] = key = (keys.Count + 1).ToString();
                entry["group"] = group.Title;
                entry["groupColour"] = ColourText(group.Colour);
                entry["groupCollapsed"] = group.Collapsed;
                entry["groupKey"] = key;
            }
            sessions.Add(entry);
        }
        var panes = _paneHost.Panes.Select(c => listed.FindIndex(t => ReferenceEquals(t.View, c))).ToList();
        int selected = _active == null ? 0 : Math.Max(0, listed.IndexOf(_active));
        return new Workspace(name, _paneHost.LayoutSpec, panes, selected, sessions);
    }

    /// <summary>The tooltip of a workspace: what it opens.</summary>
    private string WorkspaceSummary(Workspace workspace)
    {
        var names = workspace.Sessions.Select(one =>
        {
            string id = Profile.Str(one, "id");
            if (id.Length > 0)
            {
                if (_store.Profiles.FirstOrDefault(p => p.Id == id) is { } saved) return saved.Name;
                return (Profile.Str(one, "name") is { Length: > 0 } was ? was : "a connection") + " (deleted)";
            }
            return Workspace.TypedProfile(Profile.Str(one, "profileJson"))?.Name ?? "?";
        }).ToList();

        string layout = "";
        if (PaneTree.Parse(workspace.Layout)?.ToSpec() is { } spec && spec != "p")
        {
            var preset = PaneLayouts.FirstOrDefault(p => PaneTree.Parse(PaneTree.PresetSpec(p.Name))?.ToSpec() == spec);
            layout = preset.Text != null ? ", " + preset.Text.ToLowerInvariant() : ", split view";
        }
        var shown = names.Take(12).ToList();
        if (names.Count > shown.Count) shown.Add("and " + (names.Count - shown.Count) + " more");
        return CountText(names.Count, "session") + layout + "\n" + string.Join("\n", shown);
    }

    private MenuItem WorkspacesMenu()
    {
        var top = new MenuItem { Header = "Workspaces", ItemsSource = WorkspaceEntries() };
        ToolTip.SetTip(top, "Sets of sessions with their tab groups and split layout, saved under a name.");
        return top;
    }

    /// <summary>The Workspaces submenu: open one by its name, and save, rename or delete them.</summary>
    internal List<object> WorkspaceEntries()
    {
        var entries = new List<object>();
        var list = new List<Workspace>();
        string problem = "";
        try { list = Workspaces.Load(); }
        catch (Exception ex) { problem = ex.Message; }
        if (problem.Length > 0) entries.Add(MenuEntry("The workspaces could not be read", () => { }, false, problem));
        else if (list.Count == 0) entries.Add(new MenuItem { Header = "No workspaces saved yet", IsEnabled = false });
        foreach (var w in list)
        {
            string id = w.Id;
            entries.Add(MenuEntry(MenuText(w.Name), () => _ = OpenWorkspace(id), true, WorkspaceSummary(w)));
        }
        entries.Add(new Separator());
        bool open = _tabs.Count > 0;
        entries.Add(MenuEntry("Save as a workspace...", () => _ = SaveWorkspace(), open,
            open ? "The open sessions, their tab groups and the split layout, under a name." : "Open the sessions first."));
        if (list.Count == 0) return entries;

        var actions = new (string Text, string Tip, bool Enabled, Func<string, Task> Run)[]
        {
            ("Save over", "Replace what a workspace holds with the open sessions.", open, OverwriteWorkspace),
            ("Rename", "Give a workspace another name.", true, RenameWorkspace),
            ("Delete", "Remove a workspace. Its connections stay.", true, RemoveWorkspace),
        };
        foreach (var (text, tip, enabled, run) in actions)
        {
            var sub = new MenuItem { Header = text, IsEnabled = enabled };
            ToolTip.SetTip(sub, tip);
            sub.ItemsSource = list.Select(w =>
            {
                string id = w.Id;
                return (object)MenuEntry(MenuText(w.Name), () => _ = run(id), true, WorkspaceSummary(w));
            }).ToList();
            entries.Add(sub);
        }
        return entries;
    }

    // ---- the menu bar's copy of the submenu ----

    private NativeMenu? _workspaceNative;

    private NativeMenuItem WorkspacesNativeItem()
    {
        _workspaceNative = new NativeMenu();
        FillWorkspaceNative(new List<Workspace>());
        // Another computer on the folder may have saved one: read when the menu is about to show.
        _workspaceNative.NeedsUpdate += (_, _) => RefreshWorkspaceMenu();
        return new NativeMenuItem("Workspaces") { Menu = _workspaceNative };
    }

    private void RefreshWorkspaceMenu()
    {
        if (_workspaceNative == null) return;
        try { FillWorkspaceNative(Workspaces.Load()); }
        catch (Exception) { }    // the Menu button's submenu says what is wrong
    }

    private void FillWorkspaceNative(List<Workspace> list)
    {
        var menu = _workspaceNative!;
        menu.Items.Clear();
        NativeMenuItem Entry(string header, Action action)
        {
            var item = new NativeMenuItem(header);
            item.Click += (_, _) => action();
            return item;
        }
        foreach (var w in list)
        {
            string id = w.Id;
            menu.Items.Add(Entry(MenuText(w.Name), () => _ = OpenWorkspace(id)));
        }
        if (list.Count > 0) menu.Items.Add(new NativeMenuItemSeparator());
        menu.Items.Add(Entry("Save as a Workspace...", () => _ = SaveWorkspace()));
        if (list.Count == 0) return;
        foreach (var (text, run) in new (string, Func<string, Task>)[] { ("Save Over", OverwriteWorkspace), ("Rename", RenameWorkspace), ("Delete", RemoveWorkspace) })
        {
            var sub = new NativeMenu();
            foreach (var w in list)
            {
                string id = w.Id;
                sub.Items.Add(Entry(MenuText(w.Name), () => _ = run(id)));
            }
            menu.Items.Add(new NativeMenuItem(text) { Menu = sub });
        }
    }

    private void AddWorkspaceCommands(List<PaletteCommand> commands)
    {
        var list = new List<Workspace>();
        try { list = Workspaces.Load(); }
        catch (Exception) { }
        foreach (var w in list)
        {
            string id = w.Id;
            commands.Add(new("Open workspace: " + w.Name, CountText(w.Sessions.Count, "session"), () => _ = OpenWorkspace(id)));
        }
        commands.Add(new("Save as a workspace...", "The open sessions, groups and layout", () => _ = SaveWorkspace()));
        foreach (var w in list)
        {
            string id = w.Id;
            commands.Add(new("Save over workspace: " + w.Name, "With what is open now", () => _ = OverwriteWorkspace(id)));
            commands.Add(new("Rename workspace: " + w.Name, "Another name", () => _ = RenameWorkspace(id)));
            commands.Add(new("Delete workspace: " + w.Name, "Its connections stay", () => _ = RemoveWorkspace(id)));
        }
    }

    // ---- opening ----

    /// <summary>Read again when it is used: another computer may have changed it since the menu was made.</summary>
    private async Task<Workspace?> ReadWorkspace(string id)
    {
        List<Workspace> list;
        try { list = await Task.Run(Workspaces.Load); }
        catch (Exception ex) { await Ask.Show(this, "Workspaces", "The workspaces could not be read.", ex.Message, "OK"); return null; }
        var one = list.FirstOrDefault(w => w.Id == id);
        if (one == null) SetStatusMessage("That workspace no longer exists.", 1);
        return one;
    }

    /// <summary>Open the sessions a workspace holds after the tabs that are open, with their tab groups.
    /// Tabs has one entry per session, null where none was opened.</summary>
    private (TerminalTab?[] Tabs, int Opened, List<string> Missing, int Failed, string Why) OpenSessions(IReadOnlyList<JsonObject> sessions)
    {
        var tabs = new TerminalTab?[sessions.Count];
        var missing = new List<string>();
        int opened = 0, failed = 0;
        string why = "";
        var groups = new Dictionary<string, (List<StripItem> Items, string Title, string Colour, bool Collapsed)>(StringComparer.Ordinal);
        for (int i = 0; i < sessions.Count; i++)
        {
            var one = sessions[i];
            try
            {
                string id = Profile.Str(one, "id");
                bool saved = id.Length > 0;
                Profile? profile = null;
                if (saved)
                {
                    profile = _store.Profiles.FirstOrDefault(p => p.Id == id);
                    if (profile == null) missing.Add(Profile.Str(one, "name") is { Length: > 0 } was ? was : "a deleted connection");
                }
                else if (Profile.Str(one, "profileJson") is { Length: > 0 } json)
                {
                    profile = Workspace.TypedProfile(json);
                    if (profile == null) { failed++; why = "its settings cannot be read."; }
                }
                if (profile == null) continue;
                Open(profile, temporary: !saved);
                tabs[i] = _tabs[^1];
                opened++;
                string key = Profile.Str(one, "groupKey");
                if (key.Length == 0) continue;
                if (!groups.TryGetValue(key, out var group))
                    groups[key] = group = (new List<StripItem>(), Profile.Str(one, "group"), Profile.Str(one, "groupColour"), Profile.Bool(one, "groupCollapsed", false));
                group.Items.Add(_items[_tabs[^1]]);
            }
            catch (Exception ex) { failed++; why = ex.Message; }
        }
        RestoreGroups(groups.Values);
        return (tabs, opened, missing, failed, why);
    }

    /// <summary>Make kept tab groups stand again: name, colour and fold.</summary>
    private void RestoreGroups(IEnumerable<(List<StripItem> Items, string Title, string Colour, bool Collapsed)> groups)
    {
        var folded = new List<TabGroup>();
        foreach (var (items, title, colourText, collapsed) in groups)
        {
            if (items.Count == 0) continue;
            Color? colour = Color.TryParse(colourText, out var c) ? c : null;
            if (_strip.CreateGroup(items, title, colour) is { } group && collapsed) folded.Add(group);
        }
        SyncTabOrder();
        foreach (var group in folded) _strip.SetCollapsed(group, true);
    }

    /// <summary>Open a saved workspace beside what is open; nothing is closed.</summary>
    internal async Task OpenWorkspace(string id)
    {
        RefreshFromDisk();
        if (await ReadWorkspace(id) is not { } workspace) return;
        var sessions = workspace.Sessions;
        int count = sessions.Count(s => Profile.Str(s, "profileJson").Length > 0 || _store.Profiles.Any(p => p.Id == Profile.Str(s, "id")));
        if (count > 10 && await Ask.Show(this, "Connect", "Open " + count + " connections at once?\n\nEach gets a tab of its own and logs in.", null, "Cancel", "Open " + count) != 1) return;

        bool wasEmpty = _tabs.Count == 0;
        var result = OpenSessions(sessions);
        if (result.Opened > 0)
        {
            string? spec = PaneTree.Parse(workspace.Layout)?.ToSpec();
            // One tab at a time is not forced on a split view that is in use: there is nothing to arrange.
            if (spec != null && (spec != "p" || wasEmpty)) SetPaneLayout(spec);
            if (spec != null && spec != "p")
            {
                var panes = workspace.Panes;
                for (int i = 0; i < panes.Count && i < _paneHost.PaneCount; i++)
                    if (panes[i] >= 0 && panes[i] < result.Tabs.Length && result.Tabs[panes[i]] is { } shown) _paneHost.SetPane(i, shown.View, _items[shown]);
            }
            int k = workspace.Selected;
            var chosen = (k >= 0 && k < result.Tabs.Length ? result.Tabs[k] : null) ?? result.Tabs.First(t => t != null)!;
            int pane = _paneHost.IndexOfPane(chosen.View);
            if (pane >= 0) _paneHost.ActivePane = pane;
            _strip.Select(_items[chosen]);
            ShowTab(chosen);
            _strip.GatherShown();
            SyncTabOrder();
        }

        string said = "Workspace '" + workspace.Name + "': opened " + CountText(result.Opened, "session") + ".";
        var trouble = new List<string>();
        if (result.Missing.Count > 0) trouble.Add("Skipped, no longer in the connection list: " + string.Join(", ", result.Missing) + ".");
        if (result.Failed > 0) trouble.Add(result.Failed + " could not be opened: " + result.Why);
        if (trouble.Count == 0) { SetStatusMessage(said); return; }
        SetStatusMessage(said + " " + string.Join(" ", trouble), 1);
        await Ask.Show(this, "Workspace", said + "\n\n" + string.Join("\n\n", trouble), null, "OK");
    }

    // ---- saving, renaming, deleting ----

    internal async Task SaveWorkspace()
    {
        int count = _tabs.Count;
        if (count == 0) { SetStatusMessage("Open the sessions first, then save them as a workspace.", 1); return; }
        string name = "";
        while (true)
        {
            string? answer = await Ask.Input(this, "Save workspace", "Name for the " + CountText(count, "open session") + ", with tab groups and split layout:", name,
                "Passwords are not part of a workspace: a saved connection logs in as it always does.");
            if (answer == null) return;
            name = answer.Trim();
            string bad = Workspaces.NameProblem(name);
            if (bad.Length == 0) break;
            await Ask.Show(this, "Save workspace", bad, null, "OK");
        }
        try
        {
            var snapshot = Snapshot(name);
            if (!await Task.Run(() => Workspaces.Save(snapshot)))
            {
                if (await Ask.Show(this, "Save workspace", "A workspace called '" + name + "' already exists. Replace it with what is open now?", null, "Cancel", "Replace") != 1) return;
                await Task.Run(() => Workspaces.Save(snapshot, true));
            }
            SetStatusMessage("Saved workspace '" + name + "' (" + CountText(count, "session") + ").");
            RefreshWorkspaceMenu();
        }
        catch (Exception ex) { await Ask.Show(this, "Save workspace", "The workspace was not saved.", ex.Message, "OK"); }
    }

    internal async Task OverwriteWorkspace(string id)
    {
        if (await ReadWorkspace(id) is not { } workspace) return;
        int count = _tabs.Count;
        if (count == 0) { SetStatusMessage("Nothing is open, so there is nothing to save over the workspace.", 1); return; }
        if (await Ask.Show(this, "Save over workspace", "Save the " + CountText(count, "open session") + " over '" + workspace.Name + "'?\n\nWhat it held before is replaced.", null, "Cancel", "Save over") != 1) return;
        try
        {
            var snapshot = Snapshot(workspace.Name);
            string name = await Task.Run(() => Workspaces.UpdateSessions(id, snapshot));
            SetStatusMessage("Saved workspace '" + name + "' (" + CountText(count, "session") + ").");
            RefreshWorkspaceMenu();
        }
        catch (Exception ex) { await Ask.Show(this, "Save over workspace", "The workspace was not saved.", ex.Message, "OK"); }
    }

    internal async Task RenameWorkspace(string id)
    {
        if (await ReadWorkspace(id) is not { } workspace) return;
        string name = workspace.Name;
        while (true)
        {
            string? answer = await Ask.Input(this, "Rename workspace", "New name of the workspace:", name);
            if (answer == null) return;
            name = answer.Trim();
            string bad = Workspaces.NameProblem(name);
            if (bad.Length == 0)
            {
                try
                {
                    string wanted = name;
                    var done = await Task.Run(() => Workspaces.Rename(id, wanted));
                    if (done == RenameResult.Renamed) { SetStatusMessage("The workspace is now called '" + name + "'."); RefreshWorkspaceMenu(); return; }
                    if (done == RenameResult.Gone) { SetStatusMessage("That workspace no longer exists.", 1); return; }
                    bad = "A workspace called '" + name + "' already exists. Choose another name.";
                }
                catch (Exception ex) { bad = "The workspace was not renamed.\n\n" + ex.Message; }
            }
            await Ask.Show(this, "Rename workspace", bad, null, "OK");
        }
    }

    internal async Task RemoveWorkspace(string id)
    {
        if (await ReadWorkspace(id) is not { } workspace) return;
        if (await Ask.Show(this, "Delete workspace", "Delete the workspace '" + workspace.Name + "'?\n\nThe connections in it stay, and so does what is open.", null, "Cancel", "Delete") != 1) return;
        try
        {
            await Task.Run(() => Workspaces.Remove(id));
            SetStatusMessage("Deleted the workspace '" + workspace.Name + "'.");
            RefreshWorkspaceMenu();
        }
        catch (Exception ex) { await Ask.Show(this, "Delete workspace", "The workspace was not deleted.", ex.Message, "OK"); }
    }

    // =====================================================================
    // Snippet buttons
    // =====================================================================

    private readonly SnippetBar _snippetBar = new();
    private (long, long) _snippetStamp;

    private void InitSnippetBar()
    {
        _snippetBar.Clicked += id => _ = SendFromBar(id);
        _snippetBar.MenuRequested += ShowSnippetBarMenu;
        _snippetBar.MoreClicked += ShowSnippetBarMore;
        UpdateSnippetBar();
    }

    /// <summary>A button's tooltip: the name and the text it sends, cut short when it is long.</summary>
    private static string SnippetTip(Snippet snippet)
    {
        var lines = snippet.Text.Replace("\r\n", "\n").Split('\n', '\r').Select(l => l.TrimEnd()).ToList();
        while (lines.Count > 0 && lines[^1].Length == 0) lines.RemoveAt(lines.Count - 1);
        var shown = lines.Take(12).Select(l => l.Length > 100 ? l.Substring(0, 100) + "..." : l).ToList();
        if (lines.Count > shown.Count) shown.Add("... and " + (lines.Count - shown.Count) + " more lines");
        if (shown.Count == 0) shown.Add("An empty snippet.");
        return snippet.Name + "\n\n" + string.Join("\n", shown);
    }

    /// <summary>Show the buttons as they are now saved, and the bar when it is wanted. A bar that is not
    /// shown costs nothing: the snippets are not even read.</summary>
    internal void UpdateSnippetBar()
    {
        if (!_settings.SnippetBarVisible) { _snippetBar.IsVisible = false; return; }
        _snippetStamp = SharedFile.Stamp(Snippets.FilePath);
        _snippetBar.SetItems(Snippets.Pinned(Snippets.Load(), _settings.SnippetButtons)
            .Select(s => new SnippetBarEntry(s.Id, s.Name, SnippetTip(s))).ToList());
        UpdateSnippetBarState();
        _snippetBar.IsVisible = true;
    }

    /// <summary>Snippets saved by another window or computer.</summary>
    private void ReloadSnippetBarIfChanged()
    {
        if (_snippetBar.IsVisible && SharedFile.Stamp(Snippets.FilePath) != _snippetStamp) UpdateSnippetBar();
    }

    private void UpdateSnippetBarState() => _snippetBar.CanSend = _active?.IsLive == true;

    /// <summary>Send the snippet of a button: read again, then the same as from the Snippets menu.</summary>
    private async Task SendFromBar(string id)
    {
        var snippet = Snippets.Load().FirstOrDefault(s => s.Id == id);
        if (snippet == null) { SetStatusMessage("That snippet no longer exists.", 1); UpdateSnippetBar(); return; }
        await InvokeSnippet(snippet);
        FocusTerminal();
    }

    /// <summary>Change the buttons or show or hide the bar, save it, and show it.</summary>
    internal void ChangeSnippetBar(string id, PinAction? action, bool? visible = null)
    {
        if (action is { } what)
        {
            // On top of what is in the file now: another computer may have pinned since it was read.
            var disk = MacSettings.Load();
            var pinned = disk.FromFile ? disk.SnippetButtons : _settings.SnippetButtons;
            _settings.SnippetButtons = Snippets.EditPins(pinned, id, what, Snippets.Load().Select(s => s.Id));
            // Pinning a snippet is asking for its button.
            if (what == PinAction.Pin) _settings.SnippetBarVisible = true;
        }
        if (visible is { } show) _settings.SnippetBarVisible = show;
        _settings.Save();
        UpdateSnippetBar();
    }

    private MenuItem SnippetBarMenuItem()
        => MenuEntry(_settings.SnippetBarVisible ? "Hide the snippet buttons" : "Show the snippet buttons",
            () => ChangeSnippetBar("", null, !_settings.SnippetBarVisible), true, "A bar under the terminals with a button for each pinned snippet.");

    /// <summary>The right-click menu of the bar; <paramref name="id"/>: the button it was on, "" beside them.</summary>
    internal List<object> SnippetBarMenuEntries(string id)
    {
        var snippets = Snippets.Load();
        var pinned = Snippets.Pinned(snippets, _settings.SnippetButtons);
        var entries = new List<object>();
        int at = pinned.FindIndex(s => s.Id == id);
        if (at >= 0)
        {
            entries.Add(MenuEntry("Edit the snippet...", () => ShowSnippetManager(id)));
            entries.Add(MenuEntry("Unpin from the bar", () => ChangeSnippetBar(id, PinAction.Unpin), true, "Take the button away. The snippet itself stays."));
            entries.Add(MenuEntry("Move left", () => ChangeSnippetBar(id, PinAction.Left), at > 0));
            entries.Add(MenuEntry("Move right", () => ChangeSnippetBar(id, PinAction.Right), at < pinned.Count - 1));
            entries.Add(new Separator());
        }
        var free = snippets.Where(s => pinned.All(p => p.Id != s.Id)).ToList();
        var add = new MenuItem { Header = "Add a button", IsEnabled = free.Count > 0 };
        ToolTip.SetTip(add, free.Count > 0 ? "Pin a saved snippet to the bar." : "Every saved snippet has a button.");
        add.ItemsSource = free.Select(s =>
        {
            string one = s.Id;
            return (object)MenuEntry(MenuText(s.Name), () => ChangeSnippetBar(one, PinAction.Pin), true, SnippetTip(s));
        }).ToList();
        entries.Add(add);
        entries.Add(MenuEntry("Manage snippets", ShowSnippetManager));
        entries.Add(new Separator());
        entries.Add(MenuEntry("Hide the snippet buttons", () => ChangeSnippetBar("", null, false), true, "Show them again from the menu or the Snippets button."));
        return entries;
    }

    private void ShowSnippetBarMenu(string id)
        => new ContextMenu { ItemsSource = SnippetBarMenuEntries(id) }.Open(_snippetBar);

    /// <summary>The buttons that do not fit: a click sends, a right click has the button's own menu.
    /// <paramref name="close"/> closes the menu these are in.</summary>
    internal List<object> SnippetBarMoreEntries(Action? close = null)
    {
        var entries = new List<object>();
        bool live = _active?.IsLive == true;
        foreach (var hidden in _snippetBar.Hidden)
        {
            string id = hidden.Key;
            // Greyed with no connection to send to, as in the Snippets menu.
            var entry = new MenuItem { Header = MenuText(hidden.Text), IsEnabled = live };
            ToolTip.SetTip(entry, hidden.Tip);
            // A right click must never send: it is taken before the menu sees it.
            entry.AddHandler(PointerReleasedEvent, (_, e) =>
            {
                if (e.InitialPressMouseButton != MouseButton.Right) return;
                e.Handled = true;
                close?.Invoke();
                Dispatcher.UIThread.Post(() => ShowSnippetBarMenu(id));
            }, RoutingStrategies.Tunnel, true);
            entry.Click += (_, _) => _ = SendFromBar(id);
            entries.Add(entry);
        }
        return entries;
    }

    private void ShowSnippetBarMore()
    {
        var menu = new ContextMenu { Placement = PlacementMode.TopEdgeAlignedRight };
        menu.ItemsSource = SnippetBarMoreEntries(menu.Close);
        menu.Open(_snippetBar.More);
    }
}
