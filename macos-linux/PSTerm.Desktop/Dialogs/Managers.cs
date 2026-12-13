// PSTerm for macOS and Linux - Managers.cs
// The windows behind the ribbon's Automation group, laid out as on Windows (src/Ui/Tools.ps1):
//   CredentialManager  Show-PSTermCredentialManager  saved logins and passwords to type
//   SnippetManager     Show-PSTermSnippetManager     saved blocks of commands
//   BroadcastWindow    Show-PSTermBroadcastDialog    one line to the tabs that are ticked
// plus the question for a snippet's {{variables}} (Show-PSTermSnippetValues).

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Layout;
using Avalonia.Media;
using PSTerm.Desktop.Chrome;
using PSTerm.Desktop.Profiles;
using PSTerm.Desktop.Sessions;

namespace PSTerm.Desktop.Dialogs;

/// <summary>Pieces the dialogs share: a window in the interface's colours, rows of labelled fields, buttons.</summary>
internal static class Kit
{
    public static void Style(Window w, string title, double width, double height)
    {
        var t = ChromeTheme.Current;
        w.Title = title;
        w.Width = width;
        w.Height = height;
        w.MinWidth = Math.Min(width, 460);
        w.MinHeight = Math.Min(height, 300);
        w.WindowStartupLocation = WindowStartupLocation.CenterOwner;
        w.Background = new SolidColorBrush(t.Background);
        w.Foreground = new SolidColorBrush(t.Text);
        w.FontSize = ChromeTheme.UiFontSize;
    }

    public static Button Button(string text, string? tip = null, double minWidth = 88)
    {
        var b = new Button { Content = text, Classes = { "chrome" }, MinWidth = minWidth, Height = ChromeTheme.RowHeight };
        if (tip != null) ToolTip.SetTip(b, tip);
        return b;
    }

    public static TextBox Text(string? placeholder = null, string? tip = null)
    {
        var box = new TextBox { Classes = { "chrome" }, PlaceholderText = placeholder ?? "" };
        if (tip != null) ToolTip.SetTip(box, tip);
        return box;
    }

    public static TextBlock Muted(string text = "") => new()
    {
        Text = text,
        TextWrapping = TextWrapping.Wrap,
        Foreground = new SolidColorBrush(ChromeTheme.Current.TextMuted),
    };

    /// <summary>Give a field the name of its label, for screen readers: the field itself, or the box in a row of a box and buttons.</summary>
    public static void NameAfter(Control field, string label)
    {
        if (string.IsNullOrWhiteSpace(label)) return;
        Control target = field is Panel p ? p.Children.OfType<Control>().FirstOrDefault(x => x is TextBox or ComboBox) ?? field : field;
        if (string.IsNullOrEmpty(Avalonia.Automation.AutomationProperties.GetName(target))) Avalonia.Automation.AutomationProperties.SetName(target, label);
    }

    public static Grid Fields(double labelWidth, params (string Label, Control Field)[] rows)
    {
        var g = new Grid { ColumnDefinitions = new ColumnDefinitions(labelWidth + ",*"), RowSpacing = 6 };
        for (int i = 0; i < rows.Length; i++)
        {
            g.RowDefinitions.Add(new RowDefinition(GridLength.Auto));
            var label = new TextBlock { Text = rows[i].Label, VerticalAlignment = VerticalAlignment.Center, Foreground = new SolidColorBrush(ChromeTheme.Current.TextMuted) };
            if (rows[i].Field is TextBox { AcceptsReturn: true }) label.VerticalAlignment = VerticalAlignment.Top;
            NameAfter(rows[i].Field, rows[i].Label);
            Grid.SetRow(label, i);
            Grid.SetRow(rows[i].Field, i);
            Grid.SetColumn(rows[i].Field, 1);
            g.Children.Add(label);
            g.Children.Add(rows[i].Field);
        }
        return g;
    }

    public static StackPanel Row(params Control[] items)
    {
        var p = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6 };
        foreach (var c in items) p.Children.Add(c);
        return p;
    }

    /// <summary>A list on the left in the surface colour, like the session list.</summary>
    public static ListBox List(string tip)
    {
        var list = new ListBox
        {
            Width = 210,
            Background = new SolidColorBrush(ChromeTheme.Current.Surface),
            BorderBrush = new SolidColorBrush(ChromeTheme.Current.Border),
            BorderThickness = new Thickness(1),
        };
        ToolTip.SetTip(list, tip);
        return list;
    }

    /// <summary>The window's bottom row: Close at the right.</summary>
    public static Control Footer(Window w, params Control[] extra)
    {
        var close = Button("Close");
        close.IsCancel = true;
        close.Click += (_, _) => w.Close();
        var p = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6, HorizontalAlignment = HorizontalAlignment.Right, Margin = new Thickness(0, 10, 0, 0) };
        foreach (var c in extra) p.Children.Add(c);
        p.Children.Add(close);
        return p;
    }
}

// =========================================================================
// Saved credentials
// =========================================================================

public sealed class CredentialManager : Window
{
    /// <summary>What an empty password box shows when a password is saved.</summary>
    public const string SavedMark = "********";

    private readonly ProfileStore _store;
    private readonly Func<string?> _save;
    private readonly ListBox _list = Kit.List("Saved credentials. Pick one to change it.");
    private readonly TextBox _name = Kit.Text(null, "What the credential is for, for example \"Core switches\" or \"Lab enable\". It is the name you pick it by.");
    private readonly TextBox _user = Kit.Text(null, "The name to log in with. Leave empty for a password that is used on its own, such as an enable password.");
    private readonly TextBox _secret = Kit.Text(null, "Saved in " + SecretStore.PlaceName + " and never written to the connection file.");
    private readonly TextBlock _usage = Kit.Muted();
    private readonly TextBlock _problem = new() { TextWrapping = TextWrapping.Wrap };
    private string _id = "";
    private string _shownName = "", _shownUser = "";
    /// <summary>The ids behind the names in the list box, in its order.</summary>
    private List<string> _listed = new();

    /// <param name="save">Saves the connection file; returns what went wrong, or null.</param>
    public CredentialManager(ProfileStore store, Func<string?> save)
    {
        _store = store;
        _save = save;
        Kit.Style(this, "Credentials", 680, 420);
        _secret.PasswordChar = '•';
        _problem.Foreground = new SolidColorBrush(ChromeTheme.Current.Warning);

        var add = Kit.Button("New", "Clear the fields to enter a new credential.");
        var save2 = Kit.Button("Save", "Save this credential (add it, or update the selected one).");
        var delete = Kit.Button("Delete", "Delete the selected credential and its stored password.");
        add.Click += (_, _) => Clear();
        save2.Click += async (_, _) => await SaveCurrent();
        delete.Click += async (_, _) => await DeleteCurrent();

        var right = new StackPanel { Spacing = 8, Margin = new Thickness(14, 0, 0, 0) };
        right.Children.Add(Kit.Fields(96, ("Name", _name), ("User name", _user), ("Password", _secret)));
        right.Children.Add(Kit.Muted(SavedMark + " means a password is saved. Type a new one to replace it."));
        right.Children.Add(_usage);
        right.Children.Add(Kit.Row(add, save2, delete));
        right.Children.Add(_problem);
        if (!SecretStore.Available) { _problem.Text = SecretStore.Problem; _secret.IsEnabled = false; }

        var body = new DockPanel { Margin = new Thickness(16) };
        var footer = Kit.Footer(this);
        DockPanel.SetDock(footer, Dock.Bottom);
        DockPanel.SetDock(_list, Dock.Left);
        body.Children.Add(footer);
        body.Children.Add(_list);
        body.Children.Add(right);
        Content = body;

        _list.SelectionChanged += (_, _) => Load();
        Refresh();
        Opened += (_, _) => _name.Focus();
    }

    private List<JsonObjectView> Items => _store.Credentials().Select(c => new JsonObjectView(c)).ToList();

    private void Refresh(string? select = null)
    {
        var items = Items;
        _listed = items.Select(i => i.Id).ToList();
        _list.ItemsSource = items.Select(i => i.Name).ToList();
        if (select != null) _list.SelectedIndex = _listed.IndexOf(select);
    }

    private void Load()
    {
        int index = _list.SelectedIndex;
        if (index < 0 || index >= _listed.Count) return;
        string picked = _listed[index];
        if (Items.FirstOrDefault(i => i.Id == picked) is not { } c) { Clear(); Refresh(); return; }
        _id = c.Id;
        _name.Text = _shownName = c.Name;
        _user.Text = _shownUser = c.User;
        _secret.Text = "";
        // Shown in the empty box as a placeholder only, so it can never be taken for the password and saved.
        _secret.PlaceholderText = SecretStore.IsSaved(c.SecretKey) ? SavedMark : "";
        var (connections, folders) = _store.CredentialUse(_id);
        string where = Where(connections, folders);
        _usage.Text = where.Length > 0 ? "Used by " + where + "." : "Not used by any connection or folder.";
        const string fromWindows = " One saved on a Windows PC can only be read here when the profile folder has a master password (Settings > General).";
        if (SecretStore.Get(c.SecretKey) == null)
            _usage.Text += (SecretStore.IsSaved(c.SecretKey) ? " The saved password cannot be read on this computer." : " No password saved here.") + fromWindows;
        _problem.Text = SecretStore.Available ? "" : SecretStore.Problem;
    }

    private static string Where(int connections, int folders)
    {
        var parts = new List<string>();
        if (connections > 0) parts.Add(connections + " connection" + (connections != 1 ? "s" : ""));
        if (folders > 0) parts.Add(folders + " folder" + (folders != 1 ? "s" : ""));
        return string.Join(" and ", parts);
    }

    private void Clear()
    {
        _list.SelectedIndex = -1;
        _id = "";
        _name.Text = _user.Text = _secret.Text = _usage.Text = "";
        _shownName = _shownUser = "";
        _secret.PlaceholderText = "";
        _problem.Text = SecretStore.Available ? "" : SecretStore.Problem;
        _name.Focus();
    }

    private async Task SaveCurrent()
    {
        string name = (_name.Text ?? "").Trim();
        string user = (_user.Text ?? "").Trim();
        if (name.Length == 0) { await Ask.Show(this, "Credentials", "Give the credential a name.", null, "OK"); return; }
        // A box left as it was shown keeps what the credential has now: another computer may have changed it.
        if (_id.Length > 0 && Items.FirstOrDefault(i => i.Id == _id) is { } now)
        {
            if (name == _shownName) name = now.Name;
            if (user == _shownUser) user = now.User;
        }
        if (Items.Any(i => i.Name == name && i.Id != _id)) { await Ask.Show(this, "Credentials", "There is already a credential called '" + name + "'.", null, "OK"); return; }
        var saved = _store.SetCredential(_id.Length > 0 ? _id : null, name, user, _secret.IsEnabled ? _secret.Text ?? "" : null, out string? problem);
        _id = Profile.Str(saved, "id");
        string? fileProblem = _save();
        _secret.Text = "";
        Refresh(_id);
        _problem.Text = problem != null ? "The password could not be saved: " + problem : fileProblem ?? "";
    }

    private async Task DeleteCurrent()
    {
        if (_id.Length == 0) return;
        var c = Items.FirstOrDefault(i => i.Id == _id);
        if (c == null) return;
        string question = "Delete '" + c.Name + "' and its stored password?";
        var (connections, folders) = _store.CredentialUse(_id);
        string where = Where(connections, folders);
        if (where.Length > 0) question += "\n\nUsed by " + where + ". They keep their user name, but will ask for the password.";
        if (await Ask.Show(this, "Delete credential", question, null, "Cancel", "Delete") != 1) return;
        string id = _id, key = _store.RemoveCredential(id);
        string? fileProblem = _save();
        // Its password goes only once it is gone for good: one changed on another computer meanwhile stays.
        if (fileProblem == null && !_store.Credentials().Any(o => Profile.Str(o, "id") == id)) SecretStore.Remove(key);
        Clear();
        Refresh();
        if (fileProblem != null) _problem.Text = fileProblem;
    }

    /// <summary>A credential record, read.</summary>
    private sealed class JsonObjectView
    {
        public readonly string Id, Name, User, SecretKey;
        public JsonObjectView(System.Text.Json.Nodes.JsonObject o)
        {
            Id = Profile.Str(o, "id");
            Name = Profile.Str(o, "name");
            User = Profile.Str(o, "username");
            SecretKey = Profile.Str(o, "secretKey");
        }
    }
}

// =========================================================================
// Snippets
// =========================================================================

public sealed class SnippetManager : Window
{
    private List<Snippet> _items = Snippets.Load();
    private readonly ListBox _list = Kit.List("Saved snippets. Pick one to change it.");
    private readonly TextBox _name = Kit.Text(null, "What the snippet is for. It is the name shown in the Snippets menu.");
    private readonly TextBox _text = new()
    {
        AcceptsReturn = true,
        TextWrapping = TextWrapping.NoWrap,
        Height = 210,
        Classes = { "chrome" },
        VerticalContentAlignment = VerticalAlignment.Top,
        Padding = new Thickness(8, 6),
        FontFamily = new FontFamily(Platform.MonoFont),
    };
    private string _id = "";

    /// <summary>Raised after a save or delete.</summary>
    public event Action<string>? Changed;

    public SnippetManager()
    {
        Kit.Style(this, "Snippets", 780, 500);
        ToolTip.SetTip(_text, "One command per line. A line starting with ! is a comment and is not sent. {{name}} marks a value that is asked for when the snippet is used; {{name}} and {{host}} are filled in from the connection. Lines starting with @ wait or type for you: @wait <pattern>, @timeout <seconds>, @sleep <seconds>, @secret <credential name>, @type <text>.");
        var add = Kit.Button("New", "Clear the fields to enter a new snippet.");
        var save = Kit.Button("Save", "Save this snippet (add it, or update the selected one).");
        var delete = Kit.Button("Delete", "Delete the selected snippet.");
        add.Click += (_, _) => Clear();
        save.Click += async (_, _) => await SaveCurrent();
        delete.Click += async (_, _) => await DeleteCurrent();

        var right = new StackPanel { Spacing = 8, Margin = new Thickness(14, 0, 0, 0) };
        right.Children.Add(Kit.Fields(86, ("Name", _name), ("Commands", _text)));
        right.Children.Add(Kit.Muted("{{variable}} is asked for when the snippet is used ({{name}} and {{host}} come from the connection). A line starting with ! is not sent. @wait <pattern>, @sleep <seconds> and @secret <credential> make it wait for the device or type a saved secret."));
        right.Children.Add(Kit.Row(add, save, delete));

        var body = new DockPanel { Margin = new Thickness(16) };
        var footer = Kit.Footer(this);
        DockPanel.SetDock(footer, Dock.Bottom);
        DockPanel.SetDock(_list, Dock.Left);
        body.Children.Add(footer);
        body.Children.Add(_list);
        body.Children.Add(right);
        Content = body;

        _list.SelectionChanged += (_, _) =>
        {
            int i = _list.SelectedIndex;
            if (i < 0 || i >= _items.Count) return;
            _id = _items[i].Id;
            _name.Text = _items[i].Name;
            _text.Text = _items[i].Text;
        };
        Refresh();
    }

    private void Refresh(string? select = null)
    {
        _list.ItemsSource = _items.Select(s => s.Name).ToList();
        if (select != null) _list.SelectedIndex = _items.FindIndex(s => s.Id == select);
    }

    private void Clear()
    {
        _list.SelectedIndex = -1;
        _id = "";
        _name.Text = _text.Text = "";
        _name.Focus();
    }

    private async Task SaveCurrent()
    {
        string name = (_name.Text ?? "").Trim();
        if (name.Length == 0) { await Ask.Show(this, "Snippets", "Give the snippet a name.", null, "OK"); return; }
        string id = _id.Length > 0 ? _id : Guid.NewGuid().ToString("N");
        var entry = new Snippet { Id = id, Name = name, Text = (_text.Text ?? "").Replace("\r\n", "\n") };
        var items = _items.ToList();
        int at = items.FindIndex(s => s.Id == id);
        if (at >= 0) items[at] = entry; else items.Add(entry);
        try { items = Snippets.Save(items, _items); }
        catch (Exception ex) { await Ask.Show(this, "Snippets", "The snippets could not be saved.", ex.Message, "OK"); return; }
        _items = items;
        _id = id;
        Refresh(id);
        Changed?.Invoke("Saved snippet '" + name + "'.");
    }

    private async Task DeleteCurrent()
    {
        if (_id.Length == 0) return;
        if (await Ask.Show(this, "Delete snippet", "Delete '" + _name.Text + "'?", null, "Cancel", "Delete") != 1) return;
        var items = _items.Where(s => s.Id != _id).ToList();
        try { items = Snippets.Save(items, _items); }
        catch (Exception ex) { await Ask.Show(this, "Snippets", "The snippets could not be saved.", ex.Message, "OK"); return; }
        _items = items;
        Clear();
        Refresh();
        Changed?.Invoke("Deleted the snippet.");
    }

    /// <summary>Asks for the values of a snippet's variables; null when cancelled.</summary>
    public static async Task<Dictionary<string, string>?> AskValues(Window owner, string title, IReadOnlyList<string> names)
    {
        Dictionary<string, string>? result = null;
        var w = new Window();
        Kit.Style(w, title, 520, 160 + 38 * names.Count);
        w.SizeToContent = SizeToContent.Height;
        w.CanResize = false;
        var boxes = names.Select(n => (n, Kit.Text(null, "The value that replaces {{" + n + "}} in the snippet. One line."))).ToList();
        var form = Kit.Fields(110, boxes.Select(b => (b.n, (Control)b.Item2)).ToArray());
        var cancel = Kit.Button("Cancel");
        cancel.IsCancel = true;
        cancel.Click += (_, _) => w.Close();
        var go = Kit.Button("Continue");
        go.IsDefault = true;
        go.Click += (_, _) =>
        {
            result = boxes.ToDictionary(b => b.n, b => (b.Item2.Text ?? "").Trim(), StringComparer.OrdinalIgnoreCase);
            w.Close();
        };
        var root = new StackPanel { Margin = new Thickness(16), Spacing = 10 };
        root.Children.Add(Kit.Muted("Values for the snippet's variables."));
        root.Children.Add(form);
        var buttons = Kit.Row(cancel, go);
        buttons.HorizontalAlignment = HorizontalAlignment.Right;
        root.Children.Add(buttons);
        w.Content = root;
        w.Opened += (_, _) => boxes.FirstOrDefault().Item2?.Focus();
        await w.ShowDialog(owner);
        return result;
    }
}

// =========================================================================
// Broadcast
// =========================================================================

public sealed class BroadcastWindow : Window
{
    private readonly Func<IReadOnlyList<TerminalTab>> _tabs;
    private readonly StackPanel _checks = new() { Spacing = 2 };
    private readonly TextBox _line = Kit.Text("A line to type into every ticked tab");
    private int _historyAt = -1;
    private readonly TextBlock _result = Kit.Muted();
    private readonly List<string> _history;
    private string _confirmed = "";

    /// <summary>For the tests: no question before the first send.</summary>
    public bool SkipConfirm { get; set; }

    public BroadcastWindow(Func<IReadOnlyList<TerminalTab>> tabs, List<string> history)
    {
        _tabs = tabs;
        _history = history;
        Kit.Style(this, "Send to several tabs", 640, 500);
        ToolTip.SetTip(_line, "One line, typed into every ticked tab followed by Enter. Up and Down bring back earlier lines.");
        _line.Height = ChromeTheme.RowHeight;

        var all = Kit.Button("Tick all connected", "Tick every tab that is connected.", 150);
        var none = Kit.Button("Tick none", "Untick every tab.", 110);
        all.Click += (_, _) => { foreach (var c in Boxes()) if (c.IsEnabled) c.IsChecked = true; };
        none.Click += (_, _) => { foreach (var c in Boxes()) c.IsChecked = false; };
        var send = Kit.Button("Send", "Send the line to the ticked tabs (Enter).", 110);
        send.Click += async (_, _) => await SendLine();
        _line.KeyDown += async (_, e) =>
        {
            if (e.Key == Key.Enter) { e.Handled = true; await SendLine(); }
            else if (e.Key is Key.Up or Key.Down && _history.Count > 0)
            {
                e.Handled = true;
                _historyAt = Math.Clamp(_historyAt + (e.Key == Key.Up ? 1 : -1), -1, _history.Count - 1);
                _line.Text = _historyAt < 0 ? "" : _history[_historyAt];
                _line.CaretIndex = (_line.Text ?? "").Length;
            }
        };

        var inputRow = new DockPanel { Margin = new Thickness(0, 8, 0, 0) };
        DockPanel.SetDock(send, Dock.Right);
        send.Margin = new Thickness(6, 0, 0, 0);
        inputRow.Children.Add(send);
        inputRow.Children.Add(_line);

        var listBorder = new Border
        {
            Background = new SolidColorBrush(ChromeTheme.Current.Surface),
            BorderBrush = new SolidColorBrush(ChromeTheme.Current.Border),
            BorderThickness = new Thickness(1),
            Padding = new Thickness(8, 4),
            Height = 200,
            Child = new ScrollViewer { Content = _checks },
        };

        var top = new StackPanel { Spacing = 8 };
        top.Children.Add(Kit.Muted("Tick the tabs that should receive the line. It is typed into each of them and run, exactly as written. A tab that is not connected, or is waiting for a password, is skipped."));
        top.Children.Add(listBorder);
        top.Children.Add(Kit.Row(all, none));
        top.Children.Add(inputRow);
        top.Children.Add(_result);

        var body = new DockPanel { Margin = new Thickness(16) };
        var footer = Kit.Footer(this);
        DockPanel.SetDock(footer, Dock.Bottom);
        body.Children.Add(footer);
        body.Children.Add(top);
        Content = body;

        Refresh();
        Activated += (_, _) => Refresh();
        Opened += (_, _) => _line.Focus();
    }

    private IEnumerable<CheckBox> Boxes() => _checks.Children.OfType<CheckBox>();

    /// <summary>The tab list, keeping the ticks of tabs that are still there.</summary>
    public void Refresh()
    {
        var ticked = Boxes().Where(c => c.IsChecked == true).Select(c => c.Tag).ToHashSet();
        _checks.Children.Clear();
        var tabs = _tabs();
        if (tabs.Count == 0) { _checks.Children.Add(Kit.Muted("There are no open tabs.")); return; }
        foreach (var tab in tabs)
        {
            bool live = tab.IsLive;
            _checks.Children.Add(new CheckBox
            {
                Content = tab.Title + (live ? "" : "   (not connected)"),
                IsEnabled = live,
                IsChecked = live && ticked.Contains(tab),
                Tag = tab,
            });
        }
    }

    /// <summary>Tick a tab (for the tests and for "broadcast to these").</summary>
    public void Tick(TerminalTab tab, bool on = true)
    {
        foreach (var c in Boxes()) if (ReferenceEquals(c.Tag, tab) && (c.IsEnabled || !on)) c.IsChecked = on;
    }

    public string ResultText => _result.Text ?? "";

    public async Task SendLine(string? text = null)
    {
        var t = ChromeTheme.Current;
        string line = (text ?? _line.Text ?? "").Trim();
        string problem = Broadcast.CheckLine(line);
        if (problem.Length > 0) { Show(problem, t.Warning); return; }
        var ticked = Boxes().Where(c => c.IsChecked == true).Select(c => (TerminalTab)c.Tag!).ToList();
        if (ticked.Count == 0) { Show("Tick at least one tab first.", t.Warning); return; }

        var (send, skipped) = Broadcast.Plan(ticked, x => x.Title, x => x.IsLive, x => x.CursorLine());
        if (send.Count == 0) { Show(Broadcast.Result(0, skipped), t.Warning); return; }

        // Asked when the set of tabs changes, and always for a line that can interrupt service.
        string key = string.Join(",", ticked.Select(x => x.GetHashCode()).OrderBy(x => x));
        string warning = PasteGuard.Warning(line);
        if (!SkipConfirm && (warning.Length > 0 || _confirmed != key))
        {
            string names = string.Join(", ", send.Select(x => x.Title));
            int answer = await Ask.Show(this, "Send to several tabs",
                "Type this into " + send.Count + " tab" + (send.Count != 1 ? "s" : "") + " and run it?\n\n  " + line + "\n\n" + names,
                warning.Length > 0 ? warning : null, "Cancel", "Send");
            if (answer != 1) return;
            _confirmed = key;
        }

        var failed = new List<string>();
        foreach (var tab in send)
        {
            try { if (!tab.Send(line + "\r")) failed.Add(tab.Title); }
            catch (Exception) { failed.Add(tab.Title); }
        }
        _history.Remove(line);
        _history.Insert(0, line);
        if (_history.Count > 20) _history.RemoveRange(20, _history.Count - 20);
        _historyAt = -1;
        string result = Broadcast.Result(send.Count - failed.Count, skipped);
        if (failed.Count > 0) result += " The line could not be sent to: " + string.Join(", ", failed) + ".";
        Show(result, t.TextMuted);
        _line.Text = "";
        _line.Focus();
    }

    private void Show(string text, Color colour)
    {
        _result.Text = text;
        _result.Foreground = new SolidColorBrush(colour);
    }
}
