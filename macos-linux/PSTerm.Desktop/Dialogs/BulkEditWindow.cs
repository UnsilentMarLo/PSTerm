// PSTerm for macOS and Linux - BulkEditWindow.cs
// "Change N connections": one window to change settings on many connections at once, laid out as the Windows
// build's Show-PSTermBulkEdit (src/Ui/Tools.ps1). Each setting has a tick; only the ticked ones are written,
// so every other setting on every connection stays as it is. The logic is BulkChanges.cs.

using System;
using System.Collections.Generic;
using System.Linq;
using Avalonia;
using Avalonia.Automation;
using Avalonia.Controls;
using Avalonia.Layout;
using Avalonia.Media;
using PSTerm.Desktop.Chrome;
using PSTerm.Desktop.Profiles;
using PSTerm.Desktop.Terminal;

namespace PSTerm.Desktop.Dialogs;

public sealed class BulkEditWindow : Window
{
    private sealed class Row
    {
        public BulkChoice Choice = null!;
        public CheckBox Tick = null!;
        public Control Field = null!;
        /// <summary>For a drop-down: what the item shows and the value it stands for, when the two differ.</summary>
        public Dictionary<string, string> Map = new();
    }

    private readonly ProfileStore _store;
    private readonly List<Profile> _profiles;
    private readonly List<Row> _rows = new();

    /// <summary>The settings ticked, key to value, after Change; null when the window was cancelled.</summary>
    public Dictionary<string, string>? Changes { get; private set; }
    /// <summary>The captions of the ticked settings, in the order of the window.</summary>
    public List<string> Captions { get; private set; } = new();

    public BulkEditWindow(ProfileStore store, IEnumerable<Profile> profiles)
    {
        _store = store;
        _profiles = profiles.ToList();
        int n = _profiles.Count;
        string noun = n + " connection" + (n != 1 ? "s" : "");
        Kit.Style(this, "Change " + noun, 720, Math.Min(165 + 39 * BulkChanges.Choices.Count, 760));

        var intro = new TextBlock
        {
            Text = "Check what to change. Only the checked settings are written to the " + noun + "; every other setting stays as it is. A setting that does not fit a connection (a port on a serial line) leaves that one alone.",
            TextWrapping = TextWrapping.Wrap,
            Margin = new Thickness(0, 0, 0, 10),
        };

        var grid = new Grid { ColumnDefinitions = new ColumnDefinitions("Auto,*"), RowSpacing = 6, ColumnSpacing = 12 };
        foreach (var choice in BulkChanges.Choices) AddRow(grid, choice);

        var cancel = Kit.Button("Cancel", null, 96);
        cancel.IsCancel = true;
        cancel.Click += (_, _) => Close();
        var change = Kit.Button("Change", "Write the checked settings to the connections.", 110);
        change.IsDefault = true;
        change.Click += async (_, _) => await Accept();
        var footer = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6, HorizontalAlignment = HorizontalAlignment.Right, Margin = new Thickness(0, 10, 0, 0) };
        footer.Children.Add(cancel);
        footer.Children.Add(change);

        var body = new DockPanel { Margin = new Thickness(16) };
        DockPanel.SetDock(intro, Dock.Top);
        DockPanel.SetDock(footer, Dock.Bottom);
        body.Children.Add(intro);
        body.Children.Add(footer);
        body.Children.Add(new ScrollViewer { Content = grid, HorizontalScrollBarVisibility = Avalonia.Controls.Primitives.ScrollBarVisibility.Disabled });
        Content = body;
    }

    /// <summary>The text a drop-down shows for a stored value.</summary>
    private static string Shown(Row row, string value)
    {
        foreach (var m in row.Map) if (m.Value == value) return m.Key;
        return value;
    }

    private void AddRow(Grid grid, BulkChoice choice)
    {
        var fits = _profiles.Where(choice.Fits).ToList();
        var values = fits.Select(p => BulkChanges.Value(p, choice.Key) ?? "").Distinct().ToList();
        bool same = values.Count == 1;
        string current = same ? values[0] : "";
        // The default device type is stored as nothing.
        if (choice.Key == "devicePreset" && current == DeviceTypes.Default) current = "";

        var row = new Row { Choice = choice };
        List<string>? items = null;
        switch (choice.Key)
        {
            case "folder":
                items = new List<string> { "(top level)" }.Concat(_store.AllFolderPaths()).ToList();
                row.Map["(top level)"] = "";
                break;
            case "loginCredentialId":
                items = new List<string> { "(none)" };
                row.Map["(none)"] = "";
                foreach (var c in _store.Credentials())
                {
                    string name = Profile.Str(c, "name"), user = Profile.Str(c, "username");
                    string text = user.Length > 0 ? name + "  (" + user + ")" : name + "  (password only)";
                    items.Add(text);
                    row.Map[text] = Profile.Str(c, "id");
                }
                break;
            case "autoAcceptHostKey":
            case "autoReconnect":
                items = new List<string> { "On", "Off" };
                break;
            case "devicePreset":
                string standard = "(default: " + DeviceTypes.Label(DeviceTypes.Default) + ")";
                items = new List<string> { standard };
                row.Map[standard] = "";
                foreach (var d in DeviceTypes.All().Where(d => d.Name != DeviceTypes.Default))
                {
                    items.Add(d.Description);
                    row.Map[d.Description] = d.Name;
                }
                break;
            case "mark":
                items = new List<string> { "(none)" }.Concat(ChromeTheme.MarkColours.Select(m => ChromeTheme.ColourLabel(m.Name))).ToList();
                foreach (var m in ChromeTheme.MarkColours) row.Map[ChromeTheme.ColourLabel(m.Name)] = m.Name;
                row.Map["(none)"] = "";
                break;
            case "scheme":
                items = new List<string> { "(default)" }.Concat(Looks.SchemeNames).ToList();
                row.Map["(default)"] = "";
                break;
            case "logging":
                items = new List<string> { "On", "Off", "Like the folder" };
                row.Map["Like the folder"] = "Folder";
                break;
        }

        string differ = same || fits.Count == 0 ? "" : " They differ now.";
        if (items != null)
        {
            var box = new ComboBox { ItemsSource = items, HorizontalAlignment = HorizontalAlignment.Stretch, PlaceholderText = same ? "" : "(they differ)" };
            if (same)
            {
                string shown = Shown(row, current);
                box.SelectedItem = items.FirstOrDefault(i => i == shown) ?? (items.Contains(current) ? current : null);
            }
            row.Field = box;
        }
        else
            row.Field = new TextBox { Text = current, PlaceholderText = same ? "" : "(they differ)", HorizontalAlignment = HorizontalAlignment.Stretch };

        string note = fits.Count < _profiles.Count ? "   (" + fits.Count + " of " + _profiles.Count + " fit)" : "";
        row.Tick = new CheckBox { Content = choice.Caption + note, VerticalAlignment = VerticalAlignment.Center, IsEnabled = fits.Count > 0 };
        row.Field.IsEnabled = false;
        row.Field.VerticalAlignment = VerticalAlignment.Center;
        row.Tick.IsCheckedChanged += (_, _) =>
        {
            row.Field.IsEnabled = row.Tick.IsChecked == true;
            // Ticking a setting that the connections do not share asks for a value: the first one is there.
            if (row.Tick.IsChecked == true && row.Field is ComboBox { SelectedIndex: < 0 } pick && items!.Count > 0) pick.SelectedIndex = 0;
        };
        if (row.Field is ComboBox drop) Kit.Trim(drop, "Sets '" + choice.Caption + "' on every connection it fits." + differ);
        else ToolTip.SetTip(row.Field, "Sets '" + choice.Caption + "' on every connection it fits." + differ);
        ToolTip.SetTip(row.Tick, "Check to change '" + choice.Caption + "' on all of them." + differ);
        AutomationProperties.SetName(row.Field, choice.Caption);

        int at = grid.RowDefinitions.Count;
        grid.RowDefinitions.Add(new RowDefinition(GridLength.Auto));
        Grid.SetRow(row.Tick, at);
        Grid.SetRow(row.Field, at);
        Grid.SetColumn(row.Field, 1);
        grid.Children.Add(row.Tick);
        grid.Children.Add(row.Field);
        _rows.Add(row);
    }

    /// <summary>What a row's field holds, as the stored value.</summary>
    private static string Read(Row row)
    {
        string text = row.Field is ComboBox c ? c.SelectedItem as string ?? "" : (row.Field as TextBox)?.Text?.Trim() ?? "";
        return row.Map.TryGetValue(text, out var value) ? value : text;
    }

    private async System.Threading.Tasks.Task Accept()
    {
        // A port that is not a port is told about before anything is written.
        foreach (var row in _rows)
            if (row.Choice.Key == "port" && row.Tick.IsChecked == true && !BulkChanges.ValidPort(Read(row), out _))
            {
                await Ask.Show(this, "Port", "A port is a number from 1 to 65535.", null, "OK");
                row.Field.Focus();
                return;
            }
        Changes = _rows.Where(r => r.Tick.IsChecked == true).ToDictionary(r => r.Choice.Key, Read);
        Captions = _rows.Where(r => r.Tick.IsChecked == true).Select(r => r.Choice.Caption).ToList();
        Close();
    }
}
