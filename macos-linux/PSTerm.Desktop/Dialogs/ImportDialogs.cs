// PSTerm for macOS and Linux - ImportDialogs.cs
// The questions an import asks (src/Ui/Tools.ps1):
//   ImportFolderDialog  Select-PSTermImportFolder  which folder the connections go into, keep the source's subfolders
//   CsvImportDialog     Invoke-PSTermImportCsv     which columns hold what, with a preview of what will be added

using System;
using System.Collections.Generic;
using System.Linq;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Layout;
using Avalonia.Media;
using PSTerm.Desktop.Chrome;
using PSTerm.Desktop.Profiles;
using PSTerm.Desktop.Sessions;

namespace PSTerm.Desktop.Dialogs;

public sealed class ImportFolderDialog : Window
{
    public const string TopLevel = "(top level)";
    private readonly ComboBox _folder;
    private readonly CheckBox? _keep;

    /// <summary>Folder chosen ("" for the top level) and whether the subfolders go; null after Cancel.</summary>
    public (string Folder, bool Flatten)? Choice { get; private set; }

    public ImportFolderDialog(ProfileStore store, string source, string defaultFolder, IReadOnlyList<Profile> profiles)
    {
        var subfolders = profiles.Select(p => p.Folder).Where(f => f.Length > 0 && f != defaultFolder).Distinct().Count();
        Kit.Style(this, "Import from " + source, 560, 230);
        Height = double.NaN;
        MinHeight = 0;
        SizeToContent = SizeToContent.Height;

        // An existing folder, or a new name that is made on import.
        _folder = new ComboBox
        {
            IsEditable = true,
            VerticalContentAlignment = VerticalAlignment.Center,
            ItemsSource = new[] { TopLevel }.Concat(store.AllFolderPaths()).ToList(),
            Text = defaultFolder.Length == 0 ? TopLevel : defaultFolder,
            HorizontalAlignment = HorizontalAlignment.Stretch,
            Height = ChromeTheme.RowHeight,
        };
        ToolTip.SetTip(_folder, "The folder the imported connections go into: one that exists, or a new name to create it. (top level): not in a folder. New connections take that folder's default settings.");

        var body = new StackPanel { Margin = new Thickness(16), Spacing = 10 };
        body.Children.Add(Kit.Fields(110, ("Into folder", _folder)));
        if (subfolders > 0)
        {
            _keep = new CheckBox { Content = "Keep the " + subfolders + " subfolder" + (subfolders != 1 ? "s" : "") + " from " + source, IsChecked = true };
            ToolTip.SetTip(_keep, "On: the folders of the source are made inside the chosen folder. Off: every connection goes straight into the chosen folder.");
            body.Children.Add(_keep);
        }
        body.Children.Add(Kit.Muted(profiles.Count + " connection" + (profiles.Count != 1 ? "s" : "") + " found. Ones that are already in that folder under the same name are left as they are."));
        var ok = Kit.Button("Import");
        ok.IsDefault = true;
        ok.Click += (_, _) => Accept();
        var cancel = Kit.Button("Cancel");
        cancel.IsCancel = true;
        cancel.Click += (_, _) => Close();
        var buttons = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6, HorizontalAlignment = HorizontalAlignment.Right, Margin = new Thickness(0, 6, 0, 0) };
        buttons.Children.Add(cancel);
        buttons.Children.Add(ok);
        body.Children.Add(buttons);
        Content = body;
    }

    /// <summary>The folder field (for the tests).</summary>
    public ComboBox FolderBox => _folder;

    public void Accept()
    {
        string folder = (_folder.Text ?? "").Trim();
        if (folder == TopLevel) folder = "";
        Choice = (ProfileStore.JoinFolder(ProfileStore.SplitFolder(folder)), _keep != null && _keep.IsChecked != true);
        Close();
    }
    public CheckBox? KeepSubfolders => _keep;
}

public sealed class CsvImportDialog : Window
{
    private readonly ProfileStore _store;
    private readonly CsvTable _table;
    private readonly ComboBox _type, _host, _name, _notes, _group;
    private readonly TextBox _folder = Kit.Text("(top level)", "The folder the imported connections go into. A new name creates it. New connections start from that folder's default settings.");
    private readonly CheckBox _strip = new() { Content = "Remove the prefix length from addresses (10.0.0.5/24 -> 10.0.0.5)", IsChecked = true };
    private readonly TextBlock _preview;
    private readonly TextBlock _summary = Kit.Muted();

    /// <summary>The connections to add once Import is pressed; null after Cancel.</summary>
    public List<Profile>? Result { get; private set; }
    /// <summary>What the preview would import as it stands (for the tests).</summary>
    public List<Profile> Pending { get; private set; } = new();

    public CsvImportDialog(ProfileStore store, CsvTable table, string fileName, string folder = "")
    {
        if (folder.Length > 0) _folder.Text = folder;
        _store = store;
        _table = table;
        Kit.Style(this, "Import connections from CSV", 680, 560);
        // Smaller than this and the fields run into the buttons.
        MinWidth = 600;
        MinHeight = 500;
        var guess = CsvImport.Guess(table.Columns);
        var columns = new[] { "" }.Concat(table.Columns).ToList();
        ComboBox Combo(IEnumerable<string> items, string value, string tip)
        {
            var c = new ComboBox { ItemsSource = items.ToList(), SelectedItem = value, HorizontalAlignment = HorizontalAlignment.Stretch, Height = ChromeTheme.RowHeight };
            ToolTip.SetTip(c, tip);
            c.SelectionChanged += (_, _) => Rebuild();
            return c;
        }
        _type = Combo(new[] { "SSH", "Telnet" }, "SSH", "The kind of connection to create for every row.");
        _host = Combo(columns, guess.Host, "The column holding the IP address or host name to connect to. A prefix length such as /24 is removed.");
        _name = Combo(columns, guess.Name, "The column used as the connection name. Rows where it is empty are named by their address, and then by the device itself once it is known.");
        _notes = Combo(columns, guess.Notes, "The column copied into the connection's notes.");
        _group = Combo(columns, guess.Folder, "Sort the connections into a subfolder per value of this column, for example one folder per switch model. Choose the empty entry for none.");
        ToolTip.SetTip(_strip, "NetBox and most IPAM exports write addresses with their subnet mask length, which ssh cannot use.");
        _folder.TextChanged += (_, _) => Rebuild();
        _strip.IsCheckedChanged += (_, _) => Rebuild();

        var t = ChromeTheme.Current;
        _preview = new TextBlock { FontFamily = new FontFamily(Platform.MonoFont), FontSize = 12, TextWrapping = TextWrapping.NoWrap };
        ToolTip.SetTip(_preview, "The first rows as they will be imported: folder / name  -  address.");
        var previewBox = new Border
        {
            Background = new SolidColorBrush(t.Field),
            BorderBrush = new SolidColorBrush(t.Border),
            BorderThickness = new Thickness(1),
            Padding = new Thickness(8),
            Child = new ScrollViewer { Content = _preview, HorizontalScrollBarVisibility = Avalonia.Controls.Primitives.ScrollBarVisibility.Auto },
        };

        var ok = Kit.Button("Import");
        ok.IsDefault = true;
        ok.Click += (_, _) => Accept();
        var cancel = Kit.Button("Cancel");
        cancel.IsCancel = true;
        cancel.Click += (_, _) => Close();
        var buttons = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6, HorizontalAlignment = HorizontalAlignment.Right, Margin = new Thickness(0, 10, 0, 0) };
        buttons.Children.Add(cancel);
        buttons.Children.Add(ok);

        var top = new StackPanel { Spacing = 8 };
        top.Children.Add(Kit.Muted(fileName + ": " + table.Rows.Count + " row" + (table.Rows.Count != 1 ? "s" : "") + ", " + table.Columns.Count + " column" + (table.Columns.Count != 1 ? "s" : "") + "."));
        top.Children.Add(Kit.Fields(130,
            ("Connection type", _type), ("Address column", _host), ("Name column", _name), ("Notes column", _notes),
            ("Subfolders by", _group), ("Into folder", _folder)));
        top.Children.Add(_strip);
        var root = new DockPanel { Margin = new Thickness(16) };
        DockPanel.SetDock(top, Dock.Top);
        DockPanel.SetDock(buttons, Dock.Bottom);
        DockPanel.SetDock(_summary, Dock.Bottom);
        _summary.Margin = new Thickness(0, 8, 0, 0);
        previewBox.Margin = new Thickness(0, 10, 0, 0);
        root.Children.Add(top);
        root.Children.Add(buttons);
        root.Children.Add(_summary);
        root.Children.Add(previewBox);
        Content = root;
        Rebuild();
    }

    public string SummaryText => _summary.Text ?? "";

    public void Accept()
    {
        if (Pending.Count == 0) return;
        Result = Pending;
        Close();
    }
    public string PreviewText => _preview.Text ?? "";

    /// <summary>Set the column mapping (for the tests).</summary>
    public void Map(string type, string host, string name, string notes, string group, string folder, bool strip)
    {
        _type.SelectedItem = type; _host.SelectedItem = host; _name.SelectedItem = name; _notes.SelectedItem = notes;
        _group.SelectedItem = group; _folder.Text = folder; _strip.IsChecked = strip;
        Rebuild();
    }

    private void Rebuild()
    {
        if (_strip == null || _preview == null || _folder == null) return;
        string host = _host?.SelectedItem as string ?? "";
        Pending = new List<Profile>();
        _preview.Text = "";
        if (host.Length == 0) { _summary.Text = "Choose the column that holds the address."; return; }
        Pending = CsvImport.ToProfiles(_store, _table, host, _name?.SelectedItem as string ?? "", _notes?.SelectedItem as string ?? "",
            _type?.SelectedItem as string ?? "SSH", (_folder.Text ?? "").Trim(), _group?.SelectedItem as string ?? "", _strip.IsChecked == true);
        _preview.Text = string.Join("\n", Pending.Take(12).Select(p => (p.Folder.Length > 0 ? p.Folder + "/" : "") + p.Name + "  -  " + p.Target));
        _summary.Text = Pending.Count + " of " + _table.Rows.Count + " rows will be imported" + (Pending.Count > 12 ? " (first 12 shown)" : "");
    }
}
