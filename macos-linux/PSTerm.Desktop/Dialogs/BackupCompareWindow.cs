// PSTerm for macOS and Linux - BackupCompareWindow.cs
// Compare backups (Show-PSTermBackupCompare): two saved copies of a device's configuration, the ones the
// Config backup plugin writes, and what changed between them, block by block. The comparing is
// src/ConfigDiff.ps1's, as on Windows.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Primitives;
using Avalonia.Input;
using Avalonia.Input.Platform;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.Platform.Storage;
using PSTerm.Desktop.Chrome;
using PSTerm.Desktop.Sessions;

namespace PSTerm.Desktop.Dialogs;

public sealed class BackupCompareWindow : Window
{
    /// <summary>Where the Config backup plugin saves when it is given no folder.</summary>
    public static string DefaultFolder => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments), "PSTerm Backups");

    private readonly TextBox _folder = Kit.Text(null, "The folder the copies are in: a subfolder per device. The Config backup plugin writes them (by default to PSTerm Backups in your Documents folder).");
    private readonly ComboBox _device = new() { HorizontalAlignment = HorizontalAlignment.Stretch };
    private readonly ComboBox _old = new() { HorizontalAlignment = HorizontalAlignment.Stretch };
    private readonly ComboBox _new = new() { HorizontalAlignment = HorizontalAlignment.Stretch };
    private readonly TextBox _view = new()
    {
        IsReadOnly = true,
        AcceptsReturn = true,
        TextWrapping = TextWrapping.NoWrap,
        FontFamily = new FontFamily(Platform.MonoFont),
        VerticalContentAlignment = VerticalAlignment.Top,
        Classes = { "chrome" },
    };
    private readonly TextBlock _summary = Kit.Muted();
    private readonly Button _copy = Kit.Button("Copy", "Copy the differences to the clipboard.", 96);
    private List<(string Label, string Path)> _copies = new();
    private bool _loading;
    private int _busy;

    public BackupCompareWindow(string? folder = null)
    {
        Kit.Style(this, "Compare backups", 800, 640);
        _folder.Text = folder ?? DefaultFolder;
        ToolTip.SetTip(_device, "The device whose saved copies to compare.");
        ToolTip.SetTip(_old, "The copy to compare from.");
        ToolTip.SetTip(_new, "The copy to compare to. Lines only in this one are added (+), lines only in the older one are removed (-).");
        ToolTip.SetTip(_view, "The differences, each with the block it is in. + was added, - was removed.");
        ScrollViewer.SetHorizontalScrollBarVisibility(_view, ScrollBarVisibility.Auto);
        AutomationHelp(_folder, "Backups in");
        AutomationHelp(_device, "Device");
        AutomationHelp(_old, "Older copy");
        AutomationHelp(_new, "Newer copy");
        AutomationHelp(_view, "Differences");

        var browse = Kit.Button("Browse...", "Choose the folder the Config backup plugin saved its copies in.");
        browse.Click += async (_, _) =>
        {
            var start = Directory.Exists(_folder.Text) ? await StorageProvider.TryGetFolderFromPathAsync(_folder.Text!) : null;
            var picked = await StorageProvider.OpenFolderPickerAsync(new FolderPickerOpenOptions
            {
                Title = "The folder with the saved configurations (a subfolder per device)",
                AllowMultiple = false,
                SuggestedStartLocation = start,
            });
            string? path = picked.Count > 0 ? picked[0].TryGetLocalPath() : null;
            if (path != null) { _folder.Text = path; await LoadDevices(); }
        };
        var folderRow = new DockPanel();
        DockPanel.SetDock(browse, Dock.Right);
        browse.Margin = new Thickness(6, 0, 0, 0);
        folderRow.Children.Add(browse);
        folderRow.Children.Add(_folder);
        _folder.KeyDown += async (_, e) => { if (e.Key == Key.Enter) { e.Handled = true; await LoadDevices(); } };
        _folder.LostFocus += async (_, _) => await LoadDevices();

        _device.SelectionChanged += async (_, _) => { if (!_loading) await LoadCopies(); };
        _old.SelectionChanged += async (_, _) => { if (!_loading) await Compare(); };
        _new.SelectionChanged += async (_, _) => { if (!_loading) await Compare(); };
        _copy.Click += async (_, _) =>
        {
            if (string.IsNullOrEmpty(_view.Text)) return;
            var cb = Clipboard;
            if (cb != null) await cb.SetTextAsync(_view.Text);
        };

        var fields = Kit.Fields(110, ("Backups in", folderRow), ("Device", _device), ("Older copy", _old), ("Newer copy", _new));
        var t = ChromeTheme.Current;
        var viewBorder = new Border { BorderBrush = new SolidColorBrush(t.Border), BorderThickness = new Thickness(1), Child = _view, Margin = new Thickness(0, 10, 0, 0) };
        _summary.Margin = new Thickness(0, 8, 0, 0);

        var body = new DockPanel { Margin = new Thickness(16) };
        var footer = Kit.Footer(this, _copy);
        DockPanel.SetDock(footer, Dock.Bottom);
        DockPanel.SetDock(_summary, Dock.Bottom);
        DockPanel.SetDock(fields, Dock.Top);
        body.Children.Add(footer);
        body.Children.Add(_summary);
        body.Children.Add(fields);
        body.Children.Add(viewBorder);
        Content = body;
        Opened += async (_, _) => await LoadDevices();
    }

    private static void AutomationHelp(Control c, string name) => Avalonia.Automation.AutomationProperties.SetName(c, name);

    // ---- for the tests ----
    public TextBox FolderBox => _folder;
    public ComboBox DeviceBox => _device;
    public ComboBox OldBox => _old;
    public ComboBox NewBox => _new;
    public string DiffText => _view.Text ?? "";
    public string SummaryText => _summary.Text ?? "";
    public bool Busy => _busy > 0;
    public Task Reload() => LoadDevices();

    private async Task LoadDevices()
    {
        string folder = (_folder.Text ?? "").Trim();
        _busy++;
        try
        {
            List<string> devices;
            try
            {
                var r = await PowerShellHost.Shared.Run("param($Folder) @(Get-PSTermBackupDevice -Folder $Folder | ForEach-Object { $_.Name })", ("Folder", folder));
                devices = r.Select(PowerShellHost.Text).ToList();
            }
            catch (Exception ex) { _summary.Text = PowerShellHost.Message(ex); return; }
            _loading = true;
            try
            {
                string? was = _device.SelectedItem as string;
                _device.ItemsSource = devices;
                _device.SelectedIndex = devices.Count == 0 ? -1 : Math.Max(0, was == null ? 0 : devices.IndexOf(was));
                if (devices.Count == 0)
                {
                    _old.ItemsSource = null; _new.ItemsSource = null; _copies.Clear(); _view.Text = "";
                }
            }
            finally { _loading = false; }
            if (devices.Count == 0) { _summary.Text = "There are no saved copies in this folder. The Config backup plugin makes them."; return; }
            await LoadCopies();
        }
        finally { _busy--; }
    }

    private async Task LoadCopies()
    {
        string folder = (_folder.Text ?? "").Trim(), device = _device.SelectedItem as string ?? "";
        if (device.Length == 0) return;
        _busy++;
        try
        {
            try
            {
                var r = await PowerShellHost.Shared.Run("param($Folder, $Device) @(Get-PSTermBackupCopy -Folder $Folder -Device $Device)", ("Folder", folder), ("Device", device));
                _copies = r.Select(o => (PowerShellHost.Str(o, "Label"), PowerShellHost.Str(o, "Path"))).ToList();
            }
            catch (Exception ex) { _summary.Text = PowerShellHost.Message(ex); return; }
            _loading = true;
            try
            {
                var labels = _copies.Select(c => c.Label).ToList();
                _new.ItemsSource = labels;
                _old.ItemsSource = labels.ToList();
                _new.SelectedIndex = labels.Count > 0 ? 0 : -1;
                _old.SelectedIndex = labels.Count > 1 ? 1 : labels.Count - 1;
            }
            finally { _loading = false; }
            await Compare();
        }
        finally { _busy--; }
    }

    private async Task Compare()
    {
        int o = _old.SelectedIndex, n = _new.SelectedIndex;
        if (o < 0 || n < 0 || o >= _copies.Count || n >= _copies.Count) return;
        if (o == n) { _view.Text = ""; _summary.Text = "Choose two different copies."; return; }
        _busy++;
        try
        {
            var r = await PowerShellHost.Shared.Run("param($Old, $New) Compare-PSTermBackupCopy -OldPath $Old -NewPath $New | Select-Object DiffText, Added, Removed, Blocks",
                ("Old", _copies[o].Path), ("New", _copies[n].Path));
            var res = r.FirstOrDefault();
            string diff = PowerShellHost.Str(res, "DiffText").Replace("\r\n", "\n");
            int added = (int)PowerShellHost.Number(res, "Added"), removed = (int)PowerShellHost.Number(res, "Removed"), blocks = (int)PowerShellHost.Number(res, "Blocks");
            _view.Text = diff.Length > 0 ? diff : "No differences.";
            _summary.Text = added + removed == 0
                ? "The two copies are the same (clock stamps and byte counts are ignored)."
                : added + (added == 1 ? " line" : " lines") + " added, " + removed + " removed, in " + blocks + (blocks == 1 ? " block." : " blocks.");
        }
        catch (Exception ex) { _view.Text = ""; _summary.Text = PowerShellHost.Message(ex); }
        finally { _busy--; }
    }
}
