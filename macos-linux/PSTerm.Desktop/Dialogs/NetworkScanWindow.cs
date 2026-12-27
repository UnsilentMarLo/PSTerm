// PSTerm for macOS and Linux - NetworkScanWindow.cs
// Find SSH servers in an address range and add the ones picked as connections, as on Windows
// (Show-PSTermNetworkScan in src/Ui/PortsAndNames.ps1). The scan itself is src/Core's SshScanner: it
// connects to the port and reads the greeting, and never logs in.

using System;
using System.Collections.Generic;
using System.Linq;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using Avalonia;
using Avalonia.Automation;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.Styling;
using Avalonia.Threading;
using PSTerm.Automation;
using PSTerm.Desktop.Chrome;
using PSTerm.Desktop.Profiles;
using PSTerm.Desktop.Sessions;

namespace PSTerm.Desktop.Dialogs;

/// <summary>What a scan means for the connection list (Store.ps1, "Connections from a network scan").</summary>
public static class NetworkScan
{
    /// <summary>The name of an SSH connection that already reaches this address or name on this port, or "".</summary>
    public static string Known(ProfileStore store, SshHost found)
    {
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { found.Address };
        if (found.Name.Length > 0) { names.Add(found.Name); names.Add(found.Name.Split('.')[0]); }
        foreach (var p in store.Profiles)
            if (p.Type == "SSH" && Profile.Int(p.Section("ssh"), "port", 22) == found.Port && names.Contains(Profile.Str(p.Section("ssh"), "host").Trim()))
                return p.Name;
        return "";
    }

    /// <summary>SSH connections for devices a scan found, in a folder (with its default settings), named by
    /// DNS where one has a name. Returns how many were made.</summary>
    public static int Add(ProfileStore store, IEnumerable<SshHost> found, string folder)
    {
        if (folder.Length > 0) store.AddFolder(folder);
        int added = 0;
        foreach (var device in found)
        {
            string name = device.Name.Length > 0 ? device.Name.Split('.')[0] : device.Address;
            if (name.Length == 0 || name.All(char.IsDigit)) name = device.Address;
            string unique = name;
            for (int n = 2; store.Profiles.Any(p => string.Equals(p.Name, unique, StringComparison.OrdinalIgnoreCase)); n++) unique = name + " (" + n + ")";
            var profile = FolderSettings.NewInFolder(store, folder, unique, "SSH");
            profile.Type = "SSH";
            profile.Section("ssh")["host"] = device.Address;
            profile.Section("ssh")["port"] = device.Port;
            store.Add(profile);
            added++;
        }
        return added;
    }

    /// <summary>The /24 of this computer's own network (the adapter with a gateway first), or "".</summary>
    public static string Suggestion()
    {
        try
        {
            string fallback = "";
            foreach (var adapter in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (adapter.OperationalStatus != OperationalStatus.Up || adapter.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
                var properties = adapter.GetIPProperties();
                foreach (var address in properties.UnicastAddresses)
                {
                    if (address.Address.AddressFamily != AddressFamily.InterNetwork) continue;
                    byte[] b = address.Address.GetAddressBytes();
                    if (b[0] == 127 || (b[0] == 169 && b[1] == 254)) continue;
                    string range = b[0] + "." + b[1] + "." + b[2] + ".0/24";
                    if (properties.GatewayAddresses.Count > 0) return range;
                    if (fallback.Length == 0) fallback = range;
                }
            }
            return fallback;
        }
        catch (Exception) { return ""; }
    }
}

public sealed class NetworkScanWindow : Window
{
    private const string TopLevel = "(top level)";
    private const string Columns = "44,26*,10*,32*,30*,24*";

    private sealed record Found(SshHost Host, string Key, CheckBox Tick, Control Row);

    private readonly ProfileStore _store;
    private readonly TextBox _addresses = Kit.Text(null, "A network (192.168.1.0/24), a range (192.168.1.10-60), single addresses or host names, separated by commas. Up to 4096 addresses at once. Only scan networks you are allowed to.");
    private readonly TextBox _ports = Kit.Text(null, "The SSH port. Several separated by commas, such as 22, 2222.");
    private readonly ComboBox _folder = new() { IsEditable = true, VerticalContentAlignment = VerticalAlignment.Center, HorizontalAlignment = HorizontalAlignment.Stretch };
    private readonly Button _scan = Kit.Button("Scan", "Look for SSH servers at these addresses; press again to stop.");
    private readonly TextBlock _status = Kit.Muted("Looks for SSH servers: it connects to the port and reads the greeting. Nothing is logged in to.");
    private readonly ListBox _list = new() { SelectionMode = SelectionMode.Multiple };
    private readonly List<Found> _found = new();
    private readonly DispatcherTimer _timer = new() { Interval = TimeSpan.FromMilliseconds(250) };
    private SshScanner? _scanner;

    /// <summary>The devices to add; null when the window was closed without adding.</summary>
    public List<SshHost>? Picked { get; private set; }
    /// <summary>The devices that were in the list already when the scan found them.</summary>
    public HashSet<SshHost> KnownWhenFound { get; } = new();
    /// <summary>The folder chosen for them ("" = the top level).</summary>
    public string Folder { get; private set; } = "";

    public NetworkScanWindow(ProfileStore store, string folder)
    {
        _store = store;
        Kit.Style(this, "Scan the network for SSH", 780, 520);
        MinWidth = 620;
        MinHeight = 420;

        _addresses.Text = NetworkScan.Suggestion();
        _ports.Text = "22";
        _folder.ItemsSource = new[] { TopLevel }.Concat(store.AllFolderPaths()).ToList();
        _folder.Text = folder.Length > 0 ? folder : TopLevel;
        ToolTip.SetTip(_folder, "The folder new connections go into: one that exists, or a new name. They take its default settings (user name, saved credential, password).");
        _addresses.Height = _ports.Height = _folder.Height = ChromeTheme.RowHeight;
        // The theme's own minimum is taller than the other fields.
        _folder.MinHeight = ChromeTheme.RowHeight;
        _folder.Styles.Add(new Style(x => x.OfType<ComboBox>().Template().OfType<TextBox>())
        {
            Setters = { new Setter(MinHeightProperty, 0.0), new Setter(TextBox.VerticalContentAlignmentProperty, VerticalAlignment.Center), new Setter(PaddingProperty, new Thickness(8, 0)) },
        });

        var addressRow = new DockPanel();
        DockPanel.SetDock(_scan, Dock.Right);
        _scan.Margin = new Thickness(6, 0, 0, 0);
        addressRow.Children.Add(_scan);
        addressRow.Children.Add(_addresses);

        var top = new StackPanel { Spacing = 8 };
        top.Children.Add(Kit.Fields(110, ("Addresses", addressRow), ("Port", _ports), ("Add to folder", _folder)));
        top.Children.Add(_status);

        var header = new Grid { ColumnDefinitions = new ColumnDefinitions(Columns), Margin = new Thickness(13, 4) };
        string[] titles = { "Add", "Address", "Port", "Name in DNS", "SSH server", "In the list as" };
        for (int i = 0; i < titles.Length; i++) header.Children.Add(Cell(titles[i], i, muted: true));
        top.Margin = new Thickness(0, 0, 0, 4);

        _list.Background = new SolidColorBrush(ChromeTheme.Current.Surface);
        _list.BorderBrush = new SolidColorBrush(ChromeTheme.Current.Border);
        _list.BorderThickness = new Thickness(1);
        AutomationProperties.SetName(_list, "Devices found");
        _list.KeyDown += (_, e) =>
        {
            if (e.Key != Key.Space || e.Source is CheckBox) return;
            e.Handled = true;
            foreach (var row in _list.SelectedItems?.Cast<object>().ToList() ?? new List<object>())
                if (_found.FirstOrDefault(f => ReferenceEquals(f.Row, row)) is { } f) f.Tick.IsChecked = f.Tick.IsChecked != true;
        };

        var all = Kit.Button("Check all", "Check every device found.");
        var none = Kit.Button("Uncheck all", "Uncheck every device.");
        var add = Kit.Button("Add checked", "Make connections for the checked devices.", 100);
        all.Click += (_, _) => { foreach (var f in _found) f.Tick.IsChecked = true; };
        none.Click += (_, _) => { foreach (var f in _found) f.Tick.IsChecked = false; };
        add.Click += (_, _) => AddTicked();
        // The buttons for the list on the left; Close and the action at the right, as in the other windows.
        var picks = Kit.Row(all, none);
        picks.VerticalAlignment = VerticalAlignment.Bottom;
        DockPanel.SetDock(picks, Dock.Left);
        var footer = new DockPanel { LastChildFill = true };
        footer.Children.Add(picks);
        footer.Children.Add(Kit.Footer(this, add));

        var body = new DockPanel { Margin = new Thickness(16) };
        DockPanel.SetDock(top, Dock.Top);
        DockPanel.SetDock(header, Dock.Top);
        DockPanel.SetDock(footer, Dock.Bottom);
        body.Children.Add(top);
        body.Children.Add(header);
        body.Children.Add(footer);
        body.Children.Add(_list);
        Content = body;

        _scan.Click += (_, _) => StartOrStop();
        // Enter in the address or port box starts the scan. Anywhere else it does nothing, so that it
        // cannot start one over and throw away the ticks.
        foreach (var box in new[] { _addresses, _ports })
            box.KeyDown += (_, e) =>
            {
                if (e.Key != Key.Enter) return;
                e.Handled = true;
                StartOrStop();
            };
        _timer.Tick += (_, _) => Take();
        Opened += (_, _) => _addresses.Focus();
        Closed += (_, _) => { _timer.Stop(); _scanner?.Cancel(); };
    }

    private static TextBlock Cell(string text, int column, bool muted = false)
    {
        var cell = new TextBlock { Text = text, TextTrimming = TextTrimming.CharacterEllipsis, VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 0, 8, 0) };
        if (muted) cell.Foreground = new SolidColorBrush(ChromeTheme.Current.TextMuted);
        Grid.SetColumn(cell, column);
        return cell;
    }

    private void StartOrStop()
    {
        if (_scanner is { Running: true })
        {
            _scanner.Cancel();
            _status.Text = "Stopping...";
            return;
        }
        string[] targets;
        int[] ports;
        try
        {
            targets = SshScanner.ParseTargets(_addresses.Text ?? "");
            ports = SshScanner.ParsePorts(_ports.Text ?? "");
        }
        catch (FormatException ex) { _status.Text = ex.Message; return; }
        _found.Clear();
        _list.Items.Clear();
        _scanner = new SshScanner(targets, ports, 1500, 64);
        _scanner.Start();
        _scan.Content = "Stop";
        _status.Text = "Looking at " + targets.Length + (targets.Length == 1 ? " address..." : " addresses...");
        _timer.Start();
    }

    /// <summary>Take what the scanner has found into the list, and say how far it is.</summary>
    private void Take()
    {
        if (_scanner is not { } scanner) return;
        bool running = scanner.Running;
        foreach (var host in scanner.TakeFound()) Show(host);
        _status.Text = "Looked at " + scanner.Done + " of " + scanner.Total + ": " + _found.Count + " found.";
        if (running) return;
        _timer.Stop();
        _status.Text = scanner.Done < scanner.Total
            ? "Stopped after " + scanner.Done + " of " + scanner.Total + ": " + _found.Count + " found."
            : "Done: " + _found.Count + " found; " + scanner.Total + " address and port " + (scanner.Total == 1 ? "combination" : "combinations") + " tried.";
        _scan.Content = "Scan";
    }

    private void Show(SshHost host)
    {
        string known = NetworkScan.Known(_store, host);
        if (known.Length > 0) KnownWhenFound.Add(host);
        // Ticked from the start: SSH servers that are not in the list yet.
        var tick = new CheckBox { IsChecked = host.Banner.Length > 0 && known.Length == 0, MinWidth = 0, VerticalAlignment = VerticalAlignment.Center };
        AutomationProperties.SetName(tick, "Add " + host.Address + " port " + host.Port);
        var row = new Grid { ColumnDefinitions = new ColumnDefinitions(Columns) };
        row.Children.Add(tick);
        string[] cells = { host.Address, host.Port.ToString(), host.Name, host.Banner.Length > 0 ? host.Software : "no SSH greeting", known };
        for (int i = 0; i < cells.Length; i++) row.Children.Add(Cell(cells[i], i + 1));
        AutomationProperties.SetName(row, string.Join(", ", cells.Where(c => c.Length > 0)));
        // In address order, as they come in.
        string address = SessionTreeModel.AddressKey(host.Address);
        string key = (address.Length > 0 ? address : "9|" + host.Address) + "|" + host.Port.ToString("00000");
        int at = _found.TakeWhile(f => string.CompareOrdinal(f.Key, key) <= 0).Count();
        _found.Insert(at, new Found(host, key, tick, row));
        _list.Items.Insert(at, row);
    }

    private void AddTicked()
    {
        var picked = _found.Where(f => f.Tick.IsChecked == true).Select(f => f.Host).ToList();
        if (picked.Count == 0) { _status.Text = "Nothing is checked yet. Scan, then check the devices to add."; return; }
        string folder = (_folder.Text ?? "").Trim();
        Folder = folder == TopLevel ? "" : ProfileStore.JoinFolder(ProfileStore.SplitFolder(folder));
        Picked = picked;
        Close();
    }
}
