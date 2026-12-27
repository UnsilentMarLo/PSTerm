// PSTerm for macOS and Linux - PluginWindow.cs
// The Plugins window (New-PSTermPluginDialog): pick a plugin, fill in its form, choose devices, run,
// read the table, save it. The plugins are the Windows build's own, run by PSTerm's PowerShell inside
// the app (PluginRunner); the window polls the run on a timer, so it stays alive while devices answer.

using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using Avalonia;
using Avalonia.Automation;
using Avalonia.Controls;
using Avalonia.Controls.Primitives;
using Avalonia.Input;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.Platform.Storage;
using Avalonia.Threading;
using PSTerm.Desktop.Chrome;
using PSTerm.Desktop.Profiles;
using PSTerm.Desktop.Sessions;

namespace PSTerm.Desktop.Dialogs;

public sealed class PluginWindow : Window
{
    private const string OwnLogin = "(each connection's own login)";
    private const string NoEnable = "(none)";

    private readonly Func<ProfileStore> _store;
    private readonly Func<List<PluginTarget>> _allTargets;

    // Room for about seven plugins; more scroll.
    private readonly ListBox _pluginList = new() { MinHeight = 96, MaxHeight = 188 };
    private readonly TextBlock _desc = Kit.Muted();
    private readonly StackPanel _formHost = new() { Spacing = 6 };
    private readonly TextBlock _optionsHeader;
    private readonly ComboBox _login = new() { HorizontalAlignment = HorizontalAlignment.Stretch };
    private readonly ComboBox _enable = new() { HorizontalAlignment = HorizontalAlignment.Stretch };
    private readonly TextBox _atOnce = Kit.Text(null, "How many devices are asked at the same time.");

    private readonly TextBox _filter = Kit.Text("Filter devices", "Type part of a device's name or address to narrow the list. Devices you checked stay checked while hidden.");
    private readonly StackPanel _deviceRows = new() { Spacing = 0 };
    private readonly TextBlock _pickCount = Kit.Muted("0 selected");
    private readonly HashSet<string> _picked = new();
    private List<PluginTarget> _shown = new();

    private readonly TextBlock _status = new() { TextTrimming = TextTrimming.CharacterEllipsis, VerticalAlignment = VerticalAlignment.Center };
    private readonly ComboBox _view = new() { Width = 150 };
    private readonly TableView _table = new();
    private readonly TopologyView _topology = new() { IsVisible = false };
    private readonly Button _run = Kit.Button("Run", "Run the plugin on the chosen devices. The devices are only looked at, never changed.", 72);
    private readonly Button _stop = Kit.Button("Stop", "Stop the run: devices still being asked are let go.", 72);
    private readonly Button _csv = Kit.Button("Save table...", "Save the table as a CSV file (opens in Numbers or Excel).", 110);
    private readonly Button _svg = Kit.Button("Save diagram...", "Save the topology as an SVG or PNG picture.", 126);
    private readonly Button _log = Kit.Button("Open log", "The log of this run: what was sent to which device.", 90);
    private readonly Button _report = Kit.Button("Open report", "The report of this run, one HTML file to hand over. Opens in your web browser.", 110);
    private readonly DispatcherTimer _timer = new() { Interval = TimeSpan.FromMilliseconds(250) };

    private List<PluginInfo> _plugins = new();
    private PluginInfo? _plugin;
    private readonly Dictionary<string, (PluginParameter Spec, Control Control)> _fields = new();
    private PluginRun? _current;
    private PluginResults? _results;
    private bool _polling;
    private bool _closing;

    /// <summary>For the tests: approve a plugin that is not built in without asking.</summary>
    public bool SkipApproval { get; set; }

    /// <summary>Finished loading the plugin list (for the tests).</summary>
    public Task PluginsLoaded { get; }

    public PluginWindow(Func<ProfileStore> store, Func<List<PluginTarget>> targets)
    {
        _store = store;
        _allTargets = targets;
        Kit.Style(this, "Plugins", 1100, 680);
        MinWidth = 980;
        MinHeight = 540;
        var t = ChromeTheme.Current;

        // ---- left: plugin, its form, credentials ----
        ToolTip.SetTip(_pluginList, "The plugins that can be run. Built-in ones ship with PSTerm; yours are read from the Plugins folder.");
        _pluginList.Background = new SolidColorBrush(t.Surface);
        _pluginList.BorderBrush = new SolidColorBrush(t.Border);
        _pluginList.BorderThickness = new Thickness(1);
        _pluginList.SelectionChanged += (_, _) => SelectPlugin();
        _optionsHeader = Header("Options");
        _optionsHeader.IsVisible = false;
        Kit.Trim(_login, "A saved credential for the user name and password. PSTerm logs in, and the plugin is not handed the password.");
        Kit.Trim(_enable, "A saved credential holding the enable password, for devices that need it.");
        _atOnce.Text = "10";
        var left = new StackPanel { Spacing = 6, Margin = new Thickness(0, 0, 14, 0) };
        left.Children.Add(Header("Plugin"));
        left.Children.Add(_pluginList);
        left.Children.Add(_desc);
        left.Children.Add(_optionsHeader);
        left.Children.Add(_formHost);
        left.Children.Add(Header("Connection"));
        // The two credential boxes have their names above them: beside them there is no room for what they show.
        AutomationProperties.SetName(_login, "Log in with");
        AutomationProperties.SetName(_enable, "Enable with");
        left.Children.Add(new TextBlock { Text = "Log in with" });
        left.Children.Add(_login);
        left.Children.Add(new TextBlock { Text = "Enable with" });
        left.Children.Add(_enable);
        var connection = Kit.Fields(120, ("Devices at once", _atOnce));
        connection.ColumnSpacing = 8;
        left.Children.Add(connection);
        var leftScroll = new ScrollViewer { Content = left, HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled };

        // ---- middle: devices ----
        _filter.TextChanged += (_, _) => FillTargets();
        var all = Kit.Button("Check all shown", "Check every device in the list as it is filtered now.", 86);
        var none = Kit.Button("Uncheck all", "Uncheck every device, the hidden ones too.", 70);
        all.Click += (_, _) => { foreach (var d in _shown) _picked.Add(d.Id); FillTargets(); };
        none.Click += (_, _) => { _picked.Clear(); FillTargets(); };
        _pickCount.TextWrapping = TextWrapping.NoWrap;
        var devicesBox = new Border
        {
            Background = new SolidColorBrush(t.Surface),
            BorderBrush = new SolidColorBrush(t.Border),
            BorderThickness = new Thickness(1),
            Child = new ScrollViewer { Content = _deviceRows, HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled },
        };
        ToolTip.SetTip(devicesBox, "Check the devices to ask. Click a folder name to check or uncheck the devices under it.");
        var mid = new DockPanel();
        var midTop = new StackPanel { Spacing = 6, Margin = new Thickness(0, 0, 0, 6) };
        var devicesRow = new DockPanel();
        DockPanel.SetDock(_pickCount, Dock.Right);
        // Level with the header, which sits 6 down.
        _pickCount.VerticalAlignment = VerticalAlignment.Top;
        _pickCount.Margin = new Thickness(0, 6, 0, 0);
        devicesRow.Children.Add(_pickCount);
        devicesRow.Children.Add(Header("Devices"));
        midTop.Children.Add(devicesRow);
        midTop.Children.Add(_filter);
        DockPanel.SetDock(midTop, Dock.Top);
        var pickRow = Kit.Row(all, none);
        pickRow.Margin = new Thickness(0, 10, 0, 0);
        DockPanel.SetDock(pickRow, Dock.Bottom);
        mid.Children.Add(midTop);
        mid.Children.Add(pickRow);
        mid.Children.Add(devicesBox);

        // ---- right: output ----
        _status.Text = "Select a plugin and one or more devices, then press Run.";
        _status.Foreground = new SolidColorBrush(t.TextMuted);
        ToolTip.SetTip(_view, "Results: what the plugin returned. Devices: how each device went. Topology: the diagram (neighbor plugins).");
        _view.ItemsSource = new List<string> { "Results", "Devices" };
        _view.SelectedIndex = 0;
        _view.SelectionChanged += (_, _) => ShowView();
        var topBar = new DockPanel { Margin = new Thickness(0, 0, 0, 6) };
        DockPanel.SetDock(_view, Dock.Right);
        _view.Margin = new Thickness(8, 0, 0, 0);
        topBar.Children.Add(_view);
        topBar.Children.Add(_status);
        var output = new Border
        {
            BorderBrush = new SolidColorBrush(t.Border),
            BorderThickness = new Thickness(1),
            Child = new Panel { Children = { _table.Scroller, _topology } },
        };
        var actions = new WrapPanel { Margin = new Thickness(0, 10, 0, 0) };
        _report.IsVisible = _report.IsEnabled = false;
        foreach (var b in new[] { _run, _stop, _csv, _svg, _log, _report })
        {
            b.Margin = new Thickness(0, 0, 6, 4);
            actions.Children.Add(b);
        }
        _stop.IsEnabled = _csv.IsEnabled = _svg.IsEnabled = _log.IsEnabled = false;
        _run.Click += async (_, _) => await Start();
        _stop.Click += async (_, _) => await Stop();
        _csv.Click += async (_, _) => await SaveCsv();
        _svg.Click += async (_, _) => await SaveDiagram();
        _log.Click += (_, _) => { if (_results?.LogPath is { Length: > 0 } p) Platform.OpenFolder(p); };
        _report.Click += (_, _) => { if (_results?.ReportPath is { Length: > 0 } p) Platform.OpenFolder(p); };
        var right = new DockPanel();
        var rightTop = new StackPanel { Spacing = 6 };
        rightTop.Children.Add(Header("Output"));
        rightTop.Children.Add(topBar);
        DockPanel.SetDock(rightTop, Dock.Top);
        DockPanel.SetDock(actions, Dock.Bottom);
        right.Children.Add(rightTop);
        right.Children.Add(actions);
        right.Children.Add(output);

        // The splitter may not squeeze either side below what its controls need: the device list holds the
        // All shown / None / picked row, the output holds the buttons. Past that, the sides would overlap.
        var columns = new Grid { ColumnDefinitions = new ColumnDefinitions("300,Auto,236,Auto,*") };
        columns.ColumnDefinitions[2].MinWidth = 236;
        columns.ColumnDefinitions[4].MinWidth = 380;
        mid.ClipToBounds = true;
        right.ClipToBounds = true;
        var split = new GridSplitter { Width = 14, Background = Brushes.Transparent, ResizeDirection = GridResizeDirection.Columns };
        ToolTip.SetTip(split, "Drag to make the device list wider or narrower.");
        Grid.SetColumn(leftScroll, 0);
        Grid.SetColumn(mid, 2);
        Grid.SetColumn(split, 3);
        Grid.SetColumn(right, 4);
        columns.Children.Add(leftScroll);
        columns.Children.Add(mid);
        columns.Children.Add(split);
        columns.Children.Add(right);

        var body = new DockPanel { Margin = new Thickness(16) };
        var footer = Kit.Footer(this);
        DockPanel.SetDock(footer, Dock.Bottom);
        body.Children.Add(footer);
        body.Children.Add(columns);
        Content = body;

        _timer.Tick += async (_, _) => await Poll();
        Activated += (_, _) => { if (_current == null || _current.Done) { FillCredentials(); FillTargets(); } };
        Closing += (_, _) =>
        {
            _closing = true;
            _timer.Stop();
            // Closing the window with a run in progress lets the devices go.
            if (_current is { Done: false } run) _ = run.Stop().ContinueWith(_ => { });
        };
        Opened += (_, _) => _pluginList.Focus();

        FillCredentials();
        FillTargets();
        _run.IsEnabled = false;
        PluginsLoaded = LoadPlugins();
    }

    private static TextBlock Header(string text) => new()
    {
        Text = text,
        FontWeight = FontWeight.SemiBold,
        Foreground = new SolidColorBrush(ChromeTheme.Current.TextMuted),
        Margin = new Thickness(2, 6, 0, 0),
    };

    // ---- the parts the tests drive ----
    public string StatusText => _status.Text ?? "";
    public bool ReportOffered => _report.IsVisible && _report.IsEnabled;
    public IReadOnlyList<PluginInfo> Plugins => _plugins;
    public TableView Table => _table;
    public TopologyView Topology => _topology;
    public PluginResults? Results => _results;
    public PluginRun? CurrentRun => _current;
    public string View { get => _view.SelectedItem as string ?? ""; set => _view.SelectedItem = value; }
    public void Pick(string id) { _picked.Add(id); FillTargets(); }
    public void SelectPlugin(string id) => _pluginList.SelectedIndex = _plugins.FindIndex(p => p.Id == id);
    public Control? Field(string name) => _fields.TryGetValue(name, out var f) ? f.Control : null;
    public Task<bool> RunNow() => Start();
    public ComboBox EnableBox => _enable;
    public ComboBox LoginBox => _login;
    public IReadOnlyList<string> ShownDevices => _shown.Select(d => d.Name).ToList();

    private void SetStatus(string text, string level = "Info")
    {
        var t = ChromeTheme.Current;
        _status.Text = text;
        _status.Foreground = new SolidColorBrush(level switch { "Warning" => t.Warning, "Danger" => t.Danger, _ => t.TextMuted });
        ToolTip.SetTip(_status, text);
    }

    private async Task LoadPlugins()
    {
        SetStatus("Starting PowerShell...");
        try
        {
            _plugins = await PluginRunner.List();
        }
        catch (Exception ex)
        {
            SetStatus(ex.Message, "Danger");
            return;
        }
        _pluginList.ItemsSource = _plugins.Select(p => p.Title + (p.Problem.Length > 0 ? "  (cannot run)" : !p.Builtin ? "  (yours)" : "")).ToList();
        if (_plugins.Count > 0) _pluginList.SelectedIndex = 0;
        _run.IsEnabled = true;
        SetStatus(_plugins.Count > 0 ? "Select a plugin and one or more devices, then press Run." : "There are no plugins.");
    }

    private void FillCredentials()
    {
        string login = _login.SelectedItem as string ?? OwnLogin, enable = _enable.SelectedItem as string ?? NoEnable;
        var names = _store().Credentials().Select(c => Profile.Str(c, "name")).Where(n => n.Length > 0).ToList();
        _login.ItemsSource = new[] { OwnLogin }.Concat(names).ToList();
        _enable.ItemsSource = new[] { NoEnable }.Concat(names).ToList();
        _login.SelectedItem = names.Contains(login) ? login : OwnLogin;
        _enable.SelectedItem = names.Contains(enable) ? enable : NoEnable;
    }

    /// <summary>The device list as the filter has it, by folder; ticks follow what is picked.</summary>
    private void FillTargets()
    {
        string needle = (_filter.Text ?? "").Trim();
        var all = _allTargets();
        // By name or address only: a word that is in a folder's name would otherwise show all of it.
        _shown = all.Where(d => needle.Length == 0 || d.Name.Contains(needle, StringComparison.CurrentCultureIgnoreCase) || d.Address.Contains(needle, StringComparison.CurrentCultureIgnoreCase)).ToList();
        _picked.IntersectWith(all.Select(d => d.Id));
        _deviceRows.Children.Clear();
        var t = ChromeTheme.Current;
        string? folder = null;
        foreach (var d in _shown)
        {
            if (d.Folder != folder)
            {
                folder = d.Folder;
                if (folder.Length > 0)
                {
                    string f = folder;
                    var heading = new Button
                    {
                        Content = Kit.Access(f),
                        Background = Brushes.Transparent,
                        BorderThickness = new Thickness(0),
                        Foreground = new SolidColorBrush(t.TextMuted),
                        FontWeight = FontWeight.SemiBold,
                        Padding = new Thickness(8, 6, 8, 2),
                        HorizontalAlignment = HorizontalAlignment.Stretch,
                        HorizontalContentAlignment = HorizontalAlignment.Left,
                    };
                    ToolTip.SetTip(heading, "Check the devices in this folder, or uncheck them when all already are.");
                    heading.Click += (_, _) => PickFolder(f);
                    _deviceRows.Children.Add(heading);
                }
            }
            var box = new CheckBox
            {
                Content = Kit.Access(d.Busy.Length > 0 ? d.Name + "   (open in a tab)" : d.Name),
                IsChecked = _picked.Contains(d.Id),
                Margin = new Thickness(d.Folder.Length > 0 ? 18 : 8, 0, 4, 0),
                Tag = d.Id,
            };
            ToolTip.SetTip(box, d.Busy.Length > 0 ? d.Busy : d.Address);
            box.IsCheckedChanged += (_, _) =>
            {
                if (box.IsChecked == true) _picked.Add((string)box.Tag!); else _picked.Remove((string)box.Tag!);
                _pickCount.Text = _picked.Count + " selected";
            };
            _deviceRows.Children.Add(box);
        }
        if (_shown.Count == 0) _deviceRows.Children.Add(new TextBlock { Text = all.Count == 0 ? "No saved connections yet." : "No device matches the filter.", Margin = new Thickness(8), Foreground = new SolidColorBrush(t.TextMuted) });
        _pickCount.Text = _picked.Count + " selected";
    }

    /// <summary>A click on a folder name picks the devices listed under it, or unpicks them if all already are.</summary>
    private void PickFolder(string folder)
    {
        var under = _shown.Where(d => d.Folder == folder).Select(d => d.Id).ToList();
        bool pick = under.Any(id => !_picked.Contains(id));
        foreach (var id in under) { if (pick) _picked.Add(id); else _picked.Remove(id); }
        FillTargets();
    }

    private void SelectPlugin()
    {
        int i = _pluginList.SelectedIndex;
        _plugin = i >= 0 && i < _plugins.Count ? _plugins[i] : null;
        var t = ChromeTheme.Current;
        if (_plugin == null) { _desc.Text = ""; BuildForm(); return; }
        _desc.Text = _plugin.Problem.Length > 0 ? "This plugin cannot run: " + _plugin.Problem : _plugin.Description;
        _desc.Foreground = new SolidColorBrush(_plugin.Problem.Length > 0 ? t.Danger : t.TextMuted);
        BuildForm();
        var views = new List<string> { "Results", "Devices" };
        if (_plugin.Topology) views.Add("Topology");
        // A plugin that writes a report has its button where the diagram's would be; a report that is there stays at hand.
        _report.IsVisible = _plugin.Report || _report.IsEnabled;
        _svg.IsVisible = _plugin.Topology || _svg.IsEnabled || !_report.IsVisible;
        _view.ItemsSource = views;
        _view.SelectedIndex = 0;
    }

    /// <summary>The form, built from the script's parameters.</summary>
    private void BuildForm()
    {
        _formHost.Children.Clear();
        _fields.Clear();
        var p = _plugin;
        _optionsHeader.IsVisible = false;
        if (p == null || p.Problem.Length > 0) return;
        var grid = new Grid { ColumnDefinitions = new ColumnDefinitions("120,*"), RowSpacing = 6, ColumnSpacing = 8 };
        foreach (var spec in p.Parameters)
        {
            Control control;
            switch (spec.Kind)
            {
                case "check":
                    control = new CheckBox { Content = Kit.Access(spec.Label), IsChecked = spec.Default is bool b ? b : System.Management.Automation.LanguagePrimitives.IsTrue(spec.Default) };
                    break;
                case "choice":
                    var combo = new ComboBox { ItemsSource = spec.Choices.ToList(), HorizontalAlignment = HorizontalAlignment.Stretch };
                    string def = PowerShellHost.Text(spec.Default);
                    combo.SelectedItem = spec.Choices.Contains(def) ? def : spec.Choices.FirstOrDefault();
                    control = combo;
                    break;
                case "lines":
                    control = new TextBox { Classes = { "chrome" }, AcceptsReturn = true, TextWrapping = TextWrapping.NoWrap, Height = ChromeTheme.RowHeight * 2.4 };
                    break;
                case "number":
                    control = Kit.Text();
                    ((TextBox)control).Text = spec.Default == null ? "" : Convert.ToString(PowerShellHost.Unwrap(spec.Default), CultureInfo.InvariantCulture);
                    break;
                default:
                    control = Kit.Text();
                    ((TextBox)control).Text = PowerShellHost.Text(spec.Default);
                    break;
            }
            if (control is ComboBox drop) Kit.Trim(drop, spec.Tip);
            else if (spec.Tip.Length > 0) ToolTip.SetTip(control, spec.Tip);
            _fields[spec.Name] = (spec, control);
            int row = grid.RowDefinitions.Count;
            grid.RowDefinitions.Add(new RowDefinition(GridLength.Auto));
            Grid.SetRow(control, row);
            if (spec.Kind == "check")
            {
                // A check box owns the whole row: its text is the label.
                Grid.SetColumnSpan(control, 2);
            }
            else
            {
                var label = new TextBlock
                {
                    Text = spec.Label,
                    TextWrapping = TextWrapping.Wrap,
                    VerticalAlignment = spec.Kind == "lines" ? VerticalAlignment.Top : VerticalAlignment.Center,
                    Foreground = new SolidColorBrush(ChromeTheme.Current.TextMuted),
                };
                if (spec.Tip.Length > 0) ToolTip.SetTip(label, spec.Tip);
                Grid.SetRow(label, row);
                Grid.SetColumn(control, 1);
                grid.Children.Add(label);
            }
            grid.Children.Add(control);
        }
        if (grid.Children.Count == 0) return;
        _optionsHeader.IsVisible = true;
        _formHost.Children.Add(grid);
    }

    /// <summary>The values typed into the form, by parameter name. Throws with what is wrong.</summary>
    private Dictionary<string, object?> ReadParameters()
    {
        var values = new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase);
        foreach (var (name, (spec, control)) in _fields)
        {
            switch (spec.Kind)
            {
                case "check":
                    values[name] = ((CheckBox)control).IsChecked == true;
                    break;
                case "choice":
                    if (((ComboBox)control).SelectedItem is string s) values[name] = s;
                    break;
                case "number":
                    string text = (((TextBox)control).Text ?? "").Trim();
                    if (text.Length == 0) break;
                    if (!double.TryParse(text, NumberStyles.Float, CultureInfo.InvariantCulture, out double n) &&
                        !double.TryParse(text, NumberStyles.Float, CultureInfo.CurrentCulture, out n))
                        throw new InvalidOperationException("'" + spec.Label + "' needs a number.");
                    values[name] = n;
                    break;
                case "lines":
                    values[name] = ((TextBox)control).Text ?? "";
                    break;
                default:
                    string v = ((TextBox)control).Text ?? "";
                    if (v.Trim().Length > 0 || spec.Mandatory) values[name] = v;
                    break;
            }
        }
        return values;
    }

    /// <summary>Start a run. True when it started; the status line says why when it did not.</summary>
    private async Task<bool> Start()
    {
        var p = _plugin;
        if (p == null || (_current != null && !_current.Done)) return false;
        if (p.Problem.Length > 0) { await Ask.Show(this, "Plugin", p.Problem, null, "OK"); return false; }

        var picked = _allTargets().Where(d => _picked.Contains(d.Id)).ToList();
        if (picked.Count == 0) { SetStatus("Select at least one device.", "Warning"); return false; }
        // A serial port can be open once. One a tab holds would make the plugin wait for nothing.
        var busy = picked.FirstOrDefault(d => d.Busy.Length > 0);
        if (busy != null) { SetStatus(busy.Busy + ". Close that tab first, or take it off the list.", "Warning"); return false; }

        Dictionary<string, object?> values;
        try { values = ReadParameters(); }
        catch (InvalidOperationException ex) { SetStatus(ex.Message, "Warning"); return false; }
        if (!int.TryParse((_atOnce.Text ?? "").Trim(), out int parallel) || parallel < 1 || parallel > 64)
        {
            SetStatus("Devices at once: a number from 1 to 64.", "Warning");
            return false;
        }

        try
        {
            if (!await PluginRunner.Approved(p))
            {
                if (!SkipApproval)
                {
                    int answer = await Ask.ShowWithDefault(this, "Approve this plugin?",
                        "'" + p.Title + "' is not part of PSTerm. It is PowerShell code from the folder below.\n\n" +
                        "Its device sessions can only look (show, ping, ...); PSTerm refuses anything else on a device. " +
                        "But the script itself runs on this computer with your rights: it could read your files or use the network, and PSTerm cannot stop that.\n\n" +
                        "Approve it only if you have read it or trust where it came from. Changing the plugin asks again.",
                        p.Folder, 0, "Cancel", "Approve and run");
                    if (answer != 1) return false;
                }
                await PluginRunner.Approve(p);
            }

            string login = _login.SelectedIndex > 0 ? _login.SelectedItem as string ?? "" : "";
            string enable = _enable.SelectedIndex > 0 ? _enable.SelectedItem as string ?? "" : "";
            _current = await PluginRunner.Start(p, picked.Select(d => d.Profile).ToList(), _store(), values, login, enable, parallel);
        }
        catch (Exception ex)
        {
            SetStatus(PowerShellHost.Message(ex), "Danger");
            return false;
        }

        _results = null;
        _run.IsEnabled = false;
        _stop.IsEnabled = true;
        _pluginList.IsEnabled = false;
        _csv.IsEnabled = _svg.IsEnabled = _log.IsEnabled = false;
        _report.IsEnabled = false;
        SetStatus("Asking devices... 0 of " + picked.Count + " done");
        _timer.Start();
        return true;
    }

    private async Task Poll()
    {
        var run = _current;
        if (run == null || _polling) return;
        _polling = true;
        try
        {
            await run.Poll();
            if (run.Done) await Finish(run);
            else if (!_closing) SetStatus("Asking devices... " + run.Finished + " of " + run.Total + " done");
        }
        catch (Exception ex)
        {
            _timer.Stop();
            SetStatus(PowerShellHost.Message(ex), "Danger");
            ResetButtons();
        }
        finally { _polling = false; }
    }

    private async Task Stop()
    {
        var run = _current;
        if (run == null || run.Done) return;
        _timer.Stop();
        _stop.IsEnabled = false;
        try
        {
            await run.Stop();
            await Finish(run);
        }
        catch (Exception ex) { SetStatus(PowerShellHost.Message(ex), "Danger"); ResetButtons(); }
    }

    /// <summary>Wait for the run to end (for the tests).</summary>
    public async Task<bool> WaitDone(TimeSpan timeout)
    {
        var until = DateTime.UtcNow + timeout;
        while (DateTime.UtcNow < until)
        {
            if (_results != null) return true;
            await Task.Delay(100);
        }
        return false;
    }

    private async Task Finish(PluginRun run)
    {
        _timer.Stop();
        if (_results != null || _closing) return;
        PluginResults r;
        try { r = await run.Results(); }
        catch (Exception ex)
        {
            SetStatus("The results could not be read: " + PowerShellHost.Message(ex), "Danger");
            ResetButtons();
            return;
        }
        _results = r;
        SetStatus(r.Summary, r.Troubled ? "Warning" : "Info");
        ResetButtons();
        _csv.IsEnabled = r.RowCount > 0;
        _svg.IsEnabled = r.Topology != null;
        _log.IsEnabled = r.LogPath.Length > 0;
        _report.IsEnabled = r.ReportPath.Length > 0;
        if (_report.IsEnabled) _report.IsVisible = true;
        _topology.Picture = r.Topology;
        // Show the table; when nothing came back but something went wrong, show why.
        string view = r.RowCount == 0 && (r.Failed > 0 || r.TimedOut > 0) ? "Devices" : run.Plugin.Topology && r.Topology != null ? "Topology" : "Results";
        if (View == view) ShowView(); else View = view;
    }

    private void ResetButtons()
    {
        _run.IsEnabled = true;
        _stop.IsEnabled = false;
        _pluginList.IsEnabled = true;
    }

    private void ShowView()
    {
        string view = View;
        _topology.IsVisible = view == "Topology";
        _table.Scroller.IsVisible = view != "Topology";
        if (view == "Topology") return;
        _table.Table = _results == null ? new ResultTable() : view == "Devices" ? _results.Hosts : _results.Table;
    }

    private async Task SaveCsv()
    {
        if (_current == null || _results == null || _results.RowCount == 0) return;
        var file = await StorageProvider.SaveFilePickerAsync(new FilePickerSaveOptions
        {
            Title = "Save the table",
            SuggestedFileName = _current.Plugin.Id + "-" + DateTime.Now.ToString("yyyyMMdd-HHmm", CultureInfo.InvariantCulture) + ".csv",
            DefaultExtension = "csv",
            FileTypeChoices = new[] { new FilePickerFileType("CSV file") { Patterns = new[] { "*.csv" } } },
            ShowOverwritePrompt = true,
        });
        string? path = file?.TryGetLocalPath();
        if (path == null) return;
        try
        {
            await _current.SaveCsv(path);
            SetStatus("Saved " + path);
        }
        catch (Exception ex) { SetStatus("The file could not be saved: " + PowerShellHost.Message(ex), "Danger"); }
    }

    private async Task SaveDiagram()
    {
        if (_current == null || _results?.Topology == null) return;
        var svg = new FilePickerFileType("SVG picture") { Patterns = new[] { "*.svg" } };
        var png = new FilePickerFileType("PNG picture") { Patterns = new[] { "*.png" } };
        var file = await StorageProvider.SaveFilePickerAsync(new FilePickerSaveOptions
        {
            Title = "Save the diagram",
            SuggestedFileName = "topology.svg",
            DefaultExtension = "svg",
            FileTypeChoices = new[] { svg, png },
            ShowOverwritePrompt = true,
        });
        string? path = file?.TryGetLocalPath();
        if (path == null) return;
        try
        {
            await SaveDiagramTo(path);
            SetStatus("Saved " + path);
        }
        catch (Exception ex) { SetStatus("The file could not be saved: " + PowerShellHost.Message(ex), "Danger"); }
    }

    /// <summary>The topology as a PNG (by the file's extension) or an SVG file.</summary>
    public async Task SaveDiagramTo(string path)
    {
        if (_current == null || _results?.Topology == null) return;
        if (path.EndsWith(".png", StringComparison.OrdinalIgnoreCase)) TopologyView.SavePng(_results.Topology, path);
        else await File.WriteAllTextAsync(path, await _current.TopologySvg(), new System.Text.UTF8Encoding(false));
    }
}
