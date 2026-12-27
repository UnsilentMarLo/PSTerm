// PSTerm for macOS and Linux - RolloutWindow.cs
// The Rollout window (New-PSTermRolloutDialog): a template with {{variables}}, a table of values, a plan,
// a dry run, then the apply - canary devices first. Each step is only possible when the one before it
// has happened and is still current; the shared PowerShell checks the same again before every write.

using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Primitives;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.Platform.Storage;
using Avalonia.Threading;
using PSTerm.Desktop.Chrome;
using PSTerm.Desktop.Profiles;
using PSTerm.Desktop.Sessions;

namespace PSTerm.Desktop.Dialogs;

public sealed class RolloutWindow : Window
{
    private const string OwnLogin = "(each connection's own login)";
    private const string NoEnable = "(none)";

    private readonly Func<ProfileStore> _store;

    private readonly TextBox _template = Box(8, "The configuration lines for one device. {{name}} marks a value taken from the table. Lines starting with ! are notes.");
    private readonly TextBox _values = Box(7, "One heading line and one line per device, from a spreadsheet saved as CSV. A column called Host (or Device, Target, Name) names the connection; every other column is a {{variable}}.");
    private readonly Button _loadTemplate = Kit.Button("Load template...", "Read the template from a text file.", 118);
    private readonly Button _loadCsv = Kit.Button("Load CSV...", "Read the table of values from a CSV file (comma, semicolon or tab separated).", 104);
    private readonly ComboBox _login = new() { HorizontalAlignment = HorizontalAlignment.Stretch };
    private readonly ComboBox _enable = new() { HorizontalAlignment = HorizontalAlignment.Stretch };
    private readonly TextBox _atOnce = Kit.Text(null, "How many devices are changed at the same time, after the canary devices.");
    private readonly TextBox _canary = Kit.Text(null, "The first devices of the table go alone. The others are only touched when every canary device came out clean. 0 = no canary.");
    private readonly TextBox _minutes = Kit.Text(null, "The device is told to reload in this many minutes before the first line. Every 20 lines of a device add a minute, so the timer outlasts the change itself. It is canceled only when the change is confirmed good.");
    private readonly CheckBox _safe = new() { Content = "Rollback timer on each device", IsChecked = true };
    private readonly CheckBox _verify = new() { Content = "Check by logging in again", IsChecked = true };
    private readonly CheckBox _save = new() { Content = "Save the configuration afterward", IsChecked = false };

    private readonly TextBlock _status = new() { TextWrapping = TextWrapping.Wrap, MaxLines = 2, TextTrimming = TextTrimming.CharacterEllipsis, VerticalAlignment = VerticalAlignment.Center };
    private readonly ComboBox _view = new() { Width = 150, ItemsSource = new List<string> { "Plan", "Plan lines", "Results", "Devices" }, SelectedIndex = 0 };
    private readonly TableView _table = new();
    private readonly Button _planButton = Kit.Button("Make plan", "Work out the exact lines for every device from the template and the table. Nothing is touched.", 96);
    private readonly Button _dry = Kit.Button("Dry run", "Log in to every device read-only, read its configuration and say which lines are already there. Nothing is changed. Apply is only possible after a dry run of this exact plan.", 80);
    private readonly Button _apply = Kit.Button("Apply...", "Change the devices: the canary devices first, each under a rollback timer, every command in the audit log. You are asked first.", 90);
    private readonly Button _stop = Kit.Button("Stop", "Stop: devices not yet started are left alone. A device in the middle of its change is let go; its rollback timer brings it back.", 64);
    private readonly Button _csv = Kit.Button("Save table...", "Save the table in view as a CSV file (opens in Numbers or Excel).", 110);
    private readonly Button _log = Kit.Button("Open log", "The log of the last run: what was sent to which device.", 90);
    private readonly Button _audit = Kit.Button("Audit log", "The audit log of every rollout on this computer (Logs/audit.log).", 90);
    private readonly DispatcherTimer _timer = new() { Interval = TimeSpan.FromMilliseconds(250) };

    private RolloutPlan? _plan;
    private RolloutRun? _run;
    private RolloutResults? _results;
    private bool _polling;
    private bool _closing;
    private bool _making;

    /// <summary>For the tests: answers the question asked before an apply instead of a person.</summary>
    public Func<string, bool>? Confirm { get; set; }

    public RolloutWindow(Func<ProfileStore> store)
    {
        _store = store;
        // Tall enough that the safety switches under the options show without scrolling.
        Kit.Style(this, "Rollout", 1100, 780);
        MinWidth = 880;
        MinHeight = 560;
        var t = ChromeTheme.Current;

        // ---- left: template, values, options ----
        _atOnce.Text = "5"; _canary.Text = "1"; _minutes.Text = "5";
        ToolTip.SetTip(_login, "A saved credential for the user name and password.");
        ToolTip.SetTip(_enable, "A saved credential holding the enable password.");
        ToolTip.SetTip(_safe, "Before anything is changed the device is told to take the change back by itself unless it is confirmed: \"reload in N\" on a Cisco device, a commit with a timer on VyOS and Junos. A device with no such timer (NX-OS, EOS) needs this switched off. Turning it off is recorded in the audit log.");
        ToolTip.SetTip(_verify, "After the change, open a second session to the device. Only if that works is the rollback timer canceled.");
        ToolTip.SetTip(_save, "Write the configuration to the device (write memory) once the change is confirmed good.");
        _template.TextChanged += (_, _) => Invalidate();
        _values.TextChanged += (_, _) => Invalidate();
        _loadTemplate.Click += async (_, _) => await Load(_template, "Load a template", new[] { "*.txt", "*.cfg", "*.conf" });
        _loadCsv.Click += async (_, _) => await Load(_values, "Load a table of values", new[] { "*.csv", "*.txt" });

        var options = new Grid { ColumnDefinitions = new ColumnDefinitions("150,*"), RowSpacing = 6, ColumnSpacing = 8 };
        void Row(string label, Control field)
        {
            int r = options.RowDefinitions.Count;
            options.RowDefinitions.Add(new RowDefinition(GridLength.Auto));
            Grid.SetRow(field, r);
            if (label.Length == 0) Grid.SetColumnSpan(field, 2);
            else
            {
                var l = new TextBlock { Text = label, VerticalAlignment = VerticalAlignment.Center, Foreground = new SolidColorBrush(t.TextMuted) };
                Grid.SetRow(l, r);
                Grid.SetColumn(field, 1);
                options.Children.Add(l);
            }
            options.Children.Add(field);
        }
        Row("Log in with", _login);
        Row("Enable with", _enable);
        Row("Devices at once", _atOnce);
        Row("Canary devices", _canary);
        Row("Rollback after (min)", _minutes);
        Row("", _safe);
        Row("", _verify);
        Row("", _save);

        var left = new StackPanel { Spacing = 6, Margin = new Thickness(0, 0, 14, 0) };
        left.Children.Add(Header("Template"));
        left.Children.Add(_template);
        left.Children.Add(Header("Values (a table with one line per device)"));
        left.Children.Add(_values);
        left.Children.Add(Kit.Row(_loadTemplate, _loadCsv));
        left.Children.Add(Header("Options"));
        left.Children.Add(options);
        var leftScroll = new ScrollViewer { Content = left, HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled, Width = 394 };

        // ---- right: output ----
        ToolTip.SetTip(_view, "Plan: one line per device. Plan lines: every line that would be sent. Results: what the dry run found or the apply sent. Devices: how each device went.");
        _view.SelectionChanged += (_, _) => ShowView();
        SetStatus("Write the template, paste the table of values, then Make plan.");
        var topBar = new DockPanel { Margin = new Thickness(0, 0, 0, 6) };
        DockPanel.SetDock(_view, Dock.Right);
        _view.Margin = new Thickness(8, 0, 0, 0);
        topBar.Children.Add(_view);
        topBar.Children.Add(_status);
        var output = new Border { BorderBrush = new SolidColorBrush(t.Border), BorderThickness = new Thickness(1), Child = _table.Scroller };
        var actions = new WrapPanel { Margin = new Thickness(0, 10, 0, 0) };
        foreach (var b in new[] { _planButton, _dry, _apply, _stop, _csv, _log, _audit })
        {
            b.Margin = new Thickness(0, 0, 6, 4);
            actions.Children.Add(b);
        }
        _planButton.Click += async (_, _) => await MakePlan();
        _dry.Click += async (_, _) => await StartRun(true);
        _apply.Click += async (_, _) => await StartRun(false);
        _stop.Click += async (_, _) => await Stop();
        _csv.Click += async (_, _) => await SaveCsv();
        _log.Click += (_, _) => { foreach (var p in _results?.LogPaths ?? new List<string>()) Platform.OpenFolder(p); };
        _audit.Click += (_, _) => { if (File.Exists(RolloutRunner.AuditPath)) Platform.OpenFolder(RolloutRunner.AuditPath); };

        var right = new DockPanel();
        var rightTop = new StackPanel { Spacing = 6 };
        rightTop.Children.Add(Header("Output"));
        rightTop.Children.Add(topBar);
        DockPanel.SetDock(rightTop, Dock.Top);
        DockPanel.SetDock(actions, Dock.Bottom);
        right.Children.Add(rightTop);
        right.Children.Add(actions);
        right.Children.Add(output);

        var columns = new DockPanel();
        DockPanel.SetDock(leftScroll, Dock.Left);
        columns.Children.Add(leftScroll);
        columns.Children.Add(right);
        var body = new DockPanel { Margin = new Thickness(16) };
        var footer = Kit.Footer(this);
        DockPanel.SetDock(footer, Dock.Bottom);
        body.Children.Add(footer);
        body.Children.Add(columns);
        Content = body;

        _timer.Tick += async (_, _) => await Poll();
        Activated += (_, _) => { if (!Running) FillCredentials(); };
        // Closing the window during a run lets the devices go; a rollback timer brings back any that were half-way.
        Closing += (_, _) =>
        {
            _closing = true;
            _timer.Stop();
            if (_run is { Done: false } run) _ = run.Stop().ContinueWith(_ => { });
        };
        Opened += (_, _) => _template.Focus();

        FillCredentials();
        Refresh();
    }

    private static TextBox Box(int rows, string tip)
    {
        var box = new TextBox
        {
            Classes = { "chrome" },
            AcceptsReturn = true,
            TextWrapping = TextWrapping.NoWrap,
            VerticalContentAlignment = VerticalAlignment.Top,
            FontFamily = new FontFamily(Platform.MonoFont),
            Height = rows * 17 + 12,
        };
        ScrollViewer.SetHorizontalScrollBarVisibility(box, ScrollBarVisibility.Auto);
        ToolTip.SetTip(box, tip);
        return box;
    }

    private static TextBlock Header(string text) => new()
    {
        Text = text,
        FontWeight = FontWeight.SemiBold,
        Foreground = new SolidColorBrush(ChromeTheme.Current.TextMuted),
        Margin = new Thickness(2, 6, 0, 0),
    };

    // ---- the parts the tests drive ----
    public TextBox TemplateBox => _template;
    public TextBox ValuesBox => _values;
    public TextBox CanaryBox => _canary;
    public TextBox AtOnceBox => _atOnce;
    public CheckBox SafeBox => _safe;
    public CheckBox SaveBox => _save;
    public ComboBox LoginBox => _login;
    public ComboBox EnableBox => _enable;
    public TableView Table => _table;
    public RolloutPlan? Plan => _plan;
    public RolloutRun? CurrentRun => _run;
    public RolloutResults? Results => _results;
    public string StatusText => _status.Text ?? "";
    public string View { get => _view.SelectedItem as string ?? ""; set => _view.SelectedItem = value; }
    public bool CanDryRun => _dry.IsEnabled;
    public bool CanApply => _apply.IsEnabled;
    public Task<bool> MakePlanNow() => MakePlan();
    public Task<bool> StartNow(bool dryRun) => StartRun(dryRun);
    public Task StopNow() => Stop();

    private bool Running => _run is { Done: false };

    private void SetStatus(string text, string level = "Info")
    {
        var t = ChromeTheme.Current;
        _status.Text = text;
        _status.Foreground = new SolidColorBrush(level switch { "Warning" => t.Warning, "Danger" => t.Danger, "Success" => t.Success, _ => t.TextMuted });
        ToolTip.SetTip(_status, text);
    }

    /// <summary>Which steps are possible now: each needs the one before it, still current.</summary>
    private void Refresh()
    {
        bool busy = Running || _making;
        bool valid = _plan is { CanBeApplied: true };
        _planButton.IsEnabled = !busy;
        _dry.IsEnabled = !busy && valid;
        _apply.IsEnabled = !busy && valid && _plan!.DryRunPassed;
        _stop.IsEnabled = Running;
        foreach (var c in new Control[] { _template, _values, _loadCsv, _loadTemplate, _login, _enable, _atOnce, _canary, _minutes, _safe, _verify, _save }) c.IsEnabled = !busy;
        _csv.IsEnabled = !busy && _table.Table.Rows.Count > 0;
        _log.IsEnabled = _results is { LogPaths.Count: > 0 };
        _audit.IsEnabled = File.Exists(RolloutRunner.AuditPath);
    }

    /// <summary>A change to the template or the table throws the plan away: it has to be made, and dry-run, again.</summary>
    private void Invalidate()
    {
        if (Running || _making) return;
        if (_plan != null)
        {
            _plan = null;
            SetStatus("The template or the table changed: make the plan again.", "Warning");
        }
        Refresh();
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

    private void ShowView()
    {
        string view = View;
        _table.Table = view switch
        {
            "Plan lines" => _plan?.LinesTable ?? new ResultTable(),
            "Results" => _results?.Rows ?? new ResultTable(),
            "Devices" => _results?.Hosts ?? new ResultTable(),
            _ => _plan?.PlanTable ?? new ResultTable(),
        };
        Refresh();
    }

    private async Task<bool> MakePlan()
    {
        if (Running || _making) return false;
        _making = true;
        Refresh();
        SetStatus("Making the plan...");
        try
        {
            _plan = await RolloutRunner.MakePlan(_template.Text ?? "", _values.Text ?? "", _store());
        }
        catch (Exception ex)
        {
            _plan = null;
            SetStatus(PowerShellHost.Message(ex), "Danger");
            return false;
        }
        finally
        {
            _making = false;
            Refresh();
        }
        _results = null;
        if (View == "Plan") ShowView(); else View = "Plan";
        SetStatus(_plan.Summary, !_plan.CanBeApplied ? "Danger" : _plan.Warned > 0 ? "Warning" : "Info");
        Refresh();
        return true;
    }

    private RolloutOptions? ReadOptions()
    {
        int Read(TextBox box, string label, int min, int max)
        {
            if (!int.TryParse((box.Text ?? "").Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out int n) || n < min || n > max)
                throw new FormatException(label + ": a number from " + min + " to " + max + ".");
            return n;
        }
        try
        {
            return new RolloutOptions(
                _login.SelectedIndex > 0 ? _login.SelectedItem as string ?? "" : "",
                _enable.SelectedIndex > 0 ? _enable.SelectedItem as string ?? "" : "",
                Read(_atOnce, "Devices at once", 1, 64),
                Read(_canary, "Canary devices", 0, 64),
                Read(_minutes, "Rollback after", 2, 60),
                _safe.IsChecked == true, _verify.IsChecked == true, _save.IsChecked == true);
        }
        catch (FormatException ex)
        {
            SetStatus(ex.Message, "Warning");
            return null;
        }
    }

    private async Task<bool> StartRun(bool dryRun)
    {
        var plan = _plan;
        if (plan == null || !plan.CanBeApplied) { SetStatus("Make a plan without problems first.", "Warning"); return false; }
        if (Running) return false;
        if (!dryRun && !plan.DryRunPassed) { SetStatus("Nothing is applied before a dry run of this exact plan: run the dry run first.", "Warning"); return false; }
        var o = ReadOptions();
        if (o == null) return false;

        if (!dryRun)
        {
            string question = RolloutRunner.ApplyQuestion(plan, o);
            bool go = Confirm != null ? Confirm(question) : await Ask.Show(this, "Apply the rollout?", question, null, "Cancel", "Apply") == 1;
            if (!go) return false;
        }

        try
        {
            _run = await RolloutRunner.Start(plan, dryRun, _store(), o);
        }
        catch (Exception ex)
        {
            SetStatus(PowerShellHost.Message(ex), "Danger");
            return false;
        }
        _results = null;
        SetStatus((dryRun ? "Reading" : "Changing") + " devices... 0 of " + plan.Items.Count + " done");
        Refresh();
        _timer.Start();
        return true;
    }

    private async Task Poll()
    {
        var run = _run;
        if (run == null || _polling || run.Done) return;
        _polling = true;
        try
        {
            await run.Poll();
            if (run.Done) await Finish(run);
            else if (!_closing) SetStatus(run.Progress);
        }
        catch (Exception ex)
        {
            _timer.Stop();
            SetStatus(PowerShellHost.Message(ex), "Danger");
            Refresh();
        }
        finally { _polling = false; }
    }

    private async Task Stop()
    {
        var run = _run;
        if (run == null || run.Done) return;
        _timer.Stop();
        try
        {
            await run.Stop();
            // A device in the middle of its change is let go; the rollout ends once it is.
            if (!run.Done) { _timer.Start(); SetStatus("Stopping: the devices that were started are being let go...", "Warning"); return; }
            await Finish(run);
        }
        catch (Exception ex) { SetStatus(PowerShellHost.Message(ex), "Danger"); Refresh(); }
    }

    private async Task Finish(RolloutRun run)
    {
        _timer.Stop();
        if (_closing) return;
        RolloutResults r;
        try { r = await run.Results(); }
        catch (Exception ex)
        {
            SetStatus("The results could not be read: " + PowerShellHost.Message(ex), "Danger");
            Refresh();
            return;
        }
        _results = r;
        var (text, level) = r.Summary;
        SetStatus(text, level);
        string view = r.Ok != r.Total ? "Devices" : "Results";
        if (View == view) ShowView(); else View = view;
        Refresh();
    }

    /// <summary>Wait for the run to end (for the tests).</summary>
    public bool Finished => _run is { Done: true } && _results != null;

    private async Task Load(TextBox box, string title, string[] patterns)
    {
        var files = await StorageProvider.OpenFilePickerAsync(new FilePickerOpenOptions
        {
            Title = title,
            AllowMultiple = false,
            FileTypeFilter = new[] { new FilePickerFileType("Text") { Patterns = patterns }, FilePickerFileTypes.All },
        });
        string? path = files.Count > 0 ? files[0].TryGetLocalPath() : null;
        if (path == null) return;
        try { box.Text = await File.ReadAllTextAsync(path, System.Text.Encoding.UTF8); }
        catch (Exception ex) { SetStatus("The file could not be read: " + ex.Message, "Danger"); }
    }

    private async Task SaveCsv()
    {
        if (_table.Table.Rows.Count == 0) return;
        var file = await StorageProvider.SaveFilePickerAsync(new FilePickerSaveOptions
        {
            Title = "Save the table",
            SuggestedFileName = "rollout-" + DateTime.Now.ToString("yyyyMMdd-HHmm", CultureInfo.InvariantCulture) + ".csv",
            DefaultExtension = "csv",
            FileTypeChoices = new[] { new FilePickerFileType("CSV file") { Patterns = new[] { "*.csv" } } },
            ShowOverwritePrompt = true,
        });
        string? path = file?.TryGetLocalPath();
        if (path == null) return;
        try
        {
            _table.Table.SaveCsv(path);
            SetStatus("Saved " + path);
        }
        catch (Exception ex) { SetStatus("The file could not be saved: " + ex.Message, "Danger"); }
    }
}
