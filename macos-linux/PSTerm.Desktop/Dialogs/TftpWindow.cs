// PSTerm for macOS and Linux - TftpWindow.cs
// The window of the built-in TFTP server (src/Ui/TftpUi.ps1): read-only, one folder, one address, never
// started except by the Start button, and stopped when this window (or PSTerm) is closed. The server is
// src/Core/Tftp, the same files the Windows build runs.

using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Primitives;
using Avalonia.Input;
using Avalonia.Input.Platform;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.Platform.Storage;
using Avalonia.Threading;
using PSTerm.Desktop.Chrome;
using PSTerm.Desktop.Sessions;
using PSTerm.Tftp;

namespace PSTerm.Desktop.Dialogs;

public sealed class TftpWindow : Window
{
    private const string Columns = "70,130,22*,110,34*";

    private sealed record Row(Control Line, TextBlock Sent, TextBlock Status);

    // What was last used, for as long as PSTerm runs.
    private static string _lastFolder = "", _lastAddress = "", _lastMinutes = TftpServer.DefaultIdleMinutes.ToString(CultureInfo.InvariantCulture);
    private static int _lastKind;

    private readonly TextBox _folder = Kit.Text(null, "The folder with the files to send, for example the firmware image. Devices can read the files in it (and in its subfolders) and nothing else; nothing can be written.");
    private readonly ComboBox _listen = new() { HorizontalAlignment = HorizontalAlignment.Stretch, VerticalContentAlignment = VerticalAlignment.Center };
    private readonly ComboBox _idle = Editable(new[] { "5", "15", "30", "60", "240" });
    private readonly ComboBox _file = Editable(Array.Empty<string>());
    private readonly ComboBox _kind = new() { ItemsSource = TftpCommands.Kinds(), HorizontalAlignment = HorizontalAlignment.Stretch, VerticalContentAlignment = VerticalAlignment.Center };
    private readonly TextBox _command = new()
    {
        IsReadOnly = true,
        AcceptsReturn = true,
        TextWrapping = TextWrapping.Wrap,
        FontFamily = new FontFamily(Platform.MonoFont),
        VerticalContentAlignment = VerticalAlignment.Top,
        Height = 110,
        Padding = new Thickness(8, 6),
        Classes = { "chrome" },
    };
    private readonly Button _browse = Kit.Button("Browse...", "Choose the folder with the files to send.");
    private readonly Button _refresh = Kit.Button("Refresh", "Read this computer's addresses again.");
    private readonly Button _copy = Kit.Button("Copy", "Copy the line to the clipboard.");
    private readonly Button _start = Kit.Button("Start", "Start or stop the server.", 100);
    private readonly TextBlock _status = Kit.Muted("Stopped. The server runs only after Start, and stops when this window is closed.");
    private readonly ListBox _list = new();
    private readonly Dictionary<int, Row> _rows = new();
    private readonly DispatcherTimer _timer = new() { Interval = TimeSpan.FromMilliseconds(300) };
    private readonly string _extra;
    private readonly int _port;
    private List<TftpAddress?> _addresses = new();
    private List<string> _addressTexts = new();
    private List<string> _files = new();
    private TftpServer? _server;
    private bool _closeAgreed;

    /// <param name="address">For the tests, as are folder and port: an address also put in the list.</param>
    public TftpWindow(string? folder = null, string? address = null, int port = TftpServer.DefaultPort)
    {
        _extra = address ?? "";
        _port = port;
        Kit.Style(this, "TFTP server", 780, 690);
        MinWidth = 640;
        MinHeight = 580;

        _folder.Text = folder ?? _lastFolder;
        _idle.Text = _lastMinutes;
        _kind.SelectedIndex = _lastKind;
        ToolTip.SetTip(_listen, "The address of this computer the device can reach: the one of the adapter cabled to it or to its network.");
        ToolTip.SetTip(_idle, "Minutes without a request after which the server stops by itself (1 to 1440). A running transfer is never cut off.");
        ToolTip.SetTip(_file, "The file the device is to fetch: its name goes into the line below. A file in a subfolder can be typed as sub/name.");
        ToolTip.SetTip(_kind, "The kind of device, for the line to type there.");
        ToolTip.SetTip(_command, "Type this on the device (in its console or SSH session), then watch the transfer below.");
        _folder.Height = _listen.Height = _idle.Height = _file.Height = _kind.Height = ChromeTheme.RowHeight;
        _listen.MinHeight = _idle.MinHeight = _file.MinHeight = _kind.MinHeight = ChromeTheme.RowHeight;
        _copy.VerticalAlignment = VerticalAlignment.Top;

        var fields = Kit.Fields(120, ("Folder", WithButton(_folder, _browse)), ("Listen on", WithButton(_listen, _refresh)),
            ("Stop after (min)", _idle), ("File", _file), ("Device", _kind), ("On the device", WithButton(_command, _copy)));
        Avalonia.Automation.AutomationProperties.SetName(_command, "On the device");
        _status.Margin = new Thickness(0, 8, 0, 8);
        _status.MinHeight = 34;

        var header = new Grid { ColumnDefinitions = new ColumnDefinitions(Columns), Margin = new Thickness(13, 4) };
        string[] titles = { "Time", "Device", "File", "Sent", "Status" };
        for (int i = 0; i < titles.Length; i++) header.Children.Add(Cell(titles[i], i, muted: true));

        var t = ChromeTheme.Current;
        _list.Background = new SolidColorBrush(t.Surface);
        _list.BorderBrush = new SolidColorBrush(t.Border);
        _list.BorderThickness = new Thickness(1);
        ScrollViewer.SetHorizontalScrollBarVisibility(_list, ScrollBarVisibility.Disabled);
        Avalonia.Automation.AutomationProperties.SetName(_list, "Transfers");

        var note = Kit.Muted("TFTP has no passwords: anyone who reaches this address can read the files in the folder while the server runs. " +
            (Platform.IsMac ? "If macOS asks, allow incoming connections; a device that times out with nothing listed here is being blocked."
                            : "If a firewall is on (ufw, firewalld), it has to let UDP from the device's network in; a device that times out with nothing listed here is being blocked."));
        note.Margin = new Thickness(0, 8, 0, 0);
        var footer = Kit.Footer(this, _start);

        var body = new DockPanel { Margin = new Thickness(16) };
        DockPanel.SetDock(fields, Dock.Top);
        DockPanel.SetDock(_status, Dock.Top);
        DockPanel.SetDock(header, Dock.Top);
        DockPanel.SetDock(footer, Dock.Bottom);
        DockPanel.SetDock(note, Dock.Bottom);
        body.Children.Add(fields);
        body.Children.Add(_status);
        body.Children.Add(header);
        body.Children.Add(footer);
        body.Children.Add(note);
        body.Children.Add(_list);
        Content = body;

        _browse.Click += async (_, _) =>
        {
            var start = Directory.Exists(_folder.Text) ? await StorageProvider.TryGetFolderFromPathAsync(_folder.Text!) : null;
            var picked = await StorageProvider.OpenFolderPickerAsync(new FolderPickerOpenOptions
            {
                Title = "Folder with the files the device may fetch",
                AllowMultiple = false,
                SuggestedStartLocation = start,
            });
            string? path = picked.Count > 0 ? picked[0].TryGetLocalPath() : null;
            if (path != null) { _folder.Text = path; ReadFiles(); ShowCommand(); }
        };
        // Read when the box is left or Enter is pressed, not on every letter: a half-typed share takes long to fail.
        _folder.LostFocus += (_, _) => { ReadFiles(); ShowCommand(); };
        _folder.KeyDown += (_, e) => { if (e.Key == Key.Enter) { e.Handled = true; ReadFiles(); ShowCommand(); } };
        _refresh.Click += (_, _) => { ReadAddresses(); ShowCommand(); };
        _listen.SelectionChanged += (_, _) => ShowCommand();
        _kind.SelectionChanged += (_, _) => ShowCommand();
        _file.PropertyChanged += (_, e) => { if (e.Property == ComboBox.TextProperty || e.Property == SelectingItemsControl.SelectedItemProperty) ShowCommand(); };
        _idle.PropertyChanged += (_, e) => { if (e.Property == ComboBox.TextProperty && _server != null) _server.IdleTimeout = TimeSpan.FromMinutes(Minutes()); };
        _copy.Click += async (_, _) =>
        {
            var cb = Clipboard;
            if (cb != null) await cb.SetTextAsync(_command.Text ?? "");
        };
        _start.Click += (_, _) => StartOrStop();
        _timer.Tick += (_, _) => Tick();

        ReadAddresses(_extra.Length > 0 ? _extra : _lastAddress);
        ReadFiles();
        ShowCommand();
        // A file copied into the folder, or a cable plugged in, shows when the window is come back to.
        Activated += (_, _) => { ReadFiles(); if (_server == null) ReadAddresses(); ShowCommand(); };
        Opened += (_, _) => _timer.Start();
        Closing += async (_, e) =>
        {
            // Quitting PSTerm asks in the main window; this is closing the server's own window.
            if (_closeAgreed || e.CloseReason != WindowCloseReason.WindowClosing || ActiveTransfers == 0) return;
            e.Cancel = true;
            int answer = await Ask.Show(this, "TFTP server", "A file is being sent. Closing this window stops the server and the transfer.", null, "Keep open", "Stop");
            if (answer != 1) return;
            _closeAgreed = true;
            Close();
        };
        Closed += (_, _) =>
        {
            _timer.Stop();
            _server?.Dispose();
            _server = null;
            _lastFolder = (_folder.Text ?? "").Trim();
            _lastAddress = Chosen?.Address ?? "";
            _lastMinutes = Minutes().ToString(CultureInfo.InvariantCulture);
            _lastKind = _kind.SelectedIndex;
        };
    }

    /// <summary>Files being sent at this moment (PSTerm asks before quitting).</summary>
    public int ActiveTransfers => _server?.ActiveCount ?? 0;

    // ---- for the tests ----
    public TftpServer? Server => _server;
    public string CommandText => _command.Text ?? "";
    public string StatusText => _status.Text ?? "";
    public int Rows => _rows.Count;
    public ComboBox FileBox => _file;
    public ComboBox DeviceBox => _kind;
    public Button StartButton => _start;

    private static ComboBox Editable(string[] items)
    {
        var box = new ComboBox { IsEditable = true, ItemsSource = items, VerticalContentAlignment = VerticalAlignment.Center, HorizontalAlignment = HorizontalAlignment.Stretch };
        // The theme's own minimum is taller than the other fields.
        box.Styles.Add(new Avalonia.Styling.Style(x => Avalonia.Styling.Selectors.OfType<TextBox>(Avalonia.Styling.Selectors.Template(Avalonia.Styling.Selectors.OfType<ComboBox>(x))))
        {
            Setters = { new Avalonia.Styling.Setter(MinHeightProperty, 0.0), new Avalonia.Styling.Setter(TextBox.VerticalContentAlignmentProperty, VerticalAlignment.Center), new Avalonia.Styling.Setter(PaddingProperty, new Thickness(8, 0)) },
        });
        return box;
    }

    private static Control WithButton(Control field, Button button)
    {
        var row = new DockPanel();
        DockPanel.SetDock(button, Dock.Right);
        button.Margin = new Thickness(6, 0, 0, 0);
        row.Children.Add(button);
        row.Children.Add(field);
        return row;
    }

    private static TextBlock Cell(string text, int column, bool muted = false)
    {
        var cell = new TextBlock { Text = text, TextTrimming = TextTrimming.CharacterEllipsis, VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 0, 8, 0) };
        if (muted) cell.Foreground = new SolidColorBrush(ChromeTheme.Current.TextMuted);
        Grid.SetColumn(cell, column);
        return cell;
    }

    private TftpAddress? Chosen => _listen.SelectedIndex >= 0 && _listen.SelectedIndex < _addresses.Count ? _addresses[_listen.SelectedIndex] : null;

    private void ReadAddresses(string? wanted = null)
    {
        wanted ??= Chosen?.Address ?? _lastAddress;
        var found = TftpServer.LocalAddresses().ToList();
        var addresses = found.Cast<TftpAddress?>().ToList();
        var texts = found.Select(a => a.Address + "   " + a.Adapter).ToList();
        // For the tests: an address the list would not have (the loopback one).
        if (_extra.Length > 0 && found.All(a => a.Address != _extra))
        {
            addresses.Insert(0, null);
            texts.Insert(0, _extra + "   this computer only");
        }
        if (texts.SequenceEqual(_addressTexts)) return;
        _addresses = addresses;
        _addressTexts = texts;
        _listen.ItemsSource = texts;
        int pick = texts.FindIndex(x => x.StartsWith(wanted + " ", StringComparison.Ordinal));
        _listen.SelectedIndex = texts.Count == 0 ? -1 : Math.Max(0, pick);
    }

    private string ChosenAddress => _listen.SelectedIndex >= 0 && _listen.SelectedIndex < _addressTexts.Count ? _addressTexts[_listen.SelectedIndex].Split(' ')[0] : "";

    private void ReadFiles()
    {
        var names = TftpPaths.Files((_folder.Text ?? "").Trim()).ToList();
        if (names.SequenceEqual(_files)) return;
        string was = _file.Text ?? "";
        _files = names;
        _file.ItemsSource = names;
        // A name in a folder below is typed, never listed: it stays.
        if (was.Contains('/') || was.Contains('\\')) _file.Text = was;
        else if (names.Contains(was)) _file.SelectedItem = was;
        else if (names.Count == 1) _file.SelectedIndex = 0;
        else _file.Text = "";
    }

    private void ShowCommand() =>
        _command.Text = TftpCommands.Build(_kind.SelectedIndex, ChosenAddress, Chosen?.Mask ?? "", (_file.Text ?? "").Trim());

    private int Minutes() =>
        int.TryParse((_idle.Text ?? "").Trim(), out int m) && m >= 1 && m <= 1440 ? m : TftpServer.DefaultIdleMinutes;

    private void SetStatus(string text, bool warning = false)
    {
        _status.Text = text;
        _status.Foreground = new SolidColorBrush(warning ? ChromeTheme.Current.Warning : ChromeTheme.Current.TextMuted);
    }

    private void SetRunning(bool running)
    {
        _start.Content = running ? "Stop" : "Start";
        _folder.IsEnabled = _browse.IsEnabled = _listen.IsEnabled = _refresh.IsEnabled = !running;
    }

    private void StartOrStop()
    {
        if (_server != null)
        {
            _server.Stop();
            Tick();
            return;
        }
        TftpServer server;
        try
        {
            if (ChosenAddress.Length == 0) throw new InvalidOperationException("No network address to listen on. Connect the cable, give the adapter an address, then press Refresh.");
            server = new TftpServer((_folder.Text ?? "").Trim(), ChosenAddress, _port) { IdleTimeout = TimeSpan.FromMinutes(Minutes()) };
            server.Start();
        }
        catch (Exception ex) { SetStatus(ex.Message, warning: true); return; }
        _server = server;
        _rows.Clear();
        _list.Items.Clear();
        SetRunning(true);
        ReadFiles();
        Tick();
    }

    /// <summary>Show the transfers, how long the server still runs, and why it stopped.</summary>
    internal void Tick()
    {
        if (_server is not { } server) return;
        bool running = server.Running;
        ShowTransfers(server.Snapshot());
        if (running)
        {
            int left = server.SecondsUntilIdleStop, active = server.ActiveCount;
            string rest = active > 0 ? active + (active == 1 ? " transfer running." : " transfers running.") : left >= 0 ? "Stops in " + left / 60 + ":" + (left % 60).ToString("00") + " without a request." : "";
            SetStatus("Listening on " + server.Address + ", UDP port " + server.Port + ". " + rest);
        }
        else
        {
            SetStatus(server.StopReason, warning: server.StopReason != "Stopped.");
            SetRunning(false);
            server.Dispose();
            _server = null;
        }
    }

    private void ShowTransfers(TftpTransfer[] entries)
    {
        var warning = new SolidColorBrush(ChromeTheme.Current.Warning);
        var normal = new SolidColorBrush(ChromeTheme.Current.Text);
        foreach (var entry in entries)
        {
            string sent = entry.State == TftpState.Refused || entry.Total < 0 ? ""
                : entry.State == TftpState.Done ? Transfers.FormatBytes(entry.Bytes)
                : (entry.Total > 0 ? 100 * Math.Min(entry.Bytes, entry.Total) / entry.Total : 0) + "% of " + Transfers.FormatBytes(entry.Total);
            string status = entry.Message + (entry.Repeated > 0 ? "  (" + entry.Repeated + (entry.Repeated == 1 ? " packet repeated)" : " packets repeated)") : "");
            if (!_rows.TryGetValue(entry.Id, out var row))
            {
                var line = new Grid { ColumnDefinitions = new ColumnDefinitions(Columns) };
                line.Children.Add(Cell(entry.Time.ToString("HH:mm:ss"), 0));
                line.Children.Add(Cell(entry.Client, 1));
                line.Children.Add(Cell(entry.FileName, 2));
                var sentCell = Cell("", 3);
                var statusCell = Cell("", 4);
                statusCell.TextWrapping = TextWrapping.Wrap;
                line.Children.Add(sentCell);
                line.Children.Add(statusCell);
                row = new Row(line, sentCell, statusCell);
                _rows[entry.Id] = row;
                _list.Items.Insert(0, line);    // newest first
            }
            row.Sent.Text = sent;
            if (row.Status.Text == status) continue;
            row.Status.Text = status;
            row.Status.Foreground = entry.State is TftpState.Failed or TftpState.Refused ? warning : normal;
            Avalonia.Automation.AutomationProperties.SetName(row.Line, entry.Client + ", " + entry.FileName + ", " + status);
        }
        // The server keeps only so many.
        foreach (int id in _rows.Keys.Except(entries.Select(x => x.Id)).ToList())
        {
            _list.Items.Remove(_rows[id].Line);
            _rows.Remove(id);
        }
    }
}
