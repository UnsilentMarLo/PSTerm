// PSTerm for macOS and Linux - SettingsWindow.cs
// Everything that applies to PSTerm as a whole, on the four pages of the Windows build (src/Ui/Tools.ps1,
// Show-PSTermSettings): General, Terminal, Window and Keys. Nothing changes until Save; then the window
// applies it all at once (MainWindow.ApplySettings).

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Primitives;
using Avalonia.Input;
using Avalonia.Interactivity;
using Avalonia.Layout;
using Avalonia.Media;
using PSTerm.Desktop.Chrome;
using PSTerm.Desktop.Profiles;
using PSTerm.Desktop.Sessions;
using PSTerm.Desktop.Terminal;
using Avalonia.Platform.Storage;

namespace PSTerm.Desktop.Dialogs;

public sealed class SettingsWindow : Window
{
    private readonly MacSettings _settings;
    /// <summary>The settings as this window showed them.</summary>
    private readonly string _opened;
    private readonly IReadOnlyList<(KeyGesture Gesture, string Label)> _fixedKeys;

    // ---- a form: label and field ----------------------------------------------------

    private sealed class Form
    {
        public readonly Grid Grid = new() { ColumnDefinitions = new ColumnDefinitions("170,*"), RowSpacing = 6 };
    }

    private static T Field<T>(Form form, string label, T control, string? tip = null) where T : Control
    {
        int row = form.Grid.RowDefinitions.Count;
        form.Grid.RowDefinitions.Add(new RowDefinition(GridLength.Auto));
        var text = new TextBlock { Text = label, VerticalAlignment = VerticalAlignment.Center, Opacity = 0.8, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 0, 8, 0) };
        Grid.SetRow(text, row); Grid.SetRow(control, row); Grid.SetColumn(control, 1);
        form.Grid.Children.Add(text); form.Grid.Children.Add(control);
        if (tip != null) { ToolTip.SetTip(control, tip); ToolTip.SetTip(text, tip); }
        Kit.NameAfter(control, label);
        return control;
    }

    private static void Heading(Form form, string text)
    {
        int row = form.Grid.RowDefinitions.Count;
        form.Grid.RowDefinitions.Add(new RowDefinition(GridLength.Auto));
        var label = new TextBlock { Text = text, FontWeight = FontWeight.Bold, Margin = new Thickness(0, 12, 0, 2) };
        Grid.SetRow(label, row); Grid.SetColumnSpan(label, 2);
        form.Grid.Children.Add(label);
    }

    private static TextBlock Note(string text) => new()
    {
        Text = text, TextWrapping = TextWrapping.Wrap, FontSize = 11.5, Margin = new Thickness(0, 6, 0, 0),
        Foreground = new SolidColorBrush(ChromeTheme.Current.TextMuted),
    };

    private static ComboBox Pick(IEnumerable<string> items, string value, bool editable = false)
    {
        var box = new ComboBox { ItemsSource = items.ToList(), HorizontalAlignment = HorizontalAlignment.Stretch, IsEditable = editable };
        if (items.Contains(value)) box.SelectedItem = value;
        else if (editable) box.Text = value;
        else box.SelectedIndex = 0;
        return box;
    }

    private static string Value(ComboBox box) => box.IsEditable && box.Text is { Length: > 0 } t ? t.Trim() : box.SelectedItem as string ?? "";

    // ---- General ---------------------------------------------------------------------

    private readonly TextBox _user = new();
    private readonly CheckBox _detect = new() { Content = "Offer serial ports as soon as they are plugged in" };
    private readonly ComboBox _baud;
    private readonly TextBox _dns = new() { PlaceholderText = "Empty: the system's DNS search list" };
    private readonly TextBox _profileFolder = new() { PlaceholderText = "Empty: Profiles in the PSTerm folder" };

    /// <summary>The profile folder as typed ("" = the default one). The main window moves to it after Save.</summary>
    public string ProfileFolderText => (_profileFolder.Text ?? "").Trim();
    public TextBox ProfileFolderBox => _profileFolder;
    /// <summary>What the master password window did, for the status bar.</summary>
    public string MasterPasswordDone { get; private set; } = "";
    private readonly CheckBox _reopen = new() { Content = "Open the sessions again that were open when PSTerm closed" };
    private readonly CheckBox _updates = new() { Content = "Check for updates once a day" };

    // ---- Terminal --------------------------------------------------------------------

    private readonly CheckBox _highlight = new() { Content = "Highlight keywords (down, errors, warnings, ...)" };
    private readonly CheckBox _paste = new() { Content = "Ask before pasting several lines" };
    private readonly ComboBox _pace;
    private static readonly string[] Blocks = { "Line by line", "5 lines at a time", "10 lines at a time", "20 lines at a time", "50 lines at a time" };
    private static readonly int[] BlockLines = { 1, 5, 10, 20, 50 };
    private readonly ComboBox _paceLines;
    private static readonly (string Key, string Text)[] Clicks =
    {
        ("Menu", "Show a menu"),
        ("CopyOrPaste", "Copy the selection, or paste"),
        ("CopyAndPaste", "Copy the selection and paste it in"),
        ("Paste", "Paste"),
    };
    private readonly ComboBox _rightClick;
    private readonly CheckBox _copySelect = new() { Content = "Copy text as soon as it is selected" };
    private readonly CheckBox _keepReadable = new() { Content = "Keep text readable on the background" };
    private readonly CheckBox _announce = new() { Content = "Announce new output to screen readers" };
    private readonly ComboBox _fontSize;
    private readonly ComboBox _columns;
    private readonly CheckBox _meta = new() { Content = "Use " + Platform.AltKeyName + " as Meta key" };
    private readonly ComboBox _scheme;
    private readonly Dictionary<string, TextBox> _colours = new();
    private readonly Border _terminalPreview = new() { Padding = new Thickness(10, 6), CornerRadius = new CornerRadius(3), BorderThickness = new Thickness(1) };

    // ---- Window ----------------------------------------------------------------------

    private readonly ComboBox _theme;
    private readonly Dictionary<string, Dictionary<string, string>> _own = new()
    {
        ["Dark"] = new(), ["Light"] = new(),
    };
    private static readonly (string Part, string Label, string Tip)[] WindowParts =
    {
        ("Background", "Background", "Behind the panels. Empty: PSTerm's own."),
        ("Surface", "Panels", "The connection list, the toolbar and the dialogs. Fields and borders are shaded from this."),
        ("Text", "Text", "The text of the window. Pick one that stands out against the panel color."),
        ("Accent", "Highlight", "The toolbar icons, selections, the active tab and other marks."),
    };
    private readonly ContentControl _windowPreview = new();
    private bool _loading;

    // ---- Keys ------------------------------------------------------------------------

    private readonly Dictionary<string, TextBox> _keyBoxes = new();
    private readonly Dictionary<string, TextBox> _snippetBoxes = new();
    private readonly Dictionary<TextBox, string> _keyLabels = new();

    // ---- pages -----------------------------------------------------------------------

    private static readonly string[] PageNames = { "General", "Terminal", "Window", "Keys" };
    private readonly List<Control> _pages = new();
    private readonly List<ToggleButton> _pageButtons = new();
    private readonly ContentControl _pageHost = new();
    private readonly Button _reset = new() { Classes = { "chrome" }, MinWidth = 120 };
    private readonly TextBlock _error = new() { TextWrapping = TextWrapping.Wrap, IsVisible = false, Margin = new Thickness(14, 6, 14, 0) };
    private int _page;

    /// <summary>True when Save was pressed and the settings were written.</summary>
    public bool Saved { get; private set; }
    public string Page => PageNames[_page];
    public string Problem => _error.IsVisible ? _error.Text ?? "" : "";

    public SettingsWindow(MacSettings settings, IReadOnlyList<(KeyGesture Gesture, string Label)> fixedKeys, string page = "General")
    {
        _settings = settings;
        _opened = settings.ToJson();
        _fixedKeys = fixedKeys;
        var t = ChromeTheme.Current;
        Title = "Settings";
        Width = 660;
        Height = 600;
        MinWidth = 560;
        MinHeight = 420;
        WindowStartupLocation = WindowStartupLocation.CenterOwner;
        Background = new SolidColorBrush(t.Background);
        Foreground = new SolidColorBrush(t.Text);
        FontSize = ChromeTheme.UiFontSize;
        _error.Foreground = new SolidColorBrush(t.Danger);
        _terminalPreview.BorderBrush = new SolidColorBrush(t.Border);

        // ---- General ----
        var general = new Form();
        _user.Text = settings.DefaultSshUser;
        Field(general, "Default SSH user", _user, "Used when neither the connection nor its folder names an SSH user. Empty: your ~/.ssh/config, else your user name on this computer.");
        _detect.IsChecked = settings.DetectSerialPorts;
        Field(general, "", _detect, "Shows each serial adapter under Detected serial ports as soon as it is plugged in, so a console cable can be opened with a double-click. Nothing is saved.");
        _baud = Pick(new[] { "1200", "2400", "4800", "9600", "19200", "38400", "57600", "115200" }, settings.DetectedPortBaud.ToString(), editable: true);
        Field(general, "Detected port speed", _baud, "The baud rate used when a detected port is opened. Cisco consoles use 9600.");
        _dns.Text = settings.DnsDomain;
        Field(general, "DNS domain", _dns, "Added to short host names (sw1 becomes sw1.corp.example) when connecting and when names are looked up, for connections and folders that set no domain of their own.");
        _reopen.IsChecked = settings.ReopenSessions;
        Field(general, "", _reopen, "PSTerm remembers which saved connections were open when you quit, and connects them again at the next start. Passwords are not kept with them.");
        _updates.IsChecked = settings.CheckForUpdates;
        Field(general, "", _updates, "Asks GitHub once a day, in the background, whether there is a newer PSTerm, and then shows an Update button beside Menu. Nothing but the request itself is sent. Check for updates in Menu asks at any time.");
        Heading(general, "Your files");
        _profileFolder.Text = DataPaths.ProfileFolderText;
        var browse = new Button { Content = "Browse...", Classes = { "chrome" }, Margin = new Thickness(6, 0, 0, 0) };
        ToolTip.SetTip(browse, "Pick a folder.");
        browse.Click += async (_, _) =>
        {
            var picked = await StorageProvider.OpenFolderPickerAsync(new FolderPickerOpenOptions { Title = "The folder for connections, credentials, settings and snippets", AllowMultiple = false });
            string? path = picked.Count > 0 ? picked[0].TryGetLocalPath() : null;
            if (path != null) _profileFolder.Text = path;
        };
        var show = new Button { Content = Platform.IsMac ? "Show in Finder" : "Open", Classes = { "chrome" }, Margin = new Thickness(6, 0, 0, 0) };
        show.Click += (_, _) => Platform.OpenFolder(DataPaths.ProfileFolder);
        var folderRow = new DockPanel();
        DockPanel.SetDock(show, Dock.Right);
        DockPanel.SetDock(browse, Dock.Right);
        folderRow.Children.Add(show);
        folderRow.Children.Add(browse);
        folderRow.Children.Add(_profileFolder);
        Avalonia.Automation.AutomationProperties.SetName(_profileFolder, "Profile folder");
        Field(general, "Profile folder", folderRow, "Where connections, settings, snippets and your highlight rules are kept: a folder on this computer, or one shared or synced with other computers (a PC's PSTerm folder works too). Empty: Profiles in " + DataPaths.Root + ". ~ and $HOME-style %VARIABLES% work. Takes effect when you press Save. Logs stay in the PSTerm folder.");
        var master = new Button { Classes = { "chrome" }, HorizontalAlignment = HorizontalAlignment.Left, MinWidth = 110 };
        var vaultNote = Note("");
        void ShowVault()
        {
            var state = Vault.State;
            master.Content = state switch { VaultState.None => "Set up...", VaultState.Locked => "Unlock...", _ => "Change..." };
            vaultNote.Text = state == VaultState.None
                ? "Saved passwords live in " + SecretStore.PlaceName + " and can only be read on this computer. To use them from a shared or synced profile folder on other computers (Windows PCs too), set a master password."
                : "Saved passwords are also kept in the profile folder, protected by your master password: another computer that uses this folder asks for it once.";
        }
        ShowVault();
        master.Click += async (_, _) => { MasterPasswordDone = await MasterPasswordWindow.Ask(this); ShowVault(); };
        Avalonia.Automation.AutomationProperties.SetName(master, "Master password");
        Field(general, "Master password", master, "Lets every computer that uses the same profile folder read the saved passwords. Applies at once, to the profile folder in use now.");
        var generalPage = PageOf(general.Grid, vaultNote, Note("Connections, folders and snippets are kept in the same files as on Windows, so a folder copied from a PC opens here."));

        // ---- Terminal ----
        var terminal = new Form();
        _highlight.IsChecked = settings.HighlightKeywords;
        Field(terminal, "", _highlight, "Paints words such as down, err-disabled, % Invalid input and non-zero error counters in color as they are drawn, in connections and folders that do not decide. The text itself is not changed. Your own rules go in Profiles/highlights.json.");
        _paste.IsChecked = settings.ConfirmMultiLinePaste;
        Field(terminal, "", _paste, "A pasted line break is an Enter, so every line runs at once. This gives you the chance to say no.");
        _pace = Pick(new[] { "Auto", "Off", "Serial", "All" }, settings.PacePaste);
        Field(terminal, "Paced paste", _pace, "Feed a pasted block to the device a few lines at a time, waiting for it to answer each time. Slower, but a console that drops characters gets every line. Auto: serial connections and sessions at a switch's or router's prompt. Serial: serial connections only.");
        _paceLines = Pick(Blocks, Blocks[Math.Max(0, Array.IndexOf(BlockLines, settings.PacePasteLines))]);
        Field(terminal, "Paste in blocks of", _paceLines, "How many lines go out together before PSTerm waits for the device. Line by line is the safest and slowest. Only used when paced paste is on.");
        Heading(terminal, "Mouse and text");
        _rightClick = Pick(Clicks.Select(c => c.Text), Clicks.FirstOrDefault(c => c.Key == settings.RightClick).Text ?? Clicks[0].Text);
        Field(terminal, "Right-click", _rightClick, "Show a menu: Copy, Paste, Select all and more. Copy the selection, or paste: as in Windows Terminal. Copy the selection and paste it in: as in PuTTY. Paste: always paste. Ctrl+click is a right-click on the Mac.");
        _copySelect.IsChecked = settings.CopyOnSelect;
        Field(terminal, "", _copySelect, "Puts the selected text on the clipboard when you let go of the mouse button.");
        _keepReadable.IsChecked = settings.KeepReadable;
        Field(terminal, "", _keepReadable, "A device can send text in a color that is almost the background, black on a dark terminal for example, so lines seem to be missing until you select them. With this on, such text is lightened or darkened until it can be read. Colors that already read well are not touched.");
        // Only where it does something (Terminal/TerminalView.cs).
        if (TerminalView.CanAnnounce)
        {
            _announce.IsChecked = settings.AnnounceOutput;
            Field(terminal, "", _announce, "For VoiceOver: new output of the terminal you are typing in is read out, at most once a second. Password prompts are never announced.");
        }
        _fontSize = Pick(new[] { "10", "11", "12", "13", "14", "15", "16", "18", "20", "24" }, settings.FontSize.ToString("0.#", System.Globalization.CultureInfo.InvariantCulture), editable: true);
        Field(terminal, "Font size", _fontSize, "The size of the terminal text. " + (Platform.IsMac ? "Cmd" : "Ctrl") + " with plus and minus changes it too.");
        _columns = Pick(new[] { "Fit the window", "80", "132", "160", "200", "250" }, settings.TerminalColumns == "Fit" ? "Fit the window" : settings.TerminalColumns, editable: true);
        Field(terminal, "Width (columns)", _columns, "How many columns devices are told the terminal has, for connections and folders that do not decide. Fit the window: as many as fit, changing with the window. A number keeps long lines (show running-config, wide tables) from wrapping; when it is wider than the window, Shift + wheel or a sideways swipe scrolls it.");
        _meta.IsChecked = settings.OptionIsMeta;
        Field(terminal, "", _meta, "Off: " + Platform.AltKeyName + " types characters such as @ [ ] { } | on German and French keyboards. On: it sends Escape and the key, as Emacs-style editing expects.");
        Heading(terminal, "Colors (unless a folder or connection sets its own)");
        _scheme = Pick(new[] { "(default)" }.Concat(Looks.SchemeNames), settings.TerminalScheme.Length > 0 ? settings.TerminalScheme : "(default)");
        Field(terminal, "Color scheme", _scheme, "For connections that pick none, and whose folders pick none. (default): the interface's, dark or light.");
        foreach (var (key, label, value) in new[] { ("Foreground", "Text color", settings.TerminalForeground), ("Background", "Background color", settings.TerminalBackground), ("Cursor", "Cursor color", settings.TerminalCursor) })
            _colours[key] = ColourField(terminal, label, value, "#RRGGBB. Empty: the scheme's.", UpdateTerminalPreview);
        Field(terminal, "Preview", _terminalPreview);
        _scheme.SelectionChanged += (_, _) => UpdateTerminalPreview();
        var terminalPage = PageOf(terminal.Grid);

        // ---- Window ----
        var window = new Form();
        _theme = Pick(new[] { "Dark", "Light" }, settings.Theme == "Light" ? "Light" : "Dark");
        Field(window, "Theme", _theme, "The theme PSTerm uses. Each has colors of its own, edited below.");
        foreach (var (mode, from) in new[] { ("Dark", settings.UiDark), ("Light", settings.UiLight) })
            foreach (var (k, v) in from) _own[mode][k] = v;
        foreach (var (part, label, tip) in WindowParts)
        {
            string key = part;
            var box = ColourField(window, label, Own(Mode, key), tip, () =>
            {
                if (_loading) return;
                _own[Mode][key] = _colours["ui" + key].Text ?? "";
                UpdateWindowPreview();
            });
            _colours["ui" + key] = box;
        }
        Field(window, "Preview", _windowPreview, "The main window with these colors.");
        _theme.SelectionChanged += (_, _) =>
        {
            _loading = true;
            try { foreach (var (part, _, _) in WindowParts) _colours["ui" + part].Text = Own(Mode, part); }
            finally { _loading = false; }
            UpdateWindowPreview();
        };
        var windowPage = PageOf(window.Grid);

        // ---- Keys ----
        var keys = new Form();
        Heading(keys, "Commands");
        foreach (var action in Shortcuts.Actions)
        {
            string text = Shortcuts.Format(Shortcuts.For(action.Id, settings.KeyBindings));
            var box = Field(keys, action.Label, KeyBox(text, action.Label),
                "Click here and press the keys for: " + action.Label + ". Delete or Backspace leaves it without a key." + (action.Default != null ? " Default: " + Shortcuts.Format(action.Default) + "." : ""));
            _keyBoxes[action.Id] = box;
        }
        Heading(keys, "Snippets");
        var snippets = Snippets.Load();
        if (snippets.Count == 0) Field(keys, "", Note("No snippets saved yet (Snippets > Manage snippets)."));
        foreach (var snippet in snippets)
        {
            string label = snippet.Name.Length > 30 ? snippet.Name.Substring(0, 28) + "..." : snippet.Name;
            var box = Field(keys, label, KeyBox(settings.SnippetKeys.TryGetValue(snippet.Id, out var k) ? k : "", snippet.Name),
                "Click here and press the keys that send '" + snippet.Name + "' to the current tab. It is sent at once, without the question; one with a command such as reload or erase is still asked about.");
            _snippetBoxes[snippet.Id] = box;
        }
        var keysPage = PageOf(Note("Click a box and press the keys; Delete or Backspace empties it. "
            + (Platform.IsMac ? "Keys with Cmd, Ctrl+Option, Ctrl+Shift" : "Keys with Ctrl+Shift, Ctrl+Alt, Super") + ", or F1 to F12 work everywhere. Plain Ctrl+letter keys belong to the device and are sent to it."), keys.Grid);

        _pages.AddRange(new[] { generalPage, terminalPage, windowPage, keysPage });

        // ---- around the pages ----
        var strip = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 2, Margin = new Thickness(14, 10, 14, 0) };
        for (int i = 0; i < PageNames.Length; i++)
        {
            int index = i;
            var b = new ToggleButton { Content = PageNames[i], Classes = { "chrome" }, Padding = new Thickness(12, 4) };
            b.Click += (_, _) => { _error.IsVisible = false; ShowPage(index); };
            _pageButtons.Add(b);
            strip.Children.Add(b);
        }
        var cancel = new Button { Content = "Cancel", IsCancel = true, Classes = { "chrome" }, MinWidth = 96 };
        cancel.Click += (_, _) => Close();
        var save = new Button { Content = "Save", IsDefault = true, Classes = { "chrome" }, MinWidth = 96 };
        save.Click += (_, _) => Save();
        _reset.Click += (_, _) => Reset();
        var buttons = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6, HorizontalAlignment = HorizontalAlignment.Right, Children = { cancel, save } };
        var bottom = new DockPanel { Margin = new Thickness(14, 8, 14, 14) };
        DockPanel.SetDock(buttons, Dock.Right);
        bottom.Children.Add(buttons);
        bottom.Children.Add(new StackPanel { Orientation = Orientation.Horizontal, Children = { _reset } });

        var root = new DockPanel();
        DockPanel.SetDock(strip, Dock.Top);
        DockPanel.SetDock(bottom, Dock.Bottom);
        DockPanel.SetDock(_error, Dock.Bottom);
        root.Children.Add(strip);
        root.Children.Add(bottom);
        root.Children.Add(_error);
        root.Children.Add(new Border { BorderBrush = new SolidColorBrush(t.Border), BorderThickness = new Thickness(0, 1, 0, 1), Margin = new Thickness(0, 6, 0, 0), Child = _pageHost });
        Content = root;

        UpdateTerminalPreview();
        UpdateWindowPreview();
        ShowPage(Math.Max(0, Array.IndexOf(PageNames, page)));
    }

    private string Mode => _theme.SelectedItem as string ?? "Dark";
    private string Own(string mode, string part) => _own[mode].TryGetValue(part, out var v) ? v : "";

    private static Control PageOf(params Control[] parts)
    {
        var panel = new StackPanel { Margin = new Thickness(16, 12, 16, 16), Spacing = 6 };
        foreach (var p in parts) panel.Children.Add(p);
        return new ScrollViewer { Content = panel, HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled };
    }

    public void ShowPage(int index)
    {
        _page = index;
        _pageHost.Content = _pages[index];
        for (int i = 0; i < _pageButtons.Count; i++) _pageButtons[i].IsChecked = i == index;
        _reset.IsVisible = index > 0;
        _reset.Content = index == 3 ? "Reset keys" : "Reset colors";
        ToolTip.SetTip(_reset, index == 3
            ? "Put every command back on its own keys and take the keys off the snippets. Applied when you press Save."
            : "Empty the color boxes on this page, for PSTerm's own colors. Applied when you press Save.");
    }

    public void ShowPage(string name) => ShowPage(Math.Max(0, Array.IndexOf(PageNames, name)));

    /// <summary>A colour box with a swatch beside it that shows the colour typed.</summary>
    private static TextBox ColourField(Form form, string label, string value, string tip, Action changed)
    {
        var box = new TextBox { Text = value, PlaceholderText = "#RRGGBB" };
        box.TextChanged += (_, _) => changed();
        Field(form, label, ColourPicker.Row(box, label), tip);
        return box;
    }

    /// <summary>A box that shows keys: click it and press them.</summary>
    private TextBox KeyBox(string text, string label)
    {
        var box = new TextBox { Text = text, IsReadOnly = true, PlaceholderText = "(none)" };
        _keyLabels[box] = label;
        box.AddHandler(KeyDownEvent, (object? _, KeyEventArgs e) =>
        {
            if (e.KeyModifiers == KeyModifiers.None && e.Key == Key.Tab) return;
            if (e.KeyModifiers == KeyModifiers.None && e.Key is Key.Delete or Key.Back) { box.Text = ""; e.Handled = true; return; }
            string keys = Shortcuts.Format(e.Key, e.KeyModifiers);
            if (keys.Length > 0) box.Text = keys;
            e.Handled = true;
        }, RoutingStrategies.Tunnel);
        return box;
    }

    /// <summary>Press keys in a key box, as the tests do.</summary>
    public void SetKeys(string id, string text)
    {
        if (_keyBoxes.TryGetValue(id, out var box) || _snippetBoxes.TryGetValue(id, out box)) box.Text = text;
    }

    private void UpdateTerminalPreview()
    {
        var look = new TerminalLook
        {
            Scheme = _scheme.SelectedIndex > 0 ? _scheme.SelectedItem as string ?? "" : "",
            Foreground = Looks.FormatColor(_colours.GetValueOrDefault("Foreground")?.Text),
            Background = Looks.FormatColor(_colours.GetValueOrDefault("Background")?.Text),
            Cursor = Looks.FormatColor(_colours.GetValueOrDefault("Cursor")?.Text),
        };
        var palette = Looks.Palette(look, _theme != null ? Mode == "Light" : !ChromeTheme.Current.IsDark);
        static Color C(System.Drawing.Color d) => Color.FromRgb(d.R, d.G, d.B);
        _terminalPreview.Background = new SolidColorBrush(C(palette.Background));
        var text = new TextBlock { FontFamily = new FontFamily(Platform.MonoFont), FontSize = 12 };
        void Run(string s, System.Drawing.Color colour) => text.Inlines!.Add(new Avalonia.Controls.Documents.Run(s) { Foreground = new SolidColorBrush(C(colour)) });
        Run("switch1# show ip interface brief\nGi1/0/1   10.0.0.1   ", palette.Foreground);
        Run("up", palette[2]);
        Run("    Gi1/0/2   ", palette.Foreground);
        Run("down", palette[1]);
        Run("\nswitch1# ", palette.Foreground);
        Run("█", palette.CursorColor);
        _terminalPreview.Child = text;
    }

    /// <summary>A small picture of the main window in the colours chosen.</summary>
    private void UpdateWindowPreview()
    {
        var own = _own[Mode].Where(kv => Looks.IsColor(kv.Value)).ToDictionary(kv => kv.Key, kv => kv.Value);
        var th = ChromeTheme.Make(Mode != "Light", own);
        IBrush B(Color c) => new SolidColorBrush(c);
        Control Row(string text, bool selected) => new Border
        {
            Background = selected ? B(th.Selection) : Brushes.Transparent,
            Padding = new Thickness(8, 3),
            Child = new TextBlock { Text = text, Foreground = B(th.Text), FontSize = 11.5 },
        };
        var list = new StackPanel
        {
            Width = 150,
            Background = B(th.Surface),
            Children =
            {
                new Border { Margin = new Thickness(6), Background = B(th.Field), BorderBrush = B(th.Border), BorderThickness = new Thickness(1), Padding = new Thickness(6, 3),
                    Child = new TextBlock { Text = "Search connections", Foreground = B(th.TextMuted), FontSize = 11 } },
                Row("Lab", false), Row("  core-sw1", true), Row("  access-sw2", false),
            },
        };
        var tab = new Border
        {
            Background = B(th.Background), BorderBrush = B(th.Accent), BorderThickness = new Thickness(0, 2, 0, 0), Padding = new Thickness(10, 4),
            Child = new TextBlock { Text = "core-sw1", Foreground = B(th.Text), FontSize = 11.5 },
        };
        var button = new Border
        {
            Background = B(th.Accent), Padding = new Thickness(10, 3), HorizontalAlignment = HorizontalAlignment.Left, Margin = new Thickness(8),
            Child = new TextBlock { Text = "Connect", Foreground = B(th.AccentText), FontSize = 11.5 },
        };
        var right = new StackPanel { Children = { new StackPanel { Orientation = Orientation.Horizontal, Background = B(th.Surface), Children = { tab } }, button } };
        var body = new DockPanel { Height = 120 };
        DockPanel.SetDock(list, Dock.Left);
        body.Children.Add(list);
        body.Children.Add(right);
        _windowPreview.Content = new Border { Background = B(th.Background), BorderBrush = B(th.Border), BorderThickness = new Thickness(1), Child = body };
    }

    private void Reset()
    {
        if (_page == 3)
        {
            foreach (var action in Shortcuts.Actions) _keyBoxes[action.Id].Text = Shortcuts.Format(action.Default);
            foreach (var box in _snippetBoxes.Values) box.Text = "";
            return;
        }
        if (_page == 1)
        {
            _scheme.SelectedIndex = 0;
            foreach (var key in new[] { "Foreground", "Background", "Cursor" }) _colours[key].Text = "";
            return;
        }
        foreach (var (part, _, _) in WindowParts) _colours["ui" + part].Text = "";
    }

    /// <summary>What keeps Save from closing: the message and its page; null when all is well.</summary>
    public (string Problem, int Page)? Validate()
    {
        foreach (var (key, label) in new[] { ("Foreground", "Text color"), ("Background", "Background color"), ("Cursor", "Cursor color") })
        {
            string text = (_colours[key].Text ?? "").Trim();
            if (text.Length > 0 && !Looks.IsColor(text)) return (label + ": write the color as #RRGGBB, for example #1E2A3C, or leave it empty.", 1);
        }
        foreach (var mode in new[] { "Dark", "Light" })
            foreach (var (part, label, _) in WindowParts)
            {
                string text = Own(mode, part).Trim();
                if (text.Length > 0 && !Looks.IsColor(text))
                {
                    if (Mode != mode) _theme.SelectedItem = mode;
                    return (label + " (" + mode + "): write the color as #RRGGBB, for example #1E2A3C, or leave it empty.", 2);
                }
            }
        if (ProfileFolderText.Length > 0 && File.Exists(DataPaths.Resolve(ProfileFolderText)))
            return ("Profile folder: that is a file, not a folder.", 0);
        // Keys: each readable, allowed, and on one thing only.
        var taken = new Dictionary<string, string>();
        foreach (var (gesture, label) in _fixedKeys) taken[Shortcuts.Format(gesture)] = label;
        foreach (var box in _keyBoxes.Values.Concat(_snippetBoxes.Values))
        {
            string text = (box.Text ?? "").Trim();
            if (text.Length == 0) continue;
            string label = _keyLabels[box];
            var gesture = Shortcuts.Parse(text);
            if (gesture == null) return (label + ": '" + text + "' is not a key combination PSTerm understands.", 3);
            if (Shortcuts.Problem(gesture) is { } why) return (label + ": " + Shortcuts.Format(gesture) + " cannot be used, " + why + ".", 3);
            string normal = Shortcuts.Format(gesture);
            if (taken.TryGetValue(normal, out var other)) return (label + ": " + normal + " is already used by " + other + ".", 3);
            taken[normal] = label;
        }
        if (!int.TryParse(Value(_baud), out int baud) || baud < 50 || baud > 4000000) return ("Detected port speed: a number of baud, for example 9600.", 0);
        if (!double.TryParse(Value(_fontSize), System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out double size) || size < 7 || size > 40)
            return ("Font size: a number from 7 to 40.", 1);
        string width = Value(_columns);
        if (width != "Fit the window" && !(int.TryParse(width, out int cols) && cols >= 20 && cols <= 500))
            return ("Width (columns): Fit the window, or a number of columns from 20 to 500.", 1);
        return null;
    }

    public void Save()
    {
        _error.IsVisible = false;
        if (Validate() is { } problem)
        {
            _error.Text = problem.Problem;
            _error.IsVisible = true;
            ShowPage(problem.Page);
            return;
        }
        // Applied to a copy: what another computer saved while this window was open is kept (see the end).
        var s = MacSettings.FromJson(_settings.ToJson());
        s.DefaultSshUser = (_user.Text ?? "").Trim();
        s.DetectSerialPorts = _detect.IsChecked == true;
        s.DetectedPortBaud = int.Parse(Value(_baud));
        s.DnsDomain = (_dns.Text ?? "").Trim().Trim('.');
        s.ReopenSessions = _reopen.IsChecked == true;
        s.CheckForUpdates = _updates.IsChecked == true;
        if (!s.ReopenSessions) s.LastSessions = new List<string>();

        s.HighlightKeywords = _highlight.IsChecked == true;
        s.ConfirmMultiLinePaste = _paste.IsChecked == true;
        s.PacePaste = _pace.SelectedItem as string ?? "Auto";
        s.PacePasteLines = BlockLines[Math.Max(0, _paceLines.SelectedIndex)];
        s.RightClick = Clicks[Math.Max(0, _rightClick.SelectedIndex)].Key;
        s.CopyOnSelect = _copySelect.IsChecked == true;
        s.KeepReadable = _keepReadable.IsChecked == true;
        if (TerminalView.CanAnnounce) s.AnnounceOutput = _announce.IsChecked == true;
        s.FontSize = double.Parse(Value(_fontSize), System.Globalization.CultureInfo.InvariantCulture);
        s.OptionIsMeta = _meta.IsChecked == true;
        s.TerminalColumns = Value(_columns) == "Fit the window" ? "Fit" : int.Parse(Value(_columns)).ToString();
        s.TerminalScheme = _scheme.SelectedIndex > 0 ? _scheme.SelectedItem as string ?? "" : "";
        s.TerminalForeground = Looks.FormatColor(_colours["Foreground"].Text);
        s.TerminalBackground = Looks.FormatColor(_colours["Background"].Text);
        s.TerminalCursor = Looks.FormatColor(_colours["Cursor"].Text);

        s.Theme = Mode;
        Dictionary<string, string> Colours(string mode) => _own[mode].Where(kv => Looks.IsColor(kv.Value)).ToDictionary(kv => kv.Key, kv => Looks.FormatColor(kv.Value));
        s.UiDark = Colours("Dark");
        s.UiLight = Colours("Light");

        // Only keys that differ from a command's own are written, so a later default still reaches it.
        var bindings = new Dictionary<string, string>();
        foreach (var action in Shortcuts.Actions)
        {
            string text = Shortcuts.Format(Shortcuts.Parse(_keyBoxes[action.Id].Text));
            if (text != Shortcuts.Format(action.Default)) bindings[action.Id] = text;
        }
        s.KeyBindings = bindings;
        // Keys of snippets this window did not list (another computer's file, say) are kept.
        var snippetKeys = s.SnippetKeys.Where(kv => !_snippetBoxes.ContainsKey(kv.Key)).ToDictionary(kv => kv.Key, kv => kv.Value);
        foreach (var (id, box) in _snippetBoxes)
            if (Shortcuts.Parse(box.Text) is { } g) snippetKeys[id] = Shortcuts.Format(g);
        s.SnippetKeys = snippetKeys;
        _settings.Take(_opened, s.ToJson());
        _settings.Save();
        Saved = true;
        Close();
    }
}
