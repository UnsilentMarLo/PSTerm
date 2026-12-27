// PSTerm for macOS and Linux - MainWindow.cs
// The window, laid out as the Windows build lays it out (src/Ui/MainWindow.ps1): the "Connect to"
// bar with Connect and Menu, the ribbon, the session list on the left (search, tree, and the New,
// Folder, Edit, Pin and Delete buttons), the tabs and terminals on the right, and the status bar.
// On the Mac the same commands are also in the menu bar, with the Mac's keys.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Threading.Tasks;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Primitives;
using Avalonia.Input;
using Avalonia.Interactivity;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.Platform;
using Avalonia.Platform.Storage;
using Avalonia.Threading;
using PSTerm.Desktop.Chrome;
using PSTerm.Desktop.Dialogs;
using PSTerm.Desktop.Profiles;
using PSTerm.Desktop.Sessions;
using PSTerm.Desktop.Terminal;
using PSTerm.Layout;

namespace PSTerm.Desktop;

/// <summary>A tab group as it is kept with the open sessions (Windows: group, groupColour, groupCollapsed in the session list).</summary>
public sealed class SavedTabGroup
{
    public string Title { get; set; } = "";
    /// <summary>#RRGGBB.</summary>
    public string Colour { get; set; } = "";
    public bool Collapsed { get; set; }
    public List<string> Ids { get; set; } = new();
}

public sealed class MacSettings
{
    public bool OptionIsMeta { get; set; }
    /// <summary>Paint keywords (down, err-disabled, % Invalid input) where a connection or folder does not decide.</summary>
    public bool HighlightKeywords { get; set; }
    public double FontSize { get; set; } = 13;
    /// <summary>Settings > Terminal > Width: "Fit" (as many columns as the window holds) or a number.</summary>
    public string TerminalColumns { get; set; } = "Fit";
    public bool SidebarVisible { get; set; } = true;
    public double SidebarWidth { get; set; } = 260;
    public bool ConfirmMultiLinePaste { get; set; } = true;
    public string Theme { get; set; } = "Dark";
    public List<string> CollapsedFolders { get; set; } = new();
    public bool DetectSerialPorts { get; set; } = true;
    public int DetectedPortBaud { get; set; } = 9600;
    /// <summary>How the tabs show at once: a layout as PaneTree writes it ("p", "c(p,p)", "r(c(p,p):0.7,p:0.3)"), or one of the older names Single, Columns, Rows, Grid.</summary>
    public string PaneLayout { get; set; } = "Single";

    // ---- the Settings window (Show-PSTermSettings) ----
    /// <summary>The SSH user where neither the connection nor its folders name one.</summary>
    public string DefaultSshUser { get; set; } = "";
    /// <summary>Added to short host names where neither the connection nor its folders set a domain.</summary>
    public string DnsDomain { get; set; } = "";
    public bool ReopenSessions { get; set; }
    /// <summary>Ask GitHub once a day whether there is a newer PSTerm (checkForUpdates on Windows).</summary>
    public bool CheckForUpdates { get; set; } = true;
    /// <summary>The ids of the saved connections that were open when PSTerm closed.</summary>
    public List<string> LastSessions { get; set; } = new();
    /// <summary>The tab groups that were open then: name, colour, whether folded away, and the saved connections in each (by id, in tab order).</summary>
    public List<SavedTabGroup> LastGroups { get; set; } = new();
    /// <summary>Feed a paste a few lines at a time: Auto, Off, Serial or All.</summary>
    public string PacePaste { get; set; } = "Auto";
    public int PacePasteLines { get; set; } = 1;
    /// <summary>What a right click does: Menu, CopyOrPaste, CopyAndPaste or Paste.</summary>
    public string RightClick { get; set; } = "Menu";
    public bool CopyOnSelect { get; set; }
    /// <summary>Text a device sends in a colour the background swallows (black on a dark terminal) is lightened or darkened.</summary>
    public bool KeepReadable { get; set; } = true;
    /// <summary>Read new output of the terminal being typed in to the screen reader (macOS only).</summary>
    public bool AnnounceOutput { get; set; }
    /// <summary>The terminal colours where no connection or folder sets any.</summary>
    public string TerminalScheme { get; set; } = "";
    public string TerminalForeground { get; set; } = "";
    public string TerminalBackground { get; set; } = "";
    public string TerminalCursor { get; set; } = "";
    /// <summary>The window's own colours, per theme: Background, Surface, Text, Accent.</summary>
    public Dictionary<string, string> UiDark { get; set; } = new();
    public Dictionary<string, string> UiLight { get; set; } = new();
    /// <summary>Keys chosen for commands, by command id ("" = no key). Commands not listed keep their own.</summary>
    public Dictionary<string, string> KeyBindings { get; set; } = new();
    /// <summary>Keys that send a snippet, by snippet id.</summary>
    public Dictionary<string, string> SnippetKeys { get; set; } = new();
    /// <summary>The snippet button bar (snippetBarVisible and snippetButtons on Windows): whether it is shown,
    /// and the ids of the snippets that have a button, in the order of the buttons.</summary>
    public bool SnippetBarVisible { get; set; }
    public List<string> SnippetButtons { get; set; } = new();

    /// <summary>The theme the settings describe, with the window colours chosen for it.</summary>
    public PSTerm.Desktop.Chrome.ChromeTheme ChromeTheme()
        => PSTerm.Desktop.Chrome.ChromeTheme.Make(Theme != "Light", Theme == "Light" ? UiLight : UiDark);

    private static string FilePath => Path.Combine(DataPaths.ProfileFolder, "mac-settings.json");

    /// <summary>What the file held when these settings were read from it or written to it.</summary>
    private string _loaded = "";

    /// <summary>These were read from the file (and are not the defaults that stand in for it).</summary>
    internal bool FromFile => _loaded.Length > 0;

    /// <summary>Take every value from other settings (another profile folder's), keeping this object.</summary>
    public void CopyFrom(MacSettings other)
    {
        foreach (var p in typeof(MacSettings).GetProperties())
            if (p.CanRead && p.CanWrite) p.SetValue(this, p.GetValue(other));
        _loaded = other._loaded;
    }

    public string ToJson() => JsonSerializer.Serialize(this, new JsonSerializerOptions { WriteIndented = true });

    public static MacSettings FromJson(string json) => JsonSerializer.Deserialize<MacSettings>(json) ?? new MacSettings();

    /// <summary>Settings as text with every property there, so that two of them compare like with like.</summary>
    private static System.Text.Json.Nodes.JsonNode? Tree(string json)
        => System.Text.Json.Nodes.JsonNode.Parse((json.Length > 0 ? FromJson(json) : new MacSettings()).ToJson());

    /// <summary>Take in what differs between <paramref name="was"/> (settings as they were) and
    /// <paramref name="changed"/>, on top of these; where both changed one value, <paramref name="changed"/> wins.</summary>
    public void Take(string was, string changed)
    {
        var merged = JsonMerge.Merge(Tree(was), Tree(changed), Tree(ToJson()));
        string keep = _loaded;
        CopyFrom(FromJson(merged!.ToJsonString()));
        _loaded = keep;
    }

    public static MacSettings Load()
    {
        try
        {
            if (File.Exists(FilePath))
            {
                string text = SharedFile.Read(FilePath);
                var settings = FromJson(text);
                settings._loaded = text;
                return settings;
            }
        }
        catch (Exception) { }
        return new MacSettings();
    }

    /// <summary>Write the settings, keeping what another computer on the same profile folder saved since they
    /// were read.</summary>
    public void Save()
    {
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(FilePath)!);
            using var held = SharedFile.Lock(FilePath);
            if (File.Exists(FilePath))
            {
                string disk = SharedFile.Read(FilePath);
                if (disk != _loaded && !string.IsNullOrWhiteSpace(disk))
                {
                    // Here wins where both changed one thing. A file that cannot be read is written over.
                    try
                    {
                        var merged = JsonMerge.Merge(Tree(_loaded), Tree(ToJson()), Tree(disk));
                        string keep = _loaded;
                        CopyFrom(FromJson(merged!.ToJsonString()));
                        _loaded = keep;
                    }
                    catch (JsonException) { SharedFile.KeepUnreadable(FilePath); }
                }
            }
            string text = ToJson();
            SharedFile.Write(FilePath, text);
            _loaded = text;
        }
        catch (Exception) { }
    }
}

public sealed partial class MainWindow : Window
{
    private readonly MacSettings _settings = MacSettings.Load();
    private ProfileStore _store;
    private string? _storeError;

    private readonly List<TerminalTab> _tabs = new();
    private readonly Dictionary<TerminalTab, StripItem> _items = new();
    private readonly Dictionary<TerminalTab, long> _seenOutput = new();
    private TerminalTab? _active;

    // Top bar
    private readonly TextBox _quickBox = new() { PlaceholderText = QuickConnect.Placeholder, Classes = { "chrome" } };
    private readonly Button _connectButton = new() { Content = "Connect", Classes = { "chrome" } };
    private readonly Button _menuButton = new() { Content = "Menu", Classes = { "chrome" } };
    private readonly Button _updateButton = new() { Classes = { "chrome" }, IsVisible = false };
    private Release? _release;
    private readonly RibbonBar _ribbon = new();

    // Session list
    private readonly Grid _split = new();
    private readonly DockPanel _sidebar = new();
    private readonly GridSplitter _splitter = new() { ResizeDirection = GridResizeDirection.Columns };
    private readonly TextBox _searchBox = new() { PlaceholderText = "Search connections", Classes = { "chrome" } };
    private readonly Button _sidebarButton = new() { Classes = { "chrome", "glyph" } };
    private readonly Button _sidebarExpand = new() { Classes = { "chrome", "glyph" } };
    private readonly Button _selectButton = new() { Classes = { "chrome", "glyph" } };
    private readonly SessionTreeView _tree = new();
    private readonly ScrollViewer _treeScroll = new();
    private readonly TextBlock _noMatch = new() { Text = "No connection matches the search.", IsVisible = false, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(12, 4, 12, 8) };
    private readonly Button _newButton = new() { Content = "New", Classes = { "chrome" } };
    private readonly Button _folderButton = new() { Content = "Folder", Classes = { "chrome" } };
    private readonly Button _editButton = new() { Content = "Edit", Classes = { "chrome" } };
    private readonly Button _pinButton = new() { Content = "Pin", Classes = { "chrome" } };
    private readonly Button _deleteButton = new() { Content = "Delete", Classes = { "chrome" } };
    private readonly HashSet<string> _collapsed;
    private List<string> _detectedPorts = new();

    // Tabs and terminals
    private readonly TabStripControl _strip = new();
    private readonly Grid _terminals = new();
    private readonly PaneHost _paneHost = new();
    private readonly Border _empty;

    // Find in the scrollback
    private readonly Border _findBar = new() { IsVisible = false };
    private readonly TextBox _findBox = new() { PlaceholderText = "Find in scrollback", Classes = { "chrome" } };
    private readonly CheckBox _findCase = new() { Content = "Match case", VerticalAlignment = VerticalAlignment.Center };
    private readonly CheckBox _findRegex = new() { Content = "Regex", VerticalAlignment = VerticalAlignment.Center };
    private readonly TextBlock _findResult = new() { VerticalAlignment = VerticalAlignment.Center, MinWidth = 120 };
    private TerminalTab? _findTab;
    private int _findAbs, _findCol;

    // Status bar
    private readonly TextBlock _statusLeft = new() { VerticalAlignment = VerticalAlignment.Center, TextTrimming = TextTrimming.CharacterEllipsis, Text = "Ready" };
    private readonly TextBlock _statusRight = new() { VerticalAlignment = VerticalAlignment.Center };
    private readonly Border _statusBar = new();

    private NativeMenuItem? _optionMetaItem;
    private NativeMenuItem? _highlightItem;
    private readonly DispatcherTimer _timer = new() { Interval = TimeSpan.FromMilliseconds(700) };
    private int _portTicks;

    public MainWindow()
    {
        Title = WindowTitle(null);
        Width = 1180;
        Height = 760;
        MinWidth = 780;
        MinHeight = 520;
        FontSize = ChromeTheme.UiFontSize;
        try { Icon = new WindowIcon(AssetLoader.Open(new Uri("avares://PSTerm/Assets/icon.png"))); } catch (Exception) { }
        _collapsed = new HashSet<string>(_settings.CollapsedFolders, StringComparer.Ordinal);
        ApplyStatics();

        try { _store = ProfileStore.Load(); }
        catch (Exception ex)
        {
            // A damaged file is not overwritten: the list stays empty until it is fixed.
            _storeError = ex.Message;
            _store = ProfileStore.Load(Path.Combine(Path.GetTempPath(), "psterm-unsaved-" + Guid.NewGuid().ToString("N") + ".json"));
        }

        _empty = BuildEmptyState();
        Content = BuildLayout();
        BuildRibbon();
        BuildMenu();
        ApplyTheme();
        ChromeTheme.Changed += ApplyTheme;
        AddHandler(KeyDownEvent, OnShortcutKey, RoutingStrategies.Tunnel);

        SetSidebar(_settings.SidebarVisible, save: false);
        _detectedPorts = DetectPorts();
        RefreshTree();
        UpdateStatus();

        _timer.Tick += (_, _) => OnTimer();
        _timer.Start();

        Closing += OnClosing;
        // Asked for from a worker thread too (Vault.Update), while this thread may be changing the list.
        Vault.KnownKeys = () => Dispatcher.UIThread.CheckAccess() ? _store.SecretKeys().ToList() : Dispatcher.UIThread.Invoke(() => _store.SecretKeys().ToList());
        Opened += async (_, _) =>
        {
            _quickBox.Focus();
            var newKeys = Shortcuts.For("newconnection", _settings.KeyBindings);
            SetStatusMessage((newKeys != null ? Shortcuts.Label(newKeys) + " for a new connection. Or type" : "Type") + " a destination in the Connect to box and press Enter.");
            if (_storeError != null)
                _ = Ask.Show(this, "PSTerm", "The connection list could not be read, so it is not shown and nothing will be saved to it.", DataPaths.ProfilesFile + "\n\n" + _storeError, "OK");
            else
            {
                // The passwords of the tabs opened again may be under the master password.
                await RequestUnlock();
                ReopenSessions();
            }
            _ = Task.Run(Updates.CleanUp);
            _ = StartUpdateCheck();
        };
    }

    // =====================================================================
    // Layout
    // =====================================================================

    private Control BuildLayout()
    {
        double row = ChromeTheme.RowHeight;

        // ---- top bar: Connect to ..., Connect, Menu ----
        var top = new Grid { ColumnDefinitions = new ColumnDefinitions("*,96,Auto,76"), Height = row };
        _quickBox.Height = row;
        _connectButton.Height = row; _connectButton.Margin = new Thickness(6, 0, 0, 0); _connectButton.HorizontalAlignment = HorizontalAlignment.Stretch;
        _menuButton.Height = row; _menuButton.Margin = new Thickness(6, 0, 0, 0); _menuButton.HorizontalAlignment = HorizontalAlignment.Stretch;
        Grid.SetColumn(_connectButton, 1);
        _updateButton.Height = row; _updateButton.Margin = new Thickness(6, 0, 0, 0); _updateButton.Padding = new Thickness(10, 0);
        Grid.SetColumn(_updateButton, 2);
        Grid.SetColumn(_menuButton, 3);
        top.Children.Add(_quickBox);
        top.Children.Add(_connectButton);
        top.Children.Add(_updateButton);
        top.Children.Add(_menuButton);
        var topBar = new Border { Padding = new Thickness(8, 6), Child = top, Tag = "background" };
        ToolTip.SetTip(_quickBox, "Type where to connect and press Enter: user@host, host:2222, telnet host, ttyUSB0:115200, a saved connection name, or shell.");
        ToolTip.SetTip(_connectButton, "Connect to what is typed in the box (Enter).");
        ToolTip.SetTip(_menuButton, "New connections, tools, import and export, settings, updates and About.");
        _quickBox.KeyDown += (_, e) =>
        {
            if (e.Key == Key.Enter) { e.Handled = true; QuickConnectNow(); }
            else if (e.Key == Key.Escape) { e.Handled = true; _active?.View.Focus(); }
        };
        _connectButton.Click += (_, _) => QuickConnectNow();
        _menuButton.Click += (_, _) => ShowMainMenu();
        _updateButton.Click += (_, _) => { if (_release != null) _ = OfferUpdate(_release); };
        ToolTip.SetTip(_updateButton, "A newer PSTerm is out: what is new, and installing it.");

        // ---- session list ----
        var searchRow = new Grid { ColumnDefinitions = new ColumnDefinitions("*,4," + row + ",6," + row), Height = row, Margin = new Thickness(6) };
        _searchBox.Height = row;
        _sidebarButton.Width = row; _sidebarButton.Height = row;
        _sidebarButton.Content = IconBox("chevron-left");
        Grid.SetColumn(_sidebarButton, 4);
        _selectButton.Width = row; _selectButton.Height = row;
        _selectButton.Content = IconBox("select");
        Grid.SetColumn(_selectButton, 2);
        searchRow.Children.Add(_searchBox);
        searchRow.Children.Add(_selectButton);
        searchRow.Children.Add(_sidebarButton);
        ToolTip.SetTip(_searchBox, "Filter the list by name, address or folder.");
        ToolTip.SetTip(_sidebarButton, "Hide the connection list.");
        ToolTip.SetTip(_selectButton, "Show checkboxes in the list to select several connections: then open, change, move or delete them together. A box on a folder or a separator selects everything under it. " + Platform.CommandKeyName + "+click and Shift+click work without the boxes.");
        UpdateSelectButton();
        _selectButton.Click += (_, _) => ToggleSelectMode();
        Avalonia.Automation.AutomationProperties.SetName(_sidebarButton, "Hide the connection list");
        Avalonia.Automation.AutomationProperties.SetName(_sidebarExpand, "Show the connection list");
        Avalonia.Automation.AutomationProperties.SetName(_quickBox, "Connect to");
        Avalonia.Automation.AutomationProperties.SetName(_searchBox, "Search connections");
        Avalonia.Automation.AutomationProperties.SetName(_ribbon, "Toolbar");
        Avalonia.Automation.AutomationProperties.SetName(_tree, "Connections");
        _searchBox.TextChanged += (_, _) => RefreshTree();
        _searchBox.KeyDown += (_, e) =>
        {
            if (e.Key == Key.Down) { e.Handled = true; _tree.Focus(); if (_tree.Selected == null && _tree.VisibleRows.Count > 0) _tree.Select(_tree.VisibleRows.FirstOrDefault(n => n.Kind == NodeKind.Profile) ?? _tree.VisibleRows[0]); }
            else if (e.Key == Key.Enter) { e.Handled = true; var first = FirstProfile(_tree.Roots); if (first != null) Activate(first); }
            else if (e.Key == Key.Escape) { e.Handled = true; _searchBox.Text = ""; }
        };
        _sidebarButton.Click += (_, _) => SetSidebar(false);

        var buttons = new Grid { ColumnDefinitions = new ColumnDefinitions("*,*,*,*,*"), Height = row, Margin = new Thickness(6, 6, 2, 6) };
        var all = new[] { _newButton, _folderButton, _editButton, _pinButton, _deleteButton };
        for (int i = 0; i < all.Length; i++)
        {
            all[i].Height = row;
            all[i].Padding = new Thickness(2, 0);
            all[i].HorizontalAlignment = HorizontalAlignment.Stretch;
            all[i].Margin = new Thickness(0, 0, 4, 0);
            Grid.SetColumn(all[i], i);
            buttons.Children.Add(all[i]);
        }
        ToolTip.SetTip(_newButton, "New connection. If a folder is selected it is created inside it.");
        ToolTip.SetTip(_folderButton, "New folder (inside the selected folder, if there is one).");
        ToolTip.SetTip(_editButton, "Edit the selected connection. With several selected: change settings on all of them at once.");
        ToolTip.SetTip(_pinButton, "Pin the selected connection to the top of the list, or unpin it. With several selected: all of them.");
        ToolTip.SetTip(_deleteButton, "Delete the selected connection or folder. With several selected: all of them, after one question.");
        _newButton.Click += (_, _) => _ = NewConnection(SelectedFolder());
        _folderButton.Click += (_, _) => _ = NewFolder(_tree.Selected?.Kind == NodeKind.Folder ? _tree.Selected.Value : "");
        _editButton.Click += (_, _) =>
        {
            if (_tree.PickedCount > 1) _ = EditSelection();
            else if (_tree.Selected?.Profile is { } p) _ = Edit(p);
        };
        _pinButton.Click += (_, _) =>
        {
            if (_tree.PickedCount > 1) PinSelection();
            else if (_tree.Selected?.Profile is { } p) TogglePin(p);
        };
        _deleteButton.Click += (_, _) => { if (_tree.Selected is { } n) _ = DeletePickedOr(n); };

        _treeScroll.Content = _tree;
        _treeScroll.HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled;
        _tree.Activated += Activate;
        _tree.SelectionSetChanged += UpdateTreeButtons;
        _tree.EditRequested += () => _ = EditSelection();
        _tree.ButtonClicked += (node, button) =>
        {
            if (button == "add") _ = NewConnection(node.Value);
            else if (node.Profile != null) TogglePin(node.Profile);
        };
        _tree.MenuRequested += ShowTreeMenu;
        _tree.ExpandedChanged += node =>
        {
            if (node.Expanded) _collapsed.Remove(node.Tag); else _collapsed.Add(node.Tag);
            _settings.CollapsedFolders = _collapsed.OrderBy(s => s, StringComparer.Ordinal).ToList();
            _settings.Save();
        };
        _tree.DeleteRequested += n => _ = DeletePickedOr(n);
        _tree.RenameRequested += n => _ = RenameSeparator(n.Value);
        _tree.CanDrag = SessionMoves.CanDrag;
        _tree.DropQuery = (source, target, position) =>
        {
            // While searching, the neighbours in a folder may be hidden: a place between them means nothing.
            if (Filtering && position != DropPosition.Into && target != null) return false;
            // Several rows dragged together go where at least one of them may go.
            var sources = _tree.DragSet.Count > 1 ? _tree.DragSet : new[] { source };
            return sources.Any(s => SessionMoves.CanDrop(_store, s, target, position));
        };
        _tree.Dropped += OnTreeDrop;
        // Rows dragged out of the list sideways open as tabs where they are let go: between tabs in the row, beside or in a pane.
        _tree.OutsideQuery = OnTreeDragOutside;
        _tree.DroppedOutside += OnTreeDroppedOutside;
        _tree.OutsideDragEnded += HideDropHints;
        _tree.MoveRequested += (node, delta) => MoveTreeEntry(node, delta);

        DockPanel.SetDock(searchRow, Dock.Top);
        DockPanel.SetDock(_noMatch, Dock.Top);
        DockPanel.SetDock(buttons, Dock.Bottom);
        _sidebar.Children.Add(searchRow);
        _sidebar.Children.Add(_noMatch);
        _sidebar.Children.Add(buttons);
        _sidebar.Children.Add(_treeScroll);

        // ---- tabs and terminals ----
        var tabRow = new DockPanel { Height = _strip.Height };
        _sidebarExpand.Width = _strip.Height; _sidebarExpand.Height = _strip.Height;
        _sidebarExpand.Content = IconBox("chevron-right");
        _sidebarExpand.BorderThickness = new Thickness(0, 0, 0, 1);
        ToolTip.SetTip(_sidebarExpand, "Show the connection list.");
        _sidebarExpand.Click += (_, _) => SetSidebar(true);
        DockPanel.SetDock(_sidebarExpand, Dock.Left);
        tabRow.Children.Add(_sidebarExpand);
        tabRow.Children.Add(_strip);
        _strip.SelectedChanged += item => ShowTab(item?.Tag as TerminalTab);
        _strip.CloseRequested += item => { if (item.Tag is TerminalTab t) _ = CloseTab(t); };
        _strip.NewTabRequested += () => _ = NewConnection("");
        _strip.MenuRequested += (item, at) => ShowTabMenu(item, at);
        _strip.GroupMenuRequested += (group, at) => ShowGroupMenu(group);

        _paneHost.Strip = _strip;
        _strip.Companion = _paneHost.Redraw;
        // The saved arrangement: one of the old names (Single, Columns, Rows, Grid) or one written as PaneTree writes it.
        if (PaneTree.Parse(_settings.PaneLayout) is { } saved) _paneHost.LayoutSpec = saved.ToSpec();
        _paneHost.PaneClicked += OnPaneClicked;
        _paneHost.PaneMenuRequested += (index, at) =>
        {
            var tab = PaneTab(index);
            ShowTabMenu(tab != null && _items.TryGetValue(tab, out var item) ? item : null, at, index);
        };
        // Tabs can be picked up: along the strip they change places, out of it they are dropped on a pane (a side of
        // it makes a new pane there, the middle puts the tab in that pane).
        _strip.AllowDrag = true;
        _strip.TabDragMoved += (_, at) => _paneHost.ShowDropHint(_strip.TranslatePoint(at, _paneHost) ?? new Point(-1, -1));
        _strip.TabDragEnded += _ => { _paneHost.HideDropHint(); SyncTabOrder(); };
        _strip.TabDropped += (item, at) => _paneHost.DropTab(item, _strip.TranslatePoint(at, _paneHost) ?? new Point(-1, -1));
        _paneHost.TabDropped += OnTabDropped;
        // A pane added, closed or moved, or a gap dragged: the tabs are placed again and the arrangement remembered.
        _paneHost.LayoutChanged += () =>
        {
            UpdatePanes();
            _strip.GatherShown();
            SyncTabOrder();
            SavePaneLayout();
            FocusTerminal();
        };
        _terminals.Children.Add(_paneHost);
        _terminals.Children.Add(_empty);
        var right = new DockPanel();
        DockPanel.SetDock(tabRow, Dock.Top);
        right.Children.Add(tabRow);
        BuildFindBar();
        DockPanel.SetDock(_findBar, Dock.Top);
        right.Children.Add(_findBar);
        InitSnippetBar();
        DockPanel.SetDock(_snippetBar, Dock.Bottom);
        right.Children.Add(_snippetBar);
        right.Children.Add(_terminals);

        _split.ColumnDefinitions = new ColumnDefinitions { new ColumnDefinition(_settings.SidebarWidth, GridUnitType.Pixel) { MinWidth = 180 }, new ColumnDefinition(4, GridUnitType.Pixel), new ColumnDefinition(1, GridUnitType.Star) { MinWidth = 300 } };
        Grid.SetColumn(_splitter, 1);
        Grid.SetColumn(right, 2);
        _split.Children.Add(_sidebar);
        _split.Children.Add(_splitter);
        _split.Children.Add(right);
        _splitter.DragCompleted += (_, _) =>
        {
            _settings.SidebarWidth = Math.Round(_split.ColumnDefinitions[0].ActualWidth);
            _settings.Save();
        };

        // ---- status bar ----
        var status = new DockPanel { Height = 22, Margin = new Thickness(8, 0) };
        DockPanel.SetDock(_statusRight, Dock.Right);
        status.Children.Add(_statusRight);
        status.Children.Add(_statusLeft);
        _statusBar.Child = status;

        var root = new DockPanel();
        DockPanel.SetDock(topBar, Dock.Top);
        DockPanel.SetDock(_ribbon, Dock.Top);
        DockPanel.SetDock(_statusBar, Dock.Bottom);
        root.Children.Add(topBar);
        root.Children.Add(_ribbon);
        root.Children.Add(_statusBar);
        root.Children.Add(_split);
        return root;
    }

    // =====================================================================
    // Find in the scrollback (Show-PSTermFind on Windows: Older searches back from the newest output,
    // Newer forwards; it follows whichever tab is shown). Here it is a bar above the terminal.
    // =====================================================================

    private void BuildFindBar()
    {
        double row = ChromeTheme.RowHeight;
        var older = new Button { Content = "Older", Classes = { "chrome" }, Height = row, MinWidth = 76 };
        var newer = new Button { Content = "Newer", Classes = { "chrome" }, Height = row, MinWidth = 76 };
        var close = new Button { Classes = { "chrome", "glyph" }, Width = row, Height = row, Content = IconBox("close") };
        Avalonia.Automation.AutomationProperties.SetName(close, "Close the find bar");
        Avalonia.Automation.AutomationProperties.SetName(_findBox, "Find in scrollback");
        _findBox.Height = row;
        _findBox.Width = 280;
        ToolTip.SetTip(_findBox, "The text to look for in the scrollback. Enter: older (back from the newest output); Shift+Enter: newer.");
        ToolTip.SetTip(older, "The next match going back toward older output (Enter).");
        ToolTip.SetTip(newer, "The next match toward newer output (Shift+Enter).");
        ToolTip.SetTip(close, "Close the find bar (Escape).");
        older.Click += (_, _) => FindNext(true);
        newer.Click += (_, _) => FindNext(false);
        close.Click += (_, _) => HideFind();
        _findBox.TextChanged += (_, _) => { _findTab = null; FindNext(true); };
        _findCase.IsCheckedChanged += (_, _) => { _findTab = null; FindNext(true); };
        _findRegex.IsCheckedChanged += (_, _) => { _findTab = null; FindNext(true); };
        ToolTip.SetTip(_findRegex, "The text is a regular expression.");
        _findBox.KeyDown += (_, e) =>
        {
            if (e.Key == Key.Enter) { e.Handled = true; FindNext(!e.KeyModifiers.HasFlag(KeyModifiers.Shift)); }
            else if (e.Key == Key.Escape) { e.Handled = true; HideFind(); }
        };
        var panel = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6, Margin = new Thickness(8, 5) };
        panel.Children.Add(_findBox);
        panel.Children.Add(older);
        panel.Children.Add(newer);
        panel.Children.Add(_findCase);
        panel.Children.Add(_findRegex);
        panel.Children.Add(_findResult);
        var dock = new DockPanel();
        DockPanel.SetDock(close, Dock.Right);
        close.Margin = new Thickness(0, 5, 8, 5);
        dock.Children.Add(close);
        dock.Children.Add(panel);
        _findBar.Child = dock;
        _findBar.BorderThickness = new Thickness(0, 0, 0, 1);
    }

    private void ShowFind()
    {
        if (_active == null) return;
        _findBar.IsVisible = true;
        // What is selected in the terminal is what one usually wants to find.
        string? selected = _active.View.HasSelection ? _active.View.GetSelectedText() : null;
        if (!string.IsNullOrEmpty(selected) && !selected.Contains('\n') && selected.Length < 200 && selected != _findBox.Text) _findBox.Text = selected;
        Dispatcher.UIThread.Post(() => { _findBox.Focus(); _findBox.SelectAll(); }, DispatcherPriority.Input);
    }

    private void HideFind()
    {
        _findBar.IsVisible = false;
        _findTab = null;
        FocusTerminal();
    }

    private void FindNext(bool older)
    {
        var tab = _active;
        string needle = _findBox.Text ?? "";
        if (tab == null) { _findResult.Text = "There is no open tab to search."; return; }
        if (needle.Length == 0) { _findResult.Text = ""; tab.View.ClearSelection(); return; }
        // A new search, or another tab: start from the newest line.
        if (!ReferenceEquals(tab, _findTab))
        {
            _findTab = tab;
            _findAbs = older ? tab.View.TotalLines : -1;
            _findCol = older ? int.MaxValue : -1;
        }
        var hit = tab.View.FindText(needle, _findAbs, _findCol, older, _findCase.IsChecked == true, _findRegex.IsChecked == true);
        var t = ChromeTheme.Current;
        if (hit.Count > 0)
        {
            _findAbs = hit.Match.StartAbs;
            _findCol = hit.Match.StartCol;
            tab.View.ShowMatch(hit.Match);
            _findResult.Text = hit.Position + " of " + hit.Count;
            _findResult.Foreground = new SolidColorBrush(t.TextMuted);
        }
        else
        {
            tab.View.ClearSelection();
            _findResult.Text = hit.Error ?? "No match.";
            _findResult.Foreground = new SolidColorBrush(t.Warning);
        }
    }

    /// <summary>A small control that draws one icon, for the glyph-only buttons.</summary>
    private sealed class IconGlyph : Control
    {
        private readonly string _name;
        public IconGlyph(string name) { _name = name; Width = 16; Height = 16; ChromeTheme.Changed += InvalidateVisual; }
        public override void Render(DrawingContext ctx)
            => Icons.Draw(ctx, _name, new Rect(Bounds.Size), (Parent as Button)?.IsEnabled == false ? ChromeTheme.Current.TextDisabled : ChromeTheme.Current.Text, 16, 1.5);
    }

    private static Control IconBox(string name) => new IconGlyph(name);

    private Border BuildEmptyState()
    {
        var text = new TextBlock
        {
            Text = "No tab open. Type where to connect in the Connect to box and press Enter, or double-click a saved connection.",
            TextWrapping = TextWrapping.Wrap,
            TextAlignment = TextAlignment.Center,
            HorizontalAlignment = HorizontalAlignment.Center,
            VerticalAlignment = VerticalAlignment.Center,
            MaxWidth = 420,
        };
        return new Border { Child = text, BorderThickness = new Thickness(1), Padding = new Thickness(16) };
    }

    private void ApplyTheme()
    {
        var t = ChromeTheme.Current;
        Background = new SolidColorBrush(t.Background);
        Foreground = new SolidColorBrush(t.Text);
        _sidebar.Background = new SolidColorBrush(t.Surface);
        _treeScroll.Background = new SolidColorBrush(t.Surface);
        _noMatch.Foreground = new SolidColorBrush(t.TextMuted);
        _splitter.Background = new SolidColorBrush(t.Border);
        _terminals.Background = new SolidColorBrush(t.Background);
        _empty.Background = new SolidColorBrush(t.Background);
        _empty.BorderBrush = new SolidColorBrush(t.Border);
        ((TextBlock)_empty.Child!).Foreground = new SolidColorBrush(t.TextMuted);
        _statusBar.Background = new SolidColorBrush(t.Surface);
        _findBar.Background = new SolidColorBrush(t.Surface);
        _findBar.BorderBrush = new SolidColorBrush(t.Border);
        _findResult.Foreground = new SolidColorBrush(t.TextMuted);
        _statusRight.Foreground = new SolidColorBrush(t.TextMuted);
        if (_statusLevel == 0) _statusLeft.Foreground = new SolidColorBrush(t.TextMuted);
        _ribbon.SetChecked("theme", false);
        UpdateSelectButton();
    }

    // =====================================================================
    // Ribbon (MainWindow.ps1, the same buttons in the same groups)
    // =====================================================================

    private void BuildRibbon()
    {
        _ribbon.Add("Connection", "new", "New", "new", "New connection. Opens the connection editor (or type a destination in the Connect to box).");
        _ribbon.Add("Connection", "reconnect", "Reconnect", "reconnect", "Close this session and connect again with the same settings.");
        _ribbon.Add("Connection", "duplicate", "Duplicate", "duplicate", "Open another session to the same device in a new tab.");
        _ribbon.Add("Connection", "close", "Close", "close", "Close this tab.");
        _ribbon.Add("Edit", "paste", "Paste", "paste", "Paste the clipboard into the session.");
        _ribbon.Add("Edit", "selectall", "Select all", "selectall", "Select everything in the terminal, scrollback included.");
        _ribbon.Add("Terminal", "find", "Find", "find", "Search the scrollback.");
        _ribbon.Add("Terminal", "clear", "Clear", "clear", "Clear the scrollback.");
        _ribbon.Add("Terminal", "reset", "Reset", "reset", "Reset the terminal: clear the screen, the scrollback and any stuck modes or colors.");
        _ribbon.Add("Terminal", "transfer", "Transfer", "transfer", "Send or receive a file with XMODEM or YMODEM over a serial or Telnet connection.", dropDown: true);
        _ribbon.Add("Terminal", "break", "Break", "break", "Send a serial break (serial connections only). Used to interrupt a boot or reach a ROM monitor.");
        _ribbon.Add("Automation", "creds", "Credentials", "creds", "Saved credentials: send a user name or password to the terminal, or manage the saved credentials.", dropDown: true);
        _ribbon.Add("Automation", "broadcast", "Broadcast", "broadcast", "Send one line to several tabs at once.");
        _ribbon.Add("Automation", "snippets", "Snippets", "snippets", "Send a saved block of commands to the current connection, or manage the snippets.", dropDown: true);
        _ribbon.Add("Automation", "plugins", "Plugins", "plugins", "Plugins: read-only checks of many devices at once - health, interfaces, optics, inventory, topology.");
        _ribbon.Add("Automation", "rollout", "Rollout", "rollout", "Rollout: change many devices from one template and a table of values - plan, dry run, then apply with canary devices, rollback timers and an audit log.");
        _ribbon.Add("Connection list", "import", "Import", "import", "Import connections from a CSV file, a PSTerm session file, PuTTY, ssh_config, SecureCRT, MobaXterm or mRemoteNG.", dropDown: true);
        _ribbon.Add("Connection list", "export", "Export", "export", "Export connections to a PSTerm session file, for a backup or another PC (Windows too). Passwords are not included.", dropDown: true);
        _ribbon.Add("View", "sidebar", "Connections", "sidebar", "Show or hide the connection list.", toggle: true);
        _ribbon.Add("View", "layout", "Layout", "layout", "Show several tabs at once, side by side, one above the other or in a grid, and arrange them. A click on a tab puts it in the pane marked as active.", dropDown: true);
        _ribbon.Add("View", "theme", "Theme", "theme", "Switch between the dark and the light interface.");
        _ribbon.ItemClicked += OnRibbon;
        UpdateKeyTips();
    }

    /// <summary>The toolbar tooltips that name keys follow Settings > Keys; called again when the menu is rebuilt.</summary>
    private void UpdateKeyTips()
    {
        string Keys(string id) => Shortcuts.For(id, _settings.KeyBindings) is { } g ? " (" + Shortcuts.Label(g) + ")" : "";
        void Tip(string key, string text) { if (_ribbon.Find(key) is { } item) item.Tip = text; }
        Tip("reconnect", "Close this session and connect again with the same settings" + Keys("reconnect") + ".");
        Tip("close", "Close this tab" + Keys("closetab") + ".");
        Tip("find", "Search the scrollback" + Keys("find") + ".");
        Tip("clear", "Clear the scrollback" + Keys("clearscrollback") + ".");
        Tip("paste", "Paste the clipboard into the session (" + (Platform.IsMac ? "⌘V" : "Ctrl+Shift+V") + ", or right-click).");
    }

    private void OnRibbon(RibbonItem item, Rect anchor)
    {
        var tab = _active;
        switch (item.Key)
        {
            case "new": _ = NewConnection(""); break;
            case "reconnect": tab?.Reconnect(); break;
            case "duplicate": if (tab != null) Open(tab.Profile, tab.Temporary); break;
            case "close": _ = CloseTab(tab); break;
            case "paste": tab?.View.PasteClipboard(); FocusTerminal(); break;
            case "selectall": tab?.View.SelectAll(); FocusTerminal(); break;
            case "find": ShowFind(); break;
            case "clear": tab?.View.ClearScrollback(); FocusTerminal(); break;
            case "reset": tab?.View.ResetTerminal(); FocusTerminal(); break;
            case "break": SendBreak(); break;
            case "creds": ShowCredentialMenu(anchor); break;
            case "import": OpenRibbonMenu(anchor, ImportEntries()); break;
            case "export": OpenRibbonMenu(anchor, ExportEntries()); break;
            case "transfer": OpenRibbonMenu(anchor, TransferEntries()); break;
            case "layout": OpenRibbonMenu(anchor, LayoutEntries()); break;
            case "snippets": ShowSnippetMenu(anchor); break;
            case "broadcast": ShowBroadcast(); break;
            case "plugins": ShowPlugins(); break;
            case "rollout": ShowRollout(); break;
            case "sidebar": SetSidebar(item.Checked); break;
            case "theme": ToggleTheme(); break;
        }
    }

    private void FocusTerminal() => Dispatcher.UIThread.Post(() => _active?.View.Focus(), DispatcherPriority.Input);

    // =====================================================================
    // Mac menu bar, and the keys on Linux
    // =====================================================================

    // Shortcuts the window handles itself on Linux, where no system menu bar catches them first.
    private readonly List<(KeyGesture Gesture, Action Action)> _shortcuts = new();

    /// <summary>A menu item; <paramref name="mods"/> are the Mac modifiers, <paramref name="linux"/> overrides
    /// the Linux shortcut that <see cref="Platform.Shortcut"/> would derive from them.</summary>
    private NativeMenuItem Item(string header, Action action, Key key = Key.None, KeyModifiers mods = KeyModifiers.Meta, KeyGesture? linux = null)
    {
        var item = new NativeMenuItem(header);
        if (key != Key.None)
        {
            var gesture = !Platform.IsMac && linux != null ? linux : Platform.Shortcut(key, mods);
            item.Gesture = gesture;
            _shortcuts.Add((gesture, action));
            _fixedKeys.Add((gesture, header.TrimEnd('.')));
        }
        item.Click += (_, _) => action();
        return item;
    }

    /// <summary>A menu entry for a command whose keys can be changed in Settings > Keys.</summary>
    private NativeMenuItem Cmd(string id, string header, Action action)
    {
        var item = new NativeMenuItem(header);
        if (Shortcuts.For(id, _settings.KeyBindings) is { } gesture)
        {
            item.Gesture = gesture;
            _shortcuts.Add((gesture, action));
        }
        item.Click += (_, _) => action();
        return item;
    }

    /// <summary>Keys of menu entries that Settings cannot change (Copy, Paste, Tab 1 ...), so it does not give them away twice.</summary>
    private readonly List<(KeyGesture Gesture, string Label)> _fixedKeys = new();
    /// <summary>Keys that send a snippet (Settings > Keys), on every system.</summary>
    private readonly List<(KeyGesture Gesture, string Id)> _snippetKeys = new();

    /// <summary>Linux: runs the window's shortcuts before the terminal sees the key. On the Mac the
    /// menu bar does this.</summary>
    private void OnShortcutKey(object? sender, KeyEventArgs e)
    {
        if (e.Handled) return;
        foreach (var (gesture, id) in _snippetKeys)
        {
            if (!gesture.Matches(e)) continue;
            e.Handled = true;
            var snippet = Snippets.Load().FirstOrDefault(x => x.Id == id);
            if (snippet != null) _ = InvokeSnippet(snippet, byKey: true);
            return;
        }
        if (Platform.IsMac) return;
        foreach (var (gesture, action) in _shortcuts)
        {
            if (!gesture.Matches(e)) continue;
            e.Handled = true;
            action();
            return;
        }
    }

    private static NativeMenuItem Sub(string header, params NativeMenuItemBase[] items)
    {
        var menu = new NativeMenu();
        foreach (var i in items) menu.Items.Add(i);
        return new NativeMenuItem(header) { Menu = menu };
    }

    private void BuildMenu()
    {
        _shortcuts.Clear();
        _fixedKeys.Clear();
        _snippetKeys.Clear();
        foreach (var (id, text) in _settings.SnippetKeys)
            if (Shortcuts.Parse(text) is { } g) _snippetKeys.Add((g, id));
        _optionMetaItem = Item("Use " + Platform.AltKeyName + " as Meta Key", ToggleOptionMeta);
        _optionMetaItem.ToggleType = MenuItemToggleType.CheckBox;
        _optionMetaItem.IsChecked = _settings.OptionIsMeta;
        _highlightItem = Item("Highlight Keywords", ToggleHighlight);
        _highlightItem.ToggleType = MenuItemToggleType.CheckBox;
        _highlightItem.IsChecked = _settings.HighlightKeywords;

        var tabItems = new List<NativeMenuItemBase>
        {
            Cmd("nexttab", "Show Next Tab", () => CycleTab(1)),
            Cmd("prevtab", "Show Previous Tab", () => CycleTab(-1)),
            new NativeMenuItemSeparator(),
        };
        for (int i = 1; i <= 9; i++)
        {
            int n = i;
            tabItems.Add(Item("Tab " + n, () => SelectTab(n == 9 ? _tabs.Count - 1 : n - 1), Key.D0 + n, KeyModifiers.Meta, new KeyGesture(Key.D0 + n, KeyModifiers.Alt)));
        }

        var menu = new NativeMenu
        {
            Sub("Shell",
                Cmd("newconnection", "New Connection...", () => _ = NewConnection(SelectedFolder())),
                Cmd("localshell", "New Local Shell", OpenLocalShell),
                Cmd("quickconnect", "Connect To", FocusQuickConnect),
                Cmd("duplicate", "Duplicate Tab", () => { if (_active != null) Open(_active.Profile, _active.Temporary); }),
                new NativeMenuItemSeparator(),
                Cmd("edit", "Edit Connection...", () => { if (_active != null && !_active.Temporary) _ = Edit(_active.Profile); }),
                Cmd("reconnect", "Reconnect", () => _active?.Reconnect()),
                Cmd("disconnect", "Disconnect", () => _active?.Disconnect()),
                Cmd("break", "Send Break", SendBreak),
                Sub("File Transfer", Transfers.Kinds.Select(k => (NativeMenuItemBase)Item(k.MenuBarLabel, () => _ = StartTransfer(k))).ToArray()),
                new NativeMenuItemSeparator(),
                Item("Show Logs Folder", ShowLogs),
                new NativeMenuItemSeparator(),
                Sub("Import Connections",
                    Item("From CSV File...", () => _ = ImportCsv()),
                    Item("From PSTerm Session File...", () => _ = ImportSessions()),
                    Item("From PuTTY .reg File...", () => _ = ImportPutty()),
                    Item(MenuText("From ssh_config Hosts"), () => _ = ImportSshConfig()),
                    Item("From SecureCRT Sessions...", () => _ = ImportSecureCrt()),
                    Item("From MobaXterm Export...", () => _ = ImportMobaXterm()),
                    Item("From mRemoteNG File...", () => _ = ImportMRemoteNG()),
                    new NativeMenuItemSeparator(),
                    Item("From NetBox...", () => _ = ImportNetBox()),
                    Item("From LANCOM LMC...", () => _ = ImportLmc())),
                Item("Export All Connections...", () => _ = ExportSessions("All", "")),
                new NativeMenuItemSeparator(),
                Cmd("broadcast", "Broadcast to Several Tabs...", ShowBroadcast),
                Cmd("plugins", "Plugins", ShowPlugins),
                Cmd("rollout", "Rollout...", ShowRollout),
                Cmd("comparebackups", "Compare Backups...", ShowBackupCompare),
                Item("TFTP Server", ShowTftpServer),
                Cmd("snippets", "Snippets...", () => ShowSnippetMenu(_ribbon.Find("snippets")?.Bounds ?? default)),
                Item("Manage Snippets", ShowSnippetManager),
                Item("Scratchpad", ShowScratchpad),
                WorkspacesNativeItem(),
                Item("Manage Credentials", ShowCredentialManager),
                Item("Master Password...", () => _ = ShowMasterPassword()),
                new NativeMenuItemSeparator(),
                ProfileMenu(),
                new NativeMenuItemSeparator(),
                Cmd("settings", "Settings...", () => _ = ShowSettings()),
                new NativeMenuItemSeparator(),
                Cmd("closetab", "Close Tab", () => _ = CloseTab(_active))),
            Sub("Edit",
                Item("Copy", () => _active?.View.CopySelection(), Key.C),
                Item("Paste", () => _active?.View.PasteClipboard(), Key.V),
                Item("Select All", () => _active?.View.SelectAll(), Key.A),
                new NativeMenuItemSeparator(),
                Cmd("clearscrollback", "Clear Scrollback", () => _active?.View.ClearScrollback()),
                Item("Reset Terminal", () => _active?.View.ResetTerminal()),
                new NativeMenuItemSeparator(),
                Cmd("find", "Find...", ShowFind),
                Item("Find Next (Older)", () => { if (_findBar.IsVisible) FindNext(true); else ShowFind(); }, Key.G),
                Item("Find Previous (Newer)", () => { if (_findBar.IsVisible) FindNext(false); else ShowFind(); }, Key.G, KeyModifiers.Meta | KeyModifiers.Shift),
                Cmd("findconnection", "Find Connection", FocusSearch)),
            Sub("View",
                Cmd("palette", "Command Palette...", ShowPalette),
                new NativeMenuItemSeparator(),
                Item("Bigger", () => Zoom(1), Key.OemPlus, KeyModifiers.Meta, new KeyGesture(Key.OemPlus, KeyModifiers.Control)),
                Item("Smaller", () => Zoom(-1), Key.OemMinus, KeyModifiers.Meta, new KeyGesture(Key.OemMinus, KeyModifiers.Control)),
                Item("Default Size", () => Zoom(0), Key.D0, KeyModifiers.Meta, new KeyGesture(Key.D0, KeyModifiers.Control)),
                new NativeMenuItemSeparator(),
                Cmd("sidebar", "Show or Hide Connection List", () => SetSidebar(!_sidebar.IsVisible)),
                Item("Dark or Light Interface", ToggleTheme),
                Item("Show or Hide Snippet Buttons", () => ChangeSnippetBar("", null, !_settings.SnippetBarVisible)),
                new NativeMenuItemSeparator(),
                _optionMetaItem,
                _highlightItem,
                Item("Scroll to Top", () => _active?.View.ScrollToTop(), Key.Home, KeyModifiers.Meta),
                Item("Scroll to Bottom", () => _active?.View.ScrollToBottom(), Key.End, KeyModifiers.Meta)),
            Sub("Window", tabItems.Concat(new NativeMenuItemBase[]
            {
                new NativeMenuItemSeparator(),
                Cmd("layoutsingle", "Layout: One Tab", () => SetPaneLayout("Single")),
                Cmd("layoutcolumns", "Layout: Two Side by Side", () => SetPaneLayout("Columns")),
                Cmd("layoutrows", "Layout: Two, One Above the Other", () => SetPaneLayout("Rows")),
                Cmd("layoutgrid", "Layout: Four", () => SetPaneLayout("Grid")),
                Item("Layout: Three Side by Side", () => SetPaneLayout("Columns3")),
                Item("Layout: Six", () => SetPaneLayout("Grid6")),
                Item("Layout: Nine", () => SetPaneLayout("Grid9")),
                new NativeMenuItemSeparator(),
                Cmd("splitright", "Split Pane to the Right", () => SplitActivePane(DockEdge.Right)),
                Cmd("splitdown", "Split Pane Down", () => SplitActivePane(DockEdge.Bottom)),
                Cmd("closepane", "Close Pane", () => ClosePaneAt(-1)),
                new NativeMenuItemSeparator(),
                Cmd("nextpane", "Next Pane", () => SelectNextPane(1)),
                Cmd("prevpane", "Previous Pane", () => SelectNextPane(-1)),
                Cmd("paneleft", "Pane on the Left", () => SelectPaneToward(DockEdge.Left)),
                Cmd("paneright", "Pane on the Right", () => SelectPaneToward(DockEdge.Right)),
                Cmd("paneup", "Pane Above", () => SelectPaneToward(DockEdge.Top)),
                Cmd("panedown", "Pane Below", () => SelectPaneToward(DockEdge.Bottom)),
            }).ToArray()),
            Sub("Help",
                Item("Check for Updates...", () => _ = CheckForUpdatesNow()),
                Item("About PSTerm", () => _ = ShowAbout())),
        };
        NativeMenu.SetMenu(this, menu);
        UpdateKeyTips();
    }

    /// <summary>The Menu button beside Connect, with the entries of the Windows build's menu. On Linux it is the
    /// only menu there is.</summary>
    private void ShowMainMenu()
    {
        MenuItem Entry(string header, Action action, string? keys = null)
        {
            var m = new MenuItem { Header = header };
            if (keys != null) m.InputGesture = Shortcuts.For(keys, _settings.KeyBindings);
            m.Click += (_, _) => action();
            return m;
        }
        var meta = new MenuItem { Header = "Use " + Platform.AltKeyName + " as Meta key", ToggleType = MenuItemToggleType.CheckBox, IsChecked = _settings.OptionIsMeta };
        meta.Click += (_, _) => ToggleOptionMeta();
        var paste = new MenuItem { Header = "Ask before pasting several lines", ToggleType = MenuItemToggleType.CheckBox, IsChecked = _settings.ConfirmMultiLinePaste };
        paste.Click += (_, _) => { _settings.ConfirmMultiLinePaste = !_settings.ConfirmMultiLinePaste; _settings.Save(); };
        var ports = new MenuItem { Header = "Show detected serial ports", ToggleType = MenuItemToggleType.CheckBox, IsChecked = _settings.DetectSerialPorts };
        ports.Click += (_, _) => { _settings.DetectSerialPorts = !_settings.DetectSerialPorts; _settings.Save(); _detectedPorts = DetectPorts(); RefreshTree(); };
        var menu = new ContextMenu
        {
            ItemsSource = new object[]
            {
                Entry("Command palette...", ShowPalette, "palette"),
                new Separator(),
                Entry("New connection...", () => _ = NewConnection(SelectedFolder()), "newconnection"),
                Entry("New local shell", OpenLocalShell, "localshell"),
                Entry("New folder...", () => _ = NewFolder("")),
                Entry("Credentials", ShowCredentialManager),
                Entry("Master password...", () => _ = ShowMasterPassword()),
                Entry("Plugins", ShowPlugins, "plugins"),
                Entry("Rollout...", ShowRollout, "rollout"),
                Entry("Compare backups...", ShowBackupCompare, "comparebackups"),
                Entry("TFTP server", ShowTftpServer),
                Entry("Broadcast to several tabs...", ShowBroadcast, "broadcast"),
                Entry("Manage snippets", ShowSnippetManager),
                Entry("Scratchpad", ShowScratchpad),
                WorkspacesMenu(),
                new Separator(),
                new MenuItem { Header = "Import", ItemsSource = ImportEntries() },
                Entry("Export all connections...", () => _ = ExportSessions("All", "")),
                new Separator(),
                Entry("Settings...", () => _ = ShowSettings(), "settings"),
                ProfileMenuItem(),
                Entry("Switch between dark and light", ToggleTheme),
                SnippetBarMenuItem(),
                meta, paste, ports,
                new Separator(),
                Entry("Open the PSTerm folder", () => Platform.OpenFolder(DataPaths.Root)),
                Entry("Show logs folder", ShowLogs),
                Entry("Check for updates", () => _ = CheckForUpdatesNow()),
                new Separator(),
                Entry("About PSTerm", () => _ = ShowAbout()),
            },
            Placement = PlacementMode.BottomEdgeAlignedRight,
        };
        _mainMenu = menu;
        menu.Open(_menuButton);
    }

    /// <summary>The Menu button's menu as it was last opened (the tests read it).</summary>
    private ContextMenu? _mainMenu;

    /// <summary>Profile in the Menu button's menu: the same choices as Shell > Profile.</summary>
    private MenuItem ProfileMenuItem()
    {
        var list = DataPaths.ProfileList();
        var current = list.FirstOrDefault(e => e.Current);
        var items = new List<object>();
        foreach (var entry in list)
        {
            var e = entry;
            var item = MenuEntry(e.Folder.Length > 0 ? MenuText(e.Name) : "Default (Profiles in the PSTerm folder)",
                () => { if (!e.Current) _ = SetNewProfileFolder(e.Folder, e.Name, quiet: true); }, true, DataPaths.Resolve(e.Folder));
            item.ToggleType = MenuItemToggleType.CheckBox;
            item.IsChecked = e.Current;
            items.Add(item);
        }
        items.Add(new Separator());
        items.Add(MenuEntry("Add a profile folder...", () => _ = AddProfileFolder()));
        var others = list.Where(e => e.Folder.Length > 0 && !e.Current).ToList();
        if (others.Count > 0)
            items.Add(new MenuItem { Header = "Take off the list", ItemsSource = others.Select(e => (object)MenuEntry(MenuText(e.Name), () => TakeOffProfileList(e.Folder))).ToList() });
        return new MenuItem { Header = current is { Folder.Length: > 0 } ? "Profile: " + MenuText(current.Name) : "Profile", ItemsSource = items };
    }

    private void TakeOffProfileList(string folder)
    {
        DataPaths.SaveProfileList(DataPaths.ProfileList(saved: true).Where(x => x.Folder.Length > 0 && x.Folder != folder));
        BuildMenu();
    }

    // ---- updates (UpdateUi.ps1) ----

    /// <summary>Show (or, with null, take away) the Update button beside Menu.</summary>
    private void ShowUpdateNotice(Release? release)
    {
        _release = release;
        _updateButton.IsVisible = release != null;
        _updateButton.Content = release == null ? "" : "Update " + release.Version;
    }

    /// <summary>Once a day, ask quietly whether there is a newer release. Says nothing when there is none or when it cannot be reached.</summary>
    internal async Task StartUpdateCheck()
    {
        if (!_settings.CheckForUpdates) return;
        string current = Updates.Current;
        var (checkedAt, known) = Updates.ReadState();
        if (Updates.Newer(current, known)) ShowUpdateNotice(new Release(known, "", ""));
        if (!Updates.Due(checkedAt)) return;
        Release? found;
        try { found = await Task.Run(Updates.Latest); }
        catch (Exception) { return; }    // no network, a proxy that says no: try again at the next start
        Updates.WriteState(found?.Version ?? "");
        if (found != null && Updates.Newer(current, found.Version))
        {
            ShowUpdateNotice(found);
            SetStatusMessage("PSTerm " + found.Version + " is available: press 'Update " + found.Version + "' at the top.");
        }
        else ShowUpdateNotice(null);
    }

    /// <summary>Check now, and say what was found (Invoke-PSTermUpdate).</summary>
    internal async Task CheckForUpdatesNow()
    {
        const string title = "PSTerm update";
        string current = Updates.Current;
        SetStatusMessage("Asking GitHub for the newest release...");
        Release? release;
        try { release = await Task.Run(Updates.Latest); }
        catch (Exception ex)
        {
            SetStatusMessage("Could not check for updates.", 1);
            await Ask.Show(this, title, "Could not check for updates.", ex.Message, "OK");
            return;
        }
        Updates.WriteState(release?.Version ?? "");
        if (release == null || !Updates.Newer(current, release.Version))
        {
            ShowUpdateNotice(null);
            string message = release != null ? "PSTerm " + current + " is up to date." : "There is no published release to compare with. You have PSTerm " + current + ".";
            SetStatusMessage(message);
            await Ask.Show(this, title, message, null, "OK");
            return;
        }
        ShowUpdateNotice(release);
        SetStatusMessage("PSTerm " + release.Version + " is available.");
        await OfferUpdate(release);
    }

    private async Task OfferUpdate(Release release)
    {
        // Known from an earlier check only by its number: ask again for the notes and the page.
        if (release.PageUrl.Length == 0) { await CheckForUpdatesNow(); return; }
        var window = new UpdateWindow(release, Updates.Current);
        await window.ShowDialog(this);
        if (window.Staged != null) await InstallUpdate(window.Staged);
    }

    /// <summary>What starts PSTerm again after an update. Settable for the tests.</summary>
    internal Action<string> Relaunch = Updates.Relaunch;

    /// <summary>Put a downloaded version in place and start it, once open connections may be closed.</summary>
    private async Task InstallUpdate(StagedUpdate update)
    {
        const string title = "PSTerm update";
        int live = _tabs.Count(t => t.State == TabState.Connected && t.Profile.Type != "Shell");
        if (live > 0 && await Ask.Show(this, title, "Restart PSTerm now?",
                (live == 1 ? "The open connection is" : "The " + live + " open connections are") + " closed.", "Cancel", "Restart") != 1)
        {
            Updates.Remove(update.Staging);
            return;
        }
        try { Updates.Install(update); }
        catch (Exception ex)
        {
            Updates.Remove(update.Staging);
            await Ask.Show(this, title, "The update could not be installed.", ex.Message, "OK");
            return;
        }
        try { Relaunch(update.App); }
        catch (Exception ex)
        {
            await Ask.Show(this, title, "PSTerm " + update.Version + " is installed. Quit PSTerm and open it again.", ex.Message, "OK");
            return;
        }
        _closeConfirmed = true;
        Close();
    }

    private async Task ShowAbout()
    {
        string version = typeof(MainWindow).Assembly.GetName().Version?.ToString(3) ?? "";
        await Ask.Show(this, "About PSTerm", "PSTerm " + version + " for " + (Platform.IsMac ? "macOS" : "Linux") + " (preview)",
            "Connections: " + DataPaths.ProfilesFile + "\nLogs:        " + DataPaths.LogsFolder + "\n.NET:        " + Environment.Version, "OK");
    }

    // =====================================================================
    // Session list
    // =====================================================================

    private void RefreshTree()
    {
        var roots = SessionTreeModel.Build(_store, _searchBox.Text ?? "", _collapsed, _detectedPorts, _settings.DetectedPortBaud);
        _tree.SetNodes(roots, new HashSet<string>(_store.Pinned()));
        _noMatch.IsVisible = Filtering && roots.Count == 0;
        UpdateTreeButtons();
        _ = LookUpAddresses();
    }

    private bool _lookingUp;

    /// <summary>Look up the host names that sorting by IP address asked for, without holding the window; the
    /// list is sorted again when they are all answered (Start-PSTermAddressLookup).</summary>
    private async Task LookUpAddresses()
    {
        if (_lookingUp || SessionTreeModel.Wanted.Count == 0) return;
        var pending = new List<(string Id, string Host, Task<System.Net.IPAddress[]> Answer)>();
        foreach (string id in SessionTreeModel.Wanted.ToList())
        {
            SessionTreeModel.Wanted.Remove(id);
            var p = _store.Profiles.FirstOrDefault(x => x.Id == id);
            if (p == null || p.Type is not ("SSH" or "Telnet")) continue;
            string section = p.Type == "SSH" ? "ssh" : "telnet";
            string entered = Profile.Str(p.Section(section), "host").Trim();
            // The name it connects to: with the DNS domain of the connection or its folder added.
            string full = Profile.Str(FolderSettings.ConnectProfile(_store, p).Section(section), "host").Trim();
            Task<System.Net.IPAddress[]> answer;
            try { answer = System.Net.Dns.GetHostAddressesAsync(full); }
            catch (Exception ex) { answer = Task.FromException<System.Net.IPAddress[]>(ex); }
            pending.Add((id, entered, answer));
        }
        if (pending.Count == 0) return;
        _lookingUp = true;
        SetStatusMessage("Looking up " + pending.Count + (pending.Count == 1 ? " address" : " addresses") + " to sort by...");
        await Task.WhenAny(Task.WhenAll(pending.Select(x => x.Answer)), Task.Delay(20000));
        foreach (var (id, host, answer) in pending)
        {
            var found = answer.IsCompletedSuccessfully ? answer.Result : Array.Empty<System.Net.IPAddress>();
            var first = found.FirstOrDefault(a => a.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork) ?? found.FirstOrDefault();
            SessionTreeModel.Addresses[id] = (host, first?.ToString() ?? "");
            SessionTreeModel.Wanted.Remove(id);
        }
        _lookingUp = false;
        SetStatusMessage("Ready");
        RefreshTree();
    }

    private bool Filtering => (_searchBox.Text ?? "").Trim().Length > 0;

    // ---- moving entries (SessionTree.ps1, Complete-PSTermDrop / Invoke-PSTermMoveEntry) ----

    private void OnTreeDrop(SessionNode source, SessionNode? target, DropPosition position)
    {
        // Several rows dragged together go in list order; dropped after a row they go in reverse, so they end up in list order.
        var sources = _tree.DragSet.Count > 1 ? _tree.DragSet.ToList() : new List<SessionNode> { source };
        if (position == DropPosition.After) sources.Reverse();
        var moved = new List<string>();
        string? select = null, manual = null;
        foreach (var one in sources)
        {
            // A row that cannot go there stays where it is; the others go.
            if (!SessionMoves.CanDrop(_store, one, target, position)) continue;
            var (picked, byHand, oldFolder, newFolder) = SessionMoves.Drop(_store, one, target, position);
            if (oldFolder != null && newFolder != null) MoveFoldState(oldFolder, newFolder);
            moved.Add(picked ?? one.Tag);
            select ??= picked;
            manual ??= byHand;
        }
        if (moved.Count == 0) return;
        SaveStore();
        RefreshTree();
        if (sources.Count > 1)
        {
            var nodes = moved.Select(tag => Find(_tree.Roots, tag, true)).OfType<SessionNode>().ToList();
            if (nodes.Count > 0) _tree.SetPicked(nodes, nodes[^1]);
        }
        else if (select != null && Find(_tree.Roots, select, true) is { } node) _tree.Select(node);
        if (manual != null) ShowArrangedByHand(manual);
    }

    private void ShowArrangedByHand(string folder)
        => SetStatusMessage((folder.Length > 0 ? "'" + folder + "'" : "The top level") + " now keeps the order you arrange. Sort on its menu sorts it again.");

    /// <summary>Folded folders keep their state when they move or are renamed.</summary>
    private void MoveFoldState(string oldPath, string newPath)
    {
        foreach (var tag in _collapsed.ToList())
        {
            if (!tag.StartsWith("f:", StringComparison.Ordinal)) continue;
            string path = tag.Substring(2);
            if (path == oldPath || SessionMoves.IsBelow(path, oldPath))
            {
                _collapsed.Remove(tag);
                _collapsed.Add("f:" + newPath + path.Substring(oldPath.Length));
            }
        }
        _settings.CollapsedFolders = _collapsed.OrderBy(x => x, StringComparer.Ordinal).ToList();
        _settings.Save();
    }

    /// <summary>One place up (-1) or down (1): Alt+Up, Alt+Down or the menu.</summary>
    private void MoveTreeEntry(SessionNode node, int delta)
    {
        if (SessionMoves.Info(node) is not { } info || info.Kind == 'n' || node.Parent?.IsSection == true) return;
        if (Filtering) { SetStatusMessage("Clear the search to move connections and folders up or down.", 1); return; }
        string result = SessionMoves.MoveEntry(_store, info.Kind, info.Value, delta);
        if (result.Length == 0) return;
        SaveStore();
        RefreshTree();
        if (Find(_tree.Roots, node.Tag, true) is { } moved) _tree.Select(moved);
        if (result == "manual") ShowArrangedByHand(SessionMoves.EntryFolder(_store, info.Kind, info.Value) ?? "");
    }

    private void MoveToFolder(Profile p, string folder)
    {
        if (!SessionMoves.MoveProfileToFolder(_store, p.Id, folder)) return;
        SaveStore();
        RefreshTree();
        SelectProfile(p);
    }

    // =====================================================================
    // Several connections at once (SessionTree.ps1, "Several rows at once")
    // =====================================================================
    // Ctrl+click (Cmd on a Mac) and Shift+click (a range, as in a file manager) pick rows; with the tick boxes on,
    // a box on a folder or a separator picks the connections under it. What is picked is held by the list
    // (SessionTreeView.Picked); the commands here read it as connections, folders and separators.

    /// <summary>What is picked in the list, as the commands need it.</summary>
    private sealed class TreeSelection
    {
        public List<SessionNode> Nodes = new();
        /// <summary>Every connection picked or inside a picked folder.</summary>
        public List<string> ProfileIds = new();
        /// <summary>The connections picked themselves, not inside a picked folder.</summary>
        public List<string> DirectIds = new();
        /// <summary>The picked folders that are not inside another picked one.</summary>
        public List<string> Folders = new();
        public List<string> Separators = new();
    }

    private static void ProfileIdsBelow(SessionNode node, Action<string> add)
    {
        foreach (var child in node.Children)
        {
            if (child.Kind == NodeKind.Profile) add(child.Value);
            else if (child.Kind == NodeKind.Folder) ProfileIdsBelow(child, add);
        }
    }

    private TreeSelection PickedSelection()
    {
        var sel = new TreeSelection();
        sel.Nodes = _tree.Picked.Where(SessionTreeView.IsPickable).ToList();
        var folderTags = sel.Nodes.Where(n => n.Kind == NodeKind.Folder).Select(n => n.Tag).ToHashSet(StringComparer.Ordinal);
        var seen = new HashSet<string>(StringComparer.Ordinal);
        var seenDirect = new HashSet<string>(StringComparer.Ordinal);
        foreach (var node in sel.Nodes)
        {
            bool inside = false;
            for (var up = node.Parent; up != null; up = up.Parent) if (folderTags.Contains(up.Tag)) { inside = true; break; }
            switch (node.Kind)
            {
                case NodeKind.Profile:
                    if (seen.Add(node.Value)) sel.ProfileIds.Add(node.Value);
                    if (!inside && seenDirect.Add(node.Value)) sel.DirectIds.Add(node.Value);
                    break;
                case NodeKind.Folder:
                    if (!inside) sel.Folders.Add(node.Value);
                    ProfileIdsBelow(node, id => { if (seen.Add(id)) sel.ProfileIds.Add(id); });
                    break;
                case NodeKind.Separator:
                    sel.Separators.Add(node.Value);
                    break;
            }
        }
        return sel;
    }

    /// <summary>"12 connections, 2 folders selected".</summary>
    private static string SelectionText(TreeSelection sel)
    {
        var parts = new List<string>();
        if (sel.ProfileIds.Count > 0) parts.Add(sel.ProfileIds.Count + " connection" + (sel.ProfileIds.Count != 1 ? "s" : ""));
        if (sel.Folders.Count > 0) parts.Add(sel.Folders.Count + " folder" + (sel.Folders.Count != 1 ? "s" : ""));
        if (sel.Separators.Count > 0) parts.Add(sel.Separators.Count + " separator" + (sel.Separators.Count != 1 ? "s" : ""));
        return parts.Count == 0 ? "Nothing selected" : string.Join(", ", parts) + " selected";
    }

    private List<Profile> ProfilesOf(IEnumerable<string> ids)
        => ids.Select(id => _store.Profiles.FirstOrDefault(p => p.Id == id)).OfType<Profile>().ToList();

    private string _selectionNote = "";

    /// <summary>A line in the status bar saying how many rows are picked while it is more than one.</summary>
    private void UpdateSelectionNote()
    {
        if (_tree.PickedCount > 1)
        {
            string text = SelectionText(PickedSelection());
            SetStatusMessage(text);
            _selectionNote = text;
        }
        else if (_selectionNote.Length > 0)
        {
            if (_statusLeft.Text == _selectionNote) SetStatusMessage("Ready");
            _selectionNote = "";
        }
    }

    /// <summary>The tick boxes before the rows: on, off. What is picked stays picked.</summary>
    private void ToggleSelectMode()
    {
        _tree.CheckMode = !_tree.CheckMode;
        UpdateSelectButton();
        if (_tree.CheckMode) SetStatusMessage("Check connections to select them. A box on a folder or a separator selects everything under it. " + Platform.CommandKeyName + "+click and Shift+click work too.");
        else if (_selectionNote.Length == 0) SetStatusMessage("Ready");
        _tree.Focus();
    }

    /// <summary>The button looks pressed while the tick boxes are on.</summary>
    private void UpdateSelectButton()
    {
        var t = ChromeTheme.Current;
        if (_tree.CheckMode)
        {
            _selectButton.Background = new SolidColorBrush(t.Selection);
            _selectButton.BorderBrush = new SolidColorBrush(t.Accent);
        }
        else
        {
            _selectButton.ClearValue(Button.BackgroundProperty);
            _selectButton.ClearValue(Button.BorderBrushProperty);
        }
        Avalonia.Automation.AutomationProperties.SetName(_selectButton, _tree.CheckMode ? "Hide the checkboxes" : "Show checkboxes to select several connections");
    }

    /// <summary>Open every picked connection, each in a tab of its own.</summary>
    private async Task ConnectSelection()
    {
        RefreshFromDisk();
        var profiles = ProfilesOf(PickedSelection().ProfileIds);
        if (profiles.Count == 0) { SetStatusMessage("Select connections to open.", 1); return; }
        if (profiles.Count > 10)
        {
            int answer = await Ask.Show(this, "Connect", "Open " + profiles.Count + " connections at once?\n\nEach gets a tab of its own and logs in.", null, "Cancel", "Open " + profiles.Count);
            if (answer != 1) return;
        }
        foreach (var p in profiles) Open(p);
        SetStatusMessage("Opened " + profiles.Count + " connection" + (profiles.Count != 1 ? "s" : "") + ".");
    }

    /// <summary>Change settings on every picked connection: only the settings ticked in the window are touched.</summary>
    private async Task EditSelection()
    {
        RefreshFromDisk();
        var ids = PickedSelection().ProfileIds.Where(id => _store.Profiles.Any(p => p.Id == id)).ToList();
        if (ids.Count == 0) { SetStatusMessage("Select connections to change.", 1); return; }
        var dlg = new BulkEditWindow(_store, ProfilesOf(ids));
        await dlg.ShowDialog(this);
        if (dlg.Changes == null) return;
        if (dlg.Changes.Count == 0) { SetStatusMessage("Nothing was checked, so nothing was changed."); return; }
        // What another computer saved while the window was open is kept: the change is made on the list as it is now.
        RefreshFromDisk();
        int count = BulkChanges.Set(_store, ids, dlg.Changes);
        SaveStore();
        RefreshTree();
        foreach (var t in _tabs.Where(t => ids.Contains(t.Profile.Id))) UpdateTab(t);
        UpdateLooks();
        SetStatusMessage("Changed " + string.Join(", ", dlg.Captions.Select(c => c.ToLowerInvariant())) + " on " + count + " connection" + (count != 1 ? "s" : "") + ".");
    }

    /// <summary>Pin the picked connections, or unpin them when all of them are pinned already.</summary>
    private void PinSelection()
    {
        var ids = PickedSelection().ProfileIds.Where(id => _store.Profiles.Any(p => p.Id == id)).ToList();
        if (ids.Count == 0) return;
        bool all = ids.All(id => _store.IsPinned(id));
        foreach (var id in ids) _store.SetPinned(id, !all);
        SaveStore();
        RefreshTree();
    }

    /// <summary>Put the picked connections in a folder ("" is the top level).</summary>
    private void MoveSelectionToFolder(string path)
    {
        var ids = PickedSelection().ProfileIds;
        int moved = 0;
        foreach (var id in ids) if (SessionMoves.MoveProfileToFolder(_store, id, path)) moved++;
        SaveStore();
        RefreshTree();
        SetStatusMessage("Moved " + moved + " connection" + (moved != 1 ? "s" : "") + " to " + (path.Length > 0 ? "'" + path + "'" : "the top level") + ".");
    }

    private void DuplicateSelection()
    {
        var profiles = ProfilesOf(PickedSelection().ProfileIds);
        foreach (var p in profiles) DuplicateQuietly(p);
        SaveStore();
        RefreshTree();
        SetStatusMessage("Duplicated " + profiles.Count + " connection" + (profiles.Count != 1 ? "s" : "") + ". Set their passwords if they need them.");
    }

    /// <summary>Delete every picked connection, folder (with what is in it) and separator, after one question.</summary>
    private async Task DeleteSelection()
    {
        var sel = PickedSelection();
        var folders = sel.Folders;
        var direct = sel.DirectIds.Where(id => _store.Profiles.Any(p => p.Id == id)).ToList();
        var separators = sel.Separators;
        if (direct.Count + folders.Count + separators.Count == 0) { SetStatusMessage("Nothing is selected to delete.", 1); return; }

        // Everything a picked folder holds goes with it, hidden by a search or not.
        bool InFolder(string folder, string path) => folder.Equals(path, StringComparison.OrdinalIgnoreCase) || SessionMoves.IsBelow(folder, path);
        var held = _store.Profiles.Where(p => folders.Any(path => InFolder(p.Folder, path))).Select(p => p.Id).ToHashSet(StringComparer.Ordinal);
        var total = new HashSet<string>(direct, StringComparer.Ordinal);
        total.UnionWith(held);

        var what = new List<string>();
        if (direct.Count > 0) what.Add(direct.Count + " connection" + (direct.Count != 1 ? "s" : ""));
        if (folders.Count > 0)
            what.Add(folders.Count + " folder" + (folders.Count != 1 ? "s" : "")
                + (held.Count > 0 ? " holding " + held.Count + " connection" + (held.Count != 1 ? "s" : "") : ""));
        if (separators.Count > 0) what.Add(separators.Count + " separator line" + (separators.Count != 1 ? "s" : ""));
        string said = what.Count > 1 ? string.Join(", ", what.Take(what.Count - 1)) + " and " + what[^1] : what[0];
        var names = direct.Select(id => _store.Profiles.First(p => p.Id == id).Name).Concat(folders.Select(f => "folder " + f)).ToList();
        string list = string.Join("\n", names.Take(8).Select(n => "  - " + n));
        if (names.Count > 8) list += "\n  ... and " + (names.Count - 8) + " more";
        string message = "Delete " + said + "?";
        if (list.Length > 0) message += "\n\n" + list;
        message += "\n\nThis cannot be undone. Saved passwords of the connections go too.";
        int answer = await Ask.Show(this, "Delete", message, null, "Keep", "Delete");
        if (answer != 1) return;
        if (await RemoveForGood(folders, direct, separators)) SetStatusMessage("Deleted " + said + ".");
    }

    /// <summary>Take out these folders with all they hold, these connections and these separator lines, save,
    /// and drop the passwords of what is gone. False when the list could not be saved.</summary>
    private async Task<bool> RemoveForGood(IEnumerable<string> folderPaths, IEnumerable<string> connectionIds, IEnumerable<string> separatorIds)
    {
        var folders = folderPaths.ToList();
        var direct = connectionIds.ToList();
        bool InFolder(string folder, string path) => folder.Equals(path, StringComparison.OrdinalIgnoreCase) || SessionMoves.IsBelow(folder, path);
        var total = new HashSet<string>(direct, StringComparer.Ordinal);
        total.UnionWith(_store.Profiles.Where(p => folders.Any(path => InFolder(p.Folder, path))).Select(p => p.Id));

        var keys = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var id in total)
            if (_store.Profiles.FirstOrDefault(p => p.Id == id) is { } doomed && Profile.Str(doomed.Node, "credentialKey") is { Length: > 0 } key) keys[id] = key;
        // The folder records that go, for the passwords saved on them.
        var folderRecords = _store.AllFolderPaths().Where(f => folders.Any(path => InFolder(f, path))).ToList();
        foreach (var path in folders)
        {
            foreach (var p in _store.Profiles.Where(p => InFolder(p.Folder, path)).ToList()) _store.Remove(p);
            _store.RemoveEmptyFolder(path);
        }
        foreach (var id in direct) if (_store.Profiles.FirstOrDefault(p => p.Id == id) is { } p) _store.Remove(p);
        foreach (var id in separatorIds) _store.RemoveSeparator(id);
        if (SaveStoreQuiet() is { } problem) { await Ask.Show(this, "PSTerm", "The connection list could not be saved.", problem, "OK"); RefreshTree(); return false; }
        // A password goes only when its connection is really gone: one another computer changed meanwhile is kept.
        foreach (var id in total)
        {
            if (_store.Profiles.Any(p => p.Id == id)) continue;
            SecretStore.Remove("profile:" + id);
            if (keys.TryGetValue(id, out var key) && key != "profile:" + id) SecretStore.Remove(key);
        }
        foreach (var path in folderRecords) if (_store.FolderRecord(path) == null) SecretStore.Remove("folder:" + path);
        RefreshTree();
        return true;
    }

    /// <summary>The right-click menu over several picked rows.</summary>
    private void AddSelectionEntries(List<object> entries)
    {
        var sel = PickedSelection();
        var ids = sel.ProfileIds.Where(id => _store.Profiles.Any(p => p.Id == id)).ToList();
        bool any = ids.Count > 0;
        int count = ids.Count;
        string plural = count != 1 ? "s" : "";
        entries.Add(new MenuItem { Header = SelectionText(sel), IsEnabled = false });
        entries.Add(new Separator());
        entries.Add(MenuEntry("Connect (" + count + ")", () => _ = ConnectSelection(), any, "Open the " + count + " connection" + plural + ", each in a tab of its own (Enter)."));
        entries.Add(MenuEntry("Change settings...", () => _ = EditSelection(), any, "Change one setting, or several, on all of them at once. Only the settings you check are changed (F2)."));
        entries.Add(MenuEntry("Duplicate", DuplicateSelection, any, "Make a copy of each (without passwords)."));
        bool allPinned = any && ids.All(id => _store.IsPinned(id));
        entries.Add(MenuEntry(allPinned ? "Unpin" : "Pin to top", PinSelection, any, "Keep them in the Pinned list at the top, or take them out of it."));

        var move = new MenuItem { Header = "Move to folder", IsEnabled = any && sel.Folders.Count == 0 };
        ToolTip.SetTip(move, sel.Folders.Count > 0 ? "A folder is selected as well: drag the rows to move them." : "Put all of them in another folder. You can also drag them there.");
        var folders = new List<object> { MenuEntry("(top level)", () => MoveSelectionToFolder("")) };
        foreach (var f in _store.AllFolderPaths()) { string target = f; folders.Add(MenuEntry(MenuText(f), () => MoveSelectionToFolder(target))); }
        move.ItemsSource = folders;
        entries.Add(move);

        var dns = ProfilesOf(ids).Where(p => p.Type is "SSH" or "Telnet").ToList();
        entries.Add(MenuEntry("Check names in DNS...", () => _ = CheckDns("", null, dns), dns.Count > 0,
            "Look these connections up in DNS: offers the names DNS gives their addresses, new addresses for names that moved, and lists names DNS does not know."));
        entries.Add(new Separator());
        entries.Add(MenuEntry("Export...", () => _ = ExportSessions("Selection", string.Join(",", ids)), any, "Save these connections to a file you can share. Passwords are not included."));
        entries.Add(MenuEntry("Select only this one", () => _tree.NarrowSelection(), true, "Back to the row with the focus (Esc)."));
        entries.Add(MenuEntry("Delete", () => _ = DeleteSelection(), true, "Delete everything selected, after one question (Del)."));
    }

    private async Task RenameFolder(string path)
    {
        string leaf = ProfileStore.SplitFolder(path).Last();
        string? name = await Ask.Input(this, "Rename folder", "New name for '" + path + "':", leaf, "A slash makes folders inside folders: Lab/Switches.");
        if (string.IsNullOrWhiteSpace(name)) return;
        string parent = ProfileStore.ParentFolder(path);
        string target = ProfileStore.JoinFolder(ProfileStore.SplitFolder(parent).Concat(ProfileStore.SplitFolder(name.Trim())));
        if (!SessionMoves.RenameFolder(_store, path, target)) return;
        MoveFoldState(path, target);
        SaveStore();
        RefreshTree();
        if (Find(_tree.Roots, "f:" + target, true) is { } node) _tree.Select(node);
    }

    private async Task RenameSeparator(string id)
    {
        RefreshFromDisk();
        var line = _store.Separators().FirstOrDefault(s => Profile.Str(s, "id") == id);
        if (line == null) return;
        string? label = await Ask.Input(this, "Rename separator", "Label (leave empty for a plain line):", Profile.Str(line, "label"));
        if (label == null) return;
        line = _store.Separators().FirstOrDefault(s => Profile.Str(s, "id") == id);
        if (line == null) return;
        line["label"] = label.Trim();
        SaveStore();
        RefreshTree();
        if (Find(_tree.Roots, "s:" + id, true) is { } node) _tree.Select(node);
    }

    /// <summary>"Connect as": the saved credentials, or another user name, for one connection this once.</summary>
    private MenuItem ConnectAsMenu(Profile profile)
    {
        var items = new List<object>();
        foreach (var credential in _store.Credentials())
        {
            var c = credential;
            string name = Profile.Str(c, "name"), user = Profile.Str(c, "username");
            var m = MenuEntry((user.Length > 0 ? name + "  (" + user + ")" : name + "  (password only)").Replace("_", "__"), () => ConnectAs(profile.Id, Profile.Str(c, "id"), ""));
            items.Add(m);
        }
        if (items.Count > 0) items.Add(new Separator());
        if (profile.Type == "SSH") items.Add(MenuEntry("Other user...", () => _ = ConnectAsOther(profile)));
        items.Add(MenuEntry("Manage credentials", ShowCredentialManager));
        var menu = new MenuItem { Header = "Connect as", ItemsSource = items };
        ToolTip.SetTip(menu, "Log in with another saved credential or user name, just this once. The connection is not changed.");
        return menu;
    }

    private async Task ConnectAsOther(Profile profile)
    {
        string? user = await Ask.Input(this, "Connect as", "User name to log in to " + Profile.Str(profile.Section("ssh"), "host") + " with:", "",
            "The password is asked for by the device, in the terminal. No saved password is used.");
        if (!string.IsNullOrWhiteSpace(user)) ConnectAs(profile.Id, "", user.Trim());
    }

    /// <summary>Open a saved connection with another login, this once (Connect-PSTermProfileAs): a saved
    /// credential, or a user name whose password is typed at the prompt. The saved connection is not changed.</summary>
    internal void ConnectAs(string id, string credentialId, string user)
    {
        var saved = _store.Profiles.FirstOrDefault(p => p.Id == id);
        if (saved == null) return;
        var copy = new Profile((System.Text.Json.Nodes.JsonObject)saved.Node.DeepClone());
        copy.Node["credentialKey"] = "";
        if (credentialId.Length > 0)
        {
            copy.Node["loginCredentialId"] = credentialId;
            var credential = _store.Credentials().FirstOrDefault(c => Profile.Str(c, "id") == credentialId);
            if (credential != null && Profile.Str(credential, "username").Length > 0) copy.Section("ssh")["user"] = "";
        }
        else
        {
            copy.Node["loginCredentialId"] = "";
            copy.Section("ssh")["user"] = user;
            copy.Node["askPassword"] = true;
        }
        Open(copy);
    }

    /// <summary>Check the connections of a folder and its subfolders, or one connection, against DNS.</summary>
    private async Task CheckDns(string folder, Profile? one = null, IReadOnlyList<Profile>? many = null)
    {
        RefreshFromDisk();
        var profiles = many != null ? many.ToArray() : one != null ? new[] { one }
            : _store.Profiles.Where(p => p.Folder.Equals(folder, StringComparison.OrdinalIgnoreCase) || p.Folder.StartsWith(folder + "/", StringComparison.OrdinalIgnoreCase)).ToArray();
        var entries = DnsCheck.Entries(_store, profiles);
        if (entries.Count == 0) { SetStatusMessage("There are no SSH or Telnet connections here to check.", 1); return; }
        var dlg = new DnsCheckWindow(entries);
        await dlg.ShowDialog(this);
        if (dlg.Result == null || dlg.Result.Count == 0) return;
        RefreshFromDisk();
        var (renamed, moved) = DnsCheck.Apply(_store, dlg.Result);
        if (renamed + moved > 0)
        {
            SaveStore();
            RefreshTree();
            foreach (var t in _tabs) UpdateTab(t);
        }
        SetStatusMessage("DNS check: " + renamed + " renamed, " + moved + (moved == 1 ? " new address, " : " new addresses, ") + dlg.Found!.Count(f => f.Kind == DnsKind.NotFound) + " not found.");
    }

    private void AddSeparator(string folder, char afterKind = '\0', string afterValue = "")
    {
        RefreshFromDisk();
        string id = SessionMoves.AddSeparator(_store, folder, afterKind, afterValue);
        SaveStore();
        RefreshTree();
        if (Find(_tree.Roots, "s:" + id, true) is { } node) _tree.Select(node);
    }

    private void RemoveSeparator(string id)
    {
        RefreshFromDisk();
        _store.RemoveSeparator(id);
        SaveStore();
        RefreshTree();
    }

    private void AddStarterConnections()
    {
        RefreshFromDisk();
        int added = _store.AddStarterConnections();
        if (added > 0) SaveStore();
        RefreshTree();
        SetStatusMessage(added > 0 ? "Added " + CountText(added, "default connection") + " in the folders Local and Serial." : "The default connections are in the list already.");
    }

    private async Task ScanNetwork(string folder)
    {
        RefreshFromDisk();
        var dlg = new NetworkScanWindow(_store, folder);
        await dlg.ShowDialog(this);
        if (dlg.Picked == null) return;
        // Not twice what another computer added while this window was open. What was listed already when the
        // scan found it, and is checked all the same, is meant.
        RefreshFromDisk();
        var picked = dlg.Picked.Where(f => dlg.KnownWhenFound.Contains(f) || NetworkScan.Known(_store, f).Length == 0).ToList();
        int added = NetworkScan.Add(_store, picked, dlg.Folder);
        SaveStore();
        RefreshTree();
        SetStatusMessage("Added " + CountText(added, "connection") + " from the scan" + (dlg.Folder.Length > 0 ? " to '" + dlg.Folder + "'" : "") + ".");
    }

    private void SetSort(string folder, string by, bool descending)
    {
        SessionMoves.SetFolderSort(_store, folder, by, descending);
        SaveStore();
        RefreshTree();
    }

    /// <summary>Move up and down, then how the folder holding the entry (or the folder itself) is sorted.</summary>
    private void AddArrangeEntries(List<object> entries, SessionNode node, string sortFolder)
    {
        if (SessionMoves.Info(node) is not { } info || info.Kind == 'n' || node.Parent?.IsSection == true) return;
        var siblings = node.Parent?.Children ?? _tree.Roots.Where(r => !r.IsSection).ToList();
        int index = siblings.IndexOf(node);
        string note = Filtering ? " Clear the search first." : "";
        entries.Add(MenuEntry("Move up", () => MoveTreeEntry(node, -1), index > 0 && !Filtering, "One place up (" + Platform.AltKeyName + "+Up). You can also drag it." + note));
        entries.Add(MenuEntry("Move down", () => MoveTreeEntry(node, 1), index >= 0 && index < siblings.Count - 1 && !Filtering, "One place down (" + Platform.AltKeyName + "+Down). You can also drag it." + note));

        if (info.Kind != 's')
            // In the folder that holds the entry (for a folder, not the one that is sorted here: itself).
            entries.Add(MenuEntry("Add separator below", () => AddSeparator(SessionMoves.EntryFolder(_store, info.Kind, info.Value) ?? "", info.Kind, info.Value), !Filtering,
                "A line below this, with a label if you like. Sorting keeps to each side of a line." + note));
        entries.Add(SortMenu(sortFolder));
    }

    /// <summary>How a folder ("" the top level) is sorted.</summary>
    private MenuItem SortMenu(string sortFolder)
    {
        var current = SessionTreeModel.FolderSort(_store, sortFolder);
        var record = sortFolder.Length > 0 ? _store.FolderRecord(sortFolder) : _store.RootRecord;
        string own = record == null ? "" : Profile.Str(record, "sort");
        var sort = new MenuItem { Header = "Sort " + (sortFolder.Length > 0 ? "'" + MenuText(ProfileStore.SplitFolder(sortFolder).Last()) + "'" : "the top level") };
        ToolTip.SetTip(sort, "How the connections and folders in it are ordered.");
        var items = new List<object>();
        if (sortFolder.Length > 0)
        {
            var like = MenuEntry("Like the folder above", () => SetSort(sortFolder, "", current.Descending));
            like.ToggleType = MenuItemToggleType.Radio; like.IsChecked = own.Length == 0;
            items.Add(like);
        }
        foreach (var (by, text) in new[] { ("name", "By name"), ("host", "By host name"), ("ip", "By IP address"), ("type", "By type"), ("manual", "By hand (drag to arrange)") })
        {
            string b = by;
            var m = MenuEntry(text, () => SetSort(sortFolder, b, current.Descending));
            m.ToggleType = MenuItemToggleType.Radio;
            m.IsChecked = own == by || (own.Length == 0 && sortFolder.Length == 0 && by == "name");
            items.Add(m);
        }
        items.Add(new Separator());
        var down = MenuEntry("Descending (Z to A, high to low)", () => SetSort(sortFolder, current.By, !current.Descending));
        down.ToggleType = MenuItemToggleType.CheckBox; down.IsChecked = current.Descending;
        items.Add(down);
        sort.ItemsSource = items;
        return sort;
    }

    private static SessionNode? FirstProfile(IEnumerable<SessionNode> nodes)
    {
        foreach (var n in nodes)
        {
            if (n.Kind is NodeKind.Profile or NodeKind.Port) return n;
            var below = FirstProfile(n.Children);
            if (below != null) return below;
        }
        return null;
    }

    private void SelectProfile(Profile p)
    {
        var node = Find(_tree.Roots, "p:" + p.Id, skipPinned: true) ?? Find(_tree.Roots, "p:" + p.Id, skipPinned: false);
        if (node != null) _tree.Select(node);
    }

    private static SessionNode? Find(IEnumerable<SessionNode> nodes, string tag, bool skipPinned)
    {
        foreach (var n in nodes)
        {
            if (skipPinned && n.Kind == NodeKind.PinnedSection) continue;
            if (n.Tag == tag) return n;
            var below = Find(n.Children, tag, skipPinned);
            if (below != null) return below;
        }
        return null;
    }

    /// <summary>The folder a new connection goes in: the selected folder, or the selected connection's.</summary>
    private string SelectedFolder()
    {
        var n = _tree.Selected;
        if (n == null) return "";
        if (n.Kind == NodeKind.Folder) return n.Value;
        if (n.Kind == NodeKind.Profile && n.Parent?.Kind != NodeKind.PinnedSection) return n.Profile?.Folder ?? "";
        return "";
    }

    private void UpdateTreeButtons()
    {
        if (_tree.PickedCount > 1)
        {
            // Several picked: the buttons act on all of them.
            var sel = PickedSelection();
            bool any = sel.ProfileIds.Count > 0;
            _editButton.IsEnabled = any;
            _pinButton.IsEnabled = any;
            _pinButton.Content = any && sel.ProfileIds.All(id => _store.IsPinned(id)) ? "Unpin" : "Pin";
            _deleteButton.IsEnabled = sel.DirectIds.Count + sel.Folders.Count + sel.Separators.Count > 0;
            UpdateSelectionNote();
            return;
        }
        var n = _tree.Selected;
        bool profile = n?.Kind == NodeKind.Profile;
        _editButton.IsEnabled = profile;
        _pinButton.IsEnabled = profile;
        _pinButton.Content = profile && _store.IsPinned(n!.Value) ? "Unpin" : "Pin";
        _deleteButton.IsEnabled = profile || n?.Kind == NodeKind.Folder;
        UpdateSelectionNote();
    }

    private void Activate(SessionNode node)
    {
        if (_tree.PickedCount > 1 && _tree.IsPicked(node)) { _ = ConnectSelection(); return; }
        if (node.Profile != null) Open(node.Profile);
        else if (node.Kind == NodeKind.Port) OpenDetectedPort(node.Value, _settings.DetectedPortBaud);
    }

    private void ShowTreeMenu(SessionNode? node, Point at)
    {
        var entries = new List<object>();
        MenuItem Entry(string header, Action action, bool enabled = true, string? tip = null)
        {
            var m = new MenuItem { Header = header, IsEnabled = enabled };
            if (tip != null) ToolTip.SetTip(m, tip);
            m.Click += (_, _) => action();
            entries.Add(m);
            return m;
        }

        if (node != null && _tree.PickedCount > 1 && _tree.IsPicked(node)) AddSelectionEntries(entries);
        else if (node?.Profile is { } p)
        {
            Entry("Connect", () => Open(p));
            if (p.Type is "SSH" or "Telnet") entries.Add(ConnectAsMenu(p));
            Entry("Edit...", () => _ = Edit(p));
            Entry("Duplicate", () => Duplicate(p));
            if (p.Type is "SSH" or "Telnet") Entry("Check name in DNS...", () => _ = CheckDns("", p), tip: "Look this connection up in DNS: its name for its address, or the address for its name.");
            Entry(_store.IsPinned(p.Id) ? "Unpin" : "Pin to top", () => TogglePin(p));
            if (_store.Profiles.Contains(p))
            {
                var move = new MenuItem { Header = "Move to folder" };
                ToolTip.SetTip(move, "Put this connection in another folder. You can also drag it there.");
                var folders = new List<object>();
                var top = MenuEntry("(top level)", () => MoveToFolder(p, ""), p.Folder.Length > 0);
                folders.Add(top);
                foreach (var f in _store.AllFolderPaths()) { string target = f; folders.Add(MenuEntry(MenuText(f), () => MoveToFolder(p, target), f != p.Folder)); }
                move.ItemsSource = folders;
                entries.Add(move);
                entries.Add(new Separator());
                AddArrangeEntries(entries, node, p.Folder);
            }
            entries.Add(new Separator());
            if (_store.Profiles.Contains(p)) Entry("Export...", () => _ = ExportSessions("Profile", p.Id), tip: "Save this connection to a file you can share. The password is not included.");
            Entry("Delete", () => _ = DeleteNode(node));
        }
        else if (node?.Kind == NodeKind.Separator)
        {
            Entry("Rename...", () => _ = RenameSeparator(node.Value), tip: "The label on the line, such as \"Core\" or \"Access\"; empty for a plain line (F2).");
            entries.Add(new Separator());
            AddArrangeEntries(entries, node, SessionMoves.EntryFolder(_store, 's', node.Value) ?? "");
            entries.Add(new Separator());
            Entry("Remove separator", () => RemoveSeparator(node.Value), tip: "Take the line away. The connections stay where they are.");
        }
        else if (node?.Kind == NodeKind.Folder)
        {
            string path = node.Value;
            bool hasConnections = false;
            ProfileIdsBelow(node, _ => hasConnections = true);
            Entry("Open all in a tab group", () => _ = OpenFolderAsGroup(node), hasConnections, "Open every connection in this folder and its subfolders, each in a tab, together in a group named after the folder.");
            entries.Add(new Separator());
            Entry("New connection here...", () => _ = NewConnection(path));
            Entry("New subfolder...", () => _ = NewFolder(path));
            Entry("Rename...", () => _ = RenameFolder(path), tip: "Rename the folder; its connections and subfolders go with it. A slash moves it: Lab/Old.");
            Entry("Folder settings...", () => _ = EditFolderSettings(path), tip: "What new connections in this folder start with, and what its connections follow: colors, DNS domain, user name and password, accepting new host keys.");
            Entry("Scan for SSH into this folder...", () => _ = ScanNetwork(path), tip: "Find SSH servers in an address range and add them to this folder.");
            Entry(node.Expanded ? "Collapse" : "Expand", () => _tree.Toggle(node));
            Entry("Check names in DNS...", () => _ = CheckDns(path), tip: "Look up the connections in this folder and its subfolders in DNS: offers the names DNS gives their addresses, new addresses for names that moved, and lists names DNS does not know. Uses the folder's DNS domain.");
            entries.Add(new Separator());
            AddArrangeEntries(entries, node, path);
            entries.Add(new Separator());
            Entry("Export folder...", () => _ = ExportSessions("Folder", path), tip: "Save this folder, its settings and its connections to a file you can share.");
            Entry("Import CSV into this folder...", () => _ = ImportCsv(folder: path));
            entries.Add(new Separator());
            Entry("Collapse all folders", () => SetAllFolders(true), tip: "Fold every folder in the list.");
            Entry("Expand all folders", () => SetAllFolders(false), tip: "Open every folder in the list.");
            entries.Add(new Separator());
            Entry("Delete folder", () => _ = DeleteNode(node));
        }
        else if (node?.Kind == NodeKind.Port)
        {
            string port = node.Value;
            Entry("Open " + SessionTreeModel.PortLabel(port), () => OpenDetectedPort(port, _settings.DetectedPortBaud), tip: "Open the port now. Nothing is saved.");
            var speeds = new MenuItem { Header = "Open at" };
            var list = new List<object>();
            foreach (int baud in new[] { 1200, 2400, 4800, 9600, 19200, 38400, 57600, 115200 })
            {
                var m = new MenuItem { Header = baud + " baud" };
                int b = baud;
                m.Click += (_, _) => OpenDetectedPort(port, b);
                list.Add(m);
            }
            speeds.ItemsSource = list;
            entries.Add(speeds);
            Entry("Save as connection...", () => _ = SaveDetectedPort(port), tip: "Keep this port as a saved connection so you can set its speed and options.");
        }
        else if (node == null)
        {
            Entry("New connection...", () => _ = NewConnection(""));
            Entry("New folder...", () => _ = NewFolder(""));
            Entry("Collapse all folders", () => SetAllFolders(true), tip: "Fold every folder in the list.");
            Entry("Expand all folders", () => SetAllFolders(false), tip: "Open every folder in the list.");
            entries.Add(new Separator());
            Entry(_tree.CheckMode ? "Hide checkboxes" : "Select several", ToggleSelectMode, tip: "Show checkboxes in front of the rows to select several connections, then open, change, move or delete them together.");
            Entry("Select all connections", () => { _tree.PickAllConnections(); _tree.Focus(); }, tip: "Select every connection in the list (" + Platform.CommandKeyName + "+A).");
            entries.Add(new Separator());
            entries.Add(SortMenu(""));
            Entry("Add separator", () => AddSeparator(""), !Filtering, "A line at the end of the top level, with a label if you like. Sorting keeps to each side of a line.");
            entries.Add(new Separator());
            Entry("Scan network for SSH...", () => _ = ScanNetwork(""), tip: "Find SSH servers in an address range and add them as connections.");
            Entry("Import from CSV...", () => _ = ImportCsv(), tip: "Create connections from a spreadsheet export.");
            Entry("Import PSTerm session file...", () => _ = ImportSessions());
            Entry("Add default connections", AddStarterConnections, tip: "A shell on this computer in the folder Local, and a serial console on the first available port in the folder Serial. Only those missing are added.");
        }
        if (entries.Count == 0) return;
        _treeMenu = new ContextMenu { ItemsSource = entries };
        // From the keyboard the menu opens under its row, not where the mouse happens to be.
        if (_tree.MenuAnchor is { } row) { _treeMenu.Placement = PlacementMode.BottomEdgeAlignedLeft; _treeMenu.PlacementRect = row; }
        _treeMenu.Open(_tree);
    }

    /// <summary>The session list's menu as it was last opened (the tests read it).</summary>
    private ContextMenu? _treeMenu;

    private void FocusSearch()
    {
        if (!_sidebar.IsVisible) SetSidebar(true);
        _searchBox.Focus();
        _searchBox.SelectAll();
    }

    private void FocusQuickConnect()
    {
        _quickBox.Focus();
        _quickBox.SelectAll();
    }

    private void SaveStore()
    {
        if (SaveStoreQuiet() is { } problem) _ = Ask.Show(this, "PSTerm", "The connection list could not be saved.", problem, "OK");
    }

    /// <summary>Saves the connection list; returns what went wrong, or null.</summary>
    private string? SaveStoreQuiet()
    {
        if (_storeError != null) return "The connection list could not be read when PSTerm started, so it is not saved.";
        try { _store.Save(); return null; }
        catch (Exception ex) { return ex.Message; }
    }

    // =====================================================================
    // Credentials, snippets and broadcast (src/Ui/Tools.ps1)
    // =====================================================================

    private void OpenRibbonMenu(Rect anchor, List<object> entries)
    {
        var menu = new ContextMenu
        {
            ItemsSource = entries,
            Placement = PlacementMode.BottomEdgeAlignedLeft,
            PlacementRect = anchor,
        };
        menu.Open(_ribbon);
    }

    private static MenuItem MenuEntry(string header, Action action, bool enabled = true, string? tip = null)
    {
        var m = new MenuItem { Header = header, IsEnabled = enabled };
        if (tip != null) ToolTip.SetTip(m, tip);
        m.Click += (_, _) => action();
        return m;
    }

    /// <summary>The Credentials drop-down: send a saved user name or password to the terminal.</summary>
    private void ShowCredentialMenu(Rect anchor)
    {
        bool live = _active?.IsLive == true;
        var entries = new List<object>();
        var creds = _store.Credentials().ToList();
        if (creds.Count == 0) entries.Add(new MenuItem { Header = "No credentials saved yet", IsEnabled = false });
        foreach (var c in creds)
        {
            var credential = c;
            string name = Profile.Str(c, "name"), user = Profile.Str(c, "username");
            if (user.Length > 0)
                entries.Add(MenuEntry(MenuText(name + ": send user name  (" + user + ")"), () => SendCredential(credential, false), live, "Type the user name and press Enter."));
            entries.Add(MenuEntry(MenuText(name + ": send password"), () => SendCredential(credential, true), live, "Type the saved secret and press Enter."));
        }
        entries.Add(new Separator());
        entries.Add(MenuEntry("Manage credentials", ShowCredentialManager));
        OpenRibbonMenu(anchor, entries);
    }

    private void SendCredential(System.Text.Json.Nodes.JsonObject credential, bool secret)
    {
        var tab = _active;
        if (tab == null || !tab.IsLive) return;
        string? text = secret ? SecretStore.Get(Profile.Str(credential, "secretKey")) : Profile.Str(credential, "username");
        if (string.IsNullOrEmpty(text))
        {
            SetStatusMessage("'" + Profile.Str(credential, "name") + "' has no saved " + (secret ? "password that can be read here" : "user name") + ".", 1);
            return;
        }
        tab.Send(text + "\r");
        FocusTerminal();
    }

    private void ShowCredentialManager()
    {
        RefreshFromDisk();
        var w = new CredentialManager(_store, SaveStoreQuiet);
        w.Closed += (_, _) => RefreshTree();
        _ = w.ShowDialog(this);
    }

    /// <summary>The Snippets drop-down: send a saved block to the active tab.</summary>
    private void ShowSnippetMenu(Rect anchor)
    {
        var tab = _active;
        bool live = tab?.IsLive == true;
        var entries = new List<object>();
        if (tab != null && _snippetRuns.TryGetValue(tab, out var running))
        {
            entries.Add(MenuEntry("Stop '" + MenuText(running.Name) + "'", () => StopSnippet(tab, "Stopped."), true, running.Message));
            entries.Add(new Separator());
        }
        var snippets = Snippets.Load();
        if (snippets.Count == 0) entries.Add(new MenuItem { Header = "No snippets saved yet", IsEnabled = false });
        foreach (var s in snippets)
        {
            var snippet = s;
            string first = Snippets.Lines(s.Text).FirstOrDefault() ?? "";
            entries.Add(MenuEntry(MenuText(s.Name), () => _ = InvokeSnippet(snippet), live, first.Length > 0 ? "Starts with: " + first : "An empty snippet."));
        }
        entries.Add(new Separator());
        entries.Add(MenuEntry("Manage snippets", ShowSnippetManager));
        entries.Add(MenuEntry("Scratchpad", ShowScratchpad, tip: "A place to write or paste lines and send them one by one. Nothing in it is saved to disk."));
        entries.Add(SnippetBarMenuItem());
        OpenRibbonMenu(anchor, entries);
    }

    private ScratchpadWindow? _scratchpad;
    /// <summary>What the scratchpad held when it was closed: kept in memory only, never written to disk.</summary>
    private string _scratchpadText = "";

    /// <summary>The scratchpad, beside the main window; one at a time.</summary>
    private void ShowScratchpad()
    {
        if (_scratchpad != null) { _scratchpad.Activate(); return; }
        var pad = new ScratchpadWindow(_scratchpadText, _settings.FontSize, () => _active);
        _scratchpad = pad;
        pad.Closed += (_, _) => { _scratchpadText = pad.Text; _scratchpad = null; };
        pad.PlaceBeside(this);
        pad.Show(this);
    }

    private void ShowSnippetManager() => ShowSnippetManager("");

    private void ShowSnippetManager(string select)
    {
        var w = new SnippetManager(id => _settings.SnippetButtons.Contains(id), (id, pin) => ChangeSnippetBar(id, pin ? PinAction.Pin : PinAction.Unpin), select);
        w.Changed += message => { SetStatusMessage(message); UpdateSnippetBar(); };
        _ = w.ShowDialog(this);
    }

    private readonly Dictionary<TerminalTab, SnippetRun> _snippetRuns = new();
    private DispatcherTimer? _snippetTimer;

    /// <summary>For the tests: send without the question.</summary>
    internal bool SkipSnippetConfirm { get; set; }

    /// <summary>Fill in a snippet's variables, show exactly what will be sent, and send it (Invoke-PSTermSnippet).</summary>
    private async Task InvokeSnippet(Snippet snippet, bool byKey = false)
    {
        var tab = _active;
        if (tab == null || !tab.IsLive) { SetStatusMessage("There is no open connection to send the snippet to.", 1); return; }

        var values = Snippets.Builtins(tab.Profile);
        var ask = Snippets.Variables(snippet.Text).Where(v => !values.ContainsKey(v)).ToList();
        if (ask.Count > 0)
        {
            var given = await SnippetManager.AskValues(this, snippet.Name, ask);
            if (given == null) return;
            foreach (var kv in given) values[kv.Key] = kv.Value;
        }

        List<string> preview;
        List<SnippetStep>? steps = null;
        string sendText;
        try
        {
            if (SnippetRun.HasDirective(snippet.Text))
            {
                steps = SnippetRun.Parse(snippet.Text, values);
                preview = SnippetRun.Describe(steps).ToList();
                sendText = string.Join("\n", steps.Where(x => x.Kind == "send").SelectMany(x => x.Lines));
            }
            else
            {
                preview = Snippets.Lines(Snippets.Expand(snippet.Text, values));
                sendText = string.Join("\n", preview);
            }
        }
        catch (InvalidOperationException ex)
        {
            await Ask.Show(this, "Snippet", ex.Message, null, "OK");
            return;
        }
        if (preview.Count == 0) { SetStatusMessage("The snippet has nothing to send.", 1); return; }

        // Exactly what will be typed, and a word about anything that can interrupt service.
        string shown = string.Join("\n", preview.Take(14)) + (preview.Count > 14 ? "\n... and " + (preview.Count - 14) + " more lines" : "");
        string warning = PasteGuard.Warning(sendText);
        // A snippet on keys is sent at once; one that can interrupt service is still asked about.
        if (!SkipSnippetConfirm && !(byKey && warning.Length == 0))
        {
            string question = steps != null
                ? "Run '" + snippet.Name + "' on '" + tab.Title + "'? It types and waits as shown."
                : "Send " + preview.Count + " line" + (preview.Count != 1 ? "s" : "") + " to '" + tab.Title + "'? Each one is typed and run, as if you had entered it.";
            int answer = await Ask.Show(this, snippet.Name, question + (warning.Length > 0 ? "\n\n" + warning : ""), shown, "Cancel", "Send");
            if (answer != 1) return;
        }
        if (!tab.IsLive) { SetStatusMessage("The connection closed before the snippet was sent.", 1); return; }

        if (steps != null)
        {
            StartSnippetRun(tab, new SnippetRun { Name = snippet.Name, Steps = steps });
            return;
        }
        tab.SendBlock(string.Join("\r", preview) + "\r");
        FocusTerminal();
        SetStatusMessage("Sent '" + snippet.Name + "' (" + preview.Count + " line" + (preview.Count != 1 ? "s" : "") + ").");
    }

    /// <summary>A snippet with @ lines runs step by step on a timer; it holds no thread.</summary>
    private void StartSnippetRun(TerminalTab tab, SnippetRun run)
    {
        StopSnippet(tab, null);
        Dispatcher.UIThread.Post(() => _broadcast?.Refresh());
        _snippetRuns[tab] = run;
        if (_snippetTimer == null)
        {
            _snippetTimer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(100) };
            _snippetTimer.Tick += (_, _) => StepSnippets();
        }
        _snippetTimer.Start();
        StepSnippets();
        FocusTerminal();
    }

    private readonly System.Diagnostics.Stopwatch _clock = System.Diagnostics.Stopwatch.StartNew();

    private void StepSnippets()
    {
        foreach (var (tab, run) in _snippetRuns.ToList())
        {
            if (!tab.IsLive) { StopSnippet(tab, "The connection closed; the snippet stopped."); continue; }
            run.Step(tab.ScreenTail(), tab.View.OutputCount, _clock.ElapsedMilliseconds, text => tab.Send(text), name =>
            {
                var credential = _store.Credentials().FirstOrDefault(c => string.Equals(Profile.Str(c, "name"), name, StringComparison.OrdinalIgnoreCase));
                return credential == null ? null : SecretStore.Get(Profile.Str(credential, "secretKey"));
            });
            if (run.Status == "Running") { if (tab == _active) SetStatusMessage("'" + run.Name + "': " + run.Message); continue; }
            _snippetRuns.Remove(tab);
            if (tab == _active || run.Status == "Failed")
                SetStatusMessage("'" + run.Name + "': " + run.Message, run.Status == "Failed" ? 1 : 0);
        }
        if (_snippetRuns.Count == 0) _snippetTimer?.Stop();
    }

    private void StopSnippet(TerminalTab tab, string? message)
    {
        if (!_snippetRuns.Remove(tab, out var run)) return;
        run.Status = "Stopped";
        if (message != null) SetStatusMessage("'" + run.Name + "': " + message, 1);
    }

    private BroadcastWindow? _broadcast;
    private readonly List<string> _broadcastHistory = new();

    /// <summary>The broadcast window stays open beside the main window, so several lines can follow.</summary>
    private void ShowBroadcast()
    {
        if (_broadcast != null) { _broadcast.Refresh(); _broadcast.Activate(); return; }
        _broadcast = new BroadcastWindow(() => _tabs, _broadcastHistory);
        _broadcast.Closed += (_, _) => _broadcast = null;
        _broadcast.Show(this);
    }

    private PluginWindow? _pluginWindow;

    /// <summary>The Plugins window, beside the main window; one at a time.</summary>
    private void ShowPlugins()
    {
        if (_pluginWindow != null) { _pluginWindow.Activate(); return; }
        _pluginWindow = new PluginWindow(() => _store, PluginTargets);
        _pluginWindow.Closed += (_, _) => _pluginWindow = null;
        _pluginWindow.Show(this);
    }

    private RolloutWindow? _rolloutWindow;

    /// <summary>The Rollout window, beside the main window; one at a time.</summary>
    private BackupCompareWindow? _backupWindow;

    /// <summary>Compare backups, beside the main window; one at a time.</summary>
    private void ShowBackupCompare()
    {
        if (_backupWindow != null) { _backupWindow.Activate(); return; }
        _backupWindow = new BackupCompareWindow();
        _backupWindow.Closed += (_, _) => _backupWindow = null;
        _backupWindow.Show(this);
    }

    private TftpWindow? _tftpWindow;

    /// <summary>The TFTP server's window, beside the main window; one at a time. It stops the server when closed.</summary>
    private void ShowTftpServer()
    {
        if (_tftpWindow != null) { _tftpWindow.Activate(); return; }
        _tftpWindow = new TftpWindow();
        _tftpWindow.Closed += (_, _) => _tftpWindow = null;
        _tftpWindow.Show(this);
    }

    private string _profileName = DataPaths.ProfileName;

    /// <summary>The window's title: the tab, PSTerm, and the profile when it is not the default one (as on Windows).</summary>
    private string WindowTitle(string? tab)
    {
        string title = string.IsNullOrEmpty(tab) ? "PSTerm" : tab + " - PSTerm";
        return _profileName.Length > 0 ? title + " - " + _profileName : title;
    }

    /// <summary>
    /// At start, and after changing the profile folder: ask for the master password if this computer does not
    /// have it yet, or put the passwords only this computer has under it (Request-PSTermUnlock).
    /// </summary>
    private async Task RequestUnlock()
    {
        try
        {
            switch (Vault.State)
            {
                case VaultState.Locked:
                    if (SkipUnlockQuestion) return;
                    string done = await MasterPasswordWindow.Ask(this);
                    if (done.Length > 0) SetStatusMessage(done);
                    break;
                case VaultState.Unlocked:
                    await Task.Run(Vault.Update);
                    break;
            }
        }
        catch (Exception ex) { SetStatusMessage("The saved passwords could not be opened: " + ex.Message, 1); }
    }

    /// <summary>For the tests: no master password question at start.</summary>
    public static bool SkipUnlockQuestion { get; set; }

    private async Task ShowMasterPassword()
    {
        string done = await MasterPasswordWindow.Ask(this);
        if (done.Length > 0) SetStatusMessage(done);
    }

    // ---- profile folders (Settings > Profile folder, Shell > Profile; src/Ui/Tools.ps1 on Windows) ----

    /// <summary>Shell > Profile: the profile folders on the list, a tick on the one in use.</summary>
    private NativeMenuItem ProfileMenu()
    {
        var list = DataPaths.ProfileList();
        var current = list.FirstOrDefault(e => e.Current);
        var items = new List<NativeMenuItemBase>();
        foreach (var entry in list)
        {
            var e = entry;
            var item = new NativeMenuItem(e.Folder.Length > 0 ? MenuText(e.Name) : "Default (Profiles in the PSTerm folder)")
            {
                ToggleType = MenuItemToggleType.CheckBox,
                IsChecked = e.Current,
                ToolTip = DataPaths.Resolve(e.Folder),
            };
            if (!e.Current) item.Click += (_, _) => _ = SetNewProfileFolder(e.Folder, e.Name, quiet: true);
            items.Add(item);
        }
        items.Add(new NativeMenuItemSeparator());
        items.Add(Item("Add a Profile Folder...", () => _ = AddProfileFolder()));
        var others = list.Where(e => e.Folder.Length > 0 && !e.Current).ToList();
        if (others.Count > 0)
            items.Add(Sub("Take off the List", others.Select(e => (NativeMenuItemBase)Item(MenuText(e.Name), () => TakeOffProfileList(e.Folder))).ToArray()));
        return Sub(current is { Folder.Length: > 0 } ? "Profile: " + MenuText(current.Name) : "Profile", items.ToArray());
    }

    /// <summary>Add a profile folder to the list, and switch to it.</summary>
    private async Task AddProfileFolder()
    {
        var picked = await StorageProvider.OpenFolderPickerAsync(new FolderPickerOpenOptions { Title = "A folder for another set of connections, settings and snippets", AllowMultiple = false });
        string? folder = picked.Count > 0 ? picked[0].TryGetLocalPath() : null;
        if (folder == null) return;
        folder = folder.TrimEnd('/');
        string? name = await Ask.Input(this, "Profile", "Name for this profile (shown in the menu and the window title):", Path.GetFileName(folder));
        if (string.IsNullOrWhiteSpace(name)) return;
        await AddProfileFolder(folder, name.Trim());
    }

    /// <summary>The second half of Add a Profile Folder (the tests start here).</summary>
    private async Task AddProfileFolder(string folder, string name)
    {
        var list = DataPaths.ProfileList(saved: true).Where(e => e.Folder.Length > 0 && e.Folder != folder).ToList();
        list.Add(new DataPaths.ProfileEntry(name, folder, false));
        DataPaths.SaveProfileList(list);
        await SetNewProfileFolder(folder, name);
    }

    /// <summary>Move to the profile folder typed into Settings, asking whether the files go along.</summary>
    private async Task SetNewProfileFolder(string text, string name = "", bool quiet = false)
    {
        text = (text ?? "").Trim().Trim('"');
        string current = DataPaths.ProfileFolder, target = DataPaths.Resolve(text);
        if (DataPaths.SameFolder(target, current)) return;
        bool copy = false;
        if (File.Exists(Path.Combine(target, "profiles.json")))
        {
            if (!quiet) await Ask.Show(this, "Profile folder", "That folder already holds connections, and PSTerm switches to them.", "The ones you have now stay in:\n" + current, "OK");
        }
        else
        {
            int answer = await Ask.Show(this, "Profile folder", "Copy your connections, settings and snippets to the new folder?",
                "No: start there with an empty list. Either way the files stay where they are now too.", "No", "Copy them");
            if (answer < 0) return;
            copy = answer == 1;
        }
        try { SwitchProfileFolder(text, copy, name); }
        catch (Exception ex)
        {
            await Ask.Show(this, "Profile folder", "That folder cannot be used.", ex.Message, "OK");
        }
    }

    /// <summary>Move to another profile folder while PSTerm runs: everything read from the old one is read again.</summary>
    private void SwitchProfileFolder(string text, bool copy, string name = "")
    {
        string old = DataPaths.ProfileFolder, target = DataPaths.Resolve(text);
        // What is folded and how wide the list is belong to the folder being left.
        _settings.Save();
        Directory.CreateDirectory(target);
        if (copy) DataPaths.CopyProfileFiles(old, target);
        bool isDefault = DataPaths.SameFolder(target, DataPaths.DefaultProfileFolder);
        DataPaths.SetProfileFolder(isDefault ? "" : text);
        // Every folder used is on the list in Shell > Profile, to come back to in one click.
        var saved = DataPaths.ProfileList(saved: true).Where(e => e.Folder.Length > 0).ToList();
        if (!isDefault && !saved.Any(e => DataPaths.SameFolder(DataPaths.Resolve(e.Folder), target)))
        {
            try { DataPaths.SaveProfileList(saved.Append(new DataPaths.ProfileEntry(name.Length > 0 ? name : Path.GetFileName(target.TrimEnd('/')), text, false))); }
            catch (Exception) { }
        }

        _settings.CopyFrom(MacSettings.Load());
        _storeError = null;
        try { _store = ProfileStore.Load(); }
        catch (Exception ex)
        {
            _storeError = ex.Message;
            _store = ProfileStore.Load(Path.Combine(Path.GetTempPath(), "psterm-unsaved-" + Guid.NewGuid().ToString("N") + ".json"));
        }
        _collapsed.Clear();
        _seenRevision = 0;
        foreach (var tag in _settings.CollapsedFolders) _collapsed.Add(tag);
        ChromeTheme.Use(_settings.ChromeTheme());
        if (PaneTree.Parse(_settings.PaneLayout) is { } layout && _paneHost.LayoutSpec != layout.ToSpec()) SetPaneLayout(_settings.PaneLayout);
        ApplySettings(true);
        UpdateSnippetBar();
        RefreshWorkspaceMenu();
        string profile = _profileName = DataPaths.ProfileName;
        Title = WindowTitle(_active?.Title);
        SetStatusMessage("Profile" + (profile.Length > 0 ? " '" + profile + "'" : "") + ": " + target + (_storeError != null ? ". The connection list could not be read: " + _storeError : ""), _storeError != null ? 2 : 0);
        _ = RequestUnlock();
    }

    private void ShowRollout()
    {
        if (_rolloutWindow != null) { _rolloutWindow.Activate(); return; }
        _rolloutWindow = new RolloutWindow(() => _store);
        _rolloutWindow.Closed += (_, _) => _rolloutWindow = null;
        _rolloutWindow.Show(this);
    }

    /// <summary>The devices a plugin can ask: the saved connections and the detected serial ports.</summary>
    private List<PluginTarget> PluginTargets()
    {
        var open = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var tab in _tabs)
            if (tab.Profile.Type == "Serial") open[Profile.Str(tab.Profile.Section("serial"), "portName")] = tab.Profile.Name;
        return PluginRunner.Targets(_store, _detectedPorts, open, _settings.DetectedPortBaud);
    }

    private async Task NewConnection(string folder)
    {
        // A new connection in a folder starts from the folder's settings.
        var profile = FolderSettings.NewInFolder(_store, folder ?? "");
        var dlg = new ConnectDialog(profile, true, _store);
        await dlg.ShowDialog(this);
        if (dlg.Result == ConnectAction.Cancel) return;
        if (dlg.PasswordProblem != null) await Ask.Show(this, "Password", "The password could not be saved in " + SecretStore.PlaceName + ".", dlg.PasswordProblem, "OK");
        if (dlg.SaveRequested || dlg.Result == ConnectAction.Save)
        {
            _store.Add(profile);
            SaveStore();
            RefreshTree();
            SelectProfile(profile);
            if (dlg.RenamedNote.Length > 0) SetStatusMessage("Saved as '" + profile.Name + "'" + dlg.RenamedNote + ".");
            if (Profile.Bool(profile.Node, "autoName", false)) RegisterAutoName(profile);
        }
        if (dlg.Result == ConnectAction.Connect) Open(profile, temporary: !_store.Profiles.Contains(profile));
    }

    /// <summary>The settings of a folder: new connections in it start from them, and some follow them for good.</summary>
    private async Task EditFolderSettings(string path)
    {
        if (string.IsNullOrEmpty(path)) return;
        RefreshFromDisk();
        var dlg = ConnectDialog.ForFolder(path, _store);
        await dlg.ShowDialog(this);
        if (dlg.Result == ConnectAction.Cancel) return;
        if (dlg.PasswordProblem != null) await Ask.Show(this, "Password", "The password could not be saved in " + SecretStore.PlaceName + ".", dlg.PasswordProblem, "OK");
        SaveStore();
        RefreshTree();
        // Colours and highlighting follow the folder, in open tabs too.
        UpdateLooks();
        SetStatusMessage("Saved the settings of the folder '" + dlg.FolderMode + "'. New connections in it start with them.");
    }

    private async Task Edit(Profile profile)
    {
        // A tab may hold the connection as it was before the list was read again, or from another profile folder.
        bool saved = _store.Profiles.Any(p => p.Id == profile.Id);
        RefreshFromDisk();
        var listed = _store.Profiles.FirstOrDefault(p => p.Id == profile.Id);
        if (saved && listed == null) { SetStatusMessage("'" + profile.Name + "' was deleted on another computer.", 1); return; }
        saved = listed != null;
        if (listed != null) profile = listed;
        else if (profile.Node.Parent != null) profile = new Profile((System.Text.Json.Nodes.JsonObject)profile.Node.DeepClone());
        // The editor works on a copy: what another computer changes while it is open is kept.
        var opened = (System.Text.Json.Nodes.JsonObject)profile.Node.DeepClone();
        var draft = new Profile((System.Text.Json.Nodes.JsonObject)opened.DeepClone());
        var dlg = new ConnectDialog(draft, !saved, _store);
        await dlg.ShowDialog(this);
        if (dlg.Result == ConnectAction.Cancel) return;
        if (dlg.PasswordProblem != null) await Ask.Show(this, "Password", "The password could not be saved in " + SecretStore.PlaceName + ".", dlg.PasswordProblem, "OK");
        var live = _store.Profiles.FirstOrDefault(p => p.Id == profile.Id);
        profile = live ?? profile;
        JsonMerge.Apply(profile.Node, (System.Text.Json.Nodes.JsonObject)JsonMerge.Merge(opened, draft.Node, profile.Node)!);
        // Changed here and deleted there: it stays.
        if (saved && live == null && !JsonMerge.Same(opened, draft.Node)) _store.Add(profile);
        if (!saved && dlg.SaveRequested) _store.Add(profile);
        if (saved || dlg.SaveRequested) SaveStore();
        RefreshTree();
        SelectProfile(profile);
        foreach (var t in _tabs.Where(t => t.Profile.Id == profile.Id)) { t.Temporary = !_store.Profiles.Contains(profile); UpdateTab(t); }
        UpdateLooks();
        if (dlg.RenamedNote.Length > 0) SetStatusMessage("Saved as '" + profile.Name + "'" + dlg.RenamedNote + ".");
        if (_store.Profiles.Contains(profile) && Profile.Bool(profile.Node, "autoName", false)) RegisterAutoName(profile);
        if (dlg.Result == ConnectAction.Connect) Open(profile);
    }

    private void Duplicate(Profile profile)
    {
        var copy = DuplicateQuietly(profile);
        SaveStore();
        RefreshTree();
        SelectProfile(copy);
    }

    private Profile DuplicateQuietly(Profile profile)
    {
        var copy = new Profile((System.Text.Json.Nodes.JsonObject)profile.Node.DeepClone());
        copy.Node["id"] = Guid.NewGuid().ToString("N");
        copy.Name = profile.Name + " (copy)";
        // The copy has no saved password of its own, and no place number of the original.
        copy.Node["credentialKey"] = "";
        copy.Node.Remove("order");
        _store.Add(copy);
        return copy;
    }

    private void TogglePin(Profile profile)
    {
        _store.SetPinned(profile.Id, !_store.IsPinned(profile.Id));
        SaveStore();
        RefreshTree();
    }

    private async Task NewFolder(string parent)
    {
        string? name = await Ask.Input(this, "New folder", string.IsNullOrEmpty(parent) ? "Name of the new folder:" : "Name of the new folder inside " + parent + ":",
            "", "A slash makes folders inside folders: Lab/Switches.");
        if (string.IsNullOrWhiteSpace(name)) return;
        string path = ProfileStore.JoinFolder(ProfileStore.SplitFolder(parent).Concat(ProfileStore.SplitFolder(name.Trim())));
        if (path.Length == 0) return;
        _store.AddFolder(path);
        SaveStore();
        _collapsed.Remove("f:" + path);
        RefreshTree();
        if (Find(_tree.Roots, "f:" + path, true) is { } node) _tree.Select(node);
    }

    /// <summary>
    /// The Delete key and button: with several picked they are about those (as on Windows), wherever the focus
    /// is. After a tick on a folder or a separator line the focus is on a row that is not itself picked.
    /// </summary>
    private Task DeletePickedOr(SessionNode focused) => _tree.PickedCount > 1 ? DeleteSelection() : DeleteNode(focused);

    private async Task DeleteNode(SessionNode node)
    {
        if (_tree.PickedCount > 1 && _tree.IsPicked(node)) { await DeleteSelection(); return; }
        if (node.Profile is { } p)
        {
            string secret = Profile.Str(p.Node, "credentialKey");
            int answer = await Ask.Show(this, "Delete connection", "Delete '" + p.Name + "' from the connection list?"
                + (secret.Length > 0 && SecretStore.IsSaved(secret) ? "\n\nIts saved password goes too." : ""), null, "Cancel", "Delete");
            if (answer != 1) return;
            _store.Remove(p);
            // The password goes with it (only from this system's store: one saved on Windows stays there), once
            // the connection is gone for good: one changed on another computer meanwhile stays.
            if (SaveStoreQuiet() is { } problem) await Ask.Show(this, "PSTerm", "The connection list could not be saved.", problem, "OK");
            else if (!_store.Profiles.Any(x => x.Id == p.Id)) SecretStore.Remove(Profile.Str(p.Node, "credentialKey"));
            RefreshTree();
        }
        else if (node.Kind == NodeKind.Separator) RemoveSeparator(node.Value);
        else if (node.Kind == NodeKind.Folder)
        {
            string path = node.Value;
            int held = _store.Profiles.Count(x => x.Folder.Equals(path, StringComparison.OrdinalIgnoreCase) || x.Folder.StartsWith(path + "/", StringComparison.OrdinalIgnoreCase));
            if (held > 0)
            {
                // As in the Windows build, the folder can go with what is in it; a stray Enter keeps everything.
                int choice = await Ask.ShowWithDefault(this, "Delete folder", "'" + path + "' holds " + CountText(held, "connection") + ".\n\nDelete the folder AND "
                    + (held == 1 ? "its connection" : "its connections") + "? This cannot be undone. Saved passwords of the connections go too.", null, 0, "Keep", "Delete all");
                if (choice != 1) return;
                if (await RemoveForGood(new[] { path }, Array.Empty<string>(), Array.Empty<string>()))
                    SetStatusMessage("Deleted the folder '" + path + "' and " + CountText(held, "connection") + ".");
                return;
            }
            int answer = await Ask.Show(this, "Delete folder", "Delete the empty folder '" + path + "'?", null, "Cancel", "Delete");
            if (answer != 1) return;
            // Another computer may have put something into it meanwhile.
            RefreshFromDisk();
            if (_store.Profiles.Any(x => x.Folder.Equals(path, StringComparison.OrdinalIgnoreCase) || x.Folder.StartsWith(path + "/", StringComparison.OrdinalIgnoreCase)))
            {
                SetStatusMessage("'" + path + "' holds connections now; it was not deleted.", 1);
                return;
            }
            _store.RemoveEmptyFolder(path);
            SaveStore();
            RefreshTree();
        }
    }

    // ---- detected serial ports ----

    /// <summary>USB serial adapters plugged in now: /dev/cu.usb* and the like on the Mac, ttyUSB and ttyACM on Linux.</summary>
    private List<string> DetectPorts()
    {
        if (!_settings.DetectSerialPorts) return new List<string>();
        try
        {
            IEnumerable<string> found = Platform.IsMac
                ? Directory.GetFiles("/dev", "cu.*").Where(p => p.Contains("usb", StringComparison.OrdinalIgnoreCase) || p.Contains("serial", StringComparison.OrdinalIgnoreCase))
                : Directory.GetFiles("/dev", "ttyUSB*").Concat(Directory.GetFiles("/dev", "ttyACM*"));
            return found.OrderBy(p => SessionTreeModel.NaturalKey(p), StringComparer.Ordinal).ToList();
        }
        catch (Exception) { return new List<string>(); }
    }

    private void OpenDetectedPort(string port, int baud)
    {
        var p = Profile.Create(SessionTreeModel.PortLabel(port), "Serial");
        p.Section("serial")["portName"] = port;
        p.Node["autoName"] = false;
        p.Section("serial")["baudRate"] = baud;
        Open(p, temporary: true);
    }

    private async Task SaveDetectedPort(string port)
    {
        var p = Profile.Create(SessionTreeModel.PortLabel(port), "Serial");
        p.Section("serial")["portName"] = port;
        p.Section("serial")["baudRate"] = _settings.DetectedPortBaud;
        var dlg = new ConnectDialog(p, true, _store);
        await dlg.ShowDialog(this);
        if (dlg.Result == ConnectAction.Cancel) return;
        if (dlg.PasswordProblem != null) await Ask.Show(this, "Password", "The password could not be saved in " + SecretStore.PlaceName + ".", dlg.PasswordProblem, "OK");
        _store.Add(p);
        SaveStore();
        RefreshTree();
        SelectProfile(p);
        if (dlg.Result == ConnectAction.Connect) Open(p);
    }

    // ---- the connect box ----

    private void QuickConnectNow()
    {
        string text = (_quickBox.Text ?? "").Trim();
        if (text.Length == 0) return;
        // An exact connection name wins over reading the text, so saved sessions are reachable by name.
        var profile = _store.Profiles.FirstOrDefault(p => string.Equals(p.Name, text, StringComparison.OrdinalIgnoreCase));
        bool temporary = false;
        if (profile == null)
        {
            profile = QuickConnect.Parse(text);
            temporary = true;
        }
        if (profile == null)
        {
            SetStatusMessage("Could not interpret '" + text + "'. Try user@host, telnet host, ttyUSB0:115200 or shell.", 1);
            return;
        }
        _quickBox.Text = "";
        Open(profile, temporary);
    }

    // =====================================================================
    // Tabs
    // =====================================================================

    private void OpenLocalShell() => Open(Profile.Create("Local shell", "Shell"), temporary: true);

    private void Open(Profile profile, bool temporary = false)
    {
        // By id: a "connect as" tab holds a copy of a saved connection, and is not a new one.
        var tab = new TerminalTab(profile) { Temporary = temporary || !_store.Profiles.Any(p => p.Id == profile.Id), Store = _store };
        tab.Automated += message => { if (tab == _active) SetStatusMessage(message); };
        // New tabs take the interface's colours, unless the connection or its folder picks a scheme;
        // open ones keep theirs when the interface changes (as on Windows).
        ApplyLook(tab, !ChromeTheme.Current.IsDark);
        tab.AskHostKey = AskHostKey;
        tab.AskHostKeyPrompt = AskHostKeyPrompt;
        tab.EndHelp = SshEndHelp;
        tab.ProfileChanged += t => { if (_store.Profiles.Contains(t.Profile)) SaveStore(); };
        tab.NameFound += (t, name) => { if (Profile.Bool(t.Profile.Node, "autoName", false)) SetProfileName(t.Profile, name); };
        tab.View.OptionIsMeta = _settings.OptionIsMeta;
        tab.View.ConfirmPaste = ConfirmPaste;
        tab.View.BellRang += () => { if (!OnScreen(tab) || !IsActive) { var item = _items[tab]; item.Activity = true; _strip.Refresh(); } };
        tab.Changed += t => { UpdateTab(t); if (t == _active) UpdateStatus(); };
        tab.View.GridResized += (_, _) => { if (tab == _active) UpdateStatus(); };
        ApplyMouse(tab);
        tab.View.IsVisible = false;

        _tabs.Add(tab);
        _seenOutput[tab] = 0;
        _paneHost.Children.Add(tab.View);
        var stripItem = _strip.Add(tab.Title, tab);
        _items[tab] = stripItem;
        UpdateTab(tab);
        // A new tab takes an empty pane of the split view, if there is one.
        _paneHost.ActivateEmptyPane();
        _strip.Select(stripItem);
        _broadcast?.Refresh();
    }

    private ContextMenu BuildTerminalMenu(TerminalTab tab)
    {
        var copy = new MenuItem { Header = "Copy", InputGesture = Platform.Shortcut(Key.C, KeyModifiers.Meta) };
        copy.Click += (_, _) => tab.View.CopySelection();
        var paste = new MenuItem { Header = "Paste", InputGesture = Platform.Shortcut(Key.V, KeyModifiers.Meta) };
        paste.Click += (_, _) => tab.View.PasteClipboard();
        var all = new MenuItem { Header = "Select all" };
        all.Click += (_, _) => tab.View.SelectAll();
        var clear = new MenuItem { Header = "Clear scrollback" };
        clear.Click += (_, _) => tab.View.ClearScrollback();
        var reconnect = new MenuItem { Header = "Reconnect" };
        reconnect.Click += (_, _) => tab.Reconnect();
        var items = new List<object> { copy, paste, all, new Separator(), clear, new Separator(), reconnect };
        var detect = tab.Profile.Type == "Serial" ? DetectSpeedItem(tab) : null;
        if (detect != null) items.Add(detect);
        var menu = new ContextMenu { ItemsSource = items };
        menu.Opening += (_, _) =>
        {
            copy.IsEnabled = tab.View.HasSelection;
            if (detect != null) detect.IsEnabled = tab.CanDetectSpeed;
        };
        return menu;
    }

    private void ShowTabMenu(StripItem? item, Point at, int paneIndex = -1)
    {
        var entries = new List<object>();
        MenuItem Entry(string header, Action action, bool enabled = true)
        {
            var m = new MenuItem { Header = header, IsEnabled = enabled };
            m.Click += (_, _) => action();
            entries.Add(m);
            return m;
        }
        if (item?.Tag is not TerminalTab tab)
        {
            Entry("New connection...", () => _ = NewConnection(""));
            Entry("Close all tabs", () => _ = CloseTabs(_tabs.ToList()), _tabs.Count > 0);
        }
        else
        {
            int index = _tabs.IndexOf(tab);
            Entry("Reconnect", tab.Reconnect);
            Entry("Duplicate tab", () => Open(tab.Profile, tab.Temporary));
            if (tab.Profile.Type == "Serial") entries.Add(DetectSpeedItem(tab));
            var mark = new MenuItem { Header = "Tab color" };
            var marks = new List<object>();
            var none = new MenuItem { Header = "No color" };
            none.Click += (_, _) => { item.Mark = null; _strip.Refresh(); };
            marks.Add(none);
            marks.Add(new Separator());
            foreach (var (name, colour) in ChromeTheme.MarkColours)
            {
                var m = new MenuItem { Header = ChromeTheme.ColourLabel(name), Icon = new Border { Width = 10, Height = 10, Background = new SolidColorBrush(colour) } };
                var c = colour;
                m.Click += (_, _) => { item.Mark = c; _strip.Refresh(); };
                marks.Add(m);
            }
            mark.ItemsSource = marks;
            entries.Add(mark);
            entries.Add(GroupSubmenu(item));
            entries.Add(new Separator());
            Entry("Clear scrollback", tab.View.ClearScrollback);
            Entry("Edit connection...", () => _ = Edit(tab.Profile), !tab.Temporary);
            if (tab.Temporary) Entry("Save as connection...", () => _ = Edit(tab.Profile));
            entries.Add(new Separator());
            Entry("Close tab", () => _ = CloseTab(tab));
            Entry("Close other tabs", () => _ = CloseTabs(_tabs.Where(t => t != tab).ToList()), _tabs.Count > 1);
            Entry("Close tabs to the right", () => _ = CloseTabs(_tabs.Skip(index + 1).ToList()), index < _tabs.Count - 1);
        }
        entries.Add(new Separator());
        var layoutMenu = new MenuItem { Header = "Layout", ItemsSource = LayoutEntries(paneIndex) };
        ToolTip.SetTip(layoutMenu, "Show several tabs at once, and arrange them.");
        entries.Add(layoutMenu);
        var menu = new ContextMenu { ItemsSource = entries, Placement = PlacementMode.Pointer };
        _tabMenu = menu;
        menu.Open(_strip);
    }

    /// <summary>The tab menu as it was last opened (the tests read it).</summary>
    private ContextMenu? _tabMenu;

    // =====================================================================
    // Tab groups (Tabs.ps1: Add-PSTermTabGroupMenu, Show-PSTermGroupContext)
    // =====================================================================

    private static Control Swatch(Color colour) => new Border { Width = 10, Height = 10, Background = new SolidColorBrush(colour) };

    /// <summary>"Tab group" in a tab's menu: a new group, an existing one, or out of its group.</summary>
    private MenuItem GroupSubmenu(StripItem item)
    {
        var parent = new MenuItem { Header = "Tab group" };
        ToolTip.SetTip(parent, "Put this tab in a named, colored group that can be folded away.");
        var list = new List<object>();
        var fresh = new MenuItem { Header = "New group..." };
        fresh.Click += (_, _) => _ = NewGroupFor(item);
        list.Add(fresh);
        var groups = _strip.Groups;
        if (groups.Count > 0) list.Add(new Separator());
        foreach (var group in groups)
        {
            var target = group;
            string colour = TabGroup.ColourName(target.Colour);
            var m = new MenuItem
            {
                Header = target.Title.Length > 0 ? MenuText(target.Title) : colour.Length > 0 ? "Unnamed (" + colour + ")" : "Unnamed",
                Icon = Swatch(target.Colour),
                ToggleType = MenuItemToggleType.CheckBox,
                IsChecked = ReferenceEquals(item.Group, target),
            };
            m.Click += (_, _) => { _strip.AddToGroup(item, target); SyncTabOrder(); };
            list.Add(m);
        }
        if (item.Group != null)
        {
            list.Add(new Separator());
            var out_ = new MenuItem { Header = "Remove from group" };
            out_.Click += (_, _) => { _strip.RemoveFromGroup(item); SyncTabOrder(); };
            list.Add(out_);
        }
        parent.ItemsSource = list;
        return parent;
    }

    /// <summary>Ask for a name and put a tab in a group of its own.</summary>
    private async Task NewGroupFor(StripItem item)
    {
        string? name = await Ask.Input(this, "New tab group", "Name for the group (it may stay empty):", "",
            "The tabs of a group stand together in the row, behind a colored chip. A click on the chip folds them away.");
        if (name == null || _strip.IndexOf(item) < 0) return;
        _strip.CreateGroup(new[] { item }, name.Trim());
        SyncTabOrder();
    }

    private async Task RenameGroup(TabGroup group)
    {
        string? name = await Ask.Input(this, "Rename group", "Name for the group:", group.Title);
        if (name == null) return;
        group.Title = name.Trim();
        _strip.GroupChanged();
    }

    /// <summary>The menu of a group's chip.</summary>
    private void ShowGroupMenu(TabGroup group)
    {
        var entries = new List<object>();
        MenuItem Entry(string header, Action action, string? tip = null)
        {
            var m = new MenuItem { Header = header };
            if (tip != null) ToolTip.SetTip(m, tip);
            m.Click += (_, _) => action();
            entries.Add(m);
            return m;
        }
        Entry(group.Collapsed ? "Show the tabs" : "Fold the tabs away", () => _strip.ToggleGroup(group));
        Entry("Rename group...", () => _ = RenameGroup(group));
        var colours = new List<object>();
        foreach (var (name, colour) in TabGroup.Colours)
        {
            var picked = colour;
            var m = new MenuItem { Header = name, Icon = Swatch(colour), ToggleType = MenuItemToggleType.CheckBox, IsChecked = group.Colour == colour };
            m.Click += (_, _) => { group.Colour = picked; _strip.GroupChanged(); };
            colours.Add(m);
        }
        entries.Add(new MenuItem { Header = "Color", ItemsSource = colours });
        entries.Add(new Separator());
        Entry("Ungroup", () => { _strip.Ungroup(group); SyncTabOrder(); }, "Take the tabs out of the group. They stay open.");
        Entry("Close group", () => _ = CloseGroup(group), "Close every tab of the group.");
        var menu = new ContextMenu { ItemsSource = entries, Placement = PlacementMode.Pointer };
        _groupMenu = menu;
        menu.Open(_strip);
    }

    /// <summary>The group menu as it was last opened (the tests read it).</summary>
    private ContextMenu? _groupMenu;

    /// <summary>Close every tab of a group, after one question when connections are open.</summary>
    private Task CloseGroup(TabGroup group)
        => CloseTabs(_strip.ItemsOf(group).Select(i => i.Tag as TerminalTab).OfType<TerminalTab>().ToList());

    // =====================================================================
    // Connections dragged in from the session list (Tabs.ps1: Open-PSTermDroppedSessions)
    // =====================================================================

    /// <summary>What was dragged: the connections in it (a folder brings the ones inside it, at any depth) and the folder's name when one folder is all there is.</summary>
    private sealed class DropPlan
    {
        public readonly List<string> Ids = new();
        public string GroupName = "";
    }

    private static DropPlan PlanDrop(IEnumerable<SessionNode> nodes)
    {
        var plan = new DropPlan();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        int folders = 0, direct = 0;
        string name = "";
        foreach (var node in nodes)
        {
            if (node.Kind == NodeKind.Profile)
            {
                direct++;
                if (seen.Add(node.Value)) plan.Ids.Add(node.Value);
            }
            else if (node.Kind == NodeKind.Folder)
            {
                folders++;
                name = ProfileStore.SplitFolder(node.Value).LastOrDefault() ?? node.Value;
                ProfileIdsBelow(node, id => { if (seen.Add(id)) plan.Ids.Add(id); });
            }
        }
        if (folders == 1 && direct == 0) plan.GroupName = name;
        return plan;
    }

    /// <summary>Where a point over the window takes dragged connections: between tabs in the row, in or beside a pane, or anywhere (nothing is open yet).</summary>
    private enum DropOn { Nowhere, Strip, Pane, Anywhere }

    /// <summary>What lies under a point in the session list's coordinates (the pointer can be far outside the list).</summary>
    private (DropOn On, int Index, int Pane, DockEdge Edge) DropTargetOf(Point inTree)
    {
        if (_tree.TranslatePoint(inTree, _strip) is { } s && new Rect(_strip.Bounds.Size).Contains(s))
            return (DropOn.Strip, _strip.GapAt(s, out _), -1, DockEdge.Centre);
        if (_tree.TranslatePoint(inTree, _paneHost) is { } h && new Rect(_paneHost.Bounds.Size).Contains(h))
        {
            // Nothing open: the start page takes them, and they just open.
            if (_tabs.Count == 0) return (DropOn.Anywhere, -1, -1, DockEdge.Centre);
            if (_paneHost.TargetAt(h, out int pane, out var edge)) return (DropOn.Pane, -1, pane, edge);
        }
        return (DropOn.Nowhere, -1, -1, DockEdge.Centre);
    }

    /// <summary>Over the window while rows are dragged out of the list: mark where they would go, and say whether they can go there.</summary>
    private bool OnTreeDragOutside(IReadOnlyList<SessionNode> rows, Point inTree)
    {
        if (PlanDrop(rows).Ids.Count == 0) { HideDropHints(); return false; }
        var target = DropTargetOf(inTree);
        if (target.On == DropOn.Strip)
        {
            _paneHost.HideDropHint();
            _strip.ShowDropMarker(_tree.TranslatePoint(inTree, _strip) ?? default);
        }
        else if (target.On == DropOn.Pane)
        {
            _strip.HideDropMarker();
            _paneHost.ShowDropHint(_tree.TranslatePoint(inTree, _paneHost) ?? default);
        }
        else HideDropHints();
        return target.On != DropOn.Nowhere;
    }

    private void HideDropHints()
    {
        _strip.HideDropMarker();
        _paneHost.HideDropHint();
    }

    private void OnTreeDroppedOutside(IReadOnlyList<SessionNode> rows, Point inTree)
    {
        HideDropHints();
        var plan = PlanDrop(rows);
        var target = DropTargetOf(inTree);
        if (plan.Ids.Count == 0 || target.On == DropOn.Nowhere) return;
        _ = OpenDropped(plan, target.On, target.Index, target.Pane, target.Edge);
    }

    /// <summary>
    /// Open what was dragged from the session list: each connection gets a tab, the first of them goes where it was
    /// let go (before the tab at <paramref name="index"/> in the row, or in or beside a pane), the others follow it
    /// in the row. A single folder opens as a tab group named after it.
    /// </summary>
    private async Task OpenDropped(DropPlan plan, DropOn on, int index, int pane, DockEdge edge)
    {
        RefreshFromDisk();
        var profiles = ProfilesOf(plan.Ids);
        if (profiles.Count == 0) return;
        if (profiles.Count > 10)
        {
            int answer = await Ask.Show(this, "Connect", "Open " + profiles.Count + " connections at once?\n\nEach gets a tab of its own and logs in.", null, "Cancel", "Open " + profiles.Count);
            if (answer != 1) return;
        }
        int before = _strip.Items.Count;
        var made = new List<StripItem>();
        foreach (var p in profiles)
        {
            Open(p);
            made.Add(_items[_tabs[^1]]);
        }
        var first = made[0];
        if (on == DropOn.Pane && first.Tag is TerminalTab) OnTabDropped(first, pane, edge);
        if (on is DropOn.Strip or DropOn.Pane)
        {
            // In the order they were dragged, from the place they were let go at (their own place, for a pane).
            int at = on == DropOn.Strip ? Math.Min(index, before) : before;
            for (int j = 0; j < made.Count; j++)
            {
                int from = _strip.IndexOf(made[j]);
                if (from >= 0) _strip.MoveItemToPlace(from, at + j);
            }
        }
        if (plan.GroupName.Length > 0 && made.Count > 1) _strip.CreateGroup(made, plan.GroupName);
        SyncTabOrder();
        if (_strip.SelectedItem != first) _strip.Select(first);
        SetStatusMessage("Opened " + made.Count + " connection" + (made.Count != 1 ? "s" : "") + ".");
    }

    /// <summary>"Open all in a tab group" on a folder: every connection in it and below, each in a tab, together in a group named after the folder.</summary>
    private Task OpenFolderAsGroup(SessionNode folder) => OpenDropped(PlanDrop(new[] { folder }), DropOn.Anywhere, -1, -1, DockEdge.Centre);

    private async Task<bool> ConfirmPaste(string text, int lines, bool bracketed)
    {
        // As on Windows: a command that can take the device out of service, or a character that is not
        // what it looks like, is always asked about; the plain line-count question can be turned off.
        // A line without an Enter runs nothing yet; as on Windows, only odd characters are worth asking about.
        if (text.IndexOf('\r') < 0 && !PasteGuard.HasOddCharacters(text)) return true;
        string warning = PasteGuard.PasteWarning(text);
        if (warning.Length == 0 && (bracketed || lines < 2 || !_settings.ConfirmMultiLinePaste)) return true;
        string preview = text.Length > 2000 ? text.Substring(0, 2000) + "\n..." : text;
        string question = lines < 2 ? "Paste this line?"
            : bracketed ? "Paste " + lines + " lines? The other end asked to receive a paste as one block, so it should wait for Enter."
            : "Paste " + lines + " lines? Each line runs as soon as it arrives.";
        if (warning.Length > 0) question += "\n\n" + warning;
        // Asked over the scratchpad when it is what is sending, and the keys stay there.
        Window owner = _scratchpad is { IsActive: true } pad ? pad : this;
        int answer = await Ask.Show(owner, "Paste", question, preview.Replace("\r", "\n"), "Cancel", "Paste");
        if (owner == this) _active?.View.Focus();
        return answer == 1;
    }

    private static StripState StateOf(TerminalTab tab) => tab.State switch
    {
        TabState.Connected => StripState.Connected,
        TabState.Closed => tab.Failed ? StripState.Failed : StripState.Disconnected,
        _ => StripState.Connecting,
    };

    private void UpdateTab(TerminalTab tab)
    {
        if (!_items.TryGetValue(tab, out var item)) return;
        item.Title = tab.Title;
        item.State = StateOf(tab);
        item.Tooltip = tab.Description + (string.IsNullOrEmpty(tab.Status) ? "" : "\n" + tab.Status);
        _strip.Refresh();
        if (tab == _active) Title = WindowTitle(tab.Title);
    }

    /// <summary>Show a tab's terminal (the strip has selected it already).</summary>
    private void ShowTab(TerminalTab? tab)
    {
        _active = tab;
        _findTab = null;
        if (tab == null) _findBar.IsVisible = false;
        UpdatePanes();
        _empty.IsVisible = _tabs.Count == 0;
        if (tab != null && _items.TryGetValue(tab, out var item)) { item.Activity = false; item.Busy = false; _seenOutput[tab] = tab.View.OutputCount; }
        Title = WindowTitle(tab?.Title);
        UpdateStatus();
        if (tab != null) Dispatcher.UIThread.Post(() => tab.View.Focus(), DispatcherPriority.Input);
    }

    private void SelectTab(TerminalTab tab)
    {
        if (_items.TryGetValue(tab, out var item) && !OnScreen(tab)) _strip.Select(item);
    }

    private void SelectTab(int index)
    {
        if (index >= 0 && index < _tabs.Count) _strip.Select(_items[_tabs[index]]);
    }

    private void CycleTab(int delta)
    {
        if (_strip.Items.Count == 0 || _strip.SelectedItem == null) return;
        var items = _strip.Items;
        int i = 0;
        for (; i < items.Count; i++) if (ReferenceEquals(items[i], _strip.SelectedItem)) break;
        _strip.Select(items[(i + delta + items.Count) % items.Count]);
    }

    private async Task CloseTab(TerminalTab? tab)
    {
        if (tab == null)
        {
            // Cmd+W with no tab closes the window, as everywhere on the Mac.
            if (Platform.IsMac) Close();
            return;
        }
        if (tab.State == TabState.Connected && tab.Profile.Type != "Shell")
        {
            int answer = await Ask.Show(this, "Close tab", "Close the connection to " + tab.Title + "?", null, "Cancel", "Close");
            if (answer != 1) return;
        }
        RemoveTab(tab);
    }

    private async Task CloseTabs(List<TerminalTab> tabs)
    {
        if (tabs.Count == 0) return;
        int live = tabs.Count(t => t.State == TabState.Connected && t.Profile.Type != "Shell");
        if (live > 0)
        {
            int answer = await Ask.Show(this, "Close tabs", live == 1 ? "Close the open connection?" : "Close " + live + " open connections?", null, "Cancel", "Close");
            if (answer != 1) return;
        }
        foreach (var t in tabs) RemoveTab(t);
    }

    private void RemoveTab(TerminalTab tab)
    {
        StopSnippet(tab, null);
        if (!_items.TryGetValue(tab, out var item)) return;
        bool wasActive = tab == _active;
        _tabs.Remove(tab);
        _items.Remove(tab);
        _seenOutput.Remove(tab);
        _tabLight.Remove(tab);
        _paneHost.Children.Remove(tab.View);
        _strip.Remove(item);
        tab.Dispose();
        if (wasActive) ShowTab(_strip.SelectedItem?.Tag as TerminalTab);
        // Its pane takes a tab that was not on screen.
        else UpdatePanes();
    }

    // =====================================================================
    // Import and export (Tools.ps1, Dialogs.ps1)
    // =====================================================================

    private List<object> ImportEntries() => new()
    {
        MenuEntry("From CSV file...", () => _ = ImportCsv(), true, "Create connections from a spreadsheet export, for example a NetBox IP address list."),
        MenuEntry("From PSTerm session file...", () => _ = ImportSessions(), true, "Load a .psterm file exported from PSTerm, on a Mac, Linux or Windows."),
        MenuEntry("From PuTTY .reg file...", () => _ = ImportPutty(), true, "Read PuTTY sessions from a .reg file, exported on a Windows PC with regedit (HKEY_CURRENT_USER\\Software\\SimonTatham\\PuTTY\\Sessions)."),
        MenuEntry(MenuText("From ssh_config hosts"), () => _ = ImportSshConfig(), true, "Read the hosts in ~/.ssh/config."),
        MenuEntry("From SecureCRT sessions...", () => _ = ImportSecureCrt(), true, "Read SecureCRT's Sessions folder and keep its folders. Passwords are not imported."),
        MenuEntry("From MobaXterm export...", () => _ = ImportMobaXterm(), true, "Read a .mxtsessions file exported from MobaXterm (SSH sessions). Passwords are not imported."),
        MenuEntry("From mRemoteNG file...", () => _ = ImportMRemoteNG(), true, "Read mRemoteNG's confCons.xml and keep its folders (SSH and Telnet connections). Passwords are not imported."),
        new Separator(),
        MenuEntry("From NetBox...", () => _ = ImportNetBox(), true, "Read the devices of a NetBox server through its API, with a folder per site or role."),
        MenuEntry("From LANCOM LMC...", () => _ = ImportLmc(), true, "Read the devices of LANCOM Management Cloud projects, with a folder per project and site. Run it again to bring them up to date."),
        new Separator(),
        MenuEntry("Scan network for SSH...", () => _ = ScanNetwork(SelectedFolder()), true, "Find SSH servers in an address range and add them as connections."),
    };

    private List<object> ExportEntries()
    {
        var entries = new List<object> { MenuEntry("All connections...", () => _ = ExportSessions("All", ""), true, "Save every connection and folder to a .psterm file.") };
        var n = _tree.Selected;
        if (n?.Kind == NodeKind.Folder) { string path = n.Value; entries.Add(MenuEntry("Folder '" + MenuText(path) + "'...", () => _ = ExportSessions("Folder", path))); }
        else if (n?.Profile is { } p && _store.Profiles.Contains(p)) { string id = p.Id; entries.Add(MenuEntry("Connection '" + MenuText(p.Name) + "'...", () => _ = ExportSessions("Profile", id))); }
        if (_tree.PickedCount > 1)
        {
            var ids = PickedSelection().ProfileIds.Where(id => _store.Profiles.Any(x => x.Id == id)).ToList();
            if (ids.Count > 1) entries.Add(MenuEntry("The " + ids.Count + " selected connections...", () => _ = ExportSessions("Selection", string.Join(",", ids))));
        }
        return entries;
    }

    private static readonly FilePickerFileType SessionFileType = new("PSTerm sessions") { Patterns = new[] { "*.psterm" } };

    private async Task<string?> PickFile(string title, params FilePickerFileType[] types)
    {
        var files = await StorageProvider.OpenFilePickerAsync(new FilePickerOpenOptions
        {
            Title = title,
            AllowMultiple = false,
            FileTypeFilter = types.Concat(new[] { FilePickerFileTypes.All }).ToList(),
        });
        return files.Count > 0 ? files[0].TryGetLocalPath() : null;
    }

    /// <summary>Save connections to a PSTerm session file (Invoke-PSTermExportSessions): All, Folder or Profile.</summary>
    private async Task ExportSessions(string scope, string target, string? path = null)
    {
        IEnumerable<Profile> profiles = _store.Profiles;
        var folders = new List<string>();
        string name = "psterm-sessions";
        if (scope == "Folder")
        {
            profiles = _store.Profiles.Where(p => p.Folder == target || p.Folder.StartsWith(target + "/", StringComparison.OrdinalIgnoreCase));
            folders.Add(target);
            name = SessionFiles.SafeFileName(target);
        }
        else if (scope == "Selection")
        {
            // The ids of the picked connections, with commas between.
            var ids = target.Split(',', StringSplitOptions.RemoveEmptyEntries).ToHashSet(StringComparer.Ordinal);
            profiles = _store.Profiles.Where(p => ids.Contains(p.Id)).ToList();
            name = "psterm-selection";
        }
        else if (scope == "Profile")
        {
            var profile = _store.Profiles.FirstOrDefault(p => p.Id == target);
            if (profile == null) return;
            profiles = new[] { profile };
            name = SessionFiles.SafeFileName(profile.Name);
        }
        if (string.IsNullOrEmpty(path))
        {
            var file = await StorageProvider.SaveFilePickerAsync(new FilePickerSaveOptions
            {
                Title = "Export connections",
                SuggestedFileName = name + ".psterm",
                DefaultExtension = "psterm",
                FileTypeChoices = new[] { SessionFileType },
                ShowOverwritePrompt = true,
            });
            path = file?.TryGetLocalPath();
            if (string.IsNullOrEmpty(path)) return;
        }
        try
        {
            int count = SessionFiles.Export(_store, path, profiles.ToList(), folders);
            SetStatusMessage("Exported " + count + " connection" + (count != 1 ? "s" : "") + " to " + path + ". Passwords are not included.");
        }
        catch (Exception ex)
        {
            await Ask.Show(this, "Export", "The file could not be written.", ex.Message, "OK");
        }
    }

    /// <summary>Load a .psterm file (Invoke-PSTermImportSessions).</summary>
    private async Task ImportSessions(string? path = null)
    {
        path ??= await PickFile("Import connections", SessionFileType);
        if (string.IsNullOrEmpty(path)) return;
        SessionImport imported;
        try { imported = SessionFiles.Read(path); }
        catch (Exception ex) { await Ask.Show(this, "Import", ex.Message, null, "OK"); return; }

        var folders = imported.Folders;
        if (imported.Profiles.Count > 0)
        {
            var target = await AskImportFolder(System.IO.Path.GetFileName(path), "", imported.Profiles);
            if (target == null) return;
            SessionFiles.MoveIntoFolder(imported.Profiles, "", target.Value.Folder, target.Value.Flatten);
            // The file's folders (with their settings) move along, or go when everything is put into one folder.
            if (target.Value.Flatten) folders = new();
            else foreach (var record in folders)
                record["path"] = ProfileStore.JoinFolder(ProfileStore.SplitFolder(target.Value.Folder).Concat(ProfileStore.SplitFolder(Profile.Str(record, "path"))));
        }
        RefreshFromDisk();
        int added = SessionFiles.Merge(_store, imported.Profiles, folders);
        SaveStore();
        RefreshTree();
        int skipped = imported.Profiles.Count - added;
        SetStatusMessage("Imported " + added + " connection" + (added != 1 ? "s" : "") + (skipped > 0 ? "; " + skipped + " already existed and were skipped" : "") + ". Passwords are not part of a session file, so set them again if needed.");
        if (imported.Left.Count > 0)
            await Ask.Show(this, "Import",
                "Some settings in the file were not taken over, because they run commands, reach files or use stored passwords on this computer:\n\n" +
                string.Join("\n", imported.Left.Select(l => "  - " + l)) +
                "\n\nSet them again in the connection's own settings if you want them and trust the file.", null, "OK");
    }

    private async Task<(string Folder, bool Flatten)?> AskImportFolder(string source, string defaultFolder, IReadOnlyList<Profile> profiles)
    {
        var dlg = new ImportFolderDialog(_store, source, defaultFolder, profiles);
        await dlg.ShowDialog(this);
        return dlg.Choice;
    }

    /// <summary>Add what an importer read, save, and say what happened and what was left out (Complete-PSTermInventoryImport).</summary>
    private async Task CompleteImport(string source, ImportResult result, string note, string askFolder, bool askForFolder = true)
    {
        var profiles = result.Profiles;
        if (profiles.Count == 0)
        {
            await Ask.Show(this, "Import from " + source, "No connections were found." + (result.Left.Count > 0 ? "\n\nLeft out:\n" + string.Join("\n", result.Left.Select(l => "  - " + l)) : ""), null, "OK");
            return;
        }
        if (askForFolder)
        {
            var target = await AskImportFolder(source, askFolder, profiles);
            if (target == null) return;
            SessionFiles.MoveIntoFolder(profiles, askFolder, target.Value.Folder, target.Value.Flatten);
        }
        RefreshFromDisk();
        int added = SessionFiles.Merge(_store, profiles);
        if (added > 0) { SaveStore(); RefreshTree(); }
        int skipped = profiles.Count - added;
        SetStatusMessage("Imported " + added + " connection" + (added != 1 ? "s" : "") + " from " + source + (skipped > 0 ? "; " + skipped + " already existed" : "") + ".");
        if (result.Left.Count > 0 || note.Length > 0)
        {
            string text = result.Left.Count > 0 ? "Not imported:\n" + string.Join("\n", result.Left.Select(l => "  - " + l)) : "";
            if (note.Length > 0) text += (text.Length > 0 ? "\n\n" : "") + note;
            await Ask.Show(this, "Import from " + source, "Imported " + added + " connection" + (added != 1 ? "s" : "") + (skipped > 0 ? " (" + skipped + " already existed)" : "") + ".\n\n" + text, null, "OK");
        }
    }

    private async Task RunImporter(string source, Func<ImportResult> read, string note, string askFolder)
    {
        ImportResult result;
        try { result = read(); }
        catch (Exception ex) { await Ask.Show(this, "Import from " + source, ex.Message, null, "OK"); return; }
        await CompleteImport(source, result, note, askFolder);
    }

    /// <summary>Import from a NetBox server: the folder is chosen in the window itself (Invoke-PSTermImportNetBox).</summary>
    private async Task ImportNetBox()
    {
        var dlg = new NetBoxImportWindow(_store);
        await dlg.ShowDialog(this);
        if (dlg.Result != null) await CompleteImport("NetBox", dlg.Result, dlg.Note, "", askForFolder: false);
    }

    /// <summary>Import from LANCOM LMC, or bring the connections imported before up to date (Invoke-PSTermImportLmc).</summary>
    private async Task ImportLmc()
    {
        var dlg = new LmcImportWindow(_store);
        await dlg.ShowDialog(this);
        if (dlg.Read == null) return;
        RefreshFromDisk();
        var (summary, _) = ApplyLmc(dlg.Read, dlg.Folder, dlg.Group);
        await Ask.Show(this, "Import from LANCOM LMC", summary, null, "OK");
    }

    /// <summary>Bring the connections up to date with what LMC listed; returns the summary and whether a project failed.</summary>
    internal (string Summary, bool Problems) ApplyLmc(IReadOnlyList<CloudProject> read, string folder, string group)
    {
        var total = new CloudCounts();
        var problems = new List<string>();
        int devices = 0;
        foreach (var project in read)
        {
            if (project.Error.Length > 0) { problems.Add(project.Name + ": " + project.Error); continue; }
            devices += project.Devices.Count;
            var c = CloudImport.Sync(_store, project.Devices, project.Id, project.Name, folder, group);
            total.Added += c.Added; total.Updated += c.Updated; total.Unchanged += c.Unchanged; total.NoAddress += c.NoAddress; total.Missing += c.Missing;
        }
        SaveStore();
        RefreshTree();
        var lines = new List<string>
        {
            "LMC listed " + CountText(devices, "device") + " in " + CountText(read.Count - problems.Count, "project") + ".", "",
            "New connections: " + total.Added, "Brought up to date: " + total.Updated, "Unchanged: " + total.Unchanged,
        };
        if (total.NoAddress > 0) lines.Add("Left out, no address reported: " + total.NoAddress);
        if (total.Missing > 0) lines.Add("No longer listed (kept, marked in the tooltip): " + total.Missing);
        if (problems.Count > 0) { lines.Add(""); lines.Add("Not read:"); lines.AddRange(problems.Select(p => "  - " + p)); }
        SetStatusMessage("LMC: " + total.Added + " new, " + total.Updated + " updated, " + total.Unchanged + " unchanged.", problems.Count > 0 ? 1 : 0);
        return (string.Join("\n", lines), problems.Count > 0);
    }

    private async Task ImportPutty(string? path = null)
    {
        path ??= await PickFile("Import PuTTY sessions from a .reg file", new FilePickerFileType("Registry files") { Patterns = new[] { "*.reg" } });
        if (string.IsNullOrEmpty(path)) return;
        await RunImporter("PuTTY", () => Importers.PuttyRegFile(path), "Only the file was read. Passwords are not part of PuTTY sessions.", "PuTTY");
    }

    private async Task ImportSshConfig(string? path = null)
    {
        ImportResult result;
        try { result = Importers.SshConfig(path); }
        catch (Exception ex) { await Ask.Show(this, "Import from ssh_config", ex.Message, null, "OK"); return; }
        if (result.Profiles.Count == 0) { SetStatusMessage("No hosts were found in ~/.ssh/config.", 1); return; }
        await CompleteImport("ssh_config", result, "", "ssh_config");
    }

    private async Task ImportSecureCrt(string? path = null)
    {
        if (string.IsNullOrEmpty(path))
        {
            string home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            // Where SecureCRT keeps them on a Mac, and on Linux.
            string guess = new[] { System.IO.Path.Combine(home, "Library/Application Support/VanDyke/SecureCRT/Config/Sessions"), System.IO.Path.Combine(home, ".vandyke/SecureCRT/Config/Sessions") }.FirstOrDefault(Directory.Exists) ?? home;
            var folders = await StorageProvider.OpenFolderPickerAsync(new FolderPickerOpenOptions
            {
                Title = "SecureCRT's Sessions folder (Config/Sessions)",
                AllowMultiple = false,
                SuggestedStartLocation = await StorageProvider.TryGetFolderFromPathAsync(guess),
            });
            path = folders.Count > 0 ? folders[0].TryGetLocalPath() : null;
            if (string.IsNullOrEmpty(path)) return;
        }
        await RunImporter("SecureCRT", () => Importers.SecureCrt(path), "Passwords were not imported: SecureCRT keeps them encrypted with its own key. Set them again in each connection, or in a folder's settings.", "SecureCRT");
    }

    private async Task ImportMobaXterm(string? path = null)
    {
        path ??= await PickFile("Import from MobaXterm (Sessions > Export)", new FilePickerFileType("MobaXterm sessions") { Patterns = new[] { "*.mxtsessions", "*.ini" } });
        if (string.IsNullOrEmpty(path)) return;
        await RunImporter("MobaXterm", () => Importers.MobaXterm(path), "Passwords were not imported. Only SSH sessions are read.", "MobaXterm");
    }

    /// <summary>An mRemoteNG connection file, keeping its folders (Invoke-PSTermImportMRemoteNG).</summary>
    private async Task ImportMRemoteNG(string? path = null)
    {
        path ??= await PickFile("Import from mRemoteNG (confCons.xml or an XML export)", new FilePickerFileType("mRemoteNG connection files") { Patterns = new[] { "*.xml" } });
        if (string.IsNullOrEmpty(path)) return;
        ImportResult result;
        try { result = Importers.MRemoteNG(path); }
        catch (Exception ex) { await Ask.Show(this, "Import from mRemoteNG", ex.Message, null, "OK"); return; }
        string note = "Passwords were not imported. Set them again in each connection, or in a folder's settings.";
        await CompleteImport("mRemoteNG", result, result.Note.Length > 0 ? result.Note + "\n\n" + note : note, "mRemoteNG");
    }

    /// <summary>Connections from a CSV file, with a preview before anything is added (Invoke-PSTermImportCsv).</summary>
    private async Task ImportCsv(string? path = null, string folder = "")
    {
        path ??= await PickFile("Import connections from CSV", new FilePickerFileType("CSV files") { Patterns = new[] { "*.csv", "*.txt" } });
        if (string.IsNullOrEmpty(path)) return;
        CsvTable table;
        try { table = CsvImport.Read(path); }
        catch (Exception ex) { await Ask.Show(this, "Import CSV", "The file could not be read.", ex.Message, "OK"); return; }
        if (table.Rows.Count == 0) { await Ask.Show(this, "Import CSV", "The file has no rows.", null, "OK"); return; }

        var dlg = new CsvImportDialog(_store, table, System.IO.Path.GetFileName(path), folder);
        await dlg.ShowDialog(this);
        if (dlg.Result == null || dlg.Result.Count == 0) return;
        RefreshFromDisk();
        int added = SessionFiles.Merge(_store, dlg.Result);
        SaveStore();
        RefreshTree();
        int skipped = dlg.Result.Count - added;
        SetStatusMessage("Imported " + added + " connection" + (added != 1 ? "s" : "") + " from " + System.IO.Path.GetFileName(path) + (skipped > 0 ? "; " + skipped + " already existed" : "") + ".");
    }

    // =====================================================================
    // File transfer (TransferUi.ps1)
    // =====================================================================

    /// <summary>The Transfer drop-down: send or receive, each protocol; all greyed out, with the reason, when the tab cannot.</summary>
    private List<object> TransferEntries()
    {
        string why = Transfers.WhyNot(_active);
        var entries = new List<object>();
        foreach (var kind in Transfers.Kinds)
        {
            // Receiving under a line of its own.
            if (!kind.Send && entries.Count > 0 && entries[^1] is not Separator && Transfers.Kinds[entries.Count - 1].Send) entries.Add(new Separator());
            var k = kind;
            entries.Add(MenuEntry(kind.Label, () => _ = StartTransfer(k), why.Length == 0, why.Length > 0 ? why : kind.Tip));
        }
        entries.Add(new Separator());
        entries.Add(MenuEntry("TFTP server", ShowTftpServer, true, "Let a device fetch a file from this computer, for a firmware upgrade or ROMMON recovery. Read-only, one folder."));
        return entries;
    }

    private TransferWindow? _transferWindow;

    /// <summary>For the tests: start without the question.</summary>
    internal bool SkipTransferConfirm { get; set; }

    /// <summary>
    /// Ask for the file, say what has to be done on the device, start the transfer and show its progress
    /// (Start-PSTermTransfer). <paramref name="path"/> is for the tests: the file or folder to use without asking.
    /// Returns the job once it runs; the progress window reports how it ended.
    /// </summary>
    private async Task<PSTerm.Transfer.TransferJob?> StartTransfer(TransferKind kind, string? path = null)
    {
        var tab = _active;
        string why = Transfers.WhyNot(tab);
        if (why.Length > 0) { await Ask.Show(this, "File transfer", why, null, "OK"); return null; }

        bool overwrite = false;
        if (string.IsNullOrEmpty(path))
        {
            if (kind.Send)
            {
                var files = await StorageProvider.OpenFilePickerAsync(new FilePickerOpenOptions { Title = "File to send", AllowMultiple = false });
                path = files.Count > 0 ? files[0].TryGetLocalPath() : null;
            }
            else if (kind.Protocol == "xmodem")
            {
                var file = await StorageProvider.SaveFilePickerAsync(new FilePickerSaveOptions { Title = "Save the received file as", ShowOverwritePrompt = true });
                path = file?.TryGetLocalPath();
                overwrite = true;
            }
            else
            {
                var folders = await StorageProvider.OpenFolderPickerAsync(new FolderPickerOpenOptions { Title = "Folder for the received files (an existing file is never overwritten)", AllowMultiple = false });
                path = folders.Count > 0 ? folders[0].TryGetLocalPath() : null;
            }
            if (string.IsNullOrEmpty(path)) return null;
        }
        else if (!kind.Send && kind.Protocol == "xmodem") overwrite = true;

        string protocol = kind.Protocol.ToUpperInvariant();
        if (!SkipTransferConfirm)
        {
            string text = kind.Send
                ? "Send '" + System.IO.Path.GetFileName(path) + "' with " + protocol + ".\n\nStart the receiving side on the device first (for a Cisco boot loader or IOS: the xmodem or ymodem copy command). While the file is sent, the screen is not updated and the keyboard is not used. PSTerm waits up to a minute for the device to ask for the file."
                : "Receive with " + protocol + " into:\n" + path + "\n\nStart the sending side on the device first, then start this. PSTerm asks the device to send and waits up to a minute for it to begin.";
            if (await Ask.Show(this, "File transfer", text + "\n\nStart the transfer now?", null, "Cancel", "Start") != 1) return null;
        }
        // The question may have taken a while: the connection may be gone, or busy with another transfer.
        why = Transfers.WhyNot(tab);
        if (why.Length > 0) { await Ask.Show(this, "File transfer", why, null, "OK"); return null; }

        PSTerm.Transfer.TransferJob job;
        try
        {
            job = kind.Send ? tab!.StartSend(kind.Protocol, path) : tab!.StartReceive(kind.Protocol, path, overwrite);
        }
        catch (Exception ex)
        {
            await Ask.Show(this, "File transfer", "The transfer could not be started: " + ex.Message, null, "OK");
            return null;
        }
        SetStatusMessage((kind.Send ? "Send " : "Receive ") + kind.Protocol + ": waiting for the device...");
        _ = ShowTransferProgress(job, tab);
        return job;
    }

    private async Task ShowTransferProgress(PSTerm.Transfer.TransferJob job, TerminalTab tab)
    {
        var w = new TransferWindow(job);
        _transferWindow = w;
        try { await w.ShowDialog(this); }
        finally { _transferWindow = null; }

        var r = job.Result;
        if (r != null && r.Success)
        {
            string names = string.Join(", ", r.Files.Select(System.IO.Path.GetFileName));
            SetStatusMessage("Transfer finished: " + Transfers.FormatBytes(r.Bytes) + (names.Length > 0 ? " (" + names + ")" : "") + ", " + r.Retries + " block" + (r.Retries != 1 ? "s" : "") + " repeated.");
            if (_tabs.Contains(tab)) Dispatcher.UIThread.Post(() => tab.View.Focus(), DispatcherPriority.Input);
        }
        else
        {
            string message = r != null && r.Error.Length > 0 ? r.Error : "The transfer did not finish.";
            SetStatusMessage("Transfer failed: " + message, 1);
            await Ask.Show(this, "File transfer", "The transfer did not complete: " + message, null, "OK");
        }
    }

    // =====================================================================
    // Split view (Tabs.ps1)
    // =====================================================================

    /// <summary>In the split view every tab on screen is being looked at, not only the selected one.</summary>
    private bool OnScreen(TerminalTab tab) => tab == _active || _paneHost.IsShown(tab.View);

    /// <summary>The tab shown in a pane of the split view (null: an empty pane). The host holds what each pane shows.</summary>
    private TerminalTab? PaneTab(int index)
    {
        var panes = _paneHost.Panes;
        return index >= 0 && index < panes.Length ? TabOf(panes[index]) : null;
    }

    private TerminalTab? TabOf(Control? view) => view == null ? null : _tabs.FirstOrDefault(t => ReferenceEquals(t.View, view));

    /// <summary>
    /// Decide which tab each pane shows (Update-PSTermPanes). The selected tab goes into the active pane, or,
    /// when it is on screen already, its pane becomes the active one (when the active pane is empty it moves
    /// there instead). The other panes keep their tabs, and an empty pane takes the first tab that is not on
    /// screen, in tab order. With one pane this is simply: the selected tab is shown.
    /// </summary>
    private void UpdatePanes()
    {
        var held = _paneHost.Panes;
        int count = held.Length;
        // What each pane shows is what the host holds: panes are added, closed and moved there.
        var panes = new TerminalTab?[count];
        for (int i = 0; i < count; i++) panes[i] = TabOf(held[i]);

        var selected = _active;
        if (selected != null)
        {
            int activePane = _paneHost.ActivePane;
            int at = Array.IndexOf(panes, selected);
            if (at < 0) panes[activePane] = selected;
            else if (at != activePane)
            {
                if (panes[activePane] == null) { panes[activePane] = selected; panes[at] = null; }
                else _paneHost.ActivePane = at;
            }
        }
        foreach (var item in _strip.Items)
        {
            int slot = Array.IndexOf(panes, null);
            if (slot < 0) break;
            if (item.Tag is TerminalTab tab && Array.IndexOf(panes, tab) < 0) panes[slot] = tab;
        }

        _paneHost.SetPanes(panes.Select(t => (Control?)t?.View).ToArray(), panes.Select(t => t != null && _items.TryGetValue(t, out var it) ? it : null).ToArray());
        foreach (var t in panes)
            if (t != null && _items.TryGetValue(t, out var shown) && (shown.Activity || shown.Busy)) { shown.Activity = false; shown.Busy = false; _seenOutput[t] = t.View.OutputCount; }
        _strip.Refresh();
    }

    /// <summary>A click in a pane makes its tab the selected one, so the commands act on it.</summary>
    private void OnPaneClicked(int index)
    {
        var tab = PaneTab(index);
        if (tab == null || !_items.TryGetValue(tab, out var item)) return;
        if (tab != _active) _strip.Select(item);
        // Its tab was the selected one already: a click on the title bar still puts the keys in its terminal.
        else if (!tab.View.IsFocused) Dispatcher.UIThread.Post(() => tab.View.Focus(), DispatcherPriority.Input);
    }

    /// <summary>The tabs of this window in the order the strip shows them (tabs can be dragged along it).</summary>
    private void SyncTabOrder()
    {
        var order = _strip.Items.Select(i => i.Tag as TerminalTab).OfType<TerminalTab>().ToList();
        if (order.Count != _tabs.Count || order.SequenceEqual(_tabs)) return;
        _tabs.Clear();
        _tabs.AddRange(order);
    }

    /// <summary>Remember the arrangement of the split view for the next start.</summary>
    private void SavePaneLayout()
    {
        string spec = _paneHost.LayoutSpec;
        if (PaneTree.Parse(_settings.PaneLayout)?.ToSpec() == spec && _settings.PaneLayout == spec) return;
        _settings.PaneLayout = spec;
        _settings.Save();
    }

    /// <summary>Arrange the split view as a ready-made layout (or a written one); remembered for the next start.</summary>
    private void SetPaneLayout(string layout)
    {
        var tree = PaneTree.Parse(layout);
        if (tree == null) return;
        _paneHost.LayoutSpec = tree.ToSpec();
        UpdatePanes();
        _strip.GatherShown();
        SyncTabOrder();
        if (_active != null) Dispatcher.UIThread.Post(() => _active?.View.Focus(), DispatcherPriority.Input);
        SavePaneLayout();
    }

    private const string PaneLimit = "No more than 64 panes.";

    /// <summary>Make room for one more pane beside a pane (the active one unless told which). It fills with the next tab not on screen.</summary>
    private void SplitActivePane(DockEdge edge, int index = -1)
    {
        if (index < 0) index = _paneHost.ActivePane;
        if (!_paneHost.SplitPane(index, edge)) SetStatusMessage(PaneLimit, 1);
    }

    /// <summary>Take a pane out of the split view; the session in it stays open as a tab.</summary>
    private void ClosePaneAt(int index)
    {
        if (index < 0) index = _paneHost.ActivePane;
        _paneHost.ClosePane(index);
    }

    /// <summary>Bring the tab in the pane next to the active one, in a direction, forward.</summary>
    private void SelectPaneToward(DockEdge direction)
    {
        int index = _paneHost.NeighbourOf(_paneHost.ActivePane, direction);
        if (index < 0) return;
        var tab = PaneTab(index);
        _paneHost.ActivePane = index;
        if (tab == null) return;
        if (tab != _active) _strip.Select(_items[tab]);
        else ShowTab(tab);
    }

    /// <summary>A tab let go over a pane: a side of it makes a new pane there, the middle puts the tab in that pane.</summary>
    private void OnTabDropped(StripItem item, int pane, DockEdge edge)
    {
        if (item.Tag is not TerminalTab tab) return;
        if (edge == DockEdge.Centre)
        {
            _paneHost.SetPane(pane, tab.View, item);
            _paneHost.ActivePane = pane;
        }
        else if (!_paneHost.SplitPane(pane, edge, tab.View, item))
        {
            SetStatusMessage(PaneLimit, 1);
            return;
        }
        if (_strip.SelectedItem != item) _strip.Select(item);
        else ShowTab(tab);
        _strip.GatherShown();
        SyncTabOrder();
        SavePaneLayout();
    }

    /// <summary>Bring the tab in the next pane forward (the next one that shows a tab).</summary>
    private void SelectNextPane(int delta)
    {
        int count = _paneHost.PaneCount;
        if (count < 2) return;
        for (int step = 1; step <= count; step++)
        {
            int index = ((_paneHost.ActivePane + delta * step) % count + count) % count;
            var tab = PaneTab(index);
            if (tab == null) continue;
            _paneHost.ActivePane = index;
            if (tab != _active) _strip.Select(_items[tab]);
            else ShowTab(tab);
            return;
        }
    }

    /// <summary>The ready-made layouts of the split view: name (as PaneTree reads it), menu text, tooltip.</summary>
    private static readonly (string Name, string Text, string Tip)[] PaneLayouts =
    {
        ("Single", "One tab", "Show one tab at a time."),
        ("Columns", "Two side by side", "Show two tabs next to each other."),
        ("Rows", "Two, one above the other", "Show two tabs, one above the other: for long lines."),
        ("Grid", "Four", "Show four tabs at once, one in each quarter."),
        ("Columns3", "Three side by side", "Show three tabs next to each other."),
        ("Rows3", "Three, one above the other", "Show three tabs, one above the other."),
        ("MainLeft", "One large, two small", "One large pane on the left and two small ones above each other on the right."),
        ("MainTop", "One wide, two below", "One wide pane on top and two next to each other below."),
        ("Grid6", "Six, three by two", "Show six tabs in two rows of three."),
        ("Grid9", "Nine, three by three", "Show nine tabs in three rows of three."),
    };

    /// <summary>
    /// The layouts, the one in use framed, then the ways to change this one (the ribbon's Layout menu and the
    /// tab menu's submenu). paneIndex: the pane the splitting and closing are about (-1: the active one).
    /// </summary>
    private List<object> LayoutEntries(int paneIndex = -1)
    {
        var entries = new List<object>();
        string current = _paneHost.LayoutSpec;
        foreach (var (name, text, tip) in PaneLayouts)
        {
            var one = name;
            string spec = PaneTree.PresetSpec(name);
            var m = MenuEntry(text, () => SetPaneLayout(one), true, tip);
            m.Icon = new LayoutPicture(spec, PaneTree.Parse(spec)?.ToSpec() == current);
            entries.Add(m);
        }
        entries.Add(new Separator());
        int many = _paneHost.PaneCount;
        bool more = many < PaneTree.MaxPanes;
        int target = paneIndex < 0 ? _paneHost.ActivePane : paneIndex;
        entries.Add(MenuEntry("Split pane to the right", () => SplitActivePane(DockEdge.Right, target), more, "Make room for one more pane beside this one."));
        entries.Add(MenuEntry("Split pane down", () => SplitActivePane(DockEdge.Bottom, target), more, "Make room for one more pane under this one."));
        entries.Add(MenuEntry("Close pane", () => ClosePaneAt(target), many > 1, "Take this pane out of the view. Its session stays open as a tab."));
        entries.Add(MenuEntry("Equal sizes", _paneHost.EqualisePanes, many > 1, "Give every pane the same room again. A double-click on a gap does that for the two panes beside it."));
        entries.Add(new Separator());
        var next = MenuEntry("Next pane", () => SelectNextPane(1), many > 1, "Bring the tab in the next pane forward.");
        next.InputGesture = Platform.IsMac ? Platform.Shortcut(Key.OemCloseBrackets, KeyModifiers.Meta) : new KeyGesture(Key.OemCloseBrackets, KeyModifiers.Control | KeyModifiers.Alt);
        entries.Add(next);
        entries.Add(new Separator());
        entries.Add(WorkspacesMenu());
        return entries;
    }

    // =====================================================================
    // Status bar (MainWindow.ps1, Update-PSTermStatus)
    // =====================================================================

    private int _statusLevel;

    /// <summary>The message at the left of the status bar: 0 information, 1 warning, 2 a problem.</summary>
    private void SetStatusMessage(string message, int level = 0)
    {
        var t = ChromeTheme.Current;
        _statusLevel = level;
        _statusLeft.Text = message;
        _statusLeft.Foreground = new SolidColorBrush(level == 1 ? t.Warning : level == 2 ? t.Danger : t.TextMuted);
    }

    private void UpdateStatus()
    {
        UpdateSnippetBarState();
        var tab = _active;
        bool has = tab != null;
        bool live = has && tab!.State != TabState.Closed;
        foreach (var key in new[] { "reconnect", "duplicate", "close", "paste", "selectall", "find", "clear", "reset" }) _ribbon.SetEnabled(key, has);
        _ribbon.SetEnabled("break", live && tab!.Profile.Type == "Serial");

        if (tab == null)
        {
            _statusRight.Text = "";
            return;
        }
        var parts = new List<string> { tab.View.Columns + "x" + tab.View.Rows, tab.Profile.Type };
        string encoding = Profile.Str(tab.Profile.Section("terminal"), "encoding");
        parts.Add(Kit.Shown(encoding.Length > 0 ? encoding : "Utf8"));
        if (tab.IsLogging) parts.Add("logging");
        parts.Add(tab.State switch { TabState.Connected => "connected", TabState.Closed => "disconnected", _ => "connecting" });
        _statusRight.Text = string.Join("   |   ", parts);
        if (!string.IsNullOrEmpty(tab.Status) && tab.State != TabState.Connected) SetStatusMessage(tab.Status, tab.Failed ? 2 : 0);
    }

    // =====================================================================
    // Commands
    // =====================================================================

    /// <summary>Every 0.7 s, as on Windows: the activity lights of background tabs, and serial adapters
    /// that were plugged in or pulled out.</summary>
    private int _seenRevision;
    private int _diskTicks;

    /// <summary>Show what another computer on the same profile folder saved, once it has been read in.</summary>
    private void ShowStoreChanges()
    {
        if (_store.Revision == _seenRevision || _tree.IsDragging) return;
        _seenRevision = _store.Revision;
        RefreshTree();
        UpdateLooks();
        foreach (var t in _tabs) UpdateTab(t);
        UpdateStatus();
    }

    /// <summary>Read in what another computer saved, before something is shown or changed.</summary>
    private void RefreshFromDisk()
    {
        _store.ReloadIfChanged();
        ShowStoreChanges();
    }

    private void OnTimer()
    {
        // Not while a dialog is open over the window (it works on what it was opened with); what it saves is
        // merged with the file anyway.
        if (!OwnedWindows.Any(w => w.IsDialog))
        {
            if (++_diskTicks >= 4)
            {
                _diskTicks = 0;
                _store.ReloadIfChanged();
                ReloadSnippetBarIfChanged();
            }
            ShowStoreChanges();
        }

        bool changed = false;
        foreach (var tab in _tabs)
        {
            var item = _items[tab];
            long count = tab.View.OutputCount;
            bool arrived = _seenOutput.TryGetValue(tab, out long seen) && count != seen;
            _seenOutput[tab] = count;
            if (OnScreen(tab)) { if (item.Activity || item.Busy) { item.Activity = false; item.Busy = false; changed = true; } continue; }
            if (arrived && (!item.Activity || !item.Busy)) { item.Activity = true; item.Busy = true; changed = true; }
            else if (!arrived && item.Busy) { item.Busy = false; changed = true; }
        }
        if (changed) _strip.Refresh();

        if (++_portTicks >= 2)
        {
            _portTicks = 0;
            var ports = DetectPorts();
            if (!ports.SequenceEqual(_detectedPorts))
            {
                var added = ports.Except(_detectedPorts).ToList();
                _detectedPorts = ports;
                RefreshTree();
                if (added.Count > 0) SetStatusMessage("Serial port plugged in: " + string.Join(", ", added.Select(SessionTreeModel.PortLabel)) + ". It is in the connection list.");
            }
        }
    }

    private MenuItem DetectSpeedItem(TerminalTab tab)
    {
        var item = new MenuItem { Header = "Detect speed", IsEnabled = tab.CanDetectSpeed };
        item.Click += (_, _) => _ = DetectSpeed(tab);
        ToolTip.SetTip(item, "For garbled text: sends Enter at each common speed and keeps the one that answers in readable text. If none does, the speed stays as it is. Not while the device waits for a yes: Enter accepts it.");
        return item;
    }

    /// <summary>Try the common speeds on a serial tab, say how it ended, and offer to save a speed that differs
    /// from the saved connection's (Start-PSTermBaudDetection).</summary>
    private async Task DetectSpeed(TerminalTab tab)
    {
        PSTerm.Automation.BaudDetectionJob job;
        try { job = tab.StartSpeedDetection(); }
        catch (Exception ex) { SetStatusMessage(ex.Message, 1); return; }
        string port = Profile.Str(tab.Profile.Section("serial"), "portName");
        await new BaudDetectWindow(job, port).ShowDialog(this);
        var result = job.Result;
        if (result == null) return;

        if (!result.Found)
        {
            if (result.Cancelled) SetStatusMessage("Speed detection canceled; " + port + " is back at " + result.OldRate + " baud.");
            else if (result.Error.Length > 0) SetStatusMessage("Speed detection stopped: " + result.Error + " " + port + " stays at " + result.OldRate + " baud.", 1);
            else
            {
                SetStatusMessage("No speed gave a readable answer; " + port + " is back at " + result.OldRate + " baud.", 1);
                await Ask.Show(this, "Detect speed", "No speed gave a readable answer, so " + port + " is back at " + result.OldRate + " baud.\n\nCheck that the device is on, that the cable is in its console port, and that the data bits, parity and stop bits fit.", null, "OK");
            }
            return;
        }

        int rate = result.Rate;
        tab.KeepSpeed(rate);
        string found = port + " answers at " + rate + " baud. Press Enter for a fresh prompt.";
        SetStatusMessage(found);

        var stored = tab.Temporary ? null : _store.Profiles.FirstOrDefault(p => p.Id == tab.Profile.Id);
        if (stored == null) return;
        int saved = Profile.Int(stored.Section("serial"), "baudRate", 9600);
        if (saved == rate) return;
        int answer = await Ask.Show(this, "Detect speed", port + " answers at " + rate + " baud. The saved connection '" + stored.Name + "' says " + saved + ".\n\nSave " + rate + " baud to it?", null, "Not now", "Save");
        if (answer != 1) return;
        stored.Section("serial")["baudRate"] = rate;
        tab.Profile.Section("serial")["baudRate"] = rate;
        // The connection has it now: an edit of it applies again.
        tab.KeepSpeed(0);
        if (SaveStoreQuiet() is { } problem) { SetStatusMessage("The speed could not be saved: " + problem, 1); return; }
        UpdateTab(tab);
        RefreshTree();
        SetStatusMessage(found + " Saved to '" + stored.Name + "'.");
    }

    private void SendBreak()
    {
        if (_active == null) return;
        if (_active.SendBreak()) SetStatusMessage("Break sent.");
        else SetStatusMessage("Break applies to connected serial sessions only.", 1);
    }

    private void Zoom(int direction)
    {
        double size = direction == 0 ? 13 : Math.Clamp(_settings.FontSize + direction, 8, 40);
        _settings.FontSize = size;
        _settings.Save();
        foreach (var t in _tabs) ApplyFont(t, SavedProfile(t));
    }

    /// <summary>A tab's font and size: the connection's own, else the one in Settings. The zoom keys move
    /// both alike: an own size is drawn bigger or smaller by as much as Settings > Text size is off 13.</summary>
    private void ApplyFont(TerminalTab tab, Profile profile)
    {
        var term = profile.Node["terminal"] as System.Text.Json.Nodes.JsonObject;
        string family = TerminalFonts.Family(term);
        double points = TerminalFonts.Points(term);
        double size = points > 0 ? Math.Clamp(TerminalFonts.ToScreen(points) + (_settings.FontSize - 13), 6, 60) : _settings.FontSize;
        tab.View.SetFont(family.Length > 0 ? family : Platform.MonoFont, size);
    }

    /// <summary>terminal.columns of the connection, its folders, else Settings: 0 = fit the window.</summary>
    private int ColumnsFor(TerminalLook look)
    {
        string text = look.Columns.Length > 0 ? look.Columns : _settings.TerminalColumns;
        return int.TryParse(text, out int n) && n >= 20 ? Math.Min(n, 500) : 0;
    }

    private void SetSidebar(bool visible, bool save = true)
    {
        _sidebar.IsVisible = visible;
        _splitter.IsVisible = visible;
        _split.ColumnDefinitions[0].MinWidth = visible ? 180 : 0;
        _split.ColumnDefinitions[0].Width = visible ? new GridLength(Math.Max(180, _settings.SidebarWidth)) : new GridLength(0);
        _split.ColumnDefinitions[1].Width = new GridLength(visible ? 4 : 0);
        _sidebarExpand.IsVisible = !visible;
        _ribbon.SetChecked("sidebar", visible);
        if (save)
        {
            _settings.SidebarVisible = visible;
            _settings.Save();
            FocusTerminal();
        }
    }

    private void ToggleTheme()
    {
        bool dark = !ChromeTheme.Current.IsDark;
        _settings.Theme = dark ? "Dark" : "Light";
        _settings.Save();
        ChromeTheme.Use(_settings.ChromeTheme());
        // Open terminals keep their colours, so a session never changes underneath the operator mid-task.
        SetStatusMessage("Theme: " + _settings.Theme + ". Open tabs keep their own colors.");
    }

    private void ToggleHighlight()
    {
        _settings.HighlightKeywords = !_settings.HighlightKeywords;
        _settings.Save();
        if (_highlightItem != null) _highlightItem.IsChecked = _settings.HighlightKeywords;
        UpdateLooks();
        SetStatusMessage(_settings.HighlightKeywords
            ? "Keywords are highlighted (down, err-disabled, % Invalid input, error counters), except where a connection or folder says Off."
            : "Keywords are not highlighted, except where a connection or folder says On.");
    }

    // ---- colours and highlighting of a tab (Update-PSTermHighlights) ----

    /// <summary>The saved connection behind a tab: it may have been edited since the tab was opened.</summary>
    private Profile SavedProfile(TerminalTab tab) => _store.Profiles.FirstOrDefault(p => p.Id == tab.Profile.Id) ?? tab.Profile;

    private void ApplyLook(TerminalTab tab, bool appLight)
    {
        var profile = SavedProfile(tab);
        var look = FolderSettings.Look(_store, profile);
        // Settings > Terminal: the colours where neither the connection nor its folders pick a scheme.
        if (look.Scheme.Length == 0)
        {
            look.Scheme = _settings.TerminalScheme;
            if (look.Foreground.Length == 0) look.Foreground = Looks.FormatColor(_settings.TerminalForeground);
            if (look.Background.Length == 0) look.Background = Looks.FormatColor(_settings.TerminalBackground);
            if (look.Cursor.Length == 0) look.Cursor = Looks.FormatColor(_settings.TerminalCursor);
        }
        var palette = Looks.Palette(look, appLight);
        tab.View.Palette = palette;
        bool on = look.Highlight.Length > 0 ? look.Highlight == "On" : _settings.HighlightKeywords;
        bool dark = PSTerm.Render.TerminalPalette.Luminance(palette.Background) < 0.5;
        tab.View.SetHighlights(on ? Looks.HighlightRules(dark, Profile.Str(profile.Node, "devicePreset")) : null);
        _tabLight[tab] = appLight;
        ApplyFont(tab, profile);
        tab.View.FixedColumns = ColumnsFor(look);
    }

    /// <summary>A tab keeps the light or dark it was opened with while its connection picks no scheme.</summary>
    private readonly Dictionary<TerminalTab, bool> _tabLight = new();

    /// <summary>Give every open tab the colours and highlighting its connection has now.</summary>
    private void UpdateLooks()
    {
        foreach (var t in _tabs) ApplyLook(t, _tabLight.TryGetValue(t, out var light) ? light : !ChromeTheme.Current.IsDark);
    }

    // ---- what a tab asks the window ----

    private async Task<string> AskHostKey(TerminalTab tab, string host, List<KnownKey> keys)
    {
        SelectTab(tab);
        var dlg = new HostKeyDialog(host, keys);
        await dlg.ShowDialog(this);
        if (dlg.Answer == "Reject") SetStatusMessage("Not connected: the host key of " + host + " was not trusted.", 1);
        else SetStatusMessage("Connecting to " + host + "...");
        return dlg.Answer;
    }

    private async Task<bool> AskHostKeyPrompt(TerminalTab tab, string fingerprint)
    {
        SelectTab(tab);
        string shown = fingerprint.Length > 0
            ? "Fingerprint: " + fingerprint + "\n\nCompare it with the one from the device (show ssh / crypto key) if you can."
            : "ssh did not show a fingerprint. Only trust it if you are sure this is the device.";
        int answer = await Ask.ShowWithDefault(this, "Unknown host key", "The server's host key is not known yet. Trust it and continue connecting?", shown, 0, "Cancel", "Trust and connect");
        return answer == 1;
    }

    /// <summary>After an SSH session failed: help with no common algorithm, or with a host key that changed.</summary>
    private async Task<bool> SshEndHelp(TerminalTab tab)
    {
        string screen = tab.ScreenText(60);
        if (SshHelp.ParseNegotiation(screen) is { } info) return await NegotiationHelp(tab, info);
        if (SshHelp.ParseHostKeyChange(screen) is { } change) return await HostKeyChangedHelp(tab, change);
        return false;
    }

    private async Task<bool> NegotiationHelp(TerminalTab tab, NegotiationError info)
    {
        string thing = info.Kind switch { "kex" => "key exchange method", "hostkey" => "host key type", "cipher" => "cipher", _ => "MAC (integrity check)" };
        var supported = await Task.Run(() => SshHelp.Supported(info.Kind == "hostkey" ? "key" : info.Kind));
        var fix = SshHelp.Fix(info, supported);
        string version = SshHelp.Version();
        string versionText = version.Length > 0 ? " (" + version + ")" : "";
        SelectTab(tab);
        if (!fix.Fixable)
        {
            await Ask.Show(this, "No common " + thing, "The device at " + info.Address + " offers only: " + string.Join(", ", info.Offer) + ".",
                "The installed ssh" + versionText + " has none of them, and PSTerm cannot turn them back on. Update the device, or use an ssh client that still has them.", "OK");
            return false;
        }
        string detail = "Allow: " + string.Join(", ", fix.Allowed)
            + (fix.Weak.Count > 0 ? "\n\nWeak (old and breakable): " + string.Join(", ", fix.Weak) + ".\nAllow this only for a device you cannot update, on a network you control." : "")
            + (fix.Missing.Count > 0 ? "\n\nThis ssh no longer has: " + string.Join(", ", fix.Missing) + "." : "")
            + "\n\nThis adds  " + fix.Option + "  to the connection's SSH options and changes nothing else.";
        int answer = await Ask.ShowWithDefault(this, "No common " + thing,
            "ssh and " + info.Address + " have no " + thing + " in common: the device offers only " + string.Join(", ", info.Offer) + ". Allow what it offers for this connection and try again?",
            detail, 0, "Cancel", "Allow and connect");
        if (answer != 1) return false;
        if (SshHelp.AddOption(tab.Profile.Section("ssh"), fix.Option))
        {
            // A "connect as" tab holds a copy: the saved connection learns it too.
            var stored = _store.Profiles.FirstOrDefault(p => p.Id == tab.Profile.Id);
            if (stored != null && !ReferenceEquals(stored, tab.Profile)) SshHelp.AddOption(stored.Section("ssh"), fix.Option);
            if (stored != null) SaveStore();
        }
        return true;
    }

    private async Task<bool> HostKeyChangedHelp(TerminalTab tab, HostKeyChange info)
    {
        var target = FolderSettings.ConnectProfile(_store, tab.Profile);
        var ssh = target.Section("ssh");
        // A connection with its own host key is known under its alias, which means nothing to read.
        string alias = PSTerm.Backends.SshArguments.HostKeyAliasIn(SessionFactory.SshOptions(target, null).ExtraOptions);
        string pattern = info.Pattern.Length > 0 ? info.Pattern : alias.Length > 0 ? alias : SshHelp.KnownHostsPattern(Profile.Str(ssh, "host"), Profile.Int(ssh, "port", 22));
        string shown = alias.Length > 0 && pattern == alias ? "the connection '" + tab.Profile.Name + "'" : pattern;
        string file = SshHelp.KnownHostsFileFor(Profile.StrList(ssh, "extraOptions"));
        bool sameFile = true;
        if (info.File.Length > 0)
        {
            string offending = info.File.StartsWith("~/", StringComparison.Ordinal) ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), info.File.Substring(2)) : info.File;
            try { sameFile = string.Equals(Path.GetFullPath(offending), Path.GetFullPath(file), StringComparison.Ordinal); } catch (Exception) { sameFile = false; }
        }
        SelectTab(tab);
        if (!sameFile || !SshHelp.IsKnownHostsPattern(pattern))
        {
            await Ask.Show(this, "Host key changed", "The host key of " + shown + " is not the one remembered, and ssh stopped.",
                "The old key is in " + (info.File.Length > 0 ? info.File + " (line " + info.Line + ")" : "a known_hosts file") + ", which is not the list PSTerm uses (" + file + "), so PSTerm will not change it. If you know the device was replaced, remove that line yourself.", "OK");
            return false;
        }
        var old = await Task.Run(() => SshHelp.KnownKeys(pattern, file));
        string oldText = old.Count > 0 ? string.Join("\n", old.Select(k => "  " + k.KeyType + "  " + k.Fingerprint)) : "  (could not be read)";
        string newText = info.NewFingerprint.Length > 0 ? "  " + info.KeyType + "  " + info.NewFingerprint : "  (ssh did not show it)";
        int answer = await Ask.ShowWithDefault(this, "Host key changed",
            "The key of " + shown + " is not the one PSTerm remembered. This is normal after the device was replaced, reset or given a new key. It is also what an attacker in the middle looks like: compare the new fingerprint with the device itself (on a switch: show ssh, or crypto key) before you go on.\n\nForget the old key and connect again? You are then asked about the new key as for a new device. The old list is kept as " + Path.GetFileName(file) + ".old.",
            "Remembered:\n" + oldText + "\n\nOffered now:\n" + newText,
            0, "Cancel", "Forget the old key");
        if (answer != 1) return false;
        var (removed, text) = await Task.Run(() => SshHelp.ForgetKey(pattern, file));
        if (!removed)
        {
            await Ask.Show(this, "Host key changed", "The old key could not be removed.", text, "OK");
            return false;
        }
        SetStatusMessage("Forgot the old host key of " + shown + ".");
        return true;
    }

    // ---- names that fill themselves in (Register-PSTermAutoName, Set-PSTermProfileName) ----

    /// <summary>Look up a name for a connection that is only called by its address.</summary>
    private async void RegisterAutoName(Profile profile)
    {
        string host = profile.Type switch { "SSH" => Profile.Str(profile.Section("ssh"), "host"), "Telnet" => Profile.Str(profile.Section("telnet"), "host"), _ => "" };
        if (!PSTerm.Automation.NameLookup.LooksLikeAddress(host)) return;
        var lookup = PSTerm.Automation.NameLookup.Start(host.Trim());
        var clock = System.Diagnostics.Stopwatch.StartNew();
        while (!lookup.Done && clock.Elapsed.TotalSeconds < 12) await Task.Delay(200);
        if (lookup.Name.Length > 0 && Profile.Bool(profile.Node, "autoName", false)) SetProfileName(profile, lookup.Name);
    }

    /// <summary>Give a connection the name the network or the device reported.</summary>
    private void SetProfileName(Profile profile, string name)
    {
        var stored = _store.Profiles.FirstOrDefault(p => p.Id == profile.Id);
        // Names identify a connection, so one name belongs to one connection.
        string unique = name;
        for (int n = 2; _store.Profiles.Any(p => p.Id != profile.Id && string.Equals(p.Name, unique, StringComparison.OrdinalIgnoreCase)); n++) unique = name + " (" + n + ")";
        profile.Name = unique;
        profile.Node["autoName"] = false;
        if (stored != null)
        {
            stored.Name = unique;
            stored.Node["autoName"] = false;
            SaveStore();
            RefreshTree();
        }
        foreach (var t in _tabs.Where(t => t.Profile.Id == profile.Id)) UpdateTab(t);
        UpdateStatus();
        SetStatusMessage("Named the connection '" + unique + "'.");
    }

    // ---- Settings, the command palette (Show-PSTermSettings, Show-PSTermCommandPalette) ----

    /// <summary>What the tabs and the connection code read from the settings without a window at hand.</summary>
    private void ApplyStatics()
    {
        TerminalTab.PacePaste = _settings.PacePaste;
        TerminalTab.PaceLines = _settings.PacePasteLines;
        TerminalTab.DefaultSshUser = _settings.DefaultSshUser;
        FolderSettings.GlobalDnsDomain = _settings.DnsDomain;
    }

    private void ApplyMouse(TerminalTab tab)
    {
        tab.View.RightClick = _settings.RightClick;
        tab.View.CopyOnSelect = _settings.CopyOnSelect;
        tab.View.KeepReadable = _settings.KeepReadable;
        tab.View.AnnounceOutput = _settings.AnnounceOutput;
        tab.View.ContextMenu = _settings.RightClick == "Menu" ? BuildTerminalMenu(tab) : null;
    }

    private async Task ShowSettings(string page = "General")
    {
        string themeBefore = _settings.Theme + string.Join(",", _settings.UiDark) + string.Join(",", _settings.UiLight);
        var dlg = new SettingsWindow(_settings, _fixedKeys.ToList(), page);
        await dlg.ShowDialog(this);
        if (dlg.MasterPasswordDone.Length > 0) SetStatusMessage(dlg.MasterPasswordDone);
        if (!dlg.Saved) return;
        if (!DataPaths.SameFolder(DataPaths.Resolve(dlg.ProfileFolderText), DataPaths.ProfileFolder))
        {
            await SetNewProfileFolder(dlg.ProfileFolderText);
            return;
        }
        ApplySettings(themeBefore != _settings.Theme + string.Join(",", _settings.UiDark) + string.Join(",", _settings.UiLight));
        SetStatusMessage("Settings saved.");
    }

    /// <summary>Make everything follow the settings as they are now.</summary>
    private void ApplySettings(bool themeChanged)
    {
        ApplyStatics();
        if (themeChanged) ChromeTheme.Use(_settings.ChromeTheme());
        foreach (var t in _tabs)
        {
            t.View.OptionIsMeta = _settings.OptionIsMeta;
            ApplyMouse(t);
        }
        UpdateLooks();
        BuildMenu();
        _detectedPorts = DetectPorts();
        RefreshTree();
        UpdateStatus();
    }

    /// <summary>The commands of the palette: what the menus and the ribbon do, and every saved connection.</summary>
    private List<PaletteCommand> PaletteCommands()
    {
        string K(string id, string fallback = "") => Shortcuts.For(id, _settings.KeyBindings) is { } g ? Shortcuts.Format(g) : fallback;
        var list = new List<PaletteCommand>
        {
            new("New connection...", K("newconnection", "Create a saved connection"), () => _ = NewConnection(SelectedFolder())),
            new("New folder...", "Keep connections together in a folder", () => _ = NewFolder("")),
            new("New local shell", K("localshell"), OpenLocalShell),
            new("Go to the Connect to box", K("quickconnect"), FocusQuickConnect),
            new("Credentials", "Saved credentials and enable passwords", ShowCredentialManager),
            new("Master password...", "Share saved passwords between computers", () => _ = ShowMasterPassword()),
            new("Manage snippets", "Saved blocks of commands", ShowSnippetManager),
            new("Scratchpad", "Write lines and send them one by one", ShowScratchpad, "notepad command window send lines"),
            new("Broadcast to several tabs...", K("broadcast", "One line to several tabs"), ShowBroadcast),
            new("Plugins", K("plugins", "Read-only checks of many devices at once"), ShowPlugins),
            new("Rollout...", K("rollout", "Change many devices from a template"), ShowRollout),
            new("Compare backups...", K("comparebackups", "Two saved configurations"), ShowBackupCompare),
            new("TFTP server", "Send firmware to a device", ShowTftpServer),
            new("Import from CSV...", "A spreadsheet export", () => _ = ImportCsv()),
            new("Import PSTerm session file...", ".psterm", () => _ = ImportSessions()),
            new("Import PuTTY sessions...", "From a .reg file", () => _ = ImportPutty()),
            new("Import ssh_config hosts", "From ~/.ssh/config", () => _ = ImportSshConfig()),
            new("Import SecureCRT sessions...", "Keeps the folders", () => _ = ImportSecureCrt()),
            new("Import MobaXterm sessions...", "From an export file", () => _ = ImportMobaXterm()),
            new("Import mRemoteNG connections...", "From confCons.xml", () => _ = ImportMRemoteNG()),
            new("Import from NetBox...", "Devices through the API", () => _ = ImportNetBox()),
            new("Import from LANCOM LMC...", "Projects through the API", () => _ = ImportLmc()),
            new("Scan network for SSH...", "Find devices in an address range", () => _ = ScanNetwork(SelectedFolder())),
            new("Check for updates", "Asks GitHub for the newest release", () => _ = CheckForUpdatesNow()),
            new("Export all connections...", ".psterm", () => _ = ExportSessions("All", "")),
            new("Show or hide connection list", K("sidebar", "Show or hide"), () => SetSidebar(!_sidebar.IsVisible)),
            new("Collapse all folders", "In the connection list", () => SetAllFolders(true)),
            new("Expand all folders", "In the connection list", () => SetAllFolders(false)),
            new("Layout: one tab", K("layoutsingle", "One tab at a time"), () => SetPaneLayout("Single")),
            new("Layout: two side by side", K("layoutcolumns", "Split view"), () => SetPaneLayout("Columns")),
            new("Layout: two, one above the other", K("layoutrows", "Split view"), () => SetPaneLayout("Rows")),
            new("Layout: four", K("layoutgrid", "Four tabs at once"), () => SetPaneLayout("Grid")),
            new("Next pane", K("nextpane", "In the split view"), () => SelectNextPane(1)),
            new("Layout: three side by side", "Split view", () => SetPaneLayout("Columns3")),
            new("Layout: six", "Split view, three by two", () => SetPaneLayout("Grid6")),
            new("Layout: nine", "Split view, three by three", () => SetPaneLayout("Grid9")),
            new("Split pane to the right", K("splitright", "One more pane beside this one"), () => SplitActivePane(DockEdge.Right)),
            new("Split pane down", K("splitdown", "One more pane under this one"), () => SplitActivePane(DockEdge.Bottom)),
            new("Close pane", K("closepane", "Take this pane out of the view"), () => ClosePaneAt(-1)),
            new("Settings...", K("settings", "Default user, DNS domain, reopening tabs"), () => _ = ShowSettings()),
            new("Terminal settings...", "Colors, paste, mouse, highlighting", () => _ = ShowSettings("Terminal")),
            new("Window colors...", "Theme and its colors", () => _ = ShowSettings("Window")),
            new("Keys...", "Keys for commands and snippets", () => _ = ShowSettings("Keys")),
            new("Close tab", K("closetab"), () => _ = CloseTab(_active)),
            new("Reconnect tab", K("reconnect"), () => _active?.Reconnect()),
            new("Disconnect", K("disconnect"), () => _active?.Disconnect()),
            new("Clear scrollback", K("clearscrollback"), () => _active?.View.ClearScrollback()),
            new("Find in scrollback...", K("find"), ShowFind),
            new("Copy selection", Platform.IsMac ? "Cmd+C" : "Ctrl+Shift+C", () => _active?.View.CopySelection()),
            new("Paste", Platform.IsMac ? "Cmd+V" : "Ctrl+Shift+V", () => _active?.View.PasteClipboard()),
            new("Select all", "", () => _active?.View.SelectAll()),
            new("Reset terminal", "Clear the screen and modes", () => _active?.View.ResetTerminal()),
            new("Stop the running snippet", "One that waits for the device", () => { if (_active != null) StopSnippet(_active, "Stopped."); }),
            new("Send break", K("break", "Serial only"), SendBreak),
        };
        if (_active is { CanDetectSpeed: true } serialTab)
            list.Add(new("Detect speed", "Serial: for garbled text", () => _ = DetectSpeed(serialTab)));
        foreach (var kind in Transfers.Kinds)
        {
            var k = kind;
            list.Add(new(k.Label, "Serial or Telnet", () => _ = StartTransfer(k)));
        }
        list.Add(new("Switch between dark and light", "Theme", ToggleTheme));
        list.Add(new("Show the logs folder", "Session logs", ShowLogs));
        list.Add(new("Open the PSTerm folder", "Logs, plugins and device types", () => Platform.OpenFolder(DataPaths.Root)));
        list.Add(new("Open the profile folder", "Connections, settings and snippets", () => Platform.OpenFolder(DataPaths.ProfileFolder)));
        foreach (var entry in DataPaths.ProfileList().Where(e => !e.Current))
        {
            var en = entry;
            list.Add(new("Profile: " + (en.Folder.Length > 0 ? en.Name : "Default"), "Switch to " + DataPaths.Resolve(en.Folder), () => _ = SetNewProfileFolder(en.Folder, en.Name, quiet: true)));
        }
        list.Add(new("Add a profile folder...", "Another set of connections, settings and snippets", () => _ = AddProfileFolder()));
        list.Add(new("Snippet buttons: show or hide", "The bar under the terminals", () => ChangeSnippetBar("", null, !_settings.SnippetBarVisible)));
        AddWorkspaceCommands(list);
        foreach (var snippet in Snippets.Load())
        {
            var sn = snippet;
            list.Add(new("Snippet: " + sn.Name, _settings.SnippetKeys.TryGetValue(sn.Id, out var keys) ? keys : "Send to the current tab", () => _ = InvokeSnippet(sn)));
        }
        foreach (var profile in _store.Profiles)
        {
            var p = profile;
            list.Add(new("Connect: " + p.Name, p.Summary, () => Open(p), Profile.Str(p.Node, "notes")));
        }
        return list;
    }

    private CommandPalette? _palette;

    private void ShowPalette()
    {
        if (_palette != null) { _palette.Activate(); return; }
        var palette = new CommandPalette(PaletteCommands());
        _palette = palette;
        palette.Closed += (_, _) => { if (_palette == palette) _palette = null; };
        palette.PlaceOver(this);
        palette.Show(this);
    }

    /// <summary>Fold or open every folder of the session list.</summary>
    private void SetAllFolders(bool folded)
    {
        foreach (var path in _store.AllFolderPaths())
        {
            if (folded) _collapsed.Add("f:" + path); else _collapsed.Remove("f:" + path);
        }
        _settings.CollapsedFolders = _collapsed.OrderBy(x => x, StringComparer.Ordinal).ToList();
        _settings.Save();
        RefreshTree();
    }

    /// <summary>Settings > General: the saved connections open now, to connect them again at the next start.</summary>
    private void RememberSessions()
    {
        if (!_settings.ReopenSessions) return;
        bool Saved(TerminalTab t) => !t.Temporary && _store.Profiles.Any(p => p.Id == t.Profile.Id);
        _settings.LastSessions = _tabs.Where(Saved).Select(t => t.Profile.Id).Distinct().ToList();
        // The groups go with them (the connections in each by id), so they stand again as they did.
        var groups = new List<SavedTabGroup>();
        foreach (var group in _strip.Groups)
        {
            var ids = _strip.ItemsOf(group).Select(i => i.Tag as TerminalTab).OfType<TerminalTab>().Where(Saved).Select(t => t.Profile.Id).Distinct().ToList();
            if (ids.Count == 0) continue;
            groups.Add(new SavedTabGroup { Title = group.Title, Colour = ColourText(group.Colour), Collapsed = group.Collapsed, Ids = ids });
        }
        _settings.LastGroups = groups;
        _settings.Save();
    }

    private static string ColourText(Color c) => "#" + c.R.ToString("X2") + c.G.ToString("X2") + c.B.ToString("X2");

    private void ReopenSessions()
    {
        if (!_settings.ReopenSessions) return;
        int opened = 0;
        var made = new Dictionary<string, TerminalTab>(StringComparer.Ordinal);
        foreach (var id in _settings.LastSessions)
        {
            var p = _store.Profiles.FirstOrDefault(x => x.Id == id);
            if (p == null) continue;
            Open(p);
            made.TryAdd(id, _tabs[^1]);
            opened++;
        }
        // The groups stand again: name, colour and fold. A connection that is gone leaves its group.
        var taken = new HashSet<TerminalTab>();
        var groups = new List<(List<StripItem>, string, string, bool)>();
        foreach (var saved in _settings.LastGroups)
        {
            var items = new List<StripItem>();
            foreach (var id in saved.Ids)
                if (made.TryGetValue(id, out var tab) && taken.Add(tab) && _items.TryGetValue(tab, out var item)) items.Add(item);
            groups.Add((items, saved.Title ?? "", saved.Colour, saved.Collapsed));
        }
        RestoreGroups(groups);
        if (opened > 0) SetStatusMessage("Reopened " + CountText(opened, "session") + " from last time.");
    }

    private void ToggleOptionMeta()
    {
        _settings.OptionIsMeta = !_settings.OptionIsMeta;
        _settings.Save();
        if (_optionMetaItem != null) _optionMetaItem.IsChecked = _settings.OptionIsMeta;
        foreach (var t in _tabs) t.View.OptionIsMeta = _settings.OptionIsMeta;
    }

    private void ShowLogs()
    {
        string folder = _active?.LogPath is { } p ? Path.GetDirectoryName(p)! : DataPaths.LogsFolder;
        Directory.CreateDirectory(folder);
        Platform.OpenFolder(folder);
    }

    private bool _closeConfirmed;

    private async void OnClosing(object? sender, WindowClosingEventArgs e)
    {
        if (_closeConfirmed) return;
        int live = _tabs.Count(t => t.State == TabState.Connected && t.Profile.Type != "Shell");
        int sending = _tftpWindow?.ActiveTransfers ?? 0;
        if (live > 0 || sending > 0)
        {
            e.Cancel = true;
            string question = live == 0 ? "" : live == 1 ? "Close the open connection?" : "Close " + live + " open connections?";
            if (sending > 0) question = ("The TFTP server is sending " + CountText(sending, "file") + ". " + (question.Length > 0 ? question : "Quit anyway?")).Trim();
            int answer = await Ask.Show(this, "Quit PSTerm", question, null, "Cancel", "Quit");
            if (answer != 1) return;
            _closeConfirmed = true;
        }
        _timer.Stop();
        RememberSessions();
        foreach (var t in _tabs) t.Dispose();
        _tabs.Clear();
        PSTerm.TerminalSession.WaitForTeardowns(3000);
        if (e.Cancel) Close();
    }
}
