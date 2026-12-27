// PSTerm for macOS and Linux - ConnectDialog.cs
// The connection editor (src/Ui/Dialogs.ps1, Invoke-PSTermEditProfile): five pages, Connection, SSH
// advanced, Terminal, Logging and Automation, and the same window for a folder's settings, which new
// connections in the folder start from. Beside a field whose value comes from a folder a mark says so:
// "from folder" where the folder's value is used because the connection sets nothing (user name,
// password, colours, accepting new host keys), "same as folder" where it is set here to the folder's value.

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json.Nodes;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Primitives;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.Platform.Storage;
using PSTerm.Desktop.Chrome;
using PSTerm.Desktop.Profiles;
using PSTerm.Desktop.Sessions;
using PSTerm.Desktop.Terminal;

namespace PSTerm.Desktop.Dialogs;

public enum ConnectAction { Cancel, Save, Connect }

public sealed class ConnectDialog : Window
{
    private readonly Profile _profile;
    private readonly bool _isNew;
    private readonly ProfileStore _store;
    /// <summary>Editing the settings of this folder, or null for a connection.</summary>
    private readonly string? _folderMode;
    private readonly string _originalName;

    // ---- a form: label, field, mark --------------------------------------------------

    private sealed class Form
    {
        public readonly Grid Grid = new() { ColumnDefinitions = new ColumnDefinitions("150,*,Auto"), RowSpacing = 6 };
        public readonly Dictionary<Control, Control[]> Rows = new();
        public void Show(Control field, bool show) { if (Rows.TryGetValue(field, out var parts)) foreach (var c in parts) c.IsVisible = show; }
    }

    private readonly Dictionary<string, TextBlock> _marks = new();
    private readonly Dictionary<string, Control> _fields = new();

    private T Field<T>(Form form, string label, T control, string? tip = null, string? key = null) where T : Control
    {
        int row = form.Grid.RowDefinitions.Count;
        form.Grid.RowDefinitions.Add(new RowDefinition(GridLength.Auto));
        var text = new TextBlock { Text = label, VerticalAlignment = control is TextBox { AcceptsReturn: true } ? VerticalAlignment.Top : VerticalAlignment.Center, Opacity = 0.8, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 0, 8, 0) };
        var mark = new TextBlock { VerticalAlignment = VerticalAlignment.Center, FontSize = 11, Margin = new Thickness(8, 0, 0, 0), IsVisible = false };
        Grid.SetRow(text, row); Grid.SetRow(control, row); Grid.SetRow(mark, row);
        Grid.SetColumn(control, 1); Grid.SetColumn(mark, 2);
        form.Grid.Children.Add(text); form.Grid.Children.Add(control); form.Grid.Children.Add(mark);
        form.Rows[control] = new Control[] { text, control, mark };
        if (tip != null) { ToolTip.SetTip(control, tip); ToolTip.SetTip(text, tip); }
        if (key != null) { _marks[key] = mark; _fields[key] = control; }
        return control;
    }

    private static TextBox Text(string? placeholder = null) => new() { PlaceholderText = placeholder };
    private static ComboBox Pick(params string[] items) => new() { ItemsSource = items.ToList(), HorizontalAlignment = HorizontalAlignment.Stretch };
    private static CheckBox Check(string text) => new() { Content = text };
    private static TextBox Lines(double height) => new() { AcceptsReturn = true, TextWrapping = TextWrapping.NoWrap, Height = height, FontFamily = new FontFamily(Platform.MonoFont), FontSize = 12 };

    private static Control WithButton(Control field, Button button)
    {
        button.Margin = new Thickness(6, 0, 0, 0);
        button.Classes.Add("chrome");
        var row = new DockPanel();
        DockPanel.SetDock(button, Dock.Right);
        row.Children.Add(button);
        row.Children.Add(field);
        return row;
    }

    private static TextBlock Hint(string text, bool warning = false) => new()
    {
        Text = text,
        TextWrapping = TextWrapping.Wrap,
        FontSize = 11.5,
        Margin = new Thickness(0, 4, 0, 4),
        Foreground = new SolidColorBrush(warning ? ChromeTheme.Current.Warning : ChromeTheme.Current.TextMuted),
    };

    // ---- the fields --------------------------------------------------------------------

    private readonly TextBox _name = Text("Empty: named after the address");
    private readonly AutoCompleteBox _folder = new() { PlaceholderText = "Folder, e.g. Lab/Core", FilterMode = AutoCompleteFilterMode.ContainsOrdinal };
    private readonly ComboBox _type = Pick("SSH", "Telnet", "Serial", "Shell");
    private readonly TextBox _dns = Text("Empty: the folder's, else none");
    private readonly TextBox _notes = new() { AcceptsReturn = true, TextWrapping = TextWrapping.Wrap, Height = 74 };

    private readonly TextBox _sshHost = Text("Host name or address");
    private readonly TextBox _sshPort = Text("22");
    private readonly TextBox _sshKey = Text("~/.ssh/id_ed25519 (optional)");
    private readonly TextBox _sshJump = Text("user@bastion (optional)");
    private readonly TextBox _sshKeepAlive = Text("30");
    private readonly CheckBox _sshAccept = Check("Accept new host keys automatically");
    private readonly CheckBox _sshOwnKey = Check("Keep this connection's host key separately");
    private readonly CheckBox _sshAgent = Check("Forward the SSH agent");
    private readonly CheckBox _sshCompress = Check("Enable compression");
    private readonly CheckBox _sshLegacy = Check("Allow legacy ciphers and key exchange (older equipment)");
    private readonly CheckBox _sshReconnect = Check("Reconnect automatically if the connection drops");
    private bool _ownTrust;

    private readonly TextBox _telHost = Text("Host name or address");
    private readonly TextBox _telPort = Text("23");
    private readonly ComboBox _telType = new() { ItemsSource = new[] { "xterm-256color", "xterm", "vt220", "vt100", "ansi", "linux" }, HorizontalAlignment = HorizontalAlignment.Stretch };
    private readonly CheckBox _telNeg = Check("Negotiate options actively (recommended)");
    private readonly CheckBox _telBin = Check("Request 8-bit binary mode (needed for UTF-8)");
    private readonly TextBox _telKeep = Text("0");
    private readonly CheckBox _telReconnect = Check("Reconnect automatically if the connection drops");

    private readonly ComboBox _serPort = new() { HorizontalAlignment = HorizontalAlignment.Stretch, PlaceholderText = "No serial adapter found" };
    private readonly ComboBox _serBaud = Pick("300", "1200", "2400", "4800", "9600", "19200", "38400", "57600", "115200", "230400", "460800", "921600");
    private readonly ComboBox _serData = Pick("8", "7", "6", "5");
    private readonly ComboBox _serParity = Pick("None", "Even", "Odd", "Mark", "Space");
    private readonly ComboBox _serStop = Pick("One", "OnePointFive", "Two");
    private readonly ComboBox _serFlow = Pick("None", "XOnXOff", "RequestToSend", "RequestToSendXOnXOff");
    private readonly CheckBox _serDtr = Check("Assert DTR (most USB console adapters need this)");
    private readonly CheckBox _serRts = Check("Assert RTS");
    private readonly CheckBox _serReconnect = Check("Reopen the port automatically if the adapter is unplugged");
    private Control _serPortRow = null!;

    private readonly TextBox _shellCommand = Text("Empty: your login shell");
    private readonly TextBox _shellDir = Text("~ (optional)");

    // The login, for SSH and Telnet: a saved credential, or a user name and a password.
    private readonly ComboBox _login = new() { HorizontalAlignment = HorizontalAlignment.Stretch };
    private readonly TextBox _sshUser = Text("User name (optional)");
    private readonly TextBox _password = new() { PasswordChar = '•', PlaceholderText = "Empty: type it when asked" };
    private readonly Button _showPassword = new() { Content = "Show", MinWidth = 64 };
    private readonly TextBlock _loginNote = Hint("");
    private Control _passwordRow = null!;
    private string? _existingSecret;
    private readonly Dictionary<string, string> _loginsAtOpen = new(StringComparer.Ordinal);
    private readonly JsonNode? _openedDefaults;

    private readonly TextBox _advCert = Text("Usually empty: ssh finds <key>-cert.pub");
    private readonly ComboBox _advPassphrase = new() { HorizontalAlignment = HorizontalAlignment.Stretch };
    private readonly CheckBox _advOnly = Check("Offer only this key");
    private readonly CheckBox _advRsa = Check("Allow RSA with SHA-1 (ssh-rsa), for older devices");
    private readonly TextBox _advKex = Text("e.g. +diffie-hellman-group14-sha1");
    private readonly TextBox _advHostKey = Text("e.g. +ssh-rsa");
    private readonly TextBox _advPubkey = Text("e.g. +ssh-rsa");
    private readonly TextBox _advCiphers = Text("e.g. +aes128-cbc");
    private readonly TextBox _advMacs = Text("e.g. +hmac-sha1");
    private readonly TextBox _advOther = Lines(90);
    private readonly TextBox _advCommand = Text("Normally empty");
    private readonly TextBlock _advNotSsh = Hint("These settings are for SSH connections. Set the type to SSH on the Connection page to use them.");

    private readonly ComboBox _termEncoding = Pick("Utf8", "Latin1", "Ascii", "Oem");
    private readonly ComboBox _termBackspace = Pick("Delete", "Backspace");
    private readonly ComboBox _termKeys = Pick("Xterm", "Vt220", "LinuxConsole");
    private readonly ComboBox _termScheme = new() { HorizontalAlignment = HorizontalAlignment.Stretch };
    private readonly TextBox _termFore = Text("#RRGGBB; empty: the scheme's");
    private readonly TextBox _termBack = Text("#RRGGBB; empty: the scheme's");
    private readonly TextBox _termCursor = Text("#RRGGBB; empty: the scheme's");
    private readonly Border _preview = new() { Padding = new Thickness(10, 6), CornerRadius = new CornerRadius(3), BorderThickness = new Thickness(1) };
    private readonly ComboBox _termHighlight = Pick("(default)", "On", "Off");
    private readonly ComboBox _termColumns = new() { ItemsSource = new List<string> { "(default)", "Fit the window", "80", "132", "160", "200", "250" }, IsEditable = true, HorizontalAlignment = HorizontalAlignment.Stretch };
    private readonly ComboBox _termFont = Pick("(default)");
    private readonly ComboBox _termFontSize = new() { ItemsSource = new List<string> { "(default)", "8", "9", "10", "11", "12", "14", "16", "18", "20" }, IsEditable = true, HorizontalAlignment = HorizontalAlignment.Stretch };
    private readonly ComboBox _device = Pick();
    private List<DeviceType> _devices = new();
    private readonly TextBox _termScrollback = Text("10000");
    private readonly CheckBox _termAltEscape = Check("Use " + Platform.AltKeyName + " as Meta key");
    private readonly CheckBox _termCtrlC = Check("Ctrl+C also stops a running ping (sends Ctrl+Shift+6)");

    private readonly CheckBox _logOn = Check("Log this session to a file");
    private readonly TextBox _logPath = Text("Logs/{name}_{date}.log");
    private readonly ComboBox _logFormat = Pick("PlainText", "Timestamped", "Raw");
    private readonly CheckBox _logInput = Check("Include what I type");
    private readonly CheckBox _logMask = Check("Mask passwords");
    private readonly CheckBox _logAppend = Check("Append rather than overwrite");
    private readonly TextBox _logRotate = Text("0");
    private readonly CheckBox _logFollow = Check("Use the folder's log settings when logging is off here");

    private readonly TextBox _autoInput = Lines(110);
    private readonly CheckBox _enableOn = Check("Enter privileged mode after login (Cisco \"enable\")");
    private readonly TextBox _enableCmd = Text("enable");
    private readonly TextBox _enableDelay = Text("500");
    private readonly ComboBox _enableCred = new() { HorizontalAlignment = HorizontalAlignment.Stretch };
    private readonly CheckBox _enableUser = Check("The device asks for the credential's user name first");

    private readonly CheckBox _save = new() { Content = "Save in the connection list", IsChecked = true };
    private readonly TextBlock _error = new() { TextWrapping = TextWrapping.Wrap, IsVisible = false };
    private readonly TextBlock _marksHint = Hint("");

    private readonly Form _general = new(), _sshForm = new(), _telForm = new(), _serForm = new(), _shellForm = new(), _loginForm = new(), _advForm = new(), _notesForm = new();
    private readonly List<(string Title, Control Page)> _pages = new();
    private readonly List<ToggleButton> _pageButtons = new();
    private readonly ContentControl _pageHost = new();

    public ConnectAction Result { get; private set; } = ConnectAction.Cancel;
    public bool SaveRequested => _folderMode != null || !_isNew || _save.IsChecked == true;
    /// <summary>What went wrong saving the password, for the window to show; null when nothing did.</summary>
    public string? PasswordProblem { get; private set; }
    /// <summary>Why the name was changed to make it unique ("" when it was not).</summary>
    public string RenamedNote { get; private set; } = "";
    /// <summary>The page shown, by title.</summary>
    public string Page => _pages.Count == 0 ? "" : _pages[Math.Max(0, _pageButtons.FindIndex(b => b.IsChecked == true))].Title;
    /// <summary>The folder whose settings are edited, or null for a connection.</summary>
    public string? FolderMode => _folderMode;

    public ConnectDialog(Profile profile, bool isNew, ProfileStore store) : this(profile, isNew, store, null) { }

    private ConnectDialog(Profile profile, bool isNew, ProfileStore store, string? folderMode)
    {
        _profile = profile;
        _isNew = isNew;
        _store = store;
        _folderMode = folderMode;
        _originalName = profile.Name;
        if (folderMode != null) _openedDefaults = store.AddFolder(folderMode)!["defaults"]?.DeepClone();
        foreach (var c in store.Credentials())
            if (Profile.Str(c, "name").Length > 0) _loginsAtOpen.TryAdd(Profile.Str(c, "name"), Profile.Str(c, "id"));

        var t = ChromeTheme.Current;
        Background = new SolidColorBrush(t.Background);
        Foreground = new SolidColorBrush(t.Text);
        FontSize = ChromeTheme.UiFontSize;
        Title = folderMode != null ? "Folder settings - " + folderMode : isNew ? "New connection" : "Edit - " + profile.Name;
        Width = 680;
        Height = 640;
        MinWidth = 560;
        MinHeight = 440;
        WindowStartupLocation = WindowStartupLocation.CenterOwner;
        _marksHint.IsVisible = false;
        _error.Foreground = new SolidColorBrush(t.Danger);
        _preview.BorderBrush = new SolidColorBrush(t.Border);
        _telType.IsEditable = true;
        _serBaud.IsEditable = true;
        string folderHint = folderMode != null ? " New connections created in this folder start with these settings." : "";

        // ---- Connection ----
        Field(_general, "Name", _name, "What the connection is called in the list. Leave it empty when you only enter an address: PSTerm then names it from DNS, or from the device's own prompt once it has connected.");
        _folder.ItemsSource = store.AllFolderPaths().ToList();
        Field(_general, "Folder", _folder, "The folder the connection is listed in. Type a new name to create one; use / for subfolders.");
        Field(_general, "Type", _type, "How to connect: SSH or Telnet over the network, Serial through a console cable, or Shell for a local program." + folderHint, "type");
        _devices = DeviceTypes.All();
        _device.ItemsSource = _devices.Select(d => d.Description).ToList();
        Field(_general, "Device type", _device, "The kind of device this is. It picks the keywords that are highlighted, and plugins, rollouts and scripts (on Windows) use it to know the prompts, the pager and the commands to save or to undo a change. Cisco IOS / IOS XE is the default. Your own types go in a Drivers folder in the PSTerm folder.", "device");
        Field(_general, "DNS domain", _dns, "Added to a short host name when connecting: host sw1 with domain site.example connects to sw1.site.example. Empty: the folder's domain, else none. Set it on a folder to give all its connections their site's domain.", "dnsDomain");

        Field(_sshForm, "Host", _sshHost, "The device's IP address or host name.");
        Field(_sshForm, "Port", _sshPort, "The SSH port, normally 22.", "sshPort");
        Field(_sshForm, "Key file", WithButton(_sshKey, KeyButton(_sshKey, "Choose a private key")), "A private key to log in with instead of a password (OpenSSH format, not PuTTY's .ppk). More about keys is on the SSH advanced page.", "sshKey");
        Field(_sshForm, "Jump host", _sshJump, "Reach the device through another SSH host, as user@host[:port].", "sshJump");
        Field(_sshForm, "Keep-alive (s)", _sshKeepAlive, "Send a keep-alive this often so idle sessions are not dropped. 0 turns it off.", "sshKeepAlive");
        Field(_sshForm, "", _sshAccept, "Trust a device's host key the first time without asking. A key that later CHANGES is still refused, because that is what someone intercepting the connection looks like. Switched on for a folder, it holds for every connection in it and in its subfolders.", "sshTrust");
        Field(_sshForm, "", _sshOwnKey, "Remember the host key under this connection instead of under the address (ssh HostKeyAlias). For networks that reuse addresses, such as several customers' 192.168.1.1: each connection has its own key, and a changed key is still noticed. When you switch this on, you are asked about the key once more.", "sshOwnKey");
        Field(_sshForm, "", _sshAgent, "Let the device use your SSH agent for onward connections.", "sshAgent");
        Field(_sshForm, "", _sshCompress, "Compress the connection. Helps on slow links, costs CPU on fast ones.", "sshCompress");
        Field(_sshForm, "", _sshLegacy, "Older switches only offer algorithms that current OpenSSH disables. The SSH advanced page allows exactly the algorithms one device needs, which is safer than this blanket list.", "sshLegacy");
        Field(_sshForm, "", _sshReconnect, "Open the connection again by itself when it is lost, for example while the device reloads: after 10 seconds, then less often, for about ten minutes. It does not try again after a refused login or after you log out.", "sshReconnect");

        Field(_telForm, "Host", _telHost, "The device's IP address or host name.");
        Field(_telForm, "Port", _telPort, "The Telnet port, normally 23.", "telnetPort");
        Field(_telForm, "Terminal type", _telType, "The terminal type announced to the device.", "telnetType");
        Field(_telForm, "", _telNeg, "Offer the standard Telnet options up front. Devices that skip this tend to echo wrongly or ignore the window size.", "telnetNeg");
        Field(_telForm, "", _telBin, "Ask for 8-bit clean transmission, needed for anything outside plain ASCII.", "telnetBin");
        Field(_telForm, "Keep-alive (s)", _telKeep, "Send a no-op this often to hold idle sessions open. 0 turns it off.", "telnetKeep");
        Field(_telForm, "", _telReconnect, "Open the connection again by itself when it is lost: after 10 seconds, then less often, for about ten minutes. It does not try again after a refused login or after you log out.", "telnetReconnect");

        Field(_loginForm, "Saved credential", _login, "A saved credential to log in with: it gives the user name and password, and changing it under Credentials changes it everywhere it is used. (none): the fields below, or what the folder sets.");
        Field(_loginForm, "User name", _sshUser, "The account to log in as. Empty: what the folder sets; for SSH, else your ~/.ssh/config or your user name here.", "sshUser");
        _showPassword.Classes.Add("chrome");
        _showPassword.Click += (_, _) => { _password.RevealPassword = !_password.RevealPassword; _showPassword.Content = _password.RevealPassword ? "Hide" : "Show"; };
        _passwordRow = WithButton(_password, _showPassword);
        Field(_loginForm, "Password", _passwordRow, "Typed automatically at the password prompt, once. Saved in " + SecretStore.PlaceName + ", never in the connection file. Leave empty to type it yourself.");
        _marks["password"] = (TextBlock)_loginForm.Rows[_passwordRow][2];
        _fields.Remove("sshUser");

        // Shown in words; what is selected and saved is the value of the connection file.
        foreach (var box in new[] { _serStop, _serFlow, _termEncoding, _termKeys, _logFormat })
            box.ItemTemplate = new Avalonia.Controls.Templates.FuncDataTemplate<string>((v, _) => new TextBlock { Text = Kit.Shown(v ?? "") }, false);

        var refresh = new Button { Content = "Refresh" };
        refresh.Click += (_, _) => FillPorts(_serPort.SelectedItem as string);
        _serPortRow = Field(_serForm, "Serial port", WithButton(_serPort, refresh), "The port the console cable is on. '" + SessionFactory.AutoPortText + "' takes whichever adapter is plugged in when you connect, and follows the cable if it comes back under another name.");
        Field(_serForm, "Speed (baud)", _serBaud, "The line speed. Cisco consoles use 9600.", "serialBaud");
        Field(_serForm, "Data bits", _serData, "Almost always 8.", "serialData");
        Field(_serForm, "Parity", _serParity, "Almost always None.", "serialParity");
        Field(_serForm, "Stop bits", _serStop, "Almost always 1.", "serialStop");
        Field(_serForm, "Flow control", _serFlow, "None for console cables.", "serialFlow");
        Field(_serForm, "", _serDtr, "Raise the DTR line. Many USB console adapters stay silent without it.", "serialDtr");
        Field(_serForm, "", _serRts, "Raise the RTS line, which some devices require.", "serialRts");
        Field(_serForm, "", _serReconnect, "If the cable is pulled and plugged back in, carry on in the same tab.", "serialReconnect");

        Field(_shellForm, "Command", _shellCommand, "The program to run. Empty: your login shell. A Windows command (powershell.exe, cmd) opens the login shell here.");
        Field(_shellForm, "Start in", _shellDir, "The folder to start in. Empty: your home folder.", "shellDir");

        Field(_notesForm, "Notes", _notes, "Anything worth remembering about this connection. The list shows it when you point at the connection, and the search and command palette find it. Not encrypted: put no passwords here.");

        // A folder's settings are defaults, not a connection: there is nothing to note about them, and they say what they are.
        var connection = folderMode == null
            ? PageOf(_marksHint, _general.Grid, Divider(), _sshForm.Grid, _telForm.Grid, _serForm.Grid, _shellForm.Grid, _loginForm.Grid, _loginNote, _notesForm.Grid)
            : PageOf(Hint("These settings are defaults for the connections inside this folder."), _marksHint, _general.Grid, Divider(), _sshForm.Grid, _telForm.Grid, _serForm.Grid, _shellForm.Grid, _loginForm.Grid, _loginNote);

        // ---- SSH advanced ----
        Field(_advForm, "Certificate file", WithButton(_advCert, KeyButton(_advCert, "Choose the certificate")), "CertificateFile: the signed certificate that belongs to the key file, where your servers use SSH certificates.", "advCert");
        Field(_advForm, "Key passphrase", _advPassphrase, "For a key file protected by a passphrase: the saved credential whose password is that passphrase. (ask me): you type it when ssh asks.", "advPassphrase");
        Field(_advForm, "", _advOnly, "IdentitiesOnly: do not also try the keys of the SSH agent and your .ssh folder. Needed where a device gives up after a few wrong keys (\"Too many authentication failures\").", "advOnly");
        Field(_advForm, "", _advRsa, "For devices that only know the old ssh-rsa signatures, for logging in and for their host key. Narrower than allowing all legacy algorithms.", "advRsa");
        Field(_advForm, "Key exchange", _advKex, "KexAlgorithms. Start with + to add to what ssh offers by default. Leave empty for the defaults.", "advKex");
        Field(_advForm, "Host key types", _advHostKey, "HostKeyAlgorithms, the kinds of host key ssh will accept. Leave empty for the defaults.", "advHostKey");
        Field(_advForm, "Login key types", _advPubkey, "PubkeyAcceptedAlgorithms, the kinds of key you may log in with. Leave empty for the defaults.", "advPubkey");
        Field(_advForm, "Ciphers", _advCiphers, "Ciphers, for example +aes128-cbc. Leave empty for the defaults.", "advCiphers");
        Field(_advForm, "MACs", _advMacs, "MACs, the integrity checks, for example +hmac-sha1. Leave empty for the defaults.", "advMacs");
        Field(_advForm, "Other options", _advOther, "More ssh options, one per line, as in ssh_config: Key=value. For example IdentityAgent=none. Options that run a program on this computer (ProxyCommand and the like) are refused.", "advOther");
        Field(_advForm, "Remote command", _advCommand, "Run this on the device instead of opening a login shell. Normally empty.", "advCommand");
        string version = SshHelp.Version();
        var advHint = Hint("Allow only what the device needs, here, for this connection. Weak algorithms (CBC ciphers, SHA-1, 3DES, old group-1 key exchange) are for devices you cannot update, on a network you control.\n\nssh in use: "
            + (SessionFactory.FindProgram("ssh") is { } sshPath ? sshPath + (version.Length > 0 ? "\n" + version : "") : "not found"));
        var advanced = PageOf(_advNotSsh, _advForm.Grid, advHint);

        // ---- Terminal ----
        var termForm = new Form();
        Field(termForm, "Encoding", _termEncoding, "How bytes from the device become text. UTF-8 suits nearly everything; use Latin-1 or the OEM code page for older equipment that draws boxes.", "termEncoding");
        Field(termForm, "Backspace sends", _termBackspace, "The code the Backspace key sends. If it prints ^H or ~ on a device, switch it.", "termBackspace");
        Field(termForm, "Function keys", _termKeys, "Which escape sequences F1-F12 send.", "termFunctionKeys");
        _termScheme.ItemsSource = new[] { "(default)" }.Concat(Looks.SchemeNames).ToList();
        Field(termForm, "Color scheme", _termScheme, "The colors of the terminal. (default): the folder's, else the interface's (dark or light). A folder's colors apply to every connection in it that picks none.", "termScheme");
        Field(termForm, "Text color", ColourPicker.Row(_termFore, "Text color"), "The color of ordinary text, as #RRGGBB. Empty: the scheme's.", "termFore");
        Field(termForm, "Background color", ColourPicker.Row(_termBack, "Background color"), "The terminal's background, as #RRGGBB. Empty: the scheme's. A red-tinted one for production devices is a cheap safeguard.", "termBack");
        Field(termForm, "Cursor color", ColourPicker.Row(_termCursor, "Cursor color"), "The color of the cursor, as #RRGGBB. Empty: the scheme's.", "termCursor");
        Field(termForm, "Preview", _preview);
        Field(termForm, "Highlight keywords", _termHighlight, "Paint words such as down, err-disabled and % Invalid input in color. (default): the folder's choice, else View > Highlight Keywords.", "termHighlight");
        Field(termForm, "Width (columns)", _termColumns, "How many columns the device is told the terminal has. Fit the window: as many as fit, changing with the window. A number keeps long lines (show running-config, wide tables) from wrapping; when it is wider than the window, Shift + wheel or a sideways swipe scrolls it. (default): the folder's, else the one in Settings.", "termColumns");
        var fonts = TerminalFonts.Monospace();
        Field(termForm, "Font", _termFont, "A fixed-width font for the terminal. (default): " + TerminalFonts.DefaultName() + ", the one PSTerm uses. A font picked on Windows that this computer does not have is kept for Windows and drawn in the default one here.", "termFont");
        Field(termForm, "Font size", _termFontSize, "In points, as on Windows (10.5 points are 14 in Settings > Font size). (default): the size in Settings. " + (Platform.IsMac ? "Cmd" : "Ctrl") + " with plus and minus makes every tab bigger or smaller.", "termFontSize");
        Field(termForm, "Scrollback lines", _termScrollback, "How many lines are kept to scroll back through.", "termScrollback");
        Field(termForm, "", _termAltEscape, "Alt (Option) + key sends Escape then the key, which is what Emacs-style editing on a device expects.", "termAltEscape");
        Field(termForm, "", _termCtrlC, "Cisco devices stop a ping, a traceroute or a long listing with Ctrl+Shift+6, not Ctrl+C. With this on, Ctrl+C sends both while a command is still printing. At a prompt it stays a plain Ctrl+C.", "termCtrlC");
        var terminal = PageOf(termForm.Grid, Hint("Tip: if Backspace prints ^H or ~ on a device, switch it to the other setting."));

        // ---- Logging ----
        var logForm = new Form();
        Field(logForm, "", _logOn, "Write everything the device shows to a file. The pager prompt (--More--) and the keys that answer it are left out.", "logEnabled");
        Field(logForm, "File", _logPath, "Where the log goes. {name}, {folder}, {host}, {user}, {port}, {date}, {time} and {datetime} are filled in, so each device writes its own file. {folder} becomes subfolders like those of the connection list.", "logPath");
        Field(logForm, "Format", _logFormat, "Plain text is what you saw. Timestamped adds the time to each line. Raw keeps every byte, for replaying.", "logFormat");
        Field(logForm, "", _logInput, "Also record your keystrokes. The device normally echoes them already.", "logInput");
        Field(logForm, "", _logMask, "Replace what is typed after a password prompt with asterisks.", "logMask");
        Field(logForm, "", _logAppend, "Add to an existing log file instead of starting it again.", "logAppend");
        Field(logForm, "Roll over at (bytes)", _logRotate, "Start a new log file once this size is reached. 0 never rolls over.", "logRotate");
        Field(logForm, "", _logFollow, "When a folder above has logging on, its connections write logs the way the folder says, also ones that were there before. Clear the checkbox to leave this connection out. Logging switched on here always uses the settings on this page.");
        var logging = PageOf(logForm.Grid, Hint("Supports {name}, {folder}, {host}, {user}, {port}, {date}, {time} and {datetime}, so each device can write its own dated file, for example Logs/{folder}/{name}-{date}.log. A relative path goes under " + DataPaths.Root + "."));

        // ---- Automation ----
        var autoForm = new Form();
        Field(autoForm, "Send after connecting", _autoInput, "Commands typed for you once connected, one per line, each when the device has answered the one before. Do not put passwords here: use the Password field or a saved credential.", "autoInput");
        var enableForm = new Form();
        Field(enableForm, "", _enableOn, "When the device shows its user prompt (ending in >), send the enable command and answer the password prompt with a saved credential.", "enableOn");
        Field(enableForm, "Command", _enableCmd, "The command that enters privileged mode, normally enable.", "enableCmd");
        Field(enableForm, "Delay (ms)", _enableDelay, "How long to wait after the prompt appears before sending the command. Raise it for slow devices.", "enableDelay");
        Field(enableForm, "Credential", _enableCred, "The saved credential whose password answers the enable prompt. Manage them with Credentials in the toolbar.", "enableCred");
        Field(enableForm, "", _enableUser, "Check this when the device asks for a user name before the enable password. Leave it off for the usual password-only enable.", "enableUser");
        var automation = PageOf(autoForm.Grid, Hint("One command per line. Do not put passwords here: the connection file is not encrypted.", warning: true), Divider(), enableForm.Grid);

        _pages.Add(("Connection", connection));
        _pages.Add(("SSH advanced", advanced));
        _pages.Add(("Terminal", terminal));
        _pages.Add(("Logging", logging));
        _pages.Add(("Automation", automation));

        var strip = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 2, Margin = new Thickness(14, 10, 14, 0) };
        for (int i = 0; i < _pages.Count; i++)
        {
            int index = i;
            var b = new ToggleButton { Content = _pages[i].Title, Classes = { "chrome" }, Padding = new Thickness(12, 4) };
            b.Click += (_, _) => ShowPage(index);
            _pageButtons.Add(b);
            strip.Children.Add(b);
        }

        var buttons = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6, HorizontalAlignment = HorizontalAlignment.Right };
        var cancel = new Button { Content = "Cancel", IsCancel = true, Classes = { "chrome" }, MinWidth = 96 };
        cancel.Click += (_, _) => Close();
        buttons.Children.Add(cancel);
        var saveBtn = new Button { Content = isNew && folderMode == null ? "Create" : "Save", Classes = { "chrome" }, MinWidth = 96, IsDefault = folderMode != null };
        saveBtn.Click += (_, _) => Finish(ConnectAction.Save);
        buttons.Children.Add(saveBtn);
        if (folderMode == null)
        {
            var connect = new Button { Content = "Connect", IsDefault = true, Classes = { "chrome" }, MinWidth = 96 };
            connect.Click += (_, _) => Finish(ConnectAction.Connect);
            buttons.Children.Add(connect);
        }
        var bottom = new DockPanel { Margin = new Thickness(14, 8, 14, 14) };
        DockPanel.SetDock(buttons, Dock.Right);
        bottom.Children.Add(buttons);
        if (isNew && folderMode == null) bottom.Children.Add(_save);

        var root = new DockPanel();
        DockPanel.SetDock(strip, Dock.Top);
        DockPanel.SetDock(bottom, Dock.Bottom);
        DockPanel.SetDock(_error, Dock.Bottom);
        _error.Margin = new Thickness(14, 6, 14, 0);
        root.Children.Add(strip);
        root.Children.Add(bottom);
        root.Children.Add(_error);
        root.Children.Add(new Border { BorderBrush = new SolidColorBrush(t.Border), BorderThickness = new Thickness(0, 1, 0, 1), Margin = new Thickness(0, 6, 0, 0), Child = _pageHost });
        Content = root;

        // A folder's settings are defaults, not a connection: there is nothing to name or to point at.
        if (folderMode != null)
        {
            _general.Show(_name, false);
            _general.Show(_folder, false);
            _sshForm.Show(_sshHost, false);
            _telForm.Show(_telHost, false);
            _serForm.Show(_serPortRow, false);
            _shellForm.Show(_shellCommand, false);
        }

        Load();
        _type.SelectionChanged += (_, _) => { ShowTypePanel(); UpdateMarks(); };
        _login.SelectionChanged += (_, _) => { UpdateLogin(); UpdateMarks(); };
        _save.IsCheckedChanged += (_, _) => UpdateLogin();
        _folder.TextChanged += (_, _) => { UpdateMarks(); UpdatePreview(); };
        _termScheme.SelectionChanged += (_, _) => UpdatePreview();
        foreach (var box in new[] { _termFore, _termBack, _termCursor }) box.TextChanged += (_, _) => UpdatePreview();
        foreach (var control in _fields.Values)
        {
            switch (control)
            {
                case TextBox tb: tb.TextChanged += (_, _) => UpdateMarks(); break;
                case CheckBox cb: cb.IsCheckedChanged += (_, _) => UpdateMarks(); break;
                case ComboBox co: co.SelectionChanged += (_, _) => UpdateMarks(); break;
                case DockPanel dp when dp.Children.OfType<TextBox>().FirstOrDefault() is { } inner: inner.TextChanged += (_, _) => UpdateMarks(); break;
            }
        }
        _sshUser.TextChanged += (_, _) => UpdateMarks();
        _password.TextChanged += (_, _) => UpdateMarks();
        ShowTypePanel();
        UpdateMarks();
        UpdatePreview();
        ShowPage(0);
        Opened += (_, _) => FocusFirst();
    }

    /// <summary>The settings of a folder: what new connections in it start from, and what follows the folder.</summary>
    public static ConnectDialog ForFolder(string path, ProfileStore store)
    {
        string clean = ProfileStore.JoinFolder(ProfileStore.SplitFolder(path));
        var record = store.AddFolder(clean)!;
        bool isNew = record["defaults"] is not JsonObject;
        var profile = isNew ? Profile.Create(clean, "SSH") : new Profile((JsonObject)record["defaults"]!.DeepClone());
        return new ConnectDialog(profile, isNew, store, clean);
    }

    private static Control Divider() => new Separator { Margin = new Thickness(0, 8) };

    private static Control PageOf(params Control[] parts)
    {
        var panel = new StackPanel { Margin = new Thickness(16, 12, 16, 16), Spacing = 6 };
        foreach (var p in parts) panel.Children.Add(p);
        return new ScrollViewer { Content = panel, HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled };
    }

    public void ShowPage(int index)
    {
        _pageHost.Content = _pages[index].Page;
        for (int i = 0; i < _pageButtons.Count; i++) _pageButtons[i].IsChecked = i == index;
    }

    public void ShowPage(string title) => ShowPage(Math.Max(0, _pages.FindIndex(p => p.Title == title)));

    private Button KeyButton(TextBox target, string title)
    {
        var browse = new Button { Content = "Browse..." };
        browse.Click += async (_, _) =>
        {
            var files = await StorageProvider.OpenFilePickerAsync(new FilePickerOpenOptions
            {
                Title = title,
                AllowMultiple = false,
                SuggestedStartLocation = await StorageProvider.TryGetFolderFromPathAsync(System.IO.Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".ssh")),
            });
            string? path = files.FirstOrDefault()?.TryGetLocalPath();
            if (path == null) return;
            target.Text = path;
            if (path.EndsWith(".ppk", StringComparison.OrdinalIgnoreCase))
                await Ask.Show(this, title, "ssh cannot read PuTTY's .ppk files.", "Convert it first, for example with:\n  puttygen key.ppk -O private-openssh -o key\nthen choose the converted file here.", "OK");
        };
        return browse;
    }

    private void FillPorts(string? keep)
    {
        var ports = SessionFactory.SerialPorts();
        ports.Insert(0, SessionFactory.AutoPortText);
        if (!string.IsNullOrEmpty(keep) && !ports.Contains(keep)) ports.Insert(1, keep!);
        _serPort.ItemsSource = ports;
        _serPort.SelectedItem = !string.IsNullOrEmpty(keep) ? keep : ports.Count > 1 ? ports[1] : ports[0];
    }

    private static void Select(ComboBox box, string value)
    {
        var items = ((System.Collections.IEnumerable)box.ItemsSource!).Cast<object>().Select(o => o?.ToString() ?? "").ToList();
        if (items.Contains(value)) box.SelectedItem = value;
        else if (box.IsEditable) box.Text = value;
        else box.SelectedIndex = 0;
    }

    private static string Value(ComboBox box) => box.IsEditable ? (box.Text is { Length: > 0 } text ? text : box.SelectedItem as string ?? "").Trim() : box.SelectedItem as string ?? "";

    private List<string> CredentialNames() => _store.Credentials().Select(c => Profile.Str(c, "name")).Where(n => n.Length > 0).ToList();

    // ---- what the editor shows, as text (Get-PSTermEditorValues) ----

    private Dictionary<string, string> Values(JsonObject p)
    {
        JsonObject S(string name) => p[name] as JsonObject ?? new JsonObject();
        string B(JsonObject o, string key, bool fallback = false) => Profile.Bool(o, key, fallback).ToString();
        var ssh = S("ssh"); var tel = S("telnet"); var ser = S("serial"); var sh = S("shell"); var term = S("terminal"); var log = S("logging"); var en = S("autoEnable");
        var (algorithms, other) = SshHelp.SplitOptions(Profile.StrList(ssh, "extraOptions"));
        string A(string key) => algorithms.TryGetValue(key, out var v) ? v : "";
        var phrase = Logins.CredentialById(_store, Profile.Str(ssh, "passphraseCredentialId"));
        var cred = Logins.CredentialById(_store, Profile.Str(en, "credentialId"));
        string scheme = Profile.Str(term, "scheme") is { Length: > 0 } sc ? sc : Profile.Str(term, "theme") == "Light" ? "Light" : "(default)";
        return new Dictionary<string, string>
        {
            ["type"] = Profile.Str(p, "type", "SSH"), ["dnsDomain"] = Profile.Str(p, "dnsDomain"),
            ["sshPort"] = Profile.Int(ssh, "port", 22).ToString(), ["sshKey"] = Profile.Str(ssh, "identityFile"), ["sshJump"] = Profile.Str(ssh, "proxyJump"),
            ["sshKeepAlive"] = Profile.Int(ssh, "keepAliveSeconds", 30).ToString(), ["sshAgent"] = B(ssh, "forwardAgent"), ["sshCompress"] = B(ssh, "compression"),
            ["sshLegacy"] = B(ssh, "allowLegacyAlgorithms"), ["sshOwnKey"] = B(ssh, "ownHostKey"), ["sshReconnect"] = B(p, "autoReconnect"), ["telnetReconnect"] = B(p, "autoReconnect"),
            ["telnetPort"] = Profile.Int(tel, "port", 23).ToString(), ["telnetType"] = Profile.Str(tel, "terminalType", "xterm-256color"),
            ["telnetNeg"] = B(tel, "activeNegotiation", true), ["telnetBin"] = B(tel, "binary", true), ["telnetKeep"] = Profile.Int(tel, "keepAliveSeconds", 0).ToString(),
            ["serialBaud"] = Profile.Int(ser, "baudRate", 9600).ToString(), ["serialData"] = Profile.Int(ser, "dataBits", 8).ToString(),
            ["serialParity"] = Profile.Str(ser, "parity", "None"), ["serialStop"] = Profile.Str(ser, "stopBits", "One"), ["serialFlow"] = Profile.Str(ser, "handshake", "None"),
            ["serialDtr"] = B(ser, "dtrEnable", true), ["serialRts"] = B(ser, "rtsEnable", true), ["serialReconnect"] = B(ser, "reconnect", true),
            ["shellDir"] = Profile.Str(sh, "workingDirectory"),
            ["advCert"] = Profile.Str(ssh, "certificateFile"), ["advPassphrase"] = phrase != null ? Profile.Str(phrase, "name") : "(ask me)",
            ["advOnly"] = B(ssh, "identitiesOnly"), ["advRsa"] = B(ssh, "rsaSha1"),
            ["advKex"] = A("KexAlgorithms"), ["advHostKey"] = A("HostKeyAlgorithms"), ["advPubkey"] = A("PubkeyAcceptedAlgorithms"), ["advCiphers"] = A("Ciphers"), ["advMacs"] = A("MACs"),
            ["advOther"] = string.Join("\n", other), ["advCommand"] = Profile.Str(ssh, "remoteCommand"),
            ["termEncoding"] = Profile.Str(term, "encoding", "Utf8"), ["termBackspace"] = Profile.Str(term, "backspace", "Delete"), ["termFunctionKeys"] = Profile.Str(term, "functionKeys", "Xterm"),
            ["termScheme"] = scheme, ["termFore"] = Profile.Str(term, "foreground"), ["termBack"] = Profile.Str(term, "background"), ["termCursor"] = Profile.Str(term, "cursor"),
            ["termHighlight"] = Profile.Str(term, "highlight") is { Length: > 0 } h ? h : "(default)",
            ["termColumns"] = Profile.Str(term, "columns") switch { "" => "(default)", "Fit" => "Fit the window", var c => c },
            ["termFont"] = Profile.Str(term, "fontFamily") is { Length: > 0 } f && !string.Equals(f, TerminalFonts.WindowsFamily, StringComparison.OrdinalIgnoreCase) ? f : "(default)",
            ["termFontSize"] = TerminalFonts.Points(term) is > 0 and var pts ? pts.ToString("0.##", System.Globalization.CultureInfo.InvariantCulture) : "(default)",
            ["device"] = DeviceTypes.Label(DeviceTypes.Of(p)),
            ["termScrollback"] = Profile.Int(term, "scrollback", 10000).ToString(), ["termAltEscape"] = B(term, "altSendsEscape"), ["termCtrlC"] = B(term, "ctrlCAbort", true),
            ["logEnabled"] = B(log, "enabled"), ["logPath"] = Profile.Str(log, "pathTemplate"), ["logFormat"] = Profile.Str(log, "format", "PlainText"),
            ["logInput"] = B(log, "includeInput"), ["logMask"] = B(log, "maskPasswords", true), ["logAppend"] = B(log, "append", true), ["logRotate"] = Profile.Int(log, "maxBytes", 0).ToString(), ["logFollow"] = B(log, "useFolder", true),
            ["autoInput"] = string.Join("\n", Profile.StrList(p, "autoInput").Where(l => l.Trim().Length > 0)),
            ["enableOn"] = B(en, "enabled"), ["enableCmd"] = Profile.Str(en, "command", "enable"), ["enableDelay"] = Profile.Int(en, "delayMs", 500).ToString(),
            ["enableCred"] = cred != null ? Profile.Str(cred, "name") : "(none)", ["enableUser"] = B(en, "useUsername"),
        };
    }

    private static string EditorText(Control c) => c switch
    {
        CheckBox cb => (cb.IsChecked == true).ToString(),
        ComboBox co => Value(co),
        TextBox { AcceptsReturn: true } tb => string.Join("\n", (tb.Text ?? "").Split('\n').Select(l => l.TrimEnd('\r')).Where(l => l.Trim().Length > 0)),
        TextBox tb => (tb.Text ?? "").Trim(),
        DockPanel dp => dp.Children.OfType<TextBox>().FirstOrDefault() is { } inner ? (inner.Text ?? "").Trim() : "",
        _ => "",
    };

    // ---- load ----

    private void Load()
    {
        var p = _profile.Node;
        var v = Values(p);
        _type.SelectedItem = _profile.Type;
        _name.Text = _profile.Name == "New connection" || _folderMode != null ? "" : _profile.Name;
        _folder.Text = _profile.Folder;
        _dns.Text = v["dnsDomain"];
        _notes.Text = Profile.Str(p, "notes");

        JsonObject s = _profile.Section("ssh");
        _sshHost.Text = Profile.Str(s, "host");
        _sshPort.Text = v["sshPort"];
        _sshUser.Text = Profile.Str(s, "user");
        _sshKey.Text = v["sshKey"];
        _sshJump.Text = v["sshJump"];
        _sshKeepAlive.Text = v["sshKeepAlive"];
        _ownTrust = Profile.Bool(s, "autoAcceptHostKey", false);
        _sshAccept.IsChecked = _ownTrust;
        _sshAgent.IsChecked = v["sshAgent"] == "True";
        _sshCompress.IsChecked = v["sshCompress"] == "True";
        _sshLegacy.IsChecked = v["sshLegacy"] == "True";
        _sshOwnKey.IsChecked = v["sshOwnKey"] == "True";
        _sshReconnect.IsChecked = _telReconnect.IsChecked = v["sshReconnect"] == "True";

        JsonObject t = _profile.Section("telnet");
        _telHost.Text = Profile.Str(t, "host");
        _telPort.Text = v["telnetPort"];
        Select(_telType, v["telnetType"]);
        _telNeg.IsChecked = v["telnetNeg"] == "True";
        _telBin.IsChecked = v["telnetBin"] == "True";
        _telKeep.Text = v["telnetKeep"];

        JsonObject se = _profile.Section("serial");
        string port = Profile.Str(se, "portName");
        FillPorts(port == SessionFactory.AutoPort ? SessionFactory.AutoPortText : port);
        Select(_serBaud, v["serialBaud"]);
        Select(_serData, v["serialData"]);
        Select(_serParity, v["serialParity"]);
        Select(_serStop, v["serialStop"]);
        Select(_serFlow, v["serialFlow"]);
        _serDtr.IsChecked = v["serialDtr"] == "True";
        _serRts.IsChecked = v["serialRts"] == "True";
        _serReconnect.IsChecked = v["serialReconnect"] == "True";

        // Shown as it is, so saving does not change it for Windows.
        _shellCommand.Text = Profile.Str(_profile.Section("shell"), "commandLine");
        _shellDir.Text = v["shellDir"];

        _advCert.Text = v["advCert"];
        _advPassphrase.ItemsSource = new[] { "(ask me)" }.Concat(CredentialNames()).ToList();
        Select(_advPassphrase, v["advPassphrase"]);
        _advOnly.IsChecked = v["advOnly"] == "True";
        _advRsa.IsChecked = v["advRsa"] == "True";
        _advKex.Text = v["advKex"]; _advHostKey.Text = v["advHostKey"]; _advPubkey.Text = v["advPubkey"];
        _advCiphers.Text = v["advCiphers"]; _advMacs.Text = v["advMacs"];
        _advOther.Text = v["advOther"];
        _advCommand.Text = v["advCommand"];

        Select(_termEncoding, v["termEncoding"]);
        Select(_termBackspace, v["termBackspace"]);
        Select(_termKeys, v["termFunctionKeys"]);
        Select(_termScheme, v["termScheme"]);
        _termFore.Text = v["termFore"]; _termBack.Text = v["termBack"]; _termCursor.Text = v["termCursor"];
        Select(_termHighlight, v["termHighlight"]);
        Select(_termColumns, v["termColumns"]);
        // The connection's font stays in the list when this computer lacks it, so saving keeps it for Windows.
        var fontItems = new List<string> { "(default)" };
        if (v["termFont"] != "(default)" && !TerminalFonts.Monospace().Contains(v["termFont"])) fontItems.Add(v["termFont"]);
        fontItems.AddRange(TerminalFonts.Monospace());
        _termFont.ItemsSource = fontItems;
        Select(_termFont, v["termFont"]);
        Select(_termFontSize, v["termFontSize"]);
        Select(_device, v["device"]);
        _termScrollback.Text = v["termScrollback"];
        _termAltEscape.IsChecked = v["termAltEscape"] == "True";
        _termCtrlC.IsChecked = v["termCtrlC"] == "True";

        _logOn.IsChecked = v["logEnabled"] == "True";
        _logPath.Text = v["logPath"];
        Select(_logFormat, v["logFormat"]);
        _logInput.IsChecked = v["logInput"] == "True";
        _logMask.IsChecked = v["logMask"] == "True";
        _logAppend.IsChecked = v["logAppend"] == "True";
        _logRotate.Text = v["logRotate"];
        _logFollow.IsChecked = v["logFollow"] == "True";

        _autoInput.Text = v["autoInput"];
        _enableOn.IsChecked = v["enableOn"] == "True";
        _enableCmd.Text = v["enableCmd"];
        _enableDelay.Text = v["enableDelay"];
        _enableCred.ItemsSource = new[] { "(none)" }.Concat(CredentialNames()).ToList();
        Select(_enableCred, v["enableCred"]);
        _enableUser.IsChecked = v["enableUser"] == "True";

        _login.ItemsSource = new[] { "(none)" }.Concat(CredentialNames()).ToList();
        var current = Logins.CredentialById(_store, Profile.Str(p, "loginCredentialId"));
        Select(_login, current != null ? Profile.Str(current, "name") : "(none)");
        string key = Profile.Str(p, "credentialKey");
        _existingSecret = key.Length > 0 ? SecretStore.Get(key) : null;
        _password.Text = _existingSecret ?? "";
        UpdateLogin();
    }

    // ---- what is shown when ----

    private string Type => _type.SelectedItem as string ?? "SSH";

    private void ShowTypePanel()
    {
        string type = Type;
        _sshForm.Grid.IsVisible = type == "SSH";
        _telForm.Grid.IsVisible = type == "Telnet";
        _serForm.Grid.IsVisible = type == "Serial";
        _shellForm.Grid.IsVisible = type == "Shell";
        _advForm.Grid.IsVisible = type == "SSH";
        _advNotSsh.IsVisible = type != "SSH";
        UpdateLogin();
    }

    private JsonObject? PickedLogin()
    {
        string name = _login.SelectedItem as string ?? "(none)";
        return name == "(none)" ? null : CredentialNamed(name);
    }

    /// <summary>The saved login a box shows by name: the one called so now, else the one that was called so when
    /// the window opened (renamed on another computer meanwhile).</summary>
    private JsonObject? CredentialNamed(string name)
    {
        var found = _store.Credentials().FirstOrDefault(c => Profile.Str(c, "name") == name);
        if (found == null && _loginsAtOpen.TryGetValue(name, out var id)) found = _store.Credentials().FirstOrDefault(c => Profile.Str(c, "id") == id);
        return found;
    }

    /// <summary>The login block: a saved login replaces the typed user name (when it has one) and the password.</summary>
    private void UpdateLogin()
    {
        string type = Type;
        _loginForm.Grid.IsVisible = type is "SSH" or "Telnet";
        _loginNote.IsVisible = _loginForm.Grid.IsVisible;
        var picked = PickedLogin();
        _loginForm.Show(_sshUser, type == "SSH" && (picked == null || Profile.Str(picked, "username").Length == 0));
        _loginForm.Show(_passwordRow, picked == null);
        bool canSave = SecretStore.Available && SaveRequested;
        _password.IsEnabled = canSave;
        string key = Profile.Str(_profile.Node, "credentialKey");
        string note;
        if (picked != null) note = "The saved credential gives the user name and password. Change it under Credentials in the toolbar, and it changes everywhere it is used.";
        else if (!SecretStore.Available) note = SecretStore.Problem!;
        else if (!canSave) note = "Only saved connections keep a password.";
        else if (key.Length > 0 && _existingSecret == null)
            note = "A password is saved for this " + (_folderMode != null ? "folder" : "connection") + " elsewhere (on Windows), but not here. Type it to save it in " + SecretStore.PlaceName + "; left empty, the other one is kept.";
        else note = "A password is saved in " + SecretStore.PlaceName + ", not in the connection file.";
        _loginNote.Text = note;
    }

    /// <summary>The colours as they will be: what is set here, the rest from the folders, the rest from the interface.</summary>
    private void UpdatePreview()
    {
        var own = new JsonObject
        {
            ["scheme"] = _termScheme.SelectedIndex > 0 ? _termScheme.SelectedItem as string : "",
            ["foreground"] = Looks.FormatColor(_termFore.Text),
            ["background"] = Looks.FormatColor(_termBack.Text),
            ["cursor"] = Looks.FormatColor(_termCursor.Text),
        };
        var look = FolderSettings.Look(_store, own, CurrentFolderPath());
        var palette = Looks.Palette(look, !ChromeTheme.Current.IsDark);
        static Color C(System.Drawing.Color d) => Color.FromRgb(d.R, d.G, d.B);
        _preview.Background = new SolidColorBrush(C(palette.Background));
        var text = new TextBlock { FontFamily = new FontFamily(Platform.MonoFont), FontSize = 12 };
        void Run(string s, System.Drawing.Color colour) => text.Inlines!.Add(new Avalonia.Controls.Documents.Run(s) { Foreground = new SolidColorBrush(C(colour)) });
        Run("switch1# show ip interface brief\nGi1/0/1   10.0.0.1   ", palette.Foreground);
        Run("up", palette[2]);
        Run("    Gi1/0/2   ", palette.Foreground);
        Run("down", palette[1]);
        Run("\nswitch1# ", palette.Foreground);
        Run("█", palette.CursorColor);
        _preview.Child = text;
    }

    /// <summary>The folder the connection is (or would be) in; in folder mode the folder above the one edited.</summary>
    private string CurrentFolderPath()
        => _folderMode != null ? ProfileStore.ParentFolder(_folderMode) : ProfileStore.JoinFolder(ProfileStore.SplitFolder((_folder.Text ?? "").Trim()));

    // ---- the marks (New-PSTermFolderMarks / Update-PSTermFolderMarks) ----

    private bool _busy;

    private void SetMark(string key, string folder, bool live)
    {
        if (!_marks.TryGetValue(key, out var mark)) return;
        if (folder.Length == 0) { mark.IsVisible = false; mark.Text = ""; return; }
        var t = ChromeTheme.Current;
        mark.Text = live ? "from folder" : "same as folder";
        mark.Foreground = new SolidColorBrush(live ? t.Accent : t.TextMuted);
        ToolTip.SetTip(mark, live
            ? "Taken from the folder '" + folder + "' each time you connect, because nothing is set here. Changing the folder's settings changes this too."
            : "Set here to the same value as in the settings of the folder '" + folder + "': changing the folder later does not change it here.");
        mark.IsVisible = true;
    }

    /// <summary>The text of a mark: "from folder", "same as folder" or "".</summary>
    public string MarkOf(string key) => _marks.TryGetValue(key, out var m) && m.IsVisible ? m.Text ?? "" : "";

    /// <summary>The note above the fields that names the folders the marks come from ("" when hidden).</summary>
    public string MarksNote => _marksHint.IsVisible ? _marksHint.Text ?? "" : "";

    private void UpdateMarks()
    {
        if (_busy || _marks.Count == 0) return;
        _busy = true;
        try
        {
            string path = CurrentFolderPath();
            string settingsPath = _folderMode != null ? "" : FolderSettings.SettingsPath(_store, path);
            var defaults = settingsPath.Length > 0 ? FolderSettings.Own(_store, settingsPath) : null;
            string trustPath = FolderSettings.HostKeyTrustFolder(_store, path);
            string ownUser = (_sshUser.Text ?? "").Trim();
            var own = PickedLogin();
            if (own != null && Profile.Str(own, "username").Length > 0) ownUser = Profile.Str(own, "username");
            var login = Logins.FolderLogin(_store, path, ownUser);

            // Values a new connection copied from the folder. Only what the folder's settings actually set counts.
            var theirs = defaults != null ? Values(defaults) : null;
            var factory = Values(Profile.Create("x", "SSH").Node);
            var followed = new HashSet<string> { "termScheme", "termFore", "termBack", "termCursor", "termHighlight", "termColumns", "dnsDomain", "sshTrust" };
            string followedFolder = "";
            foreach (var (key, control) in _fields)
            {
                if (followed.Contains(key)) continue;
                bool same = theirs != null && theirs.TryGetValue(key, out var folderValue) && folderValue != factory.GetValueOrDefault(key) && EditorText(control) == folderValue;
                SetMark(key, same ? settingsPath : "", false);
            }

            // Colours and highlighting follow the folders while the connection sets nothing.
            var look = FolderSettings.Look(_store, null, path);
            foreach (var (key, attribute, unset) in new[] { ("termScheme", "Scheme", "(default)"), ("termFore", "Foreground", ""), ("termBack", "Background", ""), ("termCursor", "Cursor", ""), ("termHighlight", "Highlight", "(default)"), ("termColumns", "Columns", "(default)") })
            {
                string folder = EditorText(_fields[key]) == unset && look.From.TryGetValue(attribute, out var from) ? from : "";
                SetMark(key, folder, true);
                if (folder.Length > 0) followedFolder = folder;
            }
            // The DNS domain too.
            var dns = FolderSettings.DnsDomain(_store, null, path);
            string dnsFolder = EditorText(_dns).Length == 0 && dns.From.Length > 0 ? dns.From : "";
            SetMark("dnsDomain", dnsFolder, true);
            _dns.PlaceholderText = dnsFolder.Length > 0 ? dns.Domain : "Empty: the folder's, else none";
            if (dnsFolder.Length > 0) followedFolder = dnsFolder;

            // Accepting new host keys: on for as long as a folder says so.
            if (_sshAccept.IsEnabled) _ownTrust = _sshAccept.IsChecked == true;
            bool follows = trustPath.Length > 0 && !_ownTrust;
            if (follows) { _sshAccept.IsChecked = true; _sshAccept.IsEnabled = false; }
            else if (!_sshAccept.IsEnabled) { _sshAccept.IsEnabled = true; _sshAccept.IsChecked = _ownTrust; }
            SetMark("sshTrust", trustPath, follows);

            // The user name and the password follow the folders for as long as nothing nearer sets them.
            bool userFollows = login.User.Length > 0 && ownUser.Length == 0;
            bool userSame = _folderMode == null && own == null && login.User.Length > 0 && ownUser == login.User;
            string userFrom = userFollows || userSame ? FolderOf(path, l => l.User == login.User) : "";
            SetMark("sshUser", userFrom, userFollows);
            _sshUser.PlaceholderText = userFollows ? login.User : "User name (optional)";

            bool uses = login.Key.Length > 0 && own == null && (_password.Text ?? "").Length == 0;
            string passwordFrom = uses ? FolderOf(path, l => l.Key == login.Key) : "";
            SetMark("password", passwordFrom, true);
            // Its own password that cannot be read here, or one that comes from elsewhere: ******** either way.
            string mark = CredentialManager.SavedMark;
            _password.PlaceholderText = uses
                ? (login.Credential.Length > 0 ? mark + "  from the saved credential '" + login.Credential + "'" : mark + "  saved in the folder")
                : Profile.Str(_profile.Node, "credentialKey").Length > 0 && _existingSecret == null ? mark : "Empty: type it when asked";

            var names = new[] { settingsPath, trustPath, userFrom, passwordFrom, followedFolder }.Where(n => n.Length > 0).Distinct().Select(n => "'" + n + "'").ToList();
            bool anyMark = _marks.Values.Any(m => m.IsVisible);
            _marksHint.IsVisible = names.Count > 0 && anyMark;
            if (_marksHint.IsVisible)
                _marksHint.Text = "Marked settings come from " + (names.Count == 1 ? "the folder " + names[0] : "the folders " + string.Join(", ", names.Take(names.Count - 1)) + " and " + names[^1]) + ". Point at a mark to see what it means.";
        }
        finally { _busy = false; }
    }

    /// <summary>The nearest folder at or above a path whose own login matches.</summary>
    private string FolderOf(string path, Func<(string User, string Key, string Credential), bool> match)
    {
        foreach (var record in FolderSettings.Chain(_store, path))
            if (match(Logins.OwnLogin(_store, (JsonObject)record["defaults"]!))) return Profile.Str(record, "path");
        return "";
    }

    // ---- save ----

    private void FocusFirst()
    {
        if (_folderMode != null) { _type.Focus(); return; }
        Control target = Type switch { "SSH" => _sshHost, "Telnet" => _telHost, "Serial" => _serPort, _ => _shellCommand };
        target.Focus();
    }

    /// <summary>What keeps the dialog from closing, and the page it is on; null when all is well.</summary>
    public (string Problem, string Page)? Validate()
    {
        string type = Type;
        foreach (var (box, name) in new[] { (_termFore, "Text color"), (_termBack, "Background color"), (_termCursor, "Cursor color") })
            if ((box.Text ?? "").Trim().Length > 0 && !Looks.IsColor(box.Text))
                return (name + ": write the color as #RRGGBB, for example #1E2A3C, or leave it empty.", "Terminal");
        if (ColumnsValue() == null) return ("Width (columns): Fit the window, or a number of columns from 20 to 500.", "Terminal");
        if (FontPoints() < 0) return ("Font size: a number of points from 6 to 40, or (default).", "Terminal");
        if (type == "SSH")
        {
            foreach (var (box, key) in new[] { (_advKex, "KexAlgorithms"), (_advHostKey, "HostKeyAlgorithms"), (_advPubkey, "PubkeyAcceptedAlgorithms"), (_advCiphers, "Ciphers"), (_advMacs, "MACs") })
                if (!SshHelp.IsAlgorithmList(box.Text)) return (key + " must be algorithm names separated by commas, for example +aes128-cbc,3des-cbc.", "SSH advanced");
            int n = 0;
            foreach (var line in (_advOther.Text ?? "").Split('\n'))
            {
                n++;
                if (SshHelp.OptionLineProblem(line.TrimEnd('\r')) is { Length: > 0 } why) return ("Other options, line " + n + ": " + why, "SSH advanced");
            }
        }
        if (_folderMode != null) return null;
        switch (type)
        {
            case "SSH":
                string host = (_sshHost.Text ?? "").Trim();
                if (host.Length == 0) return ("Enter the host to connect to.", "Connection");
                if (host.StartsWith('-') || (_sshUser.Text ?? "").Trim().StartsWith('-')) return ("The host and user name cannot start with '-'.", "Connection");
                break;
            case "Telnet":
                if ((_telHost.Text ?? "").Trim().Length == 0) return ("Enter the host to connect to.", "Connection");
                break;
            case "Serial":
                if (_serPort.SelectedItem is not string p || p.Length == 0) return ("Plug in the console cable and choose its port. (Refresh lists new adapters.)", "Connection");
                break;
        }
        return null;
    }

    /// <summary>The problem shown below the pages ("" when none).</summary>
    public string Problem => _error.IsVisible ? _error.Text ?? "" : "";

    public void Finish(ConnectAction action)
    {
        if (Validate() is { } problem)
        {
            _error.Text = problem.Problem;
            _error.IsVisible = true;
            ShowPage(problem.Page);
            return;
        }
        Store();
        Result = action;
        Close();
    }

    /// <summary>terminal.columns as written: "" (default), "Fit" or a number; null when the text cannot be read.</summary>
    private string? ColumnsValue()
    {
        string text = Value(_termColumns).Trim();
        if (text.Length == 0 || text == "(default)") return "";
        if (text == "Fit the window" || text.Equals("Fit", StringComparison.OrdinalIgnoreCase)) return "Fit";
        return int.TryParse(text, out int n) && n >= 20 && n <= 500 ? n.ToString() : null;
    }

    /// <summary>The font size in points; 0 for (default), -1 when it cannot be read.</summary>
    private double FontPoints()
    {
        string text = Value(_termFontSize).Trim().Replace(',', '.');
        if (text.Length == 0 || text == "(default)") return 0;
        return double.TryParse(text, System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out double d) && d >= 6 && d <= 40 ? d : -1;
    }

    private static int Number(string? text, int fallback) => int.TryParse((text ?? "").Trim(), out int n) ? n : fallback;

    public void Store()
    {
        var p = _profile.Node;
        string type = Type;
        _profile.Type = type;
        p["dnsDomain"] = (_dns.Text ?? "").Trim().Trim('.');
        p["autoReconnect"] = type == "SSH" ? _sshReconnect.IsChecked == true : type == "Telnet" && _telReconnect.IsChecked == true;

        JsonObject s = _profile.Section("ssh");
        if (_folderMode == null) s["host"] = (_sshHost.Text ?? "").Trim();
        s["user"] = (_sshUser.Text ?? "").Trim();
        s["port"] = Number(_sshPort.Text, 22);
        s["identityFile"] = (_sshKey.Text ?? "").Trim();
        s["certificateFile"] = (_advCert.Text ?? "").Trim();
        s["identitiesOnly"] = _advOnly.IsChecked == true;
        s["rsaSha1"] = _advRsa.IsChecked == true;
        var phrase = CredentialNamed(Value(_advPassphrase));
        s["passphraseCredentialId"] = phrase != null ? Profile.Str(phrase, "id") : "";
        s["proxyJump"] = (_sshJump.Text ?? "").Trim();
        s["keepAliveSeconds"] = Number(_sshKeepAlive.Text, 30);
        // A box ticked and locked by a folder is the folder's setting, not this one's.
        s["autoAcceptHostKey"] = _sshAccept.IsEnabled ? _sshAccept.IsChecked == true : _ownTrust;
        s["forwardAgent"] = _sshAgent.IsChecked == true;
        s["compression"] = _sshCompress.IsChecked == true;
        s["allowLegacyAlgorithms"] = _sshLegacy.IsChecked == true;
        s["ownHostKey"] = _sshOwnKey.IsChecked == true;
        s["remoteCommand"] = (_advCommand.Text ?? "").Trim();
        var algorithms = new Dictionary<string, string>
        {
            ["KexAlgorithms"] = _advKex.Text ?? "", ["HostKeyAlgorithms"] = _advHostKey.Text ?? "", ["PubkeyAcceptedAlgorithms"] = _advPubkey.Text ?? "",
            ["Ciphers"] = _advCiphers.Text ?? "", ["MACs"] = _advMacs.Text ?? "",
        };
        s["extraOptions"] = new JsonArray(SshHelp.JoinOptions(algorithms, (_advOther.Text ?? "").Split('\n').Select(l => l.TrimEnd('\r'))).Select(o => (JsonNode?)JsonValue.Create(o)).ToArray());

        JsonObject t = _profile.Section("telnet");
        if (_folderMode == null) t["host"] = (_telHost.Text ?? "").Trim();
        t["port"] = Number(_telPort.Text, 23);
        t["terminalType"] = Value(_telType) is { Length: > 0 } tt ? tt : "xterm-256color";
        t["activeNegotiation"] = _telNeg.IsChecked == true;
        t["binary"] = _telBin.IsChecked == true;
        t["keepAliveSeconds"] = Number(_telKeep.Text, 0);

        JsonObject se = _profile.Section("serial");
        if (_folderMode == null)
        {
            string port = _serPort.SelectedItem as string ?? "";
            se["portName"] = port == SessionFactory.AutoPortText ? SessionFactory.AutoPort : port;
        }
        se["baudRate"] = Number(Value(_serBaud), 9600);
        se["dataBits"] = Number(Value(_serData), 8);
        se["parity"] = Value(_serParity);
        se["stopBits"] = Value(_serStop);
        se["handshake"] = Value(_serFlow);
        se["dtrEnable"] = _serDtr.IsChecked == true;
        se["rtsEnable"] = _serRts.IsChecked == true;
        se["reconnect"] = _serReconnect.IsChecked == true;

        JsonObject sh = _profile.Section("shell");
        if (_folderMode == null) sh["commandLine"] = (_shellCommand.Text ?? "").Trim();
        sh["workingDirectory"] = (_shellDir.Text ?? "").Trim();

        JsonObject term = _profile.Section("terminal");
        term["encoding"] = Value(_termEncoding);
        term["backspace"] = Value(_termBackspace);
        term["functionKeys"] = Value(_termKeys);
        string scheme = _termScheme.SelectedIndex > 0 ? _termScheme.SelectedItem as string ?? "" : "";
        term["scheme"] = scheme;
        // Older Windows builds read only "theme".
        term["theme"] = scheme == "Light" ? "Light" : "Dark";
        term["foreground"] = Looks.FormatColor(_termFore.Text);
        term["background"] = Looks.FormatColor(_termBack.Text);
        term["cursor"] = Looks.FormatColor(_termCursor.Text);
        term["highlight"] = _termHighlight.SelectedIndex > 0 ? _termHighlight.SelectedItem as string : "";
        term["columns"] = ColumnsValue() ?? "";
        // (default) writes what Windows starts a connection with, so the file stays one Windows reads.
        string font = Value(_termFont);
        term["fontFamily"] = font.Length == 0 || font == "(default)" ? TerminalFonts.WindowsFamily : font;
        double points = FontPoints();
        term["fontSize"] = points > 0 ? points : TerminalFonts.WindowsSize;
        string device = _devices.ElementAtOrDefault(_device.SelectedIndex)?.Name ?? DeviceTypes.Default;
        p["devicePreset"] = device == DeviceTypes.Default ? "" : device;
        term["scrollback"] = Math.Clamp(Number(_termScrollback.Text, 10000), 100, 200000);
        term["altSendsEscape"] = _termAltEscape.IsChecked == true;
        term["ctrlCAbort"] = _termCtrlC.IsChecked == true;

        JsonObject log = _profile.Section("logging");
        log["enabled"] = _logOn.IsChecked == true;
        log["pathTemplate"] = (_logPath.Text ?? "").Trim();
        log["format"] = Value(_logFormat);
        log["includeInput"] = _logInput.IsChecked == true;
        log["maskPasswords"] = _logMask.IsChecked == true;
        log["append"] = _logAppend.IsChecked == true;
        log["maxBytes"] = Math.Max(0, Number(_logRotate.Text, 0));
        log["useFolder"] = _logFollow.IsChecked == true;

        p["autoInput"] = new JsonArray((_autoInput.Text ?? "").Split('\n').Select(l => l.TrimEnd('\r')).Where(l => l.Trim().Length > 0).Select(l => (JsonNode?)JsonValue.Create(l)).ToArray());

        JsonObject en = _profile.Section("autoEnable");
        en["enabled"] = _enableOn.IsChecked == true;
        en["command"] = (_enableCmd.Text ?? "").Trim() is { Length: > 0 } cmd ? cmd : "enable";
        en["delayMs"] = Number(_enableDelay.Text, 500);
        var cred = CredentialNamed(Value(_enableCred));
        en["credentialId"] = cred != null ? Profile.Str(cred, "id") : "";
        en["useUsername"] = _enableUser.IsChecked == true;

        StoreLogin(type);

        if (_folderMode != null)
        {
            // What a folder's settings are made of: the record, without what makes it one connection.
            p.Remove("id");
            // What another computer changed while the window was open is kept.
            var record = _store.AddFolder(_folderMode)!;
            record["defaults"] = JsonMerge.Merge(_openedDefaults, p, record["defaults"]);
            return;
        }

        // Kept as stored when unchanged: line endings written on Windows stay as they were.
        static string Lines(string text) => text.Replace("\r\n", "\n");
        string notes = Lines(_notes.Text ?? "").Trim(), oldNotes = Profile.Str(p, "notes");
        p["notes"] = notes == Lines(oldNotes).Trim() ? oldNotes : notes;

        _profile.Folder = ProfileStore.JoinFolder(ProfileStore.SplitFolder((_folder.Text ?? "").Trim()));
        string name = (_name.Text ?? "").Trim();
        string host = type switch
        {
            "SSH" => Profile.Str(s, "host"),
            "Telnet" => Profile.Str(t, "host"),
            "Serial" => Profile.Str(se, "portName") == SessionFactory.AutoPort ? "Serial console" : System.IO.Path.GetFileName(Profile.Str(se, "portName")),
            _ => "",
        };
        if (name.Length == 0 || (_isNew && name == "New connection"))
        {
            if (host.Length > 0)
            {
                // Only an address needs looking up; a host name already says what it is.
                name = host;
                p["autoName"] = type is "SSH" or "Telnet" && PSTerm.Automation.NameLookup.LooksLikeAddress(host);
            }
            else name = type == "Shell" ? "Local shell" : "New connection";
        }
        else if (name != _originalName) p["autoName"] = false;
        // Names identify a connection in plugin results and backups, so one name belongs to one connection.
        string unique = name;
        for (int n = 2; _store.Profiles.Any(o => o.Id != _profile.Id && string.Equals(o.Name, unique, StringComparison.OrdinalIgnoreCase)); n++) unique = name + " (" + n + ")";
        if (unique != name) RenamedNote = " (the name '" + name + "' is already in use)";
        _profile.Name = unique;
    }

    /// <summary>A saved login takes the place of the typed password; a typed one goes to the system's password store.</summary>
    private void StoreLogin(string type)
    {
        var p = _profile.Node;
        bool hasLogin = _folderMode != null || type is "SSH" or "Telnet";
        var picked = hasLogin ? PickedLogin() : null;
        p["loginCredentialId"] = picked == null ? "" : Profile.Str(picked, "id");
        if (picked != null && Profile.Str(picked, "username").Length > 0) _profile.Section("ssh")["user"] = "";
        if (!hasLogin) return;

        string key = Profile.Str(p, "credentialKey");
        if (picked == null && !_password.IsEnabled) return;
        string secret = picked != null ? "" : _password.Text ?? "";
        if (secret.Length > 0)
        {
            if (secret == _existingSecret) return;
            if (key.Length == 0) key = _folderMode != null ? "folder:" + _folderMode : "profile:" + _profile.Id;
            PasswordProblem = SecretStore.Set(key, secret);
            if (PasswordProblem == null) p["credentialKey"] = key;
        }
        // Empty because this system cannot read what is saved (it was saved on Windows) is not the same as emptied.
        else if (key.Length > 0 && (picked != null || _existingSecret != null))
        {
            SecretStore.Remove(key);
            p["credentialKey"] = "";
        }
    }
}
