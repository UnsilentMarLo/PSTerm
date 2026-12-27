// PSTerm for macOS and Linux - CloudImportWindows.cs
// Import from NetBox and from the LANCOM Management Cloud (Invoke-PSTermImportNetBox, Invoke-PSTermImportLmc on
// Windows). The address, token and key are kept, when asked, with the saved passwords under the same names as on
// Windows; they are never written to the connection file. A failure is said in the window, which stays open.

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using Avalonia;
using Avalonia.Automation;
using Avalonia.Controls;
using Avalonia.Layout;
using Avalonia.Media;
using PSTerm.Desktop.Chrome;
using PSTerm.Desktop.Profiles;
using PSTerm.Desktop.Sessions;

namespace PSTerm.Desktop.Dialogs;

/// <summary>What the two import windows have in common: the folder, the choice of subfolders, the problem and busy lines.</summary>
public abstract class CloudImportWindow : Window
{
    protected readonly ComboBox _group;
    protected readonly ComboBox _folder;
    protected readonly CheckBox _remember;
    protected readonly TextBlock _problem = new() { TextWrapping = TextWrapping.Wrap, Foreground = new SolidColorBrush(ChromeTheme.Current.Danger), IsVisible = false };
    protected readonly TextBlock _busy = new() { Foreground = new SolidColorBrush(ChromeTheme.Current.TextMuted), IsVisible = false };
    protected readonly Button _ok;
    private readonly (string Label, string Value)[] _groups;
    private int _generation;

    /// <summary>Test hook: answers the yes/no question about http:// instead of a person.</summary>
    public static Func<string, bool>? Confirm { get; set; }

    protected CloudImportWindow(ProfileStore store, string title, (string Label, string Value)[] groups, string group, string folder, bool remember, string rememberText, string okText)
    {
        Kit.Style(this, title, 620, 300);
        // As high as what is in it: a set height would win over SizeToContent and cut the buttons off.
        Height = double.NaN;
        MinHeight = 0;
        SizeToContent = SizeToContent.Height;
        _groups = groups;
        _group = new ComboBox
        {
            ItemsSource = groups.Select(g => g.Label).ToList(),
            SelectedIndex = Math.Max(0, Array.FindIndex(groups, g => g.Value == group)),
            HorizontalAlignment = HorizontalAlignment.Stretch,
            Height = ChromeTheme.RowHeight,
        };
        _folder = new ComboBox
        {
            IsEditable = true,
            VerticalContentAlignment = VerticalAlignment.Center,
            ItemsSource = store.AllFolderPaths().ToList(),
            Text = folder,
            HorizontalAlignment = HorizontalAlignment.Stretch,
            Height = ChromeTheme.RowHeight,
        };
        ToolTip.SetTip(_folder, "The folder the devices go into. A new name creates it.");
        AutomationProperties.SetName(_group, "Subfolders by");
        AutomationProperties.SetName(_folder, "Into folder");
        _remember = new CheckBox { Content = rememberText, IsChecked = remember };
        ToolTip.SetTip(_remember, "Keeps it with the saved passwords (" + SecretStore.PlaceName + "), so the next import needs only a click. Clear the checkbox to forget it.");
        _ok = Kit.Button(okText);
        _ok.IsDefault = true;
        _ok.Click += async (_, _) => await Accept();
    }

    /// <summary>Lay the window out: the note, the fields, the problem and busy lines, the buttons.</summary>
    protected void Build(string note, Grid fields)
    {
        var cancel = Kit.Button("Cancel");
        cancel.IsCancel = true;
        cancel.Click += (_, _) => { _generation++; Close(); };
        var buttons = Kit.Row(cancel, _ok);
        buttons.HorizontalAlignment = HorizontalAlignment.Right;
        buttons.Margin = new Thickness(0, 6, 0, 0);
        var body = new StackPanel { Margin = new Thickness(16), Spacing = 10 };
        body.Children.Add(fields);
        body.Children.Add(_remember);
        body.Children.Add(Kit.Muted(note));
        body.Children.Add(_problem);
        body.Children.Add(_busy);
        body.Children.Add(buttons);
        Content = body;
    }

    protected string GroupValue => _groups[Math.Max(0, _group.SelectedIndex)].Value;
    protected string FolderValue(string fallback) => (_folder.Text ?? "").Trim() is { Length: > 0 } f ? f : fallback;

    protected void Say(string? problem)
    {
        _problem.Text = problem ?? "";
        _problem.IsVisible = !string.IsNullOrEmpty(problem);
    }

    /// <summary>
    /// Run a read with the window busy. Returns false, with the problem said, when it failed; also false when the
    /// window was closed meanwhile (the read is then left to end by itself, its result unused).
    /// </summary>
    protected async Task<(bool Ok, T? Value)> Busy<T>(string message, Func<Task<T>> work)
    {
        int generation = ++_generation;
        Say(null);
        _busy.Text = message;
        _busy.IsVisible = true;
        _ok.IsEnabled = false;
        try
        {
            var value = await work();
            return generation == _generation ? (true, value) : (false, default);
        }
        catch (Exception ex)
        {
            if (generation == _generation) Say(PowerShellHost.Message(ex));
            return (false, default);
        }
        finally
        {
            if (generation == _generation) { _busy.Text = ""; _busy.IsVisible = false; _ok.IsEnabled = true; }
        }
    }

    protected async Task<bool> Ask_(string message, string yes)
        => Confirm != null ? Confirm(message) : await Ask.Show(this, Title ?? "", message, null, "Cancel", yes) == 1;

    /// <summary>Keep or forget what Remember is about.</summary>
    protected void Keep(bool remember, params (string Key, string Value)[] values)
    {
        if (remember) foreach (var (k, v) in values) SecretStore.Set(k, v);
        // A locked master password: the entries cannot be read, so they are not removed either.
        else if (Vault.State != VaultState.Locked) foreach (var (k, _) in values) SecretStore.Remove(k);
    }

    protected abstract Task Accept();

    public string Problem => _problem.IsVisible ? _problem.Text ?? "" : "";
    public bool IsBusy => !_ok.IsEnabled;
    public Task AcceptNow() => Accept();
    public ComboBox GroupBox => _group;
    public ComboBox FolderBox => _folder;
    public CheckBox RememberBox => _remember;
}

public sealed class NetBoxImportWindow : CloudImportWindow
{
    private readonly TextBox _url = Kit.Text("https://netbox.example.com", "The address of your NetBox, for example https://netbox.example.com (without /api).");
    private readonly TextBox _token = Kit.Text(null, "A NetBox API token with read access to devices. It is sent only to the address above.");
    private readonly TextBox _query = Kit.Text("site=ams1&role=switch&status=active", "Optional, as NetBox writes it in a URL: site=ams1&role=switch&status=active. Empty reads every device.");

    /// <summary>The connections read, or null after Cancel.</summary>
    public ImportResult? Result { get; private set; }
    /// <summary>What to tell about the read.</summary>
    public string Note { get; private set; } = "";

    public NetBoxImportWindow(ProfileStore store)
        : base(store, "Import from NetBox", new[] { ("Site", "Site"), ("Role", "Role"), ("Site, then role", "SiteRole"), ("None", "None") },
            "Site", "NetBox", SecretStore.Get("netbox.token") is { Length: > 0 }, "Remember the address and token", "Import")
    {
        _url.Text = SecretStore.Get("netbox.url") ?? "";
        _token.Text = SecretStore.Get("netbox.token") ?? "";
        _token.PasswordChar = '•';
        AutomationProperties.SetName(_url, "NetBox address");
        AutomationProperties.SetName(_token, "API token");
        AutomationProperties.SetName(_query, "Filter");
        ToolTip.SetTip(_group, "Sort the devices into a folder per site, per role, or per site and then role.");
        Build("Devices are connected to by their primary IP address (IPv4, then IPv6, then out-of-band); a device without one is skipped. SSH is assumed, and no passwords are imported.",
            Kit.Fields(120, ("NetBox address", _url), ("API token", _token), ("Filter", _query), ("Subfolders by", _group), ("Into folder", _folder)));
        Opened += (_, _) => (_url.Text!.Length == 0 ? _url : _token.Text!.Length == 0 ? _token : (Control)_ok).Focus();
    }

    protected override async Task Accept()
    {
        if (IsBusy) return;
        Say(null);
        string url = (_url.Text ?? "").Trim(), token = (_token.Text ?? "").Trim();
        if (url.Length == 0) { Say("Enter the address of your NetBox."); _url.Focus(); return; }
        if (token.Length == 0) { Say("Enter an API token."); _token.Focus(); return; }
        bool insecure = url.StartsWith("http://", StringComparison.OrdinalIgnoreCase);
        if (insecure && !await Ask_("This address starts with http://, so the API token would travel over the network readable by anyone on the way.\n\nSend it anyway?", "Send")) return;
        string group = GroupValue, folder = FolderValue("NetBox");
        var (ok, read) = await Busy("Reading the devices from NetBox...", () => CloudImport.NetBox(url, token, (_query.Text ?? "").Trim(), group, folder, insecure));
        if (!ok) return;
        Keep(_remember.IsChecked == true, ("netbox.url", url), ("netbox.token", token));
        Result = read.Result;
        Note = "NetBox sent " + read.Devices + (read.Devices == 1 ? " device." : " devices.");
        Close();
    }

    public TextBox UrlBox => _url;
    public TextBox TokenBox => _token;
    public TextBox QueryBox => _query;
}

public sealed class LmcImportWindow : CloudImportWindow
{
    private readonly TextBox _key = Kit.Text(null, "An LMC API key. Create it in your LMC user profile and enable it for the projects to read. It is sent only to cloud.lancom.de.");
    private readonly ComboBox _project = new() { HorizontalAlignment = HorizontalAlignment.Stretch, Height = ChromeTheme.RowHeight };
    private readonly Grid _fields;
    private List<(string Id, string Name)>? _projects;

    /// <summary>Test hooks: another address than LMC's, and plain http to it.</summary>
    public static string BaseUrl { get; set; } = CloudImport.LmcAddress;
    public static bool AllowInsecure { get; set; }

    /// <summary>The projects read, or null after Cancel.</summary>
    public List<CloudProject>? Read { get; private set; }
    public string Group => GroupValue;
    public string Folder => FolderValue("LANCOM LMC");

    public LmcImportWindow(ProfileStore store)
        : base(store, "Import from LANCOM LMC", new[] { ("Site", "Site"), ("Device type", "Type"), ("Site, then device type", "SiteType"), ("None", "None") },
            SecretStore.Get("lmc.group") is { Length: > 0 } g ? g : "Site", SecretStore.Get("lmc.folder") is { Length: > 0 } f ? f : "LANCOM LMC",
            SecretStore.Get("lmc.apikey") is { Length: > 0 }, "Remember the key", "Next")
    {
        _key.Text = SecretStore.Get("lmc.apikey") ?? "";
        _key.PasswordChar = '•';
        AutomationProperties.SetName(_key, "API key");
        AutomationProperties.SetName(_project, "Project");
        ToolTip.SetTip(_group, "Below the project's folder: a folder per site, per kind of device (routers, switches, access points), or both.");
        ToolTip.SetTip(_project, "The project whose devices become connections. Each project gets its own folder.");
        _fields = Kit.Fields(120, ("API key", _key), ("Subfolders by", _group), ("Into folder", _folder), ("Project", _project));
        ShowProjects(null);
        // Another key may see other projects.
        _key.TextChanged += (_, _) => { if (_projects != null) ShowProjects(null); };
        Build("Only reads: nothing in the cloud is changed, and no passwords are imported. Devices are connected to by SSH at the address LMC reports. Import again to bring the list up to date; what you changed here is kept.", _fields);
        Opened += (_, _) => (_key.Text!.Length == 0 ? _key : (Control)_ok).Focus();
    }

    /// <summary>Show the projects to choose from (several), or hide the choice (none listed yet).</summary>
    private void ShowProjects(List<(string Id, string Name)>? projects)
    {
        _projects = projects;
        bool show = projects is { Count: > 1 };
        foreach (var c in _fields.Children.Where(c => Grid.GetRow(c) == 3)) c.IsVisible = show;
        if (show)
        {
            var names = new List<string> { "All " + projects!.Count + " projects" };
            foreach (var p in projects)
            {
                string label = p.Name; int n = 2;
                while (names.Contains(label)) label = p.Name + " (" + n++ + ")";
                names.Add(label);
            }
            _project.ItemsSource = names;
            _project.SelectedIndex = 0;
        }
        _ok.Content = show ? "Import" : "Next";
    }

    protected override async Task Accept()
    {
        if (IsBusy) return;
        Say(null);
        string key = (_key.Text ?? "").Trim();
        if (key.Length == 0) { Say("Enter an LMC API key."); _key.Focus(); return; }
        string baseUrl = BaseUrl;
        bool insecure = AllowInsecure;

        if (_projects == null)
        {
            var (ok, listed) = await Busy("Reading the projects from the LANCOM Management Cloud...", () => CloudImport.LmcProjects(key, baseUrl, insecure));
            if (!ok) return;
            if (listed!.Count == 0) { Say("This key sees no project. In LMC, check that the API key is enabled for the project."); return; }
            ShowProjects(listed);
            if (listed.Count > 1) { _project.Focus(); return; }    // choose first
        }

        var chosen = _project.SelectedIndex > 0 && _projects!.Count > 1 ? new List<(string, string)> { _projects[_project.SelectedIndex - 1] } : _projects!;
        var (done, read) = await Busy("Reading the devices of " + chosen.Count + (chosen.Count == 1 ? " project..." : " projects..."), () => CloudImport.LmcInventory(key, chosen, baseUrl, insecure));
        if (!done) return;
        Keep(_remember.IsChecked == true, ("lmc.apikey", key), ("lmc.group", Group), ("lmc.folder", Folder));
        Read = read;
        Close();
    }

    public TextBox KeyBox => _key;
    public ComboBox ProjectBox => _project;
    public bool ProjectsShown => _project.IsVisible;
}
