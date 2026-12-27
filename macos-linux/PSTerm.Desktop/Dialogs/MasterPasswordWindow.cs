// PSTerm for macOS and Linux - MasterPasswordWindow.cs
// Set, enter, change or remove the master password that lets other computers read the saved passwords
// (Show-PSTermMasterPassword on Windows). The work is Vault.cs's.

using System;
using System.Threading.Tasks;
using Avalonia;
using Avalonia.Automation;
using Avalonia.Controls;
using Avalonia.Layout;
using Avalonia.Media;
using PSTerm.Desktop.Chrome;
using PSTerm.Desktop.Profiles;

namespace PSTerm.Desktop.Dialogs;

public sealed class MasterPasswordWindow : Window
{
    private const string Title_ = "Master password";
    private readonly VaultState _mode;
    private readonly TextBox _first = new() { PasswordChar = '•', Classes = { "chrome" } };
    private readonly TextBox _second = new() { PasswordChar = '•', Classes = { "chrome" } };
    private readonly TextBlock _problem = new() { TextWrapping = TextWrapping.Wrap, Foreground = new SolidColorBrush(ChromeTheme.Current.Danger), IsVisible = false };
    private readonly Button _ok;
    private bool _working;

    /// <summary>What happened, for the status bar ("" when nothing changed).</summary>
    public string Done { get; private set; } = "";
    /// <summary>A warning to show after the window closed ("" when none).</summary>
    public string Warning { get; private set; } = "";

    /// <summary>Test hook: answers the yes/no questions of Turn off and Forgot it instead of a person.</summary>
    public static Func<string, bool>? Confirm { get; set; }

    public MasterPasswordWindow()
    {
        _mode = Vault.State;
        Kit.Style(this, Title_, 540, 260);
        Height = double.NaN;
        MinHeight = 0;
        CanResize = false;
        SizeToContent = SizeToContent.Height;
        string place = SecretStore.PlaceName;
        string note = _mode switch
        {
            VaultState.None => "Saved passwords can only be read on this computer. With a master password, every computer that uses the same profile folder (Settings > General) - Macs, Linux and Windows PCs - can read them, and asks for it once.\n\nChoose a long one that you use nowhere else. It cannot be recovered.",
            VaultState.Locked => "The passwords in this profile folder are protected by a master password. Enter it to use them on this computer. You are asked only once: the key is then kept in " + place + ".",
            _ => "The master password is on and this computer is unlocked. To change it, enter a new one; the other computers then ask for the new one once.",
        };
        _ok = Kit.Button(_mode switch { VaultState.None => "Turn on", VaultState.Locked => "Unlock", _ => "Change" });
        _ok.IsDefault = true;
        _ok.Click += async (_, _) => await Accept();
        var cancel = Kit.Button(_mode switch { VaultState.Locked => "Later", VaultState.Unlocked => "Close", _ => "Cancel" });
        cancel.IsCancel = true;
        cancel.Click += (_, _) => Close();

        AutomationProperties.SetName(_first, _mode == VaultState.Locked ? "Master password" : "New password");
        AutomationProperties.SetName(_second, "Repeat");
        ToolTip.SetTip(_first, _mode == VaultState.Locked ? "The one set on the computer where this profile folder was first protected." : "At least 8 characters. Anyone who gets a copy of the profile folder can try passwords against it, so longer is much better.");
        ToolTip.SetTip(_second, "The same once more, because a typing mistake could not be undone.");
        Grid fields = _mode == VaultState.Locked
            ? Kit.Fields(130, ("Master password", _first))
            : Kit.Fields(130, ("New password", _first), ("Repeat", _second));

        var extra = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6 };
        if (_mode == VaultState.Unlocked)
        {
            var forget = Kit.Button("Forget on this computer", "This computer asks for the master password again. Nothing changes for the others.", 150);
            forget.Click += (_, _) => { Run(Vault.Lock, "This computer forgot the master password."); };
            var off = Kit.Button("Turn off...", "No master password any more: the saved passwords can be read on this computer only.", 110);
            off.Click += async (_, _) =>
            {
                if (!await Ask_("Turn the master password off?", "The saved passwords stay readable on this computer (they are kept in " + place + "). Other computers that use this profile folder can no longer read them.", "Turn off")) return;
                Run(Vault.Disable, "Master password turned off.");
            };
            extra.Children.Add(forget);
            extra.Children.Add(off);
        }
        else if (_mode == VaultState.Locked)
        {
            var lost = Kit.Button("Forgot it...", "Start over without the master password. The passwords saved under it are lost.", 110);
            lost.Click += async (_, _) =>
            {
                if (!await Ask_("Remove the master password and every password saved under it?", "They cannot be brought back, for this computer and for every other one that uses this profile folder. Connections, folders and credentials stay; their passwords have to be typed in again.", "Remove")) return;
                Run(() => { int n = Vault.Remove(); Done = "Master password removed, together with " + n + (n == 1 ? " saved password." : " saved passwords."); }, null);
            };
            extra.Children.Add(lost);
        }

        var buttons = Kit.Row(cancel, _ok);
        buttons.HorizontalAlignment = HorizontalAlignment.Right;
        var bottom = new DockPanel { Margin = new Thickness(0, 14, 0, 0) };
        DockPanel.SetDock(buttons, Dock.Right);
        bottom.Children.Add(buttons);
        bottom.Children.Add(extra);

        var body = new StackPanel { Margin = new Thickness(16), Spacing = 10 };
        body.Children.Add(Kit.Muted(note));
        body.Children.Add(fields);
        body.Children.Add(_problem);
        body.Children.Add(bottom);
        Content = body;
        Opened += (_, _) => _first.Focus();
    }

    // ---- for the tests ----
    public VaultState Mode => _mode;
    public TextBox First => _first;
    public TextBox Second => _second;
    public string Problem => _problem.IsVisible ? _problem.Text ?? "" : "";
    public Task AcceptNow() => Accept();

    private async Task<bool> Ask_(string message, string detail, string yes)
        => Confirm != null ? Confirm(message) : await Dialogs.Ask.Show(this, Title_, message, detail, "Cancel", yes) == 1;

    private void Run(Action action, string? done)
    {
        try
        {
            action();
            if (done != null) Done = done;
            Close();
        }
        catch (Exception ex) { Show(ex.Message); }
    }

    private void Show(string problem)
    {
        _problem.Text = problem;
        _problem.IsVisible = true;
    }

    private async Task Accept()
    {
        if (_working) return;
        string password = _first.Text ?? "";
        if (_mode != VaultState.Locked)
        {
            if (password.Length < 8) { Show("Use at least 8 characters."); return; }
            if (!string.Equals(password, _second.Text ?? "", StringComparison.Ordinal)) { Show("The two entries are not the same."); return; }
        }
        _working = true;
        _ok.IsEnabled = false;
        _problem.IsVisible = false;
        Cursor = new Avalonia.Input.Cursor(Avalonia.Input.StandardCursorType.Wait);
        try
        {
            // Working out the key takes a moment on purpose (it is what makes guessing slow).
            if (_mode == VaultState.Locked)
            {
                bool ok = await Task.Run(() => Vault.Unlock(password));
                if (!ok) { Show("That is not the master password of this profile folder."); return; }
                Done = "Unlocked: the saved passwords can be used on this computer.";
            }
            else
            {
                var result = await Task.Run(() => Vault.Enable(password));
                Done = _mode == VaultState.None ? "Master password set." : "Master password changed.";
                if (result.Unreadable > 0)
                    Warning = (result.Unreadable == 1 ? "1 saved password in this profile folder was saved by a Windows PC for itself and cannot be read here, so it is" : result.Unreadable + " saved passwords in this profile folder were saved by a Windows PC for itself and cannot be read here, so they are") + " not covered yet.\n\nStart PSTerm on the PC that saved them and enter the master password there, or type them in again.";
            }
            Close();
        }
        catch (Exception ex) { Show(ex.Message); }
        finally
        {
            _working = false;
            _ok.IsEnabled = true;
            Cursor = null;
        }
    }

    /// <summary>Show the window and report what happened (status text and an after-warning).</summary>
    public static async Task<string> Ask(Window owner)
    {
        var w = new MasterPasswordWindow();
        await w.ShowDialog(owner);
        if (w.Warning.Length > 0) await Dialogs.Ask.Show(owner, Title_, w.Warning, null, "OK");
        return w.Done;
    }
}
