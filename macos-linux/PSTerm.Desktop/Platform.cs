using System;
using System.Diagnostics;
using Avalonia.Input;

namespace PSTerm.Desktop;

/// <summary>
/// The differences between the Mac and Linux builds that are not about the terminal itself:
/// which key owns the application's shortcuts, how a folder is opened, which shell is the fallback.
/// </summary>
/// <remarks>
/// On the Mac, Command belongs to the application and never reaches a device. Linux has no such key:
/// Ctrl is the terminal's, so application shortcuts use Ctrl+Shift, as GNOME Terminal and Konsole do.
/// A Mac shortcut that already has Shift or Ctrl on top of Command gets Alt as well on Linux, so that
/// Cmd+D and Cmd+Shift+D stay two different shortcuts.
/// </remarks>
public static class Platform
{
    public static bool IsMac => OperatingSystem.IsMacOS();

    /// <summary>The Linux (or Mac) form of a shortcut written for the Mac.</summary>
    public static KeyGesture Shortcut(Key key, KeyModifiers mac)
    {
        if (IsMac) return new KeyGesture(key, mac);
        var mods = KeyModifiers.Control | KeyModifiers.Shift;
        if ((mac & (KeyModifiers.Shift | KeyModifiers.Control)) != 0) mods |= KeyModifiers.Alt;
        return new KeyGesture(key, mods);
    }

    /// <summary>Shortcut text for a button label: "⌘N" on the Mac, "Ctrl+Shift+N" elsewhere.</summary>
    public static string Label(Key key)
    {
        if (IsMac) return "⌘" + key;
        return "Ctrl+Shift+" + key;
    }

    /// <summary>Test hook: gets the web address instead of the browser.</summary>
    public static Action<string>? OpenUrlHook { get; set; }

    /// <summary>Opens a web page in the default browser.</summary>
    public static void OpenUrl(string url)
    {
        if (OpenUrlHook != null) { OpenUrlHook(url); return; }
        try { Process.Start(new ProcessStartInfo(IsMac ? "open" : "xdg-open", new[] { url }) { UseShellExecute = false }); }
        catch (Exception) { }
    }

    /// <summary>"Option" on the Mac, "Alt" elsewhere.</summary>
    public static string AltKeyName => IsMac ? "Option" : "Alt";
    /// <summary>The key that picks rows and does the commands: Cmd on a Mac, Ctrl elsewhere.</summary>
    public static string CommandKeyName => IsMac ? "Cmd" : "Ctrl";

    /// <summary>Shows a folder in Finder or the desktop's file manager.</summary>
    public static void OpenFolder(string folder)
    {
        try { Process.Start(new ProcessStartInfo(IsMac ? "open" : "xdg-open", new[] { folder }) { UseShellExecute = false }); }
        catch (Exception) { }
    }

    /// <summary>The terminal font: the first of these that is installed. Menlo is on every Mac;
    /// DejaVu Sans Mono or Liberation Mono on nearly every Linux desktop.</summary>
    public const string MonoFont = "Menlo, Monaco, DejaVu Sans Mono, Liberation Mono, Noto Sans Mono, Ubuntu Mono, Courier New, monospace";

    /// <summary>The shell to use when $SHELL is not set or does not exist.</summary>
    public static string FallbackShell => IsMac ? "/bin/zsh" : "/bin/sh";
}
