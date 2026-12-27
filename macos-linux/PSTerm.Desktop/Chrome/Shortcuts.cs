// PSTerm for macOS and Linux - Shortcuts.cs
// The commands that can be put on keys (src/Settings.ps1, Get-PSTermKeyActions) with this build's own
// defaults, and keys written as text the way Settings shows them: "Cmd+Shift+P", "Ctrl+Alt+]", "F5".

using System;
using System.Collections.Generic;
using System.Linq;
using Avalonia.Input;

namespace PSTerm.Desktop.Chrome;

public sealed record KeyAction(string Id, string Label, Key Key, KeyModifiers Mods, KeyGesture? Linux = null)
{
    /// <summary>The keys the command has when Settings gives it none of its own (null: none).</summary>
    public KeyGesture? Default => Key == Key.None ? null : !Platform.IsMac && Linux != null ? Linux : Platform.Shortcut(Key, Mods);
}

public static class Shortcuts
{
    private const KeyModifiers Cmd = KeyModifiers.Meta;

    /// <summary>The commands, in the order Settings lists them.</summary>
    public static readonly IReadOnlyList<KeyAction> Actions = new[]
    {
        new KeyAction("palette", "Command palette", Key.P, Cmd | KeyModifiers.Shift, new KeyGesture(Key.P, KeyModifiers.Control | KeyModifiers.Shift)),
        new KeyAction("quickconnect", "Go to the Connect to box", Key.L, Cmd),
        new KeyAction("newconnection", "New connection", Key.N, Cmd),
        new KeyAction("localshell", "New local shell", Key.T, Cmd),
        new KeyAction("duplicate", "Duplicate the tab", Key.D, Cmd),
        new KeyAction("edit", "Edit connection", Key.E, Cmd),
        new KeyAction("reconnect", "Reconnect", Key.R, Cmd),
        new KeyAction("disconnect", "Disconnect", Key.D, Cmd | KeyModifiers.Shift),
        new KeyAction("closetab", "Close the tab", Key.W, Cmd),
        new KeyAction("nexttab", "Next tab", Key.OemCloseBrackets, Cmd | KeyModifiers.Shift, new KeyGesture(Key.PageDown, KeyModifiers.Control)),
        new KeyAction("prevtab", "Previous tab", Key.OemOpenBrackets, Cmd | KeyModifiers.Shift, new KeyGesture(Key.PageUp, KeyModifiers.Control)),
        new KeyAction("find", "Find", Key.F, Cmd),
        new KeyAction("findconnection", "Find a connection", Key.F, Cmd | KeyModifiers.Shift),
        new KeyAction("clearscrollback", "Clear the scrollback", Key.K, Cmd),
        new KeyAction("break", "Send break", Key.B, Cmd | KeyModifiers.Shift),
        new KeyAction("broadcast", "Broadcast", Key.None, KeyModifiers.None),
        new KeyAction("plugins", "Plugins", Key.None, KeyModifiers.None),
        new KeyAction("rollout", "Rollout", Key.None, KeyModifiers.None),
        new KeyAction("comparebackups", "Compare backups", Key.None, KeyModifiers.None),
        new KeyAction("snippets", "Snippets menu", Key.None, KeyModifiers.None),
        new KeyAction("sidebar", "Show or hide the connection list", Key.S, Cmd | KeyModifiers.Control),
        new KeyAction("layoutsingle", "Layout: one tab", Key.None, KeyModifiers.None),
        new KeyAction("layoutcolumns", "Layout: two side by side", Key.None, KeyModifiers.None),
        new KeyAction("layoutrows", "Layout: two, one above the other", Key.None, KeyModifiers.None),
        new KeyAction("layoutgrid", "Layout: four", Key.None, KeyModifiers.None),
        new KeyAction("nextpane", "Next pane", Key.OemCloseBrackets, Cmd, new KeyGesture(Key.OemCloseBrackets, KeyModifiers.Control | KeyModifiers.Alt)),
        new KeyAction("prevpane", "Previous pane", Key.OemOpenBrackets, Cmd, new KeyGesture(Key.OemOpenBrackets, KeyModifiers.Control | KeyModifiers.Alt)),
        new KeyAction("splitright", "Split pane to the right", Key.None, KeyModifiers.None),
        new KeyAction("splitdown", "Split pane down", Key.None, KeyModifiers.None),
        new KeyAction("closepane", "Close pane", Key.None, KeyModifiers.None),
        new KeyAction("paneleft", "Go to the pane on the left", Key.None, KeyModifiers.None),
        new KeyAction("paneright", "Go to the pane on the right", Key.None, KeyModifiers.None),
        new KeyAction("paneup", "Go to the pane above", Key.None, KeyModifiers.None),
        new KeyAction("panedown", "Go to the pane below", Key.None, KeyModifiers.None),
        new KeyAction("settings", "Settings", Key.OemComma, Cmd, new KeyGesture(Key.OemComma, KeyModifiers.Control | KeyModifiers.Shift)),
    };

    public static KeyAction? Action(string id) => Actions.FirstOrDefault(a => a.Id == id);

    /// <summary>The keys of a command: the ones chosen in Settings, else its own.</summary>
    public static KeyGesture? For(string id, IReadOnlyDictionary<string, string>? chosen)
    {
        if (chosen != null && chosen.TryGetValue(id, out var text)) return Parse(text);
        return Action(id)?.Default;
    }

    // ---- keys as text ---------------------------------------------------------------

    private static readonly (Key Key, string Text)[] Names =
    {
        (Key.OemComma, ","), (Key.OemPeriod, "."), (Key.OemOpenBrackets, "["), (Key.OemCloseBrackets, "]"),
        (Key.OemMinus, "-"), (Key.OemPlus, "Plus"), (Key.OemSemicolon, ";"), (Key.OemQuotes, "'"),
        (Key.OemQuestion, "/"), (Key.OemPipe, "\\"), (Key.OemTilde, "`"), (Key.Back, "Backspace"),
        (Key.Return, "Enter"), (Key.Escape, "Esc"), (Key.Prior, "PageUp"), (Key.Next, "PageDown"),
    };

    private static string KeyName(Key key)
    {
        if (key >= Key.D0 && key <= Key.D9) return ((int)(key - Key.D0)).ToString();
        foreach (var (k, text) in Names) if (k == key) return text;
        return key.ToString();
    }

    private static bool IsModifier(Key key) => key is Key.LeftCtrl or Key.RightCtrl or Key.LeftShift or Key.RightShift
        or Key.LeftAlt or Key.RightAlt or Key.LWin or Key.RWin or Key.System or Key.None;

    /// <summary>"Cmd+Shift+P"; "" for a modifier alone.</summary>
    public static string Format(Key key, KeyModifiers mods)
    {
        if (IsModifier(key)) return "";
        var parts = new List<string>();
        if (mods.HasFlag(KeyModifiers.Meta)) parts.Add(Platform.IsMac ? "Cmd" : "Super");
        if (mods.HasFlag(KeyModifiers.Control)) parts.Add("Ctrl");
        if (mods.HasFlag(KeyModifiers.Alt)) parts.Add(Platform.IsMac ? "Option" : "Alt");
        if (mods.HasFlag(KeyModifiers.Shift)) parts.Add("Shift");
        parts.Add(KeyName(key));
        return string.Join("+", parts);
    }

    public static string Format(KeyGesture? gesture) => gesture == null ? "" : Format(gesture.Key, gesture.KeyModifiers);

    /// <summary>The keys as a tooltip writes them: with the Mac's symbols there, "Ctrl+Shift+R" elsewhere.</summary>
    public static string Label(KeyGesture gesture)
    {
        if (!Platform.IsMac) return Format(gesture);
        var m = gesture.KeyModifiers;
        return (m.HasFlag(KeyModifiers.Control) ? "⌃" : "") + (m.HasFlag(KeyModifiers.Alt) ? "⌥" : "")
            + (m.HasFlag(KeyModifiers.Shift) ? "⇧" : "") + (m.HasFlag(KeyModifiers.Meta) ? "⌘" : "") + Format(gesture.Key, KeyModifiers.None);
    }

    /// <summary>The keys a text names, or null when it names none (or is empty).</summary>
    public static KeyGesture? Parse(string? text)
    {
        if (string.IsNullOrWhiteSpace(text)) return null;
        string t = text.Trim();
        // The last part is the key; "+" itself is written Plus.
        var parts = t.Split('+').Select(p => p.Trim()).ToList();
        if (parts.Count == 0 || parts.Any(p => p.Length == 0)) return null;
        var mods = KeyModifiers.None;
        foreach (var part in parts.Take(parts.Count - 1))
        {
            switch (part.ToLowerInvariant())
            {
                case "cmd": case "command": case "meta": case "super": case "win": mods |= KeyModifiers.Meta; break;
                case "ctrl": case "control": mods |= KeyModifiers.Control; break;
                case "alt": case "option": case "opt": mods |= KeyModifiers.Alt; break;
                case "shift": mods |= KeyModifiers.Shift; break;
                default: return null;
            }
        }
        string last = parts[^1];
        Key key;
        if (last.Length == 1 && char.IsDigit(last[0])) key = Key.D0 + (last[0] - '0');
        else if (Names.FirstOrDefault(n => string.Equals(n.Text, last, StringComparison.OrdinalIgnoreCase)) is { Text: not null } named) key = named.Key;
        else if (!Enum.TryParse(last, true, out key) || int.TryParse(last, out _)) return null;
        if (IsModifier(key)) return null;
        return new KeyGesture(key, mods);
    }

    /// <summary>
    /// Why keys cannot be used for a command, or null when they can. A plain letter, or Ctrl with a letter,
    /// belongs to the device in the terminal (Ctrl+C, Ctrl+Z, ...); F1 to F24 may stand alone.
    /// </summary>
    public static string? Problem(KeyGesture gesture)
    {
        var m = gesture.KeyModifiers;
        bool function = gesture.Key >= Key.F1 && gesture.Key <= Key.F24;
        if (Platform.IsMac && m.HasFlag(KeyModifiers.Meta) && !m.HasFlag(KeyModifiers.Shift) && gesture.Key is Key.Q or Key.H or Key.M)
            return "the system keeps " + Format(gesture) + " for itself";
        if (function) return null;
        if (m.HasFlag(KeyModifiers.Meta)) return null;
        if (m.HasFlag(KeyModifiers.Alt) && m.HasFlag(KeyModifiers.Control)) return null;
        if (m.HasFlag(KeyModifiers.Control) && m.HasFlag(KeyModifiers.Shift)) return null;
        if (m.HasFlag(KeyModifiers.Control) && gesture.Key is Key.PageUp or Key.PageDown or Key.Tab) return null;
        return "it is typed into the terminal and belongs to the device: add " + (Platform.IsMac ? "Cmd" : "Ctrl+Shift") + ", or use F1 to F12";
    }
}
