// PSTerm for macOS and Linux - Looks.cs
// The colour schemes of the terminal and keyword highlighting, as the Windows build has them
// (src/Ui/Theme.ps1: the schemes, New-PSTermTerminalPalette; src/Highlights.ps1: the presets and
// Profiles/highlights.json). What a connection or its folder picks is decided in FolderSettings.Look.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using PSTerm.Desktop.Profiles;
using PSTerm.Render;
using DColor = System.Drawing.Color;

namespace PSTerm.Desktop.Terminal;

public static class Looks
{
    /// <summary>Beside Dark and Light: which of the two the 16 colours come from, then background, text and cursor.</summary>
    private static readonly (string Name, string Base, string Back, string Fore, string Cursor)[] Schemes =
    {
        ("Dark", "Dark", "", "", ""),
        ("Light", "Light", "", "", ""),
        ("Black", "Dark", "#000000", "#E5E5E5", "#E5E5E5"),
        ("Green on black", "Dark", "#07100A", "#4AF272", "#4AF272"),
        ("Amber on black", "Dark", "#120D03", "#FFB52E", "#FFB52E"),
        ("Blue", "Dark", "#012456", "#EEEDF0", "#FFFFFF"),
        ("Solarized dark", "Dark", "#002B36", "#93A1A1", "#93A1A1"),
        ("Solarized light", "Light", "#FDF6E3", "#586E75", "#586E75"),
    };

    public static IReadOnlyList<string> SchemeNames => Schemes.Select(s => s.Name).ToList();

    /// <summary>Is it a colour as #RRGGBB or #RGB (the # may be left off)?</summary>
    public static bool IsColor(string? text) => Regex.IsMatch(text ?? "", @"^\s*#?([0-9A-Fa-f]{6}|[0-9A-Fa-f]{3})\s*$");

    /// <summary>A colour written one way (#RRGGBB), or "" for what is not one.</summary>
    public static string FormatColor(string? text)
    {
        if (!IsColor(text)) return "";
        string hex = text!.Trim().TrimStart('#').ToUpperInvariant();
        if (hex.Length == 3) hex = string.Concat(hex.Select(c => new string(c, 2)));
        return "#" + hex;
    }

    /// <summary>The scheme's 16 colours are the light ones.</summary>
    public static bool IsLight(string scheme) => Schemes.FirstOrDefault(s => s.Name == scheme).Base == "Light";

    /// <summary>The palette of a look. A look that picks no scheme takes the app's: Light in a light window.</summary>
    public static TerminalPalette Palette(TerminalLook look, bool appLight)
    {
        string name = look.Scheme.Length > 0 ? look.Scheme : appLight ? "Light" : "Dark";
        var scheme = Schemes.FirstOrDefault(s => s.Name == name);
        if (scheme.Name == null) scheme = Schemes[0];
        var palette = new TerminalPalette();
        if (scheme.Base == "Light") palette.LoadDefaultLight(); else palette.LoadDefaultDark();
        string back = IsColor(look.Background) ? FormatColor(look.Background) : scheme.Back;
        string fore = IsColor(look.Foreground) ? FormatColor(look.Foreground) : scheme.Fore;
        string caret = IsColor(look.Cursor) ? FormatColor(look.Cursor) : scheme.Cursor;
        if (back.Length > 0) { palette.Background = TerminalPalette.ColorFromHex(back); palette.CursorTextColor = palette.Background; }
        if (fore.Length > 0) palette.Foreground = TerminalPalette.ColorFromHex(fore);
        if (caret.Length > 0) palette.CursorColor = TerminalPalette.ColorFromHex(caret);
        return palette;
    }

    // ---- keyword highlighting (src/Highlights.ps1) ----

    private static (string Fore, string Back) Style(string name, bool dark) => name switch
    {
        "problem" => dark ? ("#ffffff", "#b3261e") : ("#ffffff", "#d32f2f"),
        "warning" => dark ? ("#000000", "#e8a33d") : ("#000000", "#ffb74d"),
        "bad" => (dark ? "#ff6b6b" : "#c62828", ""),
        "caution" => (dark ? "#ffb347" : "#a85a00", ""),
        "good" => (dark ? "#6bd68a" : "#1b7f3a", ""),
        "info" => (dark ? "#6bc7ff" : "#0b62a8", ""),
        _ => ("", ""),
    };

    /// <summary>The built-in rules for a family of devices (a driver name; "" is Cisco IOS).</summary>
    public static List<(string Pattern, string Style, bool IgnoreCase)> Preset(string driver)
    {
        string Before(params string[] names) => @"\b[1-9]\d* (" + string.Join("|", names) + @")\b";
        string After(params string[] names) => @"\b(" + string.Join("|", names) + @"): ?[1-9]\d*";
        if (driver.StartsWith("juniper", StringComparison.OrdinalIgnoreCase))
            return new()
            {
                (@"^(error|syntax error|unknown command)[^\r\n]*", "problem", true),
                (@"\b(Physical link is Down|Link is Down|down)\b", "bad", true),
                (After("Errors", "Framing errors", "Runts", "Giants", "Policed discards", "L3 incompletes", "L2 channel errors", "L2 mismatch timeouts", "FIFO errors", "Resource errors", "Collisions", "HS link CRC errors", "MTU errors", "CRC/Align errors", "Code violations", "Bit errors", "Errored blocks"), "problem", false),
                (After("Drops", "Bucket drops", "Aged packets", "Carrier transitions", "Input DA rejects", "Input SA rejects"), "warning", false),
                (@"\bHalf-duplex\b", "warning", true),
                (@"\b(Physical link is Up|Link is Up|up)\b", "good", true),
            };
        if (driver.StartsWith("vyos", StringComparison.OrdinalIgnoreCase))
            return new()
            {
                (@"^(Invalid command|Incomplete command|Configuration path)[^\r\n]*", "problem", true),
                (@"\bu/D\b|\bstate DOWN\b|\bNO-CARRIER\b", "bad", false),
                (@"\b(errors|dropped|overruns?|carrier|collisions?) [1-9]\d*", "warning", true),
                (@"\bu/u\b|\bstate UP\b", "good", false),
            };
        // Cisco IOS, IOS XE, NX-OS and ASA, and Arista EOS, which reads the same.
        return new()
        {
            (@"% (Invalid input|Incomplete command|Ambiguous command|Unknown command|Invalid command)[^\r\n]*", "problem", true),
            (@"%[A-Z0-9_]+-[0-3]-[A-Z0-9_]+", "problem", false),
            (@"%[A-Z0-9_]+-4-[A-Z0-9_]+", "warning", false),
            (@"\b(err-disabled|errdisabled|err-disable)\b", "problem", true),
            (Before("input errors?", "CRC(/FCS)?", "frame", "overrun", "underruns?", "runts", "giants", "output errors?", "collisions?", "late collisions?", "babbles?", "lost carrier", "no carrier", "alignment", "symbol", "abort", "short frame", "output buffer failures", "jabber"), "problem", true),
            (Before("ignored", "throttles", "interface resets", "deferred", "input discards?", "output discards?", "no buffer", "unknown protocol drops", "output buffers swapped out"), "warning", true),
            (@"\b(Total output drops|output drops): [1-9]\d*", "warning", true),
            (@"\bInput queue: \d+/\d+/([1-9]\d*/\d+|\d+/[1-9]\d*)", "warning", true),
            (@"\b(a-)?half(-duplex)?\b", "warning", true),
            (@"\b(notconnect|administratively down|down|disabled)\b", "bad", true),
            (@"\b(connected|line protocol is up|up)\b", "good", true),
        };
    }

    public static string HighlightFile => Path.Combine(DataPaths.ProfileFolder, "highlights.json");

    /// <summary>The user's own rules (Profiles/highlights.json), and why the file could not be read, if it could not.</summary>
    public static (List<JsonObject> Rules, string? Problem) ReadHighlightFile()
    {
        var list = new List<JsonObject>();
        if (!File.Exists(HighlightFile)) return (list, null);
        try
        {
            if (JsonNode.Parse(File.ReadAllText(HighlightFile)) is JsonArray arr)
                foreach (var n in arr)
                    if (n is JsonObject o && Profile.Str(o, "pattern").Length > 0) list.Add(o);
            return (list, null);
        }
        catch (Exception ex) { return (list, "highlights.json could not be read and is ignored: " + ex.Message); }
    }

    private static DColor Hex(string text) => Regex.IsMatch(text ?? "", "^#[0-9a-fA-F]{6}$") ? TerminalPalette.ColorFromHex(text!) : DColor.Empty;

    /// <summary>What the terminal paints for one tab: the user's rules, then the preset for the kind of device.</summary>
    public static List<HighlightRule> HighlightRules(bool dark, string driver)
    {
        var rules = new List<HighlightRule>();
        foreach (var spec in ReadHighlightFile().Rules)
        {
            var made = new HighlightRule { Pattern = Profile.Str(spec, "pattern") };
            var style = Style(Profile.Str(spec, "style").ToLowerInvariant(), dark);
            if (style.Fore.Length > 0) { made.Fore = Hex(style.Fore); if (style.Back.Length > 0) made.Back = Hex(style.Back); }
            if (Profile.Str(spec, "fore").Length > 0) made.Fore = Hex(Profile.Str(spec, "fore"));
            if (Profile.Str(spec, "back").Length > 0) made.Back = Hex(Profile.Str(spec, "back"));
            if (spec["ignoreCase"] != null) made.IgnoreCase = Profile.Bool(spec, "ignoreCase", true);
            if (made.Fore.IsEmpty && made.Back.IsEmpty) continue;
            rules.Add(made);
        }
        foreach (var (pattern, name, ignoreCase) in Preset(driver))
        {
            var style = Style(name, dark);
            rules.Add(new HighlightRule { Pattern = pattern, Fore = Hex(style.Fore), Back = style.Back.Length > 0 ? Hex(style.Back) : DColor.Empty, IgnoreCase = ignoreCase });
        }
        return rules;
    }
}
