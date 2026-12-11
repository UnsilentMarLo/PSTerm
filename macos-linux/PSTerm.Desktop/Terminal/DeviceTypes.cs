// PSTerm for macOS and Linux - DeviceTypes.cs
// The kinds of device a connection can be set up for (src/Device.ps1, Get-PSTermDriverList): the driver
// files of the Windows build, built in, and any in a Drivers folder in the PSTerm folder. The device type
// picks the highlight rules (Looks.Preset) and is kept for plugins and rollouts.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using PSTerm.Desktop.Profiles;

namespace PSTerm.Desktop.Terminal;

public sealed record DeviceType(string Name, string Description);

public static class DeviceTypes
{
    /// <summary>What a connection that names no device type is: Cisco IOS and IOS XE.</summary>
    public const string Default = "cisco-ios";

    private static List<DeviceType>? _builtIn;

    /// <summary>Every device type, the built-in ones first; one of the user's own with the same name wins.</summary>
    public static List<DeviceType> All()
    {
        var found = new Dictionary<string, DeviceType>(StringComparer.OrdinalIgnoreCase);
        string own = Path.Combine(DataPaths.Root, "Drivers");
        try
        {
            if (Directory.Exists(own))
                foreach (var file in Directory.GetFiles(own, "*.json").OrderBy(f => f, StringComparer.OrdinalIgnoreCase))
                {
                    string name = Path.GetFileNameWithoutExtension(file);
                    if (!ValidName(name) || found.ContainsKey(name)) continue;
                    string text = "";
                    try { text = File.ReadAllText(file); } catch (Exception) { }
                    found[name] = new DeviceType(name, Describe(text, name));
                }
        }
        catch (Exception) { }
        foreach (var d in BuiltIn())
            if (!found.ContainsKey(d.Name)) found[d.Name] = d;
        // Cisco IOS first, as the default; the rest by name.
        return found.Values.OrderBy(d => d.Name == Default ? 0 : 1).ThenBy(d => d.Description, StringComparer.OrdinalIgnoreCase).ToList();
    }

    private static List<DeviceType> BuiltIn()
    {
        if (_builtIn != null) return _builtIn;
        var list = new List<DeviceType>();
        var asm = Assembly.GetExecutingAssembly();
        foreach (var resource in asm.GetManifestResourceNames().Where(n => n.StartsWith("Drivers.") && n.EndsWith(".json")))
        {
            string name = resource.Substring(8, resource.Length - 13);
            using var stream = asm.GetManifestResourceStream(resource);
            if (stream == null) continue;
            using var reader = new StreamReader(stream);
            list.Add(new DeviceType(name, Describe(reader.ReadToEnd(), name)));
        }
        return _builtIn = list;
    }

    private static string Describe(string json, string name)
    {
        try
        {
            if (JsonNode.Parse(json) is JsonObject o && Profile.Str(o, "description") is { Length: > 0 } d) return d;
        }
        catch (Exception) { }
        return name;
    }

    public static bool ValidName(string name) => Regex.IsMatch(name, "^[A-Za-z0-9_-]+$");

    /// <summary>The device type a connection is set up for; the default for one that names none.</summary>
    public static string Of(JsonObject? profile)
    {
        string name = profile == null ? "" : Profile.Str(profile, "devicePreset");
        return ValidName(name) ? name : Default;
    }

    /// <summary>The text shown for a device type in the editor.</summary>
    public static string Label(string name) =>
        All().FirstOrDefault(d => string.Equals(d.Name, name, StringComparison.OrdinalIgnoreCase))?.Description ?? name;
}

/// <summary>A connection's own font and size (terminal.fontFamily, terminal.fontSize, in points as on Windows).</summary>
public static class TerminalFonts
{
    /// <summary>The Windows build's defaults: a connection that has them has not picked its own.</summary>
    public const string WindowsFamily = "Consolas";
    public const double WindowsSize = 10.5;

    private static HashSet<string>? _installed;
    private static List<string>? _monospace;

    private static HashSet<string> Installed()
    {
        if (_installed != null) return _installed;
        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        try { foreach (var f in Avalonia.Media.FontManager.Current.SystemFonts) set.Add(f.Name); } catch (Exception) { }
        return _installed = set;
    }

    public static bool IsInstalled(string family) => Installed().Contains(family);

    /// <summary>The font a tab uses when its connection picks none: the first of Platform.MonoFont this computer has.</summary>
    public static string DefaultName() =>
        Platform.MonoFont.Split(',').Select(f => f.Trim()).FirstOrDefault(f => IsInstalled(f)) ?? "monospace";

    /// <summary>The fixed-width fonts on this computer, for the editor.</summary>
    public static List<string> Monospace()
    {
        if (_monospace != null) return _monospace;
        var list = new List<string>();
        foreach (string name in Installed().OrderBy(n => n, StringComparer.OrdinalIgnoreCase))
        {
            if (name.StartsWith('.')) continue;
            try
            {
                var tf = new Avalonia.Media.Typeface(name);
                double W(string s) => new Avalonia.Media.FormattedText(s, System.Globalization.CultureInfo.InvariantCulture,
                    Avalonia.Media.FlowDirection.LeftToRight, tf, 20, null).WidthIncludingTrailingWhitespace;
                double narrow = W("iiiiiiiiii"), wide = W("MMMMMMMMMM");
                if (narrow > 0 && Math.Abs(narrow - wide) < 0.5) list.Add(name);
            }
            catch (Exception) { }
        }
        return _monospace = list;
    }

    /// <summary>The family a connection picked, when it picked one this computer has; otherwise "".</summary>
    public static string Family(JsonObject? terminal)
    {
        string family = terminal == null ? "" : Profile.Str(terminal, "fontFamily").Trim();
        if (family.Length == 0 || string.Equals(family, WindowsFamily, StringComparison.OrdinalIgnoreCase)) return "";
        return IsInstalled(family) ? family : "";
    }

    /// <summary>The size a connection picked, in points; 0 when it has the default.</summary>
    public static double Points(JsonObject? terminal)
    {
        if (terminal?["fontSize"] is not JsonValue v) return 0;
        // A number (12, 10.5) or, from some writers, the same as text.
        double size = double.TryParse(v.ToString(), System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out var parsed) ? parsed : 0;
        if (size < 4 || size > 72 || Math.Abs(size - WindowsSize) < 0.01) return 0;
        return size;
    }

    /// <summary>Points (as Windows measures them) as the size this build draws with: 10.5 points are 14.</summary>
    public static double ToScreen(double points) => Math.Round(points * 96 / 72 * 2) / 2;
}
