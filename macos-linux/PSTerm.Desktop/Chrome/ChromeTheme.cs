// PSTerm for macOS and Linux - ChromeTheme.cs
// The colours of the window chrome, the same values as the Windows build (src/Ui/Theme.ps1,
// New-PSTermChromeTheme), and the sizes the Windows layout derives from its UI font.

using System.Collections.Generic;
using System;
using Avalonia;
using Avalonia.Media;
using Avalonia.Styling;

namespace PSTerm.Desktop.Chrome;

public sealed record ChromeTheme
{
    public bool IsDark { get; private init; }
    public Color Background { get; private init; }
    public Color Surface { get; private init; }
    public Color SurfaceAlt { get; private init; }
    public Color Field { get; private init; }
    public Color FieldHover { get; private init; }
    public Color Border { get; private init; }
    public Color BorderStrong { get; private init; }
    public Color Text { get; private init; }
    public Color TextMuted { get; private init; }
    public Color TextDisabled { get; private init; }
    public Color Accent { get; private init; }
    public Color AccentText { get; private init; }
    public Color Selection { get; private init; }
    public Color Success { get; private init; }
    public Color Warning { get; private init; }
    public Color Danger { get; private init; }
    /// <summary>The light on a background tab that has printed something.</summary>
    public Color Activity { get; private init; }

    /// <summary>The outline of a button, a drop-down, a field or a check box (Windows: ControlOutline). In a
    /// light theme Border is too faint to find a control by (about 1.3:1), so it is at least 3:1 there.</summary>
    public Color ControlOutline => IsDark ? Border : Outline(3.0);
    /// <summary>The same with the pointer over a field.</summary>
    public Color ControlOutlineHover => IsDark ? BorderStrong : Outline(4.5);

    /// <summary>BorderStrong, taken towards Text until it stands out from what it lies on
    /// (ThemedCheckBox.Outline on Windows: 133, 138, 147 in the light theme).</summary>
    private Color Outline(double needed)
    {
        Color line = BorderStrong;
        for (int step = 1; step <= 20; step++)
        {
            if (Contrast(line, Surface) >= needed && Contrast(line, Background) >= needed && Contrast(line, Field) >= needed) break;
            line = Blend(Text, BorderStrong, step / 20.0);
        }
        return line;
    }

    /// <summary>The WCAG contrast ratio of two colors, 1 to 21.</summary>
    public static double Contrast(Color a, Color b)
    {
        static double Linear(byte channel)
        {
            double v = channel / 255.0;
            return v <= 0.04045 ? v / 12.92 : Math.Pow((v + 0.055) / 1.055, 2.4);
        }
        static double Relative(Color c) => 0.2126 * Linear(c.R) + 0.7152 * Linear(c.G) + 0.0722 * Linear(c.B);
        double x = Relative(a), y = Relative(b);
        return (Math.Max(x, y) + 0.05) / (Math.Min(x, y) + 0.05);
    }

    public static readonly ChromeTheme Dark = new()
    {
        IsDark = true,
        Background = Color.FromRgb(24, 26, 32),
        Surface = Color.FromRgb(32, 35, 43),
        SurfaceAlt = Color.FromRgb(38, 42, 52),
        Field = Color.FromRgb(43, 47, 58),
        FieldHover = Color.FromRgb(52, 57, 70),
        Border = Color.FromRgb(58, 63, 76),
        BorderStrong = Color.FromRgb(92, 100, 118),
        Text = Color.FromRgb(228, 231, 238),
        TextMuted = Color.FromRgb(150, 158, 172),
        TextDisabled = Color.FromRgb(108, 114, 128),
        Accent = Color.FromRgb(96, 176, 255),
        AccentText = Color.FromRgb(14, 16, 20),
        Selection = Color.FromRgb(45, 78, 128),
        Success = Color.FromRgb(108, 223, 108),
        Warning = Color.FromRgb(243, 212, 96),
        Danger = Color.FromRgb(255, 99, 99),
        Activity = Color.FromRgb(255, 176, 32),
    };

    public static readonly ChromeTheme Light = new()
    {
        IsDark = false,
        Background = Color.FromRgb(243, 244, 247),
        Surface = Color.FromRgb(255, 255, 255),
        SurfaceAlt = Color.FromRgb(250, 250, 252),
        Field = Color.FromRgb(255, 255, 255),
        FieldHover = Color.FromRgb(240, 242, 246),
        Border = Color.FromRgb(214, 217, 223),
        BorderStrong = Color.FromRgb(160, 166, 176),
        Text = Color.FromRgb(26, 28, 32),
        TextMuted = Color.FromRgb(96, 102, 112),
        TextDisabled = Color.FromRgb(150, 156, 166),
        Accent = Color.FromRgb(0, 95, 184),
        AccentText = Colors.White,
        Selection = Color.FromRgb(205, 226, 252),
        Success = Color.FromRgb(16, 124, 16),
        Warning = Color.FromRgb(157, 93, 0),
        Danger = Color.FromRgb(196, 43, 28),
        Activity = Color.FromRgb(222, 128, 0),
    };

    /// <summary>The colours a tab can be marked with (Windows: $PSTermMarkColours).</summary>
    public static readonly (string Name, Color Colour)[] MarkColours =
    {
        ("Red", Color.FromRgb(232, 78, 78)),
        ("Orange", Color.FromRgb(240, 154, 56)),
        ("Yellow", Color.FromRgb(232, 202, 64)),
        ("Green", Color.FromRgb(86, 190, 104)),
        ("Blue", Color.FromRgb(74, 144, 236)),
        ("Purple", Color.FromRgb(164, 108, 222)),
        ("Grey", Color.FromRgb(142, 150, 164)),
    };

    /// <summary>A mark color's name as shown; the connection file keeps the name as it is above.</summary>
    public static string ColourLabel(string name) => name == "Grey" ? "Gray" : name;

    // ---- the user's own colours (Set-PSTermOwnColours) -------------------------

    /// <summary>
    /// A theme with the user's own Background, Surface, Text and Accent (as #RRGGBB, missing or empty for
    /// PSTerm's own), and the shades derived from them so text stays readable on fields, borders and selections.
    /// </summary>
    public static ChromeTheme Make(bool dark, IReadOnlyDictionary<string, string>? own)
    {
        var b = dark ? Dark : Light;
        Color? Own(string name) => own != null && own.TryGetValue(name, out var v) && PSTerm.Desktop.Terminal.Looks.IsColor(v)
            ? Color.Parse(PSTerm.Desktop.Terminal.Looks.FormatColor(v)) : null;
        Color? background = Own("Background"), surface = Own("Surface"), text = Own("Text"), accent = Own("Accent");
        if (background == null && surface == null && text == null && accent == null) return b;
        var t = new ChromeTheme
        {
            IsDark = dark,
            Background = background ?? b.Background,
            Surface = surface ?? b.Surface,
            SurfaceAlt = b.SurfaceAlt, Field = b.Field, FieldHover = b.FieldHover, Border = b.Border, BorderStrong = b.BorderStrong,
            Text = text ?? b.Text,
            TextMuted = b.TextMuted, TextDisabled = b.TextDisabled,
            Accent = accent ?? b.Accent,
            AccentText = b.AccentText, Selection = b.Selection,
            Success = b.Success, Warning = b.Warning, Danger = b.Danger, Activity = b.Activity,
        };
        if (surface != null || text != null)
        {
            Color tx = t.Text, sf = t.Surface;
            t = t with
            {
                SurfaceAlt = Blend(tx, sf, 0.03),
                Field = Blend(tx, sf, dark ? 0.06 : 0.0),
                FieldHover = Blend(tx, sf, 0.10),
                Border = Blend(tx, sf, 0.17),
                BorderStrong = Blend(tx, sf, 0.34),
                TextMuted = Blend(tx, sf, 0.66),
                TextDisabled = Blend(tx, sf, 0.46),
            };
        }
        return t with
        {
            Selection = Blend(t.Accent, t.Surface, dark ? 0.38 : 0.22),
            AccentText = Luminance(t.Accent) > 0.55 ? Color.FromRgb(14, 16, 20) : Colors.White,
        };
    }

    /// <summary>a weighted by w, b by 1 - w.</summary>
    public static Color Blend(Color a, Color b, double w)
        => Color.FromRgb((byte)Math.Round(a.R * w + b.R * (1 - w)), (byte)Math.Round(a.G * w + b.G * (1 - w)), (byte)Math.Round(a.B * w + b.B * (1 - w)));

    public static double Luminance(Color c) => (0.2126 * c.R + 0.7152 * c.G + 0.0722 * c.B) / 255.0;

    // ---- the one theme in use ------------------------------------------------

    public static ChromeTheme Current { get; private set; } = Dark;

    /// <summary>Raised after <see cref="Use"/> changed the theme: owner-drawn controls repaint.</summary>
    public static event Action? Changed;

    /// <summary>Make a theme the application's: the shared brushes the styles use, Avalonia's own
    /// light or dark variant (menus, dialogs), and every owner-drawn control.</summary>
    public static void Use(ChromeTheme theme)
    {
        Current = theme;
        var app = Application.Current;
        if (app != null)
        {
            app.RequestedThemeVariant = theme.IsDark ? ThemeVariant.Dark : ThemeVariant.Light;
            var r = app.Resources;
            r["PSTerm.Background"] = new SolidColorBrush(theme.Background);
            r["PSTerm.Surface"] = new SolidColorBrush(theme.Surface);
            r["PSTerm.SurfaceAlt"] = new SolidColorBrush(theme.SurfaceAlt);
            r["PSTerm.Field"] = new SolidColorBrush(theme.Field);
            r["PSTerm.FieldHover"] = new SolidColorBrush(theme.FieldHover);
            r["PSTerm.Border"] = new SolidColorBrush(theme.Border);
            r["PSTerm.BorderStrong"] = new SolidColorBrush(theme.BorderStrong);
            r["PSTerm.ControlOutline"] = new SolidColorBrush(theme.ControlOutline);
            r["PSTerm.ControlOutlineHover"] = new SolidColorBrush(theme.ControlOutlineHover);
            // Avalonia's own buttons, drop-downs, fields and check boxes: their faint outlines only in the light theme.
            foreach (var (keys, colour) in new[] { (OutlineKeys, theme.ControlOutline), (OutlineHoverKeys, theme.ControlOutlineHover) })
                foreach (string key in keys)
                    if (theme.IsDark) r.Remove(key);
                    else r[key] = new SolidColorBrush(colour);
            r["PSTerm.Text"] = new SolidColorBrush(theme.Text);
            r["PSTerm.TextMuted"] = new SolidColorBrush(theme.TextMuted);
            r["PSTerm.TextDisabled"] = new SolidColorBrush(theme.TextDisabled);
            r["PSTerm.Accent"] = new SolidColorBrush(theme.Accent);
            r["PSTerm.AccentText"] = new SolidColorBrush(theme.AccentText);
            r["PSTerm.Selection"] = new SolidColorBrush(theme.Selection);
            // Avalonia's own controls (menus, check boxes, the focus ring) take the same accent.
            r["SystemAccentColor"] = theme.Accent;
            r["SystemAccentColorDark1"] = theme.Accent;
            r["SystemAccentColorLight1"] = theme.Accent;
        }
        Changed?.Invoke();
    }

    private static readonly string[] OutlineKeys =
    {
        "ButtonBorderBrush", "ToggleButtonBorderBrush", "ComboBoxBorderBrush", "TextControlBorderBrush",
        "CheckBoxCheckBackgroundStrokeUnchecked", "RadioButtonOuterEllipseStroke",
    };

    private static readonly string[] OutlineHoverKeys =
    {
        "ButtonBorderBrushPointerOver", "ToggleButtonBorderBrushPointerOver", "ComboBoxBorderBrushPointerOver", "TextControlBorderBrushPointerOver",
        "CheckBoxCheckBackgroundStrokeUncheckedPointerOver", "RadioButtonOuterEllipseStrokePointerOver",
    };

    // ---- sizes ----------------------------------------------------------------
    // The Windows layout is derived from the UI font's line height (Segoe UI 9 pt: 15-16 px at 100 percent).
    // The same proportions here keep the window's density.

    public const double UiFontSize = 12.5;
    /// <summary>The UI font's line height.</summary>
    public const double Line = 16;
    /// <summary>One height for every control that sits in a row beside a button (Windows: Font.Height * 1.85).</summary>
    public const double RowHeight = 30;
}
