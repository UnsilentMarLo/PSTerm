// PSTerm for macOS and Linux - Icons.cs
// The toolbar and list icons. The Windows build takes them from the icon font Windows ships
// (Segoe Fluent Icons / MDL2 Assets), which the Mac and Linux do not have; these are line
// drawings in the same thin, single-colour style, drawn on a 24-unit grid and scaled.

using System;
using System.Collections.Generic;
using Avalonia;
using Avalonia.Media;

namespace PSTerm.Desktop.Chrome;

public static class Icons
{
    private sealed record Icon(Geometry? Stroke, Geometry? Fill);

    private static readonly Dictionary<string, Icon> _icons = new(StringComparer.Ordinal);

    private static void Add(string name, string? stroke, string? fill = null)
        => _icons[name] = new Icon(stroke == null ? null : Geometry.Parse(stroke), fill == null ? null : Geometry.Parse(fill));

    static Icons()
    {
        Add("new", "M12 4 V20 M4 12 H20");
        Add("reconnect", "M19 12 A7 7 0 1 1 16.95 7.05 M17.5 3 V7.5 H13");
        Add("duplicate", "M8.5 8.5 H19.5 V19.5 H8.5 Z M5 15.5 V4.5 H15.5");
        Add("close", "M6 6 L18 18 M18 6 L6 18");
        Add("paste", "M8.5 5 H5.5 V21 H18.5 V5 H15.5 M9 3 H15 V7 H9 Z");
        Add("select", "M4 4 H20 V20 H4 Z M8 12.5 L11 15.5 L16.5 8.5");
        Add("selectall", "M4 8 V4 H8 M16 4 H20 V8 M20 16 V20 H16 M8 20 H4 V16 M8.5 8.5 H15.5 V15.5 H8.5 Z");
        Add("find", "M4 10.5 A6.5 6.5 0 1 0 17 10.5 A6.5 6.5 0 1 0 4 10.5 M15.2 15.2 L20.5 20.5");
        Add("clear", "M3 20.5 H21 M6.5 16.5 L15 8 L19.5 12.5 L13.5 18.5 H8.5 Z M10.5 12 L15 16.5");
        Add("reset", "M5 12 A7 7 0 1 0 7.05 7.05 M6.5 3 V7.5 H11");
        Add("transfer", "M8 20 V4 M4 8 L8 4 L12 8 M16 4 V20 M12 16 L16 20 L20 16");
        Add("break", "M13.5 3 L5.5 13.5 H11.5 L10.5 21 L18.5 10.5 H12.5 Z");
        Add("creds", "M3 12 A4 4 0 1 0 11 12 A4 4 0 1 0 3 12 M11 12 H21 M17.5 12 V15.5 M20.5 12 V14.5");
        Add("broadcast", "M8.5 8.5 A5 5 0 0 0 8.5 15.5 M15.5 8.5 A5 5 0 0 1 15.5 15.5 M5.6 5.6 A9 9 0 0 0 5.6 18.4 M18.4 5.6 A9 9 0 0 1 18.4 18.4",
            "M10.5 12 A1.5 1.5 0 1 0 13.5 12 A1.5 1.5 0 1 0 10.5 12 Z");
        Add("snippets", "M8 7 L3 12 L8 17 M16 7 L21 12 L16 17 M13.5 5 L10.5 19");
        Add("plugins", "M4 8 H9 A2.5 2.5 0 1 1 14 8 H18 V12 A2.5 2.5 0 1 1 18 17 V20.5 H4 Z");
        Add("rollout", "M12 3 L21 8 L12 13 L3 8 Z M3 12 L12 17 L21 12 M3 16 L12 21 L21 16");
        Add("import", "M12 3 V14 M7.5 9.5 L12 14 L16.5 9.5 M4 15 V20 H20 V15");
        Add("export", "M12 14 V3 M7.5 7.5 L12 3 L16.5 7.5 M4 15 V20 H20 V15");
        Add("sidebar", "M3.5 5 H20.5 V19 H3.5 Z M9 5 V19");
        Add("layout", "M3.5 5 H20.5 V19 H3.5 Z M12 5 V19 M3.5 12 H20.5");
        Add("theme", "M4 12 A8 8 0 1 0 20 12 A8 8 0 1 0 4 12", "M12 4 A8 8 0 0 1 12 20 Z");
        Add("more", null, "M4 12 A1.6 1.6 0 1 0 7.2 12 A1.6 1.6 0 1 0 4 12 Z M10.4 12 A1.6 1.6 0 1 0 13.6 12 A1.6 1.6 0 1 0 10.4 12 Z M16.8 12 A1.6 1.6 0 1 0 20 12 A1.6 1.6 0 1 0 16.8 12 Z");
        Add("pin", "M9 4 H15 M10 4 V10 L7 14 H17 L14 10 V4 M12 14 V20.5");
        Add("pinned", "M12 14 V20.5", "M9 3.5 H15 V5 H14 V10 L17.5 14.5 H6.5 L10 10 V5 H9 Z");
        Add("port", "M7 4 V9 M12 4 V9 M17 4 V9 M5 9 H19 V13 A7 7 0 0 1 5 13 Z M12 20 V21");
        Add("chevron-down", "M7 10 L12 15 L17 10");
        Add("chevron-left", "M14.5 6.5 L9 12 L14.5 17.5");
        Add("chevron-right", "M9.5 6.5 L15 12 L9.5 17.5");
    }

    public static bool Has(string name) => _icons.ContainsKey(name);

    /// <summary>Draw an icon centred in a rectangle, <paramref name="size"/> units across.</summary>
    public static void Draw(DrawingContext ctx, string name, Rect bounds, Color colour, double size, double strokeWidth = 1.6)
    {
        if (!_icons.TryGetValue(name, out Icon? icon)) return;
        double scale = size / 24.0;
        double x = bounds.X + (bounds.Width - size) / 2;
        double y = bounds.Y + (bounds.Height - size) / 2;
        var transform = Matrix.CreateScale(scale, scale) * Matrix.CreateTranslation(Math.Round(x), Math.Round(y));
        using (ctx.PushTransform(transform))
        {
            var brush = new SolidColorBrush(colour);
            if (icon.Fill != null) ctx.DrawGeometry(brush, null, icon.Fill);
            if (icon.Stroke != null)
            {
                // The stroke keeps its width in screen pixels whatever the icon's size.
                var pen = new Pen(brush, strokeWidth / scale, lineCap: PenLineCap.Round, lineJoin: PenLineJoin.Round);
                ctx.DrawGeometry(null, pen, icon.Stroke);
            }
        }
    }
}
