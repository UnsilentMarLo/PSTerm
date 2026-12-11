// PSTerm for macOS - BoxGlyphs.cs
// Box-drawing and block characters drawn to the cell rectangle, so the lines of an
// equipment menu join exactly at any font and size. The strokes come from the
// shared table (src/Core/Vt/BoxLines.cs); this is the Avalonia drawing of
// src/Core/Render/BoxDrawing.cs.

using System;
using Avalonia;
using Avalonia.Media;
using Avalonia.Media.Immutable;
using PSTerm.Vt;
using DColor = System.Drawing.Color;

namespace PSTerm.Desktop.Terminal;

internal static class BoxGlyphs
{
    /// <summary>Draws the character and returns true, or false to leave it to the font.</summary>
    public static bool Draw(DrawingContext ctx, char ch, Rect cell, IBrush brush, DColor fore, DColor back)
    {
        int c = ch;
        if (c >= 0x2580 && c <= 0x259F) return DrawBlock(ctx, c, cell, brush, fore);
        if (c < 0x2500 || c > 0x257F) return false;

        if (c >= 0x2504 && c <= 0x250B) return DrawDashed(ctx, c, cell, brush);
        if (c >= 0x256D && c <= 0x2570) return DrawRounded(ctx, c, cell, brush);
        if (c >= 0x2571 && c <= 0x2573) return DrawDiagonal(ctx, c, cell, brush);

        if (!BoxLines.TryGetArms(ch, out byte up, out byte right, out byte down, out byte left)) return false;

        double cx = Math.Round(cell.X + cell.Width / 2);
        double cy = Math.Round(cell.Y + cell.Height / 2);
        Arm(ctx, brush, cell, cx, cy, up, 0);
        Arm(ctx, brush, cell, cx, cy, down, 1);
        Arm(ctx, brush, cell, cx, cy, left, 2);
        Arm(ctx, brush, cell, cx, cy, right, 3);
        return true;
    }

    private static double Light(Rect cell) => Math.Max(1, Math.Round(cell.Height / 14.0));
    private static double Heavy(Rect cell) => Math.Max(2, Light(cell) * 2);

    private static void Arm(DrawingContext ctx, IBrush brush, Rect cell, double cx, double cy, byte weight, int dir)
    {
        if (weight == BoxLines.None) return;
        if (weight == BoxLines.Double)
        {
            double l = Light(cell);
            double gap = Math.Max(l + 1, Math.Round(cell.Width / 5.0));
            Stroke(ctx, brush, cell, cx - gap / 2, cy - gap / 2, l, dir);
            Stroke(ctx, brush, cell, cx + gap / 2, cy + gap / 2, l, dir);
            return;
        }
        Stroke(ctx, brush, cell, cx, cy, weight == BoxLines.Heavy ? Heavy(cell) : Light(cell), dir);
    }

    // Arms always run to the cell edge, which is what makes neighbouring cells join without a seam.
    private static void Stroke(DrawingContext ctx, IBrush brush, Rect cell, double cx, double cy, double t, int dir)
    {
        switch (dir)
        {
            case 0: ctx.FillRectangle(brush, new Rect(Math.Round(cx - t / 2), cell.Top, t, cy - cell.Top + t / 2)); break;
            case 1: ctx.FillRectangle(brush, new Rect(Math.Round(cx - t / 2), cy - t / 2, t, cell.Bottom - cy + t / 2)); break;
            case 2: ctx.FillRectangle(brush, new Rect(cell.Left, Math.Round(cy - t / 2), cx - cell.Left + t / 2, t)); break;
            default: ctx.FillRectangle(brush, new Rect(cx - t / 2, Math.Round(cy - t / 2), cell.Right - cx + t / 2, t)); break;
        }
    }

    private static bool DrawDashed(DrawingContext ctx, int c, Rect cell, IBrush brush)
    {
        bool horizontal = c <= 0x2507;
        bool heavy = c == 0x2505 || c == 0x2507 || c == 0x2509 || c == 0x250B;
        int dashes = (c == 0x2504 || c == 0x2505 || c == 0x2508 || c == 0x2509) ? 3 : 4;
        double t = heavy ? Heavy(cell) : Light(cell);
        if (horizontal)
        {
            double seg = cell.Width / (dashes * 2 - 1);
            double y = Math.Round(cell.Y + cell.Height / 2 - t / 2);
            for (int i = 0; i < dashes; i++) ctx.FillRectangle(brush, new Rect(cell.X + i * seg * 2, y, seg, t));
        }
        else
        {
            double seg = cell.Height / (dashes * 2 - 1);
            double x = Math.Round(cell.X + cell.Width / 2 - t / 2);
            for (int i = 0; i < dashes; i++) ctx.FillRectangle(brush, new Rect(x, cell.Y + i * seg * 2, t, seg));
        }
        return true;
    }

    private static bool DrawRounded(DrawingContext ctx, int c, Rect cell, IBrush brush)
    {
        double t = Light(cell);
        double cx = cell.X + cell.Width / 2, cy = cell.Y + cell.Height / 2;
        double r = Math.Min(cell.Width, cell.Height) / 2;
        var pen = new Pen(brush, t);
        var g = new StreamGeometry();
        using (var s = g.Open())
        {
            switch (c)
            {
                case 0x256D: // down and right
                    s.BeginFigure(new Point(cx, cell.Bottom), false);
                    s.LineTo(new Point(cx, cy + r));
                    s.ArcTo(new Point(cx + r, cy), new Size(r, r), 0, false, SweepDirection.Clockwise);
                    s.LineTo(new Point(cell.Right, cy));
                    break;
                case 0x256E: // down and left
                    s.BeginFigure(new Point(cx, cell.Bottom), false);
                    s.LineTo(new Point(cx, cy + r));
                    s.ArcTo(new Point(cx - r, cy), new Size(r, r), 0, false, SweepDirection.CounterClockwise);
                    s.LineTo(new Point(cell.Left, cy));
                    break;
                case 0x256F: // up and left
                    s.BeginFigure(new Point(cx, cell.Top), false);
                    s.LineTo(new Point(cx, cy - r));
                    s.ArcTo(new Point(cx - r, cy), new Size(r, r), 0, false, SweepDirection.Clockwise);
                    s.LineTo(new Point(cell.Left, cy));
                    break;
                default: // 0x2570 up and right
                    s.BeginFigure(new Point(cx, cell.Top), false);
                    s.LineTo(new Point(cx, cy - r));
                    s.ArcTo(new Point(cx + r, cy), new Size(r, r), 0, false, SweepDirection.CounterClockwise);
                    s.LineTo(new Point(cell.Right, cy));
                    break;
            }
            s.EndFigure(false);
        }
        ctx.DrawGeometry(null, pen, g);
        return true;
    }

    private static bool DrawDiagonal(DrawingContext ctx, int c, Rect cell, IBrush brush)
    {
        var pen = new Pen(brush, Light(cell));
        if (c == 0x2571 || c == 0x2573) ctx.DrawLine(pen, cell.BottomLeft, cell.TopRight);
        if (c == 0x2572 || c == 0x2573) ctx.DrawLine(pen, cell.TopLeft, cell.BottomRight);
        return true;
    }

    private static bool DrawBlock(DrawingContext ctx, int c, Rect cell, IBrush brush, DColor fore)
    {
        double l = cell.X, t = cell.Y, w = cell.Width, h = cell.Height;
        void Fill(double x, double y, double ww, double hh) => ctx.FillRectangle(brush, new Rect(x, y, ww, hh));

        if (c >= 0x2591 && c <= 0x2593)
        {
            // Shades as a see-through fill: even at any size, unlike a stipple.
            byte a = c == 0x2591 ? (byte)64 : c == 0x2592 ? (byte)128 : (byte)192;
            ctx.FillRectangle(new ImmutableSolidColorBrush(Avalonia.Media.Color.FromArgb(a, fore.R, fore.G, fore.B)), cell);
            return true;
        }
        if (c == 0x2580) { Fill(l, t, w, Math.Round(h / 2)); return true; }
        if (c >= 0x2581 && c <= 0x2588) { double hh = Math.Round(h * (c - 0x2580) / 8.0); Fill(l, cell.Bottom - hh, w, hh); return true; }
        if (c >= 0x2589 && c <= 0x258F) { Fill(l, t, Math.Round(w * (8 - (c - 0x2588)) / 8.0), h); return true; }
        if (c == 0x2590) { double half = Math.Round(w / 2); Fill(cell.Right - half, t, half, h); return true; }
        if (c == 0x2594) { Fill(l, t, w, Math.Max(1, Math.Round(h / 8))); return true; }
        if (c == 0x2595) { double e = Math.Max(1, Math.Round(w / 8)); Fill(cell.Right - e, t, e, h); return true; }

        double hw = w / 2, hh2 = h / 2;
        bool ul = false, ur = false, ll = false, lr = false;
        switch (c)
        {
            case 0x2596: ll = true; break;
            case 0x2597: lr = true; break;
            case 0x2598: ul = true; break;
            case 0x2599: ul = ll = lr = true; break;
            case 0x259A: ul = lr = true; break;
            case 0x259B: ul = ur = ll = true; break;
            case 0x259C: ul = ur = lr = true; break;
            case 0x259D: ur = true; break;
            case 0x259E: ur = ll = true; break;
            case 0x259F: ur = ll = lr = true; break;
            default: return false;
        }
        if (ul) Fill(l, t, hw, hh2);
        if (ur) Fill(l + hw, t, w - hw, hh2);
        if (ll) Fill(l, t + hh2, hw, h - hh2);
        if (lr) Fill(l + hw, t + hh2, w - hw, h - hh2);
        return true;
    }
}
