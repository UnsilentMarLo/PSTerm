// PSTerm for macOS and Linux - ResultViews.cs
// What a plugin returned, drawn: a table that sorts by any column (the DataGridView of the Windows
// window) and the topology picture of the neighbour plugins (New-PSTermTopologyBitmap). Both are drawn
// by hand, like the terminal: only the rows in sight are drawn, so a table of thousands stays quick.

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Input.Platform;
using Avalonia.Media;
using Avalonia.Media.Imaging;
using PSTerm.Desktop.Chrome;
using PSTerm.Desktop.Sessions;

namespace PSTerm.Desktop.Dialogs;

/// <summary>A read-only table: click a heading to sort, click rows to pick them, Cmd+C copies them.</summary>
public sealed class TableView : Control
{
    private const double Pad = 8;
    private const double MaxColumn = 420;
    private ResultTable _table = new();
    private int[] _order = Array.Empty<int>();
    private double[] _widths = Array.Empty<double>();
    private readonly HashSet<int> _picked = new();
    private int _anchor = -1;
    private int _sortColumn = -1;
    private bool _descending;
    private readonly Typeface _font = new(FontFamily.Default);
    private readonly Typeface _bold = new(FontFamily.Default, FontStyle.Normal, FontWeight.SemiBold);
    private double _rowH = 24;

    public ScrollViewer Scroller { get; }

    public TableView()
    {
        Focusable = true;
        ClipToBounds = true;
        Scroller = new ScrollViewer
        {
            Content = this,
            HorizontalScrollBarVisibility = Avalonia.Controls.Primitives.ScrollBarVisibility.Auto,
            VerticalScrollBarVisibility = Avalonia.Controls.Primitives.ScrollBarVisibility.Auto,
        };
        Scroller.ScrollChanged += (_, _) => InvalidateVisual();
        Scroller.SizeChanged += (_, _) => InvalidateVisual();
    }

    public ResultTable Table
    {
        get => _table;
        set
        {
            _table = value;
            _picked.Clear();
            _anchor = -1;
            _sortColumn = -1;
            _descending = false;
            _order = Enumerable.Range(0, value.Rows.Count).ToArray();
            Measure();
            InvalidateMeasure();
            InvalidateVisual();
            Scroller.Offset = default;
        }
    }

    /// <summary>The rows in the order they are shown (for the tests).</summary>
    public IEnumerable<object?[]> ShownRows => _order.Select(i => _table.Rows[i]);

    private double FontSize => ChromeTheme.UiFontSize;

    private FormattedText Text(string s, Typeface tf, IBrush brush) => new(s, CultureInfo.CurrentCulture, FlowDirection.LeftToRight, tf, FontSize, brush);

    private void Measure()
    {
        _rowH = Math.Ceiling(Text("Mg", _font, Brushes.White).Height + 8);
        int n = _table.Columns.Count;
        _widths = new double[n];
        int sample = Math.Min(_table.Rows.Count, 300);
        for (int c = 0; c < n; c++)
        {
            double w = Text(_table.Columns[c], _bold, Brushes.White).Width + 14;
            for (int r = 0; r < sample; r++)
            {
                string s = ResultTable.Show(_table.Rows[r][c]);
                if (s.Length == 0) continue;
                w = Math.Max(w, Text(s.Length > 80 ? s[..80] : s, _font, Brushes.White).Width);
            }
            _widths[c] = Math.Min(MaxColumn, Math.Max(40, w + 2 * Pad));
        }
    }

    protected override Size MeasureOverride(Size availableSize)
        => new(Math.Max(_widths.Sum(), 1), _rowH * (_order.Length + 1));

    public override void Render(DrawingContext ctx)
    {
        var t = ChromeTheme.Current;
        double ox = Scroller.Offset.X, oy = Scroller.Offset.Y;
        double vw = Math.Max(Scroller.Viewport.Width, Bounds.Width), vh = Scroller.Viewport.Height > 0 ? Scroller.Viewport.Height : Bounds.Height;
        ctx.FillRectangle(new SolidColorBrush(t.Surface), new Rect(ox, oy, vw, vh));
        if (_table.Columns.Count == 0)
        {
            var empty = Text("Nothing to show yet.", _font, new SolidColorBrush(t.TextMuted));
            ctx.DrawText(empty, new Point(ox + 12, oy + 10));
            return;
        }

        var text = new SolidColorBrush(t.Text);
        var line = new Pen(new SolidColorBrush(t.Border), 1);
        int first = Math.Max(0, (int)Math.Floor(oy / _rowH));
        int last = Math.Min(_order.Length - 1, (int)Math.Ceiling((oy + vh) / _rowH));
        var alt = new SolidColorBrush(t.SurfaceAlt);
        var pick = new SolidColorBrush(t.Selection);
        for (int i = first; i <= last; i++)
        {
            int row = _order[i];
            double y = _rowH * (i + 1);
            var rect = new Rect(ox, y, vw, _rowH);
            if (_picked.Contains(row)) ctx.FillRectangle(pick, rect);
            else if (i % 2 == 1) ctx.FillRectangle(alt, rect);
            double x = 0;
            for (int c = 0; c < _table.Columns.Count; c++)
            {
                double w = _widths[c];
                if (x + w >= ox && x <= ox + vw)
                {
                    string s = ResultTable.Show(_table.Rows[row][c]);
                    if (s.Length > 0) Cell(ctx, s, _font, BrushFor(_table.Columns[c], s, text, t), new Rect(x, y, w, _rowH), _table.Numeric[c]);
                }
                x += w;
            }
            ctx.DrawLine(line, new Point(ox, y + _rowH - 0.5), new Point(ox + vw, y + _rowH - 0.5));
        }

        // The headings stay at the top while the rows scroll under them.
        var head = new Rect(ox, oy, vw, _rowH);
        ctx.FillRectangle(new SolidColorBrush(t.Field), head);
        double hx = 0;
        for (int c = 0; c < _table.Columns.Count; c++)
        {
            string name = _table.Columns[c] + (c == _sortColumn ? (_descending ? "  ▾" : "  ▴") : "");
            Cell(ctx, name, _bold, text, new Rect(hx, oy, _widths[c], _rowH), _table.Numeric[c]);
            hx += _widths[c];
            ctx.DrawLine(line, new Point(hx - 0.5, oy + 4), new Point(hx - 0.5, oy + _rowH - 4));
        }
        ctx.DrawLine(line, new Point(ox, oy + _rowH - 0.5), new Point(ox + vw, oy + _rowH - 0.5));
    }

    private void Cell(DrawingContext ctx, string s, Typeface tf, IBrush brush, Rect cell, bool right)
    {
        var ft = Text(s, tf, brush);
        ft.MaxTextWidth = Math.Max(1, cell.Width - 2 * Pad);
        ft.MaxLineCount = 1;
        ft.Trimming = TextTrimming.CharacterEllipsis;
        double x = right ? cell.Right - Pad - Math.Min(ft.Width, ft.MaxTextWidth) : cell.X + Pad;
        if (right) ft.TextAlignment = TextAlignment.Left;
        ctx.DrawText(ft, new Point(x, cell.Y + (cell.Height - ft.Height) / 2));
    }

    /// <summary>The words that mean trouble in colour, as the Windows plugin and rollout windows paint them.</summary>
    private static IBrush BrushFor(string column, string value, IBrush text, ChromeTheme t)
    {
        if (column is not ("Status" or "Problem" or "Problems" or "Notes" or "Warnings" or "State" or "Error")) return text;
        if (value is "ALARM" or "ATTENTION" or "Unexpected" or "Failed" or "TimedOut" or "refused" || column is "Problem" or "Problems" or "Error") return new SolidColorBrush(t.Danger);
        if (value is "WARNING" or "Cancelled" or "Canceled" or "Skipped" or "not sent" or "Did not happen" || column is "Notes" or "Warnings") return new SolidColorBrush(t.Warning);
        if (value is "OK" or "Expected" or "sent" or "present") return new SolidColorBrush(t.Success);
        return text;
    }

    /// <summary>The whole text of the cell at a point, if the cell is too narrow to show it; else null (as the Windows table).</summary>
    public string? CutOffText(Point p)
    {
        int i = (int)Math.Floor(p.Y / _rowH) - 1;
        if (p.Y < Scroller.Offset.Y + _rowH || i < 0 || i >= _order.Length) return null;
        double x = 0;
        for (int c = 0; c < _widths.Length; c++)
        {
            if (p.X >= x && p.X < x + _widths[c])
            {
                string s = ResultTable.Show(_table.Rows[_order[i]][c]);
                return s.Length > 0 && Text(s, _font, Brushes.White).Width > _widths[c] - 2 * Pad ? s : null;
            }
            x += _widths[c];
        }
        return null;
    }

    protected override void OnPointerMoved(PointerEventArgs e)
    {
        base.OnPointerMoved(e);
        string? tip = CutOffText(e.GetPosition(this));
        if (ToolTip.GetTip(this) as string == tip) return;
        ToolTip.SetIsOpen(this, false);
        ToolTip.SetTip(this, tip);
    }

    protected override void OnPointerExited(PointerEventArgs e)
    {
        base.OnPointerExited(e);
        ToolTip.SetTip(this, null);
    }

    protected override void OnPointerPressed(PointerPressedEventArgs e)
    {
        base.OnPointerPressed(e);
        Focus();
        ToolTip.SetIsOpen(this, false);
        var p = e.GetPosition(this);
        if (p.Y < Scroller.Offset.Y + _rowH)
        {
            double x = 0;
            for (int c = 0; c < _widths.Length; c++)
            {
                if (p.X >= x && p.X < x + _widths[c]) { SortBy(c); break; }
                x += _widths[c];
            }
            return;
        }
        int i = (int)Math.Floor(p.Y / _rowH) - 1;
        if (i < 0 || i >= _order.Length) return;
        var mods = e.KeyModifiers;
        bool toggle = mods.HasFlag(KeyModifiers.Meta) || mods.HasFlag(KeyModifiers.Control);
        if (mods.HasFlag(KeyModifiers.Shift) && _anchor >= 0)
        {
            if (!toggle) _picked.Clear();
            for (int k = Math.Min(_anchor, i); k <= Math.Max(_anchor, i); k++) _picked.Add(_order[k]);
        }
        else if (toggle)
        {
            if (!_picked.Remove(_order[i])) _picked.Add(_order[i]);
            _anchor = i;
        }
        else
        {
            _picked.Clear();
            _picked.Add(_order[i]);
            _anchor = i;
        }
        InvalidateVisual();
    }

    /// <summary>Sort by a column; the same column again turns the order round.</summary>
    public void SortBy(int column)
    {
        if (column < 0 || column >= _table.Columns.Count) return;
        _descending = column == _sortColumn && !_descending;
        _sortColumn = column;
        var rows = _table.Rows;
        var cmp = StringComparer.CurrentCultureIgnoreCase;
        int Compare(int a, int b)
        {
            object? x = rows[a][column], y = rows[b][column];
            int r;
            if (x == null || y == null) r = x == null ? (y == null ? 0 : 1) : -1;   // empty cells last
            else if (x is double dx && y is double dy) r = dx.CompareTo(dy);
            else r = cmp.Compare(x.ToString(), y.ToString());
            if (_descending && x != null && y != null) r = -r;
            return r != 0 ? r : a.CompareTo(b);
        }
        Array.Sort(_order, Compare);
        _anchor = -1;
        InvalidateVisual();
    }

    protected override async void OnKeyDown(KeyEventArgs e)
    {
        base.OnKeyDown(e);
        bool cmd = e.KeyModifiers.HasFlag(Platform.IsMac ? KeyModifiers.Meta : KeyModifiers.Control);
        if (cmd && e.Key == Key.C)
        {
            e.Handled = true;
            IClipboard? cb = TopLevel.GetTopLevel(this)?.Clipboard;
            if (cb != null) await cb.SetTextAsync(CopyText());
        }
        else if (cmd && e.Key == Key.A)
        {
            e.Handled = true;
            foreach (int r in _order) _picked.Add(r);
            InvalidateVisual();
        }
    }

    /// <summary>The picked rows (all when none are) as tab-separated lines with the headings, for a spreadsheet.</summary>
    public string CopyText()
    {
        var sb = new StringBuilder();
        sb.AppendLine(string.Join("\t", _table.Columns));
        foreach (int r in _order)
        {
            if (_picked.Count > 0 && !_picked.Contains(r)) continue;
            sb.AppendLine(string.Join("\t", _table.Rows[r].Select(v => ResultTable.Show(v).Replace('\t', ' ').Replace("\r", "").Replace('\n', ' '))));
        }
        return sb.ToString();
    }
}

/// <summary>The topology picture: devices as boxes, links as lines with the port names near each end.</summary>
public sealed class TopologyView : Control
{
    private TopologyPicture? _picture;

    /// <summary>Drawn on a white page with dark text, as in a saved file, instead of in the theme's colours.</summary>
    public bool Paper { get; init; }

    public TopologyPicture? Picture
    {
        get => _picture;
        set { _picture = value; InvalidateVisual(); }
    }

    public override void Render(DrawingContext ctx)
    {
        var t = ChromeTheme.Current;
        bool dark = !Paper && t.IsDark;
        var page = Paper ? Colors.White : t.Surface;
        ctx.FillRectangle(new SolidColorBrush(page), new Rect(Bounds.Size));
        var pic = _picture;
        if (pic == null || pic.Width <= 0 || pic.Height <= 0)
        {
            var none = new FormattedText("No links between the devices were found.", CultureInfo.CurrentCulture, FlowDirection.LeftToRight, new Typeface(FontFamily.Default), ChromeTheme.UiFontSize, new SolidColorBrush(t.TextMuted));
            ctx.DrawText(none, new Point(12, 10));
            return;
        }
        // As large as fits (a picture box set to Zoom), never more than one and a half times its size.
        double scale = Math.Min(1.5, Math.Min(Bounds.Width / pic.Width, Bounds.Height / pic.Height));
        double dx = (Bounds.Width - pic.Width * scale) / 2, dy = (Bounds.Height - pic.Height * scale) / 2;
        using var _ = ctx.PushTransform(Matrix.CreateScale(scale, scale) * Matrix.CreateTranslation(dx, dy));

        Color C(string hex) => Color.Parse(hex);
        var lineColour = C(dark ? "#8a96a8" : "#6b7a90");
        var textBrush = new SolidColorBrush(C(dark ? "#e4e7ee" : "#1a2330"));
        var mutedBrush = new SolidColorBrush(C(dark ? "#9aa3b2" : "#5a6678"));
        var pageBrush = new SolidColorBrush(page);
        var font = new Typeface(FontFamily.Default);
        var bold = new Typeface(FontFamily.Default, FontStyle.Normal, FontWeight.SemiBold);
        FormattedText Words(string s, Typeface tf, double size, IBrush b) => new(s, CultureInfo.CurrentCulture, FlowDirection.LeftToRight, tf, size, b);

        var pen = new Pen(new SolidColorBrush(lineColour), 2);
        foreach (var l in pic.Lines) ctx.DrawLine(pen, new Point(l.X1, l.Y1), new Point(l.X2, l.Y2));
        foreach (var label in pic.Labels)
        {
            var ft = Words(label.Text, font, 11, textBrush);
            var at = new Point(label.X - ft.Width / 2, label.Y - ft.Height / 2);
            ctx.FillRectangle(pageBrush, new Rect(at, new Size(ft.Width, ft.Height)));
            ctx.DrawText(ft, at);
        }
        foreach (var n in pic.Nodes)
        {
            var fill = new SolidColorBrush(C(n.Seed ? (dark ? "#26364f" : "#e8f0fc") : (dark ? "#2b2f3a" : "#f3f5f8")));
            var edge = new Pen(new SolidColorBrush(C(n.Seed ? "#2f6fd0" : "#8a96a8")), 2);
            ctx.DrawRectangle(fill, edge, new Rect(n.X, n.Y, n.W, n.H), 8, 8);
            var name = Words(n.Name, bold, 14, textBrush);
            name.MaxTextWidth = n.W - 12; name.MaxLineCount = 1; name.Trimming = TextTrimming.CharacterEllipsis;
            ctx.DrawText(name, new Point(n.X + (n.W - Math.Min(name.Width, n.W - 12)) / 2, n.Y + 19 - name.Height / 2));
            if (n.Sub.Length > 0)
            {
                var sub = Words(n.Sub, font, 11, mutedBrush);
                sub.MaxTextWidth = n.W - 12; sub.MaxLineCount = 1; sub.Trimming = TextTrimming.CharacterEllipsis;
                ctx.DrawText(sub, new Point(n.X + (n.W - Math.Min(sub.Width, n.W - 12)) / 2, n.Y + 38 - sub.Height / 2));
            }
        }
    }

    /// <summary>The picture as a PNG file on a white page, one and a half times its size (Save-PSTermTopologyPng).</summary>
    public static void SavePng(TopologyPicture picture, string path)
    {
        const double scale = 1.5;
        // No picture larger than a bitmap can reasonably be: the scale gives way before the size does.
        double s = Math.Min(scale, Math.Min(12000 / Math.Max(1, picture.Width), 12000 / Math.Max(1, picture.Height)));
        var view = new TopologyView { Paper = true, Picture = picture };
        var size = new Size(picture.Width * s, picture.Height * s);
        view.Measure(size);
        view.Arrange(new Rect(size));
        using var bmp = new RenderTargetBitmap(new PixelSize(Math.Max(1, (int)size.Width), Math.Max(1, (int)size.Height)));
        bmp.Render(view);
        bmp.Save(path, new PngBitmapEncoderOptions());
    }
}
