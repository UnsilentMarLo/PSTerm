// PSTerm for macOS and Linux - PaneHost.cs
// Shows one, two or four terminals at once: side by side, one above the other, or in four quarters
// (src/Core/Render/PaneHost.cs on Windows).
//
// The terminals stay children of this panel the whole time; the ones not in a pane are hidden, so
// they keep receiving output exactly as a background tab always did. With more than one pane each has
// a title bar, the active one is marked like the selected tab, and the gaps between panes can be
// dragged (a double click puts a gap back in the middle). Like on Windows, the gaps start in the middle
// at every start: where they were dragged to is not remembered.

using System;
using System.Globalization;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Interactivity;
using Avalonia.Media;

namespace PSTerm.Desktop.Chrome;

public enum PaneLayout { Single, Columns, Rows, Grid }

public sealed class PaneHost : Panel
{
    private PaneLayout _layout = PaneLayout.Single;
    private Control?[] _panes = new Control?[1];
    private StripItem?[] _items = new StripItem?[1];
    private int _active;
    private double _splitX = 0.5, _splitY = 0.5;
    // 1: dragging the upright gap, 2: the level one.
    private int _drag;
    private int _hoverHeader = -1;

    /// <summary>The tab strip whose items show which tabs are on screen.</summary>
    public TabStripControl? Strip;

    public string EmptyText = "No tab here. Click here, then a tab above, to show that tab in this pane.";

    /// <summary>A left click anywhere in a pane (its title bar, an empty pane, or into its terminal).</summary>
    public event Action<int>? PaneClicked;
    /// <summary>A right click on a pane's title bar or on an empty pane, with the point in this panel's coordinates.</summary>
    public event Action<int, Point>? PaneMenuRequested;

    /// <summary>Draws the title bars and empty panes behind the terminals (a Panel cannot draw itself).</summary>
    private sealed class Backdrop : Control
    {
        private readonly PaneHost _owner;
        public Backdrop(PaneHost owner) { _owner = owner; IsHitTestVisible = false; }
        public override void Render(DrawingContext ctx) => _owner.Draw(ctx);
    }

    private readonly Backdrop _backdrop;

    /// <summary>Redraw the title bars (the tab strip calls this when a title or state changes).</summary>
    public void Redraw() => _backdrop.InvalidateVisual();

    public PaneHost()
    {
        _backdrop = new Backdrop(this);
        Children.Add(_backdrop);
        // Hit testing needs a background; the backdrop draws the real one.
        Background = Brushes.Transparent;
        ClipToBounds = true;
        ChromeTheme.Changed += Redraw;
        // A click into a terminal makes its pane (and tab) the current one; the terminal still gets the click.
        AddHandler(PointerPressedEvent, OnPressedAnywhere, RoutingStrategies.Tunnel, handledEventsToo: true);
    }

    public PaneLayout Layout
    {
        get => _layout;
        set
        {
            if (_layout == value) return;
            _layout = value;
            Array.Resize(ref _panes, PaneCount);
            Array.Resize(ref _items, PaneCount);
            if (_active >= PaneCount) _active = 0;
            MarkShown();
            InvalidateArrange();
            Redraw();
        }
    }

    public int PaneCount => _layout switch { PaneLayout.Columns or PaneLayout.Rows => 2, PaneLayout.Grid => 4, _ => 1 };

    public int ActivePane
    {
        get => _active;
        set
        {
            int next = Math.Clamp(value, 0, PaneCount - 1);
            if (next == _active) return;
            _active = next;
            MarkShown();
            Redraw();
        }
    }

    public double SplitX { get => _splitX; set { _splitX = Clamp(value); InvalidateArrange(); Redraw(); } }
    public double SplitY { get => _splitY; set { _splitY = Clamp(value); InvalidateArrange(); Redraw(); } }

    /// <summary>The whole of each pane in this panel's coordinates, title bar included (for tests).</summary>
    public Rect[] PaneRects => PaneBounds();

    /// <summary>The terminal in each pane, null for an empty one.</summary>
    public Control?[] Panes => (Control?[])_panes.Clone();

    /// <summary>Put these terminals in the panes, in order, with the tabs they belong to (for the title bars).</summary>
    public void SetPanes(Control?[] controls, StripItem?[] items)
    {
        var next = new Control?[PaneCount];
        var nextItems = new StripItem?[PaneCount];
        for (int i = 0; i < PaneCount; i++)
        {
            if (i < controls.Length) next[i] = controls[i];
            if (i < items.Length) nextItems[i] = items[i];
        }
        _panes = next;
        _items = nextItems;
        foreach (var child in Children) if (child != _backdrop) child.IsVisible = IndexOfPane(child) >= 0;
        MarkShown();
        InvalidateArrange();
        Redraw();
    }

    /// <summary>Make the first empty pane the active one, so a new tab goes there.</summary>
    public void ActivateEmptyPane()
    {
        for (int i = 0; i < _panes.Length; i++)
            if (_panes[i] == null) { ActivePane = i; return; }
    }

    public int IndexOfPane(Control? control)
    {
        if (control == null) return -1;
        for (int i = 0; i < _panes.Length; i++) if (ReferenceEquals(_panes[i], control)) return i;
        return -1;
    }

    public bool IsShown(Control control) => IndexOfPane(control) >= 0;

    private void MarkShown()
    {
        if (Strip == null) return;
        foreach (var item in Strip.Items)
        {
            bool shown = false;
            if (PaneCount > 1)
                for (int i = 0; i < _items.Length; i++)
                    if (ReferenceEquals(_items[i], item) && i != _active) shown = true;
            item.Shown = shown;
        }
        Strip.InvalidateVisual();
    }

    // ---- geometry ------------------------------------------------------------------

    private const double Gap = 4;
    private double HeaderHeight => PaneCount > 1 ? Math.Round(ChromeTheme.Line + 9) : 0;

    private static double Clamp(double v) => Math.Clamp(v, 0.15, 0.85);

    /// <summary>The whole of each pane, title bar included.</summary>
    private Rect[] PaneBounds()
    {
        var all = new Rect(Bounds.Size);
        double splitX = Math.Round((all.Width - Gap) * _splitX);
        double splitY = Math.Round((all.Height - Gap) * _splitY);
        var left = new Rect(0, 0, splitX, all.Height);
        var right = new Rect(splitX + Gap, 0, Math.Max(0, all.Width - splitX - Gap), all.Height);
        var top = new Rect(0, 0, all.Width, splitY);
        var bottom = new Rect(0, splitY + Gap, all.Width, Math.Max(0, all.Height - splitY - Gap));
        return _layout switch
        {
            PaneLayout.Columns => new[] { left, right },
            PaneLayout.Rows => new[] { top, bottom },
            PaneLayout.Grid => new[] { left.Intersect(top), right.Intersect(top), left.Intersect(bottom), right.Intersect(bottom) },
            _ => new[] { all },
        };
    }

    private Rect HeaderOf(Rect pane) => new(pane.X, pane.Y, pane.Width, HeaderHeight);
    private Rect ContentOf(Rect pane) => new(pane.X, pane.Y + HeaderHeight, pane.Width, Math.Max(0, pane.Height - HeaderHeight));

    private int GapAt(Point p)
    {
        if (_layout == PaneLayout.Single) return 0;
        var panes = PaneBounds();
        const double slack = Gap / 2;
        if (_layout != PaneLayout.Rows)
        {
            double x = panes[0].Right;
            if (p.X >= x - slack && p.X < x + Gap + slack && !InHeaderRow(p, panes)) return 1;
        }
        if (_layout != PaneLayout.Columns)
        {
            double y = panes[0].Bottom;
            if (p.Y >= y - slack && p.Y < y + Gap + slack) return 2;
        }
        return 0;
    }

    private bool InHeaderRow(Point p, Rect[] panes)
    {
        foreach (var pane in panes) if (HeaderOf(pane).Contains(p)) return true;
        return false;
    }

    private int PaneAt(Point p)
    {
        var panes = PaneBounds();
        for (int i = 0; i < panes.Length; i++) if (panes[i].Contains(p)) return i;
        return -1;
    }

    protected override Size MeasureOverride(Size availableSize)
    {
        var panes = PaneBounds();
        // Only the terminals on screen are measured: a hidden one keeps its size, and so its grid, until it is shown.
        foreach (var child in Children)
        {
            int index = IndexOfPane(child);
            if (index >= 0 && index < panes.Length) child.Measure(ContentOf(panes[index]).Size);
        }
        _backdrop.Measure(availableSize);
        return new Size(double.IsInfinity(availableSize.Width) ? 0 : availableSize.Width, double.IsInfinity(availableSize.Height) ? 0 : availableSize.Height);
    }

    protected override Size ArrangeOverride(Size finalSize)
    {
        var panes = PaneBounds();
        foreach (var child in Children)
        {
            int index = IndexOfPane(child);
            if (index >= 0 && index < panes.Length) child.Arrange(ContentOf(panes[index]));
        }
        _backdrop.Arrange(new Rect(finalSize));
        _backdrop.InvalidateVisual();
        return finalSize;
    }

    protected override void OnSizeChanged(SizeChangedEventArgs e)
    {
        base.OnSizeChanged(e);
        InvalidateMeasure();
    }

    // ---- painting --------------------------------------------------------------------

    private void Draw(DrawingContext ctx)
    {
        var t = ChromeTheme.Current;
        // The gaps show the window's own background, as on Windows (the tab strip's).
        ctx.FillRectangle(new SolidColorBrush(t.Background), new Rect(Bounds.Size));
        var panes = PaneBounds();
        for (int i = 0; i < panes.Length; i++)
        {
            if (_panes[i] == null && PaneCount > 1) DrawEmpty(ctx, ContentOf(panes[i]), t);
            else ctx.FillRectangle(new SolidColorBrush(t.Background), ContentOf(panes[i]));
            if (PaneCount > 1) DrawHeader(ctx, HeaderOf(panes[i]), i, t);
        }
    }

    private void DrawEmpty(DrawingContext ctx, Rect content, ChromeTheme t)
    {
        if (content.Width <= 2 || content.Height <= 2) return;
        ctx.FillRectangle(new SolidColorBrush(t.Background), content);
        ctx.DrawRectangle(null, new Pen(new SolidColorBrush(t.Border), 1), new Rect(content.X + 0.5, content.Y + 0.5, content.Width - 1, content.Height - 1));
        var text = new FormattedText(EmptyText, CultureInfo.CurrentCulture, FlowDirection.LeftToRight, new Typeface(FontFamily.Default), ChromeTheme.UiFontSize, new SolidColorBrush(t.TextMuted))
        {
            MaxTextWidth = Math.Max(10, content.Width - 32),
            TextAlignment = TextAlignment.Center,
        };
        ctx.DrawText(text, new Point(content.X + 16, content.Y + (content.Height - text.Height) / 2));
    }

    private void DrawHeader(DrawingContext ctx, Rect header, int index, ChromeTheme t)
    {
        bool active = index == _active;
        Color back = active ? t.Surface : index == _hoverHeader ? t.SurfaceAlt : t.Background;
        ctx.FillRectangle(new SolidColorBrush(back), header);
        if (active) ctx.FillRectangle(new SolidColorBrush(t.Accent), new Rect(header.X, header.Y, header.Width, 2));
        else ctx.DrawLine(new Pen(new SolidColorBrush(t.Border), 1), new Point(header.X, header.Y + 0.5), new Point(header.Right, header.Y + 0.5));

        var item = _items[index];
        double left = header.X + 10;
        if (item != null)
        {
            double size = 7;
            var centre = new Point(left + size / 2, header.Y + header.Height / 2);
            Color colour = item.State switch
            {
                StripState.Connected => t.Success,
                StripState.Failed => t.Danger,
                StripState.Disconnected => t.TextMuted,
                _ => t.Accent,
            };
            if (item.State == StripState.Disconnected) ctx.DrawEllipse(null, new Pen(new SolidColorBrush(colour), 1.4), centre, size / 2 - 0.7, size / 2 - 0.7);
            else ctx.DrawEllipse(new SolidColorBrush(colour), null, centre, size / 2, size / 2);
            left += size + 8;
        }
        string title = item?.Title ?? "Empty pane";
        var text = new FormattedText(title, CultureInfo.CurrentCulture, FlowDirection.LeftToRight, new Typeface(FontFamily.Default), ChromeTheme.UiFontSize, new SolidColorBrush(active ? t.Text : t.TextMuted))
        {
            MaxTextWidth = Math.Max(1, header.Right - left - 8),
            MaxLineCount = 1,
            Trimming = TextTrimming.CharacterEllipsis,
        };
        ctx.DrawText(text, new Point(Math.Round(left), Math.Round(header.Y + (header.Height - text.Height) / 2 + 1)));
    }

    // ---- mouse -------------------------------------------------------------------------

    private void OnPressedAnywhere(object? sender, PointerPressedEventArgs e)
    {
        if (!e.GetCurrentPoint(this).Properties.IsLeftButtonPressed) return;
        var p = e.GetPosition(this);
        // A press on a gap moves it; one that lands on a terminal, even right beside a gap, is the terminal's,
        // and makes its pane the active one (on Windows the terminal takes those clicks itself).
        if (OnSelf(e) && GapAt(p) != 0) return;
        int index = PaneAt(p);
        if (index < 0) return;
        ActivePane = index;
        PaneClicked?.Invoke(index);
    }

    /// <summary>Whether a press landed on this panel itself (a title bar, a gap, an empty pane), not in a terminal.</summary>
    private bool OnSelf(RoutedEventArgs e) => ReferenceEquals(e.Source, this) || ReferenceEquals(e.Source, _backdrop);

    protected override void OnPointerPressed(PointerPressedEventArgs e)
    {
        base.OnPointerPressed(e);
        if (!OnSelf(e)) return;
        var p = e.GetPosition(this);
        var props = e.GetCurrentPoint(this).Properties;
        int gap = GapAt(p);
        if (props.IsLeftButtonPressed && gap != 0)
        {
            if (e.ClickCount == 2)
            {
                if (gap == 1) _splitX = 0.5; else _splitY = 0.5;
                InvalidateArrange();
                Redraw();
                e.Handled = true;
                return;
            }
            _drag = gap;
            e.Pointer.Capture(this);
            e.Handled = true;
            return;
        }
        int index = PaneAt(p);
        if (index >= 0 && props.IsRightButtonPressed && PaneCount > 1 && gap == 0)
        {
            PaneMenuRequested?.Invoke(index, p);
            e.Handled = true;
        }
    }

    protected override void OnPointerMoved(PointerEventArgs e)
    {
        base.OnPointerMoved(e);
        var p = e.GetPosition(this);
        if (_drag != 0)
        {
            if (_drag == 1 && Bounds.Width > Gap) _splitX = Clamp((p.X - Gap / 2) / (Bounds.Width - Gap));
            if (_drag == 2 && Bounds.Height > Gap) _splitY = Clamp((p.Y - Gap / 2) / (Bounds.Height - Gap));
            InvalidateArrange();
            Redraw();
            return;
        }
        int gap = GapAt(p);
        Cursor = gap == 1 ? new Cursor(StandardCursorType.SizeWestEast) : gap == 2 ? new Cursor(StandardCursorType.SizeNorthSouth) : Cursor.Default;
        int hover = -1;
        if (PaneCount > 1)
        {
            var panes = PaneBounds();
            for (int i = 0; i < panes.Length; i++) if (HeaderOf(panes[i]).Contains(p)) hover = i;
        }
        if (hover != _hoverHeader) { _hoverHeader = hover; Redraw(); }
    }

    protected override void OnPointerReleased(PointerReleasedEventArgs e)
    {
        base.OnPointerReleased(e);
        if (_drag == 0) return;
        _drag = 0;
        e.Pointer.Capture(null);
    }

    // Another window taking the mouse ends a drag: without this the gap would follow the pointer afterwards.
    protected override void OnPointerCaptureLost(PointerCaptureLostEventArgs e)
    {
        base.OnPointerCaptureLost(e);
        _drag = 0;
    }

    protected override void OnPointerExited(PointerEventArgs e)
    {
        base.OnPointerExited(e);
        if (_drag == 0) Cursor = Cursor.Default;
        if (_hoverHeader != -1) { _hoverHeader = -1; Redraw(); }
    }
}
