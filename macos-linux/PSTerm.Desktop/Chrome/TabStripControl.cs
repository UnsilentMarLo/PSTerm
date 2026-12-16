// PSTerm for macOS and Linux - TabStripControl.cs
// The session tabs of the Windows build (src/Core/Render/TabStrip.cs): tabs of one width that
// share the strip, an accent rule along the top of the selected tab, a connection-state dot, a
// close cross on the selected or hovered tab, an activity light on a background tab that printed
// something, a colour mark, and a "+" for a new connection. It scrolls when the tabs do not fit.

using System;
using System.Collections.Generic;
using System.Globalization;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Media;

using Avalonia.Automation.Peers;

namespace PSTerm.Desktop.Chrome;

public enum StripState { Connecting, Connected, Disconnected, Failed }

public sealed class StripItem
{
    public string Title = "";
    public string Tooltip = "";
    public StripState State = StripState.Connecting;
    /// <summary>A colour the operator gave the tab, or null.</summary>
    public Color? Mark;
    /// <summary>Output has arrived since the tab was last in front.</summary>
    public bool Activity;
    /// <summary>Output arrived a moment ago: the light is drawn lit up.</summary>
    public bool Busy;
    public object? Tag;
    /// <summary>On screen in a pane other than the active one (split view): marked more faintly than the selected tab.</summary>
    public bool Shown;

    internal Rect Bounds;
    internal Rect CloseBounds;
}

public sealed class TabStripControl : Control
{
    private readonly List<StripItem> _items = new();
    private int _selected = -1;
    private int _hover = -1;
    private int _hoverClose = -1;
    private bool _hoverNew;
    private double _scroll;

    public double MaxTabWidth = 220;
    public double MinTabWidth = 100;
    private const double NewTabButtonWidth = 34;

    public event Action<StripItem?>? SelectedChanged;
    public event Action<StripItem>? CloseRequested;
    public event Action? NewTabRequested;
    /// <summary>Right-click on a tab (or null for the empty strip), with the point in control coordinates.</summary>
    public event Action<StripItem?, Point>? MenuRequested;

    /// <summary>Whether a tab can be picked up: along the strip it changes places, out of it it is dropped (the split view).</summary>
    public bool AllowDrag;
    /// <summary>A tab is being dragged, inside the strip or out of it, with the pointer in this control's coordinates.</summary>
    public event Action<StripItem, Point>? TabDragMoved;
    /// <summary>A tab was let go outside the strip, with the pointer in this control's coordinates.</summary>
    public event Action<StripItem, Point>? TabDropped;
    /// <summary>A drag is over (after TabDropped if there was one, and also when it was cancelled).</summary>
    public event Action<StripItem>? TabDragEnded;
    private StripItem? _pressItem;
    private Point _pressPoint;
    private StripItem? _dragItem;

    public TabStripControl()
    {
        Height = Math.Round(ChromeTheme.Line * 2);
        ClipToBounds = true;
        ChromeTheme.Changed += InvalidateVisual;
    }

    public IReadOnlyList<StripItem> Items => _items;
    public StripItem? SelectedItem => _selected >= 0 && _selected < _items.Count ? _items[_selected] : null;

    public StripItem Add(string title, object? tag)
    {
        var item = new StripItem { Title = title, Tag = tag };
        _items.Add(item);
        InvalidateVisual();
        TellReader();
        return item;
    }

    // ---- for screen readers (Accessibility.cs) ----

    protected override AutomationPeer OnCreateAutomationPeer() => new TabStripPeer(this);
    private void TellReader() => (ControlAutomationPeer.FromElement(this) as TabStripPeer)?.Refresh();
    internal Rect NewTabPlace => NewTabBounds;
    internal void RequestNewTab() => NewTabRequested?.Invoke();

    public void Remove(StripItem item)
    {
        int index = _items.IndexOf(item);
        if (index < 0) return;
        _items.RemoveAt(index);
        // A tab to the left of the selected one went: the selected tab is one place further left now.
        if (index < _selected) _selected--;
        else if (index == _selected) _selected = Math.Min(_selected, _items.Count - 1);
        ClampScroll();
        InvalidateVisual();
        TellReader();
    }

    public void Select(StripItem? item, bool raise = true)
    {
        int next = item == null ? -1 : _items.IndexOf(item);
        if (next == _selected) return;
        _selected = next;
        if (item != null) item.Activity = false;
        EnsureVisible(_selected);
        InvalidateVisual();
        if (raise) SelectedChanged?.Invoke(item);
    }

    public void Move(StripItem item, int to)
    {
        int from = _items.IndexOf(item);
        if (from < 0 || to < 0 || to >= _items.Count || from == to) return;
        var selected = SelectedItem;
        _items.RemoveAt(from);
        _items.Insert(to, item);
        _selected = selected == null ? -1 : _items.IndexOf(selected);
        InvalidateVisual();
        TellReader();
    }

    /// <summary>
    /// The tabs on screen together (Shown) are put next to each other, behind the first of them, keeping
    /// their order, so they read as one group in the row. Tabs that are not in the view keep their places.
    /// </summary>
    public void GatherShown()
    {
        int first = -1, next = 0;
        for (int i = 0; i < _items.Count; i++)
        {
            if (!_items[i].Shown) continue;
            if (first < 0) { first = i; next = i + 1; continue; }
            if (i != next) Move(_items[i], next);
            next++;
        }
    }

    public void Refresh()
    {
        InvalidateVisual();
        // The panes' title bars show the same titles and dots: whatever changed here changed there.
        Companion?.Invoke();
    }

    /// <summary>Redrawn whenever the strip is (the split view's title bars).</summary>
    public Action? Companion;

    // ---- layout --------------------------------------------------------------------

    private double TabWidth
    {
        get
        {
            if (_items.Count == 0) return MaxTabWidth;
            double available = Math.Max(0, Bounds.Width - NewTabButtonWidth);
            return Math.Floor(Math.Clamp(available / _items.Count, MinTabWidth, MaxTabWidth));
        }
    }

    private void LayoutTabs()
    {
        double width = TabWidth;
        double x = -_scroll;
        double close = 20;
        double h = Bounds.Height;
        foreach (var item in _items)
        {
            item.Bounds = new Rect(x, 0, width, h);
            item.CloseBounds = new Rect(x + width - close - 6, Math.Round((h - close) / 2), close, close);
            x += width;
        }
    }

    private void ClampScroll()
    {
        double viewport = Math.Max(0, Bounds.Width - NewTabButtonWidth);
        double max = Math.Max(0, _items.Count * TabWidth - viewport);
        _scroll = Math.Clamp(_scroll, 0, max);
    }

    private void EnsureVisible(int index)
    {
        if (index < 0 || index >= _items.Count) return;
        double width = TabWidth;
        double left = index * width, right = left + width;
        double viewport = Math.Max(0, Bounds.Width - NewTabButtonWidth);
        if (left - _scroll < 0) _scroll = left;
        else if (right - _scroll > viewport) _scroll = right - viewport;
        ClampScroll();
    }

    protected override void OnSizeChanged(SizeChangedEventArgs e)
    {
        base.OnSizeChanged(e);
        ClampScroll();
        EnsureVisible(_selected);
    }

    private Rect NewTabBounds
    {
        get
        {
            // Straight after the last tab while there is room, then pinned to the right edge.
            double afterTabs = _items.Count * TabWidth - _scroll;
            double x = Math.Min(afterTabs + 4, Bounds.Width - NewTabButtonWidth);
            return new Rect(Math.Max(0, x), 3, NewTabButtonWidth, Bounds.Height - 7);
        }
    }

    // ---- painting ------------------------------------------------------------------

    private static readonly Typeface Face = new(FontFamily.Default);

    public override void Render(DrawingContext ctx)
    {
        var t = ChromeTheme.Current;
        var bounds = new Rect(Bounds.Size);
        ctx.FillRectangle(new SolidColorBrush(t.Background), bounds);
        LayoutTabs();

        var clip = new Rect(0, 0, Math.Max(0, bounds.Width - NewTabButtonWidth), bounds.Height);
        using (ctx.PushClip(clip))
        {
            for (int i = 0; i < _items.Count; i++)
            {
                if (_items[i].Bounds.Right < 0 || _items[i].Bounds.Left > clip.Right) continue;
                DrawTab(ctx, _items[i], i, t);
            }
            DrawGroups(ctx, t);
        }
        DrawNewTabButton(ctx, t);
        ctx.DrawLine(new Pen(new SolidColorBrush(t.Border), 1), new Point(0, bounds.Height - 0.5), new Point(bounds.Width, bounds.Height - 0.5));
    }

    /// <summary>Tabs shown together that lie next to each other are framed as one group.</summary>
    private void DrawGroups(DrawingContext ctx, ChromeTheme t)
    {
        int i = 0;
        while (i < _items.Count)
        {
            if (!_items[i].Shown) { i++; continue; }
            int last = i;
            while (last + 1 < _items.Count && _items[last + 1].Shown) last++;
            if (last > i)
            {
                var run = new Rect(new Point(_items[i].Bounds.Left + 1.75, 1.75), new Point(_items[last].Bounds.Right - 1.75, Bounds.Height - 3.75));
                var a = t.Accent;
                ctx.DrawRectangle(new SolidColorBrush(Color.FromArgb(22, a.R, a.G, a.B)), new Pen(new SolidColorBrush(Color.FromArgb(150, a.R, a.G, a.B)), 1.5), run, 6, 6);
            }
            i = last + 1;
        }
    }

    private void DrawTab(DrawingContext ctx, StripItem item, int index, ChromeTheme t)
    {
        bool selected = index == _selected;
        bool hovered = index == _hover;
        double h = Bounds.Height;
        var r = item.Bounds;

        Color back = selected ? t.Surface : hovered ? t.SurfaceAlt : t.Background;
        ctx.FillRectangle(new SolidColorBrush(back), r);

        // The selected tab is marked with a rule along its top edge.
        if (selected) ctx.FillRectangle(new SolidColorBrush(t.Accent), new Rect(r.Left, 0, r.Width, 2));
        else if (item.Shown) ctx.FillRectangle(new SolidColorBrush(Color.FromArgb(120, t.Accent.R, t.Accent.G, t.Accent.B)), new Rect(r.Left, 0, r.Width, 2));

        if (item.Mark is Color mark)
        {
            // A tint and a band along the foot, so a marked tab is findable without reading the labels.
            ctx.FillRectangle(new SolidColorBrush(Color.FromArgb(28, mark.R, mark.G, mark.B)), new Rect(r.Left, 2, r.Width, h - 5));
            ctx.FillRectangle(new SolidColorBrush(mark), new Rect(r.Left, h - 4, r.Width, 3));
        }

        ctx.DrawLine(new Pen(new SolidColorBrush(t.Border), 1), new Point(Math.Round(r.Right) - 0.5, 6), new Point(Math.Round(r.Right) - 0.5, h - 7));

        // A state dot makes a dead session obvious without reading the label.
        double dotSize = 7;
        var dot = new Rect(r.Left + 10, Math.Round((h - dotSize) / 2), dotSize, dotSize);
        Color dotColour = item.State switch
        {
            StripState.Connected => t.Success,
            StripState.Failed => t.Danger,
            StripState.Disconnected => t.TextMuted,
            _ => t.Accent,
        };
        var centre = dot.Center;
        if (item.State == StripState.Disconnected)
            ctx.DrawEllipse(null, new Pen(new SolidColorBrush(dotColour), 1.4), centre, dotSize / 2 - 0.7, dotSize / 2 - 0.7);
        else
            ctx.DrawEllipse(new SolidColorBrush(dotColour), null, centre, dotSize / 2, dotSize / 2);
        double textLeft = dot.Right + 8;
        double textRight = item.CloseBounds.Left - 4;

        // The activity light: lit while output is arriving and steady until the tab is looked at.
        if (item.Activity && !selected)
        {
            double size = 8;
            var slot = item.CloseBounds;
            double right = hovered ? slot.Left - 2 : slot.Right - (slot.Width - size) / 2;
            var led = new Rect(right - size, Math.Round((h - size) / 2), size, size);
            var a = t.Activity;
            if (item.Busy)
                ctx.DrawEllipse(new SolidColorBrush(Color.FromArgb(70, a.R, a.G, a.B)), null, led.Center, size / 2 + 4, size / 2 + 4);
            ctx.DrawEllipse(new SolidColorBrush(item.Busy ? a : Color.FromArgb(210, a.R, a.G, a.B)), null, led.Center, size / 2, size / 2);
            textRight = Math.Min(textRight, led.Left - 6);
        }

        if (textRight > textLeft)
        {
            Color colour = selected ? t.Text : item.Activity ? t.Accent : t.TextMuted;
            var text = new FormattedText(item.Title, CultureInfo.CurrentCulture, FlowDirection.LeftToRight, Face, ChromeTheme.UiFontSize, new SolidColorBrush(colour))
            {
                MaxTextWidth = textRight - textLeft,
                MaxLineCount = 1,
                Trimming = TextTrimming.CharacterEllipsis,
            };
            ctx.DrawText(text, new Point(Math.Round(textLeft), Math.Round((h - text.Height) / 2)));
        }

        // The close cross appears on the selected or hovered tab, so a row of tabs is not a row of crosses.
        if (selected || hovered)
        {
            bool hot = index == _hoverClose;
            var c = item.CloseBounds;
            if (hot)
            {
                var hotBack = t.IsDark ? Color.FromArgb(60, 255, 255, 255) : Color.FromArgb(40, 0, 0, 0);
                ctx.DrawEllipse(new SolidColorBrush(hotBack), null, c.Center, c.Width / 2, c.Height / 2);
            }
            var pen = new Pen(new SolidColorBrush(hot ? t.Text : t.TextMuted), 1.6, lineCap: PenLineCap.Round);
            double pad = Math.Round(c.Width * 0.3);
            ctx.DrawLine(pen, new Point(c.Left + pad, c.Top + pad), new Point(c.Right - pad, c.Bottom - pad));
            ctx.DrawLine(pen, new Point(c.Right - pad, c.Top + pad), new Point(c.Left + pad, c.Bottom - pad));
        }
    }

    private void DrawNewTabButton(DrawingContext ctx, ChromeTheme t)
    {
        var b = NewTabBounds;
        if (_hoverNew) ctx.DrawRectangle(new SolidColorBrush(t.SurfaceAlt), null, b, 6, 6);
        var pen = new Pen(new SolidColorBrush(_hoverNew ? t.Text : t.TextMuted), 1.8, lineCap: PenLineCap.Round);
        double cx = Math.Round(b.Center.X), cy = Math.Round(b.Center.Y);
        double arm = Math.Max(5, Math.Floor(b.Height / 5));
        ctx.DrawLine(pen, new Point(cx - arm, cy), new Point(cx + arm, cy));
        ctx.DrawLine(pen, new Point(cx, cy - arm), new Point(cx, cy + arm));
    }

    // ---- mouse ---------------------------------------------------------------------

    private int TabAt(Point p)
    {
        // After a tab changed places the bounds from the last paint are stale.
        LayoutTabs();
        if (p.X > Bounds.Width - NewTabButtonWidth && !NewTabBounds.Contains(p)) return -1;
        for (int i = 0; i < _items.Count; i++) if (_items[i].Bounds.Contains(p)) return i;
        return -1;
    }

    protected override void OnPointerMoved(PointerEventArgs e)
    {
        base.OnPointerMoved(e);
        var p = e.GetPosition(this);
        if (_pressItem != null && e.GetCurrentPoint(this).Properties.IsLeftButtonPressed)
        {
            if (_dragItem == null && (Math.Abs(p.X - _pressPoint.X) >= 4 || Math.Abs(p.Y - _pressPoint.Y) >= 4))
            {
                _dragItem = _pressItem;
                ToolTip.SetIsOpen(this, false);
                ToolTip.SetTip(this, null);
                e.Pointer.Capture(this);
            }
            if (_dragItem != null)
            {
                if (new Rect(Bounds.Size).Contains(p))
                {
                    // Along the strip: the tab takes the place of the one it is over.
                    int over = TabAt(p);
                    if (over >= 0 && over != _items.IndexOf(_dragItem)) Move(_dragItem, over);
                }
                TabDragMoved?.Invoke(_dragItem, p);
                return;
            }
        }
        int hover = TabAt(p);
        int close = hover >= 0 && _items[hover].CloseBounds.Contains(p) ? hover : -1;
        bool overNew = NewTabBounds.Contains(p);
        if (hover == _hover && close == _hoverClose && overNew == _hoverNew) return;
        if (hover != _hover)
        {
            ToolTip.SetIsOpen(this, false);
            string? tip = hover >= 0 ? _items[hover].Tooltip : overNew ? "New connection" : null;
            ToolTip.SetTip(this, string.IsNullOrEmpty(tip) ? null : tip);
        }
        _hover = hover; _hoverClose = close; _hoverNew = overNew;
        InvalidateVisual();
    }

    protected override void OnPointerExited(PointerEventArgs e)
    {
        base.OnPointerExited(e);
        _hover = -1; _hoverClose = -1; _hoverNew = false;
        ToolTip.SetTip(this, null);
        InvalidateVisual();
    }

    protected override void OnPointerPressed(PointerPressedEventArgs e)
    {
        base.OnPointerPressed(e);
        var p = e.GetPosition(this);
        var props = e.GetCurrentPoint(this).Properties;
        int index = TabAt(p);
        if (props.IsRightButtonPressed)
        {
            MenuRequested?.Invoke(index >= 0 ? _items[index] : null, p);
            e.Handled = true;
            return;
        }
        if (props.IsMiddleButtonPressed)
        {
            if (index >= 0) CloseRequested?.Invoke(_items[index]);
            e.Handled = true;
            return;
        }
        if (!props.IsLeftButtonPressed) return;
        e.Handled = true;
        if (NewTabBounds.Contains(p)) { NewTabRequested?.Invoke(); return; }
        if (index < 0) return;
        var item = _items[index];
        if ((index == _selected || index == _hover) && item.CloseBounds.Contains(p)) { CloseRequested?.Invoke(item); return; }
        if (AllowDrag) { _pressItem = item; _pressPoint = p; }
        if (index == _selected) SelectedChanged?.Invoke(item);
        else Select(item);
    }

    protected override void OnPointerReleased(PointerReleasedEventArgs e)
    {
        base.OnPointerReleased(e);
        var dragged = _dragItem;
        _pressItem = null;
        _dragItem = null;
        if (dragged == null) return;
        e.Pointer.Capture(null);
        var p = e.GetPosition(this);
        if (!new Rect(Bounds.Size).Contains(p)) TabDropped?.Invoke(dragged, p);
        TabDragEnded?.Invoke(dragged);
    }

    // Another window taking the mouse ends a drag without dropping anything.
    protected override void OnPointerCaptureLost(PointerCaptureLostEventArgs e)
    {
        base.OnPointerCaptureLost(e);
        _pressItem = null;
        var dragged = _dragItem;
        _dragItem = null;
        if (dragged != null) TabDragEnded?.Invoke(dragged);
    }

    protected override void OnPointerWheelChanged(PointerWheelEventArgs e)
    {
        base.OnPointerWheelChanged(e);
        double delta = Math.Abs(e.Delta.X) > Math.Abs(e.Delta.Y) ? e.Delta.X : e.Delta.Y;
        _scroll -= delta * 40;
        ClampScroll();
        InvalidateVisual();
        e.Handled = true;
    }
}
