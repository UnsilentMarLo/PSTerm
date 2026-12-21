// PSTerm for macOS and Linux - PaneHost.cs
// Shows any number of terminals at once, arranged by a PaneTree (src/Core/Layout, shared with Windows):
// side by side, one above the other, in a grid or in any mix, with every gap between panes draggable
// (src/Core/Render/PaneHost.cs on Windows).
//
// The terminals stay children of this panel the whole time; the ones not in a pane are hidden, so
// they keep receiving output exactly as a background tab always did. With more than one pane each has
// a title bar, the active one is marked like the selected tab, and a title bar can be picked up and put
// down on a side of another pane (it moves there) or on its middle (the two swap). A tab dragged out of
// the strip lands the same way: a side makes a new pane, the middle replaces what that pane shows.
// A double click on a gap shares the room of the two panes beside it equally again.

using System;
using System.Collections.Generic;
using System.Globalization;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Interactivity;
using Avalonia.Media;
using PSTerm.Layout;

namespace PSTerm.Desktop.Chrome;

public sealed class PaneHost : Panel
{
    /// <summary>What a pane shows: the terminal, and the tab it belongs to (for the title bar).</summary>
    private sealed class Slot
    {
        public Control? Control;
        public StripItem? Item;
    }

    private PaneTree _tree = new();
    private PaneNode _active;
    private PaneLayoutResult? _result;
    private int _resultWidth = -1, _resultHeight = -1;

    // The divider being dragged: the split it belongs to and which gap of it.
    private PaneNode? _dragParent;
    private int _dragIndex = -1;
    // With many panes a gap only shows a line until it is let go (resizing them all on every move is slow).
    private bool _dragPreview;
    private int _dragAt;
    private bool _dragMoved;
    private int _hoverHeader = -1;
    // A title bar pressed with the button down (a drag may start), and the pane being dragged by it.
    private int _pressPane = -1;
    private Point _pressPoint;
    private int _dragPane = -1;

    private static readonly Cursor WestEast = new(StandardCursorType.SizeWestEast);
    private static readonly Cursor NorthSouth = new(StandardCursorType.SizeNorthSouth);
    private static readonly Cursor MoveAll = new(StandardCursorType.SizeAll);
    private static readonly Cursor Refuse = new(StandardCursorType.No);

    /// <summary>The tab strip whose items show which tabs are on screen.</summary>
    public TabStripControl? Strip;

    public string EmptyText = "No tab here. Click here, then a tab above, to show that tab in this pane.";

    /// <summary>A left click anywhere in a pane (its title bar, an empty pane, or into its terminal).</summary>
    public event Action<int>? PaneClicked;
    /// <summary>A right click on a pane's title bar or on an empty pane, with the point in this panel's coordinates.</summary>
    public event Action<int, Point>? PaneMenuRequested;
    /// <summary>The arrangement changed: a pane was added, closed or moved, or a gap was dragged.</summary>
    public event Action? LayoutChanged;
    /// <summary>A tab was dropped on a pane (DropTab): the pane and the side of it (Centre: onto the pane itself).</summary>
    public event Action<StripItem, int, DockEdge>? TabDropped;

    /// <summary>Draws the title bars and empty panes behind the terminals (a Panel cannot draw itself).</summary>
    private sealed class Backdrop : Control
    {
        private readonly PaneHost _owner;
        public Backdrop(PaneHost owner) { _owner = owner; IsHitTestVisible = false; }
        public override void Render(DrawingContext ctx) => _owner.Draw(ctx);
    }

    /// <summary>
    /// The tinted area shown over a pane while something is dragged over it, where it would land. It lies
    /// above the terminals, takes no clicks, and is no window of its own.
    /// </summary>
    private sealed class DropZone : Control
    {
        public Rect Zone;
        public DropZone() { IsHitTestVisible = false; IsVisible = false; ZIndex = 1000; }
        public override void Render(DrawingContext ctx)
        {
            if (Zone.Width <= 0 || Zone.Height <= 0) return;
            var accent = ChromeTheme.Current.Accent;
            ctx.DrawRectangle(new SolidColorBrush(Color.FromArgb(70, accent.R, accent.G, accent.B)), null, Zone);
            var edge = new Rect(Zone.X + 2, Zone.Y + 2, Math.Max(0, Zone.Width - 4), Math.Max(0, Zone.Height - 4));
            ctx.DrawRectangle(null, new Pen(new SolidColorBrush(Color.FromArgb(210, accent.R, accent.G, accent.B)), 4), edge);
        }
    }

    private readonly Backdrop _backdrop;
    private readonly DropZone _zone = new();

    /// <summary>Redraw the title bars (the tab strip calls this when a title or state changes).</summary>
    public void Redraw() => _backdrop.InvalidateVisual();

    public PaneHost()
    {
        _backdrop = new Backdrop(this);
        Children.Add(_backdrop);
        Children.Add(_zone);
        _active = _tree.Leaves()[0];
        _active.Content = new Slot();
        // Hit testing needs a background; the backdrop draws the real one.
        Background = Brushes.Transparent;
        ClipToBounds = true;
        ChromeTheme.Changed += () => { Redraw(); _zone.InvalidateVisual(); };
        // A click into a terminal makes its pane (and tab) the current one; the terminal still gets the click.
        AddHandler(PointerPressedEvent, OnPressedAnywhere, RoutingStrategies.Tunnel, handledEventsToo: true);
    }

    private bool IsChrome(Control child) => ReferenceEquals(child, _backdrop) || ReferenceEquals(child, _zone);

    private static Slot SlotOf(PaneNode leaf) => (Slot)leaf.Content;

    // ---- what the panes hold ---------------------------------------------------------

    /// <summary>
    /// The arrangement written down (see PaneTree): "p" is one pane, "c(p,p)" two side by side. A layout name
    /// of the old kind (Single, Columns, Rows, Grid) or a newer preset reads too. What the panes show is kept
    /// in order where there is room for it; a layout that cannot be read is ignored.
    /// </summary>
    public string LayoutSpec
    {
        get => _tree.ToSpec();
        set
        {
            var next = PaneTree.Parse(value);
            if (next == null || next.ToSpec() == _tree.ToSpec()) return;
            var old = _tree.Leaves();
            var leaves = next.Leaves();
            int activeIndex = old.IndexOf(_active);
            for (int i = 0; i < leaves.Count; i++) leaves[i].Content = i < old.Count ? old[i].Content : new Slot();
            _tree = next;
            _active = leaves[Math.Max(0, Math.Min(leaves.Count - 1, activeIndex))];
            Changed(false);
        }
    }

    public int PaneCount => _tree.Count;

    public int ActivePane
    {
        get { int at = _tree.IndexOf(_active); return at < 0 ? 0 : at; }
        set
        {
            var leaves = _tree.Leaves();
            var next = leaves[Math.Max(0, Math.Min(leaves.Count - 1, value))];
            if (ReferenceEquals(next, _active)) return;
            _active = next;
            MarkShown();
            Redraw();
        }
    }

    /// <summary>The terminal in each pane, null for an empty one.</summary>
    public Control?[] Panes => _tree.Leaves().ConvertAll(l => SlotOf(l).Control).ToArray();

    /// <summary>The tab shown in each pane, null for an empty one.</summary>
    public StripItem?[] PaneItems => _tree.Leaves().ConvertAll(l => SlotOf(l).Item).ToArray();

    /// <summary>Put these terminals in the panes, in order, with the tabs they belong to (for the title bars).</summary>
    public void SetPanes(Control?[] controls, StripItem?[] items)
    {
        var leaves = _tree.Leaves();
        for (int i = 0; i < leaves.Count; i++)
        {
            var slot = SlotOf(leaves[i]);
            slot.Control = i < controls.Length ? controls[i] : null;
            slot.Item = i < items.Length ? items[i] : null;
        }
        Changed(false);
    }

    /// <summary>Make the first empty pane the active one, so a new tab goes there.</summary>
    public void ActivateEmptyPane()
    {
        var leaves = _tree.Leaves();
        for (int i = 0; i < leaves.Count; i++)
            if (SlotOf(leaves[i]).Control == null) { ActivePane = i; return; }
    }

    public int IndexOfPane(Control? control)
    {
        if (control == null) return -1;
        var leaves = _tree.Leaves();
        for (int i = 0; i < leaves.Count; i++) if (ReferenceEquals(SlotOf(leaves[i]).Control, control)) return i;
        return -1;
    }

    public bool IsShown(Control control) => IndexOfPane(control) >= 0;

    /// <summary>Show this terminal in a pane. Wherever else it was shown, that pane is empty now.</summary>
    public void SetPane(int index, Control? control, StripItem? item)
    {
        var leaves = _tree.Leaves();
        if (index < 0 || index >= leaves.Count) return;
        for (int i = 0; i < leaves.Count; i++)
        {
            var other = SlotOf(leaves[i]);
            if (i != index && control != null && ReferenceEquals(other.Control, control)) { other.Control = null; other.Item = null; }
        }
        var slot = SlotOf(leaves[index]);
        slot.Control = control;
        slot.Item = item;
        Changed(false);
    }

    private void MarkShown()
    {
        if (Strip == null) return;
        var leaves = _tree.Leaves();
        foreach (var item in Strip.Items)
        {
            bool shown = false;
            if (leaves.Count > 1)
                foreach (var leaf in leaves) if (ReferenceEquals(SlotOf(leaf).Item, item)) shown = true;
            item.Shown = shown;
        }
        Strip.InvalidateVisual();
    }

    // ---- changing the arrangement --------------------------------------------------------

    private void Changed(bool raise)
    {
        _result = null;
        foreach (var child in Children) if (!IsChrome(child)) child.IsVisible = IndexOfPane(child) >= 0;
        MarkShown();
        InvalidateMeasure();
        InvalidateArrange();
        Redraw();
        if (raise) LayoutChanged?.Invoke();
    }

    /// <summary>Make room beside a pane and make the new, empty pane the active one. False when there are as many panes as allowed.</summary>
    public bool SplitPane(int index, DockEdge edge)
    {
        var leaves = _tree.Leaves();
        if (index < 0 || index >= leaves.Count) return false;
        var made = _tree.Split(leaves[index], edge, new Slot());
        if (made == null) return false;
        _active = made;
        Changed(true);
        return true;
    }

    /// <summary>Make room beside a pane and show this terminal in the new pane, which becomes the active one. Wherever else it was shown, that pane is empty now.</summary>
    public bool SplitPane(int index, DockEdge edge, Control? control, StripItem? item)
    {
        var leaves = _tree.Leaves();
        if (index < 0 || index >= leaves.Count) return false;
        var made = _tree.Split(leaves[index], edge, new Slot { Control = control, Item = item });
        if (made == null) return false;
        foreach (var other in leaves)
        {
            var s = SlotOf(other);
            if (control != null && ReferenceEquals(s.Control, control)) { s.Control = null; s.Item = null; }
        }
        _active = made;
        Changed(true);
        return true;
    }

    /// <summary>Take a pane away, its room going to a neighbour. The terminal in it stays open as a tab. False for the last pane.</summary>
    public bool ClosePane(int index)
    {
        var leaves = _tree.Leaves();
        if (index < 0 || index >= leaves.Count) return false;
        var leaf = leaves[index];
        bool wasActive = ReferenceEquals(leaf, _active);
        if (!_tree.Remove(leaf)) return false;
        if (wasActive)
        {
            var left = _tree.Leaves();
            _active = left[Math.Min(index, left.Count - 1)];
        }
        Changed(true);
        return true;
    }

    /// <summary>Move a pane to a side of another one, or swap the two (Centre).</summary>
    public bool MovePane(int from, int to, DockEdge edge)
    {
        var leaves = _tree.Leaves();
        if (from < 0 || to < 0 || from >= leaves.Count || to >= leaves.Count) return false;
        bool wasActive = ReferenceEquals(leaves[from], _active);
        var moved = _tree.Move(leaves[from], leaves[to], edge);
        if (moved == null) return false;
        if (wasActive) _active = moved;
        else if (edge == DockEdge.Centre && ReferenceEquals(leaves[to], _active)) _active = leaves[from];
        Changed(true);
        return true;
    }

    /// <summary>Every pane gets the same share of the room again.</summary>
    public void EqualisePanes()
    {
        _tree.EqualiseAll();
        Changed(true);
    }

    /// <summary>The pane lying next to one in a direction, or -1.</summary>
    public int NeighbourOf(int index, DockEdge direction) => PaneTree.Neighbour(PaneRectsInt(), index, direction);

    // ---- dropping onto a pane ---------------------------------------------------------------

    /// <summary>The pane and the side of it a point (in this panel's coordinates) is over, for something being dragged (exclude: a pane that cannot take it, or -1).</summary>
    private bool DropTargetAt(Point p, int exclude, out int pane, out DockEdge edge)
    {
        pane = -1;
        edge = DockEdge.Centre;
        if (!new Rect(Bounds.Size).Contains(p)) return false;
        var panes = PaneBounds();
        for (int i = 0; i < panes.Length; i++)
        {
            if (!panes[i].Contains(p)) continue;
            pane = i;
            edge = PaneTree.ZoneAt(new PaneRect((int)panes[i].X, (int)panes[i].Y, (int)panes[i].Width, (int)panes[i].Height), (int)p.X, (int)p.Y);
            return i != exclude;
        }
        return false;
    }

    private Rect ZoneRectangle(int pane, DockEdge edge)
    {
        var r = PaneBounds()[pane];
        return edge switch
        {
            DockEdge.Left => new Rect(r.X, r.Y, Math.Floor(r.Width / 2), r.Height),
            DockEdge.Right => new Rect(r.Right - Math.Floor(r.Width / 2), r.Y, Math.Floor(r.Width / 2), r.Height),
            DockEdge.Top => new Rect(r.X, r.Y, r.Width, Math.Floor(r.Height / 2)),
            DockEdge.Bottom => new Rect(r.X, r.Bottom - Math.Floor(r.Height / 2), r.Width, Math.Floor(r.Height / 2)),
            _ => r,
        };
    }

    private void ShowZone(int pane, DockEdge edge)
    {
        _zone.Zone = ZoneRectangle(pane, edge);
        _zone.IsVisible = true;
        _zone.InvalidateVisual();
    }

    /// <summary>The tinted area is showing (for tests).</summary>
    public bool DropHintVisible => _zone.IsVisible;
    /// <summary>Where the tinted area is, in this panel's coordinates (for tests).</summary>
    public Rect DropHintRect => _zone.Zone;

    /// <summary>Hide the tinted area shown by ShowDropHint.</summary>
    public void HideDropHint()
    {
        if (_zone.IsVisible) { _zone.IsVisible = false; _zone.InvalidateVisual(); }
    }

    /// <summary>Tint the part of the pane under a point (in this panel's coordinates) where a dragged tab would go. False when there is no pane there.</summary>
    public bool ShowDropHint(Point at)
    {
        if (!DropTargetAt(at, -1, out int pane, out var edge)) { HideDropHint(); return false; }
        ShowZone(pane, edge);
        return true;
    }

    /// <summary>The pane and the side of it (Centre: the pane itself) under a point in this panel's coordinates, for connections dragged from the session list. False when there is no pane there.</summary>
    public bool TargetAt(Point at, out int pane, out DockEdge edge) => DropTargetAt(at, -1, out pane, out edge);

    /// <summary>A tab let go at a point (in this panel's coordinates): tell the host which pane and side it was dropped on. False when there is no pane there.</summary>
    public bool DropTab(StripItem item, Point at)
    {
        HideDropHint();
        if (!DropTargetAt(at, -1, out int pane, out var edge)) return false;
        if (TabDropped == null) return false;
        TabDropped(item, pane, edge);
        return true;
    }

    // ---- geometry ------------------------------------------------------------------

    private const int Gap = 4;
    private const int MinPaneWidth = 140;
    private int HeaderHeight => PaneCount > 1 ? (int)Math.Round(ChromeTheme.Line + 9) : 0;
    private int MinPaneHeight => HeaderHeight + 60;

    private PaneLayoutResult Result(Size? size = null)
    {
        var s = size ?? Bounds.Size;
        int w = double.IsInfinity(s.Width) ? 0 : (int)Math.Round(s.Width);
        int h = double.IsInfinity(s.Height) ? 0 : (int)Math.Round(s.Height);
        if (_result == null || _resultWidth != w || _resultHeight != h)
        {
            _result = _tree.Layout(new PaneRect(0, 0, w, h), Gap);
            _resultWidth = w;
            _resultHeight = h;
        }
        return _result;
    }

    private static Rect ToRect(PaneRect r) => new(r.X, r.Y, r.Width, r.Height);

    private PaneRect[] PaneRectsInt() => Result().Bounds;

    /// <summary>The whole of each pane, title bar included, in pane order.</summary>
    private Rect[] PaneBounds(Size? size = null)
    {
        var bounds = Result(size).Bounds;
        var list = new Rect[bounds.Length];
        for (int i = 0; i < list.Length; i++) list[i] = ToRect(bounds[i]);
        return list;
    }

    /// <summary>The whole of each pane in this panel's coordinates, title bar included (for tests).</summary>
    public Rect[] PaneRects => PaneBounds();

    /// <summary>The gaps between the panes, in this panel's coordinates (for tests).</summary>
    public Rect[] GapRects
    {
        get
        {
            var list = new List<Rect>();
            foreach (var d in Result().Dividers) list.Add(ToRect(d.Bounds));
            return list.ToArray();
        }
    }

    private Rect HeaderOf(Rect pane) => new(pane.X, pane.Y, pane.Width, HeaderHeight);
    private Rect ContentOf(Rect pane) => new(pane.X, pane.Y + HeaderHeight, pane.Width, Math.Max(0, pane.Height - HeaderHeight));

    private PaneDivider? DividerAt(Point p)
    {
        if (PaneCount < 2) return null;
        double slack = Math.Max(2, Gap / 2);
        var panes = PaneBounds();
        foreach (var d in Result().Dividers)
        {
            var zone = ToRect(d.Bounds);
            zone = d.Vertical ? zone.Inflate(new Thickness(slack, 0)) : zone.Inflate(new Thickness(0, slack));
            if (zone.Contains(p) && !InHeaderRow(p, panes)) return d;
        }
        return null;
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
        var size = new Size(double.IsInfinity(availableSize.Width) ? 0 : availableSize.Width, double.IsInfinity(availableSize.Height) ? 0 : availableSize.Height);
        var panes = PaneBounds(size);
        // Only the terminals on screen are measured: a hidden one keeps its size, and so its grid, until it is shown.
        foreach (var child in Children)
        {
            int index = IsChrome(child) ? -1 : IndexOfPane(child);
            if (index >= 0 && index < panes.Length) child.Measure(ContentOf(panes[index]).Size);
        }
        _backdrop.Measure(size);
        _zone.Measure(size);
        return size;
    }

    protected override Size ArrangeOverride(Size finalSize)
    {
        var panes = PaneBounds(finalSize);
        foreach (var child in Children)
        {
            int index = IsChrome(child) ? -1 : IndexOfPane(child);
            if (index >= 0 && index < panes.Length) child.Arrange(ContentOf(panes[index]));
        }
        _backdrop.Arrange(new Rect(finalSize));
        _zone.Arrange(new Rect(finalSize));
        _backdrop.InvalidateVisual();
        return finalSize;
    }

    protected override void OnSizeChanged(SizeChangedEventArgs e)
    {
        base.OnSizeChanged(e);
        _result = null;
        InvalidateMeasure();
    }

    // ---- painting --------------------------------------------------------------------

    private void Draw(DrawingContext ctx)
    {
        var t = ChromeTheme.Current;
        // The gaps show the window's own background, as on Windows (the tab strip's).
        ctx.FillRectangle(new SolidColorBrush(t.Background), new Rect(Bounds.Size));
        var leaves = _tree.Leaves();
        var panes = PaneBounds();
        bool many = leaves.Count > 1;
        for (int i = 0; i < panes.Length && i < leaves.Count; i++)
        {
            if (SlotOf(leaves[i]).Control == null && many) DrawEmpty(ctx, ContentOf(panes[i]), t);
            else ctx.FillRectangle(new SolidColorBrush(t.Background), ContentOf(panes[i]));
            if (many) DrawHeader(ctx, HeaderOf(panes[i]), leaves[i], i, t);
        }

        // A gap being dragged, with many panes: a line where it would go, the panes follow when it is let go.
        if (_dragPreview && _dragParent != null && DragDivider() is { } d)
        {
            double half = Gap / 2.0;
            var line = d.Vertical
                ? new Rect(_dragAt - half, d.Bounds.Y, Gap, d.Bounds.Height)
                : new Rect(d.Bounds.X, _dragAt - half, d.Bounds.Width, Gap);
            ctx.FillRectangle(new SolidColorBrush(t.Accent), line);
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
        // Clipped, as on Windows: in a small pane the words would run over the panes around it.
        using (ctx.PushClip(content)) ctx.DrawText(text, new Point(content.X + 16, content.Y + (content.Height - text.Height) / 2));
    }

    private void DrawHeader(DrawingContext ctx, Rect header, PaneNode leaf, int index, ChromeTheme t)
    {
        bool active = ReferenceEquals(leaf, _active);
        Color back = active ? t.Surface : index == _hoverHeader ? t.SurfaceAlt : t.Background;
        ctx.FillRectangle(new SolidColorBrush(back), header);
        if (active) ctx.FillRectangle(new SolidColorBrush(t.Accent), new Rect(header.X, header.Y, header.Width, 2));
        else ctx.DrawLine(new Pen(new SolidColorBrush(t.Border), 1), new Point(header.X, header.Y + 0.5), new Point(header.Right, header.Y + 0.5));

        var item = SlotOf(leaf).Item;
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

    /// <summary>The divider being dragged, as it is laid out now.</summary>
    private PaneDivider? DragDivider()
    {
        if (_dragParent == null) return null;
        foreach (var d in Result().Dividers)
            if (ReferenceEquals(d.Parent, _dragParent) && d.Index == _dragIndex) return d;
        return null;
    }

    private void OnPressedAnywhere(object? sender, PointerPressedEventArgs e)
    {
        if (!e.GetCurrentPoint(this).Properties.IsLeftButtonPressed) return;
        var p = e.GetPosition(this);
        // A press on a gap moves it; one that lands on a terminal, even right beside a gap, is the terminal's,
        // and makes its pane the active one (on Windows the terminal takes those clicks itself).
        if (OnSelf(e) && DividerAt(p) != null) return;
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
        var gap = props.IsLeftButtonPressed ? DividerAt(p) : null;
        if (gap != null)
        {
            if (e.ClickCount == 2)
            {
                PaneTree.Equalise(gap);
                _result = null;
                InvalidateMeasure();
                Redraw();
                LayoutChanged?.Invoke();
                e.Handled = true;
                return;
            }
            _dragParent = gap.Parent;
            _dragIndex = gap.Index;
            _dragPreview = PaneCount > 4;
            _dragAt = gap.Vertical ? (int)p.X : (int)p.Y;
            _dragMoved = false;
            e.Pointer.Capture(this);
            e.Handled = true;
            return;
        }
        int index = PaneAt(p);
        if (index < 0) return;
        if (props.IsLeftButtonPressed)
        {
            // A title bar can be picked up and put down somewhere else.
            if (PaneCount > 1 && HeaderOf(PaneBounds()[index]).Contains(p))
            {
                _pressPane = index;
                _pressPoint = p;
                e.Pointer.Capture(this);
            }
        }
        else if (props.IsRightButtonPressed && PaneCount > 1)
        {
            PaneMenuRequested?.Invoke(index, p);
            e.Handled = true;
        }
    }

    private void ApplyDrag(PaneDivider d, int at)
    {
        int before = at - Gap / 2 - d.Start;
        PaneTree.SetBeforeSize(d, before, d.Vertical ? MinPaneWidth : MinPaneHeight);
        _result = null;
        InvalidateMeasure();
        Redraw();
    }

    protected override void OnPointerMoved(PointerEventArgs e)
    {
        base.OnPointerMoved(e);
        var p = e.GetPosition(this);
        if (_dragParent != null)
        {
            var d = DragDivider();
            if (d == null) return;
            _dragAt = d.Vertical ? (int)p.X : (int)p.Y;
            _dragMoved = true;
            if (_dragPreview) Redraw();
            else ApplyDrag(d, _dragAt);
            return;
        }
        if (_pressPane >= 0 && e.GetCurrentPoint(this).Properties.IsLeftButtonPressed)
        {
            if (_dragPane < 0 && (Math.Abs(p.X - _pressPoint.X) >= 4 || Math.Abs(p.Y - _pressPoint.Y) >= 4)) _dragPane = _pressPane;
            if (_dragPane >= 0)
            {
                if (DropTargetAt(p, _dragPane, out int target, out var edge)) { ShowZone(target, edge); Cursor = MoveAll; }
                else { HideDropHint(); Cursor = Refuse; }
                return;
            }
        }
        var gap = DividerAt(p);
        Cursor = gap == null ? Cursor.Default : gap.Vertical ? WestEast : NorthSouth;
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
        if (_dragParent != null)
        {
            var d = DragDivider();
            bool preview = _dragPreview, moved = _dragMoved;
            int at = _dragAt;
            _dragParent = null;
            _dragIndex = -1;
            _dragPreview = false;
            e.Pointer.Capture(null);
            if (d != null && preview && moved) ApplyDrag(d, at);
            else Redraw();
            if (moved) LayoutChanged?.Invoke();
            return;
        }
        int pressed = _pressPane, dragged = _dragPane;
        _pressPane = -1;
        _dragPane = -1;
        if (pressed >= 0) e.Pointer.Capture(null);
        if (dragged < 0) return;
        Cursor = Cursor.Default;
        HideDropHint();
        if (DropTargetAt(e.GetPosition(this), dragged, out int target, out var edge)) MovePane(dragged, target, edge);
    }

    // Another window taking the mouse ends a drag: without this the gap would follow the pointer afterwards.
    protected override void OnPointerCaptureLost(PointerCaptureLostEventArgs e)
    {
        base.OnPointerCaptureLost(e);
        if (_dragParent != null)
        {
            _dragParent = null;
            _dragIndex = -1;
            _dragPreview = false;
            Redraw();
        }
        if (_pressPane >= 0 || _dragPane >= 0)
        {
            _pressPane = -1;
            _dragPane = -1;
            Cursor = Cursor.Default;
            HideDropHint();
        }
    }

    protected override void OnPointerExited(PointerEventArgs e)
    {
        base.OnPointerExited(e);
        if (_dragParent == null && _dragPane < 0) Cursor = Cursor.Default;
        if (_hoverHeader != -1) { _hoverHeader = -1; Redraw(); }
    }
}
