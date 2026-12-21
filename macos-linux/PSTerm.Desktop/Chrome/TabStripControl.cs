// PSTerm for macOS and Linux - TabStripControl.cs
// The session tabs of the Windows build (src/Core/Render/TabStrip.cs): tabs of one width that
// share the strip, an accent rule along the top of the selected tab, a connection-state dot, a
// close cross on the selected or hovered tab, an activity light on a background tab that printed
// something, a colour mark, and a "+" for a new connection. It scrolls when the tabs do not fit.
//
// Tab groups, as a browser's: tabs are put in a named, coloured group that stands in the row as one run
// behind a chip with the name. A click on the chip folds the group's tabs away (the selected tab and the
// tabs on screen stay), a right click opens its menu. A tab dragged along the row joins the group it lands
// inside and leaves it when moved out; it never joins a folded group. Connections dragged in from the
// session list show a marker in the gap where they would go (ShowDropMarker, GapAt).

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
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
    /// <summary>The group the tab belongs to (see TabGroup), or null. The tabs of a group lie next to each other.</summary>
    public TabGroup? Group;

    internal Rect Bounds;
    internal Rect CloseBounds;
}

/// <summary>
/// A named, coloured run of tabs, as a browser's tab groups: a chip with the name stands before its tabs, a click
/// on the chip folds them away, and they are drawn in the group's colour (src/Core/Render/TabStrip.cs, TabGroup).
/// </summary>
public sealed class TabGroup
{
    public string Title = "";
    public Color Colour = Color.FromRgb(91, 174, 255);
    /// <summary>The tabs are folded away, leaving the chip (a tab in front, or on screen, stays).</summary>
    public bool Collapsed;

    internal Rect Chip;

    /// <summary>The colours a group can have (Windows: $PSTermGroupColours), in the order a new group takes them.</summary>
    public static readonly (string Name, Color Colour)[] Colours =
    {
        ("Blue", Color.FromRgb(91, 174, 255)),
        ("Green", Color.FromRgb(76, 195, 138)),
        ("Orange", Color.FromRgb(245, 164, 66)),
        ("Purple", Color.FromRgb(167, 139, 250)),
        ("Red", Color.FromRgb(242, 107, 107)),
        ("Teal", Color.FromRgb(45, 212, 191)),
        ("Pink", Color.FromRgb(244, 114, 182)),
        ("Yellow", Color.FromRgb(229, 192, 58)),
    };

    /// <summary>The name of a colour of <see cref="Colours"/>, or "" for any other.</summary>
    public static string ColourName(Color colour)
    {
        foreach (var (name, c) in Colours) if (c == colour) return name;
        return "";
    }
}

public sealed class TabStripControl : Control
{
    private readonly List<StripItem> _items = new();
    private int _selected = -1;
    private int _hover = -1;
    private int _hoverClose = -1;
    private bool _hoverNew;
    private TabGroup? _hoverChip;
    private double _dropMarker = -1;
    private double _scroll;

    public double MaxTabWidth = 220;
    public double MinTabWidth = 100;
    private const double NewTabButtonWidth = 34;

    public event Action<StripItem?>? SelectedChanged;
    public event Action<StripItem>? CloseRequested;
    public event Action? NewTabRequested;
    /// <summary>Right-click on a tab (or null for the empty strip), with the point in control coordinates.</summary>
    public event Action<StripItem?, Point>? MenuRequested;
    /// <summary>Right-click on a group's chip, with the point in control coordinates.</summary>
    public event Action<TabGroup, Point>? GroupMenuRequested;
    /// <summary>A click on a group's chip folded its tabs away or showed them again.</summary>
    public event Action<TabGroup>? GroupToggled;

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
    public int IndexOf(StripItem item) => _items.IndexOf(item);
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
        // A tab folded away inside its group comes back with its group when it is chosen.
        if (next >= 0 && IsHidden(_items[next], next)) _items[next].Group!.Collapsed = false;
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
    /// A tab in a tab group moves with all the tabs of its group, so the groups stay in one piece.
    /// </summary>
    public void GatherShown()
    {
        // Blocks: a group is one block, any other tab a block of its own.
        var blocks = Blocks();
        int firstBlock = -1, next = 0;
        for (int b = 0; b < blocks.Count; b++)
        {
            if (!blocks[b].Any(i => i.Shown)) continue;
            if (firstBlock < 0) { firstBlock = b; next = b + 1; continue; }
            if (b != next)
            {
                var block = blocks[b];
                blocks.RemoveAt(b);
                blocks.Insert(next, block);
            }
            next++;
        }
        if (firstBlock < 0) return;
        var order = blocks.SelectMany(b => b).ToList();
        if (order.SequenceEqual(_items)) return;
        var selected = SelectedItem;
        _items.Clear();
        _items.AddRange(order);
        _selected = selected == null ? -1 : _items.IndexOf(selected);
        EnsureVisible(_selected);
        InvalidateVisual();
        TellReader();
    }

    private List<List<StripItem>> Blocks()
    {
        var blocks = new List<List<StripItem>>();
        TabGroup? previous = null;
        foreach (var item in _items)
        {
            if (item.Group != null && ReferenceEquals(item.Group, previous)) blocks[^1].Add(item);
            else blocks.Add(new List<StripItem> { item });
            previous = item.Group;
        }
        return blocks;
    }

    // ---- tab groups (src/Core/Render/TabStrip.cs) ----------------------------------

    /// <summary>The groups, in the order of their first tab.</summary>
    public IReadOnlyList<TabGroup> Groups
    {
        get
        {
            var list = new List<TabGroup>();
            foreach (var item in _items) if (item.Group != null && !list.Contains(item.Group)) list.Add(item.Group);
            return list;
        }
    }

    /// <summary>The tabs of a group, left to right.</summary>
    public IReadOnlyList<StripItem> ItemsOf(TabGroup group) => _items.Where(i => ReferenceEquals(i.Group, group)).ToList();

    /// <summary>The first colour no group has, then the colours again from the start.</summary>
    public Color NextGroupColour()
    {
        var used = Groups.Select(g => g.Colour).ToList();
        foreach (var (_, colour) in TabGroup.Colours) if (!used.Contains(colour)) return colour;
        return TabGroup.Colours[used.Count % TabGroup.Colours.Length].Colour;
    }

    /// <summary>Put these tabs in a new group, together behind the first of them, keeping their order. Null when none of them is in the strip.</summary>
    public TabGroup? CreateGroup(IEnumerable<StripItem> items, string title, Color? colour = null)
    {
        var wanted = new HashSet<StripItem>(items);
        var members = _items.Where(wanted.Contains).ToList();
        if (members.Count == 0) return null;
        var group = new TabGroup { Title = title ?? "", Colour = colour ?? NextGroupColour() };
        var selected = SelectedItem;
        int at = _items.IndexOf(members[0]);
        foreach (var m in members) _items.Remove(m);
        _items.InsertRange(Math.Min(at, _items.Count), members);
        foreach (var m in members) m.Group = group;
        _selected = selected == null ? -1 : _items.IndexOf(selected);
        ClampScroll();
        InvalidateVisual();
        TellReader();
        return group;
    }

    /// <summary>Put a tab at the end of a group.</summary>
    public void AddToGroup(StripItem item, TabGroup group)
    {
        int from = _items.IndexOf(item);
        if (from < 0 || ReferenceEquals(item.Group, group)) return;
        int last = _items.FindLastIndex(i => ReferenceEquals(i.Group, group));
        if (last < 0) return;
        var selected = SelectedItem;
        _items.RemoveAt(from);
        if (from < last) last--;
        _items.Insert(last + 1, item);
        item.Group = group;
        _selected = selected == null ? -1 : _items.IndexOf(selected);
        ClampScroll();
        InvalidateVisual();
        TellReader();
    }

    /// <summary>Take a tab out of its group; it goes to the place right after it.</summary>
    public void RemoveFromGroup(StripItem item)
    {
        var group = item.Group;
        if (group == null) return;
        int from = _items.IndexOf(item);
        int last = _items.FindLastIndex(i => ReferenceEquals(i.Group, group));
        item.Group = null;
        if (from >= 0 && from < last)
        {
            var selected = SelectedItem;
            _items.RemoveAt(from);
            _items.Insert(last, item);
            _selected = selected == null ? -1 : _items.IndexOf(selected);
        }
        ClampScroll();
        InvalidateVisual();
        TellReader();
    }

    /// <summary>Dissolve a group; its tabs stay where they are.</summary>
    public void Ungroup(TabGroup group)
    {
        foreach (var item in _items) if (ReferenceEquals(item.Group, group)) item.Group = null;
        ClampScroll();
        InvalidateVisual();
        TellReader();
    }

    /// <summary>Fold a group's tabs away or show them again, as a click on its chip does.</summary>
    public void ToggleGroup(TabGroup group)
    {
        SetCollapsed(group, !group.Collapsed);
        GroupToggled?.Invoke(group);
    }

    public void SetCollapsed(TabGroup group, bool collapsed)
    {
        if (group.Collapsed == collapsed) return;
        group.Collapsed = collapsed;
        ClampScroll();
        InvalidateVisual();
        TellReader();
    }

    /// <summary>The name, colour or fold of a group changed (the tabs stay where they are).</summary>
    public void GroupChanged()
    {
        ClampScroll();
        InvalidateVisual();
        TellReader();
    }

    /// <summary>
    /// Move a tab to a place in the row. It joins the group it lands inside (between two tabs of one group)
    /// and leaves its own group when it is moved out of it. Returns the place it ended up at.
    /// </summary>
    public int MoveItemToPlace(int from, int to)
    {
        if (from < 0 || from >= _items.Count) return from;
        to = Math.Clamp(to, 0, _items.Count - 1);
        if (from != to) Move(_items[from], to);
        return AdoptGroup(to);
    }

    private int AdoptGroup(int index)
    {
        var item = _items[index];
        var previous = index > 0 ? _items[index - 1].Group : null;
        var following = index + 1 < _items.Count ? _items[index + 1].Group : null;
        var old = item.Group;
        TabGroup? target = null;
        if (previous != null && ReferenceEquals(previous, following)) target = previous;
        else if (old != null && previous != null && ReferenceEquals(previous, old)) target = old;

        // Not into a folded group by a slip of the pointer: it goes behind it instead.
        if (target != null && target.Collapsed && !ReferenceEquals(target, old))
        {
            int last = index;
            for (int i = 0; i < _items.Count; i++) if (ReferenceEquals(_items[i].Group, target)) last = i;
            if (last > index)
            {
                var selected = SelectedItem;
                _items.RemoveAt(index);
                _items.Insert(last, item);
                _selected = selected == null ? -1 : _items.IndexOf(selected);
                index = last;
            }
            target = null;
        }
        item.Group = target;
        ClampScroll();
        InvalidateVisual();
        TellReader();
        return index;
    }

    /// <summary>Folded away inside its group: the selected tab and the tabs on screen stay.</summary>
    public bool IsFolded(StripItem item) => IsHidden(item, _items.IndexOf(item));

    private bool IsHidden(StripItem item, int index)
        => item.Group != null && item.Group.Collapsed && index != _selected && !item.Shown;

    /// <summary>Where a tab is in the row now: no width when it is folded away (for tests).</summary>
    public Rect TabRect(StripItem item) { LayoutTabs(); return item.Bounds; }

    /// <summary>Where a group's chip is in the row now (for tests).</summary>
    public Rect ChipRect(TabGroup group) { LayoutTabs(); return group.Chip; }

    /// <summary>The text on a group's chip: the name, or the name and how many tabs it holds while it is folded away.</summary>
    public string ChipText(TabGroup group)
    {
        if (!group.Collapsed) return group.Title;
        int count = _items.Count(i => ReferenceEquals(i.Group, group));
        return group.Title.Length == 0 ? count.ToString(CultureInfo.InvariantCulture) : group.Title + " (" + count + ")";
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
            // The chips of the groups take their room first; the tabs that are not folded away share the rest.
            int visible = 0;
            double chips = 0;
            TabGroup? previous = null;
            for (int i = 0; i < _items.Count; i++)
            {
                var item = _items[i];
                if (item.Group != null && !ReferenceEquals(item.Group, previous)) chips += ChipWidth(item.Group);
                previous = item.Group;
                if (!IsHidden(item, i)) visible++;
            }
            if (visible == 0) return MaxTabWidth;
            double available = Math.Max(0, Bounds.Width - NewTabButtonWidth - chips);
            return Math.Floor(Math.Clamp(available / visible, MinTabWidth, MaxTabWidth));
        }
    }

    /// <summary>The room a group's chip takes: its name, as wide as the name needs within limits.</summary>
    private double ChipWidth(TabGroup group)
    {
        const double pad = 10, min = 26, max = 150;
        string text = ChipText(group);
        if (text.Length == 0) return min + 4;
        var label = new FormattedText(text, CultureInfo.CurrentCulture, FlowDirection.LeftToRight, Face, ChromeTheme.UiFontSize, Brushes.Black);
        return Math.Clamp(Math.Ceiling(label.WidthIncludingTrailingWhitespace) + 2 * pad, min, max) + 4;
    }

    /// <summary>How wide all the chips and the tabs that are shown are together.</summary>
    private double ContentWidth()
    {
        double tab = TabWidth, x = 0;
        TabGroup? previous = null;
        for (int i = 0; i < _items.Count; i++)
        {
            var item = _items[i];
            if (item.Group != null && !ReferenceEquals(item.Group, previous)) x += ChipWidth(item.Group);
            previous = item.Group;
            if (!IsHidden(item, i)) x += tab;
        }
        return x;
    }

    private void LayoutTabs()
    {
        double width = TabWidth;
        double x = -_scroll;
        double close = 20;
        double h = Bounds.Height;
        TabGroup? previous = null;
        for (int i = 0; i < _items.Count; i++)
        {
            var item = _items[i];
            if (item.Group != null && !ReferenceEquals(item.Group, previous))
            {
                double chip = ChipWidth(item.Group);
                item.Group.Chip = new Rect(x, 0, chip, h);
                x += chip;
            }
            previous = item.Group;
            if (IsHidden(item, i))
            {
                item.Bounds = new Rect(x, 0, 0, h);
                item.CloseBounds = default;
                continue;
            }
            item.Bounds = new Rect(x, 0, width, h);
            item.CloseBounds = new Rect(x + width - close - 6, Math.Round((h - close) / 2), close, close);
            x += width;
        }
    }

    private void ClampScroll()
    {
        double viewport = Math.Max(0, Bounds.Width - NewTabButtonWidth);
        double max = Math.Max(0, ContentWidth() - viewport);
        _scroll = Math.Clamp(_scroll, 0, max);
    }

    private void EnsureVisible(int index)
    {
        if (index < 0 || index >= _items.Count) return;
        LayoutTabs();
        // Where the tab lies in the whole row, not in the part that is scrolled into view.
        double left = _items[index].Bounds.Left + _scroll, right = _items[index].Bounds.Right + _scroll;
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
            double afterTabs = ContentWidth() - _scroll;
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
                if (_items[i].Bounds.Width <= 0 || _items[i].Bounds.Right < 0 || _items[i].Bounds.Left > clip.Right) continue;
                DrawTab(ctx, _items[i], i, t);
            }
            DrawGroups(ctx, t);
            DrawChips(ctx, clip);
            DrawDropMarker(ctx, t);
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

    /// <summary>The name of each group, on a pill in the group's colour, at the head of its tabs.</summary>
    private void DrawChips(DrawingContext ctx, Rect clip)
    {
        TabGroup? previous = null;
        foreach (var item in _items)
        {
            var group = item.Group;
            bool first = group != null && !ReferenceEquals(group, previous);
            previous = group;
            if (!first) continue;
            var chip = group!.Chip;
            if (chip.Right < 0 || chip.Left > clip.Right) continue;
            var pill = new Rect(chip.Left + 3, 5, Math.Max(0, chip.Width - 6), Math.Max(0, Bounds.Height - 11));
            bool hot = ReferenceEquals(group, _hoverChip);
            Color fill = hot ? ChromeTheme.Blend(Colors.White, group.Colour, 0.18) : group.Colour;
            ctx.DrawRectangle(new SolidColorBrush(fill), null, pill, 6, 6);
            string text = ChipText(group);
            if (text.Length == 0) continue;
            Color ink = ChromeTheme.Luminance(fill) > 0.58 ? Color.FromRgb(20, 22, 28) : Colors.White;
            var label = new FormattedText(text, CultureInfo.CurrentCulture, FlowDirection.LeftToRight, Face, ChromeTheme.UiFontSize, new SolidColorBrush(ink))
            {
                MaxTextWidth = Math.Max(1, pill.Width - 4),
                MaxLineCount = 1,
                Trimming = TextTrimming.CharacterEllipsis,
                TextAlignment = TextAlignment.Center,
            };
            ctx.DrawText(label, new Point(pill.Left + 2, Math.Round(pill.Top + (pill.Height - label.Height) / 2)));
        }
    }

    /// <summary>A line where connections dragged from the session list would be put.</summary>
    private void DrawDropMarker(DrawingContext ctx, ChromeTheme t)
    {
        if (_dropMarker < 0) return;
        ctx.FillRectangle(new SolidColorBrush(t.Accent), new Rect(_dropMarker - 1, 3, 3, Math.Max(0, Bounds.Height - 7)));
    }

    private void DrawTab(DrawingContext ctx, StripItem item, int index, ChromeTheme t)
    {
        bool selected = index == _selected;
        bool hovered = index == _hover;
        double h = Bounds.Height;
        var r = item.Bounds;

        Color back = selected ? t.Surface : hovered ? t.SurfaceAlt : t.Background;
        ctx.FillRectangle(new SolidColorBrush(back), r);

        // A tab in a group is washed with the group's colour and has a line of it along its top.
        if (item.Group is { } group)
        {
            var g = group.Colour;
            ctx.FillRectangle(new SolidColorBrush(Color.FromArgb((byte)(selected ? 38 : 24), g.R, g.G, g.B)), r);
            ctx.FillRectangle(new SolidColorBrush(g), new Rect(r.Left, 0, r.Width, 3));
        }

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
                    // It joins the group it lands inside and leaves its own when moved out of it.
                    int over = TabAt(p);
                    int at = _items.IndexOf(_dragItem);
                    if (over >= 0 && over != at) MoveItemToPlace(at, over);
                }
                TabDragMoved?.Invoke(_dragItem, p);
                return;
            }
        }
        int hover = TabAt(p);
        var chip = hover < 0 ? ChipAt(p) : null;
        int close = hover >= 0 && _items[hover].CloseBounds.Contains(p) ? hover : -1;
        bool overNew = NewTabBounds.Contains(p);
        if (hover == _hover && close == _hoverClose && overNew == _hoverNew && ReferenceEquals(chip, _hoverChip)) return;
        if (hover != _hover || !ReferenceEquals(chip, _hoverChip))
        {
            ToolTip.SetIsOpen(this, false);
            string? tip = chip != null ? (chip.Title.Length == 0 ? "Group" : chip.Title) + ": click to " + (chip.Collapsed ? "show" : "fold away") + " its tabs, right-click for more"
                : hover >= 0 ? _items[hover].Tooltip : overNew ? "New connection" : null;
            ToolTip.SetTip(this, string.IsNullOrEmpty(tip) ? null : tip);
        }
        _hover = hover; _hoverClose = close; _hoverNew = overNew; _hoverChip = chip;
        InvalidateVisual();
    }

    protected override void OnPointerExited(PointerEventArgs e)
    {
        base.OnPointerExited(e);
        _hover = -1; _hoverClose = -1; _hoverNew = false; _hoverChip = null;
        ToolTip.SetTip(this, null);
        InvalidateVisual();
    }

    /// <summary>The group whose chip is under a point, or null.</summary>
    private TabGroup? ChipAt(Point p)
    {
        LayoutTabs();
        TabGroup? previous = null;
        foreach (var item in _items)
        {
            var group = item.Group;
            if (group != null && !ReferenceEquals(group, previous) && group.Chip.Contains(p) && p.X < Bounds.Width - NewTabButtonWidth) return group;
            previous = group;
        }
        return null;
    }

    // ---- connections dragged in from the session list ------------------------------------

    /// <summary>The place in the row (before the tab at that index) and the x of the gap for a point in the strip.</summary>
    public int GapAt(Point p, out double gapX)
    {
        LayoutTabs();
        gapX = 4;
        int index = _items.Count;
        TabGroup? previous = null;
        for (int i = 0; i < _items.Count; i++)
        {
            var item = _items[i];
            if (item.Group != null && !ReferenceEquals(item.Group, previous))
            {
                if (p.X < item.Group.Chip.Right) { gapX = item.Group.Chip.Left; return i; }
                gapX = item.Group.Chip.Right;
            }
            previous = item.Group;
            if (item.Bounds.Width <= 0) continue;
            if (p.X < item.Bounds.Left + item.Bounds.Width / 2) { gapX = item.Bounds.Left; return i; }
            gapX = item.Bounds.Right;
            index = i + 1;
        }
        return index;
    }

    /// <summary>Mark the place between tabs where connections dragged from the list would be put, for a point in this control; returns the place (before the tab at that index).</summary>
    public int ShowDropMarker(Point p)
    {
        int index = GapAt(p, out double x);
        if (_dropMarker != x) { _dropMarker = x; InvalidateVisual(); }
        return index;
    }

    public void HideDropMarker()
    {
        if (_dropMarker < 0) return;
        _dropMarker = -1;
        InvalidateVisual();
    }

    /// <summary>The marker is showing (for tests).</summary>
    public bool DropMarkerVisible => _dropMarker >= 0;
    /// <summary>Where the marker is, in this control's coordinates (for tests).</summary>
    public double DropMarkerX => _dropMarker;

    protected override void OnPointerPressed(PointerPressedEventArgs e)
    {
        base.OnPointerPressed(e);
        var p = e.GetPosition(this);
        var props = e.GetCurrentPoint(this).Properties;
        int index = TabAt(p);
        // A click on a group's chip folds its tabs away (or shows them); a right click opens its menu.
        if (index < 0 && !NewTabBounds.Contains(p) && ChipAt(p) is { } chip)
        {
            e.Handled = true;
            if (props.IsLeftButtonPressed) ToggleGroup(chip);
            else if (props.IsRightButtonPressed) GroupMenuRequested?.Invoke(chip, p);
            return;
        }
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
