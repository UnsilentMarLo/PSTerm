// PSTerm for macOS and Linux - SessionTreeView.cs
// The session list as the Windows build draws it (src/Core/Render/ThemedTree.cs): full-width rows
// in the surface colour, the selection bar, a chevron that folds a folder with one click, the
// Pinned and Detected serial ports sections in bold with an icon, separator lines with their label,
// and a button on the row under the pointer: "+" on a folder, a pin on a connection (a pinned
// connection always shows its pin). Put it in a ScrollViewer: it is as tall as its rows.
//
// Several rows can be picked at once, as in a file manager: Ctrl (Cmd on a Mac) toggles one, Shift picks
// everything between the row last clicked and this one, Ctrl+A picks every connection, and with CheckMode on
// a tick box in front of each row does it too (a box on a folder or a separator line stands for the
// connections under it). The picked rows are what Picked returns; Selected is only the row with the focus.

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Media;
using PSTerm.Desktop.Sessions;

using Avalonia.Automation.Peers;

namespace PSTerm.Desktop.Chrome;

public sealed class SessionTreeView : Control
{
    private List<SessionNode> _roots = new();
    private readonly List<SessionNode> _rows = new();
    private SessionNode? _selected;
    private SessionNode? _hot;
    private string? _hotButton;
    private ISet<string> _pinned = new HashSet<string>();

    // Several rows at once: the set is what is highlighted; _selected is the row with the focus.
    private readonly HashSet<SessionNode> _picked = new();
    private SessionNode? _anchor;          // where a Shift range starts: the row last clicked without Shift
    private SessionNode? _pendingNarrow;   // a plain click on one of several picked rows: narrow when released, unless dragged
    private bool _checkMode;
    private IReadOnlyList<SessionNode> _dragSet = Array.Empty<SessionNode>();

    public static readonly double RowHeight = Math.Round(ChromeTheme.Line * 1.55);
    public static readonly double IndentWidth = Math.Round(ChromeTheme.Line * 1.1);

    /// <summary>The key that toggles a row and picks all: Cmd on a Mac (Ctrl+click is a right click there), Ctrl elsewhere.</summary>
    private static KeyModifiers CommandKey => Platform.IsMac ? KeyModifiers.Meta : KeyModifiers.Control;

    /// <summary>Double-click or Enter on a row.</summary>
    public event Action<SessionNode>? Activated;
    /// <summary>The row with the focus changed.</summary>
    public event Action<SessionNode?>? SelectionChanged;
    /// <summary>The set of picked rows changed (also when one row replaces another).</summary>
    public event Action? SelectionSetChanged;
    /// <summary>F2 with several rows picked.</summary>
    public event Action? EditRequested;
    /// <summary>The "+" of a folder ("add") or the pin of a connection ("pin").</summary>
    public event Action<SessionNode, string>? ButtonClicked;
    public event Action<SessionNode?, Point>? MenuRequested;
    public event Action<SessionNode>? ExpandedChanged;
    public event Action<SessionNode>? DeleteRequested;
    /// <summary>F2 on a separator line.</summary>
    public event Action<SessionNode>? RenameRequested;
    /// <summary>Alt+Up (-1) or Alt+Down (1) on a row.</summary>
    public event Action<SessionNode, int>? MoveRequested;
    /// <summary>Asked while dragging: may the row be dropped there? Target null: the empty space below the rows.</summary>
    public Func<SessionNode, SessionNode?, DropPosition, bool>? DropQuery;
    /// <summary>Whether a row can be picked up at all.</summary>
    public Func<SessionNode, bool>? CanDrag;
    public event Action<SessionNode, SessionNode?, DropPosition>? Dropped;
    /// <summary>
    /// Asked while rows are dragged outside the list (over the tabs, the panes, the start page): whether the point
    /// there (in this control's coordinates) takes them. The host shows where they would land, and says yes or no.
    /// </summary>
    public Func<IReadOnlyList<SessionNode>, Point, bool>? OutsideQuery;
    /// <summary>The rows dragged out of the list were let go where <see cref="OutsideQuery"/> said yes; the point is in this control's coordinates.</summary>
    public event Action<IReadOnlyList<SessionNode>, Point>? DroppedOutside;
    /// <summary>The rows being dragged are back over the list, or let go, or the drag was cancelled: the host takes its markers away.</summary>
    public event Action? OutsideDragEnded;

    public SessionTreeView()
    {
        Focusable = true;
        ChromeTheme.Changed += InvalidateVisual;
    }

    /// <summary>The row with the focus (the last one clicked). With several picked, use <see cref="Picked"/>.</summary>
    public SessionNode? Selected => _selected;
    public IReadOnlyList<SessionNode> Roots => _roots;

    /// <summary>A row that can be one of several picked: a connection, a folder or a separator line.</summary>
    public static bool IsPickable(SessionNode node) => node.Kind is NodeKind.Profile or NodeKind.Folder or NodeKind.Separator;

    /// <summary>Show tick boxes in front of the rows.</summary>
    public bool CheckMode
    {
        get => _checkMode;
        set
        {
            if (_checkMode == value) return;
            _checkMode = value;
            InvalidateVisual();
        }
    }

    /// <summary>How many rows are picked: the picked set, or the row with the focus when that is a port or section.</summary>
    public int PickedCount => _picked.Count > 0 ? _picked.Count : _selected == null ? 0 : 1;

    /// <summary>The rows picked, in list order (rows inside a folded folder count).</summary>
    public IReadOnlyList<SessionNode> Picked
    {
        get
        {
            if (_picked.Count == 0) return _selected == null ? Array.Empty<SessionNode>() : new[] { _selected };
            var list = new List<SessionNode>();
            CollectPicked(_roots, list);
            return list;
        }
    }

    private void CollectPicked(IEnumerable<SessionNode> nodes, List<SessionNode> into)
    {
        foreach (var n in nodes)
        {
            if (_picked.Contains(n)) into.Add(n);
            if (n.Children.Count > 0) CollectPicked(n.Children, into);
        }
    }

    /// <summary>Whether a row is one of the picked ones (what is drawn highlighted).</summary>
    public bool IsPicked(SessionNode? node)
        => node != null && (_picked.Count > 0 ? _picked.Contains(node) : ReferenceEquals(node, _selected));

    /// <summary>The rows being dragged: all the picked ones when one of them is picked up. Valid while dragging and while Dropped is raised.</summary>
    public IReadOnlyList<SessionNode> DragSet => _dragSet;

    /// <summary>Pick these rows and put the focus on one of them.</summary>
    public void SetPicked(IEnumerable<SessionNode> nodes, SessionNode? lead)
    {
        _picked.Clear();
        foreach (var n in nodes) if (IsPickable(n)) _picked.Add(n);
        _anchor = lead;
        _pendingNarrow = null;
        MoveFocusTo(lead);
        InvalidateVisual();
        SelectionSetChanged?.Invoke();
    }

    /// <summary>Show a new list, keeping the picked rows (and the focus) on the same entries where they are still there.</summary>
    public void SetNodes(List<SessionNode> roots, ISet<string> pinnedIds)
    {
        string? selectedKey = _selected == null ? null : KeyOf(_selected);
        string? selectedTag = _selected?.Tag;
        string? anchorKey = _anchor == null ? null : KeyOf(_anchor);
        var pickedKeys = _picked.Select(KeyOf).ToHashSet(StringComparer.Ordinal);
        _roots = roots;
        _pinned = pinnedIds;
        _hot = null;
        _selected = null;
        _anchor = null;
        _pendingNarrow = null;
        _picked.Clear();
        Flatten();
        // A pinned connection is in the list twice: the key tells the two rows apart.
        var found = new Dictionary<string, SessionNode>(StringComparer.Ordinal);
        IndexByKey(_roots, found);
        if (selectedKey != null && found.TryGetValue(selectedKey, out var s)) _selected = s;
        else if (selectedTag != null) _selected = FindByTag(_roots, selectedTag);
        foreach (var key in pickedKeys) if (found.TryGetValue(key, out var n) && IsPickable(n)) _picked.Add(n);
        if (anchorKey != null && found.TryGetValue(anchorKey, out var a)) _anchor = a;
        InvalidateMeasure();
        InvalidateVisual();
        Peer?.Refresh();
    }

    private static string KeyOf(SessionNode node) => node.Tag + (node.Parent?.Kind == NodeKind.PinnedSection ? "#pinned" : "");

    private static void IndexByKey(IEnumerable<SessionNode> nodes, Dictionary<string, SessionNode> into)
    {
        foreach (var n in nodes)
        {
            into.TryAdd(KeyOf(n), n);
            IndexByKey(n.Children, into);
        }
    }

    // ---- for screen readers (Accessibility.cs) ----

    protected override AutomationPeer OnCreateAutomationPeer() => new SessionTreePeer(this);
    private SessionTreePeer? Peer => ControlAutomationPeer.FromElement(this) as SessionTreePeer;

    /// <summary>Where a node's row is, or nothing when it is inside a closed folder.</summary>
    internal Rect RowPlace(SessionNode node) { int i = _rows.IndexOf(node); return i < 0 ? default : RowRect(i); }

    /// <summary>Add a row to the picked ones, or take it out (for screen readers).</summary>
    internal void TogglePicked(SessionNode node) { if (IsPickable(node)) TogglePick(node); }

    /// <summary>Open a connection or port, as a double click does.</summary>
    internal void Activate(SessionNode node) { if (node.Kind is NodeKind.Profile or NodeKind.Port) Activated?.Invoke(node); }

    private static SessionNode? FindByTag(List<SessionNode> nodes, string tag)
    {
        foreach (var n in nodes)
        {
            if (n.Tag == tag) return n;
            var below = FindByTag(n.Children, tag);
            if (below != null) return below;
        }
        return null;
    }

    /// <summary>Make this row the only one picked, with the focus on it.</summary>
    public void Select(SessionNode? node, bool raise = true)
    {
        bool only = node == null || !IsPickable(node) ? _picked.Count == 0 : _picked.Count == 1 && _picked.Contains(node);
        if (ReferenceEquals(node, _selected) && only) return;
        _picked.Clear();
        if (node != null && IsPickable(node)) _picked.Add(node);
        _anchor = node;
        _pendingNarrow = null;
        MoveFocusTo(node, raise);
        InvalidateVisual();
        if (raise) SelectionSetChanged?.Invoke();
    }

    /// <summary>Put the focus on a row without touching what is picked.</summary>
    private void MoveFocusTo(SessionNode? node, bool raise = true)
    {
        if (ReferenceEquals(node, _selected)) return;
        _selected = node;
        // A selected row inside a folded folder: open the folders above it.
        for (var p = node?.Parent; p != null; p = p.Parent)
            if (!p.Expanded) { p.Expanded = true; ExpandedChanged?.Invoke(p); Flatten(); InvalidateMeasure(); }
        ScrollToNode(node);
        InvalidateVisual();
        if (raise) SelectionChanged?.Invoke(node);
    }

    // ---- picking several (ThemedTree.cs: TogglePick, PickRange, PickAllConnections, NarrowSelection) ----

    /// <summary>Ctrl-click: this row in or out, the others as they are. It becomes where a range starts.</summary>
    private void TogglePick(SessionNode node)
    {
        if (!_picked.Remove(node)) _picked.Add(node);
        _anchor = node;
        _pendingNarrow = null;
        MoveFocusTo(node);
        InvalidateVisual();
        SelectionSetChanged?.Invoke();
    }

    /// <summary>
    /// Shift-click: every row from where the last plain click or Ctrl-click was to this one, as in a file manager.
    /// The start stays put, so a second Shift-click further up or down changes the range, not where it begins.
    /// With Ctrl as well, the range is added to what is picked already.
    /// </summary>
    private void PickRange(SessionNode to, bool add)
    {
        var from = _anchor ?? _selected ?? to;
        int a = _rows.IndexOf(from), b = _rows.IndexOf(to);
        if (b < 0) return;
        if (a < 0) a = b;                       // the start is folded away: begin at this row
        if (a > b) (a, b) = (b, a);
        if (!add) _picked.Clear();
        for (int i = a; i <= b; i++) if (IsPickable(_rows[i])) _picked.Add(_rows[i]);
        _anchor ??= from;
        _pendingNarrow = null;
        MoveFocusTo(to);
        InvalidateVisual();
        SelectionSetChanged?.Invoke();
    }

    /// <summary>Every connection in the list (the second row of a pinned one left out).</summary>
    public void PickAllConnections()
    {
        _picked.Clear();
        void Walk(IEnumerable<SessionNode> nodes)
        {
            foreach (var n in nodes)
            {
                if (n.Kind == NodeKind.Profile) _picked.Add(n);
                if (n.Children.Count > 0 && !n.IsSection) Walk(n.Children);
            }
        }
        Walk(_roots);
        _anchor ??= _selected;
        _pendingNarrow = null;
        if (_selected == null) MoveFocusTo(Picked.FirstOrDefault());
        InvalidateVisual();
        SelectionSetChanged?.Invoke();
    }

    /// <summary>A plain click on one of several picked rows, released without a drag: that row alone.</summary>
    private void NarrowToPending()
    {
        if (_pendingNarrow == null) return;
        var only = _pendingNarrow;
        _pendingNarrow = null;
        _picked.Clear();
        _picked.Add(only);
        _anchor = only;
        MoveFocusTo(only);
        InvalidateVisual();
        SelectionSetChanged?.Invoke();
    }

    /// <summary>Back to one picked row: the one with the focus, or the first that is picked.</summary>
    public void NarrowSelection()
    {
        var keep = _selected;
        if (keep == null || !_picked.Contains(keep)) keep = Picked.FirstOrDefault();
        _picked.Clear();
        if (keep != null && IsPickable(keep)) _picked.Add(keep);
        _anchor = keep;
        _pendingNarrow = null;
        MoveFocusTo(keep);
        InvalidateVisual();
        SelectionSetChanged?.Invoke();
    }

    // ---- the tick boxes: a folder or a separator stands for the connections under it ----

    private static void AddProfilesBelow(SessionNode node, List<SessionNode> into)
    {
        foreach (var child in node.Children)
        {
            if (child.Kind == NodeKind.Profile) into.Add(child);
            else if (child.Kind == NodeKind.Folder) AddProfilesBelow(child, into);
        }
    }

    /// <summary>The connections a tick box on this row stands for: a folder's, or a separator's down to the next one.</summary>
    private List<SessionNode> ConnectionsUnder(SessionNode node)
    {
        var list = new List<SessionNode>();
        if (node.Kind == NodeKind.Folder) AddProfilesBelow(node, list);
        else if (node.Kind == NodeKind.Separator)
        {
            var siblings = node.Parent?.Children ?? _roots;
            int at = siblings.IndexOf(node);
            for (int i = at + 1; at >= 0 && i < siblings.Count; i++)
            {
                var s = siblings[i];
                if (s.Kind == NodeKind.Separator) break;
                if (s.Kind == NodeKind.Profile) list.Add(s);
                else if (s.Kind == NodeKind.Folder) AddProfilesBelow(s, list);
            }
        }
        return list;
    }

    /// <summary>0 none picked, 1 some, 2 all: for what a tick box shows.</summary>
    private int CheckStateOf(SessionNode node)
    {
        if (node.Kind == NodeKind.Profile) return _picked.Contains(node) ? 2 : 0;
        var under = ConnectionsUnder(node);
        if (under.Count == 0) return _picked.Contains(node) ? 2 : 0;
        int n = under.Count(_picked.Contains);
        return n == 0 ? 0 : n == under.Count ? 2 : 1;
    }

    private void ToggleChecked(SessionNode node)
    {
        var under = node.Kind == NodeKind.Profile ? null : ConnectionsUnder(node);
        if (under == null || under.Count == 0) { TogglePick(node); return; }
        bool all = CheckStateOf(node) == 2;
        foreach (var c in under) { if (all) _picked.Remove(c); else _picked.Add(c); }
        // The tick stands for the connections; the folder or line itself is not picked with them.
        _picked.Remove(node);
        _anchor = node;
        _pendingNarrow = null;
        MoveFocusTo(node);
        InvalidateVisual();
        SelectionSetChanged?.Invoke();
    }

    private static double CheckSize => Math.Max(12, Math.Round(RowHeight / 2));

    private Rect CheckRect(SessionNode node, Rect row)
        => new(IndentWidth * node.Level + IndentWidth, row.Top + (RowHeight - CheckSize) / 2, CheckSize, CheckSize);

    private double CheckSpace(SessionNode node) => _checkMode && IsPickable(node) ? CheckSize + 6 : 0;

    private bool CheckHit(SessionNode node, Rect row, Point p)
        => _checkMode && IsPickable(node) && CheckRect(node, row).Inflate(new Thickness(4, 3)).Contains(p);

    private static string CheckTip(SessionNode node) => node.Kind switch
    {
        NodeKind.Folder => "Select every connection in this folder",
        NodeKind.Separator => "Select the connections below this line, down to the next line",
        _ => "Select this connection",
    };

    private void DrawCheck(DrawingContext ctx, Rect r, int state, bool onSelection, ChromeTheme t)
    {
        if (state == 0)
        {
            ctx.DrawRectangle(null, new Pen(new SolidColorBrush(onSelection ? t.Text : t.TextMuted), 1.4), r.Deflate(0.7), 3, 3);
            return;
        }
        ctx.DrawRectangle(new SolidColorBrush(t.Accent), null, r, 3, 3);
        var ink = new Pen(new SolidColorBrush(t.AccentText), Math.Max(1.6, r.Width / 7), lineCap: PenLineCap.Round, lineJoin: PenLineJoin.Round);
        var g = new StreamGeometry();
        using (var c = g.Open())
        {
            if (state == 2)
            {
                c.BeginFigure(new Point(r.Left + r.Width * 0.24, r.Top + r.Height * 0.54), false);
                c.LineTo(new Point(r.Left + r.Width * 0.43, r.Top + r.Height * 0.72));
                c.LineTo(new Point(r.Left + r.Width * 0.77, r.Top + r.Height * 0.30));
            }
            else
            {
                c.BeginFigure(new Point(r.Left + r.Width * 0.27, r.Top + r.Height * 0.5), false);
                c.LineTo(new Point(r.Left + r.Width * 0.73, r.Top + r.Height * 0.5));
            }
            c.EndFigure(false);
        }
        ctx.DrawGeometry(null, ink, g);
    }

    private void Flatten()
    {
        _rows.Clear();
        void Walk(List<SessionNode> nodes)
        {
            foreach (var n in nodes)
            {
                _rows.Add(n);
                if (n.Expanded) Walk(n.Children);
            }
        }
        Walk(_roots);
    }

    public IReadOnlyList<SessionNode> VisibleRows => _rows;

    protected override Size MeasureOverride(Size availableSize)
        => new(0, _rows.Count * RowHeight + 4);

    private void ScrollToNode(SessionNode? node)
    {
        int index = node == null ? -1 : _rows.IndexOf(node);
        if (index >= 0) this.BringIntoView(new Rect(0, index * RowHeight, Bounds.Width, RowHeight));
    }

    // ---- geometry (ThemedTree.cs) --------------------------------------------------

    private double ButtonSize => Math.Max(16, RowHeight - 6);
    private Rect RowRect(int index) => new(0, index * RowHeight, Bounds.Width, RowHeight);

    private Rect ChevronRect(SessionNode node, Rect row)
    {
        double indent = IndentWidth * node.Level;
        double size = Math.Max(10, Math.Floor(RowHeight / 2));
        return new Rect(indent + (IndentWidth - size) / 2, row.Top + (RowHeight - size) / 2, size, size);
    }

    private Rect ButtonRect(Rect row)
    {
        double size = ButtonSize;
        return new Rect(row.Right - size - 6, row.Top + (RowHeight - size) / 2, size, size);
    }

    private static string? ButtonFor(SessionNode node) => node.Kind switch
    {
        NodeKind.Folder => "add",
        NodeKind.Profile => "pin",
        _ => null,
    };

    private bool IsPinned(SessionNode node) => node.Kind == NodeKind.Profile && _pinned.Contains(node.Value);

    private bool ButtonVisible(SessionNode node)
    {
        string? button = ButtonFor(node);
        if (button == null) return false;
        if (ReferenceEquals(node, _hot) || ReferenceEquals(node, _selected)) return true;
        return button == "pin" && IsPinned(node);
    }

    // ---- painting ------------------------------------------------------------------

    private static readonly Typeface Face = new(FontFamily.Default);
    private static readonly Typeface Bold = new(FontFamily.Default, FontStyle.Normal, FontWeight.Bold);

    private static FormattedText Label(string text, Typeface face, Color colour, double maxWidth)
        => new(text, CultureInfo.CurrentCulture, FlowDirection.LeftToRight, face, ChromeTheme.UiFontSize, new SolidColorBrush(colour))
        {
            MaxTextWidth = Math.Max(1, maxWidth),
            MaxLineCount = 1,
            Trimming = TextTrimming.CharacterEllipsis,
        };

    // Only the rows in view are drawn, so a scroll has to draw again.
    protected override void OnAttachedToVisualTree(VisualTreeAttachmentEventArgs e)
    {
        base.OnAttachedToVisualTree(e);
        if (Parent is ScrollViewer sv) sv.ScrollChanged += OnScrolled;
    }

    protected override void OnDetachedFromVisualTree(VisualTreeAttachmentEventArgs e)
    {
        base.OnDetachedFromVisualTree(e);
        if (Parent is ScrollViewer sv) sv.ScrollChanged -= OnScrolled;
    }

    private void OnScrolled(object? sender, ScrollChangedEventArgs e) => InvalidateVisual();

    private (double Top, double Bottom) Viewport()
    {
        // Only the rows the scroll viewer shows are drawn.
        if (Parent is ScrollViewer sv) return (sv.Offset.Y, sv.Offset.Y + sv.Viewport.Height);
        return (0, Bounds.Height);
    }

    public override void Render(DrawingContext ctx)
    {
        var t = ChromeTheme.Current;
        ctx.FillRectangle(new SolidColorBrush(t.Surface), new Rect(Bounds.Size));
        var (top, bottom) = Viewport();
        int first = Math.Max(0, (int)(top / RowHeight));
        int last = Math.Min(_rows.Count - 1, (int)(bottom / RowHeight) + 1);
        for (int i = first; i <= last; i++) DrawRow(ctx, _rows[i], RowRect(i), t);
        DrawDropMark(ctx, t);
    }

    /// <summary>Where a drop would land: a frame round the row it goes into, or a line in the gap it goes to.</summary>
    private void DrawDropMark(DrawingContext ctx, ChromeTheme t)
    {
        if (_drag == null || !_dropAllowed) return;
        var accent = new SolidColorBrush(t.Accent);
        if (_dropTarget == null)
        {
            // The empty space: the top level. A line under the last row.
            double y = Math.Max(0, _rows.Count * RowHeight - 1);
            ctx.FillRectangle(accent, new Rect(0, y, Bounds.Width, 2));
            return;
        }
        int index = _rows.IndexOf(_dropTarget);
        if (index < 0) return;
        var row = RowRect(index);
        if (_dropPosition == DropPosition.Into)
        {
            ctx.DrawRectangle(null, new Pen(accent, 1.5), row.Deflate(1.5), 3, 3);
            return;
        }
        double left = IndentWidth * _dropTarget.Level + IndentWidth - 4;
        double lineY = _dropPosition == DropPosition.Before ? row.Top : row.Bottom - 2;
        ctx.FillRectangle(accent, new Rect(left, lineY, Math.Max(0, row.Width - left), 2));
        ctx.DrawEllipse(accent, null, new Point(left, lineY + 1), 3, 3);
    }

    // ---- drag and drop -------------------------------------------------------------

    private SessionNode? _press;
    private Point _pressPoint;
    private SessionNode? _drag;
    private SessionNode? _dropTarget;
    private DropPosition _dropPosition;
    private bool _dropAllowed;
    private SessionNode? _hoverFolder;
    private DateTime _hoverSince;

    /// <summary>True while a row is being dragged.</summary>
    public bool IsDragging => _drag != null;

    /// <summary>
    /// A folder row takes a drop in its middle half and has gaps in its top and bottom quarters; any other row
    /// is split in two. An open folder's bottom gap is its first place inside, so that is Into.
    /// </summary>
    private DropPosition PositionAt(SessionNode? target, Point p, int index)
    {
        if (target == null || target.IsSection || target.Parent?.IsSection == true || target.Kind == NodeKind.Port) return DropPosition.Into;
        double y = p.Y - index * RowHeight, h = RowHeight;
        if (target.Kind == NodeKind.Folder)
        {
            if (y < h / 4) return DropPosition.Before;
            if (y >= h - h / 4) return target.Expanded && target.Children.Count > 0 ? DropPosition.Into : DropPosition.After;
            return DropPosition.Into;
        }
        return y < h / 2 ? DropPosition.Before : DropPosition.After;
    }

    // Dragged out of the list sideways: over the tabs or the panes, where connections open.
    private bool _outside;
    private bool _outsideTakes;

    private bool IsOutside(Point p) => p.X < 0 || p.X >= Bounds.Width;

    /// <summary>A row that can be dragged out of the list to open it: a connection (also one in the Pinned section) or a folder.</summary>
    private bool CanPickUp(SessionNode node)
        => CanDrag?.Invoke(node) == true || (OutsideQuery != null && node.Kind is NodeKind.Profile or NodeKind.Folder);

    private void LeaveOutside()
    {
        if (!_outside) return;
        _outside = false;
        _outsideTakes = false;
        Cursor = new Cursor(StandardCursorType.No);
        OutsideDragEnded?.Invoke();
    }

    private void UpdateDrop(Point p)
    {
        if (_drag != null && OutsideQuery != null && IsOutside(p))
        {
            // Not a move inside the list: nothing is marked in it, and the host says whether the point takes the rows.
            _outside = true;
            _hoverFolder = null;
            _outsideTakes = OutsideQuery(_dragSet, p);
            bool changed = _dropTarget != null || _dropAllowed;
            _dropTarget = null;
            _dropAllowed = false;
            Cursor = new Cursor(_outsideTakes ? StandardCursorType.DragCopy : StandardCursorType.No);
            if (changed) InvalidateVisual();
            return;
        }
        LeaveOutside();
        // Near the top or bottom edge the list scrolls, so a drop can reach rows out of sight.
        if (Parent is ScrollViewer sv)
        {
            double top = sv.Offset.Y, bottom = top + sv.Viewport.Height;
            if (p.Y < top + RowHeight / 2 && top > 0) sv.Offset = new Vector(sv.Offset.X, Math.Max(0, top - RowHeight / 2));
            else if (p.Y > bottom - RowHeight / 2) sv.Offset = new Vector(sv.Offset.X, top + RowHeight / 2);
        }
        int index = RowAt(p);
        var target = index >= 0 ? _rows[index] : null;
        var position = PositionAt(target, p, index);
        bool allowed = _drag != null && DropQuery?.Invoke(_drag, target, position) == true;

        // Hovering a closed folder opens it, so a drop can reach what is inside.
        if (allowed && target is { Kind: NodeKind.Folder, Expanded: false } && target.Children.Count > 0)
        {
            var now = DateTime.UtcNow;
            if (!ReferenceEquals(_hoverFolder, target)) { _hoverFolder = target; _hoverSince = now; }
            else if ((now - _hoverSince).TotalMilliseconds > 700) Toggle(target);
        }
        else _hoverFolder = null;

        if (ReferenceEquals(target, _dropTarget) && position == _dropPosition && allowed == _dropAllowed) return;
        _dropTarget = target;
        _dropPosition = position;
        _dropAllowed = allowed;
        Cursor = allowed ? new Cursor(StandardCursorType.DragMove) : new Cursor(StandardCursorType.No);
        InvalidateVisual();
    }

    private void EndDrag(bool keepSet = false)
    {
        _press = null;
        if (_drag == null) return;
        _drag = null;
        LeaveOutside();
        if (!keepSet) _dragSet = Array.Empty<SessionNode>();
        _dropTarget = null;
        _dropAllowed = false;
        _hoverFolder = null;
        Cursor = Cursor.Default;
        InvalidateVisual();
    }

    protected override void OnPointerReleased(PointerReleasedEventArgs e)
    {
        base.OnPointerReleased(e);
        var source = _drag;
        var at = e.GetPosition(this);
        if (source != null) UpdateDrop(at);
        var target = _dropTarget;
        var position = _dropPosition;
        bool allowed = _dropAllowed;
        bool takenOutside = source != null && _outside && _outsideTakes;
        var set = _dragSet;
        // A plain click on one of several picked rows that was not dragged: that row alone, now.
        var narrow = source == null ? _pendingNarrow : null;
        e.Pointer.Capture(null);
        EndDrag(keepSet: true);
        _pendingNarrow = narrow;
        NarrowToPending();
        if (takenOutside)
        {
            try { DroppedOutside?.Invoke(set, at); }
            finally { _dragSet = Array.Empty<SessionNode>(); }
        }
        else if (source != null && allowed)
        {
            _dragSet = set;
            try { Dropped?.Invoke(source, target, position); }
            finally { _dragSet = Array.Empty<SessionNode>(); }
        }
        else _dragSet = Array.Empty<SessionNode>();
    }

    protected override void OnPointerCaptureLost(PointerCaptureLostEventArgs e)
    {
        base.OnPointerCaptureLost(e);
        _pendingNarrow = null;
        EndDrag();
    }

    /// <summary>The picked rows that can be moved, without any whose folder is moved with them anyway.</summary>
    private List<SessionNode> DraggableSelection()
    {
        var list = new List<SessionNode>();
        foreach (var n in Picked)
        {
            if (!IsPickable(n) || !CanPickUp(n)) continue;
            bool inside = false;
            for (var up = n.Parent; up != null; up = up.Parent) if (_picked.Contains(up)) { inside = true; break; }
            if (!inside) list.Add(n);
        }
        return list;
    }

    private void DrawRow(DrawingContext ctx, SessionNode node, Rect row, ChromeTheme t)
    {
        bool selected = IsPicked(node);
        bool hot = ReferenceEquals(node, _hot);
        Color back = selected ? t.Selection : hot ? t.FieldHover : t.Surface;
        ctx.FillRectangle(new SolidColorBrush(back), row);

        double indent = IndentWidth * node.Level;
        double textLeft = indent + IndentWidth;

        if (node.Kind == NodeKind.Separator)
        {
            // The line starts after the tick box, not under it.
            double lineLeft = textLeft - IndentWidth / 2;
            if (CheckSpace(node) > 0)
            {
                DrawCheck(ctx, CheckRect(node, row), CheckStateOf(node), selected, t);
                textLeft += CheckSpace(node);
                lineLeft = textLeft - 2;
            }
            // A line across, with its label (if any) in the middle of it.
            double mid = Math.Round(row.Top + row.Height / 2) + 0.5;
            var pen = new Pen(new SolidColorBrush(selected ? t.Text : t.Border), 1);
            double lineRight = row.Right - 8;
            if (node.Text.Length == 0) ctx.DrawLine(pen, new Point(lineLeft, mid), new Point(lineRight, mid));
            else
            {
                var label = Label(node.Text, Face, selected ? t.Text : t.TextMuted, Math.Max(10, lineRight - textLeft - 24));
                ctx.DrawLine(pen, new Point(lineLeft, mid), new Point(textLeft + 8, mid));
                ctx.DrawText(label, new Point(textLeft + 12, Math.Round(row.Top + (row.Height - label.Height) / 2)));
                double after = textLeft + 16 + label.Width;
                if (after < lineRight) ctx.DrawLine(pen, new Point(after, mid), new Point(lineRight, mid));
            }
            return;
        }

        if (node.Children.Count > 0)
            DrawChevron(ctx, ChevronRect(node, row), node.Expanded, selected ? t.Text : t.TextMuted);

        if (CheckSpace(node) > 0)
        {
            DrawCheck(ctx, CheckRect(node, row), CheckStateOf(node), selected, t);
            textLeft += CheckSpace(node);
        }

        if (node.IsSection)
        {
            Icons.Draw(ctx, node.Kind == NodeKind.PinnedSection ? "pin" : "port", new Rect(textLeft - 2, row.Top, RowHeight - 4, row.Height), t.Accent, Math.Round(RowHeight * 0.62), 1.4);
            textLeft += RowHeight - 4;
        }
        else if (node.Kind == NodeKind.Port)
        {
            Icons.Draw(ctx, "port", new Rect(textLeft - 2, row.Top, RowHeight - 4, row.Height), t.Success, Math.Round(RowHeight * 0.62), 1.4);
            textLeft += RowHeight - 4;
        }

        Color fore = selected ? t.Text : node.Kind == NodeKind.Folder || node.IsSection ? t.TextMuted : t.Text;
        double right = row.Right - 8;
        bool button = ButtonVisible(node);
        if (button) right = ButtonRect(row).Left - 4;

        var text = Label(node.Text, node.IsSection ? Bold : Face, fore, right - textLeft);
        ctx.DrawText(text, new Point(Math.Round(textLeft), Math.Round(row.Top + (row.Height - text.Height) / 2)));

        if (button) DrawButton(ctx, node, row, t);
    }

    private void DrawButton(DrawingContext ctx, SessionNode node, Rect row, ChromeTheme t)
    {
        var r = ButtonRect(row);
        string button = ButtonFor(node)!;
        bool over = ReferenceEquals(node, _hot) && _hotButton == button;
        if (over) ctx.DrawRectangle(new SolidColorBrush(t.Border), null, r, 4, 4);
        Color ink = over ? t.Text : t.TextMuted;
        if (button == "add") Icons.Draw(ctx, "new", r, ink, Math.Round(r.Height * 0.7), 1.5);
        else
        {
            bool pinned = IsPinned(node);
            Icons.Draw(ctx, pinned ? "pinned" : "pin", r, pinned ? t.Accent : ink, Math.Round(r.Height * 0.8), 1.4);
        }
    }

    private static void DrawChevron(DrawingContext ctx, Rect b, bool expanded, Color colour)
    {
        double cx = b.Left + b.Width / 2, cy = b.Top + b.Height / 2, r = b.Width * 0.26;
        var pen = new Pen(new SolidColorBrush(colour), Math.Max(1.3, b.Width / 9), lineCap: PenLineCap.Round, lineJoin: PenLineJoin.Round);
        var g = new StreamGeometry();
        using (var c = g.Open())
        {
            if (expanded)
            {
                c.BeginFigure(new Point(cx - r, cy - r * 0.5), false);
                c.LineTo(new Point(cx, cy + r * 0.5));
                c.LineTo(new Point(cx + r, cy - r * 0.5));
            }
            else
            {
                c.BeginFigure(new Point(cx - r * 0.5, cy - r), false);
                c.LineTo(new Point(cx + r * 0.5, cy));
                c.LineTo(new Point(cx - r * 0.5, cy + r));
            }
            c.EndFigure(false);
        }
        ctx.DrawGeometry(null, pen, g);
    }

    // ---- mouse and keys --------------------------------------------------------------

    private int RowAt(Point p)
    {
        int index = (int)(p.Y / RowHeight);
        return p.Y >= 0 && index < _rows.Count ? index : -1;
    }

    protected override void OnPointerMoved(PointerEventArgs e)
    {
        base.OnPointerMoved(e);
        var p = e.GetPosition(this);
        if (_press != null && _drag == null && e.GetCurrentPoint(this).Properties.IsLeftButtonPressed
            && Math.Abs(p.X - _pressPoint.X) + Math.Abs(p.Y - _pressPoint.Y) > 5)
        {
            _drag = _press;
            _pendingNarrow = null;
            // One of several picked rows is picked up: they all go.
            var together = _picked.Count > 1 && _picked.Contains(_press) ? DraggableSelection() : new List<SessionNode>();
            _dragSet = together.Count > 0 ? together : new[] { _press };
            ToolTip.SetIsOpen(this, false);
            ToolTip.SetTip(this, null);
        }
        if (_drag != null) { UpdateDrop(p); return; }
        int index = RowAt(p);
        var node = index >= 0 ? _rows[index] : null;
        string? button = null;
        if (node != null && ButtonFor(node) != null && ButtonVisible(node) && ButtonRect(RowRect(index)).Contains(p))
            button = ButtonFor(node);
        else if (node != null && CheckHit(node, RowRect(index), p))
            button = "check";
        if (ReferenceEquals(node, _hot) && button == _hotButton) return;
        bool rowChanged = !ReferenceEquals(node, _hot);
        _hot = node;
        _hotButton = button;
        InvalidateVisual();
        string? tip = button == "add" ? "New connection in this folder"
            : button == "check" ? CheckTip(node!)
            : button == "pin" ? (IsPinned(node!) ? "Unpin this connection" : "Pin this connection")
            : node != null && node.Tip.Length > 0 ? node.Tip : null;
        if (rowChanged || ToolTip.GetTip(this) as string != tip)
        {
            ToolTip.SetIsOpen(this, false);
            ToolTip.SetTip(this, tip);
        }
    }

    protected override void OnPointerExited(PointerEventArgs e)
    {
        base.OnPointerExited(e);
        _hot = null;
        _hotButton = null;
        ToolTip.SetTip(this, null);
        InvalidateVisual();
    }

    protected override void OnPointerPressed(PointerPressedEventArgs e)
    {
        base.OnPointerPressed(e);
        Focus();
        ToolTip.SetIsOpen(this, false);
        var p = e.GetPosition(this);
        int index = RowAt(p);
        var node = index >= 0 ? _rows[index] : null;
        var props = e.GetCurrentPoint(this).Properties;
        e.Handled = true;

        if (props.IsRightButtonPressed)
        {
            // A right click inside several picked rows is about all of them.
            if (node != null && !(_picked.Count > 1 && _picked.Contains(node))) Select(node);
            MenuRequested?.Invoke(node, p);
            return;
        }
        if (!props.IsLeftButtonPressed) return;
        if (node == null) { Select(null); return; }
        var row = RowRect(index);

        // The tick box first: the chevron's click area reaches into it.
        if (CheckHit(node, row, p))
        {
            ToggleChecked(node);
            return;
        }

        // The chevron folds on a single click.
        if (node.Children.Count > 0 && ChevronRect(node, row).Inflate(new Thickness(IndentWidth / 2, 0)).Contains(p))
        {
            if (e.ClickCount == 1) Toggle(node);
            Select(node);
            return;
        }
        if (ButtonFor(node) is { } button && ButtonVisible(node) && ButtonRect(row).Contains(p))
        {
            Select(node);
            ButtonClicked?.Invoke(node, button);
            return;
        }
        bool command = e.KeyModifiers.HasFlag(CommandKey);
        bool shift = e.KeyModifiers.HasFlag(KeyModifiers.Shift);
        if ((command || shift) && IsPickable(node))
        {
            if (shift) PickRange(node, command); else TogglePick(node);
            return;
        }
        // A plain click on one of several picked rows narrows them only when the button is released, so the
        // rows can still be picked up and dragged together.
        bool keepSet = e.ClickCount == 1 && _picked.Count > 1 && _picked.Contains(node);
        if (keepSet) _pendingNarrow = node;
        else Select(node);
        // A row that may be moved can be picked up from here on.
        if (e.ClickCount == 1 && CanPickUp(node))
        {
            _press = node;
            _pressPoint = p;
            e.Pointer.Capture(this);
        }
        else if (keepSet) e.Pointer.Capture(this);
        if (e.ClickCount == 2)
        {
            if (node.Kind is NodeKind.Profile or NodeKind.Port) Activated?.Invoke(node);
            else if (node.Children.Count > 0) Toggle(node);
        }
    }

    public void Toggle(SessionNode node)
    {
        if (node.Children.Count == 0) return;
        node.Expanded = !node.Expanded;
        ExpandedChanged?.Invoke(node);
        Flatten();
        InvalidateMeasure();
        InvalidateVisual();
        Peer?.RefreshNode(node);
    }

    /// <summary>While a menu is asked for from the keyboard, the row it belongs under; null for the mouse.</summary>
    public Rect? MenuAnchor { get; private set; }

    protected override void OnKeyDown(KeyEventArgs e)
    {
        base.OnKeyDown(e);
        if (e.Handled) return;
        int index = _selected == null ? -1 : _rows.IndexOf(_selected);
        if (e.Key == Key.Apps || (e.Key == Key.F10 && e.KeyModifiers == KeyModifiers.Shift))
        {
            var row = index >= 0 ? RowRect(index) : new Rect(0, 0, Bounds.Width, RowHeight);
            MenuAnchor = row;
            MenuRequested?.Invoke(index >= 0 ? _selected : null, row.BottomLeft);
            MenuAnchor = null;
            e.Handled = true;
            return;
        }
        if (e.Key == Key.Escape && _drag != null) { EndDrag(); e.Handled = true; return; }
        if (e.Key == Key.A && e.KeyModifiers == CommandKey) { PickAllConnections(); e.Handled = true; return; }
        if (e.Key is Key.Up or Key.Down && e.KeyModifiers == KeyModifiers.Shift && _selected != null)
        {
            int to = index + (e.Key == Key.Up ? -1 : 1);
            if (index >= 0 && to >= 0 && to < _rows.Count) PickRange(_rows[to], false);
            e.Handled = true;
            return;
        }
        if (e.Key == Key.Escape && _picked.Count > 1) { NarrowSelection(); e.Handled = true; return; }
        if (e.Key == Key.Space && _selected != null && IsPickable(_selected)
            && (_checkMode || e.KeyModifiers.HasFlag(KeyModifiers.Control) || e.KeyModifiers.HasFlag(KeyModifiers.Meta)))
        {
            if (_checkMode) ToggleChecked(_selected); else TogglePick(_selected);
            e.Handled = true;
            return;
        }
        if (e.Key is Key.Up or Key.Down && e.KeyModifiers == KeyModifiers.Alt)
        {
            if (_selected != null) MoveRequested?.Invoke(_selected, e.Key == Key.Up ? -1 : 1);
            e.Handled = true;
            return;
        }
        switch (e.Key)
        {
            case Key.Down:
                if (_rows.Count > 0) Select(_rows[Math.Min(_rows.Count - 1, index + 1)]);
                break;
            case Key.Up:
                if (_rows.Count > 0) Select(_rows[Math.Max(0, index - 1)]);
                break;
            case Key.Home:
                if (_rows.Count > 0) Select(_rows[0]);
                break;
            case Key.End:
                if (_rows.Count > 0) Select(_rows[^1]);
                break;
            case Key.Right:
                if (_selected != null && _selected.Children.Count > 0)
                {
                    if (!_selected.Expanded) Toggle(_selected);
                    else Select(_selected.Children[0]);
                }
                break;
            case Key.Left:
                if (_selected != null && _selected.Children.Count > 0 && _selected.Expanded) Toggle(_selected);
                else if (_selected?.Parent != null) Select(_selected.Parent);
                break;
            case Key.Enter:
                // Several picked: all of them open, also when the focused row is not one of them.
                if (_selected != null && _picked.Count > 1) Activated?.Invoke(_picked.Contains(_selected) ? _selected : _picked.First());
                else if (_selected != null)
                {
                    if (_selected.Kind is NodeKind.Profile or NodeKind.Port) Activated?.Invoke(_selected);
                    else Toggle(_selected);
                }
                break;
            case Key.F2:
                if (_picked.Count > 1) { EditRequested?.Invoke(); break; }
                if (_selected?.Kind != NodeKind.Separator) return;
                RenameRequested?.Invoke(_selected);
                break;
            case Key.Delete:
            case Key.Back when e.KeyModifiers.HasFlag(KeyModifiers.Meta):
                if (_selected != null) DeleteRequested?.Invoke(_selected);
                break;
            default:
                return;
        }
        e.Handled = true;
    }
}
