// PSTerm for macOS and Linux - SessionTreeView.cs
// The session list as the Windows build draws it (src/Core/Render/ThemedTree.cs): full-width rows
// in the surface colour, the selection bar, a chevron that folds a folder with one click, the
// Pinned and Detected serial ports sections in bold with an icon, separator lines with their label,
// and a button on the row under the pointer: "+" on a folder, a pin on a connection (a pinned
// connection always shows its pin). Put it in a ScrollViewer: it is as tall as its rows.

using System;
using System.Collections.Generic;
using System.Globalization;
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

    public static readonly double RowHeight = Math.Round(ChromeTheme.Line * 1.55);
    public static readonly double IndentWidth = Math.Round(ChromeTheme.Line * 1.1);

    /// <summary>Double-click or Enter on a row.</summary>
    public event Action<SessionNode>? Activated;
    public event Action<SessionNode?>? SelectionChanged;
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

    public SessionTreeView()
    {
        Focusable = true;
        ChromeTheme.Changed += InvalidateVisual;
    }

    public SessionNode? Selected => _selected;
    public IReadOnlyList<SessionNode> Roots => _roots;

    /// <summary>Show a new list, keeping the selection on the same entry where it is still there.</summary>
    public void SetNodes(List<SessionNode> roots, ISet<string> pinnedIds)
    {
        string? selectedTag = _selected?.Tag;
        _roots = roots;
        _pinned = pinnedIds;
        _hot = null;
        _selected = null;
        Flatten();
        if (selectedTag != null) _selected = FindByTag(_roots, selectedTag);
        InvalidateMeasure();
        InvalidateVisual();
        Peer?.Refresh();
    }

    // ---- for screen readers (Accessibility.cs) ----

    protected override AutomationPeer OnCreateAutomationPeer() => new SessionTreePeer(this);
    private SessionTreePeer? Peer => ControlAutomationPeer.FromElement(this) as SessionTreePeer;

    /// <summary>Where a node's row is, or nothing when it is inside a closed folder.</summary>
    internal Rect RowPlace(SessionNode node) { int i = _rows.IndexOf(node); return i < 0 ? default : RowRect(i); }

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

    public void Select(SessionNode? node, bool raise = true)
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

    private void UpdateDrop(Point p)
    {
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

    private void EndDrag()
    {
        _press = null;
        if (_drag == null) return;
        _drag = null;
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
        if (source != null) UpdateDrop(e.GetPosition(this));
        var target = _dropTarget;
        var position = _dropPosition;
        bool allowed = _dropAllowed;
        e.Pointer.Capture(null);
        EndDrag();
        if (source != null && allowed) Dropped?.Invoke(source, target, position);
    }

    protected override void OnPointerCaptureLost(PointerCaptureLostEventArgs e)
    {
        base.OnPointerCaptureLost(e);
        EndDrag();
    }

    private void DrawRow(DrawingContext ctx, SessionNode node, Rect row, ChromeTheme t)
    {
        bool selected = ReferenceEquals(node, _selected);
        bool hot = ReferenceEquals(node, _hot);
        Color back = selected ? t.Selection : hot ? t.FieldHover : t.Surface;
        ctx.FillRectangle(new SolidColorBrush(back), row);

        double indent = IndentWidth * node.Level;
        double textLeft = indent + IndentWidth;

        if (node.Kind == NodeKind.Separator)
        {
            // A line across, with its label (if any) in the middle of it.
            double mid = Math.Round(row.Top + row.Height / 2) + 0.5;
            var pen = new Pen(new SolidColorBrush(selected ? t.Text : t.Border), 1);
            double lineRight = row.Right - 8;
            if (node.Text.Length == 0) ctx.DrawLine(pen, new Point(textLeft - IndentWidth / 2, mid), new Point(lineRight, mid));
            else
            {
                var label = Label(node.Text, Face, selected ? t.Text : t.TextMuted, Math.Max(10, lineRight - textLeft - 24));
                ctx.DrawLine(pen, new Point(textLeft - IndentWidth / 2, mid), new Point(textLeft + 8, mid));
                ctx.DrawText(label, new Point(textLeft + 12, Math.Round(row.Top + (row.Height - label.Height) / 2)));
                double after = textLeft + 16 + label.Width;
                if (after < lineRight) ctx.DrawLine(pen, new Point(after, mid), new Point(lineRight, mid));
            }
            return;
        }

        if (node.Children.Count > 0)
            DrawChevron(ctx, ChevronRect(node, row), node.Expanded, selected ? t.Text : t.TextMuted);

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
            ToolTip.SetIsOpen(this, false);
            ToolTip.SetTip(this, null);
        }
        if (_drag != null) { UpdateDrop(p); return; }
        int index = RowAt(p);
        var node = index >= 0 ? _rows[index] : null;
        string? button = null;
        if (node != null && ButtonFor(node) != null && ButtonVisible(node) && ButtonRect(RowRect(index)).Contains(p))
            button = ButtonFor(node);
        if (ReferenceEquals(node, _hot) && button == _hotButton) return;
        bool rowChanged = !ReferenceEquals(node, _hot);
        _hot = node;
        _hotButton = button;
        InvalidateVisual();
        string? tip = button == "add" ? "New connection in this folder"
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
            if (node != null) Select(node);
            MenuRequested?.Invoke(node, p);
            return;
        }
        if (!props.IsLeftButtonPressed) return;
        if (node == null) { Select(null); return; }
        var row = RowRect(index);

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
        Select(node);
        // A row that may be moved can be picked up from here on.
        if (e.ClickCount == 1 && CanDrag?.Invoke(node) == true)
        {
            _press = node;
            _pressPoint = p;
            e.Pointer.Capture(this);
        }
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

    protected override void OnKeyDown(KeyEventArgs e)
    {
        base.OnKeyDown(e);
        if (e.Handled) return;
        int index = _selected == null ? -1 : _rows.IndexOf(_selected);
        if (e.Key == Key.Escape && _drag != null) { EndDrag(); e.Handled = true; return; }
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
                if (_selected != null)
                {
                    if (_selected.Kind is NodeKind.Profile or NodeKind.Port) Activated?.Invoke(_selected);
                    else Toggle(_selected);
                }
                break;
            case Key.F2:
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
