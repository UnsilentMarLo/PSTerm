// PSTerm - ThemedTree.cs
// The session list: a tree drawn in theme colours, with the interactions a list of
// connections needs - a chevron that folds a folder with one click, hover buttons
// (add a connection to a folder, pin a connection), drag and drop, and right-click
// that selects what it is over.
//
// TreeView paints its selection highlight, expander glyphs and scroll bars with the
// system visual style and ignores BackColor, so a dark panel ends up with a white
// selection bar and a white scroll bar. Everything inside the client area is drawn
// here; the horizontal scroll bar is suppressed outright with TVS_NOHSCROLL and
// long labels are ellipsised instead, which is better behaviour for a session list
// anyway.
//
// Node tags carry what a node is, as text: "p:<id>" a connection, "f:<path>" a
// folder, "pin:" the Pinned section, "ports:" the detected-ports section and
// "com:<name>" a port inside it, "s:<id>" a separator line. The host builds them; this
// class only reads the prefix to know which buttons to offer.
//
// C# 5 only - see Cell.cs for why.

using System;
using System.Collections.Generic;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Runtime.InteropServices;
using System.Windows.Forms;

namespace PSTerm.Render
{
    public class TreeNodeEventArgs : EventArgs
    {
        public readonly TreeNode Node;
        public readonly Point ScreenLocation;
        public TreeNodeEventArgs(TreeNode node, Point screenLocation) { Node = node; ScreenLocation = screenLocation; }
    }

    /// <summary>Where a drop lands: in the row under the pointer (a folder), or in the gap above or below it.</summary>
    public enum TreeDropPosition { Into, Before, After }

    public class TreeDropEventArgs : EventArgs
    {
        public readonly TreeNode Source;
        /// <summary>The node under the pointer, or null for the empty area.</summary>
        public readonly TreeNode Target;
        /// <summary>Into the target, or above or below it: the top and bottom of a row are the gaps.</summary>
        public readonly TreeDropPosition Position;
        /// <summary>Set by the host in DropQuery: whether the drop would be accepted.</summary>
        public bool Allowed;
        /// <summary>Everything being dragged, in list order: Source alone, or the whole selection when several rows are dragged.</summary>
        public TreeNode[] Sources;
        public TreeDropEventArgs(TreeNode source, TreeNode target, TreeDropPosition position)
        {
            Source = source; Target = target; Position = position;
            Sources = new TreeNode[] { source };
        }
    }

    public class TreeButtonEventArgs : EventArgs
    {
        public readonly TreeNode Node;
        /// <summary>"add" on a folder, "pin" on a connection.</summary>
        public readonly string Button;
        public TreeButtonEventArgs(TreeNode node, string button) { Node = node; Button = button; }
    }

    /// <summary>Sort keys that put "sw2" before "sw10": every run of digits padded to one width.</summary>
    public static class NaturalOrder
    {
        public static string Key(string text)
        {
            if (string.IsNullOrEmpty(text)) return "";
            System.Text.StringBuilder key = new System.Text.StringBuilder(text.Length + 16);
            int i = 0;
            while (i < text.Length)
            {
                char c = text[i];
                if (c >= '0' && c <= '9')
                {
                    int start = i;
                    while (i < text.Length && text[i] >= '0' && text[i] <= '9') i++;
                    int first = start;
                    while (first < i - 1 && text[first] == '0') first++;
                    int digits = i - first;
                    if (digits < 12) key.Append('0', 12 - digits);
                    key.Append(text, first, digits);
                }
                else
                {
                    key.Append(char.ToLowerInvariant(c));
                    i++;
                }
            }
            return key.ToString();
        }
    }

    public class ThemedTreeView : TreeView
    {
        private const int TVS_NOHSCROLL = 0x8000;
        private const int WM_VSCROLL = 0x0115;

        [DllImport("user32.dll")]
        private static extern IntPtr SendMessage(IntPtr hWnd, int msg, IntPtr wParam, IntPtr lParam);

        private ControlTheme _theme = new ControlTheme();
        private TreeNode _hotNode;
        private string _hotButton;
        private TreeNode _dropTarget;
        private TreeDropPosition _dropPosition;
        private bool _blockToggle;
        private readonly ThemedToolTip _tips = new ThemedToolTip();
        private string _shownTip;

        /// <summary>
        /// Pixels at the right that are clipped from view.
        /// </summary>
        /// <remarks>
        /// The host makes this control wider than its container so the system
        /// vertical scroll bar, which cannot be themed, falls outside the clip.
        /// Text has to be laid out against the visible edge or the ellipsis is
        /// placed off-screen and labels simply end mid-word.
        /// </remarks>
        public int RightInset = 0;

        /// <summary>Ids of pinned connections, so their pin shows filled.</summary>
        public readonly HashSet<string> PinnedIds = new HashSet<string>();

        /// <summary>Text to show while the pointer rests on a row, by node tag. Most rows have none:
        /// what they would say is already in their label.</summary>
        public readonly Dictionary<string, string> RowTips = new Dictionary<string, string>();

        public event EventHandler<TreeNodeEventArgs> NodeContext;
        public event EventHandler<TreeButtonEventArgs> NodeButtonClicked;
        public event EventHandler<TreeDropEventArgs> DropQuery;
        public event EventHandler<TreeDropEventArgs> DropCompleted;

        /// <summary>The set of selected rows changed (a click, a key, a tick in a box).</summary>
        public event EventHandler SelectionSetChanged;

        // ---- several rows at once ----
        // TreeView knows one selected node. The rows picked are kept here, drawn here and handed out
        // as SelectedNodes; SelectedNode stays the row that has the focus (the one the keys move).
        // A click with Ctrl or Shift, and a click on a tick box, never reach the native control:
        // it would select that one row and forget the rest.
        private const int WM_LBUTTONDOWN = 0x0201;
        private const int WM_LBUTTONDBLCLK = 0x0203;
        private const int WM_LBUTTONUP = 0x0202;
        private readonly HashSet<TreeNode> _picked = new HashSet<TreeNode>();
        private TreeNode _anchor;            // where a Shift-click range starts: the last row clicked without Shift
        private bool _applying;              // the selection is being set by this class, not by the user
        private bool _keepOnSelect;          // a right click inside the selection must not narrow it
        private TreeNode _pendingNarrow;     // a plain click on a picked row: narrows to it on release, unless dragged
        private Point _pendingPoint;
        private TreeNode[] _dragNodes;
        private bool _checkMode;

        /// <summary>For the tests: the keys to treat as held while a click arrives (real keys cannot be pressed from a message).</summary>
        public Nullable<Keys> ModifiersForTest;

        /// <summary>Show a tick box before every connection, folder and separator.</summary>
        public bool CheckMode
        {
            get { return _checkMode; }
            set { if (_checkMode == value) return; _checkMode = value; Invalidate(); }
        }

        public ThemedTreeView()
        {
            DrawMode = TreeViewDrawMode.OwnerDrawAll;
            FullRowSelect = true;
            HideSelection = false;
            ShowLines = false;
            ShowRootLines = false;
            ShowPlusMinus = false;     // the chevron is drawn and handled here
            BorderStyle = BorderStyle.None;
            AllowDrop = true;
            ShowNodeToolTips = false;
            SetStyle(ControlStyles.OptimizedDoubleBuffer | ControlStyles.AllPaintingInWmPaint, true);
        }

        protected override CreateParams CreateParams
        {
            get
            {
                CreateParams cp = base.CreateParams;
                cp.Style |= TVS_NOHSCROLL;
                return cp;
            }
        }

        private const int TVM_SETEXTENDEDSTYLE = 0x1100 + 44;
        private const int TVS_EX_DOUBLEBUFFER = 0x0004;
        private const int TVM_GETTOOLTIPS = 0x1100 + 25;
        private const int WM_NOTIFY = 0x004E;
        private const int WM_REFLECT = 0x2000;
        private const int TTN_SHOW = -521;

        [StructLayout(LayoutKind.Sequential)]
        private struct NotifyHeader { public IntPtr From; public IntPtr Id; public int Code; }

        protected override void WndProc(ref Message m)
        {
            if ((m.Msg == WM_LBUTTONDOWN || m.Msg == WM_LBUTTONDBLCLK) && HandleMultiClick(ref m)) return;
            if (m.Msg == WM_LBUTTONUP) NarrowToPending();
            // TreeView takes every tooltip's "about to show" over a row for one of its own node
            // tips, so a themed tip there would never be sized and its second line would be cut
            // off. Hand it back to the tooltip that sent it, as any other control does.
            if (m.Msg == WM_NOTIFY && m.LParam != IntPtr.Zero)
            {
                NotifyHeader header = (NotifyHeader)Marshal.PtrToStructure(m.LParam, typeof(NotifyHeader));
                if (header.Code == TTN_SHOW && header.From != SendMessage(Handle, TVM_GETTOOLTIPS, IntPtr.Zero, IntPtr.Zero))
                {
                    m.Result = SendMessage(header.From, WM_REFLECT + WM_NOTIFY, m.WParam, m.LParam);
                    return;
                }
            }
            base.WndProc(ref m);
        }

        protected override void OnHandleCreated(EventArgs e)
        {
            base.OnHandleCreated(e);
            // The tree control's own double buffering: with owner drawing, WinForms'
            // style flag alone still erases each row and then paints it, which shows as
            // flicker whenever the mouse moves over the list.
            try { SendMessage(Handle, TVM_SETEXTENDEDSTYLE, (IntPtr)TVS_EX_DOUBLEBUFFER, (IntPtr)TVS_EX_DOUBLEBUFFER); }
            catch (Exception) { }
        }

        /// <summary>Repaint one row, not the whole list.</summary>
        private void InvalidateRow(TreeNode node)
        {
            if (node == null) return;
            Rectangle b = node.Bounds;
            if (b.Height <= 0) return;
            Invalidate(new Rectangle(0, b.Top, ClientSize.Width, b.Height));
        }

        public void ApplyTheme(ControlTheme theme)
        {
            if (theme == null) return;
            _theme = theme;
            _tips.Apply(theme);
            BackColor = theme.Surface;
            ForeColor = theme.Text;
            LineColor = theme.Border;
            Invalidate();
        }

        // =====================================================================
        // What a node is
        // =====================================================================

        private static string TagOf(TreeNode node)
        {
            return node != null && node.Tag != null ? node.Tag.ToString() : "";
        }

        public static bool IsFolder(TreeNode node) { return TagOf(node).StartsWith("f:", StringComparison.Ordinal); }
        public static bool IsProfile(TreeNode node) { return TagOf(node).StartsWith("p:", StringComparison.Ordinal); }
        public static bool IsSeparator(TreeNode node) { return TagOf(node).StartsWith("s:", StringComparison.Ordinal); }
        public static bool IsSection(TreeNode node)
        {
            string t = TagOf(node);
            return t == "pin:" || t == "ports:";
        }

        /// <summary>A row that can be one of several picked: a connection, a folder or a separator.</summary>
        public static bool IsPickable(TreeNode node) { return IsProfile(node) || IsFolder(node) || IsSeparator(node); }

        // =====================================================================
        // Several rows at once
        // =====================================================================

        /// <summary>The rows picked, in list order. Hidden ones (inside a folded folder) count.</summary>
        public TreeNode[] SelectedNodes
        {
            get
            {
                List<TreeNode> list = new List<TreeNode>();
                if (_picked.Count > 0) CollectPicked(Nodes, list);
                return list.ToArray();
            }
        }

        public int SelectedCount
        {
            get
            {
                if (_picked.Count == 0) return 0;
                int n = 0;
                foreach (TreeNode node in _picked) if (node.TreeView == this) n++;
                return n;
            }
        }

        public bool IsPicked(TreeNode node) { return node != null && _picked.Contains(node); }

        private void CollectPicked(TreeNodeCollection nodes, List<TreeNode> into)
        {
            foreach (TreeNode n in nodes)
            {
                if (_picked.Contains(n)) into.Add(n);
                if (n.Nodes.Count > 0) CollectPicked(n.Nodes, into);
            }
        }

        /// <summary>Forget what was picked, without a change of the focus row. For a list that is about to be rebuilt.</summary>
        public void ClearPicked()
        {
            _picked.Clear();
            _anchor = null;
            _pendingNarrow = null;
        }

        /// <summary>Pick these rows and put the focus on one of them.</summary>
        public void SetSelection(TreeNode[] nodes, TreeNode lead)
        {
            _picked.Clear();
            if (nodes != null) foreach (TreeNode n in nodes) if (n != null) _picked.Add(n);
            _anchor = lead;
            MoveFocusTo(lead);
            Invalidate();
            RaiseSelectionSet();
        }

        private void MoveFocusTo(TreeNode node)
        {
            if (node == null || ReferenceEquals(SelectedNode, node)) return;
            _applying = true;
            try { SelectedNode = node; }
            finally { _applying = false; }
        }

        private void RaiseSelectionSet()
        {
            EventHandler h = SelectionSetChanged;
            if (h != null) h(this, EventArgs.Empty);
        }

        protected override void OnBeforeSelect(TreeViewCancelEventArgs e)
        {
            if (_keepOnSelect && !_applying) { e.Cancel = true; return; }
            base.OnBeforeSelect(e);
        }

        protected override void OnAfterSelect(TreeViewEventArgs e)
        {
            // A selection that came from anywhere else (a plain click, the arrow keys, the host) is one row.
            if (!_applying)
            {
                _picked.Clear();
                if (e.Node != null) _picked.Add(e.Node);
                _anchor = e.Node;
                _pendingNarrow = null;
            }
            base.OnAfterSelect(e);
            if (!_applying) RaiseSelectionSet();
        }

        private List<TreeNode> VisibleRows()
        {
            List<TreeNode> rows = new List<TreeNode>();
            TreeNode n = Nodes.Count > 0 ? Nodes[0] : null;
            while (n != null) { rows.Add(n); n = n.NextVisibleNode; }
            return rows;
        }

        /// <summary>Ctrl-click: this row in or out, the others as they are. It becomes where a range starts.</summary>
        private void TogglePick(TreeNode node)
        {
            if (!_picked.Remove(node)) _picked.Add(node);
            _anchor = node;
            MoveFocusTo(node);
            Invalidate();
            RaiseSelectionSet();
        }

        /// <summary>
        /// Shift-click: every row from where the last plain click or Ctrl-click was to this one, as in Explorer. The
        /// start stays put, so a second Shift-click further up or down changes the range, not where it begins.
        /// With Ctrl as well, the range is added to what is picked already.
        /// </summary>
        private void PickRange(TreeNode to, bool add)
        {
            List<TreeNode> rows = VisibleRows();
            TreeNode from = _anchor ?? SelectedNode ?? to;
            int a = rows.IndexOf(from);
            int b = rows.IndexOf(to);
            if (b < 0) return;
            if (a < 0) a = b;                       // the start is folded away: begin at this row
            if (a > b) { int t = a; a = b; b = t; }
            if (!add) _picked.Clear();
            for (int i = a; i <= b; i++) if (IsPickable(rows[i])) _picked.Add(rows[i]);
            if (_anchor == null) _anchor = from;
            MoveFocusTo(to);
            Invalidate();
            RaiseSelectionSet();
        }

        /// <summary>Every connection in the list (the second row of a pinned one left out).</summary>
        public void PickAllConnections()
        {
            _picked.Clear();
            AddConnections(Nodes);
            if (_anchor == null) _anchor = SelectedNode;
            Invalidate();
            RaiseSelectionSet();
        }

        private void AddConnections(TreeNodeCollection nodes)
        {
            foreach (TreeNode n in nodes)
            {
                if (IsProfile(n)) _picked.Add(n);
                if (n.Nodes.Count > 0 && !IsSection(n)) AddConnections(n.Nodes);
            }
        }

        /// <summary>A plain click on one of several picked rows, released without a drag: that row alone.</summary>
        private void NarrowToPending()
        {
            if (_pendingNarrow == null) return;
            TreeNode only = _pendingNarrow;
            _pendingNarrow = null;
            Capture = false;
            _picked.Clear();
            _picked.Add(only);
            _anchor = only;
            MoveFocusTo(only);
            Invalidate();
            RaiseSelectionSet();
        }

        /// <summary>Back to one picked row: the one with the focus, or the first that is picked.</summary>
        public void NarrowSelection()
        {
            TreeNode keep = SelectedNode;
            if (keep == null || !_picked.Contains(keep))
            {
                TreeNode[] all = SelectedNodes;
                keep = all.Length > 0 ? all[0] : null;
            }
            _picked.Clear();
            if (keep != null) _picked.Add(keep);
            _anchor = keep;
            MoveFocusTo(keep);
            Invalidate();
            RaiseSelectionSet();
        }

        // ---- the tick boxes: a folder or a separator stands for the connections under it ----

        private static void AddProfilesBelow(TreeNode node, List<TreeNode> into)
        {
            foreach (TreeNode child in node.Nodes)
            {
                if (IsProfile(child)) into.Add(child);
                else if (IsFolder(child)) AddProfilesBelow(child, into);
            }
        }

        /// <summary>The connections a tick box on this row stands for: a folder's, or a separator's down to the next one.</summary>
        private List<TreeNode> ConnectionsUnder(TreeNode node)
        {
            List<TreeNode> list = new List<TreeNode>();
            if (IsFolder(node)) AddProfilesBelow(node, list);
            else if (IsSeparator(node))
            {
                TreeNodeCollection siblings = node.Parent != null ? node.Parent.Nodes : Nodes;
                for (int i = node.Index + 1; i < siblings.Count; i++)
                {
                    TreeNode s = siblings[i];
                    if (IsSeparator(s)) break;
                    if (IsProfile(s)) list.Add(s);
                    else if (IsFolder(s)) AddProfilesBelow(s, list);
                }
            }
            return list;
        }

        /// <summary>0 none picked, 1 some, 2 all: for what a tick box shows.</summary>
        private int CheckStateOf(TreeNode node)
        {
            if (IsProfile(node)) return _picked.Contains(node) ? 2 : 0;
            List<TreeNode> under = ConnectionsUnder(node);
            if (under.Count == 0) return _picked.Contains(node) ? 2 : 0;
            int n = 0;
            foreach (TreeNode c in under) if (_picked.Contains(c)) n++;
            return n == 0 ? 0 : (n == under.Count ? 2 : 1);
        }

        private void ToggleChecked(TreeNode node)
        {
            List<TreeNode> under = IsProfile(node) ? null : ConnectionsUnder(node);
            if (under == null || under.Count == 0) { TogglePick(node); return; }
            bool all = CheckStateOf(node) == 2;
            foreach (TreeNode c in under) { if (all) _picked.Remove(c); else _picked.Add(c); }
            // The tick stands for the connections; the folder or line itself is not picked with them.
            _picked.Remove(node);
            _anchor = node;
            MoveFocusTo(node);
            Invalidate();
            RaiseSelectionSet();
        }

        private Rectangle CheckRect(TreeNode node)
        {
            int size = Math.Max(12, ItemHeight / 2);
            return new Rectangle(Indent * node.Level + Indent, node.Bounds.Top + (ItemHeight - size) / 2, size, size);
        }

        private int CheckSpace(TreeNode node)
        {
            return (_checkMode && IsPickable(node)) ? CheckRect(node).Width + 6 : 0;
        }

        private bool CheckHit(TreeNode node, Point p)
        {
            if (!_checkMode || !IsPickable(node)) return false;
            Rectangle r = CheckRect(node);
            r.Inflate(4, 3);
            return r.Contains(p);
        }

        private void DrawCheck(Graphics g, TreeNode node, int state, bool onSelection)
        {
            Rectangle r = CheckRect(node);
            SmoothingMode saved = g.SmoothingMode;
            g.SmoothingMode = SmoothingMode.AntiAlias;
            using (GraphicsPath path = Round(r, 3))
            {
                if (state == 0)
                {
                    using (Pen pen = new Pen(onSelection ? _theme.OnSelection : _theme.TextMuted, 1.4f)) g.DrawPath(pen, path);
                }
                else
                {
                    // In a contrast theme the selection is the accent: a ticked box on it is drawn the other way round.
                    bool reversed = _theme.IsHighContrast && onSelection;
                    using (SolidBrush fill = new SolidBrush(reversed ? _theme.OnSelection : _theme.Accent)) g.FillPath(fill, path);
                    Color tick = !_theme.IsHighContrast ? Color.White : reversed ? _theme.Selection : _theme.AccentText;
                    using (Pen ink = new Pen(tick, Math.Max(1.6f, r.Width / 7f)))
                    {
                        ink.StartCap = LineCap.Round; ink.EndCap = LineCap.Round; ink.LineJoin = LineJoin.Round;
                        if (state == 2)
                            g.DrawLines(ink, new PointF[] {
                                new PointF(r.Left + r.Width * 0.24f, r.Top + r.Height * 0.54f),
                                new PointF(r.Left + r.Width * 0.43f, r.Top + r.Height * 0.72f),
                                new PointF(r.Left + r.Width * 0.77f, r.Top + r.Height * 0.30f) });
                        else
                            g.DrawLine(ink, r.Left + r.Width * 0.27f, r.Top + r.Height * 0.5f, r.Left + r.Width * 0.73f, r.Top + r.Height * 0.5f);
                    }
                }
            }
            g.SmoothingMode = saved;
        }

        /// <summary>
        /// The clicks that pick several rows are handled here, before the native control sees them: a tick box,
        /// a click with Ctrl or Shift, and a plain click on a row that is already one of several (which must not
        /// narrow the selection until the button is released, or the rows could not be dragged together).
        /// </summary>
        private bool HandleMultiClick(ref Message m)
        {
            int l = unchecked((int)(long)m.LParam);
            Point p = new Point((short)(l & 0xFFFF), (short)((l >> 16) & 0xFFFF));
            TreeNode node = NodeAtRow(p);
            if (node == null || !IsPickable(node)) return false;
            // The tick box first: the chevron's click area reaches into it.
            if (CheckHit(node, p))
            {
                _tips.Hide(this);
                Focus();
                ToggleChecked(node);
                return true;
            }
            if (node.Nodes.Count > 0 && ChevronHit(node, p)) return false;
            if (ButtonFor(node) != null && ButtonVisible(node) && ButtonRect(node).Contains(p)) return false;

            Keys held = ModifiersForTest.HasValue ? ModifiersForTest.Value : ModifierKeys;
            bool ctrl = (held & Keys.Control) != 0;
            bool shift = (held & Keys.Shift) != 0;
            if (ctrl || shift)
            {
                _tips.Hide(this);
                Focus();
                if (shift) PickRange(node, ctrl); else TogglePick(node);
                return true;
            }
            if (m.Msg == WM_LBUTTONDOWN && _picked.Count > 1 && _picked.Contains(node))
            {
                _tips.Hide(this);
                Focus();
                _pendingNarrow = node;
                _pendingPoint = p;
                Capture = true;
                return true;
            }
            return false;
        }

        // =====================================================================
        // Geometry
        // =====================================================================

        private int VisibleRight { get { return Width - RightInset; } }
        private int ButtonSize { get { return Math.Max(16, ItemHeight - 6); } }

        private Rectangle ChevronRect(TreeNode node)
        {
            int indent = Indent * node.Level;
            int size = Math.Max(10, ItemHeight / 2);
            return new Rectangle(indent + (Indent - size) / 2, node.Bounds.Top + (ItemHeight - size) / 2, size, size);
        }

        private Rectangle ButtonRect(TreeNode node)
        {
            int size = ButtonSize;
            return new Rectangle(VisibleRight - size - 6, node.Bounds.Top + (ItemHeight - size) / 2, size, size);
        }

        private string ButtonFor(TreeNode node)
        {
            if (IsFolder(node)) return "add";
            if (IsProfile(node)) return "pin";
            return null;
        }

        private bool ButtonVisible(TreeNode node)
        {
            string button = ButtonFor(node);
            if (button == null) return false;
            if (ReferenceEquals(node, _hotNode) || ReferenceEquals(node, SelectedNode)) return true;
            // A pinned connection always shows its pin.
            return button == "pin" && PinnedIds.Contains(TagOf(node).Substring(2));
        }

        // =====================================================================
        // Drawing
        // =====================================================================

        protected override void OnDrawNode(DrawTreeNodeEventArgs e)
        {
            e.DrawDefault = false;
            if (e.Node == null || e.Bounds.Height <= 0) return;

            Graphics g = e.Graphics;
            TreeNode node = e.Node;
            Rectangle row = new Rectangle(0, e.Bounds.Top, VisibleRight, e.Bounds.Height);

            bool selected = _picked.Contains(node);
            bool hot = ReferenceEquals(node, _hotNode);
            bool folder = IsFolder(node);
            bool section = IsSection(node);

            Color back = selected ? _theme.Selection : (hot ? _theme.FieldHover : _theme.Surface);
            using (SolidBrush brush = new SolidBrush(back))
                g.FillRectangle(brush, row);

            int indent = Indent * node.Level;
            int textLeft = indent + Indent;

            // A separator: a line across, with its label (if any) in the middle of it.
            if (IsSeparator(node))
            {
                // The line starts after the tick box, not under it.
                int lineLeft = textLeft - Indent / 2;
                if (CheckSpace(node) > 0)
                {
                    DrawCheck(g, node, CheckStateOf(node), selected);
                    textLeft += CheckSpace(node);
                    lineLeft = textLeft - 2;
                }
                int mid = row.Top + row.Height / 2;
                Color line = selected ? _theme.OnSelection : _theme.Border;
                int lineRight = VisibleRight - 8;
                using (Pen pen = new Pen(line, 1f))
                {
                    if (node.Text.Length == 0) g.DrawLine(pen, lineLeft, mid, lineRight, mid);
                    else
                    {
                        Size size = TextRenderer.MeasureText(g, node.Text, Font, new Size(int.MaxValue, int.MaxValue), TextFormatFlags.NoPrefix);
                        int labelWidth = Math.Min(size.Width, Math.Max(10, lineRight - textLeft - 24));
                        g.DrawLine(pen, lineLeft, mid, textLeft + 8, mid);
                        TextRenderer.DrawText(g, node.Text, Font, new Rectangle(textLeft + 12, row.Top, labelWidth, row.Height),
                            selected ? _theme.OnSelection : _theme.TextMuted,
                            TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.NoPrefix | TextFormatFlags.EndEllipsis);
                        int after = textLeft + 16 + labelWidth;
                        if (after < lineRight) g.DrawLine(pen, after, mid, lineRight, mid);
                    }
                }
                DrawDropMark(g, node, row, indent);
                return;
            }

            // The row a drag would land on.
            if (ReferenceEquals(node, _dropTarget) && _dropPosition == TreeDropPosition.Into)
            {
                // A contrast theme takes the frame alone: a tint would take the text's contrast away.
                using (SolidBrush tint = new SolidBrush(Color.FromArgb(_theme.IsHighContrast ? 0 : 70, _theme.Accent)))
                    g.FillRectangle(tint, row);
                using (Pen pen = new Pen(_theme.Accent, 2f))
                    g.DrawRectangle(pen, row.Left + 1, row.Top + 1, row.Width - 3, row.Height - 3);
            }

            if (node.Nodes.Count > 0)
                DrawChevron(g, ChevronRect(node), node.IsExpanded, selected ? _theme.OnSelection : _theme.TextMuted);

            if (CheckSpace(node) > 0)
            {
                DrawCheck(g, node, CheckStateOf(node), selected);
                textLeft += CheckSpace(node);
            }

            // A leading glyph for the special sections.
            if (section)
            {
                string glyph = TagOf(node) == "pin:" ? "" : "";
                IconFont.Draw(g, glyph, TagOf(node) == "pin:" ? "*" : "#",
                    new Rectangle(textLeft - 2, row.Top, ItemHeight - 4, row.Height), selected && _theme.IsHighContrast ? _theme.OnSelection : _theme.Accent, ItemHeight * 0.5f);
                textLeft += ItemHeight - 4;
            }
            else if (TagOf(node).StartsWith("com:", StringComparison.Ordinal))
            {
                IconFont.Draw(g, "", "#", new Rectangle(textLeft - 2, row.Top, ItemHeight - 4, row.Height),
                    selected && _theme.IsHighContrast ? _theme.OnSelection : _theme.Success, ItemHeight * 0.5f);
                textLeft += ItemHeight - 4;
            }

            Color fore = selected ? _theme.OnSelection : ((folder || section) ? _theme.TextMuted : _theme.Text);

            int right = VisibleRight - 8;
            if (ButtonVisible(node)) right = ButtonRect(node).Left - 4;

            Rectangle textBounds = new Rectangle(textLeft, e.Bounds.Top, Math.Max(10, right - textLeft), e.Bounds.Height);
            const TextFormatFlags rowFlags = TextFormatFlags.Left | TextFormatFlags.VerticalCenter |
                TextFormatFlags.NoPrefix | TextFormatFlags.EndEllipsis;
            // "name   -   address": the address is there to check, the name to find, so the address is quieter.
            // Drawn as one text twice, clipped on either side of the name, so nothing moves or is cut differently.
            int cut = TagOf(node).StartsWith("p:", StringComparison.Ordinal) ? node.Text.IndexOf("   -   ", StringComparison.Ordinal) : -1;
            if (cut > 0)
            {
                int edge = textBounds.Left + TextRenderer.MeasureText(g, node.Text.Substring(0, cut), Font, new Size(int.MaxValue, textBounds.Height), TextFormatFlags.NoPrefix).Width;
                GraphicsState saved = g.Save();
                g.SetClip(Rectangle.FromLTRB(textBounds.Left, textBounds.Top, Math.Min(edge, textBounds.Right), textBounds.Bottom), CombineMode.Intersect);
                TextRenderer.DrawText(g, node.Text, Font, textBounds, fore, rowFlags | TextFormatFlags.PreserveGraphicsClipping);
                g.Restore(saved);
                if (edge < textBounds.Right)
                {
                    saved = g.Save();
                    g.SetClip(Rectangle.FromLTRB(edge, textBounds.Top, textBounds.Right, textBounds.Bottom), CombineMode.Intersect);
                    TextRenderer.DrawText(g, node.Text, Font, textBounds, selected && _theme.IsHighContrast ? _theme.OnSelection : _theme.TextMuted,
                        rowFlags | TextFormatFlags.PreserveGraphicsClipping);
                    g.Restore(saved);
                }
            }
            else TextRenderer.DrawText(g, node.Text, section ? BoldFont() : Font, textBounds, fore, rowFlags);

            if (ButtonVisible(node)) DrawButton(g, node);
            DrawDropMark(g, node, row, indent);
        }

        /// <summary>The line in the gap a drag would drop into, above or below this row.</summary>
        private void DrawDropMark(Graphics g, TreeNode node, Rectangle row, int indent)
        {
            if (!ReferenceEquals(node, _dropTarget) || _dropPosition == TreeDropPosition.Into) return;
            int y = _dropPosition == TreeDropPosition.Before ? row.Top : row.Bottom - 2;
            using (SolidBrush brush = new SolidBrush(_theme.Accent))
            {
                int left = indent + 4;
                g.FillRectangle(brush, left, y, Math.Max(10, VisibleRight - 8 - left), 2);
                g.FillRectangle(brush, left, y - 2, 2, 6);
            }
        }

        private Font _bold;
        private Font BoldFont()
        {
            if (_bold == null || _bold.FontFamily.Name != Font.FontFamily.Name)
            {
                if (_bold != null) _bold.Dispose();
                _bold = new Font(Font, FontStyle.Bold);
            }
            return _bold;
        }

        private void DrawButton(Graphics g, TreeNode node)
        {
            Rectangle r = ButtonRect(node);
            string button = ButtonFor(node);
            bool over = ReferenceEquals(node, _hotNode) && _hotButton == button;
            // In a contrast theme what is under or on the button decides its ink, so it stays readable.
            bool high = _theme.IsHighContrast, onSelection = _picked.Contains(node);

            if (over)
            {
                using (SolidBrush brush = new SolidBrush(!high ? _theme.Border : onSelection ? _theme.Field : _theme.Selection))
                using (GraphicsPath path = Round(r, 4))
                {
                    g.SmoothingMode = SmoothingMode.AntiAlias;
                    g.FillPath(brush, path);
                    g.SmoothingMode = SmoothingMode.None;
                }
            }

            Color ink = over ? (high && !onSelection ? _theme.OnSelection : _theme.Text)
                : high && onSelection ? _theme.OnSelection : _theme.TextMuted;
            if (button == "add")
            {
                IconFont.Draw(g, "", "+", r, ink, r.Height * 0.6f);
            }
            else
            {
                bool pinned = PinnedIds.Contains(TagOf(node).Substring(2));
                // A pinned connection shows a filled pin; under the pointer the button shows what a click
                // does: a pin to pin it, a struck-through pin to take it off again.
                string glyph = !pinned ? "\uE718" : over ? "\uE77A" : "\uE842";
                IconFont.Draw(g, glyph, pinned ? (over ? "x" : "*") : "o", r,
                    pinned && !high ? _theme.Accent : ink, r.Height * 0.6f);
            }
        }

        private static GraphicsPath Round(Rectangle r, int radius)
        {
            GraphicsPath path = new GraphicsPath();
            int d = radius * 2;
            path.AddArc(r.Left, r.Top, d, d, 180, 90);
            path.AddArc(r.Right - d, r.Top, d, d, 270, 90);
            path.AddArc(r.Right - d, r.Bottom - d, d, d, 0, 90);
            path.AddArc(r.Left, r.Bottom - d, d, d, 90, 90);
            path.CloseFigure();
            return path;
        }

        private static void DrawChevron(Graphics g, Rectangle bounds, bool expanded, Color colour)
        {
            SmoothingMode saved = g.SmoothingMode;
            g.SmoothingMode = SmoothingMode.AntiAlias;

            float cx = bounds.Left + bounds.Width / 2f;
            float cy = bounds.Top + bounds.Height / 2f;
            float r = bounds.Width * 0.26f;

            using (Pen pen = new Pen(colour, Math.Max(1.3f, bounds.Width / 9f)))
            {
                pen.StartCap = LineCap.Round;
                pen.EndCap = LineCap.Round;
                pen.LineJoin = LineJoin.Round;

                if (expanded)
                {
                    g.DrawLines(pen, new PointF[] {
                        new PointF(cx - r, cy - r * 0.5f),
                        new PointF(cx,     cy + r * 0.5f),
                        new PointF(cx + r, cy - r * 0.5f)
                    });
                }
                else
                {
                    g.DrawLines(pen, new PointF[] {
                        new PointF(cx - r * 0.5f, cy - r),
                        new PointF(cx + r * 0.5f, cy),
                        new PointF(cx - r * 0.5f, cy + r)
                    });
                }
            }

            g.SmoothingMode = saved;
        }

        // =====================================================================
        // Mouse
        // =====================================================================

        private TreeNode NodeAtRow(Point p)
        {
            // GetNodeAt(0, y) would miss a click right of the text; rows are full width.
            return GetNodeAt(0, p.Y);
        }

        /// <summary>The button was let go somewhere else (another window took the mouse): nothing is pending.</summary>
        protected override void OnMouseCaptureChanged(EventArgs e)
        {
            base.OnMouseCaptureChanged(e);
            if (_pendingNarrow != null && !Capture) _pendingNarrow = null;
        }

        protected override void OnMouseMove(MouseEventArgs e)
        {
            base.OnMouseMove(e);
            if (_pendingNarrow != null)
            {
                Size drag = SystemInformation.DragSize;
                if ((MouseButtons & MouseButtons.Left) != 0
                    && (Math.Abs(e.X - _pendingPoint.X) >= drag.Width / 2 || Math.Abs(e.Y - _pendingPoint.Y) >= drag.Height / 2))
                {
                    TreeNode start = _pendingNarrow;
                    _pendingNarrow = null;
                    Capture = false;
                    BeginDrag(start);
                    return;
                }
            }
            TreeNode node = NodeAtRow(e.Location);
            string button = null;
            if (node != null && ButtonFor(node) != null && ButtonVisible(node) && ButtonRect(node).Contains(e.Location))
                button = ButtonFor(node);

            if (!ReferenceEquals(node, _hotNode) || button != _hotButton)
            {
                TreeNode previous = _hotNode;
                _hotNode = node;
                _hotButton = button;
                InvalidateRow(previous);
                InvalidateRow(node);

                string tip = null;
                bool rowTip = false;
                if (button == "add") tip = "New connection in this folder";
                else if (button == "pin") tip = PinnedIds.Contains(TagOf(node).Substring(2)) ? "Unpin this connection" : "Pin this connection";
                else if (node != null) rowTip = RowTips.TryGetValue(TagOf(node), out tip);
                // Two rows may say the same thing; moving to the other still shows it afresh, beside the pointer.
                if (tip != _shownTip || (rowTip && !ReferenceEquals(node, previous)))
                {
                    _tips.Hide(this);
                    _shownTip = tip;
                    if (tip != null) _tips.ShowAt(this, tip, new Point(Math.Max(0, e.X - 40), node.Bounds.Bottom + 2));
                }
            }
        }

        protected override void OnMouseLeave(EventArgs e)
        {
            base.OnMouseLeave(e);
            if (_hotNode != null) { TreeNode previous = _hotNode; _hotNode = null; _hotButton = null; InvalidateRow(previous); }
            _tips.Hide(this);
            _shownTip = null;
        }

        protected override void OnMouseDown(MouseEventArgs e)
        {
            _tips.Hide(this);          // a tip would lie over the menu or the drag that follows
            TreeNode node = NodeAtRow(e.Location);

            if (node != null && e.Button == MouseButtons.Right)
            {
                // A right click inside several picked rows is about all of them.
                if (_picked.Count > 1 && _picked.Contains(node)) { _keepOnSelect = true; base.OnMouseDown(e); return; }
                SelectedNode = node;
                base.OnMouseDown(e);
                return;
            }

            if (node != null && e.Button == MouseButtons.Left)
            {
                // The chevron folds on a single click. The native double-click that
                // can follow would fold it straight back, so that one is swallowed.
                if (node.Nodes.Count > 0 && ChevronHit(node, e.Location))
                {
                    // Collapse() would fold every folder inside as well, and they would stay folded.
                    if (e.Clicks == 1) { if (node.IsExpanded) node.Collapse(true); else node.Expand(); }
                    else _blockToggle = true;
                    SelectedNode = node;
                    return;
                }

                if (ButtonFor(node) != null && ButtonVisible(node) && ButtonRect(node).Contains(e.Location))
                {
                    SelectedNode = node;
                    // What the button does has changed with the click: forget the tip, so the next move says the new one.
                    _tips.Hide(this);
                    _shownTip = null;
                    _hotNode = null;
                    _hotButton = null;
                    EventHandler<TreeButtonEventArgs> h = NodeButtonClicked;
                    if (h != null) h(this, new TreeButtonEventArgs(node, ButtonFor(node)));
                    return;
                }
            }

            base.OnMouseDown(e);
        }

        private bool ChevronHit(TreeNode node, Point p)
        {
            Rectangle r = ChevronRect(node);
            r.Inflate(Indent / 2, 0);
            return r.Contains(p);
        }

        protected override void OnBeforeExpand(TreeViewCancelEventArgs e)
        {
            if (_blockToggle) { e.Cancel = true; _blockToggle = false; return; }
            base.OnBeforeExpand(e);
        }

        protected override void OnBeforeCollapse(TreeViewCancelEventArgs e)
        {
            if (_blockToggle) { e.Cancel = true; _blockToggle = false; return; }
            base.OnBeforeCollapse(e);
        }

        protected override void OnMouseUp(MouseEventArgs e)
        {
            base.OnMouseUp(e);
            _blockToggle = false;
            _keepOnSelect = false;
            NarrowToPending();

            if (e.Button == MouseButtons.Right)
            {
                EventHandler<TreeNodeEventArgs> h = NodeContext;
                if (h != null) h(this, new TreeNodeEventArgs(NodeAtRow(e.Location), PointToScreen(e.Location)));
            }
        }

        // =====================================================================
        // Drag and drop
        // =====================================================================

        protected override void OnItemDrag(ItemDragEventArgs e)
        {
            base.OnItemDrag(e);
            TreeNode node = e.Item as TreeNode;
            if (node == null || e.Button != MouseButtons.Left) return;
            // Sections and detected ports are not the operator's to move.
            if (!IsProfile(node) && !IsFolder(node) && !IsSeparator(node)) return;
            // A pinned connection is that connection's second row: it is moved from its own place.
            if (node.Parent != null && IsSection(node.Parent)) return;

            BeginDrag(node);
        }

        /// <summary>Pick the row up; when it is one of several picked rows, all of them go.</summary>
        private void BeginDrag(TreeNode node)
        {
            _dragNodes = null;
            if (_picked.Count > 1 && _picked.Contains(node)) _dragNodes = DraggableSelection();
            else
            {
                _applying = true;
                try { SelectedNode = node; }
                finally { _applying = false; }
                _picked.Clear();
                _picked.Add(node);
                _anchor = node;
                RaiseSelectionSet();
            }
            _activeDrag = SourcesFor(node);
            // Copy as well as Move: the rows can be let go over the tab row or the panes, which open them.
            try { DoDragDrop(node, DragDropEffects.Move | DragDropEffects.Copy); }
            finally { _dragNodes = null; _activeDrag = null; _keepOnSelect = false; }
            SetDropTarget(null);
        }

        // The rows of the drag in progress (one drag at a time: the mouse is one).
        private static TreeNode[] _activeDrag;

        /// <summary>
        /// The connections and folders being dragged out of a session list, when the data is that drag; otherwise
        /// null. Something other than the list itself can take them: the tab row and the panes open them.
        /// </summary>
        public static TreeNode[] DraggedSessions(IDataObject data)
        {
            TreeNode[] drag = _activeDrag;
            if (drag == null || data == null || !data.GetDataPresent(typeof(TreeNode))) return null;
            List<TreeNode> keep = new List<TreeNode>();
            foreach (TreeNode n in drag) if (IsProfile(n) || IsFolder(n)) keep.Add(n);
            return keep.Count == 0 ? null : keep.ToArray();
        }

        /// <summary>The picked rows that can be moved, without any whose folder is moved with them anyway.</summary>
        private TreeNode[] DraggableSelection()
        {
            List<TreeNode> list = new List<TreeNode>();
            foreach (TreeNode n in SelectedNodes)
            {
                if (!IsPickable(n)) continue;
                if (n.Parent != null && IsSection(n.Parent)) continue;
                bool inside = false;
                for (TreeNode up = n.Parent; up != null; up = up.Parent) if (_picked.Contains(up)) { inside = true; break; }
                if (!inside) list.Add(n);
            }
            return list.ToArray();
        }

        private TreeNode[] SourcesFor(TreeNode source)
        {
            return (_dragNodes != null && _dragNodes.Length > 0) ? _dragNodes : new TreeNode[] { source };
        }

        protected override void OnDragOver(DragEventArgs e)
        {
            base.OnDragOver(e);

            TreeNode source = e.Data.GetData(typeof(TreeNode)) as TreeNode;
            if (source == null) { e.Effect = DragDropEffects.None; return; }

            Point client = PointToClient(new Point(e.X, e.Y));
            AutoScroll(client);

            TreeNode target = NodeAtRow(client);
            TreeDropPosition position = PositionAt(target, client);
            TreeDropEventArgs args = new TreeDropEventArgs(source, target, position);
            args.Sources = SourcesFor(source);
            EventHandler<TreeDropEventArgs> query = DropQuery;
            if (query != null) query(this, args);

            if (args.Allowed)
            {
                e.Effect = DragDropEffects.Move;
                SetDropTarget(target, position);
                // Hovering a closed folder opens it, so a drop can reach what is inside.
                if (target != null && IsFolder(target) && !target.IsExpanded && target.Nodes.Count > 0)
                {
                    DateTime now = DateTime.UtcNow;
                    if (!ReferenceEquals(_hoverFolder, target)) { _hoverFolder = target; _hoverSince = now; }
                    else if ((now - _hoverSince).TotalMilliseconds > 700) target.Expand();
                }
            }
            else
            {
                e.Effect = DragDropEffects.None;
                SetDropTarget(null);
            }
        }

        /// <summary>
        /// A folder row takes a drop in its middle half and has gaps in its top and bottom quarters; any
        /// other row is split in two. An open folder's bottom gap is its first place inside, so that is Into.
        /// </summary>
        private TreeDropPosition PositionAt(TreeNode target, Point client)
        {
            if (target == null || IsSection(target) || (target.Parent != null && IsSection(target.Parent)))
                return TreeDropPosition.Into;
            int y = client.Y - target.Bounds.Top;
            int h = Math.Max(1, target.Bounds.Height);
            if (IsFolder(target))
            {
                if (y < h / 4) return TreeDropPosition.Before;
                if (y >= h - h / 4) return (target.IsExpanded && target.Nodes.Count > 0) ? TreeDropPosition.Into : TreeDropPosition.After;
                return TreeDropPosition.Into;
            }
            return y < h / 2 ? TreeDropPosition.Before : TreeDropPosition.After;
        }

        private TreeNode _hoverFolder;
        private DateTime _hoverSince;

        protected override void OnDragLeave(EventArgs e)
        {
            base.OnDragLeave(e);
            SetDropTarget(null);
        }

        protected override void OnDragDrop(DragEventArgs e)
        {
            base.OnDragDrop(e);
            TreeNode source = e.Data.GetData(typeof(TreeNode)) as TreeNode;
            Point client = PointToClient(new Point(e.X, e.Y));
            TreeNode target = NodeAtRow(client);
            SetDropTarget(null);
            if (source == null) return;

            TreeDropEventArgs args = new TreeDropEventArgs(source, target, PositionAt(target, client));
            args.Sources = SourcesFor(source);
            EventHandler<TreeDropEventArgs> query = DropQuery;
            if (query != null) query(this, args);
            if (!args.Allowed) return;

            EventHandler<TreeDropEventArgs> done = DropCompleted;
            if (done != null) done(this, args);
        }

        private void SetDropTarget(TreeNode node)
        {
            SetDropTarget(node, TreeDropPosition.Into);
        }

        private void SetDropTarget(TreeNode node, TreeDropPosition position)
        {
            if (ReferenceEquals(node, _dropTarget) && position == _dropPosition) return;
            _dropTarget = node;
            _dropPosition = position;
            Invalidate();
        }

        /// <summary>Scroll while a drag is held near the top or bottom edge.</summary>
        private void AutoScroll(Point client)
        {
            int edge = ItemHeight;
            if (client.Y < edge) SendMessage(Handle, WM_VSCROLL, (IntPtr)0, IntPtr.Zero);          // SB_LINEUP
            else if (client.Y > ClientSize.Height - edge) SendMessage(Handle, WM_VSCROLL, (IntPtr)1, IntPtr.Zero);   // SB_LINEDOWN
        }

        // =====================================================================
        // Keys
        // =====================================================================

        protected override void OnKeyDown(KeyEventArgs e)
        {
            TreeNode lead = SelectedNode;
            if (e.KeyCode == Keys.A && e.Control && !e.Shift && !e.Alt)
            {
                PickAllConnections();
                e.Handled = true; e.SuppressKeyPress = true;
                return;
            }
            if (e.Shift && !e.Control && !e.Alt && (e.KeyCode == Keys.Up || e.KeyCode == Keys.Down) && lead != null)
            {
                List<TreeNode> rows = VisibleRows();
                int at = rows.IndexOf(lead);
                int to = at + (e.KeyCode == Keys.Up ? -1 : 1);
                if (at >= 0 && to >= 0 && to < rows.Count)
                {
                    PickRange(rows[to], false);
                    rows[to].EnsureVisible();
                }
                e.Handled = true; e.SuppressKeyPress = true;
                return;
            }
            if (e.KeyCode == Keys.Escape && _picked.Count > 1)
            {
                NarrowSelection();
                e.Handled = true; e.SuppressKeyPress = true;
                return;
            }
            if (e.KeyCode == Keys.Space && lead != null && IsPickable(lead) && (e.Control || _checkMode))
            {
                if (_checkMode) ToggleChecked(lead); else TogglePick(lead);
                e.Handled = true; e.SuppressKeyPress = true;
                return;
            }
            base.OnKeyDown(e);
        }

        // =====================================================================
        // Scrolling
        // =====================================================================
        // The vertical scroll bar is a system control that cannot be themed, so
        // the host clips it out of view and drives these instead.

        /// <summary>Number of rows currently on show, counting expanded children.</summary>
        public int VisibleNodeCount
        {
            get
            {
                int count = 0;
                TreeNode node = (Nodes.Count > 0) ? Nodes[0] : null;
                while (node != null) { count++; node = node.NextVisibleNode; }
                return count;
            }
        }

        /// <summary>Rows that fit in the client area.</summary>
        public int RowsPerPage
        {
            get
            {
                int rowHeight = Math.Max(1, ItemHeight);
                return Math.Max(1, ClientSize.Height / rowHeight);
            }
        }

        public int TopNodeIndex
        {
            get
            {
                TreeNode top = TopNode;
                if (top == null) return 0;
                int index = 0;
                TreeNode node = (Nodes.Count > 0) ? Nodes[0] : null;
                while (node != null && !ReferenceEquals(node, top)) { index++; node = node.NextVisibleNode; }
                return index;
            }
            set
            {
                int target = Math.Max(0, value);
                TreeNode node = (Nodes.Count > 0) ? Nodes[0] : null;
                for (int i = 0; i < target && node != null; i++) node = node.NextVisibleNode;
                if (node != null) TopNode = node;
            }
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                _tips.Dispose();
                if (_bold != null) _bold.Dispose();
            }
            base.Dispose(disposing);
        }
    }
}
