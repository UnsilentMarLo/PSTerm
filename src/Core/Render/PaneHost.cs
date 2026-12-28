// PSTerm - PaneHost.cs
// Shows any number of terminals at once, arranged by a PaneTree (src/Core/Layout): side by side, one
// above the other, in a grid or in any mix, with every gap between panes draggable.
//
// The terminals stay children of this control the whole time; the ones not in a pane are hidden, so
// they keep receiving output exactly as a background tab always did. With more than one pane each has
// a title bar and the active one is marked like the selected tab.
// Colours come from the tab strip, so the panes follow the theme without being told.
//
// C# 5 only - see Cell.cs for why.

using System;
using System.Collections.Generic;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Text;
using System.Windows.Forms;
using PSTerm.Layout;

namespace PSTerm.Render
{

    public class PaneEventArgs : EventArgs
    {
        public readonly int Index;
        public readonly Point ScreenLocation;
        public PaneEventArgs(int index, Point screenLocation) { Index = index; ScreenLocation = screenLocation; }
    }

    /// <summary>A tab dropped on a pane: the pane, and the side of it (Centre: onto the pane itself).</summary>
    public class PaneDropEventArgs : EventArgs
    {
        public readonly TabStripItem Item;
        public readonly int Pane;
        public readonly DockEdge Edge;
        public PaneDropEventArgs(TabStripItem item, int pane, DockEdge edge) { Item = item; Pane = pane; Edge = edge; }
    }

    /// <summary>
    /// The tinted area shown over a pane while something is dragged over it, where it would land. A window of
    /// its own, because the terminals are opaque child controls that would hide anything painted on the host.
    /// It takes no clicks and no focus.
    /// </summary>
    internal sealed class DropOverlay : Form
    {
        private Color _edge = Color.White;

        public DropOverlay()
        {
            FormBorderStyle = FormBorderStyle.None;
            ShowInTaskbar = false;
            StartPosition = FormStartPosition.Manual;
            Opacity = 0.35;
        }

        public void SetColour(Color colour)
        {
            BackColor = colour;
            _edge = colour;
        }

        protected override bool ShowWithoutActivation { get { return true; } }

        protected override CreateParams CreateParams
        {
            get
            {
                const int WS_EX_TRANSPARENT = 0x20;
                const int WS_EX_TOOLWINDOW = 0x80;
                const int WS_EX_NOACTIVATE = 0x08000000;
                CreateParams cp = base.CreateParams;
                cp.ExStyle |= WS_EX_TRANSPARENT | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE;
                return cp;
            }
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            base.OnPaint(e);
            using (Pen pen = new Pen(_edge, 4f)) e.Graphics.DrawRectangle(pen, 2, 2, Width - 5, Height - 5);
        }
    }

    public class PaneHost : Panel
    {
        /// <summary>What a pane shows: the terminal, and the tab it belongs to (for the title bar).</summary>
        private sealed class Slot
        {
            public Control Control;
            public TabStripItem Item;
        }

        private PaneTree _tree = new PaneTree();
        private PaneNode _active;
        private bool _laying;
        private PaneLayoutResult _result;
        private Size _resultSize;
        private int _resultGap;
        // The divider being dragged: the split it belongs to and which gap of it.
        private PaneNode _dragParent;
        private int _dragIndex = -1;
        // While many panes would be resized on every mouse move, the gap only shows a line until it is let go.
        private bool _dragPreview;
        private int _dragAt;
        private int _hoverHeader = -1;
        // A title bar pressed with the button down (a drag may start), and the pane being dragged by it.
        private int _pressPane = -1;
        private Point _pressPoint;
        private int _dragPane = -1;
        private DropOverlay _overlay;

        /// <summary>The tab strip whose colours the panes use, and whose items show which tabs are on screen.</summary>
        public TabStrip Strip;

        /// <summary>Shown in a pane that has no tab in it.</summary>
        public string EmptyText = "No tab here. Click here, then a tab above, to show that tab in this pane.";

        /// <summary>A click on a pane's title bar or on an empty pane: it has become the active one.</summary>
        public event EventHandler<PaneEventArgs> PaneClicked;

        /// <summary>A right click on a pane's title bar.</summary>
        public event EventHandler<PaneEventArgs> PaneContextRequested;

        /// <summary>The arrangement changed: a pane was added, closed or moved, or a gap was dragged.</summary>
        public event EventHandler LayoutChanged;

        /// <summary>A tab was dropped on a pane (DropTab): the host of the tabs decides what to show where.</summary>
        public event EventHandler<PaneDropEventArgs> TabDropped;

        /// <summary>Connections from the session list were let go over a pane (Pane, and Edge: the side of it, or Centre).</summary>
        public event EventHandler<SessionDropEventArgs> SessionsDropped;

        public PaneHost()
        {
            SetStyle(ControlStyles.OptimizedDoubleBuffer | ControlStyles.AllPaintingInWmPaint |
                     ControlStyles.UserPaint | ControlStyles.ResizeRedraw, true);
            AllowDrop = true;
            _active = _tree.Leaves()[0];
            _active.Content = new Slot();
        }

        /// <summary>
        /// The arrangement written down (see PaneTree): "p" is one pane, "c(p,p)" two side by side. A layout name
        /// of the old kind (Single, Columns, Rows, Grid) or a newer preset reads too. What the panes show is kept
        /// in order where there is room for it; a layout that cannot be read is ignored.
        /// </summary>
        public string LayoutSpec
        {
            get { return _tree.ToSpec(); }
            set
            {
                PaneTree next = PaneTree.Parse(value);
                if (next == null) return;
                if (next.ToSpec() == _tree.ToSpec()) return;
                List<PaneNode> old = _tree.Leaves();
                List<PaneNode> leaves = next.Leaves();
                int activeIndex = old.IndexOf(_active);
                for (int i = 0; i < leaves.Count; i++)
                    leaves[i].Content = i < old.Count ? old[i].Content : new Slot();
                _tree = next;
                _active = leaves[Math.Max(0, Math.Min(leaves.Count - 1, activeIndex))];
                Changed(false);
            }
        }

        public int PaneCount { get { return _tree.Count; } }

        public int ActivePane
        {
            get { int at = _tree.IndexOf(_active); return at < 0 ? 0 : at; }
            set
            {
                List<PaneNode> leaves = _tree.Leaves();
                PaneNode next = leaves[Math.Max(0, Math.Min(leaves.Count - 1, value))];
                if (ReferenceEquals(next, _active)) return;
                _active = next;
                Invalidate();
            }
        }

        private static Slot SlotOf(PaneNode leaf) { return (Slot)leaf.Content; }

        /// <summary>The terminal in each pane, null for an empty one.</summary>
        public Control[] Panes
        {
            get
            {
                List<PaneNode> leaves = _tree.Leaves();
                Control[] list = new Control[leaves.Count];
                for (int i = 0; i < leaves.Count; i++) list[i] = SlotOf(leaves[i]).Control;
                return list;
            }
        }

        /// <summary>Put these terminals in the panes, in order, with the tabs they belong to (for the title bars).</summary>
        public void SetPanes(Control[] controls, TabStripItem[] items)
        {
            List<PaneNode> leaves = _tree.Leaves();
            for (int i = 0; i < leaves.Count; i++)
            {
                Slot slot = SlotOf(leaves[i]);
                slot.Control = controls != null && i < controls.Length ? controls[i] : null;
                slot.Item = items != null && i < items.Length ? items[i] : null;
            }
            MarkShown();
            PerformLayout();
            Invalidate();
        }

        /// <summary>
        /// Show a new terminal straight away, in the first empty pane or else the active one, which it then is:
        /// it has to be on screen, at its real size, before its handle and grid are made.
        /// </summary>
        public void ShowNew(Control control, TabStripItem item)
        {
            List<PaneNode> leaves = _tree.Leaves();
            for (int i = 0; i < leaves.Count; i++)
            {
                if (SlotOf(leaves[i]).Control == null) { _active = leaves[i]; break; }
            }
            Slot slot = SlotOf(_active);
            slot.Control = control;
            slot.Item = item;
            MarkShown();
            PerformLayout();
            Invalidate();
        }

        public int IndexOfPane(Control control)
        {
            if (control == null) return -1;
            List<PaneNode> leaves = _tree.Leaves();
            for (int i = 0; i < leaves.Count; i++) if (SlotOf(leaves[i]).Control == control) return i;
            return -1;
        }

        public bool IsShown(Control control) { return IndexOfPane(control) >= 0; }

        /// <summary>Show this terminal in a pane. Wherever else it was shown, that pane is empty now.</summary>
        public void SetPane(int index, Control control, TabStripItem item)
        {
            List<PaneNode> leaves = _tree.Leaves();
            if (index < 0 || index >= leaves.Count) return;
            for (int i = 0; i < leaves.Count; i++)
            {
                Slot other = SlotOf(leaves[i]);
                if (i != index && control != null && other.Control == control) { other.Control = null; other.Item = null; }
            }
            Slot slot = SlotOf(leaves[index]);
            slot.Control = control;
            slot.Item = item;
            MarkShown();
            PerformLayout();
            Invalidate();
        }

        private void MarkShown()
        {
            if (Strip == null) return;
            List<PaneNode> leaves = _tree.Leaves();
            foreach (TabStripItem item in Strip.Items)
            {
                bool shown = false;
                if (leaves.Count > 1) for (int i = 0; i < leaves.Count; i++) if (SlotOf(leaves[i]).Item == item) shown = true;
                item.Shown = shown;
            }
            Strip.Invalidate();
        }

        // =====================================================================
        // Changing the arrangement
        // =====================================================================

        private void Changed(bool raise)
        {
            _result = null;
            MarkShown();
            PerformLayout();
            Invalidate();
            if (raise)
            {
                EventHandler handler = LayoutChanged;
                if (handler != null) handler(this, EventArgs.Empty);
            }
        }

        /// <summary>Make room beside a pane and make the new, empty pane the active one. False when there are as many panes as allowed.</summary>
        public bool SplitPane(int index, DockEdge edge)
        {
            List<PaneNode> leaves = _tree.Leaves();
            if (index < 0 || index >= leaves.Count) return false;
            PaneNode made = _tree.Split(leaves[index], edge, new Slot());
            if (made == null) return false;
            _active = made;
            Changed(true);
            return true;
        }

        /// <summary>Make room beside a pane and show this terminal in the new pane, which becomes the active one. Wherever else it was shown, that pane is empty now.</summary>
        public bool SplitPane(int index, DockEdge edge, Control control, TabStripItem item)
        {
            List<PaneNode> leaves = _tree.Leaves();
            if (index < 0 || index >= leaves.Count) return false;
            Slot slot = new Slot();
            slot.Control = control;
            slot.Item = item;
            PaneNode made = _tree.Split(leaves[index], edge, slot);
            if (made == null) return false;
            foreach (PaneNode other in leaves)
            {
                Slot s = SlotOf(other);
                if (control != null && s.Control == control) { s.Control = null; s.Item = null; }
            }
            _active = made;
            Changed(true);
            return true;
        }

        /// <summary>Take a pane away, its room going to a neighbour. The terminal in it stays open as a tab. False for the last pane.</summary>
        public bool ClosePane(int index)
        {
            List<PaneNode> leaves = _tree.Leaves();
            if (index < 0 || index >= leaves.Count) return false;
            PaneNode leaf = leaves[index];
            bool wasActive = ReferenceEquals(leaf, _active);
            if (!_tree.Remove(leaf)) return false;
            if (wasActive)
            {
                List<PaneNode> left = _tree.Leaves();
                _active = left[Math.Min(index, left.Count - 1)];
            }
            Changed(true);
            return true;
        }

        /// <summary>Move a pane to a side of another one, or swap the two (Centre).</summary>
        public bool MovePane(int from, int to, DockEdge edge)
        {
            List<PaneNode> leaves = _tree.Leaves();
            if (from < 0 || to < 0 || from >= leaves.Count || to >= leaves.Count) return false;
            bool wasActive = ReferenceEquals(leaves[from], _active);
            PaneNode moved = _tree.Move(leaves[from], leaves[to], edge);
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
        public int NeighbourOf(int index, DockEdge direction)
        {
            return PaneTree.Neighbour(Result().Bounds, index, direction);
        }

        // =====================================================================
        // Dropping onto a pane
        // =====================================================================

        /// <summary>The pane and the side of it a point on the screen is over, for something being dragged (exclude: a pane that cannot take it, or -1).</summary>
        private bool DropTargetAt(Point screen, int exclude, out int pane, out DockEdge edge)
        {
            pane = -1;
            edge = DockEdge.Centre;
            if (!IsHandleCreated) return false;
            Point p = PointToClient(screen);
            if (!ClientRectangle.Contains(p)) return false;
            Rectangle[] panes = PaneBounds();
            for (int i = 0; i < panes.Length; i++)
            {
                if (!panes[i].Contains(p)) continue;
                pane = i;
                edge = PaneTree.ZoneAt(new PaneRect(panes[i].X, panes[i].Y, panes[i].Width, panes[i].Height), p.X, p.Y);
                return !(i == exclude);
            }
            return false;
        }

        private Rectangle ZoneRectangle(int pane, DockEdge edge)
        {
            Rectangle r = PaneBounds()[pane];
            switch (edge)
            {
                case DockEdge.Left: r.Width = r.Width / 2; break;
                case DockEdge.Right: { int half = r.Width / 2; r.X = r.Right - half; r.Width = half; break; }
                case DockEdge.Top: r.Height = r.Height / 2; break;
                case DockEdge.Bottom: { int half = r.Height / 2; r.Y = r.Bottom - half; r.Height = half; break; }
            }
            return RectangleToScreen(r);
        }

        private void ShowOverlay(int pane, DockEdge edge)
        {
            Form owner = FindForm();
            if (_overlay == null || _overlay.IsDisposed)
            {
                _overlay = new DropOverlay();
                Color accent = Strip != null ? Strip.AccentColor : SystemColors.Highlight;
                _overlay.SetColour(accent);
            }
            Rectangle zone = ZoneRectangle(pane, edge);
            _overlay.Bounds = zone;
            if (!_overlay.Visible)
            {
                if (owner != null) _overlay.Show(owner); else _overlay.Show();
            }
        }

        /// <summary>Hide the tinted area shown by ShowDropHint.</summary>
        public void HideDropHint()
        {
            if (_overlay != null && !_overlay.IsDisposed && _overlay.Visible) _overlay.Hide();
        }

        /// <summary>Tint the part of the pane under a point on the screen where a dragged tab would go. False when there is no pane there.</summary>
        public bool ShowDropHint(Point screen)
        {
            int pane;
            DockEdge edge;
            if (!DropTargetAt(screen, -1, out pane, out edge)) { HideDropHint(); return false; }
            ShowOverlay(pane, edge);
            return true;
        }

        // ---- connections dragged in from the session list ------------------------------------------

        // The terminals take the drag first, and a window that does not accept a drag shows the "no" cursor,
        // so each of them (and what is inside them) hands it on to this host.
        protected override void OnControlAdded(ControlEventArgs e)
        {
            base.OnControlAdded(e);
            HookDrop(e.Control);
        }

        private void HookDrop(Control control)
        {
            if (control.AllowDrop) return;
            control.AllowDrop = true;
            control.DragEnter += ChildDragOver;
            control.DragOver += ChildDragOver;
            control.DragLeave += ChildDragLeave;
            control.DragDrop += ChildDragDrop;
            control.ControlAdded += InnerControlAdded;
            foreach (Control inner in control.Controls) HookDrop(inner);
        }

        private void InnerControlAdded(object sender, ControlEventArgs e) { HookDrop(e.Control); }
        private void ChildDragOver(object sender, DragEventArgs e) { UpdateSessionDrag(e); }
        private void ChildDragLeave(object sender, EventArgs e) { HideDropHint(); }
        private void ChildDragDrop(object sender, DragEventArgs e) { OnDragDrop(e); }

        private void UpdateSessionDrag(DragEventArgs e)
        {
            if (ThemedTreeView.DraggedSessions(e.Data) == null) { e.Effect = DragDropEffects.None; HideDropHint(); return; }
            int pane;
            DockEdge edge;
            if (!DropTargetAt(new Point(e.X, e.Y), -1, out pane, out edge)) { e.Effect = DragDropEffects.None; HideDropHint(); return; }
            e.Effect = DragDropEffects.Copy;
            ShowOverlay(pane, edge);
        }

        protected override void OnDragEnter(DragEventArgs e) { base.OnDragEnter(e); UpdateSessionDrag(e); }
        protected override void OnDragOver(DragEventArgs e) { base.OnDragOver(e); UpdateSessionDrag(e); }
        protected override void OnDragLeave(EventArgs e) { base.OnDragLeave(e); HideDropHint(); }

        protected override void OnDragDrop(DragEventArgs e)
        {
            base.OnDragDrop(e);
            HideDropHint();
            TreeNode[] nodes = ThemedTreeView.DraggedSessions(e.Data);
            if (nodes == null) return;
            int pane;
            DockEdge edge;
            if (!DropTargetAt(new Point(e.X, e.Y), -1, out pane, out edge)) return;
            EventHandler<SessionDropEventArgs> handler = SessionsDropped;
            if (handler != null) handler(this, new SessionDropEventArgs(nodes, -1, pane, edge));
        }

        /// <summary>A tab let go at a point on the screen: tell the host which pane and side it was dropped on. False when there is no pane there.</summary>
        public bool DropTab(TabStripItem item, Point screen)
        {
            HideDropHint();
            int pane;
            DockEdge edge;
            if (!DropTargetAt(screen, -1, out pane, out edge)) return false;
            EventHandler<PaneDropEventArgs> handler = TabDropped;
            if (handler == null) return false;
            handler(this, new PaneDropEventArgs(item, pane, edge));
            return true;
        }

        // =====================================================================
        // Geometry
        // =====================================================================

        private float UiScale { get { return NativeTheme.GetScale(Font); } }
        private int Gap { get { return Math.Max(3, (int)Math.Round(4 * UiScale)); } }
        private int HeaderHeight { get { return PaneCount > 1 ? Font.Height + (int)Math.Round(10 * UiScale) : 0; } }
        private int MinPaneWidth { get { return (int)Math.Round(140 * UiScale); } }
        private int MinPaneHeight { get { return HeaderHeight + (int)Math.Round(60 * UiScale); } }

        private PaneLayoutResult Result()
        {
            Rectangle all = ClientRectangle;
            if (_result == null || _resultSize != all.Size || _resultGap != Gap)
            {
                _result = _tree.Layout(new PaneRect(all.Left, all.Top, all.Width, all.Height), Gap);
                _resultSize = all.Size;
                _resultGap = Gap;
            }
            return _result;
        }

        /// <summary>The whole of each pane, title bar included, in pane order.</summary>
        private Rectangle[] PaneBounds()
        {
            PaneLayoutResult result = Result();
            Rectangle[] list = new Rectangle[result.Bounds.Length];
            for (int i = 0; i < list.Length; i++)
            {
                PaneRect r = result.Bounds[i];
                list[i] = new Rectangle(r.X, r.Y, r.Width, r.Height);
            }
            return list;
        }

        private Rectangle HeaderOf(Rectangle pane) { return new Rectangle(pane.Left, pane.Top, pane.Width, HeaderHeight); }

        private Rectangle ContentOf(Rectangle pane)
        {
            int header = HeaderHeight;
            return new Rectangle(pane.Left, pane.Top + header, pane.Width, Math.Max(0, pane.Height - header));
        }

        private PaneDivider DividerAt(Point p)
        {
            if (PaneCount < 2) return null;
            int slack = Math.Max(2, Gap / 2);
            Rectangle[] panes = PaneBounds();
            foreach (PaneDivider d in Result().Dividers)
            {
                Rectangle zone = new Rectangle(d.Bounds.X, d.Bounds.Y, d.Bounds.Width, d.Bounds.Height);
                if (d.Vertical) zone.Inflate(slack, 0); else zone.Inflate(0, slack);
                if (zone.Contains(p) && !InHeaderRow(p, panes)) return d;
            }
            return null;
        }

        private bool InHeaderRow(Point p, Rectangle[] panes)
        {
            foreach (Rectangle pane in panes) if (HeaderOf(pane).Contains(p)) return true;
            return false;
        }

        private int PaneAt(Point p)
        {
            Rectangle[] panes = PaneBounds();
            for (int i = 0; i < panes.Length; i++) if (panes[i].Contains(p)) return i;
            return -1;
        }

        protected override void OnLayout(LayoutEventArgs levent)
        {
            if (_laying) return;
            _laying = true;
            try
            {
                Rectangle[] panes = PaneBounds();
                foreach (Control child in Controls)
                {
                    int index = IndexOfPane(child);
                    if (index >= 0)
                    {
                        child.Dock = DockStyle.None;
                        child.Bounds = ContentOf(panes[index]);
                        if (!child.Visible) child.Visible = true;
                    }
                    else if (child.Visible) child.Visible = false;
                }
            }
            finally { _laying = false; }
        }

        // =====================================================================
        // Painting
        // =====================================================================

        protected override void OnPaint(PaintEventArgs e)
        {
            Graphics g = e.Graphics;
            g.TextRenderingHint = TextRenderingHint.ClearTypeGridFit;
            TabStrip s = Strip;
            Color background = s != null ? s.StripBackground : BackColor;
            using (SolidBrush brush = new SolidBrush(background)) g.FillRectangle(brush, ClientRectangle);
            if (s == null) return;

            List<PaneNode> leaves = _tree.Leaves();
            Rectangle[] panes = PaneBounds();
            for (int i = 0; i < panes.Length && i < leaves.Count; i++)
            {
                // With one pane and nothing open there is nothing to explain: the area is simply empty.
                if (SlotOf(leaves[i]).Control == null && PaneCount > 1) DrawEmpty(g, ContentOf(panes[i]), s);
                if (PaneCount > 1) DrawHeader(g, HeaderOf(panes[i]), leaves[i], s);
            }

            // A gap being dragged, with many panes: a line where it would go, the panes follow when it is let go.
            if (_dragPreview && _dragParent != null)
            {
                PaneDivider d = DragDivider();
                if (d != null)
                {
                    int half = Gap / 2;
                    Rectangle line = d.Vertical
                        ? new Rectangle(_dragAt - half, d.Bounds.Y, Gap, d.Bounds.Height)
                        : new Rectangle(d.Bounds.X, _dragAt - half, d.Bounds.Width, Gap);
                    using (SolidBrush accent = new SolidBrush(s.AccentColor)) g.FillRectangle(accent, line);
                }
            }
        }

        private void DrawEmpty(Graphics g, Rectangle content, TabStrip s)
        {
            if (content.Width <= 2 || content.Height <= 2) return;
            using (SolidBrush brush = new SolidBrush(s.TabBackground)) g.FillRectangle(brush, content);
            using (Pen pen = new Pen(s.BorderColor)) g.DrawRectangle(pen, content.Left, content.Top, content.Width - 1, content.Height - 1);
            Rectangle text = Rectangle.Inflate(content, -(int)(16 * UiScale), -(int)(16 * UiScale));
            TextRenderer.DrawText(g, EmptyText, Font, text, s.MutedTextColor,
                TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.WordBreak | TextFormatFlags.NoPrefix);
        }

        private void DrawHeader(Graphics g, Rectangle header, PaneNode leaf, TabStrip s)
        {
            bool active = ReferenceEquals(leaf, _active);
            int index = _tree.IndexOf(leaf);
            TabStripItem item = SlotOf(leaf).Item;
            TabGroup group = item != null ? item.Group : null;
            Color back = active ? s.ActiveTabBackground : (index == _hoverHeader ? s.HoverTabBackground : s.TabBackground);
            using (SolidBrush brush = new SolidBrush(back)) g.FillRectangle(brush, header);

            // The tab's colour, as on the tab: a tint and a band along the foot.
            if (item != null && !item.Mark.IsEmpty)
            {
                int band = Math.Max(3, (int)Math.Round(3 * UiScale));
                using (SolidBrush tint = new SolidBrush(Color.FromArgb(28, item.Mark))) g.FillRectangle(tint, header);
                using (SolidBrush bar = new SolidBrush(item.Mark)) g.FillRectangle(bar, header.Left, header.Bottom - band, header.Width, band);
            }

            // The top edge says which pane is the active one, and nothing else.
            if (active)
            {
                using (SolidBrush accent = new SolidBrush(s.AccentColor)) g.FillRectangle(accent, header.Left, header.Top, header.Width, Math.Max(2, (int)Math.Round(2 * UiScale)));
            }
            else
            {
                using (Pen pen = new Pen(s.BorderColor)) g.DrawLine(pen, header.Left, header.Top, header.Right - 1, header.Top);
            }

            int left = header.Left + (int)Math.Round(10 * UiScale);
            if (item != null)
            {
                int dotSize = Math.Max(6, (int)Math.Round(7 * UiScale));
                Rectangle dot = new Rectangle(left, header.Top + (header.Height - dotSize) / 2, dotSize, dotSize);
                Color dotColor;
                switch (item.State)
                {
                    case TabState.Connected: dotColor = s.ConnectedColor; break;
                    case TabState.Failed: dotColor = s.FailedColor; break;
                    case TabState.Disconnected: dotColor = s.DisconnectedColor; break;
                    default: dotColor = s.AccentColor; break;
                }
                SmoothingMode smoothing = g.SmoothingMode;
                g.SmoothingMode = SmoothingMode.AntiAlias;
                if (item.State == TabState.Disconnected) { using (Pen pen = new Pen(dotColor, 1.4f)) g.DrawEllipse(pen, dot); }
                else { using (SolidBrush brush = new SolidBrush(dotColor)) g.FillEllipse(brush, dot); }
                g.SmoothingMode = smoothing;
                left = dot.Right + (int)Math.Round(8 * UiScale);
            }
            string title = item != null ? item.Title : "Empty pane";
            int right = header.Right - (int)Math.Round(8 * UiScale);
            const TextFormatFlags line = TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis | TextFormatFlags.SingleLine | TextFormatFlags.NoPrefix;

            // The group stands at the right end: its name on its colour. The title comes first, so the label
            // takes at most two fifths.
            if (group != null)
            {
                string name = string.IsNullOrEmpty(group.Title) ? "Group" : group.Title;
                int pad = (int)Math.Round(6 * UiScale);
                int wanted = TextRenderer.MeasureText(name, Font, Size.Empty, TextFormatFlags.NoPrefix).Width + 2 * pad;
                int width = Math.Max(0, Math.Min(wanted, (right - left) * 2 / 5));
                if (width > 2 * pad)
                {
                    // Between the active pane's line and the tab colour's band, clear of both.
                    int above = header.Top + (int)Math.Round(2 * UiScale);
                    int below = header.Bottom - Math.Max(3, (int)Math.Round(3 * UiScale));
                    int height = Math.Min(Font.Height, below - above - 2);
                    Rectangle label = new Rectangle(right - width, above + (below - above - height) / 2, width, height);
                    SmoothingMode smoothing = g.SmoothingMode;
                    g.SmoothingMode = SmoothingMode.AntiAlias;
                    using (GraphicsPath shape = Rounded(label, Math.Max(2, (int)Math.Round(5 * UiScale))))
                    using (SolidBrush fill = new SolidBrush(group.Colour)) g.FillPath(fill, shape);
                    g.SmoothingMode = smoothing;
                    // Black on a light colour, white on a dark one: a group can have any colour.
                    Color ink = 0.299 * group.Colour.R + 0.587 * group.Colour.G + 0.114 * group.Colour.B > 140 ? Color.Black : Color.White;
                    TextRenderer.DrawText(g, name, Font, label, ink, group.Colour, TextFormatFlags.HorizontalCenter | line);
                    right -= width + (int)Math.Round(10 * UiScale);
                }
            }

            Rectangle text = new Rectangle(left, header.Top, Math.Max(0, right - left), header.Height);
            TextRenderer.DrawText(g, title, Font, text, active ? s.TextColor : s.MutedTextColor, TextFormatFlags.Left | line);
        }

        private static GraphicsPath Rounded(Rectangle r, int radius)
        {
            int d = radius * 2;
            GraphicsPath path = new GraphicsPath();
            path.AddArc(r.Left, r.Top, d, d, 180, 90);
            path.AddArc(r.Right - d, r.Top, d, d, 270, 90);
            path.AddArc(r.Right - d, r.Bottom - d, d, d, 0, 90);
            path.AddArc(r.Left, r.Bottom - d, d, d, 90, 90);
            path.CloseFigure();
            return path;
        }

        // =====================================================================
        // Mouse
        // =====================================================================

        /// <summary>The divider being dragged, as it is laid out now.</summary>
        private PaneDivider DragDivider()
        {
            if (_dragParent == null) return null;
            foreach (PaneDivider d in Result().Dividers)
                if (ReferenceEquals(d.Parent, _dragParent) && d.Index == _dragIndex) return d;
            return null;
        }

        protected override void OnMouseDown(MouseEventArgs e)
        {
            base.OnMouseDown(e);
            PaneDivider gap = DividerAt(e.Location);
            if (e.Button == MouseButtons.Left && gap != null)
            {
                _dragParent = gap.Parent;
                _dragIndex = gap.Index;
                _dragPreview = PaneCount > 4;
                _dragAt = gap.Vertical ? e.X : e.Y;
                Capture = true;
                return;
            }
            int index = PaneAt(e.Location);
            if (index < 0) return;
            if (e.Button == MouseButtons.Left)
            {
                // A title bar can be picked up and put down somewhere else.
                if (PaneCount > 1 && HeaderOf(PaneBounds()[index]).Contains(e.Location))
                {
                    _pressPane = index;
                    _pressPoint = e.Location;
                    Capture = true;
                }
                ActivePane = index;
                EventHandler<PaneEventArgs> clicked = PaneClicked;
                if (clicked != null) clicked(this, new PaneEventArgs(index, PointToScreen(e.Location)));
            }
            else if (e.Button == MouseButtons.Right && PaneCount > 1)
            {
                EventHandler<PaneEventArgs> menu = PaneContextRequested;
                if (menu != null) menu(this, new PaneEventArgs(index, PointToScreen(e.Location)));
            }
        }

        private void DragTo(Point at)
        {
            PaneDivider d = DragDivider();
            if (d == null) return;
            _dragAt = d.Vertical ? at.X : at.Y;
            if (_dragPreview) { Invalidate(); return; }
            ApplyDrag(d, _dragAt);
            Update();
        }

        private void ApplyDrag(PaneDivider d, int at)
        {
            int before = at - Gap / 2 - d.Start;
            PaneTree.SetBeforeSize(d, before, d.Vertical ? MinPaneWidth : MinPaneHeight);
            _result = null;
            PerformLayout();
            Invalidate();
        }

        protected override void OnMouseMove(MouseEventArgs e)
        {
            base.OnMouseMove(e);
            if (_dragParent != null)
            {
                DragTo(e.Location);
                return;
            }
            if (_pressPane >= 0 && (e.Button & MouseButtons.Left) != 0)
            {
                if (_dragPane < 0)
                {
                    Size slop = SystemInformation.DragSize;
                    if (Math.Abs(e.X - _pressPoint.X) >= slop.Width / 2 || Math.Abs(e.Y - _pressPoint.Y) >= slop.Height / 2)
                        _dragPane = _pressPane;
                }
                if (_dragPane >= 0)
                {
                    int target;
                    DockEdge edge;
                    Point screen = PointToScreen(e.Location);
                    if (DropTargetAt(screen, _dragPane, out target, out edge)) { ShowOverlay(target, edge); Cursor = Cursors.SizeAll; }
                    else { HideDropHint(); Cursor = Cursors.No; }
                    return;
                }
            }
            ShowGapPointer(e.Location);
            int hover = -1;
            Rectangle[] panes = PaneBounds();
            if (PaneCount > 1) for (int i = 0; i < panes.Length; i++) if (HeaderOf(panes[i]).Contains(e.Location)) hover = i;
            if (hover != _hoverHeader) { _hoverHeader = hover; Invalidate(); }
        }

        // The terminals have no pointer of their own and take this host's, so the resize pointer of a gap
        // must not outlive the stay in the gap.
        private void ShowGapPointer(Point at)
        {
            PaneDivider gap = DividerAt(at);
            Cursor = gap == null ? Cursors.Default : (gap.Vertical ? Cursors.VSplit : Cursors.HSplit);
        }

        protected override void OnMouseUp(MouseEventArgs e)
        {
            base.OnMouseUp(e);
            // Let go away from the gap (a drag shown as a line, or stopped at the smallest size) there is no
            // further move to put the pointer back.
            if (_dragParent != null) { EndDrag(true); ShowGapPointer(e.Location); return; }
            int pressed = _pressPane;
            int dragged = _dragPane;
            _pressPane = -1;
            _dragPane = -1;
            if (pressed >= 0) Capture = false;
            if (dragged < 0) return;
            Cursor = Cursors.Default;
            HideDropHint();
            int target;
            DockEdge edge;
            if (DropTargetAt(PointToScreen(e.Location), dragged, out target, out edge)) MovePane(dragged, target, edge);
        }

        private void EndDrag(bool apply)
        {
            PaneDivider d = apply ? DragDivider() : null;
            bool preview = _dragPreview;
            int at = _dragAt;
            _dragParent = null;
            _dragIndex = -1;
            _dragPreview = false;
            Capture = false;
            if (d != null && preview) ApplyDrag(d, at);
            else Invalidate();
            if (apply)
            {
                EventHandler handler = LayoutChanged;
                if (handler != null) handler(this, EventArgs.Empty);
            }
        }

        // A message box or another window taking the mouse ends a drag: without this the gap followed the
        // pointer afterwards with no button held.
        protected override void OnMouseCaptureChanged(EventArgs e)
        {
            base.OnMouseCaptureChanged(e);
            if (_dragParent != null && !Capture)
            {
                _dragParent = null;
                _dragIndex = -1;
                _dragPreview = false;
                Cursor = Cursors.Default;
                Invalidate();
            }
            if (!Capture && (_pressPane >= 0 || _dragPane >= 0))
            {
                _pressPane = -1;
                _dragPane = -1;
                Cursor = Cursors.Default;
                HideDropHint();
            }
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing && _overlay != null) { _overlay.Dispose(); _overlay = null; }
            base.Dispose(disposing);
        }

        protected override void OnMouseLeave(EventArgs e)
        {
            base.OnMouseLeave(e);
            // Going on from a gap into a terminal counts as leaving: the host hears no more moves after this.
            if (_dragParent == null && _dragPane < 0) Cursor = Cursors.Default;
            if (_hoverHeader != -1) { _hoverHeader = -1; Invalidate(); }
        }

        /// <summary>A double click on a gap shares the room of the two panes beside it equally again.</summary>
        protected override void OnMouseDoubleClick(MouseEventArgs e)
        {
            base.OnMouseDoubleClick(e);
            PaneDivider gap = DividerAt(e.Location);
            if (gap == null) return;
            PaneTree.Equalise(gap);
            _result = null;
            PerformLayout();
            Invalidate();
            EventHandler handler = LayoutChanged;
            if (handler != null) handler(this, EventArgs.Empty);
        }
    }
}
