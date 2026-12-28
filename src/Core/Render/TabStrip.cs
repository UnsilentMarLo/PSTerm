// PSTerm - TabStrip.cs
// An owner-drawn tab strip.
//
// WinForms' TabControl paints the strip behind its tabs with the system visual
// style and ignores BackColor, so a dark application ends up with a white band
// across the top. It also has no per-tab close button, which people expect from
// anything with tabs.
//
// This draws the whole strip, supports a close affordance per tab, a "new tab"
// button, a connection-state dot, and scrolls when tabs overflow.
//
// C# 5 only - see Cell.cs for why.

using System;
using System.Collections.Generic;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Text;
using System.Windows.Forms;

namespace PSTerm.Render
{
    public enum TabState
    {
        Connecting,
        Connected,
        Disconnected,
        Failed
    }

    public sealed class TabStripItem
    {
        public string Title = "";
        /// <summary>Extra detail shown on hover.</summary>
        public string Tooltip = "";
        public TabState State = TabState.Connecting;
        /// <summary>A colour the operator gave the tab to flag its importance, or Empty.</summary>
        public Color Mark = Color.Empty;
        /// <summary>Output has arrived in this tab since it was last in front.</summary>
        public bool Activity;
        /// <summary>Output arrived a moment ago: the activity light is drawn lit up.</summary>
        public bool Busy;
        // On screen in a pane other than the active one (split view): marked more faintly than the selected tab.
        public bool Shown;
        /// <summary>Anything the host wants to associate with this tab.</summary>
        public object Tag;
        /// <summary>The group the tab belongs to (see TabGroup), or null. The tabs of a group lie next to each other.</summary>
        public TabGroup Group;

        internal Rectangle Bounds;
        internal Rectangle CloseBounds;
    }

    /// <summary>
    /// A named, coloured run of tabs, as a browser's tab group: a chip with the name stands before its tabs,
    /// a click on the chip folds them away, and they are drawn in the group's colour.
    /// </summary>
    public sealed class TabGroup
    {
        public string Title = "";
        public Color Colour = Color.FromArgb(91, 174, 255);
        /// <summary>The tabs are folded away, leaving the chip.</summary>
        public bool Collapsed;

        internal Rectangle Chip;
    }

    public class TabGroupEventArgs : EventArgs
    {
        public readonly TabGroup Group;
        public readonly Point ScreenLocation;
        public TabGroupEventArgs(TabGroup group, Point screenLocation) { Group = group; ScreenLocation = screenLocation; }
    }

    /// <summary>
    /// Connections from the session list let go over the strip (Index: the place between tabs where they go) or
    /// over a pane (Pane and Edge, the side of it; Centre: onto the pane itself). The host opens them.
    /// </summary>
    public class SessionDropEventArgs : EventArgs
    {
        public readonly TreeNode[] Nodes;
        /// <summary>Over the strip: the group the tabs go into, and the tab to make a group with (or null).</summary>
        public TabGroup Group;
        public TabStripItem With;
        public readonly int Index;
        public readonly int Pane;
        public readonly PSTerm.Layout.DockEdge Edge;
        public SessionDropEventArgs(TreeNode[] nodes, int index, int pane, PSTerm.Layout.DockEdge edge)
        {
            Nodes = nodes; Index = index; Pane = pane; Edge = edge;
        }
    }

    public class TabStripMenuEventArgs : EventArgs
    {
        public readonly int Index;
        public readonly Point ScreenLocation;
        public TabStripMenuEventArgs(int index, Point screenLocation) { Index = index; ScreenLocation = screenLocation; }
    }

    public class TabStripEventArgs : EventArgs
    {
        public readonly TabStripItem Item;
        public readonly int Index;
        public TabStripEventArgs(TabStripItem item, int index) { Item = item; Index = index; }
    }

    public class TabDragEventArgs : EventArgs
    {
        public readonly TabStripItem Item;
        public readonly Point ScreenLocation;
        public TabDragEventArgs(TabStripItem item, Point screenLocation) { Item = item; ScreenLocation = screenLocation; }
    }

    public enum TabDropKind { None, Move, Join, NewGroup }

    /// <summary>What letting go of a dragged tab here would do; the strip shows it while the tab is held.</summary>
    public sealed class TabDropPlan
    {
        public TabDropKind Kind;
        /// <summary>Move: the tab it goes before (null: to the end).</summary>
        public TabStripItem Before;
        /// <summary>Move: the group it is in afterwards. Join: the group it is added to.</summary>
        public TabGroup Group;
        /// <summary>NewGroup: the tab to make a group with.</summary>
        public TabStripItem Target;
        /// <summary>Move: where the insertion line is drawn.</summary>
        public int Gap = -1;

        public string Describe()
        {
            switch (Kind)
            {
                case TabDropKind.Move: return Group == null ? "Move here" : "Move here, in " + Name(Group);
                case TabDropKind.Join: return "Add to " + Name(Group);
                case TabDropKind.NewGroup: return "New group with " + Target.Title;
                default: return "No change";
            }
        }

        private static string Name(TabGroup group) { return string.IsNullOrEmpty(group.Title) ? "this group" : "group " + group.Title; }
    }

    public class TabJoinEventArgs : EventArgs
    {
        public readonly TabStripItem Item;
        public readonly TabStripItem Target;
        public TabJoinEventArgs(TabStripItem item, TabStripItem target) { Item = item; Target = target; }
    }

    /// <summary>The label that follows the pointer while something is dragged: what it is and what a drop does.</summary>
    internal sealed class DragGhost : Form
    {
        private string _title = "";
        private string _action = "";
        private Color _back, _text, _muted, _edge;

        public DragGhost()
        {
            FormBorderStyle = FormBorderStyle.None;
            ShowInTaskbar = false;
            StartPosition = FormStartPosition.Manual;
            SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer, true);
            Opacity = 0.93;
        }

        protected override bool ShowWithoutActivation { get { return true; } }

        protected override CreateParams CreateParams
        {
            get
            {
                // Never takes the focus or a click, and has no place in the task switcher.
                CreateParams p = base.CreateParams;
                p.ExStyle |= 0x08000000 | 0x00000080 | 0x00000020 | 0x00000008;
                return p;
            }
        }

        public void Present(string title, string action, Font font, Color back, Color text, Color muted, Color edge, Point screen)
        {
            _title = title ?? ""; _action = action ?? ""; Font = font;
            _back = back; _text = text; _muted = muted; _edge = edge;
            int pad = font.Height / 2;
            int width = Math.Max(TextRenderer.MeasureText(_title, font, Size.Empty, TextFormatFlags.NoPrefix).Width,
                                 TextRenderer.MeasureText(_action, font, Size.Empty, TextFormatFlags.NoPrefix).Width);
            Size size = new Size(Math.Min(width, font.Height * 16) + 2 * pad, font.Height * 2 + pad + pad / 2);
            SetBounds(screen.X + font.Height, screen.Y + font.Height, size.Width, size.Height);
            if (!Visible) Show();
            // Show() may move and size a new window of its own accord.
            SetBounds(screen.X + font.Height, screen.Y + font.Height, size.Width, size.Height);
            Invalidate();
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            using (SolidBrush back = new SolidBrush(_back)) e.Graphics.FillRectangle(back, ClientRectangle);
            using (Pen edge = new Pen(_edge)) e.Graphics.DrawRectangle(edge, 0, 0, Width - 1, Height - 1);
            int pad = Font.Height / 2;
            TextFormatFlags flags = TextFormatFlags.NoPrefix | TextFormatFlags.EndEllipsis | TextFormatFlags.SingleLine;
            TextRenderer.DrawText(e.Graphics, _title, Font, new Rectangle(pad, pad / 2, Width - 2 * pad, Font.Height), _text, flags);
            TextRenderer.DrawText(e.Graphics, _action, Font, new Rectangle(pad, pad / 2 + Font.Height + pad / 4, Width - 2 * pad, Font.Height), _muted, flags);
        }
    }

    public sealed class TabStrip : Control
    {
        private readonly List<TabStripItem> _items = new List<TabStripItem>();
        private int _selectedIndex = -1;
        private int _hoverIndex = -1;
        private int _hoverCloseIndex = -1;
        private bool _hoverNewTab;
        private int _scrollOffset;
        // A tab pressed with the button still down (a drag may start), and the one being dragged.
        private int _pressIndex = -1;
        private Point _pressPoint;
        private int _dragIndex = -1;
        private TabGroup _hoverChip;
        // A group is being pressed or dragged by its chip.
        private TabGroup _pressGroup;
        private bool _groupDragging;
        // What letting go of what is dragged would do, the label beside the pointer, and the edge scrolling.
        private TabDropPlan _plan;
        private DragGhost _ghost;
        private Timer _edgeScroll;
        // The scrollbar under an overflowing row: the pointer is on it, or drags it (the offset grabbed at).
        private bool _barHot;
        private int _barGrab = -1;
        // While connections are dragged over the strip: where they would go (the x of the gap), or -1.
        private int _dropMarker = -1;

        // Colours, set by the host from the application theme.
        public Color StripBackground = Color.FromArgb(24, 26, 32);
        public Color TabBackground = Color.FromArgb(24, 26, 32);
        public Color ActiveTabBackground = Color.FromArgb(31, 34, 42);
        public Color HoverTabBackground = Color.FromArgb(38, 42, 52);
        public Color TextColor = Color.FromArgb(222, 226, 234);
        public Color MutedTextColor = Color.FromArgb(140, 148, 162);
        public Color AccentColor = Color.FromArgb(91, 174, 255);
        public Color BorderColor = Color.FromArgb(55, 60, 72);
        public Color ConnectedColor = Color.FromArgb(111, 224, 111);
        public Color DisconnectedColor = Color.FromArgb(140, 148, 162);
        public Color FailedColor = Color.FromArgb(255, 85, 85);
        /// <summary>The light on a background tab that has printed something.</summary>
        public Color ActivityColor = Color.FromArgb(255, 176, 32);

        public int MaxTabWidth = 220;
        public int MinTabWidth = 90;

        /// <summary>Show a close affordance on each tab. Off when the strip is
        /// used to switch pages in a dialog rather than to hold sessions.</summary>
        public bool ShowCloseButtons = true;
        /// <summary>Show the trailing new-session button.</summary>
        public bool ShowNewTabButton = true;
        /// <summary>Show the connection-state dot.</summary>
        public bool ShowStateDots = true;
        /// <summary>Repainted whenever the strip is (the split view's title bars).</summary>
        public Control Companion;
        /// <summary>A tab can be dragged: along the strip to move it, or out of the strip to drop it somewhere else.</summary>
        public bool AllowDrag = false;
        /// <summary>Size tabs to their widest label instead of filling the strip.</summary>
        public bool SizeToContent = false;

        private const int NewTabButtonWidth = 34;

        private ThemedToolTip _tips = new ThemedToolTip();
        private string _shownTip = "";

        public event EventHandler<TabStripEventArgs> SelectedChanged;
        public event EventHandler<TabStripEventArgs> CloseRequested;
        /// <summary>A click on the tab that is selected already (the split view puts it in the active pane).</summary>
        public event EventHandler<TabStripEventArgs> SelectedTabClicked;
        public event EventHandler NewTabRequested;
        /// <summary>Right-click on a tab (Index) or on empty strip (Index -1).</summary>
        public event EventHandler<TabStripMenuEventArgs> ContextRequested;
        /// <summary>A tab is being dragged; the point is where the pointer is, on the screen (over the strip it is only being moved).</summary>
        public event EventHandler<TabDragEventArgs> TabDragMoved;
        /// <summary>A tab was let go outside the strip.</summary>
        public event EventHandler<TabDragEventArgs> TabDropped;
        /// <summary>A drag of a tab is over, dropped or not: whatever it showed can go.</summary>
        public event EventHandler<TabDragEventArgs> TabDragEnded;
        /// <summary>A right click on a group's chip.</summary>
        public event EventHandler<TabGroupEventArgs> GroupContextRequested;
        /// <summary>A tab was dropped onto another: the host makes a group of the two.</summary>
        public event EventHandler<TabJoinEventArgs> JoinRequested;
        /// <summary>A group was folded or unfolded by a click on its chip.</summary>
        public event EventHandler<TabGroupEventArgs> GroupToggled;
        /// <summary>Connections from the session list were let go over the strip.</summary>
        public event EventHandler<SessionDropEventArgs> SessionsDropped;

        public TabStrip()
        {
            SetStyle(ControlStyles.AllPaintingInWmPaint |
                     ControlStyles.UserPaint |
                     ControlStyles.OptimizedDoubleBuffer |
                     ControlStyles.ResizeRedraw, true);
            Height = 30;
            Dock = DockStyle.Top;
            AllowDrop = true;

            // The shared tooltip: same colours, font and placement as every other tip.
        }

        public IList<TabStripItem> Items { get { return _items; } }
        public int Count { get { return _items.Count; } }

        protected override AccessibleObject CreateAccessibilityInstance() { return new TabStripAccessible(this); }
        internal Rectangle AccessibleNewTabBounds() { return NewTabBounds; }
        internal void RequestNewTab()
        {
            EventHandler h = NewTabRequested;
            if (h != null) h(this, EventArgs.Empty);
        }

        public int SelectedIndex
        {
            get { return _selectedIndex; }
            set
            {
                int next = value;
                if (next < -1) next = -1;
                if (next >= _items.Count) next = _items.Count - 1;
                if (next == _selectedIndex) return;

                // A tab folded away inside its group comes back with its group when it is chosen.
                if (next >= 0 && IsHidden(_items[next], next)) _items[next].Group.Collapsed = false;
                _selectedIndex = next;
                EnsureVisible(_selectedIndex);
                Invalidate();

                EventHandler<TabStripEventArgs> h = SelectedChanged;
                if (h != null)
                {
                    TabStripItem item = (_selectedIndex >= 0) ? _items[_selectedIndex] : null;
                    h(this, new TabStripEventArgs(item, _selectedIndex));
                }
            }
        }

        public TabStripItem SelectedItem
        {
            get { return (_selectedIndex >= 0 && _selectedIndex < _items.Count) ? _items[_selectedIndex] : null; }
        }

        public TabStripItem Add(string title, object tag)
        {
            TabStripItem item = new TabStripItem();
            item.Title = title;
            item.Tag = tag;
            _items.Add(item);
            Invalidate();
            SelectedIndex = _items.Count - 1;
            return item;
        }

        /// <summary>Show another set of tabs in place of these, without events: the host keeps the ones that were here.</summary>
        public void Replace(TabStripItem[] items, TabStripItem selected)
        {
            _items.Clear();
            if (items != null) _items.AddRange(items);
            _selectedIndex = selected == null ? -1 : _items.IndexOf(selected);
            if (_selectedIndex < 0 && _items.Count > 0) _selectedIndex = 0;
            _hoverIndex = -1;
            _hoverChip = null;
            _scrollOffset = 0;
            if (_selectedIndex >= 0) EnsureVisible(_selectedIndex);
            Invalidate();
        }

        public void RemoveAt(int index)
        {
            if (index < 0 || index >= _items.Count) return;
            _items.RemoveAt(index);

            // A tab to the left of the selected one went: the selected tab is now one place further left, and
            // is still the selected tab (closing a background tab must not switch the window to another).
            if (index < _selectedIndex) _selectedIndex--;

            if (_items.Count == 0)
            {
                _selectedIndex = -1;
            }
            else if (_selectedIndex >= _items.Count)
            {
                _selectedIndex = _items.Count - 1;
            }

            // Fewer tabs need less room: without this the row stayed scrolled, with the first tab cut off.
            int viewport = Math.Max(0, Width - TrailingWidth);
            int maxScroll = Math.Max(0, ContentWidth() - viewport);
            if (_scrollOffset > maxScroll) _scrollOffset = maxScroll;

            // Re-announce the selection: the tab at this index is a different one now.
            EventHandler<TabStripEventArgs> h = SelectedChanged;
            if (h != null)
            {
                TabStripItem item = (_selectedIndex >= 0) ? _items[_selectedIndex] : null;
                h(this, new TabStripEventArgs(item, _selectedIndex));
            }
            Invalidate();
        }

        public int IndexOf(TabStripItem item) { return _items.IndexOf(item); }

        /// <summary>Move a tab to a new position. The selection stays on the same tab.</summary>
        public void MoveItem(int from, int to)
        {
            if (from < 0 || from >= _items.Count || to < 0 || to >= _items.Count || from == to) return;

            TabStripItem selected = SelectedItem;
            TabStripItem item = _items[from];
            _items.RemoveAt(from);
            _items.Insert(to, item);

            _selectedIndex = selected != null ? _items.IndexOf(selected) : -1;
            if (_selectedIndex >= 0) EnsureVisible(_selectedIndex);
            Invalidate();
        }

        /// <summary>
        /// The tabs on screen together (Shown) are put next to each other, behind the first of them, keeping
        /// their order, so they read as one group in the row. Tabs that are not in the view keep their places.
        /// A tab in a tab group moves with all the tabs of its group, so the groups stay in one piece.
        /// </summary>
        public void GatherShown()
        {
            // Blocks: a group is one block, any other tab a block of its own.
            List<List<TabStripItem>> blocks = Blocks();
            int firstBlock = -1;
            int next = 0;
            for (int b = 0; b < blocks.Count; b++)
            {
                bool shown = false;
                foreach (TabStripItem item in blocks[b]) if (item.Shown) { shown = true; break; }
                if (!shown) continue;
                if (firstBlock < 0) { firstBlock = b; next = b + 1; continue; }
                if (b != next)
                {
                    List<TabStripItem> block = blocks[b];
                    blocks.RemoveAt(b);
                    blocks.Insert(next, block);
                }
                next++;
            }
            if (firstBlock < 0) return;

            List<TabStripItem> order = new List<TabStripItem>();
            foreach (List<TabStripItem> block in blocks) order.AddRange(block);
            bool same = true;
            for (int i = 0; i < order.Count; i++) if (!ReferenceEquals(order[i], _items[i])) { same = false; break; }
            if (same) return;

            TabStripItem selected = SelectedItem;
            _items.Clear();
            _items.AddRange(order);
            _selectedIndex = selected != null ? _items.IndexOf(selected) : -1;
            if (_selectedIndex >= 0) EnsureVisible(_selectedIndex);
            Invalidate();
        }

        private List<List<TabStripItem>> Blocks()
        {
            List<List<TabStripItem>> blocks = new List<List<TabStripItem>>();
            TabGroup previous = null;
            foreach (TabStripItem item in _items)
            {
                if (item.Group != null && ReferenceEquals(item.Group, previous)) blocks[blocks.Count - 1].Add(item);
                else
                {
                    List<TabStripItem> block = new List<TabStripItem>();
                    block.Add(item);
                    blocks.Add(block);
                }
                previous = item.Group;
            }
            return blocks;
        }

        // =====================================================================
        // Groups
        // =====================================================================

        /// <summary>The groups, in the order of their first tab.</summary>
        public IList<TabGroup> Groups
        {
            get
            {
                List<TabGroup> list = new List<TabGroup>();
                foreach (TabStripItem item in _items)
                    if (item.Group != null && !list.Contains(item.Group)) list.Add(item.Group);
                return list;
            }
        }

        /// <summary>The tabs of a group, left to right.</summary>
        public IList<TabStripItem> ItemsOf(TabGroup group)
        {
            List<TabStripItem> list = new List<TabStripItem>();
            foreach (TabStripItem item in _items) if (ReferenceEquals(item.Group, group)) list.Add(item);
            return list;
        }

        /// <summary>Put these tabs in a new group, together behind the first of them, keeping their order.</summary>
        public TabGroup CreateGroup(TabStripItem[] items, string title, Color colour)
        {
            List<TabStripItem> members = new List<TabStripItem>();
            foreach (TabStripItem item in _items) if (Array.IndexOf(items, item) >= 0) members.Add(item);
            if (members.Count == 0) return null;

            TabGroup group = new TabGroup();
            group.Title = title ?? "";
            group.Colour = colour;

            TabStripItem selected = SelectedItem;
            int at = _items.IndexOf(members[0]);
            foreach (TabStripItem item in members) _items.Remove(item);
            if (at > _items.Count) at = _items.Count;
            _items.InsertRange(at, members);
            foreach (TabStripItem item in members) item.Group = group;
            _selectedIndex = selected != null ? _items.IndexOf(selected) : -1;
            Invalidate();
            return group;
        }

        /// <summary>Put a tab at the end of a group.</summary>
        public void AddToGroup(TabStripItem item, TabGroup group)
        {
            int from = _items.IndexOf(item);
            if (from < 0 || group == null || ReferenceEquals(item.Group, group)) return;
            int last = -1;
            for (int i = 0; i < _items.Count; i++) if (ReferenceEquals(_items[i].Group, group)) last = i;
            if (last < 0) return;
            TabStripItem selected = SelectedItem;
            _items.RemoveAt(from);
            if (from < last) last--;
            _items.Insert(last + 1, item);
            item.Group = group;
            _selectedIndex = selected != null ? _items.IndexOf(selected) : -1;
            Invalidate();
        }

        /// <summary>Take a tab out of its group; it goes to the place right after it.</summary>
        public void RemoveFromGroup(TabStripItem item)
        {
            TabGroup group = item.Group;
            if (group == null) return;
            int from = _items.IndexOf(item);
            int last = -1;
            for (int i = 0; i < _items.Count; i++) if (ReferenceEquals(_items[i].Group, group)) last = i;
            item.Group = null;
            if (from >= 0 && from < last)
            {
                TabStripItem selected = SelectedItem;
                _items.RemoveAt(from);
                _items.Insert(last, item);
                _selectedIndex = selected != null ? _items.IndexOf(selected) : -1;
            }
            Invalidate();
        }

        /// <summary>Dissolve a group; its tabs stay where they are.</summary>
        public void Ungroup(TabGroup group)
        {
            foreach (TabStripItem item in _items) if (ReferenceEquals(item.Group, group)) item.Group = null;
            Invalidate();
        }

        public void SetCollapsed(TabGroup group, bool collapsed)
        {
            if (group == null || group.Collapsed == collapsed) return;
            if (collapsed) SelectOutside(group);
            group.Collapsed = collapsed;
            int viewport = Math.Max(0, Width - TrailingWidth);
            _scrollOffset = Math.Max(0, Math.Min(_scrollOffset, ContentWidth() - viewport));
            Invalidate();
        }

        /// <summary>Before a group folds, the tab in front goes to the nearest one that stays in sight.</summary>
        private void SelectOutside(TabGroup group)
        {
            TabStripItem selected = SelectedItem;
            if (selected == null || !ReferenceEquals(selected.Group, group)) return;
            int first = -1, last = -1;
            for (int i = 0; i < _items.Count; i++)
                if (ReferenceEquals(_items[i].Group, group)) { if (first < 0) first = i; last = i; }
            for (int i = last + 1; i < _items.Count; i++)
                if (_items[i].Group == null || !_items[i].Group.Collapsed) { SelectedIndex = i; return; }
            for (int i = first - 1; i >= 0; i--)
                if (_items[i].Group == null || !_items[i].Group.Collapsed) { SelectedIndex = i; return; }
        }

        /// <summary>Put a tab before another (null: at the end), in a group or in none. The selection stays.</summary>
        public void Place(TabStripItem item, TabStripItem before, TabGroup group)
        {
            if (!_items.Contains(item)) return;
            TabStripItem selected = SelectedItem;
            if (!ReferenceEquals(item, before))
            {
                _items.Remove(item);
                int at = before == null ? -1 : _items.IndexOf(before);
                _items.Insert(at < 0 ? _items.Count : at, item);
            }
            item.Group = group;
            // The tab in front is never folded away.
            if (group != null && ReferenceEquals(item, selected)) group.Collapsed = false;
            _selectedIndex = selected != null ? _items.IndexOf(selected) : -1;
            LayoutTabs();      // where the tabs are is current at once, not only after the next paint
            Invalidate();
        }

        private TabStripItem After(TabStripItem item)
        {
            int at = _items.IndexOf(item) + 1;
            return at > 0 && at < _items.Count ? _items[at] : null;
        }

        private TabDropPlan MovePlan(TabStripItem dragged, TabStripItem before, TabGroup group, int gap)
        {
            TabDropPlan plan = new TabDropPlan();
            if (dragged != null)
            {
                if (ReferenceEquals(before, dragged)) before = After(dragged);
                if (ReferenceEquals(before, After(dragged)) && ReferenceEquals(group, dragged.Group)) return plan;
            }
            plan.Kind = TabDropKind.Move;
            plan.Before = before;
            plan.Group = group;
            plan.Gap = gap;
            return plan;
        }

        /// <summary>
        /// What a drop at this point would do with a tab (dragged; null for connections from the list).
        /// The middle of a tab makes a group with it, or joins its group; the sides of a tab and the space
        /// around it move; the middle of a group's label joins the group.
        /// </summary>
        public TabDropPlan PlanDrop(TabStripItem dragged, Point at)
        {
            LayoutTabs();
            TabDropPlan plan = new TabDropPlan();

            TabGroup chip = ChipAt(new Point(at.X, Height / 2));
            if (chip != null)
            {
                IList<TabStripItem> members = ItemsOf(chip);
                TabStripItem first = members[0];
                TabStripItem after = After(members[members.Count - 1]);
                int quarter = chip.Chip.Width / 4;
                if (at.X < chip.Chip.Left + quarter) return MovePlan(dragged, first, null, chip.Chip.Left);
                if (at.X > chip.Chip.Right - quarter)
                {
                    if (chip.Collapsed) return MovePlan(dragged, after, null, chip.Chip.Right);
                    return MovePlan(dragged, first, chip, chip.Chip.Right);
                }
                if (dragged != null && ReferenceEquals(dragged.Group, chip)) return plan;
                plan.Kind = TabDropKind.Join;
                plan.Group = chip;
                return plan;
            }

            foreach (TabStripItem item in _items)
            {
                Rectangle b = item.Bounds;
                if (b.Width <= 0 || at.X < b.Left || at.X >= b.Right) continue;
                if (ReferenceEquals(item, dragged)) return plan;
                double part = (at.X - b.Left) / (double)b.Width;
                bool sameGroup = dragged != null && dragged.Group != null && ReferenceEquals(dragged.Group, item.Group);
                if (part >= 0.3 && part <= 0.7 && !sameGroup)
                {
                    if (item.Group != null) { plan.Kind = TabDropKind.Join; plan.Group = item.Group; }
                    else { plan.Kind = TabDropKind.NewGroup; plan.Target = item; }
                    return plan;
                }
                if (part < 0.5) return MovePlan(dragged, item, item.Group, b.Left);
                return MovePlan(dragged, After(item), item.Group, b.Right);
            }

            // Between things, or past the end: in no group.
            int end = 0;
            TabGroup previous = null;
            foreach (TabStripItem item in _items)
            {
                bool head = item.Group != null && !ReferenceEquals(item.Group, previous);
                previous = item.Group;
                if (!head && item.Bounds.Width <= 0) continue;
                int left = head ? item.Group.Chip.Left : item.Bounds.Left;
                if (at.X < left) return MovePlan(dragged, item, null, left);
                if (head) end = Math.Max(end, item.Group.Chip.Right);
                if (item.Bounds.Width > 0) end = Math.Max(end, item.Bounds.Right);
            }
            return MovePlan(dragged, null, null, end);
        }

        /// <summary>Do what a plan says with a dragged tab.</summary>
        public void ApplyDrop(TabStripItem item, TabDropPlan plan)
        {
            if (item == null || plan == null) return;
            switch (plan.Kind)
            {
                case TabDropKind.Move:
                    Place(item, plan.Before, plan.Group);
                    break;
                case TabDropKind.Join:
                    AddToGroup(item, plan.Group);
                    if (ReferenceEquals(item, SelectedItem)) plan.Group.Collapsed = false;
                    break;
                case TabDropKind.NewGroup:
                    Place(item, After(plan.Target), null);
                    EventHandler<TabJoinEventArgs> join = JoinRequested;
                    if (join != null) join(this, new TabJoinEventArgs(item, plan.Target));
                    else CreateGroup(new TabStripItem[] { plan.Target, item }, "", AccentColor);
                    break;
            }
            Invalidate();
        }

        /// <summary>Where the insertion line of a dragged group is drawn for this point.</summary>
        private int GroupGapAt(TabGroup group, int x)
        {
            LayoutTabs();
            int gap = -1;
            int end = 0;
            foreach (List<TabStripItem> block in Blocks())
            {
                if (ReferenceEquals(block[0].Group, group)) continue;
                int left, right;
                BlockSpan(block, out left, out right);
                end = right;
                if (x <= (left + right) / 2 && gap < 0) gap = left;
            }
            return gap < 0 ? end : gap;
        }

        private static void BlockSpan(List<TabStripItem> block, out int left, out int right)
        {
            TabStripItem head = block[0];
            left = head.Group != null ? head.Group.Chip.Left : head.Bounds.Left;
            right = head.Group != null ? head.Group.Chip.Right : left;
            foreach (TabStripItem item in block) if (item.Bounds.Width > 0) right = Math.Max(right, item.Bounds.Right);
        }

        /// <summary>Move a whole group to where the pointer is: past the middle of a neighbour it changes places with it.</summary>
        public void DragGroupTo(TabGroup group, int x)
        {
            LayoutTabs();
            List<List<TabStripItem>> blocks = Blocks();
            int own = -1;
            for (int i = 0; i < blocks.Count; i++) if (ReferenceEquals(blocks[i][0].Group, group)) own = i;
            if (own < 0) return;

            // Behind every block whose middle lies left of the point.
            int target = 0;
            for (int i = 0; i < blocks.Count; i++)
            {
                if (i == own) continue;
                int left, right;
                BlockSpan(blocks[i], out left, out right);
                if (x > (left + right) / 2) target++;
            }
            if (target == own) return;

            TabStripItem selected = SelectedItem;
            List<TabStripItem> moving = blocks[own];
            blocks.RemoveAt(own);
            blocks.Insert(target, moving);
            _items.Clear();
            foreach (List<TabStripItem> block in blocks) _items.AddRange(block);
            _selectedIndex = selected != null ? _items.IndexOf(selected) : -1;
            Invalidate();
        }

        /// <summary>
        /// Move a tab to a place in the row. It joins the group it lands inside (between two tabs of one group)
        /// and leaves its own group when it is moved out of it. Returns the place it ended up at.
        /// </summary>
        public int MoveItemToPlace(int from, int to)
        {
            if (from < 0 || from >= _items.Count) return from;
            if (to < 0) to = 0;
            if (to >= _items.Count) to = _items.Count - 1;
            if (from != to) MoveItem(from, to);
            return AdoptGroup(to);
        }

        private int AdoptGroup(int index)
        {
            TabStripItem item = _items[index];
            TabGroup previous = index > 0 ? _items[index - 1].Group : null;
            TabGroup following = index + 1 < _items.Count ? _items[index + 1].Group : null;
            TabGroup old = item.Group;
            TabGroup target = null;
            if (previous != null && ReferenceEquals(previous, following)) target = previous;
            else if (old != null && previous != null && ReferenceEquals(previous, old)) target = old;

            // Not into a folded group by a slip of the pointer: it goes behind it instead.
            if (target != null && target.Collapsed && !ReferenceEquals(target, old))
            {
                int last = index;
                for (int i = 0; i < _items.Count; i++) if (ReferenceEquals(_items[i].Group, target)) last = i;
                if (last > index)
                {
                    TabStripItem selected = SelectedItem;
                    _items.RemoveAt(index);
                    _items.Insert(last, item);
                    _selectedIndex = selected != null ? _items.IndexOf(selected) : -1;
                    index = last;
                }
                target = null;
            }
            item.Group = target;
            Invalidate();
            return index;
        }

        /// <summary>Where a tab is in the row now: no width when it is folded away.</summary>
        public Rectangle TabBounds(int index)
        {
            LayoutTabs();
            return index >= 0 && index < _items.Count ? _items[index].Bounds : Rectangle.Empty;
        }

        /// <summary>Where a group's chip is in the row now.</summary>
        public Rectangle ChipBounds(TabGroup group)
        {
            LayoutTabs();
            return group.Chip;
        }

        /// <summary>Hidden: the tab is folded away in its group.</summary>
        private bool IsHidden(TabStripItem item, int index)
        {
            return item.Group != null && item.Group.Collapsed;
        }

        /// <summary>The space between a group and what stands next to it, so it reads as one thing.</summary>
        private int GapBefore(int index)
        {
            if (index <= 0) return 0;
            TabGroup left = _items[index - 1].Group, right = _items[index].Group;
            if (ReferenceEquals(left, right)) return 0;
            return (int)Math.Round(6 * NativeTheme.GetScale(Font));
        }

        // =====================================================================
        // Layout
        // =====================================================================

        private int TrailingWidth
        {
            // The button and a little room before it: a tab that is scrolled partly out of sight ends
            // there instead of running into the "+".
            get { return ShowNewTabButton ? NewTabButtonWidth + (int)Math.Round(6 * NativeTheme.GetScale(Font)) : 0; }
        }

        private int TabWidth
        {
            get
            {
                if (_items.Count == 0) return MaxTabWidth;

                if (SizeToContent)
                {
                    // The widest label sets the width for all of them, so the
                    // strip does not shuffle as the selection moves.
                    int widest = MinTabWidth;
                    using (Graphics g = CreateGraphics())
                    {
                        foreach (TabStripItem item in _items)
                        {
                            Size size = TextRenderer.MeasureText(g, item.Title, Font,
                                new Size(int.MaxValue, int.MaxValue), TextFormatFlags.NoPrefix);
                            int needed = size.Width + 28;
                            if (needed > widest) widest = needed;
                        }
                    }
                    return Math.Min(widest, MaxTabWidth);
                }

                // The chips of the groups take their room first; the tabs that are not folded away share the rest.
                int visible = 0;
                int chips = 0;
                TabGroup previous = null;
                for (int i = 0; i < _items.Count; i++)
                {
                    TabStripItem item = _items[i];
                    if (item.Group != null && !ReferenceEquals(item.Group, previous)) chips += ChipWidth(item.Group);
                    chips += GapBefore(i);
                    previous = item.Group;
                    if (!IsHidden(item, i)) visible++;
                }
                if (visible == 0) return MaxTabWidth;
                int available = Math.Max(0, Width - TrailingWidth - chips);
                int ideal = available / visible;
                if (ideal > MaxTabWidth) ideal = MaxTabWidth;
                if (ideal < MinTabWidth) ideal = MinTabWidth;
                return ideal;
            }
        }

        private int ChevronWidth { get { return (int)Math.Round(14 * NativeTheme.GetScale(Font)); } }

        /// <summary>The room a group's label takes: the chevron and the name, as wide as they need within limits.</summary>
        private int ChipWidth(TabGroup group)
        {
            float scale = NativeTheme.GetScale(Font);
            int pad = (int)Math.Round(8 * scale);
            int max = (int)Math.Round(170 * scale);
            int width = 2 * pad + ChevronWidth;
            if (!string.IsNullOrEmpty(group.Title))
                width += (int)Math.Round(4 * scale) + TextRenderer.MeasureText(group.Title, Font, new Size(int.MaxValue, int.MaxValue), TextFormatFlags.NoPrefix).Width;
            return Math.Min(max, width);
        }

        // ---- scrolling ---------------------------------------------------------

        private int Viewport { get { return Math.Max(0, Width - TrailingWidth); } }

        /// <summary>The row is wider than the strip: there is a scrollbar along its foot.</summary>
        public bool Overflowing { get { return _items.Count > 0 && ContentWidth() > Viewport; } }

        /// <summary>How far the row is scrolled to the left.</summary>
        public int ScrollOffset
        {
            get { return _scrollOffset; }
            set
            {
                int next = Math.Max(0, Math.Min(value, ContentWidth() - Viewport));
                if (next == _scrollOffset) return;
                _scrollOffset = next;
                Invalidate();
            }
        }

        private int BarHeight { get { return Math.Max(4, (int)Math.Round(5 * NativeTheme.GetScale(Font))); } }

        private Rectangle ThumbBounds
        {
            get
            {
                int view = Viewport, all = ContentWidth();
                if (all <= view || view <= 0) return Rectangle.Empty;
                int width = Math.Max(BarHeight * 6, (int)((long)view * view / all));
                width = Math.Min(width, view);
                int x = (int)((long)(view - width) * _scrollOffset / (all - view));
                return new Rectangle(x, Height - 1 - BarHeight, width, BarHeight);
            }
        }

        private bool OnBar(Point location) { return Overflowing && location.X < Viewport && location.Y >= Height - 2 - BarHeight; }

        // The pointer at this x has taken the thumb at _barGrab.
        private void DragThumb(int x)
        {
            Rectangle thumb = ThumbBounds;
            int room = Viewport - thumb.Width;
            if (room <= 0) return;
            ScrollOffset = (int)((long)(x - _barGrab) * (ContentWidth() - Viewport) / room);
        }

        /// <summary>How wide all the chips and the tabs that are shown are together.</summary>
        private int ContentWidth()
        {
            int tab = TabWidth;
            int x = 0;
            TabGroup previous = null;
            for (int i = 0; i < _items.Count; i++)
            {
                TabStripItem item = _items[i];
                x += GapBefore(i);
                if (item.Group != null && !ReferenceEquals(item.Group, previous)) x += ChipWidth(item.Group);
                previous = item.Group;
                if (!IsHidden(item, i)) x += tab;
            }
            return x;
        }

        /// <summary>The width all the tabs take side by side: a window that sizes itself asks for it.</summary>
        public int RowWidth { get { LayoutTabs(); return ContentWidth(); } }

        private void LayoutTabs()
        {
            int width = TabWidth;
            int x = -_scrollOffset;
            // Sized with the interface, not in raw pixels: 16 px is a speck on a scaled display.
            int closeSize = (int)Math.Round(20 * NativeTheme.GetScale(Font));
            TabGroup previous = null;

            for (int i = 0; i < _items.Count; i++)
            {
                TabStripItem item = _items[i];
                x += GapBefore(i);
                if (item.Group != null && !ReferenceEquals(item.Group, previous))
                {
                    int chip = ChipWidth(item.Group);
                    item.Group.Chip = new Rectangle(x, 0, chip, Height);
                    x += chip;
                }
                previous = item.Group;

                if (IsHidden(item, i))
                {
                    item.Bounds = new Rectangle(x, 0, 0, Height);
                    item.CloseBounds = Rectangle.Empty;
                    continue;
                }
                item.Bounds = new Rectangle(x, 0, width, Height);
                item.CloseBounds = new Rectangle(
                    x + width - closeSize - 6,
                    (Height - closeSize) / 2,
                    closeSize, closeSize);
                x += width;
            }
        }

        // The selected tab is scrolled into view when it is chosen, which can be before the strip has its
        // real width: a dialog opened on its fourth page then showed no tabs at all. Look again when it grows.
        protected override void OnSizeChanged(EventArgs e)
        {
            base.OnSizeChanged(e);
            int viewport = Math.Max(0, Width - TrailingWidth);
            int maxScroll = Math.Max(0, ContentWidth() - viewport);
            if (_scrollOffset > maxScroll) _scrollOffset = maxScroll;
            if (_selectedIndex >= 0) EnsureVisible(_selectedIndex);
            Invalidate();
        }

        private void EnsureVisible(int index)
        {
            if (index < 0 || index >= _items.Count) return;

            LayoutTabs();
            // Where the tab lies in the whole row, not in the part that is scrolled into view.
            TabStripItem item = _items[index];
            int left = item.Bounds.Left + _scrollOffset;
            int right = item.Bounds.Right + _scrollOffset;
            // The first tab of a group brings the group's label into view with it.
            if (item.Group != null && (index == 0 || !ReferenceEquals(_items[index - 1].Group, item.Group)))
                left = item.Group.Chip.Left + _scrollOffset;
            int viewport = Viewport;

            if (left - _scrollOffset < 0) _scrollOffset = left;
            else if (right - _scrollOffset > viewport) _scrollOffset = right - viewport;

            int maxScroll = Math.Max(0, ContentWidth() - viewport);
            if (_scrollOffset > maxScroll) _scrollOffset = maxScroll;
            if (_scrollOffset < 0) _scrollOffset = 0;
        }

        private Rectangle NewTabBounds
        {
            get
            {
                if (!ShowNewTabButton) return Rectangle.Empty;
                // Straight after the last tab while there is room, then pinned to the
                // right edge, which is where a browser puts it too.
                int afterTabs = ContentWidth() - _scrollOffset;
                int x = Math.Min(afterTabs + 4, Width - NewTabButtonWidth);
                return new Rectangle(Math.Max(0, x), 3, NewTabButtonWidth, Height - 7);
            }
        }

        // =====================================================================
        // Painting
        // =====================================================================

        protected override void OnPaint(PaintEventArgs e)
        {
            Graphics g = e.Graphics;
            g.TextRenderingHint = TextRenderingHint.ClearTypeGridFit;
            g.SmoothingMode = SmoothingMode.AntiAlias;

            using (SolidBrush back = new SolidBrush(StripBackground))
                g.FillRectangle(back, ClientRectangle);

            LayoutTabs();

            Rectangle clip = new Rectangle(0, 0, Math.Max(0, Width - TrailingWidth), Height);
            Region saved = g.Clip;
            g.SetClip(clip);

            for (int i = 0; i < _items.Count; i++)
            {
                if (_items[i].Bounds.Width <= 0 || _items[i].Bounds.Right < 0 || _items[i].Bounds.Left > clip.Right) continue;
                DrawTab(g, _items[i], i);
            }

            DrawChips(g, clip);
            DrawGroupLines(g);
            DrawScrollBar(g);
            DrawDropMarker(g);
            g.Clip = saved;

            if (ShowNewTabButton) DrawNewTabButton(g);

            using (Pen border = new Pen(BorderColor))
                g.DrawLine(border, 0, Height - 1, Width, Height - 1);

            // The panes' title bars show the same titles and dots: whatever changed here changed there.
            if (Companion != null && !Companion.IsDisposed) Companion.Invalidate(false);
        }

        /// <summary>A group is marked by one line of its colour along the top, over its label and its tabs.</summary>
        private void DrawGroupLines(Graphics g)
        {
            int height = Math.Max(2, (int)Math.Round(3 * NativeTheme.GetScale(Font)));
            foreach (List<TabStripItem> block in Blocks())
            {
                TabGroup group = block[0].Group;
                if (group == null) continue;
                int left, right;
                BlockSpan(block, out left, out right);
                using (SolidBrush brush = new SolidBrush(group.Colour))
                    g.FillRectangle(brush, left, 0, Math.Max(0, right - left - 1), height);
            }
        }

        /// <summary>The label of each group, at the head of its tabs: a chevron and the name, and nothing around them.</summary>
        private void DrawChips(Graphics g, Rectangle clip)
        {
            float scale = NativeTheme.GetScale(Font);
            TabGroup previous = null;
            for (int i = 0; i < _items.Count; i++)
            {
                TabGroup group = _items[i].Group;
                bool first = group != null && !ReferenceEquals(group, previous);
                previous = group;
                if (!first) continue;
                Rectangle chip = group.Chip;
                if (chip.Right < 0 || chip.Left > clip.Right) continue;

                bool hot = ReferenceEquals(group, _hoverChip);
                bool target = _plan != null && _plan.Kind == TabDropKind.Join && ReferenceEquals(_plan.Group, group);
                if (hot || target)
                {
                    using (SolidBrush brush = new SolidBrush(HoverTabBackground)) g.FillRectangle(brush, chip.Left, 0, chip.Width, Height - 1);
                }
                if (target)
                {
                    using (Pen frame = new Pen(group.Colour, 2f)) g.DrawRectangle(frame, chip.Left + 1, 2, chip.Width - 3, Height - 5);
                }

                int chevron = ChevronWidth;
                int size = Math.Max(8, (int)Math.Round(chevron * 0.65));
                bool named = !string.IsNullOrEmpty(group.Title);
                int pad = (int)Math.Round(8 * scale);
                Rectangle mark = new Rectangle(chip.Left + pad, 0, chevron, Height);
                IconFont.Draw(g, group.Collapsed ? "\uE76C" : "\uE70D", group.Collapsed ? ">" : "v", mark, hot ? TextColor : MutedTextColor, size);
                if (!named) continue;
                Rectangle name = Rectangle.FromLTRB(mark.Right + (int)Math.Round(4 * scale), 0, chip.Right - pad / 2, Height);
                TextRenderer.DrawText(g, group.Title, Font, name, TextColor,
                    TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.NoPrefix | TextFormatFlags.EndEllipsis | TextFormatFlags.SingleLine | TextFormatFlags.PreserveGraphicsClipping);
            }
        }

        private void DrawScrollBar(Graphics g)
        {
            Rectangle thumb = ThumbBounds;
            if (thumb.IsEmpty) return;
            using (SolidBrush track = new SolidBrush(Color.FromArgb(90, BorderColor)))
                g.FillRectangle(track, 0, thumb.Top, Viewport, thumb.Height);
            using (SolidBrush brush = new SolidBrush(_barHot || _barGrab >= 0 ? TextColor : Color.FromArgb(150, MutedTextColor)))
                g.FillRectangle(brush, thumb);
        }

        private static Color Blend(Color a, Color b, double amount)
        {
            return Color.FromArgb(
                (int)Math.Round(a.R + (b.R - a.R) * amount),
                (int)Math.Round(a.G + (b.G - a.G) * amount),
                (int)Math.Round(a.B + (b.B - a.B) * amount));
        }

        /// <summary>What a drop would do: a line where it moves to, or a frame around the tab it groups with.</summary>
        private void DrawDropMarker(Graphics g)
        {
            if (_dropMarker >= 0)
            {
                using (SolidBrush brush = new SolidBrush(AccentColor))
                    g.FillRectangle(brush, _dropMarker - 1, 3, 3, Height - 7);
            }
            if (_plan == null) return;
            TabStripItem target = _plan.Target;
            if (_plan.Kind == TabDropKind.Join)
            {
                // The group it joins: a frame around the label and the tabs.
                foreach (List<TabStripItem> block in Blocks())
                {
                    if (!ReferenceEquals(block[0].Group, _plan.Group)) continue;
                    int left, right;
                    BlockSpan(block, out left, out right);
                    using (SolidBrush tint = new SolidBrush(Color.FromArgb(40, _plan.Group.Colour))) g.FillRectangle(tint, left, 0, right - left, Height - 1);
                    using (Pen frame = new Pen(_plan.Group.Colour, 2f)) g.DrawRectangle(frame, left + 1, 1, right - left - 3, Height - 4);
                }
            }
            else if (_plan.Kind == TabDropKind.NewGroup && target != null && target.Bounds.Width > 0)
            {
                Rectangle b = target.Bounds;
                using (SolidBrush tint = new SolidBrush(Color.FromArgb(50, AccentColor))) g.FillRectangle(tint, b);
                using (Pen frame = new Pen(AccentColor, 2f)) g.DrawRectangle(frame, b.Left + 1, 1, b.Width - 3, Height - 4);
            }
        }

        private static GraphicsPath RoundedRectangle(Rectangle r, int radius)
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

        private void DrawTab(Graphics g, TabStripItem item, int index)
        {
            bool selected = (index == _selectedIndex);
            bool hovered = (index == _hoverIndex);

            Color back = selected ? ActiveTabBackground : (hovered ? HoverTabBackground : TabBackground);
            using (SolidBrush brush = new SolidBrush(back))
                g.FillRectangle(brush, item.Bounds);

            // The active tab is marked with a rule along its top edge, which reads
            // faster at a glance than a shape or border change. In a group the top belongs to the group's line.
            if (item.Group == null)
            {
                if (selected)
                {
                    using (SolidBrush accent = new SolidBrush(AccentColor))
                        g.FillRectangle(accent, item.Bounds.Left, 0, item.Bounds.Width, 2);
                }
                else if (item.Shown)
                {
                    using (SolidBrush accent = new SolidBrush(Color.FromArgb(120, AccentColor)))
                        g.FillRectangle(accent, item.Bounds.Left, 0, item.Bounds.Width, 2);
                }
            }

            if (!item.Mark.IsEmpty)
            {
                // A coloured band along the foot of the tab, and a tint behind it, so a
                // marked tab is findable in a long row without reading the labels.
                int foot = Height - 4 - (Overflowing ? BarHeight : 0);
                using (SolidBrush tint = new SolidBrush(Color.FromArgb(28, item.Mark)))
                    g.FillRectangle(tint, item.Bounds.Left, 4, item.Bounds.Width, Math.Max(0, foot - 4));
                using (SolidBrush bar = new SolidBrush(item.Mark))
                    g.FillRectangle(bar, item.Bounds.Left, foot, item.Bounds.Width, 3);
            }

            using (Pen divider = new Pen(BorderColor))
                g.DrawLine(divider, item.Bounds.Right - 1, 6, item.Bounds.Right - 1, Height - 7);

            int textLeft = item.Bounds.Left + 12;

            if (ShowStateDots)
            {
                // A state dot makes a dead session obvious without reading the label.
                int dotSize = 7;
                Rectangle dot = new Rectangle(item.Bounds.Left + 10, (Height - dotSize) / 2, dotSize, dotSize);
                Color dotColor;
                switch (item.State)
                {
                    case TabState.Connected: dotColor = ConnectedColor; break;
                    case TabState.Failed: dotColor = FailedColor; break;
                    case TabState.Disconnected: dotColor = DisconnectedColor; break;
                    default: dotColor = AccentColor; break;
                }
                if (item.State == TabState.Disconnected)
                {
                    using (Pen pen = new Pen(dotColor, 1.4f)) g.DrawEllipse(pen, dot);
                }
                else
                {
                    using (SolidBrush brush = new SolidBrush(dotColor)) g.FillEllipse(brush, dot);
                }
                textLeft = dot.Right + 8;
            }

            int textRight = ShowCloseButtons ? (item.CloseBounds.Left - 4) : (item.Bounds.Right - 10);

            // The activity light: like the LED on a switch port, lit while output is arriving and
            // steady until the tab is looked at. It sits where the close cross would be, or left of it.
            if (item.Activity && !selected)
            {
                float scale = NativeTheme.GetScale(Font);
                int size = Math.Max(6, (int)Math.Round(8 * scale));
                Rectangle slot = item.CloseBounds;
                int right = (ShowCloseButtons && hovered) ? slot.Left - 2 : slot.Right - (slot.Width - size) / 2;
                Rectangle led = new Rectangle(right - size, (Height - size) / 2, size, size);
                if (item.Busy)
                {
                    int glow = Math.Max(2, size / 2);
                    using (SolidBrush halo = new SolidBrush(Color.FromArgb(70, ActivityColor)))
                        g.FillEllipse(halo, Rectangle.Inflate(led, glow, glow));
                }
                using (SolidBrush brush = new SolidBrush(item.Busy ? ActivityColor : Color.FromArgb(210, ActivityColor)))
                    g.FillEllipse(brush, led);
                textRight = Math.Min(textRight, led.Left - 6);
            }
            if (textRight > textLeft)
            {
                using (StringFormat format = new StringFormat())
                {
                    format.Alignment = StringAlignment.Near;
                    format.LineAlignment = StringAlignment.Center;
                    format.Trimming = StringTrimming.EllipsisCharacter;
                    format.FormatFlags = StringFormatFlags.NoWrap;

                    Color textColor = selected ? TextColor : (item.Activity ? AccentColor : MutedTextColor);
                    using (SolidBrush brush = new SolidBrush(textColor))
                    {
                        RectangleF rect = new RectangleF(textLeft, 0, textRight - textLeft, Height);
                        g.DrawString(item.Title, Font, brush, rect, format);
                    }
                }
            }

            // The close cross appears on hover or on the active tab, so a row of
            // inactive tabs is not a row of crosses.
            if (ShowCloseButtons && (selected || hovered))
            {
                bool closeHot = (index == _hoverCloseIndex);
                if (closeHot)
                {
                    using (SolidBrush brush = new SolidBrush(Color.FromArgb(60, 255, 255, 255)))
                        g.FillEllipse(brush, item.CloseBounds);
                }

                Color crossColor = closeHot ? TextColor : MutedTextColor;
                float scale = NativeTheme.GetScale(Font);
                using (Pen pen = new Pen(crossColor, 1.6f * scale))
                {
                    Rectangle c = item.CloseBounds;
                    int pad = (int)Math.Round(c.Width * 0.3);
                    g.DrawLine(pen, c.Left + pad, c.Top + pad, c.Right - pad, c.Bottom - pad);
                    g.DrawLine(pen, c.Right - pad, c.Top + pad, c.Left + pad, c.Bottom - pad);
                }
            }
        }

        private void DrawNewTabButton(Graphics g)
        {
            Rectangle bounds = NewTabBounds;

            if (_hoverNewTab)
            {
                using (SolidBrush brush = new SolidBrush(HoverTabBackground))
                using (GraphicsPath path = RoundedRect(bounds, 6))
                    g.FillPath(brush, path);
            }

            Color color = _hoverNewTab ? TextColor : MutedTextColor;
            using (Pen pen = new Pen(color, 1.8f))
            {
                pen.StartCap = LineCap.Round;
                pen.EndCap = LineCap.Round;
                int cx = bounds.Left + bounds.Width / 2;
                int cy = bounds.Top + bounds.Height / 2;
                int arm = Math.Max(5, bounds.Height / 5);
                g.DrawLine(pen, cx - arm, cy, cx + arm, cy);
                g.DrawLine(pen, cx, cy - arm, cx, cy + arm);
            }
        }

        private static GraphicsPath RoundedRect(Rectangle r, int radius)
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

        // =====================================================================
        // Mouse
        // =====================================================================

        private int HitTest(Point location, out bool onClose)
        {
            onClose = false;
            LayoutTabs();

            if (ShowNewTabButton && NewTabBounds.Contains(location)) return -1;

            for (int i = 0; i < _items.Count; i++)
            {
                if (!_items[i].Bounds.Contains(location)) continue;
                bool showsClose = ShowCloseButtons && (i == _selectedIndex || i == _hoverIndex);
                onClose = showsClose && _items[i].CloseBounds.Contains(location);
                return i;
            }
            return -1;
        }

                /// <summary>The group whose chip is under a point, or null.</summary>
        private TabGroup ChipAt(Point location)
        {
            LayoutTabs();
            TabGroup previous = null;
            foreach (TabStripItem item in _items)
            {
                TabGroup group = item.Group;
                if (group != null && !ReferenceEquals(group, previous) && group.Chip.Contains(location)) return group;
                previous = group;
            }
            return null;
        }

        protected override void OnMouseMove(MouseEventArgs e)
        {
            base.OnMouseMove(e);

            bool chipChanged = false;
            if (_barGrab >= 0) { DragThumb(e.X); Update(); return; }
            if (_dragIndex < 0 && !_groupDragging)
            {
                bool onBar = OnBar(e.Location);
                if (onBar != _barHot) { _barHot = onBar; Invalidate(); }
            }
            if (_pressGroup != null && (e.Button & MouseButtons.Left) != 0)
            {
                Size slop = SystemInformation.DragSize;
                if (!_groupDragging && Math.Abs(e.X - _pressPoint.X) >= slop.Width)
                {
                    _groupDragging = true;
                    _tips.Hide(this);
                    _shownTip = "";
                    Capture = true;
                }
                if (_groupDragging) FollowDrag(e.Location);
                return;
            }

            if (_dragIndex < 0)
            {
                TabGroup chip = ChipAt(e.Location);
                if (!ReferenceEquals(chip, _hoverChip)) { _hoverChip = chip; chipChanged = true; }
            }

            if (_pressIndex >= 0 && (e.Button & MouseButtons.Left) != 0)
            {
                if (_dragIndex < 0)
                {
                    Size slop = SystemInformation.DragSize;
                    if (Math.Abs(e.X - _pressPoint.X) >= slop.Width / 2 || Math.Abs(e.Y - _pressPoint.Y) >= slop.Height / 2)
                    {
                        _dragIndex = _pressIndex;
                        _tips.Hide(this);
                        _shownTip = "";
                        Capture = true;
                    }
                }
                if (_dragIndex >= 0 && _dragIndex < _items.Count)
                {
                    TabStripItem dragged = _items[_dragIndex];
                    FollowDrag(e.Location);
                    EventHandler<TabDragEventArgs> moved = TabDragMoved;
                    if (moved != null) moved(this, new TabDragEventArgs(dragged, PointToScreen(e.Location)));
                    return;
                }
            }

            bool onClose;
            int index = HitTest(e.Location, out onClose);
            bool onNewTab = NewTabBounds.Contains(e.Location);

            if (index != _hoverIndex || onClose != (_hoverCloseIndex == index) || onNewTab != _hoverNewTab || chipChanged)
            {
                _hoverIndex = index;
                _hoverCloseIndex = onClose ? index : -1;
                _hoverNewTab = onNewTab;
                Invalidate();

                string tip = "";
                if (onNewTab) tip = "New connection (Ctrl+Shift+T)";
                else if (_hoverChip != null)
                    tip = (string.IsNullOrEmpty(_hoverChip.Title) ? "Group" : _hoverChip.Title) + " (" + ItemsOf(_hoverChip).Count + (ItemsOf(_hoverChip).Count == 1 ? " tab" : " tabs") + "). Click to " +
                        (_hoverChip.Collapsed ? "expand" : "collapse") + ", drag to move, right-click for more.";
                else if (index >= 0) tip = string.IsNullOrEmpty(_items[index].Tooltip) ? _items[index].Title : _items[index].Tooltip;
                if (tip != _shownTip)
                {
                    _shownTip = tip;
                    _tips.Hide(this);
                    if (!string.IsNullOrEmpty(tip)) _tips.ShowAt(this, tip, Point.Empty);
                }
            }
        }

        // While something is held: what a drop here would do, shown in the strip and beside the pointer.
        private void FollowDrag(Point at)
        {
            bool inside = ClientRectangle.Contains(at);
            string title, action;
            if (_groupDragging)
            {
                _plan = null;
                _dropMarker = inside ? GroupGapAt(_pressGroup, at.X) : -1;
                title = string.IsNullOrEmpty(_pressGroup.Title) ? "Group" : _pressGroup.Title;
                action = inside ? "Move group here" : "No change";
            }
            else
            {
                if (_dragIndex < 0 || _dragIndex >= _items.Count) return;
                TabStripItem dragged = _items[_dragIndex];
                _plan = inside ? PlanDrop(dragged, at) : null;
                _dropMarker = _plan != null && _plan.Kind == TabDropKind.Move ? Math.Max(1, _plan.Gap) : -1;
                title = dragged.Title;
                action = _plan != null ? _plan.Describe() : "Drop on a pane to show it there";
            }

            if (_ghost == null || _ghost.IsDisposed) _ghost = new DragGhost();
            Form owner = FindForm();
            if (owner != null) _ghost.Owner = owner;
            _ghost.Present(title, action, Font, HoverTabBackground, TextColor, MutedTextColor, AccentColor, PointToScreen(at));

            // Held near an end of an overflowing row, the row scrolls under the pointer.
            int edge = BarHeight * 6;
            bool scroll = inside && Overflowing && (at.X < edge || (at.X > Viewport - edge && at.X < Viewport + edge));
            if (scroll && _edgeScroll == null)
            {
                _edgeScroll = new Timer();
                _edgeScroll.Interval = 40;
                _edgeScroll.Tick += delegate
                {
                    Point now = PointToClient(Control.MousePosition);
                    int by = BarHeight * 3;
                    ScrollOffset = now.X < Viewport / 2 ? _scrollOffset - by : _scrollOffset + by;
                };
                _edgeScroll.Start();
            }
            else if (!scroll) StopEdgeScroll();
            Invalidate();
            Update();
        }

        private void StopEdgeScroll()
        {
            if (_edgeScroll == null) return;
            _edgeScroll.Stop();
            _edgeScroll.Dispose();
            _edgeScroll = null;
        }

        // The drag is over, one way or the other: nothing of it stays on screen.
        private void EndDragShow()
        {
            _plan = null;
            _dropMarker = -1;
            StopEdgeScroll();
            if (_ghost != null) { _ghost.Dispose(); _ghost = null; }
            Invalidate();
        }

        protected override void OnMouseLeave(EventArgs e)
        {
            base.OnMouseLeave(e);
            _barHot = false;
            _hoverIndex = -1;
            _hoverCloseIndex = -1;
            _hoverNewTab = false;
            _hoverChip = null;
            _shownTip = "";
            _tips.Hide(this);
            Invalidate();
        }

        protected override void OnMouseDown(MouseEventArgs e)
        {
            base.OnMouseDown(e);

            if (NewTabBounds.Contains(e.Location) && e.Button == MouseButtons.Left)
            {
                EventHandler h = NewTabRequested;
                if (h != null) h(this, EventArgs.Empty);
                return;
            }

            if (e.Button == MouseButtons.Left && OnBar(e.Location))
            {
                Rectangle thumb = ThumbBounds;
                if (e.X >= thumb.Left && e.X < thumb.Right) { _barGrab = e.X - thumb.Left; Capture = true; }
                else ScrollOffset += e.X < thumb.Left ? -Viewport / 2 : Viewport / 2;
                Invalidate();
                return;
            }

            TabGroup chip = ChipAt(e.Location);
            if (chip != null)
            {
                if (e.Button == MouseButtons.Left)
                {
                    // Folding waits for the button to come up: until then this may be the start of a drag.
                    _pressGroup = chip;
                    _groupDragging = false;
                    _pressPoint = e.Location;
                }
                else if (e.Button == MouseButtons.Right)
                {
                    EventHandler<TabGroupEventArgs> context = GroupContextRequested;
                    if (context != null) context(this, new TabGroupEventArgs(chip, PointToScreen(e.Location)));
                }
                return;
            }

            bool onClose;
            int index = HitTest(e.Location, out onClose);

            if (e.Button == MouseButtons.Right)
            {
                EventHandler<TabStripMenuEventArgs> menu = ContextRequested;
                if (menu != null) menu(this, new TabStripMenuEventArgs(index, PointToScreen(e.Location)));
                return;
            }

            if (index < 0) return;

            // Middle-click closes anywhere on the tab, as in a browser.
            if (ShowCloseButtons && (e.Button == MouseButtons.Middle || (e.Button == MouseButtons.Left && onClose)))
            {
                RaiseClose(index);
                return;
            }

            if (e.Button == MouseButtons.Left)
            {
                if (AllowDrag) { _pressIndex = index; _pressPoint = e.Location; }
                bool again = index == _selectedIndex;
                SelectedIndex = index;
                if (again)
                {
                    EventHandler<TabStripEventArgs> clicked = SelectedTabClicked;
                    if (clicked != null) clicked(this, new TabStripEventArgs(_items[index], index));
                }
            }
        }

        protected override void OnMouseUp(MouseEventArgs e)
        {
            base.OnMouseUp(e);
            if (_barGrab >= 0)
            {
                _barGrab = -1;
                Capture = false;
                Invalidate();
                return;
            }
            if (_pressGroup != null)
            {
                TabGroup group = _pressGroup;
                bool moved = _groupDragging;
                _pressGroup = null;
                _groupDragging = false;
                EndDragShow();
                if (moved)
                {
                    Capture = false;
                    if (ClientRectangle.Contains(e.Location)) DragGroupTo(group, e.X);
                }
                else if (e.Button == MouseButtons.Left)
                {
                    SetCollapsed(group, !group.Collapsed);
                    EventHandler<TabGroupEventArgs> toggled = GroupToggled;
                    if (toggled != null) toggled(this, new TabGroupEventArgs(group, PointToScreen(e.Location)));
                }
                return;
            }
            int dragged = _dragIndex;
            _pressIndex = -1;
            _dragIndex = -1;
            if (dragged < 0) return;
            EndDragShow();
            Capture = false;
            if (dragged >= _items.Count) return;
            TabStripItem item = _items[dragged];
            TabDragEventArgs args = new TabDragEventArgs(item, PointToScreen(e.Location));
            if (ClientRectangle.Contains(e.Location)) ApplyDrop(item, PlanDrop(item, e.Location));
            else
            {
                EventHandler<TabDragEventArgs> dropped = TabDropped;
                if (dropped != null) dropped(this, args);
            }
            EventHandler<TabDragEventArgs> ended = TabDragEnded;
            if (ended != null) ended(this, args);
        }

        // Another window taking the mouse ends a drag without dropping anything.
        protected override void OnMouseCaptureChanged(EventArgs e)
        {
            base.OnMouseCaptureChanged(e);
            if (Capture) return;
            _barGrab = -1;
            if (_groupDragging) { _pressGroup = null; _groupDragging = false; EndDragShow(); }
            if (_dragIndex < 0) return;
            int dragged = _dragIndex;
            _pressIndex = -1;
            _dragIndex = -1;
            EndDragShow();
            EventHandler<TabDragEventArgs> ended = TabDragEnded;
            if (ended != null && dragged < _items.Count) ended(this, new TabDragEventArgs(_items[dragged], Point.Empty));
        }

        // =====================================================================
        // Connections dragged in from the session list
        // =====================================================================

        private void UpdateSessionDrag(DragEventArgs e)
        {
            TreeNode[] nodes = ThemedTreeView.DraggedSessions(e.Data);
            if (nodes == null) { e.Effect = DragDropEffects.None; EndDragShow(); return; }
            e.Effect = DragDropEffects.Copy;
            _plan = PlanDrop(null, PointToClient(new Point(e.X, e.Y)));
            _dropMarker = _plan.Kind == TabDropKind.Move ? Math.Max(1, _plan.Gap) : -1;
            Invalidate();
        }

        protected override void OnDragEnter(DragEventArgs e) { base.OnDragEnter(e); UpdateSessionDrag(e); }
        protected override void OnDragOver(DragEventArgs e) { base.OnDragOver(e); UpdateSessionDrag(e); }
        protected override void OnDragLeave(EventArgs e) { base.OnDragLeave(e); EndDragShow(); }

        protected override void OnDragDrop(DragEventArgs e)
        {
            base.OnDragDrop(e);
            TreeNode[] nodes = ThemedTreeView.DraggedSessions(e.Data);
            TabDropPlan plan = nodes == null ? null : PlanDrop(null, PointToClient(new Point(e.X, e.Y)));
            EndDragShow();
            if (plan == null) return;

            int index = plan.Before == null ? _items.Count : _items.IndexOf(plan.Before);
            if (plan.Kind == TabDropKind.NewGroup) index = _items.IndexOf(plan.Target) + 1;
            SessionDropEventArgs args = new SessionDropEventArgs(nodes, index, -1, PSTerm.Layout.DockEdge.Centre);
            args.Group = plan.Group;
            args.With = plan.Target;
            EventHandler<SessionDropEventArgs> handler = SessionsDropped;
            if (handler != null) handler(this, args);
        }

        private void RaiseClose(int index)
        {
            if (index < 0 || index >= _items.Count) return;
            EventHandler<TabStripEventArgs> h = CloseRequested;
            if (h != null) h(this, new TabStripEventArgs(_items[index], index));
        }

        protected override void OnMouseWheel(MouseEventArgs e)
        {
            base.OnMouseWheel(e);
            if (_items.Count == 0) return;
            // A row that does not fit is scrolled; one that does steps through the tabs.
            if (Overflowing)
            {
                ScrollOffset -= (int)Math.Round(e.Delta / 120.0 * 60 * NativeTheme.GetScale(Font));
                return;
            }
            SelectedIndex = Math.Max(0, Math.Min(_items.Count - 1,
                _selectedIndex + (e.Delta > 0 ? -1 : 1)));
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing) { StopEdgeScroll(); if (_ghost != null) { _ghost.Dispose(); _ghost = null; } }
            if (disposing && _tips != null)
            {
                _tips.Dispose();
                _tips = null;
            }
            base.Dispose(disposing);
        }
    }
}
