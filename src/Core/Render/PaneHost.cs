// PSTerm - PaneHost.cs
// Shows one, two or four terminals at once: side by side, one above the other, or in four quarters.
//
// The terminals stay children of this control the whole time; the ones not in a pane are hidden, so
// they keep receiving output exactly as a background tab always did. With more than one pane each has
// a title bar, the active one is marked like the selected tab, and the gaps between panes can be dragged.
// Colours come from the tab strip, so the panes follow the theme without being told.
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
    public enum PaneLayout
    {
        Single,
        Columns,
        Rows,
        Grid
    }

    public class PaneEventArgs : EventArgs
    {
        public readonly int Index;
        public readonly Point ScreenLocation;
        public PaneEventArgs(int index, Point screenLocation) { Index = index; ScreenLocation = screenLocation; }
    }

    public class PaneHost : Panel
    {
        private PaneLayout _layout = PaneLayout.Single;
        private Control[] _panes = new Control[1];
        private TabStripItem[] _items = new TabStripItem[1];
        private int _active;
        private float _splitX = 0.5f;
        private float _splitY = 0.5f;
        private bool _laying;
        // 1: dragging the upright gap, 2: the level one.
        private int _drag;
        private int _hoverHeader = -1;

        /// <summary>The tab strip whose colours the panes use, and whose items show which tabs are on screen.</summary>
        public TabStrip Strip;

        /// <summary>Shown in a pane that has no tab in it.</summary>
        public string EmptyText = "No tab here. Click here, then a tab above, to show that tab in this pane.";

        /// <summary>A click on a pane's title bar or on an empty pane: it has become the active one.</summary>
        public event EventHandler<PaneEventArgs> PaneClicked;

        /// <summary>A right click on a pane's title bar.</summary>
        public event EventHandler<PaneEventArgs> PaneContextRequested;

        public PaneHost()
        {
            SetStyle(ControlStyles.OptimizedDoubleBuffer | ControlStyles.AllPaintingInWmPaint |
                     ControlStyles.UserPaint | ControlStyles.ResizeRedraw, true);
        }

        public PaneLayout PaneLayout
        {
            get { return _layout; }
            set
            {
                if (_layout == value) return;
                _layout = value;
                Array.Resize(ref _panes, PaneCount);
                Array.Resize(ref _items, PaneCount);
                if (_active >= PaneCount) _active = 0;
                MarkShown();
                PerformLayout();
                Invalidate();
            }
        }

        public int PaneCount
        {
            get
            {
                switch (_layout)
                {
                    case PaneLayout.Columns:
                    case PaneLayout.Rows: return 2;
                    case PaneLayout.Grid: return 4;
                    default: return 1;
                }
            }
        }

        public int ActivePane
        {
            get { return _active; }
            set
            {
                int next = Math.Max(0, Math.Min(PaneCount - 1, value));
                if (next == _active) return;
                _active = next;
                Invalidate();
            }
        }

        /// <summary>The terminal in each pane, null for an empty one.</summary>
        public Control[] Panes { get { return (Control[])_panes.Clone(); } }

        /// <summary>Put these terminals in the panes, in order, with the tabs they belong to (for the title bars).</summary>
        public void SetPanes(Control[] controls, TabStripItem[] items)
        {
            Control[] next = new Control[PaneCount];
            TabStripItem[] nextItems = new TabStripItem[PaneCount];
            for (int i = 0; i < PaneCount; i++)
            {
                if (controls != null && i < controls.Length) next[i] = controls[i];
                if (items != null && i < items.Length) nextItems[i] = items[i];
            }
            _panes = next;
            _items = nextItems;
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
            for (int i = 0; i < _panes.Length; i++)
            {
                if (_panes[i] == null) { _active = i; break; }
            }
            _panes[_active] = control;
            _items[_active] = item;
            MarkShown();
            PerformLayout();
            Invalidate();
        }

        public int IndexOfPane(Control control)
        {
            if (control == null) return -1;
            for (int i = 0; i < _panes.Length; i++) if (_panes[i] == control) return i;
            return -1;
        }

        public bool IsShown(Control control) { return IndexOfPane(control) >= 0; }

        private void MarkShown()
        {
            if (Strip == null) return;
            foreach (TabStripItem item in Strip.Items)
            {
                bool shown = false;
                if (PaneCount > 1) for (int i = 0; i < _items.Length; i++) if (_items[i] == item) shown = true;
                item.Shown = shown;
            }
            Strip.Invalidate();
        }

        // =====================================================================
        // Geometry
        // =====================================================================

        private float UiScale { get { return NativeTheme.GetScale(Font); } }
        private int Gap { get { return Math.Max(3, (int)Math.Round(4 * UiScale)); } }
        private int HeaderHeight { get { return PaneCount > 1 ? Font.Height + (int)Math.Round(8 * UiScale) : 0; } }

        /// <summary>The whole of each pane, title bar included.</summary>
        private Rectangle[] PaneBounds()
        {
            Rectangle all = ClientRectangle;
            int gap = Gap;
            int splitX = all.Left + (int)Math.Round((all.Width - gap) * _splitX);
            int splitY = all.Top + (int)Math.Round((all.Height - gap) * _splitY);
            Rectangle left = new Rectangle(all.Left, all.Top, splitX - all.Left, all.Height);
            Rectangle right = new Rectangle(splitX + gap, all.Top, all.Right - splitX - gap, all.Height);
            Rectangle top = new Rectangle(all.Left, all.Top, all.Width, splitY - all.Top);
            Rectangle bottom = new Rectangle(all.Left, splitY + gap, all.Width, all.Bottom - splitY - gap);
            switch (_layout)
            {
                case PaneLayout.Columns: return new Rectangle[] { left, right };
                case PaneLayout.Rows: return new Rectangle[] { top, bottom };
                case PaneLayout.Grid:
                    return new Rectangle[]
                    {
                        Rectangle.Intersect(left, top), Rectangle.Intersect(right, top),
                        Rectangle.Intersect(left, bottom), Rectangle.Intersect(right, bottom)
                    };
                default: return new Rectangle[] { all };
            }
        }

        private Rectangle HeaderOf(Rectangle pane) { return new Rectangle(pane.Left, pane.Top, pane.Width, HeaderHeight); }

        private Rectangle ContentOf(Rectangle pane)
        {
            int header = HeaderHeight;
            return new Rectangle(pane.Left, pane.Top + header, pane.Width, Math.Max(0, pane.Height - header));
        }

        private int GapAt(Point p)
        {
            if (_layout == PaneLayout.Single) return 0;
            Rectangle[] panes = PaneBounds();
            int slack = Math.Max(2, Gap / 2);
            if (_layout != PaneLayout.Rows)
            {
                int x = panes[0].Right;
                if (p.X >= x - slack && p.X < x + Gap + slack && !InHeaderRow(p, panes)) return 1;
            }
            if (_layout != PaneLayout.Columns)
            {
                int y = panes[0].Bottom;
                if (p.Y >= y - slack && p.Y < y + Gap + slack) return 2;
            }
            return 0;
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

            Rectangle[] panes = PaneBounds();
            for (int i = 0; i < panes.Length; i++)
            {
                // With one pane and nothing open there is nothing to explain: the area is simply empty.
                if (_panes[i] == null && PaneCount > 1) DrawEmpty(g, ContentOf(panes[i]), s);
                if (PaneCount > 1) DrawHeader(g, HeaderOf(panes[i]), i, s);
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

        private void DrawHeader(Graphics g, Rectangle header, int index, TabStrip s)
        {
            bool active = index == _active;
            Color back = active ? s.ActiveTabBackground : (index == _hoverHeader ? s.HoverTabBackground : s.TabBackground);
            using (SolidBrush brush = new SolidBrush(back)) g.FillRectangle(brush, header);
            if (active)
            {
                using (SolidBrush accent = new SolidBrush(s.AccentColor)) g.FillRectangle(accent, header.Left, header.Top, header.Width, Math.Max(2, (int)Math.Round(2 * UiScale)));
            }
            else
            {
                using (Pen pen = new Pen(s.BorderColor)) g.DrawLine(pen, header.Left, header.Top, header.Right - 1, header.Top);
            }

            TabStripItem item = _items[index];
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
            Rectangle text = new Rectangle(left, header.Top, Math.Max(0, header.Right - left - (int)(8 * UiScale)), header.Height);
            TextRenderer.DrawText(g, title, Font, text, active ? s.TextColor : s.MutedTextColor,
                TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis | TextFormatFlags.SingleLine | TextFormatFlags.NoPrefix);
        }

        // =====================================================================
        // Mouse
        // =====================================================================

        protected override void OnMouseDown(MouseEventArgs e)
        {
            base.OnMouseDown(e);
            int gap = GapAt(e.Location);
            if (e.Button == MouseButtons.Left && gap != 0)
            {
                _drag = gap;
                Capture = true;
                return;
            }
            int index = PaneAt(e.Location);
            if (index < 0) return;
            if (e.Button == MouseButtons.Left)
            {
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

        protected override void OnMouseMove(MouseEventArgs e)
        {
            base.OnMouseMove(e);
            if (_drag != 0)
            {
                Rectangle all = ClientRectangle;
                if (_drag == 1 && all.Width > Gap) _splitX = Clamp((e.X - all.Left - Gap / 2f) / (all.Width - Gap));
                if (_drag == 2 && all.Height > Gap) _splitY = Clamp((e.Y - all.Top - Gap / 2f) / (all.Height - Gap));
                PerformLayout();
                Invalidate();
                Update();
                return;
            }
            int gap = GapAt(e.Location);
            Cursor = gap == 1 ? Cursors.VSplit : (gap == 2 ? Cursors.HSplit : Cursors.Default);
            int hover = -1;
            Rectangle[] panes = PaneBounds();
            if (PaneCount > 1) for (int i = 0; i < panes.Length; i++) if (HeaderOf(panes[i]).Contains(e.Location)) hover = i;
            if (hover != _hoverHeader) { _hoverHeader = hover; Invalidate(); }
        }

        protected override void OnMouseUp(MouseEventArgs e)
        {
            base.OnMouseUp(e);
            if (_drag != 0) { _drag = 0; Capture = false; }
        }

        // A message box or another window taking the mouse ends a drag: without this the gap followed the
        // pointer afterwards with no button held.
        protected override void OnMouseCaptureChanged(EventArgs e)
        {
            base.OnMouseCaptureChanged(e);
            _drag = 0;
        }

        protected override void OnMouseLeave(EventArgs e)
        {
            base.OnMouseLeave(e);
            if (_hoverHeader != -1) { _hoverHeader = -1; Invalidate(); }
        }

        /// <summary>A double click on a gap puts it back in the middle.</summary>
        protected override void OnMouseDoubleClick(MouseEventArgs e)
        {
            base.OnMouseDoubleClick(e);
            int gap = GapAt(e.Location);
            if (gap == 1) _splitX = 0.5f;
            if (gap == 2) _splitY = 0.5f;
            if (gap != 0) { PerformLayout(); Invalidate(); }
        }

        private static float Clamp(float value) { return Math.Max(0.15f, Math.Min(0.85f, value)); }
    }
}
