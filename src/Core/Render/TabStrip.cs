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

        internal Rectangle Bounds;
        internal Rectangle CloseBounds;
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

    public sealed class TabStrip : Control
    {
        private readonly List<TabStripItem> _items = new List<TabStripItem>();
        private int _selectedIndex = -1;
        private int _hoverIndex = -1;
        private int _hoverCloseIndex = -1;
        private bool _hoverNewTab;
        private int _scrollOffset;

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

        public TabStrip()
        {
            SetStyle(ControlStyles.AllPaintingInWmPaint |
                     ControlStyles.UserPaint |
                     ControlStyles.OptimizedDoubleBuffer |
                     ControlStyles.ResizeRedraw, true);
            Height = 30;
            Dock = DockStyle.Top;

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
            int maxScroll = Math.Max(0, _items.Count * TabWidth - viewport);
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

        // =====================================================================
        // Layout
        // =====================================================================

        private int TrailingWidth
        {
            get { return ShowNewTabButton ? NewTabButtonWidth : 0; }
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

                int available = Math.Max(0, Width - TrailingWidth);
                int ideal = available / _items.Count;
                if (ideal > MaxTabWidth) ideal = MaxTabWidth;
                if (ideal < MinTabWidth) ideal = MinTabWidth;
                return ideal;
            }
        }

        private void LayoutTabs()
        {
            int width = TabWidth;
            int x = -_scrollOffset;
            // Sized with the interface, not in raw pixels: 16 px is a speck on a scaled display.
            int closeSize = (int)Math.Round(20 * NativeTheme.GetScale(Font));

            for (int i = 0; i < _items.Count; i++)
            {
                TabStripItem item = _items[i];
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
            int maxScroll = Math.Max(0, _items.Count * TabWidth - viewport);
            if (_scrollOffset > maxScroll) _scrollOffset = maxScroll;
            if (_selectedIndex >= 0) EnsureVisible(_selectedIndex);
            Invalidate();
        }

        private void EnsureVisible(int index)
        {
            if (index < 0 || index >= _items.Count) return;

            int width = TabWidth;
            int left = index * width;
            int right = left + width;
            int viewport = Math.Max(0, Width - TrailingWidth);

            if (left - _scrollOffset < 0) _scrollOffset = left;
            else if (right - _scrollOffset > viewport) _scrollOffset = right - viewport;

            int maxScroll = Math.Max(0, _items.Count * width - viewport);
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
                int afterTabs = _items.Count * TabWidth - _scrollOffset;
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
                if (_items[i].Bounds.Right < 0 || _items[i].Bounds.Left > clip.Right) continue;
                DrawTab(g, _items[i], i);
            }

            g.Clip = saved;

            if (ShowNewTabButton) DrawNewTabButton(g);

            using (Pen border = new Pen(BorderColor))
                g.DrawLine(border, 0, Height - 1, Width, Height - 1);

            // The panes' title bars show the same titles and dots: whatever changed here changed there.
            if (Companion != null && !Companion.IsDisposed) Companion.Invalidate(false);
        }

        private void DrawTab(Graphics g, TabStripItem item, int index)
        {
            bool selected = (index == _selectedIndex);
            bool hovered = (index == _hoverIndex);

            Color back = selected ? ActiveTabBackground : (hovered ? HoverTabBackground : TabBackground);
            using (SolidBrush brush = new SolidBrush(back))
                g.FillRectangle(brush, item.Bounds);

            // The active tab is marked with a rule along its top edge, which reads
            // faster at a glance than a shape or border change.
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

            if (!item.Mark.IsEmpty)
            {
                // A coloured band along the foot of the tab, and a tint behind it, so a
                // marked tab is findable in a long row without reading the labels.
                using (SolidBrush tint = new SolidBrush(Color.FromArgb(28, item.Mark)))
                    g.FillRectangle(tint, item.Bounds.Left, 2, item.Bounds.Width, Height - 5);
                using (SolidBrush bar = new SolidBrush(item.Mark))
                    g.FillRectangle(bar, item.Bounds.Left, Height - 4, item.Bounds.Width, 3);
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

        protected override void OnMouseMove(MouseEventArgs e)
        {
            base.OnMouseMove(e);

            bool onClose;
            int index = HitTest(e.Location, out onClose);
            bool onNewTab = NewTabBounds.Contains(e.Location);

            if (index != _hoverIndex || onClose != (_hoverCloseIndex == index) || onNewTab != _hoverNewTab)
            {
                _hoverIndex = index;
                _hoverCloseIndex = onClose ? index : -1;
                _hoverNewTab = onNewTab;
                Invalidate();

                string tip = "";
                if (onNewTab) tip = "New connection (Ctrl+Shift+T)";
                else if (index >= 0) tip = string.IsNullOrEmpty(_items[index].Tooltip) ? _items[index].Title : _items[index].Tooltip;
                if (tip != _shownTip)
                {
                    _shownTip = tip;
                    _tips.Hide(this);
                    if (!string.IsNullOrEmpty(tip)) _tips.ShowAt(this, tip, Point.Empty);
                }
            }
        }

        protected override void OnMouseLeave(EventArgs e)
        {
            base.OnMouseLeave(e);
            _hoverIndex = -1;
            _hoverCloseIndex = -1;
            _hoverNewTab = false;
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
                bool again = index == _selectedIndex;
                SelectedIndex = index;
                if (again)
                {
                    EventHandler<TabStripEventArgs> clicked = SelectedTabClicked;
                    if (clicked != null) clicked(this, new TabStripEventArgs(_items[index], index));
                }
            }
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
            SelectedIndex = Math.Max(0, Math.Min(_items.Count - 1,
                _selectedIndex + (e.Delta > 0 ? -1 : 1)));
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing && _tips != null)
            {
                _tips.Dispose();
                _tips = null;
            }
            base.Dispose(disposing);
        }
    }
}
