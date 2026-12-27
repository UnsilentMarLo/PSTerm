// PSTerm - SnippetBar.cs
// The row of buttons under the terminals, one for each snippet the user pinned. It is painted here rather
// than made of Button controls for two reasons: a click must not take the keyboard away from the terminal,
// and the buttons that do not fit the width go behind a "more" button instead of being cut off.
//
// C# 5 only - see Cell.cs for why.

using System;
using System.Collections.Generic;
using System.Drawing;
using System.Windows.Forms;

namespace PSTerm.Render
{
    public sealed class SnippetBarItem
    {
        public string Key = "";
        public string Text = "";
        public string Tip = "";

        internal Rectangle Bounds;
        /// <summary>Does not fit at the current width and is in the "more" menu.</summary>
        internal bool Overflowed;
    }

    public class SnippetBarEventArgs : EventArgs
    {
        /// <summary>The button, or null for the bar itself and for "more".</summary>
        public readonly SnippetBarItem Item;
        /// <summary>Where a menu should open, in screen coordinates.</summary>
        public readonly Point Location;
        public SnippetBarEventArgs(SnippetBarItem item, Point location) { Item = item; Location = location; }
    }

    public sealed class SnippetBar : Control
    {
        private readonly List<SnippetBarItem> _items = new List<SnippetBarItem>();
        private readonly SnippetBarItem _more = new SnippetBarItem();
        private readonly ThemedToolTip _tips = new ThemedToolTip();
        private ControlTheme _theme = new ControlTheme();
        private SnippetBarItem _hot;
        private SnippetBarItem _pressed;
        private bool _canSend = true;
        private string _emptyText = "";

        /// <summary>A button was pressed: send its snippet.</summary>
        public event EventHandler<SnippetBarEventArgs> ItemClicked;
        /// <summary>A right click, on a button or beside the buttons.</summary>
        public event EventHandler<SnippetBarEventArgs> MenuRequested;
        /// <summary>The "more" button: show the buttons that did not fit.</summary>
        public event EventHandler<SnippetBarEventArgs> MoreClicked;

        public SnippetBar()
        {
            SetStyle(ControlStyles.AllPaintingInWmPaint | ControlStyles.UserPaint |
                     ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
            // The terminal keeps the keyboard when a button is clicked.
            SetStyle(ControlStyles.Selectable, false);
            TabStop = false;
            _more.Key = "more";
            _more.Text = "More";
            _more.Tip = "The snippet buttons that do not fit this width.";
            _more.Overflowed = true;
        }

        public IList<SnippetBarItem> Items { get { return _items; } }

        /// <summary>Said in place of buttons while there are none.</summary>
        public string EmptyText
        {
            get { return _emptyText; }
            set { _emptyText = value ?? ""; Invalidate(); }
        }

        /// <summary>False draws the buttons dimmed and a click does nothing (no session to send to). A right
        /// click still works, which is why this is not Enabled.</summary>
        public bool CanSend
        {
            get { return _canSend; }
            set { if (_canSend != value) { _canSend = value; Invalidate(); } }
        }

        public void SetItems(SnippetBarItem[] items)
        {
            _items.Clear();
            if (items != null) _items.AddRange(items);
            _hot = null;
            _pressed = null;
            _tips.Hide(this);
            LayoutItems();
            Invalidate();
        }

        /// <summary>The buttons behind "more" at the current width.</summary>
        public SnippetBarItem[] HiddenItems()
        {
            LayoutItems();
            List<SnippetBarItem> hidden = new List<SnippetBarItem>();
            foreach (SnippetBarItem item in _items) if (item.Overflowed) hidden.Add(item);
            return hidden.ToArray();
        }

        /// <summary>Where a button is, in the bar's own coordinates; empty when it is behind "more".</summary>
        public Rectangle ItemBounds(string key)
        {
            LayoutItems();
            foreach (SnippetBarItem item in _items) if (item.Key == key) return item.Overflowed ? Rectangle.Empty : item.Bounds;
            return Rectangle.Empty;
        }

        public Rectangle MoreBounds
        {
            get { LayoutItems(); return _more.Bounds; }
        }

        public void ApplyTheme(ControlTheme theme)
        {
            if (theme == null) return;
            _theme = theme;
            _tips.Apply(theme);
            Invalidate();
        }

        // ---- metrics --------------------------------------------------------
        // As tall as a button or a text box elsewhere (1.85 lines of the font), with a little room round it.

        private int RowHeight { get { return (int)(Font.Height * 1.85); } }
        private int Margin0 { get { return Math.Max(2, Font.Height / 4); } }

        public int PreferredBarHeight() { return RowHeight + 2 * Margin0 + 1; }

        private int TextWidth(string text)
        {
            return TextRenderer.MeasureText(text, Font, new Size(int.MaxValue, int.MaxValue),
                TextFormatFlags.NoPadding | TextFormatFlags.NoPrefix | TextFormatFlags.SingleLine).Width;
        }

        private int ButtonWidth(SnippetBarItem item)
        {
            // A very long name is cut short with "..."; its tooltip says all of it.
            int text = Math.Min(TextWidth(item.Text), Font.Height * 12);
            return Math.Max(RowHeight * 2, text + 2 * (int)(Font.Height * 0.7));
        }

        private void LayoutItems()
        {
            int gap = Math.Max(2, (int)(Font.Height * 0.3));
            int top = 1 + Margin0;
            int height = RowHeight;
            int moreWidth = height + gap * 2;

            int total = gap;
            foreach (SnippetBarItem item in _items) total += ButtonWidth(item) + gap;
            bool overflow = total > Width;
            int limit = overflow ? Width - moreWidth - gap : Width;

            int x = gap;
            bool stopped = false;
            foreach (SnippetBarItem item in _items)
            {
                int width = ButtonWidth(item);
                // In order: once one does not fit, the rest go with it.
                if (stopped || x + width + gap > limit)
                {
                    stopped = true;
                    item.Overflowed = true;
                    item.Bounds = Rectangle.Empty;
                    continue;
                }
                item.Overflowed = false;
                item.Bounds = new Rectangle(x, top, width, height);
                x += width + gap;
            }
            _more.Bounds = stopped ? new Rectangle(Math.Max(0, Width - moreWidth - gap), top, moreWidth, height) : Rectangle.Empty;
        }

        private bool MoreShown { get { return !_more.Bounds.IsEmpty; } }

        // ---- painting -------------------------------------------------------

        protected override void OnPaint(PaintEventArgs e)
        {
            Graphics g = e.Graphics;
            using (SolidBrush back = new SolidBrush(_theme.Surface))
                g.FillRectangle(back, ClientRectangle);
            using (Pen line = new Pen(_theme.Border))
                g.DrawLine(line, 0, 0, Width, 0);

            LayoutItems();
            foreach (SnippetBarItem item in _items) if (!item.Overflowed) DrawButton(g, item, _canSend);
            if (MoreShown) DrawButton(g, _more, true);

            if (_items.Count == 0 && _emptyText.Length > 0)
            {
                Rectangle area = new Rectangle(Font.Height / 2, 1, Math.Max(0, Width - Font.Height), Height - 1);
                TextRenderer.DrawText(g, _emptyText, Font, area, _theme.TextMuted,
                    TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.SingleLine |
                    TextFormatFlags.EndEllipsis | TextFormatFlags.NoPrefix);
            }
        }

        private void DrawButton(Graphics g, SnippetBarItem item, bool enabled)
        {
            Rectangle r = item.Bounds;
            if (enabled)
            {
                Color fill = ReferenceEquals(item, _pressed) ? _theme.Selection
                    : (ReferenceEquals(item, _hot) ? _theme.FieldHover : _theme.Field);
                using (SolidBrush brush = new SolidBrush(fill))
                    g.FillRectangle(brush, r);
            }
            using (Pen pen = new Pen(enabled ? _theme.ControlOutline : Color.FromArgb(150, _theme.Border)))
                g.DrawRectangle(pen, r.Left, r.Top, r.Width - 1, r.Height - 1);

            Color ink = !enabled ? _theme.TextDisabled : ReferenceEquals(item, _pressed) ? _theme.OnSelection : _theme.Text;
            if (ReferenceEquals(item, _more))
            {
                IconFont.Draw(g, "\uE712", "...", r, ink, r.Height * 0.45f);
                return;
            }
            TextRenderer.DrawText(g, item.Text, Font, Rectangle.Inflate(r, -Math.Max(2, Font.Height / 4), 0), ink,
                TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.SingleLine |
                TextFormatFlags.EndEllipsis | TextFormatFlags.NoPrefix);
        }

        // ---- mouse ----------------------------------------------------------

        private SnippetBarItem HitTest(Point p)
        {
            LayoutItems();
            foreach (SnippetBarItem item in _items) if (!item.Overflowed && item.Bounds.Contains(p)) return item;
            if (MoreShown && _more.Bounds.Contains(p)) return _more;
            return null;
        }

        protected override void OnMouseMove(MouseEventArgs e)
        {
            base.OnMouseMove(e);
            SnippetBarItem hit = HitTest(e.Location);
            if (ReferenceEquals(hit, _hot)) return;
            _hot = hit;
            Invalidate();
            _tips.Hide(this);
            if (hit != null && !string.IsNullOrEmpty(hit.Tip))
                _tips.ShowAt(this, hit.Tip, Point.Empty);
        }

        protected override void OnMouseLeave(EventArgs e)
        {
            base.OnMouseLeave(e);
            _hot = null;
            _pressed = null;
            _tips.Hide(this);
            Invalidate();
        }

        protected override void OnMouseDown(MouseEventArgs e)
        {
            base.OnMouseDown(e);
            _tips.Hide(this);
            if (e.Button != MouseButtons.Left) return;
            SnippetBarItem hit = HitTest(e.Location);
            if (hit != null && (_canSend || ReferenceEquals(hit, _more)))
            {
                _pressed = hit;
                Invalidate();
            }
        }

        protected override void OnMouseUp(MouseEventArgs e)
        {
            base.OnMouseUp(e);
            SnippetBarItem pressed = _pressed;
            _pressed = null;
            Invalidate();
            if (e.Button == MouseButtons.Right)
            {
                SnippetBarItem under = HitTest(e.Location);
                Raise(MenuRequested, ReferenceEquals(under, _more) ? null : under, PointToScreen(e.Location));
                return;
            }
            if (e.Button != MouseButtons.Left || pressed == null || !ReferenceEquals(pressed, HitTest(e.Location))) return;
            Press(pressed);
        }

        private void Raise(EventHandler<SnippetBarEventArgs> handler, SnippetBarItem item, Point at)
        {
            if (handler != null) handler(this, new SnippetBarEventArgs(item, at));
        }

        /// <summary>Press a button (the mouse, a screen reader, or a test).</summary>
        public void Press(SnippetBarItem item)
        {
            if (item == null) return;
            if (ReferenceEquals(item, _more))
            {
                Raise(MoreClicked, null, PointToScreen(new Point(_more.Bounds.Right, _more.Bounds.Top)));
                return;
            }
            if (!_canSend) return;
            Point at = item.Overflowed ? new Point(_more.Bounds.Left, _more.Bounds.Top) : new Point(item.Bounds.Left, item.Bounds.Top);
            Raise(ItemClicked, item, PointToScreen(at));
        }

        // ---- screen readers -------------------------------------------------

        protected override AccessibleObject CreateAccessibilityInstance() { return new SnippetBarAccessible(this); }

        internal IList<SnippetBarItem> AccessibleItems()
        {
            LayoutItems();
            List<SnippetBarItem> all = new List<SnippetBarItem>(_items);
            if (MoreShown) all.Add(_more);
            return all;
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing) _tips.Dispose();
            base.Dispose(disposing);
        }
    }

    internal sealed class SnippetBarAccessible : Control.ControlAccessibleObject
    {
        private readonly SnippetBar _bar;

        public SnippetBarAccessible(SnippetBar owner) : base(owner) { _bar = owner; }

        public override AccessibleRole Role { get { return AccessibleRole.ToolBar; } }
        public override string Name
        {
            get { return string.IsNullOrEmpty(base.Name) ? "Snippet buttons" : base.Name; }
            set { base.Name = value; }
        }
        public override int GetChildCount() { return _bar.AccessibleItems().Count; }
        public override AccessibleObject GetChild(int index)
        {
            IList<SnippetBarItem> items = _bar.AccessibleItems();
            if (index < 0 || index >= items.Count) return null;
            return new SnippetButtonAccessible(this, _bar, items[index]);
        }
    }

    internal sealed class SnippetButtonAccessible : AccessibleObject
    {
        private readonly SnippetBarAccessible _parent;
        private readonly SnippetBar _bar;
        private readonly SnippetBarItem _item;

        public SnippetButtonAccessible(SnippetBarAccessible parent, SnippetBar bar, SnippetBarItem item)
        {
            _parent = parent; _bar = bar; _item = item;
        }

        public override string Name { get { return _item.Text; } set { } }
        public override string Description { get { return _item.Tip; } }
        public override string DefaultAction { get { return "Press"; } }
        public override void DoDefaultAction()
        {
            // Sending may open a window that waits for an answer: not inside the reader's own call.
            SnippetBarItem item = _item;
            SnippetBar bar = _bar;
            if (bar.IsHandleCreated) bar.BeginInvoke(new Action(delegate { bar.Press(item); }));
        }
        public override AccessibleObject Parent { get { return _parent; } }
        public override AccessibleRole Role { get { return AccessibleRole.PushButton; } }
        public override AccessibleStates State
        {
            get
            {
                AccessibleStates s = _bar.CanSend || _item.Key == "more" ? AccessibleStates.Focusable : AccessibleStates.Unavailable;
                if (_item.Overflowed && _item.Key != "more") s |= AccessibleStates.Offscreen;
                return s;
            }
        }
        public override Rectangle Bounds
        {
            get
            {
                Rectangle r = _item.Overflowed && _item.Key != "more" ? Rectangle.Empty : _item.Bounds;
                return _bar.RectangleToScreen(r);
            }
        }
    }
}
