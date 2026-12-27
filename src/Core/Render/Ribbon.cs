// PSTerm - Ribbon.cs
// A toolbar with an icon above each caption and the buttons gathered into labelled
// groups, in the manner of Microsoft Word's ribbon, plus the small pieces it shares
// with the rest of the interface: the icon font and a tooltip that follows the theme.
//
// Icons are glyphs from the icon font Windows ships (Segoe Fluent Icons on Windows
// 11, Segoe MDL2 Assets on Windows 10), so there are no image files to carry and
// they scale with the display. Where neither font is installed a plain letter is
// drawn instead, so a button is never blank.
//
// C# 5 only - see Cell.cs for why.

using System;
using System.Collections.Generic;
using System.Drawing;
using System.Runtime.InteropServices;
using System.Drawing.Drawing2D;
using System.Drawing.Text;
using System.Windows.Forms;

namespace PSTerm.Render
{
    /// <summary>The icon font, resolved once.</summary>
    public static class IconFont
    {
        private static string _family;
        private static bool _resolved;

        public static string Family
        {
            get
            {
                if (_resolved) return _family;
                _resolved = true;
                using (InstalledFontCollection fonts = new InstalledFontCollection())
                {
                    foreach (string wanted in new string[] { "Segoe Fluent Icons", "Segoe MDL2 Assets" })
                    {
                        foreach (FontFamily f in fonts.Families)
                        {
                            if (string.Equals(f.Name, wanted, StringComparison.OrdinalIgnoreCase))
                            {
                                _family = f.Name;
                                return _family;
                            }
                        }
                    }
                }
                _family = null;
                return null;
            }
        }

        public static bool Available { get { return Family != null; } }

        public static Font Create(float pixelSize)
        {
            string family = Family;
            if (family == null) return null;
            try { return new Font(family, pixelSize, FontStyle.Regular, GraphicsUnit.Pixel); }
            catch (Exception) { return null; }
        }

        /// <summary>Draw a glyph centred in a rectangle.</summary>
        public static void Draw(Graphics g, string glyph, string fallback, Rectangle bounds, Color colour, float pixelSize)
        {
            using (Font font = Create(pixelSize))
            {
                string text = (font != null) ? glyph : fallback;
                Font use = font;
                bool ownFont = false;
                if (use == null)
                {
                    use = new Font(FontFamily.GenericSansSerif, pixelSize * 0.8f, FontStyle.Bold, GraphicsUnit.Pixel);
                    ownFont = true;
                }
                try
                {
                    TextRenderer.DrawText(g, text, use, bounds, colour,
                        TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter |
                        TextFormatFlags.NoPadding | TextFormatFlags.NoPrefix | TextFormatFlags.SingleLine);
                }
                finally { if (ownFont) use.Dispose(); }
            }
        }
    }

    /// <summary>
    /// The one tooltip the whole application uses: drawn in the application's colours, in the
    /// system UI font at one size, and placed beside the mouse pointer. The colours are shared
    /// by every instance, so changing the theme anywhere changes them everywhere; the system
    /// tooltip is light and would be the last white thing on a dark window.
    /// </summary>
    public sealed class ThemedToolTip : IDisposable
    {
        private static Color _back = Color.FromArgb(32, 35, 43);
        private static Color _border = Color.FromArgb(58, 63, 76);
        private static Color _text = Color.FromArgb(228, 231, 238);
        private static Font _font;

        private readonly ToolTip _tip = new ToolTip();
        private readonly Timer _delay = new Timer();
        private Control _delayOwner;
        private string _delayText;
        private bool _shown;
        private string _pending;
        private bool _disposed;
        private readonly Dictionary<Control, string> _texts = new Dictionary<Control, string>();

        public ThemedToolTip()
        {
            _tip.OwnerDraw = true;
            _tip.InitialDelay = 450;
            _tip.ReshowDelay = 150;
            _tip.AutoPopDelay = 12000;
            _tip.Popup += OnPopup;
            _tip.Draw += OnDraw;
            _delay.Tick += OnDelayTick;
        }

        /// <summary>The font every tip uses, whatever font the control it belongs to has
        /// (a button showing an icon glyph would otherwise give a tip in the icon font).</summary>
        private static Font TipFont
        {
            get
            {
                if (_font == null) _font = NativeTheme.GetUiFont();
                return _font;
            }
        }

        private static float Scale { get { return NativeTheme.GetScale(TipFont); } }

        public void Apply(ControlTheme theme)
        {
            if (theme == null) return;
            _back = theme.Surface;
            _border = theme.BorderStrong;
            _text = theme.Text;
        }

        public void SetTip(Control control, string text)
        {
            if (control == null) return;
            bool known = _texts.ContainsKey(control);
            _texts[control] = text ?? "";
            _tip.SetToolTip(control, text ?? "");
            if (known) return;
            control.HandleCreated += OnControlHandle;
            ComboBox combo = control as ComboBox;
            if (combo != null && combo.IsHandleCreated) EditHover.Attach(this, combo);
        }

        /// <summary>
        /// Attach the tip again once a control has its window. When a window is rebuilt before the form is
        /// shown (a text box is, while a dialog is put together), .NET still counts the tip as attached and
        /// never adds it to the new window: the label beside the box showed the tip and the box did not.
        /// </summary>
        private void OnControlHandle(object sender, EventArgs e)
        {
            Control control = (Control)sender;
            control.BeginInvoke(new MethodInvoker(delegate { Reattach(control); }));
        }

        private void Reattach(Control control)
        {
            string text;
            if (_disposed || control.IsDisposed || !_texts.TryGetValue(control, out text)) return;
            _tip.SetToolTip(control, "");
            _tip.SetToolTip(control, text);
            ComboBox combo = control as ComboBox;
            if (combo != null && combo.IsHandleCreated) EditHover.Attach(this, combo);
        }

        /// <summary>
        /// The typing area of an editable drop-down is a window of its own, which the system tooltip does
        /// not watch. This shows the drop-down's tip while the pointer is over it.
        /// </summary>
        private sealed class EditHover : NativeWindow
        {
            private const int WM_MOUSEMOVE = 0x0200, WM_LBUTTONDOWN = 0x0201, WM_KEYDOWN = 0x0100, WM_MOUSELEAVE = 0x02A3, WM_NCDESTROY = 0x0082;

            [StructLayout(LayoutKind.Sequential)]
            private struct TRACKMOUSEEVENT { public int cbSize; public int dwFlags; public IntPtr hwndTrack; public int dwHoverTime; }

            [DllImport("user32.dll")] private static extern bool TrackMouseEvent(ref TRACKMOUSEEVENT track);
            [DllImport("user32.dll", CharSet = CharSet.Unicode)] private static extern IntPtr FindWindowEx(IntPtr parent, IntPtr after, string className, string title);

            private static readonly Dictionary<IntPtr, EditHover> _attached = new Dictionary<IntPtr, EditHover>();

            private ThemedToolTip _owner;
            private ComboBox _combo;
            private bool _over;

            public static void Attach(ThemedToolTip owner, ComboBox combo)
            {
                IntPtr edit = FindWindowEx(combo.Handle, IntPtr.Zero, "Edit", null);
                if (edit == IntPtr.Zero || _attached.ContainsKey(edit)) return;
                EditHover hover = new EditHover();
                hover._owner = owner;
                hover._combo = combo;
                hover.AssignHandle(edit);
                _attached[edit] = hover;
            }

            protected override void WndProc(ref Message m)
            {
                if (m.Msg == WM_MOUSEMOVE && !_over)
                {
                    _over = true;
                    TRACKMOUSEEVENT track = new TRACKMOUSEEVENT();
                    track.cbSize = Marshal.SizeOf(typeof(TRACKMOUSEEVENT));
                    track.dwFlags = 0x00000002;     // TME_LEAVE
                    track.hwndTrack = Handle;
                    TrackMouseEvent(ref track);
                    string text;
                    if (!_owner._disposed && _owner._texts.TryGetValue(_combo, out text)) _owner.ShowAt(_combo, text, Point.Empty);
                }
                else if (m.Msg == WM_MOUSELEAVE || m.Msg == WM_LBUTTONDOWN || m.Msg == WM_KEYDOWN)
                {
                    if (m.Msg == WM_MOUSELEAVE) _over = false;
                    if (!_owner._disposed) _owner.Hide(_combo);
                }
                else if (m.Msg == WM_NCDESTROY) _attached.Remove(Handle);
                base.WndProc(ref m);
            }
        }

        /// <summary>
        /// Show a tip for something that is not a control of its own (a ribbon button, a tab, a
        /// tree row). It appears beside the pointer after the usual delay, or at once when
        /// another tip was showing a moment ago. <paramref name="location"/> is not used any more;
        /// it stays so callers do not change.
        /// </summary>
        public void ShowAt(Control owner, string text, Point location)
        {
            if (owner == null || string.IsNullOrEmpty(text)) return;
            _delayOwner = owner;
            _delayText = text;
            _delay.Stop();
            _delay.Interval = _shown ? 60 : 450;
            _delay.Start();
        }

        public void Hide(Control owner)
        {
            _delay.Stop();
            _delayOwner = null;
            _shown = false;
            if (owner != null) _tip.Hide(owner);
        }

        private void OnDelayTick(object sender, EventArgs e)
        {
            _delay.Stop();
            Control owner = _delayOwner;
            string text = _delayText;
            if (owner == null || owner.IsDisposed || !owner.IsHandleCreated || string.IsNullOrEmpty(text)) return;

            // Beside the pointer, flipped to stay on the screen.
            Point cursor = Cursor.Position;
            Size size = Measure(text);
            Rectangle area = Screen.FromPoint(cursor).WorkingArea;
            float scale = Scale;
            int x = cursor.X + (int)(10 * scale);
            int y = cursor.Y + (int)(22 * scale);
            if (x + size.Width > area.Right) x = Math.Max(area.Left, area.Right - size.Width);
            if (y + size.Height > area.Bottom) y = Math.Max(area.Top, cursor.Y - size.Height - (int)(6 * scale));

            _pending = text;
            _shown = true;
            _tip.Show(text, owner, owner.PointToClient(new Point(x, y)), 12000);
        }

        private static Size Measure(string text)
        {
            float scale = Scale;
            Size size = TextRenderer.MeasureText(text ?? "", TipFont,
                new Size((int)(420 * scale), int.MaxValue), TextFormatFlags.NoPrefix | TextFormatFlags.WordBreak);
            return new Size(size.Width + (int)(18 * scale), size.Height + (int)(12 * scale));
        }

        private void OnPopup(object sender, PopupEventArgs e)
        {
            string text = _tip.GetToolTip(e.AssociatedControl);
            if (string.IsNullOrEmpty(text)) text = _pending;
            e.ToolTipSize = Measure(text);
        }

        private void OnDraw(object sender, DrawToolTipEventArgs e)
        {
            using (SolidBrush brush = new SolidBrush(_back))
                e.Graphics.FillRectangle(brush, e.Bounds);
            using (Pen pen = new Pen(_border))
                e.Graphics.DrawRectangle(pen, 0, 0, e.Bounds.Width - 1, e.Bounds.Height - 1);

            float scale = Scale;
            Rectangle text = Rectangle.Inflate(e.Bounds, -(int)(8 * scale), -(int)(5 * scale));
            TextRenderer.DrawText(e.Graphics, e.ToolTipText, TipFont, text, _text,
                TextFormatFlags.Left | TextFormatFlags.VerticalCenter |
                TextFormatFlags.NoPrefix | TextFormatFlags.WordBreak);
        }

        public void Dispose()
        {
            _disposed = true;
            foreach (Control control in _texts.Keys) control.HandleCreated -= OnControlHandle;
            _texts.Clear();
            _delay.Stop();
            _delay.Tick -= OnDelayTick;
            _delay.Dispose();
            _tip.Popup -= OnPopup;
            _tip.Draw -= OnDraw;
            _tip.Dispose();
        }
    }
    // =========================================================================
    // Ribbon
    // =========================================================================

    public sealed class RibbonItem
    {
        public string Key = "";
        public string Text = "";
        /// <summary>Icon-font character.</summary>
        public string Glyph = "";
        /// <summary>Letter drawn when no icon font is installed.</summary>
        public string Fallback = "?";
        public string Tip = "";
        public string Group = "";
        public bool Enabled = true;
        /// <summary>Shows a drop-down arrow; the host opens a menu when clicked.</summary>
        public bool DropDown = false;
        /// <summary>A toggle that stays pressed while on.</summary>
        public bool Toggle = false;
        public bool Checked = false;

        internal Rectangle Bounds;
        /// <summary>Does not fit at the current width and is in the "more" menu.</summary>
        internal bool Overflowed;
    }

    public class RibbonEventArgs : EventArgs
    {
        public readonly RibbonItem Item;
        /// <summary>Where a drop-down menu should open, in screen coordinates.</summary>
        public readonly Point MenuLocation;
        public RibbonEventArgs(RibbonItem item, Point menuLocation) { Item = item; MenuLocation = menuLocation; }
    }

    public sealed class RibbonBar : Control
    {
        private readonly List<RibbonItem> _items = new List<RibbonItem>();
        private RibbonItem _hot;
        private RibbonItem _pressed;
        private readonly ThemedToolTip _tips = new ThemedToolTip();
        private ControlTheme _theme = new ControlTheme();

        private int _iconSize;
        private int _padX;
        private int _gap;
        private int _labelHeight;
        private int _vPad;
        private int _buttonHeight;

        // The "more" button that holds whatever does not fit the width of the window.
        private readonly RibbonItem _more = new RibbonItem();
        private ContextMenuStrip _moreMenu;

        public event EventHandler<RibbonEventArgs> ItemClicked;

        public RibbonBar()
        {
            SetStyle(ControlStyles.AllPaintingInWmPaint | ControlStyles.UserPaint |
                     ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
            Dock = DockStyle.Top;
            TabStop = false;

            _more.Key = "more";
            _more.Text = "More";
            _more.Glyph = "\uE712";
            _more.Fallback = "...";
            _more.Tip = "More commands: the window is too narrow for the whole toolbar.";
            _more.Overflowed = true;       // not a real item: only shown when something is hidden
        }

        public IList<RibbonItem> Items { get { return _items; } }

        protected override AccessibleObject CreateAccessibilityInstance() { return new RibbonAccessible(this); }

        /// <summary>Every button a screen reader can reach: all of them, then "more" when some did not fit.</summary>
        internal IList<RibbonItem> AccessibleItems()
        {
            List<RibbonItem> all = new List<RibbonItem>(_items);
            if (MoreShown) all.Add(_more);
            return all;
        }

        /// <summary>Press a button from outside the mouse (a screen reader's "invoke").</summary>
        internal void ActivateItem(RibbonItem item)
        {
            if (item == null || !item.Enabled) return;
            if (ReferenceEquals(item, _more)) { ShowMoreMenu(); return; }
            Point anchor = item.Overflowed ? new Point(_more.Bounds.Left, _more.Bounds.Bottom) : new Point(item.Bounds.Left, item.Bounds.Bottom);
            RaiseClicked(item, anchor);
        }

        public void ApplyTheme(ControlTheme theme)
        {
            if (theme == null) return;
            _theme = theme;
            _tips.Apply(theme);
            Invalidate();
        }

        public RibbonItem Find(string key)
        {
            foreach (RibbonItem item in _items)
                if (string.Equals(item.Key, key, StringComparison.OrdinalIgnoreCase)) return item;
            return null;
        }

        public RibbonItem Add(string group, string key, string text, string glyph, string fallback, string tip)
        {
            RibbonItem item = new RibbonItem();
            item.Group = group; item.Key = key; item.Text = text;
            item.Glyph = glyph; item.Fallback = fallback; item.Tip = tip;
            _items.Add(item);
            Invalidate();
            return item;
        }

        /// <summary>Remove a button (for a command that is no longer offered).</summary>
        public bool Remove(string key)
        {
            RibbonItem item = Find(key);
            if (item == null) return false;
            _items.Remove(item);
            Invalidate();
            return true;
        }

        public void SetEnabled(string key, bool enabled)
        {
            RibbonItem item = Find(key);
            if (item != null && item.Enabled != enabled) { item.Enabled = enabled; Invalidate(); }
        }

        /// <summary>How many buttons are in the "more" menu at the current width.</summary>
        public int HiddenCount
        {
            get
            {
                int n = 0;
                foreach (RibbonItem item in _items) if (item.Overflowed) n++;
                return n;
            }
        }

        // ---- metrics --------------------------------------------------------
        // Everything is derived from the font, and the bar's height from the same numbers, so a
        // label can never be given less room than its text needs (at 100 percent scaling the old
        // proportions left the bottom of every caption outside its box).

        private void Metrics(out int icon, out int label, out int vPad, out int button, out int caption)
        {
            int line = Font.Height;
            icon = (int)(line * 1.7);
            label = line + 2;
            vPad = 4;
            button = vPad + icon + 2 + label + vPad;
            caption = line + 4;
        }

        /// <summary>The height needed for the current font.</summary>
        public int PreferredBarHeight()
        {
            int icon, label, vPad, button, caption;
            Metrics(out icon, out label, out vPad, out button, out caption);
            return 4 + button + caption + 2;
        }

        // ---- layout ---------------------------------------------------------

        private int TextWidth(RibbonItem item)
        {
            Size text = TextRenderer.MeasureText(item.Text, Font, new Size(int.MaxValue, int.MaxValue),
                TextFormatFlags.NoPadding | TextFormatFlags.NoPrefix | TextFormatFlags.SingleLine);
            return text.Width + (item.DropDown ? (int)(Font.Height * 0.9) : 0);
        }

        /// <summary>Lay the buttons out left to right until one would pass <paramref name="limit"/>.
        /// Returns how many were placed; the rest are marked as not fitting.</summary>
        private int Place(int padX, int gap, int limit)
        {
            int x = gap;
            string group = null;
            int placed = 0;
            bool stopped = false;

            foreach (RibbonItem item in _items)
            {
                if (stopped) { item.Overflowed = true; item.Bounds = Rectangle.Empty; continue; }

                int extra = (group != null && item.Group != group) ? gap : 0;
                int width = Math.Max(TextWidth(item), _iconSize) + padX * 2;
                if (x + extra + width > limit)
                {
                    stopped = true;
                    item.Overflowed = true; item.Bounds = Rectangle.Empty;
                    continue;
                }

                x += extra;
                group = item.Group;
                item.Overflowed = false;
                item.Bounds = new Rectangle(x, 4, width, _buttonHeight);
                x += width + 2;
                placed++;
            }
            return placed;
        }

        private void LayoutItems()
        {
            int line = Font.Height;
            int icon, label, vPad, button, caption;
            Metrics(out icon, out label, out vPad, out button, out caption);
            _iconSize = icon; _labelHeight = label; _vPad = vPad; _buttonHeight = button;

            // Roomy first; tighter if the window is narrow; and only then a "more" button.
            double[] pads = new double[] { 0.7, 0.45, 0.25, 0.12 };
            for (int i = 0; i < pads.Length; i++)
            {
                _padX = (int)(line * pads[i]);
                _gap = (int)(line * (i == 0 ? 0.5 : 0.3));
                if (Place(_padX, _gap, Width) == _items.Count) { _more.Bounds = Rectangle.Empty; return; }
            }

            int moreWidth = _iconSize + _padX * 2;
            Place(_padX, _gap, Math.Max(0, Width - moreWidth - _gap));
            _more.Bounds = new Rectangle(Math.Max(0, Width - moreWidth - 2), 4, moreWidth, _buttonHeight);
        }

        private bool MoreShown { get { return !_more.Bounds.IsEmpty; } }

        // ---- painting -------------------------------------------------------

        protected override void OnPaint(PaintEventArgs e)
        {
            Graphics g = e.Graphics;
            g.SmoothingMode = SmoothingMode.None;
            using (SolidBrush back = new SolidBrush(_theme.Surface))
                g.FillRectangle(back, ClientRectangle);

            LayoutItems();

            int line = Font.Height;
            int captionHeight = line + 4;
            Font captionFont = new Font(Font.FontFamily, Math.Max(6.5f, Font.SizeInPoints * 0.82f), FontStyle.Regular, GraphicsUnit.Point);

            try
            {
                List<RibbonItem> shown = new List<RibbonItem>();
                foreach (RibbonItem item in _items) if (!item.Overflowed) shown.Add(item);

                // Group captions and the dividers between groups.
                int i = 0;
                while (i < shown.Count)
                {
                    int j = i;
                    while (j + 1 < shown.Count && shown[j + 1].Group == shown[i].Group) j++;

                    Rectangle first = shown[i].Bounds, last = shown[j].Bounds;
                    Rectangle caption = new Rectangle(first.Left, Height - captionHeight - 1, last.Right - first.Left, captionHeight);
                    TextRenderer.DrawText(g, shown[i].Group, captionFont, caption, _theme.TextMuted,
                        TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter |
                        TextFormatFlags.NoPrefix | TextFormatFlags.EndEllipsis | TextFormatFlags.NoPadding);

                    if (j + 1 < shown.Count)
                    {
                        int dx = last.Right + _gap - 1;
                        using (Pen pen = new Pen(_theme.Border))
                            g.DrawLine(pen, dx, 8, dx, Height - 8);
                    }
                    i = j + 1;
                }

                foreach (RibbonItem item in shown) DrawItem(g, item);
                if (MoreShown) DrawItem(g, _more);
            }
            finally { captionFont.Dispose(); }

            using (Pen border = new Pen(_theme.Border))
                g.DrawLine(border, 0, Height - 1, Width, Height - 1);
        }

        private void DrawItem(Graphics g, RibbonItem item)
        {
            bool hot = ReferenceEquals(item, _hot) && item.Enabled;
            bool down = ReferenceEquals(item, _pressed) && item.Enabled;

            if (down || item.Checked)
            {
                using (SolidBrush brush = new SolidBrush(_theme.Selection))
                    g.FillRectangle(brush, item.Bounds);
            }
            else if (hot)
            {
                using (SolidBrush brush = new SolidBrush(_theme.FieldHover))
                    g.FillRectangle(brush, item.Bounds);
            }
            if (hot || item.Checked)
            {
                using (Pen pen = new Pen(_theme.Border))
                    g.DrawRectangle(pen, item.Bounds.Left, item.Bounds.Top, item.Bounds.Width - 1, item.Bounds.Height - 1);
            }

            bool filled = down || item.Checked;
            Color ink = !item.Enabled ? _theme.TextDisabled : filled ? _theme.OnSelection : _theme.Text;
            // In a contrast theme the fill is the accent, so the icon takes the text colour of the fill.
            Color accent = !item.Enabled ? _theme.TextDisabled : filled && _theme.IsHighContrast ? _theme.OnSelection : _theme.Accent;

            Rectangle icon = new Rectangle(item.Bounds.Left, item.Bounds.Top + _vPad, item.Bounds.Width, _iconSize);
            IconFont.Draw(g, item.Glyph, item.Fallback, icon, accent, _iconSize * 0.82f);

            // The "more" button is just the glyph; everything else has a caption underneath.
            if (ReferenceEquals(item, _more)) return;

            Rectangle label = new Rectangle(item.Bounds.Left, icon.Bottom + 2, item.Bounds.Width, _labelHeight);
            TextFormatFlags flags = TextFormatFlags.HorizontalCenter | TextFormatFlags.Top |
                                    TextFormatFlags.NoPadding | TextFormatFlags.NoPrefix | TextFormatFlags.SingleLine;
            if (item.DropDown)
            {
                // The caption stays centred under the icon, like every other button; the small chevron sits after it,
                // in the room the button reserves for it.
                Size text = TextRenderer.MeasureText(item.Text, Font, new Size(int.MaxValue, int.MaxValue),
                    TextFormatFlags.NoPadding | TextFormatFlags.NoPrefix | TextFormatFlags.SingleLine);
                int arrow = (int)(Font.Height * 0.75);
                int left = label.Left + (label.Width - text.Width) / 2;
                TextRenderer.DrawText(g, item.Text, Font, new Point(left, label.Top), ink,
                    TextFormatFlags.NoPadding | TextFormatFlags.NoPrefix | TextFormatFlags.SingleLine);
                int chevron = (int)(Font.Height * 0.62);
                IconFont.Draw(g, "", "v", new Rectangle(left + text.Width + (arrow - chevron) / 4, label.Top, chevron, Font.Height),
                    ink, chevron);
            }
            else
            {
                TextRenderer.DrawText(g, item.Text, Font, label, ink, flags);
            }
        }

        // ---- mouse ----------------------------------------------------------

        private RibbonItem HitTest(Point p)
        {
            foreach (RibbonItem item in _items) if (!item.Overflowed && item.Bounds.Contains(p)) return item;
            if (MoreShown && _more.Bounds.Contains(p)) return _more;
            return null;
        }

        protected override void OnMouseMove(MouseEventArgs e)
        {
            base.OnMouseMove(e);
            RibbonItem hit = HitTest(e.Location);
            if (!ReferenceEquals(hit, _hot))
            {
                _hot = hit;
                Invalidate();
                _tips.Hide(this);
                if (hit != null && !string.IsNullOrEmpty(hit.Tip))
                    _tips.ShowAt(this, hit.Tip, new Point(hit.Bounds.Left, hit.Bounds.Bottom + 4));
            }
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
            if (e.Button != MouseButtons.Left) return;
            RibbonItem hit = HitTest(e.Location);
            if (hit != null && hit.Enabled)
            {
                _pressed = hit;
                _tips.Hide(this);
                Invalidate();
            }
        }

        protected override void OnMouseUp(MouseEventArgs e)
        {
            base.OnMouseUp(e);
            RibbonItem pressed = _pressed;
            _pressed = null;
            Invalidate();

            if (pressed == null || e.Button != MouseButtons.Left) return;
            if (!ReferenceEquals(pressed, HitTest(e.Location)) || !pressed.Enabled) return;

            if (ReferenceEquals(pressed, _more)) { ShowMoreMenu(); return; }
            RaiseClicked(pressed, new Point(pressed.Bounds.Left, pressed.Bounds.Bottom));
        }

        private void RaiseClicked(RibbonItem item, Point menuAnchor)
        {
            if (item.Toggle) item.Checked = !item.Checked;
            EventHandler<RibbonEventArgs> h = ItemClicked;
            if (h != null) h(this, new RibbonEventArgs(item, PointToScreen(menuAnchor)));
        }

        /// <summary>The menu of the buttons that did not fit, in toolbar order.</summary>
        private void ShowMoreMenu()
        {
            // The last menu is disposed here, not when it closes: WinForms is still using a menu while its
            // Closed event runs, and disposing it there ends in "cannot access a disposed object".
            if (_moreMenu != null) _moreMenu.Dispose();
            ContextMenuStrip menu = new ContextMenuStrip();
            _moreMenu = menu;
            menu.Renderer = new ThemedMenuRenderer(_theme);
            menu.BackColor = _theme.Surface;
            menu.ForeColor = _theme.Text;
            menu.Font = Font;
            menu.ShowImageMargin = false;
            // A switch such as "Connections" needs room for its tick: without the margin it looks the same on and off.
            menu.ShowCheckMargin = _items.Exists(delegate(RibbonItem i) { return i.Overflowed && (i.Toggle || i.Checked); });

            string group = null;
            foreach (RibbonItem item in _items)
            {
                if (!item.Overflowed) continue;
                if (group != null && item.Group != group) menu.Items.Add(new ToolStripSeparator());
                group = item.Group;

                RibbonItem target = item;
                ToolStripMenuItem entry = new ToolStripMenuItem(item.Text);
                entry.Enabled = item.Enabled;
                entry.Checked = item.Checked;
                entry.Click += delegate { RaiseClicked(target, new Point(_more.Bounds.Left, _more.Bounds.Bottom)); };
                menu.Items.Add(entry);
            }
            menu.Show(this, new Point(_more.Bounds.Left, _more.Bounds.Bottom));
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing && _moreMenu != null) { _moreMenu.Dispose(); _moreMenu = null; }
            if (disposing) _tips.Dispose();
            base.Dispose(disposing);
        }
    }
}