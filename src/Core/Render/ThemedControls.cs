// PSTerm - ThemedControls.cs
// Owner-drawn WinForms controls that actually honour a dark theme.
//
// WinForms has no theming of its own. Setting BackColor on a ComboBox, CheckBox
// or ContextMenuStrip changes only the parts the framework paints; the rest is
// drawn by the system visual style and stays light, which is why a "dark" form
// ends up with white drop-down buttons, white check boxes and a white gutter
// down the side of every menu.
//
// Windows does expose dark variants of the common controls through undocumented
// uxtheme ordinals (SetPreferredAppMode, AllowDarkModeForWindow). They are not
// dependable across builds - they did not take effect on the machine this was
// developed against - so the pieces that matter are drawn here instead. The
// result is identical on every Windows version and needs no undocumented API.
//
// C# 5 only - see Cell.cs for why.

using System;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Text;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Windows.Forms;

namespace PSTerm.Render
{
    /// <summary>
    /// The colours these controls share. One instance is built from the
    /// application theme and handed to every control.
    /// </summary>
    public sealed class ControlTheme
    {
        public Color Background = Color.FromArgb(24, 26, 32);
        public Color Surface = Color.FromArgb(31, 34, 42);
        public Color Field = Color.FromArgb(38, 42, 52);
        public Color FieldHover = Color.FromArgb(46, 51, 63);
        public Color Border = Color.FromArgb(55, 60, 72);
        public Color BorderStrong = Color.FromArgb(82, 90, 106);
        public Color Text = Color.FromArgb(222, 226, 234);
        public Color TextMuted = Color.FromArgb(140, 148, 162);
        public Color TextDisabled = Color.FromArgb(104, 110, 122);
        public Color Accent = Color.FromArgb(91, 174, 255);
        public Color AccentText = Color.FromArgb(16, 18, 22);
        public Color Selection = Color.FromArgb(47, 79, 127);
        public Color Success = Color.FromArgb(108, 223, 108);
        public bool IsDark = true;
        /// <summary>Text on the Selection colour; empty means the ordinary Text.</summary>
        public Color SelectionText = Color.Empty;
        /// <summary>The colours are those of a Windows contrast theme.</summary>
        public bool IsHighContrast;

        public Color OnSelection { get { return SelectionText.IsEmpty ? Text : SelectionText; } }

        /// <summary>
        /// The outline of a button, a drop-down or a text box. In a light theme Border is too faint to find a
        /// control by (about 1.3:1), so it is the outline of an empty check box, at least 3:1.
        /// </summary>
        public Color ControlOutline { get { return IsDark ? Border : ThemedCheckBox.Outline(this, false); } }

        /// <summary>The same with the pointer over the control, or the focus on it.</summary>
        public Color ControlOutlineHover
        {
            get { return IsHighContrast ? Accent : IsDark ? BorderStrong : ThemedCheckBox.Outline(this, true); }
        }
    }

    // =========================================================================
    // Form
    // =========================================================================

    /// <summary>
    /// A form that paints without flicker and can request a dark title bar.
    /// </summary>
    /// <remarks>
    /// WS_EX_COMPOSITED makes Windows buffer the whole window, including child
    /// controls. That is what stops combo boxes and menus flickering as they
    /// repaint on hover: WinForms' own double buffering only covers a control's
    /// own surface, never the seams between siblings.
    /// </remarks>
    public class ThemedForm : Form
    {
        private bool _composited = true;

        /// <summary>Buffer the entire window. Off only if a child needs to paint
        /// at high frequency and the extra copy shows.</summary>
        public bool CompositedPainting
        {
            get { return _composited; }
            set
            {
                if (_composited == value) return;
                _composited = value;
                if (IsHandleCreated) RecreateHandle();
            }
        }

        protected override CreateParams CreateParams
        {
            get
            {
                CreateParams cp = base.CreateParams;
                if (_composited) cp.ExStyle |= NativeTheme.WS_EX_COMPOSITED;
                return cp;
            }
        }

        /// <summary>
        /// Whether title bars are drawn dark. Set once from the application theme;
        /// every ThemedForm - dialogs, message boxes, the palette - picks it up when
        /// its window is created, so no dialog has to remember to ask for it. Asking
        /// from the Shown event, as the dialogs used to, is too late: the frame has
        /// been drawn by then and Windows leaves it light.
        /// </summary>
        public static bool DarkTitleBars = false;

        /// <summary>Caption colours for Windows 11, which can colour the bar itself.</summary>
        public static Color CaptionBack = Color.Empty;
        public static Color CaptionText = Color.Empty;

        /// <summary>The application icon, copied onto every form so no window shows
        /// the default one.</summary>
        public static Icon AppIcon = null;

        /// <summary>Fill and text of the button Enter presses; empty leaves it like the others.</summary>
        public static Color PrimaryBack = Color.Empty;
        public static Color PrimaryText = Color.Empty;

        public ThemedForm()
        {
            // Sizes are computed from the UI font, so WinForms must not apply a
            // second scaling pass of its own on top.
            AutoScaleMode = AutoScaleMode.None;
            Font = NativeTheme.GetUiFont();

            if (AppIcon != null)
            {
                try { Icon = (Icon)AppIcon.Clone(); }
                catch (Exception) { }
            }
        }

        protected override void OnHandleCreated(EventArgs e)
        {
            base.OnHandleCreated(e);
            NativeTheme.SetDarkTitleBar(this, DarkTitleBars);
            NativeTheme.SetCaptionColors(this, CaptionBack, CaptionText);
        }

        // Sizes are worked out from the font, and on a small screen with large text that can be more
        // than fits: the buttons at the bottom would be out of reach.
        protected override void OnLoad(EventArgs e)
        {
            base.OnLoad(e);
            MarkPrimary(AcceptButton as Button);
            if (WindowState != FormWindowState.Normal) return;
            Rectangle room = Screen.FromControl(this).WorkingArea;
            if (Width <= room.Width && Height <= room.Height) return;
            MinimumSize = new Size(Math.Min(MinimumSize.Width, room.Width), Math.Min(MinimumSize.Height, room.Height));
            Size = new Size(Math.Min(Width, room.Width), Math.Min(Height, room.Height));
            Location = new Point(Math.Max(room.Left, Math.Min(Left, room.Right - Width)), Math.Max(room.Top, Math.Min(Top, room.Bottom - Height)));
        }

        private static void MarkPrimary(Button button)
        {
            if (button == null || PrimaryBack.IsEmpty || button.FlatStyle != FlatStyle.Flat) return;
            button.BackColor = PrimaryBack;
            button.ForeColor = PrimaryText;
            button.FlatAppearance.BorderColor = PrimaryBack;
            button.FlatAppearance.MouseOverBackColor = ControlPaint.Light(PrimaryBack, 0.25f);
            button.FlatAppearance.MouseDownBackColor = ControlPaint.Dark(PrimaryBack, 0.05f);
        }

        /// <summary>Ask the desktop window manager for a dark title bar.</summary>
        public void SetDarkTitleBar(bool dark)
        {
            NativeTheme.SetDarkTitleBar(this, dark);
        }
    }

    /// <summary>A panel that does not flicker, for use as a container.</summary>
    public class ThemedPanel : Panel
    {
        public ThemedPanel()
        {
            SetStyle(ControlStyles.OptimizedDoubleBuffer | ControlStyles.AllPaintingInWmPaint |
                     ControlStyles.UserPaint | ControlStyles.ResizeRedraw, true);
        }
    }

    // =========================================================================
    // Combo box
    // =========================================================================

    /// <summary>
    /// A combo box drawn in theme colours, including the drop-down button and
    /// the list, neither of which respond to BackColor on their own.
    /// </summary>
    public class ThemedComboBox : ComboBox
    {
        private ControlTheme _theme = new ControlTheme();
        private bool _hover;
        private bool _dropped;

        public ThemedComboBox()
        {
            // Owner-drawing the items is what makes the drop-down list dark; the
            // framework would otherwise paint it with system colours.
            DrawMode = DrawMode.OwnerDrawFixed;
            FlatStyle = FlatStyle.Flat;
            ApplyTheme(_theme);
        }

        public ControlTheme Theme { get { return _theme; } }

        public void ApplyTheme(ControlTheme theme)
        {
            if (theme == null) return;
            _theme = theme;
            BackColor = theme.Field;
            ForeColor = theme.Text;
            Invalidate();
        }

        protected override void OnMouseEnter(EventArgs e) { base.OnMouseEnter(e); _hover = true; Invalidate(); }
        protected override void OnMouseLeave(EventArgs e) { base.OnMouseLeave(e); _hover = false; Invalidate(); }
        protected override void OnDropDown(EventArgs e) { base.OnDropDown(e); _dropped = true; Invalidate(); }
        protected override void OnDropDownClosed(EventArgs e) { base.OnDropDownClosed(e); _dropped = false; Invalidate(); }

        // The system selects the text of a box that can be typed in whenever it is resized,
        // so it is marked blue in a window that has only just opened.
        protected override void OnResize(EventArgs e)
        {
            base.OnResize(e);
            if (DropDownStyle == ComboBoxStyle.DropDownList || !IsHandleCreated || Focused) return;
            BeginInvoke(new MethodInvoker(delegate { if (!IsDisposed && !Focused) SelectionLength = 0; }));
        }

        protected override void OnDrawItem(DrawItemEventArgs e)
        {
            if (e.Bounds.Width <= 0 || e.Bounds.Height <= 0) return;

            // The same callback paints both the closed control's text area and
            // each row of the open list; ComboBoxEdit distinguishes them.
            bool isEditArea = (e.State & DrawItemState.ComboBoxEdit) != 0;
            bool isSelected = (e.State & DrawItemState.Selected) != 0 && !isEditArea;

            Color back = isSelected ? _theme.Selection : _theme.Field;
            Color fore = !Enabled ? _theme.TextDisabled : isSelected ? _theme.OnSelection : _theme.Text;

            // Windows redraws the closed box by itself when the choice or the focus changes, with an area
            // that follows its own button width: it must not paint into ours.
            Rectangle area = e.Bounds;
            if (isEditArea) area.Width = Math.Max(0, Math.Min(area.Width, Width - ButtonWidth - 1 - area.Left));

            using (SolidBrush brush = new SolidBrush(back))
                e.Graphics.FillRectangle(brush, area);

            if (e.Index >= 0 && e.Index < Items.Count)
                DrawText(e.Graphics, GetItemText(Items[e.Index]), new Rectangle(
                    area.Left + 4, area.Top, area.Width - 8, area.Height), fore);
        }

        private void DrawText(Graphics g, string text, Rectangle bounds, Color colour)
        {
            TextRenderer.DrawText(g, text, Font, bounds, colour,
                TextFormatFlags.Left | TextFormatFlags.VerticalCenter |
                TextFormatFlags.NoPrefix | TextFormatFlags.EndEllipsis);
        }

        protected override void OnSelectedIndexChanged(EventArgs e) { base.OnSelectedIndexChanged(e); Invalidate(); }
        protected override void OnEnabledChanged(EventArgs e) { base.OnEnabledChanged(e); Invalidate(); }

        private const int WM_ERASEBKGND = 0x0014;

        [StructLayout(LayoutKind.Sequential)]
        private struct PAINTSTRUCT
        {
            public IntPtr hdc;
            public int fErase;
            public int left, top, right, bottom;
            public int fRestore;
            public int fIncUpdate;
            [MarshalAs(UnmanagedType.ByValArray, SizeConst = 32)]
            public byte[] reserved;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct RECT { public int Left, Top, Right, Bottom; }

        [DllImport("user32.dll")] private static extern IntPtr BeginPaint(IntPtr hwnd, out PAINTSTRUCT paint);
        [DllImport("user32.dll")] private static extern bool EndPaint(IntPtr hwnd, ref PAINTSTRUCT paint);
        [DllImport("user32.dll", CharSet = CharSet.Unicode)] private static extern IntPtr FindWindowEx(IntPtr parent, IntPtr after, string className, string title);
        [DllImport("user32.dll")] private static extern bool GetWindowRect(IntPtr hwnd, out RECT rect);

        protected override void WndProc(ref Message m)
        {
            // The closed control is painted here from start to finish and Windows does not get to paint
            // it first. Painting over what it drew showed its white button for a moment on every hover,
            // and left parts of its borders standing where its button was wider than ours.
            //
            // WM_PRINTCLIENT is handled as well as WM_PAINT: that is the path DrawToBitmap and printing take.
            if (DropDownStyle != ComboBoxStyle.Simple)
            {
                if (m.Msg == WM_ERASEBKGND) { m.Result = (IntPtr)1; return; }
                if (m.Msg == NativeTheme.WM_PAINT && m.WParam == IntPtr.Zero)
                {
                    PAINTSTRUCT paint;
                    IntPtr hdc = BeginPaint(Handle, out paint);
                    try
                    {
                        if (hdc != IntPtr.Zero && Width > 0 && Height > 0)
                            using (Graphics g = Graphics.FromHdc(hdc)) PaintClosed(g);
                    }
                    finally { EndPaint(Handle, ref paint); }
                    return;
                }
                if (m.Msg == NativeTheme.WM_PAINT || m.Msg == NativeTheme.WM_PRINTCLIENT || m.Msg == NativeTheme.WM_PRINT)
                {
                    if (m.WParam != IntPtr.Zero && Width > 0 && Height > 0)
                        using (Graphics g = Graphics.FromHdc(m.WParam)) PaintClosed(g);
                    return;
                }
            }
            base.WndProc(ref m);
        }

        private int ButtonWidth { get { return Math.Max(16, (int)(Height * 0.9)); } }

        private void PaintClosed(Graphics g)
        {
            int buttonWidth = ButtonWidth;

            // The typing area of an editable box is a window of its own and keeps painting itself.
            if (DropDownStyle == ComboBoxStyle.DropDown)
            {
                IntPtr edit = FindWindowEx(Handle, IntPtr.Zero, "Edit", null);
                RECT r;
                if (edit != IntPtr.Zero && GetWindowRect(edit, out r))
                    g.ExcludeClip(RectangleToClient(Rectangle.FromLTRB(r.Left, r.Top, r.Right, r.Bottom)));
            }
            using (SolidBrush brush = new SolidBrush(_theme.Field))
                g.FillRectangle(brush, ClientRectangle);
            if (DropDownStyle == ComboBoxStyle.DropDownList && SelectedIndex >= 0)
                // Starting where the text of a text box starts, so a column of fields lines up.
                TextRenderer.DrawText(g, GetItemText(Items[SelectedIndex]), Font, new Rectangle(3, 0, Width - buttonWidth - 6, Height),
                    Enabled ? _theme.Text : _theme.TextDisabled,
                    TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.NoPrefix | TextFormatFlags.EndEllipsis | TextFormatFlags.NoPadding);
            g.ResetClip();

            g.SmoothingMode = SmoothingMode.AntiAlias;

            Rectangle button = new Rectangle(Width - buttonWidth - 1, 1, buttonWidth, Height - 2);

            Color buttonBack = (_hover || _dropped) ? _theme.FieldHover : _theme.Field;
            using (SolidBrush brush = new SolidBrush(buttonBack))
                g.FillRectangle(brush, button);

            // A chevron rather than a filled triangle: that is the current
            // Windows affordance and it reads better at small sizes.
            Color arrow = Enabled ? _theme.TextMuted : _theme.TextDisabled;
            if (_hover || _dropped) arrow = _theme.Text;

            float cx = button.Left + button.Width / 2f;
            float cy = button.Top + button.Height / 2f;
            float w = Math.Max(3f, button.Width * 0.22f);
            float h = w * 0.55f;

            using (Pen pen = new Pen(arrow, Math.Max(1.2f, Height / 18f)))
            {
                pen.StartCap = LineCap.Round;
                pen.EndCap = LineCap.Round;
                pen.LineJoin = LineJoin.Round;
                g.DrawLines(pen, new PointF[] {
                    new PointF(cx - w, cy - h / 2f),
                    new PointF(cx,     cy + h / 2f),
                    new PointF(cx + w, cy - h / 2f)
                });
            }

            g.SmoothingMode = SmoothingMode.None;
            Color border = (_hover || _dropped || Focused) ? _theme.ControlOutlineHover : _theme.ControlOutline;
            using (Pen pen = new Pen(border))
                g.DrawRectangle(pen, 0, 0, Width - 1, Height - 1);
        }
    }

    // =========================================================================
    // Check box
    // =========================================================================
    // Disabled buttons
    // =========================================================================

    /// <summary>
    /// Draws a flat button that cannot be used so that it looks it: no fill, a faint frame and dim
    /// text. The system's disabled text is nearly invisible on a dark button and close to the normal
    /// colour on a light one.
    /// </summary>
    public static class DisabledButtons
    {
        private static readonly ConditionalWeakTable<Button, ControlTheme> Themes = new ConditionalWeakTable<Button, ControlTheme>();

        public static void Attach(Button button, ControlTheme theme)
        {
            if (button == null || theme == null) return;
            ControlTheme known;
            if (Themes.TryGetValue(button, out known)) Themes.Remove(button);
            else button.Paint += Paint;
            Themes.Add(button, theme);
            button.Invalidate();
        }

        private static void Paint(object sender, PaintEventArgs e)
        {
            Button button = (Button)sender;
            ControlTheme theme;
            if (button.Enabled || !Themes.TryGetValue(button, out theme)) return;

            Color behind = theme.Surface;
            for (Control parent = button.Parent; parent != null; parent = parent.Parent)
                if (parent.BackColor.A == 255) { behind = parent.BackColor; break; }

            using (SolidBrush brush = new SolidBrush(behind))
                e.Graphics.FillRectangle(brush, button.ClientRectangle);
            using (Pen pen = new Pen(Color.FromArgb(150, theme.Border)))
                e.Graphics.DrawRectangle(pen, 0, 0, button.Width - 1, button.Height - 1);
            TextRenderer.DrawText(e.Graphics, button.Text, button.Font, button.ClientRectangle, theme.TextDisabled,
                TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis);
        }
    }

    // =========================================================================
    // Text box outline
    // =========================================================================

    /// <summary>
    /// Paints the one-pixel frame of a FixedSingle text box in a colour of the theme. Windows draws that frame
    /// in a dark grey of its own, which no property changes, so it would not match the buttons and drop-downs
    /// beside it.
    /// </summary>
    public static class TextBoxOutlines
    {
        private static readonly ConditionalWeakTable<TextBox, Painter> Painters = new ConditionalWeakTable<TextBox, Painter>();

        /// <summary>Outline a box in a colour, or leave its frame to Windows again (Color.Empty).</summary>
        public static void Set(TextBox box, Color line, Color disabled)
        {
            if (box == null) return;
            Painter painter;
            if (!Painters.TryGetValue(box, out painter))
            {
                if (line.IsEmpty) return;
                painter = new Painter(box);
                Painters.Add(box, painter);
            }
            painter.Use(line, disabled);
        }

        /// <summary>The same, with a second colour for under the pointer and with the focus, as a drop-down has.</summary>
        public static void Set(TextBox box, Color line, Color disabled, Color hot)
        {
            Set(box, line, disabled);
            Painter painter;
            if (box != null && Painters.TryGetValue(box, out painter)) painter.Hot = hot;
        }

        /// <summary>The colour a box is outlined in; empty when its frame is the one of Windows.</summary>
        public static Color LineOf(TextBox box)
        {
            Painter painter;
            return box != null && Painters.TryGetValue(box, out painter) ? painter.Line : Color.Empty;
        }

        private sealed class Painter : NativeWindow
        {
            private const int WM_NCPAINT = 0x0085;
            private const int PRF_NONCLIENT = 0x0002;
            private const int RDW_INVALIDATE = 0x0001;
            private const int RDW_FRAME = 0x0400;

            [DllImport("user32.dll")] private static extern IntPtr GetWindowDC(IntPtr hwnd);
            [DllImport("user32.dll")] private static extern int ReleaseDC(IntPtr hwnd, IntPtr hdc);
            [DllImport("user32.dll")] private static extern bool RedrawWindow(IntPtr hwnd, IntPtr rect, IntPtr region, int flags);

            private readonly TextBox _box;
            public Color Line = Color.Empty;
            private Color _disabled = Color.Empty;
            public Color Hot = Color.Empty;
            private bool _over;

            public Painter(TextBox box)
            {
                _box = box;
                box.GotFocus += delegate { Frame(); };
                box.LostFocus += delegate { Frame(); };
                box.MouseEnter += delegate { _over = true; Frame(); };
                box.MouseLeave += delegate { _over = false; Frame(); };
                // A box gets a new window when, for one, its password characters are switched.
                box.HandleCreated += delegate { Attach(); };
                box.HandleDestroyed += delegate { ReleaseHandle(); };
                if (box.IsHandleCreated) Attach();
            }

            private void Attach()
            {
                ReleaseHandle();
                AssignHandle(_box.Handle);
            }

            public void Use(Color line, Color disabled)
            {
                Line = line;
                _disabled = disabled;
                Frame();
            }

            private void Frame()
            {
                if (_box.IsHandleCreated) RedrawWindow(_box.Handle, IntPtr.Zero, IntPtr.Zero, RDW_INVALIDATE | RDW_FRAME);
            }

            protected override void WndProc(ref Message m)
            {
                base.WndProc(ref m);
                if (Line.IsEmpty) return;
                // An edit control draws a one-pixel frame itself while painting, so it is outlined after that too.
                if (m.Msg == WM_NCPAINT || m.Msg == NativeTheme.WM_PAINT)
                {
                    IntPtr hdc = GetWindowDC(Handle);
                    if (hdc == IntPtr.Zero) return;
                    try { Draw(hdc); }
                    finally { ReleaseDC(Handle, hdc); }
                }
                else if (m.Msg == NativeTheme.WM_PRINT && m.WParam != IntPtr.Zero && (m.LParam.ToInt64() & PRF_NONCLIENT) != 0)
                {
                    Draw(m.WParam);
                }
            }

            private void Draw(IntPtr hdc)
            {
                if (_box.BorderStyle != BorderStyle.FixedSingle || _box.Width < 2 || _box.Height < 2) return;
                using (Graphics g = Graphics.FromHdc(hdc))
                {
                    Color colour = !_box.Enabled ? _disabled : (!Hot.IsEmpty && (_over || _box.Focused)) ? Hot : Line;
                    using (Pen pen = new Pen(colour))
                        g.DrawRectangle(pen, 0, 0, _box.Width - 1, _box.Height - 1);
                }
            }
        }
    }

    // =========================================================================

    /// <summary>
    /// A fully owner-drawn check box. The system glyph is a white square that no
    /// property can recolour, which is the most obvious light element left on an
    /// otherwise dark form.
    /// </summary>
    public class ThemedCheckBox : CheckBox
    {
        private ControlTheme _theme = new ControlTheme();
        private bool _hover;

        public ThemedCheckBox()
        {
            SetStyle(ControlStyles.OptimizedDoubleBuffer | ControlStyles.AllPaintingInWmPaint |
                     ControlStyles.UserPaint | ControlStyles.SupportsTransparentBackColor, true);
            BackColor = Color.Transparent;
            AutoSize = true;
        }

        public void ApplyTheme(ControlTheme theme)
        {
            if (theme == null) return;
            _theme = theme;
            ForeColor = theme.Text;
            Invalidate();
        }

        protected override void OnMouseEnter(EventArgs e) { base.OnMouseEnter(e); _hover = true; Invalidate(); }
        protected override void OnMouseLeave(EventArgs e) { base.OnMouseLeave(e); _hover = false; Invalidate(); }

        public override Size GetPreferredSize(Size proposedSize)
        {
            Size text = TextRenderer.MeasureText(Text, Font, new Size(int.MaxValue, int.MaxValue),
                                                 TextFormatFlags.NoPrefix);
            int box = BoxSize;
            return new Size(box + 8 + text.Width + 2, Math.Max(box, text.Height) + 4);
        }

        private int BoxSize { get { return Math.Max(13, (int)Math.Round(Font.Height * 0.95)); } }

        /// <summary>The box and its tick, for a check box and for a table cell that holds one.</summary>
        public static void DrawBox(Graphics g, Rectangle box, bool isChecked, bool enabled, bool hover, ControlTheme theme)
        {
            g.SmoothingMode = SmoothingMode.AntiAlias;
            int size = box.Width;
            if (isChecked)
            {
                using (SolidBrush brush = new SolidBrush(enabled ? theme.Accent : theme.TextDisabled))
                    g.FillRectangle(brush, box);

                // Check glyph drawn as two strokes, so it stays crisp at any size.
                using (Pen pen = new Pen(theme.AccentText, Math.Max(1.6f, size / 8f)))
                {
                    pen.StartCap = LineCap.Round;
                    pen.EndCap = LineCap.Round;
                    pen.LineJoin = LineJoin.Round;
                    float l = box.Left, t = box.Top, s = size;
                    g.DrawLines(pen, new PointF[] {
                        new PointF(l + s * 0.24f, t + s * 0.52f),
                        new PointF(l + s * 0.43f, t + s * 0.72f),
                        new PointF(l + s * 0.77f, t + s * 0.30f)
                    });
                }
            }
            else
            {
                using (SolidBrush brush = new SolidBrush(hover ? theme.FieldHover : theme.Field))
                    g.FillRectangle(brush, box);
                using (Pen pen = new Pen(enabled ? Outline(theme, hover) : theme.Border))
                    g.DrawRectangle(pen, box.Left, box.Top, box.Width - 1, box.Height - 1);
            }
        }

        /// <summary>
        /// An empty box is seen by its outline alone, so the outline keeps a contrast of at least 3:1 against what is
        /// around it (more under the pointer). A light theme gives buttons, drop-downs and text boxes the same one.
        /// </summary>
        internal static Color Outline(ControlTheme theme, bool hover)
        {
            double needed = hover ? 4.5 : 3.0;
            Color line = theme.BorderStrong;
            for (int step = 1; step <= 20; step++)
            {
                if (Contrast(line, theme.Surface) >= needed && Contrast(line, theme.Background) >= needed &&
                    Contrast(line, theme.Field) >= needed) break;
                line = TerminalPalette.Blend(theme.Text, theme.BorderStrong, step / 20.0);
            }
            return line;
        }

        /// <summary>The WCAG contrast ratio of two colours, 1 to 21.</summary>
        private static double Contrast(Color a, Color b)
        {
            double x = Relative(a), y = Relative(b);
            return (Math.Max(x, y) + 0.05) / (Math.Min(x, y) + 0.05);
        }

        private static double Relative(Color c)
        {
            return 0.2126 * Linear(c.R) + 0.7152 * Linear(c.G) + 0.0722 * Linear(c.B);
        }

        private static double Linear(byte channel)
        {
            double v = channel / 255.0;
            return v <= 0.04045 ? v / 12.92 : Math.Pow((v + 0.055) / 1.055, 2.4);
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            Graphics g = e.Graphics;

            // The background is filled with smoothing off. With anti-aliasing on, the
            // edge pixels of the rectangle are only part covered and blend with the
            // empty double buffer, which drew a dark line along the top and left of
            // every check box.
            g.SmoothingMode = SmoothingMode.None;
            Color parentBack = (Parent != null) ? Parent.BackColor : _theme.Background;
            using (SolidBrush brush = new SolidBrush(parentBack))
                g.FillRectangle(brush, ClientRectangle);

            g.SmoothingMode = SmoothingMode.AntiAlias;

            int size = BoxSize;
            Rectangle box = new Rectangle(1, (Height - size) / 2, size, size);
            DrawBox(g, box, Checked, Enabled, _hover, _theme);

            g.SmoothingMode = SmoothingMode.None;

            Rectangle textBounds = new Rectangle(box.Right + 7, 0, Width - box.Right - 8, Height);
            TextRenderer.DrawText(g, Text, Font, textBounds,
                Enabled ? ForeColor : _theme.TextDisabled,
                TextFormatFlags.Left | TextFormatFlags.VerticalCenter |
                TextFormatFlags.NoPrefix | TextFormatFlags.WordEllipsis);

            if (Focused && ShowFocusCues)
            {
                using (Pen pen = new Pen(_theme.BorderStrong) { DashStyle = DashStyle.Dot })
                    g.DrawRectangle(pen, textBounds.Left - 2, 1, textBounds.Width, Height - 3);
            }
        }
    }

    // =========================================================================
    // Menus
    // =========================================================================

    /// <summary>
    /// Renderer for context menus and tool strips.
    /// </summary>
    /// <remarks>
    /// The default professional renderer paints a light "image margin" gutter
    /// down the left of every menu and uses system highlight colours, both of
    /// which look wrong against a dark window and can leave highlighted text
    /// unreadable.
    /// </remarks>
    public class ThemedMenuRenderer : ToolStripProfessionalRenderer
    {
        private readonly ControlTheme _theme;

        public ThemedMenuRenderer(ControlTheme theme)
            : base(new ThemedColorTable(theme != null ? theme : new ControlTheme()))
        {
            _theme = theme != null ? theme : new ControlTheme();
            RoundedEdges = false;
        }

        protected override void OnRenderToolStripBackground(ToolStripRenderEventArgs e)
        {
            using (SolidBrush brush = new SolidBrush(_theme.Surface))
                e.Graphics.FillRectangle(brush, e.AffectedBounds);
        }

        protected override void OnRenderToolStripBorder(ToolStripRenderEventArgs e)
        {
            using (Pen pen = new Pen(_theme.Border))
                e.Graphics.DrawRectangle(pen, 0, 0,
                    e.ToolStrip.Width - 1, e.ToolStrip.Height - 1);
        }

        protected override void OnRenderImageMargin(ToolStripRenderEventArgs e)
        {
            // Deliberately filled with the menu background instead of the default
            // gradient gutter: nothing here uses icons.
            using (SolidBrush brush = new SolidBrush(_theme.Surface))
                e.Graphics.FillRectangle(brush, e.AffectedBounds);
        }

        protected override void OnRenderMenuItemBackground(ToolStripItemRenderEventArgs e)
        {
            Rectangle bounds = new Rectangle(2, 0, e.Item.Width - 4, e.Item.Height);

            if (!e.Item.Enabled) return;

            if (e.Item.Selected || (e.Item as ToolStripMenuItem) != null && ((ToolStripMenuItem)e.Item).DropDown.Visible)
            {
                using (SolidBrush brush = new SolidBrush(_theme.Selection))
                    e.Graphics.FillRectangle(brush, bounds);
            }
        }

        protected override void OnRenderItemText(ToolStripItemTextRenderEventArgs e)
        {
            // The base renderer picks a system colour here, which is what made
            // the highlighted item unreadable.
            if (!e.Item.Enabled) e.TextColor = _theme.TextDisabled;
            else if (e.Item.Selected) e.TextColor = _theme.OnSelection;
            else e.TextColor = _theme.Text;
            base.OnRenderItemText(e);
        }

        protected override void OnRenderSeparator(ToolStripSeparatorRenderEventArgs e)
        {
            int y = e.Item.Height / 2;
            using (Pen pen = new Pen(_theme.Border))
                e.Graphics.DrawLine(pen, 8, y, e.Item.Width - 8, y);
        }

        // The base renderer draws a ticked item as a small system-blue box, which matches neither theme.
        protected override void OnRenderItemCheck(ToolStripItemImageRenderEventArgs e)
        {
            Rectangle r = e.ImageRectangle;
            // In a contrast theme the highlight is the accent: a mark in it would not be seen on a highlighted row.
            Color mark = _theme.IsHighContrast && e.Item.Selected ? _theme.OnSelection : _theme.Accent;
            // An item with a picture (the layouts) is marked by a frame round the picture instead.
            ToolStripMenuItem pictured = e.Item as ToolStripMenuItem;
            if (pictured != null && pictured.Image != null)
            {
                using (Pen frame = new Pen(mark, 2f))
                    e.Graphics.DrawRectangle(frame, r.X - 3, r.Y - 3, r.Width + 5, r.Height + 5);
                return;
            }
            IconFont.Draw(e.Graphics, "\uE73E", "v", r, e.Item.Enabled ? mark : _theme.TextDisabled, r.Height * 0.8f);
        }

        protected override void OnRenderArrow(ToolStripArrowRenderEventArgs e)
        {
            e.ArrowColor = _theme.IsHighContrast && e.Item.Selected ? _theme.OnSelection : _theme.TextMuted;
            base.OnRenderArrow(e);
        }
    }

    internal sealed class ThemedColorTable : ProfessionalColorTable
    {
        private readonly ControlTheme _theme;
        public ThemedColorTable(ControlTheme theme) { _theme = theme; UseSystemColors = false; }

        public override Color ToolStripDropDownBackground { get { return _theme.Surface; } }
        public override Color MenuBorder { get { return _theme.Border; } }
        public override Color MenuItemBorder { get { return _theme.Selection; } }
        public override Color MenuItemSelected { get { return _theme.Selection; } }
        public override Color MenuItemSelectedGradientBegin { get { return _theme.Selection; } }
        public override Color MenuItemSelectedGradientEnd { get { return _theme.Selection; } }
        public override Color MenuItemPressedGradientBegin { get { return _theme.Selection; } }
        public override Color MenuItemPressedGradientEnd { get { return _theme.Selection; } }
        public override Color ImageMarginGradientBegin { get { return _theme.Surface; } }
        public override Color ImageMarginGradientMiddle { get { return _theme.Surface; } }
        public override Color ImageMarginGradientEnd { get { return _theme.Surface; } }
        public override Color SeparatorDark { get { return _theme.Border; } }
        public override Color SeparatorLight { get { return _theme.Border; } }
        // Behind a marked item's picture: without these it is the system's light blue box.
        public override Color CheckBackground { get { return _theme.Field; } }
        public override Color CheckSelectedBackground { get { return _theme.Selection; } }
        public override Color CheckPressedBackground { get { return _theme.Selection; } }
    }

    // =========================================================================
    // List
    // =========================================================================

    /// <summary>A row of a ThemedListBox: an entry, or the heading its entries sit under.</summary>
    public sealed class ThemedListRow
    {
        public string Text = "";
        public bool IsHeader;
        /// <summary>An entry under a heading is set in from the left.</summary>
        public bool Indented;
        /// <summary>The one in use: a bar in the accent colour at its left.</summary>
        public bool Marked;
        /// <summary>Said briefly at the right end, muted.</summary>
        public string Note = "";
        public override string ToString() { return Text; }
    }

    public sealed class ThemedListRowEventArgs : EventArgs
    {
        public readonly int Index;
        public ThemedListRowEventArgs(int index) { Index = index; }
    }

    /// <summary>
    /// A list drawn in theme colours that does not flicker while it scrolls.
    /// </summary>
    /// <remarks>
    /// An owner-drawn ListBox erases a row and then draws it, on screen, which flickers all the
    /// way down a long list. Here everything is painted in OnPaint, into a back buffer. A click
    /// on a heading row selects nothing: it raises HeaderClick.
    /// </remarks>
    public class ThemedListBox : ListBox
    {
        private const int WM_LBUTTONDOWN = 0x0201;
        private const int WM_LBUTTONDBLCLK = 0x0203;
        private const int WM_KEYDOWN = 0x0100;
        private const int LB_GETCARETINDEX = 0x019F;

        [DllImport("user32.dll")]
        private static extern IntPtr SendMessage(IntPtr hWnd, int msg, IntPtr wParam, IntPtr lParam);

        private const TextFormatFlags Flags = TextFormatFlags.Left | TextFormatFlags.VerticalCenter |
            TextFormatFlags.NoPrefix | TextFormatFlags.SingleLine;

        private ControlTheme _theme = new ControlTheme();

        public int TextPadding = 8;
        public int EntryIndent = 14;

        public event EventHandler<ThemedListRowEventArgs> HeaderClick;

        public ThemedListBox()
        {
            DrawMode = DrawMode.OwnerDrawFixed;
            BorderStyle = BorderStyle.None;
            IntegralHeight = false;
            SetStyle(ControlStyles.UserPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.AllPaintingInWmPaint, true);
        }

        public void ApplyTheme(ControlTheme theme)
        {
            if (theme == null) return;
            _theme = theme;
            BackColor = theme.Surface;
            ForeColor = theme.Text;
            Invalidate();
        }

        private bool IsHeaderRow(int index)
        {
            if (index < 0 || index >= Items.Count) return false;
            ThemedListRow row = Items[index] as ThemedListRow;
            return row != null && row.IsHeader;
        }

        protected override void WndProc(ref Message m)
        {
            if (m.Msg == WM_LBUTTONDOWN || m.Msg == WM_LBUTTONDBLCLK)
            {
                long at = m.LParam.ToInt64();
                Point p = new Point(unchecked((short)at), unchecked((short)(at >> 16)));
                int index = IndexFromPoint(p);
                // Below the last row the list still names the nearest one.
                if (IsHeaderRow(index) && GetItemRectangle(index).Contains(p))
                {
                    Focus();
                    EventHandler<ThemedListRowEventArgs> h = HeaderClick;
                    if (h != null) h(this, new ThemedListRowEventArgs(index));
                    return;
                }
            }
            base.WndProc(ref m);
            if (m.Msg == WM_KEYDOWN) StepOffHeader((Keys)m.WParam.ToInt32(), m.LParam);
        }

        // A key that lands on a heading goes one row further: a heading shows no selection, so the
        // operator would seem to have lost their place.
        private void StepOffHeader(Keys key, IntPtr details)
        {
            if (key != Keys.Up && key != Keys.Down && key != Keys.PageUp && key != Keys.PageDown && key != Keys.Home) return;
            int caret = SendMessage(Handle, LB_GETCARETINDEX, IntPtr.Zero, IntPtr.Zero).ToInt32();
            if (!IsHeaderRow(caret)) return;
            Keys step = (key == Keys.Up || key == Keys.PageUp) && caret > 0 ? Keys.Up : Keys.Down;
            Message again = Message.Create(Handle, WM_KEYDOWN, (IntPtr)(int)step, details);
            base.WndProc(ref again);
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            using (SolidBrush back = new SolidBrush(_theme.Surface))
                e.Graphics.FillRectangle(back, e.ClipRectangle);
            for (int i = Math.Max(0, TopIndex); i < Items.Count; i++)
            {
                Rectangle r = GetItemRectangle(i);
                if (r.Top >= ClientSize.Height) break;
                if (r.IntersectsWith(e.ClipRectangle)) DrawRow(e.Graphics, r, i);
            }
        }

        // The list asks for single rows to be drawn when the selection changes. Painting them with
        // the rest keeps everything in the back buffer.
        protected override void OnDrawItem(DrawItemEventArgs e)
        {
            if (e.Index >= 0) Invalidate(e.Bounds);
        }

        private void DrawRow(Graphics g, Rectangle r, int index)
        {
            ThemedListRow row = Items[index] as ThemedListRow;
            bool header = row != null && row.IsHeader;
            bool selected = !header && SelectionMode != SelectionMode.None && GetSelected(index);

            using (SolidBrush brush = new SolidBrush(selected ? _theme.Selection : _theme.Surface))
                g.FillRectangle(brush, r);

            int left = r.Left + TextPadding + (row != null && row.Indented ? EntryIndent : 0);
            int width = Math.Max(1, r.Right - TextPadding - left);
            string text = row != null ? row.Text : GetItemText(Items[index]);
            if (header) text = FitPath(text, width);

            if (row != null && row.Marked)
                using (SolidBrush mark = new SolidBrush(_theme.Accent)) g.FillRectangle(mark, r.Left, r.Top + 2, Math.Max(3, TextPadding / 2 - 1), r.Height - 4);
            if (row != null && !string.IsNullOrEmpty(row.Note))
            {
                int note = TextRenderer.MeasureText(row.Note, Font, new Size(int.MaxValue, ItemHeight), Flags).Width;
                TextRenderer.DrawText(g, row.Note, Font, new Rectangle(r.Right - TextPadding - note, r.Top, note, r.Height),
                    selected ? _theme.OnSelection : _theme.TextMuted, Flags);
                width = Math.Max(1, width - note - TextPadding);
            }

            TextRenderer.DrawText(g, text, Font, new Rectangle(left, r.Top, width, r.Height),
                header ? _theme.TextMuted : selected ? _theme.OnSelection : _theme.Text, Flags | TextFormatFlags.EndEllipsis);
        }

        // A folder path that does not fit loses its first parts, not its last: those say which folder it is.
        private string FitPath(string path, int width)
        {
            string shown = path;
            int cut = 0;
            while (TextRenderer.MeasureText(shown, Font, new Size(int.MaxValue, ItemHeight), Flags).Width > width)
            {
                cut = path.IndexOf('/', cut + 1);
                if (cut < 0) break;
                shown = "..." + path.Substring(cut);
            }
            return shown;
        }
    }

    // =========================================================================
    // Scroll bar
    // =========================================================================

    /// <summary>
    /// A slim vertical scroll bar drawn in theme colours.
    /// </summary>
    /// <remarks>
    /// WinForms' VScrollBar is a system control: it ignores BackColor entirely
    /// and stays light, which beside a dark terminal is the most obvious thing
    /// left on screen. The public surface mirrors VScrollBar so it can be used
    /// in its place.
    /// </remarks>
    public sealed class ThinScrollBar : Control
    {
        private ControlTheme _theme = new ControlTheme();
        private int _minimum;
        private int _maximum = 100;
        private int _value;
        private int _largeChange = 10;
        private int _smallChange = 1;

        private bool _hover;
        private bool _dragging;
        private int _dragOffset;

        /// <summary>Lies along the bottom of what it scrolls instead of down its side.</summary>
        public bool Horizontal;

        /// <summary>The colour behind the thumb; empty means the background of the theme.</summary>
        public Color TrackColor
        {
            get { return _track; }
            set { if (_track != value) { _track = value; Invalidate(); } }
        }
        private Color _track = Color.Empty;

        /// <summary>The thumb is being held.</summary>
        public bool Dragging { get { return _dragging; } }

        /// <summary>Room at the far end that is only painted: the corner where two bars meet.</summary>
        public int Tail;

        private int Length { get { return Math.Max(1, (Horizontal ? Width : Height) - Tail); } }
        private int Thickness { get { return Horizontal ? Height : Width; } }

        public event EventHandler ValueChanged;

        public ThinScrollBar()
        {
            SetStyle(ControlStyles.AllPaintingInWmPaint | ControlStyles.UserPaint |
                     ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
            Width = 12;
            Dock = DockStyle.Right;
        }

        public void ApplyTheme(ControlTheme theme)
        {
            if (theme == null) return;
            _theme = theme;
            Invalidate();
        }

        public int Minimum
        {
            get { return _minimum; }
            set { _minimum = value; Clamp(); Invalidate(); }
        }

        public int Maximum
        {
            get { return _maximum; }
            set { _maximum = value; Clamp(); Invalidate(); }
        }

        public int LargeChange
        {
            get { return _largeChange; }
            set { _largeChange = Math.Max(1, value); Clamp(); Invalidate(); }
        }

        public int SmallChange
        {
            get { return _smallChange; }
            set { _smallChange = Math.Max(1, value); }
        }

        public int Value
        {
            get { return _value; }
            set
            {
                int next = value;
                if (next < _minimum) next = _minimum;
                if (next > ValueLimit) next = ValueLimit;
                if (next == _value) return;
                _value = next;
                Invalidate();
                EventHandler h = ValueChanged;
                if (h != null) h(this, EventArgs.Empty);
            }
        }

        /// <summary>Highest settable value: the last page starts here.</summary>
        private int ValueLimit
        {
            get { return Math.Max(_minimum, _maximum - _largeChange + 1); }
        }

        private void Clamp()
        {
            if (_maximum < _minimum) _maximum = _minimum;
            if (_value > ValueLimit) _value = ValueLimit;
            if (_value < _minimum) _value = _minimum;
        }

        private int Range { get { return Math.Max(1, ValueLimit - _minimum); } }

        private Rectangle ThumbBounds
        {
            get
            {
                int track = Length;
                int span = Math.Max(1, _maximum - _minimum + 1);
                int thumb = (int)(track * (_largeChange / (float)span));
                int minThumb = Math.Max(24, Thickness * 2);
                if (thumb < minThumb) thumb = minThumb;
                if (thumb > track) thumb = track;

                float fraction = (_value - _minimum) / (float)Range;
                int top = (int)((track - thumb) * fraction);
                return Horizontal ? new Rectangle(top, 0, thumb, Height) : new Rectangle(0, top, Width, thumb);
            }
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            Graphics g = e.Graphics;
            using (SolidBrush brush = new SolidBrush(_track.IsEmpty ? _theme.Background : _track))
                g.FillRectangle(brush, ClientRectangle);

            if (_maximum - _minimum < _largeChange) return;   // nothing to scroll

            g.SmoothingMode = SmoothingMode.AntiAlias;

            Rectangle thumb = ThumbBounds;
            // A bar as wide as the system's keeps a thumb as slim as the narrower ones.
            int inset = Math.Max(2, (Thickness - (_hover || _dragging ? 8 : 6)) / 2);
            Rectangle visual = Horizontal
                ? new Rectangle(thumb.Left + 2, thumb.Top + inset, Math.Max(6, thumb.Width - 4), Math.Max(2, thumb.Height - inset * 2))
                : new Rectangle(thumb.Left + inset, thumb.Top + 2, Math.Max(2, thumb.Width - inset * 2), Math.Max(6, thumb.Height - 4));

            Color colour = (_hover || _dragging) ? _theme.BorderStrong : _theme.Border;
            using (SolidBrush brush = new SolidBrush(colour))
            using (GraphicsPath path = RoundedRect(visual, Math.Min(visual.Width, visual.Height) / 2f))
                g.FillPath(brush, path);

            g.SmoothingMode = SmoothingMode.None;
        }

        private static GraphicsPath RoundedRect(Rectangle r, float radius)
        {
            GraphicsPath path = new GraphicsPath();
            float d = Math.Max(1f, radius * 2f);
            if (d > r.Height) d = r.Height;
            if (d > r.Width) d = r.Width;
            path.AddArc(r.Left, r.Top, d, d, 180, 90);
            path.AddArc(r.Right - d, r.Top, d, d, 270, 90);
            path.AddArc(r.Right - d, r.Bottom - d, d, d, 0, 90);
            path.AddArc(r.Left, r.Bottom - d, d, d, 90, 90);
            path.CloseFigure();
            return path;
        }

        protected override void OnMouseEnter(EventArgs e) { base.OnMouseEnter(e); _hover = true; Invalidate(); }
        protected override void OnMouseLeave(EventArgs e) { base.OnMouseLeave(e); _hover = false; Invalidate(); }

        protected override void OnMouseDown(MouseEventArgs e)
        {
            base.OnMouseDown(e);
            if (e.Button != MouseButtons.Left) return;

            Rectangle thumb = ThumbBounds;
            if (thumb.Contains(e.Location))
            {
                _dragging = true;
                _dragOffset = Horizontal ? e.X - thumb.Left : e.Y - thumb.Top;
            }
            else
            {
                // Clicking the track pages toward the click, as a scroll bar should.
                bool before = Horizontal ? e.X < thumb.Left : e.Y < thumb.Top;
                Value += before ? -_largeChange : _largeChange;
            }
        }

        protected override void OnMouseMove(MouseEventArgs e)
        {
            base.OnMouseMove(e);
            if (!_dragging) return;

            Rectangle held = ThumbBounds;
            int track = Math.Max(1, Length - (Horizontal ? held.Width : held.Height));
            float fraction = ((Horizontal ? e.X : e.Y) - _dragOffset) / (float)track;
            if (fraction < 0) fraction = 0;
            if (fraction > 1) fraction = 1;
            Value = _minimum + (int)Math.Round(fraction * Range);
        }

        protected override void OnMouseUp(MouseEventArgs e)
        {
            base.OnMouseUp(e);
            _dragging = false;
            Invalidate();
        }
    }

    // =========================================================================
    // Native helpers
    // =========================================================================

    public static class NativeTheme
    {
        internal const int WM_PAINT = 0x000F;
        internal const int WM_PRINT = 0x0317;
        internal const int WM_PRINTCLIENT = 0x0318;
        internal const int WS_EX_COMPOSITED = 0x02000000;

        private const int DWMWA_USE_IMMERSIVE_DARK_MODE = 20;
        private const int DWMWA_USE_IMMERSIVE_DARK_MODE_PRE_20H1 = 19;

        [DllImport("dwmapi.dll")]
        private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attribute, ref int value, int size);

        [DllImport("uxtheme.dll", CharSet = CharSet.Unicode)]
        private static extern int SetWindowTheme(IntPtr hwnd, string appName, string idList);

        [DllImport("user32.dll", SetLastError = true)]
        private static extern bool SetProcessDpiAwarenessContext(IntPtr value);

        [DllImport("shcore.dll", SetLastError = true)]
        private static extern int SetProcessDpiAwareness(int awareness);

        [DllImport("user32.dll", SetLastError = true)]
        private static extern bool SetProcessDPIAware();

        private const int EM_SETCUEBANNER = 0x1501;

        [DllImport("user32.dll", CharSet = CharSet.Unicode, EntryPoint = "SendMessageW")]
        private static extern IntPtr SendMessageText(IntPtr hwnd, int msg, IntPtr wParam, string lParam);

        // The cue text of each box. A text box whose UseSystemPasswordChar changes gets a new window, and the cue
        // belongs to the window: without this the "********" of a saved password was gone after one click on Show.
        private static readonly System.Runtime.CompilerServices.ConditionalWeakTable<Control, string[]> Cues =
            new System.Runtime.CompilerServices.ConditionalWeakTable<Control, string[]>();

        /// <summary>Grey text shown in an empty single-line text box; an empty string takes it away.</summary>
        public static void SetCueBanner(Control box, string text)
        {
            if (box == null) return;
            string[] slot;
            if (!Cues.TryGetValue(box, out slot))
            {
                slot = new string[] { text ?? "" };
                Cues.Add(box, slot);
                Control owner = box;
                string[] kept = slot;
                owner.HandleCreated += delegate
                {
                    if (kept[0].Length > 0) SendMessageText(owner.Handle, EM_SETCUEBANNER, IntPtr.Zero, kept[0]);
                };
            }
            else slot[0] = text ?? "";
            SendMessageText(box.Handle, EM_SETCUEBANNER, IntPtr.Zero, text ?? "");
        }

        // DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2
        private static readonly IntPtr PerMonitorAwareV2 = new IntPtr(-4);
        private const int ProcessPerMonitorDpiAware = 2;

        /// <summary>
        /// Declare the process DPI aware, and report which level was accepted.
        /// </summary>
        /// <remarks>
        /// Without this Windows renders the window at 96 DPI and bitmap-stretches
        /// the result, so every glyph is resampled: text looks soft and subpixel
        /// antialiasing is destroyed. It is the single biggest thing affecting how
        /// the interface looks on a scaled display.
        ///
        /// Must be called before the process creates its first window. Windows
        /// PowerShell cannot do this through Application.SetHighDpiMode, which
        /// only exists on .NET Core, and a script host has no application
        /// manifest to declare it in - hence the direct calls, newest first.
        /// </remarks>
        public static string EnableDpiAwareness()
        {
            try
            {
                if (SetProcessDpiAwarenessContext(PerMonitorAwareV2)) return "per-monitor-v2";
            }
            catch (EntryPointNotFoundException) { }
            catch (DllNotFoundException) { }

            try
            {
                if (SetProcessDpiAwareness(ProcessPerMonitorDpiAware) == 0) return "per-monitor";
            }
            catch (EntryPointNotFoundException) { }
            catch (DllNotFoundException) { }

            try
            {
                if (SetProcessDPIAware()) return "system";
            }
            catch (EntryPointNotFoundException) { }
            catch (DllNotFoundException) { }

            return "none";
        }

        /// <summary>
        /// The font Windows itself uses for UI. Taking it from the system rather
        /// than naming a face and size is what makes the interface follow the
        /// user's display scaling and text-size settings.
        /// </summary>
        public static Font GetUiFont()
        {
            // A diagnostic switch for checking the layout at another display scaling without changing Windows: the
            // text size is multiplied (PSTERM_UI_SCALE=1.5), and everything that is derived from it follows, as it does
            // when Windows hands out a larger font. tests\Run-DpiTests.ps1 uses it.
            string forced = Environment.GetEnvironmentVariable("PSTERM_UI_SCALE");
            float factor;
            if (!string.IsNullOrEmpty(forced) &&
                float.TryParse(forced, System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out factor) &&
                factor >= 0.75f && factor <= 4f)
            {
                // Pixels, not points: points would be multiplied by the real DPI of the screen as well.
                try { return new Font("Segoe UI", 12f * factor, FontStyle.Regular, GraphicsUnit.Pixel); } catch (Exception) { }
            }
            try
            {
                if (SystemFonts.MessageBoxFont != null)
                    return (Font)SystemFonts.MessageBoxFont.Clone();
            }
            catch (Exception) { }

            try { return new Font("Segoe UI", 9f); }
            catch (Exception) { return new Font(FontFamily.GenericSansSerif, 9f); }
        }

        /// <summary>
        /// Scale factor derived from the UI font rather than from a DPI reading.
        ///
        /// Segoe UI 9pt is 15px tall at 100%. Deriving the factor from the font
        /// the system actually handed us works whether the process is DPI aware
        /// (the font comes back larger) or not (Windows scales the whole window
        /// and the factor correctly stays 1).
        /// </summary>
        public static float GetScale(Font font)
        {
            if (font == null) return 1f;
            float scale = font.Height / 15f;
            if (scale < 1f) scale = 1f;
            if (scale > 4f) scale = 4f;
            return scale;
        }

        private const int DWMWA_CAPTION_COLOR = 35;
        private const int DWMWA_TEXT_COLOR = 36;
        private const int DWMWA_BORDER_COLOR = 34;

        [DllImport("user32.dll")]
        private static extern bool SetWindowPos(IntPtr hWnd, IntPtr after, int x, int y, int cx, int cy, uint flags);

        public static void SetDarkTitleBar(Form form, bool dark)
        {
            if (form == null || !form.IsHandleCreated) return;
            int value = dark ? 1 : 0;
            try
            {
                if (DwmSetWindowAttribute(form.Handle, DWMWA_USE_IMMERSIVE_DARK_MODE, ref value, sizeof(int)) != 0)
                    DwmSetWindowAttribute(form.Handle, DWMWA_USE_IMMERSIVE_DARK_MODE_PRE_20H1, ref value, sizeof(int));
            }
            catch (DllNotFoundException) { }
            catch (EntryPointNotFoundException) { }
            RefreshFrame(form);
        }

        /// <summary>
        /// Colour the caption itself (Windows 11 build 22000 and later). Earlier
        /// builds ignore the attribute and keep the plain dark or light bar. Passing
        /// Color.Empty puts the system colour back.
        /// </summary>
        public static void SetCaptionColors(Form form, Color back, Color text)
        {
            if (form == null || !form.IsHandleCreated) return;
            try
            {
                int def = unchecked((int)0xFFFFFFFF);          // DWMWA_COLOR_DEFAULT
                int b = back.IsEmpty ? def : (back.R | (back.G << 8) | (back.B << 16));
                int t = text.IsEmpty ? def : (text.R | (text.G << 8) | (text.B << 16));
                DwmSetWindowAttribute(form.Handle, DWMWA_CAPTION_COLOR, ref b, sizeof(int));
                DwmSetWindowAttribute(form.Handle, DWMWA_TEXT_COLOR, ref t, sizeof(int));
                DwmSetWindowAttribute(form.Handle, DWMWA_BORDER_COLOR, ref b, sizeof(int));
            }
            catch (DllNotFoundException) { }
            catch (EntryPointNotFoundException) { }
            RefreshFrame(form);
        }

        /// <summary>Make Windows redraw the frame, so a change to an open window shows.</summary>
        private static void RefreshFrame(Form form)
        {
            // SWP_NOMOVE | NOSIZE | NOZORDER | NOACTIVATE | FRAMECHANGED
            try { SetWindowPos(form.Handle, IntPtr.Zero, 0, 0, 0, 0, 0x0001 | 0x0002 | 0x0004 | 0x0010 | 0x0020); }
            catch (Exception) { }
        }

        /// <summary>
        /// Apply the application's title-bar look to every open form. Called when the
        /// theme changes.
        /// </summary>
        public static void ApplyTitleBars(bool dark, Color back, Color text)
        {
            ThemedForm.DarkTitleBars = dark;
            ThemedForm.CaptionBack = back;
            ThemedForm.CaptionText = text;
            foreach (Form form in Application.OpenForms)
            {
                SetDarkTitleBar(form, dark);
                SetCaptionColors(form, back, text);
            }
        }

        /// <summary>
        /// Ask for the dark variant of a control's scroll bars. This is the one
        /// piece that cannot be drawn here, because the scroll bars belong to the
        /// control's own window. It is a no-op where the theme does not exist.
        /// </summary>
        [DllImport("user32.dll")]
        private static extern IntPtr SendMessage(IntPtr hWnd, int msg, IntPtr wParam, IntPtr lParam);

        private const int WM_SETREDRAW = 0x000B;

        /// <summary>
        /// Stop a control and its children from painting while several of them are moved
        /// and resized, then paint the finished result once. Without it each step of a
        /// re-layout is drawn: panels flash their background colour for a moment.
        /// </summary>
        public static void SetRedraw(Control control, bool on)
        {
            if (control == null || !control.IsHandleCreated) return;
            SendMessage(control.Handle, WM_SETREDRAW, on ? (IntPtr)1 : IntPtr.Zero, IntPtr.Zero);
            if (on) control.Invalidate(true);
        }

        public static void UseDarkScrollBars(Control control)
        {
            if (control == null || !control.IsHandleCreated) return;
            try { SetWindowTheme(control.Handle, "DarkMode_Explorer", null); }
            catch (DllNotFoundException) { }
            catch (EntryPointNotFoundException) { }
        }
    }
}
