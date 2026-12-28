// PSTerm - Chrome.cs
// The parts of a window Windows draws in its own colours or by its own rules, brought in line with the rest:
//
//   FocusCues    the dotted box round a button is for moving with Tab, so a mouse click takes it away again
//   EditMenu     the right-click menu of a text box, in the theme, without the system's input-method entries
//   ScrollCover  the application's own thin scroll bar, laid over the one Windows would draw
//
// C# 5 only - see Cell.cs for why.

using System;
using System.Collections.Generic;
using System.Drawing;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Windows.Forms;

namespace PSTerm.Render
{
    /// <summary>
    /// Windows shows focus boxes from the first use of Tab or Alt on, clicks included. They are only of
    /// use while moving by keyboard, so a click hides them; Tab brings them back by itself.
    /// The same filter keeps the mouse wheel from changing a closed drop-down: scrolling a page with the
    /// pointer passing over one scrolls the page on instead.
    /// </summary>
    public sealed class FocusCues : IMessageFilter
    {
        private const int WM_LBUTTONDOWN = 0x0201, WM_RBUTTONDOWN = 0x0204, WM_MBUTTONDOWN = 0x0207;
        private const int WM_CHANGEUISTATE = 0x0127, UIS_SET = 1, UISF_HIDEFOCUS = 1;

        [DllImport("user32.dll")] private static extern IntPtr SendMessage(IntPtr hwnd, int msg, IntPtr wParam, IntPtr lParam);

        private static bool _installed;

        public static void Install()
        {
            if (_installed) return;
            _installed = true;
            Application.AddMessageFilter(new FocusCues());
        }

        public static void Hide(Control control)
        {
            Form form = control == null ? null : control.FindForm();
            if (form == null || !form.IsHandleCreated) return;
            SendMessage(form.Handle, WM_CHANGEUISTATE, (IntPtr)(UIS_SET | (UISF_HIDEFOCUS << 16)), IntPtr.Zero);
        }

        private const int WM_MOUSEWHEEL = 0x020A;

        public bool PreFilterMessage(ref Message m)
        {
            if (m.Msg == WM_MOUSEWHEEL)
            {
                ComboBox box = Control.FromChildHandle(m.HWnd) as ComboBox;
                if (box == null || box.DroppedDown) return false;
                for (Control above = box.Parent; above != null; above = above.Parent)
                {
                    ScrollableControl page = above as ScrollableControl;
                    if (page == null || !page.AutoScroll || !page.VerticalScroll.Visible) continue;
                    SendMessage(page.Handle, m.Msg, m.WParam, m.LParam);
                    break;
                }
                return true;
            }
            if (m.Msg == WM_LBUTTONDOWN || m.Msg == WM_RBUTTONDOWN || m.Msg == WM_MBUTTONDOWN)
                Hide(Control.FromChildHandle(m.HWnd));
            return false;
        }
    }

    /// <summary>The right-click menu of a text box or of the typing area of a drop-down.</summary>
    public static class EditMenu
    {
        private const int WM_CUT = 0x0300, WM_COPY = 0x0301, WM_PASTE = 0x0302, WM_CLEAR = 0x0303;
        private const int EM_SETSEL = 0x00B1, EM_UNDO = 0x00C7, EM_CANUNDO = 0x00C6, EM_GETSEL = 0x00B0;

        [DllImport("user32.dll")] private static extern IntPtr SendMessage(IntPtr hwnd, int msg, IntPtr wParam, IntPtr lParam);
        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        private static extern IntPtr FindWindowEx(IntPtr parent, IntPtr after, string className, string title);

        private sealed class Holder { public ControlTheme Theme; }

        private static readonly ConditionalWeakTable<Control, Holder> Attached = new ConditionalWeakTable<Control, Holder>();

        /// <summary>Give a text box or an editable drop-down the themed menu; a menu it already has is kept.</summary>
        public static void Attach(Control box, ControlTheme theme)
        {
            if (box == null || theme == null) return;
            Holder holder;
            if (Attached.TryGetValue(box, out holder)) { holder.Theme = theme; return; }
            if (box.ContextMenuStrip != null) return;

            holder = new Holder();
            holder.Theme = theme;
            Attached.Add(box, holder);

            ContextMenuStrip menu = new ContextMenuStrip();
            menu.ShowImageMargin = false;
            ToolStripMenuItem undo = Add(menu, "Undo", "Ctrl+Z", delegate { Send(box, EM_UNDO, 0, 0); });
            menu.Items.Add(new ToolStripSeparator());
            ToolStripMenuItem cut = Add(menu, "Cut", "Ctrl+X", delegate { Send(box, WM_CUT, 0, 0); });
            ToolStripMenuItem copy = Add(menu, "Copy", "Ctrl+C", delegate { Send(box, WM_COPY, 0, 0); });
            ToolStripMenuItem paste = Add(menu, "Paste", "Ctrl+V", delegate { Send(box, WM_PASTE, 0, 0); });
            ToolStripMenuItem delete = Add(menu, "Delete", "Del", delegate { Send(box, WM_CLEAR, 0, 0); });
            menu.Items.Add(new ToolStripSeparator());
            ToolStripMenuItem all = Add(menu, "Select all", "", delegate { Send(box, EM_SETSEL, 0, -1); });

            menu.Opening += delegate
            {
                if (!box.Focused) box.Focus();
                TextBoxBase text = box as TextBoxBase;
                TextBox plain = box as TextBox;
                bool locked = text != null && text.ReadOnly;
                bool secret = plain != null && (plain.UseSystemPasswordChar || plain.PasswordChar != '\0');
                long sel = Send(box, EM_GETSEL, 0, 0).ToInt64();
                bool marked = (sel & 0xFFFF) != ((sel >> 16) & 0xFFFF);

                undo.Enabled = !locked && Send(box, EM_CANUNDO, 0, 0) != IntPtr.Zero;
                cut.Enabled = marked && !locked && !secret;
                copy.Enabled = marked && !secret;
                delete.Enabled = marked && !locked;
                bool clip = false;
                try { clip = Clipboard.ContainsText(); } catch (ExternalException) { }
                paste.Enabled = clip && !locked;
                all.Enabled = box.Text.Length > 0;

                menu.Renderer = new ThemedMenuRenderer(holder.Theme);
                menu.BackColor = holder.Theme.Surface;
                menu.ForeColor = holder.Theme.Text;
                menu.Font = NativeTheme.GetUiFont();
            };
            box.ContextMenuStrip = menu;
            box.Disposed += delegate { menu.Dispose(); };
        }

        private static ToolStripMenuItem Add(ContextMenuStrip menu, string text, string keys, EventHandler click)
        {
            ToolStripMenuItem item = new ToolStripMenuItem(text);
            item.ShortcutKeyDisplayString = keys;
            item.Click += click;
            menu.Items.Add(item);
            return item;
        }

        /// <summary>A message to the edit window itself: of a drop-down that is a child of its own.</summary>
        private static IntPtr Send(Control box, int msg, int w, int l)
        {
            IntPtr target = box.Handle;
            if (box is ComboBox) target = FindWindowEx(box.Handle, IntPtr.Zero, "Edit", null);
            return target == IntPtr.Zero ? IntPtr.Zero : SendMessage(target, msg, (IntPtr)w, (IntPtr)l);
        }
    }

    /// <summary>
    /// A scroll bar of the system takes no colours. This lays the application's thin bar exactly over it,
    /// as a child of the window, and keeps the two in step; the system bar still does the scrolling.
    /// </summary>
    public sealed class ScrollCover
    {
        [StructLayout(LayoutKind.Sequential)]
        private struct SCROLLINFO { public int cbSize, fMask, nMin, nMax, nPage, nPos, nTrackPos; }

        [StructLayout(LayoutKind.Sequential)]
        private struct RECT { public int Left, Top, Right, Bottom; }

        [StructLayout(LayoutKind.Sequential)]
        private struct SCROLLBARINFO
        {
            public int cbSize;
            public RECT rcScrollBar;
            public int dxyLineButton, xyThumbTop, xyThumbBottom, reserved;
            [MarshalAs(UnmanagedType.ByValArray, SizeConst = 6)] public int[] rgstate;
        }

        private const int OBJID_HSCROLL = -6, OBJID_VSCROLL = -5;
        private const int SB_HORZ = 0, SB_VERT = 1, SIF_ALL = 0x17;
        private const int STATE_SYSTEM_INVISIBLE = 0x8000, STATE_SYSTEM_OFFSCREEN = 0x10000;
        private const int WM_HSCROLL = 0x0114, WM_VSCROLL = 0x0115, SB_THUMBPOSITION = 4, SB_THUMBTRACK = 5;

        [DllImport("user32.dll")] private static extern bool GetScrollBarInfo(IntPtr hwnd, int idObject, ref SCROLLBARINFO info);
        [DllImport("user32.dll")] private static extern bool GetScrollInfo(IntPtr hwnd, int bar, ref SCROLLINFO info);
        [DllImport("user32.dll")] private static extern IntPtr SendMessage(IntPtr hwnd, int msg, IntPtr wParam, IntPtr lParam);

        private static readonly List<ScrollCover> Live = new List<ScrollCover>();
        private static Timer _timer;

        private readonly Control _target;
        private ControlTheme _theme;
        private ThinScrollBar _v, _h;
        private bool _syncing;

        private ScrollCover(Control target, ControlTheme theme)
        {
            _target = target;
            _theme = theme;
        }

        /// <summary>Cover the scroll bars of a control, now and whenever it gets some.</summary>
        public static void Attach(Control target, ControlTheme theme)
        {
            if (target == null || theme == null || theme.IsHighContrast) return;
            foreach (ScrollCover known in Live)
            {
                if (known._target != target) continue;
                known._theme = theme;
                known.Repaint();
                return;
            }

            ScrollCover cover = new ScrollCover(target, theme);
            Live.Add(cover);
            target.Disposed += delegate { cover.Remove(); };
            target.VisibleChanged += delegate { cover.Update(); };
            target.SizeChanged += delegate { cover.Update(); };
            if (_timer == null)
            {
                _timer = new Timer();
                _timer.Interval = 50;
                _timer.Tick += delegate { foreach (ScrollCover c in Live.ToArray()) c.Update(); };
            }
            _timer.Start();
        }

        private void Remove()
        {
            Live.Remove(this);
            if (_v != null) _v.Dispose();
            if (_h != null) _h.Dispose();
            _v = _h = null;
            if (Live.Count == 0 && _timer != null) _timer.Stop();
        }

        private void Repaint()
        {
            if (_v != null) _v.ApplyTheme(_theme);
            if (_h != null) _h.ApplyTheme(_theme);
        }

        /// <summary>Bring every bar in step at once; the timer does the same a moment later.</summary>
        public static void UpdateAll()
        {
            foreach (ScrollCover c in Live.ToArray()) c.Update();
        }

        private void Update()
        {
            if (_target.IsDisposed) { Remove(); return; }
            Form form = _target.FindForm();
            bool shown = form != null && _target.IsHandleCreated && _target.Visible;
            Place(form, shown, false, ref _v);
            Place(form, shown, true, ref _h);
        }

        private void Place(Form form, bool shown, bool across, ref ThinScrollBar bar)
        {
            Rectangle screen = Rectangle.Empty;
            if (shown) screen = SystemBar(across);
            Rectangle visible = screen;
            // What an outer panel cuts off of the control is cut off of its bar as well.
            for (Control c = _target.Parent; c != null && !visible.IsEmpty; c = c.Parent)
                visible.Intersect(c.RectangleToScreen(c.ClientRectangle));

            if (visible.Width <= 0 || visible.Height <= 0)
            {
                if (bar != null) bar.Visible = false;
                return;
            }

            if (bar == null)
            {
                bar = new ThinScrollBar();
                bar.Dock = DockStyle.None;
                bar.TabStop = false;
                bar.Horizontal = across;
                bar.ApplyTheme(_theme);
                ThinScrollBar made = bar;
                bar.ValueChanged += delegate { if (!_syncing) Scroll(made); };
                bar.MouseWheel += delegate(object s, MouseEventArgs e)
                {
                    made.Value -= Math.Sign(e.Delta) * Math.Max(1, made.LargeChange / 4);
                };
            }
            if (bar.Parent != form) { form.Controls.Add(bar); bar.BringToFront(); }

            Rectangle bounds = form.RectangleToClient(screen);
            bar.Tail = 0;
            // Where the two bars meet, the lower one takes the corner as well.
            if (across && _v != null && _v.Visible)
            {
                bar.Tail = _v.Width;
                screen.Width += _v.Width; bounds.Width += _v.Width; visible.Width += _v.Width;
            }
            if (bar.Bounds != bounds) bar.Bounds = bounds;
            bar.TrackColor = _target.BackColor;
            Rectangle part = visible;
            part.Offset(-screen.Left, -screen.Top);
            if (part.Size == screen.Size) { if (bar.Region != null) bar.Region = null; }
            else bar.Region = new Region(part);
            if (!bar.Visible) { bar.Visible = true; bar.BringToFront(); }
            if (!bar.Dragging) Read(bar);
        }

        /// <summary>Where Windows draws the bar, in screen coordinates; empty when there is none.</summary>
        private Rectangle SystemBar(bool across)
        {
            DataGridView grid = _target as DataGridView;
            if (grid != null)
            {
                // A grid's bars are controls inside it.
                foreach (Control child in grid.Controls)
                {
                    ScrollBar own = child as ScrollBar;
                    if (own == null || !own.Visible || (own is HScrollBar) != across) continue;
                    return grid.RectangleToScreen(own.Bounds);
                }
                return Rectangle.Empty;
            }
            SCROLLBARINFO info = new SCROLLBARINFO();
            info.cbSize = Marshal.SizeOf(typeof(SCROLLBARINFO));
            if (!GetScrollBarInfo(_target.Handle, across ? OBJID_HSCROLL : OBJID_VSCROLL, ref info)) return Rectangle.Empty;
            if ((info.rgstate[0] & (STATE_SYSTEM_INVISIBLE | STATE_SYSTEM_OFFSCREEN)) != 0) return Rectangle.Empty;
            return Rectangle.FromLTRB(info.rcScrollBar.Left, info.rcScrollBar.Top, info.rcScrollBar.Right, info.rcScrollBar.Bottom);
        }

        private void Read(ThinScrollBar bar)
        {
            int min, max, page, pos;
            DataGridView grid = _target as DataGridView;
            if (grid != null)
            {
                min = 0;
                if (bar.Horizontal)
                {
                    int width = 0;
                    foreach (DataGridViewColumn column in grid.Columns) if (column.Visible) width += column.Width;
                    max = Math.Max(0, width - 1); page = Math.Max(1, grid.DisplayRectangle.Width); pos = grid.HorizontalScrollingOffset;
                }
                else
                {
                    max = Math.Max(0, grid.RowCount - 1);
                    page = Math.Max(1, grid.DisplayedRowCount(false));
                    pos = Math.Max(0, grid.FirstDisplayedScrollingRowIndex);
                }
            }
            else
            {
                SCROLLINFO info = new SCROLLINFO();
                info.cbSize = Marshal.SizeOf(typeof(SCROLLINFO));
                info.fMask = SIF_ALL;
                if (!GetScrollInfo(_target.Handle, bar.Horizontal ? SB_HORZ : SB_VERT, ref info)) return;
                min = info.nMin; max = info.nMax; page = Math.Max(1, info.nPage); pos = info.nPos;
            }

            _syncing = true;
            try
            {
                bar.Minimum = min;
                bar.Maximum = max;
                bar.LargeChange = page;
                bar.Value = pos;
            }
            finally { _syncing = false; }
        }

        private void Scroll(ThinScrollBar bar)
        {
            int value = bar.Value;
            ScrollableControl panel = _target as ScrollableControl;
            DataGridView grid = _target as DataGridView;
            if (grid != null)
            {
                if (bar.Horizontal) grid.HorizontalScrollingOffset = value;
                else if (value < grid.RowCount && grid.Rows[value].Visible) grid.FirstDisplayedScrollingRowIndex = value;
            }
            else if (panel != null)
            {
                // AutoScrollPosition is read negative and set positive.
                Point at = panel.AutoScrollPosition;
                panel.AutoScrollPosition = bar.Horizontal ? new Point(value, -at.Y) : new Point(-at.X, value);
            }
            else
            {
                int message = bar.Horizontal ? WM_HSCROLL : WM_VSCROLL;
                SendMessage(_target.Handle, message, (IntPtr)(SB_THUMBTRACK | (value << 16)), IntPtr.Zero);
                SendMessage(_target.Handle, message, (IntPtr)(SB_THUMBPOSITION | (value << 16)), IntPtr.Zero);
            }
        }
    }
}
