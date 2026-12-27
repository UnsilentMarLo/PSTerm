// PSTerm - FieldFrame.cs
// A text box in a frame of its own, so it can be any height.
//
// A single-line TextBox takes its height from its font and ignores attempts to
// make it taller, which left the quick-connect bar and the session search box
// shorter than the buttons beside them. This is a themed frame of whatever height
// the layout wants, with an unbordered TextBox centred inside it.
//
// C# 5 only - see Cell.cs for why.

using System;
using System.Drawing;
using System.Windows.Forms;

namespace PSTerm.Render
{
    /// <summary>
    /// A text box with a hint that stays until something is typed, also while the box has the keyboard.
    /// The hint is painted, never put into Text.
    /// </summary>
    public class CueTextBox : TextBox
    {
        private string _cue = string.Empty;
        private Color _cueColor = SystemColors.GrayText;

        public string Cue { get { return _cue; } set { _cue = value == null ? string.Empty : value; Invalidate(); } }
        public Color CueColor { get { return _cueColor; } set { _cueColor = value; Invalidate(); } }

        protected override void WndProc(ref Message m)
        {
            base.WndProc(ref m);
            if (m.Msg != 0x000F /* WM_PAINT */ || _cue.Length == 0 || TextLength != 0) return;
            using (Graphics g = Graphics.FromHwnd(Handle))
                TextRenderer.DrawText(g, _cue, Font, ClientRectangle, _cueColor,
                    TextFormatFlags.Left | TextFormatFlags.NoPrefix | TextFormatFlags.SingleLine | TextFormatFlags.EndEllipsis);
        }

        protected override void OnTextChanged(EventArgs e)
        {
            // The box repaints only what was typed: without this, ends of the hint stay behind.
            Invalidate();
            base.OnTextChanged(e);
        }
    }

    public sealed class FieldFrame : Control
    {
        private readonly CueTextBox _input = new CueTextBox();
        private ControlTheme _theme = new ControlTheme();
        private bool _focused;

        public FieldFrame()
        {
            SetStyle(ControlStyles.AllPaintingInWmPaint | ControlStyles.UserPaint |
                     ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
            _input.BorderStyle = BorderStyle.None;
            _input.GotFocus += delegate { _focused = true; Invalidate(); };
            _input.LostFocus += delegate { _focused = false; Invalidate(); };
            Controls.Add(_input);
            TabStop = false;
        }

        /// <summary>The text box inside. Subscribe to its events and read its Text.</summary>
        public TextBox Input { get { return _input; } }

        public void ApplyTheme(ControlTheme theme)
        {
            if (theme == null) return;
            _theme = theme;
            _input.BackColor = theme.Field;
            _input.CueColor = theme.TextMuted;
            BackColor = theme.Field;
            Invalidate();
        }

        protected override void OnFontChanged(EventArgs e)
        {
            base.OnFontChanged(e);
            _input.Font = Font;
            PlaceInput();
        }

        protected override void OnResize(EventArgs e)
        {
            base.OnResize(e);
            PlaceInput();
        }

        private void PlaceInput()
        {
            int pad = Math.Max(6, Font.Height / 2);
            _input.Font = Font;
            _input.Left = pad;
            _input.Width = Math.Max(10, Width - pad * 2);
            _input.Top = Math.Max(0, (Height - _input.Height) / 2);
        }

        protected override void OnGotFocus(EventArgs e)
        {
            base.OnGotFocus(e);
            _input.Focus();
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            using (SolidBrush back = new SolidBrush(_theme.Field))
                e.Graphics.FillRectangle(back, ClientRectangle);
            using (Pen pen = new Pen(_focused ? _theme.Accent : _theme.ControlOutline))
                e.Graphics.DrawRectangle(pen, 0, 0, Width - 1, Height - 1);
        }
    }
}
