// PSTerm - ColorWheel.cs
// A hue and saturation wheel with a brightness bar beside it, for the colour picker. The
// system's colour window is light whatever the theme, so the picker is PSTerm's own.
//
// C# 5 only - see Cell.cs for why.

using System;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Imaging;
using System.Runtime.InteropServices;
using System.Windows.Forms;

namespace PSTerm.Render
{
    public sealed class ColorWheel : Control
    {
        private double _hue;            // 0..360
        private double _saturation;     // 0..1
        private double _value = 1;      // 0..1
        private int _drag;              // 0 none, 1 wheel, 2 bar
        private Bitmap _wheel;
        private double _wheelValue = -1;

        public Color RingColor = Color.Gray;

        /// <summary>Raised when the user picks with the mouse or the keyboard, not when Color is set.</summary>
        public event EventHandler Picked;

        public ColorWheel()
        {
            SetStyle(ControlStyles.OptimizedDoubleBuffer | ControlStyles.AllPaintingInWmPaint |
                     ControlStyles.UserPaint | ControlStyles.ResizeRedraw | ControlStyles.Selectable, true);
            TabStop = true;
            Cursor = Cursors.Cross;
        }

        public Color Color
        {
            get { return FromHsv(_hue, _saturation, _value); }
            set
            {
                // The hue of a grey and the saturation of black are not defined: keep what was there,
                // so that taking the brightness down and up again returns to the same colour.
                if (value.ToArgb() == Color.ToArgb()) return;
                double max = Math.Max(value.R, Math.Max(value.G, value.B)) / 255.0;
                double min = Math.Min(value.R, Math.Min(value.G, value.B)) / 255.0;
                if (max - min > 0) _hue = value.GetHue();
                if (max > 0) _saturation = (max - min) / max;
                _value = max;
                Invalidate();
            }
        }

        public static Color FromHsv(double hue, double saturation, double value)
        {
            double h = ((hue % 360) + 360) % 360 / 60.0;
            int sector = (int)Math.Floor(h) % 6;
            double f = h - Math.Floor(h);
            int v = Byte(value);
            int p = Byte(value * (1 - saturation));
            int q = Byte(value * (1 - saturation * f));
            int t = Byte(value * (1 - saturation * (1 - f)));
            switch (sector)
            {
                case 0: return Color.FromArgb(v, t, p);
                case 1: return Color.FromArgb(q, v, p);
                case 2: return Color.FromArgb(p, v, t);
                case 3: return Color.FromArgb(p, q, v);
                case 4: return Color.FromArgb(t, p, v);
                default: return Color.FromArgb(v, p, q);
            }
        }

        private static int Byte(double part) { return Math.Max(0, Math.Min(255, (int)Math.Round(part * 255))); }

        // ---- layout ---------------------------------------------------------

        private int BarWidth { get { return Math.Max(10, Height / 11); } }
        private int Gap { get { return Math.Max(8, Height / 14); } }
        private int Margins { get { return Math.Max(4, Height / 36); } }

        private int Diameter { get { return Math.Max(8, Math.Min(Height - 2 * Margins, Width - BarWidth - Gap - 2 * Margins)); } }
        private Rectangle WheelArea { get { return new Rectangle(Margins, Margins, Diameter, Diameter); } }
        private Rectangle BarArea { get { return new Rectangle(Margins + Diameter + Gap, Margins, BarWidth, Diameter); } }

        /// <summary>Where a colour of this hue and saturation sits on the wheel.</summary>
        public Point PointOf(double hue, double saturation)
        {
            Rectangle area = WheelArea;
            double radius = area.Width / 2.0;
            double angle = hue * Math.PI / 180.0;
            return new Point((int)Math.Round(area.Left + radius + Math.Cos(angle) * saturation * radius),
                             (int)Math.Round(area.Top + radius - Math.Sin(angle) * saturation * radius));
        }

        // ---- painting -------------------------------------------------------

        private void BuildWheel(int size)
        {
            if (_wheel != null && _wheel.Width == size && _wheelValue == _value) return;
            if (_wheel != null) _wheel.Dispose();
            _wheel = new Bitmap(size, size, PixelFormat.Format32bppArgb);
            _wheelValue = _value;

            int[] pixels = new int[size * size];
            double radius = size / 2.0;
            for (int y = 0; y < size; y++)
            {
                double dy = radius - (y + 0.5);
                for (int x = 0; x < size; x++)
                {
                    double dx = (x + 0.5) - radius;
                    double distance = Math.Sqrt(dx * dx + dy * dy);
                    double cover = Math.Max(0, Math.Min(1, radius - distance));    // soft edge
                    if (cover <= 0) continue;
                    double hue = Math.Atan2(dy, dx) * 180.0 / Math.PI;
                    Color c = FromHsv(hue, Math.Min(1, distance / radius), _value);
                    pixels[y * size + x] = Color.FromArgb(Byte(cover), c.R, c.G, c.B).ToArgb();
                }
            }
            BitmapData data = _wheel.LockBits(new Rectangle(0, 0, size, size), ImageLockMode.WriteOnly, PixelFormat.Format32bppArgb);
            try { Marshal.Copy(pixels, 0, data.Scan0, pixels.Length); }
            finally { _wheel.UnlockBits(data); }
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            Graphics g = e.Graphics;
            using (SolidBrush back = new SolidBrush(BackColor))
                g.FillRectangle(back, ClientRectangle);

            Rectangle wheel = WheelArea;
            BuildWheel(wheel.Width);
            g.DrawImageUnscaled(_wheel, wheel.Left, wheel.Top);

            Rectangle bar = BarArea;
            using (LinearGradientBrush brush = new LinearGradientBrush(
                new Rectangle(bar.Left, bar.Top - 1, bar.Width, bar.Height + 2),
                FromHsv(_hue, _saturation, 1), Color.Black, LinearGradientMode.Vertical))
                g.FillRectangle(brush, bar);
            using (Pen pen = new Pen(RingColor))
                g.DrawRectangle(pen, bar.Left - 1, bar.Top - 1, bar.Width + 1, bar.Height + 1);

            g.SmoothingMode = SmoothingMode.AntiAlias;
            Point at = PointOf(_hue, _saturation);
            int r = Math.Max(5, Height / 30);
            using (Pen dark = new Pen(Color.Black, 3)) g.DrawEllipse(dark, at.X - r, at.Y - r, 2 * r, 2 * r);
            using (Pen light = new Pen(Color.White, 1.5f)) g.DrawEllipse(light, at.X - r, at.Y - r, 2 * r, 2 * r);

            int level = bar.Top + (int)Math.Round((1 - _value) * (bar.Height - 1));
            Rectangle mark = new Rectangle(bar.Left - 3, level - 3, bar.Width + 5, 6);
            using (Pen dark = new Pen(Color.Black, 3)) g.DrawRectangle(dark, mark);
            using (Pen light = new Pen(Color.White, 1.5f)) g.DrawRectangle(light, mark);

            if (Focused && ShowFocusCues)
                using (Pen pen = new Pen(RingColor) { DashStyle = DashStyle.Dot })
                    g.DrawRectangle(pen, 0, 0, Width - 1, Height - 1);
        }

        // ---- picking --------------------------------------------------------

        private void PickAt(Point p)
        {
            if (_drag == 1)
            {
                Rectangle area = WheelArea;
                double radius = area.Width / 2.0;
                double dx = p.X - (area.Left + radius), dy = (area.Top + radius) - p.Y;
                double distance = Math.Sqrt(dx * dx + dy * dy);
                if (distance > 0) _hue = (Math.Atan2(dy, dx) * 180.0 / Math.PI + 360) % 360;
                _saturation = Math.Min(1, distance / radius);
                // Picking a hue while the brightness is at nothing would show no change at all.
                if (_value <= 0.01) _value = 1;
            }
            else
            {
                Rectangle bar = BarArea;
                _value = 1 - Math.Max(0, Math.Min(1, (p.Y - bar.Top) / (double)Math.Max(1, bar.Height - 1)));
            }
            Changed();
        }

        private void Changed()
        {
            Invalidate();
            EventHandler h = Picked;
            if (h != null) h(this, EventArgs.Empty);
        }

        protected override void OnMouseDown(MouseEventArgs e)
        {
            base.OnMouseDown(e);
            if (e.Button != MouseButtons.Left) return;
            Focus();
            Rectangle bar = BarArea;
            _drag = (e.X >= bar.Left - Gap / 2) ? 2 : 1;
            PickAt(e.Location);
        }

        protected override void OnMouseMove(MouseEventArgs e)
        {
            base.OnMouseMove(e);
            if (_drag != 0) PickAt(e.Location);
        }

        protected override void OnMouseUp(MouseEventArgs e)
        {
            base.OnMouseUp(e);
            _drag = 0;
        }

        protected override bool IsInputKey(Keys keyData)
        {
            Keys key = keyData & Keys.KeyCode;
            return key == Keys.Left || key == Keys.Right || key == Keys.Up || key == Keys.Down || base.IsInputKey(keyData);
        }

        protected override void OnKeyDown(KeyEventArgs e)
        {
            base.OnKeyDown(e);
            if (e.KeyCode == Keys.Left) _hue = (_hue + 355) % 360;
            else if (e.KeyCode == Keys.Right) _hue = (_hue + 5) % 360;
            else if (e.KeyCode == Keys.Up) _saturation = Math.Min(1, _saturation + 0.05);
            else if (e.KeyCode == Keys.Down) _saturation = Math.Max(0, _saturation - 0.05);
            else if (e.KeyCode == Keys.PageUp) _value = Math.Min(1, _value + 0.05);
            else if (e.KeyCode == Keys.PageDown) _value = Math.Max(0, _value - 0.05);
            else return;
            e.Handled = true;
            Changed();
        }

        protected override void OnGotFocus(EventArgs e) { base.OnGotFocus(e); Invalidate(); }
        protected override void OnLostFocus(EventArgs e) { base.OnLostFocus(e); Invalidate(); }

        protected override void Dispose(bool disposing)
        {
            if (disposing && _wheel != null) { _wheel.Dispose(); _wheel = null; }
            base.Dispose(disposing);
        }
    }
}
