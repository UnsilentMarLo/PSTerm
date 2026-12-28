// PSTerm - Dividers.cs
// The bars that are dragged to give one side of a window more room.
//
// The system's own splitters (SplitContainer and Splitter) draw their drag preview by
// inverting pixels on the screen. On a composited window that comes out as a dashed,
// flickering band that lags behind the pointer and can be left behind. These two show a
// solid line instead, in a thin window of its own, so that moving it repaints nothing
// underneath. The sizes change once, when the button is let go: a terminal that is
// resized all the way along loses the ends of its lines when it passes a narrower width.
//
// C# 5 only - see Cell.cs for why.

using System;
using System.Drawing;
using System.Windows.Forms;

namespace PSTerm.Render
{
    /// <summary>The line that shows where a divider will land.</summary>
    internal sealed class DragLine : Form
    {
        public DragLine()
        {
            FormBorderStyle = FormBorderStyle.None;
            ShowInTaskbar = false;
            StartPosition = FormStartPosition.Manual;
            AutoScaleMode = AutoScaleMode.None;
        }

        protected override bool ShowWithoutActivation { get { return true; } }

        protected override CreateParams CreateParams
        {
            get
            {
                CreateParams cp = base.CreateParams;
                cp.ExStyle |= 0x08000000 | 0x00000080 | 0x00000020;    // no activate, tool window, click-through
                return cp;
            }
        }

        public void Place(Control owner, Color colour, int x, int width)
        {
            BackColor = colour;
            Point top = owner.PointToScreen(new Point(x, 0));
            if (!Visible)
            {
                Bounds = new Rectangle(top.X, top.Y, width, owner.ClientSize.Height);
                Show(owner.FindForm());
            }
            Bounds = new Rectangle(top.X, top.Y, width, owner.ClientSize.Height);
        }
    }

    /// <summary>A SplitContainer (side by side only) that is dragged with a solid line.</summary>
    public class ThemedSplitContainer : SplitContainer
    {
        private DragLine _line;
        private int _grab;
        private int _target = -1;

        /// <summary>The colour of the line while dragging.</summary>
        public Color DragColor = Color.FromArgb(96, 176, 255);

        /// <summary>The splitter was let go at a new place (not raised when a resize moves it).</summary>
        public event EventHandler Dragged;

        public ThemedSplitContainer()
        {
            // Keeps the system's drag away; the mouse is handled below.
            IsSplitterFixed = true;
            Cursor = Cursors.VSplit;
            Panel1.Cursor = Cursors.Default;
            Panel2.Cursor = Cursors.Default;
        }

        public bool Dragging { get { return _target >= 0; } }

        private int Clamp(int distance)
        {
            int most = Width - Panel2MinSize - SplitterWidth;
            return Math.Max(Panel1MinSize, Math.Min(most, distance));
        }

        private void ShowLine()
        {
            if (_line == null || _line.IsDisposed) _line = new DragLine();
            int width = Math.Max(2, SplitterWidth / 2);
            _line.Place(this, DragColor, _target + (SplitterWidth - width) / 2, width);
        }

        private void EndDrag(bool apply)
        {
            if (_target < 0) return;
            int distance = _target;
            _target = -1;
            if (_line != null) _line.Hide();
            if (!apply || distance == SplitterDistance) return;
            SplitterDistance = distance;
            EventHandler handler = Dragged;
            if (handler != null) handler(this, EventArgs.Empty);
        }

        protected override void OnMouseDown(MouseEventArgs e)
        {
            base.OnMouseDown(e);
            if (e.Button != MouseButtons.Left || Panel1Collapsed || Panel2Collapsed || !SplitterRectangle.Contains(e.Location)) return;
            _grab = e.X - SplitterDistance;
            _target = SplitterDistance;
            Capture = true;
            ShowLine();
        }

        protected override void OnMouseMove(MouseEventArgs e)
        {
            base.OnMouseMove(e);
            if (_target < 0) return;
            _target = Clamp(e.X - _grab);
            ShowLine();
        }

        protected override void OnMouseUp(MouseEventArgs e)
        {
            base.OnMouseUp(e);
            if (e.Button == MouseButtons.Left) EndDrag(true);
        }

        protected override void OnMouseCaptureChanged(EventArgs e)
        {
            base.OnMouseCaptureChanged(e);
            if (!Capture) EndDrag(false);
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing && _line != null) { _line.Dispose(); _line = null; }
            base.Dispose(disposing);
        }
    }

    /// <summary>
    /// A bar docked to the right of a left-docked control, dragged to make that control wider or
    /// narrower. The room right of the bar never gets less than MinExtra.
    /// </summary>
    public class ThemedDivider : Control
    {
        private DragLine _line;
        private int _grab;
        private int _startWidth;
        private int _width = -1;

        public Control Target;
        public int MinSize = 50;
        public int MinExtra = 50;
        public Color LineColor = Color.Gray;
        public Color DragColor = Color.FromArgb(96, 176, 255);

        /// <summary>Raised after the width of the target has changed.</summary>
        public event EventHandler Moved;

        public ThemedDivider()
        {
            SetStyle(ControlStyles.OptimizedDoubleBuffer | ControlStyles.AllPaintingInWmPaint |
                     ControlStyles.UserPaint | ControlStyles.ResizeRedraw, true);
            Dock = DockStyle.Left;
            Cursor = Cursors.VSplit;
            TabStop = false;
        }

        /// <summary>The width of the control being resized, kept within the limits.</summary>
        public int SplitPosition
        {
            get { return Target == null ? 0 : Target.Width; }
            set
            {
                if (Target == null) return;
                int width = Clamp(value);
                if (width == Target.Width) return;
                Target.Width = width;
                Invalidate();
                EventHandler h = Moved;
                if (h != null) h(this, EventArgs.Empty);
            }
        }

        private int Clamp(int width)
        {
            if (Target == null || Parent == null) return width;
            int most = Parent.ClientSize.Width - Parent.Padding.Right - Target.Left - Width - MinExtra;
            return Math.Max(MinSize, Math.Min(most, width));
        }

        private void ShowLine()
        {
            if (_line == null || _line.IsDisposed) _line = new DragLine();
            int line = Math.Max(2, Width / 6);
            _line.Place(this, DragColor, (Width - line) / 2 + (_width - _startWidth), line);
        }

        private void EndDrag(bool apply)
        {
            if (_width < 0) return;
            int width = _width;
            _width = -1;
            if (_line != null) _line.Hide();
            if (apply) SplitPosition = width;
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            using (SolidBrush brush = new SolidBrush(BackColor))
                e.Graphics.FillRectangle(brush, ClientRectangle);
            using (Pen pen = new Pen(LineColor))
                e.Graphics.DrawLine(pen, Width / 2, 0, Width / 2, Height);
        }

        protected override void OnMouseDown(MouseEventArgs e)
        {
            base.OnMouseDown(e);
            if (e.Button != MouseButtons.Left || Target == null) return;
            // Screen positions: the bar itself stays put while it is dragged.
            _grab = Control.MousePosition.X;
            _startWidth = Target.Width;
            _width = _startWidth;
            Capture = true;
            ShowLine();
        }

        protected override void OnMouseMove(MouseEventArgs e)
        {
            base.OnMouseMove(e);
            if (_width < 0) return;
            _width = Clamp(_startWidth + Control.MousePosition.X - _grab);
            ShowLine();
        }

        protected override void OnMouseUp(MouseEventArgs e)
        {
            base.OnMouseUp(e);
            if (e.Button == MouseButtons.Left) EndDrag(true);
        }

        protected override void OnMouseCaptureChanged(EventArgs e)
        {
            base.OnMouseCaptureChanged(e);
            if (!Capture) EndDrag(false);
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing && _line != null) { _line.Dispose(); _line = null; }
            base.Dispose(disposing);
        }
    }
}
