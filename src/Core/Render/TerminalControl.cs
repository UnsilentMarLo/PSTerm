// PSTerm - TerminalControl.cs
// The WinForms control that draws the terminal grid and collects input.
//
// Design notes:
//  * Painting is coalesced. The backend feeds the emulator from a reader thread
//    and only sets a flag; a timer on the UI thread repaints at most once per
//    frame. Without this, "cat bigfile" would queue one repaint per read.
//  * Rendering batches runs of cells that share attributes into single GDI text
//    calls, so a full 200x60 screen is a few hundred draws rather than 12000.
//  * All access to the emulator's screen is under SyncRoot, because the reader
//    thread writes to it while the UI thread paints.
//
// C# 5 only - see Cell.cs for why.

using System;
using System.Collections.Generic;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Imaging;
using System.Drawing.Text;
using System.Runtime.InteropServices;
using System.Text;
using System.Windows.Forms;

// See Palette.cs: PSTerm.Vt.Color would collide with System.Drawing.Color, so
// the terminal types are aliased in individually instead of importing the
// namespace. `Color` in this file always means System.Drawing.Color.
using Cell = PSTerm.Vt.Cell;
using CellFlags = PSTerm.Vt.CellFlags;
using Line = PSTerm.Vt.Line;
using ScreenBuffer = PSTerm.Vt.ScreenBuffer;
using ScrollbackSearch = PSTerm.Vt.ScrollbackSearch;
using TextMatch = PSTerm.Vt.TextMatch;
using CommandEntry = PSTerm.Vt.CommandEntry;
using TerminalEmulator = PSTerm.Vt.TerminalEmulator;
using KeyEncoder = PSTerm.Vt.KeyEncoder;
using KeyEncoderSettings = PSTerm.Vt.KeyEncoderSettings;
using TermKey = PSTerm.Vt.TermKey;
using TermModifiers = PSTerm.Vt.TermModifiers;
using MouseMode = PSTerm.Vt.MouseMode;

namespace PSTerm.Render
{
    /// <summary>Raised when the visible grid size changes, so the backend can tell the host.</summary>
    /// <summary>What a right click in the terminal does.</summary>
    public enum RightClickAction
    {
        /// <summary>Copy the selection, or paste when nothing is selected (Windows Terminal).</summary>
        CopyOrPaste,
        /// <summary>Copy the selection and type it in straight away; paste when nothing is selected.</summary>
        CopyAndPaste,
        /// <summary>Always paste (PuTTY).</summary>
        Paste,
        /// <summary>Show a menu.</summary>
        Menu
    }

    public class TerminalResizeEventArgs : EventArgs
    {
        public int Cols;
        public int Rows;
        public TerminalResizeEventArgs(int cols, int rows) { Cols = cols; Rows = rows; }
    }

    public sealed class TerminalLinkEventArgs : EventArgs
    {
        public TerminalLinkEventArgs(string url, string shown) { Url = url; Shown = shown; }
        public string Url { get; private set; }
        /// <summary>The text that was clicked.</summary>
        public string Shown { get; private set; }
    }

    public class TerminalInputEventArgs : EventArgs
    {
        public string Text;
        /// <summary>The text came from a paste, not from keys.</summary>
        public bool IsPaste;
        /// <summary>The text is the terminal answering the device (a report), not the operator.</summary>
        public bool IsReply;
        public TerminalInputEventArgs(string text) { Text = text; }
    }

    /// <summary>Raised before multi-line text is pasted into a terminal that has not
    /// asked for bracketed paste, so the operator can cancel it.</summary>
    public class TerminalPasteEventArgs : EventArgs
    {
        public readonly string Text;
        public readonly int LineCount;
        /// <summary>The far end asked for bracketed paste, which normally holds the text until Enter.</summary>
        public readonly bool Bracketed;
        public bool Cancel;
        public TerminalPasteEventArgs(string text, int lineCount, bool bracketed) { Text = text; LineCount = lineCount; Bracketed = bracketed; }
    }

    /// <summary>GDI entry points used by the batched text path.</summary>
    internal static class Gdi
    {
        internal const int TRANSPARENT = 1;

        [DllImport("gdi32.dll")]
        internal static extern int SetBkMode(IntPtr hdc, int mode);

        [DllImport("gdi32.dll")]
        internal static extern int SetTextColor(IntPtr hdc, int colorRef);

        [DllImport("gdi32.dll")]
        internal static extern IntPtr SelectObject(IntPtr hdc, IntPtr obj);

        [DllImport("gdi32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool DeleteObject(IntPtr obj);

        /// <summary>
        /// dx gives the distance from each character to the next, so every glyph lands
        /// exactly on its cell whatever the font's own advance is.
        /// </summary>
        [DllImport("gdi32.dll", CharSet = CharSet.Unicode)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool ExtTextOut(IntPtr hdc, int x, int y, uint options,
                                               IntPtr rect, string text, uint count, int[] dx);

        [StructLayout(LayoutKind.Sequential)]
        internal struct SIZE { public int cx; public int cy; }

        [StructLayout(LayoutKind.Sequential)]
        internal struct BITMAPINFOHEADER
        {
            public int biSize; public int biWidth; public int biHeight; public short biPlanes; public short biBitCount;
            public int biCompression; public int biSizeImage; public int biXPelsPerMeter; public int biYPelsPerMeter;
            public int biClrUsed; public int biClrImportant;
        }

        [DllImport("gdi32.dll")]
        internal static extern IntPtr CreateCompatibleDC(IntPtr hdc);

        [DllImport("gdi32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool DeleteDC(IntPtr hdc);

        [DllImport("gdi32.dll")]
        internal static extern IntPtr CreateDIBSection(IntPtr hdc, ref BITMAPINFOHEADER bmi, uint usage, out IntPtr bits, IntPtr section, uint offset);

        [DllImport("gdi32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool BitBlt(IntPtr dest, int x, int y, int w, int h, IntPtr src, int sx, int sy, uint rop);

        [DllImport("gdi32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool GdiFlush();

        internal const uint SRCCOPY = 0x00CC0020;

        [DllImport("gdi32.dll", CharSet = CharSet.Unicode)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool GetTextExtentPoint32(IntPtr hdc, string text, int length, out SIZE size);

        /// <summary>GDI wants colours as 0x00BBGGRR, the reverse of ARGB.</summary>
        internal static int ToColorRef(Color c)
        {
            return c.R | (c.G << 8) | (c.B << 16);
        }
    }

    public sealed class TerminalControl : Control, PSTerm.ITerminalSink
    {
        // ---- model ---------------------------------------------------------
        private TerminalEmulator _term;
        private readonly object _sync = new object();
        private TerminalPalette _palette = new TerminalPalette();
        private KeyEncoder _keys = new KeyEncoder(new KeyEncoderSettings());

        // ---- metrics --------------------------------------------------------
        private Font _font;
        private Font _boldFont;
        private Font _italicFont;
        private Font _boldItalicFont;
        private int _cellWidth = 8;
        private int _cellHeight = 16;
        private int _baselineOffset;
        private bool _metricsValid;

        /// <summary>One run of text, queued during the paint and drawn in a batch.</summary>
        private struct TextRun
        {
            public int X;
            public int Y;
            public string Text;
            public int[] Dx;
            public Font Font;
            public Color Colour;
        }

        // Text is collected while the rest of the frame is drawn, then written in
        // one pass. Every TextRenderer.DrawText call checks an HDC out of the
        // Graphics and back again, and a screen with frequent colour changes
        // produces hundreds of runs: that handover, not the drawing, was the
        // bulk of the frame time.
        private readonly List<TextRun> _pendingText = new List<TextRun>(512);
        private readonly Dictionary<Font, IntPtr> _hFontCache = new Dictionary<Font, IntPtr>();

        // ---- painting -------------------------------------------------------
        // Brushes and pens are cached by colour. A full repaint draws a run per
        // change of attribute - on a busy screen well over a thousand - and
        // allocating a GDI object for each was the bulk of the frame time.
        private readonly Dictionary<int, SolidBrush> _brushCache = new Dictionary<int, SolidBrush>();
        private readonly Dictionary<int, Pen> _penCache = new Dictionary<int, Pen>();

        private readonly Timer _renderTimer;
        private volatile bool _needsPaint;
        // The back buffer is a DIB section: GDI+ draws shapes into it through _backBuffer, and text
        // is drawn with GDI straight into the same memory through _backDc. A GDI+ bitmap would
        // have to be copied in and out of a device context for every frame of text (about 70 ms
        // for a large window), which is what made typing lag.
        private Bitmap _backBuffer;
        private IntPtr _backDib = IntPtr.Zero;
        private IntPtr _backDc = IntPtr.Zero;
        private IntPtr _backOld = IntPtr.Zero;
        private int _backWidth, _backHeight;
        private bool _backBufferValid;

        // ---- viewport / scrollback -------------------------------------------
        private int _scrollOffset;           // lines scrolled back from the live bottom
        private ThinScrollBar _scrollBar;
        private bool _updatingScrollBar;

        // ---- selection ------------------------------------------------------
        private bool _selecting;
        private bool _hasSelection;
        private bool _rectangularSelection;
        // How the selection grows while the button is held: 0 by character, 1 by word (after a double click),
        // 2 by line (after a triple click). The range the click picked stays selected whichever way the pointer goes.
        private int _selMode;
        private long _modeStartKey, _modeEndKey;
        private int _modeStartCol, _modeEndCol;
        private int _lastDoubleTick;
        private Point _lastDoublePoint;
        // The selection's rows are "keys": a buffer row plus the number of lines the buffer has dropped from the
        // top so far. A row's key stays the same while the buffer scrolls and evicts old lines (a plain row
        // index would move by one for every line that scrolls off, and the selection with it).
        private long _selAnchorKey; private int _selAnchorCol;
        private long _selEndKey; private int _selEndCol;

        // ---- cursor ---------------------------------------------------------
        private bool _cursorOn = true;
        private int _paintedCursorRow = -1;
        // The rows the last paint drew into the back buffer (-1 when none): a paint can draw more than
        // the window asked it to show, and those rows then have to be asked for again.
        private int _renderedFirst = -1;
        private int _renderedLast = -1;
        private bool _renderedPartial;
        private bool _askedAgain;
        private readonly Timer _blinkTimer;
        private bool _hostFocused;

        public event EventHandler<TerminalInputEventArgs> Input;
        public event EventHandler<TerminalResizeEventArgs> TerminalResized;
        public event EventHandler<EventArgs> BellRang;
        public event EventHandler<TerminalInputEventArgs> TitleChanged;
        public event EventHandler<TerminalPasteEventArgs> PasteRequested;

        public TerminalControl()
        {
            SetStyle(ControlStyles.AllPaintingInWmPaint |
                     ControlStyles.UserPaint |
                     ControlStyles.Opaque |
                     ControlStyles.ResizeRedraw |
                     ControlStyles.Selectable, true);
            // Our own back buffer is used, so the framework's is redundant.
            SetStyle(ControlStyles.OptimizedDoubleBuffer, false);

            TabStop = true;
            BackColor = _palette.Background;

            // Order matters. SetFont measures text, measuring can realise the
            // window handle, and OnHandleCreated calls straight back into
            // RecalculateGrid - so the emulator and the scroll bar have to exist
            // before the first call that might create a handle.
            _term = new TerminalEmulator(80, 24, 5000);
            HookEmulator(_term);

            // A slim owner-drawn bar rather than VScrollBar, which is a system
            // control that ignores BackColor and stays light beside a dark grid.
            _scrollBar = new ThinScrollBar();
            _scrollBar.Dock = DockStyle.Right;
            _scrollBar.Visible = false;
            _scrollBar.ValueChanged += OnScrollBarChanged;
            Controls.Add(_scrollBar);

            SetFont(new Font("Consolas", 10.5f, FontStyle.Regular, GraphicsUnit.Point));

            _renderTimer = new Timer();
            _renderTimer.Interval = 16;          // ~60 fps ceiling
            _renderTimer.Tick += OnRenderTick;
            _renderTimer.Start();

            _blinkTimer = new Timer();
            _blinkTimer.Interval = 530;
            _blinkTimer.Tick += OnBlinkTick;
            _blinkTimer.Start();
        }

        // =====================================================================
        // Public surface
        // =====================================================================

        private SolidBrush GetBrush(Color colour)
        {
            int key = colour.ToArgb();
            SolidBrush brush;
            if (_brushCache.TryGetValue(key, out brush)) return brush;

            // The palette is bounded, but a device emitting truecolor is not, so
            // the cache is dropped rather than allowed to grow without limit.
            if (_brushCache.Count > 512) { DisposeCaches(); }

            brush = new SolidBrush(colour);
            _brushCache[key] = brush;
            return brush;
        }

        private Pen GetPen(Color colour)
        {
            int key = colour.ToArgb();
            Pen pen;
            if (_penCache.TryGetValue(key, out pen)) return pen;

            if (_penCache.Count > 512)
            {
                foreach (Pen p in _penCache.Values) p.Dispose();
                _penCache.Clear();
            }

            pen = new Pen(colour);
            _penCache[key] = pen;
            return pen;
        }

        private void DisposeCaches()
        {
            foreach (SolidBrush b in _brushCache.Values) b.Dispose();
            _brushCache.Clear();
            foreach (Pen p in _penCache.Values) p.Dispose();
            _penCache.Clear();
            DisposeFontHandles();
        }

        private void DisposeFontHandles()
        {
            foreach (IntPtr h in _hFontCache.Values)
            {
                if (h != IntPtr.Zero) Gdi.DeleteObject(h);
            }
            _hFontCache.Clear();
        }

        private IntPtr GetFontHandle(Font font)
        {
            IntPtr handle;
            if (_hFontCache.TryGetValue(font, out handle)) return handle;
            handle = font.ToHfont();
            _hFontCache[font] = handle;
            return handle;
        }

        /// <summary>
        /// Write every queued run through a single device context.
        /// </summary>
        private void FlushText(Graphics g)
        {
            if (_pendingText.Count == 0) return;
            if (_backDc == IntPtr.Zero) { _pendingText.Clear(); return; }

            // Shapes drawn through GDI+ must have landed before GDI writes into the same memory.
            g.Flush(System.Drawing.Drawing2D.FlushIntention.Sync);

            IntPtr hdc = _backDc;
            Gdi.SetBkMode(hdc, Gdi.TRANSPARENT);

            Font currentFont = null;
            int currentColour = -1;
            IntPtr previousFont = IntPtr.Zero;
            bool first = true;

            for (int i = 0; i < _pendingText.Count; i++)
            {
                TextRun run = _pendingText[i];

                if (!ReferenceEquals(run.Font, currentFont))
                {
                    IntPtr selected = Gdi.SelectObject(hdc, GetFontHandle(run.Font));
                    if (first) { previousFont = selected; first = false; }
                    currentFont = run.Font;
                }

                int colour = Gdi.ToColorRef(run.Colour);
                if (colour != currentColour)
                {
                    Gdi.SetTextColor(hdc, colour);
                    currentColour = colour;
                }

                Gdi.ExtTextOut(hdc, run.X, run.Y, 0, IntPtr.Zero,
                               run.Text, (uint)run.Text.Length, run.Dx);
            }

            if (previousFont != IntPtr.Zero) Gdi.SelectObject(hdc, previousFont);
            Gdi.GdiFlush();
            _pendingText.Clear();
        }
        public TerminalEmulator Terminal { get { return _term; } }

        protected override AccessibleObject CreateAccessibilityInstance() { return new TerminalAccessible(this); }

        /// <summary>
        /// True while the line at the cursor asks for a password, a PIN or the like. The accessible
        /// object then says it is protected, so that a screen reader does not speak what is typed.
        /// </summary>
        public bool AtPasswordPrompt()
        {
            lock (_sync)
            {
                ScreenBuffer screen = _term.Screen;
                int row = screen.HistoryCount + _term.CursorY;
                return row < screen.TotalLines && PSTerm.Io.SessionLogger.IsPasswordPrompt(WholeLine(screen, row));
            }
        }

        // The row and the rows it wrapped from. Call with the lock held.
        private static string WholeLine(ScreenBuffer screen, int row)
        {
            string text = screen.GetLineText(row);
            for (int above = row - 1; above >= 0 && above >= row - 8 && screen.GetAbsolute(above).Wrapped; above--)
                text = screen.GetLineText(above) + text;
            return text.TrimEnd();
        }

        // ---- new output for screen readers ----------------------------------------------
        // Off by default. While off there is no timer and nothing is looked at.

        private Timer _announceTimer;
        private long _announceFrom;          // first line (buffer row + lines dropped) not announced yet
        private string _announcedLine = "";  // what the cursor line said when it was last announced
        private long _announcedBytes;
        private int _typedTick = unchecked(Environment.TickCount - 60000);

        /// <summary>
        /// Tell screen readers about new output (a UI Automation notification, at most once a second,
        /// while this terminal has the keyboard). Password prompts are never announced.
        /// </summary>
        public bool AnnounceOutput
        {
            get { return _announceTimer != null; }
            set
            {
                if (value == (_announceTimer != null)) return;
                if (value)
                {
                    SkipAnnouncement();
                    _announceTimer = new Timer();
                    _announceTimer.Interval = 1000;
                    _announceTimer.Tick += OnAnnounceTick;
                    _announceTimer.Start();
                }
                else
                {
                    _announceTimer.Stop();
                    _announceTimer.Dispose();
                    _announceTimer = null;
                }
            }
        }

        private void OnAnnounceTick(object sender, EventArgs e)
        {
            if (BytesFed == _announcedBytes) return;
            // Output nobody is looking at is not read out later.
            if (!Focused || !IsHandleCreated) { SkipAnnouncement(); return; }
            string text = TakeNewOutput();
            if (text.Length > 0) UiaNotification.Raise(Handle, text);
        }

        private void SkipAnnouncement()
        {
            _announcedBytes = BytesFed;
            lock (_sync)
            {
                ScreenBuffer screen = _term.Screen;
                _announceFrom = screen.ScrolledLines + _term.CursorY;
                _announcedLine = WholeLine(screen, screen.HistoryCount + _term.CursorY);
            }
        }

        /// <summary>
        /// The output that arrived since the last call, as it is to be announced: whole lines, and the
        /// line at the cursor once nothing has been typed for a moment (a screen reader speaks typed
        /// keys itself). At most the last twenty lines. Nothing from a full-screen program.
        /// </summary>
        public string TakeNewOutput()
        {
            _announcedBytes = BytesFed;
            lock (_sync)
            {
                if (_term.IsAlternateScreen) return "";
                ScreenBuffer screen = _term.Screen;
                long evicted = screen.ScrolledLines - screen.HistoryCount;
                long cursor = screen.ScrolledLines + _term.CursorY;
                // The screen was cleared or reset: start again from here.
                if (cursor < _announceFrom) { _announceFrom = cursor; _announcedLine = ""; }
                long from = Math.Max(Math.Max(_announceFrom, evicted), cursor - 20);

                List<string> lines = new List<string>();
                for (long key = from; key < cursor; key++)
                {
                    int row = (int)(key - evicted);
                    if (row >= screen.TotalLines) break;
                    if (screen.GetAbsolute(row).Wrapped) continue;   // read with the row it goes on in
                    string line = WholeLine(screen, row);
                    if (line.Length == 0 || PSTerm.Io.SessionLogger.IsPasswordPrompt(line)) continue;
                    // A prompt already read out is not read again because Return was pressed on it.
                    if (key == _announceFrom && line == _announcedLine) continue;
                    lines.Add(line);
                }

                string last = WholeLine(screen, screen.HistoryCount + _term.CursorY);
                bool typing = unchecked(Environment.TickCount - _typedTick) < 1500;
                if (!typing)
                {
                    // A prompt like the one before is new when it is on a new line.
                    if ((cursor != _announceFrom || last != _announcedLine) && last.Length > 0 && !PSTerm.Io.SessionLogger.IsPasswordPrompt(last)) lines.Add(last);
                    _announcedLine = last;
                }
                else if (cursor != _announceFrom) _announcedLine = "";
                _announceFrom = cursor;

                string text = string.Join("\n", lines.ToArray());
                return text.Length > 1500 ? text.Substring(text.Length - 1500) : text;
            }
        }

        /// <summary>Lock this around any access to the emulator from another thread.</summary>
        public object SyncRoot { get { return _sync; } }

        public TerminalPalette Palette
        {
            get { return _palette; }
            set
            {
                if (value == null) return;
                _palette = value;
                TellColours();
                BackColor = _palette.Background;
                if (_scrollBar != null) _scrollBar.ApplyTheme(BuildScrollBarTheme());
                DisposeCaches();
                InvalidateAll();
            }
        }

        /// <summary>
        /// The key-to-bytes map. Named KeyMap rather than Keys because a member
        /// called Keys would shadow System.Windows.Forms.Keys throughout the class.
        /// </summary>
        public KeyEncoder KeyMap
        {
            get { return _keys; }
            set { if (value != null) _keys = value; }
        }

        public int Cols { get { return _term.Cols; } }
        public int Rows { get { return _term.Rows; } }

        /// <summary>
        /// Colours for the scroll bar, derived from the terminal palette so it
        /// belongs to the session rather than to the application chrome.
        /// </summary>
        private ControlTheme BuildScrollBarTheme()
        {
            ControlTheme t = new ControlTheme();
            t.Background = _palette.Background;
            bool dark = TerminalPalette.Luminance(_palette.Background) < 0.5;
            t.Border = TerminalPalette.Blend(_palette.Foreground, _palette.Background, dark ? 0.30 : 0.35);
            t.BorderStrong = TerminalPalette.Blend(_palette.Foreground, _palette.Background, dark ? 0.55 : 0.60);
            t.IsDark = dark;
            return t;
        }

        /// <summary>Number of scrollback lines currently scrolled into view.</summary>
        public int ScrollOffset { get { return _scrollOffset; } }

        public bool HasSelection { get { return _hasSelection; } }

        /// <summary>Feed decoded characters from the transport. Safe to call from any thread.</summary>
        private long _bytesFed;

        /// <summary>How much text has been fed in so far. A tab in the background is "active" when this has moved.</summary>
        public long BytesFed { get { return System.Threading.Interlocked.Read(ref _bytesFed); } }

        public void Feed(char[] buffer, int offset, int count)
        {
            System.Threading.Interlocked.Add(ref _bytesFed, count);
            lock (_sync)
            {
                long before = _term.Primary.ScrolledLines;
                _term.Write(buffer, offset, count);
                HoldViewport(before);
            }
            _searchStale = true;
            _needsPaint = true;
        }

        public void Feed(string text)
        {
            System.Threading.Interlocked.Add(ref _bytesFed, text.Length);
            lock (_sync)
            {
                long before = _term.Primary.ScrolledLines;
                _term.Write(text);
                HoldViewport(before);
            }
            _searchStale = true;
            _needsPaint = true;
        }

        /// <summary>
        /// Keep a scrolled-back view on the same text while output arrives. Snapping
        /// to the bottom on every chunk made scrollback unusable on a device that logs
        /// asynchronously (a switch reporting link changes), because the view was
        /// thrown back the moment anything was printed. Typing still returns to the
        /// bottom. Call with the lock held.
        /// </summary>
        private void HoldViewport(long scrolledBefore)
        {
            if (_scrollOffset == 0) return;

            if (_term.IsAlternateScreen)
            {
                _scrollOffset = 0;
                return;
            }

            long moved = _term.Primary.ScrolledLines - scrolledBefore;
            long next = _scrollOffset + moved;
            long history = _term.Primary.HistoryCount;
            if (next > history) next = history;
            _scrollOffset = (int)next;
        }

        public void SetFont(Font font)
        {
            if (font == null) return;

            if (!_zooming) _baseSize = font.Size;
            DisposeFonts();
            _font = font;
            _metricsValid = false;
            _boldFont = new Font(font, FontStyle.Bold);
            _italicFont = new Font(font, FontStyle.Italic);
            _boldItalicFont = new Font(font, FontStyle.Bold | FontStyle.Italic);

            MeasureCell();
            RecalculateGrid();
            InvalidateAll();
        }

        // ---- zoom (Ctrl + mouse wheel, Ctrl+0) ---------------------------------------------------------
        // Per tab and not saved: the connection's own size comes back with Ctrl+0. Making a new font and
        // measuring the grid is not cheap on a high-DPI display, so a burst of wheel clicks is one change.

        public const float MinFontSize = 6f;
        public const float MaxFontSize = 40f;

        public static float ClampFontSize(float size)
        {
            if (size < MinFontSize) return MinFontSize;
            if (size > MaxFontSize) return MaxFontSize;
            return size;
        }

        private float _baseSize;          // the size SetFont was last given from outside: what Ctrl+0 returns to
        private float _wantedSize;        // the size waiting for the timer
        private bool _zooming;
        private System.Windows.Forms.Timer _zoomTimer;

        public float FontSize { get { return _font == null ? 0f : _font.Size; } }

        /// <summary>Make the text larger or smaller by points (applied a moment later, once per burst).</summary>
        public void ZoomFont(float points)
        {
            if (_font == null) return;
            if (_wantedSize <= 0f) _wantedSize = _font.Size;
            _wantedSize = ClampFontSize(_wantedSize + points);
            StartZoomTimer();
        }

        /// <summary>Back to the size the connection was opened with.</summary>
        public void ResetZoom()
        {
            if (_font == null || _baseSize <= 0f) return;
            _wantedSize = _baseSize;
            StartZoomTimer();
        }

        private void StartZoomTimer()
        {
            if (_zoomTimer == null)
            {
                _zoomTimer = new System.Windows.Forms.Timer();
                _zoomTimer.Interval = 120;
                _zoomTimer.Tick += delegate { _zoomTimer.Stop(); ApplyZoom(); };
            }
            _zoomTimer.Stop();
            _zoomTimer.Start();
        }

        /// <summary>Apply a pending zoom now (the timer does this; tests call it instead of waiting).</summary>
        public void ApplyZoom()
        {
            float size = _wantedSize;
            _wantedSize = 0f;
            if (_font == null || size <= 0f || Math.Abs(size - _font.Size) < 0.01f) return;
            Font bigger = new Font(_font.FontFamily, size, _font.Style, _font.Unit);
            _zooming = true;
            try { SetFont(bigger); }
            finally { _zooming = false; }
        }

        public Font TerminalFont { get { return _font; } }
        public int CellWidth { get { return _cellWidth; } }
        public int CellHeight { get { return _cellHeight; } }

        /// <summary>Reset the terminal and clear the scrollback.</summary>
        public void ResetTerminal()
        {
            lock (_sync)
            {
                _term.HardReset();
                _term.Primary.ClearHistory();
                _scrollOffset = 0;
            }
            ClearSelection();
            InvalidateAll();
        }

        public void ClearScrollback()
        {
            lock (_sync)
            {
                _term.Primary.ClearHistory();
                _scrollOffset = 0;
            }
            InvalidateAll();
        }

        // =====================================================================
        // Emulator wiring
        // =====================================================================

        private void HookEmulator(TerminalEmulator term)
        {
            term.Respond += OnTerminalRespond;
            term.Bell += OnTerminalBell;
            TellColours();
            term.TitleChanged += OnTerminalTitle;
        }

        // A program that asks for the colours decides by them whether to draw for a dark or a light screen.
        private void TellColours()
        {
            if (_term == null || _palette == null) return;
            _term.ForegroundRgb = _palette.Foreground.ToArgb() & 0xFFFFFF;
            _term.BackgroundRgb = _palette.Background.ToArgb() & 0xFFFFFF;
        }

        private void OnTerminalRespond(string s)
        {
            RaiseInput(s, false, true);
        }

        private void OnTerminalBell()
        {
            EventHandler<EventArgs> h = BellRang;
            if (h != null) BeginInvokeSafe(new MethodInvoker(delegate { h(this, EventArgs.Empty); }));
        }

        private void OnTerminalTitle(string title)
        {
            EventHandler<TerminalInputEventArgs> h = TitleChanged;
            if (h != null)
                BeginInvokeSafe(new MethodInvoker(delegate { h(this, new TerminalInputEventArgs(title)); }));
        }

        private void BeginInvokeSafe(Delegate d)
        {
            try
            {
                if (IsHandleCreated && !IsDisposed) BeginInvoke(d);
            }
            catch (ObjectDisposedException) { }
            catch (InvalidOperationException) { }
        }

        /// <summary>Input the terminal makes up itself (mouse and focus reports): not typing.</summary>
        private void RaiseReport(string text)
        {
            RaiseInput(text, false, true);
        }

        private void RaiseInput(string text)
        {
            RaiseInput(text, false, false);
        }

        private void RaiseInput(string text, bool isPaste, bool isReply)
        {
            if (string.IsNullOrEmpty(text)) return;
            if (!isReply) _typedTick = Environment.TickCount;
            // Printable text and the arrow keys put something on a command line; Enter and Ctrl keys do not.
            if (!isReply && !InvokeRequired && (text[0] >= ' ' || text[0] == '\x1b')) NotePrompt();
            EventHandler<TerminalInputEventArgs> h = Input;
            if (h == null) return;

            // Keystrokes arrive on the UI thread and are sent straight through.
            // Terminal replies (device attributes, cursor position reports) do not:
            // they are produced inside Feed(), on the transport's reader thread.
            // Handlers may be PowerShell script blocks, which cannot run on a
            // thread with no runspace - the session would hang rather than answer.
            if (InvokeRequired)
            {
                BeginInvokeSafe(new MethodInvoker(delegate
                {
                    EventHandler<TerminalInputEventArgs> inner = Input;
                    if (inner == null) return;
                    TerminalInputEventArgs queued = new TerminalInputEventArgs(text);
                    queued.IsPaste = isPaste; queued.IsReply = isReply;
                    inner(this, queued);
                }));
                return;
            }

            TerminalInputEventArgs args = new TerminalInputEventArgs(text);
            args.IsPaste = isPaste; args.IsReply = isReply;
            h(this, args);
        }

        // =====================================================================
        // Metrics and layout
        // =====================================================================

        /// <summary>
        /// Work out the cell size from the font.
        ///
        /// This has to be measured against the same device context the text is
        /// later drawn into. A run of cells is drawn as a single string and relies
        /// on the font's own advance carrying each glyph to the next cell, so if
        /// the measured width and the drawn advance disagree the columns drift:
        /// measuring without a Graphics picks up the system DPI rather than the
        /// control's, which on a scaled display gave a cell twice as wide as the
        /// glyphs and put the cursor in the wrong column.
        ///
        /// The control has no handle during construction, so measurement is
        /// deferred and redone at first paint.
        /// </summary>
        private void MeasureCell()
        {
            if (_font == null) return;

            TextFormatFlags flags = TextFormatFlags.NoPadding | TextFormatFlags.NoPrefix;
            Size proposed = new Size(short.MaxValue, short.MaxValue);
            Size size;

            if (IsHandleCreated)
            {
                using (Graphics g = CreateGraphics())
                {
                    size = TextRenderer.MeasureText(g, "W", _font, proposed, flags);
                    _cellHeight = Math.Max(1, (int)Math.Ceiling(_font.GetHeight(g)));
                }
                _metricsValid = true;
            }
            else
            {
                // Provisional only; corrected once there is a real device context.
                size = TextRenderer.MeasureText("W", _font, proposed, flags);
                _cellHeight = Math.Max(1, _font.Height);
                _metricsValid = false;
            }

            _cellWidth = Math.Max(1, size.Width);

            // The text is drawn with a GDI font made by Font.ToHfont(), and GDI rounds the
            // height of that font its own way, which can differ by a pixel from the font
            // TextRenderer measured with. A cell one pixel too wide or narrow puts the
            // cursor further from the text with every character on the line. Measure
            // with the handle that is used for drawing.
            if (IsHandleCreated)
            {
                try
                {
                    using (Graphics g2 = CreateGraphics())
                    {
                        IntPtr hdc = g2.GetHdc();
                        try
                        {
                            IntPtr old = Gdi.SelectObject(hdc, GetFontHandle(_font));
                            Gdi.SIZE ext;
                            if (Gdi.GetTextExtentPoint32(hdc, "WWWWWWWWWWWWWWWW", 16, out ext) && ext.cx > 0)
                                _cellWidth = Math.Max(1, (int)Math.Round(ext.cx / 16.0));
                            Gdi.SelectObject(hdc, old);
                        }
                        finally { g2.ReleaseHdc(hdc); }
                    }
                }
                catch (Exception) { }
            }
            _baselineOffset = 0;
        }

        private void RecalculateGrid()
        {
            if (_term == null || _cellWidth <= 0 || _cellHeight <= 0) return;

            // Before first layout, and while minimised, the client area is empty. A
            // 1x1 grid is no use to anyone and resizing to it pushed the screen into
            // the scrollback, which left a new session's first prompt at the bottom
            // of the window under a page of blank history.
            if (ClientSize.Width <= 0 || ClientSize.Height <= 0) return;

            // The bar's width is always reserved, shown or not. Reserving it only
            // while visible changed the column count the moment the first line
            // scrolled off, and shrinking the grid truncates every line on screen.
            int usableWidth = ClientSize.Width - (_scrollBar != null ? _scrollBar.Width : 0);
            int cols = _fixedColumns > 0 ? _fixedColumns : Math.Max(1, usableWidth / _cellWidth);
            int rows = Math.Max(1, ClientSize.Height / _cellHeight);
            ClampHorizontalOffset(cols, usableWidth);

            bool changed;
            lock (_sync)
            {
                changed = (cols != _term.Cols || rows != _term.Rows);
                if (changed) { _term.Resize(cols, rows); _hasSelection = false; _searchStale = true; }   // resizing moves lines in and out of the history
            }

            if (changed)
            {
                _backBufferValid = false;
                EventHandler<TerminalResizeEventArgs> h = TerminalResized;
                if (h != null) h(this, new TerminalResizeEventArgs(cols, rows));
            }

            UpdateScrollBar();
        }

        // ---- a fixed width -----------------------------------------------------------------
        // With FixedColumns set the device is told that many columns whatever the window's width.
        // A grid wider than the window scrolls sideways: Shift + wheel, the tilt wheel, or by
        // following the cursor as it moves out of view.

        private int _fixedColumns;
        private int _hOffset;                // pixels scrolled to the right
        private int _lastCursorX = -1;

        /// <summary>Columns of the terminal, whatever the width of the window; 0 = as many as fit.</summary>
        public int FixedColumns
        {
            get { return _fixedColumns; }
            set
            {
                // 500 columns is already 8000 pixels and more on a scaled display, all of it in one back buffer.
                int v = Math.Max(0, Math.Min(500, value));
                if (v == _fixedColumns) return;
                _fixedColumns = v;
                _hOffset = 0;
                DisposeBackBuffer();
                RecalculateGrid();
                _backBufferValid = false;
                Invalidate();
            }
        }

        /// <summary>How far the view is scrolled to the right, in pixels.</summary>
        public int HorizontalOffset { get { return _hOffset; } }

        private int UsableWidth { get { return ClientSize.Width - (_scrollBar != null ? _scrollBar.Width : 0); } }

        private void ClampHorizontalOffset(int cols, int usableWidth)
        {
            int most = Math.Max(0, cols * _cellWidth - usableWidth);
            if (_hOffset > most) _hOffset = most;
            if (_hOffset < 0) _hOffset = 0;
        }

        /// <summary>Scroll the view sideways by a number of columns (positive: to the right).</summary>
        public void ScrollColumns(int columns)
        {
            if (_term == null || _cellWidth <= 0) return;
            int before = _hOffset;
            _hOffset += columns * _cellWidth;
            ClampHorizontalOffset(_term.Cols, UsableWidth);
            if (_hOffset != before) Invalidate();
        }

        private void FollowCursorSideways()
        {
            if (_fixedColumns <= 0 || _term == null || _cellWidth <= 0) return;
            int x;
            lock (_sync) { x = _term.CursorX; }
            if (x == _lastCursorX) return;
            _lastCursorX = x;
            int left = x * _cellWidth, width = UsableWidth;
            int before = _hOffset;
            if (left < _hOffset) _hOffset = Math.Max(0, left - width / 4);
            else if (left + _cellWidth > _hOffset + width) _hOffset = left + _cellWidth - width + width / 4;
            ClampHorizontalOffset(_term.Cols, width);
            if (_hOffset != before) _backBufferValid = false;
        }

        protected override void WndProc(ref Message m)
        {
            const int WM_MOUSEHWHEEL = 0x020E;
            if (m.Msg == WM_MOUSEHWHEEL && _fixedColumns > 0)
            {
                int delta = (short)((long)m.WParam >> 16);
                ScrollColumns(delta > 0 ? 4 : -4);
                m.Result = IntPtr.Zero;
                return;
            }
            base.WndProc(ref m);
        }

        protected override void OnResize(EventArgs e)
        {
            base.OnResize(e);
            DisposeBackBuffer();
            RecalculateGrid();
            _needsPaint = true;
        }

        protected override void OnHandleCreated(EventArgs e)
        {
            base.OnHandleCreated(e);
            // 12px is a hairline on a scaled display; follow the control's DPI.
            if (_scrollBar != null)
                _scrollBar.Width = Math.Max(12, (int)Math.Round(12 * DeviceDpi / 96.0));
            MeasureCell();
            RecalculateGrid();
        }

        // =====================================================================
        // Scrollback
        // =====================================================================

        private void UpdateScrollBar()
        {
            if (_scrollBar == null || _term == null) return;

            int history;
            lock (_sync) { history = _term.IsAlternateScreen ? 0 : _term.Primary.HistoryCount; }

            int rows = _term.Rows;
            int offset = _scrollOffset;

            if (_scrollBar.Visible != (history > 0)) _scrollBar.Visible = history > 0;
            if (history <= 0) return;

            // The thumb spans a page, so the track covers history plus one screen
            // and Value runs 0..history, top of the scrollback to the live bottom.
            // A Maximum of just `history` made the last page unreachable: dragging
            // to the end stopped a screenful short of the bottom.
            int maximum = history + rows - 1;
            int value = Math.Max(0, Math.Min(history, history - offset));

            _updatingScrollBar = true;
            try
            {
                if (_scrollBar.LargeChange != rows) _scrollBar.LargeChange = rows;
                if (_scrollBar.Maximum != maximum) _scrollBar.Maximum = maximum;
                _scrollBar.Value = value;
            }
            finally { _updatingScrollBar = false; }
        }

        private void OnScrollBarChanged(object sender, EventArgs e)
        {
            if (_updatingScrollBar) return;
            lock (_sync)
            {
                int history = _term.IsAlternateScreen ? 0 : _term.Primary.HistoryCount;
                _scrollOffset = Math.Max(0, Math.Min(history, history - _scrollBar.Value));
            }
            InvalidateAll();
        }

        public void ScrollLines(int delta)
        {
            // Under the lock: the transport thread moves _scrollOffset as well, and
            // an unlocked read-modify-write here could throw its adjustment away.
            lock (_sync)
            {
                int history = _term.IsAlternateScreen ? 0 : _term.Primary.HistoryCount;
                int next = _scrollOffset + delta;
                if (next < 0) next = 0;
                if (next > history) next = history;
                if (next == _scrollOffset) return;
                _scrollOffset = next;
            }
            UpdateScrollBar();
            InvalidateAll();
        }

        public void ScrollToBottom()
        {
            lock (_sync)
            {
                if (_scrollOffset == 0) return;
                _scrollOffset = 0;
            }
            UpdateScrollBar();
            InvalidateAll();
        }

        protected override void OnMouseWheel(MouseEventArgs e)
        {
            base.OnMouseWheel(e);

            // Ctrl + wheel changes the text size, whatever the program in the terminal has asked for.
            if ((Control.ModifierKeys & System.Windows.Forms.Keys.Control) != 0 && e.Delta != 0)
            {
                ZoomFont(e.Delta > 0 ? 1f : -1f);
                return;
            }

            bool mouseReported;
            lock (_sync) { mouseReported = _term.Mouse != MouseMode.Off; }

            if (mouseReported && !_term.IsAlternateScreen)
            {
                // Applications that ask for mouse events get wheel as buttons 64/65.
                SendWheelAsButtons(e);
                return;
            }
            if (mouseReported && _term.IsAlternateScreen)
            {
                SendWheelAsButtons(e);
                return;
            }

            if (_fixedColumns > 0 && (Control.ModifierKeys & System.Windows.Forms.Keys.Shift) != 0)
            {
                ScrollColumns(e.Delta > 0 ? -8 : 8);
                return;
            }

            int lines = SystemInformation.MouseWheelScrollLines;
            if (lines <= 0) lines = 3;

            // A full-screen program (less, man) has no scrollback; the wheel moves in it with the arrow keys.
            bool arrows, appCursor, appKeypad;
            lock (_sync)
            {
                arrows = _term.IsAlternateScreen && _term.AlternateScroll;
                appCursor = _term.ApplicationCursorKeys;
                appKeypad = _term.ApplicationKeypad;
            }
            if (arrows)
            {
                string one = _keys.Encode(e.Delta > 0 ? TermKey.Up : TermKey.Down, '\0', TermModifiers.None, appCursor, appKeypad);
                if (!string.IsNullOrEmpty(one))
                {
                    StringBuilder all = new StringBuilder();
                    for (int i = 0; i < Math.Min(lines, 20); i++) all.Append(one);
                    RaiseInput(all.ToString());
                }
                return;
            }
            ScrollLines(e.Delta > 0 ? lines : -lines);
        }

        private void SendWheelAsButtons(MouseEventArgs e)
        {
            int button = e.Delta > 0 ? 64 : 65;
            int col, row;
            if (!TryHitTest(e.Location, out col, out row)) return;
            string seq = KeyEncoder.EncodeMouse(_term.Mouse, _term.MouseEncode, button, true,
                                                col, row, CurrentModifiers());
            RaiseInput(seq, false, true);
        }

        // =====================================================================
        // Painting
        // =====================================================================

        private void OnRenderTick(object sender, EventArgs e)
        {
            // Marks of a search belong to text: when the text changes they are looked up again.
            if (_searchStale && _searchRows != null && unchecked(Environment.TickCount - _searchMarked) >= 250) RefreshMarks();
            if (!_needsPaint) return;
            _needsPaint = false;
            // New output adds history, scrolls the view or leaves the alternate
            // screen; none of those pass through the scroll bar, so it is brought
            // up to date here. Without this the bar never appeared on its own.
            UpdateScrollBar();
            FollowCursorSideways();

            // Only the rows that changed need to reach the screen: blitting the whole back
            // buffer for one typed character is what made typing lag on a large window.
            Rectangle dirty = Rectangle.Empty;
            bool whole = !_backBufferValid || _scrollOffset != 0;
            if (!whole)
            {
                int first = int.MaxValue, last = -1;
                lock (_sync)
                {
                    ScreenBuffer screen = _term.Screen;
                    int rows = screen.Rows;
                    for (int r = 0; r < rows; r++)
                    {
                        if (screen.IsDirty(r) || r == _term.CursorY || r == _paintedCursorRow)
                        {
                            if (r < first) first = r;
                            if (r > last) last = r;
                        }
                    }
                }
                if (last >= 0) dirty = new Rectangle(0, first * _cellHeight, ClientSize.Width, (last - first + 1) * _cellHeight);
            }

            if (whole) Invalidate();
            else if (!dirty.IsEmpty) Invalidate(dirty);
        }

        private void OnBlinkTick(object sender, EventArgs e)
        {
            if (!_hostFocused || _term == null) return;
            bool visible;
            lock (_sync) { visible = _term.CursorVisible; }
            if (!visible) return;
            _cursorOn = !_cursorOn;
            InvalidateCursorRow();
        }

        private void InvalidateCursorRow()
        {
            lock (_sync)
            {
                if (_term == null) return;
                _term.Screen.MarkDirty(_term.CursorY);
            }
            _needsPaint = true;
        }

        private void InvalidateAll()
        {
            lock (_sync) { _term.Screen.MarkAllDirty(); }
            _backBufferValid = false;
            _needsPaint = true;
        }

        private void DisposeBackBuffer()
        {
            if (_backBuffer != null)
            {
                _backBuffer.Dispose();
                _backBuffer = null;
            }
            if (_backDc != IntPtr.Zero)
            {
                if (_backOld != IntPtr.Zero) Gdi.SelectObject(_backDc, _backOld);
                Gdi.DeleteDC(_backDc);
                _backDc = IntPtr.Zero; _backOld = IntPtr.Zero;
            }
            if (_backDib != IntPtr.Zero) { Gdi.DeleteObject(_backDib); _backDib = IntPtr.Zero; }
            _backBufferValid = false;
        }

        private void CreateBackBuffer(int width, int height)
        {
            Gdi.BITMAPINFOHEADER bmi = new Gdi.BITMAPINFOHEADER();
            bmi.biSize = Marshal.SizeOf(typeof(Gdi.BITMAPINFOHEADER));
            bmi.biWidth = width;
            bmi.biHeight = -height;          // top-down, like a GDI+ bitmap
            bmi.biPlanes = 1;
            bmi.biBitCount = 32;
            bmi.biCompression = 0;           // BI_RGB

            IntPtr bits;
            _backDc = Gdi.CreateCompatibleDC(IntPtr.Zero);
            _backDib = Gdi.CreateDIBSection(IntPtr.Zero, ref bmi, 0, out bits, IntPtr.Zero, 0);
            if (_backDc == IntPtr.Zero || _backDib == IntPtr.Zero || bits == IntPtr.Zero)
            {
                DisposeBackBuffer();
                throw new InvalidOperationException("Could not create the terminal back buffer.");
            }
            _backOld = Gdi.SelectObject(_backDc, _backDib);
            // 32bppRgb: the alpha byte is ignored, which suits memory GDI also writes into.
            _backBuffer = new Bitmap(width, height, width * 4, PixelFormat.Format32bppRgb, bits);
            _backWidth = width; _backHeight = height;
        }

        protected override void OnPaintBackground(PaintEventArgs e)
        {
            // Everything is covered by OnPaint; painting the background first would
            // just cause flicker.
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            if (_term == null || _font == null) return;

            // The handle exists by now, so any provisional metrics taken during
            // construction can be replaced with correctly scaled ones.
            if (!_metricsValid)
            {
                MeasureCell();
                RecalculateGrid();
                _backBufferValid = false;
            }

            int width = ClientSize.Width;
            int height = ClientSize.Height;
            if (width <= 0 || height <= 0) return;
            // The whole grid is drawn; a part of it is shown when it is wider than the window.
            int bufferWidth = Math.Max(width, _term.Cols * _cellWidth + (width - UsableWidth));
            if (_fixedColumns <= 0) bufferWidth = width;

            if (_backBuffer == null || _backWidth != bufferWidth || _backHeight != height)
            {
                DisposeBackBuffer();
                CreateBackBuffer(bufferWidth, height);
                _backBufferValid = false;
            }

            using (Graphics g = Graphics.FromImage(_backBuffer))
            {
                g.TextRenderingHint = TextRenderingHint.ClearTypeGridFit;
                g.SmoothingMode = SmoothingMode.None;
                g.PixelOffsetMode = PixelOffsetMode.Half;
                RenderScreen(g, !_backBufferValid);
            }
            _backBufferValid = true;

            // Copy only the part of the window that is being repainted.
            Rectangle clip = Rectangle.Intersect(e.ClipRectangle, new Rectangle(0, 0, width, height));
            if (clip.Width > 0 && clip.Height > 0)
            {
                IntPtr dest = e.Graphics.GetHdc();
                try { Gdi.BitBlt(dest, clip.X, clip.Y, clip.Width, clip.Height, _backDc, clip.X + _hOffset, clip.Y, Gdi.SRCCOPY); }
                finally { e.Graphics.ReleaseHdc(dest); }
            }

            // Output can arrive between the moment the changed rows were worked out and this paint. The
            // paint draws those rows too and clears their damage, but only the window part that was asked
            // for is copied out: the rest stayed as it was, an empty-looking stretch of the screen until
            // something (a selection, a resize) forced everything to be copied again. Ask for it now.
            // A full paint was asked for as a whole, so only a paint of changed rows can have drawn more
            // than it was asked for. Only the rows count (a scroll bar always takes a strip out of the
            // clip), and one such request at a time, so this can never turn into a loop.
            bool again = false;
            if (_renderedPartial && _renderedFirst >= 0 && !_askedAgain)
            {
                int top = _renderedFirst * _cellHeight;
                int bottom = Math.Min(height, (_renderedLast + 1) * _cellHeight);
                if (bottom > top && (clip.Height <= 0 || top < clip.Top || bottom > clip.Bottom))
                {
                    Invalidate(new Rectangle(0, top, width, bottom - top));
                    again = true;
                }
            }
            _askedAgain = again;
        }

        private void RenderScreen(Graphics g, bool full)
        {
            int rows, cols;
            bool reversed;

            lock (_sync)
            {
                ScreenBuffer screen = _term.Screen;
                rows = screen.Rows;
                cols = screen.Cols;
                reversed = _term.ReverseVideo;

                int historyCount = _term.IsAlternateScreen ? 0 : _term.Primary.HistoryCount;
                int topAbs = historyCount + 0 - _scrollOffset;
                FindSelectedNeedle();

                if (full)
                    g.FillRectangle(GetBrush(_palette.Background), 0, 0, _backWidth, _backHeight);

                // The row the cursor was last drawn on must be repainted even when
                // the model did not change there, or the block it left behind
                // stays on the back buffer.
                if (_paintedCursorRow >= 0 && _paintedCursorRow != _term.CursorY)
                    screen.MarkDirty(_paintedCursorRow);
                screen.MarkDirty(_term.CursorY);

                _renderedFirst = -1;
                _renderedLast = -1;
                _renderedPartial = !full && _scrollOffset == 0;
                for (int row = 0; row < rows; row++)
                {
                    if (!full && !screen.IsDirty(row) && _scrollOffset == 0) continue;
                    if (_renderedFirst < 0) _renderedFirst = row;
                    _renderedLast = row;

                    int abs = topAbs + row;
                    Line line = (abs >= 0 && abs < screen.TotalLines)
                        ? screen.GetAbsolute(abs)
                        : null;

                    RenderRow(g, row, abs, line, cols, reversed);
                }

                // All queued text is written here, in one device context.
                FlushText(g);

                screen.ClearDamage();

                // The cursor is drawn last so it sits on top of the cell it occupies,
                // and only when the live view is showing.
                if (_scrollOffset == 0 && _term.CursorVisible && (_cursorOn || !_hostFocused))
                {
                    RenderCursor(g, reversed);
                    _paintedCursorRow = _term.CursorY;
                }
                else
                {
                    _paintedCursorRow = -1;
                }
            }
        }

        // ---- keyword highlighting -------------------------------------------------------------------

        private Highlighter _highlighter;
        private int[] _rowMap = new int[0];
        private bool _rowHasHits;
        private char[] _rowChars = new char[0];

        /// <summary>The highlight rules in use (null or empty for none). Painted over the text, never stored in it.</summary>
        // Curly quotes, long dashes, non-breaking and invisible spaces: worth a question even in one line.
        private static readonly System.Text.RegularExpressions.Regex OddCharacters = new System.Text.RegularExpressions.Regex(
            "[\\u2018\\u2019\\u201A\\u201C\\u201D\\u201E\\u2013\\u2014\\u2212\\u00A0\\u202F\\u2007\\u200B-\\u200F\\u2060\\u00AD\\uFEFF\\u202A-\\u202E\\u2066-\\u2069]");

        // =====================================================================
        // Line times, and the other places the selected text is
        // =====================================================================

        private bool _showLineTimes;
        /// <summary>Show when each line arrived, at its right end where the line leaves room.</summary>
        public bool ShowLineTimes
        {
            get { return _showLineTimes; }
            set { if (_showLineTimes == value) return; _showLineTimes = value; InvalidateAll(); }
        }

        private void RenderLineTime(Graphics g, int row, int abs, Line line, int cols)
        {
            if (!_showLineTimes || line.Time == 0 || _term.IsAlternateScreen || cols < 20) return;
            // Said once per second of output, not on every line of a long listing.
            if (row > 0 && abs > 0)
            {
                Line above = _term.Screen.GetAbsolute(abs - 1);
                if (above.Time != 0 && above.Time / TimeSpan.TicksPerSecond == line.Time / TimeSpan.TicksPerSecond) return;
            }
            const int width = 9;      // a blank and HH:mm:ss
            for (int c = cols - width; c < cols; c++)
                if (c < line.Cells.Length && (line.Cells[c].Ch != ' ' || !line.Cells[c].Bg.Equals(Cell.Empty.Bg))) return;
            string time = new DateTime(line.Time).ToString("HH:mm:ss", System.Globalization.CultureInfo.InvariantCulture);
            Color fore = _palette.Foreground, back = _palette.Background;
            Color faint = Color.FromArgb((fore.R + back.R) / 2, (fore.G + back.G) / 2, (fore.B + back.B) / 2);
            TextRun run = new TextRun();
            run.X = (cols - time.Length) * _cellWidth;
            run.Y = row * _cellHeight + _baselineOffset;
            run.Text = time;
            run.Dx = new int[time.Length];
            for (int i = 0; i < time.Length; i++) run.Dx[i] = _cellWidth;
            run.Font = _font;
            run.Colour = faint;
            _pendingText.Add(run);
        }

        // What is selected, when it is something that could be looked for: a word or a few on one line.
        private string _selectedNeedle;
        private int[] _selectedSpots;

        private void FindSelectedNeedle()
        {
            _selectedNeedle = null;
            if (!_hasSelection || _selAnchorKey != _selEndKey) return;
            string text = GetSelectedText();
            if (text == null) return;
            text = text.Trim();
            if (text.Length >= 2 && text.Length <= 100 && text.IndexOf('\n') < 0) _selectedNeedle = text;
        }

        private void MapSelectedNeedle(Line line, int cols)
        {
            _selectedSpots = null;
            if (_selectedNeedle == null) return;
            StringBuilder text = new StringBuilder(cols);
            for (int i = 0; i < cols && i < line.Cells.Length; i++)
            {
                char ch = line.Cells[i].Ch;
                text.Append(ch == '\0' ? ' ' : ch);
            }
            string all = text.ToString();
            int at = all.IndexOf(_selectedNeedle, StringComparison.Ordinal);
            if (at < 0) return;
            _selectedSpots = new int[cols];
            while (at >= 0)
            {
                for (int i = at; i < at + _selectedNeedle.Length && i < cols; i++) _selectedSpots[i] = 1;
                at = all.IndexOf(_selectedNeedle, at + _selectedNeedle.Length, StringComparison.Ordinal);
            }
        }

        // =====================================================================
        // Waiting for text
        // =====================================================================

        /// <summary>Where the cursor is, as a line that stays the same when history is dropped, and its column.</summary>
        public void GetCursorMark(out long line, out int column)
        {
            lock (_sync) { line = _term.Screen.ScrolledLines + _term.CursorY; column = _term.CursorX; }
        }

        /// <summary>
        /// Whether the text has appeared since that mark, in any case of letters. Lines a command was typed
        /// on do not count, so the command that names the text does not answer for the device.
        /// </summary>
        public bool PrintedSince(long line, int column, string text)
        {
            if (string.IsNullOrEmpty(text)) return false;
            lock (_sync)
            {
                if (_term.IsAlternateScreen) return false;
                ScreenBuffer screen = _term.Screen;
                long evicted = screen.ScrolledLines - screen.HistoryCount;
                System.Collections.Generic.HashSet<long> typed = new System.Collections.Generic.HashSet<long>();
                foreach (CommandEntry command in _term.Marks.Find(screen, evicted)) typed.Add(command.Abs);
                int from = (int)Math.Max(0, line - evicted);
                for (int abs = from; abs < screen.TotalLines; abs++)
                {
                    if (typed.Contains(abs)) continue;
                    // A line that wrapped goes on in the next one.
                    StringBuilder whole = new StringBuilder();
                    int first = abs;
                    while (true)
                    {
                        Line part = screen.GetAbsolute(abs);
                        whole.Append(screen.GetLineText(abs));
                        if (!part.Wrapped || abs + 1 >= screen.TotalLines) break;
                        abs++;
                    }
                    string value = whole.ToString();
                    if (first == from && line - evicted >= 0) value = value.Length > column ? value.Substring(column) : "";
                    if (value.IndexOf(text, StringComparison.OrdinalIgnoreCase) >= 0) return true;
                }
            }
            return false;
        }

        public void SetHighlights(System.Collections.Generic.IList<HighlightRule> rules)
        {
            Highlighter h = (rules == null || rules.Count == 0) ? null : new Highlighter(rules);
            if (h != null && h.Count == 0) h = null;
            _highlighter = h;
            _rowHasHits = false;
            InvalidateAll();
        }

        /// <summary>Patterns that could not be used, from the last SetHighlights.</summary>
        public string[] HighlightErrors { get { Highlighter h = _highlighter; return h == null ? new string[0] : h.Errors; } }

        private void MapHighlights(Line line, int cols)
        {
            _rowHasHits = false;
            Highlighter h = _highlighter;
            // A full-screen program (vi, a pager, top) draws its own colours.
            if (h == null || _term.IsAlternateScreen) return;
            if (_rowMap.Length < cols) { _rowMap = new int[cols]; _rowChars = new char[cols]; }
            for (int i = 0; i < cols; i++)
            {
                char ch = line.Cells[i].Ch;
                _rowChars[i] = (ch == '\0' || (line.Cells[i].Flags & CellFlags.WideTrail) != 0) ? ' ' : ch;
            }
            _rowHasHits = h.Map(new string(_rowChars, 0, cols), _rowMap);
        }

        private void RenderRow(Graphics g, int row, int abs, Line line, int cols, bool reversed)
        {
            int y = row * _cellHeight;

            if (line == null)
            {
                g.FillRectangle(GetBrush(_palette.Background), 0, y, _backWidth, _cellHeight);
                return;
            }

            MapHighlights(line, cols);
            MapSearch(abs);
            MapSelectedNeedle(line, cols);

            // Pass 1: backgrounds, merged into runs.
            int c = 0;
            while (c < cols)
            {
                Color fore, back;
                ResolveAt(line, abs, c, reversed, out fore, out back);
                int start = c;
                c++;
                while (c < cols)
                {
                    Color f2, b2;
                    ResolveAt(line, abs, c, reversed, out f2, out b2);
                    if (b2 != back) break;
                    c++;
                }
                g.FillRectangle(GetBrush(back), start * _cellWidth, y, (c - start) * _cellWidth, _cellHeight);
            }

            // Fill any pixels past the last column (window not an exact multiple).
            int gridRight = cols * _cellWidth;
            if (gridRight < _backWidth)
            {
                g.FillRectangle(GetBrush(_palette.Background), gridRight, y, _backWidth - gridRight, _cellHeight);
            }

            // Pass 2: glyph runs sharing font and colour.
            c = 0;
            StringBuilder run = new StringBuilder(cols);
            int[] dxBuf = new int[cols + 1];
            while (c < cols)
            {
                Cell cell = line.Cells[c];
                if ((cell.Flags & CellFlags.WideTrail) != 0) { c++; continue; }

                Color fore, back;
                ResolveAt(line, abs, c, reversed, out fore, out back);

                // Box-drawing and block characters are drawn geometrically rather
                // than as glyphs, so their strokes meet exactly at cell edges. A
                // font's glyphs are built for the em box, not the terminal cell,
                // and leave hairline gaps in every table a device draws.
                if (BoxDrawing.IsBoxDrawing(cell.Ch))
                {
                    Rectangle box = new Rectangle(c * _cellWidth, y, _cellWidth, _cellHeight);
                    if (BoxDrawing.Draw(g, cell.Ch, box, fore)) { c++; continue; }
                }

                Font font = FontFor(cell.Flags);

                int start = c;
                run.Length = 0;
                int nDx = 0;
                run.Append(cell.Ch == '\0' ? ' ' : cell.Ch);
                dxBuf[nDx++] = ((cell.Flags & CellFlags.WideLead) != 0 ? 2 : 1) * _cellWidth;
                CellFlags styleFlags = cell.Flags;
                c++;

                while (c < cols)
                {
                    Cell next = line.Cells[c];
                    if ((next.Flags & CellFlags.WideTrail) != 0) { c++; continue; }
                    if (BoxDrawing.IsBoxDrawing(next.Ch)) break;

                    Color f2, b2;
                    ResolveAt(line, abs, c, reversed, out f2, out b2);
                    if (f2 != fore || FontFor(next.Flags) != font) break;
                    // Underline and strikethrough are drawn per run, so they must match.
                    if ((next.Flags & (CellFlags.Underline | CellFlags.DoubleUnderline | CellFlags.Strikethrough)) !=
                        (styleFlags & (CellFlags.Underline | CellFlags.DoubleUnderline | CellFlags.Strikethrough))) break;

                    run.Append(next.Ch == '\0' ? ' ' : next.Ch);
                    dxBuf[nDx++] = ((next.Flags & CellFlags.WideLead) != 0 ? 2 : 1) * _cellWidth;
                    c++;
                }

                int[] dx = new int[nDx];
                Array.Copy(dxBuf, dx, nDx);
                DrawRun(g, run.ToString(), start, y, fore, font, styleFlags, c - start, dx);
            }
            RenderLineTime(g, row, abs, line, cols);
        }

        private void DrawRun(Graphics g, string text, int startCol, int y, Color fore, Font font,
                             CellFlags flags, int cellSpan, int[] dx)
        {
            if (text.Length == 0) return;

            int x = startCol * _cellWidth;

            bool allBlank = true;
            for (int i = 0; i < text.Length; i++)
            {
                if (text[i] != ' ') { allBlank = false; break; }
            }

            if (!allBlank)
            {
                // Queued rather than drawn here; FlushText writes them all through
                // one device context at the end of the frame.
                TextRun run = new TextRun();
                run.X = x;
                run.Y = y + _baselineOffset;
                run.Text = text;
                run.Dx = dx;
                run.Font = font;
                run.Colour = fore;
                _pendingText.Add(run);
            }

            int runWidth = cellSpan * _cellWidth;

            if ((flags & CellFlags.Underline) != 0)
            {
                g.DrawLine(GetPen(fore), x, y + _cellHeight - 2, x + runWidth, y + _cellHeight - 2);
            }
            if ((flags & CellFlags.DoubleUnderline) != 0)
            {
                Pen p = GetPen(fore);
                g.DrawLine(p, x, y + _cellHeight - 3, x + runWidth, y + _cellHeight - 3);
                g.DrawLine(p, x, y + _cellHeight - 1, x + runWidth, y + _cellHeight - 1);
            }
            if ((flags & CellFlags.Strikethrough) != 0)
            {
                g.DrawLine(GetPen(fore), x, y + _cellHeight / 2, x + runWidth, y + _cellHeight / 2);
            }
        }

        private Font FontFor(CellFlags flags)
        {
            bool bold = (flags & CellFlags.Bold) != 0;
            bool italic = (flags & CellFlags.Italic) != 0;
            if (bold && italic) return _boldItalicFont;
            if (bold) return _boldFont;
            if (italic) return _italicFont;
            return _font;
        }

        private void ResolveAt(Line line, int abs, int col, bool reversed, out Color fore, out Color back)
        {
            Cell cell = line.Cells[col];
            _palette.Resolve(cell, reversed, out fore, out back);

            if (_rowHasHits && col < _rowMap.Length && _rowMap[col] >= 0)
            {
                HighlightRule rule = _highlighter.Rule(_rowMap[col]);
                if (!rule.Fore.IsEmpty) fore = rule.Fore;
                if (!rule.Back.IsEmpty) back = rule.Back;
            }

            // A device can ask for text in a colour the terminal's own background swallows (black on a dark
            // terminal, the ANSI white of a light scheme on a light one). Only text on that background is
            // moved: when the device sets the background too, it chose the pair, and spaces, box and block
            // characters and text a program hid with SGR 8 take their colours as sent.
            if (KeepReadable && (cell.Flags & CellFlags.Invisible) == 0 && cell.Ch > ' ' && !BoxDrawing.IsBoxDrawing(cell.Ch) &&
                back.ToArgb() == _palette.Background.ToArgb())
                fore = TerminalPalette.Readable(fore, back);

            if (_rowSpans != null)
            {
                for (int i = 0; i < _rowSpans.Count; i++)
                {
                    int[] span = _rowSpans[i];
                    if (col < span[0] || col >= span[1]) continue;
                    bool dark = TerminalPalette.Luminance(_palette.Background) < 0.5;
                    if (span[2] == 1) { back = Color.FromArgb(255, 190, 40); fore = Color.Black; }
                    else
                    {
                        back = dark ? Color.FromArgb(104, 86, 24) : Color.FromArgb(255, 232, 150);
                        if (ContrastTooLow(fore, back)) fore = PickReadable(back);
                    }
                    break;
                }
            }

            if (_selectedSpots != null && col < _selectedSpots.Length && _selectedSpots[col] == 1)
            {
                // Weaker than the selection itself.
                Color own = _palette.Background, mark = _palette.SelectionBackground;
                back = Color.FromArgb((own.R + mark.R) / 2, (own.G + mark.G) / 2, (own.B + mark.B) / 2);
                if (ContrastTooLow(fore, back)) fore = PickReadable(back);
            }

            if (_hasSelection && IsSelected(abs, col))
            {
                back = _palette.SelectionBackground;
                if (!_palette.SelectionForeground.IsEmpty) fore = _palette.SelectionForeground;
                else if (ContrastTooLow(fore, back)) fore = PickReadable(back);
            }
        }

        private static bool ContrastTooLow(Color fore, Color back)
        {
            return Math.Abs(TerminalPalette.Luminance(fore) - TerminalPalette.Luminance(back)) < 0.25;
        }

        private static Color PickReadable(Color background)
        {
            return TerminalPalette.Luminance(background) > 0.5 ? Color.Black : Color.White;
        }

        private void RenderCursor(Graphics g, bool reversed)
        {
            int cx = _term.CursorX;
            int cy = _term.CursorY;
            if (cx < 0 || cy < 0 || cy >= _term.Rows) return;

            int x = cx * _cellWidth;
            int y = cy * _cellHeight;

            if (!_hostFocused)
            {
                // Unfocused terminals show a hollow box, the xterm convention, so it
                // is obvious at a glance which pane has the keyboard.
                // Four strips strictly inside the cell. A GDI+ pen centres its line on the edge it
                // is given, so an outline drawn as a rectangle spills a pixel row into the line
                // above and the column to the left, and what spills is never repainted when the
                // cursor moves away: it was left behind as a short line at the start of the row.
                Brush edge = GetBrush(_palette.CursorColor);
                int w = Math.Max(1, _cellHeight / 18);
                g.FillRectangle(edge, x, y, _cellWidth, w);
                g.FillRectangle(edge, x, y + _cellHeight - w, _cellWidth, w);
                g.FillRectangle(edge, x, y, w, _cellHeight);
                g.FillRectangle(edge, x + _cellWidth - w, y, w, _cellHeight);
                return;
            }

            g.FillRectangle(GetBrush(_palette.CursorColor), x, y, _cellWidth, _cellHeight);

            Cell cell = _term.Screen.GetCell(cy, cx);
            char ch = cell.Ch == '\0' ? ' ' : cell.Ch;
            if (ch != ' ')
            {
                TextRun run = new TextRun();
                run.X = x;
                run.Y = y + _baselineOffset;
                run.Text = ch.ToString();
                run.Dx = new int[] { _cellWidth };
                run.Font = FontFor(cell.Flags);
                run.Colour = _palette.CursorTextColor;
                _pendingText.Add(run);
                FlushText(g);
            }
        }

        // =====================================================================
        // Focus
        // =====================================================================

        protected override void OnGotFocus(EventArgs e)
        {
            base.OnGotFocus(e);
            _hostFocused = true;
            _cursorOn = true;
            bool report;
            lock (_sync) { report = _term.FocusReporting; }
            if (report) RaiseInput("\x1b[I", false, true);
            InvalidateCursorRow();
        }

        protected override void OnLostFocus(EventArgs e)
        {
            base.OnLostFocus(e);
            _hostFocused = false;
            bool report;
            lock (_sync) { report = _term.FocusReporting; }
            if (report) RaiseInput("\x1b[O", false, true);
            InvalidateCursorRow();
        }

        // =====================================================================
        // Keyboard
        // =====================================================================

        protected override bool IsInputKey(System.Windows.Forms.Keys keyData)
        {
            // Claim the navigation and tab keys; without this WinForms would consume
            // them for focus traversal and they would never reach the device.
            return true;
        }

        protected override bool ProcessDialogKey(System.Windows.Forms.Keys keyData)
        {
            // Same reason: Escape and Tab must not be treated as dialog keys.
            return false;
        }

        private static TermModifiers CurrentModifiers()
        {
            TermModifiers m = TermModifiers.None;
            System.Windows.Forms.Keys mod = Control.ModifierKeys;
            if ((mod & System.Windows.Forms.Keys.Shift) != 0) m |= TermModifiers.Shift;
            if ((mod & System.Windows.Forms.Keys.Control) != 0) m |= TermModifiers.Control;
            if ((mod & System.Windows.Forms.Keys.Alt) != 0) m |= TermModifiers.Alt;
            return m;
        }

        protected override void OnKeyDown(KeyEventArgs e)
        {
            base.OnKeyDown(e);

            TermModifiers mods = CurrentModifiers();

            // Ctrl+0: the text size the connection was opened with (nothing useful would reach the device).
            if (mods == TermModifiers.Control && (e.KeyCode == System.Windows.Forms.Keys.D0 || e.KeyCode == System.Windows.Forms.Keys.NumPad0))
            {
                ResetZoom(); e.Handled = true; e.SuppressKeyPress = true; return;
            }

            // Local editing shortcuts, claimed before the device sees them.
            if ((mods & TermModifiers.Control) != 0 && (mods & TermModifiers.Shift) != 0)
            {
                switch (e.KeyCode)
                {
                    case System.Windows.Forms.Keys.C: CopySelection(); e.Handled = true; e.SuppressKeyPress = true; return;
                    case System.Windows.Forms.Keys.V: PasteClipboard(); e.Handled = true; e.SuppressKeyPress = true; return;
                }
            }

            if ((mods & TermModifiers.Shift) != 0)
            {
                if (e.KeyCode == System.Windows.Forms.Keys.PageUp)
                {
                    ScrollLines(_term.Rows - 1); e.Handled = true; e.SuppressKeyPress = true; return;
                }
                if (e.KeyCode == System.Windows.Forms.Keys.PageDown)
                {
                    ScrollLines(-(_term.Rows - 1)); e.Handled = true; e.SuppressKeyPress = true; return;
                }
                if (e.KeyCode == System.Windows.Forms.Keys.Insert)
                {
                    PasteClipboard(); e.Handled = true; e.SuppressKeyPress = true; return;
                }
            }

            // The Cisco abort key is Ctrl+Shift+6, which sends Ctrl+^ (0x1E). On a keyboard where
            // ^ is not Shift+6 (German, French...) Windows never produces that character, so the
            // key is recognised by its position: Ctrl plus the 6 key, shifted or not.
            if ((mods & TermModifiers.Control) != 0 && (mods & TermModifiers.Alt) == 0 && e.KeyCode == System.Windows.Forms.Keys.D6)
            {
                ScrollToBottom();
                RaiseInput("\x1e");
                e.Handled = true;
                e.SuppressKeyPress = true;
                return;
            }

            TermKey key = MapKey(e.KeyCode);
            char ch = '\0';
            if (key == TermKey.None)
            {
                // A plain character is handled in OnKeyPress. Ctrl+key and Alt+key are
                // not: Windows delivers little or nothing useful for them there, so the
                // key code is translated here instead.
                ch = ModifiedKeyChar(e.KeyCode, mods);
                if (ch == '\0') return;
                key = ch == ' ' ? TermKey.Space : TermKey.Char;
            }

            bool appCursor, appKeypad;
            lock (_sync)
            {
                appCursor = _term.ApplicationCursorKeys;
                appKeypad = _term.ApplicationKeypad;
            }

            string seq = _keys.Encode(key, ch, mods, appCursor, appKeypad);

            // Ctrl+C does not stop a ping or a traceroute on a Cisco device: the abort key there is
            // Ctrl+Shift+6. While a command is still printing, send that as well, so Ctrl+C does
            // what people expect. At a prompt, or on a full-screen program, it stays a plain ^C.
            if (seq == "\x03" && CtrlCAbort && CommandLooksRunning()) seq += "\x1e";

            if (seq != null)
            {
                ScrollToBottom();
                RaiseInput(seq);
                e.Handled = true;
                e.SuppressKeyPress = true;
            }
        }

        /// <summary>
        /// Ctrl+C also sends the break key of network equipment (Ctrl+Shift+6) while the
        /// cursor is not at a prompt. Set from the connection's settings.
        /// </summary>
        public bool CtrlCAbort = true;

        // The prompt a command line was typed after, as the screen showed it when a key went out.
        private string _typedAfter = "";

        private static bool EndsLikePrompt(string line)
        {
            if (line.Length == 0) return false;
            char last = line[line.Length - 1];
            return last == '>' || last == '#' || last == '$' || last == '%' || last == ']' || last == ')';
        }

        /// <summary>Called as typed text goes out, before its echo: the line is still the bare prompt.</summary>
        private void NotePrompt()
        {
            lock (_sync)
            {
                if (_term.IsAlternateScreen) return;
                ScreenBuffer screen = _term.Screen;
                string line = WholeLine(screen, screen.HistoryCount + _term.CursorY);
                // Still on the line of the prompt noted before: what was typed there can end in ")" or ">" too.
                if (_typedAfter.Length > 0 && line.StartsWith(_typedAfter, StringComparison.Ordinal)) return;
                if (EndsLikePrompt(line)) _typedAfter = line;
            }
        }

        /// <summary>
        /// True when the cursor's line is neither a prompt nor a prompt with something typed after it:
        /// something is still printing.
        /// </summary>
        private bool CommandLooksRunning()
        {
            lock (_sync)
            {
                if (_term.IsAlternateScreen) return false;
                ScreenBuffer screen = _term.Screen;
                int row = screen.HistoryCount + _term.CursorY;
                string line = screen.GetLineText(row).TrimEnd();
                if (_typedAfter.Length > 0 && WholeLine(screen, row).StartsWith(_typedAfter, StringComparison.Ordinal)) return false;
                if (line.Length == 0) return true;
                return !EndsLikePrompt(line);
            }
        }

        protected override void OnKeyPress(KeyPressEventArgs e)
        {
            base.OnKeyPress(e);

            char ch = e.KeyChar;
            TermModifiers mods = CurrentModifiers();

            bool ctrl = (mods & TermModifiers.Control) != 0;
            bool alt = (mods & TermModifiers.Alt) != 0;

            // Ctrl+letter and the Ctrl+digit codes were sent from OnKeyDown, which
            // suppresses this event. What can still arrive with Ctrl held is Ctrl plus
            // punctuation - Ctrl+[, Ctrl+], Ctrl+\ - which the keyboard layout has
            // already translated into the matching control character.
            if (ctrl && !alt && ch < 0x20)
            {
                bool cursorKeys, keypad;
                lock (_sync)
                {
                    cursorKeys = _term.ApplicationCursorKeys;
                    keypad = _term.ApplicationKeypad;
                }
                string control = _keys.Encode(TermKey.Char, ch, TermModifiers.None, cursorKeys, keypad);
                if (control != null)
                {
                    ScrollToBottom();
                    RaiseInput(control);
                }
                e.Handled = true;
                return;
            }

            // Enter, Tab, Escape and Backspace are keys, not characters, and were sent
            // from OnKeyDown.
            if (ch == '\r' || ch == '\n' || ch == '\t' || ch == '\x1b' || ch == '\b') { e.Handled = true; return; }

            bool appCursor, appKeypad;
            lock (_sync)
            {
                appCursor = _term.ApplicationCursorKeys;
                appKeypad = _term.ApplicationKeypad;
            }

            // Ctrl and Alt together is how Windows reports AltGr, which produces an
            // ordinary character on many layouts (@ { [ ] \ on a German keyboard), so
            // it must go through unmodified. Alt on its own keeps its meta meaning.
            TermModifiers passMods = mods & ~TermModifiers.Control;
            if (ctrl) passMods &= ~TermModifiers.Alt;
            string seq = _keys.Encode(TermKey.Char, ch, passMods, appCursor, appKeypad);
            if (seq != null)
            {
                ScrollToBottom();
                RaiseInput(seq);
            }
            e.Handled = true;
        }

        /// <summary>
        /// The character a key stands for when Ctrl or Alt is held, or NUL when the key
        /// should be left to OnKeyPress. Only letters, digits and Space are translated;
        /// punctuation depends on the keyboard layout and arrives in OnKeyPress already
        /// translated by Windows.
        /// </summary>
        public static char ModifiedKeyChar(System.Windows.Forms.Keys keyCode, TermModifiers mods)
        {
            bool ctrl = (mods & TermModifiers.Control) != 0;
            bool alt = (mods & TermModifiers.Alt) != 0;
            bool shift = (mods & TermModifiers.Shift) != 0;

            // Exactly one of the two: Ctrl+Alt is AltGr and produces characters.
            if (ctrl == alt) return '\0';

            if (keyCode >= System.Windows.Forms.Keys.A && keyCode <= System.Windows.Forms.Keys.Z)
            {
                char letter = (char)('a' + (keyCode - System.Windows.Forms.Keys.A));
                // Ctrl+letter is the same code either way; Alt+Shift+letter is a capital.
                return (shift && alt) ? char.ToUpperInvariant(letter) : letter;
            }

            // Ctrl+Space is NUL. Alt+Space belongs to the window's system menu.
            if (keyCode == System.Windows.Forms.Keys.Space) return ctrl ? ' ' : '\0';

            if (keyCode >= System.Windows.Forms.Keys.D0 && keyCode <= System.Windows.Forms.Keys.D9 && !shift)
            {
                char digit = (char)('0' + (keyCode - System.Windows.Forms.Keys.D0));
                // Ctrl+2..8 are the classic NUL, ESC, FS, GS, RS and US codes; the other
                // digits have no control code, so Ctrl leaves them alone.
                if (ctrl && (digit < '2' || digit > '8')) return '\0';
                return digit;
            }

            return '\0';
        }

        private static TermKey MapKey(System.Windows.Forms.Keys k)
        {
            switch (k)
            {
                case System.Windows.Forms.Keys.Up: return TermKey.Up;
                case System.Windows.Forms.Keys.Down: return TermKey.Down;
                case System.Windows.Forms.Keys.Left: return TermKey.Left;
                case System.Windows.Forms.Keys.Right: return TermKey.Right;
                case System.Windows.Forms.Keys.Home: return TermKey.Home;
                case System.Windows.Forms.Keys.End: return TermKey.End;
                case System.Windows.Forms.Keys.Insert: return TermKey.Insert;
                case System.Windows.Forms.Keys.Delete: return TermKey.Delete;
                case System.Windows.Forms.Keys.PageUp: return TermKey.PageUp;
                case System.Windows.Forms.Keys.PageDown: return TermKey.PageDown;
                case System.Windows.Forms.Keys.Back: return TermKey.Backspace;
                case System.Windows.Forms.Keys.Tab: return TermKey.Tab;
                case System.Windows.Forms.Keys.Return: return TermKey.Enter;
                case System.Windows.Forms.Keys.Escape: return TermKey.Escape;
                case System.Windows.Forms.Keys.F1: return TermKey.F1;
                case System.Windows.Forms.Keys.F2: return TermKey.F2;
                case System.Windows.Forms.Keys.F3: return TermKey.F3;
                case System.Windows.Forms.Keys.F4: return TermKey.F4;
                case System.Windows.Forms.Keys.F5: return TermKey.F5;
                case System.Windows.Forms.Keys.F6: return TermKey.F6;
                case System.Windows.Forms.Keys.F7: return TermKey.F7;
                case System.Windows.Forms.Keys.F8: return TermKey.F8;
                case System.Windows.Forms.Keys.F9: return TermKey.F9;
                case System.Windows.Forms.Keys.F10: return TermKey.F10;
                case System.Windows.Forms.Keys.F11: return TermKey.F11;
                case System.Windows.Forms.Keys.F12: return TermKey.F12;
                case System.Windows.Forms.Keys.NumPad0: return TermKey.Keypad0;
                case System.Windows.Forms.Keys.NumPad1: return TermKey.Keypad1;
                case System.Windows.Forms.Keys.NumPad2: return TermKey.Keypad2;
                case System.Windows.Forms.Keys.NumPad3: return TermKey.Keypad3;
                case System.Windows.Forms.Keys.NumPad4: return TermKey.Keypad4;
                case System.Windows.Forms.Keys.NumPad5: return TermKey.Keypad5;
                case System.Windows.Forms.Keys.NumPad6: return TermKey.Keypad6;
                case System.Windows.Forms.Keys.NumPad7: return TermKey.Keypad7;
                case System.Windows.Forms.Keys.NumPad8: return TermKey.Keypad8;
                case System.Windows.Forms.Keys.NumPad9: return TermKey.Keypad9;
                case System.Windows.Forms.Keys.Multiply: return TermKey.KeypadStar;
                case System.Windows.Forms.Keys.Add: return TermKey.KeypadPlus;
                case System.Windows.Forms.Keys.Subtract: return TermKey.KeypadMinus;
                case System.Windows.Forms.Keys.Divide: return TermKey.KeypadSlash;
                case System.Windows.Forms.Keys.Decimal: return TermKey.KeypadDot;
                default: return TermKey.None;
            }
        }

        // =====================================================================
        // Mouse and selection
        // =====================================================================

        private bool TryHitTest(Point p, out int col, out int row)
        {
            col = _cellWidth > 0 ? (p.X + _hOffset) / _cellWidth : 0;
            row = _cellHeight > 0 ? p.Y / _cellHeight : 0;
            if (col < 0) col = 0;
            if (row < 0) row = 0;
            if (col >= _term.Cols) col = _term.Cols - 1;
            if (row >= _term.Rows) row = _term.Rows - 1;
            return true;
        }

        /// <summary>Lines dropped from the top of the active buffer so far. Call with _sync held.</summary>
        private long EvictedLines()
        {
            ScreenBuffer screen = _term.Screen;
            return screen.ScrolledLines - screen.HistoryCount;
        }

        private long KeyForScreenRow(int screenRow)
        {
            lock (_sync) { return AbsRowFor(screenRow) + EvictedLines(); }
        }

        private int AbsRowFor(int screenRow)
        {
            int history;
            lock (_sync) { history = _term.IsAlternateScreen ? 0 : _term.Primary.HistoryCount; }
            return history - _scrollOffset + screenRow;
        }

        protected override void OnMouseDown(MouseEventArgs e)
        {
            base.OnMouseDown(e);
            Focus();

            int col, row;
            TryHitTest(e.Location, out col, out row);

            bool mouseReported;
            lock (_sync) { mouseReported = _term.Mouse != MouseMode.Off; }

            // Shift always forces local selection, so text stays selectable even in
            // full-screen applications that grab the mouse.
            bool forceLocal = (Control.ModifierKeys & System.Windows.Forms.Keys.Shift) != 0;

            if (mouseReported && !forceLocal)
            {
                int button = e.Button == MouseButtons.Left ? 0 : e.Button == MouseButtons.Middle ? 1 : 2;
                RaiseReport(KeyEncoder.EncodeMouse(_term.Mouse, _term.MouseEncode, button, true,
                                                  col, row, CurrentModifiers()));
                return;
            }

            // Ctrl + click opens the link under the pointer.
            if (e.Button == MouseButtons.Left && (Control.ModifierKeys & System.Windows.Forms.Keys.Control) != 0)
            {
                string shown;
                string url = LinkAt(e.Location, out shown);
                if (url != null)
                {
                    EventHandler<TerminalLinkEventArgs> clicked = LinkClicked;
                    if (clicked != null) clicked(this, new TerminalLinkEventArgs(url, shown));
                    return;
                }
            }

            if (e.Button == MouseButtons.Middle)
            {
                PasteClipboard();
                return;
            }

            // Right click as Windows Terminal does it: with a selection it copies
            // and drops the selection, without one it pastes. This used to fall
            // through every branch and do nothing.
            if (e.Button == MouseButtons.Right)
            {
                switch (RightClick)
                {
                    case RightClickAction.Menu:
                        EventHandler<MouseEventArgs> menu = MenuRequested;
                        if (menu != null) menu(this, e);
                        break;
                    case RightClickAction.Paste:
                        PasteClipboard();
                        break;
                    case RightClickAction.CopyAndPaste:
                        // As in PuTTY and SecureCRT: the selection is copied and typed straight in.
                        if (_hasSelection)
                        {
                            string text = GetSelectedText();
                            CopySelection();
                            ClearSelection();
                            if (!string.IsNullOrEmpty(text)) PasteText(text);
                        }
                        else PasteClipboard();
                        break;
                    default:
                        if (_hasSelection) { CopySelection(); ClearSelection(); }
                        else PasteClipboard();
                        break;
                }
                return;
            }

            if (e.Button == MouseButtons.Left)
            {
                _selecting = true;
                _selMode = 0;
                _rectangularSelection = (Control.ModifierKeys & System.Windows.Forms.Keys.Alt) != 0;
                _selAnchorKey = KeyForScreenRow(row);
                _selAnchorCol = col;
                _selEndKey = _selAnchorKey;
                _selEndCol = col;
                _hasSelection = false;
                InvalidateAll();

                // A third click soon after a double click, on the same spot, picks the whole line. Windows
                // reports a double click but no triple click, so it is timed here.
                if (e.Clicks == 1 && _lastDoubleTick != 0 && !_rectangularSelection &&
                    unchecked(Environment.TickCount - _lastDoubleTick) <= SystemInformation.DoubleClickTime &&
                    Math.Abs(e.X - _lastDoublePoint.X) <= SystemInformation.DoubleClickSize.Width &&
                    Math.Abs(e.Y - _lastDoublePoint.Y) <= SystemInformation.DoubleClickSize.Height)
                {
                    _lastDoubleTick = 0;
                    SelectRangeAt(2, AbsRowFor(row), col);
                }
            }
        }

        protected override void OnMouseMove(MouseEventArgs e)
        {
            base.OnMouseMove(e);
            if (e.Button == MouseButtons.None) HoverLink(e.Location);

            if (!_selecting)
            {
                bool motionReported;
                lock (_sync) { motionReported = _term.Mouse == MouseMode.AnyMotion; }
                if (motionReported)
                {
                    int c2, r2;
                    TryHitTest(e.Location, out c2, out r2);
                    RaiseReport(KeyEncoder.EncodeMouse(_term.Mouse, _term.MouseEncode, 32, true,
                                                      c2, r2, CurrentModifiers()));
                }
                return;
            }

            int col, row;
            TryHitTest(e.Location, out col, out row);

            // Dragging past the top or bottom edge scrolls the view.
            if (e.Y < 0) ScrollLines(1);
            else if (e.Y > ClientSize.Height) ScrollLines(-1);

            if (_selMode != 0)
            {
                ExtendSelection(AbsRowFor(row), col);
                InvalidateAll();
                return;
            }

            _selEndKey = KeyForScreenRow(row);
            _selEndCol = col;
            _hasSelection = (_selEndKey != _selAnchorKey || _selEndCol != _selAnchorCol);
            InvalidateAll();
        }

        protected override void OnMouseUp(MouseEventArgs e)
        {
            base.OnMouseUp(e);

            bool mouseReported;
            lock (_sync) { mouseReported = _term.Mouse != MouseMode.Off; }
            bool forceLocal = (Control.ModifierKeys & System.Windows.Forms.Keys.Shift) != 0;

            if (mouseReported && !forceLocal && !_selecting)
            {
                int col, row;
                TryHitTest(e.Location, out col, out row);
                int button = e.Button == MouseButtons.Left ? 0 : e.Button == MouseButtons.Middle ? 1 : 2;
                RaiseReport(KeyEncoder.EncodeMouse(_term.Mouse, _term.MouseEncode, button, false,
                                                  col, row, CurrentModifiers()));
                return;
            }

            if (_selecting)
            {
                _selecting = false;
                _selMode = 0;
                // Copy-on-select: the behaviour PuTTY and xterm users expect. The
                // clipboard is only touched when a real span was dragged.
                if (_hasSelection && CopyOnSelect) CopySelection();
            }
        }

        protected override void OnMouseDoubleClick(MouseEventArgs e)
        {
            base.OnMouseDoubleClick(e);
            if (e.Button != MouseButtons.Left) return;

            // A program that has taken the mouse gets the clicks; Shift keeps the selection local.
            bool mouseReported;
            lock (_sync) { mouseReported = _term.Mouse != MouseMode.Off; }
            if (mouseReported && (Control.ModifierKeys & System.Windows.Forms.Keys.Shift) == 0) return;

            int col, row;
            TryHitTest(e.Location, out col, out row);
            SelectWordAt(AbsRowFor(row), col);
            _lastDoubleTick = Environment.TickCount;
            if (_lastDoubleTick == 0) _lastDoubleTick = 1;
            _lastDoublePoint = e.Location;
        }

        /// <summary>Move text whose colour is too close to its background away from it, so it can be read.</summary>
        public bool KeepReadable
        {
            get { return _keepReadable; }
            set { if (_keepReadable == value) return; _keepReadable = value; InvalidateAll(); }
        }
        private bool _keepReadable = true;

        /// <summary>Copy text to the clipboard as soon as a selection is made.</summary>
        public bool CopyOnSelect = true;

        /// <summary>What a right click does.</summary>
        public RightClickAction RightClick = RightClickAction.CopyOrPaste;

        /// <summary>Raised for a right click when RightClick is Menu.</summary>
        public event EventHandler<MouseEventArgs> MenuRequested;

        // =====================================================================
        // Links
        // =====================================================================

        /// <summary>Ctrl + click on a link.</summary>
        public event EventHandler<TerminalLinkEventArgs> LinkClicked;
        /// <summary>The pointer is over a link with Ctrl held (Url), or has left it (null).</summary>
        public event EventHandler<TerminalLinkEventArgs> LinkHovered;
        private string _hoverLink;

        private static readonly System.Text.RegularExpressions.Regex WebAddress = new System.Text.RegularExpressions.Regex(
            @"https?://[^\s<>""'`|]+", System.Text.RegularExpressions.RegexOptions.IgnoreCase | System.Text.RegularExpressions.RegexOptions.CultureInvariant);

        /// <summary>
        /// The web address at a point: one a program marked as a link, or one written out in the text.
        /// Only http and https are ever returned - what a device prints must not start anything else.
        /// <paramref name="shown"/> is the text on the screen, which for a marked link need not be the address.
        /// </summary>
        public string LinkAt(Point location, out string shown)
        {
            shown = null;
            int col, row;
            if (!TryHitTest(location, out col, out row)) return null;
            lock (_sync)
            {
                ScreenBuffer screen = _term.Screen;
                int abs = AbsRowFor(row);
                if (abs < 0 || abs >= screen.TotalLines) return null;
                Line line = screen.GetAbsolute(abs);
                if (col >= line.Cells.Length) return null;

                ushort id = line.Cells[col].LinkId;
                if (id != 0)
                {
                    string uri = _term.GetLink(id);
                    if (uri == null || !IsWebAddress(uri)) return null;
                    int from = col, to = col + 1;
                    while (from > 0 && line.Cells[from - 1].LinkId == id) from--;
                    while (to < line.Cells.Length && line.Cells[to].LinkId == id) to++;
                    shown = screen.GetText(abs, from, abs, to, false);
                    return uri;
                }

                // An address written out, which may run over a wrapped line.
                int first = abs, last = abs;
                while (first > 0 && abs - first < 8 && screen.GetAbsolute(first - 1).Wrapped) first--;
                while (last < screen.TotalLines - 1 && last - abs < 8 && screen.GetAbsolute(last).Wrapped) last++;
                StringBuilder text = new StringBuilder();
                int at = -1;
                for (int i = first; i <= last; i++)
                {
                    Line part = screen.GetAbsolute(i);
                    int limit = i < last ? part.WrapLength : part.TrimmedLength();
                    for (int c = 0; c < limit; c++)
                    {
                        if (i == abs && c == col) at = text.Length;
                        if ((part.Cells[c].Flags & CellFlags.WideTrail) == 0) text.Append(part.Cells[c].Ch == '\0' ? ' ' : part.Cells[c].Ch);
                    }
                }
                if (at < 0) return null;
                foreach (System.Text.RegularExpressions.Match m in WebAddress.Matches(text.ToString()))
                {
                    // Punctuation that ends a sentence or closes a bracket is not part of the address.
                    string url = TrimAddress(m.Value);
                    if (at >= m.Index && at < m.Index + url.Length && IsWebAddress(url)) { shown = url; return url; }
                }
            }
            return null;
        }

        // Punctuation after an address ends the sentence; a bracket ends it only when the address did not open it.
        private static string TrimAddress(string url)
        {
            while (url.Length > 0)
            {
                char last = url[url.Length - 1];
                bool drop = ".,;:!?".IndexOf(last) >= 0;
                int pair = ")]}".IndexOf(last);
                if (pair >= 0) drop = url.Split("([{"[pair]).Length < url.Split(last).Length;
                if (!drop) break;
                url = url.Substring(0, url.Length - 1);
            }
            return url;
        }

        private static bool IsWebAddress(string url)
        {
            Uri parsed;
            return Uri.TryCreate(url, UriKind.Absolute, out parsed) && (parsed.Scheme == Uri.UriSchemeHttp || parsed.Scheme == Uri.UriSchemeHttps);
        }

        private void HoverLink(Point location)
        {
            string url = null, shown = null;
            if ((Control.ModifierKeys & System.Windows.Forms.Keys.Control) != 0) url = LinkAt(location, out shown);
            if (url == _hoverLink) return;
            _hoverLink = url;
            Cursor = url == null ? Cursors.IBeam : Cursors.Hand;
            EventHandler<TerminalLinkEventArgs> h = LinkHovered;
            if (h != null) h(this, new TerminalLinkEventArgs(url, shown));
        }

        /// <summary>Characters treated as part of a word for double-click selection.</summary>
        public string WordCharacters = "_-.:/\\~?=&%+@#";

        private bool IsWordChar(char c)
        {
            return char.IsLetterOrDigit(c) || WordCharacters.IndexOf(c) >= 0;
        }

        private void SelectWordAt(int abs, int col)
        {
            SelectRangeAt(1, abs, col);
        }

        /// <summary>
        /// The text a double click (mode 1, a word) or a triple click (mode 2, a line, with the rows it wraps over)
        /// takes at a position, as absolute rows and columns; the end is exclusive. False when there is nothing there.
        /// Call with _sync held.
        /// </summary>
        private bool RangeFor(int mode, int abs, int col, out int startAbs, out int startCol, out int endAbs, out int endCol)
        {
            startAbs = endAbs = abs; startCol = endCol = 0;
            ScreenBuffer screen = _term.Screen;
            if (abs < 0 || abs >= screen.TotalLines) return false;

            if (mode == 2)
            {
                // A line the device wrapped is one line: the rows it runs over are taken together, within reason.
                int first = abs, last = abs;
                while (first > 0 && abs - first < 2000 && screen.GetAbsolute(first - 1).Wrapped) first--;
                while (last < screen.TotalLines - 1 && last - abs < 2000 && screen.GetAbsolute(last).Wrapped) last++;
                startAbs = first; startCol = 0;
                endAbs = last; endCol = screen.GetAbsolute(last).TrimmedLength();
                return endAbs > startAbs || endCol > 0;
            }

            Line line = screen.GetAbsolute(abs);
            if (col < 0 || col >= line.Cells.Length) return false;
            if (!IsWordChar(line.Cells[col].Ch))
            {
                // Over a space or a bracket: just that cell, which is where a drag then goes on from.
                startCol = col; endCol = col + 1;
                return false;
            }

            int start = col, end = col;
            while (start > 0 && IsWordChar(line.Cells[start - 1].Ch)) start--;
            while (end + 1 < line.Cells.Length && IsWordChar(line.Cells[end + 1].Ch)) end++;
            startCol = start; endCol = end + 1;
            return true;
        }

        private void SelectRangeAt(int mode, int abs, int col)
        {
            lock (_sync)
            {
                int sa, sc, ea, ec;
                if (!RangeFor(mode, abs, col, out sa, out sc, out ea, out ec)) return;

                long evicted = EvictedLines();
                _selAnchorKey = sa + evicted; _selAnchorCol = sc;
                _selEndKey = ea + evicted; _selEndCol = ec;
                _modeStartKey = _selAnchorKey; _modeStartCol = sc;
                _modeEndKey = _selEndKey; _modeEndCol = ec;
                _selMode = mode;
                _rectangularSelection = false;
                _hasSelection = true;
            }
            if (CopyOnSelect) CopySelection();
            InvalidateAll();
        }

        /// <summary>The pointer moved with the button down after a double or triple click: the word or line under it joins in.</summary>
        private void ExtendSelection(int abs, int col)
        {
            lock (_sync)
            {
                int sa, sc, ea, ec;
                RangeFor(_selMode, abs, col, out sa, out sc, out ea, out ec);
                long evicted = EvictedLines();
                long pointerStart = sa + evicted, pointerEnd = ea + evicted;
                bool before = pointerStart < _modeStartKey || (pointerStart == _modeStartKey && sc < _modeStartCol);
                if (before)
                {
                    _selAnchorKey = _modeEndKey; _selAnchorCol = _modeEndCol;
                    _selEndKey = pointerStart; _selEndCol = sc;
                }
                else
                {
                    _selAnchorKey = _modeStartKey; _selAnchorCol = _modeStartCol;
                    _selEndKey = pointerEnd; _selEndCol = ec;
                }
                _hasSelection = true;
            }
        }

        private bool IsSelected(int abs, int col)
        {
            long evicted = EvictedLines();
            long startAbs = _selAnchorKey - evicted, endAbs = _selEndKey - evicted;
            int startCol = _selAnchorCol, endCol = _selEndCol;

            if (startAbs > endAbs || (startAbs == endAbs && startCol > endCol))
            {
                long t = startAbs; startAbs = endAbs; endAbs = t;
                int c = startCol; startCol = endCol; endCol = c;
            }

            if (abs < startAbs || abs > endAbs) return false;

            if (_rectangularSelection)
            {
                int lo = Math.Min(startCol, endCol);
                int hi = Math.Max(startCol, endCol);
                return col >= lo && col < hi;
            }

            if (abs == startAbs && abs == endAbs) return col >= startCol && col < endCol;
            if (abs == startAbs) return col >= startCol;
            if (abs == endAbs) return col < endCol;
            return true;
        }

        public void ClearSelection()
        {
            if (!_hasSelection) return;
            _hasSelection = false;
            InvalidateAll();
        }

        public void SelectAll()
        {
            lock (_sync)
            {
                ScreenBuffer screen = _term.Screen;
                long evicted = EvictedLines();
                _selAnchorKey = evicted; _selAnchorCol = 0;
                _selEndKey = screen.TotalLines - 1 + evicted;
                _selEndCol = screen.Cols;
                _rectangularSelection = false;
                _hasSelection = true;
            }
            InvalidateAll();
        }

        public string GetSelectedText()
        {
            if (!_hasSelection) return string.Empty;
            lock (_sync)
            {
                // Rows that have since been dropped from the buffer are no longer there to copy.
                long evicted = EvictedLines();
                long last = _term.Screen.TotalLines - 1;
                long a = _selAnchorKey - evicted, b = _selEndKey - evicted;
                if ((a < 0 && b < 0) || (a > last && b > last)) return string.Empty;
                int aCol = _selAnchorCol, bCol = _selEndCol;
                if (a < 0) { a = 0; aCol = 0; }
                if (b < 0) { b = 0; bCol = 0; }
                if (a > last) { a = last; aCol = _term.Cols; }
                if (b > last) { b = last; bCol = _term.Cols; }
                return _term.Screen.GetText((int)a, aCol, (int)b, bCol, _rectangularSelection);
            }
        }

        /// <summary>The scrollback and the screen as text, wrapped lines joined; the selection is left alone.</summary>
        public string GetAllText()
        {
            lock (_sync)
            {
                ScreenBuffer screen = _term.Screen;
                if (screen.TotalLines == 0) return string.Empty;
                return screen.GetText(0, 0, screen.TotalLines - 1, int.MaxValue, false).TrimEnd();
            }
        }

        public void CopySelection()
        {
            string text = GetSelectedText();
            if (string.IsNullOrEmpty(text)) return;
            try { Clipboard.SetText(text); }
            catch (System.Runtime.InteropServices.ExternalException)
            {
                // Another process had the clipboard open. Nothing useful to do.
            }
        }

        public void PasteClipboard()
        {
            string text;
            try
            {
                if (!Clipboard.ContainsText()) return;
                text = Clipboard.GetText();
            }
            catch (System.Runtime.InteropServices.ExternalException) { return; }

            if (string.IsNullOrEmpty(text)) return;
            PasteText(text);
        }

        public void PasteText(string text)
        {
            Paste(text, false);
        }

        /// <summary>
        /// Send whole lines as a paste does, with the same questions, and Enter after the last one also
        /// where the other end takes a paste as one block. False when nothing was sent.
        /// </summary>
        public bool SendLines(string text)
        {
            return Paste(text, true);
        }

        private bool Paste(string text, bool enter)
        {
            // Normalise line endings: a device expects CR, not the CRLF that comes
            // off the Windows clipboard, and a stray LF would double-space input.
            text = text.Replace("\r\n", "\r").Replace("\n", "\r");

            // Anything else that is a control character has no business in pasted
            // text. The one that matters is ESC: a clipboard carrying ESC[201~ would
            // end a bracketed paste early and let the rest run as typed commands.
            text = StripPasteControls(text);
            if (enter) text = text.TrimEnd('\r');
            if (text.Length == 0) return false;
            string asked = enter ? text + "\r" : text;

            bool bracketed;
            lock (_sync) { bracketed = _term.BracketedPaste; }

            // A pasted line break is an Enter keypress. Every paste with one is offered to whoever
            // asks the operator, also under bracketed paste: the far end turns that mode on, and it
            // must not be able to switch off the warning about "reload" or "write erase" by doing so.
            int lines = 1;
            foreach (char c in asked) { if (c == '\r') lines++; }
            if (asked[asked.Length - 1] == '\r') lines--;

            EventHandler<TerminalPasteEventArgs> confirm = PasteRequested;
            if ((asked.IndexOf('\r') >= 0 || OddCharacters.IsMatch(asked)) && confirm != null)
            {
                TerminalPasteEventArgs args = new TerminalPasteEventArgs(asked, lines, bracketed && !enter);
                confirm(this, args);
                if (args.Cancel) return false;
            }

            ScrollToBottom();

            if (bracketed)
            {
                // Bracketed paste lets the remote application tell pasted text from
                // typed text, which is what stops editors auto-indenting a paste.
                RaiseInput("\x1b[200~" + text + "\x1b[201~" + (enter ? "\r" : ""), true, false);
            }
            else
            {
                RaiseInput(asked, true, false);
            }
            return true;
        }

        /// <summary>Remove control characters other than Tab and CR from pasted text.</summary>
        public static string StripPasteControls(string text)
        {
            return PSTerm.Vt.PasteText.StripControls(text);
        }

        // =====================================================================
        // Search
        // =====================================================================

        // Where the matches are: for each row (counted from the first line ever), from, to and whether
        // it is the one the search stands on.
        private Dictionary<long, List<int[]>> _searchRows;
        private string _searchNeedle;
        private bool _searchCase;
        private bool _searchRegex;
        private volatile bool _searchStale;
        private int _searchMarked;
        private List<int[]> _rowSpans;
        private long _searchKey;
        private int _searchCol;
        private bool _searchStands;
        private int _searchCount;
        private int _searchPosition;
        private string _searchError = string.Empty;

        /// <summary>How many matches the last search found.</summary>
        public int SearchCount { get { return _searchCount; } }
        /// <summary>Which of them is shown, counted from the oldest; 0 when none is.</summary>
        public int SearchPosition { get { return _searchPosition; } }
        /// <summary>Why the last search could not be made, or empty.</summary>
        public string SearchError { get { return _searchError; } }

        /// <summary>
        /// Mark every match and go to the next one older or newer than the one shown, round the
        /// ends. With <paramref name="restart"/> the search begins again: at the newest match when
        /// going older, at the oldest when going newer. False when there is no match.
        /// </summary>
        public bool SearchStep(string needle, bool matchCase, bool regex, bool older, bool restart)
        {
            List<TextMatch> hits;
            string error;
            long evicted;
            lock (_sync)
            {
                hits = ScrollbackSearch.FindAll(_term.Screen, needle, matchCase, regex, out error);
                evicted = EvictedLines();
            }
            if (hits.Count == 0)
            {
                ClearSearch();
                _searchError = error ?? string.Empty;
                return false;
            }
            _searchError = error ?? string.Empty;
            _searchNeedle = needle; _searchCase = matchCase; _searchRegex = regex;

            int index = older ? hits.Count - 1 : 0;
            if (!restart && _searchStands)
            {
                for (int n = 0; n < hits.Count; n++)
                {
                    int i = older ? hits.Count - 1 - n : n;
                    long key = hits[i].StartAbs + evicted;
                    int order = key != _searchKey ? key.CompareTo(_searchKey) : hits[i].StartCol.CompareTo(_searchCol);
                    if (older ? order < 0 : order > 0) { index = i; break; }
                }
            }

            Mark(hits, evicted, index);

            int history, visible;
            lock (_sync)
            {
                history = _term.IsAlternateScreen ? 0 : _term.Primary.HistoryCount;
                visible = _term.Rows;
            }
            int top = history - Math.Min(_scrollOffset, history);
            if (hits[index].StartAbs < top || hits[index].StartAbs >= top + visible) ScrollToLine(hits[index].StartAbs);
            else InvalidateAll();
            return true;
        }

        private void Mark(List<TextMatch> hits, long evicted, int index)
        {
            _searchStands = true;
            _searchKey = hits[index].StartAbs + evicted;
            _searchCol = hits[index].StartCol;
            _searchCount = hits.Count;
            _searchPosition = index + 1;

            Dictionary<long, List<int[]>> rows = new Dictionary<long, List<int[]>>();
            for (int i = 0; i < hits.Count; i++)
            {
                TextMatch hit = hits[i];
                for (int abs = hit.StartAbs; abs <= hit.EndAbs; abs++)
                {
                    List<int[]> spans;
                    if (!rows.TryGetValue(abs + evicted, out spans)) rows[abs + evicted] = spans = new List<int[]>(1);
                    spans.Add(new int[] { abs == hit.StartAbs ? hit.StartCol : 0, abs == hit.EndAbs ? hit.EndCol : int.MaxValue, i == index ? 1 : 0 });
                }
            }
            _searchRows = rows;
            _searchStale = false;
            _searchMarked = Environment.TickCount;
        }

        // The same search over the text as it is now, staying on the match shown (or the one before it).
        private void RefreshMarks()
        {
            List<TextMatch> hits;
            string error;
            long evicted;
            lock (_sync)
            {
                hits = ScrollbackSearch.FindAll(_term.Screen, _searchNeedle, _searchCase, _searchRegex, out error);
                evicted = EvictedLines();
            }
            if (hits.Count == 0)
            {
                _searchRows.Clear();
                _searchCount = 0;
                _searchPosition = 0;
                _searchStale = false;
                _searchMarked = Environment.TickCount;
            }
            else
            {
                int index = 0;
                for (int i = hits.Count - 1; i >= 0; i--)
                {
                    long key = hits[i].StartAbs + evicted;
                    if (key < _searchKey || (key == _searchKey && hits[i].StartCol <= _searchCol)) { index = i; break; }
                }
                Mark(hits, evicted, index);
            }
            InvalidateAll();
        }

        /// <summary>Take the marks of a search away.</summary>
        public void ClearSearch()
        {
            bool marked = _searchRows != null;
            _searchRows = null;
            _searchStands = false;
            _searchCount = 0;
            _searchPosition = 0;
            _searchError = string.Empty;
            if (marked) InvalidateAll();
        }

        private void MapSearch(int abs)
        {
            _rowSpans = null;
            Dictionary<long, List<int[]>> rows = _searchRows;
            if (rows != null) rows.TryGetValue(abs + EvictedLines(), out _rowSpans);
        }

        // =====================================================================
        // Commands
        // =====================================================================

        /// <summary>The commands in the scrollback, oldest first. Lines are numbers into the buffer as it
        /// is now, so use them at once.</summary>
        public CommandEntry[] GetCommands()
        {
            lock (_sync)
            {
                if (_term.IsAlternateScreen) return new CommandEntry[0];
                return _term.Marks.Find(_term.Primary, EvictedLines()).ToArray();
            }
        }

        /// <summary>The command whose line or output is at this point of the control, or null.</summary>
        public CommandEntry CommandAt(Point location)
        {
            CommandEntry[] commands = GetCommands();
            if (commands.Length == 0 || _cellHeight <= 0) return null;
            int abs;
            lock (_sync) { abs = AbsRowFor(Math.Max(0, Math.Min(_term.Rows - 1, location.Y / _cellHeight))); }
            for (int i = commands.Length - 1; i >= 0; i--)
                if (abs >= commands[i].Abs && abs < commands[i].EndAbs) return commands[i];
            return null;
        }

        /// <summary>What a command printed, without the prompt after it.</summary>
        public string GetCommandOutput(CommandEntry command)
        {
            if (command == null || command.EndAbs <= command.OutputAbs) return string.Empty;
            lock (_sync)
            {
                // A full scrollback drops lines at the top while a menu is open: the numbers move with it.
                long moved = Math.Max(0, EvictedLines() - command.Evicted);
                int from = (int)Math.Max(0, command.OutputAbs - moved);
                int to = (int)Math.Max(-1, command.EndAbs - moved - 1);
                if (to < from) return string.Empty;
                return _term.Screen.GetText(from, 0, to, int.MaxValue, false).TrimEnd();
            }
        }

        /// <summary>
        /// Scroll to the command above the top of the view, or below it, and return it. Going newer
        /// past the last one goes to the end of the output and returns null.
        /// </summary>
        public CommandEntry JumpToCommand(bool older)
        {
            CommandEntry[] commands = GetCommands();
            if (commands.Length == 0) return null;
            int history;
            lock (_sync) { history = _term.Primary.HistoryCount; }
            int top = history - Math.Min(_scrollOffset, history);
            CommandEntry target = null;
            if (older)
            {
                for (int i = commands.Length - 1; i >= 0; i--) if (commands[i].Abs < top) { target = commands[i]; break; }
                if (target == null) return null;
            }
            else
            {
                for (int i = 0; i < commands.Length; i++) if (commands[i].Abs > top) { target = commands[i]; break; }
            }
            // A command already on the last screen cannot be brought to the top: the end is shown.
            _scrollOffset = target == null ? 0 : Math.Max(0, history - target.Abs);
            UpdateScrollBar();
            InvalidateAll();
            return target;
        }

        /// <summary>Scroll so that the given absolute line is visible.</summary>
        public void ScrollToLine(int abs)
        {
            int history, rows;
            lock (_sync)
            {
                history = _term.IsAlternateScreen ? 0 : _term.Primary.HistoryCount;
                rows = _term.Rows;
            }
            int desiredOffset = history - abs + rows / 2;
            if (desiredOffset < 0) desiredOffset = 0;
            if (desiredOffset > history) desiredOffset = history;
            _scrollOffset = desiredOffset;
            UpdateScrollBar();
            InvalidateAll();
        }

        // =====================================================================
        // Cleanup
        // =====================================================================

        private void DisposeFonts()
        {
            // The GDI handles were made from these fonts and must go with them.
            DisposeFontHandles();

            if (_boldFont != null) { _boldFont.Dispose(); _boldFont = null; }
            if (_italicFont != null) { _italicFont.Dispose(); _italicFont = null; }
            if (_boldItalicFont != null) { _boldItalicFont.Dispose(); _boldItalicFont = null; }
            if (_font != null) { _font.Dispose(); _font = null; }
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                if (_renderTimer != null) { _renderTimer.Stop(); _renderTimer.Dispose(); }
                if (_blinkTimer != null) { _blinkTimer.Stop(); _blinkTimer.Dispose(); }
                if (_zoomTimer != null) { _zoomTimer.Stop(); _zoomTimer.Dispose(); }
                if (_announceTimer != null) { _announceTimer.Stop(); _announceTimer.Dispose(); }
                DisposeBackBuffer();
                DisposeFonts();
                DisposeCaches();
            }
            base.Dispose(disposing);
        }
    }
}
