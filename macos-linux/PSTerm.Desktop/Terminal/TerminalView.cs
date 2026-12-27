// PSTerm for macOS - TerminalView.cs
// Draws the shared emulator's screen and turns keys, mouse and paste into input.
//
// The Windows counterpart is src/Core/Render/TerminalControl.cs. The emulator,
// key encoder, colour palette, box-drawing table and paste filter are the same
// code on both; this file is only what Avalonia does differently from WinForms.

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Threading;
using Avalonia;
using Avalonia.Automation.Peers;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Input.Platform;
using Avalonia.Media;
using Avalonia.Media.Immutable;
using Avalonia.Threading;
using PSTerm.Render;
using PSTerm.Vt;
using AColor = Avalonia.Media.Color;
using DColor = System.Drawing.Color;
using VtColor = PSTerm.Vt.Color;

namespace PSTerm.Desktop.Terminal;

public sealed class TerminalView : Control, ITerminalSink
{
    private const double Padding = 6;

    private readonly object _sync = new();
    private readonly TerminalEmulator _term;
    private readonly KeyEncoder _keys;
    private TerminalPalette _palette = new();

    private Typeface _regular, _bold, _italic, _boldItalic;
    private string _fontFamily = Platform.MonoFont;
    private double _fontSize = 13;
    private readonly double _defaultFontSize = 13;
    private double _cellW = 8, _cellH = 16, _baseline = 12;

    // Lines scrolled back from the live screen; 0 follows the output.
    private int _scrollOffset;
    private long _lastScrolledLines;
    private double _wheelRemainder;

    // Selection, in absolute line and column; the end column is exclusive.
    private bool _hasSelection, _selecting, _rectangular;
    private int _selStartCol, _selEndCol;
    // The selection's rows are kept as "keys" (absolute row + lines dropped from the top so far), as
    // in the Windows control: once the scrollback is full each new line drops the oldest, and an
    // absolute row would then point at a different line.
    private long _selStartKey, _selEndKey;
    private long EvictedLines() => _term.Screen.ScrolledLines - _term.Screen.HistoryCount;
    private int SelStartAbs { get => (int)Math.Max(int.MinValue, _selStartKey - EvictedLines()); set => _selStartKey = value + EvictedLines(); }
    private int SelEndAbs { get => (int)Math.Max(int.MinValue, _selEndKey - EvictedLines()); set => _selEndKey = value + EvictedLines(); }
    private int _clickCount;
    // How the selection grows while the button is held: 0 by character, 1 by word (after a double click), 2 by line
    // (after a triple click). The word or line the click picked stays selected whichever way the pointer goes.
    private int _selMode;
    private long _modeStartKey, _modeEndKey;
    private int _modeStartCol, _modeEndCol;

    private int _renderQueued;
    private bool _focused;
    private bool _sizedOnce;
    private int _mouseButtonDown = -1;

    private readonly Dictionary<uint, IBrush> _brushes = new();

    /// <summary>Text for the host: typing, paste, and the emulator's own reports. May be raised on the
    /// session's reader thread (the emulator's answers to a device query), so the handler must not touch UI.</summary>
    public event Action<string>? Input;
    /// <summary>The emulator's answers to a device query, on the session's reader thread. Kept apart
    /// from Input so that they do not count as typing (which stops a paced paste).</summary>
    public event Action<string>? Reply;
    /// <summary>A paste the device did not ask to get bracketed. With a handler, the handler sends it
    /// (and may feed it in line by line); without one it goes to Input.</summary>
    public event Action<string>? Pasted;
    /// <summary>On the UI thread, when the grid size changes.</summary>
    public event Action<int, int>? GridResized;
    /// <summary>On the UI thread, the first time the view has a real size. Connect after this, so the
    /// program starts with the right window size.</summary>
    public event Action? Ready;
    /// <summary>On the UI thread, a paste of several lines without bracketed paste. Answer false to cancel.</summary>
    public Func<string, int, bool, System.Threading.Tasks.Task<bool>>? ConfirmPaste;
    public event Action? BellRang;

    /// <summary>Ctrl+C also sends Cisco's abort key (Ctrl+Shift+6) while a command is still printing.</summary>
    public bool CtrlCAbort { get; set; } = true;

    /// <summary>Option types the characters macOS gives it (the default, and what a German or French
    /// keyboard needs for @ { } [ ] |). When true it is Meta: Option+b sends ESC b.</summary>
    public bool OptionIsMeta { get; set; }

    public TerminalView(TerminalEmulator term, KeyEncoderSettings keySettings)
    {
        _term = term ?? throw new ArgumentNullException(nameof(term));
        _keys = new KeyEncoder(keySettings ?? new KeyEncoderSettings());
        Focusable = true;
        ClipToBounds = true;
        Cursor = new Cursor(StandardCursorType.Ibeam);
        _regular = _bold = _italic = _boldItalic = default;
        SetFont(_fontFamily, _fontSize);

        _term.Respond += s => { if (Reply != null) Reply(s); else Input?.Invoke(s); };
        _term.Bell += () => Dispatcher.UIThread.Post(() => BellRang?.Invoke());
        TellColours();
        _lastScrolledLines = _term.Screen.ScrolledLines;
    }

    public TerminalEmulator Terminal => _term;
    public object SyncRoot => _sync;

    // ---- keyword highlighting (the shared Highlighter, as on Windows) ----
    private PSTerm.Render.Highlighter? _highlighter;
    private int[] _rowMap = Array.Empty<int>();
    private char[] _rowChars = Array.Empty<char>();
    private bool _rowHasHits;

    /// <summary>The rules to paint keywords with; none or null switches highlighting off.</summary>
    public void SetHighlights(IList<PSTerm.Render.HighlightRule>? rules)
    {
        _highlighter = rules == null || rules.Count == 0 ? null : new PSTerm.Render.Highlighter(rules);
        InvalidateVisual();
    }

    public bool Highlighting => _highlighter != null;

    /// <summary>Which rule paints each cell of a row. Nothing is written to the screen: copying and logs are unchanged.</summary>
    private void MapHighlights(Line line, int cols)
    {
        _rowHasHits = false;
        var h = _highlighter;
        // A full-screen program (vi, a pager, top) draws its own colours.
        if (h == null || _term.IsAlternateScreen) return;
        int n = Math.Min(cols, line.Cells.Length);
        if (_rowMap.Length < n) { _rowMap = new int[n]; _rowChars = new char[n]; }
        for (int i = 0; i < n; i++)
        {
            char ch = line.Cells[i].Ch;
            _rowChars[i] = ch == '\0' || (line.Cells[i].Flags & CellFlags.WideTrail) != 0 ? ' ' : ch;
        }
        _rowHasHits = h.Map(new string(_rowChars, 0, n), _rowMap);
    }

    private void ResolveAt(Cell cell, int col, bool reversed, out DColor fore, out DColor back)
    {
        _palette.Resolve(cell, reversed, out fore, out back);
        if (_rowHasHits && col < _rowMap.Length && _rowMap[col] >= 0)
        {
            var rule = _highlighter!.Rule(_rowMap[col]);
            if (!rule.Fore.IsEmpty) fore = rule.Fore;
            if (!rule.Back.IsEmpty) back = rule.Back;
        }

        // A device can ask for text in a colour the terminal's own background swallows (black on a dark terminal, the
        // ANSI white of a light scheme on a light one). Only text on that background is moved: when the device sets the
        // background too, it chose the pair, and spaces, box and block characters and text hidden with SGR 8 keep
        // their colours as sent.
        if (_keepReadable && (cell.Flags & CellFlags.Invisible) == 0 && cell.Ch > ' ' && !(cell.Ch >= '\u2500' && cell.Ch <= '\u259F')
            && back.ToArgb() == _palette.Background.ToArgb())
            fore = TerminalPalette.Readable(fore, back);
    }

    private bool _keepReadable = true;

    /// <summary>Move text whose colour is too close to the terminal's background away from it, so it can be read.</summary>
    public bool KeepReadable
    {
        get => _keepReadable;
        set { if (_keepReadable == value) return; _keepReadable = value; InvalidateVisual(); }
    }
    public int Columns { get { lock (_sync) return _term.Cols; } }
    public int Rows { get { lock (_sync) return _term.Rows; } }
    public double FontSize => _fontSize;
    public TerminalPalette Palette { get => _palette; set { _palette = value ?? new TerminalPalette(); _brushes.Clear(); TellColours(); InvalidateVisual(); } }

    // A program that asks for the colours decides by them whether to draw for a dark or a light screen.
    private void TellColours()
    {
        if (_term == null) return;
        _term.ForegroundRgb = _palette.Foreground.ToArgb() & 0xFFFFFF;
        _term.BackgroundRgb = _palette.Background.ToArgb() & 0xFFFFFF;
    }

    // =====================================================================
    // Output: called on the session's reader thread
    // =====================================================================

    public void Feed(char[] buffer, int offset, int count)
    {
        lock (_sync) _term.Write(buffer, offset, count);
        Interlocked.Increment(ref _outputCount);
        QueueRender();
    }

    private long _outputCount;

    /// <summary>How many times output has arrived: the window compares it to light a background tab's activity light.</summary>
    public long OutputCount => Interlocked.Read(ref _outputCount);

    /// <summary>Show text of PSTerm's own in the terminal (a status line), not sent anywhere.</summary>
    /// <summary>Before a new connection on the same screen: what the last far end asked for is over.</summary>
    public void ResetRemoteModes()
    {
        lock (_sync) _term.ResetRemoteModes();
    }

    public void WriteLocal(string text)
    {
        lock (_sync) _term.Write(text);
        QueueRender();
    }

    private void QueueRender()
    {
        if (Interlocked.Exchange(ref _renderQueued, 1) != 0) return;
        // Background priority lets a burst of output be drawn once, not once per read.
        Dispatcher.UIThread.Post(() =>
        {
            Volatile.Write(ref _renderQueued, 0);
            KeepScrolledView();
            InvalidateVisual();
        }, DispatcherPriority.Background);
    }

    /// <summary>While scrolled back, new output must not move what is being read.</summary>
    private void KeepScrolledView()
    {
        lock (_sync)
        {
            long scrolled = _term.Screen.ScrolledLines;
            long added = scrolled - _lastScrolledLines;
            _lastScrolledLines = scrolled;
            if (_term.IsAlternateScreen) { _scrollOffset = 0; return; }
            if (_scrollOffset > 0 && added > 0)
                _scrollOffset = (int)Math.Min(_term.Screen.HistoryCount, _scrollOffset + added);
        }
    }

    // =====================================================================
    // Font and size
    // =====================================================================

    public void SetFont(string family, double size)
    {
        if (!string.IsNullOrWhiteSpace(family)) _fontFamily = family;
        _fontSize = Math.Clamp(size, 6, 72);
        var ff = new FontFamily(_fontFamily);
        _regular = new Typeface(ff, FontStyle.Normal, FontWeight.Normal);
        _bold = new Typeface(ff, FontStyle.Normal, FontWeight.Bold);
        _italic = new Typeface(ff, FontStyle.Italic, FontWeight.Normal);
        _boldItalic = new Typeface(ff, FontStyle.Italic, FontWeight.Bold);

        var probe = new FormattedText("MMMMMMMMMMMMMMMMMMMM", CultureInfo.InvariantCulture, FlowDirection.LeftToRight, _regular, _fontSize, Brushes.White);
        _cellW = probe.WidthIncludingTrailingWhitespace / 20.0;
        _cellH = Math.Ceiling(probe.Height);
        _baseline = probe.Baseline;
        UpdateGrid();
        InvalidateVisual();
    }

    public void ZoomBy(double delta) => SetFont(_fontFamily, _fontSize + delta);
    public void ResetZoom() => SetFont(_fontFamily, _defaultFontSize);

    protected override void OnSizeChanged(SizeChangedEventArgs e)
    {
        base.OnSizeChanged(e);
        UpdateGrid();
    }

    // ---- a fixed width (terminal.columns, as TerminalControl.FixedColumns on Windows) ----
    // The device is told that many columns whatever the window's width. A grid wider than the window
    // scrolls sideways: Shift + wheel, a sideways swipe, or by following the cursor out of view.

    private int _fixedColumns;
    private double _hOffset;
    private int _lastCursorX = -1;

    /// <summary>Columns of the terminal whatever the width of the window; 0 = as many as fit.</summary>
    public int FixedColumns
    {
        get => _fixedColumns;
        set
        {
            int v = Math.Clamp(value, 0, 500);
            if (v == _fixedColumns) return;
            _fixedColumns = v;
            _hOffset = 0;
            UpdateGrid();
        }
    }

    /// <summary>How far the view is scrolled to the right, in pixels.</summary>
    public double HorizontalOffset => _hOffset;

    private double MaxHorizontalOffset
    {
        get
        {
            int cols;
            lock (_sync) cols = _term.Cols;
            return Math.Max(0, Padding * 2 + cols * _cellW - Bounds.Width);
        }
    }

    /// <summary>Scroll sideways by a number of columns (positive: to the right).</summary>
    public void ScrollColumns(int columns)
    {
        double to = Math.Clamp(_hOffset + columns * _cellW, 0, MaxHorizontalOffset);
        if (to == _hOffset) return;
        _hOffset = to;
        InvalidateVisual();
    }

    /// <summary>Keep the cursor in view when it moves out of it sideways (called while drawing, under the lock).</summary>
    private void FollowCursor()
    {
        int x = _term.CursorX;
        if (x == _lastCursorX) return;
        _lastCursorX = x;
        double most = Math.Max(0, Padding * 2 + _term.Cols * _cellW - Bounds.Width);
        if (most <= 0) { _hOffset = 0; return; }
        double left = Padding + x * _cellW, right = left + _cellW;
        if (left < _hOffset + Padding) _hOffset = Math.Max(0, left - Padding - 8 * _cellW);
        else if (right > _hOffset + Bounds.Width - Padding) _hOffset = Math.Min(most, right + Padding + 8 * _cellW - Bounds.Width);
        _hOffset = Math.Clamp(_hOffset, 0, most);
    }

    private void UpdateGrid()
    {
        Size size = Bounds.Size;
        if (size.Width < 1 || size.Height < 1) return;
        int cols = _fixedColumns > 0 ? _fixedColumns : Math.Max(2, (int)Math.Floor((size.Width - Padding * 2) / _cellW));
        int rows = Math.Max(1, (int)Math.Floor((size.Height - Padding * 2) / _cellH));

        bool changed;
        lock (_sync)
        {
            changed = cols != _term.Cols || rows != _term.Rows;
            if (changed)
            {
                _term.Resize(cols, rows);
                _scrollOffset = Math.Min(_scrollOffset, _term.Screen.HistoryCount);
                _lastScrolledLines = _term.Screen.ScrolledLines;
            }
        }
        _hOffset = Math.Clamp(_hOffset, 0, Math.Max(0, Padding * 2 + cols * _cellW - size.Width));
        if (changed) GridResized?.Invoke(cols, rows);
        if (!_sizedOnce)
        {
            _sizedOnce = true;
            Ready?.Invoke();
        }
        InvalidateVisual();
    }

    // =====================================================================
    // Drawing
    // =====================================================================

    private IBrush BrushFor(DColor c)
    {
        uint key = (uint)c.ToArgb();
        if (!_brushes.TryGetValue(key, out IBrush? b))
        {
            b = new ImmutableSolidColorBrush(AColor.FromArgb(c.A == 0 ? (byte)255 : c.A, c.R, c.G, c.B));
            _brushes[key] = b;
        }
        return b;
    }

    public override void Render(DrawingContext ctx)
    {
        Rect bounds = new(Bounds.Size);
        ctx.FillRectangle(BrushFor(_palette.Background), bounds);

        lock (_sync)
        {
            ScreenBuffer screen = _term.Screen;
            int rows = _term.Rows, cols = _term.Cols;
            int history = screen.HistoryCount;
            int offset = Math.Min(_scrollOffset, history);
            int topAbs = history - offset;
            bool reversed = _term.ReverseVideo;
            if (_fixedColumns > 0) FollowCursor(); else _hOffset = 0;
            var shift = _hOffset > 0 ? ctx.PushTransform(Matrix.CreateTranslation(-_hOffset, 0)) : default(DrawingContext.PushedState?);

            var text = new System.Text.StringBuilder(cols);
            for (int r = 0; r < rows; r++)
            {
                int abs = topAbs + r;
                if (abs >= screen.TotalLines) break;
                Line line = screen.GetAbsolute(abs);
                Cell[] cells = line.Cells;
                int n = Math.Min(cells.Length, cols);
                double y = Padding + r * _cellH;
                MapHighlights(line, n);

                // Backgrounds first, in runs of one colour.
                int runStart = 0;
                DColor runBack = DColor.Empty;
                for (int c = 0; c <= n; c++)
                {
                    DColor back = DColor.Empty;
                    if (c < n)
                    {
                        ResolveAt(cells[c], c, reversed, out _, out back);
                        if (IsSelected(abs, c)) back = _palette.SelectionBackground;
                    }
                    if (c == n || back != runBack)
                    {
                        if (c > runStart && runBack != _palette.Background && runBack != DColor.Empty)
                            ctx.FillRectangle(BrushFor(runBack), new Rect(Padding + runStart * _cellW, y, (c - runStart) * _cellW + 0.5, _cellH));
                        runStart = c;
                        runBack = back;
                    }
                }

                // Text: plain characters in runs of the same look, anything else cell by cell so the
                // grid never drifts (wide glyphs, symbols from a fallback font, box drawing).
                int textStart = -1;
                DColor textFore = DColor.Empty;
                CellFlags textFlags = CellFlags.None;
                text.Clear();
                for (int c = 0; c <= n; c++)
                {
                    bool flush = c == n;
                    DColor fore = DColor.Empty, back = DColor.Empty;
                    Cell cell = default;
                    bool simple = false;
                    if (!flush)
                    {
                        cell = cells[c];
                        if ((cell.Flags & CellFlags.WideTrail) != 0) { flush = true; }
                        else
                        {
                            ResolveAt(cell, c, reversed, out fore, out back);
                            if (IsSelected(abs, c) && !_palette.SelectionForeground.IsEmpty) fore = _palette.SelectionForeground;
                            char ch = cell.Ch;
                            simple = (cell.Flags & CellFlags.WideLead) == 0 && ((ch > 0x20 && ch < 0x7f) || (ch >= 0xa1 && ch <= 0xff));
                        }
                    }

                    CellFlags look = cell.Flags & (CellFlags.Bold | CellFlags.Italic | CellFlags.Underline | CellFlags.DoubleUnderline | CellFlags.Strikethrough | CellFlags.Hyperlink);
                    bool sameRun = textStart >= 0 && simple && fore == textFore && look == textFlags;
                    if (textStart >= 0 && !sameRun)
                    {
                        DrawRun(ctx, text.ToString(), textStart, y, textFore, textFlags);
                        text.Clear();
                        textStart = -1;
                    }
                    if (flush || c >= n) continue;

                    if (simple)
                    {
                        if (textStart < 0) { textStart = c; textFore = fore; textFlags = look; }
                        text.Append(cell.Ch);
                        continue;
                    }

                    char single = cell.Ch;
                    if (single == ' ' || single == '\0')
                    {
                        // Blank, but an underline or strike still shows.
                        if ((look & (CellFlags.Underline | CellFlags.DoubleUnderline | CellFlags.Strikethrough)) != 0)
                            DrawDecorations(ctx, c, 1, y, fore, look);
                        continue;
                    }
                    int width = (cell.Flags & CellFlags.WideLead) != 0 ? 2 : 1;
                    Rect cellRect = new(Padding + c * _cellW, y, _cellW * width, _cellH);
                    if (!BoxGlyphs.Draw(ctx, single, cellRect, BrushFor(fore), fore, _palette.Background))
                        DrawRun(ctx, single.ToString(), c, y, fore, look);
                    else if ((look & (CellFlags.Underline | CellFlags.DoubleUnderline | CellFlags.Strikethrough)) != 0)
                        DrawDecorations(ctx, c, width, y, fore, look);
                }
            }

            DrawCursor(ctx, topAbs, offset);
            shift?.Dispose();
            DrawScrollIndicator(ctx, history, offset, rows);
            DrawSidewaysIndicator(ctx, cols);
        }
    }

    /// <summary>A thin bar along the bottom while the grid is wider than the window.</summary>
    private void DrawSidewaysIndicator(DrawingContext ctx, int cols)
    {
        double full = Padding * 2 + cols * _cellW;
        if (full <= Bounds.Width + 0.5) return;
        double trackW = Bounds.Width - 8;
        double thumbW = Math.Max(24, trackW * Bounds.Width / full);
        double left = 4 + (trackW - thumbW) * _hOffset / Math.Max(1, full - Bounds.Width);
        var thumb = new Rect(left, Bounds.Height - 7, thumbW, 4);
        ctx.DrawRectangle(new ImmutableSolidColorBrush(AColor.FromArgb(150, 160, 170, 190)), null, thumb, 2, 2);
    }

    private void DrawRun(DrawingContext ctx, string s, int col, double y, DColor fore, CellFlags look)
    {
        Typeface tf = (look & CellFlags.Bold) != 0
            ? ((look & CellFlags.Italic) != 0 ? _boldItalic : _bold)
            : ((look & CellFlags.Italic) != 0 ? _italic : _regular);
        var ft = new FormattedText(s, CultureInfo.InvariantCulture, FlowDirection.LeftToRight, tf, _fontSize, BrushFor(fore));
        ctx.DrawText(ft, new Point(Padding + col * _cellW, y));
        if ((look & (CellFlags.Underline | CellFlags.DoubleUnderline | CellFlags.Strikethrough | CellFlags.Hyperlink)) != 0)
            DrawDecorations(ctx, col, s.Length, y, fore, look);
    }

    private void DrawDecorations(DrawingContext ctx, int col, int count, double y, DColor fore, CellFlags look)
    {
        double x = Padding + col * _cellW, w = count * _cellW;
        double t = Math.Max(1, Math.Round(_fontSize / 13));
        IBrush b = BrushFor(fore);
        double under = Math.Min(y + _cellH - t, y + _baseline + 2);
        if ((look & (CellFlags.Underline | CellFlags.Hyperlink)) != 0) ctx.FillRectangle(b, new Rect(x, under, w, t));
        if ((look & CellFlags.DoubleUnderline) != 0)
        {
            ctx.FillRectangle(b, new Rect(x, under - 2 * t, w, t));
            ctx.FillRectangle(b, new Rect(x, under, w, t));
        }
        if ((look & CellFlags.Strikethrough) != 0) ctx.FillRectangle(b, new Rect(x, y + _cellH / 2, w, t));
    }

    private void DrawCursor(DrawingContext ctx, int topAbs, int offset)
    {
        if (!_term.CursorVisible) return;
        ScreenBuffer screen = _term.Screen;
        int abs = screen.HistoryCount + _term.CursorY;
        int row = abs - topAbs;
        if (row < 0 || row >= _term.Rows) return;
        int col = Math.Min(_term.CursorX, _term.Cols - 1);
        Line line = screen.GetAbsolute(abs);
        Cell cell = col < line.Cells.Length ? line.Cells[col] : Cell.Empty;
        int width = (cell.Flags & CellFlags.WideLead) != 0 ? 2 : 1;
        Rect r = new(Padding + col * _cellW, Padding + row * _cellH, _cellW * width, _cellH);

        if (_focused)
        {
            ctx.FillRectangle(BrushFor(_palette.CursorColor), r);
            char ch = cell.Ch;
            if (ch != ' ' && ch != '\0' && (cell.Flags & CellFlags.WideTrail) == 0)
            {
                if (!BoxGlyphs.Draw(ctx, ch, r, BrushFor(_palette.CursorTextColor), _palette.CursorTextColor, _palette.CursorColor))
                {
                    var ft = new FormattedText(ch.ToString(), CultureInfo.InvariantCulture, FlowDirection.LeftToRight,
                        (cell.Flags & CellFlags.Bold) != 0 ? _bold : _regular, _fontSize, BrushFor(_palette.CursorTextColor));
                    ctx.DrawText(ft, r.TopLeft);
                }
            }
        }
        else
        {
            ctx.DrawRectangle(new Pen(BrushFor(_palette.CursorColor), 1), r.Deflate(0.5));
        }
    }

    private void DrawScrollIndicator(DrawingContext ctx, int history, int offset, int rows)
    {
        if (offset <= 0 || history <= 0) return;
        double total = history + rows;
        double trackH = Bounds.Height - 8;
        double thumbH = Math.Max(24, trackH * rows / total);
        double top = 4 + (trackH - thumbH) * (history - offset) / history;
        var thumb = new Rect(Bounds.Width - 7, top, 4, thumbH);
        ctx.DrawRectangle(new ImmutableSolidColorBrush(AColor.FromArgb(150, 160, 170, 190)), null, thumb, 2, 2);
    }

    // =====================================================================
    // Selection
    // =====================================================================

    private bool IsSelected(int abs, int col)
    {
        if (!_hasSelection) return false;
        Normalize(out int sa, out int sc, out int ea, out int ec);
        if (abs < sa || abs > ea) return false;
        if (_rectangular) return col >= Math.Min(sc, ec) && col < Math.Max(sc, ec);
        if (sa == ea) return col >= sc && col < ec;
        if (abs == sa) return col >= sc;
        if (abs == ea) return col < ec;
        return true;
    }

    private void Normalize(out int sa, out int sc, out int ea, out int ec)
    {
        if (SelStartAbs < SelEndAbs || (SelStartAbs == SelEndAbs && _selStartCol <= _selEndCol))
        { sa = SelStartAbs; sc = _selStartCol; ea = SelEndAbs; ec = _selEndCol; }
        else
        { sa = SelEndAbs; sc = _selEndCol; ea = SelStartAbs; ec = _selStartCol; }
        if (_rectangular)
        {
            int lo = Math.Min(_selStartCol, _selEndCol), hi = Math.Max(_selStartCol, _selEndCol);
            sc = lo; ec = hi;
        }        // Rows that have been dropped from the scrollback since they were selected.
        if (sa < 0) { sa = 0; if (!_rectangular) sc = 0; }
    }

    public bool HasSelection => _hasSelection;

    public string GetSelectedText()
    {
        if (!_hasSelection) return string.Empty;
        lock (_sync)
        {
            Normalize(out int sa, out int sc, out int ea, out int ec);
            if (ea < 0) return string.Empty;   // all of it has been dropped from the scrollback
            string s = _term.Screen.GetText(sa, sc, ea, ec, _rectangular);
            return s.Replace("\r\n", "\n");
        }
    }

    // =====================================================================
    // Find in the scrollback (TerminalControl.SearchStep on Windows; here the match is
    // selected, so it can be seen and copied)
    // =====================================================================

    /// <summary>
    /// The next match before (<paramref name="older"/>) or after the position given, going round the
    /// scrollback once. Start with <paramref name="fromAbs"/> = TotalLines to search back from the newest
    /// line. A line that wrapped is searched with its continuation. Returns the match, which one it is
    /// counted from the oldest, and how many there are; Count is 0 when there is none, and Error then
    /// says why when the pattern could not be used.
    /// </summary>
    public (TextMatch Match, int Position, int Count, string? Error) FindText(string needle, int fromAbs, int fromCol, bool older, bool matchCase, bool regex)
    {
        lock (_sync)
        {
            var hits = ScrollbackSearch.FindAll(_term.Screen, needle, matchCase, regex, out string? error);
            if (hits.Count == 0) return (default, 0, 0, error);
            int index = older ? hits.Count - 1 : 0;
            for (int n = 0; n < hits.Count; n++)
            {
                int i = older ? hits.Count - 1 - n : n;
                int order = hits[i].StartAbs != fromAbs ? hits[i].StartAbs.CompareTo(fromAbs) : hits[i].StartCol.CompareTo(fromCol);
                if (older ? order < 0 : order > 0) { index = i; break; }
            }
            return (hits[index], index + 1, hits.Count, error);
        }
    }

    /// <summary>Select a match and scroll it into the middle of the view.</summary>
    public void ShowMatch(TextMatch match)
    {
        lock (_sync)
        {
            _rectangular = false;
            SelStartAbs = match.StartAbs; _selStartCol = match.StartCol;
            SelEndAbs = match.EndAbs; _selEndCol = match.EndCol;
            _hasSelection = true;
            int history = _term.IsAlternateScreen ? 0 : _term.Screen.HistoryCount;
            int rows = _term.Rows;
            int top = history - Math.Min(_scrollOffset, history);
            // Only scroll when the match is not on screen already.
            if (match.StartAbs < top || match.StartAbs >= top + rows)
                _scrollOffset = Math.Clamp(history - match.StartAbs + rows / 2, 0, history);
        }
        InvalidateVisual();
    }

    /// <summary>Total lines (scrollback and screen), the starting point of a search back from the end.</summary>
    public int TotalLines { get { lock (_sync) return _term.Screen.TotalLines; } }

    public void ClearSelection()
    {
        if (!_hasSelection) return;
        _hasSelection = false;
        InvalidateVisual();
    }

    public void SelectAll()
    {
        lock (_sync)
        {
            _rectangular = false;
            SelStartAbs = 0; _selStartCol = 0;
            SelEndAbs = _term.Screen.TotalLines - 1; _selEndCol = _term.Cols;
            _hasSelection = true;
        }
        InvalidateVisual();
    }

    private (int abs, int col) HitTest(Point p, bool roundToNearestEdge)
    {
        lock (_sync)
        {
            int history = _term.Screen.HistoryCount;
            int topAbs = history - Math.Min(_scrollOffset, history);
            int row = (int)Math.Floor((p.Y - Padding) / _cellH);
            row = Math.Clamp(row, 0, _term.Rows - 1);
            double fx = (p.X + _hOffset - Padding) / _cellW;
            int col = roundToNearestEdge ? (int)Math.Round(fx) : (int)Math.Floor(fx);
            col = Math.Clamp(col, 0, _term.Cols);
            return (Math.Min(topAbs + row, _term.Screen.TotalLines - 1), col);
        }
    }

    private static bool IsWordChar(char ch) => char.IsLetterOrDigit(ch) || "-_.:/@%+~#".IndexOf(ch) >= 0;

    /// <summary>
    /// What a double click (mode 1, a word) or a triple click (mode 2, a line, with the rows it wraps over) takes at a
    /// position, as absolute rows and columns; the end column is exclusive. Over a space or a bracket a word click takes
    /// just that cell. False when there is nothing to take (an empty line). Call with _sync held.
    /// </summary>
    private bool RangeFor(int mode, int abs, int col, out int startAbs, out int startCol, out int endAbs, out int endCol)
    {
        startAbs = endAbs = abs; startCol = endCol = 0;
        var screen = _term.Screen;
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

        Cell[] cells = screen.GetAbsolute(abs).Cells;
        if (col >= cells.Length) col = cells.Length - 1;
        if (col < 0) return false;
        if (!IsWordChar(cells[col].Ch)) { startCol = col; endCol = col + 1; return true; }
        int s = col, e = col;
        while (s > 0 && IsWordChar(cells[s - 1].Ch)) s--;
        while (e < cells.Length - 1 && IsWordChar(cells[e + 1].Ch)) e++;
        startCol = s; endCol = e + 1;
        return true;
    }

    /// <summary>Select the word (mode 1) or line (mode 2) at a position and go on by words or lines while the button is held.</summary>
    private bool SelectRangeAt(int mode, int abs, int col)
    {
        lock (_sync)
        {
            if (!RangeFor(mode, abs, col, out int sa, out int sc, out int ea, out int ec)) return false;
            SelStartAbs = sa; _selStartCol = sc;
            SelEndAbs = ea; _selEndCol = ec;
            _modeStartKey = _selStartKey; _modeStartCol = sc;
            _modeEndKey = _selEndKey; _modeEndCol = ec;
            _selMode = mode;
            _rectangular = false;
            _hasSelection = true;
            return true;
        }
    }

    private void SelectWordAt(int abs, int col) => SelectRangeAt(1, abs, col);

    /// <summary>The pointer moved with the button down after a double or triple click: the word or line under it joins in.</summary>
    private void ExtendSelection(int abs, int col)
    {
        lock (_sync)
        {
            RangeFor(_selMode, abs, Math.Min(col, _term.Cols - 1), out int sa, out int sc, out int ea, out int ec);
            long evicted = EvictedLines();
            long pointerStart = sa + evicted, pointerEnd = ea + evicted;
            bool before = pointerStart < _modeStartKey || (pointerStart == _modeStartKey && sc < _modeStartCol);
            if (before)
            {
                _selStartKey = _modeEndKey; _selStartCol = _modeEndCol;
                _selEndKey = pointerStart; _selEndCol = sc;
            }
            else
            {
                _selStartKey = _modeStartKey; _selStartCol = _modeStartCol;
                _selEndKey = pointerEnd; _selEndCol = ec;
            }
            _hasSelection = true;
        }
    }

    // =====================================================================
    // Mouse
    // =====================================================================

    private bool MouseReporting(KeyModifiers mods)
    {
        // Shift keeps selection available while a program has the mouse, as in other terminals.
        lock (_sync) return _term.Mouse != MouseMode.Off && (mods & KeyModifiers.Shift) == 0;
    }

    private static TermModifiers ToTermMods(KeyModifiers m)
    {
        TermModifiers t = TermModifiers.None;
        if ((m & KeyModifiers.Shift) != 0) t |= TermModifiers.Shift;
        if ((m & KeyModifiers.Alt) != 0) t |= TermModifiers.Alt;
        if ((m & KeyModifiers.Control) != 0) t |= TermModifiers.Control;
        return t;
    }

    private void ReportMouse(int button, bool press, Point p, KeyModifiers mods)
    {
        var (abs, col) = HitTest(p, false);
        string? seq;
        lock (_sync)
        {
            int row = abs - _term.Screen.HistoryCount;
            if (row < 0) return;
            seq = KeyEncoder.EncodeMouse(_term.Mouse, _term.MouseEncode, button, press, Math.Min(col, _term.Cols - 1), row, ToTermMods(mods));
        }
        if (seq != null) Input?.Invoke(seq);
    }

    protected override void OnPointerPressed(PointerPressedEventArgs e)
    {
        base.OnPointerPressed(e);
        Focus();
        var point = e.GetCurrentPoint(this);
        Point p = point.Position;

        if (point.Properties.IsRightButtonPressed && !MouseReporting(e.KeyModifiers))
        {
            // Settings > Terminal > Right click; "Menu" leaves it to the context menu.
            if (RightClick != "Menu") { DoRightClick(); e.Handled = true; }
            return;
        }

        if (MouseReporting(e.KeyModifiers))
        {
            int button = point.Properties.IsLeftButtonPressed ? 0 : point.Properties.IsMiddleButtonPressed ? 1 : 2;
            _mouseButtonDown = button;
            ReportMouse(button, true, p, e.KeyModifiers);
            e.Pointer.Capture(this);
            e.Handled = true;
            return;
        }

        if (!point.Properties.IsLeftButtonPressed) return;

        _clickCount = e.ClickCount;
        var (abs, col) = HitTest(p, _clickCount == 1);
        _selMode = 0;
        // A double click takes the word, a triple click the whole line (the rows a device wrapped are one line);
        // holding the button and dragging goes on by words or lines.
        if (_clickCount >= 2 && SelectRangeAt(_clickCount == 2 ? 1 : 2, abs, _clickCount == 2 ? HitTest(p, false).col : 0))
        {
            _selecting = true;
            e.Pointer.Capture(this);
        }
        else
        {
            _rectangular = _clickCount == 1 && (e.KeyModifiers & KeyModifiers.Alt) != 0;
            SelStartAbs = SelEndAbs = abs;
            _selStartCol = _selEndCol = col;
            _hasSelection = false;
            _selecting = true;
            e.Pointer.Capture(this);
        }
        InvalidateVisual();
        e.Handled = true;
    }

    protected override void OnPointerMoved(PointerEventArgs e)
    {
        base.OnPointerMoved(e);
        Point p = e.GetPosition(this);

        if (_mouseButtonDown >= 0)
        {
            MouseMode mode;
            lock (_sync) mode = _term.Mouse;
            if (mode == MouseMode.ButtonDrag || mode == MouseMode.AnyMotion)
                ReportMouse(_mouseButtonDown + 32, true, p, e.KeyModifiers);
            return;
        }

        if (!_selecting) return;
        var (abs, col) = HitTest(p, true);

        // Dragging past the top or bottom scrolls the scrollback along.
        if (p.Y < 0) ScrollLines(1);
        else if (p.Y > Bounds.Height) ScrollLines(-1);

        if (_selMode != 0)
        {
            ExtendSelection(abs, HitTest(p, false).col);
            InvalidateVisual();
            return;
        }

        SelEndAbs = abs;
        _selEndCol = col;
        _hasSelection = SelEndAbs != SelStartAbs || _selEndCol != _selStartCol;
        InvalidateVisual();
    }

    protected override void OnPointerReleased(PointerReleasedEventArgs e)
    {
        base.OnPointerReleased(e);
        if (_mouseButtonDown >= 0)
        {
            ReportMouse(_mouseButtonDown, false, e.GetPosition(this), e.KeyModifiers);
            _mouseButtonDown = -1;
            e.Pointer.Capture(null);
            e.Handled = true;
            return;
        }
        if (_selecting)
        {
            _selecting = false;
            _selMode = 0;
            e.Pointer.Capture(null);
            if (CopyOnSelect && _hasSelection) CopySelection();
        }
    }

    /// <summary>What a right click does: Menu, CopyOrPaste (as Windows Terminal), CopyAndPaste (as PuTTY) or Paste.</summary>
    public string RightClick { get; set; } = "Menu";

    /// <summary>Put the selection on the clipboard as soon as the mouse button is let go.</summary>
    public bool CopyOnSelect { get; set; }

    public void DoRightClick()
    {
        switch (RightClick)
        {
            case "CopyOrPaste":
                if (_hasSelection) { CopySelection(); ClearSelection(); }
                else PasteClipboard();
                break;
            case "CopyAndPaste":
                if (_hasSelection)
                {
                    string text = GetSelectedText();
                    CopySelection();
                    ClearSelection();
                    PasteText(text);
                }
                else PasteClipboard();
                break;
            case "Paste":
                PasteClipboard();
                break;
        }
    }

    protected override void OnPointerWheelChanged(PointerWheelEventArgs e)
    {
        base.OnPointerWheelChanged(e);
        // Sideways, while the grid is wider than the window: a sideways swipe, or Shift + wheel.
        double sideways = Math.Abs(e.Delta.X) > Math.Abs(e.Delta.Y) ? e.Delta.X : (e.KeyModifiers & KeyModifiers.Shift) != 0 ? e.Delta.Y : 0;
        if (sideways != 0 && MaxHorizontalOffset > 0)
        {
            _hOffset = Math.Clamp(_hOffset - sideways * 3 * _cellW, 0, MaxHorizontalOffset);
            InvalidateVisual();
            e.Handled = true;
            return;
        }
        _wheelRemainder += e.Delta.Y * 3;
        int lines = (int)_wheelRemainder;
        if (lines == 0) { e.Handled = true; return; }
        _wheelRemainder -= lines;

        bool alt;
        lock (_sync) alt = _term.IsAlternateScreen;

        if (MouseReporting(e.KeyModifiers))
        {
            int button = lines > 0 ? 64 : 65;
            for (int i = 0; i < Math.Min(Math.Abs(lines), 5); i++) ReportMouse(button, true, e.GetPosition(this), e.KeyModifiers);
        }
        else if (alt && _term.AlternateScroll)
        {
            // A full-screen program (less, vi, a pager) gets arrow keys, as in Terminal.app.
            TermKey key = lines > 0 ? TermKey.Up : TermKey.Down;
            string? seq = EncodeKey(key, '\0', TermModifiers.None);
            if (seq != null) for (int i = 0; i < Math.Abs(lines); i++) Input?.Invoke(seq);
        }
        else
        {
            ScrollLines(lines);
        }
        e.Handled = true;
    }

    // =====================================================================
    // Scrolling
    // =====================================================================

    public void ScrollLines(int lines)
    {
        lock (_sync)
        {
            if (_term.IsAlternateScreen) { _scrollOffset = 0; return; }
            _scrollOffset = Math.Clamp(_scrollOffset + lines, 0, _term.Screen.HistoryCount);
        }
        InvalidateVisual();
    }

    public void ScrollToBottom()
    {
        if (_scrollOffset == 0) return;
        _scrollOffset = 0;
        InvalidateVisual();
    }

    public void ScrollToTop()
    {
        lock (_sync) _scrollOffset = _term.Screen.HistoryCount;
        InvalidateVisual();
    }

    /// <summary>Reset the terminal: clear the screen, the scrollback and any stuck modes or colours.</summary>
    public void ResetTerminal()
    {
        lock (_sync)
        {
            _term.HardReset();
            _term.Primary.ClearHistory();
            _scrollOffset = 0;
            _hasSelection = false;
            _lastScrolledLines = _term.Screen.ScrolledLines;
        }
        InvalidateVisual();
    }

    public void ClearScrollback()
    {
        lock (_sync)
        {
            _term.Primary.ClearHistory();
            _scrollOffset = 0;
            _hasSelection = false;
            _lastScrolledLines = _term.Screen.ScrolledLines;
        }
        InvalidateVisual();
    }

    // =====================================================================
    // Focus
    // =====================================================================

    // ---- for screen readers (Accessibility.cs) ----

    protected override Avalonia.Automation.Peers.AutomationPeer OnCreateAutomationPeer() => new PSTerm.Desktop.Chrome.TerminalPeer(this);

    /// <summary>The text on the screen now, without the empty rows below it.</summary>
    public string ScreenText()
    {
        try
        {
            lock (_sync)
            {
                var screen = _term.Screen;
                int first = screen.HistoryCount, last = _term.Rows - 1;
                while (last >= 0 && screen.GetLineText(first + last).TrimEnd().Length == 0) last--;
                var sb = new System.Text.StringBuilder();
                for (int r = 0; r <= last && sb.Length <= 60000; r++)
                {
                    if (r > 0) sb.Append('\n');
                    sb.Append(screen.GetLineText(first + r).TrimEnd());
                }
                return sb.ToString();
            }
        }
        catch (Exception) { return ""; }
    }

    // ---- new output for screen readers (TerminalControl.TakeNewOutput on Windows) ----
    // Off by default. While off there is no timer and nothing is looked at.

    /// <summary>Whether this system can be told to speak. Avalonia passes a live region on to macOS
    /// (VoiceOver) only; its Linux accessibility has no announcements.</summary>
    internal static bool CanAnnounce = OperatingSystem.IsMacOS();

    private bool _announceOutput;
    private DispatcherTimer? _announceTimer;   // runs only while this terminal has the keyboard
    private long _announceFrom;                // first line (buffer row + lines dropped) not announced yet
    private string _announcedLine = "";        // what the cursor line said when it was last announced
    private long _announcedOutput;
    private long _typedAt = -60000;

    /// <summary>Tell the screen reader about new output, at most once a second, while this terminal has the
    /// keyboard. Password prompts are never announced.</summary>
    public bool AnnounceOutput
    {
        get => _announceOutput;
        set { _announceOutput = value && CanAnnounce; WatchOutput(_announceOutput && _focused); }
    }

    private void WatchOutput(bool watch)
    {
        if (watch == (_announceTimer != null)) return;
        if (!watch) { _announceTimer!.Stop(); _announceTimer = null; return; }
        SkipAnnouncement();
        _announceTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
        _announceTimer.Tick += (_, _) => AnnounceTick();
        _announceTimer.Start();
    }

    private void AnnounceTick()
    {
        if (OutputCount == _announcedOutput) return;
        // Output nobody is looking at is not read out later.
        if (TopLevel.GetTopLevel(this) is Window { IsActive: false }) { SkipAnnouncement(); return; }
        string text = TakeNewOutput();
        if (text.Length > 0 && ControlAutomationPeer.CreatePeerForElement(this) is PSTerm.Desktop.Chrome.TerminalPeer peer) peer.Announce(text);
    }

    private void SkipAnnouncement()
    {
        _announcedOutput = OutputCount;
        lock (_sync)
        {
            var screen = _term.Screen;
            _announceFrom = screen.ScrolledLines + _term.CursorY;
            _announcedLine = WholeLine(screen, screen.HistoryCount + _term.CursorY);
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

    /// <summary>
    /// The output that arrived since the last call, as it is to be announced: whole lines, and the line at the
    /// cursor once nothing has been typed for a moment (a screen reader speaks typed keys itself). At most the
    /// last twenty lines. Nothing from a full-screen program.
    /// </summary>
    public string TakeNewOutput()
    {
        _announcedOutput = OutputCount;
        lock (_sync)
        {
            if (_term.IsAlternateScreen) return "";
            var screen = _term.Screen;
            long evicted = screen.ScrolledLines - screen.HistoryCount;
            long cursor = screen.ScrolledLines + _term.CursorY;
            // The screen was cleared or reset: start again from here.
            if (cursor < _announceFrom) { _announceFrom = cursor; _announcedLine = ""; }
            long from = Math.Max(Math.Max(_announceFrom, evicted), cursor - 20);

            var lines = new System.Collections.Generic.List<string>();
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
            if (Environment.TickCount64 - _typedAt >= 1500)
            {
                // A prompt like the one before is new when it is on a new line.
                if ((cursor != _announceFrom || last != _announcedLine) && last.Length > 0 && !PSTerm.Io.SessionLogger.IsPasswordPrompt(last)) lines.Add(last);
                _announcedLine = last;
            }
            else if (cursor != _announceFrom) _announcedLine = "";
            _announceFrom = cursor;

            string text = string.Join("\n", lines);
            return text.Length > 1500 ? text.Substring(text.Length - 1500) : text;
        }
    }

    protected override void OnDetachedFromVisualTree(VisualTreeAttachmentEventArgs e)
    {
        base.OnDetachedFromVisualTree(e);
        WatchOutput(false);
    }

    protected override void OnGotFocus(FocusChangedEventArgs e)
    {
        base.OnGotFocus(e);
        _focused = true;
        WatchOutput(_announceOutput);
        bool report;
        lock (_sync) report = _term.FocusReporting;
        if (report) Input?.Invoke("\x1b[I");
        InvalidateVisual();
    }

    protected override void OnLostFocus(FocusChangedEventArgs e)
    {
        base.OnLostFocus(e);
        _focused = false;
        WatchOutput(false);
        bool report;
        lock (_sync) report = _term.FocusReporting;
        if (report) Input?.Invoke("\x1b[O");
        InvalidateVisual();
    }

    // =====================================================================
    // Keyboard
    // =====================================================================

    private string? EncodeKey(TermKey key, char ch, TermModifiers mods)
    {
        bool appCursor, appKeypad;
        lock (_sync) { appCursor = _term.ApplicationCursorKeys; appKeypad = _term.ApplicationKeypad; }
        return _keys.Encode(key, ch, mods, appCursor, appKeypad);
    }

    private void SendTyped(string seq)
    {
        _typedAt = Environment.TickCount64;
        ScrollToBottom();
        ClearSelection();
        Input?.Invoke(seq);
    }

    protected override void OnKeyDown(KeyEventArgs e)
    {
        base.OnKeyDown(e);
        if (e.Handled) return;
        KeyModifiers m = e.KeyModifiers;

        // Command is the Mac's own: the menu and the window handle Cmd shortcuts, the device never sees them.
        if ((m & KeyModifiers.Meta) != 0) return;

        bool shift = (m & KeyModifiers.Shift) != 0;
        bool ctrl = (m & KeyModifiers.Control) != 0;
        bool alt = (m & KeyModifiers.Alt) != 0;

        if (shift && !ctrl && !alt)
        {
            switch (e.Key)
            {
                case Key.PageUp: ScrollLines(Rows - 1); e.Handled = true; return;
                case Key.PageDown: ScrollLines(-(Rows - 1)); e.Handled = true; return;
                case Key.Home: ScrollToTop(); e.Handled = true; return;
                case Key.End: ScrollToBottom(); e.Handled = true; return;
            }
        }

        TermModifiers mods = ToTermMods(m);
        // Option types characters unless it is Meta: then only the key's own modifiers count.
        if (alt && !OptionIsMeta) mods &= ~TermModifiers.Alt;

        TermKey key = MapKey(e.Key);
        if (key != TermKey.None)
        {
            string? seq = EncodeKey(key, '\0', mods);
            if (seq != null) { SendTyped(seq); e.Handled = true; }
            return;
        }

        // Ctrl+key: the Mac delivers no character for it, so it is made from the key.
        if (ctrl)
        {
            // Cisco's abort key is Ctrl+Shift+6 (0x1E). Recognised by the 6 key itself, shifted or not,
            // so it works on keyboards where ^ is somewhere else (German, French).
            if (e.PhysicalKey == PhysicalKey.Digit6 || e.Key == Key.D6)
            {
                SendTyped("\x1e"); e.Handled = true; return;
            }

            char ch = CtrlChar(e);
            if (ch != '\0')
            {
                string? seq = EncodeKey(ch == ' ' ? TermKey.Space : TermKey.Char, ch, mods & ~TermModifiers.Shift);
                if (seq == "\x03" && CtrlCAbort && CommandLooksRunning()) seq += "\x1e";
                if (seq != null) { SendTyped(seq); e.Handled = true; }
            }
            return;
        }

        // Option as Meta: ESC followed by the key's plain character.
        if (alt && OptionIsMeta)
        {
            char ch = PlainChar(e, shift);
            if (ch != '\0')
            {
                string? seq = EncodeKey(TermKey.Char, ch, TermModifiers.Alt);
                if (seq != null) { SendTyped(seq); e.Handled = true; }
            }
        }
        // Everything else arrives as text (OnTextInput), with dead keys and input methods applied.
    }

    protected override void OnTextInput(TextInputEventArgs e)
    {
        base.OnTextInput(e);
        if (e.Handled || string.IsNullOrEmpty(e.Text)) return;
        var sb = new System.Text.StringBuilder(e.Text.Length);
        foreach (char ch in e.Text)
        {
            // Keys (Enter, Tab, Backspace...) were sent from OnKeyDown.
            if (ch < 0x20 || ch == 0x7f) continue;
            sb.Append(ch);
        }
        if (sb.Length > 0) SendTyped(sb.ToString());
        e.Handled = true;
    }

    private static char CtrlChar(KeyEventArgs e)
    {
        Key k = e.Key;
        if (k >= Key.A && k <= Key.Z) return (char)('a' + (k - Key.A));
        if (k == Key.Space) return ' ';
        if (k >= Key.D2 && k <= Key.D8) return (char)('0' + (k - Key.D0));
        switch (e.PhysicalKey)
        {
            case PhysicalKey.BracketLeft: return '[';
            case PhysicalKey.BracketRight: return ']';
            case PhysicalKey.Backslash: return '\\';
            case PhysicalKey.Minus: return '_';
            case PhysicalKey.Slash: return '_';
        }
        return '\0';
    }

    private static char PlainChar(KeyEventArgs e, bool shift)
    {
        Key k = e.Key;
        if (k >= Key.A && k <= Key.Z) { char c = (char)('a' + (k - Key.A)); return shift ? char.ToUpperInvariant(c) : c; }
        if (k >= Key.D0 && k <= Key.D9 && !shift) return (char)('0' + (k - Key.D0));
        switch (k)
        {
            case Key.OemPeriod: return shift ? '>' : '.';
            case Key.OemComma: return shift ? '<' : ',';
            case Key.OemMinus: return shift ? '_' : '-';
            case Key.OemQuestion: return shift ? '?' : '/';
        }
        return '\0';
    }

    private static TermKey MapKey(Key k) => k switch
    {
        Key.Up => TermKey.Up,
        Key.Down => TermKey.Down,
        Key.Left => TermKey.Left,
        Key.Right => TermKey.Right,
        Key.Home => TermKey.Home,
        Key.End => TermKey.End,
        Key.Insert => TermKey.Insert,
        Key.Delete => TermKey.Delete,
        Key.PageUp => TermKey.PageUp,
        Key.PageDown => TermKey.PageDown,
        Key.Back => TermKey.Backspace,
        Key.Tab => TermKey.Tab,
        Key.Enter => TermKey.Enter,
        Key.Escape => TermKey.Escape,
        Key.F1 => TermKey.F1, Key.F2 => TermKey.F2, Key.F3 => TermKey.F3, Key.F4 => TermKey.F4,
        Key.F5 => TermKey.F5, Key.F6 => TermKey.F6, Key.F7 => TermKey.F7, Key.F8 => TermKey.F8,
        Key.F9 => TermKey.F9, Key.F10 => TermKey.F10, Key.F11 => TermKey.F11, Key.F12 => TermKey.F12,
        Key.F13 => TermKey.F13, Key.F14 => TermKey.F14, Key.F15 => TermKey.F15, Key.F16 => TermKey.F16,
        Key.F17 => TermKey.F17, Key.F18 => TermKey.F18, Key.F19 => TermKey.F19, Key.F20 => TermKey.F20,
        _ => TermKey.None
    };

    /// <summary>True when the last line is not a prompt: something is still printing.</summary>
    private bool CommandLooksRunning()
    {
        lock (_sync)
        {
            if (_term.IsAlternateScreen) return false;
            ScreenBuffer screen = _term.Screen;
            string line = screen.GetLineText(screen.HistoryCount + _term.CursorY).TrimEnd();
            if (line.Length == 0) return true;
            char last = line[line.Length - 1];
            return !(last == '>' || last == '#' || last == '$' || last == '%' || last == ']' || last == ')');
        }
    }

    // =====================================================================
    // Clipboard
    // =====================================================================

    public async void CopySelection()
    {
        string text = GetSelectedText();
        if (text.Length == 0) return;
        IClipboard? cb = TopLevel.GetTopLevel(this)?.Clipboard;
        if (cb != null) await cb.SetTextAsync(text);
    }

    public async void PasteClipboard()
    {
        IClipboard? cb = TopLevel.GetTopLevel(this)?.Clipboard;
        if (cb == null) return;
        string? text = await cb.TryGetTextAsync();
        if (!string.IsNullOrEmpty(text)) PasteText(text);
    }

    public async void PasteText(string raw)
    {
        string text = PSTerm.Vt.PasteText.Prepare(raw);
        if (text.Length == 0) return;

        bool bracketed;
        lock (_sync) bracketed = _term.BracketedPaste;

        // A pasted line break is an Enter. The question is offered under bracketed paste too: the far
        // end turns that mode on, and must not switch off the warning about "reload" by doing so.
        if (ConfirmPaste != null && !await ConfirmPaste(text, PSTerm.Vt.PasteText.CountLines(text), bracketed)) return;

        if (!bracketed && Pasted != null)
        {
            ScrollToBottom();
            ClearSelection();
            Pasted(text);
            return;
        }
        SendTyped(bracketed ? "\x1b[200~" + text + "\x1b[201~" : text);
    }

    /// <summary>
    /// Send lines written elsewhere (the scratchpad) as a paste of whole lines: the same clean-up, question and
    /// pacing, and an Enter after the last one. False when there is nothing to send or the question is refused.
    /// </summary>
    public async System.Threading.Tasks.Task<bool> SendLines(string raw)
    {
        string text = PSTerm.Vt.PasteText.Prepare(raw).TrimEnd('\r');
        if (text.Length == 0) return false;

        bool bracketed;
        lock (_sync) bracketed = _term.BracketedPaste;

        // Every line runs, under bracketed paste too: the last Enter follows the closing marker.
        string asked = text + "\r";
        if (ConfirmPaste != null && !await ConfirmPaste(asked, PSTerm.Vt.PasteText.CountLines(asked), false)) return false;

        if (!bracketed && Pasted != null)
        {
            ScrollToBottom();
            ClearSelection();
            Pasted(asked);
        }
        else SendTyped(bracketed ? "\x1b[200~" + text + "\x1b[201~\r" : asked);
        return true;
    }
}
