// PSTerm for macOS and Linux - RibbonBar.cs
// The toolbar of the Windows build (src/Core/Render/Ribbon.cs): an icon above each caption,
// the buttons gathered into labelled groups with a line between groups, toggles that stay
// pressed, drop-down buttons with a small chevron, and a "more" button that holds whatever
// does not fit the width of the window. Drawn by hand, as on Windows, so it looks the same.

using System;
using System.Linq;
using System.Collections.Generic;
using System.Globalization;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Media;

using Avalonia.Automation.Peers;

namespace PSTerm.Desktop.Chrome;

public sealed class RibbonItem
{
    public string Key = "";
    public string Text = "";
    public string Icon = "";
    public string Tip = "";
    public string Group = "";
    public bool Enabled = true;
    /// <summary>Shows a drop-down chevron; the host opens a menu when clicked.</summary>
    public bool DropDown;
    /// <summary>A toggle that stays pressed while on.</summary>
    public bool Toggle;
    public bool Checked;

    internal Rect Bounds;
    /// <summary>Does not fit at the current width and is in the "more" menu.</summary>
    internal bool Overflowed;
}

public sealed class RibbonBar : Control
{
    private readonly List<RibbonItem> _items = new();
    private RibbonItem? _hot;
    private RibbonItem? _pressed;
    private readonly RibbonItem _more = new() { Key = "more", Text = "More", Icon = "more", Tip = "More commands: the window is too narrow for the whole toolbar.", Overflowed = true };

    private double _iconSize, _padX, _gap, _labelHeight, _vPad, _buttonHeight;

    /// <summary>A button was clicked; the point is where a drop-down menu should open (control coordinates).</summary>
    public event Action<RibbonItem, Rect>? ItemClicked;

    public RibbonBar()
    {
        ClipToBounds = true;
        Height = PreferredHeight;
        ChromeTheme.Changed += InvalidateVisual;
    }

    public IList<RibbonItem> Items => _items;

    public RibbonItem Add(string group, string key, string text, string icon, string tip, bool dropDown = false, bool toggle = false)
    {
        var item = new RibbonItem { Group = group, Key = key, Text = text, Icon = icon, Tip = tip, DropDown = dropDown, Toggle = toggle };
        _items.Add(item);
        InvalidateVisual();
        return item;
    }

    public RibbonItem? Find(string key)
    {
        foreach (var item in _items) if (string.Equals(item.Key, key, StringComparison.OrdinalIgnoreCase)) return item;
        return null;
    }

    public void SetEnabled(string key, bool enabled)
    {
        var item = Find(key);
        if (item != null && item.Enabled != enabled) { item.Enabled = enabled; InvalidateVisual(); }
    }

    public void SetChecked(string key, bool value)
    {
        var item = Find(key);
        if (item != null && item.Checked != value) { item.Checked = value; InvalidateVisual(); }
    }

    /// <summary>How many buttons are in the "more" menu at the current width.</summary>
    public int HiddenCount
    {
        get { int n = 0; foreach (var i in _items) if (i.Overflowed) n++; return n; }
    }

    // ---- metrics (Ribbon.cs, Metrics) ----------------------------------------------

    private static double LineHeight => ChromeTheme.Line;
    private static double FontSize => ChromeTheme.UiFontSize;

    private static void Metrics(out double icon, out double label, out double vPad, out double button, out double caption)
    {
        double line = LineHeight;
        icon = Math.Round(line * 1.7);
        label = line + 2;
        vPad = 4;
        button = vPad + icon + 2 + label + vPad;
        caption = line + 4;
    }

    public static double PreferredHeight
    {
        get
        {
            Metrics(out _, out _, out _, out double button, out double caption);
            return 4 + button + caption + 2;
        }
    }

    // ---- layout ------------------------------------------------------------------

    private static readonly Typeface Face = new(FontFamily.Default);

    private static FormattedText Text(string text, double size, Color colour)
        => new(text, CultureInfo.CurrentCulture, FlowDirection.LeftToRight, Face, size, new SolidColorBrush(colour));

    private double TextWidth(RibbonItem item)
        => Text(item.Text, FontSize, Colors.White).Width + (item.DropDown ? LineHeight * 0.9 : 0);

    private int Place(double padX, double gap, double limit)
    {
        double x = gap;
        string? group = null;
        int placed = 0;
        bool stopped = false;
        foreach (var item in _items)
        {
            if (stopped) { item.Overflowed = true; item.Bounds = default; continue; }
            double extra = group != null && item.Group != group ? gap : 0;
            double width = Math.Ceiling(Math.Max(TextWidth(item), _iconSize) + padX * 2);
            if (x + extra + width > limit)
            {
                stopped = true;
                item.Overflowed = true; item.Bounds = default;
                continue;
            }
            x += extra;
            group = item.Group;
            item.Overflowed = false;
            item.Bounds = new Rect(x, 4, width, _buttonHeight);
            x += width + 2;
            placed++;
        }
        return placed;
    }

    private void LayoutItems()
    {
        Metrics(out _iconSize, out _labelHeight, out _vPad, out _buttonHeight, out _);
        double line = LineHeight;
        // Roomy first; tighter if the window is narrow; and only then a "more" button.
        double[] pads = { 0.7, 0.45, 0.25 };
        for (int i = 0; i < pads.Length; i++)
        {
            _padX = Math.Round(line * pads[i]);
            _gap = Math.Round(line * (i == 0 ? 0.5 : 0.3));
            if (Place(_padX, _gap, Bounds.Width) == _items.Count) { _more.Bounds = default; return; }
        }
        double moreWidth = _iconSize + _padX * 2;
        Place(_padX, _gap, Math.Max(0, Bounds.Width - moreWidth - _gap));
        _more.Bounds = new Rect(Math.Max(0, Bounds.Width - moreWidth - 2), 4, moreWidth, _buttonHeight);
    }

    private bool MoreShown => _more.Bounds.Width > 0;

    // ---- for screen readers (Accessibility.cs) ----

    protected override AutomationPeer OnCreateAutomationPeer() => new RibbonPeer(this);

    /// <summary>The buttons on show, in order, with More when some did not fit.</summary>
    internal IEnumerable<RibbonItem> ShownItems => _items.Where(i => !i.Overflowed).Concat(MoreShown ? new[] { _more } : Array.Empty<RibbonItem>());

    /// <summary>Press a button as a click does.</summary>
    internal void Press(RibbonItem item)
    {
        if (ReferenceEquals(item, _more)) ShowMoreMenu();
        else if (item.Enabled) Raise(item, item.Bounds);
    }

    private string _shownBefore = "";

    /// <summary>Tell a screen reader when the buttons on show changed.</summary>
    private void TellReader()
    {
        string shown = string.Join("|", ShownItems.Select(i => i.Key));
        if (shown == _shownBefore) return;
        _shownBefore = shown;
        (ControlAutomationPeer.FromElement(this) as RibbonPeer)?.Refresh();
    }

    // ---- painting ------------------------------------------------------------------

    public override void Render(DrawingContext ctx)
    {
        var t = ChromeTheme.Current;
        var bounds = new Rect(Bounds.Size);
        ctx.FillRectangle(new SolidColorBrush(t.Surface), bounds);
        LayoutItems();
        Avalonia.Threading.Dispatcher.UIThread.Post(TellReader);

        double captionHeight = LineHeight + 4;
        double captionSize = Math.Max(9, FontSize * 0.82);
        var shown = new List<RibbonItem>();
        foreach (var item in _items) if (!item.Overflowed) shown.Add(item);

        // Group captions and the lines between groups.
        var border = new Pen(new SolidColorBrush(t.Border), 1);
        int i = 0;
        while (i < shown.Count)
        {
            int j = i;
            while (j + 1 < shown.Count && shown[j + 1].Group == shown[i].Group) j++;
            Rect first = shown[i].Bounds, last = shown[j].Bounds;
            var caption = Text(shown[i].Group, captionSize, t.TextMuted);
            caption.MaxTextWidth = Math.Max(1, last.Right - first.Left);
            caption.Trimming = TextTrimming.CharacterEllipsis;
            double cx = first.Left + (last.Right - first.Left - caption.Width) / 2;
            double cy = bounds.Height - captionHeight - 1 + (captionHeight - caption.Height) / 2;
            ctx.DrawText(caption, new Point(Math.Round(cx), Math.Round(cy)));
            if (j + 1 < shown.Count)
            {
                double dx = Math.Round(last.Right + _gap - 1) + 0.5;
                ctx.DrawLine(border, new Point(dx, 8), new Point(dx, bounds.Height - 8));
            }
            i = j + 1;
        }

        foreach (var item in shown) DrawItem(ctx, item, t);
        if (MoreShown) DrawItem(ctx, _more, t);

        ctx.DrawLine(border, new Point(0, bounds.Height - 0.5), new Point(bounds.Width, bounds.Height - 0.5));
    }

    private void DrawItem(DrawingContext ctx, RibbonItem item, ChromeTheme t)
    {
        bool hot = ReferenceEquals(item, _hot) && item.Enabled;
        bool down = ReferenceEquals(item, _pressed) && item.Enabled;
        var r = item.Bounds;

        if (down || item.Checked) ctx.FillRectangle(new SolidColorBrush(t.Selection), r);
        else if (hot) ctx.FillRectangle(new SolidColorBrush(t.FieldHover), r);
        if (hot || item.Checked)
            ctx.DrawRectangle(new Pen(new SolidColorBrush(t.Border), 1), r.Deflate(0.5));

        Color ink = item.Enabled ? t.Text : t.TextDisabled;
        Color accent = item.Enabled ? t.Accent : t.TextDisabled;

        var icon = new Rect(r.Left, r.Top + _vPad, r.Width, _iconSize);
        Icons.Draw(ctx, item.Icon, icon, accent, Math.Round(_iconSize * 0.82));

        // The "more" button is just the icon; everything else has a caption underneath.
        if (ReferenceEquals(item, _more)) return;

        var label = Text(item.Text, FontSize, ink);
        double top = icon.Bottom + 2 + (_labelHeight - label.Height) / 2;
        double left = r.Left + (r.Width - label.Width) / 2;
        if (item.DropDown)
        {
            // The caption stays centred under the icon; the small chevron sits after it, in the room
            // the button reserves for it.
            double chevron = Math.Round(LineHeight * 0.62);
            ctx.DrawText(label, new Point(Math.Round(left), Math.Round(top)));
            var at = new Rect(left + label.Width + 2, icon.Bottom + 2, chevron, _labelHeight);
            Icons.Draw(ctx, "chevron-down", at, ink, chevron, 1.4);
        }
        else
        {
            ctx.DrawText(label, new Point(Math.Round(left), Math.Round(top)));
        }
    }

    // ---- mouse ---------------------------------------------------------------------

    private RibbonItem? HitTest(Point p)
    {
        foreach (var item in _items) if (!item.Overflowed && item.Bounds.Contains(p)) return item;
        if (MoreShown && _more.Bounds.Contains(p)) return _more;
        return null;
    }

    protected override void OnPointerMoved(PointerEventArgs e)
    {
        base.OnPointerMoved(e);
        var hit = HitTest(e.GetPosition(this));
        if (ReferenceEquals(hit, _hot)) return;
        _hot = hit;
        InvalidateVisual();
        // The tip follows the button under the pointer.
        ToolTip.SetIsOpen(this, false);
        ToolTip.SetTip(this, hit == null || string.IsNullOrEmpty(hit.Tip) ? null : hit.Tip);
    }

    protected override void OnPointerExited(PointerEventArgs e)
    {
        base.OnPointerExited(e);
        _hot = null;
        _pressed = null;
        ToolTip.SetTip(this, null);
        InvalidateVisual();
    }

    protected override void OnPointerPressed(PointerPressedEventArgs e)
    {
        base.OnPointerPressed(e);
        if (!e.GetCurrentPoint(this).Properties.IsLeftButtonPressed) return;
        var hit = HitTest(e.GetPosition(this));
        if (hit != null && hit.Enabled)
        {
            _pressed = hit;
            ToolTip.SetIsOpen(this, false);
            InvalidateVisual();
            e.Handled = true;
        }
    }

    protected override void OnPointerReleased(PointerReleasedEventArgs e)
    {
        base.OnPointerReleased(e);
        var pressed = _pressed;
        _pressed = null;
        InvalidateVisual();
        if (pressed == null || e.InitialPressMouseButton != MouseButton.Left) return;
        if (!ReferenceEquals(pressed, HitTest(e.GetPosition(this))) || !pressed.Enabled) return;
        if (ReferenceEquals(pressed, _more)) { ShowMoreMenu(); return; }
        Raise(pressed, pressed.Bounds);
    }

    private void Raise(RibbonItem item, Rect anchor)
    {
        if (item.Toggle) { item.Checked = !item.Checked; InvalidateVisual(); }
        ItemClicked?.Invoke(item, anchor);
    }

    /// <summary>The buttons that did not fit, in toolbar order.</summary>
    private void ShowMoreMenu()
    {
        var entries = new List<object>();
        string? group = null;
        foreach (var item in _items)
        {
            if (!item.Overflowed) continue;
            if (group != null && item.Group != group) entries.Add(new Separator());
            group = item.Group;
            var target = item;
            var entry = new MenuItem { Header = item.Text + (item.DropDown ? "..." : ""), IsEnabled = item.Enabled };
            if (item.Toggle) { entry.ToggleType = MenuItemToggleType.CheckBox; entry.IsChecked = item.Checked; }
            entry.Click += (_, _) => Raise(target, _more.Bounds);
            entries.Add(entry);
        }
        var menu = new ContextMenu
        {
            ItemsSource = entries,
            Placement = PlacementMode.BottomEdgeAlignedRight,
            PlacementRect = _more.Bounds,
        };
        menu.Open(this);
    }
}
