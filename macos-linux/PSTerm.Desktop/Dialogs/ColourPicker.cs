// PSTerm for macOS and Linux - ColourPicker.cs
// Picking a colour as on Windows (Show-PSTermColorPicker and src/Core/Render/ColorWheel.cs): a hue and
// saturation wheel with a brightness bar beside it, the colour by its numbers, and forty ready ones.
// The #RRGGBB box holds the value; the wheel, the numbers and the sample follow it.

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Threading.Tasks;
using Avalonia;
using Avalonia.Automation;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.Media.Imaging;
using Avalonia.Platform;
using PSTerm.Desktop.Chrome;
using PSTerm.Desktop.Terminal;

namespace PSTerm.Desktop.Dialogs;

/// <summary>A hue and saturation wheel with a brightness bar beside it.</summary>
public sealed class ColourWheel : Control
{
    private double _hue, _saturation, _value = 1;
    private int _drag;                  // 0 none, 1 wheel, 2 bar
    private WriteableBitmap? _wheel;
    private int _wheelSize;
    private double _wheelValue = -1;

    public event EventHandler? Picked;

    public ColourWheel()
    {
        Focusable = true;
        Cursor = new Cursor(StandardCursorType.Cross);
        AutomationProperties.SetName(this, "Color wheel and brightness");
        ToolTip.SetTip(this, "Click or drag in the wheel for the color, and on the bar beside it for how bright it is. Keys: the arrows, Page Up and Page Down.");
    }

    public Color Colour
    {
        get => FromHsv(_hue, _saturation, _value);
        set
        {
            // The hue of a grey and the saturation of black are not defined: keep what was there, so that
            // taking the brightness down and up again returns to the same colour.
            if (value.R == Colour.R && value.G == Colour.G && value.B == Colour.B) return;
            double r = value.R / 255.0, g = value.G / 255.0, b = value.B / 255.0;
            double max = Math.Max(r, Math.Max(g, b)), min = Math.Min(r, Math.Min(g, b)), d = max - min;
            if (d > 0)
            {
                double h = max == r ? (g - b) / d % 6 : max == g ? (b - r) / d + 2 : (r - g) / d + 4;
                _hue = (h * 60 + 360) % 360;
            }
            if (max > 0) _saturation = d / max;
            _value = max;
            InvalidateVisual();
        }
    }

    public static Color FromHsv(double hue, double saturation, double value)
    {
        double h = ((hue % 360) + 360) % 360 / 60.0;
        int sector = (int)Math.Floor(h) % 6;
        double f = h - Math.Floor(h);
        byte v = Byte(value), p = Byte(value * (1 - saturation)), q = Byte(value * (1 - saturation * f)), t = Byte(value * (1 - saturation * (1 - f)));
        return sector switch
        {
            0 => Color.FromRgb(v, t, p),
            1 => Color.FromRgb(q, v, p),
            2 => Color.FromRgb(p, v, t),
            3 => Color.FromRgb(p, q, v),
            4 => Color.FromRgb(t, p, v),
            _ => Color.FromRgb(v, p, q),
        };
    }

    private static byte Byte(double part) => (byte)Math.Max(0, Math.Min(255, (int)Math.Round(part * 255)));

    // ---- layout ----
    private double BarWidth => Math.Max(10, Bounds.Height / 11);
    private double Gap => Math.Max(8, Bounds.Height / 14);
    private double Margins => Math.Max(4, Bounds.Height / 36);
    private double Diameter => Math.Max(8, Math.Min(Bounds.Height - 2 * Margins, Bounds.Width - BarWidth - Gap - 2 * Margins));
    private Rect WheelArea => new(Margins, Margins, Diameter, Diameter);
    private Rect BarArea => new(Margins + Diameter + Gap, Margins, BarWidth, Diameter);

    /// <summary>Where a colour of this hue and saturation sits on the wheel.</summary>
    public Point PointOf(double hue, double saturation)
    {
        var area = WheelArea;
        double radius = area.Width / 2, angle = hue * Math.PI / 180;
        return new Point(area.X + radius + Math.Cos(angle) * saturation * radius, area.Y + radius - Math.Sin(angle) * saturation * radius);
    }

    /// <summary>Where the brightness mark sits on the bar.</summary>
    public Point BarPointOf(double value) => new(BarArea.Center.X, BarArea.Y + (1 - value) * BarArea.Height);

    // ---- painting ----
    private void BuildWheel(int size)
    {
        if (_wheel != null && _wheelSize == size && _wheelValue == _value) return;
        _wheel?.Dispose();
        _wheel = new WriteableBitmap(new PixelSize(size, size), new Vector(96, 96), PixelFormat.Bgra8888, AlphaFormat.Premul);
        _wheelSize = size;
        _wheelValue = _value;
        var pixels = new int[size * size];
        double radius = size / 2.0;
        for (int y = 0; y < size; y++)
        {
            double dy = radius - (y + 0.5);
            for (int x = 0; x < size; x++)
            {
                double dx = (x + 0.5) - radius;
                double distance = Math.Sqrt(dx * dx + dy * dy);
                double cover = Math.Max(0, Math.Min(1, radius - distance));     // a soft edge
                if (cover <= 0) continue;
                var c = FromHsv(Math.Atan2(dy, dx) * 180 / Math.PI, Math.Min(1, distance / radius), _value);
                // Premultiplied BGRA.
                pixels[y * size + x] = (Byte(cover) << 24) | ((int)(c.R * cover) << 16) | ((int)(c.G * cover) << 8) | (int)(c.B * cover);
            }
        }
        using var fb = _wheel.Lock();
        System.Runtime.InteropServices.Marshal.Copy(pixels, 0, fb.Address, pixels.Length);
    }

    public override void Render(DrawingContext dc)
    {
        var t = ChromeTheme.Current;
        var area = WheelArea;
        double scale = TopLevel.GetTopLevel(this)?.RenderScaling ?? 2;
        BuildWheel(Math.Max(8, (int)Math.Round(area.Width * scale)));
        dc.DrawImage(_wheel!, new Rect(0, 0, _wheelSize, _wheelSize), area);

        var bar = BarArea;
        var brush = new LinearGradientBrush
        {
            StartPoint = new RelativePoint(0, 0, RelativeUnit.Relative),
            EndPoint = new RelativePoint(0, 1, RelativeUnit.Relative),
            GradientStops = { new GradientStop(FromHsv(_hue, _saturation, 1), 0), new GradientStop(Colors.Black, 1) },
        };
        dc.DrawRectangle(brush, new Pen(new SolidColorBrush(t.Border), 1), bar);

        // The picked point: a ring that shows on light and dark colours alike.
        var at = PointOf(_hue, _saturation);
        dc.DrawEllipse(null, new Pen(Brushes.Black, 3), at, 6, 6);
        dc.DrawEllipse(null, new Pen(Brushes.White, 1.5), at, 6, 6);
        double level = bar.Y + (1 - _value) * bar.Height;
        var mark = new Rect(bar.X - 3, level - 3, bar.Width + 6, 6);
        dc.DrawRectangle(null, new Pen(Brushes.Black, 3), mark);
        dc.DrawRectangle(null, new Pen(Brushes.White, 1.5), mark);
        if (IsFocused) dc.DrawRectangle(null, new Pen(new SolidColorBrush(t.Accent), 1) { DashStyle = DashStyle.Dash }, new Rect(Bounds.Size).Deflate(0.5));
    }

    // ---- picking ----
    private void PickAt(Point p)
    {
        if (_drag == 1)
        {
            var area = WheelArea;
            double radius = area.Width / 2;
            double dx = p.X - (area.X + radius), dy = (area.Y + radius) - p.Y;
            double distance = Math.Sqrt(dx * dx + dy * dy);
            if (distance > 0) _hue = (Math.Atan2(dy, dx) * 180 / Math.PI + 360) % 360;
            _saturation = Math.Min(1, distance / radius);
            // Picking a hue while the brightness is at nothing would show no change at all.
            if (_value <= 0.01) _value = 1;
        }
        else
        {
            var bar = BarArea;
            _value = 1 - Math.Max(0, Math.Min(1, (p.Y - bar.Y) / Math.Max(1, bar.Height)));
        }
        Changed();
    }

    private void Changed()
    {
        InvalidateVisual();
        Picked?.Invoke(this, EventArgs.Empty);
    }

    protected override void OnPointerPressed(PointerPressedEventArgs e)
    {
        base.OnPointerPressed(e);
        Focus();
        var p = e.GetPosition(this);
        _drag = p.X >= BarArea.X - Gap / 2 ? 2 : 1;
        e.Pointer.Capture(this);
        PickAt(p);
        e.Handled = true;
    }

    protected override void OnPointerMoved(PointerEventArgs e)
    {
        base.OnPointerMoved(e);
        if (_drag != 0) PickAt(e.GetPosition(this));
    }

    protected override void OnPointerReleased(PointerReleasedEventArgs e)
    {
        base.OnPointerReleased(e);
        _drag = 0;
        e.Pointer.Capture(null);
    }

    protected override void OnKeyDown(KeyEventArgs e)
    {
        switch (e.Key)
        {
            case Key.Left: _hue = (_hue + 355) % 360; break;
            case Key.Right: _hue = (_hue + 5) % 360; break;
            case Key.Up: _saturation = Math.Min(1, _saturation + 0.05); break;
            case Key.Down: _saturation = Math.Max(0, _saturation - 0.05); break;
            case Key.PageUp: _value = Math.Min(1, _value + 0.05); break;
            case Key.PageDown: _value = Math.Max(0, _value - 0.05); break;
            default: base.OnKeyDown(e); return;
        }
        e.Handled = true;
        Changed();
    }

    protected override void OnGotFocus(FocusChangedEventArgs e) { base.OnGotFocus(e); InvalidateVisual(); }
    protected override void OnLostFocus(FocusChangedEventArgs e) { base.OnLostFocus(e); InvalidateVisual(); }
}

/// <summary>The colour picker window. <see cref="Pick"/> returns #RRGGBB, "" for none of my own, or null when cancelled.</summary>
public sealed class ColourPicker : Window
{
    public static readonly string[] Ready =
    {
        "#000000", "#12141A", "#1E1E1E", "#2B2B2B", "#555555", "#888888", "#CCCCCC", "#E5E5E5", "#F5F5F5", "#FFFFFF",
        "#3B0D0D", "#7A1F1F", "#C42B1C", "#FF6B6B", "#4A2A00", "#A85A00", "#E6B450", "#FFB52E", "#FFD54A", "#FFF3C4",
        "#07100A", "#0F3D1E", "#107C10", "#4AF272", "#6BD68A", "#002B36", "#007373", "#38A8A8", "#4FD6D6", "#C8F4F4",
        "#012456", "#0B2A4A", "#005FB8", "#3B8EEA", "#60B0FF", "#B5D5FF", "#2A0E3B", "#6B2D8F", "#B267C9", "#FDF6E3",
    };

    private readonly string _before;
    private readonly TextBox _box = Kit.Text("#RRGGBB", "The color as red, green and blue in hexadecimal, for example #1E2A3C. Empty: no color of your own.");
    private readonly TextBox[] _channels = { Kit.Text(), Kit.Text(), Kit.Text() };
    private readonly ColourWheel _wheel = new() { Width = 236, Height = 200 };
    private readonly Border _was = Sample("The color as it was. Click to go back to it.", "Color before");
    private readonly Border _now = Sample("The color you are picking.", "New color");
    private readonly TextBlock _problem = new() { TextWrapping = TextWrapping.Wrap, Foreground = new SolidColorBrush(ChromeTheme.Current.Danger), IsVisible = false };
    private bool _busy;

    public ColourPicker(string title, string value)
    {
        Kit.Style(this, title, 460, 470);
        CanResize = false;
        Height = double.NaN;
        MinHeight = 0;
        _before = value ?? "";
        _box.Text = _before;
        AutomationProperties.SetName(_box, "Color as #RRGGBB");
        string[] names = { "Red", "Green", "Blue" };
        for (int i = 0; i < 3; i++)
        {
            ToolTip.SetTip(_channels[i], "How much " + names[i].ToLowerInvariant() + ", 0 to 255.");
            AutomationProperties.SetName(_channels[i], names[i]);
            _channels[i].TextChanged += (_, _) => FromNumbers();
        }
        _box.TextChanged += (_, _) => Follow();
        _wheel.Picked += (_, _) => _box.Text = Hex(_wheel.Colour);
        _was.PointerPressed += (_, _) => _box.Text = _before;

        var fields = Kit.Fields(70, ("#RRGGBB", _box), ("Red", _channels[0]), ("Green", _channels[1]), ("Blue", _channels[2]));
        var compare = new Grid { ColumnDefinitions = new ColumnDefinitions("*,*"), Height = 38, Margin = new Thickness(0, 10, 0, 0) };
        Grid.SetColumn(_now, 1);
        compare.Children.Add(_was);
        compare.Children.Add(_now);
        var side = new DockPanel { Margin = new Thickness(12, 0, 0, 0) };
        DockPanel.SetDock(compare, Dock.Bottom);
        side.Children.Add(compare);
        side.Children.Add(fields);
        var top = new DockPanel { Height = 200 };
        DockPanel.SetDock(_wheel, Dock.Left);
        top.Children.Add(_wheel);
        top.Children.Add(side);

        // Ten to a row, as on Windows: dark to light, then by colour.
        var swatches = new WrapPanel { Margin = new Thickness(0, 12, 0, 0), Width = 420, HorizontalAlignment = HorizontalAlignment.Left };
        foreach (string hex in Ready) swatches.Children.Add(Swatch(hex));

        var use = Kit.Button("OK");
        use.IsDefault = true;
        use.Click += (_, _) => Accept();
        var cancel = Kit.Button("Cancel");
        cancel.IsCancel = true;
        cancel.Click += (_, _) => Close(null);
        var buttons = Kit.Row(cancel, use);
        buttons.HorizontalAlignment = HorizontalAlignment.Right;
        buttons.Margin = new Thickness(0, 10, 0, 0);

        var body = new StackPanel { Margin = new Thickness(16) };
        body.Children.Add(top);
        body.Children.Add(swatches);
        body.Children.Add(_problem);
        body.Children.Add(buttons);
        Content = body;
        SizeToContent = SizeToContent.Height;

        Paint(_was, _before);
        Follow();
        Opened += (_, _) => _box.Focus();
    }

    private static Border Sample(string tip, string name)
    {
        var b = new Border { BorderBrush = new SolidColorBrush(ChromeTheme.Current.Border), BorderThickness = new Thickness(1), Child = new TextBlock { HorizontalAlignment = HorizontalAlignment.Center, VerticalAlignment = VerticalAlignment.Center } };
        ToolTip.SetTip(b, tip);
        AutomationProperties.SetName(b, name);
        return b;
    }

    private Control Swatch(string hex)
    {
        var b = new Border
        {
            Width = 36,
            Height = 30,
            Margin = new Thickness(3, 2),
            Background = new SolidColorBrush(Color.Parse(hex)),
            BorderBrush = new SolidColorBrush(ChromeTheme.Current.Border),
            BorderThickness = new Thickness(1),
            Focusable = true,
            Cursor = new Cursor(StandardCursorType.Hand),
        };
        ToolTip.SetTip(b, hex);
        AutomationProperties.SetName(b, hex);
        b.PointerPressed += (_, e) =>
        {
            _box.Text = hex;
            if (e.ClickCount == 2) Accept();
        };
        b.KeyDown += (_, e) => { if (e.Key is Key.Space or Key.Enter) { _box.Text = hex; e.Handled = e.Key == Key.Space; } };
        b.GotFocus += (_, _) => b.BorderBrush = new SolidColorBrush(ChromeTheme.Current.Accent);
        b.LostFocus += (_, _) => b.BorderBrush = new SolidColorBrush(ChromeTheme.Current.Border);
        return b;
    }

    private static string Hex(Color c) => "#" + c.R.ToString("X2") + c.G.ToString("X2") + c.B.ToString("X2");

    private static void Paint(Border sample, string text)
    {
        var label = (TextBlock)sample.Child!;
        if (Looks.IsColor(text))
        {
            sample.Background = new SolidColorBrush(Color.Parse(Looks.FormatColor(text)));
            label.Text = "";
        }
        else
        {
            sample.Background = new SolidColorBrush(ChromeTheme.Current.Surface);
            label.Foreground = new SolidColorBrush(ChromeTheme.Current.TextMuted);
            label.Text = "none";
        }
    }

    /// <summary>The box changed: the sample, the wheel and the numbers follow it.</summary>
    private void Follow()
    {
        string text = _box.Text ?? "";
        bool valid = Looks.IsColor(text);
        _problem.IsVisible = false;
        Paint(_now, text);
        Color c = valid ? Color.Parse(Looks.FormatColor(text)) : default;
        if (valid) _wheel.Colour = c;
        if (_busy) return;
        _busy = true;
        try
        {
            string[] parts = valid ? new[] { c.R.ToString(CultureInfo.InvariantCulture), c.G.ToString(CultureInfo.InvariantCulture), c.B.ToString(CultureInfo.InvariantCulture) } : new[] { "", "", "" };
            for (int i = 0; i < 3; i++) if (_channels[i].Text != parts[i]) _channels[i].Text = parts[i];
        }
        finally { _busy = false; }
    }

    private void FromNumbers()
    {
        if (_busy) return;
        var n = new List<int>();
        foreach (var ch in _channels)
            if (int.TryParse((ch.Text ?? "").Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out int v) && v is >= 0 and <= 255) n.Add(v);
        if (n.Count != 3) return;
        _busy = true;
        try { _box.Text = "#" + n[0].ToString("X2") + n[1].ToString("X2") + n[2].ToString("X2"); }
        finally { _busy = false; }
    }

    private void Accept()
    {
        string text = (_box.Text ?? "").Trim();
        if (text.Length > 0 && !Looks.IsColor(text))
        {
            _problem.Text = "Write the color as #RRGGBB, for example #1E2A3C.";
            _problem.IsVisible = true;
            return;
        }
        Close(text.Length == 0 ? "" : Looks.FormatColor(text));
    }

    // ---- for the tests ----
    public TextBox Box => _box;
    public TextBox[] Channels => _channels;
    public ColourWheel Wheel => _wheel;
    public void UseIt() => Accept();

    /// <summary>Test hook: answers instead of a person (gets the title and the value, returns the result).</summary>
    public static Func<string, string, string?>? Answer { get; set; }

    /// <summary>Ask for a colour.</summary>
    public static async Task<string?> Pick(Window owner, string title, string value)
    {
        if (Answer != null) return Answer(title, value);
        var w = new ColourPicker(title, value);
        return await w.ShowDialog<string?>(owner);
    }

    /// <summary>
    /// A colour box with a sample of the colour and a Pick... button beside it. The box stays the field (it
    /// is the DockPanel's only TextBox, which the editors read).
    /// </summary>
    public static DockPanel Row(TextBox box, string title)
    {
        var swatch = new Border { Width = 30, Margin = new Thickness(6, 0, 0, 0), BorderThickness = new Thickness(1), BorderBrush = new SolidColorBrush(ChromeTheme.Current.Border) };
        void Show() => swatch.Background = Looks.IsColor(box.Text) ? new SolidColorBrush(Color.Parse(Looks.FormatColor(box.Text))) : Brushes.Transparent;
        box.TextChanged += (_, _) => Show();
        Show();
        var pick = new Button { Content = "Pick...", Classes = { "chrome" }, Margin = new Thickness(6, 0, 0, 0), MinWidth = 70 };
        ToolTip.SetTip(pick, "Choose the " + title.ToLowerInvariant() + ".");
        AutomationProperties.SetName(pick, "Choose the " + title.ToLowerInvariant());
        AutomationProperties.SetName(box, title);
        pick.Click += async (_, _) =>
        {
            if (TopLevel.GetTopLevel(pick) is not Window owner) return;
            string? picked = await Pick(owner, title, box.Text ?? "");
            if (picked != null) box.Text = picked;
        };
        var row = new DockPanel();
        DockPanel.SetDock(pick, Dock.Right);
        DockPanel.SetDock(swatch, Dock.Right);
        row.Children.Add(pick);
        row.Children.Add(swatch);
        row.Children.Add(box);
        return row;
    }
}
