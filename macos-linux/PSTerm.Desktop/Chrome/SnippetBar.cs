// PSTerm for macOS and Linux - SnippetBar.cs
// The snippet button bar of the Windows build (src/Core/Render/SnippetBar.cs): a button under the
// terminals for each pinned snippet, and a "more" button for those that do not fit. The buttons never
// take the keyboard from the terminal.

using System;
using System.Collections.Generic;
using System.Linq;
using Avalonia;
using Avalonia.Automation;
using Avalonia.Controls;
using Avalonia.Media;

namespace PSTerm.Desktop.Chrome;

public sealed record SnippetBarEntry(string Key, string Text, string Tip);

public sealed class SnippetBar : Border
{
    public const string EmptyText = "No snippet buttons yet. Right-click here to add one.";

    private readonly Row _row;
    private readonly TextBlock _empty = new() { Text = EmptyText, VerticalAlignment = Avalonia.Layout.VerticalAlignment.Center };
    private readonly List<SnippetBarEntry> _entries = new();
    private bool _canSend;

    /// <summary>A button was clicked: the snippet's id.</summary>
    public event Action<string>? Clicked;
    /// <summary>The "more" button was clicked.</summary>
    public event Action? MoreClicked;
    /// <summary>A right click: the id of the button it was on, "" beside the buttons.</summary>
    public event Action<string>? MenuRequested;

    public SnippetBar()
    {
        _row = new Row { Height = ChromeTheme.RowHeight, ClipToBounds = true };
        _row.More.Click += (_, _) => MoreClicked?.Invoke();
        _empty.IsHitTestVisible = false;
        var inside = new Panel();
        inside.Children.Add(_empty);
        inside.Children.Add(_row);
        Child = inside;
        Padding = new Thickness(6, 4);
        BorderThickness = new Thickness(0, 1, 0, 0);
        IsVisible = false;
        AutomationProperties.SetName(this, "Snippet buttons");
        // Found by position: a dimmed button gets no pointer events of its own.
        ContextRequested += (_, e) =>
        {
            string key = "";
            if (e.TryGetPosition(_row, out var at))
                key = _row.Buttons.FirstOrDefault(b => b.Bounds.Contains(at))?.Tag as string ?? "";
            e.Handled = true;
            MenuRequested?.Invoke(key);
        };
        Paint();
        ChromeTheme.Changed += Paint;
    }

    private void Paint()
    {
        var t = ChromeTheme.Current;
        Background = new SolidColorBrush(t.Surface);
        BorderBrush = new SolidColorBrush(t.Border);
        _empty.Foreground = new SolidColorBrush(t.TextMuted);
        _empty.FontSize = ChromeTheme.UiFontSize;
    }

    public IReadOnlyList<SnippetBarEntry> Entries => _entries;

    /// <summary>The buttons themselves, in order (for the tests too).</summary>
    public IReadOnlyList<Button> Buttons => _row.Buttons;

    public Button More => _row.More;

    /// <summary>The buttons that do not fit at the current width.</summary>
    public IReadOnlyList<SnippetBarEntry> Hidden => _entries.Skip(_row.Shown).ToList();

    /// <summary>False while there is no open connection to send to: the buttons are dimmed.</summary>
    public bool CanSend
    {
        get => _canSend;
        set
        {
            _canSend = value;
            foreach (var b in _row.Buttons) b.IsEnabled = value;
        }
    }

    public void SetItems(IReadOnlyList<SnippetBarEntry> entries)
    {
        if (_entries.SequenceEqual(entries)) return;
        _entries.Clear();
        _entries.AddRange(entries);
        _row.Clear();
        foreach (var entry in entries)
        {
            var key = entry.Key;
            var button = new Button
            {
                Classes = { "chrome" },
                Content = new TextBlock { Text = entry.Text, TextTrimming = TextTrimming.CharacterEllipsis },
                Tag = key,
                Focusable = false,
                Height = ChromeTheme.RowHeight,
                MinWidth = ChromeTheme.RowHeight * 2,
                MaxWidth = ChromeTheme.Line * 12,
                IsEnabled = _canSend,
            };
            ToolTip.SetTip(button, entry.Tip);
            ToolTip.SetShowOnDisabled(button, true);
            AutomationProperties.SetName(button, entry.Text);
            button.Click += (_, _) => Clicked?.Invoke(key);
            _row.Add(button);
        }
        _empty.IsVisible = entries.Count == 0;
    }

    /// <summary>Buttons side by side; from the first one that does not fit on, they are behind "more".</summary>
    private sealed class Row : Panel
    {
        private const double Gap = 4;
        private static readonly Rect Away = new(-10000, -10000, 0, 0);

        public readonly List<Button> Buttons = new();
        public readonly Button More = new()
        {
            Classes = { "chrome", "glyph" },
            Content = new MoreGlyph(),
            Focusable = false,
            Width = ChromeTheme.RowHeight,
            Height = ChromeTheme.RowHeight,
        };
        public int Shown;

        public Row()
        {
            ToolTip.SetTip(More, "More snippet buttons: the window is too narrow for all of them.");
            AutomationProperties.SetName(More, "More snippet buttons");
            Children.Add(More);
        }

        public void Clear()
        {
            foreach (var b in Buttons) Children.Remove(b);
            Buttons.Clear();
            InvalidateMeasure();
        }

        public void Add(Button b)
        {
            Buttons.Add(b);
            Children.Add(b);
            InvalidateMeasure();
        }

        protected override Size MeasureOverride(Size available)
        {
            foreach (var child in Children) child.Measure(new Size(double.PositiveInfinity, ChromeTheme.RowHeight));
            return new Size(0, ChromeTheme.RowHeight);
        }

        protected override Size ArrangeOverride(Size final)
        {
            double total = Buttons.Sum(b => b.DesiredSize.Width) + Gap * Math.Max(0, Buttons.Count - 1);
            bool over = total > final.Width + 0.5;
            double limit = over ? final.Width - ChromeTheme.RowHeight - Gap : final.Width;
            double x = 0;
            Shown = 0;
            bool full = false;
            foreach (var b in Buttons)
            {
                double w = b.DesiredSize.Width;
                full |= x + w > limit + 0.5;
                b.Arrange(full ? Away : new Rect(x, 0, w, ChromeTheme.RowHeight));
                if (full) continue;
                x += w + Gap;
                Shown++;
            }
            More.Arrange(over ? new Rect(Math.Max(0, final.Width - ChromeTheme.RowHeight), 0, ChromeTheme.RowHeight, ChromeTheme.RowHeight) : Away);
            return final;
        }
    }

    private sealed class MoreGlyph : Control
    {
        public MoreGlyph() { Width = 16; Height = 16; }

        public override void Render(DrawingContext ctx)
            => Icons.Draw(ctx, "more", new Rect(Bounds.Size), ChromeTheme.Current.Text, 14);
    }
}
