// PSTerm for macOS and Linux - CommandPalette.cs
// One search box over the commands and the saved connections (src/Ui/Dialogs.ps1,
// Show-PSTermCommandPalette): type a few letters, Up and Down to choose, Enter to run, Escape to leave.

using System;
using System.Collections.Generic;
using System.Linq;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Interactivity;
using Avalonia.Layout;
using Avalonia.Media;
using PSTerm.Desktop.Chrome;

namespace PSTerm.Desktop.Dialogs;

/// <param name="Words">More words the command is found by, not shown: a connection's notes.</param>
public sealed record PaletteCommand(string Title, string Hint, Action Run, string Words = "");

public sealed class CommandPalette : Window
{
    private readonly IReadOnlyList<PaletteCommand> _commands;
    private readonly TextBox _query = new() { PlaceholderText = "Type a command or the name of a connection" };
    private readonly ListBox _list = new();
    private readonly TextBlock _none = new() { Text = "No command or connection matches.", IsVisible = false, Margin = new Thickness(12, 10), VerticalAlignment = VerticalAlignment.Top };
    private List<PaletteCommand> _shown = new();
    private bool _closing;

    /// <summary>The command run, once it has been (null when the palette was left).</summary>
    public PaletteCommand? Chosen { get; private set; }
    public IReadOnlyList<PaletteCommand> Shown => _shown;
    public int Selected => _list.SelectedIndex;

    public CommandPalette(IReadOnlyList<PaletteCommand> commands)
    {
        _commands = commands;
        var t = ChromeTheme.Current;
        Title = "Command palette";
        Width = 580;
        Height = 400;
        CanResize = false;
        WindowDecorations = Avalonia.Controls.WindowDecorations.None;
        ShowInTaskbar = false;
        WindowStartupLocation = WindowStartupLocation.Manual;
        Background = new SolidColorBrush(t.Border);
        Foreground = new SolidColorBrush(t.Text);
        FontSize = ChromeTheme.UiFontSize + 0.5;

        _query.FontSize = 16;
        _query.BorderThickness = new Thickness(0);
        _query.Background = new SolidColorBrush(t.Surface);
        _query.Padding = new Thickness(12, 8);
        _query.MinHeight = 40;
        _list.Background = new SolidColorBrush(t.Surface);
        _list.Styles.Add(new Avalonia.Styling.Style(x => Avalonia.Styling.Selectors.OfType(x, typeof(ListBoxItem)))
        {
            Setters =
            {
                new Avalonia.Styling.Setter(ListBoxItem.PaddingProperty, new Thickness(8, 1)),
                new Avalonia.Styling.Setter(ListBoxItem.MinHeightProperty, 0.0),
            },
        });
        _list.ItemTemplate = new Avalonia.Controls.Templates.FuncDataTemplate<PaletteCommand>((c, _) =>
        {
            if (c == null) return new TextBlock();
            var hint = new TextBlock { Text = c.Hint, Foreground = new SolidColorBrush(t.TextMuted), FontSize = 11.5, VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(12, 0, 0, 0) };
            var title = new TextBlock { Text = c.Title, VerticalAlignment = VerticalAlignment.Center, TextTrimming = TextTrimming.CharacterEllipsis };
            var row = new DockPanel { Height = 26, Margin = new Thickness(4, 0) };
            DockPanel.SetDock(hint, Dock.Right);
            row.Children.Add(hint);
            row.Children.Add(title);
            return row;
        });

        var line = new Border { Height = 1, Background = new SolidColorBrush(t.Border) };
        var root = new DockPanel { Margin = new Thickness(1), Background = new SolidColorBrush(t.Surface) };
        DockPanel.SetDock(_query, Dock.Top);
        DockPanel.SetDock(line, Dock.Top);
        root.Children.Add(_query);
        root.Children.Add(line);
        _none.Foreground = new SolidColorBrush(t.TextMuted);
        root.Children.Add(new Panel { Children = { _list, _none } });
        Content = root;

        _query.TextChanged += (_, _) => Filter();
        AddHandler(KeyDownEvent, OnKey, RoutingStrategies.Tunnel);
        _list.DoubleTapped += (_, _) => RunSelected();
        // A click elsewhere ends it, as a menu would.
        Deactivated += (_, _) => { if (!_closing) Close(); };
        Opened += (_, _) => _query.Focus();
        Filter();
    }

    /// <summary>Place it near the top of the window it belongs to, in the middle.</summary>
    public void PlaceOver(Window owner)
    {
        double scale = owner.RenderScaling;
        var at = owner.Position;
        Position = new PixelPoint(at.X + (int)((owner.Bounds.Width - Width) / 2 * scale), at.Y + (int)(90 * scale));
    }

    /// <summary>Type into the search box, as the tests do.</summary>
    public void Search(string text) => _query.Text = text;

    private void Filter()
    {
        string text = (_query.Text ?? "").Trim();
        // Every word must be found, in the title, the hint or the hidden words, in any order.
        var words = text.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        _shown = _commands.Where(c => words.All(w => c.Title.Contains(w, StringComparison.OrdinalIgnoreCase) || c.Hint.Contains(w, StringComparison.OrdinalIgnoreCase) || c.Words.Contains(w, StringComparison.OrdinalIgnoreCase))).ToList();
        // Titles that start with what was typed come first.
        if (words.Length > 0)
            _shown = _shown.OrderBy(c => c.Title.StartsWith(text, StringComparison.OrdinalIgnoreCase) || c.Title.Contains(": " + text, StringComparison.OrdinalIgnoreCase) ? 0 : 1).ToList();
        _list.ItemsSource = _shown;
        _list.SelectedIndex = _shown.Count > 0 ? 0 : -1;
        _none.IsVisible = _shown.Count == 0;
    }

    private void OnKey(object? sender, KeyEventArgs e)
    {
        switch (e.Key)
        {
            case Key.Escape: e.Handled = true; Close(); break;
            case Key.Enter: e.Handled = true; RunSelected(); break;
            case Key.Down: e.Handled = true; Move(1); break;
            case Key.Up: e.Handled = true; Move(-1); break;
            case Key.PageDown: e.Handled = true; Move(10); break;
            case Key.PageUp: e.Handled = true; Move(-10); break;
        }
    }

    public void Move(int by)
    {
        if (_shown.Count == 0) return;
        _list.SelectedIndex = Math.Clamp(_list.SelectedIndex + by, 0, _shown.Count - 1);
        _list.ScrollIntoView(_list.SelectedIndex);
    }

    public void RunSelected()
    {
        int i = _list.SelectedIndex;
        if (i < 0 || i >= _shown.Count) return;
        Chosen = _shown[i];
        _closing = true;
        Close();
        // After the palette has gone, so a dialog the command opens belongs to the window.
        Avalonia.Threading.Dispatcher.UIThread.Post(() => Chosen.Run());
    }

    protected override void OnClosed(EventArgs e)
    {
        _closing = true;
        base.OnClosed(e);
    }
}
