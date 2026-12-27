// PSTerm for macOS and Linux - Ask.cs
// Small question windows in the window's colours, shaped like the Windows build's message box
// (src/Ui/Theme.ps1, Show-PSTermMessage): the message, buttons of one width at the bottom right.

using System.Linq;
using System.Threading.Tasks;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Layout;
using Avalonia.Media;
using PSTerm.Desktop.Chrome;

namespace PSTerm.Desktop.Dialogs;

public static class Ask
{
    private static Window NewWindow(string title) => new()
    {
        Title = title,
        Width = 460,
        SizeToContent = SizeToContent.Height,
        CanResize = false,
        WindowStartupLocation = WindowStartupLocation.CenterOwner,
        Background = new SolidColorBrush(ChromeTheme.Current.Background),
        Foreground = new SolidColorBrush(ChromeTheme.Current.Text),
        FontSize = ChromeTheme.UiFontSize,
    };

    private static Button NewButton(string text) => new()
    {
        Content = text,
        Classes = { "chrome" },
        MinWidth = 96,
        Height = ChromeTheme.RowHeight,
    };

    /// <summary>Shows the question and returns the index of the button chosen, or -1 when closed. The first
    /// button is what Esc presses, the last what Enter presses.</summary>
    public static Task<int> Show(Window owner, string title, string message, string? detail, params string[] buttons)
        => ShowWithDefault(owner, title, message, detail, buttons.Length - 1, buttons);

    /// <summary>As <see cref="Show"/>, but Enter presses the button at <paramref name="defaultButton"/>: the safe
    /// one, for a question a stray Enter must not agree to.</summary>
    public static async Task<int> ShowWithDefault(Window owner, string title, string message, string? detail, int defaultButton, params string[] buttons)
    {
        int result = -1;
        var win = NewWindow(title);
        var t = ChromeTheme.Current;
        // Fingerprints and paths are not wrapped: a detail with long lines gets a wider window.
        if (!string.IsNullOrEmpty(detail) && detail!.Split('\n').Max(l => l.Length) > 58) win.Width = 640;
        var root = new StackPanel { Margin = new Thickness(16), Spacing = 12 };
        root.Children.Add(new TextBlock { Text = message, TextWrapping = TextWrapping.Wrap });
        if (!string.IsNullOrEmpty(detail))
        {
            root.Children.Add(new Border
            {
                Background = new SolidColorBrush(t.Field),
                BorderBrush = new SolidColorBrush(t.Border),
                BorderThickness = new Thickness(1),
                Padding = new Thickness(8),
                MaxHeight = 220,
                Child = new ScrollViewer
                {
                    Content = new TextBlock { Text = detail, FontFamily = new FontFamily(Platform.MonoFont), FontSize = 11.5, TextWrapping = TextWrapping.NoWrap },
                    HorizontalScrollBarVisibility = Avalonia.Controls.Primitives.ScrollBarVisibility.Auto,
                },
            });
        }
        var row = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6, HorizontalAlignment = HorizontalAlignment.Right, Margin = new Thickness(0, 6, 0, 0) };
        for (int i = 0; i < buttons.Length; i++)
        {
            int index = i;
            var b = NewButton(buttons[i]);
            b.IsDefault = i == defaultButton;
            b.IsCancel = i == 0;
            b.Click += (_, _) => { result = index; win.Close(); };
            row.Children.Add(b);
        }
        root.Children.Add(row);
        win.Content = root;
        await win.ShowDialog(owner);
        return result;
    }

    /// <summary>Asks for a line of text; null when cancelled.</summary>
    public static async Task<string?> Input(Window owner, string title, string prompt, string initial = "", string? tip = null)
    {
        string? result = null;
        var win = NewWindow(title);
        var root = new StackPanel { Margin = new Thickness(16), Spacing = 8 };
        root.Children.Add(new TextBlock { Text = prompt, TextWrapping = TextWrapping.Wrap });
        var box = new TextBox { Text = initial, Classes = { "chrome" }, Height = ChromeTheme.RowHeight };
        root.Children.Add(box);
        if (!string.IsNullOrEmpty(tip))
            root.Children.Add(new TextBlock { Text = tip, TextWrapping = TextWrapping.Wrap, Foreground = new SolidColorBrush(ChromeTheme.Current.TextMuted) });
        var row = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6, HorizontalAlignment = HorizontalAlignment.Right, Margin = new Thickness(0, 8, 0, 0) };
        var cancel = NewButton("Cancel");
        cancel.IsCancel = true;
        cancel.Click += (_, _) => win.Close();
        var ok = NewButton("OK");
        ok.IsDefault = true;
        ok.Click += (_, _) => { result = box.Text ?? ""; win.Close(); };
        row.Children.Add(cancel);
        row.Children.Add(ok);
        root.Children.Add(row);
        win.Content = root;
        win.Opened += (_, _) => { box.Focus(); box.SelectAll(); };
        await win.ShowDialog(owner);
        return result;
    }
}
