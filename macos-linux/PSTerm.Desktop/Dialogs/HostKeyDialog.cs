// PSTerm for macOS and Linux - HostKeyDialog.cs
// "Unknown host key": asked before an SSH session to a device whose key is not known yet, with the
// fingerprints, instead of ssh's yes/no question in the middle of a login (Show-PSTermHostKeyDialog).

using System.Collections.Generic;
using System.Linq;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Layout;
using Avalonia.Media;
using PSTerm.Desktop.Chrome;
using PSTerm.Desktop.Sessions;

namespace PSTerm.Desktop.Dialogs;

public sealed class HostKeyDialog : Window
{
    private readonly CheckBox _always = new() { Content = "Always trust unknown keys for this connection" };

    /// <summary>"Trust", "Always" (trust, and stop asking for this connection) or "Reject".</summary>
    public string Answer { get; private set; } = "Reject";

    public HostKeyDialog(string host, IReadOnlyList<KnownKey> keys)
    {
        var t = ChromeTheme.Current;
        Title = "Unknown host key";
        Width = 560;
        SizeToContent = SizeToContent.Height;
        CanResize = false;
        WindowStartupLocation = WindowStartupLocation.CenterOwner;
        Background = new SolidColorBrush(t.Background);
        Foreground = new SolidColorBrush(t.Text);
        FontSize = ChromeTheme.UiFontSize;

        var lines = keys.Select(k => k.KeyType.PadRight(8) + " " + k.Fingerprint).ToList();
        if (lines.Count == 0) lines.Add("(the fingerprint could not be read)");
        ToolTip.SetTip(_always, "Turns on 'Accept new host keys automatically' for this connection, so this question is not asked again. A host key that later CHANGES is still refused.");

        var trust = new Button { Content = "Trust and connect", Classes = { "chrome" }, MinWidth = 150, Height = ChromeTheme.RowHeight };
        // Cancel is what Enter presses: trusting a key takes a click (or Tab to the button).
        var cancel = new Button { Content = "Cancel", IsDefault = true, IsCancel = true, Classes = { "chrome" }, MinWidth = 96, Height = ChromeTheme.RowHeight };
        trust.Click += (_, _) => Choose(_always.IsChecked == true ? "Always" : "Trust");
        cancel.Click += (_, _) => Choose("Reject");

        Content = new StackPanel
        {
            Margin = new Thickness(16),
            Spacing = 12,
            Children =
            {
                new TextBlock
                {
                    Text = "PSTerm has not connected to '" + host + "' before, so its identity cannot be checked yet. Compare the fingerprint with the one the device reports (show ssh / crypto key) if you can, then decide whether to trust it.",
                    TextWrapping = TextWrapping.Wrap,
                },
                new Border
                {
                    Background = new SolidColorBrush(t.Field),
                    BorderBrush = new SolidColorBrush(t.Border),
                    BorderThickness = new Thickness(1),
                    Padding = new Thickness(8),
                    Child = new SelectableTextBlock { Text = string.Join("\n", lines), FontFamily = new FontFamily(Platform.MonoFont), FontSize = 12 },
                },
                _always,
                new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6, HorizontalAlignment = HorizontalAlignment.Right, Children = { cancel, trust } },
            },
        };
    }

    public void Choose(string answer)
    {
        Answer = answer;
        Close();
    }
}
