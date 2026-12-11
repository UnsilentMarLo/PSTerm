// PSTerm for macOS and Linux - UpdateWindow.cs
// A newer PSTerm is out: what is new, and its page (Show-PSTermUpdateOffer on Windows, which can also install it).

using Avalonia;
using Avalonia.Automation;
using Avalonia.Controls;
using Avalonia.Layout;
using Avalonia.Media;
using PSTerm.Desktop.Chrome;
using PSTerm.Desktop.Sessions;

namespace PSTerm.Desktop.Dialogs;

public sealed class UpdateWindow : Window
{
    private readonly Release _release;
    private readonly TextBox _notes;

    public UpdateWindow(Release release, string current)
    {
        _release = release;
        Kit.Style(this, "PSTerm update", 600, 400);
        var head = new TextBlock { Text = "PSTerm " + release.Version + " is available. You have " + current + ".", FontWeight = FontWeight.SemiBold, TextWrapping = TextWrapping.Wrap };
        _notes = new TextBox
        {
            Classes = { "chrome" }, IsReadOnly = true, AcceptsReturn = true, TextWrapping = TextWrapping.Wrap,
            Text = release.Notes.Length > 0 ? release.Notes.Replace("\r\n", "\n") : "This release has no notes.",
            VerticalContentAlignment = VerticalAlignment.Top,
        };
        AutomationProperties.SetName(_notes, "What is new");
        var foot = Kit.Muted("PSTerm for " + (Platform.IsMac ? "macOS" : "Linux") + " does not replace itself: get the new version from the release page, or build it from the source (macos-linux/build-app.sh). Your connections, settings and logs stay where they are.");
        bool page = Updates.CanOpen(release);
        var open = Kit.Button(page ? "Open page" : "OK", page ? release.PageUrl : null, 100);
        open.IsDefault = true;
        open.Click += (_, _) => { if (page) Platform.OpenUrl(release.PageUrl); Opened_ = page; Close(); };
        var later = Kit.Button("Later");
        later.IsCancel = true;
        later.Click += (_, _) => Close();
        later.IsVisible = page;
        var buttons = Kit.Row(open, later);
        buttons.HorizontalAlignment = HorizontalAlignment.Right;

        var body = new DockPanel { Margin = new Thickness(16) };
        DockPanel.SetDock(head, Dock.Top);
        head.Margin = new Thickness(0, 0, 0, 10);
        DockPanel.SetDock(buttons, Dock.Bottom);
        buttons.Margin = new Thickness(0, 10, 0, 0);
        DockPanel.SetDock(foot, Dock.Bottom);
        foot.Margin = new Thickness(0, 10, 0, 0);
        body.Children.Add(head);
        body.Children.Add(buttons);
        body.Children.Add(foot);
        body.Children.Add(_notes);
        Content = body;
        Opened += (_, _) => open.Focus();
    }

    /// <summary>Whether the page was opened.</summary>
    public bool Opened_ { get; private set; }
    public string NotesText => _notes.Text ?? "";
}
