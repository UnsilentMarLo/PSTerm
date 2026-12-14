// PSTerm for macOS and Linux - UpdateWindow.cs
// A newer PSTerm is out: what is new, and installing it (Show-PSTermUpdateOffer on Windows). The window
// downloads and checks it; the main window puts it in place and restarts.

using System;
using System.Threading;
using Avalonia;
using Avalonia.Automation;
using Avalonia.Controls;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.Threading;
using PSTerm.Desktop.Chrome;
using PSTerm.Desktop.Sessions;

namespace PSTerm.Desktop.Dialogs;

public sealed class UpdateWindow : Window
{
    private readonly Release _release;
    private readonly TextBox _notes;
    private readonly TextBlock _foot = Kit.Muted();
    private readonly ProgressBar _bar = new() { Minimum = 0, Maximum = 1, Height = 8, IsVisible = false };
    private readonly Button _install;
    private readonly Button _later;
    private CancellationTokenSource? _cancel;

    public UpdateWindow(Release release, string current)
    {
        _release = release;
        Kit.Style(this, "PSTerm update", 600, 420);
        var head = new TextBlock { Text = "PSTerm " + release.Version + " is available. You have " + current + ".", FontWeight = FontWeight.SemiBold, TextWrapping = TextWrapping.Wrap };
        _notes = new TextBox
        {
            Classes = { "chrome" }, IsReadOnly = true, AcceptsReturn = true, TextWrapping = TextWrapping.Wrap,
            Text = release.Notes.Length > 0 ? release.Notes.Replace("\r\n", "\n") : "This release has no notes.",
            VerticalContentAlignment = VerticalAlignment.Top,
        };
        AutomationProperties.SetName(_notes, "What is new");
        AutomationProperties.SetName(_bar, "Download progress");

        string? why = release.PackageUrl.Length == 0 || release.SumsUrl.Length == 0
            ? "This release has no package for this computer."
            : Updates.CannotInstall();
        _foot.Text = why == null
            ? "PSTerm downloads the new version, checks it against the release's checksum, replaces itself and starts again. Your connections, settings and logs stay where they are."
            : why + " Get the new version from the release page. Your connections, settings and logs stay where they are.";

        bool page = Updates.CanOpen(release);
        _install = Kit.Button("Install and restart", "Download this version and put it in place of the one running.", 140);
        _install.IsVisible = why == null;
        _install.Click += async (_, _) => await Download();
        var open = Kit.Button("Open page", page ? release.PageUrl : null, 100);
        open.IsVisible = page;
        open.Click += (_, _) => { Platform.OpenUrl(release.PageUrl); Opened_ = true; Close(); };
        _later = Kit.Button("Later");
        _later.IsCancel = true;
        _later.Click += (_, _) => Close();
        (why == null ? _install : page ? open : _later).IsDefault = true;
        var buttons = Kit.Row(_install, open, _later);
        buttons.HorizontalAlignment = HorizontalAlignment.Right;

        var body = new DockPanel { Margin = new Thickness(16) };
        DockPanel.SetDock(head, Dock.Top);
        head.Margin = new Thickness(0, 0, 0, 10);
        DockPanel.SetDock(buttons, Dock.Bottom);
        buttons.Margin = new Thickness(0, 10, 0, 0);
        DockPanel.SetDock(_foot, Dock.Bottom);
        _foot.Margin = new Thickness(0, 10, 0, 0);
        DockPanel.SetDock(_bar, Dock.Bottom);
        _bar.Margin = new Thickness(0, 10, 0, 0);
        body.Children.Add(head);
        body.Children.Add(buttons);
        body.Children.Add(_foot);
        body.Children.Add(_bar);
        body.Children.Add(_notes);
        Content = body;
        Opened += (_, _) => (why == null ? _install : page ? open : _later).Focus();
        // Closing the window stops a download.
        Closed += (_, _) => _cancel?.Cancel();
    }

    private async System.Threading.Tasks.Task Download()
    {
        _install.IsEnabled = false;
        _later.Content = "Cancel";
        _bar.IsVisible = true;
        var cancel = _cancel = new CancellationTokenSource();
        try
        {
            var staged = await System.Threading.Tasks.Task.Run(() => Updates.Download(_release,
                (step, part) => Dispatcher.UIThread.Post(() => { _foot.Text = step + "..."; _bar.Value = part; }), cancel.Token));
            // Closed while it finished: nothing is installed.
            if (cancel.IsCancellationRequested) { Updates.Remove(staged.Staging); return; }
            Staged = staged;
            Close();
        }
        catch (OperationCanceledException) { }
        catch (Exception ex)
        {
            _bar.IsVisible = false;
            _foot.Text = "The update could not be installed: " + ex.Message;
            _install.IsEnabled = true;
            _later.Content = "Later";
        }
    }

    /// <summary>The version that was downloaded and is to be installed; null when none is.</summary>
    public StagedUpdate? Staged { get; private set; }
    /// <summary>Whether the page was opened.</summary>
    public bool Opened_ { get; private set; }
    public string NotesText => _notes.Text ?? "";
    public string FootText => _foot.Text ?? "";
}
