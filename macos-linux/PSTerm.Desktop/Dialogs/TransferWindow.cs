// PSTerm for macOS and Linux - TransferWindow.cs
// Shows how a file transfer is going and lets it be cancelled (Show-PSTermTransferProgress). It closes
// itself when the transfer ends; closing it earlier cancels the transfer and waits for the line to be
// given back, so the line is never left half-taken.

using System;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.Threading;
using PSTerm.Desktop.Chrome;
using PSTerm.Desktop.Sessions;
using PSTerm.Transfer;

namespace PSTerm.Desktop.Dialogs;

public sealed class TransferWindow : Window
{
    private readonly TransferJob _job;
    private readonly TextBlock _line = Kit.Muted("Waiting for the device...");
    private readonly Border _track;
    private readonly Border _fill;
    private readonly Button _cancel = Kit.Button("Cancel", "Stop the transfer. The device is told to stop too.");
    private readonly DispatcherTimer _timer = new() { Interval = TimeSpan.FromMilliseconds(200) };
    private bool _cancelling;

    public TransferWindow(TransferJob job)
    {
        _job = job;
        Kit.Style(this, job.Sending ? "Sending a file" : "Receiving a file", 520, 190);
        Height = double.NaN;
        MinHeight = 0;
        SizeToContent = SizeToContent.Height;
        CanResize = false;
        var t = ChromeTheme.Current;

        var title = new TextBlock
        {
            Text = job.Protocol.ToUpperInvariant() + ": " + (job.Sending ? System.IO.Path.GetFileName(job.Path) : job.Path),
            TextTrimming = TextTrimming.CharacterEllipsis,
            FontWeight = FontWeight.SemiBold,
        };
        _fill = new Border { Background = new SolidColorBrush(t.Accent), HorizontalAlignment = HorizontalAlignment.Left, Width = 0 };
        // A bar only when the length is known (YMODEM sends it, XMODEM does not).
        _track = new Border { Height = 12, Background = new SolidColorBrush(t.Surface), BorderBrush = new SolidColorBrush(t.Border), BorderThickness = new Thickness(1), Child = _fill, IsVisible = false };
        _cancel.Click += (_, _) => { _cancelling = true; _job.Cancel(); Tick(); };

        var buttons = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right };
        buttons.Children.Add(_cancel);
        var body = new StackPanel { Spacing = 10, Margin = new Thickness(16) };
        body.Children.Add(title);
        body.Children.Add(_track);
        body.Children.Add(_line);
        body.Children.Add(buttons);
        Content = body;

        _timer.Tick += (_, _) => Tick();
        Opened += (_, _) => _timer.Start();
        Closing += (_, e) =>
        {
            if (_job.Done) return;
            _cancelling = true;
            _job.Cancel();
            e.Cancel = true;
        };
        Closed += (_, _) => _timer.Stop();
    }

    /// <summary>The line under the bar, as it is now (for the tests).</summary>
    public string LineText => _line.Text ?? "";

    /// <summary>Look at the job: update the line and the bar, or close when it has ended.</summary>
    internal void Tick()
    {
        if (_job.Done)
        {
            _timer.Stop();
            Close();
            return;
        }
        var p = _job.Progress;
        string text = p.Message.Length > 0 ? p.Message : Transfers.FormatBytes(p.Bytes) + (p.Total >= 0 ? " of " + Transfers.FormatBytes(p.Total) : "");
        if (p.Retries > 0) text += "   (" + p.Retries + " block" + (p.Retries != 1 ? "s" : "") + " repeated)";
        if (_cancelling) text = "Canceling...";
        _line.Text = text;
        if (p.Total > 0)
        {
            _track.IsVisible = true;
            double inner = Math.Max(0, _track.Bounds.Width - 2);
            _fill.Width = inner * Math.Min(1.0, p.Bytes / (double)p.Total);
        }
        _cancel.IsEnabled = !_cancelling;
    }
}
