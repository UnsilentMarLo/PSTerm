// PSTerm for macOS and Linux - BaudDetectWindow.cs
// The speed being tried, with Cancel (Show-PSTermBaudProgress). It closes itself when the detection ends;
// closing it earlier cancels and waits for the line to be given back.

using System;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.Threading;
using PSTerm.Automation;
using PSTerm.Desktop.Chrome;

namespace PSTerm.Desktop.Dialogs;

public sealed class BaudDetectWindow : Window
{
    private readonly BaudDetectionJob _job;
    private readonly TextBlock _line = Kit.Muted("Starting...");
    private readonly Border _track;
    private readonly Border _fill;
    private readonly Button _cancel = Kit.Button("Cancel", "Stop, and put the speed back as it was.");
    private readonly DispatcherTimer _timer = new() { Interval = TimeSpan.FromMilliseconds(100) };

    public BaudDetectWindow(BaudDetectionJob job, string port)
    {
        _job = job;
        Kit.Style(this, "Detect speed", 460, 180);
        MinHeight = 0;
        Height = double.NaN; // as tall as what is in it
        SizeToContent = SizeToContent.Height;
        CanResize = false;
        var t = ChromeTheme.Current;

        var title = new TextBlock
        {
            Text = "Sending Enter on " + port + " at each common speed",
            TextTrimming = TextTrimming.CharacterEllipsis,
            FontWeight = FontWeight.SemiBold,
        };
        _fill = new Border { Background = new SolidColorBrush(t.Accent), HorizontalAlignment = HorizontalAlignment.Left, Width = 0 };
        _track = new Border { Height = 12, Background = new SolidColorBrush(t.Surface), BorderBrush = new SolidColorBrush(t.Border), BorderThickness = new Thickness(1), Child = _fill };
        _cancel.IsCancel = true;
        _cancel.Click += (_, _) => { _job.Cancel(); Tick(); };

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
            _job.Cancel();
            e.Cancel = true;
        };
        Closed += (_, _) => _timer.Stop();
    }

    private void Tick()
    {
        if (_job.Done)
        {
            _timer.Stop();
            Close();
            return;
        }
        if (_job.Cancelled)
        {
            _line.Text = "Canceling...";
            _cancel.IsEnabled = false;
            return;
        }
        if (_job.Step == 0) return;
        _line.Text = "Trying " + _job.CurrentRate + " baud (" + _job.Step + " of " + _job.Steps + ")...";
        _fill.Width = Math.Max(0, _track.Bounds.Width - 2) * _job.Step / _job.Steps;
    }
}
