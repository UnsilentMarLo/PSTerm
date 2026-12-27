// PSTerm for macOS and Linux - DnsCheckWindow.cs
// "Check names in DNS": waits for the answers, then lists what is out of step with what can be changed
// ticked (Invoke-PSTermDnsCheck in src/Ui/PortsAndNames.ps1).

using System;
using System.Collections.Generic;
using System.Linq;
using Avalonia;
using Avalonia.Automation;
using Avalonia.Controls;
using Avalonia.Media;
using Avalonia.Threading;
using PSTerm.Desktop.Chrome;
using PSTerm.Desktop.Sessions;

namespace PSTerm.Desktop.Dialogs;

public sealed class DnsCheckWindow : Window
{
    private readonly List<DnsEntry> _entries;
    private readonly TextBlock _status = new() { TextWrapping = TextWrapping.Wrap };
    private readonly ProgressBar _bar = new() { Minimum = 0, Height = 8 };
    private readonly StackPanel _lines = new() { Spacing = 2 };
    private readonly Button _apply;
    private readonly List<(CheckBox Tick, DnsProposal Proposal)> _ticks = new();
    private readonly DispatcherTimer _timer = new() { Interval = TimeSpan.FromMilliseconds(100) };
    private readonly DateTime _started = DateTime.UtcNow;

    /// <summary>The changes to make, after Apply; null when nothing was chosen or the window was closed.</summary>
    public List<DnsProposal>? Result { get; private set; }
    /// <summary>What was found, once the answers are in (also for the tests).</summary>
    public List<DnsProposal>? Found { get; private set; }

    public DnsCheckWindow(List<DnsEntry> entries)
    {
        _entries = entries;
        Kit.Style(this, "Check names in DNS", 680, 460);
        _bar.Maximum = entries.Count;
        _apply = Kit.Button("Apply", "Make the checked changes.", 100);
        _apply.IsVisible = false;
        _apply.Click += (_, _) =>
        {
            Result = _ticks.Where(t => t.Tick.IsChecked == true).Select(t => t.Proposal).ToList();
            Close();
        };
        var footer = Kit.Footer(this, _apply);

        var top = new StackPanel { Spacing = 8, Margin = new Thickness(0, 0, 0, 10) };
        top.Children.Add(_status);
        top.Children.Add(_bar);
        var scroll = new ScrollViewer { Content = _lines };
        AutomationProperties.SetName(scroll, "What DNS says");

        var body = new DockPanel { Margin = new Thickness(16) };
        DockPanel.SetDock(top, Dock.Top);
        DockPanel.SetDock(footer, Dock.Bottom);
        body.Children.Add(top);
        body.Children.Add(footer);
        body.Children.Add(scroll);
        Content = body;

        _timer.Tick += (_, _) => Poll();
        Closed += (_, _) => _timer.Stop();
        DnsCheck.Start(entries);
        Poll();
        if (Found == null) _timer.Start();
    }

    private void Poll()
    {
        int done = _entries.Count(e => e.Done);
        _bar.Value = done;
        _status.Text = "Asking DNS about " + _entries.Count + (_entries.Count == 1 ? " connection: " : " connections: ") + done + " answered";
        // Each lookup ends by itself; this is the longest it is waited for.
        if (done < _entries.Count && (DateTime.UtcNow - _started).TotalSeconds <= 15) return;
        _timer.Stop();
        foreach (var e in _entries) e.Take();
        Show(DnsCheck.Proposals(_entries));
    }

    private void Show(List<DnsProposal> found)
    {
        Found = found;
        _bar.IsVisible = false;
        int changes = found.Count(f => f.Kind != DnsKind.NotFound);
        _status.Text = found.Count == 0 ? (_entries.Count == 1 ? "The connection matches DNS." : "All " + _entries.Count + " connections match DNS.")
            : changes > 0 ? "The checked changes are made when you press Apply." : "Nothing to change.";
        _apply.IsVisible = changes > 0;
        var groups = new[]
        {
            (DnsKind.Rename, "Rename to the name DNS gives the address"),
            (DnsKind.Address, "Change the address: the name points somewhere else now"),
            (DnsKind.NotFound, "Not found in DNS (nothing is changed)"),
        };
        foreach (var (kind, title) in groups)
        {
            var these = found.Where(f => f.Kind == kind).ToList();
            if (these.Count == 0) continue;
            _lines.Children.Add(new TextBlock { Text = title + " (" + these.Count + ")", FontWeight = FontWeight.SemiBold, Margin = new Thickness(0, 6, 0, 2), TextWrapping = TextWrapping.Wrap });
            foreach (var proposal in these)
            {
                if (kind == DnsKind.NotFound)
                {
                    var line = Kit.Muted(proposal.Text);
                    line.Margin = new Thickness(26, 0, 0, 0);
                    _lines.Children.Add(line);
                    continue;
                }
                var tick = new CheckBox { Content = Kit.Access(proposal.Text), IsChecked = true, Margin = new Thickness(8, 0, 0, 0) };
                _ticks.Add((tick, proposal));
                _lines.Children.Add(tick);
            }
        }
    }
}
