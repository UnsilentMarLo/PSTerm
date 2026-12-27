// PSTerm for macOS and Linux - ScratchpadWindow.cs
// A small window beside the terminal to write or paste lines, edit them and send them one at a time or a few
// together (src/Ui/Tools.ps1, Show-PSTermScratchpad). Not modal. What is in it stays in memory until PSTerm
// closes; it is never written to disk.

using System;
using System.Linq;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Primitives;
using Avalonia.Input;
using Avalonia.Interactivity;
using Avalonia.Layout;
using Avalonia.Media;
using PSTerm.Desktop.Chrome;
using PSTerm.Desktop.Sessions;

namespace PSTerm.Desktop.Dialogs;

public sealed class ScratchpadWindow : Window
{
    private static readonly Regex LineBreak = new("\r\n|\n|\r");

    private readonly Func<TerminalTab?> _active;
    private readonly TextBox _box = new()
    {
        Classes = { "chrome" },
        AcceptsReturn = true,
        TextWrapping = TextWrapping.NoWrap,
        VerticalContentAlignment = VerticalAlignment.Top,
        Padding = new Thickness(8, 6),
        FontFamily = new FontFamily(Platform.MonoFont),
    };
    private readonly TextBlock _said = Kit.Muted();
    private bool _sending;

    public ScratchpadWindow(string text, double fontSize, Func<TerminalTab?> active)
    {
        _active = active;
        Kit.Style(this, "Scratchpad", 520, 360);
        MinWidth = 380;
        MinHeight = 260;
        WindowStartupLocation = WindowStartupLocation.Manual;
        ShowInTaskbar = false;

        _box.Text = text;
        _box.FontSize = fontSize;
        ScrollViewer.SetHorizontalScrollBarVisibility(_box, ScrollBarVisibility.Auto);
        ScrollViewer.SetVerticalScrollBarVisibility(_box, ScrollBarVisibility.Auto);
        Avalonia.Automation.AutomationProperties.SetName(_box, "Lines to send");

        var hint = Kit.Muted((Platform.IsMac ? "Cmd" : "Ctrl") + "+Enter sends the selected lines, or the line the cursor is on, to the tab in front. Nothing here is saved to disk.");
        hint.Margin = new Thickness(0, 0, 0, 8);
        _said.TextWrapping = TextWrapping.NoWrap;
        _said.TextTrimming = TextTrimming.CharacterEllipsis;
        _said.Margin = new Thickness(0, 6, 0, 0);
        _said.MinHeight = 16;

        var send = Kit.Button("Send");
        send.Click += async (_, _) => await Send();

        var body = new DockPanel { Margin = new Thickness(16) };
        var footer = Kit.Footer(this, send);
        DockPanel.SetDock(hint, Dock.Top);
        DockPanel.SetDock(footer, Dock.Bottom);
        DockPanel.SetDock(_said, Dock.Bottom);
        body.Children.Add(hint);
        body.Children.Add(footer);
        body.Children.Add(_said);
        body.Children.Add(_box);
        Content = body;

        // Before the box, which would take it as a new line.
        AddHandler(KeyDownEvent, async (_, e) =>
        {
            if (e.Key != Key.Enter || !e.KeyModifiers.HasFlag(Platform.IsMac ? KeyModifiers.Meta : KeyModifiers.Control)) return;
            e.Handled = true;
            await Send();
        }, RoutingStrategies.Tunnel);
        Opened += (_, _) =>
        {
            _box.CaretIndex = _box.SelectionStart = _box.SelectionEnd = (_box.Text ?? "").Length;
            _box.Focus();
        };
    }

    /// <summary>What is in the box, for the window to keep while the scratchpad is closed.</summary>
    public string Text => _box.Text ?? "";

    /// <summary>What was said about the last send ("" before the first).</summary>
    public string Said => _said.Text ?? "";

    /// <summary>Beside the lower right of the main window, away from the prompt on the left.</summary>
    public void PlaceBeside(Window owner)
    {
        double scale = owner.RenderScaling;
        var at = owner.Position;
        Position = new PixelPoint(at.X + (int)(Math.Max(0, owner.Bounds.Width - Width - 24) * scale), at.Y + (int)(Math.Max(0, owner.Bounds.Height - Height - 48) * scale));
    }

    /// <summary>Send the selected lines, or the line the cursor is on, to the tab in front, with the same
    /// questions and pacing as a paste.</summary>
    public async Task Send()
    {
        if (_sending) return;
        _sending = true;
        try { _said.Text = await SendNow(); }
        finally { _sending = false; }
        _box.Focus();
    }

    private async Task<string> SendNow()
    {
        var tab = _active();
        if (tab == null || !tab.IsLive) return "There is no open connection to send to.";

        string all = _box.Text ?? "";
        var lines = LineBreak.Split(all);
        int LineOf(int position) => LineBreak.Matches(all[..position]).Count;
        bool selected = _box.SelectionStart != _box.SelectionEnd;
        int start = Math.Clamp(selected ? Math.Min(_box.SelectionStart, _box.SelectionEnd) : _box.CaretIndex, 0, all.Length);
        int first = LineOf(start), last = first;
        // Whole lines, also when only part of one is selected. A selection that ends at the start of a line does not take it.
        if (selected) last = LineBreak.Matches(all[..Math.Clamp(Math.Max(_box.SelectionStart, _box.SelectionEnd), 0, all.Length)].TrimEnd('\r', '\n')).Count;
        string text = string.Join("\r", lines.Skip(first).Take(Math.Max(first, last) - first + 1)).TrimEnd('\r');

        string said;
        if (text.Trim().Length == 0) said = "Nothing to send: the line is empty.";
        else if (await tab.View.SendLines(text) && tab.IsLive)
        {
            int count = text.Split('\r').Length;
            said = "Sent " + count + " line" + (count != 1 ? "s" : "") + " to '" + tab.Profile.Name + "'.";
        }
        else return "Not sent.";

        // Without a selection the cursor goes on to the next line, so the same key again sends that one.
        if (!selected && LineBreak.Match(all, start) is { Success: true } next)
            _box.CaretIndex = _box.SelectionStart = _box.SelectionEnd = next.Index + next.Length;
        return said;
    }
}
