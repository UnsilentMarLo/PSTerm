// PSTerm for macOS and Linux - LayoutPicture.cs
// A small picture of a split-view layout for its menu entry: the panes as boxes (New-PSTermLayoutImage
// on Windows). The layout in use is marked by a frame round its picture.

using Avalonia;
using Avalonia.Controls;
using Avalonia.Media;
using PSTerm.Layout;

namespace PSTerm.Desktop.Chrome;

public sealed class LayoutPicture : Control
{
    private const int PictureWidth = 30, PictureHeight = 20, Pad = 3;
    private readonly PaneLayoutResult? _layout;
    private readonly bool _current;

    public LayoutPicture(string spec, bool current)
    {
        _current = current;
        _layout = PaneTree.Parse(spec)?.Layout(new PaneRect(0, 0, PictureWidth, PictureHeight), 2);
        Width = PictureWidth + Pad * 2;
        Height = PictureHeight + Pad * 2;
        IsHitTestVisible = false;
    }

    public override void Render(DrawingContext ctx)
    {
        var t = ChromeTheme.Current;
        var fill = new SolidColorBrush(Color.FromArgb(190, t.Text.R, t.Text.G, t.Text.B));
        if (_layout != null)
            foreach (var r in _layout.Bounds)
                ctx.FillRectangle(fill, new Rect(Pad + r.X, Pad + r.Y, r.Width, r.Height));
        if (_current)
            ctx.DrawRectangle(null, new Pen(new SolidColorBrush(t.Accent), 1.5), new Rect(0.75, 0.75, Width - 1.5, Height - 1.5), 3, 3);
    }
}
