// PSTerm - PaneTree.cs
// The arrangement of the split view: a tree whose leaves are panes and whose other nodes split their
// space between children, side by side (Columns) or one above the other (Rows), by weight.
//
// This is only the arrangement: where each pane is, where the dividers are, what splitting, closing or
// moving a pane does to the tree, and how it is written down. What a pane shows is up to the host, which
// keeps it in PaneNode.Content. Nothing here touches a window, so the Windows and the Mac and Linux
// editions share this file, and one set of tests holds for both.
//
// Written down it reads like p (one pane), c(p,p) (two side by side), r(c(p,p),p:0.3) (a row of two
// above one that gets 30 percent). The older layout names (Single, Columns, Rows, Grid) still read.
//
// C# 5 only - see Cell.cs for why.

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Text;

namespace PSTerm.Layout
{
    /// <summary>How a split divides its space: Columns puts the children side by side, Rows one above the other.</summary>
    public enum SplitDirection
    {
        Columns,
        Rows
    }

    /// <summary>A side of a pane, or its middle: where something dropped on a pane would go.</summary>
    public enum DockEdge
    {
        Left,
        Right,
        Top,
        Bottom,
        Centre
    }

    public struct PaneRect
    {
        public int X;
        public int Y;
        public int Width;
        public int Height;

        public PaneRect(int x, int y, int width, int height)
        {
            X = x;
            Y = y;
            Width = width;
            Height = height;
        }

        public int Right { get { return X + Width; } }
        public int Bottom { get { return Y + Height; } }
        public bool Contains(int x, int y) { return x >= X && x < X + Width && y >= Y && y < Y + Height; }
        public override string ToString() { return X + "," + Y + " " + Width + "x" + Height; }
    }

    public sealed class PaneNode
    {
        public PaneNode Parent;
        /// <summary>The nodes this one splits into, in order; none for a pane.</summary>
        public readonly List<PaneNode> Children = new List<PaneNode>();
        /// <summary>Only for a node with children: how they are laid out.</summary>
        public SplitDirection Direction;
        /// <summary>This node's share of its parent's space, relative to its brothers and sisters.</summary>
        public double Weight = 1.0;
        /// <summary>What the host shows in a pane (the tree never looks at it).</summary>
        public object Content;

        public bool IsLeaf { get { return Children.Count == 0; } }
    }

    /// <summary>The gap between two neighbours of one split, the thing a user drags.</summary>
    public sealed class PaneDivider
    {
        public PaneNode Parent;
        /// <summary>It lies between Parent.Children[Index] and Parent.Children[Index + 1].</summary>
        public int Index;
        public PaneRect Bounds;
        /// <summary>True when the line runs up and down, which is between side by side panes.</summary>
        public bool Vertical;
        /// <summary>Where the child before the gap begins, along the split's direction.</summary>
        public int Start;
        /// <summary>The two neighbours' sizes added up, gap not counted.</summary>
        public int Span;
    }

    public sealed class PaneLayoutResult
    {
        public PaneNode[] Leaves;
        public PaneRect[] Bounds;
        public List<PaneDivider> Dividers;
    }

    public sealed class PaneTree
    {
        /// <summary>No more panes than this are read from a written layout or made by splitting.</summary>
        public const int MaxPanes = 64;
        private const int MaxDepth = 12;

        public PaneNode Root;

        public PaneTree()
        {
            Root = new PaneNode();
        }

        // =====================================================================
        // Reading it
        // =====================================================================

        /// <summary>The panes, left to right and top to bottom as the tree is laid out.</summary>
        public List<PaneNode> Leaves()
        {
            List<PaneNode> list = new List<PaneNode>();
            Collect(Root, list);
            return list;
        }

        private static void Collect(PaneNode node, List<PaneNode> list)
        {
            if (node.IsLeaf) { list.Add(node); return; }
            for (int i = 0; i < node.Children.Count; i++) Collect(node.Children[i], list);
        }

        public int Count { get { return Leaves().Count; } }

        public int IndexOf(PaneNode leaf) { return Leaves().IndexOf(leaf); }

        public PaneTree Copy()
        {
            PaneTree copy = new PaneTree();
            copy.Root = CopyNode(Root, null);
            return copy;
        }

        private static PaneNode CopyNode(PaneNode node, PaneNode parent)
        {
            PaneNode made = new PaneNode();
            made.Parent = parent;
            made.Direction = node.Direction;
            made.Weight = node.Weight;
            made.Content = node.Content;
            for (int i = 0; i < node.Children.Count; i++) made.Children.Add(CopyNode(node.Children[i], made));
            return made;
        }

        // =====================================================================
        // Geometry
        // =====================================================================

        /// <summary>Where every pane and every divider lies in this area, with this much space between panes.</summary>
        public PaneLayoutResult Layout(PaneRect area, int gap)
        {
            PaneLayoutResult result = new PaneLayoutResult();
            List<PaneNode> leaves = new List<PaneNode>();
            List<PaneRect> bounds = new List<PaneRect>();
            result.Dividers = new List<PaneDivider>();
            Place(Root, area, Math.Max(0, gap), leaves, bounds, result.Dividers);
            result.Leaves = leaves.ToArray();
            result.Bounds = bounds.ToArray();
            return result;
        }

        private static void Place(PaneNode node, PaneRect rect, int gap, List<PaneNode> leaves, List<PaneRect> bounds, List<PaneDivider> dividers)
        {
            if (node.IsLeaf) { leaves.Add(node); bounds.Add(rect); return; }

            int n = node.Children.Count;
            bool across = node.Direction == SplitDirection.Columns;
            int extent = across ? rect.Width : rect.Height;
            int total = Math.Max(0, extent - gap * (n - 1));
            double sum = 0;
            for (int i = 0; i < n; i++) sum += Math.Max(0.0001, node.Children[i].Weight);

            int origin = across ? rect.X : rect.Y;
            int used = 0;
            double cumulative = 0;
            int previousStart = 0;
            int previousSize = 0;
            for (int i = 0; i < n; i++)
            {
                cumulative += Math.Max(0.0001, node.Children[i].Weight);
                int end = i == n - 1 ? total : (int)Math.Round(total * cumulative / sum);
                int size = Math.Max(0, end - used);
                int start = origin + used + gap * i;
                PaneRect child = across
                    ? new PaneRect(start, rect.Y, size, rect.Height)
                    : new PaneRect(rect.X, start, rect.Width, size);
                if (i > 0)
                {
                    PaneDivider divider = new PaneDivider();
                    divider.Parent = node;
                    divider.Index = i - 1;
                    divider.Vertical = across;
                    divider.Start = previousStart;
                    divider.Span = previousSize + size;
                    int gapStart = start - gap;
                    divider.Bounds = across
                        ? new PaneRect(gapStart, rect.Y, gap, rect.Height)
                        : new PaneRect(rect.X, gapStart, rect.Width, gap);
                    dividers.Add(divider);
                }
                Place(node.Children[i], child, gap, leaves, bounds, dividers);
                previousStart = start;
                previousSize = size;
                used = end;
            }
        }

        /// <summary>
        /// The divider has been dragged so that the pane before it is this big: shift the weights of the two
        /// neighbours to match, neither going under minSize (when they cannot both have it, they share).
        /// </summary>
        public static void SetBeforeSize(PaneDivider divider, int size, int minSize)
        {
            if (divider == null || divider.Span <= 0) return;
            int low = minSize;
            int high = divider.Span - minSize;
            if (high < low) { low = divider.Span / 2; high = low; }
            int before = Math.Max(low, Math.Min(high, size));
            PaneNode a = divider.Parent.Children[divider.Index];
            PaneNode b = divider.Parent.Children[divider.Index + 1];
            double pair = Math.Max(0.0001, a.Weight) + Math.Max(0.0001, b.Weight);
            a.Weight = pair * before / divider.Span;
            b.Weight = pair - a.Weight;
        }

        /// <summary>The two panes next to a divider share their space equally again.</summary>
        public static void Equalise(PaneDivider divider)
        {
            if (divider == null) return;
            PaneNode a = divider.Parent.Children[divider.Index];
            PaneNode b = divider.Parent.Children[divider.Index + 1];
            double pair = Math.Max(0.0001, a.Weight) + Math.Max(0.0001, b.Weight);
            a.Weight = pair / 2;
            b.Weight = pair / 2;
        }

        /// <summary>Every pane gets the same share again.</summary>
        public void EqualiseAll()
        {
            EqualiseNode(Root);
        }

        private static void EqualiseNode(PaneNode node)
        {
            for (int i = 0; i < node.Children.Count; i++)
            {
                node.Children[i].Weight = 1.0;
                EqualiseNode(node.Children[i]);
            }
        }

        // =====================================================================
        // Dropping onto a pane, and moving around between panes
        // =====================================================================

        /// <summary>
        /// Which part of a pane a point in it is over: the outer quarter on a side is that side, the rest the
        /// middle. In a corner the side the point is nearer to wins. Outside the pane there is no edge (Centre).
        /// </summary>
        public static DockEdge ZoneAt(PaneRect pane, int x, int y)
        {
            if (!pane.Contains(x, y) || pane.Width <= 0 || pane.Height <= 0) return DockEdge.Centre;
            double fx = (x - pane.X + 0.5) / pane.Width;
            double fy = (y - pane.Y + 0.5) / pane.Height;
            double left = fx, right = 1 - fx, top = fy, bottom = 1 - fy;
            double nearest = Math.Min(Math.Min(left, right), Math.Min(top, bottom));
            if (nearest >= 0.25) return DockEdge.Centre;
            if (nearest == left) return DockEdge.Left;
            if (nearest == right) return DockEdge.Right;
            if (nearest == top) return DockEdge.Top;
            return DockEdge.Bottom;
        }

        /// <summary>
        /// The pane next to this one in a direction (Left, Right, Top or Bottom), judged by where the panes lie:
        /// the nearest that overlaps it, and of those the one most in line with its middle. -1 when there is none.
        /// </summary>
        public static int Neighbour(PaneRect[] bounds, int from, DockEdge direction)
        {
            if (bounds == null || from < 0 || from >= bounds.Length || direction == DockEdge.Centre) return -1;
            PaneRect me = bounds[from];
            int best = -1;
            long bestScore = long.MaxValue;
            for (int i = 0; i < bounds.Length; i++)
            {
                if (i == from) continue;
                PaneRect o = bounds[i];
                long distance;
                long across;
                bool overlaps;
                switch (direction)
                {
                    case DockEdge.Left:
                        distance = me.X - o.Right; overlaps = o.Y < me.Bottom && o.Bottom > me.Y;
                        across = Math.Abs((o.Y + o.Height / 2) - (me.Y + me.Height / 2)); break;
                    case DockEdge.Right:
                        distance = o.X - me.Right; overlaps = o.Y < me.Bottom && o.Bottom > me.Y;
                        across = Math.Abs((o.Y + o.Height / 2) - (me.Y + me.Height / 2)); break;
                    case DockEdge.Top:
                        distance = me.Y - o.Bottom; overlaps = o.X < me.Right && o.Right > me.X;
                        across = Math.Abs((o.X + o.Width / 2) - (me.X + me.Width / 2)); break;
                    default:
                        distance = o.Y - me.Bottom; overlaps = o.X < me.Right && o.Right > me.X;
                        across = Math.Abs((o.X + o.Width / 2) - (me.X + me.Width / 2)); break;
                }
                if (!overlaps || distance < 0) continue;
                long score = distance * 100000L + across;
                if (score < bestScore) { bestScore = score; best = i; }
            }
            return best;
        }

        // =====================================================================
        // Changing it
        // =====================================================================

        /// <summary>
        /// Make room beside a pane (Left, Right, Top or Bottom of it) and return the new, empty pane. Beside
        /// a pane whose own split already runs that way it simply joins that split and takes half of the
        /// pane's space; otherwise the pane and the new one become a split of their own. Null when the tree
        /// already has the most panes allowed, or the edge is Centre.
        /// </summary>
        public PaneNode Split(PaneNode leaf, DockEdge edge, object content)
        {
            if (leaf == null || !leaf.IsLeaf || edge == DockEdge.Centre || Count >= MaxPanes) return null;
            SplitDirection direction = (edge == DockEdge.Left || edge == DockEdge.Right) ? SplitDirection.Columns : SplitDirection.Rows;
            bool before = edge == DockEdge.Left || edge == DockEdge.Top;

            PaneNode made = new PaneNode();
            made.Content = content;
            PaneNode parent = leaf.Parent;
            if (parent != null && parent.Direction == direction)
            {
                int at = parent.Children.IndexOf(leaf);
                leaf.Weight = leaf.Weight / 2;
                made.Weight = leaf.Weight;
                made.Parent = parent;
                parent.Children.Insert(before ? at : at + 1, made);
                return made;
            }

            PaneNode split = new PaneNode();
            split.Direction = direction;
            split.Weight = leaf.Weight;
            split.Parent = parent;
            if (parent == null) Root = split;
            else parent.Children[parent.Children.IndexOf(leaf)] = split;
            leaf.Weight = 1.0;
            made.Weight = 1.0;
            leaf.Parent = split;
            made.Parent = split;
            if (before) { split.Children.Add(made); split.Children.Add(leaf); }
            else { split.Children.Add(leaf); split.Children.Add(made); }
            return made;
        }

        /// <summary>Take a pane out: its space goes to its neighbour, and a split left with one child is gone. False for the last pane.</summary>
        public bool Remove(PaneNode leaf)
        {
            if (leaf == null || !leaf.IsLeaf || leaf.Parent == null) return false;
            PaneNode parent = leaf.Parent;
            int at = parent.Children.IndexOf(leaf);
            PaneNode heir = parent.Children[at > 0 ? at - 1 : at + 1];
            heir.Weight += leaf.Weight;
            parent.Children.RemoveAt(at);
            leaf.Parent = null;
            if (parent.Children.Count == 1) Collapse(parent);
            return true;
        }

        /// <summary>A split with only one child is that child; it takes the split's place and share.</summary>
        private void Collapse(PaneNode split)
        {
            PaneNode only = split.Children[0];
            only.Weight = split.Weight;
            only.Parent = split.Parent;
            if (split.Parent == null) { Root = only; return; }
            PaneNode grand = split.Parent;
            int at = grand.Children.IndexOf(split);
            if (!only.IsLeaf && only.Direction == grand.Direction)
            {
                // Same direction as the split around it: its children join that one, keeping their shares.
                double sum = 0;
                for (int i = 0; i < only.Children.Count; i++) sum += Math.Max(0.0001, only.Children[i].Weight);
                grand.Children.RemoveAt(at);
                for (int i = 0; i < only.Children.Count; i++)
                {
                    PaneNode child = only.Children[i];
                    child.Weight = only.Weight * Math.Max(0.0001, child.Weight) / sum;
                    child.Parent = grand;
                    grand.Children.Insert(at + i, child);
                }
                return;
            }
            grand.Children[at] = only;
        }

        /// <summary>
        /// Move a pane to a side of another one (or, with Centre, swap their contents). Returns the pane now
        /// holding the moved content, or null when nothing could be done.
        /// </summary>
        public PaneNode Move(PaneNode source, PaneNode target, DockEdge edge)
        {
            if (source == null || target == null || !source.IsLeaf || !target.IsLeaf || ReferenceEquals(source, target)) return null;
            if (edge == DockEdge.Centre)
            {
                object swap = source.Content;
                source.Content = target.Content;
                target.Content = swap;
                return target;
            }
            object content = source.Content;
            if (!Remove(source)) return null;
            return Split(target, edge, content);
        }

        // =====================================================================
        // Writing it down and reading it back
        // =====================================================================

        public static readonly string[] PresetNames = new string[]
        {
            "Single", "Columns", "Rows", "Grid", "Columns3", "Rows3", "MainLeft", "MainTop", "Grid6", "Grid9"
        };

        /// <summary>A layout by name, or null when there is none of that name.</summary>
        public static PaneTree Preset(string name)
        {
            string spec = PresetSpec(name);
            return spec == null ? null : Parse(spec);
        }

        public static string PresetSpec(string name)
        {
            if (name == null) return null;
            switch (name.Trim().ToLowerInvariant())
            {
                case "single": return "p";
                case "columns": return "c(p,p)";
                case "rows": return "r(p,p)";
                case "grid": return "r(c(p,p),c(p,p))";
                case "columns3": return "c(p,p,p)";
                case "rows3": return "r(p,p,p)";
                case "mainleft": return "c(p:0.6,r(p,p):0.4)";
                case "maintop": return "r(p:0.6,c(p,p):0.4)";
                case "grid6": return "r(c(p,p,p),c(p,p,p))";
                case "grid9": return "r(c(p,p,p),c(p,p,p),c(p,p,p))";
                default: return null;
            }
        }

        /// <summary>A layout written down (or a preset name). Null when it cannot be read.</summary>
        public static PaneTree Parse(string text)
        {
            if (text == null) return null;
            string spec = PresetSpec(text) ?? text;
            Reader reader = new Reader(spec);
            PaneNode root = reader.ReadNode(null, 0);
            if (root == null || !reader.AtEnd) return null;
            PaneTree tree = new PaneTree();
            tree.Root = root;
            root.Weight = 1.0;
            Normalise(root);
            if (tree.Count > MaxPanes) return null;
            return tree;
        }

        /// <summary>Splits with one child are that child, and a split inside one running the same way joins it.</summary>
        private static void Normalise(PaneNode node)
        {
            for (int i = 0; i < node.Children.Count; i++) Normalise(node.Children[i]);
            for (int i = 0; i < node.Children.Count; i++)
            {
                PaneNode child = node.Children[i];
                if (child.IsLeaf) continue;
                if (child.Children.Count == 1)
                {
                    PaneNode only = child.Children[0];
                    only.Weight = child.Weight;
                    only.Parent = node;
                    node.Children[i] = only;
                    i--;
                    continue;
                }
                if (child.Direction != node.Direction) continue;
                double sum = 0;
                for (int j = 0; j < child.Children.Count; j++) sum += Math.Max(0.0001, child.Children[j].Weight);
                node.Children.RemoveAt(i);
                for (int j = 0; j < child.Children.Count; j++)
                {
                    PaneNode grandchild = child.Children[j];
                    grandchild.Weight = child.Weight * Math.Max(0.0001, grandchild.Weight) / sum;
                    grandchild.Parent = node;
                    node.Children.Insert(i + j, grandchild);
                }
                i--;
            }
        }

        private sealed class Reader
        {
            private readonly string _text;
            private int _pos;

            public Reader(string text) { _text = text; }

            public bool AtEnd { get { SkipSpace(); return _pos >= _text.Length; } }

            private void SkipSpace()
            {
                while (_pos < _text.Length && char.IsWhiteSpace(_text[_pos])) _pos++;
            }

            public PaneNode ReadNode(PaneNode parent, int depth)
            {
                if (depth > MaxDepth) return null;
                SkipSpace();
                if (_pos >= _text.Length) return null;
                char c = char.ToLowerInvariant(_text[_pos]);
                PaneNode node = new PaneNode();
                node.Parent = parent;
                if (c == 'p')
                {
                    _pos++;
                }
                else if (c == 'c' || c == 'r')
                {
                    _pos++;
                    node.Direction = c == 'c' ? SplitDirection.Columns : SplitDirection.Rows;
                    SkipSpace();
                    if (_pos >= _text.Length || _text[_pos] != '(') return null;
                    _pos++;
                    while (true)
                    {
                        PaneNode child = ReadNode(node, depth + 1);
                        if (child == null) return null;
                        node.Children.Add(child);
                        if (node.Children.Count > MaxPanes) return null;
                        SkipSpace();
                        if (_pos >= _text.Length) return null;
                        if (_text[_pos] == ',') { _pos++; continue; }
                        if (_text[_pos] == ')') { _pos++; break; }
                        return null;
                    }
                    if (node.Children.Count < 1) return null;
                }
                else return null;

                SkipSpace();
                if (_pos < _text.Length && _text[_pos] == ':')
                {
                    _pos++;
                    SkipSpace();
                    int start = _pos;
                    while (_pos < _text.Length && (char.IsDigit(_text[_pos]) || _text[_pos] == '.')) _pos++;
                    double weight;
                    if (!double.TryParse(_text.Substring(start, _pos - start), NumberStyles.Float, CultureInfo.InvariantCulture, out weight)) return null;
                    if (weight <= 0 || weight > 1000) return null;
                    node.Weight = weight;
                }
                return node;
            }
        }

        public string ToSpec()
        {
            StringBuilder sb = new StringBuilder();
            Write(Root, sb);
            return sb.ToString();
        }

        private static void Write(PaneNode node, StringBuilder sb)
        {
            if (node.IsLeaf) { sb.Append('p'); return; }
            sb.Append(node.Direction == SplitDirection.Columns ? 'c' : 'r');
            sb.Append('(');
            double sum = 0;
            for (int i = 0; i < node.Children.Count; i++) sum += Math.Max(0.0001, node.Children[i].Weight);
            bool equal = true;
            for (int i = 0; i < node.Children.Count; i++)
            {
                double share = Math.Max(0.0001, node.Children[i].Weight) / sum;
                if (Math.Abs(share - 1.0 / node.Children.Count) > 0.005) equal = false;
            }
            for (int i = 0; i < node.Children.Count; i++)
            {
                if (i > 0) sb.Append(',');
                Write(node.Children[i], sb);
                if (!equal)
                {
                    double share = Math.Max(0.0001, node.Children[i].Weight) / sum;
                    sb.Append(':');
                    sb.Append(share.ToString("0.###", CultureInfo.InvariantCulture));
                }
            }
            sb.Append(')');
        }
    }
}
