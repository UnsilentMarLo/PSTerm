using System;
using System.Collections.Generic;
using System.Drawing;
using System.Windows.Forms;

namespace PSTerm.Render
{
    /// <summary>How well a name fits what was typed, forgiving a slip of the finger.</summary>
    public static class FuzzyMatch
    {
        /// <summary>
        /// 0 for no fit, else the higher the better: the whole name, its start, the start of a word in it,
        /// somewhere inside it, one or two letters wrong, and last letters left out.
        /// </summary>
        public static int Score(string candidate, string text)
        {
            if (string.IsNullOrEmpty(candidate) || string.IsNullOrEmpty(text)) return 0;
            string c = candidate.ToLowerInvariant();
            string t = text.ToLowerInvariant();
            if (c == t) return 1000;
            if (c.StartsWith(t, StringComparison.Ordinal)) return 900;
            int at = c.IndexOf(t, StringComparison.Ordinal);
            if (at > 0) return IsBreak(c[at - 1]) ? 800 : 700;

            // One address is not a misspelling of another: numbers only match as they are written.
            if (t.Length < 3 || IsNumber(t)) return 0;

            int allowed = t.Length >= 6 ? 2 : 1;
            int best = int.MaxValue;
            for (int i = 0; i < c.Length; i++)
            {
                if (IsBreak(c[i]) || (i > 0 && !IsBreak(c[i - 1]))) continue;
                int d = PrefixDistance(c, i, t);
                if (d < best) best = d;
            }
            if (best <= allowed) return 600 - best * 50;

            if (c[0] != t[0]) return 0;
            int k = 0;
            for (int i = 0; i < c.Length && k < t.Length; i++) if (c[i] == t[k]) k++;
            return k == t.Length ? 400 : 0;
        }

        /// <summary>The best fitting entries, best first and then by name. A hit on the second text counts a little less.</summary>
        public static int[] Best(string[] names, string[] seconds, string text, int max)
        {
            List<int> found = new List<int>();
            int[] scores = new int[names.Length];
            for (int i = 0; i < names.Length; i++)
            {
                int score = Score(names[i], text);
                int other = seconds != null && i < seconds.Length ? Score(seconds[i], text) - 10 : 0;
                scores[i] = Math.Max(score, other);
                if (scores[i] > 0) found.Add(i);
            }
            found.Sort(delegate(int a, int b)
            {
                if (scores[a] != scores[b]) return scores[b].CompareTo(scores[a]);
                return string.Compare(names[a], names[b], StringComparison.OrdinalIgnoreCase);
            });
            if (found.Count > max) found.RemoveRange(max, found.Count - max);
            return found.ToArray();
        }

        /// <summary>Every word typed fits somewhere in the text.</summary>
        public static bool Words(string all, string query)
        {
            string[] words = (query ?? "").Split(new char[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries);
            foreach (string word in words) if (Score(all, word) == 0) return false;
            return true;
        }

        private static bool IsBreak(char ch)
        {
            return ch == ' ' || ch == '-' || ch == '_' || ch == '.' || ch == '@' || ch == ':' || ch == '/' || ch == '(';
        }

        private static bool IsNumber(string t)
        {
            foreach (char ch in t) if (!char.IsDigit(ch) && ch != '.' && ch != ':') return false;
            return true;
        }

        // Edits (a swap of two neighbours counts as one) from the typed text to the nearest beginning of c from 'start'.
        private static int PrefixDistance(string c, int start, string t)
        {
            int n = t.Length;
            int m = Math.Min(c.Length - start, n + 2);
            int[,] d = new int[n + 1, m + 1];
            for (int i = 0; i <= n; i++) d[i, 0] = i;
            for (int j = 0; j <= m; j++) d[0, j] = j;
            for (int i = 1; i <= n; i++)
            {
                for (int j = 1; j <= m; j++)
                {
                    int cost = t[i - 1] == c[start + j - 1] ? 0 : 1;
                    int v = Math.Min(Math.Min(d[i - 1, j] + 1, d[i, j - 1] + 1), d[i - 1, j - 1] + cost);
                    if (i > 1 && j > 1 && t[i - 1] == c[start + j - 2] && t[i - 2] == c[start + j - 1])
                        v = Math.Min(v, d[i - 2, j - 2] + 1);
                    d[i, j] = v;
                }
            }
            int best = int.MaxValue;
            for (int j = 0; j <= m; j++) if (d[n, j] < best) best = d[n, j];
            return best;
        }
    }

    /// <summary>
    /// The suggestions under a text box. It never takes the focus, so the typing goes on in the box while
    /// the arrow keys (handled by the box) or the mouse choose a row.
    /// </summary>
    public sealed class SuggestList : Control
    {
        private string[] _texts = new string[0];
        private string[] _hints = new string[0];
        private string[] _completions = new string[0];
        private int _selected = -1;
        private int _hot = -1;
        private ControlTheme _theme = new ControlTheme();

        public int RowHeight = 28;
        /// <summary>A row was clicked; it is the selected one then.</summary>
        public event EventHandler Picked;

        public SuggestList()
        {
            SetStyle(ControlStyles.UserPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.AllPaintingInWmPaint | ControlStyles.ResizeRedraw, true);
            SetStyle(ControlStyles.Selectable, false);
            TabStop = false;
            Visible = false;
            AccessibleName = "Suggestions";
            AccessibleRole = AccessibleRole.List;
        }

        public int Count { get { return _texts.Length; } }

        /// <summary>The row chosen with the arrow keys or the mouse; -1 while none was.</summary>
        public int SelectedIndex
        {
            get { return _selected; }
            set { _selected = value < 0 || value >= _texts.Length ? -1 : value; Invalidate(); }
        }

        public string TextAt(int index) { return index >= 0 && index < _texts.Length ? _texts[index] : ""; }

        /// <summary>What goes into the box for the chosen row, or for the first one while none is chosen.</summary>
        public string Completion
        {
            get
            {
                if (_completions.Length == 0) return "";
                return _completions[_selected < 0 ? 0 : _selected];
            }
        }

        public void SetItems(string[] texts, string[] hints, string[] completions)
        {
            _texts = texts ?? new string[0];
            _hints = hints ?? new string[_texts.Length];
            _completions = completions ?? _texts;
            _selected = -1;
            _hot = -1;
            Height = _texts.Length * RowHeight + 2;
            Invalidate();
        }

        public void Step(int by)
        {
            if (_texts.Length == 0) return;
            int next = _selected < 0 ? (by > 0 ? 0 : _texts.Length - 1) : _selected + by;
            SelectedIndex = next < 0 || next >= _texts.Length ? -1 : next;
        }

        public void ApplyTheme(ControlTheme theme)
        {
            if (theme == null) return;
            _theme = theme;
            Invalidate();
        }

        private int RowAt(int y)
        {
            int row = (y - 1) / Math.Max(1, RowHeight);
            return y >= 1 && row < _texts.Length ? row : -1;
        }

        protected override void OnMouseMove(MouseEventArgs e)
        {
            base.OnMouseMove(e);
            int row = RowAt(e.Y);
            if (row != _hot) { _hot = row; Invalidate(); }
        }

        protected override void OnMouseLeave(EventArgs e)
        {
            base.OnMouseLeave(e);
            if (_hot >= 0) { _hot = -1; Invalidate(); }
        }

        protected override void OnMouseDown(MouseEventArgs e)
        {
            base.OnMouseDown(e);
            int row = RowAt(e.Y);
            if (e.Button != MouseButtons.Left || row < 0) return;
            SelectedIndex = row;
            if (Picked != null) Picked(this, EventArgs.Empty);
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            Graphics g = e.Graphics;
            using (SolidBrush back = new SolidBrush(_theme.Surface)) g.FillRectangle(back, ClientRectangle);
            int pad = Font.Height / 2;
            for (int i = 0; i < _texts.Length; i++)
            {
                Rectangle row = new Rectangle(1, 1 + i * RowHeight, Math.Max(0, Width - 2), RowHeight);
                bool chosen = i == _selected;
                if (chosen || i == _hot)
                {
                    using (SolidBrush fill = new SolidBrush(chosen ? _theme.Selection : _theme.FieldHover)) g.FillRectangle(fill, row);
                }
                Color text = chosen ? _theme.OnSelection : _theme.Text;
                int hintWidth = 0;
                if (!string.IsNullOrEmpty(_hints[i]))
                {
                    hintWidth = Math.Min(row.Width / 2, TextRenderer.MeasureText(g, _hints[i], Font, Size.Empty, TextFormatFlags.NoPrefix).Width);
                    Rectangle hint = new Rectangle(row.Right - hintWidth - pad, row.Y, hintWidth, row.Height);
                    TextRenderer.DrawText(g, _hints[i], Font, hint, chosen && _theme.IsHighContrast ? _theme.OnSelection : _theme.TextMuted,
                        TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.NoPrefix | TextFormatFlags.EndEllipsis | TextFormatFlags.SingleLine);
                }
                Rectangle name = new Rectangle(row.X + pad, row.Y, Math.Max(0, row.Width - hintWidth - pad * 3), row.Height);
                TextRenderer.DrawText(g, _texts[i], Font, name, text,
                    TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.NoPrefix | TextFormatFlags.EndEllipsis | TextFormatFlags.SingleLine);
            }
            using (Pen line = new Pen(_theme.ControlOutlineHover)) g.DrawRectangle(line, 0, 0, Width - 1, Height - 1);
        }
    }
}
