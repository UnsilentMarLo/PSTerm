using System;
using System.Collections.Generic;
using System.Text;
using System.Text.RegularExpressions;

namespace PSTerm.Vt
{
    /// <summary>A match in the scrollback: from a cell up to, not including, another.</summary>
    public struct TextMatch
    {
        public int StartAbs;
        public int StartCol;
        public int EndAbs;
        public int EndCol;
    }

    /// <summary>
    /// Find in the scrollback. A line that wrapped at the right margin and its continuation are
    /// searched as the one line the device sent, so a match may run over both.
    /// </summary>
    public static class ScrollbackSearch
    {
        /// <summary>The most matches kept; with more, the newest are.</summary>
        public const int Limit = 10000;

        /// <summary>
        /// Every match, oldest first. The list is empty, and <paramref name="error"/> says why,
        /// when the pattern is not a regular expression that can be used.
        /// </summary>
        public static List<TextMatch> FindAll(ScreenBuffer screen, string needle, bool matchCase, bool regex, out string error)
        {
            error = null;
            List<TextMatch> found = new List<TextMatch>();
            if (screen == null || string.IsNullOrEmpty(needle)) return found;

            Regex pattern = null;
            if (regex)
            {
                RegexOptions options = RegexOptions.CultureInvariant;
                if (!matchCase) options |= RegexOptions.IgnoreCase;
                try { pattern = new Regex(needle, options, TimeSpan.FromSeconds(1)); }
                catch (ArgumentException ex) { error = ex.Message; return found; }
            }
            StringComparison comparison = matchCase ? StringComparison.Ordinal : StringComparison.OrdinalIgnoreCase;

            Queue<TextMatch> kept = new Queue<TextMatch>();
            StringBuilder text = new StringBuilder();
            List<int> lines = new List<int>();
            List<int> cols = new List<int>();
            List<int> ends = new List<int>();
            int total = screen.TotalLines;
            DateTime stop = DateTime.UtcNow.AddSeconds(5);

            for (int abs = 0; abs < total; abs++)
            {
                Line line = screen.GetAbsolute(abs);
                bool continues = line.Wrapped && abs < total - 1;
                int limit = continues ? line.WrapLength : line.TrimmedLength();
                for (int c = 0; c < limit; c++)
                {
                    Cell cell = line.Cells[c];
                    if ((cell.Flags & CellFlags.WideTrail) != 0)
                    {
                        if (ends.Count > 0 && lines[lines.Count - 1] == abs) ends[ends.Count - 1] = c + 1;
                        continue;
                    }
                    text.Append(cell.Ch == '\0' ? ' ' : cell.Ch);
                    lines.Add(abs);
                    cols.Add(c);
                    ends.Add(c + 1);
                }
                if (continues) continue;

                if (text.Length > 0)
                {
                    string whole = text.ToString();
                    if (pattern != null)
                    {
                        try
                        {
                            for (Match m = pattern.Match(whole); m.Success; m = m.NextMatch())
                                if (m.Length > 0) Keep(kept, lines, cols, ends, m.Index, m.Length);
                        }
                        catch (RegexMatchTimeoutException) { error = "The pattern takes too long on this text."; return found; }
                        if (DateTime.UtcNow > stop) { error = "The pattern takes too long on this text."; return found; }
                    }
                    else
                    {
                        for (int i = whole.IndexOf(needle, comparison); i >= 0; i = whole.IndexOf(needle, i + needle.Length, comparison))
                        {
                            Keep(kept, lines, cols, ends, i, needle.Length);
                            if (i + needle.Length >= whole.Length) break;
                        }
                    }
                }
                text.Length = 0;
                lines.Clear();
                cols.Clear();
                ends.Clear();
            }

            found.AddRange(kept);
            return found;
        }

        private static void Keep(Queue<TextMatch> kept, List<int> lines, List<int> cols, List<int> ends, int index, int length)
        {
            TextMatch match = new TextMatch();
            match.StartAbs = lines[index];
            match.StartCol = cols[index];
            match.EndAbs = lines[index + length - 1];
            match.EndCol = ends[index + length - 1];
            kept.Enqueue(match);
            if (kept.Count > Limit) kept.Dequeue();
        }
    }
}
