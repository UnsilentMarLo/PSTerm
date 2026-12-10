// Keyword highlighting: a few regular expressions, each with a text colour and/or a background,
// applied while a row is painted. Nothing is written to the screen buffer, so what is copied, searched
// and logged is exactly what the device sent; the colours are only a coat of paint.
//
// The matcher is a plain function of (row text, rules) so it can be tested without a window. Every
// pattern has a match timeout, an invalid pattern is skipped and reported, and the rule count is capped,
// because this runs on the painting thread for every row that is drawn.

using System;
using System.Collections.Generic;
using System.Drawing;
using System.Text.RegularExpressions;

namespace PSTerm.Render
{
    public sealed class HighlightRule
    {
        public string Pattern = "";
        /// <summary>Text colour; Color.Empty keeps the cell's own.</summary>
        public Color Fore = Color.Empty;
        /// <summary>Background; Color.Empty keeps the cell's own.</summary>
        public Color Back = Color.Empty;
        public bool IgnoreCase = true;
    }

    public sealed class Highlighter
    {
        public const int MaxRules = 32;

        private readonly HighlightRule[] _rules;
        private readonly Regex[] _rx;
        private readonly string[] _errors;

        public Highlighter(IList<HighlightRule> rules)
        {
            List<HighlightRule> kept = new List<HighlightRule>();
            List<Regex> compiled = new List<Regex>();
            List<string> errors = new List<string>();

            if (rules != null)
            {
                foreach (HighlightRule rule in rules)
                {
                    if (rule == null || string.IsNullOrEmpty(rule.Pattern)) continue;
                    if (kept.Count >= MaxRules) { errors.Add("Only the first " + MaxRules + " highlight rules are used."); break; }
                    try
                    {
                        RegexOptions o = RegexOptions.CultureInvariant;
                        if (rule.IgnoreCase) o |= RegexOptions.IgnoreCase;
                        compiled.Add(new Regex(rule.Pattern, o, TimeSpan.FromMilliseconds(50)));
                        kept.Add(rule);
                    }
                    catch (ArgumentException ex)
                    {
                        errors.Add("'" + rule.Pattern + "': " + ex.Message);
                    }
                }
            }

            _rules = kept.ToArray();
            _rx = compiled.ToArray();
            _errors = errors.ToArray();
        }

        public int Count { get { return _rules.Length; } }
        public string[] Errors { get { return _errors; } }
        public HighlightRule Rule(int index) { return _rules[index]; }

        /// <summary>
        /// Which rule colours each character of a row: map[i] is the index of the rule, or -1. Where rules
        /// overlap, the earlier one wins. Returns false when nothing matched (the map is then all -1).
        /// </summary>
        private bool[] _off;

        public bool Map(string text, int[] map)
        {
            int n = Math.Min(text.Length, map.Length);
            for (int i = 0; i < n; i++) map[i] = -1;
            if (n == 0 || _rx.Length == 0) return false;

            // A row of blanks is most rows of a quiet screen.
            bool blank = true;
            for (int i = 0; i < n; i++) { if (text[i] != ' ' && text[i] != '\0') { blank = false; break; } }
            if (blank) return false;

            bool any = false;
            if (_off == null || _off.Length != _rx.Length) _off = new bool[_rx.Length];
            for (int r = 0; r < _rx.Length; r++)
            {
                if (_off[r]) continue;
                try
                {
                    Match m = _rx[r].Match(text);
                    while (m.Success)
                    {
                        int end = Math.Min(m.Index + m.Length, n);
                        for (int i = m.Index; i < end; i++)
                        {
                            if (map[i] < 0) { map[i] = r; any = true; }
                        }
                        m = m.NextMatch();
                    }
                }
                catch (RegexMatchTimeoutException)
                {
                    // A pattern that runs away once would cost its timeout on every row of every paint:
                    // it is left out from then on (until the rules are set again).
                    _off[r] = true;
                }
            }
            return any;
        }
    }
}
