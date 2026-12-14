using System;
using System.Collections.Generic;
using System.Text;
using System.Text.RegularExpressions;

namespace PSTerm.Vt
{
    /// <summary>A command found in the scrollback, with what it printed.</summary>
    public sealed class CommandEntry
    {
        /// <summary>The first line of the command, and the first line after it.</summary>
        public int Abs;
        public int OutputAbs;
        /// <summary>The line after the last of its output: the next prompt, or the end.</summary>
        public int EndAbs;
        /// <summary>How many lines had been dropped when the numbers above were taken.</summary>
        public long Evicted;
        public string Prompt;
        public string Command;
        /// <summary>When Enter was pressed for it, or for the last one before it when it was pasted
        /// along with others. DateTime.MinValue when that is not known.</summary>
        public DateTime When;
    }

    /// <summary>
    /// Where Enter was pressed, and when. That is all a network device can be asked for: it cannot
    /// say where its prompts are, so the lines Enter was pressed on show what a prompt looks like
    /// here, and every line that starts with such a prompt is a command.
    /// </summary>
    public sealed class CommandMarks
    {
        private const int Limit = 5000;
        private readonly object _gate = new object();
        // Lines counted from the first ever, so a mark stays with its line as old ones are dropped.
        private readonly List<long> _lines = new List<long>();
        private readonly List<DateTime> _times = new List<DateTime>();

        // A prompt and what was typed at it: "sw1#show ver", "user@host:~$ ls", "PS C:\> dir".
        private static readonly Regex PromptLine = new Regex(
            @"^(?<stem>(PS )?[^\s#>$%()]{1,64}?)(\([^)]{0,40}\))?(:[^#>$%]{0,160})?[#>$%] ?(?<command>.*)$",
            RegexOptions.CultureInvariant);

        public void Add(long line, DateTime at)
        {
            lock (_gate)
            {
                // Writing higher up than before means the screen was cleared and used again.
                while (_lines.Count > 0 && _lines[_lines.Count - 1] >= line)
                {
                    _lines.RemoveAt(_lines.Count - 1);
                    _times.RemoveAt(_times.Count - 1);
                }
                _lines.Add(line);
                _times.Add(at);
                if (_lines.Count > Limit) { _lines.RemoveAt(0); _times.RemoveAt(0); }
            }
        }

        public void Clear() { lock (_gate) { _lines.Clear(); _times.Clear(); } }

        /// <summary>
        /// The commands in the buffer, oldest first. <paramref name="evicted"/> is how many lines
        /// have been dropped from the top of it.
        /// </summary>
        public List<CommandEntry> Find(ScreenBuffer screen, long evicted)
        {
            long[] marked;
            DateTime[] times;
            lock (_gate) { marked = _lines.ToArray(); times = _times.ToArray(); }

            List<CommandEntry> found = new List<CommandEntry>();
            if (marked.Length == 0 || screen == null) return found;

            // The logical lines: a wrapped line and its continuation are one.
            List<int> starts = new List<int>();
            List<int> ends = new List<int>();
            List<string> texts = new List<string>();
            StringBuilder sb = new StringBuilder();
            int total = screen.TotalLines;
            int first = 0;
            for (int abs = 0; abs < total; abs++)
            {
                Line line = screen.GetAbsolute(abs);
                bool continues = line.Wrapped && abs < total - 1;
                int limit = continues ? line.WrapLength : line.TrimmedLength();
                for (int c = 0; c < limit; c++)
                {
                    Cell cell = line.Cells[c];
                    if ((cell.Flags & CellFlags.WideTrail) == 0) sb.Append(cell.Ch == '\0' ? ' ' : cell.Ch);
                }
                if (continues) continue;
                starts.Add(first);
                ends.Add(abs + 1);
                texts.Add(sb.ToString().TrimEnd());
                sb.Length = 0;
                first = abs + 1;
            }

            // What a prompt looks like, from the lines Enter was pressed on.
            List<string> stems = new List<string>();
            int m = 0;
            for (int i = 0; i < texts.Count; i++)
            {
                while (m < marked.Length && marked[m] < starts[i] + evicted) m++;
                if (m >= marked.Length) break;
                if (marked[m] >= ends[i] + evicted) continue;
                Match match = PromptLine.Match(texts[i]);
                if (!match.Success || match.Groups["command"].Value.Trim().Length == 0) continue;
                string stem = match.Groups["stem"].Value;
                if (!stems.Contains(stem)) stems.Add(stem);
            }
            if (stems.Count == 0) return found;

            StringBuilder any = new StringBuilder("^(?<stem>");
            for (int i = 0; i < stems.Count; i++) { if (i > 0) any.Append('|'); any.Append(Regex.Escape(stems[i])); }
            any.Append(@")(\([^)]{0,40}\))?(:[^#>$%]{0,160})?[#>$%] ?(?<command>.*)$");
            Regex prompt = new Regex(any.ToString(), RegexOptions.CultureInvariant);

            CommandEntry open = null;
            m = 0;
            DateTime last = DateTime.MinValue;
            for (int i = 0; i < texts.Count; i++)
            {
                while (m < marked.Length && marked[m] < ends[i] + evicted) { last = times[m]; m++; }
                Match match = prompt.Match(texts[i]);
                if (!match.Success) continue;
                // Any prompt ends the output of the command before it, one with nothing typed too.
                if (open != null) { open.EndAbs = starts[i]; open = null; }
                string command = match.Groups["command"].Value.Trim();
                if (command.Length == 0) continue;
                open = new CommandEntry();
                open.Abs = starts[i];
                open.Evicted = evicted;
                open.OutputAbs = ends[i];
                open.EndAbs = total;
                open.Prompt = texts[i].Substring(0, match.Groups["command"].Index).TrimEnd();
                open.Command = command;
                open.When = last;
                found.Add(open);
            }
            return found;
        }
    }
}
