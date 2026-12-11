// PSTerm - PasteText.cs
// Pasted text, made safe to send: shared by the Windows and macOS terminal views.
//
// C# 5 only - see Cell.cs for why.

using System;
using System.Text;

namespace PSTerm.Vt
{
    public static class PasteText
    {
        /// <summary>
        /// Line breaks as a device expects them (CR, not the CRLF or LF of a clipboard,
        /// which would double-space the input), and no control characters but Tab and CR.
        /// The one that matters is ESC: a clipboard carrying ESC[201~ would end a
        /// bracketed paste early and let the rest run as typed commands.
        /// </summary>
        public static string Prepare(string text)
        {
            if (string.IsNullOrEmpty(text)) return string.Empty;
            return StripControls(text.Replace("\r\n", "\r").Replace("\n", "\r"));
        }

        /// <summary>Remove control characters other than Tab and CR from pasted text.</summary>
        public static string StripControls(string text)
        {
            StringBuilder sb = null;
            for (int i = 0; i < text.Length; i++)
            {
                char c = text[i];
                bool drop = (c < 0x20 && c != '\t' && c != '\r') || c == 0x7f || (c >= 0x80 && c < 0xa0);
                if (drop)
                {
                    if (sb == null) sb = new StringBuilder(text, 0, i, text.Length);
                }
                else if (sb != null)
                {
                    sb.Append(c);
                }
            }
            return sb == null ? text : sb.ToString();
        }

        /// <summary>How many lines prepared text sends: each CR is an Enter, a final one ends the last line.</summary>
        public static int CountLines(string prepared)
        {
            if (string.IsNullOrEmpty(prepared)) return 0;
            int lines = 1;
            foreach (char c in prepared) { if (c == '\r') lines++; }
            if (prepared[prepared.Length - 1] == '\r') lines--;
            return lines;
        }
    }
}
