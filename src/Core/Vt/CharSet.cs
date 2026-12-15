// PSTerm - CharSet.cs
// DEC national and Special Graphics character sets, plus character width.
//
// The Special Graphics set is why vendor equipment menus (Cisco, HP, DEC-style
// setup screens) rendered as letter soup in PSTerm v1: those UIs draw their
// boxes by shifting into the line-drawing set with SO/SI or ESC ( 0, and v1's
// regex stripper discarded the shift and left the raw ASCII behind.
//
// C# 5 only - see Cell.cs for why.

namespace PSTerm.Vt
{
    public enum CharSetId
    {
        UsAscii,        // ESC ( B
        DecSpecial,     // ESC ( 0  - line drawing
        Uk,             // ESC ( A
        DecSupplemental,// ESC ( <
        DecTechnical    // ESC ( >
    }

    public static class CharSets
    {
        /// <summary>
        /// DEC Special Graphics: ASCII 0x5F..0x7E map to line-drawing and symbol glyphs.
        /// Index 0 corresponds to 0x5F.
        /// </summary>
        private static readonly char[] DecSpecialGraphics = new char[]
        {
            ' ', // _ blank
            '◆', // ` diamond
            '▒', // a checkerboard / shaded block
            '␉', // b HT symbol
            '␌', // c FF symbol
            '␍', // d CR symbol
            '␊', // e LF symbol
            '°', // f degree
            '±', // g plus/minus
            '␤', // h NL symbol
            '␋', // i VT symbol
            '┘', // j lower-right corner
            '┐', // k upper-right corner
            '┌', // l upper-left corner
            '└', // m lower-left corner
            '┼', // n crossing lines
            '⎺', // o horizontal scan line 1
            '⎻', // p horizontal scan line 3
            '─', // q horizontal line
            '⎼', // r horizontal scan line 7
            '⎽', // s horizontal scan line 9
            '├', // t left tee
            '┤', // u right tee
            '┴', // v bottom tee
            '┬', // w top tee
            '│', // x vertical line
            '≤', // y less than or equal
            '≥', // z greater than or equal
            'π', // { pi
            '≠', // | not equal
            '£', // } sterling
            '·'  // ~ centered dot
        };

        public static CharSetId FromDesignator(char designator)
        {
            switch (designator)
            {
                case '0':
                case '2': return CharSetId.DecSpecial;
                case 'A': return CharSetId.Uk;
                case '<': return CharSetId.DecSupplemental;
                case '>': return CharSetId.DecTechnical;
                default: return CharSetId.UsAscii;
            }
        }

        /// <summary>Translate a printable character through the active character set.</summary>
        public static char Translate(char ch, CharSetId set)
        {
            switch (set)
            {
                case CharSetId.DecSpecial:
                    if (ch >= 0x5F && ch <= 0x7E) return DecSpecialGraphics[ch - 0x5F];
                    return ch;

                case CharSetId.Uk:
                    // The only difference from ASCII: # becomes the sterling sign.
                    if (ch == '#') return '£';
                    return ch;

                default:
                    return ch;
            }
        }
    }

    public static class CharWidth
    {
        /// <summary>
        /// True for East Asian Wide and Fullwidth characters, which occupy two cells.
        /// Covers the ranges that actually occur in terminal output; this is not a
        /// complete Unicode table but handles CJK, Hangul, Kana and fullwidth forms.
        /// </summary>
        public static bool IsWide(char ch)
        {
            int c = ch;
            if (c < 0x1100) return false;
            if (c >= 0x2300 && c <= 0x2BFF) return IsWideSymbol(c);

            return (c >= 0x1100 && c <= 0x115F) ||   // Hangul Jamo initial
                   (c >= 0x2E80 && c <= 0x303E) ||   // CJK radicals, Kangxi, CJK symbols
                   (c >= 0x3041 && c <= 0x33FF) ||   // Hiragana .. CJK compatibility
                   (c >= 0x3400 && c <= 0x4DBF) ||   // CJK extension A
                   (c >= 0x4E00 && c <= 0x9FFF) ||   // CJK unified ideographs
                   (c >= 0xA000 && c <= 0xA4CF) ||   // Yi
                   (c >= 0xAC00 && c <= 0xD7A3) ||   // Hangul syllables
                   (c >= 0xF900 && c <= 0xFAFF) ||   // CJK compatibility ideographs
                   (c >= 0xFE10 && c <= 0xFE19) ||   // Vertical forms
                   (c >= 0xFE30 && c <= 0xFE6F) ||   // CJK compatibility forms
                   (c >= 0xFF00 && c <= 0xFF60) ||   // Fullwidth forms
                   (c >= 0xFFE0 && c <= 0xFFE6);     // Fullwidth signs
        }

        // The symbols of this block that Unicode calls wide (East Asian Width W): the emoji-style
        // check marks, crosses, stars and clocks that status output uses. The plain ones are narrow.
        private static readonly int[] WideSymbols =
        {
            0x231A, 0x231B, 0x2329, 0x232A, 0x23E9, 0x23EC, 0x23F0, 0x23F0, 0x23F3, 0x23F3, 0x25FD, 0x25FE,
            0x2614, 0x2615, 0x2648, 0x2653, 0x267F, 0x267F, 0x2693, 0x2693, 0x26A1, 0x26A1, 0x26AA, 0x26AB,
            0x26BD, 0x26BE, 0x26C4, 0x26C5, 0x26CE, 0x26CE, 0x26D4, 0x26D4, 0x26EA, 0x26EA, 0x26F2, 0x26F3,
            0x26F5, 0x26F5, 0x26FA, 0x26FA, 0x26FD, 0x26FD, 0x2705, 0x2705, 0x270A, 0x270B, 0x2728, 0x2728,
            0x274C, 0x274C, 0x274E, 0x274E, 0x2753, 0x2755, 0x2757, 0x2757, 0x2795, 0x2797, 0x27B0, 0x27B0,
            0x27BF, 0x27BF, 0x2B1B, 0x2B1C, 0x2B50, 0x2B50, 0x2B55, 0x2B55,
        };

        private static bool IsWideSymbol(int c)
        {
            for (int i = 0; i < WideSymbols.Length; i += 2)
                if (c >= WideSymbols[i] && c <= WideSymbols[i + 1]) return true;
            return false;
        }

        /// <summary>
        /// True for zero-width characters: combining marks and format controls.
        /// These attach to the preceding cell rather than advancing the cursor.
        /// </summary>
        public static bool IsZeroWidth(char ch)
        {
            int c = ch;
            if (c == 0x200B || c == 0x200C || c == 0x200D) return true; // ZWSP/ZWNJ/ZWJ
            if (c == 0xFEFF) return true;                               // BOM / ZWNBSP
            return (c >= 0x0300 && c <= 0x036F) ||   // combining diacriticals
                   (c >= 0x1AB0 && c <= 0x1AFF) ||
                   (c >= 0x1DC0 && c <= 0x1DFF) ||
                   (c >= 0x20D0 && c <= 0x20FF) ||   // combining marks for symbols
                   (c >= 0xFE00 && c <= 0xFE0F) ||   // variation selectors
                   (c >= 0xFE20 && c <= 0xFE2F);     // combining half marks
        }
    }
}
