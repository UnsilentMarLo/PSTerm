// PSTerm - BoxLines.cs
// Which strokes make up each Unicode box-drawing character, for the renderers that
// draw them geometrically (Render/BoxDrawing.cs on Windows, the macOS terminal view).
// Drawing them to the cell rectangle makes the joins of an equipment menu exact at
// any font and size, where the font's own glyphs leave hairline gaps.
//
// C# 5 only - see Cell.cs for why.

using System;

namespace PSTerm.Vt
{
    public static class BoxLines
    {
        // Stroke weights at each compass point of a cell.
        public const byte None = 0;
        public const byte Light = 1;
        public const byte Heavy = 2;
        public const byte Double = 3;

        private const byte N = None;
        private const byte L = Light;
        private const byte H = Heavy;
        private const byte D = Double;

        /// <summary>
        /// Line weights for U+2500..U+256C as (up, right, down, left).
        /// Index is codepoint - 0x2500. Entries left at zero are handled
        /// separately or fall back to the font.
        /// </summary>
        public static readonly byte[,] Table = BuildLineTable();

        private static byte[,] BuildLineTable()
        {
            byte[,] t = new byte[0x80, 4];

            // Helper is not available in a static initialiser in C# 5, so the
            // table is filled positionally: [index, 0]=up, 1=right, 2=down, 3=left.
            Action<int, byte, byte, byte, byte> set = delegate(int cp, byte up, byte right, byte down, byte left)
            {
                int i = cp - 0x2500;
                t[i, 0] = up; t[i, 1] = right; t[i, 2] = down; t[i, 3] = left;
            };

            // Straight lines
            set(0x2500, N, L, N, L);   // ─
            set(0x2501, N, H, N, H);   // ━
            set(0x2502, L, N, L, N);   // │
            set(0x2503, H, N, H, N);   // ┃

            // Corners, light and heavy mixes (U+250C..U+251F)
            set(0x250C, N, L, L, N);   // ┌
            set(0x250D, N, H, L, N);
            set(0x250E, N, L, H, N);
            set(0x250F, N, H, H, N);
            set(0x2510, N, N, L, L);   // ┐
            set(0x2511, N, N, L, H);
            set(0x2512, N, N, H, L);
            set(0x2513, N, N, H, H);
            set(0x2514, L, L, N, N);   // └
            set(0x2515, L, H, N, N);
            set(0x2516, H, L, N, N);
            set(0x2517, H, H, N, N);
            set(0x2518, L, N, N, L);   // ┘
            set(0x2519, L, N, N, H);
            set(0x251A, H, N, N, L);
            set(0x251B, H, N, N, H);

            // Left tee (U+251C..U+2523)
            set(0x251C, L, L, L, N);   // ├
            set(0x251D, L, H, L, N);
            set(0x251E, H, L, L, N);
            set(0x251F, L, L, H, N);
            set(0x2520, H, L, H, N);
            set(0x2521, H, H, L, N);
            set(0x2522, L, H, H, N);
            set(0x2523, H, H, H, N);

            // Right tee (U+2524..U+252B)
            set(0x2524, L, N, L, L);   // ┤
            set(0x2525, L, N, L, H);
            set(0x2526, H, N, L, L);
            set(0x2527, L, N, H, L);
            set(0x2528, H, N, H, L);
            set(0x2529, H, N, L, H);
            set(0x252A, L, N, H, H);
            set(0x252B, H, N, H, H);

            // Top tee (U+252C..U+2533)
            set(0x252C, N, L, L, L);   // ┬
            set(0x252D, N, L, L, H);
            set(0x252E, N, H, L, L);
            set(0x252F, N, H, L, H);
            set(0x2530, N, L, H, L);
            set(0x2531, N, L, H, H);
            set(0x2532, N, H, H, L);
            set(0x2533, N, H, H, H);

            // Bottom tee (U+2534..U+253B)
            set(0x2534, L, L, N, L);   // ┴
            set(0x2535, L, L, N, H);
            set(0x2536, L, H, N, L);
            set(0x2537, L, H, N, H);
            set(0x2538, H, L, N, L);
            set(0x2539, H, L, N, H);
            set(0x253A, H, H, N, L);
            set(0x253B, H, H, N, H);

            // Cross (U+253C..U+254B)
            set(0x253C, L, L, L, L);   // ┼
            set(0x253D, L, L, L, H);
            set(0x253E, L, H, L, L);
            set(0x253F, L, H, L, H);
            set(0x2540, H, L, L, L);
            set(0x2541, L, L, H, L);
            set(0x2542, H, L, H, L);
            set(0x2543, H, L, L, H);
            set(0x2544, H, H, L, L);
            set(0x2545, L, L, H, H);
            set(0x2546, L, H, H, L);
            set(0x2547, H, H, L, H);
            set(0x2548, L, H, H, H);
            set(0x2549, H, L, H, H);
            set(0x254A, H, H, H, L);
            set(0x254B, H, H, H, H);

            // Double lines (U+2550..U+256C)
            set(0x2550, N, D, N, D);   // ═
            set(0x2551, D, N, D, N);   // ║
            set(0x2552, N, D, L, N);
            set(0x2553, N, L, D, N);
            set(0x2554, N, D, D, N);   // ╔
            set(0x2555, N, N, L, D);
            set(0x2556, N, N, D, L);
            set(0x2557, N, N, D, D);   // ╗
            set(0x2558, L, D, N, N);
            set(0x2559, D, L, N, N);
            set(0x255A, D, D, N, N);   // ╚
            set(0x255B, L, N, N, D);
            set(0x255C, D, N, N, L);
            set(0x255D, D, N, N, D);   // ╝
            set(0x255E, L, D, L, N);
            set(0x255F, D, L, D, N);
            set(0x2560, D, D, D, N);   // ╠
            set(0x2561, L, N, L, D);
            set(0x2562, D, N, D, L);
            set(0x2563, D, N, D, D);   // ╣
            set(0x2564, N, D, L, D);
            set(0x2565, N, L, D, L);
            set(0x2566, N, D, D, D);   // ╦
            set(0x2567, L, D, N, D);
            set(0x2568, D, L, N, L);
            set(0x2569, D, D, N, D);   // ╩
            set(0x256A, L, D, L, D);
            set(0x256B, D, L, D, L);
            set(0x256C, D, D, D, D);   // ╬

            // Half lines (U+2574..U+257B)
            set(0x2574, N, N, N, L);   // ╴
            set(0x2575, L, N, N, N);   // ╵
            set(0x2576, N, L, N, N);   // ╶
            set(0x2577, N, N, L, N);   // ╷
            set(0x2578, N, N, N, H);
            set(0x2579, H, N, N, N);
            set(0x257A, N, H, N, N);
            set(0x257B, N, N, H, N);

            // Mixed light/heavy straight lines
            set(0x257C, N, H, N, L);   // ╼
            set(0x257D, L, N, H, N);   // ╽
            set(0x257E, N, L, N, H);   // ╾
            set(0x257F, H, N, L, N);   // ╿

            return t;
        }

        /// <summary>
        /// Stroke weights (up, right, down, left) of a line character, false when the character
        /// is not made of straight arms (dashes, rounded corners and diagonals are drawn apart).
        /// </summary>
        public static bool TryGetArms(char ch, out byte up, out byte right, out byte down, out byte left)
        {
            up = right = down = left = None;
            int c = ch;
            if (c < 0x2500 || c > 0x257F) return false;
            int i = c - 0x2500;
            up = Table[i, 0]; right = Table[i, 1]; down = Table[i, 2]; left = Table[i, 3];
            return up != None || right != None || down != None || left != None;
        }
    }
}
