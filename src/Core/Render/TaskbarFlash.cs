using System;
using System.Runtime.InteropServices;

namespace PSTerm.Render
{
    /// <summary>Make the taskbar button flash until the window is looked at.</summary>
    public static class TaskbarFlash
    {
        [StructLayout(LayoutKind.Sequential)]
        private struct FLASHWINFO
        {
            public uint cbSize;
            public IntPtr hwnd;
            public uint dwFlags;
            public uint uCount;
            public uint dwTimeout;
        }

        private const uint FLASHW_TRAY = 2;
        private const uint FLASHW_TIMERNOFG = 12;

        [DllImport("user32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool FlashWindowEx(ref FLASHWINFO info);

        public static void Flash(IntPtr window)
        {
            if (window == IntPtr.Zero) return;
            FLASHWINFO info = new FLASHWINFO();
            info.cbSize = (uint)Marshal.SizeOf(typeof(FLASHWINFO));
            info.hwnd = window;
            info.dwFlags = FLASHW_TRAY | FLASHW_TIMERNOFG;
            info.uCount = 4;
            FlashWindowEx(ref info);
        }
    }
}
