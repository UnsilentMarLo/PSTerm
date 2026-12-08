// PSTerm - FolderPicker.cs
// "Pick a folder" with the same window as "open a file": address bar, quick access, network
// places. The FolderBrowserDialog of .NET Framework (Windows PowerShell) is still the old
// small tree, so the window Windows has had since Vista is asked for directly.
//
// C# 5 only - see Cell.cs for why.

using System;
using System.Runtime.InteropServices;

namespace PSTerm.Interop
{
    public static class FolderPicker
    {
        private const uint FOS_NOCHANGEDIR = 0x00000008;
        private const uint FOS_PICKFOLDERS = 0x00000020;
        private const uint FOS_FORCEFILESYSTEM = 0x00000040;
        private const uint FOS_PATHMUSTEXIST = 0x00000800;
        private const uint SIGDN_FILESYSPATH = 0x80058000;
        private const int Cancelled = unchecked((int)0x800704C7);

        /// <summary>
        /// Show the window and return the chosen folder, or null when it was closed without one.
        /// </summary>
        public static string Show(IntPtr owner, string title, string startFolder)
        {
            IFileDialog dialog = (IFileDialog)new FileOpenDialogClass();
            try
            {
                Prepare(dialog, title, startFolder);
                int result = dialog.Show(owner);
                if (result == Cancelled) return null;
                Marshal.ThrowExceptionForHR(result);

                IShellItem item;
                Marshal.ThrowExceptionForHR(dialog.GetResult(out item));
                try { return PathOf(item); }
                finally { Marshal.ReleaseComObject(item); }
            }
            finally { Marshal.ReleaseComObject(dialog); }
        }

        /// <summary>The folder the window would open in, for tests: it needs no window.</summary>
        public static string StartingFolder(string title, string startFolder)
        {
            IFileDialog dialog = (IFileDialog)new FileOpenDialogClass();
            try
            {
                Prepare(dialog, title, startFolder);
                uint options;
                Marshal.ThrowExceptionForHR(dialog.GetOptions(out options));
                if ((options & FOS_PICKFOLDERS) == 0) return null;
                IShellItem item;
                if (dialog.GetFolder(out item) != 0 || item == null) return "";
                try { return PathOf(item); }
                finally { Marshal.ReleaseComObject(item); }
            }
            finally { Marshal.ReleaseComObject(dialog); }
        }

        private static void Prepare(IFileDialog dialog, string title, string startFolder)
        {
            uint options;
            Marshal.ThrowExceptionForHR(dialog.GetOptions(out options));
            Marshal.ThrowExceptionForHR(dialog.SetOptions(options | FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM | FOS_PATHMUSTEXIST | FOS_NOCHANGEDIR));
            if (!string.IsNullOrEmpty(title)) dialog.SetTitle(title);
            if (string.IsNullOrEmpty(startFolder)) return;

            Guid iid = typeof(IShellItem).GUID;
            IShellItem folder;
            // A folder that is not there (any more) is not an error: the window opens where it likes.
            if (SHCreateItemFromParsingName(startFolder, IntPtr.Zero, ref iid, out folder) != 0 || folder == null) return;
            try { dialog.SetFolder(folder); }
            finally { Marshal.ReleaseComObject(folder); }
        }

        private static string PathOf(IShellItem item)
        {
            IntPtr text;
            Marshal.ThrowExceptionForHR(item.GetDisplayName(SIGDN_FILESYSPATH, out text));
            try { return Marshal.PtrToStringUni(text); }
            finally { Marshal.FreeCoTaskMem(text); }
        }

        [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
        private static extern int SHCreateItemFromParsingName(string path, IntPtr context, ref Guid iid, out IShellItem item);

        [ComImport, Guid("DC1C5A9C-E88A-4dde-A5A1-60F82A20AEF7")]
        private class FileOpenDialogClass { }

        // The methods have to be listed in the order of the interface, also those not used here.
        [ComImport, Guid("42f85136-db7e-439c-85f1-e4075d135fc8"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
        private interface IFileDialog
        {
            [PreserveSig] int Show(IntPtr owner);
            [PreserveSig] int SetFileTypes(uint count, IntPtr types);
            [PreserveSig] int SetFileTypeIndex(uint index);
            [PreserveSig] int GetFileTypeIndex(out uint index);
            [PreserveSig] int Advise(IntPtr events, out uint cookie);
            [PreserveSig] int Unadvise(uint cookie);
            [PreserveSig] int SetOptions(uint options);
            [PreserveSig] int GetOptions(out uint options);
            [PreserveSig] int SetDefaultFolder(IShellItem item);
            [PreserveSig] int SetFolder(IShellItem item);
            [PreserveSig] int GetFolder(out IShellItem item);
            [PreserveSig] int GetCurrentSelection(out IShellItem item);
            [PreserveSig] int SetFileName([MarshalAs(UnmanagedType.LPWStr)] string name);
            [PreserveSig] int GetFileName(out IntPtr name);
            [PreserveSig] int SetTitle([MarshalAs(UnmanagedType.LPWStr)] string title);
            [PreserveSig] int SetOkButtonLabel([MarshalAs(UnmanagedType.LPWStr)] string text);
            [PreserveSig] int SetFileNameLabel([MarshalAs(UnmanagedType.LPWStr)] string text);
            [PreserveSig] int GetResult(out IShellItem item);
        }

        [ComImport, Guid("43826d1e-e718-42ee-bc55-a1e261c37bfe"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
        private interface IShellItem
        {
            [PreserveSig] int BindToHandler(IntPtr context, ref Guid handler, ref Guid iid, out IntPtr result);
            [PreserveSig] int GetParent(out IShellItem parent);
            [PreserveSig] int GetDisplayName(uint form, out IntPtr name);
            [PreserveSig] int GetAttributes(uint mask, out uint attributes);
            [PreserveSig] int Compare(IShellItem other, uint hint, out int order);
        }
    }
}
