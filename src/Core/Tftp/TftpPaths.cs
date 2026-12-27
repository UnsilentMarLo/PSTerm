// PSTerm - TftpPaths.cs
// What a name asked for over TFTP may reach: a file inside the chosen folder, and nothing else. The
// protocol has no passwords, so this is all that stands between the network and the rest of the disk.

using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using FileTime = System.Runtime.InteropServices.ComTypes.FILETIME;

namespace PSTerm.Tftp
{
    public static class TftpPaths
    {
        /// <summary>Why a name is refused without looking at the disk; "" when it may be looked up.</summary>
        public static string Check(string name)
        {
            if (string.IsNullOrEmpty(name)) return "Refused: no file name.";
            if (name.Length > 255) return "Refused: the name is too long.";
            foreach (char c in name)
                if (c < 0x20 || c == 0x7F || c == '\uFFFD') return "Refused: the name has control or unreadable characters.";
            if (name[0] == '/' || name[0] == '\\') return "Refused: ask for the name without a leading slash (it is relative to the folder).";
            // Drive letters and alternate data streams (file::$DATA).
            if (name.IndexOf(':') >= 0) return "Refused: a ':' (a drive or a stream) is not allowed in a name.";

            foreach (string part in name.Split('/', '\\'))
            {
                if (part.Length == 0 || part == "." || part == "..") return "Refused: the name leads out of the folder or has an empty part.";
                // Windows drops these silently, so the name checked would not be the name opened.
                if (part[part.Length - 1] == '.' || part[part.Length - 1] == ' ') return "Refused: a part of the name ends with a dot or a space.";
                if (part.IndexOfAny(new char[] { '<', '>', '"', '|', '?', '*' }) >= 0) return "Refused: the name has a character no file name has.";
                if (IsDeviceName(part)) return "Refused: '" + part + "' is a device name, not a file.";
            }
            return "";
        }

        private static bool IsDeviceName(string part)
        {
            int dot = part.IndexOf('.');
            string stem = (dot < 0 ? part : part.Substring(0, dot)).TrimEnd(' ').ToUpperInvariant();
            if (stem == "CON" || stem == "PRN" || stem == "AUX" || stem == "NUL" || stem == "CONIN$" || stem == "CONOUT$" || stem == "CLOCK$") return true;
            // COM1, LPT9, and the superscript digits Windows treats alike.
            return stem.Length == 4 && (stem.StartsWith("COM", StringComparison.Ordinal) || stem.StartsWith("LPT", StringComparison.Ordinal))
                && "0123456789\u00B9\u00B2\u00B3".IndexOf(stem[3]) >= 0;
        }

        /// <summary>
        /// A junction or symbolic link, which can lead anywhere. Windows marks other things the same way -
        /// files that OneDrive keeps, deduplicated files - and those are ordinary files in the folder.
        /// </summary>
        public static bool IsLink(string path, FileAttributes attributes)
        {
            if ((attributes & FileAttributes.ReparsePoint) == 0) return false;
            if (Path.DirectorySeparatorChar != '\\') return true;
            FindData data;
            IntPtr handle = FindFirstFile(path, out data);
            if (handle == new IntPtr(-1)) return true;    // cannot tell: not served
            FindClose(handle);
            // The bit Windows sets in the tag of everything that stands for another name.
            return (data.ReparseTag & 0x20000000u) != 0;
        }

#pragma warning disable 649    // filled in by Windows
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct FindData
        {
            public uint Attributes;
            public FileTime Created, Accessed, Written;
            public uint SizeHigh, SizeLow, ReparseTag, Reserved;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string Name;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 14)] public string ShortName;
        }
#pragma warning restore 649

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, EntryPoint = "FindFirstFileW")]
        private static extern IntPtr FindFirstFile(string path, out FindData data);

        [DllImport("kernel32.dll")]
        private static extern bool FindClose(IntPtr handle);

        /// <summary>
        /// The full path of the file a requested name means, or null. <paramref name="missing"/> says that the
        /// name is in order but there is no such file.
        /// </summary>
        public static string Resolve(string folder, string name, out string reason, out bool missing)
        {
            missing = false;
            reason = Check(name);
            if (reason.Length > 0) return null;

            string root = Path.GetFullPath(folder);
            string current = root;
            string[] parts = name.Split('/', '\\');
            const string none = "There is no such file in the folder.";
            for (int i = 0; i < parts.Length; i++)
            {
                current = Path.Combine(current, parts[i]);
                FileAttributes attributes;
                try { attributes = File.GetAttributes(current); }
                catch (FileNotFoundException) { missing = true; reason = none; return null; }
                catch (DirectoryNotFoundException) { missing = true; reason = none; return null; }
                catch (IOException ex) { reason = "Refused: " + ex.Message; return null; }
                catch (UnauthorizedAccessException ex) { reason = "Refused: " + ex.Message; return null; }
                // A junction or symbolic link could lead anywhere.
                if (IsLink(current, attributes)) { reason = "Refused: '" + parts[i] + "' is a link, which could lead out of the folder."; return null; }
                bool directory = (attributes & FileAttributes.Directory) != 0;
                if (directory == (i == parts.Length - 1)) { missing = true; reason = none; return null; }
            }

            string full = Path.GetFullPath(current);
            string separator = Path.DirectorySeparatorChar.ToString();
            string prefix = root.EndsWith(separator, StringComparison.Ordinal) ? root : root + separator;
            StringComparison how = Path.DirectorySeparatorChar == '\\' ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
            if (!full.StartsWith(prefix, how)) { reason = "Refused: outside the folder."; return null; }
            return full;
        }

        /// <summary>The files directly in a folder that a device could ask for, by name (for the list to pick from).</summary>
        public static string[] Files(string folder)
        {
            List<string> names = new List<string>();
            try
            {
                if (!string.IsNullOrEmpty(folder) && Path.IsPathRooted(folder) && Directory.Exists(folder))
                {
                    foreach (FileInfo file in new DirectoryInfo(folder).GetFiles())
                    {
                        if ((file.Attributes & (FileAttributes.Hidden | FileAttributes.System)) != 0 || IsLink(file.FullName, file.Attributes)) continue;
                        if (Check(file.Name).Length == 0) names.Add(file.Name);
                        if (names.Count >= 500) break;
                    }
                }
            }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
            catch (ArgumentException) { }
            names.Sort(StringComparer.OrdinalIgnoreCase);
            return names.ToArray();
        }
    }
}
