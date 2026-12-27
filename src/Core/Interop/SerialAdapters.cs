// PSTerm - SerialAdapters.cs
// A console cable that does not show up (or does not open) usually has a reason Windows already
// knows: no driver, turned off, cannot start, or an old Prolific chip the current driver refuses.
// This asks the device manager for the USB serial adapters in that state, so PSTerm can say so.
// Windows only (the Mac app does not compile src\Core\Interop).
//
// C# 5 only - see Cell.cs for why.

using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

namespace PSTerm.Interop
{
    public sealed class SerialAdapterProblem
    {
        public string Name = "";
        public string HardwareId = "";
        /// <summary>The device manager's problem code; 0 for a chip that only says so in its name.</summary>
        public int Code;
        /// <summary>What is wrong and what to do, ready to show.</summary>
        public string Message = "";
    }

    public static class SerialAdapters
    {
        // Makers of USB serial chips: FTDI, Prolific, Silicon Labs, WCH, Cisco (built-in console ports),
        // ATEN, Keyspan and MosChip.
        private static readonly string[] Vendors = new string[] { "VID_0403", "VID_067B", "VID_10C4", "VID_1A86", "VID_05A6", "VID_0557", "VID_06CD", "VID_9710" };

        /// <summary>
        /// What to say about one device, or null when there is nothing to say (it works, or it is not a
        /// serial adapter). portsClass: Windows lists it under Ports (COM and LPT).
        /// </summary>
        public static SerialAdapterProblem Judge(string name, string hardwareId, int code, bool portsClass)
        {
            name = (name ?? "").Trim();
            string id = (hardwareId ?? "").ToUpperInvariant();
            string upper = name.ToUpperInvariant();
            bool usb = id.StartsWith("USB\\", StringComparison.Ordinal) || id.StartsWith("FTDIBUS\\", StringComparison.Ordinal);
            bool vendor = false;
            foreach (string v in Vendors) if (id.IndexOf(v, StringComparison.Ordinal) >= 0) vendor = true;
            // Prolific's driver says it in the name of the port: "PL2303HXA PHASED OUT SINCE 2012 ...",
            // or "THIS IS NOT PROLIFIC PL2303 ..." for a copy of the chip.
            bool phasedOut = upper.IndexOf("PHASED OUT", StringComparison.Ordinal) >= 0 || upper.IndexOf("NOT PROLIFIC", StringComparison.Ordinal) >= 0;
            if (!phasedOut && code == 0) return null;
            if (!phasedOut && !vendor && !(portsClass && usb)) return null;

            SerialAdapterProblem p = new SerialAdapterProblem();
            p.Name = name.Length > 0 ? name : "A USB serial adapter";
            p.HardwareId = hardwareId ?? "";
            p.Code = code;
            string shown = name.Length > 0 ? "'" + name + "'" : "A USB serial adapter";
            if (phasedOut)
                p.Message = "The adapter's Prolific chip (old, or a copy) is refused by the current driver. Install Prolific's older 3.x driver for it, or use an adapter with a current chip.";
            else if (code == 22)
                p.Message = shown + " is turned off. Turn it on in Device Manager.";
            else if (code == 28)
                p.Message = shown + " has no driver. Let Windows Update look for one, or install the maker's driver (FTDI, Silicon Labs, Prolific or WCH), then plug the adapter in again.";
            else if (code == 10 && id.IndexOf("VID_067B", StringComparison.Ordinal) >= 0)
                p.Message = shown + " cannot start (code 10). Old Prolific chips do not work with the current driver: install Prolific's older 3.x driver, or use another adapter.";
            else
                p.Message = shown + " cannot start (Device Manager code " + code.ToString() + "). Unplug it and plug it in again; if that does not help, install the maker's current driver.";
            return p;
        }

        /// <summary>The adapters present now that Windows cannot use properly. Takes a few milliseconds.</summary>
        public static SerialAdapterProblem[] Find()
        {
            List<SerialAdapterProblem> found = new List<SerialAdapterProblem>();
            IntPtr set = SetupDiGetClassDevs(IntPtr.Zero, null, IntPtr.Zero, 0x02 /* present */ | 0x04 /* all classes */);
            if (set == new IntPtr(-1)) return found.ToArray();
            try
            {
                Guid ports = new Guid("4d36e978-e325-11ce-bfc1-08002be10318");
                DevInfo device = new DevInfo();
                device.Size = Marshal.SizeOf(typeof(DevInfo));
                for (int i = 0; SetupDiEnumDeviceInfo(set, i, ref device); i++)
                {
                    uint status, problem;
                    if (CM_Get_DevNode_Status(out status, out problem, device.DevInst, 0) != 0) continue;
                    int code = (status & 0x400) != 0 ? (int)problem : 0;   // DN_HAS_PROBLEM
                    bool isPort = device.ClassGuid == ports;
                    if (code == 0 && !isPort) continue;
                    string name = Property(set, ref device, 12);           // friendly name
                    if (name.Length == 0) name = Property(set, ref device, 0);   // description
                    SerialAdapterProblem p = Judge(name, Property(set, ref device, 1), code, isPort);
                    if (p == null) continue;
                    bool twice = false;
                    foreach (SerialAdapterProblem other in found) if (other.Message == p.Message) twice = true;
                    if (!twice) found.Add(p);
                }
            }
            finally { SetupDiDestroyDeviceInfoList(set); }
            return found.ToArray();
        }

        private static string Property(IntPtr set, ref DevInfo device, int property)
        {
            byte[] buffer = new byte[2048];
            int type, size;
            if (!SetupDiGetDeviceRegistryProperty(set, ref device, property, out type, buffer, buffer.Length, out size)) return "";
            string text = Encoding.Unicode.GetString(buffer, 0, Math.Min(size, buffer.Length));
            int end = text.IndexOf('\0');      // a list of ids: the first one
            return end >= 0 ? text.Substring(0, end) : text;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct DevInfo
        {
            public int Size;
            public Guid ClassGuid;
            public uint DevInst;
            public IntPtr Reserved;
        }

        [DllImport("setupapi.dll", CharSet = CharSet.Unicode, EntryPoint = "SetupDiGetClassDevsW")]
        private static extern IntPtr SetupDiGetClassDevs(IntPtr classGuid, string enumerator, IntPtr hwnd, int flags);

        [DllImport("setupapi.dll")]
        private static extern bool SetupDiEnumDeviceInfo(IntPtr set, int index, ref DevInfo device);

        [DllImport("setupapi.dll", CharSet = CharSet.Unicode, EntryPoint = "SetupDiGetDeviceRegistryPropertyW")]
        private static extern bool SetupDiGetDeviceRegistryProperty(IntPtr set, ref DevInfo device, int property, out int type, byte[] buffer, int size, out int needed);

        [DllImport("setupapi.dll")]
        private static extern bool SetupDiDestroyDeviceInfoList(IntPtr set);

        [DllImport("cfgmgr32.dll")]
        private static extern int CM_Get_DevNode_Status(out uint status, out uint problem, uint devInst, int flags);
    }

    /// <summary>One look for adapter problems on a worker thread, so a window can open without waiting.</summary>
    public sealed class SerialAdapterQuery
    {
        private volatile bool _done;
        private SerialAdapterProblem[] _problems = new SerialAdapterProblem[0];

        public bool Done { get { return _done; } }
        public SerialAdapterProblem[] Problems { get { return _done ? _problems : new SerialAdapterProblem[0]; } }

        public static SerialAdapterQuery Start()
        {
            SerialAdapterQuery query = new SerialAdapterQuery();
            ThreadPool.QueueUserWorkItem(delegate
            {
                try { query._problems = SerialAdapters.Find(); }
                catch (Exception) { }
                query._done = true;
            });
            return query;
        }
    }
}
