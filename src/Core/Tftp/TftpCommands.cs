// PSTerm - TftpCommands.cs
// What to type on a device to fetch a file from the TFTP server.

using System;

namespace PSTerm.Tftp
{
    public static class TftpCommands
    {
        private static readonly string[] Devices =
        {
            "Cisco IOS / IOS XE",
            "Cisco router ROMMON (tftpdnld)",
            "Cisco NX-OS",
            "Cisco ASA",
            "HPE / ArubaOS-Switch",
            "MikroTik RouterOS",
            "Another computer (curl)",
        };

        public static string[] Kinds() { return (string[])Devices.Clone(); }

        /// <param name="kind">An index into Kinds().</param>
        /// <param name="server">The address the server listens on.</param>
        /// <param name="mask">Its network mask, or "".</param>
        /// <param name="file">The file's name in the folder, or "".</param>
        /// <returns>The lines to type, separated by "\n".</returns>
        public static string Build(int kind, string server, string mask, string file)
        {
            if (string.IsNullOrEmpty(server)) server = "<server address>";
            if (string.IsNullOrEmpty(file)) file = "<file name>";
            else if (file.IndexOf(' ') >= 0) return "Rename the file first: a device cannot ask for a name with a space.";
            string url = "tftp://" + server + "/" + file.Replace('\\', '/');
            switch (kind)
            {
                case 1:
                    return "IP_ADDRESS=<a free address in the same network>\n" +
                           "IP_SUBNET_MASK=" + (string.IsNullOrEmpty(mask) ? "255.255.255.0" : mask) + "\n" +
                           "DEFAULT_GATEWAY=" + server + "\n" +
                           "TFTP_SERVER=" + server + "\n" +
                           "TFTP_FILE=" + file.Replace('\\', '/') + "\n" +
                           "tftpdnld";
                case 2: return "copy " + url + " bootflash: vrf management";
                case 3: return "copy " + url + " disk0:";
                case 4: return "copy tftp flash " + server + " " + file.Replace('\\', '/') + " primary";
                case 5: return "/tool fetch mode=tftp address=" + server + " src-path=" + file.Replace('\\', '/');
                case 6: return "curl -O " + url;
                default: return "copy " + url + " flash:";
            }
        }
    }
}
