// PSTerm for macOS and Linux - QuickConnect.cs
// The "Connect to" box of the Windows build (src/Connect.ps1, ConvertFrom-PSTermQuickConnect),
// with the Mac's and Linux's names for serial ports and shells:
//
//     user@host                 SSH on port 22
//     host:2222                 SSH on a given port
//     ssh user@host -p 2222     SSH with an explicit port
//     telnet host               Telnet on port 23
//     telnet host 2323          Telnet on a given port
//     /dev/cu.usbserial-1410    serial at 9600 (also cu.usbserial-1410, ttyUSB0, usbserial-1410)
//     ttyUSB0:115200            serial at a given speed
//     shell | zsh | bash | sh | fish    a local shell

using System;
using System.IO;
using System.Text.RegularExpressions;
using PSTerm.Desktop.Profiles;

namespace PSTerm.Desktop.Sessions;

public static class QuickConnect
{
    public const string Placeholder = "Connect to    user@host    host:2222    telnet host    ttyUSB0:115200    shell        (Enter)";

    public static Profile? Parse(string text)
    {
        text = (text ?? "").Trim();
        if (text.Length == 0) return null;

        // --- local shells ---------------------------------------------------------
        string lower = text.ToLowerInvariant();
        if (lower is "shell" or "local")
            return Profile.Create("Local shell", "Shell");
        if (lower is "zsh" or "bash" or "sh" or "fish")
        {
            var p = Profile.Create(lower, "Shell");
            p.Section("shell")["commandLine"] = lower;
            return p;
        }

        // --- serial: a device, with an optional speed --------------------------------
        var serial = Regex.Match(text, @"^(?<port>\S+?)(?:[:\s]+(?<baud>\d+))?$");
        if (serial.Success && SerialDevice(serial.Groups["port"].Value) is string device)
        {
            var p = Profile.Create(SessionTreeModel.PortLabel(device), "Serial");
            p.Section("serial")["portName"] = device;
            if (serial.Groups["baud"].Success) p.Section("serial")["baudRate"] = int.Parse(serial.Groups["baud"].Value);
            return p;
        }

        // --- telnet ---------------------------------------------------------------------
        var telnet = Regex.Match(text, @"^telnet\s+(?<host>[^\s:]+)(?:[:\s]+(?<port>\d+))?$", RegexOptions.IgnoreCase);
        if (telnet.Success)
        {
            var p = Profile.Create(telnet.Groups["host"].Value, "Telnet");
            p.Section("telnet")["host"] = telnet.Groups["host"].Value;
            if (telnet.Groups["port"].Success) p.Section("telnet")["port"] = int.Parse(telnet.Groups["port"].Value);
            return p;
        }

        // --- ssh ----------------------------------------------------------------------------
        string ssh = text;
        int port = 0;
        var prefix = Regex.Match(ssh, @"^ssh\s+(?<rest>.+)$", RegexOptions.IgnoreCase);
        if (prefix.Success) ssh = prefix.Groups["rest"].Value.Trim();
        var flag = Regex.Match(ssh, @"(?:^|\s)-[pP]\s+(?<port>\d+)");
        if (flag.Success)
        {
            port = int.Parse(flag.Groups["port"].Value);
            ssh = Regex.Replace(ssh, @"(?:^|\s)-[pP]\s+\d+", " ").Trim();
        }
        // Other flags are dropped; ssh reads ~/.ssh/config for the rest.
        ssh = Regex.Replace(ssh, @"(?:^|\s)-\S+", " ").Trim();
        if (ssh.Length == 0) return null;

        string user = "";
        string host = ssh;
        var at = Regex.Match(host, @"^(?<user>[^@\s]+)@(?<host>.+)$");
        if (at.Success) { user = at.Groups["user"].Value; host = at.Groups["host"].Value; }
        // host:port, but not an IPv6 literal (which has several colons).
        var hp = Regex.Match(host, @"^(?<host>[^:\s]+):(?<port>\d+)$");
        if (hp.Success)
        {
            host = hp.Groups["host"].Value;
            if (port == 0) port = int.Parse(hp.Groups["port"].Value);
        }
        host = host.Trim();
        if (host.Length == 0 || Regex.IsMatch(host, @"\s")) return null;

        var profile = Profile.Create(user.Length > 0 ? user + "@" + host : host, "SSH");
        profile.Section("ssh")["host"] = host;
        profile.Section("ssh")["user"] = user;
        if (port > 0) profile.Section("ssh")["port"] = port;
        return profile;
    }

    /// <summary>The device a name stands for, if it is one: /dev/x, or x under /dev, or cu.x under /dev
    /// on the Mac. A Windows name (COM3) is kept as it is, so the connection can explain it.</summary>
    private static string? SerialDevice(string name)
    {
        if (Regex.IsMatch(name, @"^COM\d+$", RegexOptions.IgnoreCase)) return name.ToUpperInvariant();
        if (name.Contains('@') || name.Contains('.') && !name.StartsWith("cu.", StringComparison.Ordinal) && !name.StartsWith("tty.", StringComparison.Ordinal) && !name.StartsWith("/dev/", StringComparison.Ordinal))
            return null;
        string[] candidates = name.StartsWith("/dev/", StringComparison.Ordinal)
            ? new[] { name }
            : new[] { "/dev/" + name, "/dev/cu." + name };
        foreach (var c in candidates)
            if (c != "/dev/tty" && File.Exists(c) && (c.StartsWith("/dev/cu.", StringComparison.Ordinal) || c.StartsWith("/dev/tty", StringComparison.Ordinal))) return c;
        return null;
    }
}
