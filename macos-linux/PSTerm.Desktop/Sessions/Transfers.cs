// PSTerm for macOS and Linux - Transfers.cs
// What the file transfer menu offers and when a transfer can run (src/Ui/TransferUi.ps1). The protocol
// code is shared with Windows (src/Core/Io/FileTransfer.cs); a transfer runs on its own thread and takes
// the line away from the screen until it ends (TerminalSession.BeginTransfer).

using System.Collections.Generic;
using PSTerm.Desktop.Profiles;

namespace PSTerm.Desktop.Sessions;

/// <param name="Label">As the toolbar, the menus and the command palette write it.</param>
/// <param name="MenuBarLabel">The same in title case, for the menu bar at the top of the screen.</param>
public sealed record TransferKind(bool Send, string Protocol, string Label, string MenuBarLabel, string Tip);

public static class Transfers
{
    public static readonly IReadOnlyList<TransferKind> Kinds = new[]
    {
        new TransferKind(true, "xmodem-1k", "Send a file with XMODEM-1K...", "Send a File with XMODEM-1K...", "XMODEM with 1024-byte blocks and a CRC: the usual choice for a boot loader or a console."),
        new TransferKind(true, "xmodem", "Send a file with XMODEM (128-byte blocks)...", "Send a File with XMODEM (128-Byte Blocks)...", "The oldest and slowest form, for a device that only knows the small blocks."),
        new TransferKind(true, "ymodem", "Send a file with YMODEM...", "Send a File with YMODEM...", "XMODEM-1K that also sends the name and the exact length of the file."),
        new TransferKind(false, "xmodem", "Receive a file with XMODEM...", "Receive a File with XMODEM...", "The device sends a file; XMODEM carries no name, so you choose where to save it."),
        new TransferKind(false, "ymodem", "Receive files with YMODEM...", "Receive Files with YMODEM...", "The device sends one or more files under their own names into a folder you choose."),
    };

    /// <summary>Why a transfer cannot run on this tab, or an empty string when it can (Test-PSTermTransferPossible).</summary>
    public static string WhyNot(TerminalTab? tab)
    {
        if (tab == null || !tab.IsLive) return "There is no open connection in this tab.";
        string type = tab.Profile.Type;
        if (type == "SSH") return "XMODEM and YMODEM need a connection that passes every byte unchanged: a serial port or Telnet. An SSH connection changes control bytes on the way. Use scp or sftp for files over SSH.";
        if (type == "Shell") return "A local shell is not a device to send files to.";
        // With software flow control the serial driver takes the bytes 0x11 and 0x13 out of the data as stop and go
        // signals, so a binary file arrives damaged (or the line stops for good).
        if (type == "Serial" && Profile.Str(tab.Profile.Section("serial"), "handshake").Contains("XOn", System.StringComparison.OrdinalIgnoreCase))
            return "This serial connection uses software flow control (XON/XOFF): the driver would swallow bytes of the file. Set Flow control to None or RTS/CTS in the connection and connect again.";
        if (tab.TransferActive) return "A file transfer is already running on this connection.";
        return "";
    }

    public static string FormatBytes(long bytes)
    {
        if (bytes < 1024) return bytes + " bytes";
        if (bytes < 1048576) return (bytes / 1024.0).ToString("N1") + " KB";
        return (bytes / 1048576.0).ToString("N2") + " MB";
    }
}
