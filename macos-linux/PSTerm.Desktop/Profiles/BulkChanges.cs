// PSTerm for macOS and Linux - BulkChanges.cs
// Change one setting, or several, on many connections at once (src/Store.ps1: Get-PSTermBulkChoices,
// Get-PSTermBulkValue, Set-PSTermProfilesBulk). The keys, the kinds of connection each one fits and the
// spelling of the values are the Windows build's: booleans are "On" and "Off", the session log is "On",
// "Off" or "Folder" (like the folder it is in), a tab colour is its name or "".

using System;
using System.Collections.Generic;
using System.Linq;
using PSTerm.Desktop.Sessions;

namespace PSTerm.Desktop.Profiles;

/// <summary>A setting that can be changed on several connections at once.</summary>
public sealed record BulkChoice(string Key, string Caption, string[] Types)
{
    public bool Fits(Profile p) => Types.Contains(p.Type);
}

public static class BulkChanges
{
    /// <summary>The settings, in the order the window shows them.</summary>
    public static readonly IReadOnlyList<BulkChoice> Choices = new[]
    {
        new BulkChoice("folder", "Folder", new[] { "SSH", "Telnet", "Serial", "Shell" }),
        new BulkChoice("loginCredentialId", "Saved credential to log in with", new[] { "SSH", "Telnet" }),
        new BulkChoice("user", "User name", new[] { "SSH" }),
        new BulkChoice("port", "Port", new[] { "SSH", "Telnet" }),
        new BulkChoice("autoAcceptHostKey", "Accept new host keys automatically", new[] { "SSH" }),
        new BulkChoice("autoReconnect", "Reconnect by itself when the connection drops", new[] { "SSH", "Telnet" }),
        new BulkChoice("devicePreset", "Device type", new[] { "SSH", "Telnet", "Serial" }),
        new BulkChoice("dnsDomain", "DNS domain", new[] { "SSH", "Telnet" }),
        new BulkChoice("mark", "Tab colour", new[] { "SSH", "Telnet", "Serial", "Shell" }),
        new BulkChoice("scheme", "Terminal colour scheme", new[] { "SSH", "Telnet", "Serial", "Shell" }),
        new BulkChoice("logging", "Session log", new[] { "SSH", "Telnet", "Serial", "Shell" }),
    };

    private static string OnOff(bool flag) => flag ? "On" : "Off";

    /// <summary>
    /// What a connection has now for one of the settings, written the way <see cref="Set"/> takes it; null when
    /// the setting does not fit this kind of connection.
    /// </summary>
    public static string? Value(Profile p, string key)
    {
        var choice = Choices.FirstOrDefault(c => c.Key == key);
        if (choice == null || !choice.Fits(p)) return null;
        return key switch
        {
            "folder" => p.Folder,
            "loginCredentialId" => Profile.Str(p.Node, "loginCredentialId"),
            "user" => Profile.Str(p.Section("ssh"), "user"),
            "port" => p.Type == "SSH" ? Profile.Int(p.Section("ssh"), "port", 22).ToString() : Profile.Int(p.Section("telnet"), "port", 23).ToString(),
            "autoAcceptHostKey" => OnOff(Profile.Bool(p.Section("ssh"), "autoAcceptHostKey", false)),
            "autoReconnect" => OnOff(Profile.Bool(p.Node, "autoReconnect", false)),
            "devicePreset" => Profile.Str(p.Node, "devicePreset"),
            "dnsDomain" => Profile.Str(p.Node, "dnsDomain"),
            "mark" => Profile.Str(p.Node, "mark"),
            "scheme" => Profile.Str(p.Section("terminal"), "scheme"),
            "logging" => LoggingValue(p),
            _ => null,
        };
    }

    private static string LoggingValue(Profile p)
    {
        var log = p.Section("logging");
        if (Profile.Bool(log, "enabled", false)) return "On";
        // A connection from before the option existed has no "useFolder": it follows its folder.
        return Profile.Bool(log, "useFolder", true) ? "Folder" : "Off";
    }

    private static bool Flag(string value)
        => value.Equals("On", StringComparison.OrdinalIgnoreCase) || value.Equals("true", StringComparison.OrdinalIgnoreCase);

    /// <summary>A port as typed: 1 to 65535, or false.</summary>
    public static bool ValidPort(string? text, out int port)
        => int.TryParse((text ?? "").Trim(), out port) && port >= 1 && port <= 65535;

    /// <summary>
    /// Apply the changes (key to value) to the connections with these ids. Only the keys given are touched; a
    /// setting that does not fit a kind of connection (a port on a serial line) leaves that one alone, and a
    /// port that is none is skipped. Returns how many connections took at least one of the settings.
    /// </summary>
    public static int Set(ProfileStore store, IEnumerable<string> ids, IReadOnlyDictionary<string, string> changes)
    {
        int count = 0;
        foreach (string id in ids.Distinct())
        {
            var p = store.Profiles.FirstOrDefault(x => x.Id == id);
            if (p == null) continue;
            bool touched = false;
            foreach (var (key, value) in changes)
            {
                var choice = Choices.FirstOrDefault(c => c.Key == key);
                if (choice == null || !choice.Fits(p)) continue;
                switch (key)
                {
                    case "folder": SessionMoves.MoveProfileToFolder(store, p.Id, value); break;
                    case "loginCredentialId": p.Node["loginCredentialId"] = value; break;
                    case "user": p.Section("ssh")["user"] = value.Trim(); break;
                    case "port":
                        if (ValidPort(value, out int port)) p.Section(p.Type == "SSH" ? "ssh" : "telnet")["port"] = port;
                        break;
                    case "autoAcceptHostKey": p.Section("ssh")["autoAcceptHostKey"] = Flag(value); break;
                    case "autoReconnect": p.Node["autoReconnect"] = Flag(value); break;
                    case "devicePreset": p.Node["devicePreset"] = value; break;
                    case "dnsDomain": p.Node["dnsDomain"] = value.Trim(); break;
                    case "mark": p.Node["mark"] = value; break;
                    case "scheme": p.Section("terminal")["scheme"] = value; break;
                    case "logging":
                        // "On" logs by the connection's own settings, "Off" says outright that it does not log
                        // (whatever its folder does), "Folder" leaves it to the folder.
                        p.Section("logging")["enabled"] = value == "On";
                        p.Section("logging")["useFolder"] = value == "Folder";
                        break;
                }
                touched = true;
            }
            if (touched) count++;
        }
        return count;
    }
}
