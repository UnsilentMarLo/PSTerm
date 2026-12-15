// PSTerm for macOS and Linux - FolderSettings.cs
// What a folder's settings give the connections in it, decided as the Windows build decides it
// (src/Store.ps1: Get-PSTermFolderDefaults, New-PSTermProfileInFolder, Get-PSTermTerminalLook,
// Get-PSTermHostKeyTrustFolder, Get-PSTermDnsDomain, Get-PSTermConnectProfile).
//
// Two kinds of thing come from a folder. Most settings are copied into a new connection when it is made
// there, and a later change to the folder does not rewrite it. A few follow the folder for as long as the
// connection sets nothing itself: the colours, keyword highlighting, the terminal width, the DNS domain,
// accepting new host keys, and the user name and password (Logins.cs).

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json.Nodes;
using PSTerm.Desktop.Sessions;

namespace PSTerm.Desktop.Profiles;

/// <summary>The colours and highlighting of a terminal, and which folder each part came from.</summary>
public sealed class TerminalLook
{
    /// <summary>The scheme's name; "" when nothing anywhere picks one (the app's own then).</summary>
    public string Scheme = "";
    public string Foreground = "", Background = "", Cursor = "";
    /// <summary>"On", "Off" or "" (nothing sets it).</summary>
    public string Highlight = "";
    public string Columns = "";
    /// <summary>For what a folder supplies: Scheme, Foreground, ... -> the folder's path.</summary>
    public Dictionary<string, string> From = new();
}

public static class FolderSettings
{
    private static string Normal(string? path) => ProfileStore.JoinFolder(ProfileStore.SplitFolder(path));

    /// <summary>The folder records at and above a path that have settings, nearest first.</summary>
    public static List<JsonObject> Chain(ProfileStore store, string? path)
    {
        var chain = new List<JsonObject>();
        for (string current = Normal(path); current.Length > 0; current = ProfileStore.ParentFolder(current))
            if (store.FolderRecord(current) is { } record && record["defaults"] is JsonObject) chain.Add(record);
        return chain;
    }

    /// <summary>The nearest folder at or above a path that has settings, or "".</summary>
    public static string SettingsPath(ProfileStore store, string? path)
        => Chain(store, path).Select(r => Profile.Str(r, "path")).FirstOrDefault() ?? "";

    /// <summary>The settings new connections in a folder start from, or null.</summary>
    public static JsonObject? Defaults(ProfileStore store, string? path)
        => Chain(store, path).FirstOrDefault()?["defaults"] as JsonObject;

    /// <summary>A folder's own settings (not those of the folders above), or null.</summary>
    public static JsonObject? Own(ProfileStore store, string path)
        => store.FolderRecord(Normal(path))?["defaults"] as JsonObject;

    /// <summary>
    /// A new connection that starts from its folder's settings. They are copied, not linked. Left out:
    /// what makes a connection itself (name, address, port, command), and what follows the folder instead
    /// (the colours, highlighting and width, and accepting new host keys).
    /// </summary>
    public static Profile NewInFolder(ProfileStore store, string folder, string name = "New connection", string type = "")
    {
        var defaults = Defaults(store, folder);
        string kind = type.Length > 0 ? type : defaults != null ? Profile.Str(defaults, "type", "SSH") : "SSH";
        var profile = Profile.Create(name, kind);
        profile.Folder = Normal(folder);
        if (defaults == null) return profile;

        var copy = (JsonObject)defaults.DeepClone();
        var keep = new Dictionary<string, string> { ["ssh"] = "host", ["telnet"] = "host", ["serial"] = "portName", ["shell"] = "commandLine" };
        foreach (var section in new[] { "ssh", "telnet", "serial", "shell" })
            if (copy[section] is JsonObject from)
                foreach (var (key, value) in from.ToList())
                    if (key != keep[section]) profile.Section(section)[key] = value?.DeepClone();
        var followed = new HashSet<string> { "theme", "scheme", "foreground", "background", "cursor", "highlight", "columns" };
        // Logging follows the folder (LoggingProfile) while a folder has it on: a copy would stop following.
        bool followsLogging = LoggingFolder(store, folder).Length > 0;
        foreach (var section in new[] { "terminal", "logging", "autoEnable" })
            if (!(section == "logging" && followsLogging) && copy[section] is JsonObject from)
                foreach (var (key, value) in from.ToList())
                    if (section != "terminal" || !followed.Contains(key)) profile.Section(section)[key] = value?.DeepClone();
        profile.Node["autoInput"] = copy["autoInput"] is JsonArray input ? input.DeepClone() : new JsonArray();
        profile.Node["mark"] = Profile.Str(copy, "mark");
        profile.Node["autoReconnect"] = Profile.Bool(copy, "autoReconnect", false);
        if (copy["devicePreset"] != null) profile.Node["devicePreset"] = Profile.Str(copy, "devicePreset");
        profile.Section("ssh")["autoAcceptHostKey"] = false;
        return profile;
    }

    /// <summary>
    /// The colours and highlighting of a connection's terminal: each from the nearest place that sets it,
    /// the connection, then its folders from the nearest up. A place that picks a scheme ends the search for
    /// single colours: those further away belong to another scheme.
    /// </summary>
    public static TerminalLook Look(ProfileStore store, JsonObject? terminal, string? folder)
    {
        var look = new TerminalLook();
        bool schemeFound = false;
        bool Take(JsonObject? t, string from)
        {
            if (t == null) return schemeFound;
            string Value(string name) => Profile.Str(t, name);
            if (look.Highlight.Length == 0 && Value("highlight").Length > 0) { look.Highlight = Value("highlight"); if (from.Length > 0) look.From["Highlight"] = from; }
            if (look.Columns.Length == 0 && Value("columns").Length > 0) { look.Columns = Value("columns"); if (from.Length > 0) look.From["Columns"] = from; }
            if (schemeFound) return true;
            foreach (var (attribute, key) in new[] { ("Foreground", "foreground"), ("Background", "background"), ("Cursor", "cursor") })
            {
                string value = Value(key);
                if (value.Length == 0) continue;
                switch (attribute)
                {
                    case "Foreground": if (look.Foreground.Length > 0) continue; look.Foreground = value; break;
                    case "Background": if (look.Background.Length > 0) continue; look.Background = value; break;
                    default: if (look.Cursor.Length > 0) continue; look.Cursor = value; break;
                }
                if (from.Length > 0) look.From[attribute] = from;
            }
            string scheme = Value("scheme");
            // Before there were schemes, "Light" was the only thing a connection could say.
            if (scheme.Length == 0 && Value("theme") == "Light") scheme = "Light";
            if (scheme.Length == 0) return false;
            look.Scheme = scheme;
            if (from.Length > 0) look.From["Scheme"] = from;
            return true;
        }
        schemeFound = Take(terminal, "");
        foreach (var record in Chain(store, folder))
            schemeFound = Take(((JsonObject)record["defaults"]!)["terminal"] as JsonObject, Profile.Str(record, "path"));
        return look;
    }

    public static TerminalLook Look(ProfileStore store, Profile profile)
        => Look(store, profile.Node["terminal"] as JsonObject, profile.Folder);

    /// <summary>The nearest folder at or above a path whose settings accept new host keys automatically, or "".</summary>
    public static string HostKeyTrustFolder(ProfileStore store, string? path)
    {
        foreach (var record in Chain(store, path))
            if (record["defaults"] is JsonObject d && d["ssh"] is JsonObject ssh && Profile.Bool(ssh, "autoAcceptHostKey", false))
                return Profile.Str(record, "path");
        return "";
    }

    /// <summary>The nearest folder at or above a path whose settings have logging on, or "".</summary>
    public static string LoggingFolder(ProfileStore store, string? path)
    {
        foreach (var record in Chain(store, path))
            if (record["defaults"] is JsonObject d && d["logging"] is JsonObject log && Profile.Bool(log, "enabled", false))
                return Profile.Str(record, "path");
        return "";
    }

    /// <summary>
    /// The connection to log with: the connection itself, or a copy (never saved) that logs the way its folder
    /// does. A connection that logs itself keeps its own settings; one with "log like the folder" off is left out.
    /// </summary>
    public static Profile LoggingProfile(ProfileStore? store, Profile profile)
    {
        var own = profile.Section("logging");
        if (store == null || Profile.Bool(own, "enabled", false) || !Profile.Bool(own, "useFolder", true)) return profile;
        string folder = LoggingFolder(store, profile.Folder);
        if (folder.Length == 0) return profile;
        var record = Chain(store, profile.Folder).First(r => Profile.Str(r, "path") == folder);
        var copy = new Profile((JsonObject)profile.Node.DeepClone());
        copy.Node["logging"] = ((JsonObject)((JsonObject)record["defaults"]!)["logging"]!).DeepClone();
        return copy;
    }

    /// <summary>True when a connection accepts a new host key without asking: by its own setting or a folder's.</summary>
    public static bool TrustsNewHostKeys(ProfileStore? store, Profile profile)
        => Profile.Bool(profile.Section("ssh"), "autoAcceptHostKey", false)
           || (store != null && HostKeyTrustFolder(store, profile.Folder).Length > 0);

    /// <summary>The DNS domain of a connection: its own, else the nearest folder's. From: the folder, or "".</summary>
    public static (string Domain, string From) DnsDomain(ProfileStore store, JsonObject? profile, string? folder)
    {
        string own = profile == null ? "" : Profile.Str(profile, "dnsDomain").Trim().Trim('.');
        if (own.Length > 0) return (own, "");
        foreach (var record in Chain(store, folder))
        {
            string domain = Profile.Str((JsonObject)record["defaults"]!, "dnsDomain").Trim().Trim('.');
            if (domain.Length > 0) return (domain, Profile.Str(record, "path"));
        }
        return (GlobalDnsDomain.Trim().Trim('.'), "");
    }

    /// <summary>Settings > General > DNS domain: for connections and folders that set none.</summary>
    public static string GlobalDnsDomain = "";

    /// <summary>A short host name with the domain added ("sw1" + "site.example"); an address, a name with a dot, or no domain: as it is.</summary>
    public static string QueryName(string name, string domain)
    {
        name = name.Trim();
        if (name.Length == 0 || domain.Length == 0 || name.Contains('.') || name.Contains(':') || name == "localhost" || PSTerm.Automation.NameLookup.LooksLikeAddress(name)) return name;
        return name + "." + domain.Trim().Trim('.');
    }

    /// <summary>
    /// The connection to connect with: the connection itself, or a copy (never saved) with what it takes
    /// from its folders: accepting new host keys, and the DNS domain for a short host name.
    /// </summary>
    public static Profile ConnectProfile(ProfileStore? store, Profile profile)
    {
        if (store == null) return profile;
        bool trust = profile.Type == "SSH" && !Profile.Bool(profile.Section("ssh"), "autoAcceptHostKey", false) && TrustsNewHostKeys(store, profile);
        string section = profile.Type == "SSH" ? "ssh" : profile.Type == "Telnet" ? "telnet" : "";
        string host = section.Length > 0 ? Profile.Str(profile.Section(section), "host") : "";
        string full = host;
        // A name ~/.ssh/config knows as a Host is ssh's to resolve: with a domain added, its settings would not apply.
        if (host.Length > 0 && !(profile.Type == "SSH" && SshConfigAlias(host)))
            full = QueryName(host, DnsDomain(store, profile.Node, profile.Folder).Domain);
        if (!trust && full == host) return profile;
        var copy = new Profile((JsonObject)profile.Node.DeepClone());
        if (trust) copy.Section("ssh")["autoAcceptHostKey"] = true;
        if (full != host) copy.Section(section)["host"] = full;
        return copy;
    }

    private static (long Stamp, HashSet<string> Names)? _aliases;

    /// <summary>True when ~/.ssh/config has a Host line with exactly this name.</summary>
    public static bool SshConfigAlias(string name)
    {
        string path = System.IO.Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".ssh", "config");
        if (name.Length == 0 || !System.IO.File.Exists(path)) return false;
        long stamp = System.IO.File.GetLastWriteTimeUtc(path).Ticks;
        if (_aliases is not { } cached || cached.Stamp != stamp)
        {
            var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            try
            {
                foreach (var line in System.IO.File.ReadAllLines(path))
                {
                    var m = System.Text.RegularExpressions.Regex.Match(line, @"^\s*Host(\s*=\s*|\s+)(?<names>.+)$", System.Text.RegularExpressions.RegexOptions.IgnoreCase);
                    if (!m.Success) continue;
                    foreach (var token in m.Groups["names"].Value.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries))
                    {
                        string alias = token.Trim('"');
                        if (alias.Length > 0 && alias.IndexOfAny(new[] { '*', '?', '!' }) < 0) names.Add(alias);
                    }
                }
            }
            catch (Exception) { }
            _aliases = (stamp, names);
        }
        return _aliases.Value.Names.Contains(name);
    }
}
