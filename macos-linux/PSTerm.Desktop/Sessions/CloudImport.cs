// PSTerm for macOS and Linux - CloudImport.cs
// Connections from NetBox and from the LANCOM Management Cloud (Importers.ps1, CloudLmc.ps1). Reading goes
// through the same PowerShell as on Windows; keeping LMC devices in step with the connection list is done here,
// on this app's own store, as Sync-PSTermCloudDevices does it on Windows (the "cloud" record is the same).

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using PSTerm.Desktop.Profiles;

namespace PSTerm.Desktop.Sessions;

/// <summary>One device as LMC lists it (ConvertFrom-PSTermLmcDevice).</summary>
public sealed record CloudDevice(string Id, string Name, string Model, string Serial, string Mac, string Address, string Kind, string State, string Firmware, string Site, string Comment);

/// <summary>One project as read: its devices, or why it could not be read.</summary>
public sealed record CloudProject(string Id, string Name, List<CloudDevice> Devices, string Error);

public sealed class CloudCounts
{
    public int Added, Updated, Unchanged, NoAddress, Missing;
}

public static class CloudImport
{
    public const string LmcAddress = "https://cloud.lancom.de";

    // ---- NetBox ----

    /// <summary>
    /// Read a NetBox's devices and turn them into connections (Get-PSTermNetBoxDevices, ConvertFrom-PSTermNetBoxDevices).
    /// Returns the result and how many devices NetBox sent. Throws with a message for a person.
    /// </summary>
    public static async Task<(ImportResult Result, int Devices)> NetBox(string url, string token, string query, string groupBy, string folder, bool allowInsecure)
    {
        const string script = @"param($Url, $Token, $Query, $Insecure, $Group, $Folder)
            $devices = @(Get-PSTermNetBoxDevices -Url $Url -Token $Token -Query $Query -AllowInsecure:$Insecure)
            $r = ConvertFrom-PSTermNetBoxDevices -Devices $devices -BaseFolder $Folder -GroupBy $Group
            [pscustomobject]@{ Count = $devices.Count; Left = @($r.Left); Json = (ConvertTo-Json -InputObject @($r.Profiles) -Depth 12 -Compress) }";
        var output = await PowerShellHost.Shared.Run(script, ("Url", url), ("Token", token), ("Query", query), ("Insecure", allowInsecure), ("Group", groupBy), ("Folder", folder));
        var o = output.FirstOrDefault();
        var result = new ImportResult();
        if (JsonNode.Parse(PowerShellHost.Str(o, "Json")) is JsonArray list)
            foreach (var p in list.OfType<JsonObject>()) result.Profiles.Add(new Profile((JsonObject)p.DeepClone()));
        foreach (var l in PowerShellHost.Items(PowerShellHost.Get(o, "Left"))) result.Left.Add(PowerShellHost.Text(l));
        return (result, (int)PowerShellHost.Number(o, "Count"));
    }

    // ---- LANCOM LMC ----

    /// <summary>The projects an API key can see, by name (Get-PSTermLmcProjects).</summary>
    public static async Task<List<(string Id, string Name)>> LmcProjects(string apiKey, string baseUrl, bool allowInsecure)
    {
        var output = await PowerShellHost.Shared.Run("param($Key, $Url, $Insecure) Get-PSTermLmcProjects -ApiKey $Key -BaseUrl $Url -AllowInsecure:$Insecure",
            ("Key", apiKey), ("Url", baseUrl), ("Insecure", allowInsecure));
        return output.Select(p => (PowerShellHost.Str(p, "Id"), PowerShellHost.Str(p, "Name"))).Where(p => p.Item1.Length > 0).ToList();
    }

    /// <summary>The devices of the projects chosen; a project that cannot be read says why (Get-PSTermLmcInventory).</summary>
    public static async Task<List<CloudProject>> LmcInventory(string apiKey, IReadOnlyList<(string Id, string Name)> projects, string baseUrl, bool allowInsecure)
    {
        const string script = @"param($Key, $Url, $Insecure, $Ids, $Names)
            $projects = @(for ($i = 0; $i -lt $Ids.Count; $i++) { [pscustomobject]@{ Id = $Ids[$i]; Name = $Names[$i] } })
            Get-PSTermLmcInventory -ApiKey $Key -Projects $projects -BaseUrl $Url -AllowInsecure:$Insecure";
        var output = await PowerShellHost.Shared.Run(script, ("Key", apiKey), ("Url", baseUrl), ("Insecure", allowInsecure),
            ("Ids", projects.Select(p => p.Id).ToArray()), ("Names", projects.Select(p => p.Name).ToArray()));
        string S(object? d, string n) => PowerShellHost.Str(d, n);
        return output.Select(p => new CloudProject(S(p, "Id"), S(p, "Name"),
            PowerShellHost.Items(PowerShellHost.Get(p, "Devices")).Select(d => new CloudDevice(S(d, "Id"), S(d, "Name"), S(d, "Model"), S(d, "Serial"),
                S(d, "Mac"), S(d, "Address"), S(d, "Kind"), S(d, "State"), S(d, "Firmware"), S(d, "Site"), S(d, "Comment"))).ToList(),
            S(p, "Error"))).ToList();
    }

    /// <summary>The cloud record of a connection, or null for one made by hand.</summary>
    public static JsonObject? Record(Profile p) => p.Node["cloud"] as JsonObject;

    /// <summary>One line about what the cloud last said of a connection, or "" (Get-PSTermCloudSummary).</summary>
    public static string Summary(Profile p)
    {
        var c = Record(p);
        if (c == null) return "";
        string when = Profile.Str(c, "syncedAt");
        if (Profile.Bool(c, "missing", false)) return "LANCOM LMC: no longer listed (last read " + when + ")";
        var parts = new[]
        {
            Profile.Str(c, "state"), Profile.Str(c, "model"),
            Profile.Str(c, "firmware") is { Length: > 0 } f ? "firmware " + f : "",
            Profile.Str(c, "serial") is { Length: > 0 } s ? "serial " + s : "",
        }.Where(x => x.Length > 0);
        return "LANCOM LMC: " + string.Join(", ", parts) + " (read " + when + ")";
    }

    private static readonly Dictionary<string, string> Kinds = new()
    {
        ["ROUTER"] = "Routers", ["SWITCH"] = "Switches", ["ACCESS_POINT"] = "Access points", ["FIREWALL"] = "Firewalls",
    };

    /// <summary>
    /// The device type for what LMC says a device is, or "" when that does not say which system it runs
    /// (Get-PSTermLancomDriverName).
    /// </summary>
    public static string LancomDeviceType(string? model, string? kind, string? firmware)
    {
        string name = Regex.Replace((model ?? "").Trim(), @"^LANCOM\s+", "", RegexOptions.IgnoreCase);
        var version = Regex.Match(firmware ?? "", @"^\s*(\d{1,2})\.\d");
        int major = version.Success ? int.Parse(version.Groups[1].Value, CultureInfo.InvariantCulture) : 0;
        bool Named(string pattern) => Regex.IsMatch(name, pattern, RegexOptions.IgnoreCase);
        switch ((kind ?? "").ToUpperInvariant())
        {
            case "ROUTER": return "lancom-lcos";
            case "ACCESS_POINT":
                if (Named("^(LX|LW|OW|OX)-")) return "lancom-lcos-lx";
                if (major >= 9) return "lancom-lcos";
                break;
            case "SWITCH":
                if (major == 5 || (major == 0 && Named(@"^(GS|XS)-(45|51|61)\d\d"))) return "lancom-lcos-sx5";
                if (major == 4 || (major == 0 && Named(@"^(GS|XS)-3[567]\d\d"))) return "lancom-lcos-sx4";
                break;
        }
        return "";
    }

    /// <summary>
    /// Bring the connections of one cloud project up to date with its device list (Sync-PSTermCloudDevices).
    /// A new device becomes an SSH connection in a folder for the project and, by choice, its site or kind. A
    /// device already there is recognised by its cloud id: its address, name and folder follow the cloud unless
    /// the user has changed them here. A device the project no longer lists is marked, never deleted. A device
    /// without an address cannot be connected to and is only counted.
    /// </summary>
    public static CloudCounts Sync(ProfileStore store, IEnumerable<CloudDevice> devices, string projectId, string projectName,
        string baseFolder = "LANCOM LMC", string groupBy = "Site", string provider = "lmc", DateTime? now = null)
    {
        static string Clean(string? text) => (text ?? "").Trim().Replace('\\', '-').Replace('/', '-');
        string stamp = (now ?? DateTime.Now).ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture);
        var counts = new CloudCounts();

        var known = new Dictionary<string, Profile>();
        foreach (var p in store.Profiles)
        {
            var c = Record(p);
            if (c == null || Profile.Str(c, "provider") != provider || Profile.Str(c, "projectId") != projectId) continue;
            string id = Profile.Str(c, "id");
            // Of a connection and a copy made of it, the one still carrying the cloud's name is the one kept in step.
            if (!known.ContainsKey(id) || p.Name == Profile.Str(c, "assignedName")) known[id] = p;
        }

        var seen = new HashSet<string>();
        foreach (var d in devices)
        {
            if (d == null || d.Id.Length == 0) continue;
            seen.Add(d.Id);
            var segments = new List<string> { baseFolder, Clean(projectName) };
            string site = Clean(d.Site);
            if (site.Length == 0) site = "No site";
            string kind = Kinds.TryGetValue(d.Kind ?? "", out var k) ? k : "Other devices";
            switch (groupBy)
            {
                case "Site": segments.Add(site); break;
                case "Type": segments.Add(kind); break;
                case "SiteType": segments.Add(site); segments.Add(kind); break;
            }
            string folder = ProfileStore.JoinFolder(segments);

            var record = new JsonObject
            {
                ["provider"] = provider, ["projectId"] = projectId, ["id"] = d.Id, ["name"] = d.Name, ["assignedName"] = "",
                ["address"] = d.Address, ["folder"] = folder, ["model"] = d.Model, ["serial"] = d.Serial, ["mac"] = d.Mac,
                ["firmware"] = d.Firmware, ["state"] = d.State, ["missing"] = false, ["syncedAt"] = stamp,
            };

            if (known.TryGetValue(d.Id, out var have))
            {
                var c = Record(have)!;
                var ssh = have.Section("ssh");
                bool changed = Profile.Bool(c, "missing", false);
                string oldAddress = Profile.Str(c, "address");
                record["assignedName"] = Profile.Str(c, "assignedName");
                if (d.Address.Length == 0) record["address"] = oldAddress;
                else if (d.Address != oldAddress && Profile.Str(ssh, "host") == oldAddress) { ssh["host"] = d.Address; changed = true; }
                if (d.Name != Profile.Str(c, "name") && have.Name == Profile.Str(c, "assignedName"))
                {
                    have.Name = SessionFiles.UniqueName(store, d.Name, have.Id);
                    record["assignedName"] = have.Name;
                    changed = true;
                }
                if (have.Folder == Profile.Str(c, "folder"))
                {
                    if (folder != have.Folder) { store.AddFolder(folder); have.Folder = folder; changed = true; }
                }
                else record["folder"] = Profile.Str(c, "folder");    // moved here by the user: it stays where it was put
                have.Node["cloud"] = record;
                if (changed) counts.Updated++; else counts.Unchanged++;
                continue;
            }

            if (d.Address.Length == 0) { counts.NoAddress++; continue; }
            var n = Profile.Create(d.Name, "SSH");
            n.Folder = folder;
            n.Section("ssh")["host"] = d.Address;
            // Only for a new connection: the device type of one already there is the user's to choose.
            if (provider == "lmc") n.Node["devicePreset"] = LancomDeviceType(d.Model, d.Kind, d.Firmware);
            n.Node["notes"] = string.Join(", ", new[] { d.Model, d.Serial.Length > 0 ? "serial " + d.Serial : "", d.Mac.Length > 0 ? "MAC " + d.Mac : "", d.Comment }.Where(x => !string.IsNullOrEmpty(x)));
            store.AddFolder(folder);
            n.Name = SessionFiles.UniqueName(store, d.Name);
            record["assignedName"] = n.Name;
            n.Node["cloud"] = record;
            store.Add(n);
            counts.Added++;
        }

        foreach (var (id, p) in known)
        {
            if (seen.Contains(id)) continue;
            Record(p)!["missing"] = true;
            counts.Missing++;
        }
        return counts;
    }
}
