// PSTerm for macOS and Linux - Updates.cs
// Is there a newer PSTerm? (Update.ps1, UpdateUi.ps1 on Windows.) The same source, the newest release of the
// project on GitHub, and the same once-a-day rhythm and update.json. Installing it is in Updates.Install.cs.
// Nothing but the request itself is sent: no identifier, no settings, no usage data.

using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using PSTerm.Desktop.Profiles;

namespace PSTerm.Desktop.Sessions;

public sealed record Release(string Version, string Notes, string PageUrl)
{
    /// <summary>The package for this computer in the release, or "" when it has none.</summary>
    public string PackageUrl { get; init; } = "";
    /// <summary>The release's SHA256SUMS, or "".</summary>
    public string SumsUrl { get; init; } = "";
}

public static partial class Updates
{
    /// <summary>Where the newest release is described (Get-PSTermUpdateSource). Settable for the tests.</summary>
    public static string Source { get; set; } = "https://api.github.com/repos/UnsilentMarLo/PSTerm/releases/latest";

    /// <summary>This program's version, as 2.5.0.</summary>
    public static string Current => typeof(Updates).Assembly.GetName().Version?.ToString(3) ?? "";

    /// <summary>The newest published release, or null when there is none (Get-PSTermLatestRelease). Throws with a message for a person.</summary>
    public static async Task<Release?> Latest()
    {
        if (!Uri.TryCreate(Source, UriKind.Absolute, out var uri) || !Allowed(uri))
            throw new InvalidOperationException("'" + Source + "' is not an address to ask for updates.");
        using var handler = new HttpClientHandler { AllowAutoRedirect = true, MaxAutomaticRedirections = 5, UseCookies = false };
        using var http = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(30) };
        http.DefaultRequestHeaders.UserAgent.ParseAdd("PSTerm");
        http.DefaultRequestHeaders.Accept.ParseAdd("application/vnd.github+json");
        HttpResponseMessage response;
        try { response = await http.GetAsync(uri, HttpCompletionOption.ResponseHeadersRead).ConfigureAwait(false); }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException)
        {
            throw new InvalidOperationException(uri.Host + " could not be reached: " + (ex is TaskCanceledException ? "no answer." : ex.Message), ex);
        }
        using (response)
        {
            int code = (int)response.StatusCode;
            if (response.StatusCode == HttpStatusCode.NotFound) return null;
            if (code is 403 or 429) throw new InvalidOperationException(uri.Host + " refused the request (too many from this network, or blocked). Try again later.");
            if (code < 200 || code >= 300) throw new InvalidOperationException(uri.Host + " answered with error " + code + ".");
            if (response.Content.Headers.ContentLength > 4194304) throw new InvalidOperationException("The answer from " + uri.Host + " is larger than expected.");
            string text = await response.Content.ReadAsStringAsync().ConfigureAwait(false);
            JsonObject? release;
            try { release = JsonNode.Parse(text) as JsonObject; }
            catch (JsonException) { throw new InvalidOperationException(uri.Host + " did not answer with a release."); }
            if (release == null) return null;
            string version = Regex.Replace(Profile.Str(release, "tag_name"), "^v", "");
            if (!Regex.IsMatch(version, @"^\d+\.\d+\.\d+$")) return null;
            var assets = new Dictionary<string, string>(StringComparer.Ordinal);
            if (release["assets"] is JsonArray list)
                foreach (var asset in list.OfType<JsonObject>())
                    assets[Profile.Str(asset, "name")] = Profile.Str(asset, "browser_download_url");
            return new Release(version, Profile.Str(release, "body"), Profile.Str(release, "html_url"))
            {
                PackageUrl = assets.GetValueOrDefault(PackageName(version), ""),
                SumsUrl = assets.GetValueOrDefault("SHA256SUMS", ""),
            };
        }
    }

    /// <summary>https, or http on this computer (the tests).</summary>
    private static bool Allowed(Uri uri) => uri.Scheme == "https" || (uri.Scheme == "http" && uri.IsLoopback);

    /// <summary>Whether <paramref name="candidate"/> is newer than <paramref name="current"/> (Test-PSTermNewerVersion).</summary>
    public static bool Newer(string current, string candidate)
        => Regex.IsMatch(current ?? "", @"^\d+\.\d+\.\d+$") && Regex.IsMatch(candidate ?? "", @"^\d+\.\d+\.\d+$") && Version.Parse(candidate!) > Version.Parse(current!);

    /// <summary>Only a page on GitHub is opened.</summary>
    public static bool CanOpen(Release r) => r.PageUrl.StartsWith("https://github.com/", StringComparison.Ordinal);

    // ---- when the last automatic check was, and what it saw (update.json, as on Windows) ----

    public static string StatePath => Path.Combine(DataPaths.Root, "Profiles", "update.json");

    public static (string Checked, string Version) ReadState()
    {
        try
        {
            if (File.Exists(StatePath) && JsonNode.Parse(File.ReadAllText(StatePath)) is JsonObject o)
                return (Profile.Str(o, "checked"), Profile.Str(o, "version"));
        }
        catch (Exception) { }
        return ("", "");
    }

    public static void WriteState(string version, DateTime? now = null)
    {
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(StatePath)!);
            var o = new JsonObject { ["checked"] = (now ?? DateTime.UtcNow).ToString("yyyyMMddHHmmss", CultureInfo.InvariantCulture), ["version"] = version };
            File.WriteAllText(StatePath, o.ToJsonString(new JsonSerializerOptions { WriteIndented = true }));
        }
        catch (Exception) { }    // a read-only folder: the check simply runs again next time
    }

    /// <summary>Once a day is enough; twenty hours so that "each morning" counts (Test-PSTermUpdateCheckDue).</summary>
    public static bool Due(string checkedAt, DateTime? now = null)
    {
        var at = now ?? DateTime.UtcNow;
        if (!DateTime.TryParseExact(checkedAt, "yyyyMMddHHmmss", CultureInfo.InvariantCulture, DateTimeStyles.None, out var then)) return true;
        return (at - then).TotalHours >= 20 || then > at.AddHours(1);
    }
}
