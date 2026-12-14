// PSTerm for macOS and Linux - Updates.Install.cs
// Installing a newer PSTerm (Get-PSTermUpdatePackage and Install-PSTermUpdate on Windows): download the
// release's package for this computer, check it against the release's SHA256SUMS, unpack it beside the
// program, put it in the program's place and start again. The old program is kept until the new one has
// started. Connections, settings and logs are elsewhere and are not touched.
//
// The checksum comes from the same release as the file: it catches a damaged or cut-off download, not a
// release that somebody else was able to publish.

using System;
using System.Diagnostics;
using System.Formats.Tar;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;

namespace PSTerm.Desktop.Sessions;

/// <summary>A downloaded and checked version, waiting beside the program to take its place.</summary>
public sealed record StagedUpdate(string Version, string App, string Staging, string Unpacked);

public static partial class Updates
{
    private const long LargestPackage = 500L * 1024 * 1024;
    private const string MacBundleId = "io.github.psterm";
    /// <summary>The file a Linux package carries, with its version: only a folder that has it is replaced.</summary>
    public const string PackageMarker = "package.txt";

    /// <summary>The program to replace, when not the one that is running. For the tests.</summary>
    public static string? AppOverride { get; set; }
    /// <summary>Act as on Linux (false) or the Mac (true), whatever this is. For the tests.</summary>
    public static bool? MacOverride { get; set; }
    private static bool Mac => MacOverride ?? OperatingSystem.IsMacOS();
    private static string Arch => RuntimeInformation.ProcessArchitecture == Architecture.Arm64 ? "arm64" : "x64";

    /// <summary>The package of a release for this computer, as the build scripts name it.</summary>
    public static string PackageName(string version)
        => Mac ? "PSTerm-" + version + "-macos-" + Arch + ".zip" : "PSTerm-" + version + "-linux-" + Arch + ".tar.gz";

    /// <summary>PSTerm.app, or the folder of a Linux package; "" when what runs is neither (a build from source).</summary>
    public static string AppPath()
    {
        string path = AppOverride ?? "";
        if (path.Length == 0)
        {
            var here = new DirectoryInfo(AppContext.BaseDirectory.TrimEnd('/'));
            path = Mac ? here.Parent?.Parent?.FullName ?? "" : here.FullName;
        }
        return IsPackage(path) ? path : "";
    }

    /// <summary>Whether a folder is a PSTerm program: the only thing that is ever replaced or removed.</summary>
    private static bool IsPackage(string path)
    {
        if (path.Length == 0 || !Directory.Exists(path)) return false;
        if (!Mac) return File.Exists(Path.Combine(path, PackageMarker));
        return path.EndsWith(".app", StringComparison.OrdinalIgnoreCase) && Plist(path, "CFBundleIdentifier") == MacBundleId;
    }

    /// <summary>The version a package on disk says it is, or "".</summary>
    private static string VersionOf(string app)
    {
        if (Mac) return Plist(app, "CFBundleShortVersionString");
        string marker = Path.Combine(app, PackageMarker);
        return File.Exists(marker) ? File.ReadAllText(marker).Trim() : "";
    }

    private static string Plist(string app, string key)
    {
        string plist = Path.Combine(app, "Contents", "Info.plist");
        if (!File.Exists(plist)) return "";
        var m = Regex.Match(File.ReadAllText(plist), "<key>" + key + @"</key>\s*<string>([^<]*)</string>");
        return m.Success ? m.Groups[1].Value : "";
    }

    /// <summary>Why this copy cannot install an update by itself, or null when it can.</summary>
    public static string? CannotInstall()
    {
        string app = AppPath();
        if (app.Length == 0) return "This copy was not installed from a release package, so it does not replace itself.";
        // A downloaded app that was never moved runs from a read-only copy macOS makes of it.
        if (app.Contains("/AppTranslocation/", StringComparison.Ordinal))
            return "macOS runs this copy from a temporary place. Move PSTerm to the Applications folder, open it from there, and it can update itself.";
        string parent = Path.GetDirectoryName(app) ?? "";
        try
        {
            string probe = Path.Combine(parent, ".PSTerm-probe-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(probe);
            Directory.Delete(probe);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return "PSTerm cannot write to " + parent + ", so it cannot replace itself there.";
        }
        return null;
    }

    /// <summary>Download a release's package, check it, and unpack it beside the program. Nothing of the
    /// program is changed. <paramref name="progress"/> is told what is happening, and how far (0 to 1).</summary>
    public static async Task<StagedUpdate> Download(Release release, Action<string, double>? progress, CancellationToken cancel)
    {
        if (release.PackageUrl.Length == 0 || release.SumsUrl.Length == 0)
            throw new InvalidOperationException("Release " + release.Version + " has no package for this computer with a checksum file. Get it from its page.");
        if (!Regex.IsMatch(release.Version, @"^\d+\.\d+\.\d+$")) throw new InvalidOperationException("The release has an unexpected version number.");
        if (CannotInstall() is { } why) throw new InvalidOperationException(why);
        string app = AppPath();
        string name = PackageName(release.Version);
        // On the same disk as the program, so that putting it in place is a rename.
        string staging = Path.Combine(Path.GetDirectoryName(app)!, ".PSTerm-update-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(staging);
        try
        {
            var sums = new MemoryStream();
            await Fetch(release.SumsUrl, sums, 65536, null, cancel).ConfigureAwait(false);
            var listed = Regex.Match(Encoding.ASCII.GetString(sums.ToArray()), @"(?im)^\s*([0-9a-f]{64})\s+\*?" + Regex.Escape(name) + @"\s*$");
            if (!listed.Success) throw new InvalidOperationException("SHA256SUMS does not list " + name + ".");

            string archive = Path.Combine(staging, name);
            progress?.Invoke("Downloading " + name, 0);
            using (var file = File.Create(archive))
                await Fetch(release.PackageUrl, file, LargestPackage, part => progress?.Invoke("Downloading " + name, part), cancel).ConfigureAwait(false);

            progress?.Invoke("Checking the download", 1);
            using (var file = File.OpenRead(archive))
            {
                string hash = Convert.ToHexString(await SHA256.HashDataAsync(file, cancel).ConfigureAwait(false));
                if (!hash.Equals(listed.Groups[1].Value, StringComparison.OrdinalIgnoreCase))
                    throw new InvalidOperationException("The download does not match its checksum. Nothing was changed.");
            }

            progress?.Invoke("Unpacking", 1);
            string folder = Path.Combine(staging, "package");
            Directory.CreateDirectory(folder);
            string unpacked = Path.Combine(folder, Mac ? "PSTerm.app" : "PSTerm-linux-" + Arch);
            if (Mac)
            {
                // ditto keeps the links and permissions inside the app; .NET's zip reader does not.
                await Run("/usr/bin/ditto", cancel, "-x", "-k", archive, folder).ConfigureAwait(false);
                if (!IsUnpacked(unpacked)) throw new InvalidOperationException("The package does not hold PSTerm.app.");
                await Run("/usr/bin/codesign", cancel, "--verify", "--deep", "--strict", unpacked).ConfigureAwait(false);
            }
            else
            {
                using var file = File.OpenRead(archive);
                using var gzip = new GZipStream(file, CompressionMode.Decompress);
                // Refuses entries and links that lead out of the folder.
                await TarFile.ExtractToDirectoryAsync(gzip, folder, false, cancel).ConfigureAwait(false);
                if (!IsUnpacked(unpacked) || !File.Exists(Path.Combine(unpacked, "PSTerm"))) throw new InvalidOperationException("The package does not hold PSTerm.");
            }
            string inside = VersionOf(unpacked);
            if (inside != release.Version) throw new InvalidOperationException("The package holds version '" + inside + "', not " + release.Version + ".");
            File.Delete(archive);
            return new StagedUpdate(release.Version, app, staging, unpacked);
        }
        catch
        {
            Remove(staging);
            throw;
        }

        static bool IsUnpacked(string path) => IsPackage(path);
    }

    /// <summary>GET an address into a stream. Redirects are followed (GitHub serves downloads from another
    /// host), each only to an address that is allowed.</summary>
    private static async Task Fetch(string address, Stream into, long most, Action<double>? progress, CancellationToken cancel)
    {
        using var handler = new HttpClientHandler { AllowAutoRedirect = false, UseCookies = false };
        using var http = new HttpClient(handler) { Timeout = Timeout.InfiniteTimeSpan };
        http.DefaultRequestHeaders.UserAgent.ParseAdd("PSTerm");
        for (int hop = 0; hop <= 5; hop++)
        {
            if (!Uri.TryCreate(address, UriKind.Absolute, out var uri) || !Allowed(uri))
                throw new InvalidOperationException("Refusing to fetch an update from '" + address + "': only https is used.");
            // Each wait for the server is limited, not the whole download.
            using var idle = CancellationTokenSource.CreateLinkedTokenSource(cancel);
            idle.CancelAfter(TimeSpan.FromSeconds(60));
            try
            {
                using var response = await http.GetAsync(uri, HttpCompletionOption.ResponseHeadersRead, idle.Token).ConfigureAwait(false);
                int code = (int)response.StatusCode;
                if (code is >= 300 and < 400 && response.Headers.Location is { } next)
                {
                    address = new Uri(uri, next).AbsoluteUri;
                    continue;
                }
                if (code is 403 or 429) throw new InvalidOperationException(uri.Host + " refused the request (too many from this network, or blocked). Try again later.");
                if (code < 200 || code >= 300) throw new InvalidOperationException(uri.Host + " answered with error " + code + ".");
                long length = response.Content.Headers.ContentLength ?? -1;
                if (length > most) throw new InvalidOperationException("The download from " + uri.Host + " is larger than expected.");
                using var from = await response.Content.ReadAsStreamAsync(idle.Token).ConfigureAwait(false);
                var buffer = new byte[65536];
                long total = 0;
                int read;
                while ((read = await from.ReadAsync(buffer, idle.Token).ConfigureAwait(false)) > 0)
                {
                    idle.CancelAfter(TimeSpan.FromSeconds(60));
                    total += read;
                    if (total > most) throw new InvalidOperationException("The download from " + uri.Host + " is larger than expected.");
                    await into.WriteAsync(buffer.AsMemory(0, read), idle.Token).ConfigureAwait(false);
                    if (length > 0) progress?.Invoke((double)total / length);
                }
                if (length >= 0 && total != length) throw new InvalidOperationException("The download from " + uri.Host + " was cut off.");
                return;
            }
            catch (Exception ex) when (ex is HttpRequestException or IOException)
            {
                throw new InvalidOperationException(uri.Host + " could not be reached: " + ex.Message, ex);
            }
            catch (OperationCanceledException) when (!cancel.IsCancellationRequested)
            {
                throw new InvalidOperationException(uri.Host + " stopped answering.");
            }
        }
        throw new InvalidOperationException("The address redirects too often.");
    }

    private static async Task Run(string program, CancellationToken cancel, params string[] arguments)
    {
        var start = new ProcessStartInfo(program) { RedirectStandardError = true, UseShellExecute = false };
        foreach (string a in arguments) start.ArgumentList.Add(a);
        using var process = Process.Start(start)!;
        string error = await process.StandardError.ReadToEndAsync(cancel).ConfigureAwait(false);
        await process.WaitForExitAsync(cancel).ConfigureAwait(false);
        if (process.ExitCode != 0) throw new InvalidOperationException("The package is damaged (" + Path.GetFileName(program) + "): " + error.Trim());
    }

    /// <summary>Where the program that was replaced is kept until the new one has started.</summary>
    private static string PreviousPath(string app)
        => Path.Combine(Path.GetDirectoryName(app)!, Mac ? ".PSTerm-previous.app" : ".PSTerm-previous");

    /// <summary>Put a downloaded version where the program is. All of it or nothing.</summary>
    public static void Install(StagedUpdate update)
    {
        string previous = PreviousPath(update.App);
        if (Directory.Exists(previous))
        {
            if (!IsPackage(previous)) throw new InvalidOperationException("Nothing was changed: " + previous + " is in the way.");
            Directory.Delete(previous, true);
        }
        Directory.Move(update.App, previous);
        try { Directory.Move(update.Unpacked, update.App); }
        catch
        {
            Directory.Move(previous, update.App);
            throw;
        }
        Remove(update.Staging);
    }

    /// <summary>Start the program again once this one has ended.</summary>
    public static void Relaunch(string app)
    {
        // The paths are arguments of the script, never part of it.
        bool direct = !Mac || Environment.GetEnvironmentVariable("PSTERM_HOME") is { Length: > 0 };
        string program = !Mac ? Path.Combine(app, "PSTerm") : direct ? Path.Combine(app, "Contents", "MacOS", "PSTerm") : app;
        var start = new ProcessStartInfo("/bin/sh") { UseShellExecute = false };
        foreach (string a in new[] { "-c", "while kill -0 \"$1\" 2>/dev/null; do sleep 0.2; done; " + (direct ? "exec \"$2\"" : "exec /usr/bin/open -n \"$2\""),
                                     "psterm-relaunch", Environment.ProcessId.ToString(), program })
            start.ArgumentList.Add(a);
        Process.Start(start)?.Dispose();
    }

    /// <summary>At start: what an earlier update left beside the program.</summary>
    public static void CleanUp()
    {
        try
        {
            string app = AppPath();
            if (app.Length == 0) return;
            string previous = PreviousPath(app);
            // Only an older PSTerm: this one has started, so it is no longer needed.
            if (IsPackage(previous) && Newer(VersionOf(previous), Current)) Directory.Delete(previous, true);
            foreach (string left in Directory.GetDirectories(Path.GetDirectoryName(app)!, ".PSTerm-update-*"))
                if (DateTime.UtcNow - Directory.GetLastWriteTimeUtc(left) > TimeSpan.FromDays(1)) Remove(left);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
    }

    public static void Remove(string staging)
    {
        try { if (Path.GetFileName(staging).StartsWith(".PSTerm-update-", StringComparison.Ordinal) && Directory.Exists(staging)) Directory.Delete(staging, true); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
    }
}
