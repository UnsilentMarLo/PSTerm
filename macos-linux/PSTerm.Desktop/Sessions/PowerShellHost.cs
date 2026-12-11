// PSTerm for macOS and Linux - PowerShellHost.cs
// PowerShell 7.6 inside PSTerm, running the Windows build's own scripts (src/*.ps1, copied into the app's
// PowerShell folder at build time) with MacHost.ps1 laid over them. Plugins and rollouts run there exactly
// as they do on Windows. The engine is started the first time it is needed (a fraction of a second), keeps
// one runspace for the window code, and runs one command in it at a time; the device work itself runs in
// the plugin host's own worker threads.

using System;
using System.Collections;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Management.Automation;
using System.Management.Automation.Runspaces;
using System.Threading;
using System.Threading.Tasks;
using PSTerm.Desktop.Profiles;

namespace PSTerm.Desktop.Sessions;

public sealed class PowerShellHost
{
    /// <summary>The engine the windows share.</summary>
    public static PowerShellHost Shared { get; } = new();

    /// <summary>The scripts, in the order they are loaded. Device.ps1 loads ConfigDiff.ps1 itself.</summary>
    private static readonly string[] Files =
    {
        "Version", "Settings", "Secrets", "Profiles", "Store", "Importers", "Connect", "SshNegotiation", "Device",
        "DeviceParsers", "DeviceParsersNet", "TextFsm", "Compliance", "Topology", "Plugins", "Snippets", "PasteGuard", "Rollout", "RolloutRun",
        "CloudLmc", "MacHost",
    };

    /// <summary>Where the scripts are: the PowerShell folder beside the program.</summary>
    public static string ScriptFolder => Path.Combine(AppContext.BaseDirectory, "PowerShell");

    private readonly SemaphoreSlim _gate = new(1, 1);
    private readonly object _startLock = new();
    private Task? _starting;
    private Runspace? _runspace;

    /// <summary>Why the engine could not be started, or null.</summary>
    public string? Problem { get; private set; }

    /// <summary>Start the engine if it is not running yet. Returns why it cannot run, or null.</summary>
    public async Task<string?> Start()
    {
        Task starting;
        lock (_startLock) starting = _starting ??= Task.Run(Open);
        await starting.ConfigureAwait(false);
        return Problem;
    }

    private void Open()
    {
        // PowerShell sends usage data to Microsoft unless told not to; PSTerm does not send anything. The
        // switch is read once, while the engine starts, and put back afterwards so that the shells PSTerm
        // opens in its tabs keep whatever the user has set.
        string? optOut = Environment.GetEnvironmentVariable("POWERSHELL_TELEMETRY_OPTOUT");
        Environment.SetEnvironmentVariable("POWERSHELL_TELEMETRY_OPTOUT", "1");
        try
        {
            if (!File.Exists(Path.Combine(ScriptFolder, "Plugins.ps1")))
                throw new FileNotFoundException("PSTerm's PowerShell files are missing from " + ScriptFolder + ".");
            // The shared core and this app hold the types the scripts use by name ([PSTerm.Automation.DeviceSession],
            // [PSTerm.Desktop.Sessions.SessionFactory]); PowerShell only finds types in assemblies already loaded.
            _ = typeof(PSTerm.Automation.DeviceSession).Assembly;
            // Each command on a thread of its own that ends with it (the default): a thread kept for reuse
            // would keep the app from quitting.
            var rs = RunspaceFactory.CreateRunspace(InitialSessionState.CreateDefault2());
            rs.Open();
            using (var ps = PowerShell.Create())
            {
                ps.Runspace = rs;
                // Dot-sourced by a script run in the global scope, so every function is visible everywhere,
                // the closures of the plugin host included.
                ps.AddScript("param($Folder, $Files) $ErrorActionPreference = 'Stop'; foreach ($f in $Files) { . ([System.IO.Path]::Combine($Folder, $f + '.ps1')) }");
                ps.AddParameter("Folder", ScriptFolder).AddParameter("Files", Files);
                ps.Invoke();
                if (ps.HadErrors && ps.Streams.Error.Count > 0) throw new InvalidOperationException(ps.Streams.Error[0].ToString());
            }
            _runspace = rs;
        }
        catch (Exception ex)
        {
            Problem = "PowerShell could not be started: " + Message(ex);
        }
        finally { Environment.SetEnvironmentVariable("POWERSHELL_TELEMETRY_OPTOUT", optOut); }
    }

    /// <summary>
    /// Run a script in the engine and return what it wrote. The script starts with a param() block for the
    /// arguments. A script that stops with an error throws, with PowerShell's own message.
    /// </summary>
    public async Task<List<object?>> Run(string script, params (string Name, object? Value)[] args)
    {
        string? problem = await Start().ConfigureAwait(false);
        if (problem != null) throw new InvalidOperationException(problem);
        await _gate.WaitAsync().ConfigureAwait(false);
        try
        {
            return await Task.Run(() =>
            {
                using var ps = PowerShell.Create();
                ps.Runspace = _runspace;
                // As the Windows window calls these functions: a failure that stops the function throws; one it
                // only reports (a non-terminating error) does not.
                ps.AddScript(script);
                foreach (var (name, value) in args) ps.AddParameter(name, value);
                try
                {
                    var output = ps.Invoke();
                    return output.Select(o => o?.BaseObject is PSCustomObject ? o : (object?)o?.BaseObject).ToList();
                }
                catch (RuntimeException ex) { throw new InvalidOperationException(Message(ex), ex); }
            }).ConfigureAwait(false);
        }
        finally { _gate.Release(); }
    }

    /// <summary>The message a person should read: PowerShell's, without the wrapper exceptions around it.</summary>
    public static string Message(Exception ex)
    {
        while (ex is System.Reflection.TargetInvocationException or AggregateException && ex.InnerException != null) ex = ex.InnerException;
        if (ex is RuntimeException { ErrorRecord.Exception: { } inner } && inner != ex) ex = inner;
        while (ex is MethodInvocationException && ex.InnerException != null) ex = ex.InnerException;
        return ex.Message;
    }

    // ---- reading what PowerShell returned ----

    /// <summary>A property of a PowerShell object (or a hashtable), unwrapped; null when it is not there.</summary>
    public static object? Get(object? o, string name)
    {
        if (o == null) return null;
        if (o is IDictionary d) return Unwrap(d.Contains(name) ? d[name] : null);
        var pso = o as PSObject ?? PSObject.AsPSObject(o);
        return Unwrap(pso.Properties[name]?.Value);
    }

    public static string Str(object? o, string name) => Text(Get(o, name));

    public static bool Bool(object? o, string name) => LanguagePrimitives.IsTrue(Get(o, name));

    public static double Number(object? o, string name)
    {
        try { return Convert.ToDouble(Get(o, name) ?? 0, CultureInfo.InvariantCulture); }
        catch (Exception) { return 0; }
    }

    /// <summary>A value as PowerShell's [string] writes it: invariant culture, a list joined with spaces.</summary>
    public static string Text(object? v)
    {
        v = Unwrap(v);
        if (v == null) return "";
        if (v is string s) return s;
        try { return (string)LanguagePrimitives.ConvertTo(v, typeof(string), CultureInfo.InvariantCulture); }
        catch (Exception) { return v.ToString() ?? ""; }
    }

    /// <summary>The items of a value that may be one item, a list or nothing.</summary>
    public static List<object?> Items(object? v)
    {
        v = Unwrap(v);
        if (v == null) return new List<object?>();
        if (v is IEnumerable e and not string and not IDictionary) return e.Cast<object?>().ToList();
        return new List<object?> { v };
    }

    public static object? Unwrap(object? v) => v is PSObject p && p.BaseObject is not PSCustomObject ? p.BaseObject : v;
}
