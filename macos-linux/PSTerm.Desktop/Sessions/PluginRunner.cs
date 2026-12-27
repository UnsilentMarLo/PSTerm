// PSTerm for macOS and Linux - PluginRunner.cs
// The plugin host (src/Plugins.ps1) seen from the Mac app: the plugins there are, a run started on
// some devices, polled until it is done, and what came back - a table, how each device went, and for
// the neighbour plugins a topology. All of the work is PSTerm's own PowerShell; this only carries the
// values across.

using System;
using System.Collections;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using PSTerm.Desktop.Profiles;
using static PSTerm.Desktop.Sessions.PowerShellHost;

namespace PSTerm.Desktop.Sessions;

/// <summary>One field of a plugin's form, read from its script's parameters (Get-PSTermPluginParameters).</summary>
public sealed record PluginParameter(string Name, string Label, string Tip, string Kind, object? Default, string[] Choices, bool Mandatory);

public sealed class PluginInfo
{
    internal object Raw { get; }
    public string Id { get; }
    public string Title { get; }
    public string Description { get; }
    public string Problem { get; }
    public string Folder { get; }
    public bool Builtin { get; }
    public bool Topology { get; }
    /// <summary>Whether it writes a report of a run (plugin.json "finish").</summary>
    public bool Report { get; }
    public List<PluginParameter> Parameters { get; }

    internal PluginInfo(object raw)
    {
        Raw = raw;
        Id = Str(raw, "Id");
        Title = Str(raw, "Title");
        Description = Str(raw, "Description");
        Problem = Str(raw, "Problem");
        Folder = Str(raw, "Folder");
        Builtin = Bool(raw, "Builtin");
        Topology = Bool(raw, "Topology");
        Report = Str(raw, "Finish").Length > 0;
        Parameters = Items(Get(raw, "Parameters"))
            .Where(p => !Bool(p, "Reserved"))
            .Select(p => new PluginParameter(Str(p, "Name"), Str(p, "Label"), Str(p, "Tip"), Str(p, "Kind"), Get(p, "Default"),
                Items(Get(p, "Choices")).Select(Text).ToArray(), Bool(p, "Mandatory")))
            .ToList();
    }

    public override string ToString() => Title;
}

/// <summary>Rows as a table: the columns in the order they first appear, numbers kept as numbers.</summary>
public sealed class ResultTable
{
    public List<string> Columns { get; } = new();
    /// <summary>Per column: holds only numbers (drawn on the right, sorted as numbers).</summary>
    public List<bool> Numeric { get; } = new();
    public List<object?[]> Rows { get; } = new();
    /// <summary>All the rows there were; only the first <see cref="MaxRows"/> are in the table.</summary>
    public int Total { get; private set; }

    public const int MaxRows = 20000;

    /// <summary>ConvertTo-PSTermDataTable, the same rules: a column of numbers is a number column.</summary>
    public static ResultTable From(IReadOnlyList<object?> rows)
    {
        var t = new ResultTable { Total = rows.Count };
        int take = Math.Min(rows.Count, MaxRows);
        var index = new Dictionary<string, int>();
        var seen = new List<bool>();
        var props = new List<List<(string Name, object? Value)>>(take);
        for (int r = 0; r < take; r++)
        {
            var list = new List<(string, object?)>();
            var pso = rows[r] as System.Management.Automation.PSObject ?? System.Management.Automation.PSObject.AsPSObject(rows[r]!);
            foreach (var p in pso.Properties)
            {
                object? v;
                try { v = Unwrap(p.Value); } catch (Exception) { v = null; }
                list.Add((p.Name, v));
                if (!index.TryGetValue(p.Name, out int i))
                {
                    i = t.Columns.Count;
                    index[p.Name] = i;
                    t.Columns.Add(p.Name);
                    t.Numeric.Add(true);
                    seen.Add(false);
                }
                if (v == null || v is string { Length: 0 }) continue;
                seen[i] = true;
                if (v is not (int or long or short or byte or double or float or decimal)) t.Numeric[i] = false;
            }
            props.Add(list);
        }
        for (int c = 0; c < t.Columns.Count; c++) t.Numeric[c] = t.Numeric[c] && seen[c];
        foreach (var list in props)
        {
            var values = new object?[t.Columns.Count];
            foreach (var (name, v) in list)
            {
                if (v == null || v is string { Length: 0 }) continue;
                int c = index[name];
                values[c] = t.Numeric[c] ? Convert.ToDouble(v, CultureInfo.InvariantCulture) : Text(v);
            }
            t.Rows.Add(values);
        }
        return t;
    }

    /// <summary>
    /// The table as a CSV file the way Export-PSTermPluginRows writes one: UTF-8 with a byte order mark (Excel
    /// reads it as UTF-8), every field quoted, numbers with a dot.
    /// </summary>
    public void SaveCsv(string path)
    {
        // As Export-PSTermPluginRows: text from a device that starts like a formula is kept text for Excel.
        static string Safe(string s) => s.Length > 0 && ("=@\t\r".IndexOf(s[0]) >= 0
            || ("+-".IndexOf(s[0]) >= 0 && !System.Text.RegularExpressions.Regex.IsMatch(s, @"^[+-]?[0-9][0-9.,]*( ?[A-Za-z%]{1,8})?$|^-+$"))) ? "'" + s : s;
        static string Q(object? v) => "\"" + Safe(v switch { null => "", double d => d.ToString(CultureInfo.InvariantCulture), _ => v.ToString() ?? "" }).Replace("\"", "\"\"") + "\"";
        var lines = new List<string> { string.Join(",", Columns.Select(Q)) };
        lines.AddRange(Rows.Select(r => string.Join(",", r.Select(Q))));
        System.IO.File.WriteAllLines(path, lines, new System.Text.UTF8Encoding(true));
    }

    /// <summary>A cell as it is shown.</summary>
    public static string Show(object? v) => v switch
    {
        null => "",
        double d => d.ToString(Math.Abs(d % 1) < 1e-9 ? "0" : "0.###", CultureInfo.CurrentCulture),
        _ => v.ToString() ?? "",
    };
}

/// <summary>The topology as Get-PSTermTopologyLayout places it, ready to draw.</summary>
public sealed class TopologyPicture
{
    public sealed record Node(string Name, string Sub, bool Seed, double X, double Y, double W, double H);
    public sealed record Line(double X1, double Y1, double X2, double Y2);
    public sealed record Label(string Text, double X, double Y);

    public double Width { get; init; }
    public double Height { get; init; }
    public List<Node> Nodes { get; } = new();
    public List<Line> Lines { get; } = new();
    public List<Label> Labels { get; } = new();
}

public sealed class PluginResults
{
    public ResultTable Table { get; init; } = new();
    public ResultTable Hosts { get; init; } = new();
    public int RowCount { get; init; }
    public int HostCount { get; init; }
    public int Ok { get; init; }
    public int Failed { get; init; }
    public int TimedOut { get; init; }
    public int Stopped { get; init; }
    public double Seconds { get; init; }
    public TopologyPicture? Topology { get; init; }
    public string LogPath { get; init; } = "";
    public string LogError { get; init; } = "";
    /// <summary>The report the plugin wrote for this run, or "".</summary>
    public string ReportPath { get; init; } = "";
    public string ReportError { get; init; } = "";
    /// <summary>Why the rows could not be made into a table, or "".</summary>
    public string Prepared { get; init; } = "";

    /// <summary>The line above the table, as the Windows window writes it.</summary>
    public string Summary
    {
        get
        {
            string text = Ok + " of " + HostCount + " devices answered";
            if (Failed > 0) text += ", " + Failed + " failed";
            if (TimedOut > 0) text += ", " + TimedOut + " timed out";
            if (Stopped > 0) text += ", " + Stopped + " stopped";
            text += " - " + RowCount + " row" + (RowCount == 1 ? "" : "s") + " in " + Seconds.ToString("0.#", CultureInfo.CurrentCulture) + " s";
            if (Table.Rows.Count < RowCount && Prepared.Length == 0) text += " (the table shows the first " + Table.Rows.Count + "; the CSV and the log have all of them)";
            if (Prepared.Length > 0) text += ". The results could not be shown as a table: " + Prepared;
            if (LogError.Length > 0) text += ". The log could not be written: " + LogError;
            if (ReportError.Length > 0) text += ". The report could not be written: " + ReportError;
            return text;
        }
    }

    public bool Troubled => Failed > 0 || TimedOut > 0 || Prepared.Length > 0 || ReportError.Length > 0;
}

/// <summary>A plugin running on some devices (Start-PSTermPluginRun). Poll it until <see cref="Done"/>.</summary>
public sealed class PluginRun
{
    private readonly object _run;
    public PluginInfo Plugin { get; }
    public int Total { get; }
    public int Finished { get; private set; }
    public bool Done { get; private set; }

    internal PluginRun(object run, PluginInfo plugin, int total) { _run = run; Plugin = plugin; Total = total; }

    /// <summary>Collect what has finished (Update-PSTermPluginRun). Cheap; call it on a timer.</summary>
    public async Task Poll()
    {
        if (Done) return;
        var r = await Shared.Run("param($Run) [void](Update-PSTermPluginRun -Run $Run); $Run.Done; @($Run.Jobs | Where-Object { $_.Done }).Count", ("Run", _run));
        Done = LanguagePrimitivesTrue(r.ElementAtOrDefault(0));
        Finished = (int)Convert.ToDouble(r.ElementAtOrDefault(1) ?? 0, CultureInfo.InvariantCulture);
    }

    /// <summary>Stop: devices still being asked are let go; what finished is kept.</summary>
    public async Task Stop()
    {
        if (Done) return;
        await Shared.Run("param($Run) Stop-PSTermPluginRun -Run $Run", ("Run", _run));
        await Poll();
    }

    /// <summary>The rows, how each device went and the topology, once the run is done.</summary>
    public async Task<PluginResults> Results()
    {
        var r = await Shared.Run(@"param($Run)
            $topology = $null; $problem = ''
            try {
                if ($Run.Plugin.Topology -and @($Run.Rows).Count -gt 0) {
                    $t = Get-PSTermTopology -Row @($Run.Rows)
                    if (@($t.Links).Count -gt 0) {
                        $layout = Get-PSTermTopologyLayout -Topology $t
                        $labels = @(foreach ($l in $layout.Links) { Get-PSTermLinkLabelPoint -Link $l | Where-Object { $_.Text } })
                        $topology = [pscustomobject]@{ Layout = $layout; Labels = $labels }
                    }
                }
            }
            catch { $problem = $_.Exception.Message }
            [pscustomobject]@{
                Rows = @($Run.Rows); Hosts = @($Run.Hosts); Topology = $topology; Problem = $problem
                LogPath = [string]$Run.LogPath; LogError = $(if ($Run.PSObject.Properties['LogError']) { [string]$Run.LogError } else { '' })
                Seconds = ($Run.Finished - $Run.Started).TotalSeconds
                ReportPath = [string]$Run.ReportPath; ReportError = [string]$Run.ReportError
            }", ("Run", _run));
        var o = r.FirstOrDefault();
        var rows = Items(Get(o, "Rows"));
        var hosts = Items(Get(o, "Hosts"));
        string prepared = Str(o, "Problem");
        ResultTable table;
        try { table = ResultTable.From(rows); }
        catch (Exception ex) { table = new ResultTable(); prepared = ex.Message; }
        int Count(string status) => hosts.Count(h => Str(h, "Status") == status);
        return new PluginResults
        {
            Table = table,
            Hosts = ResultTable.From(hosts),
            RowCount = rows.Count,
            HostCount = hosts.Count,
            Ok = Count("OK"),
            Failed = Count("Failed"),
            TimedOut = Count("TimedOut"),
            Stopped = Count("Cancelled") + Count("Canceled"),
            Seconds = Number(o, "Seconds"),
            Topology = Picture(Get(o, "Topology")),
            LogPath = Str(o, "LogPath"),
            LogError = Str(o, "LogError"),
            ReportPath = Str(o, "ReportPath"),
            ReportError = Str(o, "ReportError"),
            Prepared = prepared,
        };
    }

    /// <summary>Save the rows as a CSV file (Export-PSTermPluginRows: all of them, not only those in the table).</summary>
    public Task SaveCsv(string path) => Shared.Run("param($Run, $Path) Export-PSTermPluginRows -Row @($Run.Rows) -Path $Path", ("Run", _run), ("Path", path));

    /// <summary>The topology as an SVG document (ConvertTo-PSTermTopologySvg, the same file Windows saves).</summary>
    public async Task<string> TopologySvg()
    {
        var r = await Shared.Run("param($Run) ConvertTo-PSTermTopologySvg -Topology (Get-PSTermTopology -Row @($Run.Rows))", ("Run", _run));
        return Text(r.FirstOrDefault());
    }

    private static TopologyPicture? Picture(object? topology)
    {
        if (topology == null) return null;
        var layout = Get(topology, "Layout");
        var pic = new TopologyPicture { Width = Number(layout, "Width"), Height = Number(layout, "Height") };
        foreach (var n in Items(Get(layout, "Nodes")))
        {
            string sub = string.Join("  ", new[] { Str(n, "Platform"), Str(n, "Ip") }.Where(s => s.Length > 0));
            pic.Nodes.Add(new TopologyPicture.Node(Str(n, "Name"), sub, Bool(n, "Seed"), Number(n, "X"), Number(n, "Y"), Number(n, "W"), Number(n, "H")));
        }
        foreach (var l in Items(Get(layout, "Links")))
            pic.Lines.Add(new TopologyPicture.Line(Number(l, "X1"), Number(l, "Y1"), Number(l, "X2"), Number(l, "Y2")));
        foreach (var l in Items(Get(topology, "Labels")))
            pic.Labels.Add(new TopologyPicture.Label(Str(l, "Text"), Number(l, "X"), Number(l, "Y")));
        return pic;
    }

    private static bool LanguagePrimitivesTrue(object? v) => System.Management.Automation.LanguagePrimitives.IsTrue(v);
}

/// <summary>A device a plugin can be pointed at: a saved connection or a detected serial port.</summary>
public sealed record PluginTarget(string Id, string Folder, string Name, string Address, Profile Profile, string Busy);

public static class PluginRunner
{
    /// <summary>The plugins there are: the built-in ones, then the user's own (Get-PSTermPlugin).</summary>
    public static async Task<List<PluginInfo>> List()
    {
        var r = await Shared.Run("param($Root) @(Get-PSTermPlugin -Root $Root)", ("Root", DataPaths.Root));
        return r.Where(o => o != null).Select(o => new PluginInfo(o!)).ToList();
    }

    /// <summary>Whether a plugin may run without asking: built in, or approved as it is now.</summary>
    public static async Task<bool> Approved(PluginInfo p)
    {
        var r = await Shared.Run("param($Plugin, $Root) Test-PSTermPluginApproved -Plugin $Plugin -Root $Root", ("Plugin", p.Raw), ("Root", DataPaths.Root));
        return System.Management.Automation.LanguagePrimitives.IsTrue(r.FirstOrDefault());
    }

    public static Task Approve(PluginInfo p) => Shared.Run("param($Plugin, $Root) Approve-PSTermPlugin -Plugin $Plugin -Root $Root", ("Plugin", p.Raw), ("Root", DataPaths.Root));

    /// <summary>
    /// Every device a plugin can ask (Get-PSTermPluginTargetEntries): the saved connections by folder and name,
    /// then the detected serial ports that are not a saved connection. A port a tab holds is busy.
    /// </summary>
    public static List<PluginTarget> Targets(ProfileStore store, IEnumerable<string> detectedPorts, IReadOnlyDictionary<string, string> openPorts, int baud)
    {
        var list = new List<PluginTarget>();
        var saved = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var p in store.Profiles.Where(p => p.Type != "Shell").OrderBy(p => p.Folder, StringComparer.CurrentCultureIgnoreCase).ThenBy(p => p.Name, StringComparer.CurrentCultureIgnoreCase))
        {
            string busy = "";
            if (p.Type == "Serial")
            {
                string port = Profile.Str(p.Section("serial"), "portName");
                saved.Add(port);
                if (openPorts.TryGetValue(port, out var tab)) busy = port + " is open in the tab '" + tab + "'";
            }
            list.Add(new PluginTarget(p.Id, p.Folder, p.Name, p.Target, p, busy));
        }
        foreach (var port in detectedPorts)
        {
            if (string.IsNullOrEmpty(port) || saved.Contains(port)) continue;
            var p = Profile.Create(port, "Serial");
            p.Node["id"] = "port:" + port;
            p.Section("serial")["portName"] = port;
            p.Section("serial")["baudRate"] = baud;
            string busy = openPorts.TryGetValue(port, out var tab) ? port + " is open in the tab '" + tab + "'" : "";
            list.Add(new PluginTarget("port:" + port, "Detected serial ports", port, port, p, busy));
        }
        return list;
    }

    /// <summary>Start a plugin on the devices (Start-PSTermPluginRun). Throws with the reason it cannot start.</summary>
    public static async Task<PluginRun> Start(PluginInfo plugin, IReadOnlyList<Profile> targets, ProfileStore store, IDictionary<string, object?> values,
        string login, string enable, int parallel)
    {
        var parameters = new Hashtable(StringComparer.OrdinalIgnoreCase);
        foreach (var kv in values) parameters[kv.Key] = kv.Value;
        var json = targets.Select(t => t.Node.ToJsonString()).ToArray();
        var r = await Shared.Run(@"param($Plugin, $Targets, $StoreJson, $Root, $Parameter, $Credential, $EnableCredential, $ThrottleLimit)
            $store = ConvertFrom-PSTermMacStore -Json $StoreJson
            $chosen = @(foreach ($t in $Targets) { ConvertFrom-PSTermMacProfile -Json $t })
            $run = Start-PSTermPluginRun -Plugin $Plugin -Target $chosen -Store $store -Root $Root -Parameter $Parameter `
                -Credential $Credential -EnableCredential $EnableCredential -ThrottleLimit $ThrottleLimit
            , $run",
            ("Plugin", plugin.Raw), ("Targets", json), ("StoreJson", store.RootRecord.ToJsonString()), ("Root", DataPaths.Root),
            ("Parameter", parameters), ("Credential", login), ("EnableCredential", enable), ("ThrottleLimit", parallel));
        var run = r.FirstOrDefault() ?? throw new InvalidOperationException("The plugin did not start.");
        return new PluginRun(run, plugin, targets.Count);
    }
}
