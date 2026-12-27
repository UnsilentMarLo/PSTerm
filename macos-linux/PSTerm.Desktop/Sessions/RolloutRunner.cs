// PSTerm for macOS and Linux - RolloutRunner.cs
// Rollouts (src/Rollout.ps1, src/RolloutRun.ps1) seen from the Mac app: a template and a table of values
// make a plan; a dry run reads every device; only then may the plan be applied, canary devices first, each
// under a rollback timer, every command in the audit log. All of it is PSTerm's own PowerShell - the gate
// in front of every write included - this only carries the values across.

using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading.Tasks;
using PSTerm.Desktop.Profiles;
using static PSTerm.Desktop.Sessions.PowerShellHost;

namespace PSTerm.Desktop.Sessions;

/// <summary>A device of a plan: the lines it would get and what is wrong with it.</summary>
public sealed record RolloutItem(string Target, int Lines, string[] Problems, string[] Warnings);

/// <summary>The plan (New-PSTermRolloutPlan): for every row of the table the device and its exact lines.</summary>
public sealed class RolloutPlan
{
    internal object Raw { get; }
    public ResultTable PlanTable { get; }
    public ResultTable LinesTable { get; }
    public List<RolloutItem> Items { get; }
    /// <summary>What is wrong with the plan as a whole (no template, no device column, ...).</summary>
    public string[] Problems { get; }

    internal RolloutPlan(object raw, ResultTable planTable, ResultTable linesTable)
    {
        Raw = raw;
        PlanTable = planTable;
        LinesTable = linesTable;
        Items = PowerShellHost.Items(Get(raw, "Items")).Select(i => new RolloutItem(Str(i, "Target"), PowerShellHost.Items(Get(i, "Lines")).Count,
            PowerShellHost.Items(Get(i, "Problems")).Select(Text).ToArray(), PowerShellHost.Items(Get(i, "Warnings")).Select(Text).ToArray())).ToList();
        Problems = PowerShellHost.Items(Get(raw, "Problems")).Select(Text).ToArray();
    }

    public bool CanBeApplied => Bool(Raw, "CanBeApplied");
    public int TotalLines => Items.Sum(i => i.Lines);
    public int Bad => Items.Count(i => i.Problems.Length > 0) + Problems.Length;
    public int Warned => Items.Count(i => i.Warnings.Length > 0);

    /// <summary>A dry run of exactly this plan passed: the one thing that unlocks Apply.</summary>
    public bool DryRunPassed
    {
        get
        {
            string dry = Str(Raw, "DryRunHash");
            return dry.Length > 0 && dry == Str(Raw, "Hash");
        }
    }

    /// <summary>The line above the table once the plan is made, as the Windows window writes it.</summary>
    public string Summary => CanBeApplied
        ? "Plan: " + TotalLines + (TotalLines == 1 ? " line for " : " lines for ") + Items.Count + (Items.Count == 1 ? " device" : " devices") + (Warned > 0 ? ", " + Warned + " with a warning" : "") + ". Next: Dry run."
        : "The plan has " + (Bad == 1 ? "1 problem" : Bad + " problems") + " (see the Plan view). Nothing can be run until " + (Bad == 1 ? "it is" : "they are") + " fixed.";
}

/// <summary>What the rollout settings are, as the window's Options set them.</summary>
public sealed record RolloutOptions(string Login, string Enable, int Parallel, int Canary, int RollbackMinutes, bool Safe, bool VerifyAgain, bool Save);

public sealed class RolloutResults
{
    public ResultTable Rows { get; init; } = new();
    public ResultTable Hosts { get; init; } = new();
    public bool DryRun { get; init; }
    public int Ok { get; init; }
    public int Total { get; init; }
    public double Seconds { get; init; }
    public bool Cancelled { get; init; }
    public string Halted { get; init; } = "";
    public string AuditError { get; init; } = "";
    public List<string> LogPaths { get; init; } = new();

    /// <summary>The line above the table and how loud it is: Info, Success, Warning or Danger.</summary>
    public (string Text, string Level) Summary
    {
        get
        {
            string secs = Seconds.ToString("0.#", CultureInfo.CurrentCulture);
            string text, level;
            if (DryRun)
            {
                if (Ok == Total && !Cancelled) { text = "Dry run passed: " + Ok + " of " + Total + " devices read in " + secs + " s. Apply is now possible."; level = "Success"; }
                else { text = "Dry run: " + Ok + " of " + Total + " devices read. Apply stays locked until a dry run reads every device."; level = "Warning"; }
            }
            else
            {
                text = "Apply: " + Ok + " of " + Total + " devices done in " + secs + " s";
                if (Halted.Length > 0) { text += ". HALTED: " + Halted; level = "Danger"; }
                else if (Ok != Total) { text += " - see the Devices view"; level = "Warning"; }
                else level = "Success";
            }
            if (AuditError.Length > 0) { text += ". The audit log could not be written: " + AuditError; level = "Danger"; }
            return (text, level);
        }
    }
}

/// <summary>A dry run or an apply (Start-PSTermRollout). Poll it until <see cref="Done"/>.</summary>
public sealed class RolloutRun
{
    private readonly object _rollout;
    public RolloutPlan Plan { get; }
    public bool DryRun { get; }
    public bool Done { get; private set; }
    public int Finished { get; private set; }
    public int InStage { get; private set; }
    public string Stage { get; private set; } = "";

    internal RolloutRun(object rollout, RolloutPlan plan, bool dryRun) { _rollout = rollout; Plan = plan; DryRun = dryRun; }

    /// <summary>The line shown while it runs.</summary>
    public string Progress => (DryRun ? "Reading" : "Changing") + " devices" + (Stage.Length > 0 ? " (" + Stage + ")" : "") + "... " + Finished + " of " + InStage + " done";

    /// <summary>Carry the rollout on (Update-PSTermRollout): collect what finished, start the next stage.</summary>
    public async Task Poll()
    {
        if (Done) return;
        var r = await Shared.Run(@"param($Rollout)
            [void](Update-PSTermRollout -Rollout $Rollout)
            $run = $Rollout.Run
            [pscustomobject]@{
                Done = [bool]$Rollout.Done
                Finished = @($run.Jobs | Where-Object { $_.Done }).Count
                Total = @($run.Jobs).Count
                Stage = [string]$Rollout.Stages[$Rollout.StageIndex].Name
            }", ("Rollout", _rollout));
        var o = r.FirstOrDefault();
        Done = Bool(o, "Done");
        Finished = (int)Number(o, "Finished");
        InStage = (int)Number(o, "Total");
        Stage = Str(o, "Stage");
    }

    /// <summary>Stop: devices not yet started are left alone; one half-way is let go and its rollback timer brings it back.</summary>
    public async Task Stop()
    {
        if (Done) return;
        await Shared.Run("param($Rollout) Stop-PSTermRollout -Rollout $Rollout", ("Rollout", _rollout));
        await Poll();
    }

    public async Task<RolloutResults> Results()
    {
        var r = await Shared.Run(@"param($Rollout)
            [pscustomobject]@{
                Rows = @($Rollout.Rows); Hosts = @($Rollout.Hosts)
                Ok = @($Rollout.Hosts | Where-Object { $_.Status -eq 'OK' }).Count; Total = @($Rollout.Hosts).Count
                Seconds = $(if ($Rollout.Finished) { ($Rollout.Finished - $Rollout.Started).TotalSeconds } else { 0 })
                Cancelled = [bool]$Rollout.Cancelled; Halted = [string]$Rollout.Halted; AuditError = [string]$Rollout.AuditError
                LogPaths = @($Rollout.LogPaths)
            }", ("Rollout", _rollout));
        var o = r.FirstOrDefault();
        return new RolloutResults
        {
            Rows = ResultTable.From(Items(Get(o, "Rows"))),
            Hosts = ResultTable.From(Items(Get(o, "Hosts"))),
            DryRun = DryRun,
            Ok = (int)Number(o, "Ok"),
            Total = (int)Number(o, "Total"),
            Seconds = Number(o, "Seconds"),
            Cancelled = Bool(o, "Cancelled"),
            Halted = Str(o, "Halted"),
            AuditError = Str(o, "AuditError"),
            LogPaths = Items(Get(o, "LogPaths")).Select(Text).Where(p => p.Length > 0).ToList(),
        };
    }
}

public static class RolloutRunner
{
    /// <summary>Where every rollout on this computer is recorded (Get-PSTermRolloutAuditPath).</summary>
    public static string AuditPath => Path.Combine(DataPaths.Root, "Logs", "audit.log");

    /// <summary>Template + table of values + the saved connections = the plan. Nothing is touched.</summary>
    public static async Task<RolloutPlan> MakePlan(string template, string values, ProfileStore store)
    {
        var r = await Shared.Run(@"param($Template, $Values, $StoreJson, $Root)
            $store = ConvertFrom-PSTermMacStore -Json $StoreJson
            $rows = @(ConvertFrom-PSTermRolloutTable -Text $Values)
            $profiles = @($store.profiles | Where-Object { $_.type -ne 'Shell' })
            $plan = New-PSTermRolloutPlan -Template $Template -Row $rows -Profile $profiles -Root $Root
            $planRows = @($plan.Items | ForEach-Object {
                [pscustomobject][ordered]@{ Row = $_.Index; Target = $_.Target; Lines = @($_.Lines).Count; Problems = (@($_.Problems) -join ' '); Warnings = (@($_.Warnings) -join ' ') }
            })
            foreach ($p in @($plan.Problems)) { $planRows = @([pscustomobject][ordered]@{ Row = 0; Target = '(the plan)'; Lines = 0; Problems = $p; Warnings = '' }) + $planRows }
            $lineRows = New-Object System.Collections.Generic.List[object]
            foreach ($i in $plan.Items) { foreach ($l in @($i.Lines)) { $lineRows.Add([pscustomobject][ordered]@{ Target = $i.Target; Line = $l }) } }
            [pscustomobject]@{ Plan = $plan; PlanRows = $planRows; LineRows = $lineRows.ToArray() }",
            ("Template", template), ("Values", values), ("StoreJson", store.RootRecord.ToJsonString()), ("Root", DataPaths.Root));
        var o = r.FirstOrDefault() ?? throw new InvalidOperationException("No plan was made.");
        return new RolloutPlan(Get(o, "Plan")!, ResultTable.From(Items(Get(o, "PlanRows"))), ResultTable.From(Items(Get(o, "LineRows"))));
    }

    /// <summary>Start a dry run or an apply. The shared code refuses an apply without a current dry run.</summary>
    public static async Task<RolloutRun> Start(RolloutPlan plan, bool dryRun, ProfileStore store, RolloutOptions o)
    {
        var r = await Shared.Run(@"param($Plan, $Mode, $StoreJson, $Root, $Credential, $EnableCredential, $ThrottleLimit, $Canary, $Minutes, $Safe, $Verify, $Save)
            $splat = @{
                Plan = $Plan; Mode = $Mode; Store = (ConvertFrom-PSTermMacStore -Json $StoreJson); Root = $Root; ThrottleLimit = $ThrottleLimit
                Credential = $Credential; EnableCredential = $EnableCredential
            }
            if ($Mode -eq 'Apply') {
                $splat.CanaryCount = $Canary; $splat.RollbackMinutes = $Minutes; $splat.Safe = [bool]$Safe
                $splat.VerifyAgain = [bool]$Verify; $splat.Save = [bool]$Save; $splat.Confirmed = $true
            }
            , (Start-PSTermRollout @splat)",
            ("Plan", plan.Raw), ("Mode", dryRun ? "DryRun" : "Apply"), ("StoreJson", store.RootRecord.ToJsonString()), ("Root", DataPaths.Root),
            ("Credential", o.Login), ("EnableCredential", o.Enable), ("ThrottleLimit", o.Parallel), ("Canary", o.Canary),
            ("Minutes", o.RollbackMinutes), ("Safe", o.Safe), ("Verify", o.VerifyAgain), ("Save", o.Save));
        var rollout = r.FirstOrDefault() ?? throw new InvalidOperationException("The rollout did not start.");
        return new RolloutRun(rollout, plan, dryRun);
    }

    /// <summary>The question asked before an apply: what will happen, to how many devices, how it can be undone.</summary>
    public static string ApplyQuestion(RolloutPlan plan, RolloutOptions o)
    {
        var sb = new StringBuilder();
        sb.Append("This changes real devices.\n\n").Append(plan.TotalLines).Append(plan.TotalLines == 1 ? " line to " : " lines to ").Append(plan.Items.Count).Append(plan.Items.Count == 1 ? " device.\n" : " devices.\n");
        if (o.Canary > 0 && o.Canary < plan.Items.Count)
            sb.Append("Canary first: ").Append(string.Join(", ", plan.Items.Take(o.Canary).Select(i => i.Target))).Append(". The others only follow if every canary device comes out clean.\n");
        else sb.Append("No canary: every device is changed at once.\n");
        if (o.Safe)
            sb.Append("Each device gets a rollback timer of ").Append(o.RollbackMinutes).Append(" minutes")
              .Append(o.VerifyAgain ? ", canceled only after a second login works.\n" : ", canceled without checking the way in (the second-login check is off).\n");
        else sb.Append("THE ROLLBACK TIMER IS OFF: a change that cuts you off stays.\n");
        sb.Append(o.Save ? "The configuration is saved afterward.\n" : "The configuration is not saved; a reload undoes the change.\n");
        var warned = plan.Items.Where(i => i.Warnings.Length > 0).Select(i => "  " + i.Target + ": " + string.Join(" ", i.Warnings)).ToList();
        if (warned.Count > 0) sb.Append("\nWarnings:\n").Append(string.Join("\n", warned)).Append('\n');
        sb.Append("\nEvery command is written to the audit log. Apply now?");
        return sb.ToString();
    }
}
