<#
.PARAMETER RulesFile
    A JSON file of rules. Leave empty to use the rules that ship with this plugin.
.PARAMETER OnlyFailures
    List only the rules a device fails (and any that are written wrongly).
#>
param(
    [Parameter(Mandatory)]$Session,
    [string]$RulesFile = '',
    [switch]$OnlyFailures
)

$device = Get-PSTermSessionHostname -Session $Session
if (-not $RulesFile) { $RulesFile = Join-Path $PSTermPluginFolder 'rules.json' }
$rules = @(Get-PSTermComplianceRules -Path $RulesFile)
$config = @(Get-PSTermRunningConfig -Session $Session)

foreach ($r in (Test-PSTermCompliance -Config $config -Rule $rules)) {
    if ($OnlyFailures -and $r.Result -in 'Pass', 'NotApplicable') { continue }
    [pscustomobject][ordered]@{
        Device = $device; Rule = $r.Rule; Check = $r.Title; Severity = $r.Severity; Result = $r.Result; Detail = $r.Detail
    }
}
