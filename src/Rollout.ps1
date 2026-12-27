<#
.SYNOPSIS
    Rollouts, the planning half: a configuration template with {{variables}}, a table of values
    (one row per device), and the plan that comes out of them.

.DESCRIPTION
    A rollout changes many devices from one template. It has three steps, and each one has to
    have happened before the next is allowed:

        plan      what exactly would be sent to which device. Pure text work, nothing is touched.
        dry run   connect read-only to every device, read its configuration and say which lines are
                  already there. Nothing is changed. A plan that passed a dry run is stamped with
                  the hash of the plan, so a plan edited afterwards has to be dry-run again.
        apply     canary hosts first, then the rest; every device under a rollback timer, checked by
                  logging in again, every command in the audit log. See RolloutRun.ps1.

    Substitution is plain text replacement (Expand-PSTermSnippet): a cell of a spreadsheet is never
    evaluated as PowerShell, a value with a line break is refused because it would add commands the
    plan did not show, and a variable with no value is an error.

    This file holds only functions that need no session, so the worker threads can have them too.
#>

Set-StrictMode -Version Latest

# Lines that must never be part of a rollout, because a rollback timer cannot protect them or
# because nobody should send them to forty devices from a spreadsheet. They are done by hand.
$script:PSTermRolloutForbidden = @(
    # IOS (and the ASA) accept any unambiguous start of a word, so "rel" reloads and "wr er" erases: the patterns allow the
    # short forms too, in any case, with an optional "do " in front.
    @{ Rx = '^(do\s+)?rel(o(a(d)?)?)?(\s|$)'; Why = 'reloads the device (the rollback timer is itself a reload)' }
    @{ Rx = '^(do\s+)?(wr(i(t(e)?)?)?\s+(er(a(s(e)?)?)?)(\s|$)|era(s(e)?)?(\s|$))'; Why = 'erases the configuration or storage' }
    @{ Rx = '^(do\s+)?(del(e(t(e)?)?)?|form(a(t)?)?|squ(e(e(z(e)?)?)?)?)(\s|$)'; Why = 'deletes or formats files' }
    @{ Rx = '^(do\s+)?co(p(y)?)?\s+\S+\s+st[a-z-]*(\s|$)'; Why = 'overwrites the startup configuration, which is what the rollback returns to' }
    @{ Rx = '^(do\s+)?cry(p(t(o)?)?)?\s+k(e(y)?)?\s+z[a-z]*(\s|$)'; Why = 'deletes the keys of the device' }
    # A rollout sends configuration lines. "end" would leave configuration mode and "do" runs an EXEC command from it, so
    # the lines after them would not be what the dry run looked at.
    @{ Rx = '^end(\s|$)'; Why = 'leaves configuration mode (the rollout does that itself when the lines are done)' }
    @{ Rx = '^do\s'; Why = 'runs an EXEC command from configuration mode' }
)

# Devices with a candidate configuration (Junos, VyOS, EOS sessions): "delete" is an ordinary configuration line there, but
# committing, confirming and rolling back belong to the rollout (the timer is part of its commit), and a command run from
# configuration mode can do what the IOS list above forbids.
$script:PSTermRolloutForbiddenCommit = @(
    @{ Rx = '^(commit|commit-confirm|confirm|rollback|save)(\s|$)'; Why = 'commits, confirms, rolls back or saves, which the rollout does itself under its timer' }
    @{ Rx = '^(run|request|start)(\s|$)'; Why = 'runs an operational command from configuration mode' }
    @{ Rx = '^(reboot|poweroff|halt|shutdown|reload)(\s|$)'; Why = 'restarts or stops the device' }
    @{ Rx = '^load\s+(factory-default|override)(\s|$)'; Why = 'replaces the whole configuration' }
)

function Get-PSTermRolloutRules {
    <#
    .SYNOPSIS
        The lines that must never be part of a rollout for this connection, by the way its driver undoes a change.
    #>
    param($Profile, [string]$Root = '')
    $model = 'reload'
    try {
        $name = Get-PSTermProfilePreset -Profile $Profile -Default 'cisco-ios'
        $model = [string](Get-PSTermDriver -Name $name -Root $Root).RollbackModel
    }
    catch { $model = 'reload' }
    if ($model -eq 'commit') { return $script:PSTermRolloutForbiddenCommit }
    $script:PSTermRolloutForbidden
}

function ConvertFrom-PSTermRolloutTable {
    <#
    .SYNOPSIS
        The table of values as rows: CSV text with a header line. The separator (comma, semicolon or
        tab) is read from the header line, because a spreadsheet saves with whatever its locale uses.
    .OUTPUTS
        Objects with one property per column, in the order of the header.
    #>
    [CmdletBinding()]
    param([AllowNull()][AllowEmptyString()][string]$Text)

    if ([string]::IsNullOrWhiteSpace($Text)) { return @() }
    $lines = @($Text -split "`r`n|`n|`r" | Where-Object { $_.Trim() })
    if ($lines.Count -lt 2) { return @() }

    $delimiter = ','
    $best = 0
    foreach ($d in @(',', ';', "`t")) {
        $n = ([regex]::Matches($lines[0], [regex]::Escape($d))).Count
        if ($n -gt $best) { $best = $n; $delimiter = $d }
    }

    $rows = $null
    try { $rows = @(ConvertFrom-Csv -InputObject ($lines -join "`r`n") -Delimiter $delimiter -ErrorAction Stop) }
    catch { throw "The table could not be read: a column heading appears twice or is empty ($($_.Exception.Message))." }
    if ($rows.Count -eq 0) { return @() }

    # A row with more fields than the heading has (an unquoted comma in a cell) loses its last fields and shifts nothing
    # visible; read again with two spare columns to see it.
    $names = @($rows[0].PSObject.Properties | ForEach-Object { [string]$_.Name })
    $spare = @('zz-extra-1', 'zz-extra-2')
    $wide = @(ConvertFrom-Csv -InputObject (($lines | Select-Object -Skip 1) -join "`r`n") -Delimiter $delimiter -Header ($names + $spare) -ErrorAction Stop)
    $n = 1
    foreach ($w in $wide) {
        $n++
        if ([string]$w.'zz-extra-1' -or [string]$w.'zz-extra-2') { throw "Line $n of the table has more fields than the heading has ($($names.Count)). A cell with a comma in it has to be in quotes." }
    }

    $seen = @{}
    foreach ($prop in $rows[0].PSObject.Properties) {
        $c = [string]$prop.Name
        if ($c -notmatch '^[A-Za-z][A-Za-z0-9_-]*$') { throw "The column heading '$c' is not a usable variable name (letters, digits, - and _, starting with a letter)." }
        if ($seen.ContainsKey($c.ToLowerInvariant())) { throw "The column '$c' appears twice." }
        $seen[$c.ToLowerInvariant()] = $true
    }
    $rows
}

function Get-PSTermRolloutTargetColumn {
    <#
    .SYNOPSIS
        The name of the column that says which device a row is for: Host, Device, Target or Name.
    #>
    [CmdletBinding()]
    param([AllowEmptyCollection()][object[]]$Row)

    if (@($Row).Count -eq 0) { return $null }
    $props = @($Row[0].PSObject.Properties | ForEach-Object { [string]$_.Name })
    foreach ($want in 'Host', 'Device', 'Target', 'Name') {
        $hit = $props | Where-Object { $_ -ieq $want } | Select-Object -First 1
        if ($hit) { return $hit }
    }
    $null
}

function Get-PSTermRolloutAddress {
    <#
    .SYNOPSIS
        Where a connection goes: host:port (or the serial port name). With -Bare only the host or port name, which is what
        {{host}} stands for in a template (not "user@host:2222").
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Profile, [switch]$Bare)
    switch ([string]$Profile.type) {
        'SSH' { if ($Bare) { [string]$Profile.ssh.host } else { '{0}:{1}' -f $Profile.ssh.host, $Profile.ssh.port } }
        'Telnet' { if ($Bare) { [string]$Profile.telnet.host } else { '{0}:{1}' -f $Profile.telnet.host, $Profile.telnet.port } }
        'Serial' { [string]$Profile.serial.portName }
        default { '' }
    }
}

function Find-PSTermRolloutProfile {
    <#
    .SYNOPSIS
        The saved connection a table row names: by connection name first, then by host address.
        Returns $null when none matches and throws when the answer would be a guess.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Key, [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Profile)

    $k = $Key.Trim()
    $byName = @($Profile | Where-Object { [string]::Equals([string]$_.name, $k, [System.StringComparison]::OrdinalIgnoreCase) })
    if ($byName.Count -eq 1) { return $byName[0] }
    if ($byName.Count -gt 1) { throw "More than one connection is called '$k'." }

    $byHost = @($Profile | Where-Object {
        # Inside a switch, $_ is the value being switched on, so the profile is kept in a variable of its own.
        $candidate = $_
        $h = switch ($candidate.type) { 'SSH' { [string]$candidate.ssh.host } 'Telnet' { [string]$candidate.telnet.host } default { '' } }
        $h -and [string]::Equals($h, $k, [System.StringComparison]::OrdinalIgnoreCase)
    })
    if ($byHost.Count -eq 1) { return $byHost[0] }
    if ($byHost.Count -gt 1) { throw "More than one connection has the address '$k'; use the name of the connection." }
    $null
}

function Get-PSTermRolloutPlanHash {
    <#
    .SYNOPSIS
        A fingerprint of what a plan would send where. Anything that changes it (a line, a device,
        the order) makes an earlier dry run void.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Item)

    $sb = New-Object System.Text.StringBuilder
    foreach ($i in $Item) {
        [void]$sb.Append([string]$i.Target).Append("`n").Append([string]$i.ProfileId).Append("`n")
        foreach ($l in @($i.Lines)) { [void]$sb.Append($l).Append("`n") }
        [void]$sb.Append("--`n")
    }
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { ([BitConverter]::ToString($sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($sb.ToString()))) -replace '-', '').ToLowerInvariant() }
    finally { $sha.Dispose() }
}

function Test-PSTermRolloutPlanValid {
    <#
    .SYNOPSIS
        $true when the plan has no problem anywhere (a warning is not a problem).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Plan)

    if (@($Plan.Problems).Count -gt 0) { return $false }
    if (@($Plan.Items).Count -eq 0) { return $false }
    foreach ($i in $Plan.Items) {
        if (@($i.Problems).Count -gt 0) { return $false }
        if (@($i.Lines).Count -eq 0) { return $false }
    }
    $true
}

function New-PSTermRolloutPlan {
    <#
    .SYNOPSIS
        Template + table of values + the saved connections = the plan: for every row the device and the
        exact lines that would be sent to it, with whatever is wrong with the row.
    .PARAMETER Template
        Configuration lines with {{variables}}. Comment lines (starting with !) and blank lines are dropped.
    .PARAMETER Row
        The table (ConvertFrom-PSTermRolloutTable). Every column is a variable; {{name}} and {{host}}
        are filled in from the connection when the table has no such column.
    .OUTPUTS
        Items (Index, Target, ProfileId, Profile, Lines, Problems, Warnings), Problems (plan-wide),
        Hash, DryRunHash ($null until a dry run passed), CanBeApplied.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowEmptyString()][string]$Template,
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Row,
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Profile,
        [string]$Root = ''
    )

    $problems = New-Object System.Collections.Generic.List[string]
    $templateLines = @(ConvertTo-PSTermSnippetLines -Text $Template)
    if ($templateLines.Count -eq 0) { $problems.Add('The template has no configuration lines.') }
    if (@($Row).Count -eq 0) { $problems.Add('The table of values has no rows (it needs a heading line and one line per device).') }

    $variables = @(Get-PSTermSnippetVariables -Text $Template)
    $column = Get-PSTermRolloutTargetColumn -Row $Row
    if (@($Row).Count -gt 0 -and -not $column) { $problems.Add('The table needs a column called Host, Device, Target or Name that says which connection each row is for.') }

    $columns = @()
    if (@($Row).Count -gt 0) { $columns = @($Row[0].PSObject.Properties | ForEach-Object { ([string]$_.Name).ToLowerInvariant() }) }
    foreach ($v in $variables) {
        if ($columns -notcontains $v.ToLowerInvariant() -and $v.ToLowerInvariant() -notin @('name', 'host')) {
            $problems.Add("The template uses {{$v}}, which is not a column of the table.")
        }
    }

    $items = New-Object System.Collections.Generic.List[object]
    $used = @{}
    $index = 0
    if ($column) {
        foreach ($r in $Row) {
            $index++
            $key = [string]$r.$column
            $itemProblems = New-Object System.Collections.Generic.List[string]
            $itemWarnings = New-Object System.Collections.Generic.List[string]
            $prof = $null
            $lines = @()

            if (-not $key.Trim()) { $itemProblems.Add("Row $index has no value in the '$column' column.") }
            else {
                try { $prof = Find-PSTermRolloutProfile -Key $key -Profile $Profile }
                catch { $itemProblems.Add($_.Exception.Message) }
                if (-not $prof -and $itemProblems.Count -eq 0) { $itemProblems.Add("No saved connection is called '$key' or has that address.") }
            }
            if ($prof) {
                if ($prof.type -eq 'Serial') { $itemWarnings.Add('A serial console: it can be open in one place only, so a tab holding the port has to be closed first.') }
                if ($prof.type -eq 'Shell') { $itemProblems.Add('A local shell is not a device.') }
                $look = $null
                try { $look = Get-PSTermDriver -Name (Get-PSTermProfilePreset -Profile $prof -Default 'cisco-ios') -Root $Root } catch { }
                if ($look -and $look.IsLookOnly) { $itemProblems.Add("'$($prof.name)' is set up as $($look.Name), which PSTerm only reads: it cannot send configuration to it. Leave it out of the rollout.") }
                if ($used.ContainsKey([string]$prof.id)) { $itemProblems.Add("The connection '$($prof.name)' is already in row $($used[[string]$prof.id]).") }
                else {
                    $used[[string]$prof.id] = $index
                    # Two connections to the same address and port are one device, however they are named.
                    $where = (Get-PSTermRolloutAddress -Profile $prof)
                    if ($where) {
                        $identity = ([string]$prof.type + '|' + $where.ToLowerInvariant())
                        if ($used.ContainsKey($identity)) { $itemProblems.Add("'$($prof.name)' is the same device as the one in row $($used[$identity]) ($where).") }
                        else { $used[$identity] = $index }
                    }
                }
            }

            if ($itemProblems.Count -eq 0 -and $templateLines.Count -gt 0) {
                $values = @{}
                foreach ($p in $r.PSObject.Properties) { $values[[string]$p.Name] = [string]$p.Value }
                # {{name}} and {{host}} are the connection's name and bare address, unless the table has a column of that name of its
                # own - and the column that only says WHICH connection a row is for (often called Host) is not a value.
                if (-not ($values.Keys | Where-Object { $_ -ieq 'name' -and $_ -ine $column })) { $values['name'] = [string]$prof.name }
                if (-not ($values.Keys | Where-Object { $_ -ieq 'host' -and $_ -ine $column })) { $values['host'] = (Get-PSTermRolloutAddress -Profile $prof -Bare) }
                try { $lines = @(ConvertTo-PSTermSnippetLines -Text (Expand-PSTermSnippet -Text $Template -Value $values)) }
                catch { $itemProblems.Add($_.Exception.Message) }
            }

            foreach ($l in $lines) {
                foreach ($rule in (Get-PSTermRolloutRules -Profile $prof -Root $Root)) {
                    if ($l.Trim() -match $rule.Rx) { $itemProblems.Add("The line '$($l.Trim())' $($rule.Why). Do that by hand, not in a rollout."); break }
                }
            }
            $risky = @()
            if ($lines.Count -gt 0) { $risky = @(Find-PSTermRiskyLine -Text ($lines -join "`n")) }
            foreach ($f in $risky) {
                if (-not ($itemProblems | Where-Object { $_ -like "*'$($f.Text)'*" })) { $itemWarnings.Add("'$($f.Text)' $($f.Reason).") }
            }

            $items.Add([pscustomobject]@{
                Index = $index
                Target = $(if ($prof) { [string]$prof.name } else { $key })
                ProfileId = $(if ($prof) { [string]$prof.id } else { '' })
                Profile = $prof
                Lines = $lines
                Problems = $itemProblems.ToArray()
                Warnings = $itemWarnings.ToArray()
            })
        }
    }

    $plan = [pscustomobject]@{
        Items = $items.ToArray()
        Problems = $problems.ToArray()
        Template = $Template
        Variables = $variables
        Created = Get-Date
        Hash = ''
        DryRunHash = $null
        DryRunAt = $null
        CanBeApplied = $false
    }
    $plan.Hash = Get-PSTermRolloutPlanHash -Item $plan.Items
    $plan.CanBeApplied = (Test-PSTermRolloutPlanValid -Plan $plan)
    $plan
}

function Assert-PSTermRolloutMayApply {
    <#
    .SYNOPSIS
        The gate in front of every write: the plan is valid, and a dry run of exactly this plan passed.
        Throws, with the reason, when it may not go ahead.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Plan)

    if (-not (Test-PSTermRolloutPlanValid -Plan $Plan)) { throw 'The plan has problems; nothing is applied until every row is clean.' }
    if ((Get-PSTermRolloutPlanHash -Item $Plan.Items) -ne $Plan.Hash) { throw 'The plan was changed after it was made. Make the plan again and dry-run it.' }
    if (-not $Plan.DryRunHash) { throw 'Nothing is applied before a dry run: run the dry run first.' }
    if ($Plan.DryRunHash -ne $Plan.Hash) { throw 'The dry run was of an earlier version of this plan. Run the dry run again.' }
}

function Get-PSTermRolloutLineState {
    <#
    .SYNOPSIS
        For each line of a template (already expanded), is it already in the running configuration?
    .DESCRIPTION
        Lines are matched in their context: ' description X' under 'interface Gi0/1' only counts as
        present when it is in that interface's block. A 'no' line counts as present when the thing it
        removes is not there. This is a hint for the dry run, never a reason to skip a line: apply sends
        every line, and a device that already has it simply accepts it.
    .OUTPUTS
        One object per line: Line, State ('present' or 'new'), Context (the block it was read in).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][AllowEmptyString()][string[]]$Running,
        [Parameter(Mandatory)][AllowEmptyCollection()][AllowEmptyString()][string[]]$Line
    )

    $top = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::Ordinal)
    $children = @{}
    $current = ''
    foreach ($raw in $Running) {
        if (-not $raw.Trim() -or $raw.TrimStart().StartsWith('!')) { continue }
        if ($raw[0] -ne ' ' -and $raw[0] -ne "`t") {
            $current = $raw.Trim()
            [void]$top.Add($current)
            if (-not $children.ContainsKey($current)) { $children[$current] = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::Ordinal) }
        }
        elseif ($current) { [void]$children[$current].Add($raw.Trim()) }
    }

    $out = New-Object System.Collections.Generic.List[object]
    $context = ''
    for ($n = 0; $n -lt $Line.Count; $n++) {
        $raw = $Line[$n]
        $t = $raw.Trim()
        if (-not $t) { continue }
        $indented = ($raw[0] -eq ' ' -or $raw[0] -eq "`t")

        if ($t -eq 'exit' -or $t -eq 'end') { $context = ''; continue }

        # A line that is followed by indented lines opens a block, whether or not the device has it yet.
        $opensBlock = (-not $indented -and ($n + 1) -lt $Line.Count -and $Line[$n + 1].Length -gt 0 -and ($Line[$n + 1][0] -eq ' ' -or $Line[$n + 1][0] -eq "`t"))
        if (-not $indented -and ($children.ContainsKey($t) -or $opensBlock)) {
            $context = $t
            $out.Add([pscustomobject]@{ Line = $t; State = $(if ($top.Contains($t)) { 'present' } else { 'new' }); Context = '' })
            continue
        }

        $isNo = ($t -match '^no\s+(?<what>.+)$')
        $what = $(if ($isNo) { $Matches['what'].Trim() } else { $t })
        $inScope = $false
        if ($context -and $children.ContainsKey($context)) { $inScope = ($children[$context].Contains($what) -or $children[$context].Contains($t)) }
        $atTop = ($top.Contains($what) -or $top.Contains($t))
        $exists = $false
        if ($context) { $exists = ($inScope -or (-not $indented -and $atTop)) } else { $exists = $atTop }
        $literal = ($context -and $children.ContainsKey($context) -and $children[$context].Contains($t)) -or (-not $context -and $top.Contains($t))
        # A device that shows "no shutdown" itself has the line; otherwise a "no" line is already satisfied when the thing is not there.
        if ($isNo) { $state = $(if ($literal) { 'present' } elseif ($exists) { 'new' } else { 'present' }) }
        else { $state = $(if ($exists) { 'present' } else { 'new' }) }
        $out.Add([pscustomobject]@{ Line = $t; State = $state; Context = $context })
    }
    $out.ToArray()
}
