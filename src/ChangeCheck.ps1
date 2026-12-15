#requires -Version 5.1
<#
    ChangeCheck.ps1 - what a change did to a device: the output of show commands taken before and after,
    compared without the things that move by themselves (uptimes, ages, counters).

    Where a TextFSM template knows the command, records are compared field by field and the difference is
    named ("status: connected -> notconnect"). Any other output is compared line by line.
#>

# Nothing here may use script variables: plugin worker threads get the functions alone.

function ConvertTo-PSTermStableText {
    <# A line with the parts that move by themselves replaced, so that two looks at an idle device compare equal. #>
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Line)

    $t = $Line.TrimEnd()
    if (-not $t) { return '' }
    $t = $t -replace '(?i)\buptime is .*$', 'uptime is <age>'
    $t = $t -replace '(?i)\b(Last (input|output|clearing of [^,]*))[^,]*', '$1 <age>'
    $t = $t -replace '(?i)\b(Mon|Tue|Wed|Thu|Fri|Sat|Sun)[a-z]* (Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]* +\d{1,2}( +\d{4})?', '<date>'
    $t = $t -replace '\b(\d+y)?(\d+w)\d+d\b|\b\d+d\d+h\b|\b\d+y\d+w\b|\b\d+h\d+m\d*s?\b', '<age>'
    # Not inside a longer run of colon groups: 00:50:56:12:34:56 is an address, not two ages.
    $t = $t -replace '(?<![\w]|[0-9A-Fa-f:]:)\d{1,3}:\d{2}:\d{2}(\.\d+)?(?!\w|:[0-9A-Fa-f])', '<age>'
    $t = $t -replace '(?i)\b\d+ (years?|weeks?|days?|hours?|minutes?|seconds?|milliseconds?|msecs?|secs?|mins?)\b', '<n> $1'
    $t = $t -replace '(?i)\b\d+ (packets?/sec|bits/sec|packets?|bytes|broadcasts|multicasts|input errors|output errors|errors|drops|discards|runts|giants|throttles|CRC|frame|overrun|ignored|collisions|interface resets|output buffer failures|underruns|deferred|babbles|late collision|lost carrier|no carrier|pause input|pause output|watchdog|unknown protocol drops|no buffer)\b', '<n> $1'
    $t = $t -replace '(?i)\b(reliability|txload|rxload) \d+/255', '$1 <n>/255'
    if ($t -match '(?i)CPU utilization|Processor Pool|I/O Pool|Total output drops|Input queue') { $t = $t -replace '\d+', '<n>' }
    $t
}

function Get-PSTermChangeRecords {
    <#
    .SYNOPSIS
        The output as records without the moving columns, or $null when no template reads it.
    #>
    param([string]$Platform, [string]$Command, [string[]]$Line, [string]$Root)

    if (-not $Platform) { return $null }
    try {
        $template = Find-PSTermTextFsmTemplate -Platform $Platform -Command $Command -Root $Root
        if (-not $template) { return $null }
        $records = @(ConvertFrom-PSTermTextFsmSet -TemplatePath @($template) -Text (@($Line) -join "`n") -Lowercase)
    }
    catch { return $null }   # output the template does not expect: compared line by line instead
    if ($records.Count -eq 0) { return $null }

    # Columns whose values change while nothing is happening.
    $volatile = '^(age(_.*)?|.*_age|.*up_?time.*|up_?down|time|timer|duration|dead_?time|hold_?time.*|expires?(_.*)?|ttl|last_.*|.*_last_.*|.*_rate|.*_pps|.*_bps|.*packets.*|.*bytes.*|.*counter.*|messages?_(received|sent)|msg_?(rcvd|sent)|table_version|tblver|(in|out)put_(queue|errors|packets|drops)|.*queue.*|inq|outq|crc|runts|giants|abort|collisions|reliability|tx_?load|rx_?load)$'
    $result = foreach ($record in $records) {
        $row = [ordered]@{}
        foreach ($p in $record.PSObject.Properties) {
            if ($p.Name -match $volatile) { continue }
            $value = $p.Value
            if ($value -is [array]) { $value = (@($value) | ForEach-Object { if ($_ -is [string]) { $_ } else { (@($_.PSObject.Properties) | ForEach-Object { $_.Value }) -join ' ' } }) -join ', ' }
            $row[$p.Name] = ([string]$value).Trim()
        }
        $row
    }
    , @($result)
}

function Get-PSTermChangeKey {
    <# What a record is about: the port, the neighbor, the network. Used to say "changed" rather than "gone" and "new". #>
    param([Parameter(Mandatory)]$Record)

    foreach ($group in @(
            @('interface'), @('port'), @('local_interface'), @('intf'), @('bgp_neighbor'), @('neighbor_id'), @('neighbor'), @('neighbor_name'),
            @('vrf', 'network', 'prefix_length'), @('destination_address', 'vlan_id'), @('destination_address', 'vlan'), @('mac_address'), @('ip_address'), @('address'), @('vlan_id'), @('vlan'), @('group'))) {
        $first = $group[$(if ($group[0] -eq 'vrf') { 1 } else { 0 })]
        if (-not $Record.Contains($first) -or -not $Record[$first]) { continue }
        $parts = @($group | Where-Object { $Record.Contains($_) -and $Record[$_] } | ForEach-Object { $Record[$_] })
        if ($group[0] -eq 'vrf') {
            $key = $Record['network'] + $(if ($Record['prefix_length']) { '/' + $Record['prefix_length'] } else { '' })
            if ($Record.Contains('vrf') -and $Record['vrf']) { $key = "$($Record['vrf']) $key" }
            return $key
        }
        return ($parts -join ' ')
    }
    [string](@($Record.Values)[0])
}

function Compare-PSTermChangeRecords {
    param([AllowEmptyCollection()][object[]]$Before = @(), [AllowEmptyCollection()][object[]]$After = @())

    $text = { param($r) (@($r.Values) -join [string][char]31) }
    $describe = { param($r) (@($r.Keys | Where-Object { $r[$_] } | ForEach-Object { "$_ $($r[$_])" }) -join ', ') }

    # Records present on both sides are not differences, however the device ordered them.
    $have = @{}
    foreach ($r in $After) { $k = & $text $r; $have[$k] = 1 + [int]$have[$k] }
    $gone = New-Object System.Collections.Generic.List[object]
    foreach ($r in $Before) {
        $k = & $text $r
        if ([int]$have[$k] -gt 0) { $have[$k]-- } else { $gone.Add($r) }
    }
    $new = New-Object System.Collections.Generic.List[object]
    foreach ($r in $After) {
        $k = & $text $r
        if ([int]$have[$k] -gt 0) { $have[$k]--; $new.Add($r) }
    }

    $byKey = @{}
    foreach ($r in $new) {
        $k = Get-PSTermChangeKey -Record $r
        if (-not $byKey.ContainsKey($k)) { $byKey[$k] = New-Object System.Collections.Generic.Queue[object] }
        $byKey[$k].Enqueue($r)
    }
    $paired = New-Object System.Collections.Generic.HashSet[object]
    foreach ($r in $gone) {
        $k = Get-PSTermChangeKey -Record $r
        if ($byKey.ContainsKey($k) -and $byKey[$k].Count -gt 0) {
            $other = $byKey[$k].Dequeue()
            [void]$paired.Add($other)
            $fields = @(@($r.Keys) + @($other.Keys) | Select-Object -Unique | Where-Object { [string]$r[$_] -cne [string]$other[$_] })
            [pscustomobject]@{ Change = 'changed'; Item = $k; Detail = (@($fields | ForEach-Object { "${_}: $($r[$_]) -> $($other[$_])" }) -join '; ') }
        }
        else { [pscustomobject]@{ Change = 'gone'; Item = $k; Detail = (& $describe $r) } }
    }
    foreach ($r in $new) {
        if (-not $paired.Contains($r)) { [pscustomobject]@{ Change = 'new'; Item = (Get-PSTermChangeKey -Record $r); Detail = (& $describe $r) } }
    }
}

function Compare-PSTermChangeLines {
    param([AllowEmptyCollection()][AllowEmptyString()][string[]]$Before = @(), [AllowEmptyCollection()][AllowEmptyString()][string[]]$After = @())

    # Lines are counted, not matched by position: a table the device lists in another order is not a difference.
    $have = New-Object 'System.Collections.Generic.Dictionary[string,int]' ([System.StringComparer]::Ordinal)
    foreach ($line in $After) { $k = ConvertTo-PSTermStableText -Line $line; if ($k) { if ($have.ContainsKey($k)) { $have[$k]++ } else { $have[$k] = 1 } } }
    foreach ($line in $Before) {
        $k = ConvertTo-PSTermStableText -Line $line
        if (-not $k) { continue }
        if ($have.ContainsKey($k) -and $have[$k] -gt 0) { $have[$k]-- }
        else { [pscustomobject]@{ Change = 'gone'; Item = ''; Detail = $line.Trim() } }
    }
    foreach ($line in $After) {
        $k = ConvertTo-PSTermStableText -Line $line
        if ($k -and $have.ContainsKey($k) -and $have[$k] -gt 0) { $have[$k]--; [pscustomobject]@{ Change = 'new'; Item = ''; Detail = $line.Trim() } }
    }
}

function Compare-PSTermChangeOutput {
    <#
    .SYNOPSIS
        The differences between two outputs of one command.
    .OUTPUTS
        Change (changed, gone, new), Item (the port, neighbor or network, when known), Detail.
    #>
    param(
        [string]$Platform, [Parameter(Mandatory)][string]$Command,
        [AllowEmptyCollection()][AllowEmptyString()][string[]]$Before = @(),
        [AllowEmptyCollection()][AllowEmptyString()][string[]]$After = @(),
        [string]$Root = ''
    )
    # Both sides have to be read the same way, or everything would look different.
    $a = Get-PSTermChangeRecords -Platform $Platform -Command $Command -Line $Before -Root $Root
    $b = Get-PSTermChangeRecords -Platform $Platform -Command $Command -Line $After -Root $Root
    if ($null -ne $a -and $null -ne $b) { Compare-PSTermChangeRecords -Before $a -After $b }
    else { Compare-PSTermChangeLines -Before $Before -After $After }
}

function Save-PSTermChangeSnapshot {
    <# One readable text file: each command's output under a line naming the command. #>
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][System.Collections.IDictionary]$Output)

    $marker = '##### PSTerm command: '
    $lines = New-Object System.Collections.Generic.List[string]
    foreach ($command in $Output.Keys) {
        $lines.Add($marker + $command)
        foreach ($line in @($Output[$command])) { $lines.Add([string]$line) }
    }
    [System.IO.File]::WriteAllLines($Path, $lines.ToArray(), (New-Object System.Text.UTF8Encoding($false)))
}

function Read-PSTermChangeSnapshot {
    param([Parameter(Mandatory)][string]$Path)

    $marker = '##### PSTerm command: '
    $output = [ordered]@{}
    $command = $null; $lines = $null
    foreach ($line in [System.IO.File]::ReadAllLines($Path, [System.Text.Encoding]::UTF8)) {
        if ($line.StartsWith($marker, [System.StringComparison]::Ordinal)) {
            if ($command) { $output[$command] = $lines.ToArray() }
            $command = $line.Substring($marker.Length)
            $lines = New-Object System.Collections.Generic.List[string]
        }
        elseif ($command) { $lines.Add($line) }
    }
    if ($command) { $output[$command] = $lines.ToArray() }
    $output
}

function Get-PSTermChangeCommands {
    <# What is looked at when no commands were given. #>
    param([string]$Driver)
    switch ($Driver) {
        'cisco-ios' { 'show ip interface brief', 'show interfaces status', 'show vlan brief', 'show etherchannel summary', 'show cdp neighbors', 'show ip ospf neighbor', 'show ip bgp summary', 'show ip route' }
        'cisco-nxos' { 'show ip interface brief', 'show interface status', 'show vlan brief', 'show port-channel summary', 'show cdp neighbors', 'show ip ospf neighbors', 'show ip bgp summary', 'show ip route' }
        'arista-eos' { 'show ip interface brief', 'show interfaces status', 'show vlan brief', 'show port-channel summary', 'show lldp neighbors', 'show ip ospf neighbor', 'show ip bgp summary', 'show ip route' }
        'cisco-asa' { 'show interface ip brief', 'show route', 'show crypto ikev2 sa', 'show failover' }
        'juniper-junos' { 'show interfaces terse', 'show lldp neighbors', 'show ospf neighbor', 'show bgp summary', 'show route' }
        'vyos' { 'show interfaces', 'show ip ospf neighbor', 'show ip bgp summary', 'show ip route' }
    }
}
