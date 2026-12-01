# Dot-sourced by Run-DeviceTests.ps1 (it uses that script's Test-Case and asserts): the TextFSM interpreter and the
# bundled ntc-templates. The fixtures in tests\Fixtures\ntc are real device output with the records that the reference
# implementation (Python TextFSM, as ntc-templates tests it) produces for it.
Write-Host "`nTextFSM (the interpreter and the bundled ntc-templates)" -ForegroundColor Yellow

. (Join-Path $root 'src\TextFsm.ps1')

function Get-TextFsmNorm {
    param($v)
    if ($null -eq $v) { return '' }
    if ($v -is [array]) { return '[' + (($v | ForEach-Object { Get-TextFsmNorm $_ }) -join '|') + ']' }
    if ($v -is [System.Collections.IDictionary] -or $v -is [System.Management.Automation.PSCustomObject]) {
        $props = @($v.PSObject.Properties | Sort-Object { $_.Name.ToLowerInvariant() } | ForEach-Object { $_.Name.ToLowerInvariant() + '=' + (Get-TextFsmNorm $_.Value) })
        return '{' + ($props -join ',') + '}'
    }
    [string]$v
}
function Get-TextFsmRows { param($Template, $Text) @(ConvertFrom-PSTermTextFsm -TemplateText $Template -Text $Text -Lowercase) }

Test-Case 'textfsm: Filldown, Required and Record' {
    $t = @('Value Filldown HOST (\S+)', 'Value Required PORT (\S+)', 'Value STATE (up|down)', '', 'Start', '  ^host ${HOST}', '  ^${PORT}\s+${STATE} -> Record') -join "`n"
    $rows = @(Get-TextFsmRows $t "host sw1`nGi1 up`nGi2 down`nnoise`nhost sw2`nGi1 up`n")
    Assert-Equal 3 $rows.Count
    Assert-Equal 'sw1' $rows[0].host; Assert-Equal 'sw1' $rows[1].host; Assert-Equal 'sw2' $rows[2].host
    Assert-Equal 'down' $rows[1].state
}
Test-Case 'textfsm: List values, Continue and an implicit record at the end of the text' {
    $t = @('Value NAME (\S+)', 'Value List MEMBER (\d+)', '', 'Start', '  ^vlan ${NAME}', '  ^ports:\s+${MEMBER}\s+\d+ -> Continue', '  ^ports:\s+\d+\s+${MEMBER}') -join "`n"
    $rows = @(Get-TextFsmRows $t "vlan red`nports: 1 2`n")
    Assert-Equal 1 $rows.Count
    Assert-Equal 'red' $rows[0].name
    Assert-Equal '1|2' (@($rows[0].member) -join '|')
}
Test-Case 'textfsm: Clearall, an EOF state without rules (no record at the end) and End' {
    $t = @('Value A (\d+)', '', 'Start', '  ^a ${A}', '  ^rec -> Record', '  ^clear -> Clearall', '  ^stop -> End', '', 'EOF', '') -join "`n"
    $rows = @(Get-TextFsmRows $t "a 1`nrec`na 2`nclear`nrec`na 3`n")
    Assert-Equal 1 $rows.Count
    Assert-Equal '1' $rows[0].a
    $t = @('Value A (\d+)', '', 'Start', '  ^a ${A}', '  ^stop -> End') -join "`n"
    $rows = @(Get-TextFsmRows $t "a 4`nstop`na 5`n")
    Assert-Equal 0 $rows.Count 'End must not record what is left'
}
Test-Case 'textfsm: Error stops with the line, an unknown value in a rule is refused at once' {
    $t = @('Value A (\d+)', '', 'Start', '  ^a ${A} -> Record', '  ^. -> Error') -join "`n"
    $failed = $false
    try { [void](Get-TextFsmRows $t "a 1`nnonsense`n") } catch { $failed = ($_.Exception.Message -match 'nonsense') }
    Assert-True $failed 'the Error rule did not stop the run with the line'
    $failed = $false
    $t = @('Value A (\d+)', '', 'Start', '  ^a ${B} -> Record') -join "`n"
    try { [void](Get-TextFsmRows $t 'a 1') } catch { $failed = ($_.Exception.Message -match "unknown Value 'B'") }
    Assert-True $failed 'an unknown value was accepted'
}
Test-Case 'textfsm: Python spellings are read the way Python reads them ((?P<name>), {,n}, $$)' {
    $t = @('Value X (\d+)', '', 'Start', '  ^(?P<word>\w+)\s{,4}${X}$$ -> Record') -join "`n"
    $rows = @(Get-TextFsmRows $t "abc  12`n")
    Assert-Equal '12' $rows[0].x
}
Test-Case 'textfsm: a rule that backtracks for ever counts as no match instead of hanging the run' {
    $t = @('Value X (\S+)', '', 'Start', '  ^(a*)*b$$', '  ^${X} -> Record') -join "`n"
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $rows = @(Get-TextFsmRows $t ((('a' * 40) + 'c') + "`nok`n"))
    Assert-True ($sw.Elapsed.TotalSeconds -lt 20) "took $($sw.Elapsed.TotalSeconds) s"
    Assert-True ($rows.Count -ge 1) 'the next rule was not tried'
}


$ntcDir = Join-Path $root 'tests\Fixtures\ntc'
foreach ($raw in (Get-ChildItem -LiteralPath $ntcDir -Filter '*.raw' | Sort-Object Name)) {
    $fx = [System.IO.Path]::GetFileNameWithoutExtension($raw.Name)
    Test-Case "textfsm: $fx gives the records that Python TextFSM gives" {
        $template = Join-Path $root "src\Templates\ntc\$fx.textfsm"
        Assert-True (Test-Path -LiteralPath $template) 'the template is missing from src\Templates\ntc'
        $text = [System.IO.File]::ReadAllText($raw.FullName, [System.Text.Encoding]::UTF8)
        $got = @(ConvertFrom-PSTermTextFsm -TemplatePath $template -Text $text -Lowercase)
        # Windows PowerShell 5.1 hands a JSON array on as one object, so it is not piped straight on.
        $parsed = ConvertFrom-Json -InputObject ([System.IO.File]::ReadAllText((Join-Path $ntcDir "$fx.json"), [System.Text.Encoding]::UTF8))
        $want = @($parsed | Where-Object { $null -ne $_ })
        Assert-Equal $want.Count $got.Count 'record count'
        for ($i = 0; $i -lt $want.Count; $i++) {
            $w = $want[$i]; $g = $got[$i]
            $keys = @($w.PSObject.Properties.Name) + @($g.PSObject.Properties.Name) | Select-Object -Unique
            foreach ($k in $keys) {
                $wv = $(if ($w.PSObject.Properties[$k]) { Get-TextFsmNorm $w.$k } else { '' })
                $gv = $(if ($g.PSObject.Properties[$k]) { Get-TextFsmNorm $g.$k } else { '' })
                Assert-True ($wv -eq $gv) "record $i, $k : got '$gv' but expected '$wv'"
            }
        }
    }
}

Test-Case 'textfsm: the index finds the template for a command, also when it is shortened' {
    $f = Find-PSTermTextFsmTemplate -Platform 'cisco_ios' -Command 'show version'
    Assert-True ($f -and (Split-Path -Leaf @($f)[0]) -eq 'cisco_ios_show_version.textfsm') "show version: $f"
    $f = Find-PSTermTextFsmTemplate -Platform 'cisco_ios' -Command 'sh ver'
    Assert-True ($f -and (Split-Path -Leaf @($f)[0]) -eq 'cisco_ios_show_version.textfsm') "sh ver: $f"
    $f = Find-PSTermTextFsmTemplate -Platform 'cisco_ios' -Command 'show ip int br'
    Assert-True ($f -and (Split-Path -Leaf @($f)[0]) -eq 'cisco_ios_show_ip_interface_brief.textfsm') "show ip int br: $f"
    $f = Find-PSTermTextFsmTemplate -Platform 'juniper_junos' -Command 'show version'
    Assert-True ($f -and (Split-Path -Leaf @($f)[0]) -like 'juniper_junos_show_version*') "junos: $f"
    Assert-True (-not (Find-PSTermTextFsmTemplate -Platform 'cisco_ios' -Command 'show something nobody wrote a template for')) 'a template was invented'
}
Test-Case 'textfsm: every template of the collection can be read' {
    $folder = Get-PSTermTextFsmFolder
    $files = @(Get-ChildItem -LiteralPath $folder -Filter '*.textfsm')
    Assert-True ($files.Count -gt 900) "only $($files.Count) templates"
    $bad = @()
    foreach ($file in $files) {
        try { [void](ConvertTo-PSTermTextFsmTemplate -Text ([System.IO.File]::ReadAllText($file.FullName))) } catch { $bad += "$($file.Name): $($_.Exception.Message)" }
    }
    Assert-True ($bad.Count -eq 0) ("$($bad.Count) templates cannot be read, first: " + ($bad | Select-Object -First 2) -join '; ')
    # and every line of the index names a template that is there
    $missing = @(Get-PSTermTextFsmIndex -Folder $folder | Where-Object { @($_.Templates | Where-Object { -not (Test-Path -LiteralPath (Join-Path $folder $_)) }).Count -gt 0 })
    Assert-True ($missing.Count -eq 0) "index entries without a template: $(@($missing | ForEach-Object { $_.Templates -join '+' }) -join ', ')"
}
Test-Case 'textfsm: the drivers say which platform of the collection they are' {
    foreach ($pair in @(@('cisco-ios', 'cisco_ios'), @('cisco-asa', 'cisco_asa'), @('cisco-nxos', 'cisco_nxos'), @('juniper-junos', 'juniper_junos'), @('arista-eos', 'arista_eos'))) {
        Assert-Equal $pair[1] (Get-PSTermDriver -Name $pair[0]).Platform "driver $($pair[0])"
    }
}
Test-Case 'textfsm: Invoke-PSTermCommand -Parse gives the rows of a command, and none for a command without a template' {
    $t = New-Device -Open
    try {
        $t.Device.Canned['show ip interface brief'] = ([System.IO.File]::ReadAllText((Join-Path $ntcDir 'cisco_ios_show_ip_interface_brief.raw')) -replace "`r`n", "`n").TrimEnd()
        $t.Device.Canned['show uptime'] = 'up 3 days'
        $r = Invoke-PSTermCommand -Session $t.Session -Command 'show ip interface brief' -Parse
        Assert-True ($r.Succeeded -and $r.Template -eq 'cisco_ios_show_ip_interface_brief.textfsm') "template: '$($r.Template)'"
        Assert-True (@($r.Rows).Count -gt 2) "rows: $(@($r.Rows).Count)"
        Assert-Equal 'Ethernet0/0' $r.Rows[0].INTERFACE 'the first interface'
        $plain = Invoke-PSTermCommand -Session $t.Session -Command 'show uptime' -Parse
        Assert-True (@($plain.Rows).Count -eq 0 -and $plain.Template -eq '') 'rows for a command nobody has a template for'
        Assert-True ($plain.Lines.Count -ge 1) 'the plain output is gone'
    }
    finally { $t.Session.Dispose() }
}
