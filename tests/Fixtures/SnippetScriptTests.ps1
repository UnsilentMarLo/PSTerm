# Dot-sourced by Run-ProfileTests.ps1 inside its main try block (it uses that script's Test-Case and asserts).
. (Join-Path (Join-Path $root 'src') 'SnippetScript.ps1')

Write-Host "`nSnippets that wait (directives)" -ForegroundColor Yellow

# A fake clock and device: Step-PSTermSnippetRun takes the screen, the output counter and the time as arguments.
function Invoke-FakeRun {
    param($Steps, [scriptblock]$Device, [int]$Seconds = 60, [hashtable]$Secrets = @{})
    $run = New-PSTermSnippetRun -Step $Steps -Name 't'
    $sent = New-Object System.Collections.Generic.List[string]
    $screen = New-Object System.Collections.Generic.List[string]
    $state = @{ Chunks = 0 }
    $send = { param($t) $sent.Add($t); & $Device $t $screen $state }.GetNewClosure()
    $getSecret = { param($n) if ($Secrets.ContainsKey($n)) { $Secrets[$n] } else { $null } }.GetNewClosure()
    for ($ms = 0; $ms -le $Seconds * 1000; $ms += 100) {
        [void](Step-PSTermSnippetRun -Run $run -Screen $screen.ToArray() -Chunks $state.Chunks -NowMs $ms -Send $send -GetSecret $getSecret)
        if ($run.Status -ne 'Running') { break }
    }
    [pscustomobject]@{ Run = $run; Sent = $sent.ToArray(); Screen = $screen.ToArray() }
}

Test-Case 'a snippet without a directive is one block of lines, as it always was' {
    $steps = @(ConvertTo-PSTermSnippetSteps "hostname x`n! a note`n`ninterface Vlan1")
    Assert-Equal 1 $steps.Count
    Assert-Equal 'send' $steps[0].Kind
    Assert-Equal 2 @($steps[0].Lines).Count
    Assert-True (-not (Test-PSTermSnippetHasDirective "hostname x`ninterface Vlan1")) 'plain text taken for a script'
    Assert-True (Test-PSTermSnippetHasDirective "enable`n@wait Password:") 'a directive was not seen'
}
Test-Case 'directives become steps in order; lines between them are grouped' {
    $steps = @(ConvertTo-PSTermSnippetSteps "enable`n@wait Password:`n@secret lab enable`n@wait #`n@timeout 5`nterminal length 0`nshow clock`n@wait #`n@sleep 1.5`n@type abc")
    Assert-Equal 'send,wait,secret,wait,send,wait,sleep,type' (($steps | ForEach-Object { $_.Kind }) -join ',')
    Assert-Equal 30 $steps[1].Seconds 'the default time'
    Assert-Equal 5 $steps[5].Seconds '@timeout changes the later waits only'
    Assert-Equal 2 @($steps[4].Lines).Count
    Assert-Equal 1.5 $steps[6].Seconds
}
Test-Case 'what is not understood is refused before anything is sent, with the line number' {
    foreach ($case in @(@("a`n@waitt x", 'Line 2'), @('@wait', 'Line 1'), @('@wait ([', 'not a valid regular expression'), @('@sleep 0', '@sleep'), @('@sleep abc', '@sleep'), @('@timeout 0', '@timeout'), @('@secret', '@secret'), @("@type a`tb", 'control'))) {
        $why = $null
        try { [void](ConvertTo-PSTermSnippetSteps $case[0]) } catch { $why = $_.Exception.Message }
        Assert-True ($why -and $why -like "*$($case[1])*") "'$($case[0])' gave: $why"
    }
}
Test-Case 'enable, wait for the password prompt, type the secret, wait for the prompt, then the commands' {
    $steps = ConvertTo-PSTermSnippetSteps "enable`n@wait Password:`n@secret lab enable`n@wait #`nshow clock"
    $device = {
        param($text, $screen, $state)
        $state.Chunks++
        if ($text -eq "enable`r") { $screen.Add('Password:') }
        elseif ($text -eq "topsecret`r") { $screen.Clear(); $screen.Add('sw1#') }
        elseif ($text -eq "show clock`r") { $screen.Add('12:00:00'); $screen.Add('sw1#') }
    }
    $r = Invoke-FakeRun $steps $device -Secrets @{ 'lab enable' = 'topsecret' }
    Assert-Equal 'Done' $r.Run.Status $r.Run.Message
    Assert-Equal "enable`r|topsecret`r|show clock`r" ($r.Sent -join '|')
}
Test-Case 'a wait that runs out stops the snippet, says what it waited for, and sends nothing after it' {
    $steps = ConvertTo-PSTermSnippetSteps "enable`n@timeout 3`n@wait Password:`nnever sent"
    $r = Invoke-FakeRun $steps { param($t, $s, $st) $st.Chunks++ } -Seconds 10
    Assert-Equal 'Failed' $r.Run.Status
    Assert-True ($r.Run.Message -match "Waited 3 s for 'Password:'") $r.Run.Message
    Assert-Equal "enable`r" ($r.Sent -join '|')
}
Test-Case 'a prompt left on the screen from before does not satisfy a wait that follows a send' {
    $steps = ConvertTo-PSTermSnippetSteps "show version`n@timeout 2`n@wait sw1#"
    # the device prints nothing in answer: the old prompt must not count
    $run = New-PSTermSnippetRun -Step $steps
    $sent = New-Object System.Collections.Generic.List[string]
    for ($ms = 0; $ms -le 5000; $ms += 100) { [void](Step-PSTermSnippetRun -Run $run -Screen @('sw1#') -Chunks 7 -NowMs $ms -Send { param($t) $sent.Add($t) }) }
    Assert-Equal 'Failed' $run.Status
    # but with new output it passes
    $run2 = New-PSTermSnippetRun -Step $steps
    $chunks = 7
    for ($ms = 0; $ms -le 5000 -and $run2.Status -eq 'Running'; $ms += 100) {
        if ($ms -eq 300) { $chunks = 8 }
        [void](Step-PSTermSnippetRun -Run $run2 -Screen @('sw1#') -Chunks $chunks -NowMs $ms -Send { param($t) })
    }
    Assert-Equal 'Done' $run2.Status
}
Test-Case 'a wait at the very start may match what is already on the screen' {
    $steps = ConvertTo-PSTermSnippetSteps "@wait #`nshow clock"
    $run = New-PSTermSnippetRun -Step $steps
    $sent = New-Object System.Collections.Generic.List[string]
    [void](Step-PSTermSnippetRun -Run $run -Screen @('sw1#') -Chunks 0 -NowMs 0 -Send { param($t) $sent.Add($t) })
    Assert-Equal 'Done' $run.Status
    Assert-Equal "show clock`r" ($sent -join '|')
}
Test-Case '@sleep waits the time and a missing secret fails without typing anything' {
    $r = Invoke-FakeRun (ConvertTo-PSTermSnippetSteps "@sleep 2`nshow clock") { param($t, $s, $st) } -Seconds 10
    Assert-Equal 'Done' $r.Run.Status
    $r2 = Invoke-FakeRun (ConvertTo-PSTermSnippetSteps "@secret nobody`nshow clock") { param($t, $s, $st) } -Seconds 5
    Assert-Equal 'Failed' $r2.Run.Status
    Assert-Equal 0 $r2.Sent.Count 'something was typed although the secret could not be read'
}
Test-Case 'the approval text shows the lines and the directives, and never a secret' {
    $steps = ConvertTo-PSTermSnippetSteps "enable`n@wait Password:`n@secret lab enable`nshow clock"
    $text = (Format-PSTermSnippetSteps $steps) -join "`n"
    Assert-True ($text -match 'enable' -and $text -match 'waits up to 30 s for: Password:' -and $text -match "secret of 'lab enable'") $text
}

Test-Case 'a line that starts with @ but is not a directive is an error, never text for the device' {
    foreach ($typo in '@wait:Password:', '@timeout30', '@sleep=5', '@ wait x', '  @secret') {
        $why = $null
        try { [void](ConvertTo-PSTermSnippetSteps "enable`n$typo") } catch { $why = $_.Exception.Message }
        Assert-True ($why -and $why -match 'Line 2') "'$typo' gave: $why"
        Assert-True (Test-PSTermSnippetHasDirective "enable`n$typo") "'$typo' was not seen as a directive attempt"
    }
}
Test-Case 'a value can never turn a line into a directive, and a value in a pattern is text, not a pattern' {
    $steps = @(ConvertTo-PSTermSnippetSteps "{{x}}`n@wait {{name}}#" -Value @{ x = '@secret lab enable'; name = 'R1(config)' })
    Assert-Equal 'send,wait' (($steps | ForEach-Object { $_.Kind }) -join ',') 'a value became a directive'
    Assert-Equal '@secret lab enable' $steps[0].Lines[0]
    Assert-True ([regex]::IsMatch('R1(config)#', $steps[1].Pattern)) "the pattern '$($steps[1].Pattern)' does not match the name as text"
}
Test-Case 'a pattern that backtracks for ever fails the snippet quickly instead of freezing the window' {
    $steps = ConvertTo-PSTermSnippetSteps "show version`n@timeout 5`n@wait (\w+\s?)+#"
    $run = New-PSTermSnippetRun -Step $steps
    $screen = @(('word ' * 40) + '!')
    $clock = [System.Diagnostics.Stopwatch]::StartNew()
    for ($ms = 0; $ms -le 600 -and $run.Status -eq 'Running'; $ms += 100) { [void](Step-PSTermSnippetRun -Run $run -Screen $screen -Chunks 9 -NowMs $ms -Send { param($t) }) }
    Assert-Equal 'Failed' $run.Status
    Assert-True ($run.Message -match 'too long') $run.Message
    Assert-True ($clock.Elapsed.TotalSeconds -lt 5) "took $($clock.Elapsed.TotalSeconds) s"
}
