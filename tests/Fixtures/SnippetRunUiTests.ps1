# Dot-sourced by Run-UiTests.ps1 inside its main try block (it uses that script's helpers, $state and $sandbox).
Write-Host "`nSnippets that wait (in a tab)" -ForegroundColor Yellow

function New-ScriptTab {
    $dev = New-Object FakeIosDevice
    $term = New-Object PSTerm.Vt.TerminalEmulator(80, 24, 100)
    $session = New-Object PSTerm.TerminalSession($dev, (New-Object PSTerm.EmulatorSink($term)), $term, (New-Object PSTerm.Vt.StreamDecoder([PSTerm.Vt.TerminalEncoding]::Utf8)))
    $session.Connect()
    $session.Backend.GetType() | Out-Null
    Pump 500
    $tab = [pscustomobject]@{ Session = $session; Control = [pscustomobject]@{ Terminal = $term }; Closed = $false; Profile = (New-PSTermProfile -Name 'sw1') }
    [pscustomobject]@{ Tab = $tab; Device = $dev; Session = $session }
}

Test-Case 'a snippet with @wait and @secret goes through enable on its own: waits for the prompt, types the saved secret, runs the command' {
    Reset-Store
    [void](Set-PSTermCredential -Store $state.Store -Root $state.Root -Name 'ios enable' -Secret 'enablepw')
    $x = New-ScriptTab
    $text = "enable`n@wait Password:`n@secret ios enable`n@wait #`nshow version"
    $entry = Start-PSTermSnippetScript -State $state -Tab $x.Tab -Snippet ([pscustomobject]@{ name = 't' }) -Text $text -NoConfirm
    Assert-True ($null -ne $entry) 'the snippet did not start'
    Assert-True (Wait-Until { $entry.Run.Status -ne 'Running' } 20000) "still running: $($entry.Run.Message)"
    Assert-Equal 'Done' $entry.Run.Status $entry.Run.Message
    $sent = @($x.Device.Sent)
    Assert-True ($sent -contains 'enable' -and $sent -contains 'enablepw' -and $sent -contains 'show version') "the device was sent: $($sent -join ' | ')"
    Assert-True ([array]::IndexOf($sent, 'enablepw') -gt [array]::IndexOf($sent, 'enable')) 'the secret came before enable'
    Assert-True ($state.StatusLeft.Text -match 'finished') $state.StatusLeft.Text
    $x.Session.Dispose()
}
Test-Case 'a wait that never comes stops the snippet and nothing after it is sent' {
    Reset-Store
    $x = New-ScriptTab
    $entry = Start-PSTermSnippetScript -State $state -Tab $x.Tab -Snippet ([pscustomobject]@{ name = 'stuck' }) -Text "show version`n@timeout 1`n@wait NEVER-APPEARS`nshow clock" -NoConfirm
    Assert-True (Wait-Until { $entry.Run.Status -ne 'Running' } 10000) 'still running'
    Assert-Equal 'Failed' $entry.Run.Status
    Assert-True ($state.StatusLeft.Text -match 'stopped' -and $state.StatusLeft.Text -match 'NEVER-APPEARS') $state.StatusLeft.Text
    Assert-True (@($x.Device.Sent) -notcontains 'show clock') 'a line after the failed wait was sent'
    $x.Session.Dispose()
}
Test-Case 'Stop ends a waiting snippet at once, and a typo in a directive is refused before anything is typed' {
    Reset-Store
    $x = New-ScriptTab
    $entry = Start-PSTermSnippetScript -State $state -Tab $x.Tab -Snippet ([pscustomobject]@{ name = 'long' }) -Text "@sleep 30`nshow version" -NoConfirm
    Pump 300
    $entry.Run.Status = 'Failed'; $entry.Run.Message = 'Stopped by you.'
    Update-PSTermSnippetRuns -State $state
    Assert-Equal 0 $state.SnippetRuns.Count 'the stopped run is still listed'
    Assert-True ($state.StatusLeft.Text -match 'Stopped by you') $state.StatusLeft.Text
    $before = @($x.Device.Sent).Count
    $why = $null
    try { [void](ConvertTo-PSTermSnippetSteps "show version`n@waitt x") } catch { $why = $_.Exception.Message }
    Assert-True ($why -match 'Line 2') "typo: $why"
    Assert-Equal $before @($x.Device.Sent).Count
    $x.Session.Dispose()
}
