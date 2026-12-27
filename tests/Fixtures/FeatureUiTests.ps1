# Notes, a host key of the connection's own, announcing output and the scratchpad, in the real window.
# Dot-sourced by Run-UiTests.ps1. Nothing here starts a program or opens a real port: the scratchpad
# sends to a simulated device only.

Write-Host "`nNotes, own host key, screen readers, scratchpad" -ForegroundColor Yellow

# Answer the next message box with the button of this text; it is closed if that button is not there.
function Use-Answer {
    param([scriptblock]$Open, [string]$Button)
    $seen = @{ Ticks = 0; Done = $false }
    $t = New-Object System.Windows.Forms.Timer; $t.Interval = 200
    $t.Add_Tick({
        $f = @([System.Windows.Forms.Application]::OpenForms | Where-Object { $_ -ne $form -and $_.Visible -and $_.Modal }) | Select-Object -Last 1
        if (-not $f) { return }
        $seen.Ticks++
        $stack = New-Object System.Collections.Stack; $stack.Push($f)
        while ($stack.Count -and -not $seen.Done) {
            $c = $stack.Pop()
            if ($c -is [System.Windows.Forms.Button] -and $c.Text.Replace('&', '') -eq $Button) { $seen.Done = $true; $c.PerformClick() }
            foreach ($k in $c.Controls) { $stack.Push($k) }
        }
        if (-not $seen.Done -or $seen.Ticks -gt 10) { $f.Close() }
    })
    try { $t.Start(); & $Open } finally { $t.Stop(); $t.Dispose() }
    $seen
}

Test-Case 'notes: written in the editor, shown at the connection in the list, found by the search and the palette' {
    Reset-Store
    $p = Add-TestProfile 'sw-notes' ''
    $other = Add-TestProfile 'sw-other' ''
    Update-PSTermTree -State $state
    Use-Editor { [void](Invoke-PSTermEditProfile -State $state -Profile $p) } {
        param($f)
        $box = Find-Field $f 'Notes'
        Assert-True ($box.Multiline -and $box.AcceptsReturn) 'not a box for several lines'
        Assert-True ($box.Width -gt 200) "width $($box.Width)"
        $box.Text = "Rack 4, patch panel B`r`nconsole cable behind the UPS"
    }
    $saved = Get-PSTermProfileById -Store $state.Store -Id $p.id
    Assert-True ([string]$saved.notes -match 'Rack 4, patch panel B') "saved: $($saved.notes)"
    $node = Find-PSTermTreeNode -Nodes $state.Tree.Nodes -Tag "p:$($p.id)"
    $tip = "$($node.ToolTipText)"
    if ($state.Tree.RowTips.ContainsKey("p:$($p.id)")) { $tip += $state.Tree.RowTips["p:$($p.id)"] }
    Assert-True ($tip -match 'patch panel B') "tip: $tip"
    $state.SearchBox.Text = 'behind the ups'
    Pump 300
    Assert-True ($null -ne (Find-PSTermTreeNode -Nodes $state.Tree.Nodes -Tag "p:$($p.id)")) 'the search does not find the note'
    Assert-True ($null -eq (Find-PSTermTreeNode -Nodes $state.Tree.Nodes -Tag "p:$($other.id)")) 'the search shows everything'
    $state.SearchBox.Text = ''
    Show-PSTermCommandPalette -State $state
    Pump 200
    $palette = @([System.Windows.Forms.Application]::OpenForms | Where-Object { $_ -ne $form -and $_.Visible }) | Select-Object -Last 1
    try {
        Assert-True ($null -ne $palette) 'no palette'
        (Find-Field $palette 'Type a command or connection').Text = 'patch panel'
        Pump 200
        $stack = New-Object System.Collections.Stack; $stack.Push($palette); $list = $null
        while ($stack.Count) { $c = $stack.Pop(); if ($c -is [System.Windows.Forms.ListBox]) { $list = $c }; foreach ($k in $c.Controls) { $stack.Push($k) } }
        Assert-Equal 1 $list.Items.Count 'the palette finds the one connection by its note'
    }
    finally { if ($palette -and -not $palette.IsDisposed) { $palette.Close() } }
    Pump 200
}

Test-Case 'own host key: the box in the SSH settings is saved with the connection' {
    Reset-Store
    $p = Add-TestProfile 'customer-gw' '' '192.168.1.1'
    Update-PSTermTree -State $state
    Use-Editor { [void](Invoke-PSTermEditProfile -State $state -Profile $p) } {
        param($f)
        $box = Find-Field $f "Keep this connection's host key separately"
        Assert-True (-not $box.Checked) 'on by default'
        $box.Checked = $true
    }
    $saved = Get-PSTermProfileById -Store $state.Store -Id $p.id
    Assert-True ([bool]$saved.ssh.ownHostKey) 'not saved'
    Assert-True ((New-PSTermSshOptions -Profile $saved).ExtraOptions -contains "HostKeyAlias=psterm-$($p.id)") 'ssh is not told'
}

Test-Case 'screen readers: the setting reaches a terminal and is off to begin with' {
    Assert-True (-not (Import-PSTermSettings -Root $state.Root).announceOutput) 'on by default'
    Use-Editor { Show-PSTermSettings -State $state -Page Terminal } {
        param($f)
        (Find-Field $f 'Announce new output to screen readers').Checked = $true
    }
    try {
        Assert-True ([bool](Import-PSTermSettings -Root $state.Root).announceOutput) 'not saved'
        $term = New-Object PSTerm.Render.TerminalControl
        try { Set-PSTermMouseOptions -State $state -Terminal $term -Settings (Import-PSTermSettings -Root $state.Root); Assert-True $term.AnnounceOutput 'the terminal does not know' }
        finally { $term.Dispose() }
    }
    finally {
        $s = Import-PSTermSettings -Root $state.Root; $s.announceOutput = $false
        Save-PSTermSettings -Root $state.Root -Settings $s
    }
}

Test-Case 'scratchpad: sends the line the cursor is on as a paste, asks before a dangerous one, and keeps its text only in memory' {
    Reset-Store
    # A console on a port that does not exist, then a simulated device in its place: what is sent goes nowhere else.
    $p = Add-TestProfile 'lab-console' ''
    $p.type = 'Serial'; $p.serial.portName = 'COM97'; $p.autoReconnect = $false
    $tab = New-PSTermSessionTab -State $state -Profile $p
    try {
        Pump 300
        $device = New-Object FakeIosDevice
        $term = New-Object PSTerm.Vt.TerminalEmulator(80, 24, 100)
        $session = New-Object PSTerm.TerminalSession($device, (New-Object PSTerm.EmulatorSink($term)), $term, (New-Object PSTerm.Vt.StreamDecoder([PSTerm.Vt.TerminalEncoding]::Utf8)))
        $session.Connect()
        $tab.Session = $session
        $tab.Closed = $false
        Pump 300
        Show-PSTermScratchpad -State $state
        Pump 200
        $pad = $state.Scratchpad
        Assert-True ($pad.Visible -and -not $pad.Modal) 'not open beside the window'
        $box = Find-Field $pad 'Lines to send'
        $box.Text = "show scratch-one`r`nshow scratch-two`r`nreload"
        $box.Select(0, 0)
        $said = Send-PSTermScratchpad -State $state -Box $box
        Assert-True ($said -match "^Sent 1 line to 'lab-console'") $said
        Assert-True (Wait-Until { $device.Received -contains 'show scratch-one' } 8000) "the line did not arrive: $($device.Received -join '|')"
        Assert-True (-not ($device.Received -contains 'show scratch-two')) 'more than the line was sent'
        Assert-Equal 1 ($box.GetLineFromCharIndex($box.SelectionStart)) 'the cursor did not go to the next line'
        # Ctrl+Enter in the window sends the line the cursor is on now.
        $keys = [System.Windows.Forms.Keys]::Control -bor [System.Windows.Forms.Keys]::Enter
        $press = [System.Windows.Forms.Control].GetMethod('OnKeyDown', [System.Reflection.BindingFlags]'Instance, NonPublic')
        $arguments = New-Object object[] 1
        $arguments[0] = [System.Windows.Forms.KeyEventArgs]::new($keys)
        [void]$press.Invoke($pad, $arguments)
        Assert-True (Wait-Until { $device.Received -contains 'show scratch-two' } 8000) "Ctrl+Enter sent nothing: $($device.Received -join '|')"
        # A line that restarts a device is asked about, and No sends nothing.
        $box.Select($box.GetFirstCharIndexFromLine(2), 0)
        $script:padSaid = ''
        $answer = Use-Answer { $script:padSaid = Send-PSTermScratchpad -State $state -Box $box } 'No'
        Assert-True $answer.Done 'no question before a dangerous line'
        Assert-Equal 'Not sent.' $script:padSaid
        Pump 300
        Assert-True (-not ($device.Received -contains 'reload')) 'it was sent all the same'
        $pad.Close()
        Pump 200
        Show-PSTermScratchpad -State $state
        Assert-True ((Find-Field $state.Scratchpad 'Lines to send').Text -match 'scratch-two') 'the text is gone after closing'
        $files = @(Get-ChildItem -LiteralPath $state.Root -Recurse -File -Filter '*.json' | Where-Object { [System.IO.File]::ReadAllText($_.FullName) -match 'scratch-two' })
        Assert-Equal 0 $files.Count "written to disk: $(@($files | ForEach-Object { $_.Name }) -join ', ')"
    }
    finally {
        if ($state.PSObject.Properties['Scratchpad'] -and $state.Scratchpad) { $state.Scratchpad.Close() }
        $state | Add-Member -NotePropertyName ScratchpadText -NotePropertyValue '' -Force
        while ($state.Tabs.Count) { Close-PSTermTab -State $state -Index 0 -Force }
    }
}

Test-Case 'serial adapters: the serial page of the editor looks for a problem without holding up the window' {
    Reset-Store
    $p = Add-TestProfile 'console' ''
    $p.type = 'Serial'; $p.serial.portName = 'COM97'
    $clock = [System.Diagnostics.Stopwatch]::StartNew()
    Use-Editor { [void](Invoke-PSTermEditProfile -State $state -Profile $p) } {
        param($f)
        Pump 500
    }
    Assert-True ($clock.ElapsedMilliseconds -lt 15000) "took $($clock.ElapsedMilliseconds) ms"
}
