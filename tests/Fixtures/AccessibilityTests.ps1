# Dot-sourced by Run-UiTests.ps1 inside its main try block (it uses that script's helpers and $state, $form).
Write-Host "`nAccessibility (what a screen reader sees)" -ForegroundColor Yellow

# What a screen reader receives is the IAccessible of the window (oleacc), asked from another thread, as a reader does.
function Get-MsaaChildren {
    param([long]$Handle)
    $ps = [powershell]::Create()
    [void]$ps.AddScript({
        param($h)
        Add-Type -TypeDefinition 'using System; using System.Runtime.InteropServices; public static class MsaaProbe { [DllImport("oleacc.dll")] public static extern int AccessibleObjectFromWindow(IntPtr hwnd, uint id, ref Guid iid, [MarshalAs(UnmanagedType.Interface)] out object acc); }'
        $iid = [Guid]'618736e0-3c3d-11cf-810c-00aa00389b71'; $o = $null
        [void][MsaaProbe]::AccessibleObjectFromWindow([IntPtr]$h, [uint32]4294967292, [ref]$iid, [ref]$o)
        $kids = @(1..[int]$o.accChildCount | ForEach-Object {
            $l = 0; $t = 0; $w = 0; $hh = 0; $o.accLocation([ref]$l, [ref]$t, [ref]$w, [ref]$hh, $_)
            [pscustomobject]@{ Name = [string]$o.accName($_); Role = [int]$o.accRole($_); Default = [string]$o.accDefaultAction($_); State = [int]$o.accState($_); Width = $w; Height = $hh }
        })
        [pscustomobject]@{ Name = [string]$o.accName(0); Role = [int]$o.accRole(0); Count = [int]$o.accChildCount; Children = $kids }
    }).AddArgument($Handle)
    $async = $ps.BeginInvoke()
    $end = [DateTime]::UtcNow.AddSeconds(60)
    while (-not $async.IsCompleted -and [DateTime]::UtcNow -lt $end) { Pump 30 }
    Assert-True $async.IsCompleted 'the accessibility interface did not answer'
    $result = $ps.EndInvoke($async)
    if ($ps.Streams.Error.Count -gt 0) { throw "probe: $($ps.Streams.Error[0])" }
    $ps.Dispose()
    $result
}
function Get-UnnamedControls {
    # Controls a person types into or presses that have no accessible name.
    param($Root)
    foreach ($c in @($Root.Controls)) {
        $isInput = ($c -is [System.Windows.Forms.TextBox] -or $c -is [System.Windows.Forms.ComboBox] -or $c -is [System.Windows.Forms.CheckBox] -or $c -is [System.Windows.Forms.DataGridView] -or $c -is [System.Windows.Forms.ListBox] -or $c -is [System.Windows.Forms.TreeView] -or $c -is [System.Windows.Forms.Button])
        if ($isInput -and $c.Visible -and -not ([string]$c.AccessibilityObject.Name).Trim()) { "$($c.GetType().Name) '$($c.Text)'" }
        Get-UnnamedControls $c
    }
}

Test-Case 'accessibility: a screen reader asking the window gets the toolbar with every button named, pressable and placed' {
    $bar = Get-MsaaChildren $state.Ribbon.Handle.ToInt64()
    Assert-Equal 22 $bar.Role 'the toolbar role'
    $names = @($bar.Children | ForEach-Object { $_.Name })
    foreach ($want in 'New', 'Paste', 'Find', 'Credentials', 'Broadcast', 'Snippets', 'Plugins', 'Rollout', 'Transfer', 'Theme') {
        Assert-True ($names -contains $want) "no toolbar button named '$want' (names: $($names -join ', '))"
    }
    Assert-Equal 0 @($bar.Children | Where-Object { -not $_.Name.Trim() }).Count 'a button has no name'
    Assert-True (@($bar.Children | Where-Object { $_.Name -eq 'New' -and $_.Default -eq 'Press' -and $_.Role -eq 43 }).Count -eq 1) 'New is not a pushable button'
    Assert-True (@($bar.Children | Where-Object { $_.Name -eq 'Credentials' -and $_.Default -match 'menu' }).Count -eq 1) 'a drop-down button does not say it opens a menu'
    Assert-True (@($bar.Children | Where-Object { $_.Width -gt 10 -and $_.Height -gt 10 }).Count -ge 5) 'the buttons have no place on screen'
}
Test-Case 'accessibility: the tab strip is a tab list with a New connection button; the boxes and the tree have names' {
    $tabs = Get-MsaaChildren $state.TabStrip.Handle.ToInt64()
    Assert-Equal 'Open connections' $tabs.Name
    Assert-True (@($tabs.Children | Where-Object { $_.Name -eq 'New connection' }).Count -eq 1) 'no New connection button'
    Assert-Equal 'Saved connections' $state.Tree.AccessibilityObject.Name
    Assert-True ($state.QuickBox.AccessibilityObject.Name -like 'Connect to:*') 'the quick connect box has no name'
    Assert-Equal 'Hide the connection list' $state.SidebarButton.AccessibilityObject.Name
}
Test-Case 'accessibility: a tab is announced with its title and state, and the selected one says so' {
    $item = New-Object PSTerm.Render.TabStripItem
    $item.Title = 'lab-core'; $item.State = [PSTerm.Render.TabState]::Connected
    $state.TabStrip.Items.Add($item); $state.TabStrip.SelectedIndex = $state.TabStrip.Items.Count - 1
    try {
        $acc = $state.TabStrip.AccessibilityObject
        $tab = $acc.GetChild($state.TabStrip.Items.Count - 1)
        Assert-Equal 'lab-core' $tab.Name
        Assert-True (($tab.State -band [System.Windows.Forms.AccessibleStates]::Selected) -ne 0) 'the selected tab does not say it is selected'
        Assert-Equal 'PageTab' ([string]$tab.Role)
        $item.State = [PSTerm.Render.TabState]::Disconnected
        Assert-True ($tab.Name -match 'disconnected') "name: $($tab.Name)"
    }
    finally { [void]$state.TabStrip.Items.Remove($item); $state.TabStrip.SelectedIndex = -1 }
}
Test-Case 'accessibility: the terminal reads out the text on its screen' {
    $term = New-Object PSTerm.Render.TerminalControl
    $form.Controls.Add($term)
    try {
        $term.Terminal.Write("hello from the device`r`nlab-core#")
        $acc = $term.AccessibilityObject
        Assert-True ($acc.Value -match 'hello from the device') "value: '$($acc.Value)'"
        Assert-Equal 'Text' ([string]$acc.Role)
        Assert-True ($acc.Name -match 'Terminal') $acc.Name
    }
    finally { $form.Controls.Remove($term); $term.Dispose() }
}
Test-Case 'accessibility: the toolbar can be pressed without the mouse (the default action of a button)' {
    $item = $state.Ribbon.Find('sidebar')
    $before = [bool]$item.Checked
    $acc = $state.Ribbon.AccessibilityObject
    $index = -1; for ($i = 0; $i -lt $acc.GetChildCount(); $i++) { if ($acc.GetChild($i).Name -eq 'Connections') { $index = $i } }
    Assert-True ($index -ge 0) 'no Connections button'
    $acc.GetChild($index).DoDefaultAction(); Pump 200
    Assert-True ([bool]$item.Checked -ne $before) 'pressing the button through the accessible object did nothing'
    $acc.GetChild($index).DoDefaultAction(); Pump 200
    Assert-Equal $before ([bool]$item.Checked)
}
Test-Case 'accessibility: no field, list, table or button of the main window and the dialogs is without a name' {
    $missing = @(Get-UnnamedControls $form)
    Assert-Equal 0 $missing.Count "main window: $($missing -join '; ')"
    Reset-Store
    $dlg = New-PSTermRolloutDialog -State $state
    $dlg.Form.Owner = $form; $dlg.Form.Show(); Pump 300
    try { $missing = @(Get-UnnamedControls $dlg.Form); Assert-Equal 0 $missing.Count "rollout window: $($missing -join '; ')" }
    finally { $dlg.Timer.Stop(); $dlg.Form.Close(); $dlg.Form.Dispose(); $dlg.Shell.Tips.Dispose() }
    $dlg = New-PSTermPluginDialog -State $state
    $dlg.Form.Owner = $form; $dlg.Form.Show(); Pump 300
    try { $missing = @(Get-UnnamedControls $dlg.Form); Assert-Equal 0 $missing.Count "plugin window: $($missing -join '; ')" }
    finally { $dlg.Timer.Stop(); $dlg.Form.Close(); $dlg.Form.Dispose(); $dlg.Shell.Tips.Dispose() }
}
