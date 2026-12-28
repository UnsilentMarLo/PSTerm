# Undo in the window, the toolbar, the Connect to suggestions and the workspace windows.
# Dot-sourced by Run-UiTests.ps1, after FeatureUiTests.ps1 (whose Use-Answer it uses). Nothing here connects anywhere.

Write-Host "`nUndo, toolbar, suggestions, workspaces" -ForegroundColor Yellow

# The key press as the box itself would get it.
function Send-QuickKey {
    param([System.Windows.Forms.Keys]$Key)
    $press = [System.Windows.Forms.KeyEventArgs]::new($Key)
    [void][System.Windows.Forms.Control].GetMethod('OnKeyDown', [System.Reflection.BindingFlags]'NonPublic,Instance').Invoke($state.QuickBox, [object[]]@($press))
}

Test-Case 'undo brings deleted connections back into the list, and redo takes them away again' {
    Reset-Store
    foreach ($i in 1..3) { [void](Add-TestProfile "undo-$i" '') }
    Save-PSTermProfiles -Root $state.Root -Store $state.Store
    $state.Store.profiles = @()
    Save-PSTermProfiles -Root $state.Root -Store $state.Store
    Update-PSTermTree -State $state
    Invoke-PSTermUndo -State $state
    Assert-Equal 3 @($state.Store.profiles).Count 'undo'
    Assert-Equal 3 @($state.Tree.Nodes | Where-Object { [string]$_.Tag -like 'p:*' }).Count 'the list was not drawn again'
    Invoke-PSTermUndo -State $state -Redo
    Assert-Equal 0 @($state.Store.profiles).Count 'redo'
}

Test-Case 'the restore window opens, and putting a kept copy back can be undone' {
    Reset-Store
    [void](Add-TestProfile 'kept' '')
    Save-PSTermProfiles -Root $state.Root -Store $state.Store
    $seen = Use-Answer { Show-PSTermRestoreBackup -State $state } 'Close'
    Assert-True $seen.Done 'no Cancel button'
    $copy = @(Get-PSTermProfileBackups -Root $state.Root)[0]
    $text = Get-Content -Raw -LiteralPath $copy.Path
    $state.Store.profiles = @()
    Save-PSTermProfiles -Root $state.Root -Store $state.Store
    Set-PSTermStoreBackup -State $state -Text $text
    Assert-Equal 'kept' (@($state.Store.profiles | ForEach-Object { $_.name }) -join ',') 'restored'
    Invoke-PSTermUndo -State $state
    Assert-Equal 0 @($state.Store.profiles).Count 'the restore was not undone'
}

Test-Case 'toolbar: a button can be taken off and a command of the menu put on, and that is kept' {
    try {
        Set-PSTermToolbarButton -State $state -Key 'break' -Shown $false
        Set-PSTermToolbarButton -State $state -Key 'x-undo' -Shown $true
        Pump 150
        Assert-True $state.Ribbon.Find('break').Hidden 'still there'
        Assert-True (-not $state.Ribbon.Find('x-undo').Hidden) 'not added'
        $settings = Import-PSTermSettings -Root $state.Root
        Assert-Equal 'break' (@($settings.toolbarRemoved) -join ',')
        Assert-True (@($settings.toolbarLayout[0].items) -contains 'x-undo') 'the added button is not kept'
        Assert-True (@($settings.toolbarLayout[0].items) -notcontains 'break') 'the removed button is kept'
        $kept = @($settings.toolbarLayout[0].items) -join ','
        $seen = Use-Answer { Show-PSTermToolbarDialog -State $state } 'OK'
        Assert-True $seen.Done 'no OK button'
        $settings = Import-PSTermSettings -Root $state.Root
        Assert-Equal 'break' (@($settings.toolbarRemoved) -join ',') 'OK without a change changed it'
        Assert-Equal $kept (@($settings.toolbarLayout[0].items) -join ',') 'OK without a change changed it'
    }
    finally {
        Set-PSTermToolbarButton -State $state -Key 'break' -Shown $true
        Set-PSTermToolbarButton -State $state -Key 'x-undo' -Shown $false
        $clean = Import-PSTermSettings -Root $state.Root
        $clean.toolbarLayout = @(); $clean.toolbarRemoved = @()
        Save-PSTermSettings -Root $state.Root -Settings $clean
        Set-PSTermToolbar -State $state -Settings $clean
    }
}

Test-Case 'toolbar: rows with their own switches, buttons in a chosen order and area' {
    $settings = Import-PSTermSettings -Root $state.Root
    $before = $state.Ribbon.Height
    try {
        $settings.toolbarLayout = @(
            [pscustomobject]@{ icons = $true; text = $true; areas = $true; names = $true; items = @('#Mine', 'find', 'new') },
            [pscustomobject]@{ icons = $true; text = $false; areas = $false; names = $false; items = @('#Edit', 'paste') })
        Set-PSTermToolbar -State $state -Settings $settings
        Pump 100
        $r = $state.Ribbon
        Assert-Equal 2 $r.Rows.Count
        Assert-True ($r.Height -gt $before) 'the second row takes no room'
        Assert-Equal 'find,new' ((@($r.Items | Where-Object { -not $_.Hidden -and $_.Row -eq 0 -and $_.Key -ne 'menu' -and $_.Group -eq 'Mine' }) | ForEach-Object { $_.Key }) -join ',')
        Assert-Equal 1 $r.Find('paste').Row
        # What was not named and not removed by hand is on the first row, not lost.
        Assert-True (-not $r.Find('reconnect').Hidden) 'a button the layout does not name is gone'
        $both = $r.Height
        $settings.toolbarLayout[1].names = $true
        Set-PSTermToolbar -State $state -Settings $settings
        Assert-True ($r.Height -gt $both) 'area names take no room of their own'

        $list = New-Object System.Collections.Generic.List[string]
        foreach ($entry in '=', '#A', 'one', 'two', '#B', 'three', '=') { $list.Add($entry) }
        [void](Move-PSTermToolbarEntry -List $list -From 1 -To 2)
        Assert-Equal '= #B three #A one two =' ($list -join ' ') 'an area moved down'
        [void](Move-PSTermToolbarEntry -List $list -From 3 -To 2)
        Assert-Equal '= #A one two #B three =' ($list -join ' ') 'an area moved up'
        [void](Move-PSTermToolbarEntry -List $list -From 5 -To 6)
        Assert-Equal '= #A one two #B = three' ($list -join ' ') 'a button moved to the next row'
    }
    finally {
        $settings.toolbarLayout = @(); $settings.toolbarRemoved = @()
        Set-PSTermToolbar -State $state -Settings (Import-PSTermSettings -Root $state.Root)
    }
}

Test-Case 'toolbar editor: a row is added, its switches work, and OK keeps them' {
    $seen = @{ Ticks = 0; Error = 'the editor did not open'; Text = $null }
    $timer = New-Object System.Windows.Forms.Timer
    $timer.Interval = 300
    $timer.Add_Tick({
        $f = @([System.Windows.Forms.Application]::OpenForms | Where-Object { $_.Text -eq 'Customize toolbar' }) | Select-Object -First 1
        $seen.Ticks++
        if (-not $f) { if ($seen.Ticks -gt 30) { $timer.Stop() }; return }
        $timer.Stop()
        try {
            $find = {
                param($root)
                $stack = New-Object System.Collections.Stack; $stack.Push($root)
                while ($stack.Count) { $c = $stack.Pop(); $c; foreach ($k in $c.Controls) { $stack.Push($k) } }
            }
            (@(& $find $f | Where-Object { $_.AccessibleName -eq 'Number of rows' }))[0].SelectedIndex = 1
            $boxes = @{}
            foreach ($c in @(& $find $f | Where-Object { $_ -is [System.Windows.Forms.CheckBox] })) { $boxes[[string]$c.AccessibleName] = $c }
            $boxes['Row 2: Text'].Checked = $false
            # A row cannot show nothing: the text comes back.
            $boxes['Row 2: Icons'].Checked = $false
            $seen.Text = $boxes['Row 2: Text'].Checked
            $seen.Error = ''
            (@(& $find $f | Where-Object { $_ -is [System.Windows.Forms.Button] -and $_.Text -eq 'OK' }))[0].PerformClick()
        }
        catch { $seen.Error = "$_"; $f.Close() }
    }.GetNewClosure())
    try {
        $timer.Start()
        Show-PSTermToolbarDialog -State $state
        Assert-Equal '' $seen.Error
        Assert-True $seen.Text 'a row was left with neither icons nor text'
        $rows = @((Import-PSTermSettings -Root $state.Root).toolbarLayout)
        Assert-Equal 2 $rows.Count
        Assert-True (-not $rows[1].icons -and $rows[1].text) 'the switches of the second row were not kept'
        Assert-Equal 2 $state.Ribbon.Rows.Count
    }
    finally {
        $timer.Dispose()
        $clean = Import-PSTermSettings -Root $state.Root
        $clean.toolbarLayout = @(); $clean.toolbarRemoved = @()
        Save-PSTermSettings -Root $state.Root -Settings $clean
        Set-PSTermToolbar -State $state -Settings $clean
    }
}

Test-Case 'the wheel over a closed drop-down list changes nothing' {
    if (-not ('PSTermWheel.Post' -as [type])) {
        Add-Type -Namespace PSTermWheel -Name Post -MemberDefinition '[System.Runtime.InteropServices.DllImport("user32.dll")] public static extern bool PostMessage(System.IntPtr h, int m, System.IntPtr w, System.IntPtr l);'
    }
    $box = New-Object PSTerm.Render.ThemedComboBox
    $box.DropDownStyle = 'DropDownList'
    foreach ($n in 'one', 'two', 'three') { [void]$box.Items.Add($n) }
    $box.SelectedIndex = 1
    $form.Controls.Add($box)
    try {
        $box.BringToFront()
        [void]$box.Focus()
        # One notch down, then one up, as the message loop gets them from a mouse.
        foreach ($delta in -120, 120, -120) {
            [void][PSTermWheel.Post]::PostMessage($box.Handle, 0x020A, [IntPtr]($delta * 65536), [IntPtr]::Zero)
            Pump 100
        }
        Assert-Equal 1 $box.SelectedIndex 'scrolling over the list changed the choice'
    }
    finally { $form.Controls.Remove($box); $box.Dispose() }
}

Test-Case 'Export has a drop-down arrow only when there is something to choose' {
    Reset-Store
    $p = Add-TestProfile 'sw-export' 'Lab'
    $q = Add-TestProfile 'sw-open' 'Lab'
    $q.type = 'Shell'; $q.shell.commandLine = 'cmd.exe'
    Update-PSTermTree -State $state
    $nothing = { $state.Tree.SelectedNode = $null; $state.Tree.ClearPicked(); Update-PSTermTreeButtons -State $state }
    $arrow = { [bool]$state.Ribbon.Find('export').DropDown }
    $offered = { @(Get-PSTermExportChoices -State $state | ForEach-Object { $_.Text }) -join ' | ' }
    try {
        & $nothing
        Assert-True (-not (& $arrow)) 'an arrow with nothing selected or open'
        $state.Tree.SelectedNode = Find-PSTermTreeNode -Nodes $state.Tree.Nodes -Tag "p:$($p.id)"
        Assert-True (& $arrow) 'no arrow with a connection selected'
        & $nothing
        # An open connection counts at once, without being clicked in the list.
        [void](New-PSTermSessionTab -State $state -Profile $q)
        Pump 200
        Assert-True (& $arrow) 'no arrow with a connection open'
        Assert-Equal "Connection 'sw-open' (the open tab)..." (& $offered)
        $state.Tree.SelectedNode = Find-PSTermTreeNode -Nodes $state.Tree.Nodes -Tag "p:$($p.id)"
        Assert-Equal "Connection 'sw-export'... | Connection 'sw-open' (the open tab)..." (& $offered)
        $state.Tree.PickAllConnections()
        Assert-True ((& $offered) -match '^\d+ selected connections\.\.\.$') (& $offered)
        & $nothing
        Close-PSTermTab -State $state -Index 0 -Force
        Pump 200
        Assert-True (-not (& $arrow)) 'the arrow stayed after the tab was closed'
    }
    finally {
        while ($state.TabStrip.Count) { Close-PSTermTab -State $state -Index 0 -Force }
        Pump 100
    }
}

Test-Case 'the menus of the toolbar open where their button is' {
    $real = ${function:New-PSTermMenu}
    $made = @{}
    function New-PSTermMenu { param($Theme) $made.Menu = & $real -Theme $Theme; $made.Menu }
    # A place on the screen, as the toolbar hands it over, well away from the window's own corner.
    $area = [System.Windows.Forms.Screen]::PrimaryScreen.WorkingArea
    $at = New-Object System.Drawing.Point(($area.Left + 40), ($area.Top + 40))
    foreach ($key in 'transfer', 'creds', 'snippets', 'import', 'layout') {
        $made.Menu = $null
        Invoke-PSTermRibbonAction -State $state -Key $key -Location $at
        Pump 50
        Assert-True ($null -ne $made.Menu -and $made.Menu.Visible) "$key showed no menu"
        $place = $made.Menu.Bounds
        $made.Menu.Close()
        Assert-Equal "$($at.X),$($at.Y)" "$($place.X),$($place.Y)" "the menu of '$key' is off its button"
    }
}

Test-Case 'the Workspaces button on the toolbar opens its menu, and the list can be shown from there' {
    Assert-True $state.Ribbon.Find('x-workspace').DropDown 'no drop-down arrow'
    $real = ${function:New-PSTermMenu}
    $made = @{}
    function New-PSTermMenu { param($Theme) $made.Menu = & $real -Theme $Theme; $made.Menu }
    $area = [System.Windows.Forms.Screen]::PrimaryScreen.WorkingArea
    $at = New-Object System.Drawing.Point(($area.Left + 40), ($area.Top + 40))
    try {
        Invoke-PSTermRibbonAction -State $state -Key 'x-workspace' -Location $at
        Pump 50
        Assert-True ($made.Menu -and $made.Menu.Visible) 'no menu'
        Assert-True (@($made.Menu.Items | Where-Object { $_ -is [System.Windows.Forms.ToolStripMenuItem] -and $_.Checked }).Count -and $made.Menu.ShowImageMargin) 'the tick on Standard tabs has nowhere to be drawn'
        Assert-Equal "$($at.X),$($at.Y)" "$($made.Menu.Bounds.X),$($made.Menu.Bounds.Y)" 'the menu is off its button'
        $texts = @($made.Menu.Items | ForEach-Object { $_.Text })
        foreach ($entry in 'Standard tabs', 'Manage workspaces...', 'Show workspace list', 'Save as a workspace...') { Assert-True ($texts -contains $entry) "'$entry' is missing" }
        @($made.Menu.Items | Where-Object { $_.Text -eq 'Show workspace list' })[0].PerformClick()
        $made.Menu.Close()
        Pump 150
        Assert-True $state.WorkspacePanel.Visible 'the list was not shown'
    }
    finally {
        Set-PSTermWorkspaceSidebar -State $state -Visible $false -Save
        Pump 100
    }
}

Test-Case 'in the split view a title bar shows the group and the colour of its tab' {
    Reset-Store
    $tabs = @(foreach ($n in 'head-1', 'head-2') {
            $p = Add-TestProfile $n ''
            $p.type = 'Shell'; $p.shell.commandLine = 'cmd.exe'
            New-PSTermSessionTab -State $state -Profile $p
            Pump 150
        })
    $was = $state.PaneHost.LayoutSpec
    # The colours of the title bar over a terminal: the pixel just under its top edge or just above its foot,
    # or all of them.
    $pixel = {
        param($tab, [string]$where)
        $hostControl = $state.PaneHost
        $picture = New-Object System.Drawing.Bitmap($hostControl.Width, $hostControl.Height)
        try {
            $hostControl.DrawToBitmap($picture, (New-Object System.Drawing.Rectangle(0, 0, $hostControl.Width, $hostControl.Height)))
            if ($where -eq 'all') {
                foreach ($y in 0..($tab.Control.Top - 1)) { foreach ($x in $tab.Control.Left..($tab.Control.Right - 1)) { $picture.GetPixel($x, $y).ToArgb() } }
            }
            else {
                $y = $(if ($where -eq 'top') { 1 } else { $tab.Control.Top - 2 })
                $picture.GetPixel($tab.Control.Left + 3, $y).ToArgb()
            }
        }
        finally { $picture.Dispose() }
    }
    try {
        $state.PaneHost.LayoutSpec = 'Columns'
        $state.PaneHost.SetPanes([System.Windows.Forms.Control[]]@($tabs[0].Control, $tabs[1].Control), [PSTerm.Render.TabStripItem[]]@($tabs[0].Item, $tabs[1].Item))
        Pump 150
        $orange = [System.Drawing.Color]::FromArgb(245, 164, 66)
        $red = $script:PSTermMarkColours['Red']
        # Read while the other pane is active, as it is when the colour is taken off: the two bars differ in shade.
        $state.PaneHost.ActivePane = $state.PaneHost.IndexOfPane($tabs[0].Control); Pump 150
        $plain = & $pixel $tabs[1] 'foot'
        [void](New-PSTermTabGroup -State $state -Items @($tabs[0].Item) -Title '' -Colour $orange)
        Set-PSTermTabMark -State $state -Tab $tabs[1] -Name 'Red'
        $state.PaneHost.ActivePane = $state.PaneHost.IndexOfPane($tabs[0].Control)
        Pump 150
        Assert-True (@(& $pixel $tabs[0] 'all') -contains $orange.ToArgb()) 'no group label'
        Assert-True (@(& $pixel $tabs[1] 'all') -notcontains $orange.ToArgb()) 'the label is on a tab outside the group'
        # The label stands clear of the colour band below it.
        [void](New-PSTermTabGroup -State $state -Items @($tabs[1].Item) -Title '' -Colour $orange)
        Pump 150
        $rows = $tabs[1].Control.Top
        $all = @(& $pixel $tabs[1] 'all')
        $wide = $all.Count / $rows
        $inRow = { param($colour) @(0..($rows - 1) | Where-Object { @($all[($_ * $wide)..(($_ + 1) * $wide - 1)]) -contains $colour }) }
        $labelRows = @(& $inRow $orange.ToArgb()); $bandRows = @(& $inRow $red.ToArgb())
        Assert-True ($labelRows.Count -gt 0 -and $bandRows.Count -gt 0) 'no label or no band'
        Assert-True ($bandRows[0] - $labelRows[-1] -ge 3) "the label ends in row $($labelRows[-1]) and the band starts in row $($bandRows[0])"
        $tabs[1].Item.Group = $null
        $state.TabStrip.Invalidate()
        Pump 150
        # The top edge stays the sign of the active pane, in a group as out of one.
        Assert-Equal $state.TabStrip.AccentColor.ToArgb() (& $pixel $tabs[0] 'top') 'no active line over a grouped pane'
        Assert-Equal $red.ToArgb() (& $pixel $tabs[1] 'foot') 'no tab colour at the foot'
        Set-PSTermTabMark -State $state -Tab $tabs[1] -Name ''
        Pump 150
        Assert-Equal $plain (& $pixel $tabs[1] 'foot') 'the colour stayed after it was taken off'
    }
    finally {
        $state.PaneHost.LayoutSpec = $was
        while ($state.TabStrip.Count) { Close-PSTermTab -State $state -Index 0 -Force }
        Pump 100
    }
}

Test-Case 'the buttons under the list change to icons before a word would break in two' {
    $row = @($state.TreeHost.Parent.Controls | Where-Object { $_ -is [System.Windows.Forms.TableLayoutPanel] })[0]
    $was = $state.Split.SplitterDistance
    try {
        $words = 0; $icons = 0
        for ($w = $was + 150; $w -ge $state.Split.Panel1MinSize; $w -= 2) {
            $state.Split.SplitterDistance = $w
            Pump 1
            foreach ($button in $row.Controls) {
                if ($button.Text.Length -le 1) { $icons++; continue }
                $words++
                $need = [System.Windows.Forms.TextRenderer]::MeasureText($button.Text, $button.Font).Width + 10
                Assert-True ($button.Width -ge $need) "'$($button.Text)' breaks: the button is $($button.Width) wide and needs $need"
            }
        }
        Assert-True ($words -gt 0 -and $icons -gt 0) "words seen $words times, icons $icons"
    }
    finally { $state.Split.SplitterDistance = $was; Pump 100 }
}

Test-Case 'without the Connect to bar the Menu button is on the toolbar, and the bar comes up to be typed in' {
    $settings = Import-PSTermSettings -Root $state.Root
    try {
        $settings.showQuickBar = $false
        Set-PSTermToolbar -State $state -Settings $settings
        Pump 150
        Assert-True (-not $state.TopBar.Visible) 'the bar is still there'
        Assert-True (-not $state.Ribbon.Find('menu').Hidden) 'no Menu button anywhere'
        Enter-PSTermQuickBox -State $state
        Pump 150
        Assert-True ($state.TopBar.Visible -and $state.QuickBox.Focused) 'the box cannot be typed in'
        $state.Tree.Focus() | Out-Null
        Pump 150
        Assert-True (-not $state.TopBar.Visible) 'the bar stayed'
    }
    finally {
        $settings.showQuickBar = $true
        Set-PSTermToolbar -State $state -Settings $settings
        Pump 150
    }
    Assert-True $state.Ribbon.Find('menu').Hidden 'Menu is there twice'
}

Test-Case 'the Connect to box suggests saved names and addresses, forgives a slip, and keeps user@' {
    Reset-Store
    [void](Add-TestProfile 'core-switch-01' '' '10.1.1.1')
    [void](Add-TestProfile 'access-switch' '' '10.9.9.9')
    $source = Get-PSTermSuggestionSource -State $state
    Assert-Equal 'core-switch-01' @(Get-PSTermSuggestions -Source $source -Text 'core')[0].Completion
    Assert-Equal 'core-switch-01' @(Get-PSTermSuggestions -Source $source -Text 'coer-sw')[0].Completion 'two letters swapped'
    Assert-Equal 'access-switch' @(Get-PSTermSuggestions -Source $source -Text '10.9')[0].Completion 'by address'
    Assert-Equal 'admin@10.1.1.1' @(Get-PSTermSuggestions -Source $source -Text 'admin@core')[0].Completion
    Assert-Equal 0 @(Get-PSTermSuggestions -Source $source -Text '10.5.5').Count 'another address is not a slip'
}

Test-Case 'suggestions show under the box, Tab takes the first, and Escape puts the list away' {
    Reset-Store
    [void](Add-TestProfile 'edge-router' '' '10.2.2.2')
    try {
        $state.QuickBox.Focus() | Out-Null
        $state.QuickBox.Text = 'edge'
        Pump 150
        Assert-True $state.Suggest.Visible 'no list'
        Send-QuickKey ([System.Windows.Forms.Keys]::Tab)
        Assert-Equal 'edge-router' $state.QuickBox.Text
        Assert-True (-not $state.Suggest.Visible) 'the list stayed after Tab'
        $state.QuickBox.Text = 'edg'
        Pump 100
        Send-QuickKey ([System.Windows.Forms.Keys]::Down)
        Assert-Equal 0 $state.Suggest.SelectedIndex
        Send-QuickKey ([System.Windows.Forms.Keys]::Escape)
        Assert-True (-not $state.Suggest.Visible) 'Escape left the list'
        Assert-Equal 'edg' $state.QuickBox.Text 'Escape changed the text'
    }
    finally { $state.QuickBox.Text = ''; $state.Suggest.Visible = $false; Reset-Store }
}

Test-Case 'the command palette finds a command that is typed wrong' {
    Assert-True ([PSTerm.Render.FuzzyMatch]::Words('Settings Default user', 'setings')) 'one letter left out'
    Assert-True (-not [PSTerm.Render.FuzzyMatch]::Words('Settings Default user', 'zzzz')) 'anything matches'
    Show-PSTermCommandPalette -State $state
    Pump 200
    $palette = @([System.Windows.Forms.Application]::OpenForms | Where-Object { $_ -ne $form -and $_.Visible }) | Select-Object -Last 1
    try {
        $stack = New-Object System.Collections.Stack; $stack.Push($palette)
        $box = $null; $list = $null
        while ($stack.Count) {
            $c = $stack.Pop()
            if ($c -is [System.Windows.Forms.TextBox]) { $box = $c }
            if ($c -is [System.Windows.Forms.ListBox]) { $list = $c }
            foreach ($k in $c.Controls) { $stack.Push($k) }
        }
        $box.Text = 'setings'
        Pump 100
        Assert-True (@($list.Items) -contains 'Settings') "found: $(@($list.Items) -join ', ')"
    }
    finally { if ($palette -and -not $palette.IsDisposed) { $palette.Close() } }
}

Test-Case 'workspaces: the manager and the side list show what is saved' {
    Reset-Store
    $p = Add-TestProfile 'ws-switch' ''
    $record = [pscustomobject]@{ id = 'quickbar-ws'; name = 'Lab pair'; layout = 'Columns'; panes = @(0, -1); selected = 0; sessions = @([pscustomobject]@{ id = $p.id; name = $p.name }) }
    [void](Save-PSTermWorkspace -Root $state.Root -Workspace $record)
    try {
        $seen = Use-Answer { Show-PSTermWorkspaceManager -State $state } 'Close'
        Assert-True $seen.Done 'no Close button'
        Set-PSTermWorkspaceSidebar -State $state -Visible $true
        Pump 150
        Assert-True $state.WorkspacePanel.Visible 'no side list'
        Assert-True (@($state.WorkspaceListBox.Items | ForEach-Object { $_.Text }) -contains 'Lab pair') 'not listed'
        Assert-Equal 'Standard' ([string]$state.WorkspaceListBox.Items[0].Text)
        Assert-True $state.WorkspaceListBox.Items[0].Marked 'the set in front is not marked'
    }
    finally {
        Set-PSTermWorkspaceSidebar -State $state -Visible $false
        [void](Remove-PSTermWorkspace -Root $state.Root -Id 'quickbar-ws')
    }
}
