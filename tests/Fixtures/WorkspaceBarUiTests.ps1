# Dot-sourced by Run-UiTests.ps1 inside its main try block (it uses that script's helpers, $state, $form and $sandbox).
Write-Host "`nWorkspaces and the snippet buttons" -ForegroundColor Yellow

# Closes every dialog that opens, after noting what it said; -Answer is the button that closes it.
function Invoke-WithDialog {
    param([scriptblock]$Body, [string]$Answer = 'Yes', [string]$Type = '')
    $seen = @{ Titles = @(); Texts = @() }
    $timer = New-Object System.Windows.Forms.Timer
    $timer.Interval = 200
    $timer.Add_Tick({
        foreach ($f in @([System.Windows.Forms.Application]::OpenForms | Where-Object { $_ -ne $form -and $_.Modal })) {
            $seen.Titles += $f.Text
            $stack = New-Object System.Collections.Stack; $stack.Push($f)
            while ($stack.Count) {
                $c = $stack.Pop()
                if ($c -is [System.Windows.Forms.Label]) { $seen.Texts += $c.Text }
                if ($Type -and $c -is [System.Windows.Forms.TextBox]) { $c.Text = $Type }
                foreach ($k in $c.Controls) { $stack.Push($k) }
            }
            $f.DialogResult = [System.Windows.Forms.DialogResult]$Answer
        }
    }.GetNewClosure())
    try { $timer.Start(); & $Body }
    finally { $timer.Stop(); $timer.Dispose() }
    $seen
}
function Close-AllTestTabs {
    while ($state.TabStrip.Count) { Close-PSTermTab -State $state -Index 0 -Force }
    Set-PSTermPaneLayout -State $state -Layout Single
    Pump 200
}
function Add-ShellProfile {
    param([string]$Name)
    $p = Add-TestProfile $Name ''
    $p.type = 'Shell'; $p.shell.commandLine = 'cmd.exe'
    $p
}
function Get-PaneNames {
    @($state.PaneHost.Panes | ForEach-Object { $c = $_; [string]@($state.Tabs | Where-Object { [object]::ReferenceEquals($_.Control, $c) })[0].Profile.name }) -join ','
}

Test-Case 'the snippet bar is off until something is pinned; it takes its room from the panes and gives it back' {
    Reset-Store
    Set-PSTermSnippetBarSettings -State $state -Visible $false
    Assert-True (-not $state.SnippetBar.Visible) 'the bar is shown with nothing asked for'
    $tall = $state.PaneHost.Height
    $first = @(Import-PSTermSnippets -Root $sandbox)[0]
    try {
        Set-PSTermSnippetBarSettings -State $state -Id $first.id -Action Pin
        Pump 200
        Assert-True $state.SnippetBar.Visible 'pinning did not show the bar'
        Assert-Equal 1 $state.SnippetBar.Items.Count
        Assert-True ($state.PaneHost.Bottom -le $state.SnippetBar.Top) "the panes run under the bar ($($state.PaneHost.Bottom) > $($state.SnippetBar.Top))"
        Assert-Equal ($tall - $state.SnippetBar.Height) $state.PaneHost.Height 'the panes did not make room'
        Assert-True (-not $state.SnippetBar.CanSelect) 'a click would take the keyboard from the terminal'
        Switch-PSTermSnippetBar -State $state
        Pump 200
        Assert-Equal $tall $state.PaneHost.Height 'the room did not come back'
        Assert-True (-not (Import-PSTermSettings -Root $sandbox).snippetBarVisible) 'hidden was not remembered'
    }
    finally { Set-PSTermSnippetBarSettings -State $state -Id $first.id -Action Unpin; Set-PSTermSnippetBarSettings -State $state -Visible $false }
}

Test-Case 'a snippet button sends to the active tab the way the menu does, with its question' {
    Reset-Store
    Close-AllTestTabs
    $path = Get-PSTermSnippetPath -Root $sandbox
    [void](Save-PSTermSnippets -Root $sandbox -Snippet @([pscustomobject]@{ id = 'btn1'; name = 'Marker'; text = 'echo button-%RANDOM%-marker' }))
    try {
        Set-PSTermSnippetBarSettings -State $state -Id 'btn1' -Action Pin
        Assert-True (-not $state.SnippetBar.CanSend) 'the button is live with no tab'
        $tab = New-PSTermSessionTab -State $state -Profile (Add-ShellProfile 'bar1')
        Assert-True (Wait-Until { $tab.Control.BytesFed -gt 0 } 10000) 'the shell said nothing'
        Pump 500
        Update-PSTermStatus -State $state
        Assert-True $state.SnippetBar.CanSend 'the button is dimmed with a tab'
        $tab.Control.Focus() | Out-Null
        $said = Invoke-WithDialog -Answer 'No' { $state.SnippetBar.Press($state.SnippetBar.Items[0]) }
        Assert-Equal 'Marker' ($said.Titles -join ',') 'the button did not ask as the menu does'
        Assert-True (($said.Texts -join ' ') -match 'Send 1 line to') ($said.Texts -join ' ')
        $before = $tab.Control.BytesFed
        $said = Invoke-WithDialog -Answer 'Yes' { $state.SnippetBar.Press($state.SnippetBar.Items[0]) }
        Assert-True ($state.StatusLeft.Text -match "Sent 'Marker'") $state.StatusLeft.Text
        Assert-True (Wait-Until { $tab.Control.BytesFed -gt $before } 8000) 'nothing came back'
    }
    finally {
        Close-AllTestTabs
        Set-PSTermSnippetBarSettings -State $state -Id 'btn1' -Action Unpin
        Set-PSTermSnippetBarSettings -State $state -Visible $false
        Remove-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue
    }
}

Test-Case 'buttons that do not fit are behind More, none is cut off, and the menus offer edit, unpin and order' {
    $path = Get-PSTermSnippetPath -Root $sandbox
    $many = @(1..30 | ForEach-Object { [pscustomobject]@{ id = "m$_"; name = "A rather long snippet name number $_"; text = "show $_" } })
    [void](Save-PSTermSnippets -Root $sandbox -Snippet $many)
    $settings = Import-PSTermSettings -Root $sandbox
    try {
        $settings.snippetButtons = @($many | ForEach-Object { $_.id })
        $settings.snippetBarVisible = $true
        Save-PSTermSettings -Root $sandbox -Settings $settings
        Update-PSTermSnippetBar -State $state
        Pump 200
        $bar = $state.SnippetBar
        $hidden = @($bar.HiddenItems())
        Assert-True ($hidden.Count -gt 0) 'everything fits, so nothing was tested'
        foreach ($item in $bar.Items) {
            $r = $bar.ItemBounds($item.Key)
            if ($r.Width -gt 0) { Assert-True ($r.Right -le $bar.MoreBounds.Left -and $r.Bottom -le $bar.Height) "$($item.Text) is cut off" }
        }
        Assert-True ($bar.MoreBounds.Right -le $bar.Width) 'More is cut off'
        $more = New-PSTermSnippetBarMoreMenu -State $state
        Assert-Equal $hidden.Count $more.Items.Count
        $more.Dispose()

        $menu = New-PSTermSnippetBarMenu -State $state -Id 'm2'
        $texts = @($menu.Items | ForEach-Object { $_.Text })
        foreach ($want in 'Edit snippet...', 'Unpin from bar', 'Move left', 'Move right', 'Hide snippet buttons') { Assert-True ($texts -contains $want) "no '$want'" }
        @($menu.Items | Where-Object { $_.Text -eq 'Move left' })[0].PerformClick()
        Assert-Equal 'm2' $state.SnippetBar.Items[0].Key
        $menu.Dispose()
        $menu = New-PSTermSnippetBarMenu -State $state -Id 'm2'
        Assert-True (-not @($menu.Items | Where-Object { $_.Text -eq 'Move left' })[0].Enabled) 'the first button can move left'
        @($menu.Items | Where-Object { $_.Text -eq 'Unpin from bar' })[0].PerformClick()
        Assert-Equal 'm1' $state.SnippetBar.Items[0].Key
        Assert-Equal 29 $state.SnippetBar.Items.Count
        $menu.Dispose()
    }
    finally {
        $settings = Import-PSTermSettings -Root $sandbox
        $settings.snippetButtons = @(); $settings.snippetBarVisible = $false
        Save-PSTermSettings -Root $sandbox -Settings $settings
        Update-PSTermSnippetBar -State $state
        Remove-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue
    }
}

Test-Case 'a workspace is switched to and back; what is open stays running out of sight, and opens again as saved' {
    Reset-Store
    Close-AllTestTabs
    Remove-Item -LiteralPath (Get-PSTermWorkspacePath -Root $sandbox) -Force -ErrorAction SilentlyContinue
    try {
        foreach ($name in 'ws-a', 'ws-b', 'ws-c') { [void](New-PSTermSessionTab -State $state -Profile (Add-ShellProfile $name)) }
        $items = @($state.TabStrip.Items)
        [void](New-PSTermTabGroup -State $state -Items @($items[0], $items[1]) -Title 'Pair')
        Set-PSTermPaneLayout -State $state -Layout Columns
        Pump 300
        $panes = Get-PaneNames
        $active = [string](Get-PSTermActiveTab -State $state).Profile.name
        $said = Invoke-WithDialog -Answer 'OK' -Type 'Test bench' { Invoke-PSTermSaveWorkspace -State $state }
        Assert-Equal 'Save workspace' ($said.Titles -join ',')
        $saved = @(Import-PSTermWorkspaces -Root $sandbox)
        Assert-Equal 'Test bench' $saved[0].name

        Close-AllTestTabs
        Open-PSTermWorkspace -State $state -Id $saved[0].id
        Pump 300
        Assert-Equal 3 $state.Tabs.Count
        Assert-Equal 'c(p,p)' $state.PaneHost.LayoutSpec
        Assert-Equal $panes (Get-PaneNames) 'the panes show other sessions'
        Assert-Equal $active ([string](Get-PSTermActiveTab -State $state).Profile.name)
        Assert-Equal 'Pair' (@($state.TabStrip.Groups | ForEach-Object { $_.Title }) -join ',')

        # Back to the standard tabs: the workspace's sessions stay, out of the tab row, and come back as left.
        Open-PSTermWorkspace -State $state -Id ''
        Pump 200
        Assert-Equal 0 $state.TabStrip.Count 'the workspace tabs are still in the row'
        Assert-Equal 3 $state.Tabs.Count 'switching closed a session'
        Assert-Equal 'p' $state.PaneHost.LayoutSpec 'the standard layout was not restored'
        [void](New-PSTermSessionTab -State $state -Profile (Add-ShellProfile 'ws-std'))
        Open-PSTermWorkspace -State $state -Id $saved[0].id
        Pump 200
        Assert-Equal 3 $state.TabStrip.Count 'switching again opened the sessions twice'
        Assert-Equal 4 $state.Tabs.Count
        Assert-Equal $panes (Get-PaneNames) 'the panes show other sessions'
        Assert-Equal 'ws-std' (@(Get-PSTermWorkspaceItems -State $state -Id '' | ForEach-Object { $_.Title }) -join ',')

        # A connection that was deleted is left out and named, when the workspace is opened anew.
        [void](Invoke-WithDialog -Answer 'Yes' { Close-PSTermWorkspaceSessions -State $state -Id $saved[0].id })
        Assert-Equal 1 $state.Tabs.Count
        Assert-Equal 1 $state.TabStrip.Count 'not back at the standard tabs'
        $state.Store.profiles = @($state.Store.profiles | Where-Object { $_.name -ne 'ws-b' })
        $said = Invoke-WithDialog -Answer 'OK' { Open-PSTermWorkspace -State $state -Id $saved[0].id }
        Assert-Equal 3 $state.Tabs.Count
        Assert-True (($said.Texts -join ' ') -match 'no longer in the connection list: ws-b') ($said.Texts -join ' ')

        $menu = New-PSTermMenu -Theme $state.Theme
        Add-PSTermWorkspaceSubmenu -State $state -Menu $menu
        $entries = @($menu.Items[0].DropDownItems | ForEach-Object { $_.Text })
        foreach ($want in 'Test bench', 'Save as a workspace...', 'Save over', 'Rename', 'Delete') { Assert-True ($entries -contains $want) "no '$want' in $($entries -join ', ')" }
        $menu.Dispose()
        $commands = @(Get-PSTermWorkspaceCommands -State $state | ForEach-Object { $_.Title })
        Assert-True ($commands -contains 'Switch to workspace: Test bench') ($commands -join ', ')

        [void](Invoke-WithDialog -Answer 'No' { Invoke-PSTermRemoveWorkspace -State $state -Id $saved[0].id })
        Assert-Equal 1 @(Import-PSTermWorkspaces -Root $sandbox).Count 'deleted without a yes'
        [void](Invoke-WithDialog -Answer 'Yes' { Invoke-PSTermRemoveWorkspace -State $state -Id $saved[0].id })
        Assert-Equal 0 @(Import-PSTermWorkspaces -Root $sandbox).Count
        Assert-Equal '' (Get-PSTermWorkspaceId -State $state)
        Assert-Equal 3 $state.TabStrip.Count 'the sessions of a deleted workspace are not in the standard tabs'
    }
    finally {
        Open-PSTermWorkspace -State $state -Id ''
        Close-AllTestTabs
    }
}
