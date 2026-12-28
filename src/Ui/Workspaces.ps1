<#
.SYNOPSIS
    Named workspaces in the window: sets of tabs to switch between, the list beside the terminals, and
    the menu and palette entries. The file behind them is src/Workspaces.ps1.

.DESCRIPTION
    The tab row shows one set at a time: the standard one (Id '') or a workspace. Switching hides the set
    in front, with its sessions still running, and shows the other; a workspace with nothing open yet
    opens what was saved in it. Every tab stays in $State.Tabs, whichever set it is in.
#>

Set-StrictMode -Version Latest

function Get-PSTermWorkspaceList {
    <# The workspaces for a menu: Items, and Problem when the file could not be read. #>
    param([Parameter(Mandatory)]$State)
    $items = @()
    $problem = ''
    try { $items = @(Import-PSTermWorkspaces -Root $State.Root) }
    catch { $problem = $_.Exception.Message }
    [pscustomobject]@{ Items = $items; Problem = $problem }
}

function Get-PSTermWorkspaceById {
    <# Read again when it is used: another PC may have changed it since the menu was made. #>
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)][string]$Id)
    $list = Get-PSTermWorkspaceList -State $State
    if ($list.Problem) {
        [void](Show-PSTermMessage -Theme $State.Theme -Owner $State.Form -Title 'Workspaces' -Level Danger -Message "The workspaces could not be read.`r`n`r`n$($list.Problem)")
        return
    }
    $one = @($list.Items | Where-Object { [string]$_.id -eq $Id }) | Select-Object -First 1
    if (-not $one) { Set-PSTermStatusMessage -State $State -Message 'That workspace no longer exists.' -Level Warning; return }
    $one
}

function New-PSTermWorkspaceSnapshot {
    <# What is open now, as a workspace of this name. #>
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)][string]$Name)

    $listed = @(Get-PSTermListedTabs -State $State)
    $entries = @(Get-PSTermOpenSessionList -State $State)
    $sessions = @(for ($i = 0; $i -lt $entries.Count; $i++) { ConvertTo-PSTermWorkspaceSession -Entry $entries[$i] -Name ([string]$listed[$i].Profile.name) })

    $indexOf = {
        param($control)
        for ($j = 0; $j -lt $listed.Count; $j++) { if ($control -and [object]::ReferenceEquals($listed[$j].Control, $control)) { return $j } }
        -1
    }
    $panes = @(foreach ($control in @($State.PaneHost.Panes)) { & $indexOf $control })
    $active = Get-PSTermActiveTab -State $State
    $selected = $(if ($active) { & $indexOf $active.Control } else { -1 })

    [pscustomobject]@{
        id       = [guid]::NewGuid().ToString('N')
        name     = $Name.Trim()
        layout   = [string]$State.PaneHost.LayoutSpec
        panes    = $panes
        selected = [Math]::Max(0, $selected)
        sessions = $sessions
    }
}

function Get-PSTermWorkspaceNames {
    <# The names of the sessions a workspace opens, in their order. #>
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)]$Workspace)
    foreach ($one in @($Workspace.sessions)) {
        if (-not $one) { continue }
        if ($one.PSObject.Properties['id'] -and $one.id) {
            $profile = Get-PSTermProfileById -Store $State.Store -Id ([string]$one.id)
            if ($profile) { [string]$profile.name }
            else { "$(if ($one.PSObject.Properties['name'] -and $one.name) { [string]$one.name } else { 'a connection' }) (deleted)" }
        }
        elseif ($one.PSObject.Properties['profileJson']) {
            try { [string]($one.profileJson | ConvertFrom-Json).name } catch { '?' }
        }
    }
}

function Get-PSTermWorkspaceSummary {
    <# The tooltip of a workspace: what it opens. #>
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)]$Workspace)

    $names = @(Get-PSTermWorkspaceNames -State $State -Workspace $Workspace)
    $text = "$($names.Count) session$(if ($names.Count -ne 1) { 's' })"
    $layout = ''
    try {
        $spec = Get-PSTermLayoutSpec -Layout ([string]$Workspace.layout)
        if ($spec -ne 'p') {
            $preset = @(Get-PSTermPaneLayouts | Where-Object { (Get-PSTermLayoutSpec -Layout $_[0]) -eq $spec }) | Select-Object -First 1
            $layout = $(if ($preset) { ", $($preset[1].ToLowerInvariant())" } else { ', split view' })
        }
    }
    catch { }
    $shown = @($names | Select-Object -First 12)
    if ($names.Count -gt $shown.Count) { $shown += "and $($names.Count - $shown.Count) more" }
    "$text$layout`r`n$($shown -join "`r`n")"
}

function Get-PSTermWorkspaceId {
    <# The workspace whose tabs are in front; '' for the standard set. #>
    param([Parameter(Mandatory)]$State)
    if ($State.PSObject.Properties['WorkspaceId']) { [string]$State.WorkspaceId } else { '' }
}

function Get-PSTermWorkspaceLabel {
    <# The name of the workspace in front, for the window title; '' for the standard set. #>
    param([Parameter(Mandatory)]$State)
    if (Get-PSTermWorkspaceId -State $State) { [string]$State.WorkspaceName } else { '' }
}

function Get-PSTermWorkspaceItems {
    <# The tabs of a set, in front or not. #>
    param([Parameter(Mandatory)]$State, [AllowEmptyString()][string]$Id)
    if ($Id -eq (Get-PSTermWorkspaceId -State $State)) { return @($State.TabStrip.Items) }
    if ($State.PSObject.Properties['WorkspaceSets'] -and $State.WorkspaceSets.ContainsKey($Id)) { return @($State.WorkspaceSets[$Id].Items) }
    @()
}

function Get-PSTermItemTab {
    param([Parameter(Mandatory)]$State, $Item)
    if ($Item) { @($State.Tabs | Where-Object { [object]::ReferenceEquals($_.Item, $Item) }) | Select-Object -First 1 }
}

function Switch-PSTermWorkspaceView {
    <#
    .SYNOPSIS
        Put the tabs in front away, sessions running, and bring another set to the front, as it was left.
        A set that was never shown comes up empty.
    #>
    param([Parameter(Mandatory)]$State, [AllowEmptyString()][string]$Id, [string]$Name = '')

    $from = Get-PSTermWorkspaceId -State $State
    if ($Id -eq $from) { return }
    $strip = $State.TabStrip
    $paneHost = $State.PaneHost

    $shown = @(foreach ($control in @($paneHost.Panes)) {
        $tab = @($State.Tabs | Where-Object { [object]::ReferenceEquals($_.Control, $control) }) | Select-Object -First 1
        if ($control -and $tab) { $tab.Item } else { $null }
    })
    $State.WorkspaceSets[$from] = [pscustomobject]@{
        Name       = $(if ($from) { [string]$State.WorkspaceName } else { '' })
        Items      = @($strip.Items)
        Selected   = $strip.SelectedItem
        Layout     = [string]$paneHost.LayoutSpec
        Panes      = $shown
        ActivePane = $paneHost.ActivePane
    }

    $next = $null
    if ($State.WorkspaceSets.ContainsKey($Id)) { $next = $State.WorkspaceSets[$Id]; $State.WorkspaceSets.Remove($Id) }
    $State.WorkspaceId = $Id
    $State.WorkspaceName = $(if ($Name) { $Name } elseif ($next) { $next.Name } else { '' })

    # Emptied first, so that no terminal of the set being left is carried into the new arrangement.
    $paneHost.SetPanes($null, $null)
    $State.Panes = @()
    $paneHost.LayoutSpec = $(if ($next) { $next.Layout } else { 'p' })
    if ($next) {
        $strip.Replace([PSTerm.Render.TabStripItem[]]@($next.Items), $next.Selected)
        for ($i = 0; $i -lt @($next.Panes).Count -and $i -lt $paneHost.PaneCount; $i++) {
            $tab = Get-PSTermItemTab -State $State -Item @($next.Panes)[$i]
            if ($tab) { $paneHost.SetPane($i, $tab.Control, $tab.Item) }
        }
        $paneHost.ActivePane = $next.ActivePane
    }
    else { $strip.Replace([PSTerm.Render.TabStripItem[]]@(), $null) }
    Show-PSTermTabContent -State $State
    Update-PSTermStartPage -State $State
    Update-PSTermPortMarks -State $State
}

function Open-PSTermWorkspace {
    <#
    .SYNOPSIS
        Switch to a workspace ('' for the standard tabs). What was in front is hidden, not closed. A
        workspace with no tab open gets the sessions saved in it, in their tab groups and split layout.
    #>
    param([Parameter(Mandatory)]$State, [AllowEmptyString()][string]$Id = '')

    if (-not $State.PSObject.Properties['WorkspaceId']) { return }
    if (-not $Id) {
        if (-not (Get-PSTermWorkspaceId -State $State)) { return }
        Switch-PSTermWorkspaceView -State $State -Id ''
        Set-PSTermStatusMessage -State $State -Message 'Back to the standard tabs.'
        return
    }
    $running = @(Get-PSTermWorkspaceItems -State $State -Id $Id).Count
    if ($running) {
        if ($Id -ne (Get-PSTermWorkspaceId -State $State)) {
            Switch-PSTermWorkspaceView -State $State -Id $Id
            Set-PSTermStatusMessage -State $State -Message "Workspace '$($State.WorkspaceName)'."
        }
        return
    }

    $workspace = Get-PSTermWorkspaceById -State $State -Id $Id
    if (-not $workspace) { return }
    $name = [string]$workspace.name
    $sessions = @($workspace.sessions | Where-Object { $_ })

    $count = @($sessions | Where-Object {
        ($_.PSObject.Properties['profileJson'] -and $_.profileJson) -or
            ($_.PSObject.Properties['id'] -and $_.id -and (Get-PSTermProfileById -Store $State.Store -Id ([string]$_.id)))
    }).Count
    if ($count -gt 10) {
        $answer = Show-PSTermMessage -Theme $State.Theme -Owner $State.Form -Title 'Connect' -Buttons YesNo -YesText "Open $count" -NoText 'Cancel' -Level Warning `
            -Message "Open $count connections at once?`r`n`r`nEach gets a tab of its own and logs in."
        if ($answer -ne 'Yes') { return }
    }

    Switch-PSTermWorkspaceView -State $State -Id $Id -Name $name
    # The list shows where one is, and the way back.
    Set-PSTermWorkspaceSidebar -State $State -Visible $true
    if (-not $sessions.Count) {
        Set-PSTermStatusMessage -State $State -Message "Workspace '$name' is empty. Open connections, then press Save in the workspace list to keep them in it."
        return
    }
    $result = Open-PSTermSessionEntries -State $State -Entry $sessions

    if ($result.Opened) {
        $spec = ''
        try { $spec = Get-PSTermLayoutSpec -Layout ([string]$workspace.layout) } catch { }
        if ($spec) { $State.PaneHost.LayoutSpec = $spec }
        Show-PSTermTabContent -State $State
        $tabs = $result.Tabs
        if ($spec -and $spec -ne 'p') {
            $panes = @($workspace.panes)
            for ($i = 0; $i -lt $panes.Count -and $i -lt $State.PaneHost.PaneCount; $i++) {
                $k = [int]$panes[$i]
                if ($k -ge 0 -and $k -lt $tabs.Count -and $tabs[$k]) { $State.PaneHost.SetPane($i, $tabs[$k].Control, $tabs[$k].Item) }
            }
        }
        $k = [int]$workspace.selected
        $chosen = $(if ($k -ge 0 -and $k -lt $tabs.Count -and $tabs[$k]) { $tabs[$k] } else { @($tabs | Where-Object { $_ })[0] })
        $pane = $State.PaneHost.IndexOfPane($chosen.Control)
        if ($pane -ge 0) { $State.PaneHost.ActivePane = $pane }
        $State.TabStrip.SelectedIndex = $State.TabStrip.IndexOf($chosen.Item)
        Show-PSTermTabContent -State $State
        $State.TabStrip.GatherShown()
    }

    $said = "Workspace '$name': opened $($result.Opened) session$(if ($result.Opened -ne 1) { 's' })."
    $trouble = @()
    if ($result.Missing.Count) {
        $trouble += "Skipped, no longer in the connection list: $($result.Missing -join ', ')."
    }
    if ($result.Failed) { $trouble += "$($result.Failed) could not be opened: $($result.Why)" }
    if ($trouble.Count) {
        Set-PSTermStatusMessage -State $State -Message "$said $($trouble -join ' ')" -Level Warning
        [void](Show-PSTermMessage -Theme $State.Theme -Owner $State.Form -Title 'Workspace' -Level Warning -Message "$said`r`n`r`n$($trouble -join "`r`n`r`n")")
    }
    else { Set-PSTermStatusMessage -State $State -Message $said }
}

function Close-PSTermWorkspaceSessions {
    <# End the sessions of a workspace, in front or not, after one question. #>
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)][string]$Id)

    $tabs = @(Get-PSTermWorkspaceItems -State $State -Id $Id | ForEach-Object { Get-PSTermItemTab -State $State -Item $_ })
    if (-not $tabs.Count) { return }
    $live = @($tabs | Where-Object { -not $_.Closed }).Count
    if ($live) {
        $answer = Show-PSTermMessage -Theme $State.Theme -Owner $State.Form -Title 'Close workspace' -Buttons YesNo -YesText 'Close them' -NoText 'Keep open' `
            -Message "$(Format-PSTermCount $live 'session is' 'sessions are') still connected. Close $(if ($live -eq 1) { 'it' } else { 'them' })?"
        if ($answer -ne 'Yes') { return }
    }
    if ($Id -eq (Get-PSTermWorkspaceId -State $State)) { Switch-PSTermWorkspaceView -State $State -Id '' }
    foreach ($tab in $tabs) { Remove-PSTermSessionTab -State $State -Tab $tab }
    $State.WorkspaceSets.Remove($Id)
    Update-PSTermPortMarks -State $State
    Update-PSTermWorkspaceRows -State $State
}

function Invoke-PSTermSaveWorkspace {
    <# Ask for a name and save what is open under it. #>
    param([Parameter(Mandatory)]$State)

    $count = @(Get-PSTermListedTabs -State $State).Count
    if ($count -eq 0) { Set-PSTermStatusMessage -State $State -Message 'Open the sessions first, then save them as a workspace.' -Level Warning; return }


    $name = ''
    while ($true) {
        $answer = Show-PSTermInputDialog -State $State -Title 'Save workspace' -Value $name `
            -Prompt "Name for the $count open session$(if ($count -ne 1) { 's' }), with tab groups and split layout:" `
            -Tip 'Passwords are not part of a workspace: a saved connection logs in as it always does.'
        if (-not $answer) { return }
        $name = $answer.Value.Trim()
        $bad = Test-PSTermWorkspaceName -Name $name
        if (-not $bad) { break }
        [void](Show-PSTermMessage -Theme $State.Theme -Owner $State.Form -Title 'Save workspace' -Level Warning -Message $bad)
    }

    try {
        $snapshot = New-PSTermWorkspaceSnapshot -State $State -Name $name
        if ((Save-PSTermWorkspace -Root $State.Root -Workspace $snapshot) -eq 'taken') {
            $answer = Show-PSTermMessage -Theme $State.Theme -Owner $State.Form -Title 'Save workspace' -Buttons YesNo -YesText 'Replace' -NoText 'Cancel' `
                -Message "A workspace called '$name' already exists. Replace it with what is open now?"
            if ($answer -ne 'Yes') { return }
            [void](Save-PSTermWorkspace -Root $State.Root -Workspace $snapshot -Replace)
        }
        Set-PSTermStatusMessage -State $State -Message "Saved workspace '$name' ($(Format-PSTermCount $count 'session'))."
        Update-PSTermWorkspaceSidebar -State $State
    }
    catch { [void](Show-PSTermMessage -Theme $State.Theme -Owner $State.Form -Title 'Save workspace' -Level Danger -Message "The workspace was not saved.`r`n`r`n$($_.Exception.Message)") }
}

function Invoke-PSTermNewWorkspace {
    <# An empty workspace of a new name, brought to the front to be filled. #>
    param([Parameter(Mandatory)]$State)

    $name = ''
    while ($true) {
        $answer = Show-PSTermInputDialog -State $State -Title 'New workspace' -Prompt 'New empty workspace name:' -Value $name
        if (-not $answer) { return }
        $name = $answer.Value.Trim()
        $bad = Test-PSTermWorkspaceName -Name $name
        if (-not $bad) {
            try {
                $record = [pscustomobject]@{ id = [guid]::NewGuid().ToString('N'); name = $name; layout = 'p'; panes = @(-1); selected = 0; sessions = @() }
                if ((Save-PSTermWorkspace -Root $State.Root -Workspace $record) -eq 'saved') {
                    Update-PSTermWorkspaceSidebar -State $State
                    Open-PSTermWorkspace -State $State -Id $record.id
                    return
                }
                $bad = "A workspace called '$name' already exists. Choose another name."
            }
            catch { $bad = "The workspace was not made.`r`n`r`n$($_.Exception.Message)" }
        }
        [void](Show-PSTermMessage -Theme $State.Theme -Owner $State.Form -Title 'New workspace' -Level Warning -Message $bad)
    }
}

function Invoke-PSTermOverwriteWorkspace {
    <# Put what is open now into a saved workspace. #>
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)][string]$Id)

    $workspace = Get-PSTermWorkspaceById -State $State -Id $Id
    if (-not $workspace) { return }
    $name = [string]$workspace.name
    $count = @(Get-PSTermListedTabs -State $State).Count
    if ($count -eq 0) { Set-PSTermStatusMessage -State $State -Message 'Nothing is open, so there is nothing to save over the workspace.' -Level Warning; return }
    $answer = Show-PSTermMessage -Theme $State.Theme -Owner $State.Form -Title 'Save over workspace' -Buttons YesNo -YesText 'Save over' -NoText 'Cancel' `
        -Message "Save $(Format-PSTermCount $count 'open session') over '$name'?`r`n`r`nWhat it held before is replaced."
    if ($answer -ne 'Yes') { return }
    try {
        $name = Update-PSTermWorkspaceSessions -Root $State.Root -Id $Id -Workspace (New-PSTermWorkspaceSnapshot -State $State -Name $name)
        Set-PSTermStatusMessage -State $State -Message "Saved workspace '$name' ($(Format-PSTermCount $count 'session'))."
        Update-PSTermWorkspaceSidebar -State $State
    }
    catch { [void](Show-PSTermMessage -Theme $State.Theme -Owner $State.Form -Title 'Save over workspace' -Level Danger -Message "The workspace was not saved.`r`n`r`n$($_.Exception.Message)") }
}

function Invoke-PSTermRenameWorkspace {
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)][string]$Id)

    $workspace = Get-PSTermWorkspaceById -State $State -Id $Id
    if (-not $workspace) { return }
    $name = [string]$workspace.name
    while ($true) {
        $answer = Show-PSTermInputDialog -State $State -Title 'Rename workspace' -Prompt 'New workspace name:' -Value $name
        if (-not $answer) { return }
        $name = $answer.Value.Trim()
        $bad = Test-PSTermWorkspaceName -Name $name
        if (-not $bad) {
            try { $done = Rename-PSTermWorkspace -Root $State.Root -Id $Id -Name $name }
            catch { $done = ''; $bad = "The workspace was not renamed.`r`n`r`n$($_.Exception.Message)" }
            if ($done -eq 'renamed') {
                if ($State.PSObject.Properties['WorkspaceId']) {
                    if ($Id -eq $State.WorkspaceId) { $State.WorkspaceName = $name; Update-PSTermStatus -State $State }
                    elseif ($State.WorkspaceSets.ContainsKey($Id)) { $State.WorkspaceSets[$Id].Name = $name }
                }
                Update-PSTermWorkspaceSidebar -State $State; Set-PSTermStatusMessage -State $State -Message "The workspace is now called '$name'."; return }
            if ($done -eq 'gone') { Set-PSTermStatusMessage -State $State -Message 'That workspace no longer exists.' -Level Warning; return }
            if ($done -eq 'taken') { $bad = "A workspace called '$name' already exists. Choose another name." }
        }
        [void](Show-PSTermMessage -Theme $State.Theme -Owner $State.Form -Title 'Rename workspace' -Level Warning -Message $bad)
    }
}

function Invoke-PSTermRemoveWorkspace {
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)][string]$Id)

    $workspace = Get-PSTermWorkspaceById -State $State -Id $Id
    if (-not $workspace) { return }
    $name = [string]$workspace.name
    $answer = Show-PSTermMessage -Theme $State.Theme -Owner $State.Form -Title 'Delete workspace' -Buttons YesNo -YesText 'Delete' -NoText 'Cancel' -Level Warning `
        -Message "Delete the workspace '$name'?`r`n`r`nThe connections in it stay.$(if (@(Get-PSTermWorkspaceItems -State $State -Id $Id).Count) { ' Its open sessions move to the standard tabs.' })"
    if ($answer -ne 'Yes') { return }
    try {
        [void](Remove-PSTermWorkspace -Root $State.Root -Id $Id)
        # Nothing that is running is closed: it goes back to the standard set.
        if ($State.PSObject.Properties['WorkspaceId']) {
            $moving = @(Get-PSTermWorkspaceItems -State $State -Id $Id)
            if ($Id -eq $State.WorkspaceId) { Switch-PSTermWorkspaceView -State $State -Id '' }
            if ($moving.Count) {
                if (Get-PSTermWorkspaceId -State $State) { $State.WorkspaceSets[''].Items = @($State.WorkspaceSets[''].Items) + $moving }
                else { $State.TabStrip.Replace([PSTerm.Render.TabStripItem[]](@($State.TabStrip.Items) + $moving), $State.TabStrip.SelectedItem); Show-PSTermTabContent -State $State }
            }
            $State.WorkspaceSets.Remove($Id)
        }
        Set-PSTermStatusMessage -State $State -Message "Deleted the workspace '$name'."
        Update-PSTermWorkspaceSidebar -State $State
    }
    catch { [void](Show-PSTermMessage -Theme $State.Theme -Owner $State.Form -Title 'Delete workspace' -Level Danger -Message "The workspace was not deleted.`r`n`r`n$($_.Exception.Message)") }
}

function Add-PSTermWorkspaceSubmenu {
    <# A "Workspaces" entry: open one by its name, and save, rename or delete them. #>
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)]$Menu)

    $top = $Menu.Items.Add('Workspaces')
    $top.ToolTipText = 'Switch between sets of sessions. Each has its own tabs; the others keep running out of sight.'
    Set-PSTermSubMenu -Menu $Menu -Item $top -Theme $State.Theme
    Add-PSTermWorkspaceEntries -State $State -Menu $Menu -Items $top.DropDownItems
}

function Show-PSTermWorkspaceDropDown {
    <# The toolbar's Workspaces drop-down: the same entries as Menu > Workspaces. #>
    param([Parameter(Mandatory)]$State, [System.Drawing.Point]$Location)

    $menu = New-PSTermMenu -Theme $State.Theme
    Add-PSTermWorkspaceEntries -State $State -Menu $menu -Items $menu.Items
    $menu.Show($Location)
}

function Add-PSTermWorkspaceEntries {
    <# Switching, managing, showing the list and saving, into the items of a menu or of a submenu of it. #>
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)]$Menu, [Parameter(Mandatory)]$Items)

    $list = Get-PSTermWorkspaceList -State $State
    if ($list.Problem) {
        $none = $Items.Add('Workspaces could not be read')
        $none.Enabled = $false
        $none.ToolTipText = $list.Problem
    }
    elseif ($list.Items.Count -eq 0) {
        $none = $Items.Add('No workspaces saved yet')
        $none.Enabled = $false
    }
    $current = Get-PSTermWorkspaceId -State $State
    $standard = $Items.Add('Standard tabs')
    $standard.Checked = (-not $current)
    $standard.ToolTipText = 'The tabs outside any workspace.'
    $standard.Add_Click({ Open-PSTermWorkspace -State $State -Id '' }.GetNewClosure())
    foreach ($workspace in $list.Items) {
        $id = [string]$workspace.id
        $item = $Items.Add(([string]$workspace.name).Replace('&', '&&'))
        $item.Checked = ($id -eq $current)
        $item.ToolTipText = Get-PSTermWorkspaceSummary -State $State -Workspace $workspace
        $item.Add_Click({ Open-PSTermWorkspace -State $State -Id $id }.GetNewClosure())
    }
    [void]$Items.Add('-')

    $manage = $Items.Add('Manage workspaces...')
    $manage.ToolTipText = 'All saved workspaces with a preview of each.'
    $manage.Add_Click({ Show-PSTermWorkspaceManager -State $State }.GetNewClosure())
    $shown = [bool]($State.PSObject.Properties['WorkspacePanel'] -and $State.WorkspacePanel -and $State.WorkspaceShown)
    $side = $Items.Add('Show workspace list')
    $side.Checked = $shown
    $side.ToolTipText = 'A narrow list of the workspaces beside the terminals.'
    $side.Add_Click({ Set-PSTermWorkspaceSidebar -State $State -Visible (-not $shown) -Save }.GetNewClosure())

    $open = @(Get-PSTermListedTabs -State $State).Count -gt 0
    $new = $Items.Add('New workspace...')
    $new.ToolTipText = 'An empty set of tabs under a name.'
    $new.Add_Click({ Invoke-PSTermNewWorkspace -State $State }.GetNewClosure())
    $save = $Items.Add('Save as a workspace...')
    $save.Enabled = $open
    $save.ToolTipText = $(if ($open) { 'The open sessions, their tab groups and the split layout, under a name.' } else { 'Open the sessions first.' })
    $save.Add_Click({ Invoke-PSTermSaveWorkspace -State $State }.GetNewClosure())
    if ($list.Items.Count -eq 0) { return }

    $actions = @(
        @('Save over', 'Replace what a workspace holds with the open sessions.', $open, { param($s, $i) Invoke-PSTermOverwriteWorkspace -State $s -Id $i }),
        @('Rename', 'Give a workspace another name.', $true, { param($s, $i) Invoke-PSTermRenameWorkspace -State $s -Id $i }),
        @('Delete', 'Remove a workspace. Its connections stay.', $true, { param($s, $i) Invoke-PSTermRemoveWorkspace -State $s -Id $i })
    )
    foreach ($action in $actions) {
        $sub = $Items.Add([string]$action[0])
        $sub.ToolTipText = [string]$action[1]
        $sub.Enabled = [bool]$action[2]
        Set-PSTermSubMenu -Menu $Menu -Item $sub -Theme $State.Theme
        foreach ($workspace in $list.Items) {
            $id = [string]$workspace.id
            $run = $action[3]
            $item = $sub.DropDownItems.Add(([string]$workspace.name).Replace('&', '&&'))
            $item.ToolTipText = Get-PSTermWorkspaceSummary -State $State -Workspace $workspace
            $item.Add_Click({ & $run $State $id }.GetNewClosure())
        }
    }
}

function Get-PSTermWorkspaceCommands {
    <# The command palette's entries: Title, Hint and Action. #>
    param([Parameter(Mandatory)]$State)

    $make = {
        param($title, $hint, [scriptblock]$action)
        [pscustomobject]@{ Title = $title; Hint = $hint; Action = $action }
    }
    $list = Get-PSTermWorkspaceList -State $State
    foreach ($workspace in $list.Items) {
        $id = [string]$workspace.id
        $n = @($workspace.sessions).Count
        & $make "Switch to workspace: $($workspace.name)" "$n session$(if ($n -ne 1) { 's' })" { Open-PSTermWorkspace -State $State -Id $id }.GetNewClosure()
    }
    if (Get-PSTermWorkspaceId -State $State) { & $make 'Switch to standard tabs' 'Leave workspace; its sessions keep running' { Open-PSTermWorkspace -State $State -Id '' }.GetNewClosure() }
    & $make 'New workspace...' 'An empty set of tabs' { Invoke-PSTermNewWorkspace -State $State }.GetNewClosure()
    & $make 'Save as a workspace...' 'Open sessions, groups and layout' { Invoke-PSTermSaveWorkspace -State $State }.GetNewClosure()
    & $make 'Manage workspaces...' 'All of them, with a preview' { Show-PSTermWorkspaceManager -State $State }.GetNewClosure()
    foreach ($workspace in $list.Items) {
        $id = [string]$workspace.id
        & $make "Save over workspace: $($workspace.name)" 'With what is open now' { Invoke-PSTermOverwriteWorkspace -State $State -Id $id }.GetNewClosure()
        & $make "Rename workspace: $($workspace.name)" 'Another name' { Invoke-PSTermRenameWorkspace -State $State -Id $id }.GetNewClosure()
        & $make "Delete workspace: $($workspace.name)" 'Its connections stay' { Invoke-PSTermRemoveWorkspace -State $State -Id $id }.GetNewClosure()
    }
}

# =============================================================================
# The manager window
# =============================================================================

function Show-PSTermWorkspaceManager {
    <# Every saved workspace with a picture of its layout and the sessions in it, and what can be done with one. #>
    param([Parameter(Mandatory)]$State)

    $shell = New-PSTermDialogShell -State $State -Title 'Workspaces' -Width 660 -Height 440 -OkText 'Switch to' -CancelText 'Close'
    $scale = $shell.Scale
    $theme = $State.Theme

    $list = New-Object PSTerm.Render.ThemedListBox
    $list.Dock = 'Left'
    $list.Width = [int](220 * $scale)
    $list.BorderStyle = 'None'
    $list.IntegralHeight = $false
    $list.AccessibleName = 'Saved workspaces'
    $list.ItemHeight = [int]($shell.Form.Font.Height * 1.7)

    $names = New-Object System.Windows.Forms.TextBox
    $names.Multiline = $true
    $names.ReadOnly = $true
    $names.ScrollBars = 'Vertical'
    $names.Dock = 'Bottom'
    $names.Height = [int](130 * $scale)
    $names.AccessibleName = 'Sessions in workspace'

    $picture = New-Object PSTerm.Render.ThemedPanel
    $picture.Dock = 'Fill'
    $picture.AccessibleName = 'Layout picture'

    # One object the handlers share.
    $view = @{ Items = @() }
    $selected = { if ($list.SelectedIndex -ge 0 -and $list.SelectedIndex -lt $view.Items.Count) { $view.Items[$list.SelectedIndex] } }.GetNewClosure()

    $picture.Add_Paint({
        param($sender, $e)
        $workspace = & $selected
        if (-not $workspace) { return }
        $titles = @(Get-PSTermWorkspaceNames -State $State -Workspace $workspace)
        try { $tree = [PSTerm.Layout.PaneTree]::Parse((Get-PSTermLayoutSpec -Layout ([string]$workspace.layout))) }
        catch { $tree = New-Object PSTerm.Layout.PaneTree }
        $pad = [int](10 * $scale)
        $head = [int]($sender.Font.Height * 1.6)
        $area = New-Object PSTerm.Layout.PaneRect($pad, ($pad + $head), [Math]::Max(10, $sender.Width - 2 * $pad), [Math]::Max(10, $sender.Height - 2 * $pad - $head))
        $laid = $tree.Layout($area, [int](6 * $scale))
        $panes = @($workspace.panes)
        $line = New-Object System.Drawing.Pen((New-PSTermControlTheme -Theme $theme).ControlOutlineHover)
        $fill = New-Object System.Drawing.SolidBrush($theme.Field)
        $format = [System.Windows.Forms.TextFormatFlags]'HorizontalCenter, VerticalCenter, EndEllipsis, NoPrefix, SingleLine'
        try {
            [System.Windows.Forms.TextRenderer]::DrawText($e.Graphics, "$($titles.Count) session$(if ($titles.Count -ne 1) { 's' }) - $($laid.Bounds.Count) pane$(if ($laid.Bounds.Count -ne 1) { 's' })",
                $sender.Font, (New-Object System.Drawing.Point($pad, $pad)), $theme.TextMuted)
            for ($i = 0; $i -lt $laid.Bounds.Count; $i++) {
                $r = $laid.Bounds[$i]
                $box = New-Object System.Drawing.Rectangle($r.X, $r.Y, [Math]::Max(1, $r.Width - 1), [Math]::Max(1, $r.Height - 1))
                $e.Graphics.FillRectangle($fill, $box)
                $e.Graphics.DrawRectangle($line, $box)
                $k = $(if ($panes.Count -gt $i) { [int]$panes[$i] } elseif ($laid.Bounds.Count -eq 1) { [int]$workspace.selected } else { -1 })
                if ($k -ge 0 -and $k -lt $titles.Count) { [System.Windows.Forms.TextRenderer]::DrawText($e.Graphics, $titles[$k], $sender.Font, $box, $theme.Text, $format) }
            }
        }
        finally { $line.Dispose(); $fill.Dispose() }
    }.GetNewClosure())

    $buttons = @{}
    $show = {
        $workspace = & $selected
        $names.Text = $(if ($workspace) { @(Get-PSTermWorkspaceNames -State $State -Workspace $workspace) -join "`r`n" }
            elseif ($view.Items.Count -eq 0) { 'No workspaces saved yet. Open some sessions and press Save current.' } else { '' })
        foreach ($key in 'Over', 'Rename', 'Delete') { if ($buttons[$key]) { $buttons[$key].Enabled = [bool]$workspace } }
        if ($buttons.Over) { $buttons.Over.Enabled = [bool]$workspace -and @(Get-PSTermListedTabs -State $State).Count -gt 0 }
        $shell.Ok.Enabled = [bool]$workspace
        $names.SelectionLength = 0
        $picture.Invalidate()
    }.GetNewClosure()
    $fill = {
        param([string]$Keep)
        $found = Get-PSTermWorkspaceList -State $State
        $view.Items = @($found.Items)
        $list.Items.Clear()
        foreach ($one in $view.Items) { [void]$list.Items.Add([string]$one.name) }
        $at = 0
        for ($i = 0; $i -lt $view.Items.Count; $i++) { if ([string]$view.Items[$i].id -eq $Keep) { $at = $i } }
        if ($list.Items.Count) { $list.SelectedIndex = $at }
        & $show
    }.GetNewClosure()

    foreach ($entry in @(
            @('Delete', 'Delete', 'Remove this workspace. Its connections stay.'),
            @('Rename', 'Rename', 'Give it another name.'),
            @('Over', 'Save over', 'Replace what it holds with the sessions that are open now.'),
            @('Save', 'Save current...', 'Save the open sessions, tab groups and layout as a new workspace.'))) {
        $made = New-Object System.Windows.Forms.Button
        $made.Text = $entry[1]
        $made.Height = $shell.RowHeight
        $made.Width = [Math]::Max([int](84 * $scale), [System.Windows.Forms.TextRenderer]::MeasureText($entry[1], $shell.Form.Font).Width + [int](24 * $scale))
        $shell.Tips.SetTip($made, $entry[2])
        $buttons[$entry[0]] = $made
        $shell.Flow.Controls.Add($made)
    }
    $buttons.Save.Enabled = @(Get-PSTermListedTabs -State $State).Count -gt 0
    $buttons.Save.Add_Click({ Invoke-PSTermSaveWorkspace -State $State; & $fill '' }.GetNewClosure())
    $buttons.Over.Add_Click({ $one = & $selected; if ($one) { Invoke-PSTermOverwriteWorkspace -State $State -Id ([string]$one.id); & $fill ([string]$one.id) } }.GetNewClosure())
    $buttons.Rename.Add_Click({ $one = & $selected; if ($one) { Invoke-PSTermRenameWorkspace -State $State -Id ([string]$one.id); & $fill ([string]$one.id) } }.GetNewClosure())
    $buttons.Delete.Add_Click({ $one = & $selected; if ($one) { Invoke-PSTermRemoveWorkspace -State $State -Id ([string]$one.id); & $fill '' } }.GetNewClosure())

    $list.Add_SelectedIndexChanged($show)
    $list.Add_DoubleClick({ if (& $selected) { $shell.Form.DialogResult = 'OK' } }.GetNewClosure())

    $right = New-Object PSTerm.Render.ThemedPanel
    $right.Dock = 'Fill'
    $right.Padding = New-Object System.Windows.Forms.Padding([int](12 * $scale), 0, 0, 0)
    $right.Controls.Add($picture)
    $right.Controls.Add($names)
    $shell.Body.Controls.Add($right)
    $shell.Body.Controls.Add($list)
    Set-PSTermFormTheme -Control $shell.Form -Theme $theme
    & $fill ''
    $shell.Form.Add_Shown({ $list.Focus() | Out-Null; $names.SelectionLength = 0 }.GetNewClosure())

    try {
        if ($shell.Form.ShowDialog($State.Form) -ne 'OK') { return }
        $one = & $selected
        if ($one) { Open-PSTermWorkspace -State $State -Id ([string]$one.id) }
    }
    finally { $shell.Form.Dispose(); $shell.Tips.Dispose() }
}

# =============================================================================
# The list beside the terminals
# =============================================================================

function New-PSTermWorkspacePanel {
    <#
    .SYNOPSIS
        The list of workspaces beside the terminals, built like the list of connections at the other side:
        a heading, the list and a row of buttons. Set-PSTermWorkspaceSidebar shows and fills it.
    #>
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)][int]$RowHeight, [Parameter(Mandatory)][scriptblock]$NewChevron, [string]$IconFamily)

    $scale = $State.Scale
    $pad = [int](6 * $scale)
    $panel = New-Object PSTerm.Render.ThemedPanel
    $panel.Dock = 'Fill'

    $head = New-Object PSTerm.Render.ThemedPanel
    $head.Dock = 'Top'
    $head.Height = $RowHeight + 2 * $pad
    $head.Padding = New-Object System.Windows.Forms.Padding($pad)
    $title = New-Object System.Windows.Forms.Label
    $title.Text = 'Workspaces'
    $title.Dock = 'Fill'
    $title.TextAlign = 'MiddleLeft'
    $title.Font = New-PSTermFont
    $hide = & $NewChevron
    $hide.Dock = 'Right'
    $hide.Width = $RowHeight
    $hide.Text = $(if ($IconFamily) { [string][char]0xE76C } else { '>' })
    $hide.AccessibleName = 'Hide workspace list'
    $head.Controls.Add($title)
    $head.Controls.Add($hide)

    $list = New-Object PSTerm.Render.ThemedListBox
    $list.Dock = 'Fill'
    $list.BorderStyle = 'None'
    $list.IntegralHeight = $false
    $list.Font = New-PSTermFont
    $list.AccessibleName = 'Workspaces; Enter switches to one, the context menu has the rest'
    $list.ItemHeight = [int]($State.Form.Font.Height * 1.55)

    $row = New-Object System.Windows.Forms.TableLayoutPanel
    $row.Dock = 'Bottom'
    $row.Height = $RowHeight + [int](14 * $scale)
    $row.ColumnCount = 4
    $row.RowCount = 1
    $row.Padding = New-Object System.Windows.Forms.Padding($pad)
    for ($i = 0; $i -lt 4; $i++) { [void]$row.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle('Percent', 25))) }
    [void]$row.RowStyles.Add((New-Object System.Windows.Forms.RowStyle('Percent', 100)))
    $buttons = @{}
    $column = 0
    foreach ($caption in 'New', 'Save', 'Rename', 'Delete') {
        $b = New-Object System.Windows.Forms.Button
        $b.Text = $caption
        $b.AccessibleName = $caption
        $b.Dock = 'Fill'
        $b.Margin = New-Object System.Windows.Forms.Padding(0, 0, [int](4 * $scale), 0)
        $buttons[$caption] = $b
        $row.Controls.Add($b, $column, 0)
        $column++
    }
    $row.Font = New-PSTermFont
    $row.Add_SizeChanged({ param($s, $e) Update-PSTermTreeButtonFaces -Row $s })
    $State.Tips.SetTip($buttons.New, 'New, empty workspace.')
    $State.Tips.SetTip($buttons.Save, 'In a workspace: keep the open tabs in it. In the standard tabs: save them as a new workspace.')
    $State.Tips.SetTip($buttons.Rename, 'Rename the selected workspace.')
    $State.Tips.SetTip($buttons.Delete, 'Delete the selected workspace. Its connections stay.')
    $State.Tips.SetTip($hide, 'Hide this list. Menu > Workspaces shows it again.')
    $State.Tips.SetTip($list, 'Click to switch. The sessions of the others keep running.')

    $panel.Controls.Add($list)
    $panel.Controls.Add($head)
    $panel.Controls.Add($row)

    $data = @{ Items = @(); Rows = @(); Key = ''; Current = '' }
    $State | Add-Member -NotePropertyName WorkspacePanel -NotePropertyValue $panel -Force
    $State | Add-Member -NotePropertyName WorkspaceListBox -NotePropertyValue $list -Force
    $State | Add-Member -NotePropertyName WorkspaceData -NotePropertyValue $data -Force
    $State | Add-Member -NotePropertyName WorkspaceButtons -NotePropertyValue $buttons -Force
    $State | Add-Member -NotePropertyName WorkspaceShown -NotePropertyValue $false -Force
    $State | Add-Member -NotePropertyName WorkspaceId -NotePropertyValue '' -Force
    $State | Add-Member -NotePropertyName WorkspaceName -NotePropertyValue '' -Force
    $State | Add-Member -NotePropertyName WorkspaceSets -NotePropertyValue @{} -Force

    $picked = { if ($list.SelectedIndex -ge 0 -and $list.SelectedIndex -lt $data.Rows.Count) { $data.Rows[$list.SelectedIndex] } }.GetNewClosure()
    $switch = { $one = & $picked; if ($one) { Open-PSTermWorkspace -State $State -Id $one.Id } }.GetNewClosure()
    $list.Add_MouseUp({
        param($sender, $e)
        $at = $sender.IndexFromPoint($e.Location)
        $on = ($at -ge 0 -and $at -lt $data.Rows.Count -and $sender.GetItemRectangle($at).Contains($e.Location))
        if ($e.Button -eq 'Left' -and $on) { $sender.SelectedIndex = $at; & $switch }
        elseif ($e.Button -eq 'Right') {
            if ($on) { $sender.SelectedIndex = $at }
            Show-PSTermWorkspaceMenu -State $State -Row $(if ($on) { $data.Rows[$at] }) -Location $sender.PointToScreen($e.Location)
        }
    }.GetNewClosure())
    $list.Add_KeyDown({
        param($sender, $e)
        if ($e.KeyCode -eq 'Return') { $e.SuppressKeyPress = $true; & $switch }
        elseif ($e.KeyCode -eq 'Apps' -or ($e.Shift -and $e.KeyCode -eq 'F10')) {
            $e.SuppressKeyPress = $true
            Show-PSTermWorkspaceMenu -State $State -Row (& $picked) -Location $sender.PointToScreen((New-Object System.Drawing.Point(20, ($sender.ItemHeight * ($sender.SelectedIndex + 1)))))
        }
    }.GetNewClosure())
    $list.Add_SelectedIndexChanged({ Update-PSTermWorkspaceButtons -State $State }.GetNewClosure())

    $hide.Add_Click({ Set-PSTermWorkspaceSidebar -State $State -Visible $false -Save }.GetNewClosure())
    $buttons.New.Add_Click({ Invoke-PSTermNewWorkspace -State $State }.GetNewClosure())
    $buttons.Save.Add_Click({
        $id = Get-PSTermWorkspaceId -State $State
        if ($id) { Invoke-PSTermOverwriteWorkspace -State $State -Id $id } else { Invoke-PSTermSaveWorkspace -State $State }
    }.GetNewClosure())
    $buttons.Rename.Add_Click({ $one = & $picked; if ($one -and $one.Id) { Invoke-PSTermRenameWorkspace -State $State -Id $one.Id } }.GetNewClosure())
    $buttons.Delete.Add_Click({ $one = & $picked; if ($one -and $one.Id) { Invoke-PSTermRemoveWorkspace -State $State -Id $one.Id } }.GetNewClosure())
    $panel
}

function Show-PSTermWorkspaceMenu {
    <# The context menu of the workspace list; -Row is the entry under the pointer, if any. #>
    param([Parameter(Mandatory)]$State, $Row, [Parameter(Mandatory)][System.Drawing.Point]$Location)

    $menu = New-PSTermMenu -Theme $State.Theme
    $current = Get-PSTermWorkspaceId -State $State
    $listed = @(Get-PSTermListedTabs -State $State).Count
    if ($Row) {
        $id = [string]$Row.Id
        [void](Add-PSTermMenuItem $menu 'Switch to' { Open-PSTermWorkspace -State $State -Id $id }.GetNewClosure() 'Show its tabs. The ones shown now keep running.' ($id -ne $current -or -not $listed))
        if ($id) {
            [void](Add-PSTermMenuItem $menu 'Save open tabs into it' { Invoke-PSTermOverwriteWorkspace -State $State -Id $id }.GetNewClosure() 'What it opens from now on: the tabs shown now, with their groups and layout.' ($listed -gt 0))
            [void](Add-PSTermMenuItem $menu 'Close its sessions' { Close-PSTermWorkspaceSessions -State $State -Id $id }.GetNewClosure() 'End the sessions it has open. It opens them again next time.' ([bool]$Row.Open))
            [void](Add-PSTermMenuItem $menu 'Rename...' { Invoke-PSTermRenameWorkspace -State $State -Id $id }.GetNewClosure())
            [void](Add-PSTermMenuItem $menu 'Delete...' { Invoke-PSTermRemoveWorkspace -State $State -Id $id }.GetNewClosure() 'The connections in it stay.')
        }
        [void]$menu.Items.Add('-')
    }
    [void](Add-PSTermMenuItem $menu 'New workspace...' { Invoke-PSTermNewWorkspace -State $State }.GetNewClosure())
    [void](Add-PSTermMenuItem $menu 'Save open tabs as new workspace...' { Invoke-PSTermSaveWorkspace -State $State }.GetNewClosure() '' ($listed -gt 0))
    [void](Add-PSTermMenuItem $menu 'Manage workspaces...' { Show-PSTermWorkspaceManager -State $State }.GetNewClosure() 'All of them, with a preview.')
    [void](Add-PSTermMenuItem $menu 'Hide this list' { Set-PSTermWorkspaceSidebar -State $State -Visible $false -Save }.GetNewClosure())
    $menu.Show($Location)
}

function Update-PSTermWorkspaceButtons {
    param([Parameter(Mandatory)]$State)
    $list = $State.WorkspaceListBox
    $row = $(if ($list.SelectedIndex -ge 0 -and $list.SelectedIndex -lt $State.WorkspaceData.Rows.Count) { $State.WorkspaceData.Rows[$list.SelectedIndex] })
    $State.WorkspaceButtons.Rename.Enabled = [bool]($row -and $row.Id)
    $State.WorkspaceButtons.Delete.Enabled = [bool]($row -and $row.Id)
    $State.WorkspaceButtons.Save.Enabled = @(Get-PSTermListedTabs -State $State).Count -gt 0
}

function Update-PSTermWorkspaceRows {
    <#
    .SYNOPSIS
        The entries of the list: the standard tabs, the saved workspaces, and any set that is still open
        but no longer saved (another profile folder, or deleted on another PC). No file is read.
    #>
    param([Parameter(Mandatory)]$State)
    if (-not ($State.PSObject.Properties['WorkspaceShown'] -and $State.WorkspaceShown)) { return }

    $current = Get-PSTermWorkspaceId -State $State
    $entries = @([pscustomobject]@{ Id = ''; Name = 'Standard' })
    $entries += @($State.WorkspaceData.Items | ForEach-Object { [pscustomobject]@{ Id = [string]$_.id; Name = [string]$_.name } })
    $known = @($entries | ForEach-Object { $_.Id })
    foreach ($id in @($State.WorkspaceSets.Keys) + @($current)) {
        if ($id -and $known -notcontains $id) {
            $entries += [pscustomobject]@{ Id = $id; Name = $(if ($id -eq $current) { [string]$State.WorkspaceName } else { [string]$State.WorkspaceSets[$id].Name }) }
            $known += $id
        }
    }
    $rows = @(foreach ($entry in $entries) {
        $items = @(Get-PSTermWorkspaceItems -State $State -Id $entry.Id)
        $note = ''
        if ($items.Count) {
            $note = [string]$items.Count
            # Output nobody has looked at, in a set that is out of sight.
            if ($entry.Id -ne $current -and @($items | Where-Object { $_.Activity }).Count) { $note = "$([char]0x2022) $note" }
        }
        [pscustomobject]@{ Id = $entry.Id; Name = $entry.Name; Note = $note; Open = [bool]$items.Count; Current = ($entry.Id -eq $current) }
    })

    $key = ($rows | ForEach-Object { "$($_.Id)|$($_.Name)|$($_.Note)|$($_.Current)" }) -join "`n"
    if ($key -ceq $State.WorkspaceData.Key) { Update-PSTermWorkspaceButtons -State $State; return }
    $State.WorkspaceData.Key = $key
    # The entry the user is on stays selected, unless another set has come to the front.
    $moved = ($State.WorkspaceData.Current -ne $current)
    $State.WorkspaceData.Current = $current
    $list = $State.WorkspaceListBox
    $kept = $(if ($list.SelectedIndex -ge 0 -and $list.SelectedIndex -lt $State.WorkspaceData.Rows.Count) { $State.WorkspaceData.Rows[$list.SelectedIndex] })
    $State.WorkspaceData.Rows = $rows
    $list.BeginUpdate()
    $list.Items.Clear()
    $at = 0
    for ($i = 0; $i -lt $rows.Count; $i++) {
        $line = New-Object PSTerm.Render.ThemedListRow
        $line.Text = $rows[$i].Name
        $line.Note = $rows[$i].Note
        $line.Marked = $rows[$i].Current
        [void]$list.Items.Add($line)
        if ($(if ($kept -and $list.Focused -and -not $moved) { $rows[$i].Id -eq $kept.Id } else { $rows[$i].Current })) { $at = $i }
    }
    if ($rows.Count) { $list.SelectedIndex = $at }
    $list.EndUpdate()
    Update-PSTermWorkspaceButtons -State $State
}

function Update-PSTermWorkspaceSidebar {
    <# Read the saved workspaces again and list them. #>
    param([Parameter(Mandatory)]$State)
    if (-not ($State.PSObject.Properties['WorkspacePanel'] -and $State.WorkspaceShown)) { return }
    $found = Get-PSTermWorkspaceList -State $State
    $State.WorkspaceData.Items = @($found.Items)
    $State.WorkspaceData.Key = ''
    Update-PSTermWorkspaceRows -State $State
}

function Set-PSTermWorkspaceWidth {
    <# Give the list the width it was last dragged to; possible once the window has its size. #>
    param([Parameter(Mandatory)]$State)
    if (-not $State.PSObject.Properties['RightSplit']) { return }
    $split = $State.RightSplit
    if ($split.Panel2Collapsed) { return }
    $width = [int]([Math]::Max(150, [double](Import-PSTermSettings -Root $State.Root).workspaceWidth) * $State.Scale)
    $distance = $split.Width - $width - $split.SplitterWidth
    if ($distance -le $split.Panel1MinSize) { return }
    try {
        $split.SplitterDistance = $distance
        $split.Panel2MinSize = [Math]::Min([int](150 * $State.Scale), $width)
    }
    catch [System.InvalidOperationException] { }
}

function Set-PSTermWorkspaceSidebar {
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)][bool]$Visible, [switch]$Save)
    if (-not $State.PSObject.Properties['WorkspacePanel']) { return }
    $was = $State.WorkspaceShown
    $State.WorkspaceShown = $Visible
    if ($State.PSObject.Properties['RightSplit']) { $State.RightSplit.Panel2Collapsed = -not $Visible }
    if ($Visible -and -not $was) { Set-PSTermWorkspaceWidth -State $State }
    Update-PSTermWorkspaceSidebar -State $State
    if ($Save) {
        $settings = Import-PSTermSettings -Root $State.Root
        $settings.workspaceSidebar = $Visible
        Save-PSTermSettings -Root $State.Root -Settings $settings
    }
}
