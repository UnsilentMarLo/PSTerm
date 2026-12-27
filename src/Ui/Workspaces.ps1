<#
.SYNOPSIS
    Named workspaces in the window: saving what is open, opening a saved one, and the menu and palette
    entries for both. The file behind them is src/Workspaces.ps1.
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

function Get-PSTermWorkspaceSummary {
    <# The tooltip of a workspace: what it opens. #>
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)]$Workspace)

    $names = @(foreach ($one in @($Workspace.sessions)) {
        if (-not $one) { continue }
        if ($one.PSObject.Properties['id'] -and $one.id) {
            $profile = Get-PSTermProfileById -Store $State.Store -Id ([string]$one.id)
            if ($profile) { [string]$profile.name }
            else { "$(if ($one.PSObject.Properties['name'] -and $one.name) { [string]$one.name } else { 'a connection' }) (deleted)" }
        }
        elseif ($one.PSObject.Properties['profileJson']) {
            try { [string]($one.profileJson | ConvertFrom-Json).name } catch { '?' }
        }
    })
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

function Open-PSTermWorkspace {
    <#
    .SYNOPSIS
        Open a saved workspace beside what is open: its sessions get new tabs, in their tab groups, and its
        split layout is set. Nothing is closed.
    #>
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)][string]$Id)

    $workspace = Get-PSTermWorkspaceById -State $State -Id $Id
    if (-not $workspace) { return }
    $name = [string]$workspace.name
    $sessions = @($workspace.sessions)

    $count = @($sessions | Where-Object {
        $_ -and (($_.PSObject.Properties['profileJson'] -and $_.profileJson) -or
            ($_.PSObject.Properties['id'] -and $_.id -and (Get-PSTermProfileById -Store $State.Store -Id ([string]$_.id))))
    }).Count
    if ($count -gt 10) {
        $answer = Show-PSTermMessage -Theme $State.Theme -Owner $State.Form -Title 'Connect' -Buttons YesNo -YesText "Open $count" -NoText 'Cancel' -Level Warning `
            -Message "Open $count connections at once?`r`n`r`nEach gets a tab of its own and logs in."
        if ($answer -ne 'Yes') { return }
    }

    $wasEmpty = $State.TabStrip.Count -eq 0
    $result = Open-PSTermSessionEntries -State $State -Entry $sessions

    if ($result.Opened) {
        $spec = ''
        try { $spec = Get-PSTermLayoutSpec -Layout ([string]$workspace.layout) } catch { }
        # One tab at a time is not forced on a split view that is in use: there is nothing to arrange.
        if ($spec -and ($spec -ne 'p' -or $wasEmpty)) { Set-PSTermPaneLayout -State $State -Layout $spec }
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
    }
    catch { [void](Show-PSTermMessage -Theme $State.Theme -Owner $State.Form -Title 'Save workspace' -Level Danger -Message "The workspace was not saved.`r`n`r`n$($_.Exception.Message)") }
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
    }
    catch { [void](Show-PSTermMessage -Theme $State.Theme -Owner $State.Form -Title 'Save over workspace' -Level Danger -Message "The workspace was not saved.`r`n`r`n$($_.Exception.Message)") }
}

function Invoke-PSTermRenameWorkspace {
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)][string]$Id)

    $workspace = Get-PSTermWorkspaceById -State $State -Id $Id
    if (-not $workspace) { return }
    $name = [string]$workspace.name
    while ($true) {
        $answer = Show-PSTermInputDialog -State $State -Title 'Rename workspace' -Prompt 'New name of the workspace:' -Value $name
        if (-not $answer) { return }
        $name = $answer.Value.Trim()
        $bad = Test-PSTermWorkspaceName -Name $name
        if (-not $bad) {
            try { $done = Rename-PSTermWorkspace -Root $State.Root -Id $Id -Name $name }
            catch { $done = ''; $bad = "The workspace was not renamed.`r`n`r`n$($_.Exception.Message)" }
            if ($done -eq 'renamed') { Set-PSTermStatusMessage -State $State -Message "The workspace is now called '$name'."; return }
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
        -Message "Delete the workspace '$name'?`r`n`r`nThe connections in it stay, and so does what is open."
    if ($answer -ne 'Yes') { return }
    try {
        [void](Remove-PSTermWorkspace -Root $State.Root -Id $Id)
        Set-PSTermStatusMessage -State $State -Message "Deleted the workspace '$name'."
    }
    catch { [void](Show-PSTermMessage -Theme $State.Theme -Owner $State.Form -Title 'Delete workspace' -Level Danger -Message "The workspace was not deleted.`r`n`r`n$($_.Exception.Message)") }
}

function Add-PSTermWorkspaceSubmenu {
    <# A "Workspaces" entry: open one by its name, and save, rename or delete them. #>
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)]$Menu)

    $top = $Menu.Items.Add('Workspaces')
    $top.ToolTipText = 'Sets of sessions with their tab groups and split layout, saved under a name.'
    Set-PSTermSubMenu -Menu $Menu -Item $top -Theme $State.Theme

    $list = Get-PSTermWorkspaceList -State $State
    if ($list.Problem) {
        $none = $top.DropDownItems.Add('The workspaces could not be read')
        $none.Enabled = $false
        $none.ToolTipText = $list.Problem
    }
    elseif ($list.Items.Count -eq 0) {
        $none = $top.DropDownItems.Add('No workspaces saved yet')
        $none.Enabled = $false
    }
    foreach ($workspace in $list.Items) {
        $id = [string]$workspace.id
        $item = $top.DropDownItems.Add(([string]$workspace.name).Replace('&', '&&'))
        $item.ToolTipText = Get-PSTermWorkspaceSummary -State $State -Workspace $workspace
        $item.Add_Click({ Open-PSTermWorkspace -State $State -Id $id }.GetNewClosure())
    }
    [void]$top.DropDownItems.Add('-')

    $open = @($State.Tabs).Count -gt 0
    $save = $top.DropDownItems.Add('Save as a workspace...')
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
        $sub = $top.DropDownItems.Add([string]$action[0])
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
        & $make "Open workspace: $($workspace.name)" "$n session$(if ($n -ne 1) { 's' })" { Open-PSTermWorkspace -State $State -Id $id }.GetNewClosure()
    }
    & $make 'Save as a workspace...' 'The open sessions, groups and layout' { Invoke-PSTermSaveWorkspace -State $State }.GetNewClosure()
    foreach ($workspace in $list.Items) {
        $id = [string]$workspace.id
        & $make "Save over workspace: $($workspace.name)" 'With what is open now' { Invoke-PSTermOverwriteWorkspace -State $State -Id $id }.GetNewClosure()
        & $make "Rename workspace: $($workspace.name)" 'Another name' { Invoke-PSTermRenameWorkspace -State $State -Id $id }.GetNewClosure()
        & $make "Delete workspace: $($workspace.name)" 'Its connections stay' { Invoke-PSTermRemoveWorkspace -State $State -Id $id }.GetNewClosure()
    }
}
