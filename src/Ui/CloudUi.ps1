# The window side of the cloud sources: asking for the key, fetching without freezing the window, and
# bringing the connections up to date.

Set-StrictMode -Version Latest

function Invoke-PSTermCloudFetch {
    <#
    .SYNOPSIS
        Run one function of CloudLmc.ps1 (or another self-contained file of src, -Library) on a worker thread
        while a small window says what is being read.
    .OUTPUTS
        An object with Cancelled and Result. A failure of the function is thrown here.
    #>
    param(
        [Parameter(Mandatory)]$State,
        [Parameter(Mandatory)][string]$Title,
        [Parameter(Mandatory)][string]$Message,
        [Parameter(Mandatory)][string]$Function,
        [Parameter(Mandatory)][hashtable]$Arguments,
        [string]$Library = 'CloudLmc.ps1'
    )

    $source = Get-Content -Raw -LiteralPath (Join-Path (Split-Path -Parent $PSScriptRoot) $Library)
    $worker = [powershell]::Create()
    [void]$worker.AddScript($source).AddStatement().AddScript({
        param($name, $arguments)
        $ErrorActionPreference = 'Stop'
        & $name @arguments
    }).AddArgument($Function).AddArgument($Arguments)

    $shell = New-PSTermDialogShell -State $State -Title $Title -Width 520 -Height 125 -OkText 'Cancel' -NoCancel
    $shell.Ok.DialogResult = 'Cancel'
    $label = New-Object System.Windows.Forms.Label
    $label.Dock = 'Fill'
    $label.Text = $Message
    $shell.Body.Controls.Add($label)

    $handle = $worker.BeginInvoke()
    $timer = New-Object System.Windows.Forms.Timer
    $timer.Interval = 100
    $form = $shell.Form
    $timer.Add_Tick({ if ($handle.IsCompleted) { $timer.Stop(); $form.DialogResult = 'OK' } }.GetNewClosure())
    $timer.Start()
    try { $answer = Show-PSTermDialogShell -Shell $shell -State $State }
    finally { $timer.Stop(); $timer.Dispose() }

    if ($answer -ne [System.Windows.Forms.DialogResult]::OK -and -not $handle.IsCompleted) {
        # The request in flight is left to end by itself; waiting for it here would freeze the window.
        [void]$worker.BeginStop($null, $null)
        return [pscustomobject]@{ Cancelled = $true; Result = @() }
    }
    try {
        $result = @($worker.EndInvoke($handle))
        [pscustomobject]@{ Cancelled = $false; Result = $result }
    }
    catch { throw $_.Exception.GetBaseException().Message }
    finally { $worker.Dispose() }
}

function Select-PSTermLmcProject {
    <#
    .SYNOPSIS
        Ask which project to read when the key sees several. Returns the chosen records, or none on Cancel.
    #>
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)]$Projects)

    $projects = @($Projects)
    if ($projects.Count -le 1) { return $projects }
    $theme = $State.Theme
    $all = "All $($projects.Count) projects"
    $names = [ordered]@{}
    foreach ($p in $projects) {
        $label = $p.Name
        $n = 2
        while ($names.Contains($label)) { $label = "$($p.Name) ($n)"; $n++ }
        $names[$label] = $p
    }

    $shell = New-PSTermDialogShell -State $State -Title 'Import from LANCOM LMC' -Width 560 -Height 135 -OkText 'Import'
    $grid = New-PSTermFieldGrid
    $grid.Dock = 'Top'
    $box = Add-PSTermField $grid 'Project' (New-PSTermComboField -Items (@($all) + @($names.Keys)) -Value $all) $theme -Tip 'The project whose devices become connections. Each project gets its own folder.' -Tips $shell.Tips
    $shell.Body.Controls.Add($grid)
    if ((Show-PSTermDialogShell -Shell $shell -State $State) -ne [System.Windows.Forms.DialogResult]::OK) { return }
    $chosen = [string]$box.SelectedItem
    if ($chosen -eq $all) { return $projects }
    $names[$chosen]
}

function Invoke-PSTermImportLmc {
    <#
    .SYNOPSIS
        Read the devices of LANCOM Management Cloud projects and bring the connections up to date with them.
    .DESCRIPTION
        The API key is kept, when asked, in the encrypted secret store of this Windows account; it is never
        written to the connection file.
    #>
    param([Parameter(Mandatory)]$State, [string]$BaseUrl = 'https://cloud.lancom.de', [switch]$AllowInsecure)

    $theme = $State.Theme
    $title = 'Import from LANCOM LMC'
    $groups = [ordered]@{ 'Site' = 'Site'; 'Device type' = 'Type'; 'Site, then device type' = 'SiteType'; 'None' = 'None' }
    $values = @{
        Key    = [string](Get-PSTermSecret -Root $State.Root -Key 'lmc.apikey')
        Group  = [string](Get-PSTermSecret -Root $State.Root -Key 'lmc.group')
        Folder = [string](Get-PSTermSecret -Root $State.Root -Key 'lmc.folder')
    }
    if (-not $values.Group) { $values.Group = 'Site' }
    if (-not $values.Folder) { $values.Folder = 'LANCOM LMC' }
    $remember = [bool]$values.Key

    while ($true) {
        $shell = New-PSTermDialogShell -State $State -Title $title -Width 640 -Height 240 -OkText 'Next'
        $tips = $shell.Tips
        $grid = New-PSTermFieldGrid
        $grid.Dock = 'Top'
        $keyPanel = New-PSTermPasswordField -Value $values.Key
        [void](Add-PSTermField $grid 'API key' $keyPanel $theme -Tip 'An LMC API key. Create it in your LMC user profile and enable it for the projects to read. It is sent only to cloud.lancom.de.' -Tips $tips)
        $keyBox = $keyPanel.Tag
        $groupBox = Add-PSTermField $grid 'Subfolders by' (New-PSTermComboField -Items @($groups.Keys) -Value (@($groups.Keys | Where-Object { $groups[$_] -eq $values.Group })[0])) $theme -Tip 'Below the project''s folder: a folder per site, per kind of device (routers, switches, access points), or both.' -Tips $tips
        $folderBox = Add-PSTermField $grid 'Into folder' (New-PSTermComboField -Items (Get-PSTermAllFolderPaths -Store $State.Store) -Value $values.Folder -Editable) $theme -Tip 'The folder the projects go into. A new name creates it.' -Tips $tips
        $rememberBox = Add-PSTermField $grid '' (New-PSTermCheckField 'Remember the key (encrypted)' $remember) $theme -Tip 'Keeps it in the same encrypted store as passwords, so the next import needs only a click. Uncheck to forget it.' -Tips $tips

        $hint = New-Object System.Windows.Forms.Label
        $hint.Dock = 'Fill'
        $hint.ForeColor = $theme.TextMuted; $hint.Tag = 'muted'
        $hint.Text = 'Only reads: nothing in the cloud is changed, and no passwords are imported. Devices are connected to by SSH at the address LMC reports. Import again to bring the list up to date; what you changed here is kept.'
        $shell.Body.Controls.Add($hint)
        $shell.Body.Controls.Add($grid)

        if ((Show-PSTermDialogShell -Shell $shell -State $State) -ne [System.Windows.Forms.DialogResult]::OK) { return }
        $values.Key = $keyBox.Text.Trim()
        $values.Group = $groups[[string]$groupBox.SelectedItem]
        $values.Folder = $folderBox.Text.Trim()
        if (-not $values.Folder) { $values.Folder = 'LANCOM LMC' }
        $remember = [bool]$rememberBox.Checked

        $common = @{ ApiKey = $values.Key; BaseUrl = $BaseUrl; AllowInsecure = [bool]$AllowInsecure }
        try {
            $listed = Invoke-PSTermCloudFetch -State $State -Title $title -Message 'Reading the projects from the LANCOM Management Cloud...' -Function 'Get-PSTermLmcProjects' -Arguments $common
        }
        catch { [void](Show-PSTermMessage -Theme $theme -Owner $State.Form -Title $title -Level Danger -Message $_.Exception.Message); continue }
        if ($listed.Cancelled) { return }
        if (@($listed.Result).Count -eq 0) {
            [void](Show-PSTermMessage -Theme $theme -Owner $State.Form -Title $title -Level Warning -Message 'This key sees no project. In LMC, check that the API key is enabled for the project.')
            continue
        }

        $chosen = @(Select-PSTermLmcProject -State $State -Projects $listed.Result)
        if ($chosen.Count -eq 0) { return }

        try {
            $read = Invoke-PSTermCloudFetch -State $State -Title $title -Message "Reading the devices of $(Format-PSTermCount $chosen.Count 'project')..." -Function 'Get-PSTermLmcInventory' -Arguments ($common + @{ Projects = $chosen })
        }
        catch { [void](Show-PSTermMessage -Theme $theme -Owner $State.Form -Title $title -Level Danger -Message $_.Exception.Message); continue }
        if ($read.Cancelled) { return }

        if ($remember) {
            [void](Set-PSTermSecret -Root $State.Root -Key 'lmc.apikey' -Value $values.Key)
            [void](Set-PSTermSecret -Root $State.Root -Key 'lmc.group' -Value $values.Group)
            [void](Set-PSTermSecret -Root $State.Root -Key 'lmc.folder' -Value $values.Folder)
        }
        elseif (-not (Test-PSTermSecretUnreadable -Root $State.Root -Key 'lmc.apikey')) {
            foreach ($k in 'lmc.apikey', 'lmc.group', 'lmc.folder') { Remove-PSTermSecret -Root $State.Root -Key $k }
        }

        $total = [ordered]@{ Added = 0; Updated = 0; Unchanged = 0; NoAddress = 0; Missing = 0 }
        $problems = New-Object System.Collections.ArrayList
        $devices = 0
        Update-PSTermFromDisk -State $State -Now
        foreach ($project in @($read.Result)) {
            if ($project.Error) { [void]$problems.Add("$($project.Name): $($project.Error)"); continue }
            $devices += @($project.Devices).Count
            $counts = Sync-PSTermCloudDevices -Store $State.Store -Devices $project.Devices -ProjectId $project.Id -ProjectName $project.Name -BaseFolder $values.Folder -GroupBy $values.Group
            foreach ($k in @($total.Keys)) { $total[$k] += $counts.$k }
        }
        Save-PSTermProfiles -Root $State.Root -Store $State.Store
        Update-PSTermTree -State $State

        $lines = @("LMC listed $(Format-PSTermCount $devices 'device') in $(Format-PSTermCount (@($read.Result).Count - $problems.Count) 'project').", '',
            "New connections: $($total.Added)", "Brought up to date: $($total.Updated)", "Unchanged: $($total.Unchanged)")
        if ($total.NoAddress) { $lines += "Left out, no address reported: $($total.NoAddress)" }
        if ($total.Missing) { $lines += "No longer listed (kept, marked in the tooltip): $($total.Missing)" }
        if ($problems.Count) { $lines += ''; $lines += 'Not read:'; $lines += @($problems | ForEach-Object { "  - $_" }) }
        Set-PSTermStatusMessage -State $State -Message "LMC: $($total.Added) new, $($total.Updated) updated, $($total.Unchanged) unchanged."
        [void](Show-PSTermMessage -Theme $theme -Owner $State.Form -Title $title -Level $(if ($problems.Count) { 'Warning' } else { 'Info' }) -Message ($lines -join "`r`n"))
        return
    }
}
