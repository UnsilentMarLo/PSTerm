# The window side of updates and shortcuts: the quiet daily check, the notice beside Menu, the update dialog and
# the shortcut dialog.

Set-StrictMode -Version Latest

function Get-PSTermInstalledAhead {
    <#
    .SYNOPSIS
        The version in PSTerm's folder when it is newer than the one this window runs - installed by another
        window, or by another PC that shares the folder - else ''.
    #>
    param([Parameter(Mandatory)]$State)
    $installed = Get-PSTermVersion
    if (Test-PSTermNewerVersion -Current ([string]$State.LoadedVersion) -Candidate $installed) { $installed } else { '' }
}

function Update-PSTermRestartNotice {
    <# Turn a shown Update button into Restart once the update is in the folder. Reads nothing without the button. #>
    param([Parameter(Mandatory)]$State)
    $button = $State.UpdateButton
    if (-not $button -or $button.Text -notlike 'Update *') { return }
    if ($button.Parent.ColumnStyles[$button.Parent.GetColumn($button)].Width -le 0) { return }
    $ahead = Get-PSTermInstalledAhead -State $State
    if ($ahead) { Show-PSTermUpdateNotice -State $State -Version $ahead }
}

function Show-PSTermUpdateNotice {
    <#
    .SYNOPSIS
        Show (or, with no version, take away) the Update button beside Menu. It reads Restart when that version
        is in PSTerm's folder already.
    #>
    param([Parameter(Mandatory)]$State, [AllowEmptyString()][string]$Version = '')

    $button = $State.UpdateButton
    if (-not $button) { return }
    $layout = $button.Parent
    $column = $layout.GetColumn($button)
    if ($Version) {
        $installed = (Get-PSTermInstalledAhead -State $State) -eq $Version
        $button.Text = $(if ($installed) { "Restart for $Version" } else { "Update $Version" })
        if ($State.Tips) {
            $State.Tips.SetTip($button, $(if ($installed) { "PSTerm $Version is installed already; this window still runs $($State.LoadedVersion). Restart to use it." }
                    else { 'A newer PSTerm has been released: see what is new and install it.' }))
        }
        $width = [System.Windows.Forms.TextRenderer]::MeasureText($button.Text, $button.Font).Width + $button.Font.Height * 2
        $layout.ColumnStyles[$column].Width = $width
        $button.Visible = $true
    }
    else {
        $button.Visible = $false
        $layout.ColumnStyles[$column].Width = 0
    }
}

function Start-PSTermUpdateCheck {
    <#
    .SYNOPSIS
        Once a day, ask GitHub on a worker thread whether there is a newer release. Says nothing when there is
        none or when it cannot be reached.
    #>
    param([Parameter(Mandatory)]$State, [string]$Url = '', [switch]$AllowInsecure)

    if (-not (Import-PSTermSettings -Root $State.Root).checkForUpdates) { return }
    $current = Get-PSTermVersion
    if (-not $current) { return }
    $known = Get-PSTermUpdateState -Root $State.Root
    if (Test-PSTermNewerVersion -Current $current -Candidate $known.version) { Show-PSTermUpdateNotice -State $State -Version $known.version }
    if (-not (Test-PSTermUpdateCheckDue -UpdateState $known)) { return }

    # The worker reads Update.ps1 itself: from a share that takes a moment, which the window should not wait for.
    $worker = [powershell]::Create()
    [void]$worker.AddScript({
        param($library, $url, $insecure)
        $ErrorActionPreference = 'Stop'
        . ([scriptblock]::Create([System.IO.File]::ReadAllText($library)))
        Get-PSTermLatestRelease -Url $url -AllowInsecure:$insecure
    }).AddArgument((Join-Path (Get-PSTermSourceFolder) 'Update.ps1')).AddArgument($Url).AddArgument([bool]$AllowInsecure)
    $handle = $worker.BeginInvoke()
    $timer = New-Object System.Windows.Forms.Timer
    $timer.Interval = 500
    $State.UpdateCheck = [pscustomobject]@{ Worker = $worker; Timer = $timer }
    $timer.Add_Tick({
        if (-not $handle.IsCompleted) { return }
        $timer.Stop(); $timer.Dispose()
        $State.UpdateCheck = $null
        $found = $null
        $answered = $false
        try { $found = @($worker.EndInvoke($handle)) | Select-Object -First 1; $answered = $true }
        catch { }    # no network, a proxy that says no: try again at the next start
        finally { $worker.Dispose() }
        if (-not $answered) { return }
        $version = $(if ($found) { [string]$found.Version } else { '' })
        Set-PSTermUpdateState -Root $State.Root -Version $version
        if (Test-PSTermNewerVersion -Current $current -Candidate $version) {
            Show-PSTermUpdateNotice -State $State -Version $version
            Set-PSTermStatusMessage -State $State -Message "PSTerm $version is available: press 'Update $version' at the top."
        }
        else { Show-PSTermUpdateNotice -State $State }
    }.GetNewClosure())
    $timer.Start()
}

function Stop-PSTermUpdateCheck {
    param([Parameter(Mandatory)]$State)
    $check = $State.UpdateCheck
    if (-not $check) { return }
    $check.Timer.Stop(); $check.Timer.Dispose()
    [void]$check.Worker.BeginStop($null, $null)    # not waited for: the window is closing
    $State.UpdateCheck = $null
}

function Show-PSTermUpdateOffer {
    <#
    .SYNOPSIS
        The dialog for a newer release. Returns 'Install', 'Page' or '' (later).
    #>
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)]$Release, [Parameter(Mandatory)][string]$Current)

    $theme = $State.Theme
    $checkout = Test-PSTermGitCheckout -Root $State.Root
    $installable = -not $checkout -and $Release.ZipUrl -and $Release.SumsUrl
    $page = $Release.PageUrl -like 'https://github.com/*'
    $okText = $(if ($installable) { 'Update now' } elseif ($page) { 'Open page' } else { 'OK' })

    $shell = New-PSTermDialogShell -State $State -Title 'PSTerm update' -Width 600 -Height 380 -OkText $okText -CancelText 'Later'

    $notes = New-Object System.Windows.Forms.TextBox
    $notes.Multiline = $true; $notes.ReadOnly = $true; $notes.ScrollBars = 'Vertical'
    $notes.Dock = 'Fill'
    $notes.Text = $(if ($Release.Notes) { ($Release.Notes -replace "`r?`n", "`r`n") } else { 'This release has no notes.' })
    $notes.TabStop = $false
    Use-PSTermThemedScrollBars -Control $notes -Theme $theme

    $head = New-Object System.Windows.Forms.Label
    $head.Dock = 'Top'
    $head.Height = [int]($shell.RowHeight * 1.1)
    $head.Text = "PSTerm $($Release.Version) is available. You have $Current."

    $foot = New-Object System.Windows.Forms.Label
    $foot.Dock = 'Bottom'
    $foot.Height = [int]($shell.RowHeight * 1.9)
    $foot.ForeColor = $theme.TextMuted; $foot.Tag = 'muted'
    $foot.Padding = New-Object System.Windows.Forms.Padding(0, [int](8 * $shell.Scale), 0, 0)
    $foot.Text = $(if ($checkout) { 'This copy is a git checkout: update it with git pull.' }
        elseif ($installable) { 'Updating replaces the program files and restarts PSTerm. Your connections, settings, logs and own plugins are not touched, and the replaced files are kept under Logs.' }
        else { 'This release has no package PSTerm can install by itself.' })

    $shell.Body.Controls.Add($notes)
    $shell.Body.Controls.Add($head)
    $shell.Body.Controls.Add($foot)
    if ((Show-PSTermDialogShell -Shell $shell -State $State) -ne [System.Windows.Forms.DialogResult]::OK) { return '' }
    if ($installable) { 'Install' } elseif ($page) { 'Page' } else { '' }
}

function Invoke-PSTermUpdate {
    <#
    .SYNOPSIS
        Check for a newer release now, offer it, and install it when asked.
    #>
    param([Parameter(Mandatory)]$State, [string]$Url = '', [switch]$AllowInsecure)

    $theme = $State.Theme
    $title = 'PSTerm update'
    $current = Get-PSTermVersion
    $ahead = Get-PSTermInstalledAhead -State $State
    if ($ahead) {
        # Nothing to download: only this window is old.
        Show-PSTermUpdateNotice -State $State -Version $ahead
        $live = @($State.Tabs | Where-Object { -not $_.Closed })
        $closes = $(if ($live.Count -gt 0) { " $(Format-PSTermCount $live.Count 'session is' 'sessions are') still connected and will be closed." } else { '' })
        $answer = Show-PSTermMessage -Theme $theme -Owner $State.Form -Title $title -Buttons YesNo -YesText 'Restart' -NoText 'Later' `
            -Message "PSTerm $ahead is installed already; this window still runs $($State.LoadedVersion).$closes Restart now?"
        if ($answer -eq 'Yes') { $State.RestartRequested = $true; $State.Form.Close() }
        return
    }
    try {
        $listed = Invoke-PSTermCloudFetch -State $State -Library 'Update.ps1' -Title $title -Message 'Asking GitHub for the newest release...' -Function 'Get-PSTermLatestRelease' -Arguments @{ Url = $Url; AllowInsecure = [bool]$AllowInsecure }
    }
    catch { [void](Show-PSTermMessage -Theme $theme -Owner $State.Form -Title $title -Level Warning -Message "Could not check for updates.`r`n`r`n$($_.Exception.Message)"); return }
    if ($listed.Cancelled) { return }
    $release = @($listed.Result) | Select-Object -First 1
    $version = $(if ($release) { [string]$release.Version } else { '' })
    Set-PSTermUpdateState -Root $State.Root -Version $version

    if (-not $release -or -not (Test-PSTermNewerVersion -Current $current -Candidate $version)) {
        Show-PSTermUpdateNotice -State $State
        $message = $(if ($release) { "PSTerm $current is up to date." } else { "There is no published release to compare with. You have PSTerm $current." })
        [void](Show-PSTermMessage -Theme $theme -Owner $State.Form -Title $title -Message $message)
        return
    }
    Show-PSTermUpdateNotice -State $State -Version $version

    $choice = Show-PSTermUpdateOffer -State $State -Release $release -Current $current
    if ($choice -eq 'Page') { Start-Process $release.PageUrl; return }
    if ($choice -ne 'Install') { return }

    $live = @($State.Tabs | Where-Object { -not $_.Closed })
    if ($live.Count -gt 0) {
        $answer = Show-PSTermMessage -Theme $theme -Owner $State.Form -Title $title -Buttons YesNo -Level Warning `
            -Message "$(Format-PSTermCount $live.Count 'session is' 'sessions are') still connected. Updating restarts PSTerm and closes $(if ($live.Count -eq 1) { 'it' } else { 'them' }). Update now?"
        if ($answer -ne 'Yes') { return }
    }

    $installed = Show-PSTermUpdateProgress -State $State -Release $release -AllowInsecure:$AllowInsecure
    if (-not $installed) { return }

    Set-PSTermUpdateState -Root $State.Root -Version ''
    Show-PSTermUpdateNotice -State $State
    [void](Show-PSTermMessage -Theme $theme -Owner $State.Form -Title $title `
        -Message "PSTerm $version is installed ($($installed.Files) files). PSTerm will now restart.`r`n`r`nThe replaced files are in:`r`n$($installed.Backup)")
    $State.RestartRequested = $true
    $State.Form.Close()
}

function Show-PSTermUpdateProgress {
    <#
    .SYNOPSIS
        Download, check, unpack and install a release, and compile its core, on a worker thread while a window
        shows how far it is. Returns Files and Backup when it is installed, nothing when it was cancelled or
        failed (a failure is said in a message).
    .DESCRIPTION
        Cancel works until the files start being copied; from then on it is all or nothing and the window stays.
    #>
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)]$Release, [switch]$AllowInsecure)

    $theme = $State.Theme
    $version = [string]$Release.Version
    $progress = [hashtable]::Synchronized(@{ Step = 'Start'; Done = 0L; Total = 0L; Cancel = $false })
    $library = Get-Content -Raw -LiteralPath (Join-Path (Get-PSTermSourceFolder) 'Update.ps1')
    $worker = [powershell]::Create()
    [void]$worker.AddScript($library).AddStatement().AddScript({
        param($release, $root, $insecure, $progress)
        $ErrorActionPreference = 'Stop'
        $package = Get-PSTermUpdatePackage -Release $release -AllowInsecure:$insecure -Progress $progress
        try { $installed = Install-PSTermUpdate -Package $package.Folder -Root $root -Progress $progress }
        finally { Remove-Item -LiteralPath $package.Work -Recurse -Force -ErrorAction SilentlyContinue }
        $progress.Step = 'Prepare'; $progress.Done = 0L; $progress.Total = 0L
        $ready = Initialize-PSTermUpdatedCore -Root $root
        [pscustomobject]@{ Files = $installed.Files; Backup = $installed.Backup; Ready = $ready }
    }).AddArgument($Release).AddArgument($State.Root).AddArgument([bool]$AllowInsecure).AddArgument($progress)

    $shell = New-PSTermDialogShell -State $State -Title 'PSTerm update' -Width 520 -Height 170 -OkText 'Close' -CancelText 'Cancel'
    $form = $shell.Form; $scale = $shell.Scale
    $shell.Ok.Visible = $false
    $heading = New-Object System.Windows.Forms.Label
    $heading.Dock = 'Top'; $heading.Height = [int]($form.Font.Height * 1.8); $heading.AutoEllipsis = $true
    $heading.Text = "Updating to PSTerm $version"
    $line = New-Object System.Windows.Forms.Label
    $line.Dock = 'Top'; $line.Height = [int]($form.Font.Height * 1.8); $line.ForeColor = $theme.TextMuted; $line.Tag = 'muted'; $line.AutoEllipsis = $true
    $line.Text = 'Starting...'
    $track = New-Object System.Windows.Forms.Panel
    $track.Dock = 'Top'; $track.Height = [int](12 * $scale); $track.BackColor = $theme.Field; $track.Tag = 'progress-track'
    $fill = New-Object System.Windows.Forms.Panel
    $fill.Location = New-Object System.Drawing.Point(0, 0); $fill.Size = New-Object System.Drawing.Size(0, $track.Height)
    $fill.BackColor = $theme.Accent; $fill.Tag = 'progress-fill'
    $track.Controls.Add($fill)
    $shell.Body.Controls.Add($line)
    $shell.Body.Controls.Add((& { $g = New-Object System.Windows.Forms.Panel; $g.Dock = 'Top'; $g.Height = [int](10 * $scale); $g }))
    $shell.Body.Controls.Add($track)
    $shell.Body.Controls.Add((& { $g = New-Object System.Windows.Forms.Panel; $g.Dock = 'Top'; $g.Height = [int](10 * $scale); $g }))
    $shell.Body.Controls.Add($heading)

    $handle = $worker.BeginInvoke()
    $ctx = @{ Tick = 0 }
    $timer = New-Object System.Windows.Forms.Timer
    $timer.Interval = 100
    $timer.Add_Tick({
        if ($handle.IsCompleted) { $timer.Stop(); $form.DialogResult = 'OK'; $form.Close(); return }
        $ctx.Tick++
        $done = [long]$progress.Done; $total = [long]$progress.Total
        $width = $track.ClientSize.Width
        $part = $(if ($total -gt 0) { [Math]::Min(1.0, $done / [double]$total) } else { -1 })
        switch ([string]$progress.Step) {
            'Download' {
                $line.Text = "Downloading: $(Format-PSTermBytes $done)$(if ($total -gt 0) { ' of ' + (Format-PSTermBytes $total) })"
            }
            'Check' { $line.Text = 'Checking the download against its checksum...' }
            'Unpack' { $line.Text = "Unpacking: $done of $total files" }
            'Install' { $line.Text = "Installing: $done of $total files (the replaced ones are kept under Logs)" }
            'Prepare' { $line.Text = 'Preparing the new version for its first start...' }
            default { $line.Text = 'Asking GitHub for the package...' }
        }
        if ($progress.Cancel) { $line.Text = 'Canceling...' }
        $installing = [string]$progress.Step -in @('Install', 'Prepare')
        $shell.Cancel.Enabled = -not $installing -and -not $progress.Cancel
        if ($part -ge 0) { $fill.Left = 0; $fill.Width = [int]($width * $part) }
        else {
            # Length not known: a block that moves, so it is plain that something is happening.
            $block = [int]($width / 4)
            $fill.Width = $block
            $fill.Left = [int](($ctx.Tick * $width / 30) % ($width + $block)) - $block
        }
    }.GetNewClosure())

    $shell.Cancel.DialogResult = 'None'
    $shell.Cancel.Add_Click({ $progress.Cancel = $true }.GetNewClosure())
    $form.Add_FormClosing({
        param($s, $e)
        # The window goes when the work has ended; until then closing it means Cancel, which is only listened
        # to before the files are copied.
        if (-not $handle.IsCompleted) {
            if ([string]$progress.Step -notin @('Install', 'Prepare')) { $progress.Cancel = $true }
            $e.Cancel = $true
        }
    }.GetNewClosure())
    $timer.Start()
    try { [void](Show-PSTermDialogShell -Shell $shell -State $State) }
    finally { $timer.Stop(); $timer.Dispose() }

    try { $result = @($worker.EndInvoke($handle)) | Select-Object -Last 1 }
    catch {
        $why = $_.Exception.GetBaseException().Message
        if ($progress.Cancel -and $why -match 'Canceled') { Set-PSTermStatusMessage -State $State -Message 'The update was canceled. Nothing was changed.'; return }
        [void](Show-PSTermMessage -Theme $theme -Owner $State.Form -Title 'PSTerm update' -Level Danger -Message $why)
        return
    }
    finally { $worker.Dispose() }
    $result
}

function Show-PSTermShortcutDialog {
    <#
    .SYNOPSIS
        Put shortcuts to PSTerm on the desktop and in the Start menu.
    #>
    param([Parameter(Mandatory)]$State, [string]$Desktop = '', [string]$StartMenu = '', $Owner,
        # Offered by itself at the first start: says so, and Cancel reads "Not now".
        [switch]$FirstStart)

    $theme = $State.Theme
    if (-not $Desktop) { $Desktop = [Environment]::GetFolderPath('Desktop') }
    if (-not $StartMenu) { $StartMenu = [Environment]::GetFolderPath('Programs') }

    $shell = New-PSTermDialogShell -State $State -Title 'Create shortcuts' -Width 600 -Height $(if ($FirstStart) { 215 } else { 205 }) -OkText 'Create' -CancelText $(if ($FirstStart) { 'Not now' } else { 'Cancel' })
    $grid = New-PSTermFieldGrid
    $grid.Dock = 'Top'
    $onDesktop = Add-PSTermField $grid '' (New-PSTermCheckField 'On desktop' $true) $theme -Tips $shell.Tips -Tip $Desktop
    $inStart = Add-PSTermField $grid '' (New-PSTermCheckField 'In Start menu (found by searching for PSTerm)' $true) $theme -Tips $shell.Tips -Tip $StartMenu
    $elsewhereRow = New-PSTermPickRow -Control (New-PSTermTextField '') -Button 'Browse...'
    [void](Add-PSTermField $grid 'Also in' $elsewhereRow $theme -Tips $shell.Tips -Tip 'Another folder for a shortcut, such as a taskbar or team folder. Empty: none.')
    $elsewhere = $elsewhereRow.Tag
    $elsewhereRow.Controls[1].Add_Click({
        $picked = Select-PSTermFolder -Owner $shell.Form -Title 'A folder for a shortcut to PSTerm' -Current $elsewhere.Text.Trim()
        if ($picked) { $elsewhere.Text = $picked }
    }.GetNewClosure())
    $hint = New-Object System.Windows.Forms.Label
    $hint.Dock = 'Fill'
    $hint.ForeColor = $theme.TextMuted; $hint.Tag = 'muted'
    $hint.Text = $(if ($FirstStart) { 'PSTerm is a PowerShell script, which Windows does not start by double-click. A shortcut starts it without a command prompt or questions. You can make them later in Settings > General.' } else { 'The shortcuts start PSTerm through PowerShell, without a command prompt. PSTerm.lnk in its own folder does the same.' })
    $shell.Body.Controls.Add($hint)
    $shell.Body.Controls.Add($grid)
    if ((Show-PSTermDialogShell -Shell $shell -State $State -Owner $Owner) -ne [System.Windows.Forms.DialogResult]::OK) { return }

    $places = @()
    if ($onDesktop.Checked) { $places += $Desktop }
    if ($inStart.Checked) { $places += $StartMenu }
    if ($elsewhere.Text.Trim()) { $places += [System.Environment]::ExpandEnvironmentVariables($elsewhere.Text.Trim().Trim('"')) }
    if (-not $places.Count) { return }
    $made = @()
    try {
        foreach ($place in $places) {
            $path = Join-Path $place 'PSTerm.lnk'
            [void](Set-PSTermShortcut -Root $State.Root -Path $path)
            $made += $path
        }
    }
    catch { [void](Show-PSTermMessage -Theme $theme -Owner $State.Form -Title 'Create shortcuts' -Level Danger -Message "The shortcut could not be written.`r`n`r`n$($_.Exception.Message)"); return }
    Set-PSTermStatusMessage -State $State -Message "$(if (@($made).Count -eq 1) { 'Shortcut' } else { 'Shortcuts' }) created: $($made -join ', ')"
}
