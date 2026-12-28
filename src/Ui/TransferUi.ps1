#region File transfer (XMODEM, YMODEM, SCP)

# The windows for sending a file to a device and receiving one from it over the connection of the active
# tab. The protocol code is in src\Core\Io\FileTransfer.cs; the transfer runs on its own thread and takes
# the line away from the screen until it ends (TerminalSession.BeginTransfer).

function Get-PSTermTransferProtocols {
    # Name shown, protocol key, direction.
    @(
        [pscustomobject]@{ Direction = 'Send'; Key = 'xmodem-1k'; Label = 'Send a file with XMODEM-1K...'; Tip = 'XMODEM with 1024-byte blocks and a CRC: the usual choice for a boot loader or a console.' }
        [pscustomobject]@{ Direction = 'Send'; Key = 'xmodem'; Label = 'Send a file with XMODEM (128-byte blocks)...'; Tip = 'The oldest and slowest form, for a device that only knows the small blocks.' }
        [pscustomobject]@{ Direction = 'Send'; Key = 'ymodem'; Label = 'Send a file with YMODEM...'; Tip = 'XMODEM-1K that also sends the name and the exact length of the file.' }
        [pscustomobject]@{ Direction = 'Receive'; Key = 'xmodem'; Label = 'Receive a file with XMODEM...'; Tip = 'The device sends a file; XMODEM carries no name, so you choose where to save it.' }
        [pscustomobject]@{ Direction = 'Receive'; Key = 'ymodem'; Label = 'Receive files with YMODEM...'; Tip = 'The device sends one or more files under their own names into a folder you choose.' }
    )
}

function Test-PSTermTransferPossible {
    <#
    .SYNOPSIS
        Why a transfer cannot run on this tab, or an empty string when it can.
    #>
    param($Tab)

    if (-not $Tab -or -not $Tab.Session -or $Tab.Closed) { return 'There is no open connection in this tab.' }
    $type = [string]$Tab.Profile.type
    if ($type -eq 'SSH') { return 'XMODEM and YMODEM need a connection that passes every byte unchanged: a serial port or Telnet. An SSH connection runs through a pseudo-console that changes control bytes. Use scp or sftp for files over SSH.' }
    if ($type -eq 'Shell') { return 'A local shell is not a device to send files to.' }
    # With software flow control the serial driver takes the bytes 0x11 and 0x13 out of the data as stop and go signals,
    # so a binary file arrives damaged (or the line stops for good).
    if ($type -eq 'Serial' -and [string]$Tab.Profile.serial.handshake -match 'XOn') { return 'This serial connection uses software flow control (XON/XOFF): the driver would swallow bytes of the file. Set Flow control to None or RTS/CTS in the connection and connect again.' }
    if ($Tab.Session.TransferActive) { return 'A file transfer is already running on this connection.' }
    ''
}

function Show-PSTermTransferMenu {
    <#
    .SYNOPSIS
        The toolbar's file transfer drop-down.
    #>
    param([Parameter(Mandatory)]$State, [System.Drawing.Point]$Location)

    $menu = New-PSTermMenu -Theme $State.Theme
    $tab = Get-PSTermActiveTab -State $State
    $why = Test-PSTermTransferPossible -Tab $tab
    $items = @(Get-PSTermTransferProtocols)
    for ($i = 0; $i -lt $items.Count; $i++) {
        if ($i -eq 3) { [void]$menu.Items.Add('-') }
        $p = $items[$i]
        $item = $menu.Items.Add($p.Label)
        $item.Enabled = ($why -eq '')
        $item.ToolTipText = $(if ($why) { $why } else { $p.Tip })
        $item.Add_Click({ Start-PSTermTransfer -State $State -Direction $p.Direction -Protocol $p.Key }.GetNewClosure())
    }
    [void]$menu.Items.Add('-')
    $cannot = Test-PSTermDeviceCopyPossible -Tab $tab
    $copy = $menu.Items.Add('Copy file to device with SCP...')
    $copy.Enabled = ($cannot -eq '')
    $copy.ToolTipText = $(if ($cannot) { $cannot } else { 'For Cisco IOS and IOS XE: checks the free space, copies the file and compares its MD5. PSTerm opens a connection of its own for it.' })
    $copy.Add_Click({ Start-PSTermDeviceCopy -State $State }.GetNewClosure())
    $tftp = $menu.Items.Add('TFTP server')
    $tftp.ToolTipText = 'Let a device fetch a file from this PC, for a firmware upgrade or ROMMON recovery. Read-only, one folder.'
    $tftp.Add_Click({ [void](Show-PSTermTftpServer -State $State) }.GetNewClosure())
    # The toolbar gives a place on the screen: shown against the window it would land that far off the button again.
    $menu.Show($Location)
}

function Test-PSTermDeviceCopyPossible {
    <# Why a file cannot be copied with SCP to this tab's device, or an empty string. The tab need not be connected. #>
    param($Tab)

    if (-not $Tab) { return 'Open the connection to the device first.' }
    if ([string]$Tab.Profile.type -ne 'SSH') { return 'SCP needs an SSH connection.' }
    if ((Get-PSTermProfilePreset -Profile $Tab.Profile) -ne 'cisco-ios') { return 'This is built for Cisco IOS and IOS XE; the connection is set up as another kind of device.' }
    ''
}

function Start-PSTermDeviceCopy {
    <#
    .SYNOPSIS
        Ask for the file and the place on the device, then copy it in a thread of its own.
    .PARAMETER Path
        For the tests: the file, instead of asking.
    .PARAMETER NoDialog
        For the tests: return the job without showing the progress window.
    #>
    param([Parameter(Mandatory)]$State, [string]$Path = '', [string]$Destination = '', [switch]$NoConfirm, [switch]$NoDialog)

    $theme = $State.Theme
    $tab = Get-PSTermActiveTab -State $State
    $why = Test-PSTermDeviceCopyPossible -Tab $tab
    if ($why) { [void](Show-PSTermMessage -Theme $theme -Owner $State.Form -Title 'Copy a file' -Message $why -Level Warning); return }

    $profile = $tab.Profile
    $enable = ''
    if ($profile.autoEnable.enabled) {
        $cred = Get-PSTermCredentialById -Store $State.Store -Id ([string]$profile.autoEnable.credentialId)
        if ($cred) { $enable = [string]$cred.name }
    }
    try { $login = Resolve-PSTermDeviceLogin -Profile $profile -Store $State.Store -Root $State.Root -EnableCredential $enable }
    catch { [void](Show-PSTermMessage -Theme $theme -Owner $State.Form -Title 'Copy a file' -Message $_.Exception.Message -Level Warning); return }
    # "Connect as" and a name typed for the tab count here too.
    if ($tab.User) { $login.User = [string]$tab.User }
    if (-not $login.User -or (-not $login.Password -and -not $profile.ssh.identityFile)) {
        [void](Show-PSTermMessage -Theme $theme -Owner $State.Form -Title 'Copy a file' -Level Warning `
            -Message 'PSTerm needs the user name and the password (or a key file) saved for this connection, its folder or as the default login: it opens a connection of its own for the copy.')
        return
    }

    if (-not $Path) {
        $dlg = New-Object System.Windows.Forms.OpenFileDialog
        $dlg.Title = 'File to copy to the device'
        try { if ($dlg.ShowDialog($State.Form) -ne 'OK') { return }; $Path = $dlg.FileName } finally { $dlg.Dispose() }
    }
    if (-not $Destination) {
        $answer = Show-PSTermInputDialog -State $State -Title 'Copy a file' -Prompt 'Destination on device (a file system, optionally with a folder):' -Value 'flash:'
        if (-not $answer -or -not ([string]$answer.Value).Trim()) { return }
        $Destination = ([string]$answer.Value).Trim()
    }
    $name = [System.IO.Path]::GetFileName($Path)
    if (-not $NoConfirm) {
        $size = Format-PSTermBytes (Get-Item -LiteralPath $Path).Length
        $text = "Copy '$name' ($size) to $Destination on $($profile.name)?`r`n`r`nPSTerm checks the free space and that the SCP server is on, copies, and compares the MD5. A file of the same name on the device is replaced. Nothing is configured."
        if ((Show-PSTermMessage -Theme $theme -Owner $State.Form -Title 'Copy a file' -Buttons YesNo -YesText 'Copy' -NoText 'Cancel' -Message $text) -ne 'Yes') { return }
    }

    $job = Start-PSTermDeviceCopyJob -Profile (Get-PSTermConnectProfile -Store $State.Store -Profile $profile -Settings (Import-PSTermSettings -Root $State.Root)) `
        -Login $login -Driver (Get-PSTermDriver -Name 'cisco-ios' -Root $State.Root) -Path $Path -Destination $Destination
    if ($NoDialog) { return $job }
    Show-PSTermDeviceCopyProgress -State $State -Job $job -Title "Copying $name to $($profile.name)"
}

function Start-PSTermDeviceCopyJob {
    param([Parameter(Mandatory)]$Profile, [Parameter(Mandatory)]$Login, [Parameter(Mandatory)]$Driver,
        [Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$Destination)

    $status = [hashtable]::Synchronized(@{ Step = 'Starting'; Percent = -1; Cancel = $false; Done = $false; Error = ''; Result = $null; Session = $null; Upload = $null })
    $runspace = [runspacefactory]::CreateRunspace((New-PSTermWorkerState))
    $runspace.Open()
    $ps = [powershell]::Create()
    $ps.Runspace = $runspace
    [void]$ps.AddScript({
        param($Profile, $Login, $Driver, $Path, $Destination, $Status)
        try { $Status.Result = Copy-PSTermDeviceFile -Profile $Profile -Login $Login -Driver $Driver -Path $Path -Destination $Destination -Status $Status }
        catch { $Status.Error = $(if ($Status.Cancel) { 'Canceled.' } else { $_.Exception.Message }) }
        finally { $Status.Done = $true }
    }.ToString())
    foreach ($argument in $Profile, $Login, $Driver, $Path, $Destination, $status) { [void]$ps.AddArgument($argument) }
    [pscustomobject]@{ Status = $status; PowerShell = $ps; Runspace = $runspace; Handle = $ps.BeginInvoke() }
}

function Stop-PSTermDeviceCopyJob {
    <# Ask it to stop, and close what it is waiting for so it notices. #>
    param([Parameter(Mandatory)]$Job)
    $Job.Status.Cancel = $true
    foreach ($thing in 'Upload', 'Session') {
        $held = $Job.Status[$thing]
        if ($held) { try { if ($thing -eq 'Upload') { $held.Cancel() } else { $held.Dispose() } } catch { } }
    }
}

function Close-PSTermDeviceCopyJob {
    param([Parameter(Mandatory)]$Job)
    try { [void]$Job.PowerShell.EndInvoke($Job.Handle) } catch { }
    $Job.PowerShell.Dispose()
    $Job.Runspace.Dispose()
}

function Show-PSTermDeviceCopyProgress {
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)]$Job, [Parameter(Mandatory)][string]$Title)

    $theme = $State.Theme
    $status = $Job.Status
    $shell = New-PSTermDialogShell -State $State -Title 'Copy a file' -Width 560 -Height 190 -OkText 'Close' -CancelText 'Cancel'
    $form = $shell.Form; $scale = $shell.Scale
    $shell.Ok.Visible = $false

    $head = New-Object System.Windows.Forms.Label
    $head.Dock = 'Top'; $head.Height = [int]($form.Font.Height * 1.8); $head.AutoEllipsis = $true; $head.Text = $Title
    $line = New-Object System.Windows.Forms.Label
    $line.Dock = 'Top'; $line.Height = [int]($form.Font.Height * 3.2); $line.ForeColor = $theme.TextMuted; $line.Tag = 'muted'
    $line.Text = 'Starting...'
    $track = New-Object System.Windows.Forms.Panel
    $track.Dock = 'Top'; $track.Height = [int](12 * $scale); $track.BackColor = $theme.Field; $track.Tag = 'progress-track'; $track.Visible = $false
    $fill = New-Object System.Windows.Forms.Panel
    $fill.Dock = 'Left'; $fill.Width = 0; $fill.BackColor = $theme.Accent; $fill.Tag = 'progress-fill'
    $track.Controls.Add($fill)
    $gap = New-Object System.Windows.Forms.Panel; $gap.Dock = 'Top'; $gap.Height = [int](8 * $scale)
    $shell.Body.Controls.Add($line)
    $shell.Body.Controls.Add($gap)
    $shell.Body.Controls.Add($track)
    $shell.Body.Controls.Add($head)

    $timer = New-Object System.Windows.Forms.Timer
    $timer.Interval = 200
    $timer.Add_Tick({
        if ($status.Done) { $timer.Stop(); $form.DialogResult = 'OK'; $form.Close(); return }
        $line.Text = $(if ($status.Cancel) { 'Canceling...' } else { "$($status.Step)$(if ($status.Percent -ge 0) { ": $($status.Percent)%" })" })
        if ($status.Percent -ge 0) { $track.Visible = $true; $fill.Width = [int]($track.ClientSize.Width * $status.Percent / 100.0) }
        else { $track.Visible = $false }
    }.GetNewClosure())

    $shell.Cancel.DialogResult = 'None'
    $shell.Cancel.Add_Click({ Stop-PSTermDeviceCopyJob -Job $Job }.GetNewClosure())
    $form.Add_FormClosing({
        param($s, $e)
        if (-not $status.Done) { Stop-PSTermDeviceCopyJob -Job $Job; $e.Cancel = $true }
    }.GetNewClosure())
    $timer.Start()
    try { [void](Show-PSTermDialogShell -Shell $shell -State $State) }
    finally { $timer.Dispose() }

    Close-PSTermDeviceCopyJob -Job $Job
    if ($status.Error) {
        Set-PSTermStatusMessage -State $State -Message "Copy failed: $($status.Error)" -Level Warning
        [void](Show-PSTermMessage -Theme $theme -Owner $State.Form -Title 'Copy a file' -Level Warning -Message $status.Error)
    }
    else {
        Set-PSTermStatusMessage -State $State -Message $status.Result.Message
        [void](Show-PSTermMessage -Theme $theme -Owner $State.Form -Title 'Copy a file' -Message "$($status.Result.Message)`r`n`r`nMD5 $($status.Result.Md5)")
    }
}

function Start-PSTermTransfer {
    <#
    .SYNOPSIS
        Ask for the file, say what has to be done on the device, start the transfer and show its progress.
    .PARAMETER Path
        For the tests: the file or folder to use instead of asking with a file dialog.
    .PARAMETER NoConfirm
        For the tests: do not ask the question before starting.
    #>
    param(
        [Parameter(Mandatory)]$State,
        [Parameter(Mandatory)][ValidateSet('Send', 'Receive')][string]$Direction,
        [Parameter(Mandatory)][ValidateSet('xmodem', 'xmodem-1k', 'ymodem')][string]$Protocol,
        [string]$Path = '',
        [switch]$NoConfirm,
        [switch]$NoDialog
    )

    $theme = $State.Theme
    $tab = Get-PSTermActiveTab -State $State
    $why = Test-PSTermTransferPossible -Tab $tab
    if ($why) { [void](Show-PSTermMessage -Theme $theme -Owner $State.Form -Title 'File transfer' -Message $why -Level Warning); return $null }

    $overwrite = $false
    if (-not $Path) {
        if ($Direction -eq 'Send') {
            $dlg = New-Object System.Windows.Forms.OpenFileDialog
            $dlg.Title = 'File to send'
            try { if ($dlg.ShowDialog($State.Form) -ne 'OK') { return $null }; $Path = $dlg.FileName } finally { $dlg.Dispose() }
        }
        elseif ($Protocol -eq 'xmodem') {
            $dlg = New-Object System.Windows.Forms.SaveFileDialog
            $dlg.Title = 'Save the received file as'; $dlg.OverwritePrompt = $true
            try { if ($dlg.ShowDialog($State.Form) -ne 'OK') { return $null }; $Path = $dlg.FileName; $overwrite = $true } finally { $dlg.Dispose() }
        }
        else {
            $Path = Select-PSTermFolder -Owner $State.Form -Title 'Folder for received files (an existing file is never overwritten)'
            if (-not $Path) { return $null }
        }
    }
    elseif ($Direction -eq 'Receive' -and $Protocol -eq 'xmodem') { $overwrite = $true }

    if (-not $NoConfirm) {
        $name = $(if ($Direction -eq 'Send') { [System.IO.Path]::GetFileName($Path) } else { $Path })
        $text = $(if ($Direction -eq 'Send') {
            "Send '$name' with $($Protocol.ToUpperInvariant()).`r`n`r`nStart the receiving side on the device first (for a Cisco boot loader or IOS: the xmodem or ymodem copy command). While the file is sent, the screen is not updated and the keyboard is not used. PSTerm waits up to a minute for the device to ask for the file.`r`n`r`nStart the transfer now?"
        } else {
            "Receive with $($Protocol.ToUpperInvariant()) into:`r`n$name`r`n`r`nStart the sending side on the device first, then start this. PSTerm asks the device to send and waits up to a minute for it to begin.`r`n`r`nStart the transfer now?"
        })
        if ((Show-PSTermMessage -Theme $theme -Owner $State.Form -Title 'File transfer' -Buttons YesNo -Message $text) -ne 'Yes') { return $null }
    }

    $options = New-Object PSTerm.Transfer.TransferOptions
    $job = $null
    try {
        if ($Direction -eq 'Send') { $job = [PSTerm.Transfer.TransferJob]::StartSend($tab.Session, $Protocol, $Path, $options) }
        else { $job = [PSTerm.Transfer.TransferJob]::StartReceive($tab.Session, $Protocol, $Path, $overwrite, $options) }
    }
    catch {
        [void](Show-PSTermMessage -Theme $theme -Owner $State.Form -Title 'File transfer' -Message "The transfer could not be started: $($_.Exception.Message)" -Level Warning)
        return $null
    }
    Set-PSTermStatusMessage -State $State -Message "${Direction} ${Protocol}: waiting for the device..."
    if ($NoDialog) { return $job }
    Show-PSTermTransferProgress -State $State -Job $job -Tab $tab
    $job
}

function Format-PSTermBytes {
    param([long]$Bytes)
    if ($Bytes -lt 1024) { return "$Bytes bytes" }
    if ($Bytes -lt 1048576) { return ('{0:N1} KB' -f ($Bytes / 1024.0)) }
    ('{0:N2} MB' -f ($Bytes / 1048576.0))
}

function Show-PSTermTransferProgress {
    <#
    .SYNOPSIS
        A window that shows how a transfer is going and lets it be cancelled. Closes itself when the transfer ends,
        and says how it ended in the status line and (for a failure) in a message.
    #>
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)]$Job, $Tab)

    $theme = $State.Theme
    $shell = New-PSTermDialogShell -State $State -Title $(if ($Job.Sending) { 'Sending a file' } else { 'Receiving a file' }) -Width 520 -Height 170 -OkText 'Close' -CancelText 'Cancel'
    $form = $shell.Form; $scale = $shell.Scale
    $shell.Ok.Visible = $false

    $title = New-Object System.Windows.Forms.Label
    $title.Dock = 'Top'; $title.Height = [int]($form.Font.Height * 1.8); $title.AutoEllipsis = $true
    $title.Text = "$($Job.Protocol.ToUpperInvariant()): $(if ($Job.Sending) { [System.IO.Path]::GetFileName($Job.Path) } else { $Job.Path })"
    $line = New-Object System.Windows.Forms.Label
    $line.Dock = 'Top'; $line.Height = [int]($form.Font.Height * 1.8); $line.ForeColor = $theme.TextMuted; $line.Tag = 'muted'
    $line.Text = 'Waiting for the device...'
    $track = New-Object System.Windows.Forms.Panel
    $track.Dock = 'Top'; $track.Height = [int](12 * $scale); $track.BackColor = $theme.Field; $track.Tag = 'progress-track'; $track.Visible = $false
    $fill = New-Object System.Windows.Forms.Panel
    $fill.Dock = 'Left'; $fill.Width = 0; $fill.BackColor = $theme.Accent; $fill.Tag = 'progress-fill'
    $track.Controls.Add($fill)
    $gap = New-Object System.Windows.Forms.Panel; $gap.Dock = 'Top'; $gap.Height = [int](10 * $scale)
    $shell.Body.Controls.Add($line)
    $shell.Body.Controls.Add($gap)
    $shell.Body.Controls.Add($track)
    $shell.Body.Controls.Add((& { $g = New-Object System.Windows.Forms.Panel; $g.Dock = 'Top'; $g.Height = [int](10 * $scale); $g }))
    $shell.Body.Controls.Add($title)

    $ctx = @{ Cancelling = $false }
    $timer = New-Object System.Windows.Forms.Timer
    $timer.Interval = 200
    $timer.Add_Tick({
        $p = $Job.Progress
        if ($Job.Done) {
            $timer.Stop()
            $form.DialogResult = 'OK'
            $form.Close()
            return
        }
        $text = $(if ($p.Message) { $p.Message } else { "$(Format-PSTermBytes $p.Bytes)$(if ($p.Total -ge 0) { ' of ' + (Format-PSTermBytes $p.Total) })" })
        if ($p.Retries -gt 0) { $text += "   ($(Format-PSTermCount $p.Retries 'block') repeated)" }
        if ($ctx.Cancelling) { $text = 'Canceling...' }
        $line.Text = $text
        # A bar only when the length is known (YMODEM sends it, XMODEM does not).
        if ($p.Total -gt 0) { $track.Visible = $true; $fill.Width = [int]($track.ClientSize.Width * [Math]::Min(1.0, $p.Bytes / [double]$p.Total)) }
    }.GetNewClosure())

    $shell.Cancel.DialogResult = 'None'
    $shell.Cancel.Add_Click({ $ctx.Cancelling = $true; $Job.Cancel() }.GetNewClosure())
    $form.Add_FormClosing({
        param($s, $e)
        # Closing the window ends the transfer, but never leaves the line half-taken: it waits for the job to stop.
        if (-not $Job.Done) { $ctx.Cancelling = $true; $Job.Cancel(); $e.Cancel = $true }
    }.GetNewClosure())
    $timer.Start()
    try { [void](Show-PSTermDialogShell -Shell $shell -State $State) }
    finally { $timer.Dispose() }

    $r = $Job.Result
    if ($r -and $r.Success) {
        $names = @($r.Files) -join ', '
        Set-PSTermStatusMessage -State $State -Message "Transfer finished: $(Format-PSTermBytes $r.Bytes)$(if ($names) { " ($names)" }), $(Format-PSTermCount $r.Retries 'block') repeated."
        if ($Tab -and $Tab.Control) { try { $Tab.Control.Focus() | Out-Null } catch { } }
    }
    else {
        $msg = $(if ($r) { [string]$r.Error } else { 'The transfer did not finish.' })
        Set-PSTermStatusMessage -State $State -Message "Transfer failed: $msg" -Level Warning
        [void](Show-PSTermMessage -Theme $theme -Owner $State.Form -Title 'File transfer' -Level Warning -Message "The transfer did not complete: $msg")
    }
}

#endregion
