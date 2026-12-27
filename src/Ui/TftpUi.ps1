#region TFTP server

# The window of the built-in TFTP server, for firmware upgrades and ROMMON recovery. The server itself is in
# src\Core\Tftp: read-only, one folder, one address, never started except by the Start button, and stopped when
# this window (or PSTerm) is closed. The window is not modal, so the command can be typed into the terminal
# while the transfer is watched. It runs on threads of its own; a timer reads what it has done.

Set-StrictMode -Version Latest

function Get-PSTermTftpAddress {
    <# The address chosen in the window, as the object with Address, Mask and Adapter; $null when there is none. #>
    param([Parameter(Mandatory)]$View)
    $at = $View.Listen.SelectedIndex
    if ($at -ge 0 -and $at -lt @($View.Addresses).Count) { @($View.Addresses)[$at] } else { $null }
}

function Update-PSTermTftpAddresses {
    <# Read the addresses of this PC again, keeping the chosen one. #>
    param([Parameter(Mandatory)]$View)

    $chosen = Get-PSTermTftpAddress -View $View
    $wanted = $(if ($chosen) { $chosen.Address } else { $View.Wanted })
    $found = @([PSTerm.Tftp.TftpServer]::LocalAddresses())
    # For the tests: an address the list would not have (the loopback one).
    if ($View.Extra -and -not @($found | Where-Object { $_.Address -eq $View.Extra }).Count) {
        $found = @([pscustomobject]@{ Address = $View.Extra; Mask = '255.0.0.0'; Adapter = 'this PC only' }) + $found
    }
    $texts = @($found | ForEach-Object { "$($_.Address)   $($_.Adapter)" })
    if (($texts -join "`n") -eq (@($View.Listen.Items) -join "`n")) { return }
    $View.Addresses = $found
    $View.Listen.Items.Clear()
    foreach ($text in $texts) { [void]$View.Listen.Items.Add($text) }
    $pick = 0
    for ($i = 0; $i -lt $found.Count; $i++) { if ($found[$i].Address -eq $wanted) { $pick = $i } }
    if ($found.Count) { $View.Listen.SelectedIndex = $pick }
}

function Update-PSTermTftpFiles {
    <# The files of the chosen folder, to build the command from. #>
    param([Parameter(Mandatory)]$View)

    $names = @([PSTerm.Tftp.TftpPaths]::Files($View.Folder.Text.Trim()))
    if (($names -join "`n") -eq (@($View.File.Items) -join "`n")) { return }
    $text = $View.File.Text
    $View.File.Items.Clear()
    foreach ($name in $names) { [void]$View.File.Items.Add($name) }
    # A name in a folder below is typed, never listed: it stays.
    if ($text -and ($names -contains $text -or $text -match '[\\/]')) { $View.File.Text = $text }
    elseif ($names.Count -eq 1) { $View.File.SelectedIndex = 0 }
    else { $View.File.Text = '' }
}

function Update-PSTermTftpCommand {
    param([Parameter(Mandatory)]$View)

    $address = Get-PSTermTftpAddress -View $View
    $text = [PSTerm.Tftp.TftpCommands]::Build($View.Kind.SelectedIndex, $(if ($address) { $address.Address } else { '' }),
        $(if ($address) { $address.Mask } else { '' }), $View.File.Text.Trim())
    $text = $text -replace "`n", "`r`n"
    if ($View.Command.Text -cne $text) { $View.Command.Text = $text }
}

function Get-PSTermTftpMinutes {
    <# The quiet time typed in the window, 1 to 1440 minutes; anything else is the default. #>
    param([string]$Text)
    $minutes = 0
    if ([int]::TryParse($Text.Trim(), [ref]$minutes) -and $minutes -ge 1 -and $minutes -le 1440) { return $minutes }
    [PSTerm.Tftp.TftpServer]::DefaultIdleMinutes
}

function Set-PSTermTftpStatus {
    param([Parameter(Mandatory)]$View, [string]$Text, [switch]$Warning)
    if ($View.Status.Text -cne $Text) { $View.Status.Text = $Text }
    $color = $(if ($Warning) { $View.Theme.Warning } else { $View.Theme.TextMuted })
    if ($View.Status.ForeColor -ne $color) { $View.Status.ForeColor = $color }
}

function Set-PSTermTftpRunning {
    <# The button and the fields that cannot change under a running server. #>
    param([Parameter(Mandatory)]$View, [bool]$Running)
    $View.Start.Text = $(if ($Running) { 'Stop' } else { 'Start' })
    foreach ($control in $View.Folder, $View.Browse, $View.Listen, $View.Refresh) { $control.Enabled = -not $Running }
}

function Update-PSTermTftpList {
    <# The requests of the server in the table, newest first. #>
    param([Parameter(Mandatory)]$View, [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Entries)

    $seen = @{}
    foreach ($entry in $Entries) {
        $seen[$entry.Id] = $true
        $sent = $(if ($entry.State -eq 'Refused' -or $entry.Total -lt 0) { '' }
            elseif ($entry.State -eq 'Done') { Format-PSTermBytes $entry.Bytes }
            else {
                $percent = $(if ($entry.Total -gt 0) { [int][Math]::Floor(100.0 * [Math]::Min($entry.Bytes, $entry.Total) / $entry.Total) } else { 0 })
                "$percent% of $(Format-PSTermBytes $entry.Total)"
            })
        $status = [string]$entry.Message
        if ($entry.Repeated -gt 0) { $status += "  ($(Format-PSTermCount $entry.Repeated 'packet') repeated)" }
        $row = $View.Rows[$entry.Id]
        if (-not $row) {
            $View.Grid.Rows.Insert(0, 1)
            $row = $View.Grid.Rows[0]
            $row.Tag = $entry.Id
            $View.Rows[$entry.Id] = $row
            $row.Cells[0].Value = $entry.Time.ToString('HH:mm:ss')
            $row.Cells[1].Value = $entry.Client
            $row.Cells[2].Value = $entry.FileName
            $View.Grid.ClearSelection()
        }
        if ([string]$row.Cells[3].Value -cne $sent) { $row.Cells[3].Value = $sent }
        if ([string]$row.Cells[4].Value -cne $status) {
            $row.Cells[4].Value = $status
            $row.Cells[4].Style.ForeColor = $(if ($entry.State -eq 'Failed' -or $entry.State -eq 'Refused') { $View.Theme.Warning } else { [System.Drawing.Color]::Empty })
        }
    }
    foreach ($id in @($View.Rows.Keys)) {
        if (-not $seen.ContainsKey($id)) { $View.Grid.Rows.Remove($View.Rows[$id]); $View.Rows.Remove($id) }
    }
}

function Update-PSTermTftpView {
    <# What the timer does: show the transfers, how long the server still runs, and why it stopped. #>
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)]$View)

    # The theme can be switched while the window is open.
    if (-not [object]::ReferenceEquals($View.Theme, $State.Theme)) {
        $View.Theme = $State.Theme
        $View.Tips.Apply((New-PSTermControlTheme -Theme $State.Theme))
        Set-PSTermFormTheme -Control $View.Form -Theme $State.Theme
        foreach ($row in $View.Grid.Rows) { if ($row.Cells[4].Style.ForeColor -ne [System.Drawing.Color]::Empty) { $row.Cells[4].Style.ForeColor = $State.Theme.Warning } }
    }
    $server = $View.Server
    if (-not $server) { return }
    $running = $server.Running
    Update-PSTermTftpList -View $View -Entries @($server.Snapshot())
    if ($running) {
        $left = $server.SecondsUntilIdleStop
        $active = $server.ActiveCount
        $rest = $(if ($active) { "$(Format-PSTermCount $active 'transfer') running." } elseif ($left -ge 0) { 'Stops in {0}:{1:00} without a request.' -f [Math]::Floor($left / 60), ($left % 60) } else { '' })
        Set-PSTermTftpStatus -View $View -Text "Listening on $($server.Address), UDP port $($server.Port). $rest"
    }
    else {
        Set-PSTermTftpStatus -View $View -Text ([string]$server.StopReason) -Warning:($server.StopReason -ne 'Stopped.')
        Set-PSTermTftpRunning -View $View -Running $false
        $server.Dispose()
        $View.Server = $null
    }
}

function Switch-PSTermTftpServer {
    <# The Start / Stop button. #>
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)]$View)

    if ($View.Server) {
        $View.Server.Stop()
        Update-PSTermTftpView -State $State -View $View
        return
    }
    $address = Get-PSTermTftpAddress -View $View
    try {
        if (-not $address) { throw 'No network address to listen on. Connect the cable, give the adapter an address, then press Refresh.' }
        $server = New-Object PSTerm.Tftp.TftpServer($View.Folder.Text.Trim(), $address.Address, $View.Port)
        $server.IdleTimeout = [TimeSpan]::FromMinutes((Get-PSTermTftpMinutes -Text $View.Idle.Text))
        $server.Start()
    }
    catch {
        Set-PSTermTftpStatus -View $View -Text $_.Exception.GetBaseException().Message -Warning
        return
    }
    $View.Server = $server
    $View.Rows = @{}
    $View.Grid.Rows.Clear()
    $View.Idle.Text = [string][int]$server.IdleTimeout.TotalMinutes
    Set-PSTermTftpRunning -View $View -Running $true
    Update-PSTermTftpFiles -View $View
    Update-PSTermTftpView -State $State -View $View
    Set-PSTermStatusMessage -State $State -Message "TFTP server running on $($address.Address): read-only, from $($server.Folder)."
}

function Show-PSTermTftpServer {
    <#
    .SYNOPSIS
        The TFTP server window (one at a time). Returns its view object.
    .PARAMETER Folder
        For the tests, as are -Address (also added to the list) and -Port.
    #>
    param([Parameter(Mandatory)]$State, [string]$Folder = '', [string]$Address = '', [int]$Port = 69)

    if ($State.PSObject.Properties['Tftp'] -and $State.Tftp -and -not $State.Tftp.Form.IsDisposed) {
        $State.Tftp.Form.Activate()
        return $State.Tftp
    }
    # What was last used, for as long as PSTerm runs.
    $last = $(if ($State.PSObject.Properties['TftpLast']) { $State.TftpLast } else { @{ Folder = ''; Address = ''; Minutes = '15'; Kind = 0 } })
    if (-not $Folder) { $Folder = [string]$last.Folder }

    $theme = $State.Theme
    $shell = New-PSTermDialogShell -State $State -Title 'TFTP server' -Width 780 -Height 640 -OkText 'Start' -CancelText 'Close'
    $scale = $shell.Scale
    $form = $shell.Form
    $form.FormBorderStyle = 'Sizable'
    $form.MinimumSize = New-Object System.Drawing.Size([int](640 * $scale), [int](520 * $scale))
    $form.StartPosition = 'Manual'
    $form.AcceptButton = $null
    $shell.Ok.DialogResult = 'None'
    $shell.Cancel.DialogResult = 'None'
    $font = New-PSTermFont

    $fields = New-PSTermFieldGrid
    $fields.Dock = 'Top'
    $folderRow = New-PSTermPickRow -Control (New-PSTermTextField $Folder) -Button 'Browse...'
    [void](Add-PSTermField $fields 'Folder' $folderRow $theme -Tips $shell.Tips -Tip 'The folder with the files to send, for example the firmware image. Devices can read the files in it (and in its subfolders) and nothing else; nothing can be written.')
    $addressRow = New-PSTermPickRow -Control (New-PSTermComboField -Items @()) -Button 'Refresh'
    [void](Add-PSTermField $fields 'Listen on' $addressRow $theme -Tips $shell.Tips -Tip 'The address of this PC the device can reach: the one of the adapter cabled to it or to its network.')
    $idle = Add-PSTermField $fields 'Stop after (min)' (New-PSTermComboField -Items @('5', '15', '30', '60', '240') -Value ([string]$last.Minutes) -Editable) $theme -Tips $shell.Tips `
        -Tip 'Minutes without a request after which the server stops by itself (1 to 1440). A running transfer is never cut off.'
    $file = Add-PSTermField $fields 'File' (New-PSTermComboField -Items @() -Editable) $theme -Tips $shell.Tips -Tip 'The file the device is to fetch: its name goes into the line below. A file in a subfolder can be typed as sub/name.'
    $kind = Add-PSTermField $fields 'Device' (New-PSTermComboField -Items @([PSTerm.Tftp.TftpCommands]::Kinds())) $theme -Tips $shell.Tips -Tip 'The kind of device, for the line to type there.'
    $kind.SelectedIndex = [int]$last.Kind

    $command = New-Object System.Windows.Forms.TextBox
    $command.Multiline = $true; $command.ReadOnly = $true; $command.WordWrap = $true; $command.ScrollBars = 'None'
    $command.Font = New-PSTermMonospaceFont -Family 'Consolas' -Size 9.5
    $commandRow = New-PSTermPickRow -Control $command -Button 'Copy'
    $commandRow.Height = 6 * $command.Font.Height + [int](8 * $scale)
    $copy = $commandRow.Controls[1]
    $copy.Dock = 'Top'; $copy.Height = $shell.RowHeight
    [void](Add-PSTermField $fields 'On the device' $commandRow $theme -Tips $shell.Tips -Tip 'Type this on the device (in its console or SSH session), then watch the transfer below.')
    $fields.ResumeLayout()

    $status = New-Object System.Windows.Forms.Label
    $status.Dock = 'Top'
    $status.Height = [int]($font.Height * 2.9)
    $status.ForeColor = $theme.TextMuted; $status.Tag = 'muted'
    $status.Padding = New-Object System.Windows.Forms.Padding(8, 4, 8, 0)
    $status.Text = 'Stopped. The server runs only after Start, and stops when this window is closed.'

    $note = New-Object System.Windows.Forms.Label
    $note.Dock = 'Bottom'
    $note.Height = [int]($font.Height * 3.0)
    $note.ForeColor = $theme.TextMuted; $note.Tag = 'muted'
    $note.Padding = New-Object System.Windows.Forms.Padding(8, 4, 8, 0)
    $note.Text = 'TFTP has no passwords: anyone who reaches this address can read the files in the folder while the server runs. ' +
        'If Windows Firewall asks, allow PowerShell; a device that times out with nothing listed here is being blocked.'

    $grid = New-Object System.Windows.Forms.DataGridView
    $grid.Dock = 'Fill'
    $grid.ReadOnly = $true; $grid.AllowUserToAddRows = $false; $grid.AllowUserToDeleteRows = $false
    $grid.RowHeadersVisible = $false; $grid.SelectionMode = 'FullRowSelect'; $grid.MultiSelect = $false
    $grid.AllowUserToResizeRows = $false; $grid.ColumnHeadersHeightSizeMode = 'AutoSize'
    $grid.AutoSizeColumnsMode = 'Fill'; $grid.AutoSizeRowsMode = 'AllCells'
    $grid.ShowCellToolTips = $false    # the system draws those in white
    $grid.Font = $form.Font
    $grid.AccessibleName = 'Transfers'
    [System.Windows.Forms.DataGridView].GetProperty('DoubleBuffered', [System.Reflection.BindingFlags]'NonPublic,Instance').SetValue($grid, $true, $null)
    foreach ($column in @(@('Time', 12), @('Device', 22), @('File', 22), @('Sent', 18), @('Status', 36))) {
        $at = $grid.Columns.Add($column[0], $column[0])
        $grid.Columns[$at].FillWeight = $column[1]
        $grid.Columns[$at].SortMode = 'NotSortable'
    }
    $grid.Columns[4].DefaultCellStyle.WrapMode = 'True'
    Set-PSTermGridTheme -Grid $grid -Theme $theme

    $shell.Body.Controls.Add($grid)
    $shell.Body.Controls.Add($status)
    $shell.Body.Controls.Add($fields)
    $shell.Body.Controls.Add($note)
    # The keyboard starts at the folder and goes down.
    $fields.TabIndex = 0; $grid.TabIndex = 1
    $folderBox = $folderRow.Tag
    $form.Add_Shown({ $folderBox.Focus() | Out-Null }.GetNewClosure())

    $view = @{
        Form = $form; Tips = $shell.Tips; Theme = $theme; Folder = $folderRow.Tag; Browse = $folderRow.Controls[1]
        Listen = $addressRow.Tag; Refresh = $addressRow.Controls[1]; Idle = $idle; File = $file; Kind = $kind
        Command = $command; Copy = $copy; Status = $status; Grid = $grid; Start = $shell.Ok; Close = $shell.Cancel
        Addresses = @(); Wanted = $(if ($Address) { $Address } else { [string]$last.Address }); Extra = $Address; Port = $Port
        Server = $null; Rows = @{}; Timer = $null
    }
    $shell.Tips.SetTip($view.Browse, 'Choose the folder with the files to send.')
    $shell.Tips.SetTip($view.Refresh, 'Read this PC''s addresses again.')
    $shell.Tips.SetTip($view.Copy, 'Copy the line to the clipboard.')
    $shell.Tips.SetTip($view.Start, 'Start or stop the server.')
    $shell.Tips.SetTip($view.Close, 'Close the window. The server stops with it.')

    Update-PSTermTftpAddresses -View $view
    Update-PSTermTftpFiles -View $view
    Update-PSTermTftpCommand -View $view

    $view.Browse.Add_Click({
        $picked = Select-PSTermFolder -Owner $view.Form -Title 'Folder with the files the device may fetch' -Current $view.Folder.Text
        if ($picked) { $view.Folder.Text = $picked; Update-PSTermTftpFiles -View $view; Update-PSTermTftpCommand -View $view }
    }.GetNewClosure())
    # Read when the box is left or Enter is pressed, not on every letter: a half-typed share name takes seconds to fail.
    $view.Folder.Add_Leave({ Update-PSTermTftpFiles -View $view; Update-PSTermTftpCommand -View $view }.GetNewClosure())
    $view.Folder.Add_KeyDown({
        param($sender, $e)
        if ($e.KeyCode -ne 'Return') { return }
        $e.SuppressKeyPress = $true
        Update-PSTermTftpFiles -View $view; Update-PSTermTftpCommand -View $view
    }.GetNewClosure())
    $view.Refresh.Add_Click({ Update-PSTermTftpAddresses -View $view; Update-PSTermTftpCommand -View $view }.GetNewClosure())
    $view.Listen.Add_SelectedIndexChanged({ Update-PSTermTftpCommand -View $view }.GetNewClosure())
    $view.Kind.Add_SelectedIndexChanged({ Update-PSTermTftpCommand -View $view }.GetNewClosure())
    $view.File.Add_TextChanged({ Update-PSTermTftpCommand -View $view }.GetNewClosure())
    $view.File.Add_SelectedIndexChanged({ Update-PSTermTftpCommand -View $view }.GetNewClosure())
    $view.Idle.Add_TextChanged({
        if ($view.Server) { $view.Server.IdleTimeout = [TimeSpan]::FromMinutes((Get-PSTermTftpMinutes -Text $view.Idle.Text)) }
    }.GetNewClosure())
    $view.Copy.Add_Click({
        try { [System.Windows.Forms.Clipboard]::SetText($view.Command.Text) }
        catch { Set-PSTermTftpStatus -View $view -Text 'The clipboard is in use by another program; try again.' -Warning }
    }.GetNewClosure())
    $view.Start.Add_Click({ Switch-PSTermTftpServer -State $State -View $view }.GetNewClosure())
    $view.Close.Add_Click({ $view.Form.Close() }.GetNewClosure())

    # A file copied into the folder, or a cable plugged in, shows when the window is come back to.
    $form.Add_Activated({
        if ($view.Server) { Update-PSTermTftpFiles -View $view }
        else { Update-PSTermTftpFiles -View $view; Update-PSTermTftpAddresses -View $view }
        Update-PSTermTftpCommand -View $view
    }.GetNewClosure())

    $timer = New-Object System.Windows.Forms.Timer
    $timer.Interval = 300
    $view.Timer = $timer
    $timer.Add_Tick({ Update-PSTermTftpView -State $State -View $view }.GetNewClosure())

    $form.Add_FormClosing({
        param($sender, $e)
        # Closing PSTerm itself asks in Confirm-PSTermClose.
        if ($e.CloseReason -eq 'UserClosing' -and $view.Server -and $view.Server.ActiveCount -gt 0) {
            $answer = Show-PSTermMessage -Theme $State.Theme -Owner $view.Form -Title 'TFTP server' -Buttons YesNo -YesText 'Stop' -NoText 'Keep open' `
                -Message 'A file is being sent. Closing this window stops the server and the transfer.'
            if ($answer -ne 'Yes') { $e.Cancel = $true }
        }
    }.GetNewClosure())
    $form.Add_FormClosed({
        $view.Timer.Stop(); $view.Timer.Dispose()
        if ($view.Server) { $view.Server.Dispose(); $view.Server = $null }
        $address = Get-PSTermTftpAddress -View $view
        Add-Member -InputObject $State -NotePropertyName TftpLast -Force -NotePropertyValue @{
            Folder = $view.Folder.Text.Trim(); Address = $(if ($address) { $address.Address } else { '' })
            Minutes = [string](Get-PSTermTftpMinutes -Text $view.Idle.Text); Kind = $view.Kind.SelectedIndex
        }
        $State.Tftp = $null
        $view.Tips.Dispose()
    }.GetNewClosure())

    Add-Member -InputObject $State -NotePropertyName Tftp -NotePropertyValue $view -Force
    Set-PSTermFormTheme -Control $form -Theme $theme
    # Over the middle of the main window; CenterParent is for modal windows only.
    $area = [System.Windows.Forms.Screen]::FromControl($State.Form).WorkingArea
    $form.Size = New-Object System.Drawing.Size([Math]::Min($form.Width, $area.Width), [Math]::Min($form.Height, $area.Height))
    $form.Location = New-Object System.Drawing.Point(
        [Math]::Max($area.Left, [Math]::Min($area.Right - $form.Width, $State.Form.Left + [int](($State.Form.Width - $form.Width) / 2))),
        [Math]::Max($area.Top, [Math]::Min($area.Bottom - $form.Height, $State.Form.Top + [int](($State.Form.Height - $form.Height) / 2))))
    $form.Show($State.Form)
    $grid.ClearSelection()
    $timer.Start()
    $view
}
