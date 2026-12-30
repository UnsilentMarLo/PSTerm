<#
.SYNOPSIS
    Profile editor, command palette, scrollback search and the application menu.

.DESCRIPTION
    Every dialog here is laid out with TableLayoutPanel and auto-sizing, never
    absolute coordinates, so it survives display scaling and longer translations.
#>

Set-StrictMode -Version Latest

# The tooltip set the editor is currently filling in, so Add-PSTermField can attach tips.
$script:DialogTips = $null

# =============================================================================
# Small layout helpers
# =============================================================================

function New-PSTermLabel {
    param([string]$Text, $Theme)
    $label = New-Object System.Windows.Forms.Label
    $label.Text = $Text
    $label.AutoSize = $true
    $label.Anchor = 'Left'
    $label.Margin = New-Object System.Windows.Forms.Padding(3, 6, 8, 3)
    if ($Theme) { $label.ForeColor = $Theme.Text }
    $label
}

function New-PSTermFieldGrid {
    <#
    .SYNOPSIS
        A two-column label/field grid that grows with its contents.
    #>
    $grid = New-Object System.Windows.Forms.TableLayoutPanel
    $grid.ColumnCount = 2
    $grid.AutoSize = $true
    $grid.AutoSizeMode = 'GrowAndShrink'
    $grid.Dock = 'Top'
    $grid.Padding = New-Object System.Windows.Forms.Padding(8)
    [void]$grid.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle('AutoSize')))
    [void]$grid.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle('Percent', 100)))
    # Every Add would otherwise re-run an auto-size table layout over all the rows
    # so far. The caller resumes layout once, when the grid is complete.
    $grid.SuspendLayout()
    $grid
}

function Add-PSTermField {
    <#
    .SYNOPSIS
        Add a labelled control to a field grid and return the control.
    #>
    param($Grid, [string]$Label, $Control, $Theme, [string]$Tip = '', $Tips = $null)

    # A tooltip on the label as well as the field: the label is what people hover.
    if (-not $Tips) { $Tips = $script:DialogTips }

    $row = $Grid.RowCount
    $Grid.RowCount = $row + 1
    [void]$Grid.RowStyles.Add((New-Object System.Windows.Forms.RowStyle('AutoSize')))

    $labelControl = New-PSTermLabel -Text $Label -Theme $Theme
    $Grid.Controls.Add($labelControl, 0, $row)
    # The label sits next to the field only on screen; a screen reader needs the name on the field itself.
    if ($Label -and -not $Control.AccessibleName) { $Control.AccessibleName = ($Label -replace '[:&]', '').Trim() }
    if ($Label -and $Control.Tag -is [System.Windows.Forms.TextBox] -and -not $Control.Tag.AccessibleName) { $Control.Tag.AccessibleName = ($Label -replace '[:&]', '').Trim() }
    $Control.Dock = 'Fill'
    $Control.Margin = New-Object System.Windows.Forms.Padding(3)
    $Grid.Controls.Add($Control, 1, $row)

    if ($Tips -and $Tip) {
        $Tips.SetTip($Control, $Tip)
        $Tips.SetTip($labelControl, $Tip)
        # A password panel holds its own box; the tip belongs on that too.
        if ($Control.Tag -is [System.Windows.Forms.TextBox]) { $Tips.SetTip($Control.Tag, $Tip) }
    }
    $Control
}

function Select-PSTermKeyFile {
    <# The "open file" window for a key or certificate. Returns the path, or '' when cancelled. #>
    param($Owner, [string]$Title, [string]$Current = '')

    $dialog = New-Object System.Windows.Forms.OpenFileDialog
    try {
        $dialog.Title = $Title
        # Key files usually have no extension, so everything is shown.
        $dialog.Filter = 'All files (*.*)|*.*'
        $folder = ''
        if ($Current -and [System.IO.Path]::IsPathRooted($Current)) { $folder = [System.IO.Path]::GetDirectoryName($Current) }
        if (-not $folder -or -not (Test-Path -LiteralPath $folder)) { $folder = Join-Path $env:USERPROFILE '.ssh' }
        if (Test-Path -LiteralPath $folder) { $dialog.InitialDirectory = $folder }
        if ($dialog.ShowDialog($Owner) -eq [System.Windows.Forms.DialogResult]::OK) { $dialog.FileName } else { '' }
    }
    finally { $dialog.Dispose() }
}

function Select-PSTermFolder {
    <# The "pick a folder" window, in the style of "open a file". Returns the path, or '' when cancelled. #>
    param($Owner, [string]$Title = '', [string]$Current = '')

    $handle = $(if ($Owner) { $Owner.Handle } else { [IntPtr]::Zero })
    $start = $(if ($Current -and [System.IO.Path]::IsPathRooted($Current)) { $Current } else { '' })
    [string][PSTerm.Interop.FolderPicker]::Show($handle, $Title, $start)
}

function Hide-PSTermField {
    <#
    .SYNOPSIS
        Hide a field and its label (or show them again).
    #>
    param($Grid, $Control, [switch]$Show)
    $position = $Grid.GetPositionFromControl($Control)
    $label = $Grid.GetControlFromPosition(0, $position.Row)
    if ($label) { $label.Visible = [bool]$Show }
    $Control.Visible = [bool]$Show
}

function New-PSTermPickRow {
    <#
    .SYNOPSIS
        A text box or drop-down with a button beside it, as one field. The input is on the .Tag of the
        returned panel.
    #>
    param([Parameter(Mandatory)]$Control, [Parameter(Mandatory)][string]$Button)

    $font = New-PSTermFont
    $panel = New-Object System.Windows.Forms.TableLayoutPanel
    $panel.ColumnCount = 2
    $panel.RowCount = 1
    $panel.Margin = New-Object System.Windows.Forms.Padding(0)
    if ($Control -is [PSTerm.Render.ThemedComboBox]) {
        $height = $Control.ItemHeight + 6
    }
    else {
        $probe = New-Object System.Windows.Forms.TextBox
        $probe.Font = $font
        $height = $probe.PreferredHeight
        $probe.Dispose()
        $Control.AutoSize = $false    # so it fills the row instead of centring at its own height
    }
    $panel.Height = $height
    [void]$panel.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle('Percent', 100)))
    [void]$panel.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle('AutoSize')))
    [void]$panel.RowStyles.Add((New-Object System.Windows.Forms.RowStyle('Percent', 100)))
    $Control.Dock = 'Fill'
    $Control.Margin = New-Object System.Windows.Forms.Padding(0, 0, 4, 0)

    $press = New-Object System.Windows.Forms.Button
    $press.Text = $Button
    $press.Dock = 'Fill'
    $press.Width = [System.Windows.Forms.TextRenderer]::MeasureText($Button, $font).Width + [int]($font.Height * 1.5)
    $press.Margin = New-Object System.Windows.Forms.Padding(0)
    # As low as the field beside it: the theme draws the outline so that the text keeps its room.
    $press.Tag = 'slim'
    $panel.Controls.Add($Control, 0, 0)
    $panel.Controls.Add($press, 1, 0)
    $panel.Tag = $Control
    $font.Dispose()
    $panel
}

function New-PSTermTextField { param([string]$Value = '')
    $t = New-Object System.Windows.Forms.TextBox; $t.Text = [string]$Value; $t }

function New-PSTermComboField {
    # ThemedComboBox rather than ComboBox: the framework draws the drop-down
    # button and the list with the system visual style and ignores BackColor,
    # which leaves white blocks on a dark form.
    param([string[]]$Items, [string]$Value = '', [switch]$Editable)
    $c = New-Object PSTerm.Render.ThemedComboBox
    $c.DropDownStyle = if ($Editable) { 'DropDown' } else { 'DropDownList' }
    # As tall as a text box in the same font (a combo box is its item height and 6 pixels of frame).
    $probe = New-Object System.Windows.Forms.TextBox
    $probe.BorderStyle = 'FixedSingle'
    $probe.Font = New-PSTermFont
    $c.ItemHeight = $probe.PreferredHeight - 6
    $probe.Font.Dispose(); $probe.Dispose()
    foreach ($item in $Items) { [void]$c.Items.Add($item) }
    if ($Value -and $c.Items.Contains($Value)) { $c.SelectedItem = $Value }
    elseif ($Editable) { $c.Text = [string]$Value }
    elseif ($c.Items.Count -gt 0) { $c.SelectedIndex = 0 }
    $c
}

function New-PSTermCheckField {
    # ThemedCheckBox: the system check glyph is a white square that no property
    # can recolour.
    param([string]$Text, [bool]$Checked)
    $c = New-Object PSTerm.Render.ThemedCheckBox
    $c.Text = $Text
    $c.Checked = $Checked
    $c.AutoSize = $true
    $c
}

function ConvertTo-PSTermInt {
    <#
    .SYNOPSIS
        Parse an integer from a text field, falling back rather than throwing.
        v1 cast form text straight to [int] and threw when a field was blank.
    #>
    param([string]$Text, [int]$Default)
    [int]$value = 0
    if ([int]::TryParse(($Text -replace '\s', ''), [ref]$value)) { return $value }
    $Default
}

# =============================================================================
# What a drop-down shows for a value that is saved under a code name
# =============================================================================

# Saved value = name shown. What is saved and compared stays the value; only the screen reads differently.
$script:PSTermValueLabels = [ordered]@{
    Utf8 = 'UTF-8'; Latin1 = 'Latin-1'; Ascii = 'ASCII'; Oem = 'OEM code page'
    Vt220 = 'VT220'; Xterm = 'xterm'; LinuxConsole = 'Linux console'
    One = '1'; OnePointFive = '1.5'; Two = '2'
    XOnXOff = 'XON/XOFF'; RequestToSend = 'RTS/CTS'; RequestToSendXOnXOff = 'RTS/CTS + XON/XOFF'
    PlainText = 'Plain text'
}

function Get-PSTermValueLabel {
    param([AllowEmptyString()][AllowNull()][string]$Value)
    if ($Value -and $script:PSTermValueLabels.Contains($Value)) { return [string]$script:PSTermValueLabels[$Value] }
    [string]$Value
}

function Get-PSTermLabelValue {
    <# The saved value behind a shown name; a text that is no shown name is returned as it is. #>
    param([AllowEmptyString()][AllowNull()][string]$Label)
    foreach ($value in $script:PSTermValueLabels.Keys) { if ($script:PSTermValueLabels[$value] -ceq $Label) { return [string]$value } }
    [string]$Label
}

# =============================================================================
# What a connection takes from its folder
# =============================================================================

function Get-PSTermEditorValues {
    <#
    .SYNOPSIS
        A profile's settings written the way the editor shows them, to compare a field with a folder.
    #>
    param([Parameter(Mandatory)]$Profile, [Parameter(Mandatory)]$Store, [Parameter(Mandatory)]$DriverList)

    $p = $Profile
    $parts = Split-PSTermSshOptions -Options $p.ssh.extraOptions
    $preset = Get-PSTermProfilePreset -Profile $p
    $credential = Get-PSTermCredentialById -Store $Store -Id ([string]$p.autoEnable.credentialId)
    $phrase = Get-PSTermCredentialById -Store $Store -Id ([string]$p.ssh.passphraseCredentialId)
    @{
        type = [string]$p.type
        device = $(if ([string]$p.type -eq 'Shell' -and -not ($p.PSObject.Properties['devicePreset'] -and $p.devicePreset)) { $script:PSTermNotADevice }
            else { [string](@($DriverList | Where-Object { $_.Name -eq $preset } | Select-Object -First 1 | ForEach-Object { $_.Description })) })
        sshPort = [string]$p.ssh.port; sshKey = [string]$p.ssh.identityFile; sshJump = [string]$p.ssh.proxyJump
        advCert = [string]$p.ssh.certificateFile; advOnly = [string][bool]$p.ssh.identitiesOnly; advRsa = [string][bool]$p.ssh.rsaSha1
        advPassphrase = $(if ($phrase) { [string]$phrase.name } else { '(ask me)' })
        sshKeepAlive = [string]$p.ssh.keepAliveSeconds; sshAgent = [string][bool]$p.ssh.forwardAgent
        sshOwnKey = [string][bool]($p.ssh.PSObject.Properties['ownHostKey'] -and $p.ssh.ownHostKey)
        sshCompress = [string][bool]$p.ssh.compression; sshLegacy = [string][bool]$p.ssh.allowLegacyAlgorithms
        sshReconnect = [string][bool]$p.autoReconnect; telnetReconnect = [string][bool]$p.autoReconnect
        telnetPort = [string]$p.telnet.port; telnetType = [string]$p.telnet.terminalType
        telnetNeg = [string][bool]$p.telnet.activeNegotiation; telnetBin = [string][bool]$p.telnet.binary
        telnetKeep = [string]$p.telnet.keepAliveSeconds
        serialBaud = [string]$p.serial.baudRate; serialData = [string]$p.serial.dataBits; serialParity = [string]$p.serial.parity
        serialStop = Get-PSTermValueLabel $p.serial.stopBits; serialFlow = Get-PSTermValueLabel $p.serial.handshake; serialDtr = [string][bool]$p.serial.dtrEnable
        serialRts = [string][bool]$p.serial.rtsEnable; serialReconnect = [string][bool]$p.serial.reconnect
        shellDir = [string]$p.shell.workingDirectory
        advKex = [string]$parts.Algorithms['KexAlgorithms']; advHostKey = [string]$parts.Algorithms['HostKeyAlgorithms']
        advPubkey = [string]$parts.Algorithms['PubkeyAcceptedAlgorithms']; advCiphers = [string]$parts.Algorithms['Ciphers']
        advMacs = [string]$parts.Algorithms['MACs']; advOther = (@($parts.Other) -join "`n"); advCommand = [string]$p.ssh.remoteCommand
        termEncoding = Get-PSTermValueLabel $p.terminal.encoding; termBackspace = [string]$p.terminal.backspace
        termFunctionKeys = Get-PSTermValueLabel $p.terminal.functionKeys
        termScheme = $(if ($p.terminal.scheme) { [string]$p.terminal.scheme } elseif ($p.terminal.theme -eq 'Light') { 'Light' } else { '(default)' })
        termFore = [string]$p.terminal.foreground; termBack = [string]$p.terminal.background; termCursor = [string]$p.terminal.cursor
        termHighlight = $(if ($p.terminal.highlight) { [string]$p.terminal.highlight } else { '(default)' })
        dnsDomain = $(if ($p.PSObject.Properties['dnsDomain']) { [string]$p.dnsDomain } else { '' })
        termColumns = $(if (-not $p.terminal.PSObject.Properties['columns'] -or -not $p.terminal.columns) { '(default)' } elseif ($p.terminal.columns -eq 'Fit') { 'Fit window' } else { [string]$p.terminal.columns })
        termFont = [string]$p.terminal.fontFamily; termFontSize = [string]$p.terminal.fontSize
        termScrollback = [string]$p.terminal.scrollback; termAltEscape = [string][bool]$p.terminal.altSendsEscape
        termCtrlC = [string][bool]$p.terminal.ctrlCAbort
        logEnabled = [string][bool]$p.logging.enabled; logPath = [string]$p.logging.pathTemplate; logFormat = Get-PSTermValueLabel $p.logging.format
        logInput = [string][bool]$p.logging.includeInput; logMask = [string][bool]$p.logging.maskPasswords
        logAppend = [string][bool]$p.logging.append; logRotate = [string]$p.logging.maxBytes
        autoInput = (@(@($p.autoInput) | Where-Object { "$_".Trim() }) -join "`n")
        enableOn = [string][bool]$p.autoEnable.enabled; enableCmd = [string]$p.autoEnable.command; enableDelay = [string]$p.autoEnable.delayMs
        enableCred = $(if ($credential) { [string]$credential.name } else { '(none)' }); enableUser = [string][bool]$p.autoEnable.useUsername
    }
}

function Get-PSTermEditorText {
    <# What a field of the editor holds, in the same writing as Get-PSTermEditorValues. #>
    param([Parameter(Mandatory)]$Control)
    if ($Control -is [System.Windows.Forms.TableLayoutPanel]) { $Control = $Control.Tag }    # a field with a button beside it
    if ($Control -is [System.Windows.Forms.CheckBox]) { return [string][bool]$Control.Checked }
    if ($Control -is [System.Windows.Forms.ComboBox]) {
        if ([string]$Control.DropDownStyle -eq 'DropDown') { return $Control.Text.Trim() }
        return [string]$Control.SelectedItem
    }
    if ($Control.Multiline) { return (@($Control.Text -split "`r?`n" | Where-Object { $_.Trim() }) -join "`n") }
    $Control.Text.Trim()
}

function New-PSTermFolderMarks {
    <#
    .SYNOPSIS
        Put a mark beside every editor field whose value comes from the folder, and keep the marks right
        while the connection (or the folder chosen for it) is edited.
    .DESCRIPTION
        "from folder": the connection sets nothing there, so the folder's value is used when connecting,
        also after the folder changes (user name, password, accepting new host keys).
        "same as folder": the value is set here and equals the one in the folder's settings.
    .OUTPUTS
        The object Update-PSTermFolderMarks works on.
    #>
    param(
        [Parameter(Mandatory)]$State,
        [Parameter(Mandatory)]$Theme,
        [Parameter(Mandatory)]$Tips,
        [Parameter(Mandatory)]$DriverList,
        # key -> @(grid, control); keys as in Get-PSTermEditorValues.
        [Parameter(Mandatory)][hashtable]$Fields,
        $UserBox, $PasswordPanels, [Parameter(Mandatory)]$TrustBox, [bool]$OwnTrust,
        # The "Saved credential" drop-downs, one beside each password.
        $LoginBoxes = @(),
        $FolderBox,
        # A password of its own is saved that this PC cannot read, so the box is empty.
        [bool]$HiddenPassword,
        # Editing the settings of this folder: only what it takes from the folders above is marked.
        [string]$FolderModePath = '',
        [Parameter(Mandatory)]$Hint,
        # The logging page: what a folder above makes of it.
        $LogEnabledBox, $LogFollowBox, $LogHint
    )

    $marks = @{
        State = $State; Theme = $Theme; Tips = $Tips; Fields = $Fields; UserBox = $UserBox; PasswordPanels = @($PasswordPanels); LoginBoxes = @($LoginBoxes)
        TrustBox = $TrustBox; OwnTrust = $OwnTrust; FolderBox = $FolderBox; FolderModePath = $FolderModePath; Hint = $Hint; HiddenPassword = $HiddenPassword
        LogEnabledBox = $LogEnabledBox; LogFollowBox = $LogFollowBox; LogHint = $LogHint
        DriverList = $DriverList; Factory = (Get-PSTermEditorValues -Profile (New-PSTermProfile) -Store $State.Store -DriverList $DriverList)
        Labels = @{}; Grids = @{}; Busy = $false; Width = 0
    }
    $marks.Width = [System.Windows.Forms.TextRenderer]::MeasureText('same as folder', $TrustBox.FindForm().Font).Width + [int](14 * (Get-PSTermScale -Control $State.Form))

    $rows = @{} + $Fields
    $rows['sshTrust'] = @($TrustBox.Parent, $TrustBox)
    if ($UserBox) { $rows['sshUser'] = @($UserBox.Parent, $UserBox) }
    $n = 0
    foreach ($panel in $marks.PasswordPanels) { $rows["password$n"] = @($panel.Parent, $panel); $n++ }
    # The grids are laid out already: without this every mark added would lay its grid out again.
    $held = @{}
    foreach ($key in @($rows.Keys)) {
        $grid = $rows[$key][0]; $control = $rows[$key][1]
        if (-not $held.ContainsKey($grid.GetHashCode())) { $grid.SuspendLayout(); $held[$grid.GetHashCode()] = $grid }
        if (-not $marks.Grids.ContainsKey($grid.GetHashCode())) {
            $grid.ColumnCount = 3
            $style = New-Object System.Windows.Forms.ColumnStyle('Absolute', 0)
            [void]$grid.ColumnStyles.Add($style)
            $marks.Grids[$grid.GetHashCode()] = $style
        }
        $label = New-PSTermLabel -Text '' -Theme $Theme
        $label.BackColor = [System.Drawing.Color]::Transparent
        $label.Visible = $false
        $grid.Controls.Add($label, 2, $grid.GetRow($control))
        $marks.Labels[$key] = $label
    }
    foreach ($grid in $held.Values) { $grid.ResumeLayout($true) }

    $changed = { Update-PSTermFolderMarks -Marks $marks }.GetNewClosure()
    $watch = @($Fields.Values | ForEach-Object { if ($_[1] -is [System.Windows.Forms.TableLayoutPanel]) { $_[1].Tag } else { $_[1] } }) + @($UserBox, $TrustBox, $FolderBox) + @($marks.PasswordPanels | ForEach-Object { $_.Tag }) + $marks.LoginBoxes + @($LogFollowBox)
    foreach ($control in ($watch | Where-Object { $_ })) {
        if ($control -is [System.Windows.Forms.CheckBox]) { $control.Add_CheckedChanged($changed) }
        else {
            $control.Add_TextChanged($changed)
            if ($control -is [System.Windows.Forms.ComboBox]) { $control.Add_SelectedIndexChanged($changed) }
        }
    }
    $marks
}

function Set-PSTermFolderMark {
    <# Show or clear one mark. Live: the folder's value is used because the connection has none of its own. #>
    param($Marks, [string]$Key, [string]$Folder = '', [switch]$Live)
    if (-not $Marks.Labels.ContainsKey($Key)) { return }
    $label = $Marks.Labels[$Key]
    if (-not $Folder) { $label.Visible = $false; $label.Text = ''; return }
    $label.Text = $(if ($Live) { 'from folder' } else { 'same as folder' })
    $label.ForeColor = $(if ($Live) { $Marks.Theme.Accent } else { $Marks.Theme.TextMuted })
    $Marks.Tips.SetTip($label, $(if ($Live) { "Taken from the folder '$Folder' each time you connect, because nothing is set here. Changing the folder's settings changes this too." }
        else { "Set here to the same value as in the settings of the folder '$Folder': changing the folder later does not change it here." }))
    $label.Visible = $true
}

function Update-PSTermFolderMarks {
    param([Parameter(Mandatory)]$Marks)

    if ($Marks.Busy) { return }
    $Marks.Busy = $true
    try {
        $store = $Marks.State.Store
        $folderMode = [bool]$Marks.FolderModePath
        $path = if ($folderMode) { Get-PSTermParentFolder -Path $Marks.FolderModePath } else { Join-PSTermFolderPath -Segments (Split-PSTermFolderPath -Path $Marks.FolderBox.Text.Trim()) }
        $settingsPath = if ($folderMode) { '' } else { Get-PSTermFolderSettingsPath -Store $store -Path $path }
        $defaults = if ($settingsPath) { (Get-PSTermFolderRecord -Store $store -Path $settingsPath).defaults } else { $null }
        $trustPath = Get-PSTermHostKeyTrustFolder -Store $store -Path $path
        $ownUser = if ($Marks.UserBox) { $Marks.UserBox.Text.Trim() } else { '' }
        # A saved login picked here takes the place of the typed fields.
        $picked = if ($Marks.LoginBoxes.Count) { [string]$Marks.LoginBoxes[0].SelectedItem } else { '' }
        $own = @($store.credentials) | Where-Object { $_.name -eq $picked } | Select-Object -First 1
        if ($own -and $own.username) { $ownUser = [string]$own.username }
        $login = Get-PSTermFolderLogin -Store $store -Path $path -User $ownUser -Inherited:$folderMode

        $looks = (Get-PSTermTerminalLook -Store $store -Profile ([pscustomobject]@{ folder = $path; terminal = $null })).From.Count -gt 0
        foreach ($style in $Marks.Grids.Values) { $style.Width = $(if ($defaults -or $trustPath -or $login.User -or $login.CredentialKey -or $looks) { $Marks.Width } else { 0 }) }

        # Values a new connection copies from the folder. Only what the folder's settings actually set counts.
        $theirs = if ($defaults) { Get-PSTermEditorValues -Profile $defaults -Store $store -DriverList $Marks.DriverList } else { $null }
        $followedFolder = ''
        foreach ($key in @($Marks.Fields.Keys | Where-Object { $_ -notin @('termScheme', 'termFore', 'termBack', 'termCursor', 'termHighlight', 'termColumns', 'dnsDomain') })) {
            $same = $false
            if ($theirs -and [string]$theirs[$key] -cne [string]$Marks.Factory[$key]) { $same = (Get-PSTermEditorText -Control $Marks.Fields[$key][1]) -ceq [string]$theirs[$key] }
            Set-PSTermFolderMark -Marks $Marks -Key $key -Folder $(if ($same) { $settingsPath } else { '' })
        }

        # Colours and highlighting follow the folders while the connection sets nothing.
        $nothing = [pscustomobject]@{ folder = $path; terminal = $null }
        $followed = (Get-PSTermTerminalLook -Store $store -Profile $nothing).From
        foreach ($pair in @(@('termScheme', 'Scheme', '(default)'), @('termFore', 'Foreground', ''), @('termBack', 'Background', ''), @('termCursor', 'Cursor', ''), @('termHighlight', 'Highlight', '(default)'), @('termColumns', 'Columns', '(default)'))) {
            if (-not $Marks.Fields.ContainsKey($pair[0])) { continue }
            $unset = (Get-PSTermEditorText -Control $Marks.Fields[$pair[0]][1]) -ceq $pair[2]
            $folder = $(if ($unset -and $followed.ContainsKey($pair[1])) { [string]$followed[$pair[1]] } else { '' })
            Set-PSTermFolderMark -Marks $Marks -Key $pair[0] -Live -Folder $folder
            if ($folder) { $followedFolder = $folder }
        }

        # The DNS domain follows the folders while the connection sets none.
        if ($Marks.Fields.ContainsKey('dnsDomain')) {
            $unset = -not (Get-PSTermEditorText -Control $Marks.Fields['dnsDomain'][1]).Trim()
            $dns = Get-PSTermDnsDomain -Store $store -Profile $nothing
            $folder = $(if ($unset -and $dns.From) { [string]$dns.From } else { '' })
            Set-PSTermFolderMark -Marks $Marks -Key 'dnsDomain' -Live -Folder $folder
            if ($folder) { $followedFolder = $folder }
        }

        # Logging set on a folder holds for the connections in it that do not log themselves.
        if ($Marks.LogHint) {
            $logFolder = $(if ($folderMode) { '' } else { Get-PSTermLoggingFolder -Store $store -Path $path })
            $text = ''
            if ($logFolder -and -not $Marks.LogEnabledBox.Checked) {
                $record = (Get-PSTermFolderRecord -Store $store -Path $logFolder).defaults.logging
                $text = $(if ($Marks.LogFollowBox.Checked) { "The folder '$logFolder' has logging on: this connection logs the same way, to $($record.pathTemplate)." } else { "The folder '$logFolder' has logging on; this connection is left out." })
            }
            $Marks.LogHint.Text = $text
            $Marks.LogHint.Visible = [bool]$text
        }

        # Accepting new host keys: on for as long as a folder says so.
        $box = $Marks.TrustBox
        if ($box.Enabled) { $Marks.OwnTrust = [bool]$box.Checked }
        $follows = [bool]($trustPath -and -not $Marks.OwnTrust)
        if ($follows) { $box.Checked = $true; $box.Enabled = $false }
        else {
            if (-not $box.Enabled) { $box.Enabled = $true; $box.Checked = $Marks.OwnTrust }
        }
        Set-PSTermFolderMark -Marks $Marks -Key 'sshTrust' -Folder $trustPath -Live:$follows

        # The user name and the password follow the folders for as long as nothing nearer sets them.
        $userFollows = [bool]($login.User -and -not $ownUser)
        $userSame = [bool](-not $folderMode -and -not $own -and $login.User -and $ownUser -ceq $login.User)
        $userFrom = $(if ($userFollows -or $userSame) { $login.UserFolder } else { '' })
        Set-PSTermFolderMark -Marks $Marks -Key 'sshUser' -Live:$userFollows -Folder $userFrom
        if ($Marks.UserBox) { [PSTerm.Render.NativeTheme]::SetCueBanner($Marks.UserBox, $(if ($userFollows) { $login.User } else { '' })) }

        $passwordFrom = ''
        $n = 0
        foreach ($panel in $Marks.PasswordPanels) {
            $uses = [bool]($login.CredentialKey -and -not $own -and -not $panel.Tag.Text)
            if ($uses) { $passwordFrom = $login.PasswordFolder }
            Set-PSTermFolderMark -Marks $Marks -Key "password$n" -Live -Folder $(if ($uses) { $login.PasswordFolder } else { '' })
            # Its own password that this PC cannot read, or one that comes from elsewhere: **** either way.
            $cue = if ($uses -and $login.Credential) { "$($script:PSTermSavedPasswordMark)  from the saved credential '$($login.Credential)'" }
                elseif ($uses) { "$($script:PSTermSavedPasswordMark)  saved in the folder" }
                elseif ($Marks.HiddenPassword) { $script:PSTermSavedPasswordMark }
                else { '' }
            [PSTerm.Render.NativeTheme]::SetCueBanner($panel.Tag, $cue)
            $n++
        }

        $names = @(@($settingsPath, $trustPath, $userFrom, $passwordFrom, $followedFolder) | Where-Object { $_ } | Select-Object -Unique | ForEach-Object { "'$_'" })
        $Marks.Hint.Visible = ($names.Count -gt 0)
        if ($names.Count -gt 0) {
            $from = if ($names.Count -eq 1) { "the folder $($names[0])" } else { "the folders $($names[0..($names.Count - 2)] -join ', ') and $($names[-1])" }
            $Marks.Hint.Text = "Marked settings come from $from. Point at a mark to see what it means."
        }
    }
    finally { $Marks.Busy = $false }
}

# =============================================================================
# Profile editor
# =============================================================================

function Invoke-PSTermEditProfile {
    <#
    .SYNOPSIS
        Create or edit a connection, or - with -FolderMode - the default settings
        that new connections in a folder start from. Saves to the store on OK.
    .OUTPUTS
        The saved profile, or $null when cancelled.
    #>
    param(
        [Parameter(Mandatory)]$State,
        $Profile,
        # The folder a new connection is created in.
        [string]$Folder = '',
        [switch]$FolderMode,
        [string]$FolderPath = ''
    )

    $theme = $State.Theme
    $scale = Get-PSTermScale -Control $State.Form
    $settings = Import-PSTermSettings -Root $State.Root
    # What another PC saved is shown from the start, not found out about on OK.
    Update-PSTermFromDisk -State $State -Now

    $isNew = -not $Profile
    $record = $null
    if ($FolderMode) {
        $record = Add-PSTermFolder -Store $State.Store -Path $FolderPath
        $Profile = $record.defaults
        $isNew = -not $Profile
        if ($isNew) { $Profile = New-PSTermProfile -Name $FolderPath }
    }
    elseif ($isNew) {
        $Profile = New-PSTermProfileInFolder -Store $State.Store -Folder $Folder
        # Without folder defaults a new connection starts from the global defaults.
        if (-not (Get-PSTermFolderDefaults -Store $State.Store -Path $Folder)) {
            $Profile.terminal.backspace = $settings.defaultBackspace
            $Profile.terminal.encoding = $settings.defaultEncoding
            $Profile.terminal.theme = $settings.theme
            $Profile.terminal.fontFamily = $settings.fontFamily
            $Profile.terminal.fontSize = $settings.fontSize
            $Profile.terminal.scrollback = $settings.scrollback
        }
    }
    $originalName = [string]$Profile.name
    # As it was opened. On OK only what was changed here goes onto the connection, which may meanwhile have
    # been changed elsewhere (a save while this window is open takes that in).
    $snapshot = $(if (-not $isNew) { ConvertTo-PSTermTree $Profile })
    $loginsAtOpen = @(foreach ($c in @($State.Store.credentials)) { if ($c) { [pscustomobject]@{ id = [string]$c.id; name = [string]$c.name } } })

    $secretKey = if ($FolderMode) { "folder:$FolderPath" } else { "profile:$($Profile.id)" }
    $existingSecret = if ($Profile.credentialKey) { Get-PSTermSecret -Root $State.Root -Key ([string]$Profile.credentialKey) } else { $null }
    $unreadableTip = if ($Profile.credentialKey -and (Test-PSTermSecretUnreadable -Root $State.Root -Key ([string]$Profile.credentialKey))) {
        ' A password is saved, but this PC cannot read it (see Menu > Settings). Left empty, it is kept.'
    } else { '' }

    $tips = New-Object PSTerm.Render.ThemedToolTip
    $tips.Apply((New-PSTermControlTheme -Theme $theme))
    $script:DialogTips = $tips

    $dialog = New-Object PSTerm.Render.ThemedForm
    $dialog.Text = if ($FolderMode) { "Folder settings - $FolderPath" } elseif ($isNew) { 'New connection' } else { "Edit - $($Profile.name)" }
    $dialog.StartPosition = 'CenterParent'
    $dialog.FormBorderStyle = 'Sizable'
    $dialog.MinimizeBox = $false
    $dialog.MaximizeBox = $false
    $dialog.ShowInTaskbar = $false
    $dialog.Font = New-PSTermFont
    $dialog.Size = New-Object System.Drawing.Size([int](600 * $scale), [int](700 * $scale))
    $dialog.MinimumSize = New-Object System.Drawing.Size([int](560 * $scale), [int](460 * $scale))
    $rowHeight = [int]($dialog.Font.Height * 1.85)

    $folderHint = if ($FolderMode) { ' New connections created in this folder start with these settings.' } else { '' }
    $marksHint = New-PSTermLabel -Text '' -Theme $theme
    $marksHint.Tag = 'muted'
    $marksHint.MaximumSize = New-Object System.Drawing.Size([int](540 * $scale), 0)
    $marksHint.Padding = New-Object System.Windows.Forms.Padding([int](8 * $scale), [int](4 * $scale), 0, 0)
    $marksHint.Visible = $false

    # ---- general -------------------------------------------------------
    $general = New-PSTermFieldGrid
    $nameBox   = Add-PSTermField $general 'Name'   (New-PSTermTextField $Profile.name) $theme -Tip "What the connection is called in the list. Leave 'New connection' when you only enter an address: PSTerm then names it from DNS, or from the device's own prompt once it has connected."
    $folderBox = Add-PSTermField $general 'Folder' (New-PSTermComboField -Items (Get-PSTermAllFolderPaths -Store $State.Store) -Value $Profile.folder -Editable) $theme -Tip 'The folder the connection is listed in. Type a new name to create one; use / for subfolders.'
    $typeBox   = Add-PSTermField $general 'Type'   (New-PSTermComboField -Items @('SSH', 'Telnet', 'Serial', 'Shell') -Value $Profile.type) $theme -Tip "How to connect: SSH or Telnet over the network, Serial through a COM port, or Shell for a local program.$folderHint"
    # What kind of device is at the other end: plugins, rollouts and scripts speak its language (prompts, pager, save command).
    $driverList = @(Get-PSTermDriverList -Root $State.Root)
    $presetLabels = @($driverList | ForEach-Object { [string]$_.Description })
    $currentPreset = Get-PSTermProfilePreset -Profile $Profile
    $currentLabel = [string](@($driverList | Where-Object { $_.Name -eq $currentPreset } | Select-Object -First 1 | ForEach-Object { $_.Description }))
    # A local shell has one choice more, and it is the default there.
    $notADevice = $script:PSTermNotADevice
    $ciscoLabel = [string](@($driverList | Where-Object { $_.Name -eq 'cisco-ios' } | Select-Object -First 1 | ForEach-Object { $_.Description }))
    if ([string]$Profile.type -eq 'Shell') {
        $presetLabels = @($notADevice) + $presetLabels
        if (-not ($Profile.PSObject.Properties['devicePreset'] -and $Profile.devicePreset)) { $currentLabel = $notADevice }
    }
    $typeShown = @{ Type = [string]$Profile.type }
    $presetBox = Add-PSTermField $general 'Device type' (New-PSTermComboField -Items $presetLabels -Value $currentLabel) $theme -Tip 'The kind of device this is. Plugins, rollouts and scripts use it to know the prompts, the pager and the commands to save or to undo a change. Cisco IOS / IOS XE is the default, except for a Shell (a program on this PC), which is none. With a Cisco type, Ctrl+C also sends Cisco''s stop key.'
    $dnsBox = Add-PSTermField $general 'DNS domain' (New-PSTermTextField ([string]$(if ($Profile.PSObject.Properties['dnsDomain']) { $Profile.dnsDomain } else { '' }))) $theme -Tip 'Added to a short host name when connecting and when checking names: host sw1 with domain site.example connects to sw1.site.example. Empty: the folder''s domain, else the one in Settings, else Windows'' own DNS search list. Set it on a folder to give all its connections their site''s domain.'

    # ---- per-transport panels ------------------------------------------
    $sshGrid = New-PSTermFieldGrid
    $sshHost     = Add-PSTermField $sshGrid 'Host'          (New-PSTermTextField $Profile.ssh.host) $theme -Tip 'The device''s IP address or host name.'
    $loginNames = @('(none)') + @(@($State.Store.credentials) | ForEach-Object { [string]$_.name })
    $currentLogin = Get-PSTermCredentialById -Store $State.Store -Id ([string]$Profile.loginCredentialId)
    $loginValue = if ($currentLogin) { [string]$currentLogin.name } else { '(none)' }
    $loginTip = 'A saved credential to log in with: it gives the user name and password, and changing it under Credentials changes it everywhere it is used. (none): the fields below, or what the folder sets.'
    $sshLoginRow = New-PSTermPickRow -Control (New-PSTermComboField -Items $loginNames -Value $loginValue) -Button 'Manage'
    [void](Add-PSTermField $sshGrid 'Saved credential' $sshLoginRow $theme -Tip $loginTip)
    $sshLogin = $sshLoginRow.Tag
    $sshLogin.AccessibleName = 'Saved credential'
    $sshUser     = Add-PSTermField $sshGrid 'User name'     (New-PSTermTextField $Profile.ssh.user) $theme -Tip 'The account to log in as. If left empty PSTerm asks when you connect - it never silently uses your Windows user name.'
    $sshPasswordPanel = New-PSTermPasswordField -Value ([string]$existingSecret) -Tips $tips
    $sshPassword = Add-PSTermField $sshGrid 'Password' $sshPasswordPanel $theme -Tip "Typed automatically at the password prompt. Stored encrypted, never in the connection file. Leave empty to type it yourself.$unreadableTip"
    $sshPort     = Add-PSTermField $sshGrid 'Port'          (New-PSTermTextField $Profile.ssh.port) $theme -Tip 'The SSH port, normally 22.'
    $sshKeyRow = New-PSTermPickRow -Control (New-PSTermTextField $Profile.ssh.identityFile) -Button 'Browse...'
    [void](Add-PSTermField $sshGrid 'Key file' $sshKeyRow $theme -Tip 'Path to a private key to log in with instead of a password (OpenSSH format, not PuTTY''s .ppk). More about keys is on the SSH advanced page.')
    $sshKey = $sshKeyRow.Tag
    $sshKey.AccessibleName = 'Key file'
    $sshJump     = Add-PSTermField $sshGrid 'Jump host'     (New-PSTermTextField $Profile.ssh.proxyJump) $theme -Tip 'Reach the device through another SSH host, as user@host[:port].'
    $sshKeepAlive= Add-PSTermField $sshGrid 'Keep-alive (s)'(New-PSTermTextField $Profile.ssh.keepAliveSeconds) $theme -Tip 'Send a keep-alive this often so idle sessions are not dropped. 0 turns it off.'
    $sshAccept   = Add-PSTermField $sshGrid '' (New-PSTermCheckField 'Accept new host keys automatically' ([bool]$Profile.ssh.autoAcceptHostKey)) $theme -Tip "Trust a device's host key the first time without asking. A key that later CHANGES is still refused, because that is what someone intercepting the connection looks like. Switched on for a folder, it holds for every connection in it and in its subfolders."
    $sshOwnKey   = Add-PSTermField $sshGrid '' (New-PSTermCheckField 'Keep this connection''s host key separately' ([bool]($Profile.ssh.PSObject.Properties['ownHostKey'] -and $Profile.ssh.ownHostKey))) $theme -Tip 'Remember the host key under this connection instead of under the address (ssh HostKeyAlias). For networks that reuse addresses, such as several customers'' 192.168.1.1: each connection has its own key, and a changed key is still noticed. When you switch this on, you are asked about the key once more.'
    $sshAgent    = Add-PSTermField $sshGrid '' (New-PSTermCheckField 'Forward SSH agent' ([bool]$Profile.ssh.forwardAgent)) $theme -Tip 'Let the device use your SSH agent for onward connections.'
    $sshCompress = Add-PSTermField $sshGrid '' (New-PSTermCheckField 'Enable compression' ([bool]$Profile.ssh.compression)) $theme -Tip 'Compress the connection. Helps on slow links, costs CPU on fast ones.'
    $sshLegacy   = Add-PSTermField $sshGrid '' (New-PSTermCheckField 'Allow legacy ciphers and key exchange (older equipment)' ([bool]$Profile.ssh.allowLegacyAlgorithms)) $theme -Tip 'Older switches only offer algorithms that current OpenSSH disables. Turn this on for such a device. The SSH advanced page allows exactly the algorithms one device needs, which is safer than this blanket list.'

    $sshReconnect = Add-PSTermField $sshGrid '' (New-PSTermCheckField 'Reconnect automatically if connection drops' ([bool]$Profile.autoReconnect)) $theme -Tip 'Open the connection again by itself when it is lost, for example while the device reloads: after 10 seconds, then less often, for about ten minutes. It does not try again after a refused login or after you log out.'

    $telnetGrid = New-PSTermFieldGrid
    $telnetHost = Add-PSTermField $telnetGrid 'Host' (New-PSTermTextField $Profile.telnet.host) $theme -Tip 'The device''s IP address or host name.'
    $telnetPort = Add-PSTermField $telnetGrid 'Port' (New-PSTermTextField $Profile.telnet.port) $theme -Tip 'The Telnet port, normally 23.'
    $telnetLoginRow = New-PSTermPickRow -Control (New-PSTermComboField -Items $loginNames -Value $loginValue) -Button 'Manage'
    [void](Add-PSTermField $telnetGrid 'Saved credential' $telnetLoginRow $theme -Tip $loginTip)
    $telnetLogin = $telnetLoginRow.Tag
    $telnetLogin.AccessibleName = 'Saved credential'
    $telnetPasswordPanel = New-PSTermPasswordField -Value ([string]$existingSecret) -Tips $tips
    $telnetPassword = Add-PSTermField $telnetGrid 'Password' $telnetPasswordPanel $theme -Tip "Typed automatically at the password prompt. Stored encrypted.$unreadableTip"
    $telnetType = Add-PSTermField $telnetGrid 'Terminal type' (New-PSTermComboField -Items @('xterm-256color', 'xterm', 'vt220', 'vt100', 'ansi', 'linux') -Value $Profile.telnet.terminalType -Editable) $theme -Tip 'The terminal type announced to the device.'
    $telnetNeg  = Add-PSTermField $telnetGrid '' (New-PSTermCheckField 'Negotiate options actively (recommended)' ([bool]$Profile.telnet.activeNegotiation)) $theme -Tip 'Offer the standard Telnet options up front. Devices that skip this tend to echo wrongly or ignore the window size.'
    $telnetBin  = Add-PSTermField $telnetGrid '' (New-PSTermCheckField 'Request 8-bit binary mode (needed for UTF-8)' ([bool]$Profile.telnet.binary)) $theme -Tip 'Ask for 8-bit clean transmission, needed for anything outside plain ASCII.'
    $telnetKeep = Add-PSTermField $telnetGrid 'Keep-alive (s)' (New-PSTermTextField $Profile.telnet.keepAliveSeconds) $theme -Tip 'Send a no-op this often to hold idle sessions open. 0 turns it off.'

    $telnetReconnect = Add-PSTermField $telnetGrid '' (New-PSTermCheckField 'Reconnect automatically if connection drops' ([bool]$Profile.autoReconnect)) $theme -Tip 'Open the connection again by itself when it is lost, for example while the device reloads: after 10 seconds, then less often, for about ten minutes. It does not try again after a refused login or after you log out.'

    $serialGrid = New-PSTermFieldGrid
    $serialPorts = @($script:PSTermAutoPortText) + @([PSTerm.Backends.SerialBackend]::GetPortNames())
    $serialPort = Add-PSTermField $serialGrid 'Serial port' (New-PSTermComboField -Items $serialPorts -Value (Get-PSTermPortText -Name $Profile.serial.portName) -Editable) $theme -Tip "The COM port the console cable is on. '$($script:PSTermAutoPortText)' takes whichever adapter is plugged in when you connect, and waits for one if there is none, so the connection keeps working when the port number changes."
    $serialBaud = Add-PSTermField $serialGrid 'Speed (baud)' (New-PSTermComboField -Items @('300','1200','2400','4800','9600','19200','38400','57600','115200','230400','460800','921600') -Value ([string]$Profile.serial.baudRate) -Editable) $theme -Tip 'The line speed. Cisco consoles use 9600.'
    $serialData = Add-PSTermField $serialGrid 'Data bits' (New-PSTermComboField -Items @('5','6','7','8') -Value ([string]$Profile.serial.dataBits)) $theme -Tip 'Almost always 8.'
    $serialParity = Add-PSTermField $serialGrid 'Parity' (New-PSTermComboField -Items ([enum]::GetNames([System.IO.Ports.Parity])) -Value ([string]$Profile.serial.parity)) $theme -Tip 'Almost always None.'
    $serialStop = Add-PSTermField $serialGrid 'Stop bits' (New-PSTermComboField -Items @('1', '1.5', '2') -Value (Get-PSTermValueLabel $Profile.serial.stopBits)) $theme -Tip 'Almost always 1.'
    $serialFlow = Add-PSTermField $serialGrid 'Flow control' (New-PSTermComboField -Items @([enum]::GetNames([System.IO.Ports.Handshake]) | ForEach-Object { Get-PSTermValueLabel $_ }) -Value (Get-PSTermValueLabel $Profile.serial.handshake)) $theme -Tip 'None for console cables.'
    $serialDtr  = Add-PSTermField $serialGrid '' (New-PSTermCheckField 'Assert DTR (most USB console adapters need this)' ([bool]$Profile.serial.dtrEnable)) $theme -Tip 'Raise the DTR line. Many USB console adapters stay silent without it.'
    $serialRts  = Add-PSTermField $serialGrid '' (New-PSTermCheckField 'Assert RTS' ([bool]$Profile.serial.rtsEnable)) $theme -Tip 'Raise the RTS line, which some devices require.'
    $serialReconnect = Add-PSTermField $serialGrid '' (New-PSTermCheckField 'Reopen port automatically if adapter is unplugged' ([bool]$Profile.serial.reconnect)) $theme -Tip 'If the cable is pulled and plugged back in, carry on in the same tab.'

    # An adapter Windows cannot use does not show in the list of ports: say why. Looked up only when the
    # serial page is shown, on a worker thread, so the window opens at once.
    $serialProblem = New-PSTermLabel -Text '' -Theme $theme
    $serialProblem.Tag = 'warning'
    $serialProblem.MaximumSize = New-Object System.Drawing.Size([int](540 * $scale), 0)
    $serialProblem.Padding = New-Object System.Windows.Forms.Padding([int](8 * $scale), 0, 0, [int](4 * $scale))
    $serialProblem.Visible = $false
    $adapters = @{ Query = $null; Timer = $null }
    $lookAtAdapters = {
        if ($adapters.Query) { return }
        $adapters.Query = [PSTerm.Interop.SerialAdapterQuery]::Start()
        $timer = New-Object System.Windows.Forms.Timer
        $timer.Interval = 100
        # A closure made inside a closure sees only the variables of this scope.
        $look = $adapters; $label = $serialProblem; $window = $dialog; $kind = $typeBox
        $timer.Add_Tick({
            if (-not $look.Query.Done) { return }
            $look.Timer.Stop()
            if ($window.IsDisposed) { return }
            $label.Text = (@($look.Query.Problems | ForEach-Object { $_.Message }) -join "`r`n")
            $label.Visible = [bool]($label.Text -and [string]$kind.SelectedItem -eq 'Serial')
        }.GetNewClosure())
        $adapters.Timer = $timer
        $timer.Start()
    }.GetNewClosure()

    $shellGrid = New-PSTermFieldGrid
    $shellCmd = Add-PSTermField $shellGrid 'Command' (New-PSTermTextField $Profile.shell.commandLine) $theme -Tip 'The program to run, for example powershell.exe -NoLogo.'
    $shellDir = Add-PSTermField $shellGrid 'Start in' (New-PSTermTextField $Profile.shell.workingDirectory) $theme -Tip 'The folder to start in. Empty means your home folder.'

    # Notes are the connection's own (a folder has none), at the end of the page so the address stays near the top.
    $notesGrid = New-PSTermFieldGrid
    $oldNotes = $(if ($Profile.PSObject.Properties['notes']) { [string]$Profile.notes } else { '' })
    $notesBox = New-Object System.Windows.Forms.TextBox
    $notesBox.Multiline = $true
    $notesBox.ScrollBars = 'Vertical'
    $notesBox.AcceptsReturn = $true
    $notesBox.Height = [int](64 * $scale)
    $notesBox.Text = ($oldNotes -replace "`r?`n", "`r`n")
    [void](Add-PSTermField $notesGrid 'Notes' $notesBox $theme -Tip 'Anything worth remembering about this connection. The list shows it when you point at the connection, and the search and command palette find it. Not encrypted: put no passwords here.')
    # The label stands beside the first line, not in the middle of the box.
    $notesLabel = $notesGrid.GetControlFromPosition(0, 0)
    if ($notesLabel) { $notesLabel.Anchor = 'Top, Left' }

    # ---- ssh advanced -------------------------------------------------------
    $parts = Split-PSTermSshOptions -Options $Profile.ssh.extraOptions
    $advGrid = New-PSTermFieldGrid
    $advCertRow = New-PSTermPickRow -Control (New-PSTermTextField ([string]$Profile.ssh.certificateFile)) -Button 'Browse...'
    [void](Add-PSTermField $advGrid 'Certificate file' $advCertRow $theme -Tip 'CertificateFile: the signed certificate that belongs to the key file, where your servers use SSH certificates. Usually empty; ssh finds a <key>-cert.pub beside the key by itself.')
    $advCert = $advCertRow.Tag
    $advCert.AccessibleName = 'Certificate file'
    $phraseNow = Get-PSTermCredentialById -Store $State.Store -Id ([string]$Profile.ssh.passphraseCredentialId)
    $advPassphrase = Add-PSTermField $advGrid 'Key passphrase' (New-PSTermComboField -Items (@('(ask me)') + @(@($State.Store.credentials) | ForEach-Object { [string]$_.name })) -Value $(if ($phraseNow) { [string]$phraseNow.name } else { '(ask me)' })) $theme -Tip 'For a key file protected by a passphrase: the saved credential whose password is that passphrase. (ask me): you type it when ssh asks.'
    $advOnly = Add-PSTermField $advGrid '' (New-PSTermCheckField 'Offer only this key' ([bool]$Profile.ssh.identitiesOnly)) $theme -Tip 'IdentitiesOnly: do not also try the keys of the SSH agent and your .ssh folder. Needed where a device gives up after a few wrong keys ("Too many authentication failures").'
    $advRsa = Add-PSTermField $advGrid '' (New-PSTermCheckField 'Allow RSA with SHA-1 (ssh-rsa), for older devices' ([bool]$Profile.ssh.rsaSha1)) $theme -Tip 'For devices that only know the old ssh-rsa signatures, for logging in and for their host key ("no matching host key type found", or a key that is refused although it is installed). Narrower than allowing all legacy algorithms.'
    $advKex     = Add-PSTermField $advGrid 'Key exchange' (New-PSTermTextField ([string]$parts.Algorithms['KexAlgorithms'])) $theme -Tip 'KexAlgorithms. Start with + to add to what ssh offers by default, for example +diffie-hellman-group14-sha1. Leave empty for the defaults.'
    $advHostKey = Add-PSTermField $advGrid 'Host key types' (New-PSTermTextField ([string]$parts.Algorithms['HostKeyAlgorithms'])) $theme -Tip 'HostKeyAlgorithms, the kinds of host key ssh will accept, for example +ssh-rsa. Leave empty for the defaults.'
    $advPubkey  = Add-PSTermField $advGrid 'Login key types' (New-PSTermTextField ([string]$parts.Algorithms['PubkeyAcceptedAlgorithms'])) $theme -Tip 'PubkeyAcceptedAlgorithms, the kinds of key you may log in with, for example +ssh-rsa for a device that does not know SHA-2 signatures. Leave empty for the defaults.'
    $advCiphers = Add-PSTermField $advGrid 'Ciphers' (New-PSTermTextField ([string]$parts.Algorithms['Ciphers'])) $theme -Tip 'Ciphers, for example +aes128-cbc. Leave empty for the defaults.'
    $advMacs    = Add-PSTermField $advGrid 'MACs' (New-PSTermTextField ([string]$parts.Algorithms['MACs'])) $theme -Tip 'MACs, the integrity checks, for example +hmac-sha1. Leave empty for the defaults.'
    $advOther = New-Object System.Windows.Forms.TextBox
    $advOther.Multiline = $true
    $advOther.ScrollBars = 'None'      # a system scroll bar would be white in a dark dialog
    $advOther.AcceptsReturn = $true
    $advOther.WordWrap = $false
    $advOther.Height = [int](100 * $scale)
    $advOther.Text = (@($parts.Other) -join "`r`n")
    [void](Add-PSTermField $advGrid 'Other options' $advOther $theme -Tip 'More ssh options, one per line, as in ssh_config: Key=value. For example IdentityAgent=none. Options that run a program on this computer (ProxyCommand and the like) are refused.')
    $advCommand = Add-PSTermField $advGrid 'Remote command' (New-PSTermTextField ([string]$Profile.ssh.remoteCommand)) $theme -Tip 'Run this on the device instead of opening a login shell. Normally empty.'
    $sshExe = [PSTerm.Backends.ConPtyCommands]::FindSsh()
    $sshExeVersion = $(if ($sshExe) { Get-PSTermSshVersion -SshPath $sshExe } else { '' })
    $advHint = New-PSTermLabel -Text ("Allow only what the device needs, here, for this connection. Weak algorithms (CBC ciphers, SHA-1, 3DES, old group-1 key exchange) are for devices you cannot update, on a network you control." +
        "`r`n`r`nssh in use: $(if ($sshExe) { "$sshExe`r`n$sshExeVersion" } else { 'not installed (Windows Settings > System > Optional features > OpenSSH Client)' })") -Theme $theme
    $advHint.Tag = 'muted'; $advHint.ForeColor = $theme.TextMuted
    $advHint.MaximumSize = New-Object System.Drawing.Size([int](500 * $scale), 0)
    $advNotSsh = New-PSTermLabel -Text 'These settings are for SSH connections. Set the type to SSH on the Connection page to use them.' -Theme $theme
    $advNotSsh.Tag = 'muted'; $advNotSsh.ForeColor = $theme.TextMuted
    $advNotSsh.MaximumSize = New-Object System.Drawing.Size([int](500 * $scale), 0)

    # ---- port forwarding ----------------------------------------------------
    $fwdGrid = New-PSTermFieldGrid
    $fwdBoxes = @{}
    foreach ($entry in @(
            @('localForwards', 'Local ports', 'A port on this PC that leads to something the device can reach, one per line: port:host:port. 8443:10.0.0.5:443 makes https://localhost:8443 open the page of 10.0.0.5.'),
            @('remoteForwards', 'Remote ports', 'A port on the device that leads back to something this PC can reach, one per line: port:host:port. The SSH server has to allow it.'),
            @('dynamicForwards', 'SOCKS proxy', 'A port on this PC that works as a SOCKS proxy through the device, for example 1080. Set it in the browser to reach the network behind the device.'))) {
        $box = New-Object System.Windows.Forms.TextBox
        $box.Multiline = $true
        $box.ScrollBars = 'None'
        $box.AcceptsReturn = $true
        $box.WordWrap = $false
        $box.Height = [int]($(if ($entry[0] -eq 'dynamicForwards') { 40 } else { 90 }) * $scale)
        $box.Text = (@($(if ($Profile.ssh.PSObject.Properties[$entry[0]]) { $Profile.ssh.($entry[0]) }) | Where-Object { $_ }) -join "`r`n")
        [void](Add-PSTermField $fwdGrid $entry[1] $box $theme -Tip $entry[2])
        $box.AccessibleName = $entry[1]
        $fwdBoxes[$entry[0]] = $box
    }
    $fwdHint = New-PSTermLabel -Text ("The forwardings are open while the connection's tab is connected. Plugins and rollouts do not open them.`r`n`r`n" +
        "Without an address in front, a port is reachable from this PC only. If a port is already in use, ssh says so in the terminal and the session works without it.") -Theme $theme
    $fwdHint.Tag = 'muted'; $fwdHint.ForeColor = $theme.TextMuted
    $fwdHint.MaximumSize = New-Object System.Drawing.Size([int](500 * $scale), 0)
    $fwdNotSsh = New-PSTermLabel -Text 'Port forwarding is part of SSH. Set the type to SSH on the Connection page to use it.' -Theme $theme
    $fwdNotSsh.Tag = 'muted'; $fwdNotSsh.ForeColor = $theme.TextMuted
    $fwdNotSsh.MaximumSize = New-Object System.Drawing.Size([int](500 * $scale), 0)

    # ---- terminal ------------------------------------------------------
    $termGrid = New-PSTermFieldGrid
    $termEncoding = Add-PSTermField $termGrid 'Encoding' (New-PSTermComboField -Items @('UTF-8','Latin-1','ASCII','OEM code page') -Value (Get-PSTermValueLabel $Profile.terminal.encoding)) $theme -Tip 'How bytes from the device become text. UTF-8 suits nearly everything; use Latin-1 or OEM code page for older equipment that draws boxes.'
    $termBackspace = Add-PSTermField $termGrid 'Backspace sends' (New-PSTermComboField -Items @('Delete','Backspace') -Value ([string]$Profile.terminal.backspace)) $theme -Tip 'The code the Backspace key sends. If it prints ^H or ~ on a device, switch it.'
    $termFunctionKeys = Add-PSTermField $termGrid 'Function keys' (New-PSTermComboField -Items @('xterm','VT220','Linux console') -Value (Get-PSTermValueLabel $Profile.terminal.functionKeys)) $theme -Tip 'Which escape sequences F1-F12 send.'
    $ownValues = Get-PSTermEditorValues -Profile $Profile -Store $State.Store -DriverList $driverList
    $termScheme = Add-PSTermField $termGrid 'Color scheme' (New-PSTermComboField -Items (@('(default)') + @(Get-PSTermTerminalSchemeNames)) -Value $ownValues.termScheme) $theme -Tip 'The colors of the terminal. (default): the folder''s, else the one in Menu > Settings (Dark when nothing is set). A folder''s colors apply to every connection in it that picks none.'
    $colourRows = @{}
    foreach ($entry in @(
            @('termFore', 'Text color', $ownValues.termFore, 'The color of ordinary text, as #RRGGBB. Empty: the scheme''s.'),
            @('termBack', 'Background color', $ownValues.termBack, 'The terminal''s background, as #RRGGBB. Empty: the scheme''s. A red-tinted one for production devices is a cheap safeguard.'),
            @('termCursor', 'Cursor color', $ownValues.termCursor, 'The color of the cursor, as #RRGGBB. Empty: the scheme''s.'))) {
        $row = New-PSTermPickRow -Control (New-PSTermTextField ([string]$entry[2])) -Button 'Pick...'
        [void](Add-PSTermField $termGrid $entry[1] $row $theme -Tip $entry[3])
        $row.Tag.AccessibleName = $entry[1]
        $colourRows[$entry[0]] = $row
    }
    $termFore = $colourRows.termFore.Tag; $termBack = $colourRows.termBack.Tag; $termCursor = $colourRows.termCursor.Tag
    $termPreview = New-PSTermTerminalPreview -Font (New-PSTermMonospaceFont -Family ([string]$Profile.terminal.fontFamily) -Size ([float]$Profile.terminal.fontSize)) -Scale $scale
    [void](Add-PSTermField $termGrid 'Preview' $termPreview $theme)
    $termHighlight = Add-PSTermField $termGrid 'Highlight keywords' (New-PSTermComboField -Items @('(default)', 'On', 'Off') -Value $ownValues.termHighlight) $theme -Tip 'Paint words such as down, err-disabled and % Invalid input in color. (default): the folder''s choice, else the one in Settings.'
    $termColumns = Add-PSTermField $termGrid 'Width (columns)' (New-PSTermComboField -Items @('(default)', 'Fit window', '80', '132', '160', '200', '250') -Value $ownValues.termColumns -Editable) $theme -Tip 'How many columns the device is told the terminal has. Fit window: as many as fit, changing with the window. A number keeps long lines (show running-config, wide tables) from wrapping; when it is wider than the window, Shift + mouse wheel scrolls sideways. (default): the folder''s, else the one in Settings.'
    $termFont = Add-PSTermField $termGrid 'Font' (New-PSTermComboField -Items (Get-PSTermAvailableMonospaceFonts) -Value ([string]$Profile.terminal.fontFamily) -Editable) $theme -Tip 'A fixed-width font for the terminal.'
    $termFontSize = Add-PSTermField $termGrid 'Font size' (New-PSTermTextField $Profile.terminal.fontSize) $theme -Tip 'Font size in points.'
    $termScrollback = Add-PSTermField $termGrid 'Scrollback lines' (New-PSTermTextField $Profile.terminal.scrollback) $theme -Tip 'How many lines are kept to scroll back through.'
    $termAltEscape = Add-PSTermField $termGrid '' (New-PSTermCheckField 'Alt sends Escape (meta key)' ([bool]$Profile.terminal.altSendsEscape)) $theme -Tip 'Alt+key sends Escape then the key, which is what Emacs-style editing on a device expects.'
    $termCtrlC = Add-PSTermField $termGrid '' (New-PSTermCheckField 'Ctrl+C also stops a running ping (sends Ctrl+Shift+6)' ([bool]$Profile.terminal.ctrlCAbort)) $theme -Tip 'Cisco devices stop a ping, a traceroute or a long listing with Ctrl+Shift+6, not Ctrl+C. With this on, Ctrl+C sends both while a command is still printing. At a prompt it stays a plain Ctrl+C. Only for connections whose device type is a Cisco one; every other type always gets a plain Ctrl+C.'

    $backspaceHint = New-PSTermLabel -Text "Tip: if Backspace prints ^H or ~ on a device, switch it to the other setting." -Theme $theme
    $backspaceHint.Tag = 'muted'; $backspaceHint.ForeColor = $theme.TextMuted
    $backspaceHint.MaximumSize = New-Object System.Drawing.Size([int](500 * $scale), 0)

    # ---- logging -------------------------------------------------------
    $logGrid = New-PSTermFieldGrid
    $logEnabled = Add-PSTermField $logGrid '' (New-PSTermCheckField 'Log this session to a file' ([bool]$Profile.logging.enabled)) $theme -Tip 'Write everything the device shows to a file. The pager prompt (--More--) and the keys that answer it are left out.'
    $logPath = Add-PSTermField $logGrid 'File' (New-PSTermTextField $Profile.logging.pathTemplate) $theme -Tip 'Where the log goes. {name}, {folder}, {host}, {user}, {port}, {date}, {time} and {datetime} are filled in, so each device writes its own file. {folder} becomes subfolders like those of the connection list.'
    $logFormat = Add-PSTermField $logGrid 'Format' (New-PSTermComboField -Items @('Plain text','Timestamped','Raw') -Value (Get-PSTermValueLabel $Profile.logging.format)) $theme -Tip 'Plain text is what you saw. Timestamped adds the time to each line. Raw keeps every byte, for replaying.'
    $logInput = Add-PSTermField $logGrid '' (New-PSTermCheckField 'Include what I type' ([bool]$Profile.logging.includeInput)) $theme -Tip 'Also record your keystrokes. The device normally echoes them already.'
    $logMask = Add-PSTermField $logGrid '' (New-PSTermCheckField 'Mask passwords' ([bool]$Profile.logging.maskPasswords)) $theme -Tip 'Replace what is typed after a password prompt with asterisks.'
    $logAppend = Add-PSTermField $logGrid '' (New-PSTermCheckField 'Append rather than overwrite' ([bool]$Profile.logging.append)) $theme -Tip 'Add to an existing log file instead of starting it again.'
    $logRotate = Add-PSTermField $logGrid 'Roll over at (bytes, 0 = never)' (New-PSTermTextField $Profile.logging.maxBytes) $theme -Tip 'Start a new log file once this size is reached. 0 never rolls over.'
    $logFollowOwn = if ($Profile.logging.PSObject.Properties['useFolder']) { [bool]$Profile.logging.useFolder } else { $true }
    $logFollow = Add-PSTermField $logGrid '' (New-PSTermCheckField 'Use folder''s log settings when logging is off here' $logFollowOwn) $theme -Tip 'When a folder above has logging on, its connections write logs the way the folder says, also ones that were there before. Uncheck to leave this connection out. Logging switched on here always uses the settings on this page.'
    if ($FolderMode) { $logFollow.Visible = $false }
    $logFromFolder = New-PSTermLabel -Text '' -Theme $theme
    $logFromFolder.Tag = 'muted'
    $logFromFolder.MaximumSize = New-Object System.Drawing.Size([int](500 * $scale), 0)
    $logFromFolder.Visible = $false

    $logHint = New-PSTermLabel -Text 'Supports {name}, {folder}, {host}, {user}, {port}, {date}, {time} and {datetime}, so each device can write its own dated file, for example Logs\{folder}\{name}-{date}.log. Relative paths go under the PSTerm folder.' -Theme $theme
    $logHint.Tag = 'muted'; $logHint.ForeColor = $theme.TextMuted
    $logHint.MaximumSize = New-Object System.Drawing.Size([int](500 * $scale), 0)

    # ---- automation ----------------------------------------------------
    $autoGrid = New-PSTermFieldGrid
    $autoBox = New-Object System.Windows.Forms.TextBox
    $autoBox.Multiline = $true
    $autoBox.ScrollBars = 'Vertical'
    $autoBox.AcceptsReturn = $true
    $autoBox.Height = [int](110 * $scale)
    $autoBox.Text = (@($Profile.autoInput) -join "`r`n")
    [void](Add-PSTermField $autoGrid 'Send after connecting' $autoBox $theme -Tip 'Commands typed for you once connected, one per line, with a short pause between each. Do not put passwords here: use the Password field or a saved credential.')

    $autoHint = New-PSTermLabel -Text 'One command per line, sent with a short pause between each. Do not put passwords here: this file is not encrypted.' -Theme $theme
    $autoHint.Tag = 'warning'; $autoHint.ForeColor = $theme.Warning
    $autoHint.MaximumSize = New-Object System.Drawing.Size([int](500 * $scale), 0)

    $enableGrid = New-PSTermFieldGrid
    $enableOn = Add-PSTermField $enableGrid '' (New-PSTermCheckField 'Enter privileged mode after login (Cisco "enable")' ([bool]$Profile.autoEnable.enabled)) $theme -Tip 'When the device shows its user prompt (ending in >), send the enable command and answer the password prompt with a saved credential.'
    $enableCmd = Add-PSTermField $enableGrid 'Command' (New-PSTermTextField $Profile.autoEnable.command) $theme -Tip 'The command that enters privileged mode, normally enable.'
    $enableDelay = Add-PSTermField $enableGrid 'Delay (ms)' (New-PSTermTextField $Profile.autoEnable.delayMs) $theme -Tip 'How long to wait after the prompt appears before sending the command. Raise it for slow devices.'
    $credNames = $loginNames
    $currentCred = Get-PSTermCredentialById -Store $State.Store -Id ([string]$Profile.autoEnable.credentialId)
    $enableCred = Add-PSTermField $enableGrid 'Credential' (New-PSTermComboField -Items $credNames -Value $(if ($currentCred) { [string]$currentCred.name } else { '(none)' })) $theme -Tip 'The saved credential whose password answers the enable prompt. Manage them with Credentials on the toolbar.'
    $enableUser = Add-PSTermField $enableGrid '' (New-PSTermCheckField 'Device asks for credential''s user name first' ([bool]$Profile.autoEnable.useUsername)) $theme -Tip 'Check this when the device asks for a user name before the enable password. Leave it off for the usual password-only enable.'
    $manageCreds = New-Object System.Windows.Forms.Button
    $manageCreds.Text = 'Manage credentials'
    $manageCreds.Height = $rowHeight
    $manageCreds.Width = [int](170 * $scale)
    $manageCreds.Anchor = 'Left'
    $tips.SetTip($manageCreds, 'Add or change the saved credentials that auto-enable can use.')
    [void](Add-PSTermField $enableGrid '' $manageCreds $theme)
    $manageCreds.Dock = 'None'
    $manageCreds.Add_Click({
        Show-PSTermCredentialManager -State $State
        $keep = [string]$enableCred.SelectedItem
        $enableCred.Items.Clear()
        foreach ($n in (@('(none)') + @(@($State.Store.credentials) | ForEach-Object { [string]$_.name }))) { [void]$enableCred.Items.Add($n) }
        if ($keep -and $enableCred.Items.Contains($keep)) { $enableCred.SelectedItem = $keep } else { $enableCred.SelectedIndex = 0 }
    }.GetNewClosure())

    # ---- assemble tabs --------------------------------------------------
    # The same owner-drawn strip the main window uses, for the same reason:
    # TabControl paints the band behind its tabs with the system visual style
    # and ignores BackColor, leaving a white bar across a dark dialog.
    $pageHost = New-Object PSTerm.Render.ThemedPanel
    $pageHost.Dock = 'Fill'

    $pageStrip = New-Object PSTerm.Render.TabStrip
    $pageStrip.Dock = 'Top'
    $pageStrip.Height = [int]($dialog.Font.Height * 2.0)
    $pageStrip.Font = New-PSTermFont
    $pageStrip.ShowCloseButtons = $false
    $pageStrip.ShowNewTabButton = $false
    $pageStrip.ShowStateDots = $false
    $pageStrip.SizeToContent = $true
    $pageStrip.MinTabWidth = [int](84 * $scale)
    $pageStrip.MaxTabWidth = [int](190 * $scale)

    function New-PSTermDialogPage {
        param([System.Windows.Forms.Control[]]$Contents)
        $page = New-Object PSTerm.Render.ThemedPanel
        $page.Dock = 'Fill'
        $page.AutoScroll = $true
        $page.Padding = New-Object System.Windows.Forms.Padding([int](4 * $scale))
        $page.Visible = $false
        # Added in reverse: Dock=Top stacks in the opposite order to insertion.
        for ($i = $Contents.Count - 1; $i -ge 0; $i--) {
            $Contents[$i].TabIndex = $i
            $Contents[$i].Dock = 'Top'
            $page.Controls.Add($Contents[$i])
        }
        $page
    }

    # A folder's window looks much like a connection's, so it says what it is for.
    $connectionPage = @($marksHint, $general, $sshGrid, $telnetGrid, $serialGrid, $serialProblem, $shellGrid)
    if ($FolderMode) {
        $folderNote = New-PSTermLabel -Text 'These settings are defaults for the connections inside this folder.' -Theme $theme
        $folderNote.Tag = 'muted'
        $folderNote.MaximumSize = New-Object System.Drawing.Size([int](540 * $scale), 0)
        $folderNote.Padding = New-Object System.Windows.Forms.Padding([int](8 * $scale), [int](6 * $scale), 0, 0)
        $connectionPage = @($folderNote) + $connectionPage
    }
    else { $connectionPage += $notesGrid }

    $dialogPages = @(
        @{ Title = 'Connection'; Page = (New-PSTermDialogPage $connectionPage) }
        @{ Title = 'SSH advanced'; Page = (New-PSTermDialogPage @($advNotSsh, $advGrid, $advHint)) }
        @{ Title = 'Forwarding';   Page = (New-PSTermDialogPage @($fwdNotSsh, $fwdGrid, $fwdHint)) }
        @{ Title = 'Terminal';   Page = (New-PSTermDialogPage @($termGrid, $backspaceHint)) }
        @{ Title = 'Logging';    Page = (New-PSTermDialogPage @($logFromFolder, $logGrid, $logHint)) }
        @{ Title = 'Automation'; Page = (New-PSTermDialogPage @($autoGrid, $autoHint, $enableGrid)) }
    )

    foreach ($entry in $dialogPages) {
        $pageHost.Controls.Add($entry.Page)
        [void]$pageStrip.Add($entry.Title, $null)
    }
    $pageHost.Controls.Add($pageStrip)

    $showPage = {
        param($index)
        for ($i = 0; $i -lt $dialogPages.Count; $i++) {
            $dialogPages[$i].Page.Visible = ($i -eq $index)
        }
        if ($index -ge 0) { $dialogPages[$index].Page.BringToFront() }
    }.GetNewClosure()

    $pageStrip.Add_SelectedChanged({
        param($sender, $e)
        & $showPage $e.Index
    }.GetNewClosure())

    $pageStrip.SelectedIndex = 0
    & $showPage 0

    # ---- buttons --------------------------------------------------------
    $buttonRow = New-Object PSTerm.Render.ThemedPanel
    $buttonRow.Dock = 'Bottom'
    $buttonRow.Height = $rowHeight + [int](16 * $scale)

    $buttonFlow = New-Object System.Windows.Forms.FlowLayoutPanel
    $buttonFlow.Dock = 'Fill'
    $buttonFlow.FlowDirection = 'RightToLeft'
    $buttonFlow.Padding = New-Object System.Windows.Forms.Padding([int](10 * $scale), [int](8 * $scale), [int](10 * $scale), [int](8 * $scale))
    $buttonRow.Controls.Add($buttonFlow)

    $cancelButton = New-Object System.Windows.Forms.Button
    $cancelButton.Text = 'Cancel'
    $cancelButton.DialogResult = 'Cancel'
    $cancelButton.Width = [int](96 * $scale); $cancelButton.Height = $rowHeight
    $tips.SetTip($cancelButton, 'Close without saving.')

    $okButton = New-Object System.Windows.Forms.Button
    $okButton.Text = if ($isNew -and -not $FolderMode) { 'Create' } else { 'Save' }
    $okButton.DialogResult = 'OK'
    $okButton.Width = [int](96 * $scale); $okButton.Height = $rowHeight
    $tips.SetTip($okButton, 'Save these settings.')

    # The Windows order, Save on the left and Cancel on the right; the row fills from the right.
    $buttonFlow.Controls.AddRange(@($cancelButton, $okButton))
    $okButton.TabIndex = 0; $cancelButton.TabIndex = 1
    $dialog.AcceptButton = $okButton
    $dialog.CancelButton = $cancelButton

    $dialog.Controls.Add($pageHost)
    $dialog.Controls.Add($buttonRow)

    foreach ($grid in @($general, $sshGrid, $telnetGrid, $serialGrid, $shellGrid, $notesGrid, $advGrid, $termGrid, $logGrid, $autoGrid, $enableGrid)) {
        $grid.ResumeLayout($false)
    }
    # Notes line up with the fields of the panel above them (each grid sizes its own label column).
    $alignNotes = {
        $above = switch ([string]$typeBox.SelectedItem) { 'SSH' { $sshGrid } 'Telnet' { $telnetGrid } 'Serial' { $serialGrid } default { $shellGrid } }
        $widths = @($above.GetColumnWidths())
        if ($widths.Count -lt 2 -or $widths[0] -le 0) { return }
        $notesGrid.ColumnStyles[0].SizeType = 'Absolute'
        $notesGrid.ColumnStyles[0].Width = $widths[0]
        $right = $(if ($widths.Count -gt 2) { $widths[2] } else { 0 })
        $notesGrid.Padding = New-Object System.Windows.Forms.Padding(8, 0, (8 + $right), 8)
    }.GetNewClosure()

    # A folder's settings are defaults, not a connection: there is nothing to name or
    # to point at, so those fields are not shown.
    if ($FolderMode) {
        foreach ($pair in @(@($general, $nameBox), @($general, $folderBox), @($sshGrid, $sshHost), @($telnetGrid, $telnetHost),
                            @($serialGrid, $serialPort), @($shellGrid, $shellCmd))) {
            Hide-PSTermField -Grid $pair[0] -Control $pair[1]
        }
    }

    # Show only the panel for the selected transport.
    $updateVisibility = {
        $selected = [string]$typeBox.SelectedItem
        # The device type follows the type while it is still at the default of the one before.
        if ($selected -ne $typeShown.Type) {
            if ($selected -eq 'Shell') {
                $presetBox.Items.Insert(0, $notADevice)
                if ([string]$presetBox.SelectedItem -eq $ciscoLabel) { $presetBox.SelectedItem = $notADevice }
            }
            elseif ($typeShown.Type -eq 'Shell') {
                if ([string]$presetBox.SelectedItem -eq $notADevice) { $presetBox.SelectedItem = $ciscoLabel }
                $presetBox.Items.Remove($notADevice)
            }
            $typeShown.Type = $selected
        }
        $sshGrid.Visible    = ($selected -eq 'SSH')
        $telnetGrid.Visible = ($selected -eq 'Telnet')
        $serialGrid.Visible = ($selected -eq 'Serial')
        $shellGrid.Visible  = ($selected -eq 'Shell')
        $advGrid.Visible    = ($selected -eq 'SSH')
        $advHint.Visible    = ($selected -eq 'SSH')
        $advNotSsh.Visible  = ($selected -ne 'SSH')
        $fwdGrid.Visible    = ($selected -eq 'SSH')
        $fwdHint.Visible    = ($selected -eq 'SSH')
        $fwdNotSsh.Visible  = ($selected -ne 'SSH')
        $serialProblem.Visible = [bool]($selected -eq 'Serial' -and $serialProblem.Text)
        if ($selected -eq 'Serial') { & $lookAtAdapters }
        & $alignNotes
    }.GetNewClosure()
    $typeBox.Add_SelectedIndexChanged($updateVisibility)
    & $updateVisibility

    Set-PSTermFormTheme -Control $dialog -Theme $theme

    # The size above is a starting point. With the font and the scaling of this screen it may not hold all the
    # page names or the whole first page: the window takes what they need, as far as the screen allows.
    $dialog.Add_Shown({
        $first = $dialogPages[0].Page
        $first.PerformLayout()
        $wide = [Math]::Max(0, $pageStrip.RowWidth - $pageStrip.ClientSize.Width)
        $tall = [Math]::Max(0, $first.DisplayRectangle.Height - $first.ClientSize.Height)
        if (-not ($wide -or $tall)) { return }
        $area = [System.Windows.Forms.Screen]::FromControl($dialog).WorkingArea
        $width = [Math]::Min($dialog.Width + $wide, $area.Width)
        $height = [Math]::Min($dialog.Height + $tall, $area.Height)
        $left = $dialog.Left - [int](($width - $dialog.Width) / 2)
        $top = $dialog.Top - [int](($height - $dialog.Height) / 2)
        if ($area.IntersectsWith($dialog.Bounds)) {
            $left = [Math]::Max($area.Left, [Math]::Min($left, $area.Right - $width))
            $top = [Math]::Max($area.Top, [Math]::Min($top, $area.Bottom - $height))
        }
        $dialog.SetBounds($left, $top, $width, $height)
    }.GetNewClosure())

    # A saved login replaces the typed user name and password. The SSH and Telnet pages share the choice.
    $applyLogin = {
        param($source)
        $name = [string]$source.SelectedItem
        foreach ($box in @($sshLogin, $telnetLogin)) { if ([string]$box.SelectedItem -ne $name -and $box.Items.Contains($name)) { $box.SelectedItem = $name } }
        $picked = @($State.Store.credentials) | Where-Object { $_.name -eq $name } | Select-Object -First 1
        Hide-PSTermField -Grid $sshGrid -Control $sshUser -Show:(-not ($picked -and $picked.username))
        Hide-PSTermField -Grid $sshGrid -Control $sshPasswordPanel -Show:(-not $picked)
        Hide-PSTermField -Grid $telnetGrid -Control $telnetPasswordPanel -Show:(-not $picked)
    }.GetNewClosure()
    foreach ($box in @($sshLogin, $telnetLogin)) { $box.Add_SelectedIndexChanged({ param($sender, $e) & $applyLogin $sender }.GetNewClosure()) }
    foreach ($row in @($sshLoginRow, $telnetLoginRow)) {
        $tips.SetTip($row.Controls[1], 'Add or change the saved credentials.')
        $row.Controls[1].Add_Click({
            Show-PSTermCredentialManager -State $State
            $keep = [string]$sshLogin.SelectedItem
            foreach ($box in @($sshLogin, $telnetLogin)) {
                $box.Items.Clear()
                foreach ($n in (@('(none)') + @(@($State.Store.credentials) | ForEach-Object { [string]$_.name }))) { [void]$box.Items.Add($n) }
                $box.SelectedItem = $(if ($box.Items.Contains($keep)) { $keep } else { '(none)' })
            }
        }.GetNewClosure())
    }

    $markFields = @{
        type = @($general, $typeBox); device = @($general, $presetBox); dnsDomain = @($general, $dnsBox)
        sshPort = @($sshGrid, $sshPort); sshKey = @($sshGrid, $sshKeyRow); sshJump = @($sshGrid, $sshJump); sshKeepAlive = @($sshGrid, $sshKeepAlive)
        sshOwnKey = @($sshGrid, $sshOwnKey); sshAgent = @($sshGrid, $sshAgent); sshCompress = @($sshGrid, $sshCompress); sshLegacy = @($sshGrid, $sshLegacy); sshReconnect = @($sshGrid, $sshReconnect)
        telnetPort = @($telnetGrid, $telnetPort); telnetType = @($telnetGrid, $telnetType); telnetNeg = @($telnetGrid, $telnetNeg)
        telnetBin = @($telnetGrid, $telnetBin); telnetKeep = @($telnetGrid, $telnetKeep); telnetReconnect = @($telnetGrid, $telnetReconnect)
        serialBaud = @($serialGrid, $serialBaud); serialData = @($serialGrid, $serialData); serialParity = @($serialGrid, $serialParity)
        serialStop = @($serialGrid, $serialStop); serialFlow = @($serialGrid, $serialFlow); serialDtr = @($serialGrid, $serialDtr)
        serialRts = @($serialGrid, $serialRts); serialReconnect = @($serialGrid, $serialReconnect)
        shellDir = @($shellGrid, $shellDir)
        advCert = @($advGrid, $advCertRow); advPassphrase = @($advGrid, $advPassphrase); advOnly = @($advGrid, $advOnly); advRsa = @($advGrid, $advRsa)
        advKex = @($advGrid, $advKex); advHostKey = @($advGrid, $advHostKey); advPubkey = @($advGrid, $advPubkey)
        advCiphers = @($advGrid, $advCiphers); advMacs = @($advGrid, $advMacs); advOther = @($advGrid, $advOther); advCommand = @($advGrid, $advCommand)
        termEncoding = @($termGrid, $termEncoding); termBackspace = @($termGrid, $termBackspace); termFunctionKeys = @($termGrid, $termFunctionKeys)
        termScheme = @($termGrid, $termScheme); termFore = @($termGrid, $colourRows.termFore); termBack = @($termGrid, $colourRows.termBack)
        termCursor = @($termGrid, $colourRows.termCursor); termHighlight = @($termGrid, $termHighlight); termColumns = @($termGrid, $termColumns); termFont = @($termGrid, $termFont); termFontSize = @($termGrid, $termFontSize)
        termScrollback = @($termGrid, $termScrollback); termAltEscape = @($termGrid, $termAltEscape); termCtrlC = @($termGrid, $termCtrlC)
        logEnabled = @($logGrid, $logEnabled); logPath = @($logGrid, $logPath); logFormat = @($logGrid, $logFormat); logInput = @($logGrid, $logInput)
        logMask = @($logGrid, $logMask); logAppend = @($logGrid, $logAppend); logRotate = @($logGrid, $logRotate)
        autoInput = @($autoGrid, $autoBox)
        enableOn = @($enableGrid, $enableOn); enableCmd = @($enableGrid, $enableCmd); enableDelay = @($enableGrid, $enableDelay)
        enableCred = @($enableGrid, $enableCred); enableUser = @($enableGrid, $enableUser)
    }
    $marks = New-PSTermFolderMarks -State $State -Theme $theme -Tips $tips -DriverList $driverList -Fields $markFields `
        -UserBox $sshUser -PasswordPanels @($sshPasswordPanel, $telnetPasswordPanel) -LoginBoxes @($sshLogin, $telnetLogin) -TrustBox $sshAccept -OwnTrust ([bool]$Profile.ssh.autoAcceptHostKey) `
        -FolderBox $folderBox -FolderModePath $(if ($FolderMode) { $FolderPath } else { '' }) -Hint $marksHint -HiddenPassword ([bool]$unreadableTip) -LogEnabledBox $logEnabled -LogFollowBox $logFollow -LogHint $logFromFolder
    & $applyLogin $sshLogin
    Update-PSTermFolderMarks -Marks $marks
    # The marks have a column of their own; the dialog grows by it rather than squeezing the fields.
    if (@($marks.Grids.Values | Where-Object { $_.Width -gt 0 }).Count -gt 0) { $dialog.Width += $marks.Width }
    # The preview shows what the boxes and the folder together make; set after theming, which colours labels.
    $showLook = {
        $typed = [pscustomobject]@{
            folder = $(if ($FolderMode) { $FolderPath } else { Join-PSTermFolderPath -Segments (Split-PSTermFolderPath -Path $folderBox.Text.Trim()) })
            terminal = [pscustomobject]@{
                theme = 'Dark'; scheme = $(if ($termScheme.SelectedIndex -gt 0) { [string]$termScheme.SelectedItem } else { '' })
                foreground = (Format-PSTermColorText $termFore.Text); background = (Format-PSTermColorText $termBack.Text)
                cursor = (Format-PSTermColorText $termCursor.Text); highlight = '' }
        }
        $termPreview.Tag.Palette = Get-PSTermLookPalette -Look (Get-PSTermTerminalLook -Store $State.Store -Profile $typed -Settings $settings)
        $termPreview.Invalidate()
    }.GetNewClosure()
    $termScheme.Add_SelectedIndexChanged($showLook)
    $folderBox.Add_TextChanged($showLook)
    foreach ($box in @($termFore, $termBack, $termCursor)) { $box.Add_TextChanged($showLook) }
    & $showLook
    foreach ($key in @($colourRows.Keys)) {
        $row = $colourRows[$key]
        $box = $row.Tag
        $title = [string]$box.AccessibleName
        $tips.SetTip($row.Controls[1], "Choose the $($title.ToLowerInvariant()).")
        $row.Controls[1].Add_Click({
            $picked = Show-PSTermColorPicker -State $State -Owner $dialog -Title $title -Value $box.Text
            if ($null -ne $picked) { $box.Text = $picked }
        }.GetNewClosure())
    }

    # Grey hints in the boxes are set again once the window exists.
    $dialog.Add_Shown({
        Update-PSTermFolderMarks -Marks $marks
        # The window starts at its first field; in folder mode the name and the folder are not there.
        & $alignNotes
        $first = $(if ($FolderMode) { $typeBox } else { $nameBox })
        $first.Focus() | Out-Null
        if ($first -is [System.Windows.Forms.TextBox]) { $first.SelectAll() }
    }.GetNewClosure())

    # An option line that ssh would refuse (or that would run a program) keeps the dialog open, with the reason.
    $dialog.Add_FormClosing({
        param($sender, $e)
        if ($sender.DialogResult -ne [System.Windows.Forms.DialogResult]::OK) { return }
        foreach ($box in @($termFore, $termBack, $termCursor)) {
            if ($box.Text.Trim() -and -not (Test-PSTermColorText -Text $box.Text)) {
                $e.Cancel = $true
                $sender.DialogResult = [System.Windows.Forms.DialogResult]::None
                $pageStrip.SelectedIndex = 3
                [void](Show-PSTermMessage -Theme $theme -Owner $sender -Title 'Terminal colors' -Level Warning -Message "$($box.AccessibleName): write the color as #RRGGBB, for example #1E2A3C, or leave it empty.")
                return
            }
        }
        # Nothing is saved that cannot work, and nothing typed is quietly replaced by a default.
        $kind = [string]$typeBox.SelectedItem
        $wrong = $null
        $address = switch ($kind) { 'SSH' { $sshHost } 'Telnet' { $telnetHost } default { $null } }
        $port = switch ($kind) { 'SSH' { $sshPort } 'Telnet' { $telnetPort } default { $null } }
        [double]$points = 0
        # A number box may be left empty (the default is used); anything else in it has to be a number.
        $isNumber = {
            param($box, [long]$Highest)
            $text = $box.Text -replace '\s', ''
            [long]$number = 0
            -not $text -or ($text -match '^\d+$' -and [long]::TryParse($text, [ref]$number) -and $number -le $Highest)
        }
        $keepAlive = switch ($kind) { 'SSH' { $sshKeepAlive } 'Telnet' { $telnetKeep } default { $null } }
        if ($isNew -and -not $FolderMode -and $address -and -not $address.Text.Trim()) {
            $wrong = @(0, $address, "Enter the device's address or host name in Host.")
        }
        elseif ($port -and $port.Text.Trim() -and -not ($port.Text.Trim() -match '^\d{1,5}$' -and [int]$port.Text.Trim() -ge 1 -and [int]$port.Text.Trim() -le 65535)) {
            $wrong = @(0, $port, 'Port: a number from 1 to 65535.')
        }
        elseif ($kind -eq 'Serial' -and $serialBaud.Text.Trim() -and $serialBaud.Text.Trim() -notmatch '^\d{2,7}$') {
            $wrong = @(0, $serialBaud, 'Speed (baud): a number, for example 9600.')
        }
        elseif ($kind -eq 'Serial' -and -not $FolderMode -and -not $serialPort.Text.Trim()) {
            $wrong = @(0, $serialPort, "Serial port: choose the port the cable is on, or $($script:PSTermAutoPortText).")
        }
        elseif ($keepAlive -and -not (& $isNumber $keepAlive 86400)) {
            $wrong = @(0, $keepAlive, 'Keep-alive (s): a number of seconds, or 0 to turn it off.')
        }
        elseif ($termFontSize.Text.Trim() -and -not ([double]::TryParse(($termFontSize.Text.Trim() -replace ',', '.'), [System.Globalization.NumberStyles]::Float, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$points) -and $points -gt 4 -and $points -le 72)) {
            $wrong = @(3, $termFontSize, 'Font size: points, from 5 to 72.')
        }
        elseif (-not (& $isNumber $termScrollback 10000000)) {
            $wrong = @(3, $termScrollback, 'Scrollback lines: a number, for example 10000.')
        }
        elseif (-not (& $isNumber $logRotate 2000000000)) {
            $wrong = @(4, $logRotate, 'Roll over at: a number of bytes up to 2000000000, or 0 for never.')
        }
        elseif (-not (& $isNumber $enableDelay 600000)) {
            $wrong = @(5, $enableDelay, 'Delay (ms): a number of milliseconds, for example 500.')
        }
        if ($wrong) {
            $e.Cancel = $true
            $sender.DialogResult = [System.Windows.Forms.DialogResult]::None
            $pageStrip.SelectedIndex = [int]$wrong[0]
            [void](Show-PSTermMessage -Theme $theme -Owner $sender -Title 'Connection' -Level Warning -Message $wrong[2])
            $wrong[1].Focus() | Out-Null
            return
        }

        if ($kind -ne 'SSH') { return }
        $problem = ''
        foreach ($pair in @(@('KexAlgorithms', $advKex), @('HostKeyAlgorithms', $advHostKey), @('PubkeyAcceptedAlgorithms', $advPubkey), @('Ciphers', $advCiphers), @('MACs', $advMacs))) {
            $text = $pair[1].Text.Trim()
            if ($text -and -not (Test-PSTermSshAlgorithmList -Value $text)) { $problem = "$($pair[0]) must be algorithm names separated by commas, for example +aes128-cbc,3des-cbc." ; break }
        }
        if (-not $problem) {
            $n = 0
            foreach ($line in @($advOther.Text -split "`r?`n")) {
                $n++
                $why = Test-PSTermSshOptionLine -Line $line
                if ($why) { $problem = "Other options, line ${n}: $why"; break }
            }
        }
        if ($problem) {
            $e.Cancel = $true
            $sender.DialogResult = [System.Windows.Forms.DialogResult]::None
            $pageStrip.SelectedIndex = 1
            [void](Show-PSTermMessage -Theme $theme -Owner $sender -Title 'SSH advanced' -Level Warning -Message $problem)
            return
        }
        foreach ($name in 'localForwards', 'remoteForwards', 'dynamicForwards') {
            foreach ($line in @($fwdBoxes[$name].Text -split "`r?`n" | Where-Object { $_.Trim() })) {
                $spec = ''
                $why = [PSTerm.Backends.SshArguments]::CheckForward($line, ($name -eq 'dynamicForwards'), [ref]$spec)
                if ($why -and -not $problem) { $problem = "$($fwdBoxes[$name].AccessibleName): $why" }
            }
        }
        if ($problem) {
            $e.Cancel = $true
            $sender.DialogResult = [System.Windows.Forms.DialogResult]::None
            $pageStrip.SelectedIndex = 2
            [void](Show-PSTermMessage -Theme $theme -Owner $sender -Title 'Forwarding' -Level Warning -Message $problem)
        }
    }.GetNewClosure())

    $tips.SetTip($sshKeyRow.Controls[1], 'Pick the private key file.')
    $tips.SetTip($advCertRow.Controls[1], 'Pick the certificate file.')
    foreach ($pick in @(@($sshKeyRow, 'Private key file'), @($advCertRow, 'Certificate file'))) {
        $box = $pick[0].Tag
        $title = [string]$pick[1]
        $pick[0].Controls[1].Add_Click({
            $path = Select-PSTermKeyFile -Owner $dialog -Title $title -Current $box.Text
            if (-not $path) { return }
            $box.Text = $path
            if ($path -match '\.ppk$') {
                [void](Show-PSTermMessage -Theme $theme -Owner $dialog -Title $title -Level Warning -Message "ssh cannot read PuTTY's .ppk files.`r`n`r`nIn PuTTYgen: Load this file, then Conversions > Export OpenSSH key, and pick the exported file here.")
            }
        }.GetNewClosure())
    }

    $result = $dialog.ShowDialog($State.Form)
    if ($adapters.Timer) { $adapters.Timer.Stop(); $adapters.Timer.Dispose() }
    $script:DialogTips = $null
    if ($result -ne [System.Windows.Forms.DialogResult]::OK) {
        $tips.Dispose()
        $dialog.Dispose()
        return $null
    }

    # ---- read back -------------------------------------------------------
    $live = $null
    $gone = $false
    if ($snapshot) {
        $live = $(if ($FolderMode) { (Add-PSTermFolder -Store $State.Store -Path $FolderPath).defaults } else { Get-PSTermProfileById -Store $State.Store -Id ([string]$snapshot.id) })
        $gone = -not $live
        $Profile = ConvertTo-PSTermTree $snapshot
    }
    $Profile.type = [string]$typeBox.SelectedItem
    $pickedPreset = [string](@($driverList | Where-Object { $_.Description -eq [string]$presetBox.SelectedItem } | Select-Object -First 1 | ForEach-Object { $_.Name }))
    # "No name" means the default: Cisco IOS, and for a shell no network device, so a shell names Cisco IOS.
    $Profile | Add-Member -NotePropertyName devicePreset -NotePropertyValue $(if ($pickedPreset -and ($Profile.type -eq 'Shell' -or $pickedPreset -ne 'cisco-ios')) { $pickedPreset } else { '' }) -Force
    $Profile | Add-Member -NotePropertyName dnsDomain -NotePropertyValue ($dnsBox.Text.Trim().Trim('.')) -Force
    $Profile.autoReconnect = $(if ($Profile.type -eq 'SSH') { [bool]$sshReconnect.Checked } elseif ($Profile.type -eq 'Telnet') { [bool]$telnetReconnect.Checked } else { $false })

    $Profile.ssh.host = $sshHost.Text.Trim()
    $Profile.ssh.user = $sshUser.Text.Trim()
    $Profile.ssh.port = ConvertTo-PSTermInt $sshPort.Text 22
    $Profile.ssh.identityFile = $sshKey.Text.Trim()
    $Profile.ssh.certificateFile = $advCert.Text.Trim()
    $Profile.ssh.identitiesOnly = [bool]$advOnly.Checked
    $Profile.ssh.rsaSha1 = [bool]$advRsa.Checked
    # The saved login a box names. One renamed elsewhere meanwhile is still found by the id it had under that name.
    $loginNamed = {
        param([string]$Name)
        $login = @($State.Store.credentials) | Where-Object { $_.name -eq $Name } | Select-Object -First 1
        if (-not $login) {
            $was = $loginsAtOpen | Where-Object { $_.name -eq $Name } | Select-Object -First 1
            if ($was) { $login = Get-PSTermCredentialById -Store $State.Store -Id $was.id }
        }
        $login
    }
    $phrase = & $loginNamed ([string]$advPassphrase.SelectedItem)
    $Profile.ssh.passphraseCredentialId = $(if ($phrase) { [string]$phrase.id } else { '' })
    $Profile.ssh.proxyJump = $sshJump.Text.Trim()
    $Profile.ssh.keepAliveSeconds = ConvertTo-PSTermInt $sshKeepAlive.Text 30
    # A box ticked and locked by a folder is the folder's setting, not this one's.
    $Profile.ssh.autoAcceptHostKey = $(if ($sshAccept.Enabled) { [bool]$sshAccept.Checked } else { [bool]$marks.OwnTrust })
    $Profile.ssh.forwardAgent = $sshAgent.Checked
    $Profile.ssh | Add-Member -NotePropertyName ownHostKey -NotePropertyValue ([bool]$sshOwnKey.Checked) -Force
    $Profile.ssh.compression = $sshCompress.Checked
    $Profile.ssh.allowLegacyAlgorithms = $sshLegacy.Checked
    $Profile.ssh.remoteCommand = $advCommand.Text.Trim()
    foreach ($name in 'localForwards', 'remoteForwards', 'dynamicForwards') {
        $lines = @($fwdBoxes[$name].Text -split "`r?`n" | ForEach-Object { $_.Trim() } | Where-Object { $_ })
        if ($Profile.ssh.PSObject.Properties[$name]) { $Profile.ssh.$name = $lines }
        else { $Profile.ssh | Add-Member -NotePropertyName $name -NotePropertyValue $lines }
    }
    $Profile.ssh.extraOptions = @(Join-PSTermSshOptions -Other @($advOther.Text -split "`r?`n") -Algorithms @{
        KexAlgorithms = $advKex.Text; HostKeyAlgorithms = $advHostKey.Text; PubkeyAcceptedAlgorithms = $advPubkey.Text; Ciphers = $advCiphers.Text; MACs = $advMacs.Text })

    $Profile.telnet.host = $telnetHost.Text.Trim()
    $Profile.telnet.port = ConvertTo-PSTermInt $telnetPort.Text 23
    $Profile.telnet.terminalType = $telnetType.Text.Trim()
    $Profile.telnet.activeNegotiation = $telnetNeg.Checked
    $Profile.telnet.binary = $telnetBin.Checked
    $Profile.telnet.keepAliveSeconds = ConvertTo-PSTermInt $telnetKeep.Text 0

    $Profile.serial.portName = $(if ($serialPort.Text.Trim() -eq $script:PSTermAutoPortText) { $script:PSTermAutoPort } else { $serialPort.Text.Trim() })
    $Profile.serial.baudRate = ConvertTo-PSTermInt $serialBaud.Text 9600
    $Profile.serial.dataBits = ConvertTo-PSTermInt $serialData.Text 8
    $Profile.serial.parity = [string]$serialParity.SelectedItem
    $Profile.serial.stopBits = Get-PSTermLabelValue $serialStop.SelectedItem
    $Profile.serial.handshake = Get-PSTermLabelValue $serialFlow.SelectedItem
    $Profile.serial.dtrEnable = $serialDtr.Checked
    $Profile.serial.rtsEnable = $serialRts.Checked
    $Profile.serial.reconnect = $serialReconnect.Checked

    if (-not $FolderMode) {
        $Profile.shell.commandLine = $shellCmd.Text.Trim()
    }
    $Profile.shell.workingDirectory = $shellDir.Text.Trim()

    $Profile.terminal.encoding = Get-PSTermLabelValue $termEncoding.SelectedItem
    $Profile.terminal.backspace = [string]$termBackspace.SelectedItem
    $Profile.terminal.functionKeys = Get-PSTermLabelValue $termFunctionKeys.SelectedItem
    $Profile.terminal.scheme = $(if ($termScheme.SelectedIndex -gt 0) { [string]$termScheme.SelectedItem } else { '' })
    $Profile.terminal.theme = $(if ($Profile.terminal.scheme -eq 'Light') { 'Light' } else { 'Dark' })
    $Profile.terminal.foreground = Format-PSTermColorText -Text $termFore.Text
    $Profile.terminal.background = Format-PSTermColorText -Text $termBack.Text
    $Profile.terminal.cursor = Format-PSTermColorText -Text $termCursor.Text
    $Profile.terminal.highlight = $(if ($termHighlight.SelectedIndex -gt 0) { [string]$termHighlight.SelectedItem } else { '' })
    $columnsText = $termColumns.Text.Trim()
    $columnsValue = $(if ($columnsText -eq 'Fit window') { 'Fit' } elseif (ConvertTo-PSTermColumns -Text $columnsText) { [string](ConvertTo-PSTermColumns -Text $columnsText) } else { '' })
    if ($Profile.terminal.PSObject.Properties['columns']) { $Profile.terminal.columns = $columnsValue }
    else { $Profile.terminal | Add-Member -NotePropertyName columns -NotePropertyValue $columnsValue }
    $Profile.terminal.fontFamily = $termFont.Text.Trim()
    [double]$size = 0
    $Profile.terminal.fontSize = if ([double]::TryParse(($termFontSize.Text -replace ',', '.'), [System.Globalization.NumberStyles]::Float, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$size) -and $size -gt 4) { $size } else { 10.5 }
    $Profile.terminal.scrollback = ConvertTo-PSTermInt $termScrollback.Text 10000
    $Profile.terminal.altSendsEscape = $termAltEscape.Checked
    $Profile.terminal.ctrlCAbort = $termCtrlC.Checked

    $Profile.logging.enabled = $logEnabled.Checked
    $Profile.logging.pathTemplate = $logPath.Text.Trim()
    $Profile.logging.format = Get-PSTermLabelValue $logFormat.SelectedItem
    $Profile.logging.includeInput = $logInput.Checked
    $Profile.logging.maskPasswords = $logMask.Checked
    $Profile.logging.append = $logAppend.Checked
    Add-Member -InputObject $Profile.logging -NotePropertyName useFolder -NotePropertyValue $logFollow.Checked -Force
    $Profile.logging.maxBytes = ConvertTo-PSTermInt $logRotate.Text 0

    $Profile.autoInput = @($autoBox.Text -split "`r?`n" | Where-Object { $_.Trim() })

    if (-not $FolderMode) {
        # Kept exactly as stored when not changed, so that saving does not count as an edit of them.
        $notes = $notesBox.Text.Trim()
        if (($notes -replace "`r`n", "`n") -ceq ($oldNotes.Trim() -replace "`r`n", "`n")) { $notes = $oldNotes }
        $Profile | Add-Member -NotePropertyName notes -NotePropertyValue $notes -Force
    }

    $Profile.autoEnable.enabled = $enableOn.Checked
    $Profile.autoEnable.command = $(if ($enableCmd.Text.Trim()) { $enableCmd.Text.Trim() } else { 'enable' })
    $Profile.autoEnable.delayMs = ConvertTo-PSTermInt $enableDelay.Text 500
    $chosen = [string]$enableCred.SelectedItem
    $credential = & $loginNamed $chosen
    $Profile.autoEnable.credentialId = $(if ($credential) { [string]$credential.id } else { '' })
    $Profile.autoEnable.useUsername = $enableUser.Checked

    # The password the visible panel holds. Both panels start with the same value, so
    # whichever type is chosen supplies it.
    $panel = if ($Profile.type -eq 'Telnet') { $telnetPasswordPanel } else { $sshPasswordPanel }
    $secret = [string]$panel.Tag.Text
    # A password left as it was is not written again: another PC may have changed it meanwhile.
    $secretChanged = $isNew -or $gone -or $secret -cne [string]$existingSecret

    # A saved login takes the place of the typed user name and password.
    $loginName = [string]$sshLogin.SelectedItem
    $picked = & $loginNamed $loginName
    if (-not $FolderMode -and $Profile.type -notin @('SSH', 'Telnet')) { $picked = $null }
    $Profile.loginCredentialId = $(if ($picked) { [string]$picked.id } else { '' })
    if ($picked) {
        $secret = ''
        if ($picked.username) { $Profile.ssh.user = '' }
    }
    if ($secret) {
        if ($secretChanged -or [string]$Profile.credentialKey -ne $secretKey) {
            [void](Set-PSTermSecret -Root $State.Root -Key $secretKey -Value $secret)
            $Profile.credentialKey = $secretKey
        }
    }
    # Empty because this PC cannot read what is saved is not the same as emptied.
    elseif ($Profile.credentialKey -and ($picked -or ($secretChanged -and -not (Test-PSTermSecretUnreadable -Root $State.Root -Key ([string]$Profile.credentialKey))))) {
        Remove-PSTermSecret -Root $State.Root -Key ([string]$Profile.credentialKey)
        $Profile.credentialKey = ''
    }

    if ($FolderMode) {
        # The folder's record is looked up again: the one from when the window opened may be gone.
        $record = Add-PSTermFolder -Store $State.Store -Path $FolderPath
        if ($snapshot -and $record.defaults) {
            Set-PSTermFromTree -Target $record.defaults -Source (Merge-PSTermValue $snapshot $Profile (ConvertTo-PSTermTree $record.defaults))
            $Profile = $record.defaults
        }
        else { $record.defaults = $Profile }
        Save-PSTermProfiles -Root $State.Root -Store $State.Store
        $tips.Dispose(); $dialog.Dispose()
        Update-PSTermHighlights -State $State
        Set-PSTermStatusMessage -State $State -Message "Saved default settings for '$FolderPath'."
        return $Profile
    }

    $name = $nameBox.Text.Trim()
    $hostText = switch ($Profile.type) { 'SSH' { $Profile.ssh.host } 'Telnet' { $Profile.telnet.host } 'Serial' { if (Test-PSTermAutoPort -Name $Profile.serial.portName) { 'Serial console' } else { $Profile.serial.portName } } default { '' } }
    $Profile.folder = $folderBox.Text.Trim()

    if (-not $name -or ($isNew -and $name -eq 'New connection')) {
        if ($hostText) {
            # Only an address needs looking up; a host name already says what it is.
            $name = $hostText
            $Profile.autoName = [bool]([PSTerm.Automation.NameLookup]::LooksLikeAddress($hostText))
        }
        else { $name = 'New connection' }
    }
    elseif ($name -ne $originalName) { $Profile.autoName = $false }
    $Profile.name = $name
    if ($live) {
        Set-PSTermFromTree -Target $live -Source (Merge-PSTermValue $snapshot $Profile (ConvertTo-PSTermTree $live))
        $Profile = $live
        $name = [string]$Profile.name
    }
    if ($Profile.folder) { [void](Add-PSTermFolder -Store $State.Store -Path $Profile.folder) }
    # Names identify a connection in plugin results and backups, so one name belongs to one connection.
    $unique = Get-PSTermUniqueProfileName -Store $State.Store -Name $name -ExceptId ([string]$Profile.id)
    $renamedNote = ''
    if ($unique -ne $name) { $renamedNote = " (the name '$name' is already in use)"; $name = $unique }
    $Profile.name = $name

    $tips.Dispose()
    $dialog.Dispose()

    [void](Set-PSTermProfile -Store $State.Store -Profile $Profile)
    Save-PSTermProfiles -Root $State.Root -Store $State.Store
    Update-PSTermTree -State $State
    Update-PSTermHighlights -State $State
    Set-PSTermStatusMessage -State $State -Message "Saved '$name'$renamedNote." -Level $(if ($renamedNote) { 'Warning' } else { 'Info' })
    if ($Profile.autoName) { Register-PSTermAutoName -State $State -Profile $Profile }
    $Profile
}

function Invoke-PSTermDeleteProfile {
    param([Parameter(Mandatory)]$State, [string]$Id = '')

    if (-not $Id) {
        $info = Get-PSTermNodeInfo -Node $State.Tree.SelectedNode
        if (-not $info -or $info.Kind -ne 'p') {
            Set-PSTermStatusMessage -State $State -Message 'Select a connection to delete.' -Level Warning
            return
        }
        $Id = $info.Value
    }

    $profile = Get-PSTermProfileById -Store $State.Store -Id $Id
    if (-not $profile) { return }

    $answer = Show-PSTermMessage -Theme $State.Theme -Owner $State.Form `
        -Title 'Delete connection' -Buttons YesNo -YesText 'Delete' -NoText 'Keep' -Level Warning `
        -Message "Delete '$($profile.name)'?"
    if ($answer -ne 'Yes') { return }

    $goneId = [string]$profile.id
    $secretKey = [string]$profile.credentialKey
    Remove-PSTermProfile -Store $State.Store -Id $goneId | Out-Null
    Set-PSTermPinned -Store $State.Store -Id $goneId -Pinned $false
    Save-PSTermProfiles -Root $State.Root -Store $State.Store
    # The password goes only when the connection is really gone: one another PC changed meanwhile is kept.
    if ($secretKey -and -not (Get-PSTermProfileById -Store $State.Store -Id $goneId)) { Remove-PSTermSecret -Root $State.Root -Key $secretKey }
    Update-PSTermTree -State $State
    Set-PSTermStatusMessage -State $State -Message "Deleted '$($profile.name)'."
}

# =============================================================================
# Command palette
# =============================================================================

function Show-PSTermCommandPalette {
    <#
    .SYNOPSIS
        Ctrl+Shift+P: one search box over commands and saved connections.
    .DESCRIPTION
        Keeps common actions reachable without hunting through menus, which is the
        main navigation complaint about PuTTY's dialog-first design.
    #>
    param([Parameter(Mandatory)]$State)

    $theme = $State.Theme
    $scale = Get-PSTermScale -Control $State.Form

    # See MainWindow.ps1: @(...) is broken for List[object] in PowerShell.
    $commands = New-Object System.Collections.Generic.List[psobject]

    # -Words: other words a command is found by; they are not shown.
    function Add-Command { param([string]$Title, [string]$Hint, [scriptblock]$Action, [string]$Words = '')
        $commands.Add([pscustomobject]@{ Title = $Title; Hint = $Hint; Action = $Action; Words = $Words }) }

    $keySettings = Import-PSTermSettings -Root $State.Root
    $keyOf = { param($action, $fallback) $text = Get-PSTermKeyText -Settings $keySettings -Action $action; $(if ($text) { $text } else { $fallback }) }
    Add-Command 'New connection...'      'Save a new connection'       { Invoke-PSTermNewConnection -State $State }.GetNewClosure()
    Add-Command 'Customize toolbar...' 'Choose toolbar buttons' { Show-PSTermToolbarDialog -State $State }.GetNewClosure()
    Add-Command 'Undo connection list change' 'Take back last list change' { Invoke-PSTermUndo -State $State }.GetNewClosure()
    Add-Command 'Redo connection list change' 'Do undone change again'            { Invoke-PSTermUndo -State $State -Redo }.GetNewClosure()
    Add-Command 'Restore connections from a backup...' 'Go back to an earlier saved list' { Show-PSTermRestoreBackup -State $State }.GetNewClosure()
    Add-Command 'New folder...'          'Keep connections together in a folder' { Invoke-PSTermNewFolder -State $State -Parent '' }.GetNewClosure()
    Add-Command 'Edit connection...'     'Of this tab, or selected in list' {
        $t = Get-PSTermActiveTab -State $State
        $saved = $(if ($t -and -not $t.Temp) { Get-PSTermProfileById -Store $State.Store -Id ([string]$t.Profile.id) })
        if ($saved) { [void](Invoke-PSTermEditProfile -State $State -Profile $saved) } else { Invoke-PSTermEditSelected -State $State }
    }.GetNewClosure()
    Add-Command 'Duplicate tab'          (& $keyOf 'duplicate' 'Second session to same device') { $t = Get-PSTermActiveTab -State $State; if ($t) { [void](New-PSTermSessionTab -State $State -Profile $t.Profile -Temporary:([bool]$t.Temp)) } }.GetNewClosure()
    Add-Command 'Rename tab...'          'Only this tab''s title'    { $t = Get-PSTermActiveTab -State $State; if ($t) { Invoke-PSTermRenameTab -State $State -Tab $t } }.GetNewClosure()
    Add-Command 'Broadcast...'           'Send lines to several tabs'    { Show-PSTermBroadcastDialog -State $State }.GetNewClosure()
    Add-Command 'Snippets...'            'Send a saved block of commands' { Show-PSTermSnippetMenu -State $State -Location ([System.Windows.Forms.Cursor]::Position) }.GetNewClosure()
    Add-Command 'Scratchpad'             'Write lines and send them one by one' { Show-PSTermScratchpad -State $State }.GetNewClosure() -Words 'notepad command window send lines'
    Add-Command 'Rollout...'             'Change many devices step by step' { Show-PSTermRolloutDialog -State $State }.GetNewClosure()
    Add-Command 'Credentials'            'Saved user names and passwords' { Show-PSTermCredentialManager -State $State }.GetNewClosure()
    Add-Command 'Plugins'                'Health, inventory and topology of many devices' { Show-PSTermPluginDialog -State $State }.GetNewClosure()
    Add-Command 'Import from CSV...'     'e.g. a NetBox export'        { Invoke-PSTermImportCsv -State $State }.GetNewClosure()
    Add-Command 'Import PSTerm session file...' '.psterm'             { Invoke-PSTermImportSessions -State $State }.GetNewClosure()
    Add-Command 'Export all connections...' '.psterm'                 { Invoke-PSTermExportSessions -State $State -Scope All }.GetNewClosure()
    Add-Command 'Show or hide connection list' (& $keyOf 'sidebar' '')                        { Set-PSTermSidebar -State $State -Toggle }.GetNewClosure()
    Add-Command 'Layout: one tab'        (& $keyOf 'layoutsingle' 'One tab at a time')            { Set-PSTermPaneLayout -State $State -Layout Single }.GetNewClosure()
    Add-Command 'Layout: two side by side' (& $keyOf 'layoutcolumns' 'Split view')                { Set-PSTermPaneLayout -State $State -Layout Columns }.GetNewClosure()
    Add-Command 'Layout: two, one above the other' (& $keyOf 'layoutrows' 'Split view')           { Set-PSTermPaneLayout -State $State -Layout Rows }.GetNewClosure()
    Add-Command 'Layout: four'           (& $keyOf 'layoutgrid' 'Four tabs at once')              { Set-PSTermPaneLayout -State $State -Layout Grid }.GetNewClosure()
    Add-Command 'Next pane'              (& $keyOf 'nextpane' 'In split view')                { Select-PSTermNextPane -State $State }.GetNewClosure()
    Add-Command 'Layout: three side by side' 'Split view'                                   { Set-PSTermPaneLayout -State $State -Layout Columns3 }.GetNewClosure()
    Add-Command 'Layout: six'            'Split view, three by two'                              { Set-PSTermPaneLayout -State $State -Layout Grid6 }.GetNewClosure()
    Add-Command 'Layout: nine'           'Split view, three by three'                            { Set-PSTermPaneLayout -State $State -Layout Grid9 }.GetNewClosure()
    Add-Command 'Split pane right' (& $keyOf 'splitright' 'One more pane beside this one') { Add-PSTermSplitPane -State $State -Edge Right }.GetNewClosure()
    Add-Command 'Split pane down'   (& $keyOf 'splitdown' 'One more pane under this one')    { Add-PSTermSplitPane -State $State -Edge Bottom }.GetNewClosure()
    Add-Command 'Close pane'             (& $keyOf 'closepane' 'Session stays open as a tab') { Remove-PSTermPane -State $State }.GetNewClosure()
    Add-Command 'Snippet buttons: show or hide' 'Bar of pinned snippets under terminal' { Switch-PSTermSnippetBar -State $State }.GetNewClosure()
    foreach ($entry in @(Get-PSTermWorkspaceCommands -State $State)) { Add-Command $entry.Title $entry.Hint $entry.Action }
    Add-Command 'Settings'               'Default user, profile folder' { Show-PSTermSettings -State $State }.GetNewClosure()
    Add-Command 'Terminal settings'      'Colors, paste, highlighting' { Show-PSTermSettings -State $State -Page Terminal }.GetNewClosure()
    Add-Command 'Window colors'          'Theme and its colors'        { Show-PSTermSettings -State $State -Page Window }.GetNewClosure()
    Add-Command 'Keys'                   'Keys for commands and snippets' { Show-PSTermSettings -State $State -Page Keys }.GetNewClosure()
    foreach ($entry in @(Get-PSTermProfileList -Root $State.Root -WarningAction SilentlyContinue | Where-Object { -not $_.Current })) {
        $one = $entry
        Add-Command "Profile: $(if ($one.Folder) { $one.Name } else { 'Default' })" 'Switch to its connections and settings' { Set-PSTermNewProfileFolder -State $State -Folder ([string]$one.Folder) -Name ([string]$one.Name) -Quiet }.GetNewClosure()
    }
    Add-Command 'Master password...'     'Share passwords between PCs' { Show-PSTermMasterPassword -State $State }.GetNewClosure()
    Add-Command 'Close tab'              (& $keyOf 'closetab' '') { Close-PSTermTab -State $State }.GetNewClosure() -Words 'disconnect'
    Add-Command 'Reconnect tab'          (& $keyOf 'reconnect' '') { Restart-PSTermTab -State $State }.GetNewClosure()
    Add-Command 'Clear scrollback'       (& $keyOf 'clearscrollback' '') { $t = Get-PSTermActiveTab -State $State; if ($t) { $t.Control.ClearScrollback() } }.GetNewClosure()
    Add-Command 'Find in scrollback...'  (& $keyOf 'find' '') { Show-PSTermFind -State $State }.GetNewClosure()
    $current = Get-PSTermActiveTab -State $State
    if ($current) {
        foreach ($entry in (Get-PSTermWatchEntries -State $State -Tab $current)) { Add-Command $(if ($entry.Checked) { "Stop: $($entry.Text.ToLowerInvariant().TrimEnd('.'))" } else { $entry.Text }) 'This tab' $entry.Action }
        Add-Command 'Show or hide line times' 'All tabs' { Switch-PSTermLineTimes -State $State }.GetNewClosure()
        Add-Command 'Copy last command''s output' (& $keyOf 'copyoutput' 'This tab') { Copy-PSTermCommandOutput -State $State -Tab $current }.GetNewClosure()
        Add-Command 'Scroll to command before'    (& $keyOf 'prevcommand' 'This tab') { Move-PSTermToCommand -State $State -Tab $current }.GetNewClosure()
        Add-Command 'Scroll to command after'     (& $keyOf 'nextcommand' 'This tab') { Move-PSTermToCommand -State $State -Tab $current -Newer }.GetNewClosure()
        foreach ($entry in (Get-PSTermLogEntries -State $State -Tab $current | Where-Object { $_.Enabled })) {
            Add-Command $entry.Text 'This tab' $entry.Action
        }
    }
    Add-Command 'Copy selection'         'Ctrl+Shift+C'                { $t = Get-PSTermActiveTab -State $State; if ($t) { $t.Control.CopySelection() } }.GetNewClosure()
    Add-Command 'Paste'                  'Ctrl+Shift+V'                { $t = Get-PSTermActiveTab -State $State; if ($t) { $t.Control.PasteClipboard() } }.GetNewClosure()
    Add-Command 'Select all'             ''                            { $t = Get-PSTermActiveTab -State $State; if ($t) { $t.Control.SelectAll() } }.GetNewClosure()
    Add-Command 'Reset terminal'         'Clear screen and modes'  { $t = Get-PSTermActiveTab -State $State; if ($t) { $t.Control.ResetTerminal() } }.GetNewClosure()
    Add-Command 'Stop running snippet' 'One waiting for device' { Stop-PSTermSnippetRun -State $State }.GetNewClosure()
    Add-Command 'Send break'             'Serial only'                 { Invoke-PSTermSendBreak -State $State }.GetNewClosure()
    $serialTab = Get-PSTermActiveTab -State $State
    if (-not (Test-PSTermDeviceCopyPossible -Tab $serialTab)) {
        Add-Command 'Copy file to device with SCP...' 'Cisco IOS, over SSH' { Start-PSTermDeviceCopy -State $State }.GetNewClosure()
    }
    if ($serialTab -and (Get-PSTermSerialBackend -Tab $serialTab)) {
        Add-Command 'Change the line speed...' 'This tab' { Read-PSTermSerialSpeed -State $State -Tab $serialTab }.GetNewClosure()
        Add-Command 'Detect speed'             'Serial: for garbled text' { Start-PSTermBaudDetection -State $State -Tab $serialTab }.GetNewClosure()
        Add-Command 'Switch DTR on or off'     'This tab' { Switch-PSTermSerialLine -State $State -Tab $serialTab -Line DTR }.GetNewClosure()
        Add-Command 'Switch RTS on or off'     'This tab' { Switch-PSTermSerialLine -State $State -Tab $serialTab -Line RTS }.GetNewClosure()
    }
    Add-Command 'Send a file (XMODEM-1K)...'  'Serial or Telnet'          { Start-PSTermTransfer -State $State -Direction Send -Protocol xmodem-1k }.GetNewClosure()
    Add-Command 'Send a file (YMODEM)...'     'Serial or Telnet'          { Start-PSTermTransfer -State $State -Direction Send -Protocol ymodem }.GetNewClosure()
    Add-Command 'Receive a file (XMODEM)...'  'Serial or Telnet'          { Start-PSTermTransfer -State $State -Direction Receive -Protocol xmodem }.GetNewClosure()
    Add-Command 'Receive files (YMODEM)...'   'Serial or Telnet'          { Start-PSTermTransfer -State $State -Direction Receive -Protocol ymodem }.GetNewClosure()
    Add-Command 'Compare backups...'     'Two saved configurations'     { Show-PSTermBackupCompare -State $State }.GetNewClosure()
    Add-Command 'Check names in DNS...'  'All SSH and Telnet connections' { Invoke-PSTermDnsCheck -State $State -Profiles @($State.Store.profiles) }.GetNewClosure()
    Add-Command 'TFTP server'            'Send firmware to a device'    { [void](Show-PSTermTftpServer -State $State) }.GetNewClosure()
    Add-Command 'Import PuTTY sessions'  'From registry'           { Invoke-PSTermImportPutty -State $State }.GetNewClosure()
    Add-Command 'Import PuTTY .reg file...' 'Exported on another PC'    { Invoke-PSTermImportPutty -State $State -File }.GetNewClosure()
    Add-Command 'Import ssh_config hosts' 'From ~/.ssh/config'         { Invoke-PSTermImportSshConfig -State $State }.GetNewClosure()
    Add-Command 'Import SecureCRT sessions...' 'Keeps folders'           { Invoke-PSTermImportSecureCrt -State $State }.GetNewClosure()
    Add-Command 'Import MobaXterm sessions...' 'From an export file'          { Invoke-PSTermImportMobaXterm -State $State }.GetNewClosure()
    Add-Command 'Import mRemoteNG connections...' 'From confCons.xml'     { Invoke-PSTermImportMRemoteNG -State $State }.GetNewClosure()
    Add-Command 'Import from NetBox...'  'Devices through API'     { Invoke-PSTermImportNetBox -State $State }.GetNewClosure()
    Add-Command 'Import from LANCOM LMC...' 'Projects through API'    { Invoke-PSTermImportLmc -State $State }.GetNewClosure()
    Add-Command 'Scan network for SSH...' 'Find devices in an address range' { Show-PSTermNetworkScan -State $State }.GetNewClosure()
    Add-Command 'Switch between dark and light' 'Theme'               { Invoke-PSTermToggleTheme -State $State }.GetNewClosure()
    Add-Command 'Create shortcuts...'    'Desktop and Start menu'      { Show-PSTermShortcutDialog -State $State }.GetNewClosure()
    Add-Command 'Check for updates'      'Newer release of PSTerm'     { Invoke-PSTermUpdate -State $State }.GetNewClosure()
    Add-Command 'Open PSTerm folder' 'Profiles, logs and settings' { Start-Process explorer.exe $State.Root }.GetNewClosure()
    Add-Command 'Open startup log'   'What the last 10 starts did, and how long' { Show-PSTermStartLog -State $State }.GetNewClosure()
    Add-Command 'About PSTerm'           'Version and license'         { Show-PSTermAbout -State $State }.GetNewClosure()
    Add-Command 'Exit PSTerm'            'Close window'            { $State.Form.Close() }.GetNewClosure() -Words 'quit'

    foreach ($profile in @($State.Store.profiles)) {
        $target = Get-PSTermProfileTarget -Profile $profile
        $id = [string]$profile.id
        # A closure, not a script block built from text: an id from a hand-edited file could hold code.
        $notes = $(if ($profile.PSObject.Properties['notes']) { [string]$profile.notes } else { '' })
        Add-Command "Connect: $($profile.name)" $target { Connect-PSTermProfileById -State $State -Id $id }.GetNewClosure() -Words $notes
    }

    $palette = New-Object PSTerm.Render.ThemedForm
    $palette.FormBorderStyle = 'None'
    $palette.StartPosition = 'Manual'
    $palette.ShowInTaskbar = $false
    $palette.Font = New-PSTermFont -Relative 1.05
    $palette.BackColor = $theme.Border
    $palette.Padding = New-Object System.Windows.Forms.Padding(1)
    $palette.Size = New-Object System.Drawing.Size([int](560 * $scale), [int](380 * $scale))
    $palette.Location = New-Object System.Drawing.Point(
        ($State.Form.Left + [int](($State.Form.Width - 560 * $scale) / 2)),
        ($State.Form.Top + [int](90 * $scale)))

    $inner = New-Object System.Windows.Forms.Panel
    $inner.Dock = 'Fill'
    $inner.BackColor = $theme.Surface

    # Framed like the other boxes, with a hint that says what can be typed.
    $queryFrame = New-Object PSTerm.Render.FieldFrame
    $queryFrame.Dock = 'Fill'
    $queryFrame.Font = New-PSTermFont -Relative 1.25
    $query = $queryFrame.Input
    Set-PSTermPlaceholder -TextBox $query -Theme $theme -Text 'Type a command or connection (Tab completes)'
    $query.AccessibleName = 'Type a command or connection'
    $queryFrame.ApplyTheme((New-PSTermControlTheme -Theme $theme))
    $queryHost = New-Object PSTerm.Render.ThemedPanel
    $queryHost.Dock = 'Top'
    $queryHost.Height = [int](46 * $scale)
    $queryHost.Padding = New-Object System.Windows.Forms.Padding([int](6 * $scale))
    $queryHost.BackColor = $theme.Surface
    $queryHost.Controls.Add($queryFrame)

    # The list lives in a clipping panel a scroll bar's width narrower than the
    # ListBox itself, so the system scroll bar - which cannot be themed and would
    # be a white stripe down the edge - is pushed out of view. A ThinScrollBar
    # drives TopIndex in its place.
    $systemScrollWidth = [System.Windows.Forms.SystemInformation]::VerticalScrollBarWidth

    $listHost = New-Object PSTerm.Render.ThemedPanel
    $listHost.Dock = 'Fill'
    $listHost.BackColor = $theme.Surface

    $listScroll = New-Object PSTerm.Render.ThinScrollBar
    $listScroll.Dock = 'Right'
    $listScroll.Width = [int](12 * $scale)
    $listScroll.ApplyTheme((New-PSTermControlTheme -Theme $theme))
    $listScroll.Visible = $false

    $list = New-Object System.Windows.Forms.ListBox
    $list.BorderStyle = 'None'
    $list.BackColor = $theme.Surface
    $list.ForeColor = $theme.Text
    $list.DrawMode = 'OwnerDrawFixed'
    $list.IntegralHeight = $false
    $list.ItemHeight = [int]($palette.Font.Height * 1.9)

    $separator = New-Object System.Windows.Forms.Panel
    $separator.Dock = 'Top'
    $separator.Height = 1
    $separator.BackColor = $theme.Border

    $listHost.Controls.Add($list)
    $listHost.Controls.Add($listScroll)
    $inner.Controls.Add($listHost)
    $inner.Controls.Add($separator)
    $inner.Controls.Add($queryHost)
    $palette.Controls.Add($inner)

    $layoutList = {
        $barWidth = if ($listScroll.Visible) { $listScroll.Width } else { 0 }
        $list.SetBounds(0, 0, ($listHost.ClientSize.Width - $barWidth + $systemScrollWidth), $listHost.ClientSize.Height)
    }.GetNewClosure()

    $syncScroll = {
        $visibleRows = [Math]::Max(1, [int]($list.ClientSize.Height / $list.ItemHeight))
        $needed = $list.Items.Count -gt $visibleRows
        if ($listScroll.Visible -ne $needed) {
            $listScroll.Visible = $needed
            & $layoutList
        }
        if ($needed) {
            $listScroll.Maximum = $list.Items.Count - 1
            $listScroll.LargeChange = $visibleRows
            $listScroll.Value = $list.TopIndex
        }
    }.GetNewClosure()

    $listHost.Add_Resize({ & $layoutList; & $syncScroll }.GetNewClosure())
    $listScroll.Add_ValueChanged({ if ($list.TopIndex -ne $listScroll.Value) { $list.TopIndex = $listScroll.Value } }.GetNewClosure())
    # The ListBox scrolls itself on the wheel and on arrow keys, so the bar is
    # refreshed from TopIndex rather than trying to intercept every path.
    $list.Add_MouseWheel({ & $syncScroll }.GetNewClosure())
    $list.Add_SelectedIndexChanged({ & $syncScroll }.GetNewClosure())

    $filtered = New-Object System.Collections.Generic.List[psobject]

    $refresh = {
        $text = $query.Text.Trim()
        $filtered.Clear()
        # Every word must be there, in any order: "core sw" finds hq-core-sw01.
        $words = @($text -split '\s+' | Where-Object { $_ })
        # A title that begins with the text comes first, then titles that hold every word, then the rest.
        $ranked = @((New-Object System.Collections.Generic.List[psobject]), (New-Object System.Collections.Generic.List[psobject]), (New-Object System.Collections.Generic.List[psobject]))
        foreach ($command in $commands) {
            $all = "$($command.Title) $($command.Hint) $($command.Words)"
            $found = $true
            $inTitle = $true
            foreach ($word in $words) {
                if (-not (Test-PSTermTextContains $all $word)) { $found = $false; break }
                if (-not (Test-PSTermTextContains $command.Title $word)) { $inTitle = $false }
            }
            if (-not $found) { continue }
            $rank = $(if ($text -and $command.Title.StartsWith($text, [System.StringComparison]::OrdinalIgnoreCase)) { 0 } elseif ($inTitle) { 1 } else { 2 })
            $ranked[$rank].Add($command)
        }
        foreach ($group in $ranked) { $filtered.AddRange($group) }
        # Nothing as typed: forgive a misspelling.
        if ($filtered.Count -eq 0 -and $text) {
            foreach ($command in $commands) {
                if ([PSTerm.Render.FuzzyMatch]::Words("$($command.Title) $($command.Words)", $text)) { $filtered.Add($command) }
            }
        }
        $list.BeginUpdate()
        $list.Items.Clear()
        foreach ($command in $filtered) { [void]$list.Items.Add($command.Title) }
        # An empty list would look like a list that has not been filled yet.
        if ($filtered.Count -eq 0) { [void]$list.Items.Add('No matches') }
        $list.EndUpdate()
        if ($filtered.Count -gt 0) { $list.SelectedIndex = 0 }
        & $layoutList
        & $syncScroll
    }.GetNewClosure()

    $list.Add_DrawItem({
        param($sender, $e)
        if ($e.Index -eq 0 -and $filtered.Count -eq 0) {
            $brush = New-Object System.Drawing.SolidBrush($theme.Surface)
            try { $e.Graphics.FillRectangle($brush, $e.Bounds) } finally { $brush.Dispose() }
            $room = New-Object System.Drawing.Rectangle(($e.Bounds.Left + 12), $e.Bounds.Top, ($e.Bounds.Width - 12), $e.Bounds.Height)
            [System.Windows.Forms.TextRenderer]::DrawText($e.Graphics, 'No matches', $sender.Font, $room, $theme.TextMuted, 'Left, VerticalCenter, NoPrefix')
            return
        }
        if ($e.Index -lt 0 -or $e.Index -ge $filtered.Count) { return }
        $command = $filtered[$e.Index]
        $selected = ($e.State -band [System.Windows.Forms.DrawItemState]::Selected) -ne 0

        $back = if ($selected) { $theme.Selection } else { $theme.Surface }
        $brush = New-Object System.Drawing.SolidBrush($back)
        try { $e.Graphics.FillRectangle($brush, $e.Bounds) } finally { $brush.Dispose() }

        # The list is deliberately wider than its viewport so the untheme-able
        # system scroll bar is clipped away, so right-aligned text has to be
        # placed against the visible edge rather than against Bounds.Right.
        $visibleRight = $e.Bounds.Right - $systemScrollWidth

        # TextRenderer (GDI) rather than DrawString (GDI+), matching the rest of
        # the application: GDI+ measures a little short here, which clipped the
        # shortcut hints and swallowed spaces inside them.
        $hintWidth = 0
        $hintFont = $null
        if ($command.Hint) {
            $hintFont = New-PSTermFont -Relative 0.9
            $hintWidth = [System.Windows.Forms.TextRenderer]::MeasureText(
                $e.Graphics, $command.Hint, $hintFont,
                (New-Object System.Drawing.Size([int]::MaxValue, [int]::MaxValue)),
                'NoPrefix').Width
        }

        try {
            $titleLeft = $e.Bounds.Left + 12
            $titleWidth = [Math]::Max(20, $visibleRight - $titleLeft - $hintWidth - 20)
            $titleRect = New-Object System.Drawing.Rectangle(
                $titleLeft, $e.Bounds.Top, $titleWidth, $e.Bounds.Height)
            [System.Windows.Forms.TextRenderer]::DrawText(
                $e.Graphics, $command.Title, $sender.Font, $titleRect, $(if ($selected) { $theme.SelectionText } else { $theme.Text }),
                'Left, VerticalCenter, NoPrefix, EndEllipsis')

            if ($hintFont) {
                $hintRect = New-Object System.Drawing.Rectangle(
                    ($visibleRight - $hintWidth - 12), $e.Bounds.Top, $hintWidth, $e.Bounds.Height)
                [System.Windows.Forms.TextRenderer]::DrawText(
                    $e.Graphics, $command.Hint, $hintFont, $hintRect, $(if ($selected -and $theme.HighContrast) { $theme.SelectionText } else { $theme.TextMuted }),
                    'Left, VerticalCenter, NoPrefix')
            }
        }
        finally {
            if ($hintFont) { $hintFont.Dispose() }
        }
    }.GetNewClosure())

    $invoke = {
        $index = $list.SelectedIndex
        if ($index -lt 0 -or $index -ge $filtered.Count) { return }
        $action = $filtered[$index].Action
        $palette.Close()
        & $action
    }.GetNewClosure()

    $query.Add_TextChanged($refresh)

    $query.Add_PreviewKeyDown({
        param($sender, $e)
        if ($e.KeyCode -eq [System.Windows.Forms.Keys]::Tab -and -not $e.Control -and -not $e.Shift) { $e.IsInputKey = $true }
    })

    $query.Add_KeyDown({
        param($sender, $e)
        switch ($e.KeyCode) {
            ([System.Windows.Forms.Keys]::Tab) {
                $e.SuppressKeyPress = $true
                if ($list.SelectedIndex -ge 0 -and $list.SelectedIndex -lt $filtered.Count) {
                    $query.Text = $filtered[$list.SelectedIndex].Title.TrimEnd('.')
                    $query.SelectionStart = $query.Text.Length
                }
            }
            ([System.Windows.Forms.Keys]::Escape) { $e.SuppressKeyPress = $true; $palette.Close() }
            ([System.Windows.Forms.Keys]::Enter)  { $e.SuppressKeyPress = $true; & $invoke }
            ([System.Windows.Forms.Keys]::Down) {
                $e.SuppressKeyPress = $true
                if ($list.SelectedIndex -lt $list.Items.Count - 1) { $list.SelectedIndex++ }
            }
            ([System.Windows.Forms.Keys]::Up) {
                $e.SuppressKeyPress = $true
                if ($list.SelectedIndex -gt 0) { $list.SelectedIndex-- }
            }
        }
    }.GetNewClosure())

    $list.Add_DoubleClick($invoke)
    $palette.Add_Deactivate({ $palette.Close() }.GetNewClosure())

    & $refresh
    $palette.Show($State.Form)
    $query.Focus() | Out-Null
}

# =============================================================================
# Scrollback search
# =============================================================================

# =============================================================================
# Find in the scrollback: a bar over the top right corner of the terminal
# =============================================================================

function New-PSTermFindBar {
    <#
        The bar itself. It is made once, on first use, and hidden rather than thrown away. It lies over
        the terminal: taking room from it would resize the session, and a device is told of that.
    #>
    param([Parameter(Mandatory)]$State)

    $theme = $State.Theme
    $scale = $State.Scale
    $row = $State.RowHeight
    $pad = [int](6 * $scale)
    $tips = New-Object PSTerm.Render.ThemedToolTip

    $panel = New-Object PSTerm.Render.ThemedPanel
    $panel.Visible = $false
    $panel.Padding = New-Object System.Windows.Forms.Padding(1)

    # Wraps onto a second row in a narrow window instead of running off it.
    $flow = New-Object System.Windows.Forms.FlowLayoutPanel
    $flow.AutoSize = $true
    $flow.AutoSizeMode = 'GrowAndShrink'
    $flow.Location = New-Object System.Drawing.Point(1, 1)
    $flow.Padding = New-Object System.Windows.Forms.Padding($pad, $pad, 0, 0)

    $frame = New-Object PSTerm.Render.FieldFrame
    $frame.Font = New-PSTermFont
    $frame.Width = [int](220 * $scale); $frame.Height = $row
    $frame.Margin = New-Object System.Windows.Forms.Padding(0, 0, $pad, $pad)
    $box = $frame.Input
    $box.AccessibleName = 'Find in scrollback'
    Set-PSTermPlaceholder -TextBox $box -Theme $theme -Text 'Find in scrollback'
    $tips.SetTip($box, 'The text to look for. Enter: the match before, back from the newest output. Shift+Enter: the one after. Esc closes.')
    $flow.Controls.Add($frame)

    $button = {
        param($text, $tip, $width)
        $b = New-Object System.Windows.Forms.Button
        $b.Text = $text
        $b.Width = [int]($width * $scale); $b.Height = $row
        $b.Margin = New-Object System.Windows.Forms.Padding(0, 0, $pad, $pad)
        $tips.SetTip($b, $tip)
        $flow.Controls.Add($b)
        $b
    }
    $older = & $button 'Older' 'The match before this one, toward older output (Enter).' 66
    $newer = & $button 'Newer' 'The match after this one, toward newer output (Shift+Enter).' 66

    $check = {
        param($text, $tip)
        $c = New-PSTermCheckField -Text $text -Checked $false
        $c.Margin = New-Object System.Windows.Forms.Padding($pad, [Math]::Max(0, [int](($row - $c.PreferredSize.Height) / 2)), $pad, 0)
        $tips.SetTip($c, $tip)
        $flow.Controls.Add($c)
        $c
    }
    $case = & $check 'Match case' 'Only matches with the same capital and small letters.'
    $regex = & $check 'Regex' 'The text is a regular expression, for example: Gi\d+/\d+ .*notconnect'

    # A width of its own, so the bar does not move about as the count changes.
    $result = New-Object System.Windows.Forms.Label
    $result.AutoSize = $false; $result.AutoEllipsis = $true
    $result.Width = [int](76 * $scale); $result.Height = $row
    $result.TextAlign = 'MiddleLeft'
    $result.Tag = 'muted'
    $result.ForeColor = $theme.TextMuted
    $result.Margin = New-Object System.Windows.Forms.Padding(0, 0, $pad, $pad)
    $flow.Controls.Add($result)
    $result.Add_TextChanged({ $tips.SetTip($result, $result.Text) }.GetNewClosure())
    $close = & $button 'Close' 'Close the find bar (Esc).' 66

    $panel.Controls.Add($flow)

    $bar = [pscustomobject]@{
        Panel = $panel; Input = $box; Older = $older; Newer = $newer; Close = $close
        Case = $case; Regex = $regex; Result = $result; Tips = $tips
        Tab = $null; Timer = (New-Object System.Windows.Forms.Timer)
    }
    # Typing searches by itself, once the typing pauses.
    $bar.Timer.Interval = 200
    $bar.Timer.Add_Tick({ $bar.Timer.Stop(); Invoke-PSTermFindStep -State $State -Restart }.GetNewClosure())
    $again = { $bar.Timer.Stop(); $bar.Timer.Start() }.GetNewClosure()
    $box.Add_TextChanged($again)
    $case.Add_CheckedChanged({ Invoke-PSTermFindStep -State $State -Restart }.GetNewClosure())
    $regex.Add_CheckedChanged({ Invoke-PSTermFindStep -State $State -Restart }.GetNewClosure())
    $older.Add_Click({ Invoke-PSTermFindStep -State $State }.GetNewClosure())
    $newer.Add_Click({ Invoke-PSTermFindStep -State $State -Newer }.GetNewClosure())
    $close.Add_Click({ Close-PSTermFind -State $State }.GetNewClosure())
    $keys = {
        param($sender, $e)
        if ($e.KeyCode -eq 'Escape') { Close-PSTermFind -State $State }
        elseif ($e.KeyCode -eq 'F3' -or ($e.KeyCode -eq 'Return' -and [object]::ReferenceEquals($sender, $box))) {
            # Enter straight after typing must not wait for the pause.
            if ($bar.Timer.Enabled) { $bar.Timer.Stop(); Invoke-PSTermFindStep -State $State -Restart -Newer:$e.Shift }
            else { Invoke-PSTermFindStep -State $State -Newer:$e.Shift }
        }
        else { return }
        $e.Handled = $true
        $e.SuppressKeyPress = $true
    }.GetNewClosure()
    foreach ($c in @($box, $older, $newer, $close, $case, $regex)) { $c.Add_KeyDown($keys) }

    $State.TabHost.Controls.Add($panel)
    Set-PSTermFormTheme -Control $panel -Theme $theme
    $panel.Add_Paint({
        param($sender, $e)
        $pen = New-Object System.Drawing.Pen($State.Theme.Border)
        $e.Graphics.DrawRectangle($pen, 0, 0, $sender.Width - 1, $sender.Height - 1)
        $pen.Dispose()
    }.GetNewClosure())
    $State.PaneHost.Add_Resize({ Set-PSTermFindBarPlace -State $State }.GetNewClosure())
    $bar | Add-Member -NotePropertyName Flow -NotePropertyValue $flow
    $bar
}

function Set-PSTermFindBarPlace {
    <# The top right corner of the terminals, clear of the scroll bar. #>
    param([Parameter(Mandatory)]$State)

    $bar = $State.FindBar
    if (-not $bar) { return }
    $area = $State.PaneHost.Bounds
    $gap = [int](8 * $State.Scale)
    $clear = [int](24 * $State.Scale)
    $bar.Flow.MaximumSize = New-Object System.Drawing.Size([Math]::Max(1, $area.Width - $gap - $clear), 0)
    $size = $bar.Flow.PreferredSize
    $bar.Panel.Size = New-Object System.Drawing.Size(($size.Width + 2), ($size.Height + 2))
    $bar.Panel.Location = New-Object System.Drawing.Point([Math]::Max($area.Left, $area.Right - $bar.Panel.Width - $clear), ($area.Top + $gap))
}

function Show-PSTermFind {
    <# Open the find bar, or put the cursor back into it. #>
    param([Parameter(Mandatory)]$State)

    $tab = Get-PSTermActiveTab -State $State
    if (-not $tab) { return }
    if (-not $State.FindBar) { $State.FindBar = New-PSTermFindBar -State $State }
    $bar = $State.FindBar

    # What is selected in the terminal is what one usually wants to find.
    $selected = $tab.Control.GetSelectedText()
    if ($selected -and $selected.Length -lt 200 -and $selected -notmatch '[\r\n]') { $bar.Input.Text = $selected; $tab.Control.ClearSelection() }

    Set-PSTermFindBarPlace -State $State
    $bar.Panel.Visible = $true
    $bar.Panel.BringToFront()
    $bar.Tab = $tab
    $bar.Input.Focus() | Out-Null
    $bar.Input.SelectAll()
    if ($bar.Input.Text) { $bar.Timer.Stop(); Invoke-PSTermFindStep -State $State -Restart }
}

function Invoke-PSTermFindStep {
    <# Go to the next match: older unless -Newer. -Restart begins at the end, for a new search. #>
    param([Parameter(Mandatory)]$State, [switch]$Newer, [switch]$Restart)

    $bar = $State.FindBar
    if (-not $bar) { return }
    $tab = Get-PSTermActiveTab -State $State
    if (-not $tab) { $bar.Result.Text = 'There is no open tab to search.'; return }
    if (-not [object]::ReferenceEquals($tab, $bar.Tab)) { $bar.Tab = $tab; $Restart = $true }
    $needle = $bar.Input.Text
    if (-not $needle) { $tab.Control.ClearSearch(); $bar.Result.Text = ''; return }
    $found = $tab.Control.SearchStep($needle, $bar.Case.Checked, $bar.Regex.Checked, (-not $Newer), [bool]$Restart)
    $bar.Result.Text = $(if ($found) { "$($tab.Control.SearchPosition) of $($tab.Control.SearchCount)" }
        elseif ($tab.Control.SearchError) { $tab.Control.SearchError }
        else { 'No match' })
}

function Update-PSTermFindBar {
    <# The bar follows the tab that is shown. #>
    param([Parameter(Mandatory)]$State)

    $bar = $State.FindBar
    if (-not $bar -or -not $bar.Panel.Visible) { return }
    $tab = Get-PSTermActiveTab -State $State
    if ([object]::ReferenceEquals($tab, $bar.Tab)) { return }
    if ($bar.Tab -and $State.Tabs.Contains($bar.Tab)) { $bar.Tab.Control.ClearSearch() }
    $bar.Tab = $tab
    if (-not $tab) { $bar.Panel.Visible = $false; return }
    $bar.Result.Text = ''
    Invoke-PSTermFindStep -State $State -Restart
}

function Close-PSTermFind {
    param([Parameter(Mandatory)]$State)

    $bar = $State.FindBar
    if (-not $bar) { return }
    $bar.Timer.Stop()
    $bar.Panel.Visible = $false
    foreach ($tab in @($State.Tabs)) { $tab.Control.ClearSearch() }
    $active = Get-PSTermActiveTab -State $State
    if ($active) { $active.Control.Focus() | Out-Null }
}

# =============================================================================
# Menu and commands
# =============================================================================

function Show-PSTermMenu {
    param([Parameter(Mandatory)]$State, $Anchor, $At)

    $menu = New-PSTermMenu -Theme $State.Theme

    function Add-MenuItem { param([string]$Text, [scriptblock]$Action)
        $item = $menu.Items.Add($Text)
        $item.Add_Click($Action)
        $item
    }

    $paletteKeys = Get-PSTermKeyText -Settings (Import-PSTermSettings -Root $State.Root) -Action palette
    $item = Add-MenuItem 'Command palette' { Show-PSTermCommandPalette -State $State }.GetNewClosure()
    if ($paletteKeys) { $item.ShortcutKeyDisplayString = $paletteKeys }
    [void]$menu.Items.Add('-')
    [void](Add-MenuItem 'New connection...' { Invoke-PSTermNewConnection -State $State }.GetNewClosure())
    [void](Add-MenuItem 'New folder...' { Invoke-PSTermNewFolder -State $State -Parent '' }.GetNewClosure())
    [void](Add-MenuItem 'Credentials' { Show-PSTermCredentialManager -State $State }.GetNewClosure())
    [void](Add-MenuItem 'Plugins' { Show-PSTermPluginDialog -State $State }.GetNewClosure())
    $item = Add-MenuItem 'Undo change to the connection list' { Invoke-PSTermUndo -State $State }.GetNewClosure()
    $item.Enabled = ((Get-PSTermHistoryCount -Root $State.Root) -gt 0)
    $item = Add-MenuItem 'Redo' { Invoke-PSTermUndo -State $State -Redo }.GetNewClosure()
    $item.Enabled = ((Get-PSTermHistoryCount -Root $State.Root -Redo) -gt 0)
    [void](Add-MenuItem 'Restore connections from a backup...' { Show-PSTermRestoreBackup -State $State }.GetNewClosure())
    [void](Add-MenuItem 'Compare backups...' { Show-PSTermBackupCompare -State $State }.GetNewClosure())
    [void](Add-MenuItem 'TFTP server' { [void](Show-PSTermTftpServer -State $State) }.GetNewClosure())
    Add-PSTermWorkspaceSubmenu -State $State -Menu $menu
    [void]$menu.Items.Add('-')
    $import = $menu.Items.Add('Import')
    Set-PSTermSubMenu -Menu $menu -Item $import -Theme $State.Theme
    foreach ($entry in @(Get-PSTermImportEntries)) {
        $item = $import.DropDownItems.Add($entry[0])
        $item.ToolTipText = $entry[2]
        $item.Add_Click($entry[1].GetNewClosure())
    }
    [void](Add-MenuItem 'Export all connections...' { Invoke-PSTermExportSessions -State $State -Scope All }.GetNewClosure())
    [void]$menu.Items.Add('-')
    [void](Add-MenuItem 'Settings' { Show-PSTermSettings -State $State }.GetNewClosure())
    Add-PSTermProfileMenu -Menu $menu -State $State
    [void](Add-MenuItem 'Switch between dark and light' { Invoke-PSTermToggleTheme -State $State }.GetNewClosure())
    Add-PSTermSnippetBarMenuItem -State $State -Menu $menu
    [void](Add-MenuItem 'Customize toolbar...' { Show-PSTermToolbarDialog -State $State }.GetNewClosure())
    [void](Add-MenuItem 'Open PSTerm folder' { Start-Process explorer.exe $State.Root }.GetNewClosure())
    [void](Add-MenuItem 'Open startup log' { Show-PSTermStartLog -State $State }.GetNewClosure())
    [void](Add-MenuItem 'Check for updates' { Invoke-PSTermUpdate -State $State }.GetNewClosure())
    [void]$menu.Items.Add('-')
    [void](Add-MenuItem 'About PSTerm' { Show-PSTermAbout -State $State }.GetNewClosure())

    if ($At) { $menu.Show($Anchor, $At) } else { $menu.Show($Anchor, 0, $Anchor.Height) }
}

function Show-PSTermNewSessionMenu {
    <#
    .SYNOPSIS
        The menu behind the plus button on the tab strip.
    .DESCRIPTION
        Offers the saved connections directly, rather than only a way to reach
        the editor: opening a session someone has already set up is by far the
        most common reason to want a new tab.
    #>
    param([Parameter(Mandatory)]$State, $Anchor)

    $menu = New-PSTermMenu -Theme $State.Theme

    $item = $menu.Items.Add('New connection...')
    $item.Add_Click({ Invoke-PSTermEditProfile -State $State -Profile $null }.GetNewClosure())

    $barKeys = Get-PSTermKeyText -Settings (Import-PSTermSettings -Root $State.Root) -Action quickconnect
    $item = $menu.Items.Add('Type a destination')
    if ($barKeys) { $item.ShortcutKeyDisplayString = $barKeys }
    $item.Add_Click({ Enter-PSTermQuickBox -State $State }.GetNewClosure())

    $profiles = @($State.Store.profiles | Sort-Object { [string]$_.folder }, { [string]$_.name })
    if ($profiles.Count -gt 0) {
        [void]$menu.Items.Add('-')
        foreach ($profile in $profiles) {
            $label = if ($profile.folder) { "$($profile.folder) / $($profile.name)" } else { [string]$profile.name }
            $id = [string]$profile.id
            $entry = $menu.Items.Add($label)
            $entry.ToolTipText = Get-PSTermProfileTarget -Profile $profile
            $entry.Add_Click({ Connect-PSTermProfileById -State $State -Id $id }.GetNewClosure())
        }
    }

    if ($Anchor) { $menu.Show($Anchor, [int]($Anchor.Width - 30), $Anchor.Height) }
    else { $menu.Show([System.Windows.Forms.Cursor]::Position) }
}

function Invoke-PSTermToggleTheme {
    param([Parameter(Mandatory)]$State)

    $settings = Import-PSTermSettings -Root $State.Root
    $settings.theme = if ($settings.theme -eq 'Dark') { 'Light' } else { 'Dark' }
    Save-PSTermSettings -Root $State.Root -Settings $settings

    $State.Theme = New-PSTermChromeTheme -Mode $settings.theme -Settings $settings
    Apply-PSTermTheme -State $State

    # Existing terminals keep their own per-profile colours; only new tabs and the
    # chrome follow the application theme, so a session's colours never change
    # underneath the operator mid-task.
    Set-PSTermStatusMessage -State $State -Message "Theme: $($settings.theme). Open tabs keep their own colors."
}

function Invoke-PSTermSendBreak {
    param([Parameter(Mandatory)]$State)

    $tab = Get-PSTermActiveTab -State $State
    if (-not $tab -or -not $tab.Session) { return }

    $backend = $tab.Session.Backend
    if ($backend -is [PSTerm.Backends.SerialBackend]) {
        # Asynchronous: the break is held for 300 ms and the USB driver call can
        # stall, which used to freeze the window.
        $backend.SendBreakAsync(300)
        Set-PSTermStatusMessage -State $State -Message 'Break sent.'
    }
    else {
        Set-PSTermStatusMessage -State $State -Message 'Break applies to serial sessions only.' -Level Warning
    }
}

function Invoke-PSTermImportPutty {
    <# PuTTY's sessions on this PC, or (-File) from a .reg file exported with regedit on another. #>
    param([Parameter(Mandatory)]$State, [switch]$File, [string]$Path = '')

    if ($File -and -not $Path) {
        $picker = New-Object System.Windows.Forms.OpenFileDialog
        $picker.Title = 'Import PuTTY sessions from a .reg file'
        $picker.Filter = 'Registry files (*.reg)|*.reg|All files (*.*)|*.*'
        if ($picker.ShowDialog($State.Form) -ne [System.Windows.Forms.DialogResult]::OK) { return }
        $Path = $picker.FileName
    }
    try { $result = Import-PuttySessions -Path $Path }
    catch { [void](Show-PSTermMessage -Theme $State.Theme -Owner $State.Form -Title 'Import from PuTTY' -Level Danger -Message $_.Exception.Message); return }
    if (@($result.Profiles).Count -eq 0 -and -not $Path) {
        Set-PSTermStatusMessage -State $State -Message 'No saved PuTTY sessions were found on this PC.' -Level Warning
        return
    }
    Complete-PSTermInventoryImport -State $State -Source 'PuTTY' -Result $result -AskFolder 'PuTTY' -Note $(if ($Path) { 'Only the file was read; nothing was written to the registry. Passwords are not part of PuTTY sessions.' } else { '' })
}

function Invoke-PSTermImportSshConfig {
    param([Parameter(Mandatory)]$State)

    $imported = @(Import-SshConfigHosts)
    if ($imported.Count -eq 0) {
        Set-PSTermStatusMessage -State $State -Message 'No hosts were found in ~/.ssh/config.' -Level Warning
        return
    }
    Complete-PSTermInventoryImport -State $State -Source 'ssh_config' -Result ([pscustomobject]@{ Profiles = $imported; Left = @() }) -AskFolder 'ssh_config'
}

function Merge-PSTermImported {
    <#
    .SYNOPSIS
        Add imported profiles, skipping ones already present in the same folder.
    #>
    param($State, $Profiles)

    Update-PSTermFromDisk -State $State -Now
    $added = Merge-PSTermImportedSessions -Store $State.Store -Profiles $Profiles

    if ($added -gt 0) {
        Save-PSTermProfiles -Root $State.Root -Store $State.Store
        Update-PSTermTree -State $State
    }
    $added
}

function Show-PSTermStartLog {
    <# Open the note of the last starts (%LOCALAPPDATA%\PSTerm\startup.log) in Notepad. #>
    param([Parameter(Mandatory)]$State, [string]$Path = '')

    if (-not $Path) { $Path = $env:PSTERM_START_LOG }
    if (-not $Path) { $Path = Join-Path $env:LOCALAPPDATA 'PSTerm\startup.log' }
    if (-not (Test-Path -LiteralPath $Path)) {
        Set-PSTermStatusMessage -State $State -Message "There is no startup log yet: $Path" -Level Warning
        return
    }
    Start-Process -FilePath notepad.exe -ArgumentList ('"{0}"' -f $Path)
    Set-PSTermStatusMessage -State $State -Message "Startup log: $Path"
}

function Show-PSTermAbout {
    param([Parameter(Mandatory)]$State)

    $ptyState = if ([PSTerm.Backends.ConPtyBackend]::IsSupported) { 'available' } else { 'NOT available (Windows 10 1809 or later required)' }
    $ssh = [PSTerm.Backends.ConPtyCommands]::FindSsh()
    $sshState = if ($ssh) { $ssh } else { 'not installed (Windows Settings > System > Optional features > OpenSSH Client)' }
    $sshVersion = $(if ($ssh) { Get-PSTermSshVersion -SshPath $ssh } else { '' })
    if ($sshVersion) { $sshState = "$sshState`r`n                 $sshVersion" }
    $keySettings = Import-PSTermSettings -Root $State.Root
    $keyLines = (@(foreach ($action in Get-PSTermKeyActions) {
                $keys = Get-PSTermKeyText -Settings $keySettings -Action $action.Name
                if ($keys) { '  ' + $keys.PadRight(16) + $action.Label }
            }) -join "`r`n")

    $message = @"
PSTerm $($State.LoadedVersion) - a native PowerShell terminal

PowerShell : $($PSVersionTable.PSVersion) ($($PSVersionTable.PSEdition))
Pseudo-console : $ptyState
OpenSSH client : $sshState
Install folder : $($State.Root)

Keyboard (Settings > Keys)
$keyLines
  Ctrl+Shift+1..9 Go to tab (in a terminal, 6 is the Cisco stop key)
  Ctrl+Shift+C/V  Copy and paste
  Shift+PgUp/PgDn Scroll back
  Alt+Up/Down     Move a connection in the connection list
"@

    [void](Show-PSTermMessage -Theme $State.Theme -Owner $State.Form `
        -Title 'About PSTerm' -Message $message -Monospace)
}
