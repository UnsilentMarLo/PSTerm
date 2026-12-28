<#
.SYNOPSIS
    Smaller dialogs: prompts, the host-key popup, saved credentials, and the
    import and export of sessions.

.DESCRIPTION
    Every dialog is a ThemedForm built by New-PSTermDialogShell, so they share the
    title-bar colours, the icon, the buttons and the tooltips, and none of them
    repeats that setup.
#>

Set-StrictMode -Version Latest

# =============================================================================
# Shared pieces
# =============================================================================

function New-PSTermDialogShell {
    <#
    .SYNOPSIS
        An empty themed dialog with an OK and Cancel row, ready for content.
    #>
    param(
        [Parameter(Mandatory)]$State,
        [Parameter(Mandatory)][string]$Title,
        [int]$Width = 460,
        [int]$Height = 220,
        [string]$OkText = 'OK',
        [string]$CancelText = 'Cancel',
        [switch]$NoCancel
    )

    $scale = Get-PSTermScale -Control $State.Form
    $font = New-PSTermFont
    $rowHeight = [int]($font.Height * 1.85)

    $dialog = New-Object PSTerm.Render.ThemedForm
    $dialog.Text = $Title
    $dialog.FormBorderStyle = 'FixedDialog'
    $dialog.StartPosition = 'CenterParent'
    $dialog.MinimizeBox = $false
    $dialog.MaximizeBox = $false
    $dialog.ShowInTaskbar = $false
    $dialog.Font = $font
    $dialog.ClientSize = New-Object System.Drawing.Size([int]($Width * $scale), [int]($Height * $scale))

    $body = New-Object PSTerm.Render.ThemedPanel
    $body.Dock = 'Fill'
    $body.Padding = New-Object System.Windows.Forms.Padding([int](16 * $scale), [int](14 * $scale), [int](16 * $scale), [int](8 * $scale))

    $buttonRow = New-Object PSTerm.Render.ThemedPanel
    $buttonRow.Dock = 'Bottom'
    $buttonRow.Height = $rowHeight + [int](18 * $scale)

    $flow = New-Object System.Windows.Forms.FlowLayoutPanel
    $flow.Dock = 'Fill'
    $flow.FlowDirection = 'RightToLeft'
    $flow.Padding = New-Object System.Windows.Forms.Padding([int](12 * $scale), [int](9 * $scale), [int](12 * $scale), [int](9 * $scale))
    $buttonRow.Controls.Add($flow)
    # Tab goes through the row from left to right, also over buttons a dialog adds to it later.
    $flow.Add_ControlAdded({
        param($sender, $e)
        $count = $sender.Controls.Count
        for ($i = 0; $i -lt $count; $i++) { $sender.Controls[$i].TabIndex = $count - 1 - $i }
    })

    # The Windows order: the button that does it on the left, Cancel or Close on the right. The row fills
    # from the right, so Cancel goes in first; what is added later (Reset, Check all) stands left of both.
    $cancel = $null
    if (-not $NoCancel) {
        $cancel = New-Object System.Windows.Forms.Button
        $cancel.Text = $CancelText; $cancel.DialogResult = 'Cancel'
        $cancel.Width = [int](96 * $scale); $cancel.Height = $rowHeight
        $flow.Controls.Add($cancel)
    }

    $ok = New-Object System.Windows.Forms.Button
    $ok.Text = $OkText; $ok.DialogResult = 'OK'
    $ok.Width = [int](110 * $scale); $ok.Height = $rowHeight
    $flow.Controls.Add($ok)
    $dialog.AcceptButton = $ok
    $dialog.CancelButton = $(if ($cancel) { $cancel } else { $ok })

    $dialog.Controls.Add($body)
    $dialog.Controls.Add($buttonRow)

    $tips = New-Object PSTerm.Render.ThemedToolTip
    $tips.Apply((New-PSTermControlTheme -Theme $State.Theme))

    [pscustomobject]@{
        Form = $dialog; Body = $body; Ok = $ok; Cancel = $cancel; Flow = $flow
        Tips = $tips; Scale = $scale; RowHeight = $rowHeight; Theme = $State.Theme
    }
}

function Show-PSTermDialogShell {
    # -Owner: for a window opened from another dialog, which it has to stay in front of.
    # -Fit: as tall as what is stacked in the body (all Dock=Top), so a short question has no empty half.
    param([Parameter(Mandatory)]$Shell, [Parameter(Mandatory)]$State, $Owner, [switch]$Fit)
    Set-PSTermFormTheme -Control $Shell.Form -Theme $State.Theme
    # After theming, which gives the text boxes their frame and lays out the field grids.
    if ($Fit) { Set-PSTermDialogHeight -Shell $Shell }
    try { $Shell.Form.ShowDialog($(if ($Owner) { $Owner } else { $State.Form })) }
    finally {
        $Shell.Tips.Dispose()
        $Shell.Form.Dispose()
    }
}

function Set-PSTermDialogHeight {
    <#
    .SYNOPSIS
        Make a dialog as tall as the controls stacked in its body, up to -Most (the body then scrolls,
        if it is set to).
    #>
    param([Parameter(Mandatory)]$Shell, [int]$Most = 640)

    $body = $Shell.Body
    $body.PerformLayout()
    $height = $body.Padding.Vertical + $Shell.Flow.Parent.Height
    foreach ($control in $body.Controls) { $height += $control.Height }
    $height = [Math]::Min($height, [int]($Most * $Shell.Scale))
    $Shell.Form.ClientSize = New-Object System.Drawing.Size($Shell.Form.ClientSize.Width, $height)
}

function Get-PSTermTextHeight {
    <# How tall a text is when it wraps at a width, as a label draws it. #>
    param([AllowEmptyString()][string]$Text, [Parameter(Mandatory)][System.Drawing.Font]$Font, [Parameter(Mandatory)][int]$Width)
    $room = New-Object System.Drawing.Size($Width, 100000)
    [System.Windows.Forms.TextRenderer]::MeasureText($Text, $Font, $room, [System.Windows.Forms.TextFormatFlags]'WordBreak, NoPrefix').Height
}

function Confirm-PSTermDiscard {
    <# Ask before what was typed into an editor is lost. True: go on and lose it. #>
    param([Parameter(Mandatory)]$Theme, $Owner, [Parameter(Mandatory)][string]$Title, [string]$Name = '', [Parameter(Mandatory)][string]$What)

    $question = $(if ($Name) { "The changes to '$Name' are not saved. Discard them?" } else { "The new $What is not saved. Discard it?" })
    $answer = Show-PSTermMessage -Theme $Theme -Owner $Owner -Title $Title -Buttons YesNo -YesText 'Discard' -NoText 'Keep editing' -Level Warning -Message $question
    $answer -eq 'Yes'
}

# Shown in an empty password box when a password is stored: it is not read out into the box. Cue text only,
# so it can never be taken for the password and saved.
$script:PSTermSavedPasswordMark = '********'

function New-PSTermPasswordField {
    <#
    .SYNOPSIS
        A password box with a Show/Hide button. The text box is on the .Tag of the
        returned panel.
    #>
    # -Reveal: for a box that is left empty although a password is saved. Show asks it for the saved password,
    # so the button shows something instead of only taking the cue away.
    param([string]$Value = '', $Tips, [string]$Tip = '', [scriptblock]$Reveal = $null)

    $panel = New-Object System.Windows.Forms.TableLayoutPanel
    $panel.ColumnCount = 2
    $panel.RowCount = 1
    $panel.Margin = New-Object System.Windows.Forms.Padding(0)
    # Exactly as tall as an ordinary text box in the same dialog, so a row with a button
    # beside the box does not stand taller than its neighbours.
    $probe = New-Object System.Windows.Forms.TextBox
    $probe.Font = New-PSTermFont
    $panel.Height = $probe.PreferredHeight
    $probe.Dispose()
    [void]$panel.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle('Percent', 100)))
    [void]$panel.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle('AutoSize')))
    [void]$panel.RowStyles.Add((New-Object System.Windows.Forms.RowStyle('Percent', 100)))

    $box = New-Object System.Windows.Forms.TextBox
    $box.UseSystemPasswordChar = $true
    $box.Text = $Value
    $box.Dock = 'Fill'
    $box.AutoSize = $false        # so it fills the row instead of centring at its own height
    $box.Margin = New-Object System.Windows.Forms.Padding(0, 0, 4, 0)

    $toggle = New-Object System.Windows.Forms.Button
    $toggle.Text = 'Show'
    $toggle.Dock = 'Fill'
    $toggle.Width = [int]((New-PSTermFont).Height * 4.2)
    $toggle.Margin = New-Object System.Windows.Forms.Padding(0)
    $toggle.TabStop = $false
    $toggle.Add_Click({
        $showing = $box.UseSystemPasswordChar        # about to be shown
        $box.UseSystemPasswordChar = -not $box.UseSystemPasswordChar
        $toggle.Text = if ($box.UseSystemPasswordChar) { 'Show' } else { 'Hide' }
        if ($showing -and $Reveal -and $box.Text.Length -eq 0) {
            $saved = & $Reveal
            if ($saved) { $box.Text = [string]$saved }
        }
    }.GetNewClosure())

    $panel.Controls.Add($box, 0, 0)
    $panel.Controls.Add($toggle, 1, 0)
    $panel.Tag = $box

    if ($Tips) {
        if ($Tip) { $Tips.SetTip($box, $Tip) }
        $Tips.SetTip($toggle, 'Show or hide the password while you type it.')
    }
    $panel
}

function Add-PSTermDialogLabel {
    param($Parent, [string]$Text, $Theme, [int]$Top, [int]$Left, [int]$Width)
    $label = New-Object System.Windows.Forms.Label
    $label.Text = $Text
    $label.AutoSize = $false
    $label.SetBounds($Left, $Top, $Width, [int]((New-PSTermFont).Height * 1.5))
    $label.ForeColor = $Theme.Text
    $Parent.Controls.Add($label)
    $label
}

# =============================================================================
# Prompt for a value
# =============================================================================

function Show-PSTermInputDialog {
    <#
    .SYNOPSIS
        Ask for one value. Returns $null when cancelled, otherwise an object with
        Value and Checked.
    #>
    param(
        [Parameter(Mandatory)]$State,
        [Parameter(Mandatory)][string]$Title,
        [Parameter(Mandatory)][string]$Prompt,
        [string]$Value = '',
        [switch]$Password,
        [string]$CheckboxText = '',
        [string]$Tip = ''
    )

    $shell = New-PSTermDialogShell -State $State -Title $Title -Width 440
    $scale = $shell.Scale

    $label = New-Object System.Windows.Forms.Label
    $label.Text = $Prompt
    $label.Dock = 'Top'
    $label.AutoSize = $false
    $label.Height = (Get-PSTermTextHeight -Text $Prompt -Font $shell.Form.Font -Width ($shell.Form.ClientSize.Width - $shell.Body.Padding.Horizontal - [int](8 * $scale))) + [int](8 * $scale)
    $shell.Body.Controls.Add($label)

    if ($Password) {
        $field = New-PSTermPasswordField -Value $Value -Tips $shell.Tips -Tip $Tip
        $field.Dock = 'Top'
        $inputBox = $field.Tag
        $shell.Body.Controls.Add($field)
    }
    else {
        $inputBox = New-Object System.Windows.Forms.TextBox
        $inputBox.Text = $Value
        $inputBox.Dock = 'Top'
        $shell.Body.Controls.Add($inputBox)
        if ($Tip) { $shell.Tips.SetTip($inputBox, $Tip) }
    }

    $check = $null
    if ($CheckboxText) {
        $check = New-PSTermCheckField $CheckboxText $true
        $check.Dock = 'Top'
        $check.Margin = New-Object System.Windows.Forms.Padding(0, 8, 0, 0)
        $shell.Body.Controls.Add($check)
        $shell.Body.Controls.SetChildIndex($check, 0)
    }
    # Dock=Top stacks in reverse order of addition.
    $shell.Body.Controls.SetChildIndex($label, $shell.Body.Controls.Count - 1)

    $shell.Form.Add_Shown({ $inputBox.Focus() | Out-Null; $inputBox.SelectAll() }.GetNewClosure())
    $result = Show-PSTermDialogShell -Shell $shell -State $State -Fit
    if ($result -ne [System.Windows.Forms.DialogResult]::OK) { return $null }

    [pscustomobject]@{ Value = $inputBox.Text; Checked = $(if ($check) { $check.Checked } else { $false }) }
}

# =============================================================================
# Host key
# =============================================================================

function Show-PSTermHostKeyDialog {
    <#
    .SYNOPSIS
        Ask whether to trust an SSH server's host key. Replaces the yes/no prompt
        that ssh prints in the terminal, which interrupts a login.
    .OUTPUTS
        'Trust', 'Always' (trust, and stop asking for this connection) or 'Reject'.
    #>
    param(
        [Parameter(Mandatory)]$State,
        [Parameter(Mandatory)][string]$HostName,
        $Keys = @(),
        [string]$Detail = ''
    )

    $keyLines = @($Keys | ForEach-Object { "{0,-8} {1}" -f $_.KeyType, $_.Fingerprint })
    if ($keyLines.Count -eq 0) { $keyLines = @('(the fingerprint could not be read)') }

    $shell = New-PSTermDialogShell -State $State -Title 'Unknown host key' -Width 560 -Height (250 + 22 * [Math]::Min(4, $keyLines.Count)) `
        -OkText 'Trust and connect' -CancelText 'Cancel'
    $scale = $shell.Scale
    $shell.Ok.Width = [int](150 * $scale)

    $always = New-PSTermCheckField 'Always trust unknown keys for this connection' $false
    $always.Dock = 'Bottom'
    $shell.Tips.SetTip($always, "Turns on 'Accept new host keys automatically' for this connection, so this question is not asked again. A host key that later CHANGES is still refused.")

    $keys = New-Object System.Windows.Forms.TextBox
    $keys.Multiline = $true
    $keys.ReadOnly = $true
    $keys.BorderStyle = 'None'
    $keys.ScrollBars = 'None'
    $keys.WordWrap = $false
    $keys.Font = New-PSTermMonospaceFont -Family 'Consolas' -Size 9.5
    $keys.Text = ($keyLines -join "`r`n")
    $keys.Dock = 'Fill'
    $keys.BackColor = $State.Theme.Background
    $keys.ForeColor = $State.Theme.Text
    $keys.TabStop = $false

    $intro = New-Object System.Windows.Forms.Label
    $intro.Text = "PSTerm has not connected to '$HostName' before, so its identity cannot be checked yet.`r`nCompare the fingerprint with the one the device reports (show ssh / crypto key) if you can, then decide whether to trust it."
    $intro.Dock = 'Top'
    $intro.AutoSize = $false
    $intro.Height = [int]((New-PSTermFont).Height * 4.0)

    $shell.Body.Controls.Add($keys)
    $shell.Body.Controls.Add($always)
    $shell.Body.Controls.Add($intro)

    # Trust is never what Enter does: a key pressed for the terminal must not answer this question.
    $shell.Form.AcceptButton = $null
    $shell.Form.Add_Shown({ $shell.Cancel.Focus() | Out-Null }.GetNewClosure())

    $result = Show-PSTermDialogShell -Shell $shell -State $State
    if ($result -ne [System.Windows.Forms.DialogResult]::OK) { return 'Reject' }
    if ($always.Checked) { 'Always' } else { 'Trust' }
}

# =============================================================================
# Credentials
# =============================================================================

function Show-PSTermCredentialManager {
    <#
    .SYNOPSIS
        Add, change and delete the saved credentials: the logins connections and folders use, and
        passwords to type into the terminal. Passwords are stored encrypted.
    #>
    param([Parameter(Mandatory)]$State)

    $shell = New-PSTermDialogShell -State $State -Title 'Credentials' -Width 720 -Height 400 -OkText 'Close' -NoCancel
    $scale = $shell.Scale
    $theme = $State.Theme

    $list = New-Object System.Windows.Forms.ListBox
    $list.Dock = 'Left'
    $list.Width = [int](260 * $scale)
    $list.BorderStyle = 'None'
    $list.IntegralHeight = $false
    $list.HorizontalScrollbar = $false
    $shell.Tips.SetTip($list, 'Saved credentials. Select one to change it.')

    $right = New-PSTermFieldGrid
    $right.Dock = 'Top'
    $nameBox = Add-PSTermField $right 'Name' (New-PSTermTextField '') $theme -Tip 'What the credential is for, for example "Core switches" or "Lab enable". It is the name you pick it by.' -Tips $shell.Tips
    $userBox = Add-PSTermField $right 'User name' (New-PSTermTextField '') $theme -Tip 'The name to log in with. Leave empty for a password that is used on its own, such as an enable password.' -Tips $shell.Tips
    # One object shared by the handlers below (a closure copies variables, but not what a variable points at).
    # Name and User: what the boxes held when they were last filled or saved.
    $edit = @{ Id = ''; Name = ''; User = ''; Reverting = $false }
    # Show on a credential that has a saved password: the box is empty by design, so Show reads the password out.
    $reveal = {
        $c = if ($edit.Id) { Get-PSTermCredentialById -Store $State.Store -Id $edit.Id } else { $null }
        if (-not $c) { return '' }
        $s = Get-PSTermSecret -Root $State.Root -Key ([string]$c.secretKey)
        if ($null -eq $s) { '' } else { [string]$s }
    }.GetNewClosure()
    $secretPanel = New-PSTermPasswordField -Tips $shell.Tips -Tip 'Stored encrypted and never written to the connection file. Show reads out the saved password.' -Reveal $reveal
    [void](Add-PSTermField $right 'Password' $secretPanel $theme)
    $secretBox = $secretPanel.Tag

    $hint = New-Object System.Windows.Forms.Label
    $hint.Text = "$($script:PSTermSavedPasswordMark) means a password is saved. Type a new one to replace it, or press Show to read it out."
    $hint.ForeColor = $theme.TextMuted
    $hint.Tag = 'muted'
    $hint.Dock = 'Top'
    $hint.Height = [int]((New-PSTermFont).Height * 3.0)
    $hint.Padding = New-Object System.Windows.Forms.Padding(8, 4, 0, 0)

    # Where the selected one is used: a change here reaches all of those.
    $usage = New-Object System.Windows.Forms.Label
    $usage.ForeColor = $theme.TextMuted
    $usage.Tag = 'muted'
    $usage.Dock = 'Top'
    $usage.Height = $hint.Height
    $usage.Padding = $hint.Padding
    $usageText = {
        param($use)
        $parts = @()
        if ($use.Connections) { $parts += "$($use.Connections) connection$(if ($use.Connections -ne 1) { 's' })" }
        if ($use.Folders) { $parts += "$($use.Folders) folder$(if ($use.Folders -ne 1) { 's' })" }
        $parts -join ' and '
    }

    $buttons = New-Object System.Windows.Forms.FlowLayoutPanel
    $buttons.Dock = 'Top'
    $buttons.Height = $shell.RowHeight + [int](12 * $scale)
    $buttons.Padding = New-Object System.Windows.Forms.Padding(6, 6, 0, 0)

    $new = New-Object System.Windows.Forms.Button; $new.Text = 'New'
    $save = New-Object System.Windows.Forms.Button; $save.Text = 'Save'
    $delete = New-Object System.Windows.Forms.Button; $delete.Text = 'Delete'
    foreach ($b in @($new, $save, $delete)) { $b.Width = [int](88 * $scale); $b.Height = $shell.RowHeight }
    $buttons.Controls.AddRange(@($new, $save, $delete))
    $shell.Tips.SetTip($new, 'Clear the fields to enter a new credential.')
    $shell.Tips.SetTip($save, 'Save this credential (add it, or update the selected one).')
    $shell.Tips.SetTip($delete, 'Delete the selected credential and its stored password.')
    $delete.Enabled = $false
    $list.Add_SelectedIndexChanged({ $delete.Enabled = ($list.SelectedIndex -ge 0) }.GetNewClosure())

    $shell.Body.Controls.Add($buttons)
    $shell.Body.Controls.Add($usage)
    $shell.Body.Controls.Add($hint)
    $shell.Body.Controls.Add($right)
    $shell.Body.Controls.Add($list)

    $mark = $script:PSTermSavedPasswordMark
    $refresh = {
        $list.Items.Clear()
        foreach ($c in @($State.Store.credentials)) { [void]$list.Items.Add([string]$c.name) }
    }.GetNewClosure()
    & $refresh

    # Another credential starts hidden again, whatever Show was last set to.
    $secretToggle = @($secretPanel.Controls | Where-Object { $_ -is [System.Windows.Forms.Button] })[0]
    $mask = { $secretBox.UseSystemPasswordChar = $true; $secretToggle.Text = 'Show' }.GetNewClosure()

    # True when the boxes hold something that leaving them would lose.
    $dirty = {
        if ($nameBox.Text.Trim() -cne $edit.Name -or $userBox.Text.Trim() -cne $edit.User) { return $true }
        # Show writes the saved password into the box: that is not a change.
        [bool]($secretBox.Text -and $secretBox.Text -cne [string](& $reveal))
    }.GetNewClosure()
    $discard = {
        if (-not (& $dirty)) { return $true }
        Confirm-PSTermDiscard -Theme $theme -Owner $shell.Form -Title 'Credentials' -Name $edit.Name -What 'credential'
    }.GetNewClosure()

    $load = {
        $index = $list.SelectedIndex
        $creds = @($State.Store.credentials)
        if ($edit.Reverting -or $index -lt 0 -or $index -ge $creds.Count) { return }
        $c = $creds[$index]
        if ([string]$c.id -ne $edit.Id -and -not (& $discard)) {
            # Back to the entry being edited, with what was typed still there.
            $edit.Reverting = $true
            $list.ClearSelected()
            for ($i = 0; $i -lt $creds.Count; $i++) { if ([string]$creds[$i].id -eq $edit.Id) { $list.SelectedIndex = $i } }
            $edit.Reverting = $false
            return
        }
        $edit.Id = [string]$c.id
        $edit.Name = ([string]$c.name).Trim(); $edit.User = ([string]$c.username).Trim()
        $nameBox.Text = [string]$c.name
        $userBox.Text = [string]$c.username
        $secretBox.Text = ''
        & $mask
        $where = & $usageText (Get-PSTermCredentialUse -Store $State.Store -Id $edit.Id)
        $usage.Text = if ($where) { "Used by $where." } else { 'Not used by any connection or folder.' }
        $saved = Test-PSTermSecretSaved -Root $State.Root -Key ([string]$c.secretKey)
        [PSTerm.Render.NativeTheme]::SetCueBanner($secretBox, $(if ($saved) { $mark } else { '' }))
        if (Test-PSTermSecretUnreadable -Root $State.Root -Key ([string]$c.secretKey)) { $usage.Text += ' Password not readable on this PC.' }
    }.GetNewClosure()
    $list.Add_SelectedIndexChanged($load)

    $new.Add_Click({
        if (-not (& $discard)) { return }
        $list.ClearSelected()
        $edit.Id = ''; $edit.Name = ''; $edit.User = ''
        $nameBox.Text = ''; $userBox.Text = ''; $secretBox.Text = ''; $usage.Text = ''
        & $mask
        [PSTerm.Render.NativeTheme]::SetCueBanner($secretBox, '')
        $nameBox.Focus() | Out-Null
    }.GetNewClosure())

    $save.Add_Click({
        $name = $nameBox.Text.Trim()
        if (-not $name) {
            [void](Show-PSTermMessage -Theme $theme -Owner $shell.Form -Title 'Credentials' -Message 'Give the credential a name.' -Level Warning)
            return
        }
        if (@($State.Store.credentials) | Where-Object { $_.name -eq $name -and [string]$_.id -ne $edit.Id }) {
            [void](Show-PSTermMessage -Theme $theme -Owner $shell.Form -Title 'Credentials' -Message "A credential called '$name' already exists. Choose another name." -Level Warning)
            return
        }
        $splat = @{ Store = $State.Store; Root = $State.Root; Name = $name; Username = $userBox.Text.Trim(); Secret = $secretBox.Text }
        if ($edit.Id) { $splat.Id = $edit.Id }
        $saved = Set-PSTermCredential @splat
        $edit.Id = [string]$saved.id
        $edit.Name = $name; $edit.User = $userBox.Text.Trim()
        Save-PSTermProfiles -Root $State.Root -Store $State.Store
        $secretBox.Text = ''
        & $refresh
        $index = @($State.Store.credentials).IndexOf($saved)
        if ($index -ge 0) { $list.SelectedIndex = $index }
        Set-PSTermStatusMessage -State $State -Message "Saved credential '$name'."
    }.GetNewClosure())

    $delete.Add_Click({
        if (-not $edit.Id) { return }
        $c = Get-PSTermCredentialById -Store $State.Store -Id $edit.Id
        if (-not $c) { return }
        $question = "Delete '$($c.name)' and its stored password?"
        $where = & $usageText (Get-PSTermCredentialUse -Store $State.Store -Id $edit.Id)
        if ($where) { $question += "`n`nUsed by $where. They keep their user name, but will ask for the password." }
        $answer = Show-PSTermMessage -Theme $theme -Owner $shell.Form -Title 'Delete credential' -Buttons YesNo -YesText 'Delete' -NoText 'Keep' -Level Warning -Message $question
        if ($answer -ne 'Yes') { return }
        Remove-PSTermCredential -Store $State.Store -Root $State.Root -Id $edit.Id
        $edit.Id = ''; $edit.Name = ''; $edit.User = ''
        $nameBox.Text = ''; $userBox.Text = ''; $secretBox.Text = ''; $usage.Text = ''
        & $mask
        [PSTerm.Render.NativeTheme]::SetCueBanner($secretBox, '')
        & $refresh
        $delete.Enabled = $false
    }.GetNewClosure())

    # Enter saves; it must not close the window over what was just typed.
    $shell.Form.AcceptButton = $save
    $shell.Form.Add_FormClosing({ param($sender, $e) if (-not (& $discard)) { $e.Cancel = $true } }.GetNewClosure())
    $list.TabIndex = 0; $right.TabIndex = 1; $hint.TabIndex = 2; $usage.TabIndex = 3; $buttons.TabIndex = 4
    $shell.Form.Add_Shown({ if ($list.Items.Count) { $list.Focus() | Out-Null } else { $nameBox.Focus() | Out-Null } }.GetNewClosure())

    [void](Show-PSTermDialogShell -Shell $shell -State $State)
}

function Show-PSTermCredentialMenu {
    <#
    .SYNOPSIS
        The toolbar's credentials drop-down: send a saved secret to the terminal.
    #>
    param([Parameter(Mandatory)]$State, [System.Drawing.Point]$Location)

    $menu = New-PSTermMenu -Theme $State.Theme
    $tab = Get-PSTermActiveTab -State $State
    $live = $tab -and $tab.Session -and -not $tab.Closed

    $creds = @($State.Store.credentials)
    if ($creds.Count -eq 0) {
        $empty = $menu.Items.Add('No credentials saved yet')
        $empty.Enabled = $false
    }

    foreach ($c in $creds) {
        $credential = $c
        if ($credential.username) {
            $item = $menu.Items.Add("$($credential.name): send user name  ($($credential.username))")
            $item.Enabled = [bool]$live
            $item.ToolTipText = 'Type the user name and press Enter.'
            $item.Add_Click({ Send-PSTermCredential -State $State -Credential $credential -Part User }.GetNewClosure())
        }
        $item = $menu.Items.Add("$($credential.name): send password")
        $item.Enabled = [bool]$live
        $item.ToolTipText = 'Type the saved secret and press Enter.'
        $item.Add_Click({ Send-PSTermCredential -State $State -Credential $credential -Part Secret }.GetNewClosure())
    }

    [void]$menu.Items.Add('-')
    $manage = $menu.Items.Add('Manage credentials')
    $manage.Add_Click({ Show-PSTermCredentialManager -State $State }.GetNewClosure())

    $menu.Show($Location)
}

function Send-PSTermCredential {
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)]$Credential, [ValidateSet('User', 'Secret')][string]$Part)

    $tab = Get-PSTermActiveTab -State $State
    if (-not $tab -or -not $tab.Session -or $tab.Closed) { return }

    $text = if ($Part -eq 'User') { [string]$Credential.username } else { Get-PSTermSecret -Root $State.Root -Key ([string]$Credential.secretKey) }
    if ($null -eq $text -or $text -eq '') {
        Set-PSTermStatusMessage -State $State -Message "'$($Credential.name)' has no saved $(if ($Part -eq 'User') { 'user name' } else { 'secret' })." -Level Warning
        return
    }
    $tab.Session.Send($text + "`r")
    $tab.Control.Focus() | Out-Null
}

# =============================================================================
# Snippets
# =============================================================================

function Show-PSTermSnippetMenu {
    <#
    .SYNOPSIS
        The toolbar's snippets drop-down: send a saved block of commands to the active tab.
    #>
    param([Parameter(Mandatory)]$State, [System.Drawing.Point]$Location)

    $menu = New-PSTermMenu -Theme $State.Theme
    $tab = Get-PSTermActiveTab -State $State
    $live = $tab -and $tab.Session -and -not $tab.Closed

    $snippets = @(Import-PSTermSnippets -Root $State.Root -WarningAction SilentlyContinue)
    if ($snippets.Count -eq 0) {
        $empty = $menu.Items.Add('No snippets saved yet')
        $empty.Enabled = $false
    }
    foreach ($s in $snippets) {
        $snippet = $s
        $first = @(ConvertTo-PSTermSnippetLines -Text $snippet.text | Select-Object -First 1)
        $item = $menu.Items.Add([string]$snippet.name)
        $item.Enabled = [bool]$live
        $item.ToolTipText = $(if ($first.Count) { "Starts with: $($first[0])" } else { 'An empty snippet.' })
        $item.Add_Click({ Invoke-PSTermSnippet -State $State -Snippet $snippet }.GetNewClosure())
    }

    [void]$menu.Items.Add('-')
    $manage = $menu.Items.Add('Manage snippets')
    $manage.Add_Click({ Show-PSTermSnippetManager -State $State }.GetNewClosure())
    $pad = $menu.Items.Add('Scratchpad')
    $pad.ToolTipText = 'A place to write or paste lines and send them one by one. Nothing in it is saved to disk.'
    $pad.Add_Click({ Show-PSTermScratchpad -State $State }.GetNewClosure())
    Add-PSTermSnippetBarMenuItem -State $State -Menu $menu

    $menu.Show($Location)
}

# =============================================================================
# Scratchpad
# =============================================================================

function Send-PSTermScratchpad {
    <#
    .SYNOPSIS
        Send the selected lines of the scratchpad, or the line the cursor is on, to the tab in front, with the same
        questions and pacing as a paste. Returns what to say about it.
    #>
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)][System.Windows.Forms.TextBox]$Box)

    $tab = Get-PSTermActiveTab -State $State
    if (-not $tab -or -not $tab.Session -or $tab.Closed) { return 'There is no open connection to send to.' }

    $all = @($Box.Text -split "`r`n|`n|`r")
    $start = $Box.SelectionStart
    $length = $Box.SelectionLength
    $first = @($Box.Text.Substring(0, $start) -split "`n").Count - 1
    $last = $first
    # Whole lines, also when only part of one is selected. A selection that ends at the start of a line does not take it.
    if ($length -gt 0) { $last = @($Box.Text.Substring(0, $start + $length).TrimEnd("`r", "`n") -split "`n").Count - 1 }
    $lines = @($all[$first..([Math]::Max($first, $last))])
    $text = ($lines -join "`r").TrimEnd("`r")
    if (-not $text.Trim()) {
        $said = 'Nothing to send: the line is empty.'
    }
    elseif ($tab.Control.SendLines($text)) {
        $count = @($text -split "`r").Count
        $said = "Sent $count line$(if ($count -ne 1) { 's' }) to '$($tab.Profile.name)'."
    }
    else { return 'Not sent.' }

    # Without a selection the cursor goes on to the next line, so Ctrl+Enter again sends that one.
    if ($length -eq 0 -and $first + 1 -lt $all.Count) {
        $next = [regex]::Match($Box.Text.Substring($start), "`r`n|`n")
        if ($next.Success) { $Box.SelectionStart = $start + $next.Index + $next.Length }
    }
    $Box.ScrollToCaret()
    $said
}

function Show-PSTermScratchpad {
    <#
    .SYNOPSIS
        A small window beside the terminal to write or paste lines, edit them and send them one at a time or a few
        together. What is in it stays in memory until PSTerm closes; it is never written to disk.
    #>
    param([Parameter(Mandatory)]$State)

    if ($State.PSObject.Properties['Scratchpad'] -and $State.Scratchpad -and -not $State.Scratchpad.IsDisposed) {
        $State.Scratchpad.Activate()
        return
    }
    $theme = $State.Theme
    $settings = Import-PSTermSettings -Root $State.Root
    $mono = New-Object System.Drawing.Font([string]$settings.fontFamily, [single]$settings.fontSize)

    # A dialog's look and button row, but not modal: it stays open beside the terminal.
    $shell = New-PSTermDialogShell -State $State -Title 'Scratchpad' -Width 520 -Height 360 -OkText 'Send' -CancelText 'Close'
    $scale = $shell.Scale
    $pad = $shell.Form
    $pad.FormBorderStyle = 'Sizable'
    $pad.StartPosition = 'Manual'
    $pad.KeyPreview = $true
    $pad.AcceptButton = $null
    $shell.Ok.DialogResult = 'None'
    $pad.MinimumSize = New-Object System.Drawing.Size([int](380 * $scale), [int](260 * $scale))
    # Beside the lower right of the main window, away from the prompt on the left.
    $main = $State.Form.Bounds
    $pad.Location = New-Object System.Drawing.Point([Math]::Max(0, $main.Right - $pad.Width - [int](24 * $scale)), [Math]::Max(0, $main.Bottom - $pad.Height - [int](48 * $scale)))

    $box = New-Object System.Windows.Forms.TextBox
    $box.Multiline = $true
    $box.AcceptsReturn = $true
    $box.WordWrap = $false
    $box.ScrollBars = 'Both'
    $box.MaxLength = 0
    $box.Dock = 'Fill'
    $box.AccessibleName = 'Lines to send'
    if ($State.PSObject.Properties['ScratchpadText']) { $box.Text = [string]$State.ScratchpadText }
    $shell.Body.Controls.Add($box)

    $hint = New-PSTermLabel -Text 'Ctrl+Enter sends the selected lines, or the line the cursor is on, to the tab in front. Nothing here is saved to disk.' -Theme $theme
    $hint.Tag = 'muted'
    $hint.Dock = 'Top'
    $hint.Margin = New-Object System.Windows.Forms.Padding(0)
    $hint.Padding = New-Object System.Windows.Forms.Padding(0, 0, 0, [int](8 * $scale))
    $shell.Body.Controls.Add($hint)
    # Wraps with the window.
    $body = $shell.Body
    $fitHint = { $hint.MaximumSize = New-Object System.Drawing.Size([Math]::Max(100, $body.ClientSize.Width - $body.Padding.Horizontal), 0) }.GetNewClosure()
    $body.Add_SizeChanged($fitHint)

    $said = New-PSTermLabel -Text '' -Theme $theme
    $said.Tag = 'muted'
    $said.Dock = 'Bottom'
    $said.Margin = New-Object System.Windows.Forms.Padding(0)
    $said.Padding = New-Object System.Windows.Forms.Padding(0, [int](6 * $scale), 0, 0)
    $said.AutoSize = $false
    $said.Height = (New-PSTermFont).Height + [int](8 * $scale)
    $said.AutoEllipsis = $true
    $shell.Body.Controls.Add($said)
    $box.BringToFront()

    $doSend = { $said.Text = Send-PSTermScratchpad -State $State -Box $box }.GetNewClosure()
    $shell.Ok.Add_Click($doSend)
    $shell.Cancel.Add_Click({ $pad.Close() }.GetNewClosure())
    $pad.Add_KeyDown({
        param($sender, $e)
        if ($e.Control -and $e.KeyCode -eq 'Return') { $e.SuppressKeyPress = $true; $e.Handled = $true; & $doSend }
    }.GetNewClosure())
    $tips = $shell.Tips
    $pad.Add_FormClosed({
        $State | Add-Member -NotePropertyName ScratchpadText -NotePropertyValue $box.Text -Force
        $State | Add-Member -NotePropertyName Scratchpad -NotePropertyValue $null -Force
        $tips.Dispose()
        $mono.Dispose()
    }.GetNewClosure())

    Set-PSTermFormTheme -Control $pad -Theme $theme
    $box.Font = $mono
    & $fitHint
    $State | Add-Member -NotePropertyName Scratchpad -NotePropertyValue $pad -Force
    $pad.Show($State.Form)
    $box.Select($box.TextLength, 0)
    $box.Focus() | Out-Null
}

function Get-PSTermSnippetBuiltins {
    <#
    .SYNOPSIS
        The variables a tab's own connection answers: {{name}} and {{host}}.
    #>
    param([Parameter(Mandatory)]$Profile)
    $address = switch ([string]$Profile.type) { 'SSH' { [string]$Profile.ssh.host } 'Telnet' { [string]$Profile.telnet.host } 'Serial' { [string]$Profile.serial.portName } default { '' } }
    $known = @{ name = [string]$Profile.name }
    if ($address) { $known['host'] = $address }
    $known
}

function Show-PSTermSnippetValues {
    <#
    .SYNOPSIS
        Ask for the values of a snippet's variables. Returns a hashtable, or $null when cancelled.
    #>
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)][string]$Title, [Parameter(Mandatory)][string[]]$Name)

    $shell = New-PSTermDialogShell -State $State -Title $Title -Width 520 -OkText 'Continue'
    # More values than fit the screen scroll.
    $shell.Body.AutoScroll = $true
    $grid = New-PSTermFieldGrid
    $grid.Dock = 'Top'
    $boxes = [ordered]@{}
    foreach ($n in $Name) {
        $boxes[$n] = Add-PSTermField $grid $n (New-PSTermTextField '') $State.Theme -Tips $shell.Tips -Tip "The value that replaces {{$n}} in the snippet. One line."
    }
    $shell.Body.Controls.Add($grid)
    if ((Show-PSTermDialogShell -Shell $shell -State $State -Fit) -ne [System.Windows.Forms.DialogResult]::OK) { return $null }
    $values = @{}
    foreach ($n in $Name) { $values[$n] = $boxes[$n].Text.Trim() }
    $values
}

function Invoke-PSTermSnippet {
    <#
    .SYNOPSIS
        Fill in a snippet's variables, show exactly what will be sent, and send it to the active tab.
    #>
    param(
        [Parameter(Mandatory)]$State, [Parameter(Mandatory)]$Snippet,
        # Sent with its key: it goes out without the question, unless it holds a command that can take the device
        # out of service.
        [switch]$FromKey
    )

    $tab = Get-PSTermActiveTab -State $State
    if (-not $tab -or -not $tab.Session -or $tab.Closed) {
        Set-PSTermStatusMessage -State $State -Message 'There is no open connection to send the snippet to.' -Level Warning
        return
    }

    $values = Get-PSTermSnippetBuiltins -Profile $tab.Profile
    $ask = @(Get-PSTermSnippetVariables -Text ([string]$Snippet.text) | Where-Object { -not $values.ContainsKey($_.ToLowerInvariant()) })
    if ($ask.Count -gt 0) {
        $given = Show-PSTermSnippetValues -State $State -Title ([string]$Snippet.name) -Name $ask
        if ($null -eq $given) { return }
        foreach ($key in $given.Keys) { $values[$key] = $given[$key] }
    }

    try { $expanded = Expand-PSTermSnippet -Text ([string]$Snippet.text) -Value $values }
    catch {
        [void](Show-PSTermMessage -Theme $State.Theme -Owner $State.Form -Title 'Snippet' -Level Warning -Message $_.Exception.Message)
        return
    }
    # Lines starting with @ make it a small script (wait for a prompt, type a secret): it runs step by step. The directives are
    # read from the snippet as written, before the values are filled in.
    if (Test-PSTermSnippetHasDirective -Text ([string]$Snippet.text)) {
        [void](Start-PSTermSnippetScript -State $State -Tab $tab -Snippet $Snippet -Text ([string]$Snippet.text) -Value $values)
        return
    }
    $lines = @(ConvertTo-PSTermSnippetLines -Text $expanded)
    if ($lines.Count -eq 0) {
        Set-PSTermStatusMessage -State $State -Message 'The snippet has nothing to send.' -Level Warning
        return
    }

    # Exactly what will be typed, and a word about anything that can interrupt service.
    $shown = @($lines | Select-Object -First 14)
    $preview = ($shown -join "`r`n") + $(if ($lines.Count -gt $shown.Count) { "`r`n... and $($lines.Count - $shown.Count) more lines" } else { '' })
    $warning = Get-PSTermPasteWarning -Text ($lines -join "`n")
    $answer = $(if ($FromKey -and -not $warning) { 'Yes' } else { Show-PSTermMessage -Theme $State.Theme -Owner $State.Form -Title ([string]$Snippet.name) -Buttons YesNo -Level $(if ($warning) { 'Warning' } else { 'Info' }) `
        -Message ("Send $($lines.Count) line$(if ($lines.Count -ne 1) { 's' }) to '$($tab.Profile.name)'? Each one is typed and run, as if you had entered it.`r`n`r`n$preview" + $(if ($warning) { "`r`n`r`n$warning" } else { '' })) })
    if ($answer -ne 'Yes') { return }

    $text = ($lines -join "`r") + "`r"
    if ($tab.Session.IsPacing -or ($lines.Count -gt 1 -and (Test-PSTermPacePaste -State $State -Tab $tab -Text $text))) {
        $block = [Math]::Max(1, [int](Import-PSTermSettings -Root $State.Root).pacePasteLines)
        $tab.Session.SendPaced($text, $block)
    }
    else { $tab.Session.Send($text) }
    $tab.Control.Focus() | Out-Null
    Set-PSTermStatusMessage -State $State -Message "Sent '$($Snippet.name)' ($($lines.Count) line$(if ($lines.Count -ne 1) { 's' }))."
}

function Show-PSTermSnippetManager {
    <#
    .SYNOPSIS
        Add, change and delete snippets, and put them on the button bar.
    #>
    param([Parameter(Mandatory)]$State,
        # The snippet to show when it opens.
        [string]$SelectId = '')

    $shell = New-PSTermDialogShell -State $State -Title 'Snippets' -Width 760 -Height 480 -OkText 'Close' -NoCancel
    $scale = $shell.Scale
    $theme = $State.Theme

    $list = New-Object System.Windows.Forms.ListBox
    $list.Dock = 'Left'
    $list.Width = [int](210 * $scale)
    $list.BorderStyle = 'None'
    $list.IntegralHeight = $false
    $shell.Tips.SetTip($list, 'Saved snippets. Select one to change it.')

    $right = New-PSTermFieldGrid
    $right.Dock = 'Top'
    $nameBox = Add-PSTermField $right 'Name' (New-PSTermTextField '') $theme -Tip 'What the snippet is for. It is the name shown in the Snippets menu.' -Tips $shell.Tips
    $textBox = New-Object System.Windows.Forms.TextBox
    $textBox.Multiline = $true
    $textBox.ScrollBars = 'Vertical'
    $textBox.AcceptsReturn = $true
    $textBox.WordWrap = $false
    $textBox.Height = [int](190 * $scale)
    [void](Add-PSTermField $right 'Commands' $textBox $theme -Tip 'One command per line. A line starting with ! is a comment and is not sent. {{name}} marks a value that is asked for when the snippet is used; {{name}} and {{host}} are filled in from the connection. Lines starting with @ wait or type for you: @wait <pattern>, @timeout <seconds>, @sleep <seconds>, @secret <credential name>, @type <text>.' -Tips $shell.Tips)

    $onBar = New-PSTermCheckField 'Show as button on snippet bar' $false
    [void](Add-PSTermField $right '' $onBar $theme -Tip 'The snippet gets a button under the terminal. One click sends it the same way as from the Snippets menu.' -Tips $shell.Tips)

    $hint = New-Object System.Windows.Forms.Label
    $hint.Text = "{{variable}} is asked for when the snippet is used ({{name}} and {{host}} come from the connection). A line starting with ! is not sent. @wait <pattern>, @sleep <seconds> and @secret <credential> make it wait for the device or type a saved secret."
    $hint.ForeColor = $theme.TextMuted
    $hint.Tag = 'muted'
    $hint.Dock = 'Top'
    $hint.Height = [int]((New-PSTermFont).Height * 3.2)
    $hint.Padding = New-Object System.Windows.Forms.Padding(8, 4, 0, 0)
    # As tall as its text is at the width it gets: a fixed number of lines cut the last one off.
    $hint.Add_Resize({
        $room = New-Object System.Drawing.Size([Math]::Max(1, $hint.ClientSize.Width - $hint.Padding.Horizontal), 10000)
        $need = [System.Windows.Forms.TextRenderer]::MeasureText($hint.Text, $hint.Font, $room, [System.Windows.Forms.TextFormatFlags]::WordBreak).Height + $hint.Padding.Vertical
        if ($hint.Height -ne $need) { $hint.Height = $need }
    }.GetNewClosure())

    $buttons = New-Object System.Windows.Forms.FlowLayoutPanel
    $buttons.Dock = 'Top'
    $buttons.Height = $shell.RowHeight + [int](12 * $scale)
    $buttons.Padding = New-Object System.Windows.Forms.Padding(6, 6, 0, 0)
    $new = New-Object System.Windows.Forms.Button; $new.Text = 'New'
    $save = New-Object System.Windows.Forms.Button; $save.Text = 'Save'
    $delete = New-Object System.Windows.Forms.Button; $delete.Text = 'Delete'
    foreach ($b in @($new, $save, $delete)) { $b.Width = [int](88 * $scale); $b.Height = $shell.RowHeight }
    $buttons.Controls.AddRange(@($new, $save, $delete))
    $shell.Tips.SetTip($new, 'Clear the fields to enter a new snippet.')
    $shell.Tips.SetTip($save, 'Save this snippet (add it, or update the selected one).')
    $shell.Tips.SetTip($delete, 'Delete the selected snippet.')
    $delete.Enabled = $false

    $shell.Body.Controls.Add($buttons)
    $shell.Body.Controls.Add($hint)
    $shell.Body.Controls.Add($right)
    $shell.Body.Controls.Add($list)

    # One object the handlers share: a closure copies variables, not what they point at.
    $model = @{ Id = ''; Items = @(Import-PSTermSnippets -Root $State.Root -WarningAction SilentlyContinue)
        # What the boxes held when they were last filled or saved.
        Name = ''; Text = ''; OnBar = $false; Reverting = $false }
    # The list as last read or written: saving keeps what another PC on the folder changed since.
    $model.Base = @($model.Items)
    $model.Pinned = @((Import-PSTermSettings -Root $State.Root).snippetButtons)
    $refresh = {
        $list.Items.Clear()
        foreach ($s in @($model.Items)) { [void]$list.Items.Add([string]$s.name) }
    }.GetNewClosure()
    & $refresh

    # True when the boxes hold something that leaving them would lose.
    $dirty = {
        $nameBox.Text.Trim() -cne $model.Name -or ($textBox.Text -replace "`r`n", "`n") -cne $model.Text -or ($model.Id -and [bool]$onBar.Checked -ne $model.OnBar)
    }.GetNewClosure()
    $discard = {
        if (-not (& $dirty)) { return $true }
        Confirm-PSTermDiscard -Theme $theme -Owner $shell.Form -Title 'Snippets' -Name $model.Name -What 'snippet'
    }.GetNewClosure()
    # What the boxes hold now counts as saved.
    $keep = {
        $model.Name = $nameBox.Text.Trim(); $model.Text = ($textBox.Text -replace "`r`n", "`n"); $model.OnBar = [bool]$onBar.Checked
    }.GetNewClosure()

    $list.Add_SelectedIndexChanged({
        $index = $list.SelectedIndex
        $items = @($model.Items)
        if ($model.Reverting -or $index -lt 0 -or $index -ge $items.Count) { return }
        if ([string]$items[$index].id -ne $model.Id -and -not (& $discard)) {
            # Back to the entry being edited, with what was typed still there.
            $model.Reverting = $true
            $list.ClearSelected()
            for ($i = 0; $i -lt $items.Count; $i++) { if ([string]$items[$i].id -eq $model.Id) { $list.SelectedIndex = $i } }
            $model.Reverting = $false
            return
        }
        $model.Id = [string]$items[$index].id
        $delete.Enabled = $true
        $nameBox.Text = [string]$items[$index].name
        $textBox.Text = ([string]$items[$index].text) -replace "`r?`n", "`r`n"
        $onBar.Checked = @($model.Pinned) -contains $model.Id
        & $keep
    }.GetNewClosure())

    $new.Add_Click({
        if (-not (& $discard)) { return }
        $list.ClearSelected()
        $model.Id = ''
        $delete.Enabled = $false
        $nameBox.Text = ''; $textBox.Text = ''
        $onBar.Checked = $false
        & $keep
        $nameBox.Focus() | Out-Null
    }.GetNewClosure())

    $save.Add_Click({
        $name = $nameBox.Text.Trim()
        if (-not $name) {
            [void](Show-PSTermMessage -Theme $theme -Owner $shell.Form -Title 'Snippets' -Message 'Give the snippet a name.' -Level Warning)
            return
        }
        $items = @($model.Items)
        $id = $model.Id
        if (-not $id) { $id = [guid]::NewGuid().ToString('N') }
        $entry = [pscustomobject]@{ id = $id; name = $name; text = ($textBox.Text -replace "`r`n", "`n") }
        $found = $false
        for ($i = 0; $i -lt $items.Count; $i++) { if ([string]$items[$i].id -eq $id) { $items[$i] = $entry; $found = $true } }
        if (-not $found) { $items += $entry }
        try { $items = @(Save-PSTermSnippets -Root $State.Root -Snippet $items -Base @($model.Base)) }
        catch {
            [void](Show-PSTermMessage -Theme $theme -Owner $shell.Form -Title 'Snippets' -Level Danger -Message "The snippets could not be saved.`r`n`r`n$($_.Exception.Message)")
            return
        }
        $model.Items = $items
        $model.Base = @($items)
        $model.Id = $id
        & $keep
        # The button as ticked, before the list is shown again from what is saved.
        $pin = [bool]$onBar.Checked
        if ($pin -ne (@($model.Pinned) -contains $id)) {
            Set-PSTermSnippetBarSettings -State $State -Id $id -Action $(if ($pin) { 'Pin' } else { 'Unpin' })
            $model.Pinned = @((Import-PSTermSettings -Root $State.Root).snippetButtons)
        }
        else { Update-PSTermSnippetBar -State $State }
        & $refresh
        for ($i = 0; $i -lt $items.Count; $i++) { if ([string]$items[$i].id -eq $id) { $list.SelectedIndex = $i } }
        Set-PSTermStatusMessage -State $State -Message "Saved snippet '$name'."
    }.GetNewClosure())

    $delete.Add_Click({
        if (-not $model.Id) { return }
        $answer = Show-PSTermMessage -Theme $theme -Owner $shell.Form -Title 'Delete snippet' -Buttons YesNo -YesText 'Delete' -NoText 'Keep' -Level Warning -Message "Delete '$($nameBox.Text)'?"
        if ($answer -ne 'Yes') { return }
        $items = @(@($model.Items) | Where-Object { [string]$_.id -ne $model.Id })
        try { $items = @(Save-PSTermSnippets -Root $State.Root -Snippet $items -Base @($model.Base)) }
        catch {
            [void](Show-PSTermMessage -Theme $theme -Owner $shell.Form -Title 'Snippets' -Level Danger -Message "The snippets could not be saved.`r`n`r`n$($_.Exception.Message)")
            return
        }
        $model.Items = $items
        $model.Base = @($items)
        if (@($model.Pinned) -contains $model.Id) {
            Set-PSTermSnippetBarSettings -State $State -Id $model.Id -Action Unpin
            $model.Pinned = @((Import-PSTermSettings -Root $State.Root).snippetButtons)
        }
        $model.Id = ''
        $delete.Enabled = $false
        $nameBox.Text = ''; $textBox.Text = ''
        $onBar.Checked = $false
        & $keep
        & $refresh
    }.GetNewClosure())

    # Enter saves (in the commands box it starts a new line); it must not close the window over what was typed.
    $shell.Form.AcceptButton = $save
    $shell.Form.Add_FormClosing({ param($sender, $e) if (-not (& $discard)) { $e.Cancel = $true } }.GetNewClosure())
    $list.TabIndex = 0; $right.TabIndex = 1; $hint.TabIndex = 2; $buttons.TabIndex = 3
    $shell.Form.Add_Shown({ if ($list.Items.Count) { $list.Focus() | Out-Null } else { $nameBox.Focus() | Out-Null } }.GetNewClosure())

    for ($i = 0; $i -lt @($model.Items).Count; $i++) { if ($SelectId -and [string]@($model.Items)[$i].id -eq $SelectId) { $list.SelectedIndex = $i } }

    [void](Show-PSTermDialogShell -Shell $shell -State $State)
    Update-PSTermSnippetBar -State $State
}

# =============================================================================
# Broadcast
# =============================================================================

function Get-PSTermCursorLine {
    <#
    .SYNOPSIS
        The text of the line the cursor is on, for deciding whether a tab is at a prompt.
    #>
    param([Parameter(Mandatory)]$Control)
    try {
        $t = $Control.Terminal
        $s = $t.Screen
        $s.GetLineText([int]$s.HistoryCount + [int]$t.CursorY)
    }
    catch { '' }
}

function Show-PSTermBroadcastDialog {
    <#
    .SYNOPSIS
        Send one typed line to the tabs that are ticked. Stays open so several lines can follow.
    .PARAMETER SkipConfirm
        For the tests: does not ask the first-send question (a modal box would stop the script).
    #>
    param([Parameter(Mandatory)]$State, [switch]$SkipConfirm)

    $shell = New-PSTermDialogShell -State $State -Title 'Broadcast to several tabs' -Width 640 -Height 500 -OkText 'Close' -NoCancel
    $scale = $shell.Scale
    $theme = $State.Theme
    $form = $shell.Form

    $entries = @()
    $i = 0
    # The tabs of a workspace that is out of sight are left out: nothing is sent to what cannot be seen.
    $elsewhere = @(if ($State.PSObject.Properties['WorkspaceSets']) { foreach ($set in @($State.WorkspaceSets.Values)) { $set.Items } })
    foreach ($tab in @($State.Tabs)) {
        if ($elsewhere -contains $tab.Item) { continue }
        $entries += [pscustomobject]@{ Id = [string]$i; Tab = $tab }; $i++
    }

    $hint = New-Object System.Windows.Forms.Label
    $hint.Text = "Check the tabs that should receive the line. It is typed into each of them and run, exactly as written. A tab that is not connected, or is waiting for a password, is skipped."
    $hint.Dock = 'Top'; $hint.Height = [int]((New-PSTermFont).Height * 3.4)
    $hint.ForeColor = $theme.TextMuted; $hint.Tag = 'muted'

    $listPanel = New-Object System.Windows.Forms.Panel
    $listPanel.Dock = 'Top'; $listPanel.Height = [int](200 * $scale); $listPanel.AutoScroll = $true

    $checks = @()
    foreach ($e in ($entries | Sort-Object { [int]$_.Id } -Descending)) {
        $live = [bool]($e.Tab.Session -and -not $e.Tab.Closed)
        $box = New-PSTermCheckField ([string]$e.Tab.Item.Title + $(if ($live) { '' } else { '   (not connected)' })) $false
        $box.Dock = 'Top'
        $box.Enabled = $live
        $box.Tag = $e.Id
        # Added from the last tab up so that they stack in order; Tab goes down the list.
        $box.TabIndex = [int]$e.Id
        $listPanel.Controls.Add($box)
        $checks += $box
    }
    if ($entries.Count -eq 0) {
        $none = New-Object System.Windows.Forms.Label
        $none.Text = 'There are no open tabs.'; $none.AutoSize = $true; $none.Dock = 'Top'; $none.ForeColor = $theme.TextMuted; $none.Tag = 'muted'
        $listPanel.Controls.Add($none)
    }

    $pick = New-Object System.Windows.Forms.FlowLayoutPanel
    $pick.Dock = 'Top'; $pick.Height = $shell.RowHeight + [int](8 * $scale)
    $pick.Padding = New-Object System.Windows.Forms.Padding(0, [int](4 * $scale), 0, 0)
    $all = New-Object System.Windows.Forms.Button; $all.Text = 'Check all connected'; $all.Width = [int](150 * $scale); $all.Height = $shell.RowHeight
    $clear = New-Object System.Windows.Forms.Button; $clear.Text = 'Uncheck all'; $clear.Width = [int](110 * $scale); $clear.Height = $shell.RowHeight
    $pick.Controls.AddRange(@($all, $clear))
    $shell.Tips.SetTip($all, 'Check every tab that is connected.')
    $shell.Tips.SetTip($clear, 'Uncheck every tab.')

    $inputRow = New-Object System.Windows.Forms.TableLayoutPanel
    $inputRow.Dock = 'Top'; $inputRow.ColumnCount = 2; $inputRow.RowCount = 1
    $inputRow.Height = $shell.RowHeight + [int](8 * $scale)
    $inputRow.Padding = New-Object System.Windows.Forms.Padding(0, [int](8 * $scale), 0, 0)
    [void]$inputRow.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle('Percent', 100)))
    [void]$inputRow.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle('Absolute', [int](110 * $scale))))
    $history = @($State.BroadcastHistory | Where-Object { $_ }) | Select-Object -First 20
    $lineBox = New-PSTermComboField -Items @($history) -Value '' -Editable
    $lineBox.Dock = 'Fill'
    $send = New-Object System.Windows.Forms.Button; $send.Text = 'Send'; $send.Dock = 'Fill'
    # The box and its button are one row of one height.
    $lineBox.ItemHeight = $shell.RowHeight - 6
    $lineBox.Margin = New-Object System.Windows.Forms.Padding(0, 0, [int](6 * $scale), 0)
    $send.Margin = New-Object System.Windows.Forms.Padding(0)
    $inputRow.Controls.Add($lineBox, 0, 0); $inputRow.Controls.Add($send, 1, 0)
    $shell.Tips.SetTip($lineBox, 'One line, typed into every checked tab followed by Enter. Earlier lines are in the list.')
    $shell.Tips.SetTip($send, 'Send the line to the checked tabs (Enter).')

    $result = New-Object System.Windows.Forms.Label
    $result.Dock = 'Top'; $result.Height = [int]((New-PSTermFont).Height * 1.6)
    $result.Padding = New-Object System.Windows.Forms.Padding(0, [int](6 * $scale), 0, 0)
    $result.ForeColor = $theme.TextMuted; $result.Tag = 'muted'; $result.Text = ''

    $shell.Body.Controls.Add($result)
    $shell.Body.Controls.Add($inputRow)
    $shell.Body.Controls.Add($pick)
    $shell.Body.Controls.Add($listPanel)
    $shell.Body.Controls.Add($hint)

    # The window is as tall as what is in it: the hint as it wraps, one row for each tab (a long list
    # scrolls) and one line for what was sent, which grows when the report is longer.
    $inside = $form.ClientSize.Width - $shell.Body.Padding.Horizontal
    $hint.Height = (Get-PSTermTextHeight -Text $hint.Text -Font $form.Font -Width ($inside - [int](8 * $scale))) + [int](8 * $scale)
    $rows = 0
    foreach ($row in $listPanel.Controls) { $rows += $row.GetPreferredSize([System.Drawing.Size]::Empty).Height }
    $listPanel.Height = [Math]::Min([int](200 * $scale), $rows + [int](4 * $scale))
    $result.Add_TextChanged({
        $needed = (Get-PSTermTextHeight -Text $result.Text -Font $result.Font -Width $result.Width) + $result.Padding.Vertical
        if ($needed -le $result.Height) { return }
        $form.ClientSize = New-Object System.Drawing.Size($form.ClientSize.Width, ($form.ClientSize.Height + $needed - $result.Height))
        $result.Height = $needed
    }.GetNewClosure())
    $form.AcceptButton = $send
    $listPanel.TabIndex = 0; $pick.TabIndex = 1; $inputRow.TabIndex = 2; $result.TabIndex = 3; $hint.TabIndex = 4
    $form.Add_Shown({
        $first = $checks | Where-Object { $_.Enabled } | Sort-Object TabIndex | Select-Object -First 1
        if ($first) { $first.Focus() | Out-Null } else { $lineBox.Focus() | Out-Null }
    }.GetNewClosure())

    # The handlers share one object: a closure copies variables, not what they point at.
    $ui = @{ Confirmed = '' }

    $all.Add_Click({ foreach ($c in $checks) { if ($c.Enabled) { $c.Checked = $true } } }.GetNewClosure())
    $clear.Add_Click({ foreach ($c in $checks) { $c.Checked = $false } }.GetNewClosure())

    $send.Add_Click({
        $line = $lineBox.Text.Trim()
        $problem = Test-PSTermBroadcastLine -Line $line
        if ($problem) { $result.ForeColor = $theme.Warning; $result.Tag = ''; $result.Text = $problem; return }

        $selected = @($checks | Where-Object { $_.Checked } | ForEach-Object { [string]$_.Tag })
        if ($selected.Count -eq 0) { $result.ForeColor = $theme.Warning; $result.Tag = ''; $result.Text = 'Check at least one tab first.'; return }

        $info = @($entries | ForEach-Object {
            [pscustomobject]@{
                Id = $_.Id; Name = [string]$_.Tab.Item.Title
                Live = [bool]($_.Tab.Session -and -not $_.Tab.Closed)
                LastLine = $(if ($_.Tab.Control) { Get-PSTermCursorLine -Control $_.Tab.Control } else { '' })
            }
        })
        $plan = Get-PSTermBroadcastPlan -Tab $info -Selected $selected
        if (@($plan.Send).Count -eq 0) { $result.ForeColor = $theme.Warning; $result.Tag = ''; $result.Text = Format-PSTermBroadcastResult -Plan $plan; return }

        # Asked when the set of tabs changes, and always for a line that can interrupt service.
        $key = ($selected | Sort-Object) -join ','
        $warning = Get-PSTermPasteWarning -Text $line
        if (-not $SkipConfirm -and ($warning -or $ui.Confirmed -ne $key)) {
            $names = (@($plan.Send | ForEach-Object { $_.Name }) -join ', ')
            $answer = Show-PSTermMessage -Theme $theme -Owner $form -Title 'Broadcast to several tabs' -Buttons YesNo -Level $(if ($warning) { 'Warning' } else { 'Info' }) `
                -Message ("Type this into $(@($plan.Send).Count) tab$(if (@($plan.Send).Count -ne 1) { 's' }) and run it?`r`n`r`n  $line`r`n`r`n$names" + $(if ($warning) { "`r`n`r`n$warning" } else { '' }))
            if ($answer -ne 'Yes') { return }
            $ui.Confirmed = $key
        }

        $failed = @()
        foreach ($t in @($plan.Send)) {
            $entry = $entries | Where-Object { $_.Id -eq $t.Id } | Select-Object -First 1
            try { $entry.Tab.Session.Send($line + "`r") } catch { $failed += $t.Name }
        }
        $State.BroadcastHistory = @(@($line) + @($State.BroadcastHistory | Where-Object { $_ -ne $line }) | Select-Object -First 20)
        $lineBox.Items.Clear(); foreach ($h in $State.BroadcastHistory) { [void]$lineBox.Items.Add($h) }
        $text = Format-PSTermBroadcastResult -Plan $plan
        if ($failed.Count) { $text += " The line could not be sent to: $($failed -join ', ')." }
        $result.ForeColor = $theme.TextMuted; $result.Tag = 'muted'; $result.Text = $text
        $lineBox.Text = ''
        $lineBox.Focus() | Out-Null
    }.GetNewClosure())

    $form.Add_Shown({ $lineBox.Focus() | Out-Null }.GetNewClosure())
    [void](Show-PSTermDialogShell -Shell $shell -State $State -Fit)
}

# =============================================================================
# Import and export
# =============================================================================

function Invoke-PSTermImportCsv {
    <#
    .SYNOPSIS
        Create connections from a CSV file, with a preview before anything is added.
    #>
    param([Parameter(Mandatory)]$State, [string]$Path = '', [string]$Folder = '')

    if (-not $Path) {
        $picker = New-Object System.Windows.Forms.OpenFileDialog
        $picker.Title = 'Import connections from CSV'
        $picker.Filter = 'CSV files (*.csv;*.txt)|*.csv;*.txt|All files (*.*)|*.*'
        if ($picker.ShowDialog($State.Form) -ne [System.Windows.Forms.DialogResult]::OK) { return }
        $Path = $picker.FileName
    }

    try { $csv = Read-PSTermCsv -Path $Path }
    catch {
        [void](Show-PSTermMessage -Theme $State.Theme -Owner $State.Form -Title 'Import CSV' -Level Danger -Message "The file could not be read.`r`n`r`n$($_.Exception.Message)")
        return
    }
    if (@($csv.Rows).Count -eq 0) {
        [void](Show-PSTermMessage -Theme $State.Theme -Owner $State.Form -Title 'Import CSV' -Level Warning -Message 'The file has no rows.')
        return
    }

    $guess = Get-PSTermCsvGuess -Columns $csv.Columns
    $columns = @('') + @($csv.Columns)
    $theme = $State.Theme

    $shell = New-PSTermDialogShell -State $State -Title 'Import connections from CSV' -Width 680 -Height 560 -OkText 'Import'
    $scale = $shell.Scale
    $tips = $shell.Tips

    $grid = New-PSTermFieldGrid
    $grid.Dock = 'Top'
    $typeBox = Add-PSTermField $grid 'Connection type' (New-PSTermComboField -Items @('SSH', 'Telnet') -Value 'SSH') $theme -Tip 'The kind of connection to create for every row.' -Tips $tips
    $hostBox = Add-PSTermField $grid 'Address column' (New-PSTermComboField -Items $columns -Value $guess.Host) $theme -Tip 'The column holding the IP address or host name to connect to. A prefix length such as /24 is removed.' -Tips $tips
    $nameBox = Add-PSTermField $grid 'Name column' (New-PSTermComboField -Items $columns -Value $guess.Name) $theme -Tip 'The column used as the connection name. Rows where it is empty are named by their address, and then by the device itself once it is known.' -Tips $tips
    $notesBox = Add-PSTermField $grid 'Notes column' (New-PSTermComboField -Items $columns -Value $guess.Notes) $theme -Tip 'The column copied into the connection''s notes.' -Tips $tips
    $groupBox = Add-PSTermField $grid 'Subfolders by' (New-PSTermComboField -Items $columns -Value $guess.Folder) $theme -Tip 'Sort the connections into a subfolder per value of this column, for example one folder per switch model. Choose the empty entry for none.' -Tips $tips
    $folderBox = Add-PSTermField $grid 'Into folder' (New-PSTermComboField -Items (Get-PSTermAllFolderPaths -Store $State.Store) -Value $Folder -Editable) $theme -Tip 'The folder the imported connections go into. A new name creates it. New connections start from that folder''s default settings.' -Tips $tips
    $stripBox = Add-PSTermField $grid '' (New-PSTermCheckField 'Remove prefix length from addresses (10.0.0.5/24 -> 10.0.0.5)' $true) $theme -Tip 'NetBox and most IPAM exports write addresses with their subnet mask length, which ssh cannot use.' -Tips $tips

    # A read-only box without scroll bars: a ListBox would bring a white system scroll
    # bar into a dark dialog, and a preview this short does not need one.
    $preview = New-Object System.Windows.Forms.TextBox
    $preview.Multiline = $true
    $preview.ReadOnly = $true
    $preview.WordWrap = $false
    $preview.ScrollBars = 'None'
    $preview.BorderStyle = 'None'
    $preview.TabStop = $false
    $preview.Dock = 'Fill'
    $preview.Font = New-PSTermMonospaceFont -Family 'Consolas' -Size 9.5
    $tips.SetTip($preview, 'The first rows as they will be imported: folder / name  -  address.')

    $summary = New-Object System.Windows.Forms.Label
    $summary.Dock = 'Bottom'
    $summary.Height = [int]((New-PSTermFont).Height * 1.9)
    $summary.ForeColor = $theme.TextMuted

    $shell.Body.Controls.Add($preview)
    $shell.Body.Controls.Add($summary)
    $shell.Body.Controls.Add($grid)

    $csvState = @{ Profiles = @() }
    $rebuild = {
        $mapping = @{ Host = [string]$hostBox.SelectedItem; Name = [string]$nameBox.SelectedItem; Notes = [string]$notesBox.SelectedItem; Folder = '' }
        $csvState.Profiles = @()
        $preview.Text = ''
        if (-not $mapping.Host) { $summary.Text = 'Choose the column that holds the address.'; return }
        $csvState.Profiles = @(ConvertFrom-PSTermCsvRows -Store $State.Store -Rows $csv.Rows -Mapping $mapping `
            -Type ([string]$typeBox.SelectedItem) -BaseFolder $folderBox.Text.Trim() -GroupBy ([string]$groupBox.SelectedItem) `
            -StripPrefixLength:$stripBox.Checked)
        $lines = @($csvState.Profiles | Select-Object -First 12 | ForEach-Object {
            $where = if ($_.folder) { "$($_.folder)/" } else { '' }
            "$where$($_.name)  -  $(Get-PSTermProfileTarget -Profile $_)"
        })
        $preview.Text = $lines -join "`r`n"
        $summary.Text = "$(@($csvState.Profiles).Count) of $(@($csv.Rows).Count) rows will be imported" +
            $(if (@($csvState.Profiles).Count -gt 12) { ' (first 12 shown)' } else { '' })
    }.GetNewClosure()

    foreach ($c in @($typeBox, $hostBox, $nameBox, $notesBox, $groupBox)) { $c.Add_SelectedIndexChanged($rebuild) }
    $folderBox.Add_TextChanged($rebuild)
    $stripBox.Add_CheckedChanged($rebuild)
    & $rebuild

    $result = Show-PSTermDialogShell -Shell $shell -State $State
    if ($result -ne [System.Windows.Forms.DialogResult]::OK -or @($csvState.Profiles).Count -eq 0) { return }

    Update-PSTermFromDisk -State $State -Now
    $added = Merge-PSTermImportedSessions -Store $State.Store -Profiles $csvState.Profiles
    Save-PSTermProfiles -Root $State.Root -Store $State.Store
    Update-PSTermTree -State $State
    foreach ($p in $csvState.Profiles) { if ($p.autoName) { Register-PSTermAutoName -State $State -Profile $p } }
    $skipped = @($csvState.Profiles).Count - $added
    Set-PSTermStatusMessage -State $State -Message "Imported $(Format-PSTermCount $added 'connection') from $(Split-Path -Leaf $Path)$(if ($skipped -gt 0) { "; $skipped already existed" })."
}

function Select-PSTermImportFolder {
    <#
    .SYNOPSIS
        Ask where imported connections go: a folder (an existing one, a new name, or none for the top level), and
        whether the source's own subfolders are kept. Returns Folder and Flatten, or nothing on Cancel.
    #>
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)][string]$Source, [Parameter(Mandatory)][string]$Default, [Parameter(Mandatory)]$Profiles)

    $theme = $State.Theme
    $profiles = @($Profiles)
    $subfolders = @($profiles | ForEach-Object { [string]$_.folder } | Where-Object { $_ -and $_ -ne $Default } | Sort-Object -Unique)
    $shell = New-PSTermDialogShell -State $State -Title "Import from $Source" -Width 560 -Height $(if ($subfolders.Count) { 180 } else { 145 }) -OkText 'Import'
    $grid = New-PSTermFieldGrid
    $grid.Dock = 'Top'
    $top = '(top level)'
    $folderBox = Add-PSTermField $grid 'Into folder' (New-PSTermComboField -Items (@($top) + @(Get-PSTermAllFolderPaths -Store $State.Store)) -Value $Default -Editable) $theme -Tips $shell.Tips `
        -Tip 'The folder the imported connections go into: one that exists, or a new name to create it. (top level): not in a folder. New connections take that folder''s default settings.'
    $keep = $null
    if ($subfolders.Count) {
        $keep = Add-PSTermField $grid '' (New-PSTermCheckField "Keep $(Format-PSTermCount $subfolders.Count 'subfolder') from $Source" $true) $theme -Tips $shell.Tips `
            -Tip 'On: the folders of the source are made inside the chosen folder. Off: every connection goes straight into the chosen folder.'
    }
    $hint = New-Object System.Windows.Forms.Label
    $hint.Dock = 'Fill'
    $hint.ForeColor = $theme.TextMuted; $hint.Tag = 'muted'
    $hint.Text = "$(Format-PSTermCount $profiles.Count 'connection') found. Ones that are already in that folder under the same name are left as they are."
    $shell.Body.Controls.Add($hint)
    $shell.Body.Controls.Add($grid)
    if ((Show-PSTermDialogShell -Shell $shell -State $State) -ne [System.Windows.Forms.DialogResult]::OK) { return }
    $folder = $folderBox.Text.Trim()
    if ($folder -eq $top) { $folder = '' }
    [pscustomobject]@{ Folder = (Join-PSTermFolderPath -Segments (Split-PSTermFolderPath -Path $folder)); Flatten = ($keep -and -not $keep.Checked) }
}

function Complete-PSTermInventoryImport {
    <#
    .SYNOPSIS
        Add what an importer read to the connections, save, and tell the user what happened and what was left out.
    #>
    param(
        [Parameter(Mandatory)]$State, [Parameter(Mandatory)][string]$Source, [Parameter(Mandatory)]$Result, [string]$Note = '',
        # The importer's own folder: asks which folder the connections go into, and moves them there.
        [string]$AskFolder = ''
    )

    $profiles = @($Result.Profiles)
    if ($profiles.Count -eq 0) {
        [void](Show-PSTermMessage -Theme $State.Theme -Owner $State.Form -Title "Import from $Source" -Level Warning -Message (
            "No connections were found.$(if (@($Result.Left).Count -gt 0) { "`r`n`r`nLeft out:`r`n" + ((@($Result.Left) | ForEach-Object { "  - $_" }) -join "`r`n") })"))
        return
    }
    if ($AskFolder) {
        $target = Select-PSTermImportFolder -State $State -Source $Source -Default $AskFolder -Profiles $profiles
        if (-not $target) { return }
        Set-PSTermImportFolder -Profiles $profiles -From $AskFolder -To $target.Folder -Flatten:$target.Flatten
    }
    $added = Merge-PSTermImported -State $State -Profiles $profiles
    $skipped = $profiles.Count - $added
    Set-PSTermStatusMessage -State $State -Message "Imported $(Format-PSTermCount $added 'connection') from $Source$(if ($skipped -gt 0) { "; $skipped already existed" })."
    if (@($Result.Left).Count -gt 0 -or $Note) {
        $text = ''
        if (@($Result.Left).Count -gt 0) { $text += "Not imported:`r`n" + ((@($Result.Left) | ForEach-Object { "  - $_" }) -join "`r`n") }
        if ($Note) { $text += $(if ($text) { "`r`n`r`n" } else { '' }) + $Note }
        [void](Show-PSTermMessage -Theme $State.Theme -Owner $State.Form -Title "Import from $Source" -Level Info -Message "Imported $(Format-PSTermCount $added 'connection')$(if ($skipped -gt 0) { " ($skipped already existed)" }).`r`n`r`n$text")
    }
}

function Invoke-PSTermImportSecureCrt {
    <#
    .SYNOPSIS
        Import SecureCRT's Sessions folder, keeping its folder tree.
    #>
    param([Parameter(Mandatory)]$State, [string]$Path = '')

    if (-not $Path) {
        $Path = Select-PSTermFolder -Owner $State.Form -Title 'SecureCRT''s Sessions folder (usually %APPDATA%\VanDyke\Config\Sessions)' -Current (Join-Path $env:APPDATA 'VanDyke\Config\Sessions')
        if (-not $Path) { return }
    }
    try { $result = Import-PSTermSecureCrt -Path $Path }
    catch { [void](Show-PSTermMessage -Theme $State.Theme -Owner $State.Form -Title 'Import from SecureCRT' -Level Danger -Message $_.Exception.Message); return }
    Complete-PSTermInventoryImport -State $State -Source 'SecureCRT' -Result $result -AskFolder 'SecureCRT' -Note 'Passwords were not imported: SecureCRT keeps them encrypted with its own key. Set them again in each connection, or in a folder''s settings.'
}

function Invoke-PSTermImportMobaXterm {
    <#
    .SYNOPSIS
        Import a MobaXterm sessions export (.mxtsessions), keeping its folders.
    #>
    param([Parameter(Mandatory)]$State, [string]$Path = '')

    if (-not $Path) {
        $picker = New-Object System.Windows.Forms.OpenFileDialog
        $picker.Title = 'Import from MobaXterm (Sessions > Export)'
        $picker.Filter = 'MobaXterm sessions (*.mxtsessions;*.ini)|*.mxtsessions;*.ini|All files (*.*)|*.*'
        if ($picker.ShowDialog($State.Form) -ne [System.Windows.Forms.DialogResult]::OK) { return }
        $Path = $picker.FileName
    }
    try { $result = Import-PSTermMobaXterm -Path $Path }
    catch { [void](Show-PSTermMessage -Theme $State.Theme -Owner $State.Form -Title 'Import from MobaXterm' -Level Danger -Message $_.Exception.Message); return }
    Complete-PSTermInventoryImport -State $State -Source 'MobaXterm' -Result $result -AskFolder 'MobaXterm' -Note 'Passwords were not imported. Only SSH sessions are read.'
}

function Invoke-PSTermImportMRemoteNG {
    <#
    .SYNOPSIS
        Import an mRemoteNG connection file (confCons.xml), keeping its folders.
    #>
    param([Parameter(Mandatory)]$State, [string]$Path = '')

    if (-not $Path) {
        $picker = New-Object System.Windows.Forms.OpenFileDialog
        $picker.Title = 'Import from mRemoteNG (confCons.xml or an XML export)'
        $picker.Filter = 'mRemoteNG connection files (*.xml)|*.xml|All files (*.*)|*.*'
        $usual = Join-Path $env:APPDATA 'mRemoteNG'
        if (Test-Path -LiteralPath $usual) { $picker.InitialDirectory = $usual }
        if ($picker.ShowDialog($State.Form) -ne [System.Windows.Forms.DialogResult]::OK) { return }
        $Path = $picker.FileName
    }
    try { $result = Import-PSTermMRemoteNG -Path $Path }
    catch { [void](Show-PSTermMessage -Theme $State.Theme -Owner $State.Form -Title 'Import from mRemoteNG' -Level Danger -Message $_.Exception.Message); return }
    $note = 'Passwords were not imported. Set them again in each connection, or in a folder''s settings.'
    if ($result.Note) { $note = "$($result.Note)`r`n`r`n$note" }
    Complete-PSTermInventoryImport -State $State -Source 'mRemoteNG' -Result $result -AskFolder 'mRemoteNG' -Note $note
}

function Invoke-PSTermImportNetBox {
    <#
    .SYNOPSIS
        Import the devices of a NetBox server (read-only API token), with a folder per site or role.
    .DESCRIPTION
        The token is kept, when asked, in the encrypted secret store of this Windows account; it is never
        written to the connection file.
    #>
    param([Parameter(Mandatory)]$State)

    $theme = $State.Theme
    $values = @{
        Url    = [string](Get-PSTermSecret -Root $State.Root -Key 'netbox.url')
        Token  = [string](Get-PSTermSecret -Root $State.Root -Key 'netbox.token')
        Query  = ''
        Group  = 'Site'
        Folder = 'NetBox'
    }
    $remembered = [bool]$values.Token
    $groups = [ordered]@{ 'Site' = 'Site'; 'Role' = 'Role'; 'Site, then role' = 'SiteRole'; 'None' = 'None' }

    while ($true) {
        $shell = New-PSTermDialogShell -State $State -Title 'Import from NetBox' -Width 640 -Height 320 -OkText 'Import'
        $tips = $shell.Tips
        $grid = New-PSTermFieldGrid
        $grid.Dock = 'Top'
        $urlBox = Add-PSTermField $grid 'NetBox address' (New-PSTermTextField $values.Url) $theme -Tip 'The address of your NetBox, for example https://netbox.example.com (without /api).' -Tips $tips
        $tokenPanel = New-PSTermPasswordField -Value $values.Token
        [void](Add-PSTermField $grid 'API token' $tokenPanel $theme -Tip 'A NetBox API token with read access to devices. It is sent only to the address above.' -Tips $tips)
        $tokenBox = $tokenPanel.Tag
        $queryBox = Add-PSTermField $grid 'Filter' (New-PSTermTextField $values.Query) $theme -Tip 'Optional, as NetBox writes it in a URL: site=ams1&role=switch&status=active. Empty reads every device.' -Tips $tips
        $groupBox = Add-PSTermField $grid 'Subfolders by' (New-PSTermComboField -Items @($groups.Keys) -Value (@($groups.Keys | Where-Object { $groups[$_] -eq $values.Group })[0])) $theme -Tip 'Sort the devices into a folder per site, per role, or per site and then role.' -Tips $tips
        $folderBox = Add-PSTermField $grid 'Into folder' (New-PSTermComboField -Items (Get-PSTermAllFolderPaths -Store $State.Store) -Value $values.Folder -Editable) $theme -Tip 'The folder the devices go into. A new name creates it.' -Tips $tips
        $rememberBox = Add-PSTermField $grid '' (New-PSTermCheckField 'Remember address and token (encrypted)' $remembered) $theme -Tip 'Keeps them in the same encrypted store as passwords, so the next import needs only a click. Uncheck to forget them.' -Tips $tips

        $hint = New-Object System.Windows.Forms.Label
        $hint.Dock = 'Fill'
        $hint.ForeColor = $theme.TextMuted; $hint.Tag = 'muted'
        $hint.Text = "Devices are connected to by their primary IP address (IPv4, then IPv6, then out-of-band); a device without one is skipped. SSH is assumed, and no passwords are imported."
        $shell.Body.Controls.Add($hint)
        $shell.Body.Controls.Add($grid)

        $answer = Show-PSTermDialogShell -Shell $shell -State $State
        if ($answer -ne [System.Windows.Forms.DialogResult]::OK) { return }

        $values.Url = $urlBox.Text.Trim(); $values.Token = $tokenBox.Text.Trim(); $values.Query = $queryBox.Text.Trim()
        $values.Group = $groups[[string]$groupBox.SelectedItem]; $values.Folder = $folderBox.Text.Trim()
        $remembered = [bool]$rememberBox.Checked

        $insecure = $false
        if ($values.Url -match '^(?i)http://') {
            $ask = Show-PSTermMessage -Theme $theme -Owner $State.Form -Title 'Import from NetBox' -Buttons YesNo -Level Warning -Message (
                "This address starts with http://, so the API token would travel over the network readable by anyone on the way.`r`n`r`nSend it anyway?")
            if ($ask -ne 'Yes') { continue }
            $insecure = $true
        }

        $devices = $null
        $previous = $State.Form.Cursor
        $State.Form.Cursor = [System.Windows.Forms.Cursors]::WaitCursor
        try { $devices = @(Get-PSTermNetBoxDevices -Url $values.Url -Token $values.Token -Query $values.Query -AllowInsecure:$insecure) }
        catch {
            $State.Form.Cursor = $previous
            [void](Show-PSTermMessage -Theme $theme -Owner $State.Form -Title 'Import from NetBox' -Level Danger -Message $_.Exception.Message)
            continue
        }
        $State.Form.Cursor = $previous

        if ($remembered) {
            [void](Set-PSTermSecret -Root $State.Root -Key 'netbox.url' -Value $values.Url)
            [void](Set-PSTermSecret -Root $State.Root -Key 'netbox.token' -Value $values.Token)
        }
        elseif (-not (Test-PSTermSecretUnreadable -Root $State.Root -Key 'netbox.token')) {
            Remove-PSTermSecret -Root $State.Root -Key 'netbox.url'
            Remove-PSTermSecret -Root $State.Root -Key 'netbox.token'
        }

        $result = ConvertFrom-PSTermNetBoxDevices -Devices $devices -BaseFolder $values.Folder -GroupBy $values.Group
        Complete-PSTermInventoryImport -State $State -Source 'NetBox' -Result $result -Note "NetBox sent $(Format-PSTermCount $devices.Count 'device')."
        return
    }
}

function Show-PSTermBackupCompare {
    <#
    .SYNOPSIS
        Compare two saved copies of a device's configuration (the ones the Config backup plugin writes) and show what
        changed, block by block.
    #>
    param([Parameter(Mandatory)]$State, [string]$Folder = '')

    $theme = $State.Theme
    if (-not $Folder) { $Folder = Join-Path ([Environment]::GetFolderPath('MyDocuments')) 'PSTerm Backups' }
    $shell = New-PSTermDialogShell -State $State -Title 'Compare backups' -Width 800 -Height 640 -OkText 'Close' -NoCancel
    $tips = $shell.Tips
    $scale = $shell.Scale

    # The folder with a Browse button beside it.
    $folderPanel = New-Object System.Windows.Forms.TableLayoutPanel
    $folderPanel.ColumnCount = 2; $folderPanel.RowCount = 1; $folderPanel.Margin = New-Object System.Windows.Forms.Padding(0)
    $probe = New-Object System.Windows.Forms.TextBox; $probe.Font = New-PSTermFont; $folderPanel.Height = $probe.PreferredHeight; $probe.Dispose()
    [void]$folderPanel.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle('Percent', 100)))
    [void]$folderPanel.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle('AutoSize')))
    [void]$folderPanel.RowStyles.Add((New-Object System.Windows.Forms.RowStyle('Percent', 100)))
    $folderBox = New-Object System.Windows.Forms.TextBox
    $folderBox.Text = $Folder; $folderBox.Dock = 'Fill'; $folderBox.AutoSize = $false; $folderBox.Margin = New-Object System.Windows.Forms.Padding(0, 0, 4, 0)
    $browse = New-Object System.Windows.Forms.Button
    $browse.Text = 'Browse...'; $browse.Dock = 'Fill'; $browse.Width = [int]((New-PSTermFont).Height * 6); $browse.Margin = New-Object System.Windows.Forms.Padding(0); $browse.TabStop = $false
    $folderPanel.Controls.Add($folderBox, 0, 0); $folderPanel.Controls.Add($browse, 1, 0)
    $folderPanel.Tag = $folderBox
    $tips.SetTip($browse, 'Choose the folder the Config backup plugin saved its copies in.')

    $grid = New-PSTermFieldGrid
    $grid.Dock = 'Top'
    [void](Add-PSTermField $grid 'Backups in' $folderPanel $theme -Tip 'The folder the copies are in: a subfolder per device. The Config backup plugin writes them (by default to PSTerm Backups in your Documents folder).' -Tips $tips)
    $deviceBox = Add-PSTermField $grid 'Device' (New-PSTermComboField -Items @() -Value '') $theme -Tip 'The device whose saved copies to compare.' -Tips $tips
    $oldBox = Add-PSTermField $grid 'Older copy' (New-PSTermComboField -Items @() -Value '') $theme -Tip 'The copy to compare from.' -Tips $tips
    $newBox = Add-PSTermField $grid 'Newer copy' (New-PSTermComboField -Items @() -Value '') $theme -Tip 'The copy to compare to. Lines only in this one are added (+), lines only in the older one are removed (-).' -Tips $tips

    # A read-only box without scroll bars: a system scroll bar would be white in a dark dialog (the mouse wheel and the keys scroll it).
    $view = New-Object System.Windows.Forms.TextBox
    $view.Multiline = $true; $view.ReadOnly = $true; $view.WordWrap = $false; $view.ScrollBars = 'None'; $view.BorderStyle = 'None'
    $view.Dock = 'Fill'; $view.Font = New-PSTermMonospaceFont -Family 'Consolas' -Size 9.5
    $tips.SetTip($view, 'The differences, each with the block it is in. + was added, - was removed.')
    $summary = New-Object System.Windows.Forms.Label
    $summary.Dock = 'Bottom'; $summary.Height = [int]((New-PSTermFont).Height * 1.9); $summary.ForeColor = $theme.TextMuted; $summary.Tag = 'muted'

    $copy = New-Object System.Windows.Forms.Button
    $copy.Text = 'Copy'; $copy.Width = [int](96 * $scale); $copy.Height = $shell.RowHeight
    $shell.Flow.Controls.Add($copy)
    $tips.SetTip($copy, 'Copy the differences to the clipboard.')

    $shell.Body.Controls.Add($view)
    $shell.Body.Controls.Add($summary)
    $shell.Body.Controls.Add($grid)

    # The handlers share one table: a closure copies variables, not what they point at.
    $ui = @{ Copies = @{}; Loading = $false }
    $fill = {
        param($combo, $items, $select)
        $combo.Items.Clear(); foreach ($i in $items) { [void]$combo.Items.Add([string]$i) }
        if ($combo.Items.Count -gt 0) { $combo.SelectedIndex = [Math]::Min([Math]::Max($select, 0), $combo.Items.Count - 1) }
    }
    $compare = {
        if ($ui.Loading) { return }
        $old = $ui.Copies[[string]$oldBox.SelectedItem]; $new = $ui.Copies[[string]$newBox.SelectedItem]
        if (-not $old -or -not $new) { return }
        if ($old -eq $new) { $view.Text = ''; $summary.Text = 'Choose two different copies.'; return }
        try {
            $r = Compare-PSTermBackupCopy -OldPath $old -NewPath $new
            $view.Text = $(if ($r.DiffText) { $r.DiffText } else { 'No differences.' })
            $summary.Text = $(if ($r.Added + $r.Removed -eq 0) { 'The two copies are the same (clock stamps and byte counts are ignored).' } else { "$(Format-PSTermCount $r.Added 'line') added, $($r.Removed) removed, in $(Format-PSTermCount $r.Blocks 'block')." })
        }
        catch { $view.Text = ''; $summary.Text = $_.Exception.Message }
    }.GetNewClosure()
    $loadCopies = {
        $ui.Loading = $true
        try {
            $ui.Copies = @{}
            $copies = @(Get-PSTermBackupCopy -Folder $folderBox.Text.Trim() -Device ([string]$deviceBox.SelectedItem))
            foreach ($c in $copies) { $ui.Copies[$c.Label] = $c.Path }
            & $fill $newBox @($copies | ForEach-Object { $_.Label }) 0
            & $fill $oldBox @($copies | ForEach-Object { $_.Label }) 1
        }
        finally { $ui.Loading = $false }
        & $compare
    }.GetNewClosure()
    $loadDevices = {
        $devices = @(Get-PSTermBackupDevice -Folder $folderBox.Text.Trim())
        $ui.Loading = $true
        try {
            & $fill $deviceBox @($devices | ForEach-Object { $_.Name }) 0
            if ($devices.Count -eq 0) { $oldBox.Items.Clear(); $newBox.Items.Clear(); $ui.Copies = @{}; $view.Text = '' }
        }
        finally { $ui.Loading = $false }
        if ($devices.Count -eq 0) { $summary.Text = 'There are no saved copies in this folder. The Config backup plugin makes them.'; return }
        & $loadCopies
    }.GetNewClosure()

    $deviceBox.Add_SelectedIndexChanged({ if (-not $ui.Loading) { & $loadCopies } }.GetNewClosure())
    $oldBox.Add_SelectedIndexChanged($compare)
    $newBox.Add_SelectedIndexChanged($compare)
    $folderBox.Add_Leave({ & $loadDevices }.GetNewClosure())
    $folderBox.Add_KeyDown({ param($sender, $e) if ($e.KeyCode -eq 'Return') { $e.SuppressKeyPress = $true; & $loadDevices } }.GetNewClosure())
    $browse.Add_Click({
        $path = Select-PSTermFolder -Owner $shell.Form -Title 'Folder with saved configurations (a subfolder per device)' -Current $folderBox.Text.Trim()
        if ($path) { $folderBox.Text = $path; & $loadDevices }
    }.GetNewClosure())
    $copy.Add_Click({ if ($view.Text) { try { [System.Windows.Forms.Clipboard]::SetText($view.Text) } catch { } } }.GetNewClosure())
    $shell.Form.Add_Shown({ & $loadDevices }.GetNewClosure())

    [void](Show-PSTermDialogShell -Shell $shell -State $State)
}

function Invoke-PSTermExportSessions {
    <#
    .SYNOPSIS
        Save connections to a PSTerm session file for backup or sharing.
    .PARAMETER Scope
        All, or Folder / Profile with -Target.
    #>
    param(
        [Parameter(Mandatory)]$State,
        [ValidateSet('All', 'Folder', 'Profile', 'Selection')][string]$Scope = 'All',
        [string]$Target = '',
        # With -Scope Selection: the connections to save.
        [string[]]$Ids = @()
    )

    $profiles = @($State.Store.profiles)
    $folders = @()
    $name = 'psterm-sessions'

    switch ($Scope) {
        'Folder' {
            $profiles = @($profiles | Where-Object { $_.folder -eq $Target -or (Test-PSTermPathBelow -Path ([string]$_.folder) -Parent $Target) })
            $folders = @($Target)
            $name = ($Target -replace '[\\/:*?"<>|]', '-')
        }
        'Selection' {
            $profiles = @($Ids | ForEach-Object { Get-PSTermProfileById -Store $State.Store -Id $_ } | Where-Object { $_ })
            if ($profiles.Count -eq 0) { return }
            $name = 'psterm-selection'
        }
        'Profile' {
            $profile = Get-PSTermProfileById -Store $State.Store -Id $Target
            if (-not $profile) { return }
            $profiles = @($profile)
            $name = ([string]$profile.name -replace '[\\/:*?"<>|]', '-')
        }
    }

    $picker = New-Object System.Windows.Forms.SaveFileDialog
    $picker.Title = 'Export connections'
    $picker.Filter = 'PSTerm sessions (*.psterm)|*.psterm|All files (*.*)|*.*'
    $picker.FileName = $name
    $picker.DefaultExt = 'psterm'
    if ($picker.ShowDialog($State.Form) -ne [System.Windows.Forms.DialogResult]::OK) { return }

    try {
        $count = Export-PSTermSessions -Store $State.Store -Path $picker.FileName -Profiles $profiles -FolderPaths $folders
        Set-PSTermStatusMessage -State $State -Message "Exported $(Format-PSTermCount $count 'connection') to $($picker.FileName). Passwords are not included."
    }
    catch {
        [void](Show-PSTermMessage -Theme $State.Theme -Owner $State.Form -Title 'Export' -Level Danger -Message "The file could not be written.`r`n`r`n$($_.Exception.Message)")
    }
}

function Invoke-PSTermImportSessions {
    param([Parameter(Mandatory)]$State, [string]$Path = '')

    if (-not $Path) {
        $picker = New-Object System.Windows.Forms.OpenFileDialog
        $picker.Title = 'Import connections'
        $picker.Filter = 'PSTerm sessions (*.psterm)|*.psterm|All files (*.*)|*.*'
        if ($picker.ShowDialog($State.Form) -ne [System.Windows.Forms.DialogResult]::OK) { return }
        $Path = $picker.FileName
    }

    try { $imported = Import-PSTermSessions -Path $Path }
    catch {
        [void](Show-PSTermMessage -Theme $State.Theme -Owner $State.Form -Title 'Import' -Level Danger -Message $_.Exception.Message)
        return
    }

    $folders = @($imported.Folders)
    if (@($imported.Profiles).Count -gt 0) {
        $target = Select-PSTermImportFolder -State $State -Source ([System.IO.Path]::GetFileName($Path)) -Default '(top level)' -Profiles $imported.Profiles
        if (-not $target) { return }
        Set-PSTermImportFolder -Profiles $imported.Profiles -To $target.Folder -Flatten:$target.Flatten
        # The file's folders (with their settings) move along, or go when everything is put into one folder.
        # Assigned in each branch: $(...) turns an empty list into $null, which the merge then read as a folder.
        if ($target.Flatten) { $folders = @() }
        else { $folders = @(foreach ($record in $folders) { $record.path = Join-PSTermFolderPath -Segments (@(Split-PSTermFolderPath -Path $target.Folder) + @(Split-PSTermFolderPath -Path ([string]$record.path))); $record }) }
    }
    Update-PSTermFromDisk -State $State -Now
    $added = Merge-PSTermImportedSessions -Store $State.Store -Profiles $imported.Profiles -Folders $folders
    Save-PSTermProfiles -Root $State.Root -Store $State.Store
    Update-PSTermTree -State $State
    $skipped = @($imported.Profiles).Count - $added
    Set-PSTermStatusMessage -State $State -Message "Imported $(Format-PSTermCount $added 'connection')$(if ($skipped -gt 0) { "; $skipped already existed and $(if ($skipped -eq 1) { 'was' } else { 'were' }) skipped" }). Passwords are not part of a session file, so set them again if needed."
    if (@($imported.Left).Count -gt 0) {
        [void](Show-PSTermMessage -Theme $State.Theme -Owner $State.Form -Title 'Import' -Level Warning -Message (
            "Some settings in the file were not taken over, because they run commands, reach files or use stored passwords on this computer:`r`n`r`n" +
            ((@($imported.Left) | ForEach-Object { "  - $_" }) -join "`r`n") +
            "`r`n`r`nSet them again in the connection's own settings if you want them and trust the file."))
    }
}

# =============================================================================
# Change several connections at once
# =============================================================================

function Show-PSTermBulkEdit {
    <#
    .SYNOPSIS
        One window to change settings on many connections. Each setting has a tick: only the ticked ones are
        written, so everything else on every connection stays as it is.
    .OUTPUTS
        $true when something was changed.
    #>
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)][string[]]$Ids)

    $profiles = @($Ids | ForEach-Object { Get-PSTermProfileById -Store $State.Store -Id $_ } | Where-Object { $_ })
    if ($profiles.Count -eq 0) { return $false }
    $choices = @(Get-PSTermBulkChoices)
    $scale = Get-PSTermScale -Control $State.Form
    $room = [int]([System.Windows.Forms.Screen]::FromControl($State.Form).WorkingArea.Height * 0.92 / $scale)
    $title = "Change $($profiles.Count) connection$(if ($profiles.Count -ne 1) { 's' })"
    $shell = New-PSTermDialogShell -State $State -Title $title -Width 640 -Height ([Math]::Min(150 + 38 * $choices.Count, $room)) -OkText 'Change' -CancelText 'Cancel'
    $shell.Ok.Width = [int](110 * $scale)

    $intro = New-Object System.Windows.Forms.Label
    $intro.Text = "Check what to change. Only the checked settings are written to the $($profiles.Count) connection$(if ($profiles.Count -ne 1) { 's' }); every other setting stays as it is. A setting that does not fit a connection (a port on a serial line) leaves that one alone."
    $intro.Dock = 'Top'
    $intro.AutoSize = $false
    $intro.Height = [int]((New-PSTermFont).Height * 3.6)

    $grid = New-Object System.Windows.Forms.TableLayoutPanel
    $grid.Dock = 'Top'
    $grid.AutoSize = $true
    $grid.AutoSizeMode = 'GrowAndShrink'
    $grid.ColumnCount = 2
    [void]$grid.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle('AutoSize')))
    [void]$grid.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle('Percent', 100)))
    $grid.SuspendLayout()

    $credentials = @($State.Store.credentials)
    $drivers = @(Get-PSTermDriverList -Root $State.Root)
    $folderPaths = @(Get-PSTermAllFolderPaths -Store $State.Store)

    # Per setting: how to make its field, what text it shows for a stored value, and how to read the value back.
    $rows = New-Object System.Collections.Generic.List[object]
    foreach ($choice in $choices) {
        $key = [string]$choice[0]
        $caption = [string]$choice[1]
        $fits = @($profiles | Where-Object { [string]$_.type -in @(([string]$choice[2]) -split ',') })
        $values = @($fits | ForEach-Object { [string](Get-PSTermBulkValue -Profile $_ -Key $key) } | Select-Object -Unique)
        $same = ($values.Count -eq 1)
        $current = $(if ($same) { $values[0] } else { '' })

        # Items for a drop-down, as display text; Map turns the text back into the stored value.
        $items = $null
        $map = $null
        $editable = $false
        switch ($key) {
            'folder' { $items = @('(top level)') + $folderPaths; $map = @{ '(top level)' = '' } }
            'loginCredentialId' {
                $items = @('(none)'); $map = @{ '(none)' = '' }
                foreach ($c in $credentials) {
                    $text = $(if ($c.username) { "$($c.name)  ($($c.username))" } else { "$($c.name)  (password only)" })
                    $items += $text; $map[$text] = [string]$c.id
                }
            }
            'autoAcceptHostKey' { $items = @('On', 'Off') }
            'autoReconnect' { $items = @('On', 'Off') }
            'devicePreset' {
                $items = @('(default: Cisco IOS / IOS XE)'); $map = @{ '(default: Cisco IOS / IOS XE)' = '' }
                foreach ($d in $drivers) { $items += [string]$d.Description; $map[[string]$d.Description] = [string]$d.Name }
            }
            'mark' { $items = @('(none)', 'Red', 'Orange', 'Yellow', 'Green', 'Blue', 'Purple', 'Gray'); $map = @{ '(none)' = ''; 'Gray' = 'Grey' } }
            'scheme' { $items = @('(default)') + @(Get-PSTermTerminalSchemeNames); $map = @{ '(default)' = '' } }
            'logging' { $items = @('On', 'Off', 'Like the folder'); $map = @{ 'Like the folder' = 'Folder' } }
        }
        if ($items) {
            $shown = $current
            if ($map) { foreach ($k in $map.Keys) { if ([string]$map[$k] -eq $current) { $shown = [string]$k } } }
            $control = New-PSTermComboField -Items $items -Value $shown
        }
        else { $control = New-PSTermTextField -Value $current }

        $note = $(if ($fits.Count -lt $profiles.Count) { "   ($($fits.Count) of $($profiles.Count) fit)" } else { '' })
        $tick = New-PSTermCheckField "$caption$note" $false
        $tick.Anchor = 'Left'
        $tick.Margin = New-Object System.Windows.Forms.Padding(3, 4, 12, 4)
        $control.Margin = New-Object System.Windows.Forms.Padding(3, 4, 3, 4)
        $control.Dock = 'Fill'
        $control.Enabled = $false
        if ($fits.Count -eq 0) { $tick.Enabled = $false }
        $tick.Add_CheckedChanged({ $control.Enabled = $tick.Checked }.GetNewClosure())
        $control.AccessibleName = $caption

        $row = $grid.RowCount
        $grid.RowCount = $row + 1
        [void]$grid.RowStyles.Add((New-Object System.Windows.Forms.RowStyle('AutoSize')))
        $grid.Controls.Add($tick, 0, $row)
        $grid.Controls.Add($control, 1, $row)
        $hint = $(if ($same -or $fits.Count -eq 0) { '' } else { ' They differ now.' })
        $shell.Tips.SetTip($control, "Sets '$caption' on every connection it fits.$hint")
        $shell.Tips.SetTip($tick, "Check to change '$caption' on all of them.$hint")
        $rows.Add([pscustomobject]@{ Key = $key; Caption = $caption; Tick = $tick; Control = $control; Map = $map })
    }
    $grid.ResumeLayout($true)
    $shell.Body.Controls.Add($grid)
    $shell.Body.Controls.Add($intro)

    $read = {
        param($row)
        $text = $(if ($row.Control -is [System.Windows.Forms.ComboBox]) { [string]$row.Control.SelectedItem } else { $row.Control.Text.Trim() })
        if ($row.Map -and $row.Map.ContainsKey($text)) { return [string]$row.Map[$text] }
        $text
    }
    # A port that is not a port is told about before anything is written.
    $shell.Form.Add_FormClosing({
        param($sender, $e)
        if ($sender.DialogResult -ne [System.Windows.Forms.DialogResult]::OK) { return }
        foreach ($row in $rows) {
            if ($row.Key -eq 'port' -and $row.Tick.Checked) {
                $port = 0
                if (-not [int]::TryParse((& $read $row), [ref]$port) -or $port -lt 1 -or $port -gt 65535) {
                    $e.Cancel = $true
                    [void](Show-PSTermMessage -Theme $State.Theme -Owner $sender -Title 'Port' -Level Warning -Message 'A port is a number from 1 to 65535.')
                }
            }
        }
    }.GetNewClosure())

    $result = Show-PSTermDialogShell -Shell $shell -State $State
    if ($result -ne [System.Windows.Forms.DialogResult]::OK) { return $false }

    $changes = @{}
    foreach ($row in $rows) { if ($row.Tick.Checked) { $changes[$row.Key] = (& $read $row) } }
    if ($changes.Count -eq 0) { Set-PSTermStatusMessage -State $State -Message 'Nothing was checked, so nothing was changed.'; return $false }

    $count = Set-PSTermProfilesBulk -Store $State.Store -Ids $Ids -Changes $changes
    Save-PSTermProfiles -Root $State.Root -Store $State.Store
    Update-PSTermTree -State $State
    $names = @($rows | Where-Object { $_.Tick.Checked } | ForEach-Object { $_.Caption.ToLowerInvariant() })
    Set-PSTermStatusMessage -State $State -Message "Changed $($names -join ', ') on $count connection$(if ($count -ne 1) { 's' })."
    $true
}

# =============================================================================
# Master password
# =============================================================================

function Show-PSTermMasterPassword {
    <#
    .SYNOPSIS
        Set, enter, change or remove the master password that lets other PCs read the saved passwords.
    #>
    param([Parameter(Mandatory)]$State, $Owner)

    $theme = $State.Theme
    $title = 'Master password'
    $mode = Get-PSTermVaultState -Root $State.Root
    $text = @{
        None     = "Saved passwords can only be read on this PC. With a master password, every PC that uses the same profile folder (Menu > Settings) can read them, and asks for it once.`r`n`r`nChoose a long one that you use nowhere else. It cannot be recovered."
        Locked   = 'The passwords in this profile folder are protected by a master password. Enter it to use them on this PC. You are asked only once.'
        Unlocked = 'The master password is on and this PC is unlocked. To change it, enter a new one; the other PCs then ask for the new one once.'
    }[$mode]
    $okText = @{ None = 'Turn on'; Locked = 'Unlock'; Unlocked = 'Change' }[$mode]
    $cancelText = @{ None = 'Cancel'; Locked = 'Later'; Unlocked = 'Close' }[$mode]
    $height = @{ None = 220; Locked = 195; Unlocked = 225 }[$mode]
    $shell = New-PSTermDialogShell -State $State -Title $title -Width 540 -Height $height -OkText $okText -CancelText $cancelText
    $scale = $shell.Scale

    $grid = New-PSTermFieldGrid
    $grid.Dock = 'Top'
    $first = New-PSTermPasswordField -Tips $shell.Tips
    $second = New-PSTermPasswordField -Tips $shell.Tips
    if ($mode -eq 'Locked') {
        [void](Add-PSTermField $grid 'Master password' $first $theme -Tips $shell.Tips -Tip 'The one set on the PC where this profile folder was first protected.')
    }
    else {
        [void](Add-PSTermField $grid 'New password' $first $theme -Tips $shell.Tips -Tip 'At least 8 characters. Anyone who gets a copy of the profile folder can try passwords against it, so longer is much better.')
        [void](Add-PSTermField $grid 'Repeat' $second $theme -Tips $shell.Tips -Tip 'The same once more, because a typing mistake could not be undone.')
    }

    $note = New-PSTermLabel -Text $text -Theme $theme
    $note.ForeColor = $theme.TextMuted
    $note.Tag = 'muted'
    $note.Dock = 'Top'
    $note.MaximumSize = New-Object System.Drawing.Size([int](505 * $scale), 0)
    $note.Padding = New-Object System.Windows.Forms.Padding(0, 0, 0, [int](6 * $scale))

    $done = @{ Message = ''; Warning = '' }
    $extra = New-Object System.Windows.Forms.FlowLayoutPanel
    $extra.Dock = 'Top'
    $extra.Height = $shell.RowHeight + [int](12 * $scale)
    $extra.Padding = New-Object System.Windows.Forms.Padding(8, 4, 0, 0)
    $addButton = {
        param($caption, $tip)
        $button = New-Object System.Windows.Forms.Button
        $button.Text = $caption
        $button.Width = [int](150 * $scale); $button.Height = $shell.RowHeight
        $shell.Tips.SetTip($button, $tip)
        $extra.Controls.Add($button)
        $button
    }
    if ($mode -eq 'Unlocked') {
        $forget = & $addButton 'Forget on this PC' 'This PC asks for the master password again. Nothing changes for the others.'
        $forget.Add_Click({
            Lock-PSTermVault -Root $State.Root
            $done.Message = 'This PC forgot the master password.'
            $shell.Form.DialogResult = 'Cancel'
        }.GetNewClosure())
        $off = & $addButton 'Turn off...' 'No master password any more: the saved passwords can be read on this PC only.'
        $off.Add_Click({
            $answer = Show-PSTermMessage -Theme $theme -Owner $shell.Form -Title $title -Buttons YesNo -Level Warning -Message "Turn the master password off?`r`n`r`nThe saved passwords stay readable on this PC. Other PCs that use this profile folder can no longer read them."
            if ($answer -ne 'Yes') { return }
            Disable-PSTermVault -Root $State.Root
            $done.Message = 'Master password turned off.'
            $shell.Form.DialogResult = 'Cancel'
        }.GetNewClosure())
    }
    elseif ($mode -eq 'Locked') {
        $lost = & $addButton 'Forgot it...' 'Start over without the master password. The passwords saved under it are lost.'
        $lost.Add_Click({
            $answer = Show-PSTermMessage -Theme $theme -Owner $shell.Form -Title $title -Buttons YesNo -Level Warning -Message "Remove the master password and every password saved under it?`r`n`r`nThey cannot be brought back, for this PC and for every other one that uses this profile folder. Connections, folders and credentials stay; their passwords have to be typed in again."
            if ($answer -ne 'Yes') { return }
            $count = Remove-PSTermVault -Root $State.Root
            $done.Message = "Master password removed, together with $(Format-PSTermCount $count 'saved password')."
            $shell.Form.DialogResult = 'Cancel'
        }.GetNewClosure())
    }

    if ($extra.Controls.Count) { $shell.Body.Controls.Add($extra) }
    $shell.Body.Controls.Add($grid)
    $shell.Body.Controls.Add($note)
    $shell.Form.Add_Shown({ [void]$first.Tag.Focus() }.GetNewClosure())

    $shell.Form.Add_FormClosing({
        param($sender, $e)
        if ($sender.DialogResult -ne 'OK') { return }
        $password = [string]$first.Tag.Text
        $problem = ''
        if ($mode -ne 'Locked') {
            if ($password.Length -lt 8) { $problem = 'Use at least 8 characters.' }
            elseif ($password -cne [string]$second.Tag.Text) { $problem = 'The two entries are not the same.' }
        }
        if (-not $problem) {
            [System.Windows.Forms.Cursor]::Current = [System.Windows.Forms.Cursors]::WaitCursor
            try {
                if ($mode -eq 'Locked') {
                    if (Unlock-PSTermVault -Root $State.Root -Password $password) { $done.Message = 'Unlocked: the saved passwords can be used on this PC.' }
                    else { $problem = 'That is not the master password of this profile folder.' }
                }
                else {
                    $result = Enable-PSTermVault -Root $State.Root -Password $password
                    $done.Message = if ($mode -eq 'None') { 'Master password set.' } else { 'Master password changed.' }
                    if ($result.Unreadable) {
                        $done.Warning = "$(Format-PSTermCount $result.Unreadable 'saved password') cannot be read on this PC and $(if ($result.Unreadable -eq 1) { 'is' } else { 'are' }) not covered yet.`r`n`r`nStart PSTerm on the PC that saved $(if ($result.Unreadable -eq 1) { 'it' } else { 'them' }) and enter the master password there, or type $(if ($result.Unreadable -eq 1) { 'it' } else { 'them' }) in again."
                    }
                }
            }
            catch { $problem = $_.Exception.Message }
            finally { [System.Windows.Forms.Cursor]::Current = [System.Windows.Forms.Cursors]::Default }
        }
        if ($problem) {
            $e.Cancel = $true
            $sender.DialogResult = 'None'
            [void](Show-PSTermMessage -Theme $theme -Owner $sender -Title $title -Level Warning -Message $problem)
        }
    }.GetNewClosure())

    [void](Show-PSTermDialogShell -Shell $shell -State $State -Owner $Owner)
    if ($done.Message) { Set-PSTermStatusMessage -State $State -Message $done.Message }
    if ($done.Warning) { [void](Show-PSTermMessage -Theme $theme -Owner $(if ($Owner) { $Owner } else { $State.Form }) -Title $title -Level Warning -Message $done.Warning) }
}

function Request-PSTermUnlock {
    <#
    .SYNOPSIS
        At start, and after changing the profile folder: ask for the master password if this PC does not
        have it yet, or move passwords saved only for this PC under it.
    #>
    param([Parameter(Mandatory)]$State)

    try {
        switch (Get-PSTermVaultState -Root $State.Root) {
            'Locked' { Show-PSTermMasterPassword -State $State }
            'Unlocked' { [void](Update-PSTermVaultEntries -Root $State.Root) }
        }
    }
    catch { Set-PSTermStatusMessage -State $State -Message "The saved passwords could not be opened: $($_.Exception.Message)" -Level Warning }
}

# =============================================================================
# Settings
# =============================================================================

function Switch-PSTermProfileFolder {
    <#
    .SYNOPSIS
        Move PSTerm to another profile folder while it is running.
    .PARAMETER Copy
        Take the connections, credentials, settings and snippets along (what the folder lacks).
    #>
    param([Parameter(Mandatory)]$State, [AllowEmptyString()][string]$Folder = '', [switch]$Copy,
        # The name it has in Menu > Profile; a folder not on that list yet is added with this one (or its own name).
        [string]$Name = '')

    $old = Get-PSTermProfileFolder -Root $State.Root
    $default = Join-Path $State.Root 'Profiles'
    $text = $Folder.Trim().Trim('"')
    $new = if ($text) { [System.IO.Path]::Combine($State.Root, [System.Environment]::ExpandEnvironmentVariables($text)) } else { $default }
    # The workspaces belong to the folder being left too: back to the standard tabs.
    if (Get-PSTermWorkspaceId -State $State) { Switch-PSTermWorkspaceView -State $State -Id '' }
    # What is folded and how wide the list is belong to the folder being left.
    Save-PSTermWindowLayout -State $State
    if (-not (Test-Path -LiteralPath $new)) { New-Item -ItemType Directory -Path $new -Force -ErrorAction Stop | Out-Null }
    if ($Copy) { Copy-PSTermProfileFiles -From $old -To $new }
    # A list that cannot be opened is found out about before anything is switched over to it.
    $list = Join-Path $new 'profiles.json'
    if (Test-Path -LiteralPath $list) { [void](Read-PSTermFileText -Path $list) }
    Set-PSTermProfileFolder -Root $State.Root -Folder $(if ($new.TrimEnd('\') -eq $default.TrimEnd('\')) { '' } else { $text })
    # Every folder used is on the list in Menu > Profile, to come back to in one click.
    $saved = @(Get-PSTermProfileList -Root $State.Root -Saved -WarningAction SilentlyContinue | Where-Object { $_.Folder })
    if ($text -and -not ($saved | Where-Object { (Resolve-PSTermProfileFolderText -Root $State.Root -Folder $_.Folder).TrimEnd('\') -eq $new.TrimEnd('\') })) {
        try { Save-PSTermProfileList -Root $State.Root -List ($saved + [pscustomobject]@{ Name = $(if ($Name) { $Name } else { Split-Path -Leaf $new }); Folder = $text }) } catch { }
    }
    $State.ProfileName = Get-PSTermProfileName -Root $State.Root

    # Everything held in memory is read again, so nothing from the old folder is saved into the new one.
    $State.Store = Import-PSTermProfiles -Root $State.Root
    $settings = Import-PSTermSettings -Root $State.Root
    $State.Collapsed.Clear()
    foreach ($tag in @($settings.collapsedFolders)) { if ($tag) { $State.Collapsed[[string]$tag] = $true } }
    $State.Theme = New-PSTermChromeTheme -Mode $settings.theme -Settings $settings
    Set-PSTermToolbar -State $State -Settings $settings
    Set-PSTermWorkspaceSidebar -State $State -Visible ([bool]$settings.workspaceSidebar)
    # The keys and the split view of the profile switched to, not the one left.
    $State.KeyMap = $null
    $layout = $(if (Get-PSTermLayoutSpec -Layout ([string]$settings.paneLayout)) { [string]$settings.paneLayout } else { 'Single' })
    if ($State.PSObject.Properties['PaneHost'] -and $State.PaneHost -and [string]$State.PaneHost.LayoutSpec -ne (Get-PSTermLayoutSpec -Layout $layout)) { Set-PSTermPaneLayout -State $State -Layout $layout -NoSave }
    Apply-PSTermTheme -State $State
    Update-PSTermTree -State $State
    Update-PSTermHighlights -State $State
    Update-PSTermSnippetBar -State $State
    Update-PSTermStatus -State $State
    Set-PSTermStatusMessage -State $State -Message "Profile$(if ($State.ProfileName) { " '$($State.ProfileName)'" }): $new"
}

function Set-PSTermNewProfileFolder {
    <#
    .SYNOPSIS
        Move to the profile folder typed into Settings, asking whether the files go along.
    #>
    param([Parameter(Mandatory)]$State, [AllowEmptyString()][string]$Folder = '', [string]$Name = '',
        # From Menu > Profile: a folder that holds connections is switched to without a word.
        [switch]$Quiet)

    $theme = $State.Theme
    $current = Get-PSTermProfileFolder -Root $State.Root
    $text = $Folder.Trim().Trim('"')
    $new = if ($text) { [System.IO.Path]::Combine($State.Root, [System.Environment]::ExpandEnvironmentVariables($text)) } else { Join-Path $State.Root 'Profiles' }
    if ($new.TrimEnd('\') -eq $current.TrimEnd('\')) { return }

    $copy = $false
    if (Test-Path -LiteralPath (Join-Path $new 'profiles.json')) {
        if (-not $Quiet) { [void](Show-PSTermMessage -Theme $theme -Owner $State.Form -Title 'Profile folder' -Message "That folder already holds connections, and PSTerm switches to them.`r`n`r`nThe ones you have now stay in:`r`n$current") }
    }
    else {
        $copy = (Show-PSTermMessage -Theme $theme -Owner $State.Form -Title 'Profile folder' -Buttons YesNo -Message "Copy your connections, saved credentials, settings and snippets to the new folder?`r`n`r`nNo: start there with an empty list. Either way the files stay where they are now too.") -eq 'Yes'
    }
    try { Switch-PSTermProfileFolder -State $State -Folder $text -Copy:$copy -Name $Name }
    catch {
        [void](Show-PSTermMessage -Theme $theme -Owner $State.Form -Title 'Profile folder' -Level Warning -Message "That folder cannot be used:`r`n$($_.Exception.Message)")
        return
    }
    Request-PSTermUnlock -State $State
}

function Show-PSTermColorPicker {
    <#
    .SYNOPSIS
        Pick a colour: on the wheel, by its numbers, or from the ready ones.
    .OUTPUTS
        '#RRGGBB', '' for "none of my own", or $null when cancelled.
    #>
    param([Parameter(Mandatory)]$State, $Owner, [string]$Title = 'Color', [AllowEmptyString()][string]$Value = '')

    $shell = New-PSTermDialogShell -State $State -Title $Title -Width 460 -Height 440 -OkText 'OK'
    $scale = $shell.Scale
    $theme = $State.Theme

    $colours = @(
        '#000000', '#12141A', '#1E1E1E', '#2B2B2B', '#555555', '#888888', '#CCCCCC', '#E5E5E5', '#F5F5F5', '#FFFFFF',
        '#3B0D0D', '#7A1F1F', '#C42B1C', '#FF6B6B', '#4A2A00', '#A85A00', '#E6B450', '#FFB52E', '#FFD54A', '#FFF3C4',
        '#07100A', '#0F3D1E', '#107C10', '#4AF272', '#6BD68A', '#002B36', '#007373', '#38A8A8', '#4FD6D6', '#C8F4F4',
        '#012456', '#0B2A4A', '#005FB8', '#3B8EEA', '#60B0FF', '#B5D5FF', '#2A0E3B', '#6B2D8F', '#B267C9', '#FDF6E3'
    )

    $top = New-Object PSTerm.Render.ThemedPanel
    $top.Dock = 'Top'
    $top.Height = [int](200 * $scale)

    $wheel = New-Object PSTerm.Render.ColorWheel
    $wheel.Dock = 'Left'
    $wheel.Width = [int](236 * $scale)
    $wheel.AccessibleName = 'Color wheel and brightness'
    $shell.Tips.SetTip($wheel, 'Click or drag in the wheel for the color, and on the bar beside it for how bright it is. Keys: the arrows, Page Up and Page Down.')

    $side = New-Object PSTerm.Render.ThemedPanel
    $side.Dock = 'Fill'

    $box = New-PSTermTextField $Value
    $box.AccessibleName = 'Color as #RRGGBB'
    $fields = New-PSTermFieldGrid
    $fields.Dock = 'Top'
    $fields.Padding = New-Object System.Windows.Forms.Padding(0)
    [void](Add-PSTermField $fields '#RRGGBB' $box $theme -Tips $shell.Tips -Tip 'The color as red, green and blue in hexadecimal, for example #1E2A3C. Empty: no color of your own.')
    $channels = @(foreach ($name in 'Red', 'Green', 'Blue') {
        $channel = New-PSTermTextField ''
        [void](Add-PSTermField $fields $name $channel $theme -Tips $shell.Tips -Tip "How much $($name.ToLowerInvariant()), 0 to 255.")
        $channel
    })

    # The colour there was, beside the one being picked.
    $compare = New-Object System.Windows.Forms.TableLayoutPanel
    $compare.Dock = 'Bottom'
    $compare.Height = [int](38 * $scale)
    $compare.ColumnCount = 2; $compare.RowCount = 1
    foreach ($i in 0, 1) { [void]$compare.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle('Percent', 50))) }
    [void]$compare.RowStyles.Add((New-Object System.Windows.Forms.RowStyle('Percent', 100)))
    $was = New-Object System.Windows.Forms.Label
    $now = New-Object System.Windows.Forms.Label
    foreach ($label in $was, $now) { $label.Dock = 'Fill'; $label.Margin = New-Object System.Windows.Forms.Padding(0); $label.TextAlign = 'MiddleCenter'; $label.AutoSize = $false }
    $was.AccessibleName = 'Color before'; $now.AccessibleName = 'New color'
    $compare.Controls.Add($was, 0, 0); $compare.Controls.Add($now, 1, 0)
    $shell.Tips.SetTip($was, 'The color as it was. Click to go back to it.')
    $shell.Tips.SetTip($now, 'The color you are picking.')
    $was.Add_Click({ $box.Text = $Value }.GetNewClosure())

    $side.Controls.Add($fields)
    $side.Controls.Add($compare)
    $top.Controls.Add($side)
    $top.Controls.Add($wheel)

    $swatches = New-Object System.Windows.Forms.FlowLayoutPanel
    $swatches.Dock = 'Fill'
    $swatches.Padding = New-Object System.Windows.Forms.Padding(0, [int](10 * $scale), 0, 0)
    $cell = [int](30 * $scale)
    $buttons = @()
    foreach ($hex in $colours) {
        $button = New-Object System.Windows.Forms.Button
        $button.Size = New-Object System.Drawing.Size($cell, $cell)
        $button.Margin = New-Object System.Windows.Forms.Padding([int](3 * $scale), [int](2 * $scale), [int](3 * $scale), [int](2 * $scale))
        $button.Tag = $hex
        $button.AccessibleName = $hex
        $button.Add_Click({ $box.Text = $hex }.GetNewClosure())
        $button.Add_DoubleClick({ $box.Text = $hex; $shell.Form.DialogResult = 'OK' }.GetNewClosure())
        $shell.Tips.SetTip($button, $hex)
        $swatches.Controls.Add($button)
        $buttons += $button
    }
    $shell.Body.Controls.Add($swatches)
    $shell.Body.Controls.Add($top)

    $shell.Form.Add_FormClosing({
        param($sender, $e)
        if ($sender.DialogResult -eq 'OK' -and $box.Text.Trim() -and -not (Test-PSTermColorText -Text $box.Text)) {
            $e.Cancel = $true
            $sender.DialogResult = 'None'
            [void](Show-PSTermMessage -Theme $theme -Owner $sender -Title $Title -Level Warning -Message 'Write the color as #RRGGBB, for example #1E2A3C.')
        }
    }.GetNewClosure())

    Set-PSTermFormTheme -Control $shell.Form -Theme $theme
    $wheel.RingColor = $theme.BorderStrong
    # After theming, which would give the swatches the colour of an ordinary button.
    foreach ($button in $buttons) {
        $button.FlatStyle = 'Flat'
        $button.UseVisualStyleBackColor = $false
        $button.BackColor = [PSTerm.Render.TerminalPalette]::ColorFromHex([string]$button.Tag)
        $button.FlatAppearance.BorderColor = $theme.BorderStrong
        $button.FlatAppearance.MouseOverBackColor = $button.BackColor
    }

    # The box holds the value; the wheel, the numbers and the sample follow it.
    $sync = @{ Busy = $false }
    $paint = {
        param($label, [string]$Text)
        if (Test-PSTermColorText -Text $Text) {
            $label.BackColor = [PSTerm.Render.TerminalPalette]::ColorFromHex((Format-PSTermColorText -Text $Text))
            $label.Text = ''
        }
        else { $label.BackColor = $theme.Field; $label.ForeColor = $theme.TextMuted; $label.Text = 'none' }
    }.GetNewClosure()
    $follow = {
        $valid = Test-PSTermColorText -Text $box.Text
        & $paint $now $box.Text
        $color = $(if ($valid) { [PSTerm.Render.TerminalPalette]::ColorFromHex((Format-PSTermColorText -Text $box.Text)) } else { $null })
        if ($valid) { $wheel.Color = $color }
        if ($sync.Busy) { return }
        $sync.Busy = $true
        try {
            $parts = $(if ($valid) { @([string]$color.R, [string]$color.G, [string]$color.B) } else { @('', '', '') })
            for ($i = 0; $i -lt 3; $i++) { if ($channels[$i].Text -ne $parts[$i]) { $channels[$i].Text = $parts[$i] } }
        }
        finally { $sync.Busy = $false }
    }.GetNewClosure()
    $box.Add_TextChanged($follow)
    $fromNumbers = {
        if ($sync.Busy) { return }
        $numbers = @(foreach ($channel in $channels) { $n = ConvertTo-PSTermInt $channel.Text -1; if ($n -ge 0 -and $n -le 255) { $n } })
        if ($numbers.Count -ne 3) { return }
        $sync.Busy = $true
        try { $box.Text = '#{0:X2}{1:X2}{2:X2}' -f $numbers[0], $numbers[1], $numbers[2] }
        finally { $sync.Busy = $false }
    }.GetNewClosure()
    foreach ($channel in $channels) { $channel.Add_TextChanged($fromNumbers) }
    $wheel.Add_Picked({ $box.Text = [PSTerm.Render.TerminalPalette]::ColorToHex($wheel.Color) }.GetNewClosure())
    & $paint $was $Value
    & $follow

    # The keyboard starts where a colour can be typed, not on the wheel.
    $shell.Form.Add_Shown({ $box.Focus() | Out-Null; $box.SelectAll() }.GetNewClosure())

    try {
        $parent = if ($Owner) { $Owner } else { $State.Form }
        if ($shell.Form.ShowDialog($parent) -ne [System.Windows.Forms.DialogResult]::OK) { return $null }
        Format-PSTermColorText -Text $box.Text
    }
    finally { $shell.Tips.Dispose(); $shell.Form.Dispose() }
}

function Show-PSTermSettings {
    <#
    .SYNOPSIS
        Everything that applies to PSTerm as a whole, on four pages.
    #>
    param([Parameter(Mandatory)]$State, [ValidateSet('General', 'Terminal', 'Window', 'Keys')][string]$Page = 'General')

    $settings = Import-PSTermSettings -Root $State.Root
    $opened = ConvertTo-PSTermTree $settings
    $theme = $State.Theme
    $folderNow = Get-PSTermProfileFolder -Root $State.Root

    $shell = New-PSTermDialogShell -State $State -Title 'Settings' -Width 600 -Height 500 -OkText 'Save'
    $scale = $shell.Scale
    $shell.Body.Padding = New-Object System.Windows.Forms.Padding(0)

    $addHeading = {
        param($grid, [string]$Text)
        $label = New-PSTermLabel -Text $Text -Theme $theme
        $label.Margin = New-Object System.Windows.Forms.Padding(3, [int](10 * $scale), 0, 2)
        $label.Font = New-PSTermFont -Style Bold
        $at = $grid.RowCount
        $grid.RowCount = $at + 1
        [void]$grid.RowStyles.Add((New-Object System.Windows.Forms.RowStyle('AutoSize')))
        $grid.Controls.Add($label, 0, $at)
        $grid.SetColumnSpan($label, 2)
    }
    $newNote = {
        param([string]$Text)
        $note = New-PSTermLabel -Text $Text -Theme $theme
        $note.ForeColor = $theme.TextMuted
        $note.Tag = 'muted'
        $note.MaximumSize = New-Object System.Drawing.Size([int](560 * $scale), 0)
        $note.Padding = New-Object System.Windows.Forms.Padding([int](8 * $scale), 0, 0, 0)
        $note
    }
    $addButton = {
        param($grid, [string]$Label, [string]$Caption, [string]$Tip)
        $button = New-Object System.Windows.Forms.Button
        $button.Text = $Caption
        $probe = New-PSTermTextField
        $probe.Font = $shell.Form.Font
        $button.Height = $probe.PreferredHeight    # as tall as the fields above it
        $button.Tag = 'slim'                       # so the outline is painted and the text keeps its room
        $probe.Dispose()
        $button.Width = [int](170 * $scale)
        $button.AccessibleName = $Caption
        [void](Add-PSTermField $grid $Label $button $theme -Tips $shell.Tips -Tip $Tip)
        $button.Dock = 'None'
        $button.Anchor = 'Left'
        $button
    }

    # ---- general ---------------------------------------------------------------------
    $general = New-PSTermFieldGrid
    $user = Add-PSTermField $general 'Default SSH user' (New-PSTermTextField ([string]$settings.defaultSshUser)) $theme -Tips $shell.Tips `
        -Tip 'Used when neither the connection nor its folder names an SSH user. Leave empty to be asked each time - PSTerm never guesses your Windows user name.'
    $detect = Add-PSTermField $general '' (New-PSTermCheckField 'Offer serial ports as soon as they are plugged in' ([bool]$settings.detectSerialPorts)) $theme -Tips $shell.Tips `
        -Tip 'Shows each COM port that appears under Detected serial ports so a console cable can be opened with a double-click. Nothing is saved.'
    $baud = Add-PSTermField $general 'Detected port speed' (New-PSTermComboField -Items @('1200','2400','4800','9600','19200','38400','57600','115200') -Value ([string]$settings.detectedPortBaud) -Editable) $theme -Tips $shell.Tips `
        -Tip 'The baud rate used when a detected port is opened. Cisco consoles use 9600.'
    $dnsDomain = Add-PSTermField $general 'DNS domain' (New-PSTermTextField ([string]$settings.dnsDomain)) $theme -Tips $shell.Tips `
        -Tip 'Added to short host names (sw1 becomes sw1.corp.example) when connecting and when checking names in DNS, for connections and folders that set no domain of their own. Empty: Windows'' own DNS search list.'
    $reopen = Add-PSTermField $general '' (New-PSTermCheckField 'Reopen sessions that were open when PSTerm closed' ([bool]$settings.reopenSessions)) $theme -Tips $shell.Tips `
        -Tip 'PSTerm remembers which tabs were open when you close it, and connects them again at the next start. Passwords are not kept with them.'
    $updates = Add-PSTermField $general '' (New-PSTermCheckField 'Check for updates once a day' ([bool]$settings.checkForUpdates)) $theme -Tips $shell.Tips `
        -Tip 'Asks GitHub whether there is a newer release of PSTerm and shows an Update button beside Menu when there is. Nothing but the question is sent. Menu > Check for updates asks at any time.'

    $quickBar = Add-PSTermField $general '' (New-PSTermCheckField 'Show Connect to bar at top' ([bool]$settings.showQuickBar)) $theme -Tips $shell.Tips `
        -Tip 'The box that connects to what is typed in it. Without it the Menu button moves into the toolbar; the key for the box still brings it up while you type.'
    $wsSidebar = Add-PSTermField $general '' (New-PSTermCheckField 'Show workspace list beside terminals' ([bool]$settings.workspaceSidebar)) $theme -Tips $shell.Tips `
        -Tip 'A list of your workspaces on the right: double-click one to switch to its tabs.'
    $toolbarButton = & $addButton $general 'Toolbar' 'Customize...' 'Arrange the toolbar: its rows, what each shows, and which buttons are where, commands from the menu included. Applies at once.'
    $toolbarButton.Add_Click({ Show-PSTermToolbarDialog -State $State }.GetNewClosure())

    & $addHeading $general 'Your files'
    $folderRow = New-PSTermPickRow -Control (New-PSTermTextField $folderNow) -Button 'Browse...'
    [void](Add-PSTermField $general 'Profile folder' $folderRow $theme -Tips $shell.Tips -Tip 'Where connections, saved credentials, settings, snippets and your highlight rules are kept. Empty: the Profiles folder beside PSTerm. %USERPROFILE% and the like work. Takes effect when you press Save.')
    $folderBox = $folderRow.Tag
    $folderBox.AccessibleName = 'Profile folder'
    $shell.Tips.SetTip($folderRow.Controls[1], 'Pick a folder.')
    $folderRow.Controls[1].Add_Click({
        $path = Select-PSTermFolder -Owner $shell.Form -Title 'Folder for connections, credentials, settings and snippets' -Current $folderBox.Text.Trim()
        if ($path) { $folderBox.Text = $path }
    }.GetNewClosure())
    $master = & $addButton $general 'Master password' 'Set up...' 'Lets every PC that uses the same profile folder read the saved passwords. Applies at once, to the profile folder in use now.'
    $shortcuts = & $addButton $general 'Shortcuts' 'Create shortcuts...' 'Put PSTerm on the desktop and in the Start menu.'
    $shortcuts.Add_Click({ Show-PSTermShortcutDialog -State $State -Owner $shell.Form }.GetNewClosure())
    $filesNote = & $newNote ''
    $showVault = {
        $vault = Get-PSTermVaultState -Root $State.Root
        $master.Text = @{ None = 'Set up...'; Locked = 'Unlock...'; Unlocked = 'Change...' }[$vault]
        $master.AccessibleName = 'Master password'
        $filesNote.Text = if ($vault -eq 'None') { 'Saved passwords can only be read on this PC. To use them from a shared or synced folder on other PCs, set a master password.' }
            else { 'Saved passwords are protected by your master password: another PC that uses this folder asks for it once.' }
    }.GetNewClosure()
    & $showVault
    $master.Add_Click({ Show-PSTermMasterPassword -State $State -Owner $shell.Form; & $showVault }.GetNewClosure())

    # ---- terminal --------------------------------------------------------------------
    $terminal = New-PSTermFieldGrid
    $highlight = Add-PSTermField $terminal '' (New-PSTermCheckField 'Highlight keywords (down, errors, warnings, ...)' ([bool]$settings.highlightKeywords)) $theme -Tips $shell.Tips `
        -Tip 'Paints words such as down, err-disabled, % Invalid input and non-zero error counters in color as they are drawn. The text itself is not changed, so copying and logs are the same. Your own rules go in Profiles\highlights.json (see the README).'
    $paste = Add-PSTermField $terminal '' (New-PSTermCheckField 'Ask before pasting several lines' ([bool]$settings.confirmMultilinePaste)) $theme -Tips $shell.Tips `
        -Tip 'A pasted line break is an Enter keypress, so every line runs at once. This gives you the chance to say no.'
    $pace = Add-PSTermField $terminal 'Paced paste' (New-PSTermComboField -Items @('Auto', 'Off', 'Serial', 'All') -Value ([string]$settings.pacePaste)) $theme -Tips $shell.Tips `
        -Tip 'Feed a pasted block to the device a few lines at a time, waiting for it to answer each time, instead of all at once. It is slower, but a console that drops characters when a block arrives at full speed gets every line, and a switch that prints log messages cannot break a line in two. Auto = serial connections and sessions at a switch or router prompt. Serial = serial connections only.'
    $blockChoices = @('Line by line', '5 lines at a time', '10 lines at a time', '20 lines at a time', '50 lines at a time')
    $blockCurrent = switch ([int]$settings.pacePasteLines) { 5 { $blockChoices[1] } 10 { $blockChoices[2] } 20 { $blockChoices[3] } 50 { $blockChoices[4] } default { $blockChoices[0] } }
    $paceLines = Add-PSTermField $terminal 'Paste in blocks of' (New-PSTermComboField -Items $blockChoices -Value $blockCurrent) $theme -Tips $shell.Tips `
        -Tip 'How many lines go out together before PSTerm waits for the device. Line by line is the safest and slowest; larger blocks are quicker. Only used when paced paste is on.'

    & $addHeading $terminal 'Mouse and size'
    $clickChoices = [ordered]@{
        CopyOrPaste  = 'Copy the selection, or paste'
        CopyAndPaste = 'Copy the selection and paste it in'
        Paste        = 'Paste'
        Menu         = 'Show a menu'
    }
    $rightClick = Add-PSTermField $terminal 'Right-click' (New-PSTermComboField -Items @($clickChoices.Values) -Value $(if ($clickChoices.Contains([string]$settings.rightClick)) { $clickChoices[[string]$settings.rightClick] } else { $clickChoices.CopyOrPaste })) $theme -Tips $shell.Tips `
        -Tip 'Copy the selection, or paste: as in Windows Terminal - with text selected a right-click copies it, without, it pastes. Copy the selection and paste it in: as in PuTTY or SecureCRT, the selected text is typed straight into the terminal. Paste: always paste. Show a menu: Copy, Paste, Select all, Find and more.'
    $copySelect = Add-PSTermField $terminal '' (New-PSTermCheckField 'Copy text as soon as it is selected' ([bool]$settings.copyOnSelect)) $theme -Tips $shell.Tips `
        -Tip 'Puts the selected text on the clipboard when you let go of the mouse button, without Ctrl+C.'
    $readable = Add-PSTermField $terminal '' (New-PSTermCheckField 'Keep text readable on background' ((-not $settings.PSObject.Properties['keepReadable']) -or [bool]$settings.keepReadable)) $theme -Tips $shell.Tips `
        -Tip 'A device can send text in a color that is almost the background, black on a dark terminal for example, so lines seem to be missing until you select them. With this on, such text is lightened or darkened until it can be read. Colors that already read well are not touched.'
    $lineTimes = Add-PSTermField $terminal '' (New-PSTermCheckField 'Show when each line arrived' ([bool]$settings.showLineTimes)) $theme -Tips $shell.Tips `
        -Tip 'The time at the right end of a line, where the line leaves room, once for each second of output.'
    $announce = Add-PSTermField $terminal '' (New-PSTermCheckField 'Announce new output to screen readers' ([bool]($settings.PSObject.Properties['announceOutput'] -and $settings.announceOutput))) $theme -Tips $shell.Tips `
        -Tip 'For Narrator, NVDA and the like: new output of the terminal you are typing in is read out, at most once a second. Password prompts are never announced.'
    $widthChoices = @('Fit window', '80', '132', '160', '200', '250')
    $columns = Add-PSTermField $terminal 'Width (columns)' (New-PSTermComboField -Items $widthChoices -Value $(if ((ConvertTo-PSTermColumns -Text ([string]$settings.terminalColumns)) -gt 0) { [string](ConvertTo-PSTermColumns -Text ([string]$settings.terminalColumns)) } else { 'Fit window' }) -Editable) $theme -Tips $shell.Tips `
        -Tip 'How many columns the device is told the terminal has, for connections and folders that set none. Fit window: as many as fit, changing with the window. A number (20 to 500) keeps long lines from wrapping; when it is wider than the window, Shift + mouse wheel scrolls sideways.'

    # Every colour box on both colour pages, by its settings key.
    $rows = [ordered]@{}
    $addColour = {
        param($grid, [string]$Key, [string]$Label, [string]$Value, [string]$Tip)
        $row = New-PSTermPickRow -Control (New-PSTermTextField $Value) -Button 'Pick...'
        [void](Add-PSTermField $grid $Label $row $theme -Tips $shell.Tips -Tip $Tip)
        $row.Tag.AccessibleName = $Label
        $rows[$Key] = $row
        $box = $row.Tag
        $shell.Tips.SetTip($row.Controls[1], 'Choose the color.')
        # A closure keeps only the variables of this block, so the ones of the function are taken in.
        $ownerState = $State
        $ownerForm = $shell.Form
        $row.Controls[1].Add_Click({
            $picked = Show-PSTermColorPicker -State $ownerState -Owner $ownerForm -Title $Label -Value $box.Text
            if ($null -ne $picked) { $box.Text = $picked }
        }.GetNewClosure())
    }

    & $addHeading $terminal 'Colors (unless a folder or connection sets its own)'
    $scheme = Add-PSTermField $terminal 'Color scheme' (New-PSTermComboField -Items (@('(default)') + @(Get-PSTermTerminalSchemeNames)) -Value $(if ($settings.terminalScheme) { [string]$settings.terminalScheme } else { '(default)' })) $theme -Tips $shell.Tips `
        -Tip 'For connections that pick none, and whose folders pick none. (default): Dark.'
    & $addColour $terminal 'terminalForeground' 'Text color' ([string]$settings.terminalForeground) 'Empty: the scheme''s.'
    & $addColour $terminal 'terminalBackground' 'Background color' ([string]$settings.terminalBackground) 'Empty: the scheme''s.'
    & $addColour $terminal 'terminalCursor' 'Cursor color' ([string]$settings.terminalCursor) 'Empty: the scheme''s.'
    $terminalPreview = New-PSTermTerminalPreview -Font (New-PSTermMonospaceFont -Family ([string]$settings.fontFamily) -Size ([float]$settings.fontSize)) -Scale $scale
    [void](Add-PSTermField $terminal 'Preview' $terminalPreview $theme -Tips $shell.Tips -Tip 'How a terminal looks with these colors, with the cursor on the last line.')

    # ---- window ----------------------------------------------------------------------
    $window = New-PSTermFieldGrid
    $themeBox = Add-PSTermField $window 'Theme' (New-PSTermComboField -Items @('Dark', 'Light') -Value ([string]$settings.theme)) $theme -Tips $shell.Tips `
        -Tip 'The theme PSTerm uses. Each has colors of its own, edited below.'
    # Both themes' own colours are held here while the window is open; the four boxes show one of them.
    $own = @{}
    foreach ($mode in 'Dark', 'Light') { foreach ($part in 'Background', 'Surface', 'Text', 'Accent') { $own["ui$mode$part"] = [string]$settings."ui$mode$part" } }
    $shown = @{ Mode = [string]$themeBox.SelectedItem; Loading = $false }
    & $addColour $window 'Background' 'Background' $own["ui$($shown.Mode)Background"] 'Behind the panels. Empty: PSTerm''s own.'
    & $addColour $window 'Surface' 'Panels' $own["ui$($shown.Mode)Surface"] 'The connection list, the toolbar and the dialogs. Fields and borders are shaded from this.'
    & $addColour $window 'Text' 'Text' $own["ui$($shown.Mode)Text"] 'The text of the window. Pick one that stands out against the panel color.'
    & $addColour $window 'Accent' 'Highlight' $own["ui$($shown.Mode)Accent"] 'The toolbar icons, selections, the active tab and other marks.'
    $windowPreview = New-PSTermWindowPreview -Scale $scale
    [void](Add-PSTermField $window 'Preview' $windowPreview $theme -Tips $shell.Tips -Tip 'The main window with these colors.')

    $showWindow = {
        $look = [pscustomobject]@{}
        foreach ($part in 'Background', 'Surface', 'Text', 'Accent') { $look | Add-Member -NotePropertyName "ui$($shown.Mode)$part" -NotePropertyValue ([string]$rows[$part].Tag.Text) }
        $windowPreview.Tag.Theme = New-PSTermChromeTheme -Mode $shown.Mode -Settings $look
        $windowPreview.Invalidate()
    }.GetNewClosure()
    $showTerminal = {
        $name = $(if ($scheme.SelectedIndex -gt 0) { [string]$scheme.SelectedItem } else { 'Dark' })
        $terminalPreview.Tag.Palette = New-PSTermTerminalPalette -Name $name -Foreground $rows.terminalForeground.Tag.Text -Background $rows.terminalBackground.Tag.Text -Cursor $rows.terminalCursor.Tag.Text
        $terminalPreview.Invalidate()
    }.GetNewClosure()
    foreach ($part in 'Background', 'Surface', 'Text', 'Accent') {
        $rows[$part].Tag.Add_TextChanged({
            if ($shown.Loading) { return }
            $own["ui$($shown.Mode)$part"] = $rows[$part].Tag.Text
            & $showWindow
        }.GetNewClosure())
    }
    $themeBox.Add_SelectedIndexChanged({
        $shown.Mode = [string]$themeBox.SelectedItem
        $shown.Loading = $true
        try { foreach ($part in 'Background', 'Surface', 'Text', 'Accent') { $rows[$part].Tag.Text = $own["ui$($shown.Mode)$part"] } }
        finally { $shown.Loading = $false }
        & $showWindow
    }.GetNewClosure())
    $scheme.Add_SelectedIndexChanged($showTerminal)
    foreach ($key in 'terminalForeground', 'terminalBackground', 'terminalCursor') { $rows[$key].Tag.Add_TextChanged($showTerminal) }
    & $showWindow
    & $showTerminal

    # ---- keys ------------------------------------------------------------------------
    $keysGrid = New-PSTermFieldGrid
    $keyBoxes = [ordered]@{}
    $ownKeys = $(if ($settings.keyBindings) { $settings.keyBindings } else { [pscustomobject]@{} })
    & $addHeading $keysGrid 'Commands'
    foreach ($keyAction in Get-PSTermKeyActions) {
        $keyValue = $(if ($ownKeys.PSObject.Properties[$keyAction.Name]) { [string]$ownKeys.($keyAction.Name) } else { $keyAction.Default })
        $keyBox = Add-PSTermField $keysGrid $keyAction.Label (New-PSTermKeyField -Value $keyValue) $theme -Tips $shell.Tips `
            -Tip "Click here and press the keys for: $($keyAction.Label). Delete or Backspace leaves it without a key.$(if ($keyAction.Default) { " Default: $($keyAction.Default)." })"
        $keyBox.AccessibleName = $keyAction.Label
        $keyBoxes[$keyAction.Name] = $keyBox
    }
    $snippetBoxes = [ordered]@{}
    $snippetList = @(Import-PSTermSnippets -Root $State.Root -WarningAction SilentlyContinue)
    & $addHeading $keysGrid 'Snippets'
    if (-not $snippetList.Count) { [void](Add-PSTermField $keysGrid '' (& $newNote 'No snippets saved yet (Snippets > Manage snippets).') $theme) }
    foreach ($keySnippet in $snippetList) {
        $keyOwn = @($settings.snippetKeys) | Where-Object { $_ -and $_.PSObject.Properties['id'] -and $_.id -eq $keySnippet.id } | Select-Object -First 1
        $keyLabel = [string]$keySnippet.name
        if ($keyLabel.Length -gt 30) { $keyLabel = $keyLabel.Substring(0, 28) + '...' }
        $keyBox = Add-PSTermField $keysGrid $keyLabel (New-PSTermKeyField -Value $(if ($keyOwn) { [string]$keyOwn.keys } else { '' })) $theme -Tips $shell.Tips `
            -Tip "Click here and press the keys that send '$($keySnippet.name)' to the active tab. It is sent at once, without the question; one that holds a command such as reload or erase is still asked about."
        $keyBox.AccessibleName = [string]$keySnippet.name
        $snippetBoxes[[string]$keySnippet.id] = $keyBox
    }
    $keysNote = & $newNote 'Click a box and press the keys; Delete or Backspace empties it. Keys with Ctrl and Shift, Alt, or F1 to F12 work everywhere. Plain Ctrl+letter keys belong to the device: in a terminal they are sent to it, and only do their command elsewhere in the window.'

    # ---- pages -----------------------------------------------------------------------
    $pageNames = @('General', 'Terminal', 'Window', 'Keys')
    $pages = @(
        (New-PSTermPage -Scale $scale -Contents @($general, $filesNote))
        (New-PSTermPage -Scale $scale -Contents @($terminal))
        (New-PSTermPage -Scale $scale -Contents @($window))
        (New-PSTermPage -Scale $scale -Contents @($keysGrid, $keysNote))
    )
    $strip = New-PSTermPageStrip -Titles $pageNames -Scale $scale -Font $shell.Form.Font
    $pageHost = New-Object PSTerm.Render.ThemedPanel
    $pageHost.Dock = 'Fill'
    foreach ($content in $pages) { $pageHost.Controls.Add($content) }
    $pageHost.Controls.Add($strip)
    $shell.Body.Controls.Add($pageHost)

    $reset = New-Object System.Windows.Forms.Button
    $reset.Text = 'Reset colors'
    $reset.Width = [int](130 * $scale); $reset.Height = $shell.RowHeight
    $shell.Tips.SetTip($reset, 'Empty the color boxes on this page, for PSTerm''s own colors. Applied when you press Save.')
    $shell.Flow.Controls.Add($reset)
    $reset.Add_Click({
        if ($strip.SelectedIndex -eq 3) {
            foreach ($action in Get-PSTermKeyActions) { $keyBoxes[$action.Name].Text = $action.Default }
            foreach ($box in $snippetBoxes.Values) { $box.Text = '' }
            return
        }
        if ($strip.SelectedIndex -eq 1) {
            $scheme.SelectedIndex = 0
            foreach ($key in 'terminalForeground', 'terminalBackground', 'terminalCursor') { $rows[$key].Tag.Text = '' }
        }
        else { foreach ($part in 'Background', 'Surface', 'Text', 'Accent') { $rows[$part].Tag.Text = '' } }
    }.GetNewClosure())

    $showPage = {
        param($index)
        for ($i = 0; $i -lt $pages.Count; $i++) { $pages[$i].Visible = ($i -eq $index) }
        if ($index -ge 0) { $pages[$index].BringToFront() }
        $reset.Visible = ($index -gt 0)
        $reset.Text = $(if ($index -eq 3) { 'Reset keys' } else { 'Reset colors' })
        $shell.Tips.SetTip($reset, $(if ($index -eq 3) { 'Put every command back on its own keys and take the keys off the snippets. Applied when you press Save.' } else { 'Empty the color boxes on this page, for PSTerm''s own colors. Applied when you press Save.' }))
    }.GetNewClosure()
    $strip.Add_SelectedChanged({ param($sender, $e) & $showPage $e.Index }.GetNewClosure())
    $strip.SelectedIndex = [array]::IndexOf($pageNames, $Page)
    & $showPage $strip.SelectedIndex

    # The choices of the drop-down lists, taken while the window is still there: once it is closed
    # and disposed, a list that was never shown has lost its items and says nothing was chosen.
    $chosen = @{}
    $shell.Form.Add_FormClosing({
        param($sender, $e)
        if ($sender.DialogResult -ne 'OK') { return }
        # What is wrong, as page, name and the theme it belongs to.
        $wrong = $null
        foreach ($key in 'terminalForeground', 'terminalBackground', 'terminalCursor') {
            $text = $rows[$key].Tag.Text.Trim()
            if ($text -and -not (Test-PSTermColorText -Text $text)) { $wrong = @(1, [string]$rows[$key].Tag.AccessibleName, ''); break }
        }
        if (-not $wrong) {
            foreach ($key in @($own.Keys)) {
                $text = $own[$key].Trim()
                if ($text -and -not (Test-PSTermColorText -Text $text)) {
                    $mode = $(if ($key.StartsWith('uiDark')) { 'Dark' } else { 'Light' })
                    $part = $key.Substring("ui$mode".Length)
                    $wrong = @(2, [string]$rows[$part].Tag.AccessibleName, $mode); break
                }
            }
        }
        if (-not $wrong) {
            # Keys: each readable, allowed, and on one thing only.
            $taken = @{}
            $all = @(foreach ($name in $keyBoxes.Keys) { ,@($keyBoxes[$name]) }) + @(foreach ($id in $snippetBoxes.Keys) { ,@($snippetBoxes[$id]) })
            foreach ($pair in $all) {
                $box = $pair[0]
                $text = $box.Text.Trim()
                if (-not $text) { continue }
                $keys = ConvertFrom-PSTermKeys -Text $text
                $why = $(if ($keys -eq [System.Windows.Forms.Keys]::None) { "'$text' is not a key combination PSTerm understands" } else { Test-PSTermKeysAllowed -Keys $keys })
                if (-not $why -and $taken.ContainsKey([int]$keys)) { $why = "$text is already used by $($taken[[int]$keys])" }
                if ($why) { $wrong = @(3, "$($box.AccessibleName)", '', "$($box.AccessibleName): $why."); break }
                $taken[[int]$keys] = [string]$box.AccessibleName
            }
        }
        if ($wrong -and $wrong.Count -gt 3) {
            $e.Cancel = $true
            $sender.DialogResult = 'None'
            $strip.SelectedIndex = 3
            [void](Show-PSTermMessage -Theme $theme -Owner $sender -Title 'Settings' -Level Warning -Message $wrong[3])
            return
        }
        if ($wrong) {
            $e.Cancel = $true
            $sender.DialogResult = 'None'
            $strip.SelectedIndex = $wrong[0]
            if ($wrong[2]) { $themeBox.SelectedItem = $wrong[2] }
            [void](Show-PSTermMessage -Theme $theme -Owner $sender -Title 'Settings' -Level Warning -Message "$($wrong[1]): write the color as #RRGGBB, for example #1E2A3C, or leave it empty.")
            return
        }
        $chosen.Theme = $(if ([string]$themeBox.SelectedItem -eq 'Light') { 'Light' } else { 'Dark' })
        $chosen.Pace = $(if ($pace.SelectedItem) { [string]$pace.SelectedItem } else { 'Auto' })
        $chosen.PaceLines = [int]$paceLines.SelectedIndex
        $chosen.Scheme = $(if ($scheme.SelectedIndex -gt 0) { [string]$scheme.SelectedItem } else { '' })
        $chosen.Baud = [string]$baud.Text
        $chosen.RightClick = [string]@($clickChoices.Keys)[[Math]::Max(0, $rightClick.SelectedIndex)]
        $width = ConvertTo-PSTermColumns -Text $columns.Text
        $chosen.Columns = $(if ($width -gt 0) { [string]$width } else { 'Fit' })
        $chosen.Dns = $dnsDomain.Text.Trim().Trim('.')
        $chosen.Keys = [pscustomobject]@{}
        foreach ($name in $keyBoxes.Keys) { $chosen.Keys | Add-Member -NotePropertyName $name -NotePropertyValue $keyBoxes[$name].Text.Trim() }
        $chosen.SnippetKeys = @(foreach ($id in $snippetBoxes.Keys) { if ($snippetBoxes[$id].Text.Trim()) { [pscustomobject]@{ id = $id; keys = $snippetBoxes[$id].Text.Trim() } } })
    }.GetNewClosure())

    if ((Show-PSTermDialogShell -Shell $shell -State $State) -ne [System.Windows.Forms.DialogResult]::OK) { return }

    # What this window holds, as changes to what it opened with. Only those go onto the settings as they are
    # now: the master password window, a theme switch or another PC may have saved something meanwhile.
    $settings = ConvertTo-PSTermTree $opened
    $settings.defaultSshUser = $user.Text.Trim()
    $settings.detectSerialPorts = $detect.Checked
    $settings.detectedPortBaud = ConvertTo-PSTermInt $chosen.Baud 9600
    $settings.confirmMultilinePaste = $paste.Checked
    $settings.highlightKeywords = $highlight.Checked
    $settings.checkForUpdates = $updates.Checked
    $settings.reopenSessions = $reopen.Checked
    $settings.showQuickBar = $quickBar.Checked
    $settings.workspaceSidebar = $wsSidebar.Checked
    $settings.dnsDomain = $chosen.Dns
    $settings.keyBindings = $chosen.Keys
    # Keys of snippets this window did not list (another PC's file, say) are kept.
    $listed = @($snippetBoxes.Keys)
    $settings.snippetKeys = @(@($settings.snippetKeys) | Where-Object { $_ -and $_.PSObject.Properties['id'] -and $listed -notcontains [string]$_.id }) + @($chosen.SnippetKeys)
    # The examples shown before any snippet was saved get new ids each time they are made up: keep them, so a key stays on one.
    if (@($chosen.SnippetKeys).Count -and -not (Test-Path -LiteralPath (Get-PSTermSnippetPath -Root $State.Root))) { Save-PSTermSnippets -Root $State.Root -Snippet $snippetList }
    $settings.rightClick = $chosen.RightClick
    $settings.copyOnSelect = $copySelect.Checked
    $settings.keepReadable = $readable.Checked
    $settings.showLineTimes = $lineTimes.Checked
    $settings.announceOutput = $announce.Checked
    $settings.terminalColumns = $chosen.Columns
    if (-not $reopen.Checked) { $settings.lastSessions = @() }
    if (-not $updates.Checked) { Show-PSTermUpdateNotice -State $State }
    $settings.pacePaste = $chosen.Pace
    $settings.pacePasteLines = switch ($chosen.PaceLines) { 1 { 5 } 2 { 10 } 3 { 20 } 4 { 50 } default { 1 } }
    $settings.terminalScheme = $chosen.Scheme
    foreach ($key in 'terminalForeground', 'terminalBackground', 'terminalCursor') { $settings.$key = Format-PSTermColorText -Text $rows[$key].Tag.Text }
    foreach ($key in @($own.Keys)) { $settings.$key = Format-PSTermColorText -Text $own[$key] }
    $settings.theme = $chosen.Theme
    $now = Import-PSTermSettings -Root $State.Root
    Set-PSTermFromTree -Target $now -Source (Merge-PSTermValue $opened $settings (ConvertTo-PSTermTree $now))
    $settings = $now
    Save-PSTermSettings -Root $State.Root -Settings $settings

    $State.Theme = New-PSTermChromeTheme -Mode $settings.theme -Settings $settings
    Apply-PSTermTheme -State $State
    Set-PSTermToolbar -State $State -Settings $settings
    Set-PSTermWorkspaceSidebar -State $State -Visible ([bool]$settings.workspaceSidebar)
    Update-PSTermHighlights -State $State
    Update-PSTermTerminalOptions -State $State
    if ($State.PSObject.Properties['KeyMap']) { $State.KeyMap = $null }
    $restart = [bool]$settings.detectSerialPorts -ne [bool]$opened.detectSerialPorts -or [int]$settings.detectedPortBaud -ne [int]$opened.detectedPortBaud
    Set-PSTermStatusMessage -State $State -Message "Settings saved.$(if ($restart) { ' The serial port setting applies the next time PSTerm starts.' })"

    # Last, because it reads everything again from the folder it moves to.
    Set-PSTermNewProfileFolder -State $State -Folder $folderBox.Text
}

# =============================================================================
# Profiles: sets of connections, credentials and settings to switch between
# =============================================================================

function Add-PSTermProfileMenu {
    <# Menu > Profile: the profile folders on the list, a tick on the one in use. #>
    param($Menu, [Parameter(Mandatory)]$State)

    $list = @(Get-PSTermProfileList -Root $State.Root -WarningAction SilentlyContinue)
    $current = @($list | Where-Object { $_.Current })[0]
    $item = $Menu.Items.Add($(if ($current -and $current.Folder) { "Profile: $($current.Name)" } else { 'Profile' }))
    $item.ToolTipText = 'Switch to another set of connections, saved credentials, settings and snippets: a profile folder, on this PC or on a share.'
    Set-PSTermSubMenu -Menu $Menu -Item $item -Theme $State.Theme
    foreach ($entry in $list) {
        $one = $entry
        $choice = $item.DropDownItems.Add($(if ($one.Folder) { [string]$one.Name } else { 'Default (Profiles beside PSTerm)' }))
        $choice.Checked = [bool]$one.Current
        $choice.ToolTipText = Resolve-PSTermProfileFolderText -Root $State.Root -Folder ([string]$one.Folder)
        if (-not $one.Current) { $choice.Add_Click({ Set-PSTermNewProfileFolder -State $State -Folder ([string]$one.Folder) -Name ([string]$one.Name) -Quiet }.GetNewClosure()) }
    }
    [void]$item.DropDownItems.Add('-')
    $add = $item.DropDownItems.Add('Add a profile folder...')
    $add.ToolTipText = 'Pick a folder (an empty one, or one that already holds PSTerm files) and give it a name.'
    $add.Add_Click({ Add-PSTermProfileEntry -State $State }.GetNewClosure())
    $others = @($list | Where-Object { $_.Folder -and -not $_.Current })
    if ($others.Count) {
        $remove = $item.DropDownItems.Add('Take off list')
        $remove.ToolTipText = 'The folder and its files stay as they are.'
        $remove.DropDown.Renderer = $Menu.Renderer
        $remove.DropDown.BackColor = $State.Theme.Surface
        $remove.DropDown.ForeColor = $State.Theme.Text
        foreach ($entry in $others) {
            $gone = $entry
            $remove.DropDownItems.Add([string]$gone.Name).Add_Click({
                    $keep = @(Get-PSTermProfileList -Root $State.Root -Saved -WarningAction SilentlyContinue | Where-Object { $_.Folder -and $_.Folder -ne $gone.Folder })
                    Save-PSTermProfileList -Root $State.Root -List $keep
                }.GetNewClosure())
        }
    }
}

function Add-PSTermProfileEntry {
    <# Add a profile folder to Menu > Profile, and switch to it. #>
    param([Parameter(Mandatory)]$State)
    $folder = Select-PSTermFolder -Owner $State.Form -Title 'A folder for another set of connections, credentials, settings and snippets'
    if (-not $folder) { return }
    $answer = Show-PSTermInputDialog -State $State -Title 'Profile' -Prompt 'Name for this profile (shown in the menu and the window title):' -Value (Split-Path -Leaf $folder)
    if (-not $answer -or -not $answer.Value.Trim()) { return }
    $name = $answer.Value.Trim()
    $list = @(Get-PSTermProfileList -Root $State.Root -Saved -WarningAction SilentlyContinue | Where-Object { $_.Folder -and $_.Folder -ne $folder }) + [pscustomobject]@{ Name = $name; Folder = $folder }
    Save-PSTermProfileList -Root $State.Root -List $list
    Set-PSTermNewProfileFolder -State $State -Folder $folder -Name $name
}
