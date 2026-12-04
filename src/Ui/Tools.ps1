<#
.SYNOPSIS
    Smaller dialogs: prompts, the host-key popup, quick credentials, and the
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

    $ok = New-Object System.Windows.Forms.Button
    $ok.Text = $OkText; $ok.DialogResult = 'OK'
    $ok.Width = [int](110 * $scale); $ok.Height = $rowHeight
    $flow.Controls.Add($ok)
    $dialog.AcceptButton = $ok

    $cancel = $null
    if (-not $NoCancel) {
        $cancel = New-Object System.Windows.Forms.Button
        $cancel.Text = $CancelText; $cancel.DialogResult = 'Cancel'
        $cancel.Width = [int](96 * $scale); $cancel.Height = $rowHeight
        $flow.Controls.Add($cancel)
        $dialog.CancelButton = $cancel
    }
    else { $dialog.CancelButton = $ok }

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
    param([Parameter(Mandatory)]$Shell, [Parameter(Mandatory)]$State)
    Set-PSTermFormTheme -Control $Shell.Form -Theme $State.Theme
    try { $Shell.Form.ShowDialog($State.Form) }
    finally {
        $Shell.Tips.Dispose()
        $Shell.Form.Dispose()
    }
}

function New-PSTermPasswordField {
    <#
    .SYNOPSIS
        A password box with a Show/Hide button. The text box is on the .Tag of the
        returned panel.
    #>
    param([string]$Value = '', $Tips, [string]$Tip = '')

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
        $box.UseSystemPasswordChar = -not $box.UseSystemPasswordChar
        $toggle.Text = if ($box.UseSystemPasswordChar) { 'Show' } else { 'Hide' }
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

    $height = if ($CheckboxText) { 190 } else { 160 }
    $shell = New-PSTermDialogShell -State $State -Title $Title -Width 440 -Height $height
    $scale = $shell.Scale

    $label = New-Object System.Windows.Forms.Label
    $label.Text = $Prompt
    $label.Dock = 'Top'
    $label.AutoSize = $false
    $label.Height = [int]((New-PSTermFont).Height * 2.6)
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
    $result = Show-PSTermDialogShell -Shell $shell -State $State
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

    $result = Show-PSTermDialogShell -Shell $shell -State $State
    if ($result -ne [System.Windows.Forms.DialogResult]::OK) { return 'Reject' }
    if ($always.Checked) { 'Always' } else { 'Trust' }
}

# =============================================================================
# Quick credentials
# =============================================================================

function Show-PSTermCredentialManager {
    <#
    .SYNOPSIS
        Add, change and delete quick credentials. Secrets are stored encrypted.
    #>
    param([Parameter(Mandatory)]$State)

    $shell = New-PSTermDialogShell -State $State -Title 'Quick credentials' -Width 640 -Height 360 -OkText 'Close' -NoCancel
    $scale = $shell.Scale
    $theme = $State.Theme

    $list = New-Object System.Windows.Forms.ListBox
    $list.Dock = 'Left'
    $list.Width = [int](200 * $scale)
    $list.BorderStyle = 'None'
    $list.IntegralHeight = $false
    $shell.Tips.SetTip($list, 'Saved credentials. Pick one to change it.')

    $right = New-PSTermFieldGrid
    $right.Dock = 'Top'
    $nameBox = Add-PSTermField $right 'Name' (New-PSTermTextField '') $theme -Tip 'What the credential is for, for example "Lab enable". It is the name shown in the Credentials menu.' -Tips $shell.Tips
    $userBox = Add-PSTermField $right 'User name' (New-PSTermTextField '') $theme -Tip 'Optional. Leave empty for a secret that is typed on its own, such as an enable password.' -Tips $shell.Tips
    $secretPanel = New-PSTermPasswordField -Tips $shell.Tips -Tip 'The secret that is typed into the terminal. It is stored encrypted for your Windows account and never written to the connection file.'
    [void](Add-PSTermField $right 'Secret' $secretPanel $theme)
    $secretBox = $secretPanel.Tag

    $hint = New-Object System.Windows.Forms.Label
    $hint.Text = "Leave the secret empty to keep the one that is saved."
    $hint.ForeColor = $theme.TextMuted
    $hint.Tag = 'muted'
    $hint.Dock = 'Top'
    $hint.Height = [int]((New-PSTermFont).Height * 1.8)
    $hint.Padding = New-Object System.Windows.Forms.Padding(8, 4, 0, 0)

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
    $shell.Tips.SetTip($delete, 'Delete the selected credential and its stored secret.')

    $shell.Body.Controls.Add($buttons)
    $shell.Body.Controls.Add($hint)
    $shell.Body.Controls.Add($right)
    $shell.Body.Controls.Add($list)

    # One object shared by the handlers below (a closure copies variables, but not what a variable points at).
    $edit = @{ Id = '' }
    $refresh = {
        $list.Items.Clear()
        foreach ($c in @($State.Store.credentials)) { [void]$list.Items.Add([string]$c.name) }
    }.GetNewClosure()
    & $refresh

    $load = {
        $index = $list.SelectedIndex
        $creds = @($State.Store.credentials)
        if ($index -lt 0 -or $index -ge $creds.Count) { return }
        $c = $creds[$index]
        $edit.Id = [string]$c.id
        $nameBox.Text = [string]$c.name
        $userBox.Text = [string]$c.username
        $secretBox.Text = ''
    }.GetNewClosure()
    $list.Add_SelectedIndexChanged($load)

    $new.Add_Click({
        $list.ClearSelected()
        $edit.Id = ''
        $nameBox.Text = ''; $userBox.Text = ''; $secretBox.Text = ''
        $nameBox.Focus() | Out-Null
    }.GetNewClosure())

    $save.Add_Click({
        $name = $nameBox.Text.Trim()
        if (-not $name) {
            [void](Show-PSTermMessage -Theme $theme -Owner $shell.Form -Title 'Quick credentials' -Message 'Give the credential a name.' -Level Warning)
            return
        }
        $splat = @{ Store = $State.Store; Root = $State.Root; Name = $name; Username = $userBox.Text.Trim(); Secret = $secretBox.Text }
        if ($edit.Id) { $splat.Id = $edit.Id }
        $saved = Set-PSTermCredential @splat
        $edit.Id = [string]$saved.id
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
        $answer = Show-PSTermMessage -Theme $theme -Owner $shell.Form -Title 'Delete credential' -Buttons YesNo -Level Warning `
            -Message "Delete '$($c.name)' and its stored secret?"
        if ($answer -ne 'Yes') { return }
        Remove-PSTermCredential -Store $State.Store -Root $State.Root -Id $edit.Id
        Save-PSTermProfiles -Root $State.Root -Store $State.Store
        $edit.Id = ''
        $nameBox.Text = ''; $userBox.Text = ''; $secretBox.Text = ''
        & $refresh
    }.GetNewClosure())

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
    $manage = $menu.Items.Add('Manage credentials...')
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
    $manage = $menu.Items.Add('Manage snippets...')
    $manage.Add_Click({ Show-PSTermSnippetManager -State $State }.GetNewClosure())

    $menu.Show($Location)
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

    $shell = New-PSTermDialogShell -State $State -Title $Title -Width 520 -Height ([Math]::Min(560, 190 + 46 * $Name.Count)) -OkText 'Continue'
    $grid = New-PSTermFieldGrid
    $grid.Dock = 'Top'
    $boxes = [ordered]@{}
    foreach ($n in $Name) {
        $boxes[$n] = Add-PSTermField $grid $n (New-PSTermTextField '') $State.Theme -Tips $shell.Tips -Tip "The value that replaces {{$n}} in the snippet. One line."
    }
    $shell.Body.Controls.Add($grid)
    if ((Show-PSTermDialogShell -Shell $shell -State $State) -ne [System.Windows.Forms.DialogResult]::OK) { return $null }
    $values = @{}
    foreach ($n in $Name) { $values[$n] = $boxes[$n].Text.Trim() }
    $values
}

function Invoke-PSTermSnippet {
    <#
    .SYNOPSIS
        Fill in a snippet's variables, show exactly what will be sent, and send it to the active tab.
    #>
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)]$Snippet)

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
    $answer = Show-PSTermMessage -Theme $State.Theme -Owner $State.Form -Title ([string]$Snippet.name) -Buttons YesNo -Level $(if ($warning) { 'Warning' } else { 'Info' }) `
        -Message ("Send $($lines.Count) line$(if ($lines.Count -ne 1) { 's' }) to '$($tab.Profile.name)'? Each one is typed and run, as if you had entered it.`r`n`r`n$preview" + $(if ($warning) { "`r`n`r`n$warning" } else { '' }))
    if ($answer -ne 'Yes') { return }

    $text = ($lines -join "`r") + "`r"
    if ($lines.Count -gt 1 -and (Test-PSTermPacePaste -State $State -Tab $tab -Text $text)) {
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
        Add, change and delete snippets.
    #>
    param([Parameter(Mandatory)]$State)

    $shell = New-PSTermDialogShell -State $State -Title 'Snippets' -Width 760 -Height 480 -OkText 'Close' -NoCancel
    $scale = $shell.Scale
    $theme = $State.Theme

    $list = New-Object System.Windows.Forms.ListBox
    $list.Dock = 'Left'
    $list.Width = [int](210 * $scale)
    $list.BorderStyle = 'None'
    $list.IntegralHeight = $false
    $shell.Tips.SetTip($list, 'Saved snippets. Pick one to change it.')

    $right = New-PSTermFieldGrid
    $right.Dock = 'Top'
    $nameBox = Add-PSTermField $right 'Name' (New-PSTermTextField '') $theme -Tip 'What the snippet is for. It is the name shown in the Snippets menu.' -Tips $shell.Tips
    $textBox = New-Object System.Windows.Forms.TextBox
    $textBox.Multiline = $true
    $textBox.ScrollBars = 'Vertical'
    $textBox.AcceptsReturn = $true
    $textBox.WordWrap = $false
    $textBox.Height = [int](190 * $scale)
    [void](Add-PSTermField $right 'Commands' $textBox $theme -Tip 'One command per line. A line starting with ! is a comment and is not sent. {{name}} marks a value that is asked for when the snippet is used; {{name}} and {{host}} are filled in from the connection. Lines starting with @ wait or type for you: @wait <pattern>, @timeout <seconds>, @sleep <seconds>, @secret <quick credential>, @type <text>.' -Tips $shell.Tips)

    $hint = New-Object System.Windows.Forms.Label
    $hint.Text = "{{variable}} is asked for when the snippet is used ({{name}} and {{host}} come from the connection). A line starting with ! is not sent. @wait <pattern>, @sleep <seconds> and @secret <credential> make it wait for the device or type a saved secret."
    $hint.ForeColor = $theme.TextMuted
    $hint.Tag = 'muted'
    $hint.Dock = 'Top'
    $hint.Height = [int]((New-PSTermFont).Height * 3.2)
    $hint.Padding = New-Object System.Windows.Forms.Padding(8, 4, 0, 0)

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

    $shell.Body.Controls.Add($buttons)
    $shell.Body.Controls.Add($hint)
    $shell.Body.Controls.Add($right)
    $shell.Body.Controls.Add($list)

    # One object the handlers share: a closure copies variables, not what they point at.
    $model = @{ Id = ''; Items = @(Import-PSTermSnippets -Root $State.Root -WarningAction SilentlyContinue) }
    $refresh = {
        $list.Items.Clear()
        foreach ($s in @($model.Items)) { [void]$list.Items.Add([string]$s.name) }
    }.GetNewClosure()
    & $refresh

    $list.Add_SelectedIndexChanged({
        $index = $list.SelectedIndex
        $items = @($model.Items)
        if ($index -lt 0 -or $index -ge $items.Count) { return }
        $model.Id = [string]$items[$index].id
        $nameBox.Text = [string]$items[$index].name
        $textBox.Text = ([string]$items[$index].text) -replace "`r?`n", "`r`n"
    }.GetNewClosure())

    $new.Add_Click({
        $list.ClearSelected()
        $model.Id = ''
        $nameBox.Text = ''; $textBox.Text = ''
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
        try { Save-PSTermSnippets -Root $State.Root -Snippet $items }
        catch {
            [void](Show-PSTermMessage -Theme $theme -Owner $shell.Form -Title 'Snippets' -Level Danger -Message "The snippets could not be saved.`r`n`r`n$($_.Exception.Message)")
            return
        }
        $model.Items = $items
        $model.Id = $id
        & $refresh
        for ($i = 0; $i -lt $items.Count; $i++) { if ([string]$items[$i].id -eq $id) { $list.SelectedIndex = $i } }
        Set-PSTermStatusMessage -State $State -Message "Saved snippet '$name'."
    }.GetNewClosure())

    $delete.Add_Click({
        if (-not $model.Id) { return }
        $answer = Show-PSTermMessage -Theme $theme -Owner $shell.Form -Title 'Delete snippet' -Buttons YesNo -Level Warning -Message "Delete '$($nameBox.Text)'?"
        if ($answer -ne 'Yes') { return }
        $items = @(@($model.Items) | Where-Object { [string]$_.id -ne $model.Id })
        try { Save-PSTermSnippets -Root $State.Root -Snippet $items }
        catch {
            [void](Show-PSTermMessage -Theme $theme -Owner $shell.Form -Title 'Snippets' -Level Danger -Message "The snippets could not be saved.`r`n`r`n$($_.Exception.Message)")
            return
        }
        $model.Items = $items
        $model.Id = ''
        $nameBox.Text = ''; $textBox.Text = ''
        & $refresh
    }.GetNewClosure())

    [void](Show-PSTermDialogShell -Shell $shell -State $State)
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

    $shell = New-PSTermDialogShell -State $State -Title 'Send to several tabs' -Width 640 -Height 500 -OkText 'Close' -NoCancel
    $scale = $shell.Scale
    $theme = $State.Theme
    $form = $shell.Form

    $entries = @()
    $i = 0
    foreach ($tab in @($State.Tabs)) { $entries += [pscustomobject]@{ Id = [string]$i; Tab = $tab }; $i++ }

    $hint = New-Object System.Windows.Forms.Label
    $hint.Text = "Tick the tabs that should receive the line. It is typed into each of them and run, exactly as written. A tab that is not connected, or is waiting for a password, is skipped."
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
        $listPanel.Controls.Add($box)
        $checks += $box
    }
    if ($entries.Count -eq 0) {
        $none = New-Object System.Windows.Forms.Label
        $none.Text = 'There are no open tabs.'; $none.Dock = 'Top'; $none.ForeColor = $theme.TextMuted; $none.Tag = 'muted'
        $listPanel.Controls.Add($none)
    }

    $pick = New-Object System.Windows.Forms.FlowLayoutPanel
    $pick.Dock = 'Top'; $pick.Height = $shell.RowHeight + [int](8 * $scale)
    $pick.Padding = New-Object System.Windows.Forms.Padding(0, [int](4 * $scale), 0, 0)
    $all = New-Object System.Windows.Forms.Button; $all.Text = 'Tick all connected'; $all.Width = [int](150 * $scale); $all.Height = $shell.RowHeight
    $clear = New-Object System.Windows.Forms.Button; $clear.Text = 'Tick none'; $clear.Width = [int](110 * $scale); $clear.Height = $shell.RowHeight
    $pick.Controls.AddRange(@($all, $clear))
    $shell.Tips.SetTip($all, 'Tick every tab that is connected.')
    $shell.Tips.SetTip($clear, 'Untick every tab.')

    $inputRow = New-Object System.Windows.Forms.TableLayoutPanel
    $inputRow.Dock = 'Top'; $inputRow.ColumnCount = 2; $inputRow.RowCount = 1
    $inputRow.Height = $shell.RowHeight + [int](14 * $scale)
    $inputRow.Padding = New-Object System.Windows.Forms.Padding(0, [int](8 * $scale), 0, 0)
    [void]$inputRow.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle('Percent', 100)))
    [void]$inputRow.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle('Absolute', [int](110 * $scale))))
    $history = @($State.BroadcastHistory | Where-Object { $_ }) | Select-Object -First 20
    $lineBox = New-PSTermComboField -Items @($history) -Value '' -Editable
    $lineBox.Dock = 'Fill'
    $send = New-Object System.Windows.Forms.Button; $send.Text = 'Send'; $send.Dock = 'Fill'
    $inputRow.Controls.Add($lineBox, 0, 0); $inputRow.Controls.Add($send, 1, 0)
    $shell.Tips.SetTip($lineBox, 'One line, typed into every ticked tab followed by Enter. Earlier lines are in the list.')
    $shell.Tips.SetTip($send, 'Send the line to the ticked tabs (Enter).')

    $result = New-Object System.Windows.Forms.Label
    $result.Dock = 'Top'; $result.Height = [int]((New-PSTermFont).Height * 3.2)
    $result.Padding = New-Object System.Windows.Forms.Padding(0, [int](6 * $scale), 0, 0)
    $result.ForeColor = $theme.TextMuted; $result.Tag = 'muted'; $result.Text = ''

    $shell.Body.Controls.Add($result)
    $shell.Body.Controls.Add($inputRow)
    $shell.Body.Controls.Add($pick)
    $shell.Body.Controls.Add($listPanel)
    $shell.Body.Controls.Add($hint)
    $form.AcceptButton = $send

    # The handlers share one object: a closure copies variables, not what they point at.
    $ui = @{ Confirmed = '' }

    $all.Add_Click({ foreach ($c in $checks) { if ($c.Enabled) { $c.Checked = $true } } }.GetNewClosure())
    $clear.Add_Click({ foreach ($c in $checks) { $c.Checked = $false } }.GetNewClosure())

    $send.Add_Click({
        $line = $lineBox.Text.Trim()
        $problem = Test-PSTermBroadcastLine -Line $line
        if ($problem) { $result.ForeColor = $theme.Warning; $result.Tag = ''; $result.Text = $problem; return }

        $selected = @($checks | Where-Object { $_.Checked } | ForEach-Object { [string]$_.Tag })
        if ($selected.Count -eq 0) { $result.ForeColor = $theme.Warning; $result.Tag = ''; $result.Text = 'Tick at least one tab first.'; return }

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
            $answer = Show-PSTermMessage -Theme $theme -Owner $form -Title 'Send to several tabs' -Buttons YesNo -Level $(if ($warning) { 'Warning' } else { 'Info' }) `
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
    [void](Show-PSTermDialogShell -Shell $shell -State $State)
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
    $stripBox = Add-PSTermField $grid '' (New-PSTermCheckField 'Remove the prefix length from addresses (10.0.0.5/24 -> 10.0.0.5)' $true) $theme -Tip 'NetBox and most IPAM exports write addresses with their subnet mask length, which ssh cannot use.' -Tips $tips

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

    $added = Merge-PSTermImportedSessions -Store $State.Store -Profiles $csvState.Profiles
    Save-PSTermProfiles -Root $State.Root -Store $State.Store
    Update-PSTermTree -State $State
    foreach ($p in $csvState.Profiles) { if ($p.autoName) { Register-PSTermAutoName -State $State -Profile $p } }
    $skipped = @($csvState.Profiles).Count - $added
    Set-PSTermStatusMessage -State $State -Message "Imported $added connection(s) from $(Split-Path -Leaf $Path)$(if ($skipped -gt 0) { "; $skipped already existed" })."
}

function Complete-PSTermInventoryImport {
    <#
    .SYNOPSIS
        Add what an importer read to the connections, save, and tell the user what happened and what was left out.
    #>
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)][string]$Source, [Parameter(Mandatory)]$Result, [string]$Note = '')

    $profiles = @($Result.Profiles)
    if ($profiles.Count -eq 0) {
        [void](Show-PSTermMessage -Theme $State.Theme -Owner $State.Form -Title "Import from $Source" -Level Warning -Message (
            "No connections were found.$(if (@($Result.Left).Count -gt 0) { "`r`n`r`nLeft out:`r`n" + ((@($Result.Left) | ForEach-Object { "  - $_" }) -join "`r`n") })"))
        return
    }
    $added = Merge-PSTermImported -State $State -Profiles $profiles
    $skipped = $profiles.Count - $added
    Set-PSTermStatusMessage -State $State -Message "Imported $added connection(s) from $Source$(if ($skipped -gt 0) { "; $skipped already existed" })."
    if (@($Result.Left).Count -gt 0 -or $Note) {
        $text = ''
        if (@($Result.Left).Count -gt 0) { $text += "Not imported:`r`n" + ((@($Result.Left) | ForEach-Object { "  - $_" }) -join "`r`n") }
        if ($Note) { $text += $(if ($text) { "`r`n`r`n" } else { '' }) + $Note }
        [void](Show-PSTermMessage -Theme $State.Theme -Owner $State.Form -Title "Import from $Source" -Level Info -Message "Imported $added connection(s)$(if ($skipped -gt 0) { " ($skipped already existed)" }).`r`n`r`n$text")
    }
}

function Invoke-PSTermImportSecureCrt {
    <#
    .SYNOPSIS
        Import SecureCRT's Sessions folder, keeping its folder tree.
    #>
    param([Parameter(Mandatory)]$State, [string]$Path = '')

    if (-not $Path) {
        $picker = New-Object System.Windows.Forms.FolderBrowserDialog
        $picker.Description = 'Choose SecureCRT''s Sessions folder (usually %APPDATA%\VanDyke\Config\Sessions).'
        $default = Join-Path $env:APPDATA 'VanDyke\Config\Sessions'
        if (Test-Path -LiteralPath $default) { $picker.SelectedPath = $default }
        if ($picker.ShowDialog($State.Form) -ne [System.Windows.Forms.DialogResult]::OK) { return }
        $Path = $picker.SelectedPath
    }
    try { $result = Import-PSTermSecureCrt -Path $Path }
    catch { [void](Show-PSTermMessage -Theme $State.Theme -Owner $State.Form -Title 'Import from SecureCRT' -Level Danger -Message $_.Exception.Message); return }
    Complete-PSTermInventoryImport -State $State -Source 'SecureCRT' -Result $result -Note 'Passwords were not imported: SecureCRT keeps them encrypted with its own key. Set them again in each connection, or in a folder''s settings.'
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
    Complete-PSTermInventoryImport -State $State -Source 'MobaXterm' -Result $result -Note 'Passwords were not imported. Only SSH sessions are read.'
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
        $rememberBox = Add-PSTermField $grid '' (New-PSTermCheckField 'Remember the address and token (encrypted for this Windows account)' $remembered) $theme -Tip 'Keeps them in the same encrypted store as passwords, so the next import needs only a click. Untick to forget them.' -Tips $tips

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
        else {
            Remove-PSTermSecret -Root $State.Root -Key 'netbox.url'
            Remove-PSTermSecret -Root $State.Root -Key 'netbox.token'
        }

        $result = ConvertFrom-PSTermNetBoxDevices -Devices $devices -BaseFolder $values.Folder -GroupBy $values.Group
        Complete-PSTermInventoryImport -State $State -Source 'NetBox' -Result $result -Note "NetBox sent $($devices.Count) device(s)."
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
    [void](Add-PSTermField $grid 'Backups in' $folderPanel $theme -Tip 'The folder the copies are in: a sub-folder per device. The Config backup plugin writes them (by default to PSTerm Backups in your Documents folder).' -Tips $tips)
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
            $summary.Text = $(if ($r.Added + $r.Removed -eq 0) { 'The two copies are the same (clock stamps and byte counts are ignored).' } else { "$($r.Added) line(s) added, $($r.Removed) removed, in $($r.Blocks) block(s)." })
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
        $picker = New-Object System.Windows.Forms.FolderBrowserDialog
        $picker.Description = 'The folder with the saved configurations (a sub-folder per device).'
        if (Test-Path -LiteralPath $folderBox.Text.Trim()) { $picker.SelectedPath = $folderBox.Text.Trim() }
        if ($picker.ShowDialog($shell.Form) -eq [System.Windows.Forms.DialogResult]::OK) { $folderBox.Text = $picker.SelectedPath; & $loadDevices }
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
        [ValidateSet('All', 'Folder', 'Profile')][string]$Scope = 'All',
        [string]$Target = ''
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
        Set-PSTermStatusMessage -State $State -Message "Exported $count connection(s) to $($picker.FileName). Passwords are not included."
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

    $added = Merge-PSTermImportedSessions -Store $State.Store -Profiles $imported.Profiles -Folders $imported.Folders
    Save-PSTermProfiles -Root $State.Root -Store $State.Store
    Update-PSTermTree -State $State
    $skipped = @($imported.Profiles).Count - $added
    Set-PSTermStatusMessage -State $State -Message "Imported $added connection(s)$(if ($skipped -gt 0) { "; $skipped already existed and were skipped" }). Passwords are not part of a session file, so set them again if needed."
    if (@($imported.Left).Count -gt 0) {
        [void](Show-PSTermMessage -Theme $State.Theme -Owner $State.Form -Title 'Import' -Level Warning -Message (
            "Some settings in the file were not taken over, because they run commands, reach files or use stored passwords on this computer:`r`n`r`n" +
            ((@($imported.Left) | ForEach-Object { "  - $_" }) -join "`r`n") +
            "`r`n`r`nSet them again in the connection's own settings if you want them and trust the file."))
    }
}

# =============================================================================
# Settings
# =============================================================================

function Show-PSTermSettings {
    <#
    .SYNOPSIS
        The few application-wide settings.
    #>
    param([Parameter(Mandatory)]$State)

    $settings = Import-PSTermSettings -Root $State.Root
    $theme = $State.Theme

    $shell = New-PSTermDialogShell -State $State -Title 'Settings' -Width 560 -Height 420 -OkText 'Save'
    $grid = New-PSTermFieldGrid
    $grid.Dock = 'Top'

    $user = Add-PSTermField $grid 'Default SSH user' (New-PSTermTextField ([string]$settings.defaultSshUser)) $theme -Tips $shell.Tips `
        -Tip 'Used when neither the connection nor its folder names an SSH user. Leave empty to be asked each time - PSTerm never guesses your Windows user name.'
    $detect = Add-PSTermField $grid '' (New-PSTermCheckField 'Offer serial ports as soon as they are plugged in' ([bool]$settings.detectSerialPorts)) $theme -Tips $shell.Tips `
        -Tip 'Shows each COM port that appears under Detected serial ports so a console cable can be opened with a double-click. Nothing is saved.'
    $baud = Add-PSTermField $grid 'Detected port speed' (New-PSTermComboField -Items @('1200','2400','4800','9600','19200','38400','57600','115200') -Value ([string]$settings.detectedPortBaud) -Editable) $theme -Tips $shell.Tips `
        -Tip 'The baud rate used when a detected port is opened. Cisco consoles use 9600.'
    $pace = Add-PSTermField $grid 'Paced paste' (New-PSTermComboField -Items @('Auto', 'Off', 'Serial', 'All') -Value ([string]$settings.pacePaste)) $theme -Tips $shell.Tips `
        -Tip 'Feed a pasted block to the device a few lines at a time, waiting for it to answer each time, instead of all at once. It is slower, but a console that drops characters when a block arrives at full speed gets every line, and a switch that prints log messages cannot break a line in two. Auto = serial connections and sessions at a switch or router prompt. Serial = serial connections only.'
    $blockChoices = @('Line by line', '5 lines at a time', '10 lines at a time', '20 lines at a time', '50 lines at a time')
    $blockCurrent = switch ([int]$settings.pacePasteLines) { 5 { $blockChoices[1] } 10 { $blockChoices[2] } 20 { $blockChoices[3] } 50 { $blockChoices[4] } default { $blockChoices[0] } }
    $paceLines = Add-PSTermField $grid 'Paste in blocks of' (New-PSTermComboField -Items $blockChoices -Value $blockCurrent) $theme -Tips $shell.Tips `
        -Tip 'How many lines go out together before PSTerm waits for the device. Line by line is the safest and slowest; larger blocks are quicker. Only used when paced paste is on.'
    $highlight = Add-PSTermField $grid '' (New-PSTermCheckField 'Highlight keywords (down, errors, warnings, ...)' ([bool]$settings.highlightKeywords)) $theme -Tips $shell.Tips `
        -Tip 'Paints words such as down, err-disabled, % Invalid input and non-zero error counters in colour as they are drawn. The text itself is not changed, so copying and logs are the same. Your own rules go in Profiles\highlights.json (see the README).'
    $paste = Add-PSTermField $grid '' (New-PSTermCheckField 'Ask before pasting several lines' ([bool]$settings.confirmMultilinePaste)) $theme -Tips $shell.Tips `
        -Tip 'A pasted line break is an Enter keypress, so every line runs at once. This gives you the chance to say no.'
    $updates = Add-PSTermField $grid '' (New-PSTermCheckField 'Check for a new version once a day' ([bool]$settings.checkForUpdates)) $theme -Tips $shell.Tips `
        -Tip 'Asks GitHub whether there is a newer release of PSTerm and shows an Update button beside Menu when there is. Nothing but the question is sent. Menu > Check for updates asks at any time.'
    $shell.Body.Controls.Add($grid)

    if ((Show-PSTermDialogShell -Shell $shell -State $State) -ne [System.Windows.Forms.DialogResult]::OK) { return }

    $settings.defaultSshUser = $user.Text.Trim()
    $settings.detectSerialPorts = $detect.Checked
    $settings.detectedPortBaud = ConvertTo-PSTermInt $baud.Text 9600
    $settings.confirmMultilinePaste = $paste.Checked
    $settings.highlightKeywords = $highlight.Checked
    $settings.checkForUpdates = $updates.Checked
    if (-not $updates.Checked) { Show-PSTermUpdateNotice -State $State }
    $settings.pacePaste = [string]$pace.SelectedItem
    $settings.pacePasteLines = switch ([int]$paceLines.SelectedIndex) { 1 { 5 } 2 { 10 } 3 { 20 } 4 { 50 } default { 1 } }
    Save-PSTermSettings -Root $State.Root -Settings $settings
    Update-PSTermHighlights -State $State
    Set-PSTermStatusMessage -State $State -Message 'Settings saved. The serial port setting applies the next time PSTerm starts.'
}
