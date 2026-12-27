<#
.SYNOPSIS
    The snippet button bar: a button under the terminals for each snippet the user pinned.

.DESCRIPTION
    A button sends its snippet the way the Snippets menu does (Invoke-PSTermSnippet): the same questions
    for {{variables}}, the same confirmation and warnings, to the same tab. Which snippets have a button, and
    whether the bar is shown, is kept in settings.json.
#>

Set-StrictMode -Version Latest

function New-PSTermSnippetBar {
    <# The bar, docked under the panes. It is hidden until Update-PSTermSnippetBar says otherwise. #>
    param([Parameter(Mandatory)]$State)

    $bar = New-Object PSTerm.Render.SnippetBar
    $bar.Dock = 'Bottom'
    $bar.Visible = $false
    $bar.Font = New-PSTermFont
    $bar.Height = $bar.PreferredBarHeight()
    $bar.ApplyTheme((New-PSTermControlTheme -Theme $State.Theme))
    $bar.AccessibleName = 'Snippet buttons'
    $bar.EmptyText = 'No snippet buttons yet. Right-click here to add one.'
    $bar.Add_ItemClicked({ param($sender, $e) Invoke-PSTermSnippetButton -State $State -Id $e.Item.Key }.GetNewClosure())
    $bar.Add_MenuRequested({
        param($sender, $e)
        Show-PSTermSnippetBarMenu -State $State -Id $(if ($e.Item) { $e.Item.Key } else { '' }) -Location $e.Location
    }.GetNewClosure())
    $bar.Add_MoreClicked({ param($sender, $e) Show-PSTermSnippetBarMore -State $State -Location $e.Location }.GetNewClosure())
    $bar
}

function Get-PSTermSnippetButtonTip {
    <# A button's tooltip: the name and the text it sends, cut short when it is long. #>
    param([Parameter(Mandatory)]$Snippet)

    $lines = @(([string]$Snippet.text -split "`r`n|`n|`r") | ForEach-Object { $_.TrimEnd() })
    while ($lines.Count -and -not $lines[$lines.Count - 1]) { $lines = @($lines | Select-Object -First ($lines.Count - 1)) }
    $shown = @($lines | Select-Object -First 12 | ForEach-Object { if ($_.Length -gt 100) { $_.Substring(0, 100) + '...' } else { $_ } })
    if ($lines.Count -gt $shown.Count) { $shown += "... and $($lines.Count - $shown.Count) more lines" }
    if ($shown.Count -eq 0) { $shown = @('An empty snippet.') }
    "$($Snippet.name)`r`n`r`n$($shown -join "`r`n")"
}

function Get-PSTermSnippetBarData {
    <# The snippets, and those with a button in the order of the buttons. #>
    param([Parameter(Mandatory)]$State, $Settings)
    if (-not $Settings) { $Settings = Import-PSTermSettings -Root $State.Root }
    $snippets = @(Import-PSTermSnippets -Root $State.Root -WarningAction SilentlyContinue)
    [pscustomobject]@{
        Snippets = $snippets
        Pinned   = @(Get-PSTermPinnedSnippets -Snippet $snippets -Pinned @($Settings.snippetButtons))
    }
}

function Update-PSTermSnippetBar {
    <# Show the buttons as they are now saved, and the bar when it is wanted. #>
    param([Parameter(Mandatory)]$State,
        # The settings, when the caller has just read them.
        $Settings)

    if (-not $State.PSObject.Properties['SnippetBar'] -or -not $State.SnippetBar) { return }
    $bar = $State.SnippetBar
    if (-not $Settings) { $Settings = Import-PSTermSettings -Root $State.Root }
    # A bar that is not shown costs nothing: the snippets are not even read.
    if (-not [bool]$Settings.snippetBarVisible) { $bar.Visible = $false; return }
    try { $data = Get-PSTermSnippetBarData -State $State -Settings $Settings }
    catch { return }
    $items = @(foreach ($snippet in $data.Pinned) {
        $item = New-Object PSTerm.Render.SnippetBarItem
        $item.Key = [string]$snippet.id
        $item.Text = [string]$snippet.name
        $item.Tip = Get-PSTermSnippetButtonTip -Snippet $snippet
        $item
    })
    $bar.SetItems([PSTerm.Render.SnippetBarItem[]]$items)
    Update-PSTermSnippetBarState -State $State
    $bar.Visible = $true
}

function Update-PSTermSnippetBarState {
    <# The buttons are dimmed while there is no open connection to send to, as the menu's entries are. #>
    param([Parameter(Mandatory)]$State)
    if (-not $State.PSObject.Properties['SnippetBar'] -or -not $State.SnippetBar) { return }
    $tab = Get-PSTermActiveTab -State $State
    $State.SnippetBar.CanSend = [bool]($tab -and $tab.Session -and -not $tab.Closed)
}

function Invoke-PSTermSnippetButton {
    <# Send the snippet of a button: read again, then the same as from the Snippets menu. #>
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)][string]$Id)

    $snippet = @(Import-PSTermSnippets -Root $State.Root -WarningAction SilentlyContinue) | Where-Object { $_.id -eq $Id } | Select-Object -First 1
    if (-not $snippet) {
        Set-PSTermStatusMessage -State $State -Message 'That snippet no longer exists.' -Level Warning
        Update-PSTermSnippetBar -State $State
        return
    }
    Invoke-PSTermSnippet -State $State -Snippet $snippet
}

function Set-PSTermSnippetBarSettings {
    <# Change the buttons (-Id with -Action) or show or hide the bar, save it, and show it. #>
    param([Parameter(Mandatory)]$State, [string]$Id = '', [string]$Action = '', $Visible = $null)

    try {
        $settings = Import-PSTermSettings -Root $State.Root
        if ($Action) {
            $existing = @(Import-PSTermSnippets -Root $State.Root -WarningAction SilentlyContinue | ForEach-Object { [string]$_.id })
            $settings.snippetButtons = @(Edit-PSTermSnippetPins -Pinned @($settings.snippetButtons) -Id $Id -Action $Action -Existing $existing)
            # Pinning a snippet is asking for its button.
            if ($Action -eq 'Pin') { $settings.snippetBarVisible = $true }
        }
        if ($null -ne $Visible) { $settings.snippetBarVisible = [bool]$Visible }
        Save-PSTermSettings -Root $State.Root -Settings $settings
    }
    catch { Set-PSTermStatusMessage -State $State -Message "The snippet buttons could not be saved: $($_.Exception.Message)" -Level Warning }
    Update-PSTermSnippetBar -State $State
}

function Switch-PSTermSnippetBar {
    <# Show the bar, or hide it; remembered. #>
    param([Parameter(Mandatory)]$State)
    $visible = [bool](Import-PSTermSettings -Root $State.Root).snippetBarVisible
    Set-PSTermSnippetBarSettings -State $State -Visible (-not $visible)
}

function Add-PSTermSnippetBarMenuItem {
    <# "Show the snippet buttons" or "Hide the snippet buttons", for a menu. #>
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)]$Menu)

    $visible = [bool](Import-PSTermSettings -Root $State.Root).snippetBarVisible
    $item = $Menu.Items.Add($(if ($visible) { 'Hide the snippet buttons' } else { 'Show the snippet buttons' }))
    $item.ToolTipText = 'A bar under the terminals with a button for each pinned snippet.'
    $item.Add_Click({ Switch-PSTermSnippetBar -State $State }.GetNewClosure())
}

function New-PSTermSnippetBarMenu {
    <# The right-click menu of the bar; -Id: the button it was on, '' beside the buttons. #>
    param([Parameter(Mandatory)]$State, [AllowEmptyString()][string]$Id = '')

    $data = Get-PSTermSnippetBarData -State $State
    $menu = New-PSTermMenu -Theme $State.Theme
    $at = -1
    for ($i = 0; $i -lt $data.Pinned.Count; $i++) { if ([string]$data.Pinned[$i].id -eq $Id) { $at = $i } }

    if ($at -ge 0) {
        $edit = $menu.Items.Add('Edit the snippet...')
        $edit.Add_Click({ Show-PSTermSnippetManager -State $State -SelectId $Id }.GetNewClosure())
        $unpin = $menu.Items.Add('Unpin from the bar')
        $unpin.ToolTipText = 'Take the button away. The snippet itself stays.'
        $unpin.Add_Click({ Set-PSTermSnippetBarSettings -State $State -Id $Id -Action Unpin }.GetNewClosure())
        $left = $menu.Items.Add('Move left')
        $left.Enabled = $at -gt 0
        $left.Add_Click({ Set-PSTermSnippetBarSettings -State $State -Id $Id -Action Left }.GetNewClosure())
        $right = $menu.Items.Add('Move right')
        $right.Enabled = $at -lt ($data.Pinned.Count - 1)
        $right.Add_Click({ Set-PSTermSnippetBarSettings -State $State -Id $Id -Action Right }.GetNewClosure())
        [void]$menu.Items.Add('-')
    }

    $add = $menu.Items.Add('Add a button')
    Set-PSTermSubMenu -Menu $menu -Item $add -Theme $State.Theme
    $pinnedIds = @($data.Pinned | ForEach-Object { [string]$_.id })
    $free = @($data.Snippets | Where-Object { $pinnedIds -notcontains [string]$_.id })
    $add.Enabled = $free.Count -gt 0
    $add.ToolTipText = $(if ($free.Count) { 'Pin a saved snippet to the bar.' } else { 'Every saved snippet has a button.' })
    foreach ($snippet in $free) {
        $one = [string]$snippet.id
        $item = $add.DropDownItems.Add(([string]$snippet.name).Replace('&', '&&'))
        $item.ToolTipText = Get-PSTermSnippetButtonTip -Snippet $snippet
        $item.Add_Click({ Set-PSTermSnippetBarSettings -State $State -Id $one -Action Pin }.GetNewClosure())
    }
    $manage = $menu.Items.Add('Manage snippets')
    $manage.Add_Click({ Show-PSTermSnippetManager -State $State }.GetNewClosure())
    [void]$menu.Items.Add('-')
    $hide = $menu.Items.Add('Hide the snippet buttons')
    $hide.ToolTipText = 'Show them again from the menu or the Snippets button.'
    $hide.Add_Click({ Set-PSTermSnippetBarSettings -State $State -Visible $false }.GetNewClosure())
    $menu
}

function Show-PSTermSnippetBarMenu {
    param([Parameter(Mandatory)]$State, [AllowEmptyString()][string]$Id = '', [System.Drawing.Point]$Location = [System.Drawing.Point]::Empty)
    (New-PSTermSnippetBarMenu -State $State -Id $Id).Show($Location)
}

function New-PSTermSnippetBarMoreMenu {
    <# The buttons that do not fit: a click sends, a right click has the button's own menu. #>
    param([Parameter(Mandatory)]$State,
        # Where a button's own menu opens, after a right click on one of these entries.
        [System.Drawing.Point]$Location = [System.Drawing.Point]::Empty)

    $menu = New-PSTermMenu -Theme $State.Theme
    $live = [bool]$State.SnippetBar.CanSend
    # Which mouse button chose an entry: a right click must never send.
    $pressed = @{ Button = 'Left' }
    foreach ($hidden in @($State.SnippetBar.HiddenItems())) {
        $id = [string]$hidden.Key
        $item = $menu.Items.Add(([string]$hidden.Text).Replace('&', '&&'))
        $item.ToolTipText = [string]$hidden.Tip
        # Greyed with no connection to send to, as in the Snippets menu.
        $item.Enabled = $live
        $item.Add_MouseDown({ param($sender, $e) $pressed.Button = [string]$e.Button }.GetNewClosure())
        $item.Add_Click({
            $button = $pressed.Button
            $pressed.Button = 'Left'
            if ($button -eq 'Right') { Show-PSTermSnippetBarMenu -State $State -Id $id -Location $Location }
            else { Invoke-PSTermSnippetButton -State $State -Id $id }
        }.GetNewClosure())
    }
    $menu
}

function Show-PSTermSnippetBarMore {
    param([Parameter(Mandatory)]$State, [System.Drawing.Point]$Location)
    $menu = New-PSTermSnippetBarMoreMenu -State $State -Location $Location
    # Above the bar, its right edge at the button's.
    $menu.Show($Location, [System.Windows.Forms.ToolStripDropDownDirection]::AboveLeft)
}
