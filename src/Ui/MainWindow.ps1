<#
.SYNOPSIS
    The PSTerm main window: toolbar, session tree, tabs, quick connect and command palette.

.DESCRIPTION
    Layout is entirely docking and TableLayoutPanel, with sizes scaled from the
    display DPI. v1 used absolute pixel coordinates throughout, which breaks on
    any display above 100% scaling.

    All session I/O happens in the compiled core. This file only builds controls
    and reacts to user actions, so nothing here sits in the data path.
#>

Set-StrictMode -Version Latest

# Colours a tab can be marked with.
$script:PSTermMarkColours = [ordered]@{
    Red    = [System.Drawing.Color]::FromArgb(232, 78, 78)
    Orange = [System.Drawing.Color]::FromArgb(240, 154, 56)
    Yellow = [System.Drawing.Color]::FromArgb(232, 202, 64)
    Green  = [System.Drawing.Color]::FromArgb(86, 190, 104)
    Blue   = [System.Drawing.Color]::FromArgb(74, 144, 236)
    Purple = [System.Drawing.Color]::FromArgb(164, 108, 222)
    Grey   = [System.Drawing.Color]::FromArgb(142, 150, 164)
}

function Get-PSTermMarkColour {
    <# The colour a saved mark stands for: one of the named ones, or '#RRGGBB'. Empty for none or nonsense. #>
    param([AllowEmptyString()][AllowNull()][string]$Name)
    if (-not $Name) { return [System.Drawing.Color]::Empty }
    if ($script:PSTermMarkColours.Contains($Name)) { return $script:PSTermMarkColours[$Name] }
    if ($Name -match '^#[0-9A-Fa-f]{6}$') { return [System.Drawing.ColorTranslator]::FromHtml($Name) }
    [System.Drawing.Color]::Empty
}

function Get-PSTermMarkLabel {
    <# A mark's colour as it is shown. The name that is saved stays as it was. #>
    param([string]$Name)
    if ($Name -eq 'Grey') { 'Gray' } else { $Name }
}

function New-PSTermMainWindow {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Root)

    # Credentials are protected with DPAPI, which PowerShell 5.1 has to be told to load.
    [void](Test-PSTermDpapiAvailable)

    $state = [pscustomobject]@{
        Root        = $Root
        Store       = (Import-PSTermProfiles -Root $Root)
        Theme       = $null
    # psobject, not object: PowerShell's array subexpression @(...) throws
    # "Argument types do not match" on a List[object] - on both 5.1 and 7 -
    # while every other element type works. The contents are PSCustomObjects
    # anyway, so this is also the more accurate type.
        Tabs        = (New-Object System.Collections.Generic.List[psobject])
        Form        = $null
        Ribbon      = $null
        TabStrip    = $null
        TabHost     = $null
        # The split view: the control that shows one, two or four terminals, and the tab in each of its panes.
        PaneHost    = $null
        Panes       = @()
        Split       = $null
        Tree        = $null
        SearchBox   = $null
        QuickBox    = $null
        # The Update button beside Menu, the daily check while it runs, and whether closing should start PSTerm again.
        UpdateButton = $null
        UpdateCheck = $null
        RestartRequested = $false
        TreeScroll  = $null
        TreeHost    = $null
        SidebarButton = $null
        SidebarExpand = $null
        FindBar     = $null
        Scale       = 1.0
        RowHeight   = 0
        Status      = $null
        StatusLeft  = $null
        StatusRight = $null
        SerialLines = ''
        Palette     = $null
        Tips        = $null
        # Folders the operator has folded; kept across rebuilds of the tree.
        Collapsed   = @{}
        TreeBuilding = $false
        # The tick-boxes button of the session list, and what the status line said about several picked rows.
        SelectButton = $null
        SelectionNote = ''
        TreeFilter = ''
        SearchPause = $null
        StatusTab = $null
        StartPage = $null
        # The bar of snippet buttons under the panes, and snippets.json as its buttons were read.
        SnippetBar = $null
        SnippetStamp = ''
        # Connections waiting for a reverse-DNS answer.
        Lookups     = (New-Object System.Collections.Generic.List[psobject])
        MainTimer   = $null
        # When the connection list is next compared with its file (another PC on the folder may save it),
        # and what the file looked like then.
        NextDiskCheck = [DateTime]::MinValue
        DiskStamp   = ''
        # Lines sent with the broadcast window, newest first.
        BroadcastHistory = @()
        # Snippets with @wait directives that are running, and the timer that carries them on.
        SnippetRuns = (New-Object System.Collections.Generic.List[psobject])
        SnippetTimer = $null
        Ports       = $null
        PortsVersion = -1
        KnownPorts  = @{}
        PortsReady  = $false
        PendingSidebarWidth = 0
        # Keys -> what they do (Settings, Keys page); made on the first key press, dropped when Settings is saved.
        KeyMap      = $null
        # The profile in use, by its name in Menu > Profile ('' for Default): shown in the window title.
        ProfileName = (Get-PSTermProfileName -Root $Root)
        # The version this window runs: the files may be updated under it, by another window or another PC.
        LoadedVersion = (Get-PSTermVersion)
        DetectedPorts = @()
    }

    $settings = Import-PSTermSettings -Root $Root
    $state.Theme = New-PSTermChromeTheme -Mode $settings.theme -Settings $settings
    Set-PSTermAppChrome -Theme $state.Theme -Root $Root

    # ---------------------------------------------------------------- form ---

    # ThemedForm buffers the whole window (WS_EX_COMPOSITED). WinForms' own
    # double buffering covers a control's own surface but not the seams between
    # siblings, which is what made drop-downs and menus flicker on hover.
    $form = New-Object PSTerm.Render.ThemedForm
    # Composited painting is left on for dialogs, where it removes the drop-down
    # and menu flicker, but turned off here: measured on this machine it roughly
    # doubles the cost of a full repaint (69ms -> 128ms), and the terminal
    # repaints its whole grid every time output scrolls. The containers in this
    # window are double-buffered individually instead.
    $form.CompositedPainting = $false
    $form.Text = 'PSTerm'
    $form.StartPosition = 'CenterScreen'
    $form.Font = New-PSTermFont
    $form.KeyPreview = $true
    $state.Form = $form

    $scale = Get-PSTermScale -Control $form
    $form.MinimumSize = New-Object System.Drawing.Size([int](780 * $scale), [int](520 * $scale))
    $form.Size = New-Object System.Drawing.Size([int](1180 * $scale), [int](760 * $scale))
    # A screen that is small in device-independent units (a laptop at 200 percent is 960 x 540) must still hold the window:
    # never larger than the working area, and never a minimum size the screen cannot show.
    $workArea = [System.Windows.Forms.Screen]::PrimaryScreen.WorkingArea
    $form.MinimumSize = New-Object System.Drawing.Size([Math]::Min($form.MinimumSize.Width, [int]($workArea.Width * 0.95)), [Math]::Min($form.MinimumSize.Height, [int]($workArea.Height * 0.95)))
    $form.Size = New-Object System.Drawing.Size([Math]::Min($form.Width, [int]($workArea.Width * 0.95)), [Math]::Min($form.Height, [int]($workArea.Height * 0.95)))

    $tips = New-Object PSTerm.Render.ThemedToolTip
    $tips.Apply((New-PSTermControlTheme -Theme $state.Theme))
    $state.Tips = $tips

    # One height for every control that sits in a row beside a button, so the
    # quick-connect bar, the search box and the buttons line up exactly.
    $rowHeight = [int]($form.Font.Height * 1.85)
    $state.RowHeight = $rowHeight
    $state.Scale = $scale

    # ------------------------------------------------------------- top bar ---

    $padY = [int](6 * $scale)
    $topBar = New-Object PSTerm.Render.ThemedPanel
    $topBar.Dock = 'Top'
    $topBar.Height = $rowHeight + ($padY * 2)
    $topBar.Padding = New-Object System.Windows.Forms.Padding($padY)

    # The sessions panel switch lives with the panel: a chevron at the end of its search
    # row folds it away, and a matching one at the left of the tab strip brings it back.
    # The glyphs are the left and right chevrons.
    $iconFamily = [PSTerm.Render.IconFont]::Family
    $newChevron = {
        $b = New-Object System.Windows.Forms.Button
        $b.TabStop = $false
        $b.Padding = New-Object System.Windows.Forms.Padding(0)
        if ($iconFamily) { $b.Font = New-Object System.Drawing.Font($iconFamily, [float]($form.Font.SizeInPoints * 1.0)) }
        $b
    }.GetNewClosure()
    $sidebarButton = & $newChevron
    $sidebarButton.Dock = 'Right'
    $sidebarButton.Width = $rowHeight
    $state.SidebarButton = $sidebarButton
    $sidebarExpand = & $newChevron
    $sidebarExpand.Dock = 'Left'
    $sidebarExpand.Visible = $false
    $state.SidebarExpand = $sidebarExpand

    $quickFrame = New-Object PSTerm.Render.FieldFrame
    $quickFrame.Dock = 'Fill'
    $quickFrame.Font = New-PSTermFont
    $quickFrame.Margin = New-Object System.Windows.Forms.Padding(0)
    $quickBox = $quickFrame.Input
    $state.QuickBox = $quickBox

    # A placeholder beats a label here: the bar explains itself and costs no width.
    Set-PSTermPlaceholder -TextBox $quickBox -Theme $state.Theme `
        -Text 'Connect to    user@host    host:2222    telnet host    COM3:115200    cmd        (Enter)'

    $connectButton = New-Object System.Windows.Forms.Button
    $connectButton.Text = 'Connect'
    $connectButton.Dock = 'Fill'
    $connectButton.Margin = New-Object System.Windows.Forms.Padding([int](6 * $scale), 0, 0, 0)

    $menuButton = New-Object System.Windows.Forms.Button
    $menuButton.Text = 'Menu'
    $menuButton.Dock = 'Fill'
    $menuButton.Margin = New-Object System.Windows.Forms.Padding([int](6 * $scale), 0, 0, 0)

    # Only there when a newer release is known; its column is empty otherwise.
    $updateButton = New-Object System.Windows.Forms.Button
    $updateButton.Dock = 'Fill'
    $updateButton.Margin = New-Object System.Windows.Forms.Padding([int](6 * $scale), 0, 0, 0)
    $updateButton.Visible = $false
    $updateButton.Add_Click({ Invoke-PSTermUpdate -State $state }.GetNewClosure())
    $state.UpdateButton = $updateButton

    $topLayout = New-Object System.Windows.Forms.TableLayoutPanel
    $topLayout.Dock = 'Fill'
    $topLayout.ColumnCount = 4
    $topLayout.RowCount = 1
    [void]$topLayout.RowStyles.Add((New-Object System.Windows.Forms.RowStyle('Percent', 100)))
    [void]$topLayout.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle('Percent', 100)))
    [void]$topLayout.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle('Absolute', [int](96 * $scale))))
    [void]$topLayout.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle('Absolute', 0)))
    [void]$topLayout.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle('Absolute', [int](76 * $scale))))
    $topLayout.Controls.Add($quickFrame, 0, 0)
    $topLayout.Controls.Add($connectButton, 1, 0)
    $topLayout.Controls.Add($updateButton, 2, 0)
    $topLayout.Controls.Add($menuButton, 3, 0)
    $topBar.Controls.Add($topLayout)

    # A button that shows only a glyph, and boxes that explain themselves with a placeholder, have no name a screen reader could read.
    $sidebarButton.AccessibleName = 'Hide connection list'
    $sidebarExpand.AccessibleName = 'Show connection list'
    $quickBox.AccessibleName = 'Connect to: a host, user@host, telnet host or a serial port'
    $tips.SetTip($sidebarButton, 'Hide the connection list (Ctrl+B).')
    $tips.SetTip($sidebarExpand, 'Show the connection list (Ctrl+B).')
    $tips.SetTip($quickBox, 'Type where to connect and press Enter: user@host, host:2222, telnet host, COM3:115200, a saved connection name, or cmd.')
    $tips.SetTip($updateButton, 'A newer PSTerm has been released: see what is new and install it.')
    $tips.SetTip($connectButton, 'Connect to what is typed in the box (Enter).')
    $tips.SetTip($menuButton, 'Import and export connections, credentials, settings and the About box.')

    # -------------------------------------------------------------- toolbar --

    $ribbon = New-Object PSTerm.Render.RibbonBar
    $ribbon.Font = New-PSTermFont
    $ribbon.Height = $ribbon.PreferredBarHeight()
    $state.Ribbon = $ribbon

    # Segoe MDL2 / Fluent glyph codes; the second string is what shows if no icon
    # font is installed.
    ($ribbon.Add('Connection', 'new',       'New',       ([string][char]0xE710), '+', 'New connection. Opens the connection editor (Ctrl+Shift+T types a destination instead).')).Wide = $true
    [void]$ribbon.Add('Connection', 'reconnect', 'Reconnect', ([string][char]0xE72C), 'R', 'Close this session and connect again with the same settings (Ctrl+Shift+R).')
    [void]$ribbon.Add('Connection', 'duplicate', 'Duplicate', ([string][char]0xE8A7), 'D', 'Open another session to the same device in a new tab.')
    ($ribbon.Add('Connection', 'close',     'Close',     ([string][char]0xE711), 'X', 'Close this tab (Ctrl+Shift+W).')).Wide = $true

    [void]$ribbon.Add('Edit',       'paste',     'Paste',     ([string][char]0xE77F), 'P', 'Paste the clipboard into the session (Ctrl+Shift+V, or right-click).')
    [void]$ribbon.Add('Edit',       'selectall', 'Select all', ([string][char]0xE8B3), 'A', 'Select everything in the terminal, scrollback included.')
    [void]$ribbon.Add('Terminal',   'find',      'Find',      ([string][char]0xE721), 'F', 'Search the scrollback (Ctrl+Shift+F).')
    [void]$ribbon.Add('Terminal',   'clear',     'Clear',     ([string][char]0xE75C), 'C', 'Clear the scrollback (Ctrl+Shift+L).')
    [void]$ribbon.Add('Terminal',   'reset',     'Reset',     ([string][char]0xE895), 'R', 'Reset the terminal: clear the screen, the scrollback and any stuck modes or colors.')
    $transferItem = $ribbon.Add('Terminal', 'transfer', 'Transfer', ([string][char]0xE8AB), 'U', 'Send or receive a file with XMODEM or YMODEM over a serial or Telnet connection, or copy a software image to a Cisco device with SCP.')
    $transferItem.DropDown = $true
    [void]$ribbon.Add('Terminal',   'break',     'Break',     ([string][char]0xE7BA), 'B', 'Send a serial break (serial connections only). Used to interrupt a boot or reach a ROM monitor.')
    $credItem = $ribbon.Add('Automation', 'creds', 'Credentials', ([string][char]0xE192), 'K', 'Saved credentials: send a user name or password to the terminal (an enable password, say), or manage them.')
    $credItem.DropDown = $true
    [void]$ribbon.Add('Automation', 'broadcast', 'Broadcast', ([string][char]0xE724), 'M', 'Send one line to several tabs at once - for a stack or a rack of consoles. You check the tabs that receive it; nothing is sent to the others.')
    $snippetItem = $ribbon.Add('Automation', 'snippets', 'Snippets', ([string][char]0xE943), 'N', 'Snippets: send a saved block of commands, with {{variables}} you are asked for, to the current connection.')
    $snippetItem.DropDown = $true
    # The puzzle piece exists only in the Fluent icon font (Windows 11); Windows 10's font has the pulse.
    $pluginGlyph = if ([PSTerm.Render.IconFont]::Family -match 'Fluent') { [string][char]0xEA86 } else { [string][char]0xE9D9 }
    [void]$ribbon.Add('Automation', 'plugins', 'Plugins', $pluginGlyph, 'P', 'Plugins: read-only checks of many devices at once - health, interfaces, optics, inventory, topology.')
    [void]$ribbon.Add('Automation', 'rollout', 'Rollout', ([string][char]0xE768), 'O', 'Rollout: change many devices from one template and a table of values - plan, dry run, then apply with canary devices, rollback timers and an audit log.')
    $importItem = $ribbon.Add('Connection list', 'import', 'Import', ([string][char]0xE896), 'I', 'Import connections from a CSV file, a PSTerm session file, PuTTY or ssh_config.')
    $importItem.DropDown = $true
    $exportItem = $ribbon.Add('Connection list', 'export', 'Export', ([string][char]0xE898), 'E', 'Export connections to a PSTerm session file to back them up or share them. Passwords are never included.')
    # A chevron only while there is a choice (a connection or folder is selected): Update-PSTermTreeButtons.
    $sideItem = $ribbon.Add('View', 'sidebar', 'Connections', ([string][char]0xE700), 'S', 'Show or hide connection list (Ctrl+B).')
    $sideItem.Toggle = $true
    $sideItem.Checked = [bool]$settings.sidebarVisible
    $layoutItem = $ribbon.Add('View', 'layout', 'Layout', ([string][char]0xE8A9), 'L', 'Show several tabs at once, side by side, one above the other or in a grid, and arrange them. A click on a tab puts it in the pane marked as active.')
    $layoutItem.DropDown = $true
    [void]$ribbon.Add('View', 'theme', 'Theme', ([string][char]0xE790), 'T', 'Switch between the dark and the light interface.')
    # What the menu has beyond these can be put on the toolbar as well (Menu > Customize toolbar).
    $state | Add-Member -NotePropertyName ToolbarOwn -NotePropertyValue @($ribbon.Items | ForEach-Object { $_.Key }) -Force
    $area = ''
    $state | Add-Member -NotePropertyName ToolbarDefault -Force -NotePropertyValue @(foreach ($item in $ribbon.Items) {
        if ($item.Group -ne $area) { $area = $item.Group; "#$area" }
        $item.Key
    })
    foreach ($extra in @(Get-PSTermToolbarExtras)) {
        $item = $ribbon.Add($extra.Group, $extra.Key, $extra.Text, $extra.Glyph, $extra.Fallback, $extra.Tip)
        $item.DropDown = $extra.ContainsKey('DropDown')
        $item.Hidden = $true
    }
    # Only there while the Connect to bar, which has the Menu button, is turned off.
    $menuItem = $ribbon.Add('PSTerm', 'menu', 'Menu', ([string][char]0xE712), '=', 'Import and export connections, credentials, settings and the About box.')
    $menuItem.Hidden = $true
    $menuItem.DropDown = $true
    $ribbon.Add_ContextRequested({
        param($sender, $e)
        Show-PSTermToolbarMenu -State $state -Item $e.Item -Location $e.MenuLocation
    }.GetNewClosure())
    $state | Add-Member -NotePropertyName TopBar -NotePropertyValue $topBar -Force

    # -------------------------------------------------------------- splitter -

    # Not a plain SplitContainer: its drag preview flickers and lags.
    $split = New-Object PSTerm.Render.ThemedSplitContainer
    $split.Dock = 'Fill'
    $split.SplitterWidth = [Math]::Max(4, [int](4 * $scale))
    $split.FixedPanel = 'Panel1'
    $state.Split = $split

    # ------------------------------------------------------- session tree ----

    $sidePanel = New-Object PSTerm.Render.ThemedPanel
    $sidePanel.Dock = 'Fill'

    $searchHost = New-Object PSTerm.Render.ThemedPanel
    $searchHost.Dock = 'Top'
    # The same height as the quick-connect bar and the buttons: one row height, with
    # the padding counted on both sides so no rounding can make them differ.
    $searchPad = [int](6 * $scale)
    $searchHost.Height = $rowHeight + ($searchPad * 2)
    $searchHost.Padding = New-Object System.Windows.Forms.Padding($searchPad)

    $searchFrame = New-Object PSTerm.Render.FieldFrame
    $searchFrame.Dock = 'Fill'
    $searchFrame.Font = New-PSTermFont
    $searchBox = $searchFrame.Input
    $state.SearchBox = $searchBox
    Set-PSTermPlaceholder -TextBox $searchBox -Theme $state.Theme -Text 'Search connections'
    $searchBox.AccessibleName = 'Search connections'
    $searchHost.Controls.Add($searchFrame)
    # Added after the search box, so it claims the right-hand end of the row first.
    $searchGap = New-Object PSTerm.Render.ThemedPanel
    $searchGap.Dock = 'Right'; $searchGap.Width = [int](6 * $scale)
    $searchHost.Controls.Add($searchGap)
    # Tick boxes before the rows, to pick several connections: between the search box and the fold button.
    $selectButton = & $newChevron
    $selectButton.Dock = 'Right'
    $selectButton.Width = $rowHeight
    $selectButton.Text = $(if ($iconFamily) { ([string][char]0xE762) } else { 'Select' })
    $selectButton.AccessibleName = 'Select several connections with checkboxes'
    $state.SelectButton = $selectButton
    $selectGap = New-Object PSTerm.Render.ThemedPanel
    $selectGap.Dock = 'Right'; $selectGap.Width = [int](4 * $scale)
    $searchHost.Controls.Add($selectButton)
    $searchHost.Controls.Add($selectGap)
    $searchHost.Controls.Add($sidebarButton)
    $tips.SetTip($selectButton, 'Show checkboxes in the list to select several connections: then open, change, move or delete them together. A box on a folder or a separator selects everything under it. Ctrl+click and Shift+click work without the boxes.')
    $tips.SetTip($searchBox, 'Filter the list by name, address or folder (Ctrl+Shift+S). Enter opens the first hit, Down goes into the list, Esc clears.')

    # ThemedTreeView: TreeView paints its selection bar, expander glyphs and
    # scroll bars with the system visual style and ignores BackColor.
    $treeHost = New-Object PSTerm.Render.ThemedPanel
    $treeHost.Dock = 'Fill'

    $treeScroll = New-Object PSTerm.Render.ThinScrollBar
    $treeScroll.Dock = 'Right'
    $treeScroll.Width = [int](12 * $scale)
    $treeScroll.Visible = $false

    $tree = New-Object PSTerm.Render.ThemedTreeView
    $tree.ItemHeight = [int]($form.Font.Height * 1.55)
    $tree.Indent = [int]($form.Font.Height * 1.1)
    $tree.Font = New-PSTermFont
    $tree.AccessibleName = 'Saved connections'
    $state.Tree = $tree
    $state.TreeScroll = $treeScroll
    $state.TreeHost = $treeHost

    $treeHost.Controls.Add($tree)
    $treeHost.Controls.Add($treeScroll)
    # In front of the tree: the tree is deliberately wider than its panel so its own
    # (unthemeable) scroll bar falls outside, and this one has to cover the seam.
    $treeScroll.BringToFront()

    # Five equal columns, so the row fits however wide the panel is dragged.
    $treeButtons = New-Object System.Windows.Forms.TableLayoutPanel
    $treeButtons.Dock = 'Bottom'
    $treeButtons.Height = $rowHeight + [int](14 * $scale)
    $treeButtons.ColumnCount = 5
    $treeButtons.RowCount = 1
    $treeButtons.Padding = New-Object System.Windows.Forms.Padding([int](6 * $scale), [int](6 * $scale), [int](6 * $scale), [int](6 * $scale))
    for ($i = 0; $i -lt 5; $i++) { [void]$treeButtons.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle('Percent', 20))) }
    [void]$treeButtons.RowStyles.Add((New-Object System.Windows.Forms.RowStyle('Percent', 100)))

    $buttons = @()
    foreach ($caption in 'New', 'Folder', 'Edit', 'Pin', 'Delete') {
        $b = New-Object System.Windows.Forms.Button
        $b.Text = $caption
        $b.AccessibleName = $caption
        $b.Dock = 'Fill'
        $b.Margin = New-Object System.Windows.Forms.Padding(0, 0, [int](4 * $scale), 0)
        $buttons += $b
    }
    $newButton, $folderButton, $editButton, $pinButton, $deleteButton = $buttons
    for ($i = 0; $i -lt 5; $i++) { $treeButtons.Controls.Add($buttons[$i], $i, 0) }
    $treeButtons.Font = New-PSTermFont
    $treeButtons.Add_SizeChanged({ param($s, $e) Update-PSTermTreeButtonFaces -Row $s })

    $tips.SetTip($newButton, 'New connection. If a folder is selected it is created inside it, with that folder''s default settings.')
    $tips.SetTip($folderButton, 'New folder (inside the selected folder, if there is one).')
    $tips.SetTip($editButton, 'Edit the selected connection, or the selected folder''s default settings. With several selected: change settings on all of them at once.')
    $tips.SetTip($pinButton, 'Pin the selected connection to the top of the list, or unpin it. With several selected: all of them.')
    $tips.SetTip($deleteButton, 'Delete the selected connection or folder. With several selected: all of them, after one question.')

    # Order matters for docking: Fill is added first so Top and Bottom take their
    # space from the edges rather than overlapping it.
    $sidePanel.Controls.Add($treeHost)
    $sidePanel.Controls.Add($searchHost)
    $sidePanel.Controls.Add($treeButtons)
    $split.Panel1.Controls.Add($sidePanel)

    # ------------------------------------------------------------- tabs ------

    # A custom strip rather than TabControl: WinForms paints the band behind its
    # tabs with the system visual style and ignores BackColor, so a dark app ends
    # up with a white bar, and it offers no per-tab close button.
    $tabHost = New-Object PSTerm.Render.ThemedPanel
    $tabHost.Dock = 'Fill'

    $tabs = New-Object PSTerm.Render.TabStrip
    $tabs.Dock = 'Top'
    $tabs.Height = [int]($form.Font.Height * 2.0)
    $tabs.Font = New-PSTermFont
    $tabs.MaxTabWidth = [int](220 * $scale)
    $tabs.MinTabWidth = [int](100 * $scale)

    $state.TabStrip = $tabs
    $state.TabHost = $tabHost

    # The strip sits in a row of its own so the "show sessions" chevron can stand at its left
    # end while the list is folded away.
    $tabRow = New-Object PSTerm.Render.ThemedPanel
    $tabRow.Dock = 'Top'
    $tabRow.Height = $tabs.Height
    $tabs.Dock = 'Fill'
    $sidebarExpand.Width = $tabs.Height
    $tabRow.Controls.Add($tabs)
    $tabRow.Controls.Add($sidebarExpand)

    # The terminals live in the pane host, which shows one or several of them, arranged as View > Layout says.
    $paneHost = New-Object PSTerm.Render.PaneHost
    $paneHost.Dock = 'Fill'
    $paneHost.Font = New-PSTermFont
    $paneHost.Strip = $tabs
    $tabs.Companion = $paneHost
    $state.PaneHost = $paneHost
    $paneHost.LayoutSpec = [string]$settings.paneLayout

    $tabHost.Controls.Add($tabRow)
    # Before the panes, which fill what the rows above and below leave.
    $state.SnippetBar = New-PSTermSnippetBar -State $state
    $tabHost.Controls.Add($state.SnippetBar)
    $tabHost.Controls.Add($paneHost)
    $paneHost.BringToFront()
    $state.StartPage = New-PSTermStartPage -State $state -Scale $scale
    Set-PSTermStartPageDrop -State $state -Control $state.StartPage.Panel
    $tabHost.Controls.Add($state.StartPage.Panel)
    $state.StartPage.Panel.BringToFront()
    # The workspaces stand at the right behind a splitter of their own, as the connections do at the left.
    $rightSplit = New-Object PSTerm.Render.ThemedSplitContainer
    $rightSplit.Dock = 'Fill'
    $rightSplit.SplitterWidth = $split.SplitterWidth
    $rightSplit.FixedPanel = 'Panel2'
    $rightSplit.Panel1.Controls.Add($tabHost)
    $rightSplit.Panel2.Controls.Add((New-PSTermWorkspacePanel -State $state -RowHeight $rowHeight -NewChevron $newChevron -IconFamily $iconFamily))
    $rightSplit.Panel2Collapsed = $true
    $state | Add-Member -NotePropertyName RightSplit -NotePropertyValue $rightSplit -Force
    $state | Add-Member -NotePropertyName PendingWorkspaceWidth -NotePropertyValue 0 -Force
    $split.Panel2.Controls.Add($rightSplit)

    # --------------------------------------------------------- status bar ----

    $status = New-Object System.Windows.Forms.StatusStrip
    # Off deliberately: the grip is system-drawn in light colours and cannot be
    # themed. The window still resizes from its edges.
    $status.SizingGrip = $false
    $statusLeft = New-Object System.Windows.Forms.ToolStripStatusLabel
    $statusLeft.Spring = $true
    $statusLeft.TextAlign = 'MiddleLeft'
    $statusLeft.Text = 'Ready'
    $statusRight = New-Object System.Windows.Forms.ToolStripStatusLabel
    $statusRight.TextAlign = 'MiddleRight'
    [void]$status.Items.Add($statusLeft)
    [void]$status.Items.Add($statusRight)
    $state.Status = $status
    $state.StatusLeft = $statusLeft
    $state.StatusRight = $statusRight

    $form.Controls.Add($split)
    $form.Controls.Add($ribbon)
    $form.Controls.Add($topBar)
    $form.Controls.Add($status)

    Apply-PSTermTheme -State $state

    foreach ($tag in @($settings.collapsedFolders)) { if ($tag) { $state.Collapsed[[string]$tag] = $true } }

    $split.SplitterDistance = [int]([Math]::Max(180, [double]$settings.sidebarWidth) * $scale)
    # Narrower than this the buttons under the list could not even show their icons.
    $split.Panel1MinSize = [Math]::Min([int](170 * $scale), $split.SplitterDistance)
    Set-PSTermSidebar -State $state -Visible ([bool]$settings.sidebarVisible) -NoSave
    Set-PSTermToolbar -State $state -Settings $settings
    Set-PSTermWorkspaceSidebar -State $state -Visible ([bool]$settings.workspaceSidebar)

    # =====================================================================
    # Behaviour
    # =====================================================================

    $tabs.Add_SelectedChanged({
        param($sender, $e)
        Show-PSTermTabContent -State $state
    }.GetNewClosure())

    # The selected tab clicked again: in the split view it goes to the active pane, when that one is empty.
    $tabs.Add_SelectedTabClicked({
        param($sender, $e)
        Show-PSTermTabContent -State $state
    }.GetNewClosure())

    $tabs.Add_CloseRequested({
        param($sender, $e)
        Close-PSTermTab -State $state -Index $e.Index
    }.GetNewClosure())

    # The plus button opens the connection editor, as the new-tab button of a
    # browser opens a page.
    $tabs.Add_NewTabRequested({
        Invoke-PSTermNewConnection -State $state
    }.GetNewClosure())

    $tabs.Add_ContextRequested({
        param($sender, $e)
        Show-PSTermTabContext -State $state -Index $e.Index -Location $e.ScreenLocation
    }.GetNewClosure())

    # A click on a pane's title bar brings its tab forward; a right click opens that tab's menu.
    $paneHost.Add_PaneClicked({
        param($sender, $e)
        $tab = Get-PSTermPaneTab -State $state -Index $e.Index
        if (-not $tab) { return }
        $index = $state.TabStrip.IndexOf($tab.Item)
        if ($state.TabStrip.SelectedIndex -ne $index) { $state.TabStrip.SelectedIndex = $index }
        else { $tab.Control.Focus() | Out-Null }
    }.GetNewClosure())
    $paneHost.Add_PaneContextRequested({
        param($sender, $e)
        $tab = Get-PSTermPaneTab -State $state -Index $e.Index
        Show-PSTermTabContext -State $state -Index $(if ($tab) { $state.TabStrip.IndexOf($tab.Item) } else { -1 }) -Location $e.ScreenLocation -PaneIndex $e.Index
    }.GetNewClosure())
    # Tabs can be picked up: along the strip they change places, out of it they are dropped on a pane (a side of it
    # makes a new pane there, the middle puts the tab in that pane).
    $tabs.AllowDrag = $true
    $tabs.Add_TabDragMoved({ param($sender, $e) [void]$paneHost.ShowDropHint($e.ScreenLocation) }.GetNewClosure())
    $tabs.Add_TabDragEnded({ $paneHost.HideDropHint() }.GetNewClosure())
    $tabs.Add_TabDropped({ param($sender, $e) [void]$paneHost.DropTab($e.Item, $e.ScreenLocation) }.GetNewClosure())
    $paneHost.Add_TabDropped({
        param($sender, $e)
        $tab = @($state.Tabs) | Where-Object { $_.Item -eq $e.Item } | Select-Object -First 1
        if (-not $tab) { return }
        [void](Move-PSTermTabToPane -State $state -Tab $tab -Pane $e.Pane -Edge $e.Edge)
    }.GetNewClosure())
    # Connections dragged from the session list: over the tab row they get tabs there, over a pane (a side of it,
    # or its middle) the first of them is shown there. Opened after the drag is over, not inside it.
    $paneHost.Add_SessionsDropped({
        param($sender, $e)
        $pick = Get-PSTermDropSelection -Nodes $e.Nodes
        $pane = $e.Pane; $edge = $e.Edge
        # A closure made inside a closure takes only the locals of the block it is made in: without this one, $state is empty by the time it runs.
        $window = $state
        [void]$window.Form.BeginInvoke([System.Action]{ Open-PSTermDroppedSessions -State $window -Pick $pick -Pane $pane -Edge $edge }.GetNewClosure())
    }.GetNewClosure())
    $tabs.Add_SessionsDropped({
        param($sender, $e)
        $pick = Get-PSTermDropSelection -Nodes $e.Nodes
        $index = $e.Index
        $into = $e.Group; $with = $e.With
        $window = $state
        [void]$window.Form.BeginInvoke([System.Action]{ Open-PSTermDroppedSessions -State $window -Pick $pick -Index $index -Group $into -With $with }.GetNewClosure())
    }.GetNewClosure())
    # A tab let go on another one: the two become a group.
    $tabs.Add_JoinRequested({
        param($sender, $e)
        [void](New-PSTermTabGroup -State $state -Items @($e.Target, $e.Item))
    }.GetNewClosure())
    $tabs.Add_GroupContextRequested({
        param($sender, $e)
        Show-PSTermGroupContext -State $state -Group $e.Group -Location $e.ScreenLocation
    }.GetNewClosure())
    # A pane added, closed or moved, or a gap dragged: the tabs are placed again and the arrangement remembered.
    $paneHost.Add_LayoutChanged({
        Show-PSTermTabContent -State $state
        $state.TabStrip.GatherShown()
        Save-PSTermPaneLayout -State $state
    }.GetNewClosure())

    $sidebarButton.Add_Click({ Set-PSTermSidebar -State $state -Toggle }.GetNewClosure())

    $ribbon.Add_ItemClicked({
        param($sender, $e)
        Invoke-PSTermRibbonAction -State $state -Key $e.Item.Key -Location $e.MenuLocation
    }.GetNewClosure())

    # What is typed is matched against the saved connections; the suggestions under the box are taken with Tab,
    # the arrows or the mouse. Enter connects to what is in the box: completing by itself could turn "sw1"
    # into the saved "sw10".
    $suggest = New-Object PSTerm.Render.SuggestList
    $suggest.RowHeight = $rowHeight
    $form.Controls.Add($suggest)
    $state | Add-Member -NotePropertyName Suggest -NotePropertyValue $suggest -Force
    $state | Add-Member -NotePropertyName SuggestSource -NotePropertyValue $null -Force

    $suggest.Add_Picked({
        $state.QuickBox.Text = $state.Suggest.Completion
        $state.Suggest.Visible = $false
        Invoke-PSTermQuickConnect -State $state
    }.GetNewClosure())
    $quickBox.Add_TextChanged({
        if ($quickBox.Focused) { Update-PSTermSuggestions -State $state }
    }.GetNewClosure())
    $quickBox.Add_PreviewKeyDown({
        param($sender, $e)
        if ($e.KeyCode -eq [System.Windows.Forms.Keys]::Tab -and -not $e.Shift -and -not $e.Control -and $state.Suggest.Visible) { $e.IsInputKey = $true }
    }.GetNewClosure())
    $quickBox.Add_Leave({
        $state.Suggest.Visible = $false
        # Read again the next time: connections may have been added meanwhile.
        $state.SuggestSource = $null
        if ($state.PSObject.Properties['QuickBarBorrowed'] -and $state.QuickBarBorrowed) {
            $state.QuickBarBorrowed = $false
            $state.TopBar.Visible = $false
        }
    }.GetNewClosure())
    $form.Add_Resize({ $state.Suggest.Visible = $false }.GetNewClosure())
    $form.Add_Deactivate({ $state.Suggest.Visible = $false }.GetNewClosure())
    $quickBox.Add_KeyDown({
        param($sender, $e)
        $list = $state.Suggest
        if ($e.KeyCode -eq [System.Windows.Forms.Keys]::Enter) {
            $e.SuppressKeyPress = $true
            if ($list.Visible -and $list.SelectedIndex -ge 0) { $sender.Text = $list.Completion }
            $list.Visible = $false
            Invoke-PSTermQuickConnect -State $state
        }
        elseif ($e.KeyCode -in @([System.Windows.Forms.Keys]::Down, [System.Windows.Forms.Keys]::Up)) {
            $e.SuppressKeyPress = $true
            if (-not $list.Visible) { Update-PSTermSuggestions -State $state }
            elseif ($e.KeyCode -eq [System.Windows.Forms.Keys]::Down) { $list.Step(1) }
            else { $list.Step(-1) }
        }
        elseif ($e.KeyCode -eq [System.Windows.Forms.Keys]::Tab -and -not $e.Shift -and -not $e.Control -and $list.Visible) {
            $e.SuppressKeyPress = $true
            $sender.Text = $list.Completion
            $sender.SelectionStart = $sender.Text.Length
            $list.Visible = $false
        }
        elseif ($e.KeyCode -eq [System.Windows.Forms.Keys]::Escape) {
            $e.SuppressKeyPress = $true
            if ($list.Visible) { $list.Visible = $false; return }
            $tab = Get-PSTermActiveTab -State $state
            if ($tab -and $tab.Control) { $tab.Control.Focus() | Out-Null }
        }
    }.GetNewClosure())

    $connectButton.Add_Click({ Invoke-PSTermQuickConnect -State $state }.GetNewClosure())

    # The list is rebuilt once the typing pauses: rebuilding for every letter made a long list lag behind the keys.
    $searchPause = New-Object System.Windows.Forms.Timer
    $searchPause.Interval = 200
    $searchPause.Add_Tick({ Complete-PSTermSearch -State $state }.GetNewClosure())
    $state.SearchPause = $searchPause
    $searchBox.Add_TextChanged({
        $state.SearchPause.Stop()
        # A short list is rebuilt fast enough to follow every letter.
        if (@($state.Store.profiles).Count -le 150) { Update-PSTermTree -State $state } else { $state.SearchPause.Start() }
    }.GetNewClosure())

    $searchBox.Add_KeyDown({
        param($sender, $e)
        if ($e.Control -or $e.Alt -or $e.Shift) { return }
        if (Invoke-PSTermSearchKey -State $state -Key $e.KeyCode) { $e.SuppressKeyPress = $true; $e.Handled = $true }
    }.GetNewClosure())

    $treeHost.Add_Resize({ Update-PSTermTreeScroll -State $state }.GetNewClosure())
    $treeScroll.Add_ValueChanged({
        if ($state.Tree.TopNodeIndex -ne $treeScroll.Value) { $state.Tree.TopNodeIndex = $treeScroll.Value }
    }.GetNewClosure())
    # The tree scrolls itself on the wheel and on arrow keys, so the bar is
    # refreshed from the tree rather than trying to intercept every path.
    $tree.Add_MouseWheel({ Update-PSTermTreeScroll -State $state }.GetNewClosure())
    # While the list is being rebuilt each of these would run once per folder; the rebuild does it once at its end.
    $tree.Add_AfterSelect({ if (-not $state.TreeBuilding) { Update-PSTermTreeScroll -State $state; Update-PSTermTreeButtons -State $state } }.GetNewClosure())
    $tree.Add_AfterExpand({
        param($sender, $e)
        if ($state.TreeBuilding) { return }
        $state.Collapsed.Remove([string]$e.Node.Tag)
        Update-PSTermTreeScroll -State $state
    }.GetNewClosure())
    $tree.Add_AfterCollapse({
        param($sender, $e)
        if ($state.TreeBuilding) { return }
        $state.Collapsed[[string]$e.Node.Tag] = $true
        Update-PSTermTreeScroll -State $state
    }.GetNewClosure())

    $tree.Add_NodeMouseDoubleClick({
        param($sender, $e)
        $info = Get-PSTermNodeInfo -Node $e.Node
        if (-not $info) { return }
        switch ($info.Kind) {
            'p'   { Connect-PSTermProfileById -State $state -Id $info.Value }
            'com' { Open-PSTermDetectedPort -State $state -PortName $info.Value }
        }
    }.GetNewClosure())

    $tree.Add_SelectionSetChanged({ Update-PSTermSelectionNote -State $state }.GetNewClosure())
    $selectButton.Add_Click({ Switch-PSTermSelectMode -State $state }.GetNewClosure())

    $tree.Add_KeyDown({
        param($sender, $e)
        # Undo and redo of the list. Only here: in a terminal these keys belong to the device.
        if ($e.Control -and -not $e.Alt -and $e.KeyCode -in @([System.Windows.Forms.Keys]::Z, [System.Windows.Forms.Keys]::Y)) {
            $e.SuppressKeyPress = $true
            $e.Handled = $true
            Invoke-PSTermUndo -State $state -Redo:($e.KeyCode -eq [System.Windows.Forms.Keys]::Y -or $e.Shift)
            return
        }
        # Several rows picked: Enter, Delete and F2 are about all of them.
        if ($sender.SelectedCount -gt 1 -and -not $e.Alt) {
            switch ($e.KeyCode) {
                ([System.Windows.Forms.Keys]::Enter) { $e.SuppressKeyPress = $true; Invoke-PSTermConnectSelection -State $state; return }
                ([System.Windows.Forms.Keys]::Delete) { $e.SuppressKeyPress = $true; Invoke-PSTermDeleteSelection -State $state; return }
                ([System.Windows.Forms.Keys]::F2) { $e.SuppressKeyPress = $true; Invoke-PSTermEditSelection -State $state; return }
            }
        }
        $info = Get-PSTermNodeInfo -Node $sender.SelectedNode
        if (-not $info) { return }
        if ($e.Alt -and -not $e.Control -and $e.KeyCode -in @([System.Windows.Forms.Keys]::Up, [System.Windows.Forms.Keys]::Down) -and $info.Kind -in @('p', 'f', 's')) {
            $e.SuppressKeyPress = $true
            $e.Handled = $true
            if (-not ($sender.SelectedNode.Parent -and [string]$sender.SelectedNode.Parent.Tag -eq 'pin:')) {
                Invoke-PSTermMoveEntry -State $state -Kind $info.Kind -Value $info.Value -Delta $(if ($e.KeyCode -eq [System.Windows.Forms.Keys]::Up) { -1 } else { 1 })
            }
        }
        elseif ($e.KeyCode -eq [System.Windows.Forms.Keys]::Enter) {
            $e.SuppressKeyPress = $true
            switch ($info.Kind) {
                'p'   { Connect-PSTermProfileById -State $state -Id $info.Value }
                'com' { Open-PSTermDetectedPort -State $state -PortName $info.Value }
            }
        }
        elseif ($e.KeyCode -eq [System.Windows.Forms.Keys]::Delete) {
            $e.SuppressKeyPress = $true
            Invoke-PSTermDeleteSelected -State $state
        }
        elseif ($e.KeyCode -eq [System.Windows.Forms.Keys]::F2 -and $info.Kind -eq 'p') {
            $e.SuppressKeyPress = $true
            Invoke-PSTermEditSelected -State $state
        }
        elseif ($e.KeyCode -eq [System.Windows.Forms.Keys]::F2 -and $info.Kind -eq 'f') {
            $e.SuppressKeyPress = $true
            Invoke-PSTermRenameFolder -State $state -Path $info.Value
        }
        elseif ($e.KeyCode -eq [System.Windows.Forms.Keys]::F2 -and $info.Kind -eq 's') {
            $e.SuppressKeyPress = $true
            Invoke-PSTermLabelSeparator -State $state -Id $info.Value
        }
    }.GetNewClosure())

    $tree.Add_NodeContext({
        param($sender, $e)
        Show-PSTermTreeContext -State $state -Node $e.Node -Location $e.ScreenLocation
    }.GetNewClosure())

    $tree.Add_NodeButtonClicked({
        param($sender, $e)
        $info = Get-PSTermNodeInfo -Node $e.Node
        if (-not $info) { return }
        if ($e.Button -eq 'add') { Invoke-PSTermNewConnection -State $state -Folder $info.Value }
        elseif ($e.Button -eq 'pin') { Switch-PSTermPinned -State $state -Id $info.Value }
    }.GetNewClosure())

    $tree.Add_DropQuery({
        param($sender, $e)
        # Several rows are dragged together: the drop is allowed when it would move at least one of them.
        $allowed = $false
        foreach ($one in @($e.Sources)) {
            if (Test-PSTermDrop -State $state -Source $one -Target $e.Target -Position ([string]$e.Position)) { $allowed = $true; break }
        }
        $e.Allowed = $allowed
    }.GetNewClosure())
    $tree.Add_DropCompleted({
        param($sender, $e)
        Complete-PSTermDrop -State $state -Source $e.Source -Target $e.Target -Position ([string]$e.Position) -Sources @($e.Sources)
    }.GetNewClosure())

    $newButton.Add_Click({
        $info = Get-PSTermNodeInfo -Node $state.Tree.SelectedNode
        $folder = if ($info -and $info.Kind -eq 'f') { $info.Value } elseif ($info -and $info.Kind -eq 'p') { [string](Get-PSTermProfileById -Store $state.Store -Id $info.Value).folder } else { '' }
        Invoke-PSTermNewConnection -State $state -Folder $folder
    }.GetNewClosure())
    $folderButton.Add_Click({
        $info = Get-PSTermNodeInfo -Node $state.Tree.SelectedNode
        Invoke-PSTermNewFolder -State $state -Parent $(if ($info -and $info.Kind -eq 'f') { $info.Value } else { '' })
    }.GetNewClosure())
    $sidebarButton.Add_Click({ Set-PSTermSidebar -State $state -Visible $false }.GetNewClosure())
    $sidebarExpand.Add_Click({ Set-PSTermSidebar -State $state -Visible $true }.GetNewClosure())
    $editButton.Add_Click({ Invoke-PSTermEditSelected -State $state }.GetNewClosure())
    $pinButton.Add_Click({
        if ($state.Tree.SelectedCount -gt 1) { Switch-PSTermPinnedSelection -State $state; return }
        $info = Get-PSTermNodeInfo -Node $state.Tree.SelectedNode
        if ($info -and $info.Kind -eq 'p') { Switch-PSTermPinned -State $state -Id $info.Value }
    }.GetNewClosure())
    $deleteButton.Add_Click({ Invoke-PSTermDeleteSelected -State $state }.GetNewClosure())

    $menuButton.Add_Click({
        Show-PSTermMenu -State $state -Anchor $menuButton
    }.GetNewClosure())

    $form.Add_KeyDown({
        param($sender, $e)
        Invoke-PSTermShortcut -State $state -EventArgs $e
    }.GetNewClosure())

    $split.Add_SplitterMoved({
        if (-not $split.Panel1Collapsed) { $state.PendingSidebarWidth = [int]($split.SplitterDistance / $scale) }
    }.GetNewClosure())
    $rightSplit.Add_Dragged({
        $state.PendingWorkspaceWidth = [int](($rightSplit.Width - $rightSplit.SplitterDistance - $rightSplit.SplitterWidth) / $scale)
    }.GetNewClosure())

    $form.Add_FormClosing({
        param($sender, $e)
        if (-not (Confirm-PSTermClose -State $state)) { $e.Cancel = $true; return }
        Stop-PSTermUpdateCheck -State $state
        if ($state.MainTimer) { $state.MainTimer.Stop() }
        if ($state.Ports) { $state.Ports.Dispose() }
        Save-PSTermWindowLayout -State $state -Closing
    }.GetNewClosure())

    # Back at this window: an update offered here may have been installed meanwhile.
    $form.Add_Activated({ Update-PSTermRestartNotice -State $state }.GetNewClosure())

    $form.Add_Shown({
        [PSTerm.Render.FontProbe]::Warm()
        Set-PSTermTitleBarTheme -Form $state.Form -Dark ($state.Theme.Mode -eq 'Dark' -and -not $state.Theme.HighContrast)
        Set-PSTermWorkspaceWidth -State $state
        Update-PSTermTree -State $state
        Update-PSTermStatus -State $state
        $state.QuickBox.Focus() | Out-Null
        Start-PSTermBackgroundWork -State $state
        Set-PSTermStatusMessage -State $state -Message 'Ctrl+Shift+P for the command palette. Type a destination in the Connect to box and press Enter.'
    }.GetNewClosure())

    # Windows changed to or from a contrast theme, or to another one, while PSTerm is open.
    $form.Add_SystemColorsChanged({
        if (-not ((Test-PSTermHighContrast) -or $state.Theme.HighContrast)) { return }
        $now = Import-PSTermSettings -Root $state.Root
        $state.Theme = New-PSTermChromeTheme -Mode $now.theme -Settings $now
        Apply-PSTermTheme -State $state
    }.GetNewClosure())

    # Before the window is shown, so the first terminals are made at the size they keep.
    Update-PSTermSnippetBar -State $state -Settings $settings

    # The caller needs the state to open a session from the command line.
    $form.Tag = $state
    $form
}

# =============================================================================
# Theming
# =============================================================================

function Get-PSTermFingerprintOnScreen {
    <#
    .SYNOPSIS
        The key fingerprint (SHA256:... or MD5:...) in the last lines of a terminal, or an empty string.
    #>
    param([Parameter(Mandatory)]$Control)
    try {
        $t = $Control.Terminal; $s = $t.Screen
        $last = [int]$s.HistoryCount + [int]$t.CursorY
        for ($i = $last; $i -ge [Math]::Max(0, $last - 12); $i--) {
            $m = [regex]::Match([string]$s.GetLineText($i), '(SHA256:[A-Za-z0-9+/=]+|MD5:[0-9a-fA-F:]+)')
            if ($m.Success) { return $m.Value }
        }
    }
    catch { }
    ''
}

function Set-PSTermTerminalHighlights {
    <#
    .SYNOPSIS
        Give one terminal the highlight rules that suit its own colours (or none, when highlighting is off).
    #>
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)]$Terminal, $On = $null, [string]$Driver = '')
    $dark = $Terminal.Palette.Background.GetBrightness() -lt 0.5
    $rules = [PSTerm.Render.HighlightRule[]]@(Get-PSTermHighlightRules -Root $State.Root -Settings (Import-PSTermSettings -Root $State.Root) -Dark $dark -On $On -Driver $Driver)
    $Terminal.SetHighlights($rules)
}

function Update-PSTermHighlights {
    <#
    .SYNOPSIS
        Give every open tab the colours and highlighting its connection has now (after a setting, a
        connection, a folder or highlights.json changed).
    #>
    param([Parameter(Mandatory)]$State)
    $settings = Import-PSTermSettings -Root $State.Root
    foreach ($tab in @($State.Tabs)) {
        if (-not $tab -or -not $tab.Control) { continue }
        # The saved connection, which may have been edited since the tab was opened.
        $profile = Get-PSTermProfileById -Store $State.Store -Id ([string]$tab.Profile.id)
        if (-not $profile) { $profile = $tab.Profile }
        $look = Get-PSTermTerminalLook -Store $State.Store -Profile $profile -Settings $settings
        $tab.Control.Palette = Get-PSTermLookPalette -Look $look
        $tab.Control.Invalidate()
        Set-PSTermTerminalHighlights -State $State -Terminal $tab.Control -On $look.Highlight -Driver ([string]$profile.devicePreset)
    }
}

function Apply-PSTermTheme {
    param([Parameter(Mandatory)]$State)

    $theme = $State.Theme
    Set-PSTermFormTheme -Control $State.Form -Theme $theme

    $State.Status.BackColor = $theme.Surface
    $State.Status.ForeColor = $theme.TextMuted
    foreach ($item in $State.Status.Items) { $item.ForeColor = $theme.TextMuted }

    $controlTheme = New-PSTermControlTheme -Theme $theme
    $State.Tree.ApplyTheme($controlTheme)
    $State.TreeScroll.ApplyTheme($controlTheme)
    $State.Ribbon.ApplyTheme($controlTheme)
    $State.Split.DragColor = $theme.Accent
    $State.Tips.Apply($controlTheme)
    if ($State.SnippetBar) { $State.SnippetBar.ApplyTheme($controlTheme) }
    Set-PSTermTabStripTheme -Strip $State.TabStrip -Theme $theme
    Set-PSTermAppChrome -Theme $theme -Root $State.Root
    $State.Form.Invalidate($true)
}

# =============================================================================
# Sidebar
# =============================================================================

function Save-PSTermWindowLayout {
    <#
    .SYNOPSIS
        Remember what was arranged by hand: the width of the session list and the folded folders.
        -Closing: also the sessions that are open, for the next start.
    #>
    param([Parameter(Mandatory)]$State, [switch]$Closing)

    $current = Import-PSTermSettings -Root $State.Root
    $folded = @(Get-PSTermFoldedTags -State $State)
    $changed = (($folded -join "`n") -ne ((@($current.collapsedFolders) | Sort-Object) -join "`n"))
    if ($changed) { $current.collapsedFolders = $folded }
    if ($State.PendingSidebarWidth -gt 0 -and $State.PendingSidebarWidth -ne $current.sidebarWidth) { $current.sidebarWidth = $State.PendingSidebarWidth; $changed = $true }
    if ($State.PSObject.Properties['PendingWorkspaceWidth'] -and $State.PendingWorkspaceWidth -gt 0 -and $State.PendingWorkspaceWidth -ne $current.workspaceWidth) { $current.workspaceWidth = $State.PendingWorkspaceWidth; $changed = $true }
    if ($Closing) {
        # Kept only while the option is on, so turning it off does not leave a list of hosts behind.
        # The standard tabs come back at the next start; a workspace opens its own when it is switched to.
        $open = @(if ($current.reopenSessions) { Get-PSTermOpenSessionList -State $State -Items @(Get-PSTermWorkspaceItems -State $State -Id '') })
        if ((ConvertTo-Json -InputObject $open -Depth 4 -Compress) -ne (ConvertTo-Json -InputObject @($current.lastSessions) -Depth 4 -Compress)) { $current.lastSessions = $open; $changed = $true }
    }
    if ($changed) { Save-PSTermSettings -Root $State.Root -Settings $current }
}

function Set-PSTermSidebar {
    <#
    .SYNOPSIS
        Show or hide the session list.
    #>
    param(
        [Parameter(Mandatory)]$State,
        [bool]$Visible,
        [switch]$Toggle,
        [switch]$NoSave
    )

    if ($Toggle) { $Visible = $State.Split.Panel1Collapsed }

    # Re-laying out the window one control at a time shows every in-between state (a panel
    # in the splitter's colour, a terminal at its old width). Paint once, when it is done.
    [PSTerm.Render.NativeTheme]::SetRedraw($State.Form, $false)
    try {
        $State.Form.SuspendLayout()
        $State.Split.Panel1Collapsed = -not $Visible
        $State.SidebarExpand.Visible = -not $Visible
        $State.Form.ResumeLayout($true)
    }
    finally { [PSTerm.Render.NativeTheme]::SetRedraw($State.Form, $true) }

    # A left chevron folds the panel away; a right one, at the left of the tab strip, brings it back.
    $hasIcons = [bool][PSTerm.Render.IconFont]::Family
    $State.SidebarButton.Text = if ($hasIcons) { ([string][char]0xE76B) } else { '<' }
    $State.SidebarExpand.Text = if ($hasIcons) { ([string][char]0xE76C) } else { '>' }

    $item = $State.Ribbon.Find('sidebar')
    if ($item) { $item.Checked = $Visible; $State.Ribbon.Invalidate() }

    if (-not $NoSave) {
        $current = Import-PSTermSettings -Root $State.Root
        $current.sidebarVisible = $Visible
        Save-PSTermSettings -Root $State.Root -Settings $current
    }
    if ($State.Tabs.Count -gt 0) {
        $active = Get-PSTermActiveTab -State $State
        if ($active) { $active.Control.Focus() | Out-Null }
    }
}

# =============================================================================
# Toolbar
# =============================================================================

function Invoke-PSTermRibbonAction {
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)][string]$Key, [System.Drawing.Point]$Location)

    $tab = Get-PSTermActiveTab -State $State
    $terminal = if ($tab) { $tab.Control } else { $null }

    switch ($Key) {
        'new'       { Invoke-PSTermNewConnection -State $State }
        'reconnect' { Restart-PSTermTab -State $State }
        'duplicate' { if ($tab) { [void](New-PSTermSessionTab -State $State -Profile $tab.Profile -Temporary:([bool]$tab.Temp)) } }
        'close'     { Close-PSTermTab -State $State }

        'paste'     { if ($terminal) { $terminal.PasteClipboard(); $terminal.Focus() | Out-Null } }
        'selectall' { if ($terminal) { $terminal.SelectAll(); $terminal.Focus() | Out-Null } }
        'find'      { Show-PSTermFind -State $State }
        'clear'     { if ($terminal) { $terminal.ClearScrollback(); $terminal.Focus() | Out-Null } }
        'reset'     { if ($terminal) { $terminal.ResetTerminal(); $terminal.Focus() | Out-Null } }
        'break'     { Invoke-PSTermSendBreak -State $State }
        'transfer'  { Show-PSTermTransferMenu -State $State -Location $Location }
        'creds'     { Show-PSTermCredentialMenu -State $State -Location $Location }
        'snippets'  { Show-PSTermSnippetMenu -State $State -Location $Location }
        'broadcast' { Show-PSTermBroadcastDialog -State $State }
        'plugins'   { Show-PSTermPluginDialog -State $State }
        'rollout'   { Show-PSTermRolloutDialog -State $State }
        'import'    { Show-PSTermImportMenu -State $State -Location $Location }
        'export'    { Show-PSTermExportMenu -State $State -Location $Location }
        'sidebar'   { Set-PSTermSidebar -State $State -Visible ([bool]$State.Ribbon.Find('sidebar').Checked) }
        'theme'     { Invoke-PSTermToggleTheme -State $State }
        'layout'    { Show-PSTermLayoutMenu -State $State -Location $Location }
        'menu'      { Show-PSTermMenu -State $State -Anchor $State.Ribbon -At $State.Ribbon.PointToClient($Location) }
        default {
            $extra = @(Get-PSTermToolbarExtras) | Where-Object { $_.Key -eq $Key } | Select-Object -First 1
            if ($extra) { & $extra.Action $State $Location }
        }
    }
}

# =============================================================================
# Toolbar: what is on it, and the Connect to bar
# =============================================================================

function Get-PSTermToolbarExtras {
    <# The commands of the menu that can also be put on the toolbar. #>
    $code = { param($c) [string][char]$c }
    @(
        @{ Key = 'x-palette';   Group = 'Tools'; Text = 'Commands';  Glyph = (& $code 0xE945); Fallback = '>'; Tip = 'The command palette: every command and connection by name.'; Action = { param($State) Show-PSTermCommandPalette -State $State } }
        @{ Key = 'x-folder';    Group = 'Tools'; Text = 'New folder'; Glyph = (& $code 0xE8F4); Fallback = 'F'; Tip = 'New folder in the connection list.'; Action = { param($State) Invoke-PSTermNewFolder -State $State -Parent '' } }
        @{ Key = 'x-undo';      Group = 'Tools'; Text = 'Undo';      Glyph = (& $code 0xE7A7); Fallback = 'U'; Tip = 'Undo the last change to the connection list.'; Action = { param($State) Invoke-PSTermUndo -State $State } }
        @{ Key = 'x-redo';      Group = 'Tools'; Text = 'Redo';      Glyph = (& $code 0xE7A6); Fallback = 'R'; Tip = 'Redo the change to the connection list that was undone.'; Action = { param($State) Invoke-PSTermUndo -State $State -Redo } }
        @{ Key = 'x-restore';   Group = 'Tools'; Text = 'Restore';   Glyph = (& $code 0xE777); Fallback = 'B'; Tip = 'Restore the connection list from a backup.'; Action = { param($State) Show-PSTermRestoreBackup -State $State } }
        @{ Key = 'x-compare';   Group = 'Tools'; Text = 'Compare';   Glyph = (& $code 0xE8A5); Fallback = 'C'; Tip = 'Compare the configuration backups of devices.'; Action = { param($State) Show-PSTermBackupCompare -State $State } }
        @{ Key = 'x-tftp';      Group = 'Tools'; Text = 'TFTP';      Glyph = (& $code 0xE968); Fallback = 'T'; Tip = 'TFTP server: let a device fetch a file from this PC.'; Action = { param($State) [void](Show-PSTermTftpServer -State $State) } }
        @{ Key = 'x-workspace'; Group = 'Tools'; Text = 'Workspaces'; Glyph = (& $code 0xE8F1); Fallback = 'W'; DropDown = $true; Tip = 'Saved sets of tabs: switch, show their list beside the terminals, save and manage them.'; Action = { param($State, $Location) Show-PSTermWorkspaceDropDown -State $State -Location $Location } }
        @{ Key = 'x-settings';  Group = 'Tools'; Text = 'Settings';  Glyph = (& $code 0xE713); Fallback = 'S'; Tip = 'Settings.'; Action = { param($State) Show-PSTermSettings -State $State } }
        @{ Key = 'x-folderopen'; Group = 'Tools'; Text = 'PSTerm folder'; Glyph = (& $code 0xE838); Fallback = 'O'; Tip = 'Open the folder PSTerm runs from.'; Action = { param($State) Start-Process explorer.exe $State.Root } }
        @{ Key = 'x-update';    Group = 'Tools'; Text = 'Updates';   Glyph = (& $code 0xEBD3); Fallback = 'V'; Tip = 'Check for updates.'; Action = { param($State) Invoke-PSTermUpdate -State $State } }
        @{ Key = 'x-about';     Group = 'Tools'; Text = 'About';     Glyph = (& $code 0xE946); Fallback = '?'; Tip = 'About PSTerm.'; Action = { param($State) Show-PSTermAbout -State $State } }
    )
}

function Add-PSTermToolbarEntry {
    <# The entries of a row with one more button at the end of an area, which is started if the row lacks it. #>
    param([AllowEmptyCollection()][string[]]$Items, [Parameter(Mandatory)][string]$Key, [AllowEmptyString()][string]$Area)

    $list = New-Object System.Collections.Generic.List[string]
    foreach ($entry in @($Items)) { if ($entry) { $list.Add($entry) } }
    $at = $list.LastIndexOf("#$Area")
    if ($at -lt 0) { $list.Add("#$Area"); $list.Add($Key) }
    else {
        $end = $at + 1
        while ($end -lt $list.Count -and -not $list[$end].StartsWith('#')) { $end++ }
        $list.Insert($end, $Key)
    }
    $list.ToArray()
}

function Get-PSTermToolbarArea {
    <# The area a button belongs to on the standard toolbar. #>
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)][string]$Key)
    $area = ''
    foreach ($entry in $State.ToolbarDefault) {
        if ($entry.StartsWith('#')) { $area = $entry.Substring(1) }
        elseif ($entry -eq $Key) { return $area }
    }
    'Tools'
}

function Get-PSTermToolbarLayout {
    <# The rows of the toolbar as the settings arrange them; the standard one row when they do not. #>
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)]$Settings)

    $rows = @(foreach ($row in @($Settings.toolbarLayout)) {
        if (-not $row) { continue }
        [pscustomobject]@{ icons = [bool]$row.icons; text = [bool]$row.text; areas = [bool]$row.areas; names = [bool]$row.names; items = @($row.items | Where-Object { $_ } | ForEach-Object { [string]$_ }) }
    })
    if (-not $rows.Count) { return [pscustomobject]@{ icons = $true; text = $true; areas = $true; names = $true; items = @($State.ToolbarDefault) } }

    # A button that is neither placed nor taken off is new in this version: it goes on the first row.
    $placed = @($rows | ForEach-Object { $_.items })
    foreach ($key in $State.ToolbarOwn) {
        if ($placed -contains $key -or @($Settings.toolbarRemoved) -contains $key) { continue }
        $rows[0].items = @(Add-PSTermToolbarEntry -Items $rows[0].items -Key $key -Area (Get-PSTermToolbarArea -State $State -Key $key))
    }
    $rows
}

function Set-PSTermRibbonRows {
    <# Arrange a toolbar's buttons in rows and areas; those in no row are off it. #>
    param([Parameter(Mandatory)]$Ribbon, [Parameter(Mandatory)][object[]]$Layout)

    $byKey = @{}
    foreach ($item in $Ribbon.Items) { $byKey[$item.Key] = $item }
    $order = New-Object System.Collections.Generic.List[object]
    $Ribbon.Rows.Clear()
    $n = 0
    foreach ($row in $Layout) {
        $line = New-Object PSTerm.Render.RibbonRow
        $line.Icons = [bool]$row.icons; $line.Text = [bool]$row.text; $line.Areas = [bool]$row.areas; $line.Names = [bool]$row.names
        $Ribbon.Rows.Add($line)
        $area = ''
        foreach ($entry in @($row.items)) {
            if ($entry.StartsWith('#')) { $area = $entry.Substring(1); continue }
            $item = $byKey[$entry]
            if (-not $item -or $order.Contains($item)) { continue }
            $item.Group = $area; $item.Row = $n; $item.Hidden = $false
            $order.Add($item)
        }
        $n++
    }
    foreach ($item in @($Ribbon.Items)) {
        if (-not $order.Contains($item)) { $item.Hidden = $true; $item.Row = 0; $order.Add($item) }
    }
    $Ribbon.Items.Clear()
    foreach ($item in $order) { $Ribbon.Items.Add($item) }
}

function Set-PSTermToolbar {
    <# Arrange the toolbar as the settings say, and show the Connect to bar or the Menu button in its place. #>
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)]$Settings)

    $bar = [bool]$Settings.showQuickBar
    Set-PSTermRibbonRows -Ribbon $State.Ribbon -Layout @(Get-PSTermToolbarLayout -State $State -Settings $Settings)
    $menu = $State.Ribbon.Find('menu')
    $menu.Hidden = $bar
    $menu.Group = 'PSTerm'
    $State.Ribbon.Relayout()
    $State | Add-Member -NotePropertyName QuickBarBorrowed -NotePropertyValue $false -Force
    $State.TopBar.Visible = $bar
}

function Enter-PSTermQuickBox {
    <# Put the cursor in the Connect to box; a bar that is turned off is there while it is typed in. #>
    param([Parameter(Mandatory)]$State)
    if (-not $State.TopBar.Visible) {
        $State.QuickBarBorrowed = $true
        $State.TopBar.Visible = $true
    }
    $State.QuickBox.Focus() | Out-Null
    $State.QuickBox.SelectAll()
}

function Set-PSTermToolbarButton {
    <# Put one button on the toolbar, or take it off, and keep that. #>
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)][string]$Key, [Parameter(Mandatory)][bool]$Shown)

    $settings = Import-PSTermSettings -Root $State.Root
    $rows = @(Get-PSTermToolbarLayout -State $State -Settings $settings)
    foreach ($row in $rows) { $row.items = @($row.items | Where-Object { $_ -ne $Key }) }
    if ($Shown) { $rows[0].items = @(Add-PSTermToolbarEntry -Items $rows[0].items -Key $Key -Area (Get-PSTermToolbarArea -State $State -Key $Key)) }
    $settings.toolbarLayout = $rows
    $settings.toolbarRemoved = @(@($settings.toolbarRemoved | Where-Object { $_ -and $_ -ne $Key }) + @(if (-not $Shown -and $State.ToolbarOwn -contains $Key) { $Key }))
    Save-PSTermSettings -Root $State.Root -Settings $settings
    Set-PSTermToolbar -State $State -Settings $settings
}

function Show-PSTermToolbarMenu {
    <# The right-click menu of the toolbar. #>
    param([Parameter(Mandatory)]$State, $Item, [System.Drawing.Point]$Location)

    $menu = New-PSTermMenu -Theme $State.Theme
    if ($Item -and $Item.Key -ne 'menu') {
        $key = [string]$Item.Key
        [void](Add-PSTermMenuItem $menu "Remove '$($Item.Text)' from toolbar" { Set-PSTermToolbarButton -State $State -Key $key -Shown $false }.GetNewClosure() 'The command stays in the menu, on its keys and in the command palette, or can be put back here.')
    }
    [void](Add-PSTermMenuItem $menu 'Customize toolbar...' { Show-PSTermToolbarDialog -State $State }.GetNewClosure())
    $menu.Show($Location)
}

function Move-PSTermToolbarEntry {
    <#
    .SYNOPSIS
        Move one entry of the toolbar editor's flat list ("=" starts a row, "#Name" an area, else a button)
        from one place to another. An area takes its buttons with it. Returns where it is afterwards.
    #>
    param([Parameter(Mandatory)][System.Collections.Generic.List[string]]$List, [int]$From, [int]$To)

    # The first entry is the start of the first row, and nothing goes above it.
    if ($From -lt 1 -or $From -ge $List.Count -or $List[$From] -eq '=') { return $From }
    $length = 1
    if ($List[$From].StartsWith('#')) {
        while ($From + $length -lt $List.Count -and $List[$From + $length] -notmatch '^[=#]') { $length++ }
    }
    $block = $List.GetRange($From, $length)
    if ($To -gt $From) {
        # Down: behind what is there; an area goes behind the whole of the next one.
        if ($length -gt 1 -or $List[$From].StartsWith('#')) {
            $To = [Math]::Max($To, $From + $length)
            if ($To -ge $List.Count) { return $From }
            if ($List[$To].StartsWith('#')) { $To++; while ($To -lt $List.Count -and $List[$To] -notmatch '^[=#]') { $To++ } }
            else { $To++ }
            $To -= $length
        }
    }
    elseif ($length -gt 1 -or $List[$From].StartsWith('#')) {
        # Up: in front of the area before, or to the end of the row before.
        while ($To -gt 1 -and $List[$To] -notmatch '^[=#]') { $To-- }
    }
    $To = [Math]::Max(1, [Math]::Min($To, $List.Count - $length))
    $List.RemoveRange($From, $length)
    $List.InsertRange($To, $block)
    $To
}

function ConvertTo-PSTermToolbarRows {
    <# The editor's flat list and the switches of each row, as the rows that are kept. #>
    param([Parameter(Mandatory)][System.Collections.Generic.List[string]]$List, [Parameter(Mandatory)]$Switches)

    $n = -1
    $items = $null
    $rows = New-Object System.Collections.Generic.List[object]
    foreach ($entry in @($List) + '=') {
        if ($entry -ne '=') { $items.Add($entry); continue }
        if ($n -ge 0) {
            $s = $Switches[$n]
            $rows.Add([pscustomobject]@{ icons = [bool]$s.icons; text = [bool]$s.text; areas = [bool]$s.areas; names = [bool]$s.names; items = $items.ToArray() })
        }
        $n++
        $items = New-Object System.Collections.Generic.List[string]
    }
    $rows.ToArray()
}

function Show-PSTermToolbarDialog {
    <#
    .SYNOPSIS
        Arrange the toolbar: how many rows, what each row shows, and which buttons are where. The toolbar at
        the top of the window shows the result while it is being made.
    #>
    param([Parameter(Mandatory)]$State)

    $shell = New-PSTermDialogShell -State $State -Title 'Customize toolbar' -Width 900 -Height 640
    $scale = $shell.Scale
    $theme = $State.Theme
    $rowHeight = [int]($shell.Form.Font.Height * 1.6)
    $settings = Import-PSTermSettings -Root $State.Root

    $names = [ordered]@{}
    foreach ($item in $State.Ribbon.Items) { if ($item.Key -ne 'menu') { $names[$item.Key] = $item } }

    # One object the handlers share: the flat list, the switches of each row, and what is being dragged.
    $edit = @{ List = (New-Object System.Collections.Generic.List[string]); Switches = (New-Object System.Collections.Generic.List[object]); Drag = -1; Busy = $false; Keys = @() }
    $load = {
        param($rows)
        $edit.List.Clear(); $edit.Switches.Clear()
        foreach ($row in @($rows)) {
            $edit.List.Add('=')
            foreach ($entry in @($row.items)) { if ($entry.StartsWith('#') -or $names.Contains($entry)) { $edit.List.Add($entry) } }
            $edit.Switches.Add(@{ icons = [bool]$row.icons; text = [bool]$row.text; areas = [bool]$row.areas; names = [bool]$row.names })
        }
    }.GetNewClosure()
    & $load @(Get-PSTermToolbarLayout -State $State -Settings $settings)

    $preview = New-Object PSTerm.Render.RibbonBar
    $preview.Font = New-PSTermFont
    $preview.Dock = 'Top'
    $preview.Enabled = $false
    $preview.AccessibleName = 'Toolbar preview'
    foreach ($item in $names.Values) {
        $copy = New-Object PSTerm.Render.RibbonItem
        $copy.Key = $item.Key; $copy.Text = $item.Text; $copy.Glyph = $item.Glyph; $copy.Fallback = $item.Fallback
        $copy.DropDown = $item.DropDown -or $item.Key -eq 'export'; $copy.Wide = $item.Wide
        $preview.Items.Add($copy)
    }

    $head = New-Object System.Windows.Forms.FlowLayoutPanel
    $head.Dock = 'Top'
    $head.FlowDirection = 'TopDown'
    $head.WrapContents = $false
    $head.AutoSize = $true
    $head.Padding = New-Object System.Windows.Forms.Padding(0, [int](8 * $scale), 0, [int](8 * $scale))

    $count = New-Object PSTerm.Render.ThemedComboBox
    $count.DropDownStyle = 'DropDownList'
    foreach ($n in 1..4) { [void]$count.Items.Add("$n row$(if ($n -gt 1) { 's' })") }
    $count.Width = [int](110 * $scale)
    $count.AccessibleName = 'Number of rows'
    $head.Controls.Add($count)
    $switchRows = New-Object System.Windows.Forms.FlowLayoutPanel
    $switchRows.FlowDirection = 'TopDown'
    $switchRows.WrapContents = $false
    $switchRows.AutoSize = $true
    $switchRows.Margin = New-Object System.Windows.Forms.Padding(0)
    $head.Controls.Add($switchRows)

    $placed = New-Object PSTerm.Render.ThemedListBox
    $placed.Dock = 'Fill'
    $placed.ItemHeight = $rowHeight
    $placed.AccessibleName = 'On toolbar, in order'
    $others = New-Object PSTerm.Render.ThemedListBox
    $others.Dock = 'Fill'
    $others.ItemHeight = $rowHeight
    $others.AccessibleName = 'Buttons not on toolbar'

    $side = New-Object System.Windows.Forms.FlowLayoutPanel
    $side.Dock = 'Right'
    $side.FlowDirection = 'TopDown'
    $side.WrapContents = $false
    $side.Width = [int](150 * $scale)
    $side.Padding = New-Object System.Windows.Forms.Padding([int](10 * $scale), 0, [int](10 * $scale), 0)
    $buttons = @{}
    foreach ($entry in @(
            @('Up', 'Move up', 'Move the selected button or area towards the start.'),
            @('Down', 'Move down', 'Move the selected button or area towards the end.'),
            @('Remove', 'Remove', 'Take the button off the toolbar; for an area, its buttons join the one before.'),
            @('Add', 'Add', 'Put the button selected at the right onto the toolbar, after the selected entry.'),
            @('Area', 'New area...', 'Start an area before the selected button.'),
            @('Rename', 'Rename area...', 'Give the selected area another name.'))) {
        $b = New-Object System.Windows.Forms.Button
        $b.Text = $entry[1]
        $b.Height = $shell.RowHeight
        $b.Width = [int](130 * $scale)
        $b.Margin = New-Object System.Windows.Forms.Padding(0, 0, 0, [int](6 * $scale))
        $shell.Tips.SetTip($b, $entry[2])
        $buttons[$entry[0]] = $b
        $side.Controls.Add($b)
    }
    $reset = New-Object System.Windows.Forms.Button
    $reset.Text = 'Standard toolbar'
    $reset.Height = $shell.RowHeight
    $reset.Width = [System.Windows.Forms.TextRenderer]::MeasureText($reset.Text, $shell.Form.Font).Width + [int](28 * $scale)
    $shell.Tips.SetTip($reset, 'One row with the buttons PSTerm comes with.')
    $shell.Flow.Controls.Add($reset)

    $sync = {
        $i = $placed.SelectedIndex
        $entry = $(if ($i -ge 0 -and $i -lt $edit.List.Count) { $edit.List[$i] } else { '' })
        $on = ($entry -and $entry -ne '=')
        $buttons.Up.Enabled = $on -and $i -gt 1
        $buttons.Down.Enabled = $on -and $i -lt $edit.List.Count - 1
        $buttons.Remove.Enabled = $on
        $buttons.Add.Enabled = $others.SelectedIndex -ge 0
        $buttons.Rename.Enabled = $entry.StartsWith('#')
    }.GetNewClosure()

    # The lists and the preview, from the flat list. -Select: the entry to leave selected.
    $show = {
        param([int]$Select = -1)
        $edit.Busy = $true
        $top = $placed.TopIndex
        $placed.BeginUpdate()
        $placed.Items.Clear()
        $row = 0
        foreach ($entry in $edit.List) {
            $line = New-Object PSTerm.Render.ThemedListRow
            if ($entry -eq '=') { $row++; $line.Text = "Row $row"; $line.IsHeader = $true }
            elseif ($entry.StartsWith('#')) { $line.Text = $(if ($entry.Length -gt 1) { $entry.Substring(1) } else { '(no name)' }); $line.Note = 'area' }
            else { $line.Text = $names[$entry].Text; $line.Indented = $true }
            [void]$placed.Items.Add($line)
        }
        if ($Select -ge 0 -and $Select -lt $placed.Items.Count) { $placed.SelectedIndex = $Select }
        if ($placed.Items.Count) { $placed.TopIndex = [Math]::Max(0, [Math]::Min($top, $placed.Items.Count - 1)) }
        $placed.EndUpdate()
        $edit.Keys = @($names.Keys | Where-Object { -not $edit.List.Contains($_) })
        $kept = $others.SelectedIndex
        $others.Items.Clear()
        foreach ($key in $edit.Keys) { [void]$others.Items.Add($names[$key].Text) }
        if ($others.Items.Count) { $others.SelectedIndex = [Math]::Max(0, [Math]::Min($kept, $others.Items.Count - 1)) }
        Set-PSTermRibbonRows -Ribbon $preview -Layout @(ConvertTo-PSTermToolbarRows -List $edit.List -Switches $edit.Switches)
        $preview.Relayout()
        $edit.Busy = $false
        & $sync
    }.GetNewClosure()

    # A line of four switches for each row.
    $switches = {
        # Taken over for the handlers made in here, which get the locals of this block only.
        $model = $edit; $redraw = $show; $entries = $placed
        $edit.Busy = $true
        foreach ($old in @($switchRows.Controls)) { $switchRows.Controls.Remove($old); $old.Dispose() }
        for ($r = 0; $r -lt $edit.Switches.Count; $r++) {
            $line = New-Object System.Windows.Forms.FlowLayoutPanel
            $line.AutoSize = $true
            $line.WrapContents = $false
            $line.Margin = New-Object System.Windows.Forms.Padding(0)
            $label = New-Object System.Windows.Forms.Label
            $label.Text = "Row $($r + 1):"
            $label.AutoSize = $true
            $label.Margin = New-Object System.Windows.Forms.Padding(0, [int](4 * $scale), [int](8 * $scale), 0)
            $line.Controls.Add($label)
            $set = $edit.Switches[$r]
            foreach ($one in @(@('icons', 'Icons'), @('text', 'Text'), @('areas', 'Area lines'), @('names', 'Area names'))) {
                $box = New-Object System.Windows.Forms.CheckBox
                $box.Text = $one[1]
                $box.AutoSize = $true
                $box.AccessibleName = "Row $($r + 1): $($one[1])"
                $box.Checked = [bool]$set[$one[0]]
                $box.Tag = [pscustomobject]@{ Set = $set; Name = $one[0] }
                $box.Add_CheckedChanged({
                    param($sender, $e)
                    if ($model.Busy) { return }
                    $tag = $sender.Tag
                    $tag.Set[$tag.Name] = [bool]$sender.Checked
                    # A row shows icons or text at least.
                    if (-not $tag.Set.icons -and -not $tag.Set.text) {
                        $other = $(if ($tag.Name -eq 'icons') { 'Text' } else { 'Icons' })
                        foreach ($sibling in $sender.Parent.Controls) { if ($sibling.Text -eq $other) { $sibling.Checked = $true } }
                    }
                    & $redraw $entries.SelectedIndex
                }.GetNewClosure())
                $line.Controls.Add($box)
            }
            $switchRows.Controls.Add($line)
        }
        Set-PSTermFormTheme -Control $switchRows -Theme $theme
        $count.SelectedIndex = $edit.Switches.Count - 1
        $edit.Busy = $false
    }.GetNewClosure()

    $count.Add_SelectedIndexChanged({
        if ($edit.Busy) { return }
        $want = $count.SelectedIndex + 1
        while ($edit.Switches.Count -lt $want) {
            $last = $edit.Switches[$edit.Switches.Count - 1]
            $edit.Switches.Add(@{ icons = $last.icons; text = $last.text; areas = $last.areas; names = $last.names })
            $edit.List.Add('=')
        }
        while ($edit.Switches.Count -gt $want) {
            # The buttons of a row that goes join the one above.
            $edit.List.RemoveAt($edit.List.LastIndexOf('='))
            $edit.Switches.RemoveAt($edit.Switches.Count - 1)
        }
        & $switches
        & $show
    }.GetNewClosure())

    $move = {
        param([int]$By)
        $i = $placed.SelectedIndex
        if ($i -lt 1) { return }
        & $show (Move-PSTermToolbarEntry -List $edit.List -From $i -To ($i + $By))
    }.GetNewClosure()
    $buttons.Up.Add_Click({ & $move -1 }.GetNewClosure())
    $buttons.Down.Add_Click({ & $move 1 }.GetNewClosure())
    $buttons.Remove.Add_Click({
        $i = $placed.SelectedIndex
        if ($i -lt 1 -or $edit.List[$i] -eq '=') { return }
        $edit.List.RemoveAt($i)
        & $show ([Math]::Min($i, $edit.List.Count - 1))
    }.GetNewClosure())
    $add = {
        $k = $others.SelectedIndex
        if ($k -lt 0) { return }
        $i = $placed.SelectedIndex
        $at = $(if ($i -ge 0) { $i + 1 } else { $edit.List.Count })
        $edit.List.Insert($at, [string]$edit.Keys[$k])
        & $show $at
    }.GetNewClosure()
    $buttons.Add.Add_Click($add)
    $others.Add_DoubleClick($add)
    $others.Add_SelectedIndexChanged({ if (-not $edit.Busy) { & $sync } }.GetNewClosure())
    $rename = {
        $i = $placed.SelectedIndex
        if ($i -lt 1 -or -not $edit.List[$i].StartsWith('#')) { return }
        $answer = Show-PSTermInputDialog -State $State -Title 'Rename area' -Prompt 'Area name:' -Value $edit.List[$i].Substring(1)
        if (-not $answer) { return }
        $edit.List[$i] = "#$($answer.Value.Trim())"
        & $show $i
    }.GetNewClosure()
    $buttons.Rename.Add_Click($rename)
    $placed.Add_DoubleClick($rename)
    $buttons.Area.Add_Click({
        $answer = Show-PSTermInputDialog -State $State -Title 'New area' -Prompt 'New area name:'
        if (-not $answer) { return }
        $i = $placed.SelectedIndex
        $at = $(if ($i -ge 1) { $i } else { $edit.List.Count })
        $edit.List.Insert($at, "#$($answer.Value.Trim())")
        & $show $at
    }.GetNewClosure())
    $reset.Add_Click({
        & $load @([pscustomobject]@{ icons = $true; text = $true; areas = $true; names = $true; items = @($State.ToolbarDefault) })
        & $switches
        & $show
    }.GetNewClosure())

    # Entries are also dragged to their place: the list shows the new order as the pointer moves.
    $placed.Add_SelectedIndexChanged({ if (-not $edit.Busy) { & $sync } }.GetNewClosure())
    $placed.Add_MouseDown({ param($sender, $e) $edit.Drag = $(if ($e.Button -eq 'Left') { $sender.IndexFromPoint($e.Location) } else { -1 }) }.GetNewClosure())
    $placed.Add_MouseUp({ $edit.Drag = -1; $placed.Cursor = [System.Windows.Forms.Cursors]::Default }.GetNewClosure())
    $placed.Add_MouseMove({
        param($sender, $e)
        if ($edit.Drag -lt 1 -or $e.Button -ne 'Left' -or $edit.List[$edit.Drag] -eq '=') { return }
        $sender.Cursor = [System.Windows.Forms.Cursors]::SizeNS
        $at = $sender.IndexFromPoint($e.Location)
        if ($at -lt 0 -or $at -eq $edit.Drag -or $at -ge $edit.List.Count) { return }
        $edit.Drag = Move-PSTermToolbarEntry -List $edit.List -From $edit.Drag -To ([Math]::Max(1, $at))
        & $show $edit.Drag
    }.GetNewClosure())

    $lists = New-Object PSTerm.Render.ThemedPanel
    $lists.Dock = 'Fill'
    $lists.Controls.Add($placed)
    $lists.Controls.Add($side)
    $spare = New-Object PSTerm.Render.ThemedPanel
    $spare.Dock = 'Right'
    $spare.Width = [int](220 * $scale)
    $spareTitle = New-Object System.Windows.Forms.Label
    $spareTitle.Text = 'Not on toolbar'
    $spareTitle.Dock = 'Top'
    $spareTitle.Height = $rowHeight
    $spareTitle.TextAlign = 'MiddleLeft'
    $spare.Controls.Add($others)
    $spare.Controls.Add($spareTitle)
    $lists.Controls.Add($spare)
    $shell.Tips.SetTip($placed, 'The toolbar in order: rows, areas and buttons. Drag an entry to its place.')
    $shell.Body.Controls.Add($lists)
    $shell.Body.Controls.Add($head)
    $shell.Body.Controls.Add($preview)
    Set-PSTermFormTheme -Control $shell.Form -Theme $theme
    $preview.ApplyTheme((New-PSTermControlTheme -Theme $theme))
    & $switches
    & $show 1

    try {
        if ($shell.Form.ShowDialog($State.Form) -ne 'OK') { return }
        $settings = Import-PSTermSettings -Root $State.Root
        $settings.toolbarLayout = @(ConvertTo-PSTermToolbarRows -List $edit.List -Switches $edit.Switches)
        $settings.toolbarRemoved = @($State.ToolbarOwn | Where-Object { -not $edit.List.Contains($_) })
        Save-PSTermSettings -Root $State.Root -Settings $settings
        Set-PSTermToolbar -State $State -Settings $settings
    }
    finally { $shell.Form.Dispose(); $shell.Tips.Dispose() }
}

function Get-PSTermImportEntries {
    <# The ways to bring connections in: label, what to do (with $State in scope) and tooltip. #>
    @(
        @('Scan network for SSH...', { Show-PSTermNetworkScan -State $State }, 'Find SSH servers in an address range and add the ones you select.'),
        @('From CSV file...', { Invoke-PSTermImportCsv -State $State }, 'Create connections from a spreadsheet export, for example a NetBox IP address list.'),
        @('From PSTerm session file...', { Invoke-PSTermImportSessions -State $State }, 'Load a .psterm file exported from PSTerm.'),
        @('From PuTTY sessions', { Invoke-PSTermImportPutty -State $State }, 'Read the sessions saved by PuTTY on this PC.'),
        @('From PuTTY .reg file...', { Invoke-PSTermImportPutty -State $State -File }, 'Read PuTTY sessions from a .reg file, exported on another PC with regedit (HKEY_CURRENT_USER\Software\SimonTatham\PuTTY\Sessions). The file is only read, never merged into the registry.'),
        @('From ssh_config hosts', { Invoke-PSTermImportSshConfig -State $State }, 'Read the hosts in ~/.ssh/config.'),
        @('From SecureCRT sessions...', { Invoke-PSTermImportSecureCrt -State $State }, 'Read SecureCRT''s Sessions folder and keep its folders. Passwords are not imported.'),
        @('From MobaXterm export...', { Invoke-PSTermImportMobaXterm -State $State }, 'Read a .mxtsessions file exported from MobaXterm (SSH sessions). Passwords are not imported.'),
        @('From mRemoteNG file...', { Invoke-PSTermImportMRemoteNG -State $State }, 'Read mRemoteNG''s confCons.xml and keep its folders (SSH and Telnet connections). Passwords are not imported.'),
        @('From NetBox...', { Invoke-PSTermImportNetBox -State $State }, 'Read the devices of a NetBox server through its API, with a folder per site or role.'),
        @('From LANCOM LMC...', { Invoke-PSTermImportLmc -State $State }, 'Read the devices of LANCOM Management Cloud projects, with a folder per project and site. Run it again to bring them up to date.')
    )
}

function Show-PSTermImportMenu {
    param([Parameter(Mandatory)]$State, [System.Drawing.Point]$Location)

    $menu = New-PSTermMenu -Theme $State.Theme
    foreach ($entry in @(Get-PSTermImportEntries)) {
        $item = $menu.Items.Add($entry[0])
        $item.ToolTipText = $entry[2]
        $item.Add_Click($entry[1].GetNewClosure())
    }
    $menu.Show($Location)
}

function Show-PSTermExportMenu {
    param([Parameter(Mandatory)]$State, [System.Drawing.Point]$Location)

    # With nothing selected or open there is only one thing to export: no menu with one entry.
    $choices = @(Get-PSTermExportChoices -State $State)
    if (-not $choices.Count) { Invoke-PSTermExportSessions -State $State -Scope All; return }

    $menu = New-PSTermMenu -Theme $State.Theme
    $all = $menu.Items.Add('All connections...')
    $all.ToolTipText = 'Save every connection and folder to a .psterm file.'
    $all.Add_Click({ Invoke-PSTermExportSessions -State $State -Scope All }.GetNewClosure())

    foreach ($choice in $choices) {
        $item = $menu.Items.Add($choice.Text)
        $item.Tag = $choice
        $item.Add_Click({
            param($sender, $e)
            $what = $sender.Tag
            Invoke-PSTermExportSessions -State $State -Scope $what.Scope -Target $what.Target -Ids $what.Ids
        }.GetNewClosure())
    }
    $menu.Show($Location)
}

# =============================================================================
# Session tree
# =============================================================================

function Start-PSTermBackgroundWork {
    <#
    .SYNOPSIS
        Start the timers that keep the window in step with the outside world:
        serial ports appearing, and names arriving from DNS.
    #>
    param([Parameter(Mandatory)]$State)

    $settings = Import-PSTermSettings -Root $State.Root
    if ($settings.detectSerialPorts) {
        $State.Ports = New-Object PSTerm.Automation.SerialPortWatcher
        $State.Ports.Start(1500)
    }

    $timer = New-Object System.Windows.Forms.Timer
    $timer.Interval = 700
    $timer.Add_Tick({
        Update-PSTermDetectedPorts -State $State
        Update-PSTermLookups -State $State
        Update-PSTermTabActivity -State $State
        Update-PSTermSerialStatus -State $State
        Update-PSTermTabWatches -State $State
        Update-PSTermFromDisk -State $State
    }.GetNewClosure())
    $timer.Start()
    $State.MainTimer = $timer
}

function Update-PSTermFromDisk {
    <# Show what was saved to the connection list elsewhere (another PC using the same profile folder). #>
    param([Parameter(Mandatory)]$State, [switch]$Now)
    if (-not $Now) {
        if ([DateTime]::UtcNow -lt $State.NextDiskCheck) { return }
        # Not while a dialog is open over the window (it works on what it was opened with), nor mid-drag.
        if ([System.Windows.Forms.Form]::ActiveForm -ne $State.Form -or [System.Windows.Forms.Control]::MouseButtons -ne 'None') { return }
    }
    $watch = [System.Diagnostics.Stopwatch]::StartNew()
    try {
        $file = New-Object System.IO.FileInfo((Get-PSTermProfilePath -Root $State.Root))
        if ($file.Exists) {
            $stamp = "$($file.FullName)|$($file.LastWriteTimeUtc.Ticks)|$($file.Length)"
            if ($stamp -ne $State.DiskStamp) {
                $State.DiskStamp = $stamp
                if (Sync-PSTermProfiles -Root $State.Root -Store $State.Store) {
                    Update-PSTermTree -State $State
                    Set-PSTermStatusMessage -State $State -Message 'The connection list was changed elsewhere and has been updated here.'
                }
            }
        }
    }
    catch { $State.DiskStamp = '' }
    # Snippets changed elsewhere: their buttons follow.
    try {
        if ($State.SnippetBar -and $State.SnippetBar.Visible) {
            $file = New-Object System.IO.FileInfo((Get-PSTermSnippetPath -Root $State.Root))
            if ($file.Exists) {
                $stamp = "$($file.FullName)|$($file.LastWriteTimeUtc.Ticks)|$($file.Length)"
                if ($stamp -ne $State.SnippetStamp) { $State.SnippetStamp = $stamp; Update-PSTermSnippetBar -State $State }
            }
        }
    }
    catch { $State.SnippetStamp = '' }
    # A share that answers slowly, or not at all, is asked less often.
    $State.NextDiskCheck = [DateTime]::UtcNow.AddSeconds($(if ($watch.ElapsedMilliseconds -gt 500) { 60 } else { 3 }))
}

function Get-PSTermSuggestionSource {
    <# What the Connect to box can offer: saved connections, the serial ports there are, and cmd. #>
    param([Parameter(Mandatory)]$State)

    $names = New-Object System.Collections.Generic.List[string]
    $hosts = New-Object System.Collections.Generic.List[string]
    $hints = New-Object System.Collections.Generic.List[string]
    foreach ($p in @($State.Store.profiles)) {
        $address = ''
        if ($p.type -eq 'SSH') { $address = [string]$p.ssh.host } elseif ($p.type -eq 'Telnet') { $address = [string]$p.telnet.host }
        $names.Add([string]$p.name); $hosts.Add($address); $hints.Add((Get-PSTermProfileTarget -Profile $p))
    }
    $baud = [string](Import-PSTermSettings -Root $State.Root).detectedPortBaud
    foreach ($port in @([System.IO.Ports.SerialPort]::GetPortNames() | Sort-Object -Unique)) {
        $names.Add("${port}:$baud"); $hosts.Add(''); $hints.Add('Serial port on this PC')
    }
    $names.Add('cmd'); $hosts.Add(''); $hints.Add('Command Prompt on this PC')
    [pscustomobject]@{ Names = $names.ToArray(); Hosts = $hosts.ToArray(); Hints = $hints.ToArray() }
}

function Get-PSTermSuggestions {
    <#
    .SYNOPSIS
        The entries that fit what is typed, best first: Text, Hint and the Completion that goes into the box.
        "user@" and "telnet " stay in front of the address they complete.
    #>
    param([Parameter(Mandatory)]$Source, [AllowEmptyString()][string]$Text, [int]$Max = 8)

    $prefix = ''
    $needle = $Text.TrimStart()
    if ($needle -match '^(telnet\s+|[^\s@]+@)(.*)$') { $prefix = $Matches[1]; $needle = $Matches[2] }
    if (-not $needle.Trim()) { return }
    foreach ($i in [PSTerm.Render.FuzzyMatch]::Best($Source.Names, $Source.Hosts, $needle.Trim(), $Max)) {
        $name = $Source.Names[$i]
        $address = $Source.Hosts[$i]
        if ($prefix) {
            if (-not $address) { continue }
            [pscustomobject]@{ Text = "$prefix$address"; Hint = $name; Completion = "$prefix$address" }
        }
        else { [pscustomobject]@{ Text = $name; Hint = $Source.Hints[$i]; Completion = $name } }
    }
}

function Update-PSTermSuggestions {
    <# Show what fits under the Connect to box, or nothing. #>
    param([Parameter(Mandatory)]$State)

    $list = $State.Suggest
    if (-not $State.SuggestSource) { $State.SuggestSource = Get-PSTermSuggestionSource -State $State }
    $found = @(Get-PSTermSuggestions -Source $State.SuggestSource -Text $State.QuickBox.Text)
    # Nothing to add when the one entry is exactly what is there already.
    if (-not $found.Count -or ($found.Count -eq 1 -and $found[0].Completion -eq $State.QuickBox.Text)) { $list.Visible = $false; return }

    $list.Font = $State.QuickBox.Font
    $list.ApplyTheme((New-PSTermControlTheme -Theme $State.Theme))
    $list.SetItems([string[]]@($found | ForEach-Object { $_.Text }), [string[]]@($found | ForEach-Object { $_.Hint }), [string[]]@($found | ForEach-Object { $_.Completion }))
    $frame = $State.QuickBox.Parent
    $at = $State.Form.PointToClient($frame.PointToScreen((New-Object System.Drawing.Point(0, $frame.Height))))
    $list.SetBounds($at.X, $at.Y, [Math]::Min($frame.Width, [int](640 * $State.Scale)), $list.Height)
    $list.Visible = $true
    $list.BringToFront()
}

function Set-PSTermStatusMessage {
    param(
        [Parameter(Mandatory)]$State,
        [string]$Message,
        [ValidateSet('Info', 'Warning', 'Danger')][string]$Level = 'Info',
        # A message about one tab goes away when another tab is looked at.
        $Tab = $null
    )

    if ($State.PSObject.Properties['StatusTab']) { $State.StatusTab = $Tab }
    $State.StatusLeft.Text = $Message
    $State.StatusLeft.ForeColor = switch ($Level) {
        'Warning' { $State.Theme.Warning }
        'Danger'  { $State.Theme.Danger }
        default   { $State.Theme.TextMuted }
    }
}

function Update-PSTermStatus {
    param([Parameter(Mandatory)]$State)

    $tab = Get-PSTermActiveTab -State $State
    $ribbon = $State.Ribbon

    if ($State.PSObject.Properties['StatusTab'] -and $State.StatusTab -and -not [object]::ReferenceEquals($State.StatusTab, $tab)) {
        $State.StatusTab = $null
        $State.StatusLeft.Text = ''
    }

    Update-PSTermStartPage -State $State
    Update-PSTermFindBar -State $State
    Update-PSTermSnippetBarState -State $State

    # The toolbar enables what the current tab can do.
    if ($ribbon) {
        $has = [bool]$tab
        $live = $has -and -not $tab.Closed
        $serial = $has -and $tab.Profile.type -eq 'Serial' -and $live
        foreach ($key in 'reconnect', 'duplicate', 'close', 'paste', 'selectall', 'find', 'clear', 'reset') { $ribbon.SetEnabled($key, $has) }

        $ribbon.SetEnabled('break', $serial)
        # Always on: the menu is also where the credentials are managed, and that does not need a
        # connection. Only the "send" entries inside it depend on a live session.
        $ribbon.SetEnabled('creds', $true)
        $ribbon.SetEnabled('snippets', $true)
        $ribbon.SetEnabled('broadcast', $true)
        $ribbon.SetEnabled('transfer', $true)
    }

    if (-not $tab) {
        $State.StatusRight.Text = ''
        $State.Form.Text = (@('PSTerm', [string]$State.ProfileName, (Get-PSTermWorkspaceLabel -State $State)) | Where-Object { $_ }) -join ' - '
        Update-PSTermWindowTitle -State $State
        return
    }

    $terminal = $tab.Control
    $parts = New-Object System.Collections.Generic.List[string]
    $parts.Add("$($terminal.Cols)x$($terminal.Rows)")
    $parts.Add([string]$tab.Profile.type)
    $parts.Add((Get-PSTermValueLabel $tab.Profile.terminal.encoding))
    if ($tab.Logger) { $parts.Add('logging') }
    if ($tab.Watch) { $parts.Add($(if ($tab.Watch.Kind -eq 'quiet') { 'waiting for quiet' } else { 'waiting for text' })) }
    $serial = Get-PSTermSerialBackend -Tab $tab
    if ($serial) {
        $parts.Add("$($serial.Settings.BaudRate) baud")
        $lines = Get-PSTermSerialLineText -Backend $serial
        if ($lines) { $parts.Add($lines) }
    }
    $parts.Add($(if ($tab.Closed) { 'disconnected' } else { 'connected' }))

    $State.StatusRight.Text = ($parts -join '   |   ')

    $title = if ($tab.RemoteTitle) { "$($tab.Item.Title)  -  $($tab.RemoteTitle)" } else { $tab.Item.Title }
    $State.Form.Text = (@($title, 'PSTerm', [string]$State.ProfileName, (Get-PSTermWorkspaceLabel -State $State)) | Where-Object { $_ }) -join ' - '
    Update-PSTermWindowTitle -State $State
}

# =============================================================================
# Keyboard shortcuts
# =============================================================================

function Invoke-PSTermShortcut {
    param($State, $EventArgs)

    # Keys for commands and snippets come from Settings (the Keys page). The table is kept until Settings is saved.
    if (-not ($State.PSObject.Properties['KeyMap'] -and $State.KeyMap)) {
        $State | Add-Member -NotePropertyName KeyMap -NotePropertyValue (Get-PSTermKeyMap -Settings (Import-PSTermSettings -Root $State.Root)) -Force
    }
    $keys = $EventArgs.KeyData
    if ($State.KeyMap.ContainsKey([int]$keys)) {
        # Plain Ctrl+letter belongs to the device (Ctrl+R reverse search, Ctrl+W deletes a word, Ctrl+B
        # cursor-left): such a key only does its command where the focus is not in a terminal.
        $mods = $keys -band [System.Windows.Forms.Keys]::Modifiers
        $code = $keys -band [System.Windows.Forms.Keys]::KeyCode
        $deviceKey = $mods -eq [System.Windows.Forms.Keys]::Control -and $code -ge [System.Windows.Forms.Keys]::A -and $code -le [System.Windows.Forms.Keys]::Z
        if ($deviceKey -and (Get-PSTermFocusedControl -State $State) -is [PSTerm.Render.TerminalControl]) { return }
        $EventArgs.SuppressKeyPress = $true
        $EventArgs.Handled = $true
        Invoke-PSTermKeyAction -State $State -Action $State.KeyMap[[int]$keys]
        return
    }

    # Ctrl+Shift+1..9 jumps straight to a tab.
    if ($EventArgs.Control -and $EventArgs.Shift -and -not $EventArgs.Alt -and
        $EventArgs.KeyCode -ge [System.Windows.Forms.Keys]::D1 -and $EventArgs.KeyCode -le [System.Windows.Forms.Keys]::D9) {
        $index = [int]$EventArgs.KeyCode - [int][System.Windows.Forms.Keys]::D1
        # Ctrl+Shift+6 is the stop key of Cisco devices: in a terminal it goes to the device, not to tab 6.
        if ($index -eq 5 -and (Get-PSTermFocusedControl -State $State) -is [PSTerm.Render.TerminalControl]) { return }
        if ($index -lt $State.TabStrip.Count) {
            $EventArgs.SuppressKeyPress = $true
            $State.TabStrip.SelectedIndex = $index
        }
    }
}

function Get-PSTermFocusedControl {
    <# The control that has the keyboard: Form.ActiveControl stops at the first container (the split view). #>
    param([Parameter(Mandatory)]$State)
    $control = $State.Form.ActiveControl
    while ($control -is [System.Windows.Forms.ContainerControl] -and $control.ActiveControl) { $control = $control.ActiveControl }
    $control
}

function Invoke-PSTermKeyAction {
    <# Do what a key is set to do: a command from Settings' Keys page, or "snippet:<id>". #>
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)][string]$Action)

    if ($Action -like 'snippet:*') {
        $id = $Action.Substring(8)
        $snippet = @(Import-PSTermSnippets -Root $State.Root -WarningAction SilentlyContinue) | Where-Object { $_.id -eq $id } | Select-Object -First 1
        if (-not $snippet) { Set-PSTermStatusMessage -State $State -Message 'The snippet on that key no longer exists.' -Level Warning; return }
        Invoke-PSTermSnippet -State $State -Snippet $snippet -FromKey
        return
    }
    $tab = Get-PSTermActiveTab -State $State
    switch ($Action) {
        'palette' { Show-PSTermCommandPalette -State $State }
        'quickconnect' { Enter-PSTermQuickBox -State $State }
        'search' { Set-PSTermSidebar -State $State -Visible $true; $State.SearchBox.Focus() | Out-Null; $State.SearchBox.SelectAll() }
        'newconnection' { Invoke-PSTermNewConnection -State $State }
        'duplicate' { if ($tab) { [void](New-PSTermSessionTab -State $State -Profile $tab.Profile -Temporary:([bool]$tab.Temp)) } }
        'reconnect' { Restart-PSTermTab -State $State }
        'closetab' { Close-PSTermTab -State $State }
        'nexttab' { Select-PSTermNextTab -State $State -Delta 1 }
        'prevtab' { Select-PSTermNextTab -State $State -Delta -1 }
        'find' { Show-PSTermFind -State $State }
        'clearscrollback' { if ($tab) { $tab.Control.ClearScrollback() } }
        'prevcommand' { if ($tab) { Move-PSTermToCommand -State $State -Tab $tab } }
        'nextcommand' { if ($tab) { Move-PSTermToCommand -State $State -Tab $tab -Newer } }
        'copyoutput' { if ($tab) { Copy-PSTermCommandOutput -State $State -Tab $tab } }
        'break' { Invoke-PSTermSendBreak -State $State }
        'broadcast' { Show-PSTermBroadcastDialog -State $State }
        'snippets' {
            $at = $(if ($tab) { $tab.Control.PointToScreen((New-Object System.Drawing.Point(20, 20))) } else { [System.Windows.Forms.Cursor]::Position })
            Show-PSTermSnippetMenu -State $State -Location $at
        }
        'sidebar' { Set-PSTermSidebar -State $State -Toggle }
        'settings' { Show-PSTermSettings -State $State }
        'layoutsingle' { Set-PSTermPaneLayout -State $State -Layout Single }
        'layoutcolumns' { Set-PSTermPaneLayout -State $State -Layout Columns }
        'layoutrows' { Set-PSTermPaneLayout -State $State -Layout Rows }
        'layoutgrid' { Set-PSTermPaneLayout -State $State -Layout Grid }
        'nextpane' { Select-PSTermNextPane -State $State }
        'splitright' { Add-PSTermSplitPane -State $State -Edge Right }
        'splitdown' { Add-PSTermSplitPane -State $State -Edge Bottom }
        'closepane' { Remove-PSTermPane -State $State }
        'paneleft' { Select-PSTermPaneToward -State $State -Direction Left }
        'paneright' { Select-PSTermPaneToward -State $State -Direction Right }
        'paneup' { Select-PSTermPaneToward -State $State -Direction Top }
        'panedown' { Select-PSTermPaneToward -State $State -Direction Bottom }
    }
}

function Select-PSTermNextTab {
    param($State, [int]$Delta)
    $count = $State.TabStrip.Count
    if ($count -eq 0) { return }
    $next = ($State.TabStrip.SelectedIndex + $Delta + $count) % $count
    $State.TabStrip.SelectedIndex = $next
}
