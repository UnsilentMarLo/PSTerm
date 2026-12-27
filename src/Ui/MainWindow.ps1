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
    $topBar.Padding = New-Object System.Windows.Forms.Padding([int](8 * $scale), $padY, [int](8 * $scale), $padY)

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
    $sidebarButton.AccessibleName = 'Hide the connection list'
    $sidebarExpand.AccessibleName = 'Show the connection list'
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
    [void]$ribbon.Add('Connection', 'new',       'New',       ([string][char]0xE710), '+', 'New connection. Opens the connection editor (Ctrl+Shift+T types a destination instead).')
    [void]$ribbon.Add('Connection', 'reconnect', 'Reconnect', ([string][char]0xE72C), 'R', 'Close this session and connect again with the same settings (Ctrl+Shift+R).')
    [void]$ribbon.Add('Connection', 'duplicate', 'Duplicate', ([string][char]0xE8A7), 'D', 'Open another session to the same device in a new tab.')
    [void]$ribbon.Add('Connection', 'close',     'Close',     ([string][char]0xE711), 'X', 'Close this tab (Ctrl+Shift+W).')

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
    $exportItem.DropDown = $true
    $sideItem = $ribbon.Add('View', 'sidebar', 'Connections', ([string][char]0xE700), 'S', 'Show or hide connection list (Ctrl+B).')
    $sideItem.Toggle = $true
    $sideItem.Checked = [bool]$settings.sidebarVisible
    $layoutItem = $ribbon.Add('View', 'layout', 'Layout', ([string][char]0xE8A9), 'L', 'Show several tabs at once, side by side, one above the other or in a grid, and arrange them. A click on a tab puts it in the pane marked as active.')
    $layoutItem.DropDown = $true
    [void]$ribbon.Add('View', 'theme', 'Theme', ([string][char]0xE790), 'T', 'Switch between the dark and the light interface.')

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
        $b.Dock = 'Fill'
        $b.Margin = New-Object System.Windows.Forms.Padding(0, 0, [int](4 * $scale), 0)
        $buttons += $b
    }
    $newButton, $folderButton, $editButton, $pinButton, $deleteButton = $buttons
    for ($i = 0; $i -lt 5; $i++) { $treeButtons.Controls.Add($buttons[$i], $i, 0) }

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
    $split.Panel2.Controls.Add($tabHost)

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
    Set-PSTermSidebar -State $state -Visible ([bool]$settings.sidebarVisible) -NoSave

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
        [void]$state.Form.BeginInvoke([System.Action]{ Open-PSTermDroppedSessions -State $state -Pick $pick -Pane $pane -Edge $edge }.GetNewClosure())
    }.GetNewClosure())
    $tabs.Add_SessionsDropped({
        param($sender, $e)
        $pick = Get-PSTermDropSelection -Nodes $e.Nodes
        $index = $e.Index
        [void]$state.Form.BeginInvoke([System.Action]{ Open-PSTermDroppedSessions -State $state -Pick $pick -Index $index }.GetNewClosure())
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

    # A saved name that begins with what is typed is offered, and taken only with Tab: completing by itself
    # could turn "sw1" into the saved "sw10".
    $quickBox.Add_TextChanged({
        if (-not $quickBox.Focused) { return }
        $name = Get-PSTermNameCompletion -Store $state.Store -Text $quickBox.Text
        if ($name) { Set-PSTermStatusMessage -State $state -Message "Tab completes: $name" }
    }.GetNewClosure())
    $quickBox.Add_PreviewKeyDown({
        param($sender, $e)
        if ($e.KeyCode -eq [System.Windows.Forms.Keys]::Tab -and -not $e.Shift -and -not $e.Control -and
            (Get-PSTermNameCompletion -Store $state.Store -Text $quickBox.Text)) { $e.IsInputKey = $true }
    }.GetNewClosure())
    $quickBox.Add_KeyDown({
        param($sender, $e)
        if ($e.KeyCode -eq [System.Windows.Forms.Keys]::Enter) {
            $e.SuppressKeyPress = $true
            Invoke-PSTermQuickConnect -State $state
        }
        elseif ($e.KeyCode -eq [System.Windows.Forms.Keys]::Tab -and -not $e.Shift -and -not $e.Control -and
                ($name = Get-PSTermNameCompletion -Store $state.Store -Text $sender.Text)) {
            $e.SuppressKeyPress = $true
            $sender.Text = $name
            $sender.SelectionStart = $name.Length
        }
        elseif ($e.KeyCode -eq [System.Windows.Forms.Keys]::Escape) {
            $e.SuppressKeyPress = $true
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

    $form.Add_FormClosing({
        param($sender, $e)
        if (-not (Confirm-PSTermClose -State $state)) { $e.Cancel = $true; return }
        Stop-PSTermUpdateCheck -State $state
        if ($state.MainTimer) { $state.MainTimer.Stop() }
        if ($state.Ports) { $state.Ports.Dispose() }
        Save-PSTermWindowLayout -State $state -Closing
    }.GetNewClosure())

    $form.Add_Shown({
        [PSTerm.Render.FontProbe]::Warm()
        Set-PSTermTitleBarTheme -Form $state.Form -Dark ($state.Theme.Mode -eq 'Dark' -and -not $state.Theme.HighContrast)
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
    if ($Closing) {
        # Kept only while the option is on, so turning it off does not leave a list of hosts behind.
        $open = @(if ($current.reopenSessions) { Get-PSTermOpenSessionList -State $State })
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
    }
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

    $info = Get-PSTermNodeInfo -Node $State.Tree.SelectedNode
    # With nothing picked in the list there is only one thing to export: no menu with one entry.
    if (-not ($info -and $info.Kind -in @('f', 'p'))) { Invoke-PSTermExportSessions -State $State -Scope All; return }

    $menu = New-PSTermMenu -Theme $State.Theme
    $all = $menu.Items.Add('All connections...')
    $all.ToolTipText = 'Save every connection and folder to a .psterm file.'
    $all.Add_Click({ Invoke-PSTermExportSessions -State $State -Scope All }.GetNewClosure())

    if ($info -and $info.Kind -eq 'f') {
        $path = $info.Value
        $item = $menu.Items.Add("Folder '$path'...")
        $item.Add_Click({ Invoke-PSTermExportSessions -State $State -Scope Folder -Target $path }.GetNewClosure())
    }
    elseif ($info -and $info.Kind -eq 'p') {
        $id = $info.Value
        $profile = Get-PSTermProfileById -Store $State.Store -Id $id
        if ($profile) {
            $item = $menu.Items.Add("Connection '$($profile.name)'...")
            $item.Add_Click({ Invoke-PSTermExportSessions -State $State -Scope Profile -Target $id }.GetNewClosure())
        }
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

function Get-PSTermNameCompletion {
    <# The first saved name, in alphabetical order, that begins with the typed text and is longer than it. #>
    param([Parameter(Mandatory)]$Store, [AllowEmptyString()][string]$Text)
    if ($Text.Length -lt 2) { return $null }
    $best = $null
    foreach ($p in @($Store.profiles)) {
        $name = [string]$p.name
        if ($name.Length -gt $Text.Length -and $name.StartsWith($Text, [System.StringComparison]::OrdinalIgnoreCase) -and
            (-not $best -or [string]::Compare($name, $best, [System.StringComparison]::OrdinalIgnoreCase) -lt 0)) { $best = $name }
    }
    $best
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
        $State.Form.Text = $(if ($State.ProfileName) { "PSTerm - $($State.ProfileName)" } else { 'PSTerm' })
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
    $State.Form.Text = $(if ($State.ProfileName) { "$title - PSTerm - $($State.ProfileName)" } else { "$title - PSTerm" })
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
        'quickconnect' { $State.QuickBox.Focus() | Out-Null; $State.QuickBox.SelectAll() }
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
