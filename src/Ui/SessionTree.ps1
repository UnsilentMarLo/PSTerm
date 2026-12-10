<#
.SYNOPSIS
    The session list: the tree, drag and drop, and the commands on connections and folders.

.DESCRIPTION
    Split out of MainWindow.ps1 without a change to any function; they share the window's state object
    and are loaded together with it (PSTerm.ps1).
#>

Set-StrictMode -Version Latest

function Get-PSTermNodeInfo {
    <#
    .SYNOPSIS
        What a tree node is: Kind p (connection), f (folder), pin, ports or com.
    #>
    param($Node)
    if (-not $Node -or -not $Node.Tag) { return $null }
    $text = [string]$Node.Tag
    $colon = $text.IndexOf(':')
    if ($colon -lt 0) { return $null }
    [pscustomobject]@{ Kind = $text.Substring(0, $colon); Value = $text.Substring($colon + 1) }
}

function Get-PSTermNodePath {
    <#
    .SYNOPSIS
        The tags from the top of the list down to a node. A pinned connection is in the list twice,
        so its own tag does not say which row it is.
    #>
    param($Node)
    $tags = New-Object System.Collections.Generic.List[string]
    while ($Node) { $tags.Insert(0, [string]$Node.Tag); $Node = $Node.Parent }
    , $tags.ToArray()
}

function Find-PSTermTreePath {
    param([Parameter(Mandatory)]$Tree, [string[]]$Path)
    $nodes = $Tree.Nodes
    $found = $null
    foreach ($tag in $Path) {
        $found = $null
        foreach ($node in $nodes) { if ([string]$node.Tag -ceq $tag) { $found = $node; break } }
        if (-not $found) { return $null }
        $nodes = $found.Nodes
    }
    $found
}

function Get-PSTermPortLabel {
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)]$Port)
    $text = $Port.PortName
    if ($Port.Description) { $text = "$($Port.PortName)   -   $($Port.Description)" }
    $open = @($State.Tabs | Where-Object { -not $_.Closed -and $_.Profile.type -eq 'Serial' -and $_.Profile.serial.portName -eq $Port.PortName }).Count -gt 0
    if ($open) { $text += '   (open)' }
    $text
}

function Update-PSTermPortMarks {
    <#
    .SYNOPSIS
        Say which detected serial ports are open. That is all a tab opening or closing changes in the
        list, so it is done in place: rebuilding a long list takes a noticeable moment.
    #>
    param([Parameter(Mandatory)]$State)

    if (-not $State.Tree) { return }
    foreach ($section in $State.Tree.Nodes) {
        if ([string]$section.Tag -ne 'ports:') { continue }
        foreach ($node in $section.Nodes) {
            $info = Get-PSTermNodeInfo -Node $node
            $port = @($State.DetectedPorts | Where-Object { $_.PortName -eq $info.Value }) | Select-Object -First 1
            if (-not $port) { continue }
            $text = Get-PSTermPortLabel -State $State -Port $port
            if ($node.Text -cne $text) { $node.Text = $text }
        }
    }
}

function Update-PSTermTree {
    <#
    .SYNOPSIS
        Build the session list afresh, leaving the operator where they were: the same row selected
        and the same row at the top. A changed search starts at the top.
    #>
    param([Parameter(Mandatory)]$State)

    $tree = $State.Tree
    $filter = [string](Get-PSTermPlaceholderText -TextBox $State.SearchBox)
    $searched = $filter -cne $State.TreeFilter
    $selectedPath = Get-PSTermNodePath -Node $tree.SelectedNode
    $topIndex = $tree.TopNodeIndex
    $topPath = Get-PSTermNodePath -Node $tree.TopNode

    $State.TreeBuilding = $true
    $tree.BeginUpdate()
    try {
        $tree.Nodes.Clear()
        $tree.PinnedIds.Clear()
        $tree.RowTips.Clear()
        foreach ($id in @($State.Store.pinned)) { [void]$tree.PinnedIds.Add([string]$id) }

        $profiles = @($State.Store.profiles)
        $pattern = $null
        if ($filter) {
            # -like treats [ ] * ? as wildcards, and a lone [ is an invalid pattern
            # that throws. Searching for "[lab" must mean those characters.
            $pattern = '*' + [System.Management.Automation.WildcardPattern]::Escape($filter) + '*'
            $profiles = @($profiles | Where-Object {
                $target = Get-PSTermProfileTarget -Profile $_
                ($_.name -like $pattern) -or ($target -like $pattern) -or ($_.folder -like $pattern)
            })
        }

        $label = {
            param($profile)
            $text = [string]$profile.name
            $target = Get-PSTermProfileTarget -Profile $profile
            if ($target -and $target -ne $text) { $text = "$text   -   $target" }
            $text
        }

        $addProfileNode = {
            param($collection, $profile)
            $node = $collection.Add((& $label $profile))
            $node.Tag = "p:$($profile.id)"
            $node.ToolTipText = "$($profile.type): $(Get-PSTermProfileTarget -Profile $profile)"
            $cloud = Get-PSTermCloudSummary -Profile $profile
            if ($cloud) {
                $node.ToolTipText += "`n$cloud"
                $tree.RowTips[[string]$node.Tag] = [string]$node.ToolTipText
            }
            $node
        }

        # Pinned connections come first.
        $pinned = @(@($State.Store.pinned) | ForEach-Object {
            $id = $_
            $profiles | Where-Object { $_.id -eq $id }
        } | Where-Object { $_ })
        if ($pinned.Count -gt 0) {
            $section = $tree.Nodes.Add('Pinned')
            $section.Tag = 'pin:'
            foreach ($profile in $pinned) { [void](& $addProfileNode $section.Nodes $profile) }
        }

        # Serial adapters that are plugged in right now.
        $ports = @($State.DetectedPorts)
        if ($ports.Count -gt 0 -and (-not $pattern -or 'serial ports' -like $pattern -or @($ports | Where-Object { $_.PortName -like $pattern }).Count -gt 0)) {
            $section = $tree.Nodes.Add('Detected serial ports')
            $section.Tag = 'ports:'
            foreach ($port in $ports) {
                $node = $section.Nodes.Add((Get-PSTermPortLabel -State $State -Port $port))
                $node.Tag = "com:$($port.PortName)"
                $node.ToolTipText = "Not saved. Double-click to open $($port.PortName) at $((Import-PSTermSettings -Root $State.Root).detectedPortBaud) baud."
            }
        }

        # Folders, including empty ones, and connections inside them.
        $folderPaths = @(Get-PSTermAllFolderPaths -Store $State.Store)
        if ($pattern) {
            $needed = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
            foreach ($profile in $profiles) {
                $path = [string]$profile.folder
                # A path already there brought its parents with it.
                while ($path -and $needed.Add($path)) { $path = Get-PSTermParentFolder -Path $path }
            }
            $folderPaths = @($folderPaths | Where-Object { $needed.Contains($_) })
        }

        $folderNodes = @{}
        foreach ($path in $folderPaths) {
            $parentPath = Get-PSTermParentFolder -Path $path
            # Assigned in each branch: an if-expression would unroll the collection.
            if ($parentPath -and $folderNodes.ContainsKey($parentPath)) { $collection = $folderNodes[$parentPath].Nodes } else { $collection = $tree.Nodes }
            $segment = @(Split-PSTermFolderPath -Path $path)[-1]
            $node = $collection.Add($segment)
            $node.Tag = "f:$path"
            $folderNodes[$path] = $node
        }

        foreach ($profile in ($profiles | Sort-Object { [string]$_.name })) {
            $folder = [string]$profile.folder
            if ($folder -and $folderNodes.ContainsKey($folder)) { $collection = $folderNodes[$folder].Nodes } else { $collection = $tree.Nodes }
            [void](& $addProfileNode $collection $profile)
        }

        # Open everything the operator has not folded.
        $expand = {
            param($nodes)
            foreach ($n in $nodes) {
                if ($n.Nodes.Count -gt 0 -or ([string]$n.Tag).StartsWith('f:')) {
                    if ($pattern -or -not $State.Collapsed.ContainsKey([string]$n.Tag)) { $n.Expand() }
                    & $expand $n.Nodes
                }
            }
        }
        & $expand $tree.Nodes

        if ($selectedPath.Count -gt 0) {
            $match = Find-PSTermTreePath -Tree $tree -Path $selectedPath
            # Moved to another folder: the same connection, wherever it is now.
            if (-not $match) { $match = Find-PSTermTreeNode -Nodes $tree.Nodes -Tag $selectedPath[-1] }
            if ($match) { $tree.SelectedNode = $match }
        }
    }
    finally {
        $tree.EndUpdate()
        $State.TreeBuilding = $false
    }
    $State.TreeFilter = $filter

    # Opening folders and selecting a row both scroll the control, so the position is put back last.
    if ($searched -or $topIndex -le 0) {
        $tree.TopNodeIndex = 0
        if ($searched -and $tree.SelectedNode) { $tree.SelectedNode.EnsureVisible() }
    }
    else {
        $top = Find-PSTermTreePath -Tree $tree -Path $topPath
        if ($top) { $tree.TopNode = $top } else { $tree.TopNodeIndex = $topIndex }
    }

    Update-PSTermTreeScroll -State $State
    Update-PSTermTreeButtons -State $State
}

function Update-PSTermTreeButtons {
    <#
    .SYNOPSIS
        Keep the Edit, Pin / Unpin and Delete buttons in step with the selection.
    #>
    param([Parameter(Mandatory)]$State)
    $info = Get-PSTermNodeInfo -Node $State.Tree.SelectedNode
    $isProfile = [bool]($info -and $info.Kind -eq 'p')
    $isFolder = [bool]($info -and $info.Kind -eq 'f')
    foreach ($control in $State.TreeHost.Parent.Controls) {
        if ($control -is [System.Windows.Forms.TableLayoutPanel]) {
            foreach ($button in $control.Controls) {
                # A button that has nothing to act on is dimmed, whichever button it is.
                switch ($button.Text) {
                    { $_ -in @('Pin', 'Unpin') } {
                        $button.Enabled = $isProfile
                        $button.Text = if ($isProfile -and (Test-PSTermPinned -Store $State.Store -Id $info.Value)) { 'Unpin' } else { 'Pin' }
                    }
                    'Edit' { $button.Enabled = ($isProfile -or $isFolder) }
                    'Delete' { $button.Enabled = ($isProfile -or $isFolder) }
                }
            }
        }
    }
}

function Update-PSTermTreeScroll {
    <#
    .SYNOPSIS
        Size the tree so its own scroll bar is clipped out of view, and drive the
        themed one in its place.
    #>
    param([Parameter(Mandatory)]$State)

    $tree = $State.Tree
    $bar = $State.TreeScroll
    $host_ = $State.TreeHost
    if (-not $tree -or -not $bar -or -not $host_) { return }

    $total = $tree.VisibleNodeCount
    $perPage = $tree.RowsPerPage
    $needed = $total -gt $perPage

    if ($bar.Visible -ne $needed) { $bar.Visible = $needed }

    # The system scroll bar is pushed past the right edge of the clipping panel.
    $systemWidth = [System.Windows.Forms.SystemInformation]::VerticalScrollBarWidth
    $barWidth = if ($needed) { $bar.Width } else { 0 }
    $tree.SetBounds(0, 0, ($host_.ClientSize.Width - $barWidth + $systemWidth), $host_.ClientSize.Height)
    # Tell the tree where the visible edge is, so labels ellipsise on screen
    # rather than in the clipped-away strip.
    $tree.RightInset = $systemWidth

    if ($needed) {
        $bar.Maximum = [Math]::Max(0, $total - 1)
        $bar.LargeChange = $perPage
        $bar.Value = $tree.TopNodeIndex
    }
}

function Find-PSTermTreeNode {
    param($Nodes, [string]$Tag)
    foreach ($node in $Nodes) {
        if ([string]$node.Tag -eq $Tag) { return $node }
        $child = Find-PSTermTreeNode -Nodes $node.Nodes -Tag $Tag
        if ($child) { return $child }
    }
    $null
}

# ---- folded folders ------------------------------------------------------------

function Set-PSTermAllFolders {
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)][bool]$Folded)

    foreach ($path in @(Get-PSTermAllFolderPaths -Store $State.Store)) {
        if ($Folded) { $State.Collapsed["f:$path"] = $true } else { $State.Collapsed.Remove("f:$path") }
    }
    # A selected or topmost row inside a folder would open it again when the list is rebuilt.
    if ($Folded) {
        $State.Tree.SelectedNode = $null
        $State.Tree.TopNodeIndex = 0
    }
    Update-PSTermTree -State $State
}

function Move-PSTermFoldState {
    <# A folder that is renamed or moved stays folded or open, and so does everything inside it. #>
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)][string]$OldPath, [Parameter(Mandatory)][string]$NewPath)

    $old = "f:$OldPath"
    foreach ($tag in @($State.Collapsed.Keys)) {
        $name = [string]$tag
        if ($name -ne $old -and -not $name.StartsWith("$old/", [System.StringComparison]::OrdinalIgnoreCase)) { continue }
        $State.Collapsed.Remove($name)
        $State.Collapsed["f:$NewPath" + $name.Substring($old.Length)] = $true
    }
}

function Get-PSTermFoldedTags {
    <# What to remember: the folded rows that still exist, in a stable order. #>
    param([Parameter(Mandatory)]$State)

    $known = @{}
    foreach ($path in @(Get-PSTermAllFolderPaths -Store $State.Store)) { $known["f:$path"] = $true }
    @($State.Collapsed.Keys | ForEach-Object { [string]$_ } | Where-Object { -not $_.StartsWith('f:') -or $known.ContainsKey($_) } | Sort-Object)
}

# ---- drag and drop -----------------------------------------------------------

function Test-PSTermDrop {
    param([Parameter(Mandatory)]$State, $Source, $Target)

    $s = Get-PSTermNodeInfo -Node $Source
    $t = Get-PSTermNodeInfo -Node $Target
    if (-not $s) { return $false }

    if ($s.Kind -eq 'p') {
        $profile = Get-PSTermProfileById -Store $State.Store -Id $s.Value
        if (-not $profile) { return $false }
        if (-not $t) { return [bool]$profile.folder }
        switch ($t.Kind) {
            'f'   { return ([string]$profile.folder -ne $t.Value) }
            'p'   {
                $other = Get-PSTermProfileById -Store $State.Store -Id $t.Value
                return ($other -and $other.id -ne $profile.id -and [string]$other.folder -ne [string]$profile.folder)
            }
            'pin' { return -not (Test-PSTermPinned -Store $State.Store -Id $s.Value) }
            default { return $false }
        }
    }

    if ($s.Kind -eq 'f') {
        if (-not $t) { return [bool](Get-PSTermParentFolder -Path $s.Value) }
        if ($t.Kind -ne 'f') { return $false }
        if ($t.Value -eq $s.Value -or (Test-PSTermPathBelow -Path $t.Value -Parent $s.Value)) { return $false }
        return ((Get-PSTermParentFolder -Path $s.Value) -ne $t.Value)
    }
    $false
}

function Complete-PSTermDrop {
    param([Parameter(Mandatory)]$State, $Source, $Target)

    $s = Get-PSTermNodeInfo -Node $Source
    $t = Get-PSTermNodeInfo -Node $Target
    if (-not $s) { return }

    if ($s.Kind -eq 'p') {
        if ($t -and $t.Kind -eq 'pin') {
            Set-PSTermPinned -Store $State.Store -Id $s.Value -Pinned $true
        }
        else {
            $destination = ''
            if ($t -and $t.Kind -eq 'f') { $destination = $t.Value }
            elseif ($t -and $t.Kind -eq 'p') { $destination = [string](Get-PSTermProfileById -Store $State.Store -Id $t.Value).folder }
            [void](Move-PSTermProfileToFolder -Store $State.Store -Id $s.Value -Path $destination)
        }
    }
    elseif ($s.Kind -eq 'f') {
        $leaf = @(Split-PSTermFolderPath -Path $s.Value)[-1]
        $destination = if ($t -and $t.Kind -eq 'f') { Join-PSTermFolderPath -Segments @($t.Value, $leaf) } else { $leaf }
        if (Rename-PSTermFolder -Store $State.Store -OldPath $s.Value -NewPath $destination) { Move-PSTermFoldState -State $State -OldPath $s.Value -NewPath $destination }
    }

    Save-PSTermProfiles -Root $State.Root -Store $State.Store
    Update-PSTermTree -State $State
}

# ---- context menus -----------------------------------------------------------

function Add-PSTermMenuItem {
    param($Menu, [string]$Text, [scriptblock]$Action, [string]$Tip = '', [bool]$Enabled = $true)
    $item = $Menu.Items.Add($Text)
    $item.Enabled = $Enabled
    if ($Tip) { $item.ToolTipText = $Tip }
    if ($Action) { $item.Add_Click($Action) }
    $item
}

function Show-PSTermTreeContext {
    param([Parameter(Mandatory)]$State, $Node, [System.Drawing.Point]$Location)

    $menu = New-PSTermMenu -Theme $State.Theme
    $info = Get-PSTermNodeInfo -Node $Node

    if (-not $info) {
        [void](Add-PSTermMenuItem $menu 'New connection...' { Invoke-PSTermNewConnection -State $State }.GetNewClosure() 'Create a connection at the top level.')
        [void](Add-PSTermMenuItem $menu 'New folder...' { Invoke-PSTermNewFolder -State $State -Parent '' }.GetNewClosure() 'Create a folder.')
        [void](Add-PSTermMenuItem $menu 'Collapse all folders' { Set-PSTermAllFolders -State $State -Folded $true }.GetNewClosure() 'Fold every folder in the list.')
        [void](Add-PSTermMenuItem $menu 'Expand all folders' { Set-PSTermAllFolders -State $State -Folded $false }.GetNewClosure() 'Open every folder in the list.')
        [void]$menu.Items.Add('-')
        [void](Add-PSTermMenuItem $menu 'Import from CSV...' { Invoke-PSTermImportCsv -State $State }.GetNewClosure() 'Create connections from a spreadsheet export.')
        [void](Add-PSTermMenuItem $menu 'Import PSTerm session file...' { Invoke-PSTermImportSessions -State $State }.GetNewClosure())
        $menu.Show($Location)
        return
    }

    switch ($info.Kind) {
        'p' {
            $id = $info.Value
            $profile = Get-PSTermProfileById -Store $State.Store -Id $id
            if (-not $profile) { return }
            $pinned = Test-PSTermPinned -Store $State.Store -Id $id

            [void](Add-PSTermMenuItem $menu 'Connect' { Connect-PSTermProfileById -State $State -Id $id }.GetNewClosure() 'Open this connection in a new tab.')
            if ($profile.type -in @('SSH', 'Telnet')) { Add-PSTermConnectAsMenu -Menu $menu -State $State -Profile $profile }
            [void](Add-PSTermMenuItem $menu 'Edit...' { Invoke-PSTermEditSelected -State $State -ProfileId $id }.GetNewClosure() 'Change this connection''s settings.')
            [void](Add-PSTermMenuItem $menu 'Duplicate' { Invoke-PSTermDuplicateProfile -State $State -Id $id }.GetNewClosure() 'Make a copy of this connection (without its password).')
            if ($profile.type -in @('SSH', 'Telnet')) {
                $one = $profile
                [void](Add-PSTermMenuItem $menu 'Check name in DNS...' { Invoke-PSTermDnsCheck -State $State -Profiles @($one) }.GetNewClosure() 'Look this connection up in DNS: its name for its address, or the address for its name.')
            }
            [void]$menu.Items.Add('-')
            [void](Add-PSTermMenuItem $menu $(if ($pinned) { 'Unpin' } else { 'Pin to top' }) { Switch-PSTermPinned -State $State -Id $id }.GetNewClosure() 'Keep this connection in the Pinned list at the top.')

            $move = $menu.Items.Add('Move to folder')
            $move.ToolTipText = 'Put this connection in another folder. You can also drag it there.'
            $move.DropDown.Renderer = $menu.Renderer
            $move.DropDown.BackColor = $State.Theme.Surface
            $move.DropDown.ForeColor = $State.Theme.Text
            $rootItem = $move.DropDownItems.Add('(top level)')
            $rootItem.Enabled = [bool]$profile.folder
            $rootItem.Add_Click({ [void](Move-PSTermProfileToFolder -Store $State.Store -Id $id -Path ''); Save-PSTermProfiles -Root $State.Root -Store $State.Store; Update-PSTermTree -State $State }.GetNewClosure())
            foreach ($path in @(Get-PSTermAllFolderPaths -Store $State.Store)) {
                $target = $path
                $entry = $move.DropDownItems.Add($target)
                $entry.Enabled = ([string]$profile.folder -ne $target)
                $entry.Add_Click({ [void](Move-PSTermProfileToFolder -Store $State.Store -Id $id -Path $target); Save-PSTermProfiles -Root $State.Root -Store $State.Store; Update-PSTermTree -State $State }.GetNewClosure())
            }

            [void]$menu.Items.Add('-')
            [void](Add-PSTermMenuItem $menu 'Export...' { Invoke-PSTermExportSessions -State $State -Scope Profile -Target $id }.GetNewClosure() 'Save this connection to a file you can share. The password is not included.')
            [void](Add-PSTermMenuItem $menu 'Delete' { Invoke-PSTermDeleteProfile -State $State -Id $id }.GetNewClosure() 'Delete this connection and its saved password.')
        }
        'f' {
            $path = $info.Value
            [void](Add-PSTermMenuItem $menu 'New connection here...' { Invoke-PSTermNewConnection -State $State -Folder $path }.GetNewClosure() 'Create a connection in this folder, starting from the folder''s default settings.')
            [void](Add-PSTermMenuItem $menu 'New subfolder...' { Invoke-PSTermNewFolder -State $State -Parent $path }.GetNewClosure())
            [void]$menu.Items.Add('-')
            [void](Add-PSTermMenuItem $menu 'Folder settings...' { [void](Invoke-PSTermEditProfile -State $State -FolderMode -FolderPath $path) }.GetNewClosure() 'The settings every new connection in this folder starts with: user, password, ports, terminal, logging, auto-enable. Connections here and in subfolders use its user and password when nothing nearer sets them, and its automatic host key acceptance.')
            [void](Add-PSTermMenuItem $menu 'Rename...' { Invoke-PSTermRenameFolder -State $State -Path $path }.GetNewClosure() 'Rename the folder (F2).')
            [void](Add-PSTermMenuItem $menu 'Check names in DNS...' { Invoke-PSTermDnsCheck -State $State -Folder $path }.GetNewClosure() 'Look up the connections in this folder and its subfolders in DNS: offers the names DNS gives their addresses, new addresses for names that moved, and lists names DNS does not know. Uses the folder''s DNS domain.')
            $node = $Node
            [void](Add-PSTermMenuItem $menu $(if ($Node.IsExpanded) { 'Collapse' } else { 'Expand' }) { if ($node.IsExpanded) { $node.Collapse($true) } else { $node.Expand() } }.GetNewClosure())
            [void](Add-PSTermMenuItem $menu 'Collapse all folders' { Set-PSTermAllFolders -State $State -Folded $true }.GetNewClosure() 'Fold every folder in the list.')
            [void](Add-PSTermMenuItem $menu 'Expand all folders' { Set-PSTermAllFolders -State $State -Folded $false }.GetNewClosure() 'Open every folder in the list.')
            [void]$menu.Items.Add('-')
            [void](Add-PSTermMenuItem $menu 'Export folder...' { Invoke-PSTermExportSessions -State $State -Scope Folder -Target $path }.GetNewClosure() 'Save this folder, its settings and its connections to a file you can share.')
            [void](Add-PSTermMenuItem $menu 'Import CSV into this folder...' { Invoke-PSTermImportCsv -State $State -Folder $path }.GetNewClosure())
            [void](Add-PSTermMenuItem $menu 'Delete folder' { Invoke-PSTermDeleteFolder -State $State -Path $path }.GetNewClosure() 'Delete the folder.')
        }
        'com' {
            $port = $info.Value
            [void](Add-PSTermMenuItem $menu "Open $port" { Open-PSTermDetectedPort -State $State -PortName $port }.GetNewClosure() 'Open the port now. Nothing is saved.')
            $baud = $menu.Items.Add('Open at baud rate')
            $baud.DropDown.Renderer = $menu.Renderer
            $baud.DropDown.BackColor = $State.Theme.Surface
            $baud.DropDown.ForeColor = $State.Theme.Text
            foreach ($rate in @(1200, 2400, 4800, 9600, 19200, 38400, 57600, 115200)) {
                $r = $rate
                $entry = $baud.DropDownItems.Add([string]$r)
                $entry.Add_Click({ Open-PSTermDetectedPort -State $State -PortName $port -Baud $r }.GetNewClosure())
            }
            [void](Add-PSTermMenuItem $menu 'Save as connection...' { Save-PSTermDetectedPort -State $State -PortName $port }.GetNewClosure() 'Keep this port as a saved connection so you can set its speed and options.')
        }
        default {
            [void](Add-PSTermMenuItem $menu 'New connection...' { Invoke-PSTermNewConnection -State $State }.GetNewClosure())
        }
    }
    $menu.Show($Location)
}

function Add-PSTermConnectAsMenu {
    <# "Connect as": the saved credentials, or another user name, for one connection this once. #>
    param([Parameter(Mandatory)]$Menu, [Parameter(Mandatory)]$State, [Parameter(Mandatory)]$Profile)

    $id = [string]$Profile.id
    $as = $Menu.Items.Add('Connect as')
    $as.ToolTipText = 'Log in with another saved credential or user name, just this once. The connection is not changed.'
    $as.DropDown.Renderer = $Menu.Renderer
    $as.DropDown.BackColor = $State.Theme.Surface
    $as.DropDown.ForeColor = $State.Theme.Text
    foreach ($c in @($State.Store.credentials)) {
        $credential = $c
        $text = if ($credential.username) { "$($credential.name)  ($($credential.username))" } else { "$($credential.name)  (password only)" }
        $entry = $as.DropDownItems.Add($text.Replace('&', '&&'))
        $entry.Add_Click({ Connect-PSTermProfileAs -State $State -Id $id -Credential $credential }.GetNewClosure())
    }
    if ($as.DropDownItems.Count -gt 0) { [void]$as.DropDownItems.Add('-') }
    if ($Profile.type -eq 'SSH') {
        $other = $as.DropDownItems.Add('Other user...')
        $other.Add_Click({ Connect-PSTermProfileAs -State $State -Id $id }.GetNewClosure())
    }
    $manage = $as.DropDownItems.Add('Manage credentials...')
    $manage.Add_Click({ Show-PSTermCredentialManager -State $State }.GetNewClosure())
}

# ---- tree actions --------------------------------------------------------------

function Invoke-PSTermNewConnection {
    param([Parameter(Mandatory)]$State, [string]$Folder = '')
    [void](Invoke-PSTermEditProfile -State $State -Profile $null -Folder $Folder)
}

function Invoke-PSTermEditSelected {
    param([Parameter(Mandatory)]$State, [string]$ProfileId = '')

    if ($ProfileId) {
        $profile = Get-PSTermProfileById -Store $State.Store -Id $ProfileId
        if ($profile) { [void](Invoke-PSTermEditProfile -State $State -Profile $profile) }
        return
    }

    $info = Get-PSTermNodeInfo -Node $State.Tree.SelectedNode
    if (-not $info) { return }
    if ($info.Kind -eq 'p') {
        $profile = Get-PSTermProfileById -Store $State.Store -Id $info.Value
        if ($profile) { [void](Invoke-PSTermEditProfile -State $State -Profile $profile) }
    }
    elseif ($info.Kind -eq 'f') {
        [void](Invoke-PSTermEditProfile -State $State -FolderMode -FolderPath $info.Value)
    }
}

function Invoke-PSTermNewFolder {
    param([Parameter(Mandatory)]$State, [string]$Parent = '')

    $answer = Show-PSTermInputDialog -State $State -Title 'New folder' -Prompt $(if ($Parent) { "Name of the new folder inside '$Parent':" } else { 'Name of the new folder:' }) `
        -Tip 'Use / to create several levels at once, for example Site A/Floor 2.'
    if (-not $answer -or -not $answer.Value.Trim()) { return }
    $path = Join-PSTermFolderPath -Segments @($Parent, ($answer.Value.Trim() -replace '\\', '/'))
    [void](Add-PSTermFolder -Store $State.Store -Path $path)
    Save-PSTermProfiles -Root $State.Root -Store $State.Store
    $State.Collapsed.Remove("f:$Parent")
    Update-PSTermTree -State $State
    Set-PSTermStatusMessage -State $State -Message "Created folder '$path'."
}

function Invoke-PSTermRenameFolder {
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)][string]$Path)

    $leaf = @(Split-PSTermFolderPath -Path $Path)[-1]
    $answer = Show-PSTermInputDialog -State $State -Title 'Rename folder' -Prompt "New name for '$Path':" -Value $leaf
    if (-not $answer -or -not $answer.Value.Trim() -or $answer.Value.Trim() -eq $leaf) { return }
    $new = Join-PSTermFolderPath -Segments @((Get-PSTermParentFolder -Path $Path), ($answer.Value.Trim() -replace '[\\/]', '-'))
    if (Rename-PSTermFolder -Store $State.Store -OldPath $Path -NewPath $new) {
        Move-PSTermFoldState -State $State -OldPath $Path -NewPath $new
        Save-PSTermProfiles -Root $State.Root -Store $State.Store
        Update-PSTermTree -State $State
    }
}

function Invoke-PSTermDeleteFolder {
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)][string]$Path)

    $inside = @(@($State.Store.profiles) | Where-Object { $_.folder -eq $Path -or (Test-PSTermPathBelow -Path ([string]$_.folder) -Parent $Path) })
    $contents = $false
    if ($inside.Count -gt 0) {
        $answer = Show-PSTermMessage -Theme $State.Theme -Owner $State.Form -Title 'Delete folder' -Buttons YesNo -Level Warning `
            -Message "'$Path' holds $($inside.Count) connection(s).`r`n`r`nYes: delete the folder AND its connections.`r`nNo: leave everything as it is."
        if ($answer -ne 'Yes') { return }
        $contents = $true
    }
    else {
        $answer = Show-PSTermMessage -Theme $State.Theme -Owner $State.Form -Title 'Delete folder' -Buttons YesNo -Level Warning -Message "Delete the empty folder '$Path'?"
        if ($answer -ne 'Yes') { return }
    }

    $deleted = @(Remove-PSTermFolder -Store $State.Store -Path $Path -DeleteContents:$contents)
    foreach ($id in $deleted) {
        foreach ($key in @("profile:$id")) { Remove-PSTermSecret -Root $State.Root -Key $key }
    }
    Remove-PSTermSecret -Root $State.Root -Key "folder:$Path"
    Save-PSTermProfiles -Root $State.Root -Store $State.Store
    Update-PSTermTree -State $State
}

function Invoke-PSTermDuplicateProfile {
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)][string]$Id)

    $profile = Get-PSTermProfileById -Store $State.Store -Id $Id
    if (-not $profile) { return }
    $copy = Copy-PSTermObject -Value $profile
    $copy.id = [guid]::NewGuid().ToString('N')
    $copy.name = Get-PSTermUniqueProfileName -Store $State.Store -Name "$($profile.name) (copy)"
    $copy.autoName = $false
    # The copy has no password of its own: a secret key is tied to one connection.
    $copy.credentialKey = ''
    [void](Set-PSTermProfile -Store $State.Store -Profile $copy)
    Save-PSTermProfiles -Root $State.Root -Store $State.Store
    Update-PSTermTree -State $State
    Set-PSTermStatusMessage -State $State -Message "Duplicated '$($profile.name)'. Set its password if it needs one."
}

function Switch-PSTermPinned {
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)][string]$Id)
    $now = Test-PSTermPinned -Store $State.Store -Id $Id
    Set-PSTermPinned -Store $State.Store -Id $Id -Pinned (-not $now)
    Save-PSTermProfiles -Root $State.Root -Store $State.Store
    Update-PSTermTree -State $State
}

function Invoke-PSTermDeleteSelected {
    param([Parameter(Mandatory)]$State)
    $info = Get-PSTermNodeInfo -Node $State.Tree.SelectedNode
    if (-not $info) { Set-PSTermStatusMessage -State $State -Message 'Select a connection or folder to delete.' -Level Warning; return }
    switch ($info.Kind) {
        'p' { Invoke-PSTermDeleteProfile -State $State -Id $info.Value }
        'f' { Invoke-PSTermDeleteFolder -State $State -Path $info.Value }
        default { Set-PSTermStatusMessage -State $State -Message 'That entry cannot be deleted.' -Level Warning }
    }
}

# =============================================================================
# Detected serial ports
# =============================================================================
