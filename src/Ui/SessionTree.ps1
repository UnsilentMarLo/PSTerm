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

function Find-PSTermFirstMatch {
    <# The first connection or serial port in the list, or $null. #>
    param($Nodes)
    foreach ($node in $Nodes) {
        $tag = [string]$node.Tag
        if ($tag.StartsWith('p:') -or $tag.StartsWith('com:')) { return $node }
        $inner = Find-PSTermFirstMatch -Nodes $node.Nodes
        if ($inner) { return $inner }
    }
}

function Invoke-PSTermSearchKey {
    <#
    .SYNOPSIS
        Enter opens the first hit, Down goes into the list, Esc clears and then leaves the box.
    .OUTPUTS
        $true when the key was one of these.
    #>
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)][System.Windows.Forms.Keys]$Key)

    if ($Key -eq [System.Windows.Forms.Keys]::Escape) {
        if ($State.SearchBox.Text) {
            $State.SearchBox.Text = ''
            Complete-PSTermSearch -State $State
        }
        else {
            $tab = Get-PSTermActiveTab -State $State
            if ($tab -and $tab.Control) { $tab.Control.Focus() | Out-Null } else { $State.QuickBox.Focus() | Out-Null }
        }
        return $true
    }
    if ($Key -notin @([System.Windows.Forms.Keys]::Enter, [System.Windows.Forms.Keys]::Down)) { return $false }

    # With nothing typed there is no hit: Enter must not log in to whatever is listed first.
    if ($Key -eq [System.Windows.Forms.Keys]::Enter -and -not $State.SearchBox.Text.Trim()) { return $true }
    Complete-PSTermSearch -State $State
    $node = Find-PSTermFirstMatch -Nodes $State.Tree.Nodes
    if (-not $node) { return $true }
    $State.Tree.SelectedNode = $node
    $node.EnsureVisible()
    if ($Key -eq [System.Windows.Forms.Keys]::Down) { $State.Tree.Focus() | Out-Null; return $true }
    $info = Get-PSTermNodeInfo -Node $node
    if ($info.Kind -eq 'p') { Connect-PSTermProfileById -State $State -Id $info.Value }
    else { Open-PSTermDetectedPort -State $State -PortName $info.Value }
    $true
}

function Complete-PSTermSearch {
    <# Build the list for what is in the search box now, if the pause after typing has not yet. #>
    param([Parameter(Mandatory)]$State)
    if (-not $State.SearchPause -or -not $State.SearchPause.Enabled) { return }
    $State.SearchPause.Stop()
    Update-PSTermTree -State $State
}

function Get-PSTermNotesTip {
    <# The start of a connection's notes, short enough for the tip of its row. #>
    param([AllowEmptyString()][string]$Notes)

    $lines = @($Notes.Trim() -split "`r?`n" | ForEach-Object { if ($_.Length -gt 90) { $_.Substring(0, 87) + '...' } else { $_ } })
    if ($lines.Count -gt 6) { $lines = @($lines[0..4]) + '...' }
    $lines -join "`n"
}

function Update-PSTermTree {
    <#
    .SYNOPSIS
        Build the session list afresh, leaving the operator where they were: the same row selected
        and the same row at the top. A changed search starts at the top.
    #>
    param([Parameter(Mandatory)]$State)

    $tree = $State.Tree
    $filter = $State.SearchBox.Text.Trim()
    $searched = $filter -cne $State.TreeFilter
    $selectedPath = Get-PSTermNodePath -Node $tree.SelectedNode
    # Several picked rows: where each was, so the same ones are picked again when the list is built.
    $pickedPaths = @()
    if ($tree.SelectedCount -gt 1) { $pickedPaths = @(foreach ($node in $tree.SelectedNodes) { , (Get-PSTermNodePath -Node $node) }) }
    $topIndex = $tree.TopNodeIndex
    $topPath = Get-PSTermNodePath -Node $tree.TopNode

    $State.TreeBuilding = $true
    $tree.BeginUpdate()
    try {
        $tree.Nodes.Clear()
        $tree.ClearPicked()
        $tree.PinnedIds.Clear()
        $tree.RowTips.Clear()
        foreach ($id in @($State.Store.pinned)) { [void]$tree.PinnedIds.Add([string]$id) }

        $profiles = @($State.Store.profiles)
        $pattern = $null
        if ($filter) {
            # -like treats [ ] * ? as wildcards, and a lone [ is an invalid pattern
            # that throws. Searching for "[lab" must mean those characters.
            $pattern = '*' + [System.Management.Automation.WildcardPattern]::Escape($filter) + '*'
            # A plain loop, and the address only when the name and folder do not match: this runs for
            # every connection at every search.
            $profiles = @(foreach ($p in $profiles) {
                if ($p.name -like $pattern -or $p.folder -like $pattern -or (Get-PSTermProfileTarget -Profile $p) -like $pattern -or
                    ($p.PSObject.Properties['notes'] -and [string]$p.notes -like $pattern)) { $p }
            })
        }

        $addProfileNode = {
            param($collection, $profile)
            $text = [string]$profile.name
            $target = Get-PSTermProfileTarget -Profile $profile
            if ($target -and $target -ne $text) { $text = "$text   -   $target" }
            $node = $collection.Add($text)
            $node.Tag = "p:$($profile.id)"
            $node.ToolTipText = "$($profile.type): $target"
            $cloud = $(if ($profile.PSObject.Properties['cloud']) { Get-PSTermCloudSummary -Profile $profile })
            $notes = $(if ($profile.PSObject.Properties['notes'] -and $profile.notes) { Get-PSTermNotesTip -Notes ([string]$profile.notes) })
            if ($cloud) { $node.ToolTipText += "`n$cloud" }
            if ($notes) { $node.ToolTipText += "`n$notes" }
            if ($cloud -or $notes) { $tree.RowTips[[string]$node.Tag] = [string]$node.ToolTipText }
            $node
        }

        # Pinned connections come first.
        $byId = @{}
        if ($tree.PinnedIds.Count -gt 0) { foreach ($p in $profiles) { if ($tree.PinnedIds.Contains([string]$p.id)) { $byId[[string]$p.id] = $p } } }
        $pinned = @(foreach ($id in @($State.Store.pinned)) { if ($byId.ContainsKey([string]$id)) { $byId[[string]$id] } })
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

        # Each folder's folders, connections and separator lines, in the order chosen for it (Store.ps1).
        $folderSet = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
        foreach ($path in $folderPaths) { [void]$folderSet.Add($path) }
        # Filled in plain loops, not through a helper: a call costs more than the work, a few hundred times over.
        $contents = New-Object 'System.Collections.Generic.Dictionary[string,System.Collections.ArrayList]' ([StringComparer]::OrdinalIgnoreCase)
        $records = @{}
        foreach ($record in @($State.Store.folders)) { if ($record) { $records[([string]$record.path).ToLowerInvariant()] = $record } }
        foreach ($path in $folderPaths) {
            $cut = $path.LastIndexOf('/')
            $key = $(if ($cut -gt 0) { $path.Substring(0, $cut) } else { '' })
            if (-not $contents.ContainsKey($key)) { $contents[$key] = New-Object System.Collections.ArrayList }
            [void]$contents[$key].Add([pscustomobject]@{ Kind = 'f'; Value = $path; Object = $records[$path.ToLowerInvariant()]; Name = $path.Substring($cut + 1) })
        }
        foreach ($profile in $profiles) {
            $key = [string]$profile.folder
            if (-not $folderSet.Contains($key)) { $key = '' }
            if (-not $contents.ContainsKey($key)) { $contents[$key] = New-Object System.Collections.ArrayList }
            [void]$contents[$key].Add([pscustomobject]@{ Kind = 'p'; Value = [string]$profile.id; Object = $profile; Name = [string]$profile.name })
        }
        # A search shows only what matches: no separators then.
        if (-not $pattern) {
            foreach ($separator in @(Get-PSTermSeparators -Store $State.Store)) {
                $key = [string]$separator.folder
                if ($key -and -not $folderSet.Contains($key)) { continue }
                if (-not $contents.ContainsKey($key)) { $contents[$key] = New-Object System.Collections.ArrayList }
                [void]$contents[$key].Add([pscustomobject]@{ Kind = 's'; Value = [string]$separator.id; Object = $separator; Name = [string]$separator.label })
            }
        }
        $addLevel = {
            param($collection, [string]$folder)
            if (-not $contents.ContainsKey($folder)) { return }
            foreach ($entry in @(Sort-PSTermEntries -Store $State.Store -Path $folder -Entries @($contents[$folder]))) {
                switch ($entry.Kind) {
                    'f' {
                        $node = $collection.Add($entry.Name)
                        $node.Tag = "f:$($entry.Value)"
                        & $addLevel $node.Nodes $entry.Value
                    }
                    'p' { [void](& $addProfileNode $collection $entry.Object) }
                    's' {
                        $node = $collection.Add($entry.Name)
                        $node.Tag = "s:$($entry.Value)"
                    }
                }
            }
        }
        & $addLevel $tree.Nodes ''

        # An empty panel reads as "broken"; say that the search found nothing.
        if ($pattern -and $tree.Nodes.Count -eq 0) {
            $node = $tree.Nodes.Add('Nothing matches. Esc clears the search.')
            $node.Tag = 'none:'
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
        if ($pickedPaths.Count -gt 1) {
            $again = @(foreach ($path in $pickedPaths) {
                $found = Find-PSTermTreePath -Tree $tree -Path $path
                if (-not $found) { $found = Find-PSTermTreeNode -Nodes $tree.Nodes -Tag $path[-1] }
                if ($found) { $found }
            })
            if ($again.Count -gt 1) {
                $lead = $tree.SelectedNode
                if (-not $lead -or $again -notcontains $lead) { $lead = $again[0] }
                $tree.SetSelection([System.Windows.Forms.TreeNode[]]$again, $lead)
            }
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
    Update-PSTermSelectionNote -State $State
    Start-PSTermAddressLookup -State $State
}

function Set-PSTermTreeButtonFace {
    <#
    .SYNOPSIS
        What one of the buttons under the connection list shows: its word, or its icon when the words
        would not all fit.
    #>
    param([Parameter(Mandatory)][System.Windows.Forms.Button]$Button, [Nullable[bool]]$Icons)
    $family = [PSTerm.Render.IconFont]::Family
    if ($null -eq $Icons) { $Icons = [bool]($family -and $Button.Font.Name -eq $family) }
    $name = [string]$Button.AccessibleName
    if ($Icons -and $family) {
        $code = @{ New = 0xE710; Folder = 0xE8F4; Edit = 0xE70F; Pin = 0xE718; Unpin = 0xE77A; Delete = 0xE74D; Save = 0xE74E; Rename = 0xE8AC }[$name]
        if ($Button.Font.Name -ne $family) { $Button.Font = New-Object System.Drawing.Font($family, [float]$Button.Parent.Font.SizeInPoints) }
        $Button.Text = [string][char]$code
    }
    else {
        if ($Button.Font.Name -eq $family) { $Button.Font = $Button.Parent.Font }
        $Button.Text = $name
    }
}

function Update-PSTermTreeButtonFaces {
    <# Words while each of them fits its button, icons for all of them once one would not. #>
    param([Parameter(Mandatory)][System.Windows.Forms.TableLayoutPanel]$Row)
    if ($Row.Controls.Count -eq 0 -or -not [PSTerm.Render.IconFont]::Family) { return }
    $column = ($Row.ClientSize.Width - $Row.Padding.Horizontal) / $Row.Controls.Count
    $icons = $false
    foreach ($button in $Row.Controls) {
        # A button takes 10 pixels beside its word, at any scaling; with less the word breaks in two and rides up.
        $need = [System.Windows.Forms.TextRenderer]::MeasureText([string]$button.AccessibleName, $Row.Font).Width + 12 + $button.Margin.Horizontal
        if ($need -gt $column) { $icons = $true }
    }
    foreach ($button in $Row.Controls) { Set-PSTermTreeButtonFace -Button $button -Icons $icons }
}

function Get-PSTermExportChoices {
    <#
    .SYNOPSIS
        What can be exported besides everything: what is selected in the list (several connections, one, or a
        folder), and the saved connection of the tab in front.
    #>
    param([Parameter(Mandatory)]$State)

    $listed = @()
    if ($State.Tree.SelectedCount -gt 1) {
        $ids = @((Get-PSTermTreeSelection -State $State).ProfileIds)
        if ($ids.Count -gt 1) { [pscustomobject]@{ Text = "$($ids.Count) selected connections..."; Scope = 'Selection'; Target = ''; Ids = $ids } }
        $listed = $ids
    }
    if (-not $listed.Count -or $listed.Count -eq 1) {
        $info = Get-PSTermNodeInfo -Node $State.Tree.SelectedNode
        if ($info -and $info.Kind -eq 'f') { [pscustomobject]@{ Text = "Folder '$($info.Value)'..."; Scope = 'Folder'; Target = $info.Value; Ids = @() } }
        elseif ($info -and $info.Kind -eq 'p') {
            $record = Get-PSTermProfileById -Store $State.Store -Id $info.Value
            if ($record) { [pscustomobject]@{ Text = "Connection '$($record.name)'..."; Scope = 'Profile'; Target = [string]$info.Value; Ids = @() }; $listed = @([string]$info.Value) }
        }
    }
    # An open connection counts without being clicked in the list first. One typed in is not in the list to export.
    $tab = Get-PSTermActiveTab -State $State
    if ($tab -and $tab.Profile -and -not $tab.Temp -and $listed -notcontains [string]$tab.Profile.id) {
        $record = Get-PSTermProfileById -Store $State.Store -Id $tab.Profile.id
        if ($record) { [pscustomobject]@{ Text = "Connection '$($record.name)' (the open tab)..."; Scope = 'Profile'; Target = [string]$record.id; Ids = @() } }
    }
}

function Update-PSTermExportChoice {
    <# Export has a drop-down arrow while there is something to choose; otherwise a click exports everything. #>
    param([Parameter(Mandatory)]$State)

    if (-not $State.PSObject.Properties['Ribbon'] -or -not $State.Ribbon -or -not $State.Tree) { return }
    $export = $State.Ribbon.Find('export')
    if (-not $export) { return }
    $choice = (@(Get-PSTermExportChoices -State $State).Count -gt 0)
    if ($export.DropDown -ne $choice) { $export.DropDown = $choice; $State.Ribbon.Relayout() }
}

function Update-PSTermTreeButtons {
    <#
    .SYNOPSIS
        Keep the Edit, Pin / Unpin and Delete buttons in step with the selection, and the look of the
        button that switches the tick boxes.
    #>
    param([Parameter(Mandatory)]$State)

    $several = ($State.Tree.SelectedCount -gt 1)
    $info = $null
    $isProfile = $false
    $isFolder = $false
    $allPinned = $false
    $any = $false
    if ($several) {
        $picked = Get-PSTermTreeSelection -State $State
        $ids = @($picked.ProfileIds)
        $any = ($ids.Count -gt 0)
        $isProfile = $any
        $isFolder = ($picked.Folders.Count -gt 0 -or $picked.Separators.Count -gt 0)
        $allPinned = $any -and (@($ids | Where-Object { Test-PSTermPinned -Store $State.Store -Id $_ }).Count -eq $ids.Count)
    }
    else {
        $info = Get-PSTermNodeInfo -Node $State.Tree.SelectedNode
        $isProfile = [bool]($info -and $info.Kind -eq 'p')
        $isFolder = [bool]($info -and $info.Kind -eq 'f')
        $allPinned = $isProfile -and (Test-PSTermPinned -Store $State.Store -Id $info.Value)
    }
    Update-PSTermExportChoice -State $State
    # The buttons are named in AccessibleName: what they show is a word, or an icon when the list is narrow.
    foreach ($control in $State.TreeHost.Parent.Controls) {
        if ($control -is [System.Windows.Forms.TableLayoutPanel]) {
            foreach ($button in $control.Controls) {
                # A button that has nothing to act on is dimmed, whichever button it is.
                switch ($button.AccessibleName) {
                    { $_ -in @('Pin', 'Unpin') } {
                        $button.Enabled = $isProfile
                        $name = if ($allPinned) { 'Unpin' } else { 'Pin' }
                        if ($button.AccessibleName -ne $name) {
                            $button.AccessibleName = $name
                            Set-PSTermTreeButtonFace -Button $button
                            $State.Tips.SetTip($button, $(if ($allPinned) { 'Unpin the selected connection: take it out of the Pinned list. With several selected: all of them.' } else { 'Pin the selected connection to the top of the list. With several selected: all of them.' }))
                        }
                    }
                    'Edit' { $button.Enabled = ($isProfile -or $isFolder) }
                    'Delete' { $button.Enabled = ($isProfile -or $isFolder) }
                }
            }
        }
    }

    $mode = $State.SelectButton
    if ($mode) {
        $on = [bool]$State.Tree.CheckMode
        $mode.BackColor = $(if ($on) { $State.Theme.Selection } else { $State.Theme.Field })
        $mode.ForeColor = $(if ($on) { $State.Theme.SelectionText } else { $State.Theme.Text })
        $mode.FlatAppearance.BorderColor = $(if ($on) { $State.Theme.Accent } else { (New-PSTermControlTheme -Theme $State.Theme).ControlOutline })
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

function Get-PSTermDropTarget {
    <# What a drop lands on; a row in the Pinned section stands for the section. #>
    param($Target)
    if ($Target -and $Target.Parent -and [string]$Target.Parent.Tag -eq 'pin:') { return [pscustomobject]@{ Kind = 'pin'; Value = '' } }
    Get-PSTermNodeInfo -Node $Target
}

function Test-PSTermDrop {
    param([Parameter(Mandatory)]$State, $Source, $Target, [string]$Position = 'Into')

    $s = Get-PSTermNodeInfo -Node $Source
    $t = Get-PSTermDropTarget -Target $Target
    if (-not $s) { return $false }

    # In the gap above or below a row: that place in the row's folder.
    if ($t -and $Position -ne 'Into' -and $t.Kind -in @('p', 'f', 's') -and $s.Kind -in @('p', 'f', 's')) {
        if ($t.Kind -eq $s.Kind -and $t.Value -eq $s.Value) { return $false }
        if ($s.Kind -eq 'f') {
            $to = Get-PSTermEntryFolder -Store $State.Store -Kind $t.Kind -Value $t.Value
            if ($null -eq $to -or $to -eq $s.Value -or (Test-PSTermPathBelow -Path $to -Parent $s.Value)) { return $false }
        }
        return $true
    }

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

    if ($s.Kind -eq 's') {
        $folder = Get-PSTermEntryFolder -Store $State.Store -Kind s -Value $s.Value
        if ($null -eq $folder) { return $false }
        if (-not $t) { return [bool]$folder }
        return ($t.Kind -eq 'f' -and $t.Value -ne $folder)
    }
    $false
}

function Invoke-PSTermDropOne {
    <# One dragged row put where it was dropped. Saves and redraws nothing; returns the tag to select, if any. #>
    param([Parameter(Mandatory)]$State, $Source, $Target, [string]$Position = 'Into')

    $s = Get-PSTermNodeInfo -Node $Source
    $t = Get-PSTermDropTarget -Target $Target
    if (-not $s) { return $null }
    $select = $null

    if ($t -and $Position -ne 'Into' -and $t.Kind -in @('p', 'f', 's') -and $s.Kind -in @('p', 'f', 's')) {
        $moved = Move-PSTermEntryTo -Store $State.Store -Kind $s.Kind -Value $s.Value -TargetKind $t.Kind -TargetValue $t.Value -Position $Position
        if ($s.Kind -eq 'f' -and $moved.Value -ne $s.Value) {
            Move-PSTermFoldState -State $State -OldPath $s.Value -NewPath $moved.Value
            $select = "f:$($moved.Value)"
        }
        if ($moved.Result -eq 'manual') { Show-PSTermArrangedByHand -State $State -Folder (Get-PSTermEntryFolder -Store $State.Store -Kind $s.Kind -Value $moved.Value) }
    }
    elseif ($s.Kind -eq 'p') {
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
        if (Rename-PSTermFolder -Store $State.Store -OldPath $s.Value -NewPath $destination) {
            Move-PSTermFoldState -State $State -OldPath $s.Value -NewPath $destination
            $select = "f:$destination"
        }
    }
    elseif ($s.Kind -eq 's') {
        $separator = Get-PSTermSeparators -Store $State.Store | Where-Object { $_.id -eq $s.Value } | Select-Object -First 1
        if ($separator) {
            $separator.folder = $(if ($t -and $t.Kind -eq 'f') { $t.Value } else { '' })
            $separator.order = $null
        }
    }

    $select
}

function Complete-PSTermDrop {
    <#
    .SYNOPSIS
        Drop what was dragged: one row, or every picked row (-Sources). Rows that cannot go there are left where they are.
    #>
    param([Parameter(Mandatory)]$State, $Source, $Target, [string]$Position = 'Into', $Sources = $null)

    $list = @($Sources | Where-Object { $_ })
    if ($list.Count -eq 0) { $list = @($Source) }
    # Below a row they go in one by one from the last, above it from the first: either way they keep their order.
    if ($Position -eq 'After' -and $list.Count -gt 1) { [array]::Reverse($list) }
    $select = $null
    foreach ($one in $list) {
        if ($list.Count -gt 1 -and -not (Test-PSTermDrop -State $State -Source $one -Target $Target -Position $Position)) { continue }
        $tag = Invoke-PSTermDropOne -State $State -Source $one -Target $Target -Position $Position
        if ($tag) { $select = $tag }
    }

    Save-PSTermProfiles -Root $State.Root -Store $State.Store
    Update-PSTermTree -State $State
    if ($select -and $list.Count -eq 1) {
        $node = Find-PSTermTreeNode -Nodes $State.Tree.Nodes -Tag $select
        if ($node) { $State.Tree.SelectedNode = $node }
    }
}

# ---- order -------------------------------------------------------------------

function Show-PSTermArrangedByHand {
    param([Parameter(Mandatory)]$State, [AllowEmptyString()][string]$Folder)
    $where = $(if ($Folder) { "'$Folder'" } else { 'The top level' })
    Set-PSTermStatusMessage -State $State -Message "$where now keeps the order you arrange. Sort on its menu sorts it again."
}

function Invoke-PSTermMoveEntry {
    <# Move the connection, folder or separator one place up (-1) or down (1): Alt+Up and Alt+Down, or the menu. #>
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)][string]$Kind, [Parameter(Mandatory)][string]$Value, [int]$Delta)
    # While searching, the neighbours in the folder may be hidden: a move would swap with one nobody sees.
    if ($State.TreeFilter) { Set-PSTermStatusMessage -State $State -Message 'Clear the search to move connections and folders up or down.'; return }
    $result = Move-PSTermEntry -Store $State.Store -Kind $Kind -Value $Value -Delta $Delta
    if (-not $result) { return }
    Save-PSTermProfiles -Root $State.Root -Store $State.Store
    Update-PSTermTree -State $State
    $node = $State.Tree.SelectedNode
    if (-not $node -or [string]$node.Tag -ne "${Kind}:$Value" -or ($node.Parent -and [string]$node.Parent.Tag -eq 'pin:')) {
        # A pinned connection is listed twice: keep to its own place.
        $found = Find-PSTermTreeNode -Nodes @($State.Tree.Nodes | Where-Object { [string]$_.Tag -ne 'pin:' }) -Tag "${Kind}:$Value"
        if ($found) { $State.Tree.SelectedNode = $found }
    }
    if ($State.Tree.SelectedNode) { $State.Tree.SelectedNode.EnsureVisible() }
    if ($result -eq 'manual') { Show-PSTermArrangedByHand -State $State -Folder (Get-PSTermEntryFolder -Store $State.Store -Kind $Kind -Value $Value) }
}

function Start-PSTermAddressLookup {
    <#
    .SYNOPSIS
        Look up the host names that sorting by IP address asked for, without holding the window; the list is
        sorted again when they are all answered.
    #>
    param([Parameter(Mandatory)]$State)
    if (-not $script:PSTermSortWanted.Count) { return }
    if ((Test-Path variable:script:PSTermLookupRunning) -and $script:PSTermLookupRunning) { return }

    $settings = Import-PSTermSettings -Root $State.Root
    $pending = New-Object System.Collections.ArrayList
    foreach ($id in @($script:PSTermSortWanted.Keys)) {
        $script:PSTermSortWanted.Remove($id)
        $profile = Get-PSTermProfileById -Store $State.Store -Id $id
        if (-not $profile -or [string]$profile.type -notin @('SSH', 'Telnet')) { continue }
        $section = ([string]$profile.type).ToLowerInvariant()
        $entered = ([string]$profile.$section.host).Trim()
        # The name it connects to: with the DNS domain of the connection or its folder added.
        $full = ([string](Get-PSTermConnectProfile -Store $State.Store -Profile $profile -Settings $settings).$section.host).Trim()
        $task = $null
        try { $task = [System.Net.Dns]::GetHostAddressesAsync($full) } catch { }
        [void]$pending.Add(@{ Id = $id; Host = $entered; Task = $task })
    }
    if (-not $pending.Count) { return }

    $script:PSTermLookupRunning = $true
    Set-PSTermStatusMessage -State $State -Message "Looking up $(Format-PSTermCount $pending.Count 'address' 'addresses') to sort by..."
    $timer = New-Object System.Windows.Forms.Timer
    $timer.Interval = 150
    $until = [DateTime]::UtcNow.AddSeconds(20)
    $timer.Add_Tick({ Complete-PSTermAddressLookup -State $State -Pending $pending -Timer $timer -Until $until }.GetNewClosure())
    $timer.Start()
}

function Complete-PSTermAddressLookup {
    param([Parameter(Mandatory)]$State, $Pending, $Timer, [DateTime]$Until)
    if ([DateTime]::UtcNow -lt $Until -and @($Pending | Where-Object { $_.Task -and -not $_.Task.IsCompleted }).Count) { return }
    $Timer.Stop(); $Timer.Dispose()
    foreach ($item in $Pending) {
        $address = ''
        if ($item.Task -and $item.Task.IsCompleted -and -not $item.Task.IsFaulted -and -not $item.Task.IsCanceled) {
            $found = @($item.Task.Result)
            $first = @($found | Where-Object { $_.AddressFamily -eq 'InterNetwork' }) + $found | Select-Object -First 1
            if ($first) { $address = $first.ToString() }
        }
        $script:PSTermSortAddresses[$item.Id] = @{ Host = $item.Host; Address = $address }
    }
    $script:PSTermLookupRunning = $false
    if ($State.Tree.IsDisposed) { return }
    Set-PSTermStatusMessage -State $State -Message ''
    Update-PSTermTree -State $State
}

function Invoke-PSTermSetSort {
    param([Parameter(Mandatory)]$State, [AllowEmptyString()][string]$Folder, [AllowEmptyString()][string]$By, [bool]$Descending)
    Set-PSTermFolderSort -Store $State.Store -Path $Folder -By $By -Descending $Descending
    Save-PSTermProfiles -Root $State.Root -Store $State.Store
    Update-PSTermTree -State $State
}

function Invoke-PSTermAddSeparator {
    param([Parameter(Mandatory)]$State, [AllowEmptyString()][string]$Folder, [string]$AfterKind, [string]$AfterValue)
    $separator = Add-PSTermSeparator -Store $State.Store -Folder $Folder -AfterKind $AfterKind -AfterValue $AfterValue
    Save-PSTermProfiles -Root $State.Root -Store $State.Store
    Update-PSTermTree -State $State
    $node = Find-PSTermTreeNode -Nodes $State.Tree.Nodes -Tag "s:$($separator.id)"
    if ($node) { $State.Tree.SelectedNode = $node; $node.EnsureVisible() }
}

function Invoke-PSTermLabelSeparator {
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)][string]$Id)
    $separator = Get-PSTermSeparators -Store $State.Store | Where-Object { $_.id -eq $Id } | Select-Object -First 1
    if (-not $separator) { return }
    $answer = Show-PSTermInputDialog -State $State -Title 'Rename separator' -Prompt 'Label (leave empty for a plain line):' -Value ([string]$separator.label)
    if (-not $answer) { return }
    $separator.label = $answer.Value.Trim()
    Save-PSTermProfiles -Root $State.Root -Store $State.Store
    Update-PSTermTree -State $State
}

function Invoke-PSTermRemoveSeparator {
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)][string]$Id)
    Remove-PSTermSeparator -Store $State.Store -Id $Id
    Save-PSTermProfiles -Root $State.Root -Store $State.Store
    Update-PSTermTree -State $State
}

function Add-PSTermArrangeMenu {
    <# Move up, Move down and Add separator below, for a connection, folder or separator. #>
    param($Menu, [Parameter(Mandatory)]$State, [string]$Kind, [string]$Value)
    $folder = Get-PSTermEntryFolder -Store $State.Store -Kind $Kind -Value $Value
    if ($null -eq $folder) { return }
    $entries = @(Get-PSTermFolderEntries -Store $State.Store -Path $folder)
    $index = -1
    for ($i = 0; $i -lt $entries.Count; $i++) { if ($entries[$i].Kind -eq $Kind -and $entries[$i].Value -eq $Value) { $index = $i } }
    $sorted = (Get-PSTermFolderSort -Store $State.Store -Path $folder).By -ne 'manual'
    $note = $(if ($sorted -and $Kind -ne 's') { ' Moving past anything other than a separator line switches this folder to your own order.' } else { '' })
    [void](Add-PSTermMenuItem $menu 'Move up' { Invoke-PSTermMoveEntry -State $State -Kind $Kind -Value $Value -Delta -1 }.GetNewClosure() "One place up (Alt+Up). You can also drag it.$note" ($index -gt 0))
    [void](Add-PSTermMenuItem $menu 'Move down' { Invoke-PSTermMoveEntry -State $State -Kind $Kind -Value $Value -Delta 1 }.GetNewClosure() "One place down (Alt+Down). You can also drag it.$note" ($index -ge 0 -and $index -lt $entries.Count - 1))
    if ($Kind -ne 's') {
        [void](Add-PSTermMenuItem $menu 'Add separator below' { Invoke-PSTermAddSeparator -State $State -Folder $folder -AfterKind $Kind -AfterValue $Value }.GetNewClosure() 'A line below this, with a label if you like. Sorting keeps to each side of a line.')
    }
}

function Add-PSTermSortMenu {
    <# How a folder ('' the top level) is ordered. #>
    param($Menu, [Parameter(Mandatory)]$State, [AllowEmptyString()][string]$Folder)
    $sort = Get-PSTermFolderSort -Store $State.Store -Path $Folder
    $item = $Menu.Items.Add('Sort')
    $item.ToolTipText = $(if ($Folder) { "How the connections and subfolders of '$Folder' are ordered. Subfolders without their own choice follow it." } else { 'How the top of the list is ordered. Folders without their own choice follow it.' })
    $item.DropDown.Renderer = $Menu.Renderer
    $item.DropDown.BackColor = $State.Theme.Surface
    $item.DropDown.ForeColor = $State.Theme.Text
    if ($Folder) {
        $entry = $item.DropDownItems.Add('Like folder above')
        $entry.Checked = -not $sort.Own
        $entry.Add_Click({ Invoke-PSTermSetSort -State $State -Folder $Folder -By '' -Descending $false }.GetNewClosure())
    }
    foreach ($choice in (Get-PSTermSortChoices).GetEnumerator()) {
        $by = [string]$choice.Key
        $entry = $item.DropDownItems.Add([string]$choice.Value)
        $entry.Checked = ($sort.Own -and $sort.By -eq $by)
        $keep = [bool]$sort.Descending
        $entry.Add_Click({ Invoke-PSTermSetSort -State $State -Folder $Folder -By $by -Descending $keep }.GetNewClosure())
    }
    [void]$item.DropDownItems.Add('-')
    $down = $item.DropDownItems.Add('Descending (Z to A, high to low)')
    $down.Checked = [bool]$sort.Descending
    $down.Enabled = ($sort.By -ne 'manual')
    $by = [string]$sort.By
    $flip = -not [bool]$sort.Descending
    $down.Add_Click({ Invoke-PSTermSetSort -State $State -Folder $Folder -By $by -Descending $flip }.GetNewClosure())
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

    if ($Node -and $State.Tree.SelectedCount -gt 1 -and $State.Tree.IsPicked($Node)) {
        Show-PSTermSelectionMenu -State $State -Location $Location
        return
    }

    $menu = New-PSTermMenu -Theme $State.Theme
    $info = Get-PSTermNodeInfo -Node $Node

    if (-not $info) {
        [void](Add-PSTermMenuItem $menu 'Select several' { Switch-PSTermSelectMode -State $State }.GetNewClosure() 'Show a box before every connection, folder and separator: check connections to open, change, move or delete them together. Ctrl+click and Shift+click select rows without the boxes.')
        [void](Add-PSTermMenuItem $menu 'Select all connections' { $State.Tree.PickAllConnections() }.GetNewClosure() 'Select every connection in the list (Ctrl+A).')
        [void]$menu.Items.Add('-')
        [void](Add-PSTermMenuItem $menu 'New connection...' { Invoke-PSTermNewConnection -State $State }.GetNewClosure() 'Create a connection at the top level.')
        [void](Add-PSTermMenuItem $menu 'New folder...' { Invoke-PSTermNewFolder -State $State -Parent '' }.GetNewClosure() 'Create a folder.')
        [void](Add-PSTermMenuItem $menu 'Collapse all folders' { Set-PSTermAllFolders -State $State -Folded $true }.GetNewClosure() 'Fold every folder in the list.')
        [void](Add-PSTermMenuItem $menu 'Expand all folders' { Set-PSTermAllFolders -State $State -Folded $false }.GetNewClosure() 'Open every folder in the list.')
        [void]$menu.Items.Add('-')
        Add-PSTermSortMenu -Menu $menu -State $State -Folder ''
        if (Get-PSTermHistoryCount -Root $State.Root) { [void](Add-PSTermMenuItem $menu 'Undo last change' { Invoke-PSTermUndo -State $State }.GetNewClosure() 'Take back the last change to the connection list (Ctrl+Z).') }
        if (Get-PSTermHistoryCount -Root $State.Root -Redo) { [void](Add-PSTermMenuItem $menu 'Redo' { Invoke-PSTermUndo -State $State -Redo }.GetNewClosure() 'Do the change that was undone again (Ctrl+Y).') }
        [void](Add-PSTermMenuItem $menu 'Add separator' { Invoke-PSTermAddSeparator -State $State -Folder '' }.GetNewClosure() 'A line at the end of the top level, with a label if you like. Sorting keeps to each side of a line.')
        [void]$menu.Items.Add('-')
        [void](Add-PSTermMenuItem $menu 'Scan network for SSH...' { Show-PSTermNetworkScan -State $State }.GetNewClosure() 'Find SSH servers in an address range and add the ones you select.')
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
            (Add-PSTermMenuItem $menu 'Edit...' { Invoke-PSTermEditSelected -State $State -ProfileId $id }.GetNewClosure() 'Change this connection''s settings.').ShortcutKeyDisplayString = 'F2'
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
            if (-not ($Node.Parent -and [string]$Node.Parent.Tag -eq 'pin:')) { Add-PSTermSortMenu -Menu $menu -State $State -Folder ([string]$profile.folder) }
            Add-PSTermArrangeMenu -Menu $menu -State $State -Kind p -Value $id

            [void]$menu.Items.Add('-')
            [void](Add-PSTermMenuItem $menu 'Export...' { Invoke-PSTermExportSessions -State $State -Scope Profile -Target $id }.GetNewClosure() 'Save this connection to a file you can share. The password is not included.')
            (Add-PSTermMenuItem $menu 'Delete' { Invoke-PSTermDeleteProfile -State $State -Id $id }.GetNewClosure() 'Delete this connection and its saved password.').ShortcutKeyDisplayString = 'Del'
        }
        'f' {
            $path = $info.Value
            $folderNode = $Node
            $inside = @(Get-PSTermNodeProfileIds -Node $Node)
            [void](Add-PSTermMenuItem $menu 'Open all in a tab group' {
                Open-PSTermDroppedSessions -State $State -Pick ([pscustomobject]@{ Ids = $inside; GroupName = @($path -split '[\\/]')[-1] })
            }.GetNewClosure() 'Open every connection in this folder and its subfolders, each in a tab, together in a group named after the folder.' ($inside.Count -gt 0))
            [void]$menu.Items.Add('-')
            [void](Add-PSTermMenuItem $menu 'New connection here...' { Invoke-PSTermNewConnection -State $State -Folder $path }.GetNewClosure() 'Create a connection in this folder, starting from the folder''s default settings.')
            [void](Add-PSTermMenuItem $menu 'New subfolder...' { Invoke-PSTermNewFolder -State $State -Parent $path }.GetNewClosure())
            [void]$menu.Items.Add('-')
            [void](Add-PSTermMenuItem $menu 'Folder settings...' { [void](Invoke-PSTermEditProfile -State $State -FolderMode -FolderPath $path) }.GetNewClosure() 'The settings every new connection in this folder starts with: user, password, ports, terminal, logging, auto-enable. Connections here and in subfolders use its user and password when nothing nearer sets them, its automatic host key acceptance, and its logging unless they log themselves.')
            (Add-PSTermMenuItem $menu 'Rename...' { Invoke-PSTermRenameFolder -State $State -Path $path }.GetNewClosure() 'Rename the folder.').ShortcutKeyDisplayString = 'F2'
            [void](Add-PSTermMenuItem $menu 'Check names in DNS...' { Invoke-PSTermDnsCheck -State $State -Folder $path }.GetNewClosure() 'Look up the connections in this folder and its subfolders in DNS: offers the names DNS gives their addresses, new addresses for names that moved, and lists names DNS does not know. Uses the folder''s DNS domain.')
            $node = $Node
            [void](Add-PSTermMenuItem $menu $(if ($Node.IsExpanded) { 'Collapse' } else { 'Expand' }) { if ($node.IsExpanded) { $node.Collapse($true) } else { $node.Expand() } }.GetNewClosure())
            [void](Add-PSTermMenuItem $menu 'Collapse all folders' { Set-PSTermAllFolders -State $State -Folded $true }.GetNewClosure() 'Fold every folder in the list.')
            [void](Add-PSTermMenuItem $menu 'Expand all folders' { Set-PSTermAllFolders -State $State -Folded $false }.GetNewClosure() 'Open every folder in the list.')
            [void]$menu.Items.Add('-')
            Add-PSTermSortMenu -Menu $menu -State $State -Folder $path
            Add-PSTermArrangeMenu -Menu $menu -State $State -Kind f -Value $path
            [void]$menu.Items.Add('-')
            [void](Add-PSTermMenuItem $menu 'Export folder...' { Invoke-PSTermExportSessions -State $State -Scope Folder -Target $path }.GetNewClosure() 'Save this folder, its settings and its connections to a file you can share.')
            [void](Add-PSTermMenuItem $menu 'Import CSV into this folder...' { Invoke-PSTermImportCsv -State $State -Folder $path }.GetNewClosure())
            [void](Add-PSTermMenuItem $menu 'Scan for SSH into this folder...' { Show-PSTermNetworkScan -State $State -Folder $path }.GetNewClosure() 'Find SSH servers in an address range and add the ones you select here.')
            (Add-PSTermMenuItem $menu 'Delete folder' { Invoke-PSTermDeleteFolder -State $State -Path $path }.GetNewClosure() 'Delete the folder.').ShortcutKeyDisplayString = 'Del'
        }
        's' {
            $sid = $info.Value
            (Add-PSTermMenuItem $menu 'Rename...' { Invoke-PSTermLabelSeparator -State $State -Id $sid }.GetNewClosure() 'The label on the line, such as "Core" or "Access"; empty for a plain line.').ShortcutKeyDisplayString = 'F2'
            Add-PSTermSortMenu -Menu $menu -State $State -Folder ([string](Get-PSTermEntryFolder -Store $State.Store -Kind s -Value $sid))
            Add-PSTermArrangeMenu -Menu $menu -State $State -Kind s -Value $sid
            [void]$menu.Items.Add('-')
            (Add-PSTermMenuItem $menu 'Remove separator' { Invoke-PSTermRemoveSeparator -State $State -Id $sid }.GetNewClosure() 'Take the line away. The connections stay where they are.').ShortcutKeyDisplayString = 'Del'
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
    $manage = $as.DropDownItems.Add('Manage credentials')
    $manage.Add_Click({ Show-PSTermCredentialManager -State $State }.GetNewClosure())
}

# ---- tree actions --------------------------------------------------------------

function Invoke-PSTermNewConnection {
    param([Parameter(Mandatory)]$State, [string]$Folder = '')
    [void](Invoke-PSTermEditProfile -State $State -Profile $null -Folder $Folder)
}

function Invoke-PSTermEditSelected {
    param([Parameter(Mandatory)]$State, [string]$ProfileId = '')

    if (-not $ProfileId -and $State.Tree.SelectedCount -gt 1) { Invoke-PSTermEditSelection -State $State; return }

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

    $answer = Show-PSTermInputDialog -State $State -Title 'New folder' -Prompt $(if ($Parent) { "New folder name, inside '$Parent':" } else { 'New folder name:' }) `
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
        $answer = Show-PSTermMessage -Theme $State.Theme -Owner $State.Form -Title 'Delete folder' -Buttons YesNo -YesText 'Delete all' -NoText 'Keep' -Level Warning `
            -Message "'$Path' holds $(Format-PSTermCount $inside.Count 'connection').`r`n`r`nDelete the folder AND its connections?"
        if ($answer -ne 'Yes') { return }
        $contents = $true
    }
    else {
        $answer = Show-PSTermMessage -Theme $State.Theme -Owner $State.Form -Title 'Delete folder' -Buttons YesNo -YesText 'Delete' -NoText 'Keep' -Level Warning -Message "Delete the empty folder '$Path'?"
        if ($answer -ne 'Yes') { return }
    }

    $deleted = @(Remove-PSTermFolder -Store $State.Store -Path $Path -DeleteContents:$contents)
    Save-PSTermProfiles -Root $State.Root -Store $State.Store
    # Passwords go only for what is really gone: what another PC changed meanwhile is kept.
    foreach ($id in $deleted) {
        if (-not (Get-PSTermProfileById -Store $State.Store -Id $id)) { Remove-PSTermSecret -Root $State.Root -Key "profile:$id" }
    }
    if (-not (@($State.Store.folders) | Where-Object { $_ -and $_.path -eq $Path })) { Remove-PSTermSecret -Root $State.Root -Key "folder:$Path" }
    Update-PSTermTree -State $State
}

function Invoke-PSTermDuplicateProfile {
    # -Quiet: the caller saves and redraws once, after the last one.
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)][string]$Id, [switch]$Quiet)

    $profile = Get-PSTermProfileById -Store $State.Store -Id $Id
    if (-not $profile) { return }
    $copy = Copy-PSTermObject -Value $profile
    $copy.id = [guid]::NewGuid().ToString('N')
    $copy.name = Get-PSTermUniqueProfileName -Store $State.Store -Name "$($profile.name) (copy)"
    $copy.autoName = $false
    # The copy has no password of its own: a secret key is tied to one connection.
    $copy.credentialKey = ''
    [void](Set-PSTermProfile -Store $State.Store -Profile $copy)
    if ($Quiet) { return }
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
    if ($State.Tree.SelectedCount -gt 1) { Invoke-PSTermDeleteSelection -State $State; return }
    $info = Get-PSTermNodeInfo -Node $State.Tree.SelectedNode
    if (-not $info) { Set-PSTermStatusMessage -State $State -Message 'Select a connection or folder to delete.' -Level Warning; return }
    switch ($info.Kind) {
        'p' { Invoke-PSTermDeleteProfile -State $State -Id $info.Value }
        'f' { Invoke-PSTermDeleteFolder -State $State -Path $info.Value }
        's' { Invoke-PSTermRemoveSeparator -State $State -Id $info.Value }
        default { Set-PSTermStatusMessage -State $State -Message 'That entry cannot be deleted.' -Level Warning }
    }
}

# =============================================================================
# Several rows at once
# =============================================================================
# Ctrl+click and Shift+click (a range, as in Explorer) pick rows; with the check boxes on, a box on a
# folder or a separator picks the connections under it. What is picked is held by the list control
# (ThemedTreeView.SelectedNodes); the commands here read it as connections, folders and separators.

function Get-PSTermNodeProfileIds {
    <# The connections listed below a folder row, at any depth. #>
    param($Node)
    foreach ($child in $Node.Nodes) {
        $tag = [string]$child.Tag
        if ($tag.StartsWith('p:')) { $tag.Substring(2) }
        elseif ($tag.StartsWith('f:')) { Get-PSTermNodeProfileIds -Node $child }
    }
}

function Get-PSTermTreeSelection {
    <#
    .SYNOPSIS
        What is picked in the list, as the commands need it.
    .OUTPUTS
        ProfileIds: every connection picked or inside a picked folder. DirectIds: the ones picked themselves.
        Folders: the picked folders (not those inside another picked one). Separators. Nodes: the rows.
    #>
    param([Parameter(Mandatory)]$State)

    $nodes = @($State.Tree.SelectedNodes | Where-Object { [PSTerm.Render.ThemedTreeView]::IsPickable($_) })
    $folderTags = New-Object 'System.Collections.Generic.HashSet[string]'
    foreach ($node in $nodes) { if (([string]$node.Tag).StartsWith('f:')) { [void]$folderTags.Add([string]$node.Tag) } }

    $all = New-Object System.Collections.Generic.List[string]
    $direct = New-Object System.Collections.Generic.List[string]
    $seen = New-Object 'System.Collections.Generic.HashSet[string]'
    $seenDirect = New-Object 'System.Collections.Generic.HashSet[string]'
    $folders = New-Object System.Collections.Generic.List[string]
    $separators = New-Object System.Collections.Generic.List[string]
    foreach ($node in $nodes) {
        $tag = [string]$node.Tag
        $inside = $false
        for ($up = $node.Parent; $up; $up = $up.Parent) { if ($folderTags.Contains([string]$up.Tag)) { $inside = $true; break } }
        if ($tag.StartsWith('p:')) {
            $id = $tag.Substring(2)
            if ($seen.Add($id)) { $all.Add($id) }
            if (-not $inside -and $seenDirect.Add($id)) { $direct.Add($id) }
        }
        elseif ($tag.StartsWith('f:')) {
            if (-not $inside) { $folders.Add($tag.Substring(2)) }
            foreach ($id in @(Get-PSTermNodeProfileIds -Node $node)) { if ($seen.Add($id)) { $all.Add($id) } }
        }
        elseif ($tag.StartsWith('s:')) { $separators.Add($tag.Substring(2)) }
    }
    [pscustomobject]@{ Nodes = $nodes; ProfileIds = @($all); DirectIds = @($direct); Folders = @($folders); Separators = @($separators) }
}

function Get-PSTermSelectionText {
    <# "12 connections, 2 folders selected". #>
    param([Parameter(Mandatory)]$Selection)
    $parts = New-Object System.Collections.Generic.List[string]
    $n = @($Selection.ProfileIds).Count
    if ($n -gt 0) { $parts.Add("$n connection$(if ($n -ne 1) { 's' })") }
    $f = @($Selection.Folders).Count
    if ($f -gt 0) { $parts.Add("$f folder$(if ($f -ne 1) { 's' })") }
    $l = @($Selection.Separators).Count
    if ($l -gt 0) { $parts.Add("$l separator$(if ($l -ne 1) { 's' })") }
    if ($parts.Count -eq 0) { return 'Nothing selected' }
    ($parts -join ', ') + ' selected'
}

function Update-PSTermSelectionNote {
    <# The buttons, and a line in the status bar saying how many rows are picked while it is more than one. #>
    param([Parameter(Mandatory)]$State)

    if ($State.TreeBuilding) { return }
    if ($State.Tree.SelectedCount -gt 1) {
        $text = Get-PSTermSelectionText -Selection (Get-PSTermTreeSelection -State $State)
        Set-PSTermStatusMessage -State $State -Message $text
        $State.SelectionNote = $text
    }
    elseif ($State.SelectionNote) {
        if ($State.StatusLeft.Text -eq $State.SelectionNote) { Set-PSTermStatusMessage -State $State -Message '' }
        $State.SelectionNote = ''
    }
    Update-PSTermTreeButtons -State $State
}

function Switch-PSTermSelectMode {
    <# The tick boxes before the rows: on, off. What is picked stays picked. #>
    param([Parameter(Mandatory)]$State)
    $State.Tree.CheckMode = -not $State.Tree.CheckMode
    Update-PSTermTreeButtons -State $State
    if ($State.Tree.CheckMode) {
        Set-PSTermStatusMessage -State $State -Message 'Check connections to select them. A box on a folder or a separator selects everything under it. Ctrl+click and Shift+click work too.'
    }
    elseif (-not $State.SelectionNote) { Set-PSTermStatusMessage -State $State -Message '' }
    $State.Tree.Focus() | Out-Null
}

function Invoke-PSTermConnectSelection {
    <# Open every picked connection, each in a tab of its own. #>
    param([Parameter(Mandatory)]$State)

    $ids = @((Get-PSTermTreeSelection -State $State).ProfileIds | Where-Object { Get-PSTermProfileById -Store $State.Store -Id $_ })
    if ($ids.Count -eq 0) { Set-PSTermStatusMessage -State $State -Message 'Select connections to open.' -Level Warning; return }
    if ($ids.Count -gt 10) {
        $answer = Show-PSTermMessage -Theme $State.Theme -Owner $State.Form -Title 'Connect' -Buttons YesNo -YesText "Open $($ids.Count)" -NoText 'Cancel' -Level Warning `
            -Message "Open $($ids.Count) connections at once?`r`n`r`nEach gets a tab of its own and logs in."
        if ($answer -ne 'Yes') { return }
    }
    foreach ($id in $ids) { Connect-PSTermProfileById -State $State -Id $id }
    Set-PSTermStatusMessage -State $State -Message "Opened $($ids.Count) connection$(if ($ids.Count -ne 1) { 's' })."
}

function Invoke-PSTermEditSelection {
    <# Change settings on every picked connection: only the settings that are ticked in the window are touched. #>
    param([Parameter(Mandatory)]$State)

    $ids = @((Get-PSTermTreeSelection -State $State).ProfileIds)
    if ($ids.Count -eq 0) { Set-PSTermStatusMessage -State $State -Message 'Select connections to change.' -Level Warning; return }
    [void](Show-PSTermBulkEdit -State $State -Ids $ids)
}

function Invoke-PSTermDeleteSelection {
    <# Delete every picked connection, folder (with what is in it) and separator, after one question. #>
    param([Parameter(Mandatory)]$State)

    $picked = Get-PSTermTreeSelection -State $State
    $folders = @($picked.Folders)
    $direct = @($picked.DirectIds | Where-Object { Get-PSTermProfileById -Store $State.Store -Id $_ })
    $separators = @($picked.Separators)
    if ($direct.Count + $folders.Count + $separators.Count -eq 0) { Set-PSTermStatusMessage -State $State -Message 'Nothing is selected to delete.' -Level Warning; return }

    # Everything a picked folder holds goes with it, hidden by a search or not.
    $held = New-Object 'System.Collections.Generic.HashSet[string]'
    foreach ($p in @($State.Store.profiles)) {
        foreach ($path in $folders) {
            if ([string]$p.folder -eq $path -or (Test-PSTermPathBelow -Path ([string]$p.folder) -Parent $path)) { [void]$held.Add([string]$p.id); break }
        }
    }
    $total = New-Object 'System.Collections.Generic.HashSet[string]'
    foreach ($id in $direct) { [void]$total.Add($id) }
    foreach ($id in $held) { [void]$total.Add($id) }

    $what = New-Object System.Collections.Generic.List[string]
    if ($direct.Count -gt 0) { $what.Add("$($direct.Count) connection$(if ($direct.Count -ne 1) { 's' })") }
    if ($folders.Count -gt 0) { $what.Add("$($folders.Count) folder$(if ($folders.Count -ne 1) { 's' })$(if ($held.Count -gt 0) { " with the $($held.Count) connection$(if ($held.Count -ne 1) { 's' }) in $(if ($folders.Count -ne 1) { 'them' } else { 'it' })" })") }
    if ($separators.Count -gt 0) { $what.Add("$($separators.Count) separator line$(if ($separators.Count -ne 1) { 's' })") }
    $names = New-Object System.Collections.Generic.List[string]
    foreach ($id in $direct) { $names.Add([string](Get-PSTermProfileById -Store $State.Store -Id $id).name) }
    foreach ($path in $folders) { $names.Add("folder $path") }
    $list = (@($names | Select-Object -First 8 | ForEach-Object { "  - $_" }) -join "`r`n")
    if ($names.Count -gt 8) { $list += "`r`n  ... and $($names.Count - 8) more" }
    $message = "Delete $($what -join ', ')?"
    if ($list) { $message += "`r`n`r`n$list" }
    $message += "`r`n`r`nThis cannot be undone. Saved passwords of the connections go too."
    $answer = Show-PSTermMessage -Theme $State.Theme -Owner $State.Form -Title 'Delete' -Buttons YesNo -YesText 'Delete' -NoText 'Keep' -Level Warning -Message $message
    if ($answer -ne 'Yes') { return }

    $keys = @{}
    foreach ($id in $total) {
        $profile = Get-PSTermProfileById -Store $State.Store -Id $id
        if ($profile -and [string]$profile.credentialKey) { $keys[$id] = [string]$profile.credentialKey }
    }
    foreach ($path in $folders) { [void](Remove-PSTermFolder -Store $State.Store -Path $path -DeleteContents) }
    foreach ($id in $direct) {
        [void](Remove-PSTermProfile -Store $State.Store -Id $id)
    }
    foreach ($id in $total) { Set-PSTermPinned -Store $State.Store -Id $id -Pinned $false }
    foreach ($id in $separators) { Remove-PSTermSeparator -Store $State.Store -Id $id }
    Save-PSTermProfiles -Root $State.Root -Store $State.Store
    # A password goes only when its connection is really gone: one another PC changed meanwhile is kept.
    foreach ($id in $total) {
        if (Get-PSTermProfileById -Store $State.Store -Id $id) { continue }
        Remove-PSTermSecret -Root $State.Root -Key "profile:$id"
        if ($keys.ContainsKey($id) -and $keys[$id] -ne "profile:$id") { Remove-PSTermSecret -Root $State.Root -Key $keys[$id] }
    }
    foreach ($path in $folders) {
        if (-not (@($State.Store.folders) | Where-Object { $_ -and $_.path -eq $path })) { Remove-PSTermSecret -Root $State.Root -Key "folder:$path" }
    }
    $State.Tree.ClearPicked()
    Update-PSTermTree -State $State
    Set-PSTermStatusMessage -State $State -Message "Deleted $($what -join ', ')."
}

function Switch-PSTermPinnedSelection {
    <# Pin the picked connections, or unpin them when all of them are pinned already. #>
    param([Parameter(Mandatory)]$State)

    $ids = @((Get-PSTermTreeSelection -State $State).ProfileIds)
    if ($ids.Count -eq 0) { return }
    $all = (@($ids | Where-Object { Test-PSTermPinned -Store $State.Store -Id $_ }).Count -eq $ids.Count)
    foreach ($id in $ids) { Set-PSTermPinned -Store $State.Store -Id $id -Pinned (-not $all) }
    Save-PSTermProfiles -Root $State.Root -Store $State.Store
    Update-PSTermTree -State $State
}

function Move-PSTermSelectionToFolder {
    <# Put the picked connections in a folder ('' is the top level). #>
    param([Parameter(Mandatory)]$State, [AllowEmptyString()][string]$Path)

    $ids = @((Get-PSTermTreeSelection -State $State).ProfileIds)
    foreach ($id in $ids) { [void](Move-PSTermProfileToFolder -Store $State.Store -Id $id -Path $Path) }
    Save-PSTermProfiles -Root $State.Root -Store $State.Store
    Update-PSTermTree -State $State
    Set-PSTermStatusMessage -State $State -Message "Moved $($ids.Count) connection$(if ($ids.Count -ne 1) { 's' }) to $(if ($Path) { "'$Path'" } else { 'the top level' })."
}

function Invoke-PSTermDuplicateSelection {
    param([Parameter(Mandatory)]$State)
    $ids = @((Get-PSTermTreeSelection -State $State).ProfileIds)
    foreach ($id in $ids) { Invoke-PSTermDuplicateProfile -State $State -Id $id -Quiet }
    Save-PSTermProfiles -Root $State.Root -Store $State.Store
    Update-PSTermTree -State $State
    Set-PSTermStatusMessage -State $State -Message "Duplicated $($ids.Count) connection$(if ($ids.Count -ne 1) { 's' }). Set their passwords if they need them."
}

function Show-PSTermSelectionMenu {
    <# The right-click menu over several picked rows. #>
    param([Parameter(Mandatory)]$State, [System.Drawing.Point]$Location)

    $menu = New-PSTermMenu -Theme $State.Theme
    $picked = Get-PSTermTreeSelection -State $State
    $ids = @($picked.ProfileIds)
    $any = ($ids.Count -gt 0)
    $count = $ids.Count

    $head = $menu.Items.Add((Get-PSTermSelectionText -Selection $picked))
    $head.Enabled = $false
    [void]$menu.Items.Add('-')
    $plural = $(if ($count -ne 1) { 's' } else { '' })
    [void](Add-PSTermMenuItem $menu "Connect ($count)" { Invoke-PSTermConnectSelection -State $State }.GetNewClosure() "Open the $count connection$plural, each in a tab of its own (Enter)." $any)
    [void](Add-PSTermMenuItem $menu 'Change settings...' { Invoke-PSTermEditSelection -State $State }.GetNewClosure() 'Change one setting, or several, on all of them at once. Only the settings you check are touched (F2).' $any)
    [void](Add-PSTermMenuItem $menu 'Duplicate' { Invoke-PSTermDuplicateSelection -State $State }.GetNewClosure() 'Make a copy of each (without passwords).' $any)
    $allPinned = $any -and (@($ids | Where-Object { Test-PSTermPinned -Store $State.Store -Id $_ }).Count -eq $count)
    [void](Add-PSTermMenuItem $menu $(if ($allPinned) { 'Unpin' } else { 'Pin to top' }) { Switch-PSTermPinnedSelection -State $State }.GetNewClosure() 'Keep them in the Pinned list at the top, or take them out of it.' $any)

    $move = $menu.Items.Add('Move to folder')
    $move.ToolTipText = 'Put all of them in another folder. You can also drag them there.'
    $move.Enabled = ($any -and $picked.Folders.Count -eq 0)
    if ($picked.Folders.Count -gt 0) { $move.ToolTipText = 'A folder is selected as well: drag the rows to move them.' }
    $move.DropDown.Renderer = $menu.Renderer
    $move.DropDown.BackColor = $State.Theme.Surface
    $move.DropDown.ForeColor = $State.Theme.Text
    $top = $move.DropDownItems.Add('(top level)')
    $top.Add_Click({ Move-PSTermSelectionToFolder -State $State -Path '' }.GetNewClosure())
    foreach ($path in @(Get-PSTermAllFolderPaths -Store $State.Store)) {
        $target = $path
        $entry = $move.DropDownItems.Add($target)
        $entry.Add_Click({ Move-PSTermSelectionToFolder -State $State -Path $target }.GetNewClosure())
    }

    $dns = @($ids | ForEach-Object { Get-PSTermProfileById -Store $State.Store -Id $_ } | Where-Object { $_ -and $_.type -in @('SSH', 'Telnet') })
    [void](Add-PSTermMenuItem $menu 'Check names in DNS...' { Invoke-PSTermDnsCheck -State $State -Profiles $dns }.GetNewClosure() 'Look these connections up in DNS: offers the names DNS gives their addresses, new addresses for names that moved, and lists names DNS does not know.' ($dns.Count -gt 0))
    [void]$menu.Items.Add('-')
    [void](Add-PSTermMenuItem $menu 'Export...' { Invoke-PSTermExportSessions -State $State -Scope Selection -Ids $ids }.GetNewClosure() 'Save these connections to a file you can share. Passwords are not included.' $any)
    [void](Add-PSTermMenuItem $menu 'Select only this one' { $State.Tree.NarrowSelection() }.GetNewClosure() 'Back to the row with the focus (Esc).')
    $delete = Add-PSTermMenuItem $menu 'Delete' { Invoke-PSTermDeleteSelection -State $State }.GetNewClosure() 'Delete everything selected, after one question.'
    $delete.ShortcutKeyDisplayString = 'Del'
    $menu.Show($Location)
}

# =============================================================================
# Detected serial ports
# =============================================================================

# =============================================================================
# Undo, redo and the kept copies of the connection list
# =============================================================================

function Invoke-PSTermUndo {
    <# Undo the last change to the connection list, or with -Redo do it again, and say what that left. #>
    param([Parameter(Mandatory)]$State, [switch]$Redo)

    $before = @($State.Store.profiles).Count
    try { $done = Undo-PSTermStore -Root $State.Root -Store $State.Store -Redo:$Redo }
    catch {
        Set-PSTermStatusMessage -State $State -Message "Not $(if ($Redo) { 'redone' } else { 'undone' }): $($_.Exception.Message)" -Level Warning
        return
    }
    if (-not $done) {
        Set-PSTermStatusMessage -State $State -Message "Nothing to $(if ($Redo) { 'redo' } else { 'undo' }) in the connection list."
        return
    }
    Update-PSTermTree -State $State
    $after = @($State.Store.profiles).Count
    $count = $(if ($after -ne $before) { " Connections: $before before, $after now." } else { '' })
    $word = $(if ($Redo) { 'Redone' } else { 'Undone' })
    $back = $(if ($Redo) { 'Ctrl+Z in the list undoes it again.' } else { 'Ctrl+Y in the list redoes it.' })
    Set-PSTermStatusMessage -State $State -Message "${word}: the last change to the connection list.$count $back"
}

function Get-PSTermFieldText {
    <# A value of a connection as one line of text. #>
    param($Value, [int]$Length = 60)
    if ($null -eq $Value -or ($Value -is [string] -and $Value -eq '')) { return '(empty)' }
    $text = $(if ($Value -is [string]) { $Value } elseif ($Value -is [bool]) { if ($Value) { 'on' } else { 'off' } } else { ConvertTo-Json -InputObject $Value -Depth 6 -Compress })
    $text = $text -replace '\s+', ' '
    if ($text.Length -gt $Length) { $text = $text.Substring(0, $Length - 3) + '...' }
    $text
}

function Get-PSTermChangeText {
    <# One difference between the list and a backup: what it is, and what has been chosen for it. #>
    param([Parameter(Mandatory)]$Change)

    $what = switch ($Change.Status) {
        'missing' { if ($Change.Kind -eq 'Pin') { 'was pinned' } else { 'only in the backup (deleted since)' } }
        'added' { if ($Change.Kind -eq 'Pin') { 'pinned since' } else { 'only in the list now (added since)' } }
        default { $paths = @($Change.Fields | ForEach-Object { $_.Path }); "differs in $(($paths | Select-Object -First 3) -join ', ')$(if ($paths.Count -gt 3) { ", +$($paths.Count - 3)" })" }
    }
    $action = switch ($Change.Action) {
        'keep' { '' }
        'merge' { "take $(@($Change.Take).Count) of $(@($Change.Fields).Count) fields" }
        'copy' { 'add as a copy' }
        default { switch ($Change.Status) { 'missing' { 'restore' } 'added' { 'delete' } default { 'revert' } } }
    }
    [pscustomobject]@{ Text = "$($Change.Name)  -  $what"; Action = $action }
}

function Show-PSTermRestoreBackup {
    <#
    .SYNOPSIS
        The kept copies of the connection list: what differs from the one chosen, and for each item whether
        to take it over. Or the whole copy at once.
    #>
    param([Parameter(Mandatory)]$State)

    $shell = New-PSTermDialogShell -State $State -Title 'Connection list backups' -Width 860 -Height 560 -OkText 'Apply' -CancelText 'Close'
    $scale = $shell.Scale
    $theme = $State.Theme
    $rowHeight = [int]($shell.Form.Font.Height * 1.6)

    $backups = @(Get-PSTermProfileBackups -Root $State.Root | Select-Object -First 100)

    $copies = New-Object PSTerm.Render.ThemedListBox
    $copies.Dock = 'Left'
    $copies.Width = [int](230 * $scale)
    $copies.ItemHeight = $rowHeight
    $copies.AccessibleName = 'Connection list copies, newest first'
    foreach ($copy in $backups) {
        # Counted from the text, which takes no time even for thousands of connections.
        try { $count = @((Read-PSTermFileText -Path $copy.Path | ConvertFrom-Json).profiles).Count }
        catch { $count = -1 }
        $line = New-Object PSTerm.Render.ThemedListRow
        $line.Text = '{0:yyyy-MM-dd  HH:mm:ss}' -f $copy.Time
        $line.Note = $(if ($count -lt 0) { 'unreadable' } else { [string]$count })
        [void]$copies.Items.Add($line)
    }

    $note = New-Object System.Windows.Forms.Label
    $note.Dock = 'Top'
    $note.Height = [int]($shell.Form.Font.Height * 2.6)

    $items = New-Object PSTerm.Render.ThemedListBox
    $items.Dock = 'Fill'
    $items.ItemHeight = $rowHeight
    $items.SelectionMode = 'MultiExtended'
    $items.AccessibleName = 'Differences from chosen backup'

    $detail = New-Object System.Windows.Forms.TextBox
    $detail.Multiline = $true
    $detail.ReadOnly = $true
    $detail.ScrollBars = 'Vertical'
    $detail.Dock = 'Bottom'
    $detail.Height = [int](110 * $scale)
    $detail.AccessibleName = 'Selected difference, field by field'

    $choose = New-Object System.Windows.Forms.FlowLayoutPanel
    $choose.Dock = 'Bottom'
    $choose.Height = $shell.RowHeight + [int](10 * $scale)
    $choose.WrapContents = $false
    $buttons = @{}
    foreach ($entry in @(
            @('backup', 'Use backup', 'Make the selected items as they are in the backup: restore a deleted one, delete an added one, revert a changed one.'),
            @('merge', 'Merge fields...', 'Choose which fields of the selected item to take from the backup.'),
            @('copy', 'Add as copy', 'Keep the present connection and add the backup''s version beside it.'),
            @('keep', 'Keep current', 'Leave the selected items as they are now.'))) {
        $b = New-Object System.Windows.Forms.Button
        $b.Text = $entry[1]
        $b.Height = $shell.RowHeight
        $b.Width = [System.Windows.Forms.TextRenderer]::MeasureText($entry[1], $shell.Form.Font).Width + [int](28 * $scale)
        $b.Margin = New-Object System.Windows.Forms.Padding(0, [int](6 * $scale), [int](6 * $scale), 0)
        $shell.Tips.SetTip($b, $entry[2])
        $buttons[$entry[0]] = $b
        $choose.Controls.Add($b)
    }

    $all = New-Object System.Windows.Forms.Button
    $all.Text = 'Replace whole list...'
    $all.Height = $shell.RowHeight
    $all.Width = [System.Windows.Forms.TextRenderer]::MeasureText($all.Text, $shell.Form.Font).Width + [int](28 * $scale)
    $shell.Tips.SetTip($all, 'Put the chosen copy in place of the whole list. Undo brings the present one back.')
    $shell.Flow.Controls.Add($all)

    # One object the handlers share.
    $view = @{ Backup = $null; Rows = @() }
    $picked = { @($items.SelectedIndices | ForEach-Object { $view.Rows[$_] } | Where-Object { $_ }) }.GetNewClosure()

    $sync = {
        $selected = @(& $picked)
        $one = $(if ($selected.Count -eq 1) { $selected[0] })
        $buttons.backup.Enabled = $selected.Count -gt 0
        $buttons.keep.Enabled = $selected.Count -gt 0
        $buttons.merge.Enabled = [bool]($one -and $one.Status -eq 'changed')
        $buttons.copy.Enabled = [bool](@($selected | Where-Object { $_.Kind -eq 'Connection' -and $_.Backup }).Count)
        $shell.Ok.Enabled = [bool](@($view.Rows | Where-Object { $_ -and $_.Action -ne 'keep' }).Count)
        $detail.Text = $(if (-not $one) { if ($selected.Count) { "$($selected.Count) items selected." } else { '' } }
            elseif ($one.Status -eq 'changed') { @($one.Fields | ForEach-Object { "$($_.Path):  now $(Get-PSTermFieldText $_.Current)   |   backup $(Get-PSTermFieldText $_.Backup)" }) -join "`r`n" }
            elseif ($one.Kind -eq 'Connection') { $r = $(if ($one.Backup) { $one.Backup } else { $one.Current }); "$($r.type)  $($r.ssh.host)  folder: $(Get-PSTermFieldText $r.folder)" }
            else { "$($one.Kind): $($one.Name)" })
    }.GetNewClosure()

    # The row of each difference says what it is and what is chosen for it.
    $paint = {
        for ($i = 0; $i -lt $view.Rows.Count; $i++) {
            if (-not $view.Rows[$i]) { continue }
            $shown = Get-PSTermChangeText -Change $view.Rows[$i]
            $items.Items[$i].Text = $shown.Text
            $items.Items[$i].Note = $shown.Action
        }
        $items.Invalidate()
        & $sync
    }.GetNewClosure()

    $load = {
        $view.Backup = $null
        $view.Rows = @()
        $items.Items.Clear()
        if ($copies.SelectedIndex -lt 0) {
            $note.Text = 'There are no copies yet. One is kept every time the connection list is saved.'
            & $sync
            return
        }
        try {
            $view.Backup = Read-PSTermBackup -Path $backups[$copies.SelectedIndex].Path
            $changes = @(Compare-PSTermStore -Current $State.Store -Backup $view.Backup)
        }
        catch { $note.Text = "That copy cannot be read: $($_.Exception.Message)"; $changes = @() }
        $rows = New-Object System.Collections.Generic.List[object]
        foreach ($group in @($changes | Group-Object Kind)) {
            $head = New-Object PSTerm.Render.ThemedListRow
            $head.Text = "$($group.Name)s"
            $head.IsHeader = $true
            [void]$items.Items.Add($head)
            $rows.Add($null)
            foreach ($change in @($group.Group | Sort-Object Name)) {
                $line = New-Object PSTerm.Render.ThemedListRow
                $line.Indented = $true
                [void]$items.Items.Add($line)
                $rows.Add($change)
            }
        }
        $view.Rows = $rows.ToArray()
        if ($view.Backup) {
            $note.Text = $(if ($changes.Count) { "$(Format-PSTermCount $changes.Count 'difference' 'differences') between this copy and the list. Select items and choose what to do with them; nothing changes until Apply, and Undo takes it back." }
                else { 'This copy is the same as the present list.' })
        }
        & $paint
    }.GetNewClosure()

    $set = {
        param([string]$Action)
        foreach ($change in @(& $picked)) {
            if ($Action -eq 'copy' -and -not ($change.Kind -eq 'Connection' -and $change.Backup)) { continue }
            $change.Action = $Action
        }
        & $paint
    }.GetNewClosure()
    $buttons.backup.Add_Click({ & $set 'backup' }.GetNewClosure())
    $buttons.keep.Add_Click({ & $set 'keep' }.GetNewClosure())
    $buttons.copy.Add_Click({ & $set 'copy' }.GetNewClosure())
    $buttons.merge.Add_Click({
        $one = @(& $picked)
        if ($one.Count -ne 1) { return }
        $take = Show-PSTermMergeDialog -State $State -Change $one[0]
        if ($null -eq $take) { return }
        $one[0].Take = @($take)
        $one[0].Action = $(if (@($take).Count) { 'merge' } else { 'keep' })
        & $paint
    }.GetNewClosure())
    $all.Add_Click({
        if ($copies.SelectedIndex -lt 0 -or -not $view.Backup) { return }
        $time = $backups[$copies.SelectedIndex].Time
        $answer = Show-PSTermMessage -Theme $theme -Owner $shell.Form -Title 'Replace whole list' -Buttons YesNo -YesText 'Replace' -NoText 'Cancel' -Level Warning `
            -Message ("Replace the whole connection list with the copy of {0:yyyy-MM-dd HH:mm:ss}?`r`n`r`nUndo brings the present list back." -f $time)
        if ($answer -ne 'Yes') { return }
        try {
            Set-PSTermStoreBackup -State $State -Text (Read-PSTermFileText -Path $backups[$copies.SelectedIndex].Path)
            Set-PSTermStatusMessage -State $State -Message ("Restored the connection list of {0:yyyy-MM-dd HH:mm:ss}. Ctrl+Z in the list brings the previous one back." -f $time)
            $shell.Form.DialogResult = 'Abort'
        }
        catch { [void](Show-PSTermMessage -Theme $theme -Owner $shell.Form -Title 'Restore' -Level Warning -Message "That copy could not be restored: $($_.Exception.Message)") }
    }.GetNewClosure())

    $items.Add_SelectedIndexChanged($sync)
    $items.Add_KeyDown({
        param($sender, $e)
        if ($e.Control -and $e.KeyCode -eq 'A') {
            $e.SuppressKeyPress = $true
            for ($i = 0; $i -lt $view.Rows.Count; $i++) { if ($view.Rows[$i]) { $sender.SetSelected($i, $true) } }
        }
    }.GetNewClosure())
    $copies.Add_SelectedIndexChanged($load)

    $right = New-Object PSTerm.Render.ThemedPanel
    $right.Dock = 'Fill'
    $right.Padding = New-Object System.Windows.Forms.Padding([int](12 * $scale), 0, 0, 0)
    $right.Controls.Add($items)
    $right.Controls.Add($note)
    $right.Controls.Add($choose)
    $right.Controls.Add($detail)
    $shell.Body.Controls.Add($right)
    $shell.Body.Controls.Add($copies)
    Set-PSTermFormTheme -Control $shell.Form -Theme $theme
    if ($copies.Items.Count) { $copies.SelectedIndex = 0 }
    # The newest copy is usually the present list itself: start at the one before it.
    if ($copies.Items.Count -gt 1 -and $view.Backup -and -not $view.Rows.Count) { $copies.SelectedIndex = 1 }
    if (-not $view.Backup) { & $load }

    try {
        if ($shell.Form.ShowDialog($State.Form) -ne 'OK' -or -not $view.Backup) { return }
        try {
            $result = Restore-PSTermStoreItems -Root $State.Root -Store $State.Store -Backup $view.Backup -Change @($view.Rows | Where-Object { $_ })
            Update-PSTermTree -State $State
            $said = "Took over $(Format-PSTermCount $result.Done 'item' 'items') from the backup. Ctrl+Z in the list takes it back."
            Set-PSTermStatusMessage -State $State -Message $said
            if ($result.NoPassword.Count) {
                [void](Show-PSTermMessage -Theme $theme -Owner $State.Form -Title 'Restore' -Level Warning `
                    -Message "Passwords are not part of backups. Enter them again for: $($result.NoPassword -join ', ').")
            }
        }
        catch { [void](Show-PSTermMessage -Theme $theme -Owner $State.Form -Title 'Restore' -Level Warning -Message "The list was not changed: $($_.Exception.Message)") }
    }
    finally { $shell.Form.Dispose(); $shell.Tips.Dispose() }
}

function Show-PSTermMergeDialog {
    <# Which fields of one changed item to take from the backup. Returns their paths, or $null when closed. #>
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)]$Change)

    $shell = New-PSTermDialogShell -State $State -Title "Merge: $($Change.Name)" -Width 640 -Height 420 -OkText 'OK'
    $panel = New-Object System.Windows.Forms.FlowLayoutPanel
    $panel.Dock = 'Fill'
    $panel.FlowDirection = 'TopDown'
    $panel.WrapContents = $false
    $panel.AutoScroll = $true

    $intro = New-Object System.Windows.Forms.Label
    $intro.Dock = 'Top'
    $intro.Height = [int]($shell.Form.Font.Height * 2.4)
    $intro.Text = 'Checked fields are taken from the backup; the others stay as they are now.'

    $boxes = @(foreach ($field in @($Change.Fields)) {
        $box = New-Object System.Windows.Forms.CheckBox
        $box.AutoSize = $true
        $box.Text = "$($field.Path):  now $(Get-PSTermFieldText $field.Current 40)   ->   backup $(Get-PSTermFieldText $field.Backup 40)"
        $box.UseMnemonic = $false
        $box.Tag = [string]$field.Path
        $box.Checked = (@($Change.Take) -contains $field.Path)
        $panel.Controls.Add($box)
        $box
    })
    $shell.Body.Controls.Add($panel)
    $shell.Body.Controls.Add($intro)
    Set-PSTermFormTheme -Control $shell.Form -Theme $State.Theme
    try {
        if ($shell.Form.ShowDialog($State.Form) -ne 'OK') { return $null }
        , @($boxes | Where-Object { $_.Checked } | ForEach-Object { [string]$_.Tag })
    }
    finally { $shell.Form.Dispose(); $shell.Tips.Dispose() }
}

function Set-PSTermStoreBackup {
    <# Put a kept copy in place of the list, in a way that can itself be undone. #>
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)][string]$Text)
    $current = $State.Store | ConvertTo-Json -Depth 8
    Set-PSTermStoreText -Root $State.Root -Store $State.Store -Text $Text
    Add-PSTermHistory -Path (Get-PSTermProfilePath -Root $State.Root) -Before $current
    Update-PSTermTree -State $State
}
