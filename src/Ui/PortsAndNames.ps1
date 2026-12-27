<#
.SYNOPSIS
    Serial ports that come and go, and connections that name themselves (reverse DNS, the device prompt).

.DESCRIPTION
    Split out of MainWindow.ps1 without a change to any function; they share the window's state object
    and are loaded together with it (PSTerm.ps1).
#>

Set-StrictMode -Version Latest

function Update-PSTermDetectedPorts {
    param([Parameter(Mandatory)]$State)

    $watcher = $State.Ports
    if (-not $watcher -or $watcher.Version -eq $State.PortsVersion) { return }
    $State.PortsVersion = $watcher.Version

    $ports = @($watcher.Ports)
    $State.DetectedPorts = $ports

    # Announce an adapter that appeared since the last look - but not the ones that
    # were already plugged in when PSTerm started.
    $names = @($ports | ForEach-Object { $_.PortName })
    if ($State.PortsReady) {
        foreach ($port in $ports) {
            if (-not $State.KnownPorts.ContainsKey($port.PortName)) {
                $what = if ($port.Description) { " ($($port.Description))" } else { '' }
                Set-PSTermStatusMessage -State $State -Message "Serial port $($port.PortName)$what is available. Double-click it under Detected serial ports to open it."
            }
        }
    }
    $State.KnownPorts = @{}
    foreach ($n in $names) { $State.KnownPorts[$n] = $true }
    $State.PortsReady = $true

    Update-PSTermTree -State $State
    Update-PSTermStartPage -State $State
    Resume-PSTermWaitingTabs -State $State
}

function Resume-PSTermWaitingTabs {
    <# "First available port" tabs that found none try again when the ports change. #>
    param([Parameter(Mandatory)]$State)

    foreach ($tab in @($State.Tabs)) {
        if (-not $tab.PSObject.Properties['WaitingForPort'] -or -not $tab.WaitingForPort -or $tab.Closed) { continue }
        Start-PSTermConnection -State $State -Tab $tab
        Update-PSTermPortMarks -State $State
    }
}

function Get-PSTermSerialAdapterProblems {
    <# USB serial adapters Windows cannot use properly, asked only where a port was wanted and is missing. #>
    try { [PSTerm.Interop.SerialAdapters]::Find() } catch { }
}

function Open-PSTermDetectedPort {
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)][string]$PortName, [int]$Baud = 0)

    $settings = Import-PSTermSettings -Root $State.Root
    if ($Baud -le 0) { $Baud = [int]$settings.detectedPortBaud }

    $profile = New-PSTermProfile -Name $PortName -Type 'Serial'
    $profile.serial.portName = $PortName
    $profile.serial.baudRate = $Baud
    $profile.terminal.backspace = $settings.defaultBackspace
    $profile.terminal.encoding = $settings.defaultEncoding
    $profile.terminal.theme = $settings.theme
    $profile.terminal.fontFamily = $settings.fontFamily
    $profile.terminal.fontSize = $settings.fontSize
    [void](New-PSTermSessionTab -State $State -Profile $profile -Temporary)
}

function Save-PSTermDetectedPort {
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)][string]$PortName)

    $settings = Import-PSTermSettings -Root $State.Root
    $profile = New-PSTermProfile -Name $PortName -Type 'Serial'
    $profile.serial.portName = $PortName
    $profile.serial.baudRate = [int]$settings.detectedPortBaud
    [void](Invoke-PSTermEditProfile -State $State -Profile $profile)
}

# =============================================================================
# Names that fill in by themselves
# =============================================================================

function Register-PSTermAutoName {
    <#
    .SYNOPSIS
        Start looking up a name for a connection that is only called by its address.
    #>
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)]$Profile)

    $hostText = switch ($Profile.type) { 'SSH' { [string]$Profile.ssh.host } 'Telnet' { [string]$Profile.telnet.host } default { '' } }
    if (-not [PSTerm.Automation.NameLookup]::LooksLikeAddress($hostText)) { return }
    if (@($State.Lookups | Where-Object { $_.Profile.id -eq $Profile.id }).Count -gt 0) { return }

    $State.Lookups.Add([pscustomobject]@{
        Profile = $Profile
        Lookup  = [PSTerm.Automation.NameLookup]::Start($hostText)
        Started = [DateTime]::UtcNow
    })
}

function Update-PSTermLookups {
    param([Parameter(Mandatory)]$State)

    foreach ($entry in @($State.Lookups)) {
        $expired = ([DateTime]::UtcNow - $entry.Started).TotalSeconds -gt 12
        if (-not $entry.Lookup.Done -and -not $expired) { continue }
        [void]$State.Lookups.Remove($entry)
        if ($entry.Lookup.Name -and $entry.Profile.autoName) {
            Set-PSTermProfileName -State $State -Profile $entry.Profile -Name $entry.Lookup.Name
        }
    }
}

function Set-PSTermProfileName {
    <#
    .SYNOPSIS
        Give a connection the name the network or the device reported.
    #>
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)]$Profile, [Parameter(Mandatory)][string]$Name)

    $Profile.name = $Name
    $Profile.autoName = $false

    $stored = Get-PSTermProfileById -Store $State.Store -Id ([string]$Profile.id)
    if ($stored) {
        $stored.name = $Name
        $stored.autoName = $false
        Save-PSTermProfiles -Root $State.Root -Store $State.Store
        Update-PSTermTree -State $State
    }

    foreach ($tab in @($State.Tabs)) {
        if ($tab.Profile.id -eq $Profile.id -and -not $tab.CustomTitle) { $tab.Item.Title = $Name }
    }
    $State.TabStrip.Invalidate()
    Update-PSTermStatus -State $State
    Set-PSTermStatusMessage -State $State -Message "Named the connection '$Name'."
}

function Invoke-PSTermDnsCheck {
    <#
    .SYNOPSIS
        Look up the SSH and Telnet connections of a folder (and its subfolders), or the ones given, in DNS, and
        offer what is out of step: a name that differs from the address's name in DNS, an address its name no
        longer points to, and names DNS does not know.
    #>
    param([Parameter(Mandatory)]$State, [string]$Folder = '', $Profiles)

    $title = 'Check names in DNS'
    $theme = $State.Theme
    $settings = Import-PSTermSettings -Root $State.Root
    if ($null -eq $Profiles) {
        $Profiles = @(@($State.Store.profiles) | Where-Object { $_.folder -eq $Folder -or (Test-PSTermPathBelow -Path ([string]$_.folder) -Parent $Folder) })
    }
    $entries = New-Object System.Collections.Generic.List[object]
    foreach ($p in @($Profiles | Where-Object { $_.type -in @('SSH', 'Telnet') })) {
        $hostText = $(if ($p.type -eq 'SSH') { [string]$p.ssh.host } else { [string]$p.telnet.host }).Trim()
        if (-not $hostText) { continue }
        $domain = (Get-PSTermDnsDomain -Store $State.Store -Profile $p -Settings $settings).Domain
        $isAddress = [PSTerm.Automation.NameLookup]::LooksLikeAddress($hostText)
        # For an address the connection's own name is asked for, when it can be a host name.
        $query = $(if ($isAddress) { $(if ([string]$p.name -match '^[A-Za-z0-9][A-Za-z0-9.-]*$') { Get-PSTermDnsQueryName -Name ([string]$p.name) -Domain $domain } else { '' }) } else { Get-PSTermDnsQueryName -Name $hostText -Domain $domain })
        $entries.Add([pscustomobject]@{
                Profile = $p; Host = $hostText; Query = $query
                ReverseLookup = $(if ($isAddress) { [PSTerm.Automation.NameLookup]::Start($hostText) } else { $null })
                ForwardLookup = $(if ($query) { [PSTerm.Automation.NameLookup]::StartForward($query) } else { $null })
                Reverse = ''; Forward = ''
            })
    }
    if ($entries.Count -eq 0) {
        Set-PSTermStatusMessage -State $State -Message 'There are no SSH or Telnet connections here to check.' -Level Warning
        return
    }

    # Wait for the answers (each lookup ends by itself; 15 seconds at most) in a small window with a bar.
    $shell = New-PSTermDialogShell -State $State -Title $title -Width 520 -Height 150 -OkText 'Close' -CancelText 'Cancel'
    $form = $shell.Form; $scale = $shell.Scale
    $shell.Ok.Visible = $false
    $line = New-Object System.Windows.Forms.Label
    $line.Dock = 'Top'; $line.Height = [int]($form.Font.Height * 1.8)
    $track = New-Object System.Windows.Forms.Panel
    $track.Dock = 'Top'; $track.Height = [int](12 * $scale); $track.BackColor = $theme.Field; $track.Tag = 'progress-track'
    $fill = New-Object System.Windows.Forms.Panel
    $fill.Dock = 'Left'; $fill.Width = 0; $fill.BackColor = $theme.Accent; $fill.Tag = 'progress-fill'
    $track.Controls.Add($fill)
    $shell.Body.Controls.Add($track)
    $shell.Body.Controls.Add($line)
    $started = [DateTime]::UtcNow
    $timer = New-Object System.Windows.Forms.Timer
    $timer.Interval = 100
    $timer.Add_Tick({
        $done = 0
        foreach ($e in $entries) { if ((-not $e.ReverseLookup -or $e.ReverseLookup.Done) -and (-not $e.ForwardLookup -or $e.ForwardLookup.Done)) { $done++ } }
        $line.Text = "Asking DNS about $(Format-PSTermCount $entries.Count 'connection'): $done answered"
        $fill.Width = [int]($track.ClientSize.Width * $done / [double]$entries.Count)
        if ($done -ge $entries.Count -or ([DateTime]::UtcNow - $started).TotalSeconds -gt 15) { $timer.Stop(); $form.DialogResult = 'OK' }
    }.GetNewClosure())
    $timer.Start()
    try { $answer = Show-PSTermDialogShell -Shell $shell -State $State }
    finally { $timer.Stop(); $timer.Dispose() }
    if ($answer -ne [System.Windows.Forms.DialogResult]::OK) { return }

    foreach ($e in $entries) {
        if ($e.ReverseLookup -and $e.ReverseLookup.Done) { $e.Reverse = [string]$e.ReverseLookup.Name }
        if ($e.ForwardLookup -and $e.ForwardLookup.Done) { $e.Forward = [string]$e.ForwardLookup.Address }
    }
    $found = @(Get-PSTermDnsProposals -Entries $entries.ToArray())
    $changes = @($found | Where-Object { $_.Kind -ne 'NotFound' })
    if ($found.Count -eq 0) {
        [void](Show-PSTermMessage -Theme $theme -Owner $State.Form -Title $title -Message $(if ($entries.Count -eq 1) { 'The connection matches DNS.' } else { "All $($entries.Count) connections match DNS." }))
        return
    }

    # The list: what can be changed (ticked), and what DNS did not know (for information).
    $shell = New-PSTermDialogShell -State $State -Title $title -Width 680 -Height 460 -OkText $(if ($changes.Count) { 'Apply' } else { 'OK' }) -NoCancel:(-not $changes.Count)
    $list = New-Object PSTerm.Render.ThemedListBox
    $list.Dock = 'Fill'
    $list.SelectionMode = 'MultiSimple'
    $list.ItemHeight = [int]($form.Font.Height * 1.6)
    $list.ApplyTheme((New-PSTermControlTheme -Theme $theme))
    $rows = @{}
    $groups = [ordered]@{
        Rename = 'Rename to the name DNS gives the address'
        Address = 'Change the address: the name points somewhere else now'
        NotFound = 'Not found in DNS (nothing is changed)'
    }
    foreach ($kind in $groups.Keys) {
        $these = @($found | Where-Object { $_.Kind -eq $kind })
        if (-not $these.Count) { continue }
        $heading = New-Object PSTerm.Render.ThemedListRow
        $heading.Text = "$($groups[$kind]) ($($these.Count))"; $heading.IsHeader = $true
        [void]$list.Items.Add($heading)
        foreach ($proposal in $these) {
            $row = New-Object PSTerm.Render.ThemedListRow
            $row.Text = $proposal.Text; $row.Indented = $true
            $index = $list.Items.Add($row)
            if ($kind -ne 'NotFound') { $rows[$index] = $proposal }
        }
    }
    $hint = New-Object System.Windows.Forms.Label
    $hint.Dock = 'Bottom'; $hint.Height = [int]($form.Font.Height * 2.2)
    $hint.ForeColor = $theme.TextMuted; $hint.Tag = 'muted'
    $hint.Text = $(if ($changes.Count) { 'The selected changes are made when you press Apply. Click a line to leave it out.' } else { 'Nothing to change.' })
    $shell.Body.Controls.Add($list)
    $shell.Body.Controls.Add($hint)
    $shell.Form.Add_Shown({ foreach ($index in @($rows.Keys)) { $list.SetSelected([int]$index, $true) } }.GetNewClosure())
    # A line DNS did not know cannot be chosen.
    $list.Add_SelectedIndexChanged({ for ($i = 0; $i -lt $list.Items.Count; $i++) { if ($list.GetSelected($i) -and -not $rows.ContainsKey($i)) { $list.SetSelected($i, $false) } } }.GetNewClosure())
    $picked = @{ Indexes = @() }
    $shell.Form.Add_FormClosing({ $picked.Indexes = @(for ($i = 0; $i -lt $list.Items.Count; $i++) { if ($list.GetSelected($i) -and $rows.ContainsKey($i)) { $i } }) }.GetNewClosure())
    if ((Show-PSTermDialogShell -Shell $shell -State $State) -ne [System.Windows.Forms.DialogResult]::OK -or -not $changes.Count) { return }

    $renamed = 0; $moved = 0
    foreach ($index in $picked.Indexes) {
        $proposal = $rows[$index]
        $stored = Get-PSTermProfileById -Store $State.Store -Id ([string]$proposal.Profile.id)
        if (-not $stored) { continue }
        if ($proposal.Kind -eq 'Rename') {
            $stored.name = Get-PSTermUniqueProfileName -Store $State.Store -Name $proposal.To -ExceptId ([string]$stored.id)
            $stored.autoName = $false
            $renamed++
        }
        elseif ($proposal.Kind -eq 'Address') {
            if ($stored.type -eq 'SSH') { $stored.ssh.host = $proposal.To } else { $stored.telnet.host = $proposal.To }
            $moved++
        }
    }
    if ($renamed + $moved -gt 0) {
        Save-PSTermProfiles -Root $State.Root -Store $State.Store
        Update-PSTermTree -State $State
    }
    Set-PSTermStatusMessage -State $State -Message "DNS check: $renamed renamed, $(Format-PSTermCount $moved 'new address' 'new addresses'), $(@($found | Where-Object { $_.Kind -eq 'NotFound' }).Count) not found."
}

function Start-PSTermPromptNameWatch {
    <#
    .SYNOPSIS
        Name a connection after the device, read from its prompt.
    .DESCRIPTION
        Used when DNS had no answer. A switch's prompt is its host name followed by
        > or #, so once the prompt is steady on screen that is the name.
    #>
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)]$Tab)

    $watch = [pscustomobject]@{ Ticks = 0; Last = ''; Stable = 0 }
    $timer = New-Object System.Windows.Forms.Timer
    $timer.Interval = 800
    $timer.Add_Tick({
        $watch.Ticks++
        if ($Tab.Closed -or -not $Tab.Profile.autoName -or $watch.Ticks -gt 75) {
            $timer.Stop(); $timer.Dispose(); return
        }

        $terminal = $Tab.Control
        $line = ''
        [System.Threading.Monitor]::Enter($terminal.SyncRoot)
        try {
            $screen = $terminal.Terminal.Screen
            $line = $screen.GetLineText($screen.HistoryCount + $terminal.Terminal.CursorY)
        }
        finally { [System.Threading.Monitor]::Exit($terminal.SyncRoot) }

        if ($line -match '^(?<name>[A-Za-z0-9][A-Za-z0-9._-]{1,62})(\((?:config[^)]*)\))?[>#]\s*$') {
            if ($watch.Last -eq $Matches['name']) { $watch.Stable++ } else { $watch.Last = $Matches['name']; $watch.Stable = 1 }
            if ($watch.Stable -ge 2) {
                $timer.Stop(); $timer.Dispose()
                Set-PSTermProfileName -State $State -Profile $Tab.Profile -Name $Matches['name']
            }
        }
        else { $watch.Stable = 0 }
    }.GetNewClosure())
    $timer.Start()
}

# =============================================================================
# Connecting
# =============================================================================

# =============================================================================
# Scanning the network for SSH
# =============================================================================

function Get-PSTermScanSuggestion {
    <# The /24 of this PC's own network (the adapter with a gateway first), or ''. #>
    try {
        $found = foreach ($adapter in [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
            if ($adapter.OperationalStatus -ne 'Up' -or $adapter.NetworkInterfaceType -eq 'Loopback') { continue }
            $properties = $adapter.GetIPProperties()
            foreach ($address in $properties.UnicastAddresses) {
                if ($address.Address.AddressFamily -ne 'InterNetwork') { continue }
                $bytes = $address.Address.GetAddressBytes()
                if ($bytes[0] -eq 169 -and $bytes[1] -eq 254) { continue }
                [pscustomobject]@{ Text = "$($bytes[0]).$($bytes[1]).$($bytes[2]).0/24"; Gateway = [bool]$properties.GatewayAddresses.Count }
            }
        }
        $pick = @($found | Where-Object { $_.Gateway }) + @($found) | Select-Object -First 1
        if ($pick) { return $pick.Text }
    }
    catch { }
    ''
}

function Update-PSTermScanView {
    <# Take what the scanner has found into the table, and say how far it is. #>
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)]$Scan)

    $scanner = $Scan.Scanner
    if (-not $scanner) { return }
    $running = $scanner.Running
    foreach ($found in $scanner.TakeFound()) {
        $known = Get-PSTermScanKnown -Store $State.Store -Found $found
        $software = $(if ($found.Banner) { $found.Software } else { 'no SSH greeting' })
        # Ticked from the start: SSH servers that are not in the list yet.
        $tick = $(if ($found.Banner -and -not $known) { $Scan.On } else { $Scan.Off })
        $at = $Scan.Grid.Rows.Add(@($tick, $found.Address, [string]$found.Port, $found.Name, $software, $known))
        $Scan.Grid.Rows[$at].Tag = $found
    }
    $count = $Scan.Grid.Rows.Count
    $Scan.Status.Text = "Looked at $($scanner.Done) of $($scanner.Total): $count found."
    if ($running) { return }

    $Scan.Timer.Stop()
    if ($count) { $Scan.Grid.Sort($Scan.Grid.Columns[1], [System.ComponentModel.ListSortDirection]::Ascending) }
    $Scan.Status.Text = $(if ($scanner.Done -lt $scanner.Total) { "Stopped after $($scanner.Done) of $($scanner.Total): $count found." }
        else { "Done: $count found. Addresses and ports tried: $($scanner.Total)." })
    $Scan.Button.Text = 'Scan'
}

function Start-PSTermScan {
    <# The Scan button: start, or stop when one is running. #>
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)]$Scan)

    if ($Scan.Scanner -and $Scan.Scanner.Running) {
        $Scan.Scanner.Cancel()
        $Scan.Status.Text = 'Stopping...'
        return
    }
    try {
        $targets = [PSTerm.Automation.SshScanner]::ParseTargets($Scan.Addresses.Text)
        $ports = [PSTerm.Automation.SshScanner]::ParsePorts($Scan.Ports.Text)
    }
    catch {
        # The message of the .NET exception, without PowerShell's wrapping.
        $Scan.Status.Text = $_.Exception.GetBaseException().Message
        return
    }
    $Scan.Grid.Rows.Clear()
    $Scan.Scanner = New-Object PSTerm.Automation.SshScanner($targets, $ports, 1500, 64)
    $Scan.Scanner.Start()
    $Scan.Button.Text = 'Stop'
    $Scan.Status.Text = "Looking at $(Format-PSTermCount $targets.Count 'address' 'addresses')..."
    $Scan.Timer.Start()
}

function Set-PSTermScanTick {
    <# Tick or untick rows; -Toggle turns each the other way round. #>
    param([Parameter(Mandatory)]$Scan, [object[]]$Rows, [switch]$Toggle, [bool]$On)
    foreach ($row in @($Rows)) {
        $value = $(if ($Toggle) { if ([string]$row.Cells[0].Value -eq $Scan.On) { $Scan.Off } else { $Scan.On } } elseif ($On) { $Scan.On } else { $Scan.Off })
        $row.Cells[0].Value = $value
    }
}

function Show-PSTermNetworkScan {
    <#
    .SYNOPSIS
        Find SSH servers in an address range and add the ones picked as connections.
    #>
    param([Parameter(Mandatory)]$State, [AllowEmptyString()][string]$Folder = '')

    $theme = $State.Theme
    $shell = New-PSTermDialogShell -State $State -Title 'Scan network for SSH' -Width 780 -Height 520 -OkText 'Add checked' -CancelText 'Close'
    $scale = $shell.Scale
    $shell.Form.FormBorderStyle = 'Sizable'
    $shell.Form.MinimumSize = New-Object System.Drawing.Size([int](620 * $scale), [int](420 * $scale))

    $fields = New-PSTermFieldGrid
    $fields.Dock = 'Top'
    $addressRow = New-PSTermPickRow -Control (New-PSTermTextField (Get-PSTermScanSuggestion)) -Button 'Scan'
    [void](Add-PSTermField $fields 'Addresses' $addressRow $theme -Tips $shell.Tips -Tip 'A network (192.168.1.0/24), a range (192.168.1.10-60), single addresses or host names, separated by commas. Up to 4096 addresses at once. Only scan networks you are allowed to.')
    $portBox = Add-PSTermField $fields 'Port' (New-PSTermTextField '22') $theme -Tips $shell.Tips -Tip 'The SSH port. Several separated by commas, such as 22, 2222.'
    $top = '(top level)'
    $folderBox = Add-PSTermField $fields 'Add to folder' (New-PSTermComboField -Items (@($top) + @(Get-PSTermAllFolderPaths -Store $State.Store)) -Value $(if ($Folder) { $Folder } else { $top }) -Editable) $theme -Tips $shell.Tips `
        -Tip 'The folder new connections go into: one that exists, or a new name. They take its default settings (user name, saved credential, password).'
    $fields.ResumeLayout()

    $status = New-Object System.Windows.Forms.Label
    $status.Dock = 'Top'
    $status.Height = [int]((New-PSTermFont).Height * 1.9)
    $status.ForeColor = $theme.TextMuted; $status.Tag = 'muted'
    $status.Padding = New-Object System.Windows.Forms.Padding(8, 4, 0, 0)
    $status.Text = 'Looks for SSH servers: it connects to the port and reads the greeting. Nothing is logged in to.'

    $grid = New-Object System.Windows.Forms.DataGridView
    $grid.Dock = 'Fill'
    $grid.ReadOnly = $true; $grid.AllowUserToAddRows = $false; $grid.AllowUserToDeleteRows = $false
    $grid.RowHeadersVisible = $false; $grid.SelectionMode = 'FullRowSelect'
    $grid.AllowUserToResizeRows = $false; $grid.ColumnHeadersHeightSizeMode = 'AutoSize'
    $grid.AutoSizeColumnsMode = 'Fill'
    $grid.Font = $shell.Form.Font
    $grid.AccessibleName = 'Devices found'
    [System.Windows.Forms.DataGridView].GetProperty('DoubleBuffered', [System.Reflection.BindingFlags]'NonPublic,Instance').SetValue($grid, $true, $null)
    foreach ($column in @(@('Add', 9), @('Address', 26), @('Port', 10), @('Name in DNS', 32), @('SSH server', 30), @('In the list as', 24))) {
        $at = $grid.Columns.Add(($column[0] -replace '\s', ''), $column[0])
        $grid.Columns[$at].FillWeight = $column[1]
    }
    Set-PSTermGridTheme -Grid $grid -Theme $theme

    # The Add column holds Yes or No (read out to a screen reader) and is painted as PSTerm's check box:
    # the grid's own are white in the dark theme.
    $scan = @{
        On = 'Yes'; Off = 'No'; BoxTheme = (New-PSTermControlTheme -Theme $theme)
        Grid = $grid; Status = $status; Button = $addressRow.Controls[1]; Addresses = $addressRow.Tag; Ports = $portBox; Scanner = $null; Timer = $null
    }
    $timer = New-Object System.Windows.Forms.Timer
    $timer.Interval = 250
    $scan.Timer = $timer
    $timer.Add_Tick({ Update-PSTermScanView -State $State -Scan $scan }.GetNewClosure())

    $scan.Button.Add_Click({ Start-PSTermScan -State $State -Scan $scan }.GetNewClosure())
    $shell.Tips.SetTip($scan.Button, 'Look for SSH servers at these addresses; press again to stop.')
    # Enter in the address or port box starts the scan. Anywhere else it does nothing, so that it cannot
    # start one over and throw away the ticks.
    $shell.Form.AcceptButton = $null
    foreach ($box in $scan.Addresses, $scan.Ports) {
        $box.Add_KeyDown({
            param($sender, $e)
            if ($e.KeyCode -ne 'Return') { return }
            $e.SuppressKeyPress = $true
            Start-PSTermScan -State $State -Scan $scan
        }.GetNewClosure())
    }

    $grid.Add_CellPainting({
        param($sender, $e)
        if ($e.ColumnIndex -ne 0 -or $e.RowIndex -lt 0) { return }
        $selected = [bool]($e.State -band [System.Windows.Forms.DataGridViewElementStates]::Selected)
        $e.PaintBackground($e.CellBounds, $selected)
        $size = [int]($e.CellStyle.Font.Height * 0.85)
        $box = New-Object System.Drawing.Rectangle(($e.CellBounds.Left + [int]($size / 2)), ($e.CellBounds.Top + [int](($e.CellBounds.Height - $size) / 2)), $size, $size)
        [PSTerm.Render.ThemedCheckBox]::DrawBox($e.Graphics, $box, ([string]$e.Value -eq $scan.On), $true, $false, $scan.BoxTheme)
        $e.Handled = $true
    }.GetNewClosure())
    $grid.Add_CellClick({
        param($sender, $e)
        if ($e.RowIndex -ge 0 -and $e.ColumnIndex -eq 0) { Set-PSTermScanTick -Scan $scan -Rows @($sender.Rows[$e.RowIndex]) -Toggle }
    }.GetNewClosure())
    $grid.Add_KeyDown({
        param($sender, $e)
        if ($e.KeyCode -ne [System.Windows.Forms.Keys]::Space) { return }
        $e.SuppressKeyPress = $true
        Set-PSTermScanTick -Scan $scan -Rows @($sender.SelectedRows) -Toggle
    }.GetNewClosure())
    # Addresses and ports sort by number, not as text.
    $grid.Add_SortCompare({
        param($sender, $e)
        if ($e.Column.Index -notin 1, 2) { return }
        $a = [string]$e.CellValue1; $b = [string]$e.CellValue2
        if ($e.Column.Index -eq 2) { $e.SortResult = ([int]$a).CompareTo([int]$b) }
        else {
            $ka = ConvertTo-PSTermAddressKey -Text $a; if (-not $ka) { $ka = "9|$a" }
            $kb = ConvertTo-PSTermAddressKey -Text $b; if (-not $kb) { $kb = "9|$b" }
            $e.SortResult = [string]::CompareOrdinal($ka, $kb)
        }
        $e.Handled = $true
    })

    $tickAll = New-Object System.Windows.Forms.Button; $tickAll.Text = 'Check all'
    $tickNone = New-Object System.Windows.Forms.Button; $tickNone.Text = 'Uncheck all'
    foreach ($button in $tickAll, $tickNone) { $button.Width = [int](96 * $scale); $button.Height = $shell.RowHeight }
    $tickAll.Add_Click({ Set-PSTermScanTick -Scan $scan -Rows @($scan.Grid.Rows) -On $true }.GetNewClosure())
    $tickNone.Add_Click({ Set-PSTermScanTick -Scan $scan -Rows @($scan.Grid.Rows) -On $false }.GetNewClosure())
    $shell.Flow.Controls.Add($tickNone)
    $shell.Flow.Controls.Add($tickAll)

    $shell.Body.Controls.Add($grid)
    $shell.Body.Controls.Add($status)
    $shell.Body.Controls.Add($fields)
    # The keyboard starts at the addresses and goes down.
    $fields.TabIndex = 0; $grid.TabIndex = 1
    $shell.Form.Add_Shown({ $scan.Addresses.Focus() | Out-Null }.GetNewClosure())

    # "Add ticked" only closes the window when something is ticked.
    $shell.Ok.DialogResult = 'None'
    $shell.Ok.Add_Click({
        if (@($scan.Grid.Rows | Where-Object { [string]$_.Cells[0].Value -eq $scan.On }).Count) { $shell.Form.DialogResult = 'OK' }
        else { $scan.Status.Text = 'Nothing is checked yet. Scan, then check the devices to add.' }
    }.GetNewClosure())

    Set-PSTermFormTheme -Control $shell.Form -Theme $theme
    try {
        if ($shell.Form.ShowDialog($State.Form) -ne [System.Windows.Forms.DialogResult]::OK) { return }
        $picked = @($scan.Grid.Rows | Where-Object { [string]$_.Cells[0].Value -eq $scan.On } | ForEach-Object { $_.Tag })
        $target = $folderBox.Text.Trim()
        if ($target -eq $top) { $target = '' }
        $target = Join-PSTermFolderPath -Segments (Split-PSTermFolderPath -Path $target)
        # Not twice what another PC added while this window was open.
        $known = @($picked | Where-Object { Get-PSTermScanKnown -Store $State.Store -Found $_ })
        Update-PSTermFromDisk -State $State -Now
        $picked = @($picked | Where-Object { $known -contains $_ -or -not (Get-PSTermScanKnown -Store $State.Store -Found $_) })
        $added = Add-PSTermScanned -Store $State.Store -Found $picked -Folder $target
        Save-PSTermProfiles -Root $State.Root -Store $State.Store
        Update-PSTermTree -State $State
        Set-PSTermStatusMessage -State $State -Message "Added $(Format-PSTermCount $added 'connection') from the scan$(if ($target) { " to '$target'" })."
    }
    finally {
        $timer.Stop(); $timer.Dispose()
        if ($scan.Scanner) { $scan.Scanner.Dispose() }
        $shell.Tips.Dispose()
        $shell.Form.Dispose()
    }
}
