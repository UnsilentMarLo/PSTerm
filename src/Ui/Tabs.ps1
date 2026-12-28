<#
.SYNOPSIS
    Tabs once they are open: activity marks, ending and reconnecting, closing, the tab menu, marks and names.

.DESCRIPTION
    Split out of MainWindow.ps1 without a change to any function; they share the window's state object
    and are loaded together with it (PSTerm.ps1).
#>

Set-StrictMode -Version Latest

function Update-PSTermTabActivity {
    <#
    .SYNOPSIS
        Colour the title of a background tab that has printed something since it was last in front
        (a long copy finishing, a reload coming back, a log message), and clear it when it is looked at.
    #>
    param([Parameter(Mandatory)]$State)

    $selected = $State.TabStrip.SelectedItem
    # In the split view every tab on screen is being looked at, not only the selected one.
    $paneHost = $(if ($State -is [System.Collections.IDictionary]) { $State['PaneHost'] } elseif ($State.PSObject.Properties['PaneHost']) { $State.PaneHost } else { $null })
    $changed = $false
    foreach ($tab in @($State.Tabs)) {
        # A timer tick must never throw: skip anything that is not a complete tab.
        if (-not $tab -or -not $tab.PSObject.Properties['Control'] -or -not $tab.Control -or -not $tab.PSObject.Properties['Item'] -or -not $tab.PSObject.Properties['SeenBytes']) { continue }
        $bytes = [long]$tab.Control.BytesFed
        $busy = $false
        if ($tab.Item -eq $selected -or ($paneHost -and $paneHost.IsShown($tab.Control))) {
            $tab.SeenBytes = $bytes
            if ($tab.Item.Activity) { $tab.Item.Activity = $false; $changed = $true }
        }
        elseif ($bytes -ne $tab.SeenBytes) {
            $tab.SeenBytes = $bytes
            $busy = $true
            if (-not $tab.Item.Activity) { $tab.Item.Activity = $true; $changed = $true }
        }
        # The light flickers while output keeps coming and stays on, dimmer, once it stops.
        if ($tab.Item.Busy -ne $busy) { $tab.Item.Busy = $busy; $changed = $true }
    }
    if ($changed) {
        $State.TabStrip.Invalidate()
        Update-PSTermWindowTitle -State $State
        Update-PSTermWorkspaceRows -State $State
    }
}

function Get-PSTermListedTabs {
    <# The tabs that are kept as sessions (those with a connection), in tab order. -Items: of a set out of sight. #>
    param([Parameter(Mandatory)]$State, [AllowEmptyCollection()][AllowNull()][object[]]$Items)

    if (-not $PSBoundParameters.ContainsKey('Items')) { $Items = @($State.TabStrip.Items) }
    foreach ($item in @($Items)) {
        $tab = @($State.Tabs | Where-Object { $_.Item -eq $item }) | Select-Object -First 1
        if ($tab -and $tab.Profile) { $tab }
    }
}

function Get-PSTermOpenSessionList {
    <#
    .SYNOPSIS
        The sessions open now, in tab order, as they are kept for the next start: a saved connection by its id,
        one that was typed in (or a serial port that was detected) as its settings, without any password.
    #>
    param([Parameter(Mandatory)]$State, [AllowEmptyCollection()][AllowNull()][object[]]$Items)

    $of = @{}
    if ($PSBoundParameters.ContainsKey('Items')) { $of.Items = $Items }
    foreach ($tab in @(Get-PSTermListedTabs -State $State @of)) {
        $item = $tab.Item
        $id = [string]$tab.Profile.id
        if ($id -and (Get-PSTermProfileById -Store $State.Store -Id $id)) { $entry = [pscustomobject]@{ id = $id } }
        else {
            $copy = Copy-PSTermObject -Value $tab.Profile
            $copy.credentialKey = ''
            foreach ($name in 'askPassword') { if ($copy.PSObject.Properties[$name]) { $copy.PSObject.Properties.Remove($name) } }
            $entry = [pscustomobject]@{ profileJson = ($copy | ConvertTo-Json -Depth 10 -Compress) }
        }
        # A colour chosen on the tab, or taken off it, where that differs from the connection's.
        if ($tab.Mark -ne [string]$tab.Profile.mark) { $entry | Add-Member -NotePropertyName mark -NotePropertyValue $tab.Mark -Force }
        # A tab group is kept with its tabs: its name, colour and whether it was folded away.
        if ($item.Group) {
            $entry | Add-Member -NotePropertyName group -NotePropertyValue ([string]$item.Group.Title) -Force
            $entry | Add-Member -NotePropertyName groupColour -NotePropertyValue ([System.Drawing.ColorTranslator]::ToHtml($item.Group.Colour)) -Force
            $entry | Add-Member -NotePropertyName groupCollapsed -NotePropertyValue ([bool]$item.Group.Collapsed) -Force
            $entry | Add-Member -NotePropertyName groupKey -NotePropertyValue ([string][System.Runtime.CompilerServices.RuntimeHelpers]::GetHashCode($item.Group)) -Force
        }
        $entry
    }
}

function Open-PSTermSessionEntries {
    <#
    .SYNOPSIS
        Open kept sessions (the form of Get-PSTermOpenSessionList), with their tab groups, after the tabs
        that are open. For the reopening at start, and for workspaces.
    .OUTPUTS
        Tabs (one per entry, $null where none was opened), Opened, Missing (the names of saved connections
        that no longer exist), Failed, and Why (the last error).
    #>
    param([Parameter(Mandatory)]$State, [AllowEmptyCollection()][AllowNull()][object[]]$Entry)

    $all = @($Entry)
    $tabs = New-Object object[] $all.Count
    $missing = New-Object System.Collections.Generic.List[string]
    $opened = 0
    $failed = 0
    $why = ''
    $groups = [ordered]@{}
    for ($i = 0; $i -lt $all.Count; $i++) {
        $one = $all[$i]
        if (-not $one) { continue }
        try {
            $profile = $null
            $saved = [bool]($one.PSObject.Properties['id'] -and $one.id)
            if ($saved) {
                $profile = Get-PSTermProfileById -Store $State.Store -Id ([string]$one.id)
                if (-not $profile) { $missing.Add($(if ($one.PSObject.Properties['name'] -and $one.name) { [string]$one.name } else { 'a deleted connection' })) }
            }
            elseif ($one.PSObject.Properties['profileJson'] -and $one.profileJson) { $profile = Merge-PSTermProfileDefaults -Profile ([string]$one.profileJson | ConvertFrom-Json) }
            if ($profile) {
                [void](New-PSTermSessionTab -State $State -Profile $profile -Temporary:(-not $saved))
                $tabs[$i] = $State.Tabs[$State.Tabs.Count - 1]
                $opened++
                if ($one.PSObject.Properties['mark']) { Set-PSTermTabMark -State $State -Tab $tabs[$i] -Name ([string]$one.mark) }
                if ($one.PSObject.Properties['groupKey'] -and $one.groupKey) {
                    $key = [string]$one.groupKey
                    if (-not $groups.Contains($key)) { $groups[$key] = [pscustomobject]@{ Entry = $one; Items = (New-Object System.Collections.Generic.List[object]) } }
                    $groups[$key].Items.Add($tabs[$i].Item)
                }
            }
        }
        catch { $failed++; $why = $_.Exception.Message }
    }
    foreach ($key in $groups.Keys) {
        try {
            $group = $groups[$key]
            $colour = $null
            try { $colour = [System.Drawing.ColorTranslator]::FromHtml([string]$group.Entry.groupColour) } catch { }
            $made = New-PSTermTabGroup -State $State -Items $group.Items.ToArray() -Title ([string]$group.Entry.group) -Colour $colour
            if ($made -and $group.Entry.PSObject.Properties['groupCollapsed'] -and [bool]$group.Entry.groupCollapsed) { $State.TabStrip.SetCollapsed($made, $true) }
        }
        catch { }
    }
    [pscustomobject]@{ Tabs = $tabs; Opened = $opened; Missing = @($missing); Failed = $failed; Why = $why }
}

function Restore-PSTermLastSessions {
    <# Open the sessions that were open when PSTerm was last closed, if Settings asks for that. #>
    param([Parameter(Mandatory)]$State)

    $settings = Import-PSTermSettings -Root $State.Root
    if (-not $settings.reopenSessions) { return }
    $result = Open-PSTermSessionEntries -State $State -Entry @($settings.lastSessions)
    $failed = $result.Failed
    $why = $result.Why
    $opened = $result.Opened
    if ($failed) { Set-PSTermStatusMessage -State $State -Message "$failed session$(if ($failed -ne 1) { 's' }) from last time could not be opened again: $why" -Level Warning; return }
    if ($opened) {
        $State.TabStrip.SelectedIndex = 0
        Set-PSTermStatusMessage -State $State -Message "Reopened $opened session$(if ($opened -ne 1) { 's' }) from last time."
    }
}

function Set-PSTermMouseOptions {
    <# What a right click and a selection do in a terminal, from the settings. #>
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)]$Terminal, $Settings)

    if (-not $Settings) { $Settings = Import-PSTermSettings -Root $State.Root }
    $Terminal.CopyOnSelect = [bool]$Settings.copyOnSelect
    $Terminal.KeepReadable = (-not $Settings.PSObject.Properties['keepReadable']) -or [bool]$Settings.keepReadable
    $Terminal.ShowLineTimes = [bool]$Settings.showLineTimes
    $Terminal.AnnounceOutput = [bool]($Settings.PSObject.Properties['announceOutput'] -and $Settings.announceOutput)
    $action = [PSTerm.Render.RightClickAction]::CopyOrPaste
    if (-not [Enum]::TryParse([string]$Settings.rightClick, $true, [ref]$action)) { $action = [PSTerm.Render.RightClickAction]::CopyOrPaste }
    $Terminal.RightClick = $action
    if (-not ($Terminal.PSObject.Properties['PSTermMenuWired'] -and $Terminal.PSTermMenuWired)) {
        $Terminal | Add-Member -NotePropertyName PSTermMenuWired -NotePropertyValue $true -Force
        $Terminal.Add_MenuRequested({ param($sender, $e) Show-PSTermTerminalMenu -State $State -Terminal $sender -Location $sender.PointToScreen($e.Location) }.GetNewClosure())
    }
}

# =============================================================================
# Keeping what a session showed
# =============================================================================

function Get-PSTermLogProfile {
    <# A copy of the profile that logs to the given file, whatever the saved one says. #>
    param([Parameter(Mandatory)]$Profile, [Parameter(Mandatory)][string]$Path)

    $copy = Copy-PSTermObject -Value $Profile
    $copy.logging.enabled = $true
    $copy.logging.pathTemplate = $Path
    $copy.logging.append = $true
    $copy
}

function Get-PSTermSuggestedLogName {
    param([Parameter(Mandatory)]$Tab)
    $name = ([string]$Tab.Profile.name) -replace '[\\/:*?"<>|{}]', '_'
    "$name-$((Get-Date).ToString('yyyyMMdd-HHmm', [System.Globalization.CultureInfo]::InvariantCulture)).log"
}

function Select-PSTermSaveFile {
    param([Parameter(Mandatory)]$State, [string]$Name, [string]$Filter, [string]$Title, [string]$Folder)

    $dialog = New-Object System.Windows.Forms.SaveFileDialog
    $dialog.Title = $Title
    $dialog.Filter = $Filter
    $dialog.FileName = $Name
    if ($Folder) {
        if (-not (Test-Path -LiteralPath $Folder)) { [void](New-Item -ItemType Directory -Path $Folder -Force -ErrorAction SilentlyContinue) }
        $dialog.InitialDirectory = $Folder
    }
    try { if ($dialog.ShowDialog($State.Form) -eq 'OK') { return $dialog.FileName } }
    finally { $dialog.Dispose() }
    ''
}

function Save-PSTermScrollback {
    <# Everything the tab holds, as a text file. -Path skips the file question (tests). #>
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)]$Tab, [string]$Path = '')

    if (-not $Path) {
        $name = (Get-PSTermSuggestedLogName -Tab $Tab) -replace '\.log$', '.txt'
        $Path = Select-PSTermSaveFile -State $State -Name $name -Title 'Save scrollback' -Filter 'Text file (*.txt)|*.txt|All files (*.*)|*.*'
    }
    if (-not $Path) { return }
    try {
        [System.IO.File]::WriteAllText($Path, $Tab.Control.GetAllText() + "`r`n", (New-Object System.Text.UTF8Encoding($false)))
        Set-PSTermStatusMessage -State $State -Message "Saved $Path"
    }
    catch { Set-PSTermStatusMessage -State $State -Message "The file could not be saved: $($_.Exception.Message)" -Level Warning }
}

function Start-PSTermTabLog {
    <# Log this tab from now on. -Path skips the file question (tests). #>
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)]$Tab, [string]$Path = '')

    if ($Tab.Logger) { return }
    if (-not $Path) {
        $Path = Select-PSTermSaveFile -State $State -Name (Get-PSTermSuggestedLogName -Tab $Tab) -Folder (Join-Path $State.Root 'Logs') `
            -Title 'Log this session to' -Filter 'Log file (*.log)|*.log|All files (*.*)|*.*'
    }
    if (-not $Path) { return }

    $failure = ''
    $logger = New-PSTermLogger -Profile (Get-PSTermLogProfile -Profile $Tab.Profile -Path $Path) -Root $State.Root -Failure ([ref]$failure)
    if (-not $logger) {
        Set-PSTermStatusMessage -State $State -Message "Logging could not be started: $failure" -Level Warning
        return
    }
    $Tab.Logger = $logger
    $Tab.ManualLog = $Path
    $Tab.LogPath = $logger.Path
    if ($Tab.Session) { $Tab.Session.Logger = $logger }
    Set-PSTermStatusMessage -State $State -Message "Logging to $($logger.Path)"
    Update-PSTermStatus -State $State
}

function Stop-PSTermTabLog {
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)]$Tab)

    $Tab.ManualLog = ''
    if (-not $Tab.Logger) { return }
    if ($Tab.Session) { $Tab.Session.Logger = $null }
    try { $Tab.Logger.Close() } catch { }
    $Tab.Logger = $null
    Set-PSTermStatusMessage -State $State -Message "Logging stopped: $($Tab.LogPath)"
    Update-PSTermStatus -State $State
}

function Open-PSTermTabLog {
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)]$Tab)

    if (-not $Tab.LogPath -or -not (Test-Path -LiteralPath $Tab.LogPath)) {
        Set-PSTermStatusMessage -State $State -Message $(if ($Tab.Logger) { 'Nothing has been written to the log yet.' } else { 'This tab has no log.' }) -Level Warning
        return
    }
    Start-Process notepad.exe -ArgumentList ('"' + $Tab.LogPath + '"')
}

function Get-PSTermLogEntries {
    <# The entries about keeping the output, for the menus: text, what it does, whether it can. #>
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)]$Tab)

    [pscustomobject]@{ Text = 'Save scrollback...'; Enabled = $true; Action = { Save-PSTermScrollback -State $State -Tab $Tab }.GetNewClosure() }
    if ($Tab.Logger) { [pscustomobject]@{ Text = 'Stop logging'; Enabled = $true; Action = { Stop-PSTermTabLog -State $State -Tab $Tab }.GetNewClosure() } }
    else { [pscustomobject]@{ Text = 'Start logging...'; Enabled = $true; Action = { Start-PSTermTabLog -State $State -Tab $Tab }.GetNewClosure() } }
    [pscustomobject]@{ Text = 'Open log file'; Enabled = [bool]$Tab.LogPath; Action = { Open-PSTermTabLog -State $State -Tab $Tab }.GetNewClosure() }
}

# =============================================================================
# Links and the bell
# =============================================================================

function Open-PSTermTerminalLink {
    <#
        Open a web address from the terminal. A link a device or program marked can read as something
        else than where it goes, so then the address is shown and asked about first.
        -Start is what opens it (tests).
    #>
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)][string]$Url, [string]$Shown, [scriptblock]$Start = { param($address) Start-Process $address })

    if ($Url -notmatch '^(?i)https?://') { return }
    if ($Shown -and $Shown.Trim() -ne $Url) {
        $answer = Show-PSTermMessage -Theme $State.Theme -Owner $State.Form -Title 'Open link' -Buttons YesNo -YesText 'Open' -NoText 'Cancel' `
            -Message "This link goes to:`r`n`r`n$Url`r`n`r`nOpen it in the browser?"
        if ($answer -ne 'Yes') { return }
    }
    try {
        # Quotes and spaces escaped: what opens it must get one address, not several arguments.
        $address = (New-Object System.Uri $Url).AbsoluteUri
        & $Start $address
        Set-PSTermStatusMessage -State $State -Message "Opened $Url"
    }
    catch { Set-PSTermStatusMessage -State $State -Message "The link could not be opened: $($_.Exception.Message)" -Level Warning }
}

function Invoke-PSTermBell {
    <# A device rang: say which tab. #>
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)]$Tab)
    Invoke-PSTermTabNotice -State $State -Tab $Tab -Message "Bell: $($Tab.Item.Title)"
}

function Invoke-PSTermTabNotice {
    <# Say something about a tab, mark it when it is not the one in front, and flash the taskbar when PSTerm is not. #>
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)]$Tab, [Parameter(Mandatory)][string]$Message, [switch]$Sound)

    if (-not $State.Tabs.Contains($Tab)) { return }
    if (-not [object]::ReferenceEquals((Get-PSTermActiveTab -State $State), $Tab)) {
        $Tab.Item.Activity = $true
        $State.TabStrip.Invalidate()
        Update-PSTermWindowTitle -State $State
    }
    Set-PSTermStatusMessage -State $State -Message $Message
    if ($Sound) { try { [System.Media.SystemSounds]::Asterisk.Play() } catch { } }
    if ($State.Form.IsHandleCreated -and -not $State.Form.ContainsFocus) { [PSTerm.Render.TaskbarFlash]::Flash($State.Form.Handle) }
}

# =============================================================================
# Tell me when ...
# =============================================================================

function Set-PSTermTabWatch {
    <# Wait for a tab to go quiet or to print a text, and say so once. -Kind '' stops waiting. #>
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)]$Tab, [AllowEmptyString()][ValidateSet('', 'quiet', 'text')][string]$Kind, [string]$Text = '')

    if (-not $Kind) {
        $Tab.Watch = $null
        Update-PSTermStatus -State $State
        Set-PSTermStatusMessage -State $State -Message "No longer waiting for $($Tab.Item.Title)."
        return
    }
    $line = [long]0; $column = 0
    $Tab.Control.GetCursorMark([ref]$line, [ref]$column)
    $Tab.Watch = @{ Kind = $Kind; Text = $Text; Line = $line; Column = $column; Bytes = [long]$Tab.Control.BytesFed; At = $null }
    Update-PSTermStatus -State $State
    Set-PSTermStatusMessage -State $State -Message $(if ($Kind -eq 'quiet') { "PSTerm says when $($Tab.Item.Title) has been quiet for 10 seconds after its next output." } else { "PSTerm says when $($Tab.Item.Title) prints '$Text'." })
}

function Update-PSTermTabWatches {
    <# On the window's timer. -Now is for the tests. #>
    param([Parameter(Mandatory)]$State, [datetime]$Now = [datetime]::Now)

    foreach ($tab in @($State.Tabs)) {
        if (-not $tab -or -not $tab.PSObject.Properties['Watch'] -or -not $tab.Watch -or -not $tab.Control) { continue }
        $watch = $tab.Watch
        $said = ''
        $bytes = [long]$tab.Control.BytesFed
        if ($bytes -ne $watch.Bytes) {
            $watch.Bytes = $bytes
            $watch.At = $Now
            if ($watch.Kind -eq 'text' -and $tab.Control.PrintedSince($watch.Line, $watch.Column, $watch.Text)) { $said = "$($tab.Item.Title) printed '$($watch.Text)'." }
        }
        elseif ($watch.Kind -eq 'quiet' -and $watch.At -and ($Now - $watch.At).TotalSeconds -ge 10) { $said = "$($tab.Item.Title) has gone quiet." }
        if (-not $said -and $tab.Closed) { $said = "$($tab.Item.Title) disconnected." }
        if ($said) {
            $tab.Watch = $null
            Update-PSTermStatus -State $State
            Invoke-PSTermTabNotice -State $State -Tab $tab -Message $said -Sound
        }
    }
}

function Read-PSTermTabWatchText {
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)]$Tab)
    $answer = Show-PSTermInputDialog -State $State -Title 'Tell me when it prints' -Prompt 'Text to wait for (in any case of letters):'
    if (-not $answer -or -not ([string]$answer.Value).Trim()) { return }
    Set-PSTermTabWatch -State $State -Tab $Tab -Kind text -Text ([string]$answer.Value).Trim()
}

function Get-PSTermWatchEntries {
    <# The two menu entries, ticked while waiting; a ticked one stops it. #>
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)]$Tab)
    $kind = $(if ($Tab.Watch) { [string]$Tab.Watch.Kind } else { '' })
    [pscustomobject]@{ Text = 'Tell me when it goes quiet'; Checked = ($kind -eq 'quiet')
        Action = { Set-PSTermTabWatch -State $State -Tab $Tab -Kind $(if ($kind -eq 'quiet') { '' } else { 'quiet' }) }.GetNewClosure() }
    [pscustomobject]@{ Text = 'Tell me when it prints...'; Checked = ($kind -eq 'text')
        Action = { if ($kind -eq 'text') { Set-PSTermTabWatch -State $State -Tab $Tab -Kind '' } else { Read-PSTermTabWatchText -State $State -Tab $Tab } }.GetNewClosure() }
}

function Switch-PSTermLineTimes {
    param([Parameter(Mandatory)]$State)
    $settings = Import-PSTermSettings -Root $State.Root
    $settings.showLineTimes = -not [bool]$settings.showLineTimes
    Save-PSTermSettings -Root $State.Root -Settings $settings
    Update-PSTermTerminalOptions -State $State
    Set-PSTermStatusMessage -State $State -Message $(if ($settings.showLineTimes) { 'Each line now shows when it arrived, where it leaves room.' } else { 'Line times are off.' })
}

# =============================================================================
# Serial line
# =============================================================================

function Get-PSTermSerialBackend {
    param($Tab)
    if ($Tab -and $Tab.Session -and -not $Tab.Closed -and $Tab.Session.Backend -is [PSTerm.Backends.SerialBackend]) { $Tab.Session.Backend }
}

function Get-PSTermSerialLineText {
    <# "CTS on  DSR on  CD off": what the other end holds. Empty while the port is not there. #>
    param([Parameter(Mandatory)]$Backend)
    $cts = $false; $dsr = $false; $cd = $false
    if (-not $Backend.TryGetSignals([ref]$cts, [ref]$dsr, [ref]$cd)) { return '' }
    $on = @{ $true = 'on'; $false = 'off' }
    "CTS $($on[[bool]$cts])  DSR $($on[[bool]$dsr])  CD $($on[[bool]$cd])"
}

function Update-PSTermSerialStatus {
    <# The lines change without anything happening in the terminal: redraw the status when they do. #>
    param([Parameter(Mandatory)]$State)
    $backend = Get-PSTermSerialBackend -Tab (Get-PSTermActiveTab -State $State)
    $text = $(if ($backend) { Get-PSTermSerialLineText -Backend $backend } else { '' })
    if ($text -ne $State.SerialLines) { $State.SerialLines = $text; Update-PSTermStatus -State $State }
}

function Set-PSTermSerialSpeed {
    <# For this tab until it is closed; the saved connection keeps its own speed. #>
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)]$Tab, [Parameter(Mandatory)][int]$BaudRate)
    $backend = Get-PSTermSerialBackend -Tab $Tab
    if (-not $backend) { return }
    if (-not $backend.SetBaudRate($BaudRate)) {
        Set-PSTermStatusMessage -State $State -Message "$($backend.Settings.PortName) does not take $BaudRate baud." -Level Warning
        return
    }
    $Tab.BaudRate = $BaudRate
    Update-PSTermStatus -State $State
    Set-PSTermStatusMessage -State $State -Message "$($backend.Settings.PortName) is now at $BaudRate baud (this tab; the saved connection is unchanged)."
}

function Read-PSTermSerialSpeed {
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)]$Tab)
    $backend = Get-PSTermSerialBackend -Tab $Tab
    if (-not $backend) { return }
    $answer = Show-PSTermInputDialog -State $State -Title 'Line speed' -Prompt 'Baud rate:' -Value ([string]$backend.Settings.BaudRate)
    if (-not $answer -or -not ([string]$answer.Value).Trim()) { return }
    $typed = ([string]$answer.Value).Trim()
    $rate = 0
    if (-not [int]::TryParse($typed, [ref]$rate) -or $rate -le 0) {
        Set-PSTermStatusMessage -State $State -Message "'$typed' is not a baud rate." -Level Warning
        return
    }
    Set-PSTermSerialSpeed -State $State -Tab $Tab -BaudRate $rate
}

function Switch-PSTermSerialLine {
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)]$Tab, [Parameter(Mandatory)][ValidateSet('DTR', 'RTS')][string]$Line)
    $backend = Get-PSTermSerialBackend -Tab $Tab
    if (-not $backend) { return }
    $on = -not $(if ($Line -eq 'DTR') { $backend.Settings.DtrEnable } else { $backend.Settings.RtsEnable })
    $done = $(if ($Line -eq 'DTR') { $backend.SetDtr($on) } else { $backend.SetRts($on) })
    if ($done) { Set-PSTermStatusMessage -State $State -Message "$Line is now $(if ($on) { 'on' } else { 'off' })." }
    else { Set-PSTermStatusMessage -State $State -Message "$Line cannot be changed here$(if ($Line -eq 'RTS') { ': flow control uses it' })." -Level Warning }
}

function Add-PSTermSerialSubmenu {
    <# "Serial line" in a tab's menus, when the tab is an open serial session. #>
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)]$Tab, [Parameter(Mandatory)]$Menu)
    $backend = Get-PSTermSerialBackend -Tab $Tab
    if (-not $backend) { return }

    $parent = $Menu.Items.Add('Serial line')
    Set-PSTermSubMenu -Menu $Menu -Item $parent -Theme $State.Theme
    foreach ($rate in 9600, 19200, 38400, 57600, 115200) {
        $r = $rate
        $entry = $parent.DropDownItems.Add("$r baud")
        $entry.Checked = ($backend.Settings.BaudRate -eq $r)
        $entry.Add_Click({ Set-PSTermSerialSpeed -State $State -Tab $Tab -BaudRate $r }.GetNewClosure())
    }
    $other = $parent.DropDownItems.Add('Other speed...')
    $other.Add_Click({ Read-PSTermSerialSpeed -State $State -Tab $Tab }.GetNewClosure())
    $detect = $parent.DropDownItems.Add('Detect speed')
    $detect.ToolTipText = 'For garbled text: sends Enter at each common speed and keeps the one that answers in readable text. If none does, the speed stays as it is. Not while the device waits for a yes: Enter accepts it.'
    $detect.Add_Click({ Start-PSTermBaudDetection -State $State -Tab $Tab }.GetNewClosure())
    [void]$parent.DropDownItems.Add('-')
    $dtr = $parent.DropDownItems.Add('DTR')
    $dtr.Checked = [bool]$backend.Settings.DtrEnable
    $dtr.Add_Click({ Switch-PSTermSerialLine -State $State -Tab $Tab -Line DTR }.GetNewClosure())
    $rts = $parent.DropDownItems.Add('RTS')
    $rts.Checked = [bool]$backend.Settings.RtsEnable
    $rts.Enabled = ([string]$backend.Settings.Handshake -notlike 'RequestToSend*')
    $rts.Add_Click({ Switch-PSTermSerialLine -State $State -Tab $Tab -Line RTS }.GetNewClosure())
    [void]$parent.DropDownItems.Add('-')
    $break = $parent.DropDownItems.Add('Send break')
    $break.Add_Click({ $backend.SendBreakAsync(300); Set-PSTermStatusMessage -State $State -Message 'Break sent.' }.GetNewClosure())
}

function Start-PSTermBaudDetection {
    <#
    .SYNOPSIS
        "Detect speed": try the common speeds on the tab's serial line and keep the one that answers in text.
    .DESCRIPTION
        The work is done in the core on a thread of its own (BaudDetector.cs). Meanwhile what the line
        brings reaches neither the screen nor the log, and typing is ignored.
    .PARAMETER NoDialog
        For the tests: return the running job without showing the progress window.
    #>
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)]$Tab, [switch]$NoDialog)
    $backend = Get-PSTermSerialBackend -Tab $Tab
    if (-not $backend) { return }
    try { $job = [PSTerm.Automation.BaudDetectionJob]::Start($Tab.Session) }
    catch {
        Set-PSTermStatusMessage -State $State -Message $_.Exception.GetBaseException().Message -Level Warning
        return
    }
    if ($NoDialog) { return $job }
    $port = [string]$backend.Settings.PortName
    Show-PSTermBaudProgress -State $State -Job $job -Port $port
    Complete-PSTermBaudDetection -State $State -Tab $Tab -Result $job.Result -Port $port
}

function Show-PSTermBaudProgress {
    <# The speed being tried, with Cancel. Closes itself when the detection has ended. #>
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)]$Job, [Parameter(Mandatory)][string]$Port)

    $theme = $State.Theme
    $shell = New-PSTermDialogShell -State $State -Title 'Detect speed' -Width 460 -Height 170 -OkText 'Close' -CancelText 'Cancel'
    $form = $shell.Form; $scale = $shell.Scale
    $shell.Ok.Visible = $false
    $shell.Tips.SetTip($shell.Cancel, 'Stop, and put the speed back as it was.')

    $title = New-Object System.Windows.Forms.Label
    $title.Dock = 'Top'; $title.Height = [int]($form.Font.Height * 1.8); $title.AutoEllipsis = $true
    $title.Text = "Sending Enter on $Port at each common speed"
    $line = New-Object System.Windows.Forms.Label
    $line.Dock = 'Top'; $line.Height = [int]($form.Font.Height * 1.8); $line.ForeColor = $theme.TextMuted; $line.Tag = 'muted'
    $line.Text = 'Starting...'
    $track = New-Object System.Windows.Forms.Panel
    $track.Dock = 'Top'; $track.Height = [int](12 * $scale); $track.BackColor = $theme.Field; $track.Tag = 'progress-track'
    $fill = New-Object System.Windows.Forms.Panel
    $fill.Dock = 'Left'; $fill.Width = 0; $fill.BackColor = $theme.Accent; $fill.Tag = 'progress-fill'
    $track.Controls.Add($fill)
    $gap = New-Object System.Windows.Forms.Panel; $gap.Dock = 'Top'; $gap.Height = [int](10 * $scale)
    $above = New-Object System.Windows.Forms.Panel; $above.Dock = 'Top'; $above.Height = [int](10 * $scale)
    $shell.Body.Controls.Add($line)
    $shell.Body.Controls.Add($gap)
    $shell.Body.Controls.Add($track)
    $shell.Body.Controls.Add($above)
    $shell.Body.Controls.Add($title)

    $timer = New-Object System.Windows.Forms.Timer
    $timer.Interval = 100
    $timer.Add_Tick({
        if ($Job.Done) { $timer.Stop(); $form.DialogResult = 'OK'; $form.Close(); return }
        if ($Job.Cancelled) { $line.Text = 'Canceling...'; return }
        if ($Job.Step -gt 0) {
            $line.Text = "Trying $($Job.CurrentRate) baud ($($Job.Step) of $($Job.Steps))..."
            $fill.Width = [int]($track.ClientSize.Width * $Job.Step / [double]$Job.Steps)
        }
    }.GetNewClosure())

    $shell.Cancel.DialogResult = 'None'
    $shell.Cancel.Add_Click({ $Job.Cancel() }.GetNewClosure())
    $form.Add_FormClosing({
        param($s, $e)
        # The line is given back before the window goes.
        if (-not $Job.Done) { $Job.Cancel(); $e.Cancel = $true }
    }.GetNewClosure())
    $timer.Start()
    try { [void](Show-PSTermDialogShell -Shell $shell -State $State) }
    finally { $timer.Dispose() }
}

function Complete-PSTermBaudDetection {
    <# Say how the detection ended, and offer to save a speed that differs from the saved connection's. #>
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)]$Tab, $Result, [Parameter(Mandatory)][string]$Port)

    if (-not $Result) { return }
    Update-PSTermStatus -State $State
    if (-not $Result.Found) {
        if ($Result.Cancelled) { Set-PSTermStatusMessage -State $State -Message "Speed detection canceled; $Port is back at $($Result.OldRate) baud." }
        elseif ($Result.Error) { Set-PSTermStatusMessage -State $State -Message "Speed detection stopped: $($Result.Error) $Port stays at $($Result.OldRate) baud." -Level Warning }
        else {
            Set-PSTermStatusMessage -State $State -Message "No speed gave a readable answer; $Port is back at $($Result.OldRate) baud." -Level Warning
            [void](Show-PSTermMessage -Theme $State.Theme -Owner $State.Form -Title 'Detect speed' -Level Warning `
                -Message "No speed gave a readable answer, so $Port is back at $($Result.OldRate) baud.`r`n`r`nCheck that the device is on, that the cable is in its console port, and that the data bits, parity and stop bits fit.")
        }
        return
    }

    $rate = [int]$Result.Rate
    $Tab.BaudRate = $rate
    $found = "$Port answers at $rate baud. Press Enter for a fresh prompt."
    Set-PSTermStatusMessage -State $State -Message $found

    if ($Tab.Temp) { return }
    $stored = Get-PSTermProfileById -Store $State.Store -Id ([string]$Tab.Profile.id)
    if (-not $stored -or [int]$stored.serial.baudRate -eq $rate) { return }
    $answer = Show-PSTermMessage -Theme $State.Theme -Owner $State.Form -Title 'Detect speed' -Buttons YesNo -YesText 'Save' -NoText 'Not now' `
        -Message "$Port answers at $rate baud. The saved connection '$($stored.name)' says $($stored.serial.baudRate).`r`n`r`nSave $rate baud to it?"
    if ($answer -ne 'Yes') { return }
    $stored.serial.baudRate = $rate
    $Tab.Profile.serial.baudRate = $rate
    try {
        Save-PSTermProfiles -Root $State.Root -Store $State.Store
        Set-PSTermStatusMessage -State $State -Message "$found Saved to '$($stored.name)'."
    }
    catch { Set-PSTermStatusMessage -State $State -Message "The speed could not be saved: $($_.Exception.Message)" -Level Warning }
}

# =============================================================================
# Commands in the scrollback
# =============================================================================

function Format-PSTermCommandName {
    <# The command, short enough for a menu, and when it ran if that is known. #>
    param([Parameter(Mandatory)]$Command, [int]$Length = 40, [switch]$Time)
    $name = [string]$Command.Command
    if ($name.Length -gt $Length) { $name = $name.Substring(0, $Length - 3) + '...' }
    if ($Time -and $Command.When -ne [datetime]::MinValue) { $name += " - ran $($Command.When.ToString('HH:mm:ss', [System.Globalization.CultureInfo]::InvariantCulture))" }
    $name
}

function Move-PSTermToCommand {
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)]$Tab, [switch]$Newer)

    $command = $Tab.Control.JumpToCommand(-not $Newer)
    if ($command) { Set-PSTermStatusMessage -State $State -Message (Format-PSTermCommandName -Command $command -Length 80 -Time) }
    elseif (@($Tab.Control.GetCommands()).Count -eq 0) { Set-PSTermStatusMessage -State $State -Message 'No commands to go to yet. Commands typed at a prompt are remembered from now on.' }
}

function Copy-PSTermCommandOutput {
    <# -Command: the one to copy; without it the last one that printed something. #>
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)]$Tab, $Command)

    if (-not $Command) { $Command = @($Tab.Control.GetCommands() | Where-Object { $Tab.Control.GetCommandOutput($_) }) | Select-Object -Last 1 }
    $text = $(if ($Command) { $Tab.Control.GetCommandOutput($Command) })
    if (-not $text) { Set-PSTermStatusMessage -State $State -Message 'There is no command output to copy.' -Level Warning; return }
    try { [System.Windows.Forms.Clipboard]::SetText($text) }
    catch { Set-PSTermStatusMessage -State $State -Message 'The clipboard is in use by another program. Try again.' -Level Warning; return }
    $lines = @($text -split "`r`n").Count
    Set-PSTermStatusMessage -State $State -Message "Copied the output of $(Format-PSTermCommandName -Command $Command -Length 60): $lines line$(if ($lines -ne 1) { 's' })."
}

function Show-PSTermTerminalMenu {
    <# The menu of a right click in the terminal, when Settings asks for a menu. #>
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)]$Terminal, [System.Drawing.Point]$Location)

    $menu = New-PSTermMenu -Theme $State.Theme
    $keys = Import-PSTermSettings -Root $State.Root
    $add = {
        param([string]$Text, [scriptblock]$Do, [bool]$Enabled = $true, [string]$Key = '')
        $entry = $menu.Items.Add($Text)
        $entry.Enabled = $Enabled
        if ($Key) { $entry.ShortcutKeyDisplayString = $Key }
        $entry.Add_Click($Do)
    }
    & $add 'Copy' { $Terminal.CopySelection(); $Terminal.ClearSelection() }.GetNewClosure() $Terminal.HasSelection 'Ctrl+Shift+C'
    & $add 'Paste' { $Terminal.PasteClipboard() }.GetNewClosure() ([System.Windows.Forms.Clipboard]::ContainsText()) 'Ctrl+Shift+V'
    & $add 'Copy and paste' { $text = $Terminal.GetSelectedText(); $Terminal.CopySelection(); $Terminal.ClearSelection(); if ($text) { $Terminal.PasteText($text) } }.GetNewClosure() $Terminal.HasSelection
    [void]$menu.Items.Add((New-Object System.Windows.Forms.ToolStripSeparator))
    & $add 'Select all' { $Terminal.SelectAll() }.GetNewClosure()
    & $add 'Find...' { Show-PSTermFind -State $State }.GetNewClosure() $true (Get-PSTermKeyText -Settings $keys -Action find)
    & $add 'Clear scrollback' { $Terminal.ClearScrollback() }.GetNewClosure() $true (Get-PSTermKeyText -Settings $keys -Action clearscrollback)
    $shown = @($State.Tabs | Where-Object { [object]::ReferenceEquals($_.Control, $Terminal) })[0]
    if ($shown) {
        # What was right-clicked: the command there, when it printed something.
        $command = $Terminal.CommandAt($Terminal.PointToClient($Location))
        if ($command -and $Terminal.GetCommandOutput($command)) {
            [void]$menu.Items.Add((New-Object System.Windows.Forms.ToolStripSeparator))
            & $add "Copy output of $((Format-PSTermCommandName -Command $command) -replace '&', '&&')" { Copy-PSTermCommandOutput -State $State -Tab $shown -Command $command }.GetNewClosure()
            if ($command.When -ne [datetime]::MinValue) { & $add "Ran at $($command.When.ToString('HH:mm:ss', [System.Globalization.CultureInfo]::InvariantCulture))" {} $false }
        }
        [void]$menu.Items.Add((New-Object System.Windows.Forms.ToolStripSeparator))
        foreach ($entry in (Get-PSTermLogEntries -State $State -Tab $shown)) { & $add $entry.Text $entry.Action $entry.Enabled }
        Add-PSTermSerialSubmenu -State $State -Tab $shown -Menu $menu
        [void]$menu.Items.Add((New-Object System.Windows.Forms.ToolStripSeparator))
        foreach ($entry in (Get-PSTermWatchEntries -State $State -Tab $shown)) { & $add $entry.Text $entry.Action; $menu.Items[$menu.Items.Count - 1].Checked = $entry.Checked }
        & $add 'Show line times' { Switch-PSTermLineTimes -State $State }.GetNewClosure()
        $menu.Items[$menu.Items.Count - 1].Checked = [bool]$keys.showLineTimes
    }
    $menu.Add_Closed({ $Terminal.Focus() | Out-Null }.GetNewClosure())
    $menu.Show($Location)
}

function Update-PSTermTerminalOptions {
    <# After Settings is saved: what the open terminals take from it (mouse, width). #>
    param([Parameter(Mandatory)]$State)
    $settings = Import-PSTermSettings -Root $State.Root
    foreach ($tab in @($State.Tabs)) {
        if (-not $tab -or -not $tab.Control) { continue }
        Set-PSTermMouseOptions -State $State -Terminal $tab.Control -Settings $settings
        $look = Get-PSTermTerminalLook -Store $State.Store -Profile $tab.Profile -Settings $settings
        $tab.Control.FixedColumns = [int]$look.Columns
    }
}

function Get-PSTermActivityCount {
    <# How many tabs have printed something nobody has looked at yet. #>
    param([Parameter(Mandatory)]$State)
    @($State.Tabs | Where-Object { $_ -and $_.PSObject.Properties['Item'] -and $_.Item -and $_.Item.Activity }).Count
}

function Update-PSTermWindowTitle {
    <# Put the number of tabs with unseen output in front of the window title, as "(2) ...", where the taskbar shows it. #>
    param([Parameter(Mandatory)]$State)
    $form = $(if ($State -is [System.Collections.IDictionary]) { $State['Form'] } elseif ($State.PSObject.Properties['Form']) { $State.Form } else { $null })
    if (-not $form) { return }
    $plain = $form.Text -replace '^\(\d+\) ', ''
    $count = Get-PSTermActivityCount -State $State
    $text = $(if ($count -gt 0) { "($count) $plain" } else { $plain })
    if ($form.Text -ne $text) { $form.Text = $text }
}

function Complete-PSTermTab {
    param($State, $Tab, [string]$Reason, $ExitCode)

    # A session that ends before it ever connected failed; one that ends afterwards
    # was disconnected. The dot tells them apart.
    # (A clean exit before a prompt was recognised is a session that did its work.)
    $neverConnected = ($Tab.Item.State -eq [PSTerm.Render.TabState]::Connecting) -and -not ($null -ne $ExitCode -and [int]$ExitCode -eq 0)
    $Tab.Closed = $true
    $Tab.Item.State = if ($neverConnected) { [PSTerm.Render.TabState]::Failed } else { [PSTerm.Render.TabState]::Disconnected }

    $note = if ($Reason) { "Session ended: $Reason" }
            elseif ($null -ne $ExitCode -and $ExitCode -ne 0) { "Session ended (exit code $ExitCode)" }
            else { 'Session ended.' }

    # ssh that found no algorithm in common with the device: offer exactly what the device speaks, and try again.
    # (ssh exits with 255 when it fails, before the login or after it)
    if (($neverConnected -or $ExitCode -eq 255) -and (Invoke-PSTermSshNegotiationHelp -State $State -Tab $Tab)) {
        try { $Tab.Control.Feed("`r`n`r`n  --- $note Trying again with the algorithms you allowed. ---`r`n") } catch { }
        $State.TabStrip.Invalidate()
        Update-PSTermStatus -State $State
        Start-PSTermAutoReconnect -State $State -Tab $Tab -Attempt 1 -DelaySeconds 1
        return
    }

    # The device's key is not the remembered one (replaced, reset): show both and offer to forget the old one.
    if (($neverConnected -or $ExitCode -eq 255) -and (Invoke-PSTermHostKeyChangedHelp -State $State -Tab $Tab)) {
        try { $Tab.Control.Feed("`r`n`r`n  --- $note The old host key was forgotten; connecting again. ---`r`n") } catch { }
        $State.TabStrip.Invalidate()
        Update-PSTermStatus -State $State
        Start-PSTermAutoReconnect -State $State -Tab $Tab -Attempt 1 -DelaySeconds 1
        return
    }

    # A refused login and a connection that was never made look like any other end unless it is said.
    $level = 'Info'
    if ($Tab.Profile.type -eq 'SSH' -and $neverConnected -and -not $Tab.AuthFailed -and
        (Get-PSTermTabScreenText -Control $Tab.Control -Lines 15) -match $script:PSTermAuthFailedPattern) { $Tab.AuthFailed = $true }
    if ($Tab.AuthFailed) {
        $note = 'The device refused the login: check the user name and password.'
        $level = 'Danger'
    }
    elseif ($neverConnected) {
        $note = $(if ($Reason) { "Could not connect: $Reason" } else { 'Could not connect. The lines above say why.' })
        $level = 'Danger'
    }

    $uptime = $(if ($Tab.ConnectedAt) { ([DateTime]::UtcNow - $Tab.ConnectedAt).TotalSeconds } else { 0 })
    $decision = Get-PSTermReconnectDecision -Profile $Tab.Profile -Attempt $Tab.ReconnectAttempt -UptimeSeconds $uptime -NeverConnected $neverConnected `
        -ExitCode $ExitCode -AuthFailed $Tab.AuthFailed -LastCommand $Tab.LastCommand
    $Tab.ConnectedAt = $null

    if ($decision.Reconnect) {
        try { $Tab.Control.Feed("`r`n`r`n  --- $note Reconnecting in $($decision.DelaySeconds) s (attempt $($decision.Attempt) of $($decision.Of)). Close the tab (Ctrl+Shift+W) to give up. ---`r`n") } catch { }
    }
    else {
        $why = $(if ($Tab.Profile.autoReconnect -and $decision.Why) { " $($decision.Why)" } else { '' })
        try { $Tab.Control.Feed("`r`n`r`n  --- $note$why Press Ctrl+Shift+R to reconnect, Ctrl+Shift+W to close. ---`r`n") } catch { }
    }

    $State.TabStrip.Invalidate()
    Update-PSTermStatus -State $State
    if ([object]::ReferenceEquals((Get-PSTermActiveTab -State $State), $Tab)) { Set-PSTermStatusMessage -State $State -Message $note -Level $level -Tab $Tab }
    else { Set-PSTermStatusMessage -State $State -Message "$($Tab.Item.Title): $note" -Level $level }
    Update-PSTermPortMarks -State $State

    if ($decision.Reconnect) { Start-PSTermAutoReconnect -State $State -Tab $Tab -Attempt $decision.Attempt -DelaySeconds $decision.DelaySeconds }
}

function Start-PSTermAutoReconnect {
    <#
    .SYNOPSIS
        Wait, then open the same tab's connection again in place (the scrollback stays).
    #>
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)]$Tab, [int]$Attempt, [int]$DelaySeconds)

    $Tab.ReconnectAttempt = $Attempt
    if ($Tab.ReconnectTimer) { try { $Tab.ReconnectTimer.Stop(); $Tab.ReconnectTimer.Dispose() } catch { } }

    $timer = New-Object System.Windows.Forms.Timer
    $timer.Interval = [Math]::Max(1, $DelaySeconds) * 1000
    $timer.Add_Tick({
        $timer.Stop()
        $timer.Dispose()
        $Tab.ReconnectTimer = $null
        # The tab may have been closed, or reconnected by hand, while waiting.
        if (-not $State.Tabs.Contains($Tab) -or -not $Tab.Closed) { return }

        $Tab.Closed = $false
        $Tab.AuthFailed = $false
        $Tab.AutoInputStarted = $false
        $Tab.Item.State = [PSTerm.Render.TabState]::Connecting
        $State.TabStrip.Invalidate()
        if ($Tab.Session) { try { $Tab.Session.Dispose() } catch { } }
        if ($Tab.Logger) { try { $Tab.Logger.Close() } catch { } }
        $Tab.Session = $null; $Tab.Logger = $null
        try { $Tab.Control.Terminal.ResetRemoteModes() } catch { }
        try { $Tab.Control.Feed("`r`n  --- Reconnecting (attempt $Attempt of 12)... ---`r`n") } catch { }
        Update-PSTermStatus -State $State
        Start-PSTermConnection -State $State -Tab $Tab
        Update-PSTermPortMarks -State $State
    }.GetNewClosure())
    $Tab.ReconnectTimer = $timer
    $timer.Start()
}

function Restart-PSTermTab {
    <#
    .SYNOPSIS
        Reconnect the active tab using the same profile.
    #>
    param([Parameter(Mandatory)]$State, [int]$Index = -1)

    $tab = if ($Index -ge 0) { $State.Tabs | Where-Object { $_.Item -eq $State.TabStrip.Items[$Index] } | Select-Object -First 1 } else { Get-PSTermActiveTab -State $State }
    if (-not $tab) { return }

    $profile = $tab.Profile
    if ($tab.AutoPort) { $profile = Copy-PSTermObject -Value $profile; $profile.serial.portName = $script:PSTermAutoPort }
    $temporary = [bool]$tab.Temp
    $position = $State.TabStrip.IndexOf($tab.Item)
    $oldPane = $State.PaneHost.IndexOfPane($tab.Control)
    $activePane = $State.PaneHost.ActivePane
    $group = $tab.Item.Group
    Close-PSTermTab -State $State -Index $position -Force
    $new = New-PSTermSessionTab -State $State -Profile $profile -Temporary:$temporary -BaudRate ([int]$tab.BaudRate) -ManualLog ([string]$tab.ManualLog)

    # The new tab is appended; put it back where the old one was, in the tab row and in the split view.
    $State.TabStrip.MoveItem($State.TabStrip.Count - 1, [Math]::Min($position, $State.TabStrip.Count - 1))
    if ($new) {
        # It stays in its tab group and keeps its colour.
        $new.Item.Group = $group
        Set-PSTermTabMark -State $State -Tab $new -Name $tab.Mark
        if ($oldPane -ge 0) { $State.PaneHost.SetPane($oldPane, $new.Control, $new.Item) }
        $State.PaneHost.ActivePane = $activePane
        Show-PSTermTabContent -State $State
    }
}

# =============================================================================
# Tabs
# =============================================================================

function Get-PSTermActiveTab {
    param([Parameter(Mandatory)]$State)
    $item = $State.TabStrip.SelectedItem
    if (-not $item) { return $null }
    $State.Tabs | Where-Object { $_.Item -eq $item } | Select-Object -First 1
}

function New-PSTermStartPage {
    <#
    .SYNOPSIS
        What the empty terminal area offers while no tab is open: the ways to get a first session.
    #>
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)][double]$Scale)

    $font = New-PSTermFont
    $rowHeight = [int]($font.Height * 1.85)

    $panel = New-Object PSTerm.Render.ThemedPanel
    $panel.Dock = 'Fill'
    $column = New-Object System.Windows.Forms.FlowLayoutPanel
    $column.FlowDirection = 'TopDown'
    $column.WrapContents = $false
    $column.AutoSize = $true
    $column.AutoSizeMode = 'GrowAndShrink'

    $title = New-Object System.Windows.Forms.Label
    $title.Text = 'No session open'
    $title.Font = New-PSTermFont -Relative 1.5
    $title.AutoSize = $true
    $hint = New-Object System.Windows.Forms.Label
    $hint.Text = 'Type where to connect in the Connect to box and press Enter, or double-click a connection in the list.'
    $hint.Tag = 'muted'
    $hint.AutoSize = $true
    $hint.Margin = New-Object System.Windows.Forms.Padding(3, [int](4 * $Scale), 3, [int](14 * $Scale))

    $rows = @(foreach ($i in 0, 1) {
        $row = New-Object System.Windows.Forms.FlowLayoutPanel
        $row.AutoSize = $true
        $row.AutoSizeMode = 'GrowAndShrink'
        $row.WrapContents = $true
        $row.Margin = New-Object System.Windows.Forms.Padding(0)
        $row
    })
    $add = {
        param($row, [string]$text, [scriptblock]$action)
        $button = New-Object System.Windows.Forms.Button
        $button.Text = $text
        $button.Height = $rowHeight
        $button.Width = [System.Windows.Forms.TextRenderer]::MeasureText($text, $font).Width + [int](32 * $Scale)
        $button.Margin = New-Object System.Windows.Forms.Padding(3, 3, [int](6 * $Scale), 3)
        $button.Add_Click($action)
        $row.Controls.Add($button)
        $button
    }.GetNewClosure()
    [void](& $add $rows[0] 'New connection...' { Invoke-PSTermNewConnection -State $State }.GetNewClosure())
    [void](& $add $rows[0] 'Scan network for SSH...' { Show-PSTermNetworkScan -State $State }.GetNewClosure())
    [void](& $add $rows[0] 'Import...' { param($sender, $e) Show-PSTermImportMenu -State $State -Location ($sender.PointToScreen((New-Object System.Drawing.Point(0, $sender.Height)))) }.GetNewClosure())

    $column.Controls.AddRange(@($title, $hint, $rows[0], $rows[1]))
    $panel.Controls.Add($column)

    $centre = {
        $hint.MaximumSize = New-Object System.Drawing.Size([Math]::Max(1, $panel.ClientSize.Width - [int](32 * $Scale)), 0)
        $column.Location = New-Object System.Drawing.Point(
            [Math]::Max([int](8 * $Scale), [int](($panel.ClientSize.Width - $column.Width) / 2)),
            [Math]::Max([int](8 * $Scale), [int](($panel.ClientSize.Height - $column.Height) / 3)))
    }.GetNewClosure()
    $panel.Add_Resize($centre)
    $column.Add_SizeChanged($centre)

    [pscustomobject]@{ Panel = $panel; PortRow = $rows[1]; AddButton = $add; Ports = ''; Centre = $centre }
}

function Set-PSTermStartPageDrop {
    <# Let connections be dragged onto the start page (and what lies on it): they open as tabs. #>
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)]$Control)

    $Control.AllowDrop = $true
    $over = {
        param($sender, $e)
        $e.Effect = $(if ([PSTerm.Render.ThemedTreeView]::DraggedSessions($e.Data)) { [System.Windows.Forms.DragDropEffects]::Copy } else { [System.Windows.Forms.DragDropEffects]::None })
    }
    $Control.Add_DragEnter($over)
    $Control.Add_DragOver($over)
    $Control.Add_DragDrop({
        param($sender, $e)
        $nodes = [PSTerm.Render.ThemedTreeView]::DraggedSessions($e.Data)
        if (-not $nodes) { return }
        $pick = Get-PSTermDropSelection -Nodes $nodes
        $window = $State
        [void]$window.Form.BeginInvoke([System.Action]{ Open-PSTermDroppedSessions -State $window -Pick $pick }.GetNewClosure())
    }.GetNewClosure())
    foreach ($child in $Control.Controls) { Set-PSTermStartPageDrop -State $State -Control $child }
}

function Update-PSTermStartPage {
    <# Shown while there is no tab; the serial ports plugged in right now each get a button. #>
    param([Parameter(Mandatory)]$State)
    if (-not $State.PSObject.Properties['StartPage'] -or -not $State.StartPage) { return }
    $page = $State.StartPage
    $empty = $State.TabStrip.Count -eq 0
    if (-not $empty) { $page.Panel.Visible = $false; return }

    $ports = @($State.DetectedPorts | Where-Object { $_ } | ForEach-Object { [string]$_.PortName })
    $key = $ports -join ','
    if ($key -cne $page.Ports) {
        $page.Ports = $key
        foreach ($old in @($page.PortRow.Controls)) { $page.PortRow.Controls.Remove($old); $old.Dispose() }
        foreach ($port in $ports) {
            $name = $port
            $button = & $page.AddButton $page.PortRow "Open $name" { Open-PSTermDetectedPort -State $State -PortName $name }.GetNewClosure()
            Set-PSTermFormTheme -Control $button -Theme $State.Theme
        }
    }
    $page.Panel.Visible = $true
    $page.Panel.BringToFront()
    & $page.Centre
}

function Show-PSTermTabContent {
    <#
    .SYNOPSIS
        Show the terminal belonging to the selected tab and hide the others.
    .DESCRIPTION
        Hidden terminals stay alive and keep receiving output, so switching back
        to a tab shows everything that arrived while it was in the background.
    #>
    param([Parameter(Mandatory)]$State)

    $active = Get-PSTermActiveTab -State $State
    Update-PSTermPanes -State $State
    if ($active) {
        $active.Control.Focus() | Out-Null
        $active.SeenBytes = [long]$active.Control.BytesFed
        $active.Item.Activity = $false
        $State.TabStrip.Invalidate()
    }
    Update-PSTermStatus -State $State
    Update-PSTermWorkspaceRows -State $State
    Update-PSTermExportChoice -State $State
}

# =============================================================================
# Split view
# =============================================================================

function Get-PSTermPaneTab {
    <# The tab shown in one pane of the split view, or nothing. #>
    param([Parameter(Mandatory)]$State, [int]$Index)
    $panes = @($State.Panes)
    if ($Index -lt 0 -or $Index -ge $panes.Count) { return $null }
    $panes[$Index]
}

function Update-PSTermPanes {
    <#
    .SYNOPSIS
        Decide which tab each pane of the split view shows.
    .DESCRIPTION
        The selected tab goes into the active pane, or, when it is on screen already, its pane becomes the
        active one (when the active pane is empty it moves there instead). The other panes keep their tabs,
        and an empty pane takes the first tab that is not on screen, in tab order. With one pane this is
        simply: the selected tab is shown.
    #>
    param([Parameter(Mandatory)]$State)

    $paneHost = $State.PaneHost
    if (-not $paneHost) { return }
    $count = $paneHost.PaneCount
    $panes = New-Object object[] $count
    # What each pane shows is what the host holds: panes are added, closed and moved there.
    $shown = @($paneHost.Panes)
    for ($i = 0; $i -lt $count -and $i -lt $shown.Count; $i++) {
        if (-not $shown[$i]) { continue }
        $held = $shown[$i]
        $tab = @($State.Tabs) | Where-Object { [object]::ReferenceEquals($_.Control, $held) } | Select-Object -First 1
        if ($tab) { $panes[$i] = $tab }
    }
    $paneOf = {
        param($tab)
        for ($j = 0; $j -lt $count; $j++) { if ($panes[$j] -and [object]::ReferenceEquals($panes[$j].Item, $tab.Item)) { return $j } }
        -1
    }

    $selected = Get-PSTermActiveTab -State $State
    if ($selected) {
        $activePane = $paneHost.ActivePane
        $at = & $paneOf $selected
        if ($at -lt 0) { $panes[$activePane] = $selected }
        elseif ($at -ne $activePane) {
            if (-not $panes[$activePane]) { $panes[$activePane] = $selected; $panes[$at] = $null }
            else { $paneHost.ActivePane = $at }
        }
    }
    foreach ($item in @($State.TabStrip.Items)) {
        $slot = [Array]::IndexOf($panes, $null)
        if ($slot -lt 0) { break }
        $tab = @($State.Tabs) | Where-Object { $_.Item -eq $item } | Select-Object -First 1
        if ($tab -and (& $paneOf $tab) -lt 0) { $panes[$slot] = $tab }
    }

    $State.Panes = $panes
    $controls = New-Object 'System.Windows.Forms.Control[]' $count
    $items = New-Object 'PSTerm.Render.TabStripItem[]' $count
    for ($i = 0; $i -lt $count; $i++) { if ($panes[$i]) { $controls[$i] = $panes[$i].Control; $items[$i] = $panes[$i].Item } }
    $paneHost.SetPanes($controls, $items)
}

function Get-PSTermPaneLayouts {
    <# The ready-made layouts of the split view: name (as PaneTree reads it), menu text, tooltip. #>
    ,@('Single', 'One tab', 'Show one tab at a time.')
    ,@('Columns', 'Two side by side', 'Show two tabs next to each other.')
    ,@('Rows', 'Two, one above the other', 'Show two tabs, one above the other: for long lines.')
    ,@('Grid', 'Four', 'Show four tabs at once, one in each quarter.')
    ,@('Columns3', 'Three side by side', 'Show three tabs next to each other.')
    ,@('Rows3', 'Three, one above the other', 'Show three tabs, one above the other.')
    ,@('MainLeft', 'One large, two small', 'One large pane on the left and two small ones above each other on the right.')
    ,@('MainTop', 'One wide, two below', 'One wide pane on top and two next to each other below.')
    ,@('Grid6', 'Six, three by two', 'Show six tabs in two rows of three.')
    ,@('Grid9', 'Nine, three by three', 'Show nine tabs in three rows of three.')
}

function Get-PSTermLayoutSpec {
    <# A layout name or written layout in the one form PaneTree writes it in, or nothing when it cannot be read. #>
    param([string]$Layout)
    $tree = [PSTerm.Layout.PaneTree]::Parse($Layout)
    if ($tree) { $tree.ToSpec() }
}

function Save-PSTermPaneLayout {
    <# Remember the arrangement of the split view for the next start. #>
    param([Parameter(Mandatory)]$State)
    # What is remembered is the arrangement of the standard tabs.
    if (Get-PSTermWorkspaceId -State $State) { return }
    $spec = [string]$State.PaneHost.LayoutSpec
    $settings = Import-PSTermSettings -Root $State.Root
    if ((Get-PSTermLayoutSpec -Layout ([string]$settings.paneLayout)) -ne $spec) {
        $settings.paneLayout = $spec
        Save-PSTermSettings -Root $State.Root -Settings $settings
    }
}

function Set-PSTermPaneLayout {
    <# Arrange the split view as a ready-made layout (or a written one); remembered for the next start. #>
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)][string]$Layout, [switch]$NoSave)

    $spec = Get-PSTermLayoutSpec -Layout $Layout
    if (-not $spec) { throw "'$Layout' is not a layout." }
    $State.PaneHost.LayoutSpec = $spec
    Show-PSTermTabContent -State $State
    $State.TabStrip.GatherShown()
    if ($NoSave) { return }
    Save-PSTermPaneLayout -State $State
}

function Add-PSTermSplitPane {
    <# Make room for one more pane beside a pane (the active one unless -Index says which). It fills with the next tab not on screen. #>
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)][ValidateSet('Left', 'Right', 'Top', 'Bottom')][string]$Edge, [int]$Index = -1)
    $paneHost = $State.PaneHost
    if ($Index -lt 0) { $Index = $paneHost.ActivePane }
    if (-not $paneHost.SplitPane($Index, [PSTerm.Layout.DockEdge]$Edge)) {
        Set-PSTermStatusMessage -State $State -Message "No more than $([PSTerm.Layout.PaneTree]::MaxPanes) panes."
    }
}

function Remove-PSTermPane {
    <# Take a pane out of the split view. The session in it stays open as a tab. #>
    param([Parameter(Mandatory)]$State, [int]$Index = -1)
    $paneHost = $State.PaneHost
    if ($Index -lt 0) { $Index = $paneHost.ActivePane }
    [void]$paneHost.ClosePane($Index)
}

function Select-PSTermPaneToward {
    <# Bring the tab in the pane next to the active one, in a direction, forward. #>
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)][ValidateSet('Left', 'Right', 'Top', 'Bottom')][string]$Direction)
    $paneHost = $State.PaneHost
    $index = $paneHost.NeighbourOf($paneHost.ActivePane, [PSTerm.Layout.DockEdge]$Direction)
    if ($index -lt 0) { return }
    $tab = Get-PSTermPaneTab -State $State -Index $index
    $paneHost.ActivePane = $index
    if (-not $tab) { $paneHost.Invalidate(); return }
    $position = $State.TabStrip.IndexOf($tab.Item)
    if ($State.TabStrip.SelectedIndex -ne $position) { $State.TabStrip.SelectedIndex = $position }
    else { Show-PSTermTabContent -State $State }
}

function New-PSTermLayoutImage {
    <# A small picture of a layout for its menu entry: the panes as boxes. #>
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)][string]$Spec)
    $tree = [PSTerm.Layout.PaneTree]::Parse($Spec)
    $scale = [double][PSTerm.Render.NativeTheme]::GetScale($State.Form.Font)
    $width = [int][Math]::Round(30 * $scale); $height = [int][Math]::Round(20 * $scale)
    $bitmap = New-Object System.Drawing.Bitmap $width, $height
    $g = [System.Drawing.Graphics]::FromImage($bitmap)
    try {
        $gap = [Math]::Max(2, [int][Math]::Round(2 * $scale))
        $result = $tree.Layout((New-Object PSTerm.Layout.PaneRect 0, 0, $width, $height), $gap)
        $brush = New-Object System.Drawing.SolidBrush ([System.Drawing.Color]::FromArgb(190, $State.Theme.Text))
        try {
            foreach ($r in $result.Bounds) { $g.FillRectangle($brush, $r.X, $r.Y, $r.Width, $r.Height) }
        }
        finally { $brush.Dispose() }
    }
    finally { $g.Dispose() }
    $bitmap
}

function Select-PSTermNextPane {
    <# Bring the tab in the next pane of the split view forward (the next one that shows a tab). #>
    param([Parameter(Mandatory)]$State, [int]$Delta = 1)

    $paneHost = $State.PaneHost
    $count = $paneHost.PaneCount
    if ($count -lt 2) { return }
    for ($step = 1; $step -le $count; $step++) {
        $index = (($paneHost.ActivePane + $Delta * $step) % $count + $count) % $count
        $tab = Get-PSTermPaneTab -State $State -Index $index
        if (-not $tab) { continue }
        $paneHost.ActivePane = $index
        $position = $State.TabStrip.IndexOf($tab.Item)
        if ($State.TabStrip.SelectedIndex -ne $position) { $State.TabStrip.SelectedIndex = $position }
        else { Show-PSTermTabContent -State $State }
        return
    }
}

function Add-PSTermLayoutItems {
    <# The layouts, the one in use ticked, then the ways to change this one, into a menu or submenu's items. #>
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)]$Items, [int]$PaneIndex = -1)

    $paneHost = $State.PaneHost
    if ($PaneIndex -lt 0) { $PaneIndex = $paneHost.ActivePane }
    $current = [string]$paneHost.LayoutSpec
    foreach ($entry in @(Get-PSTermPaneLayouts)) {
        $one = $entry
        $item = $Items.Add([string]$one[1])
        $item.ToolTipText = [string]$one[2]
        $spec = Get-PSTermLayoutSpec -Layout ([string]$one[0])
        $item.Checked = ($current -eq $spec)
        try { $item.Image = New-PSTermLayoutImage -State $State -Spec $spec } catch { }
        $item.Add_Click({ Set-PSTermPaneLayout -State $State -Layout ([string]$one[0]) }.GetNewClosure())
    }
    [void]$Items.Add('-')
    $more = ($paneHost.PaneCount -lt [PSTerm.Layout.PaneTree]::MaxPanes)
    $right = $Items.Add('Split pane right')
    $right.ToolTipText = 'Make room for one more pane beside this one.'
    $right.Enabled = $more
    $right.Add_Click({ Add-PSTermSplitPane -State $State -Edge Right -Index $PaneIndex }.GetNewClosure())
    $below = $Items.Add('Split pane down')
    $below.ToolTipText = 'Make room for one more pane under this one.'
    $below.Enabled = $more
    $below.Add_Click({ Add-PSTermSplitPane -State $State -Edge Bottom -Index $PaneIndex }.GetNewClosure())
    $close = $Items.Add('Close pane')
    $close.ToolTipText = 'Take this pane out of the view. Its session stays open as a tab.'
    $close.Enabled = ($paneHost.PaneCount -gt 1)
    $close.Add_Click({ Remove-PSTermPane -State $State -Index $PaneIndex }.GetNewClosure())
    $equal = $Items.Add('Equal sizes')
    $equal.ToolTipText = 'Give every pane the same room again. A double-click on a gap does that for the two panes beside it.'
    $equal.Enabled = ($paneHost.PaneCount -gt 1)
    $equal.Add_Click({ $State.PaneHost.EqualisePanes() }.GetNewClosure())
    [void]$Items.Add('-')
    $next = $Items.Add('Next pane')
    $next.ToolTipText = 'Bring the tab in the next pane forward.'
    $next.Enabled = ($paneHost.PaneCount -gt 1)
    $next.Add_Click({ Select-PSTermNextPane -State $State }.GetNewClosure())
}

function Add-PSTermLayoutSubmenu {
    <# A "Layout" entry with the layouts under it, for the tab menu. #>
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)]$Menu, [int]$PaneIndex = -1)

    $layout = $Menu.Items.Add('Layout')
    $layout.ToolTipText = 'Show several tabs at once, and arrange them.'
    $layout.DropDown.Renderer = $Menu.Renderer
    $layout.DropDown.BackColor = $State.Theme.Surface
    $layout.DropDown.ForeColor = $State.Theme.Text
    $layout.DropDown.ShowImageMargin = $true
    Add-PSTermLayoutItems -State $State -Items $layout.DropDownItems -PaneIndex $PaneIndex
}

function Show-PSTermLayoutMenu {
    <# The toolbar's Layout menu. #>
    param([Parameter(Mandatory)]$State, [System.Drawing.Point]$Location)

    $menu = New-PSTermMenu -Theme $State.Theme
    # A picture of each layout, the one in use framed (menus leave the margin out by default).
    $menu.ShowImageMargin = $true
    Add-PSTermLayoutItems -State $State -Items $menu.Items
    # A layout and what is in it are saved together as a workspace.
    [void]$menu.Items.Add('-')
    Add-PSTermWorkspaceSubmenu -State $State -Menu $menu
    $menu.Show($Location)
}

function Close-PSTermTab {
    param(
        [Parameter(Mandatory)]$State,
        [int]$Index = -1,
        [switch]$Force
    )

    if ($Index -lt 0) { $Index = $State.TabStrip.SelectedIndex }
    if ($Index -lt 0 -or $Index -ge $State.TabStrip.Count) { return }

    $item = $State.TabStrip.Items[$Index]
    $tab = $State.Tabs | Where-Object { $_.Item -eq $item } | Select-Object -First 1

    if ($tab -and -not $tab.Closed -and -not $Force) {
        $answer = Show-PSTermMessage -Theme $State.Theme -Owner $State.Form `
            -Title 'Close tab' -Buttons YesNo -YesText 'Close' -NoText 'Keep open' `
            -Message "'$($item.Title)' is still connected. Close it?"
        if ($answer -ne 'Yes') { return }
    }

    if ($tab) { Remove-PSTermSessionTab -State $State -Tab $tab }

    $State.TabStrip.RemoveAt($Index)
    Show-PSTermTabContent -State $State
    Update-PSTermPortMarks -State $State
}

function Remove-PSTermSessionTab {
    <# End a tab's session and take its terminal away. Its place in a tab row is the caller's business. #>
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)]$Tab)

    $Tab.Closed = $true
    if ($Tab.ReconnectTimer) { try { $Tab.ReconnectTimer.Stop(); $Tab.ReconnectTimer.Dispose() } catch { }; $Tab.ReconnectTimer = $null }
    # The window does not wait for the connection to be taken down; the session closes its own log
    # once the transport has delivered the last of it.
    if ($Tab.Session) { try { $Tab.Session.DisposeInBackground() } catch { } }
    elseif ($Tab.Logger) { try { $Tab.Logger.Close() } catch { } }
    if ($Tab.Control.Parent) { $Tab.Control.Parent.Controls.Remove($Tab.Control) }
    $Tab.Control.Dispose()
    [void]$State.Tabs.Remove($Tab)
}

function Close-PSTermTabs {
    <#
    .SYNOPSIS
        Close several tabs after a single confirmation.
    #>
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)][int[]]$Indexes)

    $live = 0
    foreach ($i in $Indexes) {
        $item = $State.TabStrip.Items[$i]
        $tab = $State.Tabs | Where-Object { $_.Item -eq $item } | Select-Object -First 1
        if ($tab -and -not $tab.Closed) { $live++ }
    }
    if ($live -gt 0) {
        $answer = Show-PSTermMessage -Theme $State.Theme -Owner $State.Form -Title 'Close tabs' -Buttons YesNo -YesText 'Close them' -NoText 'Keep open' `
            -Message "$(Format-PSTermCount $live 'session is' 'sessions are') still connected. Close $(if ($live -eq 1) { 'it' } else { 'them' })?"
        if ($answer -ne 'Yes') { return }
    }
    foreach ($i in ($Indexes | Sort-Object -Descending)) { Close-PSTermTab -State $State -Index $i -Force }
}

function Show-PSTermTabContext {
    param([Parameter(Mandatory)]$State, [int]$Index, [System.Drawing.Point]$Location, [int]$PaneIndex = -1)

    $menu = New-PSTermMenu -Theme $State.Theme
    $count = $State.TabStrip.Count

    if ($Index -lt 0) {
        [void](Add-PSTermMenuItem $menu 'New connection...' { Invoke-PSTermNewConnection -State $State }.GetNewClosure())
        [void](Add-PSTermMenuItem $menu 'Close all tabs' { Close-PSTermTabs -State $State -Indexes @(0..($count - 1)) }.GetNewClosure() 'Close every session.' ($count -gt 0))
        [void]$menu.Items.Add('-')
        Add-PSTermLayoutSubmenu -State $State -Menu $menu -PaneIndex $PaneIndex
        $menu.Show($Location)
        return
    }

    $item = $State.TabStrip.Items[$Index]
    $tab = $State.Tabs | Where-Object { $_.Item -eq $item } | Select-Object -First 1
    if (-not $tab) { return }

    $keys = Import-PSTermSettings -Root $State.Root
    (Add-PSTermMenuItem $menu 'Reconnect' { Restart-PSTermTab -State $State -Index $Index }.GetNewClosure() 'Close this session and connect again with the same settings.').ShortcutKeyDisplayString = Get-PSTermKeyText -Settings $keys -Action reconnect
    [void](Add-PSTermMenuItem $menu 'Duplicate tab' { [void](New-PSTermSessionTab -State $State -Profile $tab.Profile -Temporary:([bool]$tab.Temp)) }.GetNewClosure() 'Open another session to the same device.')
    [void](Add-PSTermMenuItem $menu 'Rename tab...' { Invoke-PSTermRenameTab -State $State -Tab $tab }.GetNewClosure() 'Change this tab''s title. The connection keeps its name.')
    Add-PSTermTabGroupMenu -State $State -Menu $menu -Item $item

    $mark = $menu.Items.Add('Tab color')
    $mark.ToolTipText = 'Color the tab to flag how important it is.'
    $mark.DropDown.Renderer = $menu.Renderer
    $mark.DropDown.BackColor = $State.Theme.Surface
    $mark.DropDown.ForeColor = $State.Theme.Text
    $none = $mark.DropDownItems.Add('No color')
    $none.Add_Click({ Set-PSTermTabMark -State $State -Tab $tab -Name '' }.GetNewClosure())
    foreach ($name in $script:PSTermMarkColours.Keys) {
        $colourName = $name
        $entry = $mark.DropDownItems.Add((Get-PSTermMarkLabel -Name $colourName))
        $swatch = New-Object System.Drawing.Bitmap(14, 14)
        $g = [System.Drawing.Graphics]::FromImage($swatch)
        $g.Clear($script:PSTermMarkColours[$colourName]); $g.Dispose()
        $entry.Image = $swatch
        $entry.Checked = ($tab.Mark -eq $colourName)
        $entry.Add_Click({ Set-PSTermTabMark -State $State -Tab $tab -Name $colourName }.GetNewClosure())
    }
    [void]$mark.DropDownItems.Add('-')
    $custom = $mark.DropDownItems.Add('Custom color...')
    $custom.Checked = ($tab.Mark -like '#*')
    $custom.Add_Click({
        $start = $(if ($tab.Mark -like '#*') { $tab.Mark } else { '' })
        $value = Show-PSTermColorPicker -State $State -Title 'Tab color' -Value $start
        # Cancelled: nothing changes. An empty answer takes the colour off.
        if ($null -ne $value) { Set-PSTermTabMark -State $State -Tab $tab -Name $value }
    }.GetNewClosure())
    $saved = $(if (-not $tab.Temp) { Get-PSTermProfileById -Store $State.Store -Id ([string]$tab.Profile.id) })
    if ($saved) {
        [void]$mark.DropDownItems.Add('-')
        $keep = $mark.DropDownItems.Add('Also for new tabs of this connection')
        $keep.ToolTipText = 'Save this tab''s color, or none, with the connection. Without this it stays on this tab.'
        $keep.Checked = ($tab.Mark -and $tab.Mark -eq [string]$saved.mark)
        $keep.Enabled = [bool]($tab.Mark -or [string]$saved.mark)
        $name = $(if ($keep.Checked) { '' } else { $tab.Mark })
        $keep.Add_Click({ Set-PSTermConnectionMark -State $State -Tab $tab -Name $name }.GetNewClosure())
    }

    Add-PSTermSerialSubmenu -State $State -Tab $tab -Menu $menu
    foreach ($entry in (Get-PSTermWatchEntries -State $State -Tab $tab)) { (Add-PSTermMenuItem $menu $entry.Text $entry.Action).Checked = $entry.Checked }

    [void]$menu.Items.Add('-')
    [void](Add-PSTermMenuItem $menu 'Clear scrollback' { $tab.Control.ClearScrollback() }.GetNewClosure())
    foreach ($entry in (Get-PSTermLogEntries -State $State -Tab $tab)) { [void](Add-PSTermMenuItem $menu $entry.Text $entry.Action '' $entry.Enabled) }
    [void](Add-PSTermMenuItem $menu 'Edit connection...' {
        $stored = Get-PSTermProfileById -Store $State.Store -Id ([string]$tab.Profile.id)
        if ($stored) { [void](Invoke-PSTermEditProfile -State $State -Profile $stored) }
    }.GetNewClosure() 'Change the saved settings. They apply the next time you connect.' (-not $tab.Temp))
    [void]$menu.Items.Add('-')
    (Add-PSTermMenuItem $menu 'Close' { Close-PSTermTab -State $State -Index $Index }.GetNewClosure()).ShortcutKeyDisplayString = Get-PSTermKeyText -Settings $keys -Action closetab
    [void](Add-PSTermMenuItem $menu 'Close other tabs' {
        Close-PSTermTabs -State $State -Indexes @(0..($count - 1) | Where-Object { $_ -ne $Index })
    }.GetNewClosure() '' ($count -gt 1))
    [void](Add-PSTermMenuItem $menu 'Close tabs to right' {
        Close-PSTermTabs -State $State -Indexes @(($Index + 1)..($count - 1))
    }.GetNewClosure() '' ($Index -lt ($count - 1)))
    [void]$menu.Items.Add('-')
    Add-PSTermLayoutSubmenu -State $State -Menu $menu -PaneIndex $PaneIndex
    $menu.Show($Location)
}

function Set-PSTermTabMark {
    <# Colour this one tab. The connection keeps its own colour, which new tabs of it get. #>
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)]$Tab, [string]$Name)

    $Tab.Item.Mark = Get-PSTermMarkColour -Name $Name
    $Tab.Mark = $Name
    $State.TabStrip.Invalidate()
}

function Set-PSTermConnectionMark {
    <# Save a colour, or none, with the tab's connection: new tabs of it start with it. #>
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)]$Tab, [string]$Name)

    $Tab.Profile.mark = $Name
    $stored = Get-PSTermProfileById -Store $State.Store -Id ([string]$Tab.Profile.id)
    if ($stored) { $stored.mark = $Name; Save-PSTermProfiles -Root $State.Root -Store $State.Store }
}

function Invoke-PSTermRenameTab {
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)]$Tab)
    $answer = Show-PSTermInputDialog -State $State -Title 'Rename tab' -Prompt 'Title for this tab:' -Value ([string]$Tab.Item.Title)
    if (-not $answer -or -not $answer.Value.Trim()) { return }
    $Tab.Item.Title = $answer.Value.Trim()
    $Tab.CustomTitle = $true
    $State.TabStrip.Invalidate()
    Update-PSTermStatus -State $State
}

# =============================================================================
# Tab groups
# =============================================================================
# As a browser's tab groups: tabs are put in a named, coloured group that stands in the row as one run behind a
# chip with the name. A click on the chip folds the tabs away. The groups are kept with the open sessions.

$script:PSTermGroupColours = [ordered]@{
    Blue   = [System.Drawing.Color]::FromArgb(91, 174, 255)
    Green  = [System.Drawing.Color]::FromArgb(76, 195, 138)
    Orange = [System.Drawing.Color]::FromArgb(245, 164, 66)
    Purple = [System.Drawing.Color]::FromArgb(167, 139, 250)
    Red    = [System.Drawing.Color]::FromArgb(242, 107, 107)
    Teal   = [System.Drawing.Color]::FromArgb(45, 212, 191)
    Pink   = [System.Drawing.Color]::FromArgb(244, 114, 182)
    Yellow = [System.Drawing.Color]::FromArgb(229, 192, 58)
}

function Get-PSTermNextGroupColour {
    <# The first colour no group has, then the colours again from the start. #>
    param([Parameter(Mandatory)]$State)
    $used = @($State.TabStrip.Groups | ForEach-Object { $_.Colour.ToArgb() })
    foreach ($colour in $script:PSTermGroupColours.Values) { if ($colour.ToArgb() -notin $used) { return $colour } }
    @($script:PSTermGroupColours.Values)[@($State.TabStrip.Groups).Count % $script:PSTermGroupColours.Count]
}

function Get-PSTermGroupColourName {
    param([System.Drawing.Color]$Colour)
    foreach ($name in $script:PSTermGroupColours.Keys) { if ($script:PSTermGroupColours[$name].ToArgb() -eq $Colour.ToArgb()) { return $name } }
    ''
}

function New-PSTermTabGroup {
    <# Put these tabs (their strip items) in a group of their own. #>
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)]$Items, [string]$Title = '', $Colour)
    if (-not $Colour) { $Colour = Get-PSTermNextGroupColour -State $State }
    $group = $State.TabStrip.CreateGroup([PSTerm.Render.TabStripItem[]]@($Items), $Title, $Colour)
    $State.TabStrip.Invalidate()
    $group
}

function Invoke-PSTermNewTabGroup {
    <# Ask for a name and put a tab in a group of its own. #>
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)]$Item)
    $answer = Show-PSTermInputDialog -State $State -Title 'New tab group' -Prompt 'Group name (may stay empty):' -Tip 'The tabs of a group stand together in the row, behind their name and under a line of the group''s color. Dropping one tab on another also makes a group.'
    if (-not $answer) { return }
    [void](New-PSTermTabGroup -State $State -Items @($Item) -Title $answer.Value.Trim())
}

function Invoke-PSTermRenameTabGroup {
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)]$Group)
    $answer = Show-PSTermInputDialog -State $State -Title 'Rename group' -Prompt 'Group name:' -Value ([string]$Group.Title)
    if (-not $answer) { return }
    $Group.Title = $answer.Value.Trim()
    $State.TabStrip.Invalidate()
}

function Close-PSTermTabGroup {
    <# Close every tab of a group, after one question when sessions are live. #>
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)]$Group)
    $indexes = @($State.TabStrip.ItemsOf($Group) | ForEach-Object { $State.TabStrip.IndexOf($_) } | Where-Object { $_ -ge 0 })
    if ($indexes.Count -gt 0) { Close-PSTermTabs -State $State -Indexes $indexes }
}

function Add-PSTermGroupSwatchItems {
    <# Colour entries (with a swatch each) in a menu, checking the colour the group has. #>
    param([Parameter(Mandatory)]$Parent, [Parameter(Mandatory)]$Menu, [Parameter(Mandatory)]$Theme, [Parameter(Mandatory)][scriptblock]$OnPick, $Current, $State)
    $Parent.DropDown.Renderer = $Menu.Renderer
    $Parent.DropDown.BackColor = $Theme.Surface
    $Parent.DropDown.ForeColor = $Theme.Text
    foreach ($name in $script:PSTermGroupColours.Keys) {
        $colourName = $name
        $colour = $script:PSTermGroupColours[$colourName]
        $entry = $Parent.DropDownItems.Add($colourName)
        $swatch = New-Object System.Drawing.Bitmap(14, 14)
        $g = [System.Drawing.Graphics]::FromImage($swatch)
        $g.Clear($colour); $g.Dispose()
        $entry.Image = $swatch
        if ($Current -and $Current.ToArgb() -eq $colour.ToArgb()) { $entry.Checked = $true }
        $entry.Add_Click({ & $OnPick $colour }.GetNewClosure())
    }
    if ($State) {
        [void]$Parent.DropDownItems.Add('-')
        $custom = $Parent.DropDownItems.Add('Custom color...')
        if ($Current -and -not (Get-PSTermGroupColourName -Colour $Current)) { $custom.Checked = $true }
        $custom.Add_Click({
            $start = $(if ($Current) { '#{0:X2}{1:X2}{2:X2}' -f $Current.R, $Current.G, $Current.B } else { '' })
            $value = Show-PSTermColorPicker -State $State -Title 'Group color' -Value $start
            if ($value) { & $OnPick ([PSTerm.Render.TerminalPalette]::ColorFromHex($value)) }
        }.GetNewClosure())
    }
}

function Add-PSTermTabGroupMenu {
    <# "Tab group" in a tab's menu: a new group, an existing one, or out of its group. #>
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)]$Menu, [Parameter(Mandatory)]$Item)

    $parent = $Menu.Items.Add('Tab group')
    $parent.ToolTipText = 'Put this tab in a named, colored group that can be collapsed.'
    $parent.DropDown.Renderer = $Menu.Renderer
    $parent.DropDown.BackColor = $State.Theme.Surface
    $parent.DropDown.ForeColor = $State.Theme.Text
    $new = $parent.DropDownItems.Add('New group...')
    $new.Add_Click({ Invoke-PSTermNewTabGroup -State $State -Item $Item }.GetNewClosure())
    $groups = @($State.TabStrip.Groups)
    if ($groups.Count -gt 0) { [void]$parent.DropDownItems.Add('-') }
    foreach ($group in $groups) {
        $target = $group
        $label = $(if ($target.Title) { [string]$target.Title } else { "Unnamed ($(@((Get-PSTermGroupColourName -Colour $target.Colour), 'custom color') | Where-Object { $_ } | Select-Object -First 1))" })
        $entry = $parent.DropDownItems.Add($label)
        $swatch = New-Object System.Drawing.Bitmap(14, 14)
        $g = [System.Drawing.Graphics]::FromImage($swatch)
        $g.Clear($target.Colour); $g.Dispose()
        $entry.Image = $swatch
        $entry.Checked = [object]::ReferenceEquals($Item.Group, $target)
        $entry.Add_Click({ $State.TabStrip.AddToGroup($Item, $target) }.GetNewClosure())
    }
    if ($Item.Group) {
        [void]$parent.DropDownItems.Add('-')
        $out = $parent.DropDownItems.Add('Remove from group')
        $out.Add_Click({ $State.TabStrip.RemoveFromGroup($Item) }.GetNewClosure())
    }
}

function Show-PSTermGroupContext {
    <# The menu of a group's chip. #>
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)]$Group, [System.Drawing.Point]$Location)

    $menu = New-PSTermMenu -Theme $State.Theme
    [void](Add-PSTermMenuItem $menu $(if ($Group.Collapsed) { 'Expand group' } else { 'Collapse group' }) { $State.TabStrip.SetCollapsed($Group, -not $Group.Collapsed) }.GetNewClosure())
    [void](Add-PSTermMenuItem $menu 'Rename group...' { Invoke-PSTermRenameTabGroup -State $State -Group $Group }.GetNewClosure())
    $colour = $menu.Items.Add('Color')
    Add-PSTermGroupSwatchItems -Parent $colour -Menu $menu -Theme $State.Theme -Current $Group.Colour -State $State -OnPick { param($picked) $Group.Colour = $picked; $State.TabStrip.Invalidate() }.GetNewClosure()
    [void]$menu.Items.Add('-')
    [void](Add-PSTermMenuItem $menu 'Ungroup' { $State.TabStrip.Ungroup($Group) }.GetNewClosure() 'Take the tabs out of the group. They stay open.')
    [void](Add-PSTermMenuItem $menu 'Close group' { Close-PSTermTabGroup -State $State -Group $Group }.GetNewClosure() 'Close every tab of the group.')
    $menu.Show($Location)
}

# =============================================================================
# Connections dragged in from the session list
# =============================================================================

function Get-PSTermDropSelection {
    <#
    .SYNOPSIS
        The connections in the rows dragged out of the session list (a folder brings the ones inside it, at
        any depth), and the folder's name when one folder is all that was dragged.
    #>
    param([Parameter(Mandatory)]$Nodes)

    $ids = New-Object System.Collections.Generic.List[string]
    $seen = New-Object 'System.Collections.Generic.HashSet[string]'
    $folders = 0
    $direct = 0
    $name = ''
    foreach ($node in @($Nodes)) {
        $tag = [string]$node.Tag
        if ($tag.StartsWith('p:')) {
            $direct++
            if ($seen.Add($tag.Substring(2))) { $ids.Add($tag.Substring(2)) }
        }
        elseif ($tag.StartsWith('f:')) {
            $folders++
            $name = @(($tag.Substring(2)) -split '[\\/]')[-1]
            foreach ($id in @(Get-PSTermNodeProfileIds -Node $node)) { if ($seen.Add($id)) { $ids.Add($id) } }
        }
    }
    [pscustomobject]@{ Ids = @($ids); GroupName = $(if ($folders -eq 1 -and $direct -eq 0) { $name } else { '' }) }
}

function Move-PSTermTabToPane {
    <# Show a tab in a pane, or beside one (a side of it makes a new pane): what dropping it there means. False when no more panes are allowed. #>
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)]$Tab, [Parameter(Mandatory)][int]$Pane, [Parameter(Mandatory)]$Edge)

    $paneHost = $State.PaneHost
    if ($Edge -eq [PSTerm.Layout.DockEdge]::Centre) {
        $paneHost.SetPane($Pane, $Tab.Control, $Tab.Item)
        $paneHost.ActivePane = $Pane
    }
    elseif (-not $paneHost.SplitPane($Pane, $Edge, $Tab.Control, $Tab.Item)) {
        Set-PSTermStatusMessage -State $State -Message "No more than $([PSTerm.Layout.PaneTree]::MaxPanes) panes."
        return $false
    }
    $position = $State.TabStrip.IndexOf($Tab.Item)
    if ($State.TabStrip.SelectedIndex -ne $position) { $State.TabStrip.SelectedIndex = $position }
    else { Show-PSTermTabContent -State $State }
    $State.TabStrip.GatherShown()
    Save-PSTermPaneLayout -State $State
    $true
}

function Open-PSTermDroppedSessions {
    <#
    .SYNOPSIS
        Open what was dragged from the session list and let go over the tab row (-Index: before the tab at
        that place) or over a pane (-Pane and -Edge: the pane, and the side of it or its middle).
    .DESCRIPTION
        Each connection gets a tab. The first is the one that is put where it was dropped; a single folder
        opens as a tab group named after it.
    #>
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)]$Pick, [int]$Index = -1, [int]$Pane = -1, $Edge = [PSTerm.Layout.DockEdge]::Centre,
        # Over the tab row: the group the tabs go into, or the tab they make a group with.
        $Group, $With)

    $ids = @($Pick.Ids | Where-Object { Get-PSTermProfileById -Store $State.Store -Id $_ })
    if ($ids.Count -eq 0) { return }
    if ($ids.Count -gt 10) {
        $answer = Show-PSTermMessage -Theme $State.Theme -Owner $State.Form -Title 'Connect' -Buttons YesNo -YesText "Open $($ids.Count)" -NoText 'Cancel' -Level Warning `
            -Message "Open $($ids.Count) connections at once?`r`n`r`nEach gets a tab of its own and logs in."
        if ($answer -ne 'Yes') { return }
    }

    $strip = $State.TabStrip
    $first = $strip.Count
    # The tab they go before, taken before the new ones are in the row.
    $before = $(if ($Index -ge 0 -and $Index -lt $first) { $strip.Items[$Index] })
    $made = New-Object System.Collections.Generic.List[object]
    # The first connection is opened last: a new tab is shown at once, in the pane that is active, so the one
    # opened last is what is on screen, and it is the one that is put where it was dropped.
    $order = $(if ($ids.Count -eq 1) { @($ids[0]) } else { @($ids[1..($ids.Count - 1)]) + @($ids[0]) })
    foreach ($id in $order) {
        $profile = Get-PSTermProfileById -Store $State.Store -Id $id
        if (-not $profile) { continue }
        [void](New-PSTermSessionTab -State $State -Profile $profile)
        $made.Add($State.Tabs[$State.Tabs.Count - 1])
    }
    if ($made.Count -eq 0) { return }
    # In the order the connections were dragged.
    $tabs = @($made[$made.Count - 1]) + @($made | Select-Object -First ($made.Count - 1))

    if ($Pane -ge 0) { [void](Move-PSTermTabToPane -State $State -Tab $tabs[0] -Pane $Pane -Edge $Edge) }

    $at = $(if ($Index -ge 0) { [Math]::Min($Index, $first) } else { $first })
    for ($j = 0; $j -lt $tabs.Count; $j++) {
        if ($With) { break }
        if ($Group) { $strip.Place($tabs[$j].Item, $before, $Group); continue }
        $from = $strip.IndexOf($tabs[$j].Item)
        if ($from -ge 0) { [void]$strip.MoveItemToPlace($from, $at + $j) }
    }
    if ($With) {
        [void](New-PSTermTabGroup -State $State -Items (@($With) + @($tabs | ForEach-Object { $_.Item })) -Title ([string]$Pick.GroupName))
        $Pick = [pscustomobject]@{ GroupName = '' }
    }
    if ($Pick.GroupName -and $tabs.Count -gt 1) {
        [void](New-PSTermTabGroup -State $State -Items @($tabs | ForEach-Object { $_.Item }) -Title ([string]$Pick.GroupName))
    }
    $selectAt = $strip.IndexOf($tabs[0].Item)
    if ($selectAt -ge 0 -and $strip.SelectedIndex -ne $selectAt) { $strip.SelectedIndex = $selectAt }
    Set-PSTermStatusMessage -State $State -Message "Opened $($tabs.Count) connection$(if ($tabs.Count -ne 1) { 's' })."
}

function Confirm-PSTermClose {
    param([Parameter(Mandatory)]$State)

    $live = @($State.Tabs | Where-Object { -not $_.Closed })
    # A restart after an update has been agreed to already.
    $sending = $(if ($State.PSObject.Properties['Tftp'] -and $State.Tftp -and $State.Tftp.Server) { $State.Tftp.Server.ActiveCount } else { 0 })
    if (($live.Count -gt 0 -or $sending -gt 0) -and -not $State.RestartRequested) {
        $what = @(
            if ($live.Count -gt 0) { "$(Format-PSTermCount $live.Count 'session is' 'sessions are') still connected." }
            if ($sending -gt 0) { "The TFTP server is sending $(Format-PSTermCount $sending 'file')." }
        ) -join ' '
        $answer = Show-PSTermMessage -Theme $State.Theme -Owner $State.Form `
            -Title 'Exit' -Buttons YesNo -YesText 'Exit' -NoText 'Stay' `
            -Message "$what Exit PSTerm?"
        if ($answer -ne 'Yes') { return $false }
    }

    foreach ($tab in @($State.Tabs)) {
        if ($tab.Session) { try { $tab.Session.Dispose() } catch { } }
        if ($tab.Logger) { try { $tab.Logger.Close() } catch { } }
    }
    # And any tab closed a moment ago.
    [void][PSTerm.TerminalSession]::WaitForTeardowns(3000)
    $true
}

# =============================================================================
# Status bar
# =============================================================================
