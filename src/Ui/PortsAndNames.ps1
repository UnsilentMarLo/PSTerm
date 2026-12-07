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
