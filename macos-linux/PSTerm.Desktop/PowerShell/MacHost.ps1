# PSTerm for macOS and Linux - MacHost.ps1
# Loaded after PSTerm's own PowerShell (the Windows build's src/*.ps1, copied beside this file at build
# time). It replaces the few functions that reach Windows itself: how a device is connected to (ConPTY
# on Windows), where passwords are kept (DPAPI on Windows) and where the settings are (settings.json on
# Windows, mac-settings.json here). Everything else - plugins, rollouts, parsers, drivers - runs as it
# is. This file is in the same folder as the others, so the plugin host copies these functions into its
# worker threads as well (Get-PSTermWorkerFunctions takes every function defined in this folder).

function New-PSTermBackend {
    <#
    .SYNOPSIS
        A connection to the device in the profile, made by the Mac app's own code (SSH, Telnet, serial).
    #>
    [CmdletBinding()]
    # -NoForwards is what plugins and rollouts pass (the shared Connect.ps1 has it). The Mac app opens no port forwards, so it changes nothing here.
    param([Parameter(Mandatory)]$Profile, [int]$Cols = 80, [int]$Rows = 24, [string]$User = '', [switch]$NoForwards)

    $node = [System.Text.Json.Nodes.JsonNode]::Parse(($Profile | ConvertTo-Json -Depth 20 -Compress))
    $p = [PSTerm.Desktop.Profiles.Profile]::new($node)
    [PSTerm.Desktop.Sessions.SessionFactory]::CreateBackend($p, $Cols, $Rows, $(if ($User) { $User } else { $null }))
}

function Get-PSTermSecret {
    <#
    .SYNOPSIS
        A saved password, from the Keychain (macOS) or the system keyring (Linux). $null when there is none.
    #>
    param([Parameter(Mandatory)][string]$Root, [Parameter(Mandatory)][AllowEmptyString()][string]$Key)

    if ([string]::IsNullOrWhiteSpace($Key)) { return $null }
    [PSTerm.Desktop.Profiles.SecretStore]::Get($Key)
}

function Import-PSTermSettings {
    <#
    .SYNOPSIS
        The Windows settings with what the Mac app's Settings window decides laid over them: the default
        SSH user, the DNS domain and the speed of detected serial ports.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Root)

    $settings = New-PSTermDefaultSettings
    $path = [System.IO.Path]::Combine((Get-PSTermProfileFolder -Root $Root), 'mac-settings.json')
    if (-not [System.IO.File]::Exists($path)) { return $settings }
    try {
        $mac = [System.IO.File]::ReadAllText($path) | ConvertFrom-Json
        if ($mac.PSObject.Properties['DefaultSshUser']) { $settings.defaultSshUser = [string]$mac.DefaultSshUser }
        if ($mac.PSObject.Properties['DnsDomain']) { $settings.dnsDomain = [string]$mac.DnsDomain }
        if ($mac.PSObject.Properties['DetectedPortBaud'] -and [int]$mac.DetectedPortBaud -gt 0) { $settings.detectedPortBaud = [int]$mac.DetectedPortBaud }
    }
    catch { }
    $settings
}

function Save-PSTermSettings {
    # The Mac app keeps its settings itself; nothing the shared code saves (a window width) is wanted here.
    param([Parameter(Mandatory)][string]$Root, [Parameter(Mandatory)]$Settings)
}

function ConvertFrom-PSTermMacStore {
    <#
    .SYNOPSIS
        The connection store as the Mac app holds it (profiles.json, schema 2), in the shape the shared
        code expects. Unlike Import-PSTermProfiles it never writes the file: the app owns it.
    #>
    param([Parameter(Mandatory)][string]$Json)

    $data = $Json | ConvertFrom-Json
    $names = @(if ($data) { $data.PSObject.Properties.Name })
    $store = [pscustomobject]@{
        version     = 2
        folders     = @(if ($names -contains 'folders') { @($data.folders) | Where-Object { $null -ne $_ } | ForEach-Object { ConvertTo-PSTermFolderRecord -Value $_ } })
        pinned      = @(if ($names -contains 'pinned') { @($data.pinned) | Where-Object { $_ } })
        credentials = @(if ($names -contains 'credentials') { @($data.credentials) | Where-Object { $_ } })
        profiles    = @(if ($names -contains 'profiles') { @($data.profiles) | Where-Object { $_ -is [System.Management.Automation.PSCustomObject] } | ForEach-Object { Merge-PSTermProfileDefaults -Profile $_ } })
    }
    $store
}

function ConvertFrom-PSTermMacProfile {
    # One connection (a saved one, or a detected serial port) as JSON, filled in like a stored one.
    param([Parameter(Mandatory)][string]$Json)
    Merge-PSTermProfileDefaults -Profile ($Json | ConvertFrom-Json)
}
