<#
.SYNOPSIS
    Named workspaces: the open sessions with their tab groups and split layout, kept under a name and
    opened again when wanted.

.DESCRIPTION
    Workspaces are kept in workspaces.json in the profile folder (Profiles), as a list of

        { "id": "...", "name": "Core switches", "layout": "c(p,p)", "panes": [0, 1], "selected": 0,
          "sessions": [ { "id": "<a saved connection>", "name": "core-1" },
                        { "profileJson": "<a connection that was typed in>" } ] }

    "sessions" has the same form as the sessions that are reopened at the next start (with the tab group
    of each). "panes" says which session each pane of the split view showed (-1: none). No password is kept:
    a saved connection is only its id, and a typed-in one is kept without any.

    Two PCs on one folder: every change reads the file again under its lock and changes only the one
    workspace it is about, so what the other PC saved stays.
#>

Set-StrictMode -Version Latest

function Get-PSTermWorkspacePath {
    param([Parameter(Mandatory)][string]$Root)
    [System.IO.Path]::Combine((Get-PSTermProfileFolder -Root $Root), 'workspaces.json')
}

function ConvertFrom-PSTermWorkspaceText {
    <# The records of a workspaces.json text, as they are written (what is not understood stays in them). #>
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Text)
    if ([string]::IsNullOrWhiteSpace($Text)) { return }
    # A list, also of one or none. (Windows PowerShell hands a JSON list on as one object.)
    if (-not $Text.TrimStart().StartsWith('[')) { throw 'It is not a list of workspaces.' }
    $data = $Text | ConvertFrom-Json
    foreach ($record in @($data)) {
        if ($record -is [System.Management.Automation.PSCustomObject] -and $record.PSObject.Properties['id'] -and
            $record.PSObject.Properties['name'] -and $record.PSObject.Properties['sessions']) { $record }
    }
}

function Import-PSTermWorkspaces {
    <#
    .SYNOPSIS
        The saved workspaces, by name. Throws when the file cannot be opened or read: that is not the same as
        having none. Nothing is written.
    #>
    param([Parameter(Mandatory)][string]$Root)

    $path = Get-PSTermWorkspacePath -Root $Root
    if (-not [System.IO.File]::Exists($path)) { return }
    $text = Read-PSTermFileText -Path $path
    ConvertFrom-PSTermWorkspaceText -Text $text | Sort-Object { [string]$_.name }
}

function Find-PSTermWorkspace {
    <# The workspace of this name (capital and small letters alike), or nothing. #>
    param([AllowEmptyCollection()][AllowNull()][object[]]$Workspace, [Parameter(Mandatory)][string]$Name)
    foreach ($one in @($Workspace)) { if ($one -and ([string]$one.name).Trim() -eq $Name.Trim()) { return $one } }
}

function Test-PSTermWorkspaceName {
    <# What is wrong with a name for a workspace, or nothing. #>
    param([AllowEmptyString()][AllowNull()][string]$Name)
    if ([string]::IsNullOrWhiteSpace($Name)) { return 'The workspace needs a name.' }
    if ($Name.Trim().Length -gt 80) { return 'The name is longer than 80 characters.' }
    if ($Name -match '[\x00-\x1f\x7f]') { return 'The name holds a line break or another control character.' }
    ''
}

function ConvertTo-PSTermWorkspaceSession {
    <#
    .SYNOPSIS
        One session as a workspace keeps it: a saved connection by its id and name, one that was typed in as
        its settings, with nothing that could be a password.
    #>
    param([Parameter(Mandatory)]$Entry, [string]$Name = '')

    $kept = [ordered]@{}
    if ($Entry.PSObject.Properties['id'] -and $Entry.id) {
        $kept.id = [string]$Entry.id
        $kept.name = $Name
    }
    else {
        $profile = [string]$Entry.profileJson | ConvertFrom-Json
        foreach ($secret in 'credentialKey', 'password') { if ($profile.PSObject.Properties[$secret]) { $profile.$secret = '' } }
        if ($profile.PSObject.Properties['askPassword']) { $profile.PSObject.Properties.Remove('askPassword') }
        # Lines typed after connecting: nothing stops a password being one of them.
        if ($profile.PSObject.Properties['autoInput']) { $profile.autoInput = @() }
        # "user:password@host" typed into the connect bar: only the user name stays.
        if ($profile.PSObject.Properties['ssh'] -and $profile.ssh -and $profile.ssh.PSObject.Properties['user']) {
            $user = [string]$profile.ssh.user
            if ($user.Contains(':')) {
                $profile.ssh.user = $user.Split(':')[0]
                if ($profile.PSObject.Properties['name']) { $profile.name = ([string]$profile.name).Replace($user, [string]$profile.ssh.user) }
            }
        }
        $kept.profileJson = ConvertTo-Json -InputObject $profile -Depth 10 -Compress
    }
    foreach ($field in 'mark', 'group', 'groupColour', 'groupCollapsed', 'groupKey') {
        if ($Entry.PSObject.Properties[$field]) { $kept[$field] = $Entry.$field }
    }
    [pscustomobject]$kept
}

function Get-PSTermWorkspaceRecordsForWriting {
    <#
        The records as they are now, to change one of them. A file that cannot be opened is not touched
        (this throws); one that cannot be understood is copied aside first, and only then started over.
    #>
    param([Parameter(Mandatory)][string]$Path)

    if (-not [System.IO.File]::Exists($Path)) { return }
    $text = Read-PSTermFileText -Path $Path
    try { ConvertFrom-PSTermWorkspaceText -Text $text }
    catch {
        $kept = Keep-PSTermUnreadableFile -Path $Path
        if (-not $kept) { throw "workspaces.json cannot be read and could not be copied aside, so it was left as it is." }
        Write-Warning "workspaces.json could not be read ($($_.Exception.Message)); it was kept as '$kept'."
    }
}

function Write-PSTermWorkspaceRecords {
    param([Parameter(Mandatory)][string]$Path, [AllowEmptyCollection()][object[]]$Record)
    Write-PSTermFileAtomic -Path $Path -Text (ConvertTo-Json -InputObject @($Record) -Depth 8)
}

function Save-PSTermWorkspace {
    <#
    .SYNOPSIS
        Add a workspace. Returns 'saved', or 'taken' when there is one of that name and -Replace was not
        given; with it, the new one takes that one's place.
    #>
    param([Parameter(Mandatory)][string]$Root, [Parameter(Mandatory)]$Workspace, [switch]$Replace)

    $path = Get-PSTermWorkspacePath -Root $Root
    $folder = Split-Path -Parent $path
    if ($folder -and -not [System.IO.Directory]::Exists($folder)) { [void][System.IO.Directory]::CreateDirectory($folder) }
    $lock = Lock-PSTermFile -Path $path
    try {
        $records = @(Get-PSTermWorkspaceRecordsForWriting -Path $path)
        $same = Find-PSTermWorkspace -Workspace $records -Name ([string]$Workspace.name)
        if ($same -and [string]$same.id -ne [string]$Workspace.id) {
            if (-not $Replace) { return 'taken' }
            $Workspace.id = [string]$same.id
        }
        $result = @()
        $placed = $false
        foreach ($record in $records) {
            if ([string]$record.id -eq [string]$Workspace.id) { $result += $Workspace; $placed = $true }
            else { $result += $record }
        }
        if (-not $placed) { $result += $Workspace }
        Write-PSTermWorkspaceRecords -Path $path -Record $result
        'saved'
    }
    finally { if ($lock) { $lock.Dispose() } }
}

function Update-PSTermWorkspaceSessions {
    <#
    .SYNOPSIS
        Put the sessions and layout of -Workspace into the saved workspace -Id, which keeps the name it has in
        the file (another PC may have renamed it). One that another PC deleted meanwhile is added again.
    #>
    param([Parameter(Mandatory)][string]$Root, [Parameter(Mandatory)][string]$Id, [Parameter(Mandatory)]$Workspace)

    $path = Get-PSTermWorkspacePath -Root $Root
    $lock = Lock-PSTermFile -Path $path
    try {
        $records = @(Get-PSTermWorkspaceRecordsForWriting -Path $path)
        $Workspace.id = $Id
        $result = @()
        $placed = $false
        foreach ($record in $records) {
            if ([string]$record.id -eq $Id) { $Workspace.name = [string]$record.name; $result += $Workspace; $placed = $true }
            else { $result += $record }
        }
        if (-not $placed) { $result += $Workspace }
        Write-PSTermWorkspaceRecords -Path $path -Record $result
        [string]$Workspace.name
    }
    finally { if ($lock) { $lock.Dispose() } }
}

function Rename-PSTermWorkspace {
    <# Returns 'renamed', 'taken' (another one has that name) or 'gone' (another PC deleted it). #>
    param([Parameter(Mandatory)][string]$Root, [Parameter(Mandatory)][string]$Id, [Parameter(Mandatory)][string]$Name)

    $path = Get-PSTermWorkspacePath -Root $Root
    $lock = Lock-PSTermFile -Path $path
    try {
        $records = @(Get-PSTermWorkspaceRecordsForWriting -Path $path)
        $mine = @($records | Where-Object { [string]$_.id -eq $Id }) | Select-Object -First 1
        if (-not $mine) { return 'gone' }
        $same = Find-PSTermWorkspace -Workspace $records -Name $Name
        if ($same -and [string]$same.id -ne $Id) { return 'taken' }
        $mine.name = $Name.Trim()
        Write-PSTermWorkspaceRecords -Path $path -Record $records
        'renamed'
    }
    finally { if ($lock) { $lock.Dispose() } }
}

function Remove-PSTermWorkspace {
    <# Delete a workspace. False when it was not there any more. #>
    param([Parameter(Mandatory)][string]$Root, [Parameter(Mandatory)][string]$Id)

    $path = Get-PSTermWorkspacePath -Root $Root
    $lock = Lock-PSTermFile -Path $path
    try {
        $records = @(Get-PSTermWorkspaceRecordsForWriting -Path $path)
        $left = @($records | Where-Object { [string]$_.id -ne $Id })
        if ($left.Count -eq $records.Count) { return $false }
        Write-PSTermWorkspaceRecords -Path $path -Record $left
        $true
    }
    finally { if ($lock) { $lock.Dispose() } }
}
