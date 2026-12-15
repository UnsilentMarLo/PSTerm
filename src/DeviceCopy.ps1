# PSTerm - DeviceCopy.ps1
# Copy a file (usually a software image) to a Cisco IOS or IOS XE device over SCP: check the
# free space first, and compare the MD5 afterwards. Runs in a worker thread, so no $script:
# variables here.

function Get-PSTermDeviceFreeBytes {
    <# The free space in the output of "dir": "11353194496 bytes total (5412990976 bytes free)". #>
    param([AllowNull()][AllowEmptyCollection()][AllowEmptyString()][string[]]$Lines)
    foreach ($line in @($Lines)) { if ($line -match '(\d+) bytes total \((\d+) bytes free\)') { return [long]$Matches[2] } }
}

function Get-PSTermDeviceFileBytes {
    <# The size of a file in the output of "dir", or nothing when it is not listed. #>
    param([AllowNull()][AllowEmptyCollection()][AllowEmptyString()][string[]]$Lines, [Parameter(Mandatory)][string]$Name)
    foreach ($line in @($Lines)) {
        if ($line -match '^\s*\d+\s+-[rwx-]{3}\s+(?<size>\d+)\s.*\s(?<name>\S+)\s*$' -and $Matches['name'] -ceq $Name) { return [long]$Matches['size'] }
    }
}

function Get-PSTermDeviceMd5 {
    <# The checksum in the output of "verify /md5". #>
    param([AllowNull()][AllowEmptyCollection()][AllowEmptyString()][string[]]$Lines)
    foreach ($line in @($Lines)) { if ($line -match '=\s*([0-9a-fA-F]{32})\b') { return $Matches[1].ToLowerInvariant() } }
}

function Get-PSTermFileMd5 {
    param([Parameter(Mandatory)][string]$Path)
    $md5 = [System.Security.Cryptography.MD5]::Create()
    $stream = [System.IO.File]::Open($Path, 'Open', 'Read', 'Read')
    try { -join ($md5.ComputeHash($stream) | ForEach-Object { $_.ToString('x2') }) }
    finally { $stream.Dispose(); $md5.Dispose() }
}

function Copy-PSTermDeviceFile {
    <#
    .SYNOPSIS
        Copy a file to a Cisco IOS / IOS XE device and check that it arrived unchanged.
    .DESCRIPTION
        Opens a session to check the free space and that the device's SCP server is on, copies with scp,
        and opens a second session for "verify /md5" (a long copy outlasts the idle time-out of the first).
        Nothing on the device is configured. A file that is already there with the same size is not copied
        again, only verified.
    .PARAMETER Status
        Filled while it runs: Step (what is being done) and Percent (of the copy, -1 when unknown).
        Setting Cancel stops it.
    .PARAMETER OpenSession
        Test hook: returns a session instead of logging in.
    .PARAMETER Upload
        Test hook: takes (options, path, remote path) instead of running scp.
    .OUTPUTS
        Remote, Bytes, Md5, Copied, Message.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Profile,
        [Parameter(Mandatory)]$Login,
        [Parameter(Mandatory)]$Driver,
        [Parameter(Mandatory)][string]$Path,
        [string]$Destination = 'flash:',
        [hashtable]$Status = @{},
        [switch]$AcceptHostKey,
        [scriptblock]$OpenSession,
        [scriptblock]$Upload
    )

    if ($Profile.type -ne 'SSH') { throw 'Copying a file needs an SSH connection.' }
    if ([string]$Driver.Name -ne 'cisco-ios') { throw 'Copying with a check is built for Cisco IOS and IOS XE. For another kind of device use scp or sftp yourself.' }
    $file = Get-Item -LiteralPath $Path
    if ($file.PSIsContainer) { throw "'$Path' is a folder." }
    $name = $file.Name
    if ($name -notmatch '^[A-Za-z0-9._()+-]+$') { throw "The device cannot take the file name '$name'. Rename the file: letters, digits, dots, hyphens and underscores only." }
    $folder = $Destination.Trim()
    if ($folder -notmatch '^[A-Za-z][A-Za-z0-9-]*:/?([A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*/?)?$') { throw "'$Destination' is not a place on the device. Give a file system and a folder, for example flash: or bootflash:/images." }
    $folder = $folder.TrimEnd('/')
    $remote = "$folder/$name"
    $size = [long]$file.Length

    $check = { if ($Status['Cancel']) { throw 'Cancelled.' } }
    $step = { param($text) & $check; $Status['Step'] = $text; $Status['Percent'] = -1 }
    $open = {
        if ($OpenSession) { return (& $OpenSession) }
        Open-PSTermDeviceSession -Profile $Profile -Login $Login -Driver $Driver -AcceptHostKey:$AcceptHostKey -Publish $Status
    }
    $run = {
        param($session, $command, $seconds)
        $r = $session.Invoke($command, $seconds * 1000, $false, 'no')
        & $check
        if (-not $r.Succeeded) { throw "'$command' failed on the device: $(if ($r.TimedOut) { 'it did not finish' } else { $r.Error })" }
        , @($r.Lines)
    }

    & $step 'Calculating the MD5 of the file'
    $md5 = Get-PSTermFileMd5 -Path $file.FullName

    & $step 'Checking the device'
    $session = & $open
    try {
        if ([string]$session.Prompt -match '>\s*$') { throw 'The device did not give a privileged prompt. Use an account with privilege 15, or set "Enter privileged mode after login" in the connection.' }
        $listing = & $run $session "dir $folder" 120
        $have = Get-PSTermDeviceFileBytes -Lines $listing -Name $name
        $there = $null -ne $have -and $have -eq $size
        if (-not $there) {
            $free = Get-PSTermDeviceFreeBytes -Lines $listing
            if ($null -eq $free) { throw "The device did not say how much space is free on $folder." }
            # A file of the same name is replaced, so its space counts as free.
            $room = $free + $(if ($null -ne $have) { $have } else { 0 })
            if ($room -lt $size) { throw "Not enough space: the file needs $size bytes and $folder has $free free. Nothing was copied." }
            $server = & $run $session 'show running-config | include ip scp server' 60
            if (-not (@($server) | Where-Object { $_ -match '^\s*ip scp server enable\s*$' })) {
                throw 'The device''s SCP server is off. Configure "ip scp server enable" on the device and try again. Nothing was copied.'
            }
        }
    }
    finally { try { $session.Dispose() } catch { } }

    if (-not $there) {
        & $step 'Copying'
        $target = Get-PSTermDeviceProfile -Profile $Profile -Login $Login -AcceptHostKey:$AcceptHostKey
        $options = New-PSTermSshOptions -Profile $target -User ([string]$Login.User)
        if ($Upload) { & $Upload $options $file.FullName $remote }
        else {
            $line = [PSTerm.Backends.ConPtyCommands]::BuildScpCommandLine($options, $file.FullName, $remote)
            $passphrase = $(if ($Login.PSObject.Properties['KeyPassphrase']) { [string]$Login.KeyPassphrase } else { '' })
            $onlyHost = $(if ($options.ProxyJump) { [string]$options.Host } else { '' })
            $scp = New-Object PSTerm.Automation.ScpUpload($line, [string]$Login.Password, $passphrase, $onlyHost)
            try {
                $Status['Upload'] = $scp
                $scp.Start()
                while (-not $scp.Done) {
                    $Status['Percent'] = $scp.Percent
                    if ($Status['Cancel']) { $scp.Cancel() }
                    Start-Sleep -Milliseconds 200
                }
                & $check
                if ($scp.Problem) { throw $scp.Problem }
                if ($scp.ExitCode -ne 0) { throw "scp did not copy the file: $(if ($scp.Output) { $scp.Output } else { "it ended with code $($scp.ExitCode)" })" }
            }
            finally { $scp.Dispose() }
        }
    }

    & $step 'Verifying the MD5 on the device (a large image takes several minutes)'
    $session = & $open
    try { $output = & $run $session "verify /md5 $remote" 1800 }
    finally { try { $session.Dispose() } catch { } }
    $got = Get-PSTermDeviceMd5 -Lines $output
    if (-not $got) { throw "The device did not give an MD5 for $remote. Check it with: verify /md5 $remote" }
    if ($got -ne $md5) { throw "The file on the device is damaged: its MD5 is $got, the file here has $md5. Delete $remote and copy it again." }

    [pscustomobject]@{
        Remote = $remote; Bytes = $size; Md5 = $md5; Copied = -not $there
        Message = $(if ($there) { "$remote was already on the device; its MD5 matches." } else { "Copied to $remote; the MD5 matches." })
    }
}
