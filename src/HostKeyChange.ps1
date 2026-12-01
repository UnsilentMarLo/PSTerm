# What to do when ssh refuses a host because its key is not the one remembered in known_hosts:
#
#   @@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@
#   @    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @
#   ...
#   The fingerprint for the ED25519 key sent by the remote host is
#   SHA256:...
#   Offending ECDSA key in C:\Users\x/.ssh/known_hosts:5
#   Host key for [192.168.1.9]:2222 has changed and you have requested strict checking.
#
# A replaced, reset or re-keyed device does this, and so does an attacker in the middle. The functions here read that
# message, find the key that is remembered, and (only when the user says so) remove it with ssh-keygen -R, so the next
# connection asks about the new key like about a new device. Nothing is ever trusted automatically.

function ConvertFrom-PSTermHostKeyChangedError {
    <#
    .SYNOPSIS
        Read ssh's "host identification has changed" warning. Returns nothing when the text has none.
    .OUTPUTS
        Pattern (the host as known_hosts names it, e.g. [10.0.0.1]:2222), KeyType and NewFingerprint (what the device
        offers now), File and Line (where the old key is).
    #>
    [CmdletBinding()]
    param([AllowEmptyString()][AllowNull()][string]$Text)
    if (-not $Text -or $Text -notmatch 'REMOTE HOST IDENTIFICATION HAS CHANGED') { return }

    $pattern = ''; $type = ''; $fingerprint = ''; $file = ''; $line = 0
    # The last warning on the screen is the one that just ended the connection.
    $at = $Text.LastIndexOf('REMOTE HOST IDENTIFICATION HAS CHANGED', [System.StringComparison]::Ordinal)
    $tail = $Text.Substring($at)
    if ($tail -match '(?s)The fingerprint for the (?<t>\S+) key sent by the remote host is\s+(?<f>SHA256:[A-Za-z0-9+/=]+|MD5:[0-9a-fA-F:]+)') { $type = $Matches['t']; $fingerprint = $Matches['f'] }
    if ($tail -match '(?m)Offending (?<t>\S+) key in (?<file>[^\r\n]+?):(?<line>\d+)\s*$') { $file = $Matches['file']; $line = [int]$Matches['line']; if (-not $type) { $type = $Matches['t'] } }
    if ($tail -match 'Host key for (?<h>\S+) has changed') { $pattern = $Matches['h'] }
    [pscustomobject]@{ Pattern = $pattern; KeyType = $type; NewFingerprint = $fingerprint; File = $file; Line = $line }
}

function Get-PSTermKnownHostsPattern {
    <#
    .SYNOPSIS
        How known_hosts names a host: the name alone on port 22, [name]:port on any other.
    #>
    param([Parameter(Mandatory)][string]$HostName, [int]$Port = 22)
    if ($Port -le 0 -or $Port -eq 22) { $HostName } else { "[$HostName]:$Port" }
}

function Test-PSTermKnownHostsPattern {
    # What goes to ssh-keygen as a host must be a plain name or address (with [..]:port): no wildcard, no option.
    param([AllowEmptyString()][string]$Pattern)
    [bool]($Pattern -match '^(\[[A-Za-z0-9.:_-]{1,253}\]:\d{1,5}|[A-Za-z0-9][A-Za-z0-9.:_-]{0,252})$')
}

function Get-PSTermDefaultKnownHostsFile {
    Join-Path (Join-Path ([Environment]::GetFolderPath('UserProfile')) '.ssh') 'known_hosts'
}

function Get-PSTermKeygenPath {
    $ssh = [PSTerm.Backends.ConPtyCommands]::FindSsh()
    if (-not $ssh) { return $null }
    $path = Join-Path (Split-Path -Parent $ssh) 'ssh-keygen.exe'
    if (Test-Path -LiteralPath $path) { $path } else { $null }
}

function Invoke-PSTermKeygen {
    # ssh-keygen with its arguments as an array (nothing is split by a shell); returns the exit code and the text.
    param([Parameter(Mandatory)][string]$Keygen, [Parameter(Mandatory)][AllowEmptyString()][string[]]$Arguments)
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $Keygen
    $psi.Arguments = (@($Arguments | ForEach-Object { if ($_ -eq '') { '""' } elseif ($_ -match '[\s"]') { '"' + ($_ -replace '"', '\"') + '"' } else { $_ } }) -join ' ')
    $psi.UseShellExecute = $false; $psi.CreateNoWindow = $true
    $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true
    $p = [System.Diagnostics.Process]::Start($psi)
    $out = $p.StandardOutput.ReadToEndAsync(); $err = $p.StandardError.ReadToEndAsync()
    if (-not $p.WaitForExit(10000)) { try { $p.Kill() } catch { }; return [pscustomobject]@{ ExitCode = -1; Text = 'ssh-keygen did not finish.' } }
    [pscustomobject]@{ ExitCode = $p.ExitCode; Text = ([string]$out.Result + [string]$err.Result).Trim() }
}

function Get-PSTermKnownHostKey {
    <#
    .SYNOPSIS
        The keys known_hosts holds for a host: KeyType, Fingerprint and the Line they are on. Empty when there are none.
    #>
    param([Parameter(Mandatory)][string]$Pattern, [string]$File = '')
    if (-not (Test-PSTermKnownHostsPattern -Pattern $Pattern)) { return @() }
    if (-not $File) { $File = Get-PSTermDefaultKnownHostsFile }
    $keygen = Get-PSTermKeygenPath
    if (-not $keygen -or -not (Test-Path -LiteralPath $File)) { return @() }
    $r = Invoke-PSTermKeygen -Keygen $keygen -Arguments @('-F', $Pattern, '-l', '-f', $File)
    if ($r.ExitCode -ne 0) { return @() }
    $lineNumber = 0; $keys = @()
    foreach ($l in ($r.Text -split "\r?\n")) {
        if ($l -match '^#\s*Host .* found: line (\d+)') { $lineNumber = [int]$Matches[1]; continue }
        # "[host]:port ED25519 SHA256:..." (what ssh-keygen -F -l prints) or "256 SHA256:... host (ED25519)" (what -l -f prints)
        if ($l -match '^\s*\S+\s+(?<t>[A-Za-z][A-Za-z0-9-]*)\s+(?<f>(SHA256|MD5):\S+)\s*$' -or $l -match '^\s*\d+\s+(?<f>(SHA256|MD5):\S+)\s+.*\((?<t>[A-Za-z0-9-]+)\)\s*$') {
            $keys += [pscustomobject]@{ KeyType = $Matches['t']; Fingerprint = $Matches['f']; Line = $lineNumber }
        }
    }
    $keys
}

function Remove-PSTermKnownHostKey {
    <#
    .SYNOPSIS
        Remove every key known_hosts holds for a host (ssh-keygen -R; the old file is kept as known_hosts.old).
    .OUTPUTS
        Removed ($true when ssh-keygen removed something) and Text (what it said).
    #>
    param([Parameter(Mandatory)][string]$Pattern, [string]$File = '')
    if (-not (Test-PSTermKnownHostsPattern -Pattern $Pattern)) { return [pscustomobject]@{ Removed = $false; Text = "'$Pattern' is not a host name or address." } }
    if (-not $File) { $File = Get-PSTermDefaultKnownHostsFile }
    $keygen = Get-PSTermKeygenPath
    if (-not $keygen) { return [pscustomobject]@{ Removed = $false; Text = 'ssh-keygen was not found next to ssh.' } }
    if (-not (Test-Path -LiteralPath $File)) { return [pscustomobject]@{ Removed = $false; Text = "$File does not exist." } }
    $r = Invoke-PSTermKeygen -Keygen $keygen -Arguments @('-R', $Pattern, '-f', $File)
    [pscustomobject]@{ Removed = ($r.ExitCode -eq 0 -and $r.Text -match 'updated'); Text = $r.Text }
}
