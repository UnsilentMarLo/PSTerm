# Helps with the most common reason an SSH connection to a network device fails: the device and the ssh client share no
# key exchange method, host key type, cipher or MAC. OpenSSH says so in one line, with what the device offers:
#   Unable to negotiate with 10.0.0.1 port 22: no matching key exchange method found. Their offer: diffie-hellman-group1-sha1
# The functions here read that line, work out which of the device's algorithms this ssh can still speak, and make the one
# option that allows exactly those for this connection (instead of a blanket list of old algorithms).

function ConvertFrom-PSTermSshNegotiationError {
    <#
    .SYNOPSIS
        Read ssh's "Unable to negotiate" message. Returns nothing when the text has none.
    .OUTPUTS
        Kind (kex, hostkey, cipher or mac), Option (the ssh option that sets it), Offer (what the device offers),
        Address and Port of the device.
    #>
    [CmdletBinding()]
    param([AllowEmptyString()][AllowNull()][string]$Text)
    if (-not $Text) { return }
    $m = [regex]::Matches($Text, 'Unable to negotiate with (?<address>\S+) port (?<port>\d+):\s*no matching (?<what>key exchange method|host key type|cipher|MAC)(?: found)?\.\s*Their offer:\s*(?<offer>[^\r\n]+)', 'IgnoreCase')
    if ($m.Count -eq 0) { return }
    $last = $m[$m.Count - 1]
    $what = $last.Groups['what'].Value.ToLowerInvariant()
    $kind, $option = switch ($what) {
        'key exchange method' { 'kex', 'KexAlgorithms' }
        'host key type' { 'hostkey', 'HostKeyAlgorithms' }
        'cipher' { 'cipher', 'Ciphers' }
        default { 'mac', 'MACs' }
    }
    # kex-strict-s-v00@openssh.com and ext-info-s are markers in the offer, not algorithms that can be chosen.
    $offer = @($last.Groups['offer'].Value.Trim() -split '[,\s]+' | Where-Object { $_ -and $_ -notmatch '^(kex-strict-|ext-info-)' })
    [pscustomobject]@{ Kind = $kind; Option = $option; Offer = $offer; Address = $last.Groups['address'].Value; Port = [int]$last.Groups['port'].Value }
}

function Test-PSTermSshAlgorithmWeak {
    <#
    .SYNOPSIS
        True for an algorithm that is old enough to be a real weakness (what a device that cannot be updated still offers).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Name)
    $Name -match '(^|-)(sha1|md5|cbc|3des|arcfour|rc4|blowfish|cast128|dss)(-|$)|group1-|group-exchange-sha1|^ssh-rsa$|^ssh-rsa-cert|none$|hmac-sha1|umac-64|^rsa1024'
}

function Get-PSTermSshSupportedAlgorithms {
    <#
    .SYNOPSIS
        What the installed ssh can speak for one kind (ssh -Q): kex, key, cipher or mac. Empty when ssh is not there.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][ValidateSet('kex', 'key', 'cipher', 'mac')][string]$Kind, [string]$SshPath = '')
    if (-not $SshPath) { $SshPath = [PSTerm.Backends.ConPtyCommands]::FindSsh() }
    if (-not $SshPath) { return @() }
    try {
        $ErrorActionPreference = 'Continue'
        $out = & $SshPath -Q $Kind 2>$null
        @($out | ForEach-Object { "$_".Trim() } | Where-Object { $_ })
    }
    catch { @() }
}

function Get-PSTermSshVersion {
    <#
    .SYNOPSIS
        The version line of the installed ssh ("OpenSSH_for_Windows_9.5p2, LibreSSL 3.8.2"), or an empty string.
    #>
    [CmdletBinding()]
    param([string]$SshPath = '')
    if (-not $SshPath) { $SshPath = [PSTerm.Backends.ConPtyCommands]::FindSsh() }
    if (-not $SshPath) { return '' }
    # ssh -V writes to stderr; under -ErrorAction Stop (a caller's setting) Windows PowerShell 5.1 would turn that into an error.
    $ErrorActionPreference = 'Continue'
    try { (& $SshPath -V 2>&1 | Select-Object -First 1 | ForEach-Object { "$_" }).Trim() } catch { '' }
}

function Get-PSTermSshNegotiationFix {
    <#
    .SYNOPSIS
        What to allow so that the device can be reached: the option text, and what could not be allowed.
    .DESCRIPTION
        Only what both sides know can work. Algorithms the device offers and this ssh has switched off are allowed with a
        leading "+" (added to the defaults); algorithms this ssh does not have at all are reported as Missing: no option
        can bring those back, only another ssh (or an update of the device).
    .PARAMETER Supported
        The names this ssh knows (Get-PSTermSshSupportedAlgorithms); passed in so that a test needs no ssh.
    .OUTPUTS
        Option (for example KexAlgorithms=+diffie-hellman-group14-sha1), Allowed, Missing, Weak, Fixable.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)]$ErrorInfo, [Parameter(Mandatory)][AllowEmptyCollection()][string[]]$Supported)
    $supportedSet = @{}
    foreach ($s in $Supported) { $supportedSet[$s.ToLowerInvariant()] = $true }
    $allowed = @(); $missing = @()
    # kex-strict-s-v00@openssh.com and ext-info-s are markers in the offer, not algorithms that can be chosen.
    foreach ($o in @($ErrorInfo.Offer | Where-Object { $_ -notmatch '^(kex-strict-|ext-info-)' })) { if ($supportedSet.ContainsKey($o.ToLowerInvariant())) { $allowed += $o } else { $missing += $o } }
    $weak = @($allowed | Where-Object { Test-PSTermSshAlgorithmWeak -Name $_ })
    [pscustomobject]@{
        Option = $(if ($allowed.Count -gt 0) { "$($ErrorInfo.Option)=+$($allowed -join ',')" } else { '' })
        Allowed = $allowed; Missing = $missing; Weak = $weak; Fixable = ($allowed.Count -gt 0)
    }
}

function Add-PSTermSshOption {
    <#
    .SYNOPSIS
        Put an "Option=+a,b" setting into a connection's ssh extra options, joining it with one for the same option that is
        already there (so that asking again for another kind of algorithm does not lose the first). Returns $true when
        something changed.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Profile, [Parameter(Mandatory)][string]$Option)
    $m = [regex]::Match($Option, '^(?<key>\w+)=\+(?<list>.+)$')
    if (-not $m.Success) { throw "Not an option that adds algorithms: $Option" }
    $key = $m.Groups['key'].Value
    $new = @($m.Groups['list'].Value -split ',' | Where-Object { $_ })
    $current = @($Profile.ssh.extraOptions | Where-Object { $_ })
    $result = New-Object System.Collections.ArrayList
    $changed = $false; $done = $false
    foreach ($line in $current) {
        $e = [regex]::Match([string]$line, "^$key\s*=\s*\+(?<list>.+)$", 'IgnoreCase')
        if ($e.Success -and -not $done) {
            $have = @($e.Groups['list'].Value -split ',' | Where-Object { $_ })
            $merged = @($have) + @($new | Where-Object { $have -notcontains $_ })
            if ($merged.Count -ne $have.Count) { $changed = $true }
            [void]$result.Add("$key=+$($merged -join ',')")
            $done = $true
        }
        else { [void]$result.Add([string]$line) }
    }
    if (-not $done) { [void]$result.Add("$key=+$($new -join ',')"); $changed = $true }
    $Profile.ssh.extraOptions = @($result)
    $changed
}
