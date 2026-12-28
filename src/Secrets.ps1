<#
.SYNOPSIS
    Encrypted credential storage.

.DESCRIPTION
    By default secrets are encrypted with DPAPI under the CurrentUser scope, so the
    file can only be decrypted by the same Windows account on the same machine.
    Copying the profile folder to another machine carries the profiles but not the
    passwords.

    A master password changes that, for profile folders shared between machines.
    Secrets are then encrypted with a random key (AES-256-CBC, HMAC-SHA256 over the
    entry's name, IV and ciphertext). The file holds that key only encrypted under the
    master password (PBKDF2-SHA256), in the '#vault' entry:
    "1|<id>|<iterations>|<salt>|<wrapped key>". A machine that was given the master
    password once keeps the key, DPAPI-protected, under %LOCALAPPDATA%\PSTerm\keys -
    never in the profile folder. Entries starting "v:" are the master password's, all
    others are DPAPI.

    v1 stored an AutoInput script in plain text in profiles.json and had no other
    credential handling at all, so any password used for automated login sat on
    disk in the clear.

    Nothing here ever returns a secret as a plain string unless explicitly asked
    for at the point of use, and profiles store only a key into this file.

    Used by the connection editor (a saved password), by the saved credentials on the
    toolbar and by rollouts. The DPAPI calls have no extra entropy, so any process of
    the same Windows account can read the passwords, with or without a master password.
#>

Set-StrictMode -Version Latest

function Get-PSTermSecretPath {
    param([Parameter(Mandatory)][string]$Root)
    [System.IO.Path]::Combine((Get-PSTermProfileFolder -Root $Root), 'credentials.dat')
}

function Test-PSTermDpapiAvailable {
    <#
    .SYNOPSIS
        True when DPAPI can be used. It is present on every supported Windows
        install, but PowerShell 7 needs System.Security.Cryptography.ProtectedData.
    #>
    try {
        Add-Type -AssemblyName 'System.Security' -ErrorAction SilentlyContinue
        $null = [System.Security.Cryptography.ProtectedData]
        return $true
    }
    catch {
        return $false
    }
}

function Protect-PSTermString {
    <#
    .SYNOPSIS
        Encrypt a string for the current user.
    #>
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Value)

    $bytes = [System.Text.Encoding]::UTF8.GetBytes($Value)
    try {
        $protected = [System.Security.Cryptography.ProtectedData]::Protect(
            $bytes, $null, [System.Security.Cryptography.DataProtectionScope]::CurrentUser)
        return [Convert]::ToBase64String($protected)
    }
    finally {
        # Do not leave the plaintext lying in a managed array for the GC to move around.
        [Array]::Clear($bytes, 0, $bytes.Length)
    }
}

function Unprotect-PSTermString {
    <#
    .SYNOPSIS
        Decrypt a string encrypted by Protect-PSTermString. Returns $null if it
        cannot be decrypted, which is the expected result on a different machine
        or under a different user account.
    #>
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Value)

    if ([string]::IsNullOrEmpty($Value)) { return $null }

    try {
        $protected = [Convert]::FromBase64String($Value)
        $bytes = [System.Security.Cryptography.ProtectedData]::Unprotect(
            $protected, $null, [System.Security.Cryptography.DataProtectionScope]::CurrentUser)
        return [System.Text.Encoding]::UTF8.GetString($bytes)
    }
    catch {
        return $null
    }
}

function Import-PSTermSecrets {
    param([Parameter(Mandatory)][string]$Root)

    $path = Get-PSTermSecretPath -Root $Root
    if (-not (Test-Path -LiteralPath $path)) { return @{} }

    # Held by someone else is not broken: it fails, rather than passing for a store with nothing in it
    # (which the next password saved would replace).
    try { $raw = Read-PSTermFileText -Path $path }
    catch { throw "The saved passwords could not be opened: $($_.Exception.Message)" }
    try {
        if ([string]::IsNullOrWhiteSpace($raw)) { return @{} }
        $data = $raw | ConvertFrom-Json

        $table = @{}
        foreach ($prop in $data.PSObject.Properties) {
            $table[$prop.Name] = [string]$prop.Value
        }
        return $table
    }
    catch {
        $kept = Keep-PSTermUnreadableFile -Path $path
        Write-Warning "The credential store could not be read and will be ignored: $($_.Exception.Message)$(if ($kept) { " The file was kept as '$kept'." })"
        return @{}
    }
}

function Save-PSTermSecrets {
    param(
        [Parameter(Mandatory)][string]$Root,
        [Parameter(Mandatory)][hashtable]$Secrets
    )

    $path = Get-PSTermSecretPath -Root $Root

    $object = [pscustomobject]@{}
    foreach ($key in $Secrets.Keys) {
        Add-Member -InputObject $object -NotePropertyName $key -NotePropertyValue $Secrets[$key] -Force
    }

    Write-PSTermFileAtomic -Path $path -Text ($object | ConvertTo-Json -Depth 4)
}

function Set-PSTermSecret {
    <#
    .SYNOPSIS
        Store a secret under a key and return the key.
    #>
    param(
        [Parameter(Mandatory)][string]$Root,
        [Parameter(Mandatory)][string]$Key,
        [Parameter(Mandatory)][AllowEmptyString()][string]$Value
    )

    # Read and written under one lock: another PC on the folder may be saving a password too.
    $lock = Lock-PSTermFile -Path (Get-PSTermSecretPath -Root $Root)
    try {
        $secrets = Import-PSTermSecrets -Root $Root
        if ([string]::IsNullOrEmpty($Value)) {
            if ($secrets.ContainsKey($Key)) { $script:PSTermRemovedSecrets["$(Get-PSTermSecretPath -Root $Root)`n$Key"] = $secrets[$Key] }
            $secrets.Remove($Key) | Out-Null
        }
        else {
            # Locked (a master password this PC was not given): kept for this PC only, and moved under the
            # master password by Update-PSTermVaultEntries once the PC is unlocked.
            $vaultKey = Get-PSTermVaultKey -Secrets $secrets
            $secrets[$Key] = if ($vaultKey) { 'v:' + (Protect-PSTermVaultString -Key $vaultKey -Name $Key -Value $Value) } else { Protect-PSTermString -Value $Value }
        }
        Save-PSTermSecrets -Root $Root -Secrets $secrets
    }
    finally { if ($lock) { $lock.Dispose() } }
    $Key
}

function Get-PSTermSecret {
    <#
    .SYNOPSIS
        Retrieve and decrypt a secret. Returns $null when absent or undecryptable.
    #>
    param(
        [Parameter(Mandatory)][string]$Root,
        [Parameter(Mandatory)][AllowEmptyString()][string]$Key
    )

    if ([string]::IsNullOrWhiteSpace($Key)) { return $null }
    $secrets = Import-PSTermSecrets -Root $Root
    if (-not $secrets.ContainsKey($Key)) { return $null }
    Read-PSTermSecretEntry -Secrets $secrets -Key $Key
}

function Test-PSTermSecretSaved {
    <# True when something is saved under the key, whether or not this PC can read it. #>
    param([Parameter(Mandatory)][string]$Root, [Parameter(Mandatory)][AllowEmptyString()][string]$Key)

    if ([string]::IsNullOrWhiteSpace($Key)) { return $false }
    (Import-PSTermSecrets -Root $Root).ContainsKey($Key)
}

function Test-PSTermSecretUnreadable {
    <#
    .SYNOPSIS
        True when something is saved under the key but this PC cannot read it. Such an entry must not be
        removed just because the field showing it came up empty.
    #>
    param([Parameter(Mandatory)][string]$Root, [Parameter(Mandatory)][AllowEmptyString()][string]$Key)

    if ([string]::IsNullOrWhiteSpace($Key)) { return $false }
    $secrets = Import-PSTermSecrets -Root $Root
    $secrets.ContainsKey($Key) -and $null -eq (Read-PSTermSecretEntry -Secrets $secrets -Key $Key)
}

# Entries removed during this run, still encrypted and only in memory, so that undoing a deletion in the
# connection list brings the saved password back with it.
$script:PSTermRemovedSecrets = @{}

function Restore-PSTermSecrets {
    <# Put back entries under these keys that were removed during this run. One that is there now is left alone. #>
    param([Parameter(Mandatory)][string]$Root, [AllowEmptyCollection()][string[]]$Key)
    $path = Get-PSTermSecretPath -Root $Root
    $wanted = @($Key | Where-Object { $_ -and $script:PSTermRemovedSecrets.ContainsKey("$path`n$_") })
    if (-not $wanted.Count) { return }
    $lock = Lock-PSTermFile -Path $path
    try {
        $secrets = Import-PSTermSecrets -Root $Root
        $changed = $false
        foreach ($one in $wanted) {
            if (-not $secrets.ContainsKey($one)) { $secrets[$one] = $script:PSTermRemovedSecrets["$path`n$one"]; $changed = $true }
        }
        if ($changed) { Save-PSTermSecrets -Root $Root -Secrets $secrets }
    }
    finally { if ($lock) { $lock.Dispose() } }
}

function Remove-PSTermSecret {
    param(
        [Parameter(Mandatory)][string]$Root,
        [Parameter(Mandatory)][string]$Key
    )
    $lock = Lock-PSTermFile -Path (Get-PSTermSecretPath -Root $Root)
    try {
        $secrets = Import-PSTermSecrets -Root $Root
        if ($secrets.ContainsKey($Key)) {
            $script:PSTermRemovedSecrets["$(Get-PSTermSecretPath -Root $Root)`n$Key"] = $secrets[$Key]
            $secrets.Remove($Key) | Out-Null
            Save-PSTermSecrets -Root $Root -Secrets $secrets
        }
    }
    finally { if ($lock) { $lock.Dispose() } }
}

# =============================================================================
# Master password
# =============================================================================

$script:PSTermVaultEntry = '#vault'
# What one guess costs somebody who got hold of the file.
$script:PSTermVaultIterations = 600000

function Get-PSTermKeyFolder {
    <# Where this PC keeps the keys it was unlocked with. PSTERM_KEY_FOLDER overrides it (tests). #>
    if ($env:PSTERM_KEY_FOLDER) { return $env:PSTERM_KEY_FOLDER }
    [System.IO.Path]::Combine([System.Environment]::GetFolderPath('LocalApplicationData'), 'PSTerm', 'keys')
}

function New-PSTermRandomBytes {
    param([Parameter(Mandatory)][int]$Count)
    $bytes = New-Object byte[] $Count
    $random = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try { $random.GetBytes($bytes) } finally { $random.Dispose() }
    , $bytes
}

function Get-PSTermHmac {
    param([Parameter(Mandatory)][byte[]]$Key, [Parameter(Mandatory)][byte[]]$Data)
    $hmac = New-Object System.Security.Cryptography.HMACSHA256 (, $Key)
    try { , $hmac.ComputeHash($Data) } finally { $hmac.Dispose() }
}

function Get-PSTermPasswordKey {
    <# The 64-byte key (encryption, authentication) a master password stands for. #>
    param([Parameter(Mandatory)][string]$Password, [Parameter(Mandatory)][byte[]]$Salt, [Parameter(Mandatory)][int]$Iterations)

    # The same password typed on another keyboard must give the same bytes.
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($Password.Normalize([System.Text.NormalizationForm]::FormC))
    $derive = New-Object System.Security.Cryptography.Rfc2898DeriveBytes($bytes, $Salt, $Iterations, [System.Security.Cryptography.HashAlgorithmName]::SHA256)
    try {
        $seed = $derive.GetBytes(32)
        $key = New-Object byte[] 64
        (Get-PSTermHmac -Key $seed -Data ([System.Text.Encoding]::UTF8.GetBytes('psterm encrypt'))).CopyTo($key, 0)
        (Get-PSTermHmac -Key $seed -Data ([System.Text.Encoding]::UTF8.GetBytes('psterm authenticate'))).CopyTo($key, 32)
        , $key
    }
    finally { $derive.Dispose(); [Array]::Clear($bytes, 0, $bytes.Length) }
}

function Protect-PSTermVaultString {
    <# base64 of IV, ciphertext and tag. The name is part of the tag, so an entry cannot stand in for another. #>
    param([Parameter(Mandatory)][byte[]]$Key, [Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][AllowEmptyString()][string]$Value)

    $encryptKey = New-Object byte[] 32; [Array]::Copy($Key, 0, $encryptKey, 0, 32)
    $macKey = New-Object byte[] 32; [Array]::Copy($Key, 32, $macKey, 0, 32)
    $plain = [System.Text.Encoding]::UTF8.GetBytes($Value)
    $aes = [System.Security.Cryptography.Aes]::Create()
    try {
        $aes.Key = $encryptKey
        $aes.IV = New-PSTermRandomBytes -Count 16
        $encryptor = $aes.CreateEncryptor()
        $cipher = $encryptor.TransformFinalBlock($plain, 0, $plain.Length)
        $encryptor.Dispose()

        $body = New-Object byte[] (16 + $cipher.Length)
        [Array]::Copy($aes.IV, 0, $body, 0, 16)
        [Array]::Copy($cipher, 0, $body, 16, $cipher.Length)
        $label = [System.Text.Encoding]::UTF8.GetBytes("$Name`0")
        $signed = New-Object byte[] ($label.Length + $body.Length)
        [Array]::Copy($label, 0, $signed, 0, $label.Length)
        [Array]::Copy($body, 0, $signed, $label.Length, $body.Length)
        $tag = Get-PSTermHmac -Key $macKey -Data $signed

        $all = New-Object byte[] ($body.Length + 32)
        [Array]::Copy($body, 0, $all, 0, $body.Length)
        [Array]::Copy($tag, 0, $all, $body.Length, 32)
        [Convert]::ToBase64String($all)
    }
    finally { $aes.Dispose(); [Array]::Clear($plain, 0, $plain.Length) }
}

function Unprotect-PSTermVaultString {
    <# The reverse; $null for a wrong key, another name or a file that was tampered with. #>
    param([Parameter(Mandatory)][byte[]]$Key, [Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][AllowEmptyString()][string]$Value)

    try {
        $all = [Convert]::FromBase64String($Value)
        if ($all.Length -lt 64) { return $null }
        $encryptKey = New-Object byte[] 32; [Array]::Copy($Key, 0, $encryptKey, 0, 32)
        $macKey = New-Object byte[] 32; [Array]::Copy($Key, 32, $macKey, 0, 32)

        $label = [System.Text.Encoding]::UTF8.GetBytes("$Name`0")
        $length = $all.Length - 32
        $signed = New-Object byte[] ($label.Length + $length)
        [Array]::Copy($label, 0, $signed, 0, $label.Length)
        [Array]::Copy($all, 0, $signed, $label.Length, $length)
        $tag = Get-PSTermHmac -Key $macKey -Data $signed
        $differ = 0
        for ($i = 0; $i -lt 32; $i++) { $differ = $differ -bor ($tag[$i] -bxor $all[$length + $i]) }
        if ($differ -ne 0) { return $null }

        $iv = New-Object byte[] 16; [Array]::Copy($all, 0, $iv, 0, 16)
        $aes = [System.Security.Cryptography.Aes]::Create()
        try {
            $aes.Key = $encryptKey
            $aes.IV = $iv
            $decryptor = $aes.CreateDecryptor()
            $plain = $decryptor.TransformFinalBlock($all, 16, $length - 16)
            $decryptor.Dispose()
            $text = [System.Text.Encoding]::UTF8.GetString($plain)
            [Array]::Clear($plain, 0, $plain.Length)
            return $text
        }
        finally { $aes.Dispose() }
    }
    catch { return $null }
}

function Get-PSTermVaultHeader {
    <# The parts of the '#vault' entry, or $null when there is no master password (or it cannot be made out). #>
    param([Parameter(Mandatory)][hashtable]$Secrets)

    if (-not $Secrets.ContainsKey($script:PSTermVaultEntry)) { return $null }
    $parts = ([string]$Secrets[$script:PSTermVaultEntry]).Split('|')
    # The id names a file on this PC, so nothing but the 32 hex digits it was made of will do.
    if ($parts.Count -ne 5 -or $parts[0] -ne '1' -or $parts[1] -notmatch '^[0-9a-f]{32}$') { return $null }
    $iterations = 0
    if (-not [int]::TryParse($parts[2], [ref]$iterations) -or $iterations -lt 1 -or $iterations -gt 10000000) { return $null }
    try { $salt = [Convert]::FromBase64String($parts[3]) } catch { return $null }
    [pscustomobject]@{ Id = $parts[1]; Iterations = $iterations; Salt = $salt; Wrapped = $parts[4] }
}

function Get-PSTermVaultKey {
    <# The key of the file's master password, if this PC was unlocked with it; otherwise $null. #>
    param([Parameter(Mandatory)][hashtable]$Secrets)

    $header = Get-PSTermVaultHeader -Secrets $Secrets
    if (-not $header) { return $null }
    $path = [System.IO.Path]::Combine((Get-PSTermKeyFolder), "$($header.Id).key")
    if (-not [System.IO.File]::Exists($path)) { return $null }
    $text = Unprotect-PSTermString -Value ([System.IO.File]::ReadAllText($path).Trim())
    if (-not $text) { return $null }
    , [Convert]::FromBase64String($text)
}

function Save-PSTermVaultKey {
    param([Parameter(Mandatory)][string]$Id, [Parameter(Mandatory)][byte[]]$Key)
    $folder = Get-PSTermKeyFolder
    if (-not [System.IO.Directory]::Exists($folder)) { [void][System.IO.Directory]::CreateDirectory($folder) }
    [System.IO.File]::WriteAllText([System.IO.Path]::Combine($folder, "$Id.key"), (Protect-PSTermString -Value ([Convert]::ToBase64String($Key))))
}

function Remove-PSTermVaultKey {
    param([Parameter(Mandatory)][string]$Id)
    $path = [System.IO.Path]::Combine((Get-PSTermKeyFolder), "$Id.key")
    if ([System.IO.File]::Exists($path)) { [System.IO.File]::Delete($path) }
}

function Read-PSTermSecretEntry {
    <# Decrypt one entry of the loaded file, whichever way it was written. $null when this PC cannot. #>
    param([Parameter(Mandatory)][hashtable]$Secrets, [Parameter(Mandatory)][string]$Key)

    $value = [string]$Secrets[$Key]
    if (-not $value.StartsWith('v:')) { return (Unprotect-PSTermString -Value $value) }
    $vaultKey = Get-PSTermVaultKey -Secrets $Secrets
    if (-not $vaultKey) { return $null }
    Unprotect-PSTermVaultString -Key $vaultKey -Name $Key -Value $value.Substring(2)
}

function Get-PSTermVaultState {
    <# 'None': no master password. 'Locked': there is one this PC was not given. 'Unlocked'. #>
    param([Parameter(Mandatory)][string]$Root)

    $secrets = Import-PSTermSecrets -Root $Root
    if (-not (Get-PSTermVaultHeader -Secrets $secrets)) { return 'None' }
    if (Get-PSTermVaultKey -Secrets $secrets) { 'Unlocked' } else { 'Locked' }
}

function Save-PSTermVaultFile {
    <# Save after the way of encrypting changed. The .bak would keep the old way readable, so it goes. #>
    param([Parameter(Mandatory)][string]$Root, [Parameter(Mandatory)][hashtable]$Secrets)

    Save-PSTermSecrets -Root $Root -Secrets $Secrets
    $backup = "$(Get-PSTermSecretPath -Root $Root).bak"
    if ([System.IO.File]::Exists($backup)) { [System.IO.File]::Delete($backup) }
}

function Update-PSTermVaultEntries {
    <#
    .SYNOPSIS
        On an unlocked PC, move the passwords only this PC can read under the master password, so the
        others get them too. Returns how many were moved.
    #>
    param([Parameter(Mandatory)][string]$Root)

    # Read and written under one lock: another PC on the folder may be saving a password meanwhile.
    $lock = Lock-PSTermFile -Path (Get-PSTermSecretPath -Root $Root)
    try {
        $secrets = Import-PSTermSecrets -Root $Root
        $vaultKey = Get-PSTermVaultKey -Secrets $secrets
        if (-not $vaultKey) { return 0 }
        $moved = 0
        foreach ($name in @($secrets.Keys)) {
            $value = [string]$secrets[$name]
            if ($name -eq $script:PSTermVaultEntry -or $value.StartsWith('v:')) { continue }
            $plain = Unprotect-PSTermString -Value $value
            if ($null -eq $plain) { continue }
            $secrets[$name] = 'v:' + (Protect-PSTermVaultString -Key $vaultKey -Name $name -Value $plain)
            $moved++
        }
        if ($moved) { Save-PSTermVaultFile -Root $Root -Secrets $secrets }
        $moved
    }
    finally { if ($lock) { $lock.Dispose() } }
}

function Enable-PSTermVault {
    <#
    .SYNOPSIS
        Set a master password, or change it: a new key, and every password this PC can read under it.
        Other PCs are asked for the new password once.
    .OUTPUTS
        Moved: passwords now under the master password. Unreadable: left as they were.
    #>
    param(
        [Parameter(Mandatory)][string]$Root,
        [Parameter(Mandatory)][string]$Password,
        [int]$Iterations = $script:PSTermVaultIterations
    )

    # Read and written under one lock: another PC on the folder may be saving a password meanwhile.
    $lock = Lock-PSTermFile -Path (Get-PSTermSecretPath -Root $Root)
    try {
        $secrets = Import-PSTermSecrets -Root $Root
        $old = Get-PSTermVaultHeader -Secrets $secrets
        if (-not $old -and $secrets.ContainsKey($script:PSTermVaultEntry)) { throw 'credentials.dat has a master password entry that this version cannot read.' }
        if ($old -and -not (Get-PSTermVaultKey -Secrets $secrets)) { throw 'Unlock with the current master password first.' }

        $plain = @{}
        $unreadable = 0
        foreach ($name in @($secrets.Keys)) {
            if ($name -eq $script:PSTermVaultEntry) { continue }
            $value = Read-PSTermSecretEntry -Secrets $secrets -Key $name
            if ($null -eq $value) { $unreadable++ } else { $plain[$name] = $value }
        }

        $id = [guid]::NewGuid().ToString('N')
        $dataKey = New-PSTermRandomBytes -Count 64
        $salt = New-PSTermRandomBytes -Count 16
        $passwordKey = Get-PSTermPasswordKey -Password $Password -Salt $salt -Iterations $Iterations
        $wrapped = Protect-PSTermVaultString -Key $passwordKey -Name $id -Value ([Convert]::ToBase64String($dataKey))
        $secrets[$script:PSTermVaultEntry] = "1|$id|$Iterations|$([Convert]::ToBase64String($salt))|$wrapped"
        foreach ($name in @($plain.Keys)) { $secrets[$name] = 'v:' + (Protect-PSTermVaultString -Key $dataKey -Name $name -Value $plain[$name]) }

        Save-PSTermVaultKey -Id $id -Key $dataKey
        Save-PSTermVaultFile -Root $Root -Secrets $secrets
        if ($old) { Remove-PSTermVaultKey -Id $old.Id }
        [pscustomobject]@{ Moved = $plain.Count; Unreadable = $unreadable }
    }
    finally { if ($lock) { $lock.Dispose() } }
}

function Unlock-PSTermVault {
    <# Give this PC the master password. $false when it is not the right one. #>
    param([Parameter(Mandatory)][string]$Root, [Parameter(Mandatory)][AllowEmptyString()][string]$Password)

    $header = Get-PSTermVaultHeader -Secrets (Import-PSTermSecrets -Root $Root)
    if (-not $header -or -not $Password) { return $false }
    $passwordKey = Get-PSTermPasswordKey -Password $Password -Salt $header.Salt -Iterations $header.Iterations
    $text = Unprotect-PSTermVaultString -Key $passwordKey -Name $header.Id -Value $header.Wrapped
    if (-not $text) { return $false }
    Save-PSTermVaultKey -Id $header.Id -Key ([Convert]::FromBase64String($text))
    [void](Update-PSTermVaultEntries -Root $Root)
    $true
}

function Lock-PSTermVault {
    <# Forget the key on this PC: the master password is asked for again. #>
    param([Parameter(Mandatory)][string]$Root)
    $header = Get-PSTermVaultHeader -Secrets (Import-PSTermSecrets -Root $Root)
    if ($header) { Remove-PSTermVaultKey -Id $header.Id }
}

function Disable-PSTermVault {
    <# Back to DPAPI: the passwords stay readable on this PC only. #>
    param([Parameter(Mandatory)][string]$Root)

    # Read and written under one lock: another PC on the folder may be saving a password meanwhile.
    $lock = Lock-PSTermFile -Path (Get-PSTermSecretPath -Root $Root)
    try {
        $secrets = Import-PSTermSecrets -Root $Root
        $header = Get-PSTermVaultHeader -Secrets $secrets
        if (-not $header) { return }
        if (-not (Get-PSTermVaultKey -Secrets $secrets)) { throw 'Unlock with the master password first.' }
        foreach ($name in @($secrets.Keys)) {
            if ($name -eq $script:PSTermVaultEntry -or -not ([string]$secrets[$name]).StartsWith('v:')) { continue }
            $value = Read-PSTermSecretEntry -Secrets $secrets -Key $name
            if ($null -ne $value) { $secrets[$name] = Protect-PSTermString -Value $value }
        }
        $secrets.Remove($script:PSTermVaultEntry)
        Save-PSTermVaultFile -Root $Root -Secrets $secrets
        Remove-PSTermVaultKey -Id $header.Id
    }
    finally { if ($lock) { $lock.Dispose() } }
}

function Remove-PSTermVault {
    <# For a forgotten master password: it goes, and with it every password saved under it. Returns how many. #>
    param([Parameter(Mandatory)][string]$Root)

    # Read and written under one lock: another PC on the folder may be saving a password meanwhile.
    $lock = Lock-PSTermFile -Path (Get-PSTermSecretPath -Root $Root)
    try {
        $secrets = Import-PSTermSecrets -Root $Root
        $header = Get-PSTermVaultHeader -Secrets $secrets
        $lost = @($secrets.Keys | Where-Object { ([string]$secrets[$_]).StartsWith('v:') })
        foreach ($name in $lost) { $secrets.Remove($name) }
        $secrets.Remove($script:PSTermVaultEntry)
        Save-PSTermVaultFile -Root $Root -Secrets $secrets
        if ($header) { Remove-PSTermVaultKey -Id $header.Id }
        $lost.Count
    }
    finally { if ($lock) { $lock.Dispose() } }
}
