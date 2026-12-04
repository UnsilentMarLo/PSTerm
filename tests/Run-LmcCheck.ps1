<#
.SYNOPSIS
    Check the LANCOM Management Cloud source against the real cloud, without showing anything of yours.
.DESCRIPTION
    Reads the projects and some of their devices (GET requests only) and prints counts, field names and the
    values of the fixed lists (state, kind). No project names, device names, serial numbers or addresses are
    printed, so the output can be passed on. The API key is asked for and kept nowhere.
.PARAMETER MaxProjects
    How many projects to read devices from. 0 reads all of them.
.EXAMPLE
    .\tests\Run-LmcCheck.ps1
#>
param(
    [Security.SecureString]$Key,
    [int]$MaxProjects = 3,
    [string]$BaseUrl = 'https://cloud.lancom.de',
    [switch]$AllowInsecure
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. (Join-Path (Split-Path -Parent $PSScriptRoot) 'src\CloudLmc.ps1')

if (-not $Key) { $Key = Read-Host -Prompt 'LMC API key (not shown, not stored)' -AsSecureString }
$pointer = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($Key)
try { $plain = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($pointer).Trim() }
finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($pointer) }
if ($plain -notmatch '^[\x21-\x7e]+$') { throw 'That is not an API key: it is empty or holds characters a key cannot have.' }

function Read-Answer {
    param([string]$Path)
    $headers = @{ Authorization = "LMC-API-KEY $plain"; Accept = 'application/json, application/stream+json' }
    $text = Invoke-PSTermCloudGet -Url "$($BaseUrl.TrimEnd('/'))$Path" -Headers $headers -Service 'LMC' -AllowInsecure:$AllowInsecure
    $start = $text.TrimStart([char[]]@([char]0xFEFF, ' ', "`r", "`n", "`t"))
    $shape = 'empty'
    if ($start.StartsWith('[')) { $shape = 'a JSON array' }
    elseif ($start.StartsWith('{')) { $shape = 'JSON objects' }
    elseif ($start.StartsWith('data:')) { $shape = 'an event stream' }
    elseif ($start) { $shape = "text starting with '$($start.Substring(0, 1))'" }
    Write-Host "  answer: $($text.Length) characters, $shape"
    ConvertFrom-PSTermJsonList -Text $text
}

function Show-Counts {
    param([string]$Title, [object[]]$Values)
    $parts = @($Values | Group-Object { if ("$_") { "$_" } else { '(empty)' } } | Sort-Object Name | ForEach-Object { "$($_.Name) $($_.Count)" })
    Write-Host "  ${Title}: $($parts -join ', ')"
}

function Get-AddressClass {
    param([string]$Address)
    if (-not $Address) { return 'none' }
    $ip = $null
    if (-not [Net.IPAddress]::TryParse($Address, [ref]$ip)) { return 'not an address' }
    if ($ip.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork) { return 'IPv6' }
    $b = $ip.GetAddressBytes()
    if ($b[0] -eq 10 -or ($b[0] -eq 172 -and $b[1] -ge 16 -and $b[1] -le 31) -or ($b[0] -eq 192 -and $b[1] -eq 168)) { return 'private' }
    if ($b[0] -eq 100 -and $b[1] -ge 64 -and $b[1] -le 127) { return 'carrier NAT' }
    if ($b[0] -eq 127 -or ($b[0] -eq 169 -and $b[1] -eq 254)) { return 'loopback or link-local' }
    'public'
}

# Messages name the path asked for; a project id in it is blanked.
function Get-SafeMessage { param([string]$Text) $Text -replace '[0-9a-fA-F]{8}-[0-9a-fA-F-]{27}', '<id>' }

try {
    Write-Host "Accounts"
    $accounts = @(Read-Answer '/cloud-service-auth/accounts')
    Write-Host "  $($accounts.Count) account(s)"
    Show-Counts 'type' @($accounts | ForEach-Object { Get-PSTermJsonText $_ 'type' })
    $projects = @($accounts | Where-Object { (Get-PSTermJsonText $_ 'type') -eq 'PROJECT' })
    $read = $projects
    if ($MaxProjects -gt 0) { $read = @($projects | Select-Object -First $MaxProjects) }

    $number = 0
    foreach ($project in $read) {
        $number++
        Write-Host "`nProject $number of $($projects.Count)"
        $id = Get-PSTermJsonText $project 'id'
        if ($id -notmatch '^[A-Za-z0-9-]+$') { Write-Host '  its id has an unexpected form; skipped' -ForegroundColor Yellow; continue }
        try { $items = @(Read-Answer "/cloud-service-devices/accounts/$id/devices") }
        catch { Write-Host "  $(Get-SafeMessage $_.Exception.Message)" -ForegroundColor Yellow; continue }
        Write-Host "  $($items.Count) device(s)"
        if (-not $items.Count) { continue }
        $names = @($items | ForEach-Object { $_.PSObject.Properties.Name } | Sort-Object -Unique)
        $inner = @($items | ForEach-Object { if ($_.PSObject.Properties.Name -contains 'status' -and $_.status) { $_.status.PSObject.Properties.Name } } | Sort-Object -Unique)
        Write-Host "  fields: $($names -join ' ')"
        Write-Host "  status fields: $($inner -join ' ')"
        $devices = @($items | ForEach-Object { ConvertFrom-PSTermLmcDevice -Item $_ })
        foreach ($field in 'Id', 'Name', 'Model', 'Serial', 'Mac', 'Address', 'Site', 'Firmware') {
            $filled = @($devices | Where-Object { $_.$field }).Count
            Write-Host "  $field filled in: $filled of $($devices.Count)"
        }
        Show-Counts 'state' @($devices | ForEach-Object { $_.State })
        Show-Counts 'kind' @($devices | ForEach-Object { $_.Kind })
        Show-Counts 'firmware state' @($devices | ForEach-Object { $_.FirmwareState })
        Show-Counts 'addresses' @($devices | ForEach-Object { Get-AddressClass $_.Address })
    }
    Write-Host "`nDone. Nothing was changed in the cloud." -ForegroundColor Green
}
catch {
    Write-Host "`n$(Get-SafeMessage $_.Exception.Message)" -ForegroundColor Red
    exit 1
}
finally { $plain = $null }
