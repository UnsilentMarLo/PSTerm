# PSTerm as a module: the device engine, the parsers and the stores, with no window.
#
#   Import-Module .\PSTerm.psd1
#   $s = Connect-PSTermDevice -Profile $profile -Store $store -Root $root -Enter
#   (Invoke-PSTermCommand $s 'show ip interface brief' -Parse).Rows
#
# The window itself is not part of the module: it is started with PSTerm.ps1. Both load the same files from src\.

Set-StrictMode -Version Latest

$script:PSTermModuleRoot = $PSScriptRoot

# The core is C# that the in-box compiler builds on first use (and caches in bin\), and it references WinForms.
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing

. (Join-Path $PSScriptRoot 'src\Bootstrap.ps1')
Initialize-PSTermCore -Root $PSScriptRoot

# The same order as PSTerm.ps1, without the files in src\Ui.
foreach ($file in 'Settings', 'Secrets', 'Profiles', 'Store', 'Importers', 'CloudLmc', 'Connect', 'Device', 'DeviceParsers', 'DeviceParsersNet',
    'TextFsm', 'SshNegotiation', 'HostKeyChange', 'Version', 'Update', 'Shortcuts', 'Compliance', 'Topology', 'Highlights', 'PasteGuard',
    'Snippets', 'Workspaces', 'SnippetScript', 'Reconnect', 'Broadcast', 'Plugins', 'Rollout', 'RolloutRun') {
    $path = Join-Path $PSScriptRoot "src\$file.ps1"
    if (Test-Path -LiteralPath $path) { . $path }
}

# What is meant to be called from a script. Everything else in src\ is the program's own plumbing.
Export-ModuleMember -Function @(
    # talking to a device
    'Connect-PSTermDevice', 'Disconnect-PSTermDevice', 'Invoke-PSTermCommand', 'Send-PSTermConfig', 'Save-PSTermConfigBackup'
    # reading what a device printed
    'ConvertFrom-PSTermCommandOutput', 'ConvertFrom-PSTermTextFsm', 'ConvertFrom-PSTermTextFsmSet', 'Find-PSTermTextFsmTemplate'
    'ConvertFrom-PSTermIosVersion', 'ConvertFrom-PSTermIosInventory', 'ConvertFrom-PSTermIosInterfaces', 'ConvertFrom-PSTermIosInterfaceStatus'
    'ConvertFrom-PSTermIosTransceiver', 'ConvertFrom-PSTermIosCdp', 'ConvertFrom-PSTermIosLldp', 'ConvertFrom-PSTermIosCpu'
    'ConvertFrom-PSTermIosMemory', 'ConvertFrom-PSTermIosMacTable', 'ConvertFrom-PSTermIosArp', 'ConvertFrom-PSTermIosInterfaceDescription'
    # configurations
    'Compare-PSTermConfig', 'Format-PSTermConfigDiff', 'Test-PSTermCompliance'
    # connections, stores and credentials
    'New-PSTermProfile', 'Import-PSTermProfiles', 'Save-PSTermProfiles', 'Get-PSTermProfileById', 'Set-PSTermProfile', 'Remove-PSTermProfile'
    'ConvertFrom-PSTermQuickConnect', 'Get-PSTermProfileTarget', 'Set-PSTermCredential', 'Get-PSTermCredentialById'
    # inventories
    'Import-PSTermSecureCrt', 'Import-PSTermMobaXterm', 'Import-PSTermMRemoteNG', 'Get-PSTermNetBoxDevices', 'ConvertFrom-PSTermNetBoxDevices'
    'Import-PSTermSessions', 'Export-PSTermSessions', 'Merge-PSTermImportedSessions'
    # the network
    'Get-PSTermTopology', 'Get-PSTermVersion', 'Get-PSTermSshVersion'
)
