@{
    RootModule            = 'PSTerm.psm1'
    ModuleVersion         = '2.10.0'
    GUID                  = '6f0c4c1e-3b52-4f0a-9d57-8c1f3d2a7b64'
    Author                = 'PSTerm'
    Description           = 'The device engine of PSTerm, the PowerShell-native terminal for network engineers: log in to serial, Telnet and SSH devices, run commands, parse show output with TextFSM, apply configuration safely, back up and compare configurations. No window; the terminal itself is started with PSTerm.ps1.'
    PowerShellVersion     = '5.1'
    CompatiblePSEditions  = @('Desktop', 'Core')
    FunctionsToExport     = @(
        'Connect-PSTermDevice', 'Disconnect-PSTermDevice', 'Invoke-PSTermCommand', 'Send-PSTermConfig', 'Save-PSTermConfigBackup'
        'ConvertFrom-PSTermCommandOutput', 'ConvertFrom-PSTermTextFsm', 'ConvertFrom-PSTermTextFsmSet', 'Find-PSTermTextFsmTemplate'
        'ConvertFrom-PSTermIosVersion', 'ConvertFrom-PSTermIosInventory', 'ConvertFrom-PSTermIosInterfaces', 'ConvertFrom-PSTermIosInterfaceStatus'
        'ConvertFrom-PSTermIosTransceiver', 'ConvertFrom-PSTermIosCdp', 'ConvertFrom-PSTermIosLldp', 'ConvertFrom-PSTermIosCpu'
        'ConvertFrom-PSTermIosMemory', 'ConvertFrom-PSTermIosMacTable', 'ConvertFrom-PSTermIosArp', 'ConvertFrom-PSTermIosInterfaceDescription'
        'Compare-PSTermConfig', 'Format-PSTermConfigDiff', 'Test-PSTermCompliance'
        'New-PSTermProfile', 'Import-PSTermProfiles', 'Save-PSTermProfiles', 'Get-PSTermProfileById', 'Set-PSTermProfile', 'Remove-PSTermProfile'
        'ConvertFrom-PSTermQuickConnect', 'Get-PSTermProfileTarget', 'Set-PSTermCredential', 'Get-PSTermCredentialById'
        'Import-PSTermSecureCrt', 'Import-PSTermMobaXterm', 'Import-PSTermMRemoteNG', 'Get-PSTermNetBoxDevices', 'ConvertFrom-PSTermNetBoxDevices'
        'Import-PSTermSessions', 'Export-PSTermSessions', 'Merge-PSTermImportedSessions'
        'Get-PSTermTopology', 'Get-PSTermVersion', 'Get-PSTermSshVersion'
    )
    CmdletsToExport       = @()
    VariablesToExport     = @()
    AliasesToExport       = @()
    PrivateData           = @{
        PSData = @{
            Tags       = @('network', 'cisco', 'ssh', 'telnet', 'serial', 'textfsm', 'automation', 'terminal')
            LicenseUri = 'https://github.com/UnsilentMarLo/PSTerm/blob/main/LICENSE'
            ProjectUri = 'https://github.com/UnsilentMarLo/PSTerm'
        }
    }
}
