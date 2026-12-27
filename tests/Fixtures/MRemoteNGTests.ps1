# Dot-sourced by Run-DeviceTests.ps1 (it uses that script's Test-Case and asserts): the mRemoteNG importer.
# The sample file is written out here; it is made up (host names and addresses from the documentation
# ranges, a password field holding a marker), in the format mRemoteNG writes.
Write-Host "`nInventory importer (mRemoteNG)" -ForegroundColor Yellow

# Root attributes and nodes as confCons.xml has them; only the attributes the importer looks at.
$script:MRemoteNGSample = @'
<?xml version="1.0" encoding="utf-8"?>
<mrng:Connections xmlns:mrng="http://mremoteng.org" Name="Connections" Export="False" EncryptionEngine="AES" BlockCipherMode="GCM" KdfIterations="1000" FullFileEncryption="False" Protected="NotReallyAKeyCheck==" ConfVersion="2.6">
  <Node Name="Lab" Type="Container" Descr="the lab" Username="labuser" Password="SECRET-MARKER-1" Hostname="" Protocol="SSH2" Port="22" InheritUsername="False">
    <Node Name="core-sw" Type="Connection" Descr="Core switch &amp; router" Username="" Password="SECRET-MARKER-2" Hostname="192.0.2.1" Protocol="SSH2" Port="22" InheritUsername="True" InheritPort="False" InheritProtocol="False" InheritDescription="False" />
    <Node Name="Edge/West" Type="Container" Descr="edge devices" Username="ignored" Hostname="" Protocol="Telnet" Port="2323" InheritUsername="True" InheritDescription="False">
      <Node Name="edge-sw" Type="Connection" Descr="own text" Username="own-name" Hostname="198.51.100.7" Protocol="RDP" Port="3389" InheritUsername="True" InheritPort="True" InheritProtocol="True" InheritDescription="True" />
      <Node Name="jump" Type="Connection" Descr="" Username="ops" Hostname="jump.example.com" Protocol="SSH1" Port="2222" InheritUsername="False" InheritPort="False" InheritProtocol="False" />
    </Node>
  </Node>
  <Node Name="Windows" Type="Container" Descr="" Username="winadmin" Hostname="" Protocol="RDP" Port="3389">
    <Node Name="desktop1" Type="Connection" Hostname="192.0.2.30" Protocol="RDP" Port="3389" InheritProtocol="True" />
    <Node Name="desktop2" Type="Connection" Hostname="192.0.2.31" Protocol="RDP" Port="3389" />
    <Node Name="screen" Type="Connection" Hostname="192.0.2.32" Protocol="VNC" Port="5900" />
    <Node Name="web" Type="Connection" Hostname="www.example.com" Protocol="HTTPS" Port="443" />
  </Node>
  <Node Name="top-router" Type="Connection" Descr="at the top" Username="admin" Password="SECRET-MARKER-3" Hostname="2001:db8::1" Protocol="SSH2" Port="22" InheritUsername="True" />
  <Node Name="" Type="Connection" Username="" Hostname="192.0.2.40" Protocol="Telnet" Port="not a number" />
  <Node Name="no-address" Type="Connection" Hostname="" Protocol="SSH2" Port="22" />
  <Node Name="Empty folder" Type="Container" Hostname="" Protocol="RDP" />
</mrng:Connections>
'@

function New-MRemoteNGFile {
    param([Parameter(Mandatory)][string]$Text)
    $file = Join-Path ([System.IO.Path]::GetTempPath()) ('psterm-mrng-' + [guid]::NewGuid().ToString('N') + '.xml')
    [System.IO.File]::WriteAllText($file, $Text, (New-Object System.Text.UTF8Encoding($true)))
    $file
}

# What Import-PSTermMRemoteNG says about a file it refuses.
function Get-MRemoteNGRefusal {
    param([Parameter(Mandatory)][string]$Text)
    $file = New-MRemoteNGFile $Text
    try { Import-PSTermMRemoteNG -Path $file | Out-Null; 'no error' }
    catch { $_.Exception.Message }
    finally { Remove-Item -LiteralPath $file -Force -ErrorAction SilentlyContinue }
}

Test-Case 'mRemoteNG: folders, SSH and Telnet connections and what they inherit come across' {
    $file = New-MRemoteNGFile $script:MRemoteNGSample
    try {
        $r = Import-PSTermMRemoteNG -Path $file
        $by = @{}; foreach ($p in @($r.Profiles)) { $by[$p.name] = $p }
        Assert-Equal 'core-sw,edge-sw,jump,top-router,192.0.2.40' (@($r.Profiles | ForEach-Object name) -join ',') 'in the order of the file'
        $core = $by['core-sw']
        Assert-Equal 'SSH|mRemoteNG/Lab|192.0.2.1|22|labuser' "$($core.type)|$($core.folder)|$($core.ssh.host)|$($core.ssh.port)|$($core.ssh.user)" 'the user name of the folder'
        Assert-Equal 'Core switch & router' $core.notes
        $edge = $by['edge-sw']
        Assert-Equal 'Telnet|mRemoteNG/Lab/Edge-West|198.51.100.7|2323' "$($edge.type)|$($edge.folder)|$($edge.telnet.host)|$($edge.telnet.port)" 'protocol and port of the folder; a slash in its name'
        Assert-Equal 'edge devices' $edge.notes 'InheritDescription takes the folder''s Descr'
        $jump = $by['jump']
        Assert-Equal 'SSH|jump.example.com|2222|ops' "$($jump.type)|$($jump.ssh.host)|$($jump.ssh.port)|$($jump.ssh.user)"
        Assert-Equal 'mRemoteNG|2001:db8::1|admin' "$($by['top-router'].folder)|$($by['top-router'].ssh.host)|$($by['top-router'].ssh.user)" 'at the top there is nothing to inherit from'
        Assert-Equal 'Telnet|23' "$($by['192.0.2.40'].type)|$($by['192.0.2.40'].telnet.port)" 'no name: the address; no usable port: the default'
    }
    finally { Remove-Item -LiteralPath $file -Force -ErrorAction SilentlyContinue }
}
Test-Case 'mRemoteNG: a value inherited through two folders comes from the first that has its own' {
    $file = New-MRemoteNGFile @'
<Connections FullFileEncryption="False" ConfVersion="2.6">
  <Node Name="A" Type="Container" Username="from-a" Protocol="SSH2" Port="2022">
    <Node Name="B" Type="Container" Username="" Protocol="RDP" Port="3389" InheritUsername="True" InheritProtocol="True" InheritPort="True">
      <Node Name="sw" Type="Connection" Hostname="192.0.2.5" Username="" Protocol="RDP" Port="3389" InheritUsername="true" InheritProtocol="true" InheritPort="true" />
      <Node Name="very-old" Type="Connection" Hostname="192.0.2.6" Username="" Protocol="RDP" Port="3389" Inherit="True" />
    </Node>
  </Node>
</Connections>
'@
    try {
        $p = @((Import-PSTermMRemoteNG -Path $file -BaseFolder 'Old').Profiles)
        Assert-Equal 'SSH|Old/A/B|from-a|2022' "$($p[0].type)|$($p[0].folder)|$($p[0].ssh.user)|$($p[0].ssh.port)"
        Assert-Equal 'SSH|192.0.2.6|from-a|2022' "$($p[1].type)|$($p[1].ssh.host)|$($p[1].ssh.user)|$($p[1].ssh.port)" 'Inherit="True" of very old files keeps the address'
    }
    finally { Remove-Item -LiteralPath $file -Force -ErrorAction SilentlyContinue }
}
Test-Case 'mRemoteNG: other protocols are counted by kind, and SSH 1 is mentioned' {
    $file = New-MRemoteNGFile $script:MRemoteNGSample
    try {
        $r = Import-PSTermMRemoteNG -Path $file
        Assert-Equal 'RDP connections (2);VNC connections (1);HTTPS connections (1);connections with no host name (1)' (@($r.Left) -join ';')
        Assert-True ($r.Note -match '^1 connection used SSH version 1') "note: $($r.Note)"
    }
    finally { Remove-Item -LiteralPath $file -Force -ErrorAction SilentlyContinue }
}
Test-Case 'mRemoteNG: no password is taken over' {
    $file = New-MRemoteNGFile $script:MRemoteNGSample
    try {
        $r = Import-PSTermMRemoteNG -Path $file
        Assert-True (($r | ConvertTo-Json -Depth 8) -notmatch 'SECRET-MARKER') 'a password field is in the result'
    }
    finally { Remove-Item -LiteralPath $file -Force -ErrorAction SilentlyContinue }
}
Test-Case 'mRemoteNG: a completely encrypted file is refused, with the way to export it' {
    $m = Get-MRemoteNGRefusal '<?xml version="1.0" encoding="utf-8"?><mrng:Connections xmlns:mrng="http://mremoteng.org" FullFileEncryption="True" ConfVersion="2.6">bm90IHJlYWxseSBlbmNyeXB0ZWQ=</mrng:Connections>'
    Assert-True ($m -match 'completely encrypted' -and $m -match 'Completely encrypt connection file' -and $m -match 'Export to File') $m
}
Test-Case 'mRemoteNG: a document type is refused, so no entity is expanded and no outside file is read' {
    $secret = New-MRemoteNGFile 'OUTSIDE-FILE-MARKER'
    try {
        $uri = ([Uri]$secret).AbsoluteUri
        $m = Get-MRemoteNGRefusal "<?xml version=`"1.0`"?><!DOCTYPE Connections [<!ENTITY x SYSTEM `"$uri`">]><Connections><Node Name=`"a`" Type=`"Connection`" Protocol=`"SSH2`" Hostname=`"&x;`" /></Connections>"
        Assert-True ($m -match 'could not be read as XML' -and $m -match 'DTD' -and $m -notmatch 'OUTSIDE-FILE-MARKER') $m
    }
    finally { Remove-Item -LiteralPath $secret -Force -ErrorAction SilentlyContinue }
}
Test-Case 'mRemoteNG: text that is not XML, other XML and a missing file are refused' {
    Assert-True ((Get-MRemoteNGRefusal 'just some text') -match 'could not be read as XML') 'text'
    Assert-True ((Get-MRemoteNGRefusal '<Sessions><Node Name="a" /></Sessions>') -match 'not an mRemoteNG connection file') 'other XML'
    $m = try { Import-PSTermMRemoteNG -Path (Join-Path ([System.IO.Path]::GetTempPath()) 'psterm-mrng-none.xml') | Out-Null; 'no error' } catch { $_.Exception.Message }
    Assert-True ($m -match 'does not exist') $m
}
