# Writing a plugin

A plugin is a folder with two files. It runs **once per device**; PSTerm runs it for every
device you pick, up to ten at the same time, and puts the rows together.

```
Plugins\
  my-check\
    plugin.json
    main.ps1
```

Your own plugins live in a `Plugins` folder next to `PSTerm.ps1`. The ones that ship with
PSTerm are in `src\Plugins` and are good examples.

## main.ps1

The `param()` block is the form. Every parameter except `$Session` and `$Target` becomes a
field: a switch or `[bool]` is a checkbox, a number is a number box, `[ValidateSet(...)]` is
a drop-down, `[string[]]` is a multi-line box, anything else is a text box. The default value
is the field's starting value, and the comment-based help of the script (`.PARAMETER Name`)
is the tooltip.

```powershell
<#
.PARAMETER MinErrors
    An interface is marked when one of its error counters has reached this number.
#>
param(
    [Parameter(Mandatory)]$Session,   # the open session: required
    $Target,                          # optional: Name, Address and Type of the device
    [switch]$OnlyProblems,
    [int]$MinErrors = 1
)

$device = Get-PSTermSessionHostname -Session $Session
$r = Invoke-PSTermCommand $Session 'show interfaces' -TimeoutSec 100 -ThrowOnError

foreach ($i in ConvertFrom-PSTermIosInterfaces $r.Lines) {
    if ($OnlyProblems -and $i.InErrors -lt $MinErrors) { continue }
    [pscustomobject][ordered]@{ Device = $device; Interface = $i.Interface; InErrors = $i.InErrors }
}
```

Whatever the script returns becomes rows: one object per row, one property per column. The
host adds a `Target` column (the connection's name) at the front. Numbers stay numbers, so the
table sorts properly; lists are joined with commas.

What a script can use:

| | |
|---|---|
| `Invoke-PSTermCommand $Session 'show ...'` | runs a command and waits for the prompt. Returns `Lines`, `Text`, `Succeeded`, `Error`, `TimedOut`. `-ThrowOnError` fails the device when the command is refused |
| `Get-PSTermSessionHostname -Session $Session` | the device's own name, read from its prompt |
| `ConvertFrom-PSTermIosVersion`, `...Inventory`, `...Interfaces`, `...InterfaceStatus`, `...Transceiver`, `...Cdp`, `...Lldp`, `...Cpu`, `...Memory` | turn the text of a `show` command into objects (`src\DeviceParsers.ps1`) |
| `Get-PSTermShortPort`, `Get-PSTermShortName` | `GigabitEthernet0/10` becomes `Gi0/10`; `sw1.example.net` becomes `sw1` |
| `ConvertTo-PSTermMac`, `ConvertFrom-PSTermIosMacTable`, `...Arp`, `...InterfaceDescription` | a MAC address in any notation becomes `0011.2233.4455`; the MAC table, ARP table and interface descriptions into objects (`src\DeviceParsersNet.ps1`) |
| `Get-PSTermRunningConfig`, `Get-PSTermConfigBlocks`, `Test-PSTermCompliance`, `Protect-PSTermConfigText` | read the running configuration, split it into indented blocks, check it against rules, and mask secrets in it (`src\Compliance.ps1`) |
| `$PSTermPluginFolder` | the plugin's own folder, for a data file shipped next to the script (the compliance rules are one) |

Throwing an error fails that device only, with your message in the *Devices* view.

## plugin.json

```json
{
  "title": "My check",
  "description": "One sentence shown under the plugin's name.",
  "version": "1.0",
  "timeoutSec": 120,
  "enter": true,
  "topology": false,
  "finish": "report.ps1",
  "parameters": {
    "MinErrors": { "label": "Errors that count as a problem", "tip": "Optional; overrides the help text" }
  }
}
```

| Field | Meaning |
|---|---|
| `title`, `description`, `version` | what the window shows |
| `script` | the script's file name; `main.ps1` if left out. Must be in the plugin's own folder |
| `timeoutSec` | how long one device may take, counted from when it starts. It is stopped when it runs over |
| `enter` | go to privileged mode after login (default `true`) |
| `topology` | the rows are neighbor rows (`Device`, `LocalPort`, `RemoteDevice`, `RemotePort`, ...); the window offers a diagram |
| `access` | `read` (the only value that runs today) |
| `parameters` | a nicer label or a tip for a form field, by parameter name |
| `finish` | optional: a second script, run once when every device is done (below) |

## A script for the whole run

`main.ps1` sees one device. When something has to be made of the whole run, such as the report of the
*Change check* plugin, name a second script in `finish`. It runs once, after the last device, in a
runspace like a device's (no open session, and no secret store), with 60 seconds to finish. It does not
run when the run was stopped.

```powershell
param($Hosts, $Rows, [hashtable]$Parameter, [datetime]$Started)
```

`Hosts` is how each device went (`Target`, `Status`, `Error`, ...), the ones that failed included; `Rows`
is every row returned; `Parameter` holds the form's values; `Started` is when the run began. The script may
return one object with `ReportPath`, a file it wrote (the window offers *Open report*), and `Rows`, further
rows for the table. If it fails, the results stay and the window says why.

## What a plugin cannot do

* **Change a device.** The session is read-only, decided by what is allowed rather than by what
  is forbidden: a command must start with `show`, `ping`, `traceroute`, `terminal length|width N`,
  `dir`, `more` or `verify`, hold only printable ASCII (no control characters, no look-alike
  letters), and may be piped only into `begin`, `include`, `exclude`, `section` or `count` (or an
  abbreviation of one). Everything else, `redirect`, `tee`, `append` and abbreviations such as
  `| redi` included, is refused whatever the script does. A driver for another maker names its own
  look-only commands (`readOnlyPattern`, such as `display` for Huawei); a driver with
  `"configChanges": "none"` is read-only in every session, not only in plugins. `$Session.SendRaw` throws. Refused
  commands appear in the run's log as `(refused)`.
* **Be handed a password.** PSTerm resolves the saved credential and logs in; the script gets an
  open session, and the code that reads the secret store, the settings and the connection file is
  not loaded into the plugin's runspace. This keeps a careless script away from a password. It is
  not a defense against a hostile one - see the next section.

## What a plugin *can* do, and the approval

A plugin is PowerShell code and it runs on your computer with your rights - the read-only
session limits what it can do to a *device*, not to your machine. So a plugin that is not part
of PSTerm asks for approval the first time it runs, showing where it came from. The approval is
for exactly those files (a hash, checked again just before every run); change a byte and it asks
again. There is no sandbox: a plugin could read your files, use the network or call .NET directly,
and nothing in PSTerm stops that. Read a plugin before approving it and run only plugins you trust.

## Where the logs are

`Logs\plugins\<date>-<plugin>.log`: who ran it, the hash of the files, the parameters, and per
device its status, time, and every command that was sent. The window's *Open log* button opens
the last one.

## From a script

The window is a thin layer over a few functions (`src\Plugins.ps1`), usable without it:

```powershell
$plugin = Get-PSTermPlugin -Root $root -Id 'device-health'
$run = Invoke-PSTermPlugin -Plugin $plugin -Target $profiles -Store $store -Root $root `
        -Credential 'lab login' -EnableCredential 'lab enable' -ThrottleLimit 10
$run.Rows | Export-Csv health.csv -NoTypeInformation
$run.Hosts          # how each device went
```
