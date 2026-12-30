# PSTerm

A serial, SSH and Telnet terminal written in PowerShell, with a real VT/xterm
emulator and a tabbed GUI. Copy the folder to a Windows machine and run it — no
installer, no runtime to deploy, no third-party binaries.

```
PSTerm.cmd
```

That is the whole install. The first launch compiles the native core with the C#
compiler that already ships with Windows and caches it; later launches are
instant.

**Where `cmd` is disabled** (a company PC), start it once from PowerShell, in the
PSTerm folder:

```powershell
powershell -ExecutionPolicy Bypass -File .\PSTerm.ps1
```

If Windows asks whether to run `PSTerm.ps1` because the folder was downloaded, answer *Run once*: PSTerm
then removes the downloaded-from-the-internet mark from its own files, so nothing else is asked, now or
later. Where a company policy stops even that, run this once; it does the same by itself:

```powershell
powershell -ExecutionPolicy Bypass -File .\Unblock-PSTerm.ps1
```

(*Run with PowerShell* in the right-click menu of `PSTerm.ps1` does the same where
your execution policy allows it.) At the first start PSTerm offers to put shortcuts on the desktop, in
the Start menu and in a folder you choose; it also keeps a **`PSTerm.lnk`** next to itself. Double-click
one of those from now on. *Menu > Settings > Create shortcuts* makes them later. If you move the folder,
start it once from PowerShell again and the shortcut is corrected.

**Updates.** Once a day PSTerm asks GitHub whether there is a newer release;
nothing but the question is sent, and *Settings > Check for updates once a
day* turns it off. When there is one, an **Update** button appears beside *Menu*:
it shows what is new, downloads the release, checks it against its `SHA256SUMS`,
replaces the program files and restarts. Your connections, settings, logs and own
plugins are not touched, the replaced files of the last two updates are kept
under `Logs`, and a git checkout is left to `git pull`. *Menu > Check for updates* asks at any time. The
checksum comes from the same release, so it catches a damaged download, not a
release somebody else managed to publish; the packages are not signed.

**macOS and Linux (preview).** An app for the Mac and Linux over the same core is in
[`macos-linux/`](macos-linux/README.md), with the window of the Windows version and most of its features. Unlike the Windows
version it is a compiled app that carries its own .NET runtime and the Avalonia UI toolkit. Releases carry a
package for it, and it updates itself the same way.

---

## Why it exists

PuTTY is still the default for console work, and it is very good at the part that
matters most — terminal emulation. It is also a session manager with a flat list,
no tabs, and logging you have to remember to turn on before you connect. The
tools that fix the interface usually do it by wrapping PuTTY, or by shipping a
large application that has to be installed.

PSTerm aims at both halves: emulation faithful enough for equipment consoles, in
an interface built the way a terminal would be designed today, in a folder you can
put on a share or a USB stick.

## What it does

**Connections**

| | |
|---|---|
| **SSH** | Runs the OpenSSH client that ships with Windows inside a pseudo-console. Public key and agent authentication, certificates, `ProxyJump` bastions, `~/.ssh/config`, and every cipher OpenSSH supports. Legacy key exchange and ciphers for older equipment are a switch on each connection. When ssh finds nothing in common with a device ("no matching key exchange method / host key type / cipher / MAC found"), PSTerm shows what the device offers and which of those this ssh can still speak, and on your yes adds exactly those (and nothing else) to that connection and tries again. |
| **Serial** | Any baud rate, data bits, parity, stop bits and flow control. The status bar shows the speed and the CTS, DSR and CD lines; *Serial line* in the terminal or tab menu changes the speed or switches DTR and RTS without reconnecting. *Detect speed* there (on macOS and Linux: in the same two menus) is for garbled text: it sends one Enter at each common speed, keeps the one that answers in readable text, offers to save it to the connection, and puts the old speed back if none does. Do not run it while the device is waiting at a `[confirm]` or `[yes]` question: Enter accepts it. Break signal, and automatic recovery when a USB console adapter is unplugged and put back. |
| **Telnet** | Proper RFC 854/856/857/858/1073/1091 negotiation: SGA, ECHO, binary mode, terminal type and window size. |
| **Local** | `cmd`, PowerShell, WSL or any console program in a tab. |

**Terminal**

- xterm/VT220 emulation: cursor addressing, scroll regions, alternate screen,
  insert and delete, tab stops, origin and autowrap modes, device reports.
- DEC Special Graphics, so vendor box-drawing menus render as tables rather than
  a confusing string of letters. Box and block characters are drawn geometrically, so the strokes
  join exactly at any font size or display scaling.
- 16, 256 and 24-bit color; bold, faint, italic, underline, inverse, strike.
- **Keep text readable**: a device can send text in a color that is almost the terminal's
  background (black on a dark terminal), so lines seem to be missing until you select them. Such text
  is lightened or darkened until it can be read, keeping its hue. Text on a background the device set
  itself, hidden text and box characters are left as sent. *Menu > Settings > Terminal* turns it off.
- UTF-8, Latin-1, ASCII or the OEM code page, decoded across read boundaries.
- Scrollback that is wrapped again when the window gets narrower or wider, block and rectangular
  selection, copy-on-select, bracketed paste, mouse reporting. Selected text is marked wherever
  else it is on screen.
- **Find** (`Ctrl+Shift+F`): a bar over the terminal that searches as you type, counts the matches,
  and can match case or take a regular expression. A match that runs over a wrapped line is found too.
- **Command by command**: `Ctrl+Shift+Up` and `Down` jump from one typed command to the next,
  and the terminal's right-click menu copies one command's output and says when it was entered.
  Devices cannot mark their prompts, so PSTerm recognizes them from the lines Enter was pressed on.
- **Keeping output**: *Save scrollback...*, *Start logging...* and *Open log file* in the terminal
  and tab menus work on a tab that is already open. *Show line times* puts the arrival time at the
  right end of lines that leave room.
- **Tell me when** (tab menu): a tab says once, with a sound and a flashing taskbar button, when it
  has gone quiet for 10 seconds or has printed a text you name.
- `Ctrl`+click opens a web address on screen (`http` and `https` only). The bell marks the tab
  and flashes the taskbar.
- One key map with the switches equipment actually disagrees about exposed as
  settings — including **Backspace sends BS or DEL**, the fix for the classic
  "my backspace prints `^H` on this box".
- **Ctrl + mouse wheel** changes the text size of the tab (6 to 40 points), `Ctrl+0`
  returns to the size it was opened with. Nothing is saved.
- **Colors per connection or folder** (editor, *Terminal*): a scheme (Dark, Light, Black, Green or Amber on
  black, Blue, Solarized) and your own text, background and cursor color - a red-tinted background for
  production devices, say. What is not set follows the folder, then *Menu > Settings > Terminal*.
- **Keyword highlighting** (Settings, and *On* / *Off* per connection or folder): `down`, `err-disabled`, `% Invalid input`,
  syslog warnings and errors, non-zero error counters and half duplex are painted in
  color as they are drawn. The text is not changed, so copying, searching and logs are
  the same. Your own rules go in `Profiles\highlights.json`:
  `[ { "pattern": "core-\\d+", "fore": "#6bc7ff" }, { "pattern": "MAINTENANCE", "fore": "#000000", "back": "#ffd54a", "ignoreCase": false } ]`
- A tab in the background whose title turns blue has printed something since you last
  looked at it (a copy that finished, a switch that came back from a reload).

**Interface**

- A toolbar with icons and captions, grouped like the toolbar in Word: new, reconnect,
  duplicate, close; copy, paste, select all; find, clear scrollback, reset
  terminal, serial break; saved credentials; import and export; the connection list
  and the theme. Every button and every field has a tooltip.
- Tabs with a close button, a connection-state dot, a `+` that opens the connection
  editor, and a **color mark** (right-click a tab; named colors or any color) to flag how important it is.
  It stays on that tab; tick *Also for new tabs of this connection* to save it with the connection.
  A row that does not fit gets a scrollbar, and the mouse wheel scrolls it.
- **Split view** (*Layout* on the toolbar, or right-click a tab): as many tabs on screen at once as
  you like, arranged freely. *Layout* offers ready-made arrangements with a picture each (two side by
  side or one above the other, three, four, six, nine, one large with two small ones) and *Split pane
  right*, *Split pane down*, *Close pane* and *Equal sizes* to build your own. Pick up a pane
  by its title bar, or a tab from the tab row, and put it down: the side of a pane makes room for it
  there (a tinted area shows where), the middle of a pane swaps or replaces. A tab held over the tab row
  shows what letting go will do, on the row and beside the pointer: a line where it moves to, or a frame
  around the tab or group it joins. Drag the gap between panes to give one more room (a double-click puts the two panes beside
  it back to equal shares); with many panes the gap shows a line and the panes follow when you let go.
  A click on a tab puts it in the active pane, the one with the colored line; a click into a pane makes
  its tab the current one, which the toolbar and the keys act on. Each title bar carries its tab's marks:
  the group's name at the right on its color, and the tab color along the foot. The tabs on screen
  are gathered in the
  tab row. The arrangement, with the gaps where you left them, is kept for the
  next start, and *Settings > Keys* can put the layouts, splitting, closing and moving between panes
  on keys.
- **Tab groups**, as a browser has them: drop a tab on the middle of another, or right-click a tab >
  *Tab group* > *New group...* for a name and a color. The tabs of a group stand together behind its name,
  under a line of its color; a click on the name folds them away (a tab in front or on screen stays), a
  right-click on it renames, recolors, ungroups or closes the group. Drag a tab onto the group (or between
  two of its tabs) to put it in, and out of it to take it out; drag the name to move the whole group. The
  groups, with their names, colors and folds, are kept with the open sessions.
- **Drag a connection onto the layout**: pick up a connection (or several, or a folder) in the session
  list and let go over the tab row (it opens as a tab between the tabs under the line that shows the
  place) or over a pane (a side of it makes a new pane there, the middle puts the connection in that
  pane; what was there stays open as a tab). A folder opens all its connections as a tab group named
  after it; right-click a folder > *Open all in a tab group* does the same without dragging.
- **Workspaces** are sets of tabs to switch between, for more sessions than one row can hold. The tabs you
  start with are the *Standard* set. Switching to a workspace puts those out of sight, still connected, and
  shows the workspace's own tabs, groups and split layout; switching back shows them as you left them. A
  workspace with nothing open opens the sessions saved in it (more than ten at once are asked about
  first). Make one from the open tabs (*Menu > Workspaces > Save as a workspace...*) or empty (*New
  workspace...*) and save tabs into it later. *Menu > Workspaces > Show workspace list* puts a list
  beside the terminals, resizable, with a context menu: switch, save the open tabs into it, close its
  sessions, rename, delete. It shows how many sessions each set has open, with a dot for new output in one
  that is out of sight. A workspace holds which connections it opens, not their settings, so a changed
  connection opens as it is now and a deleted one is left out and named. A connection that was typed in is
  kept with its settings, without passwords or the lines typed after connecting. At the next start the
  Standard tabs are reopened.
- The *Connect to* box: type `admin@switch1`, `host:2222`, `telnet ts1 2004`,
  `COM3:115200` or `cmd` and press Enter. Saved names and addresses that fit are suggested as you type,
  also with a letter or two wrong; Tab or the arrows take one. *Settings* can turn the bar off.
- Command palette on `Ctrl+Shift+P`. Tab completes, and a misspelled command is still found.
- **The toolbar is yours**: *Menu > Customize toolbar...* (or right-click it) sets one to four rows, what
  each row shows (icons, text, lines between areas, area names; what is off takes no room), and which
  buttons stand where, in areas you can name, with a preview. Commands of the menu can be put on as well.
- **Undo for the connection list**: `Ctrl+Z` and `Ctrl+Y` in the list, or the menu. Every saved version
  is also copied to `Profiles\Backups`. *Menu > Restore connections from a backup...* shows what differs
  between a copy and the list, and for each connection, folder, saved login, separator or pin you choose:
  use the backup (put a deleted one back, delete an added one, revert a changed one), take single fields
  from it, add it as a copy, or keep what is there. The whole list can also be replaced at once.
  Undo takes either back. It also returns the saved passwords of what was deleted, until PSTerm is closed;
  backups hold no passwords.
- A connection list with **folders and subfolders**, a search box, a **Pinned** section,
  drag and drop (connections into folders, folders into folders, onto Pinned), a
  chevron that folds with one click, and right-click menus on folders, connections,
  tabs and the empty list. Hover a folder for `+` (new connection in it) and a
  connection for its pin. Folding a folder leaves the folders inside as they were,
  *Collapse all folders* (right-click) folds every one, and what you folded stays
  folded the next time.
- **Several connections at once**: `Ctrl`+click picks rows one by one, `Shift`+click picks everything from
  the row you clicked last to the one you click now (as in Explorer; `Ctrl`+`Shift` adds the range),
  `Shift`+`Up`/`Down` stretch it, `Ctrl`+`A` picks every connection and `Esc` goes back to one. The button
  beside the search box shows a **checkbox** before each row instead: a box on a folder picks the
  connections in it, a box on a separator picks the ones down to the next separator, and a partly checked
  box means some are picked. With several picked, Enter, the right-click menu and the buttons act on all of
  them: **open** each in a tab (a question first above ten), **Change settings...** (credential, user
  name, port, host-key acceptance, reconnect, device type, DNS domain, tab color, color scheme, logging,
  folder - only the settings you check are written, the rest stays as it is), duplicate, pin, move to a
  folder, check names in DNS, export, and **delete** after one question that says how many connections,
  folders and separators it takes. Dragging one of the picked rows moves them all.
- `<` at the left of the top bar (or `Ctrl+B`) folds the connection list away.
- **Folder settings**: right-click a folder. Every new connection created in it
  starts with that folder's user, device type, ports, terminal behavior (encoding,
  scrollback, keys, font), auto-enable and commands after connecting; existing connections
  are not rewritten. Some settings follow the folder instead, into subfolders too, and
  also for connections that were already there or were imported, until the connection
  sets its own: user name and password (wherever nothing nearer sets them; a subfolder
  with settings of its own passes on what it leaves empty), *Accept new host keys
  automatically*, the DNS domain, colors, highlighting and terminal width, and logging.
  A connection that does not log itself logs the way the nearest folder with logging
  on says; uncheck *Use folder's log settings when logging is off here* on its Logging page to leave one out. A folder's password is only used with that
  folder's user. The editor marks what comes **from folder** and what is the **same
  as folder**.
- **Serial ports appear by themselves**: plug in a console cable and its COM port is
  listed under *Detected serial ports*, with the adapter's name; double-click to open
  it. Nothing is saved unless you choose *Save as connection*. An adapter that Windows
  cannot use (no driver, turned off, an old Prolific chip the driver refuses) is named,
  with what to do, on the serial page of the connection editor and when a serial
  connection finds no port.
- **Notes**: each connection has a *Notes* field. The list shows the note when you point
  at the connection, and the list search and the command palette find it. Notes are not
  encrypted: keep passwords in credentials.
- **Addresses used twice**: *Keep this connection's host key separately* (SSH settings,
  off by default) remembers the host key under the connection instead of under the
  address (ssh `HostKeyAlias`), for customers that all use 192.168.1.1.
- **Order**: *Sort* (right-click a folder, a connection, a separator or the empty list) orders a
  folder by name, host name, IP address, type, or by hand. *By IP address* looks up connections
  that use a host name. Separator lines (*Add separator below*, *Rename* or F2 for their label)
  split a folder into parts that sort on their own.
- **Scan network for SSH** (*Import*, or right-click the list or a folder): give a network
  (`192.168.1.0/24`), a range or host names, up to 4096 addresses, and PSTerm lists the SSH
  servers that answer, with their DNS name and software, and adds the ones you check to a folder.
  It only connects to the port and reads the greeting; no login is tried. Scan only networks you
  are allowed to.
- A serial connection can be saved with **First available port** instead of a COM number: it takes the
  first free adapter (the built-in port only when there is none, Bluetooth never), waits for one if
  nothing is plugged in, and follows the cable if it comes back under another number.
- Import from a **CSV file** (a NetBox IP export works as it is, German headers
  included), from a PSTerm `.psterm` session file, from the PuTTY registry and from
  `~/.ssh/config`. Export a connection, a folder or everything to a `.psterm` file to
  back it up or share it - passwords are never included.
- Import your **inventory** from the tools you are leaving, with the folders kept
  (*Import*, on the toolbar):
  - **SecureCRT**: point it at the `Sessions` folder (`%APPDATA%\VanDyke\Config\Sessions`). SSH, Telnet and serial
    sessions come across with host, port and user; a session that goes through another one (a SecureCRT
    "firewall") becomes a jump host. Its stored passwords are encrypted with SecureCRT's own key and are not read.
  - **MobaXterm**: the `.mxtsessions` file of *Sessions > Export* (or the `MobaXterm.ini`). SSH sessions come
    across, with the user, the port, the comment and the SSH gateways, and Telnet sessions with host and port.
    MobaXterm does not document the file, so only what could be checked is read: SSH against exports found in
    public repositories, Telnet from published templates (no real Telnet export was available). Every other kind of
    session (RDP, VNC, SFTP, serial, a local shell, ...) is counted and reported, not guessed at.
  - **mRemoteNG**: its connection file, `%APPDATA%\mRemoteNG\confCons.xml`, or an XML export. SSH and Telnet
    connections come across with host, port, user and description, the folders as folders, and settings a
    connection inherits from its folder are filled in. RDP, VNC, HTTP and the other protocols are skipped and counted.
    The passwords in the file are not read. A file saved with *Completely encrypt connection file* (Tools > Options >
    Security in mRemoteNG) cannot be read: turn that off and save or export the file again.
  - **NetBox**: the devices of a NetBox server through its REST API, one folder per site, per role or both, each
    reached at its primary IP address. The token needs read access to devices; it goes only to the server you named,
    over https (plain http needs an explicit yes), and can be remembered in the encrypted store, never in the
    connection file. A device with no address is skipped and counted.
  - **LANCOM Management Cloud (LMC)**: the devices of your LMC projects through its REST API, as SSH connections in
    a folder per project, with subfolders per site, per kind of device or both. See below. *New: not yet tried
    against the real cloud.*

  Every import says what was left out, and nothing you made is overwritten: a connection from a file or a server
  that already exists in the same folder is skipped.

- **LANCOM LMC, kept up to date**: *Import > From LANCOM LMC*. Create an API key in your LMC user profile and enable
  it for the projects to read. PSTerm only reads (it never changes anything in the cloud) and sends the key only to
  `cloud.lancom.de` over https; kept on this PC only if you check *Remember*, encrypted for your Windows account.
  Import again whenever you like: a connection follows the cloud's name, address and site unless you changed them
  here, and a device the project no longer lists is kept and marked, never deleted. Hovering a connection shows
  what LMC last said: online or offline, model, firmware, serial. PSTerm connects by SSH to the address LMC
  reports, so your PC has to be able to reach it. A new connection gets the LANCOM device type that fits
  (see *Device types*); LCOS FX firewalls and LCOS SX 3.x switches have none, so check theirs before you run a
  plugin on them.
  To check how the real cloud answers without showing any names or addresses:

  ```powershell
  .\tests\Run-LmcCheck.ps1
  ```
- Dark and light themes, with matching title bars; DPI-aware at any display scaling. *Menu > Settings > Window*
  changes the background, panel, text and highlight color of each theme, with a preview and a color wheel.

**Logging in**

- **SSH user**: never guessed. A connection with no user (and no folder or global
  default) asks for one, instead of letting `ssh` quietly send your Windows account
  name to the device.
- **Saved credentials** (toolbar, or *Menu > Credentials*): a name with a user name and a password. Pick one
  as a connection's or a folder's **Saved credential** and change the password in one place; the same list holds
  enable passwords, key passphrases, and what the toolbar types into a terminal.
- **Connect as** (right-click an SSH or Telnet connection): open it once with another saved credential, or
  (SSH) another user name. The connection itself is not changed.
- **Password** on a connection or a folder, with Show/Hide, where a saved credential is more than you need.
  It is stored encrypted (`Profiles\credentials.dat`: for your Windows account, or under a master
  password, see *Where things are kept*), never in
  `profiles.json`, and typed once at the first password prompt - a wrong one is not
  retried, so it cannot lock the account out.
- **Host keys** are asked about in a dialog with the fingerprints, before the session
  starts, not at a `yes/no` prompt inside the terminal. *Accept new host keys
  automatically* (per connection or per folder) skips the question; a key that later
  *changes* is still refused. When that happens (a replaced, reset or re-keyed device, or someone
  intercepting the connection) PSTerm shows the key it remembers next to the one the device offers now and, only if you say so,
  forgets the old one (`ssh-keygen -R`; the old list is kept as `known_hosts.old`). The new key is then asked about like
  any new device's, never trusted on the way.
- **No common algorithm**: when ssh and an old device share no key exchange method, host key type, cipher or MAC, PSTerm
  says what the device offers, which of those this ssh still has, and offers to allow exactly those for this
  connection (`KexAlgorithms=+...`), warning about weak ones. Nothing changes without your yes, and it is far
  narrower than the *legacy algorithms* checkbox.
- **SSH keys**: pick the key file with *Browse* (OpenSSH format; export a PuTTY `.ppk` from PuTTYgen first).
  On *SSH advanced*: a certificate file, the saved credential that holds the key's passphrase, *Offer only
  this key* (for "Too many authentication failures"), and *Allow RSA with SHA-1* for devices that know only
  `ssh-rsa`.
- **SSH advanced** (the connection editor): the algorithm lists (key exchange, host key types, login key types,
  ciphers, MACs), other `ssh_config` options one per line, and a remote command, for one connection or a whole
  folder. Options that run a program on this PC (`ProxyCommand` and the like) are refused, and so is a list
  ssh would not understand. The page also shows which `ssh.exe` is in use and its version.
- **Port forwarding** (connection editor, *Forwarding*): local, remote and dynamic (SOCKS)
  forwards, one per line. Those from `~/.ssh/config` come along when it is imported.
- **Reconnect automatically** (SSH and Telnet, per connection): when the connection
  drops - a reload, a flapping link - it is opened again in the same tab after 10 s,
  and then less often for about ten minutes (long enough for a switch to reload), with the scrollback kept. It never tries again after the device
  refused the login (that is how an account gets locked), after you typed `exit` or
  `logout`, after a normal end, or when the very first connection failed.
- **Snippets** (toolbar): named blocks of commands with `{{variables}}` that you are
  asked for - the host name and address of a switch fresh out of its box, say. You see
  exactly what will be typed before it is sent; a value that holds a line break is
  refused, so a value cannot add commands. `{{name}}` and `{{host}}` come from the tab.
- **Snippet buttons**: an optional bar under the terminals with a button for each snippet you pin (check
  *Show as button on snippet bar* in the snippet manager, or right-click the bar > *Add a button*).
  A click sends the snippet to the current tab exactly as the Snippets menu does, with the same
  questions, preview and warnings, and the keyboard stays in the terminal. Hover a button for its text;
  right-click it to edit, unpin or move it. Buttons that do not fit are behind *More*. The bar is off
  until something is pinned; *Menu* and the Snippets button show and hide it, and that is remembered.
- **Broadcast** (toolbar): type one line and send it to the tabs you check - for a stack
  or a rack of consoles. Only whole lines, only checked and connected tabs, a tab at a
  password prompt is skipped, and you are asked first.
- **Auto-enable**: when the device shows its `>` prompt, send `enable` (or any
  command) after a delay and answer the password prompt - and the user name prompt,
  if the device asks for one - from a saved credential.
- **Names fill themselves in**: enter only an IP address and leave the name as it is;
  PSTerm names the connection from a reverse DNS lookup, or failing that from the
  device's own prompt once it has connected.

**Scripting devices**

The same engine that answers prompts in a tab can be driven from a script, over a serial
port, Telnet or SSH, with no window:

```powershell
$s = Connect-PSTermDevice -Profile $profile -Store $store -Root $root -Credential 'lab login' -EnableCredential 'lab enable' -Enter
(Invoke-PSTermCommand $s 'show version | include uptime').Lines
Send-PSTermConfig -Session $s -Line 'interface vlan 1', 'description uplink' -Safe -Verify { Test-Connection $addr -Quiet } -Save
Save-PSTermConfigBackup -Session $s -Folder .\Backups -Name 'core-sw1'
```

A command ends when the device's prompt is showing and it has gone quiet; the pager is
dealt with; a line the device refuses is reported in the device's own words. `-Safe` arms
`reload in N` first and cancels it only if the change left the device reachable, so a
change that cuts the way in undoes itself (every 20 lines add a minute to N, so a long change
is not cut off by its own timer). `Backups` keeps dated copies and says which lines
changed. Devices are described by a driver file (`src\Drivers\cisco-ios.json`).
The same functions are a module for scripts and scheduled tasks, with no window:
`Import-Module .\PSTerm.psd1` (from the install folder) loads the core and the engine, and exports `Connect-PSTermDevice`,
`Invoke-PSTermCommand`, `Send-PSTermConfig`, `Save-PSTermConfigBackup`, the parsers (`ConvertFrom-PSTermTextFsm`,
`ConvertFrom-PSTermCommandOutput`, the IOS ones), `Compare-PSTermConfig`, the importers and the connection list;
`Get-Command -Module PSTerm` lists them. The window is started with `PSTerm.ps1` as before.
A show command can also come back as a table: `Invoke-PSTermCommand $s 'show ip interface brief' -Parse` adds
`Rows` (one object per interface, with the columns of the template) and `Template` to the result. PSTerm reads the
TextFSM templates of the [ntc-templates](https://github.com/networktocode/ntc-templates) project (Apache 2.0,
shipped unchanged, packed in `src\Templates\ntc\ntc.zip`, see the NOTICE there, never downloaded), the same ones Netmiko and Ansible use. The
driver says which platform it is (`"platform": "cisco_ios"`); a command no template knows gives no rows, never a
guess. `ConvertFrom-PSTermTextFsm -TemplatePath <file> -Text <text>` parses any text with any template of your own.

Pasting several lines can be fed to the device a few at a time, waiting for its prompt each
time (Settings, *Paced paste*: Auto, Off, Serial or All; and *Paste in blocks of*: line by line, 5, 10,
20 or 50 lines). Auto is the default: a serial connection, or a session sitting at a switch or router
prompt, is fed line by line, because a console can drop characters when a block arrives at full speed and a
device that prints log messages (`%AAAA-4-CLI_DEPRECATED`, `%LINK-3-UPDOWN`) breaks the echo of an unpaced
paste in the middle of a line. Other sessions (a Linux shell) get the paste at once.
The prompts and error messages of Cisco, Aruba, Arista, Junos, MikroTik, Huawei and FortiGate devices
are known: when a line is refused, the rest of the paste is not sent. LANCOM prompts are known too, but not
the error messages of LCOS and LCOS LX, so a paste into those is paced but does not stop at a refused line.

*Scratchpad* (in the Snippets menu and the command palette) is a small window to write or paste lines,
edit them and send the selected lines, or the line the cursor is on, to the tab in front with
`Ctrl+Enter`, with the same questions and pacing as a paste. What is in it stays in memory until
PSTerm closes and is never written to disk.

**Plugins**

*Plugins* in the menu opens a window that runs a small script against many devices at
once and shows what comes back as a table you can sort and save as CSV. Pick a plugin, fill in
its form, pick devices (a click on a folder name picks all listed under it), and Run. Twelve ship with PSTerm,
all read-only:

| Plugin | What it gives you |
|---|---|
| Device health | one row per device: processor, memory, uptime, last restart, ports connected or in trouble |
| Interface health | link state, speed and error counters per interface, with CRC, drops and half duplex marked |
| Transceiver levels | light levels, temperature and voltage of optical modules, with alarm marks and a low-light check |
| Inventory | model, serial number, software version (or one row per part) |
| Neighbors and topology | CDP and LLDP neighbors; with several devices selected, a diagram of the links, saved as SVG or PNG |
| Run commands | any look-only commands (`show ...`, `ping ...`) on every device; every output line is a row you can filter, sort and save; with *Split into columns* a command that has a template (about 980 for Cisco, Juniper, Arista, HP, Fortinet, Palo Alto ...) gives one row per interface, neighbor or route with a column for each field |
| Config backup | the running configuration of each device as a dated file, with what changed since the last copy (compared by block: a `no shutdown` is named after the interface it is under, noise like clock stamps is ignored); secrets can be masked. *Compare backups...* (main menu) shows what changed between any two saved copies of a device |
| Find an endpoint | where a MAC address, an IP address or a port description is, from the MAC and ARP tables, with uplinks told apart |
| Config drift | the running configuration of each device right now against its newest saved copy (the ones Config backup writes): *same* or *drifted*, with the lines added and removed and the block each is in, or *no backup*; secrets are masked on both sides, nothing is saved |
| Change check | run it before a change and again after it: ports, VLANs, port channels, neighbors and routing (or the commands you give) that are different, named per port or neighbor where a template reads the output; uptimes, ages and counters are ignored. Give it what you intend to change and each difference is marked, and it writes a report to hand over (below) |
| Site handover report | model, software version, serial number, interfaces, neighbors and a configuration copy of every device, in one HTML file to hand over; passwords and keys that PSTerm recognizes are masked (read the report before you pass it on) |
| Compliance check | the running configuration against a list of rules (HTTP server off, no default SNMP communities, ...) that you can extend |

The window is opened by the **Plugins** button on the toolbar (or the menu). Its device list holds
your saved connections, by name under their folders, and the serial ports PSTerm has detected; a port
that a tab already has open is marked, because a port can be opened only once. The filter above it
looks at names and addresses. Drag the line beside the list to make it wider.

Up to ten devices are asked at once (a field in the window); a device that fails or runs past
its time limit is reported and the others carry on. A plugin is read-only because the session
it gets refuses anything that is not a look-only command (`show`, `ping`, ...) - that check is
in the engine, not in the plugin, so a plugin cannot reconfigure a device whatever it contains.
A plugin is not handed a password: PSTerm logs in with the saved credential you choose and hands
the plugin an open session. That is care, not a sandbox - a plugin is PowerShell and runs with
your Windows rights, so run only plugins you trust (one that is not shipped with PSTerm asks for
approval of its exact files first). Every run leaves a log of what was sent to which device
(`Logs\plugins`). Write your own: [docs/PLUGINS.md](docs/PLUGINS.md).

**Change check: expected changes and the report**

Before the run after the change you can say what you meant to do, in the *Expected changes* box, in a text
file (*Expected from file*), or both. One change per line:

```
# ticket 1234
core-sw | Gi1/0/10 *disabled
core-sw | new: ntp server 10.0.0.9
access* | Gi1/0/2 *vlan_id: 1 -> 30
ntp server 10.0.0.*                     # no device: expected on every device
```

* `device |` is optional. It is the connection's name or the device's host name, and may use `*` and `?`.
  A line without it is expected on **every** device that is compared.
* The text is looked for in a difference as the table shows it: the item, then `changed:`, `new:` or
  `gone:` and what differs. Plain text never matches part of a longer number or port (`Gi0/1` is not
  `Gi0/10`); with `*` or `?` it is a wildcard. Capitals do not matter, and `GigabitEthernet0/1` is `Gi0/1`.
* A line starting with `#` is a comment, and so is what follows ` # ` on a line.
* Output that no template reads is compared line by line, so a changed line is one `gone` and one `new`:
  name both, or write something that fits both.

Each difference is then **Expected** or **Unexpected**, and every expected change that was not found is
listed as **Did not happen**. Only what the commands show can be seen: an expected change to the
configuration needs `show running-config` among the *Commands*, from the Before copy on.

A run that compares also writes `report-<date>-<time>.html` beside the copies (*Open report*): one file
that loads nothing from elsewhere, readable on screen (light or dark) and printed, with what was checked,
each device's differences and their marking, what did not happen, and the devices that were not checked.
Passwords and keys are masked as in the copies (by their keywords, so read a report before you hand it over). A stopped run writes none. The report holds the devices of
that run only, so pick all the devices of the visit for the last comparison.

**Device types**

*Fortinet FortiOS*, *Aruba AOS-CX*, *MikroTik RouterOS* and *Huawei VRP* are **read only**: PSTerm logs
in, reads the configuration and show commands (*Config backup*, *Config drift*, *Change check*, *Run
commands*, *Site handover report*) and refuses everything that would change the device, rollouts
included. They were written from the makers' documentation and **have not been tried on real devices**.
FortiOS has no way to turn its pager off for one session, so PSTerm answers it page by page, and it
encrypts a stored password anew for every listing, so copies show `<differs-each-time>` instead.

LANCOM devices are **read only** as well, and these types **have not been tried on real devices** either:

| Device type | For | Configuration read with |
|---|---|---|
| *LANCOM LCOS* | routers, and access points that run LCOS | `readscript` |
| *LANCOM LCOS LX* | LX, LW, OW and OX access points, from version 6.14 | `readscript` |
| *LANCOM LCOS SX 4.x* | GS-3xxx and XS-3xxx switches | `show running-config` |
| *LANCOM LCOS SX 5.x* | XS-5100, XS-4500, GS-4500 and XS-61xx switches | `show running-config` |

An older LCOS LX version can restart the access point on `readscript`, so PSTerm first asks `sysinfo` and
leaves the configuration unread unless it shows 6.14 or newer. `readscript` prints passwords in plain text:
leave *Mask secrets* on. LANCOM documents no neighbor command for LCOS and LCOS LX, so their site report has
none. There is no type for LCOS FX (no documented command line that prints its configuration; it is managed
in the browser) or for LCOS SX 3.x (its configuration can only be exported to a TFTP server).

A connection has a *Device type* setting (in the editor, under Type): *Cisco IOS / IOS XE* (the default),
*Cisco ASA*, *VyOS*, *Juniper Junos*, *Arista EOS*, *Cisco NX-OS*, or one of the types that are only read
(above). It chooses the driver (`src\Drivers\*.json`) that says what the prompts look like, how to switch
the pager off, what an error looks like, and which commands save a configuration or undo a change. Plugins
that read IOS output refuse a connection set up as something else, with the reason, instead of misreading it;
*Run commands* and *Config backup* work with any device type. Rollouts use the driver of each device. A driver
file in a `Drivers` folder next to `PSTerm.ps1` adds a type or replaces a built-in one. The ASA driver was
written and checked against a real ASAv 9.24 in Cisco Modeling Labs: login with a user name, enable, the
pager, errors, the "save the configuration?" question (always answered no), the rollback timer and backups.

A Shell connection (a program on this PC) is *Not a network device* unless you choose a type for it, for an
`ssh` or `plink` command line to a switch. With a Cisco type, `Ctrl+C` also sends Cisco's stop key
(`Ctrl+Shift+6`) while a command is still printing; with any other type it is a plain `Ctrl+C`. A Linux server
over SSH counts as Cisco IOS until you say otherwise: untick *Ctrl+C also stops a running ping* for it.

How a change is undone depends on the device, and the driver says which: IOS and the ASA are told to
`reload in N` first; VyOS and Junos use a *commit with a timer* (`commit-confirm`, `commit confirmed`): the
lines go into the candidate configuration, nothing is changed if a line is refused, and unless the
commit is confirmed after the check the device takes it back by itself (VyOS reboots to its saved
configuration). NX-OS and EOS have no such timer in their drivers yet: `-Safe` refuses with the reason,
and a rollout needs its rollback timer switched off for them. The VyOS driver was checked against a real
VyOS rolling release (login, a refused line, the timer left unconfirmed, a rollout with the check by a
second login). The Junos, EOS and NX-OS drivers were written from the vendors' documentation and are
not yet tried on a device; the NX-OS and EOS ones need an image from the vendor's site, which asks for an
account.

**Snippets that wait**

A line that starts with `@` in a snippet is not sent to the device; it says what to do between the
commands, so a snippet can do what an expect script does:

```
enable
@wait Password:
@secret lab enable
@wait #
terminal length 0
show version
```

`@wait <pattern>` (a regular expression, matched against new output), `@timeout <seconds>` (for the waits after
it; the default is 30), `@sleep <seconds>`, `@secret <credential name>` (types the saved secret, which is never
shown) and `@type <text>` (no Enter). You see all of it before it starts; a directive that is not known is an
error before anything is typed; a wait that runs out stops the snippet and says what it waited for. *Stop
running snippet* is in the command palette.

**Rollouts**

*Rollout* on the toolbar changes many devices from one template. You write the configuration
lines for one device with `{{variables}}`, paste a table with one line per device (a spreadsheet
saved as CSV; a column called `Host`, `Device`, `Target` or `Name` says which connection a row is
for), and go through three steps, each of which only unlocks when the one before it is done:

1. **Make plan** - the exact lines each device would get. Nothing is touched. A cell is plain
   text (never evaluated), a value with a line break is refused, an unknown or repeated device, a
   missing column or a `reload`, `erase`, `delete` or `copy ... startup-config` line is a problem
   that blocks the plan; a risky line (a VLAN removed, a management interface shut down) is a warning.
2. **Dry run** - logs in to every device read-only, reads its configuration and says, line by line,
   whether it is already there. Nothing is changed. A plan that passes is stamped with its hash; if the
   template, the table or the order changes afterward, the stamp no longer fits and the dry run has to be
   repeated.
3. **Apply** - only after a current dry run and a question that names the canary devices, the timer
   and the audit log. The canary devices (the first one by default) go alone; the others start only when
   every canary came out clean, otherwise the rollout halts and says so. Each device gets a copy of its
   configuration, a rollback timer (`reload in N`), the lines, a check by opening a **second** session
   (only then is the timer canceled; if the way in is gone the device reloads to its saved
   configuration by itself), an optional `write memory`, and a copy afterward - the difference
   between the two copies is what changed. The two copies are **not masked** - they are what puts a
   device back - so they hold whatever its configuration holds; keep `Logs` as safe as the devices.

Every apply writes to `Logs\audit.log` (when, who, what plan, every line sent to every device, secrets
masked) before anything is sent; if the log cannot be written the apply does not start. The audit log
is not switched off by any setting. Tested against real Cisco IOS XE switches in Cisco Modeling Labs
(`tests\Run-NetLabTests.ps1`).

**File transfer**

*Transfer* on the toolbar sends or receives a file over a serial or Telnet connection with
**XMODEM** (128-byte blocks with a checksum, or 1024-byte blocks with a CRC) or **YMODEM** (the name
and exact length travel with the file). It is what moves firmware or a configuration to a switch that
has no address yet. Start the receiving side on the device first, then start the transfer in PSTerm: it
waits up to a minute for the device to ask. While a file moves, the screen is not updated and the
keyboard is not used. A name sent by the device is made safe (only the last part, no device names,
nothing outside the folder you chose), an existing file is never overwritten by YMODEM, and a transfer
that does not finish leaves no half file behind. SSH connections are refused with the reason: the
pseudo-console they run in changes control bytes, so use `scp` there. Checked against lrzsz
(`sx`, `sb`, `rx`, `rb`), an independent implementation, over Telnet. A serial connection with
XON/XOFF flow control is refused, because the driver would swallow bytes of the file; serial
transfers themselves have not been tried on a real cable yet.

*Transfer > Copy file to device with SCP...* is the way for an SSH connection to a Cisco IOS or
IOS XE device: PSTerm checks the free space and that the SCP server is on, copies with the Windows
`scp`, and compares the MD5 sum the device calculates with the file's. A file that is already there
with the same sum is not sent again.

**TFTP server**

For a firmware upgrade or ROMMON recovery, where the device fetches the file itself. *TFTP server*
(in the *Transfer* drop-down, the menu and the command palette; *Shell* menu on macOS and Linux) opens a
small window: pick the folder with the files, pick which of this computer's IPv4 addresses to listen on,
and press *Start*. The window shows the line to type on the device (Cisco IOS / IOS XE, router ROMMON with
`tftpdnld`, NX-OS, ASA, ArubaOS-Switch, MikroTik) for the file chosen, and lists each transfer with its
progress and errors. It is not modal: keep it open and type the command into the terminal.

What it will and will not do:

- **Read-only.** Every write request is refused.
- **One folder.** Only files in the chosen folder and its subfolders: no `..`, no absolute paths, no
  links or junctions, no alternate data streams, no device names.
- **One address**, and never started by itself. It stops when the window or PSTerm is closed, and after
  a period without a request (15 minutes unless you set another).
- At most four transfers at once.

TFTP has no passwords or encryption, so anyone who can reach that address can read the files in the folder
while the server runs. It speaks RFC 1350 with the `blksize`, `tsize` and `timeout` options (RFC
2347-2349), and the block number rolls over, so images larger than 32 MB work.

It uses UDP port 69. On Windows no administrator rights are needed, but Windows Firewall may ask to allow
PowerShell; if a device times out and the window lists no request, the firewall is blocking it. If another
TFTP server holds the port, stop that one first. Linux lets ordinary programs use port 69 only after
`sudo sysctl net.ipv4.ip_unprivileged_port_start=69` (until the next restart).

**Accessibility**

The toolbar, the tab strip and the terminal are painted by PSTerm, so a screen reader would see
nothing of them by default. They present themselves to screen readers (MSAA: Narrator, NVDA, JAWS):
every toolbar button has a name, a role (push, drop-down or toggle button), a state and a place and can
be pressed; every tab says its title and whether it is selected, disconnected or has new output;
the terminal's text can be read as its value; and every field of the dialogs carries the name of its
label. Output that arrives is not announced as it comes (the terminal is read when asked), unless
you turn on *Announce new output to screen readers* (Settings, Terminal; Narrator and NVDA). While the
cursor is at a password prompt the terminal reports itself as protected, and password prompt lines are
never announced. The command palette (Ctrl+Shift+P) reaches the main commands from the keyboard.

**Logging**

Plain-text logs are what was on the screen: a device that draws and then erases
text - Cisco's `--More--` is the classic - leaves no debris, and the key that
answers the pager is left out too. Per-line timestamps, raw or plain text,
size-based rotation (`name.1.log`, `name.2.log`...), and templated paths
so every device writes its own dated file with no per-session setup:

```
Logs\{host}\{name}-{date}.log
```

Supported tokens: `{name}`, `{folder}`, `{host}`, `{user}`, `{port}`, `{date}`, `{time}`,
`{datetime}`. `{folder}` is the folder of the connection in the list, as subfolders. Passwords typed after a password prompt are masked in every format,
raw included. A second tab that would write to a file already in use takes a
numbered name (`name-2.log`) rather than going unlogged.

---

## Requirements

| | |
|---|---|
| Windows | 10 1809 or later, or Server 2019+. Earlier versions run serial and Telnet; SSH and local shells need the pseudo-console API. |
| PowerShell | Windows PowerShell 5.1 (in the box on every supported Windows) or PowerShell 7. |
| SSH | The in-box OpenSSH client. Present by default; if it has been removed, add it under **Settings → System → Optional features → OpenSSH Client**. |

Nothing is downloaded, at install time or at runtime.

Run `PSTerm.ps1 -NoWindow` for an installation check that reports exactly which of
the above are present.

---

## Keyboard

| | |
|---|---|
| `Ctrl+Shift+P` | Command palette |
| `Ctrl+Shift+T` | Go to the *Connect to* box |
| `Ctrl+Shift+W` | Close tab |
| `Ctrl+Shift+R` | Reconnect tab |
| `Ctrl+Shift+L` | Clear scrollback |
| `Ctrl+Shift+F` | Find in scrollback |
| `Ctrl+Shift+Up` / `Ctrl+Shift+Down` | Previous / next command in the scrollback |
| `Ctrl` + click | Open the web address under the mouse |
| `F2` | Edit the selected connection or rename the folder |
| `Ctrl+Shift+S` | Search connection list (`Enter` opens the first hit, `Down` goes into the list, `Esc` clears) |
| `Ctrl+Tab` / `Ctrl+Shift+Tab` | Next / previous tab |
| `Ctrl+Shift+1`…`9` | Go to tab (in a terminal, `Ctrl+Shift+6` goes to the device instead: it is the Cisco stop key) |
| `Ctrl+Shift+C` / `Ctrl+Shift+V` | Copy and paste |
| `Ctrl` + mouse wheel / `Ctrl+0` | Text size of the tab / back to the opening size |
| `Shift+PgUp` / `Shift+PgDn` | Scroll back |
| `Ctrl+B` | Show or hide the connection list (outside a terminal) |
| Double-click / triple-click in a terminal | Select the word / the whole line (a line the device wrapped counts as one); keep the button down and drag to go on by words or by lines |
| Right-click in a terminal | Copy the selection, or paste when nothing is selected |

Application commands sit on `Ctrl+Shift`. Everything else - Escape, function keys,
Alt, and every plain `Ctrl` combination (`Ctrl+R` reverse search, `Ctrl+W`, `Ctrl+L`,
`Ctrl+C`...) - goes to the device, not to the application.

Pasting several lines into a terminal that has not asked for bracketed paste asks
for confirmation first, because each line break runs a command. Turn that off with
`"confirmMultilinePaste": false` in `Profiles\settings.json`. Control characters,
including the escape sequence that ends a bracketed paste, are stripped from pasted
text. A paste that contains a command that can take the device out of service
(`reload`, `write erase`, `delete`, `no vlan`, a `shutdown` on a management interface,
...) and has a line break asks, and says which lines, even with that setting off and
even when the other end has asked for bracketed paste.
So does a paste with characters that are not what they look like - curly quotes, long dashes,
non-breaking or invisible spaces from a document or a chat - even if it is a single line.

---

## Where things are kept

```
Profiles\profiles.json      saved connections
Profiles\Backups\           earlier versions of them (the last 40, and one a day for 30 days)
Profiles\settings.json      application settings
Profiles\credentials.dat    encrypted passwords (this PC only, unless you set a master password)
Profiles\snippets.json      snippets
Profiles\workspaces.json    saved workspaces
Profiles\highlights.json    your own highlight rules, if you made any
Logs\psterm-errors.log     unexpected errors, if any
Logs\                       session logs, unless a connection says otherwise
bin\                        compiled core, regenerated whenever the source changes (on a share: kept on each PC, see below)
```

Everything lives in the install folder, so the whole thing is portable. Saved passwords
are not, unless you say so: Windows (DPAPI) ties them to the account that saved them, so
copying the folder to another machine carries the connections but not the passwords.

**PSTerm on a network share** works: Windows will not load the compiled core from most shares, so each PC builds
its own on first start (a few seconds) and keeps it under `%LOCALAPPDATA%` in `PSTerm`, then `core`.
While PSTerm starts, a small window says what it is doing. `%LOCALAPPDATA%\PSTerm\startup.log` notes what the
last 10 starts did, step by step and with the time each took (**Menu > Open startup log**); it is what to send
when a start is slow or fails. It holds folder paths and version numbers, no connection names or passwords.

A release also carries the program files joined into one (`src\program.ps1`) and the core's sources in
`src\Core.zip`, so that a share has few files to hand out. PSTerm goes back to the single files as soon as one is
not the size it was packed from. From a share, the joined file is
loaded as text rather than as a file (Windows PowerShell would otherwise ask the share about it over and over), so
an entry in `psterm-errors.log` gives a line in `src\program.ps1` without naming the file.

**Several PCs, one profile folder**: each save adds only what was changed on that PC to what is in the file,
so two PSTerm windows do not undo each other's work, and what the other saved appears in the list within a
few seconds. If both change the same value of the same connection, the later save wins. Every computer (PC,
Mac or Linux) needs this version or newer: an older one still writes its whole list over the others' changes.

**Passwords on several PCs**: set a master password (*Menu > Settings*) and every PC that uses the same
profile folder can read the saved passwords. Each one asks for it once, when PSTerm starts,
and remembers it for that Windows account (`%LOCALAPPDATA%\PSTerm\keys`, never in the profile
folder).

- The passwords are encrypted with AES-256 under a random key; the folder holds that key only
  encrypted under your master password (PBKDF2-SHA256, 600,000 rounds). Whoever gets a copy of
  the folder can try passwords against it as long as they like, so choose a long one.
- It cannot be recovered. A PC that is still unlocked can set a new one; otherwise *Forgot it*
  removes it together with the passwords saved under it.
- Changing it makes the other PCs ask for the new one. It does not take back a copy of the
  folder somebody already has: if the old password leaked, change the device passwords too.
- *Forget on this PC* undoes the unlocking of one machine; *Turn off* returns to this-PC-only.
- A password saved on a PC you have not unlocked yet stays on that PC until you do.

**Your files elsewhere**: *Profile folder* under *Menu > Settings* keeps connections, credentials, settings, snippets and
highlight rules in a folder of your choice (another drive, OneDrive, a share), copying them there if you like.
The choice is written to `profile-location.txt` beside PSTerm; delete that file to go back. Update notices
and plugin approvals stay with the program. Several PCs can use one folder at the same time, see above.

A saved password lives only in the encrypted store (`Profiles\credentials.dat`), never in
`profiles.json`. Do not put a password in a profile's auto-input lines - that file is
plain text. Use an SSH key where the device allows it.

`Profiles\profiles.json` is not tracked by git, since it holds your real host names.
PSTerm creates a starter file on first run.

An existing v1 `profiles.json` is migrated automatically on first run, and the
original is kept as `profiles.json.v1-backup`.

---

## Command line

```powershell
.\PSTerm.ps1                          # open the window
.\PSTerm.ps1 -Connect admin@core-sw1  # open a session straight away
.\PSTerm.ps1 -Connect "COM3:115200"
.\PSTerm.ps1 -NoWindow                # installation check, no UI
.\PSTerm.ps1 -Rebuild                 # force the core to recompile
```

---

## How it is put together

```
PSTerm.ps1          bootstrap: find the folder, load the core, show the window
PSTerm.psd1/.psm1   the same engine as a module, no window (Import-Module .\PSTerm.psd1)
src/Bootstrap.ps1   compile-or-load, cached on a hash of the sources
src/Core/           C#, compiled at runtime - the entire data path
  Vt/               parser, screen buffer, character sets, key encoding
  Render/           terminal control, palette, tab strip, box drawing
  Backends/         ConPTY/SSH, serial, telnet behind one interface
  Interop/          pseudo-console P/Invoke
  Io/               session logging
  Tftp/             the read-only TFTP server
src/Ui/             PowerShell: window, dialogs, theme
tests/              the test suites, no test framework required
build/              packaging and optional code signing
```

The rule that shapes the design: **PowerShell never touches a byte of session
data.** Everything between the wire and the screen is C#, compiled at runtime from
source that ships in the repository. PowerShell builds the interface and manages
configuration.

That is not only about speed. Transports deliver data on their own reader threads,
and a PowerShell script block invoked as a delegate from a native thread has no
runspace to run in — it hangs rather than running. Keeping the data path in C# and
marshalling events to the UI thread is what makes the design work at all.

### Working on it

The core must stay within **C# 5**. Windows PowerShell 5.1 compiles it through the
.NET Framework CodeDom provider, which is the C# 5 compiler: string interpolation,
`?.`, expression-bodied members and `nameof` will not build there. Anything under
`src/Core` is subject to this; `src/Ui` is PowerShell and is not.

```powershell
powershell -NoProfile -File tests\Run-AllTests.ps1 -BothEditions
```

Suites: the emulator in isolation, the profile and connection layer, integration tests that
drive real processes and pseudo-consoles, the device layer against a simulated switch, plugins,
rollouts, file transfer over a faulty link, the window (including what a screen reader sees), and
`tests\Run-DpiTests.ps1`, which builds the windows at several display scalings (the text size is
multiplied with `PSTERM_UI_SCALE`) and reports captions that do not fit and windows larger than the
screen. `tests\Run-NetLabTests.ps1` runs against the lab in `tests\Lab` (real Cisco IOS XE and ASA in
Cisco Modeling Labs, a Linux container that speaks lrzsz). On GitHub the suites run on every push
(`.github\workflows\tests.yml`; the window suite there is allowed to fail because a hosted runner may
not give it a desktop). The core is recompiled automatically whenever a `.cs` file changes.
While Windows is in a contrast theme the window takes the system's colors; `PSTERM_HIGH_CONTRAST=1`
(or `0`) decides that without changing Windows.

Serial is the one area the tests cannot reach without hardware. Verifying it needs
a real adapter or a `com0com` virtual pair.

### Packaging

```powershell
.\build\Build.ps1 -Zip          # a folder and a .zip, ready to hand over
.\build\Build.ps1 -Exe          # also a single .exe (needs ps2exe installed)
.\build\Sign-PSTerm.ps1         # optional Authenticode signing
```

The build pre-compiles the core, leaves out development files, and never includes
the packager's own connections or credentials. It works entirely offline.

---

## License

GPLv3. See [LICENSE](LICENSE). The TextFSM templates in `src\Templates\ntc` are the
ntc-templates project's, under the Apache License 2.0 (see the LICENSE and NOTICE there).
