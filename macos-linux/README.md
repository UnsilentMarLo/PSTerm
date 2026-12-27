# PSTerm for macOS and Linux (preview)

One app for the Mac and Linux, built with [Avalonia](https://avaloniaui.net) on .NET 10, over the same
core as the Windows build: the VT emulator, Telnet, serial, session logging, the SSH argument rules, the
paste filter and the box-drawing table are the files in `src/Core`, compiled unchanged.

Unlike the Windows build, which uses only what ships with Windows, this is a compiled, self-contained
app: it carries the .NET runtime, Avalonia (with Skia and HarfBuzz) and PowerShell 7.6, about 155 MB.
A Mac or Linux machine has no in-box C# compiler or PowerShell to build on, so the Windows approach cannot
carry over. The Windows build stays as it is.

Plugins and rollouts run on PowerShell 7.6 (LTS) inside the app, on the Windows build's own scripts: `src/*.ps1`,
`src/Plugins`, `src/Drivers` and `src/Templates` are copied into the app when it is built, and
`PSTerm.Desktop/PowerShell/MacHost.ps1` replaces the few functions that reach Windows itself (how a
device is connected to, where passwords are kept, where the settings are).

What is specific to the Mac and Linux lives here:

| | |
|---|---|
| `PSTerm.Core/` | Project that compiles the platform-independent files of `src/Core` in place (C# 5, as on Windows). |
| `PSTerm.Desktop/` | The Avalonia app: terminal view, tabs, connection list and editor, menu bar. `Chrome/` draws the window the way the Windows build does (toolbar, tab strip, connection tree, colors). `Platform.cs` holds what differs between the Mac and Linux. |
| `PSTerm.Desktop/PowerShell/MacHost.ps1` | Laid over PSTerm's PowerShell in the app: connections through the app's own SSH, Telnet and serial code, passwords from the Keychain or keyring. |
| `PSTerm.Desktop/Native/psterm_pty.c` | Pseudo-terminal helper (fork, controlling terminal, exec) used to run `ssh` and the login shell. |
| `CoreCheck/` | Build check only: all of `src/Core`, WinForms included, against Windows references under C# 5. |
| `build-app.sh` | Makes `dist/PSTerm.app` and its release zip (run on a Mac). |
| `build-linux.sh` | Makes `dist/PSTerm-<version>-linux-<arch>.tar.gz` (run on Linux). |

## Install from a release

The [releases](https://github.com/UnsilentMarLo/PSTerm/releases) made after version 2.6.0 carry packages
for the Mac and Linux, each listed in `SHA256SUMS`.

**Mac:** unzip `PSTerm-<version>-macos-arm64.zip` (Apple Silicon) or `-x64.zip` (Intel) and move
`PSTerm.app` to *Applications*. The app is not notarized, so at the first start macOS stops it: allow it
under *System Settings > Privacy & Security > Open Anyway*.

**Linux:** unpack `PSTerm-<version>-linux-x64.tar.gz` where your user may write (so that it can update
itself), run `PSTerm` in it, and run `install-menu-entry.sh` once to add it to the application menu.

## Build and run

**Mac:** needs the .NET 10 SDK and the Xcode command line tools (`xcode-select --install`).

```bash
macos-linux/build-app.sh
open macos-linux/dist/PSTerm.app
```

This also makes `dist/PSTerm-<version>-macos-<arch>.zip`, the file a release carries.

**Linux:** needs the .NET 10 SDK and a C compiler (`build-essential` or equivalent). The archive this
makes in `dist/` is installed like a release's (above).

```bash
macos-linux/build-linux.sh
```

For development, `dotnet run --project macos-linux/PSTerm.Desktop`.

GitHub Actions builds both on every push (`macos` and `linux` jobs) and keeps the results as artifacts;
a version tag puts the packages on the release (see `docs/RELEASING.md`). The version is the one in `src/version.txt`.

## Where things are kept

`~/Library/Application Support/PSTerm` on the Mac, `~/.config/PSTerm` on Linux (or `$PSTERM_HOME`): `Profiles/profiles.json` is the same file
the Windows build writes, so a store copied from a PC opens here; fields the Mac build does not use yet
are kept untouched. Session logs go to `Logs/` there (*Shell > Show Logs Folder*).

## What works

- The window of the Windows build: the *Connect to* box with Connect and Menu, the toolbar, the connection
  list (Pinned, detected USB serial ports, folders in the order chosen for them on Windows, separators,
  search, the New / Folder / Edit / Pin / Delete buttons), the tab strip with its state dots, activity
  lights and tab colors, and the status bar. Dark and light, in the Windows colors (*Theme* in the
  toolbar).
- Tabs with SSH (the system's OpenSSH, with keys, agent, `~/.ssh/config`, jump hosts and the
  legacy-algorithm switch), Telnet, serial (`/dev/cu.*`) and the local login shell.
- The full emulator: colors, DEC line drawing, box drawing drawn to the cell, wide characters,
  mouse reporting, bracketed paste, alternate screen.
- Scrollback, selection (Option-drag for a rectangle), copy and paste with the multi-line paste check and a warning for commands like `reload` or `write erase`,
  Ctrl+C that also sends Cisco's abort key while a command runs, Ctrl+6 as the abort key itself.
- Selecting with the mouse as in other terminals: a double-click selects a word, a triple-click the whole line
  (a line the device wrapped over several rows counts as one), and holding the button and dragging after
  either goes on by words or by lines, the first word or line staying selected whichever way you drag.
  *Settings > Terminal > Keep text readable on the background* (on by default) lightens or darkens text a
  device sends in a color the terminal background swallows, black on a dark terminal for example; text on a
  background the device sets itself, and box and block characters, are drawn as sent.
- Saved passwords, kept in the Keychain on the Mac and in the Secret Service (GNOME Keyring,
  KWallet, through `secret-tool`) on Linux, never in the connection file. They are typed at the
  password prompt as on Windows, together with the Telnet user name, an SSH key's passphrase and
  *enable* with its password. Saved credentials and folder logins from a Windows connection file are
  honored; passwords saved on Windows without a master password (DPAPI) cannot be read here and are left alone.
- Find in the scrollback (Cmd+F, Ctrl+Shift+F on Linux): Enter searches back toward older output,
  Shift+Enter toward newer; the match is selected.
- Saved credentials (*Credentials* in the toolbar): manage them, or type one's user name
  or password into the terminal. The same records as on Windows; their passwords live in the Keychain
  or keyring.
- Snippets (*Snippets* in the toolbar), the same `snippets.json` as on Windows: `{{variables}}` asked
  for when used, `{{name}}` and `{{host}}` from the connection, a preview of exactly what is typed, a
  warning for commands that can interrupt service (reload, erase, ...), and the `@wait`, `@timeout`,
  `@sleep`, `@secret` and `@type` lines that make a snippet wait for the device.
- The snippet button bar: a button under the terminals for each pinned snippet (the checkbox in the
  snippet manager, or a right-click on the bar), sending it as the Snippets menu does; right-click to
  edit, unpin or reorder, *More* for what does not fit. Which snippets are pinned and whether the bar
  shows are kept in `mac-settings.json`, apart from the Windows build's choice.
- Workspaces (the Menu button, the Layout menu, *Shell > Workspaces* and the command palette): the open
  sessions with their tab groups and split layout under a name, opened again beside what is open. The same
  `workspaces.json` as on Windows, without passwords.
- Broadcast: one line to the tabs that are checked; a tab waiting for a password is skipped.
- File transfer (*Transfer* in the toolbar, or Shell > File Transfer): send with XMODEM, XMODEM-1K or
  YMODEM, receive with XMODEM or YMODEM, over a serial port or Telnet, with progress and Cancel. The
  protocol code is the Windows build's; a file being received replaces an existing one only once it is whole.
- TFTP server (*Transfer* in the toolbar, the Shell menu or the command palette), read-only, for firmware
  upgrades and ROMMON recovery; the server is the Windows build's (see the main README). macOS lets an
  ordinary program have port 69 only on all addresses at once, so there PSTerm listens that way and answers
  only what was sent to the chosen address (not yet tried on a real Mac). Linux needs
  `sudo sysctl net.ipv4.ip_unprivileged_port_start=69` first.
- Import and export (*Import* / *Export* in the toolbar, or the Shell menu): PSTerm session files
  (`.psterm`, the same format as on Windows, both ways), CSV with a preview, PuTTY `.reg` files,
  `~/.ssh/config`, SecureCRT's Sessions folder, MobaXterm exports and mRemoteNG's `confCons.xml`. Passwords never travel, and
  what a shared file asks for that would run a command, reach a file or use a stored password here is
  left out (you are told what).
- Split view (*Layout* in the toolbar, the tab menu or the Window menu): as many tabs on screen at once as
  you like. Ten ready-made layouts (one, two side by side or one above the other, three, four, six, nine,
  one large with two small ones) and *Split pane to the right* / *down*, *Close pane* and
  *Equal sizes* to build your own. Pick up a pane by its title bar, or a tab from the tab row, and put it
  down: the side of a pane makes room for it there (a tinted area shows where), the middle of a pane
  swaps or replaces. Drag a tab along the row to move it; tabs shown together sit next to each other and
  are framed as a group. Every gap between panes can be dragged (a double-click puts the two panes beside
  it back to equal shares; with more than four panes the gap shows a line and the panes follow when you
  let go). A click on a tab puts it in the active pane, a click into a pane makes its tab the current
  one, and Cmd+] / Cmd+[ (Ctrl+Alt+] / [ on Linux) move to the next pane; *Settings > Keys* can put the
  layouts, splitting, closing and moving between panes (left, right, up, down) on keys. The arrangement,
  gap sizes included, is kept for the next start, in the same written form as on Windows.
- Tab groups, as in a web browser: *Tab group* in a tab's menu puts it in a new group (it asks for a name) or an
  existing one, or takes it out again. The tabs of a group stand next to each other behind a colored chip with
  its name, and are tinted with a line of the same color along their top. A click on the chip folds the tabs
  away (the chip then says how many, as "Core (3)"; the selected tab and any tab on screen in the split view
  stay), another click shows them, and choosing a folded tab opens its group. The chip's right-click menu has
  *Fold the tabs away* / *Show the tabs*, *Rename group...*, *Color* (eight), *Ungroup* and *Close group*. A tab
  dragged along the row joins the group it is let go inside and leaves it when moved out, but never joins a
  folded one; tabs gathered for the split view move with their whole group. With the setting that opens the
  sessions again at the next start, the groups come back with the saved connections: name, color and whether they were folded.
- Opening by drag and drop: drag a connection, several selected ones, or a folder out of the connection list. Over the
  tab row a marker shows the gap it goes to and the connection opens there; over a pane, the pane is tinted where
  it would go: a side makes a new pane beside it, the middle puts it in that pane (the tab that was there stays
  open); over the start page, with nothing open, it just opens. With several, the first goes where it is let
  go and the others follow as tabs; more than ten are asked about first. A folder brings every connection in it
  and below, and when a folder is all that was dragged the tabs are grouped under its name. *Open all in a tab
  group* on a folder's menu does the same without dragging. Dragging inside the list still moves entries as before.
- Arranging the connection list: drag connections, folders and separator lines into folders, between
  rows or onto *Pinned*; Option+Up and Down (Alt on Linux) move the selected entry one place. A move
  inside a sorted folder switches it to *By hand*; *Sort* on a folder's menu sorts it again. Folders can
  be renamed, and a connection has *Move to folder*. The order is stored as on Windows. *Sort* orders a
  folder by name, host name, IP address, type, or by hand; *By IP address* looks up connections entered by
  name. A separator line is added with *Add separator below* (or *Add separator* on the empty part of the
  list), renamed from its menu (or F2) and removed from its menu (or with Delete).
- Selecting several connections: Cmd+click (Ctrl+click on Linux) selects one more, Shift+click selects everything
  between the row last clicked and this one (Shift+Up and Down extend the range), Cmd+A (Ctrl+A) selects every
  connection and Esc goes back to one. The button beside the search box shows checkboxes in the list (also
  *Select several* on the empty part of the list): a box on a folder or a separator line selects the connections
  under it. With several selected, Enter opens them (each in a tab of its own; more than ten are asked about
  first), F2 or *Change settings...* opens one window to change a setting on all of them (only the settings
  you check are written: the folder, the user name, the port, host key trust, reconnecting, the device
  type, the DNS domain, the tab color, the color scheme or the session log), and the right-click menu
  duplicates, pins, moves, exports, checks in DNS and deletes them (after one question that lists what goes).
  The selected rows can be dragged together. The Edit, Pin and Delete buttons act on all of them.
- *Scan network for SSH...* (the empty part of the connection list, a folder's menu, *Import*): looks for SSH
  servers in an address range, shows each one's name in DNS and its greeting, and adds the checked ones to a
  folder. It connects and reads the greeting; nothing is logged in to. Only scan networks you are allowed to.
- The connection editor of the Windows build, with its pages *Connection*, *SSH advanced* (certificate,
  key passphrase from a saved credential, the algorithm lists, other ssh options, remote command),
  *Terminal* (color scheme or single colors with a preview, keyword highlighting, encoding,
  Backspace, function keys, scrollback), *Logging* and *Automation* (commands sent after connecting,
  *enable*). A connection entered by address only is named after it, then from DNS or from the
  device's prompt once connected.
- Folder settings (a folder's menu): new connections in the folder start with them; the colors,
  highlighting, DNS domain, user name, password, accepting new host keys and logging follow the folder for
  every connection that sets none itself. The editor marks what comes from a folder, as on Windows.
- Color schemes (the eight of the Windows build) and keyword highlighting (down, err-disabled,
  % Invalid input, error counters; *View > Highlight Keywords* for all connections that do not decide).
- Host keys: an unknown key is asked about in a dialog with its fingerprint before the session starts
  (or trusted for good for the connection); a key that changed is shown with the old and new
  fingerprints and can be forgotten. When ssh cannot agree an algorithm with an old device, PSTerm
  offers to allow exactly what the device offers, for that connection. *Keep this connection's host key
  separately* (off by default) remembers the key under the connection instead of the address, for
  customers that all use 192.168.1.1.
- Reconnecting by itself (per connection) after a connection drops: after 10 seconds, then less often for about ten minutes,
  not after a refused login or logging out. Enter connects again by hand.
- Session logging with the Windows log templates (`{folder}` puts each folder of the list in a folder of
  its own); a serial connection on *First available port*.
- Option types characters by default (needed for `@ [ ] { } |` on German and French keyboards);
  *View > Use Option as Meta Key* switches it (*Use Alt as Meta Key* on Linux).
- *Settings* (Cmd+comma, or the Menu button) with the pages of the Windows build: a default SSH user,
  a DNS domain for short host names, opening the sessions again that were open at quit; paced paste
  (Auto, Off, Serial, All, in blocks of lines), what a right-click does, copy on select, the terminal
  colors where no folder or connection sets them; the window's own colors per theme, with a preview;
  and keys for the commands and for snippets (a snippet on a key is sent at once).
- The command palette (Cmd+Shift+P, Ctrl+Shift+P on Linux): commands, snippets and every saved connection
  in one search box.
- *Collapse all folders* and *Expand all folders* in the connection list's menus.
- The device type of a connection or folder (Cisco IOS, ASA, NX-OS, Arista EOS, Junos, VyOS; Aruba
  AOS-CX, Fortinet FortiOS, Huawei VRP, MikroTik RouterOS and LANCOM LCOS, LCOS LX and LCOS SX 4.x and 5.x,
  which PSTerm only reads; and your own in a `Drivers` folder in the PSTerm folder): it picks the keywords
  that are highlighted and how plugins talk to the device. The LANCOM types were written from LANCOM's
  documentation and have not been tried on real devices.
- A connection's own font and size (in points, as on Windows; Consolas 10.5 from a PC count as the
  default), and a fixed terminal width per connection, folder or in Settings: a width wider than the
  window scrolls sideways with Shift + wheel or a sideways swipe.
- *Plugins* (toolbar, or *Shell > Plugins*): the twelve plugins of the Windows build (interface and device
  health, optics, inventory, neighbors and topology, config backup and drift, change check,
  compliance, find an endpoint, run commands, a site handover report with its *Open report* button) and your own from a `Plugins` folder in the PSTerm folder, which are approved
  once before they run. Select devices, fill in the plugin's form, run; the table sorts by any column,
  copies to a spreadsheet and saves as CSV; the topology is drawn and saves as SVG or PNG; each run
  writes a log. Logins come from the connections or from a saved credential, passwords from the Keychain.
- *Rollouts* (toolbar, or *Shell > Rollout...*): one template with `{{variables}}` and a table of values
  (pasted, or a CSV from a spreadsheet, comma or semicolon) make a plan with the exact lines for each
  device. A dry run reads every device and says which lines are already there; only after a dry run of
  that exact plan can it be applied, and you are asked first. Canary devices go first and the others only
  follow when they came out clean; each device is told to reload in a few minutes before the first line,
  and that timer is canceled only after a second login works. Every command goes into the audit log
  (`Logs/audit.log` in the PSTerm folder), passwords left out.
- *Compare backups* (Menu button > *Compare backups...*; *Shell > Compare Backups...* on the Mac): two saved configurations of a device from the
  config backup plugin's folder, side by side as a diff, with what was added and removed counted.
- Color fields (Settings, the connection editor) have a *Pick...* button: a color wheel with a
  brightness bar, red, green and blue, `#RRGGBB`, ready-made colors and the old color beside the new.
- The profile folder (Settings > General, or the *Profile* menu in the Shell menu): connections,
  credentials, settings and snippets can live in another folder, a shared or synced one, or a PC's PSTerm
  folder. Several can be kept on a list and switched between; the window title names the one in use.
  Several computers can use one folder at once: a save adds only what was changed on this one, and what the
  others saved appears within a few seconds (they need a version that does this too).
- The master password (*Shell > Master Password...*, or Settings > General): the saved passwords are
  also kept in the profile folder, encrypted under it, in the same `credentials.dat` format as on Windows,
  so every computer that uses the folder (Macs, Linux and Windows PCs) can read them after asking for it
  once. The key is then kept in the Keychain. It can be changed, forgotten on one computer or turned off.
- Import from NetBox (through its API, a folder per site or role) and from the LANCOM Management Cloud
  (a folder per project and site; importing again brings the connections up to date, keeps what was
  changed here and marks devices no longer listed). A new LANCOM connection gets the device type that fits
  what it runs. The token and key can be remembered with the passwords, never in the connection file.
- Updates: once a day (Settings > General), or *Help > Check for Updates...*. A newer release shows an
  *Update* button beside Menu with what is new. *Install and restart* downloads the package for this
  computer, checks it against the release's `SHA256SUMS` (and, on the Mac, its signature), puts it in
  place of the running program and starts it again; open connections are asked about first. Connections,
  settings and logs are not touched. A copy built from source does not replace itself. Only the requests
  themselves are sent.
- A new list starts with a local shell (folder *Local*; PowerShell too, when `pwsh` is installed) and a
  serial console on the first available port (folder *Serial*). *Add default connections* (the empty part
  of the connection list) adds whichever are missing to a list you already have.
- *Connect as* (a connection's menu): another saved credential or user name, just this once. *Check name
  in DNS* (a connection or a folder): names and addresses that are out of step with DNS, to apply or not.
- VoiceOver (and Orca on Linux): the drawn toolbar, tabs, connection list and terminal are described as
  a toolbar, a tab list, a tree and a text area, with names, states and their buttons pressable; the
  terminal reads out the text on its screen. Every field and button has a name. On the Mac, *Announce
  new output to screen readers* (*Settings > Terminal*, off by default) has VoiceOver read what arrives in
  the terminal you are typing in, at most once a second and never a password prompt (not yet tried with
  VoiceOver itself). Linux has no announcements, and on neither system can a password prompt be marked as
  protected.
- *Notes* on a connection: shown when you point at it in the list, and found by the list search and the
  command palette. They are not encrypted: keep passwords in credentials.
- *Scratchpad* (the Snippets menu, the Menu button, the menu bar and the command palette): a small window
  to write or paste lines and send the selected ones, or the line the cursor is on, to the tab in front with
  Cmd+Enter (Ctrl+Enter on Linux), with the same questions and pacing as a paste. Nothing in it is saved to disk.

## Shortcuts on Linux

The Mac's Command shortcuts become Ctrl+Shift on Linux (Ctrl itself belongs to the device), as in
GNOME Terminal: Ctrl+Shift+C and V copy and paste, Ctrl+Shift+T opens a local shell, Ctrl+Shift+W closes
the tab. Where the Mac shortcut already uses Shift, the Linux one adds Alt (Cmd+Shift+D disconnects:
Ctrl+Shift+Alt+D). Tabs: Ctrl+PageDown and PageUp, Alt+1 to 9. Font size: Ctrl+plus, minus and 0.
The commands are in the toolbar and the Menu button. Serial ports need the `dialout` group (`uucp` on some systems).

## Not yet

- In the Windows build only so far: jumping between
  commands, *Ctrl+click* on a web address, the serial line menu, the *Forwarding* page of the editor (forwards
  set on Windows or in `~/.ssh/config` are used), copying a file to a device with SCP, line times and
  *Tell me when*. Renaming a tab is missing too.
- Developer ID signing and notarization. The Linux build is compiled by CI but has not been tried on a
  Linux desktop yet.
- Tab groups and dragging connections out of the list were checked only in a headless run on a Windows PC
  (mouse presses, moves and releases sent to the window, the pictures it draws, the menus' entries, the saved
  settings read back), in the dark and the light theme. They have not been tried by hand on a real Mac or Linux
  desktop. The drag is done by PSTerm itself (the list keeps the mouse while it is held), not by the system's
  drag and drop, so nothing is handed to other applications and a drop from another program is not accepted.
