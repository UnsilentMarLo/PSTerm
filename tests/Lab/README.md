# The network lab

A throwaway container that behaves like a small Cisco switch behind a real network. It exists so
PSTerm can be tested over real TCP connections, with the real `ssh.exe`, the real `telnetd`, and a
device that answers on its own time, without the physical switches.

It is **not** IOS. `fakeios.py` copies the parts PSTerm depends on (prompts, `enable`, abbreviated
commands, the `--More--` pager, a ping that only Ctrl+Shift+6 stops, `reload`, log messages that
interrupt typing). Whatever depends on what a real IOS really does still needs `Run-LabTests.ps1`
and the real switches.

## What is in it

| | |
|---|---|
| Container | Debian 12, 1 core, 512 MB, 4 GB, on a Proxmox node, DHCP address |
| SSH | OpenSSH on port 22, password login |
| Telnet | `telnetd` from `inetd` on port 23 (it starts `login`, which asks for the user and the password) |
| Account | `admin` / `lab`, enable password `lab` (throwaway; the container holds nothing else) |
| Login shell | `/usr/local/bin/fakeios` (a copy of `fakeios.py`) |

`terminal monitor` makes the device print a log message every three seconds, in the middle of
whatever is being typed. `touch /tmp/fakeios-syslog` does the same for every session.

## Running the tests

```powershell
powershell -NoProfile -STA -File tests\Run-NetLabTests.ps1 -Address <container address>
```

It runs the device layer over SSH and Telnet (login, enable, filters, the pager, a refused command),
a read-only session, and the terminal over Telnet (Ctrl+C with and without Ctrl+Shift+6, a paced paste
that is interrupted by log messages, a connection dropped by the device).

## Building it again

On a Proxmox node, with a Debian 12 container template already downloaded:

```sh
pct create 900 local:vztmpl/debian-12-standard_12.7-1_amd64.tar.zst --hostname psterm-lab \
    --cores 1 --memory 512 --swap 0 --rootfs local-lvm:4 --net0 name=eth0,bridge=vmbr0,ip=dhcp \
    --unprivileged 1 --features nesting=1 --onboot 0
pct start 900
pct exec 900 -- apt-get install -y openssh-server inetutils-inetd telnetd python3
pct push 900 fakeios.py /usr/local/bin/fakeios --perms 0755
pct exec 900 -- sh -c 'echo /usr/local/bin/fakeios >> /etc/shells; useradd -m -s /usr/local/bin/fakeios admin; echo admin:lab | chpasswd'
pct exec 900 -- sed -i 's/^#<off># //' /etc/inetd.conf      # turns the telnet line on
pct exec 900 -- sed -i 's/^#\?PasswordAuthentication.*/PasswordAuthentication yes/' /etc/ssh/sshd_config
pct exec 900 -- systemctl restart ssh inetutils-inetd
```

To change the fake switch, copy `fakeios.py` into the container again (`pct push`, same path).
Stop the container when it is not needed: `pct stop 900`.

## The GNS3 part

A VM on another Proxmox node runs a GNS3 server (3.0.x) with a project `psterm-lab`: two FRRouting
routers (`frrouting/frr` Docker image) joined by a link. Their consoles are Telnet ports on the VM,
5000 and 5001, with a shell after an Enter, which is how a console server or a terminal server line
looks. `vtysh` is the router's CLI. The test run uses them when given `-GnsAddress`.

| | |
|---|---|
| VM | Debian 12 cloud image, 3 cores, 4 GB, 40 GB, DHCP address, nested virtualization on |
| GNS3 | `gns3-server` from PyPI in `/opt/gns3`, `ubridge` built from the GNS3 repository, systemd unit `gns3`, API on port 3080 |
| API login | `admin` / `psterm-lab-gns3` (the default `admin` password was changed) |
| Login to the VM | user `gns3`, key login only |

Why GNS3 and not the others: it is free and needs no account. Cisco Modeling Labs (Free) needs a Cisco
download login, is limited to 5 nodes, and its images may only be used inside CML. EVE-NG's free
edition is reported as no longer supported. None of the three comes with Cisco IOS images, so the
routers here are FRRouting; a real IOS still means the physical switches, or a CML install with images
you download yourself.

Both Proxmox nodes `mk002` and `mk003` have a DNS server (`192.168.2.1`) that does not answer, so
they cannot download anything themselves; the VM image was downloaded here and copied over.

Other nodes can be added through the API (`POST /v3/projects/{id}/nodes`) or the GNS3 web UI at
`http://<vm>:3080`.

## The CML part (real IOS XE)

A VM on `mk001` runs Cisco Modeling Labs 2.11 (the free edition, installed from the CML ISO and the
reference platform ISO you download from Cisco). The lab `psterm-lab` has two IOL L2 switches (`sw1`,
`sw2`: real IOS XE 26.02), one IOL router (`r1`) and an external connector, so `sw1` and `sw2` take an
address from the LAN's DHCP server on `Vlan1` and answer on Telnet and SSH. This is the only part of
the lab where the device is real Cisco software.

| | |
|---|---|
| VM | UEFI, 4 cores, 5 GB, 40 GB, DHCP address; CML refuses to start with fewer than 4 cores |
| Web UI and API | `https://<vm>/`, user `admin`, password set during the setup wizard (lab password, in the notes) |
| Cockpit and shell | port 9090 and SSH port 1122, user `sysadmin` |
| Switches | user `lab` / `lab` (privilege 15), enable `lab`, Telnet and SSH on; RSA key generated once with `crypto key generate rsa modulus 2048` |

`Run-NetLabTests.ps1 -IosAddress <sw1> -IosPeer <sw2>` runs against them: login over Telnet and SSH,
`enable`, IOS's own error words, the pager, every `| i`, `| inc`, `| include`, `| begin`, `| exclude`,
`| section` and `| count` form through a read-only session, applying and removing configuration, a
refused line in the middle of a run, a ping that only Ctrl+Shift+6 stops, a paced paste while the
switch prints link messages, and a connection closed by the device.

Things to know about the lab switches:

- IOL accepts `switchport mode trunk` only after `switchport trunk encapsulation dot1q`, and has no
  `line vty 5 15` before `0 4` is configured; a startup config that breaks on one line loses the rest.
- IOL has no EEM, so periodic log messages come from flapping an interface that has a cable (a cabled
  interface in the lab, `Ethernet0/2`, not `Ethernet0/3`).
- IOS XE delivers log messages at the next prompt, and about a second after the event.
- A privilege-15 user lands in `#` straight after login.
- CML lab changes need `stop`, `wipe`, edit, `start`; the API is under `/api/v0`.

### The ASAv and lrzsz parts

- A Cisco **ASAv** 9.24 node (`asa1`) in the same lab, its `Management0/0` cabled to `sw1`'s `Ethernet0/3` so it
  gets a LAN address by DHCP. User `labadmin` / `psterm-lab-1`, enable `psterm-lab-1` (an ASA refuses
  passwords shorter than 8 characters, which the first day-0 configuration found out the hard way), Telnet and
  SSH on the management interface. Takes about 5 minutes to boot and 2 GB. `Run-NetLabTests.ps1 -AsaAddress <ip>`
  tests the `cisco-asa` driver against it (the address is in the node's `layer3_addresses` in the CML API).
- The container `psterm-lab` has the package **lrzsz** and a user `xfer` / `lab` with a bash shell. The file
  transfer tests send and receive with `sx`, `sb`, `rx` and `rb` over Telnet (always with relative file names:
  lrzsz refuses absolute paths as a "Security Violation"). The container's telnetd never agrees to binary mode on
  its output, so PSTerm removes the NUL of a CR NUL itself.
- CML Free allows five nodes: `lan`, `sw1`, `sw2`, `r1` and `asa1` are exactly five.
- A **VyOS** rolling release (a Junos-like CLI: a candidate configuration, `commit`, `commit-confirm N`, `confirm`, `save`) as a
  Proxmox VM `psterm-vyos` (2 cores, 2 GB), booted from the live ISO `vyos-2026.11.26-0016-rolling-generic-amd64.iso`
  (free, no account: github.com/vyos/vyos-nightly-build). The live image has no network configuration, so on the console
  (login `vyos` / `vyos`): `configure`, `set interfaces ethernet eth0 address dhcp`, `set service ssh`, `commit`. It then takes
  SSH with `vyos` / `vyos`. `Run-NetLabTests.ps1 -VyosAddress <ip>` tests the `vyos` driver (the file Fixtures NetLabVyos.ps1).
  What the real device taught: `commit-confirm` asks `Proceed ? [Y/n]` first and, left unconfirmed, REBOOTS the device
  to its saved configuration (a live ISO would lose its address, so the tests stop the timer with `confirm`); `save` and `confirm`
  work only in configuration mode; `exit` refuses ("Cannot exit: configuration modified") after a failed `set` even when the
  candidate was discarded, and `exit discard` is the way out; the device has no `show clock`.

## What it found

The first run found a real fault, not a lab quirk. After 400 ms of silence `DeviceSession.Open`
sent a bare Enter to wake a serial console. A Telnet device that needs a second to show its login
prompt took that Enter for an empty user name, and PSTerm then typed the password at the wrong
prompt, so the login was reported as "The password was refused". A password check that takes a
while (RADIUS, TACACS+) was reported the same way. Both are fixed and covered by `Run-DeviceTests.ps1`.

The real IOS XE switches found two more:

- **Lines of a refused command were overwritten over SSH.** The Windows pseudo-console does not send a
  line break before the next line. It sends an absolute cursor position (`ESC[10;1H`), which the line
  assembler read as "column 1 of this line", so the prompt was written over the error:
  `sw1#valid input detected at '^' marker.` A command refused by the device then looked like a
  timeout, and the same assembler writes the session logs, so logs of SSH sessions had the same
  damage. The assembler now follows the cursor's row when it knows the screen height (the pseudo-console
  is created 60 rows high; the logger is told the terminal's rows).
- **Information was counted as an error.** `% The key modulus size is 2048 bits`, `% Generating ...`
  and `% Warning: ...` start with `%` like real errors, so `Send-PSTermConfig` reported
  `crypto key generate rsa` as failed. The error pattern now exempts the known informational lines.

Confirmed on real IOS XE: Ctrl+C alone does not stop a ping and Ctrl+C with Ctrl+Shift+6 does; every
read-only filter form (`| i`, `| inc`, `| include`, `| begin`, `| exclude`, `| section`, `| count`) is
accepted; a paced paste survives a flapping interface printing log messages.
