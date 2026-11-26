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

## What it found

The first run found a real fault, not a lab quirk. After 400 ms of silence `DeviceSession.Open`
sent a bare Enter to wake a serial console. A Telnet device that needs a second to show its login
prompt took that Enter for an empty user name, and PSTerm then typed the password at the wrong
prompt, so the login was reported as "The password was refused". A password check that takes a
while (RADIUS, TACACS+) was reported the same way. Both are fixed and covered by `Run-DeviceTests.ps1`.
