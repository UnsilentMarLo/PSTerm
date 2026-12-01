# Real test targets for PSTerm drivers: EOS, NX-OS, Junos and alternatives

Research date 2026-11-30. Read-only: web pages plus HTTP HEAD requests only. Nothing downloaded or installed, no accounts created.
Legend: [V] verified in a page I fetched or a HEAD request I ran. [R] reported by a secondary source. [K] my own knowledge, not verified against a live image (verify when you have a box).

## 1. Ranking: easiest real target to test against without logins

| # | Target | Account needed? | Fits your lab? | Why it matters for PSTerm |
|---|--------|-----------------|----------------|---------------------------|
| 1 | VyOS rolling | No [V] | Yes, 1 VM | Junos-style set/commit/commit-confirm/save/compare. Closest free stand-in for the Junos commit model. |
| 2 | MikroTik CHR | No [V] | Yes, tiny | Real third-party CLI, tiny. RouterOS safe-mode and prompt quirks. Not Cisco/Junos-like. |
| 3 | FRR (vtysh) | No [V] | Yes, container | IOS-like vtysh: `write memory`, `configure terminal`. No reload, no login prompt of its own. |
| 4 | Juniper vJunos-router / vJunos-switch | Probably no (conflicting reports, see below) | Only with 5+ GB RAM and 4 cores free | The real Junos. Free for lab use. |
| 5 | SONiC-VS | No [V] | Yes | Linux shell plus `show`/`config`/vtysh. Weak match for a network terminal. |
| 6 | Arista cEOS-lab / vEOS-lab | YES, arista.com account | cEOS: yes in Docker. vEOS: yes (2 GB) | The real EOS. Best value if you accept the account. |
| 7 | Cisco Nexus 9000v | YES, Cisco.com login | Needs 8-12 GB RAM, so mk001 only after freeing it | The real NX-OS. Not in CML-Free. |
| 8 | Fortinet FortiGate-VM | YES, FortiCloud account | 1 vCPU / 2 GiB cap | Permanent trial licence. FortiOS CLI. |
| 9 | Palo Alto VM-Series | YES, trial form, business email | ~5.5+ GB (not verified) | PAN-OS CLI. Skip. |
| 10 | NVIDIA Cumulus VX | YES, NVIDIA account | KVM only | 5.13+ reportedly support-contract only. Skip. |
| 11 | Juniper vSRX / vMX / cRPD | YES (trial/EULA flow, privileges) | vMX heavy | Use vJunos instead. |

Free ways to see real NX-OS without any image: the DevNet Always-On "Open NX-OS with Nexus 9Kv" sandbox (sbx-nxos-mgmt.cisco.com, SSH port 8181 per community posts [R]; credentials are on the sandbox's DevNet page, which I did not retrieve). It is shared, people break it, so use only for read-only prompt/login testing. https://developer.cisco.com/codeexchange/github/repo/DevNetSandbox/sbx_nxos/

## 2. Items that need a vendor account (list for the user)

Nothing below was obtained or attempted.

- **Arista cEOS-lab / vEOS-lab / Aboot**: arista.com account. https://www.arista.com/en/user-registration then https://www.arista.com/en/support/software-download . Reports conflict: acLabs says the email "must be associated with a corporate email domain" (no gmail/yahoo) https://aclabs.arista.com/quickstart/ ; a 2023-era blog says anyone who registers can download; accounts need yearly revalidation [R]. cEOS is not on any public registry (acLabs notes this). Guest accounts generally cannot create API tokens, so the `eos-downloader` tool (https://github.com/titom73/eos-downloader) may not work either [R].
- **Cisco Nexus 9000v (nexus9300v64*.qcow2)**: Cisco.com account via software.cisco.com. Whether the entitlement is free without a contract is commonly reported yes but I could not confirm it.
- **CML-Free** (if you want the free CML anyway): Cisco.com account, complete profile with company details and a "recognizable email domain". https://developer.cisco.com/docs/modeling-labs/cml-free/
- **Fortinet FortiGate-VM**: FortiCloud account; GUI fetches the permanent evaluation licence. One free evaluation per FortiCare account. https://docs.fortinet.com/document/fortigate/7.4.6/administration-guide/441460
- **Palo Alto VM-Series 30-day trial**: web form; personal emails rejected. https://www.paloaltonetworks.com/vm-series-trial
- **NVIDIA Cumulus VX**: account required. https://docs.nvidia.com/networking-ethernet-software/cumulus-vx/Frequently-Asked-Questions
- **Juniper vSRX trial** (60 days, EULA, licence key; a Juniper community thread reports "do not have the required privilege" even with an account). https://www.juniper.net/us/en/dm/download-next-gen-vsrx-firewall-trial.html
- **Juniper cRPD**: free trial needs Juniper login and EULA; the registry pull needs credentials. https://www.juniper.net/documentation/us/en/software/crpd/crpd-deployment/topics/task/crpd-linux-server-install.html
- **Juniper vJunos-switch/router**: see section 3 for the conflict; the user may want to open the download page in a browser to see if it asks for a login.

## 3. Per product detail

### 3.1 VyOS rolling (Junos-like)
1. No account. Rolling ISO built nightly on GitHub. Verified by HEAD: `https://github.com/vyos/vyos-nightly-build/releases/download/2026.11.26-0016-rolling/vyos-2026.11.26-0016-rolling-generic-amd64.iso` redirects and then returns 200, 649,068,544 bytes [V]. Index: https://vyos.net/get/nightly-builds/ and https://downloads.vyos.io/ ("anyone can get rolling images", https://docs.vyos.io/en/latest/installation/install.html). Minisign signature at the same path plus `.minisig`. The file name changes per build, so scripts must query the GitHub releases API of `vyos/vyos-nightly-build`. A forum thread says there is no stable "latest" URL.
2. Licence: open source (GPL components; source at github.com/vyos/vyos-build). The install docs do not name a licence. LTS images are for subscribers only; rolling is open to everyone.
3. Docs say minimum 4 GB RAM and 10 GB disk [V]. Proxmox page example uses 4096 MB and 15 GB. In practice it boots in far less (1-2 GB works in my experience [K], not verified).
4. Proxmox ISO flow documented: create VM, boot ISO, login `vyos`/`vyos` (live system), run `install image`, reboot. https://docs.vyos.io/en/latest/installation/virtual/proxmox.html . No nesting needed, so it fits on mk001 only if you give it about 2 GB.
5. CLI [V unless marked]: https://docs.vyos.io/en/latest/cli.html
   - Prompt: `vyos@vyos:~$` operational, `vyos@vyos#` after `configure`.
   - No enable. Config mode entry `configure`, exit `exit`. `exit` with pending changes fails with "Cannot exit: configuration modified." Use `exit discard`.
   - Commit model: `set ...`, `commit`, `compare`, `save` (writes /config/config.boot).
   - Revert timer: `commit-confirm <minutes>` (default 10), then `confirm`. Revert action set by `system config-management commit-confirm action`, either `reload` or `reboot` (default reboot).
   - Running config: `show configuration` or `show configuration commands` (operational mode; inside config mode prefix with `run`).
   - Paging: the docs page I fetched shows only the `:` pager (space/b/q). `set terminal length 0` exists in current versions [K, unverified]; `| no-more` is the portable fallback [K].
   - `reboot in N` and the reboot confirm text "Are you sure you want to reboot this system? [y/N]" [K, unverified].

### 3.2 MikroTik CHR
1. No account. Image downloads from download.mikrotik.com. HEAD verified: `https://download.mikrotik.com/routeros/7.25.2/chr-7.25.2.img.zip` returns 200, 45,424,631 bytes [V]. Latest stable reported by upgrade.mikrotik.com is 7.25.2 [V]. Formats: .img, .vmdk, .vhdx, .vdi.
2. Free licence runs indefinitely, all features, 1 Mbps upload cap per interface; paid tiers lift it; a 60-day trial of paid tiers needs a MikroTik account. https://help.mikrotik.com/docs/spaces/ROS/pages/18350234/Cloud+Hosted+Router+CHR [V]
3. RAM 256 MB minimum, 1024 MiB recommended, disk 128 MB, x86-64 only, Hyper-V Gen 1 only. [V]
4. Proxmox is a listed platform (import the .img as a disk, SeaBIOS). Fits anywhere, even mk001's 2 GB.
5. CLI [K]: login `admin` with blank password (forced new password on first login, licence question). Prompt `[admin@MikroTik] >`. No enable, no config mode, commands are paths (`/ip address print`). `/export` is the running-config equivalent, config is applied immediately, nothing to save. Safe mode (Ctrl-X) reverts on disconnect, which is the nearest thing to a revert timer. `/system reboot` asks `Reboot, yes? [y/N]:`. Paging via `--more--`; `without-paging` argument.

### 3.3 FRR
1. No account. `quay.io/frrouting/frr` (registry API answers 200 for anonymous [V]). Docker Hub `frrouting/frr` notice says the repo moves to Quay and "will be deleted on April 14th" [V]. Open source (GPL).
2. Tiny (tens of MB, RAM ~100 MB [K]).
3. Runs in Docker on any Linux host: the GNS3 VM (mk002), WSL, containerlab (`kind: linux`, image `quay.io/frrouting/frr:<tag>`). Reach it with `docker exec -it NAME vtysh`, or add sshd yourself to test SSH login.
4. CLI [K]: IOS-like. Prompt `hostname#` right away (privileged) or `hostname>`, `configure terminal`, `end`, `write memory` / `copy running-config startup-config`, `show running-config`, `terminal length 0`. No reload command, no config-revert timer, no commit model.

### 3.4 Juniper vJunos-switch / vJunos-router (also vJunosEvolved)
1. Account: conflicting.
   - containerlab docs say the qcow2 "can be freely downloaded from the Juniper support portal without a Juniper account" [V as quoted, http://containerlab.dev/manual/kinds/vr-vjunosswitch/ and .../vr-vjunosrouter/].
   - A tokenless HEAD of `https://cdn.juniper.net/software/vJunos-switch/24.4R1/vJunos-switch-24.4R1.9.qcow2` returned 200 with Content-Length 4,035,444,736 (about 4.0 GB) [V]. Links copied from the portal carry `SM_USER=anon`, which also suggests anonymous access. I did not download it.
   - Juniper's EVE-NG guide tells you to "sign in" on the support downloads page [V].
   - The portal pages (https://support.juniper.net/support/downloads/?p=vjunos-router , ?p=vjunos-switch , ?p=vjunos) are JavaScript pages that my fetcher could not render, so the login question is unresolved from here. The vJunos-Router page lists 26.2R1 qcow2 (~3.9 GB, 29 Jun 2026) [R via search snippet].
   - Official lab page: https://www.juniper.net/us/en/dm/vjunos-labs.html (returned 404 to my fetcher; Juniper docs are moving to networkingdocs.hpe.com).
2. Licence: free, lab and testing only, no time limit, no JTAC support; "You don't have to purchase a bandwidth license... Ignore the license check messages"; 100 Mbps aggregate cap; up to 96 interfaces for the router. https://networkingdocs.hpe.com/documentation/us/en/software/vjunos-router/vjunos-router-kvm/topics/vjunos-router-overview-understanding.html [V]
3. Resources [V]: 4 vCPU minimum (3 to the data plane, 1 control plane), 5 GB RAM minimum (3+2 GB; capped data plane at 4 GB if more), Intel VT-x host with AES-NI. Juniper's Proxmox guide: 5 GB RAM and 32 GB disk per VM. https://networkingdocs.hpe.com/documentation/us/en/software/vjunos/vjunos-switch-kvm/topics/vjunos-switch-kvm-hw-requirements.html . GNS3 community guide: 5300 MB RAM, 4 cores, virtio-net-pci, CPU model IvyBridge with `vmx=on` https://brezular.com/2026/10/01/setting-up-vjunos-images-in-gns3/ . Boot time about 5-15 minutes.
4. Where it can run:
   - Juniper says it cannot be used "in any deployments that launch the instances from within a VM" (nested). KVM on bare metal, or EVE-NG on bare metal, is the supported path. [V]
   - Juniper itself documents a Proxmox recipe (VM created from the CLI, not the GUI): https://networkingdocs.hpe.com/documentation/us/en/software/nce/nce-510-virtual-switches-mist-cloud-managed/proxmox_virtual_environment.html . That means vJunos as a guest directly on a bare-metal PVE node (it nests its own forwarding VM internally, so CPU type `host` with vmx exposed).
   - So: mk001 only if you free about 5 GB (7.6 GB total, 2 GB free now). mk002's GNS3 VM (4 GB, 3 cores) is too small and is a VM-in-VM. Windows 11 with WSL/Hyper-V is nested, so not supported and likely to fail. mk003 is busy.
   - containerlab/vrnetlab: build the image with `hellt/vrnetlab` (kinds `juniper_vjunosrouter`, `juniper_vjunosswitch`); same nesting limit.
5. CLI [K unless marked]:
   - Login: root with no password on the image per EVE guide [V]; set `root-authentication` before commit is accepted. containerlab builds use `admin`/`admin@123` [V].
   - Root logs in to a shell (`root@:~ #`); type `cli` to get `root>`. Normal user gets `user@host>` directly. No enable.
   - Paging: `set cli screen-length 0` (and `set cli screen-width 1000`). Pager prompt `---(more)---`. Docs: https://networkingdocs.hpe.com/documentation/us/en/software/junos/cli/topics/ref/command/set-cli-screen-length.html (404 to my fetcher, path from search).
   - Config mode: `configure` gives `user@host#` and `[edit]`. Leave with `exit`, or `commit and-quit`. Exiting with uncommitted edits prompts `Exit with uncommitted changes? [yes,no] (yes)`.
   - Commit model: `commit`, `commit check`, `commit confirmed N` (1-65535 min, default 10; confirm with a plain `commit` within the window; auto rollback and broadcast message otherwise) [V via search of Juniper docs], `rollback 1`, `rollback 0` discards edits (up to 50 generations) [V]. `commit` persists, there is no separate save.
   - Running config: `show configuration` (operational), `show configuration | display set`; in config mode `show`.
   - Reboot: `request system reboot` prompts `Reboot the system ? [yes,no] (no)`. Graceful `request system power-off` prompts the same style [V for power-off per EVE guide]. `request system reboot in N` / `at` exist [K, unverified].

### 3.5 Arista EOS (cEOS-lab, vEOS-lab)
1. Account required (section 2). No anonymous registry. Import: `docker import cEOS64-lab-4.32.0F.tar.xz ceos:4.32.0F` (tag arista/ceos:<ver> for eos-downloader/netlab). https://containerlab.dev/manual/kinds/ceos
2. Licence: terms are shown at download; I could not retrieve Arista's EOS licence text. An "international EOS download agreement" is accepted at download. Do not redistribute the image or mirror it. Third-party Docker Hub copies exist but are not Arista-published; do not use them.
3. Resources: cEOS container, Docker host with up to 50 nodes per host from 4.32.0F [V]; per-node RAM is not stated on the pages I read (roughly 1-2 GB each [K, unverified]). vEOS-lab: 2 vCPU, 2048 MB RAM, qcow2 plus the Aboot serial ISO converted to qcow2 (two disks), 8 Ethernet + Management1 [V, https://michaelbecze.github.io/blog/posts/2026-06-13-arista-veos-on-cml/].
4. Where: cEOS fits the GNS3 VM on mk002 (Docker present) or WSL2/Docker Desktop on the Windows PC, or containerlab. vEOS-lab fits a 2 GB Proxmox guest on mk001 without nesting.
5. CLI [mostly K; commit timer V]:
   - cEOS: login `admin`/`admin` (containerlab) [V]; reach CLI with `docker exec -it NAME Cli`, or SSH. vEOS: `admin`, no password; run `zerotouch cancel` after first boot (it reloads) [V].
   - Prompts: `switch>`; `enable` gives `switch#` (no enable password by default); `configure` gives `switch(config)#`; `end`/`exit`.
   - Paging: `terminal length 0`.
   - Running config: `show running-config`. Save: `write` / `write memory` / `copy running-config startup-config`.
   - Sessions: `configure session NAME` gives `switch(config-s-NAME)#`; inside, `commit timer hh:mm:ss` (e.g. `commit timer 00:10:00`), then a second `commit` makes it permanent, otherwise auto-rollback; `abort` discards; `show session-config diffs` [V from Arista docs via search]. https://www.arista.com/en/um-eos/eos-configuration-sessions-overview (my fetcher got a bot challenge, text is from the search summary).
   - `reload` prompts `Proceed with reload? [confirm]` [K, unverified]; I know of no `reload in` on EOS (not verified).
   - eAPI/gNMI: cEOS exposes NETCONF on 830, gNMI 6030 [V].

### 3.6 Cisco NX-OS (Nexus 9000v)
1. Account required (section 2). **CML 2.x free refplat does NOT contain it.** `refplat-20260409-free.iso` has only IOL, IOL-L2, ASAv (+ Linux hosts); Nexus 9300v (10.6(2) F), IOSv, CSR1000v, Cat8000v are on the FCS ISO (paid). No Arista or Juniper images in any refplat ISO. https://developer.cisco.com/docs/modeling-labs/reference-platforms-and-images/ , https://developer.cisco.com/docs/modeling-labs/cml-free/ [V]. CML-Free node limits (2.11+): 5 network devices and 5 auxiliary nodes. Cisco says VM images are licensed only for use within CML.
2. Licence: images are "not intended for production", only for evaluation, demo, NX-OS education; limited TAC support. https://developer.cisco.com/docs/modeling-labs/nx-os-9000
3. Resources: CML nominal 2 vCPU, 12 GB RAM, 2.5-10.2 GB disk [V]; EVE guide 2 physical cores and 8192 MB [V]; older 9000v 8 GiB [R]; a "lite" build exists [R]. Forwarding is about 2 Mb/s.
4. Where: only mk001 after freeing 8+ GB (not possible with 7.6 GB total), mk003 if it frees up, or a bigger host. WSL2 with nested KVM on Windows 11 is possible but slow. Realistically needs another host, or use the DevNet sandbox.
5. CLI [K unless marked]:
   - First boot: `Abort Auto Provisioning and continue with normal setup ?(yes/no)[n]` answer yes; then `Do you want to enforce secure password standard (yes/no) [y]`; then basic configuration dialog (yes/no)[y]. EVE guide confirms these [V]. Default admin/admin on that image (password set at first boot).
   - Prompt `switch#` right after login (admin is privileged, no `enable`); `configure terminal` gives `switch(config)#`; `end`.
   - Paging `terminal length 0`. `show running-config`. Save `copy running-config startup-config` (`copy run start`).
   - Revert: `checkpoint NAME`, `rollback running-config checkpoint NAME` https://developer.cisco.com/docs/cisco-nexus-3000-and-9000-series-nx-api-rest-sdk-user-guide-and-api-reference/latest/configuring-checkpoints-and-rollback [V]. No built-in timer: a Cisco community thread says there is no clean auto-revert like IOS `configure replace ... time`; someone tried `configure replace bootflash:... best-effort commit-timeout 30` on 10.3.7 and reported it unreliable [R]. https://community.cisco.com/t5/switching/nexus-auto-configuration-rollback/m-p/5260624
   - Config sessions: classic `configure session NAME` gives `(config-s)#` with `verify`/`commit`/`abort` [K]; NX-OS 10.6(3) adds `configure candidate [name N]` with `commit`/`abort`, `rollback configuration commit <id>`, `show candidate-config diff` [V, https://nxos-devops.ciscolive.com/lab/pod1/config-session/overview].
   - `reload` prompts `This command will reboot the system. (y/n)?  [n]` [K, unverified]. No `reload in`.

### 3.7 Alternatives
- **SONiC-VS**: no account. docker-sonic-vs from `sonic.software` (unofficial mirror, answers 200 [V]) or the official Azure pipeline "Azure.sonic-buildimage.official.vs" artifact `target/docker-sonic-vs.gz` (containerlab doc, http://containerlab.dev/manual/kinds/sonic-vs/ [V]). Public Docker Hub `netreplica/docker-sonic-vs:20220111` is old (267 MB) [V]. Apache-2 licensed [K]. The VS KVM image is a qcow2 from the same pipeline. CLI is a Linux shell: `admin` user, `show ...`, `sudo config ...`, `sudo config save -y`, vtysh for FRR [K]. Poor match for a network-terminal driver but real.
- **Cumulus VX / NVUE**: account required; 5.13+ reportedly support-contract only; KVM only. https://docs.nvidia.com/networking-ethernet-software/cumulus-vx/Frequently-Asked-Questions . NVIDIA Air (hosted) wants a business email. CLI `nv set ...`, `nv config apply` (has `--confirm` timer) [K].
- **FortiGate-VM**: from FortiOS 7.2.1 a permanent evaluation licence, max 1 CPU and 2 GiB, low encryption only (so no HTTPS admin; SSH ok), via FortiCloud login. Image download itself needs a Fortinet support account [K]. https://docs.fortinet.com/document/fortigate/7.4.6/administration-guide/441460 . CLI `config system global` / `end`, `execute reboot` asks `Do you want to continue? (y/n)`, `set output standard` [K].
- **Palo Alto VM-Series**: 30-day trial for ESXi/KVM by form, business email only; image download behind a login. PAN-OS CLI `set cli pager off`, `configure`, `commit`, `request restart system` [K]. Not recommended.

## 4. How to run on your lab

- mk001 (7.6 GB, ~2 GB free): VyOS (2 GB), CHR (256 MB-1 GB), vEOS-lab (2 GB, needs an arista account), FRR in a CT. vJunos needs 5-6 GB free and a stopped guest; Nexus 9000v does not fit.
- mk002 GNS3 VM 3.0.6 (4 GB, 3 cores, itself a VM): Docker containers (cEOS, FRR, SONiC) and small QEMU nodes (VyOS, CHR, vEOS) work. vJunos and Nexus 9000v do not fit, and nesting is unsupported by Juniper.
- Windows 11 PC: WSL2 Docker Desktop is fine for cEOS/FRR/containerlab (no KVM needed). Hyper-V nested virtualization for vJunos or NX-OS is unsupported and slow.
- Best plan with zero accounts: VyOS rolling on mk001 for the Junos-style commit/confirm path, plus MikroTik CHR and FRR for extra prompt shapes. Add vJunos on mk001 if you can free 5-6 GB for a test session. Accept one Arista account for cEOS if EOS support is important.

## 5. Things I could not confirm

- Whether the Juniper vJunos downloads ask for a login in a real browser (HEAD on the CDN worked tokenless; the portal needs JavaScript).
- Per-node RAM of cEOS-lab and the exact EOS/NX-OS/VyOS reload confirm strings and `reload in` equivalents.
- Whether Nexus 9000v download is free without a Cisco support contract.
- Juniper's vJunos EULA text. The vJunos pages call the software free for "Labs and testing" without time limit.
