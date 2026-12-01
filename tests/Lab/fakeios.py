#!/usr/bin/env python3
"""A small stand-in for a Cisco IOS switch, used as the login shell of the PSTerm test lab.

It is not a simulator of IOS. It behaves like one in the ways PSTerm cares about:

  * prompts Switch> Switch# Switch(config)#, and "enable" asks for a password (lab)
  * the device does its own echo and line editing, in raw mode (so a paste is typed one key at a time)
  * commands may be abbreviated (sh ver, conf t, sho ip int br)
  * "show running-config" and friends are paged with " --More-- ", erased with backspaces like IOS
  * "terminal length N" changes the page size, "terminal length 0" switches paging off
  * "ping X [repeat N]" prints one ! a second and is NOT stopped by Ctrl+C, only by Ctrl+Shift+6 (0x1E)
  * "| include | exclude | begin | section | count" filters (any prefix of those words)
  * "reload" asks for confirmation and then drops the connection
  * when the file /tmp/fakeios-syslog exists, a message arrives every few seconds in the middle of
    whatever is being typed, and the prompt and the typed text are redrawn (as IOS does)

Run it as a login shell. It talks to the pseudo-terminal that sshd or telnetd gives it.
"""
import os
import re
import select
import sys
import termios
import time
import tty

ENABLE_PASSWORD = os.environ.get('FAKEIOS_ENABLE', 'lab')
HOSTNAME = os.environ.get('FAKEIOS_HOST', 'Switch')
SYSLOG_FLAG = '/tmp/fakeios-syslog'

fd_in = sys.stdin.fileno()
fd_out = sys.stdout.fileno()


def out(text):
    os.write(fd_out, text.replace('\r\n', '\n').replace('\n', '\r\n').encode('latin-1', 'replace'))


def read_key(timeout=None):
    """One byte, or None on timeout. Raises EOFError when the connection is gone."""
    r, _, _ = select.select([fd_in], [], [], timeout)
    if not r:
        return None
    data = os.read(fd_in, 1)
    if not data:
        raise EOFError
    return data[0]


class Switch:
    def __init__(self):
        self.mode = 'user'          # user, priv, config
        self.page = 24
        self.last_syslog = time.time()
        self.line = ''
        self.monitor = False        # "terminal monitor": log messages are shown in this session
        self.config_lines = []      # what was typed in configuration mode, shown by "show running-config"

    # ---- prompt and line editing -------------------------------------------------------------
    def prompt(self):
        return {'user': HOSTNAME + '>', 'priv': HOSTNAME + '#', 'config': HOSTNAME + '(config)#'}[self.mode]

    def syslog_due(self):
        if not (self.monitor or os.path.exists(SYSLOG_FLAG)):
            return False
        if time.time() - self.last_syslog < 3:
            return False
        self.last_syslog = time.time()
        return True

    def emit_syslog(self, show_prompt=True):
        stamp = time.strftime('%b %d %H:%M:%S') + '.%03d' % (int(time.time() * 1000) % 1000)
        out('\n*%s: %%LINK-3-UPDOWN: Interface GigabitEthernet1/0/%d, changed state to up\n' % (stamp, int(time.time()) % 48 + 1))
        if show_prompt:
            out(self.prompt() + self.line)

    def read_line(self, prompt=None, echo=True):
        """Read one line with IOS-style editing. Returns None on Ctrl+Z / Ctrl+C at the prompt."""
        self.line = ''
        shown = prompt if prompt is not None else self.prompt()
        out(shown)
        while True:
            key = read_key(0.5)
            if key is None:
                if echo and self.syslog_due():
                    self.emit_syslog()
                continue
            if echo and key not in (13, 10) and self.syslog_due():
                self.emit_syslog()          # a message can arrive in the middle of what is being typed
            if key in (13, 10):
                out('\n')
                text, self.line = self.line, ''
                return text
            if key in (8, 127):
                if self.line:
                    self.line = self.line[:-1]
                    if echo:
                        out('\b \b')
            elif key == 21:                      # Ctrl+U
                if echo:
                    out('\b \b' * len(self.line))
                self.line = ''
            elif key == 3:                       # Ctrl+C at a prompt
                out('^C\n')
                self.line = ''
                return None
            elif key == 26:                      # Ctrl+Z
                out('\n')
                self.line = ''
                return '\x1a'
            elif key == 4:                       # Ctrl+D closes the session from the user prompt
                raise EOFError
            elif 32 <= key < 127:
                self.line += chr(key)
                if echo:
                    out(chr(key))

    # ---- commands ----------------------------------------------------------------------------
    COMMANDS = [
        ('show version', 'any'), ('show clock', 'any'), ('show ip interface brief', 'any'),
        ('show interfaces status', 'any'), ('show running-config', 'priv'), ('show logging', 'priv'),
        ('show vlan brief', 'any'), ('show mac address-table', 'priv'), ('show inventory', 'any'),
        ('terminal length', 'any'), ('terminal width', 'any'), ('terminal monitor', 'any'), ('terminal no monitor', 'any'), ('ping', 'any'), ('enable', 'user'),
        ('disable', 'priv'), ('configure terminal', 'priv'), ('reload', 'priv'), ('exit', 'any'),
        ('logout', 'any'), ('end', 'config'), ('write memory', 'priv'), ('copy running-config startup-config', 'priv'),
        ('hostname', 'config'), ('interface', 'config'), ('description', 'config'), ('shutdown', 'config'),
    ]

    def match(self, words):
        """The command whose words each start with what was typed, if exactly one does."""
        found = []
        for name, where in self.COMMANDS:
            parts = name.split()
            n = len(parts)
            if len(words) >= n and all(parts[i].startswith(words[i].lower()) for i in range(n)):
                found.append((name, where, n))
        if not found:
            return None
        found.sort(key=lambda f: -f[2])
        top = [f for f in found if f[2] == found[0][2]]
        return top[0] if len(top) == 1 else 'ambiguous'

    def handle(self, text):
        text = text.strip()
        if not text:
            return True
        # Output filters.
        filt = None
        if '|' in text:
            text, _, rest = text.partition('|')
            text = text.strip()
            fw = rest.split(None, 1)
            if len(fw) == 2 and fw[0]:
                kind = fw[0].lower()
                for full in ('include', 'exclude', 'begin', 'section', 'count'):
                    if full.startswith(kind) and kind:
                        filt = (full, fw[1].strip())
                        break
            if not filt:
                out('% Invalid input detected at \'^\' marker.\n')
                return True
        words = text.split()
        if self.mode == 'config' and words[0].lower() not in ('end', 'exit'):
            self.config_lines.append(text)               # accepted in configuration mode, shown by show running-config
            return True
        m = self.match(words)
        if m is None:
            out("% Invalid input detected at '^' marker.\n")
            return True
        if m == 'ambiguous':
            out('%% Ambiguous command:  "%s"\n' % text)
            return True
        name, where, n = m
        if where == 'priv' and self.mode == 'user':
            out('% Invalid input detected at \'^\' marker.\n')
            return True
        args = words[n:]
        output = self.run(name, args)
        if output is None:
            return True
        if filt:
            output = apply_filter(output, filt)
            self.send(output, paged=False)
        else:
            self.send(output, paged=True)
        return True

    def send(self, text, paged):
        lines = text.split('\n')
        if lines and lines[-1] == '':
            lines.pop()
        shown = 0
        for line in lines:
            if paged and self.page > 0 and shown >= self.page - 1:
                out(' --More-- ')
                while True:
                    key = read_key(None)
                    if key in (32, 13, 10, ord('q'), ord('Q'), 3):
                        break
                out('\b' * 10 + ' ' * 10 + '\b' * 10)
                if key in (ord('q'), ord('Q'), 3):
                    return
                shown = self.page - 2 if key in (13, 10) else 0
            out(line + '\n')
            shown += 1

    def run(self, name, args):
        if name == 'show version':
            return ('Cisco IOS Software, C2960X Software (C2960X-UNIVERSALK9-M), Version 15.2(7)E3, RELEASE SOFTWARE (fc3)\n'
                    '%s uptime is 3 weeks, 2 days, 4 hours, 11 minutes\nSystem image file is "flash:c2960x-universalk9-mz.152-7.E3.bin"\n'
                    'cisco WS-C2960X-48FPD-L (APM86XXX) processor with 524288K bytes of memory.\n'
                    'Processor board ID FOC1234X0AB\n48 Gigabit Ethernet interfaces\nConfiguration register is 0xF\n' % HOSTNAME)
        if name == 'show clock':
            return time.strftime('*%H:%M:%S.000 UTC %a %b %d %Y\n')
        if name == 'show ip interface brief':
            rows = ['Interface              IP-Address      OK? Method Status                Protocol']
            for i in range(1, 49):
                up = 'up' if i % 5 else 'down'
                rows.append('GigabitEthernet1/0/%-4d  unassigned      YES unset  %-21s %s' % (i, 'up' if up == 'up' else 'administratively down', up))
            rows.append('Vlan1                  192.168.1.9     YES NVRAM  up                    up')
            return '\n'.join(rows) + '\n'
        if name == 'show interfaces status':
            rows = ['Port      Name               Status       Vlan       Duplex  Speed Type']
            for i in range(1, 49):
                rows.append('Gi1/0/%-4d  port %-13d %-12s %-10s a-full  a-1000 10/100/1000BaseTX' % (i, i, 'connected' if i % 5 else 'notconnect', 10 + i % 4))
            return '\n'.join(rows) + '\n'
        if name == 'show vlan brief':
            return 'VLAN Name                             Status    Ports\n---- -------------------------------- --------- ----------\n1    default                          active    Gi1/0/1\n10   users                            active    Gi1/0/2\n20   voice                            active    Gi1/0/3\n'
        if name == 'show mac address-table':
            return ''.join('  10    0050.56%02x.%04x    DYNAMIC     Gi1/0/%d\n' % (i, 0x1000 + i, i % 48 + 1) for i in range(60))
        if name == 'show inventory':
            return 'NAME: "1", DESCR: "WS-C2960X-48FPD-L"\nPID: WS-C2960X-48FPD-L , VID: V01  , SN: FOC1234X0AB\n'
        if name == 'show logging':
            return 'Syslog logging: enabled\n    Console logging: level debugging\nLog Buffer (4096 bytes):\n*Mar  1 00:00:05.000: %SYS-5-CONFIG_I: Configured from console by console\n'
        if name == 'show running-config':
            rows = ['Building configuration...', '', 'Current configuration : 5120 bytes', '!', 'version 15.2', 'hostname %s' % HOSTNAME, '!']
            for i in range(1, 49):
                rows += ['interface GigabitEthernet1/0/%d' % i, ' description port %d' % i, ' switchport access vlan %d' % (10 + i % 4), ' spanning-tree portfast', '!']
            rows += ['line vty 0 15', ' login local']
            rows += [' ' + l for l in self.config_lines]
            rows += ['end']
            return '\n'.join(rows) + '\n'
        if name == 'terminal length':
            try:
                self.page = int(args[0])
            except (IndexError, ValueError):
                out('% Incomplete command.\n')
            return None
        if name == 'terminal width':
            return None
        if name == 'terminal monitor':
            self.monitor = True
            return None
        if name == 'terminal no monitor':
            self.monitor = False
            return None
        if name == 'ping':
            return self.ping(args)
        if name == 'enable':
            pw = self.read_line('Password: ', echo=False)
            if pw is None or pw == '\x1a':
                return None
            if pw == ENABLE_PASSWORD:
                self.mode = 'priv'
            else:
                out('% Access denied\n')
            return None
        if name == 'disable':
            self.mode = 'user'
            return None
        if name == 'configure terminal':
            out('Enter configuration commands, one per line.  End with CNTL/Z.\n')
            self.mode = 'config'
            return None
        if name in ('end',):
            self.mode = 'priv'
            return None
        if name in ('exit', 'logout'):
            if self.mode == 'config':
                self.mode = 'priv'
                return None
            raise EOFError
        if name == 'reload':
            ans = self.read_line('Proceed with reload? [confirm]', echo=True)
            if ans is not None and ans.lower() in ('', 'y', 'yes'):
                out('\n*Mar  1 00:10:00.000: %SYS-5-RELOAD: Reload requested by console. Reload Reason: Reload command.\n')
                time.sleep(0.3)
                raise EOFError
            return None
        if name in ('write memory', 'copy running-config startup-config'):
            out('Building configuration...\n[OK]\n')
            return None
        return None

    def ping(self, args):
        target = args[0] if args else None
        if not target:
            out('% Incomplete command.\n')
            return None
        count = 5
        if len(args) >= 3 and args[1].lower().startswith('rep'):
            try:
                count = int(args[2])
            except ValueError:
                pass
        out('Type escape sequence to abort.\nSending %d, 100-byte ICMP Echos to %s, timeout is 2 seconds:\n' % (count, target))
        sent = ok = 0
        aborted = False
        while sent < count:
            end = time.time() + 1.0
            while time.time() < end:
                try:
                    key = read_key(max(0.0, end - time.time()))
                except EOFError:
                    raise
                if key == 0x1E:                  # Ctrl+Shift+6: the only way to stop a ping on IOS
                    aborted = True
                    break
                # Ctrl+C and everything else typed while a ping runs is ignored, as on the real thing.
            if aborted:
                break
            sent += 1
            ok += 1
            out('!')
        out('\n')
        if aborted:
            out('\nSuccess rate is 100 percent (%d/%d), round-trip min/avg/max = 1/1/2 ms\n' % (ok, max(ok, 1)))
        else:
            out('Success rate is 100 percent (%d/%d), round-trip min/avg/max = 1/1/2 ms\n' % (ok, sent))
        return None


def apply_filter(text, filt):
    kind, pat = filt
    lines = text.split('\n')
    if lines and lines[-1] == '':
        lines.pop()
    try:
        rx = re.compile(pat)
    except re.error:
        rx = re.compile(re.escape(pat))
    if kind == 'include':
        res = [l for l in lines if rx.search(l)]
    elif kind == 'exclude':
        res = [l for l in lines if not rx.search(l)]
    elif kind == 'begin':
        res, on = [], False
        for l in lines:
            on = on or bool(rx.search(l))
            if on:
                res.append(l)
    elif kind == 'section':
        res, on = [], False
        for l in lines:
            if rx.search(l):
                on = True
            elif l and not l.startswith(' '):
                on = False
            if on:
                res.append(l)
    else:  # count
        return 'Number of lines which match regexp = %d\n' % len([l for l in lines if rx.search(l)])
    return '\n'.join(res) + ('\n' if res else '')


def main():
    old = termios.tcgetattr(fd_in)
    try:
        tty.setraw(fd_in)
        sw = Switch()
        out('\n')
        while True:
            try:
                line = sw.read_line()
            except EOFError:
                break
            if line is None or line == '\x1a':
                if sw.mode == 'config':
                    sw.mode = 'priv'
                continue
            try:
                sw.handle(line)
            except EOFError:
                break
    finally:
        try:
            termios.tcsetattr(fd_in, termios.TCSADRAIN, old)
        except termios.error:
            pass


if __name__ == '__main__':
    main()
