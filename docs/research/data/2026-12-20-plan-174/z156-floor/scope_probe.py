"""Kernel ground truth for #174 IPv6 scope handling: which scoped binds Linux
treats as the same endpoint. Runs non-root in a fresh netns that has lo plus
two dummy links d0 (fe80::1, fec0::1, 2001:db8::1) and d1 (fe80::1).
Prints one JSON object. Optionally launches zl4 (argv[1]) on scoped configs.
"""
import json
import os
import socket
import subprocess as sp
import sys
import tempfile
import time

P = 23000
idx = {n: i for i, n in socket.if_nameindex()}
out = dict(kernel=os.uname().release, boot_id=open('/proc/sys/kernel/random/boot_id').read().strip(),
           uid=os.getuid(), ifaces=idx, netns=os.readlink('/proc/self/ns/net'))


def pair(kind, host, s1, s2, reuse):
    """Bind host%s1 then host%s2 on one port; returns each bind's outcome."""
    t = socket.SOCK_STREAM if kind == 'tcp' else socket.SOCK_DGRAM
    socks, res = [], []
    for sc in (s1, s2):
        s = socket.socket(socket.AF_INET6, t)
        if reuse:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        try:
            s.bind((host, P, 0, sc))
            if kind == 'tcp':
                s.listen(64)
            res.append('ok')
        except OSError as e:
            res.append(f'{e.errno}:{os.strerror(e.errno)}')
        socks.append(s)
    return socks, res


def split(socks, host, scope, n=64):
    """Connect n times to host%scope; count accepts per listening socket."""
    for s in socks:
        s.setblocking(False)
    counts = [0] * len(socks)
    for _ in range(n):
        c = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        c.settimeout(0.5)
        try:
            c.connect((host, P, 0, scope))
        except OSError as e:
            counts.append(f'connect {e.errno}')
            c.close()
            continue
        time.sleep(0.002)
        for i, s in enumerate(socks):
            try:
                a, _ = s.accept()
                a.close()
                counts[i] += 1
            except BlockingIOError:
                pass
        c.close()
    return counts


rows = {}
d0, d1 = idx['d0'], idx['d1']
for name, kind, host, s1, s2 in [
    ('loopback_1_2', 'tcp', '::1', 1, 2),
    ('loopback_1_2_udp', 'udp', '::1', 1, 2),
    ('global_d0_d1', 'tcp', '2001:db8::1', d0, d1),
    ('sitelocal_d0_d1', 'udp', 'fec0::1', d0, d1),
    ('linklocal_d0_d1', 'tcp', 'fe80::1', d0, d1),
    ('linklocal_d0_d1_udp', 'udp', 'fe80::1', d0, d1),
    ('mc_linklocal_d0_d1', 'udp', 'ff02::1:3', d0, d1),
    ('mc_iflocal_d0_d1', 'udp', 'ff01::1:3', d0, d1),
]:
    for reuse in (False, True):
        socks, res = pair(kind, host, s1, s2, reuse)
        row = dict(binds=res)
        if reuse and kind == 'tcp' and res == ['ok', 'ok']:
            row['accepts_by_socket_via_scope1'] = split(socks, host, s1)
        rows[f'{name}{"_reuseport" if reuse else ""}'] = row
        for s in socks:
            s.close()
out['binds'] = rows

if len(sys.argv) > 1:
    exe = sys.argv[1]
    zl = {}
    for name, text in [
        ('loopback_scope_1_2', f'listen tcp [::1%1]:{P} {{ server 127.0.0.1:1 }}\nlisten tcp [::1%2]:{P} {{ server 127.0.0.1:2 }}\n'),
        ('linklocal_d0_d1', f'listen tcp [fe80::1%{d0}]:{P} {{ server 127.0.0.1:1 }}\nlisten tcp [fe80::1%{d1}]:{P} {{ server 127.0.0.1:2 }}\n'),
        ('mc_linklocal_d0_d1_udp', f'listen udp [ff02::1:3%{d0}]:{P} {{ server 127.0.0.1:1 }}\nlisten udp [ff02::1:3%{d1}]:{P} {{ server 127.0.0.1:2 }}\n'),
    ]:
        with tempfile.TemporaryDirectory() as d:
            cfg = os.path.join(d, 'zl4.conf')
            open(cfg, 'w').write('workers 2\naffinity off\nmax_conns 64\nbuffers 64\nbuffer_size 4096\nsq_entries 64\ndrain_timeout 200ms\n' + text)
            t = sp.run([exe, '-t', '-c', cfg], capture_output=True, text=True, timeout=10)
            p = sp.Popen(['setpriv', '--pdeathsig', 'KILL', exe, '-c', cfg], stdout=sp.PIPE, stderr=sp.STDOUT, text=True)
            time.sleep(1.0)
            alive = p.poll() is None
            ss = sp.run(['ss', '-Hlnptu', f'sport = :{P}'], capture_output=True, text=True).stdout.splitlines()
            if alive:
                p.terminate()
            try:
                rc = p.wait(8)
            except sp.TimeoutExpired:
                p.kill()
                rc = ('killed', p.wait())
            log = p.stdout.read().splitlines()
            zl[name] = dict(check_rc=t.returncode, check_err=[l for l in (t.stdout + t.stderr).splitlines() if l.startswith('[error]')],
                            alive_after_1s=alive, launch_rc=rc, sockets=len(ss), ss=[' '.join(l.split()[:5]) for l in ss][:8],
                            launch_err=[l for l in log if l.startswith('[error]')][:4])
    out['zl4'] = zl
print(json.dumps(out))
