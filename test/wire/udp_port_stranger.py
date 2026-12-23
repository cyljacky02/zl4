#!/usr/bin/env python3
"""Process / Wire: another user's program cannot bind a UDP port zl4 serves,
and so cannot take its datagrams (#167).

With SO_REUSEADDR on zl4's UDP listeners any local user could bind the same
port with that option, and the kernel then gave the newcomer every datagram.

  udp_port_stranger.py --bin ZL4 --case CASE [--label L] | --list

Run it through udp_port_stranger.sh, as root in a fresh network namespace with
only `lo`. Root starts programs as two users and does nothing else: zl4 and
the clients run as the calling user, the stranger as another, none with
capabilities or new privileges.

  bound     listen udp 127.0.0.1
  wildcard  listen udp 0.0.0.0
  six       listen udp [::], which takes IPv4 as well

With zl4 serving on two workers, the stranger tries to bind the port on the
listener's address and on 127.0.0.1, with no option, SO_REUSEADDR,
SO_REUSEPORT and both, and keeps every socket it gets. Every bind must be
refused. Then 200 new clients each send one request: each must be answered by
zl4's backend and none may reach the stranger. The same stranger and clients
first meet a plain listener that does set SO_REUSEADDR (`control`): there the
stranger must get the port and the datagrams, or the case proves nothing.

Prints one JSON row. Exit 0 pass, 1 a product check failed, 2 the row says
nothing about zl4 (a precondition or the harness failed).
"""
import argparse
import errno
import hashlib
import json
import multiprocessing as mp
import os
from pathlib import Path
import platform
import re
import select
import signal
import socket
import subprocess as sp
import sys
import tempfile
import time

CASES = dict(bound=('127.0.0.1', socket.AF_INET), wildcard=('0.0.0.0', socket.AF_INET), six=('::', socket.AF_INET6))
PORT, CONTROL_PORT, BACK, STATS = 5301, 5302, 5303, 5304
N = 200
USER, GROUP = int(os.environ.get('SUDO_UID', 0)), int(os.environ.get('SUDO_GID', 0))
STRANGER = 65534
A, P = socket.SO_REUSEADDR, socket.SO_REUSEPORT
OPTIONS = dict(none=(), reuseaddr=(A,), reuseport=(P,), both=(A, P))
now = time.monotonic


class Precondition(Exception):
    pass


def require(ok, what):
    if not ok:
        raise Precondition(what)


def become(uid, gid):
    os.setgroups([])
    os.setresgid(gid, gid, gid)
    os.setresuid(uid, uid, uid)


def as_user(uid, gid, fn, *a):
    """Run fn(conn, *a) in a process of that user."""
    here, there = mp.Pipe()

    def body():
        become(uid, gid)
        fn(there, *a)
    p = mp.Process(target=body, daemon=True)
    p.start()
    there.close()
    return here


def bind(addr, family, options):
    s = socket.socket(family, socket.SOCK_DGRAM)
    try:
        for o in options:
            s.setsockopt(socket.SOL_SOCKET, o, 1)
        if family == socket.AF_INET6:
            s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        s.setblocking(False)
        s.bind(addr)
        return s, 'bound'
    except OSError as e:
        s.close()
        return None, errno.errorcode[e.errno]


def echo(conn, addr, family, options, answers):
    """A backend, or the control's listener: echoes and counts."""
    s, how = bind(addr, family, options)
    conn.send(how)
    n = 0
    while s:
        for fd in select.select([s, conn], [], [])[0]:
            if fd is conn:
                conn.recv()
                conn.send(n)
                continue
            try:
                d, p = s.recvfrom(2048)
            except BlockingIOError:
                continue
            n += 1
            if answers:
                s.sendto(d, p)


def stranger(conn):
    """`bind port host family` tries every option; `count` answers how many
    datagrams its sockets have received."""
    held, n = [], 0
    conn.send('up')
    while True:
        for s in select.select([conn, *held], [], [])[0]:
            if s is not conn:
                try:
                    while s.recvfrom(2048):
                        n += 1
                except BlockingIOError:
                    pass
                continue
            m = conn.recv()
            if m[0] == 'count':
                conn.send(n)
                continue
            if m[0] == 'forget':
                for h in held:
                    h.close()
                held, n = [], 0
                conn.send('ok')
                continue
            _, port, places = m
            out = {}
            for host, family in places:
                for name, options in OPTIONS.items():
                    s, how = bind((host, port), family, options)
                    out[f'{host} {name}'] = how
                    if s:
                        held.append(s)
            conn.send(out)


def clients(conn, port):
    """N clients, one request each; how many got their own echo back."""
    got = 0
    cs = []
    for i in range(N):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.sendto(b'request %d' % i, ('127.0.0.1', port))
        cs.append(s)
        time.sleep(0.001)
    end = now() + 2
    for i, s in enumerate(cs):
        s.settimeout(max(0.01, end - now()))
        try:
            got += s.recvfrom(2048) == (b'request %d' % i, ('127.0.0.1', port))
        except OSError:
            pass
    conn.send(got)


def run(a, row, check):
    host, family = CASES[a.case]
    places = [(host, family)] + ([('127.0.0.1', socket.AF_INET)] if host != '127.0.0.1' else [])
    st = as_user(STRANGER, STRANGER, stranger)
    st.recv()

    def met(port):
        st.send(('bind', port, places))
        binds = st.recv()
        answered = as_user(USER, GROUP, clients, port).recv()
        time.sleep(0.1)
        st.send(('count',))
        return dict(binds=binds, answered=answered, taken=st.recv())
    plain = as_user(USER, GROUP, echo, (host, CONTROL_PORT), family, (A, P), True)
    require(plain.recv() == 'bound', 'the control listener binds')
    control = row['control'] = met(CONTROL_PORT)
    require(control['binds'][f'{host} reuseaddr'] == 'bound' and control['taken'] == N and control['answered'] == 0,
            f'the stranger takes a listener that sets SO_REUSEADDR: {control}')
    st.send(('forget',))
    st.recv()

    back = as_user(USER, GROUP, echo, ('127.0.0.1', BACK), socket.AF_INET, (), True)
    require(back.recv() == 'bound', 'the backend binds')
    with tempfile.TemporaryDirectory(prefix='zl4-stranger-') as td:
        os.chmod(td, 0o755)
        cfg, log = Path(td) / 'c', Path(td) / 'log'
        shown = f'[{host}]' if family == socket.AF_INET6 else host
        cfg.write_text(f'''workers 2
affinity off
stats 127.0.0.1:{STATS}
buffers 256
buffer_size 2048
max_conns 1024
drain_timeout 1s
listen udp {shown}:{PORT} {{ server 127.0.0.1:{BACK} }}
''')
        with log.open('w') as f:
            z = sp.Popen(['setpriv', f'--reuid={USER}', f'--regid={GROUP}', '--clear-groups', '--no-new-privs', a.bin, '-c', str(cfg)],
                         stdout=f, stderr=f)
        try:
            end = now() + 15
            while '[info ] serving: ' not in log.read_text(errors='replace'):
                require(z.poll() is None and now() < end, 'zl4 serves: ' + log.read_text(errors='replace')[-600:])
                time.sleep(0.02)
            uids = re.search(r'^Uid:\t(\d+)\t(\d+)', Path(f'/proc/{z.pid}/status').read_text(), re.M).groups()
            require(uids == (str(USER), str(USER)) and USER not in (0, STRANGER), f'zl4 runs as the calling user: {uids}')
            seen = row['zl4'] = met(PORT)
            back.send('count')
            seen['backend'] = back.recv()
            check('another user cannot bind the port, whatever it asks for', set(seen['binds'].values()) == {'EADDRINUSE'}, binds=seen['binds'])
            check('it receives none of the clients\' datagrams', seen['taken'] == 0, taken=seen['taken'])
            check('every client is answered through zl4', seen['answered'] == N and seen['backend'] == N,
                  answered=seen['answered'], backend=seen['backend'], sent=N)
            z.send_signal(signal.SIGTERM)
            rc = z.wait(15)
            check('zl4 stops cleanly', rc == 0, exit=rc)
        finally:
            if z.poll() is None:
                z.kill()
                z.wait()
            row['log'] = log.read_text(errors='replace').splitlines()[:2]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--bin')
    ap.add_argument('--case', choices=CASES)
    ap.add_argument('--label', default='')
    ap.add_argument('--list', action='store_true')
    a = ap.parse_args()
    if a.list:
        print('\n'.join(CASES))
        return 0
    row = dict(case=a.case, label=a.label, checks={})

    def check(name, ok, **seen):
        row['checks'][name] = dict(ok=bool(ok), **seen)
    try:
        require(os.geteuid() == 0 and USER != 0, 'root, for a calling user who is not')
        require(os.environ.get('ISOLATED_NET') == os.readlink('/proc/self/ns/net'), 'the launcher\'s own namespace')
        require(socket.if_nameindex() == [(1, 'lo')], 'only lo')
        exe = Path(a.bin).resolve(strict=True)
        a.bin = str(exe)
        row.update(kernel=platform.release(), machine=platform.machine(),
                   boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
                   netns=os.environ['ISOLATED_NET'], uid=USER, stranger_uid=STRANGER,
                   sha=hashlib.sha256(exe.read_bytes()).hexdigest(),
                   driver_sha=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                   version=sp.run([a.bin, '-V'], capture_output=True, text=True).stdout.strip())
        run(a, row, check)
    except (Precondition, OSError, EOFError) as e:
        row.update(verdict='error', precondition=f'{type(e).__name__}: {e}')
        print(json.dumps(row))
        return 2
    row['failed'] = [k for k, c in row['checks'].items() if not c['ok']]
    row['verdict'] = 'pass' if row['checks'] and not row['failed'] else 'fail'
    print(json.dumps(row))
    return 0 if row['verdict'] == 'pass' else 1


if __name__ == '__main__':
    mp.set_start_method('fork')
    sys.exit(main())
