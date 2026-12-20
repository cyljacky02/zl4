"""#171 Process / Wire: held slots and the other users of a process's fds.

Run via docs/research/data/2026-12-20-issue171/ownership/run.sh in a fresh
loopback namespace. The proxy gets only 0..2 as allocatable descriptor numbers
under pressure, all occupied; existing descriptors above the limit still work.
"""
import json
import os
from pathlib import Path
import re
import resource
import select
import socket
import subprocess
import sys
import time

net, exe, row, directory = sys.argv[1:]
assert os.getuid() and socket.if_nameindex() == [(1, 'lo')]
assert net == os.readlink('/proc/self/ns/net')  # root wrapper compared PID 1 before setpriv
assert Path('/proc/sys/net/ipv4/ip_local_port_range').read_text().split() == ['40000', '40031']
base = Path(directory) / row
log = base.with_suffix('.log')
result = dict(row=row, uid=os.getuid(), net=net, checks={})
clock = time.monotonic
IP = '127.0.0.1'
HEADER = '''workers 1
affinity off
max_conns 512
buffers 256
buffer_size 4096
sq_entries 256
'''
FUND = '''cell ctl {
 protect control
 min_checks 2
}
'''


def check(label, ok):
    result['checks'][label] = bool(ok)


def server(host, port, backlog=32):
    s = socket.socket(socket.AF_INET6 if ':' in host else socket.AF_INET)
    s.bind((host, port))
    s.listen(backlog)
    return s


def launch(cfg):
    global proc
    base.with_suffix('.conf').write_text(HEADER + cfg)
    with log.open('w') as f:
        proc = subprocess.Popen([exe, '-c', base.with_suffix('.conf')], stdout=f, stderr=f)
    result['pid'] = proc.pid


def pressure():
    fds = sorted(int(p.name) for p in Path(f'/proc/{proc.pid}/fd').iterdir())
    result['fds'] = fds
    limits = resource.prlimit(proc.pid, resource.RLIMIT_NOFILE)
    resource.prlimit(proc.pid, resource.RLIMIT_NOFILE, (3, limits[1]))
    result['limit'] = resource.prlimit(proc.pid, resource.RLIMIT_NOFILE)
    assert fds[:3] == [0, 1, 2] and result['limit'][0] == 3
    return limits


def observe(peers, seconds):
    start = clock()
    receipts = {s.getsockname()[1]: [] for s in peers}
    while clock() - start < seconds:
        for s in select.select(peers, [], [], max(0, seconds - (clock() - start)))[0]:
            c, addr = s.accept()
            with c:
                receipts[s.getsockname()[1]].append((round((clock()-start)*1000), addr))
                c.settimeout(.2)
                try:
                    assert c.recv(1) == b''
                except ConnectionResetError:
                    pass
    return receipts


def mixed():
    # One slot is tied up for 3s by a full accept queue. The other must
    # continue rotating among three fast peers despite a faster unfunded due.
    reverse = row.endswith('UF')
    transient = row.startswith('wait-')
    slow = server(IP, 62100, 0)
    fill = socket.create_connection(slow.getsockname(), timeout=.2)
    if transient:
        other = server(IP, 62105, 0)
        other_fill = socket.create_connection(other.getsockname(), timeout=.2)
    peers = [server(IP, p) for p in (62101, 62102, 62103, 62104)]
    targets = [62100, 62101, 62102, 62103]
    if reverse:
        targets.reverse()
    funded = 'listen udp 127.0.0.1:62000 { cell ctl health on health_interval 120ms health_timeout 3s\n'
    funded += ''.join(f' server {IP}:{p}\n' for p in targets) + '}\n'
    extra = 'server 127.0.0.1:62105 ' if transient else ''
    plain = 'listen udp 127.0.0.1:62001 { health on health_interval 60ms health_timeout 3s ' + extra + 'server 127.0.0.1:62104 }\n'
    launch(FUND + (plain + funded if reverse else funded + plain))
    warm = result['warm'] = observe(peers, .35)
    assert all(warm.values()) and proc.poll() is None
    pressure()
    # Verify a held check really remains in SYN_SENT, not merely that a
    # filler connected. One poll entry is enough to reproduce the bug.
    def pending():
        return {int(t[2].split(':')[1], 16): int(t[1].split(':')[1], 16)
                for line in Path('/proc/net/tcp').read_text().splitlines()[1:]
                if (t := line.split())[3] == '02'}
    result['silent_before'] = pending()
    observe(peers, .12)
    got = result['pressure'] = observe(peers, 1.1)
    result['silent_after'] = pending()
    assert set(result['silent_before']) == ({62100, 62105} if transient else {62100})
    assert result['silent_before'] == result['silent_after']
    check('unfunded waiting' if transient else 'unfunded refused',
          not got[62104] and ('62104 health check not issued: no descriptor' in log.read_text()) != transient)
    ports = set()
    for p in (62101, 62102, 62103):
        times = [0] + [t for t, addr in got[p]] + [1100]
        ports.update(addr[1] for t, addr in got[p])
        check(f'{p} at least 7, no gap over 240ms', len(got[p]) >= 7 and max(b-a for a, b in zip(times, times[1:])) <= 240)
    check('shared one held port', len(ports) == 1 and ports.isdisjoint(result['silent_before'].values()))
    if transient:
        other_fill.close()
    fill.close()


def stop():
    start = clock()
    if proc.poll() is None:
        proc.terminate()
    try:
        result['exit'] = proc.wait(timeout=3)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
        raise
    result['stop_ms'] = round((clock()-start)*1000)
    check('stop', result['exit'] == 0 and result['stop_ms'] < 1000)
    text = log.read_text()
    ledger = re.findall(r'returned (\d+) of (\d+) check slots at stop; granted=(\d+) returned=(\d+)', text)
    check('slot ledger', len(ledger) == 1 and ledger[0][0:2] == ('2', '2') and ledger[0][2] == ledger[0][3])


proc = None
try:
    if row in ('mixed-FU', 'mixed-UF', 'wait-FU', 'wait-UF'):
        mixed()
    else:
        raise ValueError(row)
finally:
    if proc is not None:
        stop()
    print(json.dumps(result))
sys.exit(0 if all(result['checks'].values()) else 1)
