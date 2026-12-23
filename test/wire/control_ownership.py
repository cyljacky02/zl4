"""#171 Process / Wire: held slots and the other users of a process's fds
and ports.

Run via docs/research/data/2026-12-20-issue171/ownership/run.sh in a fresh
loopback namespace. The proxy gets only 0..2 as allocatable descriptor numbers
under pressure, all occupied; existing descriptors above the limit still work.

Rows: `mixed-*`/`wait-*` (a held check slot against unfunded checks),
`precede-*` (the plan's listener and stats ports against the slots' bind),
`stats-emfile` (the stats endpoint's accept with no descriptor free).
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
import threading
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
    # A check of a fast peer may be under way in the very moment of a look.
    silent = {62100, 62105} if transient else {62100}
    result['silent_before'] = pending()
    observe(peers, .12)
    got = result['pressure'] = observe(peers, 1.1)
    result['silent_after'] = pending()
    before, after = ({p: v for p, v in result[k].items() if p in silent} for k in ('silent_before', 'silent_after'))
    assert set(before) == silent
    assert before == after
    check('unfunded waiting' if transient else 'unfunded refused',
          not got[62104] and ('62104 health check not issued: no descriptor' in log.read_text()) != transient)
    ports = set()
    for p in (62101, 62102, 62103):
        times = [0] + [t for t, addr in got[p]] + [1100]
        ports.update(addr[1] for t, addr in got[p])
        check(f'{p} at least 7, no gap over 240ms', len(got[p]) >= 7 and max(b-a for a, b in zip(times, times[1:])) <= 240)
    check('each funded peer is checked under the pressure', all(got[p] for p in (62101, 62102, 62103)))
    check('shared one held port', len(ports) == 1 and ports.isdisjoint(before.values()))
    if transient:
        other_fill.close()
    fill.close()


RANGE = range(40000, 40032)
STATS_OUT = 62200


class Holder:
    """Another program: binds every automatic TCP port of the namespace on
    the wildcard address, except those named, so the kernel can hand out
    only those."""

    def __init__(self, free):
        self.socks = {}
        for p in RANGE:
            if p in free:
                continue
            s = socket.socket()
            s.bind(('0.0.0.0', p))
            self.socks[p] = s

    def give(self, ports):
        for p in ports:
            self.socks.pop(p).close()

    def close(self):
        self.give(list(self.socks))


class Witness(threading.Thread):
    """A backend in its own thread. A connection that ends without data is a
    check, witnessed by its accept time and source; one that sends data is a
    relay, echoed and witnessed by its source."""

    def __init__(self, port):
        super().__init__(daemon=True)
        self.sock = server(IP, port)
        self.checks, self.relays = [], []
        self.done = False
        self.t0 = clock()

    def run(self):
        while not self.done:
            if not select.select([self.sock], [], [], .05)[0]:
                continue
            c, addr = self.sock.accept()
            at = round((clock() - self.t0) * 1000)
            with c:
                c.settimeout(.3)
                try:
                    data = c.recv(64)
                except (ConnectionResetError, socket.timeout):
                    data = b''
                if data:
                    self.relays.append((at, addr[1]))
                    c.sendall(data)
                else:
                    self.checks.append((at, addr[1]))


def wait_log(pattern, seconds):
    deadline = clock() + seconds
    while clock() < deadline:
        m = re.findall(pattern, log.read_text())
        if m or proc.poll() is not None:
            return m
        time.sleep(.02)
    return re.findall(pattern, log.read_text())


CLIENT_PORTS = iter(range(62300, 62400))


def client(port, timeout=1.0):
    """A connection to `port` from a source port outside the automatic range,
    so the driver neither needs nor takes a port the rows hold or free."""
    return socket.create_connection((IP, port), timeout=timeout, source_address=(IP, next(CLIENT_PORTS)))


def scrape(port, timeout=1.0):
    """One GET /metrics; the body, or None when nothing answered."""
    try:
        with client(port, timeout) as c:
            c.sendall(b'GET /metrics HTTP/1.1\r\nHost: zl4\r\n\r\n')
            got = b''
            while chunk := c.recv(65536):
                got += chunk
    except OSError:
        return None
    text = got.decode(errors='replace')
    return text if text.startswith('HTTP/1.1 200 OK') else None


def slots(text):
    """(acquired, unavailable reason) of cell ctl's IPv4 slots on /metrics."""
    if text is None:
        return None
    a = re.search(r'zl4_control_slots\{cell="ctl",family="ipv4",state="acquired"\} (\d+)', text)
    u = re.search(r'zl4_control_unavailable\{cell="ctl",family="ipv4",reason="(\w+)"\} 1', text)
    return [int(a.group(1)) if a else None, u.group(1) if u else None]


def listening(port):
    """The pids that own a TCP listener on `port`, from sock_diag."""
    out = subprocess.run(['ss', '-tlnpH', f'sport = :{port}'], capture_output=True, text=True, timeout=5).stdout
    return sorted({int(p) for p in re.findall(r'pid=(\d+)', out)})


def held_ports(text):
    m = re.findall(r'holds (\d+) of 2 check slots \(TCP source ports ([^)]*)\)', text)
    return [(int(n), sorted(int(p) for p in ps.split(',') if p.isdigit())) for n, ps in m]


def echo(port):
    try:
        with client(port) as c:
            c.sendall(b'ping')
            c.settimeout(1)
            return c.recv(4) == b'ping'
    except OSError:
        return False


def precede():
    """The plan's own TCP binds come before the check slots: a slot never
    takes the port a listener or the stats endpoint binds, whatever the
    kernel would hand out first. `precede-listener`: only the listener's
    port is free; `precede-stats`: only the stats port; `precede-both`: both
    and two more."""
    kind = row.split('-', 1)[1]
    lport = 40010 if kind in ('listener', 'both') else 62000
    sport = 40011 if kind in ('stats', 'both') else STATS_OUT
    plan_ports = {p for p in (lport, sport) if p in RANGE}
    spare = {40012, 40013} if kind == 'both' else set()
    holder = Holder(plan_ports | spare)
    peer = Witness(62101)
    peer.start()
    cfg = FUND + f'stats {IP}:{sport}\n'
    cfg += f'listen tcp {IP}:{lport} {{ cell ctl health on health_interval 100ms health_timeout 1s server {IP}:62101 }}\n'
    launch(cfg)
    wait_log(r'\d+/\d+ workers running', 3)
    time.sleep(.3)
    alive = proc.poll() is None
    check('started and alive', alive)
    first = held_ports(log.read_text())
    result['held_at_start'] = first
    result['listener_pids'] = listening(lport)
    result['stats_pids'] = listening(sport)
    check('listener bound by zl4', result['listener_pids'] == [proc.pid])
    check('stats bound by zl4', result['stats_pids'] == [proc.pid])
    m = result['metrics_start'] = slots(scrape(sport))
    want = [2, 'none'] if spare else [0, 'source_port']
    check(f'stats answers, slots {want[0]} {want[1]}', m == want)
    check('no slot on a plan port', alive and all(plan_ports.isdisjoint(ps) for n, ps in first))
    if spare:
        check('slots on the spare ports', bool(first) and first[-1] == (2, sorted(spare)))
    else:
        check('holds 0 of 2 while only plan ports are free', bool(first) and first[-1][0] == 0)
    # Pressure released: the checker's retry takes two of three freed ports;
    # the third is left for data.
    freed = [40020, 40021, 40022] if not spare else [40020]
    holder.give(freed)
    deadline = clock() + 1.5
    while clock() < deadline and not (held_ports(log.read_text()) or [(0, [])])[-1][0] == 2:
        time.sleep(.02)
    last = (held_ports(log.read_text()) or [(0, [])])[-1]
    result['held_after'] = last
    ok_ports = last[0] == 2 and set(last[1]) <= (set(freed) | spare) and plan_ports.isdisjoint(last[1])
    check('holds 2 of 2 after release, none a plan port', ok_ports)
    time.sleep(.6)
    result['metrics_after'] = slots(scrape(sport))
    check('stats answers after release, slots 2 none', result['metrics_after'] == [2, 'none'])
    seen = [p for t, p in peer.checks]
    result['check_sources'] = sorted(set(seen))
    check('peer checked from held slots only', len(seen) >= 3 and set(seen) <= set(last[1]))
    # Witnessed at the backend too: with zl4 gone, a client could take the
    # freed port and connect to itself, which echoes as well.
    relays = len(peer.relays)
    check('listener relays', echo(lport) and len(peer.relays) == relays + 1)
    result['relays'] = peer.relays
    peer.done = True
    holder.close()


def cpu_ticks(pid):
    """utime + stime of every thread of `pid`, in clock ticks, by thread."""
    out = {}
    for t in Path(f'/proc/{pid}/task').iterdir():
        try:
            f = (t / 'stat').read_text().rsplit(')', 1)[1].split()
        except FileNotFoundError:
            continue
        out[int(t.name)] = int(f[11]) + int(f[12])
    return out


def stats_emfile():
    """A scrape waits in the stats endpoint's accept queue while the process
    has no descriptor to accept it with. The endpoint must back off, not
    spin, stay stoppable, and answer once a descriptor is free again."""
    hz = os.sysconf('SC_CLK_TCK')
    cfg = f'stats {IP}:{STATS_OUT}\nlisten udp {IP}:62000 {{ server {IP}:62101 }}\n'
    launch(cfg)
    wait_log(r'stats endpoint on', 3)
    check('stats answers before pressure', scrape(STATS_OUT) is not None)
    limits = pressure()
    c = client(STATS_OUT)
    c.sendall(b'GET /metrics HTTP/1.1\r\nHost: zl4\r\n\r\n')
    time.sleep(.2)
    before = cpu_ticks(proc.pid)
    t0 = clock()
    time.sleep(1.0)
    after = cpu_ticks(proc.pid)
    span = clock() - t0
    per = {k: after[k] - before.get(k, 0) for k in after}
    result['cpu_s'] = round(sum(per.values()) / hz, 3)
    result['busiest_thread_s'] = round(max(per.values()) / hz, 3)
    result['window_s'] = round(span, 3)
    check('no accept spin: process CPU under 0.1 s in 1 s of EMFILE', result['cpu_s'] < .1)
    resource.prlimit(proc.pid, resource.RLIMIT_NOFILE, limits)
    t1 = clock()
    c.settimeout(2)
    got = b''
    try:
        while chunk := c.recv(65536):
            got += chunk
    except OSError:
        pass
    c.close()
    result['answer_after_release_ms'] = round((clock() - t1) * 1000)
    check('queued scrape answered', got.startswith(b'HTTP/1.1 200 OK'))
    check('queued scrape answered within 1 s of release', got.startswith(b'HTTP/1.1 200 OK') and result['answer_after_release_ms'] < 1000)
    check('later scrape answered', scrape(STATS_OUT) is not None)
    # Pressure again with a client queued: the stop must not wait on it.
    pressure()
    result['queued_at_stop'] = client(STATS_OUT).getsockname()[1]
    time.sleep(.3)


def stop(ledger=True):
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
    if not ledger:
        return
    text = log.read_text()
    ledger = re.findall(r'returned (\d+) of (\d+) check slots at stop; granted=(\d+) returned=(\d+)', text)
    check('slot ledger', len(ledger) == 1 and ledger[0][0:2] == ('2', '2') and ledger[0][2] == ledger[0][3])


proc = None
try:
    if row in ('mixed-FU', 'mixed-UF', 'wait-FU', 'wait-UF'):
        mixed()
    elif row in ('precede-listener', 'precede-stats', 'precede-both'):
        precede()
    elif row == 'stats-emfile':
        stats_emfile()
    else:
        raise ValueError(row)
except Exception as e:
    result['error'] = repr(e)
    check('driver ran to the end', False)
    raise
finally:
    if proc is not None:
        stop(ledger=row != 'stats-emfile')
    print(json.dumps(result))
sys.exit(0 if all(result['checks'].values()) else 1)
