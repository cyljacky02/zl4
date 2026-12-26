"""#171 Process / Wire: the check slots and the other users of a process's
descriptors and ports.

Run by .github/process_wire.py, suite control_ownership, in a fresh loopback
namespace. The proxy gets only 0..2 as allocatable descriptor numbers
under pressure, all occupied; existing descriptors above the limit still work.

Rows:
  mixed-AB, -BA  no descriptor is free, and the backends of two listeners, one
                 checked twice as often, share the IPv4 slot with one that
                 never answers. Each backend that answers has its turn within
                 the README's bound, whoever is listed first, and an IPv6 one,
                 which has the other slot, on time
  wait-AB, -BA   the same with a silent backend on each listener
                 A sixth argument, `crowded`, adds three silent backends that
                 the bound does not count: the row must fail
  precede-*      the plan's listener and stats ports against the slot's bind
  stats-emfile   the stats endpoint's accept with no descriptor free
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

net, exe, row, directory = sys.argv[1:5]
fault = sys.argv[5:] == ['crowded']   # of the rows mixed-* and wait-*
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
def check(label, ok):
    result['checks'][label] = bool(ok)


def server(host, port, backlog=32):
    s = socket.socket(socket.AF_INET6 if ':' in host else socket.AF_INET)
    if s.family == socket.AF_INET6:
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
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


def slots_held(text):
    """{family: the ports the log says its slot was held on, in order}."""
    out = {}
    for family, port in re.findall(r'a check slot is held for (ipv[46]), on TCP source port (\d+)', text):
        out.setdefault(family, []).append(int(port))
    return out


SIX, TIMEOUT, TICK = 62106, 300, 50


def mixed():
    kind, order = row.split('-')
    silent = {62100: 'A'} | ({62105: 'B'} if kind == 'wait' else {})
    fast = {62101: 'A', 62102: 'A', 62103: 'A', 62104: 'B', SIX: 'B'}
    uncounted = {62107: 'A', 62108: 'A', 62109: 'B'} if fault else {}
    interval = dict(A=120, B=60)
    # A full accept queue of one: a check of it is never answered.
    full = [server(IP, p, 0) for p in silent | uncounted]
    fill = [socket.create_connection(s.getsockname(), timeout=.2) for s in full]
    peers = [server('::1' if p == SIX else IP, p) for p in fast]
    listen = {}
    for k, port in (('A', 62000), ('B', 62001)):
        targets = [p for p, of in (silent | uncounted | fast).items() if of == k]
        listen[k] = (f'listen udp {IP}:{port} {{ health on health_interval {interval[k]}ms health_timeout {TIMEOUT}ms\n'
                     + ''.join(f' server {"[::1]" if p == SIX else IP}:{p}\n' for p in (targets if order == 'AB' else targets[::-1])) + '}\n')
    launch(''.join(listen[k] for k in order))
    warm = result['warm'] = observe(peers, .5)
    assert all(warm.values()) and proc.poll() is None
    held = result['held_at_start'] = slots_held(log.read_text())
    check('one slot held for each family', {f: len(p) for f, p in held.items()} == dict(ipv4=1, ipv6=1))
    own = {addr[1] for got in warm.values() for t, addr in got}
    check('no check on a slot while sockets are to be had', own.isdisjoint(p for ports in held.values() for p in ports))
    pressure()
    observe(peers, TIMEOUT / 1000 + .1)   # what was under way on sockets of its own
    mark = len(log.read_text())
    window = 3000
    got = result['pressure'] = observe(peers, window / 1000)
    # The README's round: the longer of interval and timeout, every silent
    # one's timeout, and a tick for each of the others. The other family has
    # nothing to wait for but its interval.
    gaps = {}
    for p, of in fast.items():
        times = [0] + [t for t, addr in got[p]] + [window]
        gaps[p] = max(b - a for a, b in zip(times, times[1:]))
        bound = interval[of] + 2 * TICK if p == SIX else max(interval[of], TIMEOUT) + len(silent) * TIMEOUT + (len(silent) + len(fast) - 2) * TICK
        check(f'{p} has its turn within {bound} ms', gaps[p] <= bound)
    result['gaps_ms'] = gaps
    check('every backend that answers is checked under the pressure', all(got.values()))
    v4 = {addr[1] for p in fast if p != SIX for t, addr in got[p]}
    check('every check from its family\'s slot', v4 == set(held.get('ipv4', ())) and {addr[1] for t, addr in got[SIX]} == set(held.get('ipv6', ())))
    text = log.read_text()
    check('no check went unissued', 'health check not issued' not in text[mark:])
    down = {int(p) for p in re.findall(r'backend \S+:(\d+) is DOWN', text)}
    check('the silent are DOWN, and nobody else', down == set(silent))
    for c in fill:
        c.close()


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


def slot(text):
    """Whether /metrics says the IPv4 slot is held."""
    m = re.search(r'^zl4_health_slot_held\{family="ipv4"\} (\d)$', text or '', re.M)
    return int(m[1]) if m else None


def listening(port):
    """The pids that own a TCP listener on `port`, from sock_diag."""
    out = subprocess.run(['ss', '-tlnpH', f'sport = :{port}'], capture_output=True, text=True, timeout=5).stdout
    return sorted({int(p) for p in re.findall(r'pid=(\d+)', out)})


def slot_ports():
    return slots_held(log.read_text()).get('ipv4', [])


def echo(port):
    try:
        with client(port) as c:
            c.sendall(b'ping')
            c.settimeout(1)
            return c.recv(4) == b'ping'
    except OSError:
        return False


def precede():
    """The plan's own TCP binds come before the check slot: it never takes the
    port a listener or the stats endpoint binds, whatever the kernel would
    hand out first. `precede-listener`: only the listener's port is free;
    `precede-stats`: only the stats port; `precede-both`: both and one more."""
    kind = row.split('-', 1)[1]
    lport = 40010 if kind in ('listener', 'both') else 62000
    sport = 40011 if kind in ('stats', 'both') else STATS_OUT
    plan_ports = {p for p in (lport, sport) if p in RANGE}
    spare = {40012} if kind == 'both' else set()
    holder = Holder(plan_ports | spare)
    peer = Witness(62101)
    peer.start()
    cfg = f'stats {IP}:{sport}\n'
    cfg += f'listen tcp {IP}:{lport} {{ health on health_interval 100ms health_timeout 1s server {IP}:62101 }}\n'
    launch(cfg)
    wait_log(r'\d+/\d+ workers running', 3)
    time.sleep(.3)
    check('started and alive', proc.poll() is None)
    first = result['held_at_start'] = slot_ports()
    result['listener_pids'] = listening(lport)
    result['stats_pids'] = listening(sport)
    check('listener bound by zl4', result['listener_pids'] == [proc.pid])
    check('stats bound by zl4', result['stats_pids'] == [proc.pid])
    m = result['metrics_start'] = slot(scrape(sport))
    check('stats answers, and says whether the slot is held', m == len(spare))
    check('the slot is on the spare port' if spare else 'no slot while only plan ports are free', first == sorted(spare))
    # Pressure released: the checker's retry takes one of the freed ports. The
    # others are left for data and for checks, each of which keeps its port
    # from the next to the same backend for a second.
    freed = [p for p in RANGE if p > 40012]
    holder.give(freed)
    deadline = clock() + 1.5
    while clock() < deadline and not slot_ports():
        time.sleep(.02)
    last = result['held_after'] = slot_ports()
    check('the slot is held after the release, once, on no plan port', len(last) == 1 and set(last) <= set(freed) | spare)
    time.sleep(.6)
    result['metrics_after'] = slot(scrape(sport))
    check('stats answers after the release: the slot is held', result['metrics_after'] == 1)
    seen = [p for t, p in peer.checks]
    result['check_sources'] = sorted(set(seen))
    check('peer checked, from no plan port', len(seen) >= 3 and set(seen) <= set(freed) | spare)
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
    text = scrape(STATS_OUT)
    check('stats answers before pressure', text is not None)
    check('no slot without checks', 'zl4_health_slot' not in (text or '') and not re.search('check slot (is held )?for ipv', log.read_text()))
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
    # Every slot that was held is closed once.
    text = log.read_text()
    closed = re.findall(r'the check slot for (ipv[46]) is closed; \d+ checks ran on it', text)
    check('every held slot closed once', sorted(closed) == sorted(slots_held(text)))


proc = None
try:
    if row in ('mixed-AB', 'mixed-BA', 'wait-AB', 'wait-BA'):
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
        stop()
    print(json.dumps(result))
sys.exit(0 if all(result['checks'].values()) else 1)
