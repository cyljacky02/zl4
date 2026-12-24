#!/usr/bin/env python3
"""Process / Wire: how a relay ends, as its peers read it (#185).

What a peer has of a stream that zl4 cut must not pass for the whole: it reads
an error after it, not an end of stream. A stream that ended reads whole, with
its end of stream. And what a peer sent before `idle_timeout` counts, however
long zl4 itself was held up.

  relay_end.py --bin ZL4 --case CASE [--label L] | --list | --list-before

Run it through relay_end.sh: an ordinary user, in a fresh network namespace
with only `lo`. One worker, 256 buffers of 4 KiB. The stream goes `down`, from
the backend to the client, or `up`. Its reader has a receive buffer of 4 KiB
and does not read before the case says so, so that zl4 holds bytes for it.

  abort_held-DIR       the sender resets with bytes held; the reader reads on
  abort_unread-DIR     zl4 is stopped; four senders each send more than one run
                       of a receive takes, and reset; zl4 goes on. The kernel
                       does not report such a reset (`Requeue`, tcp.zig)
  abort_empty-DIR      the sender resets when everything has been read
  abort_reader-DIR     the reader resets while both hold much for each other,
                       so that zl4 receives nothing from it. Only the send that
                       fails tells of the reset. The sender reads its part
  fin_abort-DIR        the sender has ended its stream, and zl4 has passed that
                       on; then it resets, and zl4 finds out by the one byte
                       that the reader sends. The reader, which has read
                       nothing yet, gets everything. It does not where zl4 has
                       more from it unread: the kernel then resets it, whoever
                       closes the socket (README, "How a relay ends"). No row
                       shows that
  drain_held-DIR       a stop, and the drain deadline with bytes held
  half_close_off-DIR   `half_close off`: the reader ends its own stream while
                       zl4 holds the answer
  half_close_race-DIR  the same, but the reader's end of stream and the answer
                       come together, in either order, while zl4 is stopped:
                       the answer is passed on whole, or the reader reads an
                       error
  cancel_missed-DIR    as half_close_off, and the reader reads nothing: zl4 must
                       let go of the connection and its buffers all the same,
                       and stop cleanly. On 6.12 a cancel misses the send of
                       `down` (`cancelMissed`, tcp.zig); elsewhere the row is
                       a control of that
  stalled_tcp-DIR      zl4 is stopped (SIGSTOP) from before the bytes come, in
                       time, until past `idle_timeout`
  stalled_udp-DIR      the same for one datagram: a request must leave from the
                       flow's own source port, a reply must reach its client
  stalled_crowd-PROTO  the same for a hundred relays or flows at once
  stalled_drain        zl4 is stopped from the start of a drain until past its
                       deadline. Bytes come meanwhile, in time and after a
                       tick was due: they must be passed on, all of them, and
                       with nothing left the relay then ends normally
  stalled_grace-WHAT   the same until past the grace after the deadline too.
                       `arrived`: as before. `held`: zl4 held bytes already,
                       and the reader must read an error after its part. Either
                       way zl4 closes what is left and stops with status 0

Controls, which must stay as they are:

  fin_held-DIR         as abort_held, but the sender ends its stream
  drain_empty, idle_empty, half_close_off_empty
                       those three ends with nothing held: normal ends of stream
  idle_held-DIR        `idle_timeout` with bytes held: an error, as ever

`--list-before` names the cases that 4ab9e8b9 fails, the last build without
this. Where two programs without a proxy can do the same, they do, in the same
run (`direct`), and the reader's end must be of the same kind, but for
fin_abort: a direct connection loses there what zl4 has already passed on.

Prints one JSON row. Exit 0 pass, 1 a check failed, 2 the row says nothing
about zl4 (a precondition or the harness failed).
"""
import argparse
import array
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import signal
import socket
import struct
import subprocess as sp
import sys
import tempfile
import time

DIRS = ('down', 'up')
BEFORE = [f'{c}-{d}' for c in ('abort_held', 'abort_unread', 'abort_empty', 'abort_reader', 'drain_held', 'half_close_off', 'half_close_race',
                               'cancel_missed', 'stalled_tcp', 'stalled_udp') for d in DIRS] + [
    'stalled_crowd-tcp', 'stalled_crowd-udp', 'stalled_drain', 'stalled_grace-held', 'stalled_grace-arrived']
CASES = BEFORE + [f'{c}-{d}' for c in ('fin_abort', 'fin_held', 'idle_held') for d in DIRS] + [
    'drain_empty', 'idle_empty', 'half_close_off_empty']
H, T, U, BACK, STATS = '127.0.0.1', 23000, 23001, 23200, 23190
IDLE, STALL, AT = 1.0, 1.6, .3          # of the stalled cases: seconds
CROWD = 100
DATA = array.array('Q', range(1 << 21)).tobytes()   # 16 MiB, no eight bytes twice
now = time.monotonic


class Precondition(Exception):
    pass


def require(ok, what):
    if not ok:
        raise Precondition(what)


def until(cond, limit, what):
    end = now() + limit
    while not (got := cond()):
        require(now() < end, f'{what} within {limit} s')
        time.sleep(.005)
    return got


def reset(s):
    s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack('ii', 1, 0))
    s.close()


def fill(s):
    """Bytes `s` takes until it has taken none for 0.3 s."""
    s.setblocking(False)
    sent, last = 0, now()
    while now() - last < .3:
        try:
            sent += s.send(DATA[sent:sent + 65536])
            last = now()
        except BlockingIOError:
            time.sleep(.005)
    s.setblocking(True)
    require(sent < len(DATA), 'the stream is held up somewhere')
    return sent


def read(s, slow=True, limit=10):
    """All of `s`, a little slower than it could at first: (bytes, whether they
    are the first of DATA, how it ended)."""
    got, end = bytearray(), now() + limit
    s.settimeout(limit)
    while True:
        try:
            d = s.recv(65536)
        except ConnectionResetError:
            how = 'reset'
            break
        except OSError as e:
            how = f'error {e!r}'
            break
        if not d:
            how = 'eof'
            break
        got += d
        if now() > end:
            how = 'still open'
            break
        if slow and len(got) < 100000:
            time.sleep(.002)
    return dict(got=len(got), exact=bytes(got) == DATA[:len(got)], ended=how)


def small_reader(s):
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
    return s


class Direct:
    """The two peers with nothing between them."""

    def __init__(self, down):
        l = socket.create_server((H, 0))
        c = socket.socket()
        if down:
            small_reader(c)
        else:
            small_reader(l)
        c.connect(l.getsockname())
        b, _ = l.accept()
        l.close()
        self.sender, self.reader = (b, c) if down else (c, b)


class Lab:
    def __init__(self, exe, root, row, check):
        self.exe, self.row, self.check, self.log = exe, row, check, root / 'log'
        self.cfg, self.z = root / 'conf', None
        self.listener = socket.create_server((H, BACK))
        self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.udp.bind((H, BACK))
        self.udp.settimeout(2)

    def start(self, tcp='', glob='', udp=''):
        self.cfg.write_text(f'''workers 1
affinity off
buffers 256
buffer_size 4096
sq_entries 256
max_conns 1024
stats {H}:{STATS}
{glob}
listen tcp {H}:{T} {{
 sndbuf 65536
 {tcp}
 server {H}:{BACK}
}}
listen udp {H}:{U} {{
 {udp}
 server {H}:{BACK}
}}
''')
        self.row['config'] = self.cfg.read_text()
        with self.log.open('w') as f:
            self.z = sp.Popen([self.exe, '-c', str(self.cfg)], stdout=f, stderr=f)
        until(lambda: '] serving:' in self.text() or self.z.poll() is not None, 10, 'zl4 serves')
        require(self.z.poll() is None, 'zl4 serves: ' + self.text()[-600:])
        return self

    def text(self):
        return self.log.read_text(errors='replace')

    def metrics(self):
        with socket.create_connection((H, STATS), 2) as s:
            s.sendall(b'GET /metrics HTTP/1.0\r\n\r\n')
            b = b''.join(iter(lambda: s.recv(65536), b''))
        return {k.decode(): int(v) for k, v in re.findall(rb'^zl4_(\w+) (-?\d+)$', b, re.M)}

    def relay(self, down=None):
        """(client, backend) of a new relay; its reader has a small buffer."""
        c = socket.socket()
        if down:
            small_reader(c)
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096 if down is False else 1 << 17)
        c.connect((H, T))
        self.listener.settimeout(2)
        b, _ = self.listener.accept()
        b.settimeout(5)
        c.settimeout(5)
        return c, b

    def ends(self, down):
        c, b = self.relay(down)
        return (b, c) if down else (c, b)

    def held(self):
        until(lambda: self.metrics()['bufs_held'] > 0, 2, 'zl4 holds bytes')

    def gone(self):
        """Whether the relay ends."""
        end = now() + 5
        while (active := self.metrics()['conns_active']) and now() < end:
            time.sleep(.005)
        self.check('zl4 ends the relay', active == 0)

    def unread(self, peer):
        """What `peer` has sent that zl4's socket holds and zl4 has not read."""
        ends = f':{peer.getpeername()[1]:04X}', f':{peer.getsockname()[1]:04X}'
        for f in map(str.split, Path('/proc/net/tcp').read_text().splitlines()[1:]):
            if (f[1][8:], f[2][8:]) == ends:
                return int(f[4].split(':')[1], 16)
        raise Precondition('zl4 has no socket to that peer')

    def freeze(self):
        """SIGSTOP, until every thread has stopped: one that still runs would
        relay what is sent next."""
        self.z.send_signal(signal.SIGSTOP)
        until(lambda: all(f.read_text().rsplit(')', 1)[1].split()[0] == 'T' for f in Path(f'/proc/{self.z.pid}/task').glob('*/stat')),
              2, 'zl4 is stopped')

    def stop(self):
        self.z.send_signal(signal.SIGTERM)
        return self.z.wait(15)


def run(name, down, lab, row, check):
    def cut(r, sent=None, who='reader'):
        """`r`: what a peer of a relay that was cut has read."""
        check(f'the {who} has only what was sent, in order', r['exact'], read=r)
        check(f'the {who} reads an error after it, not an end of stream', r['ended'] == 'reset', read=r)
        if sent is not None:
            check('what it has is not the whole', r['got'] < sent, read=r, sent=sent)

    def whole(r, sent, who='reader'):
        check(f'the {who} has all that was sent, in order', r['got'] == sent and r['exact'], read=r, sent=sent)
        check(f'the {who} reads an end of stream after it', r['ended'] == 'eof', read=r)

    def as_direct(r, direct):
        check('a direct connection ends the same way', r['ended'] == direct['ended'], read=r, direct=direct)

    def counted(resets, timeouts=0):
        m = lab.metrics()
        row['metrics'] = {k: m[k] for k in ('peer_resets', 'io_errors', 'timeouts', 'local_waits', 'local_wait_closed', 'conns_closed')}
        check('zl4 counts how it ended', (m['peer_resets'], m['io_errors'], m['timeouts']) == (resets, 0, timeouts), seen=row['metrics'])

    if name in ('abort_held', 'fin_held'):
        end = reset if name == 'abort_held' else lambda s: s.shutdown(socket.SHUT_WR)
        d = Direct(down)
        fill(d.sender)
        end(d.sender)
        direct = read(d.reader)
        lab.start()
        sender, reader = lab.ends(down)
        sent = fill(sender)
        lab.held()
        end(sender)
        r = read(reader)
        if name == 'abort_held':
            cut(r, sent)
        else:
            whole(r, sent)
        as_direct(r, direct)
        reader.close()
        lab.gone()
        counted(int(name == 'abort_held'))
    elif name == 'abort_unread':
        lab.start(tcp='rcvbuf 1048576')
        n = 41 * 4096 + 100
        relays = [lab.relay()[::-1 if down else 1] for _ in range(4)]
        lab.freeze()
        for sender, _ in relays:
            sender.sendall(DATA[:n])
        until(lambda: all(lab.unread(s) == n for s, _ in relays), 3, 'zl4 has it all unread')
        for sender, _ in relays:
            reset(sender)
        lab.z.send_signal(signal.SIGCONT)
        lab.gone()
        got = [read(r, slow=False, limit=1) for _, r in relays]
        check('each reader has only what was sent, in order', all(r['exact'] for r in got), read=got)
        check('each reader reads an error after it, not an end of stream', all(r['ended'] == 'reset' for r in got), read=got)
        counted(len(relays))
    elif name == 'abort_empty':
        out = []
        for s, r in ((lambda d: (d.sender, d.reader))(Direct(down)), lab.start().ends(down)):
            s.sendall(DATA[:1000])
            got = r.recv(1000, socket.MSG_WAITALL)
            require(got == DATA[:1000], 'the reader has everything')
            reset(s)
            out.append(read(r))
        cut(out[1])
        as_direct(out[1], out[0])
        counted(1)
    elif name == 'abort_reader':
        n = 200000
        d = Direct(down)
        d.sender.setblocking(False)
        d.sender.send(DATA[:n])
        d.sender.setblocking(True)
        fill(d.reader)
        reset(d.reader)
        direct = read(d.sender)
        lab.start()
        sender, reader = lab.ends(down)
        sender.sendall(DATA[:n])
        lab.held()
        sent = fill(reader)
        require(lab.metrics()['backpressure'] > 0, 'zl4 has stopped receiving from the reader')
        until(lambda: lab.unread(sender) == 0, 2, 'zl4 has read all the sender sent')
        reset(reader)
        lab.gone()
        r = read(sender)
        cut(r, sent, who='sender')
        as_direct(r, direct)
        counted(1)
    elif name == 'fin_abort':
        d = Direct(down)
        n = 40000
        d.sender.settimeout(.5)
        try:
            d.sender.sendall(DATA[:n])
            d.sender.shutdown(socket.SHUT_WR)
        except TimeoutError:
            pass
        reset(d.sender)
        row['direct'] = read(d.reader)
        lab.start()
        sender, reader = lab.ends(down)
        sender.sendall(DATA[:n])
        sender.shutdown(socket.SHUT_WR)
        # The kernel has all of it, and the end of stream behind it: zl4 holds
        # nothing, and its socket towards the reader is shut for sending.
        port = f':{reader.getpeername()[1]:04X}', f':{reader.getsockname()[1]:04X}'

        def passed_on():
            for ln in Path('/proc/net/tcp').read_text().splitlines()[1:]:
                f = ln.split()
                if (f[1][8:], f[2][8:]) == port:
                    return f[3] in ('04', '05') and lab.metrics()['bufs_held'] == 0
            return False
        until(passed_on, 3, 'zl4 has passed the end of stream on')
        reset(sender)
        time.sleep(.05)
        reader.send(b'x')          # what makes zl4 meet the reset
        lab.gone()
        whole(read(reader), n)
        counted(1)
    elif name in ('drain_held', 'drain_empty'):
        lab.start(glob='drain_timeout 400ms')
        sender, reader = lab.ends(down)
        if name == 'drain_held':
            sent = fill(sender)
            lab.held()
        t0 = now()
        rc = lab.stop()
        check('zl4 stops cleanly at the drain deadline', rc == 0 and .35 <= now() - t0, exit=rc, seconds=round(now() - t0, 3))
        if name == 'drain_held':
            cut(read(reader), sent)
            cut(read(sender), who='sender')
        else:
            whole(read(reader), 0)
            whole(read(sender), 0, who='sender')
    elif name in ('half_close_off', 'half_close_off_empty'):
        lab.start(tcp='half_close off')
        sender, reader = lab.ends(down)
        if name == 'half_close_off':
            sent = fill(sender)
            lab.held()
        reader.shutdown(socket.SHUT_WR)
        lab.gone()
        if name == 'half_close_off':
            cut(read(reader), sent)
        else:
            whole(read(reader), 0)
            whole(read(sender), 0, who='sender')
        counted(0)
    elif name == 'half_close_race':
        lab.start(tcp='half_close off')
        relays = [lab.ends(down) for _ in range(8)]
        lab.freeze()
        for i, (sender, reader) in enumerate(relays):
            for act in (lambda: reader.shutdown(socket.SHUT_WR), lambda: sender.sendall(DATA[:1000]))[::1 if i % 2 else -1]:
                act()
                time.sleep(.005)
        lab.z.send_signal(signal.SIGCONT)
        lab.gone()
        got = [read(r) for _, r in relays]
        check('each reader has only what was sent, in order', all(r['exact'] for r in got), read=got)
        check('each has all of it, or reads an error', all(r['got'] == 1000 or r['ended'] == 'reset' for r in got), read=got)
        counted(0)
    elif name == 'cancel_missed':
        lab.start(tcp='half_close off')
        sender, reader = lab.ends(down)
        sent = fill(sender)
        lab.held()
        reader.shutdown(socket.SHUT_WR)
        lab.gone()
        end = now() + 2
        while (m := lab.metrics()) and (m['conns_live'] or m['bufs_held']) and now() < end:
            time.sleep(.01)
        check('zl4 lets go of the connection and its buffers, though the reader reads nothing', m['conns_live'] == m['bufs_held'] == 0,
              seen={k: m[k] for k in ('conns_live', 'bufs_held')})
        rc = lab.stop()
        check('zl4 stops cleanly', rc == 0, exit=rc)
        cut(read(reader), sent)
    elif name in ('idle_held', 'idle_empty'):
        lab.start(glob='tick 50ms', tcp='idle_timeout 1500ms')
        sender, reader = lab.ends(down)
        if name == 'idle_held':
            sent = fill(sender)
        lab.gone()
        if name == 'idle_held':
            cut(read(reader), sent)
        else:
            whole(read(reader), 0)
            whole(read(sender), 0, who='sender')
        counted(0, 1)
    elif name in ('stalled_drain', 'stalled_grace'):
        # The grace is 2 s.
        lab.start(glob='tick 50ms\ndrain_timeout 500ms')
        held = down == 'held'
        c, b = lab.relay(held or None)
        if held:
            sent = fill(b)
            lab.held()
        lab.z.send_signal(signal.SIGTERM)
        until(lambda: 'listeners withdrawn' in lab.text(), 2, 'the drain has begun')
        t0 = now()
        lab.freeze()
        time.sleep(.15)
        if not held:
            c.sendall(DATA[:1000])
        require(now() - t0 < .45, 'the bytes were sent before the drain deadline')
        time.sleep(max(0, t0 + (.9 if name == 'stalled_drain' else 2.9) - now()))
        lab.z.send_signal(signal.SIGCONT)
        rc = lab.z.wait(15)
        check('zl4 stops cleanly', rc == 0, exit=rc)
        if held:
            cut(read(c), sent)
        else:
            whole(read(b), 1000)
    else:
        stalled(name, down, lab, row, check)
    if lab.z.poll() is None:
        rc = lab.stop()
        check('zl4 stops cleanly', rc == 0, exit=rc)


def stalled(name, down, lab, row, check):
    """zl4 is stopped before anything is sent, and goes on after the deadline.
    The clock of a relay runs from its last exchange, `began`."""
    lab.start(glob='tick 50ms', tcp=f'idle_timeout {round(IDLE * 1000)}ms', udp=f'idle_timeout {round(IDLE * 1000)}ms')
    crowd = CROWD if name == 'stalled_crowd' else 1
    tcp = name == 'stalled_tcp' or name == 'stalled_crowd' and down == 'tcp'
    down = down is True
    flows = []           # TCP: (source, destination); UDP: (client, its address at the backend)
    began = now()
    for i in range(crowd):
        if tcp:
            c, b = lab.relay()
            c.sendall(b'hello')
            b.sendall(b.recv(5))
            require(c.recv(5) == b'hello', 'the relay works')
            flows.append((b, c) if down else (c, b))
        else:
            c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            c.settimeout(1)
            c.connect((H, U))
            c.send(b'open%d' % i)
            d, at = lab.udp.recvfrom(64)
            lab.udp.sendto(d, at)
            require(c.recv(64) == b'open%d' % i, 'the flow works')
            flows.append((c, at))
    last = now()
    lab.freeze()
    time.sleep(max(0, last + AT - now()))
    for i, (a, b) in enumerate(flows):
        if tcp:
            a.sendall(DATA[:1000])
        elif down:
            lab.udp.sendto(b'reply%d' % i, b)
        else:
            a.send(b'request%d' % i)
    sent = now() - began
    require(sent < .8 * IDLE, f'everything was sent in time: {sent:.3f} s after the first exchange')
    time.sleep(max(0, last + STALL - now()))
    lab.z.send_signal(signal.SIGCONT)
    right, seen = 0, []
    for i, (a, b) in enumerate(flows):
        try:
            if tcp:
                b.settimeout(2)
                got = b.recv(1000, socket.MSG_WAITALL)
                ok = got == DATA[:1000]
                what = f'{len(got)} bytes'
            elif down:
                got = a.recv(64)
                ok, what = got == b'reply%d' % i, repr(got)
            else:
                got, at = lab.udp.recvfrom(64)
                k = int(got.removeprefix(b'request'))
                ok, what = at == flows[k][1], f'{got} from {"its own port" if at == flows[k][1] else "another port"}'
        except OSError as e:
            ok, what = False, type(e).__name__
        right += ok
        if not ok:
            seen.append(what)
    check('what was sent in time arrives, on the relay or flow it was sent on', right == crowd, right=right, sent=crowd, wrong=seen[:3])
    m = lab.metrics()
    row['metrics'] = {k: m[k] for k in ('timeouts', 'local_waits', 'peer_resets', 'udp_sessions_opened')}
    check('none was ended as idle', m['timeouts'] == 0 and m['udp_sessions_opened'] == (0 if tcp else crowd), seen=row['metrics'])
    # Silent since, they end as ever.
    live = 'conns_live' if tcp else 'udp_sessions_active'
    t0 = now()
    while lab.metrics()[live] and now() < t0 + 5:
        time.sleep(.02)
    check('silent since, they end by idle_timeout', lab.metrics()['timeouts'] == crowd, seconds=round(now() - t0, 3), seen=lab.metrics()['timeouts'])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--bin')
    ap.add_argument('--case', choices=CASES)
    ap.add_argument('--label', default='')
    ap.add_argument('--list', action='store_true')
    ap.add_argument('--list-before', action='store_true')
    a = ap.parse_args()
    if a.list or a.list_before:
        print('\n'.join(CASES if a.list else BEFORE))
        return 0
    row, lab = dict(case=a.case, label=a.label, checks={}), None

    def check(name, ok, **seen):
        row['checks'][name] = dict(ok=bool(ok), **seen)
    with tempfile.TemporaryDirectory(prefix='zl4-relay-end-') as td:
        try:
            require(os.getuid() != 0, 'not as root')
            require(os.environ.get('ISOLATED_NET') == os.readlink('/proc/self/ns/net'), 'the launcher\'s own namespace')
            require(socket.if_nameindex() == [(1, 'lo')], 'only lo')
            exe = Path(a.bin).resolve(strict=True)
            row.update(kernel=platform.release(), machine=platform.machine(),
                       boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(), netns=os.environ['ISOLATED_NET'],
                       sha=hashlib.sha256(exe.read_bytes()).hexdigest(),
                       driver_sha=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                       version=sp.run([exe, '-V'], capture_output=True, text=True).stdout.strip())
            name, _, which = a.case.partition('-')
            lab = Lab(str(exe), Path(td), row, check)
            run(name, dict(down=True, up=False).get(which, which), lab, row, check)
        except (Precondition, OSError, EOFError, sp.TimeoutExpired) as e:
            row.update(verdict='error', precondition=f'{type(e).__name__}: {e}')
        finally:
            if lab and lab.z and lab.z.poll() is None:
                lab.z.kill()
                lab.z.wait()
            if lab and lab.log.exists():
                row['log'] = [ln[:300] for ln in lab.text().splitlines() if ln.startswith(('[warn', '[error'))][:10]
    if 'verdict' in row:
        print(json.dumps(row))
        return 2
    row['failed'] = [k for k, c in row['checks'].items() if not c['ok']]
    row['verdict'] = 'pass' if row['checks'] and not row['failed'] else 'fail'
    print(json.dumps(row))
    return 0 if row['verdict'] == 'pass' else 1


if __name__ == '__main__':
    sys.exit(main())
