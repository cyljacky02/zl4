#!/usr/bin/env python3
"""#186 Process / Wire supplement. Run only via lab/candidate.sh blocked.

A shaped return path holds SENDMSGs while the issuer must keep making progress.
Release normally, retire the return receive while sends still borrow its session,
or TERM without relief. UDP cutoff is not a delivery promise on TERM.
"""
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import select
import socket
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from udp_reply_identity import Lab, Proxy, tagged

VIP = ('10.59.0.40', 27201)
STATS = 28727
N = 40


def require(ok, reason):
    if not ok:
        raise AssertionError(reason)


def ledger(text):
    items = re.findall(r'^(?:\[info \] )?zl4_(\S+) (-?\d+)$', text, re.M)
    values = {k: int(v) for k, v in items}
    require(len(values) == len(items), 'duplicate counters')
    return dict(held=values['bufs_held'], active=values['udp_sessions_active'],
                queued=values['udp_packets_down'],
                failed=sum(v for k, v in values.items() if k.startswith('udp_failed{direction="down"')),
                **{k: values['udp_' + k + '{direction="down"}'] for k in
                   ('pending', 'local_completed', 'cancelled', 'receive_cancelled')})


def scrape():
    c = http.client.HTTPConnection('127.0.0.1', STATS, timeout=1)
    try:
        c.request('GET', '/metrics')
        r = c.getresponse()
        require(r.status == 200, 'metrics unavailable')
        return ledger(r.read().decode())
    finally:
        c.close()


def modes(pid):
    # Read the actual file flags, not the socket type requested in source.
    by_inode = {}
    for fd in Path(f'/proc/{pid}/fd').iterdir():
        target = os.readlink(fd)
        if target.startswith('socket:['):
            info = (fd.parent.parent / 'fdinfo' / fd.name).read_text()
            flags = int(re.search(r'^flags:\s+(\d+)', info, re.M)[1], 8)
            by_inode[target[8:-1]] = bool(flags & os.O_NONBLOCK)
    result = {}
    for table in ('udp', 'udp6', 'tcp'):
        for line in Path('/proc/net/' + table).read_text().splitlines()[1:]:
            fields = line.split()
            if fields[9] in by_inode:
                port = int(fields[1].split(':')[1], 16)
                if port == 27204:
                    # Distinguish the IPv4-only mapped wildcard from ::1.
                    addr = fields[1].split(':')[0]
                    key = 'mapped' if addr == '0000000000000000FFFF000000000000' else 'loopback6'
                else:
                    key = f'{table}:{port}'
                result[key] = by_inode[fields[9]]
    return result


def exercise(case, lab, row, binary, uid, gid, scratch):
    lab.add('H')
    lab.add('C')
    lab.veth('H', 'out', 'C', 'in0')
    lab.addr('H', 'out', '10.59.0.1/24', VIP[0] + '/32')
    lab.addr('C', 'in0', '10.59.0.2/24')
    with lab.udp('C', socket.AF_INET, ('10.59.0.2', 31001)) as client, \
         lab.udp('H', socket.AF_INET, ('127.0.0.1', 31002)) as backend:
        config = f'''workers 1
affinity off
stats 127.0.0.1:{STATS}
buffers 128
buffer_size 4096
max_conns 16
tick 20ms
drain_timeout 200ms
listen udp 0.0.0.0:{VIP[1]} {{
 idle_timeout {'400ms' if case == 'expire' else '0'}
 sndbuf 1
 server 127.0.0.1:31002
}}
listen udp 127.0.0.1:27202 {{ server 127.0.0.1:31002 }}
listen udp [::]:27203 {{ server 127.0.0.1:31002 }}
listen udp [::ffff:0.0.0.0]:27204 {{ server 127.0.0.1:31002 }}
listen udp [::1]:27204 {{ server 127.0.0.1:31002 }}
listen tcp 0.0.0.0:27205 {{ server 127.0.0.1:31002 }}
'''
        proxy = Proxy(lab, 'H', binary, scratch, config, uid, gid, STATS, 1)
        row['dir'] = str(proxy.dir)
        try:
            require(proxy.wait_ready(), proxy.log())
            backend.settimeout(2)
            client.sendto(b'open', VIP)
            data, upstream = backend.recvfrom(65536)
            require(data == b'open', 'upstream request')
            flags = row['nonblocking'] = modes(proxy.p.pid)
            for key, want in [('mapped', False), ('loopback6', True),
                              ('udp:27201', False), ('udp:27202', True), ('udp6:27203', False),
                              ('tcp:27205', True), ('udp:' + str(upstream[1]), True)]:
                require(flags.get(key) is want, (key, flags))
            lab.sh('H', 'tc qdisc add dev out root tbf rate 32kbit burst 1540 limit 1048576')
            expected = {tagged(i, 1200, b'stall'): i for i in range(N)}
            for payload in expected:
                backend.sendto(payload, upstream)
            deadline = time.monotonic() + 1
            while True:
                sample = row['blocked'] = scrape()
                if sample['queued'] == N and sample['held'] == sample['pending'] >= 24:
                    break
                require(time.monotonic() < deadline, sample)
                time.sleep(.01)
            if case == 'expire':
                deadline = time.monotonic() + 2
                while True:
                    sample = row['expired'] = scrape()
                    if sample['active'] == 0 and sample['receive_cancelled'] == 1:
                        break
                    require(time.monotonic() < deadline, sample)
                    time.sleep(.02)
                require(sample['pending'] >= 24, 'retirement did not overlap sends')
            if case != 'stop':
                lab.sh('H', 'tc qdisc change dev out root tbf rate 10mbit burst 16000 limit 1048576')
                deadline = time.monotonic() + 3
                while scrape()['pending']:
                    require(time.monotonic() < deadline, 'sends stuck after relief')
                    time.sleep(.01)
            started = time.monotonic()
            row['exit'] = proxy.stop(timeout=5)
            row['stop_ms'] = round((time.monotonic() - started) * 1000, 2)
            log = proxy.log()
            row['unsettled'] = 'retaining worker memory and failing the stop' in log
            seen = row['exact_ids'] = []
            while select.select([client], [], [], .4 if case != 'stop' else .1)[0]:
                payload, src = client.recvfrom(65536)
                require(src == VIP and payload in expected, (src, len(payload)))
                seen.append(expected.pop(payload))
            row['qdisc'] = json.loads(lab.sh('H', 'tc -s -j qdisc show dev out'))
            require(row['qdisc'][0]['drops'] == 0, 'qdisc drops')
            if row['unsettled']:
                require(case == 'stop' and row['exit'] == 1 and row['stop_ms'] < 5000, row)
            else:
                require(row['exit'] == 0, row)
                final = row['final'] = ledger(log)
                require(final['active'] == final['held'] == final['pending'] == 0, final)
                require(final['receive_cancelled'] == 1, final)
                require(final['queued'] == N == final['local_completed'] + final['cancelled'] + final['failed'], final)
                if case != 'stop':
                    require(not expected and final['local_completed'] == N, row)
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as successor:
                    successor.bind(('0.0.0.0', VIP[1]))
        finally:
            if proxy.p.poll() is None:
                proxy.stop()


def main():
    uid, gid = int(os.environ['SUDO_UID']), int(os.environ['SUDO_GID'])
    require(uid and os.readlink('/proc/self/ns/net') != os.readlink('/proc/1/ns/net'), 'isolation')
    require(Path('/sys/module/sch_tbf').exists(), 'sch_tbf must be preloaded')
    binary, scratch = map(Path, sys.argv[1:])
    for case in ('release', 'expire', 'stop'):
        row = dict(case=case, kernel=os.uname().release, uid=uid,
                   sha256=hashlib.sha256(binary.read_bytes()).hexdigest(),
                   boot=Path('/proc/sys/kernel/random/boot_id').read_text().strip(), ok=False)
        lab = Lab()
        try:
            exercise(case, lab, row, binary, uid, gid, scratch)
            row['ok'] = True
        finally:
            print(json.dumps(row, sort_keys=True), flush=True)
            lab.close()


if __name__ == '__main__':
    main()
