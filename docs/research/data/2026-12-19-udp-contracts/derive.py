"""Check the archived observations, not a new proxy build. Standard library only."""
from ast import literal_eval
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import statistics

root = Path(__file__).resolve().parent
if not __debug__:
    raise SystemExit('enable assertions')


def lines(name):
    return (root / 'logs' / name).read_text().splitlines()


tickets = [r.split('\t') for r in (root / 'tracker.tsv').read_text().splitlines()]
assert [int(r[0]) for r in tickets] == list(range(1, 167))
print('tracker', sorted(Counter((r[1], r[2]) for r in tickets).items()))
builds = {}
for lane in ('floor', 'next'):
    binaries = {r.split()[1].split('/zig-out/')[0]: r.split()[0] for r in lines('binaries-' + lane + '.txt')[1:]}
    assert len(binaries) == 8
    builds[lane] = binaries
    ops = lines(lane + '-uring.log')
    assert len(ops) == 5
    for line in ops[1:]:
        ok, again, other, got = map(int, re.search(r'CQE_ok=(\d+) EAGAIN=(\d+) other=(\d+) verified (\d+) rc 0$', line).groups())
        assert not other and ok + again == 324 and got == ok
        print(lane, line)
    gate = lines('gate-' + lane + '.log')
    rows = [json.loads(r) for r in gate if r.startswith('{')]
    exits = {(case, build): int(rc) for case, build, rc in
             re.findall(r'^(\w+) (\w+) rc=(\d+)$', '\n'.join(gate), re.M)}
    expected = {(mode, build) for mode in ('small', 'defaults', 'vip')
                for build in ('77d1c36', '293dd2f', 'trial') if (mode, build) != ('vip', '77d1c36')}
    assert set(exits) == expected and len(rows) == len(expected)
    print(lane, 'case build exact/expected errors exit')
    for row in rows:
        key = row['case'], row['binary']
        expected.remove(key)
        assert binaries[key[1]] == row['sha256']
        big = row['case'] == 'defaults'
        n = row['expected']
        assert n == (7680 if big else 324) and row['sampled_held'] >= (4096 if big else 256)
        d = row['delta']
        assert d['udp_packets_down'] == n and d['io_errors'] == n - row['exact']
        assert not row['drops'] and all(v == 0 for k, v in d.items() if k not in ('udp_packets_down', 'io_errors'))
        assert exits[key] == int(row['exact'] != n)
        print(' ', *key, f"{row['exact']}/{n}", d['io_errors'], exits[key])

    events = lines('new-handoff-' + lane + '.log')
    moves = []
    for event in events:
        if ' first_delta=' not in event:
            continue
        prefix, raw = event.split(' first_delta=')
        delta = literal_eval(raw)
        if 'udp_sessions_moved' not in delta:
            assert 'first=A second=A' in prefix
        else:
            assert delta['udp_sessions_moved'] == delta['udp_sessions_opened'] + delta['conns_rejected']
            assert delta['udp_dropped'] == delta['conns_rejected']
            assert delta['udp_packets_up'] == delta['udp_sessions_opened']
            if prefix.startswith('paired'):
                n = int(re.search(r'B_received=(\d+)/8', prefix)[1])
                assert n == delta['udp_sessions_opened'] and delta['udp_sessions_moved'] == 8
                moves.append(n)
            else:
                assert ('first=none' in prefix) == ('capacity=16 live=16' in prefix)
                assert 'second=B' in prefix
    assert moves == [8, 0, 1, 4, 8] and sum(' first_delta=' in e for e in events) == 15
    print(lane, 'joint spare=8,0,1,4,8; received out of 8:', moves)

    steady = lines('steady-' + lane + '.log')
    counts = Counter()
    for row in steady[::2]:
        m = re.search(r'(batched|live) held (\d+) free (\d+) before_release (\d+) of 12 window_ms (\d+) control ok rx_queue (\d+) rx_drops 0', row)
        mode, held, free, sent, ms, backlog = m.groups()
        assert int(held) + int(free) == 64
        if int(free) < 8:
            assert sent == free and int(backlog) and int(ms) >= 1100
        else:
            assert int(sent) == 12 and not int(backlog)
        counts[mode, int(free), int(sent)] += 1
    assert all(r == 'after_release 12 of 12 rx_queue_and_drops (0, 0)' for r in steady[1::2])
    assert len(steady) == (34 if lane == 'floor' else 18)
    print(lane, '(mode, available, delivered), rows:', sorted(counts.items()))

    geo = lines('geo-' + lane + '.log')
    assert len(geo) == 18 and all(r.startswith('after_release 12 of 12') for r in geo[1::2])
    for row in geo[::2]:
        n = 7 if ' live ' in row and ' progress ' not in row else 12
        assert f'free 7 before_release {n} of 12' in row
    print(lane, 'default live/pace controls verified')
    progress = [r for r in lines('progress-' + lane + '.log') if 'before_release' in r]
    assert len(progress) == 4 and all('before_release 12 of 12' in r and 'rx_queue 0 rx_drops 0' in r for r in progress)
    print(lane, 'single waiter, windows ms', [r.split('window_ms ')[1].split()[0] for r in progress])
    tcp = lines('interop-' + lane + '.log')
    assert sum('PASS exact greeting 23 exact upload 8388681 EOF both ends' in r for r in tcp) == 4
    assert tcp[-1] == 'proxy exit 0 failures 0'
    refusal = lines('refusal-' + lane + '.log')
    assert 'refusals 0' in refusal[1] and refusal[1].endswith('exit 0')
    assert 'refusals 1' in refusal[2] and refusal[2].endswith('exit None')
    assert 'watchdog killed' in refusal[3]
    print(lane, refusal[2])
    for probe in ('barrier', 'restart'):
        results = list(map(json.loads, lines(probe + '-' + lane + '.jsonl')))
        if probe == 'barrier':
            assert len(results) == len(set(r['port'] for r in results)) == 432
            assert all(r['missing'][1] == r['late'] == 0 for r in results)
            for role in ('plain', 'baseline', 'candidate'):
                subset = [r for r in results if r['build'] == role]
                assert len(subset) == (48 if role == 'plain' else 192)
                print(lane, 'plain successor', role, 'missing', sum(r['missing'][0] for r in subset),
                      '/', len(subset) * 12, 'old inode visible', sum(bool(r['pre'][2]) for r in subset))
        else:
            assert len(results) == 96 and all(r['retry_missing'] == 0 for r in results)
            for role in ('baseline', 'candidate'):
                subset = [r for r in results if r['key'].startswith(role)]
                same = [r for r in subset if r['key'].endswith('sameport')]
                assert len(subset) == 48 and len(same) == 24
                assert all(not r['missing'] for r in subset if r not in same)
                print(lane, 'zl4 successor', role, 'same port missing', sum(r['missing'] for r in same),
                      '/', len(same)*12, 'post-wait residue', sum(bool(r['left']) for r in subset), '/', len(subset))
    for name, count in [('check-tcp', 9), ('sweep', 4)]:
        times = [int(r.split('TERM_to_wait_ms ')[1].split()[0]) for r in lines(name + '-' + lane + '.log') if 'TERM_to_wait_ms ' in r]
        assert len(times) == count
        print(lane, name, 'stop ms in log order', times)
cross = [json.loads(r) for r in lines('cross-kernel.log') if r.startswith('{')]
assert len(cross) == 4
for row in cross:
    assert row['exact'] == row['expected'] and row['kernel'].startswith('6.18.68')
    assert row['sha256'] == builds['floor'][{'floor-head': '293dd2f', 'floor-trial': 'trial'}[row['binary']]]
print('same binaries on next: four exact receipts')
print('dose (sent, missing):', [(s.split()[1], s.split()[5]) for s in lines('dose-floor.log') if s.startswith('expected ')])
assert sum('Permission denied' in s for s in lines('reader-eacces.log')) == 4
assert lines('joint-build.log')[-1] == 'All 38 tests passed.'
verdicts = [int(row[-1]) for row in lines('reader.log') if row.startswith('row=')]
assert verdicts == [0, 1, 0, 0, 0] * 2
print('reader: OK, unknown, unknown with fault, FAIL, LEAK (main then PR):', verdicts)

follow = root / 'follow-up'


def follow_lines(name):
    return (follow / name).read_text().splitlines()


follow_src = {}
follow_bins = {}
for lane in ('floor', 'next'):
    bl = follow_lines(f'build-{lane}.log')
    assert len(bl) == 14 and bl[1] == '0.17.0'
    assert bl[0].startswith('6.12.115' if lane == 'floor' else '6.18.68')
    entries = [(bl[i].split()[0], bl[i + 1].split()[0], bl[i + 2].split()[0]) for i in range(2, 14, 3)]
    parsed = dict(zip(('91636a3', '293dd2f', 'lifo', 'fifo'), entries))
    for rev in ('91636a3', '293dd2f'):
        assert parsed[rev][0] == builds[lane][rev]
    follow_bins[lane] = {k: v[0] for k, v in parsed.items()}
    srcs = {k: v[1:] for k, v in parsed.items()}
    assert srcs['91636a3'][1] == srcs['293dd2f'][1] == srcs['lifo'][1]
    assert srcs['lifo'][0] == srcs['fifo'][0] != srcs['293dd2f'][0]
    assert srcs['fifo'][1] != srcs['lifo'][1]
    follow_src[lane] = srcs
assert follow_src['floor'] == follow_src['next']

sec_full_miss = sec_spare_miss = 0
for lane in ('floor', 'next'):
    rows = list(map(json.loads, follow_lines(f'second-{lane}.log')))
    assert len(rows) == 8
    seen = [(r['live'], r['spare'], r['silent']) for r in rows]
    assert seen == [(l, sp, s) for l, sp in ((16, 1), (16, 0), (128, 0), (128, 1)) for s in (0, 1)]
    for r in rows:
        assert r['kernel'].startswith('6.12.115' if lane == 'floor' else '6.18.68')
        d = r['delta']
        assert d['udp_sessions_moved'] == 1 and r['retry'] == 1 - r['silent']
        assert all(d[k] == 0 for k in ('sq_full', 'cq_overflow', 'io_errors', 'udp_refused'))
        if r['spare'] == 0:
            assert r['first'] is None and d['udp_dropped'] == d['conns_rejected'] == 1
            assert d['udp_sessions_opened'] == d['udp_packets_up'] == 0 and d['udp_sessions_active'] == -1
            sec_full_miss += 1
        else:
            assert r['first'] == r['retry'] and d['udp_dropped'] == d['conns_rejected'] == 0
            assert d['udp_sessions_opened'] == d['udp_packets_up'] == 1 and d['udp_sessions_active'] == 0
            sec_spare_miss += int(r['first'] is None)
assert (sec_full_miss, sec_spare_miss) == (8, 0)
print(f'follow-up second: full-pool first misses {sec_full_miss}/8, one-spare misses {sec_spare_miss}/8')

spares = []
loc_full_miss = loc_nonfull_ok = 0
for prefix in ('local', 'reverse'):
    for lane in ('floor', 'next'):
        rows = list(map(json.loads, follow_lines(f'{prefix}-{lane}.log')))
        assert len(rows) == 6
        for r in rows:
            assert r['kernel'].startswith('6.12.115' if lane == 'floor' else '6.18.68')
            assert r['process'] == 32 and max(r['local']) == 16 and min(r['local']) < 16
            assert r['global_spare'] == 32 - sum(r['local']) and 1 <= r['global_spare'] <= 11
            spares.append(r['global_spare'])
            full = r['local'].index(16)
            expected_order = [full, 1 - full] if prefix == 'reverse' else [1 - full, full]
            assert [x['worker'] for x in r['results']] == expected_order
            for x in r['results']:
                d = x['delta']
                assert x['retry'] == 1 and d['udp_sessions_moved'] == 1
                assert all(d[k] == 0 for k in ('sq_full', 'cq_overflow', 'io_errors', 'udp_refused'))
                if x['worker'] == full:
                    assert x['first'] is None and d['udp_dropped'] == d['conns_rejected'] == 1
                    assert d['udp_sessions_opened'] == d['udp_packets_up'] == 0 and d['udp_sessions_active'] == -1
                    loc_full_miss += 1
                else:
                    assert x['first'] == 1 and d['udp_dropped'] == d['conns_rejected'] == 0
                    assert d['udp_sessions_opened'] == d['udp_packets_up'] == 1 and d['udp_sessions_active'] == 0
                    loc_nonfull_ok += 1
assert (loc_full_miss, loc_nonfull_ok, len(spares)) == (24, 24, 24)
print(f'follow-up local: full-worker misses {loc_full_miss}/24, nonfull ok {loc_nonfull_ok}/24, '
      f'global_spare {min(spares)}-{max(spares)} (median {statistics.median(spares):g})')

for lane in ('floor', 'next'):
    rows = list(map(json.loads, follow_lines(f'overlap-{lane}.log')))
    assert len(rows) == 4
    assert {(r['addr'], r['binary'], r['mode']) for r in rows} == {
        ('bound', '91636a3', 'stay'), ('bound', '91636a3', 'move'),
        ('wild', 'joint', 'stay'), ('wild', 'joint', 'move'),
    }
    for r in rows:
        assert r['kernel'].startswith('6.12.115' if lane == 'floor' else '6.18.68')
        assert r['sha'] == (follow_bins[lane]['91636a3'] if r['binary'] == '91636a3' else builds[lane]['joint'])
        order = r['receipt_order']
        assert len(order) == len({tuple(p) for p in order}) == r['final']['udp_packets_down']
        assert all(g in (0, 1) and 0 <= i < 48 for g, i in order)
        # Tags identify batches. Only a move changes the session between them.
        assert Counter(g for g, _ in order) == {0: 48, 1: 48 if r['mode'] == 'move' else 26}
        first_new = next(idx for idx, (g, _) in enumerate(order) if g == 1)
        old_after = sum(g == 0 for g, _ in order[first_new + 1:])
        assert old_after == r['old_after_first_new'] == 39
        batch = [i for g, i in order if g == 0]
        inversions = sum(x > y for i, x in enumerate(batch) for y in batch[i+1:])
        assert inversions == (854 if r['mode'] == 'stay' else 907)
        assert r['before_held'] >= 30 and r['prior_received'] == 8
        assert r['sample']['udp_sessions_active'] == r['final']['udp_sessions_active'] == 1
        for key in ('udp_sessions_opened', 'udp_sessions_moved', 'udp_packets_down', 'udp_dropped'):
            assert r['sample'][key] == r['final'][key]
        assert r['sample']['udp_packets_up'] == r['final']['udp_packets_up'] == 2
        assert r['final']['bufs_held'] == 0
        assert all(r['final'][k] == 0 for k in ('io_errors', 'sq_full', 'cq_overflow', 'udp_refused', 'buf_exhausted'))
        if r['mode'] == 'stay':
            assert r['sample']['bufs_held'] == 64 and r['final']['udp_dropped'] == 22
            assert r['final']['udp_packets_down'] == 74 and r['final']['udp_sessions_moved'] == 0
            assert r['final']['udp_sessions_opened'] == 1
        else:
            assert r['sample']['bufs_held'] == 86 and r['final']['udp_dropped'] == 0
            assert r['final']['udp_packets_down'] == 96 and r['final']['udp_sessions_moved'] == 1
            assert r['final']['udp_sessions_opened'] == 2
print('follow-up overlap: stay 64 held / 22 shed, move 86 held / 0 shed; '
      '39 first-batch replies after second batch began arriving in BOTH modes (both kernels, bound+wild)')

fair_done = Counter()
fair_seen = Counter()
for lane in ('floor', 'next'):
    fl = follow_lines(f'fair-{lane}.log')
    assert len(fl) == 20 and all(r == 'recovered 6 150' for r in fl[1::2])
    counts = Counter()
    for row in fl[::2]:
        m = re.search(
            r'^(\S+) (\w+) first (short|long) short (\d+) long (\d+) at_ms (\d+) '
            r'short_complete_ms (None|[0-9.]+) queues\(bytes,drops\) \[\((\d+), 0\), \((\d+), 0\)\] '
            r'held 61 control ok delta (.+)$',
            row,
        )
        assert m, row
        kern, build, order, short_n, long_n, at_ms, done_ms, q_short, q_long, raw_d = m.groups()
        assert kern.startswith('6.12.115' if lane == 'floor' else '6.18.68')
        short_n, long_n, q_short, q_long = int(short_n), int(long_n), int(q_short), int(q_long)
        delta = literal_eval(raw_d)
        assert delta['bufs_held'] == 0 and delta['udp_packets_up'] == short_n + long_n + 1
        assert all(delta[k] == 0 for k in ('udp_dropped', 'io_errors', 'cq_overflow', 'sq_full'))
        assert int(at_ms) >= 560
        complete = done_ms != 'None'
        assert complete == (short_n == 6 and q_short == 0)
        if build == '293dd2f':
            assert not complete and short_n == 3 and long_n == 3 and q_short > 0 and q_long > 0
        elif build == 'lifo' and order == 'short':
            assert not complete and short_n == 3 and long_n == 18 and q_short > 0 and q_long > 0
        else:
            assert complete and short_n == 6 and long_n >= 12 and q_short == 0 and q_long > 0
        if order == 'short' and build in ('lifo', 'fifo'):
            assert short_n + long_n == (21 if build == 'lifo' else 18)
        counts[build, order] += 1
        fair_seen[build, order] += 1
        fair_done[build, order] += int(complete)
    assert counts == {('293dd2f', 'short'): 1, ('293dd2f', 'long'): 1,
                      ('lifo', 'short'): 2, ('lifo', 'long'): 2,
                      ('fifo', 'short'): 2, ('fifo', 'long'): 2}
assert fair_done[('293dd2f', 'short')] == fair_done[('293dd2f', 'long')] == 0
assert fair_done[('lifo', 'short')] == 0 and fair_done[('lifo', 'long')] == 4
assert fair_done[('fifo', 'short')] == fair_done[('fifo', 'long')] == 4
print('follow-up fair: completions by (build, first):',
      {k: f'{fair_done[k]}/{fair_seen[k]}' for k in sorted(fair_seen)})

# A later boot of the same VM is not the archived floor kernel.
identity = follow_lines('identity-122.log')
assert identity[:2] == ['6.12.122+deb13-cloud-arm64', '0.17.0']
digests = {path: digest for digest, path in (line.split() for line in identity[2:-1])}
for script in (root/'pressure.py', follow/'repeated.py'):
    assert hashlib.sha256(script.read_bytes()).hexdigest() == digests[script.name]
assert tuple(digests['91636a3/src/'+name+'.zig'] for name in ('worker', 'rearm')) == follow_src['floor']['91636a3']
new_binary = digests['91636a3/zig-out/bin/zl4']
later = follow_lines('crossover-122.log')
assert later[0].split()[0] == new_binary
originals = {'floor-head': '293dd2f', 'floor-trial': 'trial'}
remaining = {(b, c) for b in originals for c in ('small', 'defaults', 'vip')}
for r in map(json.loads, later[1:]):
    b, c = r['binary'], r['case']
    remaining.remove((b, c))
    assert r['kernel'] == identity[0] and r['arch'] == 'aarch64'
    assert r['sha256'] == builds['floor'][originals[b]] == digests[b+'/zig-out/bin/zl4']
    assert r['sampled_held'] >= (4096 if c == 'defaults' else 256)
    assert r['exact'] == r['expected'] == r['delta']['udp_packets_down'] == (7680 if c == 'defaults' else 324)
    assert not r['drops'] and not any(v for k, v in r['delta'].items() if k != 'udp_packets_down')
assert not remaining
print('6.12.122: both original .115 executables passed all three pressure cases')

retirement = list(map(json.loads, follow_lines('retirement-122.jsonl')))
profiles = Counter((r['variant'], r['spare'], r['rate']) for r in retirement)
assert profiles == {('standard', 1, 0): 2, ('standard', 1, 256): 2, ('standard', 2, 256): 2,
                    ('standard', 3, 256): 1, ('fresh', 1, 256): 2, ('quiet', 1, 256): 2}
slot_checks = 0
for r in retirement:
    assert r['kernel'] == identity[0] and r['arch'] == 'aarch64' and r['sha256'] == new_binary
    variant, spare, rate = r['variant'], r['spare'], r['rate']
    missed = bool(rate and spare < 3)
    turns = spare + 1 if missed else 3
    tags = [f'move:{i}' for i in range(1, turns+1)]
    if missed:
        tags.append('early_retry')
        if variant != 'quiet':
            tags.append('drained_retry')
    assert [e['tag'] for e in r['events']] == tags
    drops = 0
    for i, e in enumerate(r['events'], 1):
        move = i <= turns
        reject = missed and (i == turns or (e['tag'] == 'early_retry' and variant != 'quiet'))
        drops += reject
        assert e['client'] == (15 if not move and variant == 'fresh' else 0)
        assert e['active'] == (15 if move else 14) and e['target'] == min(i, turns) % 2
        assert e['peer'] == (None if reject else e['target'])
        # Conditional source model, not a trace. Only the moving key sends replies.
        # Each nonempty batch has 48 frames. If fewer than 48 buffers have
        # returned in total, every such generation still has a pending reply.
        batches = 1 if variant == 'quiet' else min(i, turns)
        if e['held']:
            assert 0 <= 48 * batches - e['held'] < 48
        retired = (min(i, turns) - int(move)) if e['held'] else 0
        if variant == 'quiet' and not move:
            retired -= 1  # Assume the reply-free second binding retired by retry.
        used = 14 + retired + int(move)  # This dispatch still owns the current slot.
        assert (used < 15 + spare) == (e['peer'] is not None)
        slot_checks += 1
        assert (e['held'] > 0) == bool(rate and e['tag'] != 'drained_retry')
        if variant == 'quiet' and not move:
            assert e['held'] == 21
        if spare == 3 and i == 3:
            assert e['held'] == 115
        d = e['delta']
        assert d['udp_sessions_moved'] == int(move) and d['udp_sessions_active'] == int(not reject)-int(move)
        assert d['udp_packets_up'] == d['udp_sessions_opened'] == int(not reject)
        assert d['conns_rejected'] == d['udp_dropped'] == int(reject)
    f = r['final']
    assert f['udp_sessions_active'] == 15 and f['bufs_held'] == 0
    assert f['udp_packets_up'] == f['udp_sessions_opened'] == 15 + len(tags) - drops
    assert f['udp_packets_down'] == 48 * (turns - int(variant == 'quiet'))
    assert f['udp_sessions_moved'] == turns and f['conns_rejected'] == f['udp_dropped'] == drops
    assert not any(f[k] for k in ('sq_full', 'cq_overflow', 'udp_refused', 'buf_exhausted', 'io_errors'))
assert slot_checks == 41
print('Slot model conditional on held buffers: 41/41 archived events consistent')
print('6.12.122: 11 repeated-move rows; early misses 4/4 same key, 2/2 fresh; '
      'quiet second binding 2/2 early successes with 21 held')
