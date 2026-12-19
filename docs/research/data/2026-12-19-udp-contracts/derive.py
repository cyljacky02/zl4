"""Check the archived observations, not a new proxy build. Standard library only."""
from ast import literal_eval
from collections import Counter
import json
from pathlib import Path
import re

root = Path(__file__).resolve().parent
if not __debug__:
    raise SystemExit('enable assertions')


def lines(name):
    return (root / 'logs' / name).read_text().splitlines()


tickets = [r.split('\t') for r in (root / 'tracker.tsv').read_text().splitlines()]
assert [int(r[0]) for r in tickets] == list(range(1, 167))
print('tracker', sorted(Counter((r[1], r[2]) for r in tickets).items()))
floor_builds = {}
for lane in ('floor', 'next'):
    binaries = {r.split()[1].split('/zig-out/')[0]: r.split()[0] for r in lines('binaries-' + lane + '.txt')[1:]}
    assert len(binaries) == 8
    if lane == 'floor':
        floor_builds = binaries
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
    assert row['sha256'] == floor_builds[{'floor-head': '293dd2f', 'floor-trial': 'trial'}[row['binary']]]
print('same binaries on next: four exact receipts')
print('dose (sent, missing):', [(s.split()[1], s.split()[5]) for s in lines('dose-floor.log') if s.startswith('expected ')])
assert sum('Permission denied' in s for s in lines('reader-eacces.log')) == 4
assert lines('joint-build.log')[-1] == 'All 38 tests passed.'
verdicts = [int(row[-1]) for row in lines('reader.log') if row.startswith('row=')]
assert verdicts == [0, 1, 0, 0, 0] * 2
print('reader: OK, unknown, unknown with fault, FAIL, LEAK (main then PR):', verdicts)
