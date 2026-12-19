"""Consistency checks for these historical runs, NOT a green product test."""
from collections import Counter
import json
from pathlib import Path

if not __debug__:
    raise SystemExit('enable assertions')
root = Path(__file__).resolve().parent
kernel, zig, *lines = (root/'builds.log').read_text().splitlines()
assert kernel == '6.18.68-061868-generic' and zig == '0.17.0'
stock = ['77d1c36', '293dd2f', '91636a3']
for f in ('diagnostic', 'activation'):
    lines.append((root/(f+'.log')).read_text().splitlines()[0])
sha = {line.split()[1].split('/')[0]: line.split()[0] for line in lines}
assert set(sha) == set(stock + ['reserve-one', 'activation']) and len(set(sha.values())) == 5
sha['plain'] = None


def rows(name):
    data = [json.loads(line) for line in (root/(name+'.jsonl')).read_text().splitlines()]
    for r in data:
        assert r['kernel'] == kernel
        if 'build' in r:
            assert r['sha'] == sha[r['build']]
    return data


owners = rows('owners')
for b, n in zip(['plain'] + stock, (67, 63, 63, 70)):
    cases = [r for r in owners if r['build'] == b]
    assert [r['case'] for r in cases] == ['different-port', 'join'] + ([] if b == 'plain' else ['duplicate'])
    for r, total in zip(cases, (0, n)):
        assert r['original_binding_after'] == r['clients'] == 128
        assert len(set(r['changed'])) == len(r['changed']) == total
        assert set(r['changed']) <= set(range(128))
        assert r['dual'] == (None if b == 'plain' else r['changed'])
    if b != 'plain':
        a = cases[2]['routed']
        assert min(a['0'], a['1']) > 0 and a['0']+a['1'] == 128
    print(b, 'changed at join', n, 'duplicate routes', cases[-1].get('routed'))
assert len(owners) == 11

rejections = rows('rejection') + rows('activation')
assert Counter(r['build'] for r in rejections) == {b: 7 for b in stock + ['activation']}
for b in stock + ['activation']:
    cases = [r for r in rejections if r['build'] == b]
    assert Counter(r['case'] for r in cases) == {'syntax': 2, 'late': 4, 'valid': 1}
    for r in cases:
        assert (r['parse'], r['exit'], r['workers_logged']) == {
            'syntax': (2, 2, False), 'late': (0, 1, True), 'valid': (0, 0, True)}[r['case']]
        assert 0 <= r['backend_received'] <= r['sent']
        assert bool(r['backend_received']) == (r['case'] == 'valid' or (r['case'] == 'late' and b != 'activation'))
late = [r['backend_received'] for r in rejections if r['case'] == 'late' and r['build'] in stock]
assert (len(late), sum(late), min(late), max(late)) == (12,195,12,21)
print('rejected launches with backend effects: stock 12/12, staged 0/4')

for name, kinds in [('incumbent', ['activation', '77d1c36']), ('lease', ['--lease','--placebo'])]:
    data = rows(name)
    assert len(data) == 16
    for kind in kinds:
        subset = [r for r in data if (r['variant'] == [kind] if name == 'lease' else r['candidate_sha'] == sha[kind])]
        assert Counter(r['same'] for r in subset) == {True:4, False:4}
        for r in subset:
            assert r['base_sha'] == sha['77d1c36']
            assert r['candidate_sha'] == sha['activation' if kind == 'activation' else '77d1c36']
            if name == 'lease':
                assert r['rc'] == (3 if r['same'] and kind == '--lease' else 1)
            assert r['sent'] == r['incumbent'] + r['candidate'] + len(r['missing'])
            assert len(set(r['missing'])) == len(r['missing']) and set(r['missing']) <= set(range(r['sent']))
            if not r['same'] or kind == '--lease':
                assert r['sent'] == r['incumbent'] > 0
        totals = [sum(r[k] for r in subset if r['same']) for k in ('sent','incumbent','candidate')]
        assert totals == {'activation':[537,492,0], '77d1c36':[527,476,41], '--lease':[568,568,0], '--placebo':[498,472,22]}[kind]
        print(kind, 'same port: sent, incumbent, candidate, missing', *totals, totals[0]-sum(totals[1:]))

for name, modes in [('mixed', ['shared','spare','split','expiry','wide']), ('defaults', ['default','default-spare']), ('matched', ['shared','expiry','wide'])]:
    data = rows(name)
    builds = stock if name != 'matched' else ['77d1c36','reserve-one','reserve-one','77d1c36']
    assert Counter((r['case'],r['build']) for r in data) == Counter((c,b) for c in modes for b in builds)
    for r in data:
        mode = r['case']
        cap = 8192 if name == 'defaults' else (128 if mode == 'wide' else 64)
        shed = int(r['build'] == 'reserve-one')
        spare = int(mode.endswith('spare')) + shed
        assert r['before']['udp_sessions_active'] == (144 if name == 'defaults' else 4)
        assert r['sent'] == cap + (94 if name == 'defaults' else 3) - int(mode.endswith('spare'))
        for key in ('before','expired','before_relief'):
            s = r[key]
            assert s['bufs_held'] == cap-spare
            assert s['udp_packets_down'] + s['udp_dropped'] == r['sent']+1 and s['udp_dropped'] == shed
            assert s['sq_full'] == s['cq_overflow'] == s['io_errors'] == 0
        assert r['expired']['udp_sessions_active'] == r['before_relief']['udp_sessions_active'] == 0
        assert r['tcp_active']['conns_active'] == 1
        assert r['before_relief']['loop_iterations'] > r['expired']['loop_iterations']
        expected = 'on-time' if spare or mode == 'split' else ('closed-no-byte' if mode == 'expiry' else 'after-relief')
        assert r['tcp'] == expected
    print(name, Counter((r['build'], r['tcp']) for r in data))
