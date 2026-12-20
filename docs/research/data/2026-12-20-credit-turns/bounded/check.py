"""Reconcile the #183 rerun with m4's workloads and the recorded release builds."""
from hashlib import sha256
import json
from pathlib import Path

if not __debug__:
    raise SystemExit('requires assertions')

here = Path(__file__).resolve().parent
fields = 'scenario geometry count free tick paced burst first waiters stream rate batch window_s'.split()


def read(path):
    return [json.loads(line) for line in path.read_text().splitlines()]


def workload(row):
    return tuple(row[k] for k in fields)


m4 = read(here.parent / 'matrix-m4.jsonl')
m5 = read(here / 'matrix-m5.jsonl')
bulk = read(here / 'bulk.jsonl')
merged = read(here / 'rows-672fc02.jsonl')
assert len(m4) == len(m5) == 88 and len(bulk) == 2 and len(merged) == 46
assert len(set(map(workload, m4))) == 22
assert list(map(workload, m4)) == list(map(workload, m5))
assert list(map(workload, merged)) == list(map(workload, m4[::2] + bulk))
assert [r['geometry'] for r in bulk] == ['small', 'default']
assert all(r['scenario'] == 'zero' and r['waiters'] == 40 for r in bulk)

for rev, rows in [('13c692a', [r for i, r in enumerate(m5) if i % 4 in (1, 2)]),
                  ('d658727', [r for i, r in enumerate(m5) if i % 4 in (0, 3)] + bulk),
                  ('672fc02', merged)]:
    build = (here / f'{rev}-release.log').read_text().splitlines()
    digest, version = build[-3].split()[0], build[-1]
    assert f'({rev})' in version
    for r in rows:
        assert 'invalid' not in r and r['exit'] == 0
        assert r['kernel'] == '6.12.115+deb13.1-cloud-arm64'
        assert r['boot_id'] == '7d8c4f7b-e26b-4c53-a16b-7c985cfe129b'
        assert r['driver_sha256'] == sha256((here.parents[4] / 'bench/wire/credit.py').read_bytes()).hexdigest()
        assert r['version'] == version and r['sha256'] == digest
        assert r['before_held'] == r['after_held'] == r['count'] - r['free']
        assert r['aggregate_before_relief'] == sum(r['before_relief'].values())
        assert all(not drops for n, (_, drops) in r['backlog'].items() if n != 'long')
        if rev != '13c692a':
            assert not r['violations'] and r['after_relief'] == r['offered']
            assert all(not drops for _, drops in r['backlog'].values())
            if r['free']:
                assert r['control']
                assert all(r['before_relief'][n] == c for n, c in r['offered'].items() if n != 'long')
            else:
                assert not r['aggregate_before_relief'] and not r['delta']['sqes']
                assert r['delta']['loop_iterations'] <= 40
        if r['waiters'] == 40:
            assert len(r['recovery_ms']) == 40 and r['delta']['buf_exhausted'] >= 41
            assert all(0 <= t <= 1000 for t in r['recovery_ms'].values())
            print(rev, r['geometry'], '40 receipts, last ms', max(r['recovery_ms'].values()))
    print(rev, 'passed', sum(not r['violations'] for r in rows), 'of', len(rows),
          'aggregate before relief', sum(r['aggregate_before_relief'] for r in rows),
          'max quiet age with credit (ms)', max(t for r in rows if r['free']
                                                  for n, t in r['oldest_age_ms_by_listener'].items() if n != 'long'))
