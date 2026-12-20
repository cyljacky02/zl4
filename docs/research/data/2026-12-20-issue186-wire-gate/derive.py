#!/usr/bin/env python3
"""Recount the archived #186 gate runs and check every figure the README quotes.

    python3 -B derive.py          # in this directory; exit 0 when every figure matches

A consistency check of the archive against itself, not a product test: a
successful recount passes nothing. The product test is a fresh gate run.
"""
import gzip
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
EXE = {  # executable SHA-256 per kernel, built in the guest (build-*.log), as the gate saw them
    '6.12.115': {'6b446b5': '1c9ffb475dd15633bd675f7c528a9bcb873b66cdc861eea0c327b8838295a48b',
                 'dfde24a': '31762bea4a9283f933ad345646d40077316baa38ddede6a1d16a48b47283573c',
                 'dba2290': 'ef22ea5cf05a296c17ad6fbfb55e5ee7fa15fd60f8e153e053874bc6969c1902',
                 '293dd2f': 'ef03c1124cb6d090d3d732b1473b15657657417d2db05218384cd253ec77b0ac',
                 'trial': 'f56d086fc8567a268fcb4a2ff8a0f7b8204efb9f708669e02d8af280b50d6942'},
    '6.18.68': {'6b446b5': 'c62ace620215f18c60ffdcf94c1b292436de3d79fb9af4dcc91fd3fc37c28e91',
                'dfde24a': 'b05eb0a19da39c4a4d2475cae03fca96d4b846c2f79c2f911ec0b5612586c814',
                'dba2290': 'a3c79362d3301ff5dacb1636c0e7929b835e7bcf361cba1a27c363b07b62a2be',
                '293dd2f': '2d917ad74f03e9e65b7abaa19df2e11213e4e476f6f4b5ac971e5569905e61f2',
                'trial': 'c68e9304dc3a1d0f42fabe9710a20e5ebe631f491ab8ea640168a25b1243ec71'},
}
KERNEL = {'6.12.115': ('6.12.115+deb13.1-cloud-arm64', '7d8c4f7b-e26b-4c53-a16b-7c985cfe129b'),
          '6.18.68': ('6.18.68-061868-generic', 'ee87f85e-cbb3-4693-b763-9cfcd5366afc')}
GATE = {'run1': '0d5daaa92f2ffd3f0c29ea5fdb9d6421b80cc28dacc935333378078975ea0ab1',   # f06888a
        'run2': 'e4e02435c40fb2c86ca0e3f8d406e0e8ac4b82ca4ca0a8a39b58f8c5ac052fa9',   # 638383d
        'run3': 'f2bd5077d6a615371e90ff9bd5bd47ae4d3877c66a6b1f27a3c75cc6466ee9a6',   # 258c0ed
        'run4': 'f2bd5077d6a615371e90ff9bd5bd47ae4d3877c66a6b1f27a3c75cc6466ee9a6'}   # same gate, integration tip 6b446b5
WIRE = {'6b446b5': ('fail', 148, 0), 'dfde24a': ('fail', 148, 0), 'dba2290': ('fail', 148, 0), '293dd2f': ('pass', 0, 0), 'trial': ('pass', 0, 0)}
PRESSURE = {'6b446b5': ('fail', 3, 0), 'dfde24a': ('fail', 3, 0), 'dba2290': ('fail', 3, 0), 'trial': ('pass', 0, 0)}
# (run, kernel, build, phase) -> (status, failed, invalid)
EXPECT = {}
for k in ('6.12.115', '6.18.68'):
    for b in ('dba2290', '293dd2f', 'trial'):
        EXPECT[('run1', k, b, 'wire')] = WIRE[b]
        EXPECT[('run1', k, b, 'pressure')] = PRESSURE.get(b, ('fail', 6, 0) if k == '6.12.115' else ('pass', 0, 0))
for r in ('run2', 'run3'):
    for b in ('dfde24a', 'dba2290', '293dd2f', 'trial'):
        EXPECT[(r, '6.12.115', b, 'wire')] = WIRE[b]
        EXPECT[(r, '6.12.115', b, 'pressure')] = PRESSURE.get(b, ('fail', 6, 0))
for b in ('dfde24a', 'dba2290', '293dd2f', 'trial'):
    EXPECT[('run2', '6.18.68', b, 'wire')] = WIRE[b]
    EXPECT[('run2', '6.18.68', b, 'pressure')] = PRESSURE.get(b, ('pass', 0, 0))
for k in ('6.12.115', '6.18.68'):
    EXPECT[('run4', k, '6b446b5', 'wire')] = WIRE['6b446b5']
    EXPECT[('run4', k, '6b446b5', 'pressure')] = PRESSURE['6b446b5']
# run2: one early bufs_held sample (142, 247) fell below the threshold: kept as invalid attempts.
EXPECT[('run2', '6.12.115', 'dba2290', 'pressure')] = ('invalid', 3, 1)
EXPECT[('run2', '6.12.115', 'dfde24a', 'pressure')] = ('invalid', 4, 1)
# #164 head on the exact 6.12.115 boot: shaped rows (exact, offered, io_errors).
RED_115 = {
    'run1': {'small.pressure': (257, 324, 67), 'vip.pressure': (257, 324, 67), 'bound.pressure': (324, 324, 0),
             'defaults.pressure': (6394, 7680, 1286)},
    'run2': {'small.pressure': (257, 324, 67), 'vip.pressure': (257, 324, 67), 'bound.pressure': (324, 324, 0),
             'defaults.pressure': (6361, 7680, 1319)},
    'run3': {'small.pressure': (257, 324, 67), 'vip.pressure': (257, 324, 67), 'bound.pressure': (324, 324, 0),
             'defaults.pressure': (6240, 7680, 1440)},
}
BASELINES = ('dba2290', 'dfde24a', '6b446b5')
WIRE_FAIL_GROUPS = {'W4', 'W6', 'WM', 'W4@vip', 'W6@mapped-vip', 'W6@link-local', 'WM@vip', 'persistent'}
SELFTEST = {'clean': 'pass', 'truncate': 'fail', 'wrong-source': 'fail', 'wrong-recipient': 'fail',
            'duplicate': 'fail', 'foreign': 'fail', 'drop-counted': 'fail', 'prefix-request': 'fail'}


def rows(path):
    with gzip.open(path, 'rt') as f:
        return [json.loads(l) for l in f]


def main():
    problems = []

    def need(cond, what):
        if not cond:
            problems.append(what)

    seen = set()
    for run in sorted(GATE):
        for kdir in sorted(d for d in (HERE / run).iterdir() if d.is_dir()):
            k = kdir.name
            for path in sorted((kdir / 'out').glob('*.jsonl.gz')):
                rs = rows(path)
                ident, summary = rs[0], rs[-1]
                b = ident['label']
                phase = 'pressure' if ident['phases'] == ['pressure'] else 'wire'
                key = (run, k, b, phase)
                name = '%s/%s/%s' % (run, k, path.name)
                need(key not in seen, '%s: duplicate run' % name)
                seen.add(key)
                need(ident['sha256'] == EXE[k][b], '%s: binary digest' % name)
                need((ident['kernel'], ident['boot_id']) == KERNEL[k], '%s: kernel or boot' % name)
                need(ident['gate_sha256'] == GATE[run], '%s: gate digest' % name)
                need('(%s)' % b in ident['version'], '%s: version string' % name)
                need(ident['uid'] != 0, '%s: proxy uid' % name)
                need((summary['status'], summary['failed'], summary['invalid']) == EXPECT.get(key),
                     '%s: summary %s' % (name, summary))
                if phase == 'wire':
                    if b in BASELINES:
                        groups = {r['case'].split('.')[0] for r in rs if r['kind'] == 'check' and not r['ok']}
                        need(groups == WIRE_FAIL_GROUPS, '%s: failing groups %s' % (name, sorted(groups)))
                        need(all(r['ok'] for r in rs if r['kind'] == 'check' and r['case'].split('.')[0]
                                 in ('B4', 'B6', 'BM', 'BS', 'SIB')), '%s: a bound listener failed' % name)
                        bad = [r for r in rs if r['kind'] == 'check' and not r['ok'] and r['check'] == 'reply.exact']
                        need(len(bad) == 118 and all(r['src'] != r['want_src'] and r['at'] == r['want_at'] for r in bad),
                             '%s: wrong-source failures' % name)
                    refusals = [r for r in rs if r['kind'] == 'check' and r['check'] == 'refused-exit-2']
                    need(len(refusals) == 2 and all(r['ok'] for r in refusals), '%s: UDP PROXY refusal' % name)
                    groups = [r for r in rs if r['kind'] == 'observation' and r['check'] == 'group-traffic-observed']
                    need(len(groups) == 4 and all(g['upstream_copies'] == 2 for g in groups),
                         '%s: group fan-out with 2 workers' % name)
                    retained = [r for r in rs if r.get('check') == 'control-port-free-after-exit']
                    # #142: the listener's port is still bound right after a clean exit,
                    # except on the integration tips (dfde24a, 6b446b5), where it is free.
                    need(len(retained) == 1 and (retained[0]['port_free'] is True) == (b in ('dfde24a', '6b446b5')),
                         '%s: #142 observation %s' % (name, retained and retained[0]['port_free']))
                else:
                    out = {r['case']: r for r in rs if r['kind'] == 'observation' and r['check'] == 'outcome'}
                    need(len(out) == 8, '%s: %d pressure rows' % (name, len(out)))
                    red = RED_115.get(run, {}) if (k, b) == ('6.12.115', '293dd2f') else {}
                    for case, r in out.items():
                        known_red = (b in BASELINES and case.startswith('vip.')) or case in red
                        if not known_red:
                            need(r['exact'] == r['expected'], '%s %s: %s/%s' % (name, case, r['exact'], r['expected']))
                        if case.endswith('.pressure'):
                            need(r['qdisc_drops'] == 0, '%s %s: qdisc drops' % (name, case))
                    for case, (exact, expected, errors) in red.items():
                        r = out[case]
                        need((r['exact'], r['expected'], r['delta']['io_errors']) == (exact, expected, errors),
                             '%s %s: %s' % (name, case, (r['exact'], r['expected'], r['delta']['io_errors'])))
                        # The counters reconcile with what is missing, and the gate fails it anyway.
                        need(expected - exact == errors, '%s %s: counters do not reconcile' % (name, case))
                    if b in BASELINES:
                        need(out['vip.no-pressure-control']['exact'] == 0, '%s: baseline vip control' % name)
            # run4 reused run3's gate and skipped its self-test (SELFTEST=0); every other run has one.
            need((kdir / 'selftest').is_dir() == (run != 'run4'), '%s/%s: self-test presence' % (run, k))
            for plant, status in SELFTEST.items() if (kdir / 'selftest').is_dir() else ():
                rs = rows(kdir / 'selftest' / ('selftest-%s.jsonl.gz' % plant))
                need(rs[-1]['status'] == status and rs[-1]['invalid'] == 0, '%s/%s selftest %s' % (run, k, plant))
    need(seen == set(EXPECT), 'missing or extra runs: %s' % sorted(set(EXPECT) ^ seen))
    for p in problems:
        print('MISMATCH', p)
    print('%d gate runs, %d mismatches' % (len(seen), len(problems)))
    return 1 if problems else 0


if __name__ == '__main__':
    sys.exit(main())
