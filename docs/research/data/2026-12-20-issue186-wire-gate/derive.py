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
EXE = {  # executable SHA-256 per kernel, as built in the guest (build-*.log) and as the gate saw them
    '6.12.115': dict(dba2290='ef22ea5cf05a296c17ad6fbfb55e5ee7fa15fd60f8e153e053874bc6969c1902',
                     **{'293dd2f': 'ef03c1124cb6d090d3d732b1473b15657657417d2db05218384cd253ec77b0ac'},
                     trial='f56d086fc8567a268fcb4a2ff8a0f7b8204efb9f708669e02d8af280b50d6942'),
    '6.18.68': dict(dba2290='a3c79362d3301ff5dacb1636c0e7929b835e7bcf361cba1a27c363b07b62a2be',
                    **{'293dd2f': '2d917ad74f03e9e65b7abaa19df2e11213e4e476f6f4b5ac971e5569905e61f2'},
                    trial='c68e9304dc3a1d0f42fabe9710a20e5ebe631f491ab8ea640168a25b1243ec71'),
}
KERNEL = {'6.12.115': ('6.12.115+deb13.1-cloud-arm64', '7d8c4f7b-e26b-4c53-a16b-7c985cfe129b'),
          '6.18.68': ('6.18.68-061868-generic', 'ee87f85e-cbb3-4693-b763-9cfcd5366afc')}
GATE_SHA = '0d5daaa92f2ffd3f0c29ea5fdb9d6421b80cc28dacc935333378078975ea0ab1'
# (kernel, build, phase) -> status, failed, and for pressure the exact/expected per case
EXPECT = {
    ('6.12.115', 'dba2290', 'wire'): ('fail', 148),
    ('6.12.115', '293dd2f', 'wire'): ('pass', 0),
    ('6.12.115', 'trial', 'wire'): ('pass', 0),
    ('6.18.68', 'dba2290', 'wire'): ('fail', 148),
    ('6.18.68', '293dd2f', 'wire'): ('pass', 0),
    ('6.18.68', 'trial', 'wire'): ('pass', 0),
    ('6.12.115', 'dba2290', 'pressure'): ('fail', 3),
    ('6.12.115', '293dd2f', 'pressure'): ('fail', 6),
    ('6.12.115', 'trial', 'pressure'): ('pass', 0),
    ('6.18.68', 'dba2290', 'pressure'): ('fail', 3),
    ('6.18.68', '293dd2f', 'pressure'): ('pass', 0),
    ('6.18.68', 'trial', 'pressure'): ('pass', 0),
}
PRESSURE_293_115 = {'small.pressure': (257, 324, 67), 'vip.pressure': (257, 324, 67),
                    'bound.pressure': (324, 324, 0), 'defaults.pressure': (6394, 7680, 1286)}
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
    for k in EXE:
        for path in sorted((HERE / k / 'out').glob('*.jsonl.gz')):
            rs = rows(path)
            ident, summary = rs[0], rs[-1]
            b = ident['label']
            phase = 'pressure' if ident['phases'] == ['pressure'] else 'wire'
            key = (k, b, phase)
            seen.add(key)
            need(ident['sha256'] == EXE[k][b], '%s: binary digest' % path.name)
            need((ident['kernel'], ident['boot_id']) == KERNEL[k], '%s: kernel or boot' % path.name)
            need(ident['gate_sha256'] == GATE_SHA, '%s: gate digest' % path.name)
            need('(%s)' % b in ident['version'], '%s: version string' % path.name)
            need(ident['uid'] != 0, '%s: proxy uid' % path.name)
            want_status, want_failed = EXPECT[key]
            need((summary['status'], summary['failed'], summary['invalid']) == (want_status, want_failed, 0),
                 '%s: summary %s' % (path.name, summary))
            if phase == 'wire' and b == 'dba2290':
                groups = {r['case'].split('.')[0] for r in rs if r['kind'] == 'check' and not r['ok']}
                need(groups == WIRE_FAIL_GROUPS, '%s: failing groups %s' % (path.name, sorted(groups)))
                need(all(r['ok'] for r in rs if r['kind'] == 'check' and r['case'].split('.')[0]
                         in ('B4', 'B6', 'BM', 'BS', 'SIB')), '%s: a bound listener failed' % path.name)
            if phase == 'wire':
                refusals = [r for r in rs if r['kind'] == 'check' and r['check'] == 'refused-exit-2']
                need(len(refusals) == 2 and all(r['ok'] for r in refusals), '%s: UDP PROXY refusal' % path.name)
                groups = [r for r in rs if r['kind'] == 'observation' and r['check'] == 'group-traffic-observed']
                need(len(groups) == 4 and all(g['upstream_copies'] == 2 for g in groups),
                     '%s: group fan-out with 2 workers' % path.name)
            if phase == 'pressure':
                out = {r['case']: r for r in rs if r['kind'] == 'observation' and r['check'] == 'outcome'}
                need(len(out) == 8, '%s: %d pressure rows' % (path.name, len(out)))
                for case, r in out.items():
                    # Every row delivers everything except the baseline's merged-VIP
                    # rows and #164's shaped rows on 6.12.115, checked below.
                    known_red = (b == 'dba2290' and case.startswith('vip.')) or \
                                (k == '6.12.115' and b == '293dd2f' and case in PRESSURE_293_115)
                    if not known_red:
                        need(r['exact'] == r['expected'], '%s %s: %s/%s' % (path.name, case, r['exact'], r['expected']))
                    if case.endswith('.pressure'):
                        need(r['qdisc_drops'] == 0, '%s %s: qdisc drops' % (path.name, case))
                if k == '6.12.115' and b == '293dd2f':
                    for case, (exact, expected, errors) in PRESSURE_293_115.items():
                        r = out[case]
                        need((r['exact'], r['expected'], r['delta']['io_errors']) == (exact, expected, errors),
                             '%s %s: %s' % (path.name, case, (r['exact'], r['expected'], r['delta']['io_errors'])))
                        # The counters reconcile with what is missing, and the gate still fails.
                        need(expected - exact == errors, '%s %s: counters do not reconcile' % (path.name, case))
                if b == 'dba2290':
                    need(out['vip.no-pressure-control']['exact'] == 0, '%s: baseline vip control' % path.name)
        for plant, status in SELFTEST.items():
            rs = rows(HERE / k / 'selftest' / ('selftest-%s.jsonl.gz' % plant))
            need(rs[-1]['status'] == status and rs[-1]['invalid'] == 0, '%s selftest %s: %s' % (k, plant, rs[-1]))
    need(seen == set(EXPECT), 'missing runs: %s' % sorted(set(EXPECT) - seen))
    for p in problems:
        print('MISMATCH', p)
    print('%d runs, %d mismatches' % (len(seen), len(problems)))
    return 1 if problems else 0


if __name__ == '__main__':
    sys.exit(main())
