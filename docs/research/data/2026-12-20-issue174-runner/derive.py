"""Recount every figure in README.md from the rows. `python3 -B derive.py --check`
exits 0 only if each recount equals the figure the README states."""
import collections
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
OLD = 'b6169ea4'  # plan_wire.py at ec2db20 (the runner before this change)
NEW = {'63356b4e', 'a59c7c22'}  # this change: first candidate, committed tip
BOOT = {'z156-floor': '7d8c4f7b-e26b-4c53-a16b-7c985cfe129b', 'z149-next': 'ee87f85e-cbb3-4693-b763-9cfcd5366afc'}
KERNEL = {'z156-floor': '6.12.115+deb13.1-cloud-arm64', 'z149-next': '6.18.68-061868-generic'}
ZL4 = {'z156-floor': 'b6d5f569', 'z149-next': '09aebca3'}


def rows(path):
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def recount():
    out = {}
    for g in BOOT:
        for r in rows(HERE / g / 'check' / 'rows.jsonl'):
            assert r['boot_id'] == BOOT[g] and r['kernel'] == KERNEL[g] and r['sha'].startswith(ZL4[g]), r['label']
            if r['verdict'] == 'error':  # the first smoke driver (shared backend bug), kept
                out.setdefault((g, 'error rows'), 0)
                out[(g, 'error rows')] += 1
                continue
            who = 'old' if r['runner_sha'].startswith(OLD) else 'new' if r['runner_sha'][:8] in NEW else '?'
            pinned = 'cpu3' if r['cpu'] == 3 else 'any'
            key = (g, who, r['case'], pinned)
            n, wrong, not0, harmed, left = out.get(key, (0, 0, 0, 0, 0))
            for x in r['rounds']:
                n += 1
                left += bool(x['leftovers']) or bool(x['port_held_after'])
                if r['case'] == 'orphan':
                    continue
                bad = x['picked'] != x['owners'][0]
                wrong += bad
                not0 += x['rc'] != 0
                harmed += len(x['decoys_harmed'])
                if bad:  # every wrong pick is strace's first child and a false SIGKILL
                    assert x['picked'] == x['strace'] + 1 and x['rc'] == ['killed', -9] and x['stop_s'] >= 8, x
                else:
                    assert x['rc'] == 0, x
            out[key] = (n, wrong, not0, harmed, left)
        for kind in ('plan', 'claim'):
            for d in sorted((HERE / g).glob(f'{kind}-*')):
                if not d.is_dir():
                    continue
                rs = rows(d / 'rows.jsonl')
                ident = (d / 'identity.txt').read_text()
                assert BOOT[g] in ident and KERNEL[g] in ident and ZL4[g] in ident, d
                v = collections.Counter(r['verdict'] for r in rs)
                fails = sorted((r['case'], tuple(r.get('failed') or [])) for r in rs if r['verdict'] != 'pass')
                runner = [r['runner'] for r in rs if 'runner' in r]
                problems = sum(x['unidentified_at_stop'] + x['unstopped'] + len(x['leftovers']) for x in runner)
                out[(g, d.name)] = (v['pass'], len(rs), fails, len(runner), problems)
        for who in ('old', 'new'):  # plan_wire.sh disjoint_tcp repeated, pinned to CPU 3
            rs = [r for d in sorted((HERE / g).glob(f'rep-{who}-*')) if d.is_dir() for r in rows(d / 'rows.jsonl')]
            if rs:
                out[(g, f'rep-{who}-cpu3 disjoint_tcp')] = (sum(r['verdict'] == 'pass' for r in rs), len(rs))
    return out


EXPECTED = {
    # (guest, runner, case, pinning): (rounds, wrong picks, not status 0, decoys harmed, rounds leaving anything)
    ('z156-floor', 'old', 'pick', 'any'): (80, 0, 0, 0, 0),
    ('z156-floor', 'old', 'pick', 'cpu3'): (40, 26, 26, 0, 0),
    ('z156-floor', 'old', 'reuse', 'cpu3'): (22, 4, 4, 4, 0),
    ('z156-floor', 'old', 'orphan', 'any'): (5, 0, 0, 0, 0),
    ('z156-floor', 'new', 'pick', 'any'): (83, 0, 0, 0, 0),
    ('z156-floor', 'new', 'pick', 'cpu3'): (40, 0, 0, 0, 0),
    ('z156-floor', 'new', 'reuse', 'cpu3'): (22, 0, 0, 0, 0),
    ('z156-floor', 'new', 'orphan', 'any'): (5, 0, 0, 0, 0),
    ('z156-floor', 'error rows'): 3,
    ('z149-next', 'old', 'pick', 'any'): (80, 1, 1, 0, 0),
    ('z149-next', 'old', 'pick', 'cpu3'): (20, 1, 1, 0, 0),
    ('z149-next', 'old', 'reuse', 'any'): (40, 0, 0, 0, 0),
    ('z149-next', 'old', 'orphan', 'any'): (5, 0, 0, 0, 0),
    ('z149-next', 'new', 'pick', 'any'): (80, 0, 0, 0, 0),
    ('z149-next', 'new', 'pick', 'cpu3'): (20, 0, 0, 0, 0),
    ('z149-next', 'new', 'reuse', 'any'): (40, 0, 0, 0, 0),
    ('z149-next', 'new', 'orphan', 'any'): (5, 0, 0, 0, 0),
    # (guest, run dir): (pass, rows, failures, rows with a runner audit, audit problems)
    ('z156-floor', 'plan-new-all'): (28, 28, [], 28, 0),
    ('z156-floor', 'plan-final-new-all'): (28, 28, [], 28, 0),
    ('z156-floor', 'claim-new-all'): (16, 16, [], 16, 0),
    ('z156-floor', 'claim-final-new-all'): (16, 16, [], 16, 0),
    ('z156-floor', 'plan-old-cpu3'): (6, 7, [('steer_ok', ('check_ok', 'became_ready', 'all_answered', 'backend_receipts', 'clean_exit'))], 0, 0),
    ('z156-floor', 'plan-new-cpu3'): (6, 7, [('steer_ok', ('check_ok', 'became_ready', 'all_answered', 'backend_receipts', 'clean_exit'))], 7, 0),
    ('z156-floor', 'plan-final-old-cpu3'): (6, 6, [], 0, 0),
    ('z156-floor', 'plan-final-new-cpu3'): (6, 6, [], 6, 0),
    ('z156-floor', 'claim-old-cpu3'): (2, 4, [('limit_after_start', ('clean_exit',)), ('withdrawal', ('early_names_owner', 'incumbent_clean_exit'))], 0, 0),
    ('z156-floor', 'claim-new-cpu3'): (4, 4, [], 4, 0),
    ('z156-floor', 'claim-final-old-cpu3'): (3, 4, [('limit_after_start', ('clean_exit',))], 0, 0),
    ('z156-floor', 'claim-final-new-cpu3'): (4, 4, [], 4, 0),
    ('z156-floor', 'rep-old-cpu3 disjoint_tcp'): (10, 10),
    ('z156-floor', 'rep-new-cpu3 disjoint_tcp'): (10, 10),
    ('z149-next', 'plan-new-all'): (28, 28, [], 28, 0),
    ('z149-next', 'plan-final-new-all'): (28, 28, [], 28, 0),
    ('z149-next', 'plan-old-all'): (28, 28, [], 0, 0),
    ('z149-next', 'claim-new-all'): (16, 16, [], 16, 0),
    ('z149-next', 'claim-final-new-all'): (16, 16, [], 16, 0),
    ('z149-next', 'claim-old-all'): (15, 16, [('other_port', ('contender_clean_exit',))], 0, 0),
}


def main():
    got = recount()
    bad = 0
    for k in sorted(set(got) | set(EXPECTED), key=str):
        ok = got.get(k) == EXPECTED.get(k)
        bad += not ok
        if not ok or '--check' not in sys.argv:
            print('ok  ' if ok else 'DIFF', k, got.get(k), '' if ok else f'expected {EXPECTED.get(k)}')
    if '--check' in sys.argv:
        print(f'{len(EXPECTED)} figures, {bad} differ')
    return 1 if bad else 0


if __name__ == '__main__':
    sys.exit(main())
