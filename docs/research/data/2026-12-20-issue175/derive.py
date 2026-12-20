"""Recount the #175 receipts from the raw rows; `--check` fails on any drift.

    python3 -B derive.py [--check]

Reads every <guest>/<phase>/claim/rows.jsonl. For each row it recomputes the
headline numbers from the observations (not from `verdict`), checks that each
row names the binary its run's identity.txt hashed and the boot recorded
there, and that the outcome is the expected one: on the baseline every
refusal case and the three ownership controls fail and the disjoint controls
pass; on the candidate every case passes.
"""
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REFUSALS = {'alias_mapped', 'alias_scoped6', 'alias_specific_over_wild', 'alias_wild4', 'alias_wild6',
            'conservative_other_addr', 'same_port_udp', 'same_port_tcp', 'stats_port', 'final_claim_fails',
            'simultaneous', 'withdrawal', 'residual_socket'}
CONTROLS = {'other_port', 'cross_proto', 'limit_after_start'}


def identity(run):
    lines = (run / 'claim' / 'identity.txt').read_text().splitlines()
    sha = next(line.split()[0] for line in lines if line.endswith('/out/bin/zl4'))
    return lines[1].strip(), sha


def headline(r):
    c = r['case']
    if c == 'simultaneous':
        return 'winners ' + ''.join(w or '-' for w in r.get('winners', []))
    if c == 'limit_after_start':
        return f"answered_by {r.get('answered_by')}"
    if c == 'residual_socket':
        return f"backend {r.get('backend')}"
    b = r.get('backend', {})
    extra = f" changed_tuples {len(r['changed_tuples'])}" if 'changed_tuples' in r else ''
    if 'diverted' in r:
        extra += f" diverted {r['diverted']}"
    return f"rc {r.get('contender_rc', r.get('early_rc'))} backend {b}{extra}"


def main():
    check = sys.argv[1:] == ['--check']
    bad = []
    for run in sorted(HERE.glob('*/*/claim')):
        run = run.parent
        boot, sha = identity(run)
        rows = [json.loads(line) for line in (run / 'claim' / 'rows.jsonl').read_text().splitlines()]
        baseline = run.name.startswith('red')
        print(f'== {run.parent.name}/{run.name}  binary {sha[:12]}  boot {boot[:8]}  {len(rows)} rows')
        seen = set()
        for r in rows:
            seen.add(r['case'])
            if r.get('sha') != sha or r.get('boot_id') != boot:
                bad.append(f'{run}: {r["case"]} names another binary or boot')
            want = 'pass' if not baseline or r['case'] in CONTROLS else 'fail'
            if r['verdict'] != want:
                bad.append(f'{run}: {r["case"]} is {r["verdict"]}, expected {want}')
            # Recount the verdict from the checks themselves.
            if r['verdict'] in ('pass', 'fail') and (r['verdict'] == 'pass') != all(r['checks'].values()):
                bad.append(f'{run}: {r["case"]} verdict disagrees with its checks')
            print(f"  {r['case']:26} {r['verdict']:5} {headline(r)}")
        if seen != REFUSALS | CONTROLS:
            bad.append(f'{run}: cases {sorted((REFUSALS | CONTROLS) ^ seen)} missing or extra')
    for line in bad:
        print('DRIFT', line)
    return 1 if check and bad else 0


if __name__ == '__main__':
    sys.exit(main())
