"""Recount the #190 record from its rows: python3 -B summarise.py [--check].

A consistency check of this directory, not a rerun. For every
`*/*/w190/rows.jsonl` it prints each case's verdict and failed checks, checks
that every row names the binary and boot recorded in that run's
`identity.txt`, and, with --check, that each run's outcome is the expected
one below. Exit status 1 on any mismatch.
"""
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
CASES = ['inherit_control', 'own_stray', 'own_withdraw', 'borrow_idle', 'borrow_active', 'borrow_refused',
         'borrow_fatal', 'borrow_claimed', 'borrow_late_failure', 'borrow_mismatch', 'borrow_udp']
RED = {
    'inherit_control': ('pass', []),
    'own_stray': ('pass', []),
    'own_withdraw': ('fail', ['withdrawal_receipt']),
    'borrow_idle': ('fail', ['old_adopts_and_serves']),
    'borrow_active': ('fail', ['old_adopts_and_serves']),
    'borrow_refused': ('fail', ['old_adopts_and_serves']),
    'borrow_fatal': ('fail', ['old_adopts_and_serves']),
    # The baseline cannot start the incumbent or the failing candidate as a
    # borrower: the precondition of the case itself fails.
    'borrow_claimed': ('error', None),
    'borrow_late_failure': ('error', None),
    'borrow_mismatch': ('fail', ['refused_explicitly', 'bound_nothing_else', 'successor_serves_queued']),
    'borrow_udp': ('fail', ['refused_explicitly']),
}
GREEN = {c: ('pass', []) for c in CASES}
EXPECT = {
    'red-254decb': RED,
    'red-ec2db20': RED,
    'red2-ec2db20': RED,
    'final-3a25e3a': GREEN,
    'green-ae1214b': GREEN,
    'merged-090ffac': GREEN,
    'mut-relay': {'borrow_refused': ('fail', ['queued_all_served']), 'borrow_active': ('pass', [])},
    'mut-shutdown': {c: ('fail', ['holder_still_listening', 'queued_all_served', 'successor_serves', 'holder_listening_at_end'])
                     for c in ('borrow_idle', 'borrow_active')},
    'mut-norelease': {'borrow_active': ('fail', ['released_before_exit']), 'borrow_idle': ('pass', [])},
}


def identity(path):
    lines = path.read_text().splitlines()
    return dict(boot_id=lines[1].strip(), binary_sha256=lines[3].split()[0])


def main():
    check = '--check' in sys.argv
    bad = 0
    for rows_path in sorted(HERE.glob('*/*/w190/rows.jsonl')):
        run = rows_path.parent.parent
        name = f'{run.parent.name}/{run.name}'
        ident = identity(rows_path.parent / 'identity.txt')
        rows = [json.loads(line) for line in rows_path.read_text().splitlines() if line.strip()]
        print(f'== {name}  kernel {rows[0]["identity"]["kernel"]}  boot {ident["boot_id"][:8]}  binary {ident["binary_sha256"][:8]}')
        want = EXPECT.get(run.name)
        seen = set()
        for r in rows:
            failed = sorted(k for k, v in r.get('checks', {}).items() if v is not True)
            pre = sorted(k for k, v in r.get('preconditions', {}).items() if v is not True)
            same = (r['identity']['binary_sha256'] == ident['binary_sha256'] and r['identity']['boot_id'] == ident['boot_id'])
            note = '' if same else '  IDENTITY MISMATCH'
            print(f'  {r["case"]:20} {r["verdict"]:5} {" ".join(failed)}{"  precondition: " + ",".join(pre) if pre else ""}{note}')
            bad += not same
            seen.add(r['case'])
            if check and want is not None and r['case'] in want:
                verdict, fails = want[r['case']]
                if r['verdict'] != verdict or (fails is not None and failed != sorted(fails)):
                    print(f'    expected {verdict} {fails}')
                    bad += 1
        if check and want is not None and not set(want) <= seen:
            print(f'    missing cases: {sorted(set(want) - seen)}')
            bad += 1
    print('mismatches:', bad)
    return 1 if bad else 0


if __name__ == '__main__':
    sys.exit(main())
