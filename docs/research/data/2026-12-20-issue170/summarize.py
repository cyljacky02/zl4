"""Recount every archived #170 row: `python3 -B summarize.py [--failed]`.

Prints one line per row JSON (guest, run directory, row, PASS/FAIL/UNREADABLE)
and, with --failed, the failed checks. Exit 1 if a row the README calls
GREEN is not a pass or a row it calls RED is a pass.
"""
import json
from pathlib import Path
import sys

HERE = Path(__file__).parent
# Run directories whose every row must pass (GREEN) or must fail (RED).
GREEN = ['z156-floor/170-merged-93e633b-1797772203-321820/out-turns',
         'z156-floor/170-merged-93e633b-1797772203-321820/out-evidence',
         'z149-next/170-merged-93e633b-1797772203-173017/out-turns',
         'z149-next/170-merged-93e633b-1797772203-173017/out-evidence',
         'z156-floor/170-final-393dc21-1797771704-320435/out-turns',
         'z149-next/170-final-393dc21-1797771704-171591/out-turns',
         'z156-floor/170-green2-1797771204-320132/out-turns']
RED = ['z156-floor/170-merged-93e633b-1797772203-321820/out-red-turns',
       'z149-next/170-merged-93e633b-1797772203-173017/out-red-turns',
       'z156-floor/170-final-393dc21-1797771704-320435/out-red-turns',
       'z149-next/170-final-393dc21-1797771704-171591/out-red-turns',
       'z156-floor/170-base-dba2290-1797772453-323205/out-evidence-newdriver']


def rows():
    for f in sorted(HERE.glob('*/*/*/*.json')) + sorted(HERE.glob('*/*/*.json')):
        try:
            d = json.loads(f.read_text())
        except (ValueError, OSError):
            yield f, None
            continue
        yield f, d


def main():
    show = '--failed' in sys.argv
    status = {}
    for f, d in rows():
        rel = f.relative_to(HERE)
        state = 'UNREADABLE' if d is None else ('PASS' if d['ok'] else 'FAIL')
        status[rel] = state
        print(f'{state:10} {rel}')
        if show and d and not d['ok']:
            for c in d['checks']:
                if not c['ok']:
                    print(f'             - {c["check"]}: {str(c["detail"])[:160]}')
    bad = []
    for group, want in ((GREEN, 'PASS'), (RED, 'FAIL')):
        for prefix in group:
            got = {k: v for k, v in status.items() if str(k).startswith(prefix + '/')}
            if not got:
                bad.append(f'{prefix}: no rows')
            bad += [f'{k}: {v}, expected {want}' for k, v in got.items() if v != want]
    print('\n'.join(bad) if bad else 'check: every GREEN row passes and every RED row fails')
    sys.exit(1 if bad else 0)


main()
