#!/usr/bin/env python3
"""Recount every #172 Process / Wire row kept under runs/ and the unit logs
under unit/. Prints one line per row; --check compares with summary.txt.

  python3 summarize.py [--check]
"""
import json
import re
import sys
from pathlib import Path

here = Path(__file__).resolve().parent


def rows():
    out = []
    for run in sorted((here / 'runs').iterdir()):
        for line in (run / 'out.jsonl').read_text().splitlines():
            r = json.loads(line)
            ident = r.get('identity', {})
            cats = {k: len(v) for k, v in sorted(r.get('errors_by_category', {}).items())}
            if not cats and r.get('errors'):  # rows from the pre-category driver
                for e in r['errors']:
                    k = e[1:e.index(']')] if e.startswith('[') else 'uncategorised'
                    cats[k] = cats.get(k, 0) + 1
            out.append(' '.join([
                f'{run.name:28}', f'{r["order"]:13}', f'status={r["status"]}',
                f'exit={r.get("exit")}', f'zl4={ident.get("zl4_sha256", "?")[:12]}',
                f'driver={ident.get("driver_sha256", "?")[:12]}',
                f'boot={ident.get("boot_id", "?")[:8]}',
                f'occ={r.get("occupancy")}', f'errors={json.dumps(cats, sort_keys=True)}',
                f'absent={len(r.get("absent", []))}',
                f'precondition={r.get("precondition", "")!r}' if r.get('precondition') else '',
            ]).rstrip())
    for u in sorted((here / 'unit').iterdir()):
        log = next(u.glob('*.log')).read_text()
        summary = re.findall(r'^Build Summary: (.*)$', log, re.M)
        failed = sorted(set(re.findall(r"^error: '(.+)' failed:$", log, re.M)))
        out.append(f'{u.name:28} unit {summary[-1] if summary else "no summary"} '
                   f'failed_tests={len(failed)} {json.dumps(failed)}')
    return out


if __name__ == '__main__':
    text = '\n'.join(rows()) + '\n'
    if '--check' in sys.argv:
        ok = text == (here / 'summary.txt').read_text()
        print('summary.txt matches' if ok else 'summary.txt differs')
        sys.exit(0 if ok else 1)
    sys.stdout.write(text)
