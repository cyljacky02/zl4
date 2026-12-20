"""Recount the Process / Wire rows in this directory: case x end, per file.

A consistency check of the record, not a rerun: `python3 summarise.py`.
"""
import collections
import json
import sys
from pathlib import Path

here = Path(__file__).parent
for path in sorted(here.glob('*/*.jsonl')):
    if path.name.startswith('final-168'):
        continue  # #168's driver, a different schema
    ident, ends = None, collections.Counter()
    for line in path.read_text().splitlines():
        row = json.loads(line)
        if 'identity' in row:
            ident = row['identity']
        elif 'case' in row:
            end = row.get('end')
            if end is None:  # rows from the first two driver versions
                end = 'precondition' if 'precondition' in row else ('ok' if row.get('ok') else 'violation')
            ends[(row['case'], end, row.get('exit'))] += 1
    print(f"{path.parent.name}/{path.name}: {ident['version'].split(' -D')[0]} sha256 {ident['binary_sha256'][:16]} on {ident['uname'].split()[2]} boot {ident['boot_id'][:8]}")
    for (case, end, status), n in sorted(ends.items(), key=str):
        print(f"    {case:9} {end:12} exit={status!s:4} x{n}")
sys.exit(0)
