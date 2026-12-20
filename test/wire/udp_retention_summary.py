"""Summarise udp_retention.py rows (#184): one line per row, then per arm.

    python3 udp_retention_summary.py rows.jsonl [more.jsonl ...]

Reads only fields the driver wrote. An invalid row counts against its arm.
Per the contract an arm qualifies only when every one of its rows exited
clean AND (rule 8) its median proxy run time per offered busy datagram is
at most 2x the lowest median among per-row-passing arms in each scenario.
`Xm` (label prefix) is the mutant negative control: it must fail integrity.
Exit 0 when the expectations hold: B, T0 and Xm fail; something qualifies."""
import hashlib
import json
from pathlib import Path
import statistics
import sys
from collections import defaultdict

ARMS = ('B', 'T0', 'D', 'Dd', 'T', 'Td', 'X')
SCENARIOS = ('burst', 'stream')
# Only this archived session predates the mutant. Absence of Xm is not evidence of age.
LANE1 = '97773614ddadf38e5a2dc0c0113d8ce31db8ca40f9b19cd001ea8a6d5140da79'


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def load(paths):
    require(paths, 'expected rows.jsonl [more.jsonl ...]')
    sessions = {}
    for path in paths:
        identity = path.with_name('identity.txt').read_bytes()
        key = hashlib.sha256(identity).hexdigest()
        require(key not in sessions, f'{path}: duplicate session')
        arms = ARMS if key == LANE1 else (*ARMS, 'Xm')
        expected = [(f'{a}-{sc}-{t}', 'X' if a == 'Xm' else a, sc)
                    for t in (1, 2) for sc in SCENARIOS
                    for a in (arms if t == 1 else arms[::-1])]
        rows = [json.loads(line) for line in path.read_text().splitlines()]
        require(len(rows) == len(expected), f'{path}: expected {len(expected)} rows, got {len(rows)}')
        for r, want in zip(rows, expected):
            require((r['label'], r['arm'], r['scenario']) == want, f'{path}: expected {want[0]} in rotated order')
        sessions[key] = rows
    return sessions


try:
    sessions = load([Path(arg) for arg in sys.argv[1:]])
except (OSError, ValueError, KeyError, TypeError) as exc:
    print(f'INVALID: {exc}', file=sys.stderr)
    sys.exit(2)
rows = [r for lane in sessions.values() for r in lane]
ok = defaultdict(list)
cost = defaultdict(list)
integrity_failed = defaultdict(list)
print(f'{"label":14} {"verdict":8} {"useful":>6} {"late":>5} {"absent":>6} {"uIPB":>7} {"lastIPB":>7} '
      f'{"pUDPms":>8} {"pTCPms":>7} {"mem":>7} {"run_us":>6} notes')
for r in rows:
    label = r.get('label') or r.get('args', '?')
    arm = label.split('-')[0] if label.startswith('Xm-') else r.get('arm', '?')
    if 'invalid' in r:
        print(f'{label:14} INVALID  {r["invalid"]}')
        ok[arm].append(False)
        continue
    inv, bad = r.get('invalid_reasons', []), r.get('violations', [])
    verdict = 'INVALID' if inv else ('FAIL' if bad else 'PASS')
    ok[arm].append(verdict == 'PASS')
    integrity_failed[arm].append(any(v.startswith('integrity') for v in bad))
    if 'per_offered_us' in r.get('cpu', {}):
        cost[(arm, r['scenario'])].append(r['cpu']['per_offered_us'])
    b = r.get('busy', {})
    last = r.get('busy_last_second', {}).get('useful_ip_bytes', '')
    pu, pt = r.get('protected', {}).get('udp', {}), r.get('protected', {}).get('tcp', {})
    print(f'{label:14} {verdict:8} {b.get("useful", ""):>6} {b.get("late", ""):>5} {b.get("absent", ""):>6} '
          f'{b.get("useful_ip_bytes", ""):>7} {last:>7} {pu.get("max_ms") or "-":>8} {pt.get("max_ms") or "-":>7} '
          f'{r.get("memory", {}).get("total", ""):>7} {r.get("cpu", {}).get("per_offered_us", ""):>6} '
          f'{"; ".join(inv + bad)[:200]}'.rstrip())
print()
rowpass = {a for a, v in ok.items() if v and all(v) and a != 'Xm'}
medians = {k: statistics.median(v) for k, v in cost.items()}
over = set()
for sc in ('burst', 'stream'):
    floor = min((medians[(a, sc)] for a in rowpass if (a, sc) in medians), default=None)
    for a in rowpass:
        if floor and (a, sc) in medians and medians[(a, sc)] > 2 * floor:
            over.add(a)
    print(f'{sc}: median run us/offered ' + ', '.join(f'{a}={medians[(a, sc)]}' for a in ok if (a, sc) in medians)
          + (f'; lowest passing {floor}' if floor else ''))
qualified = rowpass - over
for a, v in ok.items():
    if a == 'Xm':
        caught = v and all(integrity_failed[a])
        print(f'arm Xm (mutant): {sum(integrity_failed[a])}/{len(v)} rows failed integrity -> {"caught" if caught else "NOT CAUGHT"}')
        continue
    why = 'qualifies' if a in qualified else ('cost above 2x' if a in over else 'does not qualify')
    print(f'arm {a}: {sum(v)}/{len(v)} rows pass -> {why}')
expect = (not ({'B', 'T0'} & qualified)) and bool(qualified) and \
    ('Xm' not in ok or (ok['Xm'] and all(integrity_failed['Xm'])))
print('expectations (B, T0 and Xm fail; some arm qualifies):', 'held' if expect else 'VIOLATED')
sys.exit(0 if expect else 1)
