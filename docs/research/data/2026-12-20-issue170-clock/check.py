"""Recounts every #170 clock row from its JSON and checks the record's claims.

    python3 -B check.py

Exit 0 only if every expectation below holds: each row's ok flag, and for the
clock rows the failing checks that make a RED row red.
"""
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent / 'z156-floor'
BOOT = '7d8c4f7b-e26b-4c53-a16b-7c985cfe129b'
SHA = {
    'base': '6444f30bb146985a774be62a521684b0fbc805d8a296cb7c5c3b14e4610ad071',   # 1107549
    'naive': '0e6d2275cd68303e2749853327248c78de58e329de710b3e23d82a8146d189a0',  # 35d3efd (product 128a86d)
    'cand1': 'a297a48766cf603b2f3b8c58e0f7069e1e87594ecf6b642f217c1d9f66b4d200',  # 1e67ab1
    'cand': 'bde4d31d9138a7d73fabbd54e5936d502dca20aad676b4733027cfaadb82c6f0',   # 0d1b726
}
CLOCK = ('late', 'cutoff', 'paused')
# Which checks fail, per binary, on the clock rows (None: the row passes).
RED = {
    'base': {'late': {'late handshake cannot pass', 'fresh handshake alone restores health'},
             'cutoff': {'stop abandons pending check without a DOWN'},
             'paused': {'its age runs from the handshake, not from the late look (+-60 ms)'}},
    'naive': {'late': None, 'cutoff': None,
              'paused': {'a timely handshake seen late is a pass, not a fail',
                         'its age runs from the handshake, not from the late look (+-60 ms)'}},
}
problems, counts = [], {}


def row(path):
    r = json.loads(path.read_text())
    if r.get('boot_id', BOOT) != BOOT:
        problems.append(f'{path}: boot {r.get("boot_id")}')
    return r


def expect(path, who, scenario, r):
    counts.setdefault((who, scenario, r['ok']), 0)
    counts[(who, scenario, r['ok'])] += 1
    if r.get('sha256') and who in SHA and r['sha256'] != SHA[who]:
        problems.append(f'{path}: sha {r["sha256"][:12]} is not {who}')
    want = RED.get(who, {}).get(scenario) if scenario in CLOCK else None
    if want is None:
        if not r['ok']:
            problems.append(f'{path}: expected PASS, failed {r["failed"]}')
    elif r['ok'] or set(r['failed']) != want:
        problems.append(f'{path}: expected exactly {sorted(want)} to fail, got {r["failed"]}')


def scenario_of(p):
    return p.name.split('-')[0]


# Single-shot runs. The first cutoff row on the 550 ms geometry (green) is a
# PASS on the baseline: the reason the row was changed, kept as found.
for d, who in (('170clock-red-*/out-turns', 'base'), ('170clock-naive-*/out-red-turns', 'base'),
               ('170clock-naive-*/out-turns', 'naive'), ('170clock-green-*/out-turns', 'cand1'),
               ('170clock-green2-*/out-red-turns', 'base'), ('170clock-green2-*/out-turns', 'cand')):
    for p in sorted(HERE.glob(d + '/*.json')):
        r = row(p)
        expect(p, who, scenario_of(p), r)
for p in sorted(HERE.glob('170clock-green-*/out-red-turns/*.json')):
    r = row(p)
    s = scenario_of(p)
    if s == 'cutoff':
        counts.setdefault(('base', 'cutoff-550ms', r['ok']), 0)
        counts[('base', 'cutoff-550ms', r['ok'])] += 1
        continue
    expect(p, 'base', s, r)
for p in sorted(HERE.glob('170clock-reps-*/*-r*/*.json')):
    who = p.parent.name.split('-')[0]
    r = row(p)
    expect(p, who, scenario_of(p), r)
ev = sorted(HERE.glob('170clock-green-*/out-evidence-r*/*.json'))
for p in ev:
    r = row(p)
    counts.setdefault(('cand1', '#169 ' + r['scenario'], r['ok']), 0)
    counts[('cand1', '#169 ' + r['scenario'], r['ok'])] += 1
    if not r['ok']:
        problems.append(f'{p}: #169 row failed {r["failed"]}')
if len(ev) != 8:
    problems.append(f'expected 8 #169 rows, found {len(ev)}')
unit = list(HERE.glob('170clock-green-*/unit-tests.txt'))
if not unit or 'unit exit 0' not in unit[0].read_text():
    problems.append('unit suite did not exit 0')

for k in sorted(counts, key=str):
    print(f'{k[0]:6} {k[1]:14} {"PASS" if k[2] else "FAIL"} x{counts[k]}')
for p in problems:
    print('PROBLEM', p)
sys.exit(1 if problems else 0)
