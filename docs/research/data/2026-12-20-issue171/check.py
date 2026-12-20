"""Recount every #171 row and assert the record's table.

    python3 -B check.py

Exits 0 only if every row the README calls GREEN passed, every RED,
counterexample-on-baseline and mutant row failed or passed exactly as
stated, every row ran on one of the two recorded boots, and the adapter's
late-answer rows show what the README says. Preserved failed attempts are
listed, never counted.
"""
import glob
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
BOOTS = {'z149-next': 'ee87f85e-cbb3-4693-b763-9cfcd5366afc', 'z156-floor': '7d8c4f7b-e26b-4c53-a16b-7c985cfe129b'}
problems = []


def rows(pattern):
    out = []
    for f in sorted(glob.glob(os.path.join(HERE, pattern))):
        try:
            r = json.load(open(f))
        except Exception as e:
            problems.append(f'unreadable row {f}: {e!r}')
            continue
        vm = os.path.relpath(f, HERE).split(os.sep)[0]
        if r.get('boot_id') != BOOTS.get(vm):
            problems.append(f'{f}: boot {r.get("boot_id")} is not the recorded {vm} boot')
        out.append((os.path.relpath(f, HERE), r))
    return out


def expect(pattern, rule, label):
    got = rows(pattern)
    if not got:
        problems.append(f'{label}: no rows for {pattern}')
    n_pass = sum(r['ok'] for _, r in got)
    for f, r in got:
        want = rule(r)
        if want is not None and r['ok'] != want:
            problems.append(f'{label}: {f} ok={r["ok"]}, expected {want}; failed={r["failed"][:4]}')
    print(f'{label:58s} rows={len(got):3d} pass={n_pass:3d}')
    return got


funded = lambda r: r['mode'] in ('funded', 'enforced')
# Product, Process / Wire.
for vm in BOOTS:
    expect(f'{vm}/171-red5-*/out-control-r1/*.json', lambda r: not funded(r), f'RED 711658b (baseline src + driver) {vm}')
    expect(f'{vm}/171-green4-*/out-control-r1/*.json', lambda r: True, f'GREEN 69aadc9 {vm}')
    expect(f'{vm}/171-final-*/out-control-r1/*.json', lambda r: True, f'GREEN 82aa1d7 (merged 3b53574) {vm}')
    expect(f'{vm}/171-final-*/out-base-control/*.json', lambda r: not funded(r), f'baseline integration 3b53574 {vm}')
    expect(f'{vm}/171-final-*/out-turns/*.json', lambda r: True, f'#170 turns on 82aa1d7 {vm}')
    expect(f'{vm}/171-green4-*/out-turns/*.json', lambda r: True, f'#170 turns on 69aadc9 {vm}')
expect('z156-floor/171-green4-*/out-base-control/*.json', lambda r: not funded(r), 'baseline 3d823c3 z156-floor')
for m in ('close', 'fresh2', 'noretry'):
    expect(f'z156-floor/171-mut-{m}-*/out-control-r1/*.json', lambda r: False, f'mutant {m} (must fail)')
# Lab adapter.
for vm in BOOTS:
    got = expect(f'{vm}/171-adfinal-*/out-adapter/*.json',
                 lambda r: True if r['mode'] == 'funded' or r['scenario'] == 'ports' else None, f'adapter 45ed233 {vm}')
    for f, r in got:
        if r['scenario'] == 'late' and r['mode'] == 'funded':
            h = r['marks']['late']
            if h['false_pass_B'] or h['n_misdelivered'] or h['late_counted_B'] < 3:
                problems.append(f'{f}: funded late hazards {h}')
pre = rows('z149-next/171-ad1-*/out-adapter/late-AB-small-funded.json')
if not pre or pre[0][1]['ok'] or pre[0][1]['marks']['late']['false_pass_B'] < 1:
    problems.append('ad1 (8fff9ad, no quarantine): expected false passes for the late peer')
print('adapter late rows (pass/fail of their checks; unfunded are diagnostic):')
for f, r in rows('*/171-ad*/out-adapter/late-*.json'):
    h = r['marks'].get('late', {})
    print(f'  {f:72s} ok={r["ok"]!s:5s} false_pass_B={h.get("false_pass_B")} misdelivered={h.get("n_misdelivered")} '
          f'late_counted_B={h.get("late_counted_B")} B_checks={h.get("B_checks")}')
# #169 rows, unit suites and #182 lanes in the final sessions.
for vm in BOOTS:
    for run in ('171-green4-*', '171-final-*'):
        fs = glob.glob(os.path.join(HERE, vm, run, 'evidence-summary.txt'))
        text = open(fs[0]).read() if fs else ''
        if text.count('PASS') != 4 or 'FAIL' in text:
            problems.append(f'{vm} {run} #169 evidence rows: {text!r}')
for vm in BOOTS:
    for name, needle in (('unit-tests.txt', 'unit exit 0'), ('budget-lane.txt', 'budget lane exit 0'),
                         ('budget-regress.txt', 'budget regress exit 0')):
        fs = glob.glob(os.path.join(HERE, vm, '171-final-*', name))
        if not fs or needle not in open(fs[0]).read():
            problems.append(f'{vm} final {name}: missing "{needle}"')
print('earlier runs, not counted (driver faults, superseded builds):', ', '.join(sorted(
    os.path.basename(d) for d in glob.glob(os.path.join(HERE, '*', '171-red[1-4]-*')) + glob.glob(os.path.join(HERE, '*', '171-green[123]-*'))
    + glob.glob(os.path.join(HERE, '*', '171-ad[12]-*')))))
if problems:
    print('\n'.join(['PROBLEMS:'] + problems))
    sys.exit(1)
print('check.py: every row as recorded')
