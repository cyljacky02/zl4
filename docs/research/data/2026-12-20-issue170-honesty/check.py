"""Recount every row of this record and assert the table in README.md.

    python3 -B check.py

Reads only the files in this directory. Exit status 0 only if every PASS and
FAIL is the expected one, with the exact failing checks and unit tests.
"""
import json
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
problems = []


def expect(what, got, want):
    mark = 'ok ' if got == want else 'BAD'
    print(f'{mark} {what}: {got}')
    if got != want:
        problems.append(f'{what}: got {got!r}, want {want!r}')


def rows(d):
    """{row name: (ok, sorted failed checks)} for every JSON row in `d`."""
    out = {}
    for f in sorted(d.glob('*.json')):
        r = json.loads(f.read_text())
        out[f.stem] = (r['ok'], tuple(sorted(r['failed'])))
    return out


def run(guest, prefix):
    found = sorted((HERE / guest).glob(prefix + '-*'))
    assert len(found) == 1, (guest, prefix, found)
    return found[0]


def unit(d):
    """(exit status, {variant: (pass, skip, fail)}, {failing test names})."""
    text = (d / 'unit-tests.txt').read_text(errors='replace')
    code = int(re.findall(r'^unit exit (\d+)$', text, re.M)[-1])
    variants = {}
    for m in re.finditer(r'run test (test-zc-\S+) (\d+) pass, (\d+) skip(?:, (\d+) fail)? \((\d+) total\)', text):
        variants[m.group(1)] = (int(m.group(2)), int(m.group(3)), int(m.group(4) or 0))
    failing = {}
    for m in re.finditer(r"^error: '(.+)' failed:$", text, re.M):
        failing[m.group(1)] = failing.get(m.group(1), 0) + 1
    return code, variants, failing


ALL_PASS = lambda names: {n: (True, ()) for n in names}
TURNS10 = ['many-fwd-BQ', 'many-rev-QB', 'scarce-fwd-BQ', 'scarce-rev-BQ', 'stop-fwd-BQ', 'stop-fwd-QB',
           'stop-rev-B', 'late-fwd-BQ', 'cutoff-fwd-BQ', 'paused-fwd-BQ']
EVID = ['descriptors-AB', 'evidence-ABC', 'evidence-CBA', 'sendres-AB']
GREETING_RED = (False, tuple(sorted([
    'an undatable late look is an unknown: no fail, no pass, no DOWN',
    "it is counted as this host's, and the backend has no real result",
    'the log names the late look and the deadline it missed'])))
RED_UNIT = {
    'health.test.a probe whose socket error cannot be read is unknown, never a pass': 6,
    'health.test.a greeting after a timely handshake, looked at late, is no fail': 6,
    'health.test.a probe the last poll saw pending is no fail if its handshake beat the deadline': 6,
    # The old strict guard (kernel age > coarse time since issue -> no
    # kernel time) tripped on 1 ms jiffy rounding in some variants.
    'health.test.a handshake completed in time is a pass however late this thread looks': 3,
}

print('== z149-next: merge dec12dd (ac4757f + #170 1a9527f), every suite')
m = run('z149-next', '170clock-h-merged')
expect('merged turns rows', rows(m / 'out-turns'), ALL_PASS(TURNS10))
expect('merged #169 rows', rows(m / 'out-evidence-r1'), ALL_PASS(EVID))
code, variants, failing = unit(m)
expect('merged unit exit', code, 0)
expect('merged unit fails', sum(v[2] for v in variants.values()), 0)

print('== z149-next: RED 0fac93e (tests only, look() extracted), against merged dec12dd')
r = run('z149-next', '170h-red')
red_rows = {'greeting-fwd-BQ': GREETING_RED, 'paused-fwd-BQ': (True, ()), 'late-fwd-BQ': (True, ())}
expect('base dec12dd clock rows', rows(r / 'out-base-turns'), red_rows)
expect('red 0fac93e clock rows', rows(r / 'out-turns-r1'), red_rows)
code, variants, failing = unit(r)
expect('red unit exit', code, 1)
expect('red failing unit tests (name: variants)', failing, RED_UNIT)

print('== z149-next: wip1 (first GREEN tree; the window test bounded latest too tightly)')
w = run('z149-next', '170h-wip1')
expect('wip1 clock rows', rows(w / 'out-turns-r1'),
       ALL_PASS(['greeting-fwd-BQ', 'paused-fwd-BQ', 'late-fwd-BQ', 'cutoff-fwd-BQ']))
code, variants, failing = unit(w)
expect('wip1 unit exit', code, 1)
expect('wip1 failing unit tests', failing,
       {"health.test.the kernel's window for a handshake holds the connect that made it": 3})

print('== z149-next: GREEN 2dcedd3, every suite')
g = run('z149-next', '170h-green')
expect('green turns rows', rows(g / 'out-turns-r1'), ALL_PASS(TURNS10 + ['greeting-fwd-BQ']))
expect('green #169 rows', rows(g / 'out-evidence'), ALL_PASS(EVID))
code, variants, failing = unit(g)
expect('green unit exit', code, 0)
expect('green unit variants', len(variants), 6)
expect('green unit fails', sum(v[2] for v in variants.values()), 0)

print('== z149-next: 2dcedd3 clock rows x3, merged dec12dd once')
p = run('z149-next', '170h-reps')
clock = ['late-fwd-BQ', 'paused-fwd-BQ', 'cutoff-fwd-BQ', 'greeting-fwd-BQ']
base = ALL_PASS(clock[:3]) | {'greeting-fwd-BQ': GREETING_RED}
expect('reps base dec12dd', rows(p / 'out-base-turns'), base)
for i in (1, 2, 3):
    expect(f'reps r{i} 2dcedd3', rows(p / f'out-turns-r{i}'), ALL_PASS(clock))

print('== z156-floor: 2dcedd3, clock and turns rows, #169 rows, unit')
z = run('z156-floor', '170h-z156')
expect('z156 turns rows', rows(z / 'out-turns-r1'),
       ALL_PASS(clock + ['many-fwd-BQ', 'scarce-fwd-BQ', 'stop-fwd-BQ']))
expect('z156 #169 rows', rows(z / 'out-evidence'), ALL_PASS(EVID))
code, variants, failing = unit(z)
expect('z156 unit exit', code, 0)
expect('z156 unit fails', sum(v[2] for v in variants.values()), 0)

print('== TCP_INFO diagnostic (tcpinfo_probe.py)')
for guest, prefix, tol in (('z149-next', '170h-diag-1797777557', 1), ('z156-floor', '170h-diag', 4)):
    d = run(guest, prefix)
    for mode in ('plain', 'greet'):
        recs = [json.loads(s) for s in (d / f'{mode}.jsonl').read_text().splitlines() if s.startswith('{')]
        err = max(max(abs(x['k_lo_minus_c1']), abs(x['k_hi_minus_c0'])) for x in recs)
        segs = sorted({x['segs_in'] for x in recs})
        if mode == 'plain':
            expect(f'{guest} plain: trials, segs_in, max |kernel - connect| ms <= {tol}',
                   (len(recs), segs, err <= tol), (60, [1], True))
        else:
            shift = min(x['k_lo_minus_c1'] for x in recs)
            expect(f'{guest} banner: trials, segs_in, last ACK moved >= 75 ms past the handshake',
                   (len(recs), segs, shift >= 75), (60, [2], True))

print()
if problems:
    print('MISMATCH'); [print(' ', s) for s in problems]
    sys.exit(1)
print('all rows as recorded')
