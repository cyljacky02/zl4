"""Recount the #171 local-resources record (ownership rows, startup suites,
the full suites on 05ae888 and the rebased lab adapter) and assert what
../README.md says about them.

    python3 -B check.py

Exits 0 only if every row is as stated and ran on one of the two recorded
boots. Preserved earlier attempts are listed, never counted.
"""
import glob
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
UP = os.path.dirname(HERE)
BOOTS = {'z149-next': 'ee87f85e-cbb3-4693-b763-9cfcd5366afc', 'z156-floor': '7d8c4f7b-e26b-4c53-a16b-7c985cfe129b'}
MIXED = ['mixed-FU', 'mixed-UF', 'wait-FU', 'wait-UF']
NEW = ['precede-listener', 'precede-stats', 'precede-both', 'stats-emfile']
problems = []


def one(pattern):
    got = sorted(g for g in glob.glob(pattern) if 'post-suites' in pattern or '-post-suites-' not in g)
    if len(got) != 1:
        problems.append(f'{pattern}: {len(got)} matches, expected 1')
        return None
    return got[0]


def boot(d, vm, rev=None):
    text = open(os.path.join(d, 'identity.txt')).read()
    if BOOTS[vm] not in text:
        problems.append(f'{d}: not the recorded {vm} boot')
    if rev and rev not in text:
        problems.append(f'{d}: revision {rev} not in identity.txt')


def status(d):
    out = {}
    for line in open(os.path.join(d, 'status.txt')):
        k, v = line.split()
        out[k] = int(v)
    return out


def want(label, got, expected):
    ok = got == expected
    if not ok:
        problems.append(f'{label}: got {got}, expected {expected}')
    print(f'{label:62s} {"ok" if ok else "MISMATCH"}')


for vm in BOOTS:
    # RED: 9806fff = fdbc689 merged + the first driver; red5: 80f1eb6 = the
    # same src with the final driver. GREEN: 05ae888.
    for label, rev, rows, exp in (
        ('red4', '9806fff', MIXED + NEW, {**{r: 0 for r in MIXED}, **{r: 1 for r in NEW}}),
        ('red5', '80f1eb6', MIXED + NEW, {**{r: 0 for r in MIXED}, **{r: 1 for r in NEW}}),
        ('final5', '05ae888', ['unit'] + MIXED + NEW, {r: 0 for r in ['unit'] + MIXED + NEW}),
        # After merging integration 00d61a1 (#184, no src change): 204220f.
        ('post', '204220f', ['unit'] + MIXED + NEW, {r: 0 for r in ['unit'] + MIXED + NEW}),
    ):
        d = one(f'{HERE}/{vm}/171-own-{label}-*')
        if not d:
            continue
        boot(d, vm, rev)
        want(f'{vm} {label} ({rev}) exit codes', status(d), exp)
        for r in NEW:
            row = json.load(open(os.path.join(d, f'{r}.json')))
            failed = sorted(k for k, v in row['checks'].items() if not v)
            if exp[r] == 0 and failed:
                problems.append(f'{d}/{r}: failed {failed}')
            if r == 'stats-emfile':
                cpu = row['cpu_s']
                if (exp[r] == 1) != (cpu >= .5):
                    problems.append(f'{d}/{r}: cpu_s {cpu} does not match the outcome')
                print(f'  {label} stats-emfile cpu_s={cpu} window_s={row["window_s"]} answer_after_release_ms={row["answer_after_release_ms"]} stop_ms={row["stop_ms"]}')
            else:
                print(f'  {label} {r}: held_at_start={row.get("held_at_start")} listener_pids={row.get("listener_pids")} stats_pids={row.get("stats_pids")} exit={row.get("exit")}')
        if label in ('final5', 'post'):
            u = open(os.path.join(d, 'unit.log')).read()
            m = re.search(r'Build Summary: (\d+)/(\d+) steps succeeded; (\d+)/(\d+) tests passed \((\d+) skipped\)', u)
            # The same counts as 82aa1d7 on each kernel (*/171-final-*/unit-tests.txt).
            exp_unit = ('35', '35', '1627', '1719', '92') if vm == 'z149-next' else ('35', '35', '1621', '1719', '98')
            want(f'{vm} {label} unit summary', m and m.groups(), exp_unit)

    # Startup and stats-bearing suites of earlier slices, final and baseline binaries.
    d = one(f'{HERE}/{vm}/171-own-startup-*')
    if d:
        boot(d, vm)
        st = {}
        for line in open(os.path.join(d, 'status.txt')):
            s, who, rc = line.split()
            st[f'{s}-{who}'] = int(rc)
        counts = {'endpoint_claim': 16, 'staged_start': 6, 'plan_wire': 28, 'cell_wire': 28, 'listener_withdrawal': 21}
        want(f'{vm} startup suites exit codes', st, {f'{s}-{w}': 0 for s in counts for w in ('final', 'base')})
        for s, n in counts.items():
            for w in ('final', 'base'):
                rows = [json.loads(x) for x in open(os.path.join(d, f'{s}-{w}', 'rows.jsonl'))]
                v = [r['verdict'] for r in rows]
                if v != ['pass'] * n:
                    problems.append(f'{d}/{s}-{w}: verdicts {v}')
        print(f'  {vm} startup suites rows pass: ' + ', '.join(f'{s} {n}' for s, n in counts.items()))

    # The earlier slices' suites on 05ae888 (host-run.sh, one lock hold).
    d = one(f'{UP}/{vm}/171-lr-final-*')
    if d:
        boot(d, vm, 'commit=05ae888')
        ctl = open(os.path.join(d, 'control-summary.txt')).read().split('\n')
        want(f'{vm} 05ae888 control_capacity PASS rows', sum(' PASS ' in x for x in ctl), 14)
        want(f'{vm} 05ae888 control_capacity FAIL rows', sum(' FAIL ' in x for x in ctl), 0)
        turns = open(os.path.join(d, 'turns-summary.txt')).read()
        want(f'{vm} 05ae888 #170 turns PASS/FAIL', (turns.count('PASS '), turns.count('FAIL ')), (11, 0))
        ev = open(os.path.join(d, 'evidence-summary.txt')).read()
        want(f'{vm} 05ae888 #169 evidence PASS/FAIL', (ev.count('PASS '), ev.count('FAIL ')), (4, 0))
        want(f'{vm} 05ae888 #182 lane / regress',
             ('budget lane exit 0' in open(os.path.join(d, 'budget-lane.txt')).read(),
              'budget regress exit 0' in open(os.path.join(d, 'budget-regress.txt')).read()), (True, True))

    d = one(f'{HERE}/{vm}/171-own-post-suites-*')
    if d:
        boot(d, vm, '204220f')
        want(f'{vm} 204220f control / turns exit', status(d), {'control': 0, 'turns': 0})
        for s_, n in (('control', 14), ('turns', 11)):
            text = open(os.path.join(d, f'{s_}.log')).read()
            want(f'{vm} 204220f {s_} PASS/FAIL', (len(re.findall(r'^PASS ', text, re.M)), len(re.findall(r'^FAIL ', text, re.M))), (n, 0))

    # The lab adapter rebased onto 05ae888 (bbd5bcd).
    d = one(f'{HERE}/{vm}/171-own-lr-adapter-*')
    if d:
        boot(d, vm, 'bbd5bcd')
        st = status(d)
        res = {}
        for f in sorted(glob.glob(os.path.join(d, 'adapter', '*.json'))):
            if f.endswith('identity.json'):
                continue
            r = json.load(open(f))
            res[f'{r["scenario"]}:{r["order"]}:{r["range"]}:{r["mode"]}'] = (r['ok'], r['failed'])
        failing = sorted(k for k, (ok, _) in res.items() if not ok)
        # z149-next's unfunded late row misses its precondition, as it did at
        # 45ed233 (sessions/adfinal-z149.log); it is a diagnostic, not a gate.
        exp_fail = ['late:AB:small:unfunded'] if vm == 'z149-next' else []
        want(f'{vm} adapter bbd5bcd rows / failing', (len(res), failing), (11, exp_fail))
        for k in exp_fail:
            if res[k][1] != ['precondition: B received checks and answered them late']:
                problems.append(f'{d} {k}: failed for {res[k][1]}, not the precondition')
        want(f'{vm} adapter bbd5bcd unit exit', st.get('unit'), 0)
        late = json.load(open(os.path.join(d, 'adapter', 'late-AB-small-funded.json')))['marks']['late']
        print(f'  {vm} adapter late funded AB: false_pass_B={late["false_pass_B"]} misdelivered={late["n_misdelivered"]} late_counted_B={late["late_counted_B"]}')
        if late['false_pass_B'] or late['n_misdelivered']:
            problems.append(f'{d}: funded late row has false passes or misdelivery')

old = sorted(os.path.basename(p) for p in glob.glob(f'{HERE}/z*/171-own-*')
             if re.search(r'-own-(red[123]|dev[12])-', p))
print('earlier runs, not counted (red1-red3 predate fdbc689 health.zig; dev1-dev2 uncommitted trees):', ', '.join(old))
if problems:
    print('\n'.join(problems))
    sys.exit(1)
print('ownership/check.py: every row as recorded')
