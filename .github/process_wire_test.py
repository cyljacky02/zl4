#!/usr/bin/env python3
"""Offline self-test of the opt-in Process / Wire lane (process_wire.py): what
its verdict must reject, through its one entry point, `verify`.

Each case is a whole synthetic lane with one thing changed, and must fail
with exactly the ::error:: lines given; the unchanged lane must pass, so a
verdict that rejects everything is caught too. Then what `checks` makes of
such lanes. No proxy runs here: the faults planted in real drivers and
runners are the lane's first suites.
"""
import json
import shutil
import subprocess as sp
import sys
import tempfile
from argparse import Namespace
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.dont_write_bytecode = True
import process_wire as pw  # noqa: E402

# The lane's own suites; a laboratory's timed ones are not in it.
LANE = {n: pw.SUITES[n] for n in pw.chosen('')}
K, KERNEL = '6.12.115', '6.12.115-0612115-generic'
REV, SHA, BOOT = '0123456789abcdef' * 2 + '01234567', 'ab' * 32, '7d8c4f7b-e26b-4c53-a16b-7c985cfe129b'
IDENT = dict(note=pw.NOTE, revision=REV, sha256=SHA, arch='x86_64', binary_arch='x86_64', kernel=KERNEL, boot_id=BOOT, lab=None,
             version=pw.identity_line(Namespace(revision=REV, lab_suffix='')), problems=[])


def names(name, rid, ident):
    """The checks this row must carry, as its driver would name them."""
    for e in json.loads((HERE / 'process-wire-checks.json').read_text())['suites'][name]:
        where = e.get('where', {})
        if rid.split('#')[0] in e['cases'].split() and ident['kernel'].startswith(where.get('kernel', '')) \
                and where.get('arch', ident['arch']) == ident['arch']:
            return [n.replace('N', str(i)) if pw.SUITES[name].readings else n for i, n in enumerate(e['checks'])]


def row(name, rid, ident=IDENT):
    """A passing row as this suite's runner keeps it: what its shape declares
    and no more, and the machine and binary under the names it has for them."""
    s, checks = pw.SUITES[name], {n: True for n in names(name, rid, ident)}
    if s.shape.checks == 'list':
        checks = [{'check': n, 'ok': True} for n in checks]
    says = dict(kernel=KERNEL, boot_id=BOOT, sha=SHA, sha256=SHA, binary_sha256=SHA, identity={'binary_sha256': SHA})
    own = {'verdict': {}, 'ok': {'ok': True}, 'status': {'status': 0}}[s.shape.outcome]
    return {'label': 'x', s.ident: rid, 'checks': checks, 'driver_rc': 0, **own, 'verdict': 'pass',
            **{k: v for k, v in says.items() if k in s.shape.fields}}


def lane(root):
    d = root / K
    d.mkdir(parents=True)
    write(d / 'identity.json', IDENT)
    with open(d / 'status.jsonl', 'w') as f:
        for name, s in LANE.items():
            f.write(json.dumps(dict(suite=name, seconds=1.0, steps=len(s.steps), want_steps=len(s.steps), problems=[],
                                    rcs={sid or name: int(s.fails) for sid, _, _ in s.steps})) + '\n')
            (d / name / 'run').mkdir(parents=True)
            (d / name / 'run/rows.jsonl').write_text(''.join(json.dumps(row(name, r)) + '\n' for r in s.rows))
    write(d / 'complete.json', dict(suites=list(LANE)))
    return d


def write(path, value):
    path.write_text(json.dumps(value) + '\n')


def edit_rows(d, suite, f):
    path = d / suite / 'run/rows.jsonl'
    rows = [json.loads(ln) for ln in path.read_text().splitlines()]
    path.write_text(''.join(json.dumps(r) + '\n' for r in f(rows)))


def renamed(edit):
    """The checks of the first row, a map, by other names."""
    return lambda rows: [rows[0] | dict(checks={n: True for n in edit(list(rows[0]['checks']))})] + rows[1:]


def first(**kw):
    return lambda rows: [rows[0] | kw] + rows[1:]


def status(d, suite, **kw):
    path = d / 'status.jsonl'
    recs = [json.loads(ln) for ln in path.read_text().splitlines()]
    path.write_text(''.join(json.dumps(r | kw if r['suite'] == suite else r) + '\n' for r in recs))


def ident(d, **kw):
    write(d / 'identity.json', IDENT | kw)


def died(d, after):
    """The guest died while a later suite ran."""
    names = list(LANE)
    path = d / 'status.jsonl'
    path.write_text(''.join(ln + '\n' for ln in path.read_text().splitlines()[:after]))
    for n in names[after:]:
        shutil.rmtree(d / n)
    (d / 'complete.json').unlink()


NOT_THOSE = 'not the checks process-wire-checks.json requires: '


def differs(name, rid, extra):
    want = names(name, rid, IDENT)
    return f'{NOT_THOSE}lacks {len(want)}: ' + '; '.join(n[:120] for n in want[:4]) + f', and has beyond them 1: {extra}'


ALL = len(LANE)
CASES = {
    'known-good': (lambda d: None, []),
    'missing suite': (lambda d: (shutil.rmtree(d / 'cell_wire'), drop_status(d, 'cell_wire')), ['cell_wire: 0 runs of this suite, want 1']),
    'suite ran twice': (lambda d: drop_status(d, 'cell_wire', copies=2), ['cell_wire: 2 runs of this suite, want 1']),
    'missing row': (lambda d: edit_rows(d, 'plan_wire', lambda r: r[1:]), ['plan_wire: dual_tcp: no row']),
    'row twice': (lambda d: edit_rows(d, 'plan_wire', lambda r: r + r[:1]), ['plan_wire: dual_tcp: 2 rows, want 1']),
    'no rows at all': (lambda d: edit_rows(d, 'config_range', lambda r: []),
                       ['config_range: check_and_start: no row', 'config_range: update_refused: no row']),
    'rows file missing': (lambda d: (d / 'policy_send_refusal/run/rows.jsonl').unlink(),
                          ["policy_send_refusal: rows.jsonl: [Errno 2] No such file or directory: '{d}/policy_send_refusal/run/rows.jsonl'",
                           'policy_send_refusal: send_refusal: no row']),
    'further row that fails': (lambda d: edit_rows(d, 'selector_state', lambda r: r + [r[0] | dict(
        case='new', verdict='fail', failed=['a'], checks={'a': False}, driver_rc=1)]), ['selector_state: new: fail: a']),
    'failing row': (lambda d: edit_rows(d, 'health_turns', first(verdict='fail', failed=['cadence'], checks={'cadence': False}, driver_rc=1)),
                    ['health_turns: many-fwd-BQ: fail: cadence']),
    'pass with a failed check': (lambda d: edit_rows(d, 'credit', first(checks={'relayed': False})),
                                 ['credit: credit-stop: error: a pass contradicted: check not ok: relayed']),
    'pass that checked nothing': (lambda d: edit_rows(d, 'credit', first(checks={})),
                                  ['credit: credit-stop: error: a pass contradicted: empty checks: the case states nothing it verified']),
    'driver crash': (lambda d: (edit_rows(d, 'aux_startup', first(verdict='error', error='0 output lines, want exactly 1 row (watchdog, '
                                                                  'crash or extra output)', checks={}, driver_rc=139)),
                                status(d, 'aux_startup', rcs={'aux_startup': 1})),
                     ['aux_startup: aux_startup exited 1',
                      'aux_startup: valid: error: 0 output lines, want exactly 1 row (watchdog, crash or extra output)']),
    'pass from a driver that crashed': (lambda d: edit_rows(d, 'aux_startup', first(driver_rc=139)),
                                        ['aux_startup: valid: error: a pass contradicted: driver status 139']),
    'runner failed, rows pass': (lambda d: status(d, 'cell_budget', rcs={'retire-off': 1}), ['cell_budget: retire-off exited 1']),
    'pass beside the driver\'s own failure': (lambda d: edit_rows(d, 'health_turns', first(ok=False)),
                                              ['health_turns: many-fwd-BQ: error: driver status 0 contradicts a row that is not a pass']),
    'pass without the driver\'s own outcome': (lambda d: edit_rows(d, 'health_turns', lambda r: [
        {k: v for k, v in r[0].items() if k != 'ok'}] + r[1:]),
        ['health_turns: many-fwd-BQ: error: the driver states no outcome: ok is absent']),
    'pass with a field its runner does not declare': (lambda d: edit_rows(d, 'plan_wire', first(failures=['x'])), [
        'plan_wire: dual_tcp: error: a pass contradicted: undeclared field failures = ["x"]']),
    'pass with a stated failure': (lambda d: edit_rows(d, 'credit', first(violations=['late'])), [
        'credit: credit-stop: error: a pass contradicted: field violations = ["late"], not empty']),
    # What the lane says of a product that does not meet #183's long refusal.
    'the row that is red on 1f48e6f': (lambda d: (edit_rows(d, 'credit', lambda rows: [
        x | dict(verdict='fail', driver_rc=1, violations=['B1 late']) if x['label'] == 'strand-refuse_long' else x for x in rows]),
        status(d, 'credit', rcs={'strand-refuse_long': 1})),
        ['credit: strand-refuse_long exited 1', 'credit: strand-refuse_long: fail: B1 late']),
    # #167's final review, 6: the row's name and nothing it is there to show.
    'pass that checked only that it relayed': (lambda d: edit_rows(d, 'udp_source_exhaustion', first(checks={'relayed': True})), [
        'udp_source_exhaustion: small-retry-first: ' + differs('udp_source_exhaustion', 'small-retry-first', extra='relayed')]),
    'pass that lost one check': (lambda d: edit_rows(d, 'config_range', renamed(lambda n: n[1:])), [
        f'config_range: check_and_start: {NOT_THOSE}lacks 1: ' + names('config_range', 'check_and_start', IDENT)[0]]),
    'pass with a check more': (lambda d: edit_rows(d, 'config_range', renamed(lambda n: [*n, 'new'])), [
        f'config_range: check_and_start: {NOT_THOSE}has beyond them 1: new']),
    'pass with the checks of another kernel': (lambda d: edit_rows(d, 'plan_wire', lambda rows: [
        x | dict(checks=dict.fromkeys(names('plan_wire', 'optional_kernel', IDENT | dict(kernel='6.18.60')), True))
        if x['case'] == 'optional_kernel' else x for x in rows]),
        [f'plan_wire: optional_kernel: {NOT_THOSE}lacks 3: names_feature; no_inet_bind; refused, and has beyond them 2: clean_exit; served']),
    'pass with other readings in its checks': (lambda d: edit_rows(d, 'udp_accounting', renamed(
        lambda n: [x.replace('got ', 'got 9') for x in n])), []),
    'skipped case': (lambda d: edit_rows(d, 'udp_accounting', first(verdict='skip')), ['udp_accounting: cohort: skipped']),
    'skip beside a pass': (lambda d: edit_rows(d, 'udp_accounting', first(skipped='no tc')), ['udp_accounting: cohort: skipped']),
    'steps cut short': (lambda d: status(d, 'credit', steps=3), [f"credit: ran 3 of {len(pw.CREDIT_ROWS)} steps"]),
    'planted fault not caught': (lambda d: edit_rows(d, 'negative_policy_faults', first(
        verdict='fail', checks={'not_a_pass': False}, driver_rc=1, failed=['not_a_pass'])), ['negative_policy_faults: vip_spoof: fail: not_a_pass']),
    'wrong kernel': (lambda d: (ident(d, kernel='6.18.60-061860-generic'),
                                [edit_rows(d, n, lambda r: [x | dict(kernel='6.18.60-061860-generic') if 'kernel' in x else x for x in r])
                                 for n in LANE]),
                     ['wrong kernel: booted 6.18.60-061860-generic, not 6.12.115',
                      f'plan_wire: optional_kernel: {NOT_THOSE}lacks 2: clean_exit; served, and has beyond them 3: names_feature; no_inet_bind; refused']),
    'row from another kernel': (lambda d: edit_rows(d, 'plan_wire', first(kernel='6.18.60-061860-generic')),
                                [f'plan_wire: dual_tcp: ran with kernel 6.18.60-061860-generic, not {KERNEL}']),
    'row from another boot': (lambda d: edit_rows(d, 'plan_wire', first(boot_id='x')), [f'plan_wire: dual_tcp: ran with boot_id x, not {BOOT}']),
    'row from another binary': (lambda d: edit_rows(d, 'plan_wire', first(sha='cd' * 32)),
                                [f"plan_wire: dual_tcp: ran with sha256 {'cd' * 32}, not {SHA}"]),
    'row from another binary, by its identity record': (
        lambda d: edit_rows(d, 'lifecycle_receipts', first(identity={'binary_sha256': 'cd' * 32})),
        [f"lifecycle_receipts: stalled_activation: ran with sha256 {'cd' * 32}, not {SHA}"]),
    'digest mismatch': (lambda d: ident(d, sha256='cd' * 32, problems=['digest mismatch: x']),
                        ['digest mismatch: x', f"the lane's sha256 is {'cd' * 32}, not {SHA}"]
                        + [f'{n}: {r}: ran with sha256 {SHA}, not ' + 'cd' * 32 for n, s in LANE.items()
                           for r in s.rows if ('sha256', SHA) in pw.attested(row(n, r))]),
    'wrong architecture': (lambda d: ident(d, arch='aarch64'), ["the lane's arch is aarch64, not x86_64",
        f'together: together: {NOT_THOSE}lacks 7: admission.recovered_in_time; health.outage_seen_in_time; health.recovery_seen_in_time; '
        'isolation.backlog_gone_in_time']),
    'another revision': (lambda d: ident(d, revision='f' * 40), [f"the lane's revision is {'f' * 40}, not {REV}"]),
    'absent tool': (lambda d: (ident(d, problems=['missing tool: strace']), died(d, 0), (d / 'status.jsonl').unlink()),
                    ['missing tool: strace', 'no readable suite status: FileNotFoundError', 'the lane did not finish: the guest or its script died first']
                    + [f'{n}: 0 runs of this suite, want 1' for n in LANE]),
    'guest died': (lambda d: died(d, ALL - 1), ['the lane did not finish: the guest or its script died first']
                   + [f'{n}: 0 runs of this suite, want 1' for n in list(LANE)[ALL - 1:]]),
    'guest never booted': (lambda d: shutil.rmtree(d), ['no identity of the guest: it did not boot, or died at once (FileNotFoundError)']),
    'lab lane': (lambda d: ident(d, lab=['credit', '']), ["the lane's lab is ['credit', ''], not None"]),
    'non-release build': (lambda d: ident(d, version=IDENT['version'] + ' -Dcpu=native'),
                          [f"the lane's version is {IDENT['version']} -Dcpu=native, not {IDENT['version']}"]),
}


def drop_status(d, suite, copies=0):
    path = d / 'status.jsonl'
    path.write_text(''.join(ln + '\n' for ln in path.read_text().splitlines()
                            for _ in range(copies if json.loads(ln)['suite'] == suite else 1)))


def made():
    """What `checks` makes of the rows of two lanes, and whether it says that the committed file is stale."""
    committed = json.loads(pw.CHECKS.read_text())['suites']

    def suites(tmp, edit=lambda a, b: None):
        a, b = lane(Path(tmp, 'a')), lane(Path(tmp, 'b'))
        there = IDENT | dict(kernel='6.18.60-061860-generic')
        write(b / 'identity.json', there)
        for n, s in LANE.items():
            edit_rows(b, n, lambda _: [row(n, r, there) for r in s.rows])
        edit(a, b)
        text, bad = pw.made_checks([Path(tmp)])
        return json.loads(text)['suites'], [x for x in bad if x.split(':')[0] in LANE]

    def same(got, but=()):
        return {n for n in LANE if n != 'together' and got[n] != committed[n]} == set(but)

    def entries(got, name, case):
        return {tuple(e.get('where', {}).items()): e['checks'] for e in got[name] if case in e['cases'].split()}
    for name, edit, ok in (
            ('checks: the committed file is what lanes that pass give', lambda a, b: None, lambda got, bad: same(got) and not bad),
            ('checks: a driver that gained a check on both kernels', lambda a, b: [
                edit_rows(d, 'config_range', renamed(lambda n: [*n, 'zz new'])) for d in (a, b)], lambda got, bad: same(got, ['config_range'])
                and list(entries(got, 'config_range', 'check_and_start').values())[0][-1] == 'zz new' and not bad),
            ('checks: and on one kernel only names that kernel', lambda a, b: edit_rows(b, 'config_range', renamed(lambda n: [*n, 'zz new'])),
             lambda got, bad: set(entries(got, 'config_range', 'check_and_start')) == {(('kernel', '6.12'),), (('kernel', '6.18'),)}),
            ('checks: a failing row gives none', lambda a, b: [edit_rows(d, 'config_range', first(verdict='fail', driver_rc=1, failed=['x'])) for d in (a, b)],
             lambda got, bad: bad == ['config_range: check_and_start: no passing row in this evidence']),
            ('checks: repetitions that differ are refused', lambda a, b: edit_rows(a, 'control_retirement', renamed(lambda n: n[1:])),
             lambda got, bad: bad == ['control_retirement: idle: 2 different sets of checks in one lane'])):
        with tempfile.TemporaryDirectory() as tmp:
            yield name, ok(*suites(tmp, edit))


def main():
    failed = []
    for name, (mutate, want) in CASES.items():
        with tempfile.TemporaryDirectory() as tmp:
            d = lane(Path(tmp))
            mutate(d)
            p = sp.run([sys.executable, '-IB', str(HERE / 'process_wire.py'), 'verify', '--sha256', SHA, '--revision', REV,
                        '--arch', 'x86_64', '--evidence', tmp, K], capture_output=True, text=True, env={'PATH': '/usr/bin:/bin'})
            got = [ln for ln in p.stdout.splitlines() if ln.startswith('::error::')]
            wanted = [f"::error::process-wire {K}: {w.replace('{d}', str(d))}" for w in want]
            ok = got == wanted and p.returncode == bool(want) and pw.NOTE in p.stdout
        print('ok  ' if ok else 'FAIL', name)
        if not ok:
            failed.append(name)
            print(f'     exit {p.returncode}\n     ' + '\n     '.join(got[:6] + [p.stderr[-600:]]) + '\n     wanted:\n     ' + '\n     '.join(wanted[:6]))
    for name, ok in made():
        print('ok  ' if ok else 'FAIL', name)
        failed += [name] if not ok else []
    if failed:
        print(f"::error::process_wire_test.py: {len(failed)} failed: {', '.join(failed)}")
    return 1 if failed else 0


if __name__ == '__main__':
    sys.exit(main())
