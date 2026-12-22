"""Offline controls of the wire runners' verdicts (#167).

Every runner under test/wire/*.sh is run through its real entry point (bash,
sudo, unshare, setpriv, timeout) with its driver replaced by a stub that
prints a planted output and exits with a planted status. No proxy runs; the
binary is a stub that only answers -V. Each planted output must fail the
runner (nonzero status), except the well-formed passing control, which must
pass it, so a runner that fails everything is caught too.

  python3 verdict_mutations.py WIRE_DIR OUT_DIR [runner...]

WIRE_DIR is the test/wire tree under test (an older copy is the negative
control); OUT_DIR must not exist. Linux guest only, passwordless sudo. Takes
no lock: the caller holds one `flock -x` on the timing lock for the whole
table and every runner runs with ZL4_TIMING_LOCK=none (no nested locks).
Prints one line per runner and mutation, writes OUT_DIR/results.jsonl, exits
1 if any outcome is not the expected one.

Every *.sh in WIRE_DIR is a runner in this table (`specs`) or named in
NOT_RUN with the reason; any other is a wrong outcome, so a runner cannot be
left out unnoticed. A runner that also runs its driver's offline --selftest
(`selftest` in its row) must fail when that fails.
"""
import json
import os
import shutil
import subprocess as sp
import sys
from pathlib import Path

STUB = r'''import os, runpy, sys
HERE = os.path.dirname(os.path.realpath(__file__))
if sys.argv[1:] == ['--selftest']:
    sys.exit(int(open(os.path.join(HERE, '.mut', 'selftest_rc')).read()))
if len(sys.argv) > 1 and sys.argv[1] in ('--list', '--summary', '--validate'):  # --validate: an older tree's
    real = os.path.join(HERE, '.real', os.path.basename(__file__))
    sys.argv[0] = real
    sys.path.insert(0, HERE)
    runpy.run_path(real, run_name='__main__')
    sys.exit(0)
mut = os.path.join(HERE, '.mut')
out = open(os.path.join(mut, 'stdout')).read()
for i, a in enumerate(sys.argv):
    out = out.replace('@ARG:' + a + '@', sys.argv[i + 1] if i + 1 < len(sys.argv) else '')
if open(os.path.join(mut, 'mode')).read().strip() == 'ledger':
    with open(sys.argv[sys.argv.index('--out') + 1], 'a') as f:
        f.write(out)
else:
    sys.stdout.write(out)
    sys.stdout.flush()
os._exit(int(open(os.path.join(mut, 'rc')).read()))
'''

NOT_RUN = {
    'wire_verdict.sh': 'sourced by the runners, not one',
    'cell_budget_lane.sh': 'builds zl4; its rows come from cell_budget.sh',
    'cell_budget_regress.sh': 'builds zl4; it calls runners of this table',
    'udp_retention_lane.sh': 'builds zl4; its rows come from udp_retention.sh',
}

BOOL = dict(relayed=True, clean_exit=True)
OKMAP = dict(relayed=dict(ok=True, seen=3), clean_exit=dict(ok=True, rc=0))
LIST = [dict(check='relayed', ok=True, detail=3), dict(check='clean exit', ok=True, detail=0)]


def verdict_row(case, checks):
    return dict(case=case, label='mut', verdict='pass', checks=checks, failed=[])


def ok_row(ident, checks):
    return dict(ident, ok=True, failed=[], checks=checks)


# name: (script, driver, argv(bin, out) -> list, how the result is kept, template row or None)
#   kept: 'dir' (OUT/rows.jsonl written by the runner), 'file' (the runner
#   appends to OUT/rows.jsonl), 'stdout' (the runner's stdout), 'ledger'.
def specs(case_of):
    def rows_runner(script, driver, case, checks, env=None, selftest=False):
        return dict(script=script, driver=driver, argv=lambda b, o: [b, o, 'mut', case], kept='dir',
                    row=verdict_row(case, checks), env=env or {}, selftest=selftest)
    s = {
        'plan_wire': rows_runner('plan_wire.sh', 'plan_wire.py', case_of('plan_wire.py'), BOOL),
        'endpoint_claim': rows_runner('endpoint_claim.sh', 'endpoint_claim.py', case_of('endpoint_claim.py'), BOOL,
                                      selftest=True),
        'staged_start': rows_runner('staged_start.sh', 'staged_start.py', case_of('staged_start.py'), BOOL),
        'cell_wire': rows_runner('cell_wire.sh', 'cell_wire.py', case_of('cell_wire.py'), BOOL),
        'listener_withdrawal': rows_runner('listener_withdrawal.sh', 'listener_withdrawal.py',
                                           case_of('listener_withdrawal.py'), BOOL),
        'aux_startup': rows_runner('aux_startup.sh', 'aux_startup.py', case_of('aux_startup.py'), BOOL),
        'stats_endpoint': rows_runner('aux_startup.sh', 'stats_endpoint.py', case_of('stats_endpoint.py'), BOOL,
                                      env={'DRIVER': '@WIRE@/stats_endpoint.py'}),
        'policy_update': rows_runner('policy_update.sh', 'policy_update.py', case_of('policy_update.py'), OKMAP,
                                     selftest=True),
        'policy_send_refusal': dict(script='policy_send_refusal.sh', driver='policy_update.py', kept='dir',
                                    argv=lambda b, o: [b, o, 'mut'], row=verdict_row('send_refusal', OKMAP), env={}),
        'lifecycle_receipts': rows_runner('lifecycle_receipts.sh', 'lifecycle_receipts.py',
                                          case_of('lifecycle_receipts.py'), BOOL),
        'config_range': rows_runner('config_range.sh', 'config_range.py', case_of('config_range.py'), OKMAP),
        'selector_state': rows_runner('selector_state.sh', 'selector_state.py', case_of('selector_state.py'), OKMAP),
        'runner_check': dict(script='runner_check.sh', driver='runner_check.py', kept='dir',
                             argv=lambda b, o: [b, '@WIRE@/plan_wire.py', o, 'mut', 'pick'],
                             row=verdict_row('pick', BOOL), env={}),
        'health_evidence': dict(script='run-health-evidence.sh', driver='health_evidence.py', kept='dir',
                                argv=lambda b, o: [b, o, 'evidence:ABC'], env={},
                                row=ok_row(dict(scenario='evidence', order='ABC'), LIST)),
        'health_turns': dict(script='run-health-turns.sh', driver='health_turns.py', kept='dir',
                             argv=lambda b, o: [b, o, 'many:fwd:BQ'], env={},
                             row=ok_row(dict(scenario='many', servers='fwd', listeners='BQ'), LIST)),
        'control_capacity': dict(script='control_capacity.sh', driver='control_capacity.py', kept='dir',
                                 argv=lambda b, o: [b, o, 'saturate:AB:small:funded'], env={},
                                 row=ok_row(dict(scenario='saturate', order='AB', range='small', mode='funded'), LIST)),
        'control_retirement': dict(script='control_retirement.sh', driver='control_retirement.py', kept='stdout',
                                   argv=lambda b, o: [b, '--cases', 'idle', '--rounds', '1'], env={}, row=None),
        'udp_accounting': dict(script='udp_accounting.sh', driver='udp_accounting.py', kept='file',
                               argv=lambda b, o: [b, f'{o}/rows.jsonl', 'cohort'], env={},
                               row=verdict_row('cohort', LIST)),
        'udp_local_refusals': dict(script='udp_local_refusals.sh', driver='udp_local_refusals.py', kept='file',
                                   argv=lambda b, o: [b, f'{o}/rows.jsonl'], env={},
                                   row=ok_row(dict(case='udp_local_refusals'), OKMAP)),
        'udp_source_exhaustion': dict(script='udp_source_exhaustion.sh', driver='udp_source_exhaustion.py', kept='file',
                                      argv=lambda b, o: [b, f'{o}/rows.jsonl', 'small'], env={},
                                      row=ok_row(dict(order='@ARG:--order@'), OKMAP)),
        'udp_move_transactional': dict(script='udp_move_transactional.sh', driver='udp_move_transactional.py',
                                       kept='file', argv=lambda b, o: [b, f'{o}/rows.jsonl', 'full-first'], env={},
                                       row=dict(issue=172, order='@ARG:--order@', status=0, errors=[], checks=OKMAP)),
        'udp_reply_identity': dict(script='udp_reply_identity.sh', driver='udp_reply_identity.py', kept='ledger',
                                   argv=lambda b, o: [b, f'{o}/rows.jsonl', '--phases', 'wire'], env={}, row=None),
        'cell_budget': dict(script='cell_budget.sh', driver='cell_budget.py', kept='file',
                            argv=lambda b, o: [f'{o}/rows.jsonl', b, 'isolate', '--label', 'mut'], env={},
                            row=dict(scenario='isolate', label='mut', role='requirement', verdict='pass',
                                     violations=[], checks=OKMAP)),
        'udp_retention': dict(script='udp_retention.sh', driver='udp_retention.py', kept='file',
                              argv=lambda b, o: [f'{o}/rows.jsonl', b, 'B', 'burst', '--label', 'mut'], env={},
                              row=dict(arm='B', scenario='burst', label='mut', role='requirement', verdict='pass',
                                       violations=[], invalid_reasons=[], checks=OKMAP)),
    }
    return s


def ident_key(row):
    return next(k for k in ('case', 'scenario', 'order', 'arm') if k in row)


def outcome_fail(row):
    r = json.loads(json.dumps(row))
    if 'verdict' in r:
        r['verdict'] = 'fail'
    if 'ok' in r:
        r['ok'] = False
    if 'status' in r:
        r['status'] = 1
    return r


def first_check_false(checks):
    c = json.loads(json.dumps(checks))
    if isinstance(c, list):
        c[0]['ok'] = False
    else:
        k = next(iter(c))
        c[k] = False if c[k] is True else dict(c[k], ok=False)
    return c


def row_mutations(row):
    """(name, stdout, rc, must pass)."""
    j = json.dumps
    good = j(row)
    k = ident_key(row)
    failing = outcome_fail(dict(row, checks=first_check_false(row['checks'])))
    if 'failed' in failing:
        failing['failed'] = ['relayed']
    nested = dict(failing, observed=dict(retry=dict(verdict='pass', ok=True)))
    outk = 'verdict' if 'verdict' in row else 'ok' if 'ok' in row else 'status'
    dup = good.replace('{', '{' + j(outk) + ': ' + j(outcome_fail(row)[outk]) + ', ', 1)
    return [
        ('good', good + '\n', 0, True),
        ('status_124', good + '\n', 124, False),
        ('status_1', good + '\n', 1, False),
        ('no_row_124', '', 124, False),
        ('no_row_0', '', 0, False),
        ('two_rows', good + '\n' + good + '\n', 0, False),
        ('fail_then_pass', j(failing) + '\n' + good + '\n', 0, False),
        ('wrong_case', j(dict(row, **{k: 'other'})) + '\n', 0, False),
        ('empty_checks', j(dict(row, checks=type(row['checks'])())) + '\n', 0, False),
        ('one_check_false', j(dict(row, checks=first_check_false(row['checks']))) + '\n', 0, False),
        ('nested_pass_rc1', j(nested) + '\n', 1, False),
        ('nested_pass_rc0', j(nested) + '\n', 0, False),
        ('pass_plus_error', j(dict(row, error='boom')) + '\n', 0, False),
        ('pass_plus_failed', j(dict(row, failed=['relayed'])) + '\n', 0, False),
        ('duplicate_keys', dup + '\n', 0, False),
        ('truncated_json', good[:-7] + '\n', 0, False),
    ]


def stream_mutations():
    j = json.dumps
    ident, ctl = j(dict(identity=dict(version='stub'))), j(dict(scanner_controls_ok=True))
    row = dict(case='idle', round=0, ok=True, end='clean', checks={'end clean': dict(ok=True, end='clean')})

    def summ(v=0, p=0):
        return j(dict(summary=dict(violations=v, precondition_failures=p)))

    def s(*lines):
        return '\n'.join(lines) + '\n'
    good = j(row)
    bad = dict(row, ok=False, end='violation', checks={'end clean': dict(ok=False, end='violation')})
    return [
        ('good', s(ident, ctl, good, summ()), 0, True),
        ('status_124', s(ident, ctl, good, summ()), 124, False),
        ('status_1', s(ident, ctl, good, summ()), 1, False),
        ('no_row_0', s(ident, ctl, summ()), 0, False),
        ('no_output_124', '', 124, False),
        ('two_rows', s(ident, ctl, good, good, summ()), 0, False),
        ('wrong_case', s(ident, ctl, j(dict(row, case='traffic')), summ()), 0, False),
        ('empty_checks', s(ident, ctl, j(dict(row, checks={})), summ()), 0, False),
        ('no_checks', s(ident, ctl, j({k: v for k, v in row.items() if k != 'checks'}), summ()), 0, False),
        ('one_check_false', s(ident, ctl, j(dict(row, checks={'end clean': dict(ok=False)})), summ()), 0, False),
        ('row_not_ok_rc0', s(ident, ctl, j(bad), summ(1)), 0, False),
        ('nested_pass_rc1', s(ident, ctl, j(dict(bad, extra=dict(ok=True, verdict='pass'))), summ(1)), 1, False),
        ('pass_plus_precondition', s(ident, ctl, j(dict(row, precondition='x')), summ(0, 1)), 0, False),
        ('duplicate_keys', s(ident, ctl, good.replace('{', '{"ok": false, ', 1), summ()), 0, False),
        ('truncated_json', s(ident, ctl, good[:-7]), 0, False),
        ('no_summary', s(ident, ctl, good), 0, False),
    ]


def ledger_mutations():
    j = json.dumps
    gid = dict(kind='identity', label='', phases=['wire'])
    chk = dict(kind='check', phase='wire', case='x', check='exact', ok=True)
    summ = dict(kind='summary', status='pass', passed=1, failed=0, invalid=0, phases_done=['wire'], phases_not_run=[])

    def s(*recs):
        return ''.join(r if isinstance(r, str) else j(r) + '\n' for r in (gid,) + recs)
    return [
        ('good', s(chk, summ), 0, True),
        ('status_124', s(chk, summ), 124, False),
        ('status_1', s(chk, summ), 1, False),
        ('no_output_0', '', 0, False),
        ('two_summaries', s(chk, summ, summ), 0, False),
        ('no_summary', s(chk), 0, False),
        ('empty_checks', s(dict(summ, passed=0)), 0, False),
        ('one_check_false', s(dict(chk, ok=False), summ), 0, False),
        ('counts_contradict', s(chk, dict(summ, passed=5)), 0, False),
        ('nested_pass_rc1', s(dict(chk, ok=False, detail=dict(status='pass')), dict(summ, status='fail', passed=0, failed=1)), 1, False),
        ('phase_not_run', s(chk, dict(summ, phases_done=[], phases_not_run=['wire'])), 0, False),
        ('duplicate_keys', s(j(chk).replace('{', '{"ok": false, ', 1) + '\n', summ), 0, False),
        ('truncated_json', s(chk, j(summ)[:-7] + '\n'), 0, False),
    ]


def last_row(path):
    try:
        lines = Path(path).read_text().splitlines()
        return json.loads(lines[-1]) if lines else None
    except (OSError, ValueError):
        return 'unreadable'


def main(argv):
    wire, out = Path(argv[0]).resolve(), Path(argv[1]).resolve()
    only = argv[2:]
    out.mkdir(parents=True)
    fakebin = out / 'zl4'
    fakebin.write_text('#!/bin/sh\necho "zl4 0.0.0-stub (verdict-mutations)"\n')
    fakebin.chmod(0o755)

    def case_of(driver):
        lst = sp.run([sys.executable, '-IB', str(wire / driver), '--list'], capture_output=True, text=True, timeout=60)
        names = lst.stdout.split()
        return names[0] if lst.returncode == 0 and names else 'case0'
    table = specs(case_of)
    results, bad = [], 0
    for f in sorted({p.name for p in wire.glob('[!.]*.sh')} - {t['script'] for t in table.values()} - set(NOT_RUN)):
        bad += 1
        results.append(dict(runner=f, mutation='in_this_table', want='listed', outcome='WRONG'))
        print(f'WRONG {f} is neither in this table nor in NOT_RUN', flush=True)
    for name, sp_ in table.items():
        if only and name not in only:
            continue
        scratch = out / 'scratch' / name
        shutil.copytree(wire, scratch, ignore=shutil.ignore_patterns('__pycache__'))
        (scratch / '.real').mkdir()
        shutil.move(str(scratch / sp_['driver']), scratch / '.real' / sp_['driver'])
        (scratch / sp_['driver']).write_text(STUB)
        mutdir = scratch / '.mut'
        mutdir.mkdir()
        (mutdir / 'mode').write_text('ledger' if sp_['kept'] == 'ledger' else 'stdout')
        muts = (stream_mutations() if name == 'control_retirement' else ledger_mutations() if sp_['kept'] == 'ledger'
                else row_mutations(sp_['row']))
        if sp_.get('selftest'):
            muts.append(('selftest_fails', muts[0][1], 0, False))
        for mname, stdout, rc, must_pass in muts:
            (mutdir / 'stdout').write_text(stdout)
            (mutdir / 'rc').write_text(str(rc))
            (mutdir / 'selftest_rc').write_text('1' if mname == 'selftest_fails' else '0')
            o = out / name / mname
            o.parent.mkdir(parents=True, exist_ok=True)
            if sp_['kept'] != 'dir':
                o.mkdir()
            env = dict(os.environ, ZL4_TIMING_LOCK='none', WATCHDOG='60')
            env.update({k: v.replace('@WIRE@', str(scratch)) for k, v in sp_['env'].items()})
            args = [a.replace('@WIRE@', str(scratch)) for a in sp_['argv'](str(fakebin), str(o))]
            with open(o.parent / f'{mname}.stdout', 'w') as so, open(o.parent / f'{mname}.stderr', 'w') as se:
                p = sp.run(['bash', str(scratch / sp_['script']), *args], stdout=so, stderr=se, env=env, timeout=300)
            kept = None
            if sp_['kept'] in ('dir', 'file'):
                kept = last_row(o / 'rows.jsonl')
            elif sp_['kept'] == 'ledger':
                kept = last_row(o / 'rows.jsonl')
            recorded = kept.get('verdict') if isinstance(kept, dict) else kept
            passed = p.returncode == 0
            good = passed == must_pass
            bad += not good
            res = dict(runner=name, mutation=mname, planted_rc=rc, runner_rc=p.returncode, recorded_verdict=recorded,
                       want='pass' if must_pass else 'not pass', outcome='ok' if good else 'WRONG')
            results.append(res)
            print(f"{'ok   ' if good else 'WRONG'} {name:22} {mname:24} runner_rc={p.returncode:<3} recorded={recorded}",
                  flush=True)
    with open(out / 'results.jsonl', 'w') as f:
        for r in results:
            f.write(json.dumps(r) + '\n')
    print(f'{len(results)} outcomes, {bad} wrong')
    return 1 if bad else 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
