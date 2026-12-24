"""Offline controls of the wire runners' verdicts (#167).

Every runner under test/wire/*.sh, and bench/wire/credit.sh, is run through
its real entry point (bash, sudo, unshare, setpriv, timeout) with its driver
replaced by a stub that prints a planted output and exits with a planted
status. No proxy runs; the binary is a stub that only answers -V. Each planted
output must fail the runner (nonzero status), except the well-formed passing
control, which must pass it, so a runner that fails everything is caught too.
Where the table names a reason, the runner's record must give it, so a row
refused for something else (a field the control itself lacks) does not count.

  python3 verdict_mutations.py WIRE_DIR OUT_DIR [runner...]

WIRE_DIR is the test/wire tree under test, with bench/wire beside it as in
the repository (an older copy is the negative control); OUT_DIR must not
exist. Linux guest only, passwordless sudo. Takes no lock: the caller holds one
`flock -x` on the timing lock for the whole table and every runner runs with
ZL4_TIMING_LOCK=none (no nested locks).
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
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

STUB = r'''import os, runpy, sys
HERE = os.path.dirname(os.path.realpath(__file__))
if sys.argv[1:] == ['--list'] and os.path.exists(os.path.join(HERE, '.mut', 'list')):
    sys.stdout.write(open(os.path.join(HERE, '.mut', 'list')).read())
    sys.stdout.flush()
    os._exit(int(open(os.path.join(HERE, '.mut', 'listrc')).read()))
if sys.argv[1:] == ['--selftest']:
    sys.exit(int(open(os.path.join(HERE, '.mut', 'selftest_rc')).read()))
if len(sys.argv) > 1 and sys.argv[1] in ('--list', '--summary', '--validate'):  # --validate: an older tree's
    real = os.path.join(HERE, '.real', os.path.basename(__file__))
    sys.argv[0] = real
    sys.path.insert(0, HERE)
    runpy.run_path(real, run_name='__main__')
    sys.exit(0)
mut = os.path.join(HERE, '.mut')
out = open(os.path.join(mut, 'stdout'), encoding='utf-8', errors='surrogateescape', newline='').read()
for i, a in enumerate(sys.argv):
    out = out.replace('@ARG:' + a + '@', sys.argv[i + 1] if i + 1 < len(sys.argv) else '')
if open(os.path.join(mut, 'mode')).read().strip() == 'ledger':
    with open(sys.argv[sys.argv.index('--out') + 1], 'ab') as f:
        f.write(out.encode('utf-8', 'surrogateescape'))
else:
    os.write(1, out.encode('utf-8', 'surrogateescape'))
os._exit(int(open(os.path.join(mut, 'rc')).read()))
'''

NOT_RUN = {
    'wire_verdict.sh': 'sourced by the runners, not one',
    'lo_steer.sh': 'called by the runners with a qdisc on lo, not one',
    'cell_budget_lane.sh': 'builds zl4; its rows come from cell_budget.sh',
    'cell_budget_regress.sh': 'builds zl4; it calls runners of this table',
    'udp_retention_lane.sh': 'builds zl4; its rows come from udp_retention.sh',
}
# #184's matched-cost lanes: rows of their own form, judged offline by the
# contracts' verifiers (udp_matched_cost_verify*.py), whose self-tests plant
# the faults.
NOT_RUN |= {f'udp_matched_cost{n}.sh': "#184's matched-cost lane, judged by its own verifiers"
            for n in ('', '_build_v4', '_lane', '_lane_v2', '_lane_v3')}

BOOL = dict(relayed=True, clean_exit=True)
LIST = [dict(check='relayed', ok=True, detail=3), dict(check='clean exit', ok=True, detail=0)]
# What a refusal case legitimately carries: the proxy's own error lines.
LOGGED = dict(errors=['[error] an expected refusal'])


def okmap(**detail):
    """Checks as {name: {ok, detail...}}, with a detail the driver gives."""
    return dict(relayed=dict(ok=True, **detail), clean_exit=dict(ok=True))


def verdict_row(case, checks, **info):
    return dict(case=case, label='mut', verdict='pass', checks=checks, failed=[], **info)


def ok_row(ident, checks):
    return dict(ident, ok=True, failed=[], checks=checks)


# name: (script, driver, argv(bin, out) -> list, how the result is kept, template row or None)
#   dir: where in the tree the script and driver are, default test/wire.
#   kept: 'dir' (OUT/rows.jsonl written by the runner), 'file' (the runner
#   appends to OUT/rows.jsonl), 'stdout' (the runner's stdout), 'ledger'.
def specs(case_of):
    def rows_runner(script, driver, case, checks, env=None, selftest=False, **info):
        return dict(script=script, driver=driver, argv=lambda b, o: [b, o, 'mut', case], kept='dir',
                    all_cases=lambda b, o: [b, o, 'mut'], row=verdict_row(case, checks, **info), env=env or {},
                    selftest=selftest)
    s = {
        'plan_wire': rows_runner('plan_wire.sh', 'plan_wire.py', case_of('plan_wire.py'), BOOL, **LOGGED),
        'endpoint_claim': rows_runner('endpoint_claim.sh', 'endpoint_claim.py', case_of('endpoint_claim.py'), BOOL,
                                      selftest=True, **LOGGED),
        'staged_start': rows_runner('staged_start.sh', 'staged_start.py', case_of('staged_start.py'), BOOL, **LOGGED),
        'cell_wire': rows_runner('cell_wire.sh', 'cell_wire.py', case_of('cell_wire.py'), BOOL, **LOGGED),
        'listener_withdrawal': rows_runner('listener_withdrawal.sh', 'listener_withdrawal.py',
                                           case_of('listener_withdrawal.py'), BOOL),
        'aux_startup': rows_runner('aux_startup.sh', 'aux_startup.py', case_of('aux_startup.py'), BOOL),
        'stats_endpoint': rows_runner('aux_startup.sh', 'stats_endpoint.py', case_of('stats_endpoint.py'), BOOL,
                                      env={'DRIVER': '@WIRE@/stats_endpoint.py'}),
        'stop_deadline': rows_runner('stop_deadline.sh', 'stop_deadline.py', case_of('stop_deadline.py'), okmap(rounds=1)),
        'policy_update': rows_runner('policy_update.sh', 'policy_update.py', case_of('policy_update.py'), okmap(rc=0),
                                     selftest=True),
        'policy_send_refusal': dict(script='policy_send_refusal.sh', driver='policy_update.py', kept='dir',
                                    argv=lambda b, o: [b, o, 'mut'], row=verdict_row('send_refusal', okmap(rc=0)), env={}),
        'lifecycle_receipts': rows_runner('lifecycle_receipts.sh', 'lifecycle_receipts.py',
                                          case_of('lifecycle_receipts.py'), BOOL),
        'config_range': rows_runner('config_range.sh', 'config_range.py', case_of('config_range.py'), okmap(rc=0)),
        'selector_state': rows_runner('selector_state.sh', 'selector_state.py', case_of('selector_state.py'), okmap(n=4)),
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
                               row=dict(case='cohort', verdict='pass', checks=BOOL)),
        'udp_local_refusals': dict(script='udp_local_refusals.sh', driver='udp_local_refusals.py', kept='file',
                                   argv=lambda b, o: [b, f'{o}/rows.jsonl'], env={},
                                   row=dict(case='udp_local_refusals', ok=True, checks=okmap(sent=3))),
        'udp_source_exhaustion': dict(script='udp_source_exhaustion.sh', driver='udp_source_exhaustion.py', kept='file',
                                      argv=lambda b, o: [b, f'{o}/rows.jsonl', 'small'], env={},
                                      row=dict(order='@ARG:--order@', width=32, ok=True, checks=okmap(exit=0))),
        'udp_admission_pressure': rows_runner('udp_admission_pressure.sh', 'udp_admission_pressure.py',
                                              case_of('udp_admission_pressure.py'), okmap(seen=0)),
        'udp_early_datagram': rows_runner('udp_early_datagram.sh', 'udp_early_datagram.py',
                                          case_of('udp_early_datagram.py'), okmap(strays=0)),
        'udp_port_stranger': rows_runner('udp_port_stranger.sh', 'udp_port_stranger.py',
                                         case_of('udp_port_stranger.py'), okmap(taken=0)),
        'udp_port_reuse': rows_runner('udp_port_reuse.sh', 'udp_port_reuse.py', case_of('udp_port_reuse.py'), okmap(held=1)),
        'relay_end': rows_runner('relay_end.sh', 'relay_end.py', case_of('relay_end.py'), okmap(sent=1)),
        'udp_retiring': dict(script='udp_retiring.sh', driver='udp_retiring.py', kept='file',
                             argv=lambda b, o: [b, f'{o}/rows.jsonl', 'pinned:control'], env={},
                             all_cases=lambda b, o: [b, f'{o}/rows.jsonl'],
                             row=dict(issue=187, case='pinned:control', status=0, errors=[], checks=okmap(checks=1))),
        'udp_move_transactional': dict(script='udp_move_transactional.sh', driver='udp_move_transactional.py',
                                       kept='file', argv=lambda b, o: [b, f'{o}/rows.jsonl', 'full-first'], env={},
                                       row=dict(issue=172, order='@ARG:--order@', status=0, errors=[], checks=BOOL)),
        'udp_move_refusals': dict(script='udp_move_refusals.sh', driver='udp_move_refusals.py', kept='file',
                                  argv=lambda b, o: [b, f'{o}/rows.jsonl', 'socket'], env={},
                                  row=dict(issue=172, case='socket', verdict='pass', failed=[], checks=okmap(seen=1))),
        'recovery_capacity': dict(script='recovery_capacity.sh', driver='recovery_capacity.py', kept='file',
                                  argv=lambda b, o: [b, f'{o}/rows.jsonl', 'product'], env={},
                                  row=dict(issue=173, case='product', verdict='pass', failed=[], checks=okmap(seen=1))),
        'udp_reply_identity': dict(script='udp_reply_identity.sh', driver='udp_reply_identity.py', kept='ledger',
                                   argv=lambda b, o: [b, f'{o}/rows.jsonl', '--phases', 'wire'], env={}, row=None),
        'cell_budget': dict(script='cell_budget.sh', driver='cell_budget.py', kept='file',
                            argv=lambda b, o: [f'{o}/rows.jsonl', b, 'isolate', '--label', 'mut'], env={},
                            row=dict(scenario='isolate', label='mut', role='requirement', verdict='pass',
                                     violations=[], checks=BOOL)),
        'udp_blocked': dict(script='udp_blocked.sh', driver='udp_blocked.py', kept='file',
                            argv=lambda b, o: [b, f'{o}/rows.jsonl', 'stop'], env={},
                            all_cases=lambda b, o: [b, f'{o}/rows.jsonl'],
                            row=dict(case='stop', verdict='pass', failed=[], checks=BOOL)),
        'credit': dict(script='credit.sh', driver='credit.py', dir='bench/wire', kept='file',
                       argv=lambda b, o: [f'{o}/rows.jsonl', b, 'zero', '--label', 'mut'], env={},
                       row=dict(scenario='zero', label='mut', verdict='pass', violations=[], checks=BOOL)),
        'udp_retention': dict(script='udp_retention.sh', driver='udp_retention.py', kept='file',
                              argv=lambda b, o: [f'{o}/rows.jsonl', b, 'B', 'burst', '--label', 'mut'], env={},
                              row=dict(arm='B', scenario='burst', label='mut', role='requirement', verdict='pass',
                                       violations=[], invalid_reasons=[], checks=BOOL)),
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


# Outcomes no driver states, though Python calls some of them equal to one.
NOT_AN_OUTCOME = dict(verdict=['PASS', True, ['pass'], None], ok=[1, 1.0, 'true', None], status=[False, 0.0, '0', True, None])


def shape_mutations(row):
    """Rows whose every stated outcome is a pass, in a shape the runner's
    driver does not have. (name, stdout, rc, must pass, why refused)."""
    j = json.dumps
    outk = 'verdict' if 'verdict' in row else 'ok' if 'ok' in row else 'status'
    bare = {k: v for k, v in row.items() if k != outk}
    checks = row['checks']
    first = checks[0]['check'] if isinstance(checks, list) else next(iter(checks))

    def w(**kw):
        return j(dict(row, **kw))

    def raw(text):
        """The row with `text` as the value of a field of its own."""
        return w(planted='@@').replace('"@@"', text)

    def check(**kw):
        """The row, its first check still ok, with these fields beside `ok`."""
        if isinstance(checks, list):
            return w(checks=[dict(checks[0], **kw)] + checks[1:])
        return w(checks=dict(checks, **{first: dict(ok=True, **kw)}))
    out = [(f'nonfinite_{n}', raw(t), 'non-finite number')
           for n, t in (('1e999', '1e999'), ('minus_1e999', '[{"x": -1e999}]'), ('nan', 'NaN'), ('minus_infinity', '-Infinity'))]
    out += [(f'outcome_{outk}_{j(v)}', j(dict(bare, **{outk: v})), 'states no outcome') for v in NOT_AN_OUTCOME[outk]]
    out.append(('outcome_absent', j(bare), 'states no outcome'))
    for k, v in (('verdict', 'pass'), ('ok', True), ('status', 0)):
        if k != outk:
            out.append((f'only_{k}', j(dict(bare, **{k: v})), 'states no outcome'))
            out.append((f'also_{k}', w(**{k: v}), f'undeclared field {k}'))
    out.append(('also_status_false', w(status=False), None if outk == 'status' else 'undeclared field status'))
    out += [('check_ok_with_error', check(error='boom'), 'undeclared detail error'),
            ('check_ok_with_failures', check(failures=['x']), 'undeclared detail failures'),
            ('check_ok_with_verdict', check(verdict='fail'), 'undeclared detail verdict'),
            ('check_ok_is_1', check(ok=1) if isinstance(checks, list) else w(checks=dict(checks, **{first: dict(ok=1)})), 'check not ok')]
    listed = isinstance(checks, list)
    ok = dict(check='relayed', ok=True)
    out += [('checks_unnamed', w(checks=[dict(ok=True), ok]), 'without a name' if listed else 'checks is a list'),
            ('checks_blank_name', w(checks=[dict(check=' ', ok=True), ok]) if listed else w(checks={' ': True}), 'without a name'),
            ('checks_same_name', w(checks=[ok, ok]), 'named twice' if listed else 'checks is a list'),
            ('checks_bare_true', w(checks=[True]), None),
            ('checks_other_form', w(checks=dict(relayed=True)) if listed else w(checks=[ok]), 'checks is a')]
    out += [(f'unknown_{k}', w(**{k: v}), f'undeclared field {k}')
            for k, v in (('failures', ['x']), ('skipped', True), ('objections', []), ('error', None), ('driver_rc', 0))]
    out += [('other_label', w(label='another run'), 'not the requested case: label'),
            ('invalid_utf8', w(label='@@').replace('@@', '\udcff'), 'not UTF-8'),
            ('leading_blank_line', '\n' + j(row), '2 output lines'),
            ('trailing_blank_lines', j(row) + '\n\n', '3 output lines'),
            ('trailing_nul', j(row) + '\n\0', '2 output lines')]
    return [(n, s + '\n', 0, False, why) for n, s, why in out]


# Mutations of the driver's output as a whole, not of a row in it.
WHOLE = ('leading_blank_line', 'trailing_blank_lines', 'trailing_nul')


def list_mutations(listed, stdout_of, argv, end='\n', sep='\n'):
    """The runner asked for every case, by a driver whose --list is planted.
    `listed`: the cases the real driver lists; `stdout_of(cases)`: what the
    stub prints. (name, stdout, rc, must pass, why, argv, --list's output,
    its status). Only the whole list, each case once, status 0, will do."""
    def m(name, cases, rc=0, must_pass=False):
        return (name, stdout_of(cases), 0, must_pass, None, argv, sep.join(cases) + end if cases else '', rc)
    cut = listed[:max(1, len(listed) // 3)]
    return [
        m('list_good', listed, must_pass=True),
        m('list_crash_part_way', cut, 1),
        m('list_crash_at_the_end', listed, 1),
        m('list_short', cut),
        m('list_empty', []),
        m('list_blank_line', listed[:-1] + ['']),
        m('list_same_twice', [listed[0]] + listed[:-1]),
        m('list_one_more', listed + ['another_case']),
    ]


def row_mutations(row):
    """(name, stdout, rc, must pass[, why refused])."""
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
    ] + shape_mutations(row)


def stream_of(cases, rounds):
    """A whole passing stream of these cases and rounds."""
    j = json.dumps
    return '\n'.join([j(dict(identity=dict(version='stub'))), j(dict(scanner_controls_ok=True))]
                     + [j(dict(case=c, round=n, ok=True, end='clean', checks={'end clean': dict(ok=True, end='clean')}))
                        for n in range(rounds) for c in cases]
                     + [j(dict(summary=dict(violations=0, precondition_failures=0)))]) + '\n'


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
    # Each shape a row can have wrongly, in the one row of a whole stream.
    shapes = [(n, s(ident, ctl, text.rstrip('\n'), summ()), rc, ok, why)
              for n, text, rc, ok, why in shape_mutations(row) if n not in ('other_label', *WHOLE)]
    return shapes + [
        ('round_is_false', s(ident, ctl, j(dict(row, round=False)), summ()), 0, False, 'want 1'),
        ('summary_counts_false', s(ident, ctl, good, j(dict(summary=dict(violations=False, precondition_failures=False)))), 0, False, 'does not reconcile'),
        ('summary_more_keys', s(ident, ctl, good, j(dict(summary=dict(violations=0, precondition_failures=0, skipped=1)))), 0, False, 'does not reconcile'),
        ('summary_before_rows', s(ident, ctl, summ(), good), 0, False, 'in that order'),
        ('controls_are_1', s(ident, ctl.replace('true', '1'), good, summ()), 0, False, 'scanner controls'),
        ('blank_line', s(ident, ctl, good, '', summ()), 0, False, None),
        ('no_rounds', s(ident, ctl, summ()), 0, False, 'no case and round', lambda b, o: [b, '--cases', 'idle', '--rounds', '0']),
        ('trailing_blank_lines', s(ident, ctl, good, summ()) + '\n\n', 0, False, None),
        ('trailing_nul', s(ident, ctl, good, summ()) + '\0', 0, False, None),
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
    def rec(**kw):
        return s(dict(chk, **kw), summ)
    pre = dict(kind='precondition', phase='identity', case='identity', check='kernel-release', ok=True, want='x', have='x')
    return [
        ('nonfinite_1e999', s(j(dict(chk, at='@@')).replace('"@@"', '1e999') + '\n', summ), 0, False, 'non-finite number'),
        ('check_ok_is_1', rec(ok=1), 0, False, None),
        ('check_ok_with_error', rec(error='boom'), 0, False, 'undeclared detail error'),
        ('check_ok_with_failures', rec(failures=['x']), 0, False, 'undeclared detail failures'),
        ('check_ok_but_missing', rec(missing=['x']), 0, False, 'missing'),
        ('check_unnamed', rec(check=''), 0, False, 'without a name'),
        ('check_name_absent', s({k: v for k, v in chk.items() if k != 'check'}, summ), 0, False, 'without a name'),
        ('check_of_another_phase', rec(phase='refusal'), 0, False, 'phase'),
        ('only_preconditions', s(pre, dict(summ, passed=0)), 0, False, 'no check of phase'),
        ('phase_done_without_checks', ''.join(j(r) + '\n' for r in (dict(gid, phases=['wire', 'refusal']), chk, dict(summ, phases_done=['wire', 'refusal']))),
         0, False, 'no check of phase refusal', lambda b, o: [b, f'{o}/rows.jsonl', '--phases', 'wire,refusal']),
        ('trailing_blank_lines', s(chk, summ) + '\n', 0, False, None),
        ('observation_with_ok', s(chk, dict(kind='observation', phase='wire', case='x', check='z', ok=False), summ), 0, False, 'undeclared detail ok'),
        ('summary_status_false', s(chk, dict(summ, status=False)), 0, False, 'summary'),
        ('summary_status_0', s(chk, dict(summ, status=0)), 0, False, 'summary'),
        ('summary_count_true', s(chk, dict(summ, passed=True)), 0, False, 'summary'),
        ('summary_failures', s(chk, dict(summ, failures=['x'])), 0, False, 'summary'),
        ('summary_verdict_only', s(chk, {**{k: v for k, v in summ.items() if k != 'status'}, 'verdict': 'pass'}), 0, False, 'summary'),
        ('identity_with_error', ''.join(j(r) + '\n' for r in (dict(gid, error='x'), chk, summ)), 0, False, 'undeclared field error'),
        ('identity_not_first', ''.join(j(r) + '\n' for r in (chk, gid, summ)), 0, False, 'identity'),
        ('invalid_utf8', rec(at='@@').replace('@@', '\udcff'), 0, False, 'not UTF-8'),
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

    def listed(driver):
        lst = sp.run([sys.executable, '-IB', str(wire / driver), '--list'], capture_output=True, text=True, timeout=60)
        return lst.stdout.replace(',', '\n').split() if lst.returncode == 0 else []

    def case_of(driver):
        return (listed(driver) or ['case0'])[0]
    table = specs(case_of)
    results, bad = [], 0
    for f in sorted({p.name for p in wire.glob('[!.]*.sh')} - {t['script'] for t in table.values()} - set(NOT_RUN)):
        bad += 1
        results.append(dict(runner=f, mutation='in_this_table', want='listed', outcome='WRONG'))
        print(f'WRONG {f} is neither in this table nor in NOT_RUN', flush=True)

    def one_runner(name):
        """Every planted output of one runner, in a scratch tree of its own."""
        sp_, results = table[name], []
        # The same layout as the tree under test: credit.sh finds the judge
        # in test/wire from bench/wire.
        scratch = out / 'scratch' / name / 'test' / 'wire'
        shutil.copytree(wire, scratch, ignore=shutil.ignore_patterns('__pycache__'))
        if 'dir' in sp_:
            scratch = out / 'scratch' / name / sp_['dir']
            shutil.copytree(wire.parents[1] / sp_['dir'], scratch, ignore=shutil.ignore_patterns('__pycache__'))
        (scratch / '.real').mkdir()
        shutil.move(str(scratch / sp_['driver']), scratch / '.real' / sp_['driver'])
        (scratch / sp_['driver']).write_text(STUB)
        mutdir = scratch / '.mut'
        mutdir.mkdir()
        (mutdir / 'mode').write_text('ledger' if sp_['kept'] == 'ledger' else 'stdout')
        lists = []
        if 'all_cases' in sp_:
            every = json.dumps(dict(sp_['row'], case='@ARG:--case@')) + '\n'
            lists = list_mutations(listed(sp_['driver']), lambda cases: every, sp_['all_cases'])
        elif name == 'control_retirement':
            # Asked for every case, it runs its default of 5 rounds.
            lists = list_mutations(listed(sp_['driver']), lambda cases: stream_of(cases, 5), lambda b, o: [b], sep=',')
        muts = (stream_mutations() if name == 'control_retirement' else ledger_mutations() if sp_['kept'] == 'ledger'
                else row_mutations(sp_['row']))
        if sp_.get('selftest'):
            muts.append(('selftest_fails', muts[0][1], 0, False))
        for mname, stdout, rc, must_pass, *more in muts + lists:
            why = more[0] if more else None
            (mutdir / 'stdout').write_bytes(stdout.encode('utf-8', 'surrogateescape'))
            (mutdir / 'rc').write_text(str(rc))
            (mutdir / 'selftest_rc').write_text('1' if mname == 'selftest_fails' else '0')
            argv = more[1] if len(more) > 1 else sp_['argv']
            if len(more) > 2:
                (mutdir / 'list').write_text(more[2])
                (mutdir / 'listrc').write_text(str(more[3]))
            o = out / name / mname
            o.parent.mkdir(parents=True, exist_ok=True)
            if sp_['kept'] != 'dir':
                o.mkdir()
            env = dict(os.environ, ZL4_TIMING_LOCK='none', WATCHDOG='60')
            env.update({k: v.replace('@WIRE@', str(scratch)) for k, v in sp_['env'].items()})
            args = [a.replace('@WIRE@', str(scratch)) for a in argv(str(fakebin), str(o))]
            with open(o.parent / f'{mname}.stdout', 'w') as so, open(o.parent / f'{mname}.stderr', 'w') as se:
                p = sp.run(['bash', str(scratch / sp_['script']), *args], stdout=so, stderr=se, env=env, timeout=300)
            kept = None
            if sp_['kept'] in ('dir', 'file'):
                kept = last_row(o / 'rows.jsonl')
            elif sp_['kept'] == 'ledger':
                kept = last_row(o / 'rows.jsonl')
            recorded = kept.get('verdict') if isinstance(kept, dict) else kept
            passed = p.returncode == 0
            # The reason, where the runner keeps it: its row, else its stderr.
            said = kept.get('error') if sp_['kept'] in ('dir', 'file') and isinstance(kept, dict) else (o.parent / f'{mname}.stderr').read_text(errors='replace')
            reason_ok = must_pass or why is None or why in str(said)
            good = passed == must_pass and reason_ok
            res = dict(runner=name, mutation=mname, planted_rc=rc, runner_rc=p.returncode, recorded_verdict=recorded,
                       accepted=passed, why=why, why_given=reason_ok,
                       want='pass' if must_pass else 'not pass', outcome='ok' if good else 'WRONG')
            results.append(res)
            print(f"{'ok   ' if good else 'WRONG'} {name:22} {mname:24} runner_rc={p.returncode:<3} recorded={recorded}"
                  + ('' if reason_ok else f' (not refused for {why!r})'),
                  flush=True)
        return results

    # The runners share nothing but the machine, so they run side by side; the
    # calls of one runner stay in order.
    with ThreadPoolExecutor(os.cpu_count()) as pool:
        for got in pool.map(one_runner, [n for n in table if not only or n in only]):
            results += got
            bad += sum(r['outcome'] != 'ok' for r in got)
    with open(out / 'results.jsonl', 'w') as f:
        for r in results:
            f.write(json.dumps(r) + '\n')
    print(f'{len(results)} outcomes, {bad} wrong')
    return 1 if bad else 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
