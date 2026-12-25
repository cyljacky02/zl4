#!/usr/bin/env python3
"""The opt-in Process / Wire lane: every product suite under test/wire and
bench/wire, on one binary, in one booted guest (#193, for #167).

Correctness evidence, not release qualification. It neither makes nor reads
the release's artifacts (release-evidence.tsv, wire-lane.sh, release-gate.py),
and passing it does not satisfy #193.

    process_wire.py plan
        Offline: is every runner in the tree in a suite below, or excluded
        with its reason, and does each driver still list the rows required of
        it? Then the names of the suites.
    process_wire.py run --binary B --sha256 S --revision R --kernel K
                        --arch A --out DIR [--minutes N]
        In the guest, as the unprivileged user (process-wire-guest.sh sets it
        up): checks the binary and the tools, then runs each suite.
        DIR/<K>/ gets identity.json, status.jsonl (one record per suite),
        <suite>/ (the runner's output, raw driver output and judged
        rows.jsonl) and, last, complete.json. A suite's directory is copied
        there as soon as it ends, so a guest that dies leaves what it had.
    process_wire.py verify --sha256 S --revision R --arch A --evidence DIR KERNEL...
        Reads that evidence again, trusting no exit status: one ::error::
        line per problem, exit 0 only without any.
    process_wire.py checks [--compare] EVIDENCE...
        Writes process-wire-checks.json from the passing rows of every lane
        found under EVIDENCE (directories or .tar.gz; of two rows of one case on
        one kernel, architecture and build, the later argument's is taken).
        With --compare it only says whether the file is what they give.

A row is a pass only as test/wire/wire_verdict.py judges it: the driver
exited 0 and printed exactly that row, whose checks are named and all ok. The
runners judge their own; the few drivers without a judging runner are judged
here (the adapt_* functions) the same way. What fields such a row may carry
is the runner's own `wire_shape`, read from the runner (`declared`), or the
shape given here; `verify` holds every kept row to it again. Rows a suite
requires are named below; a runner's further rows run and must pass too.
The checks each required row must carry, no fewer and no others, are in
process-wire-checks.json. A driver that gains, loses or renames a check fails
its lane until `checks` has made that file again from the lane's own rows.

A suite marked laboratory only is in no lane of test.yml: it runs by name.
For a lab guest, `run` and `verify` also take --only SUITE,... and
--lab-suffix TEXT, what the lab's own build prints after its commit. Both
print LAB, neither verdict passes for the other's, and test.yml may use
neither: `plan` checks that.
"""
import argparse
import builtins
import collections
import ctypes
import functools
import hashlib
import itertools
import json
import os
import re
import shlex
import shutil
import signal
import subprocess as sp
import symtable
import sys
import tarfile
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WIRE = ROOT / 'test/wire'
CREDIT = ROOT / 'bench/wire'
sys.path.insert(0, str(WIRE))
sys.dont_write_bytecode = True
import wire_verdict as wv  # noqa: E402

NOTE = 'Correctness evidence, not release qualification; by itself it does not satisfy #193.'
MIN_PYTHON = (3, 12)
# What the runners and drivers call. No suite uses nft.
TOOLS = [['bash', '--version'], ['flock', '--version'], ['ip', '-V'], ['modprobe', '--version'], ['python3', '--version'],
         ['setpriv', '--version'], ['ss', '-V'], ['strace', '-V'], ['sysctl', '--version'], ['tc', '-V'],
         ['timeout', '--version'], ['unshare', '--version']]
# Loaded by process-wire-guest.sh; the drivers never load one themselves.
MODULES = ('cls_u32', 'dummy', 'sch_prio', 'sch_tbf', 'veth')
ELF_MACHINE = {0x3E: 'x86_64', 0xB7: 'aarch64'}


# ---------------------------------------------------------------------------
# The suites
# ---------------------------------------------------------------------------
# A suite is its steps, in order: (row id or None, argv, extra environment).
# @BIN@ is the binary, @SHA@ its digest, @OUT@ the suite's directory, @LABEL@
# the lane's label. `rows` are the judged rows it must leave in
# @OUT@/run/rows.jsonl, one each. `shape` is what a passing row looks like,
# without it the one the suite's first file, a runner, declares; `own` names
# the identity fields its runner asks for beside `case` and `label`.

@functools.cache
def declared(runner):
    """The shape `runner` declares of its driver's passing row (`wire_shape`
    in wire_verdict.sh)."""
    found = re.findall(r'^wire_shape=\((.*?)\)$', (WIRE / runner).read_text(), re.M | re.S)
    if len(found) != 1:
        raise ValueError(f'{runner} declares {len(found)} shapes of a passing row, want 1')
    words = shlex.split(found[0])
    return wv.Shape(**{k.removeprefix('--'): v for k, v in zip(words[::2], words[1::2], strict=True)})


class Suite:
    def __init__(self, files, rows, steps, adapter=None, ident='case', minutes=10, lists=None,
                 fails=False, shape=None, own='', lab=False, again=False, readings=False):
        self.fails = fails  # a negative: its runners must fail, which its adapter judges
        self.lab = lab      # timed: only a laboratory guest runs it, by --only
        self.again = again  # a step whose row is invalid (exit 2) runs again after the others: see "Attempts"
        self.readings = readings  # its checks' names hold what was read: see `check_names`
        self.given, self.own = shape, {'case', ident, *own.split()}
        self.files, self.rows, self.steps = files.split(), rows.split(), steps
        self.adapter, self.ident, self.minutes, self.lists = adapter, ident, minutes, lists

    @property
    def shape(self):
        return self.given or declared(self.files[0])


def runner(script, rows, driver=None, lists=True, labelled=True, minutes=10, own=''):
    """A runner that makes its own output directory and runs every case its
    driver lists (or, without `lists`, its own default rows)."""
    argv = ['bash', f'test/wire/{script}', '@BIN@', '@OUT@/run'] + (['@LABEL@'] if labelled else [])
    driver = driver or script.replace('.sh', '.py')
    env = {'DRIVER': f'test/wire/{driver}'} if script == 'aux_startup.sh' else {}
    return Suite(f'{script} {driver}' if lists else script, rows, [(None, argv, env)], minutes=minutes,
                 lists=driver if lists else None, own=own)


def appended(script, steps, rows=None, minutes=10, **kw):
    """A runner that appends one judged row per call to a file it is given."""
    return Suite(script, rows or ' '.join(i for i, _ in steps),
                 [(i, ['bash', f'test/wire/{script}'] + argv, {}) for i, argv in steps], minutes=minutes, **kw)


def faults(table, **kw):
    """policy_update.py's cases with a fault planted, which must fail."""
    return Suite('policy_update.sh', ' '.join(table),
                 [(f, ['bash', 'test/wire/policy_update.sh', '@BIN@', f'@OUT@/run/{f}', '@LABEL@', case], {'FAULT': f})
                  for f, (case, _) in table.items()], adapter='policy_faults', shape=POLICY_FAULT_ROW, fails=True, **kw)


def budget(names, rows, **kw):
    return appended('cell_budget.sh', [(i, [rows, '@BIN@', *BUDGET_ROWS[i].split(), '--label', i]) for i in names],
                    own='scenario', **kw)


ROWS = '@OUT@/run/rows.jsonl'
# Root makes a loopback-only namespace; the driver runs as the user.
NETNS = '''export ISOLATED_NET=$(readlink /proc/self/ns/net)
[[ $ISOLATED_NET != $(readlink /proc/1/ns/net) ]]
ip link set lo up
[ -z "$1" ] || sysctl -q -w net.ipv4.ip_local_port_range="$1"
shift
exec setpriv --reuid="$SUDO_UID" --regid="$SUDO_GID" --clear-groups --no-new-privs python3 -IuB "$@"'''
NETNS_ARG = NETNS.replace('python3 -IuB "$@"', 'python3 -IuB "$1" "$ISOLATED_NET" "${@:2}"')


def in_netns(seconds, ports, *argv, script=NETNS):
    return ['sudo', '-n', 'timeout', '-k', '5', str(seconds), 'unshare', '-n', 'bash', '-ec', script, '_', ports, *argv]


CREDIT_ROWS = {  # the merge checkpoint's rows of #183, and #185's
    'credit-stop': 'credit --burst stop', 'credit-live': 'credit --burst live',
    'credit-stop-default': 'credit --burst stop --geometry default',
    'credit-live-default': 'credit --burst live --geometry default',
    'credit-paced': 'credit --paced', 'credit-one-free': 'credit --burst stop --free 1',
    'fair-short': 'fair --burst stop --first short', 'fair-long': 'fair --burst stop --first long',
    'fair-short-8': 'fair --burst stop --first short --waiters 8',
    'fair-long-8': 'fair --burst stop --first long --waiters 8',
    'fair-short-8-paced': 'fair --burst stop --first short --waiters 8 --paced',
    'fair-long-32-default': 'fair --burst stop --first long --waiters 32 --geometry default',
    'fair-short-32-default': 'fair --burst stop --first short --waiters 32 --geometry default',
    'stream-long-8': 'fair --stream --batch 16 --rate 500 --first long --waiters 8',
    'stream-short-8': 'fair --stream --batch 16 --rate 500 --first short --waiters 8',
    'stream-long-32-default': 'fair --stream --batch 16 --rate 500 --first long --waiters 32 --geometry default',
    'stream-short-32-default': 'fair --stream --batch 16 --rate 500 --first short --waiters 32 --geometry default',
    'stream-1000-long-8': 'fair --stream --rate 1000 --first long --waiters 8',
    'zero': 'zero --burst stop', 'zero-default': 'zero --burst stop --geometry default',
    'zero-4s': 'zero --burst stop --window 4', 'zero-40': 'zero --burst stop --waiters 40',
    'zero-40-default': 'zero --burst stop --waiters 40 --geometry default', 'nopress': 'nopress',
    **{f'strand-{c}{suffix}': f'strand --cause {c}{args}' for c, controls in (
        ('none', 1), ('retire', 1), ('reset', 1), ('reuse', 1), ('refuse', 1), ('refuse_long', 0))
       for suffix, args in (('', ''), ('-control', ' --pressure off'))[:1 + controls]},
    'strand-refuse_long-20ms': 'strand --cause refuse_long --refuse-ms 20',
    'strand-refuse_long-300ms': 'strand --cause refuse_long --refuse-ms 300 --tick 250ms --bound 100',
    'strand-refuse_long-submit': 'strand --cause refuse_long --refusal submit --refuse-ms 2500',
    # #185: a relay that waits for zl4 longer than idle_timeout is not idle.
    'outlast': 'outlast', 'outlast-control': 'outlast --pressure off', 'stuck': 'stuck',
    'trickle': 'trickle',
}
# The refusals under a 2 s tick are red on 1f48e6f: each lap of one spent a
# waiter's turn, and only the tick brought it back (#183).
# cell_budget_lane.sh's `all` rows and #182's stream rows. Without the budget
# a busy bulk cell starves the protected listener: those rows are
# counterexamples, which must violate the requirement (BUDGET_NEGATIVES).
BUDGET_ROWS = {
    **{f'{name}-{b}': f'{args} --budget {b}' for b in ('on', 'off') for name, args in {
        'isolate1': 'isolate --busy 1', 'isolate2': 'isolate --busy 2',
        'reserve-shared': 'reserve --busy 2 --bulk-cell shared',
        'reserve-enforced': 'reserve --busy 2 --bulk-cell enforced',
        'empty-flow': 'empty --busy 1 --flows 1', 'empty-cell': 'empty --busy 2 --flows 2', 'up': 'up --busy 1',
        'isolate2-w2': 'isolate --busy 2 --flows 8 --offer 160 --workers 2',
        'flows-w2': 'flows --workers 2', 'rollback': 'rollback', 'retire': 'retire'}.items()},
    'first-on': 'isolate --busy 2 --first', 'mixed-bytes-on': 'bytes',
    'isolate2-stream': 'isolate --busy 2 --stream 1000',
    'reserve-shared-stream': 'reserve --busy 2 --bulk-cell shared --stream 1000',
    'empty-listener-on': 'empty --busy 1 --flows 2 --listener-pending 10',
    'empty-listener-cell-on': 'empty --busy 2 --flows 2 --listener-pending 10',
    'rollback-w2-on': 'rollback --workers 2', 'rollback-control': 'rollback --connects allowed',
    'up-stream': 'up --stream 1000', 'w2-stream': 'isolate --busy 2 --workers 2 --flows 8 --offer 160 --stream 1000',
}
BUDGET_NEGATIVES = 'isolate1-off isolate2-off reserve-shared-off reserve-enforced-off up-off isolate2-w2-off'.split()
# The rows of #173 and #187 that need the movement adapter: ORDER-RANGE, and
# for a move the free ports and the phase of B's check.
RECOVERY_PAIRS = [f'{o}-{r}' for r in ('small', 'actual') for o in ('AB', 'BA')]
RECOVERY_ROWS = [f'move-{p}-{n}-{phase}' for p in RECOVERY_PAIRS for n in (1, 2, 3) for phase in ('probe', 'gap')] + [
    f'{k}-{p}' for k, ps in (('short', RECOVERY_PAIRS), ('simul', RECOVERY_PAIRS), ('ingress', ('AB-small', 'BA-actual')),
                             ('rollback', ('AB-small', 'BA-actual')), ('families', ('AB-small', 'BA-actual'))) for p in ps]
# Rows that must fail, and by which check: no reservation, and a planted fault.
RECOVERY_NEGATIVES = {**{f'unfunded-{p}': 'moved.at_the_live_backend_once' for p in RECOVERY_PAIRS},
                      **{f'silent-{p}': 'probes.no_gap_unaccounted' for p in ('AB-small', 'BA-actual')}}
RETIRING_ROWS = [f'repeat:{r}' for r in (
    'control:spare=1:variant=fresh:rate=256', 'control:spare=2:variant=fresh:rate=256', 'capped:spare=1:variant=fresh:rate=256',
    'capped:spare=2:variant=fresh:rate=256', 'capped:spare=2:variant=standard:rate=256', 'capped:spare=2:variant=quiet:rate=256',
    'control:spare=2:variant=quiet:rate=256', 'capped:spare=2:variant=standard:rate=0', 'control:spare=2:variant=standard:rate=0')] + [
    f'simul:{m}:order={o}-first' for m in ('control', 'capped') for o in (0, 1)]
# #185's acceptance, in the order of its contract
# (docs/research/2026-12-22-issue185-contract.md): five repetitions of every
# load in both geometries, each time from another place in the list. The rows
# without the profile must fail their quiet bound, and only that.
SUSTAIN = [f'{g}-{n}' for g in ('constrained', 'default') for n in ('quiet', 'one', 'two', 'two-off', 'retired', 'tcp')]
SUSTAIN_ROWS = {f'{i}#{r}': f"sustain --geometry {i.split('-')[0]} --load {i.split('-')[1]} --budget {'off' if i.endswith('off') else 'on'}"
                for r in range(5) for i in SUSTAIN[2 * r:] + SUSTAIN[:2 * r]}
# The same with a fault planted, once each after them, and the rule that must
# fail for it.
SUSTAIN_FAULTS = {'constrained-one-cut#0': 'busy_whole_and_once', 'constrained-one-strand#0': 'every_busy_flow_exchanges'}
SUSTAIN_ROWS |= {i: f"sustain --geometry constrained --load one --plant {i.split('-')[2].removesuffix('#0')}" for i in SUSTAIN_FAULTS}
RETIREMENT = '''idle traffic window refuse delay withhold window_long short short_control short_starved held
    held_early held_closed'''.split()
OWNERSHIP = 'mixed-FU mixed-UF wait-FU wait-UF precede-listener precede-stats precede-both stats-emfile'.split()
PLANTS = 'clean truncate wrong-source wrong-recipient duplicate foreign drop-counted prefix-request'.split()
# policy_update.py's own controlled faults: the case, and what the judged row
# must say, so that a fault caught for another reason does not count.
POLICY_FAULTS = {
    'vip_spoof': ('rollback_cohorts', r'post_a\.during_b_outage\.udp_from_vip'),
    'unrecorded': ('rollback_cohorts', r'old_a\.end\.udp_each_payload_once_at_peer'),
    'stray_stream': ('rollback_cohorts', r'old_a\.end\.tcp_stream_exact_at_peer'),
    'direction_swap': ('rollback_cohorts', r'b_outage\.no_other_error_moved'),
    'late_extra_receipt': ('rollback_cohorts', r'final\.end\.udp_receipts_exact'),
    'driver_error': ('rollback_cohorts', r'MetricsEvidence'),
    'peer_thread_error': ('rollback_late', r'observer thread raised'),
    'status_contradicts': ('socket_exists', r'driver status 1'),
    'extra_row': ('socket_exists', r'2 output lines'),
}
# The same of `together`, its one run of all of #167's groups: a fault for
# each group, in their order there.
TOGETHER_FAULTS = {f: ('together', reason) for f, reason in {
    'port_left': r'admission\.every_new_flow_refused', 'no_outage': r'health\.outage_seen',
    'worked_twice': r'movement\.under_the_limit', 'second_serves': r'startup\.second_start_refused',
    'update_withheld': r'updates\.to_b', 'no_overload': r'isolation\.dropped_for_want_of_room',
    'cut_reply': r'wire\.busy_replies_whole', 'squatter': r'shutdown\.successor_serves',
    'other_digest': r'evidence\.image_is_the_named_binary'}.items()}
SELFTESTS = 'aux_startup endpoint_claim health_judge policy_update selector_state staged_start stats_endpoint wire_verdict'
JUDGED_RUNNERS = '''plan_wire endpoint_claim staged_start cell_wire listener_withdrawal aux_startup stats_endpoint stop_deadline
    policy_update policy_send_refusal lifecycle_receipts config_range selector_state runner_check health_evidence health_turns
    control_capacity control_retirement udp_accounting udp_local_refusals udp_source_exhaustion
    udp_admission_pressure udp_early_datagram udp_port_stranger udp_port_reuse relay_end udp_retiring
    udp_move_transactional udp_move_refusals recovery_capacity udp_reply_identity udp_blocked cell_budget credit udp_retention'''
ADAPTER_PATCH = 'docs/research/data/2026-12-22-issue172-tip/movement-test-adapter.diff'
# Rows the adapters below make themselves, and those of drivers that have no
# judging runner to declare theirs.
CHECKS_ONLY = wv.Shape()
POLICY_FAULT_ROW = wv.Shape(fields='policy_case said')
COUNTEREXAMPLE_ROW = wv.Shape(fields='kernel boot_id sha256 version said tries')
OWNERSHIP_ROW = wv.Shape(fields='''uid net pid exit stop_ms fds limit warm pressure silent_before silent_after
    held_at_start held_after listener_pids stats_pids metrics_start metrics_after check_sources relays cpu_s
    busiest_thread_s window_s answer_after_release_ms queued_at_stop''')
LEDGER_ROW = wv.Shape(fields='phases records kernel boot_id sha256 version arch')
PLANT_ROW = wv.Shape(fields='rc want_rc reason_seen control_ok failing_checks')
PKTINFO_ROW = wv.Shape(fields='address denied check_only proxy_status log')

SUITES = {
    # Planted negatives. A driver that crashes, prints nothing, two rows or a
    # contradicted pass must fail its runner; and a wrong peer observation
    # must fail its case, for that reason; and the product with its budget
    # off must starve the listener the budget protects. They run first:
    # without them the passes below would mean little.
    'negative_driver_outputs': Suite(
        'verdict_mutations.py wire_verdict.py', JUDGED_RUNNERS,
        [(None, ['python3', '-IB', 'test/wire/verdict_mutations.py', 'test/wire', '@OUT@/run/table'], {})],
        adapter='mutations', shape=CHECKS_ONLY, minutes=12),
    'negative_policy_faults': faults(POLICY_FAULTS, minutes=8),
    'negative_together': faults(TOGETHER_FAULTS, minutes=6),
    'negative_cell_budget_off': budget(BUDGET_NEGATIVES, '@OUT@/judged.jsonl', adapter='counterexamples',
                                       shape=COUNTEREXAMPLE_ROW, minutes=8, fails=True),
    'driver_selftests': Suite(
        '', SELFTESTS, [(d, in_netns(120, '', f'test/wire/{d}.py', '--selftest'), {}) for d in SELFTESTS.split()],
        adapter='status_only', shape=CHECKS_ONLY, minutes=6),

    'plan_wire': runner('plan_wire.sh', '''dual_tcp dual_udp dup_tcp dup_udp mapped_tcp scope_v6_tcp stats_tcp
        steer_affinity_off steer_too_many steer_udp_only udp_proxy_protocol wild6_tcp wild_tcp wild_udp cross_proto
        disjoint_tcp disjoint_v6 mapped_disjoint other_port stats_other_port steer_ok plan_only optional_kernel deadline
        deadline_default health_rise health_rise_default rr_weights'''),
    'endpoint_claim': runner('endpoint_claim.sh', '''alias_mapped alias_scoped6 alias_specific_over_wild alias_wild4
        alias_wild6 conservative_other_addr same_port_udp same_port_tcp stats_port final_claim_fails other_port cross_proto
        simultaneous withdrawal residual_socket residual_transparent limit_after_start'''),
    'staged_start': runner('staged_start.sh', '''fixed_partial_init fixed_partial_spawn steer_attach_refused steer_unpinned
        steer_worker_init_failed valid partial_spawn incumbent fixed_full incumbent_signal receipt signal_staging
        degraded_init''',
                           minutes=12),
    'aux_startup': runner('aux_startup.sh', '''valid stats_taken stats_absent stats_denied signals_refused thread_spawn
        transparent tuning_denied decision_poll_fault decision_poll_unreadable decision_poll_eintr signal_staged
        signal_at_probe signals_wait_refused signals_wait_fault health_connect_denied start_time''',
                          driver='aux_startup.py'),
    'stats_endpoint': runner('aux_startup.sh', '''port_zero timeouts_refused silent_stop accept_retry client_io_failure
        client_io_after client_io_eof client_io_eintr accept_denied accept_short accept_early client_io_readback
        client_io_reply''', driver='stats_endpoint.py'),
    'stop_deadline': runner('stop_deadline.sh', '''health_groups stop_during_polling silent_metrics idle_workers
        mixed_flows forced_close refused_submission withheld_submission delayed_completion worker_stopped
        cut_not_postponed default_deadline worker_asleep main_stopped main_and_worker_stopped pid1_main_stopped pid1_cut_and_clean main_stopped_later
        main_asleep main_cannot_poll health_thread_stopped stats_thread_stopped blocked_replies
        blocked_and_stopped ring_failure staged_worker_never_ready staged_one_of_two staged_settles
        staged_stop_taken timers_refused borrowed_clean borrowed_cut cut_with_stalled_log other_signals restart_time
        live_incumbent foreign_socket foreign_socket_no_wait foreign_socket_leaves stop_while_waiting
        refused_values release_lag_2000 release_lag_8000''', minutes=15),
    'config_range': runner('config_range.sh', 'check_and_start update_refused'),
    'lifecycle_receipts': runner('lifecycle_receipts.sh', '''stalled_activation stalled_stop stalled_update
        stalled_then_read log_err_receipts log_err_refused log_err_partial overflow_pipe overflow_socket control_pipe
        control_socket partial_init_stalled statx_refused reopen_refused first_scrape_counts upstream_tuning
        upstream_refused clamped_refused'''),
    'policy_update': runner('policy_update.sh', '''restart_counterexample identical a_to_b rejected health_delay
        socket_exists cli_exclusive unrelated_rr_state hash_weights memory_churn client_bounded socket_dir_untrusted
        rollback_cohorts held_retirement rollback_late identical_traffic rejected_traffic held_borrow'''),
    # #193: the nine groups of #167 in one run of one process.
    'together': Suite('policy_update.sh policy_update.py', 'together', [
        (None, ['bash', 'test/wire/policy_update.sh', '@BIN@', '@OUT@/run', '@LABEL@', 'together'], {})], minutes=3),
    'policy_send_refusal': runner('policy_send_refusal.sh', 'send_refusal', lists=False),
    'selector_state': runner('selector_state.sh', 'excluded_health dormant_weights fail_open_publication concurrent_flip'),
    'cell_wire': runner('cell_wire.sh', '''cells_serve default_cell cells_scopes cells_ephemeral cells_capacity
        cells_with_health caps_bound_nothing caps_leave_nothing deadline_impossible dup_cell empty_cell guarantee_enforced implicit_shed min_over_max
        minima_over_capacity overload_unapproved recovery_move refuse_new_shed reserve_implicit reserve_nonconsenting
        reserved_default two_cells undefined_cell deadline_declared deadline_unknown receipts_slots receipts_nofile
        receipts_ports receipts_blind receipts_aux'''),
    'listener_withdrawal': runner('listener_withdrawal.sh', '''borrow_mptcp borrow_v6only borrow_dual borrow_v6_bound
        inherit_control own_stray own_withdraw borrow_idle borrow_active borrow_refused borrow_fatal borrow_claimed
        borrow_late_failure borrow_mismatch borrow_udp borrow_unreadable_so_type borrow_unreadable_so_domain
        borrow_unreadable_so_protocol borrow_unreadable_so_acceptconn borrow_unreadable_ipv6_v6only
        borrow_unreadable_tcp_nodelay borrow_cloexec_refused'''),
    'runner_check': Suite('runner_check.sh plan_wire.py', 'pick pick-pinned reuse orphan', [
        (i, ['bash', 'test/wire/runner_check.sh', '@BIN@', 'test/wire/plan_wire.py', '@OUT@/run', i, case, *extra],
         {'WATCHDOG': '300'})
        for i, case, extra in (('pick', 'pick', []), ('pick-pinned', 'pick', ['--cpu', '@LASTCPU@']),
                               ('reuse', 'reuse', []), ('orphan', 'orphan', []))], ident='label', minutes=12),

    'health_evidence': runner('run-health-evidence.sh', 'evidence-ABC evidence-CBA descriptors-AB sendres-AB denied-AB',
                              lists=False, labelled=False, own='scenario order'),
    'health_turns': runner('run-health-turns.sh', '''many-fwd-BQ many-rev-QB scarce-fwd-BQ scarce-rev-BQ stop-fwd-BQ
        stop-fwd-QB stop-rev-B late-fwd-BQ cutoff-fwd-BQ paused-fwd-BQ greeting-fwd-BQ''', lists=False, labelled=False,
                           own='scenario servers listeners'),
    'control_capacity': runner('control_capacity.sh', ' '.join(
        [f'{s}-{o}-{r}-{m}' for r in ('small', 'actual') for o in ('AB', 'BA')
         for s, m in (('saturate', 'funded'), ('saturate', 'unfunded'), ('shortfall', 'funded'))]
        + ['saturate-AB-small-enforced', 'saturate-BA-actual-enforced']), lists=False, labelled=False, minutes=15,
                               own='scenario order range mode'),
    'control_ownership': Suite('control_ownership.py', ' '.join(OWNERSHIP), [
        (r, in_netns(20, '40000 40031', 'test/wire/control_ownership.py', '@BIN@', r, '@OUT@', script=NETNS_ARG), {})
        for r in OWNERSHIP], adapter='ownership', ident='row', shape=OWNERSHIP_ROW),
    'control_retirement': Suite('control_retirement.sh', ' '.join(f'{c}#{n}' for n in range(3) for c in RETIREMENT), [
        (None, ['bash', 'test/wire/control_retirement.sh', '@BIN@', '--cases', ','.join(RETIREMENT), '--rounds', '3'],
         {'WATCHDOG': '780'})], adapter='retirement', ident='id', own='round', minutes=14, lists='control_retirement.py'),

    'udp_source_exhaustion': appended('udp_source_exhaustion.sh', [('small', ['@BIN@', ROWS, 'small']),
                                                                  ('actual', ['@BIN@', ROWS, 'actual'])],
                                      rows='small-retry-first small-fresh-first actual-retry-first actual-fresh-first',
                                      own='order width',
                                      minutes=15),
    'udp_admission_pressure': runner('udp_admission_pressure.sh', '''held_small held_actual own_actual split_actual
        workers2_actual churn_small churn_actual churn_block_actual tcp_half_actual tcp_held_actual tcp_conns_actual
        control contended''', minutes=15),
    'udp_early_datagram': runner('udp_early_datagram.sh', 'stranger connected submitted empty_first many dry bound at_once'),
    'udp_port_stranger': runner('udp_port_stranger.sh', 'bound wildcard six'),
    'udp_port_reuse': runner('udp_port_reuse.sh', 'late silent distance restart killed beside heard-stop heard-cut heard-kill untrusted untrusted_wait cell stop'),
    'relay_end': runner('relay_end.sh', '''abort_held-down abort_held-up abort_unread-down abort_unread-up abort_empty-down
        abort_empty-up abort_reader-down abort_reader-up drain_held-down drain_held-up
        half_close_off-down half_close_off-up half_close_race-down half_close_race-up
        cancel_missed-down cancel_missed-up stalled_tcp-down stalled_tcp-up stalled_udp-down
        stalled_udp-up stalled_crowd-tcp stalled_crowd-udp stalled_drain stalled_grace-held
        stalled_grace-arrived fin_abort-down fin_abort-up fin_held-down fin_held-up
        idle_held-down idle_held-up drain_empty idle_empty half_close_off_empty''', minutes=8),
    'udp_local_refusals': appended('udp_local_refusals.sh', [('udp_local_refusals', ['@BIN@', ROWS])]),
    'udp_accounting': appended('udp_accounting.sh', [(c, ['@BIN@', ROWS, c]) for c in (
        'cohort', 'fail_up', 'fail_down', 'unreachable', 'local_connect', 'delayed', 'kernel', 'unknown')], readings=True),
    # The product moves no flow, so #172's driver runs its pinned mode: its
    # move cases need the movement adapter (`adapter_moves`).
    'udp_move_pinned': appended('udp_move_transactional.sh', [('pinned', ['@BIN@', ROWS, '--wildcard', '--pinned'])],
                                rows='full-first nonfull-first', own='order', readings=True),
    # #187's: a binding also retires without a move. Its rows repeat:* and
    # simul:* need the movement adapter too (`adapter_retiring`).
    'udp_retiring': appended('udp_retiring.sh', [('all', ['@BIN@', ROWS])], rows='pinned:control pinned:control:hold=0',
                             lists='udp_retiring.py'),
    # The product refuses `min_moves` for the same reason (#173).
    'recovery_refused': appended('recovery_capacity.sh', [('product', ['@BIN@', ROWS])], lists='recovery_capacity.py'),
    'udp_reply_identity': Suite('udp_reply_identity.sh', 'udp_reply_identity', [
        (None, ['bash', 'test/wire/udp_reply_identity.sh', '@BIN@', '@OUT@/ledger.jsonl', '--expect-sha256', '@SHA@',
                '--label', '@LABEL@'], {'GATE_TMP': '@OUT@/tmp'})], adapter='ledger', shape=LEDGER_ROW, minutes=17),
    'udp_reply_identity_controls': Suite('udp_reply_identity_selftest.py udp_reply_identity_reference.py', ' '.join(PLANTS), [
        (None, ['python3', 'test/wire/udp_reply_identity_selftest.py', '@OUT@/work'], {})],
        adapter='plants', ident='plant', shape=PLANT_ROW, minutes=20),
    'udp_blocked': appended('udp_blocked.sh', [('all', ['@BIN@', ROWS])], rows='release release_up expire stop cutoff cutoff_control',
                            lists='udp_blocked.py'),
    'udp_pktinfo_required': Suite('udp_pktinfo_required.py', ' '.join(
        f'{a}/{o}/{c}' for a, opts in (('0.0.0.0', ('IP_PKTINFO',)),
                                       ('[::]', ('IP_PKTINFO', 'IPV6_RECVPKTINFO', 'IP_FREEBIND')),
                                       ('[::ffff:0.0.0.0]', ('IP_PKTINFO', 'IPV6_RECVPKTINFO', 'IP_FREEBIND')))
        for o in opts for c in ('check', 'start')), [
        (None, in_netns(90, '', 'test/wire/udp_pktinfo_required.py', '@BIN@'), {})], adapter='pktinfo', ident='id',
        shape=PKTINFO_ROW),

    'cell_budget': budget([i for i in BUDGET_ROWS if i not in BUDGET_NEGATIVES], ROWS, minutes=15),
    # Timed rows, for an arm64 laboratory guest: no condition of this lane.
    'cell_sustain': appended('cell_budget.sh', [(i, ['@OUT@/judged.jsonl', '@BIN@', *a.split(), '--label', i])
                                                for i, a in SUSTAIN_ROWS.items()], own='scenario', adapter='sustain', fails=True,
                             minutes=45, lab=True, again=True),
    'credit': Suite('../../bench/wire/credit.sh', ' '.join(CREDIT_ROWS), [
        (i, ['bash', 'bench/wire/credit.sh', ROWS, '@BIN@', *a.split(), '--label', i], {})
        for i, a in CREDIT_ROWS.items()], ident='label', own='scenario', minutes=12),

    # Moves. The product makes none: these need #172's labelled adapter build
    # (docs/research/data/2026-12-22-issue172-tip/) and are run by name with
    # its --lab-suffix, `together` beside them.
    'adapter_moves': appended('udp_move_transactional.sh', [('moves', ['@BIN@', ROWS, '--wildcard', 'full-first', 'nonfull-first',
                                                                       'connect-failure'])],
                              rows='full-first nonfull-first connect-failure', own='order', lab=True, readings=True),
    'adapter_refusals': appended('udp_move_refusals.sh', [('refusals', ['@BIN@', ROWS])],
                                 rows='socket memory descriptors submission pending', lab=True),
    # #173's moves on a reservation, and the same without one, which must fail.
    'adapter_recovery': appended('recovery_capacity.sh', [('moves', ['@BIN@', ROWS, *RECOVERY_ROWS])], rows=' '.join(RECOVERY_ROWS),
                                 lists='recovery_capacity.py --list-adapter', minutes=20, lab=True),
    'negative_adapter_recovery': appended('recovery_capacity.sh', [(i, ['@BIN@', '@OUT@/judged.jsonl', i]) for i in RECOVERY_NEGATIVES],
                                          adapter='unfunded', shape=POLICY_FAULT_ROW, fails=True, lab=True),
    # #187's bindings retired by a move.
    'adapter_retiring': appended('udp_retiring.sh', [('moves', ['@BIN@', ROWS, *RETIRING_ROWS])], rows=' '.join(RETIRING_ROWS),
                                 lists='udp_retiring.py --list-adapter', minutes=20, lab=True),
}

# Runners that are not a suite of this lane, and why.
EXCLUDED = {
    'lo_steer.sh': 'no runner: what the runners with a qdisc on lo call to keep a socket on one CPU',
    'cell_budget_lane.sh': 'builds its own binary; its rows are suite cell_budget',
    'cell_budget_regress.sh': 'a lab wrapper of suites already here',
    'udp_retention.sh': "#184's comparison of retention designs: needs its patched arms",
    'udp_retention_lane.sh': "#184's comparison of retention designs: needs its patched arms",
    'udp_matched_cost.sh': "one step of #184's matched-cost lanes, in its own systemd scope; not a suite",
    'udp_matched_cost_lane.sh': "#184's matched-cost lane, contract v1: a 45-minute cost comparison with patched arms",
    'udp_matched_cost_lane_v2.sh': "#184's matched-cost lane, contract v2: as v1",
    'udp_matched_cost_lane_v3.sh': "#184's matched-cost lane, contracts v3 and v4: as v1",
    'udp_matched_cost_build_v4.sh': "builds the three binaries of #184's matched-cost lane, two of them patched",
}


# ---------------------------------------------------------------------------
# Drivers without a judging runner: their output becomes rows of the same kind
# ---------------------------------------------------------------------------

def parsed(raw):
    """The JSON objects among the lines of `raw`; a line that starts like one
    and is not raises."""
    return [wv.loads(ln) for ln in raw.splitlines() if ln.startswith('{')]


def judged(row, ident, rc, shape, checks=None):
    """`row`, of a driver whose exit status is its outcome, as wire_verdict.py
    judges it; checks read from its fields if it states none."""
    row = dict(row, verdict='pass' if rc == 0 else 'fail')
    if checks is not None:
        row['checks'] = checks
    return wv.judge_obj(row, ident, '', rc, shape)


def adapt_mutations(steps, out):
    rows = {}
    for ln in (out / 'run/table/results.jsonl').read_text().splitlines():
        r = wv.loads(ln)
        rows.setdefault(r['runner'], {})[r['mutation']] = r['outcome'] == 'ok'
    shutil.rmtree(out / 'run/table/scratch', ignore_errors=True)
    # A table that lost its passing control or its crash rows proves nothing.
    need = ({'good', 'status_124'}, 8)
    return [judged(dict(case=k, checks=dict(v, table_whole=need[0] <= set(v) and len(v) >= need[1])), {'case': k},
                   steps[0]['rc'], CHECKS_ONLY) for k, v in rows.items()]


def adapt_policy_faults(steps, out):
    rows = []
    for st in steps:
        case, reason = (POLICY_FAULTS | TOGETHER_FAULTS)[st['id']]
        path = out / 'run' / st['id'] / 'rows.jsonl'
        got = [wv.loads(ln) for ln in path.read_text().splitlines()] if path.exists() else []
        said = ' '.join([str(got[0].get('error') or '')] + [str(x) for x in got[0].get('failed') or []]) if got else ''
        checks = dict(one_row=len(got) == 1, runner_failed=st['rc'] == 1,
                      not_a_pass=bool(got) and got[0].get('verdict') in ('fail', 'error'),
                      for_the_planted_reason=bool(re.search(reason, said)))
        rows.append(judged(dict(case=st['id'], policy_case=case, said=said[:600], checks=checks), {'case': st['id']},
                           0 if all(checks.values()) else 1, POLICY_FAULT_ROW))
    return rows


def adapt_counterexamples(steps, out):
    path = out / 'judged.jsonl'
    got = {r.get('label'): r for r in parsed(path.read_text())} if path.exists() else {}
    rows = []
    for st in steps:
        r = got.get(st['id'], {})
        checks = dict(one_row=bool(r), counterexample=r.get('role') == 'counterexample',
                      violated=st['rc'] == r.get('driver_rc') == 1 and r.get('verdict') == 'fail',
                      for_the_planted_reason=any('quiet listener 0/12 before relief' in v for v in r.get('violations') or []))
        rows.append(judged(dict({k: r.get(k) for k in ('kernel', 'boot_id', 'sha256', 'version', 'tries')}, case=st['id'], checks=checks,
                                said=r.get('violations')), {'case': st['id']}, 0 if all(checks.values()) else 1, COUNTEREXAMPLE_ROW))
    return rows


def adapt_unfunded(steps, out):
    path = out / 'judged.jsonl'
    got = {r.get('case'): r for r in parsed(path.read_text())} if path.exists() else {}
    rows = []
    for st in steps:
        r = got.get(st['id'], {})
        said = ' '.join(r.get('failed') or [])
        why = 'for_want_of_the_reservation' if st['id'].startswith('unfunded') else 'for_the_planted_reason'
        checks = {'one_row': bool(r), 'runner_failed': st['rc'] == 1, 'not_a_pass': r.get('verdict') == 'fail' and r.get('driver_rc') == 1,
                  why: RECOVERY_NEGATIVES[st['id']] in (r.get('failed') or [])}
        rows.append(judged(dict(case=st['id'], said=said, checks=checks), {'case': st['id']}, 0 if all(checks.values()) else 1, POLICY_FAULT_ROW))
    return rows


# Attempts. A row of cell_sustain that is invalid runs again after the list,
# ATTEMPTS times in all, labelled @2, @3 ...; judged.jsonl keeps every one
# (docs/research/2026-12-22-issue185-contract.md, "What makes a row invalid").
# An invalid attempt says nothing about time, but it is read for what no
# lateness of the driver can cause. If it shows that, it is the row.
ATTEMPTS = 5
NOT_BY_LATENESS = ('protected_udp_whole_and_once', 'protected_tcp_exact_both_ways', 'no_unexpected_counters', 'io_errors_are_failed_sends',
                   'busy_whole_and_once', 'stuck_tcp_exact_both_ways')
CUT_OFF = 'damaged|ConnectionResetError|ConnectionAbortedError|ConnectionRefusedError|BrokenPipeError|EOFError'


def attempt_of(label):
    """('constrained-tcp#2', 3) of 'constrained-tcp#2@3'."""
    row, at, n = str(label).partition('@')
    return row, int(n) if n.isdigit() else 1 if not at else 0


def beyond_lateness(r):
    """What an invalid attempt shows that its driver's lateness, or any other
    reason for calling it invalid, cannot have caused, or does not say."""
    label, checks = attempt_of(r.get('label'))[0], r.get('checks') or {}
    said = {v.partition(':')[0]: v for v in r.get('violations') or []}
    out = [said.get(k, k) for k in NOT_BY_LATENESS if checks.get(k, True) is not True and k != SUSTAIN_FAULTS.get(label)]
    busy = r.get('busy_service') or {}
    # Of a planted cut only the empty replies are the plant's.
    out += [f'busy replies: {busy["wrong"][:3]} wrong'] if busy.get('wrong') else []
    out += [f'busy replies: {n} twice' for n in [(r.get('ledger') or {}).get('twice')] if n]
    out += [f'exchanges: {n} answered twice' for n in [(busy.get('exchange') or {}).get('twice')] if n]
    why, crashed = str(r.get('invalid') or ''), str(r.get('invalid')).startswith('assertion: ')
    if r.get('ended') is not None:
        out.append(f'zl4 ended by itself with status {r["ended"]}')
    elif r.get('exit') not in ((0, 3, None) if crashed else (0, None)):  # 3: its driver gave up with work still pending
        out.append(f'zl4 ended with status {r["exit"]}')
    if crashed:
        out += [f'a connection or a message was cut: {x}' for x in re.findall(f'(?:{CUT_OFF})[^\\\\"\']*', why)[-1:]]
        return out
    if not any(k.startswith('precondition.') and v is not True for k, v in checks.items()):
        return out + [f'invalid for no reason of the contract: {why[:200]}']
    load = label.split('#')[0].split('-')[1:2]
    read = NOT_BY_LATENESS[:4] + ('proxy_exit_0',) + NOT_BY_LATENESS[4:5] * (load != ['quiet']) + NOT_BY_LATENESS[5:] * (load == ['tcp'])
    return out + [f'it does not say whether {k}' for k in read if k not in checks]


def attempts_in(out):
    """{row: its attempts, in the order they ran} of judged.jsonl."""
    path, rows = out / 'judged.jsonl', {}
    for r in parsed(path.read_text()) if path.exists() else []:
        rows.setdefault(attempt_of(r.get('label'))[0], []).append(r)
    return rows


def attempt_problems(s, out, rcs, ident):
    """Where a suite's kept attempts are not the ones it made, five at most,
    each on this machine and binary, or its rows not what they give."""
    bad, kept = [], attempts_in(out)
    for label, rows in kept.items():
        if [r['label'] for r in rows] != [label + (f'@{n}' if n > 1 else '') for n in range(1, len(rows) + 1)] or len(rows) > ATTEMPTS:
            bad.append(f'{label}: attempts {", ".join(r["label"] for r in rows)}, want each once, in order, {ATTEMPTS} at most')
        for r in rows[:-1]:
            if not r.get('invalid') or r.get('verdict') != 'error':
                bad.append(f'{r["label"]}: another attempt followed one that was not invalid')
        bad += [f'{r["label"]}: ran with {k} {v[:120]}, not {ident[k]}' for r in rows for k, v in attested(r) if v != ident[k]]
    made = {r['label']: r.get('driver_rc') for rows in kept.values() for r in rows}
    bad += [f'{k}: the attempt that exited {rc} is not kept as such' for k, rc in rcs.items() if made.get(k) != rc]
    bad += [f'{k}: an attempt that this run did not make' for k in made if k not in rcs]
    try:
        rows = [wv.loads(ln) for ln in (out / 'run/rows.jsonl').read_text().splitlines()]
        if rows != [json.loads(json.dumps(r, default=str)) for r in globals()[f'adapt_{s.adapter}']([], out)]:
            bad.append('rows.jsonl is not what the attempts give')
    except (OSError, wv.Malformed):
        pass  # said already
    return bad


def attempts_said(out):
    """How many attempts the rows took, for beside the verdict."""
    took = {label: len(rows) for label, rows in attempts_in(out).items()}
    more = ', '.join(f'{label} {n}' for label, n in took.items() if n > 1)
    return f'{len(took)} rows in {sum(took.values())} attempts' + (f'; more than one: {more}' if more else '')


def adapt_sustain(steps, out):
    """Of each row the attempt that counts: the first that is valid or shows
    what lateness cannot cause, or the last. As it is, but for those without
    the profile: a pass is one that failed its quiet bound and nothing else.
    One with a fault planted passes if it failed the rule the fault is for."""
    rows = []
    for label, tried in attempts_in(out).items():
        r = next((r for r in tried if not r.get('invalid') or beyond_lateness(r)), tried[-1])
        r.update(label=label, case=label, attempts=len(tried))
        if r.get('invalid') and (shown := beyond_lateness(r)):
            r.update(verdict='fail', violations=[f'in an invalid attempt: {x}' for x in shown])
        rows.append(r)
    for n, r in enumerate(rows):
        if r.get('invalid') and r['verdict'] == 'fail':
            continue
        said, fault = r.get('violations') or [], SUSTAIN_FAULTS.get(r['label'])
        if '-off#' not in r['label'] and not fault:
            continue
        # What it was to show is asked of an attempt that is valid; of another, that it is not says it all.
        unasked = bool(r.get('invalid'))
        checks = dict(valid=not unasked, violated=unasked or r.get('driver_rc') == 1 and r.get('verdict') == 'fail')
        if fault:
            checks['for_the_planted_reason'] = unasked or bool(r.get('plant')) and any(v.startswith(fault + ':') for v in said)
        else:
            checks |= dict(counterexample=r.get('role') == 'counterexample',
                           only_the_quiet_bound=unasked or bool(said) and all(re.match('protected_(udp|tcp)_(on_time|all_answered):|protected_sockets_dropped_nothing:', v) for v in said))
        rows[n] = judged(dict({k: r.get(k) for k in ('scenario', 'kernel', 'boot_id', 'sha256', 'version', 'attempts')}, case=r['label'],
                              checks=checks), {'case': r['label'], 'scenario': 'sustain'}, 0 if all(checks.values()) else 1, declared('cell_budget.sh'))
        rows[n]['label'] = r['label']
    return rows


def adapt_status_only(steps, out):
    return [judged(dict(case=st['id'], checks={'exit 0': st['rc'] == 0, 'no FAIL line': not re.search(
        r'^FAIL', st['stdout'], re.M), 'has checks': bool(re.search(r'^ok', st['stdout'], re.M))}), {'case': st['id']}, st['rc'],
                   CHECKS_ONLY) for st in steps]


def adapt_ownership(steps, out):
    return [judged(r, {'row': st['id']}, st['rc'], OWNERSHIP_ROW) for st in steps for r in parsed(st['stdout'])]


def adapt_retirement(steps, out):
    st = steps[0]
    # The runner's own status already judged the driver's; the driver's is
    # not visible here, so a failed runner fails the stream.
    rows, verdict, why = wv.judge_stream(st['stdout'], '', st['rc'], RETIREMENT, 3, declared('control_retirement.sh'))
    for r in rows:
        r['id'] = f"{r['case']}#{r['round']}"
        if verdict != 'pass' and r['verdict'] == 'pass':
            r.update(verdict='error', error=f'the stream is not a pass: {why}')
    return rows


def adapt_ledger(steps, out):
    raw = (out / 'ledger.jsonl').read_text() if (out / 'ledger.jsonl').exists() else ''
    row = wv.judge_ledger(raw, '', steps[0]['rc'], ['wire', 'refusal', 'pressure'], declared('udp_reply_identity.sh'))
    ident = next((r for r in parsed(raw) if r.get('kind') == 'identity'), {})
    # A check recorded once per probe is one check here, ok if every record is.
    records, row['checks'] = row.get('checks') or [], {}
    for c in records:
        row['checks'][c['check']] = row['checks'].get(c['check'], True) and c['ok'] is True
    row['records'] = len(records)
    return [dict(row, **{k: ident.get(k) for k in ('kernel', 'boot_id', 'sha256', 'version', 'arch')})]


def adapt_plants(steps, out):
    st = steps[0]
    whole = st['stdout'].splitlines()[-1:] == ['selftest PASS']
    return [judged(r, {'plant': r.get('plant')}, st['rc'], PLANT_ROW, {
        'gate exited as it must': r.get('rc') == r.get('want_rc') == (0 if r.get('plant') == 'clean' else 1),
        'for the planted reason': r.get('reason_seen') is True, 'control_ok': r.get('control_ok') is True,
        'selftest PASS': whole}) for r in parsed(st['stdout'])]


def adapt_pktinfo(steps, out):
    rows = []
    for r in parsed(steps[0]['stdout']):
        check = r.get('check_only') is True
        r['id'] = f"{r.get('address')}/{r.get('denied')}/{'check' if check else 'start'}"
        # zl4's status, and the driver's word on the two: outcomes to the judge.
        r['proxy_status'], ok = r.pop('status', None), r.pop('ok', None)
        rows.append(judged(r, {'id': r['id']}, steps[0]['rc'], PKTINFO_ROW, {
            'documented outcome': ok is True, 'exit status': r['proxy_status'] == (0 if check else 1),
            'refusal named': check or 'setsockopt' in str(r.get('log')),
            'never served': 'workers running' not in str(r.get('log'))}))
    return rows


# ---------------------------------------------------------------------------
# The checks each row must carry
# ---------------------------------------------------------------------------
# CHECKS is made by `checks` and by nothing else. A case has one entry, or one
# for each kernel line, architecture or build on which its checks differ, which
# names that. Repetitions (#0, #1 ...) are one case.

CHECKS = Path(__file__).resolve().parent / 'process-wire-checks.json'
VARIES = 'kernel', 'arch', 'build'


def environment(ident):
    """What a case's checks may depend on, of a lane's identity."""
    return dict(kernel='.'.join(ident['kernel'].split('.')[:2]), arch=ident['arch'],
                build='adapter' if ' TEST-ADAPTER-' in ident['version'] else 'product')


def check_names(s, row):
    """The names of a row's checks, sorted. Where the driver puts what it read
    into them (`readings`), numbers and socket tables are left out."""
    checks = row.get('checks') or {}
    names = [str(k) for k in checks] if isinstance(checks, dict) else [str(c.get('check')) if isinstance(c, dict) else '?' for c in checks]
    if s.readings:
        names = [re.sub(r'\d+', 'N', re.sub(r'\{(\d[^{}]*)?\}', '{..}', n)) for n in names]
    return sorted(names)


def row_id(s, row):
    rid = str(row.get(s.ident)) if isinstance(row, dict) else '?'
    if s.ident == 'case' and rid not in s.rows and str(row.get('label')) in s.rows:
        return str(row['label'])  # cell_budget.sh names its rows by label
    return rid


@functools.cache
def required_checks():
    """{(suite, case): [(where, names)]} of CHECKS."""
    out = {}
    for name, entries in json.loads(CHECKS.read_text())['suites'].items():
        for e in entries:
            for case in e['cases'].split():
                out.setdefault((name, case), []).append((e.get('where', {}), e['checks']))
    return out


def check_difference(name, s, rid, row, ident):
    """How the checks of a passing row are not those its case must carry."""
    env, listed = environment(ident), required_checks().get((name, rid.split('#')[0]), [])
    want = [names for where, names in listed if where.items() <= env.items()]
    if len(want) != 1:
        return f'{CHECKS.name} has {len(want)} lists of checks for it on {" ".join(env.values())}, want 1'
    got, want = collections.Counter(check_names(s, row)), collections.Counter(want[0])
    parts = [f'{what} {len(names)}: ' + '; '.join(n[:120] for n in names[:4]) for what, names in (
        ('lacks', sorted((want - got).elements())), ('has beyond them', sorted((got - want).elements()))) if names]
    return f'not the checks {CHECKS.name} requires: ' + ', and '.join(parts) if parts else None


def lanes_in(paths, work):
    """(directory, identity) of every lane under `paths`, in their order."""
    for n, path in enumerate(paths):
        packed = [path] if path.is_file() else sorted(path.rglob('*.tar.gz'))
        roots = [] if path.is_file() else [path]
        for m, archive in enumerate(packed):
            with tarfile.open(archive) as t:
                if any(x.name.endswith('/identity.json') for x in t):
                    roots.append(work / f'{n}-{m}')
                    t.extractall(roots[-1], filter='data')
        for f in sorted(f for r in roots for f in r.rglob('identity.json')):
            ident = json.loads(f.read_text())
            if {'kernel', 'arch', 'version', 'revision'} <= set(ident) and (f.parent / 'status.jsonl').exists():
                yield f.parent, ident


def made_checks(paths):
    """(the text of CHECKS as the evidence gives it, problems). A lane given
    later replaces what an earlier one of the same environment showed."""
    seen, sources, bad = {}, {}, []
    with tempfile.TemporaryDirectory() as work:
        for lane, ident in lanes_in(paths, Path(work)):
            env, here = tuple(environment(ident).values()), {}
            for name, s in SUITES.items():
                path = lane / name / 'run/rows.jsonl'
                for row in [wv.loads(ln) for ln in path.read_text().splitlines()] if path.exists() else []:
                    rid = row_id(s, row)
                    if rid in s.rows and not row.get('skipped') and rejudged(s, row)[0] == 'pass':
                        here.setdefault((name, rid.split('#')[0]), set()).add(tuple(check_names(s, row)))
            for (name, case), names in here.items():
                if len(names) != 1:
                    bad.append(f'{name}: {case}: {len(names)} different sets of checks in one lane')
                seen.setdefault((name, case), {})[env] = min(names)
                sources[name, case, env] = ident['revision']
    suites = {}
    for name, s in SUITES.items():
        entries = {}
        for case in dict.fromkeys(r.split('#')[0] for r in s.rows):
            by = seen.get((name, case))
            if not by:
                bad.append(f'{name}: {case}: no passing row in this evidence')
                continue
            # The fewest of kernel, architecture and build that tell its lists apart.
            for keys in (k for n in range(len(VARIES) + 1) for k in itertools.combinations(range(len(VARIES)), n)):
                lists = {}
                for env, names in by.items():
                    lists.setdefault(tuple(env[k] for k in keys), set()).add(names)
                if all(len(x) == 1 for x in lists.values()):
                    break
            for values, names in sorted(lists.items()):
                entries.setdefault((tuple(zip((VARIES[k] for k in keys), values)), *names), []).append(case)
        suites[name] = [dict(cases=' '.join(cases), **(dict(where=dict(where)) if where else {}), checks=list(names))
                        for (where, names), cases in entries.items()]
    made = sorted({f'{rev} {" ".join(env)}' for (_, _, env), rev in sources.items()})
    return json.dumps(dict(made_by='process_wire.py checks EVIDENCE...; not by hand', made_from=made, suites=suites), indent=1) + '\n', bad


def checks(paths, compare):
    text, bad = made_checks(paths)
    old = CHECKS.read_text() if CHECKS.exists() else ''
    for b in bad:
        print(f'::error::process-wire checks: {b}')
    if bad:
        return 1
    new, was = json.loads(text), json.loads(old) if old else dict(suites={})
    changed = [n for n in SUITES if new['suites'].get(n) != was['suites'].get(n)] + sorted(set(was['suites']) - set(SUITES))
    print(f'{CHECKS.name}: {len(changed)} suites change{"" if not changed else ": " + ", ".join(changed)}')
    for name, entries in new['suites'].items():
        for e in entries:
            if 'where' in e:
                print(f"  varies: {name}: {e['cases']} on {' '.join(e['where'].values())}: {len(e['checks'])} checks")
    if compare:
        return 1 if changed else 0
    CHECKS.write_text(text)
    return 0


# ---------------------------------------------------------------------------
# A set that is void for the host's load (#193): what it shows all the same
# ---------------------------------------------------------------------------

TIME = Path(__file__).resolve().parent / 'process-wire-time.tsv'
# What shows by itself that zl4 ended or cut a connection, whatever else is red.
ENDED = re.compile(rf'exited -(?!9\b)\d+|signal (?!9\b)\d+|SIG(?:SEGV|ABRT|BUS|ILL|FPE)|panic|{CUT_OFF}')
TIMED_OUT = re.compile(r'\bTimeout(?:Error|Expired)\b|\btimed out\b')
ELSEWHERE = 'the stream is not a pass: rows not a pass: '


@functools.cache
def of_time():
    """(suite, why, a pattern of what it says) of every line of TIME. Only a
    reason to give up may leave something open: a * is what was read."""
    rows = [ln.split('\t') for ln in TIME.read_text().splitlines() if ln and ln[0] != '#']
    return [(suite, why, re.compile('.*'.join(map(re.escape, what.split('*'))) if why == 'gave up' else re.escape(what), re.S)) for suite, why, what in rows]


def about_time(suite, check):
    return any(name == suite and why != 'gave up' and rx.fullmatch(check) for name, why, rx in of_time())


def gave_up_late(suite, said):
    """Whether a driver's reason to give up is one that a busy host alone makes."""
    said = re.sub(r"^(?:precondition: |Precondition: |Precondition\([\"'])", '', said)
    return bool(TIMED_OUT.search(said)) or any(name == suite and why == 'gave up' and rx.match(said) for name, why, rx in of_time())


def shown(name, s, row):
    """(what this red row shows that a busy host alone can do, what it cannot
    do). What the driver said and how zl4 ended are read beside its red checks
    too. A row whose driver gave up has no account: only the reasons in TIME
    are the host's, and any other may be zl4's."""
    checks = row.get('checks') or {}
    each = checks.items() if isinstance(checks, dict) else [(c.get('check'), c) if isinstance(c, dict) else ('?', c) for c in checks]
    red = check_names(s, dict(checks={str(k): 0 for k, c in each if not (c is True or isinstance(c, dict) and c.get('ok') is True)}))
    late, wrong = [k for k in red if about_time(name, k)], [k for k in red if not about_time(name, k)]
    for k in ('exit', 'exit_code', 'proxy_status', 'ended'):
        x = row.get(k)
        if type(x) is int and x < 0 and x != -signal.SIGKILL or isinstance(x, str) and ENDED.search(x):
            wrong.append(f'zl4 ended with status {x}')
    said = [str(row[k]) for k in ('precondition', 'invalid', 'error', 'violations') if row.get(k)]
    if any(x.startswith(ELSEWHERE) for x in said):
        return late or ['no account: another row of its stream failed'], wrong
    broke = [x for x in said if ENDED.search(x)]
    if red:
        return late, wrong + [f'beside them: {x[:300]}' for x in broke]
    why = (said or [rejudged(s, row)[1] or 'it does not say why'])[0]
    (late if gave_up_late(name, why) and not broke else wrong).append(f'no account: {(broke or [why])[0][:300]}')
    return late, wrong


def void_reading(lane):
    """(its red rows by name, what a busy host cannot have done) of a set that
    is void: `lane` is the directory with identity.json."""
    red, wrong = {}, []
    for name, s in SUITES.items():
        path = lane / name / 'run/rows.jsonl'
        if not path.exists():
            continue
        for ln in path.read_text().splitlines():
            row = json.loads(ln)
            if rejudged(s, row)[0] == 'pass':
                continue
            late, bad = shown(name, s, row)
            for what in late + bad:
                red.setdefault((name, what), []).append(row_id(s, row))
            wrong += [f'{name}: {row_id(s, row)}: {x}' for x in bad]
        if s.again:
            for label, tried in attempts_in(lane / name).items():
                wrong += [f'{name}: {r["label"]}: {x}' for r in tried if r.get('invalid') for x in beyond_lateness(r)]
    return [f'{name}: {", ".join(rows)}: {what}' for (name, what), rows in red.items()], list(dict.fromkeys(wrong))


# ---------------------------------------------------------------------------
# plan
# ---------------------------------------------------------------------------

def undefined_names(path):
    """Names `path` reads and nothing in it binds: what breaks a case only
    once it runs, as a merge of two drivers can."""
    tables = [symtable.symtable(path.read_text(), str(path), 'exec')]
    for t in tables:
        tables += t.get_children()
    at = [(t is tables[0], s) for t in tables for s in t.get_symbols()]
    bound = {s.get_name() for top, s in at if (top or s.is_declared_global())
             and (s.is_assigned() or s.is_imported() or s.is_namespace())}
    read = {s.get_name() for top, s in at if s.is_referenced() and (top or s.is_global())}
    return sorted(read - bound - {*dir(builtins), '__file__'})


def tree_problems():
    """What this lane would miss or could not run of the tree as it is."""
    bad = [f'{f.relative_to(ROOT)} reads {n}, which nothing defines'
           for d in (WIRE, CREDIT, ROOT / '.github') for f in sorted(d.glob('*.py')) for n in undefined_names(f)]
    used = {(WIRE / f).resolve() for s in SUITES.values() for f in s.files}
    for f in sorted(used):
        if not f.exists():
            bad.append(f'{f.relative_to(ROOT)} is in a suite but not in the tree')
    for f in sorted([*WIRE.glob('*.sh'), *CREDIT.glob('*.sh')]):
        if f.name != 'wire_verdict.sh' and f.resolve() not in used and f.name not in EXCLUDED:
            bad.append(f'{f.relative_to(ROOT)} is a runner in no suite and not excluded: add it to .github/process_wire.py')
    for name, s in SUITES.items():
        if len(set(s.rows)) != len(s.rows) or not s.rows:
            bad.append(f'suite {name} requires no row, or one twice')
        try:
            s.shape
        except (OSError, ValueError) as e:
            bad.append(f'suite {name} has no shape of a passing row: {e}')
        driver, *how = (s.lists or 'none').split()
        if s.lists and (WIRE / driver).exists():
            got = sp.run([sys.executable, '-IB', str(WIRE / driver), *(how or ['--list'])], capture_output=True, text=True)
            if got.returncode != 0:
                bad.append(f'{s.lists} --list exited {got.returncode}: {got.stderr.strip()[-200:]}')
                continue
            lost = {r.split('#')[0] for r in s.rows} - set(got.stdout.replace(',', ' ').split())
            bad += [f'suite {name} requires {r}, which {s.lists} does not list' for r in sorted(lost)]
    try:
        listed = set(required_checks())
    except (OSError, ValueError, KeyError) as e:
        listed = set()
        bad.append(f'{CHECKS.name} cannot be read: {type(e).__name__}: {e}')
    wanted = {(n, r.split('#')[0]) for n, s in SUITES.items() for r in s.rows}
    bad += [f'{CHECKS.name} has no checks for {n}: {c}: make it again from a lane that ran it' for n, c in sorted(wanted - listed)]
    bad += [f'{CHECKS.name} has checks for {n}: {c}, which no suite requires' for n, c in sorted(listed - wanted)]
    named = {(n, c) for n, entries in json.loads(CHECKS.read_text())['suites'].items() for e in entries for c in e['checks']}
    said = ''.join(f.read_text() for d in (WIRE, CREDIT) for f in sorted(d.glob('*.py'))).replace("\\'", "'")
    for ln in TIME.read_text().splitlines():
        suite, why, what = ln.split('\t') if ln and ln[0] != '#' else (None, None, None)
        if why == 'gave up':
            if suite not in SUITES or not all(x in said for x in what.removeprefix('assertion: ').split('*')):
                bad.append(f'{TIME.name}: {suite}: no driver gives up for: {what}')
        elif suite and (why not in ('time', 'setup') or (suite, what) not in named):
            bad.append(f'{TIME.name}: {suite}: no listed check is {what}')
    # The adapter suites' binary is this source with this patch.
    got = sp.run(['patch', '-p1', '--dry-run', '--force', '-d', str(ROOT), '-i', str(ROOT / ADAPTER_PATCH)], capture_output=True, text=True)
    if got.returncode != 0:
        bad.append(f'{ADAPTER_PATCH} does not apply: ' + '; '.join(ln for ln in got.stdout.splitlines() if 'FAILED' in ln or 'failed' in ln))
    # The guest is the VM lanes' guest: the same steps, their condition aside.
    guest = re.findall(r'^      - name: KVM, QEMU and virtme-ng\n.*?^          ls -l [^\n]*/boot\n',
                       (ROOT / '.github/workflows/test.yml').read_text(), re.M | re.S)
    guest = [g.replace("        if: matrix.kernel != 'runner'\n", '').replace('\n\n', '\n') for g in guest]
    if len(guest) != 2 or guest[0] != guest[1]:
        bad.append("test.yml's Process / Wire lane does not boot its guest with the same steps as the VM lanes")
    for f in ('workflows/test.yml', 'lane.sh'):
        if re.search('--only|--lab-suffix', (ROOT / '.github' / f).read_text()):
            bad.append(f"{f} uses one of the lane's lab options")
    return bad


# ---------------------------------------------------------------------------
# run
# ---------------------------------------------------------------------------

def output(argv):
    try:
        p = sp.run(argv, capture_output=True, text=True, timeout=20, stdin=sp.DEVNULL)
        return p.returncode, (p.stdout + p.stderr).strip()
    except OSError as e:
        return 127, str(e)
    except sp.TimeoutExpired:
        return 124, 'timed out'


def preflight(a):
    """(identity, problems): the binary, the kernel and every tool and
    facility the suites rely on, each missing one named."""
    bad = []
    data = Path(a.binary).read_bytes()
    sha = hashlib.sha256(data).hexdigest()
    machine = ELF_MACHINE.get(int.from_bytes(data[18:20], 'little'), 'unknown') if data[:4] == b'\x7fELF' else 'not ELF'
    kernel, arch = os.uname().release, os.uname().machine
    if sha != a.sha256:
        bad.append(f'digest mismatch: the binary is {sha}, not {a.sha256}')
    if machine != a.arch or arch != a.arch:
        bad.append(f'architecture: the binary is {machine} and the guest {arch}, not {a.arch}')
    if not re.match(re.escape(a.kernel) + r'[-+]', kernel):
        bad.append(f'wrong kernel: booted {kernel}, not {a.kernel}')
    rc, version = output([a.binary, '-V']) if sha == a.sha256 and machine == arch else (1, 'not run')
    if rc != 0 or version != identity_line(a):
        bad.append(f"identity: -V printed '{version[:200]}', not '{identity_line(a)}'")
    if os.getuid() == 0:
        bad.append('the lane runs as root')
    tools = {}
    for argv in TOOLS:
        path = shutil.which(argv[0])
        rc, out = output(argv) if path else (127, 'absent')
        tools[argv[0]] = f'{path}: {out.splitlines()[0] if out else ""}'
        if not path:
            bad.append(f'missing tool: {argv[0]}')
    if sys.version_info < MIN_PYTHON:
        bad.append(f'python {sys.version.split()[0]} is older than {".".join(map(str, MIN_PYTHON))}')
    if shutil.which('strace'):
        rc, out = output(['strace', '-f', '-qq', '-o', '/dev/null', '-e', 'trace=clone', 'true'])
        if rc != 0:
            bad.append(f'strace cannot trace here: {out[-200:]}')
    try:
        ctypes.CDLL('libseccomp.so.2')
    except OSError as e:
        bad.append(f'missing library: libseccomp.so.2 ({e})')
    for m in MODULES:
        if not Path('/sys/module', m).exists():
            bad.append(f'missing kernel module: {m}')
    # `sudo -n` as the runners use it, on which every one of them depends.
    rc, out = output(['sudo', '-n', 'LANE_PROBE=x y', 'bash', '-c',
                      'echo "$(id -u) $SUDO_UID $SUDO_GID $LANE_PROBE"; exit 7'])
    if (rc, out) != (7, f'0 {os.getuid()} {os.getgid()} x y'):
        bad.append(f'sudo -n does not give the runners root: exit {rc}, {out[-200:]!r}')
    ident = dict(note=NOTE, revision=a.revision, sha256=sha, version=version, arch=arch, binary_arch=machine, kernel=kernel,
                 kernel_version=os.uname().version, lane=a.kernel, uid=os.getuid(), cpus=os.cpu_count(),
                 boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
                 python=sys.version.split()[0], tools=tools, limits=output(['bash', '-c', 'ulimit -a; ulimit -Hn'])[1],
                 sysctl={k: output(['sysctl', '-n', k])[1] for k in (
                     'net.ipv4.ip_local_port_range', 'net.core.rmem_default', 'net.core.wmem_default', 'net.core.wmem_max',
                     'net.core.default_qdisc', 'kernel.yama.ptrace_scope', 'kernel.io_uring_disabled', 'net.mptcp.enabled')},
                 memory=Path('/proc/meminfo').read_text().splitlines()[0],
                 lab=lab(a), problems=bad)
    return ident, bad


def lab(a):
    return [a.only, a.lab_suffix] if a.only or a.lab_suffix else None


def identity_line(a):
    version = re.search(r'^\s*\.version = "([^"]+)",\s*$', (ROOT / 'build.zig.zon').read_text(), re.M)[1]
    return f'zl4 {version} ({a.revision}){a.lab_suffix}'


def survivors(binary):
    out = []
    for d in Path('/proc').iterdir():
        try:
            if d.name.isdigit() and os.readlink(d / 'exe').removesuffix(' (deleted)') == str(binary):
                out.append(int(d.name))
        except OSError:
            pass
    return out


def run_suite(name, s, a, work, deadline):
    out = work / name
    (out / 'run').mkdir(parents=True)
    if s.adapter is None and s.steps[0][0] is None:
        (out / 'run').rmdir()  # its runner makes it, and refuses one that exists
    if name == 'udp_reply_identity':
        (out / 'tmp').mkdir()
    sub = {'@BIN@': str(a.binary), '@SHA@': a.sha256, '@OUT@': str(out), '@LABEL@': f'{a.arch}-{a.kernel}',
           '@LASTCPU@': str(max(os.sched_getaffinity(0)))}

    def fill(x):
        for k, v in sub.items():
            x = x.replace(k, v)
        return x
    end = min(deadline, time.monotonic() + 60 * s.minutes)
    steps, problems, t0, began = [], [], time.monotonic(), round(time.time(), 1)
    todo = list(s.steps)
    for sid, argv, env in todo:
        with open(out / 'runner.out', 'a') as err, open(out / 'step.out', 'w+') as cap:
            err.write(f'== {sid or name}\n')
            err.flush()
            p = sp.Popen([fill(x) for x in argv], cwd=ROOT, stdin=sp.DEVNULL, stdout=cap, stderr=err, start_new_session=True,
                         env=dict(os.environ, **{k: fill(v) for k, v in env.items()}))
            try:
                rc = p.wait(max(1, end - time.monotonic()))
            except sp.TimeoutExpired:
                # The runner's root children are in its session.
                output(['sudo', '-n', 'pkill', '-KILL', '-s', str(p.pid)])
                p.kill()
                p.wait()
                rc = 124
                problems.append(f'{sid or name}: killed at the suite\'s limit of {s.minutes} minutes or the lane\'s')
            cap.seek(0)
            stdout = cap.read()
            err.write(stdout)
        steps.append(dict(id=sid, rc=rc, stdout=stdout))
        if s.again and rc == 2:
            label, n = attempt_of(sid)
            kept = attempts_in(out).get(label) or [{}]
            if n < ATTEMPTS and kept[-1].get('invalid') and not beyond_lateness(kept[-1]):
                todo.append((f'{label}@{n + 1}', argv[:-1] + [f'{label}@{n + 1}'], env))
        if rc == 124 and time.monotonic() >= end:
            break
    (out / 'step.out').unlink()
    if s.adapter:
        try:
            rows = globals()[f'adapt_{s.adapter}'](steps, out)
        except Exception as e:  # unreadable output is no row, and says so
            rows = []
            problems.append(f'its output could not be read as rows: {type(e).__name__}: {e}')
        with open(out / 'run/rows.jsonl', 'w') as f:
            f.writelines(json.dumps(r, default=str) + '\n' for r in rows)
    left = survivors(a.binary)
    if left:
        problems.append(f'left {len(left)} zl4 running')
        for pid in left:
            os.kill(pid, signal.SIGKILL)
    rcs = {st['id'] or name: st['rc'] for st in steps}
    return dict(suite=name, began=began, ended=round(time.time(), 1), seconds=round(time.monotonic() - t0, 1),
                steps=sum(not s.again or attempt_of(st['id'])[1] == 1 for st in steps), want_steps=len(s.steps), rcs=rcs,
                problems=problems)


def run(a):
    a.binary = Path(a.binary).resolve(strict=True)
    lane = Path(a.out) / a.kernel
    names = chosen(a.only)
    ident, bad = preflight(a)
    (lane / 'identity.json').write_text(json.dumps(ident, indent=1) + '\n')
    print(json.dumps({k: ident[k] for k in ('kernel', 'arch', 'version', 'sha256', 'python', 'boot_id')}))
    if bad:
        for b in bad:
            print(f'::error::process-wire {a.kernel}: {b}')
        return 1
    work = Path(os.environ.get('LANE_WORK', '/tmp/zl4-process-wire'))
    work.mkdir()
    deadline = time.monotonic() + 60 * a.minutes
    for name in names:
        if time.monotonic() >= deadline:
            st = dict(suite=name, seconds=0, steps=0, want_steps=len(SUITES[name].steps), rcs={},
                      problems=[f'not run: the lane used its {a.minutes} minutes'])
        else:
            st = run_suite(name, SUITES[name], a, work, deadline)
            # Before its status: a status record means the evidence is there.
            sp.run(['cp', '-r', '--no-preserve=all', str(work / name), str(lane / name)], check=True)
        with open(lane / 'status.jsonl', 'a') as f:
            f.write(json.dumps(st) + '\n')
        problems = suite_problems(lane, name, st, ident)
        print(f"{'ok  ' if not problems else 'FAIL'} {name:28} {st['seconds']:7.1f}s", flush=True)
        for p in problems:
            print(f'     {p}', flush=True)
    (lane / 'complete.json').write_text(json.dumps(dict(suites=names)) + '\n')
    return report([a.kernel], a)


# ---------------------------------------------------------------------------
# verify
# ---------------------------------------------------------------------------

def attested(row):
    """What a row says of the machine and binary it ran on, by any of the
    names the drivers use, at its top or in its identity or binary record."""
    names = dict(kernel='kernel', arch='arch', machine='arch', sha='sha256', sha256='sha256', binary_sha256='sha256',
                 version='version', binary_version='version', boot_id='boot_id', boot='boot_id')
    for part in (row, row.get('identity'), row.get('binary')):
        if isinstance(part, dict):
            for k, v in part.items():
                if k in names and isinstance(v, str):
                    yield names[k], v


def rejudged(s, row):
    """(verdict, why) of a kept row, judged again. The judgement added
    `driver_rc` and the verdict, beside the driver's own outcome field if that
    is another one: both must be a pass."""
    row = dict(row)
    rc, verdict = row.pop('driver_rc', 1), row.get('verdict')
    if verdict != 'pass':
        said = row.get('failed') or row.get('violations') or wv.check_problems(row, s.shape)
        return verdict, row.get('error') or '; '.join(map(str, said))
    if s.shape.outcome != 'verdict':
        del row['verdict']
    again = wv.judge_obj(row, {k: row[k] for k in s.own if k in row}, row.get('label', ''), rc, s.shape)
    return again['verdict'], again.get('error')


def suite_problems(lane, name, st, ident):
    s, bad = SUITES[name], list(st['problems'])
    if st['steps'] != st['want_steps']:
        bad.append(f"ran {st['steps']} of {st['want_steps']} steps")
    if not s.fails:
        bad += [f'{k} exited {rc}' for k, rc in st['rcs'].items() if rc != 0]
    path, rows, seen = lane / name / 'run/rows.jsonl', [], {}
    try:
        rows = [wv.loads(ln) for ln in path.read_text().splitlines()]
    except (OSError, wv.Malformed) as e:
        bad.append(f'rows.jsonl: {e}')
    for r in rows:
        rid = row_id(s, r)
        seen[rid] = seen.get(rid, 0) + 1
        where = f'{rid}:'
        if r.get('skipped') or r.get('verdict') in ('skip', 'skipped'):
            bad.append(f'{where} skipped')
            continue
        verdict, why = rejudged(s, r)
        if verdict != 'pass':
            bad.append(f'{where} {verdict}: {str(why)[:400]}')
        elif rid in s.rows and (differs := check_difference(name, s, rid, r, ident)):
            bad.append(f'{where} {differs}')
        for key, value in attested(r):
            if value != ident[key] and not (key == 'version' and value.startswith(ident[key] + '\n')):
                bad.append(f'{where} ran with {key} {value[:120]}, not {ident[key]}')
    bad += attempt_problems(s, lane / name, st['rcs'], ident) if s.again else []
    bad += [f'{rid}: no row' for rid in s.rows if rid not in seen]
    bad += [f'{rid}: {n} rows, want 1' for rid, n in seen.items() if n != 1]
    return bad


def chosen(only):
    names = only.split(',') if only else [n for n, s in SUITES.items() if not s.lab]
    for n in names:
        if n not in SUITES:
            raise SystemExit(f'no suite {n}')
    return names


def lane_problems(root, kernel, a):
    """(problems, one summary record per suite) of one kernel's evidence."""
    lane, names, bad, table = root / kernel, chosen(a.only), [], []
    try:
        ident = json.loads((lane / 'identity.json').read_text())
    except (OSError, ValueError) as e:
        return [f'no identity of the guest: it did not boot, or died at once ({type(e).__name__})'], []
    bad += ident['problems']
    for key, want in (('sha256', a.sha256), ('revision', a.revision), ('arch', a.arch), ('binary_arch', a.arch),
                      ('version', identity_line(a)), ('lab', lab(a))):
        if ident.get(key) != want:
            bad.append(f"the lane's {key} is {ident.get(key)}, not {want}")
    if not re.match(re.escape(kernel) + r'[-+]', ident['kernel']):
        bad.append(f"wrong kernel: booted {ident['kernel']}, not {kernel}")
    try:
        status = [json.loads(ln) for ln in (lane / 'status.jsonl').read_text().splitlines()]
    except (OSError, ValueError) as e:
        status = []
        bad.append(f'no readable suite status: {type(e).__name__}')
    if not (lane / 'complete.json').exists():
        bad.append('the lane did not finish: the guest or its script died first')
    for name in names:
        mine = [st for st in status if st['suite'] == name]
        problems = suite_problems(lane, name, mine[0], ident) if len(mine) == 1 else [f'{len(mine)} runs of this suite, want 1']
        rows = lane / name / 'run/rows.jsonl'
        table.append(dict(suite=name, rows=len(rows.read_text().splitlines()) if rows.exists() else 0,
                          seconds=mine[0]['seconds'] if mine else 0, problems=problems,
                          attempts=attempts_said(lane / name) if SUITES[name].again else ''))
        bad += [f'{name}: {p}' for p in problems]
    return bad, table


def report(kernels, a):
    root, failed, lines = Path(a.out if a.cmd == 'run' else a.evidence), 0, []
    for k in kernels:
        bad, table = lane_problems(root, k, a)
        failed += len(bad)
        for b in dict.fromkeys(bad):
            print(f'::error::process-wire {k}: {b}')
        lines += [f'### {k}: {"LAB " if lab(a) else ""}{"pass" if not bad else f"{len(bad)} problems"}', '',
                  '| Suite | Rows | Seconds | |', '|---|---|---|---|']
        lines += [f"| {t['suite']} | {t['rows']} | {t['seconds']} | {'pass' if not t['problems'] else 'FAIL'} |" for t in table]
        rows = sum(t['rows'] for t in table)
        for t in table:
            if t['attempts']:
                print(f"process-wire {k}: {t['suite']}: {t['attempts']}")
        print(f"{'LAB ' if lab(a) else ''}process-wire {k}: {len(table)} suites, {rows} rows, {len(bad)} problems. {NOTE}")
    if os.environ.get('GITHUB_STEP_SUMMARY') and a.cmd == 'verify':
        with open(os.environ['GITHUB_STEP_SUMMARY'], 'a') as f:
            f.write('\n'.join([f'## Process / Wire, {a.arch}, {a.revision}', '', NOTE, '', *lines, '']) + '\n')
    return 1 if failed else 0


def needs_python(tool):
    """Ends `tool` at once, in one sentence, under a Python that would fail it halfway."""
    if sys.version_info < MIN_PYTHON:
        sys.exit(f"{tool} needs Python {'.'.join(map(str, MIN_PYTHON))} or later, and this is {'.'.join(map(str, sys.version_info[:3]))}")


def main():
    ap = argparse.ArgumentParser(description=__doc__.split('\n\n')[0])
    sub = ap.add_subparsers(dest='cmd', required=True)
    sub.add_parser('plan')
    r, v = sub.add_parser('run'), sub.add_parser('verify')
    for p in (r, v):
        p.add_argument('--sha256', required=True)
        p.add_argument('--revision', required=True)
        p.add_argument('--arch', required=True)
        p.add_argument('--only', default='')
        p.add_argument('--lab-suffix', default='')
    r.add_argument('--binary', required=True)
    r.add_argument('--kernel', required=True)
    r.add_argument('--out', required=True)
    r.add_argument('--minutes', type=int, default=50)
    v.add_argument('--evidence', required=True)
    v.add_argument('kernels', nargs='+')
    c = sub.add_parser('checks')
    c.add_argument('--compare', action='store_true')
    c.add_argument('evidence', type=Path, nargs='+')
    a = ap.parse_args()
    if a.cmd != 'run':  # whose record of the guest names it
        needs_python('process_wire.py')
    if a.cmd == 'checks':
        return checks(a.evidence, a.compare)
    if a.cmd == 'plan':
        bad = tree_problems()
        for b in bad:
            print(f'::error::process-wire plan: {b}')
        for name, s in SUITES.items():
            print(f'{name:28} {len(s.rows):3} required rows{", laboratory only" if s.lab else ""}')
        for name, why in EXCLUDED.items():
            print(f'{name:28} excluded: {why}')
        return 1 if bad else 0
    return run(a) if a.cmd == 'run' else report(a.kernels, a)


if __name__ == '__main__':
    sys.exit(main())
