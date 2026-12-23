"""Audit complete #184 sessions (one rows.jsonl and sibling identity.txt each).

    python3 udp_retention_summary.py rows.jsonl [more.jsonl ...]

Exit 2: invalid/incomplete evidence or failed controls. Exit 1: no common
contract qualifier. Exit 0: at least one arm qualifies in every supplied
session. Never pool clocks, sessions or mutants for the CPU comparison.
"""
import ast
import hashlib
import json
import math
from pathlib import Path
import re
import statistics
import sys

ARMS = ('B', 'T0', 'D', 'Dd', 'T', 'Td', 'X')
SCENARIOS = ('burst', 'stream')
# Only this archived session predates the mutant. Absence of Xm is not evidence of age.
LANE1 = '97773614ddadf38e5a2dc0c0113d8ce31db8ca40f9b19cd001ea8a6d5140da79'
# The driver of the archived lane2/lane3 sessions: the same rules as today's,
# before rows stated their checks and udp_retention.sh judged them (#167).
# Its rows carry no `verdict`; every row of a later driver is a judged row.
PRE167_DRIVER = '444dd74a41abe6002718d4116305a8678cff9bd7ef8601ed4f0d4a3863959475'
JUDGED = {'pass': 0, 'fail': 1, 'error': 2}


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def check_identity(identity, rows, legacy):
    # udp_retention_lane.sh records uname -a, boot ID, sysctls, then sha256sum
    # lines with -V output immediately after each binary digest.
    lines = identity.decode().splitlines()
    kernel, boot = lines[1].split()[2], lines[2]
    sysctls = tuple(map(int, lines[11:14]))
    files = {}
    for i, line in enumerate(lines):
        match = re.fullmatch(r'([0-9a-f]{64})  (.+)', line)
        if match:
            name = Path(match[2]).name
            if name in ('udp_retention.py', 'zl4-product', 'zl4-detach', 'zl4-mutant'):
                require(name not in files, f'duplicate digest for {name}')
                files[name] = (match[1], i)
    driver = files['udp_retention.py'][0]
    current = hashlib.sha256(Path(__file__).with_name('udp_retention.py').read_bytes()).hexdigest()
    require(legacy or driver in (PRE167_DRIVER, current), 'unknown retention driver')
    judged = not legacy and driver != PRE167_DRIVER
    for r in rows:
        label = r['label']
        mutant = label.startswith('Xm-')
        # A judged error row (no row, a crash, a contradicted pass) is never
        # a trial; only the mutant's expected invalid row may be an error.
        require('error' not in r and 'driver_verdict' not in r, f'{label}: judged error row')
        if judged:
            require(r.get('verdict') in (('error',) if mutant else ('pass', 'fail')) and
                    r.get('driver_rc') == JUDGED[r['verdict']] and
                    (r['verdict'] == 'pass') == (not r.get('violations') and not r.get('invalid_reasons')),
                    f'{label}: judged verdict')
        else:
            require('verdict' not in r, f'{label}: a verdict from an unjudged driver')
    session = Path(rows[0]['binary']).parent
    for r in rows:
        label = r['label']
        mutant = label.startswith('Xm-')
        name = 'zl4-mutant' if mutant else ('zl4-detach' if r['arm'] == 'X' else 'zl4-product')
        digest, index = files[name]
        role = {'B': 'counterexample', 'T0': 'negative-control'}.get(r['arm'], 'candidate')
        require((r['kernel'], r['boot_id'], r['driver_sha256']) == (kernel, boot, driver) and
                (r['wmem_max'], r['wmem_default'], r['rmem_default']) == sysctls, f'{label}: session identity')
        require(r['binary'] == str(session / name) and r['sha256'] == digest and
                r['version'] == lines[index + 1] and r['role'] == role, f'{label}: binary or role')
        expected = ['pressure precondition: no budget shed, the busy limit never bound'] if mutant else []
        require('invalid' not in r and r['invalid_reasons'] == expected and isinstance(r['violations'], list),
                f'{label}: invalid trial')


SIZES = (1200, 0, 64, 1472, 1473, 1200, 512, 4096, 1200, 4097, 300, 2048)
OFFERS = {sc: [SIZES[i % 12] for i in range(n // 2) for _ in range(2)]
          for sc, n in [('burst', 360), ('stream', 600)]}


def counts(obj, fields):
    require(set(obj) == set(fields.split()), f'expected counters: {fields}')
    require(all(type(v) is int and v >= 0 for v in obj.values()), f'invalid counter: {obj}')


def check_tally(b, sizes):
    counts(b, 'offered useful late absent oversized_offered useful_ip_bytes late_ip_bytes')
    oversize = sizes.count(4097)
    require(b['offered'] == len(sizes) == b['useful'] + b['late'] + b['absent'] and
            b['oversized_offered'] == oversize <= b['absent'], 'offer or absence mismatch')
    # No per-packet traces survive. Bound each subtotal by the smallest/largest
    # possible subset of the known offers; oversize is always absent.
    ip = sorted(s + 28 for s in sizes if s != 4097)
    missing = sum(ip) - b['useful_ip_bytes'] - b['late_ip_bytes']
    for n, size in [(b['useful'], b['useful_ip_bytes']), (b['late'], b['late_ip_bytes']),
                    (b['absent'] - oversize, missing)]:
        require(sum(ip[:n]) <= size <= sum(ip[len(ip)-n:]), 'impossible IP bytes')


def check_loss(r, mutant):
    busy, rec = r['busy'], r['recovery']
    sizes = OFFERS[r['scenario']]
    check_tally(busy, sizes)
    check_tally(rec, [300] * 12)
    if r['scenario'] == 'stream':
        last = r['busy_last_second']
        check_tally(last, sizes[300:])
        check_tally({k: busy[k] - last[k] for k in busy}, sizes[:300])
    else:
        require('busy_last_second' not in r, 'unexpected stream counters')

    a = r['accounting']
    down, kernel = a['proxy_down'], a['kernel']
    counts(down, 'oversized malformed admission backlog closing submission move budget')
    counts(kernel, 'sndbuf_errors rcvbuf_errors client_rcvbuf_errors qdisc_drops socket_drops')
    counts({k: v for k, v in a.items() if k not in ('proxy_down', 'kernel')},
           'cell_shed absent explained unexplained failed_down local_completed_down')
    # Audit the recorded zero-drop experiment. SndbufErrors includes retries;
    # cell_shed is a second observation of budget rejects, not another loss.
    require(r['qdisc']['drops'] == 0 and not any(v for k, v in kernel.items() if k != 'sndbuf_errors'),
            'kernel or socket loss')
    require(a['cell_shed'] == down['budget'] and down['oversized'] == busy['oversized_offered'] and
            sum(down.values()) == down['budget'] + down['oversized'], 'unexpected proxy rejection')
    require(a['absent'] == busy['absent'] + rec['absent'] and a['explained'] == sum(down.values()) and
            a['unexplained'] == a['absent'] - a['explained'], 'unreconciled absence')
    require(a['local_completed_down'] + a['failed_down'] + a['explained'] ==
            busy['offered'] + rec['offered'] + r['protected']['udp']['n'], 'downstream completion ledger')
    if not mutant:
        require(a['unexplained'] == a['failed_down'] == 0, 'unexplained loss or failed send')


def check_limits(r, mutant):
    arm, m, ret = r['arm'], r['memory'], r['retention']
    buffers = 128 if arm in ('D', 'Dd') else 64
    enforced = arm not in ('B', 'T0')
    cap = buffers - 16
    byte_cap = {'Dd': 96000, 'Td': 32000}.get(arm)
    request = {'B': None, 'T0': 65536, 'T': 65536, 'Td': 24576}.get(arm, 1)
    config = [line.strip() for line in r['config'].splitlines()]
    limits = ['guarantee enforced', 'overload shed', f'max_buffers {cap}'] if enforced else []
    if byte_cap:
        limits.append(f'max_bytes {byte_cap}')
    require([x for x in config if x.startswith(('buffers ', 'buffer_size ', 'workers '))] ==
            ['workers 1', f'buffers {buffers}', 'buffer_size 4096'] and
            [x for x in config if x.startswith(('guarantee ', 'overload ', 'max_buffers ', 'max_bytes '))] == limits and
            config.count('cell bulk') == (2 if enforced else 0) and
            [x for x in config if x.startswith('sndbuf ')] == ([f'sndbuf {request}'] * 2 if request else []),
            'wrong arm configuration')
    tb = 2 * {None: 212992, 1: 4608, 65536: 131072, 24576: 49152}[request]
    store = 262144 if arm == 'X' else 0
    total = buffers * 4096 + store + tb
    require(m == dict(arena=buffers * 4096, store=store, busy_kernel_sndbuf=tb, total=total,
                      cap=524288 * 1.05, receive_queues_rb=[212992]) and ret['busy_tb'] == tb,
            'payload budget or socket limits')
    require(0 < ret['peak_held'] <= buffers and ret['after_drain_held'] == 0 and ret['peak_kernel_t'] > 0,
            'arena bounds or missing kernel pressure')
    if arm.startswith('T'):
        require(ret['peak_kernel_t'] > tb / 2, 'kernel pressure not reached')
    require((r['accounting']['cell_shed'] > 0) == (enforced and not mutant), 'budget pressure')
    if enforced:
        require(0 <= ret['peak_cell_held'] <= ret['cell_buffers_peak'] <= cap, 'cell buffer limit')
        if not mutant:
            require(0 < ret['peak_cell_bytes'] <= ret['cell_bytes_peak'] <= (byte_cap or cap * 4096 + store),
                    'cell byte limit')
            require(ret['cell_buffers_peak'] == cap or byte_cap and ret['cell_bytes_peak'] > byte_cap - 4096,
                    'no observed binding limit')
    else:
        require(ret['peak_held'] == buffers, 'arena not exhausted')
    end = ret['end']
    require(end['held'] == end['pending_down'] == end['kernel_t'] == 0 and
            (end['cell_bytes'] > 0 if mutant else end['cell_bytes'] == (0 if enforced else None)), 'not quiescent')


def violation_value(text):
    # The mutant driver embeds Python dicts in three diagnostics. JSON object
    # order can change in transit; compare the contents, not the repr order.
    prefix, _, detail = text.partition(': ')
    if prefix in ('integrity', 'not quiescent', 'recovery'):
        return prefix, ast.literal_eval(detail)
    return text


def check_outcome(r, mutant):
    fields = set('kernel boot_id driver_sha256 binary sha256 version arm scenario label role config wmem_max '
                 'wmem_default rmem_default check_rc launch_cell_lines memory drained busy recovery integrity '
                 'accounting retention cpu timing qdisc protected invalid_reasons violations tcp_closed_before_stop '
                 'exit log_tail'.split())
    if r['scenario'] == 'stream':
        fields.add('busy_last_second')
    if 'verdict' in r:   # a judged row (check_identity)
        fields |= {'checks', 'verdict', 'driver_rc', 'case'}
    require(set(r) == fields and r['tcp_closed_before_stop'] is True and
            all(type(r[k]) is int and r[k] == 0 for k in ('check_rc', 'exit')), 'incomplete or unsuccessful trial')
    timing = r['timing']
    require(0 < timing['drain_s'] <= 14 and 0 < timing['offer_s'] < math.inf and
            (r['scenario'] != 'stream' or timing['offer_s'] >= 1.993), 'missing or inconsistent timing')
    q = r['qdisc']
    counts(q, 'drops backlog qlen packets')
    require(r['drained'] is True and q['packets'] > 0 and q['qlen'] == q['backlog'] == 0, 'not drained')
    check_loss(r, mutant)
    check_limits(r, mutant)

    # Reconstruct expected failures from measurements, not verdict strings. A
    # control failing only the useful floor (or cost) does not test protection.
    violations = []
    control = r['arm'] in ('B', 'T0')
    for kind in ('udp', 'tcp'):
        p = r['protected'][kind]
        counts({k: v for k, v in p.items() if k != 'max_ms'}, 'n late missing stray during')
        require(5 <= p['during'] < p['n'] and p['missing'] == p['stray'] == 0 and p['late'] <= p['n'] and
                math.isfinite(p['max_ms']) and p['max_ms'] > 0 and (p['max_ms'] > 50) == bool(p['late']),
                f'inconsistent protected {kind}')
        if p['late']:
            violations.append(f'protected {kind}: {p["late"]} late, 0 missing, 0 stray (max {p["max_ms"]} ms)')
    require(r['protected']['udp']['n'] == r['protected']['tcp']['n'], 'incomplete paired probes')
    require(bool(r['protected']['udp']['late']) == control and bool(violations) == control,
            'expected protected deadline failure only on B/T0')
    it = r['integrity']
    counts({k: v for k, v in it.items() if k not in ('corrupt', 'wrong')},
           'corrupt_n wrong_n duplicates oversized_arrived')
    for k in ('corrupt', 'wrong'):
        require(isinstance(it[k], list) and len(it[k]) == min(10, it[k + '_n']), f'missing {k} evidence')
    errors = it['corrupt_n'] + it['wrong_n'] + it['duplicates']
    require(it['oversized_arrived'] == 0 and errors == r['accounting']['unexplained'] and bool(errors) == mutant,
            'integrity mismatch')
    if mutant:
        violations.extend([f'integrity: {it}', f'unexplained absent {errors}', f'not quiescent: {r["retention"]["end"]}'])
    if r['recovery']['useful'] != 12:
        require(mutant, 'failed recovery')
        violations.append(f'recovery: {r["recovery"]}')
    useful = r.get('busy_last_second', r['busy'])['useful_ip_bytes']
    if useful < 76800:
        violations.append(f'useful-by-deadline {useful} IP bytes < 76800')
    require(list(map(violation_value, r['violations'])) == list(map(violation_value, violations)),
            'driver verdict disagrees with wire evidence')


def check_cpu(r, legacy):
    cpu = r['cpu']
    require(legacy == ('run_ms' not in cpu) and type(cpu['vmhwm_kib']) is int and cpu['vmhwm_kib'] > 0,
            'missing CPU/HWM evidence or wrong clock')
    for field in cpu:
        require(type(cpu[field]) in (float, int) and math.isfinite(cpu[field]) and cpu[field] > 0,
                f'unusable CPU measurement: {field}')
    offered = r['busy']['offered']
    ticks_us = round(cpu['cpu_s'] * 1e6)
    require(round(cpu['cpu_s'], 2) == cpu['cpu_s'] and ticks_us > 0, 'expected 10 ms stat ticks')
    raw_us = ticks_us if legacy else cpu['run_ms'] * 1000
    # The driver independently rounded run_ms to 1 us and per_offered_us to 0.01 us.
    require(abs(raw_us - cpu['per_offered_us'] * offered) <= 0.5 + 0.005 * offered,
            'CPU per-offered denominator')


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
        check_identity(identity, rows, key == LANE1)
        for r in rows:
            try:
                check_outcome(r, r['label'].startswith('Xm-'))
                check_cpu(r, key == LANE1)
            except (ValueError, KeyError, TypeError, SyntaxError) as exc:
                raise ValueError(f'{path} {r["label"]}: {exc}') from exc
        sessions[key] = rows
    return sessions


def names(arms):
    return ','.join(sorted(arms)) or 'none'


def audit_cpu(rows, eligible, clock):
    # Freeze the set of all-four-row passers *before* the CPU test. Never
    # remove an expensive row and then promote another arm by moving the floor.
    strict, med = set(eligible), set(eligible)
    for sc in SCENARIOS:
        if not eligible:
            break
        group = [r for r in rows if r['scenario'] == sc and r['arm'] in eligible]
        # Equal denominators within a scenario: compare unrounded totals in us.
        n = group[0]['busy']['offered']
        costs = [(r, round(r['cpu']['cpu_s'] * 1e6 if clock == 'stat' else r['cpu']['run_ms'] * 1000))
                 for r in group]
        low = min(v for r, v in costs)
        print(f'{clock} {sc}: floor={low / n:.2f} us/offered limit={2 * low / n:.2f}')
        for r, v in costs:
            if v > 2 * low:
                print(f'{clock} over: {r["label"]} {v / n:.2f} us/offered')
                strict.discard(r['arm'])
        medians = {a: statistics.median(v for r, v in costs if r['arm'] == a) for a in eligible}
        med -= {a for a, v in medians.items() if v > 2 * min(medians.values())}
    mode = 'contract' if clock == 'stat' else 'sensitivity'
    print(f'{mode} {clock}: qualifies={names(strict)}')
    print(f'sensitivity {clock} median: qualifies={names(med)}')
    return strict


def totals(lane, arm, rows):
    offered, useful, late, missing, uip, lip = (
        sum(r['busy'][k] for r in rows)
        for k in ('offered', 'useful', 'late', 'absent', 'useful_ip_bytes', 'late_ip_bytes'))
    offered_ip = sum(sum(s + 28 for s in OFFERS[r['scenario']]) for r in rows)
    last = sum(r['busy_last_second']['useful_ip_bytes'] for r in rows if r['scenario'] == 'stream')
    print(lane, arm, offered, useful, late, missing, offered_ip, uip, lip, offered_ip - uip - lip, last)


def report(lane, real, legacy):
    print(f'\n{lane} {real[0]["kernel"]}: ' +
          ('Xm not run (legacy)' if legacy else 'Xm caught 4/4 (invalid pressure; excluded)'))
    eligible = set()
    for arm in ARMS:
        group = [r for r in real if r['arm'] == arm]
        for sc in SCENARIOS:
            totals(lane, f'{arm}/{sc}', [r for r in group if r['scenario'] == sc])
        totals(lane, arm, group)
        passed = sum(not r['violations'] and r['memory']['total'] <= r['memory']['cap'] for r in group)
        hwm = [r['cpu']['vmhwm_kib'] for r in group]
        m = group[0]['memory']
        print(f'{arm}: {passed}/4 before CPU; arena+store+tb={m["arena"]}+{m["store"]}+'
              f'{m["busy_kernel_sndbuf"]}={m["total"]} B; VmHWM={min(hwm)}..{max(hwm)} KiB')
        if passed == 4:
            eligible.add(arm)
    totals(lane, 'all', real)
    strict = audit_cpu(real, eligible, 'stat')
    if not legacy:
        audit_cpu(real, eligible, 'schedstat')
    return strict


def main():
    try:
        sessions = load([Path(arg) for arg in sys.argv[1:]])
    except (OSError, ValueError, KeyError, TypeError, IndexError, AttributeError, OverflowError) as exc:
        print(f'INVALID: {exc}', file=sys.stderr)
        return 2
    print('lane arm offered useful late missing offeredIPB usefulIPB lateIPB missingIPB lastStreamUsefulIPB')
    common = set(ARMS)
    combined = []
    for key, rows in sessions.items():
        real = [r for r in rows if not r['label'].startswith('Xm-')]
        common &= report(Path(real[0]['binary']).parent.name, real, key == LANE1)
        combined.extend(real)
    if len(sessions) > 1:
        for arm in ARMS:
            totals('total', arm, [r for r in combined if r['arm'] == arm])
        totals('total', 'all', combined)
    print(f'common contract qualifiers: {names(common)}')
    return 0 if common else 1


if __name__ == '__main__':
    sys.exit(main())
