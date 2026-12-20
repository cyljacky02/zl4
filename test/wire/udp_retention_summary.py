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
import math
from pathlib import Path
import re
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
    require(legacy or driver == hashlib.sha256(Path(__file__).with_name('udp_retention.py').read_bytes()).hexdigest(),
            'unknown retention driver')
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
    require(0 < ret['peak_held'] <= buffers and ret['after_drain_held'] == 0, 'arena bounds')
    if arm.startswith('T'):
        require(ret['peak_kernel_t'] > tb / 2, 'kernel pressure not reached')
    require((r['accounting']['cell_shed'] > 0) == (enforced and not mutant), 'budget pressure')
    if enforced:
        require(0 <= ret['peak_cell_held'] <= ret['cell_buffers_peak'] <= cap, 'cell buffer limit')
        if not mutant:
            require(0 <= ret['peak_cell_bytes'] <= ret['cell_bytes_peak'] <= (byte_cap or cap * 4096 + store),
                    'cell byte limit')
            require(ret['cell_buffers_peak'] == cap or byte_cap and ret['cell_bytes_peak'] > byte_cap - 4096,
                    'no observed binding limit')
    else:
        require(ret['peak_held'] == buffers, 'arena not exhausted')
    end = ret['end']
    require(end['held'] == end['pending_down'] == end['kernel_t'] == 0 and
            (end['cell_bytes'] > 0 if mutant else end['cell_bytes'] == (0 if enforced else None)), 'not quiescent')


def check_outcome(r, mutant):
    fields = set('kernel boot_id driver_sha256 binary sha256 version arm scenario label role config wmem_max '
                 'wmem_default rmem_default check_rc launch_cell_lines memory drained busy recovery integrity '
                 'accounting retention cpu timing qdisc protected invalid_reasons violations tcp_closed_before_stop '
                 'exit log_tail'.split())
    if r['scenario'] == 'stream':
        fields.add('busy_last_second')
    require(set(r) == fields and r['check_rc'] == r['exit'] == 0 and r['tcp_closed_before_stop'] is True,
            'incomplete or unsuccessful trial')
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
    require(r['violations'] == violations, 'driver verdict disagrees with wire evidence')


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
            except (ValueError, KeyError, TypeError) as exc:
                raise ValueError(f'{path} {r["label"]}: {exc}') from exc
        sessions[key] = rows
    return sessions


try:
    sessions = load([Path(arg) for arg in sys.argv[1:]])
except (OSError, ValueError, KeyError, TypeError, IndexError) as exc:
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
