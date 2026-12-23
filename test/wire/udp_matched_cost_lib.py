"""Pure rules of the #184 matched-cost comparison (no network, no I/O).

Contract: docs/research/2026-12-21-issue184-matched-cost-contract.md.
Shared by the guest driver (udp_matched_cost.py), the summary
(udp_matched_cost_summary.py) and the offline self-test. Changing any
constant here after the contract is committed is a new driver version,
recorded by its SHA-256, never a silent retune.
"""
import math

# --- workload (inherited from the 2026-12-20 contract) -----------------------
SIZES = [1200, 0, 64, 1472, 1473, 1200, 512, 4096, 1200, 4097, 300, 2048]
BUFFER_SIZE = 4096
OVERSIZED = BUFFER_SIZE + 1
NAMES = ['A0', 'A1']
SLOW, FAST = 5, 1
PER = SLOW + FAST
BURST_PER_LISTENER = 360          # 30 per client
STREAM_RATE, STREAM_S = 150, 2.0  # per listener
PROTECTED_DEADLINE = .050
BUSY_DEADLINE = 1.0
USEFUL_FLOOR = 76800              # 0.6 x 1024 kbit/s x 1 s, IP-equivalent bytes (payload + 28)
PROBE_EVERY = .050

# --- the 60 s row -------------------------------------------------------------
CYCLE_START = 2.0
CYCLE_LENGTH = dict(burst=6.0, stream=7.0)
RECOVERY_AT = 54.0
WINDOW = 60.0
MIN_VALID_ROWS = 3
CANDIDATES = ['D', 'Dd', 'T', 'Td', 'X']
CONFIG_ONLY = ['D', 'Dd', 'T', 'Td']
TOPOLOGY = ['P1', 'P2']
T95 = {1: 12.706, 2: 4.303, 3: 3.182, 4: 2.776, 5: 2.571, 6: 2.447, 7: 2.365, 8: 2.306, 9: 2.262, 10: 2.228}


def slot_size(k):
    """The size of offer slot k is the old one in both patterns."""
    return SIZES[k % len(SIZES)]


def slot_client(k, pattern):
    """`old` repeats the 2026-12-20 mapping (two sizes per client); `rot`
    shifts the client by one every twelve slots, so each client sees every
    size within 72 offers while each slot keeps its size."""
    if pattern == 'old':
        return k % PER
    if pattern == 'rot':
        return (k + k // len(SIZES)) % PER
    raise ValueError(pattern)


def seq(cycle, k):
    return cycle * 400 + k


def cycle_plan(trial):
    """Eight cycles: every (scenario, pattern, first listener) once. The
    first listener flips between halves and between odd and even trials."""
    plan, start = [], CYCLE_START
    for c in range(8):
        scenario = 'burst' if c % 2 == 0 else 'stream'
        pattern = 'rot' if (c // 2) % 2 == 0 else 'old'
        first = NAMES[((c // 4) + (trial - 1)) % 2]
        plan.append(dict(cycle=c, scenario=scenario, pattern=pattern, first=first,
                         start=start, length=CYCLE_LENGTH[scenario]))
        start += CYCLE_LENGTH[scenario]
    return plan


def cycle_offers(scenario, pattern, first):
    order = [first] + [n for n in NAMES if n != first]
    out = []
    if scenario == 'burst':
        for n in order:
            for k in range(BURST_PER_LISTENER):
                out.append(dict(listener=n, k=k, f=slot_client(k, pattern), size=slot_size(k), due=0.0))
    else:
        for k in range(int(STREAM_RATE * STREAM_S)):
            for n in order:
                out.append(dict(listener=n, k=k, f=slot_client(k, pattern), size=slot_size(k), due=k / STREAM_RATE))
    return out


def payload(listener, f, j, size):
    if size == 0:
        return b''
    head = bytes([NAMES.index(listener), f]) + j.to_bytes(2, 'big')
    return (head + bytes([(j * 7 + f) % 251]) * size)[:size]


def classify(arrivals, sent, vip):
    """arrivals: dicts with the RECEIVING socket's listener, client index f
    and path, its own timestamp, bytes and source. sent: (listener, f, j)
    -> dict(size, t, cycle, path). An empty payload carries no identity: it
    is paired with the earliest unpaired empty send to the same socket and
    marked unidentified (only its count and the conservative delay are
    claimed)."""
    integ = dict(corrupt_n=0, wrong_n=0, duplicates=0, empty_arrived=0, oversized_arrived=0,
                 path_mismatch=0, wrong=[], corrupt=[])
    got, empties = {}, {}
    for a in arrivals:
        n, f, data = a['listener'], a['f'], a['data']
        if tuple(a['src']) != tuple(vip[(n, f)]):
            integ['wrong_n'] += 1
            integ['wrong'].append(dict(n=n, f=f, src=list(a['src']), len=len(data)))
            continue
        if not data:
            empties.setdefault((n, f), []).append(a)
            continue
        if len(data) < 4:
            integ['corrupt_n'] += 1
            integ['corrupt'].append(dict(n=n, f=f, len=len(data)))
            continue
        ln, lf, j = data[0], data[1], int.from_bytes(data[2:4], 'big')
        if ln >= len(NAMES) or NAMES[ln] != n or lf != f:
            integ['wrong_n'] += 1
            integ['wrong'].append(dict(n=n, f=f, header=[ln, lf, j]))
            continue
        key = (n, f, j)
        if key not in sent or data != payload(n, f, j, sent[key]['size']):
            integ['corrupt_n'] += 1
            integ['corrupt'].append(dict(n=n, f=f, j=j, len=len(data)))
            continue
        if key in got:
            integ['duplicates'] += 1
            continue
        if sent[key].get('path') not in (None, a['path']):
            integ['path_mismatch'] += 1
        got[key] = dict(t=a['t'], path=a['path'], unidentified=False)
        if sent[key]['size'] == OVERSIZED:
            integ['oversized_arrived'] += 1
    for (n, f), arr in empties.items():
        pending = sorted((v['t'], k) for k, v in sent.items() if k[0] == n and k[1] == f and v['size'] == 0)
        arr = sorted(arr, key=lambda a: a['t'])
        integ['empty_arrived'] += len(arr)
        for a, (_, key) in zip(arr, pending):
            got[key] = dict(t=a['t'], path=a['path'], unidentified=True)
        if len(arr) > len(pending):
            integ['duplicates'] += len(arr) - len(pending)
    integ['wrong'] = integ['wrong'][:10]
    integ['corrupt'] = integ['corrupt'][:10]
    return got, integ


def _blank():
    return dict(offered=0, useful=0, late=0, absent=0, oversized_offered=0, useful_ip_bytes=0,
                late_ip_bytes=0, offered_ip_bytes=0, unidentified_useful=0)


def tally(sent, got, keys):
    out = dict(all=_blank(), by_path={}, by_listener={}, by_size={})
    for key in keys:
        s = sent[key]
        g = got.get(key)
        path = g['path'] if g else s.get('path')
        buckets = [out['all'], out['by_path'].setdefault(path, _blank()),
                   out['by_listener'].setdefault(key[0], _blank()), out['by_size'].setdefault(str(s['size']), _blank())]
        for b in buckets:
            b['offered'] += 1
            b['offered_ip_bytes'] += s['size'] + 28
            if s['size'] == OVERSIZED:
                b['oversized_offered'] += 1
            if g is None:
                b['absent'] += 1
            elif g['t'] - s['t'] <= BUSY_DEADLINE:
                b['useful'] += 1
                b['useful_ip_bytes'] += s['size'] + 28
                b['unidentified_useful'] += int(g['unidentified'])
            else:
                b['late'] += 1
                b['late_ip_bytes'] += s['size'] + 28
    return out


def memory_total(cgroup_peak, peak_udp_tx, qdisc_backlog_peak, tx_charged):
    """Charge = the proxies' cgroup memory.peak plus the peak UDP send-queue
    bytes (ss -m `t`) only when calibration showed memcg does not already
    charge them. Queued qdisc bytes belong to those send queues: overlap,
    recorded, never added."""
    total = cgroup_peak + (0 if tx_charged else peak_udp_tx)
    return dict(total=total, cgroup_peak=cgroup_peak, peak_udp_tx=peak_udp_tx, tx_charged=tx_charged,
                overlap_not_added=dict(qdisc_backlog_peak=qdisc_backlog_peak,
                                       **({'peak_udp_tx': peak_udp_tx} if tx_charged else {})))


def _valid(r):
    return not r.get('invalid_reasons')


def cpu_rule(rows, feasible):
    """Every row of every feasible arm: CPU per offered busy datagram at most
    twice the minimum over all rows of the feasible arms, on the proxy
    cgroup clock and on the conservative bound (proxy + unattributed)."""
    pool = [r for r in rows if _valid(r) and r['arm'] in feasible]
    out = dict(minimum_per_offered=None, minimum_conservative_per_offered=None, failing={a: [] for a in feasible})
    if not pool:
        return out
    per = lambda r, k: r['cost'][k] / r['cost']['offered']
    mp = min(per(r, 'proxy_usec') for r in pool)
    mc = min(per(r, 'conservative_usec') for r in pool)
    out.update(minimum_per_offered=mp, minimum_conservative_per_offered=mc)
    for r in pool:
        if per(r, 'proxy_usec') > 2 * mp or per(r, 'conservative_usec') > 2 * mc:
            out['failing'][r['arm']].append(r['block'])
    return out


def paired_interval(diffs):
    n = len(diffs)
    if n < 2:
        return None
    mean = sum(diffs) / n
    sd = math.sqrt(sum((d - mean) ** 2 for d in diffs) / (n - 1))
    h = T95.get(n - 1, 1.96) * sd / math.sqrt(n)
    return (mean - h, mean + h)


def _arm_status(rows, arm, blocks):
    mine = [r for r in rows if r['arm'] == arm]
    valid = [r for r in mine if _valid(r)]
    failures = sorted({f for r in valid for f in r.get('gate_failures', [])})
    missing = sorted(set(blocks) - {r['block'] for r in mine})
    if failures:
        status = 'fails'
    elif len(valid) < MIN_VALID_ROWS:
        status = 'insufficient'
    else:
        status = 'feasible'
    return dict(status=status, failures=failures, valid_rows=len(valid), rows=len(mine), missing_blocks=missing,
                invalid_blocks=sorted(r['block'] for r in mine if not _valid(r)))


def _group(rows, arms, blocks):
    st = {a: _arm_status(rows, a, blocks) for a in arms}
    feasible = [a for a in arms if st[a]['status'] == 'feasible']
    cpu = cpu_rule(rows, feasible)
    for a, bad in cpu['failing'].items():
        if bad:
            st[a]['status'] = 'fails'
            st[a]['failures'].append('cpu-2x')
            st[a]['cpu_2x_blocks'] = bad
    return st, cpu, [a for a in arms if st[a]['status'] == 'feasible']


def _totals(rows, arm):
    by = {}
    for r in rows:
        if r['arm'] == arm and _valid(r):
            by[r['block']] = r['busy_total']
    return by


def lane_verdict(rows):
    main = [r for r in rows if r.get('group', 'main') == 'main']
    topo = [r for r in rows if r.get('group') == 'topology']
    blocks = sorted({r['block'] for r in main})
    out = dict(blocks=blocks, status='decided', recommended=None, copy_only=None, controls={})
    st, cpu, qualifying = _group(main, CANDIDATES, blocks)
    out.update(arms=st, cpu=cpu, qualifying=qualifying)
    out['config_qualifying'] = [a for a in CONFIG_ONLY if a in qualifying]
    # Controls: the counterexample must show, the integrity negative must fail.
    b_valid = [r for r in main if r['arm'] == 'B' and _valid(r)]
    xm = [r for r in main if r['arm'] == 'Xm']
    out['controls'] = dict(
        B_protected_failures=sum(1 for r in b_valid if r.get('protected_failed')), B_valid=len(b_valid),
        T0_protected_failures=sum(1 for r in main if r['arm'] == 'T0' and _valid(r) and r.get('protected_failed')),
        Xm_rows=len(xm), Xm_integrity_failed=sum(1 for r in xm if r.get('integrity_failed')))
    c = out['controls']
    controls_ok = (c['B_protected_failures'] >= 1 and c['Xm_rows'] >= MIN_VALID_ROWS
                   and c['Xm_integrity_failed'] == c['Xm_rows'])
    if not controls_ok:
        out['status'] = 'invalid-controls'
    elif any(st[a]['status'] == 'insufficient' for a in CANDIDATES):
        out['status'] = 'incomplete'
    if out['status'] == 'decided':
        cq = out['config_qualifying']
        if len(cq) == 1:
            out['recommended'] = cq[0]
        elif len(cq) > 1:
            tot = {a: _totals(main, a) for a in cq}
            score = {a: (sum(v['useful_ip_bytes'] for v in tot[a].values()), sum(v['useful'] for v in tot[a].values())) for a in cq}
            by_bytes = sorted(cq, key=lambda a: -score[a][0])
            lead, second = by_bytes[0], by_bytes[1]
            common = sorted(set(tot[lead]) & set(tot[second]))
            iv = paired_interval([tot[lead][b]['useful_ip_bytes'] - tot[second][b]['useful_ip_bytes'] for b in common])
            out['ranking'] = dict(score=score, lead=lead, runner_up=second, bytes_diff_interval=iv)
            if max(cq, key=lambda a: score[a][1]) == lead and score[lead][1] > score[second][1] - 0 \
                    and all(score[lead][1] >= score[a][1] for a in cq) and iv and iv[0] > 0:
                out['recommended'] = lead
        elif 'X' in qualifying:
            out['copy_only'] = 'X'
    tst, tcpu, tq = _group(topo, TOPOLOGY, sorted({r['block'] for r in topo}))
    out['topology'] = dict(arms=tst, cpu=tcpu, qualifying=tq,
                           label='topology+placement comparison at matched aggregate resources; not process cost in isolation')
    return out
