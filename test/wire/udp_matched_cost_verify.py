"""Offline consistency gate for one #184 lane, frozen ab9672d rules.

    python3 -IB test/wire/udp_matched_cost_verify.py RUN/rows.jsonl --kernel K --boot B [--json]

Exit 0 decided with a configuration-only qualifier; 1 decided without one;
2 incomplete, contradictory or invalid evidence. No pooling or retries.

This checks the recorded aggregates, not provenance. The frozen rows have
no individual packet/probe times, sample series, before/after clocks or
shell hashes. Check calibration, execution and the lane manifest separately;
this tool cannot authenticate a row or turn smoke into counted evidence.
"""
import argparse
import functools
import hashlib
import json
import math
import os
from pathlib import Path
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import udp_matched_cost_lib as L  # noqa: E402

# Frozen ab9672d constants (udp_matched_cost.py); not retuned here.
M_MAX = 96 << 20
CPU_MAX_US = 6.0e6
CPU_CONSERVATIVE_MAX_US = 12.0e6
NOISE_MAX_S = 1.5
PAYLOAD_CAP = 524288 * 1.05
PROBE_SLIP_MAX_MS = 20.0
STREAM_SLIP_MAX_MS = 50.0
OFFERED = 5280
#        enforced, buffers per worker, hold cap per worker, byte cap, build
ARMS = {
    'B': (False, 64, None, None, 'product'), 'T0': (False, 64, None, None, 'product'),
    'D': (True, 128, 112, None, 'product'), 'Dd': (True, 128, 112, 96000, 'product'),
    'T': (True, 64, 48, None, 'product'), 'Td': (True, 64, 48, 32000, 'product'),
    'X': (True, 64, 48, None, 'detach'), 'Xm': (True, 64, 48, None, 'mutant'),
    'P1': (True, 128, 56, None, 'product'), 'P2': (True, 128, 112, None, 'product'),
}
HERE = Path(__file__).resolve().parent
MANIFEST = HERE.parents[1] / 'docs/research/data/2026-12-21-issue184-matched-cost/lane-ab9672d_identity.txt'


def require(ok, what):
    if not ok:
        raise ValueError(what)


@functools.lru_cache(None)
def manifest():
    data = MANIFEST.read_bytes()
    require(hashlib.sha256(data).hexdigest() == 'b60b6b091fd0ac506e7e788dd831bd5013e55f110b88d16cdcb86e595340aeb6',
            'unexpected ab9672d manifest')
    lines = data.decode().splitlines()
    files = {Path(path).name: sha for sha, path in re.findall(r'^([0-9a-f]{64})  (.+)$', data.decode(), re.M)}
    drivers = {}
    for name, sha in files.items():
        if name.startswith('udp_matched_cost'):
            require(hashlib.sha256((HERE / name).read_bytes()).hexdigest() == sha, name)
            # ab9672d records all seven Python hashes in each row, scripts only in identity.txt.
            if name.endswith('.py'):
                drivers[name] = sha
    builds = {}
    for build in ('product', 'detach', 'mutant'):
        binary = 'zl4-' + build
        sha = files[binary]
        version = lines[lines.index(f'{sha}  {binary}.tmp') + 1]
        builds[build] = (sha, version)
    return lines[1].split()[2], lines[2], drivers, builds


def check_numeric_domain(value, path=()):
    # Only these derived differences can be signed. check_cost recomputes
    # both from the source clocks and clamps only the conservative CPU addend.
    if isinstance(value, (dict, list)):
        for key, child in value.items() if isinstance(value, dict) else enumerate(value):
            check_numeric_domain(child, path + (key,))
    elif type(value) in (int, float):
        signed = path in (('cost', 'noise_s'), ('cost', 'unattributed_s'))
        require(math.isfinite(value) and (value >= 0 or signed), 'negative or non-finite observation')


def numbers(d, keys, *, integer=True):
    for key in keys.split():
        require(type(d[key]) is int or (not integer and type(d[key]) is float), f'invalid {key}')


@functools.lru_cache(None)
def offers(scenario, pattern, first, last):
    sent = {(o['listener'], o['f'], o['k']): dict(size=o['size'], path='fast' if o['f'] == L.SLOW else 'slow')
            for o in L.cycle_offers(scenario, pattern, first) if not last or o['due'] >= L.STREAM_S - 1}
    return L.tally(sent, {}, sent)


def check_bucket(b, expected, size=None):
    numbers(b, 'offered useful late absent oversized_offered useful_ip_bytes late_ip_bytes offered_ip_bytes unidentified_useful')
    require(all(b[k] == expected[k] for k in ('offered', 'offered_ip_bytes', 'oversized_offered')), 'offer schedule')
    require(b['useful'] + b['late'] + b['absent'] == b['offered'] and b['unidentified_useful'] <= b['useful'],
            'receipt counts')
    for kind in ('useful', 'late'):
        n, nbytes = b[kind], b[kind + '_ip_bytes']
        require(28 * n <= nbytes <= (L.OVERSIZED + 28) * n, 'receipt byte range')
        if size is not None:
            require(nbytes == (size + 28) * n, 'size bytes')
    if size is not None:
        require(b['unidentified_useful'] == (b['useful'] if size == 0 else 0), 'empty receipts')


def buckets(tally):
    return {('all', None): tally['all'], **{(dim, name): bucket for dim in ('by_path', 'by_listener', 'by_size')
                                            for name, bucket in tally[dim].items()}}


def check_tally(tally, expected, parent=None):
    actual, plan = buckets(tally), buckets(expected)
    require(actual.keys() == plan.keys(), 'tally dimensions')
    for (dim, name), b in actual.items():
        check_bucket(b, plan[dim, name], int(name) if dim == 'by_size' else None)
        if parent is not None:
            require(all(b[k] <= parent[dim, name][k] for k in expected['all']), 'last second outside cycle')
    for dim in ('by_path', 'by_listener', 'by_size'):
        require(all(sum(b[k] for b in tally[dim].values()) == tally['all'][k] for k in expected['all']), dim)
    return actual


def check_traffic(r):
    cycles = r['cycles']
    require(isinstance(cycles, list) and len(cycles) == 8, 'cycle count')
    totals = []
    for c, plan in zip(cycles, L.cycle_plan(r['block'])):
        numbers(c, 'cycle gate_ip_bytes')
        numbers(c, 'stream_slip_ms start length', integer=False)
        require(all(c[k] == v for k, v in plan.items()), 'cycle identity')
        spec = c['scenario'], c['pattern'], c['first']
        tally = check_tally(c['tally'], offers(*spec, False))
        totals.append(tally)
        if c['scenario'] == 'stream':
            check_tally(c['last_second'], offers(*spec, True), tally)
            source = c['last_second']
        else:
            require(c['last_second'] is None and c['stream_slip_ms'] == 0, 'burst cohort')
            source = c['tally']
        require(c['gate_ip_bytes'] == source['all']['useful_ip_bytes'], 'gate bytes')
    busy = buckets(r['busy'])
    require(busy.keys() == totals[0].keys(), 'busy dimensions')
    for key, b in busy.items():
        require(all(type(b[k]) is int and b[k] == sum(t[key][k] for t in totals)
                    for k in totals[0][key]), 'busy cycle sums')
    check_bucket(r['busy_total'], r['busy']['all'])
    require(r['busy_total'] == r['busy']['all'] and r['busy_total']['offered'] == OFFERED, 'busy total')
    check_bucket(r['recovery'], dict(offered=12, offered_ip_bytes=3936, oversized_offered=0), 300)


def check_cost(r):
    c = r['cost']
    numbers(c, 'proxy_usec probe_usec driver_usec scope_usec conservative_usec offered throttled_usec nr_throttled')
    numbers(c, 'proxy_per_offered_us noise_s unattributed_s', integer=False)
    g = c['guest']
    numbers(g, 'nonidle_s softirq_s irq_s idle_s steal_s tick_s', integer=False)
    # Scope and leaves are read sequentially, not an atomic partition. Use
    # the actual scope clock, not a sum or the rounded unattributed field.
    require(c['scope_usec'] >= max(c[k] for k in ('proxy_usec', 'probe_usec', 'driver_usec')), 'scope CPU')
    residual = g['nonidle_s'] - c['scope_usec'] / 1e6
    require(c['offered'] == OFFERED and c['proxy_per_offered_us'] == round(c['proxy_usec'] / OFFERED, 3)
            and c['unattributed_s'] == round(residual, 3)
            and c['noise_s'] == round(residual - g['softirq_s'] - g['irq_s'], 3)
            and c['conservative_usec'] == c['proxy_usec'] + max(0, int(residual * 1e6)), 'CPU/noise')
    mem = r['memory']
    numbers(mem, 'total cgroup_peak peak_udp_tx peak_sampled_current peak_udp_r_included')
    numbers(mem['overlap_not_added'], 'qdisc_backlog_peak')
    require(mem['tx_charged'] is False and mem['total'] == mem['cgroup_peak'] + mem['peak_udp_tx']
            and 0 < mem['peak_sampled_current'] <= mem['cgroup_peak']
            and mem['peak_udp_tx'] >= r['retention']['peak_busy_t'], 'memory charge')
    events = mem['memory_events']
    for key in ('low', 'high', 'max', 'oom', 'oom_kill', 'oom_group_kill'):
        require(re.fullmatch('[0-9]+', events[key]), f'memory.events {key}')
    require(int(events['oom_group_kill']) <= int(events['oom_kill']), 'group OOM without kills')


def check_retention(r):
    arm = r['arm']
    enforced, buffers, _, _, build = ARMS[arm]
    workers = 2 if arm in L.TOPOLOGY else 1
    busy_workers = 2 if arm == 'P1' else 1
    require(r['ceilings'] == dict(memory_max=M_MAX, cpu_max=f'{workers * 100000} 100000', cpu_s=CPU_MAX_US / 1e6,
                                  conservative_cpu_s=CPU_CONSERVATIVE_MAX_US / 1e6, noise_s=NOISE_MAX_S), 'ceilings')
    ret, cfg = r['retention'], r['configured']
    numbers(cfg, 'arena store busy_sockets busy_kernel_sndbuf payload_allowance')
    numbers(ret, 'peak_held peak_cell_held peak_cell_bytes peak_busy_t busy_tb')
    numbers(ret['end'], 'held pending_down kernel_t')
    require(cfg['arena'] == workers * buffers * L.BUFFER_SIZE and cfg['store'] == (0 if build == 'product' else 262144)
            and cfg['busy_sockets'] == busy_workers * 2 and cfg['busy_kernel_sndbuf'] == ret['busy_tb'] > 0
            and cfg['payload_cap'] == PAYLOAD_CAP
            and cfg['payload_allowance'] == cfg['arena'] + cfg['store'] + ret['busy_tb'], 'configured payload')
    require(ret['peak_cell_held'] <= ret['peak_held'] <= workers * buffers, 'arena peak')
    if enforced:
        numbers(ret, 'cell_buffers_peak cell_bytes_peak')
        numbers(ret['end'], 'cell_bytes')
        require(0 < ret['cell_buffers_peak'] <= buffers and ret['cell_bytes_peak'] > 0
                and ret['peak_cell_held'] <= busy_workers * ret['cell_buffers_peak']
                and ret['peak_cell_bytes'] <= busy_workers * ret['cell_bytes_peak'], 'cell peak')
    else:
        # No bulk cell exists in B/T0; val() emits null, sampled peak() zero.
        require(ret['cell_buffers_peak'] is None and ret['cell_bytes_peak'] is None and ret['end']['cell_bytes'] is None
                and ret['peak_cell_held'] == ret['peak_cell_bytes'] == 0, 'unexpected cell')


def check_accounting(r):
    a, it = r['accounting'], r['integrity']
    pd, k = a['proxy_down'], a['kernel']
    reasons = 'oversized malformed admission backlog closing submission move budget'
    require(set(pd) == set(reasons.split()), 'rejection counters')
    numbers(pd, reasons)
    numbers(k, 'sndbuf_errors rcvbuf_errors client_rcvbuf_errors qdisc_drops socket_drops')
    numbers(a, 'cell_shed absent explained unexplained failed_down local_completed_down')
    numbers(r['qdisc'], 'drops')
    absent = r['busy_total']['absent'] + r['recovery']['absent']
    explained = sum(pd.values()) + k['rcvbuf_errors'] + k['client_rcvbuf_errors']
    require(a['absent'] == absent and a['explained'] == explained and a['unexplained'] == absent - explained
            and k['qdisc_drops'] == r['qdisc']['drops'] and a['cell_shed'] == pd['budget']
            and (ARMS[r['arm']][0] or not pd['budget']), 'accounting')
    # The first quiet probe can precede the baseline scrape. Its interval
    # isn't the busy interval: use quiet traffic only for the upper bound.
    possible = OFFERED + 12 + 1200
    completed = a['local_completed_down']
    require(completed + a['failed_down'] + sum(pd.values()) + r['retention']['end']['pending_down'] <= possible,
            'more downstream outcomes than offers')
    numbers(it, 'corrupt_n wrong_n duplicates empty_arrived oversized_arrived path_mismatch')
    if not (it['wrong_n'] or it['corrupt_n'] or it['duplicates']):
        require(completed >= OFFERED + 12 - absent, 'busy receipts exceed completions')
    for kind in ('wrong', 'corrupt'):
        samples = it[kind]
        require(isinstance(samples, list) and len(samples) == min(10, it[kind + '_n']), kind + ' witnesses')
        for s in samples:
            numbers(s, 'f')
            require(s['n'] in L.NAMES and s['f'] < L.PER, kind + ' sample')
            if kind == 'wrong' and 'header' in s:
                require(isinstance(s['header'], list) and len(s['header']) == 3
                        and all(type(x) is int and x >= 0 for x in s['header']), 'wrong header')
            else:
                numbers(s, 'len')
                if kind == 'corrupt' and s['len'] >= 4:
                    numbers(s, 'j')
                if kind == 'wrong':
                    require(isinstance(s['src'], list) and len(s['src']) == 2, 'wrong source')
    sizes = r['busy']['by_size']
    empty = sizes['0']['useful'] + sizes['0']['late']
    require(empty <= it['empty_arrived'] <= empty + it['duplicates'] and
            it['oversized_arrived'] == sizes['4097']['useful'] + sizes['4097']['late'], 'integrity receipts')


def recompute(r):
    """Reproduce the frozen reasons and gate witnesses, including on invalid rows."""
    check_numeric_domain(r)
    arm = r['arm']
    enforced, buffers, cap, byte_cap, _ = ARMS[arm]
    check_traffic(r)
    check_retention(r)
    check_cost(r)
    check_accounting(r)
    inv, fails, why = [], set(), []

    def fail(name, message):
        fails.add(name)
        why.append(message)

    if r['qdisc']['drops']:
        inv.append(f'qdisc dropped {r["qdisc"]["drops"]}')
    protected = r['protected']
    numbers(protected, 'udp_stray tcp_stray')
    require(type(protected['tcp_eof']) is bool, 'missing TCP EOF observation')
    for kind in ('udp', 'tcp'):
        p = protected[kind]
        numbers(p, 'n late missing slip_over_10ms unidentified')
        numbers(p, 'slip_max_ms', integer=False)
        late, missing, idx = p['late'], p['missing'], p['late_idx']
        require(p['n'] == 1200 and late + missing <= 1200 and p['unidentified'] == (300 if kind == 'udp' else 0)
                and isinstance(idx, list) and len(idx) == min(late, 20) and idx == sorted(set(idx))
                and all(type(i) is int and 0 <= i < 1200 for i in idx), 'probe counts')
        if missing == 1200:
            require(p['max_ms'] is None, 'RTT without replies')
        else:
            numbers(p, 'max_ms', integer=False)
            # Maxima are rounded to milliseconds with three decimal places;
            # equality at the boundary can accompany either exact count.
            require(p['max_ms'] >= 50 if late else p['max_ms'] <= 50, 'probe RTT')
        slip, over = p['slip_max_ms'], p['slip_over_10ms']
        require(over <= 1200 and (slip >= 10 if over else slip <= 10), 'probe slip')
        if slip > PROBE_SLIP_MAX_MS or over > p['n'] // 100:
            inv.append(f'probe generator slip {kind}: max {slip} ms, {over} over 10 ms')
        if late or missing:
            fail('protected', f'protected {kind}: {late} late, {missing} missing (max {p["max_ms"]} ms)')
    if protected['udp_stray'] or protected['tcp_stray']:
        fail('protected', 'protected stray replies')
    if max(c['stream_slip_ms'] for c in r['cycles']) > STREAM_SLIP_MAX_MS:
        inv.append('busy generator slip')
    cost, ret, a = r['cost'], r['retention'], r['accounting']
    if cost['noise_s'] > NOISE_MAX_S:
        inv.append(f'guest noise {cost["noise_s"]} s > {NOISE_MAX_S}')
    if cost['proxy_usec'] < 100:
        inv.append('proxy CPU below 100 clock increments')
    if enforced and not a['proxy_down']['budget']:
        inv.append('pressure precondition: no budget shed')
    if not enforced and ret['peak_held'] < buffers - 2:
        inv.append(f'pressure precondition: arena peak {ret["peak_held"]} of {buffers}')
    if arm.startswith('T') and ret['peak_busy_t'] < ret['busy_tb'] / 2:
        inv.append('pressure precondition: kernel send queue never above half its limit')
    integrity = {k: r['integrity'][k] for k in ('corrupt_n', 'wrong_n', 'duplicates', 'oversized_arrived', 'path_mismatch')}
    if any(integrity.values()) or a['proxy_down']['oversized'] < r['busy_total']['oversized_offered']:
        fail('integrity', f'integrity: {integrity}')
    if a['unexplained']:
        fail('accounting', f'unexplained absent {a["unexplained"]}')
    if cap and ret['cell_buffers_peak'] > cap:
        fail('bounded', f'cell held {ret["cell_buffers_peak"]} > {cap}')
    if byte_cap and ret['cell_bytes_peak'] > byte_cap:
        fail('bounded', f'cell bytes {ret["cell_bytes_peak"]} > {byte_cap}')
    if any(ret['end'][x] for x in ('held', 'pending_down', 'cell_bytes', 'kernel_t')):
        fail('quiescent', f'not quiescent at window + 2 s: {ret["end"]}')
    if r['recovery']['useful'] != 12:
        fail('recovery', f'recovery {r["recovery"]["useful"]}/12')
    low = [c['cycle'] for c in r['cycles'] if c['gate_ip_bytes'] < L.USEFUL_FLOOR]
    if low:
        fail('useful', f'useful-by-deadline below {L.USEFUL_FLOOR} in cycles {low}')
    if arm not in L.TOPOLOGY and arm != 'B' and r['configured']['payload_allowance'] > PAYLOAD_CAP:
        fail('memory-cap', 'configured payload allowance over 512 KiB + 5%')
    mem, ev = r['memory'], r['memory']['memory_events']
    if mem['total'] > M_MAX or any(int(ev[k]) for k in ('oom_kill', 'max', 'oom')):
        fail('memory-ceiling', f'memory total {mem["total"]} / events {ev}')
    if cost['proxy_usec'] > CPU_MAX_US or cost['conservative_usec'] > CPU_CONSERVATIVE_MAX_US:
        fail('cpu-ceiling', f'cpu {cost["proxy_usec"]} us, conservative {cost["conservative_usec"]} us')
    ex = r['exit']
    require(isinstance(ex, dict) and set(ex) == ({'p0', 'p1'} if arm == 'P2' else {'p0'})
            and all(type(v) is int or v == 'killed' for v in ex.values()), 'exit witnesses')
    if any(ex.values()):
        fail('exit', f'proxy exit {ex}')
    require(r['violations'] == why, 'recorded violations disagree')
    return inv, fails


def verify(rows, kernel, boot, blocks):
    problems = dict(identity=[], contradiction=[], missing=[], attempts=[])
    out = dict(problems=problems, recommended=None, copy_only=None)
    try:
        expected_kernel, expected_boot, drivers, builds = manifest()
    except (OSError, ValueError) as e:
        problems['identity'].append(str(e))
        return dict(out, status='invalid-identity')
    if (kernel, boot, blocks) != (expected_kernel, expected_boot, 4):
        problems['identity'].append('not the contracted kernel/boot/four blocks')
    seen, checked, lanes = set(), [], set()
    for r in rows:
        if not isinstance(r, dict) or 'arm' not in r or 'block' not in r or '_no_output' in r or 'invalid' in r:
            problems['attempts'].append('no complete output')
            continue
        arm, block = r['arm'], r['block']
        if type(arm) is not str or arm not in ARMS or type(block) is not int or block not in range(1, 5):
            problems['identity'].append('unscheduled arm/block')
            continue
        lab = f'{arm}-b{block}'
        if lab in seen:
            problems['attempts'].append(lab)
            continue
        seen.add(lab)
        build = ARMS[arm][4]
        group = 'topology' if arm in L.TOPOLOGY else 'main'
        role = dict(B='counterexample', T0='negative-control', Xm='integrity-negative').get(
            arm, 'topology' if group == 'topology' else 'candidate')
        binary = r.get('binary')
        if (r.get('kernel') != kernel or r.get('boot_id') != boot or r.get('driver_sha256') != drivers
                or (r.get('sha256'), r.get('version')) != builds[build] or r.get('label') != lab
                or r.get('group') != group or r.get('role') != role or not isinstance(binary, str)
                or not binary.endswith('/zl4-' + build) or not isinstance(r.get('scope'), str)
                or not re.search(rf'/z184-{lab}-[0-9]+-[0-9]+\.scope$', r['scope'])):
            problems['identity'].append(f'{lab}: lane/build/driver identity')
            continue
        lanes.add(os.path.dirname(binary))
        try:
            inv, fails = recompute(r)
            # The driver appends exit after sorting the other failures.
            gates = sorted(fails - {'exit'}) + (['exit'] if 'exit' in fails else [])
            require(r['invalid_reasons'] == inv and r['gate_failures'] == gates
                    and r['protected_failed'] is ('protected' in fails) and r['integrity_failed'] is ('integrity' in fails),
                    'recorded outcome disagrees')
        except (KeyError, TypeError, ValueError, AttributeError, OverflowError) as e:
            problems['contradiction'].append(f'{lab}: {e}')
            continue
        checked.append(r)
    if len(lanes) > 1:
        problems['identity'].append('mixed binary directories')
    problems['missing'] = [f'{a}-b{b}' for b in range(1, 5) for a in ARMS if f'{a}-b{b}' not in seen]
    if problems['identity']:
        return dict(out, status='invalid-identity')
    if problems['contradiction'] or problems['attempts']:
        return dict(out, status='invalid-contradiction')
    if problems['missing']:
        return dict(out, status='incomplete')
    v = L.lane_verdict(checked)
    c = v['controls']
    v['controls_raw'] = dict(B_witnessed=c['B_protected_failures'], Xm_rows=c['Xm_rows'], Xm_witnessed=c['Xm_integrity_failed'])
    v['problems'] = problems
    if v['status'] != 'decided':
        v['recommended'] = v['copy_only'] = None
    return v


def unique_object(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs), 'duplicate JSON field')
    return obj


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('rows')
    ap.add_argument('--kernel', required=True)
    ap.add_argument('--boot', required=True)
    ap.add_argument('--blocks', type=int, default=4)
    ap.add_argument('--json', action='store_true')
    a = ap.parse_args()
    try:
        with open(a.rows) as f:
            rows = [json.loads(ln, object_pairs_hook=unique_object) for ln in f if ln.strip()]
        v = verify(rows, a.kernel, a.boot, a.blocks)
    except (OSError, ValueError) as e:
        v = dict(status='invalid-contradiction', problems={'input': str(e)})
    print(json.dumps({k: v.get(k) for k in ('status', 'qualifying', 'config_qualifying', 'recommended', 'copy_only',
                                            'controls_raw', 'problems')}, default=str))
    if a.json:
        print(json.dumps(v, default=str))
    if v['status'] != 'decided':
        sys.exit(2)
    sys.exit(0 if v.get('config_qualifying') else 1)


if __name__ == '__main__':
    main()
