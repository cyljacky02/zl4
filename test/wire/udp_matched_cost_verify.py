"""Fail-closed verifier for one #184 matched-cost lane (separately versioned
successor of udp_matched_cost_summary.py; same frozen ab9672d thresholds).

    python3 -IB test/wire/udp_matched_cost_verify.py RUN/rows.jsonl --kernel K --boot B [--blocks 4] [--json]

Unlike the frozen summary it trusts no recorded verdict: it requires the
expected kernel, boot id, one driver version, a consistent build per arm and
every scheduled (arm, block) row; recomputes every validity rule and gate
from the raw fields; and treats any disagreement with the recorded outcome,
or a missing raw field, as a contradiction. Controls count only raw
witnesses (counters), never flags. Only then does it apply the contract's
verdict (udp_matched_cost_lib.lane_verdict).

Exit 0 decided with a configuration-only qualifier; 1 decided without one;
2 anything else (invalid identity, contradiction, incomplete, invalid
controls). Never pools lanes. A CLI verdict is not acceptance by itself.
"""
import argparse
import json
import os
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
TAG = {'product': None, 'detach': 'detach-detach', 'mutant': 'detach-mutant'}
RECOMPUTED = {'protected', 'integrity', 'accounting', 'bounded', 'quiescent', 'recovery', 'useful',
              'memory-cap', 'memory-ceiling', 'cpu-ceiling', 'exit'}


class Missing(Exception):
    pass


def g(d, *path):
    for k in path:
        if not isinstance(d, dict) or k not in d:
            raise Missing('.'.join(map(str, path)))
        d = d[k]
    return d


def recompute(r):
    """(invalid reasons, gate failures) from raw fields only."""
    arm = r['arm']
    enforced, buffers, cap, byte_cap, _ = ARMS[arm]
    inv, fails = [], set()
    if g(r, 'qdisc', 'drops') != 0:
        inv.append('qdisc drops')
    for kind in ('udp', 'tcp'):
        p = g(r, 'protected', kind)
        if g(p, 'slip_max_ms') is None or p['slip_max_ms'] > PROBE_SLIP_MAX_MS or g(p, 'slip_over_10ms') > g(p, 'n') // 100:
            inv.append(f'probe slip {kind}')
        if g(p, 'n') != 1200:
            inv.append(f'probe count {kind}')
        if g(p, 'late') or g(p, 'missing'):
            fails.add('protected')
    if g(r, 'protected', 'udp_stray') or g(r, 'protected', 'tcp_stray'):
        fails.add('protected')
    cycles = g(r, 'cycles')
    if len(cycles) != 8:
        inv.append('cycle count')
    if max(g(c, 'stream_slip_ms') for c in cycles) > STREAM_SLIP_MAX_MS:
        inv.append('stream slip')
    if g(r, 'cost', 'noise_s') > NOISE_MAX_S:
        inv.append('guest noise')
    if g(r, 'cost', 'proxy_usec') < 100:
        inv.append('proxy cpu below resolution')
    pd = g(r, 'accounting', 'proxy_down')
    if enforced:
        if g(pd, 'budget') == 0:
            inv.append('pressure: no budget shed')
    elif (g(r, 'retention', 'peak_held') or 0) < buffers - 2:
        inv.append('pressure: arena')
    if arm.startswith('T') and (g(r, 'retention', 'peak_busy_t') or 0) < g(r, 'retention', 'busy_tb') / 2:
        inv.append('pressure: kernel send queue')
    it = g(r, 'integrity')
    if any(g(it, k) for k in ('corrupt_n', 'wrong_n', 'duplicates', 'oversized_arrived', 'path_mismatch')) \
            or g(pd, 'oversized') < g(r, 'busy_total', 'oversized_offered'):
        fails.add('integrity')
    if g(r, 'busy_total', 'offered') != OFFERED or g(r, 'cost', 'offered') != OFFERED:
        inv.append('offered count')
    absent = g(r, 'busy_total', 'absent') + g(r, 'recovery', 'absent')
    k = g(r, 'accounting', 'kernel')
    explained = sum(pd.values()) + g(k, 'rcvbuf_errors') + g(k, 'client_rcvbuf_errors')
    if absent != explained:
        fails.add('accounting')
    ret = g(r, 'retention')
    if cap and (g(ret, 'cell_buffers_peak') or 0) > cap:
        fails.add('bounded')
    if byte_cap and (g(ret, 'cell_bytes_peak') or 0) > byte_cap:
        fails.add('bounded')
    if any(g(ret, 'end', x) for x in ('held', 'pending_down', 'cell_bytes', 'kernel_t')):
        fails.add('quiescent')
    if g(r, 'recovery', 'useful') != g(r, 'recovery', 'offered') or g(r, 'recovery', 'offered') != 12:
        fails.add('recovery')
    if any(g(c, 'gate_ip_bytes') < L.USEFUL_FLOOR for c in cycles):
        fails.add('useful')
    if arm in L.TOPOLOGY:
        pass
    elif arm != 'B' and g(r, 'configured', 'payload_allowance') > PAYLOAD_CAP:
        fails.add('memory-cap')
    ev = g(r, 'memory', 'memory_events')
    if g(r, 'memory', 'total') > M_MAX or int(ev.get('oom_kill', 0)) or int(ev.get('max', 0)) or int(ev.get('oom', 0)):
        fails.add('memory-ceiling')
    if g(r, 'cost', 'proxy_usec') > CPU_MAX_US or g(r, 'cost', 'conservative_usec') > CPU_CONSERVATIVE_MAX_US:
        fails.add('cpu-ceiling')
    ex = g(r, 'exit')
    if not isinstance(ex, dict) or len(ex) != (2 if arm == 'P2' else 1) or any(v != 0 for v in ex.values()):
        fails.add('exit')
    return inv, fails


def verify(rows, kernel, boot, blocks):
    problems = dict(identity=[], contradiction=[], missing=[], attempts=[])
    counted, seen = [], set()
    for r in rows:
        if 'arm' not in r or 'block' not in r:
            lab = str(r.get('label', ''))
            arm, _, b = lab.rpartition('-b')
            problems['attempts'].append(lab or 'unlabelled no-output row')
            r = dict(arm=arm, block=int(b) if b.isdigit() else 0, label=lab, invalid_reasons=['no output'],
                     gate_failures=[], group='topology' if arm in L.TOPOLOGY else 'main', _no_output=True)
        key = (r['arm'], r['block'])
        if key in seen:
            problems['attempts'].append(r.get('label'))
            continue
        seen.add(key)
        counted.append(r)
    drivers = set()
    builds = {}
    checked = []
    for r in counted:
        if r.get('_no_output'):
            checked.append(dict(r))
            continue
        if r['arm'] not in ARMS:
            problems['identity'].append(f'unknown arm {r["arm"]}')
            continue
        lab = r.get('label')
        if r.get('kernel') != kernel or r.get('boot_id') != boot:
            problems['identity'].append(f'{lab}: kernel/boot')
        ds = r.get('driver_sha256')
        if not isinstance(ds, dict) or not ds or not all(isinstance(v, str) and len(v) == 64 for v in ds.values()):
            problems['identity'].append(f'{lab}: no driver hashes')
        else:
            drivers.add(json.dumps(ds, sort_keys=True))
        build = ARMS[r['arm']][4]
        ver, sha = r.get('version') or '', r.get('sha256')
        tag = TAG[build]
        if not sha or (tag and tag not in ver) or (not tag and 'detach' in ver):
            problems['identity'].append(f'{lab}: binary/version not the {build} build')
        else:
            builds.setdefault(build, set()).add(sha)
        try:
            inv, fails = recompute(r)
        except Missing as e:
            problems['contradiction'].append(f'{lab}: raw field missing {e}')
            continue
        rec_inv = bool(r.get('invalid_reasons'))
        rec_fail = set(r.get('gate_failures') or []) & RECOMPUTED
        if rec_inv != bool(inv) or (not inv and rec_fail != fails):
            problems['contradiction'].append(f'{lab}: recorded invalid={rec_inv} failures={sorted(rec_fail)}, '
                                             f'raw invalid={inv} failures={sorted(fails)}')
            continue
        if bool(r.get('protected_failed')) != ('protected' in fails) or bool(r.get('integrity_failed')) != ('integrity' in fails):
            problems['contradiction'].append(f'{lab}: control flags disagree with raw counters')
            continue
        checked.append(dict(r, invalid_reasons=inv, gate_failures=sorted(fails),
                            protected_failed='protected' in fails, integrity_failed='integrity' in fails))
    if len(drivers) != 1:
        problems['identity'].append(f'{len(drivers)} driver versions')
    for b, shas in builds.items():
        if len(shas) != 1:
            problems['identity'].append(f'build {b}: {len(shas)} binaries')
    for b in range(1, blocks + 1):
        for a in ARMS:
            if (a, b) not in seen:
                problems['missing'].append(f'{a}-b{b}')
    out = dict(problems=problems, recommended=None)
    if problems['identity']:
        out['status'] = 'invalid-identity'
        return out
    if problems['contradiction']:
        out['status'] = 'invalid-contradiction'
        return out
    v = L.lane_verdict(checked)
    # Controls from raw witnesses only (checked rows carry recomputed flags).
    xm = [r for r in checked if r['arm'] == 'Xm']
    xm_witnessed = [r for r in xm if not r.get('_no_output') and r['integrity_failed']]
    b_witnessed = [r for r in checked if r['arm'] == 'B' and not r['invalid_reasons'] and r['protected_failed']]
    controls_ok = len(b_witnessed) >= 1 and len(xm) >= L.MIN_VALID_ROWS and len(xm_witnessed) == len(xm)
    v['controls_raw'] = dict(B_witnessed=len(b_witnessed), Xm_rows=len(xm), Xm_witnessed=len(xm_witnessed))
    v['problems'] = problems
    if problems['missing']:
        v['status'] = 'incomplete'
    elif not controls_ok:
        v['status'] = 'invalid-controls'
    if v['status'] != 'decided':
        v['recommended'] = None
        v['copy_only'] = None
    return v


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('rows')
    ap.add_argument('--kernel', required=True)
    ap.add_argument('--boot', required=True)
    ap.add_argument('--blocks', type=int, default=4)
    ap.add_argument('--json', action='store_true')
    a = ap.parse_args()
    rows = [json.loads(ln) for ln in open(a.rows) if ln.strip()]
    v = verify(rows, a.kernel, a.boot, a.blocks)
    print(json.dumps({k: v.get(k) for k in ('status', 'qualifying', 'config_qualifying', 'recommended', 'copy_only',
                                            'controls_raw', 'problems')}, default=str))
    if a.json:
        print(json.dumps(v, default=str))
    if v['status'] != 'decided':
        sys.exit(2)
    sys.exit(0 if v.get('config_qualifying') else 1)


if __name__ == '__main__':
    main()
