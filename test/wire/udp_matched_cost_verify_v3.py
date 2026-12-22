"""Offline consistency gate for one #184 matched-cost lane run with DRIVER v3 (v2 + prober v3)
(persistent observer). Separately versioned: the ab9672d verifier
(udp_matched_cost_verify.py) is unchanged and still rejects v2 rows; this one
rejects ab9672d rows. All gate and validity rules are that verifier's
(`recompute`, frozen thresholds); v2 adds only the observer's own evidence.

    python3 -IB test/wire/udp_matched_cost_verify_v3.py RUN/rows.jsonl --kernel K --boot B [--json]

The row series files must sit in RUN/series/. Exit 0 decided with a
configuration-only qualifier; 1 decided without one; 2 incomplete,
contradictory or invalid evidence. Not provenance: check calibration, the
lane manifest and execution separately.
"""
import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import udp_matched_cost_lib as L  # noqa: E402
import udp_matched_cost_verify as V  # noqa: E402

HERE = Path(__file__).resolve().parent
MANIFEST = HERE.parents[1] / 'docs/research/data/2026-12-21-issue184-matched-cost-v3/manifest.txt'
MANIFEST_SHA = '04a563511c8f8f5f6f907f24822bcc3a98d53d6f9b490ff7e048e2fbfa72ebf9'
GAP_MAX_MS = 250.0
PERIOD = .050
require = V.require


def manifest():
    data = MANIFEST.read_bytes()
    require(hashlib.sha256(data).hexdigest() == MANIFEST_SHA, 'unexpected v3 manifest')
    kernel = boot = None
    drivers, builds = {}, {}
    for line in data.decode().splitlines():
        f = line.split(' ', 3)
        if f[0] == 'kernel':
            kernel = f[1]
        elif f[0] == 'boot':
            boot = f[1]
        elif f[0] in ('driver', 'script'):
            require(hashlib.sha256((HERE / f[1]).read_bytes()).hexdigest() == f[2], f[1])
            if f[0] == 'driver':
                drivers[f[1]] = f[2]
        elif f[0] == 'build':
            builds[f[1][4:]] = (f[2], f[3])
    require(kernel and boot and len(drivers) == 5 and set(builds) == {'product', 'detach', 'mutant'}, 'manifest content')
    return kernel, boot, drivers, builds


def observer(r, series_dir):
    """Recompute the observer's coverage and sampled peaks from the hashed
    series; returns the observer invalid reasons the driver must have added."""
    o = r['observer']
    require(o['version'] == 'persistent-netlink-v2' and o['period_ms'] == 50 and o['gap_max_ms'] == GAP_MAX_MS, 'observer version')
    require(o['bracket']['problems'] == [] and o['bracket']['sockets'] == o['manifest_inodes'] > 0, 'observer bracket')
    require(re.fullmatch(r'[A-Za-z0-9]+-b[1-4]\.json', o['series_file']) and o['series_file'] == f'{r["label"]}.json', 'series name')
    blob = (series_dir / o['series_file']).read_bytes()
    require(hashlib.sha256(blob).hexdigest() == o['series_sha256'], 'series hash')
    s = json.loads(blob, object_pairs_hook=V.unique_object)
    require(s['label'] == r['label'] and isinstance(s['series'], list) and isinstance(s['errors'], list), 'series shape')
    w0 = s['w0']
    require(type(w0) is float and math.isfinite(w0) and w0 > 0, 'series w0')
    ser = s['series']
    errs = [x for x in ser if 'error' in x]
    require(len(errs) == len(s['errors']), 'series errors')
    ts = [x['t'] for x in ser]
    require(all(type(t) in (int, float) and math.isfinite(t) and t > 0 for t in ts) and ts == sorted(ts), 'series time')
    dues = [x['due'] for x in ser]
    require(all(abs((b - a) - PERIOD) < 1e-3 for a, b in zip(dues, dues[1:])), 'constant-rate schedule')
    good = [x for x in ser if 'error' not in x]
    last = {}
    for x in good:
        V.check_numeric_domain({k: v for k, v in x.items() if k not in ('t', 'due')})
        for k in ('packets', 'bytes', 'drops', 'overlimits', 'requeues'):
            require(x['qdisc'][k] >= last.get(k, 0), 'qdisc counter went back')
            last[k] = x['qdisc'][k]
    require(last.get('drops', 0) <= r['qdisc']['drops'], 'series drops beyond the end count')
    inside = [t for t in ts if w0 - .5 <= t <= w0 + L.WINDOW + 2.0]
    gaps = [b - a for a, b in zip(inside, inside[1:])]
    st = dict(samples=len(ser), failed=len(errs), window_samples=len(inside),
              first_ok=bool(inside) and inside[0] <= w0, last_ok=bool(inside) and inside[-1] >= w0 + L.WINDOW,
              gap_max_ms=round(max(gaps) * 1e3, 3) if gaps else None,
              read_ms_max=max((x['read_ms'] for x in ser), default=None),
              read_ms_median=sorted(x['read_ms'] for x in ser)[len(ser) // 2] if ser else None)
    require(o['stats'] == st, 'observer stats')
    # Sampled peaks are the series maxima (not true maxima): recompute.
    pk = lambda k: max((x[k] or 0) for x in good) if good else None
    ret, mem = r['retention'], r['memory']
    require(ret['peak_held'] == pk('held') and ret['peak_cell_held'] == pk('cell_held')
            and ret['peak_cell_bytes'] == pk('cell_bytes') and ret['peak_busy_t'] == pk('busy_t')
            and mem['peak_udp_tx'] == pk('udp_t') and mem['peak_udp_r_included'] == pk('udp_r')
            and mem['overlap_not_added']['qdisc_backlog_peak'] == pk('qdisc_backlog')
            and mem['peak_sampled_current'] == pk('mem_current'), 'sampled peaks')
    inv = []
    if st['failed']:
        inv.append(f'observer: {st["failed"]} failed samples')
    if not (st['first_ok'] and st['last_ok']) or st['gap_max_ms'] is None or st['gap_max_ms'] > GAP_MAX_MS:
        inv.append(f'observer: coverage (gap max {st["gap_max_ms"]} ms)')
    return inv


def verify(rows, kernel, boot, blocks, series_dir):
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
        if type(arm) is not str or arm not in V.ARMS or type(block) is not int or block not in range(1, 5):
            problems['identity'].append('unscheduled arm/block')
            continue
        lab = f'{arm}-b{block}'
        if lab in seen:
            problems['attempts'].append(lab)
            continue
        seen.add(lab)
        build = V.ARMS[arm][4]
        group = 'topology' if arm in L.TOPOLOGY else 'main'
        role = dict(B='counterexample', T0='negative-control', Xm='integrity-negative').get(
            arm, 'topology' if group == 'topology' else 'candidate')
        binary = r.get('binary')
        if (r.get('kernel') != kernel or r.get('boot_id') != boot or r.get('driver_sha256') != drivers
                or r.get('driver_version') != 'v3'
                or (r.get('sha256'), r.get('version')) != builds[build] or r.get('label') != lab
                or r.get('group') != group or r.get('role') != role or not isinstance(binary, str)
                or not binary.endswith('/zl4-' + build) or not isinstance(r.get('scope'), str)
                or not re.search(rf'/z184-{lab}-[0-9]+-[0-9]+\.scope$', r['scope'])):
            problems['identity'].append(f'{lab}: lane/build/driver identity')
            continue
        lanes.add(os.path.dirname(binary))
        try:
            inv, fails = V.recompute(r)
            inv += observer(r, series_dir)
            gates = sorted(fails - {'exit'}) + (['exit'] if 'exit' in fails else [])
            require(r['invalid_reasons'] == inv and r['gate_failures'] == gates
                    and r['protected_failed'] is ('protected' in fails) and r['integrity_failed'] is ('integrity' in fails),
                    'recorded outcome disagrees')
        except (KeyError, TypeError, ValueError, AttributeError, OverflowError, OSError) as e:
            problems['contradiction'].append(f'{lab}: {e}')
            continue
        checked.append(r)
    if len(lanes) > 1:
        problems['identity'].append('mixed binary directories')
    problems['missing'] = [f'{a}-b{b}' for b in range(1, 5) for a in V.ARMS if f'{a}-b{b}' not in seen]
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
            rows = [json.loads(ln, object_pairs_hook=V.unique_object) for ln in f if ln.strip()]
        v = verify(rows, a.kernel, a.boot, a.blocks, Path(a.rows).resolve().parent / 'series')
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
