"""Summarize one #184 matched-cost lane (rows.jsonl) under the contract.

    python3 -IB test/wire/udp_matched_cost_summary.py RUN/rows.jsonl [--json]

Exit 0: decided with a configuration-only qualifier; 1: decided without one
(no arm, or the copy arm alone, which still needs owner review); 2: invalid
controls, incomplete evidence or unreadable rows. Never pools lanes.
"""
import json
import os
import sys
from collections import defaultdict

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import udp_matched_cost_lib as L  # noqa: E402

path = sys.argv[1]
rows = []
for ln in open(path):
    ln = ln.strip()
    if not ln:
        continue
    r = json.loads(ln)
    if 'arm' not in r or 'block' not in r:
        # a watchdog/crash line: keep its label as an invalid attempt
        lab = r.get('label', '')
        arm, _, b = lab.rpartition('-b')
        r = dict(arm=arm, block=int(b) if b.isdigit() else 0, label=lab, invalid_reasons=[r.get('invalid', 'unreadable')],
                 group='topology' if arm in L.TOPOLOGY else 'main')
    r.setdefault('invalid_reasons', [])
    r.setdefault('gate_failures', [])
    rows.append(r)
# One row per (arm, block): the first attempt counts; later attempts are reported, not substituted.
seen, counted, extra = set(), [], []
for r in rows:
    k = (r['arm'], r['block'])
    (extra if k in seen else counted).append(r)
    seen.add(k)
hashes = {json.dumps(r.get('driver_sha256'), sort_keys=True) for r in counted if r.get('driver_sha256')}
v = L.lane_verdict(counted)
v['driver_versions'] = len(hashes)
if len(hashes) > 1:
    v['status'] = 'invalid-mixed-driver'
v['extra_attempts'] = [r.get('label') for r in extra]

print(f'rows {len(counted)} (+{len(extra)} later attempts), blocks {v["blocks"]}, driver versions {len(hashes)}')
print(f'{"row":<8} {"st":<4} {"cpu_ms":>8} {"cons_ms":>8} {"mem_MiB":>8} {"useful_B":>9} {"useful":>6} {"late":>5} {"absent":>6} '
      f'{"slowB":>8} {"fastB":>8} {"A0/A1 useful":>13} {"maxU":>7} {"maxT":>7}  failures / invalid')
for r in sorted(counted, key=lambda r: (r['group'], r['arm'], r['block'])):
    st = 'INV' if r['invalid_reasons'] else ('FAIL' if r['gate_failures'] else 'ok')
    c, bt, b = r.get('cost', {}), r.get('busy_total', {}), r.get('busy', {})
    bp = b.get('by_path', {})
    bl = b.get('by_listener', {})
    pu = r.get('protected', {})
    print(f'{r.get("label", ""):<8} {st:<4} {c.get("proxy_usec", 0) / 1e3:>8.1f} {c.get("conservative_usec", 0) / 1e3:>8.1f} '
          f'{r.get("memory", {}).get("total", 0) / 1048576:>8.2f} {bt.get("useful_ip_bytes", 0):>9} {bt.get("useful", 0):>6} '
          f'{bt.get("late", 0):>5} {bt.get("absent", 0):>6} {bp.get("slow", {}).get("useful_ip_bytes", 0):>8} '
          f'{bp.get("fast", {}).get("useful_ip_bytes", 0):>8} '
          f'{bl.get("A0", {}).get("useful", 0):>6}/{bl.get("A1", {}).get("useful", 0):<6} '
          f'{pu.get("udp", {}).get("max_ms") or 0:>7.1f} {pu.get("tcp", {}).get("max_ms") or 0:>7.1f}  '
          f'{",".join(r["gate_failures"])} {"; ".join(r["invalid_reasons"])}')

# Observational splits (not gates): pattern, first listener, path, listener.
obs = defaultdict(lambda: defaultdict(int))
for r in counted:
    if r['invalid_reasons']:
        continue
    for c in r.get('cycles', []):
        for key in (f'{c["scenario"]}/{c["pattern"]}', f'{c["scenario"]}/first={c["first"]}'):
            t = c['tally']
            obs[(r['arm'], key)]['useful_ip_bytes'] += t['all']['useful_ip_bytes']
            obs[(r['arm'], key)]['slow_useful_ip_bytes'] += t['by_path'].get('slow', {}).get('useful_ip_bytes', 0)
            obs[(r['arm'], key)]['A0_useful'] += t['by_listener'].get('A0', {}).get('useful', 0)
            obs[(r['arm'], key)]['A1_useful'] += t['by_listener'].get('A1', {}).get('useful', 0)
            obs[(r['arm'], key)]['gate_min'] = min(obs[(r['arm'], key)].get('gate_min', 10 ** 9), c['gate_ip_bytes'])
print('\nobservational (valid rows; not gates): arm scenario/split useful_ip_bytes slow_useful_ip_bytes A0_useful A1_useful min_gate_bytes')
for (arm, key), d in sorted(obs.items()):
    print(f'  {arm:<3} {key:<20} {d["useful_ip_bytes"]:>9} {d["slow_useful_ip_bytes"]:>9} {d["A0_useful"]:>6} {d["A1_useful"]:>6} {d["gate_min"]:>7}')
print('\nverdict:', json.dumps({k: v[k] for k in ('status', 'qualifying', 'config_qualifying', 'recommended', 'copy_only', 'controls')}))
print('arms:', json.dumps({a: (s['status'], s['failures'], s['valid_rows']) for a, s in v['arms'].items()}))
print('cpu:', json.dumps(v['cpu']))
if 'ranking' in v:
    print('ranking:', json.dumps(v['ranking']))
print('topology:', json.dumps({a: (s['status'], s['failures'], s['valid_rows']) for a, s in v['topology']['arms'].items()}),
      v['topology']['label'])
if '--json' in sys.argv:
    print(json.dumps(v))
if v['status'] != 'decided':
    sys.exit(2)
sys.exit(0 if v['config_qualifying'] else 1)
