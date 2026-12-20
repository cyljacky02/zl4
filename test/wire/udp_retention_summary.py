"""Summarise udp_retention.py rows (#184): one line per row, then per arm.

    python3 udp_retention_summary.py rows.jsonl [more.jsonl ...]

Reads only fields the driver wrote. An invalid row counts against its arm;
an arm qualifies only when every one of its rows exited 0 (contract)."""
import json
import sys
from collections import defaultdict

rows = [json.loads(ln) for f in sys.argv[1:] for ln in open(f) if ln.strip()]
arms = defaultdict(list)
print(f'{"label":14} {"verdict":8} {"useful":>6} {"late":>5} {"absent":>6} {"uIPB":>7} {"lastIPB":>7} '
      f'{"pUDPms":>7} {"pTCPms":>7} {"mem":>7} {"cpu_us":>6} notes')
for r in rows:
    label = r.get('label') or r.get('args', '?')
    if 'invalid' in r:
        print(f'{label:14} INVALID  {r["invalid"]}')
        arms[r.get('arm', '?')].append(False)
        continue
    inv, bad = r.get('invalid_reasons', []), r.get('violations', [])
    verdict = 'INVALID' if inv else ('FAIL' if bad else 'PASS')
    arms[r['arm']].append(verdict == 'PASS')
    b = r.get('busy', {})
    last = r.get('busy_last_second', {}).get('useful_ip_bytes', '')
    pu, pt = r.get('protected', {}).get('udp', {}), r.get('protected', {}).get('tcp', {})
    print(f'{label:14} {verdict:8} {b.get("useful", ""):>6} {b.get("late", ""):>5} {b.get("absent", ""):>6} '
          f'{b.get("useful_ip_bytes", ""):>7} {last:>7} {pu.get("max_ms") or "-":>7} {pt.get("max_ms") or "-":>7} '
          f'{r.get("memory", {}).get("total", ""):>7} {r.get("cpu", {}).get("per_offered_us", ""):>6} '
          f'{"; ".join(inv + bad)[:220]}')
print()
for a, ok in arms.items():
    print(f'arm {a}: {sum(ok)}/{len(ok)} rows pass -> {"qualifies" if ok and all(ok) else "does not qualify"}')
