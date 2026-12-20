"""Summarize #182 cell_budget rows: one line per row, from the raw JSON only.

    python3 summarize.py z156-floor/final-de08aec/rows.jsonl [...]
"""
import json
import sys


def shed_by_scope(window):
    out = {}
    for labels, v in (window or {}).get('shed', {}).items():
        scope = labels.split('scope="')[1].split('"')[0]
        kind = labels.split('kind="')[1].split('"')[0]
        out[f'{scope}/{kind}'] = out.get(f'{scope}/{kind}', 0) + v
    return out


for path in sys.argv[1:]:
    print(f'== {path}')
    for line in open(path):
        r = json.loads(line)
        if 'invalid' in r:
            row = r.get('row') or {}
            print(f"{row.get('label', '?'):24} INVALID {r['invalid']}")
            continue
        verdict = 'PASS' if not r.get('violations') else 'FAIL'
        sc = r['scenario']
        bits = [f"{r['label']:24}", f"{r['role']:14}", verdict, f"sha={r['sha256'][:8]}"]
        if r.get('check_rc'):
            bits.append(f"-t rc={r['check_rc']}")
        elif sc in ('flows',):
            fw, ae, sw = r['first_wave'], r['after_expiry'], r['second_wave']
            bits.append(f"admitted={len(fw['backend'])}/8 refused={fw['refused']} flows={fw['flows']} "
                        f"after_expiry={ae['flows']} readmitted={len(sw['backend'])} peak={sw['flows_peak']}")
        elif sc == 'retire':
            rt, nw, ac = r['retiring'], r['new_while_retiring'], r['after_completion']
            bits.append(f"retiring flows={rt['flows']} held={rt['cell_held']}/{rt['bufs_held']} "
                        f"new_while_retiring={'admitted' if nw['backend_got'] else 'refused'}({nw['refused']}) "
                        f"after: flows={ac['flows_before_new']} held={ac['cell_held']} new={ac['backend_got']}")
        else:
            p, w, rl, q = r['pressure'], r['window'], r['relief'], r['quiescent']
            pr = r['protected']
            bits.append(f"held={p['bufs_held']} pending={p.get('cell_pending') if p.get('cell_pending') is not None else p.get('udp_pending')}")
            if pr['quiet_before_relief'] is not None:
                bits.append(f"quiet={pr['quiet_before_relief']}/{pr.get('quiet_offered', 12)} oldest={pr['quiet_oldest_ms']}ms")
            if pr['tcp']:
                bits.append(f"tcp={'ok' if pr['tcp']['ok'] else 'stalled'} {pr['tcp']['ms']}ms")
            bits.append(f"peak={w['cell_peak']} lpeak={list(w['listener_peaks'].values())}")
            bits.append(f"shed={shed_by_scope(w)}")
            bits.append(f"offered={sum(rl['sent'].values())} received={sum(rl['received'].values())} "
                        f"shed_total={rl['shed']} qdisc={rl.get('qdisc_dropped')}")
            bits.append(f"quiescent held={q['bufs_held']} pending={q['pending']}")
        print(' '.join(str(b) for b in bits))
