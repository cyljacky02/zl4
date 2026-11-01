#!/usr/bin/env python3
"""Per-artifact counts; post-opt hits attributed to pre-opt AFFECTED casts by (loc, types)."""
import json
import sys
from collections import Counter, defaultdict

short = {
    'std\\os\\linux.zig:1044': 'errno', 'std\\math.zig:1077': 'math.cast',
    'std\\math.zig:1343': 'lossyCast', 'std\\Io\\Threaded.zig:2915': 'Threaded:2915',
    'std\\Progress.zig:615': 'Progress:615', 'std\\Progress.zig:616': 'Progress:616',
    'std\\json\\static.zig:784': 'json:784',
}
print(f"{'artifact':18s} {'post nuw nsw':>12s} {'AFF':>4s} {'amb':>3s} {'post nsw':>8s} {'AFF':>4s} {'amb':>3s} | {'pre nsw':>7s} {'AFF':>4s} {'s->s':>4s} {'load':>4s} | AFFECTED source sites")
for a in sys.argv[1:]:
    pre = json.load(open(f'ir/{a}.pre.json'))
    post = json.load(open(f'ir/{a}.post.json'))
    kinds = defaultdict(set)
    cls = Counter()
    sites = set()
    for t in pre['truncs']:
        cls[t['cls']] += 1
        c = t['chain'][0]
        kinds[(c[0], c[1], c[2], t['sty'], t['dty'])].add(t['cls'])
        if t['cls'] == 'AFFECTED':
            loc = f'{c[0]}:{c[1]}'
            sites.add(short.get(loc, loc))
    aff_locs = {k[:3] for k, v in kinds.items() if 'AFFECTED' in v}
    pc = Counter()
    for t in post['truncs']:
        if not t['chain']:
            pc[(t['flags'], 'nodbg')] += 1
            continue
        c = t['chain'][0]
        k = (c[0], c[1], c[2], t['sty'], t['dty'])
        v = kinds.get(k)
        if v is not None:
            tag = 'AFF' if v == {'AFFECTED'} else ('amb' if 'AFFECTED' in v else 'ok')
        elif tuple(c[:3]) in aff_locs:
            tag = 'amb'  # AFFECTED location, LLVM changed the types
        else:
            tag = 'ok'
        pc[(t['flags'], tag)] += 1
    pn = post['counts']
    print(f"{a:18s} {pn.get('trunc nuw nsw', 0):12d} {pc[('trunc nuw nsw', 'AFF')]:4d} {pc[('trunc nuw nsw', 'amb')]:3d} "
          f"{pn.get('trunc nsw', 0):8d} {pc[('trunc nsw', 'AFF')]:4d} {pc[('trunc nsw', 'amb')]:3d} | "
          f"{pre['counts'].get('trunc nsw', 0):7d} {cls['AFFECTED']:4d} {cls['signed->signed']:4d} {cls['padded-load']:4d} | "
          + ', '.join(sorted(sites)))
