#!/usr/bin/env python3
import json
import sys
from collections import Counter

arts = sys.argv[1:]
short = {
    'std\\os\\linux.zig:1044': 'errno',
    'std\\math.zig:1077': 'math.cast',
    'std\\math.zig:1343': 'lossyCast',
    'std\\Io\\Threaded.zig:2915': 'Threaded2915',
    'std\\Progress.zig:615': 'Progress615',
    'std\\Progress.zig:616': 'Progress616',
    'std\\json\\static.zig:784': 'json784',
}
print(f"{'artifact':18s} {'post nuw+nsw':>12s} {'@AFF':>5s} {'post nsw':>8s} {'@AFF':>5s} {'pre nsw':>7s} {'AFF':>4s} {'s->s':>4s} {'load':>4s}  AFFECTED sites")
for a in arts:
    pre = json.load(open(f'ir/{a}.pre.json'))
    post = json.load(open(f'ir/{a}.post.json'))
    keys = set()
    cls = Counter()
    sites = set()
    for t in pre['truncs']:
        cls[t['cls']] += 1
        if t['cls'] == 'AFFECTED':
            c = t['chain'][0]
            keys.add(tuple(c[:3]))
            loc = f'{c[0]}:{c[1]}'
            sites.add(short.get(loc, loc))
    pc = Counter()
    for t in post['truncs']:
        c = t['chain']
        aff = bool(c) and tuple(c[0][:3]) in keys
        pc[(t['flags'], aff)] += 1
    print(f"{a:18s} {post['counts'].get('trunc nuw nsw', 0):12d} {pc[('trunc nuw nsw', True)]:5d} "
          f"{post['counts'].get('trunc nsw', 0):8d} {pc[('trunc nsw', True)]:5d} "
          f"{pre['counts'].get('trunc nsw', 0):7d} {cls['AFFECTED']:4d} {cls['signed->signed']:4d} {cls['padded-load']:4d}  "
          + ','.join(sorted(sites)))
