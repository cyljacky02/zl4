#!/usr/bin/env python3
"""Write ir/<artifact>.hits.tsv: every nsw trunc in pre- and post-opt IR with attribution."""
import json
import sys
from collections import defaultdict


def is_zl4(f):
    return bool(f) and (f.startswith(('src\\', 'bench\\')) or ('\\' not in f and f.endswith('.zig')))


for a in sys.argv[1:]:
    pre = json.load(open(f'ir/{a}.pre.json'))
    post = json.load(open(f'ir/{a}.post.json'))
    kinds = defaultdict(set)
    for t in pre['truncs']:
        c = t['chain'][0]
        kinds[(c[0], c[1], c[2], t['sty'], t['dty'])].add(t['cls'])
    aff_locs = {k[:3] for k, v in kinds.items() if 'AFFECTED' in v}
    with open(f'ir/{a}.hits.tsv', 'w') as out:
        out.write('stage\tflags\tsrc\tdst\tclass\tlocation\tzl4_frame\tfunction\n')
        for stage, data in (('pre', pre), ('post', post)):
            for t in data['truncs']:
                c = t['chain']
                loc = f'{c[0][0]}:{c[0][1]}:{c[0][2]}' if c else '<no dbg>'
                z = [e for e in c if is_zl4(e[0])]
                zf = f'{z[0][0]}:{z[0][1]}' if z else '-'
                if stage == 'pre':
                    cls = t['cls']
                elif not c:
                    cls = 'no-dbg (not an AFFECTED type/loc in pre-opt inventory)'
                else:
                    v = kinds.get((c[0][0], c[0][1], c[0][2], t['sty'], t['dty']))
                    if v is not None:
                        cls = 'AFFECTED' if v == {'AFFECTED'} else ('ambiguous' if 'AFFECTED' in v else 'from ' + '/'.join(sorted(v)))
                    elif tuple(c[0][:3]) in aff_locs:
                        cls = 'ambiguous (AFFECTED loc, types changed)'
                    else:
                        cls = 'llvm-inferred/unsigned-src (not AFFECTED)'
                out.write(f"{stage}\t{t['flags']}\t{t['sty']}\t{t['dty']}\t{cls}\t{loc}\t{zf}\t{t['fn']}\n")
    print('wrote', f'ir/{a}.hits.tsv')
