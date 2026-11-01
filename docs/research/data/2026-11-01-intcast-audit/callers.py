#!/usr/bin/env python3
"""Print the reverse call tree (up to a depth) of functions holding AFFECTED truncs.

Usage: callers.py <artifact> [depth] [substring-filter-on-location]
"""
import json
import sys


def fmt_chain(chain):
    return ' <- '.join(f'{e[0]}:{e[1]}' for e in chain) if chain else '<no dbg>'


def tree(callsites, fn, depth, maxd, seen):
    if depth > maxd:
        return
    for caller, chain in callsites.get(fn, []):
        print('  ' * (depth + 2) + f'<- {caller}  @ {fmt_chain(chain)}')
        if caller not in seen:
            seen.add(caller)
            tree(callsites, caller, depth + 1, maxd, seen)


def main():
    art = sys.argv[1]
    maxd = int(sys.argv[2]) if len(sys.argv) > 2 else 3
    filt = sys.argv[3] if len(sys.argv) > 3 else ''
    pre = json.load(open(f'ir/{art}.pre.json'))
    done = set()
    for t in pre['truncs']:
        if t['cls'] != 'AFFECTED':
            continue
        c = t['chain']
        loc = fmt_chain(c)
        if filt and filt not in loc:
            continue
        key = (t['fn'], loc)
        if key in done:
            continue
        done.add(key)
        print(f"AFFECTED {t['sty']}->{t['dty']} at {loc}  in {t['fn']}  [{t['detail']}]")
        tree(pre['callsites'], t['fn'], 0, maxd, {t['fn']})


if __name__ == '__main__':
    main()
