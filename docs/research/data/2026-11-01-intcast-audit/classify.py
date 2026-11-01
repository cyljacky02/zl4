#!/usr/bin/env python3
"""Join pre- and post-optimization scans of one artifact.

Usage: classify.py <artifact> [--list-post]
Reads ir/<artifact>.pre.json and ir/<artifact>.post.json (from irscan.py).
"""
import json
import sys
from collections import Counter, defaultdict

ZL4_PREFIXES = ('src\\', 'bench\\', 'src/', 'bench/')


def is_zl4(fname):
    if not fname:
        return False
    f = fname.replace('/', '\\')
    return f.startswith(('src\\', 'bench\\')) or (
        '\\' not in f and f.endswith('.zig') and not f.startswith('std'))


def short(e):
    return f'{e[0]}:{e[1]}' if e else '<none>'


def zl4_frames(chain):
    return [e for e in chain if is_zl4(e[0])]


def callers_to_zl4(callsites, fn, depth=0, seen=None):
    """Return set of (zl4 call-site 'file:line', path) reaching fn."""
    if seen is None:
        seen = set()
    if fn in seen or depth > 12:
        return set()
    seen.add(fn)
    out = set()
    for caller, chain in callsites.get(fn, []):
        z = zl4_frames(chain)
        if z:
            # innermost zl4 frame is the call site in zl4 source
            out.add(short(z[0]))
        else:
            out |= callers_to_zl4(callsites, caller, depth + 1, seen)
    return out


def main():
    art = sys.argv[1]
    pre = json.load(open(f'ir/{art}.pre.json'))
    post = json.load(open(f'ir/{art}.post.json'))
    print(f'== {art}')
    print('  pre counts ', pre['counts'])
    print('  post counts', post['counts'])
    affected_keys = set()
    pre_cls = Counter()
    sites = defaultdict(set)  # innermost loc -> zl4 call sites
    sigs = defaultdict(set)
    for t in pre['truncs']:
        pre_cls[t['cls']] += 1
        c = t['chain']
        inner = tuple(c[0][:3]) if c else None
        if t['cls'] == 'AFFECTED':
            affected_keys.add(inner)
            sigs[inner].add(f"{t['sty']}->{t['dty']}")
            z = zl4_frames(c)
            if z:
                sites[inner].add(short(z[0]))
            else:
                sites[inner] |= callers_to_zl4(pre['callsites'], t['fn'])
                if not sites[inner]:
                    sites[inner].add('<no zl4 caller: fn ' + t['fn'] + '>')
    print('  pre nsw classes', dict(pre_cls))
    for k in sorted(affected_keys, key=lambda x: (x is None, x)):
        print(f'  AFFECTED {k[0]}:{k[1]}:{k[2]}  {sorted(sigs[k])}  zl4 sites: {sorted(sites[k])}')
    post_cls = Counter()
    for t in post['truncs']:
        c = t['chain']
        inner = tuple(c[0][:3]) if c else None
        tag = 'at-AFFECTED-site' if inner in affected_keys else ('no-dbg' if inner is None else 'other')
        post_cls[(t['flags'], tag)] += 1
        if '--list-post' in sys.argv and (tag != 'other' or '--all' in sys.argv):
            z = zl4_frames(c)
            print(f"    post {t['flags']:14s} {t['sty']}->{t['dty']} {tag} {short(c[0]) if c else '<no dbg>'} zl4={short(z[0]) if z else '-'} fn={t['fn']}")
    for (fl, tag), n in sorted(post_cls.items()):
        print(f'  post {fl:14s} {tag:18s} {n}')


if __name__ == '__main__':
    main()
