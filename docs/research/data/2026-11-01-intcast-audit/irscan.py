#!/usr/bin/env python3
"""Scan LLVM IR (.ll) for flagged trunc instructions and map them to source.

Usage: irscan.py <file.ll> [--json out.json]

For every `trunc` carrying nsw (with or without nuw) the script records the
enclosing function, the LLVM source/destination types, the !dbg DILocation
chain (innermost first, following inlinedAt), and, for pre-optimization IR
from Zig 0.17.0, a classification from the frontend's own range assumptions:

  airIntCast (ReleaseFast) emits, before the trunc of a signed operand,
      %a = icmp sge iN %x, MIN ; assume(%a)
  MIN == 0 means the destination is unsigned  -> AFFECTED (signed -> narrower unsigned)
  MIN <  0 means the destination is signed    -> signed->signed (correct)
  no range check and %x is a load            -> padded-integer load (correct)

Counts of all trunc flag combinations are reported too.
"""
import json
import re
import sys
from collections import defaultdict, Counter

TRUNC_RE = re.compile(
    r'^\s*(%\S+) = trunc((?: nuw)?)((?: nsw)?) (<[^>]+>|i\d+) (\S+) to (<[^>]+>|i\d+)(.*)$')
ICMP_SGE_RE = re.compile(r'^\s*(%\S+) = icmp sge (<[^>]+>|i\d+) (%\S+), (.+?)(?:, !dbg !\d+)?\s*$')
ICMP_SLE_RE = re.compile(r'^\s*(%\S+) = icmp sle (<[^>]+>|i\d+) (%\S+), (.+?)(?:, !dbg !\d+)?\s*$')
DEF_RE = re.compile(r'^\s*(%\S+) = (\w+)')
CALL_RE = re.compile(r'(?:call|invoke) [^@]*@("(?:[^"\\]|\\.)+"|[\w.$-]+)\(')
DBG_RE = re.compile(r'!dbg !(\d+)')
FN_RE = re.compile(r'^define [^@]*@("(?:[^"\\]|\\.)+"|[\w.$-]+)\(')
MD_RE = re.compile(r'^!(\d+) = (?:distinct )?!(\w+)\((.*)\)\s*$')
FIELD_RE = re.compile(r'(\w+): ("(?:[^"\\]|\\.)*"|![0-9]+|[^,]+)')


def parse_fields(s):
    out = {}
    for k, v in FIELD_RE.findall(s):
        out[k] = v.strip()
    return out


def min_const_kind(c):
    c = c.strip()
    if c in ('0', 'zeroinitializer'):
        return 0
    m = re.fullmatch(r'splat \((i\d+) (-?\d+)\)', c)
    if m:
        return int(m.group(2))
    if c.startswith('<'):
        vals = re.findall(r'i\d+ (-?\d+)', c)
        if vals and all(v == vals[0] for v in vals):
            return int(vals[0])
        return None
    try:
        return int(c)
    except ValueError:
        return None


def bits(ty):
    m = re.search(r'i(\d+)', ty)
    return int(m.group(1)) if m else None


def scan(path):
    md = {}
    truncs = []
    counts = Counter()
    calls = defaultdict(list)  # callee -> [(caller, dbg)]
    fn = None
    sge = {}
    sle = {}
    defs = {}
    with open(path, encoding='utf-8', errors='replace') as f:
        for line in f:
            if line.startswith('!'):
                m = MD_RE.match(line)
                if m and m.group(2) in ('DILocation', 'DISubprogram', 'DILexicalBlock',
                                        'DILexicalBlockFile', 'DIFile'):
                    md[int(m.group(1))] = (m.group(2), parse_fields(m.group(3)))
                continue
            if line.startswith('define '):
                m = FN_RE.match(line)
                fn = m.group(1) if m else '?'
                sge.clear(); sle.clear(); defs.clear()
                continue
            if fn is None:
                continue
            if line.startswith('}'):
                fn = None
                continue
            if ' call ' in line or ' invoke ' in line:
                cm = CALL_RE.search(line)
                if cm:
                    dm = DBG_RE.search(line)
                    calls[cm.group(1)].append((fn, int(dm.group(1)) if dm else None))
            if ' trunc ' in line:
                m = TRUNC_RE.match(line)
                if m:
                    res, nuw, nsw, sty, opnd, dty, rest = m.groups()
                    key = 'trunc' + nuw + nsw
                    counts[key] += 1
                    if nsw:
                        dm = DBG_RE.search(rest)
                        cls = None
                        detail = ''
                        if opnd in sge:
                            mn = min_const_kind(sge[opnd])
                            mx = sle.get(opnd)
                            if mn == 0:
                                cls = 'AFFECTED'
                            elif mn is not None and mn < 0:
                                cls = 'signed->signed'
                            detail = f'min={sge[opnd]} max={mx}'
                        elif defs.get(opnd) == 'load':
                            cls = 'padded-load'
                        else:
                            cls = 'no-range-check(' + str(defs.get(opnd)) + ')'
                        truncs.append({
                            'fn': fn, 'flags': key, 'sty': sty, 'dty': dty, 'opnd': opnd,
                            'dbg': int(dm.group(1)) if dm else None, 'cls': cls, 'detail': detail,
                        })
                    defs[res] = 'trunc'
                    continue
            m = ICMP_SGE_RE.match(line)
            if m:
                sge[m.group(3)] = m.group(4)
                defs[m.group(1)] = 'icmp'
                continue
            m = ICMP_SLE_RE.match(line)
            if m:
                sle[m.group(3)] = m.group(4)
                defs[m.group(1)] = 'icmp'
                continue
            m = DEF_RE.match(line)
            if m:
                defs[m.group(1)] = m.group(2)
    return md, truncs, counts, calls


def ref(v):
    if v and v.startswith('!'):
        return int(v[1:])
    return None


def unq(s):
    if s and s.startswith('"'):
        return s[1:-1].replace('\\\\', '\\')
    return s


def scope_info(md, sid):
    """Return (file, subprogram linkage name) for a scope id."""
    fname = None
    sp = None
    seen = 0
    while sid is not None and seen < 100:
        seen += 1
        node = md.get(sid)
        if node is None:
            break
        kind, fl = node
        if fname is None and 'file' in fl:
            fnode = md.get(ref(fl['file']))
            if fnode and fnode[0] == 'DIFile':
                fname = unq(fnode[1].get('filename'))
        if kind == 'DISubprogram':
            sp = unq(fl.get('linkageName') or fl.get('name'))
            break
        sid = ref(fl.get('scope'))
    return fname, sp


def loc_chain(md, did):
    chain = []
    seen = 0
    while did is not None and seen < 100:
        seen += 1
        node = md.get(did)
        if node is None or node[0] != 'DILocation':
            break
        fl = node[1]
        fname, sp = scope_info(md, ref(fl.get('scope')))
        chain.append((fname, int(fl.get('line', 0)), int(fl.get('column', 0)), sp))
        did = ref(fl.get('inlinedAt'))
    return chain


def main():
    path = sys.argv[1]
    md, truncs, counts, calls = scan(path)
    for t in truncs:
        t['chain'] = loc_chain(md, t['dbg']) if t['dbg'] is not None else []
    # call sites of each function (for std generic instantiations)
    callsites = {}
    for callee, lst in calls.items():
        callsites[callee] = [(caller, loc_chain(md, d) if d is not None else []) for caller, d in lst]
    out = {'file': path, 'counts': dict(counts), 'truncs': truncs}
    # Only keep call-site info for functions containing nsw truncs (and transitively callers later).
    out['callsites'] = callsites
    if '--json' in sys.argv:
        with open(sys.argv[sys.argv.index('--json') + 1], 'w') as f:
            json.dump(out, f)
    print(path, dict(counts))
    for t in truncs:
        c = t['chain']
        inner = f'{c[0][0]}:{c[0][1]}:{c[0][2]}' if c else '<no dbg>'
        outer = f'{c[-1][0]}:{c[-1][1]}:{c[-1][2]}' if len(c) > 1 else ''
        print(f"  {t['flags']:15s} {t['sty']:>8s}->{t['dty']:<8s} {t['cls']:<22s} {inner:50s} {('via ' + outer) if outer else ''}  fn={t['fn']} {t['detail']}")


if __name__ == '__main__':
    main()
