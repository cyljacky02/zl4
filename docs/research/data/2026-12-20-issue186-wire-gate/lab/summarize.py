#!/usr/bin/env python3
"""Summarise udp_reply_identity.py records: identity, then every case group with its
passed and failed checks, invalid preconditions, and the observations that
are recorded but not judged (group traffic, pressure outcomes).

    python3 summarize.py run.jsonl[.gz] [...]
"""
import collections
import gzip
import json
import sys


def group_of(case):
    return case.split('.')[0] if case else '-'


def summarize(path):
    opener = gzip.open if path.endswith('.gz') else open
    with opener(path, 'rt') as f:
        rows = [json.loads(l) for l in f]
    ident = next((r for r in rows if r['kind'] == 'identity'), {})
    summary = next((r for r in rows if r['kind'] == 'summary'), {'status': 'incomplete (no summary)'})
    print('== %s' % path)
    print('   binary %s sha256 %s' % (ident.get('label'), ident.get('sha256')))
    print('   %s' % ident.get('version'))
    print('   kernel %s %s boot %s' % (ident.get('kernel'), ident.get('kernel_version'), ident.get('boot_id')))
    print('   verdict %s passed %s failed %s invalid %s not-run %s' % (
        summary.get('status'), summary.get('passed'), summary.get('failed'), summary.get('invalid'),
        summary.get('phases_not_run')))
    table = collections.OrderedDict()
    for r in rows:
        if r['kind'] not in ('check', 'precondition'):
            continue
        key = (r['phase'], group_of(r['case']))
        t = table.setdefault(key, dict(ok=0, bad=collections.Counter(), invalid=collections.Counter()))
        if r['ok']:
            t['ok'] += 1
        elif r['kind'] == 'precondition':
            t['invalid'][r['check']] += 1
        else:
            t['bad'][r['check']] += 1
    for (phase, grp), t in table.items():
        bad = ', '.join('%s x%d' % kv for kv in t['bad'].items())
        inv = ', '.join('%s x%d' % kv for kv in t['invalid'].items())
        mark = 'INVALID' if inv else ('FAIL' if bad else 'pass')
        print('   %-8s %-9s %-26s ok %-4d %s%s' % (phase, mark, grp, t['ok'], bad, (' | invalid: ' + inv) if inv else ''))
    for r in rows:
        if r['kind'] == 'observation' and r['check'] in ('outcome', 'group-traffic-observed', 'upstreams'):
            d = {k: v for k, v in r.items() if k not in ('kind', 'phase', 'check')}
            print('   observed %s' % json.dumps(d, sort_keys=True)[:400])
    return summary.get('status')


if __name__ == '__main__':
    for p in sys.argv[1:]:
        summarize(p)
