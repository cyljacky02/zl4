#!/usr/bin/env python3
"""The gate's own controls: it must pass an independent correct relay and
fail each planted defect for the stated reason (#186).

    python3 udp_reply_identity_selftest.py WORKDIR [PLANT...]   # unprivileged, with sudo -n

Each run is a fresh `sudo -n timeout ... unshare -n` invocation of
udp_reply_identity.py (phases wire and refusal) against
udp_reply_identity_reference.py, clean or
with one plant. Exit 0 only if the clean relay passed and every plant
failed with exit 1 and the expected failing check.
"""
import json
import os
import subprocess as sp
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent


def failed(rows, check, pred=lambda r: True):
    return any(r['kind'] == 'check' and not r['ok'] and r['check'] == check and pred(r) for r in rows)


EXPECT = {
    'clean': (0, lambda rows: True),
    'truncate': (1, lambda rows: failed(rows, 'reply.exact', lambda r: r.get('prefix'))),
    'wrong-source': (1, lambda rows: failed(rows, 'reply.exact', lambda r: r.get('src') != r.get('want_src'))),
    'wrong-recipient': (1, lambda rows: failed(rows, 'reply.exact', lambda r: r.get('at') != r.get('want_at'))),
    'duplicate': (1, lambda rows: failed(rows, 'no-duplicate-or-foreign',
                                         lambda r: any(e['duplicate'] for e in r['extra']))),
    'foreign': (1, lambda rows: failed(rows, 'no-duplicate-or-foreign',
                                       lambda r: any(not e['duplicate'] for e in r['extra']))),
    'drop-counted': (1, lambda rows: failed(rows, 'reply.delivered') or failed(rows, 'replies.all-delivered')),
    'prefix-request': (1, lambda rows: failed(rows, 'over-limit-not-delivered')),
}


def main():
    work = Path(sys.argv[1]).resolve()
    work.mkdir(parents=True, exist_ok=True)
    (work / 'tmp').mkdir(exist_ok=True)
    plants = sys.argv[2:] or list(EXPECT)
    ok = True
    for plant in plants:
        wrapper = work / ('ref-' + plant)
        extra = '' if plant == 'clean' else ' --plant ' + plant
        wrapper.write_text('#!/bin/sh\nexec python3 -IB %s%s "$@"\n' % (HERE / 'udp_reply_identity_reference.py', extra))
        wrapper.chmod(0o755)
        out = work / ('selftest-%s.jsonl' % plant)
        if out.exists():
            out.unlink()
        cmd = ['sudo', '-n', 'GATE_TMP=%s' % (work / 'tmp'), 'timeout', '600', 'unshare', '-n',
               'python3', '-IB', str(HERE / 'udp_reply_identity.py'), '--binary', str(wrapper), '--out', str(out),
               '--label', 'reference-' + plant, '--phases', 'wire,refusal', '--budget', '400',
               '--expect-version', 'reference-relay (%s)' % plant]
        p = sp.run(cmd, capture_output=True, text=True)
        rows = [json.loads(l) for l in out.read_text().splitlines()] if out.exists() else []
        want_rc, reason = EXPECT[plant]
        good = p.returncode == want_rc and reason(rows)
        ok &= good
        bad = sorted({r['check'] for r in rows if r['kind'] == 'check' and not r['ok']})
        print(json.dumps(dict(plant=plant, rc=p.returncode, want_rc=want_rc, reason_seen=reason(rows),
                              control_ok=good, failing_checks=bad)), flush=True)
        if p.returncode not in (0, 1):
            print(p.stdout[-2000:], p.stderr[-2000:], file=sys.stderr)
    print('selftest', 'PASS' if ok else 'FAIL')
    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main())
