"""Observe strace's children right after launch: which pids appear under
strace, in what order, and what each one is (exe, cmdline) when seen.
Usage: probe_helpers.py <target exe> <trials>"""
import json
import os
import subprocess as sp
import sys
import time
from pathlib import Path

exe = os.path.realpath(sys.argv[1])
trials = int(sys.argv[2])
first_not_target = 0
helper_seen = 0
rows = []
for t in range(trials):
    death = ['setpriv', '--pdeathsig', 'KILL']
    p = sp.Popen(death + ['strace', '-f', '-qq', '-e', 'trace=bind', '-o', '/dev/null'] + death +
                 [exe, '30'], stdout=sp.DEVNULL, stderr=sp.DEVNULL)
    seen = {}  # pid -> list of (t, exe, argv0)
    order = []
    t0 = time.monotonic()
    while time.monotonic() - t0 < 0.5:
        try:
            kids = Path(f'/proc/{p.pid}/task/{p.pid}/children').read_text().split()
        except OSError:
            kids = []
        for k in kids:
            try:
                e = os.readlink(f'/proc/{k}/exe')
                a0 = Path(f'/proc/{k}/cmdline').read_bytes().split(b'\0')[0].decode()
            except OSError as err:
                e, a0 = f'gone:{err.errno}', ''
            if k not in seen:
                order.append(k)
                seen[k] = []
            if not seen[k] or seen[k][-1][1:] != (e, a0):
                seen[k].append((round(time.monotonic() - t0, 4), e, a0))
        time.sleep(float(os.environ.get("POLL", "0.002")))
    p.kill()
    p.wait()
    first = order[0] if order else None
    final = seen[first][-1][1] if first else None
    if first and final != exe:
        first_not_target += 1
    if len(order) > 1:
        helper_seen += 1
    rows.append(dict(trial=t, order=order, seen=seen))
print(json.dumps(dict(target=exe, trials=trials, first_child_not_target=first_not_target,
                      more_than_one_child=helper_seen, sample=rows[:3]), indent=1))
