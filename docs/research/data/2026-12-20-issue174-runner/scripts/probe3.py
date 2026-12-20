"""First-child rule under CPU contention: pin this process (and so strace and
its children) to one CPU shared with `burn` busy processes, poll every 2 ms
like the old runner, and count launches whose first child is not the target.
Usage: probe3.py <target exe> <trials> <cpu> <burners>"""
import os
import subprocess as sp
import sys
import time
from pathlib import Path

exe = os.path.realpath(sys.argv[1])
trials, cpu, burn = int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4])
os.sched_setaffinity(0, {cpu})
burners = [sp.Popen([sys.executable, '-c', 'while True: pass']) for _ in range(burn)]
wrong = 0
try:
    for t in range(trials):
        death = ['setpriv', '--pdeathsig', 'KILL']
        p = sp.Popen(death + ['strace', '-f', '-qq', '-e', 'trace=bind', '-o', '/dev/null'] + death +
                     [exe, '30'], stdout=sp.DEVNULL, stderr=sp.DEVNULL)
        pid = None
        end = time.monotonic() + 2
        while pid is None and time.monotonic() < end and p.poll() is None:
            try:
                kids = Path(f'/proc/{p.pid}/task/{p.pid}/children').read_text().split()
                pid = int(kids[0]) if kids else None
            except OSError:
                pass
            time.sleep(0.002)
        time.sleep(0.1)
        try:
            what = os.readlink(f'/proc/{pid}/exe')
        except OSError:
            what = 'gone'
        if what != exe:
            wrong += 1
        p.kill()
        p.wait()
finally:
    for b in burners:
        b.kill()
        b.wait()
print(f'trials={trials} burners={burn} first_child_not_target={wrong}')
