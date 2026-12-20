#!/usr/bin/env python3
"""Pick check for cell_wire.Proxy's rlimit launch (the #181 nofile path).

  python3 cell_pick.py <test/wire dir> <zl4> <workdir> <trials> [cpu|any]

Each trial launches cell_wire.Proxy(nofile=128) exactly as the receipts
cases do, then reads, independently of the runner, what `.pid` names:
/proc/<pid>/exe, its parent, its soft RLIMIT_NOFILE and whether a TCP
connect to the listener is served. Then `.stop()`. A pick is wrong unless
the pid is the zl4 binary, a child of strace, with soft limit 128. Runs
unprivileged inside a fresh netns (the caller checks). Prints one JSON row.
"""
import json, os, socket, sys, time
from pathlib import Path

wire, exe, work, trials = sys.argv[1], os.path.realpath(sys.argv[2]), Path(sys.argv[3]), int(sys.argv[4])
cpu = sys.argv[5] if len(sys.argv) > 5 else 'any'
if cpu != 'any':
    os.sched_setaffinity(0, {int(cpu)})
sys.path.insert(0, wire)
import cell_wire as cw  # noqa: E402
pw = cw.pw
work.mkdir()
P, A = 21000, 21500
back = socket.socket()
back.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
back.bind(('127.0.0.1', A))
back.listen(64)
conf = cw.BASE + cw.one('tcp', servers=(f'127.0.0.1:{A}',))
rounds = []
for k in range(trials):
    d = work / f't{k}'
    d.mkdir()
    px = cw.Proxy(exe, d, conf, nofile=128)
    t0 = time.monotonic()
    px.launch()
    pid, strace = px.pid, px.p.pid
    obs = dict(k=k, strace=strace, picked=pid)
    try:
        obs['exe'] = os.readlink(f'/proc/{pid}/exe') if pid else None
        obs['ppid'] = pw._ppid(pid) if pid else None
        lim = next(ln for ln in Path(f'/proc/{pid}/limits').read_text().splitlines() if ln.startswith('Max open files'))
        obs['soft'] = lim.split()[3]
    except (OSError, StopIteration) as e:
        obs['observe_error'] = type(e).__name__
    up = False
    end = time.monotonic() + 3
    while not up and time.monotonic() < end:
        try:
            socket.create_connection(('127.0.0.1', P), timeout=0.2).close()
            up = True
        except OSError:
            time.sleep(0.02)
    obs['up'] = up
    try:
        rc = px.stop()
    except Exception as e:  # the pre-fix launch leaves stop() without its state
        rc = f'stop raised {type(e).__name__}: {e}'
        px.p.kill()  # the proxy dies with strace (pdeathsig KILL)
        px.p.wait()
    obs.update(rc=rc, stop_s=round(time.monotonic() - t0, 3), run=getattr(px, 'run', None))
    obs['right'] = obs.get('exe') == exe and obs.get('ppid') == strace and obs.get('soft') == '128'
    rounds.append(obs)
audit, problem = pw.runner_audit()
wrong = [r for r in rounds if not r['right']]
bad_rc = [r for r in rounds if r['rc'] != 0]
row = dict(case='cell_pick', cpu=cpu, trials=trials, wrong_picks=len(wrong), not_exit_0=len(bad_rc),
           not_up=sum(not r['up'] for r in rounds), offsets=sorted({r['picked'] - r['strace'] for r in rounds if r['picked']}),
           audit=audit, audit_problem=problem, examples=(wrong or rounds)[:3],
           verdict='pass' if not wrong and not bad_rc and not problem and all(r['up'] for r in rounds) else 'fail')
print(json.dumps(row, default=str), flush=True)
sys.exit(0 if row['verdict'] == 'pass' else 1)
