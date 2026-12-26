"""Process / Wire check of the wire drivers' proxy runner (#174, under #167).

`plan_wire.Proxy` launches zl4 under `strace -f` and must SIGTERM zl4 itself
at the end of a case. This check judges a runner file (`--runner`, so an old
copy can serve as the negative control) through its public use only:
`Proxy(...).launch()`, then `.pid`, then `.stop()`, exactly as the drivers do.

Independent observers, none of them the runner's own bookkeeping:
- the kernel's socket table: the process that holds the proxy's LISTEN
  socket (/proc/net/tcp inode, then /proc/<pid>/fd) is the proxy;
- a tagged TCP exchange through the proxy, so it is known to be serving;
- strace's exit status as `stop()` returns it, and the stop's duration;
- /proc after the stop: no process may still carry the run's config path,
  and no process may still hold the port;
- `reuse` only: decoy processes placed by the kernel on the pids that strace
  used for its own short-lived children, which must survive the stop.

Cases (one row each):
- pick: N launch/serve/stop rounds. Each must name the socket's owner, end
  with status 0 on SIGTERM (no SIGKILL), and leave nothing behind.
- reuse: the same, in a private user + pid namespace where the driver sets
  ns_last_pid to put a decoy on every free pid between strace and the proxy
  before the stop. A runner that signals a stale pid kills a decoy.
- orphan: a driver that launched a serving proxy is SIGKILLed; within 3 s no
  process may carry the run's config path and none may hold the port.

`--cpu K` pins the driver, and so strace and the proxy, to one CPU: with the
driver polling on the CPU that strace runs on, strace's probe children are
often alive at the driver's first look. It changes scheduling only.
"""
import argparse
import hashlib
import importlib.util
import json
import os
import socket
import subprocess as sp
import sys
import tempfile
import time
from pathlib import Path

P, A = 21000, 22001
L4 = '127.0.0.1'


def load(path):
    spec = importlib.util.spec_from_file_location('runner_under_test', path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def listen_owners(port):
    """Pids holding a LISTEN TCP socket on `port`, from the kernel's tables."""
    inodes = set()
    for table in ('/proc/net/tcp', '/proc/net/tcp6'):
        try:
            rows = Path(table).read_text().splitlines()[1:]
        except FileNotFoundError:
            continue
        for row in rows:
            cols = row.split()
            if int(cols[1].rsplit(':', 1)[1], 16) == port and cols[3] == '0A':
                inodes.add(f'socket:[{cols[9]}]')
    owners = set()
    for d in Path('/proc').iterdir():
        if not d.name.isdigit():
            continue
        try:
            for fd in (d / 'fd').iterdir():
                if os.readlink(fd) in inodes:
                    owners.add(int(d.name))
                    break
        except OSError:
            continue
    return sorted(owners)


def carrying(mark):
    """Pids whose argv contains `mark` (the run's unique config path)."""
    mark = os.fsencode(mark)
    found = []
    for d in Path('/proc').iterdir():
        if d.name.isdigit() and int(d.name) != os.getpid():
            try:
                if mark in (d / 'cmdline').read_bytes():
                    found.append(int(d.name))
            except OSError:
                pass
    return found


def one_round(pw, exe, root, k, reuse):
    d = Path(root) / f'r{k}'
    d.mkdir()
    px = pw.Proxy(exe, d, pw.conf([pw.tcp(f'{L4}:{P}', f'{L4}:{A}')], 'workers 1\naffinity off\n'))
    px.launch()
    picked = px.pid
    up = pw.ready([('tcp', L4, P)])
    reply = pw.exchange('tcp', L4, P, f'k{k}')[0]
    owners = listen_owners(P)
    decoys, missed = [], []
    if reuse and owners:
        # Every free pid between strace and the proxy: strace's own probe
        # children had them, and the kernel now hands them to decoys.
        for q in range(px.p.pid + 1, owners[0]):
            if Path(f'/proc/{q}').exists():
                continue
            Path('/proc/sys/kernel/ns_last_pid').write_text(str(q - 1))
            dp = sp.Popen(['sleep', '60'])
            (decoys if dp.pid == q else missed).append(dp)
    t0 = time.monotonic()
    rc = px.stop()
    stop_s = round(time.monotonic() - t0, 3)
    time.sleep(0.05)
    harmed = [dp.pid for dp in decoys if dp.poll() is not None]
    for dp in decoys + missed:
        dp.kill()
        dp.wait()
    left = carrying(str(px.cfg))
    held = listen_owners(P)
    return dict(k=k, strace=px.p.pid, picked=picked, owners=owners, up=up, reply=reply, rc=rc, stop_s=stop_s,
                decoys=[dp.pid for dp in decoys], decoys_missed=len(missed), decoys_harmed=harmed,
                leftovers=left, port_held_after=held)


CHILD = '''import importlib.util, sys, time
from pathlib import Path
spec = importlib.util.spec_from_file_location('runner_under_test', sys.argv[1])
pw = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pw)
px = pw.Proxy(Path(sys.argv[2]), Path(sys.argv[3]), pw.conf([pw.tcp(sys.argv[4], sys.argv[5])], 'workers 1\\naffinity off\\n'))
px.launch()
print(px.cfg, flush=True)
time.sleep(60)
'''


def killed_driver(pw, runner, exe, root, k):
    """A driver that launched a serving proxy is SIGKILLed: nothing it
    started may survive it (each launch is tied to it by pdeathsig)."""
    d = Path(root) / f'o{k}'
    d.mkdir()
    child = sp.Popen([sys.executable, '-IB', '-c', CHILD, str(runner), str(exe), str(d), f'{L4}:{P}', f'{L4}:{A}'],
                     stdout=sp.PIPE, text=True)
    cfg = child.stdout.readline().strip()
    up = pw.ready([('tcp', L4, P)])
    owners = listen_owners(P) if up else []
    child.kill()
    child.wait()
    t0 = time.monotonic()
    while (carrying(cfg) or listen_owners(P)) and time.monotonic() - t0 < 3:
        time.sleep(0.01)
    return dict(k=k, cfg=cfg, up=up, owners=owners, gone_s=round(time.monotonic() - t0, 3),
                leftovers=carrying(cfg), port_held_after=listen_owners(P))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--runner', required=True)
    ap.add_argument('--bin', required=True)
    ap.add_argument('--case', required=True, choices=('pick', 'reuse', 'orphan'))
    ap.add_argument('--trials', type=int, default=20)
    ap.add_argument('--cpu', type=int)
    ap.add_argument('--label', default='')
    args = ap.parse_args()
    if not __debug__ or [n for _, n in socket.if_nameindex()] != ['lo']:
        raise SystemExit('isolated loopback-only namespace and assertions required')
    uid_map = Path('/proc/self/uid_map').read_text().split()
    if args.case != 'reuse' and os.getuid() == 0:
        raise SystemExit(f'{args.case} runs as a non-root user')
    if args.case == 'reuse' and (os.getuid() != 0 or uid_map[:2] != ['0', str(os.environ.get('OUTER_UID'))]):
        raise SystemExit('reuse runs as root of its own user namespace only (uid 0 mapped to OUTER_UID)')
    exe = Path(args.bin).resolve(strict=True)
    runner = Path(args.runner).resolve(strict=True)
    if args.cpu is not None:
        os.sched_setaffinity(0, {args.cpu})
    pw = load(runner)
    row = dict(case=args.case, label=args.label, kernel=os.uname().release, arch=os.uname().machine,
               boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
               exe=str(exe), sha=hashlib.sha256(exe.read_bytes()).hexdigest(),
               runner=str(runner), runner_sha=hashlib.sha256(runner.read_bytes()).hexdigest(),
               driver_sha=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
               uid=os.getuid(), uid_map=uid_map, cpu=args.cpu, affinity=sorted(os.sched_getaffinity(0)),
               trials=args.trials, netns=os.environ.get('ISOLATED_NET'), started=time.time())
    rounds = []
    with tempfile.TemporaryDirectory() as root:
        try:
            pw.TcpBackend('A', A)  # one echo backend for every round
            if args.case == 'orphan':
                for k in range(args.trials):
                    rounds.append(killed_driver(pw, runner, exe, root, k))
                checks = dict(precondition_served=all(r['owners'] for r in rounds))
            else:
                for k in range(args.trials):
                    rounds.append(one_round(pw, exe, root, k, args.case == 'reuse'))
                served = [r for r in rounds if r['up'] and r['reply'] == f'A:k{r["k"]}' and len(r['owners']) == 1]
                checks = dict(precondition_served=len(served) == len(rounds),
                              picked_the_socket_owner=all(r['picked'] == r['owners'][0] for r in served),
                              exit_0_on_sigterm=all(r['rc'] == 0 for r in rounds))
                row.update(wrong_picks=sum(1 for r in served if r['picked'] != r['owners'][0]),
                           not_exit_0=sum(1 for r in rounds if r['rc'] != 0),
                           decoys_harmed=sum(len(r['decoys_harmed']) for r in rounds))
            checks.update(nothing_left_behind=not any(r['leftovers'] for r in rounds),
                          port_released=not any(r['port_held_after'] for r in rounds))
            if args.case == 'reuse':
                checks.update(precondition_decoys_placed=all(r['decoys'] for r in rounds),
                              decoys_unharmed=not any(r['decoys_harmed'] for r in rounds))
            row.update(rounds=rounds, checks=checks, verdict='pass' if all(checks.values()) else 'fail',
                       failed=[k for k, v in checks.items() if not v])
        except Exception as e:  # an error row is never a pass
            import traceback
            row.update(rounds=rounds, verdict='error', error=f'{type(e).__name__}: {e}',
                       trace=traceback.format_exc()[-1500:])
    print(json.dumps(row), flush=True)
    return 0 if row['verdict'] == 'pass' else 1


if __name__ == '__main__':
    sys.exit(main())
