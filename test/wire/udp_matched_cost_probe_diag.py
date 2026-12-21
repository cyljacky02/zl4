"""Non-candidate diagnostic: probe generator send slip with no proxy and no
load, for the ab9672d prober and the v3 prober, against direct echoes.
Run through udp_matched_cost.sh. Decides nothing.

    python3 -IuB udp_matched_cost_probe_diag.py [--seconds 30]
"""
import argparse, json, os, socket, subprocess as sp, sys, threading, time
from pathlib import Path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import udp_matched_cost_host as H  # noqa: E402
ap = argparse.ArgumentParser()
ap.add_argument('--seconds', type=float, default=30)
args = ap.parse_args()
here = Path(__file__).resolve().parent
cg = H.setup_scope(['probe'])
sp.check_call(['ip', 'link', 'set', 'lo', 'up'])   # the fresh netns starts with lo down (attempt 1 failed on this)
subprocess_ok = True
qe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); qe.bind(('127.0.0.1', 0))
te = socket.socket(socket.AF_INET, socket.SOCK_STREAM); te.bind(('127.0.0.1', 0)); te.listen(4)
stop = threading.Event()
def uecho():
    qe.settimeout(.2)
    while not stop.is_set():
        try:
            m, a = qe.recvfrom(65536)
        except socket.timeout:
            continue
        qe.sendto(m, a)
def techo():
    te.settimeout(.2)
    while not stop.is_set():
        try:
            c, _ = te.accept()
        except socket.timeout:
            continue
        def serve(c=c):
            with c:
                while True:
                    b = c.recv(65536)
                    if not b:
                        return
                    c.sendall(b)
        threading.Thread(target=serve, daemon=True).start()
for f in (uecho, techo):
    threading.Thread(target=f, daemon=True).start()
out = dict(step='probe-diagnostic', kernel=os.uname().release, boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(), runs={})
for name in ('udp_matched_cost_probe.py', 'udp_matched_cost_probe_v3.py', 'udp_matched_cost_probe.py', 'udp_matched_cost_probe_v3.py'):
    res = Path('/tmp') / f'z184-pdiag-{os.getpid()}.json'
    start = time.monotonic() + 1.0
    u0 = H.cpu_usec(cg['probe'])
    p = sp.Popen([sys.executable, '-IuB', str(here / name), f'127.0.0.1:{qe.getsockname()[1]}', f'127.0.0.1:{te.getsockname()[1]}',
                  repr(start), str(int(args.seconds / .05)), str(res)], preexec_fn=H.joiner(cg['probe']))
    p.wait(timeout=args.seconds + 30)
    r = json.loads(res.read_text()); res.unlink()
    d = {}
    for kind in ('udp', 'tcp'):
        sl = sorted((x['sent'] - x['sched']) * 1e3 for x in r['probes'] if x['kind'] == kind and x['sent'] is not None)
        rt = sorted(x['rtt'] * 1e3 for x in r['probes'] if x['kind'] == kind and x['rtt'] is not None)
        d[kind] = dict(n=len(sl), slip_p50=round(sl[len(sl)//2], 3), slip_p99=round(sl[int(.99*len(sl))], 3), slip_max=round(sl[-1], 3),
                       over_10ms=sum(1 for x in sl if x > 10), over_5ms=sum(1 for x in sl if x > 5), rtt_max=round(rt[-1], 3) if rt else None,
                       answered=len(rt))
    d['probe_cpu_s'] = round((H.cpu_usec(cg['probe']) - u0) / 1e6, 3)
    out['runs'][f'{len(out["runs"])}-{name}'] = d
stop.set()
print(json.dumps(out))
