"""Guest-side accounting helpers for #184 matched cost (Linux, root, inside
the row's own delegated ephemeral systemd scope; see udp_matched_cost.sh).

Only the scope this process was started in is touched: its leaves are
created below it and removed with it. Nothing guest-global is written.
"""
import json
import os
from pathlib import Path
import re
import subprocess as sp

ROOT = Path('/sys/fs/cgroup')


class Unavailable(Exception):
    """The accounting scope cannot be used: recorded, never substituted."""


def own_scope():
    line = Path('/proc/self/cgroup').read_text().strip()
    if not line.startswith('0::'):
        raise Unavailable(f'not cgroup v2: {line!r}')
    scope = ROOT / line[3:].lstrip('/')
    if not scope.name.endswith('.scope') or 'z184' not in scope.name:
        raise Unavailable(f'not started in a z184 delegated scope: {scope}')
    return scope


def setup_scope(leaves, controllers=('cpu', 'memory', 'pids')):
    """Move every process of the scope into leaf `driver`, enable the
    controllers for the leaves, create them. Returns {name: Path}."""
    scope = own_scope()
    have = (scope / 'cgroup.controllers').read_text().split()
    missing = [c for c in controllers if c not in have]
    if missing:
        raise Unavailable(f'controllers {missing} not delegated to {scope} (have {have})')
    drv = scope / 'driver'
    drv.mkdir(exist_ok=True)
    for pid in (scope / 'cgroup.procs').read_text().split():
        try:
            (drv / 'cgroup.procs').write_text(pid)
        except OSError as e:
            raise Unavailable(f'cannot move {pid} into {drv}: {e}')
    try:
        (scope / 'cgroup.subtree_control').write_text(' '.join('+' + c for c in controllers))
    except OSError as e:
        raise Unavailable(f'cannot enable {controllers} in {scope}: {e}')
    out = dict(driver=drv, scope=scope)
    for name in leaves:
        p = scope / name
        p.mkdir(parents=True, exist_ok=True)
        out[name] = p
    return out


def enable_children(cg, controllers=('cpu', 'memory', 'pids')):
    (cg / 'cgroup.subtree_control').write_text(' '.join('+' + c for c in controllers))


def joiner(cg):
    """preexec_fn: the child moves itself into cg before exec."""
    procs = str(cg / 'cgroup.procs')

    def go():
        with open(procs, 'w') as f:
            f.write(str(os.getpid()))
    return go


def cpu_usec(cg):
    for ln in (cg / 'cpu.stat').read_text().splitlines():
        k, v = ln.split()
        if k == 'usage_usec':
            return int(v)
    raise Unavailable(f'no usage_usec in {cg}/cpu.stat')


def cpu_stat(cg):
    return {k: int(v) for k, v in (ln.split() for ln in (cg / 'cpu.stat').read_text().splitlines())}


def mem_stat(cg):
    return {k: int(v) for k, v in (ln.split() for ln in (cg / 'memory.stat').read_text().splitlines())}


def read_int(p):
    s = Path(p).read_text().strip()
    return None if s == 'max' else int(s)


def proc_stat():
    """Guest-wide CPU from /proc/stat in USER_HZ ticks: aggregate line."""
    f = Path('/proc/stat').read_text().splitlines()[0].split()
    v = list(map(int, f[1:]))
    names = ['user', 'nice', 'system', 'idle', 'iowait', 'irq', 'softirq', 'steal', 'guest', 'guest_nice']
    d = dict(zip(names, v))
    d['hz'] = os.sysconf('SC_CLK_TCK')
    return d


def guest_delta(a, b):
    hz = a['hz']
    dd = {k: (b[k] - a[k]) / hz for k in a if k != 'hz'}
    # guest/guest_nice are already included in user/nice.
    nonidle = dd['user'] + dd['nice'] + dd['system'] + dd['irq'] + dd['softirq'] + dd['steal']
    return dict(nonidle_s=round(nonidle, 3), softirq_s=round(dd['softirq'], 3), irq_s=round(dd['irq'], 3),
                idle_s=round(dd['idle'] + dd['iowait'], 3), steal_s=round(dd['steal'], 3), tick_s=1 / hz)


SKMEM = re.compile(r'skmem:\(([^)]*)\)')


def sockets(pids, proto='u'):
    """ss -m view of the given processes' sockets: list of dicts."""
    out = sp.run(['ss', f'-{proto}amnpHO'], capture_output=True, text=True).stdout
    found = []
    for ln in out.splitlines():
        hit = [p for p in pids if f'pid={p},' in ln]
        if not hit:
            continue
        fields = ln.split()
        local = fields[3] if fields[0] in ('UNCONN', 'ESTAB', 'LISTEN') else fields[2]
        m = SKMEM.search(ln)
        if m:
            sk = {re.match(r'[a-z]+', x).group(): int(re.sub(r'^[a-z]+', '', x)) for x in m.group(1).split(',')}
            found.append(dict(local=local, pid=hit[0], **sk))
    return found


def qdisc(dev):
    shown = json.loads(sp.check_output(['tc', '-s', '-j', 'qdisc', 'show', 'dev', dev], text=True))
    q = next((x for x in shown if x['kind'] == 'tbf'), None)
    if not q:
        return None
    return dict(drops=q['drops'], backlog=q['backlog'], qlen=q['qlen'], packets=q['packets'], bytes=q['bytes'],
                overlimits=q.get('overlimits'), requeues=q.get('requeues'))


def other_cgroups_usec(scope):
    """CPU of every top-level cgroup (all userspace outside the root),
    minus this scope: other guest work. Read-only. Kernel threads live in the
    root cgroup and are not in this sum (they enter the conservative bound)."""
    tot = 0
    for d in ROOT.iterdir():
        if d.is_dir() and (d / 'cpu.stat').exists():
            tot += cpu_usec(d)
    return tot - cpu_usec(scope)


def root_usec():
    return cpu_usec(ROOT)
