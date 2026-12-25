#!/usr/bin/env python3
"""Offline self-test of the verdict on #193's candidate (qualify.py): a whole
synthetic set of evidence must give GO, so that a verdict that refuses
everything is caught, and the same with one thing changed must give NO-GO and
name that thing. No proxy runs here.

Suites that this tree does not have yet are left out of what is required
here, and only here; the last cases show that the real list still misses them.
"""
import hashlib
import json
import re
import shlex
import shutil
import subprocess as sp
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.dont_write_bytecode = True
import process_wire as pw  # noqa: E402
import process_wire_test as pwt  # noqa: E402
import qualify as q  # noqa: E402
sys.path.insert(0, str(q.ROOT / q.RECORD / 'harness'))
import analyse  # noqa: E402

COMMIT = pwt.REV
TRIPLE = ' -Dtarget=aarch64-linux.5.10...7.2-musl -Dcpu=generic+lse'
REQUIRED = q.PRODUCT, q.LAB
KEPT = [n for n in q.PRODUCT if n in pw.SUITES], {k: [n for n in s if n in pw.SUITES] for k, s in q.LAB.items()}
ABSENT = sorted({*q.PRODUCT, *sum(q.LAB.values(), [])} - set(pw.SUITES))


def write(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(value if isinstance(value, str) else json.dumps(value) + '\n')


# When the synthetic sets ran, and the host's load meanwhile: one line every ten seconds, as hostload.sh writes them.
T0 = 1_800_000_000


def load_log(begin, end, busy=(), lead=600, step=10, idle=1.5):
    """From ten quiet minutes before `begin` to just after `end`; `busy` are (first sample after `begin`, how many, load)."""
    out = []
    for i, t in enumerate(range(begin - lead - 10, end + 21, step)):
        n = i - (lead + 10) // step
        out.append(f"{t} {{ {next((x for a, k, x in busy if a <= n < a + k), idle):.2f} 2.00 2.00 }}\n")
    return ''.join(out)


def keep_log(path, text, how='complete'):
    """A log as hostload.sh leaves it: with its seal, which says how it ended and holds its digest."""
    write(path, text)
    write(path.with_name('hostload.log.seal'), f'{hashlib.sha256(text.encode()).hexdigest()} {how}\n')


def attempt(rid, ident, **kw):
    """One attempt of a cell_sustain row as cell_budget.sh keeps it, as good as its case can be."""
    fault = pw.SUSTAIN_FAULTS.get(rid)
    counter = '-off#' in rid
    # The adapter's own checks are listed for a row that must fail; its attempt has the rules of any other.
    checks = {n: True for n in pwt.names('cell_sustain', 'constrained-one#0' if fault or counter else rid, ident)}
    why = [f'{fault}: planted'] if fault else ['protected_udp_on_time: late'] if counter else []
    checks |= {w.split(':')[0]: False for w in why}
    return dict(scenario='sustain', case=rid, label=rid, role='counterexample' if counter else 'requirement', kernel=ident['kernel'], boot_id=ident['boot_id'],
                sha256=ident['sha256'], version=ident['version'], checks=checks, violations=why, exit=0, plant=fault and rid.split('-')[2][:-2],
                verdict='fail' if why else 'pass', driver_rc=1 if why else 0) | kw


def lane(root, kernel, sha, arch, names, suffix='', only='', at=T0):
    """One lane's evidence, as process_wire_test makes it, for this machine."""
    pwt.KERNEL, pwt.SHA, pwt.BOOT = f'{kernel}-generic', sha, f'boot-{arch}-{kernel}'
    d = root / kernel
    ident = pwt.IDENT | dict(sha256=sha, arch=arch, binary_arch=arch, kernel=pwt.KERNEL, boot_id=pwt.BOOT,
                             version=pwt.IDENT['version'] + suffix, lab=[only, suffix] if only or suffix else None)
    write(d / 'identity.json', ident)
    status = ''
    long = 60 if len(names) > 10 else 600
    for n, name in enumerate(names):
        s = pw.SUITES[name]
        status += json.dumps(dict(suite=name, began=at + long * n, ended=at + long * n + long, seconds=float(long), steps=len(s.steps), want_steps=len(s.steps), problems=[],
                                  rcs={i or name: attempt(i, ident)['driver_rc'] if s.again else int(s.fails) for i, _, _ in s.steps})) + '\n'
        if s.again:
            write(d / name / 'judged.jsonl', ''.join(json.dumps(attempt(r, ident)) + '\n' for r in s.rows))
            rows = pw.adapt_sustain([], d / name)
        else:
            rows = [pwt.row(name, r, ident) for r in s.rows]
        write(d / name / 'run/rows.jsonl', ''.join(json.dumps(r) + '\n' for r in rows))
    write(d / 'status.jsonl', status)
    write(d / 'complete.json', dict(suites=names))
    if arch == 'aarch64':
        keep_log(root / 'hostload.log', load_log(at, at + long * len(names)))


def table(name):
    return [ln.split('\t') for ln in (HERE / name).read_text().splitlines() if ln and ln[0] != '#']


def unit(d, kernel, mode):
    """The logs of one unit job, and what the job made of them, by the lists of this tree."""
    head = f'# lane kernel: {"7.0.0 (runner)" if kernel == "runner" else kernel + "-generic (virtme-ng guest, 4 CPUs)"}\n'
    skips, summary, direct, results = table('expected-skips.tsv'), '', '', []
    for suite, needed in table('zig-suites.tsv'):
        tests = [(needed, 'OK')] + [(s[1], 'SKIP') for s in skips if s[0] == suite]
        if suite.startswith('test-zc-'):
            tests += [(s[1], 'SKIP' if kernel.startswith(s[2]) else 'OK') for s in skips if s[0] == '*']
        n, skip = len(tests), sum(r == 'SKIP' for _, r in tests)
        summary += f'+- run test {suite} {n - skip} pass{f", {skip} skip" if skip else ""} ({n} total)\n   +- compile test {suite} {mode} native success 1s\n'
        direct += f'== /cache/o/1/{suite}\n' + ''.join(f'{i}/{n} {t}...{r}\n' for i, (t, r) in enumerate(tests, 1))
        direct += f'{n - skip} passed; {skip} skipped; 0 failed.\n' if skip else f'All {n} tests passed.\n'
        results += [(suite, *r) for r in tests]
    skipped = [r for r in results if r[2] == 'SKIP']
    write(d / 'environment.log', COMMIT + '\n0.17.0\n')
    write(d / 'all-suites.log', f'{head}Build Summary: 35/35 steps succeeded; {len(results) - len(skipped)}/{len(results)} tests passed ({len(skipped)} skipped)\n{summary}')
    write(d / 'direct-lane.log', head + direct)
    write(d / 'results.tsv', ''.join('\t'.join(r) + '\n' for r in results))
    write(d / 'skips-expected.tsv', ''.join(f'{s}\t{t}\n' for s, t, _ in skipped))
    for log, names in {'worker-4': ['worker.test.a'], 'worker-8': ['worker.test.a'], 'slot-mask-4': q.MASK[1:], 'slot-mask-8': q.MASK[1:],
                       'benchmark': ['bench.test.a'], 'attempt-store': [f'validation_store.test.{i}' for i in range(21)]}.items():
        write(d / f'{log}.log', head + ''.join(f'{i}/{len(names)} {n}...OK\n' for i, n in enumerate(names, 1)) + f'All {len(names)} tests passed.\n')


def account(**kw):
    return dict(dict.fromkeys(('missing', 'late', 'dup', 'corrupt', 'foreign', 'stale'), 0), offered=100, ontime=90, up=dict(missing=0), down=dict(missing=0)) | kw


def control(case, name):
    """A row that meets its control's rule (harness/controls.py)."""
    lost = lambda up, down, ku=0: {'rejected': {'8102': dict(up=dict(kernel=ku, not_forwarded=up - ku), down=dict(kernel=0, not_forwarded=down))}}
    up, down = dict(up=dict(missing=2)), dict(down=dict(missing=2))
    return {
        'clean': lambda: dict(account=account()), 'loss-up': lambda: dict(account=account(missing=2, **up)),
        'loss-down': lambda: dict(account=account(missing=2, **down)), 'dup': lambda: dict(account=account(dup=2)),
        'corrupt': lambda: dict(account=account(corrupt=2, missing=2), failures=['g: 2 corrupt messages']), 'late': lambda: dict(account=account(late=2)),
        'tcp-corrupt': lambda: dict(account=account(corrupt=2), failures=['g: 2 corrupt messages']), 'tcp-loss-down': lambda: dict(account=account(missing=2, foreign=1), failures=['g: 1 foreign messages']),
        'dead': lambda: dict(account=account(ontime=0), failures=['the contender died: 1 of its 1 processes are gone']), 'weak-generator': lambda: dict(invalid=['late']),
        'foreign': lambda: dict(account=account(foreign=2), failures=['g: 2 foreign messages']),
        'not-forwarded': lambda: dict(account=account(missing=2, **up), **lost(2, 0)),
        'kernel-drop': lambda: dict(account=account(missing=2, **up), **lost(2, 0, 2)),
        'quiet-loss': lambda: dict(services={n: dict(missing=1) for n in ('quiet-tcp', 'quiet-udp')}),
        'send-queue': lambda: dict(memory=dict(peak=201_000, at_peak=dict(memory=1000))),
        'changed-binary': lambda: dict(status='failed', error='not the binary identities.json names'),
    }[case.removeprefix('C-').removesuffix(f'-{name}')]()


# What each cell of the plan offers, service by service: numbers as the harness's own rows had them, not computed from the plan.
QUIET = {'quiet-tcp': 3500, 'quiet-udp': 3500}
OFFERED = {'W1-udp64': {'g': 1742250}, 'W1-udp1400': {'g': 1742250}, 'W1-rr64': {'g': 1242000}, 'W1-up64k': {'g': 271750}, 'W1-down64k': {'g': 632250},
           'W1-churn': {'g': 246250}, 'W2-base': QUIET, 'W2-o1': QUIET | {'over1': 1500000}, 'W2-o2': QUIET | {'over1': 900000, 'over2': 900000},
           'W2-oc': QUIET | {'churn': 240000}, 'W2-st': QUIET | {'slow-tcp': 96}, 'W2-sx': QUIET | {'slow-udp': 48000},
           'W2-all': QUIET | {'over1': 300000, 'over2': 600000, 'slow-tcp': 96, 'slow-udp': 48000},
           'W3-udp': {'quiet-tcp': 7500, 'quiet-udp': 7500, 'over1': 1022000}, 'W3-churn': {'quiet-tcp': 7500, 'quiet-udp': 7500, 'churn': 165500}}
LISTENS = {'quiet-tcp': '8001', 'quiet-udp': '8101', 'over1': '8102', 'over2': '8103', 'slow-udp': '8102', 'slow-tcp': '8002', 'churn': '8003'}
SIZES = {'W1-udp1400': [1400], 'W1-up64k': [65536]}


def service(offered, share, sizes):
    """One service's account as steady.directions makes it, with this share on time and the rest missing."""
    n, on = offered // len(sizes), round(offered // len(sizes) * share)
    by = [dict(size=s, offered=n, ontime=on, late=0, missing=n - on, rtt_us=dict(p50_all=1.0, p99_all=None, p999_all=None)) for s in sizes]
    whole, lost = len(sizes) * on, len(sizes) * (n - on)
    way = lambda of, got: dict(offered=of, arrived=got, missing=of - got, dup=0)
    return dict(offered=offered, ontime=whole, late=0, missing=lost, dup=0, corrupt=0, foreign=0, stale=0, by_size=by,
                up=way(offered, whole), down=way(whole, whole))


def cell(case, share):
    """What a whole row of this cell holds beside its identity."""
    w, g, name = case.split('-', 2)
    plan, memory = analyse.PLAN[w], dict(median=1, peak=2, at_peak=dict(memory=1, udp_send_queues=1))
    udp = dict.fromkeys(('up', 'down'), dict(sent=1, arrived=1, kernel=0, not_forwarded=0))
    got = {n: service(x, share if n.startswith('quiet') else 0.5, [64, 1400] if n.startswith('quiet') else SIZES.get(f'{w}-{g}', [64]))
           for n, x in OFFERED[f'{w}-{g}'].items()}
    params = dict(contender=name, plant=[], layout=dict(workers=1, proxy=[0]))
    if w == 'W1':
        port = '8102' if g.startswith('udp') else '8001'
        step = dict(ontime_ratio=0.5, ontime=1, late=0, missing=1, p50_us=1, p99_iv_median_us=1, busy_s=0.1, util=0.1, memory=None if name == 'direct' else memory)
        row = dict(params=params | dict(kind=g, grid=plan['grid'][g], step_s=2.0, dead=False, frozen=False), account=got['g'], invalid_steps=[],
                   steps=[step | dict(rate=r) for r in plan['grid'][g]])
    else:
        row = dict(params=params | dict(condition=g) | (dict(secs=6.0) if w == 'W2' else {}), services=got, cpu=dict(busy_s=1.0, util=0.5))
    if w == 'W3':
        row |= dict(during_overload={n: dict(offered=2, ontime=1, late=0, missing=1) for n in got}, recovery={n: dict(recovery_s=None) for n in got},
                    memory_by_phase=dict.fromkeys(('before', 'during', 'after'), memory))
    if name != 'direct':
        ports = {port} if w == 'W1' else {LISTENS[n] for n in got}
        row |= dict(memory=memory, rejected={x: udp if x[1] == '1' else dict(told=dict(refused=0, reset=0, eof=0), untold={}) for x in ports})
    return row


def comparison(root, sha):
    ids = {'zl4': dict(sha256=sha, version=[f'zl4 1 ({COMMIT}){TRIPLE}']), 'nginx': dict(sha256='ee' * 32)}
    env = dict(kernel='6.18.68-generic', boot='b', harness_sha256={f.name: q.sha256(f.read_bytes()) for f in analyse.HERE.iterdir() if f.is_file()})
    rows = []

    def add(case, name, **kw):
        n = sum(r['case'] == case for r in rows)
        rows.append(dict(id=f'{case}.{n}', case=case, status='ok', invalid=[], failures=[], params=dict(contender=name), seconds=9.5,
                         env=env | dict(utc=time.strftime('%FT%TZ', time.gmtime(T0 + 10 * len(rows) + 10))), mem_events=dict(oom_kill=0),
                         identity=dict(binary_sha256=None if name == 'direct' else ids['nginx' if name == 'nginx' else 'zl4']['sha256'])) | kw)
    for case, (_, args, _) in analyse.controls.CASES.items():
        add(case, args['name'], **control(case, args['name']))
    for w, cond, name in analyse.order():
        case = f'{w}-{cond}-{name}'
        rep = sum(r['case'] == case for r in rows)
        add(case, name, **cell(case, 1.0 if name in ('zl4', 'zl4-aa') or cond == 'base' else 0.6 + rep / 100))
    save(root, rows)
    keep_log(root / 'hostload.log', load_log(T0, T0 + 10 * len(rows)))
    write(root / 'SESSION.json', dict(window='a test', commit=COMMIT, plan_sha256=q.sha256(analyse.PLAN_FILE.read_bytes()), identities=ids, env=env))


def save(root, rows):
    import gzip
    root.mkdir(parents=True, exist_ok=True)
    (root / 'rows.jsonl.gz').write_bytes(gzip.compress(''.join(json.dumps(r) + '\n' for r in rows).encode(), 1))


def edit_comparison(e, f):
    rows = analyse.read(e / 'comparison/1/rows.jsonl.gz')
    save(e / 'comparison/1', f(rows))


def without(case, *path):
    """The first repetition of a cell without the figure at `path`."""
    def cut(rows):
        r = json.loads(json.dumps(rows[0]))
        at = r
        for k in path[:-1]:
            at = at[k]
        del at[path[-1]]
        return [r] + rows[1:]
    return of_case(case, cut)


def of_case(case, f):
    """`f` on the rows of one cell, in their places."""
    def edit(rows):
        new = iter(f([r for r in rows if r['case'] == case]))
        return [next(new) if r['case'] == case else r for r in rows]
    return lambda e: edit_comparison(e, edit)


def replaced(**kw):
    """The last repetition of the plan, changed so, and one more attempt that is as good as any."""
    return lambda e: edit_comparison(e, lambda r: r[:-1] + [r[-1] | kw, r[-1] | dict(id=r[-1]['case'] + '.5')])


def shares(others):
    """Every quiet service on time throughout with cells, and in this share without."""
    def edit(rows):
        return [r | dict(services=cell(r['case'], 1.0 if r['params']['contender'] in ('zl4', 'zl4-aa') else others)['services'])
                if r['case'].startswith('W2') else r for r in rows]
    return lambda e: edit_comparison(e, edit)


def edit_log(name, *pairs):
    def edit(e):
        path = e / 'ci/correctness-6.12.115-fast-1' / name
        text = path.read_text()
        for old, new in pairs:
            assert old in text, old
            text = text.replace(old, new, 1)
        path.write_text(text)
    return edit


def excuse_a_skip(e):
    """A test that must run skips, and the job's own list says that it may."""
    suite, test = 'test-zc-slots-8-evidence-256', 'config.test.parse a full config'
    d = e / 'ci/correctness-6.12.115-fast-1'
    edit_log('results.tsv', (f'{suite}\t{test}\tOK', f'{suite}\t{test}\tSKIP'))(e)
    write(d / 'skips-expected.tsv', (d / 'skips-expected.tsv').read_text() + f'{suite}\t{test}\n')
    log = (d / 'direct-lane.log').read_text()
    at = log.index(f'/{suite}\n')
    write(d / 'direct-lane.log', log[:at] + log[at:].replace(f'{test}...OK', f'{test}...SKIP', 1).replace('1 passed; 2 skipped', '0 passed; 3 skipped', 1))
    ran, all_ = re.search(r'; (\d+)/(\d+) tests', (d / 'all-suites.log').read_text()).groups()
    edit_log('all-suites.log', (f'{ran}/{all_} tests passed ({int(all_) - int(ran)} skipped)', f'{int(ran) - 1}/{all_} tests passed ({int(all_) - int(ran) + 1} skipped)'),
             (f'run test {suite} 1 pass, 2 skip', f'run test {suite} 0 pass, 3 skip'))(e)


LATE = {'precondition.probe_sent_on_time': False}


def tried(rid, *changes):
    """The attempts of one row: an invalid one for each change, late as its driver was, then a valid one. A change is what
    else the attempt shows: checks that failed, and fields."""
    def edit(e):
        d = e / 'arm64/6.12.115/timed/1/6.12.115'
        ident, path = json.loads((d / 'identity.json').read_text()), d / 'cell_sustain/judged.jsonl'
        rows = [json.loads(ln) for ln in path.read_text().splitlines()]
        good, rcs = attempt(rid, ident), {}
        for n, change in enumerate([*changes, None], 1):
            label = rid + (f'@{n}' if n > 1 else '')
            r = good if change is None else good | dict(verdict='error', driver_rc=2, invalid='probe_sent_on_time: the prober fell behind its clock',
                                                        checks=good['checks'] | LATE | {k: False for k in change.get('broken', ())},
                                                        violations=good['violations'] + [f'{k}: seen' for k in change.get('broken', ())]) | {
                                                            k: v for k, v in change.items() if k != 'broken'}
            r, rcs[label] = r | dict(label=label, case=label), r['driver_rc']
            rows = [r if x['label'] == rid else x for x in rows] if n == 1 else [*rows, r]
        path.write_text(''.join(json.dumps(r) + '\n' for r in rows))
        write(d / 'cell_sustain/run/rows.jsonl', ''.join(json.dumps(r) + '\n' for r in pw.adapt_sustain([], d / 'cell_sustain')))
        st = json.loads((d / 'status.jsonl').read_text())
        pwt.status(d, 'cell_sustain', rcs=st['rcs'] | rcs)
    return edit


def without_attempt(label):
    def edit(e):
        tried(label.split('@')[0], {}, {})(e)
        path = e / 'arm64/6.12.115/timed/1/6.12.115/cell_sustain/judged.jsonl'
        path.write_text(''.join(ln + '\n' for ln in path.read_text().splitlines() if json.loads(ln)['label'] != label))
    return edit


def pack(d, lane_dir):
    import tarfile
    d.mkdir(parents=True, exist_ok=True)
    with tarfile.open(d / 'process-wire-evidence.tar.gz', 'w:gz', compresslevel=1) as t:
        t.add(lane_dir, 'process-wire')


def evidence(e):
    """Everything the contract asks for."""
    binary = {}
    for name, path in dict(x86='ci/process-wire-binary-1/zl4', product='bin/aarch64/zl4', adapter='bin/aarch64/zl4-adapter').items():
        data = b'\x7fELF' + name.encode() + COMMIT.encode()
        (e / path).parent.mkdir(parents=True, exist_ok=True)
        (e / path).write_bytes(data)
        binary[name] = q.sha256(data)
    write(e / 'ci/run.json', dict(headSha=COMMIT, conclusion='failure'))  # a conclusion is not evidence, either way
    for kernel in ('runner', *q.X86_KERNELS):
        for mode in ('debug', 'fast'):
            unit(e / f'ci/correctness-{kernel}-{mode}-1', kernel, mode)
    names = pw.chosen('')
    for kernel in q.X86_KERNELS:
        lane(e / 'x86' / kernel, kernel, binary['x86'], 'x86_64', names)
    for kernel in q.ARM_KERNELS:
        d = e / 'arm64' / kernel
        lane(d / 'product/1', kernel, binary['product'], 'aarch64', names, TRIPLE)
        for kind in ('timed', 'adapter'):
            if q.only(kind):
                lane(d / kind / '1', kernel, binary['adapter' if kind == 'adapter' else 'product'], 'aarch64', q.only(kind).split(','),
                     (' TEST-ADAPTER-172-movement' if kind == 'adapter' else '') + TRIPLE, q.only(kind))
    comparison(e / 'comparison/1', binary['product'])


def rows_of(e, suite, f, where='arm64/6.12.115/product/1'):
    pwt.edit_rows(e / where / '6.12.115', suite, f)


def flip(path):
    data = path.read_bytes()
    path.write_bytes(data[:-41] + b'!' + data[-40:])


# The host-load rule (the contract, "The host's load"). A place is where one set belongs; its attempts are 1, 2 ...
FLOOR, SET = 'arm64/6.12.115', 'arm64/6.12.115/product'


def relog(place, n=1, **kw):
    """The log of attempt `n`, with another load or cut otherwise."""
    def edit(e):
        path = e / place / str(n) / 'hostload.log'
        t = [int(ln.split()[0]) for ln in path.read_text().splitlines()]
        keep_log(path, load_log(t[0] + 610, t[-1] - 20, **kw))
    return edit


def lines(place, f, n=1, how='complete'):
    """The log of attempt `n`, as `f` leaves its lines, and sealed so."""
    def edit(e):
        path = e / place / str(n) / 'hostload.log'
        keep_log(path, ''.join(f(path.read_text().splitlines(keepends=True))), how)
    return edit


def again(place, n=2):
    """Attempt `n`, as good as the first was before anything else was done to it."""
    return lambda e: shutil.copytree(e / place / '1', e / place / str(n))


def all_of(*edits):
    return lambda e: [f(e) for f in edits]


def red(suite, rid, *names, place=SET, **kw):
    """A row of attempt 1 that failed these of its checks."""
    def edit(e):
        def f(rows):
            for r in rows:
                if r.get('case') == rid or r.get('label') == rid or r.get('id') == rid:
                    r.update(verdict='fail', driver_rc=1, failed=list(names), checks=r['checks'] | dict.fromkeys(names, False), **kw)
                    r.pop('status', None)
            return rows
        rows_of(e, suite, f, f'{place}/1')
    return edit


def later(seconds):
    """One more sample this long after the last."""
    return lambda x: x + [f'{int(x[-1].split()[0]) + seconds} {{ 1.50 2.00 2.00 }}\n']


def broke_off(place, n=1):
    """Attempt `n` ended halfway: its last suites have no rows, and it has no complete.json."""
    def edit(e):
        d = e / place / str(n) / '6.12.115'
        st = (d / 'status.jsonl').read_text().splitlines(keepends=True)
        for ln in st[20:]:
            shutil.rmtree(d / json.loads(ln)['suite'])
        (d / 'status.jsonl').write_text(''.join(st[:20]))
        (d / 'complete.json').unlink()
        lines(place, lambda x: x[:62 + 20 * 6 + 3] + later(400)(x[:62 + 20 * 6 + 3])[-1:], n, 'interrupted')(e)
    return edit


def both_ways(name, side):
    """A message twice in one direction of a quiet service, which its client's own account does not show."""
    def f(r):
        a = r[0]['services']['quiet-udp']
        return [r[0] | dict(services=r[0]['services'] | {'quiet-udp': a | {side: a[side] | dict(dup=1)}})] + r[1:]
    return of_case(f'W2-o1-{name}', f)


BUSY = dict(busy=[(30, 7, 6.01)])
SHARES = 'the established UDP flow keeps its share', 'the established TCP relay keeps its share'
# 5e76efb7 on 6.18.68, load 10 to 14: what a busy host does, and what it may not do.
TODAY = 'every echo is exact and none is lost', 'each offered datagram is one opened flow or one refusal, for want of a port that has rested'


def foreign(name):
    """One message at the wrong recipient in a cell of this contender."""
    return of_case(f'W2-o1-{name}', lambda r: [r[0] | dict(failures=['quiet-udp: 1 foreign messages'])] + r[1:])


# name: (what is changed, what the verdict must say of it: (state, words), or if it is GO the words on the comparison, or None;
# a third entry is what a void set must be listed with, too)
CASES = {
    'complete': (lambda e: None, None),
    'a red set under a quiet log stays red': (red('udp_admission_pressure', 'churn_block_actual', *SHARES), ('failed', 'the established UDP flow keeps')),
    'a red set under a load of 6.0, or above it at six samples in a row': (all_of(
        red('udp_admission_pressure', 'churn_block_actual', *SHARES), relog(SET, busy=[(10, 60, 6.0), (100, 6, 14), (107, 6, 14)])),
        ('failed', 'the established UDP flow keeps')),
    'a green set under a busy log is void': (relog(SET, **BUSY), ('missing', 'every attempt is void'), 'above 6.0 at 7 samples in a row'),
    'a void set and then one that counts': (all_of(again(SET), relog(SET, **BUSY)), None, 'above 6.0 at 7 samples in a row'),
    'a set after two that are void': (all_of(again(SET), again(SET, 3), relog(SET, **BUSY), relog(SET, 2, busy=[(0, 90, 13)])), None, 'at 90 samples in a row'),
    'a void comparison and then one that counts': (all_of(again('comparison'), relog('comparison', **BUSY)), None, 'above 6.0 at 7 samples'),
    'a red set after a void one': (all_of(again(SET), relog(SET, **BUSY), lambda e: rows_of(e, 'credit', pwt.first(
        verdict='fail', driver_rc=1, violations=['late'], checks={'late': False}), SET + '/2')), ('failed', 'credit-stop: fail')),
    'a gap of over 60 s in the log': (all_of(again(SET), lines(SET, lambda x: x[:80] + x[86:])), None, 'no sample for 70 s'),
    'a gap of 60 s': (lines(SET, lambda x: x[:80] + x[85:]), None),
    'a set without a log': (lambda e: (e / SET / '1/hostload.log').unlink(), ('failed', 'no log of the host')),
    'a log cut short': (lines(SET, lambda x: x[:-9]), ('failed', 'the log ends ')),
    'a red set whose log is cut short, and another': (all_of(again(SET), red('udp_admission_pressure', 'churn_block_actual', *SHARES), lines(SET, lambda x: x[:-9])),
                                                      ('failed', '2 sets that are not void')),
    'a log that begins too late': (lines(SET, lambda x: x[30:]), ('failed', 'ten minutes')),
    'a set begun on a host that was not quiet': (lines(SET, lambda x: x[:40] + [x[40].replace('{ 1.50', '{ 4.00')] + x[41:]), ('failed', 'under 4.0 for ten minutes')),
    'a set begun on a host at rest, just under the limit': (lines(SET, lambda x: [ln.replace('{ 1.50', '{ 3.99') for ln in x[:62]] + x[62:]), None),
    'a log that is none': (lines(SET, lambda x: x[:50] + ['1800000000 up 3 days\n'] + x[50:]), ('failed', 'not a sample')),
    'a log that goes back in time': (lines(SET, lambda x: x + x[-3:]), ('failed', 'back in time')),
    'a log of a sample a minute': (lines(SET, lambda x: x[::6] + x[-1:]), ('failed', 'fewer than half')),
    'a set that does not say when it ran': (lambda e: (e / SET / '1/6.12.115/status.jsonl').write_text(''.join(
        json.dumps({k: v for k, v in json.loads(ln).items() if k != 'ended'}) + '\n' for ln in (e / SET / '1/6.12.115/status.jsonl').read_text().splitlines())),
        ('failed', 'do not say when they ran')),
    'two sets that are not void': (again(SET), ('failed', '2 sets that are not void')),
    'two comparisons that are not void': (again('comparison'), ('failed', '2 sets that are not void')),
    'a void set after the one that counts': (all_of(again(SET), relog(SET, 2, **BUSY)), ('failed', 'after the one that counts')),
    'a void set that is not kept': (lambda e: (e / SET / '1').rename(e / SET / '2'), ('failed', 'attempt 1 is not kept')),
    # #167's review of 2026-12-23, 7: a finished set's log is closed, and the log is asked whether it covers the set before what it voids.
    'a finished red set, and a gap made after it': (all_of(again(SET), red('udp_admission_pressure', 'churn_block_actual', *SHARES), lines(SET, later(400), how='interrupted')),
                                                    ('failed', 'it was interrupted, and its set was complete')),
    'a sealed log that grew': (all_of(again(SET), lambda e: (e / SET / '1/hostload.log').open('a').write('1900000000 { 1.50 2.00 2.00 }\n')),
                               ('failed', 'not as it was sealed')),
    'a log that nobody sealed': (lambda e: (e / SET / '1/hostload.log.seal').unlink(), ('failed', 'not sealed')),
    'a set that was interrupted, and another': (all_of(again(SET), broke_off(SET)), None, 'no sample for 400 s'),
    'an interrupted set that nobody ran again': (broke_off(SET), ('missing', 'every attempt is void')),
    'a log on a busy host, cut short': (all_of(again(SET), relog(SET, **BUSY), lines(SET, lambda x: x[:-9])), ('failed', 'the log ends ')),
    'a busy log of a set begun on a host that was not quiet': (all_of(again(SET), relog(SET, **BUSY), lines(
        SET, lambda x: x[:40] + [x[40].replace('{ 1.50', '{ 4.00')] + x[41:])), ('failed', 'under 4.0 for ten minutes')),
    'an attempt 0': (lambda e: shutil.copytree(e / SET / '1', e / SET / '0'), ('failed', '0 is no attempt')),
    'an attempt 01': (lambda e: shutil.copytree(e / SET / '1', e / SET / '01'), ('failed', '01 is no attempt')),
    'a set laid aside': (lambda e: shutil.copytree(e / SET / '1', e / SET / 'old'), ('failed', 'old is no attempt')),
    'a start that never came to a set': (lambda e: write(e / SET / 'not-started-1800000000/hostload.log', 'x'), None),
    'a set called a start that never came to one': (lambda e: shutil.copytree(e / SET / '1', e / SET / 'not-started-1800000000'), ('failed', 'has a set in it')),
    # A busy host may slow zl4. It may not make it wrong.
    'late work in a void set': (all_of(again(SET), relog(SET, **BUSY), red('udp_admission_pressure', 'churn_block_actual', *SHARES)), None,
                                'udp_admission_pressure: churn_block_actual: the established UDP flow keeps its share'),
    'a setup missed in a void set': (all_of(again(SET), relog(SET, **BUSY), red('aux_startup', 'signal_staged', 'signalled_while_staged')), None,
                                     'aux_startup: signal_staged: signalled_while_staged'),
    # The same review, 6, 8 and 9.
    'a wrong payload before the pressure of a void set': (all_of(again(SET), relog(SET, **BUSY), red(
        'udp_reply_identity', 'udp_reply_identity', 'precondition pressure bound.pressure session-0-opened')), ('failed', 'session-0-opened')),
    'a wrong UDP echo before the stop, in a void set': (all_of(again(SET), relog(SET, **BUSY), lambda e: rows_of(e, 'control_retirement', lambda rows: [
        {k: v for k, v in r.items() if k not in ('ok', 'checks')} | dict(verdict='error', driver_rc=1, echo_ok=False, precondition='echo through proxy failed')
        if r['id'] == 'traffic#0' else r for r in rows])), ('failed', 'traffic#0: no account: echo through proxy failed')),
    'a reason to give up that nobody listed, in a void set': (all_of(again(SET), relog(SET, **BUSY), lambda e: rows_of(e, 'udp_accounting', pwt.first(
        verdict='error', driver_rc=1, checks=None, error='Precondition: wrong filler backend'))), ('failed', 'wrong filler backend')),
    'a driver that missed its moment, in a void set': (all_of(again(SET), relog(SET, **BUSY), lambda e: rows_of(e, 'control_retirement', lambda rows: [
        {k: v for k, v in r.items() if k not in ('ok', 'checks')} | dict(verdict='error', driver_rc=1, precondition='setup overran the phase by 0.021 s')
        if r['id'] == 'held#0' else r for r in rows])), None, 'held#0: no account: setup overran the phase by 0.021 s'),
    'a relay cut beside a late one, in a void set': (all_of(again(SET), relog(SET, **BUSY), red(
        'udp_admission_pressure', 'churn_block_actual', *SHARES, error="ConnectionResetError(104, 'Connection reset by peer')")), ('failed', 'ConnectionResetError')),
    'a request twice on its way up, in a void comparison': (all_of(again('comparison'), relog('comparison', **BUSY), both_ways('zl4', 'up')),
                                                            ('failed', 'W2-o1-zl4.0: quiet-udp up: 1 dup')),
    'a lost echo and a refusal uncounted in a void set': (all_of(again(SET), relog(SET, **BUSY), red('udp_admission_pressure', 'churn_block_actual', *SHARES, *TODAY)),
                                                          ('failed', 'churn_block_actual: ' + TODAY[1]), 'churn_block_actual: ' + SHARES[1]),
    'a check that nobody called one of time, in a void set': (all_of(again(SET), relog(SET, **BUSY), red('credit', 'credit-stop', 'a new check')),
                                                              ('failed', 'credit-stop: a new check')),
    'a driver that gave up in a void set': (all_of(again(SET), relog(SET, **BUSY), lambda e: rows_of(e, 'udp_accounting', pwt.first(
        verdict='error', driver_rc=1, checks=None, error="TimeoutError('timed out')"))), None, "cohort: no account: TimeoutError('timed out')"),
    'a zl4 that crashed in a void set': (all_of(again(SET), relog(SET, **BUSY), lambda e: rows_of(e, 'udp_accounting', pwt.first(
        verdict='error', driver_rc=1, checks=None, error='proxy exited -11 before ready'))), ('failed', 'proxy exited -11')),
    'a relay cut in an invalid attempt of a void set': (all_of(again(FLOOR + '/timed'), relog(FLOOR + '/timed', **BUSY), tried('constrained-one#1', dict(
        broken=['protected_udp_whole_and_once']))), ('failed', 'constrained-one#1: protected_udp_whole_and_once')),
    'late quiet messages in a void set of cell_sustain': (all_of(again(FLOOR + '/timed'), relog(FLOOR + '/timed', **BUSY), red(
        'cell_sustain', 'constrained-one#1', 'protected_udp_on_time', place=FLOOR + '/timed')), None, 'cell_sustain: constrained-one#1: protected_udp_on_time'),
    'a void set without rows': (all_of(again(SET), relog(SET, **BUSY), lambda e: shutil.rmtree(e / SET / '1/6.12.115')), None, 'it kept no rows'),
    'a wrong recipient in a void comparison': (all_of(again('comparison'), relog('comparison', **BUSY), foreign('zl4')), ('failed', 'W2-o1-zl4.0: quiet-udp: 1 foreign')),
    'NGINX\'s wrong recipient in a void comparison': (all_of(again('comparison'), relog('comparison', **BUSY), foreign('nginx')), None, 'W2-o1-nginx.0: quiet-udp: 1 foreign'),
    'one suite removed': (lambda e: (shutil.rmtree(e / 'arm64/6.12.115/product/1/6.12.115/stop_deadline'),
                                     pwt.drop_status(e / 'arm64/6.12.115/product/1/6.12.115', 'stop_deadline')), ('missing', 'stop_deadline')),
    'one suite removed on x86_64': (lambda e: (shutil.rmtree(e / 'x86/6.18.60/6.18.60/together'),
                                              pwt.drop_status(e / 'x86/6.18.60/6.18.60', 'together')), ('missing', 'together')),
    'one digest changed': (lambda e: write(e / 'arm64/6.18.68/adapter/1/6.18.68/identity.json', json.loads(
        (e / 'arm64/6.18.68/adapter/1/6.18.68/identity.json').read_text()) | dict(sha256='cd' * 32)), ('failed', "the lane's sha256 is " + 'cd' * 32)),
    'another binary kept': (lambda e: flip(e / 'bin/aarch64/zl4'), ('failed', "the lane's sha256 is")),
    'one failed row': (lambda e: rows_of(e, 'credit', pwt.first(verdict='fail', driver_rc=1, violations=['late'], checks={'late': False})),
                       ('failed', 'credit-stop: fail')),
    'a pass that contradicts itself': (lambda e: rows_of(e, 'together', pwt.first(checks={'isolation.dropped_for_want_of_room': {'ok': False}})),
                                       ('failed', 'together: error')),
    'a control not caught': (lambda e: rows_of(e, 'negative_together', pwt.first(verdict='fail', driver_rc=1, checks={'not_a_pass': False}, failed=['x'])),
                             ('failed', 'port_left: fail')),
    'an environment missing': (lambda e: shutil.rmtree(e / 'arm64/6.18.68'), ('missing', 'no evidence of this environment')),
    'a lane of two boots': (lambda e: write(e / 'arm64/6.18.68/adapter/1/6.18.68/identity.json', json.loads(
        (e / 'arm64/6.18.68/adapter/1/6.18.68/identity.json').read_text()) | dict(boot_id='x')), ('failed', '2 boots')),
    'a run of another commit': (lambda e: write(e / 'ci/run.json', dict(headSha='f' * 40, conclusion='success')), ('failed', 'the run is of ' + 'f' * 40)),
    'a unit test that failed': (edit_log('direct-lane.log', ('...OK', '...FAIL (TestUnexpectedResult)')), ('failed', 'failed on 6.12.115: ')),
    'a unit test skipped': (edit_log('direct-lane.log', ('...OK', '...SKIP')), ('failed', 'skips on 6.12.115 but is neither build-disabled nor allowed')),
    # #167's final review, 7: what is not in the job's own summaries.
    'a required test that leaked': (edit_log('worker-4.log', ('...OK', '...LEAK')), ('failed', 'worker-4: failed in worker-4.log: worker.test.a')),
    'a skip that only the artifact allows': (excuse_a_skip, ('failed', 'skips on 6.12.115 but is neither build-disabled nor allowed')),
    'a required test by another name': (edit_log('attempt-store.log', ('validation_store.test.7.', 'other.test.7.')), ('failed', 'ran 20 tests named')),
    'a required log of another kernel': (edit_log('worker-8.log', ('6.12.115', '6.18.60')), ('failed', 'worker-8: wrong kernel')),
    'the debug logs in the place of the fast ones': (lambda e: shutil.copytree(
        e / 'ci/correctness-6.12.115-debug-1', e / 'ci/correctness-6.12.115-fast-1', dirs_exist_ok=True), ('failed', "built ['debug'], not fast")),
    'a build summary that is not its suites\'': (edit_log('all-suites.log', (' skipped)', '9 skipped)')), ('failed', 'the build summary is not the sum of its suites')),
    'a build step that failed': (edit_log('all-suites.log', ('35/35 steps', '34/35 steps')), ('failed', 'not one build whose every step succeeded')),
    # 6: a suite's rows without what they are there to show.
    'rows that checked only that they relayed': (lambda e: rows_of(e, 'udp_source_exhaustion', lambda rows: [
        r | dict(checks={'relayed': True}) for r in rows]), ('failed', 'not the checks process-wire-checks.json requires')),
    # #185: five attempts at a row that is invalid, and what an invalid one still shows.
    'a row that took five attempts': (tried('constrained-tcp#2', {}, {}, {}, {}), None),
    'a row that took six': (tried('constrained-tcp#2', {}, {}, {}, {}, {}), ('failed', 'want each once, in order, 5 at most')),
    'an attempt that is not kept': (without_attempt('constrained-tcp#2@2'), ('failed', 'constrained-tcp#2@2: the attempt that exited 2 is not kept')),
    'a damaged message in an invalid attempt': (tried('constrained-one#1', dict(broken=['protected_udp_whole_and_once'])),
                                                ('failed', 'constrained-one#1: fail: in an invalid attempt: protected_udp_whole_and_once')),
    'the same in a fourth attempt': (tried('constrained-one#1', {}, {}, {}, dict(broken=['busy_whole_and_once'])), ('failed', 'in an invalid attempt: busy_whole')),
    'lost TCP bytes in an invalid attempt': (tried('default-tcp#0', dict(broken=['stuck_tcp_exact_both_ways'])), ('failed', 'in an invalid attempt: stuck_tcp')),
    'a counter that moved in an invalid attempt': (tried('default-two-off#4', dict(broken=['no_unexpected_counters'])),
                                                   ('failed', 'default-two-off#4: fail: in an invalid attempt: no_unexpected')),
    'a zl4 that ended in an invalid attempt': (tried('default-one#0', dict(exit=-11, ended=-11)), ('failed', 'zl4 ended by itself with status -11')),
    'a relay that was cut, and with it its driver': (tried('default-one#0', dict(checks={}, exit=3, invalid='assertion: AssertionError("prober crashed: '
                                                                                'ConnectionResetError: [Errno 104] Connection reset by peer\\n")')),
                                                     ('failed', 'a connection or a message was cut: ConnectionResetError')),
    'a driver that failed by itself': (tried('default-one#0', dict(checks={}, exit=3, invalid="assertion: AssertionError('prober said nothing in 15 s')")), None),
    'an invalid attempt that does not say': (tried('default-one#0', dict(checks=LATE)), ('failed', 'it does not say whether protected_udp_whole_and_once')),
    'an invalid attempt for another reason': (tried('default-one#0', dict(checks={'proxy_exit_0': True}, invalid='it was slow')), ('failed', 'for no reason of the contract')),
    'late quiet messages in an invalid attempt': (tried('default-one#0', dict(broken=['protected_udp_on_time', 'recovered_tcp_within_1s'])), None),
    'an invalid attempt of a planted cut': (tried('constrained-one-cut#0', {}), None),
    'a reply twice beside a planted cut': (tried('constrained-one-cut#0', dict(ledger=dict(twice=1))), ('failed', 'busy replies: 1 twice')),
    'a repetition missing': (lambda e: edit_comparison(e, lambda r: r[:-1]), ('failed', '4 valid repetitions, want 5')),
    'a comparison control missed': (lambda e: edit_comparison(e, lambda r: [x | dict(account=account()) if x['case'] == 'C-dup-nginx' else x for x in r]),
                                    ('failed', 'control C-dup-nginx was not detected')),
    'an excluded repetition, replaced': (replaced(invalid=['steal 0.030']), None),
    # 9: a repetition that is not one, and a failure called noise.
    'one attempt five times': (of_case('W2-o1-zl4', lambda r: r[:1] * 5), ('failed', 'W2-o1-zl4.0: 5 rows of one attempt')),
    'a repetition without its workload': (of_case('W3-udp-zl4', lambda r: r[:4] + [r[4] | dict(services={})]), ('failed', "services [], not ['over1'")),
    'a repetition that offered less': (of_case('W2-o1-nginx', lambda r: [r[0] | dict(services=r[0]['services'] | {'over1': service(1000, 1, [64])})] + r[1:]),
                                       ('failed', 'over1: 1000 messages offered, not 1500000')),
    'a repetition with other parameters': (of_case('W2-o1-zl4', lambda r: [r[0] | dict(params=r[0]['params'] | dict(secs=2.0))] + r[1:]), ('failed', 'secs is 2.0, not 6.0')),
    'a repetition without its cost': (of_case('W2-o1-zl4', lambda r: [r[0] | dict(cpu=None)] + r[1:]), ('failed', 'no CPU: busy_s, util')),
    # What the contract has reported of every cell, one figure of each kind gone.
    'no count of what the kernel dropped': (without('W2-o1-zl4', 'rejected', '8102', 'up', 'kernel'), ('failed', 'no rejected work of 8102 up: kernel')),
    'no count of what TCP clients were told': (without('W2-oc-nginx', 'rejected', '8003', 'told', 'reset'), ('failed', 'no rejected work of 8003: reset')),
    'no count of duplicates': (without('W3-udp-zl4-2p', 'services', 'quiet-udp', 'dup'), ('failed', 'no quiet-udp: dup')),
    'memory without the kernel\'s queues': (without('W2-o1-zl4', 'memory', 'at_peak', 'udp_send_queues'), ('failed', 'no memory at its peak: udp_send_queues')),
    'a phase without its memory': (without('W3-churn-zl4', 'memory_by_phase', 'during'), ('failed', 'no memory during the overload: median, peak')),
    'no tail': (without('W1-up64k-zl4', 'account', 'by_size', 0, 'rtt_us', 'p999_all'), ('failed', 'no latency with missing messages at infinity')),
    'no late messages by size': (without('W2-base-zl4', 'services', 'quiet-tcp', 'by_size', 1, 'late'), ('failed', 'no quiet-tcp by size: late')),
    'no account by direction': (without('W2-o2-zl4', 'services', 'over2', 'down'), ('failed', 'no over2 down: offered, arrived, missing, dup')),
    'a load step left out': (of_case('W1-rr64-zl4', lambda r: [r[0] | dict(steps=r[0]['steps'][:-1])] + r[1:]), ('failed', "not the plan's")),
    'another order than the seed\'s': (lambda e: edit_comparison(e, lambda r: r[:-2] + [r[-1], r[-2]]), ('failed', 'where the plan has')),
    'an attempt beyond the plan': (lambda e: edit_comparison(e, lambda r: r + [r[-1] | dict(id=r[-1]['case'] + '.5')]), ('failed', 'an attempt beyond the plan')),
    'a wrong recipient, replaced': (replaced(invalid=['quiet-udp: 1 foreign messages']), ('failed', '1 foreign messages; a failure is not replaced')),
    'a contender that died before it was ready, replaced': (replaced(status='failed', error="RuntimeError('nginx exited 1 before ready')"),
                                                            ('failed', "before ready'); a failure is not replaced")),
    'a contender that died halfway, replaced': (replaced(failures=['the contender died: 1 of its 1 processes are gone'], invalid=['steal 0.030']),
                                                ('failed', 'processes are gone; a failure is not replaced')),
    'an exclusion for no reason of the contract': (replaced(invalid=['it was slow']), ('failed', 'it was slow; a failure is not replaced')),
    # 10: the rule's 5 %.
    'one per cent more on time': (shares(0.99), 'are not shown to earn their place'),
    'six per cent more on time': (shares(0.94), 'cells earn their place'),
}


# #167's review of 2026-12-23, 6: checks that could fail for more than time, which the list of time checks had. Each is now either off
# that list, or beside a check of its own for the rest, which is not on it: suite, a case, the check, that other check.
MORE_THAN_TIME = [ln.split('|') for ln in '''
endpoint_claim|*|precondition_ready|
cell_wire|*|bounded_start|
aux_startup|signals_wait_fault|probe_untouched|
aux_startup|decision_poll_eintr|decision_poll_injected_and_retried|
stop_deadline|stop_while_waiting|it is waiting|
lifecycle_receipts|overflow_pipe|overflowed|
lifecycle_receipts|upstream_refused|injected_as_planned|
policy_update|health_delay|health_delay.s1_up_again|
together|together|health.outage_seen|
together|together|isolation.dropped_for_want_of_room|
health_turns|*|age: every responsive backend's last-result age matches its peer's last probe (+-60 ms)|
control_capacity|saturate-AB-small-funded|saturated: both fresh passes, nothing unissued in the window|
credit|strand-reuse|strand.pool_was_full|
adapter_moves|*|[peer] A: wrong probe sequence or pressure not between probes|
negative_policy_faults|vip_spoof|for_the_planted_reason|
plan_wire|deadline|deadline_window|no_earlier_than_its_deadline
aux_startup|valid|stop_within_4_5s|stop_status_0
stats_endpoint|silent_stop|control_stop_within_1s|control_stop_status_0
stop_deadline|forced_close|both peers see the relay end at drain_timeout, not before|both peers see the end of the relay, and not before drain_timeout
stop_deadline|worker_stopped|ended at its deadline|not cut before its deadline
stop_deadline|main_stopped|ended at its deadline|not cut before its deadline
stop_deadline|foreign_socket|after start_wait and not much later|not before start_wait
stop_deadline|stop_while_waiting|it ends at once|the stop ends it
policy_update|client_bounded|client_bounded.queue_full_exit_2_promptly|client_bounded.queue_full_exit_2
policy_update|health_delay|health_delay.old_check_settled_after_publication|health_delay.s1_marked_down
policy_update|rollback_late|late_check.settled_after_rollback|late_check.s2_marked_down
together|together|shutdown.listeners_withdrawn|shutdown.both_listeners_withdrawn
health_evidence|evidence-ABC|stale: A (still issued) is never stale in the same scrapes|stale: A is called stale exactly when its age is past the bound
health_evidence|evidence-ABC|stale: C (not issued) is stale past 600 ms and not before, by the age and by C's last receipt|stale: C is called stale exactly when its age is past the bound, and its age is the backend's
health_evidence|sendres-AB|stale: B (not issued) is stale past 600 ms and not before|stale: B is called stale exactly when its age is past the bound, and its age is the backend's
health_evidence|sendres-AB|stale: the log says A went stale once, just past the bound|stale: the log says A went stale once, and past the bound
health_turns|*|turns: every responsive backend past position 256 probed at least twice|turns: every responsive backend is probed, the quiet listener's too (peer witness)
health_turns|*|metrics: the busy listener reports its longest turn wait, within the bound|metrics: both listeners report their longest turn wait
health_turns|*|rotation: no silent backend waits more than 1.2 s for a probe (its own dropped SYNs)|rotation: every backend is probed during scarcity (its own witness)
control_capacity|saturate-AB-small-funded|saturated: each peer accepted at least 6 checks in 2 s (peer witness)|saturated: each peer is checked (peer witness)
control_capacity|saturate-AB-small-funded|outage: A kept its checks during it (peer witness)|outage: A is checked during it (peer witness)
control_capacity|saturate-AB-small-funded|outage: B DOWN within fall x interval + timeout + slack, a fresh fail|outage: B is DOWN by a fresh fail
control_capacity|saturate-AB-small-funded|recovery: B UP after 2 answered checks under the pressure (peer witness)|recovery: B is UP by 2 answered checks, no fewer (peer witness)
control_capacity|shortfall-AB-small-funded|partial: both peers received checks through the one slot (peer witness)|partial: each peer is checked through the one slot (peer witness)
control_ownership|mixed-FU|62101 at least 7, no gap over 240ms|each funded peer is checked under the pressure
control_ownership|stats-emfile|queued scrape answered within 1 s of release|queued scrape answered
udp_admission_pressure|held_actual|the first new flow opens within the bound once ports return|a new flow opens once ports return
udp_admission_pressure|held_actual|the returned ports are used, and used again|every flow opened on a returned port reached the backend
udp_admission_pressure|churn_actual|admission goes on while ports return|some flow opens at every rate while ports return
udp_admission_pressure|tcp_held_actual|connections reach the backend again once ports return|a connection reaches the backend once ports return
udp_admission_pressure|workers2_actual|no established flow is left behind|every established flow goes on
udp_blocked|stop|stop_waits_for_nothing|exit_0
udp_port_reuse|restart|the successor serves new clients at once|the successor serves every new client, each its own reply once
udp_port_reuse|beside|the other run serves new clients at once|the other run serves every new client, each its own reply once
udp_local_refusals|udp_local_refusals|active checks kept reaching both backends|active checks reach both backends
cell_budget|isolate1-on|quiet_whole_before_relief|quiet_whole_in_the_end
cell_budget|isolate1-on|tcp_done_before_relief|tcp_exact_in_the_end
credit|strand-refuse_long|strand.connections_served_within_bound|strand.connections_all_served
credit|outlast|outlast.idle_tcp_ends_on_time|outlast.idle_tcp_ends_no_earlier
credit|outlast|outlast.idle_udp_ends_on_time|outlast.idle_udp_ends_no_earlier
credit|outlast|outlast.waiters_idle_out_on_time_afterwards|outlast.waiters_idle_out_no_earlier
credit|stuck|stuck.ends_on_time|stuck.ends_no_earlier
cell_sustain|constrained-one|precondition.cell_at_its_cap|cell_within_its_cap
adapter_recovery|move-AB-small-1-probe|probes.go_on|probes.none_stops'''.strip().splitlines()]


def why_of(suite, rx):
    return next(why for s, why, r in pw.of_time() if s == suite and r is rx)


def more_than_time():
    """(what is wrong with the list of time checks for each of MORE_THAN_TIME)"""
    listed = pw.required_checks()
    for suite, case, check, other in MORE_THAN_TIME:
        names = [n for (s, c), entries in listed.items() if s == suite and case in (c, '*') for _, checks in entries for n in checks]
        if check not in names:
            yield f'{suite}: {case} has no {check}'
        elif not other and pw.about_time(suite, check):
            yield f'{suite}: {check} is called a check of time'
        elif other and (other not in names or pw.about_time(suite, other)):
            yield f'{suite}: {case}: beside {check} there is no check of its own for the rest: {other}'


def matched_cost_cases(tmp):
    """#184's own verifier and synthetic lanes, whose manifests lie in a repository of their own: (name, ok, detail)."""
    sys.path.insert(0, str(q.ROOT / 'test/wire'))
    import udp_matched_cost_verify_v4_selftest as lanes
    fixture, was, START = lanes.V4Checks(), q.MATCHED, lanes.START
    fixture.setUp()
    for kernel in q.ARM_KERNELS:
        for name, broken in (('whole', ()), ('no-d', ('D',)), ('no-dd', ('D', 'Dd')), ('late-d', ('D',)), ('wrong-d', ('D',)),
                             ('lost-d', ('D',)), ('hung-p1', ('P1',))):
            run = fixture.lane(f'{kernel}-{name}', *lanes.LANES[kernel])
            rows = fixture.rows(run)
            for r in rows:
                if r['arm'] in broken:
                    gate = {'late-d': 'useful', 'wrong-d': 'integrity', 'lost-d': 'recovery'}.get(name)
                    r.update(dict(gate_failures=[gate], violations=[f'{gate}: seen']) if gate else
                             dict(exit={'p0': 'killed' if name == 'hung-p1' else 1}, gate_failures=['exit'], violations=["proxy exit {'p0': 1}"]))
                    if name == 'lost-d':
                        r['recovery'] = dict(offered=12, useful=11, late=0, absent=1)
            fixture.write(run, rows)
            at = lambda t: time.strftime('%T', time.gmtime(t))
            write(run / 'blocks.log', ''.join(f'{at(START + 66 * i + 66)} {r["label"]} rc=0\n' for i, r in enumerate(rows)) + f'lane complete {at(START + 66 * len(rows))}\n')
            lanes.V4.export(run, tmp / f'{kernel}-{name}.tar.gz')

    def judged(kernels, name='whole', first=None, busy=()):
        """The verdict on lanes of these kernels, given as those of the two required, each with its manifest under that name.
        `first` is a lane that ran before, on a busy host."""
        root = tmp / f'cost-{len(list(tmp.glob("cost-*")))}'
        q.MATCHED = str(fixture.root / root.name)
        (fixture.root / root.name).mkdir()
        for asked, kernel in zip(q.ARM_KERNELS, kernels):
            fixture.commit(lanes.manifest(*lanes.LANES[kernel]), f'{root.name}/manifest-{asked}.txt')
            for n, (what, load) in enumerate([(first, BUSY['busy'])] * bool(first) + [(name, busy)], 1):
                d = root / f'matched-cost/{asked}/{n}'
                keep_log(d / 'hostload.log', load_log(START, START + 66 * 40, busy=load))
                shutil.copy(tmp / f'{kernel}-{what}.tar.gz', d / 'lane.tar.gz')
        v = q.Verdict()
        q.matched_cost(v, root, lanes.REV)
        v.pieces = [p for p in v.pieces if p[2] != 'present' or not p[1].endswith("the host's load")]
        return v
    floor, newer = q.ARM_KERNELS
    v = judged((floor, newer))
    yield "#184's lane of each kernel", v.go and len(v.pieces) == 2, v.pieces
    v = judged((floor, floor))  # 8
    yield "one kernel's lane given for both", [p[2] for p in v.pieces] == ['present', 'failed'] and floor in v.pieces[1][3][0], v.pieces
    v = judged((floor, newer), 'no-d')
    yield 'the fallback Dd is reported, and is no pass of D', [p[2] for p in v.pieces] == ['failed'] * 3 and 'Dd qualifies on both' in v.pieces[2][3][0], v.pieces
    v = judged((floor, newer), 'no-dd')
    yield 'without D and Dd #184 is not complete', [p[2] for p in v.pieces] == ['failed'] * 3 and 'not complete' in v.pieces[2][3][0], v.pieces
    states = lambda v: [p[2] for p in v.pieces]
    v = judged((floor, newer), busy=BUSY['busy'])
    yield "a lane on a busy host is void, though D qualifies", states(v) == ['void', 'missing', 'missing'] * 2, v.pieces
    v = judged((floor, newer), first='late-d')
    yield 'a void lane, D late in it, and then one that counts', v.go and states(v) == ['void', 'present'] * 2 and any(
        'D-b1: useful' in r for r in v.pieces[0][3]), v.pieces
    v = judged((floor, newer), first='wrong-d')
    yield "a void lane whose D delivered wrongly", states(v) == ['void', 'failed', 'present'] * 2 and 'D-b1: integrity' in v.pieces[1][3][0], v.pieces
    v = judged((floor, newer), first='no-d')
    yield "a void lane whose zl4 ended with a failure", states(v) == ['void', 'failed', 'present'] * 2 and 'D-b1: exit' in v.pieces[1][3][0], v.pieces
    v = judged((floor, newer), first='lost-d')
    yield 'a void lane whose D lost a message after the relief', states(v) == ['void', 'failed', 'present'] * 2 and 'D-b1: recovery: 1 absent' in v.pieces[1][3][0], v.pieces
    v = judged((floor, newer), first='hung-p1')
    yield 'a void lane with a zl4 that had to be killed', states(v) == ['void', 'failed', 'present'] * 2 and "P1-b1: exit {'p0': 'killed'}" in v.pieces[1][3][0], v.pieces
    q.MATCHED = was
    fixture.doCleanups()


def main():
    failed = []

    def say(name, ok, detail=''):
        print('ok  ' if ok else 'FAIL', name)
        if not ok:
            failed.append(name)
            print('    ', detail)
    q.PRODUCT, q.LAB = KEPT
    real = q.candidate, q.matched_cost
    q.candidate = lambda v, commit: v.add('candidate', 'stand-in')
    q.matched_cost = lambda v, root, commit: v.add('matched cost', 'stand-in')
    real_accounted, known = q.accounted, {}

    def accounted(kernel, *argv):
        """The same logs give the same answer: asked once, for all the cases that leave them as they are."""
        logs = [argv[1]] if argv[0] == 'required' else [argv[1] / n for n in ('all-suites.log', 'direct-lane.log')]
        key = (kernel, argv[0], argv[2:], *((p.name, p.read_text()) for p in logs))
        if key not in known:
            known[key] = real_accounted(kernel, *argv)
        return known[key]
    q.accounted = accounted
    with tempfile.TemporaryDirectory() as tmp:
        whole = Path(tmp, 'whole')
        evidence(whole)
        for name, (change, want, *listed) in CASES.items():
            e = Path(tmp, 'e')
            shutil.copytree(whole, e)
            change(e)
            for kernel in q.X86_KERNELS:
                pack(e / f'ci/process-wire-{kernel}-1', e / 'x86' / kernel)
            v, said = q.verdict(COMMIT, e)
            bad = [p for p in v.pieces if p[2] not in ('present', 'void')]
            void = [r for p in v.pieces if p[2] == 'void' for r in p[3]]
            words = want if isinstance(want, str) else 'cells earn their place'
            hit = isinstance(want, tuple) and any(state == want[0] and (want[1] in what or any(want[1] in r for r in reasons)) for _, what, state, reasons in bad)
            ok = not v.go and hit if isinstance(want, tuple) else v.go and len(said) == 3 and words in said[0]
            say(name, bool(ok) and (any(listed[0] in r for r in void) if listed else not void or bool(hit)), (bad[:4] or said, void[:3]))
            shutil.rmtree(e)
        # What the stand-ins hid.
        q.candidate, q.matched_cost = real
        v = q.Verdict()
        q.candidate(v, 'f' * 40)
        q.matched_cost(v, whole, COMMIT)
        say('an unknown commit fails, and #184\'s lanes are asked for', [p[2] for p in v.pieces] == ['failed', 'missing', 'missing'], v.pieces)
        for name, ok, detail in matched_cost_cases(Path(tmp)):
            say(name, ok, detail)
        q.PRODUCT, q.LAB = REQUIRED
        v, _ = q.verdict(COMMIT, whole)
        lost = {p[1] for p in v.pieces if p[2] == 'missing' and 'no such suite in this tree' in p[3]}
        say(f'every suite not merged yet is missing: {", ".join(ABSENT) or "none"}', lost == set(ABSENT) and not v.go, sorted(lost))
    bad = list(more_than_time())
    say('no check that could fail for more than time is excused for it', not bad, '\n     '.join(bad))
    bad = [f'{s}: {rx.pattern}' for s, _, rx in pw.of_time() if '.*' in rx.pattern.replace('\\.', '') and why_of(s, rx) != 'gave up' or s == '*']
    say('every check of the list of time checks is there by its own name', not bad, bad)
    text = (q.ROOT / q.CONTRACT).read_text()
    lost = [n for n in dict.fromkeys(q.PRODUCT + sum(q.LAB.values(), [])) if f'`{n}`' not in text and not (n.startswith('negative_') and '`negative_*`' in text)]
    say('the contract names every suite required', not lost, lost)
    asked = [tuple(shlex.split(x.replace('\\\n', ' ').replace('$expected', '21'))) for x in re.findall(
        r'account-lane\.sh required "\$log"((?:[^;\\]|\\\n)*); then', (HERE / 'workflows/test.yml').read_text())]
    say("the verdict asks of the Required logs what test.yml's steps ask", asked == [q.UNIT_LOGS[n] for n in ('worker-4', 'slot-mask-4', 'benchmark', 'attempt-store')]
        and 'expected=21\n' in (HERE / 'workflows/test.yml').read_text(), asked)
    for tool, argv in (('qualify', ['verdict', '--commit', COMMIT, '--evidence', '/nowhere']), ('process_wire', ['checks', '/nowhere'])):
        p = sp.run([sys.executable, '-Bc', f'import sys; sys.path.insert(0, {str(HERE)!r}); import {tool} as t; sys.version_info = (3, 9, 6); '
                    f'sys.argv = {[tool + ".py", *argv]!r}; sys.exit(t.main())'], capture_output=True, text=True)
        say(f'{tool}.py refuses an old Python at once', p.returncode == 1 and not p.stdout and p.stderr == f'{tool}.py needs Python 3.12 or later, and this is 3.9.6\n',
            p.stderr[-300:])
    if failed:
        print(f'::error::qualify_test.py: {len(failed)} failed: {", ".join(failed)}')
    return 1 if failed else 0


if __name__ == '__main__':
    sys.exit(main())
