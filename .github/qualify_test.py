#!/usr/bin/env python3
"""Offline self-test of the verdict on #193's candidate (qualify.py): a whole
synthetic set of evidence must give GO, so that a verdict that refuses
everything is caught, and the same with one thing changed must give NO-GO and
name that thing. No proxy runs here.

Suites that this tree does not have yet are left out of what is required
here, and only here; the last cases show that the real list still misses them.
"""
import json
import shutil
import sys
import tempfile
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


def lane(root, kernel, sha, arch, names, suffix='', only=''):
    """One lane's evidence, as process_wire_test makes it, for this machine."""
    pwt.KERNEL, pwt.SHA, pwt.BOOT = f'{kernel}-generic', sha, f'boot-{arch}-{kernel}'
    d = root / kernel
    write(d / 'identity.json', pwt.IDENT | dict(sha256=sha, arch=arch, binary_arch=arch, kernel=pwt.KERNEL, boot_id=pwt.BOOT,
                                              version=pwt.IDENT['version'] + suffix, lab=[only, suffix] if only or suffix else None))
    status = ''
    for name in names:
        s = pw.SUITES[name]
        status += json.dumps(dict(suite=name, seconds=1.0, steps=len(s.steps), want_steps=len(s.steps), problems=[],
                                  rcs={i or name: int(s.fails) for i, _, _ in s.steps})) + '\n'
        write(d / name / 'run/rows.jsonl', ''.join(json.dumps(pwt.row(s, r)) + '\n' for r in s.rows))
    write(d / 'status.jsonl', status)
    write(d / 'complete.json', dict(suites=names))


def unit(d, kernel):
    suites = [ln.split('\t')[0] for ln in (HERE / 'zig-suites.tsv').read_text().splitlines() if ln and ln[0] != '#']
    write(d / 'environment.log', COMMIT + '\n0.17.0\n')
    write(d / 'results.tsv', ''.join(f'{s}\ta test\tOK\n{s}\tanother\tSKIP\n' for s in suites))
    write(d / 'skips-expected.tsv', ''.join(f'{s}\tanother\n' for s in suites))
    n = len(suites)
    write(d / 'all-suites.log', f'# lane kernel: {kernel}{"" if kernel == "runner" else "-generic"}\nBuild Summary: 35/35 steps succeeded; {n}/{2 * n} tests passed ({n} skipped)\n')
    for log in q.UNIT_LOGS:
        write(d / f'{log}.log', '1/1 worker.test.a...OK\nAll 1 tests passed.\n')


def account(**kw):
    return dict(dict.fromkeys(('missing', 'late', 'dup', 'corrupt', 'foreign', 'stale'), 0), offered=100, ontime=90, up=dict(missing=0), down=dict(missing=0)) | kw


def control(case, name):
    """A row that meets its control's rule (harness/controls.py)."""
    lost = lambda up, down, ku=0: {'rejected': {'8102': dict(up=dict(kernel=ku, not_forwarded=up - ku), down=dict(kernel=0, not_forwarded=down))}}
    up, down = dict(up=dict(missing=2)), dict(down=dict(missing=2))
    return {
        'clean': lambda: dict(account=account()), 'loss-up': lambda: dict(account=account(missing=2, **up)),
        'loss-down': lambda: dict(account=account(missing=2, **down)), 'dup': lambda: dict(account=account(dup=2)),
        'corrupt': lambda: dict(account=account(corrupt=2, missing=2)), 'late': lambda: dict(account=account(late=2)),
        'tcp-corrupt': lambda: dict(account=account(corrupt=2)), 'tcp-loss-down': lambda: dict(account=account(missing=2)),
        'dead': lambda: dict(account=account(ontime=0)), 'weak-generator': lambda: dict(invalid=['late']),
        'foreign': lambda: dict(account=account(foreign=2), invalid=['g: 2 foreign messages']),
        'not-forwarded': lambda: dict(account=account(missing=2, **up), **lost(2, 0)),
        'kernel-drop': lambda: dict(account=account(missing=2, **up), **lost(2, 0, 2)),
        'quiet-loss': lambda: dict(services={n: dict(missing=1) for n in ('quiet-tcp', 'quiet-udp')}),
        'send-queue': lambda: dict(memory_series=dict(rows=[[0, 1000, 200_000]]), memory=dict(peak=201_000)),
        'changed-binary': lambda: dict(status='failed', error='not the binary identities.json names'),
    }[case.removeprefix('C-').removesuffix(f'-{name}')]()


def comparison(root, sha):
    ids = {'zl4': dict(sha256=sha, version=[f'zl4 1 ({COMMIT}){TRIPLE}']), 'nginx': dict(sha256='ee' * 32)}
    env = dict(kernel='6.18.68-generic', boot='b', harness_sha256={f.name: q.sha256(f.read_bytes()) for f in analyse.HERE.iterdir() if f.is_file()})
    rows = []

    def add(case, name, **kw):
        rows.append(dict(id=f'{case}.{len(rows)}', case=case, status='ok', invalid=[], params=dict(contender=name), env=env, mem_events=dict(oom_kill=0),
                         identity=dict(binary_sha256=None if name == 'direct' else ids['nginx' if name == 'nginx' else 'zl4']['sha256'])) | kw)
    for case, (_, args, _) in analyse.controls.CASES.items():
        add(case, args['name'], **control(case, args['name']))
    for rep in range(analyse.PLAN['reps']):
        for case in analyse.plan_cells():
            w, cond, name = case.split('-', 2)
            on = 100 if name in ('zl4', 'zl4-aa') or cond == 'base' else 60 + rep
            add(case, name, services={s: dict(ontime=on, offered=100) for s in ('quiet-tcp', 'quiet-udp')} if w == 'W2' else {})
    save(root, rows)
    write(root / 'SESSION.json', dict(window='a test', commit=COMMIT, plan_sha256=q.sha256(analyse.PLAN_FILE.read_bytes()), identities=ids, env=env))


def save(root, rows):
    import gzip
    root.mkdir(exist_ok=True)
    (root / 'rows.jsonl.gz').write_bytes(gzip.compress(''.join(json.dumps(r) + '\n' for r in rows).encode(), 1))


def edit_comparison(e, f):
    rows = analyse.read(e / 'comparison/rows.jsonl.gz')
    save(e / 'comparison', f(rows))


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
            unit(e / f'ci/correctness-{kernel}-{mode}-1', kernel)
    names = pw.chosen('')
    for kernel in q.X86_KERNELS:
        lane(e / 'x86' / kernel, kernel, binary['x86'], 'x86_64', names)
    for kernel in q.ARM_KERNELS:
        d = e / 'arm64' / kernel
        lane(d / 'product', kernel, binary['product'], 'aarch64', names, TRIPLE)
        for kind in ('timed', 'adapter'):
            if q.only(kind):
                lane(d / kind, kernel, binary['adapter' if kind == 'adapter' else 'product'], 'aarch64', q.only(kind).split(','),
                     (' TEST-ADAPTER-172-movement' if kind == 'adapter' else '') + TRIPLE, q.only(kind))
    comparison(e / 'comparison', binary['product'])


def rows_of(e, suite, f, where='arm64/6.12.115/product'):
    pwt.edit_rows(e / where / '6.12.115', suite, f)


def flip(path):
    data = path.read_bytes()
    path.write_bytes(data[:-41] + b'!' + data[-40:])


# name: (what is changed, what the verdict must say of it: (state, words))
CASES = {
    'complete': (lambda e: None, None),
    'one suite removed': (lambda e: (shutil.rmtree(e / 'arm64/6.12.115/product/6.12.115/stop_deadline'),
                                     pwt.drop_status(e / 'arm64/6.12.115/product/6.12.115', 'stop_deadline')), ('missing', 'stop_deadline')),
    'one suite removed on x86_64': (lambda e: (shutil.rmtree(e / 'x86/6.18.60/6.18.60/together'),
                                              pwt.drop_status(e / 'x86/6.18.60/6.18.60', 'together')), ('missing', 'together')),
    'one digest changed': (lambda e: write(e / 'arm64/6.18.68/adapter/6.18.68/identity.json', json.loads(
        (e / 'arm64/6.18.68/adapter/6.18.68/identity.json').read_text()) | dict(sha256='cd' * 32)), ('failed', "the lane's sha256 is " + 'cd' * 32)),
    'another binary kept': (lambda e: flip(e / 'bin/aarch64/zl4'), ('failed', "the lane's sha256 is")),
    'one failed row': (lambda e: rows_of(e, 'credit', pwt.first(verdict='fail', driver_rc=1, violations=['late'], checks={'late': False})),
                       ('failed', 'credit-stop: fail')),
    'a pass that contradicts itself': (lambda e: rows_of(e, 'together', pwt.first(checks={'isolation.shed_in_its_cell': {'ok': False}})),
                                       ('failed', 'together: error')),
    'a control not caught': (lambda e: rows_of(e, 'negative_together', pwt.first(verdict='fail', driver_rc=1, checks={'not_a_pass': False}, failed=['x'])),
                             ('failed', 'port_left: fail')),
    'an environment missing': (lambda e: shutil.rmtree(e / 'arm64/6.18.68'), ('missing', 'no evidence of this environment')),
    'a lane of two boots': (lambda e: write(e / 'arm64/6.18.68/adapter/6.18.68/identity.json', json.loads(
        (e / 'arm64/6.18.68/adapter/6.18.68/identity.json').read_text()) | dict(boot_id='x')), ('failed', '2 boots')),
    'a run of another commit': (lambda e: write(e / 'ci/run.json', dict(headSha='f' * 40, conclusion='success')), ('failed', 'the run is of ' + 'f' * 40)),
    'a unit test that failed': (lambda e: (lambda p: p.write_text(p.read_text().replace('OK', 'FAIL', 1)))(e / 'ci/correctness-6.12.115-fast-1/results.tsv'),
                                ('failed', 'a test: FAIL')),
    'a unit test skipped': (lambda e: (lambda p: p.write_text(p.read_text().replace('OK', 'SKIP', 1)))(e / 'ci/correctness-6.12.115-fast-1/results.tsv'),
                            ('failed', 'skipped without leave: a test')),
    'a repetition missing': (lambda e: edit_comparison(e, lambda r: r[:-1]), ('failed', '4 valid repetitions, want 5')),
    'a comparison control missed': (lambda e: edit_comparison(e, lambda r: [x | dict(account=account()) if x['case'] == 'C-dup-nginx' else x for x in r]),
                                    ('failed', 'control C-dup-nginx was not detected')),
    'an excluded repetition, replaced': (lambda e: edit_comparison(e, lambda r: r[:-1] + [r[-1] | dict(invalid=['steal'])] + r[-1:]), None),
}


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
    with tempfile.TemporaryDirectory() as tmp:
        whole = Path(tmp, 'whole')
        evidence(whole)
        for name, (change, want) in CASES.items():
            e = Path(tmp, 'e')
            shutil.copytree(whole, e)
            change(e)
            for kernel in q.X86_KERNELS:
                pack(e / f'ci/process-wire-{kernel}-1', e / 'x86' / kernel)
            v, said = q.verdict(COMMIT, e)
            bad = [p for p in v.pieces if p[2] != 'present']
            hit = want and any(state == want[0] and (want[1] in what or any(want[1] in r for r in reasons)) for _, what, state, reasons in bad)
            say(name, v.go and len(said) == 3 and 'earn their place' in said[0] if want is None else not v.go and hit, bad[:4])
            shutil.rmtree(e)
        # What the stand-ins hid.
        q.candidate, q.matched_cost = real
        v = q.Verdict()
        q.candidate(v, 'f' * 40)
        q.matched_cost(v, whole, COMMIT)
        say('an unknown commit fails, and #184\'s lanes are asked for', [p[2] for p in v.pieces] == ['failed', 'missing', 'missing'], v.pieces)
        q.PRODUCT, q.LAB = REQUIRED
        v, _ = q.verdict(COMMIT, whole)
        lost = {p[1] for p in v.pieces if p[2] == 'missing' and 'no such suite in this tree' in p[3]}
        say(f'every suite not merged yet is missing: {", ".join(ABSENT) or "none"}', lost == set(ABSENT) and not v.go, sorted(lost))
    text = (q.ROOT / q.CONTRACT).read_text()
    lost = [n for n in dict.fromkeys(q.PRODUCT + sum(q.LAB.values(), [])) if f'`{n}`' not in text and not (n.startswith('negative_') and '`negative_*`' in text)]
    say('the contract names every suite required', not lost, lost)
    if failed:
        print(f'::error::qualify_test.py: {len(failed)} failed: {", ".join(failed)}')
    return 1 if failed else 0


if __name__ == '__main__':
    sys.exit(main())
