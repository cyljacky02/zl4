#!/usr/bin/env python3
"""The verdict on #167's integrated candidate (#193), by the rules of
docs/research/2026-12-22-issue193-contract.md.

    qualify.py list
        Every required piece of evidence, and where `verdict` looks for it.
    qualify.py suites timed|adapter
        The suites of a laboratory set, for process_wire.py's --only.
    qualify.py fetch --run ID --evidence DIR
        Downloads one test.yml run with its artifacts into DIR/ci.
    qualify.py verdict --commit C --evidence DIR [--json FILE]
        Reads the raw rows and artifacts again and trusts no exit status, no
        summary and no conclusion of a run. One line per piece: present,
        missing or failed. Then GO, or NO-GO with every reason. Exit 0 only
        for GO. Run it in a clean checkout of C, or of a commit that adds
        records alone.

DIR holds:
    ci/run.json, ci/<artifact>/                     `fetch`
    bin/aarch64/zl4, bin/aarch64/zl4-adapter        build.sh of the comparison
    arm64/<kernel>/{product,timed,adapter}/<kernel>/ process_wire.py's --out,
                                                    or that packed as product.tar.gz ...
    matched-cost/<kernel>.tar.gz                    #184's exported lanes
    comparison/rows.jsonl.gz, comparison/SESSION.json
"""
import argparse
import hashlib
import importlib.util
import json
import os
import re
import subprocess as sp
import sys
import tarfile
import tempfile
from argparse import Namespace
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))
sys.dont_write_bytecode = True
import process_wire as pw  # noqa: E402

CONTRACT = 'docs/research/2026-12-22-issue193-contract.md'
RECORD = 'docs/research/data/2026-12-22-issue193'
MATCHED = 'docs/research/data/2026-12-22-issue184-matched-cost-v4'
REPO = 'cyljacky02/zl4'
X86_KERNELS, ARM_KERNELS = ('6.12.115', '6.18.60'), ('6.12.115', '6.18.68')
# What the lane's builds print after version and commit.
TRIPLE = r' -Dtarget=aarch64-linux\S* -Dcpu=generic\+lse'
SUFFIX = dict(product=TRIPLE, timed=TRIPLE, adapter=' TEST-ADAPTER-172-movement' + TRIPLE)

# The contract's table: which suites decide each group. Named here and not
# taken from process_wire.py, so that one lost there is missing here.
GROUPS = {
    '1 no phantom sessions': 'udp_source_exhaustion udp_admission_pressure udp_local_refusals',
    '2 health and recovery': 'control_capacity control_ownership health_turns health_evidence',
    '3 movement and overload': 'udp_move_pinned recovery_refused',
    '4 failed startup': 'plan_wire endpoint_claim staged_start aux_startup stats_endpoint listener_withdrawal udp_pktinfo_required',
    '5 updates': 'policy_update policy_send_refusal config_range selector_state',
    '6 isolation': 'cell_budget negative_cell_budget_off credit',
    '7 wire semantics': 'udp_reply_identity udp_reply_identity_controls udp_port_stranger udp_early_datagram udp_port_reuse',
    '8 shutdown': 'stop_deadline control_retirement udp_blocked udp_accounting lifecycle_receipts',
    '9 release evidence': 'negative_driver_outputs negative_policy_faults negative_together driver_selftests',
    'all together': 'together',
    'in the same lanes': 'cell_wire runner_check udp_retiring',
}
PRODUCT = ' '.join(GROUPS.values()).split()
LAB = dict(timed='cell_sustain'.split(), adapter='''adapter_moves adapter_refusals adapter_recovery negative_adapter_recovery
    adapter_retiring together'''.split())
# test.yml's Required steps: the log each keeps, and what it asks of it with
# `account-lane.sh required`. qualify_test.py holds the two together.
MASK = ('--exactly', 'metrics.test.the slot-use mask costs a normal build nothing and a mask build no cache line',
        'metrics.test.slot-use mask scrapes the bitwise OR of every worker, never a sum',
        'worker.test.slot-use mask records each zero-copy slot whose data completion owes a notification',
        'worker.test.slot-use mask ignores copying sends, errors, empty and notification-free completions, and notifications')
UNIT_LOGS = {'worker-4': (), 'worker-8': (), 'slot-mask-4': MASK, 'slot-mask-8': MASK, 'benchmark': (),
             'attempt-store': ('--count', 'validation_store.test.', '21')}


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def only(kind):
    return ','.join(n for n in LAB.get(kind, ()) if n in pw.SUITES)


class Verdict:
    """The pieces in order: (environment, piece, state, reasons)."""

    def __init__(self):
        self.pieces, self.notes = [], {}

    def add(self, where, what, reasons=(), missing=False, note=''):
        if note:
            self.notes[where, what] = note
        reasons = list(dict.fromkeys(reasons))
        self.pieces.append((where, what, 'missing' if missing else 'failed' if reasons else 'present', reasons))

    @property
    def go(self):
        return bool(self.pieces) and all(state == 'present' for _, _, state, _ in self.pieces)


# ---------------------------------------------------------------------------
# One piece each
# ---------------------------------------------------------------------------

def git(*argv):
    p = sp.run(['git', '-C', str(ROOT), *argv], capture_output=True, text=True)
    return p.returncode, p.stdout.strip()


def candidate(v, commit):
    """The rules applied are the candidate's own."""
    bad = [] if re.fullmatch('[0-9a-f]{40}', commit) else [f'{commit} is not a full commit']
    if not bad and git('cat-file', '-e', f'{commit}^{{commit}}')[0]:
        bad.append('the commit is not in this checkout')
    if not bad:
        same = ['src', 'test', 'bench', '.github', 'build.zig', 'build.zig.zon', CONTRACT, f'{RECORD}/harness', f'{RECORD}/plan.json']
        rc, out = git('diff', '--name-only', commit, '--', *same)
        _, new = git('ls-files', '--others', '--exclude-standard', '--', *same)
        bad += [f'{f} is not the candidate\'s' for f in (out + '\n' + new).split()]
        if rc or git('cat-file', '-e', f'{commit}:{CONTRACT}')[0]:
            bad.append('the candidate has no contract')
    v.add('candidate', 'commit, contract and verdict of one tree', bad)


def lane(v, where, root, kernel, a, names):
    """One evidence directory of process_wire.py, judged again row by row."""
    if not (root / kernel).is_dir():
        for n in names:
            v.add(where, n, ['no evidence of this environment' if n in pw.SUITES else 'no such suite in this tree'], missing=True)
        return
    a = Namespace(evidence=str(root), **a)
    try:
        bad, table = pw.lane_problems(root, kernel, a)
    except Exception as e:  # unreadable evidence is a failed piece, not a crash
        bad, table = [f'unreadable: {type(e).__name__}: {e}'], []
    table = {t['suite']: t for t in table}
    said = {f'{n}: {p}' for n, t in table.items() for p in t['problems']}
    v.add(where, 'identity and completeness', [b for b in bad if b not in said])
    for n in dict.fromkeys([*names, *table]):
        if n not in pw.SUITES:
            v.add(where, n, ['no such suite in this tree'], missing=True)
        elif not (root / kernel / n).is_dir():
            v.add(where, n, ['no rows'], missing=True)
        else:
            v.add(where, n, table[n]['problems'] if n in table else ['its lane could not be read'], note=table.get(n, {}).get('attempts'))


def attempts(root):
    """{number: directory} of the attempts at one place."""
    return {int(d.name): d for d in sorted(root.glob('[0-9]*'), key=lambda d: int(d.name)) if d.is_dir()}


def the_set(v, where, root, what):
    """The directory of the one set of this place that counts, or None."""
    found = attempts(root)
    return found[max(found)] if found else None


def one_dir(root, pattern):
    found = sorted(root.glob(pattern))
    return found[0] if len(found) == 1 else None


def accounted(kernel, *argv):
    """What .github/account-lane.sh, the lanes' own accounting, says against
    these kept logs, with this checkout's list of suites and skips."""
    env = {k: x for k, x in os.environ.items() if k not in ('EXPECTED_SKIPS', 'GITHUB_STEP_SUMMARY', 'BASH_ENV')}
    p = sp.run(['bash', str(HERE / 'account-lane.sh'), *map(str, argv)], cwd=ROOT, env=env | dict(LANE_KERNEL=kernel), capture_output=True, text=True)
    said = [ln.removeprefix('::error::') for ln in (p.stdout + p.stderr).splitlines() if ln.startswith('::error::')]
    return said or ([f'account-lane.sh exited {p.returncode}: {p.stderr.strip()[-200:]}'] if p.returncode else [])


def unit(v, where, d, commit, kernel, mode):
    """test.yml's unit suites, from the logs the job kept and nothing that it
    made of them."""
    if d is None:
        return v.add(where, 'unit suites', ['no artifact, or several'], missing=True)
    bad = []
    try:
        read = lambda n: (d / n).read_text(errors='replace')
        if read('environment.log').splitlines()[0] != commit:
            bad.append(f"ran on {read('environment.log').splitlines()[0]}")
        for n in ('all-suites', 'direct-lane', *UNIT_LOGS):
            line = read(n + '.log').partition('\n')[0]
            if not re.match('# lane kernel: ' + (r'\S+ \(runner\)$' if kernel == 'runner' else re.escape(kernel) + '-'), line):
                bad.append(f'{n}: wrong kernel: {line[:100]}')
        built = set(re.findall(r'\+- compile test \S+ (\w+) native ', read('all-suites.log')))
        if built != {mode}:
            bad.append(f'the suites were built {sorted(built)}, not {mode}')
        if not re.search(r'^Build Summary: .* tests passed \(\d+ skipped\)$', read('all-suites.log'), re.M):
            bad.append('all-suites: no summary of its tests')
        bad += accounted(kernel, 'kept', d)
        for n, asked in UNIT_LOGS.items():
            bad += [f"{n}: {x.replace(str(d) + '/', '')}" for x in accounted(kernel, 'required', d / f'{n}.log', *asked)]
    except (OSError, IndexError) as e:
        bad.append(f'unreadable: {type(e).__name__}: {e}')
    v.add(where, 'unit suites', bad)


def ci(v, root, commit, work):
    """The x86_64 lanes. What the run or its jobs concluded is not asked."""
    run = root / 'run.json'
    if run.exists():
        head = json.loads(run.read_text()).get('headSha')
        v.add('x86_64', 'test.yml run on the candidate', [] if head == commit else [f'the run is of {head}'])
    else:
        v.add('x86_64', 'test.yml run on the candidate', ['no ci/run.json'], missing=True)
    for kernel in ('runner', *X86_KERNELS):
        for mode in ('debug', 'fast'):
            unit(v, f'x86_64 {kernel} {mode}', one_dir(root, f'correctness-{kernel}-{mode}-*'), commit, kernel, mode)
    binary = one_dir(root, 'process-wire-binary-*/zl4')
    digest = built(v, 'x86_64', binary, commit, 'process-wire-binary')
    for kernel in X86_KERNELS:
        out = unpacked(one_dir(root, f'process-wire-{kernel}-*/process-wire-evidence.tar.gz'), work / f'x86_64-{kernel}') / 'process-wire'
        lane(v, f'x86_64 {kernel}', out, kernel, dict(sha256=digest, revision=commit, arch='x86_64', only='', lab_suffix=''), PRODUCT)


def unpacked(archive, out):
    if archive and archive.exists():
        with tarfile.open(archive) as t:
            t.extractall(out, filter='data')
    return out


def built(v, where, path, commit, what):
    """The digest of a kept binary, which must carry the commit."""
    if path is None or not path.exists():
        v.add(where, what, ['the binary itself is not kept, or more than one is'], missing=True)
        return None
    data = path.read_bytes()
    v.add(where, what, [] if commit.encode() in data else ['the binary does not carry the commit'])
    return sha256(data)


def arm64(v, root, commit, work):
    digests = {k: built(v, 'arm64', root / 'bin/aarch64' / n, commit, n) for k, n in (('product', 'zl4'), ('adapter', 'zl4-adapter'))}
    digests['timed'] = digests['product']
    for kernel in ARM_KERNELS:
        boots = {}
        for kind in ('product', 'timed', 'adapter'):
            where = f'arm64 {kernel} {kind}'
            d = the_set(v, where, root / 'arm64' / kernel / kind, 'set') or work / 'none'
            if not (d / kernel).is_dir():
                d = unpacked(d / f'{kind}.tar.gz', work / f'arm64-{kernel}-{kind}')
            suffix, ident = '', d / kernel / 'identity.json'
            try:
                # The suffix is the build's own word; its form is the contract's.
                i = json.loads(ident.read_text())
                got = re.fullmatch(re.escape(pw.identity_line(Namespace(revision=commit, lab_suffix=''))) + f'({SUFFIX[kind]})', i['version'])
                suffix = got[1] if got else f'{SUFFIX[kind]} (as a pattern)'
                boots[kind] = i['boot_id']
            except (OSError, ValueError, KeyError, TypeError):
                pass  # `lane` says what is missing or wrong
            lane(v, where, d, kernel, dict(sha256=digests[kind], revision=commit, arch='aarch64', only=only(kind), lab_suffix=suffix),
                 LAB.get(kind, PRODUCT))
        if boots:
            v.add(f'arm64 {kernel}', 'one boot', [] if len(set(boots.values())) == 1 else [f'{len(set(boots.values()))} boots: {boots}'])


def matched_cost(v, root, commit):
    """#184's lanes, by its own verifier, on the archives it exported. The
    profile asked for is D. That contract has a fallback, Dd, which stands only
    if it qualifies on both kernels: it is reported, and is no pass of D."""
    tool, qualify = ROOT / 'test/wire/udp_matched_cost_verify_v4.py', {}
    for kernel in ARM_KERNELS:
        where, manifest = f'arm64 {kernel}', one_dir(ROOT / MATCHED, f'manifest-{kernel}*.txt')
        archive = (the_set(v, where, root / f'matched-cost/{kernel}', "#184's matched-cost lane") or root / 'none') / 'lane.tar.gz'
        gone = [what for what, there in ((f'{tool.name} is not in this tree', tool.exists()), ('no committed manifest', manifest), ('no exported lane', archive.exists())) if not there]
        if gone:
            v.add(where, "#184's matched-cost lane", gone, missing=True)
            continue
        p = sp.run([sys.executable, '-IB', str(tool), str(archive), '--manifest', str(manifest)], capture_output=True, text=True)
        try:
            said = json.loads(p.stdout.splitlines()[0])
        except (IndexError, ValueError):
            v.add(where, "#184's matched-cost lane", [f'its verifier said nothing: {p.stderr.strip()[-200:]}'])
            continue
        bad = [] if said.get('source') == commit else [f"of {said.get('source')}"]
        if not re.match(re.escape(kernel) + '[-+]', str(said.get('kernel'))):
            bad.append(f"a lane of kernel {said.get('kernel')}, not {kernel}")
        if said.get('status') != 'decided':
            bad.append(f"{said.get('status')}: {str(said.get('problems'))[:300]}")
        elif not bad:
            qualify[kernel] = said.get('config_qualifying') or ()
            if 'D' not in qualify[kernel]:
                bad.append(f"D does not qualify, but {', '.join(qualify[kernel]) or 'no arm'}")
        v.add(where, "#184's matched-cost lane", bad)
    if len(qualify) == len(ARM_KERNELS) and not all('D' in q for q in qualify.values()):
        fallback = all('Dd' in q for q in qualify.values())
        v.add('arm64', "#184's profile D", [
            "its fallback Dd qualifies on both kernels and is the profile by #184's contract v4; the profile asked for here is D"
            if fallback else 'and its fallback Dd does not qualify on both kernels: #184 is not complete'])


def comparison(v, root, commit, digest):
    root = the_set(v, 'comparison', root, 'session') or root / 'none'
    rows, session = root / 'rows.jsonl.gz', root / 'SESSION.json'
    if not rows.exists() or not session.exists():
        v.add('comparison', 'five valid repetitions of every cell', ['no rows.jsonl.gz or no SESSION.json'], missing=True)
        return ()
    spec = importlib.util.spec_from_file_location('analyse', ROOT / RECORD / 'harness/analyse.py')
    analyse = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(analyse)
    try:
        got = analyse.read(rows)
        bad = analyse.problems(got, json.loads(session.read_text()), commit, digest)
        v.add('comparison', 'five valid repetitions of every cell', bad)
        return () if bad else list(analyse.statement(got))
    except Exception as e:  # unreadable evidence is a failed piece, not a crash
        v.add('comparison', 'five valid repetitions of every cell', [f'unreadable: {type(e).__name__}: {e}'])
        return ()


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------

def verdict(commit, root):
    """(Verdict, what the comparison says)"""
    v = Verdict()
    candidate(v, commit)
    with tempfile.TemporaryDirectory() as work:
        ci(v, root / 'ci', commit, Path(work))
        arm64(v, root, commit, Path(work))
    matched_cost(v, root, commit)
    binary = root / 'bin/aarch64/zl4'
    return v, comparison(v, root / 'comparison', commit, sha256(binary.read_bytes()) if binary.exists() else 'not kept')


def show(v, said, commit):
    where = None
    for w, what, state, reasons in v.pieces:
        if w != where:
            print(f'\n{w}')
            where = w
        print(f'  {state:8} {what}' + (f': {v.notes[w, what]}' if (w, what) in v.notes else ''))
        for r in reasons[:8]:
            print(f'             {r[:400]}')
        if len(reasons) > 8:
            print(f'             and {len(reasons) - 8} more')
    n = {s: sum(p[2] == s for p in v.pieces) for s in ('present', 'missing', 'failed')}
    if said:
        print('\nThe comparison\n  ' + '\n  '.join(said))
    print(f"\n{'GO' if v.go else 'NO-GO'}: {commit}: {n['present']} present, {n['missing']} missing, {n['failed']} failed")


def fetch(run, root):
    d = root / 'ci'
    d.mkdir(parents=True)
    sp.run(['gh', 'run', 'download', run, '--repo', REPO, '-D', str(d)], check=True)
    out = sp.run(['gh', 'run', 'view', run, '--repo', REPO, '--json', 'databaseId,attempt,headSha,headBranch,event,status,conclusion,jobs'],
                 check=True, capture_output=True, text=True).stdout
    (d / 'run.json').write_text(out)


def main():
    pw.needs_python('qualify.py')
    ap = argparse.ArgumentParser(description=__doc__.split('\n\n')[0])
    sub = ap.add_subparsers(dest='cmd', required=True)
    sub.add_parser('list')
    sub.add_parser('suites').add_argument('kind', choices=sorted(LAB))
    f, g = sub.add_parser('fetch'), sub.add_parser('verdict')
    f.add_argument('--run', required=True)
    g.add_argument('--commit', required=True)
    g.add_argument('--json', type=Path)
    for p in (f, g):
        p.add_argument('--evidence', type=Path, required=True)
    a = ap.parse_args()
    if a.cmd == 'suites':
        print(only(a.kind))
        return 0
    if a.cmd == 'fetch':
        fetch(a.run, a.evidence)
        return 0
    if a.cmd == 'list':
        print('\n'.join([f'x86_64 {", ".join(X86_KERNELS)} (ci/), arm64 {", ".join(ARM_KERNELS)} (arm64/<kernel>/product/):']
                        + [f'  {g}: {s}' for g, s in GROUPS.items()]
                        + [f'arm64 {", ".join(ARM_KERNELS)} (arm64/<kernel>/{k}/): {" ".join(s)}' for k, s in LAB.items()]
                        + [f'x86_64 runner, {", ".join(X86_KERNELS)}, debug and fast (ci/): unit suites',
                           f"arm64 {', '.join(ARM_KERNELS)} (matched-cost/): #184's lane", 'arm64 6.18.68 (comparison/): the comparison']
                        + [f'not in this tree yet: {n}' for n in dict.fromkeys(PRODUCT + sum(LAB.values(), [])) if n not in pw.SUITES]))
        return 0
    v, said = verdict(a.commit, a.evidence)
    show(v, said, a.commit)
    if a.json:
        a.json.write_text(json.dumps(dict(commit=a.commit, go=v.go, comparison=list(said), pieces=[
            dict(zip(('where', 'what', 'state', 'reasons'), p), note=v.notes.get(p[:2], '')) for p in v.pieces]), indent=1) + '\n')
    return 0 if v.go else 1


if __name__ == '__main__':
    sys.exit(main())
