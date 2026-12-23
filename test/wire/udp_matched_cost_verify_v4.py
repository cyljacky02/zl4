"""Offline consistency gate for one #184 matched-cost v4 lane, and its export
(docs/research/2026-12-22-issue184-matched-cost-contract-v4.md).

    python3 -IB test/wire/udp_matched_cost_verify_v4.py EVIDENCE --manifest M [--export OUT.tar.gz]

EVIDENCE is the lane's RUN directory, or an archive that --export wrote. The
rules, thresholds and verdict are the v3 verifier's own code, not a copy, but
for one reading (`recompute`). Otherwise v4 changes only where the identities
come from: the manifest M, one per kernel.
M must be in the history of the checkout it lies in, added by exactly one
commit, unchanged since, and committed before the lane's first row started;
a shallow or rebased checkout therefore fails. M must also name the driver
and scripts of the v3 manifest byte for byte, one of the two contracted
kernels, and three release builds of one full commit.

--export writes what a clean checkout needs to repeat the verdict, without
local paths: the rows with the run directory called /RUN, the series byte for
byte, and the lane's calibration, log and identity. It refuses a local path it
does not know, and an export whose verdict is not the raw evidence's.

Exit 0 decided with a configuration-only qualifier; 1 decided without one;
2 anything else. One lane, one kernel, never pooled. It checks consistency,
not provenance: commit dates and rows are both what their machines recorded.
"""
import argparse
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import subprocess as sp
import sys
import tarfile
import tempfile
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import udp_matched_cost_verify as V  # noqa: E402
import udp_matched_cost_verify_v3 as V3  # noqa: E402

KERNELS = ('6.12.115', '6.18.68')
SHOWN = ('status', 'qualifying', 'config_qualifying', 'recommended', 'copy_only', 'controls_raw', 'mutant_below_zero', 'problems')
RUN = '/RUN'
LOCAL = re.compile('/(home|Users|root|tmp)/')
require = V.require
frozen_recompute = V.recompute


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def pinned(text):
    """What v4 may not change: the v3 manifest's driver and script lines."""
    return {ln for ln in text.splitlines() if ln.startswith(('driver ', 'script '))}


def committed(path):
    """(bytes, commit time) of a manifest its history holds once and unchanged."""
    def git(*argv):
        p = sp.run(['git', '-C', str(path.parent), *argv], capture_output=True)
        require(p.returncode == 0, f'git {argv[0]}: {p.stderr.decode().strip()[-200:]}')
        return p.stdout
    commits = git('log', '--format=%H %ct', '--', path.name).decode().split('\n')[:-1]
    require(len(commits) == 1, f'the manifest was committed {len(commits)} times, not once')
    commit, when = commits[0].split()
    data = path.read_bytes()
    require(git('show', f'{commit}:./{path.name}') == data, 'the manifest is not the committed one')
    return data, int(when)


def identity(data):
    """(kernel, boot, commit) of a manifest that keeps to the contract."""
    text = data.decode()
    require(sha256(V3.MANIFEST.read_bytes()) == V3.MANIFEST_SHA, 'the v3 manifest changed')
    require(pinned(V3.MANIFEST.read_text()) <= pinned(text), 'not the v3 driver and scripts')
    one = {}
    for ln in text.splitlines():
        kind, _, rest = ln.partition(' ')
        if kind in ('kernel', 'boot', 'source'):
            require(kind not in one, f'two {kind} lines')
            one[kind] = rest
    require(re.split('[-+]', one['kernel'])[0] in KERNELS, 'not a contracted kernel')
    commit = one['source'].split()[0]
    require(re.fullmatch('[0-9a-f]{40}', commit), 'the source is not a full commit')
    for build, suffix in (('product', ''), ('detach', '-detach-detach'), ('mutant', '-detach-mutant')):
        # After the commit, -V names every setting that is not a release build's.
        require(re.search(rf'^build zl4-{build} [0-9a-f]{{64}} zl4 \S+ \({commit}{suffix}\)( -D(target|cpu)=\S+)*$', text, re.M),
                f'zl4-{build} is not a release build of {commit}')
    return one['kernel'], one['boot'], commit


def below_zero(r):
    """The row's cell byte readings at or above 2^63: an unsigned counter that
    gave back more than it was charged."""
    ret = r.get('retention') or {}
    read = dict(peak_cell_bytes=ret.get('peak_cell_bytes'), cell_bytes_peak=ret.get('cell_bytes_peak'),
                end_cell_bytes=(ret.get('end') or {}).get('cell_bytes'))
    return {k: v for k, v in read.items() if type(v) is int and v >= 1 << 63}


def recompute(r):
    """The frozen rules, and what a cell byte counter below zero means.

    The mutant Xm frees a copy's units while its send is in flight. The next
    reply writes its own length there, so the completion gives back a length
    that was not charged. Its counter is then the planted damage, reported and
    not compared: which of two such peaks is larger is chance. Every other
    check of the row stays. In any other arm the reading is a contradiction.
    It is here because contract v2 pins udp_matched_cost_verify.py by hash."""
    low = below_zero(r)
    if r['arm'] != 'Xm':
        require(not low, 'cell byte counter below zero')
    elif low.keys() & {'peak_cell_bytes', 'cell_bytes_peak'}:
        # Only check_retention's comparison of the two peaks reads this one.
        r = dict(r, retention=dict(r['retention'], peak_cell_bytes=0))
    return frozen_recompute(r)


def verify(run, manifest):
    """The v3 verdict on the lane in directory `run`, with v4's identities."""
    try:
        data, when = committed(Path(manifest).resolve())
        kernel, boot, commit = identity(data)
        rows = [json.loads(ln, object_pairs_hook=V.unique_object) for ln in (run / 'rows.jsonl').read_text().splitlines() if ln.strip()]
        # The step names its scope z184-LABEL-<start, epoch seconds>-<pid>.
        starts = [int(m[1]) for r in rows if (m := re.search(r'-([0-9]+)-[0-9]+\.scope$', str(r.get('scope'))))]
        require(starts and when < min(starts), 'the manifest was not committed before the first row')
    except (OSError, ValueError, KeyError, IndexError, AttributeError) as e:
        return dict(status='invalid-identity', problems=dict(identity=[f'{type(e).__name__}: {e}']))
    with mock.patch.multiple(V3, MANIFEST=Path(manifest), MANIFEST_SHA=sha256(data)), \
            mock.patch.object(V, 'recompute', recompute):
        v = V3.verify(rows, kernel, boot, 4, run / 'series')
    return dict(v, kernel=kernel, source=commit,
                mutant_below_zero={r['label']: low for r in rows if r.get('arm') == 'Xm' and (low := below_zero(r))})


def export(run, out):
    """Write the archive; its bytes depend on the evidence alone."""
    raw = (run / 'rows.jsonl').read_text()
    dirs = {os.path.dirname(r['binary']) for r in map(json.loads, raw.splitlines()) if 'binary' in r}
    require(len(dirs) == 1, 'the rows name more or less than one run directory')
    where = dirs.pop() + '/'
    files = {'rows.jsonl': raw.replace(where, RUN + '/')}
    for name in ('calibration.jsonl', 'blocks.log', 'identity.txt'):
        files[name] = (run / name).read_text().replace(where, RUN + '/')
    # `uname -a` names the guest; sha256sum names each file by its full path.
    node = re.search(r'^Linux (\S+) ', files['identity.txt'], re.M)
    require(node, 'identity.txt has no uname line')
    text = re.sub(r'^([0-9a-f]{64}  )/.*/', r'\1', files['identity.txt'], flags=re.M)
    files['identity.txt'] = re.sub(r'^Linux \S+ ', 'Linux GUEST ', text, flags=re.M)
    files['EXPORT.json'] = json.dumps(dict(raw_rows_sha256=sha256(raw.encode()), exported_rows_sha256=sha256(files['rows.jsonl'].encode()),
                                           replaced='the run directory, the guest name, and the directories in identity.txt')) + '\n'
    files.update({f'series/{p.name}': p.read_text() for p in (run / 'series').glob('*.json')})
    for name, text in files.items():
        hit = LOCAL.search(text) or re.search(re.escape(node[1]), text)
        require(not hit, f'{name} still has a local name at {hit and hit.start()}')
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode='w', format=tarfile.USTAR_FORMAT) as t:
        for name in sorted(files):
            info = tarfile.TarInfo(name)
            info.size, info.mode = len(files[name].encode()), 0o644
            t.addfile(info, io.BytesIO(files[name].encode()))
    out.write_bytes(gzip.compress(buf.getvalue(), mtime=0))


def judge(evidence, manifest):
    if evidence.is_dir():
        return verify(evidence, manifest)
    with tempfile.TemporaryDirectory() as d:
        with tarfile.open(evidence) as t:
            t.extractall(d, filter='data')
        return verify(Path(d), manifest)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('evidence', type=Path)
    ap.add_argument('--manifest', required=True)
    ap.add_argument('--export', type=Path)
    ap.add_argument('--json', action='store_true', help='print the whole verdict too')
    a = ap.parse_args()
    v = judge(a.evidence, a.manifest)
    if a.export:
        export(a.evidence, a.export)
        if judge(a.export, a.manifest) != v:
            a.export.unlink()
            sys.exit('the export does not give the verdict of the raw evidence: not written')
    print(json.dumps({k: v.get(k) for k in ('kernel', 'source', *SHOWN)}, default=str))
    if a.json:
        print(json.dumps(v, default=str))
    if v['status'] != 'decided':
        sys.exit(2)
    sys.exit(0 if v.get('config_qualifying') else 1)


if __name__ == '__main__':
    main()
