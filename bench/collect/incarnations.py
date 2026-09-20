"""Append-only acquisition provenance; not canonical A7 admission or a verdict.

One trusted owner, one replacement (ordinal 1), four bounded records. Source
fingerprints detect observable mutation, not malicious same-UID races. Identity
observations do not establish historical task lifetimes; finality does not imply
kernel-reference release. Default durability deliberately refuses Windows.
"""
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import time

try:
    from . import evidence_archive as archive
    from .acquisition_evidence import validate_final_prefix_format
except ImportError:
    import evidence_archive as archive
    from acquisition_evidence import validate_final_prefix_format

MAX_ROW = 64 * 1024
KINDS = ('declared', 'registered', 'observed', 'final_prefix')


def validate_component(value, component_id, cpus=None):
    """Predeclare ownership policy, never evidence that an incarnation applies.

    external-unique-ownership-v1 requires external exact task identity, lifetime
    and unique logical ownership before any CPU/health admission. Interruption
    stays unknown and continuous row coverage remains owed across replacement.
    Registration, startup proof and stream finality alone establish none of it.
    """
    exact(value, 'component_id role cpus applicability')
    if (value['component_id'] != component_id or value['role'] != 'proxy' or
            value['applicability'] != 'external-unique-ownership-v1' or
            type(value['cpus']) is not list or len(value['cpus']) != 1 or
            type(value['cpus'][0]) is not int or value['cpus'][0] < 0 or
            (cpus is not None and value['cpus'] != cpus)):
        raise ValueError('replacement component declaration mismatch')


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode('utf-8')


def exact(value, names):
    if type(value) is not dict or set(value) != set(names.split()):
        raise ValueError('unexpected fields')


def uint(value, positive=False):
    if type(value) is not int or not int(positive) <= value < 2**64:
        raise ValueError('invalid integer')


def text(value):
    if type(value) is not str or not value or len(value) > 4096 or '\0' in value:
        raise ValueError('invalid text')


def digest(value, size=64):
    if type(value) is not str or re.fullmatch('[0-9a-f]{%d}' % size, value) is None:
        raise ValueError('invalid digest/identity')


def content_digest(value):
    # Existing startup_config fingerprints use the explicit sha256: prefix.
    digest(value[7:] if type(value) is str and value.startswith('sha256:') else value)


def identity(value):
    exact(value, 'boot_id procfs_ns tgid tid start_ticks')
    text(value['boot_id'])
    exact(value['procfs_ns'], 'device inode')
    for item in value['procfs_ns'].values():
        uint(item)
    for key in ('tgid', 'tid', 'start_ticks'):
        uint(value[key], key != 'start_ticks')


def argv(value):
    if type(value) is not list or not 1 <= len(value) <= 256:
        raise ValueError('invalid argv')
    for item in value:
        text(item)


def relative_name(value):
    text(value)
    p = PurePosixPath(value)
    if (p.is_absolute() or ':' in value or '\\' in value or
            any(x in ('', '.', '..') for x in value.split('/'))):
        raise ValueError('unsafe source name')


def reference(value):
    exact(value, 'name bytes sha256')
    relative_name(value['name'])
    uint(value['bytes'])
    digest(value['sha256'])


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('duplicate JSON key')
        result[key] = value
    return result


def loads(raw):
    return json.loads(raw, object_pairs_hook=_pairs,
                      parse_constant=lambda _: (_ for _ in ()).throw(ValueError('nonfinite JSON')))


def _fields_from_report(fd, names):
    """Select small named values from a large top-level report with bounded memory.

    Scan lexical JSON values; only keys and the selected small value are kept.
    Full report semantics/milestones remain the recovery consumer's obligation.
    """
    def chars():
        while True:
            block = os.read(fd, 65536)
            if not block:
                return
            yield from block
    it = iter(chars())
    def nonspace():
        for c in it:
            if c not in b' \r\n\t':
                return c
        raise ValueError('truncated recovery report')
    if nonspace() != ord('{'):
        raise ValueError('recovery report object required')
    found = {}
    keys = set()
    while True:
        c = nonspace()
        if c == ord('}'):
            break
        if c != ord('"'):
            raise ValueError('report key required')
        raw = bytearray(b'"')
        escaped = False
        for c in it:
            raw.append(c)
            if len(raw) > MAX_ROW:
                raise ValueError('report key bound')
            if c == 34 and not escaped:
                break
            escaped = c == 92 and not escaped
        key = loads(raw)
        if key in keys or len(keys) >= 128:
            raise ValueError('duplicate/excess report keys')
        keys.add(key)
        if nonspace() != 58:
            raise ValueError('report colon required')
        selected = key in names
        raw = bytearray()
        depth, quoted, escaped = 0, False, False
        for c in it:
            if not quoted and depth == 0 and c in (44, 125):
                break
            if selected:
                raw.append(c)
                bound = names[key] if isinstance(names, dict) else MAX_ROW
                if len(raw) > bound:
                    raise ValueError('startup report field bound: ' + key)
            if quoted:
                if c == 34 and not escaped:
                    quoted = False
                escaped = c == 92 and not escaped
            elif c == 34:
                quoted = True
            elif c in (123, 91):
                depth += 1
                if depth > 64:
                    raise ValueError('report depth bound')
            elif c in (125, 93):
                depth -= 1
        else:
            raise ValueError('truncated report')
        if selected:
            found[key] = loads(raw)
        if c == 125:
            break
    if any(c not in b' \r\n\t' for c in it):
        raise ValueError('report trailing bytes')
    return found


def _proof_from_report(fd):
    fields = _fields_from_report(fd, ('startup_proof',))
    if 'startup_proof' not in fields:
        raise ValueError('report missing proof')
    return fields['startup_proof']


def _source(root, path, source_name=None, *, report=False, report_fields=None):
    path = Path(os.path.abspath(path))
    name = path.relative_to(root).as_posix()
    relative_name(name)
    if source_name is not None and source_name != name:
        raise ValueError('source name differs from acquisition-relative path')
    # Refuse symlink parents too; lexical containment alone is insufficient.
    current = root
    directories = [(current, archive._directory(current))]
    for part in Path(name).parts[:-1]:
        current = current / part
        directories.append((current, archive._directory(current)))
    h, count = hashlib.sha256(), 0
    with archive._reading(path) as fd:
        while True:
            block = os.read(fd, 65536)
            if not block:
                break
            h.update(block)
            count += len(block)
        os.lseek(fd, 0, os.SEEK_SET)
        if report_fields is not None:
            value = _fields_from_report(fd, report_fields)
        elif report:
            value = _proof_from_report(fd)
        else:
            if count > MAX_ROW:
                raise ValueError('witness bound')
            value = loads(archive._read_exact(fd, count))
    if any(archive._directory(p) != before for p, before in directories):
        raise ValueError('source parent changed')
    return dict(name=name, bytes=count, sha256=h.hexdigest()), value


def validate(rows, row):
    exact(row, 'schema version ordinal sequence previous_sha256 kind observed_ns data sha256')
    n = len(rows)
    if n >= 4 or row['schema'] != 'zl4-incarnations' or type(row['version']) is not int or row['version'] != 1:
        raise ValueError('ledger schema/bound')
    if type(row['ordinal']) is not int or row['ordinal'] != 1 or type(row['sequence']) is not int or row['sequence'] != n + 1:
        raise ValueError('ledger ordinal/sequence')
    # A failed recovery may still obtain a real final witness after registration.
    expected = KINDS[n]
    if row['kind'] != expected and not (n == 2 and row['kind'] == 'final_prefix'):
        raise ValueError('ledger ordering')
    if rows and rows[-1]['kind'] == 'final_prefix':
        raise ValueError('ledger already terminal')
    if row['previous_sha256'] != (rows[-1]['sha256'] if rows else archive.ZERO_HASH):
        raise ValueError('ledger chain')
    digest(row['sha256'])
    if hashlib.sha256(canonical({k: v for k, v in row.items() if k != 'sha256'})).hexdigest() != row['sha256']:
        raise ValueError('ledger hash')
    uint(row['observed_ns'])
    if rows and row['observed_ns'] < rows[-1]['observed_ns']:
        raise ValueError('observation clock regression')
    d = row['data']
    if n == 0:
        exact(d, 'attempt_id plan_sha256 envelope predecessor replacement')
        text(d['attempt_id']); content_digest(d['plan_sha256'])
        exact(d['envelope'], 'start_ns deadline_ns')
        for v in d['envelope'].values(): uint(v)
        if d['envelope']['start_ns'] >= d['envelope']['deadline_ns']:
            raise ValueError('invalid envelope')
        exact(d['predecessor'], 'actor_id pid run_id')
        text(d['predecessor']['actor_id']); uint(d['predecessor']['pid'], True)
        digest(d['predecessor']['run_id'], 32)
        r = d['replacement']
        exact(r, 'actor_id executable_sha256 config_sha256 expected_config argv component')
        validate_component(r['component'], d['predecessor']['actor_id'])
        text(r['actor_id']); content_digest(r['executable_sha256']); content_digest(r['config_sha256']); argv(r['argv'])
        if r['actor_id'] == d['predecessor']['actor_id'] or type(r['expected_config']) is not dict or not r['expected_config']:
            raise ValueError('replacement declaration')
    else:
        decl = rows[0]['data']
        replacement = decl['replacement']
        if row['kind'] == 'registered':
            exact(d, 'pid identity argv scope_identity')
            uint(d['pid'], True); identity(d['identity']); argv(d['argv'])
            exact(d['scope_identity'], 'cgroup device inode')
            text(d['scope_identity']['cgroup'])
            uint(d['scope_identity']['device']); uint(d['scope_identity']['inode'])
            if (d['pid'] == decl['predecessor']['pid'] or d['identity']['tgid'] != d['pid'] or
                    d['identity']['tid'] != d['pid'] or d['argv'] != replacement['argv']):
                raise ValueError('registration binding')
        elif row['kind'] == 'observed':
            exact(d, 'report proof identities')
            reference(d['report'])
            p = d['proof']
            exact(p, 'pid executable_sha256 config_sha256 run_id old_run_id effective_view')
            digest(p['run_id'], 32)
            reg = rows[1]['data']
            if (p['pid'] != reg['pid'] or type(p['pid']) is not int or
                    p['old_run_id'] != decl['predecessor']['run_id'] or p['run_id'] == p['old_run_id'] or
                    any(p[k] != replacement[k] for k in ('executable_sha256', 'config_sha256')) or
                    canonical(p['effective_view']) != canonical(replacement['expected_config'])):
                raise ValueError('startup proof differs from declaration')
            ids = d['identities']
            if type(ids) is not list or not 1 <= len(ids) <= 64:
                raise ValueError('identity roster bound')
            tids = set()
            for ident in ids:
                identity(ident)
                if ident['tgid'] != reg['pid'] or ident['tid'] in tids or any(ident[k] != reg['identity'][k] for k in ('boot_id', 'procfs_ns')):
                    raise ValueError('foreign/duplicate identity')
                tids.add(ident['tid'])
            if reg['identity'] not in ids:
                raise ValueError('registered main identity missing')
        else:
            exact(d, 'witness stream scope_receipt')
            reference(d['witness'])
            exact(d['stream'], 'run_id worker')
            digest(d['stream']['run_id'], 32); uint(d['stream']['worker'])
            if d['stream']['worker'] != 0:
                raise ValueError('only declared one-worker profile supported')
            receipt = d['scope_receipt']
            exact(receipt, 'version cgroup device inode start_ns deadline_ns collector_pid admission_closed observed_empty_ns kill_attempted kill_requested kill_failed')
            for k in ('version', 'device', 'inode', 'start_ns', 'deadline_ns', 'collector_pid', 'observed_empty_ns'): uint(receipt[k])
            for k in ('admission_closed', 'kill_attempted', 'kill_requested', 'kill_failed'):
                if type(receipt[k]) is not bool: raise ValueError('scope flag')
            if (receipt['version'] != 1 or not receipt['admission_closed'] or
                    receipt['kill_attempted'] != (receipt['kill_requested'] or receipt['kill_failed']) or
                    not receipt['start_ns'] <= receipt['observed_empty_ns'] <= row['observed_ns'] < receipt['deadline_ns'] or
                    any(receipt[k] != v for k, v in rows[1]['data']['scope_identity'].items()) or
                    any(receipt[k] != v for k, v in decl['envelope'].items())):
                raise ValueError('scope receipt mismatch')
            if n == 3 and d['stream']['run_id'] != rows[2]['data']['proof']['run_id']:
                raise ValueError('foreign final stream')
    envelope = (d if n == 0 else rows[0]['data'])['envelope']
    if not envelope['start_ns'] <= row['observed_ns'] < envelope['deadline_ns']:
        raise ValueError('observation outside immutable envelope')


class IncarnationLedger:
    def __init__(self, path, *, attempt_id, plan_sha256, envelope, predecessor,
                 replacement, durability=None, clock=time.monotonic_ns):
        self.path = Path(os.path.abspath(path))
        self.root = self.path.parent
        self.durability = durability or archive.Durability()
        self.clock, self.rows, self.fd = clock, [], None
        self.failed = False
        self.directory = archive._directory(self.root)
        data = dict(attempt_id=attempt_id, plan_sha256=plan_sha256, envelope=envelope,
                    predecessor=predecessor, replacement=replacement)
        try:
            self.fd = archive._open(self.path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_APPEND)
            self.fingerprint = archive._fingerprint(self.path)
            self._append('declared', data)
        except BaseException:
            self.close()
            raise

    def _append(self, kind, data):
        if self.fd is None or self.failed:
            raise ValueError('ledger closed or permanently failed')
        try:
            row = dict(schema='zl4-incarnations', version=1, ordinal=1,
                       sequence=len(self.rows)+1, previous_sha256=self.rows[-1]['sha256'] if self.rows else archive.ZERO_HASH,
                       kind=kind, observed_ns=self.clock(), data=data)
            row['sha256'] = hashlib.sha256(canonical(row)).hexdigest()
            raw = canonical(row) + b'\n'
            if len(raw) > MAX_ROW: raise ValueError('ledger row bound')
            row = loads(raw)  # detach all caller-owned mutable objects
            validate(self.rows, row)
            if archive._directory(self.root) != self.directory or archive._fingerprint(self.path) != self.fingerprint:
                raise ValueError('ledger replaced/modified')
            archive._bind(self.fd, self.fingerprint)
            archive._write_all(self.fd, raw)
            self.durability.file(self.fd)
            after = archive._fingerprint(self.path)
            if after[:3] != self.fingerprint[:3] or after[3] != self.fingerprint[3] + len(raw):
                raise ValueError('ledger append changed identity/extent')
            archive._bind(self.fd, after)
            self.durability.directory(self.root)
            self.fingerprint = after
            self.rows.append(row)
        except BaseException:
            self.failed = True
            raise

    def registered(self, pid, identity, argv, scope_identity):
        self._append('registered', dict(pid=pid, identity=identity, argv=argv, scope_identity=scope_identity))

    def observed(self, report_path, proof, identities, *, source_name=None):
        try:
            ref, actual = _source(self.root, report_path, source_name, report=True)
            if canonical(actual) != canonical(proof): raise ValueError('report proof mismatch')
            self._append('observed', dict(report=ref, proof=proof, identities=identities))
        except BaseException:
            self.failed = True
            raise

    def final_prefix(self, witness_path, *, source_name=None):
        try:
            ref, witness = _source(self.root, witness_path, source_name)
            validate_final_prefix_format(witness)
            if witness['name'] != self.rows[0]['data']['replacement']['actor_id']:
                raise ValueError('invalid final witness')
            self._append('final_prefix', dict(witness=ref, stream=witness['checkpoint']['stream'], scope_receipt=witness['scope_receipt']))
        except BaseException:
            self.failed = True
            raise

    def close(self):
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None


def read_ledger(path):
    """Validate a stable journal prefix, not source bytes or canonical A7 status.

    References are acquisition-root relative for later flat-store mapping. A
    downstream consumer must resolve/re-hash them and verify archive receipts.
    """
    rows = []
    with archive._reading(Path(path)) as fd:
        with os.fdopen(os.dup(fd), 'rb') as stream:
            while True:
                raw = stream.readline(MAX_ROW + 1)
                if not raw: break
                if len(raw) > MAX_ROW or not raw.endswith(b'\n'):
                    raise ValueError('ledger row bound/truncation')
                row = loads(raw)
                if canonical(row) + b'\n' != raw: raise ValueError('noncanonical ledger')
                validate(rows, row)
                rows.append(row)
    if not rows: raise ValueError('missing declaration')
    state = {kind: None for kind in KINDS}
    for row in rows: state[row['kind']] = row['data']
    state['complete'] = {kind: state[kind] is not None for kind in KINDS}
    state['observed_ns'] = {row['kind']: row['observed_ns'] for row in rows}
    return state


def read_bound_ledger(path, declaration):
    """Recheck the prearmed declaration and stable referenced source bytes.

    The caller supplies the declaration retained before arming, not one read
    back from this ledger. Returned timestamps are observations, NEVER task
    birth/death. Actual CPU/health applicability still needs external lifetimes
    and unique ownership. Archive receipts require their own paired verifier.
    """
    path = Path(os.path.abspath(path))
    state = read_ledger(path)
    if canonical(state['declared']) != canonical(declaration):
        raise ValueError('incarnation declaration differs from arming')
    state['final_witness'] = None
    state['report_context'] = None
    observed = state['observed']
    if observed is not None:
        expected = observed['report']
        actual, context = _source(path.parent, path.parent / expected['name'],
                                  report_fields={'startup_proof': MAX_ROW, 'authority_observation': MAX_ROW,
                                                 'creator_observation': 32 << 20})
        if actual != expected or canonical(context.get('startup_proof')) != canonical(observed['proof']):
            raise ValueError('incarnation report source changed')
        state['report_context'] = context
    final = state['final_prefix']
    if final is not None:
        expected = final['witness']
        actual, witness = _source(path.parent, path.parent / expected['name'])
        validate_final_prefix_format(witness)
        if (actual != expected or witness['name'] != declaration['replacement']['actor_id'] or
                witness['scope_receipt'] != final['scope_receipt'] or
                witness['checkpoint']['stream'] != final['stream']):
            raise ValueError('incarnation final witness source changed')
        state['final_witness'] = witness
    return state
