"""Producer-owned terminal authority and leased export (no capture imports).

The lock is advisory: this detects observable file replacement/mutation, not a
malicious writer able to forge metadata or race every observation. Export leaves
partial output occupied on failure; it never repairs or deletes an archive.
"""
from contextlib import contextmanager
from enum import Enum
import hashlib
import json
import os
from pathlib import Path
import stat

CHUNK = 65536
CONTROL_LIMIT = 16 << 20
EXCLUDED = {'terminal.lock', 'terminal.pending', 'terminal.tmp', 'terminal.json', 'attempt-material.json'}


class CauseKind(str, Enum):
    IMPLEMENTATION = 'implementation_defect'
    OBSERVATION = 'observation_incomplete'
    CLEANUP = 'cleanup_incomplete'
    ENVIRONMENT = 'environment_blocked'
    QUALIFICATION = 'qualification_missing'
    CHILD_IMAGE = 'child_image_unavailable'
    CHILD_QUALIFICATION = 'child_qualification_missing'
    LAUNCH = 'child_launch_unavailable'
    GATE = 'gate_violation'


def require(condition, detail):
    if not condition:
        raise ValueError(detail)


def classify(causes):
    invalid = {CauseKind.IMPLEMENTATION.value, CauseKind.OBSERVATION.value, CauseKind.CLEANUP.value}
    kinds = {c['kind'] for c in causes}
    require(kinds <= {k.value for k in CauseKind}, 'unknown typed attempt cause')
    unestablished = {CauseKind.ENVIRONMENT.value, CauseKind.QUALIFICATION.value,
                     CauseKind.CHILD_IMAGE.value, CauseKind.CHILD_QUALIFICATION.value,
                     CauseKind.LAUNCH.value}
    return ('invalid' if kinds & invalid else 'unestablished' if kinds & unestablished else 'failed' if
            CauseKind.GATE.value in kinds else 'unestablished')


def _identity(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_nlink,
            info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _regular(path):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1,
            'nonregular or hardlinked source: ' + str(path))
    return _identity(info)


def _root_identity(root):
    info = root.lstat()
    require(stat.S_ISDIR(info.st_mode), 'archive root is not a directory')
    return info.st_dev, info.st_ino, info.st_mode


@contextmanager
def publication_lock(root, create=False):
    """One nonblocking publication lease, also held through final directory fsync."""
    root = Path(root)
    root_id = _root_identity(root)
    lock = root / 'terminal.lock'
    expected = None if create and not lock.exists() else _regular(lock)
    flags = os.O_RDWR | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0)
    flags |= os.O_CREAT | os.O_EXCL if expected is None else 0
    fd = os.open(lock, flags, 0o600)
    try:
        identity = _identity(os.fstat(fd))
        require(identity == _regular(lock) and (expected is None or identity == expected),
                'publication lock replaced at open')
        if os.name == 'posix':
            import fcntl
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        elif os.name == 'nt':
            import msvcrt
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
        else:
            raise OSError('terminal publication locking unavailable')
        def check():
            require(_root_identity(root) == root_id and _regular(lock) == identity and
                    _identity(os.fstat(fd)) == identity, 'publication root/lock changed')
        check()
        yield
        check()
    finally:
        os.close(fd)


def _terminal(terminal_raw, material, digest):
    """The one terminal grammar, shared by ordinary reads and retained export."""
    terminal = json.loads(terminal_raw)
    require(hashlib.sha256(material).hexdigest() == terminal['material_sha256'], 'terminal material changed')
    evidence = json.loads(material)
    require(evidence['attempt_nonce'] == terminal['attempt_nonce'], 'terminal identity mismatch')
    require(terminal['version'] == 1 and terminal['status'] == classify(evidence['causes']) and
            terminal['causes'] == evidence['causes'] and terminal['live_qualified'] is False and
            terminal['acceptance'] == 'not-established' and
            terminal['attempt_complete'] is (not evidence['causes'] and
                                              evidence.get('child_reconciled') is True),
            'terminal classification contradicts evidence')
    for name, expected in evidence['artifacts'].items():
        require(Path(name).name == name and digest(name) == expected,
                'terminal evidence changed: ' + name)
    return terminal, evidence


def read_terminal(root):
    """Hash-bound terminal authority; keep the public incomplete fallback."""
    root = Path(root)
    try:
        with publication_lock(root):
            require(not (root / 'terminal.pending').exists(), 'publication pending')
            return _terminal((root / 'terminal.json').read_bytes(),
                             (root / 'attempt-material.json').read_bytes(),
                             lambda name: hashlib.sha256((root / name).read_bytes()).hexdigest())[0]
    except (OSError, ValueError, TypeError, KeyError):
        return {'status': 'incomplete', 'attempt_complete': False}


@contextmanager
def _reader(path, identity):
    require(_regular(path) == identity, 'source changed before open: ' + path.name)
    flags = os.O_RDONLY | getattr(os, 'O_BINARY', 0) | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0)
    fd = os.open(path, flags)
    try:
        opened = _identity(os.fstat(fd))
        # Python 3.12 Windows stat/fstat disagree on ctime after rename. Compare
        # that field within each API; bind the open by the other identity fields.
        require(opened[:6] == identity[:6] and _regular(path) == identity,
                'source replaced at open: ' + path.name)
        with os.fdopen(fd, 'rb', closefd=False) as stream:
            yield stream
        require(_identity(os.fstat(fd)) == opened and _regular(path) == identity,
                'source changed during read: ' + path.name)
    finally:
        os.close(fd)


def _scan(source):
    return {p.name: _regular(p) for p in source.iterdir()}


def export_snapshot(source, destination):
    """Export terminal authority under one lease; never retry into partial output.

    Payload IO uses fixed chunks; the two JSON control documents have an explicit
    bound. Root/lock, membership and every opened file are checked before/after.
    The destination has no publication lock and cannot be reused as a producer.
    """
    source, destination = Path(source), Path(destination)
    with publication_lock(source):
        require(not (source / 'terminal.pending').exists(), 'publication pending')
        entries = _scan(source)
        require('terminal.pending' not in entries and 'terminal.tmp' not in entries,
                'publication pending or temporary')
        controls, hashes = {}, {}
        names = sorted(set(entries) - {'terminal.lock'})
        for name in names:
            digest = hashlib.sha256()
            control = bytearray() if name in ('terminal.json', 'attempt-material.json') else None
            with _reader(source / name, entries[name]) as reader:
                while chunk := reader.read(CHUNK):
                    digest.update(chunk)
                    if control is not None:
                        require(len(control) + len(chunk) <= CONTROL_LIMIT, 'terminal control size bound')
                        control.extend(chunk)
            hashes[name] = digest.hexdigest()
            if control is not None:
                controls[name] = bytes(control)
        _, evidence = _terminal(controls['terminal.json'], controls['attempt-material.json'], hashes.__getitem__)
        require(set(evidence['artifacts']) == set(entries) - EXCLUDED,
                'terminal artifact membership changed')
        require(_scan(source) == entries, 'source membership or identity changed')
        destination.mkdir(mode=0o700, exist_ok=False)
        destination_id = _root_identity(destination)
        retained = {}
        for name in names:
            digest = hashlib.sha256()
            with _reader(source / name, entries[name]) as reader, (destination / name).open('xb') as writer:
                while chunk := reader.read(CHUNK):
                    require(writer.write(chunk) == len(chunk), 'partial retained write')
                    digest.update(chunk)
                writer.flush()
                os.fsync(writer.fileno())
                retained[name] = _regular(destination / name)
                require(_identity(os.fstat(writer.fileno()))[:6] == retained[name][:6],
                        'retained file replaced while writing: ' + name)
            require(digest.hexdigest() == hashes[name], 'copied bytes differ from terminal material: ' + name)
        # Hash what the destination actually retained, not merely the chunks
        # offered to write(). Its open identity and exact membership stay bound.
        for name in names:
            digest = hashlib.sha256()
            with _reader(destination / name, retained[name]) as reader:
                while chunk := reader.read(CHUNK):
                    digest.update(chunk)
            require(digest.hexdigest() == hashes[name], 'retained bytes differ from terminal material: ' + name)
        require(_scan(destination) == retained, 'retained membership or identity changed')
        require(_scan(source) == entries, 'source membership or identity changed')
        require(_root_identity(destination) == destination_id, 'retained directory replaced')
        if os.name == 'posix':
            fd = os.open(destination, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                info = os.fstat(fd)
                require((info.st_dev, info.st_ino, info.st_mode) == destination_id, 'retained directory replaced')
                os.fsync(fd)
            finally:
                os.close(fd)
        require(_scan(source) == entries, 'source changed during final retention sync')
        require(_root_identity(destination) == destination_id and _scan(destination) == retained,
                'retained output changed during final sync')
        return names
