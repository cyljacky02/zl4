"""Bounded raw retention for the paired evidence_transport frame protocol.

Version 3 has exactly three files: immutable archive.json, append-only data.bin,
and checkpoints.bin (4096-byte slots). ACK means the filesystem accepted file
and directory fsyncs, not a media/power-loss guarantee or lifecycle validity.
A single exclusive owner and caller-managed quiescent ownership transfer are
required. Named-file identity/extent/timestamp checks detect observable changes,
not undetectable media corruption or malicious writers forging metadata/racing
our writes. Restart hashes history; routine appends do not reread history.
Disk grows with history; memory is bounded by one declared batch, with at most
three open files and no historical descriptor or fingerprint table.
"""
from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
import json
import os
import re
from pathlib import Path
import struct
import stat
import sys
import uuid

try:
    from .live_journal import loads, integer, fields
except ImportError:
    from live_journal import loads, integer, fields

HEADER = 64
MAX_PAYLOAD = 16384
MAX_FRAME = HEADER + MAX_PAYLOAD
MAX_BATCH = 16 << 20
SLOT = 4096
OFF_MAX = (1 << 63) - 1
FILES = ("archive.json", "data.bin", "checkpoints.bin")
ZERO_HASH = "0" * 64


@dataclass(frozen=True)
class StreamId:
    run_id: bytes
    worker: int

    def __post_init__(self):
        if type(self.run_id) is not bytes or len(self.run_id) != 16:
            raise ValueError("stream requires a 16-byte run identity")
        integer(self.worker, 32)

    def wire(self):
        return dict(run_id=self.run_id.hex(), worker=self.worker)


@dataclass(frozen=True)
class Ack:
    stream: StreamId
    archive_id: str
    checkpoint: int
    sequence: int
    logical_end: int
    checkpoint_hash: str


@dataclass(frozen=True)
class SourceRef:
    archive_id: str
    segment: int
    offset: int
    stream: StreamId
    sequence: int


@dataclass(frozen=True)
class Frame:
    sequence: int
    logical_start: int
    kind: int
    payload: bytes
    source: SourceRef | None = None

    @property
    def logical_end(self):
        return self.logical_start + ((HEADER + len(self.payload) + 7) & ~7)


def decode_frame(raw):
    """Decode one exact frame, independently of ring position and payload meaning."""
    if type(raw) is not bytes or not HEADER < len(raw) <= MAX_FRAME:
        raise ValueError("frame extent")
    sequence, start, length, kind = struct.unpack_from("<QQQQ", raw)
    if not sequence or start % 8 or kind not in (1, 2, 3, 4, 5):
        raise ValueError("frame identity/kind")
    ceiling = 119 if kind == 3 else 2048 if kind == 4 else MAX_PAYLOAD
    end = (HEADER + length + 7) & ~7
    if not 0 < length <= ceiling or end != len(raw):
        raise ValueError("frame payload extent")
    integer(start + end)
    payload = raw[HEADER:HEADER + length]
    if any(raw[HEADER + length:]) or hashlib.sha256(payload).digest() != raw[32:64]:
        raise ValueError("frame checksum/padding")
    return Frame(sequence, start, kind, payload)


class Durability:
    """Actual OS adapter. Windows directory durability is deliberately unsupported."""
    def file(self, fd):
        os.fsync(fd)

    def directory(self, path):
        if sys.platform == "win32":
            raise OSError("archive directory durability requires Linux execution")
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def _json(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()


def _offset(value):
    if type(value) is not int or not 0 <= value <= OFF_MAX:
        raise ValueError("archive signed file offset bound")
    return value


def _directory(path):
    info = path.stat(follow_symlinks=False)
    if not stat.S_ISDIR(info.st_mode):
        raise ValueError("archive identity changed")
    return info.st_dev, info.st_ino


def _fingerprint(path):
    info = path.stat(follow_symlinks=False)
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise ValueError("archive requires single-link regular files")
    _offset(info.st_size)
    return (info.st_dev, info.st_ino, info.st_nlink, info.st_size,
            info.st_mtime_ns, info.st_ctime_ns)


def _bind(fd, named):
    info = os.fstat(fd)
    # Windows fstat and Path.stat ctime differ. Timestamps are always taken
    # from the named path; FD binding checks only identity, type, links, extent.
    if (not stat.S_ISREG(info.st_mode) or
            (info.st_dev, info.st_ino, info.st_nlink, info.st_size) != named[:4]):
        raise ValueError("archive opened file identity/extent changed")


def _open(path, flags):
    return os.open(path, flags | getattr(os, "O_BINARY", 0) |
                   getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0), 0o600)


@contextmanager
def _reading(path, expected=None):
    before = _fingerprint(path)
    if expected is not None and before != expected:
        raise ValueError("archive file changed")
    fd = _open(path, os.O_RDONLY)
    try:
        _bind(fd, before)
        yield fd
        _bind(fd, before)
        if _fingerprint(path) != before:
            raise ValueError("archive file changed during read")
    finally:
        os.close(fd)


def _read_exact(fd, length):
    data = bytearray()
    while len(data) < length:
        part = os.read(fd, length - len(data))
        if not part:
            raise ValueError("incomplete archive: receipt prefix missing")
        data.extend(part)
    return bytes(data)


def _read(path, maximum):
    named = _fingerprint(path)
    if named[3] > maximum:
        raise ValueError("archive file bound")
    with _reading(path, named) as fd:
        return _read_exact(fd, named[3])


def _write_all(fd, data):
    view = memoryview(data)
    while view:
        try:
            count = os.write(fd, view)
        except InterruptedError:
            continue
        if count <= 0:
            raise OSError("short archive write")
        view = view[count:]


def _create_file(path, data, durability):
    fd = _open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL)
    try:
        _write_all(fd, data)
        durability.file(fd)
        _bind(fd, _fingerprint(path))
    finally:
        os.close(fd)
    return _fingerprint(path)


def _append_file(path, data, before, durability):
    if _fingerprint(path) != before:
        raise ValueError("archive file changed")
    size = _offset(before[3] + len(data))
    fd = _open(path, os.O_WRONLY | os.O_APPEND)
    try:
        _bind(fd, before)
        _write_all(fd, data)
        durability.file(fd)
        named = _fingerprint(path)
        if named[:3] != before[:3] or named[3] != size:
            raise ValueError("archive append identity/extent changed")
        _bind(fd, named)
    finally:
        os.close(fd)
    # Own closure can update timestamps on Windows. Snapshot only afterwards.
    after = _fingerprint(path)
    if after[:3] != before[:3] or after[3] != size:
        raise ValueError("archive append identity/extent changed")
    return after


def _slot(raw):
    if not 0 < len(raw) <= SLOT - 4:
        raise ValueError("checkpoint slot bound")
    return struct.pack("<I", len(raw)) + raw + bytes(SLOT - 4 - len(raw))


def _checkpoint(fd):
    slot = _read_exact(fd, SLOT)
    length = struct.unpack_from("<I", slot)[0]
    if not 0 < length <= SLOT - 4 or any(slot[4 + length:]):
        raise ValueError("archive checkpoint slot length/padding")
    raw = slot[4:4 + length]
    value = loads(raw)
    if _json(value) != raw:
        raise ValueError("archive checkpoint canonical JSON")
    return raw, value


class Archive:
    """Single exclusive owner; any failure permanently prohibits further ACKs."""
    @classmethod
    def create(cls, path, stream, *, max_batch_bytes, durability=None):
        if not isinstance(stream, StreamId):
            raise TypeError("typed stream identity required")
        if type(max_batch_bytes) is not int or not HEADER + 8 <= max_batch_bytes <= MAX_BATCH:
            raise ValueError("bounded archive batch required")
        self = cls()
        self.path, self.stream = Path(path), stream
        self.maximum = max_batch_bytes
        self.durability = durability if durability is not None else Durability()
        self.archive_id = uuid.uuid4().hex
        self.checkpoint = self.sequence = self.logical_end = 0
        self.previous = ZERO_HASH
        self.failed = False
        self.path.mkdir(mode=0o700)
        self.identity = _directory(self.path)
        manifest = _json(dict(version=3, archive_id=self.archive_id,
                              stream=stream.wire(), max_batch_bytes=max_batch_bytes))
        self.snapshots = {}
        for name, data in zip(FILES, (manifest, b"", b"")):
            self.snapshots[name] = _create_file(self.path / name, data, self.durability)
        self.durability.directory(self.path)
        self.durability.directory(self.path.parent)
        self._check_identity()
        return self

    @classmethod
    def resume(cls, path, *, acknowledged, durability=None):
        """Validate all history, then resync all three files and directories.

        Caller must quiesce the former owner. The last producer receipt is
        mandatory; complete lost-ACK batches may survive it, but indeterminate
        tails are refused without cleanup or repair. Memory stays bounded.
        """
        if not isinstance(acknowledged, Ack):
            raise ValueError("producer acknowledgement required for archive restart")
        reader = ArchiveReader(path)
        for _ in reader.frames(through=acknowledged):
            pass
        for _ in reader.frames():
            pass
        ack = reader.last_ack
        if ack is None:
            raise ValueError("acknowledged archive missing")
        self = cls()
        self.path, self.stream = reader.path, reader.stream
        self.maximum, self.archive_id = reader.maximum, reader.archive_id
        self.durability = durability if durability is not None else Durability()
        self.checkpoint, self.sequence, self.logical_end = ack.checkpoint, ack.sequence, ack.logical_end
        self.previous = ack.checkpoint_hash
        self.identity, self.snapshots = reader.identity, reader.snapshots.copy()
        self.failed = False
        self._check_identity()
        for name in FILES:
            with _reading(self.path / name, self.snapshots[name]) as fd:
                self.durability.file(fd)
        self.durability.directory(self.path)
        self.durability.directory(self.path.parent)
        self._check_identity()
        return self

    def acknowledgement(self):
        if self.failed or not self.checkpoint:
            raise ValueError("no durable archive acknowledgement; owner failed or empty")
        try:
            self._check_identity()
            return Ack(self.stream, self.archive_id, self.checkpoint, self.sequence,
                       self.logical_end, self.previous)
        except BaseException:
            self.failed = True
            raise

    def _check_identity(self):
        if _directory(self.path) != self.identity:
            raise ValueError("archive identity changed")
        for name in FILES:
            with _reading(self.path / name, self.snapshots[name]):
                pass

    def append(self, frames):
        if self.failed:
            raise ValueError("archive owner failed; no further acknowledgement")
        try:
            self._check_identity()
            batch = bytearray()
            sequence, end = self.sequence, self.logical_end
            for raw in frames:
                value = decode_frame(raw)
                if value.sequence != sequence + 1 or value.logical_start != end:
                    raise ValueError("archive sequence/position discontinuity")
                if len(batch) + len(raw) > self.maximum:
                    raise ValueError("archive batch bound exceeded")
                batch.extend(raw)
                sequence, end = value.sequence, _offset(value.logical_end)
            if not batch:
                raise ValueError("empty archive batch")
            number = self.checkpoint + 1
            _offset(number * SLOT)
            checkpoint = _json(dict(version=3, archive_id=self.archive_id, stream=self.stream.wire(),
                number=number, first_sequence=self.sequence + 1, sequence=sequence,
                logical_start=self.logical_end, logical_end=end, bytes=len(batch),
                segment_hash=hashlib.sha256(batch).hexdigest(), previous=self.previous))
            slot = _slot(checkpoint)
            for name, data in (("data.bin", batch), ("checkpoints.bin", slot)):
                self.snapshots[name] = _append_file(self.path / name, data, self.snapshots[name], self.durability)
            self.durability.directory(self.path)
            self._check_identity()
            self.checkpoint, self.sequence, self.logical_end = number, sequence, end
            self.previous = hashlib.sha256(checkpoint).hexdigest()
            return self.acknowledgement()
        except BaseException:
            self.failed = True
            raise


class ArchiveReader:
    """Bounded streaming reader; reading alone does not establish durability.

    SourceRef.segment is a logical batch ordinal, offset is within that batch;
    data.bin's absolute frame offset is logical_start. A receipt admits only
    its exact prefix, ignoring later uncommitted tails. Full reads reject tails.
    """
    def __init__(self, path):
        self.path = Path(path)
        self.identity = _directory(self.path)
        self.snapshots = {name: _fingerprint(self.path / name) for name in FILES}
        manifest = loads(_read(self.path / "archive.json", SLOT))
        fields(manifest, "version archive_id stream max_batch_bytes".split())
        if integer(manifest["version"]) != 3:
            raise ValueError("archive version")
        self.archive_id = manifest["archive_id"]
        if type(self.archive_id) is not str or re.fullmatch(r"[0-9a-f]{32}", self.archive_id) is None:
            raise ValueError("archive identity")
        fields(manifest["stream"], ("run_id", "worker"))
        run_id = manifest["stream"]["run_id"]
        if type(run_id) is not str or re.fullmatch(r"[0-9a-f]{32}", run_id) is None:
            raise ValueError("stream identity")
        self.stream = StreamId(bytes.fromhex(run_id), manifest["stream"]["worker"])
        self.maximum = manifest["max_batch_bytes"]
        if type(self.maximum) is not int or not HEADER + 8 <= self.maximum <= MAX_BATCH:
            raise ValueError("archive batch bound")
        self.last_ack = None

    def frames(self, *, through=None):
        self.last_ack = None
        try:
            yield from self._prefix(through)
        except BaseException:
            self.last_ack = None
            raise

    def _prefix(self, through):
        if _directory(self.path) != self.identity:
            raise ValueError("archive identity changed")
        if _fingerprint(self.path / "archive.json") != self.snapshots["archive.json"]:
            raise ValueError("archive identity changed")
        size = self.snapshots["checkpoints.bin"][3]
        if through is not None:
            if not isinstance(through, Ack) or through.stream != self.stream or through.archive_id != self.archive_id:
                raise ValueError("foreign archive receipt")
            for n in (through.checkpoint, through.sequence, through.logical_end):
                if not integer(n):
                    raise ValueError("empty archive receipt")
            if _offset(through.checkpoint * SLOT) > size:
                raise ValueError("receipt prefix missing")
            _offset(through.logical_end)
            maximum = through.checkpoint
        else:
            with os.scandir(self.path) as entries:
                count = 0
                for entry in entries:
                    if entry.name not in FILES:
                        raise ValueError("incomplete archive: foreign entry")
                    count += 1
            if count != 3 or size % SLOT:
                raise ValueError("incomplete archive: checkpoint tail")
            maximum = size // SLOT
        with _reading(self.path / "data.bin", self.snapshots["data.bin"]) as data_fd, \
                _reading(self.path / "checkpoints.bin", self.snapshots["checkpoints.bin"]) as index_fd:
            yield from self._frames(data_fd, index_fd, maximum, through)
        if _directory(self.path) != self.identity or _fingerprint(self.path / "archive.json") != self.snapshots["archive.json"]:
            raise ValueError("archive identity changed")

    def _frames(self, data_fd, index_fd, maximum, through):
        sequence, logical_end, previous = 0, 0, ZERO_HASH
        self.last_ack = None
        for number in range(1, maximum + 1):
            raw_checkpoint, checkpoint = _checkpoint(index_fd)
            fields(checkpoint, "version archive_id stream number first_sequence sequence logical_start logical_end bytes segment_hash previous".split())
            for name in ("version", "number", "first_sequence", "sequence", "logical_start", "logical_end", "bytes"):
                integer(checkpoint[name])
            fields(checkpoint["stream"], ("run_id", "worker"))
            integer(checkpoint["stream"]["worker"], 32)
            if (checkpoint["version"] != 3 or checkpoint["archive_id"] != self.archive_id or
                    checkpoint["stream"] != self.stream.wire() or checkpoint["number"] != number or
                    checkpoint["first_sequence"] != sequence + 1 or checkpoint["logical_start"] != logical_end or
                    checkpoint["previous"] != previous):
                raise ValueError("archive checkpoint chain")
            digest = hashlib.sha256(raw_checkpoint).hexdigest()
            if through is not None and number == maximum and (
                    through.sequence != checkpoint["sequence"] or through.logical_end != checkpoint["logical_end"] or
                    through.checkpoint_hash != digest):
                raise ValueError("archive receipt extent/hash mismatch")
            length = checkpoint["bytes"]
            if not 0 < length <= self.maximum:
                raise ValueError("archive segment bound")
            _offset(logical_end + length)
            _offset(checkpoint["logical_end"])
            data = _read_exact(data_fd, length)
            if hashlib.sha256(data).hexdigest() != checkpoint["segment_hash"]:
                raise ValueError("archive segment integrity")
            begin_sequence, begin_end = sequence, logical_end
            # Hash and validate the whole bounded batch before yielding any frame.
            for _, value in _batch(data, sequence, logical_end):
                sequence, logical_end = value.sequence, value.logical_end
            if checkpoint["sequence"] != sequence or checkpoint["logical_end"] != logical_end:
                raise ValueError("archive checkpoint extent")
            for cursor, value in _batch(data, begin_sequence, begin_end):
                yield Frame(value.sequence, value.logical_start, value.kind, value.payload,
                            SourceRef(self.archive_id, number, cursor, self.stream, value.sequence))
            previous = digest
            self.last_ack = Ack(self.stream, self.archive_id, number, sequence, logical_end, digest)
        if through is None and logical_end != self.snapshots["data.bin"][3]:
            raise ValueError("incomplete archive: data tail")


def _batch(data, sequence, logical_end):
    cursor = 0
    while cursor < len(data):
        if len(data) - cursor < HEADER:
            raise ValueError("truncated archive frame")
        payload_length = struct.unpack_from("<Q", data, cursor + 16)[0]
        extent = (HEADER + payload_length + 7) & ~7
        value = decode_frame(data[cursor:cursor + extent])
        if value.sequence != sequence + 1 or value.logical_start != logical_end:
            raise ValueError("archive record continuity")
        sequence, logical_end = value.sequence, value.logical_end
        yield cursor, value
        cursor += extent
