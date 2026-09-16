"""Incremental raw retention for the paired evidence_transport frame protocol.

ACKs certify only successful durability operations by this archive owner, not
lifecycle validity. Live transport/authority integration is not supplied here.
Disk use grows with retained history; memory is bounded by one declared batch.
"""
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


def _write(path, data, durability):
    with path.open("xb") as target:
        if target.write(data) != len(data):
            raise OSError("short archive write")
        target.flush()
        durability.file(target.fileno())


def _read(path, maximum):
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    try:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
            raise ValueError("archive requires single-link regular files")
        if before.st_size > maximum:
            raise ValueError("archive file bound")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            data = stream.read(maximum + 1)
        after = os.fstat(fd)
        if len(data) > maximum or len(data) != before.st_size:
            raise ValueError("archive file bound/extent")
        if (before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (after.st_size, after.st_mtime_ns, after.st_ctime_ns):
            raise ValueError("archive file changed during read")
        return data
    finally:
        os.close(fd)


def _name(number, suffix):
    return "segment-%020d.%s" % (number, suffix)


class Archive:
    """Single owner; failure poisons this instance and never returns a new ACK.

    Each append commits one bounded segment plus its hash-chained checkpoint.
    A lost ACK can be retried using the identical returned receipt. This owner
    does not reopen partial archives or silently remove indeterminate files.
    """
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
        identity = self.path.stat(follow_symlinks=False)
        self.identity = (identity.st_dev, identity.st_ino)
        self.manifest = _json(dict(version=2, archive_id=self.archive_id,
                                  stream=stream.wire(), max_batch_bytes=max_batch_bytes))
        _write(self.path / "archive.json", self.manifest, self.durability)
        self.durability.directory(self.path)
        self.durability.directory(self.path.parent)
        return self

    @classmethod
    def resume(cls, path, *, acknowledged, durability=None):
        """After exclusive ownership transfer, verify and resync before re-ACK.

        The producer's last received ACK anchors the surviving prefix. Extra
        complete checkpoints may represent lost ACKs. Partial tails are refused,
        not deleted or guessed at. Caller must prevent the former owner running.
        """
        if not isinstance(acknowledged, Ack):
            raise ValueError("producer acknowledgement required for archive restart")
        reader = ArchiveReader(path)
        for _ in reader.frames(through=acknowledged):
            pass
        last = None
        for last in reader.frames():
            pass
        if last is None:
            raise ValueError("acknowledged archive missing")
        self = cls()
        self.path, self.stream = reader.path, reader.stream
        self.maximum, self.archive_id = reader.maximum, reader.archive_id
        self.durability = durability if durability is not None else Durability()
        self.checkpoint = last.source.segment
        self.sequence, self.logical_end = last.sequence, last.logical_end
        self.previous = hashlib.sha256(_read(self.path / _name(self.checkpoint, "json"), 4096)).hexdigest()
        self.failed = False
        identity = self.path.stat(follow_symlinks=False)
        self.identity = (identity.st_dev, identity.st_ino)
        self.manifest = _read(self.path / "archive.json", 4096)
        def sync_file(name):
            fd = os.open(self.path / name, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
            try:
                info = os.fstat(fd)
                if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                    raise ValueError("archive requires single-link regular files")
                self.durability.file(fd)
            finally:
                os.close(fd)
        sync_file("archive.json")
        for number in range(1, self.checkpoint + 1):
            sync_file(_name(number, "bin"))
            sync_file(_name(number, "json"))
        self.durability.directory(self.path)
        self.durability.directory(self.path.parent)
        self._check_identity()
        return self

    def acknowledgement(self):
        if self.failed or not self.checkpoint:
            raise ValueError("no durable archive acknowledgement")
        return Ack(self.stream, self.archive_id, self.checkpoint, self.sequence,
                   self.logical_end, self.previous)

    def _check_identity(self):
        identity = self.path.stat(follow_symlinks=False)
        if not stat.S_ISDIR(identity.st_mode) or (identity.st_dev, identity.st_ino) != self.identity:
            raise ValueError("archive identity changed")
        if _read(self.path / "archive.json", 4096) != self.manifest:
            raise ValueError("archive identity changed")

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
                sequence, end = value.sequence, value.logical_end
            if not batch:
                raise ValueError("empty archive batch")
            number = self.checkpoint + 1
            integer(number)
            _write(self.path / _name(number, "bin"), batch, self.durability)
            checkpoint = _json(dict(version=2, archive_id=self.archive_id, stream=self.stream.wire(),
                number=number, first_sequence=self.sequence + 1, sequence=sequence,
                logical_start=self.logical_end, logical_end=end, bytes=len(batch),
                segment_hash=hashlib.sha256(batch).hexdigest(), previous=self.previous))
            _write(self.path / _name(number, "json"), checkpoint, self.durability)
            self.durability.directory(self.path)
            self._check_identity()
            digest = hashlib.sha256(checkpoint).hexdigest()
            ack = Ack(self.stream, self.archive_id, number, sequence, end, digest)
            self.checkpoint, self.sequence, self.logical_end = number, sequence, end
            self.previous = digest
            return ack
        except BaseException:
            self.failed = True
            raise


class ArchiveReader:
    """Bounded streaming raw reader. Reading does not itself establish durability."""
    def __init__(self, path):
        self.path = Path(path)
        manifest = loads(_read(self.path / "archive.json", 4096))
        fields(manifest, "version archive_id stream max_batch_bytes".split())
        if integer(manifest["version"]) != 2:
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

    def frames(self, *, through=None):
        if through is not None:
            if not isinstance(through, Ack) or through.stream != self.stream or through.archive_id != self.archive_id:
                raise ValueError("foreign archive receipt")
            for n in (through.checkpoint, through.sequence, through.logical_end):
                if not integer(n):
                    raise ValueError("empty archive receipt")
            yield from self._frames(through.checkpoint, through)
            return
        # No list/set of historical filenames: a complete exclusive-name set
        # has exactly two entries for every ordinal from one through its max.
        count = maximum = 0
        with os.scandir(self.path) as entries:
            for entry in entries:
                if entry.name == "archive.json":
                    continue
                match = re.fullmatch(r"segment-([0-9]{20})\.(bin|json)", entry.name)
                if match is None or not 0 < int(match[1]) < 1 << 64:
                    raise ValueError("incomplete archive: foreign entry")
                maximum = max(maximum, int(match[1]))
                count += 1
        if count != maximum * 2:
            raise ValueError("incomplete archive: missing segment/checkpoint")
        yield from self._frames(maximum, None)

    def _frames(self, maximum, through):
        number, sequence, logical_end, previous = 1, 0, 0, ZERO_HASH
        while number <= maximum:
            try:
                raw_checkpoint = _read(self.path / _name(number, "json"), 4096)
            except FileNotFoundError as exc:
                raise ValueError("receipt prefix missing" if through else "incomplete archive") from exc
            checkpoint = loads(raw_checkpoint)
            fields(checkpoint, "version archive_id stream number first_sequence sequence logical_start logical_end bytes segment_hash previous".split())
            for name in ("version", "number", "first_sequence", "sequence", "logical_start", "logical_end", "bytes"):
                integer(checkpoint[name])
            fields(checkpoint["stream"], ("run_id", "worker"))
            integer(checkpoint["stream"]["worker"], 32)
            if (checkpoint["version"] != 2 or checkpoint["archive_id"] != self.archive_id or
                    checkpoint["stream"] != self.stream.wire() or checkpoint["number"] != number or
                    checkpoint["first_sequence"] != sequence + 1 or checkpoint["logical_start"] != logical_end or
                    checkpoint["previous"] != previous):
                raise ValueError("archive checkpoint chain")
            if through is not None and number == maximum and (
                    through.sequence != checkpoint["sequence"] or through.logical_end != checkpoint["logical_end"] or
                    through.checkpoint_hash != hashlib.sha256(raw_checkpoint).hexdigest()):
                raise ValueError("archive receipt extent/hash mismatch")
            length = integer(checkpoint["bytes"])
            if not 0 < length <= self.maximum:
                raise ValueError("archive segment bound")
            data = _read(self.path / _name(number, "bin"), length)
            if len(data) != length or hashlib.sha256(data).hexdigest() != checkpoint["segment_hash"]:
                raise ValueError("archive segment integrity")
            begin_sequence, begin_end = sequence, logical_end
            # Validate this entire bounded batch before exposing any of it.
            # A second walk avoids retaining a list of decoded historical state.
            for _, value in _batch(data, sequence, logical_end):
                sequence, logical_end = value.sequence, value.logical_end
            if checkpoint["sequence"] != sequence or checkpoint["logical_end"] != logical_end:
                raise ValueError("archive checkpoint extent")
            for cursor, value in _batch(data, begin_sequence, begin_end):
                yield Frame(value.sequence, value.logical_start, value.kind, value.payload,
                            SourceRef(self.archive_id, number, cursor, self.stream, value.sequence))
            previous = hashlib.sha256(raw_checkpoint).hexdigest()
            number += 1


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
