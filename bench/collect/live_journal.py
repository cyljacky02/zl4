"""Validated reader for the proxy's committed ZL4LIVE1 journal.

The reader consumes only the committed prefix, never treats a torn suffix as a
release, and copies the selected prefix into a collector-owned fsynced file.
"""
import json, os, struct
MAGIC = b"ZL4LIVE1"
HEADER = 64

def read(path, archive=None, max_bytes=256 << 20):
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        os.lseek(fd, 0, os.SEEK_SET)
        header = os.read(fd, HEADER)
        if len(header) != HEADER or header[:8] != MAGIC:
            raise ValueError("live journal header")
        version, size, end, flags = struct.unpack_from("<QQQQ", header, 8)
        if version != 1 or size < HEADER or size > max_bytes or end < HEADER or end > size or end % 8:
            raise ValueError("live journal bounds")
        os.lseek(fd, 0, os.SEEK_SET)
        data = os.read(fd, end)
        if len(data) != end:
            raise ValueError("live journal committed prefix unavailable")
        cursor, frames = HEADER, []
        while cursor < end:
            if end - cursor < 16:
                raise ValueError("live journal torn frame")
            length, commit = struct.unpack_from("<QQ", data, cursor)
            if length == 0 or length != commit or cursor + 16 + length > end:
                raise ValueError("live journal commit")
            payload = data[cursor + 16:cursor + 16 + length]
            frames.append(json.loads(payload.decode("utf-8")))
            cursor += (16 + length + 7) & ~7
        if cursor != end:
            raise ValueError("live journal frame alignment")
        if archive:
            flags_bytes = struct.pack("<Q", flags)
            with open(archive, "xb") as out:
                out.write(data)
                out.flush(); os.fsync(out.fileno())
            d = os.open(os.path.dirname(archive) or ".", os.O_RDONLY)
            try: os.fsync(d)
            finally: os.close(d)
        return {"path": os.fspath(path), "end": end, "flags": flags,
                "frames": frames, "loss_free": flags == 0,
                "source_refs": [{"file": os.fspath(path), "line": i + 1}
                                for i in range(len(frames))]}
    finally:
        os.close(fd)

def lifecycle(rows):
    """Validate actual userspace lifecycle; death never clears pending.

    A committed prefix is only evidence when it has the producer header and a
    terminal summary. A hard-stop capture may intentionally lack the summary,
    but then it remains an incomplete history rather than a pass.
    """
    refs = rows.get("source_refs", []) if rows else []
    if not rows or not rows.get("loss_free"):
        return {"kind": "live-journal-incomplete", "reason": "flags-or-empty-prefix", "source_refs": refs}
    frames = rows["frames"]
    if not frames or frames[0].get("kind") != "header":
        return {"kind": "live-journal-incomplete", "reason": "header-missing", "source_refs": refs}
    if any(not isinstance(frame, dict) or frame.get("kind") not in {"header", "event", "snapshot", "health", "summary"}
           for frame in frames):
        return {"kind": "live-journal-incomplete", "reason": "unknown-frame-kind", "source_refs": refs}
    if any(frame.get("kind") == "header" for frame in frames[1:]):
        return {"kind": "live-journal-incomplete", "reason": "duplicate-header", "source_refs": refs}
    terminal = [frame for frame in frames if frame.get("kind") == "summary"]
    pending = [f for f in frames if f.get("kind") in ("event", "snapshot")]
    if not terminal:
        return {"kind": "live-journal-incomplete", "reason": "summary-not-observed-after-hard-stop", "pending_frames": pending, "source_refs": refs}
    return {"kind": "live-journal-history", "pending_frames": pending,
            "last_observed_pending": pending[-1] if pending else None,
            "source_refs": refs}
