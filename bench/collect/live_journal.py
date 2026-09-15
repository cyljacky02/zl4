"""Bounded ZL4LIVE1 committed-prefix reader and userspace lifecycle replay.

Live I/O is supported only on Linux x86_64: the producer's aligned release
stores, coherent MAP_SHARED page cache and x86 store ordering publish payload
before commit before end. Ordered pread calls are NOT a portable C acquire
load implementation. Offline frozen archives are readable on other platforms.
A surviving prefix witnesses userspace observations, never kernel release on
process death. No summary is required when an owned child's exit bounds the
final committed end. Neither this module nor a loss-free prefix is a row verdict.
"""
import hashlib
import json
import os
import platform
from pathlib import Path
import stat
import struct
import subprocess
import sys
import time

MAGIC = b"ZL4LIVE1"
HEADER = 64
MAX_BYTES = 256 << 20
HEALTH_FIELDS = frozenset("kind version worker sequence monotonic_ns record_sequence phase error_name counters scenario_counters progress period_ns suppressed waiting".split())
HEALTH_PAYLOAD_BYTES = 2048
KINDS = set("ring_setup_attempt worker_ready send_selected send_completed notification_completed notification_released pause_requested receive_cancel_submitted receive_after_pause worker_stopped worker_init_failed completion cancel_requested cancel_submit_failed cancel_submitted cancel_completed connection_free buffer_owned buffer_released buffer_release_deferred buffer_pinned buffer_unpinned chain_released intake_copied reference_acquired reference_released send_state_settled".split())
BITS = dict(snapshot_id=8, payload_bytes=32, whole_chain_bytes=32, refs=16,
            zc_pending=8, zc_failed=8, connection=32, generation=16, direction=1,
            slot=8, user_data=64, target_user_data=64, cause_sequence=64,
            result=32, cqe_flags=32, buffer_id=16, partial_prefix_bytes=32,
            pin_count=8, zc_pin=8)


def integer(value, bits=64, signed=False):
    low = -(1 << (bits - 1)) if signed else 0
    high = (1 << (bits - int(signed))) - 1
    if type(value) is not int or not low <= value <= high:
        raise ValueError("expected exact %s%d integer" % ("i" if signed else "u", bits))
    return value


def fields(value, required, optional=()):
    if type(value) is not dict or not set(required) <= value.keys() or value.keys() - set(required) - set(optional):
        raise ValueError("invalid schema fields")


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON field: " + key)
        result[key] = value
    return result


def _constant(value):
    raise ValueError("non-exact JSON number: " + value)


def loads(payload):
    return json.loads(payload, object_pairs_hook=_pairs, parse_float=_constant,
                      parse_constant=_constant)


def _header(frame):
    fields(frame, "kind schema version run_id worker pid tid capacity clock".split())
    if frame["kind"] != "header" or frame["schema"] != "zl4-live-evidence" or integer(frame["version"], 32) != 1 or frame["clock"] != "MONOTONIC":
        raise ValueError("unsupported live schema/clock")
    run = frame["run_id"]
    if type(run) is not list or len(run) != 16:
        raise ValueError("unbound run identity")
    for byte in run:
        integer(byte, 8)
    for key in ("worker", "pid", "tid", "capacity"):
        integer(frame[key], 32)
    if not frame["pid"] or not frame["tid"] or not 0 < frame["capacity"] < 1 << 24:
        raise ValueError("invalid live identity/capacity")


def _event(event):
    fields(event, ("kind",), tuple(BITS) + ("opcode", "ownership", "intake", "limit_read"))
    if event["kind"] not in KINDS:
        raise ValueError("unknown event kind")
    for name, bits in BITS.items():
        if event.get(name) is not None:
            integer(event[name], bits, name == "result")
    # These transitions necessarily name a zero-copy slot. Reject omissions
    # before lifecycle's generic no-connection/no-direction early returns:
    # a hard-stop prefix may have no later event to expose a skipped transition.
    if event["kind"] == "send_completed" and any(event.get(name) is None for name in
            ("connection", "generation", "direction", "user_data", "result", "cqe_flags")):
        raise ValueError("byte-count transition missing identity/result")
    slot_transition = event["kind"] in ("notification_completed", "notification_released") or (
        event["kind"] == "send_selected" and event.get("opcode") in ("send_zc", "sendmsg_zc")) or (
        event["kind"] == "send_completed" and event["cqe_flags"] & 2)
    if slot_transition and any(event.get(name) is None for name in
                               ("connection", "generation", "direction", "slot", "user_data")):
        raise ValueError("slot transition missing identity")
    if event.get("slot") is not None and event["slot"] >= 8:
        raise ValueError("slot outside supported layouts")
    if event.get("opcode") not in (None, "send", "sendmsg", "send_zc", "sendmsg_zc") or event.get("ownership") not in (None, "ring", "queued", "zc_held", "partial_prefix"):
        raise ValueError("unknown event enum")
    if event.get("intake") is not None:
        census = event["intake"]
        fields(census, "copied held unpublished cq_ready bundles".split())
        for name in ("copied", "held", "unpublished", "cq_ready"):
            integer(census[name], 16 if name in ("copied", "unpublished") else 32)
        if type(census["bundles"]) is not bool:
            raise ValueError("invalid bundles flag")
    if event.get("limit_read") is not None:
        _limit(event["limit_read"])


def _limit(value):
    fields(value, ("soft", "hard", "errno"))
    if value["errno"] is not None:
        if not integer(value["errno"], 16) or value["soft"] is not None or value["hard"] is not None:
            raise ValueError("invalid limit failure")
    elif (value["soft"] is None) != (value["hard"] is None):
        raise ValueError("partial limit")
    for key in ("soft", "hard"):
        v = value[key]
        if v is not None:
            fields(v, ("state", "bytes"))
            if v["state"] == "finite":
                if integer(v["bytes"]) == (1 << 64) - 1:
                    raise ValueError("infinity encoded as finite")
            elif v["state"] != "infinity" or v["bytes"] is not None:
                raise ValueError("invalid limit state")


def _observation(value, validate):
    fields(value, "begin_ns end_ns value errno error_name".split())
    for key in ("begin_ns", "end_ns", "errno"):
        if value[key] is not None:
            integer(value[key], 16 if key == "errno" else 64)
    if value["begin_ns"] is not None and value["end_ns"] is not None and value["end_ns"] < value["begin_ns"]:
        raise ValueError("observation clock regression")
    if value["error_name"] is not None and type(value["error_name"]) is not str:
        raise ValueError("invalid observation error")
    if value["value"] is not None:
        validate(value["value"])


def _snapshot(value):
    fields(value, "worker id purpose begin_ns end_ns tid status namespace limits setup".split())
    integer(value["worker"], 32)
    if integer(value["id"], 8) >= 3 or value["purpose"] not in ("setup", "exit"):
        raise ValueError("invalid provenance snapshot")
    for key in ("begin_ns", "end_ns"):
        if value[key] is not None:
            integer(value[key])
    _observation(value["tid"], lambda x: integer(x, 32))
    _observation(value["limits"], _limit)
    status = value["status"]
    fields(status, "source open read cap_eff cap_bnd uid gid".split())
    if status["source"] != "proc_thread_self_status":
        raise ValueError("invalid status source")
    def ids(v):
        if type(v) is not list or len(v) != 4:
            raise ValueError("invalid credential IDs")
        for x in v:
            integer(x, 32)
    for key in ("open", "read", "cap_eff", "cap_bnd", "uid", "gid"):
        _observation(status[key], ids if key in ("uid", "gid") else
                     (lambda x, k=key: integer(x, 32 if k == "open" else 64, k == "open")))
    ns = value["namespace"]
    fields(ns, "method open stat namespace_type parent".split())
    if ns["method"] != "proc_thread_self_ns_user_handle":
        raise ValueError("invalid namespace method")
    def handle(v):
        fields(v, ("dev", "inode"))
        integer(v["dev"]); integer(v["inode"])
    for key in ("open", "stat", "namespace_type", "parent"):
        _observation(ns[key], handle if key == "stat" else
                     (lambda x, k=key: integer(x, 32, k != "namespace_type")))
    setup = value["setup"]
    if setup is not None:
        fields(setup, "requested_flags returned_flags returned_features raw stage error_name".split())
        integer(setup["requested_flags"], 32)
        for key in ("returned_flags", "returned_features"):
            if setup[key] is not None:
                integer(setup[key], 32)
        _observation(setup["raw"], lambda x: integer(x, 32, True))
        if setup["stage"] not in ("validation", "raw_setup", "single_mmap", "submission_queue", "completion_queue", "complete") or (setup["error_name"] is not None and type(setup["error_name"]) is not str):
            raise ValueError("invalid setup outcome")


def validate(frames):
    if not frames:
        raise ValueError("header not committed")
    _header(frames[0])
    worker, sequence, health_sequence, last_ns = frames[0]["worker"], 0, 0, 0
    snapshots, terminal = {}, False
    health_period, health_suppressed = None, 0
    for frame in frames[1:]:
        if type(frame) is not dict or terminal:
            raise ValueError("invalid/after-summary frame")
        kind = frame.get("kind")
        if kind == "event":
            fields(frame, ("kind", "record"))
            r = frame["record"]
            fields(r, ("worker", "sequence", "monotonic_ns", "event"))
            if integer(r["worker"], 32) != worker or integer(r["sequence"]) != sequence + 1:
                raise ValueError("worker/record sequence mismatch")
            sequence += 1
            if sequence > frames[0]["capacity"]:
                raise ValueError("record capacity exceeded")
            ns = integer(r["monotonic_ns"])
            if ns < last_ns:
                raise ValueError("record clock regression")
            last_ns = ns
            _event(r["event"])
            sid = r["event"].get("snapshot_id")
            if sid is not None and sid not in snapshots:
                raise ValueError("missing snapshot reference")
        elif kind == "snapshot":
            fields(frame, ("kind", "snapshot"))
            s = frame["snapshot"]
            _snapshot(s)
            if s["worker"] != worker or s["id"] in snapshots:
                raise ValueError("snapshot identity/duplicate")
            snapshots[s["id"]] = s
        elif kind == "health":
            fields(frame, HEALTH_FIELDS)
            if integer(frame["version"], 32) != 2 or type(frame["waiting"]) is not bool:
                raise ValueError("unsupported health payload/state")
            period, suppressed = integer(frame["period_ns"]), integer(frame["suppressed"])
            if health_period is not None and period != health_period:
                raise ValueError("health cadence changed")
            if suppressed < health_suppressed:
                raise ValueError("health suppression counter regressed")
            health_period, health_suppressed = period, suppressed
            if ((frame["phase"] == "wait_enter" and not frame["waiting"]) or
                    (frame["phase"] in ("wait_return", "wait_error", "loop_exit", "worker_stopped", "worker_init_failed")
                     and frame["waiting"])):
                raise ValueError("health wait state disagrees with phase")
            if integer(frame["worker"], 32) != worker or integer(frame["sequence"]) != health_sequence + 1:
                raise ValueError("health identity/sequence")
            # `record_sequence` is the recorder's *attempted* count (the
            # producer writes `recorder.attempted` into it); `sequence` counts
            # the event frames actually on the wire. Requiring them equal
            # stated a loss-free assertion in the voice of an identity check,
            # so the first busy wire reported a dropped-record journal as
            # "health identity/sequence" and no cause could be read off the
            # row. The structural invariant is that the attempt counter never
            # regresses and is never behind what was recorded; the gap between
            # the two *is* the drop and is reported as one. It stays fatal: a
            # hole in the event stream makes every causality check `lifecycle`
            # runs over it (slot reuse, generation reuse, use after free)
            # unsound, so a gapped wire is refused rather than replayed.
            # Both directions are refused, so after this pair the two counts
            # are equal and an across-frames comparison would be unreachable:
            # the recorded count only grows, so a later attempt count can never
            # be behind an earlier one without also being behind the recorded
            # one. One check, not two that look independent.
            attempted = integer(frame["record_sequence"])
            if attempted < sequence:
                raise ValueError("health record attempt behind the recorded count")
            if attempted > sequence:
                raise ValueError("recorder dropped %d of %d attempted records"
                                 % (attempted - sequence, attempted))
            health_sequence += 1
            ns = integer(frame["monotonic_ns"])
            if ns < last_ns:
                raise ValueError("health clock regression")
            last_ns = ns
            if frame["phase"] not in ("loop_entry", "wait_enter", "wait_return", "wait_error", "copy_error", "iteration_end", "loop_exit", "ring_unusable", "submit_error", "worker_stopped", "worker_init_failed"):
                raise ValueError("unknown health phase")
            if frame["error_name"] is not None and type(frame["error_name"]) is not str:
                raise ValueError("invalid health error")
            groups = {"counters": "io_errors stale_gen stale_free bundle_desync sq_full cq_overflow",
                      "scenario_counters": "timeouts peer_resets buf_exhausted zc_enomem",
                      "progress": "loop_iterations enters cqes bytes_up bytes_down conns_accepted conns_closed"}
            for group, names in groups.items():
                fields(frame[group], names.split())
                for name in names.split():
                    integer(frame[group][name], 64, name == "cq_overflow")
        elif kind == "summary":
            fields(frame, ("kind", "summary"))
            s = frame["summary"]
            fields(s, "worker enabled capacity recorded attempted dropped clock_regressions clock_failures uncorrelated_cancels loss_free".split())
            for name in s.keys() - {"enabled", "loss_free"}:
                integer(s[name])
            if type(s["enabled"]) is not bool or type(s["loss_free"]) is not bool:
                raise ValueError("summary boolean")
            if s["worker"] != worker or s["recorded"] != sequence or s["attempted"] != sequence + s["dropped"] or s["capacity"] != frames[0]["capacity"]:
                raise ValueError("summary accounting")
            clean = s["enabled"] and not any(s[n] for n in ("dropped", "clock_regressions", "clock_failures", "uncorrelated_cancels"))
            if s["loss_free"] != clean or not clean:
                raise ValueError("summary recorder failure")
            terminal = True
        else:
            raise ValueError("unknown/duplicate frame kind")
    return sequence


def _exact(fd, length, offset):
    parts = []
    while length:
        try:
            if hasattr(os, "pread"):
                part = os.pread(fd, min(length, 1 << 20), offset)
            else:  # Offline archives only; LiveReader refuses this platform.
                os.lseek(fd, offset, os.SEEK_SET)
                part = os.read(fd, min(length, 1 << 20))
        except InterruptedError:
            continue
        if not part:
            raise ValueError("committed prefix unavailable")
        parts.append(part); offset += len(part); length -= len(part)
    return b"".join(parts)


def _wire_header(raw, maximum):
    if len(raw) != HEADER or raw[:8] != MAGIC or any(raw[40:]):
        raise ValueError("live wire header/reserved bytes")
    version, size, end, flags = struct.unpack_from("<QQQQ", raw, 8)
    if version != 1 or not HEADER <= end <= size <= maximum or end % 8 or flags & ~7:
        raise ValueError("live wire bounds/version/flags")
    return size, end, flags


def _freeze(fd, maximum):
    first = _exact(fd, HEADER, 0)
    size, end, flags = _wire_header(first, maximum)
    payload = _exact(fd, end - HEADER, HEADER)
    after = _exact(fd, HEADER, 0)
    size2, end2, flags2 = _wire_header(after, maximum)
    if size2 != size or end2 < end or flags & ~flags2:
        raise ValueError("mutable identity or regressing end/sticky flags")
    frozen = bytearray(first)
    struct.pack_into("<Q", frozen, 32, flags | flags2)
    data = bytes(frozen) + payload
    frames, offsets, cursor = [], [], HEADER
    while cursor < end:
        if end - cursor < 16:
            raise ValueError("torn committed frame")
        length, commit = struct.unpack_from("<QQ", data, cursor)
        next_cursor = cursor + ((16 + length + 7) & ~7)
        if not 0 < length <= 16384 or length != commit or next_cursor > end:
            raise ValueError("invalid frame commit/length")
        if any(data[cursor + 16 + length:next_cursor]):
            raise ValueError("nonzero frame padding")
        frame = loads(data[cursor + 16:cursor + 16 + length])
        if isinstance(frame, dict) and frame.get("kind") == "health" and length > HEALTH_PAYLOAD_BYTES:
            raise ValueError("health payload exceeds producer ceiling")
        frames.append(frame)
        offsets.append(cursor)
        cursor = next_cursor
    sticky = flags | flags2
    try:
        validate(frames)
    except ValueError as exc:
        # The refusal is the whole retained record of why A6 got no history:
        # the runner writes `str(exc)` into the incomplete row and nothing
        # else survives. Run 7's row said "health identity/sequence" and no
        # more, so the cause had to be dug out of a 128 MiB archive. The
        # producer's own sticky flags (1 capacity/encoding, 2 recorder drop or
        # clock fault, 4 export failure) and the committed extent say which
        # limit was reached; they are appended here so the row carries them.
        raise ValueError("%s (sticky flags %d, %d committed frames, end %d of %d bytes)"
                         % (exc, sticky, len(frames), end, size)) from exc
    return data, frames, offsets, sticky


def _archive(path, data):
    path = Path(path)
    with path.open("xb") as out:
        out.write(data); out.flush(); os.fsync(out.fileno())
    if sys.platform != "win32":
        fd = os.open(path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def _open(path):
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        os.close(fd)
        raise ValueError("live source must be a single-link regular file")
    return fd


def read(path, archive=None, max_bytes=MAX_BYTES):
    """Read a frozen wire archive (or Linux x86_64 live prefix), strictly."""
    fd = _open(path)
    try:
        data, frames, offsets, flags = _freeze(fd, max_bytes)
        if archive is not None:
            _archive(archive, data)
        source = os.fspath(archive if archive is not None else path)
        return {"path": os.fspath(path), "end": len(data), "flags": flags,
                "frames": frames, "loss_free": flags == 0,
                "source_refs": [{"file": source, "offset": off, "line": i + 1}
                                for i, off in enumerate(offsets)]}
    finally:
        os.close(fd)


def lifecycle(rows):
    """Replay masks as observed and slot operations separately from those masks.

    send_completed is PRE-mutation: F_MORE establishes an owed completion even
    when its pending mask is still zero. Only notification_released terminates
    that obligation; intermediate settled/chain/unpin events cannot erase it.
    Missing optional snapshots remain None, never an inferred zero.
    """
    frames = rows["frames"]
    validate(frames)
    states, slots, freed = {}, {}, set()
    for i, frame in enumerate(frames):
        if frame["kind"] != "event":
            continue
        r, ref = frame["record"], rows["source_refs"][i]
        e = r["event"]
        conn, gen, direction = (e.get(n) for n in ("connection", "generation", "direction"))
        if conn is None:
            continue
        if gen is None:
            raise ValueError("connection without generation")
        identity = (r["worker"], conn, gen)
        if identity in freed:
            raise ValueError("event after connection free")
        if e["kind"] == "connection_free":
            for key, state in states.items():
                if key[:3] == identity:
                    if any(state[n] for n in ("zc_pending", "zc_failed", "zc_pin")) or any(v["state"] not in ("released", "no-notification") for k, v in slots.items() if k[:3] == identity):
                        raise ValueError("connection freed with unresolved state")
                    state.update(state="connection-free", sequence=r["sequence"], source_ref=ref)
            freed.add(identity)
            continue
        if direction is None:
            continue
        key = (*identity, direction)
        for other in states:
            if other[0:2] == key[0:2] and other[2] != gen and other[:3] not in freed:
                raise ValueError("connection generation reused before free")
        state = states.setdefault(key, dict(worker=r["worker"], connection=conn,
                   generation=gen, direction=direction, zc_pending=None,
                   zc_failed=None, zc_pin=None))
        for name in ("zc_pending", "zc_failed", "zc_pin"):
            if e.get(name) is not None:
                state[name] = e[name]
        state.update(state=e["kind"], sequence=r["sequence"], source_ref=ref)
        slot = e.get("slot")
        if slot is None:
            # Copying sends have no slot, but a no-F_MORE terminal CQE for a
            # previously selected zero-copy operation still owes that identity.
            if e["kind"] == "send_completed" and any(
                    k[:4] == key and v["user_data"] == e["user_data"] and v["state"] == "selected"
                    for k, v in slots.items()):
                raise ValueError("byte-count transition missing zero-copy slot")
            continue
        skey = (*key, slot)
        current = slots.get(skey)
        kind = e["kind"]
        if kind == "send_selected" and e.get("opcode") in ("send_zc", "sendmsg_zc"):
            if current and current["state"] not in ("released", "no-notification"):
                raise ValueError("slot reused with unresolved operation")
            if e.get("user_data") is None:
                raise ValueError("send missing user_data")
            current = dict(slot=slot, state="selected", user_data=e["user_data"],
                           selected_sequence=r["sequence"], buffer_id=None, partial_prefix_bytes=None)
            slots[skey] = current
        elif kind in ("send_completed", "notification_completed", "notification_released"):
            if current is None or current["user_data"] != e.get("user_data"):
                raise ValueError("uncorrelated slot completion")
            flags = e.get("cqe_flags")
            if flags is None or e.get("result") is None:
                raise ValueError("completion missing flags/result")
            if kind == "send_completed":
                if current["state"] != "selected" or flags & 8:
                    raise ValueError("duplicate/non-byte completion")
                current["state"] = "owed" if flags & 2 else "no-notification"
                current["result"] = e["result"]
            elif kind == "notification_completed":
                if current["state"] != "owed" or not flags & 8:
                    raise ValueError("unexpected notification completion")
                current["state"] = "completion-observed-release-unobserved"
            else:
                if current["state"] != "completion-observed-release-unobserved" or not flags & 8:
                    raise ValueError("notification release without completion")
                if any(e.get(n) is None or e[n] & (1 << slot) for n in ("zc_pending", "zc_failed", "zc_pin")):
                    raise ValueError("notification release retains slot masks")
                current["state"] = "released"
        if current is not None:
            if kind in ("buffer_pinned", "buffer_unpinned"):
                current["buffer_id"] = e.get("buffer_id")
                current["partial_prefix_bytes"] = e.get("partial_prefix_bytes")
            current.update(sequence=r["sequence"], source_ref=ref)
    for key, state in states.items():
        state["slots"] = [dict(value) for skey, value in slots.items() if skey[:4] == key]
    return {"kind": "live-journal-history", "connections": list(states.values()),
            "complete": rows["loss_free"], "summary_observed": any(f["kind"] == "summary" for f in frames),
            "source_refs": rows["source_refs"]}


class LiveReader:
    """Stateful owned-Popen adapter. Call poll() throughout supervision.

    archive_directory must exist and be collector owned. Each changed prefix
    and the final checkpoint are exclusive/fsynced archives. Construction binds
    an unreaped live Popen, its /proc start ticks, expected run/worker/PID and
    the opened inode. Call after poll() observes exit to durably witness final
    end; no process summary or notification release is fabricated.
    """
    def __init__(self, old, path, *, run_id, worker, archive_directory,
                 max_bytes=MAX_BYTES):
        if sys.platform != "linux" or platform.machine().lower() not in ("x86_64", "amd64"):
            raise OSError("live publication ordering supported only on Linux x86_64")
        try:
            from .creator_observer import Session
        except ImportError:
            from creator_observer import Session
        if not isinstance(old, (subprocess.Popen, Session)) or old.poll() is not None:
            raise ValueError("reader requires owned live Popen or creator_observer.Session")
        self.old, self.path = old, Path(path)
        self.run_id = list(run_id)
        self.worker = integer(worker, 32)
        self.directory, self.maximum = Path(archive_directory), max_bytes
        self.fd = _open(path)
        try:
            self.identity = os.fstat(self.fd)
            self.start_ticks = self._start_ticks()
        except BaseException:
            os.close(self.fd)
            raise
        self.previous = None
        self.checkpoint = 0
        self.final = False
        self.last_snapshot = None

    def _start_ticks(self):
        text = Path('/proc/%d/stat' % self.old.pid).read_text()
        return int(text[text.rfind(')') + 2:].split()[19])

    def close(self):
        if self.fd >= 0:
            os.close(self.fd)
            self.fd = -1

    def poll(self):
        try:
            from .recovery import ConnectionState, LiveSnapshot
        except ImportError:
            from recovery import ConnectionState, LiveSnapshot
        before = time.monotonic_ns()
        exited = self.old.poll() is not None
        if not exited:
            try:
                ticks = self._start_ticks()
            except FileNotFoundError:
                if self.old.poll() is None:
                    raise
                exited = True
            else:
                if ticks != self.start_ticks:
                    raise ValueError("owned process identity changed")
        info = os.stat(self.path, follow_symlinks=False)
        if (info.st_dev, info.st_ino, info.st_nlink) != (self.identity.st_dev, self.identity.st_ino, 1):
            raise ValueError("live source inode replaced")
        data, frames, offsets, flags = _freeze(self.fd, self.maximum)
        h = frames[0]
        if h["run_id"] != self.run_id or h["worker"] != self.worker or h["pid"] != self.old.pid:
            raise ValueError("foreign live producer identity")
        if self.previous is not None:
            old_end = len(self.previous)
            if len(data) < old_end or data[:24] != self.previous[:24] or data[40:old_end] != self.previous[40:]:
                raise ValueError("committed prefix changed/regressed")
            old_flags = struct.unpack_from("<Q", self.previous, 32)[0]
            if old_flags & ~flags:
                raise ValueError("sticky flags regressed")
            if self.final and data != self.previous:
                raise ValueError("publication after owned process exit")
        if data == self.previous and (not exited or self.final):
            return self.last_snapshot
        checkpoint = self.directory / ("live-%06d.bin" % self.checkpoint)
        _archive(checkpoint, data)
        ref = str(checkpoint)
        rows = dict(frames=frames, source_refs=[dict(file=ref, offset=o, line=i + 1)
                    for i, o in enumerate(offsets)], loss_free=flags == 0)
        history = lifecycle(rows)
        states = []
        for value in history["connections"]:
            v = dict(value)
            v["direction"] = ("client-to-upstream", "upstream-to-client")[v["direction"]]
            v["source_ref"] = "%s:byte:%d" % (ref, v["source_ref"]["offset"])
            v["slots"] = tuple(v["slots"])
            states.append(ConnectionState(**v))
        witness = dict(schema="zl4-live-checkpoint", version=1, pid=self.old.pid,
                       start_ticks=self.start_ticks, run_id=self.run_id, worker=self.worker,
                       begin_ns=before, end_ns=time.monotonic_ns(), committed_end=len(data),
                       flags=flags, archive=checkpoint.name,
                       sha256=hashlib.sha256(data).hexdigest(),
                       owned_exit_observed=exited, returncode=self.old.returncode,
                       summary_observed=history["summary_observed"])
        _archive(checkpoint.with_suffix(".json"), json.dumps(witness, sort_keys=True).encode() + b"\n")
        self.last_snapshot = LiveSnapshot(validate(frames), ref, tuple(states), flags == 0,
                                          () if flags == 0 else ("producer-sticky-flags:%d" % flags,),
                                          final=exited, committed_end=len(data))
        self.previous, self.final = data, exited
        self.checkpoint += 1
        return self.last_snapshot

    __call__ = poll
