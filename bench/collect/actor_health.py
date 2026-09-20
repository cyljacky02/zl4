"""Typed owner-thread observations, not caller-supplied health assertions.

FrozenStream is the exported fixture seam: exact committed wire bytes, parsed
again at the decoder boundary. Source hashes bind those bytes, not authenticity.
The caller must archive them and bind epoch plus externally bracketed lifetime.

That bracket is owed over the declared `CoverageDomain`, not over the
producer's own lifetime: outside the domain the journal is still decoded,
checked and able to retract, but owes no external observation (ADR-0026).

Neither wire declares a responsiveness bound of its own, so the plan declares
one for it before the run and each journal speaks for one declared component
(ADR-0027). An interval is HEALTHY only when the producer published again
inside that bound: absence of observed errors is not health, and a late or
missing publication is UNKNOWN rather than a fault. Wait/retry/backpressure and
scenario counters remain diagnostic, not faults or stall attribution. Positive
cumulative unexpected errors are unhealthy; their onset inside a sampling
bracket is unknown. No extrapolation past either bracket.
"""
from dataclasses import dataclass
import hashlib
import json
import os
import platform
import re
import stat
import struct

from intervals import AMBIGUOUS, BRACKETED, CONTRADICTED, UNCOVERED
from validation import Component
from live_journal import HEALTH_FIELDS, HEALTH_PAYLOAD_BYTES

HEADER = 64
MAX_BYTES = 256 << 20
ACTOR_MAGIC = b"ZL4HLTH1"
# The actor journal's preallocation (`capacity` in `bench/actor_health.zig`)
# and the largest frame its writer can emit: `append` serialises into a
# 2048-byte scratch buffer and flags rather than growing it, so 2048 plus the
# 16-byte length/commit pair at the 8-byte frame alignment is a hard ceiling
# and not an estimate. Both are checked against every actor wire decoded --
# the header states the capacity and each frame its own extent -- so neither
# can drift from the producer without a real journal saying so. The capacity
# model in `runner.validate` is arithmetic over them.
JOURNAL_BYTES = 256 << 20
FRAME_BYTES = 2064
# A producer's cadence frames may occupy at most this share of its journal.
# The rest is the budget for the frames the cadence may never elide -- the
# lifetime boundaries, observed errors and gate transitions -- whose count is
# a property of the run and cannot be precommitted. Exhausting it remains
# fail-closed: the wire sets its sticky overflow bit, stops publishing, and
# `_intervals` refuses a positive claim from a flagged producer.
CADENCE_SHARE = 2


def cadence_budget(period_ns, span_ns):
    """Frames a producer at this cadence publishes over `span_ns`, and its cost."""
    frames = -(-span_ns // period_ns) + 1
    return frames, frames * FRAME_BYTES
PROXY_MAGIC = b"ZL4LIVE1"


def proxy_journal_bytes(capacity):
    """The shared live journal's actual allocation, not the actor allocation."""
    if type(capacity) is not int or not 0 < capacity < 1 << 24:
        raise ValueError("proxy record capacity outside supported range")
    return min(MAX_BYTES, HEADER + 16384 + capacity * 2048)


ERRORS = frozenset("read write connect socket accept epoll poll listen bind shutdown close option zero_write truncated corruption workload fatal".split())
PROXY_ERRORS = frozenset("io_errors stale_gen stale_free bundle_desync sq_full cq_overflow".split())
SCENARIO = frozenset("timeouts peer_resets buf_exhausted zc_enomem".split())
PROGRESS = frozenset("loop_iterations enters cqes bytes_up bytes_down conns_accepted conns_closed".split())
# What `intervals.Lifetimes` builds an identity out of. An assignment
# carrying anything else cannot be compared with one, and the mismatch would
# read as "bracketed to another identity" rather than as the plan defect it is.
IDENTITY_FIELDS = frozenset("boot_id procfs_ns tgid tid start_ticks".split())


def _integer(value, signed=False):
    if type(value) is not int or not (-(1 << 63) if signed else 0) <= value < (1 << (63 if signed else 64)):
        raise ValueError("invalid exact wire integer")
    return value


def _object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON field")
        result[key] = value
    return result


def _json(payload):
    def reject(value):
        raise ValueError("noninteger/nonfinite JSON number")
    result = json.loads(payload.decode("utf-8"), object_pairs_hook=_object,
                        parse_float=reject, parse_constant=reject)
    if type(result) is not dict:
        raise ValueError("wire frame is not an object")
    return result


@dataclass(frozen=True)
class FrozenStream:
    data: bytes
    source: str

    def declared_capacity(self):
        """The preallocation the producer states in its own header."""
        return struct.unpack_from("<Q", self.data, 16)[0]

    def frames(self):
        if type(self.data) is not bytes or len(self.data) < HEADER or len(self.data) > MAX_BYTES:
            raise ValueError("bounded immutable wire required")
        magic = self.data[:8]
        version, size, end, flags = struct.unpack_from("<QQQQ", self.data, 8)
        if (magic not in (ACTOR_MAGIC, PROXY_MAGIC) or version != 1 or
                not HEADER <= end <= size <= MAX_BYTES or end != len(self.data) or end % 8 or
                any(self.data[40:64])):
            raise ValueError("wire header/bounds")
        cursor, result = HEADER, []
        digest = hashlib.sha256(self.data).hexdigest()
        while cursor < end:
            if end - cursor < 16:
                raise ValueError("torn committed frame")
            length, commit = struct.unpack_from("<QQ", self.data, cursor)
            stop = cursor + ((16 + length + 7) & ~7)
            if not 0 < length <= 16384 or length != commit or stop > end:
                raise ValueError("invalid committed frame")
            if any(self.data[cursor + 16 + length:stop]):
                raise ValueError("nonzero frame padding")
            result.append((_json(self.data[cursor + 16:cursor + 16 + length]),
                           {"file": self.source, "offset": cursor, "end": stop,
                            "sha256": digest}))
            cursor = stop
        return magic, flags, result


def read(path, max_bytes=MAX_BYTES, *, live=True):
    """Freeze one prefix; flags re-read after copying, suffix never parsed.

    live_journal.read currently supports only ZL4LIVE1 and mutable decoded
    dictionaries, so cannot serve this actor-wire immutable boundary.
    """
    if live and (platform.system() != "Linux" or platform.machine().lower() not in ("x86_64", "amd64")):
        raise ValueError("live journal requires Linux x86_64; use live=False only for frozen input")
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0))
    try:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
            raise ValueError("journal must be regular single-link file")
        def at(offset, size):
            os.lseek(fd, offset, os.SEEK_SET)
            parts = bytearray()
            while len(parts) < size:
                chunk = os.read(fd, min(size - len(parts), 1 << 20))
                if not chunk:
                    raise ValueError("short committed prefix")
                parts.extend(chunk)
            return bytes(parts)
        header = at(0, HEADER)
        version, size, end, flags = struct.unpack_from("<QQQQ", header, 8)
        if (header[:8] not in (ACTOR_MAGIC, PROXY_MAGIC) or version != 1 or
                not HEADER <= end <= size <= min(max_bytes, MAX_BYTES) or
                end % 8 or before.st_size < end or any(header[40:])):
            raise ValueError("wire header/bounds")
        body = at(HEADER, end - HEADER)
        after = at(0, HEADER)
        if after[:24] != header[:24] or after[40:] != header[40:]:
            raise ValueError("journal identity changed")
        new_end, new_flags = struct.unpack_from("<QQ", after, 24)
        if not end <= new_end <= size or new_end % 8 or new_flags & flags != flags:
            raise ValueError("publication regressed")
        frozen = bytearray(header)
        struct.pack_into("<Q", frozen, 32, flags | new_flags)
        stream = FrozenStream(bytes(frozen) + body, os.fspath(path))
        stream.frames()
        return stream
    finally:
        os.close(fd)


def _counters(value, keys):
    if type(value) is not dict or value.keys() != keys:
        raise ValueError("missing/unknown counters")
    return {key: _integer(n) for key, n in value.items()}


@dataclass(frozen=True)
class CoverageDomain:
    """The declared interval over which external evidence is owed (ADR-0026).

    A5 owes external scheduler/CPU/lifetime attribution over the complete
    canonical row and component health over every request contributing to the
    row verdict. The runner admits a request as a sample only when it lies
    wholly inside the row window, so the row contains every admissible
    request and is the single declared domain for both.

    It comes from the plan at arming and is never derived from what a
    producer emitted. A domain computed from the requests actually observed
    would be empty on a run that produced none, would owe no coverage, and
    would let missing evidence read as "nothing contradicted us". Outside the
    domain a journal is still decoded, integrity-checked and retained, and
    can still retract; it simply owes no external bracket.
    """
    begin_ns: int
    end_ns: int

    def __post_init__(self):
        if (type(self.begin_ns) is not int or type(self.end_ns) is not int
                or not 0 <= self.begin_ns < self.end_ns):
            raise ValueError("coverage domain bounds")

    def admit(self, begin, end):
        """The part of [begin, end] inside the domain, or None when there is none."""
        low, high = max(begin, self.begin_ns), min(end, self.end_ns)
        return (low, high) if low < high else None

    def covered_by(self, intervals):
        """Nanoseconds of this domain the intervals cover, merging overlap."""
        cursor, covered = self.begin_ns, 0
        for row in sorted(intervals, key=lambda row: row["begin_ns"]):
            low, high = max(row["begin_ns"], cursor), min(row["end_ns"], self.end_ns)
            if high > low:
                covered += high - low
                cursor = high
        return covered


@dataclass(frozen=True)
class ProducerBinding:
    """Which component a journal speaks for, and the bound it is judged by.

    Both halves are declared by the plan before the row runs (ADR-0027) and
    neither is read off the wire. `assignment` is the thread-roster entry for
    the thread that wrote the journal; the caller selects it by the identity
    the journal declares and must have checked that the component roster
    assigns that thread to *this* component, so a wire cannot claim a thread
    of some other component and be believed.

    `deadline_ns` is the precommitted maximum interval between two
    consecutive publications. It is what makes a positive claim possible at
    all: a producer that published again inside its declared bound was
    demonstrably running, which silence never establishes.

    `period_ns` is the publication cadence the collector *gave* this producer,
    the way it gives it the run epoch, and the wire must echo it. It bounds
    how much a wire can weigh without bounding what it can say: run 7's actor
    journals published per socket operation, at 78,907 and 85,818 frames a
    second, and filled a 256 MiB journal about six seconds into a ten-second
    row. Echoing it is not the circularity ADR-0027 rejected -- what the
    deadline is measured on is still the observed interval between two
    publications, which a stalled producer misses whatever cadence it was
    given. The echo establishes only that the wire is a sample of the declared
    density rather than of some other one. It is absent for exactly one
    producer: the collector's sampler keeps its own period and is checked
    against it on its own rows (ADR-0027), because a sampler handed the number
    it is then judged by establishes nothing. Both wire decoders require it.
    """
    component_id: str
    component: str
    actor_id: str
    deadline_ns: int
    assignment: dict
    period_ns: int = None

    def __post_init__(self):
        if (not self.component_id or not self.actor_id
                or self.component not in {item.value for item in Component}
                or type(self.deadline_ns) is not int or self.deadline_ns <= 0):
            raise ValueError("component binding requires a declared kind and positive deadline")
        # A cadence looser than the bound could never meet it, which is the
        # rule ADR-0027 already applies to the collector's sampler; it is the
        # same rule and it now holds for every producer the collector configures.
        if self.period_ns is not None and (type(self.period_ns) is not int
                                           or not 0 < self.period_ns <= self.deadline_ns):
            raise ValueError("component binding requires a cadence at least as tight as its deadline")
        _identity(self.assignment)
        if not self.assignment.get("thread_id"):
            raise ValueError("component binding requires a declared actor thread")

    def row(self, **fields):
        """One health statement, scoped to this component and its thread.

        The scope is applied last on purpose. A decoder assembling a statement
        must not be able to relabel it -- the component and thread a statement
        speaks for come from the plan, and a producer that passed its own
        would be choosing which obligation it discharged.
        """
        return {**fields, "component_id": self.component_id, "component": self.component,
                "actor_id": self.actor_id, "thread_id": self.assignment["thread_id"],
                "identity": self.assignment["identity"]}


def _identity(assignment):
    """The assigned task's identity, or a plan defect named as one.

    Checked before any frame is read, because everything downstream indexes
    these fields directly: a missing one would surface as a `KeyError` from
    the lifetime scan, or as "wrong producer assignment" -- a wire fault --
    from the per-frame check, and neither says what is actually wrong.
    """
    identity = assignment["identity"]
    if not isinstance(identity, dict) or identity.keys() != IDENTITY_FIELDS:
        raise ValueError("assignment identity must carry exactly the canonical fields")
    return identity


def _assigned(assignment, pid, tid):
    """Every frame must name the assigned task, inside the domain or not."""
    identity = assignment["identity"]
    if identity.get("tgid") != pid or identity.get("tid") != tid:
        raise ValueError("wrong producer assignment")
    return identity


def _findings(rows):
    """Denials as `reason at instant (file:line)`, provenance and not a verdict.

    Nothing catches these errors, so the raised message is the whole retained
    record of a denial reaching the A7 attempt.
    """
    return "; ".join("%s at %d (%s)" % (row["reason"], row["at_ns"], _source(row["source_refs"][0]))
                     for row in rows)


def _bracket(identity, lifetimes, begin, end):
    """The external observations admitting this identity over [begin, end].

    The fatal answers are named apart, because which one it was decides
    whether the collector failed to watch, the evidence disowned the claim,
    or the TID answered to more than one identity. `classify` supplies the
    denials; this must never infer them, and in particular an ambiguity
    denied nothing and may not be reported as if evidence had spoken.

    A denial recorded against a *different* identity claiming the same TID is
    not evidence against this one, and is reported as the separate fact it
    is. Blaming this identity for it would be inventing evidence against a
    task nothing observed -- the favourable-reading error pointed the other
    way, and no more honest for pointing that way.
    """
    status, resolved, refs, denials = lifetimes.classify(identity["tid"], begin, end)
    if status == BRACKETED and resolved == identity:
        return refs
    own = _findings(row for row in denials if row.get("identity") == identity)
    other = _findings(row for row in denials if row.get("identity") != identity)
    # `classify` answers about the TID; this answers about one identity, so
    # the headline is this identity's own status wherever the two can differ.
    # A finding recorded against it is its denial however the TID as a whole
    # came out, so `own` is read before the TID's status, not after it.
    #
    # With no finding against it and a TID-level denial, no identity became a
    # candidate, so one that had a bracket would have contributed a denial:
    # this one had none, and was never watched. `ambiguous` is the one answer
    # that stays the TID's, because a caller cannot tell from here whether
    # this identity was among the several that bracketed cleanly or had no
    # bracket at all -- so it is reported as the TID-level fact it is rather
    # than guessed at in either direction.
    reason = (CONTRADICTED if own
              else "bracketed to another identity" if status == BRACKETED
              else "not resolvable: the TID is claimed by more than one identity"
              if status == AMBIGUOUS else UNCOVERED)
    if own:
        reason += "; denied here: " + own
    if other:
        reason += "; another identity claiming the TID was denied: " + other
    raise ValueError("producer lifetime over [%d, %d) is %s" % (begin, end, reason))


def _binding(assignment, lifetimes, pid, tid, begin, end):
    return _bracket(_assigned(assignment, pid, tid), lifetimes, begin, end)


def _retract(assignment, lifetimes, begin, end):
    """Evidence that cannot admit a claim can still destroy one.

    Scanned over the span of the frames the decoder timestamps -- first to
    last actor frame, or first to last proxy *health* frame -- so it reaches
    well outside the declared domain, and a proxy wire carrying no health
    frame has no span here and is left to the whole-row bracket, which
    reports its own denials. The actor's fork and exec precede its first
    frame and its exit follows its last, so a barrier inside that span says
    the journal is not one continuous task. Bounds are inclusive: a barrier
    landing on a frame's own timestamp retracts, which can cost a run and
    cannot invent one. Evidence outside the span is not scanned here.
    """
    identity = assignment["identity"]
    found = lifetimes.contradictions(identity["tid"], identity, begin, end)
    if found:
        raise ValueError("producer lifetime contradicted over the journal span: " + _findings(found))


def _source(reference):
    return "%s:%s" % (reference.get("file"), reference.get("line"))


def _admit(observations, binding, lifetimes, producer, flags, domain):
    """The shared tail of both decoders, in the order the three rules run.

    Retraction goes first. A denial and an absence are both fatal, but only
    one of them is a statement about this producer, and whichever runs first
    is the one the abort reports -- so asking the whole-row bracket first
    would report a barrier sitting inside an unwatched row as "uncovered"
    and lose the instant and source that name it.

    The whole-row lifetime is then demanded unconditionally, off the
    assignment rather than off anything the wire said, so a journal that
    emitted nothing cannot discharge A5's row obligation by having no frames
    to check. `producer` is the last decoded frame, or the proxy header; the
    invariant relied on is one-way -- non-empty `observations` always come
    with a non-None `producer` whose identity every frame already matched.
    """
    assignment = binding.assignment
    if observations:
        _retract(assignment, lifetimes, observations[0]["at"], observations[-1]["at"])
    _bracket(assignment["identity"], lifetimes, domain.begin_ns, domain.end_ns)
    if not observations:
        return []
    return _intervals(observations, binding, lifetimes,
                      producer["pid"], producer["tid"], flags, domain)


def _intervals(observations, binding, lifetimes, pid, tid, flags, domain):
    result = []
    for left, right in zip(observations, observations[1:]):
        begin, end = left["at"], right["at"]
        admitted = domain.admit(begin, end)
        if admitted is None:
            continue
        refs = _binding(binding.assignment, lifetimes, pid, tid, *admitted)
        # An increment somewhere in the bracket does not identify its onset.
        # Report observed error bracket, not an attributed proxy stall.
        bad = any(right["errors"].values()) or right["unexpected_error"] or left["unexpected_error"]
        # Punctuality is judged on the raw interval between the two
        # publications, never on the part of it that survived clipping: an
        # extent must not become punctual by being cut short at the row edge.
        # Healthy is therefore a positive observation -- the producer came
        # back inside a bound declared before the run -- and lateness is
        # unknown rather than a fault, because an idle producer and a wedged
        # one are indistinguishable from here.
        punctual = end - begin <= binding.deadline_ns
        # A sticky producer flag is the wire saying its own publication broke:
        # bit 1 that it overflowed or failed to encode and stopped publishing
        # permanently, bit 2 that its clock reads failed. Both are carried
        # into every row and neither constrained anything, so run 7's `v1` and
        # `v2` -- which filled a 256 MiB journal inside the row and set bit 1
        # -- would have read `healthy` over the prefix they did publish. A
        # positive claim rests on exactly the two things the flags deny: that
        # the producer kept publishing, and that the timestamps the
        # punctuality is measured on are its own. The interval is `unknown`,
        # not `unhealthy`: what is faulty is the evidence, not the component.
        published = flags == 0
        result.append(binding.row(
            begin_ns=admitted[0], end_ns=admitted[1],
            state="unhealthy" if bad else "healthy" if punctual and published else "unknown",
            reason=("unexpected-error-observed" if bad else
                    "producer-publication-fault" if not published else
                    "published-within-declared-deadline" if punctual else
                    "publication-deadline-exceeded"),
            progress_begin=left["progress"], progress_end=right["progress"],
            deadline_ns=begin + binding.deadline_ns, counters=dict(right["errors"]),
            producer_flags=flags, source_refs=[left["ref"], right["ref"], *refs],
            raw_begin=left["raw"], raw_end=right["raw"],
            raw_begin_ns=begin, raw_end_ns=end))
    return result


def producer_task(stream):
    """The `(tgid, tid)` the wire declares, before anything about it is believed.

    Every actor frame carries its writer's identity and the proxy header is
    the live wire's only statement of one, so the first frame answers for
    both. Reading it here lets the caller pick the thread-roster entry the
    journal actually claims and then check that the component roster assigns
    that thread to this component -- an explicit mapping, where selecting by
    `startswith(actor_id + ":")` picked the actor's first TID and hoped. The
    answer is not trusted on its own: the entry it selects still has to be a
    declared thread of the component being decoded, and the decoders still
    check every frame against it.
    """
    _magic, _flags, frames = stream.frames()
    if not frames:
        raise ValueError("wire declares no producer task")
    row = frames[0][0]
    pid, tid = row.get("pid"), row.get("tid")
    if type(pid) is not int or type(tid) is not int:
        raise ValueError("wire declares no producer task")
    return pid, tid


def decode_actor(stream, binding, epoch, lifetimes, domain):
    """Admit intervals inside `domain` from immutable actor wire and exact identity.

    Every frame is decoded and structurally checked over the whole journal,
    and the whole journal's span is scanned for external contradiction. Only
    the extents falling inside the declared domain are bound to an external
    lifetime and returned; see ADR-0026 for why the boundary sits here rather
    than in a `clip` applied afterwards. `binding` says which component the
    journal speaks for and the deadline it is judged against (ADR-0027); the
    wire's own declared role must agree with that component's kind, so a
    backend journal cannot be admitted as a generator's health.
    """
    assignment = binding.assignment
    magic, flags, frames = stream.frames()
    if magic != ACTOR_MAGIC or not re.fullmatch(r"[0-9a-f]{32}", epoch):
        raise ValueError("actor wire/epoch required")
    if binding.period_ns is None:
        raise ValueError("an actor wire is only admissible under a declared publication cadence")
    # The capacity model the plan gate applies is arithmetic over two numbers
    # that describe this producer, so they are checked against the producer
    # rather than only against each other: the header states the preallocation
    # and each frame states its own extent. A wire that disagrees means the
    # model sized a journal that does not exist.
    if stream.declared_capacity() != JOURNAL_BYTES:
        raise ValueError("actor journal capacity %d disagrees with the capacity model's %d"
                         % (stream.declared_capacity(), JOURNAL_BYTES))
    required = set("schema version epoch role mode pid tid sequence at started kind phase fd result errors sent received requests pending waiting suppressed period_ns".split())
    observations, previous, gate = [], None, False
    for index, (row, ref) in enumerate(frames, 1):
        # Version 1 is refused rather than tolerated. It is the unbounded
        # per-operation wire, and accepting both would let a producer that
        # cannot cover a row present itself as one that can.
        if row.keys() != required or row["schema"] != "zl4-actor-health" or type(row["version"]) is not int or row["version"] != 2:
            raise ValueError("actor schema")
        for key in ("pid", "tid", "sequence", "at", "started", "sent", "received", "requests", "pending", "suppressed", "period_ns"):
            _integer(row[key])
        _integer(row["fd"], True); _integer(row["result"], True)
        if (row["epoch"] != epoch or row["sequence"] != index or row["role"] not in ("generator", "backend") or
                row["role"] != binding.component or
                not isinstance(row["mode"], str) or not row["mode"] or not isinstance(row["phase"], str)):
            raise ValueError("actor identity/sequence")
        if row["period_ns"] != binding.period_ns:
            raise ValueError("wire cadence disagrees with the declared publication period")
        if row["waiting"] is not None and not isinstance(row["waiting"], str):
            raise ValueError("actor wait state must be a phase or absent")
        errors = _counters(row["errors"], ERRORS)
        if index == 1 and (row["kind"] != "start" or row["started"] > row["at"]):
            raise ValueError("start bracket missing")
        if previous:
            if any(row[k] != previous[k] for k in ("pid", "tid", "epoch", "started", "role", "mode")) or row["at"] < previous["at"]:
                raise ValueError("producer changed/clock regressed")
            if previous["kind"] == "finish" or row["kind"] == "start":
                raise ValueError("invalid lifetime boundary")
            if any(row[k] < previous[k] for k in ("sent", "received", "requests", "suppressed")) or any(errors[k] < previous["errors"][k] for k in ERRORS):
                raise ValueError("counter regression")
        _assigned(assignment, row["pid"], row["tid"])
        if ref["end"] - ref["offset"] > FRAME_BYTES:
            raise ValueError("actor frame of %d bytes exceeds the capacity model's ceiling of %d"
                             % (ref["end"] - ref["offset"], FRAME_BYTES))
        if row["kind"] not in ("start", "finish", "state", "progress", "error", "operation", "retry", "wait_enter", "wait_leave", "gate_wait", "gate_release"):
            raise ValueError("unknown actor event")
        if row["kind"] == "retry" and row["result"] not in (-4, -11, -115):
            raise ValueError("unexpected retry result")
        if row["kind"] == "gate_wait":
            if gate:
                raise ValueError("duplicate measurement gate wait")
            gate = True
        elif row["kind"] == "gate_release":
            if not gate:
                raise ValueError("measurement gate release without wait")
            gate = False
        # The wait is read off the frame, never reconstructed by pairing two
        # of them. Under a cadence either half of a pair can be elided, and a
        # decoder that paired them would have to choose between refusing a
        # bounded wire and inventing a state it never saw. Each frame states
        # the wait it was published inside, so the only thing left to check is
        # that a frame announcing a transition agrees with itself.
        if row["kind"] == "wait_enter" and row["waiting"] != row["phase"]:
            raise ValueError("wait entry disagrees with the stated wait state")
        if row["kind"] == "wait_leave" and row["waiting"] is not None:
            raise ValueError("wait leave still states a wait")
        observations.append({"at": row["at"], "errors": errors, "progress": row["requests"],
                             "unexpected_error": row["kind"] == "error" or (row["kind"] == "operation" and row["result"] < 0),
                             "ref": ref, "raw": row})
        previous = row
    return _admit(observations, binding, lifetimes, previous, flags, domain)


def _proxy_unexpected_error(row):
    return (row['phase'] in ('copy_error', 'ring_unusable', 'submit_error', 'worker_init_failed') or
            (row['phase'] == 'wait_error' and row['error_name'] not in
             ('SignalInterrupt', 'CompletionQueueOvercommitted')) or
            (row['error_name'] is not None and row['phase'] != 'wait_error'))


def decode_proxy(stream, binding, run_id, worker, lifetimes, domain):
    """Join owner-thread Health frames; scenario counters never become faults.

    Same coverage domain rule as `decode_actor` (ADR-0026) and same declared
    component binding as the actor wire (ADR-0027). The binding must name the
    proxy: this decoder reads the object under test's own evidence wire and
    nothing else may be attributed to it.
    """
    if binding.component != Component.PROXY.value:
        raise ValueError("the proxy live wire states the proxy component only")
    if binding.period_ns is None:
        raise ValueError("the proxy health wire requires a declared publication cadence")
    assignment = binding.assignment
    magic, flags, frames = stream.frames()
    if magic != PROXY_MAGIC or not frames:
        raise ValueError("proxy wire required")
    header = frames[0][0]
    if (type(run_id) is not list or len(run_id) != 16 or
            any(type(n) is not int or not 0 <= n <= 255 for n in run_id)):
        raise ValueError("proxy run epoch required")
    _integer(header.get("pid")); _integer(header.get("tid"))
    if (header.get("kind") != "header" or header.get("schema") != "zl4-live-evidence" or
            header.get("version") != 1 or header.get("clock") != "MONOTONIC" or
            run_id is None or header.get("run_id") != run_id or header.get("worker") != worker):
        raise ValueError("proxy producer binding")
    # The header is the wire's only statement of who wrote it, so it is
    # checked against the assignment here rather than once per health row: a
    # wire carrying none would otherwise name any task it liked unchallenged.
    _assigned(assignment, header["pid"], header["tid"])
    if stream.declared_capacity() != proxy_journal_bytes(header.get("capacity")):
        raise ValueError("proxy journal disagrees with the capacity model")
    observations, previous = [], None
    phases = set("loop_entry wait_enter wait_return wait_error copy_error iteration_end loop_exit ring_unusable submit_error worker_stopped worker_init_failed".split())
    for row, ref in frames[1:]:
        if row.get("kind") not in ("event", "snapshot", "summary", "health"):
            raise ValueError("unknown proxy frame")
        if row["kind"] != "health":
            continue
        if row.keys() != HEALTH_FIELDS:
            raise ValueError("proxy health schema")
        for key in ("version", "worker", "sequence", "monotonic_ns", "record_sequence", "period_ns", "suppressed"):
            _integer(row[key])
        if row["version"] != 2 or row["period_ns"] != binding.period_ns:
            raise ValueError("proxy health payload version/cadence echo")
        if type(row["waiting"]) is not bool:
            raise ValueError("proxy health wait state must be a boolean")
        if ((row["phase"] == "wait_enter" and not row["waiting"]) or
                (row["phase"] in ("wait_return", "wait_error", "loop_exit", "worker_stopped", "worker_init_failed")
                 and row["waiting"])):
            raise ValueError("proxy health wait state disagrees with phase")
        if ref["end"] - ref["offset"] > ((16 + HEALTH_PAYLOAD_BYTES + 7) & ~7):
            raise ValueError("proxy health exceeds the producer frame ceiling")
        if row["worker"] != worker or row["sequence"] != len(observations) + 1 or row["phase"] not in phases:
            raise ValueError("proxy health identity/sequence")
        errors = _counters(row["counters"], PROXY_ERRORS)
        _counters(row["scenario_counters"], SCENARIO)
        progress = _counters(row["progress"], PROGRESS)
        if row["error_name"] is not None and not isinstance(row["error_name"], str):
            raise ValueError("proxy error name")
        if previous and (row["monotonic_ns"] < previous["monotonic_ns"] or row["record_sequence"] < previous["record_sequence"] or
                         row["suppressed"] < previous["suppressed"] or
                         any(progress[k] < previous["progress"][k] for k in PROGRESS) or
                         any(errors[k] < previous["counters"][k] for k in PROXY_ERRORS)):
            raise ValueError("proxy observation regression")
        observations.append({"at": row["monotonic_ns"], "errors": errors,
                             "progress": progress["cqes"], "unexpected_error": _proxy_unexpected_error(row),
                             "raw": row, "ref": ref})
        previous = row
    return _admit(observations, binding, lifetimes, header, flags, domain)


def decode_proxy_archive(directory, checkpoint, binding, run_id, worker, lifetimes, domain, *, source_flags,
                         applicable_domains=None):
    """Health over the exact A6 archive prefix, without retaining operation history.

    The receipt binds bytes, not finality: acquisition must separately witness
    closed producer admission, writer quiescence and final-prefix durability.
    All frames are interpreted, even outside the row; only adjacent health
    observations and the returned admitted intervals are retained here.
    applicable_domains, when supplied, are externally resolved incarnation
    extents inside the unchanged declared row. They are never derived from the
    stream. The caller must retain interruption/ambiguity as blocking gaps;
    an empty list admits nothing, not a continuous-coverage success.
    """
    try:
        from .evidence_archive import ArchiveReader, StreamId
        from .stream_archive import Interpretation
        from .live_journal import loads
    except ImportError:
        from evidence_archive import ArchiveReader, StreamId
        from stream_archive import Interpretation
        from live_journal import loads
    if binding.component != Component.PROXY.value or binding.period_ns is None:
        raise ValueError("proxy archive requires proxy component and cadence")
    domains = [domain] if applicable_domains is None else list(applicable_domains)
    previous_end = domain.begin_ns
    for extent in domains:
        if (not isinstance(extent, CoverageDomain) or extent.begin_ns < previous_end or
                extent.end_ns > domain.end_ns):
            raise ValueError('incarnation applicability outside row or overlapping')
        previous_end = extent.end_ns
    if (type(run_id) is not list or len(run_id) != 16 or
            any(type(n) is not int or not 0 <= n <= 255 for n in run_id)):
        raise ValueError("proxy run epoch required")
    _integer(source_flags)
    if source_flags & ~7:
        raise ValueError("unknown source flags")
    reader = ArchiveReader(directory)
    if reader.stream != StreamId(bytes(run_id), worker):
        raise ValueError("proxy archive stream mismatch")
    interpreter = None
    first = last = None
    for frame in reader.frames(through=checkpoint):
        if interpreter is None:
            interpreter = Interpretation(reader.stream, binding.assignment["identity"]["tgid"])
            interpreter.bind(frame)
            header = interpreter.metadata
            _assigned(binding.assignment, header["pid"], header["tid"])
        interpreter.accept(frame, frame.source)
        if frame.kind != 4:
            continue
        row = loads(frame.payload)
        if row["period_ns"] != binding.period_ns:
            raise ValueError("proxy health payload cadence echo")
        if first is None:
            first = row['monotonic_ns']
        last = row['monotonic_ns']
    if interpreter is None or reader.last_ack != checkpoint:
        raise ValueError("proxy archive receipt missing")
    # Retraction precedes even the whole-row bracket (ADR-0026). A second
    # bounded archive pass avoids retaining the health history to do so.
    if first is not None:
        _retract(binding.assignment, lifetimes, first, last)
    for extent in domains:
        _bracket(binding.assignment['identity'], lifetimes, extent.begin_ns, extent.end_ns)
    previous, result = None, []
    reader = ArchiveReader(directory)
    for frame in reader.frames(through=checkpoint):
        if frame.kind != 4:
            continue
        row = loads(frame.payload)
        ref = {"file": str(directory), "archive_id": frame.source.archive_id,
               "checkpoint": frame.source.segment, "offset": frame.source.offset,
               "frame_sequence": frame.sequence, "stream": reader.stream.wire()}
        observation = {"at": row["monotonic_ns"], "errors": row["counters"],
                       "progress": row["progress"]["cqes"],
                       "unexpected_error": _proxy_unexpected_error(row),
                       "raw": row, "ref": ref}
        if previous is not None:
            for extent in domains:
                result.extend(_intervals([previous, observation], binding, lifetimes,
                                         header["pid"], header["tid"], source_flags, extent))
        previous = observation
    if reader.last_ack != checkpoint:
        raise ValueError('proxy archive receipt missing on health admission')
    return result


# `clip` is deliberately gone. It narrowed already-bound intervals after the
# fact, which cannot relax what the binding already demanded, and leaving it
# as an unused helper invites the boundary back to the wrong place. The
# boundary is `CoverageDomain`, applied before binding (ADR-0026).
