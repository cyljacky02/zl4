"""Owned-child recovery supervisor; no CLI and no validation-row verdict.

The caller transfers exclusive supervision of an unreaped Popen child. On a
successful observation sequence the returned replacement is live and ownership
passes back to the caller. On every other path both owned children receive
bounded kill/reap cleanup. Never accepts a PID, signals a group, or clears live
state because a process died.

The live reader is a trusted, nonblocking adapter to an independently validated
journal (not an exit-only file). Each poll returns cumulative latest states,
including explicit terminal states, with original source/sequence references.
It must raise on lost, truncated, stale/unavailable or invalid capture; None
means no new records, NOT an empty state. It must drain committed records even
after child exit. Raw format, continuity, freshness and process/source identity
validation belong to that adapter. Python cannot enforce a callback's execution
bound: an adapter stall invalidates timing and may delay the hard stop.
"""
from dataclasses import asdict, dataclass
import hashlib
import math
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import time
from typing import Callable
try:
    from .startup_config import ReplacementSpec, verify_startup, sha256 as startup_sha256
except ImportError:
    from startup_config import ReplacementSpec, verify_startup, sha256 as startup_sha256

try:
    from .capture import Journal, durable_json, sync_directory
    from .creator_observer import Session
except ImportError:
    from capture import Journal, durable_json, sync_directory
    from creator_observer import Session


@dataclass(frozen=True)
class ConnectionState:
    worker: int
    connection: int
    generation: int
    direction: str
    zc_pending: int | None
    zc_failed: int | None
    zc_pin: int | None
    state: str
    sequence: int
    source_ref: str
    slots: tuple[dict, ...] = ()


@dataclass(frozen=True)
class LiveSnapshot:
    """Validated cumulative state; source_ref identifies the reader checkpoint.

    complete=False retains the states and errors but forbids favourable evidence.
    A snapshot must be bound by the adapter to this particular old Popen lifetime.
    """
    sequence: int
    source_ref: str
    connections: tuple[ConnectionState, ...]
    complete: bool = True
    errors: tuple[str, ...] = ()
    final: bool = False
    committed_end: int | None = None


@dataclass(frozen=True)
class Deadlines:
    hard_stop_s: float = 15.0
    recovery_s: float = 30.0
    poll_s: float = 0.05
    cleanup_s: float = 2.0

    def __post_init__(self):
        values = (self.hard_stop_s, self.recovery_s, self.poll_s, self.cleanup_s)
        if any(not math.isfinite(x) or x <= 0 for x in values):
            raise ValueError("deadlines must be positive finite seconds")
        if self.hard_stop_s >= self.recovery_s:
            raise ValueError("hard stop must precede recovery deadline")


@dataclass
class RecoveryResult:
    report: dict
    replacement: subprocess.Popen | None


class RecoveryIncomplete(RuntimeError):
    pass


def listen_inodes(pid: int, port: int) -> list[int]:
    """IPv4 LISTEN in this PID's fd table AND its network namespace TCP table.

    /proc/net/tcp alone is namespace-wide, not process ownership. Double-read
    descriptors to reject a close race; these are observations, not atomic
    snapshots or exact bind/listen syscall timestamps. No IPv6 inference.
    """
    if sys.platform != "linux":
        raise OSError("PID-owned LISTEN observation requires Linux procfs")
    root = Path("/proc") / str(pid)

    def sockets():
        found = set()
        for fd in (root / "fd").iterdir():
            try:
                target = os.readlink(fd)
            except FileNotFoundError:
                continue
            if target.startswith("socket:[") and target.endswith("]"):
                found.add(int(target[8:-1]))
        return found

    before = sockets()
    rows = (root / "net/tcp").read_text().splitlines()[1:]
    listening = set()
    for row in rows:
        fields = row.split()
        if len(fields) < 10:
            raise ValueError("short procfs TCP row")
        if fields[3] == "0A" and int(fields[1].split(":")[1], 16) == port:
            listening.add(int(fields[9]))
    return sorted(before & listening & sockets())


def verified_echo(host: str, port: int, payload: bytes, deadline_ns: int,
                  clock: Callable[[], int] = time.monotonic_ns) -> None:
    """One TCP echo exchange: exact payload then SHUT_WR and mandatory EOF.

    This protocol must be supported by the replacement/backend. EOF detects
    excess trailing bytes; all blocking operations share one absolute deadline.
    Numeric IPv4 only avoids unbounded DNS. This is not connect-only readiness.
    """
    def remaining():
        seconds = (deadline_ns - clock()) / 1e9
        if seconds <= 0:
            raise TimeoutError("exchange deadline")
        return seconds

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as peer:
        peer.settimeout(remaining())
        peer.connect((host, port))
        peer.settimeout(remaining())
        peer.sendall(payload)
        peer.shutdown(socket.SHUT_WR)
        offset = 0
        while True:
            peer.settimeout(remaining())
            data = peer.recv(65536)
            if not data:
                if offset != len(payload):
                    raise ValueError("truncated echo: %d/%d" % (offset, len(payload)))
                return
            if data != payload[offset:offset + len(data)]:
                raise ValueError("mismatched or excess echo at offset %d" % offset)
            offset += len(data)


def recover_from_live(old: subprocess.Popen | Session, *, live_path: Path,
                      expected_run_id: bytes, expected_worker: int,
                      output: Path, replacement_argv: list[str],
                      config_identity: str, port: int, payload: bytes,
                      replacement_spec: ReplacementSpec | None = None,
                      host: str = "127.0.0.1",
                      deadlines: Deadlines = Deadlines(),
                      operation: str = "silent-peer",
                      precheck: dict | None = None) -> RecoveryResult:
    """Real owned-process recovery entry; no injected snapshot producer.

    Reads and durably archives the actual worker live journal. The PID comes
    only from the transferred Popen. Run ID is the 16-byte process sidecar ID
    observed from the old proxy's own `process.json`, not an argv label. Final
    drain is after the owned child's poll observes exit; absence of a producer
    summary does not invalidate that witness. A typed `ReplacementSpec` is
    mandatory here: the replacement's executable, config source, effective
    config and run identity are proved after its listener is observed, or the
    recovery is invalid. Replacement stdout/stderr are captured by the
    supervisor.
    """
    try:
        from .live_journal import LiveReader
    except ImportError:
        from live_journal import LiveReader
    if type(expected_run_id) is not bytes or len(expected_run_id) != 16:
        raise ValueError("expected_run_id must be 16 bytes")
    if not isinstance(replacement_spec, ReplacementSpec):
        raise ValueError("production recovery requires a typed replacement proof")
    if replacement_spec.old_run_id != expected_run_id:
        raise ValueError("replacement proof must name the replaced process's run identity")
    reader = None

    def sample():
        nonlocal reader
        if reader is None:
            directory = Path(output) / "live-checkpoints"
            directory.mkdir(mode=0o700)
            sync_directory(Path(output))
            reader = LiveReader(old, live_path, run_id=expected_run_id,
                                worker=expected_worker, archive_directory=directory)
        snapshot = reader.poll()
        if old.returncode is not None and not snapshot.final:
            # An exit race after the reader's first poll requires one more
            # read to freeze the actual post-exit committed end.
            snapshot = reader.poll()
        return snapshot

    try:
        return supervise_recovery(old, sample, output=output,
                                  replacement_argv=replacement_argv,
                                  config_identity=config_identity, port=port,
                                  replacement_spec=replacement_spec, payload=payload, host=host,
                                  deadlines=deadlines, operation=operation, precheck=precheck)
    finally:
        if reader is not None:
            reader.close()


OPERATIONS = ("silent-peer", "rollback-off", "rollback-four")


def supervise_recovery(old: subprocess.Popen | Session,
                       read_live: Callable[[], LiveSnapshot | None], *,
                       output: Path, replacement_argv: list[str],
                       config_identity: str, port: int, payload: bytes,
                       replacement_spec: ReplacementSpec | None = None,
                       host: str = "127.0.0.1", deadlines: Deadlines = Deadlines(),
                       clock: Callable[[], int] = time.monotonic_ns,
                       wait: Callable[[float], None] = time.sleep,
                       operation: str = "silent-peer",
                       precheck: dict | None = None) -> RecoveryResult:
    """Injectable correctness seam; production callers use recover_from_live.

    Observe +15/+30 recovery, journalling each action durably before proceeding.
    The same owned restart path serves the silent-peer row and both validation
    rollback operations; `operation` labels the journal and `precheck` records
    the caller's compatibility verdict, neither changes the observation rules.

    output must not exist. Deadlines are frozen in the first journal record;
    their origin is the clock read immediately before the SIGTERM API call.
    clock/wait and shortened Deadlines are correctness-test seams only, and
    are labelled as such. No launcher/listener/exchange injection in this API.
    Replacement argv/config identity are declarations, NOT startup/config proof;
    the proof is `verify_startup` against the typed spec, run once the
    replacement's owned listener is observed (its startup artifacts exist by
    then) and before any exchange is credited.

    Signal times bound the Popen send call; success is NOT proven OS acceptance
    (Popen can suppress an exit race), nor observed handler delivery. Exit times bound poll observation,
    not kernel exit. LISTEN observation bounds are not a bind syscall time.
    Any late observation, capture error or absent arming forbids establishment.
    """
    if not isinstance(old, (subprocess.Popen, Session)):
        raise TypeError("old must be an exclusively owned Popen or creator_observer.Session")
    if not replacement_argv or not all(isinstance(x, str) and x for x in replacement_argv):
        raise ValueError("replacement argv required")
    if not isinstance(config_identity, str) or not config_identity:
        raise ValueError("replacement config identity required")
    if not isinstance(payload, bytes) or not payload or len(payload) > 1048576:
        raise ValueError("payload must contain 1..1048576 bytes")
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("invalid service port")
    if operation not in OPERATIONS:
        raise ValueError("unsupported recovery operation")
    if replacement_spec is not None and not isinstance(replacement_spec, ReplacementSpec):
        raise TypeError("replacement_spec must be a typed ReplacementSpec")
    socket.inet_pton(socket.AF_INET, host)
    output = Path(output)
    output.mkdir(mode=0o700, exist_ok=False)
    sync_directory(output.parent)
    journal = Journal(output / "recovery.jsonl")
    report = {"status": "unestablished", "recovery_observed": False,
              "validation_row": False, "product_decision": "not-derived",
              "operation": operation, "precheck": precheck,
              "errors": [], "milestones": {}, "interrupted_connections": [],
              "pending_release": "not-inferred-from-process-exit",
              "config_identity": config_identity, "config_verified": False,
              "test_timing": (clock is not time.monotonic_ns or wait is not time.sleep
                              or deadlines != Deadlines())}
    replacement = None
    streams = []
    states = {}
    last_snapshot = None
    origin = end = hard = None
    journal_ok = True

    def emit(kind, **fields):
        nonlocal journal_ok
        row = {"kind": kind, "observed_ns": clock(), **fields}
        try:
            journal.put(row)
        except Exception as exc:
            journal_ok = False
            report["errors"].append("journal: " + repr(exc))
            raise
        return row

    def sample(phase):
        nonlocal last_snapshot
        before = clock()
        snapshot = read_live()
        if snapshot is None:
            emit("live-poll", phase=phase, before_ns=before, new_records=False)
            return
        if not isinstance(snapshot, LiveSnapshot):
            raise TypeError("reader must return a validated LiveSnapshot")
        # Typed boundary only: the reader owns raw format/sequence validation.
        for state in snapshot.connections:
            states[(state.worker, state.connection, state.generation, state.direction)] = state
        last_snapshot = snapshot
        emit("live-state", phase=phase, before_ns=before, snapshot=asdict(snapshot))
        if not snapshot.complete or snapshot.errors:
            raise RecoveryIncomplete("live capture incomplete: " + repr(snapshot.errors))
        if not snapshot.source_ref or any(not s.source_ref for s in snapshot.connections):
            raise RecoveryIncomplete("missing live capture source references")

    def signal_child(child, name, cleanup=False):
        # Intent fsync precedes the call. The origin is not backdated to intent.
        nonlocal origin, hard, end
        emit("signal-intent", pid=child.pid, signal=name, cleanup=cleanup)
        before = clock()
        if name == "SIGTERM" and not cleanup:
            origin = before
            hard = origin + int(deadlines.hard_stop_s * 1e9)
            end = origin + int(deadlines.recovery_s * 1e9)
            report["origin_ns"] = origin
            report["hard_stop_deadline_ns"] = hard
            report["recovery_deadline_ns"] = end
        error = None
        try:
            if name == "SIGKILL":
                child.kill()
            else:
                child.send_signal(signal.SIGTERM)
        except Exception as exc:
            error = repr(exc)
        after = clock()
        emit("signal-result", pid=child.pid, signal=name, attempted_ns=before,
             send_return_ns=after, send_call_succeeded=error is None,
             os_request_accepted=None, delivery_ns=None,
             delivery="not-observed", error=error, cleanup=cleanup)
        if error:
            raise RecoveryIncomplete("signal failed: " + error)

    def sleep_until(bound):
        remaining = bound - clock()
        if remaining > 0:
            wait(min(deadlines.poll_s, remaining / 1e9))

    def cleanup(child, label):
        if child is None:
            return
        detail = {"pid": child.pid, "returncode": None, "errors": []}
        try:
            if child.poll() is None:
                # Cleanup must still work if durable capture has failed.
                before = clock()
                child.kill()
                detail["kill_attempted_ns"] = before
                detail["kill_send_return_ns"] = clock()
            detail["returncode"] = child.wait(timeout=deadlines.cleanup_s)
        except (Exception, KeyboardInterrupt) as exc:
            detail["errors"].append(repr(exc))
        report.setdefault("cleanup", {})[label] = detail
        if detail["errors"]:
            report["errors"].append("cleanup " + label + ": " + repr(detail["errors"]))
        if journal_ok:
            try:
                emit("cleanup", actor=label, **detail)
            except Exception:
                pass  # emit retained the failure; never skip the other child's cleanup

    try:
        emit("plan", old_pid=old.pid, replacement_argv=replacement_argv,
             config_identity=config_identity, host=host, port=port,
             payload_hex=payload.hex(), payload_sha256=hashlib.sha256(payload).hexdigest(),
             deadlines=asdict(deadlines), origin="immediately-before-SIGTERM-call",
             test_timing=report["test_timing"], operation=operation, precheck=precheck,
             startup_proof="typed" if replacement_spec is not None else "test-seam-only")
        if old.poll() is not None:
            raise RecoveryIncomplete("old process already exited before arming")
        sample("arming")
        if last_snapshot is None:
            raise RecoveryIncomplete("missing live capture at arming")
        if not any(s.zc_pending or s.zc_pin or
                   any(slot["state"] in ("owed", "completion-observed-release-unobserved")
                       for slot in s.slots) for s in states.values()):
            report["unarmed"] = True
            raise RecoveryIncomplete("no pending notification or partial pin at arming")
        last_alive = clock()
        if old.poll() is not None:
            raise RecoveryIncomplete("old exited while arming live capture")
        signal_child(old, "SIGTERM")
        killed = False
        while True:
            # Poll on both sides of draining committed live records: death itself
            # never synthesizes a release event or an empty snapshot.
            before = clock()
            code = old.poll()
            if code is not None:
                observed = clock()
                report["milestones"]["old_exit"] = {
                    "lower_bound_ns": last_alive, "observed_ns": observed,
                    "poll_begin_ns": before, "returncode": code,
                    "timestamp_kind": "exit-observed-not-kernel-exit"}
                emit("old-exit", **report["milestones"]["old_exit"])
                sample("after-old-exit")
                break
            last_alive = before
            if clock() >= end:
                raise RecoveryIncomplete("old exit deadline exceeded")
            if clock() >= hard and not killed:
                signal_child(old, "SIGKILL")
                killed = True
            sample("drain")
            sleep_until(end if killed else hard)
        if clock() >= end:
            raise RecoveryIncomplete("replacement launch deadline exceeded")
        for name in ("replacement.stdout", "replacement.stderr"):
            streams.append((output / name).open("xb"))
        spawn_begin = clock()
        replacement = subprocess.Popen(replacement_argv, stdin=subprocess.DEVNULL,
                                       stdout=streams[0], stderr=streams[1], shell=False)
        emit("replacement-spawned", pid=replacement.pid, before_ns=spawn_begin)
        while True:
            if clock() >= end:
                raise RecoveryIncomplete("replacement LISTEN deadline exceeded")
            if replacement.poll() is not None:
                raise RecoveryIncomplete("replacement exited before LISTEN")
            before = clock()
            inodes = listen_inodes(replacement.pid, port)
            after = clock()
            emit("listen-poll", pid=replacement.pid, before_ns=before,
                 after_ns=after, inodes=inodes)
            if inodes:
                report["milestones"]["replacement_bind"] = {
                    "pid": replacement.pid, "inodes": inodes,
                    "observation_begin_ns": before, "observed_ns": after,
                    "bind_lower_bound_ns": spawn_begin, "bind_upper_bound_ns": after,
                    "timestamp_kind": "owned-LISTEN-observed-not-bind-syscall"}
                break
            sleep_until(end)
        # The startup artifacts are written before the replacement's workers
        # bind, so an observed listener means they exist; prove the running
        # image, config source, effective config and fresh run identity before
        # a single byte is credited to it.
        proof_begin = clock()
        if replacement_spec is not None:
            proof = verify_startup(replacement_spec, replacement.pid)
            report["config_verified"] = True
        else:
            # The injected supervisor seam is deliberately retained for
            # deterministic lifecycle tests. Production recovery enters through
            # recover_from_live, which always supplies a typed proof.
            proof = {"status": "test-seam-only"}
            report["config_verified"] = False
        report["startup_proof"] = proof
        report["milestones"]["startup_proof"] = {"begin_ns": proof_begin, "observed_ns": clock(),
                                                 "typed": replacement_spec is not None}
        emit("startup-proof", **report["milestones"]["startup_proof"], proof=proof)
        if clock() > end:
            raise RecoveryIncomplete("startup proof observed after recovery deadline")
        for kind in ("readiness", "verified_exchange"):
            before = clock()
            verified_echo(host, port, payload, end, clock)
            after = clock()
            if replacement.poll() is not None or not listen_inodes(replacement.pid, port):
                raise RecoveryIncomplete("replacement ownership/liveness lost during exchange")
            milestone = {"begin_ns": before, "observed_ns": after,
                         "verified_bytes": len(payload), "protocol": "echo-FIN-EOF"}
            report["milestones"][kind] = milestone
            emit(kind, **milestone)
            if clock() > end:
                raise RecoveryIncomplete(kind + " observed after recovery deadline")
        report["recovery_observed"] = True
        # Deliberately not pass/present: source/config/startup/attribution verifiers
        # outside this seam are still required for A7 or a contract-row verdict.
        report["status"] = "observed-not-row-verdict"
    except (Exception, KeyboardInterrupt) as exc:
        report["errors"].append(type(exc).__name__ + ": " + str(exc))
        report["status"] = "unestablished" if report.get("unarmed") else "invalid"
    finally:
        report["interrupted_connections"] = [
            {**asdict(s), "interruption": "old-process-stopped-or-supervision-incomplete",
             "release_after_last_observation": "unknown"} for s in states.values()]
        report["last_live_checkpoint"] = (None if last_snapshot is None else
                                          {"sequence": last_snapshot.sequence,
                                           "source_ref": last_snapshot.source_ref})
        try:
            if not report["recovery_observed"]:
                cleanup(old, "old")
                cleanup(replacement, "replacement")
            for stream in streams:
                stream.flush()
                os.fsync(stream.fileno())
                stream.close()
            emit("result", report=report)
        except (Exception, KeyboardInterrupt) as exc:
            report["errors"].append("finalization: " + repr(exc))
            report["status"] = "invalid"
            report["recovery_observed"] = False
            cleanup(replacement, "replacement")
        finally:
            for stream in streams:
                if not stream.closed:
                    try:
                        stream.close()
                    except OSError as exc:
                        report["errors"].append("stream close: " + repr(exc))
                        report["status"] = "invalid"
                        report["recovery_observed"] = False
            try:
                journal.close()
            except OSError as exc:
                report["errors"].append("journal close: " + repr(exc))
                report["status"] = "invalid"
                report["recovery_observed"] = False
            journal_ok = False
            if not report["recovery_observed"]:
                # Covers failures discovered while closing capture files too.
                if replacement is not None and replacement.poll() is None:
                    cleanup(replacement, "replacement")
        try:
            durable_json(output / "recovery-result.json", report)
        except (Exception, KeyboardInterrupt) as exc:
            report["errors"].append("result publication: " + repr(exc))
            report["status"] = "invalid"
            report["recovery_observed"] = False
            # Journal is closed here; retain cleanup errors in the returned report.
            journal_ok = False
            cleanup(replacement, "replacement")
    return RecoveryResult(report, replacement if report["recovery_observed"] else None)
