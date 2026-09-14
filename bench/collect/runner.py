#!/usr/bin/env python3
"""Owned Step 2B acquisition runner. Never dispatches itself or decides promotion.

Execution needs an explicitly supplied plan. This is orchestration software,
not Task 4 authorization. Every child is owned, every raw attempt retained.
Perf arms before proxy creation; creators are observed before measurement;
generators park on inherited pipes until roster sampling and a trace lead-in.
"""
import argparse
from functools import partial
import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time

import capture
import creator_observer
from startup_config import ReplacementSpec, sha256 as startup_sha256
from recovery import recover_from_live
from actor_health import read as read_health, decode_actor, clip
from intervals import Lifetimes
from joins import emit_joins, load_rows
from live_journal import read as read_live
from host_reference import HmacSigner, verify, _unique_object
from reference_session import prepare, request_attestation


def load(path):
    with Path(path).open("rb") as stream:
        raw = stream.read((4 << 20) + 1)
    if len(raw) > 4 << 20:
        raise ValueError("plan/artifact exceeds input bound")
    return json.loads(raw, object_pairs_hook=_unique_object)


def digest(path):
    hasher = hashlib.sha256()
    with Path(path).open("rb") as stream:
        before = os.fstat(stream.fileno())
        while block := stream.read(1 << 20):
            hasher.update(block)
        after = os.fstat(stream.fileno())
    if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns):
        raise ValueError("source changed while hashing")
    return hasher.hexdigest()


def validate(plan):
    if plan.get("schema") != "zl4-acquisition-plan" or type(plan.get("version")) is not int or plan["version"] != 1:
        raise ValueError("unsupported acquisition plan")
    for key in ("run_id", "attempt_id"):
        if not isinstance(plan.get(key), str) or not plan[key]:
            raise ValueError("explicit run/attempt identity required")
    for key in ("measure_s", "lead_s", "tail_s", "settle_s"):
        value = plan.get(key)
        if type(value) not in (float, int) or not 0 < value <= 120:
            raise ValueError("positive bounded timing required: " + key)
    if plan["lead_s"] < 1 or plan["tail_s"] < 1 or plan["settle_s"] != 5:
        raise ValueError("require >=1s trace brackets and contract 5s settle")
    if plan.get("collector_cpu") != 3:
        raise ValueError("contract collector CPU must be 3")
    actors = plan.get("actors")
    if not isinstance(actors, list) or not actors:
        raise ValueError("actor plan required")
    names = set()
    for actor in actors:
        name = actor.get("actor_id")
        if not isinstance(name, str) or not name or any(c not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-" for c in name) or name in names:
            raise ValueError("unique safe actor id required")
        names.add(name)
        role = actor.get("role")
        if role not in ("proxy", "generator", "backend"):
            raise ValueError("unknown actor role")
        if actor.get("cpu") != {"proxy": 0, "backend": 1, "generator": 2}[role]:
            raise ValueError("contract actor CPU mismatch")
        argv = actor.get("argv")
        if not isinstance(argv, list) or not argv or any(not isinstance(x, str) or not x for x in argv):
            raise ValueError("explicit argv required")
        if not isinstance(actor.get("sha256"), str) or len(actor["sha256"]) != 64:
            raise ValueError("predeclared executable hash required")
        if role == "proxy":
            if actor.get("expected_setups") != 1:
                raise ValueError("one-worker exact setup plan required; fallback is a new declaration")
            if actor.get("slots") not in (4, 8):
                raise ValueError("compiled layout required")
        if role == "generator" and actor.get("mode") == "rr":
            if not all(flag in argv for flag in ("--request-evidence", "--verify-payload", "--payload-run-id", "--generator-id", "--backend-id")):
                raise ValueError("RR requires actual v3 payload evidence")
    if sum(a["role"] == "proxy" for a in actors) != 1:
        raise ValueError("exactly one proxy worker required")
    generators = [a for a in actors if a["role"] == "generator"]
    backends = [a for a in actors if a["role"] == "backend"]
    if len(generators) < 3 or len(backends) < 2:
        raise ValueError("one slow-reader and at least two victim generators/backends required")
    if sum(a.get("mode") == "slow-reader" for a in generators) != 1 or sum(a.get("mode") == "victim" for a in generators) < 2:
        raise ValueError("contract generator roles incomplete")
    if len({a.get("backend_id") for a in generators if a.get("mode") == "victim"}) < 2:
        raise ValueError("victim backends must be independent")
    if len({a.get("listener") for a in backends}) < 2:
        raise ValueError("slow-reader and victim listeners must be distinct")
    if not all(isinstance(a.get("backend_id"), str) and isinstance(a.get("listener"), str) for a in generators + backends):
        raise ValueError("complete backend/listener assignment required")
    operation = plan.get("operation", "capture")
    if operation in ("rollback-off", "rollback-four"):
        raise ValueError("software-unimplemented: rollback operation is not accepted")
    if operation not in ("capture", "silent-peer"):
        raise ValueError("unsupported operation")
    if plan.get("requires_b6") and not plan.get("host_reference_authenticated"):
        raise ValueError("authenticated host reference required for B6 acquisition")
    if operation == "silent-peer":
        if not plan.get("host_reference_authenticated"):
            raise ValueError("authenticated host reference required for live recovery")
        required = ("replacement_executable", "replacement_executable_sha256", "replacement_config_source",
                    "replacement_config_sha256", "replacement_evidence_dir",
                    "expected_replacement_config", "expected_run_id")
        if any(key not in plan for key in required):
            raise ValueError("silent-peer replacement proof is incomplete")
        replacement_spec(plan)
    return plan


def replacement_spec(plan):
    """Validate and construct the replacement proof before any actor starts."""
    try:
        run_id = bytes.fromhex(plan["expected_run_id"])
    except (TypeError, ValueError) as exc:
        raise ValueError("expected replacement run ID must be 16-byte hex") from exc
    if len(run_id) != 16:
        raise ValueError("expected replacement run ID must be 16-byte hex")
    config_source = Path(plan["replacement_config_source"])
    expected_hash = plan["replacement_config_sha256"]
    if not isinstance(expected_hash, str) or not expected_hash.startswith("sha256:"):
        raise ValueError("replacement config hash must be sha256:<hex>")
    if startup_sha256(config_source) != expected_hash:
        raise ValueError("config source hash mismatch")
    return ReplacementSpec(Path(plan["replacement_executable"]),
                           plan["replacement_executable_sha256"], config_source,
                           expected_hash, Path(plan["replacement_evidence_dir"]),
                           plan["expected_replacement_config"], run_id)


def task_identity(pid, tid):
    root = Path("/proc")
    path = root / str(pid) / "task" / str(tid)
    before = (path / "stat").read_text()
    value = capture.stat_identity(before, tid)
    status = (path / "status").read_text()
    fields = dict(line.split(":", 1) for line in status.splitlines() if ":" in line)
    if int(fields["Pid"]) != tid or int(fields["Tgid"]) != pid:
        raise ValueError("task identity mismatch")
    after = (path / "stat").read_text()
    if capture.stat_identity(after, tid)["start_ticks"] != value["start_ticks"]:
        raise ValueError("task lifetime changed")
    view = os.stat(root / "1/ns/pid")
    return {"boot_id": (root / "sys/kernel/random/boot_id").read_text().strip(),
            "procfs_ns": {"device": view.st_dev, "inode": view.st_ino},
            "tgid": pid, "tid": tid, "start_ticks": value["start_ticks"]}


class OwnedActors:
    def __init__(self, output):
        self.output, self.children, self.streams, self.gates = Path(output), {}, [], {}

    def logs(self, actor):
        streams = [(self.output / (actor + "." + suffix)).open("xb") for suffix in ("stdout", "stderr")]
        self.streams.extend(streams)
        return streams

    def launch(self, actor):
        name, role = actor["actor_id"], actor["role"]
        argv = actor["argv"]
        if digest(argv[0]) != actor["sha256"]:
            raise ValueError("executable fingerprint mismatch: " + name)
        stdout, stderr = self.logs(name)
        if role == "proxy":
            child = creator_observer.launch(argv, expected_setups=actor["expected_setups"],
                                           evidence_dir=str(self.output),
                                           stdout_fd=stdout.fileno(), stderr_fd=stderr.fileno())
        else:
            health = str(self.output / (name + ".health"))
            args = [argv[0], "--health-journal", health]
            read_fd = write_fd = None
            try:
                if role == "generator":
                    read_fd, write_fd = os.pipe()
                    args += ["--measurement-gate-fd", str(read_fd)]
                args += argv[1:]
                child = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr,
                                         pass_fds=() if read_fd is None else (read_fd,))
                if write_fd is not None:
                    self.gates[name] = write_fd
                    write_fd = None
            finally:
                if read_fd is not None:
                    os.close(read_fd)
                if write_fd is not None:
                    os.close(write_fd)
        self.children[name] = child
        # Hash the actual exec image, not only a path used before exec.
        if digest(Path("/proc") / str(child.pid) / "exe") != actor["sha256"]:
            raise ValueError("running image mismatch: " + name)
        for task in (Path("/proc") / str(child.pid) / "task").iterdir():
            os.sched_setaffinity(int(task.name), {actor["cpu"]})
        return child

    def release_generators(self):
        for name, fd in list(self.gates.items()):
            if os.write(fd, b"G") != 1:
                raise OSError("short measurement release")
            os.close(fd)
            del self.gates[name]

    def close(self):
        errors = []
        for fd in self.gates.values():
            os.close(fd)
        self.gates.clear()
        for name, child in reversed(list(self.children.items())):
            try:
                if child.poll() is None:
                    child.kill()
                child.wait(timeout=2)
                if isinstance(child, creator_observer.Session):
                    child.close()
            except Exception as exc:
                errors.append({"actor": name, "error": repr(exc)})
        for stream in self.streams:
            try:
                stream.flush()
                os.fsync(stream.fileno())
                stream.close()
            except OSError as exc:
                errors.append({"stream": str(stream.name), "error": repr(exc)})
        return errors


def acquire(plan, output, *, host_reference_fd=None, attestor=None, verifier=None):
    validate(plan)
    replacement = replacement_spec(plan) if plan.get("operation") == "silent-peer" else None
    if sys.platform != "linux":
        raise OSError("owned acquisition requires Linux")
    output = Path(output).resolve()
    output.mkdir(mode=0o700, exist_ok=False)
    capture.sync_directory(output.parent)
    capture.durable_json(output / "acquisition-plan.json", plan)
    original_affinity = os.sched_getaffinity(0)
    owned = OwnedActors(output)
    actors = [os.getpid()]
    state = {"validation_row": False, "product_decision": "not-derived", "software_acquisition_complete": False}
    joins = reference = context = observer = None
    released = False
    proxy_spec = next(a for a in plan["actors"] if a["role"] == "proxy")
    health_paths = []

    def started():
        nonlocal joins, reference, context, observer
        for role in ("backend", "proxy", "generator"):
            for actor in (a for a in plan["actors"] if a["role"] == role):
                child = owned.launch(actor)
                actors.append(child.pid)
                if role != "proxy":
                    health_paths.append(output / (actor["actor_id"] + ".health"))
        proxy = owned.children[proxy_spec["actor_id"]]
        observer = proxy
        capture.durable_json(output / "creator-observation.json", observer.capture)
        if host_reference_fd is not None:
            if attestor is None or verifier is None:
                raise ValueError("operator attestation adapter and verifier required with namespace FD")
            tids = {a["identity"]["tid"] for a in observer.capture["attempts"]}
            if len(tids) != 1:
                raise ValueError("creator attestation needs exactly one observed creator")
            request = prepare(output, host_reference_fd=host_reference_fd, target_pid=proxy.pid,
                              target_tid=next(iter(tids)), run_id=plan["run_id"], attempt_id=plan["attempt_id"])
            reference, context = request_attestation(output, request, attestor, verifier)
        proxy.release()
        # Real byte-verified readiness, then the contract's fixed settle period.
        from recovery import verified_echo
        readiness_begin = time.monotonic_ns()
        verified_echo("127.0.0.1", plan["port"], bytes.fromhex(plan["warmup_hex"]),
                      readiness_begin + 5_000_000_000)
        capture.durable_json(output / "warmup.json", {"begin_ns": readiness_begin, "end_ns": time.monotonic_ns(),
                                                    "bytes": len(bytes.fromhex(plan["warmup_hex"]))})
        time.sleep(plan["settle_s"])
        assignments = []
        for actor in plan["actors"]:
            pid = owned.children[actor["actor_id"]].pid
            for task in sorted((Path("/proc") / str(pid) / "task").iterdir()):
                tid = int(task.name)
                os.sched_setaffinity(tid, {actor["cpu"]})
                assignments.append({"actor_id": actor["actor_id"] + ":" + str(tid),
                                    "identity": task_identity(pid, tid), "cpus": [actor["cpu"]]})
        assignments.append({"actor_id": "collector", "identity": task_identity(os.getpid(), os.getpid()), "cpus": [3]})
        begin = time.monotonic_ns() + int(plan["lead_s"] * 1e9)
        joins = {"begin_ns": begin, "end_ns": begin + int(plan["measure_s"] * 1e9), "assignments": assignments}
        capture.durable_json(output / "join-plan.json", joins)

    def sampling():
        nonlocal released
        if joins and not released and time.monotonic_ns() >= joins["begin_ns"]:
            before = time.monotonic_ns()
            owned.release_generators()
            capture.durable_json(output / "measurement-release.json", {"begin_ns": before, "end_ns": time.monotonic_ns()})
            released = True

    try:
        if not {0, 1, 2, 3}.issubset(original_affinity):
            raise ValueError("four contract CPUs unavailable to collector")
        os.sched_setaffinity(0, {3})
        report = capture.environment(output)
        if report["environment_errors"]:
            state["environment_errors"] = report["environment_errors"]
            return state
        captured = capture.record(output, report, actors, plan["lead_s"] + plan["measure_s"] + plan["tail_s"],
                                  on_started=started, on_sample=sampling)
        state["capture"] = captured
        if plan.get("operation") == "silent-peer":
            if observer is None or not released:
                raise ValueError("silent-peer recovery requires an armed live proxy")
            live_path = output / (proxy_spec["actor_id"] + ".live")
            recovery_result = recover_from_live(
                observer, live_path=live_path,
                expected_run_id=bytes.fromhex(plan["run_id"]), expected_worker=0,
                output=output / "recovery", replacement_argv=proxy_spec["argv"],
                config_identity=proxy_spec["config_identity"], port=plan["port"],
                payload=bytes.fromhex(plan["warmup_hex"]), replacement_spec=replacement)
            state["recovery"] = recovery_result.report
            if not recovery_result.report.get("recovery_observed"):
                raise ValueError("silent-peer recovery did not complete")
        state["released"] = released
        state["join_plan"] = joins
        # Consume only the files produced by this capture.  In particular, do
        # not turn a missing stream into an empty (and therefore clean) stream.
        if joins is None or not released:
            raise ValueError("measurement was not armed")
        lifetimes = Lifetimes(load_rows(output / "observations.jsonl"),
                              load_rows(output / "events.jsonl"))
        decoded_health = []
        for actor in plan["actors"]:
            if actor["role"] == "proxy":
                continue
            path = output / (actor["actor_id"] + ".health")
            if not path.exists():
                raise ValueError("missing actor health producer: " + actor["actor_id"])
            assignment = next((x for x in joins["assignments"]
                                if x["actor_id"].startswith(actor["actor_id"] + ":")), None)
            if assignment is None:
                raise ValueError("missing actor lifetime assignment")
            decoded_health.extend(clip(decode_actor(read_health(path), assignment,
                                                     plan["epoch"], lifetimes),
                                       joins["begin_ns"], joins["end_ns"]))
        proxy_path = output / (proxy_spec["actor_id"] + ".live")
        if not proxy_path.exists():
            raise ValueError("missing proxy live producer")
        proxy_assignment = next(x for x in joins["assignments"]
                                if x["actor_id"].startswith(proxy_spec["actor_id"] + ":"))
        # The live proxy wire is consumed by its strict reader; it is also the
        # A6 source passed to joins. No actor-wire decoder may parse it.
        live_result = read_live(proxy_path, output / "live-journal.bin")
        live = [live_result]
        requests = load_rows(output / "requests.jsonl")
        joined = emit_joins(output, captured, joins, health=decoded_health,
                            requests=requests, live_journal=live,
                            creator_observation=observer.capture)
        state["joins"] = joined
        blockers = joined["gaps"]
        state["software_acquisition_complete"] = bool(captured.get("complete")) and released and not blockers
    except Exception as exc:
        state["error"] = type(exc).__name__ + ": " + str(exc)
    finally:
        state["cleanup_errors"] = owned.close()
        if state["cleanup_errors"]:
            state["software_acquisition_complete"] = False
            state["error"] = "cleanup failed"
        os.sched_setaffinity(0, original_affinity)
        capture.durable_json(output / "acquisition-result.json", state)
    return state


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--host-reference-fd", type=int)
    parser.add_argument("--verifier-key", type=Path)
    parser.add_argument("--attestor", nargs="+")
    args = parser.parse_args(argv)
    verifier = HmacSigner(args.verifier_key.read_bytes()) if args.verifier_key else None
    result = acquire(load(args.plan), args.output, host_reference_fd=args.host_reference_fd,
                     attestor=args.attestor, verifier=verifier)
    print(json.dumps(result, sort_keys=True))
    return 0 if result["software_acquisition_complete"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
