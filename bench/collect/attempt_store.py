"""Owned bridge to the canonical Issue 77 A7 store (`bench/validation_cli.zig`).

This module assembles the typed artifact values that `bench/validation_manifest.zig`
declares (run, manifest, arming, milestone, artifact reference) with exactly
their field names, and hands each one as JSON to the fingerprinted CLI. The
CLI parses every input strictly (unknown fields, missing fields and wrong
identities are refused), then publishes through `bench/validation_store.zig`.
Nothing here derives a verdict, marks evidence present, or computes a digest
the store would otherwise compute: row identities come from `declare-rows`,
raw hashes from `collect-raw`, and the classification from `classify`.
Reason codes are referenced by their registry text only; the store decides
what each one means.
"""
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import time

SCHEMA_RUN = "zl4-validation-run"
SCHEMA_MANIFEST = "zl4-validation-attempt-manifest"
SCHEMA_ARMING = "zl4-validation-attempt-arming"
SCHEMA_MILESTONE = "zl4-validation-attempt-milestone"
SCHEMA_RESULT = "zl4-validation-attempt-result"
SCHEMA_VERSION = 1
REASON_REGISTRY_VERSION = 2
PRODUCT_DECISION = "not-derived-by-a7"
MILESTONES = ("declared", "armed", "started", "stopped", "collected", "aborted")
EVIDENCE_KEYS = ("a8.payload_verification", "a1.opcode_identity", "a2.charged_pages", "a3.fin_eof",
                 "a4.transition_refcount", "a5.cpu_attribution", "a5.component_health",
                 "a6.hardstop_history", "b6.creator_attestation", "b7.kernel_source_identity")
CLOCK_DOMAINS = ("monotonic", "boottime", "realtime", "none")
ARTIFACT_ROLES = ("evidence", "proxy_process_provenance")
IDENTITY_KINDS = ("payload_run_id", "proxy_process_run_id", "collector_instance")
BINARY_KINDS = ("proxy", "bench", "backend", "collector", "other")
TOOLCHAIN_FIELDS = ("zig_version", "zig_binary_sha256", "target", "optimize", "evidence_events",
                    "base_build_options")
BINARY_FIELDS = ("role", "kind", "sha256", "source_commit", "dirty", "toolchain", "experimental_zc_slots")
DETAIL_FIELDS = ("path", "evidence_key", "field", "collector", "actor_id", "artifact", "expected",
                 "actual", "count")
# Registry texts a harness may cite as an abort cause. The store rejects any
# code whose class is not invalid/unestablished; this list only spares a
# round trip for typos.
# Registry version 2's three additions -- evidence.admission_refused,
# evidence.analyzer_limit and evidence.retained_incomplete -- are deliberately
# absent. All three are verdicts the offline analyzer reaches by running a
# verifier over the frozen raw set, which happens after the harness has
# finished; a harness aborting a live attempt cannot have observed one, so
# citing one as its abort cause would be a claim it is not in a position to
# make.
ABORT_CODES = ("zl4.issue77.harness.preflight_failed", "zl4.issue77.harness.collector_not_armed",
               "zl4.issue77.harness.evidence_not_armed", "zl4.issue77.harness.verifier_not_armed",
               "zl4.issue77.harness.affinity_failed", "zl4.issue77.harness.insufficient_exclusive_cpus",
               "zl4.issue77.harness.required_config_wrong", "zl4.issue77.harness.operator_abort",
               "zl4.issue77.harness.wide_stall", "zl4.issue77.arming.probe_unavailable",
               "zl4.issue77.provenance.creator_attestation_unavailable",
               "zl4.issue77.provenance.kernel_source_identity_unavailable",
               "zl4.issue77.provenance.missing_field")
HEX32 = re.compile(r"[0-9a-f]{32}")
HEX40 = re.compile(r"[0-9a-f]{40}")
HEX64 = re.compile(r"[0-9a-f]{64}")
ROW_ID = re.compile(r"r[0-9]{6}-[0-9a-f]{16}")
RAW_NAME = re.compile(r"[A-Za-z0-9._\-]{1,200}")


class StoreError(RuntimeError):
    def __init__(self, command, code, stderr):
        super().__init__("validation store %s failed (%d): %s" % (command, code, stderr.strip()))
        self.command, self.code, self.stderr = command, code, stderr


class StoreExists(StoreError):
    pass


def sha256_file(path):
    hasher = hashlib.sha256()
    with Path(path).open("rb") as stream:
        before = os.fstat(stream.fileno())
        while block := stream.read(1 << 20):
            hasher.update(block)
        after = os.fstat(stream.fileno())
    if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns):
        raise ValueError("file changed while hashing")
    return hasher.hexdigest()


def _text(value, name, pattern=None):
    if not isinstance(value, str) or not value:
        raise ValueError("non-empty string required: " + name)
    if pattern is not None and not pattern.fullmatch(value):
        raise ValueError("malformed " + name)
    return value


def _int(value, name, *, minimum=0):
    if type(value) is not int or value < minimum:
        raise ValueError("exact integer required: " + name)
    return value


@dataclass(frozen=True)
class AttemptId:
    run_id: str
    row_id: str
    attempt_no: int

    def __post_init__(self):
        _text(self.run_id, "run_id", HEX32)
        _text(self.row_id, "row_id", ROW_ID)
        _int(self.attempt_no, "attempt_no", minimum=1)

    def as_dict(self):
        return {"run_id": self.run_id, "row_id": self.row_id, "attempt_no": self.attempt_no}

    def render(self):
        return "%s/%s/%d" % (self.run_id, self.row_id, self.attempt_no)


# ---------------------------------------------------------------------------
# typed value builders (field names and order follow validation_manifest.zig)
# ---------------------------------------------------------------------------

def clock_anchor():
    """Realtime, MONOTONIC and BOOTTIME read back to back; MONOTONIC joins."""
    if not hasattr(time, "CLOCK_BOOTTIME"):
        raise OSError("CLOCK_BOOTTIME is required for a milestone anchor")
    return {"realtime_ns": time.clock_gettime_ns(time.CLOCK_REALTIME),
            "monotonic_ns": time.monotonic_ns(),
            "boottime_ns": time.clock_gettime_ns(time.CLOCK_BOOTTIME)}


def _anchor(clock):
    anchor = clock() if callable(clock) else clock
    if set(anchor) != {"realtime_ns", "monotonic_ns", "boottime_ns"}:
        raise ValueError("clock anchor requires realtime, monotonic and boottime")
    for key in anchor:
        _int(anchor[key], key)
    return anchor


def abort_record(code, **detail):
    _text(code, "abort code")
    if code not in ABORT_CODES:
        raise ValueError("not a causal abort code the harness may cite: " + code)
    unknown = set(detail) - set(DETAIL_FIELDS)
    if unknown:
        raise ValueError("unknown reason detail fields: " + ",".join(sorted(unknown)))
    record = {key: None for key in DETAIL_FIELDS}
    for key, value in detail.items():
        if value is None:
            continue
        if key == "count":
            record[key] = _int(value, "count")
        elif key == "evidence_key":
            if value not in EVIDENCE_KEYS:
                raise ValueError("unknown evidence key: " + str(value))
            record[key] = value
        else:
            record[key] = _text(value, key)
    return {"code": code, "detail": record}


def milestone(attempt, kind, seq, clock, *, detail=None, raw_artifacts=None, abort=None):
    if kind not in MILESTONES:
        raise ValueError("unknown milestone kind")
    if (raw_artifacts is not None) != (kind == "collected"):
        raise ValueError("raw artifacts belong to collected only")
    if (abort is not None) != (kind == "aborted"):
        raise ValueError("an abort record belongs to aborted only")
    if detail is not None:
        _text(detail, "detail")
    anchor = _anchor(clock)
    return {"schema": SCHEMA_MILESTONE, "schema_version": SCHEMA_VERSION,
            "attempt": attempt.as_dict(), "milestone": kind, "seq": _int(seq, "seq"),
            "monotonic_ns": anchor["monotonic_ns"], "realtime_ns": anchor["realtime_ns"],
            "boottime_ns": anchor["boottime_ns"], "detail": detail,
            "raw_artifacts": None if raw_artifacts is None else list(raw_artifacts),
            "abort": abort}


def artifact_ref(path, size, sha256, producer, subjects, clock_domain, role, evidence_keys):
    _text(path, "artifact path")
    if not path.startswith("raw/") or "/" in path[4:] or not RAW_NAME.fullmatch(path[4:]) or path.endswith(".tmp"):
        raise ValueError("artifact path must be raw/<name>")
    if clock_domain not in CLOCK_DOMAINS or role not in ARTIFACT_ROLES:
        raise ValueError("unknown artifact clock domain or role")
    subjects = list(subjects)
    if not subjects or any(not isinstance(s, str) or not s for s in subjects):
        raise ValueError("artifact subjects required")
    keys = list(evidence_keys)
    if any(k not in EVIDENCE_KEYS for k in keys) or len(set(keys)) != len(keys):
        raise ValueError("artifact evidence keys must be known and unique")
    if role != "evidence" and keys:
        raise ValueError("provenance artifacts carry no evidence keys")
    return {"path": path, "bytes": _int(size, "bytes"), "sha256": _text(sha256, "sha256", HEX64),
            "producer_actor_id": _text(producer, "producer"), "subject_actor_ids": subjects,
            "clock_domain": clock_domain, "role": role, "evidence_keys": keys}


def raw_name(relative):
    """Flatten a runner output path into one raw artifact name."""
    text = str(relative).replace("\\", "/").strip("/")
    if not text:
        raise ValueError("empty raw name")
    name = text.replace("/", "__")
    if not RAW_NAME.fullmatch(name) or name in (".", "..") or name.endswith(".tmp"):
        raise ValueError("raw artifact name not representable: " + text)
    return name


def toolchain(value):
    if not isinstance(value, dict) or set(value) != set(TOOLCHAIN_FIELDS):
        raise ValueError("toolchain fingerprint must declare exactly its fields")
    _text(value["zig_version"], "zig_version")
    _text(value["zig_binary_sha256"], "zig_binary_sha256", HEX64)
    _text(value["target"], "target")
    if value["optimize"] not in ("Debug", "ReleaseSafe", "ReleaseFast", "ReleaseSmall"):
        raise ValueError("unknown optimize mode")
    _int(value["evidence_events"], "evidence_events", minimum=1)
    options = value["base_build_options"]
    if not isinstance(options, list) or any(not isinstance(o, str) or not o for o in options):
        raise ValueError("base build options must be strings")
    return {key: value[key] for key in TOOLCHAIN_FIELDS}


def observed_binary(declared, sha256):
    """A declared build record with the sha256 replaced by the observed hash."""
    if not isinstance(declared, dict) or not set(BINARY_FIELDS) <= set(declared):
        raise ValueError("declared binary must carry every ObservedBinary field")
    if declared["kind"] not in BINARY_KINDS:
        raise ValueError("unknown binary kind")
    slots = declared["experimental_zc_slots"]
    if declared["kind"] == "proxy":
        if slots not in (4, 8):
            raise ValueError("proxy binary requires its compiled slot layout")
    elif slots is not None:
        raise ValueError("only proxy binaries carry a slot layout")
    if type(declared["dirty"]) is not bool:
        raise ValueError("dirty must be a boolean")
    return {"role": _text(declared["role"], "role"), "kind": declared["kind"],
            "sha256": _text(sha256, "sha256", HEX64),
            "source_commit": _text(declared["source_commit"], "source_commit", HEX40),
            "dirty": declared["dirty"], "toolchain": toolchain(declared["toolchain"]),
            "experimental_zc_slots": slots}


def identity(actor_id, role, kind, origin, value):
    if kind not in IDENTITY_KINDS or origin not in ("assigned", "observed"):
        raise ValueError("unknown identity kind or origin")
    if kind == "payload_run_id" or kind == "proxy_process_run_id":
        _text(value, "identity value", HEX32)
    return {"actor_id": _text(actor_id, "actor_id"), "role": _text(role, "role"),
            "kind": kind, "origin": origin, "value": _text(value, "identity value")}


def observed_executable(pid, binary_role, kind, sha256):
    """The image an actor was observed running, hashed from its own live process.

    `observed_from` is derived from the pid the collector hashed, so a record
    can only ever claim that actor's own process image. An argv pathname, a
    role naming convention or a declared build record is not this evidence.
    """
    if kind not in BINARY_KINDS:
        raise ValueError("unknown binary kind")
    return {"binary_role": _text(binary_role, "binary_role"), "kind": kind,
            "sha256": _text(sha256, "sha256", HEX64),
            "observed_from": "/proc/%d/exe" % _int(pid, "pid", minimum=1)}


def actor_record(actor_id, role, pid, tids, affinity_effective, argv, actor_identity, executable=None):
    tids = list(tids)
    if pid is not None:
        _int(pid, "pid", minimum=1)
    for tid in tids:
        _int(tid, "tid", minimum=1)
    if not isinstance(argv, list) or not argv or any(not isinstance(a, str) for a in argv):
        raise ValueError("actor argv required")
    if affinity_effective is not None:
        _text(affinity_effective, "affinity")
    if executable is not None:
        if set(executable) != {"binary_role", "kind", "sha256", "observed_from"}:
            raise ValueError("observed executable must carry exactly its fields")
        if executable["observed_from"] != "/proc/%s/exe" % pid:
            raise ValueError("observed executable must come from this actor's own process image")
    return {"actor_id": _text(actor_id, "actor_id"), "role": _text(role, "role"), "pid": pid,
            "tids": tids, "affinity_effective": affinity_effective, "argv": list(argv),
            "identity": actor_identity, "executable": executable}


def affinity_text(cpus):
    """Kernel-style CPU list: sorted ranges joined by commas."""
    cpus = sorted(set(_int(c, "cpu") for c in cpus))
    if not cpus:
        raise ValueError("empty affinity")
    parts, start, prev = [], cpus[0], cpus[0]
    for cpu in cpus[1:] + [None]:
        if cpu is not None and cpu == prev + 1:
            prev = cpu
            continue
        parts.append(str(start) if start == prev else "%d-%d" % (start, prev))
        if cpu is not None:
            start = prev = cpu
    return ",".join(parts)


def host_record(root=Path("/proc"), sysfs=Path("/sys")):
    """Host provenance read from procfs/sysfs; absent optional facts stay null."""
    cpuinfo = (root / "cpuinfo").read_text()
    models = {line.split(":", 1)[1].strip() for line in cpuinfo.splitlines() if line.startswith("model name")}
    cmdline = (root / "cmdline").read_text().strip()
    flags = [word for word in cmdline.split() if word.split("=", 1)[0] in ("isolcpus", "nohz_full", "rcu_nocbs")]
    irq = root / "irq/default_smp_affinity"
    return {"hostname": socket.gethostname(),
            "boot_id": (root / "sys/kernel/random/boot_id").read_text().strip(),
            "nproc": _int(os.cpu_count(), "nproc", minimum=1),
            "cpu_model": ";".join(sorted(models)) if models else "unknown",
            "online_cpus": (sysfs / "devices/system/cpu/online").read_text().strip(),
            "irq_housekeeping_placement": ("default_smp_affinity=" + irq.read_text().strip()) if irq.exists() else None,
            "isolation_flags": " ".join(flags) if flags else None}


def arming(attempt, binaries, host, actors, effective_config, warmup_byte_verified, settle_s, clock):
    if type(warmup_byte_verified) is not bool:
        raise ValueError("warmup_byte_verified must be a boolean")
    return {"schema": SCHEMA_ARMING, "schema_version": SCHEMA_VERSION, "attempt": attempt.as_dict(),
            "binaries": list(binaries), "host": dict(host), "actors": list(actors),
            "effective_config": dict(effective_config), "warmup_byte_verified": warmup_byte_verified,
            "settle_s": _int(settle_s, "settle_s"), "clock": _anchor(clock)}


def manifest(attempt, row, assigned_identities, supersession=None):
    """An attempt manifest from a `declare-rows` entry; digests come from it."""
    if not isinstance(row, dict) or set(row) != {"row_ordinal", "row_id", "row_spec_sha256", "row_slug", "row_spec"}:
        raise ValueError("row entry must come from declare-rows")
    if row["row_id"] != attempt.row_id:
        raise ValueError("attempt names a different row")
    if (supersession is None) != (attempt.attempt_no == 1):
        raise ValueError("supersession is present exactly for repair attempts")
    return {"schema": SCHEMA_MANIFEST, "schema_version": SCHEMA_VERSION,
            "reason_registry_version": REASON_REGISTRY_VERSION, "attempt": attempt.as_dict(),
            "row_ordinal": _int(row["row_ordinal"], "row_ordinal"),
            "row_spec_sha256": _text(row["row_spec_sha256"], "row_spec_sha256", HEX64),
            "row_spec": row["row_spec"], "supersession": supersession,
            "assigned_identities": list(assigned_identities)}


def run_document(run_id, cohort, kernel_cells, rows):
    _text(run_id, "run_id", HEX32)
    if not isinstance(cohort, dict) or not isinstance(kernel_cells, list) or not isinstance(rows, list):
        raise ValueError("run cohort, kernel cells and rows required")
    cohort = dict(cohort)
    cohort.setdefault("contender_build_delta", "experimental_zc_slots")
    return {"schema": SCHEMA_RUN, "schema_version": SCHEMA_VERSION,
            "reason_registry_version": REASON_REGISTRY_VERSION, "run_id": run_id,
            "cohort": cohort, "kernel_cells": list(kernel_cells), "rows": list(rows)}


def rr_evidence_block(text):
    """The producer's own version-3 export: from its header line through its
    summary line, byte for byte. None when the stream holds no export."""
    lines = text.split("\n")
    starts = [i for i, line in enumerate(lines) if line.startswith("rr-request-evidence ")]
    ends = [i for i, line in enumerate(lines) if line.startswith("rr-request-summary ")]
    if len(starts) != 1 or len(ends) != 1 or ends[0] <= starts[0]:
        return None
    return "\n".join(lines[starts[0]:ends[0] + 1]) + "\n"


# ---------------------------------------------------------------------------
# the fingerprinted CLI
# ---------------------------------------------------------------------------

class StoreCli:
    """Runs the Zig bridge; every input crosses as a JSON file it parses strictly."""

    def __init__(self, executable, sha256, scratch, *, run=subprocess.run, timeout_s=600):
        self.executable = Path(executable)
        expected = _text(sha256, "cli sha256", HEX64)
        actual = sha256_file(self.executable)
        if actual != expected:
            raise ValueError("validation CLI fingerprint mismatch")
        self.sha256 = actual
        self.scratch = Path(scratch)
        self.scratch.mkdir(mode=0o700, exist_ok=False)
        self._run, self.timeout_s, self.count = run, timeout_s, 0

    def _input(self, label, value):
        self.count += 1
        path = self.scratch / ("%04d-%s.json" % (self.count, label))
        with path.open("x", encoding="utf-8") as stream:
            json.dump(value, stream, separators=(",", ":"), allow_nan=False)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        return path

    def _invoke(self, command, *args):
        argv = [str(self.executable), command, *[str(a) for a in args]]
        proc = self._run(argv, stdin=subprocess.DEVNULL, capture_output=True, timeout=self.timeout_s)
        stderr = proc.stderr.decode("utf-8", "replace") if isinstance(proc.stderr, bytes) else (proc.stderr or "")
        if proc.returncode == 3:
            raise StoreExists(command, proc.returncode, stderr)
        if proc.returncode != 0:
            raise StoreError(command, proc.returncode, stderr)
        return proc.stdout if isinstance(proc.stdout, bytes) else proc.stdout.encode("utf-8")

    @staticmethod
    def _json(payload):
        return json.loads(payload.decode("utf-8"))

    def declare_rows(self, specs):
        if not isinstance(specs, list) or not specs:
            raise ValueError("row specifications required")
        rows = self._json(self._invoke("declare-rows", self._input("row-specs", specs)))
        if not isinstance(rows, list) or len(rows) != len(specs):
            raise StoreError("declare-rows", 0, "row entry count disagrees with specifications")
        return rows

    def create_run(self, root, run):
        try:
            self._invoke("create-run", root, self._input("run", run))
        except StoreExists:
            return False
        return True

    def declare_attempt(self, root, run_id, manifest_value):
        self._invoke("declare-attempt", root, run_id, self._input("manifest", manifest_value))

    def publish_arming(self, root, attempt, arming_value):
        self._invoke("publish-arming", root, attempt.run_id, attempt.row_id, attempt.attempt_no,
                     self._input("arming", arming_value))

    def milestone(self, root, attempt, milestone_value):
        self._invoke("milestone", root, attempt.run_id, attempt.row_id, attempt.attempt_no,
                     self._input("milestone-" + milestone_value["milestone"], milestone_value))

    def raw_import(self, root, attempt, name, source):
        if not RAW_NAME.fullmatch(name) or name.endswith(".tmp"):
            raise ValueError("invalid raw artifact name")
        reply = self._json(self._invoke("raw-import", root, attempt.run_id, attempt.row_id,
                                        attempt.attempt_no, name, Path(source).resolve()))
        return _int(reply.get("imported"), "imported")

    def collect_raw(self, root, attempt):
        files = self._json(self._invoke("collect-raw", root, attempt.run_id, attempt.row_id, attempt.attempt_no))
        if not isinstance(files, list):
            raise StoreError("collect-raw", 0, "listing is not an array")
        for entry in files:
            if set(entry) != {"name", "bytes", "sha256"}:
                raise StoreError("collect-raw", 0, "unexpected listing shape")
        return files

    def classify(self, root, attempt, analyzer_source_commit):
        _text(analyzer_source_commit, "analyzer source commit", HEX40)
        result = self._json(self._invoke("classify", root, attempt.run_id, attempt.row_id,
                                         attempt.attempt_no, analyzer_source_commit))
        if result.get("schema") != SCHEMA_RESULT or result.get("product_decision") != PRODUCT_DECISION:
            raise StoreError("classify", 0, "result is not a canonical A7 result")
        return result

    def read(self, root, attempt):
        return self._json(self._invoke("read", root, attempt.run_id, attempt.row_id, attempt.attempt_no))


class AttemptSession:
    """One attempt's lifecycle against the store, in milestone order.

    The session owns the sequence counter and refuses milestones after a
    terminal one; the store independently enforces the same rules.
    """

    def __init__(self, cli, root, attempt, *, clock=clock_anchor):
        self.cli, self.root, self.attempt, self.clock = cli, Path(root), attempt, clock
        self.seq, self.terminal, self.history = 0, None, []

    def _milestone(self, kind, **fields):
        if self.terminal is not None:
            raise RuntimeError("attempt already terminal: " + self.terminal)
        value = milestone(self.attempt, kind, self.seq, self.clock, **fields)
        self.cli.milestone(self.root, self.attempt, value)
        self.seq += 1
        self.history.append(kind)
        if kind in ("collected", "aborted"):
            self.terminal = kind
        return value

    def declared(self, detail=None):
        return self._milestone("declared", detail=detail)

    def armed(self, arming_value):
        self.cli.publish_arming(self.root, self.attempt, arming_value)
        return self._milestone("armed")

    def started(self, detail=None):
        return self._milestone("started", detail=detail)

    def stopped(self, detail=None):
        return self._milestone("stopped", detail=detail)

    def collected(self, refs):
        return self._milestone("collected", raw_artifacts=list(refs))

    def abort(self, code, detail_text, **detail):
        """Terminate with a causal code; returns False if already terminal."""
        if self.terminal is not None:
            return False
        self._milestone("aborted", detail=detail_text, abort=abort_record(code, **detail))
        return True

    def classify(self, analyzer_source_commit):
        if self.terminal is None:
            raise RuntimeError("classification requires a terminal attempt")
        return self.cli.classify(self.root, self.attempt, analyzer_source_commit)
