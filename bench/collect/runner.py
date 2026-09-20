#!/usr/bin/env python3
"""Owned Step 2B acquisition runner. Never dispatches itself or decides promotion.

Execution needs an explicitly supplied plan. This is orchestration software,
not Task 4 authorization. Every child is owned, every raw attempt retained.
Perf arms before proxy creation; creators are observed before measurement;
generators park on inherited pipes until roster sampling and a trace lead-in.

Every acquisition is one canonical A7 attempt: the plan carries the typed row
specifications and run cohort verbatim, the fingerprinted `zl4-validation`
CLI (`bench/validation_cli.zig`) derives every identity, freezes the raw set
and classifies it with the production verifiers. The runner publishes
milestones and observations; it never writes a verdict. Missing or
unverifiable evidence therefore classifies as the store's own invalid or
unestablished reasons, never as a favourable result.

`silent-peer`, `rollback-off` and `rollback-four` use the owned recovery
supervisor while the row's pending notification or partial pin is armed. The
rollback rules are validation-runner acceptance for the row (same binary with
a changed configuration; or the accepted four-slot artifact with the same
configuration) and say nothing about production defaults or pending pins.
"""
import argparse
from functools import partial
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import subprocess
import sys
import threading
import time

import capture
import creator_observer
import attempt_store
from attempt_runtime import AttemptEnvelope, NAMESPACE_FD, run_contained
from producer_scope import ProducerScope, ScopeCleanupError
from replacement_launcher import ReplacementLauncher
from reader_barrier import ReaderBarrier, decode as decode_pause, check_admissions
from incarnations import IncarnationLedger, validate_component
from incarnation_join import join_proxy_incarnations
from acquisition_evidence import AcquisitionEvidence, final_checkpoint, archived_startup
from attempt_store import AttemptId, AttemptSession, StoreCli, StoreError
from startup_config import (ReplacementSpec, effective_view, a7_config, run_id_bytes,
                            check_rollback_compatibility, verify_startup, sha256 as startup_sha256,
                            ROLLBACK_OPERATIONS)
from recovery import recover_from_archive, verified_echo, Deadlines
from actor_health import (read as read_health, decode_actor, decode_proxy, decode_proxy_archive, producer_task,
                          cadence_budget, CoverageDomain, ProducerBinding,
                          CADENCE_SHARE, JOURNAL_BYTES, proxy_journal_bytes)
import collector_health
from intervals import Lifetimes
from joins import CADENCED_KINDS, HEALTH_PRODUCERS, emit_joins, load_rows
from live_journal import read as read_live, lifecycle as live_lifecycle
from host_reference import HmacSigner, verify as verify_reference, _unique_object
from reference_session import prepare, request_attestation
from rr_source import rr_requests

PLAN_SCHEMA = "zl4-acquisition-plan"
PLAN_VERSION = 7
OPERATIONS = ("capture", "silent-peer") + ROLLBACK_OPERATIONS
RECOVERY_OPERATIONS = ("silent-peer",) + ROLLBACK_OPERATIONS
WORKLOAD_FOR_OPERATION = {"silent-peer": "silent_peer", "rollback-off": "rollback", "rollback-four": "rollback"}
CONTRACT_CPUS = {"proxy": 0, "backend": 1, "generator": 2}
# Every component kind the contract's section 5 names owes health, so every one
# of them must carry a precommitted responsiveness deadline in the plan. No
# default is supplied: no measurement of an actor's publication interval
# exists, and inventing one here would be the harness deciding an acceptance
# criterion for itself (ADR-0027). The kinds are read off the producer table
# rather than restated, so the two cannot drift apart.
COMPONENT_KINDS = tuple(HEALTH_PRODUCERS)
# Where each kind's producer writes, given the component's actor id. Beside
# the producer table so the pair cannot drift, and so the arming roster states
# neither literal twice.
HEALTH_SOURCES = {"proxy": lambda _actor: "live-journal.bin",
                  "generator": lambda actor: actor + ".health",
                  "backend": lambda actor: actor + ".health",
                  "collector": lambda _actor: "collector-health-source.jsonl"}
CONTRACT_PLACEMENT = {"proxy_cpu": 0, "backend_cpu": 1, "generator_cpu": 2, "collector_cpu": 3}
RUNNER_SUMMARY = "acquisition-result.json"
A7_INPUTS = "a7-inputs"
LIVE_WORKER = 0
REPLACEMENT_SUFFIX = "-replacement"
SAFE = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-")
# Stems of the runner's own output files; an actor may not be attributed the
# collector's or the proxy's files by sharing a stem with them.
RESERVED_ACTOR_IDS = {"collector", "archive", "recovery-broker", "perf", "recovery", "replacement-evidence", "process", "effective-config",
                      "creator-gate", "creator-observation", "acquisition-plan", "acquisition-result", "attempt-envelope",
                      'incarnation-ledger', 'incarnation-applicability', 'producer-retirement', 'reader-paused',
                      "join-plan", "warmup", "measurement-release", "environment", "command", "record",
                      "observations", "events", "setup-attempts", "decode", "script", "dump", "capture",
                      "live-journal", "runner-gaps", "recovery-precheck", "arming-observed",
                      "collector-health-source", "health-source", "creator-source", "request-source",
                      "cpu-intervals", "health-intervals", "creator-joins", "gaps", "request-joins",
                      "host-topology", "host-reference-request", "host-reference-response",
                      "reference-context", "host-reference", "attestor",
                      "replacement-startup", "replacement-release", "replacement-reference"}
RESERVED_ACTOR_PREFIXES = ("worker-", "rr-source-", "live-", "stream-")
HEX = set("0123456789abcdef")
# Runner-side timeline artifacts carry CLOCK_MONOTONIC nanoseconds.
MONOTONIC_SUFFIXES = (".jsonl", ".health", ".live", ".stream", ".bin", ".final.json")


class Blocker(Exception):
    """A harness-side failure with its causal A7 abort code."""

    def __init__(self, code, message, **detail):
        super().__init__(message)
        self.code, self.detail = code, detail


class GeneratorReleaseError(RuntimeError):
    """Partial control-write observations, not proof a generator admitted work."""
    def __init__(self, records):
        self.records = records
        super().__init__('generator gate release failed: ' + repr(records))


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


def _hex(value, length, name):
    if not isinstance(value, str) or len(value) != length or any(c not in HEX for c in value):
        raise ValueError("%s must be %d lowercase hex digits" % (name, length))
    return value


def _flag_value(argv, flag):
    if argv.count(flag) != 1:
        raise ValueError("argv must carry exactly one " + flag)
    index = argv.index(flag)
    if index + 1 >= len(argv):
        raise ValueError(flag + " requires a value")
    return argv[index + 1]


def rr_parameters(row_spec):
    """The row's RR parameters, whichever workload reuses RR; None if none does."""
    workload = row_spec["shape"]["workload"]
    (tag, params), = workload.items()
    if tag == "rr":
        return params
    if tag == "mixed":
        return params["victims"]
    if tag == "exhaustion":
        return params["mixed"]["victims"]
    if tag in ("rst", "timeout", "silent_peer", "rollback"):
        return params["background"]
    return None


def slow_reader_parameters(row_spec):
    """The row's slow-reader parameters, whichever workload declares them."""
    workload = row_spec["shape"]["workload"]
    (tag, params), = workload.items()
    if tag == "mixed":
        return params.get("slow_readers")
    if tag == "exhaustion":
        return params["mixed"].get("slow_readers")
    return None


def rr_generator_ids(row_spec):
    """The row's precommitted RR generator actor keys, whichever workload reuses RR."""
    (tag, _), = row_spec["shape"]["workload"].items()
    rr = rr_parameters(row_spec)
    return tag, (list(rr["generator_actor_ids"]) if rr else [])


def validate(plan):
    """Pure structural validation; no file is read here."""
    if plan.get("schema") != PLAN_SCHEMA or type(plan.get("version")) is not int or plan["version"] != PLAN_VERSION:
        raise ValueError("unsupported acquisition plan")
    budget = plan.get('attempt_budget_ns')
    if type(budget) is not int or not 0 < budget <= 2**64 - 1:
        raise ValueError('positive u64 complete attempt budget required')
    for key in ("measure_s", "lead_s", "tail_s", "settle_s"):
        value = plan.get(key)
        if type(value) not in (float, int) or not 0 < value <= 120:
            raise ValueError("positive bounded timing required: " + key)
    if plan["lead_s"] < 1 or plan["tail_s"] < 1 or type(plan["settle_s"]) is not int or plan["settle_s"] != 5:
        raise ValueError("require >=1s trace brackets and contract 5s settle")
    if plan.get("collector_cpu") != 3:
        raise ValueError("contract collector CPU must be 3")
    deadlines = plan.get("health_deadlines")
    # The bound is precommitted, but "precommitted" is not "any value the plan
    # likes". A bound at or above the row lets a single pair of publications
    # span the whole thing and read `healthy`, which is the favourable reading
    # this criterion exists to prevent. The ceiling is the contract's own
    # number: section 5 fails any request at or above one second, so a
    # component silent for a second cannot be called responsive.
    if (not isinstance(deadlines, dict) or set(deadlines) != set(COMPONENT_KINDS)
            or any(type(v) is not int or not 0 < v <= 1_000_000_000
                   or v >= int(plan["measure_s"] * 1e9) for v in deadlines.values())):
        raise ValueError("every component kind must precommit a responsiveness deadline"
                         " under one second and shorter than the row")
    # The publication cadence the collector hands each producer it configures.
    # It is declared per kind and before the run for the same reason the bound
    # is, and it is what makes the wire's weight a harness property rather than
    # a workload one (ADR-0028). Which kinds are handed one, and why the other
    # collector is not, is `joins.CADENCED_KINDS`. Each configured producer
    # must echo the cadence on its wire, including the proxy.
    periods = plan.get("health_periods")
    wire_kinds = set(CADENCED_KINDS)
    if (not isinstance(periods, dict) or set(periods) != wire_kinds
            or any(type(periods[k]) is not int or not 0 < periods[k] <= deadlines[k]
                   for k in wire_kinds)):
        raise ValueError("every wire producer kind must precommit a publication cadence"
                         " at least as tight as its deadline")
    if type(plan.get("port")) is not int or not 1 <= plan["port"] <= 65535:
        raise ValueError("service port required")
    warmup = plan.get("warmup_hex")
    if not isinstance(warmup, str) or not warmup or len(warmup) % 2 or any(c not in HEX for c in warmup):
        raise ValueError("warmup payload must be non-empty lowercase hex")
    _hex(plan.get("epoch"), 32, "epoch")
    operation = plan.get("operation", "capture")
    if operation not in OPERATIONS:
        raise ValueError("unsupported operation")
    kernel_attempt = plan.get("kernel_attempt")
    # A Linux path: acquisition runs nowhere else, and this check must read the
    # same on the portable test host.
    if kernel_attempt is not None and (not isinstance(kernel_attempt, str)
                                       or not PurePosixPath(kernel_attempt).is_absolute()):
        raise ValueError("kernel_attempt must be an absolute path to a retained bench/kernel archive")

    validation = plan.get("validation")
    if not isinstance(validation, dict):
        raise ValueError("canonical A7 validation block required")
    for key in ("cli", "root"):
        if not isinstance(validation.get(key), str) or not validation[key]:
            raise ValueError("validation." + key + " required")
    _hex(validation.get("cli_sha256"), 64, "validation.cli_sha256")
    _hex(validation.get("analyzer_source_commit"), 40, "validation.analyzer_source_commit")
    run = validation.get("run")
    if not isinstance(run, dict) or set(run) != {"run_id", "cohort", "kernel_cells"}:
        raise ValueError("validation.run must declare run_id, cohort and kernel_cells")
    _hex(run["run_id"], 32, "validation.run.run_id")
    cohort = run["cohort"]
    if not isinstance(cohort, dict) or not isinstance(cohort.get("accepted_binaries"), list):
        raise ValueError("run cohort must list accepted binaries")
    specs = validation.get("row_specs")
    if not isinstance(specs, list) or not specs or any(not isinstance(s, dict) for s in specs):
        raise ValueError("typed row specifications required")
    ordinal = validation.get("row_ordinal")
    if type(ordinal) is not int or not 0 <= ordinal < len(specs):
        raise ValueError("row ordinal outside the declared rows")
    attempt_no = validation.get("attempt_no")
    if type(attempt_no) is not int or attempt_no < 1:
        raise ValueError("attempt number must be >= 1")
    if (validation.get("supersession") is None) != (attempt_no == 1):
        raise ValueError("supersession is declared exactly for repair attempts")
    row_spec = specs[ordinal]
    try:
        tag, generator_ids = rr_generator_ids(row_spec)
        rr_params = rr_parameters(row_spec)
        slow_params = slow_reader_parameters(row_spec)
        placement = row_spec["placement"]
        shape = row_spec["shape"]
        settle, duration, harness_deadline, warmups = (shape["settle_s"], shape["duration_s"],
                                                       shape["harness_deadline_s"], shape["byte_verified_warmup_exchanges"])
        required = row_spec["required_evidence"]
        contender = row_spec["contender"]
        zerocopy_min = row_spec["config"]["zerocopy_min"]
    except (KeyError, TypeError, ValueError, AttributeError) as exc:
        raise ValueError("row specification lacks canonical fields: " + repr(exc)) from exc
    if placement != CONTRACT_PLACEMENT:
        raise ValueError("row placement must be the contract CPU assignment")
    if settle != plan["settle_s"]:
        raise ValueError("row settle_s disagrees with the plan")
    # The measurement window is the row's precommitted duration, not a plan
    # choice: a shorter or longer run is a different measurement and may not be
    # published as an attempt of this row.
    if type(duration) is not int or plan["measure_s"] != duration:
        raise ValueError("measure_s must equal the row's precommitted duration_s")
    if type(harness_deadline) is not int or plan["lead_s"] + plan["measure_s"] + plan["tail_s"] > harness_deadline:
        raise ValueError("trace brackets plus measurement must fit the row's harness_deadline_s")
    if budget <= int((harness_deadline + settle + plan['lead_s']) * 1e9):
        raise ValueError('complete attempt budget must reserve startup and final publication time')
    # The native authority starts this envelope before collector launch and
    # keeps it through final publication. This budgets permitted publication,
    # not unbounded kernel/scheduler delay after expiry or archive service.
    # Notable frames and operation history still need separate admission.
    span_ns = budget
    try:
        record_capacity = cohort["toolchain"]["evidence_events"]
        proxy_bytes = proxy_journal_bytes(record_capacity)
    except (KeyError, TypeError, ValueError) as exc:
        raise ValueError("cohort must declare the proxy's bounded evidence capacity") from exc
    for kind in wire_kinds:
        frames, cost = cadence_budget(periods[kind], span_ns)
        journal_bytes = proxy_bytes if kind == "proxy" else JOURNAL_BYTES
        if cost * CADENCE_SHARE > journal_bytes:
            raise ValueError("%s cadence would publish %d frames over %d s, past the journal's"
                             " cadence share: declare a longer publication period"
                             % (kind, frames, span_ns // 10**9))
    if type(warmups) is not int or warmups < 0:
        raise ValueError("row byte_verified_warmup_exchanges must be an exact count")
    expected_tag = WORKLOAD_FOR_OPERATION.get(operation)
    if expected_tag is not None and tag != expected_tag:
        raise ValueError("operation %s requires a %s workload row" % (operation, expected_tag))
    if expected_tag is None and tag in WORKLOAD_FOR_OPERATION.values():
        raise ValueError("a %s row requires its recovery operation" % tag)

    rr_connections = 0
    binaries = plan.get("binaries")
    if not isinstance(binaries, list) or not binaries:
        raise ValueError("declared binaries required")
    by_role = {}
    for binary in binaries:
        if not isinstance(binary, dict) or set(binary) != set(attempt_store.BINARY_FIELDS) | {"path"}:
            raise ValueError("binary declaration must carry path and every ObservedBinary field")
        attempt_store.observed_binary(binary, _hex(binary["sha256"], 64, "binary sha256"))
        if not isinstance(binary["path"], str) or not binary["path"]:
            raise ValueError("binary path required")
        if binary["role"] in by_role:
            raise ValueError("duplicate binary role: " + binary["role"])
        by_role[binary["role"]] = binary
    cli_binaries = [b for b in binaries if b["path"] == validation["cli"]]
    if len(cli_binaries) != 1 or cli_binaries[0]["sha256"] != validation["cli_sha256"] or cli_binaries[0]["kind"] == "proxy":
        raise ValueError("the validation CLI must be one declared non-proxy binary")

    actors = plan.get("actors")
    if not isinstance(actors, list) or not actors:
        raise ValueError("actor plan required")
    names = set()
    for actor in actors:
        name = actor.get("actor_id")
        if not isinstance(name, str) or not name or any(c not in SAFE for c in name) or name in names:
            raise ValueError("unique safe actor id required")
        if (name in RESERVED_ACTOR_IDS or any(name.startswith(p) for p in RESERVED_ACTOR_PREFIXES)
                or name.endswith(REPLACEMENT_SUFFIX)):
            raise ValueError("actor id collides with a runner artifact name: " + name)
        names.add(name)
        role = actor.get("role")
        if role not in CONTRACT_CPUS:
            raise ValueError("unknown actor role")
        if actor.get("cpu") != CONTRACT_CPUS[role]:
            raise ValueError("contract actor CPU mismatch")
        argv = actor.get("argv")
        if not isinstance(argv, list) or not argv or any(not isinstance(x, str) or not x for x in argv):
            raise ValueError("explicit argv required")
        if any(flag in argv for flag in ("--health-journal", "--health-epoch", "--health-period-ns",
                                        "--health-hold-fd", "--measurement-gate-fd", "--evidence-stream-bytes",
                                        '--reader-paused-fd', '--first-exchanges')):
            raise ValueError("the runner supplies health and measurement control arguments")
        binary = by_role.get(actor.get("binary"))
        if binary is None or binary["sha256"] != actor.get("sha256"):
            raise ValueError("actor must name its declared binary with a matching hash: " + name)
        if (binary["kind"] == "proxy") != (role == "proxy"):
            raise ValueError("binary kind disagrees with actor role: " + name)
        if role == "proxy":
            if actor.get("expected_setups") != 1:
                raise ValueError("one-worker exact setup plan required; fallback is a new declaration")
            if actor.get("slots") not in (4, 8) or actor["slots"] != binary["experimental_zc_slots"]:
                raise ValueError("compiled layout must match the declared proxy binary")
            if "--evidence-dir" in argv:
                raise ValueError("the runner supplies --evidence-dir; do not declare it")
            if not isinstance(actor.get("config_source"), str) or actor["config_source"] not in argv:
                raise ValueError("proxy config_source must be the argv configuration file")
            _hex(actor.get("config_sha256"), 64, "proxy config_sha256")
        else:
            if type(actor.get("wire_id")) is not int or actor["wire_id"] < 0:
                raise ValueError("generator/backend wire identity required: " + name)
        if role == "generator" and actor.get("mode") == "rr":
            for flag in ("--request-evidence", "--verify-payload"):
                if flag not in argv:
                    raise ValueError("RR requires actual v3 payload evidence")
            # bench rr <[host:]port> <conns> <size> <secs> [options]: the
            # generator's own run length, payload size and connection count
            # are part of the measurement and must be the row's.
            # bench splits the target on its last ':' and parses the rest as the
            # port; the same reading is required here, not a suffix match.
            if len(argv) < 6 or argv[1] != "rr" or argv[2].rsplit(":", 1)[-1] != str(plan["port"]):
                raise ValueError("RR argv must be `rr <[host:]port> <conns> <size> <secs> ...` on the plan port: " + name)
            # bench's positional parser falls back to defaults on anything it
            # cannot parse, so only canonical decimals are accepted here.
            if any(not (x.isascii() and x.isdigit() and str(int(x)) == x) for x in argv[3:6]):
                raise ValueError("RR positional arguments must be canonical decimal integers: " + name)
            conns, size, secs = (int(argv[3]), int(argv[4]), int(argv[5]))
            if conns < 1:
                raise ValueError("RR generator must open at least one connection: " + name)
            if rr_params is None:
                raise ValueError("row has no RR workload for its RR generators: " + name)
            if secs != duration:
                raise ValueError("RR run length must equal the row's precommitted duration_s: " + name)
            if size != rr_params["size_bytes"]:
                raise ValueError("RR payload size must equal the row's size_bytes: " + name)
            rr_connections += conns
            payload_run_id = _hex(actor.get("payload_run_id"), 32, "payload_run_id")
            if _flag_value(argv, "--payload-run-id") != payload_run_id:
                raise ValueError("argv payload-run-id disagrees with the assigned identity: " + name)
            if _flag_value(argv, "--generator-id") != str(actor["wire_id"]):
                raise ValueError("argv generator-id disagrees with wire_id: " + name)
        elif "payload_run_id" in actor:
            raise ValueError("only RR generators carry a payload identity")
        if role == "generator" and actor.get("mode") == "slow-reader":
            # bench slowread <[host:]port> <conns> <bytes> <stall_ms>
            # <fin|rst|hold>, on the listener the actor itself declares rather
            # than the victims' plan port.
            if len(argv) != 7 or argv[1] != "slowread" or argv[2] != actor.get("listener"):
                raise ValueError("slow-reader argv must be `slowread <[host:]port> <conns> <bytes>"
                                 " <stall_ms> <mode>` on its declared listener: " + name)
            if any(not (x.isascii() and x.isdigit() and str(int(x)) == x) for x in argv[3:6]):
                raise ValueError("slow-reader positional arguments must be canonical decimal integers: " + name)
            conns, size, stall_ms = int(argv[3]), int(argv[4]), int(argv[5])
            if argv[6] not in ("fin", "rst", "hold"):
                raise ValueError("slow-reader end mode must be fin, rst or hold: " + name)
            # A recovery row commissions the same reader without declaring
            # reader parameters of its own, so agreement is checked only where
            # the row actually declares those parameters.
            if slow_params is not None and (conns != slow_params["slow_readers"]
                                            or size != slow_params["request_bytes"]
                                            or stall_ms != slow_params["pause_ms"]):
                raise ValueError("slow-reader argv disagrees with the row's declared readers: " + name)
            # Only FIN uses fin.Options; legacy recovery rst/hold stays separate.
            if slow_params is not None:
                if any(slow_params.get(k) is True for k in
                       ("shutdown_write_required", "require_eof", "backend_half_close")) and argv[6] != "fin":
                    raise ValueError("declared FIN lifecycle requires fin mode: " + name)
                if "slow_reader_generators" in slow_params and slow_params["slow_reader_generators"] != 1:
                    raise ValueError("FIN requires one slow-reader generator")
            if argv[6] == "fin":
                # Refuse an unknown usize width rather than assume the host's.
                target = binary["toolchain"]["target"].split("-")
                if target[0] not in ("x86_64", "aarch64") or "linux" not in target:
                    raise ValueError("FIN options require a supported 64-bit Linux target")
                # Mirror fin.Options' default deadline, initial read and product.
                if not (1 <= conns <= 65536 and 128 * 1024 < size <= (1 << 64) - 1
                        and conns * size <= (1 << 64) - 1 and 0 < stall_ms < 60000):
                    raise ValueError("FIN options outside bench bounds: " + name)
                if slow_params is not None and slow_params.get("initial_read_bytes") != 128 * 1024:
                    raise ValueError("FIN initial_read_bytes must equal fixed 128 KiB")
    if sum(a["role"] == "proxy" for a in actors) != 1:
        raise ValueError("exactly one proxy worker required")
    proxy = next(a for a in actors if a["role"] == "proxy")
    generators = [a for a in actors if a["role"] == "generator"]
    backends = [a for a in actors if a["role"] == "backend"]
    if len(generators) < 3 or len(backends) < 2:
        raise ValueError("one slow-reader and at least two victim generators/backends required")
    if sum(a.get("mode") == "slow-reader" for a in generators) != 1 or sum(a.get("mode") == "rr" for a in generators) < 2:
        raise ValueError("contract generator roles incomplete")
    if len({a.get("backend_id") for a in generators if a.get("mode") == "rr"}) < 2:
        raise ValueError("victim backends must be independent")
    if len({a.get("listener") for a in backends}) < 2:
        raise ValueError("slow-reader and victim listeners must be distinct")
    if not all(isinstance(a.get("backend_id"), str) and isinstance(a.get("listener"), str) for a in generators + backends):
        raise ValueError("complete backend/listener assignment required")
    backend_by_id = {b["actor_id"]: b for b in backends}
    for generator in generators:
        backend = backend_by_id.get(generator["backend_id"])
        if backend is None:
            raise ValueError("generator names an undeclared backend: " + generator["actor_id"])
        if generator.get("mode") == "rr" and _flag_value(generator["argv"], "--backend-id") != str(backend["wire_id"]):
            raise ValueError("argv backend-id disagrees with the backend wire_id: " + generator["actor_id"])
    rr_actor_ids = sorted(a["actor_id"] for a in generators if a.get("mode") == "rr")
    if sorted(generator_ids) != rr_actor_ids:
        raise ValueError("row RR generator keys must be exactly the plan's RR generators")
    if rr_params is not None and rr_connections != rr_params["connections"]:
        raise ValueError("RR generators' connections must sum to the row's connections")
    if contender not in ("off4", "off8", "zc4", "zc8") or int(contender[-1]) != proxy["slots"]:
        raise ValueError("row contender layout disagrees with the proxy binary")

    if plan.get("requires_b6") and not plan.get("host_reference_authenticated"):
        raise ValueError("authenticated host reference required for B6 acquisition")
    if operation in RECOVERY_OPERATIONS:
        if not plan.get("host_reference_authenticated"):
            raise ValueError("authenticated host reference required for live recovery")
        swap = plan.get("swap_at_s")
        if type(swap) not in (int, float) or not 0 < swap <= plan["measure_s"]:
            raise ValueError("swap_at_s must fall inside the measurement window")
        if not any(r.get("key") == "a6.hardstop_history" and r.get("subject_actor_id") == proxy["actor_id"] for r in required):
            raise ValueError("recovery rows must require a6.hardstop_history for the proxy (§4)")
        replacement = plan.get("replacement")
        if not isinstance(replacement, dict) or set(replacement) - {'component'} != {"executable", "executable_sha256", "config_source", "config_sha256", "argv", "expected_config"}:
            raise ValueError("replacement proof declaration is incomplete")
        if 'component' not in replacement:
            raise ValueError('replacement component declaration required')
        validate_component(replacement['component'], proxy['actor_id'], [proxy['cpu']])
        _hex(replacement["executable_sha256"], 64, "replacement executable_sha256")
        _hex(replacement["config_sha256"], 64, "replacement config_sha256")
        argv = replacement["argv"]
        if not isinstance(argv, list) or not argv or any(not isinstance(x, str) or not x for x in argv):
            raise ValueError("replacement argv required")
        if argv[0] != replacement["executable"] or replacement["config_source"] not in argv or "--evidence-dir" in argv:
            raise ValueError("replacement argv must run the declared executable and config without --evidence-dir")
        if not isinstance(replacement["expected_config"], dict):
            raise ValueError("replacement expected effective config required")
        if operation == 'silent-peer' and set(replacement['expected_config']) != set(row_spec['config']) | {'slots'}:
            raise ValueError('silent-peer replacement must predeclare the complete effective config')
        spec = ReplacementSpec(Path(replacement["executable"]), "sha256:" + replacement["executable_sha256"],
                               Path(replacement["config_source"]), "sha256:" + replacement["config_sha256"],
                               Path("unused"), replacement["expected_config"], bytes(16))
        workload = row_spec["shape"]["workload"][tag]
        # The recovery window (hard stop + replacement) is observed after the
        # swap and must fit the row's harness deadline like everything else.
        recovery_bound = Deadlines().recovery_s if operation in ROLLBACK_OPERATIONS else workload.get("replacement_s", 0)
        if type(recovery_bound) not in (int, float) or swap + recovery_bound > harness_deadline:
            raise ValueError("swap_at_s plus the recovery window must fit the row's harness_deadline_s")
        if operation in ROLLBACK_OPERATIONS:
            if workload.get("swap_at_s") != swap:
                raise ValueError("swap_at_s must equal the row's precommitted swap time")
            four = [b for b in cohort["accepted_binaries"] if b.get("kind") == "proxy" and b.get("experimental_zc_slots") == 4]
            try:
                declared_view = dict(row_spec["config"], slots=proxy["slots"])
                check_rollback_compatibility(operation, old_view=declared_view,
                                             old_executable_sha256="sha256:" + proxy["sha256"],
                                             old_config_sha256="sha256:" + proxy["config_sha256"], spec=spec,
                                             four_slot_sha256=("sha256:" + four[0]["sha256"]) if len(four) == 1 else None)
            except KeyError as exc:
                raise ValueError("row config lacks a canonical field: " + repr(exc)) from exc
        else:
            try:
                Deadlines(hard_stop_s=workload["hardstop_s"], recovery_s=workload["replacement_s"])
            except (KeyError, TypeError) as exc:
                raise ValueError("silent-peer row lacks its hard-stop/replacement deadlines") from exc
    elif "replacement" in plan or "swap_at_s" in plan:
        raise ValueError("replacement declarations belong to recovery operations only")
    return plan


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


def thread_ids(pid):
    return sorted(int(task.name) for task in (Path("/proc") / str(pid) / "task").iterdir())


def await_readiness(exchange, deadline_ns, clock=time.monotonic_ns, sleep=time.sleep):
    """Retry a readiness exchange until it succeeds, or re-raise at the deadline.

    Backends are plain processes with no readiness handshake, so the proxy can
    accept the collector's first connection before its own upstream is
    listening: the upstream connect refuses and the client sees a reset. That
    is a harness startup race, not a product observation, so it is retried and
    the attempt count is recorded rather than being allowed to abort arming.

    Only the readiness exchange retries. A declared warmup exchange still has
    to succeed first time, because that one is contract-meaningful. Pure apart
    from the injected clock and sleep, so the policy is unit-testable.
    """
    attempts = 0
    while True:
        attempts += 1
        try:
            exchange()
            return attempts
        except (ConnectionError, TimeoutError) as exc:
            if clock() >= deadline_ns:
                raise TimeoutError("actors never became ready after %d attempts: %s"
                                   % (attempts, exc)) from exc
            sleep(0.05)


def actor_argv(argv, health, gate_fd, epoch=None, period_ns=None, hold_fd=None, *, reader_paused_fd=None):
    """Build a non-proxy actor's argv in the grammar `bench` actually parses.

    That grammar is `--health-journal <path> <mode> [--measurement-gate-fd
    <fd>] <[host:]port> ...`: the gate follows the mode, because
    `actor_health.parseLeading` reads the mode at index 2 and rejects one that
    starts with `--`. Emitting the gate before the mode made every generator
    offer the flag where the mode belongs, so no actor with a journal could
    start. Kept pure so the ordering is unit-testable off Linux.

    The run epoch is passed explicitly rather than left to the actor. Every
    journal was previously stamped with a per-process `getrandom` epoch while
    `decode_actor` binds each journal to the declared run's epoch, so no
    journal could ever satisfy that binding. The publication cadence is passed
    for the same reason and is checked the same way: a producer that chose its
    own would be choosing how much evidence it owed, and `decode_actor`
    requires the wire to echo the declared one.
    """
    args = [argv[0], "--health-journal", health, argv[1]]
    if gate_fd is not None:
        args += ["--measurement-gate-fd", str(gate_fd)]
    if epoch is not None:
        args += ["--health-epoch", epoch]
    if period_ns is not None:
        args += ["--health-period-ns", str(period_ns)]
    if hold_fd is not None:
        args += ["--health-hold-fd", str(hold_fd)]
    if reader_paused_fd is not None:
        if (argv[1] != 'slowread' or type(reader_paused_fd) is not int or reader_paused_fd < 3 or
                reader_paused_fd in (gate_fd, hold_fd) or epoch is None):
            raise ValueError('reader pause requires a distinct slowread control descriptor and epoch')
        args += ['--reader-paused-fd', str(reader_paused_fd)]
    return args + list(argv[2:])


def pin(pid, cpu, actor_id):
    """Pin every thread of an owned actor; a refusal is the affinity abort cause."""
    try:
        for tid in thread_ids(pid):
            os.sched_setaffinity(tid, {cpu})
    except OSError as exc:
        raise Blocker("zl4.issue77.harness.affinity_failed", str(exc), actor_id=actor_id,
                      expected=str(cpu)) from exc


class OwnedActors:
    def __init__(self, output, epoch, periods=None, *, scope=None, evidence_owner=None, stream_bytes=None,
                 reader_parameters=None, rr_first_target=None):
        # The run epoch every actor journal is stamped with, so `decode_actor`
        # can bind each journal to this declared run, and the per-kind
        # publication cadence each one is given.
        self.epoch = epoch
        self.scope, self.evidence_owner, self.stream_bytes = scope, evidence_owner, stream_bytes
        self.periods = periods or {}
        self.output, self.children, self.streams, self.gates = Path(output), {}, [], {}
        self.holds = {}
        self.argv = {}
        self.closed = False
        self.late = []
        self.stream_names = []
        self.reader_parameters = reader_parameters
        self.rr_first_target = rr_first_target
        self.reader_barriers = {}
        self.pause_receipts = {}

    def logs(self, actor):
        streams = [(self.output / (actor + "." + suffix)).open("xb") for suffix in ("stdout", "stderr")]
        self.streams.extend(streams)
        return streams

    def launch(self, actor):
        if self.closed:
            raise RuntimeError('producer admission closed')
        name, role = actor["actor_id"], actor["role"]
        argv = list(actor["argv"])
        if digest(argv[0]) != actor["sha256"]:
            raise ValueError("executable fingerprint mismatch: " + name)
        stdout, stderr = self.logs(name)
        if role == "proxy":
            argv += ["--evidence-dir", str(self.output),
                     "--health-period-ns", str(self.periods["proxy"])]
            options = dict(expected_setups=actor["expected_setups"], evidence_dir=str(self.output),
                           stdout_fd=stdout.fileno(), stderr_fd=stderr.fileno())
            if self.evidence_owner is not None:
                if self.scope is None:
                    raise ValueError('stream publication requires owned producer scope')
                argv += ['--evidence-stream-bytes', str(self.stream_bytes)]
                scope_identity = dict(cgroup=str(self.scope.path), device=self.scope.identity[0],
                                      inode=self.scope.identity[1])
                def register(pid):
                    self.evidence_owner.register(name, pid, self.output, scope_identity)
                    self.stream_names.append(name)
                options.update(on_spawn=register,
                               read_worker=lambda worker: self.evidence_owner.startup(name))
            child = (creator_observer.launch(argv, **options) if self.scope is None else
                     self.scope.spawn(argv, creator_observer.launch, **options))
        else:
            health = str(self.output / (name + ".health"))
            if actor.get('mode') == 'rr' and self.rr_first_target is not None:
                argv += ['--first-exchanges', str(self.rr_first_target)]
            read_fd = write_fd = hold_read = hold_write = None
            try:
                if role == "generator":
                    read_fd, write_fd = os.pipe()
                hold_read, hold_write = os.pipe()
                barrier = None
                if actor.get('mode') == 'slow-reader' and self.reader_parameters is not None:
                    barrier = ReaderBarrier()
                    self.reader_barriers[name] = barrier
                pause_fd = None if barrier is None else barrier.child_fd
                args = actor_argv(argv, health, read_fd, self.epoch, self.periods.get(role), hold_read,
                                  reader_paused_fd=pause_fd)
                def launch_actor(command, *, before_exec=None):
                    return subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr,
                                            preexec_fn=before_exec,
                                            pass_fds=tuple(fd for fd in (read_fd, hold_read, pause_fd) if fd is not None))
                child = (launch_actor(args) if self.scope is None else
                         self.scope.spawn(args, launch_actor))
                if barrier is not None:
                    barrier.after_spawn()
                self.holds[name] = hold_write
                hold_write = None
                if write_fd is not None:
                    self.gates[name] = write_fd
                    write_fd = None
            finally:
                if hold_read is not None:
                    os.close(hold_read)
                if hold_write is not None:
                    os.close(hold_write)
                if read_fd is not None:
                    os.close(read_fd)
                if write_fd is not None:
                    os.close(write_fd)
            argv = args
        self.children[name] = child
        self.argv[name] = argv
        # Hash the actual exec image, not only a path used before exec.
        if digest(Path("/proc") / str(child.pid) / "exe") != actor["sha256"]:
            raise ValueError("running image mismatch: " + name)
        pin(child.pid, actor["cpu"], name)
        return child

    def adopt(self, name, child):
        """Own a process another owned seam handed back (the replacement).

        After close() the roster is final: a late arrival is stopped at once
        rather than left listening on the service port.
        """
        if name in self.children:
            raise ValueError("duplicate owned child: " + name)
        if self.closed:
            try:
                if child.poll() is None:
                    child.kill()
                child.wait(timeout=2)
            finally:
                self.late.append({"actor": name, "error": "adopted after close; stopped"})
            return
        self.children[name] = child

    def release_generators(self, names=None):
        selected = set(self.gates) if names is None else set(names)
        if not selected.issubset(self.gates):
            raise ValueError('generator gate absent or already released')
        records = {}
        for name, fd in list(self.gates.items()):
            if name not in selected:
                continue
            record = records[name] = dict(before_ns=time.monotonic_ns(), after_ns=None,
                                           bytes_written=None, error=None)
            try:
                record['bytes_written'] = os.write(fd, b'G')
                if record['bytes_written'] != 1:
                    raise OSError('short measurement release')
            except Exception as exc:
                record['error'] = type(exc).__name__ + ': ' + str(exc)
            finally:
                record['after_ns'] = time.monotonic_ns()
                os.close(fd)
                del self.gates[name]
            if record['error'] is not None:
                raise GeneratorReleaseError(records)
        return records

    def start_readers(self, deadline_ns):
        """Start FIN work separately; observe the source's actual common pause."""
        if self.reader_parameters is None:
            return {}
        if len(self.reader_barriers) != 1 or self.reader_parameters['slow_reader_generators'] != 1:
            raise ValueError('one declared slow-reader generator is required')
        self.release_generators(self.reader_barriers)
        for name, barrier in self.reader_barriers.items():
            self.pause_receipts[name] = barrier.observe(self.children[name].pid, self.epoch,
                self.reader_parameters['slow_readers'], self.reader_parameters['pause_ms'] * 1_000_000,
                deadline_ns)
        return dict(self.pause_receipts)

    def check_readers_paused(self, *, proposed_begin=None):
        checks = {}
        for name, barrier in self.reader_barriers.items():
            receipt = self.pause_receipts[name]
            checks[name] = barrier.check_pause_window_unexpired(receipt)
            if proposed_begin is not None and proposed_begin >= receipt['observation']['min_resume_ns']:
                raise ValueError('declared victim start falls outside the common reader pause')
        return checks

    def release_holds(self):
        errors = []
        for name, fd in list(self.holds.items()):
            del self.holds[name]
            try:
                os.close(fd)
            except OSError as exc:
                errors.append(exc)
        if errors:
            raise errors[0]

    def close(self, *, shutdown_deadline_ns=None, deferred_wait_owners=()):
        """Defer active owners to scope shutdown, retaining unknown teardown."""
        deferred = set(deferred_wait_owners)
        if deferred and self.scope is None:
            raise ValueError('deferred wait ownership requires a producer scope')
        if self.closed:
            return []
        self.closed = True
        if self.scope is not None:
            self.scope.close_admission()
        errors = [{'actor': name, 'wait_ownership': 'deferred',
                   'error': 'child teardown unobserved; shutdown delegated to producer scope'}
                  for name in sorted(deferred)]
        try:
            self.release_holds()
        except OSError as exc:
            errors.append({"hold": "close", "error": repr(exc)})
        for fd in self.gates.values():
            os.close(fd)
        self.gates.clear()
        if shutdown_deadline_ns is not None:
            for name, child in self.children.items():
                if name in deferred:
                    continue
                try:
                    if child.poll() is None:
                        child.terminate()
                except Exception as exc:
                    errors.append({'actor': name, 'shutdown_request': repr(exc)})
        for name, child in reversed(list(self.children.items())):
            if name in deferred:
                continue
            try:
                if shutdown_deadline_ns is not None and child.poll() is None:
                    try:
                        child.wait(timeout=max(0, (shutdown_deadline_ns - time.monotonic_ns()) / 1e9))
                    except subprocess.TimeoutExpired:
                        errors.append({'actor': name, 'shutdown': 'forced-cleanup-not-graceful'})
                if child.poll() is None:
                    child.kill()
                child.wait(timeout=2)
                if isinstance(child, creator_observer.Session):
                    child.close()
            except Exception as exc:
                errors.append({"actor": name, "error": repr(exc)})
        for barrier in self.reader_barriers.values():
            barrier.close()
        for stream in self.streams:
            try:
                stream.flush()
                os.fsync(stream.fileno())
                stream.close()
            except OSError as exc:
                errors.append({"stream": str(stream.name), "error": repr(exc)})
        return errors


FIN_DESCRIPTOR = "fin.json"
FIN_SCHEMA = "zl4-fin-bundle"
LIVE_DESCRIPTOR = "live-history.json"
LIVE_SCHEMA = "zl4-live-history"
ARCHIVE_FILES = ("archive.json", "checkpoints.bin", "data.bin")
A5_DESCRIPTOR = "a5-coverage.json"
A5_SCHEMA = "zl4-a5-coverage"
A5_KEYS = ("a5.cpu_attribution", "a5.component_health")
# The declared row and the two interval journals joined over it. The row
# window and both rosters are in the first; the second and third carry the
# per-thread scheduling records and the per-component health statements a
# verifier re-derives coverage from. `request-joins.jsonl` is deliberately not
# here: its `row_coverage` is a verdict this collector already derived, and
# admitting it would be reading a self-reported aggregate.
A5_SOURCES = ("join-plan.json", "cpu-intervals.jsonl", "health-intervals.jsonl")
A2_DESCRIPTOR = "a2-accounting.json"
A2_SCHEMA = "zl4-a2-accounting"
A2_KEY = "a2.charged_pages"
# The directory a `bench/kernel` accounting attempt is retained under when one
# was run for this row. `bench/kernel` is a separately invoked tool with its
# own arming; this runner never runs it. When the plan names a retained archive
# (`plan["kernel_attempt"]`, an absolute path), `retain_kernel_attempt` copies
# its files here before any actor starts, so the row's raw freeze carries the
# attempt's own frozen files and the A2 and B7 descriptors can name them.
A2_ARCHIVE = "kernel-attempt"
# `bench/kernel`'s live-archive files: the publication lock is an OS lock inode
# with no evidentiary content, and a pending marker means the terminal was
# never durably published, which is an archive this runner will not retain.
KERNEL_ATTEMPT_LOCK = "terminal.lock"
KERNEL_ATTEMPT_PENDING = "terminal.pending"
# The terminal authority over that attempt, the record it binds, and the
# correlated child/kernel reconciliation the record binds in turn. The names
# are `attempt.py`'s own. Its remaining archive files stay retained raw
# evidence and are not named here: the material's `artifacts` map already
# binds each of their digests, so naming them would add references without
# adding a binding.
A2_SOURCES = ("terminal.json", "attempt-material.json", "child-ledger-result.json")
# `terminal.json` carries no timestamp at all; the other two carry
# CLOCK_MONOTONIC observation times. Stated here rather than taken from the
# `.json` suffix, as the A5 descriptor's domain is.
A2_SOURCE_DOMAINS = ("none", "monotonic", "monotonic")
B7_DESCRIPTOR = "b7-kernel-identity.json"
B7_SCHEMA = "zl4-b7-kernel-identity"
B7_KEY = "b7.kernel_source_identity"
# The collector's own read of `/proc/sys/kernel/osrelease` on the row's host,
# retained at the output root when a row requires B7. Section 6's B7 amendment
# says a cell records the kernel release; it is recorded, and the verifier
# compares it with nothing, because a release string is not source semantics.
B7_RELEASE = "kernel-osrelease"
B7_OSRELEASE = Path("/proc/sys/kernel/osrelease")
# The kernel attempt's identity chain, by the archive-local names `bench/kernel`
# fixes, paired with the descriptor field each is offered under. The material
# digests every other file; the profile is the reviewed identity the analyzer
# anchors by its collected digest; `runtime-notes` is the raw `/sys/kernel/notes`
# the running build ID is parsed out of; `boot-id` binds the attempt to the
# arming host's boot; the three hash-bound files are the profile's own; the
# resolver's candidate, the owned events and the runtime mapping are every
# probe attach site. `terminal.json` and the ledger are A2's and are not
# repeated here: B7 is established by an attempt whether or not its accounting
# phase completed, and its own terminal already says which.
B7_SOURCES = (("material", "attempt-material.json"), ("profile", "profile.json"),
              ("runtime_notes", "runtime-notes"), ("boot_id", "boot-id"), ("config", "config"),
              ("source_binding", "source_binding"), ("accounting_audit", "accounting_audit"),
              ("resolved", "input-resolved.json"), ("ownership", "ownership.json"),
              ("runtime_mapping", "runtime-mapping.json"))
# Retained only for a vendor kernel; the verifier reads which off the profile's
# own `source_mode` and refuses a mismatch either way. This collector does not
# read the profile to decide: it offers the file when the tool retained one.
B7_VENDOR_AUDIT = ("vendor_audit", "vendor_audit")
B6_DESCRIPTOR = "b6-attestation.json"
B6_SCHEMA = "zl4-b6-attestation"
B6_KEY = "b6.creator_attestation"
# The directory a replacement incarnation's own attestation session writes
# into. `reference_session.prepare` and `request_attestation` fix the file
# names, so a second session needs a second directory rather than a second set
# of names; the original proxy's session writes the same names at the output
# root. Nothing here copies the original's reference: §6's binding is to one
# task incarnation, and a replacement is a different one.
B6_REPLACEMENT_DIR = "replacement-reference"
# The creator capture, the signed reference, the retained collection context
# and the unsigned topology the reference's provenance hashes. The first is
# the startup observation itself for an original proxy and the replacement's
# startup document for a replacement incarnation; both carry the same
# `zl4-owned-creator-ptrace` capture, and the verifier reads which is which
# off the producer's own schema tag.
B6_SOURCES = ("host-reference.json", "reference-context.json", "host-topology.json")
B6_CAPTURES = {"original": "creator-observation.json", "replacement": "replacement-startup.json"}
# Every file the B6 descriptor may name at the output root. All of them are
# bracketed CLOCK_MONOTONIC observations, which the `.json` suffix rule cannot
# say, so their domain is stated beside the descriptor rather than inferred.
B6_MONOTONIC = frozenset(B6_SOURCES) | frozenset(B6_CAPTURES.values())


def fin_pair(plan):
    """The FIN slow reader and its own backend, or None when the row has none.

    Both are named by the plan the actors were launched from, never by file
    naming: the descriptor below pairs producers, not paths.
    """
    slow = next((a for a in plan["actors"] if a.get("mode") == "slow-reader" and a["argv"][-1] == "fin"), None)
    if slow is None:
        return None
    backend = next((a for a in plan["actors"] if a["actor_id"] == slow["backend_id"] and a["role"] == "backend"), None)
    return None if backend is None else (slow["actor_id"], backend["actor_id"])


def fin_descriptor(output, plan, attempt, required_evidence):
    """The collector's A3 descriptor over both producers' own FIN exports.

    It carries the two sources as they are frozen, so the analyzer resolves
    them inside the collected inventory instead of trusting this file. It
    asserts nothing about the wire; the paired replay reads the sources.
    """
    pair = fin_pair(plan)
    if pair is None or not any(r["key"] == "a3.fin_eof" for r in required_evidence):
        return None
    refs = []
    for actor_id in pair:
        relative = Path(actor_id + ".stdout")
        path = output / relative
        if not path.is_file():
            raise Blocker("zl4.issue77.harness.verifier_not_armed",
                          "FIN producer left no export to pair", path=str(relative), actor_id=actor_id)
        producer, subjects, domain, role, keys = artifact_metadata(relative, plan, {})
        refs.append(attempt_store.artifact_ref("raw/" + attempt_store.raw_name(relative), path.stat().st_size,
                                               digest(path), producer, subjects, domain, role, keys))
    return {"schema": FIN_SCHEMA, "schema_version": attempt_store.SCHEMA_VERSION,
            "attempt": attempt.as_dict(), "client_stdout": refs[0], "backend_stdout": refs[1]}


def live_history_descriptor(output, plan, attempt, required_evidence, witness):
    """The collector's A6 descriptor over the archive it owns for the proxy.

    It names the retained `zl4-final-prefix` witness and the three files of the
    version-3 archive exactly as they are frozen, so the analyzer resolves them
    inside the collected inventory instead of trusting this file. It asserts
    nothing about the history: the typed replay reads the archive's own
    hash-chained segments and reconstructs the lifecycle from the producer's
    own records. The full archive stays raw evidence; nothing is projected.

    A row that does not require A6 gets no descriptor, and a required A6 whose
    stream was never finalized raises rather than publishing a descriptor over
    an archive with no witness.
    """
    proxy = next(a for a in plan["actors"] if a["role"] == "proxy")
    if not any(r["key"] == "a6.hardstop_history" and r["subject_actor_id"] == proxy["actor_id"]
               for r in required_evidence):
        return None
    if witness is None:
        raise Blocker("zl4.issue77.harness.collector_not_armed",
                      "the row requires a6.hardstop_history and the proxy stream was never finalized",
                      collector="a6.live_capture", actor_id=proxy["actor_id"])
    directory = Path(witness["archive_directory"])
    sources = [directory.with_name(directory.name + ".final.json")]
    sources.extend(directory / name for name in ARCHIVE_FILES)
    refs = []
    for path in sources:
        try:
            relative = path.resolve().relative_to(output)
        except ValueError as exc:
            raise Blocker("zl4.issue77.harness.collector_not_armed",
                          "the proxy archive lies outside the acquisition output",
                          collector="a6.live_capture", path=str(path)) from exc
        if not path.is_file():
            raise Blocker("zl4.issue77.harness.collector_not_armed",
                          "the retained proxy archive is incomplete",
                          collector="a6.live_capture", path=str(relative))
        producer, subjects, domain, role, keys = artifact_metadata(relative, plan, {})
        refs.append(attempt_store.artifact_ref("raw/" + attempt_store.raw_name(relative), path.stat().st_size,
                                               digest(path), producer, subjects, domain, role, keys))
    return {"schema": LIVE_SCHEMA, "schema_version": attempt_store.SCHEMA_VERSION,
            "attempt": attempt.as_dict(), "final_prefix": refs[0], "archive_manifest": refs[1],
            "archive_checkpoints": refs[2], "archive_data": refs[3]}


def row_required_evidence(plan):
    """The required evidence of the row this plan declares an attempt of.

    `artifact_metadata` receives only the plan, so the A5 subject and key
    lists it must reproduce are read from there. The descriptor takes the
    caller's already-computed list instead, as its A3 and A6 siblings do, and
    the runner test pins that the two agree.
    """
    validation = plan["validation"]
    return validation["row_specs"][validation["row_ordinal"]]["required_evidence"]


def a5_subjects(required_evidence):
    """The actors a required A5 row names, in the order the row names them.

    The descriptor supports exactly those subjects and never a superset: an
    artifact naming an actor no row requires would offer an admission the row
    never asked for.
    """
    subjects = []
    for row in required_evidence:
        if row["key"] in A5_KEYS and row["subject_actor_id"] not in subjects:
            subjects.append(row["subject_actor_id"])
    return subjects


def a5_keys(required_evidence):
    """The A5 keys the row actually requires, in the registry's own order."""
    return [key for key in A5_KEYS if any(row["key"] == key for row in required_evidence)]


def a5_coverage_descriptor(output, plan, attempt, required_evidence):
    """The collector's A5 descriptor over the row it declared and the intervals it joined.

    It names three files the attempt already retains, exactly as they were
    frozen, so the analyzer resolves them inside the collected inventory
    instead of trusting this file. It asserts nothing about coverage: the
    typed verifiers re-derive whole-row CPU coverage per declared thread and
    whole-row health coverage per declared component from the interval records
    themselves. The three files stay keyless raw evidence, exactly as the two
    FIN exports do under A3 and the archive's three files under A6.

    A row that requires neither A5 key gets no descriptor; a required A5 whose
    joins never ran raises rather than publishing a descriptor over files that
    are not there.
    """
    if not a5_subjects(required_evidence):
        return None
    refs = []
    for name in A5_SOURCES:
        path = output / name
        if not path.is_file():
            raise Blocker("zl4.issue77.harness.collector_not_armed",
                          "the row requires A5 and the collector retained no " + name,
                          collector="a5.coverage", path=name)
        producer, subjects, domain, role, keys = artifact_metadata(Path(name), plan, {})
        refs.append(attempt_store.artifact_ref("raw/" + attempt_store.raw_name(Path(name)),
                                               path.stat().st_size, digest(path),
                                               producer, subjects, domain, role, keys))
    return {"schema": A5_SCHEMA, "schema_version": attempt_store.SCHEMA_VERSION,
            "attempt": attempt.as_dict(), "join_plan": refs[0], "cpu_intervals": refs[1],
            "health_intervals": refs[2]}


def a2_subjects(required_evidence):
    """The actors a required A2 row names, in the order the row names them."""
    subjects = []
    for row in required_evidence:
        if row["key"] == A2_KEY and row["subject_actor_id"] not in subjects:
            subjects.append(row["subject_actor_id"])
    return subjects


def a2_accounting_descriptor(output, plan, attempt, required_evidence):
    """The collector's A2 descriptor over a retained kernel accounting attempt.

    It names three files exactly as the attempt froze them, so the analyzer
    resolves them inside the collected inventory instead of trusting this
    file. It asserts nothing about accounting: the typed verifier replays
    `attempt.read_terminal`'s hash chain and classification and
    `reconcile_child`'s correlation classes, and then refuses, because
    `bench/kernel` publishes no live qualification.

    A row that requires no A2 key gets no descriptor. **A row that requires
    one and has no retained attempt also gets no descriptor, and that is not a
    blocker.** It is the difference between this and its A5 sibling: A5's
    sources are this collector's own joins, so their absence is a collector
    defect, while §3's account/release probe is a separately armed external
    tool whose unavailability is a documented environment condition. The
    analyzer already carries that condition exactly:
    `validation_manifest.zig::absentReason` answers an absent
    `a2.charged_pages` with `arming.probe_unavailable`, which is
    unestablished-class. Raising here would convert that into an aborted
    attempt and would stop the rest of the row's evidence being collected,
    which is a favourable reading of neither the probe nor the row.

    A partially retained attempt is a different thing again and does raise: a
    terminal without its material, or a material without the reconciliation it
    binds, is an archive this collector half-copied, not a probe that was
    never armed.
    """
    if not a2_subjects(required_evidence):
        return None
    present = [name for name in A2_SOURCES if (output / A2_ARCHIVE / name).is_file()]
    if not present:
        return None
    if len(present) != len(A2_SOURCES):
        missing = [name for name in A2_SOURCES if name not in present]
        raise Blocker("zl4.issue77.harness.collector_not_armed",
                      "a retained kernel accounting attempt is incomplete: " + ", ".join(missing),
                      collector="a2.accounting", path=A2_ARCHIVE)
    refs = []
    for name in A2_SOURCES:
        relative = Path(A2_ARCHIVE) / name
        path = output / relative
        producer, subjects, domain, role, keys = artifact_metadata(relative, plan, {})
        refs.append(attempt_store.artifact_ref("raw/" + attempt_store.raw_name(relative),
                                               path.stat().st_size, digest(path),
                                               producer, subjects, domain, role, keys))
    return {"schema": A2_SCHEMA, "schema_version": attempt_store.SCHEMA_VERSION,
            "attempt": attempt.as_dict(), "terminal": refs[0], "material": refs[1],
            "child_ledger": refs[2]}


def retain_kernel_attempt(source, destination):
    """Copy a `bench/kernel` archive's frozen files under the acquisition output.

    The archive is flat and already published by its own tool; this copies its
    regular files byte for byte and nothing else. A `terminal.pending` marker
    is an archive whose terminal was never durably published, and a
    subdirectory or symlink is not a shape `attempt.finalize` writes, so each
    is refused rather than retained as if it were the attempt's evidence. The
    publication lock inode carries nothing and is not copied.
    """
    source = Path(source)
    if not source.is_dir():
        raise Blocker("zl4.issue77.harness.collector_not_armed",
                      "the plan names a kernel attempt that is not a directory", path=str(source))
    if (source / KERNEL_ATTEMPT_PENDING).exists():
        raise Blocker("zl4.issue77.harness.collector_not_armed",
                      "the named kernel attempt's terminal publication is pending", path=str(source))
    entries = sorted(source.iterdir(), key=lambda p: p.name)
    files = [p for p in entries if p.name != KERNEL_ATTEMPT_LOCK]
    if not files:
        raise Blocker("zl4.issue77.harness.collector_not_armed",
                      "the named kernel attempt retained no files", path=str(source))
    for path in files:
        if path.is_symlink() or not path.is_file():
            raise Blocker("zl4.issue77.harness.collector_not_armed",
                          "a kernel attempt archive holds only regular files", path=str(path))
    destination = Path(destination)
    destination.mkdir(mode=0o700, exist_ok=False)
    for path in files:
        with path.open("rb") as reader, (destination / path.name).open("xb") as writer:
            while True:
                block = reader.read(1 << 20)
                if not block:
                    break
                writer.write(block)
            writer.flush()
            os.fsync(writer.fileno())
    capture.sync_directory(destination)
    return [p.name for p in files]


def b7_subjects(required_evidence):
    """The subjects a required B7 row names, in the order the row names them."""
    subjects = []
    for row in required_evidence:
        if row["key"] == B7_KEY and row["subject_actor_id"] not in subjects:
            subjects.append(row["subject_actor_id"])
    return subjects


def b7_kernel_identity_descriptor(output, plan, attempt, required_evidence, osrelease=B7_OSRELEASE):
    """The collector's B7 descriptor over a retained kernel attempt's identity chain.

    It names the attempt's own files exactly as they are frozen, plus this
    collector's read of the kernel release, so the analyzer resolves every one
    inside the collected inventory instead of trusting this file. It asserts
    nothing about the kernel: the typed verifier parses the running build ID
    out of the archived note stream, binds the profile's hash-bound files and
    every installed probe to the reviewed definitions, and anchors the profile
    by its collected digest in the analyzer's own reviewed-kernel registry.
    `uname` is deliberately not this descriptor's evidence of identity.

    A row that requires no B7 key gets no descriptor. **A row that requires
    one and has no retained kernel attempt also gets no descriptor, and that
    is not a blocker**, for the same reason A2's missing attempt is not:
    `bench/kernel` is a separately armed external tool, and the analyzer
    already answers the absent key with
    `provenance.kernel_source_identity_unavailable`, an unestablished-class
    code. Raising here would convert that into an aborted attempt.

    A partially retained identity chain does raise: an attempt that archived
    its profile but no owned events never reached the attach it claims to
    identify, or was half-copied, and either is a different thing from an
    attempt that was never run.
    """
    if not b7_subjects(required_evidence):
        return None
    archive = output / A2_ARCHIVE
    names = [name for _, name in B7_SOURCES]
    present = [name for name in names if (archive / name).is_file()]
    if not present:
        return None
    if len(present) != len(names):
        missing = [name for name in names if name not in present]
        raise Blocker("zl4.issue77.harness.collector_not_armed",
                      "a retained kernel attempt's identity chain is incomplete: " + ", ".join(missing),
                      collector="b7.kernel_identity", path=A2_ARCHIVE)
    release_path = output / B7_RELEASE
    # Written once, never replaced: a second descriptor build over the same
    # output is a collector defect, not a refresh.
    with release_path.open("xb") as stream:
        stream.write(Path(osrelease).read_bytes())
        stream.flush()
        os.fsync(stream.fileno())

    def ref(relative):
        path = output / relative
        producer, subjects, domain, role, keys = artifact_metadata(relative, plan, {})
        return attempt_store.artifact_ref("raw/" + attempt_store.raw_name(relative), path.stat().st_size,
                                          digest(path), producer, subjects, domain, role, keys)

    descriptor = {"schema": B7_SCHEMA, "schema_version": attempt_store.SCHEMA_VERSION,
                  "attempt": attempt.as_dict(), "kernel_release": ref(Path(B7_RELEASE))}
    for field, name in B7_SOURCES:
        descriptor[field] = ref(Path(A2_ARCHIVE) / name)
    field, name = B7_VENDOR_AUDIT
    descriptor[field] = ref(Path(A2_ARCHIVE) / name) if (archive / name).is_file() else None
    return descriptor


def b6_subjects(required_evidence):
    """The actors a required B6 row names, in the order the row names them."""
    subjects = []
    for row in required_evidence:
        if row["key"] == B6_KEY and row["subject_actor_id"] not in subjects:
            subjects.append(row["subject_actor_id"])
    return subjects


def b6_chain_files(plan, subject):
    """The four files of one subject's attestation chain, or None for an actor with none.

    The original proxy's creator thread is observed by `creator-observation.json`
    and attested by the session at the output root; a replacement incarnation's
    by `replacement-startup.json` and the session under `replacement-reference/`,
    acquired inside that incarnation's own gated startup window. No other actor
    creates a ring, so no other actor has a creator thread to attest.

    The two sessions never share a file. §6 binds an authenticated reference to
    one task incarnation, so a replacement cannot be attested by the original's
    reference and is not offered it here.
    """
    proxy = next(a for a in plan["actors"] if a["role"] == "proxy")
    if subject == proxy["actor_id"]:
        capture_name, directory = B6_CAPTURES["original"], Path(".")
    elif subject == proxy["actor_id"] + REPLACEMENT_SUFFIX:
        capture_name, directory = B6_CAPTURES["replacement"], Path(B6_REPLACEMENT_DIR)
    else:
        return None
    return [Path(capture_name)] + [directory / name for name in B6_SOURCES]


def b6_attestation_descriptor(output, plan, attempt, required_evidence):
    """The collector's B6 descriptor over each subject's own attestation chain.

    It names four files per subject exactly as they were frozen, so the
    analyzer resolves them inside the collected inventory instead of trusting
    this file. It asserts nothing about namespace membership: the typed
    verifier replays the owned-startup transcript, the live handle read inside
    the setup stop, the signed reference's own structure and its binding to
    that exact task incarnation, and then refuses, because the reference is
    authenticated only by an operator-provisioned key that is deliberately
    never retained with the row. The four files stay keyless raw evidence.

    A row that requires no B6 key gets no descriptor. **A row that requires
    one and retained no attestation session at all also gets no descriptor,
    and that is not a blocker**, for the same reason A2's missing kernel
    attempt is not: the trust root is an operator-provisioned signer supplied
    from outside this harness, and an acquisition run without one is a
    documented environment condition that
    `validation_manifest.zig::absentReason` already answers with
    `provenance.creator_attestation_unavailable`, an unestablished-class code.
    Raising here would convert that into an aborted attempt.

    A partial retention does raise, in either of its two forms: a subject
    whose chain is half-written, or one subject attested while another
    required subject was not. Both are a collector that started a session it
    did not finish, which is a different thing from never having one.
    """
    subjects = b6_subjects(required_evidence)
    if not subjects:
        return None
    chains, unattested = [], []
    for subject in subjects:
        files = b6_chain_files(plan, subject)
        if files is None:
            raise Blocker("zl4.issue77.provenance.creator_attestation_unavailable",
                          "the row requires b6.creator_attestation for an actor that creates no ring",
                          evidence_key=B6_KEY, actor_id=subject)
        present = [f for f in files if (output / f).is_file()]
        if not present:
            unattested.append(subject)
        elif len(present) != len(files):
            missing = [str(f).replace("\\", "/") for f in files if f not in present]
            raise Blocker("zl4.issue77.harness.collector_not_armed",
                          "a retained creator attestation chain is incomplete: " + ", ".join(missing),
                          collector="b6.creator_attestation", actor_id=subject)
        else:
            chains.append((subject, files))
    if not chains:
        return None
    if unattested:
        raise Blocker("zl4.issue77.harness.collector_not_armed",
                      "a required B6 subject was not attested while another was: " + ", ".join(unattested),
                      collector="b6.creator_attestation", actor_id=unattested[0])
    entries = []
    for subject, files in chains:
        refs = []
        for relative in files:
            path = output / relative
            producer, subject_ids, domain, role, keys = artifact_metadata(relative, plan, {})
            refs.append(attempt_store.artifact_ref("raw/" + attempt_store.raw_name(relative),
                                                   path.stat().st_size, digest(path),
                                                   producer, subject_ids, domain, role, keys))
        entries.append({"subject_actor_id": subject, "creator_capture": refs[0],
                        "reference": refs[1], "collection_context": refs[2], "topology": refs[3]})
    return {"schema": B6_SCHEMA, "schema_version": attempt_store.SCHEMA_VERSION,
            "attempt": attempt.as_dict(), "subjects": entries}


def artifact_metadata(relative, plan, rr_evidence):
    """Producer, subjects, clock domain, role and keys for one runner output.

    A file claims a key only when that key has a production verifier in
    `bench/validation_manifest.zig`: the armed RR export (A8), the collector's
    FIN descriptor (A3), the collector's live-history descriptor (A6) and the
    proxy's retained worker trace (A1 and A4). Every other file is retained for
    provenance and later verifiers without a key: offering one under a reserved
    key would be an analyzer defect, and omitting the file would hide raw
    evidence.
    """
    text = str(relative).replace("\\", "/")
    proxy = next(a for a in plan["actors"] if a["role"] == "proxy")
    actor_ids = {a["actor_id"] for a in plan["actors"]}
    first = text.split("/", 1)[0]
    stem = first.split(".", 1)[0]
    monotonic = "monotonic" if text.endswith(MONOTONIC_SUFFIXES) else "none"
    if text == "process.json":
        return proxy["actor_id"], [proxy["actor_id"]], "none", "proxy_process_provenance", []
    if text in rr_evidence:
        return rr_evidence[text], [rr_evidence[text]], "monotonic", "evidence", ["a8.payload_verification"]
    pair = fin_pair(plan)
    if pair is not None:
        # Both FIN exports are their producer's own monotonic record; the
        # collector's descriptor is the only file that claims the key.
        if text in (pair[0] + ".stdout", pair[1] + ".stdout"):
            return stem, [stem], "monotonic", "evidence", []
        if text == FIN_DESCRIPTOR:
            return "collector", [pair[0]], "monotonic", "evidence", ["a3.fin_eof"]
    if text == LIVE_DESCRIPTOR:
        # The collector's A6 descriptor over the proxy archive it owns. The
        # archived files it names stay keyless raw evidence, exactly as the
        # FIN exports do under A3.
        return "collector", [proxy["actor_id"]], "monotonic", "evidence", ["a6.hardstop_history"]
    if text == A5_DESCRIPTOR:
        # The collector's A5 descriptor over its own declared row and joined
        # intervals. The clock domain is stated here rather than taken from
        # the `.json` suffix: both A5 keys are timing-dependent, and the
        # window and every interval it governs are CLOCK_MONOTONIC.
        required = row_required_evidence(plan)
        return "collector", a5_subjects(required), "monotonic", "evidence", a5_keys(required)
    if text in A5_SOURCES:
        # The collector's own declared row and the intervals it joined over
        # it. They are the collector's records and the collector is their
        # subject; which actors they *describe* is the roster inside
        # `join-plan.json`, which the verifier reads rather than infers. Stated
        # here rather than left to the catch-all so the A5 descriptor's
        # references cannot drift from the collected inventory.
        return "collector", ["collector"], monotonic, "evidence", []
    if text == A2_DESCRIPTOR:
        # The collector's A2 descriptor over a retained kernel accounting
        # attempt. The clock domain is stated here rather than taken from the
        # `.json` suffix, for the same reason the A5 descriptor's is: the key
        # is timing-dependent, and a `none` domain would refuse it on
        # `provenance.clock_domain_mismatch` before any verifier ran.
        return "collector", a2_subjects(row_required_evidence(plan)), "monotonic", "evidence", [A2_KEY]
    if text == B7_DESCRIPTOR:
        # The collector's B7 descriptor over a retained kernel attempt's
        # identity chain. `b7.kernel_source_identity` is not timing-dependent
        # -- it is a provenance identity, not a timeline -- so no clock domain
        # is forced on it and none is claimed.
        return "collector", b7_subjects(row_required_evidence(plan)), "none", "evidence", [B7_KEY]
    if text == B7_RELEASE:
        # This collector's read of the kernel release. It observes nothing
        # timed and claims no key: the descriptor names it.
        return "collector", ["collector"], "none", "evidence", []
    if text == B6_DESCRIPTOR:
        # The collector's B6 descriptor over each subject's attestation chain.
        # `b6.creator_attestation` is not timing-dependent, so no clock domain
        # is forced on it and none is claimed: the descriptor carries no
        # observation of its own, only references to four that do.
        return "collector", b6_subjects(row_required_evidence(plan)), "none", "evidence", [B6_KEY]
    if text in B6_MONOTONIC:
        # The original proxy's creator capture and its attestation session.
        # The collector wrote all four and is their subject; which thread they
        # describe is inside them, and the verifier reads it there rather than
        # inferring it from a file name. The domain is stated rather than taken
        # from the `.json` suffix: every one of these documents is a bracketed
        # CLOCK_MONOTONIC observation, and `none` would be untrue of it.
        return "collector", ["collector"], "monotonic", "evidence", []
    if first == B6_REPLACEMENT_DIR:
        # A replacement incarnation's own attestation session. Files beyond the
        # three the descriptor names -- the request, the offered response, the
        # operator adapter's streams -- stay keyless raw evidence under the
        # same provenance, with whatever domain the suffix rule can honestly
        # say about them.
        entry = text.split("/")[1] if "/" in text else ""
        stated = "monotonic" if entry in B6_SOURCES else monotonic
        return "collector", ["collector"], stated, "evidence", []
    if first == A2_ARCHIVE:
        # The retained attempt's own files. The collector retained them; it did
        # not author them, and this record says nothing about who did --
        # authorship is what the terminal's own hash chain establishes, and the
        # verifier reads it there. Which process the accounting describes is
        # inside the reconciliation, which the verifier reads rather than
        # infers. Files beyond the three the descriptor names stay keyless raw
        # evidence under the same provenance.
        entry = text.split("/")[1] if "/" in text else ""
        stated = dict(zip(A2_SOURCES, A2_SOURCE_DOMAINS)).get(entry, monotonic)
        return "collector", ["collector"], stated, "evidence", []
    if first.startswith("worker-"):
        # The proxy's own retained JSONL trace is the artifact A1 and A4
        # replay, and it is its own producer and subject. Its `.live` and
        # `.stream` siblings are different wires with no typed verifier, so
        # they stay keyless provenance rather than claiming a key the
        # analyzer would then have to refuse.
        trace = text == first and text.endswith(".jsonl")
        keys = ["a1.opcode_identity", "a4.transition_refcount"] if trace else []
        return proxy["actor_id"], [proxy["actor_id"]], monotonic, "evidence", keys
    if text in ("effective-config.json", "creator-gate.jsonl"):
        return proxy["actor_id"], [proxy["actor_id"]], monotonic, "evidence", []
    if first.startswith("live-journal."):
        return "collector", [proxy["actor_id"]], monotonic, "evidence", []
    if first == 'stream-archives':
        replacement_name = proxy['actor_id'] + REPLACEMENT_SUFFIX
        entry = text.split('/')[1] if '/' in text else ''
        subject = replacement_name if entry in (replacement_name, replacement_name + '.source.jsonl',
                                                  replacement_name + '.final.json') else proxy['actor_id']
        return 'collector', [subject], monotonic, 'evidence', []
    if text == 'reader-paused.json':
        return 'collector', [a['actor_id'] for a in plan['actors'] if a.get('mode') == 'slow-reader'], 'monotonic', 'evidence', []
    if text in ('incarnation-ledger.jsonl', 'incarnation-applicability.json'):
        return 'collector', [proxy['actor_id'], proxy['actor_id'] + REPLACEMENT_SUFFIX], 'monotonic', 'evidence', []
    if stem in actor_ids and "/" not in text:
        return stem, [stem], monotonic, "evidence", []
    # Files the replacement proxy wrote (its evidence directory, its captured
    # streams) name the replacement as producer. Arming predates the swap, so
    # the store records that producer as unknown to the roster; that reason is
    # truthful, and a false "collector" provenance would not be.
    replacement = proxy["actor_id"] + REPLACEMENT_SUFFIX
    if first == "replacement-evidence" or text in ("recovery/replacement.stdout", "recovery/replacement.stderr",
                                                    'recovery-broker/replacement.stdout', 'recovery-broker/replacement.stderr'):
        return replacement, [proxy["actor_id"], replacement], monotonic, "evidence", []
    subjects = [proxy["actor_id"]] if first == "recovery" else ["collector"]
    return "collector", subjects, monotonic, "evidence", []


def collect_requests(output, plan, joins, gaps, notes, *, pause_observation=None):
    """Adapt each RR generator's own armed export into request joins."""
    requests, rr_evidence = [], {}
    for actor in plan["actors"]:
        if actor["role"] != "generator" or actor.get("mode") != "rr":
            continue
        name = actor["actor_id"]
        text = (output / (name + ".stdout")).read_text(encoding="utf-8", errors="replace")
        block = attempt_store.rr_evidence_block(text)
        if block is None:
            gaps.append({"reason": "rr-evidence-export-missing", "actor_id": name})
            continue
        evidence_name = name + ".rr-evidence"
        with (output / evidence_name).open("x", encoding="utf-8") as stream:
            stream.write(block)
            stream.flush()
            os.fsync(stream.fileno())
        rr_evidence[evidence_name] = name
        backend = next(b for b in plan["actors"] if b["actor_id"] == actor["backend_id"])
        try:
            rows = rr_requests(block, joins, actor["wire_id"], backend["wire_id"], evidence_name)
        except ValueError as exc:
            gaps.append({"reason": "rr-source-rejected", "actor_id": name, "error": str(exc)})
            continue
        if pause_observation is not None:
            try:
                check_admissions(pause_observation, rows, int(actor['argv'][3]))
            except ValueError as exc:
                gaps.append({'reason': 'victim-admission-outside-reader-pause', 'actor_id': name,
                             'error': str(exc), 'retained': evidence_name})
        # Requests admitted or completed outside the declared window are not
        # measurement samples; they stay in the retained export and are
        # counted here without blocking software completion.
        inside = [r for r in rows if joins["begin_ns"] <= r["begin_ns"] < r["end_ns"] <= joins["end_ns"]]
        if len(inside) != len(rows):
            notes.append({"note": "rr-requests-outside-measurement-window", "actor_id": name,
                          "count": len(rows) - len(inside), "retained": evidence_name})
        # Section 5: "any clipped or outstanding sample invalidates the row and
        # blocks a pass". A request the producer marked either way is retained
        # and joined like any other -- it is evidence -- but it blocks, because
        # it is a sample whose latency is a lower bound or was never observed
        # at all, and nothing downstream reads those flags.
        blocked = [r for r in inside if r["clipped"] or r["outstanding"]]
        if blocked:
            gaps.append({"reason": "rr-request-clipped-or-outstanding", "actor_id": name,
                         "count": len(blocked), "retained": evidence_name,
                         "request_ids": [r["request_id"] for r in blocked[:16]]})
        requests.extend(inside)
    capture.sync_directory(output)
    return requests, rr_evidence


def component_binding(component, assignments, task):
    """The roster entry for the actor thread a producer claims, or a refusal.

    `task` is the `(tgid, tid)` the wire declared, or None when the producer
    has no wire of its own. The entry must exist and must be one of the threads
    *this* component declares: a wire naming a thread of some other component is
    refused rather than believed, which is what makes the evidence-to-component
    mapping explicit and fail-closed (ADR-0027).
    """
    if task is None:
        # No wire to name a task, so the producer is the component's thread
        # group leader: the sampling loop runs on the process's main thread.
        # "The component's only thread" would have done until the collector
        # started rostering every thread it has, and would then have refused
        # the one component that has no wire.
        leaders = [a for a in assignments if a["thread_id"] in component["threads"]
                   and a["actor_id"] == component["actor_id"]
                   and a["identity"]["tid"] == a["identity"]["tgid"]]
        if len(leaders) != 1:
            raise ValueError("a wireless health producer needs exactly one declared"
                             " thread group leader: " + component["component_id"])
        assignment = leaders[0]
    else:
        assignment = next((a for a in assignments if a["identity"]["tgid"] == task[0]
                           and a["identity"]["tid"] == task[1]), None)
    if assignment is None or assignment["thread_id"] not in component["threads"]:
        raise ValueError("health producer names no declared thread of "
                         + component["component_id"])
    return ProducerBinding(component["component_id"], component["component"],
                           component["actor_id"], component["health"]["deadline_ns"], assignment,
                           component["health"]["period_ns"])


def decode_component_health(output, component, joins, plan, lifetimes, domain, captured,
                            transport_ok, proxy_run_id, stream_witness=None):
    """One component's health, from the one producer its roster entry names.

    The dispatch is over the declared producer, never over whatever happens to
    be on disk, so a source the plan did not declare cannot contribute and an
    unknown producer is a plan fault. A declared source that is *absent* is
    handled by the caller: it yields no intervals, which the whole-row
    `health-coverage-missing` gap already blocks on.
    """
    producer, path = component["health"]["producer"], output / component["health"]["source"]
    if producer == "collector-sampler":
        binding = component_binding(component, joins["assignments"], None)
        rows = [json.loads(line) for line in
                path.read_text(encoding="utf-8").splitlines() if line.strip()]
        return collector_health.intervals(rows, captured["collector_health"]["dropped"],
                                          binding, transport_ok, domain,
                                          source=component["health"]["source"])
    if producer == 'proxy-live-journal' and stream_witness is not None:
        receipt = final_checkpoint(stream_witness)
        metadata = stream_witness['metadata']
        binding = component_binding(component, joins['assignments'], (metadata['pid'], metadata['tid']))
        return decode_proxy_archive(stream_witness['archive_directory'], receipt, binding,
                                    proxy_run_id, LIVE_WORKER, lifetimes, domain,
                                    source_flags=stream_witness['source_flags'])
    # The proxy's source is `live-journal.bin`, an archive this step already
    # wrote, so it is read as a frozen file; an actor journal may still be
    # open and is read as a live prefix.
    stream = read_health(path, live=producer != "proxy-live-journal")
    binding = component_binding(component, joins["assignments"], producer_task(stream))
    if producer == "actor-journal":
        return decode_actor(stream, binding, plan["epoch"], lifetimes, domain)
    if producer == "proxy-live-journal":
        return decode_proxy(stream, binding, proxy_run_id, LIVE_WORKER, lifetimes, domain)
    raise ValueError("unknown health producer: " + str(producer))


def join_capture(output, plan, joins, report, observer_capture, *, late_generators=(), decode_events=None,
                 host_reference=None, authenticate=None, reference_context=None, proxy_run_id=None,
                 stream_witness=None, incarnation_declaration=None):
    """Decode the perf capture first, then join every producer over it.

    `events.jsonl` and the transport verdict exist only after the decode step,
    so it must precede the lifetimes, health, live-journal and RR joins.
    Returns the decode result, the joins, the runner's own gaps and notes and
    the RR export names that may claim A8.
    """
    decoded = (decode_events or capture.decode_events)(output, report)
    lifetimes = Lifetimes(load_rows(output / "observations.jsonl"), load_rows(output / "events.jsonl"))
    runner_gaps, runner_notes = [], []
    # External evidence is owed over the declared row, not over each
    # producer's own lifetime; the window is fixed by the plan at arming and
    # never narrowed to what a producer happened to emit (ADR-0026).
    domain = CoverageDomain(joins["begin_ns"], joins["end_ns"])
    captured = json.loads((output / "capture.json").read_text(encoding="utf-8"))
    transport_ok = bool(decoded["loss_free_observed"]) and bool(captured.get("complete"))
    incarnation_join = None
    if plan.get('operation') in RECOVERY_OPERATIONS:
        if incarnation_declaration is None or stream_witness is None:
            raise ValueError('recovery join requires prearmed incarnation declaration and original receipt')
        if incarnation_declaration['replacement']['component'] != plan['replacement']['component']:
            raise ValueError('replacement applicability differs from armed acquisition plan')
        incarnation_join = join_proxy_incarnations(output, joins, incarnation_declaration,
            stream_witness, proxy_run_id, lifetimes, transport_ok, original_creator=observer_capture)
        coverage = incarnation_join.coverage
        capture.durable_json(output / 'incarnation-applicability.json',
            dict(assignments=coverage.assignments, components=coverage.components,
                 thread_domains=coverage.thread_domains, incarnation_domains=coverage.incarnation_domains,
                 gaps=coverage.gaps))
    elif incarnation_declaration is not None:
        raise ValueError('incarnation declaration outside recovery operation')
    proxy_path = output / ("worker-%d.live" % LIVE_WORKER)
    if stream_witness is None and not proxy_path.exists():
        raise ValueError("missing proxy live producer")
    # The live proxy wire is consumed by its strict reader and replayed; it is
    # also the A6 source passed to joins. No *actor*-wire decoder may parse it.
    # A wire that does not read or replay is an explicit incomplete row, never
    # an accepted empty history. The proxy component's health is decoded from
    # `live-journal.bin`, the archive this read just froze, so A5 and A6
    # describe the same bytes of a wire still being appended to (ADR-0027).
    try:
        if incarnation_join is not None:
            live = incarnation_join.live
        elif stream_witness is None:
            live = [live_lifecycle(read_live(proxy_path, output / "live-journal.bin"))]
        else:
            receipt = final_checkpoint(stream_witness)
            live = [{'kind': 'live-journal-history', 'complete': True,
                     'final_prefix': stream_witness, 'stream': receipt.stream.wire(),
                     'kernel_reference_release': 'not-derived',
                     'source_refs': [stream_witness['checkpoint']]}]
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        live = [{"kind": "live-journal-incomplete", "reason": str(exc)}]
    with capture.JournalContext(output / "live-journal.jsonl") as journal:
        for row in live:
            journal.put(row)
    # Section 5 names four kinds and the row owes health for all of them. The
    # arming roster always builds all four, so this guards a `joins` that did
    # not come from it; `joins.validate_plan` deliberately does not, because it
    # also serves partial fixture joins that are not contract rows.
    declared = {component["component"] for component in joins["components"]}
    if declared != set(COMPONENT_KINDS):
        raise ValueError("the row must declare every component kind: missing "
                         + ", ".join(sorted(set(COMPONENT_KINDS) - declared)))
    # A6 archives the frozen wire before it replays it, so an archive can
    # outlive a replay that failed. A5 must not admit bytes A6 rejected: the
    # proxy component is left uncovered instead, which its whole-row coverage
    # gap already blocks on, and the note says which producer and why.
    rejected = {"p": True} if any(row.get("kind") == "live-journal-incomplete"
                                 for row in live) else {}
    decoded_health = []
    for component in joins["components"]:
        source = output / component["health"]["source"]
        if incarnation_join is not None and component['health']['producer'] == 'proxy-live-journal':
            admitted = incarnation_join.health
        elif rejected and component["health"]["producer"] == "proxy-live-journal":
            admitted = []
            runner_notes.append({"note": "component-health-producer-retracted",
                                 "component_id": component["component_id"],
                                 "actor_id": component["actor_id"],
                                 "source": component["health"]["source"],
                                 "reason": "live-journal-incomplete"})
        elif source.exists() or (stream_witness is not None and component['health']['producer'] == 'proxy-live-journal'):
            admitted = decode_component_health(output, component, joins, plan, lifetimes, domain,
                                               captured, transport_ok, proxy_run_id, stream_witness)
        else:
            # A declared producer that wrote nothing at all. This is not an
            # abort: the whole-row `health-coverage-missing` gap already
            # blocks the row, and aborting here would replace a classified
            # incomplete attempt with no attempt. The note says which source
            # was absent, which the gap cannot.
            admitted = []
            runner_notes.append({"note": "component-health-producer-missing",
                                 "component_id": component["component_id"],
                                 "actor_id": component["actor_id"],
                                 "source": component["health"]["source"]})
        decoded_health.extend(admitted)
        # Diagnostic, not the gate. Absent and partial in-row health are
        # already fail-closed before this: `join_request` emits a blocking
        # `health-coverage-missing` gap for every uncovered sub-span of the
        # row per component, `emit_joins` forwards it, and `acquire` puts it
        # in `blockers`. Per-request coverage is separately fail-closed in
        # `validate_requests`. What those two cannot say is which producer
        # fell short at decode time and by how much, so it is recorded here
        # rather than duplicated as a second blocker on the same fact.
        covered = domain.covered_by(admitted)
        if covered != domain.end_ns - domain.begin_ns:
            runner_notes.append({"note": "component-health-absent-in-row" if not covered
                                 else "component-health-partial-row-coverage",
                                 "component_id": component["component_id"],
                                 "actor_id": component["actor_id"], "covered_ns": covered,
                                 "row_ns": domain.end_ns - domain.begin_ns})
    for name in late_generators:
        runner_gaps.append({"reason": "rr-generator-not-exited-before-collection", "actor_id": name})
    pause_observation = None
    parameters = (slow_reader_parameters(plan['validation']['row_specs'][plan['validation']['row_ordinal']])
                  if stream_witness is not None else None)
    if parameters is not None:
        slow = [a for a in plan['actors'] if a.get('mode') == 'slow-reader']
        receipts = load(output / 'reader-paused.json')
        if len(slow) != 1 or set(receipts) != {slow[0]['actor_id']}:
            raise ValueError('reader pause source roster mismatch')
        name = slow[0]['actor_id']
        pids = {a['identity']['tgid'] for a in joins['assignments'] if a['actor_id'] == name}
        if len(pids) != 1:
            raise ValueError('reader pause producer identity ambiguous')
        receipt = receipts[name]
        envelope_observation = load(output / 'attempt-envelope.json')
        pause_observation = decode_pause(bytes.fromhex(receipt['packet_hex']), expected_pid=pids.pop(),
            epoch=plan['epoch'], count=parameters['slow_readers'], pause_ns=parameters['pause_ms'] * 1_000_000,
            not_before_ns=envelope_observation['start_ns'], now_ns=receipt['observation']['observed_ns'])
        if (pause_observation != receipt['observation'] or
                pause_observation['observed_ns'] >= envelope_observation['deadline_ns']):
            raise ValueError('reader pause retained observation mismatch')
    request_plan = joins if incarnation_join is None else dict(joins,
        assignments=incarnation_join.coverage.assignments, components=incarnation_join.coverage.components)
    requests, rr_evidence = collect_requests(output, plan, request_plan, runner_gaps, runner_notes,
                                            pause_observation=pause_observation)
    creator_sources = None
    if incarnation_join is not None:
        creator_sources = incarnation_join.creator_sources
    elif stream_witness is not None:
        proxy_component = next(c for c in joins['components'] if c['component'] == 'proxy')
        creator_sources = [dict(actor_id=proxy_component['actor_id'],
            stream=final_checkpoint(stream_witness).stream.wire(),
            startup_rows=archived_startup(stream_witness), creator_observation=observer_capture,
            source_refs=[stream_witness['checkpoint'], {'file': 'creator-observation.json', 'line': 1}])]
    joined = emit_joins(output, decoded, joins, health=decoded_health, requests=requests, live_journal=live,
                        coverage=None if incarnation_join is None else incarnation_join.coverage,
                        creator_sources=creator_sources,
                        creator_observation=observer_capture, host_reference=host_reference,
                        authenticate=authenticate, reference_context=reference_context)
    # Runner-side gaps are retained beside the join gaps so the raw set
    # carries them; the summary file itself is not raw evidence.
    capture.durable_json(output / "runner-gaps.json", {"gaps": runner_gaps, "notes": runner_notes})
    return decoded, joined, runner_gaps, runner_notes, rr_evidence


def output_files(output):
    """Every regular file under the acquisition directory, in stable order."""
    for path in sorted(output.rglob("*")):
        if not path.is_file() or path.is_symlink():
            continue
        relative = path.relative_to(output)
        if relative.parts[0] == A7_INPUTS or str(relative) == RUNNER_SUMMARY:
            continue
        yield relative, path


def validate_execution(plan):
    """Structural compatibility never supplies the missing rollback policy."""
    validate(plan)
    if plan.get('operation') in ROLLBACK_OPERATIONS:
        raise ValueError('rollback acceptance requires a reviewed contract amendment')


def acquire(plan, output, *, envelope=None, host_reference_fd=None, attestor=None, verifier=None):
    # No publisher (including this collector or its store children) is allowed
    # outside the native attempt umbrella. Direct legacy callers fail before
    # even creating the acquisition directory.
    if not isinstance(envelope, AttemptEnvelope):
        raise RuntimeError("contained acquisition requires native bootstrap")
    envelope.check()
    validate_execution(plan)
    if envelope.deadline_ns - envelope.start_ns != plan['attempt_budget_ns']:
        raise ValueError('native attempt budget disagrees with plan')
    if sys.platform != "linux":
        raise OSError("owned acquisition requires Linux")
    output = Path(output).resolve()
    output.mkdir(mode=0o700, exist_ok=False)
    capture.sync_directory(output.parent)
    capture.durable_json(output / "acquisition-plan.json", plan)
    capture.durable_json(output / "attempt-envelope.json", envelope.observation())
    if plan.get("kernel_attempt") is not None:
        # Before any actor exists: the archive is already frozen by its own
        # tool, and retaining it first means the raw freeze cannot race it.
        retain_kernel_attempt(plan["kernel_attempt"], output / A2_ARCHIVE)
    validation = plan["validation"]
    operation = plan.get("operation", "capture")
    original_affinity = os.sched_getaffinity(0)
    row_spec = validation['row_specs'][validation['row_ordinal']]
    rr = rr_parameters(row_spec)
    first_target = ((rr['min_first_exchanges'] + rr['generators'] - 1) // rr['generators']
                    if rr and rr['rotate_connections_for_first_samples'] else None)
    owned = OwnedActors(output, plan["epoch"], plan["health_periods"],
                        reader_parameters=slow_reader_parameters(row_spec), rr_first_target=first_target)
    actors = [os.getpid()]
    state = {"validation_row": False, "product_decision": "not-derived", "software_acquisition_complete": False,
             "operation": operation, "a7": {"attempt": None, "root": validation["root"], "classified": False}}
    joins = reference = context = observer = None
    released = False
    proxy_spec = next(a for a in plan["actors"] if a["role"] == "proxy")
    binaries_by_role = {b["role"]: b for b in plan["binaries"]}
    health_paths = []
    session = None
    scope = evidence_owner = None
    finalized = False
    final_streams = {}
    proxy_identity = {}
    recovery = {"thread": None, "result": None, "error": None, "spec": None, "precheck": None,
                'triggered': False, 'go': threading.Event(), 'cancel': threading.Event(),
                'ready': threading.Event(), 'launcher': None, 'ledger': None, 'ledger_observed': False,
                # The replacement incarnation's own authenticated reference and
                # the collection context it was taken in. Never the original's.
                'reference': None, 'context': None}
    warmup = bytes.fromhex(plan["warmup_hex"])
    warmup_verified = {"value": False}
    root = str(Path(validation["root"]).resolve())

    def declare():
        nonlocal session
        cli = StoreCli(validation["cli"], validation["cli_sha256"], output / A7_INPUTS)
        rows = cli.declare_rows(validation["row_specs"])
        row = rows[validation["row_ordinal"]]
        attempt = AttemptId(validation["run"]["run_id"], row["row_id"], validation["attempt_no"])
        run_doc = attempt_store.run_document(validation["run"]["run_id"], validation["run"]["cohort"],
                                             validation["run"]["kernel_cells"], rows)
        created = cli.create_run(root, run_doc)
        assigned = [attempt_store.identity(a["actor_id"], "generator", "payload_run_id", "assigned", a["payload_run_id"])
                    for a in plan["actors"] if a["role"] == "generator" and a.get("mode") == "rr"]
        cli.declare_attempt(root, attempt.run_id, attempt_store.manifest(attempt, row, assigned, validation.get("supersession")))
        session = AttemptSession(cli, root, attempt)
        session.declared(detail="bench/collect/runner.py operation=" + operation)
        state["a7"].update(attempt=attempt.render(), run_created=created, row_slug=row["row_slug"],
                           authority="%s/%s/rows/%s/attempt-%d/result.json (the store's result chain; this summary is a copy)"
                           % (root, attempt.run_id, attempt.row_id, attempt.attempt_no))
        return attempt

    def proxy_startup():
        cfg = json.loads((output / "effective-config.json").read_text())
        declared_capacity = validation["run"]["cohort"]["toolchain"]["evidence_events"]
        if type(cfg.get("evidence_events")) is not int or cfg["evidence_events"] != declared_capacity:
            raise Blocker("zl4.issue77.harness.required_config_wrong", "evidence capacity disagrees with plan",
                          field="evidence_events", expected=str(declared_capacity), actual=str(cfg.get("evidence_events")))
        try:
            view = effective_view(cfg)
        except ValueError as exc:
            raise Blocker("zl4.issue77.harness.required_config_wrong", str(exc), field="effective-config") from exc
        if view["slots"] != proxy_spec["slots"]:
            raise Blocker("zl4.issue77.harness.required_config_wrong", "compiled slot layout disagrees with plan",
                          field="slots", expected=str(proxy_spec["slots"]), actual=str(view["slots"]))
        proc = json.loads((output / "process.json").read_text())
        if proc.get("run_id") is None:
            raise Blocker("zl4.issue77.provenance.missing_field", "proxy run identity unavailable",
                          path="process.json.run_id", actor_id=proxy_spec["actor_id"])
        run_id = run_id_bytes(proc["run_id"])
        if cfg.get("run_id") is None or run_id_bytes(cfg["run_id"]) != run_id:
            raise Blocker("zl4.issue77.harness.required_config_wrong", "effective config run identity mismatch",
                          field="run_id")
        if startup_sha256(Path(proxy_spec["config_source"])) != "sha256:" + proxy_spec["config_sha256"]:
            raise Blocker("zl4.issue77.harness.required_config_wrong", "proxy config source hash mismatch",
                          field="config_source")
        for export in observer.capture['gate']['worker_exports']:
            header = export['frames'][0]
            if header.get('evidence_events') != declared_capacity:
                raise ValueError('archived stream event capacity disagrees with cohort')
        proxy_identity.update(run_id=run_id, view=view, config=a7_config(view))
        state["effective_view"] = view
        state["proxy_run_id"] = run_id.hex()

    def prepare_recovery():
        declared = plan["replacement"]
        evidence_dir = output / "replacement-evidence"
        evidence_dir.mkdir(mode=0o700)
        capture.sync_directory(output)
        spec = ReplacementSpec(Path(declared["executable"]), "sha256:" + declared["executable_sha256"],
                               Path(declared["config_source"]), "sha256:" + declared["config_sha256"],
                               evidence_dir, declared["expected_config"] | {
                                   'evidence_events': validation['run']['cohort']['toolchain']['evidence_events']},
                               proxy_identity["run_id"])
        if startup_sha256(spec.executable) != spec.executable_sha256:
            raise Blocker("zl4.issue77.harness.required_config_wrong", "replacement executable hash mismatch",
                          field="replacement.executable")
        if startup_sha256(spec.config_source) != spec.config_sha256:
            raise Blocker("zl4.issue77.harness.required_config_wrong", "replacement config source hash mismatch",
                          field="replacement.config_source")
        if operation in ROLLBACK_OPERATIONS:
            four = [b for b in validation["run"]["cohort"]["accepted_binaries"]
                    if b.get("kind") == "proxy" and b.get("experimental_zc_slots") == 4]
            try:
                precheck = check_rollback_compatibility(
                    operation, old_view=proxy_identity["view"],
                    old_executable_sha256="sha256:" + proxy_spec["sha256"],
                    old_config_sha256="sha256:" + proxy_spec["config_sha256"], spec=spec,
                    four_slot_sha256=("sha256:" + four[0]["sha256"]) if len(four) == 1 else None)
            except ValueError as exc:
                raise Blocker("zl4.issue77.harness.required_config_wrong", str(exc), field="rollback") from exc
            deadlines = Deadlines()
        else:
            workload = validation["row_specs"][validation["row_ordinal"]]["shape"]["workload"]["silent_peer"]
            precheck = {"operation": operation, "hardstop_s": workload["hardstop_s"],
                        "replacement_s": workload["replacement_s"]}
            deadlines = Deadlines(hard_stop_s=workload["hardstop_s"], recovery_s=workload["replacement_s"])
        recovery.update(spec=spec, precheck=precheck, deadlines=deadlines,
                        argv=list(declared["argv"]) + ['--evidence-dir', str(evidence_dir),
                            '--evidence-stream-bytes', str(owned.stream_bytes),
                            '--health-period-ns', str(plan['health_periods']['proxy'])])
        recovery['incarnation_declaration'] = dict(
            attempt_id=session.attempt.render(), plan_sha256=digest(output / 'acquisition-plan.json'),
            envelope=dict(start_ns=envelope.start_ns, deadline_ns=envelope.deadline_ns),
            predecessor=dict(actor_id=proxy_spec['actor_id'], pid=observer.pid,
                             run_id=proxy_identity['run_id'].hex()),
            replacement=dict(actor_id=proxy_spec['actor_id'] + REPLACEMENT_SUFFIX,
                executable_sha256=spec.executable_sha256, config_sha256=spec.config_sha256,
                expected_config=spec.expected_config, argv=recovery['argv'],
                component=declared['component']))
        recovery['ledger'] = IncarnationLedger(output / 'incarnation-ledger.jsonl',
            **recovery['incarnation_declaration'], clock=time.monotonic_ns)
        broker_output = output / 'recovery-broker'
        broker_output.mkdir(mode=0o700)
        capture.sync_directory(output)
        recovery['launcher'] = ReplacementLauncher(broker_output, envelope, scope, old_pid=observer.pid)
        pin(recovery['launcher'].pid, 3, 'recovery-broker')
        actors.append(recovery['launcher'].pid)
        capture.durable_json(output / "recovery-precheck.json",
                             {"operation": operation, "precheck": precheck, "old_run_id": proxy_identity["run_id"].hex(),
                              "replacement_argv": recovery["argv"], "deadlines": deadlines.__dict__})

    def acquire_replacement_reference(pid, observation):
        """Run a fresh attestation session against the replacement's creator thread.

        Same producer path as the original proxy's, in its own directory so
        the two sessions' fixed file names cannot collide and neither can be
        read as the other. Errors propagate: a session that cannot complete
        leaves the key absent, and nothing here converts that into a chain.
        """
        if attestor is None or verifier is None:
            raise ValueError("operator attestation adapter and verifier required with namespace FD")
        tids = {a['identity']['tid'] for a in observation['attempts']}
        if len(tids) != 1:
            raise ValueError('replacement creator attestation needs exactly one observed creator')
        directory = output / B6_REPLACEMENT_DIR
        directory.mkdir(mode=0o700)
        request = prepare(directory, host_reference_fd=host_reference_fd, target_pid=pid,
                          target_tid=next(iter(tids)), run_id=session.attempt.run_id,
                          attempt_id=session.attempt.render())
        recovery['reference'], recovery['context'] = request_attestation(directory, request, attestor, verifier)
        capture.sync_directory(output)

    def prearm_recovery():
        def body():
            recovery['ready'].set()
            recovery['go'].wait()
            if recovery['cancel'].is_set():
                return
            try:
                def launch_replacement(argv, stdout_fd, stderr_fd):
                    if stdout_fd is not None or stderr_fd is not None:
                        raise ValueError('prearmed replacement launcher owns its log descriptors')
                    name = proxy_spec['actor_id'] + REPLACEMENT_SUFFIX
                    scope_identity = dict(cgroup=str(scope.path), device=scope.identity[0], inode=scope.identity[1])
                    def registered(pid):
                        # Observation enrolment, not containment: the broker's
                        # child already inherited the producer scope before fork.
                        actors.append(pid)
                        pin(pid, proxy_spec['cpu'], name)
                        evidence_owner.register(name, pid, recovery['spec'].evidence_dir, scope_identity)
                        owned.stream_names.append(name)
                        recovery['ledger'].registered(pid, task_identity(pid, pid), argv, scope_identity)
                    def ready(remote):
                        observation = remote.capture
                        observation['gate'].update(creator_observer.bind_proxy_gate(
                            recovery['spec'].evidence_dir, remote.pid, observation['gate']['fd'],
                            observation['attempts'], observation['interventions'],
                            read_worker=lambda worker: evidence_owner.startup(name)))
                        proof = verify_startup(recovery['spec'], remote.pid)
                        if not observation.get('inventory_complete'):
                            raise ValueError('replacement startup inventory incomplete')
                        identities = [row['identity'] for row in observation['startup_inventory']]
                        report_path = output / 'replacement-startup.json'
                        # Persist the still-gated observation before admission or
                        # release. Later recovery/release cannot rewrite this source.
                        capture_document = dict(startup_proof=proof,
                            authority_observation=remote.authority_observation,
                            creator_observation=observation)
                        capture.durable_json(report_path, capture_document)
                        recovery['ledger'].observed(report_path, proof, identities)
                        recovery['ledger_observed'] = True
                        recovery['startup_proof'] = proof
                        # The replacement's own authenticated reference, taken
                        # inside its own gated startup window and before the
                        # release below. The window is the only time this
                        # incarnation's creator thread is both alive and
                        # stopped, which is what section 6's leg 2 requires,
                        # and the original proxy's reference cannot stand in:
                        # an authenticated binding names one task incarnation.
                        # An acquisition run without an operator attestation
                        # adapter simply has no session, and the key stays
                        # absent rather than borrowing one.
                        if host_reference_fd is not None:
                            acquire_replacement_reference(remote.pid, observation)
                        remote.release()
                        released = remote.wait_gate_released(timeout=max(0,
                            min(5, (envelope.deadline_ns - time.monotonic_ns()) / 1e9)))
                        capture.durable_json(output / 'replacement-release.json', released)
                    return recovery['launcher'].launch_observed(argv,
                        expected_setups=proxy_spec['expected_setups'], evidence_dir=recovery['spec'].evidence_dir,
                        cpu=proxy_spec['cpu'], on_spawn=registered, on_ready=ready)
                recovery["result"] = recover_from_archive(
                    observer, evidence_owner=evidence_owner, stream_name=proxy_spec['actor_id'],
                    expected_run_id=proxy_identity["run_id"], expected_worker=LIVE_WORKER,
                    replacement_launcher=launch_replacement, launcher_owns_output=True,
                    action_authority=recovery['launcher'],
                    absolute_deadline_ns=envelope.deadline_ns,
                    output=output / "recovery", replacement_argv=recovery["argv"],
                    config_identity="sha256:" + plan["replacement"]["config_sha256"], port=plan["port"],
                    payload=warmup, replacement_spec=recovery["spec"], deadlines=recovery["deadlines"],
                    operation=operation, precheck=recovery["precheck"])
            except BaseException as exc:  # retained; the join decides the attempt's fate
                recovery["error"] = type(exc).__name__ + ": " + str(exc)
            finally:
                if recovery.get('handoff_failed'):
                    # Only this publisher may close its ledger after failed
                    # handoff; main must neither close nor freeze it mid-write.
                    recovery['ledger'].close()
        # A blocked publisher cannot keep collector exit alive indefinitely.
        # The independent scope/envelope contains writers; failed ownership
        # handoff remains unknown and forbids raw freeze.
        thread = threading.Thread(target=body, name="zl4-recovery", daemon=True)
        recovery["thread"] = thread
        thread.start()
        if not recovery['ready'].wait(timeout=max(0, (envelope.deadline_ns - time.monotonic_ns()) / 1e9)):
            raise RuntimeError('recovery supervision could not be prearmed')

    def start_recovery():
        if recovery['thread'] is None or not recovery['ready'].is_set():
            raise RuntimeError('recovery was not prearmed')
        recovery['swap_ns'] = time.monotonic_ns()
        recovery['triggered'] = True
        recovery['go'].set()

    def settle_recovery():
        """Join the supervisor if it ran and own whatever it handed back."""
        thread = recovery["thread"]
        if thread is None or recovery.get("settled"):
            return
        if recovery.get('handoff_failed'):
            # Late completion does not rescue the attempt or transfer child
            # control. It only permits release of the now-unowned ledger FD.
            if not thread.is_alive():
                recovery['ledger'].close()
            return
        if not recovery['triggered']:
            recovery['cancel'].set()
            recovery['go'].set()
        thread.join(timeout=max(0, min(recovery['deadlines'].recovery_s + 10,
                                       (envelope.deadline_ns - time.monotonic_ns()) / 1e9)))
        recovery["settled"] = not thread.is_alive()
        if not recovery['settled']:
            recovery['handoff_failed'] = True
            # Close the exit-between-observation-and-revocation race: worker
            # cleanup saw either this revocation, or completion is now visible.
            if not thread.is_alive():
                recovery['ledger'].close()
            return  # Neither old handle nor result may cross an active owner.
        result = recovery["result"]
        if result is not None and result.replacement is not None:
            name = proxy_spec["actor_id"] + REPLACEMENT_SUFFIX
            if name not in owned.children:
                owned.adopt(name, result.replacement)
            if not recovery['ledger_observed']:
                raise ValueError('replacement lacked pre-release observed startup binding')
            if result.report.get('startup_proof') != recovery['startup_proof']:
                raise ValueError('recovery startup proof differs from pre-release observation')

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
        proxy_startup()
        if host_reference_fd is not None:
            if attestor is None or verifier is None:
                raise ValueError("operator attestation adapter and verifier required with namespace FD")
            tids = {a["identity"]["tid"] for a in observer.capture["attempts"]}
            if len(tids) != 1:
                raise ValueError("creator attestation needs exactly one observed creator")
            request = prepare(output, host_reference_fd=host_reference_fd, target_pid=proxy.pid,
                              target_tid=next(iter(tids)), run_id=session.attempt.run_id,
                              attempt_id=session.attempt.render())
            reference, context = request_attestation(output, request, attestor, verifier)
        if operation in RECOVERY_OPERATIONS:
            prepare_recovery()
        proxy.release()
        # Real byte-verified readiness: the row's declared number of warmup
        # exchanges (at least one, which is the readiness check), then the
        # contract's fixed settle period.
        required_warmups = validation["row_specs"][validation["row_ordinal"]]["shape"]["byte_verified_warmup_exchanges"]
        readiness_begin = time.monotonic_ns()
        readiness_attempts = await_readiness(
            lambda: verified_echo("127.0.0.1", plan["port"], warmup,
                                  envelope.cutoff(time.monotonic_ns() + 5_000_000_000)),
            envelope.cutoff(readiness_begin + 30_000_000_000))
        # Readiness already completed one verified exchange. Count it instead
        # of silently commissioning an extra exchange beyond the declared warmup.
        performed = 1
        for _ in range(max(1, required_warmups) - 1):
            verified_echo("127.0.0.1", plan["port"], warmup,
                          envelope.cutoff(time.monotonic_ns() + 5_000_000_000))
            performed += 1
        capture.durable_json(output / "warmup.json", {"begin_ns": readiness_begin, "end_ns": time.monotonic_ns(),
                                                    "bytes": len(warmup), "exchanges": performed,
                                                    "required": required_warmups,
                                                    "readiness_attempts": readiness_attempts})
        warmup_verified["value"] = performed >= required_warmups
        time.sleep(plan["settle_s"])
        if owned.reader_parameters is not None:
            paused = owned.start_readers(envelope.cutoff(time.monotonic_ns() + 30_000_000_000))
            capture.durable_json(output / 'reader-paused.json', paused)
        if operation in RECOVERY_OPERATIONS:
            prearm_recovery()
        assignments, components, arming_actors, observed = [], [], [], {}
        deadlines, periods = plan["health_deadlines"], plan["health_periods"]
        for actor in plan["actors"]:
            pid = owned.children[actor["actor_id"]].pid
            pin(pid, actor["cpu"], actor["actor_id"])
            tids = thread_ids(pid)
            for tid in tids:
                assignments.append({"thread_id": actor["actor_id"] + ":" + str(tid),
                                    "actor_id": actor["actor_id"], "component_id": actor["actor_id"],
                                    "identity": task_identity(pid, tid),
                                    "cpus": [actor["cpu"]], "role": actor["role"], "wire_id": actor.get("wire_id")})
            # One component per actor, owning every thread the actor has. The
            # producer is the one its kind may name, taken from the table the
            # plan is validated against rather than restated here; the proxy's
            # health is its A6 live wire archive and every other actor
            # publishes its own journal (ADR-0027).
            components.append({
                "component_id": actor["actor_id"], "component": actor["role"],
                "actor_id": actor["actor_id"],
                "threads": [actor["actor_id"] + ":" + str(tid) for tid in tids],
                "health": {"producer": HEALTH_PRODUCERS[actor["role"]],
                           "source": ('stream-archives/' + actor['actor_id'] if actor['role'] == 'proxy'
                                      else HEALTH_SOURCES[actor["role"]](actor["actor_id"])),
                           "deadline_ns": deadlines[actor["role"]],
                           "period_ns": periods.get(actor["role"])}})
            if actor["role"] == "proxy":
                identity = attempt_store.identity(actor["actor_id"], "proxy", "proxy_process_run_id", "observed",
                                                  proxy_identity["run_id"].hex())
            elif actor.get("mode") == "rr":
                identity = attempt_store.identity(actor["actor_id"], "generator", "payload_run_id", "assigned",
                                                  actor["payload_run_id"])
            else:
                identity = None
            # The actor's own live process image, hashed while it is alive.
            # Retaining it per actor is what later binds an artifact to the
            # executable that produced it; the cohort record alone says only
            # which images were accepted, never which actor ran which.
            # Divergence between this hash and the actor's declared binary is
            # already refused at launch; the analyzer re-checks the retained
            # binding against the arming binaries rather than trusting either.
            declared = binaries_by_role[actor["binary"]]
            image = attempt_store.observed_binary(declared, digest(Path("/proc") / str(pid) / "exe"))
            observed.setdefault(declared["role"], image)
            arming_actors.append(attempt_store.actor_record(
                actor["actor_id"], actor["role"], pid, tids,
                attempt_store.affinity_text(os.sched_getaffinity(pid)), owned.argv[actor["actor_id"]], identity,
                attempt_store.observed_executable(pid, declared["role"], declared["kind"], image["sha256"])))
        cli_binary = next(b for b in plan["binaries"] if b["path"] == validation["cli"])
        observed.setdefault(cli_binary["role"], attempt_store.observed_binary(cli_binary, session.cli.sha256))
        self_tids = thread_ids(os.getpid())
        # Every thread the collector has, as for every other actor. Enrolling
        # only the main one left a thread that owes section 2's whole-row CPU
        # evidence outside the roster that demands it. A thread created after
        # arming -- the recovery supervisor is the only one -- is still caught,
        # as `unplanned-actor-thread`, because the collector's own process is
        # traced.
        for tid in self_tids:
            assignments.append({"thread_id": "collector:" + str(tid), "actor_id": "collector",
                                "component_id": "collector",
                                "identity": task_identity(os.getpid(), tid), "cpus": [3],
                                "role": "collector", "wire_id": None})
        auxiliary_threads = []
        auxiliaries = [('archive', evidence_owner)]
        if recovery['launcher'] is not None:
            auxiliaries.append(('recovery-broker', recovery['launcher']))
        for name, auxiliary in auxiliaries:
            tids = thread_ids(auxiliary.pid)
            for tid in tids:
                thread = name + ':' + str(tid)
                auxiliary_threads.append(thread)
                assignments.append({'thread_id': thread, 'actor_id': name, 'component_id': 'collector',
                                    'identity': task_identity(auxiliary.pid, tid), 'cpus': [3],
                                    'role': 'collector', 'wire_id': None})
            arming_actors.append(attempt_store.actor_record(name, 'collector', auxiliary.pid, tids,
                attempt_store.affinity_text(os.sched_getaffinity(auxiliary.pid)), auxiliary.argv, None))
        components.append({"component_id": "collector", "component": "collector",
                           "actor_id": "collector",
                           "threads": (["collector:" + str(tid) for tid in self_tids] +
                                       auxiliary_threads),
                           "health": {"producer": HEALTH_PRODUCERS["collector"],
                                      "source": HEALTH_SOURCES["collector"]("collector"),
                                      "deadline_ns": deadlines["collector"],
                                      "period_ns": None}})
        arming_actors.append(attempt_store.actor_record("collector", "collector", os.getpid(), self_tids,
                                                        attempt_store.affinity_text(os.sched_getaffinity(0)),
                                                        list(sys.argv), None))
        # Do not arm a row whose declared scenario no longer fits. This does
        # not reserve a guessed fsync/service duration; publication still runs
        # under the unchanged independent envelope and may fail to complete.
        remaining_scenario = int((plan['lead_s'] + validation['row_specs'][validation['row_ordinal']]
                                  ['shape']['harness_deadline_s']) * 1e9)
        envelope.check()
        if time.monotonic_ns() + remaining_scenario >= envelope.deadline_ns:
            raise Blocker('zl4.issue77.harness.preflight_failed',
                          'startup consumed the immutable attempt envelope', field='attempt_budget_ns')
        arming = attempt_store.arming(session.attempt, list(observed.values()), attempt_store.host_record(),
                                      arming_actors, proxy_identity["config"], warmup_verified["value"],
                                      plan["settle_s"], attempt_store.clock_anchor)
        capture.durable_json(output / "arming-observed.json", arming)
        session.armed(arming)
        begin = time.monotonic_ns() + int(plan["lead_s"] * 1e9)
        owned.check_readers_paused(proposed_begin=begin)
        joins = {"begin_ns": begin, "end_ns": begin + int(plan["measure_s"] * 1e9),
                 "assignments": assignments, "components": components}
        capture.durable_json(output / "join-plan.json", joins)

    def sampling():
        nonlocal released
        now = time.monotonic_ns()
        if joins and not released and now >= joins["begin_ns"]:
            release = dict(begin_ns=time.monotonic_ns(), gate_releases={}, accepted=False)
            try:
                release['reader_pause_checks_before'] = owned.check_readers_paused()
                release['gate_releases'] = owned.release_generators()
                release['reader_pause_checks_after'] = owned.check_readers_paused()
                release['accepted'] = True
            except Exception as exc:
                if isinstance(exc, GeneratorReleaseError):
                    release['gate_releases'] = exc.records
                release['error'] = type(exc).__name__ + ': ' + str(exc)
                raise
            finally:
                release['end_ns'] = time.monotonic_ns()
                capture.durable_json(output / 'measurement-release.json', release)
            released = True
            session.started(detail="generators released")
        if (released and operation in RECOVERY_OPERATIONS and not recovery['triggered']
                and now >= joins["begin_ns"] + int(plan["swap_at_s"] * 1e9)):
            start_recovery()

    def join_recovery():
        if not recovery['triggered']:
            raise Blocker("zl4.issue77.harness.collector_not_armed",
                          "capture ended before the declared swap; recovery never armed",
                          collector="a6.live_capture")
        settle_recovery()
        if not recovery.get("settled"):
            raise Blocker("zl4.issue77.harness.wide_stall", "recovery supervisor did not return")
        result = recovery["result"]
        state["recovery"] = {"swap_ns": recovery["swap_ns"], "error": recovery["error"],
                             "report": None if result is None else result.report}
        return result is not None and bool(result.report.get("recovery_observed"))

    def deferred_wait_owners():
        if recovery['thread'] is not None and not recovery.get('settled'):
            return (proxy_spec['actor_id'],)
        return ()

    def finalize_producers():
        nonlocal finalized
        if finalized:
            return
        if state.get('finalization_error'):
            raise RuntimeError(state['finalization_error'])
        failure = None
        try:
            # Close launch admission and stop writers while the archive pumps.
            if scope is not None:
                try:
                    scope.close_admission()
                except Exception as exc:
                    failure = exc
            try:
                settle_recovery()
            except Exception as exc:
                failure = exc
            deferred = deferred_wait_owners()
            # Revoke control even if recovery is blocked in archive publication.
            # Never touch a remote result handle before ownership handoff.
            if deferred and recovery['launcher'] is not None:
                try:
                    recovery['launcher'].close()
                except Exception as exc:
                    failure = failure or exc
            try:
                state['cleanup_errors'] = owned.close(
                    shutdown_deadline_ns=min(envelope.deadline_ns, time.monotonic_ns() + 5_000_000_000),
                    deferred_wait_owners=deferred)
                if not deferred and recovery['launcher'] is not None:
                    recovery['launcher'].close()
            except Exception as exc:
                failure = failure or exc
            # Cleanup/IPC failure must not skip independent writer shutdown.
            if scope is not None:
                receipt = scope.quiesce(envelope.deadline_ns)
                state['producer_quiescence'] = receipt.wire()
                if recovery['thread'] is not None and not recovery.get('settled'):
                    raise RuntimeError('recovery supervision remains unobserved after scope shutdown')
                if failure is not None:
                    raise failure
                if evidence_owner is not None:
                    for name in owned.stream_names:
                        final_streams[name] = evidence_owner.finish(name, receipt.wire())
                        if recovery['ledger'] is not None and name == proxy_spec['actor_id'] + REPLACEMENT_SUFFIX:
                            archive_path = Path(final_streams[name]['archive_directory'])
                            recovery['ledger'].final_prefix(archive_path.with_name(archive_path.name + '.final.json'))
            state['final_streams'] = final_streams
        except Exception as exc:
            failure = exc
        finally:
            if recovery['ledger'] is not None and not deferred_wait_owners():
                recovery['ledger'].close()
            try:
                if evidence_owner is not None and not evidence_owner.close():
                    raise RuntimeError('archive writer exit remains unobserved')
                if scope is not None:
                    retirement = scope.retire().wire()
                    state['producer_retirement'] = retirement
                    capture.durable_json(output / 'producer-retirement.json', retirement)
            except Exception as exc:
                state['retirement_error'] = type(exc).__name__ + ': ' + str(exc)
                if isinstance(exc, ScopeCleanupError):
                    state['producer_retirement'] = exc.observation.wire()
                failure = failure or exc
        if failure is not None:
            state['finalization_error'] = type(failure).__name__ + ': ' + str(failure)
            raise failure
        finalized = True

    def collect_and_classify(rr_evidence):
        if not finalized or deferred_wait_owners():
            raise RuntimeError('producer/publisher finalization required before raw freeze')
        required = validation["row_specs"][validation["row_ordinal"]]["required_evidence"]
        descriptor = fin_descriptor(output, plan, session.attempt, required)
        if descriptor is not None:
            capture.durable_json(output / FIN_DESCRIPTOR, descriptor)
        history = live_history_descriptor(output, plan, session.attempt, required,
                                          final_streams.get(proxy_spec["actor_id"]))
        if history is not None:
            capture.durable_json(output / LIVE_DESCRIPTOR, history)
        coverage_descriptor = a5_coverage_descriptor(output, plan, session.attempt, required)
        if coverage_descriptor is not None:
            capture.durable_json(output / A5_DESCRIPTOR, coverage_descriptor)
        accounting_descriptor = a2_accounting_descriptor(output, plan, session.attempt, required)
        if accounting_descriptor is not None:
            capture.durable_json(output / A2_DESCRIPTOR, accounting_descriptor)
        attestation_descriptor = b6_attestation_descriptor(output, plan, session.attempt, required)
        if attestation_descriptor is not None:
            capture.durable_json(output / B6_DESCRIPTOR, attestation_descriptor)
        identity_descriptor = b7_kernel_identity_descriptor(output, plan, session.attempt, required)
        if identity_descriptor is not None:
            capture.durable_json(output / B7_DESCRIPTOR, identity_descriptor)
        imported = {}
        for relative, path in output_files(output):
            name = attempt_store.raw_name(relative)
            if name in imported:
                raise ValueError("raw artifact name collision: " + name)
            imported[name] = (relative, path)
            session.cli.raw_import(root, session.attempt, name, path)
        listing = session.cli.collect_raw(root, session.attempt)
        listed = {entry["name"] for entry in listing}
        if listed != set(imported):
            raise ValueError("frozen raw set disagrees with the imported files")
        refs = []
        for entry in sorted(listing, key=lambda e: e["name"]):
            relative, _ = imported[entry["name"]]
            producer, subjects, domain, role, keys = artifact_metadata(relative, plan, rr_evidence)
            refs.append(attempt_store.artifact_ref("raw/" + entry["name"], entry["bytes"], entry["sha256"],
                                                   producer, subjects, domain, role, keys))
        session.collected(refs)
        state["a7"]["raw_artifacts"] = len(refs)

    def classify():
        result = session.classify(validation["analyzer_source_commit"])
        state["a7"].update(classified=True, classification=result["classification"],
                           reasons=result["reasons"], evidence=result["evidence"],
                           analyzer=result["analyzer"], supersedes_result=result.get("supersedes_result"))
        return result

    rr_evidence = {}
    try:
        scope = ProducerScope(envelope)
        capacity = validation['run']['cohort']['toolchain']['evidence_events']
        stream_bytes = max(65536, proxy_journal_bytes(capacity) - 64)
        evidence_owner = AcquisitionEvidence(output / 'stream-archives', envelope, ring_bytes=stream_bytes,
                                             quantum_bytes=min(stream_bytes, 256 << 10))
        owned.scope, owned.evidence_owner, owned.stream_bytes = scope, evidence_owner, stream_bytes
        actors.append(evidence_owner.pid)
        declare()
        try:
            if not {0, 1, 2, 3}.issubset(original_affinity):
                raise Blocker("zl4.issue77.harness.insufficient_exclusive_cpus", "four contract CPUs unavailable to collector",
                              expected="0-3", actual=attempt_store.affinity_text(original_affinity))
            os.sched_setaffinity(0, {3})
            pin(evidence_owner.pid, 3, 'archive')
            report = capture.environment(output)
            if report["environment_errors"]:
                state["environment_errors"] = report["environment_errors"]
                raise Blocker("zl4.issue77.harness.collector_not_armed", "collector environment errors", collector="perf")
            # The sampler keeps its own period. Handing it the plan's
            # responsiveness bound instead would make the decoder's check on
            # that bound circular -- it would be verifying a value it had just
            # supplied (ADR-0027).
            try:
                captured = capture.record(output, report, actors, plan["lead_s"] + plan["measure_s"] + plan["tail_s"],
                                          on_started=started, on_sample=sampling)
            finally:
                owned.release_holds()
            state["capture"] = captured
            if joins is None:
                # record() retains startup failures raised inside on_started as
                # its own error; that is a harness failure, not a perf one.
                raise Blocker("zl4.issue77.harness.preflight_failed",
                              "actors were not armed: " + str(captured.get("error")), field="on_started")
            if not released:
                raise Blocker("zl4.issue77.harness.collector_not_armed",
                              "measurement was not armed: " + str(captured.get("error")), collector="perf")
            session.stopped(detail="capture returned complete=%s" % bool(captured.get("complete")))
            recovered = True
            if operation in RECOVERY_OPERATIONS:
                recovered = join_recovery()
            state["released"] = released
            state["join_plan"] = joins
            # An RR export is written at generator exit. Every RR generator may
            # run until the row's precommitted harness deadline, measured from
            # the measurement start; one still running then is a recorded gap,
            # and killing it later destroys its only A8 source, which the store
            # then classifies as absent.
            late = []
            row_shape = validation["row_specs"][validation["row_ordinal"]]["shape"]
            deadline_ns = joins["begin_ns"] + int(row_shape["harness_deadline_s"] * 1e9)
            for actor in plan["actors"]:
                if actor["role"] == "generator" and actor.get("mode") == "rr":
                    try:
                        owned.children[actor["actor_id"]].wait(timeout=max(0.0, (deadline_ns - time.monotonic_ns()) / 1e9))
                    except subprocess.TimeoutExpired:
                        late.append(actor["actor_id"])
            finalize_producers()
            # Only quiescent, durably witnessed stream prefixes feed offline joins.
            decoded, joined, runner_gaps, runner_notes, rr_evidence = join_capture(
                output, plan, joins, report, observer.capture, late_generators=late,
                host_reference=reference, reference_context=context,
                proxy_run_id=list(proxy_identity["run_id"]),
                stream_witness=final_streams[proxy_spec['actor_id']],
                incarnation_declaration=recovery.get('incarnation_declaration'),
                authenticate=partial(verify_reference, verifier=verifier) if verifier is not None else None)
            # `unresolved_identity_records` travels with the rest: a record
            # perf could not attribute is a property of this attempt, not a
            # detail of the decode step, and the joins report the ones that
            # cost coverage as their own gaps.
            state["decode"] = {k: decoded.get(k) for k in
                               ("decode_complete", "loss_free_observed", "event_count",
                                "parse_errors", "unresolved_identity_records")}
            state["joins"] = joined
            state["runner_gaps"] = runner_gaps
            state["runner_notes"] = runner_notes
            blockers = joined["gaps"] + runner_gaps
            state["software_acquisition_complete"] = (bool(captured.get("complete")) and released and not blockers
                                                      and recovered and not state["cleanup_errors"])
        except Exception as exc:
            state["error"] = type(exc).__name__ + ": " + str(exc)
            try:
                finalize_producers()
            except Exception as cleanup_exc:
                state['finalization_error'] = type(cleanup_exc).__name__ + ': ' + str(cleanup_exc)
            if session is not None and session.terminal is None:
                code = exc.code if isinstance(exc, Blocker) else "zl4.issue77.harness.preflight_failed"
                phase = "post-capture" if "capture" in state else "pre-capture"
                detail = dict(exc.detail) if isinstance(exc, Blocker) else {"field": type(exc).__name__, "path": phase}
                state["a7"]["abort"] = {"code": code, "detail": detail}
                session.abort(code, state["error"][:2000], **detail)
        if session is not None:
            settle_recovery()
            if state.get("cleanup_errors") is None:
                state["cleanup_errors"] = owned.close(deferred_wait_owners=deferred_wait_owners())
                if state["cleanup_errors"]:
                    state["software_acquisition_complete"] = False
            if session.terminal is None:
                try:
                    collect_and_classify(rr_evidence)
                except Exception as exc:
                    # A failed freeze must still end the attempt causally, or the
                    # row is stranded non-terminal and cannot be repaired; and it
                    # is never software completion.
                    state["software_acquisition_complete"] = False
                    state["error"] = state.get("error") or (type(exc).__name__ + ": " + str(exc))
                    state["a7"]["collect_error"] = type(exc).__name__ + ": " + str(exc)
                    if session.terminal is None:
                        state["a7"]["abort"] = {"code": "zl4.issue77.harness.preflight_failed",
                                                "detail": {"field": type(exc).__name__, "path": "collect"}}
                        session.abort("zl4.issue77.harness.preflight_failed", state["a7"]["collect_error"][:2000],
                                      field=type(exc).__name__, path="collect")
            classify()
    except (StoreError, Exception) as exc:
        state.setdefault("error", type(exc).__name__ + ": " + str(exc))
        state["a7"]["error"] = type(exc).__name__ + ": " + str(exc)
        state["software_acquisition_complete"] = False
    finally:
        try:
            settle_recovery()
        except Exception as exc:  # never lose the summary over a late supervisor
            state["a7"]["recovery_settle_error"] = type(exc).__name__ + ": " + str(exc)
        if state.get("cleanup_errors") is None:
            state["cleanup_errors"] = owned.close(deferred_wait_owners=deferred_wait_owners())
        # `late` is folded exactly once, here: close() never returns it.
        state["cleanup_errors"] = list(state["cleanup_errors"]) + owned.late
        if state["cleanup_errors"]:
            state["software_acquisition_complete"] = False
            state.setdefault("error", "cleanup failed")
        if not state["a7"].get("classified"):
            state["software_acquisition_complete"] = False
        try:
            finalize_producers()
        except Exception as exc:
            state['finalization_error'] = type(exc).__name__ + ': ' + str(exc)
            state['software_acquisition_complete'] = False
        finally:
            if evidence_owner is not None:
                evidence_owner.close()
            if recovery['launcher'] is not None:
                recovery['launcher'].close()
            if scope is not None:
                scope.close()
        os.sched_setaffinity(0, original_affinity)
        capture.durable_json(output / RUNNER_SUMMARY, state)
    return state


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--host-reference-fd", type=int)
    parser.add_argument("--verifier-key", type=Path)
    parser.add_argument("--attestor", nargs="+")
    parser.add_argument("--containment-helper", type=Path)
    parser.add_argument("--attempt-cgroup", type=Path)
    parser.add_argument("--contained", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--expected-plan-sha256", help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    if not args.contained and (args.containment_helper is None or args.attempt_cgroup is None):
        parser.error("--containment-helper and --attempt-cgroup are required; no uncontained acquisition")
    plan = load(args.plan)
    plan_hash = hashlib.sha256(json.dumps(plan, sort_keys=True, separators=(",", ":")).encode('utf-8')).hexdigest()
    if args.contained:
        if (args.containment_helper is not None or args.attempt_cgroup is None or
                args.expected_plan_sha256 != plan_hash or
                args.host_reference_fd not in (None, NAMESPACE_FD)):
            parser.error("invalid contained acquisition handoff")
        envelope = AttemptEnvelope.inherit(args.attempt_cgroup, plan.get('attempt_budget_ns'), namespace_fd=args.host_reference_fd)
        try:
            verifier = HmacSigner(args.verifier_key.read_bytes()) if args.verifier_key else None
            result = acquire(plan, args.output, envelope=envelope, host_reference_fd=envelope.namespace_fd,
                             attestor=args.attestor, verifier=verifier)
            return 0 if result["software_acquisition_complete"] else 2
        finally:
            envelope.close()
    if args.expected_plan_sha256 is not None:
        parser.error("native envelope fields are not outer invocation options")
    validate_execution(plan)
    # This process reads input only. All acquisition/store/archive output is
    # produced by the child the native helper creates atomically in the domain.
    child = [sys.executable, '-B', str(Path(__file__).resolve()), '--contained',
             '--plan', str(args.plan.resolve()), '--output', str(args.output.resolve()),
             '--attempt-cgroup', str(args.attempt_cgroup.resolve()), '--expected-plan-sha256', plan_hash]
    if args.host_reference_fd is not None:
        child.extend(['--host-reference-fd', str(NAMESPACE_FD)])
    if args.verifier_key is not None:
        child.extend(['--verifier-key', str(args.verifier_key.resolve())])
    if args.attestor is not None:
        child.extend(['--attestor', *args.attestor])
    observation = run_contained(args.containment_helper.resolve(), args.attempt_cgroup.resolve(),
                                plan.get('attempt_budget_ns'), child, handoff=True,
                                namespace_fd=args.host_reference_fd)
    # The return observation is not a durable final-prefix witness or A7 pass.
    print(json.dumps(observation.__dict__, sort_keys=True))
    return 0 if observation.outcome == 'natural' else 2


if __name__ == "__main__":
    raise SystemExit(main())
