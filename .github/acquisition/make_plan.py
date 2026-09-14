#!/usr/bin/env python3
"""Write the smallest representative `zl4-acquisition-plan` v2 for one capture.

This exists to exercise the Step 2B software path outside fixtures: real proxy
evidence build, real `bench` generators and backends, real perf capture, the
ptrace creator observer, the live journal, and canonical A7 publication
through `zl4-validation`. It is NOT Task 4 and the row it declares is NOT a
contract row:

  * it declares 2 slow readers and 4 victim connections, not the §2 capacity
    profile's 10 and 16;
  * it declares `start_victims_after_all_readers_paused: false`, because the
    runner releases every generator on one gate and no reader-paused barrier
    exists — a §4 mixed row requires true;
  * it requires only `a8.payload_verification`, so no safety, memory, CPU
    attribution, charge or recovery claim can rest on it;
  * it names an unaudited vendor kernel cell, which §6 makes `unestablished`
    for any charge claim.

Every declared value must be true of what the argv actually does. The two
victim generators reach independent backends by using the same port on
different loopback addresses, which is why `bench` takes `[host:]port` and why
`runner.validate` compares only the port.

A run cohort must accept both compiled layouts (`verifyRun` refuses an
`IncompleteAcceptedBinaries` cohort), because the slot layout is the only
precommitted build delta a contender may differ by. Both proxies are therefore
declared from the same source and toolchain; this row runs the four-slot one.

Usage:
  make_plan.py --proxy4 <zl4> --proxy8 <zl4> --bench <bench>
               --cli <zl4-validation> --config <zl4.conf> --store <root>
               --commit <sha> --zig <zig binary> --zig-version <v>
               --output <plan.json>
"""
import argparse
import hashlib
import json
import os
from pathlib import Path

PORT = 8501           # both victim listeners: 127.0.0.1 and 127.0.0.2
SLOW_PORT = 8502      # the slow readers' own listener and backend
BACKENDS = {"bv1": 9501, "bv2": 9502, "bs": 9503}
WIRE = {"bv1": 11, "bv2": 12, "bs": 10}
DURATION_S = 10
HARNESS_DEADLINE_S = 60
LEAD_S, TAIL_S, SETTLE_S, WARMUP_S = 2, 2, 5, 5
VICTIM_BYTES, VICTIM_CONNS_EACH = 64, 2
SLOW_READERS, SLOW_BYTES, SLOW_PAUSE_MS = 2, 1 << 20, 6000
# `fin.Options.initial_read` is fixed at 128 KiB and is not settable from the
# command line, so the row may only ever declare that value.
SLOW_INITIAL_READ = 128 << 10
SLOTS, ZEROCOPY_MIN, EVIDENCE_EVENTS = 4, 16384, 65536
CONTENDER = "zc4"
# An Azure vendor kernel with no source package audit. §6 makes such a cell
# `unestablished` for any charge claim; the flag records the upstream v6.17
# expectation, and nothing in this row rests on it.
KERNEL_CELL = {"key": "azure-6.17-unaudited", "declared_upstream_tag": "v6.17",
               "expected_sendmsg_zc_charged": True}

CONFIG = {"workers": 1, "buffers": 8192, "buffer_size": 32768, "recv_high": 524288,
          "zerocopy": True, "zerocopy_min": ZEROCOPY_MIN, "recv_bundle": False,
          "drain_timeout_ms": 10000, "idle_timeout_s": 60, "sq_entries": 4096,
          "so_sndbuf": None, "so_rcvbuf": None}
PLACEMENT = {"proxy_cpu": 0, "backend_cpu": 1, "generator_cpu": 2, "collector_cpu": 3}


def sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as stream:
        for block in iter(lambda: stream.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def build(args):
    toolchain = {"zig_version": args.zig_version, "zig_binary_sha256": sha256(args.zig),
                 "target": "x86_64-linux-gnu", "optimize": "ReleaseFast",
                 "evidence_events": EVIDENCE_EVENTS,
                 # `verifyRun` requires these strictly ascending, so the
                 # fingerprint of one cohort cannot depend on the order an
                 # operator happened to type the options in.
                 "base_build_options": sorted(["-Drelease=true",
                                               "-Devidence-events=%d" % EVIDENCE_EVENTS])}
    proxy, bench, cli = sha256(args.proxy4), sha256(args.bench), sha256(args.cli)
    proxy8 = sha256(args.proxy8)
    if proxy == proxy8:
        raise SystemExit("the two proxy layouts hashed identically; check the build options")

    def binary(role, kind, digest, path, slots=None):
        return {"role": role, "kind": kind, "sha256": digest, "path": str(path),
                "source_commit": args.commit, "dirty": False, "toolchain": toolchain,
                "experimental_zc_slots": slots}

    binaries = [binary("proxy4", "proxy", proxy, args.proxy4, 4),
                binary("proxy8", "proxy", proxy8, args.proxy8, 8),
                binary("bench", "bench", bench, args.bench),
                binary("validation-cli", "collector", cli, args.cli)]

    payload = {"v1": os.urandom(16).hex(), "v2": os.urandom(16).hex()}

    def victim(name, wire, backend, host):
        argv = [str(args.bench), "rr", "%s:%d" % (host, PORT), str(VICTIM_CONNS_EACH),
                str(VICTIM_BYTES), str(DURATION_S), "--request-evidence", "--verify-payload",
                "--payload-run-id", payload[name], "--generator-id", str(wire),
                "--backend-id", str(WIRE[backend])]
        return {"actor_id": name, "role": "generator", "mode": "rr", "cpu": 2, "argv": argv,
                "sha256": bench, "binary": "bench", "wire_id": wire, "backend_id": backend,
                "listener": "%s:%d" % (host, PORT), "payload_run_id": payload[name]}

    def backend(name):
        return {"actor_id": name, "role": "backend", "mode": None, "cpu": 1,
                "argv": ([str(args.bench), "server", "127.0.0.1:%d" % BACKENDS[name]]
                         + (["--fin", str(SLOW_READERS), str(SLOW_BYTES), str(SLOW_PAUSE_MS)]
                            if name == "bs" else [])),
                "sha256": bench, "binary": "bench", "wire_id": WIRE[name],
                "backend_id": name,
                "listener": ("127.0.0.1:%d" % SLOW_PORT) if name == "bs"
                            else "%s:%d" % ("127.0.0.1" if name == "bv1" else "127.0.0.2", PORT)}

    actors = [
        {"actor_id": "p", "role": "proxy", "mode": None, "cpu": 0,
         "argv": [str(args.proxy4), "-c", str(args.config)], "sha256": proxy,
         "binary": "proxy4", "expected_setups": 1, "slots": SLOTS,
         "config_source": str(args.config), "config_sha256": sha256(args.config)},
        {"actor_id": "slow", "role": "generator", "mode": "slow-reader", "cpu": 2,
         "argv": [str(args.bench), "slowread", "127.0.0.1:%d" % SLOW_PORT, str(SLOW_READERS),
                  str(SLOW_BYTES), str(SLOW_PAUSE_MS), "fin"],
         "sha256": bench, "binary": "bench", "wire_id": 1, "backend_id": "bs",
         "listener": "127.0.0.1:%d" % SLOW_PORT},
        victim("v1", 2, "bv1", "127.0.0.1"),
        victim("v2", 3, "bv2", "127.0.0.2"),
        backend("bs"), backend("bv1"), backend("bv2")]

    victims = {"size_bytes": VICTIM_BYTES, "connections": VICTIM_CONNS_EACH * 2,
               "generators": 2, "generator_actor_ids": ["v1", "v2"], "closed_loop": True,
               "think_time_us": 0, "reconnect": "as_needed",
               "rotate_connections_for_first_samples": False, "min_first_exchanges": 4,
               "min_steady_exchanges": 100, "per_request_deadline_ms": 100}
    readers = {"request_bytes": SLOW_BYTES, "initial_read_bytes": SLOW_INITIAL_READ,
               "pause_ms": SLOW_PAUSE_MS, "shutdown_write_required": True, "require_eof": True,
               "backend_half_close": True, "slow_readers": SLOW_READERS,
               "slow_reader_generators": 1}
    row_spec = {
        "family": "safety", "comparison": "none", "comparison_set": 1, "role": "standalone",
        "shape": {"workload": {"mixed": {"slow_readers": readers, "victims": victims,
                                         # The runner releases every generator on
                                         # one gate: there is no reader-paused
                                         # barrier, so this row does not have one.
                                         "start_victims_after_all_readers_paused": False,
                                         "separate_backend_listeners": True}},
                  "backend_listeners": 3, "fresh_proxy": True, "fresh_arena": True,
                  "fresh_backends": True, "byte_verified_warmup_exchanges": 1,
                  "warmup_s": WARMUP_S, "settle_s": SETTLE_S, "duration_s": DURATION_S,
                  "harness_deadline_s": HARNESS_DEADLINE_S, "rotation": "none"},
        "contender": CONTENDER, "threshold_semantics": "shape_declared", "config": CONFIG,
        "placement": PLACEMENT,
        "memlock": {"case": "none", "soft_bytes": None, "hard_bytes": None,
                    "expect_positive_refusal": False, "opcode": "none"},
        "kernel_cell": KERNEL_CELL["key"],
        "schedule": {"round_index": 0, "round_count": 1, "round_order": [CONTENDER],
                     "lead_allocation": [{"contender": CONTENDER, "rounds_led": 1}],
                     "position_in_round": 0, "bracket_baseline": None},
        # A8 only. Every other key is reserved with no production verifier, so
        # offering one would be an analyzer defect and requiring one would make
        # the attempt invalid for a reason this row is not built to answer.
        "required_evidence": [{"key": "a8.payload_verification", "subject_actor_id": name,
                               "producer_actor_id": name} for name in ("v1", "v2")],
        "required_tools": []}

    return {"schema": "zl4-acquisition-plan", "version": 2, "operation": "capture",
            "epoch": os.urandom(16).hex(), "measure_s": DURATION_S, "lead_s": LEAD_S,
            "tail_s": TAIL_S, "settle_s": SETTLE_S, "collector_cpu": 3, "port": PORT,
            "warmup_hex": os.urandom(64).hex(),
            "validation": {"cli": str(args.cli), "cli_sha256": cli, "root": str(args.store),
                           "analyzer_source_commit": args.commit,
                           "run": {"run_id": os.urandom(16).hex(),
                                   "cohort": {"source_commit": args.commit, "dirty": False,
                                              "toolchain": toolchain,
                                              "accepted_binaries": [
                                                  {"role": "proxy4", "kind": "proxy",
                                                   "sha256": proxy, "experimental_zc_slots": 4},
                                                  {"role": "proxy8", "kind": "proxy",
                                                   "sha256": proxy8, "experimental_zc_slots": 8},
                                                  {"role": "bench", "kind": "bench",
                                                   "sha256": bench, "experimental_zc_slots": None},
                                                  {"role": "validation-cli", "kind": "collector",
                                                   "sha256": cli, "experimental_zc_slots": None}]},
                                   "kernel_cells": [KERNEL_CELL]},
                           "row_specs": [row_spec], "row_ordinal": 0, "attempt_no": 1,
                           "supersession": None},
            "binaries": binaries, "actors": actors}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("proxy4", "proxy8", "bench", "cli", "config", "store", "output", "zig"):
        parser.add_argument("--" + name, required=True, type=Path)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--zig-version", required=True)
    args = parser.parse_args(argv)
    plan = build(args)
    args.output.write_text(json.dumps(plan, indent=2, sort_keys=False) + "\n")
    print("wrote %s" % args.output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
