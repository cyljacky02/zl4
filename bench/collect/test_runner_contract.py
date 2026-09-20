"""Acquisition plan acceptance: pure `validate` rules, including the rollback
operations, the row/plan reconciliation and the canonical A7 block. No child,
file or verdict is involved.
"""
import copy
import unittest

import json
from pathlib import Path
import tempfile
import subprocess
import sys

from attempt_store import AttemptId
from runner import (validate, artifact_metadata, rr_generator_ids, actor_argv,
                    await_readiness, live_history_descriptor, a5_coverage_descriptor,
                    a2_accounting_descriptor, row_required_evidence, A5_SOURCES,
                    A2_ARCHIVE, A2_SOURCES, Blocker, b6_attestation_descriptor,
                    b6_chain_files, B6_REPLACEMENT_DIR, B6_SOURCES, B6_CAPTURES,
                    b7_kernel_identity_descriptor, B7_SOURCES, B7_VENDOR_AUDIT, B7_RELEASE,
                    retain_kernel_attempt, KERNEL_ATTEMPT_LOCK, KERNEL_ATTEMPT_PENDING)

COMMIT = "0ec60cace7729bf49dee97026b9da101f8fcf40f"
TOOLCHAIN = {"zig_version": "0.16.0", "zig_binary_sha256": "c0ffee00" * 8, "target": "x86_64-linux-gnu",
             "optimize": "ReleaseFast", "evidence_events": 65536, "base_build_options": ["-Devidence-events=65536"]}
PROXY8, PROXY4, BENCH, BACKEND, CLI = "8" * 64, "4" * 64, "b" * 64, "e" * 64, "c" * 64
CONF, CONF_OFF = "1" * 64, "2" * 64
PAYLOAD = {"v1": "deadbeef000102030405060708090a0b", "v2": "deadbeef000102030405060708090a0c"}
VICTIMS = {"size_bytes": 64, "connections": 16, "generators": 2, "generator_actor_ids": ["v1", "v2"],
           "closed_loop": True, "think_time_us": 0, "reconnect": "as_needed",
           "rotate_connections_for_first_samples": True, "min_first_exchanges": 100,
           "min_steady_exchanges": 10000, "per_request_deadline_ms": 100}
# Scenario timing is independent of the collector-owned evidence hold.
FIN = {"request_bytes": 8388608, "initial_read_bytes": 131072, "pause_ms": 12000, "shutdown_write_required": True,
       "require_eof": True, "backend_half_close": True, "slow_readers": 10, "slow_reader_generators": 1}


def binary(role, kind, sha, path, slots=None):
    return {"role": role, "kind": kind, "sha256": sha, "path": path, "source_commit": COMMIT, "dirty": False,
            "toolchain": TOOLCHAIN, "experimental_zc_slots": slots}


def row_spec(workload, slots=8, zerocopy_min=16384, required=None):
    contender = ("zc" if zerocopy_min else "off") + str(slots)
    return {"family": "safety", "comparison": "none", "comparison_set": 1, "role": "standalone",
            "shape": {"workload": workload, "backend_listeners": 2, "fresh_proxy": True, "fresh_arena": True,
                      "fresh_backends": True, "byte_verified_warmup_exchanges": 1, "warmup_s": 5, "settle_s": 5,
                      "duration_s": 10, "harness_deadline_s": 60, "rotation": "none"},
            "contender": contender, "threshold_semantics": "shape_declared",
            "config": {"workers": 1, "buffers": 8192, "buffer_size": 32768, "recv_high": 524288,
                       "zerocopy": bool(zerocopy_min), "zerocopy_min": zerocopy_min, "recv_bundle": False,
                       "drain_timeout_ms": 10000, "idle_timeout_s": 60, "sq_entries": 4096, "so_sndbuf": None,
                       "so_rcvbuf": None},
            "placement": {"proxy_cpu": 0, "backend_cpu": 1, "generator_cpu": 2, "collector_cpu": 3},
            "memlock": {"case": "none", "soft_bytes": None, "hard_bytes": None, "expect_positive_refusal": False,
                        "opcode": "none"},
            "kernel_cell": "v6.17",
            "schedule": {"round_index": 0, "round_count": 1, "round_order": [contender],
                         "lead_allocation": [{"contender": contender, "rounds_led": 1}], "position_in_round": 0,
                         "bracket_baseline": None},
            "required_evidence": required if required is not None else [
                {"key": "a8.payload_verification", "subject_actor_id": "v1", "producer_actor_id": "v1"},
                {"key": "a8.payload_verification", "subject_actor_id": "v2", "producer_actor_id": "v2"}],
            "required_tools": []}


def base(operation="capture", slots=8, zerocopy_min=16384):
    def actor(name, role, mode=None, wire_id=None, backend_id=None):
        value = {"actor_id": name, "role": role, "mode": mode,
                 "cpu": {"proxy": 0, "backend": 1, "generator": 2}[role], "argv": ["/opt/bench", "rr"],
                 "sha256": BENCH, "binary": "bench"}
        if role == "proxy":
            value.update(expected_setups=1, slots=slots, sha256=PROXY8 if slots == 8 else PROXY4,
                         binary="proxy8" if slots == 8 else "proxy4", argv=["/opt/zl4", "-c", "/etc/zl4.conf"],
                         config_source="/etc/zl4.conf", config_sha256=CONF)
        else:
            value.update(wire_id=wire_id, backend_id=backend_id or name, listener=backend_id or name)
            if role == "backend":
                value.update(sha256=BACKEND, binary="backend", argv=["/opt/backend"])
        if mode == "slow-reader":
            # The collector separately holds post-work evidence publication.
            value.update(argv=["/opt/bench", "slowread", backend_id or name,
                               str(FIN["slow_readers"]), str(FIN["request_bytes"]),
                               str(FIN["pause_ms"]), "fin"])
        if mode == "rr":
            value.update(payload_run_id=PAYLOAD[name],
                         argv=["/opt/bench", "rr", "127.0.0.1:1002", "8", "64", "10", "--request-evidence",
                               "--verify-payload", "--payload-run-id", PAYLOAD[name], "--generator-id",
                               str(wire_id), "--backend-id", str({"b1": 10, "b2": 11}[backend_id])])
        return value
    victims, fin = copy.deepcopy(VICTIMS), copy.deepcopy(FIN)
    workload = {"mixed": {"slow_readers": fin, "victims": victims, "start_victims_after_all_readers_paused": True,
                          "separate_backend_listeners": True}}
    required = None
    if operation == "silent-peer":
        # victim_window_s is the row's own victim window; nothing here or in
        # the store reconciles it with duration_s, so it is kept equal to it.
        workload = {"silent_peer": {"victims": 10, "hardstop_s": 15, "replacement_s": 30, "victim_window_s": 10,
                                    "background": victims}}
    elif operation.startswith("rollback"):
        workload = {"rollback": {"swap_at_s": 5, "byte_verify": True, "background": victims}}
    if operation != "capture":
        required = row_spec(workload)["required_evidence"] + [
            {"key": "a6.hardstop_history", "subject_actor_id": "p", "producer_actor_id": "collector"}]
    plan = {"schema": "zl4-acquisition-plan", "version": 7, "operation": operation, "epoch": "0" * 32,
            "attempt_budget_ns": 120_000_000_000,
            "measure_s": 10, "lead_s": 1, "tail_s": 1, "settle_s": 5, "collector_cpu": 3,
            "port": 1002, "warmup_hex": "00" * 64,
            # Precommitted responsiveness deadlines, one per component kind
            # (ADR-0027). The collector's must be at least as loose as its
            # sampling period, which is the sampler's own configuration.
            "health_deadlines": {"proxy": 500_000_000, "generator": 250_000_000,
                                 "backend": 250_000_000, "collector": 100_000_000},
            # The cadence each wire producer is handed. The collector has
            # none: its sampler keeps its own period (ADR-0027).
            "health_periods": {"proxy": 50_000_000, "generator": 50_000_000, "backend": 50_000_000},
            "validation": {"cli": "/opt/zl4-validation", "cli_sha256": CLI, "root": "/var/zl4-store",
                           "analyzer_source_commit": COMMIT,
                           "run": {"run_id": "0123456789abcdef0123456789abcdef",
                                   "cohort": {"source_commit": COMMIT, "dirty": False, "toolchain": TOOLCHAIN,
                                              "accepted_binaries": [
                                                  {"role": "proxy8", "kind": "proxy", "sha256": PROXY8, "experimental_zc_slots": 8},
                                                  {"role": "proxy4", "kind": "proxy", "sha256": PROXY4, "experimental_zc_slots": 4},
                                                  {"role": "bench", "kind": "bench", "sha256": BENCH, "experimental_zc_slots": None},
                                                  {"role": "backend", "kind": "backend", "sha256": BACKEND, "experimental_zc_slots": None},
                                                  {"role": "validation-cli", "kind": "collector", "sha256": CLI, "experimental_zc_slots": None}]},
                                   "kernel_cells": [{"key": "v6.17", "declared_upstream_tag": "v6.17", "expected_sendmsg_zc_charged": True}]},
                           "row_specs": [row_spec(workload, slots, zerocopy_min, required)], "row_ordinal": 0,
                           "attempt_no": 1, "supersession": None},
            "binaries": [binary("proxy8", "proxy", PROXY8, "/opt/zl4", 8), binary("proxy4", "proxy", PROXY4, "/opt/zl4-four", 4),
                         binary("bench", "bench", BENCH, "/opt/bench"), binary("backend", "backend", BACKEND, "/opt/backend"),
                         binary("validation-cli", "collector", CLI, "/opt/zl4-validation")],
            "actors": [actor("p", "proxy"), actor("s", "generator", "slow-reader", 1, "b1"),
                       actor("v1", "generator", "rr", 2, "b1"), actor("v2", "generator", "rr", 3, "b2"),
                       actor("b1", "backend", None, 10), actor("b2", "backend", None, 11)]}
    if operation != "capture":
        plan.update(host_reference_authenticated=True, swap_at_s=5)
        config = plan["validation"]["row_specs"][0]["config"]
        if operation == "rollback-off":
            plan["replacement"] = {"executable": "/opt/zl4", "executable_sha256": PROXY8, "config_source": "/etc/zl4-off.conf",
                                   "config_sha256": CONF_OFF, "argv": ["/opt/zl4", "-c", "/etc/zl4-off.conf"],
                                   "expected_config": dict(config, slots=8, zerocopy=False, zerocopy_min=0)}
        else:
            plan["replacement"] = {"executable": "/opt/zl4-four", "executable_sha256": PROXY4, "config_source": "/etc/zl4.conf",
                                   "config_sha256": CONF, "argv": ["/opt/zl4-four", "-c", "/etc/zl4.conf"],
                                   "expected_config": dict(config, slots=4)}
        plan['replacement']['component'] = dict(component_id='p', role='proxy', cpus=[0],
                                                 applicability='external-unique-ownership-v1')
    return plan


def one_second_row():
    """The same plan with a one-second measurement window, argv included."""
    plan = base()
    plan["measure_s"] = 1
    plan["validation"]["row_specs"][0]["shape"]["duration_s"] = 1
    for actor in plan["actors"]:
        if actor.get("mode") == "rr":
            actor["argv"][5] = "1"
    plan["health_deadlines"] = dict(plan["health_deadlines"], proxy=500_000_000)
    return plan


class RunnerContractTests(unittest.TestCase):
    def test_replacement_requires_predeclared_logical_component_applicability(self):
        plan = base('silent-peer')
        # A concrete replacement proof alone cannot authorize a future thread
        # to own the original proxy's logical health component.
        plan['replacement'].pop('component', None)
        self.rejects(plan, 'replacement component declaration')

    def test_replacement_cannot_relabel_logical_slot_role_or_applicability(self):
        for change in ({'component_id': 'v1'}, {'role': 'generator'}, {'cpus': [3]},
                       {'cpus': [False]}, {'applicability': 'from-first-health-frame'},
                       {'applicability': 'continuous-through-replacement'}):
            with self.subTest(change=change):
                plan = base('silent-peer')
                plan['replacement']['component'].update(change)
                self.rejects(plan, 'replacement component declaration')
        plan = base('silent-peer')
        self.assertIs(validate(plan), plan)

    def rejects(self, plan, message):
        with self.assertRaisesRegex(ValueError, message):
            validate(plan)

    def test_capture_and_all_recovery_operations_are_accepted_when_consistent(self):
        for operation in ("capture", "silent-peer", "rollback-off", "rollback-four"):
            with self.subTest(operation):
                plan = base(operation)
                self.assertIs(validate(plan), plan)

    def test_every_component_kind_must_precommit_a_bounded_deadline(self):
        """Precommitted is not "whatever the plan likes".

        A bound at or above the row lets one pair of publications span the
        whole thing and read `healthy`, which is the favourable reading the
        criterion exists to prevent. The ceiling is section 5's own number:
        it fails any request at or above one second.
        """
        plan = base()
        self.assertIs(validate(plan), plan)
        row_ns = int(plan["measure_s"] * 1e9)
        for label, value in (("at the row", row_ns), ("past the row", row_ns * 2),
                             ("at one second", 1_000_000_000 + 1), ("zero", 0),
                             ("negative", -1), ("float", 1.0)):
            broken = base()
            broken["health_deadlines"]["generator"] = value
            with self.subTest(label=label):
                self.rejects(broken, "precommit a responsiveness deadline")
        for label, change in (("missing kind", lambda d: d.pop("collector")),
                              ("extra kind", lambda d: d.update(sampler=1)),
                              ("not a mapping", None)):
            broken = base()
            if change is None:
                broken["health_deadlines"] = 50_000_000
            else:
                change(broken["health_deadlines"])
            with self.subTest(label=label):
                self.rejects(broken, "precommit a responsiveness deadline")
        broken = base()
        del broken["health_deadlines"]
        self.rejects(broken, "precommit a responsiveness deadline")

    def test_every_wire_producer_must_precommit_a_publication_cadence(self):
        """Publication density is a harness property, not a workload one.

        Run 7's actor journals published per socket operation -- 78,907 and
        85,818 frames a second -- and filled a 256 MiB journal about six
        seconds into a ten-second row. What bounds the wire is the cadence the
        collector hands the producer, so the plan has to state it, and a
        cadence looser than the bound could never meet the bound.
        """
        plan = base()
        self.assertIs(validate(plan), plan)
        loose = plan["health_deadlines"]["generator"] + 1
        for label, value in (("looser than its deadline", loose), ("zero", 0),
                             ("negative", -1), ("float", 1.0), ("absent", None)):
            broken = base()
            broken["health_periods"]["generator"] = value
            with self.subTest(label=label):
                self.rejects(broken, "precommit a publication cadence")
        for label, change in (("missing kind", lambda d: d.pop("backend")),
                              ("not a mapping", None),
                              # The collector's sampler keeps its own period
                              # and is judged against it on its own rows, so a
                              # plan declaring one is the circularity
                              # ADR-0027 rejected, not an extra field.
                              ("the collector's", lambda d: d.update(collector=1))):
            broken = base()
            if change is None:
                broken["health_periods"] = 50_000_000
            else:
                change(broken["health_periods"])
            with self.subTest(label=label):
                self.rejects(broken, "precommit a publication cadence")
        broken = base()
        del broken["health_periods"]
        self.rejects(broken, "precommit a publication cadence")

    def test_the_cadence_must_fit_the_journal(self):
        """Bounded storage is arithmetic over the cadence, not a bigger file.

        A producer publishes from launch to exit; the native authority grants
        one complete attempt envelope, including startup and publication. At
        the declared period that span costs a computable number of frames, and
        at most half the 256 MiB journal may go to them -- the rest is the
        budget for the frames the cadence may never elide. Overflow past that
        stays fail-closed: the wire sets its sticky bit, stops publishing, and
        a flagged producer can no longer state a positive claim.
        """
        from actor_health import JOURNAL_BYTES, FRAME_BYTES, CADENCE_SHARE, cadence_budget
        plan = base()
        self.assertIs(validate(plan), plan)
        span_ns = plan['attempt_budget_ns']
        # The floor the arithmetic implies, derived here rather than asserted
        # as a constant, so a change to either number moves the test with it.
        allowed = JOURNAL_BYTES // CADENCE_SHARE // FRAME_BYTES
        floor = -(-span_ns // (allowed - 1))
        self.assertTrue(cadence_budget(floor, span_ns)[1] * CADENCE_SHARE <= JOURNAL_BYTES)
        ok = base()
        ok["health_periods"]["generator"] = floor
        self.assertIs(validate(ok), ok)
        broken = base()
        broken["health_periods"]["generator"] = floor - 1
        self.rejects(broken, "past the journal's cadence share")
        broken = base()
        broken["health_periods"]["backend"] = 1
        self.rejects(broken, "declare a longer publication period")
        # Derivation alone verifies the arithmetic against itself: halving the
        # frame ceiling, doubling the journal or spending the whole journal on
        # the cadence all move the floor and the derived case with it. The
        # concrete pair pins where the floor actually falls on the row the
        # fixture declares -- 2 ms in, one millisecond out over 120 seconds.
        self.assertLess(floor, 2_000_000)
        self.assertGreater(floor, 1_000_000)
        accepted = base()
        accepted["health_periods"]["generator"] = 2_000_000
        self.assertIs(validate(accepted), accepted)
        refused = base()
        refused["health_periods"]["generator"] = 1_000_000
        self.rejects(refused, "past the journal's cadence share")

    def test_canonical_six_second_pause_fifteen_second_row_and_argv_agreement(self):
        """The actual workload need not outlast collector-owned evidence."""
        plan = base()
        self.assertIs(validate(plan), plan)
        slow = next(a for a in plan["actors"] if a.get("mode") == "slow-reader")
        row = plan["validation"]["row_specs"][plan["validation"]["row_ordinal"]]
        readers = row["shape"]["workload"]["mixed"]["slow_readers"]
        # Evidence lifetime is explicitly held by the collector, not by pause.
        plan["measure_s"] = 15
        row["shape"]["duration_s"] = 15
        readers["pause_ms"] = 6000
        slow["argv"][5] = "6000"
        for actor in plan["actors"]:
            if actor.get("mode") == "rr":
                actor["argv"][5] = "15"
        self.assertIs(validate(plan), plan)
        for label, change in (("wrong connection count", (3, "11")),
                              ("wrong request size", (4, "4096")),
                              ("stall disagreeing with the row", (5, "20000"))):
            broken = base()
            reader = next(a for a in broken["actors"] if a.get("mode") == "slow-reader")
            reader["argv"] = list(reader["argv"])
            reader["argv"][change[0]] = change[1]
            with self.subTest(label=label):
                self.rejects(broken, "disagrees with the row's declared readers")
        for label, argv in (
                ("not slowread", ["/opt/bench", "rr", slow["listener"], "10", "8388608", "12000", "fin"]),
                ("another listener", ["/opt/bench", "slowread", "elsewhere", "10", "8388608", "12000", "fin"]),
                ("truncated", ["/opt/bench", "slowread", slow["listener"], "10", "8388608", "12000"])):
            broken = base()
            next(a for a in broken["actors"] if a.get("mode") == "slow-reader")["argv"] = argv
            with self.subTest(label=label):
                self.rejects(broken, "slow-reader argv must be")
        for label, index, value in (("octal stall", 5, "012000"), ("signed count", 3, "+10")):
            broken = base()
            reader = next(a for a in broken["actors"] if a.get("mode") == "slow-reader")
            reader["argv"] = list(reader["argv"])
            reader["argv"][index] = value
            with self.subTest(label=label):
                self.rejects(broken, "canonical decimal integers")
        broken = base()
        reader = next(a for a in broken["actors"] if a.get("mode") == "slow-reader")
        reader["argv"] = list(reader["argv"])
        reader["argv"][6] = "drop"
        self.rejects(broken, "end mode must be fin, rst or hold")
        self.assertEqual(readers["pause_ms"], int(slow["argv"][5]))

    def test_the_deadline_ceiling_is_the_row_when_the_row_is_under_a_second(self):
        """The one-second ceiling and the row-relative one are separate
        clauses, and a one-second row is where the second does the work: a
        bound equal to the row is inside the ceiling and still spans it."""
        plan = one_second_row()
        self.assertIs(validate(plan), plan)
        plan["health_deadlines"]["proxy"] = 1_000_000_000
        self.rejects(plan, "shorter than the row")

    def test_old_plan_version_and_missing_validation_block_are_refused(self):
        plan = base()
        plan["version"] = 1
        self.rejects(plan, "unsupported acquisition plan")
        plan = base()
        del plan["validation"]
        self.rejects(plan, "validation block")
        plan = base()
        plan["validation"]["run"]["run_id"] = "r"
        self.rejects(plan, "run_id")
        plan = base()
        plan["validation"]["row_ordinal"] = 1
        self.rejects(plan, "row ordinal")
        plan = base()
        plan["validation"]["attempt_no"] = 2
        self.rejects(plan, "supersession")
        plan = base()
        plan["validation"]["cli_sha256"] = "0" * 64
        self.rejects(plan, "validation CLI must be one declared")

    def test_row_and_plan_must_agree_on_generators_layout_placement_and_settle(self):
        plan = base()
        plan["validation"]["row_specs"][0]["shape"]["workload"]["mixed"]["victims"]["generator_actor_ids"] = ["v1", "v3"]
        self.rejects(plan, "RR generator keys")
        plan = base()
        plan["validation"]["row_specs"][0]["placement"]["collector_cpu"] = 2
        self.rejects(plan, "placement")
        plan = base()
        plan["validation"]["row_specs"][0]["shape"]["settle_s"] = 4
        self.rejects(plan, "settle_s")
        plan = base()
        plan["measure_s"] = 9
        self.rejects(plan, "precommitted duration_s")
        plan = base()
        plan["validation"]["row_specs"][0]["shape"]["harness_deadline_s"] = 11
        self.rejects(plan, "harness_deadline_s")
        plan = base()
        plan["validation"]["row_specs"][0]["shape"]["byte_verified_warmup_exchanges"] = "1"
        self.rejects(plan, "warmup_exchanges")
        plan = base()
        plan["validation"]["row_specs"][0]["contender"] = "zc4"
        self.rejects(plan, "contender layout")
        plan = base()
        plan["validation"]["row_specs"][0]["shape"]["workload"] = {"rollback": {"swap_at_s": 5, "byte_verify": True, "background": copy.deepcopy(VICTIMS)}}
        self.rejects(plan, "requires its recovery operation")
        plan = base("rollback-off")
        plan["validation"]["row_specs"][0]["shape"]["workload"] = {"mixed": base()["validation"]["row_specs"][0]["shape"]["workload"]["mixed"]}
        self.rejects(plan, "requires a rollback workload")
        self.assertEqual(rr_generator_ids(base("silent-peer")["validation"]["row_specs"][0]), ("silent_peer", ["v1", "v2"]))

    def test_actor_declarations_bind_binaries_identities_and_argv(self):
        plan = base()
        plan["actors"][0]["argv"] += ["--evidence-dir", "/tmp/x"]
        self.rejects(plan, "runner supplies --evidence-dir")
        plan = base()
        plan["actors"][0]["slots"] = 4
        self.rejects(plan, "compiled layout")
        plan = base()
        plan["actors"][2]["sha256"] = "f" * 64
        self.rejects(plan, "declared binary")
        plan = base()
        plan["actors"][2]["argv"][9] = PAYLOAD["v2"]
        self.rejects(plan, "payload-run-id disagrees")
        plan = base()
        plan["actors"][2]["argv"][11] = "9"
        self.rejects(plan, "generator-id disagrees")
        plan = base()
        plan["actors"][2]["argv"][13] = "11"
        self.rejects(plan, "backend-id disagrees")
        plan = base()
        del plan["actors"][2]["argv"][6]
        self.rejects(plan, "v3 payload evidence")
        plan = base()
        plan["actors"][2]["argv"][5] = "30"
        self.rejects(plan, "run length must equal")
        plan = base()
        plan["actors"][2]["argv"][4] = "128"
        self.rejects(plan, "payload size must equal")
        plan = base()
        plan["actors"][2]["argv"][3] = "7"
        self.rejects(plan, "connections must sum")
        plan = base()
        plan["actors"][2]["argv"][2] = "127.0.0.1:9"
        self.rejects(plan, "on the plan port")
        plan = base()
        plan["actors"][2]["argv"][2] = "127.0.0.1:21002"
        self.rejects(plan, "on the plan port")
        plan = base()
        plan["actors"][2]["argv"][2] = "1002"
        validate(plan)
        for bad in ("eight", " 8", "-8", "+8", "08", "８"):
            plan = base()
            plan["actors"][2]["argv"][3] = bad
            with self.subTest(bad):
                self.rejects(plan, "canonical decimal")
        plan = base()
        plan["actors"][2]["argv"][3] = "0"
        plan["actors"][3]["argv"][3] = "16"
        self.rejects(plan, "at least one connection")
        plan = base()
        plan["actors"][1]["payload_run_id"] = PAYLOAD["v1"]
        self.rejects(plan, "only RR generators")
        plan = base()
        plan["actors"][4]["wire_id"] = None
        self.rejects(plan, "wire identity")
        plan = base()
        plan["actors"][0]["config_source"] = "/etc/other.conf"
        self.rejects(plan, "config_source")

    def test_actor_ids_cannot_shadow_runner_artifacts(self):
        for name in ("collector", "perf", "worker-0", "recovery", "process", "live-x", "p-replacement"):
            plan = base()
            plan["actors"][4]["actor_id"] = name
            plan["actors"][2]["backend_id"] = plan["actors"][2]["listener"] = name
            with self.subTest(name):
                self.rejects(plan, "collides with a runner artifact")
        plan = base()
        plan["settle_s"] = 5.0
        self.rejects(plan, "contract 5s settle")

    def test_roster_rules_are_retained(self):
        plan = base()
        plan["actors"] = plan["actors"][:3]
        self.rejects(plan, "at least two victim")
        plan = base()
        plan["actors"][3]["backend_id"] = "b1"
        plan["actors"][3]["argv"][13] = "10"
        self.rejects(plan, "victim backends must be independent")
        plan = base()
        plan["requires_b6"] = True
        self.rejects(plan, "authenticated host reference")

    def test_recovery_operations_need_a6_reference_swap_time_and_a_replacement_proof(self):
        plan = base("silent-peer")
        plan["host_reference_authenticated"] = False
        self.rejects(plan, "authenticated host reference required for live recovery")
        plan = base("silent-peer")
        plan["validation"]["row_specs"][0]["required_evidence"] = plan["validation"]["row_specs"][0]["required_evidence"][:2]
        self.rejects(plan, "a6.hardstop_history")
        plan = base("silent-peer")
        plan["swap_at_s"] = 11
        self.rejects(plan, "swap_at_s")
        plan = base("silent-peer")
        plan["validation"]["row_specs"][0]["shape"]["harness_deadline_s"] = 30
        self.rejects(plan, "recovery window must fit")
        plan = base("rollback-off")
        plan["validation"]["row_specs"][0]["shape"]["harness_deadline_s"] = 34
        self.rejects(plan, "recovery window must fit")
        plan = base("silent-peer")
        del plan["replacement"]["argv"]
        self.rejects(plan, "replacement proof declaration")
        plan = base("silent-peer")
        plan["replacement"]["argv"] = ["/opt/zl4", "-c", "/etc/zl4.conf", "--evidence-dir", "/x"]
        self.rejects(plan, "without --evidence-dir")
        plan = base("silent-peer")
        plan["replacement"]["expected_config"] = {"slots": 8}
        self.rejects(plan, "complete effective config")
        plan = base("silent-peer")
        del plan["validation"]["row_specs"][0]["shape"]["workload"]["silent_peer"]["hardstop_s"]
        self.rejects(plan, "hard-stop/replacement deadlines")
        plan = base()
        plan["replacement"] = base("silent-peer")["replacement"]
        self.rejects(plan, "belong to recovery operations only")

    def test_rollback_off_is_the_same_binary_with_a_changed_configuration_that_disables_zero_copy(self):
        plan = base("rollback-off")
        plan["replacement"]["executable_sha256"] = PROXY4
        self.rejects(plan, "same executable")
        plan = base("rollback-off")
        plan["replacement"]["config_sha256"] = CONF
        self.rejects(plan, "changed configuration")
        plan = base("rollback-off")
        plan["replacement"]["expected_config"]["slots"] = 4
        self.rejects(plan, "compiled slot layout")
        plan = base("rollback-off")
        plan["replacement"]["expected_config"]["zerocopy_min"] = 16384
        self.rejects(plan, "disable future zero-copy")
        plan = base("rollback-off", zerocopy_min=0)
        self.rejects(plan, "zero-copy to have been enabled")
        plan = base("rollback-off")
        plan["swap_at_s"] = 4
        self.rejects(plan, "precommitted swap time")
        plan = base("rollback-off")
        plan["replacement"]["expected_config"]["idle_timeout_s"] = 30
        self.rejects(plan, "keep idle_timeout_s unchanged")
        plan = base("rollback-off")
        del plan["replacement"]["expected_config"]["recv_high"]
        self.rejects(plan, "declare every effective field")

    def test_rollback_four_returns_from_eight_to_the_accepted_four_slot_artifact_unchanged_config(self):
        plan = base("rollback-four")
        plan["replacement"]["executable_sha256"] = "f" * 64
        self.rejects(plan, "accepted four-slot artifact")
        plan = base("rollback-four")
        plan["replacement"]["config_sha256"] = CONF_OFF
        self.rejects(plan, "keep the configuration")
        plan = base("rollback-four")
        plan["replacement"]["expected_config"]["zerocopy_min"] = 0
        self.rejects(plan, "keep the zero-copy threshold")
        plan = base("rollback-four", slots=4)
        plan["replacement"]["expected_config"]["slots"] = 4
        self.rejects(plan, "eight-slot process")
        plan = base("rollback-four")
        plan["validation"]["run"]["cohort"]["accepted_binaries"] = [
            b for b in plan["validation"]["run"]["cohort"]["accepted_binaries"] if b["role"] != "proxy4"]
        self.rejects(plan, "accepted four-slot artifact hash")

    def test_owned_actors_stop_a_late_adoption_and_report_it_once(self):
        from runner import OwnedActors

        class Stub:
            def __init__(self):
                self.returncode, self.killed = None, False

            def poll(self):
                return self.returncode

            def kill(self):
                self.killed, self.returncode = True, -9

            def wait(self, timeout=None):
                return self.returncode

        import tempfile
        with tempfile.TemporaryDirectory() as folder:
            owned = OwnedActors(folder, "f782986501c58dc65e6f93500f4bf78e")
            self.assertEqual(owned.close(), [])
            self.assertEqual(owned.close(), [])
            child = Stub()
            owned.adopt("p-replacement", child)
            self.assertTrue(child.killed)
            self.assertNotIn("p-replacement", owned.children)
            self.assertEqual([e["actor"] for e in owned.late], ["p-replacement"])
            self.assertEqual(owned.close(), [])

    def test_artifact_metadata_claims_a_key_only_where_a_verifier_exists(self):
        plan = base()
        rr = {"v1.rr-evidence": "v1"}
        # The proxy's retained JSONL trace is A1's and A4's artifact; the live
        # and stream wires beside it have no typed verifier and claim nothing.
        self.assertEqual(artifact_metadata("worker-0.jsonl", plan, rr),
                         ("p", ["p"], "monotonic", "evidence",
                          ["a1.opcode_identity", "a4.transition_refcount"]))
        for relative in ("worker-0.live", "worker-0.stream", "replacement-evidence/worker-0.jsonl"):
            with self.subTest(relative):
                self.assertEqual(artifact_metadata(relative, plan, rr)[4], [])
        self.assertEqual(artifact_metadata("v1.rr-evidence", plan, rr),
                         ("v1", ["v1"], "monotonic", "evidence", ["a8.payload_verification"]))
        self.assertEqual(artifact_metadata("process.json", plan, rr), ("p", ["p"], "none", "proxy_process_provenance", []))
        self.assertEqual(artifact_metadata("worker-0.live", plan, rr), ("p", ["p"], "monotonic", "evidence", []))
        self.assertEqual(artifact_metadata("v1.stdout", plan, rr), ("v1", ["v1"], "none", "evidence", []))
        self.assertEqual(artifact_metadata("b2.health", plan, rr), ("b2", ["b2"], "monotonic", "evidence", []))
        self.assertEqual(artifact_metadata("recovery/recovery.jsonl", plan, rr), ("collector", ["p"], "monotonic", "evidence", []))
        self.assertEqual(artifact_metadata("replacement-evidence/process.json", plan, rr),
                         ("p-replacement", ["p", "p-replacement"], "none", "evidence", []))
        self.assertEqual(artifact_metadata("recovery/replacement.stderr", plan, rr),
                         ("p-replacement", ["p", "p-replacement"], "none", "evidence", []))
        self.assertEqual(artifact_metadata("perf.data", plan, rr), ("collector", ["collector"], "none", "evidence", []))
        self.assertEqual(artifact_metadata("live-journal.jsonl", plan, rr), ("collector", ["p"], "monotonic", "evidence", []))
        # A6's descriptor is the collector's and claims the key; the archived
        # files it names stay keyless raw evidence, and `archive.json` carries
        # no observation so it carries no clock either.
        self.assertEqual(artifact_metadata("live-history.json", plan, rr),
                         ("collector", ["p"], "monotonic", "evidence", ["a6.hardstop_history"]))
        self.assertEqual(artifact_metadata("stream-archives/p.final.json", plan, rr),
                         ("collector", ["p"], "monotonic", "evidence", []))
        self.assertEqual(artifact_metadata("stream-archives/p/archive.json", plan, rr),
                         ("collector", ["p"], "none", "evidence", []))
        for relative in ("stream-archives/p/data.bin", "stream-archives/p/checkpoints.bin"):
            with self.subTest(relative):
                self.assertEqual(artifact_metadata(relative, plan, rr),
                                 ("collector", ["p"], "monotonic", "evidence", []))
        for relative in ("events.jsonl", "observations.jsonl", "cpu-intervals.jsonl", "v2.stdout"):
            with self.subTest(relative):
                self.assertEqual(artifact_metadata(relative, plan, rr)[4], [])

    def test_a6_descriptor_names_the_retained_archive_or_refuses_to_exist(self):
        attempt = AttemptId("0123456789abcdef0123456789abcdef", "r000000-0123456789abcdef", 1)
        with tempfile.TemporaryDirectory() as raw:
            output = Path(raw).resolve()
            directory = output / "stream-archives" / "p"
            directory.mkdir(parents=True)
            witness = {"archive_directory": str(directory)}
            # A row that does not require A6 gets no descriptor at all.
            self.assertIsNone(live_history_descriptor(output, base(), attempt, [], witness))
            plan = base("silent-peer")
            required = plan["validation"]["row_specs"][0]["required_evidence"]
            # A required A6 whose stream was never finalized is a collector
            # blocker, not a descriptor over an archive with no witness.
            with self.assertRaises(Blocker) as unfinalized:
                live_history_descriptor(output, plan, attempt, required, None)
            self.assertEqual(unfinalized.exception.code, "zl4.issue77.harness.collector_not_armed")
            # Nor may it name an archive that was never completely retained.
            (directory / "archive.json").write_bytes(b"{}\n")
            with self.assertRaises(Blocker):
                live_history_descriptor(output, plan, attempt, required, witness)
            (directory / "checkpoints.bin").write_bytes(b"\x00" * 4096)
            (directory / "data.bin").write_bytes(b"\x01" * 64)
            directory.with_name("p.final.json").write_bytes(b"{\"schema\":\"zl4-final-prefix\"}\n")
            descriptor = live_history_descriptor(output, plan, attempt, required, witness)
            self.assertEqual(descriptor["schema"], "zl4-live-history")
            self.assertEqual(descriptor["attempt"], attempt.as_dict())
            self.assertEqual([descriptor[name]["path"] for name in
                              ("final_prefix", "archive_manifest", "archive_checkpoints", "archive_data")],
                             ["raw/stream-archives__p.final.json", "raw/stream-archives__p__archive.json",
                              "raw/stream-archives__p__checkpoints.bin", "raw/stream-archives__p__data.bin"])
            self.assertEqual([descriptor[name]["clock_domain"] for name in
                              ("final_prefix", "archive_manifest", "archive_checkpoints", "archive_data")],
                             ["monotonic", "none", "monotonic", "monotonic"])
            self.assertEqual(descriptor["archive_data"]["bytes"], 64)
            for name in ("final_prefix", "archive_manifest", "archive_checkpoints", "archive_data"):
                self.assertEqual(descriptor[name]["evidence_keys"], [])
                self.assertEqual(descriptor[name]["producer_actor_id"], "collector")
                self.assertEqual(descriptor[name]["subject_actor_ids"], ["p"])
            # Nothing about the archive's contents is asserted by the file.
            self.assertEqual(set(descriptor) - {"schema", "schema_version", "attempt"},
                             {"final_prefix", "archive_manifest", "archive_checkpoints", "archive_data"})
            self.assertNotIn("complete", json.dumps(descriptor))


    def test_a5_descriptor_names_the_joined_row_or_refuses_to_exist(self):
        attempt = AttemptId("0123456789abcdef0123456789abcdef", "r000000-0123456789abcdef", 1)
        with tempfile.TemporaryDirectory() as raw:
            output = Path(raw).resolve()
            # A row that requires neither A5 key gets no descriptor at all.
            self.assertIsNone(a5_coverage_descriptor(output, base(), attempt, []))
            plan = base()
            spec = plan["validation"]["row_specs"][0]
            spec["required_evidence"] = spec["required_evidence"] + [
                {"key": "a5.cpu_attribution", "subject_actor_id": "p", "producer_actor_id": "collector"},
                {"key": "a5.component_health", "subject_actor_id": "p", "producer_actor_id": "collector"},
                {"key": "a5.cpu_attribution", "subject_actor_id": "collector", "producer_actor_id": "collector"}]
            # A required A5 whose joins never ran is a collector blocker, not a
            # descriptor over files that are not there.
            required = row_required_evidence(plan)
            for present in range(len(A5_SOURCES)):
                with self.assertRaises(Blocker) as missing:
                    a5_coverage_descriptor(output, plan, attempt, required)
                self.assertEqual(missing.exception.code, "zl4.issue77.harness.collector_not_armed")
                (output / A5_SOURCES[present]).write_bytes(b"{}\n")
            descriptor = a5_coverage_descriptor(output, plan, attempt, required)
            self.assertEqual(descriptor["schema"], "zl4-a5-coverage")
            self.assertEqual(descriptor["attempt"], attempt.as_dict())
            names = ("join_plan", "cpu_intervals", "health_intervals")
            self.assertEqual([descriptor[name]["path"] for name in names],
                             ["raw/" + source for source in A5_SOURCES])
            # The declared row carries no observation and so no clock; the two
            # interval journals are CLOCK_MONOTONIC records joined over it.
            self.assertEqual([descriptor[name]["clock_domain"] for name in names],
                             ["none", "monotonic", "monotonic"])
            for name in names:
                self.assertEqual(descriptor[name]["evidence_keys"], [])
                self.assertEqual(descriptor[name]["producer_actor_id"], "collector")
                self.assertEqual(descriptor[name]["subject_actor_ids"], ["collector"])
            # Nothing about coverage is asserted by the file, and it names no
            # subject list of its own: the collected reference carries that.
            self.assertEqual(set(descriptor) - {"schema", "schema_version", "attempt"}, set(names))
            for derived in ("row_coverage", "gaps", "uncovered", "threads", "components"):
                self.assertNotIn(derived, json.dumps(descriptor))
            # The descriptor claims exactly the keys the row required, for
            # exactly the subjects it named, in the order the row names them.
            self.assertEqual(artifact_metadata("a5-coverage.json", plan, {}),
                             ("collector", ["p", "collector"], "monotonic", "evidence",
                              ["a5.cpu_attribution", "a5.component_health"]))
            # A row requiring only one of the two keys claims only that one.
            spec["required_evidence"] = [r for r in spec["required_evidence"]
                                         if r["key"] != "a5.component_health"]
            self.assertEqual(artifact_metadata("a5-coverage.json", plan, {})[4], ["a5.cpu_attribution"])


    def test_a2_descriptor_exists_only_over_a_retained_accounting_attempt(self):
        attempt = AttemptId("0123456789abcdef0123456789abcdef", "r000000-0123456789abcdef", 1)
        with tempfile.TemporaryDirectory() as raw:
            output = Path(raw).resolve()
            # A row that requires no A2 key gets no descriptor at all.
            self.assertIsNone(a2_accounting_descriptor(output, base(), attempt, []))
            plan = base()
            spec = plan["validation"]["row_specs"][0]
            spec["required_evidence"] = spec["required_evidence"] + [
                {"key": "a2.charged_pages", "subject_actor_id": "p", "producer_actor_id": "collector"}]
            required = row_required_evidence(plan)
            # A required A2 with no retained attempt is NOT a blocker: §3's
            # probe is a separately armed external tool, and an unavailable
            # probe is already `arming.probe_unavailable` on the absent key.
            # Converting it into an aborted attempt would be a different, and
            # untrue, verdict about the row.
            self.assertIsNone(a2_accounting_descriptor(output, plan, attempt, required))
            archive = output / A2_ARCHIVE
            archive.mkdir()
            self.assertIsNone(a2_accounting_descriptor(output, plan, attempt, required))
            # A half-copied archive is a collector defect and does raise.
            for present in range(len(A2_SOURCES) - 1):
                (archive / A2_SOURCES[present]).write_bytes(b"{}\n")
                with self.assertRaises(Blocker) as partial:
                    a2_accounting_descriptor(output, plan, attempt, required)
                self.assertEqual(partial.exception.code, "zl4.issue77.harness.collector_not_armed")
            (archive / A2_SOURCES[-1]).write_bytes(b"{}\n")
            descriptor = a2_accounting_descriptor(output, plan, attempt, required)
            self.assertEqual(descriptor["schema"], "zl4-a2-accounting")
            self.assertEqual(descriptor["attempt"], attempt.as_dict())
            names = ("terminal", "material", "child_ledger")
            self.assertEqual([descriptor[name]["path"] for name in names],
                             ["raw/" + A2_ARCHIVE + "__" + source for source in A2_SOURCES])
            # The terminal marker carries no timestamp; the record it binds and
            # the reconciliation carry CLOCK_MONOTONIC observation times.
            self.assertEqual([descriptor[name]["clock_domain"] for name in names],
                             ["none", "monotonic", "monotonic"])
            for name in names:
                self.assertEqual(descriptor[name]["evidence_keys"], [])
                self.assertEqual(descriptor[name]["producer_actor_id"], "collector")
                self.assertEqual(descriptor[name]["subject_actor_ids"], ["collector"])
            # Nothing about accounting is asserted by the file itself.
            self.assertEqual(set(descriptor) - {"schema", "schema_version", "attempt"}, set(names))
            for derived in ("charged_pages", "released_pages", "refusal_count", "live_qualified",
                            "status", "acceptance"):
                self.assertNotIn(derived, json.dumps(descriptor))
            # Only the descriptor claims the key, for exactly the subjects the
            # row named, and it is stated monotonic rather than inherited from
            # the `.json` suffix, which would refuse the key on a clock-domain
            # mismatch before any verifier ran.
            self.assertEqual(artifact_metadata("a2-accounting.json", plan, {}),
                             ("collector", ["p"], "monotonic", "evidence", ["a2.charged_pages"]))
            # The three named sources carry the domains stated above wherever
            # they are read from.
            self.assertEqual([artifact_metadata(A2_ARCHIVE + "/" + source, plan, {})[2]
                              for source in A2_SOURCES], ["none", "monotonic", "monotonic"])
            # Retained archive files the descriptor does not name keep the same
            # keyless collector provenance rather than falling to the catch-all,
            # and their clock domain stays whatever the suffix rule can honestly
            # say: `perf.data` carries monotonic times inside, and no rule here
            # observes that, so it is not claimed.
            self.assertEqual(artifact_metadata(A2_ARCHIVE + "/perf.data", plan, {}),
                             ("collector", ["collector"], "none", "evidence", []))
            self.assertEqual(artifact_metadata(A2_ARCHIVE + "/events.jsonl", plan, {}),
                             ("collector", ["collector"], "monotonic", "evidence", []))


    def test_b7_descriptor_names_the_kernel_attempt_s_identity_chain_and_records_the_release(self):
        attempt = AttemptId("0123456789abcdef0123456789abcdef", "r000000-0123456789abcdef", 1)
        with tempfile.TemporaryDirectory() as raw:
            output = Path(raw).resolve()
            osrelease = output.parent / (output.name + "-osrelease")
            osrelease.write_bytes(b"6.17.0-zl4\n")
            # A row that requires no B7 key gets no descriptor at all.
            self.assertIsNone(b7_kernel_identity_descriptor(output, base(), attempt, [], osrelease))
            plan = base()
            spec = plan["validation"]["row_specs"][0]
            spec["required_evidence"] = spec["required_evidence"] + [
                {"key": "b7.kernel_source_identity", "subject_actor_id": "kernel", "producer_actor_id": "collector"}]
            required = row_required_evidence(plan)
            # A required B7 with no retained kernel attempt is NOT a blocker:
            # the kernel tool is separately armed, and the analyzer already
            # answers the absent key with
            # `provenance.kernel_source_identity_unavailable`.
            self.assertIsNone(b7_kernel_identity_descriptor(output, plan, attempt, required, osrelease))
            self.assertFalse((output / B7_RELEASE).exists())
            archive = output / A2_ARCHIVE
            archive.mkdir()
            self.assertIsNone(b7_kernel_identity_descriptor(output, plan, attempt, required, osrelease))
            # A half-retained identity chain is a collector defect and does raise.
            names = [name for _, name in B7_SOURCES]
            for present in range(len(names) - 1):
                (archive / names[present]).write_bytes(b"{}\n")
                with self.assertRaises(Blocker) as partial:
                    b7_kernel_identity_descriptor(output, plan, attempt, required, osrelease)
                self.assertEqual(partial.exception.code, "zl4.issue77.harness.collector_not_armed")
                self.assertIn(names[-1], str(partial.exception))
                self.assertEqual(partial.exception.detail["collector"], "b7.kernel_identity")
            (archive / names[-1]).write_bytes(b"{}\n")
            formats = ['owned_a.format', 'owned_z.format']
            for name in reversed(formats):
                (archive / name).write_bytes(b'kernel format\n')
            (archive / 'not-a-format').write_bytes(b'ignored')
            descriptor = b7_kernel_identity_descriptor(output, plan, attempt, required, osrelease)
            self.assertEqual([ref['path'] for ref in descriptor['formats']],
                             ['raw/' + A2_ARCHIVE + '__' + name for name in formats])
            for ref in descriptor['formats']:
                self.assertEqual(ref['evidence_keys'], [])
                self.assertEqual(ref['producer_actor_id'], 'collector')
                self.assertEqual(ref['subject_actor_ids'], ['collector'])
                self.assertEqual(ref['clock_domain'], 'none')
                self.assertEqual(ref['bytes'], len(b'kernel format\n'))
            self.assertEqual(descriptor["schema"], "zl4-b7-kernel-identity")
            self.assertEqual(descriptor["attempt"], attempt.as_dict())
            # The release is this collector's own read, retained once.
            self.assertEqual((output / B7_RELEASE).read_bytes(), b"6.17.0-zl4\n")
            self.assertEqual(descriptor["kernel_release"]["path"], "raw/" + B7_RELEASE)
            self.assertEqual(descriptor["kernel_release"]["clock_domain"], "none")
            fields = [field for field, _ in B7_SOURCES]
            self.assertEqual([descriptor[field]["path"] for field in fields],
                             ["raw/" + A2_ARCHIVE + "__" + name for name in names])
            # The material carries CLOCK_MONOTONIC observation times; every
            # other source is a copied file with no observation of its own.
            self.assertEqual([descriptor[field]["clock_domain"] for field in fields],
                             ["monotonic"] + ["none"] * (len(fields) - 1))
            for field in fields + ["kernel_release"]:
                self.assertEqual(descriptor[field]["evidence_keys"], [])
                self.assertEqual(descriptor[field]["producer_actor_id"], "collector")
                self.assertEqual(descriptor[field]["subject_actor_ids"], ["collector"])
            # No vendor audit was retained, and the descriptor says so rather
            # than omitting the field: the verifier decides whether the
            # profile's own source mode required one.
            self.assertIsNone(descriptor[B7_VENDOR_AUDIT[0]])
            self.assertEqual(set(descriptor) - {"schema", "schema_version", "attempt"},
                             set(fields) | {"kernel_release", B7_VENDOR_AUDIT[0], "formats"})
            # Nothing about the kernel is asserted by the file itself: no
            # release string, tag, build ID or source mode is copied into it.
            for derived in ("uname", "build_id", "source_identity", "source_mode", "tag", "6.17"):
                self.assertNotIn(derived, json.dumps(descriptor))
            # A second build over the same output does not silently replace
            # the retained release.
            with self.assertRaises(FileExistsError):
                b7_kernel_identity_descriptor(output, plan, attempt, required, osrelease)
            # With the vendor audit retained, it is offered.
            (output / B7_RELEASE).unlink()
            (archive / B7_VENDOR_AUDIT[1]).write_bytes(b"backport audit\n")
            vendor = b7_kernel_identity_descriptor(output, plan, attempt, required, osrelease)
            self.assertEqual(vendor[B7_VENDOR_AUDIT[0]]["path"], "raw/" + A2_ARCHIVE + "__" + B7_VENDOR_AUDIT[1])
            self.assertEqual(vendor[B7_VENDOR_AUDIT[0]]["clock_domain"], "none")
            # Only the descriptor claims the key, for exactly the subject the
            # row named, with no clock domain forced on a provenance identity.
            self.assertEqual(artifact_metadata("b7-kernel-identity.json", plan, {}),
                             ("collector", ["kernel"], "none", "evidence", ["b7.kernel_source_identity"]))
            self.assertEqual(artifact_metadata(B7_RELEASE, plan, {}),
                             ("collector", ["collector"], "none", "evidence", []))
            # The archive files carry the domains stated above wherever they
            # are read from.
            self.assertEqual([artifact_metadata(A2_ARCHIVE + "/" + name, plan, {})[2] for name in names],
                             ["monotonic"] + ["none"] * (len(names) - 1))

    def test_a_plan_may_name_a_retained_kernel_attempt_and_the_runner_copies_only_its_frozen_files(self):
        plan = base()
        validate(plan)
        for bad in ("", "relative/dir", 7, ["/abs"]):
            plan["kernel_attempt"] = bad
            with self.assertRaises(ValueError):
                validate(plan)
        plan["kernel_attempt"] = "/abs/kernel-attempt"
        validate(plan)
        plan["kernel_attempt"] = None
        validate(plan)
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw).resolve()
            source = root / "archive"
            destination = root / "out" / A2_ARCHIVE
            (root / "out").mkdir()
            # Not a directory, then empty, then pending: each refused.
            with self.assertRaises(Blocker):
                retain_kernel_attempt(source, destination)
            source.mkdir()
            with self.assertRaises(Blocker):
                retain_kernel_attempt(source, destination)
            # A lock alone supplies no terminal authority.
            (source / KERNEL_ATTEMPT_LOCK).write_bytes(b"")
            with self.assertRaises(Blocker):
                retain_kernel_attempt(source, destination)
            source = root / "published"
            # The producer owns its import namespace: kernel/collect.py and
            # collect/ must never alias each other.
            subprocess.run([sys.executable, '-B', '-c',
                "from pathlib import Path; import sys,attempt; from test_snapshot import published; "
                "published(Path(sys.argv[1]), attempt.CauseKind.GATE)", str(source)],
                cwd=Path(__file__).parents[1] / 'kernel', check=True, timeout=10)
            (source / KERNEL_ATTEMPT_PENDING).write_bytes(b"{}")
            with self.assertRaises(Blocker) as pending:
                retain_kernel_attempt(source, destination)
            self.assertIn("pending", str(pending.exception))
            (source / KERNEL_ATTEMPT_PENDING).unlink()
            # A subdirectory is not a shape the tool writes.
            (source / "nested").mkdir()
            with self.assertRaises(Blocker):
                retain_kernel_attempt(source, destination)
            (source / "nested").rmdir()
            self.assertFalse(destination.exists())
            copied = retain_kernel_attempt(source, destination)
            self.assertEqual(copied, ["attempt-envelope.json", "attempt-material.json", "payload", "terminal.json"])
            self.assertEqual(sorted(p.name for p in destination.iterdir()), copied)
            for name in copied:
                self.assertEqual((destination / name).read_bytes(), (source / name).read_bytes())
            self.assertFalse((destination / KERNEL_ATTEMPT_LOCK).exists())
            # Never into an existing directory: a second retention is a defect.
            with self.assertRaises(Blocker):
                retain_kernel_attempt(source, destination)

    def test_b6_descriptor_names_each_subject_s_own_attestation_chain(self):
        attempt = AttemptId("0123456789abcdef0123456789abcdef", "r000000-0123456789abcdef", 1)
        with tempfile.TemporaryDirectory() as raw:
            output = Path(raw).resolve()
            # A row that requires no B6 key gets no descriptor at all.
            self.assertIsNone(b6_attestation_descriptor(output, base(), attempt, []))
            plan = base("silent-peer")
            spec = plan["validation"]["row_specs"][0]
            spec["required_evidence"] = spec["required_evidence"] + [
                {"key": "b6.creator_attestation", "subject_actor_id": "p", "producer_actor_id": "collector"},
                {"key": "b6.creator_attestation", "subject_actor_id": "p-replacement", "producer_actor_id": "collector"}]
            required = row_required_evidence(plan)
            # An operator attestation adapter is provisioned from outside this
            # harness. A row that required B6 and ran without one retained no
            # session, which is an environment condition the absent key
            # already carries -- not an aborted attempt.
            self.assertIsNone(b6_attestation_descriptor(output, plan, attempt, required))
            original = b6_chain_files(plan, "p")
            replacement = b6_chain_files(plan, "p-replacement")
            # The two chains never share a file: an authenticated binding names
            # one task incarnation, so the replacement is offered none of the
            # original's session.
            self.assertEqual(set(original) & set(replacement), set())
            self.assertEqual([str(f).replace("\\", "/") for f in replacement],
                             [B6_CAPTURES["replacement"]] + [B6_REPLACEMENT_DIR + "/" + n for n in B6_SOURCES])
            self.assertIsNone(b6_chain_files(plan, "b1"))
            # An actor that creates no ring has no creator thread to attest,
            # and a row that asks for one is asking for evidence that cannot
            # exist rather than evidence that is merely missing.
            with self.assertRaises(Blocker) as ringless:
                b6_attestation_descriptor(output, plan, attempt,
                                          [{"key": "b6.creator_attestation", "subject_actor_id": "b1",
                                            "producer_actor_id": "collector"}])
            self.assertEqual(ringless.exception.code,
                             "zl4.issue77.provenance.creator_attestation_unavailable")
            # A half-written session is a collector that started something it
            # did not finish, and does raise.
            (output / B6_REPLACEMENT_DIR).mkdir()
            for present in range(len(original) - 1):
                (output / original[present]).write_bytes(b"{}\n")
                with self.assertRaises(Blocker) as partial:
                    b6_attestation_descriptor(output, plan, attempt, required)
                self.assertEqual(partial.exception.code, "zl4.issue77.harness.collector_not_armed")
            (output / original[-1]).write_bytes(b"{}\n")
            # So is one subject attested while another required subject is not.
            with self.assertRaises(Blocker) as lopsided:
                b6_attestation_descriptor(output, plan, attempt, required)
            self.assertEqual(lopsided.exception.code, "zl4.issue77.harness.collector_not_armed")
            for path in replacement:
                (output / path).write_bytes(b"{}\n")
            descriptor = b6_attestation_descriptor(output, plan, attempt, required)
            self.assertEqual(descriptor["schema"], "zl4-b6-attestation")
            self.assertEqual(descriptor["attempt"], attempt.as_dict())
            self.assertEqual([e["subject_actor_id"] for e in descriptor["subjects"]], ["p", "p-replacement"])
            names = ("creator_capture", "reference", "collection_context", "topology")
            self.assertEqual([descriptor["subjects"][0][n]["path"] for n in names],
                             ["raw/creator-observation.json", "raw/host-reference.json",
                              "raw/reference-context.json", "raw/host-topology.json"])
            self.assertEqual([descriptor["subjects"][1][n]["path"] for n in names],
                             ["raw/replacement-startup.json",
                              "raw/" + B6_REPLACEMENT_DIR + "__host-reference.json",
                              "raw/" + B6_REPLACEMENT_DIR + "__reference-context.json",
                              "raw/" + B6_REPLACEMENT_DIR + "__host-topology.json"])
            # Every named source is a bracketed CLOCK_MONOTONIC observation and
            # claims no key: only the descriptor claims one.
            for entry in descriptor["subjects"]:
                for name in names:
                    self.assertEqual(entry[name]["clock_domain"], "monotonic")
                    self.assertEqual(entry[name]["evidence_keys"], [])
                    self.assertEqual(entry[name]["producer_actor_id"], "collector")
                    self.assertEqual(entry[name]["subject_actor_ids"], ["collector"])
                self.assertEqual(set(entry) - {"subject_actor_id"}, set(names))
            # Nothing about membership, capability or authentication is
            # asserted by the file itself.
            for derived in ("authenticated", "initial_user_namespace", "capability",
                            "conditional_namespace_match", "signature", "challenge"):
                self.assertNotIn(derived, json.dumps(descriptor))
            # The descriptor claims exactly the subjects the row named, and no
            # clock domain: B6 is not timing-dependent, so none is forced, and
            # the descriptor carries no observation of its own.
            self.assertEqual(artifact_metadata("b6-attestation.json", plan, {}),
                             ("collector", ["p", "p-replacement"], "none", "evidence",
                              ["b6.creator_attestation"]))
            # Session files the descriptor does not name keep the same keyless
            # collector provenance rather than falling to the catch-all.
            self.assertEqual(artifact_metadata(B6_REPLACEMENT_DIR + "/host-reference-request.json", plan, {}),
                             ("collector", ["collector"], "none", "evidence", []))
            self.assertEqual(artifact_metadata(B6_REPLACEMENT_DIR + "/attestor.stdout", plan, {}),
                             ("collector", ["collector"], "none", "evidence", []))


if __name__ == "__main__":
    unittest.main()


class ActorArgvOrdering(unittest.TestCase):
    """`bench` parses `--health-journal <path> <mode> [--gate <fd>] <target>`.

    These orderings were confirmed against the real `bench` binary on Linux
    (Ubuntu 6.8.0-134-generic): the two rejected forms below both died with
    "unknown leading option" and started no actor at all.
    """

    def test_backend_has_no_gate_and_keeps_mode_first(self):
        argv = ["/b/bench", "server", "127.0.0.1:9503", "--fin", "2", "1048576", "6000"]
        self.assertEqual(
            actor_argv(argv, "/o/bs.health", None),
            ["/b/bench", "--health-journal", "/o/bs.health", "server",
             "127.0.0.1:9503", "--fin", "2", "1048576", "6000"])

    def test_generator_gate_follows_the_mode(self):
        argv = ["/b/bench", "rr", "127.0.0.1:8501", "2", "64", "10", "--verify-payload"]
        self.assertEqual(
            actor_argv(argv, "/o/v1.health", 9),
            ["/b/bench", "--health-journal", "/o/v1.health", "rr",
             "--measurement-gate-fd", "9",
             "127.0.0.1:8501", "2", "64", "10", "--verify-payload"])

    def test_the_cadence_is_a_leading_pair_after_the_mode(self):
        """`bench` reads the mode at index 2 and every optional pair after it.

        The cadence is handed to the producer the way the epoch is, so it sits
        beside it, and `parseLeading` must still find the mode where it looks.
        """
        argv = ["/b/bench", "rr", "127.0.0.1:8501", "2", "64", "10"]
        built = actor_argv(argv, "/o/v1.health", 9, "ab" * 16, 1_000_000)
        self.assertEqual(built[:9], ["/b/bench", "--health-journal", "/o/v1.health", "rr",
                                     "--measurement-gate-fd", "9",
                                     "--health-epoch", "ab" * 16,
                                     "--health-period-ns"])
        self.assertEqual(built[9], "1000000")
        self.assertEqual(built[10:], ["127.0.0.1:8501", "2", "64", "10"])
        self.assertNotIn("--health-period-ns", actor_argv(argv, "/o/h", None))

    def test_mode_is_never_a_flag(self):
        # actor_health.parseLeading refuses a mode starting with "--"; the
        # regression put the gate flag in exactly that position.
        for gate in (None, 9):
            built = actor_argv(["/b/bench", "rr", "127.0.0.1:8501"], "/o/h", gate)
            self.assertFalse(built[3].startswith("--"), built)


class ReadinessRetry(unittest.TestCase):
    """The readiness exchange retries a startup race; a warmup never does.

    Observed on Ubuntu 6.8.0-134-generic: the collector's first exchange
    reached the proxy before backend `bv1` was listening, the upstream connect
    refused, and the client saw ConnectionResetError, aborting arming.
    """

    def test_succeeds_first_time(self):
        self.assertEqual(await_readiness(lambda: None, 0, clock=lambda: 0), 1)

    def test_retries_a_reset_then_succeeds(self):
        calls = []

        def exchange():
            calls.append(1)
            if len(calls) < 3:
                raise ConnectionResetError(104, "Connection reset by peer")

        slept = []
        self.assertEqual(
            await_readiness(exchange, 10, clock=lambda: 0, sleep=slept.append), 3)
        self.assertEqual(len(slept), 2)

    def test_gives_up_at_the_deadline(self):
        def exchange():
            raise ConnectionRefusedError(111, "Connection refused")

        with self.assertRaises(TimeoutError) as caught:
            await_readiness(exchange, 0, clock=lambda: 1, sleep=lambda _: None)
        self.assertIn("never became ready", str(caught.exception))

    def test_does_not_swallow_an_unrelated_error(self):
        def exchange():
            raise ValueError("echo payload mismatch")

        with self.assertRaises(ValueError):
            await_readiness(exchange, 10, clock=lambda: 0, sleep=lambda _: None)


class HealthEpochBinding(unittest.TestCase):
    """Each actor journal must carry the declared run's epoch.

    `decode_actor` rejects a journal whose epoch is not the plan's. Observed on
    Ubuntu 6.8.0-134-generic: with no epoch passed, every actor stamped its own
    `getrandom` epoch (bs c65854e0..., bv1 fe1048c2..., v1 1d195150...) against
    a plan epoch of f7829865..., and the decode raised "actor identity/sequence".
    """
    EPOCH = "f782986501c58dc65e6f93500f4bf78e"

    def test_epoch_follows_the_gate(self):
        built = actor_argv(["/b/bench", "rr", "127.0.0.1:8501"], "/o/v1.health", 9, self.EPOCH)
        self.assertEqual(built, ["/b/bench", "--health-journal", "/o/v1.health", "rr",
                                 "--measurement-gate-fd", "9",
                                 "--health-epoch", self.EPOCH, "127.0.0.1:8501"])

    def test_backend_gets_the_epoch_without_a_gate(self):
        built = actor_argv(["/b/bench", "server", "127.0.0.1:9501"], "/o/bv1.health", None, self.EPOCH)
        self.assertEqual(built, ["/b/bench", "--health-journal", "/o/bv1.health", "server",
                                 "--health-epoch", self.EPOCH, "127.0.0.1:9501"])

    def test_target_is_still_last_and_never_a_flag(self):
        built = actor_argv(["/b/bench", "server", "127.0.0.1:9501"], "/o/h", None, self.EPOCH)
        self.assertEqual(built[-1], "127.0.0.1:9501")
        self.assertFalse(built[3].startswith("--"))


class OwnedActorsCarriesEpoch(unittest.TestCase):
    """The launch path reads the epoch from the collector, not a free name.

    `launch` spawns real children, so it is not unit-testable here; this covers
    the seam it uses. A first attempt referenced `plan["epoch"]` inside
    `OwnedActors.launch`, where `plan` is not in scope, and the acquisition
    aborted `NameError: name 'plan' is not defined` -- past py_compile and the
    whole portable suite.
    """

    def test_epoch_is_held_on_the_instance(self):
        import tempfile
        from runner import OwnedActors
        with tempfile.TemporaryDirectory() as tmp:
            owned = OwnedActors(tmp, "f782986501c58dc65e6f93500f4bf78e")
            self.assertEqual(owned.epoch, "f782986501c58dc65e6f93500f4bf78e")
            self.assertEqual(
                actor_argv(["/b/bench", "server", "127.0.0.1:9501"], "/o/h", None, owned.epoch)[4:6],
                ["--health-epoch", "f782986501c58dc65e6f93500f4bf78e"])
