"""Bridge fixtures: typed builders, the fingerprinted CLI wrapper, and — when
`ZL4_VALIDATION_CLI` names a built `zl4-validation` on Linux — a real round
trip through the canonical store. The fixture values mirror
`validation_manifest.zig`'s `fixtures`; the Zig side parses them strictly, so
this is the cross-language check that Python emits exactly the canonical
schema. No proxy, workload or product verdict is involved.
"""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import attempt_store
from attempt_store import (AttemptId, AttemptSession, StoreCli, StoreError, StoreExists, abort_record,
                           affinity_text, arming, artifact_ref, identity, manifest, milestone, observed_binary,
                           raw_name, rr_evidence_block, run_document, sha256_file)

RUN_ID = "0123456789abcdef0123456789abcdef"
COMMIT = "0ec60cace7729bf49dee97026b9da101f8fcf40f"
PAYLOAD_RUN_ID = "deadbeef000102030405060708090a0b"
PROXY_RUN_ID = "00112233445566778899aabbccddeeff"
BOOT_ID = "5f1b6c2e-0000-4000-8000-000000000001"
HEALTH = "generator-health:unobserved proxy-health:unobserved backend-health:unobserved collector-health:unobserved"
RR16K = {"size_bytes": 16384, "connections": 64, "generators": 1, "generator_actor_ids": ["gen0"],
         "closed_loop": True, "think_time_us": 0, "reconnect": "as_needed",
         "rotate_connections_for_first_samples": True, "min_first_exchanges": 100,
         "min_steady_exchanges": 10000, "per_request_deadline_ms": None}
CONFIG = {"workers": 1, "buffers": 8192, "buffer_size": 32768, "recv_high": 64, "zerocopy": True,
          "zerocopy_min": 16384, "recv_bundle": False, "drain_timeout_ms": 5000, "idle_timeout_s": 60,
          "sq_entries": 4096, "so_sndbuf": None, "so_rcvbuf": None}
SPEC = {"family": "perf", "comparison": "slot_three_way", "comparison_set": 1, "role": "candidate",
        "shape": {"workload": {"rr": RR16K}, "backend_listeners": 1, "fresh_proxy": True, "fresh_arena": True,
                  "fresh_backends": True, "byte_verified_warmup_exchanges": 1, "warmup_s": 5, "settle_s": 5,
                  "duration_s": 30, "harness_deadline_s": 60, "rotation": "partial"},
        "contender": "zc4", "threshold_semantics": "shape_declared", "config": CONFIG,
        "placement": {"proxy_cpu": 0, "backend_cpu": 1, "generator_cpu": 2, "collector_cpu": 3},
        "memlock": {"case": "provisioned", "soft_bytes": None, "hard_bytes": None,
                    "expect_positive_refusal": False, "opcode": "send_zc"},
        "kernel_cell": "v6.17",
        "schedule": {"round_index": 0, "round_count": 3, "round_order": ["zc4", "zc8", "off4"],
                     "lead_allocation": [{"contender": "zc4", "rounds_led": 1}, {"contender": "zc8", "rounds_led": 1},
                                         {"contender": "off4", "rounds_led": 1}],
                     "position_in_round": 0, "bracket_baseline": "off4"},
        "required_evidence": [{"key": "a8.payload_verification", "subject_actor_id": "gen0", "producer_actor_id": "gen0"}],
        "required_tools": [{"role": "tracer", "name": "bpftrace", "version_constraint": ">=0.20"}]}
TOOLCHAIN = {"zig_version": "0.16.0", "zig_binary_sha256": "c0ffee00" * 8, "target": "x86_64-linux-gnu",
             "optimize": "ReleaseFast", "evidence_events": 65536,
             "base_build_options": ["-Devidence-events=65536", "-Devidence=true"]}
COHORT = {"source_commit": COMMIT, "dirty": False, "toolchain": TOOLCHAIN,
          "accepted_binaries": [{"role": "proxy", "kind": "proxy", "sha256": "4" * 64, "experimental_zc_slots": 4},
                                {"role": "proxy", "kind": "proxy", "sha256": "8" * 64, "experimental_zc_slots": 8},
                                {"role": "bench", "kind": "bench", "sha256": "b" * 64, "experimental_zc_slots": None}]}
CELLS = [{"key": "v6.12", "declared_upstream_tag": "v6.12", "expected_sendmsg_zc_charged": False},
         {"key": "v6.17", "declared_upstream_tag": "v6.17", "expected_sendmsg_zc_charged": True}]
DECLARED_PROXY = {"role": "proxy", "kind": "proxy", "sha256": "4" * 64, "source_commit": COMMIT, "dirty": False,
                  "toolchain": TOOLCHAIN, "experimental_zc_slots": 4}
DECLARED_BENCH = {"role": "bench", "kind": "bench", "sha256": "b" * 64, "source_commit": COMMIT, "dirty": False,
                  "toolchain": TOOLCHAIN, "experimental_zc_slots": None}
HOST = {"hostname": "bench", "boot_id": BOOT_ID, "nproc": 8, "cpu_model": "x", "online_cpus": "0-7",
        "irq_housekeeping_placement": "4-7", "isolation_flags": None}
A8_CLEAN = ("rr-request-evidence version:3 generator:0 backend:0 pid:1 listed:1 dropped:0 size:16384 request-budget:1 run-cutoff:1 cpu-unknown:-1 first-start:handshake-readiness-observed deadline-policy:per-request " + HEALTH +
            " verification-armed:1 payload-scheme:rr-identity-v1 payload-run-id:" + PAYLOAD_RUN_ID + " completion-rule:full-response-byte-verified stream-completeness:not-claimed\n"
            "rr-request id:1 generator:0 backend:0 conn:0 first:1 status:completed start:1 complete:2 observed:2 latency:1 measurement:1 request-deadline:3 deadline-reached:0 deadline-violation:0 clipped:0 outstanding:0 latency-lower-bound:0 error-kind:none error-code:0 generator-cpu-start:-1 generator-cpu-end:-1 " + HEALTH +
            " generation:1 sequence:1 sent:16384 received:16384 verified:16384 integrity:verified excess-bytes:0 mismatch:none\n"
            "rr-request-summary started:1 recorded:1 dropped:0 completed:1 failed:0 outstanding:0 active:0 setup-attempted:1 setup-ready:1 setup-failed:0 setup-outstanding:0 loss-free:1 deadline-incomplete:0 deadline-drain:complete generator-health:unobserved verification-armed:1 verified:1 integrity-failures:0 mismatch:0 truncated:0 excess:0\n")
PROCESS_JSON = ('{"schema":"zl4-process-provenance","version":1,"run_id":[0,17,34,51,68,85,102,119,136,153,170,187,204,221,238,255],'
                '"run_id_errno":null,"run_id_error":null,"begin_ns":1,"end_ns":null,"memlock":{"units":"bytes"}}\n')
ANCHOR = {"realtime_ns": 1700000000000000000, "monotonic_ns": 1000, "boottime_ns": 2000}


def anchor(seq):
    return {"realtime_ns": ANCHOR["realtime_ns"] + seq, "monotonic_ns": ANCHOR["monotonic_ns"] + seq,
            "boottime_ns": ANCHOR["boottime_ns"] + seq}


class FakeProcess:
    def __init__(self, returncode, stdout=b"", stderr=b""):
        self.returncode, self.stdout, self.stderr = returncode, stdout, stderr


class BuilderTests(unittest.TestCase):
    def test_milestone_and_abort_record_carry_exactly_the_canonical_fields(self):
        attempt = AttemptId(RUN_ID, "r000000-0123456789abcdef", 1)
        value = milestone(attempt, "declared", 0, anchor(0), detail="runner")
        self.assertEqual(list(value), ["schema", "schema_version", "attempt", "milestone", "seq", "monotonic_ns",
                                       "realtime_ns", "boottime_ns", "detail", "raw_artifacts", "abort"])
        self.assertEqual(value["attempt"], {"run_id": RUN_ID, "row_id": "r000000-0123456789abcdef", "attempt_no": 1})
        with self.assertRaises(ValueError):
            milestone(attempt, "collected", 4, anchor(4))
        with self.assertRaises(ValueError):
            milestone(attempt, "started", 2, anchor(2), raw_artifacts=[])
        with self.assertRaises(ValueError):
            milestone(attempt, "aborted", 1, anchor(1))
        record = abort_record("zl4.issue77.harness.affinity_failed", actor_id="proxy", expected="0", actual="0-7")
        self.assertEqual(set(record["detail"]), set(attempt_store.DETAIL_FIELDS))
        self.assertIsNone(record["detail"]["count"])
        with self.assertRaises(ValueError):
            abort_record("zl4.issue77.gate.corrupt_bytes")
        with self.assertRaises(ValueError):
            abort_record("zl4.issue77.harness.affinity_failed", winner="zc8")
        with self.assertRaises(ValueError):
            abort_record("zl4.issue77.harness.affinity_failed", evidence_key="a9.made_up")
        with self.assertRaises(ValueError):
            AttemptId(RUN_ID, "r0-abc", 1)
        with self.assertRaises(ValueError):
            AttemptId(RUN_ID, "r000000-0123456789abcdef", 0)

    def test_artifact_ref_names_binaries_and_identities_are_validated(self):
        ref = artifact_ref("raw/gen0.rr", 10, "0" * 64, "gen0", ["gen0"], "monotonic", "evidence", ["a8.payload_verification"])
        self.assertEqual(list(ref), ["path", "bytes", "sha256", "producer_actor_id", "subject_actor_ids", "clock_domain",
                                     "role", "evidence_keys"])
        for bad in (dict(path="gen0.rr"), dict(path="raw/a/b"), dict(path="raw/x.tmp"), dict(clock_domain="utc"),
                    dict(role="evidence", evidence_keys=["a8_payload_verification"]),
                    dict(role="proxy_process_provenance", evidence_keys=["a8.payload_verification"]),
                    dict(subjects=[]), dict(sha256="zz")):
            options = dict(path="raw/gen0.rr", size=10, sha256="0" * 64, producer="gen0", subjects=["gen0"],
                           clock_domain="monotonic", role="evidence", evidence_keys=[])
            options.update(bad)
            with self.subTest(bad), self.assertRaises(ValueError):
                artifact_ref(**options)
        self.assertEqual(raw_name(Path("recovery") / "live-checkpoints" / "live-000000.bin"),
                         "recovery__live-checkpoints__live-000000.bin")
        for bad in ("", "..", "late.tmp", "a b"):
            with self.subTest(bad), self.assertRaises(ValueError):
                raw_name(bad)
        binary = observed_binary(dict(DECLARED_PROXY, path="/opt/zl4"), "f" * 64)
        self.assertEqual(binary["sha256"], "f" * 64)
        self.assertNotIn("path", binary)
        self.assertEqual(list(binary["toolchain"]), list(attempt_store.TOOLCHAIN_FIELDS))
        with self.assertRaises(ValueError):
            observed_binary(dict(DECLARED_PROXY, experimental_zc_slots=None), "f" * 64)
        with self.assertRaises(ValueError):
            observed_binary(dict(DECLARED_BENCH, experimental_zc_slots=4), "f" * 64)
        with self.assertRaises(ValueError):
            observed_binary({k: v for k, v in DECLARED_BENCH.items() if k != "dirty"}, "f" * 64)
        with self.assertRaises(ValueError):
            observed_binary(dict(DECLARED_BENCH, toolchain=dict(TOOLCHAIN, extra=1)), "f" * 64)
        self.assertEqual(identity("gen0", "generator", "payload_run_id", "assigned", PAYLOAD_RUN_ID)["origin"], "assigned")
        with self.assertRaises(ValueError):
            identity("gen0", "generator", "payload_run_id", "assigned", "not-hex")
        with self.assertRaises(ValueError):
            identity("gen0", "generator", "run_id", "assigned", PAYLOAD_RUN_ID)
        self.assertEqual(affinity_text({0}), "0")
        self.assertEqual(affinity_text({3, 1, 2, 5, 7, 8}), "1-3,5,7-8")

    def test_observed_executable_can_only_name_its_own_actor_process_image(self):
        image = attempt_store.observed_executable(200, "bench", "bench", "b" * 64)
        self.assertEqual(image, {"binary_role": "bench", "kind": "bench", "sha256": "b" * 64,
                                 "observed_from": "/proc/200/exe"})
        record = attempt_store.actor_record("gen0", "generator", 200, [200], "2", ["bench"], None, image)
        self.assertEqual(list(record)[-1], "executable")
        self.assertEqual(record["executable"], image)
        # An actor record carries the image of its own process or none at all.
        with self.assertRaises(ValueError):
            attempt_store.actor_record("gen0", "generator", 201, [201], "2", ["bench"], None, image)
        with self.assertRaises(ValueError):
            attempt_store.actor_record("gen0", "generator", 200, [200], "2", ["bench"], None,
                                       dict(image, source="argv"))
        with self.assertRaises(ValueError):
            attempt_store.observed_executable(200, "bench", "bench", "not-a-digest")
        with self.assertRaises(ValueError):
            attempt_store.observed_executable(200, "bench", "unknown-kind", "b" * 64)
        with self.assertRaises(ValueError):
            attempt_store.observed_executable(0, "bench", "bench", "b" * 64)
        self.assertIsNone(attempt_store.actor_record("collector", "collector", 1, [1], None, ["python"], None)["executable"])

    def test_manifest_requires_a_declared_row_and_run_document_fixes_the_build_delta(self):
        row = {"row_ordinal": 0, "row_id": "r000000-0123456789abcdef", "row_spec_sha256": "0" * 64,
               "row_slug": "perf.rr.zc4.v6.17.r0", "row_spec": SPEC}
        attempt = AttemptId(RUN_ID, row["row_id"], 1)
        value = manifest(attempt, row, [identity("gen0", "generator", "payload_run_id", "assigned", PAYLOAD_RUN_ID)])
        self.assertEqual(list(value), ["schema", "schema_version", "reason_registry_version", "attempt", "row_ordinal",
                                       "row_spec_sha256", "row_spec", "supersession", "assigned_identities"])
        with self.assertRaises(ValueError):
            manifest(attempt, dict(row, row_id="r000001-0123456789abcdef"), [])
        with self.assertRaises(ValueError):
            manifest(attempt, {"row_spec": SPEC}, [])
        with self.assertRaises(ValueError):
            manifest(AttemptId(RUN_ID, row["row_id"], 2), row, [])
        run = run_document(RUN_ID, COHORT, CELLS, [row])
        self.assertEqual(run["cohort"]["contender_build_delta"], "experimental_zc_slots")
        self.assertEqual(run["schema"], "zl4-validation-run")
        value = arming(attempt, [DECLARED_PROXY], HOST, [], CONFIG, True, 5, anchor(1))
        self.assertEqual(list(value), ["schema", "schema_version", "attempt", "binaries", "host", "actors",
                                       "effective_config", "warmup_byte_verified", "settle_s", "clock"])
        with self.assertRaises(ValueError):
            arming(attempt, [], HOST, [], CONFIG, "yes", 5, anchor(1))

    def test_rr_evidence_block_is_the_producer_export_verbatim(self):
        text = "rr summary line first\n" + A8_CLEAN + "trailing diagnostics\n"
        self.assertEqual(rr_evidence_block(text), A8_CLEAN)
        self.assertIsNone(rr_evidence_block("no export here\n"))
        self.assertIsNone(rr_evidence_block(A8_CLEAN + A8_CLEAN))
        self.assertIsNone(rr_evidence_block("rr-request-summary x:1\nrr-request-evidence version:3\n"))


class CliWrapperTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.exe = self.root / "zl4-validation"
        self.exe.write_bytes(b"#!/bin/sh\nexit 0\n")
        self.calls = []
        self.replies = []

    def fake_run(self, argv, **kwargs):
        self.calls.append(argv)
        self.assertEqual(kwargs["stdin"], subprocess.DEVNULL)
        return self.replies.pop(0)

    def cli(self):
        return StoreCli(self.exe, sha256_file(self.exe), self.root / "inputs", run=self.fake_run)

    def test_fingerprint_and_exit_codes_are_enforced(self):
        with self.assertRaisesRegex(ValueError, "fingerprint"):
            StoreCli(self.exe, "0" * 64, self.root / "other", run=self.fake_run)
        cli = self.cli()
        self.replies = [FakeProcess(3, b"", b"error: AlreadyExists\n")]
        self.assertFalse(cli.create_run("/store", run_document(RUN_ID, COHORT, CELLS, [])))
        self.assertEqual(self.calls[-1][1], "create-run")
        self.replies = [FakeProcess(1, b"", b"error: RunCohortMismatch\n")]
        with self.assertRaisesRegex(StoreError, "RunCohortMismatch"):
            cli.declare_attempt("/store", RUN_ID, {"schema": "x"})
        self.replies = [FakeProcess(2, b"", b"usage\n")]
        with self.assertRaises(StoreError):
            cli.collect_raw("/store", AttemptId(RUN_ID, "r000000-0123456789abcdef", 1))
        with self.assertRaises(StoreExists):
            self.replies = [FakeProcess(3, b"", b"")]
            cli._invoke("create-run", "/store", "x")

    def test_inputs_cross_as_exact_json_files_and_replies_are_checked(self):
        cli = self.cli()
        attempt = AttemptId(RUN_ID, "r000000-0123456789abcdef", 1)
        self.replies = [FakeProcess(0, b"", b"")]
        value = milestone(attempt, "declared", 0, anchor(0))
        cli.milestone("/store", attempt, value)
        argv = self.calls[-1]
        self.assertEqual(argv[:6], [str(self.exe), "milestone", "/store", RUN_ID, "r000000-0123456789abcdef", "1"])
        self.assertEqual(json.loads(Path(argv[6]).read_text()), value)
        self.assertTrue(Path(argv[6]).name.endswith("-milestone-declared.json"))
        self.replies = [FakeProcess(0, b'[{"name":"gen0.rr","bytes":3,"sha256":"' + b"0" * 64 + b'"}]\n')]
        self.assertEqual(cli.collect_raw("/store", attempt)[0]["name"], "gen0.rr")
        self.replies = [FakeProcess(0, b'[{"name":"gen0.rr","size":3}]\n')]
        with self.assertRaises(StoreError):
            cli.collect_raw("/store", attempt)
        self.replies = [FakeProcess(0, b'{"schema":"zl4-validation-attempt-result","product_decision":"adopt-8"}\n')]
        with self.assertRaisesRegex(StoreError, "canonical A7 result"):
            cli.classify("/store", attempt, COMMIT)
        with self.assertRaises(ValueError):
            cli.classify("/store", attempt, "abc")
        with self.assertRaises(ValueError):
            cli.raw_import("/store", attempt, "late.tmp", self.exe)
        self.replies = [FakeProcess(0, b'[{"a":1}]\n')]
        with self.assertRaises(StoreError):
            cli.declare_rows([SPEC, SPEC])

    def test_session_orders_milestones_and_refuses_anything_after_terminal(self):
        cli = self.cli()
        attempt = AttemptId(RUN_ID, "r000000-0123456789abcdef", 1)
        clock = iter(anchor(i) for i in range(10))
        session = AttemptSession(cli, "/store", attempt, clock=lambda: next(clock))
        self.replies = [FakeProcess(0)] * 6
        session.declared(detail="runner")
        session.armed(arming(attempt, [DECLARED_PROXY], HOST, [], CONFIG, True, 5, anchor(1)))
        session.started()
        session.stopped()
        session.collected([])
        self.assertEqual(session.history, ["declared", "armed", "started", "stopped", "collected"])
        self.assertEqual([c[1] for c in self.calls], ["milestone", "publish-arming", "milestone", "milestone", "milestone", "milestone"])
        seqs = [json.loads(Path(c[6]).read_text())["seq"] for c in self.calls if c[1] == "milestone"]
        self.assertEqual(seqs, [0, 1, 2, 3, 4])
        self.assertFalse(session.abort("zl4.issue77.harness.operator_abort", "late"))
        with self.assertRaises(RuntimeError):
            session.started()
        aborted = AttemptSession(cli, "/store", attempt, clock=lambda: anchor(0))
        self.replies = [FakeProcess(0)] * 2
        aborted.declared()
        with self.assertRaises(RuntimeError):
            aborted.classify(COMMIT)
        self.assertTrue(aborted.abort("zl4.issue77.harness.preflight_failed", "perf missing", collector="perf"))
        record = json.loads(Path(self.calls[-1][6]).read_text())
        self.assertEqual(record["milestone"], "aborted")
        self.assertEqual(record["abort"]["code"], "zl4.issue77.harness.preflight_failed")
        self.assertEqual(record["abort"]["detail"]["collector"], "perf")


@unittest.skipUnless(sys.platform == "linux" and os.environ.get("ZL4_VALIDATION_CLI"),
                     "requires Linux and ZL4_VALIDATION_CLI naming a built zl4-validation")
class RealStoreCliTests(unittest.TestCase):
    """The cross-language check: Python's typed values through the Zig store."""

    def test_real_store_cli_round_trip_classifies_from_the_frozen_raw_set(self):
        exe = Path(os.environ["ZL4_VALIDATION_CLI"]).resolve()
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            store = root / "store"
            store.mkdir(mode=0o700)
            cli = StoreCli(exe, sha256_file(exe), root / "inputs")
            spec_a4 = json.loads(json.dumps(SPEC))
            spec_a4["schedule"]["round_index"] = 1
            spec_a4["schedule"]["round_order"] = ["zc8", "off4", "zc4"]
            spec_a4["schedule"]["position_in_round"] = 2
            spec_a4["required_evidence"] = SPEC["required_evidence"] + [
                {"key": "a4.transition_refcount", "subject_actor_id": "proxy", "producer_actor_id": "proxy"}]
            rows = cli.declare_rows([SPEC, spec_a4])
            self.assertEqual([r["row_ordinal"] for r in rows], [0, 1])
            self.assertTrue(rows[0]["row_id"].startswith("r000000-"))
            self.assertTrue(cli.create_run(str(store), run_document(RUN_ID, COHORT, CELLS, rows)))
            self.assertFalse(cli.create_run(str(store), run_document(RUN_ID, COHORT, CELLS, rows)))
            with self.assertRaisesRegex(StoreError, "MalformedArtifact"):
                cli.declare_rows([dict(SPEC, winner="zc8")])
            outcomes = {}
            for index, (row, extra) in enumerate(((rows[0], None), (rows[1], "worker.jsonl"))):
                attempt = AttemptId(RUN_ID, row["row_id"], 1)
                assigned = [identity("gen0", "generator", "payload_run_id", "assigned", PAYLOAD_RUN_ID)]
                cli.declare_attempt(str(store), RUN_ID, manifest(attempt, row, assigned))
                with self.assertRaisesRegex(StoreError, "AlreadyExists"):
                    cli.declare_attempt(str(store), RUN_ID, manifest(attempt, row, assigned))
                session = AttemptSession(cli, str(store), attempt)
                session.declared(detail="python round trip")
                actors = [
                    attempt_store.actor_record("proxy", "proxy", 100, [100, 101], "0", ["zl4"],
                                               identity("proxy", "proxy", "proxy_process_run_id", "observed", PROXY_RUN_ID),
                                               attempt_store.observed_executable(100, "proxy", "proxy", "4" * 64)),
                    attempt_store.actor_record("gen0", "generator", 200, [200], "2", ["bench"], assigned[0],
                                               attempt_store.observed_executable(200, "bench", "bench", "b" * 64)),
                ]
                session.armed(arming(attempt, [observed_binary(DECLARED_PROXY, "4" * 64), observed_binary(DECLARED_BENCH, "b" * 64)],
                                     HOST, actors, CONFIG, True, 5, attempt_store.clock_anchor))
                session.started()
                session.stopped()
                sources = root / ("sources-%d" % index)
                sources.mkdir()
                (sources / "gen0.rr").write_text(A8_CLEAN)
                (sources / "process.json").write_text(PROCESS_JSON)
                self.assertEqual(cli.raw_import(str(store), attempt, "gen0.rr", sources / "gen0.rr"), len(A8_CLEAN))
                cli.raw_import(str(store), attempt, "process.json", sources / "process.json")
                with self.assertRaisesRegex(StoreError, "AlreadyExists"):
                    cli.raw_import(str(store), attempt, "process.json", sources / "process.json")
                if extra:
                    (sources / extra).write_text(json.dumps({"boot_id": BOOT_ID, "present": True, "classification": "pass"}) + "\n")
                    cli.raw_import(str(store), attempt, extra, sources / extra)
                listing = {e["name"]: e for e in cli.collect_raw(str(store), attempt)}
                refs = [artifact_ref("raw/gen0.rr", listing["gen0.rr"]["bytes"], listing["gen0.rr"]["sha256"], "gen0", ["gen0"],
                                     "monotonic", "evidence", ["a8.payload_verification"]),
                        artifact_ref("raw/process.json", listing["process.json"]["bytes"], listing["process.json"]["sha256"],
                                     "proxy", ["proxy"], "none", "proxy_process_provenance", [])]
                if extra:
                    refs.append(artifact_ref("raw/" + extra, listing[extra]["bytes"], listing[extra]["sha256"], "proxy", ["proxy"],
                                             "monotonic", "evidence", ["a4.transition_refcount"]))
                session.collected(refs)
                result = session.classify(COMMIT)
                outcomes[index] = result
                with self.assertRaisesRegex(StoreError, "AlreadyClassified"):
                    session.classify(COMMIT)
                read = cli.read(str(store), attempt)
                self.assertEqual(read["result"]["classification"], result["classification"])
                self.assertEqual(read["result_index"], 0)
                self.assertEqual([m["milestone"] for m in read["milestones"]],
                                 ["declared", "armed", "started", "stopped", "collected"])
            self.assertEqual(outcomes[0]["classification"], "pass")
            self.assertEqual(outcomes[0]["reasons"], [])
            self.assertEqual(outcomes[0]["evidence"][0]["state"], "present")
            # a4.transition_refcount has a registered typed verifier, so its
            # refusal is reported as that verifier's own stated gap. Under
            # registry version 1 it shared `evidence.no_typed_verifier` with
            # the genuinely-unregistered case, and the text was false for it.
            # The refusal here is the missing validated attempt context, an
            # analyzer limit that keeps the row invalid; that is pinned on
            # portable analyzer logic by validation_trace_test.zig and
            # validation_manifest.zig, because this test runs only on Linux
            # with a built CLI and was not executed when the repair was made.
            self.assertEqual(outcomes[1]["classification"], "invalid")
            codes = {r["code"] for r in outcomes[1]["reasons"]}
            self.assertNotIn("zl4.issue77.evidence.no_typed_verifier", codes)
            self.assertIn("zl4.issue77.evidence.analyzer_limit", codes)
            states = {e["key"]: e["state"] for e in outcomes[1]["evidence"]}
            self.assertEqual(states["a4.transition_refcount"], "unverifiable")
            # an aborted attempt on a fresh row of the same run classifies by cause
            attempt = AttemptId(RUN_ID, rows[0]["row_id"], 2)
            with self.assertRaisesRegex(StoreError, "ValidAttemptNotSupersedable"):
                cli.declare_attempt(str(store), RUN_ID, manifest(attempt, rows[0], [
                    identity("gen0", "generator", "payload_run_id", "assigned", PAYLOAD_RUN_ID)],
                    {"prior_attempt_no": 1, "prior_classification": "pass", "prior_aborted": False,
                     "prior_reason_codes": ["zl4.issue77.harness.verifier_not_armed"],
                     "correction_kind": "harness_repair", "correction": "x"}))


if __name__ == "__main__":
    unittest.main()
