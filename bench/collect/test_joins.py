import json
from pathlib import Path
import subprocess
import tempfile
import unittest

from capture import decode, JournalContext
from joins import emit_joins, load_rows
from test_intervals import observation, rendering, ASSIGN, ID


class JoinsTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.out = Path(self.temp.name)
        self.plan = {"begin_ns": 10, "end_ns": 20, "assignments": [ASSIGN]}
        self.health = {"actor_id": "proxy", "identity": ID, "begin_ns": 12, "end_ns": 18,
                       "state": "healthy", "source_refs": [{"file": "fixture", "line": 1}],
                       "progress_begin": 1, "progress_end": 2, "deadline_ns": 20, "counters": {}}
        self.request = {"request_id": "r1", "begin_ns": 10, "end_ns": 20, "actor_ids": ["proxy"]}
        rows = [observation(0, 1), observation(99, 100)]
        rows += [{"kind": kind, "value": {"observations": {"online_cpus": {"text": "0"}}}}
                 for kind in ("boundary-before", "boundary-after")]
        with JournalContext(self.out / "observations.jsonl") as journal:
            for row in rows:
                journal.put(row)
        (self.out / "capture.json").write_text(json.dumps({"complete": True}))

    def emit(self, **kwargs):
        return emit_joins(self.out, {"loss_free_observed": True}, self.plan, **kwargs)

    def test_decode_persists_requests_and_full_interval_health_gaps(self):
        (self.out / "record.stderr").write_text("")
        source = self.out / "requests-input.jsonl"
        source.write_text(json.dumps(self.request) + "\n")
        health = self.out / "health-input.jsonl"
        health.write_text(json.dumps(self.health) + "\n")
        def run(argv, stdout, stderr, timeout):
            text = "PERF_RECORD_SAMPLE\n" if "-D" in argv else (
                "x 10/11 [000] 0.000000005: sched:sched_switch: %s\n"
                "x 10/11 [000] 0.000000025: sched:sched_switch: %s\n"
                % (rendering("sched:sched_switch", "prev_pid=0 next_pid=11"),
                   rendering("sched:sched_switch", "prev_pid=11 next_pid=0")))
            stdout.write(text.encode())
            return subprocess.CompletedProcess(argv, 0)
        decode(self.out, {"perf": "/fixture/perf", "setup_syscall": 425,
                          "events": {"sched:sched_switch": {"usable": True}}}, run=run,
               join_plan=self.plan, request_paths=[source], health_paths=[health])
        joined = load_rows(self.out / "request-joins.jsonl")
        self.assertEqual(len(joined), 1)
        self.assertEqual(joined[0]["health"], "unestablished")
        self.assertFalse(joined[0]["health_established"])
        self.assertEqual(joined[0]["actors"][0]["cpu"][0]["begin_ns"], 10)
        self.assertEqual(joined[0]["request"]["source_ref"]["file"], "request-source.jsonl")
        self.assertEqual(load_rows(self.out / "request-source.jsonl")[0]["request_id"], "r1")
        gaps = load_rows(self.out / "gaps.jsonl")
        self.assertEqual([(g["begin_ns"], g["end_ns"]) for g in gaps if g["reason"] == "health-coverage-missing"], [(10, 12), (18, 20)])
        self.assertIn("live-proxy-publication-adapter-implementation_missing", [g["reason"] for g in gaps])

    def seed_cpu(self, migrated=False, outside=False):
        from test_intervals import event
        def switch(at, prev, nxt, cpu=0):
            return event(at, f"prev_pid={prev} next_pid={nxt}", cpu=cpu)
        events = [switch(5, 0, 11), switch(15 if migrated else 25, 11, 0)]
        if migrated:
            events += [switch(16, 0, 11, cpu=1), switch(25, 11, 0, cpu=1)]
            self.plan["assignments"] = [{**ASSIGN, "cpus": [0, 1]}]
        if outside:
            self.plan["assignments"] = [{**ASSIGN, "cpus": [1]}]
        with JournalContext(self.out / "events.jsonl") as journal:
            for event in events:
                journal.put(event)

    def test_persisted_authoritative_health(self):
        self.seed_cpu()
        self.emit(health=[{**self.health, "begin_ns": 10, "end_ns": 20}], requests=[self.request])
        row = load_rows(self.out / "request-joins.jsonl")[0]
        self.assertEqual(row["health"], "healthy")
        self.assertTrue(row["health_established"])
        self.assertTrue(row["actors"][0]["health_established"])

    def test_persisted_missing_health_not_inferred_from_cpu(self):
        self.seed_cpu()
        self.emit(requests=[self.request])
        row = load_rows(self.out / "request-joins.jsonl")[0]
        self.assertEqual(row["health"], "unestablished")
        self.assertFalse(row["health_established"])

    def test_persisted_invalid_counters_do_not_establish_health(self):
        self.emit(health=[{**self.health, "begin_ns": 10, "end_ns": 20,
                           "counters": {"errors": None}}], requests=[self.request])
        row = load_rows(self.out / "request-joins.jsonl")[0]
        self.assertEqual(row["health"], "unestablished")
        self.assertFalse(row["health_established"])

    def test_persisted_unknown_does_not_establish_health(self):
        self.emit(health=[{**self.health, "begin_ns": 10, "end_ns": 20, "state": "unknown"}],
                  requests=[self.request])
        row = load_rows(self.out / "request-joins.jsonl")[0]
        self.assertEqual(row["health"], "unestablished")
        self.assertFalse(row["health_established"])

    def test_persisted_unhealthy(self):
        self.emit(health=[{**self.health, "begin_ns": 10, "end_ns": 20, "state": "unhealthy"}],
                  requests=[self.request])
        row = load_rows(self.out / "request-joins.jsonl")[0]
        self.assertEqual(row["health"], "unhealthy")
        self.assertTrue(row["health_established"])

    def test_persisted_migration_invalidates_even_within_assignment(self):
        self.seed_cpu(migrated=True)
        self.emit(health=[{**self.health, "begin_ns": 10, "end_ns": 20}], requests=[self.request])
        row = load_rows(self.out / "request-joins.jsonl")[0]
        self.assertEqual(row["status"], "invalid")
        self.assertTrue(row["cpu_violations"])
        self.assertTrue(row["health_established"])

    def test_persisted_outside_assignment_invalidates(self):
        self.seed_cpu(outside=True)
        self.emit(requests=[self.request])
        row = load_rows(self.out / "request-joins.jsonl")[0]
        self.assertEqual(row["status"], "invalid")
        self.assertTrue(row["cpu_violations"])

    def seed_sleep(self, extra=(), missing_boundary=False):
        from test_intervals import event
        events = [event(5, "prev_pid=0 next_pid=11"),
                  event(12, "prev_pid=11 prev_state=S next_pid=0"),
                  event(18, "prev_pid=0 next_pid=11"),
                  event(25, "prev_pid=11 next_pid=0")]
        if missing_boundary:
            events.pop()
        with JournalContext(self.out / "events.jsonl") as journal:
            for row in sorted([*events, *extra], key=lambda r: r["monotonic_ns"]):
                journal.put(row)

    def test_persisted_run_sleep_run_complete(self):
        self.seed_sleep()
        self.emit(health=[{**self.health, "begin_ns": 10, "end_ns": 20}], requests=[self.request])
        row = load_rows(self.out / "request-joins.jsonl")[0]
        self.assertEqual(row["status"], "healthy")
        self.assertEqual(row["cpu_violations"], [])
        self.assertEqual([r["cpu"] for r in row["actors"][0]["cpu"]], [0, None, 0])
        self.assertEqual(row["actors"][0]["cpu"][1]["state"], "sleeping")

    def test_persisted_sleep_missing_boundary_invalid(self):
        self.seed_sleep(missing_boundary=True)
        self.emit(requests=[self.request])
        self.assertEqual(load_rows(self.out / "request-joins.jsonl")[0]["status"], "invalid")

    def test_persisted_sleep_loss_invalid(self):
        self.seed_sleep()
        emit_joins(self.out, {"loss_free_observed": False}, self.plan, requests=[self.request])
        self.assertEqual(load_rows(self.out / "request-joins.jsonl")[0]["status"], "invalid")

    def test_persisted_sleep_hidden_cross_cpu_run_invalid(self):
        from test_intervals import event
        self.seed_sleep([event(14, "prev_pid=0 next_pid=11", 2)])
        self.emit(requests=[self.request])
        self.assertEqual(load_rows(self.out / "request-joins.jsonl")[0]["status"], "invalid")

    def test_persisted_sleep_unrelated_host_ignored(self):
        from test_intervals import event
        self.seed_sleep([event(14, "prev_pid=0 next_pid=99", 2)])
        self.emit(health=[{**self.health, "begin_ns": 10, "end_ns": 20}], requests=[self.request])
        self.assertEqual(load_rows(self.out / "request-joins.jsonl")[0]["status"], "healthy")

    def test_persisted_unplanned_child_invalid(self):
        from test_intervals import event
        self.seed_sleep([event(14, "parent_pid=11 child_pid=12", name="sched:sched_process_fork")])
        self.emit(requests=[self.request])
        self.assertEqual(load_rows(self.out / "request-joins.jsonl")[0]["status"], "invalid")

    def test_missing_requests_explicit(self):
        result = self.emit()
        self.assertIn("request-source-implementation_missing", [g["reason"] for g in result["gaps"]])
        self.assertEqual(load_rows(self.out / "request-joins.jsonl"), [])

    def test_request_outside_plan_rejected_and_raw_retained(self):
        with self.assertRaises(ValueError):
            self.emit(requests=[{**self.request, "end_ns": 21}])
        self.assertEqual(load_rows(self.out / "request-source.jsonl")[0]["end_ns"], 21)

    def test_request_cannot_omit_declared_helper(self):
        self.plan["assignments"] = [ASSIGN, {"actor_id": "helper", "identity": {**ID, "tid": 12}, "cpus": [0]}]
        self.seed_cpu()
        with self.assertRaisesRegex(ValueError, "complete.*roster"):
            self.emit(requests=[self.request])
        self.assertEqual(load_rows(self.out / "request-source.jsonl")[0]["actor_ids"], ["proxy"])

    def test_unknown_request_actor_rejected(self):
        with self.assertRaises(ValueError):
            self.emit(requests=[{**self.request, "actor_ids": ["host"]}])

    def test_unknown_health_actor_rejected(self):
        with self.assertRaises(ValueError):
            self.emit(health=[{**self.health, "actor_id": "host"}])

    def test_health_outside_plan_rejected(self):
        with self.assertRaises(ValueError):
            self.emit(health=[{**self.health, "end_ns": 21}])

    def test_partial_actor_health_does_not_suppress_peer_gap(self):
        other = {"actor_id": "backend", "identity": {**ID, "tid": 12}, "cpus": [1]}
        self.plan["assignments"] = [ASSIGN, other]
        result = self.emit(health=[self.health])
        self.assertTrue(any(g["reason"] == "health-coverage-missing" and g["actor_id"] == "backend"
                            and (g["begin_ns"], g["end_ns"]) == (10, 20) for g in result["gaps"]))


if __name__ == "__main__":
    unittest.main()
