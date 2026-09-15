import json
from pathlib import Path
import subprocess
import tempfile
import unittest

from capture import decode, JournalContext
from joins import emit_joins, load_rows
from test_intervals import observation, rendering, ASSIGN, COMPONENT, ID


class JoinsTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.out = Path(self.temp.name)
        self.plan = {"begin_ns": 10, "end_ns": 20, "assignments": [ASSIGN],
                     "components": [COMPONENT]}
        self.health = {"component_id": "proxy", "component": "proxy", "actor_id": "proxy",
                       "thread_id": "proxy:11", "identity": ID, "begin_ns": 12, "end_ns": 18,
                       "state": "healthy", "source_refs": [{"file": "fixture", "line": 1}],
                       "raw_begin_ns": 10, "raw_end_ns": 20,
                       "progress_begin": 1, "progress_end": 2, "deadline_ns": 20,
                       "counters": {"errors": 0}}
        self.request = {"request_id": "r1", "begin_ns": 10, "end_ns": 20,
                        "thread_ids": ["proxy:11"], "component_ids": ["proxy"]}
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
        self.assertEqual(joined[0]["threads"][0]["cpu"][0]["begin_ns"], 10)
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
        self.assertTrue(row["components"][0]["health_established"])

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
        self.assertEqual([r["cpu"] for r in row["threads"][0]["cpu"]], [0, None, 0])
        self.assertEqual(row["threads"][0]["cpu"][1]["state"], "sleeping")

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

    def test_a_replayed_but_lossy_live_history_still_blocks(self):
        """A prefix replays; the row asked for the whole wire.

        `live-journal-incomplete` was the only blocking live-journal row, so a
        wire that filled its preallocation mid-row -- committed prefix intact,
        `complete` false -- raised no gap at all.
        """
        reasons = [g["reason"] for g in self.emit(live_journal=[
            {"kind": "live-journal-history", "complete": False,
             "source_refs": [{"file": "live-journal.bin", "line": 1}]}])["gaps"]]
        self.assertIn("live-journal-not-loss-free", reasons)

    def test_a_loss_free_live_history_raises_no_live_journal_gap(self):
        reasons = [g["reason"] for g in self.emit(live_journal=[
            {"kind": "live-journal-history", "complete": True, "source_refs": []}])["gaps"]]
        self.assertEqual([r for r in reasons if r.startswith("live-journal")], [])

    def test_missing_requests_explicit(self):
        result = self.emit()
        self.assertIn("request-source-implementation_missing", [g["reason"] for g in result["gaps"]])
        self.assertEqual(load_rows(self.out / "request-joins.jsonl"), [])

    def test_request_outside_plan_rejected_and_raw_retained(self):
        with self.assertRaises(ValueError):
            self.emit(requests=[{**self.request, "end_ns": 21}])
        self.assertEqual(load_rows(self.out / "request-source.jsonl")[0]["end_ns"], 21)

    def test_request_cannot_omit_a_declared_thread_or_component(self):
        self.plan["assignments"] = [ASSIGN, {"thread_id": "helper:12", "actor_id": "helper",
                                             "component_id": "helper",
                                             "identity": {**ID, "tid": 12}, "cpus": [0]}]
        self.plan["components"] = [COMPONENT, {"component_id": "helper", "component": "backend",
                                               "actor_id": "helper", "threads": ["helper:12"],
                                               "health": {"producer": "actor-journal", "source": "helper.health",
                                               "deadline_ns": 5, "period_ns": 1}}]
        self.seed_cpu()
        # The peer thread owes CPU coverage and the peer component owes health;
        # a request may narrow neither roster.
        with self.assertRaisesRegex(ValueError, "complete.*roster"):
            self.emit(requests=[self.request])
        self.assertEqual(load_rows(self.out / "request-source.jsonl")[0]["component_ids"], ["proxy"])
        self.setUp()
        self.plan["assignments"] = [ASSIGN, {"thread_id": "helper:12", "actor_id": "helper",
                                             "component_id": "helper",
                                             "identity": {**ID, "tid": 12}, "cpus": [0]}]
        self.plan["components"] = [COMPONENT, {"component_id": "helper", "component": "backend",
                                               "actor_id": "helper", "threads": ["helper:12"],
                                               "health": {"producer": "actor-journal", "source": "helper.health",
                                               "deadline_ns": 5, "period_ns": 1}}]
        self.seed_cpu()
        with self.assertRaisesRegex(ValueError, "complete.*roster"):
            self.emit(requests=[{**self.request, "thread_ids": ["proxy:11", "helper:12"]}])

    def test_unknown_request_thread_or_component_rejected(self):
        for key in ("thread_ids", "component_ids"):
            self.setUp()  # each emit writes journals with O_EXCL
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.emit(requests=[{**self.request, key: ["host"]}])

    def test_a_component_may_only_name_its_own_kinds_health_producer(self):
        """Two of the three decoders cannot tell they were handed the wrong
        component, and the collector's sampler states no component at all, so
        the producer is bound to the kind at the plan gate. Without it a plan
        could name the collector's punctual samples as a generator's health."""
        from joins import validate_plan
        for kind, producer in (("generator", "collector-sampler"),
                               ("generator", "proxy-live-journal"),
                               ("proxy", "actor-journal"),
                               ("collector", "actor-journal"),
                               ("generator", "guesswork")):
            component = {**COMPONENT, "component": kind,
                         "health": {**COMPONENT["health"], "producer": producer}}
            with self.subTest(kind=kind, producer=producer),                     self.assertRaisesRegex(ValueError, "kind's health producer"):
                validate_plan({**self.plan, "components": [component]})
        for kind, producer in (("generator", "actor-journal"), ("backend", "actor-journal"),
                               ("proxy", "proxy-live-journal"),
                               ("collector", "collector-sampler")):
            # Only the collector's sampler keeps its own period, so it is the
            # one entry that declares none.
            component = {**COMPONENT, "component": kind,
                         "health": {**COMPONENT["health"], "producer": producer,
                                    "period_ns": None if kind in ("collector", "proxy") else 1}}
            with self.subTest(kind=kind, producer=producer):
                validate_plan({**self.plan, "components": [component]})

    def test_a_cadenced_producer_needs_one_and_an_uncadenced_one_may_not_have_one(self):
        """The join plan gate, beside the row window, not only `runner.validate`.

        A cadence is what keeps a journal's weight a property of the harness.
        Two producers state none and both absences are checked: the
        collector's sampler keeps its own period and is judged against it on
        its own rows, and the proxy's live wire publishes per loop phase, so a
        period declared for it would be checked against nothing.
        """
        from joins import validate_plan
        generator = {**COMPONENT, "component": "generator", "actor_id": "gen",
                     "component_id": "gen", "threads": ["proxy:11"],
                     "health": {**COMPONENT["health"], "producer": "actor-journal",
                                "source": "gen.health", "period_ns": 1}}
        assign = {**ASSIGN, "actor_id": "gen", "component_id": "gen"}
        plan = {**self.plan, "assignments": [assign], "components": [generator]}
        validate_plan(plan)
        for label, value in (("looser than its deadline", 6), ("zero", 0),
                             ("negative", -1), ("float", 1.0), ("absent", None)):
            broken = {**generator, "health": {**generator["health"], "period_ns": value}}
            with self.subTest(label=label),                    self.assertRaisesRegex(ValueError, "publication cadence"):
                validate_plan({**plan, "components": [broken]})
        for kind, producer in (("collector", "collector-sampler"), ("proxy", "proxy-live-journal")):
            stateless = {**COMPONENT, "component": kind,
                         "health": {**COMPONENT["health"], "producer": producer, "period_ns": 1}}
            with self.subTest(kind=kind),                    self.assertRaisesRegex(ValueError, "states no cadence for the plan to declare"):
                validate_plan({**self.plan, "components": [stateless]})
        missing = {**COMPONENT, "health": {k: v for k, v in COMPONENT["health"].items()
                                           if k != "period_ns"}}
        with self.assertRaisesRegex(ValueError, "kind's health producer"):
            validate_plan({**self.plan, "components": [missing]})

    def test_every_declared_thread_must_be_claimed_by_the_component_it_names(self):
        """The cross-check that makes the mapping total.

        Without it a thread could name a component that does not claim it, or
        no component at all, and the kind the validation core matches CPU rows
        on would be `None` on both sides -- agreeing by accident rather than
        by declaration."""
        from joins import validate_plan
        stray = {**ASSIGN, "thread_id": "proxy:12", "identity": {**ID, "tid": 12}}
        for label, plan in (
                ("unclaimed", {**self.plan, "assignments": [ASSIGN, stray]}),
                ("named by a component that does not claim it",
                 {**self.plan, "assignments": [{**ASSIGN, "component_id": "other"}],
                  "components": [COMPONENT, {**COMPONENT, "component_id": "other",
                                             "actor_id": "other", "threads": []}]}),
                # The thread names the *second* claimant, so the downstream
                # "rosters disagree" check is satisfied and only the
                # two-claimants rule can refuse this one.
                ("claimed by two components",
                 {**self.plan,
                  "assignments": [{**ASSIGN, "component_id": "second"}],
                  "components": [COMPONENT, {**COMPONENT, "component_id": "second",
                                             "actor_id": "second"}]})):
            with self.subTest(label=label),                     self.assertRaisesRegex(
                        ValueError,
                        "claimed by two components|rosters disagree|must name declared actor threads"):
                validate_plan(plan)
        validate_plan(self.plan)

    def test_a_component_bound_at_or_above_the_row_is_refused(self):
        """A bound at or above the row lets one pair of publications span the
        whole thing and read healthy. The gate is here, beside the window it is
        judged over, and not only in the acquisition plan's own check."""
        from joins import validate_plan
        width = self.plan["end_ns"] - self.plan["begin_ns"]
        for label, value in (("at the row", width), ("past the row", width * 2),
                             ("at one second", 1_000_000_001), ("zero", 0), ("float", 1.0)):
            component = {**COMPONENT, "health": {**COMPONENT["health"], "deadline_ns": value}}
            with self.subTest(label=label),                     self.assertRaisesRegex(ValueError, "shorter than the row"):
                validate_plan({**self.plan, "components": [component]})
        component = {**COMPONENT, "health": {**COMPONENT["health"], "deadline_ns": width - 1}}
        validate_plan({**self.plan, "components": [component]})
        # The one-second ceiling is a separate clause, and only a row wider
        # than a second can show it doing any work.
        wide = {**self.plan, "begin_ns": 0, "end_ns": 5_000_000_000}
        for label, value in (("just over a second", 1_000_000_001),
                             ("well over", 4_000_000_000)):
            component = {**COMPONENT, "health": {**COMPONENT["health"], "deadline_ns": value}}
            with self.subTest(label=label),                     self.assertRaisesRegex(ValueError, "under one second"):
                validate_plan({**wide, "components": [component]})
        component = {**COMPONENT, "health": {**COMPONENT["health"], "deadline_ns": 1_000_000_000}}
        validate_plan({**wide, "components": [component]})

    def test_a_health_row_naming_an_undeclared_component_or_thread_is_rejected(self):
        # The fifth case is the one that matters most: a thread that *is*
        # declared, but by another component. Checking only that the thread
        # exists would let one component's producer cover another's obligation.
        self.plan["assignments"] = [ASSIGN, {"thread_id": "helper:12", "actor_id": "helper",
                                             "component_id": "helper",
                                             "identity": {**ID, "tid": 12}, "cpus": [0]}]
        self.plan["components"] = [COMPONENT, {"component_id": "helper", "component": "backend",
                                               "actor_id": "helper", "threads": ["helper:12"],
                                               "health": {"producer": "actor-journal",
                                                          "source": "helper.health",
                                                          "deadline_ns": 5, "period_ns": 1}}]
        declared = dict(self.plan)
        for label, row in (("component", {"component_id": "host"}),
                           ("kind", {"component": "backend"}),
                           ("actor", {"actor_id": "host"}),
                           ("thread", {"thread_id": "proxy:99"}),
                           ("another component's declared thread",
                            {"thread_id": "helper:12", "identity": {**ID, "tid": 12}}),
                           ("identity", {"identity": {**ID, "tid": 12}})):
            self.setUp()  # each emit writes journals with O_EXCL
            self.plan = dict(declared)
            with self.subTest(label=label),                     self.assertRaisesRegex(ValueError, "unknown component/actor lifetime"):
                self.emit(health=[{**self.health, **row}])

    def test_health_outside_plan_rejected(self):
        # Either end. A statement reaching outside the declared row was bound
        # over a span the row does not own, so it is refused rather than
        # silently counted toward coverage of the part that overlaps.
        for label, row in (("after the row", {"end_ns": 21, "raw_end_ns": 21,
                                              "deadline_ns": 22}),
                           ("before the row", {"begin_ns": 9, "raw_begin_ns": 9})):
            self.setUp()  # each emit writes journals with O_EXCL
            with self.subTest(label=label),                     self.assertRaisesRegex(ValueError, "outside plan interval"):
                self.emit(health=[{**self.health, **row}])

    def test_partial_component_health_does_not_suppress_peer_gap(self):
        other = {"thread_id": "backend:12", "actor_id": "backend", "component_id": "backend",
                 "identity": {**ID, "tid": 12}, "cpus": [1]}
        self.plan["assignments"] = [ASSIGN, other]
        self.plan["components"] = [COMPONENT, {"component_id": "backend", "component": "backend",
                                               "actor_id": "backend", "threads": ["backend:12"],
                                               "health": {"producer": "actor-journal", "source": "helper.health",
                                               "deadline_ns": 5, "period_ns": 1}}]
        result = self.emit(health=[self.health])
        self.assertTrue(any(g["reason"] == "health-coverage-missing" and g["component_id"] == "backend"
                            and (g["begin_ns"], g["end_ns"]) == (10, 20) for g in result["gaps"]))

    def test_one_unestablished_component_is_not_a_healthy_row(self):
        """A row is healthy only when *every* component is. Reading `any`
        would let one covered component carry seven uncovered ones."""
        self.plan["assignments"] = [ASSIGN, {"thread_id": "helper:12", "actor_id": "helper",
                                             "component_id": "helper",
                                             "identity": {**ID, "tid": 12}, "cpus": [0]}]
        self.plan["components"] = [COMPONENT, {"component_id": "helper", "component": "backend",
                                               "actor_id": "helper", "threads": ["helper:12"],
                                               "health": {"producer": "actor-journal",
                                                          "source": "helper.health",
                                                          "deadline_ns": 5, "period_ns": 1}}]
        self.seed_cpu()
        result = self.emit(health=[{**self.health, "begin_ns": 10, "end_ns": 20,
                                    "raw_begin_ns": 10, "raw_end_ns": 20}],
                           requests=[{**self.request,
                                      "thread_ids": ["proxy:11", "helper:12"],
                                      "component_ids": ["proxy", "helper"]}])
        row, = result["requests"]
        states = {c["component_id"]: c["health_state"] for c in row["components"]}
        self.assertEqual(states, {"proxy": "healthy", "helper": "unestablished"})
        self.assertEqual(row["health"], "unestablished")

    def test_a_second_thread_of_one_component_owes_no_health_of_its_own(self):
        """The ruling: a thread roster must not become a per-TID health
        requirement. The peer thread owes CPU coverage only, and the component
        it belongs to is covered by the one stream it declares."""
        self.plan["assignments"] = [ASSIGN, {**ASSIGN, "thread_id": "proxy:12",
                                             "identity": {**ID, "tid": 12}}]
        self.plan["components"] = [{**COMPONENT, "threads": ["proxy:11", "proxy:12"]}]
        result = self.emit(health=[{**self.health, "begin_ns": 10, "end_ns": 20}])
        self.assertEqual([g for g in result["gaps"] if g["reason"] == "health-coverage-missing"], [])


if __name__ == "__main__":
    unittest.main()
