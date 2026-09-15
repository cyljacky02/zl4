"""Wiring of the post-capture join step: the perf decode must run first and its
result, not the capture record, is what the joins consume. Every producer
adapter is replaced by a recording double; nothing here is Linux evidence.

Health is joined per declared **component**, not per actor thread (ADR-0027),
so the plan the runner is handed here carries both rosters and the doubles are
keyed by the producer each component declares.
"""
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import runner
from test_runner_contract import base


class JoinCaptureWiringTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.out = Path(self.temp.name)
        self.plan = base()
        for actor in self.plan["actors"]:
            if actor["role"] != "proxy":
                (self.out / (actor["actor_id"] + ".health")).write_bytes(b"")
            (self.out / (actor["actor_id"] + ".stdout")).write_text("no export\n")
        (self.out / "observations.jsonl").write_text('{"kind":"boundary-before"}\n')
        (self.out / "worker-0.live").write_bytes(b"")
        # The A6 read archives the frozen wire here; the proxy component's
        # health is decoded from that archive, so the fixture provides it.
        (self.out / "live-journal.bin").write_bytes(b"")
        (self.out / "collector-health-source.jsonl").write_text("")
        (self.out / "capture.json").write_text(json.dumps(
            {"complete": True, "collector_health": {"dropped": 0}}))
        deadlines = self.plan["health_deadlines"]

        def component(name, kind):
            producer = ("proxy-live-journal" if kind == "proxy" else
                        "collector-sampler" if kind == "collector" else "actor-journal")
            source = ("live-journal.bin" if kind == "proxy" else
                      "collector-health-source.jsonl" if kind == "collector" else name + ".health")
            return {"component_id": name, "component": kind, "actor_id": name,
                    "threads": [name + ":1"],
                    "health": {"producer": producer, "source": source,
                               "deadline_ns": deadlines[kind],
                               "period_ns": None if kind in ("collector", "proxy")
                                            else deadlines[kind] // 2}}

        names = [(a["actor_id"], a["role"], a.get("wire_id")) for a in self.plan["actors"]]
        names += [("collector", "collector", None)]
        self.joins = {
            "begin_ns": 100, "end_ns": 200,
            "assignments": [{"thread_id": name + ":1", "actor_id": name, "component_id": name,
                             "identity": {}, "cpus": [0], "role": kind, "wire_id": wire}
                            for name, kind, wire in names],
            "components": [component(name, kind) for name, kind, _ in names]}
        self.calls = []

    def admitted(self, begin, end):
        """One health interval already narrowed to the declared row."""
        return {"component_id": "a", "begin_ns": begin, "end_ns": end, "state": "unknown"}

    def decode_events(self, out, report):
        self.calls.append("decode")
        (out / "events.jsonl").write_text('{"event":"sched:sched_switch"}\n')
        self.decoded = {"decode_complete": True, "loss_free_observed": getattr(self, "loss_free", False),
                        "event_count": 1, "parse_errors": 0}
        return self.decoded

    def doubles(self, intervals, **overrides):
        """Patch every producer adapter; each returns `intervals`."""
        patches = {
            "Lifetimes": mock.patch.object(runner, "Lifetimes", return_value="lifetimes"),
            "read_health": mock.patch.object(runner, "read_health", return_value="stream"),
            "producer_task": mock.patch.object(runner, "producer_task", return_value=(0, 0)),
            "component_binding": mock.patch.object(runner, "component_binding", return_value="binding"),
            "decode_actor": mock.patch.object(runner, "decode_actor", return_value=intervals),
            "decode_proxy": mock.patch.object(runner, "decode_proxy", return_value=intervals),
            "collector": mock.patch.object(runner.collector_health, "intervals", return_value=intervals),
            "read_live": mock.patch.object(runner, "read_live", return_value={"frames": []}),
            "live_lifecycle": mock.patch.object(runner, "live_lifecycle", return_value={"kind": "replayed"}),
            "emit_joins": mock.patch.object(runner, "emit_joins", return_value={"gaps": []}),
        }
        patches.update(overrides)
        return patches

    def run_join(self, intervals, **overrides):
        patches = self.doubles(intervals, **overrides)
        with mock.patch.dict(patches):
            started = {name: patch.start() for name, patch in patches.items()}
            for patch in patches.values():
                self.addCleanup(patch.stop)
            result = runner.join_capture(self.out, self.plan, self.joins, {}, {},
                                         decode_events=self.decode_events)
        return started, result

    def test_decode_precedes_every_join_and_its_result_is_what_emit_joins_receives(self):
        seen = {}

        def lifetimes(observations, events):
            self.calls.append("lifetimes")
            seen["events"] = events
            return "lifetimes"

        def emit_joins(out, decoded, plan, **kwargs):
            self.calls.append("emit")
            seen["decoded"] = decoded
            seen["kwargs"] = kwargs
            return {"gaps": [{"reason": "health-coverage-missing"}], "cpu": [], "health": [], "creators": [], "requests": []}

        with mock.patch.object(runner, "Lifetimes", side_effect=lifetimes), \
                mock.patch.object(runner, "read_health", return_value="stream"), \
                mock.patch.object(runner, "producer_task", return_value=(0, 0)), \
                mock.patch.object(runner, "component_binding", return_value="binding"), \
                mock.patch.object(runner, "decode_actor", return_value=[self.admitted(100, 200)]), \
                mock.patch.object(runner, "decode_proxy", return_value=[self.admitted(100, 200)]), \
                mock.patch.object(runner.collector_health, "intervals", return_value=[self.admitted(100, 200)]), \
                mock.patch.object(runner, "read_live", return_value={"frames": []}), \
                mock.patch.object(runner, "live_lifecycle", return_value={"kind": "replayed"}), \
                mock.patch.object(runner, "emit_joins", side_effect=emit_joins):
            decoded, joined, gaps, notes, rr_evidence = runner.join_capture(
                self.out, self.plan, self.joins, {"perf": "/usr/bin/perf"}, {"attempts": []},
                late_generators=["v2"], decode_events=self.decode_events)
        self.assertEqual(self.calls[:2], ["decode", "lifetimes"])
        self.assertEqual(self.calls[-1], "emit")
        self.assertEqual(seen["events"][0]["event"], "sched:sched_switch")
        self.assertIs(seen["decoded"], self.decoded)
        self.assertIs(decoded, self.decoded)
        self.assertFalse(seen["decoded"]["loss_free_observed"])
        self.assertEqual(seen["kwargs"]["live_journal"], [{"kind": "replayed"}])
        self.assertIsNone(seen["kwargs"]["host_reference"])
        # Seven components: proxy, three generators, two backends, collector.
        self.assertEqual(len(seen["kwargs"]["health"]), 7)
        self.assertEqual(rr_evidence, {})
        reasons = sorted(g["reason"] for g in gaps)
        self.assertEqual(reasons, ["rr-evidence-export-missing", "rr-evidence-export-missing",
                                   "rr-generator-not-exited-before-collection"])
        self.assertEqual(notes, [])
        persisted = json.loads((self.out / "runner-gaps.json").read_text())
        self.assertEqual(persisted["gaps"], gaps)
        self.assertEqual(json.loads((self.out / "live-journal.jsonl").read_text()), {"kind": "replayed"})
        self.assertEqual(joined["gaps"][0]["reason"], "health-coverage-missing")

    def test_default_decode_is_the_capture_module_and_a_bad_live_wire_is_an_incomplete_row(self):
        seen = {}

        def emit_joins(out, decoded, plan, **kwargs):
            seen["decoded"] = decoded
            seen["live"] = kwargs["live_journal"]
            seen["attestation"] = (kwargs["host_reference"], kwargs["authenticate"], kwargs["reference_context"])
            return {"gaps": []}

        with mock.patch.object(runner.capture, "decode_events", side_effect=self.decode_events) as default_decode, \
                mock.patch.object(runner, "Lifetimes", return_value="lifetimes"), \
                mock.patch.object(runner, "read_health", return_value="stream"), \
                mock.patch.object(runner, "producer_task", return_value=(0, 0)), \
                mock.patch.object(runner, "component_binding", return_value="binding"), \
                mock.patch.object(runner, "decode_actor", return_value=[]), \
                mock.patch.object(runner, "decode_proxy", return_value=[]), \
                mock.patch.object(runner.collector_health, "intervals", return_value=[]), \
                mock.patch.object(runner, "read_live", side_effect=ValueError("torn live wire")), \
                mock.patch.object(runner, "emit_joins", side_effect=emit_joins):
            decoded, joined, gaps, notes, rr_evidence = runner.join_capture(
                self.out, self.plan, self.joins, {"perf": "perf"}, {}, host_reference={"reference": 1},
                authenticate="verifier", reference_context={"ctx": 1})
        default_decode.assert_called_once()
        self.assertIs(seen["decoded"], self.decoded)
        self.assertEqual(seen["live"], [{"kind": "live-journal-incomplete", "reason": "torn live wire"}])
        self.assertIn("torn live wire", (self.out / "live-journal.jsonl").read_text())
        self.assertEqual(seen["attestation"], ({"reference": 1}, "verifier", {"ctx": 1}))

    def test_the_declared_row_is_the_domain_every_producer_is_given(self):
        started, _ = self.run_join([self.admitted(100, 200)])
        for name in ("decode_actor", "decode_proxy"):
            domain = started[name].call_args.args[-1]
            self.assertEqual((domain.begin_ns, domain.end_ns),
                             (self.joins["begin_ns"], self.joins["end_ns"]))
        self.assertEqual(started["collector"].call_args.args[-1].begin_ns, self.joins["begin_ns"])

    def test_each_component_is_decoded_by_the_producer_its_roster_entry_names(self):
        started, _ = self.run_join([self.admitted(100, 200)])
        self.assertEqual(started["decode_proxy"].call_count, 1)
        self.assertEqual(started["collector"].call_count, 1)
        self.assertEqual(started["decode_actor"].call_count, 5)
        # The proxy is read from the A6 archive, as a frozen file.
        proxy_read = [c for c in started["read_health"].call_args_list
                      if c.args[0].name == "live-journal.bin"]
        self.assertEqual(len(proxy_read), 1)
        self.assertFalse(proxy_read[0].kwargs["live"])

    def test_decoded_intervals_reach_the_joins_unnarrowed(self):
        # The evidence boundary is the domain handed to the decoder. Nothing
        # between the decode and the join may narrow what it admitted, or the
        # binding those extents were checked under would no longer describe
        # the rows that get joined. The double deliberately returns extents
        # reaching outside the row, because an extent wholly inside it would
        # survive a post-hoc narrowing unchanged and prove nothing.
        rows = [self.admitted(50, 140), self.admitted(160, 250)]
        seen = {}

        def emit_joins(out, decoded, plan, **kwargs):
            seen["health"] = kwargs["health"]
            return {"gaps": []}

        self.run_join(rows, emit_joins=mock.patch.object(runner, "emit_joins", side_effect=emit_joins))
        self.assertEqual(seen["health"], rows * 7)

    def shortfall(self, intervals, reason, covered):
        # Absence and shortfall are already fail-closed by `join_request`'s
        # `health-coverage-missing`, which `emit_joins` forwards into the
        # blockers; that gate is exercised where it lives, in `test_joins`
        # and `test_intervals`, and is stubbed out here. What this pins is
        # only the runner's side: the notes name which component fell short
        # and by how much, and add no second blocker on the same fact.
        _, (_, _, gaps, notes, _) = self.run_join(intervals)
        named = [n for n in notes if n["note"] == reason]
        self.assertEqual(len(named), 7)
        self.assertEqual((named[0]["covered_ns"], named[0]["row_ns"]), (covered, 100))
        self.assertEqual(sorted({g["reason"] for g in gaps}), ["rr-evidence-export-missing"])

    def test_a_component_silent_across_the_row_is_named_not_passed_over(self):
        self.shortfall([], "component-health-absent-in-row", 0)

    def test_a_component_covering_part_of_the_row_is_named(self):
        self.shortfall([self.admitted(100, 150)], "component-health-partial-row-coverage", 50)

    def test_full_row_coverage_is_neither_gap_nor_note(self):
        _, (_, _, gaps, notes, _) = self.run_join([self.admitted(100, 200)])
        self.assertEqual(notes, [])
        self.assertEqual(sorted({g["reason"] for g in gaps}), ["rr-evidence-export-missing"])

    def test_an_absent_declared_source_is_named_and_left_to_the_coverage_gap(self):
        (self.out / "b1.health").unlink()
        started, (_, _, _, notes, _) = self.run_join([self.admitted(100, 200)])
        missing = [n for n in notes if n["note"] == "component-health-producer-missing"]
        self.assertEqual([(n["component_id"], n["source"]) for n in missing], [("b1", "b1.health")])
        # It contributes nothing rather than being decoded from elsewhere.
        self.assertEqual(started["decode_actor"].call_count, 4)

    def rr_export(self, **flags):
        """One real v3 export for the `v1` generator, two requests wide."""
        def row(request_id, begin, end, **marks):
            fields = dict({"clipped": 0, "outstanding": 0, "deadline-violation": 0}, **marks)
            return ("rr-request id:%d generator:2 backend:10 start:%d observed:%d conn:1 "
                    "generation:2 sequence:%d first:1 status:completed %s"
                    % (request_id, begin, end, request_id,
                       " ".join("%s:%d" % item for item in fields.items())))
        return ("rr-request-evidence version:3 verification-armed:1 generator:2 backend:10 "
                "dropped:0 listed:2" + chr(10)
                + row(1, 120, 140, **flags) + chr(10)
                + row(2, 150, 170) + chr(10)
                + "rr-request-summary recorded:2 dropped:0 loss-free:1" + chr(10))

    def with_export(self, text):
        """Run the join with `v1` having produced `text` as its export."""
        (self.out / "v1.stdout").write_text(text)
        self.plan["actors"] = [a for a in self.plan["actors"] if a["actor_id"] != "v2"]
        return self.run_join([self.admitted(100, 200)])

    def test_a_clipped_or_outstanding_sample_blocks_the_row(self):
        """Section 5: "any clipped or outstanding sample invalidates the row
        and blocks a pass". The producer states both and nothing read them, so
        an outstanding request joined exactly as a completed one did."""
        _, (_, _, gaps, _, _) = self.with_export(self.rr_export())
        self.assertNotIn("rr-request-clipped-or-outstanding", [g["reason"] for g in gaps])
        for flag in ("clipped", "outstanding"):
            self.setUp()
            _, (_, _, gaps, _, _) = self.with_export(self.rr_export(**{flag: 1}))
            blocked = [g for g in gaps if g["reason"] == "rr-request-clipped-or-outstanding"]
            with self.subTest(flag=flag):
                self.assertEqual([(g["actor_id"], g["count"], g["request_ids"]) for g in blocked],
                                 [("v1", 1, ["2:1"])])

    def test_a_request_outside_the_row_is_not_a_measurement_sample(self):
        """It is retained and counted, never joined: the declared row is what
        every component's coverage was bound over, so a request reaching
        outside it is one nothing was required to cover."""
        seen = {}

        def emit_joins(out, decoded, plan, **kwargs):
            seen["requests"] = kwargs["requests"]
            return {"gaps": []}

        (self.out / "v1.stdout").write_text(self.rr_export().replace("observed:170", "observed:260"))
        self.plan["actors"] = [a for a in self.plan["actors"] if a["actor_id"] != "v2"]
        _, (_, _, _, notes, _) = self.run_join(
            [self.admitted(100, 200)],
            emit_joins=mock.patch.object(runner, "emit_joins", side_effect=emit_joins))
        self.assertEqual([r["request_id"] for r in seen["requests"]], ["2:1"])
        outside = [n for n in notes if n["note"] == "rr-requests-outside-measurement-window"]
        self.assertEqual([(n["actor_id"], n["count"]) for n in outside], [("v1", 1)])

    def test_a5_does_not_admit_bytes_a6_rejected(self):
        """The A6 read archives the frozen wire before it replays it, so the
        archive can outlive a replay that failed. The proxy's health is then
        retracted rather than decoded from bytes A6 would not accept."""
        started, (_, _, _, notes, _) = self.run_join(
            [self.admitted(100, 200)],
            read_live=mock.patch.object(runner, "read_live", side_effect=ValueError("torn")))
        started["decode_proxy"].assert_not_called()
        retracted = [n for n in notes if n["note"] == "component-health-producer-retracted"]
        self.assertEqual([(n["component_id"], n["reason"]) for n in retracted],
                         [("p", "live-journal-incomplete")])

    def test_transport_health_needs_a_loss_free_decode_and_a_complete_capture(self):
        """`transport_ok` is the collector's own input and both halves matter:
        a capture that did not finish says nothing about the events it did
        deliver, and a lossy decode says nothing about the ones it did not."""
        for loss_free, complete in ((False, True), (True, False), (True, True)):
            self.setUp()
            (self.out / "capture.json").write_text(json.dumps(
                {"complete": complete, "collector_health": {"dropped": 0}}))
            self.loss_free = loss_free
            patches = self.doubles([])
            with mock.patch.dict(patches):
                started = {name: patch.start() for name, patch in patches.items()}
                for patch in patches.values():
                    self.addCleanup(patch.stop)
                runner.join_capture(self.out, self.plan, self.joins, {}, {},
                                    decode_events=self.decode_events)
            with self.subTest(loss_free=loss_free, complete=complete):
                self.assertEqual(started["collector"].call_args.args[3], loss_free and complete)

    def test_missing_live_producer_is_an_error_not_an_empty_stream(self):
        (self.out / "worker-0.live").unlink()
        with mock.patch.object(runner, "Lifetimes", return_value="lifetimes"), \
                mock.patch.object(runner, "read_health", return_value="stream"), \
                mock.patch.object(runner, "decode_actor", return_value=[]), \
                mock.patch.object(runner, "emit_joins") as emit:
            with self.assertRaisesRegex(ValueError, "missing proxy live producer"):
                runner.join_capture(self.out, self.plan, self.joins, {}, {}, decode_events=self.decode_events)
        emit.assert_not_called()

    def test_a_wire_naming_another_components_thread_is_refused(self):
        """ADR-0027's headline guard, exercised on the real function rather
        than the double: the thread a producer declares must be one *this*
        component owns, or a generator's journal could discharge the proxy's
        obligation by naming the proxy's thread."""
        identity = {"boot_id": "b", "procfs_ns": {"device": 1, "inode": 2},
                    "tgid": 9, "tid": 9, "start_ticks": 3}
        assignments = [{"thread_id": "p:9", "actor_id": "p", "component_id": "p",
                        "identity": identity, "cpus": [0]},
                       {"thread_id": "v1:10", "actor_id": "v1", "component_id": "v1",
                        "identity": {**identity, "tgid": 10, "tid": 10}, "cpus": [2]}]
        component = {"component_id": "v1", "component": "generator", "actor_id": "v1",
                     "threads": ["v1:10"],
                     "health": {"producer": "actor-journal", "source": "v1.health",
                                "deadline_ns": 5, "period_ns": 1}}
        bound = runner.component_binding(component, assignments, (10, 10))
        self.assertEqual(bound.assignment["thread_id"], "v1:10")
        for label, task in (("another component's thread", (9, 9)),
                            ("no declared thread at all", (11, 11))):
            with self.subTest(label=label),                     self.assertRaisesRegex(ValueError, "names no declared thread of"):
                runner.component_binding(component, assignments, task)

    def test_a_wireless_producer_binds_the_thread_group_leader(self):
        """The collector rosters every thread it has, so "the only declared
        thread" would refuse the one component that has no wire."""
        identity = {"boot_id": "b", "procfs_ns": {"device": 1, "inode": 2},
                    "tgid": 9, "tid": 9, "start_ticks": 3}
        assignments = [{"thread_id": "collector:9", "actor_id": "collector",
                        "component_id": "collector", "identity": identity, "cpus": [3]},
                       {"thread_id": "collector:12", "actor_id": "collector",
                        "component_id": "collector", "identity": {**identity, "tid": 12},
                        "cpus": [3]}]
        component = {"component_id": "collector", "component": "collector",
                     "actor_id": "collector",
                     "threads": ["collector:9", "collector:12"],
                     "health": {"producer": "collector-sampler",
                                "source": "collector-health-source.jsonl",
                                "deadline_ns": 5, "period_ns": None}}
        self.assertEqual(runner.component_binding(component, assignments, None)
                         .assignment["thread_id"], "collector:9")
        component["threads"] = ["collector:12"]
        with self.assertRaisesRegex(ValueError, "thread group leader"):
            runner.component_binding(component, assignments, None)

    def test_a_row_missing_any_component_kind_is_refused(self):
        """Section 5 names four kinds and the row owes health for all of them,
        so a `joins` that did not come from the arming roster cannot quietly
        drop one and report no gap for it."""
        for kind in ("proxy", "generator", "backend", "collector"):
            self.joins["components"] = [c for c in self.joins["components"]
                                        if c["component"] != kind]
            with self.subTest(kind=kind),                     self.assertRaisesRegex(ValueError, "must declare every component kind"):
                self.run_join([])
            self.setUp()

    def test_an_undeclared_producer_is_a_plan_fault(self):
        self.joins["components"][0]["health"]["producer"] = "guesswork"
        with self.assertRaisesRegex(ValueError, "unknown health producer"):
            self.run_join([])


if __name__ == "__main__":
    unittest.main()
