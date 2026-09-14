"""Wiring of the post-capture join step: the perf decode must run first and its
result, not the capture record, is what the joins consume. Every producer
adapter is replaced by a recording double; nothing here is Linux evidence.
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
        self.joins = {"begin_ns": 100, "end_ns": 200,
                      "assignments": [{"actor_id": a["actor_id"] + ":1", "identity": {}, "cpus": [a["cpu"]],
                                       "role": a["role"], "wire_id": a.get("wire_id")} for a in self.plan["actors"]]}
        self.calls = []

    def admitted(self, begin, end):
        """One health interval already narrowed to the declared row."""
        return {"actor_id": "a", "begin_ns": begin, "end_ns": end, "state": "unknown"}

    def decode_events(self, out, report):
        self.calls.append("decode")
        (out / "events.jsonl").write_text('{"event":"sched:sched_switch"}\n')
        self.decoded = {"decode_complete": True, "loss_free_observed": False, "event_count": 1, "parse_errors": 0}
        return self.decoded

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
                mock.patch.object(runner, "decode_actor", return_value=[self.admitted(100, 200)]), \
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
        self.assertEqual(len(seen["kwargs"]["health"]), 5)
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
                mock.patch.object(runner, "decode_actor", return_value=[]), \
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

    def join(self, intervals):
        """Run the join with every actor's decode returning `intervals`."""
        with mock.patch.object(runner, "Lifetimes", return_value="lifetimes"), \
                mock.patch.object(runner, "read_health", return_value="stream"), \
                mock.patch.object(runner, "decode_actor", return_value=intervals) as decode, \
                mock.patch.object(runner, "read_live", return_value={"frames": []}), \
                mock.patch.object(runner, "live_lifecycle", return_value={"kind": "replayed"}), \
                mock.patch.object(runner, "emit_joins", return_value={"gaps": []}):
            _, _, gaps, notes, _ = runner.join_capture(
                self.out, self.plan, self.joins, {}, {}, decode_events=self.decode_events)
        return decode, gaps, notes

    def test_the_declared_row_is_the_domain_decode_is_given(self):
        decode, _, _ = self.join([self.admitted(100, 200)])
        domain = decode.call_args.args[-1]
        self.assertEqual((domain.begin_ns, domain.end_ns), (self.joins["begin_ns"], self.joins["end_ns"]))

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

        with mock.patch.object(runner, "Lifetimes", return_value="lifetimes"), \
                mock.patch.object(runner, "read_health", return_value="stream"), \
                mock.patch.object(runner, "decode_actor", return_value=rows), \
                mock.patch.object(runner, "read_live", return_value={"frames": []}), \
                mock.patch.object(runner, "live_lifecycle", return_value={"kind": "replayed"}), \
                mock.patch.object(runner, "emit_joins", side_effect=emit_joins):
            runner.join_capture(self.out, self.plan, self.joins, {}, {},
                                decode_events=self.decode_events)
        self.assertEqual(seen["health"], rows * 5)

    def shortfall(self, intervals, reason, covered):
        # Absence and shortfall are already fail-closed by `join_request`'s
        # `health-coverage-missing`, which `emit_joins` forwards into the
        # blockers; that gate is exercised where it lives, in `test_joins`
        # and `test_intervals`, and is stubbed out here. What this pins is
        # only the runner's side: the notes name which producer fell short
        # and by how much, and add no second blocker on the same fact.
        _, gaps, notes = self.join(intervals)
        named = [n for n in notes if n["note"] == reason]
        self.assertEqual(len(named), 5)
        self.assertEqual((named[0]["covered_ns"], named[0]["row_ns"]), (covered, 100))
        self.assertEqual(sorted({g["reason"] for g in gaps}), ["rr-evidence-export-missing"])

    def test_an_actor_silent_across_the_row_is_named_not_passed_over(self):
        self.shortfall([], "actor-health-absent-in-row", 0)

    def test_an_actor_covering_part_of_the_row_is_named(self):
        self.shortfall([self.admitted(100, 150)], "actor-health-partial-row-coverage", 50)

    def test_full_row_coverage_is_neither_gap_nor_note(self):
        _, gaps, notes = self.join([self.admitted(100, 200)])
        self.assertEqual(notes, [])
        self.assertEqual(sorted({g["reason"] for g in gaps}), ["rr-evidence-export-missing"])

    def test_missing_live_producer_is_an_error_not_an_empty_stream(self):
        (self.out / "worker-0.live").unlink()
        with mock.patch.object(runner, "Lifetimes", return_value="lifetimes"), \
                mock.patch.object(runner, "read_health", return_value="stream"), \
                mock.patch.object(runner, "decode_actor", return_value=[]), \
                mock.patch.object(runner, "emit_joins") as emit:
            with self.assertRaisesRegex(ValueError, "missing proxy live producer"):
                runner.join_capture(self.out, self.plan, self.joins, {}, {}, decode_events=self.decode_events)
        emit.assert_not_called()


if __name__ == "__main__":
    unittest.main()
