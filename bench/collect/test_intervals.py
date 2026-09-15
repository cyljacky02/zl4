import copy
import random
import re
import unittest

import capture
from intervals import Lifetimes, cpu_intervals, field, health_intervals, join_request, ref

ID = {"boot_id": "boot", "procfs_ns": {"device": 4, "inode": 5}, "tgid": 10, "tid": 11, "start_ticks": 1}
# One actor thread and the one component that owns it. The thread id and
# the component id are different strings on purpose: they are separate
# rosters and a fixture that named them alike could not tell them apart.
ASSIGN = {"thread_id": "proxy:11", "actor_id": "proxy", "component_id": "proxy",
          "identity": ID, "cpus": [0]}
COMPONENT = {"component_id": "proxy", "component": "proxy", "actor_id": "proxy",
             "threads": ["proxy:11"],
             # Shorter than the fixtures' 10 ns row, which the plan gate
             # requires: a bound at or above the row is not a bound.
             "health": {"producer": "proxy-live-journal", "source": "live-journal.bin",
                        "deadline_ns": 5, "period_ns": None}}


def observation(before, after, ticks=1):
    return {"kind": "task-observation", "identity_consistent": True, "boot_id": "boot",
            "procfs_ns": ID["procfs_ns"], "pid": 10, "tid": 11, "start_ticks": ticks,
            "before": {"monotonic_ns": before}, "after": {"monotonic_ns": after},
            "source_ref": {"file": "observations.jsonl", "line": before + 1},
            "namespaces": {"user": {"device": 259, "inode": 8, "retained_handle": True}}}


def rendering(name, shorthand):
    """Expand a fixture's shorthand payload into what `perf script` prints.

    Fixtures used to carry text perf never emits (`prev_pid=0 next_pid=11`),
    which is precisely how a decode that could read nothing on a real host
    passed every test. Each shorthand is expanded into the tracepoint's real
    declared rendering, free-form leading field and all; anything already in a
    real rendering, or belonging to an event with no expansion, is passed
    through untouched.
    """
    if capture.canonical_fields(name, shorthand) is not None:
        return shorthand  # already a rendering perf prints

    def value(key, default=None):
        found = re.search(r"\b" + key + r"=(-?\d+)\b", shorthand)
        return found[1] if found else default

    state = re.search(r"\bprev_state=(\S+)", shorthand)
    if name == "sched:sched_switch" and (value("prev_pid") or value("next_pid")) is not None:
        return ("prev_comm=previous prev_pid=%s prev_prio=120 prev_state=%s ==> "
                "next_comm=following next_pid=%s next_prio=120"
                % (value("prev_pid", "0"), state[1] if state else "R", value("next_pid", "0")))
    if name in ("sched:sched_wakeup", "sched:sched_wakeup_new") and "comm=" not in shorthand:
        return "comm=woken pid=%s prio=120 target_cpu=%s" % (value("pid", "0"), value("target_cpu", "0"))
    if name == "sched:sched_process_fork" and "comm=" not in shorthand:
        return ("comm=parent pid=%s child_comm=child child_pid=%s"
                % (value("parent_pid", "0"), value("child_pid", "0")))
    if name == "sched:sched_process_exit" and "comm=" not in shorthand:
        return "comm=exiting pid=%s prio=120 group_dead=false" % value("pid", "0")
    if name == "sched:sched_process_exec" and "filename=" not in shorthand:
        return ("filename=/fixture pid=%s old_pid=%s"
                % (value("pid", "0"), value("old_pid", value("pid", "0"))))
    return shorthand


def event(at, fields, cpu=0, name="sched:sched_switch", line=None, verbatim=False):
    """One event exactly as `capture.parse_event` would hand it to a join.

    `verbatim` keeps the payload as given, for a caller exercising a rendering
    of its own rather than a shorthand.
    """
    text = fields if verbatim else rendering(name, fields)
    row = {"monotonic_ns": at, "fields": text, "cpu": cpu, "pid": 10, "tid": 11,
           "event": name, "source_line": at if line is None else line}
    derived = capture.canonical_fields(name, text)
    return row if derived is None else {**row, "canonical_fields": derived}


class IntervalsTests(unittest.TestCase):
    def setUp(self):
        self.obs = [observation(0, 1), observation(99, 100)]
        self.events = [event(10, "prev_pid=0 next_pid=11"), event(20, "prev_pid=11 next_pid=0")]

    def collect(self, events=None, obs=None, **kwargs):
        events = self.events if events is None else events
        return cpu_intervals(events, Lifetimes(self.obs if obs is None else obs, events), [ASSIGN], 5, 30,
                             boundaries=kwargs.pop("boundaries", ["0", "0"]), **kwargs)

    def test_payload_tid_not_emitter_pid(self):
        self.events[0].update(pid=999, tid=998)
        rows, gaps = self.collect()
        self.assertEqual(rows[0]["identity"], ID)
        self.assertEqual((rows[0]["begin_ns"], rows[0]["end_ns"]), (10, 20))
        self.assertTrue(rows[0]["source_refs"])

    def test_initial_and_final_gaps(self):
        rows, gaps = self.collect()
        self.assertIn("initial-cpu-state-missing", [g["reason"] for g in gaps])
        self.assertIn("final-switch-out-missing", [g["reason"] for g in gaps])

    def test_bracket_uncertainty(self):
        self.assertIsNone(Lifetimes(self.obs, []).resolve(11, 0, 20)[0])
        self.assertIsNone(Lifetimes(self.obs, []).resolve(11, 20, 100)[0])

    def test_reuse_never_interpolated(self):
        self.assertIsNone(Lifetimes([self.obs[0], observation(99, 100, 2)], []).resolve(11, 10, 20)[0])
        rows, gaps = self.collect(obs=[self.obs[0], observation(15, 16, 2), self.obs[1]])
        self.assertIsNone(rows[0]["identity"])

    def test_missing_proc_view(self):
        for row in self.obs:
            row.pop("procfs_ns")
        self.assertIsNone(self.collect()[0][0]["identity"])

    def test_exit_is_not_switchout(self):
        events = [self.events[0], event(15, "pid=11", name="sched:sched_process_exit"), self.events[1]]
        rows, gaps = self.collect(events)
        self.assertEqual(rows[0]["end_ns"], 20)
        self.assertIsNone(rows[0]["identity"])

    def test_newborn_gap_no_fork_start_ticks(self):
        rows, gaps = self.collect([event(7, "parent_pid=10 child_pid=11", name="sched:sched_process_fork"), *self.events])
        self.assertIsNone(rows[0]["identity"])
        self.assertIn("newborn-coverage-unresolved", [g["reason"] for g in gaps])

    def test_same_cpu_equal_timestamp_order(self):
        rows, gaps = self.collect([event(10, "prev_pid=0 next_pid=11"), event(10, "prev_pid=11 next_pid=0"),
                                   event(12, "prev_pid=0 next_pid=11"), self.events[1]])
        # A real rendering always carries a state; the fixture's is R.
        self.assertEqual([r["state"] for r in rows], ["runnable", "running"])
        self.assertEqual(rows[1]["begin_ns"], 12)

    def test_all_cpus_outside_assignment_migration(self):
        rows, gaps = self.collect(self.events + [event(21, "prev_pid=0 next_pid=11", 2), event(25, "prev_pid=11 next_pid=0", 2)], boundaries=["0-3", "0-3"])
        self.assertTrue(rows[-1]["outside_assignment"])
        self.assertTrue(rows[-1]["migration"])
        self.assertFalse(any(g.get("cpu") == 3 for g in gaps))

    def test_cross_cpu_tie_ambiguous(self):
        rows, gaps = self.collect(self.events + [event(20, "prev_pid=0 next_pid=11", 2), event(25, "prev_pid=11 next_pid=0", 2)])
        self.assertIn("ambiguous-cross-cpu-order", [g["reason"] for g in gaps])

    def test_loss_hotplug(self):
        rows, gaps = self.collect(transport_ok=False, boundaries=["0", "0-1"])
        self.assertIn("transport-loss-or-incomplete", [g["reason"] for g in gaps])
        self.assertIn("cpu-hotplug-or-boundaries-missing", [g["reason"] for g in gaps])

    def test_state_discontinuity(self):
        self.events[1] = event(20, "prev_pid=12 next_pid=0")
        self.assertIn("switch-state-discontinuity", [g["reason"] for g in self.collect()[1]])

    def statement(self, **fields):
        row = {"component_id": "proxy", "component": "proxy", "actor_id": "proxy",
               "thread_id": "proxy:11", "identity": ID, "begin_ns": 12, "end_ns": 18,
               "state": "healthy", "source_refs": [{"file": "fixture-only", "line": 1}],
               "progress_begin": 2, "progress_end": 3, "deadline_ns": 19,
               "counters": {"errors": 0}}
        # A statement must carry the raw publication pair it came from; the
        # fixture widens it with the admitted extent unless a case sets it.
        row["raw_begin_ns"], row["raw_end_ns"] = row["begin_ns"], row["end_ns"]
        # A healthy statement must end at or before the deadline it names, so
        # a widened fixture widens both rather than silently becoming invalid.
        row.update(fields)
        row.setdefault("raw_begin_ns", min(row["begin_ns"], row["raw_begin_ns"]))
        row.setdefault("raw_end_ns", max(row["end_ns"], row["raw_end_ns"]))
        row["raw_begin_ns"] = min(row["raw_begin_ns"], row["begin_ns"])
        row["raw_end_ns"] = max(row["raw_end_ns"], row["end_ns"])
        row.setdefault("deadline_ns", row["raw_end_ns"] + 1)
        if row["state"] == "healthy" and row["raw_end_ns"] > row["deadline_ns"]:
            row["deadline_ns"] = row["raw_end_ns"]
        return row

    def test_no_alive_to_health(self):
        statement = self.statement()
        statement["state"] = "alive"
        with self.assertRaises(ValueError):
            health_intervals([statement])

    def test_a_clipped_healthy_statement_is_judged_on_its_raw_publication_pair(self):
        """A producer that went silent across the row boundary must not earn a
        positive claim by having its interval cut short at the edge. The raw
        pair is what the deadline is tested against, and the admitted extent
        must lie inside it."""
        # Built directly: the helper keeps a healthy fixture self-consistent by
        # widening its deadline, which is exactly what this case must not do.
        late = {**self.statement(), "begin_ns": 12, "end_ns": 18,
                "raw_begin_ns": 10, "raw_end_ns": 300, "deadline_ns": 20}
        with self.assertRaisesRegex(ValueError, "healthy statement requires"):
            health_intervals([late])
        self.assertEqual(health_intervals([{**late, "state": "unknown"}])[0]["state"], "unknown")
        # The extent must be inside the pair in both directions.
        for label, fields in (("before", {"raw_begin_ns": 13}), ("after", {"raw_end_ns": 17})):
            with self.subTest(label=label),                     self.assertRaisesRegex(ValueError, "inside the observed publication pair"):
                health_intervals([{**self.statement(), **fields}])
        for label, fields in (("missing", {}), ("float", {"raw_end_ns": 19.0})):
            row = {**self.statement(), **fields}
            if label == "missing":
                del row["raw_end_ns"]
            with self.subTest(label=label), self.assertRaises(ValueError):
                health_intervals([row])

    def test_a_statement_carrying_no_counters_is_not_counter_evidence(self):
        """`all` over an empty mapping is vacuously true, so an empty
        `counters` would report valid counter evidence and carry a component
        to `healthy` on having said nothing -- absence read favourably at the
        one boundary whose job is to refuse that.

        Both halves are pinned: the adapter refuses the statement, and the
        join refuses to call the emptiness valid if one ever reaches it."""
        with self.assertRaisesRegex(ValueError, "healthy statement requires"):
            health_intervals([self.statement(counters={})])
        # `unknown` may carry none; it is claiming nothing.
        health_intervals([self.statement(state="unknown", counters={})])
        empty = self.statement(begin_ns=10, end_ns=20, counters={})
        result = join_request({"begin_ns": 10, "end_ns": 20}, [ASSIGN], [COMPONENT],
                              [], [empty], [])
        self.assertEqual(result["health"], "unestablished")
        self.assertFalse(result["components"][0]["health_established"])

    def test_no_sourceless_health(self):
        statement = self.statement()
        statement["source_refs"] = []
        with self.assertRaises(ValueError):
            health_intervals([statement])

    def test_full_request_not_endpoints_or_forward_fill(self):
        cpu, gaps = self.collect()
        result = join_request({"begin_ns": 8, "end_ns": 22}, [ASSIGN], [COMPONENT], cpu,
                              health_intervals([self.statement()]), gaps)
        missing = [(g["begin_ns"], g["end_ns"]) for g in result["gaps"] if g["reason"] == "health-coverage-missing"]
        self.assertEqual(missing, [(8, 12), (18, 22)])
        self.assertTrue(any(g["reason"] == "cpu-coverage-missing" for g in result["gaps"]))

    def test_prewindow_switch_brackets_measurement(self):
        events = [event(5, "prev_pid=0 next_pid=11"), event(25, "prev_pid=11 next_pid=0")]
        rows, gaps = cpu_intervals(events, Lifetimes(self.obs, events), [ASSIGN], 10, 20, boundaries=["0", "0"])
        self.assertEqual(gaps, [])
        self.assertEqual((rows[0]["begin_ns"], rows[0]["end_ns"]), (10, 20))

    def test_prewindow_requires_matching_out(self):
        events = [event(5, "prev_pid=0 next_pid=11"), event(25, "prev_pid=12 next_pid=0")]
        rows, gaps = cpu_intervals(events, Lifetimes(self.obs, events), [ASSIGN], 10, 20, boundaries=["0", "0"])
        self.assertEqual(rows, [])
        self.assertIn("switch-state-discontinuity", [g["reason"] for g in gaps])

    def test_unrelated_host_events_do_not_contaminate_request(self):
        events = [event(5, "prev_pid=0 next_pid=11"), event(25, "prev_pid=11 next_pid=0"),
                  event(6, "prev_pid=0 next_pid=99", 2), event(24, "prev_pid=99 next_pid=0", 2),
                  event(15, "child_pid=99", 2, "sched:sched_process_fork")]
        rows, gaps = cpu_intervals(events, Lifetimes(self.obs, events), [ASSIGN], 10, 20, boundaries=["0-3", "0-3"])
        health = {**self.statement(), "begin_ns": 10, "end_ns": 20}
        self.assertEqual(join_request({"begin_ns": 10, "end_ns": 20}, [ASSIGN], [COMPONENT], rows, [health], gaps)["gaps"], [])

    def test_foreign_lifetime_gap_not_imported_by_tid(self):
        foreign = {**ID, "start_ticks": 2}
        health = {**self.statement(), "begin_ns": 10, "end_ns": 20}
        cpu, _ = self.collect()
        result = join_request({"begin_ns": 10, "end_ns": 20}, [ASSIGN], [COMPONENT], cpu, [health],
                              [{"begin_ns": 10, "end_ns": 20, "identity": foreign, "tid": 11, "reason": "foreign"}])
        self.assertEqual(result["gaps"], [])

    def test_run_sleep_wakeup_run_covers_without_health_inference(self):
        events = [event(3, "prev_pid=0 next_pid=11"),
                  event(12, "prev_pid=11 prev_state=S next_pid=0"),
                  event(16, "pid=11", name="sched:sched_wakeup"),
                  event(22, "prev_pid=0 next_pid=11"), event(35, "prev_pid=11 next_pid=0")]
        rows, gaps = self.collect(events)
        self.assertEqual(gaps, [])
        self.assertEqual([r["state"] for r in rows], ["running", "sleeping", "runnable", "running"])
        self.assertEqual([r["cpu"] for r in rows], [0, None, None, 0])
        result = join_request({"begin_ns": 5, "end_ns": 30}, [ASSIGN], [COMPONENT], rows, [], gaps)
        self.assertEqual(result["status"], "unestablished")
        self.assertEqual(result["cpu_violations"], [])
        health = {**self.statement(), "begin_ns": 5, "end_ns": 30}
        self.assertEqual(join_request(result["request"], [ASSIGN], [COMPONENT], rows, [health], gaps)["status"], "healthy")

    def test_sleep_brackets_and_negative_evidence(self):
        base = [event(3, "prev_pid=11 prev_state=S next_pid=0"),
                event(35, "prev_pid=0 next_pid=11")]
        rows, gaps = self.collect(base)
        self.assertEqual(gaps, [])
        self.assertEqual([(r["begin_ns"], r["end_ns"], r["state"]) for r in rows], [(5, 30, "sleeping")])
        variants = [base[:1], base[1:],
                    [base[0], event(15, "prev_pid=0 next_pid=11", 2), base[1]],
                    [base[0], event(15, "pid=11", name="sched:sched_process_exit"), base[1]]]
        for events in variants:
            with self.subTest(events=events):
                rows, gaps = self.collect(events)
                self.assertEqual(join_request({"begin_ns": 5, "end_ns": 30}, [ASSIGN], [COMPONENT], rows, [], gaps)["status"], "invalid")
        rows, gaps = self.collect(base, transport_ok=False)
        self.assertFalse(any(r["cpu"] is None for r in rows))
        self.assertEqual(join_request({"begin_ns": 5, "end_ns": 30}, [ASSIGN], [COMPONENT], rows, [], gaps)["status"], "invalid")

    def test_sleep_migration_and_row_wide_violation(self):
        events = [event(3, "prev_pid=0 next_pid=11"), event(12, "prev_pid=11 next_pid=0"),
                  event(22, "prev_pid=0 next_pid=11", 2), event(35, "prev_pid=11 next_pid=0", 2)]
        rows, gaps = self.collect(events)
        self.assertTrue(rows[-1]["migration"])
        self.assertTrue(rows[-1]["outside_assignment"])
        # Violation later in the same row cannot be hidden by an earlier request.
        self.assertEqual(join_request({"begin_ns": 5, "end_ns": 10}, [ASSIGN], [COMPONENT], rows, [], gaps)["status"], "invalid")

    def test_unplanned_actor_descendant_and_observed_peer_invalid(self):
        base = [event(3, "prev_pid=0 next_pid=11"), event(35, "prev_pid=11 next_pid=0")]
        peer = {**observation(14, 15), "tid": 12}
        for events, obs in ((base, self.obs + [peer]),
                            (base + [event(15, "parent_pid=11 child_pid=12", name="sched:sched_process_fork")], self.obs)):
            rows, gaps = self.collect(events, obs)
            self.assertIn("unplanned-actor-thread", [g["reason"] for g in gaps])
            self.assertEqual(join_request({"begin_ns": 5, "end_ns": 30}, [ASSIGN], [COMPONENT], rows, [], gaps)["status"], "invalid")

    def test_unbracketed_outside_execution_still_invalidates_whole_row(self):
        events = [event(3, "prev_pid=0 next_pid=11"), event(12, "prev_pid=11 next_pid=0"),
                  event(22, "prev_pid=0 next_pid=11", 2)]
        rows, gaps = self.collect(events)
        self.assertEqual(join_request({"begin_ns": 5, "end_ns": 10}, [ASSIGN], [COMPONENT], rows, [], gaps)["status"], "invalid")

    def test_bracketed_unplanned_peer_not_silently_ignored(self):
        events = [event(3, "prev_pid=0 next_pid=11"), event(35, "prev_pid=11 next_pid=0")]
        obs = self.obs + [{**row, "tid": 12} for row in self.obs]
        rows, gaps = self.collect(events, obs)
        self.assertIn("unplanned-actor-thread", [g["reason"] for g in gaps])

    def test_unplanned_emitting_thread_is_actor_evidence(self):
        events = [event(3, "prev_pid=0 next_pid=11"), event(35, "prev_pid=11 next_pid=0"),
                  {**event(15, "id=425", name="raw_syscalls:sys_enter"), "tid": 12}]
        rows, gaps = self.collect(events)
        self.assertEqual(join_request({"begin_ns": 5, "end_ns": 30}, [ASSIGN], [COMPONENT], rows, [], gaps)["status"], "invalid")
        self.assertIn("unplanned-actor-thread", [g["reason"] for g in gaps])

    def test_unresolved_peer_in_bracket_inventory_is_not_dropped(self):
        events = [event(3, "prev_pid=0 next_pid=11"), event(35, "prev_pid=11 next_pid=0")]
        # The helper is present at both inventory brackets but reuses its TID.
        # Failure to resolve it is a defect, not permission to omit the helper.
        peers = [{**observation(0, 1), "tid": 12}, {**observation(99, 100, 2), "tid": 12}]
        rows, gaps = self.collect(events, self.obs + peers)
        self.assertIn("unplanned-actor-thread", [g["reason"] for g in gaps])

    def test_plugin_rendered_switches_produce_intervals_not_malformed_gaps(self):
        # The joins run on what `perf script` actually printed. With
        # libtraceevent's sched plugin loaded that is "comm:pid [prio] state
        # ==> comm:pid [prio]", which carries no declared name at all: before
        # the canonical derivation every switch was a malformed-switch gap and
        # no CPU interval existed. The renderings here come from a real decode
        # (Actions run 34860018882).
        events = [event(10, "swapper/0:0 [120] R ==> zl4:11 [120]"),
                  event(20, "zl4:11 [120] X ==> swapper/0:0 [120]")]
        rows, gaps = self.collect(events)
        self.assertNotIn("malformed-switch", [g["reason"] for g in gaps])
        self.assertEqual([(r["begin_ns"], r["end_ns"], r["thread_id"]) for r in rows],
                         [(10, 20, "proxy:11")])

    def test_switch_whose_rendering_is_not_one_we_derive_stays_malformed(self):
        # Neither the plugin nor the declared shape: the payload is whatever
        # the rendering happens to contain, so the joins are given nothing.
        events = [event(10, "some future rendering 11", verbatim=True),
                  event(20, "some future rendering 0", verbatim=True)]
        rows, gaps = self.collect(events)
        self.assertIn("malformed-switch", [g["reason"] for g in gaps])
        self.assertEqual(rows, [])

    def test_an_underivable_rendering_costs_the_row(self):
        # Suppressing the payload is fail-closed only where a missing field
        # costs something. The lifetime barrier scan reads a missing field as
        # "no barrier", which is favourable, so the record is reported.
        events = self.events + [event(15, "some future exit rendering",
                                      name="sched:sched_process_exit", verbatim=True)]
        rows, gaps = self.collect(events)
        reasons = [g["reason"] for g in gaps]
        self.assertIn("underivable-rendering", reasons)
        self.assertEqual(join_request({"begin_ns": 5, "end_ns": 30}, [ASSIGN], [COMPONENT], rows, [], gaps)["status"],
                         "invalid")

    def test_an_underivable_record_outside_the_window_still_costs_the_row(self):
        # The consumers this protects read wider than the window: the barrier
        # scan spans the whole procfs bracket and the newborn scan has no lower
        # bound. A record before `begin` that should have retracted a lifetime
        # must not go unreported just because it sits outside.
        events = self.events + [event(2, "some future exit rendering",
                                      name="sched:sched_process_exit", verbatim=True)]
        rows, gaps = self.collect(events)
        self.assertIn("underivable-rendering", [g["reason"] for g in gaps])
        self.assertEqual(join_request({"begin_ns": 5, "end_ns": 30}, [ASSIGN], [COMPONENT], rows, [], gaps)["status"],
                         "invalid")

    def test_an_underivable_switch_off_the_assignment_still_costs_the_row(self):
        # The per-CPU `malformed-switch` carries a cpu, so `relevant_gap` drops
        # it when that CPU is outside the row's assignment -- but the off-CPU
        # transition map is built from switches on every CPU and drives
        # migration and row-cpu-violation, so a suppressed switch there would
        # hide exactly the violation the row exists to catch.
        events = self.events + [event(15, "some future switch rendering", cpu=7, verbatim=True)]
        rows, gaps = self.collect(events, boundaries=["0-7", "0-7"])
        self.assertIn("underivable-rendering", [g["reason"] for g in gaps])
        self.assertEqual(join_request({"begin_ns": 5, "end_ns": 30}, [ASSIGN], [COMPONENT], rows, [], gaps)["status"],
                         "invalid")

    def test_a_derivable_exit_rendering_costs_nothing(self):
        events = self.events + [event(15, "pid=4242", name="sched:sched_process_exit")]
        rows, gaps = self.collect(events)
        self.assertNotIn("underivable-rendering", [g["reason"] for g in gaps])

    def test_unresolved_identity_inside_a_planned_process_invalidates(self):
        # The record is inside the proxy's own process but names no thread, so
        # whether it belongs to a declared thread cannot be decided. Before the
        # record was retained at all it was a parse error and so a hard invalid;
        # reporting it without that consequence would be the widening the
        # precedence rule forbids, so the request status must still be invalid.
        events = self.events + [{**event(15, "prev_pid=0 next_pid=99"), "pid": 10,
                                 "tid": None, "unresolved_identity": True}]
        rows, gaps = self.collect(events)
        self.assertIn("unresolved-record-identity", [g["reason"] for g in gaps])
        self.assertNotIn("unplanned-actor-thread", [g["reason"] for g in gaps])
        self.assertEqual(join_request({"begin_ns": 5, "end_ns": 30}, [ASSIGN], [COMPONENT], rows, [], gaps)["status"],
                         "invalid")

    def test_unresolved_identity_outside_a_planned_process_does_not_invalidate(self):
        # A deliberate narrowing, and the only one: the joins read this
        # record's payload, not its emitter identity, so a record in no
        # planned actor's process is retained and counted rather than
        # invalidating the row. Asserted against an otherwise gap-free row so
        # the absence of a consequence is the thing being tested.
        events = [event(5, "prev_pid=0 next_pid=11"), event(25, "prev_pid=11 next_pid=0"),
                  {**event(15, "pid=4242", name="sched:sched_process_exit"),
                   "pid": 4242, "tid": None, "unresolved_identity": True}]
        rows, gaps = cpu_intervals(events, Lifetimes(self.obs, events), [ASSIGN], 10, 20,
                                   boundaries=["0", "0"])
        self.assertEqual(gaps, [])
        self.assertEqual((rows[0]["begin_ns"], rows[0]["end_ns"]), (10, 20))

    def test_a_record_with_no_process_at_all_invalidates(self):
        # Neither thread nor process resolved: the record cannot be placed
        # inside or outside a planned actor, so matching nothing must not read
        # as belonging to nothing.
        events = self.events + [{**event(15, "prev_pid=0 next_pid=99"), "pid": None,
                                 "tid": None, "unresolved_identity": True}]
        rows, gaps = self.collect(events)
        self.assertIn("unresolved-record-identity", [g["reason"] for g in gaps])
        self.assertEqual(join_request({"begin_ns": 5, "end_ns": 30}, [ASSIGN], [COMPONENT], rows, [], gaps)["status"],
                         "invalid")

    def test_unresolved_emitter_identity_still_attributes_the_payload(self):
        # perf could not resolve the emitting thread (":-1  2463/-1"), so the
        # record carries a null TID. Its CPU and payload are intact and the
        # switch chain must not lose them.
        events = [{**event(10, "prev_pid=0 next_pid=11"), "pid": 2463, "tid": None},
                  event(20, "prev_pid=11 next_pid=0")]
        rows, gaps = self.collect(events)
        self.assertEqual([(r["begin_ns"], r["end_ns"], r["thread_id"]) for r in rows],
                         [(10, 20, "proxy:11")])

    def test_an_undecidable_scope_is_kept_not_discarded(self):
        """`relevant_gap` is asked with no component roster wherever the
        caller has none. A component-scoped gap cannot be placed then, and an
        undecidable scope is kept: a default that discards evidence fails in
        the wrong direction."""
        from intervals import relevant_gap
        item = {"reason": "health-coverage-missing", "component_id": "proxy"}
        self.assertTrue(relevant_gap(item, [ASSIGN], []))
        self.assertTrue(relevant_gap(item, [ASSIGN], [], [COMPONENT]))
        self.assertFalse(relevant_gap(item, [ASSIGN], [],
                                      [{**COMPONENT, "component_id": "other"}]))

    def test_every_cpu_gap_reason_invalidates_the_request(self):
        """Membership of that set is what turns a scheduling defect into
        `invalid` rather than `unestablished`. Enumerated rather than sampled:
        a reason silently dropped from it downgrades a defect the contract
        calls fatal."""
        from intervals import join_request
        reasons = [
            "transport-loss-or-incomplete", "scheduler-cpus-unobserved", "cpu-boundary-malformed",
            "cpu-hotplug-or-boundaries-missing", "same-cpu-order-regression", "malformed-switch",
            "switch-state-discontinuity", "unresolved-lifetime", "initial-cpu-state-missing",
            "final-switch-out-missing", "newborn-coverage-unresolved", "ambiguous-cross-cpu-order",
            "actor-scheduling-state-uncovered", "cpu-coverage-missing", "ambiguous-switch-stream",
            "unplanned-actor-thread", "unresolved-record-identity", "underivable-rendering",
            "unresolved-setup-record-identity", "row-cpu-violation"]
        # The thread is fully covered, so the gap reason is the only thing
        # that can invalidate: with no coverage every case would read invalid
        # and the enumeration would prove nothing.
        covered = [{"begin_ns": 10, "end_ns": 20, "identity": ASSIGN["identity"], "cpu": 0,
                    "state": "running", "source_refs": []}]
        for reason in reasons:
            entry = {"reason": reason, "begin_ns": 10, "end_ns": 20,
                     "identity": ASSIGN["identity"]}
            with self.subTest(reason=reason):
                result = join_request({"begin_ns": 10, "end_ns": 20}, [ASSIGN], [COMPONENT],
                                      covered, [], [entry])
                self.assertEqual(result["status"], "invalid")
        # And a reason outside the set does not invalidate on its own.
        other = {"reason": "health-source-implementation_missing", "begin_ns": 10, "end_ns": 20,
                 "identity": ASSIGN["identity"]}
        self.assertEqual(join_request({"begin_ns": 10, "end_ns": 20}, [ASSIGN], [COMPONENT],
                                      covered, [], [other])["status"], "unestablished")

    def test_gap_only_intersecting_request(self):
        result = join_request({"begin_ns": 10, "end_ns": 20}, [], [], [], [],
                              [{"begin_ns": 20, "end_ns": 30, "reason": "later"}])
        self.assertEqual(result["gaps"], [])


def original_resolve(life, tid, begin, end):
    """`Lifetimes.resolve` exactly as it stood at 58fb8da, transcribed.

    `creator.py` and `cpu_intervals` were not changed when `resolve` became a
    wrapper over `classify`, so they depend on it answering identically. This
    is the copy the differential test below compares against; it is not used
    by anything else and must not be edited to match a change in the real one.
    """
    candidates = []
    for identity, rows in life.groups.values():
        if identity["tid"] != tid:
            continue
        left = [r for r in rows if r["after"]["monotonic_ns"] <= begin]
        right = [r for r in rows if r["before"]["monotonic_ns"] >= end]
        if not left or not right:
            continue
        a, b = left[-1], right[0]
        lo, hi = a["after"]["monotonic_ns"], b["before"]["monotonic_ns"]
        barriers = [e for e in life.events if lo <= e["monotonic_ns"] <= hi and (
            (e["event"] == "sched:sched_process_fork" and field(e, "child_pid") == tid) or
            (e["event"] in ("sched:sched_process_exit", "sched:sched_process_exec") and
             (field(e, "pid") == tid or field(e, "old_pid") == tid)))]
        conflicting = [r for r in life.observations if r.get("kind") == "task-observation"
                       and r.get("tid") == tid and r["before"]["monotonic_ns"] <= hi
                       and r["after"]["monotonic_ns"] >= lo
                       and (not r.get("identity_consistent") or r.get("start_ticks") != identity["start_ticks"]
                            or r.get("boot_id") != identity["boot_id"] or r.get("procfs_ns") != identity["procfs_ns"])]
        if not barriers and not conflicting and all(
                r.get("pid") == identity["tgid"] for r in life.observations
                if r.get("kind") == "task-observation" and r.get("tid") == tid
                and r["before"]["monotonic_ns"] <= hi and r["after"]["monotonic_ns"] >= lo):
            candidates.append((identity, [ref(a), ref(b)]))
    return candidates[0] if len(candidates) == 1 else (None, [])


class ResolveIsUnchangedTests(unittest.TestCase):
    """`resolve` became a wrapper over `classify`; its answers may not move.

    `creator.py` and `cpu_intervals` read it and were not updated, so a drift
    here is a silent change to what those joins admit. Randomized rather than
    enumerated because the interesting inputs are combinations -- absent and
    None identity fields, inconsistent reads, inverted before/after, one TID
    claimed by several identities, and every barrier kind at once.
    """
    def row(self, rng, before, after, **updates):
        views = [{"device": 4, "inode": 5}, {"device": 4, "inode": 6}, None]
        return {"kind": rng.choice(["task-observation"] * 19 + ["boundary-before"]),
                "identity_consistent": rng.random() < 0.92,
                "boot_id": rng.choice(["boot"] * 18 + ["other", None]),
                "procfs_ns": rng.choice(views[:1] * 18 + views[1:]),
                "pid": rng.choice([10] * 18 + [11, None]),
                "tid": 11, "start_ticks": rng.choice([1] * 12 + [2] * 7 + [None]),
                "before": {"monotonic_ns": before}, "after": {"monotonic_ns": after},
                "source_ref": {"file": "observations.jsonl", "line": before}, **updates}

    def test_resolve_matches_the_pre_change_implementation(self):
        rng = random.Random(20260915)
        seen = {}
        for _ in range(3000):
            begin = rng.randint(10, 20)
            end = begin + rng.randint(0, 10)
            # Built around the query rather than scattered across the axis: a
            # uniformly random generator brackets under 1% of trials, so it
            # compares two functions both answering "uncovered" and misses
            # every defect in the parts that matter. Each identity gets a row
            # that can be a left bracket and one that can be a right bracket,
            # then noise lands where it can deny them.
            observations = []
            for ticks in (1, 2):
                if rng.random() < 0.85:
                    observations.append(self.row(rng, rng.randint(0, begin), rng.randint(0, begin),
                                                 start_ticks=ticks))
                if rng.random() < 0.85:
                    observations.append(self.row(rng, end + rng.randint(0, 5), end + rng.randint(0, 9),
                                                 start_ticks=ticks))
            for _ in range(rng.choice([0, 0, 1, 2])):
                at = rng.randint(0, 40)
                observations.append(self.row(rng, at, at + rng.randint(-2, 4)))
            events = []
            for _ in range(rng.choice([0, 0, 1])):
                at, pid = rng.randint(0, 40), rng.choice([11, 11, 12])
                name = rng.choice(["sched:sched_process_exit", "sched:sched_process_fork",
                                   "sched:sched_process_exec", "sched:sched_switch"])
                payload = {"sched:sched_process_exit": "pid=%d" % pid,
                           "sched:sched_process_fork": "parent_pid=10 child_pid=%d" % pid,
                           "sched:sched_process_exec": "pid=%d" % pid,
                           "sched:sched_switch": "prev_pid=%d next_pid=0" % pid}[name]
                events.append(event(at, payload, name=name))
            life = Lifetimes(observations, events)
            for tid in (11, 12):
                self.assertEqual(life.resolve(tid, begin, end),
                                 original_resolve(life, tid, begin, end),
                                 (tid, begin, end, observations, events))
                # Only TID 11 counts toward the floor. No row carries TID 12,
                # so it answers `uncovered` on every trial by construction --
                # it exercises the no-group path, and counting it would let
                # the `uncovered` floor hold while every interesting
                # unbracketed case disappeared.
                if tid == 11:
                    status = life.classify(tid, begin, end)[0]
                    seen[status] = seen.get(status, 0) + 1
        # The generator is part of what this test asserts. Without a floor on
        # each reachable outcome it can decay into comparing "uncovered" to
        # "uncovered" and keep passing while pinning nothing, which is how it
        # was first written. `ambiguous` has no floor: it needs rows whose
        # `before` follows their `after`, which the sampler cannot write.
        for status in ("bracketed", "contradicted", "uncovered"):
            self.assertGreater(seen.get(status, 0), 200, seen)


class LifetimeClassificationTests(unittest.TestCase):
    """`resolve` answered "no" to four different questions; `classify` does not.

    An unbracketed span is the ordinary state of a polled sampler outside a
    declared row, and a caller relaxing its coverage domain must not thereby
    discard the denials along with the absences (ADR-0026).
    """
    def setUp(self):
        self.obs = [observation(0, 1), observation(99, 100)]

    def lifetimes(self, obs=None, events=()):
        return Lifetimes(self.obs if obs is None else obs, list(events))

    def test_bracketed_carries_the_identity_and_both_source_rows(self):
        status, identity, refs, denials = self.lifetimes().classify(11, 10, 20)
        self.assertEqual(status, "bracketed")
        self.assertEqual(identity, ID)
        self.assertEqual([r["line"] for r in refs], [1, 100])
        self.assertEqual(denials, [])

    def test_rows_that_state_no_identity_form_no_group_and_deny_nothing(self):
        # `__init__` refuses to build an identity out of a row that was not
        # read consistently or is missing a field. If such rows grouped, the
        # only identity claiming the TID would be one nothing observed, and
        # every query would come back `contradicted` citing denials that no
        # evidence supports -- inferring a denial, which the whole split
        # exists to prevent.
        for name, rows in (
                ("inconsistent", [{**observation(0, 1), "identity_consistent": False},
                                  {**observation(99, 100), "identity_consistent": False}]),
                ("no-boot", [{**observation(0, 1), "boot_id": None},
                             {**observation(99, 100), "boot_id": None}]),
                ("no-view", [{**observation(0, 1), "procfs_ns": None},
                             {**observation(99, 100), "procfs_ns": None}])):
            with self.subTest(rows=name):
                self.assertEqual(self.lifetimes(rows).classify(11, 10, 20)[0], "uncovered")

    def test_no_bracketing_pair_is_uncovered_not_contradicted(self):
        for obs in ([observation(0, 1)], [observation(99, 100)], []):
            with self.subTest(observations=len(obs)):
                self.assertEqual(self.lifetimes(obs).classify(11, 10, 20)[0], "uncovered")
        # Another thread having been watched says nothing about this one.
        watched_elsewhere = [{**observation(0, 1), "tid": 12}, {**observation(99, 100), "tid": 12}]
        self.assertEqual(self.lifetimes(watched_elsewhere).classify(11, 10, 20)[0], "uncovered")

    def test_a_barrier_or_a_disagreeing_observation_is_contradicted(self):
        cases = {
            "exit": (None, [event(15, "pid=11", name="sched:sched_process_exit")]),
            "exec": (None, [event(15, "pid=11", name="sched:sched_process_exec")]),
            "fork": (None, [event(15, "parent_pid=10 child_pid=11", name="sched:sched_process_fork")]),
            "reuse": (self.obs + [observation(50, 51, ticks=2)], ()),
            "inconsistent": (self.obs + [{**observation(50, 51), "identity_consistent": False}], ()),
            "thread-group": (self.obs + [{**observation(50, 51), "pid": 999}], ()),
        }
        for name, (obs, events) in cases.items():
            with self.subTest(case=name):
                self.assertEqual(self.lifetimes(obs, events).classify(11, 10, 20)[0], "contradicted")

    def test_two_identities_answering_to_one_tid_is_not_admitted(self):
        # Each brackets the other, so each denies the other and nothing
        # survives: that is a denial, not the ambiguity status, which needs
        # two *clean* brackets and no observation set can produce it.
        both = self.obs + [observation(0, 1, ticks=2), observation(99, 100, ticks=2)]
        self.assertEqual(self.lifetimes(both).classify(11, 10, 20)[0], "contradicted")
        self.assertEqual(self.lifetimes(both).resolve(11, 10, 20), (None, []))

    def test_one_denied_identity_beside_one_clean_one_still_admits_the_clean_one(self):
        # Pins the original `resolve` behaviour the wrapper must preserve: a
        # denial recorded against an identity the TID does not resolve to is
        # a statement about a different task. Both groups must genuinely
        # bracket the interval or the branch is never entered, so the clean
        # identity gets the *tighter* window (6..95) and the denied one the
        # wider (1..99), with the breaker at 3 -- inside the wide window only.
        clean = [observation(5, 6), observation(95, 96)]
        other = [observation(0, 1, ticks=2), observation(99, 100, ticks=2)]
        barrier = [event(3, "pid=11", name="sched:sched_process_exit")]
        # The other identity really is denied over this same interval: on its
        # own it brackets 1..99, which contains the barrier. So the branch
        # under test is entered rather than the group being skipped.
        self.assertEqual(self.lifetimes(other, barrier).classify(11, 10, 20)[0], "contradicted")
        life = self.lifetimes(clean + other, barrier)
        status, identity, _, _ = life.classify(11, 10, 20)
        self.assertEqual((status, identity), ("bracketed", ID))
        self.assertEqual(life.resolve(11, 10, 20)[0], ID)

    def test_resolve_still_admits_only_a_bracket(self):
        self.assertEqual(self.lifetimes().resolve(11, 10, 20)[0], ID)
        for obs, events in (([observation(0, 1)], ()),
                            (None, [event(15, "pid=11", name="sched:sched_process_exit")])):
            self.assertEqual(self.lifetimes(obs, events).resolve(11, 10, 20), (None, []))

    def test_contradictions_answer_without_a_bracket(self):
        # The span a journal outside the declared row occupies: never
        # bracketed, so `classify` is uncovered, yet a denial sitting there
        # must still be reportable.
        events = [event(500, "pid=11", name="sched:sched_process_exit")]
        unwatched = Lifetimes([], events)
        self.assertEqual(unwatched.classify(11, 400, 600)[0], "uncovered")
        found = unwatched.contradictions(11, ID, 400, 600)
        self.assertEqual([f["reason"] for f in found], ["lifetime-barrier"])
        self.assertEqual(found[0]["at_ns"], 500)
        self.assertEqual(found[0]["source_refs"][0]["line"], 500)
        # Absence alone reports nothing, and another thread's barrier is not
        # this thread's denial.
        self.assertEqual(Lifetimes([], []).contradictions(11, ID, 400, 600), [])
        other = [event(500, "pid=12", name="sched:sched_process_exit")]
        self.assertEqual(Lifetimes([], other).contradictions(11, ID, 400, 600), [])

    def test_contradictions_report_a_disagreeing_observation_outside_any_bracket(self):
        found = Lifetimes([observation(500, 501, ticks=7)], []).contradictions(11, ID, 400, 600)
        self.assertEqual([f["reason"] for f in found], ["conflicting-task-observation"])
        self.assertEqual(found[0]["at_ns"], 500)

    def test_a_failed_view_read_names_no_task_and_retracts_nothing(self):
        # `capture.observe` sets `identity_consistent` from the stat
        # double-read alone and leaves `boot_id`/`procfs_ns` unset when the
        # procfs view read raised. Such a row is consistent and still says
        # nothing about which task it saw, so it must not retract a span --
        # otherwise one failed `/proc/1/ns/pid` read anywhere in a capture
        # kills a row it has nothing to say about.
        for missing in ("boot_id", "procfs_ns", "start_ticks", "pid"):
            blind = {**observation(500, 501), missing: None}
            with self.subTest(missing=missing):
                self.assertEqual(Lifetimes([blind], []).contradictions(11, ID, 400, 600), [])
        # Inside a bracket the same row still denies: an incomplete read
        # cannot rule out the change the bracket asserts did not happen.
        status, _, _, denials = self.lifetimes(self.obs + [{**observation(50, 51),
                                                            "procfs_ns": None}]).classify(11, 10, 20)
        self.assertEqual(status, "contradicted")
        self.assertEqual([d["reason"] for d in denials], ["unreadable-task-observation"])

    def test_a_denial_names_the_identity_whose_bracket_it_defeated(self):
        # A TID can be claimed by more than one identity, and a denial
        # against one is not evidence against another. Here the asked-for
        # identity is never bracketed at all; only the other one is denied.
        other = [observation(0, 1, ticks=2), observation(99, 100, ticks=2)]
        life = Lifetimes(other + [observation(50, 51)], [])
        status, _, _, denials = life.classify(11, 20, 80)
        self.assertEqual(status, "contradicted")
        self.assertTrue(denials)
        self.assertTrue(all(d["identity"]["start_ticks"] == 2 for d in denials))

    def test_an_unreadable_instant_denies_a_bracket_but_not_a_span(self):
        # The two questions differ: a bracket asserts nothing changed between
        # its ends, which an unreadable instant inside it cannot rule out; a
        # bare span asserts nothing, so the same row is only absent evidence.
        unreadable = {**observation(50, 51), "identity_consistent": False}
        self.assertEqual(self.lifetimes(self.obs + [unreadable]).classify(11, 10, 20)[0], "contradicted")
        self.assertEqual(Lifetimes([unreadable], []).contradictions(11, ID, 40, 60), [])


if __name__ == "__main__":
    unittest.main()
