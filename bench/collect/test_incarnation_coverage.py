"""External applicability through public resolution and join seams."""
import copy
import unittest
import json
import tempfile
from pathlib import Path

from intervals import Lifetimes, resolve_incarnation_coverage, cpu_intervals, join_request
from joins import emit_joins
from test_intervals import ASSIGN, COMPONENT, observation, event


def fixture():
    old = copy.deepcopy(ASSIGN)
    new = {**copy.deepcopy(old), "actor_id": "replacement", "thread_id": "replacement:21",
           "identity": {**copy.deepcopy(old["identity"]), "tgid": 20, "tid": 21}}
    plan = {"begin_ns": 10, "end_ns": 90, "assignments": [old],
            "components": [copy.deepcopy(COMPONENT)]}
    candidates = [{"actor_id": a["actor_id"], "component_id": "proxy", "assignments": [a],
                   "not_before_ns": floor, "source_refs": [{"file": "ledger", "line": i}]}
                  for i, (a, floor) in enumerate(((old, 10), (new, 50)), 1)]
    # The replacement must state its binding provenance; only the armed
    # original may omit it. This mirrors incarnation_join's production shape,
    # which sets binding_established=(observed is not None) for a replacement.
    candidates[1]["binding_established"] = True
    candidates[0]["not_after_ns"] = 45  # externally observed exit upper bound, not last proc read
    candidates[0]["source_refs"].append({"file": "recovery", "line": 4})
    rows = [observation(0, 1), observation(39, 40)]
    for lo, hi in ((50, 51), (99, 100)):
        row = observation(lo, hi)
        row.update(pid=20, tid=21)
        rows.append(row)
    return plan, candidates, rows


class IncarnationCoverageTests(unittest.TestCase):
    def test_disjoint_external_brackets_leave_interruption(self):
        plan, candidates, rows = fixture()
        before = copy.deepcopy(plan)
        coverage = resolve_incarnation_coverage(plan, candidates, Lifetimes(rows, []), True)
        self.assertEqual([(x["begin_ns"], x["end_ns"]) for x in coverage.thread_domains["proxy:11"]], [(10, 39)])
        self.assertEqual([(x["begin_ns"], x["end_ns"]) for x in coverage.incarnation_domains["replacement"]], [(51, 90)])
        self.assertEqual([(x["reason"], x["begin_ns"], x["end_ns"]) for x in coverage.gaps],
                         [("incarnation-applicability-unestablished", 39, 51)])
        self.assertEqual(plan, before)
        self.assertTrue(coverage.incarnation_domains["replacement"][0]["source_refs"])

    def resolve(self, plan, candidates, rows, transport=True, events=()):
        return resolve_incarnation_coverage(plan, candidates, Lifetimes(rows, list(events)), transport)

    def test_missing_old_brackets_never_establish_relinquishment(self):
        plan, candidates, rows = fixture()
        candidates[0].pop("not_after_ns")
        coverage = self.resolve(plan, candidates, rows)
        self.assertEqual(coverage.incarnation_domains["replacement"], [])
        self.assertIn(("incarnation-ownership-ambiguous", 50, 90),
                      [(g["reason"], g["begin_ns"], g["end_ns"]) for g in coverage.gaps])

    def test_two_bracketed_candidates_are_not_first_match_ownership(self):
        plan, candidates, rows = fixture()
        candidates[0].pop("not_after_ns")
        rows[1] = observation(99, 100)
        coverage = self.resolve(plan, candidates, rows)
        self.assertTrue(coverage.thread_domains["proxy:11"])
        self.assertTrue(coverage.thread_domains["replacement:21"])
        self.assertEqual(coverage.incarnation_domains["replacement"], [])
        self.assertEqual([(d["begin_ns"], d["end_ns"]) for d in coverage.incarnation_domains["proxy"]], [(10, 50)])
        result = join_request({"begin_ns": 55, "end_ns": 60}, plan["assignments"], plan["components"], [], [], [], coverage=coverage)
        self.assertEqual(result["status"], "invalid")

    def test_establishment_does_not_backdate_or_postpone_possible_overlap(self):
        plan, candidates, rows = fixture()
        candidates[1]["established_ns"] = 70
        coverage = self.resolve(plan, candidates, rows)
        self.assertEqual([(d["begin_ns"], d["end_ns"]) for d in coverage.incarnation_domains["replacement"]], [(70, 90)])
        self.assertEqual([(g["begin_ns"], g["end_ns"]) for g in coverage.gaps], [(39, 70)])
        candidates[0].pop("not_after_ns")
        coverage = self.resolve(plan, candidates, rows)
        self.assertIn(("incarnation-ownership-ambiguous", 50, 90),
                      [(g["reason"], g["begin_ns"], g["end_ns"]) for g in coverage.gaps])

    def test_all_candidate_threads_required_for_logical_ownership(self):
        plan, candidates, rows = fixture()
        helper = {**copy.deepcopy(candidates[1]["assignments"][0]), "thread_id": "replacement:22"}
        helper["identity"]["tid"] = 22
        candidates[1]["assignments"].append(helper)
        coverage = self.resolve(plan, candidates, rows)
        self.assertTrue(coverage.thread_domains["replacement:21"])
        self.assertEqual(coverage.thread_domains["replacement:22"], [])
        self.assertEqual(coverage.incarnation_domains["replacement"], [])
        with self.assertRaises(ValueError):
            self.emit(plan, candidates, rows, [self.health(candidates[1]["assignments"][0], 55, 60)])

    def test_scheduler_barrier_cannot_be_turned_into_lifetime_endpoint(self):
        plan, candidates, rows = fixture()
        barrier = event(70, "pid=21", name="sched:sched_process_exit")
        coverage = self.resolve(plan, candidates, rows, events=[barrier])
        self.assertEqual(coverage.incarnation_domains["replacement"], [])
        self.assertTrue(any(ref.get("file") == "script.stdout" for g in coverage.gaps for ref in g["source_refs"]))

    def test_nonreplacement_components_keep_full_row_roster_and_domains(self):
        plan, candidates, rows = fixture()
        backend = {**copy.deepcopy(ASSIGN), "thread_id": "backend:31", "actor_id": "backend", "component_id": "backend"}
        backend["identity"].update(tgid=30, tid=31)
        component = {**copy.deepcopy(COMPONENT), "component_id": "backend", "component": "backend",
                     "actor_id": "backend", "threads": ["backend:31"]}
        component["health"]["producer"] = "actor-journal"
        plan["assignments"].append(backend)
        plan["components"].append(component)
        coverage = self.resolve(plan, candidates, rows)
        self.assertIn(backend, coverage.assignments)
        self.assertEqual(coverage.components, plan["components"])
        self.assertEqual(coverage.thread_domains["backend:31"], [{"begin_ns": 10, "end_ns": 90, "source_refs": []}])

    def test_duplicate_actors_threads_identities_and_wrong_immutable_fields_rejected(self):
        plan, candidates, rows = fixture()
        for field, value in (("cpus", [1]), ("cpus", [False]), ("role", "backend"),
                             ("component_id", "undeclared"), ("actor_id", "proxy"),
                             ("thread_id", "proxy:11"), ("identity", ASSIGN["identity"]),
                             ("identity", {**ASSIGN["identity"], "extra": 1})):
            with self.subTest(field=field, value=value):
                changed = copy.deepcopy(candidates)
                changed[1]["assignments"][0][field] = value
                with self.assertRaises(ValueError):
                    self.resolve(plan, changed, rows)
        with self.assertRaises(ValueError):
            self.resolve(plan, candidates + [candidates[1]], rows)
        changed = copy.deepcopy(candidates)
        changed[1]["component_id"] = "undeclared"
        with self.assertRaises(ValueError):
            self.resolve(plan, changed, rows)

    def test_replacement_omitting_its_binding_provenance_is_refused(self):
        # A missing provenance field is unestablished, not clean (contract §2),
        # so a replacement candidate that never states whether its binding was
        # observed is a caller defect rather than a silently admitted one.
        plan, candidates, rows = fixture()
        candidates[1].pop("binding_established", None)
        with self.assertRaises(ValueError):
            self.resolve(plan, candidates, rows)
        # The armed original owns its row from arming and has no separate
        # startup proof to observe, so it alone may omit the key.
        plan, candidates, rows = fixture()
        candidates[0].pop("binding_established", None)
        self.resolve(plan, candidates, rows)

    def test_unbound_registered_candidate_retains_possible_ownership(self):
        plan, candidates, rows = fixture()
        candidates[0].pop("not_after_ns")
        candidates[1]["binding_established"] = False
        coverage = self.resolve(plan, candidates, rows)
        self.assertEqual(coverage.thread_domains["replacement:21"], [])
        self.assertEqual(coverage.incarnation_domains["replacement"], [])
        self.assertTrue(any(g["reason"] == "incarnation-ownership-ambiguous" for g in coverage.gaps))

    def test_no_observations_retains_the_full_logical_row_obligation(self):
        plan, candidates, _ = fixture()
        coverage = self.resolve(plan, candidates, [])
        self.assertEqual([(g["reason"], g["begin_ns"], g["end_ns"]) for g in coverage.gaps],
                         [("incarnation-applicability-unestablished", 10, 90)])
        cpu, gaps = cpu_intervals([], Lifetimes([], []), plan["assignments"], 10, 90,
                                  boundaries=["0", "0"], coverage=coverage)
        self.assertEqual(cpu, [])
        self.assertTrue(any(g["reason"] == "incarnation-applicability-unestablished" for g in gaps))

    def test_wrong_external_canonical_identity_cannot_admit_candidate(self):
        plan, candidates, rows = fixture()
        for row in rows[2:]:
            row["start_ticks"] = 999
        coverage = self.resolve(plan, candidates, rows)
        self.assertEqual(coverage.thread_domains["replacement:21"], [])
        self.assertEqual(coverage.incarnation_domains["replacement"], [])

    def test_transport_loss_no_applicable_domains(self):
        plan, candidates, rows = fixture()
        coverage = self.resolve(plan, candidates, rows, False)
        self.assertEqual(coverage.thread_domains, {"proxy:11": [], "replacement:21": []})
        self.assertEqual(coverage.incarnation_domains, {"proxy": [], "replacement": []})
        joined = join_request({"begin_ns": 55, "end_ns": 60}, plan["assignments"], plan["components"], [], [], [], coverage=coverage)
        self.assertEqual(joined["status"], "invalid")

    def health(self, a, begin, end):
        return {"component_id": "proxy", "component": "proxy", "actor_id": a["actor_id"],
                "thread_id": a["thread_id"], "identity": a["identity"], "begin_ns": begin,
                "end_ns": end, "raw_begin_ns": begin, "raw_end_ns": end,
                "source_refs": [{"file": "health", "line": 1}], "state": "healthy",
                "progress_begin": 1, "progress_end": 2, "deadline_ns": end,
                "counters": {"errors": 0}}

    def test_cpu_only_actual_domains_and_gap_request_never_favourable(self):
        plan, candidates, rows = fixture()
        events = [event(5, "prev_pid=0 next_pid=11"), event(39, "prev_pid=11 next_pid=0"),
                  event(51, "prev_pid=0 next_pid=21"), event(95, "prev_pid=21 next_pid=0")]
        coverage = self.resolve(plan, candidates, rows, events=events)
        cpu, gaps = cpu_intervals(events, Lifetimes(rows, events), plan["assignments"], 10, 90,
                                  boundaries=["0", "0"], coverage=coverage)
        self.assertEqual([(r["thread_id"], r["begin_ns"], r["end_ns"]) for r in cpu],
                         [("proxy:11", 10, 39), ("replacement:21", 51, 90)])
        health = [self.health(candidates[0]["assignments"][0], 10, 39),
                  self.health(candidates[1]["assignments"][0], 51, 90)]
        for begin, end, expected in ((12, 20, "healthy"), (55, 60, "healthy"), (40, 55, "invalid")):
            result = join_request({"begin_ns": begin, "end_ns": end}, plan["assignments"],
                                  plan["components"], cpu, health, gaps, coverage=coverage)
            self.assertEqual(result["status"], expected, result["gaps"])
            if expected == "invalid":
                self.assertFalse(result["health_established"])

    def test_scheduler_pairs_crossing_exit_reuse_cannot_transfer_to_replacement(self):
        plan, candidates, rows = fixture()
        for state, switches in (
                ('running', [event(5, 'prev_pid=0 next_pid=21'),
                             event(95, 'prev_pid=21 next_pid=0')]),
                ('sleeping', [event(5, 'prev_pid=21 prev_state=S next_pid=0'),
                              event(95, 'prev_pid=0 next_pid=21')])):
            with self.subTest(state=state):
                events = switches[:1] + [event(40, 'pid=21', name='sched:sched_process_exit')] + switches[1:]
                coverage = self.resolve(plan, candidates, rows, events=events)
                cpu, gaps = cpu_intervals(events, Lifetimes(rows, events), plan['assignments'], 10, 90,
                                          boundaries=['0', '0'], coverage=coverage)
                self.assertFalse(any(r['identity'] == candidates[1]['assignments'][0]['identity'] for r in cpu))
                joined = join_request({'begin_ns': 55, 'end_ns': 60}, plan['assignments'], plan['components'],
                                      cpu, [self.health(candidates[1]['assignments'][0], 51, 90)], gaps,
                                      coverage=coverage)
                self.assertEqual(joined['status'], 'invalid')

    def test_actual_replacement_cpu_violation_is_not_hidden_by_domains(self):
        plan, candidates, rows = fixture()
        events = [event(51, "prev_pid=0 next_pid=21", cpu=2),
                  event(95, "prev_pid=21 next_pid=0", cpu=2)]
        coverage = self.resolve(plan, candidates, rows, events=events)
        cpu, gaps = cpu_intervals(events, Lifetimes(rows, events), plan["assignments"], 10, 90,
                                  boundaries=["0-2", "0-2"], coverage=coverage)
        self.assertTrue(any(r["outside_assignment"] for r in cpu))
        result = join_request({"begin_ns": 55, "end_ns": 60}, plan["assignments"], plan["components"],
                              cpu, [self.health(candidates[1]["assignments"][0], 51, 90)], gaps,
                              coverage=coverage)
        self.assertEqual(result["status"], "invalid")

    def test_empty_health_does_not_change_applicability(self):
        plan, candidates, rows = fixture()
        coverage = self.resolve(plan, candidates, rows)
        before = copy.deepcopy(coverage)
        result = join_request({"begin_ns": 55, "end_ns": 60}, plan["assignments"], plan["components"], [], [], [], coverage=coverage)
        self.assertEqual(coverage, before)
        self.assertFalse(result["health_established"])

    def emit(self, plan, candidates, rows, health, request=None):
        coverage = self.resolve(plan, candidates, rows)
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            (out / "observations.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
            return emit_joins(out, {"loss_free_observed": True}, plan=plan, health=health,
                              requests=[] if request is None else [request], coverage=coverage)

    def test_emit_exact_incarnation_binding_and_unknown_health_coverage(self):
        plan, candidates, rows = fixture()
        a = candidates[1]["assignments"][0]
        health = self.health(a, 51, 90)
        result = self.emit(plan, candidates, rows, [health])
        self.assertEqual(result["health"][0]["actor_id"], "replacement")
        self.assertTrue(any(g["reason"] == "health-coverage-missing" for g in result["gaps"]))
        for field, value in (("actor_id", "proxy"), ("identity", ASSIGN["identity"]),
                             ("thread_id", "proxy:11"), ("component_id", "foreign"), ("begin_ns", 49)):
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.emit(plan, candidates, rows, [{**health, field: value}])
        candidates[0].pop("not_after_ns")
        with self.assertRaises(ValueError):
            self.emit(plan, candidates, rows, [health])

    def test_requests_cannot_replace_armed_roster_with_reduced_actual_roster(self):
        plan, candidates, rows = fixture()
        request = {"begin_ns": 55, "end_ns": 60, "thread_ids": ["replacement:21"], "component_ids": ["proxy"]}
        with self.assertRaises(ValueError):
            self.emit(plan, candidates, rows, [], request)
        request["thread_ids"] = ["proxy:11"]
        result = self.emit(plan, candidates, rows, [], request)
        self.assertEqual(len(result["requests"][0]["threads"]), 2)
        request["thread_ids"].append("replacement:21")
        self.assertEqual(len(self.emit(plan, candidates, rows, [], request)["requests"][0]["threads"]), 2)


if __name__ == "__main__":
    unittest.main()
