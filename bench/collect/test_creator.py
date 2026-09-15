import copy
import tempfile
from pathlib import Path
import unittest
from creator import pair_setups, join_creators, native_device, snapshot_result
from intervals import Lifetimes
from joins import emit_joins, validate_plan
from capture import JournalContext
from test_intervals import observation, event, ID, ASSIGN, COMPONENT
from host_reference import HmacSigner, create, verify
from test_host_reference import reference_fixture


class CreatorTests(unittest.TestCase):
    def setUp(self):
        self.events = [event(10, "NR 425 (1, 0, 0, 0, 0, 0)", name="raw_syscalls:sys_enter"),
                       event(20, "NR 425 = -14", name="raw_syscalls:sys_exit")]
        self.obs = [observation(0, 1), observation(12, 13), observation(99, 100)]
        self.snapshot = {"kind": "snapshot", "source_ref": {"file": "worker-0.jsonl", "line": 2},
                         "snapshot": {"worker": 0, "id": 0, "purpose": "setup", "tid": {"value": 11},
                                      "namespace": {"stat": {"value": {"dev": (1 << 32) | 3, "inode": 8}}},
                                      "setup": {"raw": {"begin_ns": 8, "end_ns": 22, "value": None, "errno": 14}}}}
        self.link = {"kind": "event", "record": {"worker": 0, "sequence": 1,
                     "event": {"kind": "ring_setup_attempt", "snapshot_id": 0}}}

    def pairs(self):
        return pair_setups(self.events, Lifetimes(self.obs, self.events))

    def joins(self, snapshots=None, **kwargs):
        pairs, gaps = self.pairs()
        return join_creators(pairs, [self.snapshot, self.link] if snapshots is None else snapshots,
                             self.obs, Lifetimes(self.obs, self.events), **kwargs)

    def authenticated(self, reference=None):
        reference = reference_fixture(ID) if reference is None else reference
        signer = HmacSigner(b"0123456789abcdef")
        return {"reference": create(reference, signer),
                "authenticate": lambda value, **context: verify(value, signer, **context),
                "reference_context": {"expected_binding": copy.deepcopy(reference["binding"]), "now_ns": 25}}

    def test_native_pair_retains_raw(self):
        pairs, gaps = self.pairs()
        self.assertEqual(gaps, [])
        self.assertEqual(pairs[0]["return_raw"], -14)
        self.assertEqual(pairs[0]["result"], {"status": "failure", "errno": 14})
        self.assertEqual(pairs[0]["identity"], ID)
        self.assertEqual(pairs[0]["sequence"], 1)

    def test_setup_record_without_a_thread_is_never_paired(self):
        # perf could not resolve the task that made this call. Such records
        # would otherwise share one pending key and invent a duplicate entry,
        # so none is paired and each absence is reported instead.
        self.events = [{**e, "tid": None, "unresolved_identity": True} for e in self.events]
        pairs, gaps = self.pairs()
        self.assertEqual(pairs, [])
        self.assertEqual([g["reason"] for g in gaps],
                         ["unresolved-setup-record-identity"] * 2)

    def test_unattributable_setup_spans_and_invalidates_the_row(self):
        # What is unknown is which thread created a ring during the row, not
        # what happened in one nanosecond, so the gap spans the declared
        # window and gates the row as the parse error it replaced did.
        from intervals import join_request
        self.events = [{**self.events[0], "tid": None, "unresolved_identity": True}]
        pairs, gaps = pair_setups(self.events, Lifetimes(self.obs, self.events), window=(5, 30))
        self.assertEqual([(g["reason"], g["begin_ns"], g["end_ns"]) for g in gaps],
                         [("unresolved-setup-record-identity", 5, 30)])
        self.assertEqual(join_request({"begin_ns": 10, "end_ns": 20}, [ASSIGN], [COMPONENT], [], [], gaps)["status"],
                         "invalid")

    def test_two_unresolved_setups_are_not_paired_with_each_other(self):
        entry = {**self.events[0], "tid": None, "unresolved_identity": True}
        self.events = [entry, {**entry, "monotonic_ns": 12},
                       {**self.events[1], "tid": None, "unresolved_identity": True}]
        pairs, gaps = self.pairs()
        self.assertEqual(pairs, [])
        self.assertNotIn("duplicate-setup-entry", [g["reason"] for g in gaps])

    def test_missing_failure_errno(self):
        with self.assertRaises(ValueError):
            snapshot_result({"value": None, "errno": None})
        self.snapshot["snapshot"]["setup"]["raw"].pop("errno")
        self.assertIn("missing-or-invalid-raw-result", self.joins()[0][0]["reasons"])

    def test_device_encoding(self):
        self.assertEqual(native_device(259), (1, 3))
        joins, gaps = self.joins()
        self.assertNotIn("live-same-lifetime-namespace-handle-missing-or-mismatch", joins[0]["reasons"])
        self.assertIn("independent-reference-authentication-missing", joins[0]["reasons"])

    def test_declaration_is_not_authentication(self):
        joins, gaps = self.joins(reference={"authenticated": True, "sha256": "a" * 64})
        self.assertFalse(joins[0]["conditional_namespace_match"])

    def test_injected_trusted_reference_only_conditional(self):
        joins, gaps = self.joins(**self.authenticated())
        self.assertTrue(joins[0]["conditional_namespace_match"])
        self.assertEqual(joins[0]["kernel_capability_check"], "unobserved")
        self.assertEqual(joins[0]["namespace_assessment"], "conditional-match-only")

    def test_authenticated_reference_mismatch_is_unestablished(self):
        reference = reference_fixture(ID)
        reference["device_major_minor"] = [9, 9]
        joins, gaps = self.joins(**self.authenticated(reference))
        self.assertIn("authenticated-reference-mismatch", joins[0]["reasons"])
        self.assertFalse(joins[0]["conditional_namespace_match"])

    def test_resolved_creator_must_match_signed_boot_view_and_incarnation(self):
        for key, value in (("boot_id", "other-boot"), ("procfs_ns", {"device": 4, "inode": 99}),
                           ("start_ticks", 2), ("tgid", 99), ("tid", 99)):
            with self.subTest(key=key):
                identity = copy.deepcopy(ID)
                identity[key] = value
                # Even a valid operator signature and matching supplied context
                # cannot override the creator actually resolved from observations.
                rows, _ = self.joins(**self.authenticated(reference_fixture(identity)))
                self.assertIn("authenticated-reference-creator-binding-mismatch", rows[0]["reasons"])
                self.assertFalse(rows[0]["conditional_namespace_match"])

    def test_artifact_replay_other_attempt_challenge_or_collector(self):
        for key in ("attempt_id", "challenge", "collector"):
            options = self.authenticated()
            binding = options["reference_context"]["expected_binding"]
            if key == "collector":
                binding[key]["mount_ns"]["inode"] += 1
            else:
                binding[key] = "bb" * 16
            self.assertFalse(self.joins(**options)[0][0]["conditional_namespace_match"])

    def test_boolean_and_malformed_authenticator_results_rejected(self):
        for result in (True, {}, {"device_major_minor": [1, 3], "inode": 8}):
            options = self.authenticated()
            options["authenticate"] = lambda value, **context: result
            self.assertIn("independent-reference-authentication-missing", self.joins(**options)[0][0]["reasons"])

    def test_context_and_trusted_verifier_are_both_required(self):
        for key in ("reference_context", "authenticate"):
            options = self.authenticated()
            options.pop(key)
            self.assertFalse(self.joins(**options)[0][0]["conditional_namespace_match"])

    def test_signed_reference_must_cover_setup_not_just_verification_time(self):
        reference = reference_fixture(ID)
        reference["validity"]["begin_ns"] = 21
        reference["observation"].update(begin_ns=21, end_ns=22)
        self.assertIn("authenticated-reference-setup-outside-validity",
                      self.joins(**self.authenticated(reference))[0][0]["reasons"])

    def test_observation_in_snapshot_but_outside_native_setup_is_missing(self):
        self.obs[1] = observation(8, 9)
        self.assertIn("live-same-lifetime-namespace-handle-missing-or-mismatch",
                      self.joins(**self.authenticated())[0][0]["reasons"])

    def test_no_live_handle(self):
        self.obs[1]["namespaces"]["user"]["retained_handle"] = False
        self.assertIn("live-same-lifetime-namespace-handle-missing-or-mismatch", self.joins()[0][0]["reasons"])

    def test_no_namespace_forward_fill(self):
        self.obs.pop(1)
        self.assertIn("live-same-lifetime-namespace-handle-missing-or-mismatch", self.joins()[0][0]["reasons"])

    def test_namespace_reuse(self):
        self.obs[1]["start_ticks"] = 2
        self.assertEqual(self.pairs()[0], [])

    def test_duplicate_entry(self):
        self.events.insert(1, copy.deepcopy(self.events[0]))
        pairs, gaps = self.pairs()
        self.assertEqual(pairs, [])
        self.assertIn("duplicate-setup-entry", [g["reason"] for g in gaps])

    def test_orphan_exit(self):
        self.events.pop(0)
        self.assertEqual(self.pairs()[1][0]["reason"], "orphan-setup-exit")

    def test_duplicate_exit_retracts_pair(self):
        self.events.append(copy.deepcopy(self.events[-1]))
        self.assertEqual(self.pairs()[0], [])
        self.assertIn("orphan-setup-exit", [g["reason"] for g in self.pairs()[1]])

    def test_old_orphan_new_valid_incarnation(self):
        self.obs = [observation(0, 1), observation(29, 30), observation(40, 41, 2), observation(99, 100, 2)]
        self.events = [self.events[0], event(50, "NR 425 (1, 0, 0, 0, 0, 0)", name="raw_syscalls:sys_enter"),
                       event(60, "NR 425 = -14", name="raw_syscalls:sys_exit")]
        pairs, gaps = self.pairs()
        self.assertEqual([p["identity"]["start_ticks"] for p in pairs], [2])
        self.assertIn("orphan-setup-entry", [g["reason"] for g in gaps])

    def test_old_valid_new_orphan_incarnation(self):
        self.obs = [observation(0, 1), observation(29, 30), observation(40, 41, 2), observation(99, 100, 2)]
        self.events.append(event(60, "NR 425 = -14", name="raw_syscalls:sys_exit"))
        pairs, gaps = self.pairs()
        self.assertEqual([p["identity"]["start_ticks"] for p in pairs], [1])
        self.assertIn("orphan-setup-exit", [g["reason"] for g in gaps])

    def test_distinct_snapshots_duplicate_native_pair_gaps(self):
        other, link = copy.deepcopy(self.snapshot), copy.deepcopy(self.link)
        other["snapshot"]["id"] = 1
        link["record"]["event"]["snapshot_id"] = 1
        joins, gaps = self.joins([self.snapshot, self.link, other, link], **self.authenticated())
        self.assertTrue(all(not j["conditional_namespace_match"] for j in joins))
        self.assertTrue(all(j["reasons"] == ["duplicate-native-pair-consumption"] for j in joins))
        self.assertEqual([g["reason"] for g in gaps], ["duplicate-native-pair-consumption"] * 2)

    def test_orphan_entry(self):
        self.events.pop()
        self.assertEqual(self.pairs()[1][0]["reason"], "orphan-setup-entry")

    def test_duplicate_snapshot_retracts_all(self):
        joins, gaps = self.joins([self.snapshot, copy.deepcopy(self.snapshot), self.link], **self.authenticated())
        self.assertTrue(all(not j["conditional_namespace_match"] for j in joins))

    def test_ambiguous_two_pairs_in_bounds(self):
        self.events.extend([event(21, "NR 425 (1, 0, 0, 0, 0, 0)", name="raw_syscalls:sys_enter"),
                            event(22, "NR 425 = -14", name="raw_syscalls:sys_exit")])
        self.assertIn("setup-not-exactly-one", self.joins()[0][0]["reasons"])

    def test_return_mismatch(self):
        self.snapshot["snapshot"]["setup"]["raw"]["errno"] = 12
        self.assertIn("setup-result-mismatch", self.joins()[0][0]["reasons"])

    def test_missing_snapshot_link(self):
        self.assertIn("snapshot-event-link-missing-or-ambiguous", self.joins([self.snapshot])[0][0]["reasons"])

    def test_actual_decode_files_to_durable_outputs(self):
        with tempfile.TemporaryDirectory() as folder:
            out = Path(folder)
            for name, rows in (("events.jsonl", self.events), ("observations.jsonl", self.obs)):
                with JournalContext(out / name) as journal:
                    for row in rows:
                        journal.put(row)
            result = emit_joins(out, {"loss_free_observed": True},
                                {"begin_ns": 5, "end_ns": 30, "assignments": [ASSIGN], "components": [COMPONENT]},
                                snapshots=[self.snapshot, self.link])
            for name in ("cpu-intervals.jsonl", "health-intervals.jsonl", "creator-joins.jsonl", "gaps.jsonl"):
                self.assertTrue((out / name).exists())
            self.assertTrue(result["creators"][0]["source_refs"])
            self.assertIn("health-source-implementation_missing", [g["reason"] for g in result["gaps"]])

    def test_cross_cpu_equal_setup_is_ambiguous(self):
        self.events[1]["cpu"] = 2
        self.events[1]["monotonic_ns"] = 10
        self.assertEqual(self.pairs()[0], [])

    def test_plan_requires_explicit_identity(self):
        with self.assertRaisesRegex(ValueError, "explicit lifetime assignments required"):
            validate_plan({"begin_ns": 0, "end_ns": 10, "assignments": [], "components": [COMPONENT]})

    def test_plan_identity_must_be_exactly_the_canonical_fields(self):
        # The health decoders compare an assignment identity with one
        # `Lifetimes` built, so a sixth field makes every comparison unequal
        # and reads as another task. Catching it here fails the plan at
        # arming; caught later it aborts after a whole capture has run.
        canonical = {"boot_id": "boot", "procfs_ns": {"device": 4, "inode": 5},
                     "tgid": 10, "tid": 11, "start_ticks": 1}

        def plan(identity):
            # The row must be wider than the component's declared bound.
            return {"begin_ns": 0, "end_ns": 10, "components": [COMPONENT],
                    "assignments": [{**ASSIGN, "identity": identity}]}

        validate_plan(plan(dict(canonical)))
        # The first two are the key-set rule this test is named for; the last
        # two reach the adjacent value and type clauses, which share the
        # message, and are here so the whole predicate stays covered.
        for name, identity in (
                ("extra-field", {**canonical, "cgroup": "/"}),
                ("missing-field", {k: v for k, v in canonical.items() if k != "start_ticks"}),
                ("null-value", {**canonical, "boot_id": None}),
                ("not-a-dict", "boot")):
            with self.subTest(identity=name), \
                    self.assertRaisesRegex(ValueError, "assignment actor/lifetime incomplete"):
                validate_plan(plan(identity))


if __name__ == "__main__":
    unittest.main()
