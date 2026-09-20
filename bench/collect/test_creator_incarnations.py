"""Portable source-scoped creator evidence; no Linux establishment."""
import copy
import unittest

from creator import join_creator_incarnations
from intervals import Lifetimes


def fixture(pid=10, at=10, run="01" * 16, actor="proxy"):
    identity = {"boot_id": "boot", "procfs_ns": {"device": 4, "inode": 5},
                "tgid": pid, "tid": pid + 1, "start_ticks": pid}
    tid = pid + 1
    stat = f"{tid} (worker) " + " ".join(["S"] + ["0"] * 18 + [str(pid)] + ["0"] * 20)
    observation = {"identity": identity, "before_ns": at + 1, "after_ns": at + 2,
                   "user_ns": {"device": 259, "inode": 8, "retained_handle": True},
                   "status": f"Tgid:\t{pid}\nPid:\t{tid}\n", "stat_before": stat, "stat_after": stat}
    rows = [
        {"kind": "setup-entry-stop", "monotonic_ns": at, "syscall": 425},
        {"kind": "namespace-read", "monotonic_ns": at + 3, "observation": observation},
        {"kind": "syscall-resume", "monotonic_ns": at + 4, "signal": 0},
        {"kind": "stop", "monotonic_ns": at + 7, "signal": 133, "event": 0},
        {"kind": "setup-exit-stop", "monotonic_ns": at + 8, "result_raw": -14},
        {"kind": "detach-complete", "monotonic_ns": at + 9},
    ]
    for i, row in enumerate(rows, 1):
        row.update(sequence=i, tid=tid)
    capture = {"schema": "zl4-owned-creator-ptrace", "version": 1, "complete": True,
               "error": None, "owned_pid": pid, "interventions": rows,
               "attempts": [{"sequence": 1, "entry": 1, "read": 2, "resume": 3, "exit": 5,
                             "identity": identity}]}
    snapshot = {"purpose": "setup", "worker": 0, "id": 0, "tid": {"value": tid},
                "setup": {"raw": {"begin_ns": at - 1, "end_ns": at + 9,
                                   "value": None, "errno": 14, "error_name": None}},
                "namespace": {"stat": {"value": {"dev": (1 << 32) | 3, "inode": 8}}}}
    startup = [{"kind": "header", "pid": pid, "tid": tid, "worker": 0, "run_id": list(bytes.fromhex(run))},
               {"kind": "snapshot", "snapshot": snapshot},
               {"kind": "event", "record": {"worker": 0, "sequence": 1,
                 "event": {"kind": "ring_setup_attempt", "snapshot_id": 0}}}]
    events = [{"event": kind, "monotonic_ns": at + delta, "pid": pid, "tid": tid,
               "cpu": 0, "fields": fields, "source_ref": {"file": "perf", "line": at + delta}}
              for kind, delta, fields in [("raw_syscalls:sys_enter", 5, "NR 425 (1, 0, 0, 0, 0, 0)"),
                                          ("raw_syscalls:sys_exit", 6, "NR 425 = -14")]]
    source = {"actor_id": actor, "stream": {"run_id": run, "worker": 0},
              "startup_rows": startup, "creator_observation": capture,
              "source_refs": [{"file": actor + "-receipt"}]}
    return events, source


class CreatorIncarnationTests(unittest.TestCase):
    def join(self, events, sources, **kwargs):
        lifetimes = Lifetimes([], events)
        result = join_creator_incarnations(events, [], lifetimes, sources, window=(0, 100), **kwargs)
        # Creator-owned syscall evidence must never widen health/CPU lifetimes.
        self.assertEqual(lifetimes.resolve(11, 15, 16), (None, []))
        return result

    def test_original_and_replacement_startup_before_first_poll(self):
        events, original = fixture()
        later, replacement = fixture(20, 30, "02" * 16, "replacement")
        joins, gaps = self.join(events + later, [original, replacement])
        self.assertEqual([j["identity"]["tgid"] for j in joins], [10, 20])
        self.assertEqual([len(j["native_pairs"]) for j in joins], [1, 1])
        self.assertEqual([j["snapshot_id"] for j in joins], [[0, 0], [0, 0]])
        self.assertEqual({g["reason"] for g in gaps}, {"independent-reference-authentication-missing"})
        self.assertFalse(any(j["conditional_namespace_match"] for j in joins))
        self.assertEqual(joins[1]["stream"], replacement["stream"])
        self.assertEqual(joins[0]["native_pairs"][0]["source_refs"][:2], [e["source_ref"] for e in events])

    def test_fork_by_creator_inside_owned_syscall_denies_identity(self):
        events, source = fixture()
        events.append({"event": "sched:sched_process_fork", "monotonic_ns": 16,
                       "pid": 10, "tid": 11, "cpu": 0, "fields": "retained",
                       "canonical_fields": "parent_pid=11 child_pid=90", "source_line": 3})
        joins, gaps = self.join(events, [source])
        self.assertFalse(joins[0]["native_pairs"])
        self.assertTrue(gaps)

    def test_raw_pair_outside_observed_resume_exit_stays_gap(self):
        for edge, at in ((0, 13), (1, 19)):
            events, source = fixture()
            events[edge]["monotonic_ns"] = at
            joins, gaps = self.join(events, [source])
            self.assertFalse(joins[0]["native_pairs"])
            self.assertIn("ambiguous-setup-pair-or-lifetime", {g["reason"] for g in gaps})

    def test_foreign_run_and_header_identity_rejected(self):
        for field, value in (("run_id", "ff" * 16), ("pid", 99), ("tid", 99), ("worker", 1)):
            events, source = fixture()
            source["startup_rows"][0][field] = value
            joins, gaps = self.join(events, [source])
            self.assertEqual(joins, [])
            self.assertIn("invalid-creator-source", {g["reason"] for g in gaps})

    def test_duplicate_sources_or_cross_stream_pair_reuse_never_attest(self):
        for foreign_stream in (False, True):
            events, source = fixture()
            duplicate = copy.deepcopy(source)
            if foreign_stream:
                duplicate["stream"]["run_id"] = "03" * 16
                duplicate["startup_rows"][0]["run_id"] = [3] * 16
            joins, gaps = self.join(events, [source, duplicate])
            self.assertFalse(any(j["native_pairs"] for j in joins))
            self.assertIn("duplicate-native-pair-consumption", {g["reason"] for g in gaps})

    def test_forged_transcript_never_supplies_startup_lifetime(self):
        mutations = [
            lambda c: c["interventions"][2].update(signal=9),
            lambda c: c["interventions"][4].update(result_raw=-12),
            lambda c: c["interventions"][1]["observation"].update(stat_after="forged"),
            lambda c: c["interventions"][1]["observation"].update(status="Tgid: 99\nPid: 11\n"),
            lambda c: c["interventions"][1].update(sequence=99),
            lambda c: c["interventions"][1]["observation"].update(after_ns=18),
            lambda c: c["attempts"][0].update(sequence=2),
            lambda c: c.update(interventions=[]),
        ]
        for mutate in mutations:
            events, source = fixture()
            mutate(source["creator_observation"])
            joins, gaps = self.join(events, [source])
            self.assertFalse(joins[0]["native_pairs"])
            self.assertTrue(gaps)

    def test_missing_source_does_not_discard_unrelated_raw_ambiguity(self):
        events, source = fixture()
        later, _ = fixture(20, 30, "02" * 16, "replacement")
        joins, gaps = self.join(events + later, [source])
        self.assertEqual(len(joins[0]["native_pairs"]), 1)
        unexplained = [g for g in gaps if g["reason"] == "ambiguous-setup-pair-or-lifetime"]
        self.assertEqual(len(unexplained), 1)
        self.assertEqual(unexplained[0]["source_refs"], [e["source_ref"] for e in later])

    def test_original_authenticated_reference_does_not_attest_replacement(self):
        from host_reference import HmacSigner, create, verify
        from test_host_reference import reference_fixture
        events, source = fixture()
        later, replacement = fixture(20, 30, "02" * 16, "replacement")
        reference = reference_fixture(source["creator_observation"]["attempts"][0]["identity"])
        signer = HmacSigner(b"0123456789abcdef")
        artifact = create(reference, signer)
        context = {"expected_binding": copy.deepcopy(reference["binding"]), "now_ns": 50}
        joins, gaps = self.join(events + later, [source, replacement], reference=artifact,
                                authenticate=lambda a, **kw: verify(a, signer, **kw), reference_context=context)
        self.assertTrue(joins[0]["conditional_namespace_match"], joins[0]["reasons"])
        self.assertFalse(joins[1]["conditional_namespace_match"])
        self.assertIn("authenticated-reference-creator-binding-mismatch", joins[1]["reasons"])
        self.assertEqual(joins[1]["kernel_capability_check"], "unobserved")


if __name__ == "__main__":
    unittest.main()
