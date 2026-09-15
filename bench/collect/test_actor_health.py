import copy
import json
import os
import struct
import tempfile
from pathlib import Path
import unittest

from actor_health import (ACTOR_MAGIC, PROXY_MAGIC, ERRORS, PROXY_ERRORS,
                          PROGRESS, SCENARIO, CoverageDomain, FrozenStream,
                          JOURNAL_BYTES, ProducerBinding, decode_actor, decode_proxy, proxy_journal_bytes,
                          producer_task, read)
from intervals import Lifetimes, health_intervals
from test_intervals import event

EPOCH = "ab" * 16
IDENTITY = {"boot_id": "boot", "procfs_ns": {"device": 1, "inode": 2},
            "tgid": 42, "tid": 43, "start_ticks": 99}
ASSIGNMENT = {"thread_id": "victim:43", "actor_id": "victim", "component_id": "victim",
              "identity": IDENTITY}
# Shorter than every gap in the shared journal fixtures, so their intervals
# stay `unknown` and the cases below keep testing what they were written to
# test -- clipping, brackets and counters, not punctuality. The cases that are
# about the deadline set their own.
DEADLINE = 5
# The cadence the collector hands the producer, always at least as tight as
# the bound. These fixtures are written in nanoseconds, so it is 1.
PERIOD = 1


def binding(assignment=None, component="generator", deadline=DEADLINE, period=PERIOD):
    """One declared component, the bound it judges its producer by, its cadence."""
    return ProducerBinding("victim", component, "victim", deadline,
                           ASSIGNMENT if assignment is None else assignment, period)


BINDING = binding()
PROXY_BINDING = binding(component="proxy")
# The shared journal fixtures run from 10 and the default brackets from 0, so
# the cases that are not about the boundary use a domain wide enough not to
# clip them. The domain cases below narrow it deliberately.
DOMAIN = CoverageDomain(5, 95)


def observation(before, after, **updates):
    """One `ProcSampler` row in the shape `Lifetimes` actually groups on.

    The real `Lifetimes` is used throughout rather than a stub: a stub that
    answers `resolve` cannot also answer `classify` and `contradictions`
    honestly, and what these cases turn on is which of the three is asked.
    """
    return {"kind": "task-observation", "identity_consistent": True,
            "boot_id": IDENTITY["boot_id"], "procfs_ns": IDENTITY["procfs_ns"],
            "pid": IDENTITY["tgid"], "tid": IDENTITY["tid"],
            "start_ticks": IDENTITY["start_ticks"],
            "before": {"monotonic_ns": before}, "after": {"monotonic_ns": after},
            "source_ref": {"file": "observations.jsonl", "line": before + 1},
            "namespaces": {"user": {"device": 259, "inode": 8, "retained_handle": True}}, **updates}


def lifetimes(brackets=((0, 1), (99, 100)), events=(), extra=()):
    return Lifetimes([observation(b, a) for b, a in brackets] + list(extra), list(events))


def actor(sequence=1, at=10, kind="start", **updates):
    row = {"schema": "zl4-actor-health", "version": 2, "epoch": EPOCH,
           "role": "generator", "mode": "rr", "pid": 42, "tid": 43,
           "sequence": sequence, "at": at, "started": 10, "kind": kind,
           "phase": "setup", "fd": -1, "result": 0,
           "errors": dict.fromkeys(ERRORS, 0), "sent": 0, "received": 0,
           "requests": 0, "pending": 0, "waiting": None, "suppressed": 0,
           "period_ns": PERIOD, **updates}
    # The producer sets its wait state before deciding whether to publish, so
    # a frame announcing an entry always states the wait it just entered.
    if kind == "wait_enter" and "waiting" not in updates:
        row["waiting"] = row["phase"]
    return row


def wire(rows, magic=ACTOR_MAGIC, flags=0):
    body = bytearray()
    for row in rows:
        payload = row if isinstance(row, bytes) else json.dumps(row).encode()
        frame = struct.pack("<QQ", len(payload), len(payload)) + payload
        body.extend(frame + bytes((-len(frame)) % 8))
    end = 64 + len(body)
    # The producer states its whole preallocation, and the decoder checks it
    # against the capacity model, so the fixture may not invent a smaller one.
    capacity = proxy_journal_bytes(rows[0].get("capacity", 16)) if magic == PROXY_MAGIC else JOURNAL_BYTES
    return FrozenStream(magic + struct.pack("<QQQQ", 1, capacity, end, flags) + bytes(24) + body,
                        "frozen-health.bin")


def proxy(sequence=1, at=10, phase="loop_entry", **updates):
    return {"kind": "health", "version": 2, "period_ns": PERIOD, "suppressed": 0,
            "waiting": phase == "wait_enter", "worker": 0, "sequence": sequence,
            "monotonic_ns": at, "record_sequence": sequence,
            "phase": phase, "error_name": None,
            "counters": dict.fromkeys(PROXY_ERRORS, 0),
            "scenario_counters": dict.fromkeys(SCENARIO, 0),
            "progress": dict.fromkeys(PROGRESS, 0), **updates}


class ActorHealthTests(unittest.TestCase):
    def decode(self, rows, **kwargs):
        return decode_actor(wire(rows, **kwargs), BINDING, EPOCH, lifetimes(), DOMAIN)

    def test_clean_progress_past_the_declared_deadline_is_not_health(self):
        rows = self.decode([actor(), actor(2, 20, "progress", requests=1), actor(3, 30, "finish", requests=1)])
        self.assertEqual([r["state"] for r in health_intervals(rows)], ["unknown", "unknown"])
        self.assertEqual([r["reason"] for r in rows], ["publication-deadline-exceeded"] * 2)
        # The deadline reported is the instant the next publication was owed,
        # taken from the raw left frame: 10 ns gaps against a 5 ns bound.
        self.assertEqual([r["deadline_ns"] for r in rows], [10 + DEADLINE, 20 + DEADLINE])
        self.assertEqual(rows[0]["progress_end"], 1)
        self.assertEqual(len(rows[0]["source_refs"][0]["sha256"]), 64)

    def test_wait_and_retry_not_unhealthy(self):
        rows = self.decode([actor(), actor(2, 20, "wait_enter", phase="epoll"),
                            actor(3, 30, "wait_leave", phase="epoll"),
                            actor(4, 31, "retry", phase="epoll", result=-4),
                            actor(5, 40, "finish")])
        # EAGAIN/EINTR/EINPROGRESS are backpressure, not faults, so no bracket
        # around one is unhealthy. The wait_leave-to-retry bracket is 1 ns and
        # therefore punctual as well; that is a statement about the producer
        # having come back on time, not about the retry.
        self.assertNotIn("unhealthy", [row["state"] for row in rows])
        self.assertEqual([row["state"] for row in rows],
                         ["unknown", "unknown", "healthy", "unknown"])
        self.assertEqual(rows[1]["raw_begin"]["kind"], "wait_enter")
        for errno in (-11, -115):
            self.decode([actor(), actor(2, 20, "retry", result=errno)])

    def test_measurement_gate_is_raw_not_health(self):
        rows = self.decode([actor(), actor(2, 20, "gate_wait", phase="measurement"),
                            actor(3, 30, "gate_release", phase="measurement"),
                            actor(4, 40, "progress", requests=1)])
        self.assertTrue(all(row["state"] == "unknown" for row in rows))
        self.assertEqual(rows[1]["raw_begin"]["kind"], "gate_wait")
        narrow = decode_actor(wire([actor(), actor(2, 20, "gate_wait", phase="measurement"),
                                    actor(3, 30, "gate_release", phase="measurement"),
                                    actor(4, 40, "progress", requests=1)]),
                              BINDING, EPOCH, lifetimes(), CoverageDomain(30, 40))
        self.assertEqual(narrow[0]["raw_begin"]["kind"], "gate_release")
        with self.assertRaises(ValueError):
            self.decode([actor(), actor(2, 20, "gate_release")])

    def test_errors_preserved_not_stall_attribution(self):
        errors = dict.fromkeys(ERRORS, 0)
        errors["corruption"] = 1
        rows = self.decode([actor(), actor(2, 20, "error", errors=errors)])
        self.assertEqual(rows[0]["state"], "unhealthy")
        self.assertEqual(rows[0]["reason"], "unexpected-error-observed")
        self.assertEqual(rows[0]["counters"]["corruption"], 1)

    def test_an_error_at_either_end_of_a_bracket_makes_it_unhealthy(self):
        # The onset is unknown inside the bracket, so a bracket that *opens*
        # on an error is as unhealthy as one that closes on it. Reading only
        # the closing frame would report the first as `unknown`, which is the
        # favourable direction.
        rows = self.decode([actor(), actor(2, 20, "error"),
                            actor(3, 30, "state"), actor(4, 40, "finish")])
        self.assertEqual([r["state"] for r in rows], ["unhealthy", "unhealthy", "unknown"])
        opening = self.decode([actor(), actor(2, 20, "operation", result=-5),
                               actor(3, 30, "finish")])
        self.assertEqual([r["state"] for r in opening], ["unhealthy", "unhealthy"])

    def test_missing_brackets_never_extrapolated(self):
        self.assertEqual(self.decode([actor()]), [])
        rows = [actor(), actor(2, 20, "wait_enter", phase="poll")]
        narrowed = decode_actor(wire(rows), BINDING, EPOCH, lifetimes(), CoverageDomain(15, 90))
        self.assertEqual(narrowed[0]["end_ns"], 20)
        self.assertEqual(narrowed[0]["raw_begin_ns"], 10)
        # Past the journal's last frame there is nothing to extrapolate from.
        self.assertEqual(decode_actor(wire(rows), BINDING, EPOCH, lifetimes(),
                                      CoverageDomain(25, 90)), [])
        with self.assertRaises(ValueError):
            self.decode([actor(kind="progress")])

    def test_malformed_identity_sequence_and_counters(self):
        changes = [{"sequence": 1}, {"sequence": 3}, {"sequence": True},
                   {"pid": 99}, {"tid": 99}, {"epoch": "cd" * 16},
                   {"role": "backend"}, {"at": 9}, {"started": 2},
                   {"kind": "healthy"}, {"errors": {}}, {"requests": 1.5},
                   {"kind": "retry", "result": -32},
                   # The wire states its own wait, so what is malformed is a
                   # frame that disagrees with itself -- not a leave whose
                   # entry the cadence elided, which is the normal shape of a
                   # bounded wire.
                   {"kind": "wait_leave", "phase": "poll", "waiting": "poll"},
                   {"kind": "wait_enter", "phase": "poll", "waiting": None},
                   {"waiting": 5}, {"period_ns": PERIOD + 1}, {"period_ns": 0},
                   {"suppressed": 1.5}, {"version": 1}]
        for change in changes:
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.decode([actor(), {**actor(2, 20, "state"), **change}])

    def test_the_proxy_wire_requires_a_declared_cadence(self):
        """The producer must echo a cadence the plan actually declared."""
        header = {"kind": "header", "schema": "zl4-live-evidence", "version": 1,
                  "run_id": list(range(16)), "worker": 0, "pid": 42, "tid": 43,
                  "capacity": 16, "clock": "MONOTONIC"}
        uncadenced = binding(component="proxy", period=None)
        with self.assertRaisesRegex(ValueError, "requires a declared publication cadence"):
            decode_proxy(wire([header], PROXY_MAGIC), uncadenced, list(range(16)), 0,
                         lifetimes(), DOMAIN)
        self.assertEqual(PROXY_BINDING.period_ns, PERIOD)

    def _producer(self, relative):
        """The producer's source, or an explicit skip naming why it is absent.

        The review loop copies `bench/collect` alone outside the worktree to
        mutate it, which leaves these sources behind. Skipping there is
        honest -- the comparison cannot be made -- and it does not hide
        anything, because the check runs in the suite that is actually being
        judged. Copy `bench`, not `bench/collect`, to keep it.
        """
        import actor_health
        path = Path(actor_health.__file__).resolve().parents[2] / relative
        if not path.exists():
            self.skipTest("producer source %s is not beside this copy of the decoder" % relative)
        return path.read_text(encoding="utf-8")

    def test_the_decoder_and_the_producer_agree_on_the_wire(self):
        """Read the producer's source, not another Python literal.

        Every fixture in this file writes its own header and its own frames,
        so the decoder was only ever compared against them. That is how the
        cadence change bumped the ZL4HLTH1 framing version to 2 while
        `FrozenStream` still required 1 -- every real journal would have
        aborted at freeze, on a paid host, after a full capture, with a green
        suite. Reading the producers and this decoder's own source is the only
        check available here that a fixture cannot satisfy by construction.
        """
        import re
        import actor_health
        from actor_health import FRAME_BYTES, JOURNAL_BYTES
        producer = self._producer("bench/actor_health.zig")
        decoder = Path(actor_health.__file__).read_text(encoding="utf-8")

        def zig_constant(source, name):
            match = re.search(r"pub const %s = ([0-9]+)(?: << ([0-9]+))?;" % name, source)
            self.assertIsNotNone(match, name)
            return int(match.group(1)) << int(match.group(2) or 0)

        # The framing version each producer writes, against the one
        # `FrozenStream.frames` accepts -- read back out of its own source,
        # because it is a literal inside a compound condition.
        accepted = re.search(r"version != ([0-9]+)", decoder)
        self.assertIsNotNone(accepted)
        self.assertEqual(zig_constant(producer, "wire_version"), int(accepted.group(1)))
        self.assertEqual(zig_constant(producer, "capacity"), JOURNAL_BYTES)
        self.assertEqual(zig_constant(producer, "header_size"), 64)

        # The proxy's live wire shares this reader and has the same exposure.
        live = self._producer("src/evidence_live.zig")
        self.assertEqual(zig_constant(live, "wire_version"), int(accepted.group(1)))
        self.assertEqual(zig_constant(live, "header_size"), 64)
        self.assertIn("put(mem, 8, wire_version);", live)

        # The frame's key set. `decode_actor` refuses any other, so a field
        # added on one side and not the other refuses every real journal.
        append = re.search(r'self\.append\(\.\{ \.schema = "zl4-actor-health".*?\}\);',
                           producer, re.S)
        self.assertIsNotNone(append)
        emitted = set(re.findall(r"\.([a-z_]+) = ", append.group(0)))
        required = set(re.search(r'required = set\("([^"]+)"\.split\(\)\)', decoder).group(1).split())
        self.assertEqual(emitted, required)

        # The scratch buffer `append` serialises into is what bounds a frame,
        # and the capacity model's ceiling is derived from it.
        scratch = int(re.search(r"var scratch: \[([0-9]+)\]u8", producer).group(1))
        self.assertEqual(FRAME_BYTES, (16 + scratch + 7) & ~7)

    def test_the_capacity_model_is_checked_against_the_producer(self):
        """Both numbers the model is arithmetic over are read off the wire.

        `runner.validate` refuses a cadence whose frames would not fit a share
        of the journal, and derived from the constants alone that check
        verifies the arithmetic against itself. The header states the
        preallocation the producer actually made, and every frame states its
        own extent, so a constant that drifted from the producer is caught by
        the first real journal rather than by nobody.
        """
        from actor_health import JOURNAL_BYTES, FRAME_BYTES
        smaller = wire([actor(), actor(2, 20, "finish")])
        shrunk = FrozenStream(smaller.data[:16] + struct.pack("<Q", JOURNAL_BYTES // 2)
                              + smaller.data[24:], smaller.source)
        with self.assertRaisesRegex(ValueError, "disagrees with the capacity model"):
            decode_actor(shrunk, BINDING, EPOCH, lifetimes(), DOMAIN)
        # A frame past the ceiling the model assumes. `mode` is free text on
        # the wire, so it is what a producer could actually grow.
        wide = "x" * FRAME_BYTES
        fat = wire([actor(mode=wide), actor(2, 20, "finish", mode=wide)])
        with self.assertRaisesRegex(ValueError, "exceeds the capacity model's ceiling"):
            decode_actor(fat, BINDING, EPOCH, lifetimes(), DOMAIN)

    def test_a_binding_states_a_cadence_and_an_actor_wire_requires_one(self):
        """The cadence is half of what makes the journal's weight bounded.

        A binding that carried a cadence looser than the bound would describe
        a producer that could never meet the bound, and a wire decoded under
        no cadence at all is the unbounded per-operation journal again.
        """
        for label, period in (("looser than the bound", DEADLINE + 1), ("zero", 0),
                              ("negative", -1), ("float", 1.0)):
            with self.subTest(label=label),                    self.assertRaisesRegex(ValueError, "at least as tight as its deadline"):
                binding(period=period)
        uncadenced = ProducerBinding("victim", "generator", "victim", DEADLINE, ASSIGNMENT)
        self.assertIsNone(uncadenced.period_ns)
        with self.assertRaisesRegex(ValueError, "declared publication cadence"):
            decode_actor(wire([actor()]), uncadenced, EPOCH, lifetimes(), DOMAIN)

    def test_a_cadenced_wire_admits_a_leave_whose_entry_was_elided(self):
        """The bounded wire's ordinary shape, which the paired reading refused.

        Publication is capped by the declared period, so either half of an
        enter/leave pair can be absent. Pairing them would have forced a
        choice between refusing every bounded wire and inventing a wait that
        was never observed.
        """
        rows = self.decode([actor(), actor(2, 20, "wait_leave", phase="epoll", suppressed=7),
                            actor(3, 30, "finish", suppressed=7)])
        self.assertEqual(len(rows), 2)
        self.assertNotIn("unhealthy", [row["state"] for row in rows])

    def test_the_elision_count_may_not_regress(self):
        with self.assertRaisesRegex(ValueError, "counter regression"):
            self.decode([actor(suppressed=4), actor(2, 20, "state", suppressed=3)])

    def test_the_declared_domain_needs_a_bracket_and_the_journal_span_does_not(self):
        # The acquisition's actual abort: an actor writes its first frame
        # microseconds after execve, long before the 50 ms procfs poll first
        # saw the thread, so its journal runs outside every bracket. Frames at
        # 10 and 40 against brackets covering only 16..34 used to kill the run.
        late = lifetimes(brackets=((15, 16), (34, 35)))
        journal = wire([actor(), actor(2, 40, "finish")])
        rows = decode_actor(journal, BINDING, EPOCH, late, CoverageDomain(20, 30))
        self.assertEqual([(r["begin_ns"], r["end_ns"]) for r in rows], [(20, 30)])
        # The journal's own bracket is retained beside the admitted extent.
        self.assertEqual((rows[0]["raw_begin_ns"], rows[0]["raw_end_ns"]), (10, 40))
        # Widening the domain over the same evidence is fail-closed, not a
        # weaker claim: what is unbracketed inside the domain still raises.
        with self.assertRaisesRegex(ValueError, "uncovered"):
            decode_actor(journal, BINDING, EPOCH, late, CoverageDomain(10, 40))

    def test_assignment_identity_is_checked_outside_the_domain_too(self):
        wrong = copy.deepcopy(ASSIGNMENT)
        wrong["identity"]["start_ticks"] += 1
        with self.assertRaisesRegex(ValueError, "bracketed to another identity"):
            decode_actor(wire([actor()]), binding(wrong), EPOCH, lifetimes(), DOMAIN)
        # A frame naming a task the assignment does not describe is rejected
        # wherever it sits, with no external observation consulted at all.
        # Both halves of the identity are checked: since the per-frame
        # lifetime binding was dropped, this is the only thing standing
        # between a sibling thread's journal and the assigned thread's
        # health, and a thread group alone does not distinguish them.
        for name, frame in (("both", actor(pid=7, tid=8)),
                            ("thread-group", actor(pid=7)),
                            ("sibling-thread", actor(tid=99))):
            with self.subTest(names=name), \
                    self.assertRaisesRegex(ValueError, "wrong producer assignment"):
                decode_actor(wire([frame]), BINDING, EPOCH, lifetimes(), DOMAIN)

    def test_contradiction_outside_the_domain_still_retracts(self):
        # Outside the row a journal owes no bracket, but external evidence
        # that denies one continuous task there still destroys the claim.
        denials = [
            ("exit", (), [event(30, "pid=43", name="sched:sched_process_exit")]),
            ("exec", (), [event(30, "pid=43", name="sched:sched_process_exec")]),
            ("fork", (), [event(30, "parent_pid=42 child_pid=43", name="sched:sched_process_fork")]),
            ("tid-reuse", (observation(30, 31, start_ticks=1000),), []),
            ("thread-group-changed", (observation(30, 31, pid=999),), []),
        ]
        for kind, extra, events in denials:
            with self.subTest(kind=kind), self.assertRaisesRegex(ValueError, "contradicted"):
                decode_actor(wire([actor(), actor(2, 40, "finish")]), BINDING, EPOCH,
                             lifetimes(brackets=((15, 16), (34, 35)), events=events, extra=extra),
                             CoverageDomain(20, 25))

    def test_a_read_that_failed_far_from_the_row_is_absence_not_denial(self):
        # A procfs read the collector could not make consistent says nothing
        # about a row it does not bracket. Treating it as a denial would let
        # one failed read anywhere in a long capture retract an unrelated row.
        journal = wire([actor(), actor(2, 400, "finish")])
        brackets = ((15, 16), (34, 35))
        rows = decode_actor(journal, BINDING, EPOCH,
                            lifetimes(brackets=brackets,
                                      extra=(observation(200, 201, identity_consistent=False),)),
                            CoverageDomain(20, 25))
        self.assertEqual([(r["begin_ns"], r["end_ns"]) for r in rows], [(20, 25)])
        # A read that succeeded and named a different task at the same
        # instant is a denial, and still retracts from out there.
        with self.assertRaisesRegex(ValueError, "contradicted"):
            decode_actor(journal, BINDING, EPOCH,
                         lifetimes(brackets=brackets, extra=(observation(200, 201, start_ticks=1000),)),
                         CoverageDomain(20, 25))
        # Inside the bracket the row is admitted through, the same
        # unreadable instant does undermine what the bracket asserts -- and
        # is reported as unreadable, at its own instant, not as a read that
        # named another task.
        with self.assertRaisesRegex(
                ValueError, r"contradicted; denied here: unreadable-task-observation at 30 "
                            r"\(observations.jsonl:31\)"):
            decode_actor(journal, BINDING, EPOCH,
                         lifetimes(brackets=brackets,
                                   extra=(observation(30, 31, identity_consistent=False),)),
                         CoverageDomain(20, 25))

    def test_unwatched_time_outside_the_domain_is_not_a_denial(self):
        # The counterpart to the case above: nothing at all was observed over
        # most of this journal, and absence must not read as contradiction.
        rows = decode_actor(wire([actor(), actor(2, 40, "finish")]), BINDING, EPOCH,
                            lifetimes(brackets=((15, 16), (34, 35))), CoverageDomain(20, 25))
        self.assertEqual([(r["begin_ns"], r["end_ns"]) for r in rows], [(20, 25)])

    def test_pairs_with_no_extent_inside_the_domain_are_not_admitted(self):
        rows = decode_actor(wire([actor(), actor(2, 20, "progress"), actor(3, 40, "finish")]),
                            BINDING, EPOCH, lifetimes(brackets=((15, 16), (34, 35))),
                            CoverageDomain(16, 20))
        self.assertEqual([(r["begin_ns"], r["end_ns"]) for r in rows], [(16, 20)])
        self.assertEqual(rows[0]["raw_end_ns"], 20)

    def test_a_journal_entirely_outside_the_domain_admits_nothing_and_claims_nothing(self):
        # Clipping first must not turn absent in-row coverage into a pass: the
        # empty result is what the runner turns into a blocking gap, and the
        # whole-row lifetime is still demanded before anything is admitted.
        rows = decode_actor(wire([actor(), actor(2, 20, "finish")]), BINDING, EPOCH,
                            lifetimes(brackets=((0, 1), (99, 100))), CoverageDomain(40, 60))
        self.assertEqual(rows, [])
        with self.assertRaisesRegex(ValueError, "uncovered"):
            decode_actor(wire([actor(), actor(2, 20, "finish")]), BINDING, EPOCH,
                         lifetimes(brackets=((0, 1), (30, 31))), CoverageDomain(40, 60))

    def test_a_denial_is_reported_as_a_denial_even_when_the_row_is_unwatched(self):
        # Absence and denial are both fatal, but only one is a statement
        # about this producer. Asking the whole-row bracket first would
        # report a barrier sitting inside an unwatched row as "uncovered"
        # and lose the instant and source that name it.
        barrier = [event(30, "pid=43", name="sched:sched_process_exit")]
        with self.assertRaisesRegex(ValueError, r"contradicted.*lifetime-barrier at 30"):
            decode_actor(wire([actor(), actor(2, 40, "finish")]), BINDING, EPOCH,
                         Lifetimes([], barrier), CoverageDomain(20, 30))
        # With the row bracketed the denial still wins, and still carries
        # where it was found rather than a bare status word.
        with self.assertRaisesRegex(ValueError, r"lifetime-barrier at 30 \(script.stdout:30\)"):
            decode_actor(wire([actor(), actor(2, 40, "finish")]), BINDING, EPOCH,
                         lifetimes(brackets=((15, 16), (34, 35)), events=barrier),
                         CoverageDomain(20, 30))

    def test_an_ambiguous_tid_is_not_reported_as_a_denial(self):
        # A TID claimed by two clean brackets is `ambiguous`, not denied.
        # Gating that on an empty denial list, as this once did, made it
        # indistinguishable from the all-denied case as soon as an unrelated
        # identity contributed one; inventing a denial would be the
        # favourable-reading error pointed the other way, and as dishonest.
        #
        # Reaching two clean brackets needs rows whose `before` follows their
        # `after`, which `capture.observe` cannot write -- otherwise the
        # wider window contains the narrower one's rows and denies it. The
        # rows are forged here precisely because the branch is unreachable
        # from the sampler and must still behave.
        forged = [observation(100, 20), observation(30, 0),
                  observation(100, 20, start_ticks=777), observation(30, 0, start_ticks=777)]
        contested = Lifetimes(forged, [])
        self.assertEqual(contested.classify(43, 20, 30)[0], "ambiguous")
        with self.assertRaisesRegex(
                ValueError, r"is not resolvable: the TID is claimed by more than one identity$"):
            decode_actor(wire([actor(1, 21), actor(2, 22, "finish")]), BINDING, EPOCH,
                         contested, CoverageDomain(20, 30))
        # An unrelated identity's denial neither changes the status nor is
        # blamed on this one.
        noisy = Lifetimes(forged + [observation(0, 1, start_ticks=5),
                                    observation(99, 100, start_ticks=5),
                                    observation(50, 51, start_ticks=6)], [])
        self.assertEqual(noisy.classify(43, 20, 30)[0], "ambiguous")
        with self.assertRaisesRegex(ValueError, r"is not resolvable: the TID is claimed by more "
                                                r"than one identity; another identity claiming "
                                                r"the TID was denied: "):
            decode_actor(wire([actor(1, 21), actor(2, 22, "finish")]), BINDING, EPOCH,
                         noisy, CoverageDomain(20, 30))
        # But a denial recorded against *this* identity is this identity's
        # answer, whatever the TID as a whole came out as. The headline
        # describes the producer asked about, not the TID. Here the two clean
        # candidates are both other identities, and this one has an ordinary
        # bracket with a denier inside it.
        denied = Lifetimes([observation(100, 20, start_ticks=777),
                            observation(30, 0, start_ticks=777),
                            observation(100, 20, start_ticks=888),
                            observation(30, 0, start_ticks=888),
                            observation(0, 1), observation(99, 100),
                            observation(50, 51, start_ticks=6)], [])
        self.assertEqual(denied.classify(43, 20, 30)[0], "ambiguous")
        with self.assertRaisesRegex(ValueError, r"is contradicted; denied here: "
                                                r"conflicting-task-observation at 50"):
            decode_actor(wire([actor(1, 21), actor(2, 22, "finish")]), BINDING, EPOCH,
                         denied, CoverageDomain(20, 30))

    def test_a_denial_against_another_identity_is_not_blamed_on_this_one(self):
        # The assigned identity is never bracketed here; a different identity
        # claiming the same TID is the one that was denied. Reporting that as
        # this producer's denial would invent evidence against a task nothing
        # observed -- and the headline is this identity's own status,
        # `uncovered`, not the TID-level one.
        contested = Lifetimes([observation(0, 1, start_ticks=777),
                               observation(99, 100, start_ticks=777),
                               observation(50, 51)], [])
        with self.assertRaisesRegex(
                ValueError, r"is uncovered; another identity claiming the TID was denied: "
                            r"conflicting-task-observation at 50 \(observations.jsonl:51\)$"):
            decode_actor(wire([actor(1, 21), actor(2, 22, "finish")]), BINDING, EPOCH,
                         contested, CoverageDomain(20, 80))

    def test_this_identitys_denials_survive_another_identity_bracketing_cleanly(self):
        # The assigned identity is bracketed 1..99 and denied twice inside
        # that window; a second identity brackets 19..81 cleanly, so the
        # admitted answer names the other one. The findings against the
        # assigned identity are the only record that a denial happened, and
        # must not be dropped on the way out.
        contested = Lifetimes([observation(0, 1), observation(99, 100),
                               observation(18, 19, start_ticks=777),
                               observation(81, 82, start_ticks=777)], [])
        with self.assertRaisesRegex(
                ValueError, r"is contradicted; denied here: "
                            r"conflicting-task-observation at 18 \(observations.jsonl:19\)"):
            decode_actor(wire([actor(1, 21), actor(2, 22, "finish")]), BINDING, EPOCH,
                         contested, CoverageDomain(20, 80))

    def test_an_assignment_identity_that_is_not_the_canonical_five_is_a_plan_defect(self):
        # Checked before a frame is read. A missing field used to reach the
        # lifetime scan and surface as a KeyError, or the per-frame check and
        # surface as "wrong producer assignment" -- a wire fault. A barrier in
        # the journal span must not get to answer first either.
        barrier = [event(30, "pid=43", name="sched:sched_process_exit")]
        short = {k: v for k, v in IDENTITY.items() if k != "start_ticks"}
        for name, identity in (("stray", {**IDENTITY, "cgroup": "/"}), ("missing", short)):
            for label, life in (("clean", lifetimes()),
                                ("denied", lifetimes(events=barrier))):
                with self.subTest(identity=name, lifetimes=label), \
                        self.assertRaisesRegex(ValueError, "exactly the canonical fields"):
                    decode_actor(wire([actor(), actor(2, 40, "finish")]),
                                 binding({**ASSIGNMENT, "identity": identity}),
                                 EPOCH, life, DOMAIN)
        with self.assertRaisesRegex(ValueError, "exactly the canonical fields"):
            decode_proxy(wire([{"kind": "header", "schema": "zl4-live-evidence", "version": 1,
                                "clock": "MONOTONIC", "capacity": 16, "run_id": list(range(16)), "worker": 0,
                                "pid": 42, "tid": 43}], PROXY_MAGIC),
                         binding({**ASSIGNMENT, "identity": short}, component="proxy"),
                         list(range(16)), 0, lifetimes(), DOMAIN)
        # Before any frame is read, so a torn wire does not get to answer
        # first: the plan defect is the operative fault either way.
        torn = FrozenStream(ACTOR_MAGIC + struct.pack("<QQQQ", 1, 96, 96, 0) + bytes(24) + bytes(32),
                            "torn.bin")
        with self.assertRaisesRegex(ValueError, "exactly the canonical fields"):
            decode_actor(torn, binding({**ASSIGNMENT, "identity": short}), EPOCH,
                         lifetimes(), DOMAIN)

    def test_a_denial_in_the_widened_window_is_named_not_summarised(self):
        # The barrier sits outside the declared row but inside the bracket
        # the row would have been admitted through, so `classify` denies and
        # `_retract` never sees it. The bracket must still say what and when.
        brackets = ((15, 16), (34, 35))
        with self.assertRaisesRegex(ValueError, r"lifetime-barrier at 17 \(script.stdout:17\)"):
            decode_actor(wire([actor(1, 21), actor(2, 22, "finish")]), BINDING, EPOCH,
                         lifetimes(brackets=brackets,
                                   events=[event(17, "pid=43", name="sched:sched_process_exit")]),
                         CoverageDomain(20, 25))

    def test_a_proxy_wire_with_no_health_rows_still_names_its_denial(self):
        # The retract scan spans the frames the decoder timestamps, and a
        # proxy wire carrying no health frame has none. The whole-row bracket
        # is what catches it, so the bracket must report the denial's instant
        # and source itself rather than a bare status word.
        header = {"kind": "header", "schema": "zl4-live-evidence", "version": 1,
                  "clock": "MONOTONIC", "capacity": 16, "run_id": list(range(16)), "worker": 0,
                  "pid": 42, "tid": 43}
        barrier = [event(50, "pid=43", name="sched:sched_process_exit")]
        with self.assertRaisesRegex(ValueError, r"lifetime-barrier at 50 \(script.stdout:50\)"):
            decode_proxy(wire([header, {"kind": "event"}], PROXY_MAGIC), PROXY_BINDING,
                         list(range(16)), 0, lifetimes(events=barrier), DOMAIN)

    def test_a_proxy_header_naming_another_task_is_rejected_without_health_rows(self):
        header = {"kind": "header", "schema": "zl4-live-evidence", "version": 1,
                  "clock": "MONOTONIC", "capacity": 16, "run_id": list(range(16)), "worker": 0,
                  "pid": 7, "tid": 8}
        with self.assertRaisesRegex(ValueError, "wrong producer assignment"):
            decode_proxy(wire([header], PROXY_MAGIC), PROXY_BINDING, list(range(16)), 0,
                         lifetimes(), DOMAIN)

    def test_an_empty_journal_still_owes_the_whole_row_lifetime(self):
        # A journal with no frames must not skip A5's row obligation by
        # having nothing to check: the whole-row bracket is demanded off the
        # assignment, before anything the wire did or did not say.
        empty = wire([])
        self.assertEqual(decode_actor(empty, BINDING, EPOCH, lifetimes(), DOMAIN), [])
        with self.assertRaisesRegex(ValueError, "uncovered"):
            decode_actor(empty, BINDING, EPOCH, lifetimes(brackets=((0, 1),)), DOMAIN)
        # Same for a proxy wire carrying a header and no health frames.
        header = [{"kind": "header", "schema": "zl4-live-evidence", "version": 1,
                   "clock": "MONOTONIC", "capacity": 16, "run_id": list(range(16)), "worker": 0,
                   "pid": 42, "tid": 43}]
        with self.assertRaisesRegex(ValueError, "uncovered"):
            decode_proxy(wire(header, PROXY_MAGIC), PROXY_BINDING, list(range(16)), 0,
                         lifetimes(brackets=((0, 1),)), DOMAIN)

    def test_covered_by_measures_the_domain_and_merges_overlap(self):
        domain = CoverageDomain(10, 100)
        self.assertEqual(domain.covered_by([]), 0)
        self.assertEqual(domain.covered_by([{"begin_ns": 10, "end_ns": 100}]), 90)
        # Overlapping, nested and unsorted rows each count their union once.
        self.assertEqual(domain.covered_by([{"begin_ns": 40, "end_ns": 60},
                                            {"begin_ns": 20, "end_ns": 50}]), 40)
        self.assertEqual(domain.covered_by([{"begin_ns": 20, "end_ns": 80},
                                            {"begin_ns": 30, "end_ns": 40}]), 60)
        # Extents reaching past either bound count only their part inside.
        self.assertEqual(domain.covered_by([{"begin_ns": 0, "end_ns": 20}]), 10)
        self.assertEqual(domain.covered_by([{"begin_ns": 90, "end_ns": 400}]), 10)
        self.assertEqual(domain.covered_by([{"begin_ns": 0, "end_ns": 400}]), 90)

    def test_coverage_domain_rejects_an_empty_or_inverted_window(self):
        for begin, end in ((0, 0), (10, 5), (-1, 5), (True, 5), (0, 5.0)):
            with self.subTest(begin=begin, end=end), self.assertRaises(ValueError):
                CoverageDomain(begin, end)

    def test_reject_generic_statement_and_duplicate_json(self):
        for payload in (b'{"kind":"start","kind":"finish"}', b'{"healthy":true}', b'{"n":NaN}'):
            with self.assertRaises(ValueError):
                self.decode([payload])

    def test_counter_regression_and_finish_boundary(self):
        for rows in ([actor(requests=1), actor(2, 20, "progress")],
                     [actor(), actor(2, 20, "finish"), actor(3, 30, "state")]):
            with self.assertRaises(ValueError):
                self.decode(rows)

    def test_committed_reader_ignores_uncommitted_suffix_and_retains_flags(self):
        stream = wire([actor(), actor(2, 20, "finish")], flags=2)
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "health")
            with open(path, "wb") as out:
                out.write(stream.data + b"uncommitted malformed suffix")
            frozen = read(path, live=False)
            self.assertEqual(frozen.data, stream.data)
            rows = decode_actor(frozen, BINDING, EPOCH, lifetimes(), DOMAIN)
            self.assertEqual(rows[0]["producer_flags"], 2)
            self.assertEqual(rows[0]["state"], "unknown")
            with self.assertRaises(ValueError):
                read(path, max_bytes=64, live=False)

    def test_a_producer_that_reports_its_own_publication_broke_is_never_healthy(self):
        """Run 7's `v1` and `v2` filled a 256 MiB journal inside the row.

        Both set sticky bit 1 -- publication stopped permanently -- and both
        would have read `healthy` over the prefix they did publish: the flag
        was carried into every row and constrained nothing.
        """
        punctual = [actor(), actor(2, 11, "finish")]
        clean = decode_actor(wire(punctual), BINDING, EPOCH, lifetimes(), DOMAIN)
        self.assertEqual([r["state"] for r in clean], ["healthy"])
        for flags in (1, 2, 3):
            rows = decode_actor(wire(punctual, flags=flags), BINDING, EPOCH, lifetimes(), DOMAIN)
            with self.subTest(flags=flags):
                self.assertEqual([r["state"] for r in rows], ["unknown"])
                self.assertEqual([r["reason"] for r in rows], ["producer-publication-fault"])
                self.assertEqual(rows[0]["producer_flags"], flags)

    def test_an_observed_error_still_outranks_a_publication_fault(self):
        rows = decode_actor(wire([actor(), actor(2, 11, "error")], flags=1),
                            BINDING, EPOCH, lifetimes(), DOMAIN)
        self.assertEqual([r["state"] for r in rows], ["unhealthy"])

    def test_bad_committed_frames_rejected(self):
        original = wire([actor()]).data
        for offset, value in ((8, 2), (24, len(original) + 8), (64, 0), (72, 1)):
            data = bytearray(original)
            struct.pack_into("<Q", data, offset, value)
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                FrozenStream(bytes(data), "bad").frames()

    def test_source_hash_binds_exact_bytes(self):
        a = self.decode([actor(), actor(2, 20, "progress", requests=1)])
        b = self.decode([actor(), actor(2, 20, "progress", requests=2)])
        self.assertNotEqual(a[0]["source_refs"][0]["sha256"], b[0]["source_refs"][0]["sha256"])

    def test_proxy_health_and_scenario_counters(self):
        header = {"kind": "header", "schema": "zl4-live-evidence", "version": 1,
                  "clock": "MONOTONIC", "capacity": 16, "run_id": list(range(16)), "worker": 0,
                  "pid": 42, "tid": 43}
        scenario = dict.fromkeys(SCENARIO, 1)
        rows = [header, proxy(), proxy(2, 20, "wait_enter", scenario_counters=scenario),
                proxy(3, 30, "wait_error", error_name="SignalInterrupt", scenario_counters=scenario)]
        decoded = decode_proxy(wire(rows, PROXY_MAGIC), PROXY_BINDING, list(range(16)), 0, lifetimes(), DOMAIN)
        self.assertTrue(all(r["state"] == "unknown" for r in health_intervals(decoded)))
        self.assertEqual(decoded[0]["raw_end"]["scenario_counters"], scenario)
        errors = dict.fromkeys(PROXY_ERRORS, 0)
        errors["sq_full"] = 1
        rows.append(proxy(4, 40, counters=errors))
        decoded = decode_proxy(wire(rows, PROXY_MAGIC), PROXY_BINDING, list(range(16)), 0, lifetimes(), DOMAIN)
        self.assertEqual(decoded[-1]["state"], "unhealthy")
        rows[-1]["sequence"] = 8
        with self.assertRaises(ValueError):
            decode_proxy(wire(rows, PROXY_MAGIC), PROXY_BINDING, list(range(16)), 0, lifetimes(), DOMAIN)


class DeclaredDeadlineTests(unittest.TestCase):
    """The positive claim and the four ways it must not be reachable."""

    def decode(self, rows, deadline=DEADLINE, domain=DOMAIN, component="generator"):
        return decode_actor(wire(rows), binding(component=component, deadline=deadline),
                            EPOCH, lifetimes(), domain)

    def test_publishing_inside_the_declared_bound_is_a_healthy_statement(self):
        rows = self.decode([actor(), actor(2, 20, "progress", requests=1),
                            actor(3, 30, "finish", requests=2)], deadline=10)
        self.assertEqual([r["state"] for r in rows], ["healthy", "healthy"])
        self.assertEqual(rows[0]["reason"], "published-within-declared-deadline")
        # It must survive the adapter, which is where a healthy statement's
        # required progress/deadline/counter fields are enforced.
        self.assertEqual([r["state"] for r in health_intervals(rows)], ["healthy", "healthy"])
        self.assertEqual([r["component_id"] for r in rows], ["victim", "victim"])
        self.assertEqual([r["component"] for r in rows], ["generator"] * 2)
        self.assertEqual([r["thread_id"] for r in rows], ["victim:43"] * 2)

    def test_one_nanosecond_late_is_unknown_and_never_unhealthy(self):
        rows = self.decode([actor(), actor(2, 21, "finish")], deadline=10)
        self.assertEqual(rows[0]["state"], "unknown")
        self.assertEqual(rows[0]["reason"], "publication-deadline-exceeded")
        # Silence is missing evidence, not an observed fault: an idle producer
        # and a wedged one are indistinguishable from the wire.
        self.assertNotEqual(rows[0]["state"], "unhealthy")

    def test_clipping_at_the_row_edge_cannot_make_a_late_interval_punctual(self):
        # The raw gap is 30 ns against a 10 ns bound. Its extent inside the
        # domain is 5 ns, so judging the clipped extent would call it healthy:
        # a producer could then earn a positive claim by going silent across
        # the row boundary, which is exactly backwards.
        rows = decode_actor(wire([actor(), actor(2, 40, "finish")]),
                            binding(deadline=10), EPOCH,
                            lifetimes(brackets=((5, 6), (44, 45))), CoverageDomain(35, 40))
        self.assertEqual((rows[0]["begin_ns"], rows[0]["end_ns"]), (35, 40))
        self.assertEqual((rows[0]["raw_begin_ns"], rows[0]["raw_end_ns"]), (10, 40))
        self.assertEqual(rows[0]["state"], "unknown")

    def test_an_observed_error_beats_punctuality(self):
        errors = dict.fromkeys(ERRORS, 0)
        errors["corruption"] = 1
        rows = self.decode([actor(), actor(2, 12, "error", errors=errors)], deadline=10)
        self.assertEqual(rows[0]["state"], "unhealthy")

    def test_a_healthy_statement_must_end_by_the_deadline_it_names(self):
        rows = self.decode([actor(), actor(2, 15, "finish")], deadline=10)
        self.assertEqual(rows[0]["state"], "healthy")
        with self.assertRaisesRegex(ValueError, "healthy statement requires"):
            health_intervals([{**rows[0], "deadline_ns": rows[0]["end_ns"] - 1}])

    def test_the_wire_role_must_be_the_component_the_plan_declared(self):
        # A backend's journal offered as a generator's health is a mapping
        # fault, not a silently accepted stream.
        with self.assertRaisesRegex(ValueError, "actor identity/sequence"):
            self.decode([actor(), actor(2, 20, "finish")], component="backend")

    def test_only_the_proxy_component_may_be_stated_by_the_live_wire(self):
        header = {"kind": "header", "schema": "zl4-live-evidence", "version": 1,
                  "clock": "MONOTONIC", "capacity": 16, "run_id": list(range(16)), "worker": 0,
                  "pid": 42, "tid": 43}
        with self.assertRaisesRegex(ValueError, "states the proxy component only"):
            decode_proxy(wire([header], PROXY_MAGIC), binding(component="backend"),
                         list(range(16)), 0, lifetimes(), DOMAIN)

    def test_a_binding_without_a_declared_kind_thread_or_bound_is_refused(self):
        for label, kwargs in (("kind", {"component": "sampler"}),
                              ("zero deadline", {"deadline": 0}),
                              ("float deadline", {"deadline": 1.5})):
            with self.subTest(label=label), self.assertRaises(ValueError):
                binding(**kwargs)
        with self.assertRaisesRegex(ValueError, "declared actor thread"):
            binding({k: v for k, v in ASSIGNMENT.items() if k != "thread_id"})

    def test_a_statement_cannot_relabel_the_component_it_speaks_for(self):
        """The scope comes from the plan, not from whatever the decoder
        assembling the statement passes: a producer able to set its own
        `component_id` would be choosing which obligation it discharged."""
        row = BINDING.row(component_id="somebody-else", component="collector",
                          thread_id="other:1", actor_id="other", begin_ns=1, end_ns=2)
        self.assertEqual((row["component_id"], row["component"]), ("victim", "generator"))
        self.assertEqual((row["thread_id"], row["actor_id"]), ("victim:43", "victim"))
        self.assertEqual(row["identity"], IDENTITY)

    def test_the_task_a_wire_declares_is_readable_before_it_is_believed(self):
        self.assertEqual(producer_task(wire([actor(pid=7, tid=8)])), (7, 8))
        header = {"kind": "header", "schema": "zl4-live-evidence", "version": 1,
                  "clock": "MONOTONIC", "capacity": 16, "run_id": list(range(16)), "worker": 0,
                  "pid": 42, "tid": 43}
        self.assertEqual(producer_task(wire([header], PROXY_MAGIC)), (42, 43))
        for label, rows in (("empty", []), ("no task", [{"kind": "event"}])):
            with self.subTest(label=label), \
                    self.assertRaisesRegex(ValueError, "declares no producer task"):
                producer_task(wire(rows))
        # Reading it is not trusting it: the declared task still has to be the
        # assignment, and every frame is checked against that assignment.
        with self.assertRaisesRegex(ValueError, "wrong producer assignment"):
            self.decode([actor(pid=7, tid=8)])


if __name__ == "__main__":
    unittest.main()
