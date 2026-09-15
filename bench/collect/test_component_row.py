"""One complete canonical A5 row, end to end through the production path.

Every producer's source is written at the path its roster entry names and
decoded by `runner.decode_component_health`, so the evidence-to-component
mapping -- the binding, the dispatch, the source names, the wire's own role
check -- is the runner's and not a second copy living here. The one thing
replaced is `actor_health.read`'s liveness guard, which refuses a non-Linux
host; these are frozen files.

Every declared actor thread is CPU-attributed and every declared component --
proxy, three generators, three backends and the collector -- reaches `healthy`,
with no `health-coverage-missing` or `cpu-coverage-missing` gap. Then the ways
that must fail closed: missing coverage, an unhealthy component, an identity
mismatch, a CPU gap, a migration, and contradictory external evidence.

The proxy's timestamps and counters and the collector's samples originate in
the **retained run-5 acquisition** (`D:/Coding/zl4-acq-evidence/acq-evidence.tgz`,
`acq-run-5/acq/acquisition/worker-0.live` and `collector-health-source.jsonl`),
as are the nine task identities, which come from that run's `join-plan.json`.
The proxy fixture filters those old per-phase observations to the declared
cadence, renumbers sequence, and adds constructed version-2 cadence/wait state.
It is therefore NOT a verbatim version-2 wire or a measurement of that producer.
The retained instants, phases, counters, progress and record_sequence remain
run-5 values, and the row uses a real 500 ms interval of that capture.

The actor journals are also **constructed**, not slices of the subsequently
retained run-7 actor journals. They match `bench/actor_health.zig`'s schema;
their publication interval is a fixture choice, not a measurement.
"""
import inspect
import json
from pathlib import Path
import struct
import tempfile
import unittest

import actor_health
import capture
import collector_health
import runner
from unittest import mock
from actor_health import (ACTOR_MAGIC, PROXY_MAGIC, ERRORS, CoverageDomain, FrozenStream,
                          JOURNAL_BYTES, ProducerBinding, proxy_journal_bytes)
from capture import JournalContext
from intervals import Lifetimes
from joins import emit_joins, load_rows

BOOT = "a7f3c7bf-6eb5-4b5f-aeee-b27aef41ead0"
NS = {"device": 4, "inode": 4026531836}
EPOCH = "ab" * 16
# run-5 `join-plan.json`: actor id, tid, start_ticks, assigned CPU, component.
TASKS = [
    ("p", 10002, 10002, 252808, 0, "proxy"),
    ("p", 10002, 10003, 252830, 0, "proxy"),
    ("slow", 10004, 10004, 253195, 2, "generator"),
    ("v1", 10005, 10005, 253209, 2, "generator"),
    ("v2", 10006, 10006, 253218, 2, "generator"),
    ("bs", 9999, 9999, 252805, 1, "backend"),
    ("bv1", 10000, 10000, 252806, 1, "backend"),
    ("bv2", 10001, 10001, 252807, 1, "backend"),
    ("collector", 9986, 9986, 252715, 3, "collector"),
]
# Inside run-5's proxy health coverage and inside its collector coverage, and
# in the stretch where the sampler had caught up with its own schedule.
BEGIN, END = 2555100000000, 2555600000000
# Shorter than the row, as the plan gate requires, and above the 250 ms
# spacing run-5's proxy wire actually shows.
DEADLINES = {"proxy": 300_000_000, "generator": 100_000_000,
             "backend": 100_000_000, "collector": 100_000_000}
# The cadence each wire producer is handed, at least as tight as its bound.
# The collector has none: its sampler keeps its own period (ADR-0027).
# Proxy and actors echo their collector-supplied cadence.
PERIODS = {"proxy": 20_000_000, "generator": 20_000_000,
           "backend": 20_000_000, "collector": None}

PROXY_HEADER = {"kind": "header", "schema": "zl4-live-evidence", "version": 1,
                "run_id": [12, 14, 90, 103, 18, 210, 130, 145, 32, 50, 61, 147, 22, 22, 93, 68],
                "worker": 0, "pid": 10002, "tid": 10003, "capacity": 65536, "clock": "MONOTONIC"}
# (monotonic_ns, phase, record_sequence, cqes, enters, loop_iterations)
PROXY_HEALTH = [
    (2555032671332, "wait_return", 1580, 522, 351, 351),
    (2555032688332, "iteration_end", 1582, 523, 351, 351),
    (2555032690582, "wait_enter", 1582, 523, 352, 352),
    (2555282757510, "wait_return", 1582, 523, 352, 352),
    (2555282777161, "iteration_end", 1584, 524, 352, 352),
    (2555282779421, "wait_enter", 1584, 524, 353, 353),
    (2555532853489, "wait_return", 1584, 524, 353, 353),
    (2555532884770, "iteration_end", 1586, 525, 353, 353),
    (2555532886890, "wait_enter", 1586, 525, 354, 354),
    (2555782963248, "wait_return", 1586, 525, 354, 354),
    (2555782983028, "iteration_end", 1588, 526, 354, 354),
    (2555782985098, "wait_enter", 1588, 526, 355, 355),
]
# (scheduled_ns, begin_ns, end_ns, observations); period 50 ms, no errors.
COLLECTOR_SAMPLES = [
    (2555002403958, 2555002494781, 2555012888796, 9),
    (2555052403958, 2555052498388, 2555064235596, 9),
    (2555102403958, 2555102495455, 2555112808970, 9),
    (2555152403958, 2555152491983, 2555163064971, 9),
    (2555202403958, 2555202495840, 2555213255543, 9),
    (2555252403958, 2555252495698, 2555262272763, 9),
    (2555302403958, 2555302527726, 2555313991100, 9),
    (2555352403958, 2555352499973, 2555363921886, 9),
    (2555402403958, 2555402499610, 2555436455206, 9),
    (2555452403958, 2555452499798, 2555462052649, 9),
    (2555502403958, 2555502509175, 2555512695658, 9),
    (2555552403958, 2555552503833, 2555562448220, 9),
    (2555602403958, 2555602496540, 2555612241765, 9),
]
# Well outside the row on both sides: the brackets, the switch chains and the
# actor journals all live here, so nothing the fixture does lands inside the
# declared window except the evidence that covers it.
BEFORE, AFTER = 2554000000000, 2556800000000
# PR #85's `emit_joins` predates the A6 live-journal parameter. Where it
# exists the row supplies it and its whole gap set is empty; where it does not
# the join reports that adapter's own implementation marker, which is an A6
# obligation and not an A5 blocker either way.
LIVE = ({"live_journal": [{"kind": "replayed"}]}
        if "live_journal" in inspect.signature(emit_joins).parameters else {})


def identity(tgid, tid, ticks):
    return {"boot_id": BOOT, "procfs_ns": NS, "tgid": tgid, "tid": tid, "start_ticks": ticks}


def thread_id(actor, tid):
    return "%s:%d" % (actor, tid)


def rosters():
    """The two declared rosters, exactly as the runner writes them at arming."""
    assignments, components = [], {}
    for actor, tgid, tid, ticks, cpu, kind in TASKS:
        name = thread_id(actor, tid)
        assignments.append({"thread_id": name, "actor_id": actor, "component_id": actor,
                            "identity": identity(tgid, tid, ticks), "cpus": [cpu],
                            "role": kind, "wire_id": None})
        entry = components.setdefault(actor, {
            "component_id": actor, "component": kind, "actor_id": actor, "threads": [],
            "health": {"producer": ("proxy-live-journal" if kind == "proxy" else
                                    "collector-sampler" if kind == "collector" else "actor-journal"),
                       "source": ("live-journal.bin" if kind == "proxy" else
                                  "collector-health-source.jsonl" if kind == "collector"
                                  else actor + ".health"),
                       "deadline_ns": DEADLINES[kind],
                       "period_ns": PERIODS[kind]}})
        entry["threads"].append(name)
    return assignments, list(components.values())


def observation(tgid, tid, ticks, before, after, **updates):
    return {"kind": "task-observation", "identity_consistent": True, "boot_id": BOOT,
            "procfs_ns": NS, "pid": tgid, "tid": tid, "start_ticks": ticks,
            "before": {"monotonic_ns": before}, "after": {"monotonic_ns": after},
            "source_ref": {"file": "observations.jsonl", "line": tid},
            "namespaces": {"user": {"device": 259, "inode": 8, "retained_handle": True}},
            **updates}


def trace(at, name, text, cpu, tgid, tid):
    """One record as `capture.parse_event` hands it to a join.

    The derived payload is not optional: the barrier and migration scans read
    `canonical_fields` for these tracepoints, so a record built without one
    reads as "nothing happened" -- which is how a fixture can pass while
    proving nothing.
    """
    row = {"monotonic_ns": at, "fields": text, "cpu": cpu, "pid": tgid, "tid": tid,
           "event": name, "source_line": at % 100000}
    derived = capture.canonical_fields(name, text)
    return row if derived is None else {**row, "canonical_fields": derived}


def switch(at, previous, following, cpu, state="R"):
    """One `sched:sched_switch` in the rendering `perf script` really prints."""
    text = ("prev_comm=previous prev_pid=%d prev_prio=120 prev_state=%s ==> "
            "next_comm=following next_pid=%d next_prio=120" % (previous, state, following))
    return trace(at, "sched:sched_switch", text, cpu, previous or following, previous or following)


def process_exit(at, tgid, tid, cpu=0):
    return trace(at, "sched:sched_process_exit",
                 "comm=exiting pid=%d prio=120 group_dead=false" % tid, cpu, tgid, tid)


def cpu_chain(cpu, tids, lead=BEFORE, trail=AFTER):
    """A physically coherent switch chain: one thread runs the row, the rest sleep.

    Several threads are pinned to one CPU, so only one of them can be on it
    across the row. The others are switched out before the row opens and back
    in after it closes, which is what gives each of them a bounded off-CPU
    interval covering the row rather than an absence.
    """
    running, sleeping = tids[0], list(tids[1:])
    events, at = [], lead
    previous = 0
    for tid in sleeping:            # park each one, in turn, before the row
        events.append(switch(at, previous, tid, cpu))
        previous, at = tid, at + 1_000_000
    events.append(switch(at, previous, running, cpu, state="S" if previous else "R"))
    at = trail
    previous = running
    for tid in sleeping:            # and wake each one again after it closes
        events.append(switch(at, previous, tid, cpu))
        previous, at = tid, at + 1_000_000
    events.append(switch(at, previous, 0, cpu))
    return events


def actor_frames(tgid, tid, kind, fault=None, first=BEGIN - 80_000_000,
                 step=80_000_000, count=10):
    """A constructed actor journal: a start frame, progress, then a finish."""
    rows = []
    for index in range(count):
        at = first + index * step
        row = {"schema": "zl4-actor-health", "version": 2, "epoch": EPOCH, "role": kind,
               "mode": "rr", "pid": tgid, "tid": tid, "sequence": index + 1, "at": at,
               "started": first, "kind": "start" if index == 0 else
               "finish" if index == count - 1 else "progress",
               "phase": "setup" if index == 0 else "workload", "fd": -1, "result": 0,
               "errors": dict.fromkeys(ERRORS, 0), "sent": index * 64, "received": index * 64,
               "requests": index, "pending": 0, "waiting": None, "suppressed": 0,
               "period_ns": PERIODS[kind]}
        if fault is not None and index >= fault[0]:
            # Cumulative counters never regress on this wire, so an observed
            # error is sticky: the frame that reports it and every frame after
            # it carry the same total.
            row.update({k: v for k, v in fault[1].items()
                        if k != "kind" or index == fault[0]})
        rows.append(row)
    return rows


def wire(rows, magic=ACTOR_MAGIC):
    body = bytearray()
    for row in rows:
        payload = json.dumps(row).encode()
        frame = struct.pack("<QQ", len(payload), len(payload)) + payload
        body.extend(frame + bytes((-len(frame)) % 8))
    end = 64 + len(body)
    capacity = proxy_journal_bytes(rows[0]["capacity"]) if magic == PROXY_MAGIC else JOURNAL_BYTES
    return FrozenStream(magic + struct.pack("<QQQQ", 1, capacity, end, 0) + bytes(24) + body,
                        "frozen.bin")


def proxy_wire(health=PROXY_HEALTH, header=PROXY_HEADER):
    rows = [header]
    suppressed, last = 0, None
    for at, phase, record, cqes, enters, iterations in health:
        if last is not None and at - last < PERIODS["proxy"]:
            suppressed += 1
            continue
        last = at
        rows.append({"kind": "health", "version": 2, "period_ns": PERIODS["proxy"],
                     "suppressed": suppressed, "waiting": phase == "wait_enter",
                     "worker": 0, "sequence": len(rows), "monotonic_ns": at,
                     "record_sequence": record, "phase": phase, "error_name": None,
                     "counters": {"io_errors": 0, "stale_gen": 0, "stale_free": 0,
                                  "bundle_desync": 0, "sq_full": 0, "cq_overflow": 0},
                     "scenario_counters": {"timeouts": 0, "peer_resets": 0,
                                           "buf_exhausted": 0, "zc_enomem": 0},
                     "progress": {"loop_iterations": iterations, "enters": enters, "cqes": cqes,
                                  "bytes_up": 128, "bytes_down": 128,
                                  "conns_accepted": 84, "conns_closed": 84}})
    return wire(rows, PROXY_MAGIC)


def collector_rows(samples=COLLECTOR_SAMPLES):
    return [{"kind": "collector-health-sample", "scheduled_ns": scheduled, "begin_ns": begin,
             "end_ns": end, "deadline_ns": scheduled + 50_000_000, "observations": count,
             "error": None, "failures": 0, "period_ns": 50_000_000}
            for scheduled, begin, end, count in samples]


class Row:
    """Everything one canonical row needs, with one knob per adversarial case."""

    def __init__(self, **changes):
        self.assignments, self.components = rosters()
        self.changes = changes
        # A bracket is a *pair* of observations, one whose read finished
        # before the interval and one whose read began after it, so each
        # thread gets one on each side of everything the fixture does.
        self.observations = [observation(tgid, tid, ticks, before, after)
                             for _, tgid, tid, ticks, _, _ in TASKS
                             for before, after in ((BEFORE - 2_000_000_000, BEFORE - 1_000_000_000),
                                                   (AFTER + 1_000_000_000, AFTER + 2_000_000_000))]
        self.observations += [{"kind": kind,
                               "value": {"observations": {"online_cpus": {"text": "0-3"}}}}
                              for kind in ("boundary-before", "boundary-after")]
        self.observations += list(changes.get("extra_observations", ()))
        self.events = []
        for cpu in (0, 1, 2, 3):
            tids = [tid for _, _, tid, _, assigned, _ in TASKS if assigned == cpu]
            self.events += cpu_chain(cpu, changes.get("cpu_%d" % cpu, tids))
        self.events += list(changes.get("extra_events", ()))

    def write_sources(self, out):
        """Every producer's source, at the path its roster entry names.

        The names come from `runner.HEALTH_SOURCES` by way of the roster, so
        the row is decoded through the runner's own dispatch rather than a
        second copy of it living here.
        """
        for component in self.components:
            name = component["component_id"]
            path = out / component["health"]["source"]
            if name in self.changes.get("omit_health", ()):
                continue
            if component["component"] == "collector":
                rows = collector_rows(self.changes.get("samples", COLLECTOR_SAMPLES))
                path.write_text("".join(json.dumps(row) + chr(10) for row in rows),
                                encoding="utf-8")
            elif component["component"] == "proxy":
                path.write_bytes(proxy_wire(self.changes.get("proxy_health", PROXY_HEALTH)).data)
            else:
                tgid, tid = next((t, i) for a, t, i, _, _, _ in TASKS if a == name)
                path.write_bytes(wire(actor_frames(tgid, tid, component["component"],
                                                   fault=self.changes.get("actor_" + name))).data)
        (out / "capture.json").write_text(
            json.dumps({"complete": True, "collector_health": {"dropped": self.changes.get("dropped", 0)}}),
            encoding="utf-8")

    def health(self, out):
        """Decode every component through `runner.decode_component_health`.

        The only thing replaced is the liveness guard on `actor_health.read`:
        it refuses a non-Linux host, and these are frozen files. Everything
        the evidence-to-component mapping turns on -- `component_binding`, the
        producer dispatch, the source names, the wire's own role check -- is
        the runner's.
        """
        self.write_sources(out)
        lifetimes = Lifetimes(self.observations, self.events)
        domain = CoverageDomain(BEGIN, END)
        joins = {"begin_ns": BEGIN, "end_ns": END, "assignments": self.assignments,
                 "components": self.components}
        rows = []
        with mock.patch.object(runner, "read_health",
                               side_effect=lambda path, **kwargs: actor_health.read(path, live=False)):
            for component in self.components:
                source = out / component["health"]["source"]
                if not source.exists():
                    continue
                rows += runner.decode_component_health(
                    out, component, joins, {"epoch": EPOCH}, lifetimes, domain,
                    json.loads((out / "capture.json").read_text(encoding="utf-8")),
                    self.changes.get("transport_ok", True), PROXY_HEADER["run_id"])
        return rows

    def join(self, out, requests=()):
        health = self.health(out)
        with JournalContext(out / "observations.jsonl") as journal:
            for row in self.observations:
                journal.put(row)
        with JournalContext(out / "events.jsonl") as journal:
            for row in self.events:
                journal.put(row)
        plan = {"begin_ns": BEGIN, "end_ns": END, "assignments": self.assignments,
                "components": self.components}
        return emit_joins(out, {"loss_free_observed": True}, plan, health=health,
                          requests=list(requests), **LIVE)


def request(begin=BEGIN + 100_000_000, end=BEGIN + 200_000_000):
    assignments, components = rosters()
    return {"request_id": "r1", "begin_ns": begin, "end_ns": end,
            "thread_ids": [a["thread_id"] for a in assignments],
            "component_ids": [c["component_id"] for c in components]}


class CanonicalRowTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.out = Path(self.temp.name)

    def join(self, requests=(request(),), **changes):
        return Row(**changes).join(self.out, requests)

    def a5_gaps(self, result):
        return sorted({g["reason"] for g in result["gaps"]
                       if g["reason"] in ("health-coverage-missing", "cpu-coverage-missing")})

    def test_a_request_of_realistic_width_is_covered_too(self):
        """The joined request above is 100 ms wide, five orders of magnitude
        longer than a 64-byte RR exchange. A real one is shorter than every
        declared bound, so it is covered by a single interval per component --
        which is easier, not harder, and worth pinning so the healthy claim is
        not resting on an unrealistically wide window."""
        result = self.join(requests=(request(BEGIN + 250_000_000,
                                             BEGIN + 250_000_050),))
        joined, = result["requests"]
        self.assertEqual(joined["status"], "healthy")
        self.assertTrue(all(len(c["health"]) >= 1 for c in joined["components"]))

    def test_the_fixture_plan_passes_the_gate_it_is_demonstrated_through(self):
        """Asked of the gate itself, not re-asserted as two inequalities: the
        row this demonstrates is one `validate_plan` admits, and raising any
        bound to the row's own width is refused."""
        from joins import validate_plan
        assignments, components = rosters()
        plan = {"begin_ns": BEGIN, "end_ns": END, "assignments": assignments,
                "components": components}
        validate_plan(plan)
        for index, component in enumerate(components):
            widened = [dict(c) for c in components]
            widened[index]["health"] = dict(component["health"], deadline_ns=END - BEGIN)
            with self.subTest(component=component["component_id"]),                     self.assertRaisesRegex(ValueError, "shorter than the row"):
                validate_plan({**plan, "components": widened})

    def test_the_roster_names_every_kind_the_contract_does(self):
        """The check itself lives in `join_capture` and is exercised there;
        what this pins is that the canonical roster satisfies it."""
        _, components = rosters()
        self.assertEqual({c["component"] for c in components}, set(runner.COMPONENT_KINDS))

    def test_a_healthy_row_reaches_complete_component_health_with_no_a5_blocker(self):
        result = self.join()
        self.assertEqual(self.a5_gaps(result), [])
        self.assertEqual(sorted({g["reason"] for g in result["gaps"]}),
                         [] if LIVE else ["live-proxy-publication-adapter-implementation_missing"])
        row, = result["requests"]
        self.assertEqual(row["status"], "healthy")
        self.assertEqual(row["health"], "healthy")
        self.assertTrue(row["health_established"])
        # Every component the contract names, including the two it is easiest
        # to leave out.
        self.assertEqual({c["component_id"]: c["health_state"] for c in row["components"]},
                         {name: "healthy" for name in ("p", "slow", "v1", "v2", "bs", "bv1", "bv2",
                                                       "collector")})
        self.assertEqual({c["component"] for c in row["components"]},
                         {"proxy", "generator", "backend", "collector"})
        # And every declared thread is CPU-attributed, the peer proxy thread
        # included -- nine threads against eight components.
        self.assertEqual(len(row["threads"]), 9)
        self.assertEqual(len(row["components"]), 8)
        self.assertEqual(row["cpu_violations"], [])

    def test_the_second_thread_of_the_proxy_owes_cpu_and_no_health_of_its_own(self):
        result = self.join()
        row, = result["requests"]
        proxy_threads = [t for t in row["threads"] if t["component_id"] == "p"]
        self.assertEqual(len(proxy_threads), 2)
        self.assertTrue(all(t["cpu"] for t in proxy_threads))
        self.assertEqual(len([c for c in row["components"] if c["component_id"] == "p"]), 1)

    def test_the_proxy_wire_is_bound_to_the_thread_that_wrote_it(self):
        rows = Row().health(self.out)
        proxy = [r for r in rows if r["component_id"] == "p"]
        self.assertEqual({r["thread_id"] for r in proxy}, {"p:10003"})

    def test_a_component_with_no_producer_output_is_uncovered_not_healthy(self):
        result = self.join(omit_health=("bv2",))
        missing = [g for g in result["gaps"] if g["reason"] == "health-coverage-missing"]
        self.assertEqual([(g["component_id"], g["begin_ns"], g["end_ns"]) for g in missing],
                         [("bv2", BEGIN, END)])
        joined, = result["requests"]
        self.assertEqual(joined["status"], "unestablished")
        self.assertEqual(next(c["health_state"] for c in joined["components"]
                              if c["component_id"] == "bv2"), "unestablished")

    def test_an_observed_error_makes_its_component_unhealthy_and_the_row_unhealthy(self):
        errors = dict.fromkeys(ERRORS, 0)
        errors["corruption"] = 1
        # Frame 3 sits at BEGIN + 160 ms, inside the request being joined.
        result = self.join(actor_v1=(3, {"kind": "error", "errors": errors}))
        joined, = result["requests"]
        self.assertEqual(next(c["health_state"] for c in joined["components"]
                              if c["component_id"] == "v1"), "unhealthy")
        self.assertEqual(joined["status"], "unhealthy")

    def test_a_late_publication_is_unestablished_not_healthy(self):
        # One 250 ms proxy gap against the declared 500 ms bound is punctual;
        # dropping the middle triplet leaves a 500.2 ms gap, which is not.
        thinned = [row for row in PROXY_HEALTH if not 2555282000000 < row[0] < 2555283000000]
        result = self.join(proxy_health=thinned)
        joined, = result["requests"]
        self.assertEqual(next(c["health_state"] for c in joined["components"]
                              if c["component_id"] == "p"), "unestablished")
        self.assertEqual(joined["status"], "unestablished")
        # And it is not reported as a fault, because silence is not one.
        self.assertNotEqual(joined["health"], "unhealthy")

    def test_a_health_row_whose_identity_is_not_the_declared_thread_is_rejected(self):
        row = Row()
        health = row.health(self.out)
        for index, item in enumerate(health):
            if item["component_id"] == "bs":
                health[index] = {**item, "identity": identity(9999, 9999, 999999)}
        with JournalContext(self.out / "observations.jsonl") as journal:
            for entry in row.observations:
                journal.put(entry)
        with JournalContext(self.out / "events.jsonl") as journal:
            for entry in row.events:
                journal.put(entry)
        (self.out / "capture.json").write_text(json.dumps({"complete": True}), encoding="utf-8")
        plan = {"begin_ns": BEGIN, "end_ns": END, "assignments": row.assignments,
                "components": row.components}
        with self.assertRaisesRegex(ValueError, "unknown component/actor lifetime"):
            emit_joins(self.out, {"loss_free_observed": True}, plan, health=health,
                       requests=[request()], **LIVE)

    def test_a_thread_with_no_scheduling_evidence_invalidates_the_row(self):
        # Drop the parked backend from its CPU's chain: it is still declared,
        # so it still owes coverage, and nothing observed it.
        result = self.join(cpu_1=[9999, 10000])
        self.assertIn("actor-scheduling-state-uncovered", [g["reason"] for g in result["gaps"]])
        joined, = result["requests"]
        self.assertEqual(joined["status"], "invalid")

    def test_a_migration_inside_the_row_invalidates_it(self):
        # The running backend is seen on CPU 2, which is not its assignment.
        stray = switch(BEGIN + 10_000_000, 0, 9999, 2)
        result = self.join(extra_events=[stray, switch(BEGIN + 11_000_000, 9999, 0, 2)])
        self.assertIn("row-cpu-violation", [g["reason"] for g in result["gaps"]])
        joined, = result["requests"]
        self.assertEqual(joined["status"], "invalid")

    def test_contradictory_external_evidence_destroys_the_claim(self):
        # A process exit for the proxy's producer thread inside the span the
        # journal covers: the health decode must refuse rather than admit it.
        with self.assertRaisesRegex(ValueError, "contradicted"):
            Row(extra_events=[process_exit(BEGIN + 1_000_000, 10002, 10003)]).health(self.out)

    def test_a_dropped_collector_sample_leaves_the_collector_unestablished(self):
        result = self.join(dropped=1)
        joined, = result["requests"]
        self.assertEqual(next(c["health_state"] for c in joined["components"]
                              if c["component_id"] == "collector"), "unestablished")
        self.assertEqual(joined["status"], "unestablished")

    def test_lost_perf_transport_leaves_the_collector_unestablished(self):
        result = self.join(transport_ok=False)
        joined, = result["requests"]
        self.assertEqual(next(c["health_state"] for c in joined["components"]
                              if c["component_id"] == "collector"), "unestablished")

    def test_the_persisted_row_names_both_rosters(self):
        self.join()
        joined = load_rows(self.out / "request-joins.jsonl")[0]
        self.assertEqual(sorted(t["thread_id"] for t in joined["threads"])[:2],
                         ["bs:9999", "bv1:10000"])
        self.assertEqual(sorted(c["component_id"] for c in joined["components"])[0], "bs")


if __name__ == "__main__":
    unittest.main()
