"""Durable joins of actual capture decode files; no A7 admission or live claims."""
import json
from intervals import Lifetimes, cpu_intervals, health_intervals, join_request, gap
from creator import pair_setups, join_creators, join_creator_incarnations
from validation import Component

# The one producer each kind of component may name as the authority on its
# health. The runner dispatches on exactly this vocabulary, so a plan naming
# anything else fails at arming rather than silently leaving a component
# uncovered (ADR-0027).
#
# The binding is by kind, not merely to the vocabulary, because two of the
# three decoders cannot tell they were handed the wrong component: the actor
# wire states its own role and `decode_proxy` refuses anything but the proxy,
# but the collector's sampler states no component at all. Without this, a plan
# could name the collector's punctual samples as a generator's health and the
# generator would read `healthy` on evidence about a different task entirely.
HEALTH_PRODUCERS = {"proxy": "proxy-live-journal", "generator": "actor-journal",
                    "backend": "actor-journal", "collector": "collector-sampler"}
# The kinds whose producer is handed a publication cadence and echoes it on
# every frame (ADR-0028). The collector alone is absent: its sampler keeps
# its own period and is judged against it on its own rows. Stated once beside
# the producer table so launch and decode cannot disagree about the kinds.
CADENCED_KINDS = ("proxy", "generator", "backend")
UNCADENCED_KINDS = tuple(k for k in HEALTH_PRODUCERS if k not in CADENCED_KINDS)


def validate_plan(plan):
    """Both rosters, and the statement that ties one to the other.

    The thread roster is what CPU attribution is owed over; the component
    roster is what health is owed over. Neither is derived from the other and
    neither is derived from the evidence: every thread must be claimed by
    exactly one declared component and must agree that it was.
    """
    if any(type(plan.get(k)) is not int for k in ("begin_ns", "end_ns")) or plan["begin_ns"] >= plan["end_ns"]:
        raise ValueError("predeclared MONOTONIC measurement interval required")
    assignments = plan.get("assignments")
    if not isinstance(assignments, list) or not assignments:
        raise ValueError("explicit lifetime assignments required")
    components = plan.get("components")
    if not isinstance(components, list) or not components:
        raise ValueError("explicit component roster required")
    seen, thread_ids = set(), set()
    for actor in assignments:
        identity = actor.get("identity", {})
        # Exactly the canonical fields, not merely all of them: an identity
        # carrying a sixth compares unequal to anything `Lifetimes` builds,
        # and the health decoders reject it. Catching it here fails the plan
        # at arming rather than after a whole capture has run.
        if (not actor.get("thread_id") or not actor.get("actor_id")
                or not actor.get("component_id") or not isinstance(identity, dict)
                or identity.keys() != {"boot_id", "procfs_ns", "tgid", "tid", "start_ticks"}
                or any(value is None for value in identity.values())):
            raise ValueError("assignment actor/lifetime incomplete")
        if not actor.get("cpus") or any(type(c) is not int or c < 0 for c in actor["cpus"]):
            raise ValueError("explicit assigned CPUs required")
        key = repr(sorted(identity.items()))
        if key in seen:
            raise ValueError("duplicate lifetime assignment")
        seen.add(key)
        if actor["thread_id"] in thread_ids:
            raise ValueError("duplicate actor thread assignment")
        thread_ids.add(actor["thread_id"])
    kinds = {item.value for item in Component}
    owned, component_ids = {}, set()
    for component in components:
        name = component.get("component_id")
        if not name or component.get("component") not in kinds or not component.get("actor_id"):
            raise ValueError("component roster entry incomplete")
        if name in component_ids:
            raise ValueError("duplicate component declaration")
        component_ids.add(name)
        health = component.get("health")
        # The bound is bounded here, beside the row window it is judged over,
        # and not only in `runner.validate`. A bound at or above the row lets
        # one pair of publications span the whole thing and read `healthy`,
        # and this is the gate every consumer of a join plan passes through --
        # the acquisition plan's own check happens before a row window exists.
        # The ceiling is the contract's own number: §5 fails any request at or
        # above one second, so a component silent for one is not responsive.
        if (not isinstance(health, dict) or set(health) != {"producer", "source", "deadline_ns", "period_ns"}
                or health["producer"] != HEALTH_PRODUCERS[component["component"]]
                or not isinstance(health["source"], str) or not health["source"]
                or type(health["deadline_ns"]) is not int
                or not 0 < health["deadline_ns"] <= 1_000_000_000
                or health["deadline_ns"] >= plan["end_ns"] - plan["begin_ns"]):
            raise ValueError("component must declare its kind's health producer, source and a"
                             " deadline under one second and shorter than the row")
        # The cadence the collector hands the producer. It is what keeps a
        # wire's weight a property of the harness rather than of the offered
        # load: run 7's actor journals published per socket operation and
        # filled 256 MiB about six seconds into a ten-second row. A cadence
        # looser than the bound could never meet it. Which kinds are handed
        # one, and why the collector is not, is `CADENCED_KINDS` above.
        period = health["period_ns"]
        if component["component"] in UNCADENCED_KINDS:
            if period is not None:
                raise ValueError("this producer states no cadence for the plan to declare: "
                                 + component["component"])
        elif type(period) is not int or not 0 < period <= health["deadline_ns"]:
            raise ValueError("a wire producer must be given a publication cadence at least as"
                             " tight as its deadline: " + name)
        threads = component.get("threads")
        if (not isinstance(threads, list) or not threads or len(set(threads)) != len(threads)
                or any(thread not in thread_ids for thread in threads)):
            raise ValueError("component must name declared actor threads")
        for thread in threads:
            if thread in owned:
                raise ValueError("actor thread claimed by two components: " + thread)
            owned[thread] = name
    for actor in assignments:
        if owned.get(actor["thread_id"]) != actor["component_id"]:
            raise ValueError("thread and component rosters disagree: " + actor["thread_id"])


def load_rows(path):
    if not path.exists():
        return []
    with path.open(encoding="utf-8") as stream:
        return [{**json.loads(line), "source_ref": {"file": path.name, "line": number}}
                for number, line in enumerate(stream, 1) if line.strip()]


def emit_joins(out, decoded, plan=None, health=(), snapshots=(), requests=(), host_reference=None, authenticate=None, reference_context=None, creator_observation=None, live_journal=None, coverage=None, creator_sources=None):
    """Health/snapshot adapters may pass raw rows; persist before deriving.

    No production health producer or authenticated host-reference adapter is
    provided. Missing inputs retain implementation_missing, not unavailability.
    """
    from capture import JournalContext
    events = load_rows(out / "events.jsonl")
    observations = load_rows(out / "observations.jsonl")
    health, snapshots, requests = list(health), list(snapshots), list(requests)
    for filename, rows in (("health-source.jsonl", health), ("creator-source.jsonl", snapshots),
                           ("request-source.jsonl", requests)):
        with JournalContext(out / filename) as journal:
            for row in rows:
                journal.put(row)
    health = load_rows(out / "health-source.jsonl")
    snapshots = load_rows(out / "creator-source.jsonl")
    requests = load_rows(out / "request-source.jsonl")
    lifetimes = Lifetimes(observations, events)
    # The window is settled before the setup pairing so a setup record that
    # cannot be attributed spans the row it belongs to rather than a
    # nanosecond that intersects no request.
    if plan is not None:
        validate_plan(plan)
        begin, end = plan["begin_ns"], plan["end_ns"]
        if coverage is not None:
            coverage.check_plan(plan)
    else:
        if coverage is not None:
            raise ValueError("incarnation coverage requires immutable plan")
        begin, end = None, None
    if creator_sources is not None:
        creators, gaps = join_creator_incarnations(events, observations, lifetimes, creator_sources,
            window=(begin, end), reference=host_reference, authenticate=authenticate,
            reference_context=reference_context)
    else:
        pairs, gaps = pair_setups(events, lifetimes, window=(begin, end))
        creators, creator_gaps = join_creators(pairs, snapshots, observations, lifetimes,
                                                reference=host_reference, authenticate=authenticate,
                                                reference_context=reference_context,
                                                creator_observation=creator_observation)
        gaps.extend(creator_gaps)
        unjoined = [{**pair, "kind": "unjoined-native-setup", "reason": "creator-snapshot-missing"}
                    for pair in pairs if not any(pair in join["native_pairs"] for join in creators)]
        creators.extend(unjoined)
    intervals = []
    if plan is None:
        gaps.append(gap("measurement-and-assignments-not-predeclared", None, None))
    else:
        boundary_rows = [r for r in observations if r.get("kind") in ("boundary-before", "boundary-after")]
        bounds = [r["value"]["observations"]["online_cpus"].get("text") for r in boundary_rows]
        captured = json.loads((out / "capture.json").read_text()) if (out / "capture.json").exists() else {}
        intervals, cpu_gaps = cpu_intervals(events, lifetimes, plan["assignments"], begin, end,
                                           decoded["loss_free_observed"] and captured.get("complete", False),
                                           bounds if len(bounds) == 2 and all(bounds) else None,
                                           coverage=coverage)
        gaps.extend(cpu_gaps)
    # These blockers are implementation omissions, never host unavailability.
    if not health:
        gaps.append(gap("health-source-implementation_missing", begin, end))
    if live_journal is None:
        gaps.append(gap("live-proxy-publication-adapter-implementation_missing", begin, end))
    else:
        for row in live_journal:
            if row.get("kind") == "live-journal-incomplete":
                gaps.append(gap("live-journal-incomplete", begin, end, source_refs=row.get("source_refs", [])))
            # A history that replayed is not thereby a whole one. `complete`
            # is the producer's own sticky-flag verdict -- capacity or
            # encoding failure, recorder drop, export failure -- and a wire
            # that fills its preallocation mid-row simply stops appending,
            # leaving a committed prefix that still validates and still
            # replays. Only `live-journal-incomplete` was blocking, so that
            # wire could reach an empty blocker set while covering part of the
            # row. Loss is fail-closed here for the same reason it is on the
            # perf transport: a prefix cannot establish what the row asked for.
            elif row.get("kind") == "live-journal-history" and not row.get("complete"):
                gaps.append(gap("live-journal-not-loss-free", begin, end,
                                source_refs=row.get("source_refs", [])[:1]))
    normalized_health = health_intervals(health)
    request_joins = []
    if not requests:
        gaps.append(gap("request-source-implementation_missing", begin, end))
    if requests and plan is None:
        raise ValueError("request input requires a join plan")
    if plan is not None:
        assignments = plan["assignments"] if coverage is None else coverage.assignments
        components = plan["components"]
        if coverage is not None:
            coverage.check_health(normalized_health)
        by_component = {c["component_id"]: c for c in components}
        by_thread = {a["thread_id"]: a for a in assignments}
        for row in (() if coverage is not None else normalized_health):
            # IncarnationCoverage already checked the resolved path above.
            # A health row must name a component the plan declared and a thread
            # that component owns. An unrecognised row is a fault, never an
            # ignored one: silently dropping it would leave the component
            # uncovered and the fact of the row unrecorded.
            component = by_component.get(row["component_id"])
            thread = by_thread.get(row["thread_id"])
            if (component is None or component["component"] != row["component"]
                    or component["actor_id"] != row["actor_id"] or thread is None
                    or thread["actor_id"] != row["actor_id"]
                    or thread["component_id"] != row["component_id"]
                    or thread["identity"] != row["identity"]
                    or row["begin_ns"] < begin or row["end_ns"] > end):
                raise ValueError("health outside plan interval or unknown component/actor lifetime")
        row_coverage = join_request({"begin_ns": begin, "end_ns": end}, assignments, components,
                                    intervals, normalized_health, [], coverage=coverage)
        gaps.extend(g for g in row_coverage["gaps"] if g["reason"] == "health-coverage-missing")
        for request in requests:
            if (any(type(request.get(k)) is not int for k in ("begin_ns", "end_ns"))
                    or not begin <= request["begin_ns"] < request["end_ns"] <= end):
                raise ValueError("request outside plan interval")
            # The plan is the row's complete roster on both axes. Request input
            # may not narrow either and thereby hide a helper thread's missing
            # CPU coverage or a peer component's missing health. No role or
            # group inference from names.
            if coverage is not None:
                coverage.check_request(request, required=True)
            for key, declared in (() if coverage is not None else
                                  (("thread_ids", set(by_thread)), ("component_ids", set(by_component)))):
                named = request.get(key)
                if not isinstance(named, list) or not named or len(set(named)) != len(named):
                    raise ValueError("request requires declared " + key)
                if set(named) != declared:
                    raise ValueError("request requires the complete declared roster: " + key)
            request_joins.append(join_request(request, assignments, components, intervals,
                                              normalized_health, gaps, coverage=coverage))
    for filename, rows in (("cpu-intervals.jsonl", intervals), ("health-intervals.jsonl", normalized_health),
                           ("creator-joins.jsonl", creators), ("gaps.jsonl", gaps),
                           ("request-joins.jsonl", request_joins)):
        with JournalContext(out / filename) as journal:
            for row in rows:
                journal.put(row)
    return {"cpu": intervals, "health": normalized_health, "creators": creators, "gaps": gaps,
            "requests": request_joins}
