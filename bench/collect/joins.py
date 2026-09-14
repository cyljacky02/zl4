"""Durable joins of actual capture decode files; no A7 admission or live claims."""
import json
from intervals import Lifetimes, cpu_intervals, health_intervals, join_request, gap
from creator import pair_setups, join_creators


def validate_plan(plan):
    if any(type(plan.get(k)) is not int for k in ("begin_ns", "end_ns")) or plan["begin_ns"] >= plan["end_ns"]:
        raise ValueError("predeclared MONOTONIC measurement interval required")
    assignments = plan.get("assignments")
    if not isinstance(assignments, list) or not assignments:
        raise ValueError("explicit lifetime assignments required")
    seen, actor_ids = set(), set()
    for actor in assignments:
        identity = actor.get("identity", {})
        # Exactly the canonical fields, not merely all of them: an identity
        # carrying a sixth compares unequal to anything `Lifetimes` builds,
        # and the health decoders reject it. Catching it here fails the plan
        # at arming rather than after a whole capture has run.
        if (not actor.get("actor_id") or not isinstance(identity, dict)
                or identity.keys() != {"boot_id", "procfs_ns", "tgid", "tid", "start_ticks"}
                or any(value is None for value in identity.values())):
            raise ValueError("assignment actor/lifetime incomplete")
        if not actor.get("cpus") or any(type(c) is not int or c < 0 for c in actor["cpus"]):
            raise ValueError("explicit assigned CPUs required")
        key = repr(sorted(identity.items()))
        if key in seen:
            raise ValueError("duplicate lifetime assignment")
        seen.add(key)
        if actor["actor_id"] in actor_ids:
            raise ValueError("duplicate actor assignment")
        actor_ids.add(actor["actor_id"])


def load_rows(path):
    if not path.exists():
        return []
    with path.open(encoding="utf-8") as stream:
        return [{**json.loads(line), "source_ref": {"file": path.name, "line": number}}
                for number, line in enumerate(stream, 1) if line.strip()]


def emit_joins(out, decoded, plan=None, health=(), snapshots=(), requests=(), host_reference=None, authenticate=None, reference_context=None, creator_observation=None, live_journal=None):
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
    else:
        begin, end = None, None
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
                                           bounds if len(bounds) == 2 and all(bounds) else None)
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
    normalized_health = health_intervals(health)
    request_joins = []
    if not requests:
        gaps.append(gap("request-source-implementation_missing", begin, end))
    if requests and plan is None:
        raise ValueError("request input requires a join plan")
    if plan is not None:
        assignments = plan["assignments"]
        for row in normalized_health:
            if (not any(row["actor_id"] == a["actor_id"] and row["identity"] == a["identity"] for a in assignments)
                    or row["begin_ns"] < begin or row["end_ns"] > end):
                raise ValueError("health outside plan interval or unknown actor lifetime")
        coverage = join_request({"begin_ns": begin, "end_ns": end}, assignments, intervals, normalized_health, [])
        gaps.extend(g for g in coverage["gaps"] if g["reason"] == "health-coverage-missing")
        for request in requests:
            if (any(type(request.get(k)) is not int for k in ("begin_ns", "end_ns"))
                    or not begin <= request["begin_ns"] < request["end_ns"] <= end):
                raise ValueError("request outside plan interval")
            actor_ids = request.get("actor_ids")
            if (not isinstance(actor_ids, list) or not actor_ids or len(set(actor_ids)) != len(actor_ids)
                    or any(actor_id not in [a["actor_id"] for a in assignments] for actor_id in actor_ids)):
                raise ValueError("request requires declared actor_ids")
            # The plan is the row's complete thread roster. Request input may
            # not narrow it and thereby hide a helper's missing CPU/health or
            # another generator's migration. No role/group inference from names.
            if set(actor_ids) != {a["actor_id"] for a in assignments}:
                raise ValueError("request requires the complete declared actor roster")
            request_joins.append(join_request(request, assignments, intervals, normalized_health, gaps))
    for filename, rows in (("cpu-intervals.jsonl", intervals), ("health-intervals.jsonl", normalized_health),
                           ("creator-joins.jsonl", creators), ("gaps.jsonl", gaps),
                           ("request-joins.jsonl", request_joins)):
        with JournalContext(out / filename) as journal:
            for row in rows:
                journal.put(row)
    return {"cpu": intervals, "health": normalized_health, "creators": creators, "gaps": gaps,
            "requests": request_joins}
