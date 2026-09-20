"""Offline, conservative MONOTONIC joins; observations are not health evidence."""
import re
from copy import deepcopy
from dataclasses import dataclass
from validation import Component, CpuObservation, HealthInterval, Request, Status, validate_requests


BRACKETED, UNCOVERED, CONTRADICTED, AMBIGUOUS = "bracketed", "uncovered", "contradicted", "ambiguous"

DERIVED_ONLY = ("sched:sched_switch", "sched:sched_wakeup", "sched:sched_wakeup_new",
                "sched:sched_process_fork", "sched:sched_process_exit",
                "sched:sched_process_exec")


def payload(event):
    """The `name=value` text to read a record's payload from.

    `capture.trace_fields`' rule, applied on the offline side. For the events
    read here the payload is the derived text or nothing: their renderings
    lead with a comm or filename the observed process chose, so reading the
    rendering directly would let that field shadow the declared one after it.
    A record `capture.parse_event` could not derive therefore yields nothing.
    That is only fail-closed where a missing field costs something, and only
    the switch chain's per-CPU report qualifies. Five consumers read a missing
    field as "nothing happened", which is favourable: the lifetime barrier
    scan, the newborn scan, the off-CPU transition map that drives migration,
    the fork-descendant `actor_tids` propagation that raises
    `unplanned-actor-thread`, and the wakeup scan. So `cpu_intervals` reports
    any such record as `underivable-rendering` rather than letting its absence
    mean nothing -- wherever and on whatever CPU it sits, since none of those
    five is bounded by either.
    """
    derived = event.get("canonical_fields")
    if derived:
        return derived
    return "" if event.get("event") in DERIVED_ONLY else event["fields"]


def field(event, name):
    """One declared payload value, or None when the record does not carry it."""
    match = re.search(r"\b" + name + r"=(-?\d+)\b", payload(event))
    return int(match[1]) if match else None


def ref(row):
    return row.get("source_ref", {"file": "script.stdout", "line": row.get("source_line")})


def gap(reason, begin, end, **details):
    return {"kind": "gap", "reason": reason, "begin_ns": begin, "end_ns": end, **details}


class Lifetimes:
    """Only bracketed procfs lifetimes; never convert fork ns into start ticks.

    A fork/exit/exec inside a bracket retracts it. Reuse, absent procfs-view
    identity and observation races remain unresolved rather than guessed.

    Sampling is polled, so an unbracketed span is the ordinary case outside a
    declared row, not a defect by itself. `classify` and `contradictions`
    keep that apart from a denial; `resolve` answers only the admitting
    question and is what the CPU and creator joins still read.
    """
    def __init__(self, observations, events):
        self.observations = observations
        self.events = events
        self.groups = {}
        for row in observations:
            if row.get("kind") != "task-observation" or not row.get("identity_consistent"):
                continue
            identity = {"boot_id": row.get("boot_id"), "procfs_ns": row.get("procfs_ns"),
                        "tgid": row["pid"], "tid": row["tid"], "start_ticks": row["start_ticks"]}
            if any(value is None for value in identity.values()):
                continue
            key = repr(sorted(identity.items()))
            self.groups.setdefault(key, (identity, []))[1].append(row)
        for identity, rows in self.groups.values():
            rows.sort(key=lambda row: row["before"]["monotonic_ns"])

    def _barriers(self, tid, lo, hi):
        """fork/exit/exec records naming this TID in [lo, hi], bounds included."""
        return [e for e in self.events if lo <= e["monotonic_ns"] <= hi and (
            (e["event"] == "sched:sched_process_fork" and field(e, "child_pid") == tid) or
            (e["event"] in ("sched:sched_process_exit", "sched:sched_process_exec") and
             (field(e, "pid") == tid or field(e, "old_pid") == tid)))]

    def _observed(self, tid, lo, hi):
        return [r for r in self.observations
                if r.get("kind") == "task-observation" and r.get("tid") == tid
                and r["before"]["monotonic_ns"] <= hi and r["after"]["monotonic_ns"] >= lo]

    def _differs(self, row, identity):
        """A different start tick, boot, procfs view or thread group: one question."""
        return (row.get("start_ticks") != identity["start_ticks"]
                or row.get("boot_id") != identity["boot_id"]
                or row.get("procfs_ns") != identity["procfs_ns"]
                or row.get("pid") != identity["tgid"])

    def _states_identity(self, row):
        """A read that both succeeded and carries every field a comparison needs.

        `capture.observe` sets `identity_consistent` from the stat double-read
        alone, and leaves `boot_id`/`procfs_ns` unset when the procfs view
        read raised, so a row can be "consistent" and still not say which
        task it saw. `__init__` already refuses to build an identity out of
        one; it cannot name another task either.
        """
        return bool(row.get("identity_consistent")) and all(
            row.get(key) is not None for key in ("boot_id", "procfs_ns", "pid", "start_ticks"))

    def _breaks_bracket(self, tid, identity, lo, hi):
        """Inside a bracket: anything not demonstrably this identity.

        An unreadable instant counts here. What the bracket asserts is that
        nothing changed between its ends, and an observation that could not
        be read completely cannot rule a change out.
        """
        return [r for r in self._observed(tid, lo, hi)
                if not self._states_identity(r) or self._differs(r, identity)]

    def _names_another_task(self, tid, identity, lo, hi):
        """Anywhere: a complete read that saw a different task.

        An unreadable instant is deliberately absent from this one. Outside a
        bracket there is no assertion for it to undermine, so treating it as
        a denial would let one failed procfs read anywhere in a capture
        retract a row it says nothing about.
        """
        return [r for r in self._observed(tid, lo, hi)
                if self._states_identity(r) and self._differs(r, identity)]

    def _denial_rows(self, tid, identity, lo, hi):
        """Everything defeating this identity's bracket, as reportable findings.

        An unreadable instant is named apart from a read that succeeded and
        pointed elsewhere: both defeat the bracket, but only the second is
        positive evidence of another task, and a caller reporting the cause
        must not call one the other.

        Each finding carries the `identity` whose bracket it defeated. A TID
        can be claimed by more than one identity, and a denial against one of
        them is not evidence against another; a caller asking about a
        particular identity must be able to tell which of its findings are
        about the task it asked about.
        """
        found = [{"reason": "lifetime-barrier", "event": event["event"], "identity": identity,
                  "at_ns": event["monotonic_ns"], "source_refs": [ref(event)]}
                 for event in self._barriers(tid, lo, hi)]
        found.extend({"reason": "conflicting-task-observation" if self._states_identity(row)
                      else "unreadable-task-observation", "identity": identity,
                      "at_ns": row["before"]["monotonic_ns"], "source_refs": [ref(row)]}
                     for row in self._breaks_bracket(tid, identity, lo, hi))
        return found

    def classify(self, tid, begin, end):
        """Separate absent external evidence from evidence that says no.

        Returns `status, identity, source refs, denials`. `UNCOVERED` means
        no observation pair brackets the interval: nothing was looked at, and
        whether that is a defect is the caller's coverage domain to decide
        (ADR-0026). `CONTRADICTED` means no identity survived undenied inside
        its own bracket. `AMBIGUOUS` means more than one did, which is not a
        denial at all and must not be reported as one -- it is a separate
        status precisely so a caller cannot tell them apart by whether the
        denial list happens to be empty, which an unrelated third identity's
        denial would make wrong. Only `BRACKETED` may admit a claim.

        `denials` carries every finding recorded against any identity
        claiming the TID, each tagged with the identity whose bracket it
        defeated, on every exit -- including the successful one, where the
        caller may have asked about an identity other than the one admitted.
        It is empty whenever nothing denied anything, which says nothing on
        its own about which status was returned. `resolve` collapsed all of this into one null
        answer, so a caller could not relax a domain without also discarding
        the denials, nor report a cause without guessing at it.

        One denied identity alongside exactly one clean one still admits the
        clean one. That is the original behaviour and is kept deliberately:
        a denial reported for an identity the TID is not resolving to is a
        statement about a different task, and `resolve` must not change.
        """
        candidates, denials = [], []
        for identity, rows in self.groups.values():
            if identity["tid"] != tid:
                continue
            left = [r for r in rows if r["after"]["monotonic_ns"] <= begin]
            right = [r for r in rows if r["before"]["monotonic_ns"] >= end]
            if not left or not right:
                continue
            a, b = left[-1], right[0]
            lo, hi = a["after"]["monotonic_ns"], b["before"]["monotonic_ns"]
            denied = self._denial_rows(tid, identity, lo, hi)
            if denied:
                denials.extend(denied)
                continue
            candidates.append((identity, [ref(a), ref(b)]))
        # `denials` rides every exit, not just the all-denied one. A caller
        # asking about one identity may be looking at a `BRACKETED` answer
        # naming a different one, or at an ambiguity, and in both cases the
        # findings recorded against the identity it asked about are the
        # evidence it needs; dropping them here loses the only record of a
        # denial that exists.
        if len(candidates) == 1:
            return BRACKETED, candidates[0][0], candidates[0][1], denials
        # More than one clean bracket is `AMBIGUOUS`: the TID is contested,
        # not disowned, and nothing external denied anything.
        #
        # No observation `capture.observe` can write reaches this. A window
        # runs from its left row's `after` to its right row's `before`, and
        # both windows must contain [begin, end], so the one whose left row
        # is earlier contains the other's left row -- which then disagrees
        # with it and denies it. That argument needs `before <= after` within
        # a row, which the sampler gives by writing `before` first on a
        # monotonic clock but nothing here validates: a forged row with the
        # two swapped reaches this branch. Kept regardless, because it is the
        # fail-closed answer -- falling through would silently admit
        # `candidates[0]`, the one outcome nothing else here allows.
        if candidates:
            return AMBIGUOUS, None, [], denials
        return (CONTRADICTED if denials else UNCOVERED), None, [], denials

    def resolve(self, tid, begin, end):
        identity, refs = None, []
        status, resolved, sources, _ = self.classify(tid, begin, end)
        if status == BRACKETED:
            identity, refs = resolved, sources
        return identity, refs

    def contradictions(self, tid, identity, begin, end):
        """External evidence denying one continuous task across [begin, end].

        This needs no bracket, so it answers for spans the collector never
        bracketed. That is what lets evidence outside a declared coverage
        domain retract a claim without being able to admit one. Absence
        returns nothing: not having watched a thread is not a denial.
        """
        found = [{"reason": "lifetime-barrier", "event": e["event"],
                  "at_ns": e["monotonic_ns"], "source_refs": [ref(e)]}
                 for e in self._barriers(tid, begin, end)]
        found.extend({"reason": "conflicting-task-observation",
                      "at_ns": r["before"]["monotonic_ns"], "source_refs": [ref(r)]}
                     for r in self._names_another_task(tid, identity, begin, end))
        return found


@dataclass(frozen=True)
class IncarnationCoverage:
    """Derived external applicability, not an arming amendment or A7 admission.

    Domains contain {begin_ns, end_ns, source_refs}. Empty domains do not
    discharge the logical component's full-row obligation: gaps retain it.
    """
    plan: dict
    assignments: list
    components: list
    thread_domains: dict
    incarnation_domains: dict
    gaps: list

    def thread_intersections(self, thread_id, begin, end):
        """The actual-thread obligation inside a request, never health extent."""
        return _intersections(self.thread_domains[thread_id], begin, end)

    def request_kinds(self):
        components = {c['component_id']: c['component'] for c in self.components}
        threads = {a['thread_id']: components[a['component_id']] for a in self.assignments}
        return components, threads

    def check_request(self, request, *, required=False):
        """Requests may name the armed or expanded roster, never a subset."""
        if not self.plan['begin_ns'] <= request['begin_ns'] < request['end_ns'] <= self.plan['end_ns']:
            raise ValueError('request outside immutable coverage row')
        accepted = {
            'thread_ids': [{a['thread_id'] for a in self.plan['assignments']},
                           {a['thread_id'] for a in self.assignments}],
            'component_ids': [{c['component_id'] for c in self.components}],
        }
        for key, rosters in accepted.items():
            if key not in request and not required:
                continue
            named = request.get(key)
            if (not isinstance(named, list) or not named or len(named) != len(set(named)) or
                    set(named) not in rosters):
                raise ValueError('request cannot narrow the complete declared roster: ' + key)

    def check_plan(self, plan):
        if self.plan != plan:
            raise ValueError("incarnation coverage belongs to another immutable plan")

    def check_health(self, rows):
        """Require exact actual producer and uniquely owned admitted extents."""
        by_thread = {a["thread_id"]: a for a in self.assignments}
        by_component = {c["component_id"]: c for c in self.components}
        for row in rows:
            a = by_thread.get(row["thread_id"])
            c = by_component.get(row["component_id"])
            if (a is None or c is None or row["component"] != c["component"]
                    or row["actor_id"] != a["actor_id"] or row["identity"] != a["identity"]
                    or row["component_id"] != a["component_id"]
                    or not self.plan["begin_ns"] <= row["begin_ns"] < row["end_ns"] <= self.plan["end_ns"]):
                raise ValueError("health outside exact incarnation actor/thread/identity")
            domains = self.incarnation_domains.get(a["actor_id"])
            if domains is None:
                if c["actor_id"] != a["actor_id"]:
                    raise ValueError("health actor differs from immutable component")
            elif sum(hi - lo for lo, hi in _intersections(domains, row["begin_ns"], row["end_ns"])) != row["end_ns"] - row["begin_ns"]:
                raise ValueError("health outside unique incarnation ownership domain")

    def check_rosters(self, assignments, components=None):
        if assignments != self.assignments and assignments != self.plan["assignments"]:
            raise ValueError("incarnation coverage requires the complete thread roster")
        if components is not None and components != self.components:
            raise ValueError("incarnation coverage requires the complete component roster")


def _append_span(spans, begin, end, refs):
    if spans and spans[-1]["end_ns"] == begin:
        spans[-1]["end_ns"] = end
        spans[-1]["source_refs"].extend(r for r in refs if r not in spans[-1]["source_refs"])
    else:
        spans.append({"begin_ns": begin, "end_ns": end, "source_refs": list(refs)})


def _intersections(domains, begin, end):
    return [(max(begin, d["begin_ns"]), min(end, d["end_ns"])) for d in domains
            if d["begin_ns"] < end and d["end_ns"] > begin]


def resolve_incarnation_coverage(plan, candidates, lifetimes, transport_ok):
    """Resolve ledger-bound candidates using external brackets, never health.

    The caller authenticates registration/ledger provenance. not_before_ns is
    that external ownership floor, not a guessed birth/death. not_after_ns
    defaults to row end; only an external process-exit observation may supply
    an earlier upper bound, with its reference in source_refs. Missing brackets
    never relinquish possible ownership. binding_established=False retains
    possible ownership but admits no evidence, and the key is **required** on
    every candidate that is not the component's armed original: a replacement's
    binding is externally observed provenance, and §2 makes a missing
    provenance field unestablished rather than clean, so its absence is a
    caller defect rather than a default. Only the original may omit it, because
    its ownership comes from arming and there is no separate startup proof to
    observe. established_ns defaults to the registration floor; a later external establishment only admits contribution
    from that later instant, without delaying possible-ownership ambiguity.
    Original proxy
    candidates must repeat the armed assignments with the row-begin floor.
    Nonreplacement components retain their unchanged whole-row obligations.
    """
    from joins import validate_plan
    validate_plan(plan)
    if type(transport_ok) is not bool:
        raise ValueError("explicit transport verdict required")
    candidates = deepcopy(list(candidates))
    begin, end = plan["begin_ns"], plan["end_ns"]
    components = {c["component_id"]: c for c in plan["components"]}
    grouped = {}
    for candidate in candidates:
        component = components.get(candidate.get("component_id"))
        if (component is None or component["component"] != "proxy"
                or not candidate.get("actor_id") or not candidate.get("assignments")
                or type(candidate.get("not_before_ns")) is not int
                or candidate["not_before_ns"] < 0
                or type(candidate.get("binding_established", True)) is not bool
                or ("binding_established" not in candidate
                    and candidate.get("actor_id") != component["actor_id"])
                or type(candidate.get("established_ns", candidate["not_before_ns"])) is not int
                or candidate.get("established_ns", candidate["not_before_ns"]) < 0
                or type(candidate.get("not_after_ns", end)) is not int
                or ("not_after_ns" in candidate and candidate["not_after_ns"] < candidate["not_before_ns"])
                or not isinstance(candidate.get("source_refs"), list) or not candidate["source_refs"]
                or any(not isinstance(r, dict) or not r for r in candidate["source_refs"])
                or any(candidate.get(k, "proxy") != "proxy" for k in ("role", "component"))):
            raise ValueError("invalid predeclared proxy incarnation candidate")
        grouped.setdefault(component["component_id"], []).append(candidate)
    assignments = deepcopy([a for a in plan["assignments"] if a["component_id"] not in grouped])
    actors = {a["actor_id"] for a in assignments}
    threads = {a["thread_id"] for a in assignments}
    identities = [a["identity"] for a in assignments]
    for component_id, entries in grouped.items():
        component = components[component_id]
        original = [a for a in plan["assignments"] if a["component_id"] == component_id]
        originals = [c for c in entries if c["actor_id"] == component["actor_id"]]
        if (len(originals) != 1 or originals[0]["assignments"] != original
                or originals[0]["not_before_ns"] != begin):
            raise ValueError("original candidate must preserve armed assignments and row floor")
        cpu_sets = {tuple(sorted(a["cpus"])) for a in original}
        if len(cpu_sets) != 1:
            raise ValueError("proxy incarnation requires one immutable CPU assignment")
        for candidate in entries:
            if candidate["actor_id"] in actors:
                raise ValueError("duplicate incarnation actor")
            actors.add(candidate["actor_id"])
            for a in candidate["assignments"]:
                identity = a.get("identity")
                if (not a.get("thread_id") or a["thread_id"] in threads
                        or a.get("actor_id") != candidate["actor_id"]
                        or a.get("component_id") != component_id
                        or not isinstance(identity, dict)
                        or identity.keys() != {"boot_id", "procfs_ns", "tgid", "tid", "start_ticks"}
                        or any(v is None for v in identity.values()) or identity in identities
                        or not isinstance(a.get("cpus"), list)
                        or any(type(cpu) is not int or cpu < 0 for cpu in a["cpus"])
                        or tuple(sorted(a["cpus"])) not in cpu_sets
                        or any(a.get(k, "proxy") != "proxy" for k in ("role", "component"))):
                    raise ValueError("candidate thread/identity/CPU disagrees with immutable component")
                threads.add(a["thread_id"])
                identities.append(identity)
                assignments.append(a)
    domains = {a["thread_id"]: [] for a in assignments}
    unique = {c["actor_id"]: [] for c in candidates}
    gaps = []
    for a in assignments:
        if a["component_id"] not in grouped:
            domains[a["thread_id"]] = [{"begin_ns": begin, "end_ns": end, "source_refs": []}]
    syntax_ok = not any(e["event"] in DERIVED_ONLY and not payload(e) for e in lifetimes.events)
    for component_id, entries in grouped.items():
        tids = {a["identity"]["tid"] for c in entries for a in c["assignments"]}
        cuts = {begin, end}
        sources = [r for c in entries for r in c["source_refs"]]
        for c in entries:
            cuts.add(max(begin, min(end, c["not_before_ns"])))
            cuts.add(max(begin, min(end, c.get("not_after_ns", end))))
            cuts.add(max(begin, min(end, c.get("established_ns", c["not_before_ns"]))))
        for row in lifetimes.observations:
            if row.get("kind") == "task-observation" and row.get("tid") in tids:
                cuts.update(max(begin, min(end, row[k]["monotonic_ns"])) for k in ("before", "after"))
        for event in lifetimes.events:
            if event["event"] in DERIVED_ONLY[3:]:
                cuts.add(max(begin, min(end, event["monotonic_ns"])))
        ordered = sorted(cuts)
        for lo, hi in zip(ordered, ordered[1:]):
            owners, refs = [], list(sources)
            possible = [c for c in entries if c["not_before_ns"] <= lo
                        and hi <= c.get("not_after_ns", end)]
            for c in entries:
                resolved = []
                for a in c["assignments"]:
                    status, identity, observed_refs, denials = lifetimes.classify(a["identity"]["tid"], lo, hi)
                    refs.extend(observed_refs)
                    refs.extend(r for d in denials for r in d["source_refs"])
                    admitted = (transport_ok and c.get("binding_established", True)
                                and c in possible and lo >= c.get("established_ns", c["not_before_ns"])
                                and status == BRACKETED and identity == a["identity"]
                                and syntax_ok)
                    resolved.append(admitted)
                    if admitted:
                        _append_span(domains[a["thread_id"]], lo, hi, c["source_refs"] + observed_refs)
                if all(resolved):
                    owners.append(c)
            if len(possible) == 1 and len(owners) == 1:
                _append_span(unique[owners[0]["actor_id"]], lo, hi, refs)
            else:
                reason = "incarnation-ownership-ambiguous" if len(possible) > 1 else "incarnation-applicability-unestablished"
                if gaps and gaps[-1]["reason"] == reason and gaps[-1]["component_id"] == component_id and gaps[-1]["end_ns"] == lo:
                    gaps[-1]["end_ns"] = hi
                    gaps[-1]["source_refs"].extend(r for r in refs if r not in gaps[-1]["source_refs"])
                else:
                    gaps.append(gap(reason, lo, hi, component_id=component_id, source_refs=refs))
    return IncarnationCoverage(deepcopy(plan), assignments, deepcopy(plan["components"]), domains, unique, gaps)


def cpu_intervals(events, lifetimes, assignments, begin, end, transport_ok=True, boundaries=None,
                  coverage=None):
    if coverage is None:
        return _cpu_intervals(events, lifetimes, assignments, begin, end, transport_ok, boundaries)
    coverage.check_rosters(assignments)
    if (begin, end) != (coverage.plan["begin_ns"], coverage.plan["end_ns"]):
        raise ValueError("CPU coverage must use the immutable row")
    assignments = coverage.assignments
    if not coverage.incarnation_domains:
        return _cpu_intervals(events, lifetimes, assignments, begin, end, transport_ok, boundaries)
    # Keep global inventory, malformed transport and migration findings. Only
    # coverage shortfalls move to actual-thread domains; birth/death are not
    # coverage endpoints and no scheduling state is invented at either edge.
    _, audit = _cpu_intervals(events, lifetimes, assignments, begin, end, transport_ok, boundaries)
    local_reasons = {"actor-scheduling-state-uncovered", "initial-cpu-state-missing",
                     "final-switch-out-missing", "unresolved-lifetime", "newborn-coverage-unresolved",
                     "row-cpu-violation"}
    gaps = [g for g in audit if g["reason"] not in local_reasons] + list(coverage.gaps)
    intervals = []
    for assignment in assignments:
        for domain in coverage.thread_domains[assignment["thread_id"]]:
            rows, missing = _cpu_intervals(events, lifetimes, assignments,
                                          domain["begin_ns"], domain["end_ns"], transport_ok,
                                          boundaries, domain_bound=assignment["actor_id"] in coverage.incarnation_domains)
            intervals.extend({**r, "source_refs": r["source_refs"] + domain["source_refs"]}
                             for r in rows if r["identity"] == assignment["identity"])
            gaps.extend(g for g in missing if g["reason"] in {"actor-scheduling-state-uncovered", "unresolved-lifetime", "row-cpu-violation"}
                        and relevant_gap(g, [assignment], rows))
    intervals.sort(key=lambda r: r["begin_ns"])
    return intervals, gaps


def _cpu_intervals(events, lifetimes, assignments, begin, end, transport_ok=True, boundaries=None,
                   domain_bound=False):
    """Preserve each CPU's raw order, including equal timestamp switches.

    Payload prev_pid/next_pid are TIDs, unrelated to the emitting task's TGID.
    Exit is not switch-out. Cross-CPU overlaps/ties remain explicit ambiguity.
    """
    def resolve(tid, start, stop):
        if not domain_bound:
            return lifetimes.resolve(tid, start, stop)
        identity, sources = lifetimes.resolve(tid, max(begin, start), min(end, stop))
        # Clipping the obligation cannot erase the causal scheduler pair. A
        # switch before exec/exit/reuse cannot supply a replacement switch-in
        # (nor a putative sleep) merely because its visible tail is bracketed.
        if identity is not None and lifetimes.contradictions(tid, identity, start, stop):
            return None, []
        return identity, sources

    intervals, gaps = [], []
    observed_cpus = {e["cpu"] for e in events}
    if boundaries:
        for boundary in boundaries:
            for item in boundary.strip().split(","):
                parts = item.split("-")
                if not all(p.isdigit() for p in parts) or len(parts) > 2:
                    gaps.append(gap("cpu-boundary-malformed", begin, end))
                    continue
                low, high = int(parts[0]), int(parts[-1])
                if low > high or high > 1048576:
                    gaps.append(gap("cpu-boundary-malformed", begin, end))
                    continue
                observed_cpus.update(range(low, high + 1))
    cpus = sorted(observed_cpus)
    if not transport_ok:
        gaps.append(gap("transport-loss-or-incomplete", begin, end))
    if not cpus:
        gaps.append(gap("scheduler-cpus-unobserved", begin, end))
    if boundaries is None or boundaries[0] != boundaries[1]:
        gaps.append(gap("cpu-hotplug-or-boundaries-missing", begin, end))
    for cpu in cpus:
        current = None
        initial_end = end
        last_time = None
        for event in (e for e in events if e["cpu"] == cpu and e["event"] == "sched:sched_switch"):
            at = event["monotonic_ns"]
            prev, nxt = field(event, "prev_pid"), field(event, "next_pid")
            if last_time is not None and at < last_time:
                gaps.append(gap("same-cpu-order-regression", begin, end, cpu=cpu, source_refs=[ref(event)]))
                current = None
            if prev is None or nxt is None:
                gaps.append(gap("malformed-switch", begin, end, cpu=cpu, source_refs=[ref(event)]))
                current = None
                continue
            if initial_end == end and begin <= at < end:
                initial_end = at
            if current is not None:
                tid, start, source = current
                lo, hi = max(begin, start), min(end, at)
                if lo < hi:
                    if tid == prev and start <= begin:
                        initial_end = begin
                    if tid != prev:
                        gaps.append(gap("switch-state-discontinuity", lo, hi, cpu=cpu, source_refs=[source, ref(event)]))
                    elif tid != 0:
                        identity, refs = resolve(tid, start, at)
                        assignment = next((a for a in assignments if a["identity"] == identity), None) if identity else None
                        intervals.append({"kind": "cpu-interval", "begin_ns": lo, "end_ns": hi,
                                          "cpu": cpu, "state": "running", "tid": tid, "identity": identity,
                                          "thread_id": assignment["thread_id"] if assignment else None,
                                          "outside_assignment": cpu not in assignment["cpus"] if assignment else None,
                                          "source_refs": [source, ref(event), *refs]})
                        if identity is None and any(a["identity"]["tid"] == tid for a in assignments):
                            gaps.append(gap("unresolved-lifetime", lo, hi, cpu=cpu, tid=tid,
                                            source_refs=[source, ref(event)]))
            current = (nxt, at, ref(event))
            last_time = at
        # No arming/initial state is manufactured from the first switch-out.
        if initial_end > begin:
            gaps.append(gap("initial-cpu-state-missing", begin, initial_end, cpu=cpu))
        if current and current[1] < end:
            gaps.append(gap("final-switch-out-missing", max(begin, current[1]), end, cpu=cpu,
                            tid=current[0], source_refs=[current[2]]))
    for event in events:
        if (event["event"] == "sched:sched_process_fork" and begin <= event["monotonic_ns"] < end
                and any(a["identity"]["tid"] == field(event, "child_pid") for a in assignments)):
            gaps.append(gap("newborn-coverage-unresolved", event["monotonic_ns"], end,
                            tid=field(event, "child_pid"), source_refs=[ref(event)]))
    # Reconstruct off-CPU time from observed transitions, never from absence
    # alone. Include events outside the row: they are the required brackets.
    transitions = {}
    for event in events:
        if event["event"] != "sched:sched_switch":
            continue
        for name, kind in (("prev_pid", "out"), ("next_pid", "in")):
            tid = field(event, name)
            if tid not in (None, 0):
                transitions.setdefault(tid, []).append((event["monotonic_ns"], kind, event))
    for tid, stream in transitions.items():
        stream.sort(key=lambda x: x[0])  # stable same-CPU input order
        inconsistent = False
        # Even an unbracketed running endpoint is positive evidence of an
        # outside-assignment CPU. Lack of an interval cannot erase it.
        last_cpu = {}
        for at, kind, event in stream:
            identity, refs = lifetimes.resolve(tid, at, at)
            assignment = next((a for a in assignments if a["identity"] == identity), None)
            if assignment is not None:
                key = assignment["thread_id"]
                migrated = key in last_cpu and last_cpu[key] != event["cpu"]
                if begin <= at < end and (event["cpu"] not in assignment["cpus"] or migrated):
                    gaps.append(gap("row-cpu-violation", begin, end, identity=identity,
                                    cpu=event["cpu"], migration=migrated,
                                    source_refs=[ref(event), *refs]))
                last_cpu[key] = event["cpu"]
        for left, right in zip(stream, stream[1:]):
            if left[1] == right[1] or (left[0] == right[0] and left[2]["cpu"] != right[2]["cpu"]):
                inconsistent = True
                gaps.append(gap("ambiguous-switch-stream", begin, end, tid=tid,
                                source_refs=[ref(left[2]), ref(right[2])]))
        if inconsistent or not transport_ok:
            continue
        for left, right in zip(stream, stream[1:]):
            start, kind, out = left
            stop, next_kind, incoming = right
            lo, hi = max(begin, start), min(end, stop)
            if kind != "out" or next_kind != "in" or lo >= hi:
                continue
            identity, refs = resolve(tid, start, stop)
            if identity is None:
                continue
            # A broken CPU stream could hide execution during the putative sleep.
            if any(g["reason"] in ("same-cpu-order-regression", "malformed-switch",
                                    "switch-state-discontinuity")
                   and relevant_gap(g, assignments, intervals)
                   and g["begin_ns"] < hi and g["end_ns"] > lo for g in gaps):
                continue
            assignment = next((a for a in assignments if a["identity"] == identity), None)
            match = re.search(r"\bprev_state=([^\s]+)", payload(out))
            prev_state = match[1] if match else None
            state = ("runnable" if prev_state in ("R", "R+", "0") else
                     "sleeping" if prev_state in ("S", "D", "I", "1", "2", "1026") else "non-running")
            wakeups = sorted((e for e in events if e["event"] in
                              ("sched:sched_wakeup", "sched:sched_wakeup_new")
                              and field(e, "pid") == tid and start < e["monotonic_ns"] < stop),
                             key=lambda e: e["monotonic_ns"])
            cuts = [(start, state, [])]
            if wakeups:
                cuts.append((wakeups[0]["monotonic_ns"], "runnable", [ref(e) for e in wakeups]))
            for index, (at, state, wake_refs) in enumerate(cuts):
                until = cuts[index + 1][0] if index + 1 < len(cuts) else stop
                a, b = max(begin, at), min(end, until)
                if a < b:
                    intervals.append({"kind": "cpu-interval", "begin_ns": a, "end_ns": b,
                                      "cpu": None, "state": state, "prev_state": prev_state,
                                      "tid": tid, "identity": identity,
                                      "thread_id": assignment["thread_id"] if assignment else None,
                                      "outside_assignment": False if assignment else None,
                                      "source_refs": [ref(out), ref(incoming), *refs, *wake_refs]})
    # Observed peers of an actor process and fork descendants require their own
    # planned lifetime. They must not disappear merely because resolution fails.
    actor_tids = {a["identity"]["tid"]: a["thread_id"] for a in assignments}
    for actor in assignments:
        actor_tids.setdefault(actor["identity"]["tgid"], actor["thread_id"])
    # Inventory includes the capture's lead/tail proc brackets: an unresolved
    # helper must not disappear merely because it has no full-row lifetime.
    # Each observed task of a declared process must match the *entire* identity,
    # not only its numeric TID/start tick. Raced/missing identity is not a match.
    for row in lifetimes.observations:
        if row.get("kind") != "task-observation":
            continue
        observed = {"boot_id": row.get("boot_id"), "procfs_ns": row.get("procfs_ns"),
                    "tgid": row.get("pid"), "tid": row.get("tid"),
                    "start_ticks": row.get("start_ticks")}
        for actor in assignments:
            identity = actor["identity"]
            if (row.get("pid") == identity["tgid"]
                    and (not row.get("identity_consistent")
                         or not any(a["identity"] == observed for a in assignments))):
                gaps.append(gap("unplanned-actor-thread", begin, end, thread_id=actor["thread_id"],
                                observed_tid=row.get("tid"), source_refs=[ref(row)]))
    for event in sorted(events, key=lambda e: e["monotonic_ns"]):
        # Gated on neither the measurement window nor a CPU, because none of
        # the five consumers this protects is. The lifetime barrier scan spans
        # the whole procfs bracket, which extends past both ends of the window;
        # the newborn scan and the fork-descendant `actor_tids` propagation
        # have no lower bound; the wakeup scan follows switch pairs that
        # straddle `begin`; and the off-CPU transition map is built from
        # switches on every CPU, so it drives migration and `row-cpu-violation`
        # from records the per-CPU `malformed-switch` cannot speak for --
        # `relevant_gap` drops that one whenever its CPU is outside the row's
        # assignment, which is exactly where a suppressed migration would hide.
        # Suppressing a payload is fail-closed only where a missing field costs
        # something, and in each of these a missing field reads as "nothing
        # happened", which is favourable.
        if event["event"] in DERIVED_ONLY and not payload(event):
            gaps.append(gap("underivable-rendering", begin, end,
                            event=event["event"], at_ns=event["monotonic_ns"],
                            source_refs=[ref(event)]))
        if begin <= event["monotonic_ns"] < end:
            if event.get("unresolved_identity") and event.get("pid") is None:
                # Neither thread nor process resolved: the record cannot even
                # be placed inside or outside a planned actor, so it is
                # reported for the whole window rather than passed over
                # because it happens to match nothing.
                gaps.append(gap("unresolved-record-identity", begin, end, source_refs=[ref(event)]))
            for actor in assignments:
                if event.get("pid") != actor["identity"]["tgid"]:
                    continue
                if event.get("tid") in (None, 0):
                    # A record inside a planned actor's process whose thread
                    # perf could not resolve. Whether it belongs to a declared
                    # thread is exactly what cannot be decided, so the absence
                    # is reported rather than passed over.
                    if event.get("unresolved_identity"):
                        gaps.append(gap("unresolved-record-identity", begin, end,
                                        thread_id=actor["thread_id"], source_refs=[ref(event)]))
                    continue
                if not any(a["identity"]["tgid"] == event["pid"]
                           and a["identity"]["tid"] == event["tid"] for a in assignments):
                    gaps.append(gap("unplanned-actor-thread", begin, end, thread_id=actor["thread_id"],
                                    observed_tid=event["tid"], source_refs=[ref(event)]))
        if event["event"] == "sched:sched_process_fork" and event["monotonic_ns"] < end:
            parent, child = field(event, "parent_pid"), field(event, "child_pid")
            if parent in actor_tids and child not in actor_tids:
                actor_tids[child] = actor_tids[parent]
                gaps.append(gap("unplanned-actor-thread", begin, end, thread_id=actor_tids[parent],
                                observed_tid=child, source_refs=[ref(event)]))
    by_identity = {}
    for row in intervals:
        if row["identity"] and row["cpu"] is not None:
            by_identity.setdefault(repr(sorted(row["identity"].items())), []).append(row)
    for rows in by_identity.values():
        rows.sort(key=lambda r: r["begin_ns"])
        for left, right in zip(rows, rows[1:]):
            if left["cpu"] != right["cpu"]:
                right["migration"] = True
                if left["end_ns"] >= right["begin_ns"]:
                    gaps.append(gap("ambiguous-cross-cpu-order", left["begin_ns"], right["end_ns"],
                                    identity=right["identity"], source_refs=left["source_refs"] + right["source_refs"]))
    for assignment in assignments:
        cursor = begin
        for row in sorted((r for r in intervals if r["identity"] == assignment["identity"]),
                          key=lambda r: r["begin_ns"]):
            if row["begin_ns"] > cursor:
                gaps.append(gap("actor-scheduling-state-uncovered", cursor, row["begin_ns"],
                                thread_id=assignment["thread_id"], identity=assignment["identity"]))
            cursor = max(cursor, row["end_ns"])
        if cursor < end:
            gaps.append(gap("actor-scheduling-state-uncovered", cursor, end,
                            thread_id=assignment["thread_id"], identity=assignment["identity"]))
    # CPU-wide unknown idle/host state is not an actor coverage defect when
    # every relevant actor has an explicitly bounded scheduling timeline.
    uncovered = [g for g in gaps if g["reason"] == "actor-scheduling-state-uncovered"]
    gaps = [g for g in gaps if g["reason"] not in
            ("initial-cpu-state-missing", "final-switch-out-missing") or
            any(u["begin_ns"] < g["end_ns"] and u["end_ns"] > g["begin_ns"] for u in uncovered)]
    for row in intervals:
        if row.get("outside_assignment") or row.get("migration"):
            gaps.append(gap("row-cpu-violation", begin, end, identity=row["identity"],
                            source_refs=row["source_refs"]))
    intervals.sort(key=lambda r: r["begin_ns"])
    return intervals, [g for g in gaps if relevant_gap(g, assignments, intervals)]


def health_intervals(statements):
    """Adapter boundary, not a health producer or source authenticator.

    Each statement explicitly covers an interval, names the **component** it
    speaks for and the actor thread and source behind it, and retains progress
    begin/end, deadline and counter observations. Heartbeats/liveness have no
    translation to healthy here.

    A `healthy` statement must also carry the raw span of the two publications
    it was derived from, and that **raw** end must fall at or before the
    deadline it names. Testing the admitted extent instead would let an
    interval whose producer went silent across the row boundary read as
    punctual once clipping had cut it short -- earning a positive claim by
    having said nothing, which is the favourable reading pointed the other way.
    Both decoders already judge punctuality on the raw pair; this is the
    adapter refusing a statement that does not.
    """
    kinds = {item.value for item in Component}
    result = []
    for raw in statements:
        required = ("component_id", "component", "actor_id", "thread_id", "identity",
                    "begin_ns", "end_ns", "raw_begin_ns", "raw_end_ns", "source_refs", "state",
                    "progress_begin", "progress_end", "deadline_ns", "counters")
        if any(k not in raw for k in required) or not raw["source_refs"]:
            raise ValueError("health statement lacks source-backed interval fields")
        if raw["component"] not in kinds or not raw["component_id"]:
            raise ValueError("health statement names no declared component kind")
        if raw["state"] not in ("healthy", "unhealthy", "unknown") or raw["begin_ns"] >= raw["end_ns"]:
            raise ValueError("invalid health interval")
        if (any(type(raw[k]) is not int for k in ("raw_begin_ns", "raw_end_ns"))
                or raw["raw_begin_ns"] > raw["begin_ns"] or raw["raw_end_ns"] < raw["end_ns"]):
            raise ValueError("admitted extent must lie inside the observed publication pair")
        if not isinstance(raw["identity"], dict) or any(raw["identity"].get(k) is None for k in
                ("boot_id", "procfs_ns", "tgid", "tid", "start_ticks")):
            raise ValueError("health actor lifetime missing")
        if raw["state"] == "healthy" and (
                any(type(raw[k]) is not int for k in ("progress_begin", "progress_end", "deadline_ns"))
                or not isinstance(raw["counters"], dict) or not raw["counters"]
                or raw["raw_end_ns"] > raw["deadline_ns"]):
            raise ValueError("healthy statement requires observed progress/deadline/counters")
        result.append({**raw, "kind": "health-interval"})
    return result


def relevant_gap(item, actors, cpu, components=()):
    """Lifetime scope wins over numeric TIDs; transport loss has no scope.

    `actors` is the thread roster, so a thread-scoped gap is checked against
    it and a component-scoped one against the component roster. The two are
    separate populations and a gap belonging to neither is out of scope
    (ADR-0027).
    """
    if item.get("identity") is not None:
        return any(a["identity"] == item["identity"] for a in actors)
    if item.get("thread_id") is not None:
        return any(a["thread_id"] == item["thread_id"] for a in actors)
    if item.get("component_id") is not None:
        # With no component roster to check against, the question cannot be
        # decided, and an undecidable scope is kept rather than discarded: a
        # default that drops evidence is the wrong direction to fail in.
        return not components or any(c["component_id"] == item["component_id"] for c in components)
    if item.get("actor_id") is not None:
        return (any(a.get("actor_id") == item["actor_id"] for a in actors)
                or any(c.get("actor_id") == item["actor_id"] for c in components))
    if item.get("tid") not in (None, 0):
        return any(a["identity"]["tid"] == item["tid"] for a in actors)
    if item.get("cpu") is not None:
        relevant = {c for a in actors for c in a["cpus"]}
        relevant.update(r["cpu"] for r in cpu if any(r.get("identity") == a["identity"] for a in actors))
        return item["cpu"] in relevant
    return True


def join_request(request, threads, components, cpu, health, gaps, coverage=None):
    """Return every intersecting segment AND uncovered portions of full request.

    Two rosters, two obligations (ADR-0027). Every declared **actor thread**
    owes CPU coverage; every declared **component** owes health coverage. A
    component with several threads owes one health stream, and a thread never
    owes one of its own.

    Bounded off-CPU states cover scheduling only; they imply neither CPU
    assignment while running nor component health.
    """
    begin, end = request["begin_ns"], request["end_ns"]
    if coverage is not None:
        coverage.check_rosters(threads, components)
        coverage.check_health(health)
        coverage.check_request(request)
        threads = coverage.assignments
        gaps = list(gaps) + coverage.gaps
    if begin >= end:
        raise ValueError("invalid request interval")
    result = {"request": request, "threads": [], "components": [], "gaps": [g for g in gaps
              if relevant_gap(g, threads, cpu, components) and
              (g["begin_ns"] is None or g["end_ns"] is None or
              (g["begin_ns"] < end and g["end_ns"] > begin))]}

    def cover(rows, key, reason, domains=None, **scope):
        """Health owes the full request; CPU owes applicable intersections."""
        extents = [(begin, end)] if domains is None else _intersections(domains, begin, end)
        selected = []
        for start, stop in extents:
            matches = [r for r in rows if r.get(key[0]) == key[1]
                       and r["begin_ns"] < stop and r["end_ns"] > start]
            cursor = start
            for row in sorted(matches, key=lambda r: r["begin_ns"]):
                lo, hi = max(start, row["begin_ns"]), min(stop, row["end_ns"])
                if lo > cursor:
                    result["gaps"].append(gap(reason, cursor, lo, **scope))
                cursor = max(cursor, hi)
                selected.append(row if domains is None else {**row, "begin_ns": lo, "end_ns": hi})
            if cursor < stop:
                result["gaps"].append(gap(reason, cursor, stop, **scope))
        return selected

    # A thread-roster entry names its component and does not restate that
    # component's kind, so the kind on every `CpuObservation` below is looked
    # up here rather than read off the thread. `Request.threads` carries it
    # because the validation core matches on it; it is derived, not declared
    # twice.
    kinds = {c["component_id"]: c["component"] for c in components}
    for thread in threads:
        result["threads"].append({
            "thread_id": thread["thread_id"], "actor_id": thread["actor_id"],
            "component_id": thread["component_id"],
            "cpu": cover(cpu, ("identity", thread["identity"]), "cpu-coverage-missing",
                         domains=None if coverage is None else coverage.thread_domains[thread["thread_id"]],
                         thread_id=thread["thread_id"], actor_id=thread["actor_id"])})
    for component in components:
        result["components"].append({
            "component_id": component["component_id"], "component": component["component"],
            "actor_id": component["actor_id"],
            "health": cover(health, ("component_id", component["component_id"]),
                            "health-coverage-missing", component_id=component["component_id"],
                            actor_id=component["actor_id"])})
    # Adapt the lifetime-resolved, source-backed records, not scheduler/liveness
    # guesses. No thread may stand in for a missing peer, and no component for
    # another: both keys come from the plan, never from the evidence.
    health_rows, cpu_rows = [], []
    for thread, joined in zip(threads, result["threads"]):
        for row in joined["cpu"]:
            cpu_rows.append(CpuObservation(
                kinds.get(thread["component_id"]), thread["thread_id"],
                row["begin_ns"], row["end_ns"],
                row["cpu"] if row["cpu"] in thread["cpus"] else -1,
                row["cpu"], row.get("migration", False), row.get("state", "running")))
    for component, joined in zip(components, result["components"]):
        for row in joined["health"]:
            counters = row.get("counters")
            # `all` over an empty mapping is vacuously true, so a statement
            # carrying no counters would report valid counter evidence and
            # reach `healthy` on having said nothing. Emptiness is the absence
            # this whole join refuses to read favourably.
            valid = (isinstance(counters, dict) and bool(counters)
                     and all(type(v) is int and v >= 0 for v in counters.values()))
            health_rows.append(HealthInterval(
                component["component"], component["component_id"], row["begin_ns"], row["end_ns"],
                Status.UNESTABLISHED if row["state"] == "unknown" else Status(row["state"]), valid))
    if not threads or not components:
        result.update(health="unestablished", health_established=False,
                      cpu_violations=[], status="unestablished")
        return result
    validation = validate_requests(
        [Request(request.get("request_id"), begin, end,
                 {c["component_id"]: c["component"] for c in components},
                 {t["thread_id"]: kinds.get(t["component_id"]) for t in threads})],
        cpu_rows, health_rows, coverage=coverage)[0]
    for joined in result["components"]:
        component = validation.components[joined["component_id"]]
        joined["health_state"] = component.status.value
        joined["health_established"] = (
            component.covered_ns == end - begin and component.counter_valid
            and component.status in (Status.HEALTHY, Status.UNHEALTHY))
    states = [c.status for c in validation.components.values()]
    result["health"] = ("unhealthy" if Status.UNHEALTHY in states else
                        "healthy" if all(s == Status.HEALTHY for s in states) else "unestablished")
    result["health_established"] = all(c["health_established"] for c in result["components"])
    result["cpu_violations"] = [row for t in result["threads"] for row in t["cpu"]
                                if row.get("outside_assignment") or row.get("migration")
                                or row["cpu"] is not None and row["cpu"] not in next(x["cpus"] for x in threads
                                                          if x["thread_id"] == t["thread_id"])]
    cpu_gap_reasons = {
        "transport-loss-or-incomplete", "scheduler-cpus-unobserved", "cpu-boundary-malformed",
        "cpu-hotplug-or-boundaries-missing", "same-cpu-order-regression", "malformed-switch",
        "switch-state-discontinuity", "unresolved-lifetime", "initial-cpu-state-missing",
        "final-switch-out-missing", "newborn-coverage-unresolved", "ambiguous-cross-cpu-order",
        "actor-scheduling-state-uncovered", "cpu-coverage-missing", "ambiguous-switch-stream",
        "unplanned-actor-thread", "unresolved-record-identity", "underivable-rendering",
        "unresolved-setup-record-identity", "row-cpu-violation",
        "incarnation-ownership-ambiguous", "incarnation-applicability-unestablished",
    }
    if any(g["reason"].startswith("incarnation-") for g in result["gaps"]):
        result["health_established"] = False
        result["health"] = "unestablished"
    result["status"] = ("invalid" if any(g["reason"] in cpu_gap_reasons for g in result["gaps"])
                        else validation.status.value)
    return result
