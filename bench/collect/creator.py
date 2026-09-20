"""Native setup pairing and existing worker snapshot correlation, not attestation.

Authentication is a separately supplied trusted verifier, never a JSON Boolean,
path declaration or digest. The capture CLI still needs version-2 binding
context plumbing before its reference input can produce a positive match.
"""
from intervals import gap, ref
from host_reference import reference_matches, validate_binding
from creator_observer import matched_observation


def pair_setups(events, lifetimes, window=(None, None)):
    from capture import _raw_setup, normalize_syscall
    pending, sequences, pairs, gaps = {}, {}, [], []
    poisoned, unresolved = set(), []

    def poison(tid, at):
        identity, _ = lifetimes.resolve(tid, at, at)
        if identity is not None:
            poisoned.add(repr(sorted(identity.items())))
        else:
            unresolved.append((tid, at))

    for event in events:
        if event["event"] not in ("raw_syscalls:sys_enter", "raw_syscalls:sys_exit"):
            continue
        at, tid = event["monotonic_ns"], event["tid"]
        if tid is None:
            # perf could not resolve the task that made this setup call. It is
            # a real attempt with no identity: it can neither be paired (every
            # unresolved record would share one pending key and invent a
            # duplicate entry) nor attributed. It spans the declared window
            # rather than its own nanosecond, because what is unknown is which
            # thread created a ring during the row, not what happened at one
            # instant; the reason gates the row like any other lost
            # attribution.
            lo, hi = window
            gaps.append(gap("unresolved-setup-record-identity",
                            at if lo is None else lo, at + 1 if hi is None else hi,
                            source_refs=[ref(event)]))
            continue
        identity, _ = lifetimes.resolve(tid, at, at)
        pending_key = repr(sorted(identity.items())) if identity else ("unresolved", tid)
        try:
            # Verbatim, not canonical: no plugin or print format
            # rewrites the raw_syscalls rendering.
            raw = _raw_setup(event["fields"], event["event"])
        except ValueError:
            raw = None
        if raw is None:
            gaps.append(gap("malformed-native-setup", at, at + 1, tid=tid, source_refs=[ref(event)]))
            poison(tid, at)
            continue
        if event["event"].endswith("sys_enter"):
            if pending_key in pending:
                poison(tid, pending[pending_key][0]["monotonic_ns"])
                poison(tid, at)
                gaps.append(gap("duplicate-setup-entry", pending[pending_key][0]["monotonic_ns"], at + 1,
                                tid=tid, source_refs=[ref(pending[pending_key][0]), ref(event)]))
            else:
                pending[pending_key] = (event, raw)
            continue
        if pending_key not in pending:
            poison(tid, at)
            gaps.append(gap("orphan-setup-exit", at, at + 1, tid=tid, source_refs=[ref(event)]))
            continue
        entry, args = pending.pop(pending_key)
        begin = entry["monotonic_ns"]
        identity, sources = lifetimes.resolve(tid, begin, at)
        if at < begin or (at == begin and entry["cpu"] != event["cpu"]) or identity is None or entry["pid"] != event["pid"] or (identity and identity["tgid"] != event["pid"]):
            gaps.append(gap("ambiguous-setup-pair-or-lifetime", min(begin, at), max(begin, at) + 1,
                            tid=tid, source_refs=[ref(entry), ref(event)]))
            continue
        key = repr(sorted(identity.items()))
        sequences[key] = sequences.get(key, 0) + 1
        pairs.append({"kind": "native-setup-pair", "identity": identity,
                      "sequence": sequences[key], "begin_ns": begin, "end_ns": at,
                      "arguments_raw": args, "return_raw": raw,
                      "result": normalize_syscall("kernel", raw),
                      "source_refs": [ref(entry), ref(event), *sources]})
    for entry, args in pending.values():
        tid = entry["tid"]
        poison(tid, entry["monotonic_ns"])
        gaps.append(gap("orphan-setup-entry", entry["monotonic_ns"], entry["monotonic_ns"] + 1,
                        tid=tid, source_refs=[ref(entry)]))
    retained = []
    for pair in pairs:
        if (repr(sorted(pair["identity"].items())) in poisoned or any(
                tid == pair["identity"]["tid"] and pair["begin_ns"] <= at <= pair["end_ns"]
                for tid, at in unresolved)):
            gaps.append(gap("ambiguous-setup-pair-or-lifetime", pair["begin_ns"], pair["end_ns"] + 1,
                            identity=pair["identity"], source_refs=pair["source_refs"]))
        else:
            retained.append(pair)
    return retained, gaps


def native_device(device):
    # Linux dev_t encoding; portable offline decoding (Windows lacks os.major).
    return ((device >> 8) & 0xfff) | ((device >> 32) & 0xfffff000), (device & 0xff) | ((device >> 12) & 0xffffff00)


def snapshot_result(raw):
    from capture import normalize_syscall
    value, errno = raw.get("value"), raw.get("errno")
    if raw.get("error_name") is not None:
        raise ValueError("unresolved raw syscall observation")
    if value is None:
        return normalize_syscall("libc", {"return": -1, "errno": errno})
    if errno is not None or type(value) is not int or value < 0:
        raise ValueError("contradictory raw syscall result")
    return normalize_syscall("kernel", value)


def join_creators(pairs, snapshot_rows, observations, lifetimes, reference=None, authenticate=None,
                  *, reference_context=None, creator_observation=None):
    """Join exact-one native pairs to an externally authenticated reference.

    Require a live retained external handle observed during this setup's raw
    interval. Broader periodic observations cannot prove namespace stability.
    Authentication is supplied by an independently reviewed trust adapter; this
    function never derives it from parents, PID 1, liveness, or booleans.
    reference_context is independently retained collection metadata with keys
    expected_binding and now_ns, passed to the trusted authenticate adapter.
    It must not be constructed from the offered artifact. A fresh challenge
    binds each capture; offline re-analysis may reuse that capture's context.
    """
    joins, gaps = [], []
    seen = set()
    for row in snapshot_rows:
        snapshot = row.get("snapshot", {})
        if snapshot.get("purpose") != "setup":
            continue
        reasons = []
        marker = (snapshot.get("worker"), snapshot.get("id"))
        if marker in seen:
            reasons.append("duplicate-snapshot-id")
        seen.add(marker)
        links = [r for r in snapshot_rows if r.get("kind") == "event"
                 and r.get("record", {}).get("worker") == marker[0]
                 and r["record"].get("event", {}).get("snapshot_id") == marker[1]
                 and r["record"]["event"].get("kind") == "ring_setup_attempt"]
        if len(links) != 1 or type(links[0]["record"].get("sequence")) is not int:
            reasons.append("snapshot-event-link-missing-or-ambiguous")
        raw = (snapshot.get("setup") or {}).get("raw", {})
        begin, end = raw.get("begin_ns"), raw.get("end_ns")
        tid = snapshot.get("tid", {}).get("value")
        matches = []
        identity = None
        if type(begin) is int and type(end) is int and begin <= end and type(tid) is int:
            identity, _ = lifetimes.resolve(tid, begin, end)
            matches = [p for p in pairs if p["identity"] == identity and
                       begin <= p["begin_ns"] <= p["end_ns"] <= end]
            # An owned syscall proves only this invocation, not the procfs
            # lifetime of its wider userspace wrapper (or health/CPU spans).
            if creator_observation is not None:
                owned = [p for p in pairs if p.get("owned_setup") and
                         p["identity"]["tid"] == tid and
                         begin <= p["begin_ns"] <= p["end_ns"] <= end and
                         _owned_observation(creator_observation, p, begin, end, lifetimes) is not None]
                if len(owned) == 1 and (identity is None or identity == owned[0]["identity"]):
                    identity, matches = owned[0]["identity"], owned
        else:
            reasons.append("missing-raw-setup-bounds-or-tid")
        if identity is None:
            reasons.append("creator-lifetime-unresolved")
        if len(matches) != 1:
            reasons.append("setup-not-exactly-one")
        try:
            semantic = snapshot_result(raw)
            if len(matches) == 1 and semantic != matches[0]["result"]:
                reasons.append("setup-result-mismatch")
        except ValueError:
            reasons.append("missing-or-invalid-raw-result")
        handles = []
        if identity is not None:
            for observation in observations:
                if observation.get("kind") != "task-observation" or not observation.get("identity_consistent"):
                    continue
                if any(observation.get(k) != identity[k] for k in ("boot_id", "procfs_ns", "tid", "start_ticks")) or observation.get("pid") != identity["tgid"]:
                    continue
                if (len(matches) != 1 or not matches[0]["begin_ns"] <=
                        observation["before"]["monotonic_ns"] <= observation["after"]["monotonic_ns"] <=
                        matches[0]["end_ns"]):
                    continue
                handle = observation.get("namespaces", {}).get("user", {})
                if handle.get("retained_handle") and "device" in handle and "inode" in handle:
                    handles.append((handle, ref(observation)))
        if creator_observation is not None and len(matches) == 1:
            observed = matched_observation(creator_observation, matches[0], begin, end)
            if observed is None:
                reasons.append("ptrace-creator-observation-invalid")
            else:
                handle = observed.get("user_ns", {})
                if handle.get("retained_handle") and "device" in handle and "inode" in handle:
                    handles.append((handle, {"source": "creator_observer", "sequence": observed.get("identity")}))
                else:
                    reasons.append("ptrace-creator-namespace-handle-missing")
        ns = snapshot.get("namespace", {}).get("stat", {}).get("value")
        matching_handles = []
        if ns and type(ns.get("dev")) is int:
            matching_handles = [(h, r) for h, r in handles if native_device(h["device"]) ==
                                (ns["dev"] >> 32, ns["dev"] & 0xffffffff) and h["inode"] == ns.get("inode")]
        if not matching_handles or len(matching_handles) != len(handles):
            reasons.append("live-same-lifetime-namespace-handle-missing-or-mismatch")
        authenticated = False
        authenticated_reference = None
        binding = None
        try:
            if not isinstance(reference_context, dict) or set(reference_context) != {"expected_binding", "now_ns"}:
                raise ValueError("independent collection context missing")
            binding = reference_context["expected_binding"]
            validate_binding(binding)
            if authenticate is not None and reference is not None:
                authenticated_reference = authenticate(reference, **reference_context)
                authenticated = reference_matches(authenticated_reference, **reference_context)
        except (TypeError, ValueError, KeyError, AttributeError):
            authenticated = False
        if not authenticated:
            reasons.append("independent-reference-authentication-missing")
        else:
            # Reconcile against the resolved creator, not just signed declarations
            # or a caller-supplied boot/view. Include the full task incarnation.
            if identity != binding["subject"]:
                reasons.append("authenticated-reference-creator-binding-mismatch")
            validity = authenticated_reference["validity"]
            if (len(matches) != 1 or not validity["begin_ns"] <= matches[0]["begin_ns"] <=
                    matches[0]["end_ns"] < validity["end_ns"]):
                reasons.append("authenticated-reference-setup-outside-validity")
            if not matching_handles or any(native_device(h["device"]) != tuple(authenticated_reference["device_major_minor"]) or
                                            h["inode"] != authenticated_reference["inode"] for h, _ in matching_handles):
                reasons.append("authenticated-reference-mismatch")
        joined = {"kind": "creator-join", "snapshot_id": list(marker), "snapshot_raw": snapshot,
                  "identity": identity, "native_pairs": matches, "reasons": reasons,
                  "conditional_namespace_match": not reasons,
                  "snapshot_event_sequence": links[0]["record"].get("sequence") if len(links) == 1 else None,
                  "source_refs": [ref(row), *[ref(link) for link in links], *[r for _, r in handles]],
                  "kernel_capability_check": "unobserved",
                  "namespace_assessment": "conditional-match-only"}
        joins.append(joined)
    # A pair without an exported snapshot is not attested by being decoded.
    for pair in pairs:
        if not any(pair in join["native_pairs"] for join in joins):
            gaps.append(gap("creator-snapshot-missing", pair["begin_ns"], pair["end_ns"], source_refs=pair["source_refs"]))
    # Duplicates retract all occurrences, not only the second.
    for join in joins:
        if sum(j["snapshot_id"] == join["snapshot_id"] for j in joins) > 1:
            if "duplicate-snapshot-id" not in join["reasons"]:
                join["reasons"].append("duplicate-snapshot-id")
        if any(sum(pair in j["native_pairs"] for j in joins) > 1 for pair in join["native_pairs"]):
            join["reasons"].append("duplicate-native-pair-consumption")
        join["conditional_namespace_match"] = not join["reasons"]
        raw = join["snapshot_raw"].get("setup", {}).get("raw", {})
        for reason in join["reasons"]:
            gaps.append(gap(reason, raw.get("begin_ns"), raw.get("end_ns"), source_refs=join["source_refs"]))
    return joins, gaps


def _owned_observation(capture, pair, begin, end, lifetimes):
    """Additional checks for the narrow pre-poll startup identity seam."""
    from capture import stat_identity
    from intervals import field, payload
    try:
        observed = matched_observation(capture, pair, begin, end)
        if observed is None:
            return None
        identity = observed["identity"]
        if (not isinstance(identity["boot_id"], str) or not identity["boot_id"] or
                set(identity["procfs_ns"]) != {"device", "inode"} or
                any(type(identity[k]) is not int or identity[k] <= 0
                    for k in ("tgid", "tid", "start_ticks")) or
                any(type(v) is not int or v < 0 for v in identity["procfs_ns"].values())):
            return None
        for text in (observed["stat_before"], observed["stat_after"]):
            if stat_identity(text, identity["tid"])["start_ticks"] != identity["start_ticks"]:
                return None
        status = dict(line.split(":", 1) for line in observed["status"].splitlines() if ":" in line)
        if int(status["Tgid"]) != identity["tgid"] or int(status["Pid"]) != identity["tid"]:
            return None
        attempt, = [a for a in capture["attempts"] if a["identity"] == identity and
                    a["sequence"] == pair["sequence"]]
        rows = capture["interventions"]
        entry, read, resume, exit_row = [rows[attempt[k] - 1] for k in ("entry", "read", "resume", "exit")]
        if any(type(observed[k]) is not int for k in ("before_ns", "after_ns")):
            return None
        if [r for r in rows[attempt["entry"]:attempt["resume"] - 1]
                if r["tid"] == identity["tid"]] != [read]:
            return None
        if not resume["monotonic_ns"] <= pair["begin_ns"] <= pair["end_ns"] <= exit_row["monotonic_ns"]:
            return None
        if lifetimes.contradictions(identity["tid"], identity, entry["monotonic_ns"], exit_row["monotonic_ns"]):
            return None
        for event in lifetimes.events:
            if (entry["monotonic_ns"] <= event["monotonic_ns"] <= exit_row["monotonic_ns"] and
                    event["event"] in ("sched:sched_process_fork", "sched:sched_process_exec", "sched:sched_process_exit")):
                if not payload(event) or (event["event"] == "sched:sched_process_fork" and
                                          field(event, "parent_pid") == identity["tid"]):
                    return None
        resolved, _ = lifetimes.resolve(identity["tid"], pair["begin_ns"], pair["end_ns"])
        if resolved is not None and resolved != identity:
            return None
        return observed
    except (KeyError, TypeError, ValueError, IndexError, AttributeError):
        return None


def _creator_source(source):
    """Validate archive rows, never a saved creator-join summary."""
    stream = source["stream"]
    run = stream["run_id"]
    if (set(stream) != {"run_id", "worker"} or not isinstance(run, str) or
            len(run) != 32 or run != bytes.fromhex(run).hex() or
            type(stream["worker"]) is not int or stream["worker"] < 0 or
            not isinstance(source["actor_id"], str) or not source["actor_id"] or
            not isinstance(source["source_refs"], list) or not source["source_refs"]):
        raise ValueError("invalid creator source")
    rows = source["startup_rows"]
    header, = [r for r in rows if r.get("kind") == "header"]
    header_run = header["run_id"]
    if isinstance(header_run, list):
        if any(type(v) is not int or not 0 <= v <= 255 for v in header_run):
            raise ValueError("invalid header run")
        header_run = bytes(header_run).hex()
    if (header_run != run or header["worker"] != stream["worker"] or
            any(type(header[k]) is not int or header[k] <= 0 for k in ("pid", "tid")) or
            source["creator_observation"]["owned_pid"] != header["pid"]):
        raise ValueError("creator header identity mismatch")
    for row in rows:
        if row["kind"] == "snapshot":
            snapshot = row["snapshot"]
            if snapshot["worker"] != header["worker"] or snapshot["tid"]["value"] != header["tid"]:
                raise ValueError("creator snapshot identity mismatch")
        elif row["kind"] == "event" and row["record"]["worker"] != header["worker"]:
            raise ValueError("creator event worker mismatch")
    return header


def join_creator_incarnations(events, observations, lifetimes, sources, *, window,
                              reference=None, authenticate=None, reference_context=None):
    """Return (creator joins, gaps) for source-scoped archived startup streams.

    Each source is {actor_id, stream: {run_id: lower-case hex, worker},
    startup_rows: [header, snapshot/event rows], creator_observation: capture,
    source_refs: [exact archive receipt/capture references]}. The caller reads
    these rows from the selected archive receipt, not an offered join summary.
    Row source_ref values are preserved inside stream-qualified references.

    reference_context is independent collection metadata, never read from a
    source. A single context can attest only its exact subject; callers needing
    distinct contexts may supply a callable (actor_id, stream, identity) ->
    context. reference/authenticate retain join_creators semantics.
    No CPU/health lifetime is extended, and every unconsumed raw edge is passed
    through legacy pairing to retain malformed/orphan/undeclared evidence.
    """
    from copy import deepcopy
    from capture import _raw_setup, normalize_syscall
    events = list(events)
    prepared, candidates, joins, gaps = [], [], [], []
    for source in sources:
        try:
            header = _creator_source(source)
            rows = deepcopy(source["startup_rows"])
            for index, row in enumerate(rows):
                row["source_ref"] = {"stream": source["stream"], "row": index,
                                     "source": ref(row), "archive_refs": source["source_refs"]}
            prepared.append((source, header, rows))
        except (KeyError, TypeError, ValueError, AttributeError):
            gaps.append(gap("invalid-creator-source", *window,
                            source_refs=source.get("source_refs", []) if isinstance(source, dict) else []))
    for source, header, rows in prepared:
        capture = source["creator_observation"]
        for attempt in capture.get("attempts", []):
            try:
                identity = attempt["identity"]
                if identity["tid"] != header["tid"] or identity["tgid"] != header["pid"]:
                    continue
                transcript = capture["interventions"]
                resume, stop = [transcript[attempt[k] - 1]["monotonic_ns"] for k in ("resume", "exit")]
                native = [(i, e) for i, e in enumerate(events) if e["tid"] == identity["tid"] and
                          e["event"] in ("raw_syscalls:sys_enter", "raw_syscalls:sys_exit") and
                          resume <= e["monotonic_ns"] <= stop]
                if len(native) != 2:
                    continue
                (ei, entry), (xi, exit_row) = native
                if (entry["event"] != "raw_syscalls:sys_enter" or exit_row["event"] != "raw_syscalls:sys_exit" or
                        entry["pid"] != identity["tgid"] or exit_row["pid"] != identity["tgid"] or
                        entry["monotonic_ns"] == exit_row["monotonic_ns"] and entry["cpu"] != exit_row["cpu"]):
                    continue
                args, value = _raw_setup(entry["fields"], entry["event"]), _raw_setup(exit_row["fields"], exit_row["event"])
                if args is None or value is None:
                    continue
                pair = {"kind": "native-setup-pair", "owned_setup": True, "identity": identity,
                        "sequence": attempt["sequence"], "begin_ns": entry["monotonic_ns"],
                        "end_ns": exit_row["monotonic_ns"], "arguments_raw": args, "return_raw": value,
                        "result": normalize_syscall("kernel", value),
                        "source_refs": [ref(entry), ref(exit_row),
                                        {"stream": source["stream"], "observer_attempt": attempt["sequence"],
                                         "source_refs": source["source_refs"]}]}
                raw_bounds = [r["snapshot"]["setup"]["raw"] for r in rows if r.get("kind") == "snapshot"
                              and r["snapshot"].get("purpose") == "setup"]
                if any(_owned_observation(capture, pair, raw["begin_ns"], raw["end_ns"], lifetimes)
                       is not None for raw in raw_bounds):
                    candidates.append((source, pair, (ei, xi)))
            except (KeyError, TypeError, ValueError, IndexError):
                continue
    consumed = set()
    for source, header, rows in prepared:
        duplicate = sum(s["stream"] == source["stream"] for s, _, _ in prepared) > 1
        selected = [(p, indices) for s, p, indices in candidates if s is source]
        collision = any(sum(bool(set(indices) & set(other)) for _, _, other in candidates) > 1
                        for _, indices in selected)
        pairs = [] if duplicate or collision else [p for p, _ in selected]
        for _, indices in ([] if duplicate or collision else selected):
            consumed.update(indices)
        context = reference_context
        if callable(context):
            context = context(source["actor_id"], source["stream"], pairs[0]["identity"] if pairs else None)
        scoped, missing = join_creators(pairs, rows, observations, lifetimes, reference, authenticate,
                                       reference_context=context, creator_observation=source["creator_observation"])
        reasons = (["duplicate-creator-stream"] if duplicate else []) + (["duplicate-native-pair-consumption"] if collision else [])
        if not scoped:
            reasons.append("creator-snapshot-missing")
        for join in scoped:
            join.update(actor_id=source["actor_id"], stream=source["stream"])
            join["reasons"].extend(reasons)
            join["conditional_namespace_match"] = not join["reasons"]
            join["source_refs"].append({"stream": source["stream"], "source_refs": source["source_refs"]})
        joins.extend(scoped)
        gaps.extend({**g, "actor_id": source["actor_id"], "stream": source["stream"]} for g in missing)
        gaps.extend(gap(r, *window, actor_id=source["actor_id"], stream=source["stream"],
                        source_refs=source["source_refs"]) for r in reasons)
    remaining, missing = pair_setups([e for i, e in enumerate(events) if i not in consumed], lifetimes, window)
    gaps.extend(missing)
    gaps.extend(gap("creator-snapshot-missing", p["begin_ns"], p["end_ns"], source_refs=p["source_refs"])
                for p in remaining)
    return joins, gaps
