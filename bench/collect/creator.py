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
