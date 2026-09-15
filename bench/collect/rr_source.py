"""Read the actual RR v3 producer output for full-interval A5 joins.

This is an adapter, not a second byte-integrity verifier. The canonical A8
verifier still decides payload integrity. No caller-selected actor subset can
remove a proxy/backend/collector thread from the request's attribution roster.
"""
import re


_ROLES = {"proxy", "generator", "backend", "collector"}


def tokens(line):
    result = {}
    for word in line.split()[1:]:
        if ":" not in word:
            raise ValueError("malformed RR token")
        key, value = word.split(":", 1)
        if key in result:
            raise ValueError("duplicate RR token: " + key)
        result[key] = value
    return result


def integer(row, key):
    value = row.get(key)
    if not isinstance(value, str) or not re.fullmatch(r"[0-9]+", value):
        raise ValueError("missing or invalid RR integer: " + key)
    return int(value)


def rr_requests(text, plan, generator_id, backend_id, source_name):
    """Adapt one complete producer export; IDs/roles are predeclared in plan.

    For safety every declared actor thread and every declared component
    participates, peer generators included. The component roster must name all
    four kinds §5 lists. Setup/outstanding/error outcomes are retained; none is
    a successful exchange by omission.
    """
    assignments = plan["assignments"]
    components = plan["components"]
    if {c.get("component") for c in components} != _ROLES:
        raise ValueError("RR joins require all four declared component kinds")
    for role, wire_id in (("generator", generator_id), ("backend", backend_id)):
        if not any(a.get("role") == role and a.get("wire_id") == wire_id for a in assignments):
            raise ValueError("undeclared RR actor identity")
    numbered = [(i, line) for i, line in enumerate(text.splitlines(), 1)
                if line.startswith(("rr-request-evidence ", "rr-request ", "rr-request-summary "))]
    if len(numbered) < 2 or not numbered[0][1].startswith("rr-request-evidence ") or not numbered[-1][1].startswith("rr-request-summary "):
        raise ValueError("RR header/footer missing or unordered")
    header, footer = tokens(numbered[0][1]), tokens(numbered[-1][1])
    if integer(header, "version") != 3 or integer(header, "verification-armed") != 1:
        raise ValueError("RR payload verification must be armed")
    if integer(header, "generator") != generator_id or integer(header, "backend") != backend_id:
        raise ValueError("RR source identity mismatch")
    if integer(header, "dropped") or integer(footer, "dropped") or integer(footer, "loss-free") != 1:
        raise ValueError("RR request transport incomplete")
    output, seen = [], set()
    for line_number, line in numbered[1:-1]:
        if not line.startswith("rr-request "):
            raise ValueError("duplicate RR header/footer")
        row = tokens(line)
        if integer(row, "generator") != generator_id or integer(row, "backend") != backend_id:
            raise ValueError("foreign RR request")
        request_id = integer(row, "id")
        if request_id in seen:
            raise ValueError("duplicate RR request id")
        seen.add(request_id)
        begin, observed = integer(row, "start"), integer(row, "observed")
        if observed <= begin:
            raise ValueError("invalid RR observation interval")
        # Section 5: "any clipped or outstanding sample invalidates the row and
        # blocks a pass". The producer states both explicitly, so they are read
        # as the declared flags they are rather than left in `raw` where
        # nothing looks at them and an outstanding request joins exactly as a
        # completed one does. `status` is carried too, but these are the
        # contract's own words and are not inferred from it.
        flags = {name: integer(row, name)
                 for name in ("clipped", "outstanding", "deadline-violation")}
        if any(value not in (0, 1) for value in flags.values()):
            raise ValueError("RR clipped/outstanding/deadline flags must be 0 or 1")
        output.append({"request_id": f"{generator_id}:{request_id}",
                       "begin_ns": begin, "end_ns": observed,
                       "thread_ids": [a["thread_id"] for a in assignments],
                       "component_ids": [c["component_id"] for c in components],
                       "generator_id": generator_id, "backend_id": backend_id,
                       "connection": integer(row, "conn"), "generation": integer(row, "generation"),
                       "sequence": integer(row, "sequence"), "first": integer(row, "first"),
                       "outcome": row.get("status"),
                       "clipped": bool(flags["clipped"]),
                       "outstanding": bool(flags["outstanding"]),
                       "deadline_violation": bool(flags["deadline-violation"]), "raw": row,
                       "source_ref": {"file": source_name, "line": line_number}})
    if len(output) != integer(header, "listed") or len(output) != integer(footer, "recorded"):
        raise ValueError("RR listed/recorded count mismatch")
    return output
