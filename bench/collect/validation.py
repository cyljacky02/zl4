"""Conservative A5 request validation joins.

CPU observations cover only their explicit intervals; null CPU requires a
known non-running state. Health must be provided by an explicit producer;
liveness and scheduler observations never become health implicitly.

Two populations, two obligations (ADR-0027). CPU attribution is owed per
**actor thread**: §2 wants the running CPU of every declared thread for the
whole row. Health is owed per **component** -- the proxy, one generator, one
backend, the collector -- because that is what §5 names, and a component with
two threads owes one health stream rather than two. A request therefore
carries both rosters and neither stands in for the other.
"""
from dataclasses import dataclass
from enum import Enum
from typing import Iterable, Mapping, Protocol


class Status(str, Enum):
    HEALTHY = "healthy"
    UNHEALTHY = "unhealthy"
    UNESTABLISHED = "unestablished"
    INVALID = "invalid"


class Component(str, Enum):
    PROXY = "proxy"
    GENERATOR = "generator"
    BACKEND = "backend"
    COLLECTOR = "collector"


@dataclass(frozen=True)
class Request:
    """One measured request and the two rosters its verdict is owed over.

    `components` maps a component id to its kind; `threads` maps an actor
    thread id to the kind of the component owning it. Both are declared by the
    plan: a row may not narrow either and thereby hide a helper thread's
    missing CPU coverage or a peer component's missing health.
    """
    request_id: str
    start_ns: int
    end_ns: int
    components: Mapping[str, Component | str]
    threads: Mapping[str, Component | str]


@dataclass(frozen=True)
class CpuObservation:
    component: Component | str
    thread_id: str
    start_ns: int
    end_ns: int
    assigned_cpu: int
    cpu: int | None
    migration: bool = False
    state: str = "running"


@dataclass(frozen=True)
class HealthInterval:
    component: Component | str
    component_id: str
    start_ns: int
    end_ns: int
    status: Status
    counter_valid: bool = True


class HealthProducer(Protocol):
    """Source-backed adapter; implementations must provide authoritative data."""

    def intervals(self) -> Iterable[HealthInterval]: ...


@dataclass(frozen=True)
class ComponentHealth:
    status: Status
    covered_ns: int = 0
    counter_valid: bool = False


@dataclass(frozen=True)
class RequestValidation:
    request_id: str
    status: Status
    components: Mapping[str, ComponentHealth]
    cpu_violations: tuple[CpuObservation, ...] = ()


def _cover(intervals: Iterable[HealthInterval], component_id: str, kind: Component | str,
           start: int, end: int) -> ComponentHealth:
    relevant = sorted(
        (x for x in intervals if x.component_id == component_id and x.component == kind),
        key=lambda x: x.start_ns,
    )
    relevant = [x for x in relevant if x.start_ns < end and x.end_ns > start]
    cursor = start
    covered = 0
    counter_valid = bool(relevant) and all(x.counter_valid for x in relevant)
    known = bool(relevant) and all(x.status in (Status.HEALTHY, Status.UNHEALTHY) for x in relevant)
    for item in relevant:
        lo, hi = max(start, item.start_ns), min(end, item.end_ns)
        if hi > max(cursor, lo):
            covered += hi - max(cursor, lo)
        cursor = max(cursor, hi)
    # Inspect every overlap: a wide healthy interval must not hide a shorter
    # unhealthy/unknown statement. Invalid counters are missing evidence, not
    # an inferred unhealthy observation.
    status = (Status.UNHEALTHY if any(x.status == Status.UNHEALTHY for x in relevant)
              else Status.HEALTHY if covered == end - start and known and counter_valid
              else Status.UNESTABLISHED)
    if not known:
        counter_valid = False
    return ComponentHealth(status, covered, counter_valid)


def validate_requests(
    requests: Iterable[Request],
    cpu: Iterable[CpuObservation],
    health: HealthProducer | Iterable[HealthInterval] | None,
    coverage=None,
) -> list[RequestValidation]:
    """Join evidence per request; any CPU assignment violation invalidates it."""
    cpu_rows = tuple(cpu)
    health_rows = tuple(health.intervals() if health is not None and hasattr(health, "intervals") else (health or ()))
    result = []
    for request in requests:
        if request.start_ns >= request.end_ns or not request.components or not request.threads:
            raise ValueError("request requires a nonempty interval, components and threads")
        if coverage is not None:
            component_kinds, thread_kinds = coverage.request_kinds()
            if request.components != component_kinds or request.threads != thread_kinds:
                raise ValueError("request must preserve resolved coverage rosters and row")
            coverage.check_request(dict(begin_ns=request.start_ns, end_ns=request.end_ns))
        violations = tuple(
            row for row in cpu_rows
            if request.threads.get(row.thread_id) == row.component
            and row.start_ns < request.end_ns and row.end_ns > request.start_ns
            and (coverage is None or coverage.thread_intersections(row.thread_id,
                max(row.start_ns, request.start_ns), min(row.end_ns, request.end_ns)))
            and (row.migration or
                 (row.state == "running" and (row.cpu is None or row.cpu != row.assigned_cpu)) or
                 (row.state in ("sleeping", "runnable", "non-running") and row.cpu is not None) or
                 row.state not in ("running", "sleeping", "runnable", "non-running"))
        )
        components = {
            component_id: _cover(health_rows, component_id, kind, request.start_ns, request.end_ns)
            for component_id, kind in request.components.items()
        }
        cpu_complete = True
        for thread_id, kind in request.threads.items():
            domains = ([(request.start_ns, request.end_ns)] if coverage is None else
                       coverage.thread_intersections(thread_id, request.start_ns, request.end_ns))
            for start, stop in domains:
                cursor = start
                selected = sorted((r for r in cpu_rows if r.thread_id == thread_id and r.component == kind
                                   and r.start_ns < stop and r.end_ns > start), key=lambda r: r.start_ns)
                for row in selected:
                    lo, hi = max(start, row.start_ns), min(stop, row.end_ns)
                    if lo != cursor:  # gaps AND contradictory overlapping states
                        cpu_complete = False
                    cursor = max(cursor, hi)
                cpu_complete = cpu_complete and cursor == stop
        if coverage is not None and any(g["begin_ns"] < request.end_ns and g["end_ns"] > request.start_ns
                                        for g in coverage.gaps):
            cpu_complete = False
        status = Status.INVALID if violations or not cpu_complete else (
            Status.HEALTHY if all(x.status == Status.HEALTHY for x in components.values())
            else Status.UNHEALTHY if any(x.status == Status.UNHEALTHY for x in components.values())
            else Status.UNESTABLISHED
        )
        result.append(RequestValidation(request.request_id, status, components, violations))
    return result
