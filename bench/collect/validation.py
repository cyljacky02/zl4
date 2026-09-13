"""Conservative A5 request validation joins.

CPU observations cover only their explicit intervals; null CPU requires a
known non-running state. Health must be provided by an explicit producer;
liveness and scheduler observations never become health implicitly.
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
    request_id: str
    start_ns: int
    end_ns: int
    components: Mapping[Component | str, str]


@dataclass(frozen=True)
class CpuObservation:
    component: Component | str
    actor_id: str
    start_ns: int
    end_ns: int
    assigned_cpu: int
    cpu: int | None
    migration: bool = False
    state: str = "running"


@dataclass(frozen=True)
class HealthInterval:
    component: Component | str
    actor_id: str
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
    components: Mapping[Component | str, ComponentHealth]
    cpu_violations: tuple[CpuObservation, ...] = ()


def _cover(intervals: Iterable[HealthInterval], component: Component | str, actor: str,
           start: int, end: int) -> ComponentHealth:
    relevant = sorted(
        (x for x in intervals if x.component == component and x.actor_id == actor),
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
) -> list[RequestValidation]:
    """Join evidence per request; any CPU assignment violation invalidates it."""
    cpu_rows = tuple(cpu)
    health_rows = tuple(health.intervals() if health is not None and hasattr(health, "intervals") else (health or ()))
    result = []
    for request in requests:
        if request.start_ns >= request.end_ns or not request.components:
            raise ValueError("request requires a nonempty interval and components")
        violations = tuple(
            row for row in cpu_rows
            if request.components.get(row.component) == row.actor_id
            and row.start_ns < request.end_ns and row.end_ns > request.start_ns
            and (row.migration or
                 (row.state == "running" and (row.cpu is None or row.cpu != row.assigned_cpu)) or
                 (row.state in ("sleeping", "runnable", "non-running") and row.cpu is not None) or
                 row.state not in ("running", "sleeping", "runnable", "non-running"))
        )
        components = {
            component: _cover(health_rows, component, actor, request.start_ns, request.end_ns)
            for component, actor in request.components.items()
        }
        cpu_complete = True
        for component, actor in request.components.items():
            cursor = request.start_ns
            selected = sorted((r for r in cpu_rows if r.component == component and r.actor_id == actor
                               and r.start_ns < request.end_ns and r.end_ns > request.start_ns),
                              key=lambda r: r.start_ns)
            for row in selected:
                lo, hi = max(request.start_ns, row.start_ns), min(request.end_ns, row.end_ns)
                if lo != cursor:  # gaps AND contradictory overlapping states
                    cpu_complete = False
                cursor = max(cursor, hi)
            cpu_complete = cpu_complete and cursor == request.end_ns
        status = Status.INVALID if violations or not cpu_complete else (
            Status.HEALTHY if all(x.status == Status.HEALTHY for x in components.values())
            else Status.UNHEALTHY if any(x.status == Status.UNHEALTHY for x in components.values())
            else Status.UNESTABLISHED
        )
        result.append(RequestValidation(request.request_id, status, components, violations))
    return result
