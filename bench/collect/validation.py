"""Conservative A5 request validation joins.

CPU samples establish assignment only for the sampled instant. Health must be
provided by an explicit producer; liveness and scheduler observations never
become health implicitly.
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
    components: Mapping[Component, str]


@dataclass(frozen=True)
class CpuObservation:
    component: Component
    actor_id: str
    start_ns: int
    end_ns: int
    assigned_cpu: int
    cpu: int


@dataclass(frozen=True)
class HealthInterval:
    component: Component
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
    components: Mapping[Component, ComponentHealth]
    cpu_violations: tuple[CpuObservation, ...] = ()


def _cover(intervals: Iterable[HealthInterval], component: Component, actor: str,
           start: int, end: int) -> ComponentHealth:
    relevant = sorted(
        (x for x in intervals if x.component == component and x.actor_id == actor),
        key=lambda x: x.start_ns,
    )
    cursor = start
    covered = 0
    counter_valid = True
    for item in relevant:
        if item.end_ns <= cursor:
            continue
        if item.start_ns > cursor or item.end_ns <= item.start_ns:
            break
        if item.status != Status.HEALTHY or not item.counter_valid:
            return ComponentHealth(Status.UNHEALTHY, covered, item.counter_valid)
        stop = min(item.end_ns, end)
        covered += stop - cursor
        cursor = stop
        counter_valid &= item.counter_valid
        if cursor >= end:
            return ComponentHealth(Status.HEALTHY, covered, counter_valid)
    return ComponentHealth(Status.UNESTABLISHED, covered, counter_valid)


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
        violations = tuple(
            row for row in cpu_rows
            if row.actor_id in request.components.values()
            and row.start_ns < request.end_ns and row.end_ns > request.start_ns
            and row.cpu != row.assigned_cpu
        )
        components = {
            component: _cover(health_rows, component, actor, request.start_ns, request.end_ns)
            for component, actor in request.components.items()
        }
        status = Status.INVALID if violations else (
            Status.HEALTHY if all(x.status == Status.HEALTHY for x in components.values())
            else Status.UNHEALTHY if any(x.status == Status.UNHEALTHY for x in components.values())
            else Status.UNESTABLISHED
        )
        result.append(RequestValidation(request.request_id, status, components, violations))
    return result
