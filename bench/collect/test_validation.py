try:
    from .validation import Component, CpuObservation, HealthInterval, Request, Status, validate_requests
except ImportError:
    from validation import Component, CpuObservation, HealthInterval, Request, Status, validate_requests


import unittest


def load_tests(loader, tests, pattern):
    return unittest.TestSuite(unittest.FunctionTestCase(value)
                              for name, value in globals().items() if name.startswith("test_"))


ACTORS = {c: c.value for c in Component}


def request(end=10):
    return Request("r1", 0, end, ACTORS)


def healthy(end=10):
    return [HealthInterval(c, c.value, 0, end, Status.HEALTHY) for c in Component]


def test_complete_healthy_join():
    row = validate_requests([request()], [], healthy())[0]
    assert row.status is Status.HEALTHY
    assert all(v.covered_ns == 10 and v.counter_valid for v in row.components.values())


def test_gap_is_unestablished_not_healthy():
    intervals = healthy()
    intervals[0] = HealthInterval(Component.PROXY, "proxy", 2, 10, Status.HEALTHY)
    row = validate_requests([request()], [], intervals)[0]
    assert row.status is Status.UNESTABLISHED
    assert row.components[Component.PROXY].status is Status.UNESTABLISHED


def test_unhealthy_health_propagates_to_request():
    intervals = healthy()
    intervals[1] = HealthInterval(Component.GENERATOR, "generator", 0, 10, Status.UNHEALTHY)
    row = validate_requests([request()], [], intervals)[0]
    assert row.status is Status.UNHEALTHY
    assert row.components[Component.GENERATOR].status is Status.UNHEALTHY


def test_migration_or_outside_assignment_invalidates_request():
    cpu = [CpuObservation(Component.PROXY, "proxy", 3, 4, 0, 1)]
    row = validate_requests([request()], cpu, healthy())[0]
    assert row.status is Status.INVALID
    assert row.cpu_violations == tuple(cpu)


def test_unknown_overlap_cannot_be_hidden_by_healthy_interval():
    rows = healthy() + [HealthInterval(Component.PROXY, "proxy", 3, 4, Status.UNESTABLISHED)]
    assert validate_requests([request()], [], rows)[0].status is Status.UNESTABLISHED


def test_unhealthy_overlap_cannot_be_hidden_by_healthy_interval():
    rows = healthy() + [HealthInterval(Component.PROXY, "proxy", 3, 4, Status.UNHEALTHY)]
    assert validate_requests([request()], [], rows)[0].status is Status.UNHEALTHY


def test_missing_health_is_unestablished():
    row = validate_requests([request()], [], None)[0]
    assert row.status is Status.UNESTABLISHED
