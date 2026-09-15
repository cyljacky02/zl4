try:
    from .validation import Component, CpuObservation, HealthInterval, Request, Status, validate_requests
except ImportError:
    from validation import Component, CpuObservation, HealthInterval, Request, Status, validate_requests

import unittest


def load_tests(loader, tests, pattern):
    return unittest.TestSuite(unittest.FunctionTestCase(value)
                              for name, value in globals().items() if name.startswith("test_"))


# One component of each kind, each owning one thread. The component id and the
# thread id are deliberately different strings: the two rosters are separate
# populations and a test that named them alike could not tell them apart.
COMPONENTS = {c.value: c for c in Component}
THREADS = {c.value + ":1": c for c in Component}


def request(end=10, components=None, threads=None):
    return Request("r1", 0, end, components or COMPONENTS, threads or THREADS)


def assigned(end=10):
    return [CpuObservation(c, c.value + ":1", 0, end, 0, 0) for c in Component]


def healthy(end=10):
    return [HealthInterval(c, c.value, 0, end, Status.HEALTHY) for c in Component]


def test_complete_healthy_join():
    row = validate_requests([request()], assigned(), healthy())[0]
    assert row.status is Status.HEALTHY
    assert all(v.covered_ns == 10 and v.counter_valid for v in row.components.values())
    assert set(row.components) == set(COMPONENTS)


def test_gap_is_unestablished_not_healthy():
    intervals = healthy()
    intervals[0] = HealthInterval(Component.PROXY, "proxy", 2, 10, Status.HEALTHY)
    row = validate_requests([request()], assigned(), intervals)[0]
    assert row.status is Status.UNESTABLISHED
    assert row.components["proxy"].status is Status.UNESTABLISHED


def test_unhealthy_health_propagates_to_request():
    intervals = healthy()
    intervals[1] = HealthInterval(Component.GENERATOR, "generator", 0, 10, Status.UNHEALTHY)
    row = validate_requests([request()], assigned(), intervals)[0]
    assert row.status is Status.UNHEALTHY
    assert row.components["generator"].status is Status.UNHEALTHY


def test_migration_or_outside_assignment_invalidates_request():
    cpu = [CpuObservation(Component.PROXY, "proxy:1", 3, 4, 0, 1)]
    row = validate_requests([request()], cpu, healthy())[0]
    assert row.status is Status.INVALID
    assert row.cpu_violations == tuple(cpu)


def test_unknown_overlap_cannot_be_hidden_by_healthy_interval():
    rows = healthy() + [HealthInterval(Component.PROXY, "proxy", 3, 4, Status.UNESTABLISHED)]
    assert validate_requests([request()], assigned(), rows)[0].status is Status.UNESTABLISHED


def test_unhealthy_overlap_cannot_be_hidden_by_healthy_interval():
    rows = healthy() + [HealthInterval(Component.PROXY, "proxy", 3, 4, Status.UNHEALTHY)]
    assert validate_requests([request()], assigned(), rows)[0].status is Status.UNHEALTHY


def test_missing_health_is_unestablished():
    row = validate_requests([request()], assigned(), None)[0]
    assert row.status is Status.UNESTABLISHED


def test_missing_partial_and_overlapping_cpu_invalid():
    for cpu in ([], assigned(9), assigned() + assigned()[:1]):
        assert validate_requests([request()], cpu, healthy())[0].status is Status.INVALID


def test_null_cpu_requires_explicit_non_running_state():
    for state in ("sleeping", "runnable", "non-running", "running", "unknown"):
        cpu = assigned()[1:] + [CpuObservation(Component.PROXY, "proxy:1", 0, 10, 0, None, state=state)]
        row = validate_requests([request()], cpu, healthy())[0]
        assert row.status is (Status.INVALID if state in ("running", "unknown") else Status.HEALTHY)
        if state == "sleeping":
            assert validate_requests([request()], cpu, None)[0].status is Status.UNESTABLISHED


def test_a_second_thread_owes_cpu_coverage_and_no_health_of_its_own():
    """The ruling, stated as a test.

    A component with two threads owes one health stream, not two -- so adding
    the peer thread must not make the request unestablished. It does owe its
    own CPU coverage, and a row that leaves the peer uncovered is invalid.
    """
    threads = dict(THREADS, **{"proxy:2": Component.PROXY})
    both = assigned() + [CpuObservation(Component.PROXY, "proxy:2", 0, 10, 0, 0)]
    assert validate_requests([request(threads=threads)], both, healthy())[0].status is Status.HEALTHY
    assert validate_requests([request(threads=threads)], assigned(), healthy())[0].status is Status.INVALID


def test_a_row_naming_neither_roster_is_refused():
    for components, threads in ((COMPONENTS, {}), ({}, THREADS)):
        try:
            validate_requests([Request("r1", 0, 10, components, threads)], assigned(), healthy())
        except ValueError:
            continue
        raise AssertionError("an empty roster must be refused, not read as nothing owed")


def test_a_cpu_row_misnaming_its_component_covers_nothing():
    """Coverage is owed by the roster, so a row that disagrees with it is not
    coverage. Reading the thread id alone would let a generator's observation
    discharge the proxy's obligation."""
    wrong = [CpuObservation(Component.BACKEND, "proxy:1", 0, 10, 0, 0)] + assigned()[1:]
    assert validate_requests([request()], wrong, healthy())[0].status is Status.INVALID


def test_a_cpu_row_misnaming_its_component_is_neither_coverage_nor_violation():
    """A row that disagrees with the roster says nothing about the thread the
    roster declares. It is not that thread's coverage, and it is not its
    violation either: blaming a thread for a row about something else would be
    inventing evidence against it, the favourable-reading error pointed the
    other way. Uncovered is already `invalid`, so nothing is lost by refusing
    to guess."""
    foreign = CpuObservation(Component.BACKEND, "proxy:1", 0, 10, 0, 1, migration=True)
    row = validate_requests([request()], [foreign] + assigned()[1:], healthy())[0]
    assert row.status is Status.INVALID
    assert row.cpu_violations == ()


def test_overlapping_health_is_a_union_not_a_sum():
    """Two overlapping intervals cover their union, not the sum of their
    widths. Adding them would let overlap pay for a gap elsewhere and reach
    full coverage over a window part of which nothing observed."""
    rows = [HealthInterval(Component.PROXY, "proxy", 0, 6, Status.HEALTHY),
            HealthInterval(Component.PROXY, "proxy", 4, 8, Status.HEALTHY)] + healthy()[1:]
    component = validate_requests([request()], assigned(), rows)[0].components["proxy"]
    assert component.covered_ns == 8
    assert component.status is Status.UNESTABLISHED


def test_a_migration_is_a_violation_even_on_the_assigned_cpu():
    """The migration flag is the only disjunct that fires for a row observed
    on the CPU it was assigned, which is exactly the case a thread pinned to
    one CPU produces. Reading the CPU alone would pass it."""
    moved = CpuObservation(Component.PROXY, "proxy:1", 0, 10, 0, 0, migration=True)
    row = validate_requests([request()], [moved] + assigned()[1:], healthy())[0]
    assert row.status is Status.INVALID
    assert row.cpu_violations == (moved,)


def test_an_unestablished_component_reports_no_valid_counters():
    """Counters ride an interval whose status is not a statement, so they are
    not evidence either. Reporting them as valid would let a caller reading
    `counter_valid` alone believe something was established."""
    rows = [HealthInterval(Component.PROXY, "proxy", 0, 10, Status.UNESTABLISHED,
                           counter_valid=True)] + healthy()[1:]
    component = validate_requests([request()], assigned(), rows)[0].components["proxy"]
    assert component.status is Status.UNESTABLISHED
    assert component.counter_valid is False
    assert component.covered_ns == 10


def test_a_statement_with_no_counters_is_not_counter_evidence():
    """`all` over an empty mapping is vacuously true, so a component carrying
    no counters would report valid evidence and reach healthy on having said
    nothing. The join refuses the emptiness; this pins the validation core's
    own half of it."""
    rows = [HealthInterval(Component.PROXY, "proxy", 0, 10, Status.HEALTHY, counter_valid=False)]
    rows += healthy()[1:]
    component = validate_requests([request()], assigned(), rows)[0].components["proxy"]
    assert component.status is Status.UNESTABLISHED
    assert component.counter_valid is False


def test_a_health_row_misnaming_its_component_covers_nothing():
    rows = [HealthInterval(Component.BACKEND, "proxy", 0, 10, Status.HEALTHY)] + healthy()[1:]
    row = validate_requests([request()], assigned(), rows)[0]
    assert row.status is Status.UNESTABLISHED
    assert row.components["proxy"].covered_ns == 0
