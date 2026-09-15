import unittest

from actor_health import CoverageDomain, ProducerBinding
from collector_health import CollectorHealth, intervals

IDENTITY = {"boot_id": "boot", "procfs_ns": {"device": 1, "inode": 2},
            "tgid": 7, "tid": 7, "start_ticks": 3}
ASSIGNMENT = {"thread_id": "collector:7", "actor_id": "collector",
              "component_id": "collector", "identity": IDENTITY}
DOMAIN = CoverageDomain(0, 1_000)


def binding(deadline=10):
    return ProducerBinding("collector", "collector", "collector", deadline, ASSIGNMENT)


def replay(health, transport_ok=True, deadline=10, domain=DOMAIN):
    return intervals(health.rows, health.dropped, binding(deadline), transport_ok, domain)


class CollectorHealthTests(unittest.TestCase):
    def test_late_or_lost_observation_is_unknown(self):
        h = CollectorHealth(10)
        h.sample(0, 0, 10, 1)
        h.sample(10, 10, 25, 1)
        row, = replay(h)
        self.assertEqual(row["state"], "unknown")
        self.assertEqual(row["reason"], "collector-cadence-or-transport-unestablished")

    def test_complete_source_is_healthy_only_with_transport(self):
        h = CollectorHealth(10)
        h.sample(0, 0, 5, 1)
        h.sample(5, 5, 10, 1)
        row, = replay(h)
        self.assertEqual(row["state"], "healthy")
        self.assertEqual(row["component_id"], "collector")
        self.assertEqual(row["thread_id"], "collector:7")
        self.assertEqual(replay(h, transport_ok=False)[0]["state"], "unknown")

    def test_overflow_is_sticky(self):
        h = CollectorHealth(10, capacity=1)
        h.sample(0, 0, 5, 1)
        h.sample(5, 5, 10, 1)
        self.assertEqual(h.dropped, 1)

    def test_a_dropped_sample_retracts_every_interval(self):
        h = CollectorHealth(10)
        h.sample(0, 0, 5, 1)
        h.sample(5, 5, 10, 1)
        self.assertEqual(intervals(h.rows, 1, binding(), True, DOMAIN)[0]["state"], "unknown")

    def test_the_declared_deadline_must_be_the_period_the_sampler_recorded(self):
        """A consistency check, not an independent verification: the runner
        configures the sampler from this same value, so in production the two
        agree by construction. What it catches is a source file some other run
        wrote, judged against a cadence its sampler never kept."""
        h = CollectorHealth(10)
        h.sample(0, 0, 5, 1)
        h.sample(5, 5, 10, 1)
        with self.assertRaisesRegex(ValueError, "not the declared cadence"):
            replay(h, deadline=11)

    def test_a_row_that_is_not_a_sample_is_a_fault_not_a_skip(self):
        h = CollectorHealth(10)
        h.sample(0, 0, 5, 1)
        h.sample(5, 5, 10, 1)
        for label, mutation in (("kind", {"kind": "something-else"}),
                                ("deadline", {"deadline_ns": 99}),
                                ("type", {"observations": "one"})):
            rows = [dict(h.rows[0], **mutation), h.rows[1]]
            with self.subTest(label=label), \
                    self.assertRaisesRegex(ValueError, "not the declared cadence"):
                intervals(rows, 0, binding(), True, DOMAIN)

    def test_the_domain_is_applied_when_the_interval_is_built(self):
        h = CollectorHealth(10)
        h.sample(0, 0, 5, 1)
        h.sample(5, 5, 10, 1)
        row, = replay(h, domain=CoverageDomain(7, 9))
        self.assertEqual((row["begin_ns"], row["end_ns"]), (7, 9))
        self.assertEqual((row["raw_begin_ns"], row["raw_end_ns"]), (5, 10))
        self.assertEqual(replay(h, domain=CoverageDomain(20, 30)), [])

    def test_a_clipped_late_sample_stays_late(self):
        # The same rule as the actor wire: punctuality is judged on the
        # sampler's own timestamps, so narrowing the domain onto the tail of a
        # late interval must not make it read as prompt.
        h = CollectorHealth(10)
        h.sample(0, 0, 5, 1)
        h.sample(5, 5, 40, 1)
        row, = replay(h, domain=CoverageDomain(38, 40))
        self.assertEqual(row["state"], "unknown")

    def test_a_stall_is_reported_once_not_smeared_over_every_later_sample(self):
        """Advancing the schedule by one period per sample made one
        interruption late and then every sample after it late until the grid
        caught up. Re-anchoring reports the stall against the deadline it
        actually blew (ADR-0027)."""
        h = CollectorHealth(10)
        scheduled = 0
        for begin, end in ((0, 5), (10, 500), (500, 505), (510, 515)):
            h.sample(scheduled, begin, end, 1)
            scheduled = h.next_schedule(scheduled, end)
        self.assertEqual([row["end_ns"] > row["deadline_ns"] for row in h.rows],
                         [False, True, False, False])
        self.assertEqual([row["state"] for row in replay(h)],
                         ["unknown", "unknown", "healthy"])

    def test_re_anchoring_does_not_forgive_a_sampler_slower_than_its_period(self):
        h = CollectorHealth(10)
        scheduled = 0
        for index in range(4):
            begin = index * 15
            h.sample(scheduled, begin, begin + 15, 1)
            scheduled = h.next_schedule(scheduled, begin + 15)
        self.assertTrue(all(row["end_ns"] > row["deadline_ns"] for row in h.rows[1:]))
        self.assertEqual({row["state"] for row in replay(h)}, {"unknown"})


if __name__ == "__main__":
    unittest.main()
