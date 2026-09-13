import unittest
from collector_health import CollectorHealth

class CollectorHealthTests(unittest.TestCase):
    def test_late_or_lost_observation_is_unknown(self):
        h = CollectorHealth(10)
        h.sample(0, 0, 10, 1)
        h.sample(10, 10, 25, 1)
        row, = h.intervals({"tid": 1}, "collector", True)
        self.assertEqual(row["state"], "unknown")

    def test_complete_source_is_healthy_only_with_transport(self):
        h = CollectorHealth(10)
        h.sample(0, 0, 5, 1)
        h.sample(5, 5, 10, 1)
        row, = h.intervals({"tid": 1}, "collector", True)
        self.assertEqual(row["state"], "healthy")
        self.assertEqual(h.intervals({"tid": 1}, "collector", False)[0]["state"], "unknown")

    def test_overflow_is_sticky(self):
        h = CollectorHealth(10, capacity=1)
        h.sample(0, 0, 5, 1)
        h.sample(5, 5, 10, 1)
        self.assertEqual(h.dropped, 1)

if __name__ == "__main__":
    unittest.main()
