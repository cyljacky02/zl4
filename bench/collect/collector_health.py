"""Authoritative measurements of the collector's own sampling loop.

The scheduled cadence is declared before collection. Late sampling remains raw
and retracts healthy attribution; perf transport health is a separate required
input. Neither a heartbeat nor a live PID is translated into component health.
"""


class CollectorHealth:
    def __init__(self, period_ns, capacity=10000):
        if type(period_ns) is not int or period_ns <= 0 or capacity <= 0:
            raise ValueError("positive sampling period and capacity required")
        self.period_ns = period_ns
        self.capacity = capacity
        self.rows = []
        self.dropped = 0
        self.failures = 0

    def sample(self, scheduled_ns, begin_ns, end_ns, task_observations, error=None):
        if not all(type(x) is int for x in (scheduled_ns, begin_ns, end_ns, task_observations)) or not 0 <= scheduled_ns <= begin_ns <= end_ns or task_observations < 0:
            raise ValueError("invalid collector observation bounds")
        self.failures += int(error is not None)
        row = {"kind": "collector-health-sample", "scheduled_ns": scheduled_ns,
               "begin_ns": begin_ns, "end_ns": end_ns,
               "deadline_ns": scheduled_ns + self.period_ns,
               "observations": task_observations, "error": error,
               "failures": self.failures, "period_ns": self.period_ns}
        if len(self.rows) == self.capacity:
            self.dropped += 1
        else:
            self.rows.append(row)

    def intervals(self, identity, actor_id, transport_ok):
        result = []
        for index, (left, right) in enumerate(zip(self.rows, self.rows[1:])):
            begin, end = left["end_ns"], right["end_ns"]
            if end <= begin:
                continue
            healthy = (transport_ok and not self.dropped and
                       left["error"] is None and right["error"] is None and
                       left["end_ns"] <= left["deadline_ns"] and
                       right["end_ns"] <= right["deadline_ns"] and
                       left["observations"] > 0 and right["observations"] > 0)
            result.append({"actor_id": actor_id, "identity": identity,
                           "begin_ns": begin, "end_ns": end,
                           "state": "healthy" if healthy else "unknown",
                           "progress_begin": index, "progress_end": index + 1,
                           "deadline_ns": right["deadline_ns"],
                           "counters": {"errors": right["failures"], "dropped": self.dropped},
                           "source_refs": [{"file": "collector-health-source.jsonl", "line": index + 1},
                                           {"file": "collector-health-source.jsonl", "line": index + 2}]})
        return result
