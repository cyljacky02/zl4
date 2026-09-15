"""Authoritative measurements of the collector's own sampling loop.

The scheduled cadence is declared before collection. Late sampling remains raw
and retracts healthy attribution; perf transport health is a separate required
input. Neither a heartbeat nor a live PID is translated into component health.

A sampling period and a responsiveness deadline are different numbers. The
period is this sampler's own configuration, chosen before collection and
stamped on every observation; the deadline is the component's declared bound
on the interval between two consecutive publications, exactly as for the actor
and proxy wires (ADR-0027). The period must be at least as tight as the bound
it is judged against -- a sampler scheduled less often than the bound could
never meet it -- and that is a real check on the sampler that actually ran,
not a restatement of a value the plan handed it.

The collector is also the one component whose lifetime is not externally
bracketed, because the sampler that would supply the bracket is the thing
being judged; see the ADR.
"""
SOURCE = "collector-health-source.jsonl"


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

    def next_schedule(self, scheduled_ns, end_ns):
        """When the next sample is due, given the one that just ended.

        Advancing by exactly one period regardless of when the sample actually
        ran makes a single interruption late, and then every sample after it
        late as well until the schedule catches up -- reporting one stall
        hundreds of times and burying it. Re-anchoring reports the stall once,
        against the deadline it actually blew, and does not soften the next
        one: a sampler that is simply slower than its period still misses
        every deadline, because this moves the *next* deadline, never the
        current one. See ADR-0027 for the run this was measured on.
        """
        if type(scheduled_ns) is not int or type(end_ns) is not int:
            raise ValueError("exact schedule and completion instants required")
        return max(scheduled_ns + self.period_ns, end_ns)


def intervals(rows, dropped, binding, transport_ok, domain, source=SOURCE):
    """Replay the sampler's durable rows as this component's health.

    Every row must state a sampling period at least as tight as the declared
    bound, and the deadline that period implies. A row that does not is a
    fault rather than a skipped sample: the sampler was scheduled too loosely
    to answer the question, or the file was written by some other run, and
    either way the statement would be made against a bound nothing kept.

    The domain is applied when the interval is built, not afterwards, for the
    same reason `actor_health._intervals` applies it there (ADR-0026) --
    punctuality is judged on the sampler's own timestamps and clipping must
    not be able to make a late sample look prompt.
    """
    if type(dropped) is not int or dropped < 0:
        raise ValueError("collector sample drop count required")
    required = ("scheduled_ns", "begin_ns", "end_ns", "deadline_ns", "observations",
                "failures", "period_ns")
    for index, row in enumerate(rows, 1):
        if (row.get("kind") != "collector-health-sample"
                or any(type(row.get(key)) is not int for key in required)
                or row["period_ns"] > binding.deadline_ns
                or row["deadline_ns"] != row["scheduled_ns"] + row["period_ns"]
                or not 0 <= row["scheduled_ns"] <= row["begin_ns"] <= row["end_ns"]
                or row["observations"] < 0 or row["failures"] < 0
                or not (row.get("error") is None or isinstance(row.get("error"), str))):
            raise ValueError("collector health sample %d is not the declared cadence" % index)
    result = []
    for index, (left, right) in enumerate(zip(rows, rows[1:])):
        admitted = domain.admit(left["end_ns"], right["end_ns"])
        if admitted is None:
            continue
        # Two separate conditions, and the second is the one the deadline
        # actually means. A sample meeting its own scheduled slot bounds when
        # it *started* relative to the grid, and because a sample that
        # finishes early leaves its successor a slot ending two periods after
        # the first one's completion, the slot alone admits a gap of nearly
        # twice the declared bound. The bound is a statement about the
        # interval between two publications, so that interval is measured
        # directly -- exactly as the actor and proxy wires are judged.
        # A sampling failure is an observed error, exactly as on the actor
        # wire, and it names the interval it was seen in. `dropped` and a lost
        # perf transport are not: they are missing evidence about this
        # sampler, not a fault of it, so they read `unknown`.
        bad = left["error"] is not None or right["error"] is not None
        healthy = (not bad and transport_ok and not dropped and
                   left["end_ns"] <= left["deadline_ns"] and
                   right["end_ns"] <= right["deadline_ns"] and
                   right["end_ns"] - left["end_ns"] <= binding.deadline_ns and
                   left["observations"] > 0 and right["observations"] > 0)
        result.append(binding.row(
            begin_ns=admitted[0], end_ns=admitted[1],
            state="unhealthy" if bad else "healthy" if healthy else "unknown",
            reason=("sampling-error-observed" if bad else
                    "sampled-within-declared-period" if healthy
                    else "collector-cadence-or-transport-unestablished"),
            progress_begin=index, progress_end=index + 1,
            # The instant the next publication was owed, which is what a
            # health statement's deadline means everywhere. The sampler's own
            # scheduled slot is a different quantity and stays in the raw
            # source file rather than being reported as this one.
            deadline_ns=left["end_ns"] + binding.deadline_ns,
            counters={"errors": right["failures"], "dropped": dropped},
            source_refs=[{"file": source, "line": index + 1},
                         {"file": source, "line": index + 2}],
            raw_begin_ns=left["end_ns"], raw_end_ns=right["end_ns"]))
    return result
