import copy
import json
import os
import struct
import tempfile
import unittest

from actor_health import (ACTOR_MAGIC, PROXY_MAGIC, ERRORS, PROXY_ERRORS,
                          PROGRESS, SCENARIO, FrozenStream, clip, decode_actor,
                          decode_proxy, read)
from intervals import health_intervals

EPOCH = "ab" * 16
IDENTITY = {"boot_id": "boot", "procfs_ns": {"device": 1, "inode": 2},
            "tgid": 42, "tid": 43, "start_ticks": 99}
ASSIGNMENT = {"actor_id": "victim", "identity": IDENTITY}


class Lifetimes:
    def __init__(self, begin=0, end=100):
        self.begin, self.end = begin, end

    def resolve(self, tid, begin, end):
        if tid == 43 and self.begin <= begin <= end <= self.end:
            return IDENTITY, [{"file": "proc.jsonl", "line": 1}]
        return None, []


def actor(sequence=1, at=10, kind="start", **updates):
    return {"schema": "zl4-actor-health", "version": 1, "epoch": EPOCH,
            "role": "generator", "mode": "rr", "pid": 42, "tid": 43,
            "sequence": sequence, "at": at, "started": 10, "kind": kind,
            "phase": "setup", "fd": -1, "result": 0,
            "errors": dict.fromkeys(ERRORS, 0), "sent": 0, "received": 0,
            "requests": 0, "pending": 0, **updates}


def wire(rows, magic=ACTOR_MAGIC, flags=0):
    body = bytearray()
    for row in rows:
        payload = row if isinstance(row, bytes) else json.dumps(row).encode()
        frame = struct.pack("<QQ", len(payload), len(payload)) + payload
        body.extend(frame + bytes((-len(frame)) % 8))
    end = 64 + len(body)
    return FrozenStream(magic + struct.pack("<QQQQ", 1, end + 4096, end, flags) + bytes(24) + body,
                        "frozen-health.bin")


def proxy(sequence=1, at=10, phase="loop_entry", **updates):
    return {"kind": "health", "worker": 0, "sequence": sequence,
            "monotonic_ns": at, "record_sequence": sequence,
            "phase": phase, "error_name": None,
            "counters": dict.fromkeys(PROXY_ERRORS, 0),
            "scenario_counters": dict.fromkeys(SCENARIO, 0),
            "progress": dict.fromkeys(PROGRESS, 0), **updates}


class ActorHealthTests(unittest.TestCase):
    def decode(self, rows, **kwargs):
        return decode_actor(wire(rows, **kwargs), ASSIGNMENT, EPOCH, Lifetimes())

    def test_clean_progress_is_not_continuous_health(self):
        rows = self.decode([actor(), actor(2, 20, "progress", requests=1), actor(3, 30, "finish", requests=1)])
        self.assertEqual([r["state"] for r in health_intervals(rows)], ["unknown", "unknown"])
        self.assertIsNone(rows[0]["deadline_ns"])
        self.assertEqual(rows[0]["progress_end"], 1)
        self.assertEqual(len(rows[0]["source_refs"][0]["sha256"]), 64)

    def test_wait_and_retry_not_unhealthy(self):
        rows = self.decode([actor(), actor(2, 20, "wait_enter", phase="epoll"),
                            actor(3, 30, "wait_leave", phase="epoll"),
                            actor(4, 31, "retry", phase="epoll", result=-4),
                            actor(5, 40, "finish")])
        self.assertTrue(all(row["state"] == "unknown" for row in rows))
        self.assertEqual(rows[1]["raw_begin"]["kind"], "wait_enter")
        for errno in (-11, -115):
            self.decode([actor(), actor(2, 20, "retry", result=errno)])

    def test_measurement_gate_is_raw_not_health(self):
        rows = self.decode([actor(), actor(2, 20, "gate_wait", phase="measurement"),
                            actor(3, 30, "gate_release", phase="measurement"),
                            actor(4, 40, "progress", requests=1)])
        self.assertTrue(all(row["state"] == "unknown" for row in rows))
        self.assertEqual(rows[1]["raw_begin"]["kind"], "gate_wait")
        self.assertEqual(clip(rows, 30, 40)[0]["raw_begin"]["kind"], "gate_release")
        with self.assertRaises(ValueError):
            self.decode([actor(), actor(2, 20, "gate_release")])

    def test_errors_preserved_not_stall_attribution(self):
        errors = dict.fromkeys(ERRORS, 0)
        errors["corruption"] = 1
        rows = self.decode([actor(), actor(2, 20, "error", errors=errors)])
        self.assertEqual(rows[0]["state"], "unhealthy")
        self.assertEqual(rows[0]["reason"], "unexpected-error-observed")
        self.assertEqual(rows[0]["counters"]["corruption"], 1)

    def test_missing_brackets_never_extrapolated(self):
        self.assertEqual(self.decode([actor()]), [])
        rows = self.decode([actor(), actor(2, 20, "wait_enter", phase="poll")])
        self.assertEqual(clip(rows, 15, 90)[0]["end_ns"], 20)
        self.assertEqual(clip(rows, 15, 90)[0]["raw_begin_ns"], 10)
        self.assertEqual(clip(rows, 25, 90), [])
        with self.assertRaises(ValueError):
            self.decode([actor(kind="progress")])

    def test_malformed_identity_sequence_and_counters(self):
        changes = [{"sequence": 1}, {"sequence": 3}, {"sequence": True},
                   {"pid": 99}, {"tid": 99}, {"epoch": "cd" * 16},
                   {"role": "backend"}, {"at": 9}, {"started": 2},
                   {"kind": "healthy"}, {"errors": {}}, {"requests": 1.5},
                   {"kind": "retry", "result": -32},
                   {"kind": "wait_leave", "phase": "poll"}]
        for change in changes:
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.decode([actor(), {**actor(2, 20, "state"), **change}])

    def test_exact_lifetime_required_before_clipping(self):
        with self.assertRaises(ValueError):
            decode_actor(wire([actor(), actor(2, 20, "finish")]), ASSIGNMENT, EPOCH, Lifetimes(11, 19))
        wrong = copy.deepcopy(ASSIGNMENT)
        wrong["identity"]["start_ticks"] += 1
        with self.assertRaises(ValueError):
            decode_actor(wire([actor()]), wrong, EPOCH, Lifetimes())

    def test_reject_generic_statement_and_duplicate_json(self):
        for payload in (b'{"kind":"start","kind":"finish"}', b'{"healthy":true}', b'{"n":NaN}'):
            with self.assertRaises(ValueError):
                self.decode([payload])

    def test_counter_regression_and_finish_boundary(self):
        for rows in ([actor(requests=1), actor(2, 20, "progress")],
                     [actor(), actor(2, 20, "finish"), actor(3, 30, "state")]):
            with self.assertRaises(ValueError):
                self.decode(rows)

    def test_committed_reader_ignores_uncommitted_suffix_and_retains_flags(self):
        stream = wire([actor(), actor(2, 20, "finish")], flags=2)
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "health")
            with open(path, "wb") as out:
                out.write(stream.data + b"uncommitted malformed suffix")
            frozen = read(path, live=False)
            self.assertEqual(frozen.data, stream.data)
            rows = decode_actor(frozen, ASSIGNMENT, EPOCH, Lifetimes())
            self.assertEqual(rows[0]["producer_flags"], 2)
            self.assertEqual(rows[0]["state"], "unknown")
            with self.assertRaises(ValueError):
                read(path, max_bytes=64, live=False)

    def test_bad_committed_frames_rejected(self):
        original = wire([actor()]).data
        for offset, value in ((8, 2), (24, len(original) + 8), (64, 0), (72, 1)):
            data = bytearray(original)
            struct.pack_into("<Q", data, offset, value)
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                FrozenStream(bytes(data), "bad").frames()

    def test_source_hash_binds_exact_bytes(self):
        a = self.decode([actor(), actor(2, 20, "progress", requests=1)])
        b = self.decode([actor(), actor(2, 20, "progress", requests=2)])
        self.assertNotEqual(a[0]["source_refs"][0]["sha256"], b[0]["source_refs"][0]["sha256"])

    def test_proxy_health_and_scenario_counters(self):
        header = {"kind": "header", "schema": "zl4-live-evidence", "version": 1,
                  "clock": "MONOTONIC", "run_id": list(range(16)), "worker": 0,
                  "pid": 42, "tid": 43}
        scenario = dict.fromkeys(SCENARIO, 1)
        rows = [header, proxy(), proxy(2, 20, "wait_enter", scenario_counters=scenario),
                proxy(3, 30, "wait_error", error_name="SignalInterrupt", scenario_counters=scenario)]
        decoded = decode_proxy(wire(rows, PROXY_MAGIC), ASSIGNMENT, list(range(16)), 0, Lifetimes())
        self.assertTrue(all(r["state"] == "unknown" for r in health_intervals(decoded)))
        self.assertEqual(decoded[0]["raw_end"]["scenario_counters"], scenario)
        errors = dict.fromkeys(PROXY_ERRORS, 0)
        errors["sq_full"] = 1
        rows.append(proxy(4, 40, counters=errors))
        decoded = decode_proxy(wire(rows, PROXY_MAGIC), ASSIGNMENT, list(range(16)), 0, Lifetimes())
        self.assertEqual(decoded[-1]["state"], "unhealthy")
        rows[-1]["sequence"] = 8
        with self.assertRaises(ValueError):
            decode_proxy(wire(rows, PROXY_MAGIC), ASSIGNMENT, list(range(16)), 0, Lifetimes())


if __name__ == "__main__":
    unittest.main()
