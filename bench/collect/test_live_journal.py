"""Exported wire seam fixtures, not kernel/notification runtime evidence."""
import json
import struct
import tempfile
import unittest
from pathlib import Path
from live_journal import read, lifecycle


def header(pid=123):
    return dict(kind="header", schema="zl4-live-evidence", version=1,
                run_id=list(range(16)), worker=0, pid=pid, tid=pid,
                capacity=100, clock="MONOTONIC")


def event(sequence, kind, **fields):
    return dict(kind="event", record=dict(worker=0, sequence=sequence,
                monotonic_ns=sequence, event=dict(kind=kind, **fields)))


def wire(frames):
    raw = bytearray(64)
    raw[:8] = b"ZL4LIVE1"
    for frame in frames:
        payload = frame if isinstance(frame, bytes) else json.dumps(frame, separators=(",", ":")).encode()
        raw.extend(struct.pack("<QQ", len(payload), len(payload)) + payload)
        raw.extend(b"\0" * (-len(raw) % 8))
    struct.pack_into("<QQQQ", raw, 8, 1, 65536, len(raw), 0)
    return raw


class LiveJournalTests(unittest.TestCase):
    def test_schema_and_exact_numeric_identity_are_required(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "worker.live"
            for frame in ({"kind": "header"}, {**header(), "worker": True},
                          {**header(), "version": 1.0}):
                p.write_bytes(wire([frame]))
                with self.subTest(frame=frame), self.assertRaises(ValueError):
                    read(p)

    def test_owed_notification_survives_prefix_without_summary(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "worker.live"
            identity = dict(connection=42, generation=7, direction=1, slot=5,
                            user_data=1234, refs=2, zc_pending=0, zc_failed=0, zc_pin=0)
            p.write_bytes(wire([header(),
                event(1, "send_selected", opcode="send_zc", **identity),
                event(2, "send_completed", result=-12, cqe_flags=2, **identity),
                event(3, "send_state_settled", **{**identity, "zc_pending":32, "zc_failed":32})]))
            result = lifecycle(read(p))
            self.assertTrue(result["complete"])
            self.assertFalse(result["summary_observed"])
            state = result["connections"][0]
            self.assertEqual((state["zc_pending"], state["zc_failed"]), (32, 32))
            self.assertEqual(state["slots"][0]["state"], "owed")

    def test_duplicate_fields_gap_clock_and_torn_commits_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "worker.live"
            bad = [wire([json.dumps(header()).replace('"worker": 0', '"worker": 0, "worker": 0').encode()]),
                   wire([header(), event(2, "worker_ready")]),
                   wire([header(), event(1, "worker_ready"), {**event(2, "worker_stopped"),
                       "record": {**event(2, "worker_stopped")["record"], "monotonic_ns":0}}])]
            torn = wire([header()]); struct.pack_into("<Q", torn, 72, 1); bad.append(torn)
            for raw in bad:
                p.write_bytes(raw)
                with self.assertRaises(ValueError): read(p)

    def test_notification_completion_alone_does_not_release_slot(self):
        identity = dict(connection=1, generation=2, direction=0, slot=0,
                        user_data=99, zc_pending=0, zc_failed=0, zc_pin=0)
        frames = [header(), event(1, "send_selected", opcode="sendmsg_zc", **identity),
                  event(2, "send_completed", result=1024, cqe_flags=2, **identity),
                  event(3, "notification_completed", result=0, cqe_flags=8,
                        **{**identity, "zc_pending":1})]
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "worker.live"
            p.write_bytes(wire(frames))
            self.assertEqual(lifecycle(read(p))["connections"][0]["slots"][0]["state"],
                             "completion-observed-release-unobserved")
            p.write_bytes(wire(frames + [event(4, "notification_released", result=0,
                                             cqe_flags=8, **identity)]))
            self.assertEqual(lifecycle(read(p))["connections"][0]["slots"][0]["state"], "released")
            p.write_bytes(wire(frames + [event(4, "send_selected", opcode="send_zc", **identity)]))
            with self.assertRaises(ValueError): lifecycle(read(p))

    def test_uncommitted_suffix_ignored_and_archive_end_frozen(self):
        with tempfile.TemporaryDirectory() as d:
            p, archive = Path(d) / "worker.live", Path(d) / "archive"
            raw = wire([header()]); end = len(raw)
            p.write_bytes(raw + b"uncommitted dead producer suffix")
            result = read(p, archive)
            self.assertEqual(result["end"], end)
            self.assertEqual(archive.stat().st_size, end)
            self.assertEqual(read(archive)["frames"], [header()])

if __name__ == "__main__":
    unittest.main()
