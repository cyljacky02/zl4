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


def health(sequence, record_sequence, phase="iteration_end", at=None, **fields):
    """One owner-thread health frame, shaped exactly as `evidence_linux` writes it.

    `record_sequence` is the recorder's attempted count, which is why it is a
    separate argument from the wire's recorded event count: run 7's proxy wire
    is precisely the case where the two part company.
    """
    return dict(kind="health", version=2, period_ns=1, suppressed=0,
                waiting=phase == "wait_enter", worker=0, sequence=sequence,
                monotonic_ns=sequence if at is None else at,
                record_sequence=record_sequence, phase=phase, error_name=None,
                counters=dict(io_errors=0, stale_gen=0, stale_free=0, bundle_desync=0,
                              sq_full=0, cq_overflow=0),
                scenario_counters=dict(timeouts=0, peer_resets=0, buf_exhausted=0, zc_enomem=0),
                progress=dict(loop_iterations=0, enters=0, cqes=0, bytes_up=0,
                              bytes_down=0, conns_accepted=0, conns_closed=0),
                **fields)


def wire(frames, flags=0):
    raw = bytearray(64)
    raw[:8] = b"ZL4LIVE1"
    for frame in frames:
        payload = frame if isinstance(frame, bytes) else json.dumps(frame, separators=(",", ":")).encode()
        raw.extend(struct.pack("<QQ", len(payload), len(payload)) + payload)
        raw.extend(b"\0" * (-len(raw) % 8))
    struct.pack_into("<QQQQ", raw, 8, 1, 65536, len(raw), flags)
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

    def test_a_dropped_record_is_reported_as_a_drop_not_as_an_identity_fault(self):
        """Run 7's shape: the recorder fills, then health keeps counting attempts.

        The producer writes `recorder.attempted` into `record_sequence`, so
        once the record ring is full that number runs ahead of the event
        frames on the wire. The old check demanded equality and reported the
        divergence as "health identity/sequence", which named the wrong
        object: the wire's identity and its health sequence were both intact.
        """
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "worker.live"
            p.write_bytes(wire([header(), event(1, "worker_ready"), health(1, 1),
                                health(2, 17), health(3, 32)], flags=3))
            with self.assertRaisesRegex(ValueError, "recorder dropped 16 of 17 attempted records"):
                read(p)

    def test_a_refusal_carries_the_producer_flags_and_committed_extent(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "worker.live"
            raw = wire([header(), event(1, "worker_ready"), health(1, 9)], flags=3)
            p.write_bytes(raw)
            with self.assertRaises(ValueError) as caught:
                read(p)
            self.assertIn("sticky flags 3, 3 committed frames, end %d of 65536 bytes" % len(raw),
                          str(caught.exception))

    def test_health_identity_and_attempt_regression_stay_separate_faults(self):
        with tempfile.TemporaryDirectory() as d:
            cases = [([header(), health(2, 0)], "health identity/sequence"),
                     ([header(), dict(health(1, 0), worker=1)], "health identity/sequence"),
                     ([header(), event(1, "worker_ready"), event(2, "worker_stopped"),
                       health(1, 2, at=3), health(2, 1, at=4)],
                      "health record attempt behind the recorded count")]
            for index, (frames, expected) in enumerate(cases):
                p = Path(d) / ("worker-%d.live" % index)
                p.write_bytes(wire(frames))
                with self.subTest(expected=expected), self.assertRaisesRegex(ValueError, expected):
                    read(p)

    def test_a_loss_free_wire_still_admits_equal_attempt_and_record_counts(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "worker.live"
            p.write_bytes(wire([header(), event(1, "worker_ready"), health(1, 1),
                                health(2, 1), event(2, "worker_stopped"), health(3, 2)]))
            self.assertTrue(lifecycle(read(p))["complete"])

    def test_a_single_dropped_record_is_still_a_drop(self):
        """The count is not the point; the hole is."""
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "worker.live"
            p.write_bytes(wire([header(), event(1, "worker_ready"), health(1, 2)]))
            with self.assertRaisesRegex(ValueError, "recorder dropped 1 of 2 attempted records"):
                read(p)

    def test_a_flag_raised_during_the_copy_is_kept(self):
        """The freeze re-reads the header after copying and unions the flags.

        Losing that union makes a producer that overflowed *while* the
        collector was copying read loss-free, and `complete` is what the
        blocking `live-journal-not-loss-free` gap is computed from. The second
        header read is intercepted rather than the file mutated, because the
        race it models cannot be staged from outside the reader.
        """
        import live_journal
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "worker.live"
            p.write_bytes(wire([header(), event(1, "worker_ready")]))
            real, reads = live_journal._exact, []

            def exact(fd, length, offset):
                data = real(fd, length, offset)
                if offset == 0:
                    reads.append(1)
                    if len(reads) == 2:      # the re-read, after the payload copy
                        data = bytearray(data)
                        struct.pack_into("<Q", data, 32, 1)
                        return bytes(data)
                return data

            live_journal._exact = exact
            try:
                result = read(p)
            finally:
                live_journal._exact = real
            self.assertEqual(len(reads), 2)
            self.assertEqual(result["flags"], 1)
            self.assertFalse(result["loss_free"])
            self.assertFalse(lifecycle(result)["complete"])

    def test_a_replayable_prefix_that_is_not_loss_free_is_not_complete(self):
        """The wire filled its preallocation: nothing is torn, nothing is whole."""
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "worker.live"
            p.write_bytes(wire([header(), event(1, "worker_ready")], flags=1))
            result = lifecycle(read(p))
            self.assertEqual(result["kind"], "live-journal-history")
            self.assertFalse(result["complete"])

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
