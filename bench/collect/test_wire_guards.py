"""Negative wire fixtures isolate guards that adjacent checks must not mask.

These are serialization correctness tests, not Linux or lifecycle evidence.
"""
import tempfile
import unittest
from pathlib import Path

from actor_health import ACTOR_MAGIC, PROXY_MAGIC, FrozenStream
from live_journal import read, lifecycle
from test_live_journal import header, health, event, wire


class WireGuardTests(unittest.TestCase):
    def test_slot_transition_cannot_disappear_when_identity_is_missing(self):
        # No following transition can expose the omission in a hard-stop
        # prefix. The transition itself must be refused before replay skips it.
        identity = dict(connection=42, generation=7, direction=1, slot=5,
                        user_data=1234, zc_pending=0, zc_failed=0, zc_pin=0)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "worker.live"
            for opcode in ("send_zc", "sendmsg_zc"):
                selected = event(1, "send_selected", opcode=opcode, **identity)
                completed = event(2, "send_completed", result=64, cqe_flags=2, **identity)
                notified = event(3, "notification_completed", result=0, cqe_flags=8, **identity)
                released = event(4, "notification_released", result=0, cqe_flags=8, **identity)
                cases = [([selected], "selected"), ([selected, completed], "owed"),
                         ([selected, event(2, "send_completed", result=-12, cqe_flags=0, **identity)],
                          "no-notification"),
                         ([selected, completed, notified], "completion-observed-release-unobserved"),
                         ([selected, completed, notified, released], "released")]
                for prefix, expected in cases:
                    path.write_bytes(wire([header(), *prefix]))
                    history = lifecycle(read(path))
                    self.assertTrue(history["complete"])
                    self.assertEqual(history["connections"][0]["slots"][0]["state"], expected)
                    last = prefix[-1]
                    required = ("connection", "generation", "direction", "slot", "user_data")
                    if last["record"]["event"]["kind"] == "send_completed":
                        required += ("result", "cqe_flags")
                    for field in required:
                        for absent in (False, True):
                            broken = dict(last["record"]["event"])
                            if absent:
                                del broken[field]
                            else:
                                broken[field] = None
                            bad = {**last, "record": {**last["record"], "event": broken}}
                            with self.subTest(state=expected, opcode=opcode, field=field, absent=absent):
                                path.write_bytes(wire([header(), *prefix[:-1], bad]))
                                with self.assertRaisesRegex(ValueError, "transition missing"):
                                    lifecycle(read(path))

    def test_more_byte_completion_requires_slot_even_without_prior_selection(self):
        # Structural read checks F_MORE independently of the replay's selected
        # operation lookup; neither guard may mask the other's deletion.
        identity = dict(connection=42, generation=7, direction=1, user_data=1234,
                        result=64, cqe_flags=2)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "worker.live"
            path.write_bytes(wire([header(), event(1, "send_completed", slot=5, **identity)]))
            self.assertTrue(read(path)["loss_free"])
            path.write_bytes(wire([header(), event(1, "send_completed", **identity)]))
            with self.assertRaisesRegex(ValueError, "slot transition missing identity"):
                read(path)

    def test_copying_completion_without_slot_remains_replayable(self):
        identity = dict(connection=42, generation=7, direction=1, user_data=1234)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "worker.live"
            path.write_bytes(wire([header(),
                event(1, "send_selected", opcode="send", **identity),
                event(2, "send_completed", result=64, cqe_flags=0, **identity)]))
            history = lifecycle(read(path))
            self.assertTrue(history["complete"])
            self.assertEqual(history["connections"][0]["slots"], [])

    def test_stale_notification_diagnostic_cannot_establish_history(self):
        # tcp.dispatch's stale branch retains raw generation/direction but no
        # user_data. It is a diagnostic, never a valid correlated lifecycle.
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "worker.live"
            path.write_bytes(wire([header(), event(1, "notification_completed",
                connection=42, generation=7, direction=1, slot=5, result=0, cqe_flags=8)]))
            with self.assertRaisesRegex(ValueError, "slot transition missing identity"):
                lifecycle(read(path))

    def test_health_clock_regression_is_rejected_without_a_later_event(self):
        # Event clocks are valid; only the health frame moves backwards.
        good = [header(), event(1, "worker_ready"), health(1, 1, at=2)]
        bad = [*good, health(2, 1, at=1)]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "worker.live"
            path.write_bytes(wire(good))
            self.assertTrue(read(path)["loss_free"])
            path.write_bytes(wire(bad))
            with self.assertRaisesRegex(ValueError, "health clock regression"):
                read(path)

    def test_truthfully_unclean_summary_is_not_admitted_for_replay(self):
        # loss_free agrees with all counters, so the consistency test alone
        # cannot reject this wire. A truthful loss report is not clean history.
        summary = dict(worker=0, enabled=True, capacity=100, recorded=1,
                       attempted=1, dropped=0, clock_regressions=0,
                       clock_failures=0, uncorrelated_cancels=0, loss_free=True)
        cases = [dict(summary, enabled=False, loss_free=False),
                 dict(summary, attempted=2, dropped=1, loss_free=False)]
        cases += [dict(summary, **{name: 1, "loss_free": False})
                  for name in ("clock_regressions", "clock_failures", "uncorrelated_cancels")]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "worker.live"
            prefix = [header(), event(1, "worker_ready")]
            path.write_bytes(wire([*prefix, dict(kind="summary", summary=summary)]))
            self.assertTrue(read(path)["loss_free"])
            for value in cases:
                with self.subTest(summary=value):
                    path.write_bytes(wire([*prefix, dict(kind="summary", summary=value)]))
                    with self.assertRaisesRegex(ValueError, "summary recorder failure"):
                        read(path)

    def test_unknown_live_flags_are_rejected_not_merely_reported_lossy(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "worker.live"
            # Known sticky bits remain readable but retract loss-free evidence.
            for flags in (1, 2, 4, 7):
                path.write_bytes(wire([header()], flags=flags))
                self.assertFalse(read(path)["loss_free"])
            for flags in (8, 1 << 63):
                with self.subTest(flags=flags):
                    path.write_bytes(wire([header()], flags=flags))
                    with self.assertRaisesRegex(ValueError, "bounds/version/flags"):
                        read(path)

    def test_frozen_extent_equals_the_supplied_bytes(self):
        # Both live and actor frozen prefixes have no uncommitted suffix.
        # LiveReader may ignore a live suffix; FrozenStream may not silently
        # hash it while presenting only the smaller prefix as its evidence.
        for magic in (ACTOR_MAGIC, PROXY_MAGIC):
            raw = wire([header()])
            raw[:8] = magic
            with self.subTest(magic=magic):
                FrozenStream(bytes(raw), "fixture").frames()
                with self.assertRaisesRegex(ValueError, "wire header/bounds"):
                    FrozenStream(bytes(raw) + bytes(8), "fixture").frames()

    def test_each_reserved_frozen_header_byte_must_be_zero(self):
        for magic in (ACTOR_MAGIC, PROXY_MAGIC):
            for offset in range(40, 64):
                raw = wire([header()])
                raw[:8] = magic
                raw[offset] = 1
                with self.subTest(magic=magic, offset=offset):
                    with self.assertRaisesRegex(ValueError, "wire header/bounds"):
                        FrozenStream(bytes(raw), "fixture").frames()

    def test_frozen_frame_ceiling_at_the_exact_boundary(self):
        for magic in (ACTOR_MAGIC, PROXY_MAGIC):
            for length in (16384, 16385):
                # Valid JSON at both lengths; commit, extent and padding agree.
                payload = b'{"x":"' + b'x' * (length - 8) + b'"}'
                self.assertEqual(len(payload), length)
                raw = wire([payload])
                raw[:8] = magic
                with self.subTest(magic=magic, length=length):
                    stream = FrozenStream(bytes(raw), "fixture")
                    if length == 16384:
                        self.assertEqual(len(stream.frames()[2]), 1)
                    else:
                        with self.assertRaisesRegex(ValueError, "invalid committed frame"):
                            stream.frames()


if __name__ == "__main__":
    unittest.main()
