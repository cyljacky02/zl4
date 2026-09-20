"""Control-pipe ownership through real launch and post-capture code paths."""
import os
import tempfile
import unittest
from unittest.mock import Mock, patch

import runner
from test_runner_contract import base


class HoldPlumbing(unittest.TestCase):
    def test_pause_control_is_owned_leading_slowread_argument(self):
        args = runner.actor_argv(['bench', 'slowread', '1001', '10', '8388608', '6000', 'fin'],
                                 'slow.health', 7, 'ab' * 16, 2000000, 8, reader_paused_fd=9)
        self.assertEqual(args[args.index('--reader-paused-fd') + 1], '9')
        self.assertLess(args.index('--reader-paused-fd'), args.index('1001'))
        with self.assertRaises(ValueError):
            runner.actor_argv(['bench', 'rr', '1001'], 'rr.health', 7,
                              'ab' * 16, 2000000, 8, reader_paused_fd=9)

    def test_each_non_proxy_launch_inherits_only_its_readers_and_capture_eof_releases(self):
        with tempfile.TemporaryDirectory() as folder:
            owned = runner.OwnedActors(folder, "ab" * 16, {"generator": 1000000, "backend": 1000000})
            readers = []
            gate_readers = []

            def spawn(argv, **kwargs):
                hold = int(argv[argv.index("--health-hold-fd") + 1])
                passed = kwargs["pass_fds"]
                self.assertIn(hold, passed)
                self.assertNotIn(hold, owned.holds.values())
                readers.append(os.dup(hold))
                if "--measurement-gate-fd" in argv:
                    gate = int(argv[argv.index("--measurement-gate-fd") + 1])
                    self.assertNotEqual(gate, hold)
                    self.assertEqual(set(passed), {hold, gate})
                    gate_readers.append(os.dup(gate))
                else:
                    self.assertEqual(passed, (hold,))
                return Mock(pid=123, poll=Mock(return_value=0), wait=Mock(return_value=0))

            try:
                with patch.object(runner, "digest", return_value="hash"), patch.object(runner, "pin"), \
                     patch.object(runner.subprocess, "Popen", side_effect=spawn):
                    for name, role in (("backend", "backend"), ("slow", "generator"), ("rr", "generator")):
                        owned.launch({"actor_id": name, "role": role, "argv": ["bench", "server", "9000"],
                                      "sha256": "hash", "cpu": 1})
                self.assertEqual(len(set(owned.holds.values())), 3)
                for fd in readers:
                    os.set_blocking(fd, False)
                    with self.assertRaises(BlockingIOError):
                        os.read(fd, 1)  # no EOF while collector still owns writer
                owned.release_generators()
                for fd in gate_readers:
                    self.assertEqual(os.read(fd, 1), b"G")
                for fd in readers:
                    with self.assertRaises(BlockingIOError):
                        os.read(fd, 1)  # measurement release does NOT end evidence
                owned.release_holds()
                for fd in readers:
                    self.assertEqual(os.read(fd, 1), b"")
                owned.release_holds()
            finally:
                owned.close()
                for fd in readers + gate_readers:
                    os.close(fd)

    def test_spawn_failure_closes_both_pipe_pairs(self):
        allocated = []
        real_pipe = os.pipe
        def pipe():
            pair = real_pipe()
            allocated.extend(pair)
            return pair
        with tempfile.TemporaryDirectory() as folder:
            owned = runner.OwnedActors(folder, "ab" * 16)
            with patch.object(runner, "digest", return_value="hash"), patch.object(runner.os, "pipe", side_effect=pipe), \
                 patch.object(runner.subprocess, "Popen", side_effect=OSError("spawn")):
                with self.assertRaises(OSError):
                    owned.launch({"actor_id": "g", "role": "generator", "argv": ["bench", "rr"], "sha256": "hash"})
            self.assertEqual(len(allocated), 4)
            for fd in allocated:
                with self.assertRaises(OSError):
                    os.fstat(fd)
            self.assertEqual(owned.holds, {})
            owned.close()

class FinAdmission(unittest.TestCase):
    def test_fin_options_match_actual_parser_bounds_before_launch(self):
        for index, value in ((3, "0"), (3, "65537"), (4, "131072"), (4, str(1 << 64)),
                             (4, str((1 << 64) // 10 + 1)), (5, "0"), (5, "60000"), (5, str(1 << 64))):
            plan = base()
            slow = next(a for a in plan["actors"] if a.get("mode") == "slow-reader")
            slow["argv"][index] = value
            params = plan["validation"]["row_specs"][0]["shape"]["workload"]["mixed"]["slow_readers"]
            params[{3: "slow_readers", 4: "request_bytes", 5: "pause_ms"}[index]] = int(value)
            with self.subTest(index=index, value=value), self.assertRaisesRegex(ValueError, "FIN options"):
                runner.validate(plan)

    def test_declared_fin_cannot_be_legacy_rst_or_hold(self):
        for mode in ("rst", "hold"):
            plan = base()
            next(a for a in plan["actors"] if a.get("mode") == "slow-reader")["argv"][6] = mode
            with self.subTest(mode=mode), self.assertRaisesRegex(ValueError, "declared FIN lifecycle"):
                runner.validate(plan)
            legacy = base("silent-peer")
            slow = next(a for a in legacy["actors"] if a.get("mode") == "slow-reader")
            slow["argv"][6] = mode
            slow["argv"][5] = "60000"  # FIN deadline bounds do not govern legacy mode
            self.assertIs(runner.validate(legacy), legacy)

    def test_fixed_initial_read_and_one_reader_generator(self):
        for key, value in (("initial_read_bytes", 1), ("slow_reader_generators", 2)):
            plan = base()
            plan["validation"]["row_specs"][0]["shape"]["workload"]["mixed"]["slow_readers"][key] = value
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "FIN"):
                runner.validate(plan)
