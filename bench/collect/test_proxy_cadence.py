"""Cadenced proxy payload admission, separate from lifecycle replay."""
import struct
import tempfile
import unittest
from pathlib import Path

from actor_health import (PROXY_MAGIC, FrozenStream, decode_proxy,
                          proxy_journal_bytes)
from live_journal import read
from test_actor_health import (DOMAIN, PROXY_BINDING, binding, lifetimes,
                               proxy, wire)
from test_live_journal import header, health, wire as live_wire


class ProxyCadenceTests(unittest.TestCase):
    def decode(self, rows, **kwargs):
        h = dict(header(42), tid=43, capacity=100)
        return decode_proxy(wire([h, *rows], PROXY_MAGIC),
                            kwargs.get("binding", PROXY_BINDING),
                            list(range(16)), 0, lifetimes(), DOMAIN)

    def test_consumer_shape_and_capacity_are_pinned_to_zig_producer(self):
        import re
        from live_journal import HEALTH_FIELDS, HEALTH_PAYLOAD_BYTES
        root = Path(__file__).resolve().parents[2]
        paths = [root / "src" / name for name in
                 ("evidence_linux.zig", "evidence_live.zig", "main.zig", "worker.zig")]
        if any(not path.exists() for path in paths):
            self.skipTest("proxy producer sources are not beside this decoder copy")
        producer, live, main, worker = [path.read_text(encoding="utf-8") for path in paths]
        emitted = re.search(r'publishHealth\(\.\{ \.kind = "health".*?\}\)',
                            producer, re.S)
        dispatch = re.search(r'fn publishHealth\(.*?\n    \}', producer, re.S)
        self.assertIsNotNone(dispatch)
        self.assertIn('try self.journal.appendBounded(value, live.health_payload_bytes);', dispatch.group())
        self.assertIn('try self.streamJson(.health, value, live.health_payload_bytes);', dispatch.group())
        bounded = re.search(r'fn streamJson\(.*?\n    \}', producer, re.S)
        self.assertIsNotNone(bounded)
        self.assertIn('var scratch: [capacity]u8', bounded.group())
        self.assertIn('std.Io.Writer.fixed(&scratch)', bounded.group())
        self.assertIn('try self.stream.?.append(kind, writer.buffered())', bounded.group())
        self.assertIsNotNone(emitted)
        depth, keys = 0, set()
        for token in re.finditer(r'\{|\}|\.([a-z_]+)\s*=', emitted.group()):
            if token.group() == "{":
                depth += 1
            elif token.group() == "}":
                depth -= 1
            elif depth == 1:
                keys.add(token.group(1))
        self.assertEqual(keys, HEALTH_FIELDS)
        self.assertIn('.version = 2,', emitted.group())
        self.assertIn('.period_ns = self.health_period_ns,', emitted.group())
        capacity = re.search(r'pub const health_payload_bytes = (\d+);', live)
        self.assertIsNotNone(capacity)
        self.assertEqual(int(capacity.group(1)), HEALTH_PAYLOAD_BYTES)
        self.assertIn('return self.appendBounded(value, 16384);', live)
        self.assertIn('var scratch: [capacity]u8', live)
        self.assertIn('const size = @min(@as(usize, 256 << 20), header_size + 16384 + @as(usize, capacity) * 2048);', live)
        self.assertIn('health_period_ns = parseHealthPeriod(wrk.evidence_enabled, health_period_ns, args.next())', main)
        self.assertIn('.health_period_ns = if (comptime wrk.evidence_enabled) health_period_ns else {}', main)
        self.assertIn('self.trace.health_period_ns = self.shared.health_period_ns;', worker)

    def test_an_explicit_error_name_is_not_ignored_on_a_regular_phase(self):
        rows = self.decode([proxy(), proxy(2, 11, error_name="ObservedError")])
        self.assertEqual(rows[0]["state"], "unhealthy")

    def test_payload_echo_and_state_are_checked(self):
        good = [proxy(), proxy(2, 20)]
        self.assertEqual(len(self.decode(good)), 1)
        for change in ({"version": 1}, {"version": True}, {"period_ns": 0},
                       {"period_ns": 2}, {"period_ns": True},
                       {"suppressed": -1}, {"suppressed": True},
                       {"waiting": 1}, {"phase": "wait_enter", "waiting": False},
                       {"phase": "wait_return", "waiting": True},
                       {"phase": "wait_error", "waiting": True},
                       {"phase": "loop_exit", "waiting": True},
                       {"phase": "worker_stopped", "waiting": True},
                       {"phase": "worker_init_failed", "waiting": True}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.decode([good[0], dict(good[1], **change)])

    def test_suppressed_wait_entry_does_not_require_an_invented_pair(self):
        rows = self.decode([proxy(suppressed=2),
                            proxy(2, 20, "wait_return", suppressed=8, waiting=False)])
        self.assertEqual(len(rows), 1)
        self.assertFalse(rows[0]["raw_end"]["waiting"])
        with self.assertRaisesRegex(ValueError, "regression"):
            self.decode([proxy(suppressed=2), proxy(2, 20, suppressed=1)])

    def test_proxy_allocation_model_matches_wire_not_actor_capacity(self):
        self.assertEqual(proxy_journal_bytes(65536), 134234176)
        self.assertEqual(proxy_journal_bytes((1 << 24) - 1), 256 << 20)
        for capacity in (0, True, 1 << 24):
            with self.subTest(capacity=capacity), self.assertRaises(ValueError):
                proxy_journal_bytes(capacity)
        raw = wire([dict(header(42), tid=43), proxy(), proxy(2, 20)], PROXY_MAGIC)
        data = bytearray(raw.data)
        struct.pack_into("<Q", data, 16, 256 << 20)
        with self.assertRaisesRegex(ValueError, "disagrees with the capacity model"):
            decode_proxy(FrozenStream(bytes(data), "wrong-allocation"), PROXY_BINDING,
                         list(range(16)), 0, lifetimes(), DOMAIN)

    def test_health_frame_cannot_spend_the_provenance_frame_allowance(self):
        # Fits the generic 16 KiB framing limit, but not health's 2 KiB buffer.
        with self.assertRaisesRegex(ValueError, "producer frame ceiling"):
            self.decode([proxy(), proxy(2, 20, error_name="x" * 2048)])
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "worker.live"
            frame = dict(health(1, 0), error_name="x" * 2048)
            path.write_bytes(live_wire([header(), frame]))
            with self.assertRaisesRegex(ValueError, "health payload exceeds producer ceiling"):
                read(path)

    def test_live_replay_checks_cadence_constancy_and_self_describing_wait(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "worker.live"
            prefix = [header(), health(1, 0)]
            for change in ({"version": 1}, {"period_ns": 2}, {"waiting": 1},
                           {"phase": "wait_enter", "waiting": False},
                           {"phase": "wait_return", "waiting": True},
                           {"phase": "wait_error", "waiting": True},
                           {"phase": "loop_exit", "waiting": True},
                           {"phase": "worker_stopped", "waiting": True},
                           {"phase": "worker_init_failed", "waiting": True}):
                with self.subTest(change=change):
                    path.write_bytes(live_wire([*prefix, dict(health(2, 0), **change)]))
                    with self.assertRaises(ValueError):
                        read(path)
            path.write_bytes(live_wire([header(), dict(health(1, 0), suppressed=2),
                                        dict(health(2, 0), suppressed=1)]))
            with self.assertRaisesRegex(ValueError, "suppression counter regressed"):
                read(path)

    def test_standalone_zero_cadence_is_not_a_declared_a5_cadence(self):
        # Standalone evidence is still replayable, but cannot satisfy an A5
        # declaration by silently assuming the period omitted from its argv.
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "worker.live"
            path.write_bytes(live_wire([header(), dict(health(1, 0), period_ns=0)]))
            self.assertTrue(read(path)["loss_free"])
        with self.assertRaisesRegex(ValueError, "cadence echo"):
            self.decode([proxy(period_ns=0), proxy(2, 20, period_ns=0)])
        with self.assertRaisesRegex(ValueError, "requires a declared publication cadence"):
            self.decode([], binding=binding(component="proxy", period=None))


class RunnerProxyCadenceTests(unittest.TestCase):
    def test_shared_proxy_allocation_not_actor_allocation_gates_the_plan(self):
        import copy
        import runner
        from test_runner_contract import base
        plan = copy.deepcopy(base())
        plan["health_periods"]["proxy"] = 4_000_000
        runner.validate(plan)
        plan["health_periods"]["proxy"] = 2_000_000
        with self.assertRaisesRegex(ValueError, "proxy cadence.*past the journal's cadence share"):
            runner.validate(plan)

    def test_proxy_launch_receives_the_declared_cadence(self):
        from unittest.mock import Mock, patch
        import runner
        with tempfile.TemporaryDirectory() as directory:
            owned = runner.OwnedActors(directory, "ab" * 16, {"proxy": 2_000_000})
            child = Mock(pid=42, poll=Mock(return_value=0))
            actor = {"actor_id": "p", "role": "proxy", "cpu": 0,
                     "argv": ["zl4", "-c", "config"], "sha256": "hash", "expected_setups": 1}
            try:
                with patch.object(runner, "digest", return_value="hash"), \
                        patch.object(runner, "pin"), \
                        patch.object(runner.creator_observer, "launch", return_value=child) as launch:
                    owned.launch(actor)
                argv = launch.call_args.args[0]
                self.assertEqual(argv[-2:], ["--health-period-ns", "2000000"])
                self.assertEqual(argv.count("--health-period-ns"), 1)
            finally:
                owned.close()

    def test_observed_proxy_capacity_must_match_the_plan_budget(self):
        import ast
        import inspect
        import json
        import runner
        from test_runner_contract import base
        tree = ast.parse(inspect.getsource(runner.acquire))
        startup = next(n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == "proxy_startup")
        code = compile(ast.fix_missing_locations(ast.Module(body=[startup], type_ignores=[])),
                       "actual-proxy-startup", "exec")
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            (output / "process.json").write_text(json.dumps({"run_id": [0] * 16}))
            namespace = dict(vars(runner), output=output, validation=base()["validation"],
                             effective_view=lambda cfg: {"slots": 8},
                             startup_sha256=lambda path: "sha256:" + "a" * 64,
                             a7_config=lambda view: view, proxy_identity={}, state={},
                             proxy_spec={"slots": 8, "actor_id": "p", "config_source": "config",
                                         "config_sha256": "a" * 64})
            exec(code, namespace)
            for value in (65536, None, True, 65535, 0):
                cfg = {"run_id": [0] * 16}
                if value is not None:
                    cfg["evidence_events"] = value
                (output / "effective-config.json").write_text(json.dumps(cfg))
                with self.subTest(capacity=value):
                    if value == 65536:
                        namespace["proxy_startup"]()
                    else:
                        with self.assertRaisesRegex(runner.Blocker, "evidence capacity disagrees"):
                            namespace["proxy_startup"]()

    def test_plan_cannot_override_runner_owned_wire_controls(self):
        import runner
        from test_runner_contract import base
        for flag in ("--health-journal", "--health-epoch", "--health-period-ns",
                     "--health-hold-fd", "--measurement-gate-fd"):
            plan = base()
            plan["actors"][0]["argv"] += [flag, "1"]
            with self.subTest(flag=flag), self.assertRaisesRegex(ValueError, "runner supplies health"):
                runner.validate(plan)


if __name__ == "__main__":
    unittest.main()
