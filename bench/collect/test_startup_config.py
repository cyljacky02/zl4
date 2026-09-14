"""Startup proof and validation-runner rollback acceptance fixtures.

Synthetic artifacts only: these prove the comparison rules and the procfs
proof path against owned Python children, not any proxy behaviour.
"""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest

from startup_config import (ReplacementSpec, a7_config, check_rollback_compatibility, effective_view,
                            run_id_bytes, sha256, verify_startup, A7_CONFIG_FIELDS)

RID = list(range(16))
OLD = "sha256:" + "a" * 64
NEW = "sha256:" + "b" * 64
FOUR = "sha256:" + "4" * 64
CONF_A = "sha256:" + "c" * 64
CONF_B = "sha256:" + "d" * 64


def effective(slots=8, zerocopy_min=16384, idle_ms=60000, listeners=None, **overrides):
    listener = {"proto": "tcp", "idle_timeout_ms": idle_ms, "recv_high": 524288,
                "zerocopy_min": zerocopy_min, "rcvbuf": 0, "sndbuf": 65536}
    cfg = {"schema": "zl4-effective-config", "version": 1, "run_id": RID, "slots": slots,
           "evidence_events": 65536, "workers": 1, "buffers": 8192, "buffer_size": 32768,
           "sq_entries": 4096, "recv_bundle": False, "drain_timeout_ms": 10000,
           "listeners": listeners if listeners is not None else [listener]}
    cfg.update(overrides)
    return cfg


def full_expected(slots=8, zerocopy_min=0, **extra):
    """Every effective field a rollback must declare, from the old view."""
    view = dict(a7_config(effective_view(effective(slots=8, zerocopy_min=16384))), slots=slots,
                zerocopy_min=zerocopy_min, zerocopy=zerocopy_min != 0)
    view.update(extra)
    return view


def spec(executable=NEW, config=CONF_B, slots=8, zerocopy_min=0, old_run_id=bytes(RID), **extra):
    return ReplacementSpec(Path("/nonexistent/zl4"), executable, Path("/nonexistent/conf"), config,
                           Path("/nonexistent/evidence"), full_expected(slots, zerocopy_min, **extra), old_run_id)


class EffectiveViewTests(unittest.TestCase):
    def test_view_flattens_exact_canonical_fields(self):
        view = effective_view(effective())
        self.assertEqual(view["slots"], 8)
        self.assertEqual(view["zerocopy"], True)
        self.assertEqual(view["idle_timeout_s"], 60)
        self.assertEqual(view["so_sndbuf"], 65536)
        self.assertIsNone(view["so_rcvbuf"])
        config = a7_config(view)
        self.assertEqual(tuple(config), A7_CONFIG_FIELDS)
        self.assertEqual(config["zerocopy_min"], 16384)
        self.assertNotIn("slots", config)

    def test_listener_disagreement_and_partial_seconds_are_errors(self):
        listener = effective()["listeners"][0]
        other = dict(listener, zerocopy_min=0)
        with self.assertRaisesRegex(ValueError, "disagree on zerocopy_min"):
            effective_view(effective(listeners=[listener, other]))
        with self.assertRaisesRegex(ValueError, "whole number of seconds"):
            effective_view(effective(idle_ms=60500))
        with self.assertRaisesRegex(ValueError, "no TCP listener"):
            effective_view(effective(listeners=[dict(listener, proto="udp")]))
        with self.assertRaisesRegex(ValueError, "slots"):
            effective_view(effective(slots=None))
        with self.assertRaisesRegex(ValueError, "slot layout"):
            effective_view(effective(slots=6))
        with self.assertRaisesRegex(ValueError, "unsupported"):
            effective_view(effective(version=2))
        with self.assertRaisesRegex(ValueError, "exact integer"):
            effective_view(effective(buffers=8192.0))

    def test_spec_requires_layout_threshold_and_known_fields(self):
        with self.assertRaises(ValueError):
            ReplacementSpec(Path("x"), NEW, Path("c"), CONF_B, Path("e"), {"slots": 4}, bytes(16))
        with self.assertRaises(ValueError):
            ReplacementSpec(Path("x"), NEW, Path("c"), CONF_B, Path("e"), {"slots": 4, "zerocopy_min": 0, "winner": 1}, bytes(16))
        with self.assertRaises(ValueError):
            ReplacementSpec(Path("x"), "b" * 64, Path("c"), CONF_B, Path("e"), {"slots": 4, "zerocopy_min": 0}, bytes(16))
        with self.assertRaises(ValueError):
            ReplacementSpec(Path("x"), NEW, Path("c"), CONF_B, Path("e"), {"slots": 4, "zerocopy_min": 0}, "0" * 32)
        with self.assertRaises(ValueError):
            run_id_bytes(list(range(15)))


class RollbackCompatibilityTests(unittest.TestCase):
    def old(self, slots=8, zerocopy_min=16384):
        return effective_view(effective(slots=slots, zerocopy_min=zerocopy_min))

    def test_rollback_off_keeps_binary_and_layout_and_disables_through_changed_config(self):
        checks = check_rollback_compatibility("rollback-off", old_view=self.old(), old_executable_sha256=OLD,
                                              old_config_sha256=CONF_A, spec=spec(executable=OLD, config=CONF_B, slots=8),
                                              four_slot_sha256=FOUR)
        self.assertEqual(checks["pending_release"], "not-claimed")
        self.assertEqual((checks["old_slots"], checks["expected_slots"]), (8, 8))
        cases = {
            "same executable": dict(executable=NEW, config=CONF_B, slots=8),
            "changed configuration": dict(executable=OLD, config=CONF_A, slots=8),
            "compiled slot layout": dict(executable=OLD, config=CONF_B, slots=4),
            "disable future zero-copy": dict(executable=OLD, config=CONF_B, slots=8, zerocopy_min=16384),
        }
        for message, options in cases.items():
            with self.subTest(message), self.assertRaisesRegex(ValueError, message):
                check_rollback_compatibility("rollback-off", old_view=self.old(), old_executable_sha256=OLD,
                                             old_config_sha256=CONF_A, spec=spec(**options), four_slot_sha256=FOUR)
        with self.assertRaisesRegex(ValueError, "zero-copy to have been enabled"):
            check_rollback_compatibility("rollback-off", old_view=self.old(zerocopy_min=0), old_executable_sha256=OLD,
                                         old_config_sha256=CONF_A, spec=spec(executable=OLD, config=CONF_B, slots=8),
                                         four_slot_sha256=FOUR)

    def test_rollback_four_returns_to_the_accepted_four_slot_artifact_unchanged_config(self):
        checks = check_rollback_compatibility("rollback-four", old_view=self.old(), old_executable_sha256=OLD,
                                              old_config_sha256=CONF_A,
                                              spec=spec(executable=FOUR, config=CONF_A, slots=4, zerocopy_min=16384),
                                              four_slot_sha256=FOUR)
        self.assertEqual((checks["old_slots"], checks["expected_slots"]), (8, 4))
        cases = {
            "eight-slot process": dict(old=dict(slots=4), executable=FOUR, config=CONF_A, slots=4, zerocopy_min=16384),
            "four-slot layout": dict(executable=FOUR, config=CONF_A, slots=8, zerocopy_min=16384),
            "accepted four-slot artifact": dict(executable=NEW, config=CONF_A, slots=4, zerocopy_min=16384),
            "keep the configuration": dict(executable=FOUR, config=CONF_B, slots=4, zerocopy_min=16384),
            "keep the zero-copy threshold": dict(executable=FOUR, config=CONF_A, slots=4, zerocopy_min=0),
        }
        for message, options in cases.items():
            old = options.pop("old", {})
            with self.subTest(message), self.assertRaisesRegex(ValueError, message):
                check_rollback_compatibility("rollback-four", old_view=self.old(**old), old_executable_sha256=OLD,
                                             old_config_sha256=CONF_A, spec=spec(**options), four_slot_sha256=FOUR)
        with self.assertRaisesRegex(ValueError, "accepted four-slot artifact hash"):
            check_rollback_compatibility("rollback-four", old_view=self.old(), old_executable_sha256=OLD,
                                         old_config_sha256=CONF_A,
                                         spec=spec(executable=FOUR, config=CONF_A, slots=4, zerocopy_min=16384),
                                         four_slot_sha256=None)
        with self.assertRaisesRegex(ValueError, "must differ"):
            check_rollback_compatibility("rollback-four", old_view=self.old(), old_executable_sha256=FOUR,
                                         old_config_sha256=CONF_A,
                                         spec=spec(executable=FOUR, config=CONF_A, slots=4, zerocopy_min=16384),
                                         four_slot_sha256=FOUR)

    def test_rollback_changes_exactly_one_thing(self):
        with self.assertRaisesRegex(ValueError, "declare every effective field"):
            check_rollback_compatibility("rollback-off", old_view=self.old(), old_executable_sha256=OLD,
                                         old_config_sha256=CONF_A,
                                         spec=ReplacementSpec(Path("x"), OLD, Path("c"), CONF_B, Path("e"),
                                                              {"slots": 8, "zerocopy_min": 0}, bytes(RID)),
                                         four_slot_sha256=FOUR)
        with self.assertRaisesRegex(ValueError, "keep idle_timeout_s unchanged"):
            check_rollback_compatibility("rollback-off", old_view=self.old(), old_executable_sha256=OLD,
                                         old_config_sha256=CONF_A, spec=spec(executable=OLD, config=CONF_B, slots=8, idle_timeout_s=30),
                                         four_slot_sha256=FOUR)
        with self.assertRaisesRegex(ValueError, "keep recv_high unchanged"):
            check_rollback_compatibility("rollback-four", old_view=self.old(), old_executable_sha256=OLD,
                                         old_config_sha256=CONF_A,
                                         spec=spec(executable=FOUR, config=CONF_A, slots=4, zerocopy_min=16384, recv_high=1),
                                         four_slot_sha256=FOUR)

    def test_unknown_operation_is_refused(self):
        with self.assertRaisesRegex(ValueError, "unsupported rollback operation"):
            check_rollback_compatibility("silent-peer", old_view=self.old(), old_executable_sha256=OLD,
                                         old_config_sha256=CONF_A, spec=spec(), four_slot_sha256=FOUR)


@unittest.skipUnless(sys.platform == "linux", "requires Linux procfs for the running image")
class LinuxStartupProofTests(unittest.TestCase):
    def test_verify_startup_reads_the_running_image_and_the_replacement_artifacts(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            evidence = root / "evidence"
            evidence.mkdir()
            config = root / "replacement.conf"
            config.write_text("synthetic\n")
            program = ("import json,os,sys,time\nevidence=sys.argv[1]\nrid=list(range(16,32))\n"
                       "open(os.path.join(evidence,'process.json'),'x').write(json.dumps({'schema':'zl4-process-provenance','version':1,'run_id':rid}))\n"
                       "cfg={'schema':'zl4-effective-config','version':1,'run_id':rid,'slots':4,'evidence_events':256,'workers':1,'buffers':8192,'buffer_size':32768,'sq_entries':1024,'recv_bundle':False,'drain_timeout_ms':60000,"
                       "'listeners':[{'proto':'tcp','idle_timeout_ms':60000,'recv_high':524288,'zerocopy_min':0,'rcvbuf':0,'sndbuf':0}]}\n"
                       "open(os.path.join(evidence,'effective-config.json'),'x').write(json.dumps(cfg))\ntime.sleep(60)\n")
            child = subprocess.Popen([sys.executable, "-c", program, str(evidence)])
            try:
                limit = time.monotonic() + 5
                while not (evidence / "effective-config.json").exists() and time.monotonic() < limit:
                    time.sleep(0.01)
                exe = Path(sys.executable).resolve()
                good = ReplacementSpec(exe, sha256(exe), config, sha256(config), evidence,
                                       {"slots": 4, "zerocopy_min": 0, "idle_timeout_s": 60}, bytes(range(16)))
                proof = verify_startup(good, child.pid)
                self.assertEqual(proof["run_id"], bytes(range(16, 32)).hex())
                self.assertEqual(proof["effective_view"]["slots"], 4)
                bad = [
                    ("executable hash", ReplacementSpec(exe, "sha256:" + "0" * 64, config, sha256(config), evidence,
                                                        {"slots": 4, "zerocopy_min": 0}, bytes(range(16)))),
                    ("config source hash", ReplacementSpec(exe, sha256(exe), config, "sha256:" + "0" * 64, evidence,
                                                           {"slots": 4, "zerocopy_min": 0}, bytes(range(16)))),
                    ("mismatch: slots", ReplacementSpec(exe, sha256(exe), config, sha256(config), evidence,
                                                        {"slots": 8, "zerocopy_min": 0}, bytes(range(16)))),
                    ("mismatch: zerocopy_min", ReplacementSpec(exe, sha256(exe), config, sha256(config), evidence,
                                                               {"slots": 4, "zerocopy_min": 16384}, bytes(range(16)))),
                    ("replaced process", ReplacementSpec(exe, sha256(exe), config, sha256(config), evidence,
                                                         {"slots": 4, "zerocopy_min": 0}, bytes(range(16, 32)))),
                ]
                for message, wrong in bad:
                    with self.subTest(message), self.assertRaisesRegex(ValueError, message):
                        verify_startup(wrong, child.pid)
                other = root / "other-evidence"
                other.mkdir()
                (other / "process.json").write_text(json.dumps({"schema": "zl4-process-provenance", "version": 1, "run_id": None, "run_id_errno": 38}))
                (other / "effective-config.json").write_text((evidence / "effective-config.json").read_text())
                with self.assertRaisesRegex(ValueError, "run identity unavailable"):
                    verify_startup(ReplacementSpec(exe, sha256(exe), config, sha256(config), other,
                                                   {"slots": 4, "zerocopy_min": 0}, bytes(range(16))), child.pid)
                (other / "process.json").write_text(json.dumps({"schema": "zl4-process-provenance", "version": 1, "run_id": list(range(16, 32)), "run_id_errno": 38}))
                with self.assertRaisesRegex(ValueError, "run identity contradictory"):
                    verify_startup(ReplacementSpec(exe, sha256(exe), config, sha256(config), other,
                                                   {"slots": 4, "zerocopy_min": 0}, bytes(range(16))), child.pid)
            finally:
                child.kill()
                child.wait(timeout=2)


if __name__ == "__main__":
    unittest.main()
