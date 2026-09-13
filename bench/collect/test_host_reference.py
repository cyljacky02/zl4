import copy
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch
from host_reference import HmacSigner, create, verify, load_verified, MAX_VALIDITY_NS, observe_host_reference


def reference_fixture(subject=None):
    """Forged portable evidence only; not a real host/operator attestation."""
    subject = copy.deepcopy(subject or {"boot_id": "boot", "procfs_ns": {"device": 4, "inode": 5},
                                       "tgid": 10, "tid": 11, "start_ticks": 1})
    return {"device_major_minor": [1, 3], "inode": 8,
            "binding": {"boot_id": subject["boot_id"], "run_id": "run-1", "attempt_id": "row-1/attempt-1",
                        "challenge": "a1" * 16, "subject": subject,
                        "collector": {"identity": {**copy.deepcopy(subject), "tgid": 30, "tid": 30},
                                      "user_ns": {"device": 259, "inode": 8},
                                      "pid_ns": {"device": 4, "inode": 5},
                                      "mount_ns": {"device": 4, "inode": 6}}},
            "validity": {"begin_ns": 0, "end_ns": 100},
            "observation": {"begin_ns": 1, "end_ns": 2,
                            "reference_source": "fixture: borrowed host-side namespace FD",
                            "collector_topology": "fixture: host collector namespace handles in topology.json",
                            "target_topology": "fixture: creator task ancestry in topology.json"},
            "provenance": {"operator_id": "fixture-operator", "host_id": "fixture-host",
                           "topology_source": "topology.json", "topology_sha256": "b" * 64,
                           "initial_namespace_basis": "fixture: operator-provisioned initial user namespace FD",
                           "wrapper_audit": "fixture: reviewed collector/target ancestry, namespaces and mounts"}}


class HostReferenceTests(unittest.TestCase):
    def setUp(self):
        self.signer = HmacSigner(b"0123456789abcdef")
        self.reference = reference_fixture()
        self.context = {"expected_binding": copy.deepcopy(self.reference["binding"]), "now_ns": 25}

    def verify(self, artifact, **kwargs):
        return verify(artifact, kwargs.pop("verifier", self.signer), **(self.context | kwargs))

    def test_round_trip_and_exact_binding(self):
        artifact = create(self.reference, self.signer)
        self.assertEqual(self.verify(artifact), self.reference)
        # No aliases to the signed input or artifact escape verification.
        self.reference["inode"] = 9
        verified = self.verify(artifact)
        self.assertEqual(verified["inode"], 8)
        verified["inode"] = 10
        self.assertEqual(self.verify(artifact)["inode"], 8)

    def test_forged_fields_rejected(self):
        artifact = create(self.reference, self.signer)
        changes = [("inode",), ("binding", "run_id"), ("binding", "attempt_id"),
                   ("binding", "challenge"), ("binding", "collector", "mount_ns", "inode"),
                   ("provenance", "wrapper_audit"), ("observation", "reference_source")]
        for path in changes:
            with self.subTest(path=path):
                changed = copy.deepcopy(artifact)
                parent = changed["reference"]
                for key in path[:-1]:
                    parent = parent[key]
                value = parent[path[-1]]
                parent[path[-1]] = value + 1 if type(value) is int else "forged"
                self.assertIsNone(self.verify(changed))

    def test_wrong_key_and_malformed_artifact_fail_closed(self):
        artifact = create(self.reference, self.signer)
        self.assertIsNone(self.verify(artifact, verifier=HmacSigner(b"fedcba9876543210")))
        for value in (None, True, {}, {**artifact, "version": 1}, {**artifact, "version": True},
                      {**artifact, "binding": "hmac-sha256"}, {**artifact, "key": "self-selected"},
                      {**artifact, "signature": "\u00ff"}):
            self.assertIsNone(self.verify(value))

    def test_context_required_and_bounded_time(self):
        artifact = create(self.reference, self.signer)
        self.assertIsNone(verify(artifact, self.signer))
        for at in (-1, 0, 1, 100, 101, True, 1.5, None):
            self.assertIsNone(self.verify(artifact, now_ns=at))
        for at in (2, 99):
            self.assertIsNotNone(self.verify(artifact, now_ns=at))
        self.reference["validity"]["end_ns"] = MAX_VALIDITY_NS + 1
        with self.assertRaises(ValueError):
            create(self.reference, self.signer)

    def test_replay_other_capture_boot_view_collector_or_subject(self):
        artifact = create(self.reference, self.signer)
        paths = [("run_id",), ("attempt_id",), ("challenge",), ("boot_id",),
                 ("subject", "boot_id"), ("subject", "procfs_ns", "inode"),
                 ("subject", "start_ticks"), ("collector", "identity", "tid"),
                 ("collector", "identity", "procfs_ns", "inode"),
                 ("collector", "user_ns", "inode"), ("collector", "pid_ns", "inode"),
                 ("collector", "mount_ns", "inode")]
        for path in paths:
            with self.subTest(path=path):
                expected = copy.deepcopy(self.context["expected_binding"])
                parent = expected
                for key in path[:-1]:
                    parent = parent[key]
                value = parent[path[-1]]
                parent[path[-1]] = value + 1 if type(value) is int else "bb" * 16
                self.assertIsNone(self.verify(artifact, expected_binding=expected))
        # Idempotent offline analysis is not a new capture/challenge.
        self.assertEqual(self.verify(artifact), self.verify(artifact))

    def test_signed_boolean_or_arbitrary_provenance_is_not_evidence(self):
        for key, value in (("authenticated", True), ("provenance", {"source": "host"}),
                           ("observation", True)):
            reference = copy.deepcopy(self.reference)
            reference[key] = value
            with self.assertRaises(ValueError):
                create(reference, self.signer)
        for key in self.reference["provenance"]:
            reference = copy.deepcopy(self.reference)
            reference["provenance"][key] = True
            with self.assertRaises(ValueError):
                create(reference, self.signer)
        for key in ("reference_source", "collector_topology", "target_topology"):
            reference = copy.deepcopy(self.reference)
            reference["observation"][key] = True
            with self.assertRaises(ValueError):
                create(reference, self.signer)

    def test_unknown_nested_fields_and_bool_identity_rejected(self):
        for path in (("binding", "collector"), ("binding", "subject"),
                     ("validity",), ("provenance",), ("observation",)):
            reference = copy.deepcopy(self.reference)
            parent = reference
            for key in path:
                parent = parent[key]
            parent["is_host"] = True
            with self.assertRaises(ValueError):
                create(reference, self.signer)
        self.reference["binding"]["subject"]["start_ticks"] = True
        with self.assertRaises(ValueError):
            create(self.reference, self.signer)

    def test_unsigned_observer_retains_fds_and_never_authenticates(self):
        # Injected namespace syscalls: portable test, NOT Linux evidence.
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            boot = root / "sys/kernel/random/boot_id"
            boot.parent.mkdir(parents=True)
            boot.write_text("boot", encoding="utf-8")
            for pid, tid in ((30, 30), (10, 11)):
                task = root / str(pid) / "task" / str(tid)
                task.mkdir(parents=True)
                stat = str(tid) + " (name with ) spaces) " + " ".join(["S"] + ["0"] * 18 + ["42"])
                for name, value in (("stat", stat), ("status", "fixture status"), ("mountinfo", "fixture mount topology")):
                    (task / name).write_text(value, encoding="utf-8")
            handles = {100: 0x10000000}
            fake_os = Mock(O_RDONLY=0, O_CLOEXEC=1)
            fake_os.getpid.return_value = 30
            fake_os.dup.return_value = 100
            fake_os.fstat.return_value = SimpleNamespace(st_dev=259, st_ino=8)
            def opened(path, flags):
                self.assertFalse(fake_os.close.called)
                fd = 100 + len(handles)
                handles[fd] = {"user": 0x10000000, "pid": 0x20000000, "mnt": 0x20000}[Path(path).name]
                return fd
            fake_os.open.side_effect = opened
            ioctl = Mock(side_effect=lambda fd, command: handles[fd])
            with patch.dict("sys.modules", {"fcntl": SimpleNamespace(ioctl=ioctl)}), \
                    patch("host_reference.os", fake_os), \
                    patch("host_reference.threading.get_native_id", return_value=30):
                result = observe_host_reference(9, proc_root=root, target_pid=10, target_tid=11)
            self.assertEqual(result["kind"], "unsigned-host-topology-observation")
            self.assertEqual(result["target"]["start_ticks"], 42)
            self.assertEqual(result["collector"]["mountinfo"], "fixture mount topology")
            self.assertEqual(result["reference_namespace"], {"device": 259, "inode": 8})
            self.assertNotIn("signature", result)
            self.assertNotIn("authenticated", result)
            self.assertIsNone(self.verify(result))
            self.assertEqual([call.args[0] for call in fake_os.close.call_args_list], list(reversed(handles)))
            fake_os.dup.assert_called_once_with(9)
            # Wrong namespace kind is not host evidence; duplicate is still closed.
            fake_os.close.reset_mock()
            with patch.dict("sys.modules", {"fcntl": SimpleNamespace(ioctl=lambda *_: 0x20000000)}), \
                    patch("host_reference.os", fake_os):
                with self.assertRaises(ValueError):
                    observe_host_reference(9, proc_root=root, target_pid=10, target_tid=11)
            fake_os.close.assert_called_once_with(100)

    def test_load_verified_and_duplicate_keys(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "reference.json"
            encoded = json.dumps(create(self.reference, self.signer))
            path.write_text(encoded, encoding="utf-8")
            self.assertEqual(load_verified(path, self.signer, **self.context), self.reference)
            self.assertIsNone(load_verified(path, self.signer))
            path.write_text(encoded.replace('"version": 2', '"version": 1, "version": 2'), encoding="utf-8")
            self.assertIsNone(load_verified(path, self.signer, **self.context))


if __name__ == "__main__":
    unittest.main()
