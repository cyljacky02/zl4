import copy
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from host_reference import HmacSigner, create
from reference_session import prepare, authenticate_response
from test_host_reference import reference_fixture


class ReferenceSessionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.out = Path(self.temp.name)
        self.reference = reference_fixture()
        self.signer = HmacSigner(b"test-key-not-deployment-trust")
        self.request = {"expected_binding": copy.deepcopy(self.reference["binding"]),
                        "topology_sha256": "b" * 64,
                        "reference_namespace": {"device": 259, "inode": 8}}

    def offered(self):
        (self.out / "host-reference-response.json").write_text(json.dumps(create(self.reference, self.signer)))

    def test_signed_response_is_retained_and_reverified(self):
        self.offered()
        artifact, context = authenticate_response(self.out, self.request, self.signer, now_ns=25)
        self.assertEqual(context["expected_binding"], self.request["expected_binding"])
        self.assertIn("signature", artifact)
        self.assertTrue((self.out / "host-reference.json").exists())

    def test_signed_foreign_challenge_does_not_supply_expected_context(self):
        self.reference["binding"]["challenge"] = "ff" * 16
        self.offered()
        with self.assertRaisesRegex(ValueError, "context"):
            authenticate_response(self.out, self.request, self.signer, now_ns=25)

    def test_signed_wrong_topology_does_not_authenticate_observed_fd(self):
        self.reference["provenance"]["topology_sha256"] = "c" * 64
        self.offered()
        with self.assertRaisesRegex(ValueError, "topology"):
            authenticate_response(self.out, self.request, self.signer, now_ns=25)

    def test_each_request_generates_new_challenge_from_observed_subject(self):
        task = {"tgid": 10, "tid": 11, "start_ticks": 1,
                "namespaces": {"user": {"device": 259, "inode": 8},
                               "pid": {"device": 4, "inode": 5}, "mnt": {"device": 4, "inode": 6}}}
        topology = {"boot_id": "boot", "procfs_ns": {"device": 4, "inode": 5},
                    "collector": {**task, "tgid": 30, "tid": 30}, "target": task,
                    "reference_namespace": {"device": 259, "inode": 8}, "begin_ns": 1, "end_ns": 2}
        requests = []
        for i in range(2):
            out = self.out / str(i)
            out.mkdir()
            with patch("reference_session.observe_host_reference", return_value=topology):
                requests.append(prepare(out, host_reference_fd=99, target_pid=10, target_tid=11,
                                        run_id="run", attempt_id="attempt"))
        self.assertNotEqual(requests[0]["expected_binding"]["challenge"], requests[1]["expected_binding"]["challenge"])
        self.assertEqual(requests[0]["expected_binding"]["subject"]["tid"], 11)
        self.assertTrue((self.out / "0/host-topology.json").exists())
