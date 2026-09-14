import json
from pathlib import Path
import tempfile
import unittest
from kernel_charge_probe import inspect


class ProbeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "probe.json"

    def write(self, value):
        self.path.write_text(json.dumps(value))

    def test_missing_is_unestablished(self):
        self.assertEqual(inspect(self.path).status, "unestablished")

    def test_source_and_account_release_reconcile(self):
        self.write({"schema": "zl4-kernel-charge-probe", "version": 1,
                    "kernel_source": "v6.17", "attach_sites": ["io_uring/notif"],
                    "events": [{"kind": "account"}, {"kind": "release"}]})
        result = inspect(self.path, expected_kernel_source="v6.17",
                         expected_attach_sites=("io_uring/notif",))
        self.assertEqual(result.status, "present")
        self.assertEqual(result.account_events, result.release_events)

    def test_unreconciled_stream_is_unestablished(self):
        self.write({"schema": "zl4-kernel-charge-probe", "version": 1,
                    "kernel_source": "v6.17", "attach_sites": [],
                    "events": [{"kind": "account"}]})
        self.assertEqual(inspect(self.path, expected_kernel_source="v6.17").status,
                         "unestablished")
