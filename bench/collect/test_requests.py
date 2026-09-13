import unittest
from rr_source import rr_requests


class RequestProducerTests(unittest.TestCase):
    def setUp(self):
        self.plan = {"assignments": [
            {"actor_id": role, "role": role, "wire_id": 0}
            for role in ("proxy", "generator", "backend", "collector")]}
        self.text = (
            "ordinary benchmark output\n"
            "rr-request-evidence version:3 verification-armed:1 generator:0 backend:0 dropped:0 listed:1\n"
            "rr-request id:1 generator:0 backend:0 start:10 observed:20 conn:1 generation:2 sequence:3 first:1 status:error\n"
            "rr-request-summary recorded:1 dropped:0 loss-free:1\n")

    def read(self, text=None):
        return rr_requests(self.text if text is None else text, self.plan, 0, 0, "rr.stdout")

    def test_failed_request_retained_with_all_component_roles(self):
        row, = self.read()
        self.assertEqual(row["actor_ids"], ["proxy", "generator", "backend", "collector"])
        self.assertEqual((row["begin_ns"], row["end_ns"], row["outcome"]), (10, 20, "error"))
        self.assertEqual(row["source_ref"], {"file": "rr.stdout", "line": 3})

    def test_missing_role_cannot_be_removed_from_attribution(self):
        self.plan["assignments"].pop()
        with self.assertRaises(ValueError):
            self.read()

    def test_broken_producer_exports_rejected(self):
        for old, new in (("version:3", "version:2"), ("dropped:0", "dropped:1"),
                         ("listed:1", "listed:2"), ("recorded:1", "recorded:0"),
                         ("backend:0", "backend:3"), ("observed:20", "observed:9"),
                         ("id:1", "id:1 id:2"), ("loss-free:1", "loss-free:0")):
            with self.subTest(old=old), self.assertRaises(ValueError):
                self.read(self.text.replace(old, new))

    def test_missing_footer_rejected(self):
        with self.assertRaises(ValueError):
            self.read(self.text[:self.text.index("rr-request-summary")])
