import unittest
from rr_source import rr_requests


class RequestProducerTests(unittest.TestCase):
    def setUp(self):
        kinds = ("proxy", "generator", "backend", "collector")
        self.plan = {
            "assignments": [{"thread_id": kind + ":1", "actor_id": kind, "component_id": kind,
                             "role": kind, "wire_id": 0} for kind in kinds],
            "components": [{"component_id": kind, "component": kind, "actor_id": kind,
                            "threads": [kind + ":1"]} for kind in kinds]}
        self.text = (
            "ordinary benchmark output\n"
            "rr-request-evidence version:3 verification-armed:1 generator:0 backend:0 dropped:0 listed:1\n"
            "rr-request id:1 generator:0 backend:0 start:10 observed:20 conn:1 generation:2 "
            "sequence:3 first:1 status:error clipped:0 outstanding:0 deadline-violation:0\n"
            "rr-request-summary recorded:1 dropped:0 loss-free:1\n")

    def read(self, text=None):
        return rr_requests(self.text if text is None else text, self.plan, 0, 0, "rr.stdout")

    def test_failed_request_retained_with_both_complete_rosters(self):
        row, = self.read()
        self.assertEqual(row["thread_ids"], ["proxy:1", "generator:1", "backend:1", "collector:1"])
        self.assertEqual(row["component_ids"], ["proxy", "generator", "backend", "collector"])
        self.assertEqual((row["begin_ns"], row["end_ns"], row["outcome"]), (10, 20, "error"))
        self.assertEqual(row["source_ref"], {"file": "rr.stdout", "line": 3})

    def test_missing_kind_cannot_be_removed_from_attribution(self):
        self.plan["components"].pop()
        with self.assertRaises(ValueError):
            self.read()

    def test_a_second_thread_of_a_component_joins_the_thread_roster_only(self):
        """A component with two threads still declares one component."""
        self.plan["assignments"].append({"thread_id": "proxy:2", "actor_id": "proxy",
                                         "component_id": "proxy", "role": "proxy", "wire_id": 0})
        self.plan["components"][0]["threads"].append("proxy:2")
        row, = self.read()
        self.assertIn("proxy:2", row["thread_ids"])
        self.assertEqual(row["component_ids"].count("proxy"), 1)

    def test_broken_producer_exports_rejected(self):
        for old, new in (("version:3", "version:2"), ("dropped:0", "dropped:1"),
                         ("listed:1", "listed:2"), ("recorded:1", "recorded:0"),
                         ("backend:0", "backend:3"), ("observed:20", "observed:9"),
                         ("id:1", "id:1 id:2"), ("loss-free:1", "loss-free:0")):
            with self.subTest(old=old), self.assertRaises(ValueError):
                self.read(self.text.replace(old, new))

    def test_clipped_and_outstanding_are_read_as_declared_flags(self):
        """Section 5 fails a row on either, and the producer states both
        explicitly. Left in `raw` they were read by nothing, so an outstanding
        request joined exactly as a completed one did."""
        row, = self.read()
        self.assertEqual((row["clipped"], row["outstanding"], row["deadline_violation"]),
                         (False, False, False))
        for name in ("clipped", "outstanding", "deadline-violation"):
            field = name.replace("-", "_")
            marked, = self.read(self.text.replace(name + ":0", name + ":1"))
            with self.subTest(name=name):
                self.assertTrue(marked[field])
            with self.subTest(name=name, case="absent"), self.assertRaises(ValueError):
                self.read(self.text.replace(" " + name + ":0", ""))
            with self.subTest(name=name, case="not a flag"), self.assertRaises(ValueError):
                self.read(self.text.replace(name + ":0", name + ":2"))

    def test_a_row_naming_another_generator_or_backend_is_refused(self):
        """The header identifies the export; each row identifies itself again.
        Reading only the header would let a mixed or replayed file contribute
        another pair's requests to this one's attribution."""
        for old, new in (("id:1 generator:0 backend:0", "id:1 generator:1 backend:0"),
                         ("id:1 generator:0 backend:0", "id:1 generator:0 backend:1")):
            with self.subTest(new=new),                     self.assertRaisesRegex(ValueError, "foreign RR request"):
                self.read(self.text.replace(old, new))

    def test_missing_footer_rejected(self):
        with self.assertRaises(ValueError):
            self.read(self.text[:self.text.index("rr-request-summary")])
