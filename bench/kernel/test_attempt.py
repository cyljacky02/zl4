"""Protocol tests only; fake perf is never probe evidence."""
import os
import tempfile
import unittest
from pathlib import Path

import attempt


class AttemptProtocolTests(unittest.TestCase):
    def test_ack_is_exact_perf_protocol_payload(self):
        self.assertEqual(attempt.ACK, b"ack\n\0")
        self.assertTrue(attempt.ACK.startswith(b"ack\n"))

    def test_starttime_parser_handles_parenthesized_command(self):
        # pid, comm, then state through starttime (field 22).
        fields = ["S"] + ["0"] * 18 + ["12345"]
        self.assertEqual(attempt.starttime("42 (child (fixture)) " + " ".join(fields), 42), 12345)

    def test_starttime_rejects_foreign_pid(self):
        with self.assertRaises(Exception):
            attempt.starttime("41 (child) S " + "0 " * 18 + "1", 42)

    @unittest.skipUnless(os.name == "posix", "POSIX process protocol")
    def test_real_harmless_child_can_emit_ready_and_wait(self):
        # This exercises the genuine stdin readiness contract without a kernel
        # claim; the production Zig child is covered by its own build tests.
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "child.py"
            path.write_text(
                "import json,os,sys\n"
                "print(json.dumps({'schema':'zl4-kernel-selftest','version':1,'kind':'ready',"
                "'monotonic_ns':1,'live_probe_verified':False,'detail':{'pid':os.getpid(),"
                "'tid':os.getpid(),'protocol':'stdin:start\\\\n','ring_created':False}}),flush=True)\n"
                "assert sys.stdin.readline() == 'start\\n'\n", encoding="utf-8")
            proc = __import__('subprocess').Popen(["python", str(path)], stdin=__import__('subprocess').PIPE,
                                                    stdout=__import__('subprocess').PIPE)
            line = proc.stdout.readline()
            self.assertIn(b'"kind": "ready"', line)
            proc.stdin.write(b"start\n"); proc.stdin.close()
            self.assertEqual(proc.wait(timeout=2), 0)


if __name__ == "__main__":
    unittest.main()
