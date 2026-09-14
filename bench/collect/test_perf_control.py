"""Control transport correctness only, not privileged perf qualification."""
import subprocess
import sys
import unittest
from perf_control import PerfControl


@unittest.skipUnless(sys.platform == "linux", "Linux inherited perf-control FDs")
class ControlTests(unittest.TestCase):
    def launch(self, reply):
        control = PerfControl()
        self.addCleanup(control.close)
        program = ("import os,sys; r,w=int(sys.argv[1]),int(sys.argv[2]); "
                   "data=os.read(r,64); os.write(w,bytes.fromhex(sys.argv[3])); "
                   "os.read(r,64)")
        child = subprocess.Popen([sys.executable, "-c", program, str(control.command_read),
                                  str(control.ack_write), reply.encode().hex()], **control.spawn_options())
        def cleanup():
            if child.poll() is None:
                child.kill()
            child.wait(timeout=5)
        self.addCleanup(cleanup)
        control.spawned()
        return control, child

    def test_real_pipe_ack_brackets_enable(self):
        control, child = self.launch("ack\n\0")
        row = control.exchange("enable", child)
        self.assertEqual(row["reply"], "ack")
        self.assertLessEqual(row["begin_ns"], row["acknowledged_ns"])

    def test_non_ack_cannot_arm(self):
        control, child = self.launch("bad\n\0")
        with self.assertRaisesRegex(RuntimeError, "unexpected"):
            control.exchange("enable", child)

    def test_unterminated_ack_is_bounded(self):
        control, child = self.launch("ack")
        with self.assertRaises(TimeoutError):
            control.exchange("enable", child, timeout_s=.2)
