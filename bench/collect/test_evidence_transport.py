"""Actual native Zig transport/codec -> archive -> ACK interoperability.

The build's required transport check supplies the executable as argv[1]. Plain
Python discovery skips without ZL4_TRANSPORT_DRIVER, explicitly rather than
substituting a self-generated producer. Windows uses injected durability only.
"""
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import threading
import unittest

from evidence_archive import Archive, ArchiveReader, StreamId
from evidence_codec import decode
from bounded_replay import LifecycleReplay
from test_evidence_archive import ObservedDurability

DRIVER = os.environ.get("ZL4_TRANSPORT_DRIVER")


def exact(stream, size):
    result = bytearray()
    while len(result) < size:
        part = stream.read(size - len(result))
        if not part:
            raise AssertionError("producer truncated frame")
        result.extend(part)
    return bytes(result)


class ProducerTests(unittest.TestCase):
    def setUp(self):
        if not DRIVER:
            self.skipTest("actual Zig transport driver required; run zig build test-transport")

    def test_real_ring_wraps_only_after_archive_acknowledgement(self):
        with tempfile.TemporaryDirectory() as root:
            archive = Archive.create(Path(root) / "archive", StreamId(bytes(16), 0),
                                     max_batch_bytes=1024, durability=ObservedDurability())
            with subprocess.Popen([DRIVER, "100", "--interactive"], stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE) as child:
                timeout = threading.Timer(20, child.kill)
                timeout.start()
                try:
                    for _ in range(402):
                        header = exact(child.stdout, 64)
                        size = struct.unpack_from("<Q", header, 16)[0]
                        self.assertLessEqual(size, 119)
                        raw = header + exact(child.stdout, (size + 7) & ~7)
                        ack = archive.append([raw])
                        child.stdin.write(struct.pack("<QQ", ack.sequence, ack.logical_end))
                        child.stdin.flush()
                    child.stdin.close()
                    self.assertEqual(child.stdout.read(), b"")
                    self.assertEqual(child.wait(timeout=10), 0, child.stderr.read().decode(errors="replace"))
                finally:
                    timeout.cancel()
                    timeout.join()
                    if child.poll() is None:
                        child.kill()
            count = 0
            replay = LifecycleReplay(archive.stream, pool_capacity=2, buffer_capacity=1,
                                     slots=4, cancel_capacity=1)
            for value in ArchiveReader(archive.path).frames(through=ack):
                self.assertEqual(value.kind, 3)
                record = decode(value.payload)
                replay.accept(record, value.source)
                count += 1
                self.assertEqual(value.sequence, count)
                self.assertEqual(record["sequence"], count)
                self.assertEqual(record["monotonic_ns"], count)
                expected = ("worker_ready" if count == 1 else "worker_stopped" if count == 402
                            else "reference_acquired" if count % 4 == 2 else
                            "send_selected" if count % 4 == 3 else
                            "send_completed" if count % 4 == 0 else "reference_released")
                self.assertEqual(record["event"]["kind"], expected)
            self.assertEqual(count, 402)
            state = replay.snapshot()
            self.assertEqual(state["storage"]["pool_highwaters"], 1)
            self.assertEqual(state["storage"]["connections"], 1)
            self.assertEqual(state["connections"][0]["refs"], 0)
            # A normal terminal Record is NOT proof that the connection settled.
            self.assertGreater(ack.logical_end, 512 * 30)

    def test_driver_rejects_invalid_options_before_publishing(self):
        for args in (("42", "--other"), ("42", "--interactive", "extra"),
                     ("18446744073709551615",), ("4611686018427387904", "--interactive"),
                     ("--interactive",)):
            with self.subTest(args=args):
                child = subprocess.run([DRIVER, *args], input=b"", capture_output=True, timeout=20)
                self.assertNotEqual(child.returncode, 0)
                self.assertEqual(child.stdout, b"")

    def test_real_producer_refuses_forged_forward_ack(self):
        with subprocess.Popen([DRIVER, "1", "--interactive"], stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE) as child:
            # communicate drains all streams and caps this negative case; a bad
            # ACK must not authorize emission/reuse for the second frame.
            output, _ = child.communicate(struct.pack("<QQ", 2, 1 << 20), timeout=20)
            self.assertNotEqual(child.returncode, 0)
            self.assertGreaterEqual(len(output), 64)
            length = struct.unpack_from("<Q", output, 16)[0]
            self.assertEqual(len(output), 64 + ((length + 7) & ~7))


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: test_evidence_transport.py <actual-native-driver>")
    DRIVER = sys.argv.pop()
    unittest.main()
