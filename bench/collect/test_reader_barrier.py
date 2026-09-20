"""Paired wire/public receiver tests; native FIN is not a validation row."""
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from reader_barrier import decode, ReaderBarrier, HEADER, MAX_PACKET, check_admissions

GOLDEN = bytes.fromhex(
    "5a4c345041555331010000002a0000000200000000000000"
    "11111111111111111111111111111111"
    "78000000000000004c0400000000000064000000000000006e00000000000000"
)


class DecoderTests(unittest.TestCase):
    def test_actual_encoder_literal(self):
        got = decode(GOLDEN, expected_pid=42, epoch="11" * 16, count=2,
                     pause_ns=1000, not_before_ns=90, now_ns=130)
        self.assertEqual(got["pause_timestamps_ns"], [100, 110])
        self.assertEqual(got["min_resume_ns"], 1100)
        self.assertEqual(got["emitted_ns"], 120)

    def test_every_initial_victim_must_actually_start_inside_common_pause(self):
        observed = decode(GOLDEN, expected_pid=42, epoch='11' * 16, count=2,
                          pause_ns=1000, not_before_ns=90, now_ns=130)
        rows = [dict(connection=i, generation=1, first=1, sequence=1, begin_ns=200 + i) for i in range(2)]
        check_admissions(observed, rows, 2)
        for bad in (rows[:1], rows + rows[:1], [rows[0], dict(rows[1], begin_ns=1100)],
                    [rows[0], dict(rows[1], begin_ns=109)],
                    [rows[0], dict(rows[1], generation=2)],
                    [rows[0], dict(rows[1], connection=0)]):
            with self.subTest(rows=bad), self.assertRaises(ValueError):
                check_admissions(observed, bad, 2)

    def test_rejects_malformed_identity_future_stale_expired_and_bounds(self):
        good = dict(expected_pid=42, epoch="11" * 16, count=2,
                    pause_ns=1000, not_before_ns=90, now_ns=130)
        for offset, data in ((0, b"!"), (8, b"\x02"), (12, b"+"), (16, b"\x03"),
                             (20, b"\x01"), (24, b"\x12"), (48, b"\x00"),
                             (56, struct.pack("<Q", 121))):
            bad = bytearray(GOLDEN)
            bad[offset:offset + len(data)] = data
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                decode(bad, **good)
        for bad in (b"", GOLDEN[:-1], GOLDEN + b"\x00", b"x" * (MAX_PACKET + 1)):
            with self.assertRaises(ValueError):
                decode(bad, **good)
        for changes in (dict(now_ns=119), dict(not_before_ns=101), dict(now_ns=1100),
                        dict(count=65), dict(pause_ns=1 << 64), dict(expected_pid=True)):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                decode(GOLDEN, **(good | changes))


@unittest.skipUnless(sys.platform == "linux", "Linux SOCK_SEQPACKET fixture unavailable")
class ReceiverTests(unittest.TestCase):
    def packet(self, pauses, emitted, minimum):
        return HEADER.pack(b"ZL4PAUS1", 1, 42, len(pauses), 0, b"\x11" * 16,
                           emitted, minimum) + struct.pack(f"<{len(pauses)}Q", *pauses)

    def test_owned_handoff_raw_receipt_duplicate_and_absolute_deadline(self):
        with ReaderBarrier() as barrier:
            writer = socket.socket(fileno=os.dup(barrier.child_fd))
            self.addCleanup(writer.close)
            self.assertEqual(barrier.pass_fds, (barrier.child_fd,))
            self.assertFalse(os.get_blocking(writer.fileno()))
            barrier.after_spawn()
            now = time.monotonic_ns()
            packet = self.packet([now, now + 1], now + 1, now + 6_000_000_000)
            writer.send(packet)
            receipt = barrier.observe(42, "11" * 16, 2, 6_000_000_000, now + 10_000_000_000)
            self.assertEqual(receipt["packet_hex"], packet.hex())
            barrier.check_pause_window_unexpired(receipt)
            writer.send(packet)
            with self.assertRaisesRegex(ValueError, "duplicate"):
                barrier.check_pause_window_unexpired(receipt)
            with self.assertRaises(ValueError):
                barrier.observe(42, "11" * 16, 2, 6_000_000_000, now + 10_000_000_000)

    def test_timeout_malformed_future_stale_expired_duplicate_packets(self):
        for case in ("timeout", "empty", "malformed", "oversized", "future", "stale", "expired", "duplicate"):
            with self.subTest(case=case), ReaderBarrier() as barrier:
                writer = socket.socket(fileno=os.dup(barrier.child_fd))
                self.addCleanup(writer.close)
                barrier.after_spawn()
                now = time.monotonic_ns()
                if case != "timeout":
                    at = now + 20_000_000_000 if case == "future" else barrier.created_ns - 1 if case == "stale" else now
                    duration = 1 if case == "expired" else 6_000_000_000
                    packet = self.packet([at], at, at + duration)
                    if case == "malformed": packet = b"bad"
                    if case == "oversized": packet = b"x" * (MAX_PACKET + 1)
                    if case == "empty": packet = b""
                    writer.send(packet)
                    if case == "duplicate": writer.send(packet)
                with self.assertRaises((ValueError, TimeoutError)):
                    barrier.observe(42, "11" * 16, 1, 1 if case == "expired" else 6_000_000_000,
                                    now + 20_000_000)

    def test_common_pause_rechecked_at_release_not_renewed(self):
        with ReaderBarrier() as barrier:
            writer = socket.socket(fileno=os.dup(barrier.child_fd))
            self.addCleanup(writer.close)
            barrier.after_spawn()
            now = time.monotonic_ns()
            writer.send(self.packet([now], now, now + 6_000_000_000))
            receipt = barrier.observe(42, "11" * 16, 1, 6_000_000_000, now + 10_000_000_000)
            # Persistable caller data must not become authority to renew a pause.
            receipt["observation"]["min_resume_ns"] = now + 60_000_000_000
            with patch("reader_barrier.time.monotonic_ns", return_value=now + 6_000_000_000):
                with self.assertRaisesRegex(ValueError, "expired"):
                    barrier.check_pause_window_unexpired(receipt)


BENCH = os.environ.get("ZL4_BENCH")
if __name__ == "__main__" and len(sys.argv) > 1 and not sys.argv[1].startswith("-"):
    BENCH = sys.argv.pop(1)


@unittest.skipUnless(sys.platform == "linux" and BENCH, "actual Linux bench unavailable (set ZL4_BENCH)")
class ActualFinTests(unittest.TestCase):
    def test_actual_ten_client_fin_pauses_and_output_reconcile(self):
        # Local correctness peer only, no proxy, perf, host provisioning or row.
        with socket.socket() as listener, tempfile.TemporaryDirectory() as folder, ReaderBarrier() as barrier:
            listener.bind(("127.0.0.1", 0))
            listener.listen(10)
            listener.settimeout(20)
            failures = []
            peers = []
            def echo(conn):
                try:
                    with conn:
                        conn.settimeout(20)
                        while data := conn.recv(16384):
                            conn.sendall(data)
                        conn.shutdown(socket.SHUT_WR)
                except BaseException as exc:
                    failures.append(exc)
            def accept():
                try:
                    for _ in range(10):
                        conn, _ = listener.accept()
                        thread = threading.Thread(target=echo, args=(conn,), daemon=True)
                        peers.append(thread)
                        thread.start()
                except BaseException as exc:
                    failures.append(exc)
            accepting = threading.Thread(target=accept, daemon=True)
            accepting.start()
            argv = [BENCH, "--health-journal", str(Path(folder) / "slow.health"), "slowread",
                    "--health-epoch", "11" * 16, "--health-period-ns", "1000000",
                    "--reader-paused-fd", str(barrier.child_fd),
                    str(listener.getsockname()[1]), "10", "8388608", "6000", "fin"]
            child = subprocess.Popen(argv, pass_fds=barrier.pass_fds, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            barrier.after_spawn()
            try:
                receipt = barrier.observe(child.pid, "11" * 16, 10, 6_000_000_000,
                                          time.monotonic_ns() + 20_000_000_000)
                barrier.check_pause_window_unexpired(receipt)
                out, err = child.communicate(timeout=30)
                self.assertEqual(child.returncode, 0, err.decode())
                rows = [dict(token.split(":", 1) for token in line.split()[1:])
                        for line in out.decode().splitlines() if line.startswith("fin-connection ")]
                self.assertEqual(len(rows), 10)
                self.assertEqual([int(row["pause"]) for row in rows], receipt["observation"]["pause_timestamps_ns"])
                for row in rows:
                    self.assertEqual(row["failure"], "none")
                    self.assertEqual(row["verified"], "8388608")
                    # The stall began at the declared initial read, read from
                    # the export rather than assumed from the client's own
                    # read limiting.
                    self.assertEqual(row["pause-consumed"], str(128 * 1024))
                    self.assertGreaterEqual(int(row["resume"]) - int(row["pause"]), 6_000_000_000)
                self.assertIn(b"fin-summary connections:10 completed:10 failure:none", out)
            finally:
                if child.poll() is None: child.kill()
                child.communicate()
                accepting.join(timeout=21)
                for thread in peers: thread.join(timeout=21)
            self.assertFalse(failures, failures)

    def test_unsupported_modes_and_descriptor_types_reject_before_network(self):
        with tempfile.TemporaryDirectory() as folder, ReaderBarrier() as barrier:
            base = [BENCH, "--health-journal", str(Path(folder) / "never.health")]
            for mode, tail in (("rr", ["1", "1", "64", "1"]),
                               ("slowread", ["1", "10", "8388608", "6000", "rst"]),
                               ("slowread", ["1", "65", "8388608", "6000", "fin"])):
                command = base + [mode, "--health-epoch", "11" * 16, "--reader-paused-fd", str(barrier.child_fd)] + tail
                result = subprocess.run(command, pass_fds=barrier.pass_fds, capture_output=True, timeout=5)
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse((Path(folder) / "never.health").exists())
            for kind in (socket.SOCK_STREAM, socket.SOCK_SEQPACKET):
                bad, peer = socket.socketpair(socket.AF_UNIX, kind)
                with bad, peer:
                    # Even SEQPACKET is inadmissible when blocking.
                    command = base + ["slowread", "--health-epoch", "11" * 16,
                                      "--reader-paused-fd", str(bad.fileno()), "1"]
                    result = subprocess.run(command, pass_fds=(bad.fileno(),), capture_output=True, timeout=5)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertFalse((Path(folder) / "never.health").exists())


if __name__ == "__main__":
    unittest.main()
