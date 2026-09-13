import json, os, struct, tempfile, unittest
from pathlib import Path
from live_journal import read, lifecycle

class LiveJournalTests(unittest.TestCase):
    def make(self, frames):
        raw = bytearray(4096); raw[:8] = b"ZL4LIVE1"
        struct.pack_into("<QQQQ", raw, 8, 1, len(raw), 64, 0)
        end = 64
        for frame in frames:
            payload = json.dumps(frame, separators=(",", ":")).encode()
            struct.pack_into("<QQ", raw, end, len(payload), len(payload))
            raw[end+16:end+16+len(payload)] = payload
            end += (16 + len(payload) + 7) & ~7
        struct.pack_into("<Q", raw, 24, end)
        return raw[:end]
    def test_committed_prefix_and_history(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "worker-0.live"; p.write_bytes(self.make([{"kind":"header"},{"kind":"event","pending":2}]))
            result = read(p); self.assertTrue(result["loss_free"]); self.assertEqual(lifecycle(result)["reason"], "summary-not-observed-after-hard-stop")
            self.assertEqual(lifecycle(result)["pending_frames"][-1]["pending"], 2)
    def test_torn_frame_is_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "x"; raw = self.make([{"kind":"header"}]); raw += b"\x10" * 16; p.write_bytes(raw)
            # The uncommitted suffix is intentionally ignored; only the committed prefix is evidence.
            self.assertTrue(read(p)["loss_free"])
if __name__ == "__main__": unittest.main()
