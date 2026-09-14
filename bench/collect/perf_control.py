"""Owned perf --control fd handshake. A spawn is never an arming proof.

Linux perf acknowledges enable/disable after processing the command. This
establishes transport ordering, not loss-free trace coverage; decode must still
verify recorded scheduler brackets and loss records. No guessed startup delay.
ACK framing follows the source-audited bench/kernel/attempt.py protocol: perf
writes sizeof(EVLIST_CTL_CMD_ACK_TAG), including its trailing NUL.
"""
import os
import select
import sys
import time


class PerfControl:
    def __init__(self):
        if sys.platform != "linux":
            raise OSError("perf control requires Linux inherited descriptors")
        self.command_read, self.command_write = os.pipe()
        try:
            self.ack_read, self.ack_write = os.pipe()
        except BaseException:
            os.close(self.command_read)
            os.close(self.command_write)
            raise
        self.closed = False

    def arguments(self):
        return ["--delay=-1", "--control=fd:%d,%d" % (self.command_read, self.ack_write)]

    def spawn_options(self):
        return {"pass_fds": (self.command_read, self.ack_write)}

    def spawned(self):
        for name in ("command_read", "ack_write"):
            os.close(getattr(self, name))
            setattr(self, name, -1)

    def exchange(self, command, process, timeout_s=5):
        if command not in ("enable", "disable"):
            raise ValueError("unsupported perf control command")
        begin = time.monotonic_ns()
        payload = (command + "\n").encode("ascii")
        # At most eight bytes, below PIPE_BUF. One bounded command at a time.
        if os.write(self.command_write, payload) != len(payload):
            raise OSError("short perf control write")
        deadline = time.monotonic() + timeout_s
        data = b""
        while len(data) < 5:
            if process.poll() is not None:
                raise RuntimeError("perf exited before control acknowledgement")
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("perf control acknowledgement timeout")
            readable, _, _ = select.select([self.ack_read], [], [], min(.05, remaining))
            if not readable:
                continue
            part = os.read(self.ack_read, 64)
            if not part:
                raise RuntimeError("perf control acknowledgement EOF")
            data += part
            if len(data) > 64:
                raise RuntimeError("oversized perf control acknowledgement")
        if data != b"ack\n\0":
            raise RuntimeError("unexpected perf control acknowledgement: %r" % data)
        return {"command": command, "begin_ns": begin,
                "acknowledged_ns": time.monotonic_ns(), "reply": "ack"}

    def close(self):
        if not self.closed:
            self.closed = True
            for name in ("command_read", "command_write", "ack_read", "ack_write"):
                fd = getattr(self, name)
                if fd >= 0:
                    os.close(fd)
                    setattr(self, name, -1)
