"""zl4's relay buffers held for as long as a driver wants, by TCP relays whose
clients do not read.

No UDP send waits for room (the owner's decision of 2026-12-25), so UDP holds
no relay buffer beyond a lap of its worker. A TCP relay does: what its server
sends waits in zl4 until the client takes it, which is backpressure and stays.

Each relay is first stuffed until its client's window and the send buffer
towards it are full and zl4 holds bytes that it cannot write. From then on a
message, taken in by itself, holds one buffer more. The kernel may take two
messages in as one, so `fill` counts what zl4 says it holds and sends what is
missing: it closes in from below.

`release` has the clients read everything, to the last byte, and checks it.
"""
import select
import socket
import threading
import time

STUFF, MESSAGE = 4096, 1200
PATTERN = bytes(range(251)) * 263   # 251 is prime: no power of two hides a shift


def content(at, size):
    """The `size` bytes from offset `at` of a relay's stream."""
    return PATTERN[at % 251:at % 251 + size]


class Relays:
    """`n` relays through the listener `at`, whose one server is `server`, a
    listening socket of the driver's. `held()` is what zl4 says it holds."""

    def __init__(self, at, server, held, n=1):
        self.held, self.sent, self.n = held, 0, n
        self.pairs, self.reader = [], None
        for _ in range(n):
            c = socket.socket()
            c.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
            c.settimeout(5)
            c.connect(at)
            far = server.accept()[0]
            far.settimeout(5)
            far.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            self.pairs.append([c, far, 0])

    def send(self, k, size=MESSAGE):
        """`size` bytes more from the server of relay `k`."""
        pair = self.pairs[k]
        pair[1].sendall(content(pair[2], size))
        pair[2] += size
        self.sent += size

    def stuff(self, timeout=5):
        """Until the relays hold a buffer each that does not go away. All get
        the same bytes, so all are full after the same turn."""
        end, before = time.monotonic() + timeout, self.held()
        while True:
            for k in range(self.n):
                self.send(k, STUFF)
            time.sleep(.005)
            if self.held() >= before + self.n:
                time.sleep(.02)
                if self.held() >= before + self.n:
                    return
            if time.monotonic() > end:
                raise RuntimeError(f'{self.held() - before} buffers held by {self.n} relays after {self.sent} bytes')

    def fill(self, target, turns=40, pause=.0008):
        """Messages, one relay after another, until zl4 holds `target`
        buffers. Returns what it holds then, `target` or not."""
        for _ in range(turns):
            missing = target - self.held()
            if missing <= 0:
                break
            for i in range(missing):
                self.send(i % self.n)
                if (i + 1) % self.n == 0:
                    time.sleep(pause)
            # What was sent may still be coming in: no more for it.
            was = -1
            while (now := self.held()) != was and now < target:
                was = now
                time.sleep(.02)
        return self.held()

    def release(self):
        """The clients read from now on, in a thread of its own."""
        self.wrong, self.left = [], self.sent

        def read():
            at = {c: 0 for c, _, _ in self.pairs}
            while self.left:
                for c in select.select(list(at), [], [], 5)[0] or [None]:
                    try:
                        d = c.recv(65536) if c else b''
                    except OSError as e:
                        self.wrong.append(repr(e))
                        return
                    if not d or d != content(at[c], len(d)):
                        self.wrong.append(f'{len(d)} bytes, not those from {at.get(c)}')
                        return
                    at[c] += len(d)
                    self.left -= len(d)
        self.reader = threading.Thread(target=read, daemon=True)
        self.reader.start()

    def paused(self, quiet=.02):
        """Waits until the clients have read all that the kernel had for them,
        with the worker held: the buffers then come back in its next lap."""
        was = None
        while was != self.left:
            was = self.left
            time.sleep(quiet)

    def released(self, timeout=5):
        """Whether the clients have read every byte, exactly."""
        self.reader.join(timeout)
        return not self.reader.is_alive() and not self.left and not self.wrong

    def close(self):
        for c, far, _ in self.pairs:
            c.close()
            far.close()
