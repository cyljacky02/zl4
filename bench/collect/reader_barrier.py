"""Owned actual-FIN pause receipt, not liveness or a policy substitute.

Create before spawn; pass child_fd in --reader-paused-fd and pass_fds to
Popen, then after_spawn() closes the parent's writer. observe() takes an
absolute MONOTONIC envelope deadline, not a renewable timeout. Retain its
raw packet and decoded observation, then check_pause_window_unexpired() immediately
before releasing victims. This never commands or extends the source pause.
"""
import select
import socket
import struct
import time

MAX_CLIENTS = 64
HEADER = struct.Struct("<8sIIII16sQQ")
MAX_PACKET = HEADER.size + 8 * MAX_CLIENTS
U64_MAX = (1 << 64) - 1


def decode(packet, *, expected_pid, epoch, count, pause_ns, not_before_ns, now_ns):
    """Strict paired encoder schema and actual common-pause observation."""
    if (type(expected_pid) is not int or not 0 < expected_pid < (1 << 31)
            or type(count) is not int or not 1 <= count <= MAX_CLIENTS
            or type(pause_ns) is not int or not 0 < pause_ns <= U64_MAX
            or type(not_before_ns) is not int or type(now_ns) is not int
            or not 0 <= not_before_ns <= now_ns <= U64_MAX or not isinstance(epoch, str)
            or len(epoch) != 32 or any(c not in "0123456789abcdef" for c in epoch)):
        raise ValueError("reader pause expectations")
    if len(packet) != HEADER.size + count * 8 or len(packet) > MAX_PACKET:
        raise ValueError("reader pause packet size")
    magic, version, pid, actual_count, reserved, actual_epoch, emitted, minimum = HEADER.unpack_from(packet)
    if (magic != b"ZL4PAUS1" or version != 1 or reserved != 0 or pid != expected_pid
            or actual_count != count or actual_epoch.hex() != epoch):
        raise ValueError("reader pause packet identity/schema")
    pauses = list(struct.unpack_from(f"<{count}Q", packet, HEADER.size))
    if (not not_before_ns <= emitted <= now_ns
            or any(not 0 < at or not not_before_ns <= at <= emitted for at in pauses)
            or any(at + pause_ns > U64_MAX for at in pauses)
            or minimum != min(pauses) + pause_ns
            or not emitted < minimum or not now_ns < minimum):
        raise ValueError("reader pause timestamps/expired common pause")
    return {"schema": "zl4-reader-paused", "version": version, "pid": pid,
            "count": count, "epoch": epoch, "emitted_ns": emitted,
            "min_resume_ns": minimum, "pause_timestamps_ns": pauses,
            "observed_ns": now_ns}


def check_admissions(observation, requests, slots):
    """Require every initial victim slot's actual first admission in the pause.

    observation must be the result of decode with the attempt's expected
    identity/timing. Control-pipe writes alone do not establish request start.
    Later precommitted rotations are not silently substituted for missing
    initial slots. Negative request outcomes remain separate observations.
    """
    if type(slots) is not int or slots <= 0:
        raise ValueError('invalid declared victim slots')
    initial = [r for r in requests if r['generation'] == 1 and r['first'] == 1]
    if len(initial) != slots:
        raise ValueError('initial victim admissions missing or duplicated')
    identities = set()
    begin = max(observation['pause_timestamps_ns'])
    end = observation['min_resume_ns']
    for request in initial:
        slot = request['connection']
        if (type(slot) is not int or not 0 <= slot < slots or slot in identities or
                request['sequence'] != 1 or not begin <= request['begin_ns'] < end):
            raise ValueError('initial victim admission outside common pause or ambiguous')
        identities.add(slot)


class ReaderBarrier:
    def __init__(self):
        self.created_ns = time.monotonic_ns()
        self._reader, self._writer = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        self._reader.setblocking(False)
        self._writer.setblocking(False)
        self._used = False
        self._receipt = None
        self._failed = False
        self._deadline_ns = None
        self._minimum_ns = None
        self._observed_ns = None

    @property
    def child_fd(self):
        if self._writer is None:
            raise ValueError("reader pause writer already handed off")
        return self._writer.fileno()

    @property
    def pass_fds(self):
        return (self.child_fd,)

    def after_spawn(self):
        if self._writer is not None:
            self._writer.close()
            self._writer = None

    def close(self):
        self.after_spawn()
        self._reader.close()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def _reject_extra(self):
        try:
            packet = self._reader.recv(MAX_PACKET + 1)
        except BlockingIOError:
            return
        # The actor owns its descriptor until FIN work ends, so an EOF during
        # the common pause is also contradictory (zero packets cannot be data).
        raise ValueError("duplicate reader pause packet" if packet else "reader pause peer closed/empty packet")

    def observe(self, expected_pid, epoch, count, pause_ns, deadline_ns):
        if self._used or self._failed:
            raise ValueError("reader pause observation already attempted")
        self._used = True
        try:
            if self._writer is not None:
                raise ValueError("close parent writer after spawn before observing")
            if type(deadline_ns) is not int or not 0 < deadline_ns <= U64_MAX:
                raise ValueError("reader pause deadline")
            self._deadline_ns = deadline_ns
            while True:
                now = time.monotonic_ns()
                if now < self.created_ns or now >= deadline_ns:
                    raise TimeoutError("reader pause absolute deadline")
                if not select.select([self._reader], [], [], (deadline_ns - now) / 1e9)[0]:
                    raise TimeoutError("reader pause absolute deadline")
                try:
                    packet, _, flags, _ = self._reader.recvmsg(MAX_PACKET)
                    break
                except BlockingIOError:
                    continue
            now = time.monotonic_ns()
            if now >= deadline_ns:
                raise TimeoutError("reader pause absolute deadline")
            if flags & socket.MSG_TRUNC:
                raise ValueError("reader pause oversized packet")
            observation = decode(packet, expected_pid=expected_pid, epoch=epoch,
                                 count=count, pause_ns=pause_ns,
                                 not_before_ns=self.created_ns, now_ns=now)
            self._reject_extra()
            self._receipt = {"packet_hex": packet.hex(), "observation": observation}
            self._minimum_ns = observation["min_resume_ns"]
            self._observed_ns = observation["observed_ns"]
            self.check_pause_window_unexpired(self._receipt)
            return self._receipt
        except BaseException:
            self._failed = True
            raise

    def check_pause_window_unexpired(self, receipt):
        """Recheck immediately before release; returns the observed clock, not health.

        This asks the readers nothing new. It rejects a contradiction that
        arrived on its own (an extra packet or EOF) and refuses a clock outside
        the window the original pause packet published. Re-observed liveness
        would need a second publication, which the source does not offer.
        """
        try:
            if self._failed or self._receipt is None or receipt is not self._receipt:
                raise ValueError("reader pause receipt ownership")
            self._reject_extra()
            now = time.monotonic_ns()
            if not self._observed_ns <= now < min(self._minimum_ns, self._deadline_ns):
                raise ValueError("reader pause common pause/envelope expired")
            return now
        except BaseException:
            self._failed = True
            raise
