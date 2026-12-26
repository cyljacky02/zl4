"""A zl4 that cannot have its check slot (#171), for the drivers whose subject
is a check that this host cannot issue.

With a slot no shortage of descriptors or source ports stops a check: that is
control_capacity.py's subject. What zl4 says of a check that was not issued
still matters wherever there is no slot. The kernel refuses one when it has no
port to give, but these drivers' other sockets need ports. So one answer is
made up here: a bind that asks for any free port, which only the slot's does,
is told that there is none (a seccomp user notification, stop_deadline.py).
Every other call runs as it was made.
"""
import errno
import os
import socket
import struct

from stop_deadline import Supervisor, install_notify


class NoCheckSlot:
    """Pass `preexec` to Popen, and call `start` when it has returned."""

    def __init__(self):
        self.mine, self.theirs = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sup, self.refused = None, 0

    def preexec(self):
        fd = install_notify(('bind',))
        socket.send_fds(self.theirs, [b'n'], [fd])
        os.close(fd)

    def start(self):
        self.sup = Supervisor(socket.recv_fds(self.mine, 1, 1)[1][0], self.rule)
        self.sup.start()

    def rule(self, name, tid):
        with open(f'/proc/{tid}/mem', 'rb', 0) as mem:
            mem.seek(self.sup.args[1])
            family, port = struct.unpack('=HH', mem.read(4))
        if family not in (socket.AF_INET, socket.AF_INET6) or port:
            return None
        self.refused += 1
        return errno.EADDRINUSE

    def stop(self):
        if self.sup is not None:
            self.sup.done = True
