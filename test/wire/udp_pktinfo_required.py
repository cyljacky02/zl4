#!/usr/bin/env python3
"""#186: deny one required option in a non-root child before startup."""
import ctypes as c
import errno
import json
import os
from pathlib import Path
import socket
import subprocess as sp
import sys
import tempfile


class Compare(c.Structure):
    _fields_ = [('arg', c.c_uint), ('op', c.c_int), ('a', c.c_uint64), ('b', c.c_uint64)]


def deny(level, option):
    # As in udp_accounting.py; constrain the fault to a specific setsockopt.
    lib = c.CDLL('libseccomp.so.2')
    lib.seccomp_init.restype = c.c_void_p
    ctx = c.c_void_p(lib.seccomp_init(0x7fff0000))  # SCMP_ACT_ALLOW
    nr = lib.seccomp_syscall_resolve_name(b'setsockopt')
    args = (Compare * 2)(Compare(1, 4, level, 0), Compare(2, 4, option, 0))  # SCMP_CMP_EQ
    if not ctx or nr < 0 or lib.seccomp_rule_add_array(ctx, 0x50000 | errno.EPERM, nr, 2, args) or lib.seccomp_load(ctx):
        raise RuntimeError('fault setup failed')
    lib.seccomp_release(ctx)


def main():
    if not os.geteuid() or os.readlink('/proc/self/ns/net') != os.environ['ISOLATED_NET']:
        raise RuntimeError('run via lab/candidate.sh options')
    with tempfile.TemporaryDirectory() as d:
        cfg = Path(d) / 'zl4.conf'
        for addr in ('0.0.0.0', '[::]', '[::ffff:0.0.0.0]'):
            cfg.write_text(f'workers 1\naffinity off\nlisten udp {addr}:27201 {{ server 127.0.0.1:31002 }}\n')
            for level, opt, name in [(0, 8, 'IP_PKTINFO'), (41, 49, 'IPV6_RECVPKTINFO'), (0, 15, 'IP_FREEBIND')]:
                if addr == '0.0.0.0' and opt != 8:
                    continue
                cmd = [sys.argv[1], '-c', cfg]
                for check in (True, False):
                    proc = sp.run(cmd + (['-t'] if check else []), capture_output=True, text=True,
                                  timeout=5, preexec_fn=lambda: deny(level, opt))
                    log = proc.stdout + proc.stderr
                    ok = proc.returncode == 0 if check else (proc.returncode == 1 and 'setsockopt' in log
                          and 'workers running' not in log)
                    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as successor:
                        successor.bind(('0.0.0.0', 27201))
                    print(json.dumps(dict(address=addr, denied=name, check_only=check, status=proc.returncode,
                                          log=log, ok=ok)), flush=True)
                    if not ok:
                        raise AssertionError(log)


if __name__ == '__main__':
    main()
