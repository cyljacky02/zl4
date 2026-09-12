#!/usr/bin/env python3
"""Correctness-only zl4-perf-fixture; never a validation workload."""
import ctypes
import json
import os
import platform
import sys
import threading
import time


def main():
    if sys.platform != "linux" or platform.machine().lower() not in ("x86_64", "aarch64"):
        raise RuntimeError("fixture requires Linux x86_64/aarch64")
    cpus = sorted(os.sched_getaffinity(0))[:2]
    if len(cpus) != 2:
        raise RuntimeError("fixture requires two usable CPUs; no migration pass on one CPU")
    libc = ctypes.CDLL(None, use_errno=True)
    libc.syscall.restype = ctypes.c_long
    libc.prctl(15, b"zl4-perf-fixt", 0, 0, 0)
    if len(sys.argv) == 2:
        if sys.stdin.readline() != "go\n":
            raise RuntimeError("fixture was not released")
        os.execv(sys.executable, [sys.executable, os.path.abspath(__file__), sys.argv[1], "exercise"])
    tids = []
    failures = []
    syscall_results = {}
    barrier = threading.Barrier(2)
    deadline = time.monotonic() + float(sys.argv[1])

    def exercise():
        try:
            tid = threading.get_native_id()
            tids.append(tid)
            libc.prctl(15, b"zl4-perf-fixt", 0, 0, 0)
            barrier.wait(timeout=2)
            # Invalid params pointer intentionally forces a raw setup attempt,
            # not an actual ring or a zero-copy/charged-page claim.
            ctypes.set_errno(0)
            result = libc.syscall(ctypes.c_long(425), ctypes.c_long(1), ctypes.c_void_p(0),
                                  ctypes.c_ulong(0), ctypes.c_ulong(0), ctypes.c_ulong(0),
                                  ctypes.c_ulong(0))
            syscall_results[str(tid)] = {"return": int(result), "errno": ctypes.get_errno()}
            while time.monotonic() < deadline:
                for cpu in cpus:
                    os.sched_setaffinity(0, {cpu})
                    sum(range(10000))
                    time.sleep(0.005)
        except BaseException as exc:
            failures.append(repr(exc))
            barrier.abort()

    thread = threading.Thread(target=exercise, name="zl4-perf-fixture")
    thread.start()
    exercise()
    thread.join(timeout=3)
    if thread.is_alive() or failures:
        raise RuntimeError(str(failures))
    print(json.dumps({"pid": os.getpid(), "tids": sorted(tids), "cpus": cpus,
                      "syscalls": {tid: value["return"] for tid, value in syscall_results.items()}}), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
