#!/usr/bin/env python3
"""External, bounded raw perf capture. No validation verdict or target supervision.

Only `selftest` launches a child, the named correctness fixture. All other
actor processes must already exist. Python 3 standard library; Linux + perf
required for live collection. See bench/EVIDENCE.md for the deliberate gaps.
"""
import argparse
import collections
from contextlib import contextmanager
from functools import partial, wraps
import json
import math
import os
from pathlib import Path
import platform
import re
import shutil
import signal
import subprocess
import sys
import time
from perf_control import PerfControl
from collector_health import CollectorHealth

REQUIRED = {
    "sched:sched_switch": {"prev_pid", "prev_state", "next_pid"},
    "sched:sched_wakeup": {"pid", "target_cpu"},
    "sched:sched_wakeup_new": {"pid", "target_cpu"},
    "sched:sched_process_fork": {"parent_pid", "child_pid"},
    "sched:sched_process_exec": {"pid", "old_pid"},
    "sched:sched_process_exit": {"pid"},
    "raw_syscalls:sys_enter": {"id", "args"},
    "raw_syscalls:sys_exit": {"id", "ret"},
}
# Probed so the host's capability is recorded in `environment.json`, and
# deliberately NOT recorded: no join reads an io_uring tracepoint, and on run 7
# the two of them were 775,000 of 1,637,399 decoded events -- 47% of the
# transport's load -- while `perf record` lost 11.50% of 1,850,243 samples and
# `whole_interval_coverage` stayed `incomplete`. Section 2 asks for the running
# CPU of every actor thread across the whole row; that is the scheduler set.
# Spending the ring on evidence nothing consumes, and losing the evidence the
# row is owed, is the wrong trade. Adding one back means giving it a consumer.
OPTIONAL = {
    "io_uring:io_uring_submit_req": {"ctx", "req", "user_data", "opcode"},
    "io_uring:io_uring_complete": {"ctx", "req", "user_data", "res", "cflags"},
}
RECORDED = REQUIRED
# Per-CPU ring pages for `perf record -m`. Run 7 wrote 186.842 MB in about ten
# seconds across eight CPUs with 1024 pages (4 MiB a CPU) and still lost
# samples in bursts; the losses are bursty rather than a sustained
# overrun, so the lever is depth. 4096 pages is 16 MiB a CPU, 128 MiB across
# the contract's eight, which is four times the headroom on top of roughly
# halving the volume. Neither number is measured under the new event set:
# only a host run establishes whether the transport is loss-free.
MMAP_PAGES = 4096
PREREQUISITES = [
    "missing-audited-running-kernel-source-and-account-release-probe",
    "missing-usable-exact-binary-userspace-live-state-descriptor",
    "missing-independently-authenticated-host-initial-user-namespace-reference",
]
# perf prints `-1` for a PID/TID it could not resolve to a live task (the
# task was gone by the time it read procfs), and then renders the comm as
# `:-1`. The record itself is intact: its CPU, timestamp and trace payload are
# what the scheduler joins actually read. Matching the negative form keeps that
# evidence instead of turning a routine perf output shape into a decode
# failure; `parse_event` refuses to invent an identity for it.
EVENT = re.compile(r"^\s*(?P<comm>.*?)\s+(?P<pid>-?\d+)/(?P<tid>-?\d+)\s+"
                   r"\[(?P<cpu>\d+)\]\s+(?P<sec>\d+)\.(?P<frac>\d{1,9}):\s+"
                   r"(?P<event>[\w]+:[\w]+):\s*(?P<fields>.*)$")
# What `perf script` prints for a tracepoint is not its declared field names.
# Two mechanisms rename them, and both hit events this collector reads:
#   * libtraceevent's `plugin_sched_switch.so`, which perf loads by default,
#     replaces the payload of the three events that carry every CPU
#     attribution:  `prev:1 [120] R ==> next:2 [120]` for sched_switch and
#     `woken:2 [120] CPU:001` for sched_wakeup / sched_wakeup_new;
#   * a tracepoint's own print format may name a field differently from the
#     format file, as sched_process_fork does: it declares `parent_pid` and
#     prints `pid=`.
#   * a rendering may simply lead with a free-form field, as sched_process_exit
#     (`comm=`) and sched_process_exec (`filename=`) do.
# The kernel format files still declare prev_pid/next_pid/target_cpu/parent_pid,
# so `environment()`'s format check passes while every `name=value` read
# returns nothing. `canonical_fields` restores the declared names as explicitly
# derived text and the verbatim rendering is always retained beside it. A
# rendering matching none of these forms yields no payload at all, so a record
# this collector cannot read stays unreadable rather than being guessed at.
# Version-specific fields (`group_dead=`, `success=`) are optional in these
# patterns: requiring one would make the record underivable on every other
# kernel, and for the lifetime barriers a missing field reads as "no barrier",
# so that failure would be favourable rather than closed.
#
# Each pattern is anchored at both ends with a greedy free-form group, so once
# the text it must cover is fixed the numbers it captures are that text's own
# trailing ones and not an earlier occurrence inside a comm. Recognition is
# structural for the same reason: a comm is bytes the observed process
# chooses, so "does this text contain `prev_pid=`" cannot decide whether the
# record was rendered with the declared names, and deciding that way let such
# a comm suppress the derivation and then be read as the field it names.
#
# `sched_switch` is the one rendering whose extent is not fixed: a comm may
# contain the separator, so which `" ==> "` divides the two tasks is a choice.
# It is resolved by trying every one and requiring exactly one to parse; a
# comm that makes two readings possible (`victim:100 [120] R ==> a:1 [2] R
# ==> b:4242 [120]`, next comm `a:1 [2] R ==> b`) leaves the record genuinely
# ambiguous and it is refused rather than read either way.
#
# A rendering that already carries the declared names is derived too, not left
# to be read verbatim. Leaving it alone put the free-form field back in front
# of the real one: without the plugin loaded, `prev_comm=prev_pid=7 x
# prev_pid=100 ...` read as 100's switch happening to pid 7. So for every
# event whose payload a join reads, the payload is the derived text or there
# is none, and a rendering matching no known shape costs the row rather than
# being parsed out of attacker-chosen bytes.
#
# The patterns with two free-form groups are unambiguous only because a comm
# is bounded by `TASK_COMM_LEN` (16 including the NUL): the shortest injection
# that could shift `SCHED_FORK_PRINTED`'s split is `" pid=1 child_comm="`, 18
# bytes, so it does not fit. A filename is not bounded, which is why
# `SCHED_EXEC_PRINTED` keeps its only free-form group first.
# A priority is printed with `%d` and a SCHED_DEADLINE task's is -1, so every
# priority here is signed. A pid never is.
SCHED_TASK = re.compile(r"^(?P<comm>.*):(?P<pid>\d+) \[(?P<prio>-?\d+)\]$")
SCHED_SWITCH_OUT = re.compile(r"^(?P<comm>.*):(?P<pid>\d+) \[(?P<prio>-?\d+)\] (?P<state>\S+)$")
SCHED_SWITCH_DECLARED = re.compile(
    r"^prev_comm=(?P<prev_comm>.*) prev_pid=(?P<prev_pid>\d+) prev_prio=(?P<prev_prio>-?\d+) "
    r"prev_state=(?P<prev_state>\S+) ==> next_comm=(?P<next_comm>.*) "
    r"next_pid=(?P<next_pid>\d+) next_prio=(?P<next_prio>-?\d+)$")
# `success=` was dropped from the wakeup format and `group_dead=` added to the
# exit format, so both are optional: requiring one would make the record
# underivable on every other kernel. The sched plugin prints `success=` too,
# when the running kernel's format still declares it, so the optional group
# belongs to both wakeup shapes and not only the declared one.
SCHED_WAKEUP_PLUGIN = re.compile(r"^(?P<comm>.*):(?P<pid>\d+) \[(?P<prio>-?\d+)\]"
                                 r"(?: success=-?\d+)? CPU:(?P<target_cpu>\d+)$")
SCHED_WAKEUP_DECLARED = re.compile(r"^comm=(?P<comm>.*) pid=(?P<pid>\d+) prio=(?P<prio>-?\d+)"
                                   r"(?: success=-?\d+)? target_cpu=(?P<target_cpu>-?\d+)$")
SCHED_FORK_PRINTED = re.compile(r"^comm=(?P<parent_comm>.*) pid=(?P<parent_pid>\d+) "
                                r"child_comm=(?P<child_comm>.*) child_pid=(?P<child_pid>\d+)$")
SCHED_EXIT_PRINTED = re.compile(r"^comm=(?P<comm>.*) pid=(?P<pid>\d+) prio=(?P<prio>-?\d+)"
                                r"(?: group_dead=(?P<group_dead>\w+))?$")
SCHED_EXEC_PRINTED = re.compile(r"^filename=(?P<filename>.*) pid=(?P<pid>\d+) "
                                r"old_pid=(?P<old_pid>\d+)$")
SCHED_SWITCH_ARROW = " ==> "
# The events whose payload a join reads. For these the payload is the derived
# text or nothing at all: no reader falls back to the rendering, because the
# rendering leads with bytes the observed process chose.
DERIVED_ONLY = ("sched:sched_switch", "sched:sched_wakeup", "sched:sched_wakeup_new",
                "sched:sched_process_fork", "sched:sched_process_exit",
                "sched:sched_process_exec")

# perf script -D record headers, not trace payloads/COMM task names.
RAW_RECORD = re.compile(r"^\s*(?:PERF_RECORD_(?P<bare>SAMPLE|LOST|LOST_SAMPLES)\b|"
                        r"(?:0x[0-9a-f]+|\d+)(?:\s+(?:0x[0-9a-f]+|\d+))*\s+.*?:\s*"
                        r"PERF_RECORD_(?P<header>SAMPLE|LOST|LOST_SAMPLES)\b)", re.I)
# Stderr is diagnostic-only. Unknown nonempty diagnostics also fail closed;
# only perf's normal, anchored notices are allowlisted, per stream, and none
# of them can describe lost or corrupt data.
PERF_WOKEN = re.compile(r"^\[ perf record: Woken up \d+ times to write data \]$")
# perf's own statement that it captured and wrote its output. It is the
# positive evidence `perf_finished` requires before accepting a signal exit.
PERF_WROTE = re.compile(r"^\[ perf record: Captured and wrote .+ \]$")
# `perf record` acknowledges this collector's own `--control` enable/disable
# on stderr (`perf_control.PerfControl`). Treating the reply to a command we
# sent as an unknown diagnostic made `loss_free_observed` unreachable on every
# real capture.
PERF_CONTROL = re.compile(r"^Events (?:enabled|disabled)$")
# `perf script -F comm,pid,tid,cpu,time,event,trace` reports, once per event
# class it knows, that `trace` does not apply to that class. It is emitted
# before any record is read and says nothing about the captured data.
PERF_FIELD_SCOPE = re.compile(r"^'[a-z,]+' not valid for [a-z -]+ events\. Ignoring\.$")
# Per stream, and no wider than that stream's evidence: the raw dump is run
# without `-F`, so the field-scope notice cannot legitimately arise there and
# any text on `dump.stderr` remains a blocker.
STDERR_ALLOWED = {"record.stderr": (PERF_WOKEN, PERF_WROTE, PERF_CONTROL),
                  "script.stderr": (PERF_FIELD_SCOPE,),
                  "dump.stderr": ()}


class SignalScope:
    """Scoped handlers: first signal interrupts work; cleanup defers all signals."""
    def __init__(self, deferred=False):
        self.deferred = deferred
        self.received = []
        self.previous = {}

    def handle(self, signum, frame):
        self.received.append(signum)
        if not self.deferred and len(self.received) == 1:
            raise KeyboardInterrupt("collector signal %d" % signum)

    def __enter__(self):
        for signum in (signal.SIGINT, signal.SIGTERM):
            self.previous[signum] = signal.signal(signum, self.handle)
        return self

    def __exit__(self, *args):
        for signum, handler in self.previous.items():
            signal.signal(signum, handler)


def scoped_signals(function):
    @wraps(function)
    def wrapped(*args, **kwargs):
        with SignalScope():
            return function(*args, **kwargs)
    return wrapped


def clocks():
    result = {"monotonic_ns": time.monotonic_ns(), "realtime_ns": time.time_ns()}
    result["boottime_ns"] = (time.clock_gettime_ns(time.CLOCK_BOOTTIME)
                             if hasattr(time, "CLOCK_BOOTTIME") else None)
    return result


def durable_json(path, value):
    with path.open("x", encoding="utf-8") as stream:
        json.dump(value, stream, sort_keys=True, indent=2)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())
    sync_directory(path.parent)


def sync_directory(path):
    if sys.platform == "linux":
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


class Journal:
    def __init__(self, path):
        self.stream = path.open("x", encoding="utf-8")
        sync_directory(path.parent)

    def put(self, value):
        self.stream.write(json.dumps(value, sort_keys=True) + "\n")
        self.stream.flush()
        os.fsync(self.stream.fileno())

    def close(self):
        self.stream.close()


def read_observation(path):
    try:
        return {"text": path.read_text(), "error": None}
    except OSError as exc:
        return {"text": None, "error": {"errno": exc.errno, "detail": str(exc)}}


def boundary():
    before = clocks()
    values = {name: read_observation(Path(path)) for name, path in {
        "online_cpus": "/sys/devices/system/cpu/online",
        "possible_cpus": "/sys/devices/system/cpu/possible",
        "boot_id": "/proc/sys/kernel/random/boot_id",
        "kernel_cmdline": "/proc/cmdline",
        "perf_event_paranoid": "/proc/sys/kernel/perf_event_paranoid",
        "collector_status": "/proc/self/status",
        "interrupts": "/proc/interrupts",
    }.items()}
    return {"before": before, "after": clocks(), "observations": values,
            "uname": list(platform.uname())}


def format_fields(text):
    fields = set()
    for declaration in re.findall(r"field:([^;]+);", text):
        match = re.search(r"([A-Za-z_]\w*)(?:\[[^]]*\])?\s*$", declaration)
        if match:
            fields.add(match.group(1))
    return fields


def stat_identity(text, tid):
    # comm may itself contain spaces and ')'; starttime is field 22.
    end = text.rfind(")")
    if end < 0 or text.split("(", 1)[0].strip() != str(tid):
        raise ValueError("task stat identity malformed")
    fields = text[end + 1:].split()
    if len(fields) < 37:
        raise ValueError("short task stat")
    return {"start_ticks": int(fields[19]), "last_processor": int(fields[36])}


class ProcSampler:
    """Poll observations, not continuous coverage. Retain namespace FDs to end.

    Start-time double reads expose races but cannot prove credential/namespace
    stability between observations or capture every short-lived creator thread.
    Never infer membership from PID 1, liveness, or NS_GET_PARENT failure.
    """
    def __init__(self, actors, journal, root=Path("/proc")):
        self.actors = actors
        self.journal = journal
        self.root = root
        self.handles = {}

    def sample(self):
        count = 0
        for pid in self.actors:
            task = self.root / str(pid) / "task"
            try:
                tids = sorted(int(p.name) for p in task.iterdir() if p.name.isdigit())
            except OSError as exc:
                self.journal.put({"kind": "actor-unavailable", "pid": pid,
                                  "clocks": clocks(), "error": str(exc),
                                  "pending_state": "unchanged-unknown"})
                continue
            for tid in tids:
                self.observe(pid, tid, task / str(tid))
                count += 1
        return count

    def observe(self, pid, tid, path):
        row = {"kind": "task-observation", "pid": pid, "tid": tid,
               "before": clocks(), "identity_consistent": False}
        try:
            try:
                row["boot_id"] = (self.root / "sys/kernel/random/boot_id").read_text().strip()
                view = os.stat(self.root / "1/ns/pid")
                row["procfs_ns"] = {"device": view.st_dev, "inode": view.st_ino}
            except OSError as exc:
                row["view_identity_error"] = str(exc)
            first = (path / "stat").read_text()
            identity = stat_identity(first, tid)
            row.update(identity)
            row["stat_before"] = first
            row["status"] = read_observation(path / "status")
            row["limits"] = read_observation(path / "limits")
            try:
                row["effective_affinity"] = sorted(os.sched_getaffinity(tid))
            except (OSError, AttributeError) as exc:
                row["effective_affinity"] = None
                row["affinity_error"] = str(exc)
            row["namespaces"] = {}
            for name in ("user", "pid", "mnt", "net", "cgroup"):
                try:
                    fd = os.open(path / "ns" / name, os.O_RDONLY)
                    try:
                        info = os.fstat(fd)
                        key = (pid, tid, identity["start_ticks"], name, info.st_dev, info.st_ino)
                        if key not in self.handles:
                            self.handles[key] = fd
                            fd = None
                        row["namespaces"][name] = {"device": info.st_dev, "inode": info.st_ino,
                                                       "retained_handle": True}
                    finally:
                        if fd is not None:
                            os.close(fd)
                except OSError as exc:
                    row["namespaces"][name] = {"error": str(exc)}
            last = (path / "stat").read_text()
            row["stat_after"] = last
            row["identity_consistent"] = stat_identity(last, tid)["start_ticks"] == identity["start_ticks"]
        except (OSError, ValueError) as exc:
            row["error"] = str(exc)
        row["after"] = clocks()
        self.journal.put(row)

    def close(self):
        for fd in self.handles.values():
            os.close(fd)
        self.handles.clear()


def perf_wrote_output(out):
    """perf's own statement that it captured and wrote its output file."""
    try:
        with (out / "record.stderr").open(errors="replace") as stream:
            return any(PERF_WROTE.fullmatch(line.strip()) for line in stream)
    except OSError:
        return False


def perf_finished(exit_record, out):
    """Did the owned `perf record` stop cleanly, at this collector's request?

    `perf record` restores the default handler and re-raises the terminating
    signal once it has finished writing, so a capture that completed perfectly
    and that the collector stopped with its own SIGINT is reaped as "killed by
    SIGINT" and never as exit 0 (observed on perf 6.17: 18159 samples written,
    `[ perf record: Captured and wrote ... ]` printed, status -SIGINT).
    Accepting that status therefore requires two further things: that the
    signal is the one this collector delivered (`sent_signal`, so an
    escalation to SIGKILL or any other signal is refused), and perf's own
    completion line. That is more evidence than an exit code alone, not less.

    What it cannot do is attribute the status to the signal. `sent_signal`
    records that this collector called `send_signal`, not that perf died of
    it: a SIGINT delivered by something else at the same moment is
    indistinguishable, and `send_signal` on a child that has exited but not
    yet been reaped signals the zombie and succeeds, so a perf already killed
    from outside in that window is recorded the same way. `interrupted`
    covers neither — it reports only that *this collector's* wait was
    interrupted. What the accepted status does establish is that the
    collector asked perf to stop, did not force it, and that perf itself
    reported writing its output. A forced kill, an unreaped child, any other
    signal, or a nonzero exit remains incomplete.
    """
    if exit_record["forced_kill"] or exit_record["interrupted"] or not exit_record["reaped"]:
        return False
    if exit_record["returncode"] == 0:
        return True
    sent = exit_record.get("sent_signal")
    return (sent == signal.SIGINT and exit_record["returncode"] == -sent
            and perf_wrote_output(out))


def stop_owned(process, timeout=10):
    """Bounded drain/kill/reap of an owned child only, never actors/groups.

    Catch injected/interrupted waits too. SIGKILL of this collector cannot be
    handled; a child stuck in kernel uninterruptible sleep may outlive the bound.
    """
    interrupted = False
    code = None
    escalated = False
    # The signal this collector delivered with `send_signal`, or None when it
    # delivered none because the child had already exited. An escalation is
    # not recorded here: `kill()` is not a signal number on every platform,
    # and `forced_kill` already says the stop was forced. `perf_finished`
    # accepts a signal exit only for this signal and only when the stop was
    # not forced. It cannot distinguish our SIGINT from someone else's.
    sent = None
    with SignalScope(deferred=True) as scope:
        for force in (False, True):
            if process.poll() is None:
                try:
                    if force:
                        escalated = True
                        process.kill()
                    else:
                        process.send_signal(signal.SIGINT)
                        sent = signal.SIGINT
                except ProcessLookupError:
                    pass  # exited between poll and signal; still reap it
            deadline = time.monotonic() + timeout
            while True:
                try:
                    code = process.wait(timeout=max(0, deadline - time.monotonic()))
                    break
                except (KeyboardInterrupt, InterruptedError):
                    interrupted = True
                    if time.monotonic() >= deadline:
                        break
                except subprocess.TimeoutExpired:
                    break
            if code is not None:
                break
    return {"returncode": code, "forced_kill": escalated, "reaped": code is not None,
            "interrupted": interrupted or bool(scope.received), "sent_signal": sent}


def environment(out, run=subprocess.run, which=shutil.which, system=platform.system,
                trace_roots=None):
    report = {"environment_errors": [], "prerequisite_blockers": PREREQUISITES,
              "events": {}, "perf": which("perf"), "validation_ready": False}
    if system() != "Linux":
        report["environment_errors"].append({"class": "platform-unavailable"})
    if report["perf"] is None:
        report["environment_errors"].append({"class": "tool-unavailable", "tool": "perf"})
    else:
        try:
            version = run([report["perf"], "version"], capture_output=True, text=True, timeout=10)
            report["perf_version"] = {"code": version.returncode, "stdout": version.stdout,
                                      "stderr": version.stderr}
            if version.returncode:
                report["environment_errors"].append({"class": "tool-unusable"})
        except (OSError, subprocess.TimeoutExpired) as exc:
            report["environment_errors"].append({"class": "tool-unusable", "detail": str(exc)})
    roots = trace_roots if trace_roots is not None else [
        Path("/sys/kernel/tracing/events"), Path("/sys/kernel/debug/tracing/events")]
    for event, fields in {**REQUIRED, **OPTIONAL}.items():
        failures = []
        for root in roots:
            try:
                folder = root.joinpath(*event.split(":"))
                text = (folder / "format").read_text()
                event_id = int((folder / "id").read_text().strip())
                missing = sorted(fields - format_fields(text))
                report["events"][event] = {"id": event_id, "format": text,
                                           "path": str(folder), "missing_fields": missing,
                                           "usable": not missing}
                break
            except (OSError, ValueError) as exc:
                failures.append({"detail": str(exc), "errno": getattr(exc, "errno", None)})
        else:
            report["events"][event] = {"usable": False, "errors": failures}
        if not report["events"][event]["usable"] and event in REQUIRED:
            denied = any(f.get("errno") in (1, 13) for f in failures)
            report["environment_errors"].append({"class": "permission" if denied else
                                                  "tracepoint-unavailable-or-unsupported", "event": event})
    # Raw syscall number is ABI-specific. No guessed number on other ABIs.
    report["setup_syscall"] = 425 if platform.machine().lower() in ("x86_64", "amd64", "aarch64", "arm64") else None
    if report["setup_syscall"] is None:
        report["environment_errors"].append({"class": "unsupported-syscall-abi"})
    durable_json(out / "environment.json", report)
    return report


def record_command(report, out):
    command = [report["perf"], "record", "--all-cpus", "--clockid", "mono",
               "--timestamp", "--sample-cpu", "-m", str(MMAP_PAGES),
               "-o", str(out / "perf.data")]
    for event, spec in report["events"].items():
        if event in RECORDED and spec["usable"]:
            command += ["-e", event]
            if event.startswith("raw_syscalls:"):
                command += ["--filter", "id == %d" % report["setup_syscall"]]
    return command


@scoped_signals
def record(out, report, actors, duration, popen=subprocess.Popen, sampler_type=ProcSampler,
           on_started=None, control_type=PerfControl, on_sample=None,
           collector_period_ns=50_000_000):
    journal = Journal(out / "observations.jsonl")
    sampler = sampler_type(actors, journal)
    process = None
    control = None
    health = CollectorHealth(collector_period_ns)
    scheduled = time.monotonic_ns()

    def sample():
        nonlocal scheduled
        begin = time.monotonic_ns()
        error, count = None, 0
        try:
            count = sampler.sample() or 0
            if on_sample is not None:
                on_sample()
        except BaseException as exc:
            error = type(exc).__name__ + ": " + str(exc)
            raise
        finally:
            end = time.monotonic_ns()
            health.sample(scheduled, begin, end, count, error)
            # Re-anchor rather than stepping the grid blindly: `on_started`
            # runs the whole proxy creation and settle inside this loop and
            # takes seconds, and a stale schedule would then report that one
            # interruption as several hundred consecutive late samples
            # (ADR-0027).
            scheduled = health.next_schedule(scheduled, end)

    result = {"complete": False, "duration_requested_s": duration, "actors": actors,
              "initial_scheduling_state": "missing", "component_progress": "missing",
              "whole_interval_coverage": "incomplete", "full_a6": "prerequisite-blocked",
              "host_namespace_authentication": "missing-trusted-reference"}
    try:
        journal.put({"kind": "boundary-before", "value": boundary()})
        sample()
        control = control_type()
        command = record_command(report, out) + control.arguments()
        durable_json(out / "command.json", {"argv": command, "before_spawn": clocks()})
        with (out / "record.stdout").open("xb") as stdout, (out / "record.stderr").open("xb") as stderr:
            try:
                with SignalScope(deferred=True) as spawning:
                    process = popen(command, stdout=stdout, stderr=stderr, **control.spawn_options())
                    control.spawned()
                if spawning.received:
                    raise KeyboardInterrupt("signal during perf spawn")
                journal.put({"kind": "perf-spawned-not-armed", "pid": process.pid, "clocks": clocks()})
                result["perf_arming"] = control.exchange("enable", process)
                journal.put({"kind": "perf-armed", **result["perf_arming"]})
                scheduled = time.monotonic_ns()
                if on_started is not None:
                    on_started()
                deadline = time.monotonic() + duration
                while time.monotonic() < deadline:
                    if process.poll() is not None:
                        raise RuntimeError("perf exited before capture deadline")
                    if time.monotonic_ns() >= scheduled:
                        sample()
                    time.sleep(min(max(0, (scheduled - time.monotonic_ns()) / 1e9),
                                   max(0, deadline - time.monotonic())))
                result["perf_disarming"] = control.exchange("disable", process)
                journal.put({"kind": "perf-disarmed", **result["perf_disarming"]})
            finally:
                if process is not None:
                    result["perf_exit"] = stop_owned(process)
                for stream in (stdout, stderr):
                    stream.flush()
                    os.fsync(stream.fileno())
        result["complete"] = ("perf_disarming" in result
                              and perf_finished(result["perf_exit"], out))
    except (OSError, RuntimeError, KeyboardInterrupt, subprocess.TimeoutExpired) as exc:
        result["error"] = type(exc).__name__ + ": " + str(exc)
    finally:
        try:
            scheduled = time.monotonic_ns()
            sample()
            journal.put({"kind": "boundary-after", "value": boundary(),
                         "pending_state": "unchanged-unknown"})
        finally:
            sampler.close()
            journal.close()
            if control is not None:
                control.close()
            with JournalContext(out / "collector-health-source.jsonl") as health_output:
                for row in health.rows:
                    health_output.put(row)
            result["collector_health"] = {"dropped": health.dropped, "failures": health.failures,
                                          "period_ns": health.period_ns}
        if (out / "perf.data").exists():
            with (out / "perf.data").open("r+b") as stream:
                os.fsync(stream.fileno())
        durable_json(out / "capture.json", result)
    return result


def parse_event(line):
    """One perf script record. An identity perf could not resolve stays null.

    A negative PID/TID is perf's explicit "unknown task" marker, never a real
    identity, so it becomes `None` and the row is flagged. Callers that
    attribute a record to an actor must reject a null identity; callers that
    read the trace payload (the scheduler joins read `prev_pid`/`next_pid`,
    which are payload fields) keep working, because the payload is unaffected.
    """
    match = EVENT.match(line)
    if not match:
        raise ValueError("unsupported perf script event line")
    row = match.groupdict()
    row["cpu"] = int(row["cpu"])
    unresolved = False
    for key in ("pid", "tid"):
        value = int(row[key])
        if value < 0:
            row[key], unresolved = None, True
        else:
            row[key] = value
    row["unresolved_identity"] = unresolved
    row["monotonic_ns"] = int(row.pop("sec")) * 1000000000 + int(row.pop("frac").ljust(9, "0"))
    derived = canonical_fields(row["event"], row["fields"])
    if derived is not None:
        row["canonical_fields"] = derived
    return row


def trace_fields(row):
    """The `name=value` text to read a record's payload from.

    For an event a join reads (`DERIVED_ONLY`), the derived text or nothing:
    those renderings lead with a comm or filename the observed process chose,
    and reading the rendering directly lets such a field shadow the declared
    one after it. A rendering this collector cannot derive therefore yields no
    payload, so the record reads as malformed rather than as the bytes it
    supplied. Every other event keeps its verbatim text, which no reader
    parses by name. `intervals.payload` applies the same rule for the offline
    joins.
    """
    derived = row.get("canonical_fields")
    if derived:
        return derived
    return "" if row["event"] in DERIVED_ONLY else row["fields"]


def canonical_fields(event, fields):
    """Declared `name=value` text for a record perf rendered under other names.

    `None` when the record is not one of these events or is rendered in a form
    this function does not recognise. That `None` is deliberate: for an event
    a join reads, `trace_fields` then yields no payload at all and the record
    reads as malformed, which is what an unreadable record must be. Every
    value here is copied from the rendering; none is inferred from another
    field or from the record's absence.

    **No free-form field is carried over, and recognition is structural.** A
    comm or filename is bytes the observed process chooses, and readers take
    the first `name=` match. Carrying one over would let a task named
    `next_pid=9` be read as a switch's target; so would deciding by substring
    whether a record already carries the declared names, and so would leaving
    an already-declared rendering to be read as it stands, since `prev_comm=`
    precedes `prev_pid=`. Both renderings of each event are therefore derived,
    by shape alone, and only the declared numeric fields and the scheduler
    state come through. `prev_state` comes last, and a state containing `=` is
    refused rather than emitted.
    """
    if event == "sched:sched_switch":
        # A comm may contain the separator, so which occurrence divides the
        # two tasks is not decidable by position: taking the first or the last
        # both let a comm shaped like a whole task half forge the other half.
        # Every occurrence is tried and exactly one reading must survive.
        readings = []
        at = fields.find(SCHED_SWITCH_ARROW)
        while at != -1:
            out = SCHED_SWITCH_OUT.match(fields[:at])
            into = SCHED_TASK.match(fields[at + len(SCHED_SWITCH_ARROW):])
            if out is not None and into is not None and "=" not in out["state"]:
                readings.append((out["pid"], out["prio"], into["pid"], into["prio"], out["state"]))
            at = fields.find(SCHED_SWITCH_ARROW, at + 1)
        declared = SCHED_SWITCH_DECLARED.match(fields)
        if declared is not None and "=" not in declared["prev_state"]:
            readings.append((declared["prev_pid"], declared["prev_prio"], declared["next_pid"],
                             declared["next_prio"], declared["prev_state"]))
        if len(readings) != 1:
            return None
        prev_pid, prev_prio, next_pid, next_prio, state = readings[0]
        return ("prev_pid=%s prev_prio=%s next_pid=%s next_prio=%s prev_state=%s"
                % (prev_pid, prev_prio, next_pid, next_prio, state))
    if event == "sched:sched_process_fork":
        forked = SCHED_FORK_PRINTED.match(fields)
        if forked is None:
            return None
        return "parent_pid=%s child_pid=%s" % (forked["parent_pid"], forked["child_pid"])
    if event in ("sched:sched_wakeup", "sched:sched_wakeup_new"):
        woken = SCHED_WAKEUP_PLUGIN.match(fields) or SCHED_WAKEUP_DECLARED.match(fields)
        if woken is None:
            return None
        return ("pid=%s prio=%s target_cpu=%d"
                % (woken["pid"], woken["prio"], int(woken["target_cpu"])))
    # exit and exec are already rendered with their declared names, but each
    # leads with a free-form field, so the same shadowing applies to them.
    if event == "sched:sched_process_exit":
        exited = SCHED_EXIT_PRINTED.match(fields)
        if exited is None:
            return None
        derived = "pid=%s prio=%s" % (exited["pid"], exited["prio"])
        return derived if exited["group_dead"] is None else derived + " group_dead=%s" % exited["group_dead"]
    if event == "sched:sched_process_exec":
        execed = SCHED_EXEC_PRINTED.match(fields)
        if execed is None:
            return None
        return "pid=%s old_pid=%s" % (execed["pid"], execed["old_pid"])
    return None  # an unrecognised rendering: unreadable, never guessed


def decode_events(out, report, run=subprocess.run):
    """Decode perf.data into events.jsonl/setup-attempts.jsonl and the transport
    verdict (decode.json). This is the step every join needs first; `decode`
    adds the CLI's file-based join inputs on top of it."""
    result = {"decode_complete": False, "loss_diagnostics": [], "events": {},
              "parse_errors": 0, "event_count": 0, "raw_dump_samples_observed": False,
              "loss_free_observed": False, "unresolved_identity_records": 0}
    for name, options in (("script", ["--ns", "-F", "comm,pid,tid,cpu,time,event,trace"]),
                          ("dump", ["-D"])):
        with (out / (name + ".stdout")).open("xb") as stdout, (out / (name + ".stderr")).open("xb") as stderr:
            try:
                proc = run([report["perf"], "script", "-i", str(out / "perf.data"), *options],
                           stdout=stdout, stderr=stderr, timeout=120)
                result[name + "_returncode"] = proc.returncode
            except (OSError, subprocess.TimeoutExpired) as exc:
                result[name + "_error"] = str(exc)
            finally:
                for stream in (stdout, stderr):
                    stream.flush()
                    os.fsync(stream.fileno())
    # Never scan decoded sample payloads for diagnostic words. Retain unknown
    # stderr diagnostics as blockers rather than silently accepting new warnings.
    for filename in ("record.stderr", "script.stderr", "dump.stderr", "dump.stdout"):
        path = out / filename
        if not path.exists():
            result["loss_diagnostics"].append({"file": filename, "missing": True})
            continue
        with path.open(errors="replace") as stream:
            for number, line in enumerate(stream, 1):
                if filename == "dump.stdout":
                    header = RAW_RECORD.match(line)
                    kind = (header and (header["bare"] or header["header"]))
                    if kind and kind.upper() == "SAMPLE":
                        result["raw_dump_samples_observed"] = True
                    diagnostic = kind and kind.upper() in ("LOST", "LOST_SAMPLES")
                else:
                    text = line.strip()
                    allowed = STDERR_ALLOWED.get(filename, ())
                    diagnostic = text and not any(rule.fullmatch(text) for rule in allowed)
                if diagnostic:
                    result["loss_diagnostics"].append({"file": filename, "line": number, "text": line.rstrip()})
    counts = collections.Counter()
    with JournalContext(out / "events.jsonl") as events, JournalContext(out / "setup-attempts.jsonl") as attempts:
        with (out / "script.stdout").open(errors="replace") as stream:
            for number, line in enumerate(stream, 1):
                if not line.strip() or line.lstrip().startswith("#"):
                    continue
                try:
                    row = parse_event(line)
                    if row["event"] not in report["events"] or not report["events"][row["event"]]["usable"]:
                        raise ValueError("unselected event")
                except ValueError:
                    result["parse_errors"] += 1
                    continue
                row["source_line"] = number
                events.put(row)
                counts[row["event"]] += 1
                result["unresolved_identity_records"] += bool(row["unresolved_identity"])
                if row["event"].startswith("raw_syscalls:"):
                    # Unpaired raw TID records, including errors/retries. An exit,
                    # task death or fd result never clears a pending notification.
                    attempts.put(row)
    result["events"] = dict(counts)
    result["event_count"] = sum(counts.values())
    result["decode_complete"] = all(result.get(name + "_returncode") == 0 for name in ("script", "dump")) and result["parse_errors"] == 0
    result["loss_free_observed"] = (result["decode_complete"] and result["raw_dump_samples_observed"]
                                    and not result["loss_diagnostics"] and result["event_count"] > 0)
    durable_json(out / "decode.json", result)
    return result


def decode(out, report, run=subprocess.run, join_plan=None, snapshot_paths=(), health_paths=(), request_paths=(), host_reference=None, authenticate=None, rr_sources=(), reference_context=None, creator_observation=None, live_path=None):
    result = decode_events(out, report, run)
    from joins import emit_joins, load_rows
    snapshots = [row for path in snapshot_paths for row in load_rows(path)]
    health = [row for path in health_paths for row in load_rows(path)]
    requests = [row for path in request_paths for row in load_rows(path)]
    if rr_sources:
        if join_plan is None:
            raise ValueError("RR source requires a predeclared attribution plan")
        from rr_source import rr_requests
        for index, (generator, backend, path) in enumerate(rr_sources):
            archive = out / ("rr-source-%d.stdout" % index)
            with archive.open("xb") as stream:
                stream.write(Path(path).read_bytes())
                stream.flush()
                os.fsync(stream.fileno())
            sync_directory(out)
            requests.extend(rr_requests(archive.read_text(encoding="utf-8"), join_plan,
                                        int(generator), int(backend), archive.name))
    live_journal = None
    if live_path is not None:
        from live_journal import read, lifecycle
        try:
            live_journal = [lifecycle(read(live_path, out / "live-journal.bin"))]
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            live_journal = [{"kind": "live-journal-incomplete", "reason": str(exc)}]
        with JournalContext(out / "live-journal.jsonl") as journal:
            for row in live_journal: journal.put(row)
    emit_joins(out, result, join_plan, health=health, snapshots=snapshots, requests=requests,
               host_reference=host_reference, authenticate=authenticate,
               reference_context=reference_context, creator_observation=creator_observation,
               live_journal=live_journal)
    return result


class JournalContext(Journal):
    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()


def permission_class(out):
    text = (out / "record.stderr").read_text(errors="replace") if (out / "record.stderr").exists() else ""
    return "permission" if re.search(r"permission|not permitted|access.*denied|perf_event_paranoid", text, re.I) else "perf-runtime-unavailable"


@scoped_signals
def live_selftest(out, report, duration):
    # The only launcher in this module is this correctness-only fixture.
    fixture = Path(__file__).with_name("selftest_actor.py")
    with (out / "fixture.stdout").open("xb") as stdout, (out / "fixture.stderr").open("xb") as stderr:
        with SignalScope(deferred=True) as spawning:
            child = subprocess.Popen([sys.executable, str(fixture), str(duration)], stdin=subprocess.PIPE,
                                     stdout=stdout, stderr=stderr)
        try:
            if spawning.received:
                raise KeyboardInterrupt("signal during fixture spawn")
            def release():
                # No arming claim: delay is only to make fixture evidence likely.
                # The positive decision below requires actual recorded events.
                time.sleep(0.25)
                child.stdin.write(b"go\n")
                child.stdin.flush()
                child.stdin.close()
            captured = record(out, report, [child.pid, os.getpid()], duration + 1, on_started=release)
            child.wait(timeout=5)
        finally:
            fixture_exit = stop_owned(child, timeout=5)
            if child.stdin and not child.stdin.closed:
                child.stdin.close()
            for stream in (stdout, stderr):
                stream.flush()
                os.fsync(stream.fileno())
    if fixture_exit["forced_kill"] or fixture_exit["interrupted"] or not fixture_exit["reaped"]:
        captured["complete"] = False
    decoded = decode(out, report)
    result = verify_selftest(out, child.pid, child.returncode, captured, decoded)
    durable_json(out / "selftest.json", result)
    return result


def _raw_setup(fields, kind):
    if kind == "raw_syscalls:sys_enter":
        match = re.fullmatch(r"\s*NR\s+(?:425|0x1a9)\s*\(([^)]*)\)\s*", fields, re.I)
        if not match:
            return None
        values = [int(token, 0) for token in re.split(r"\s*,\s*", match[1].strip())]
        return values if len(values) == 6 else None
    match = re.fullmatch(r"\s*NR\s+(?:425|0x1a9)\s*=\s*(-?\d+)\s*", fields, re.I)
    return int(match[1]) if match else None


def normalize_syscall(source, observation):
    """Compare semantics, leaving libc and trace observations untouched.

    Linux raw syscall errors occupy [-4095, -1], not all negative values.
    libc errno is meaningful only on return -1; stale errno on success is
    retained in the fixture but must not turn a success into a failure.
    """
    if source == "libc":
        if not isinstance(observation, dict):
            raise ValueError("missing libc return/errno observation")
        value = observation.get("return")
    elif source == "kernel":
        value = observation
    else:
        raise ValueError("unknown syscall return domain")
    if type(value) is not int or not -(1 << 63) <= value < (1 << 63):
        raise ValueError("invalid signed syscall return")
    if source == "libc" and value == -1:
        errno = observation.get("errno")
        if type(errno) is not int or not 1 <= errno <= 4095:
            raise ValueError("missing or malformed libc failure errno")
        return {"status": "failure", "errno": errno}
    if source == "kernel" and -4095 <= value <= -1:
        return {"status": "failure", "errno": -value}
    return {"status": "success", "return": value}


def verify_selftest(out, pid, code, captured, decoded):
    reasons = []
    comparisons = []
    if not captured["complete"] or not decoded["loss_free_observed"] or code != 0:
        reasons.append("capture-loss-decode-or-fixture-failure")
    try:
        fixture = json.loads((out / "fixture.stdout").read_text())
        tids = set(fixture["tids"])
        cpus = set(fixture["cpus"])
        if len(tids) < 2 or len(cpus) < 2:
            raise ValueError("requires newborn thread and two usable CPUs")
        seen = collections.defaultdict(collections.Counter)
        setup = collections.defaultdict(lambda: {"enter": [], "exit": []})
        switches = collections.defaultdict(set)
        forked = set()
        woken = set()
        with (out / "events.jsonl").open() as stream:
            for line in stream:
                row = json.loads(line)
                name, fields = row["event"], trace_fields(row)
                if row["pid"] == pid and row["tid"] in tids:
                    seen[row["tid"]][name] += 1
                    if name in ("raw_syscalls:sys_enter", "raw_syscalls:sys_exit"):
                        parsed = _raw_setup(fields, name)
                        side = "enter" if name.endswith("sys_enter") else "exit"
                        if parsed is None:
                            reasons.append("invalid-setup-%s:%d" % (side, row["tid"]))
                        else:
                            setup[row["tid"]][side].append((row["monotonic_ns"], parsed))
                if name in ("sched:sched_wakeup", "sched:sched_wakeup_new"):
                    match = re.search(r"\bpid=(\d+)\b", fields)
                    if match:
                        woken.add(int(match[1]))
                if name == "sched:sched_switch":
                    match = re.search(r"\bnext_pid=(\d+)\b", fields)
                    if match and int(match[1]) in tids:
                        switches[int(match[1])].add(row["cpu"])
                if name == "sched:sched_process_fork":
                    parent = re.search(r"\bparent_pid=(\d+)\b", fields)
                    child = re.search(r"\bchild_pid=(\d+)\b", fields)
                    if parent and child and int(parent[1]) in tids:
                        forked.add(int(child[1]))
        for tid in tids:
            if not cpus.issubset(switches[tid]):
                reasons.append("missing-actual-scheduling-migration:%d" % tid)
            for event in ("raw_syscalls:sys_enter", "raw_syscalls:sys_exit", "sched:sched_process_exit"):
                if event not in seen[tid]:
                    reasons.append("missing-%s:%d" % (event, tid))
            if seen[tid]["raw_syscalls:sys_enter"] != 1 or seen[tid]["raw_syscalls:sys_exit"] != 1:
                reasons.append("missing-or-duplicate-setup-pair:%d" % tid)
            elif len(setup[tid]["enter"]) == 1 and len(setup[tid]["exit"]) == 1:
                enter_ns, args = setup[tid]["enter"][0]
                exit_ns, ret = setup[tid]["exit"][0]
                if args != [1, 0, 0, 0, 0, 0]:
                    reasons.append("wrong-setup-arguments:%d" % tid)
                if exit_ns < enter_ns:
                    reasons.append("setup-exit-before-entry:%d" % tid)
                observed = fixture.get("syscalls", {}).get(str(tid))
                comparison = {"tid": tid, "libc_raw": observed, "kernel_raw": ret}
                comparisons.append(comparison)
                try:
                    comparison["libc_semantic"] = normalize_syscall("libc", observed)
                    comparison["kernel_semantic"] = normalize_syscall("kernel", ret)
                except ValueError as exc:
                    comparison["error"] = str(exc)
                    reasons.append("invalid-setup-return:%d" % tid)
                else:
                    if comparison["libc_semantic"] != comparison["kernel_semantic"]:
                        reasons.append("setup-return-mismatch:%d" % tid)
                    elif comparison["kernel_semantic"]["status"] != "failure":
                        # This particular fixture intentionally supplies NULL params.
                        reasons.append("unexpected-setup-success:%d" % tid)
        if not tids.issubset(woken):
            reasons.append("missing-actor-wakeup")
        if not seen[pid]["sched:sched_process_exec"]:
            reasons.append("missing-fixture-exec")
        if not (tids - {pid}).issubset(forked):
            reasons.append("missing-newborn-thread-fork")
    except (OSError, ValueError, KeyError, TypeError) as exc:
        reasons.append("invalid-fixture-evidence:" + str(exc))
    return {"correctness_selftest_passed": not reasons, "reasons": reasons,
            "syscall_comparisons": comparisons,
            "validation_row": False, "full_a6": "prerequisite-blocked"}


@scoped_signals
def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("preflight", "capture", "selftest"))
    parser.add_argument("--output", required=True, type=Path, help="new collector-owned directory")
    parser.add_argument("--duration", type=float, default=3, help="bounded seconds, 0.5..120")
    parser.add_argument("--actor", type=int, action="append", default=[], help="explicit existing actor PID; repeat")
    parser.add_argument("--join-plan", type=Path, help="predeclared measurement interval and exact-lifetime CPU assignments JSON")
    parser.add_argument("--creator-snapshot", type=Path, action="append", default=[], help="existing worker JSONL to archive/join after capture")
    parser.add_argument("--request-source", type=Path, action="append", default=[], help="request interval JSONL with begin_ns, end_ns and declared actor_ids; not a producer")
    parser.add_argument("--health-statements", type=Path, action="append", default=[], help="source-backed interval adapter JSONL, not a health producer")
    parser.add_argument("--rr-source", nargs=3, action="append", default=[],
                        metavar=("GENERATOR", "BACKEND", "STDOUT"),
                        help="actual RR v3 stdout; join all declared component threads")
    parser.add_argument("--host-reference", type=Path, help="authenticated host initial-user-namespace artifact")
    parser.add_argument("--host-reference-key", type=Path, help="trusted verifier key for the host reference")
    parser.add_argument("--reference-context", type=Path, help="collector-retained expected host binding and now_ns")
    parser.add_argument("--creator-observation", type=Path, help="collector-owned ptrace creator transcript")
    parser.add_argument("--live-journal", type=Path, help="proxy worker ZL4LIVE1 committed-prefix journal")
    args = parser.parse_args(["preflight" if a == "--preflight" else a for a in (sys.argv[1:] if argv is None else argv)])
    if not math.isfinite(args.duration) or not 0.5 <= args.duration <= 120:
        parser.error("duration must be finite and within 0.5..120 seconds")
    if any(pid <= 0 for pid in args.actor) or len(set(args.actor)) != len(args.actor):
        parser.error("actor PIDs must be positive and unique")
    if args.mode == "capture" and not args.actor:
        parser.error("capture requires an explicit --actor PID roster")
    if args.mode != "capture" and args.actor:
        parser.error("only capture accepts actor PIDs")
    if (args.request_source or args.rr_source) and not args.join_plan:
        parser.error("--request-source requires --join-plan")
    if args.host_reference_key and not args.host_reference:
        parser.error("--host-reference-key requires --host-reference")
    if args.host_reference and not args.host_reference_key:
        parser.error("--host-reference requires --host-reference-key")
    if args.host_reference and not args.reference_context:
        parser.error("--host-reference requires independently retained --reference-context")
    if args.creator_observation and args.mode != "capture":
        parser.error("--creator-observation is capture-only")
    if args.live_journal and args.mode != "capture":
        parser.error("--live-journal is capture-only")
    if (args.creator_snapshot or args.health_statements or args.request_source or args.rr_source) and args.mode != "capture":
        parser.error("join sources are capture-only")
    join_plan = None
    if args.join_plan:
        if args.mode != "capture":
            parser.error("--join-plan is capture-only")
        from joins import validate_plan
        join_plan = json.loads(args.join_plan.read_text())
        validate_plan(join_plan)
    args.output = args.output.resolve()
    args.output.mkdir(mode=0o700, parents=False, exist_ok=False)
    sync_directory(args.output.parent)
    if join_plan is not None:
        durable_json(args.output / "join-plan.json", join_plan)
    report = environment(args.output)
    if report["environment_errors"]:
        print(json.dumps(report, sort_keys=True))
        return 2
    if args.mode == "selftest":
        result = live_selftest(args.output, report, args.duration)
        print(json.dumps(result, sort_keys=True))
        return 0 if result["correctness_selftest_passed"] else 2
    actors = sorted(set(args.actor + [os.getpid()]))
    captured = record(args.output, report, actors, 0.5 if args.mode == "preflight" else args.duration)
    host_reference = authenticate = reference_context = creator_observation = None
    if args.reference_context:
        try:
            reference_context = json.loads(args.reference_context.read_text(encoding="utf-8"))
            durable_json(args.output / "reference-context.json", reference_context)
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            parser.error("invalid reference context: " + str(exc))
    if args.creator_observation:
        try:
            creator_observation = json.loads(args.creator_observation.read_text(encoding="utf-8"))
            durable_json(args.output / "creator-observation.json", creator_observation)
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            parser.error("invalid creator observation: " + str(exc))
    if args.host_reference:
        from host_reference import HmacSigner, verify
        try:
            artifact = json.loads(args.host_reference.read_text(encoding="utf-8"))
            signer = HmacSigner(args.host_reference_key.read_bytes())
            authenticate = partial(verify, verifier=signer)
            if authenticate(artifact, **reference_context) is None:
                parser.error("host reference authentication or binding failed")
            # Keep the signed input; the creator join independently verifies the
            # artifact and supplied context, never a cached positive reference.
            host_reference = artifact
            durable_json(args.output / "host-reference.json", artifact)
        except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError) as exc:
            parser.error("invalid host reference: " + str(exc))
    decoded = decode(args.output, report, join_plan=join_plan,
                     snapshot_paths=args.creator_snapshot, health_paths=args.health_statements,
                     request_paths=args.request_source, host_reference=host_reference,
                     authenticate=authenticate, rr_sources=args.rr_source,
                     reference_context=reference_context, creator_observation=creator_observation,
                     live_path=args.live_journal)
    result = {"capture_transport_complete": captured["complete"] and decoded["loss_free_observed"],
              "validation_ready": False, "prerequisite_blockers": PREREQUISITES,
              "whole_interval_coverage": "incomplete"}
    if not captured["complete"]:
        result["environment_error"] = permission_class(args.output)
    durable_json(args.output / "result.json", result)
    print(json.dumps(result, sort_keys=True))
    # Preflight checks complete prerequisites, not just perf permission.
    return 0 if result["capture_transport_complete"] and args.mode == "capture" else 2


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(2)
