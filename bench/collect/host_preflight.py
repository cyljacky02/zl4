#!/usr/bin/env python3
"""Read-only capability inventory, NOT capture, qualification or a product gate.

Explicit local opt-in: python3 -B host_preflight.py --output /new/report.json
CI invocation: --github-actions (Debug build dependency only). Never attaches a
trace probe; the sole perf execution is task-clock counting of `true`.
"""
import argparse
import datetime
import gzip
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import platform
import re
import shutil
import struct
import subprocess
import threading
import time
import uuid


CLASSIFICATIONS = frozenset({"available_now", "implementation_missing",
    "qualification_missing", "environment_blocked", "requires_separate_host", "not_tested"})
TEXT_LIMIT = 128 * 1024
HASH_LIMIT = 128 * 1024 * 1024
ENV_KEYS = ("GITHUB_ACTIONS", "GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT", "GITHUB_JOB",
            "GITHUB_SHA", "RUNNER_OS", "RUNNER_ARCH", "RUNNER_ENVIRONMENT", "ImageOS", "ImageVersion")
STATUS_KEYS = ("Uid", "Gid", "CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb",
               "NoNewPrivs", "Seccomp", "Seccomp_filters", "Cpus_allowed", "Cpus_allowed_list")


def error_record(exc):
    return {"ok": False, "error": str(exc), "errno": getattr(exc, "errno", None)}


class Host:
    """All host reads/commands live at this injectable boundary."""
    def read(self, path, limit=TEXT_LIMIT):
        try:
            with open(path, "rb") as stream:
                data = stream.read(limit + 1)
            return {"ok": True, "text": data[:limit].decode("utf-8", "replace"),
                    "truncated": len(data) > limit}
        except OSError as exc:
            return error_record(exc)

    def metadata(self, path):
        try:
            value = os.stat(path)
            return {"ok": True, "device": value.st_dev, "inode": value.st_ino,
                    "mode": value.st_mode, "size": value.st_size, "mtime_ns": value.st_mtime_ns,
                    "readable": os.access(path, os.R_OK), "writable_access_only": os.access(path, os.W_OK)}
        except OSError as exc:
            return error_record(exc)

    def namespace(self, path):
        try:
            fd = os.open(path, os.O_RDONLY)
            try:
                value = os.fstat(fd)
                return {"ok": True, "device": value.st_dev, "inode": value.st_ino,
                        "handle": os.readlink(path)}
            finally:
                os.close(fd)
        except OSError as exc:
            return error_record(exc)

    def listdir(self, path, limit=256):
        try:
            names = []
            with os.scandir(path) as entries:
                for entry in entries:
                    if len(names) == limit:
                        return {"ok": True, "names": sorted(names), "truncated": True}
                    names.append(entry.name)
            return {"ok": True, "names": sorted(names), "truncated": False}
        except OSError as exc:
            return error_record(exc)

    def digest(self, path, compressed=False):
        result = self.metadata(path)
        if not result["ok"]:
            return result
        digest = hashlib.sha256()
        size = 0
        started = time.monotonic()
        try:
            opener = gzip.open if compressed else open
            with opener(path, "rb") as stream:
                while size <= HASH_LIMIT and time.monotonic() - started < 5:
                    block = stream.read(min(1024 * 1024, HASH_LIMIT + 1 - size))
                    if not block:
                        return dict(result, sha256=digest.hexdigest(), hashed_bytes=size,
                                    complete=True, decompressed=compressed)
                    size += len(block)
                    digest.update(block)
            return dict(result, hashed_bytes=size, complete=False,
                        error="hash byte/time bound exceeded; no complete hash claimed")
        except (OSError, EOFError) as exc:
            return dict(result, complete=False, **error_record(exc))

    def notes(self, path):
        # Kernel notes are binary ELF note records, not strings from uname.
        try:
            with open(path, "rb") as stream:
                data = stream.read(TEXT_LIMIT + 1)
            if len(data) > TEXT_LIMIT:
                return {"ok": False, "error": "note byte bound exceeded"}
            return {"ok": True, "sha256": hashlib.sha256(data).hexdigest(),
                    "gnu_build_ids": build_ids(data)}
        except OSError as exc:
            return error_record(exc)

    def affinity(self):
        try:
            return {"ok": True, "cpus": sorted(os.sched_getaffinity(0))}
        except (OSError, AttributeError) as exc:
            return error_record(exc)

    def cpu_count(self):
        return os.cpu_count()

    def uname(self):
        return platform.uname()._asdict()

    def which(self, name):
        return shutil.which(name)

    def command(self, argv, timeout=8):
        # Drain both pipes concurrently while retaining a bounded prefix. No shell,
        # inherited stdin, temp command output, or unbounded communicate buffer.
        result = {"argv": argv, "timeout_seconds": timeout}
        try:
            proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                    stderr=subprocess.PIPE)
        except OSError as exc:
            return dict(result, **error_record(exc))
        buffers = [bytearray(), bytearray()]
        counts = [0, 0]
        def drain(stream, index):
            with stream:
                while True:
                    block = stream.read(4096)
                    if not block:
                        break
                    counts[index] += len(block)
                    buffers[index].extend(block[:max(0, TEXT_LIMIT - len(buffers[index]))])
        threads = [threading.Thread(target=drain, args=(stream, i), daemon=True)
                   for i, stream in enumerate((proc.stdout, proc.stderr))]
        for thread in threads:
            thread.start()
        timed_out = False
        try:
            proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            proc.kill()
            proc.wait()
        for thread in threads:
            thread.join(timeout=1)
        result.update(ok=proc.returncode == 0 and not timed_out and not any(t.is_alive() for t in threads),
                      returncode=proc.returncode, timed_out=timed_out)
        for i, key in enumerate(("stdout", "stderr")):
            result[key] = bytes(buffers[i]).decode("utf-8", "replace")
            result[key + "_truncated"] = counts[i] > TEXT_LIMIT or threads[i].is_alive()
        return result


def build_ids(data):
    ids = []
    # Runtime notes use the running machine's byte order. Try both for portable
    # fixtures; only correctly framed GNU/NT_GNU_BUILD_ID entries are retained.
    for endian in ("<", ">"):
        offset = 0
        while offset + 12 <= len(data):
            namesz, descsz, kind = struct.unpack_from(endian + "III", data, offset)
            offset += 12
            desc = offset + ((namesz + 3) & ~3)
            end = desc + descsz
            if end > len(data):
                break
            if kind == 3 and data[offset:offset + namesz].rstrip(b"\0") == b"GNU":
                value = data[desc:end].hex()
                if value not in ids:
                    ids.append(value)
            offset = desc + ((descsz + 3) & ~3)
    return ids


def unescape_mount(value):
    return re.sub(r"\\([0-7]{3})", lambda match: chr(int(match[1], 8)), value)


def mounts(text):
    result = []
    for line in text.splitlines():
        left, separator, right = line.partition(" - ")
        fields, post = left.split(), right.split()
        if not separator or len(fields) < 6 or len(post) < 3:
            continue
        result.append({"root": unescape_mount(fields[3]), "mountpoint": unescape_mount(fields[4]),
                       "options": fields[5], "type": post[0], "super_options": post[2]})
    return result


def cgroup_inventory(host, membership, mountinfo):
    result = {"mappings": [], "unresolved": [],
              "scope": "visible mount ancestors only; hidden host ancestors are not established"}
    for line in membership.splitlines():
        parts = line.split(":", 2)
        if len(parts) != 3:
            result["unresolved"].append(line)
            continue
        _, controllers, location = parts
        matched = False
        for mount in mounts(mountinfo):
            version = 2 if mount["type"] == "cgroup2" and not controllers else 1
            wanted = set(controllers.split(",")) & {"cpu", "cpuset"}
            if version == 1 and (mount["type"] != "cgroup" or not wanted.intersection(mount["super_options"].split(","))):
                continue
            path, root = PurePosixPath(location), PurePosixPath(mount["root"])
            if not path.is_absolute() or ".." in path.parts or ".." in root.parts:
                continue
            # mountinfo root may expose only a subtree. Membership is either
            # hierarchy-absolute or '/' in a cgroup namespace rooted there.
            namespace_relative = location == "/" and mount["root"] != "/"
            try:
                relative = PurePosixPath(".") if namespace_relative else path.relative_to(root)
            except ValueError:
                continue
            point = PurePosixPath(mount["mountpoint"])
            effective = point / relative
            entry = dict(mount, version=version, membership=location, effective_path=str(effective),
                         namespace_root_mapping=namespace_relative, ancestors=[])
            available_controllers = mount["super_options"].split(",")
            names = ("cpuset.cpus.effective", "cpuset.cpus", "cpu.max") if version == 2 else (
                (("cpuset.effective_cpus", "cpuset.cpus") if "cpuset" in available_controllers else ()) +
                (("cpu.cfs_quota_us", "cpu.cfs_period_us") if "cpu" in available_controllers else ()))
            current = effective
            for _ in range(64):
                entry["ancestors"].append({"path": str(current), "limits": {
                    name: host.read(str(current / name)) for name in names}})
                if current == point:
                    break
                current = current.parent
            else:
                entry["ancestor_limit_exceeded"] = True
            result["mappings"].append(entry)
            matched = True
        if not matched:
            result["unresolved"].append(line)
    return result


def collect(host=None, env=None, run_id=None):
    host = host or Host()
    env = os.environ if env is None else env
    environment = {key: env.get(key) for key in ENV_KEYS}
    commands = {}
    def command(key, argv):
        if host.which(argv[0]):
            commands[key] = host.command(argv)
        else:
            commands[key] = {"ok": False, "argv": argv, "error": "executable not installed"}
        return commands[key]
    command("git_head", ["git", "-C", str(Path(__file__).resolve().parents[2]), "rev-parse", "HEAD"])
    result = {"schema": "zl4-host-preflight", "version": 1,
              "run_id": run_id or uuid.uuid4().hex, "github_run_id": env.get("GITHUB_RUN_ID"),
              "attempt": env.get("GITHUB_RUN_ATTEMPT"), "job": env.get("GITHUB_JOB"),
              "commit": env.get("GITHUB_SHA"),
              "gitHEAD": commands["git_head"].get("stdout", "").strip() if commands["git_head"]["ok"] else None,
              "utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
              "environment": environment, "commands": commands,
              "scope": "read-only diagnostic; no Task 4, capture or probe attach",
              "product_decision": "not-derived", "validation_ready": False}
    uname = host.uname()
    release = uname.get("release", "")
    # Release comes from uname, never from arbitrary caller path input.
    if "/" in release or "\\" in release or release in (".", ".."):
        raise ValueError("unsafe kernel release")
    result["uname"] = uname
    paths = ("/sys/devices/system/cpu/online", "/sys/devices/system/cpu/possible",
             "/proc/cpuinfo", "/proc/self/status", "/proc/self/limits", "/proc/self/cgroup",
             "/proc/self/mountinfo", "/proc/sys/kernel/perf_event_paranoid", "/proc/sys/kernel/kptr_restrict",
             "/proc/sys/kernel/unprivileged_bpf_disabled", "/sys/kernel/security/lockdown",
             "/etc/os-release", "/proc/version", "/proc/version_signature", "/proc/cmdline")
    files = {path: host.read(path) for path in paths}
    result["files"] = files
    status = {}
    for line in files["/proc/self/status"].get("text", "").splitlines():
        key, _, value = line.partition(":")
        if key in STATUS_KEYS:
            status[key] = value.strip()
    result["identity"] = {"status": status, "namespaces": {
        name: host.namespace("/proc/self/ns/" + name) for name in ("user", "pid", "mnt", "net", "cgroup")},
        "host_initial_user_namespace": "not authenticated; self namespace handles prove no host membership"}
    affinity = host.affinity()
    result["cpu"] = {"os_cpu_count": host.cpu_count(), "sched_getaffinity": affinity,
                     "exclusive_assignment": "not established by CPU count or affinity"}
    result["cgroup"] = cgroup_inventory(host, files["/proc/self/cgroup"].get("text", ""),
                                         files["/proc/self/mountinfo"].get("text", ""))
    result["cgroup"]["input_complete"] = all(files[p].get("ok") and not files[p].get("truncated")
        for p in ("/proc/self/cgroup", "/proc/self/mountinfo"))
    trace_mounts = [m for m in mounts(files["/proc/self/mountinfo"].get("text", ""))
                    if m["type"] in ("tracefs", "debugfs")]
    roots = {"/sys/kernel/tracing", "/sys/kernel/debug/tracing"}
    for mount in trace_mounts:
        roots.add(mount["mountpoint"] if mount["type"] == "tracefs" else mount["mountpoint"] + "/tracing")
    trace = {"mounts": [dict(m, access=host.metadata(m["mountpoint"])) for m in trace_mounts],
             "roots": {}, "access_is_not_attach_proof": True}
    for root in sorted(roots)[:16]:
        formats = {}
        for group, events in (("sched", ("sched_switch", "sched_wakeup", "sched_wakeup_new", "sched_process_fork", "sched_process_exec", "sched_process_exit")),
                              ("raw_syscalls", ("sys_enter", "sys_exit")),
                              ("io_uring", ("io_uring_submit_req", "io_uring_complete"))):
            for event in events:
                path = root + "/events/" + group + "/" + event + "/format"
                formats[group + "/" + event] = host.read(path)
        trace["roots"][root] = {"access": host.metadata(root), "event_formats": formats,
                               "controls": {name: host.metadata(root + "/" + name)
                                            for name in ("kprobe_events", "uprobe_events", "kprobe_profile", "trace_clock")},
                               "io_uring_events": host.listdir(root + "/events/io_uring", 64)}
    result["trace"] = trace
    for key, argv in (("capsh", ["capsh", "--print"]), ("perf_version", ["perf", "version"]),
                      ("perf_build_options", ["perf", "version", "--build-options"]),
                      ("perf_task_clock", ["perf", "stat", "-e", "task-clock", "--", "true"]),
                      ("zig", ["zig", "version"]), ("clang", ["clang", "--version"]),
                      ("gcc", ["gcc", "--version"]), ("cc", ["cc", "--version"]),
                      ("dpkg_kernel_packages", ["dpkg-query", "-W", "-f=${binary:Package}\t${Version}\t${db:Status-Abbrev}\n",
                       "linux-image*", "linux-source*", "linux-headers*", "linux-tools*", "linux-cloud-tools*", "linux-*dbgsym*", "linux-*dbg*"])):
        command(key, argv)
    configs = ("/proc/config.gz", "/boot/config-" + release, "/lib/modules/" + release + "/build/.config")
    result["kernel"] = {"configs": {p: {"digest": host.digest(p, p.endswith(".gz")),
        "content": host.read(p) if not p.endswith(".gz") else {"note": "decompressed bytes hashed; archive digest is not source qualification"}} for p in configs},
        "btf": host.digest("/sys/kernel/btf/vmlinux"), "runtime_notes": host.notes("/sys/kernel/notes")}
    modules = host.listdir("/sys/module", 256)
    result["kernel"]["module_listing"] = modules
    result["kernel"]["module_build_ids"] = {name: host.notes("/sys/module/" + name + "/notes/.note.gnu.build-id")
        for name in modules.get("names", [])}
    candidates = ("/boot/vmlinux-" + release, "/boot/vmlinuz-" + release,
                  "/lib/debug/boot/vmlinux-" + release, "/lib/modules/" + release + "/vmlinux",
                  "/lib/modules/" + release + "/build", "/lib/modules/" + release + "/source",
                  "/lib/modules/" + release + "/build/Makefile",
                  "/lib/modules/" + release + "/build/include/generated/utsrelease.h",
                  "/lib/modules/" + release + "/build/include/generated/compile.h")
    result["kernel"]["candidates"] = {p: host.metadata(p) for p in candidates}
    requirements = {}
    def requirement(key, classification, detail):
        assert classification in CLASSIFICATIONS
        requirements[key] = {"classification": classification, "detail": detail}
    requirement("host_inventory", "available_now", "This bounded inventory only; incomplete reads retain errors")
    count = len(affinity["cpus"]) if affinity.get("ok") else None
    requirement("later_contract_four_cpus", "not_tested" if count is None else
                "requires_separate_host" if count < 4 else "qualification_missing",
                "Later contract only, not a selftest failure; affinity does not prove exclusive CPUs")
    perf = commands["perf_task_clock"]
    requirement("perf_task_clock", "available_now" if perf["ok"] else "environment_blocked",
                "Harmless task-clock command only; exact command/status/stderr retained; no trace attach proof")
    formats_available = any(all(f.get("ok") and not f.get("truncated") for f in r["event_formats"].values())
                            for r in trace["roots"].values())
    requirement("trace_format_access", "available_now" if formats_available else "environment_blocked",
                "Observed format readability only, not live attach capability")
    for key in ("kernel_source_accounting_audit", "source_image_recipes", "authenticated_host_reference",
                "exact_binary_live_state_descriptor", "userns_host_authentication"):
        requirement(key, "qualification_missing", "Inventory/hash/release identity does not supply this qualification")
    for key in ("issue84_child_capture_orchestration_ledger", "issue85_cpu_health_joins",
                "issue85_creator_correlation", "issue85_live_userspace_publication"):
        requirement(key, "implementation_missing", "Not implemented by this diagnostic")
    for key in ("actual_probe_attach", "observer_survival", "charged_page_account_release"):
        requirement(key, "not_tested", "Not executed or established; probe attachment forbidden in this diagnostic")
    result["requirements"] = requirements
    return result


def publish(report, output):
    output = Path(output)
    output.parent.mkdir(parents=True, exist_ok=True)
    # Do not turn a second invocation into silent replacement of the first.
    with output.open("x", encoding="utf-8") as stream:
        json.dump(report, stream, indent=2, sort_keys=True)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())
    print("Host preflight run_id=" + report["run_id"] + " artifact=" + str(output))
    print("Read-only diagnostic; validation_ready=false; no product verdict, Task 4 or probe attach.")
    print("Kernel: " + json.dumps(report["uname"], sort_keys=True))
    print("CPU count/affinity (not exclusivity): " + json.dumps(report["cpu"], sort_keys=True))
    print("CI run/attempt/job/commit: " + json.dumps({key: report[key] for key in
          ("github_run_id", "attempt", "job", "commit")}, sort_keys=True))
    print("perf task-clock observation: " + json.dumps(report["commands"]["perf_task_clock"], sort_keys=True))
    for key, value in report["requirements"].items():
        print(key + ": " + value["classification"] + " - " + value["detail"])


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--output", help="explicit local opt-in; fresh JSON output path")
    group.add_argument("--github-actions", action="store_true", help="Debug build dependency only")
    args = parser.parse_args(argv)
    if args.github_actions:
        if os.environ.get("GITHUB_ACTIONS") != "true" or not os.environ.get("RUNNER_TEMP"):
            parser.error("--github-actions requires GITHUB_ACTIONS=true and RUNNER_TEMP")
        output = Path(os.environ["RUNNER_TEMP"]) / "correctness" / "host-preflight.json"
    else:
        output = Path(args.output)
    publish(collect(), output)
    return 0  # Capability gaps are data. Tool exceptions/write failures remain nonzero.


if __name__ == "__main__":
    raise SystemExit(main())
