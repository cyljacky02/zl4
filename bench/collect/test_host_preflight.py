"""Portable injected tests: never execute host inventory, perf or attach probes."""
import contextlib
import io
import json
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch

import host_preflight as hp


class FakeHost:
    def __init__(self, files=None, cpus=(0, 1), installed=(), command_ok=False):
        self.files = files or {}
        self.cpus = cpus
        self.installed = installed
        self.command_ok = command_ok
        self.reads = []
        self.commands = []

    def read(self, path, limit=hp.TEXT_LIMIT):
        self.reads.append(path)
        if path in self.files:
            return {"ok": True, "text": self.files[path], "truncated": False}
        return {"ok": False, "error": "No such file", "errno": 2}

    def metadata(self, path):
        return {"ok": False, "error": "Permission denied", "errno": 13}

    namespace = metadata
    notes = metadata

    def digest(self, path, compressed=False):
        return self.metadata(path)

    def listdir(self, path, limit=256):
        return {"ok": False, "error": "No such directory", "errno": 2}

    def affinity(self):
        return {"ok": True, "cpus": list(self.cpus)}

    def cpu_count(self):
        return 8

    def uname(self):
        return {"system": "Linux", "release": "fixture-release"}

    def which(self, name):
        return "/fixture/" + name if name in self.installed else None

    def command(self, argv, timeout=8):
        self.commands.append(argv)
        return {"ok": self.command_ok, "argv": argv, "returncode": 0 if self.command_ok else 255,
                "stdout": "", "stderr": "" if self.command_ok else "No permission to enable task-clock event.\n"}


class HostPreflightTests(unittest.TestCase):
    def test_absent_tools_files_are_data_not_product_verdict(self):
        report = hp.collect(FakeHost(), {}, "one-run")
        self.assertFalse(report["validation_ready"])
        self.assertEqual(report["product_decision"], "not-derived")
        self.assertEqual(report["requirements"]["perf_task_clock"]["classification"], "environment_blocked")
        self.assertFalse(report["files"]["/proc/self/status"]["ok"])
        self.assertFalse(report["cgroup"]["input_complete"])
        self.assertTrue(all(r["classification"] in hp.CLASSIFICATIONS for r in report["requirements"].values()))

    def test_denied_capabilities_and_perf_error_are_exact_observations(self):
        host = FakeHost({"/proc/self/status": "Uid:\t1001 1001 1001 1001\nCapEff:\t0000000000000000\nSeccomp:\t2\nNoNewPrivs:\t1\n"}, installed=("perf", "capsh"))
        report = hp.collect(host, {})
        self.assertEqual(report["identity"]["status"]["CapEff"], "0000000000000000")
        self.assertEqual(report["identity"]["status"]["Seccomp"], "2")
        self.assertEqual(report["commands"]["perf_task_clock"]["stderr"], "No permission to enable task-clock event.\n")
        self.assertFalse(report["identity"]["namespaces"]["user"]["ok"])
        self.assertEqual(host.commands, [["capsh", "--print"], ["perf", "version"], ["perf", "version", "--build-options"], ["perf", "stat", "-e", "task-clock", "--", "true"]])

    def test_successful_stat_never_establishes_attach_or_qualification(self):
        report = hp.collect(FakeHost(installed=("perf",), command_ok=True), {})
        requirements = report["requirements"]
        self.assertEqual(requirements["perf_task_clock"]["classification"], "available_now")
        for key in ("actual_probe_attach", "observer_survival", "charged_page_account_release"):
            self.assertEqual(requirements[key]["classification"], "not_tested")
        for key in ("source_image_recipes", "authenticated_host_reference", "exact_binary_live_state_descriptor", "userns_host_authentication", "kernel_source_accounting_audit"):
            self.assertEqual(requirements[key]["classification"], "qualification_missing")
        for key in ("issue84_child_capture_orchestration_ledger", "issue85_cpu_health_joins", "issue85_creator_correlation", "issue85_live_userspace_publication"):
            self.assertEqual(requirements[key]["classification"], "implementation_missing")

    def test_four_cpu_requirement_is_later_contract_not_selftest(self):
        for cpus, expected in (((1, 3), "requires_separate_host"), ((1, 3, 5, 7), "qualification_missing")):
            report = hp.collect(FakeHost(cpus=cpus), {})
            value = report["requirements"]["later_contract_four_cpus"]
            self.assertEqual(value["classification"], expected)
            self.assertIn("not a selftest failure", value["detail"])
            self.assertFalse(report["validation_ready"])

    def test_malformed_mountinfo_line_is_ignored(self):
        result = hp.mounts("malformed mountinfo line\n31 25 0:29 / /cg rw - cgroup2 cgroup rw\n")
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["mountpoint"], "/cg")

    def test_cgroup_v2_subtree_mount_and_ancestor_limits(self):
        host = FakeHost({"/cg/job/child/cpu.max": "max 100000", "/cg/job/cpu.max": "200000 100000"})
        result = hp.cgroup_inventory(host, "0::/tenant/job/child\n", "31 25 0:29 /tenant /cg rw - cgroup2 cgroup rw\n")
        mapping = result["mappings"][0]
        self.assertEqual(mapping["effective_path"], "/cg/job/child")
        self.assertEqual([a["path"] for a in mapping["ancestors"]], ["/cg/job/child", "/cg/job", "/cg"])
        self.assertEqual(mapping["ancestors"][1]["limits"]["cpu.max"]["text"], "200000 100000")
        self.assertNotIn("/sys/fs/cgroup/cpu.max", host.reads)

    def test_cgroup_namespace_root_mapping_and_escaped_mount(self):
        result = hp.cgroup_inventory(FakeHost(), "0::/", r"31 25 0:29 /tenant /cg\040space rw - cgroup2 cgroup rw")
        mapping = result["mappings"][0]
        self.assertEqual(mapping["effective_path"], "/cg space")
        self.assertTrue(mapping["namespace_root_mapping"])
        self.assertEqual(len(mapping["ancestors"]), 1)
        self.assertIn("hidden host ancestors", result["scope"])

    def test_cgroup_v1_split_controllers(self):
        result = hp.cgroup_inventory(FakeHost(), "2:cpu,cpuacct:/team/a\n3:cpuset:/team/b", "1 0 0:1 /team /quota rw - cgroup cgroup rw,cpu,cpuacct\n2 0 0:2 /team /placement rw - cgroup cgroup rw,cpuset")
        self.assertEqual([m["effective_path"] for m in result["mappings"]], ["/quota/a", "/placement/b"])
        self.assertIn("cpu.cfs_quota_us", result["mappings"][0]["ancestors"][0]["limits"])
        self.assertIn("cpuset.effective_cpus", result["mappings"][1]["ancestors"][0]["limits"])

    def test_cgroup_v1_combined_cpu_cpuset_keeps_both_limits(self):
        result = hp.cgroup_inventory(FakeHost(), "2:cpu,cpuset:/a", "1 0 0:1 / /combined rw - cgroup cgroup rw,cpu,cpuset")
        limits = result["mappings"][0]["ancestors"][0]["limits"]
        self.assertIn("cpu.cfs_quota_us", limits)
        self.assertIn("cpuset.effective_cpus", limits)

    def test_command_capture_bounds_and_timeout_with_injected_process(self):
        class Process:
            returncode = -9
            def __init__(self):
                self.stdout = io.BytesIO(b"a" * 40)
                self.stderr = io.BytesIO(b"Permission denied\n")
                self.killed = False
            def wait(self, timeout=None):
                if timeout is not None:
                    raise hp.subprocess.TimeoutExpired("perf", timeout)
                return self.returncode
            def kill(self):
                self.killed = True
        process = Process()
        with patch.object(hp.subprocess, "Popen", return_value=process) as spawn, patch.object(hp, "TEXT_LIMIT", 20):
            result = hp.Host().command(["perf", "version"], timeout=1)
        self.assertTrue(process.killed)
        self.assertFalse(result["ok"])
        self.assertTrue(result["timed_out"])
        self.assertEqual(result["stdout"], "a" * 20)
        self.assertTrue(result["stdout_truncated"])
        self.assertEqual(result["stderr"], "Permission denied\n")
        self.assertNotIn("shell", spawn.call_args.kwargs)

    def test_unmappable_cgroup_is_not_invented_root(self):
        for location in ("/elsewhere/a", "/../outside"):
            result = hp.cgroup_inventory(FakeHost(), "0::" + location, "1 0 0:1 /tenant /cg rw - cgroup2 cgroup rw")
            self.assertEqual(result["mappings"], [])
            self.assertEqual(result["unresolved"], ["0::" + location])

    def test_trace_format_readability_is_not_attach_proof(self):
        class Formats(FakeHost):
            def read(self, path, limit=hp.TEXT_LIMIT):
                if path.endswith("/format"):
                    return {"ok": True, "text": "name: fixture\n", "truncated": False}
                return super().read(path, limit)
        report = hp.collect(Formats(), {})
        self.assertEqual(report["requirements"]["trace_format_access"]["classification"], "available_now")
        self.assertEqual(report["requirements"]["actual_probe_attach"]["classification"], "not_tested")

    def test_artifact_and_summary_share_one_run_and_allowlisted_environment(self):
        env = {"GITHUB_RUN_ID": "123", "GITHUB_RUN_ATTEMPT": "2", "GITHUB_JOB": "test", "GITHUB_SHA": "abc", "SECRET_TOKEN": "never-copy"}
        report = hp.collect(FakeHost(), env, "single-id")
        with tempfile.TemporaryDirectory() as directory, contextlib.redirect_stdout(io.StringIO()) as output:
            path = Path(directory) / "correctness" / "host-preflight.json"
            hp.publish(report, path)
            saved = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(saved["run_id"], "single-id")
            self.assertEqual(saved["github_run_id"], "123")
            self.assertEqual(saved["attempt"], "2")
            self.assertIn("run_id=single-id", output.getvalue())
            self.assertNotIn("never-copy", json.dumps(saved))
            self.assertNotIn("SECRET_TOKEN", json.dumps(saved))
            with self.assertRaises(FileExistsError):
                hp.publish(report, path)

    def test_tool_bug_is_not_swallowed_as_capability_failure(self):
        class Broken(FakeHost):
            def read(self, path, limit=hp.TEXT_LIMIT):
                raise RuntimeError("implementation bug")
        with self.assertRaisesRegex(RuntimeError, "implementation bug"):
            hp.collect(Broken(), {})

    def test_cli_requires_explicit_opt_in(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as caught:
            hp.main([])
        self.assertEqual(caught.exception.code, 2)
        with patch.dict(hp.os.environ, {}, clear=True), contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            hp.main(["--github-actions"])

    def test_ci_output_path_and_capability_gaps_return_zero(self):
        report = hp.collect(FakeHost(), {}, "ci-run")
        with tempfile.TemporaryDirectory() as directory, patch.dict(hp.os.environ, {"GITHUB_ACTIONS": "true", "RUNNER_TEMP": directory}, clear=True), patch.object(hp, "collect", return_value=report), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(hp.main(["--github-actions"]), 0)
            self.assertTrue((Path(directory) / "correctness" / "host-preflight.json").is_file())

    def test_runtime_gnu_build_id_binary_framing(self):
        data = struct.pack("<III", 4, 5, 3) + b"GNU\0" + b"12345\0\0\0"
        self.assertEqual(hp.build_ids(data), [b"12345".hex()])
        self.assertEqual(hp.build_ids(b"truncated"), [])

    def test_read_and_hash_bounds_on_fixture_files(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "fixture"
            path.write_bytes(b"abcdef")
            host = hp.Host()
            self.assertEqual(host.read(path, 3), {"ok": True, "text": "abc", "truncated": True})
            self.assertTrue(host.digest(path)["complete"])
            with patch.object(hp, "HASH_LIMIT", 3):
                result = host.digest(path)
            self.assertFalse(result["complete"])
            self.assertNotIn("sha256", result)


if __name__ == "__main__":
    unittest.main()
