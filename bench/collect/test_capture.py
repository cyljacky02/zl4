"""Portable injected fixtures: these are NOT a privileged live perf selftest."""
import json
from pathlib import Path
import signal
import subprocess
import tempfile
import unittest
from unittest import mock

import capture
import intervals
from test_intervals import rendering


def stat(tid, start=123, cpu=7, comm="a tricky ) name"):
    fields = ["S"] + ["0"] * 36
    fields[19] = str(start)
    fields[36] = str(cpu)
    return "%d (%s) %s" % (tid, comm, " ".join(fields))


def event(name="sched:sched_switch", tid=11, cpu=2, fields="prev_pid=0 prev_state=R next_pid=11",
          verbatim=False):
    """One `perf script` line.

    A shorthand payload is expanded into the rendering perf actually prints,
    unless the caller is exercising a rendering of its own.
    """
    if not verbatim:
        fields = rendering(name, fields)
    return " fixture 11/%d [%03d] 123.000000007: %s: %s\n" % (tid, cpu, name, fields)


class FakePerf:
    def __init__(self, code=0, alive=True, timeout=False):
        self.pid = 900
        self.code = code
        self.alive = alive
        self.timeout = timeout
        self.signals = []
        self.killed = False

    def poll(self):
        return None if self.alive else self.code

    def send_signal(self, value):
        self.signals.append(value)
        if not self.timeout:
            self.alive = False

    def wait(self, timeout):
        if self.timeout and not self.killed:
            raise subprocess.TimeoutExpired("perf", timeout)
        self.alive = False
        return -9 if self.killed else self.code

    def kill(self):
        self.killed = True


class FakeControl:
    instances = []

    def __init__(self):
        self.commands = []
        self.closed = False
        self.instances.append(self)

    def arguments(self):
        return ["--delay=-1", "--control=fd:fixture"]

    def spawn_options(self):
        return {}

    def spawned(self):
        pass

    def exchange(self, command, process):
        self.commands.append(command)
        return {"command": command, "begin_ns": 1, "acknowledged_ns": 2, "reply": "ack"}

    def close(self):
        self.closed = True


class NullSampler:
    instances = []

    def __init__(self, actors, journal):
        self.actors, self.journal = actors, journal
        self.closed = False
        self.instances.append(self)

    def sample(self):
        self.journal.put({"kind": "fixture-observation"})

    def close(self):
        self.closed = True


class CaptureTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.out = Path(self.temp.name)
        self.report = {"perf": "/fixture/perf", "setup_syscall": 425,
                       "events": {name: {"usable": True} for name in capture.REQUIRED}}

    def run_record(self, perf=None, on_started=None, popen=None, notices=""):
        perf = perf or FakePerf()
        def spawn(argv, stdout, stderr):
            (self.out / "perf.data").write_bytes(b"synthetic perf")
            stderr.write(notices.encode())
            return perf
        with mock.patch.object(capture, "boundary", return_value={"fixture": True}):
            result = capture.record(self.out, self.report, [11], 0.001,
                                    popen=popen or spawn, sampler_type=NullSampler,
                                    on_started=on_started, control_type=FakeControl)
        self.assertTrue(NullSampler.instances[-1].closed)
        return result

    def run_decode(self, text=None, dump="PERF_RECORD_SAMPLE\n", stderr="", code=0,
                   record_stderr="", dump_stderr=""):
        # The two `perf script` runs have separate stderr, and separate
        # allowlists: the raw dump is run without `-F`, so it has none.
        (self.out / "record.stderr").write_text(record_stderr)
        def run(argv, stdout, stderr, timeout):
            is_dump = "-D" in argv
            stdout.write((dump if is_dump else (event() if text is None else text)).encode())
            stderr.write((self.decode_dump_stderr if is_dump else self.decode_stderr).encode())
            return subprocess.CompletedProcess(argv, code)
        self.decode_stderr, self.decode_dump_stderr = stderr, dump_stderr
        return capture.decode(self.out, self.report, run=run)

    def test_exact_nanoseconds_and_raw_fields(self):
        row = capture.parse_event(event(fields="prev_pid=0 prev_state=R next_pid=11", verbatim=True))
        self.assertEqual(row["monotonic_ns"], 123000000007)
        self.assertEqual(row["cpu"], 2)
        self.assertEqual(row["tid"], 11)
        self.assertEqual(row["fields"], "prev_pid=0 prev_state=R next_pid=11")

    def test_short_fraction_and_wide_identity(self):
        row = capture.parse_event("x 400000/400001 [1024] 42.1: raw_syscalls:sys_exit: NR 425 = -1\n")
        self.assertEqual(row["monotonic_ns"], 42100000000)
        self.assertEqual(row["tid"], 400001)

    def test_malformed_event_rejected(self):
        for text in ("", "garbage", event().replace("123.000000007", "123.0000000007")):
            with self.subTest(text=text), self.assertRaises(ValueError):
                capture.parse_event(text)

    def test_format_array_fields(self):
        self.assertEqual(capture.format_fields("field:unsigned long args[6]; offset:8;\nfield:int id;"), {"id", "args"})

    def test_stat_complex_comm(self):
        self.assertEqual(capture.stat_identity(stat(11), 11), {"start_ticks": 123, "last_processor": 7})

    def test_stat_identity_and_short_input_rejected(self):
        for text in (stat(12), "11 (x) S", "11 broken"):
            with self.subTest(text=text), self.assertRaises(ValueError):
                capture.stat_identity(text, 11)

    def test_all_cpu_command_never_filters_to_actor_or_assignment(self):
        argv = capture.record_command(self.report, self.out)
        self.assertIn("--all-cpus", argv)
        self.assertEqual(argv[argv.index("--clockid") + 1], "mono")
        self.assertNotIn("-p", argv)
        self.assertNotIn("-C", argv)
        self.assertNotIn("--", argv)  # no launched target command
        self.assertEqual(argv.count("--filter"), 2)

    def test_only_events_a_join_consumes_are_recorded(self):
        """Probed for provenance, recorded only if something reads them.

        On run 7 the two io_uring tracepoints were 775,000 of 1,637,399
        decoded events while `perf record` lost 11.50% of its samples, and no
        join reads either one. The host's capability is still recorded in
        `environment.json`; the ring is not spent on it.
        """
        for event in capture.OPTIONAL:
            self.report["events"][event] = {"usable": True}
        argv = capture.record_command(self.report, self.out)
        for event in capture.OPTIONAL:
            self.assertNotIn(event, argv)
        for event in capture.REQUIRED:
            self.assertIn(event, argv)
        self.report["events"]["sched:sched_switch"] = {"usable": False}
        self.assertNotIn("sched:sched_switch", capture.record_command(self.report, self.out))

    def test_the_per_cpu_ring_depth_is_named_and_passed(self):
        argv = capture.record_command(self.report, self.out)
        self.assertEqual(argv[argv.index("-m") + 1], str(capture.MMAP_PAGES))
        self.assertGreater(capture.MMAP_PAGES, 1024)

    def test_preflight_environment_separate_from_prerequisites(self):
        report = capture.environment(self.out, which=lambda _: None, system=lambda: "Windows", trace_roots=[])
        classes = {e["class"] for e in report["environment_errors"]}
        self.assertIn("tool-unavailable", classes)
        self.assertIn("platform-unavailable", classes)
        self.assertEqual(report["prerequisite_blockers"], capture.PREREQUISITES)
        self.assertFalse(report["validation_ready"])

    def test_runtime_format_missing_fields_is_unusable(self):
        root = self.out / "trace"
        for name in capture.REQUIRED:
            folder = root.joinpath(*name.split(":"))
            folder.mkdir(parents=True)
            (folder / "id").write_text("123")
            (folder / "format").write_text("field:int id; offset:0;")
        report = capture.environment(self.out, which=lambda _: None, system=lambda: "Linux", trace_roots=[root])
        self.assertFalse(report["events"]["sched:sched_switch"]["usable"])
        self.assertIn("prev_pid", report["events"]["sched:sched_switch"]["missing_fields"])
        self.assertEqual(report["events"]["sched:sched_switch"]["id"], 123)

    def test_permission_classification(self):
        (self.out / "record.stderr").write_text("Operation not permitted; perf_event_paranoid")
        self.assertEqual(capture.permission_class(self.out), "permission")

    def test_owned_perf_shutdown_and_boundaries(self):
        perf = FakePerf()
        result = self.run_record(perf)
        self.assertTrue(result["complete"])
        self.assertEqual(perf.signals, [signal.SIGINT])
        rows = [json.loads(s) for s in (self.out / "observations.jsonl").read_text().splitlines()]
        self.assertEqual(rows[0]["kind"], "boundary-before")
        self.assertEqual(rows[-1]["kind"], "boundary-after")
        self.assertEqual(rows[-1]["pending_state"], "unchanged-unknown")
        self.assertEqual(result["whole_interval_coverage"], "incomplete")
        self.assertEqual(result["full_a6"], "prerequisite-blocked")

    def test_measurement_callback_follows_perf_arming_acknowledgement(self):
        observed = []
        result = self.run_record(on_started=lambda: observed.extend(FakeControl.instances[-1].commands))
        self.assertEqual(observed, ["enable"])
        self.assertEqual(FakeControl.instances[-1].commands, ["enable", "disable"])
        self.assertTrue(FakeControl.instances[-1].closed)
        self.assertEqual(result["perf_arming"]["reply"], "ack")
        rows = [json.loads(line) for line in (self.out / "collector-health-source.jsonl").read_text().splitlines()]
        self.assertGreaterEqual(len(rows), 2)
        self.assertTrue(all(row["end_ns"] >= row["begin_ns"] for row in rows))

    def test_a_stalled_on_started_does_not_leave_every_later_sample_late(self):
        """`on_started` runs the whole proxy creation and settle inside
        `record`, so the schedule is stale by seconds when the loop resumes.
        Stepping it by one period per sample reported that one interruption as
        hundreds of late samples; it is re-anchored to the sample that just
        ended, and the interruption itself still reads late exactly once
        (ADR-0027)."""
        import time
        started = time.monotonic_ns()
        result = self.run_record(on_started=lambda: time.sleep(0.3))
        self.assertTrue(result["complete"])
        rows = [json.loads(line) for line in
                (self.out / "collector-health-source.jsonl").read_text().splitlines()]
        self.assertGreaterEqual(len(rows), 3)
        late = [row for row in rows if row["end_ns"] > row["deadline_ns"]]
        # At most the one sample whose slot the stall actually blew, and never
        # a tail of them: the schedule is never left behind the clock.
        self.assertLessEqual(len(late), 1)
        self.assertTrue(all(row["scheduled_ns"] >= started for row in rows))

    def test_perf_early_exit_is_not_complete(self):
        result = self.run_record(FakePerf(alive=False))
        self.assertFalse(result["complete"])
        self.assertIn("before capture deadline", result["error"])

    def test_interruption_stops_owned_perf_and_retains_artifacts(self):
        perf = FakePerf()
        def interrupt():
            raise KeyboardInterrupt()
        result = self.run_record(perf, on_started=interrupt)
        self.assertFalse(result["complete"])
        self.assertEqual(perf.signals, [signal.SIGINT])
        self.assertTrue((self.out / "capture.json").exists())

    def test_spawn_failure_still_writes_final_boundary(self):
        def fail(*args, **kwargs):
            raise PermissionError("fixture denied")
        result = self.run_record(popen=fail)
        self.assertFalse(result["complete"])
        self.assertIn("PermissionError", result["error"])
        self.assertTrue((self.out / "capture.json").exists())

    def test_timeout_kill_is_incomplete(self):
        perf = FakePerf(timeout=True)
        result = self.run_record(perf)
        self.assertFalse(result["complete"])
        self.assertTrue(perf.killed)
        self.assertTrue(result["perf_exit"]["forced_kill"])

    def test_stop_does_not_signal_exited_child(self):
        perf = FakePerf(alive=False)
        capture.stop_owned(perf)
        self.assertEqual(perf.signals, [])

    def test_decode_retains_fork_exit_reuse_and_raw_setup(self):
        text = event("sched:sched_process_fork", fields="parent_pid=11 child_pid=12")
        text += event("raw_syscalls:sys_enter", tid=12, fields="NR 425 (1, 0)")
        text += event("sched:sched_process_exit", tid=12, fields="pid=12")
        text += event("raw_syscalls:sys_exit", tid=12, fields="NR 425 = -14")
        text += event("sched:sched_process_fork", fields="parent_pid=11 child_pid=12")
        result = self.run_decode(text=text)
        self.assertTrue(result["loss_free_observed"])
        self.assertEqual(result["event_count"], 5)
        attempts = [json.loads(s) for s in (self.out / "setup-attempts.jsonl").read_text().splitlines()]
        self.assertEqual(len(attempts), 2)
        self.assertEqual(attempts[1]["fields"], "NR 425 = -14")
        self.assertEqual(attempts[0]["tid"], 12)

    def test_lost_records_reject_positive_transport(self):
        result = self.run_decode(dump="PERF_RECORD_LOST 0x123: lost 9\n")
        self.assertFalse(result["loss_free_observed"])
        self.assertTrue(result["loss_diagnostics"])

    def test_lost_samples_rejected(self):
        self.assertFalse(self.run_decode(dump="PERF_RECORD_LOST_SAMPLES 2\n")["loss_free_observed"])

    def test_loss_warning_in_stderr_rejected(self):
        self.assertFalse(self.run_decode(stderr="lost 3 chunks\n")["loss_free_observed"])

    def test_malformed_decode_line_is_not_ignored(self):
        result = self.run_decode(text=event() + "unparsed record\n")
        self.assertFalse(result["loss_free_observed"])
        self.assertEqual(result["parse_errors"], 1)

    def test_empty_successful_script_not_positive(self):
        self.assertFalse(self.run_decode(text="")["loss_free_observed"])

    # The records below are copied verbatim from a real `perf script` decode on
    # ubuntu-24.04 / 6.17.0-1022-azure (GitHub Actions run 34860018882), where
    # libtraceevent's plugin_sched_switch.so was loaded. Every one of them was
    # unreadable to the joins before this rendering was recognised.
    def test_plugin_rendered_scheduler_records_carry_the_declared_names(self):
        for name, fields, expected in (
                ("sched:sched_switch", "perf:2615 [120] R ==> migration/0:18 [0]",
                 {"prev_pid": 2615, "next_pid": 18, "prev_prio": 120, "next_prio": 0}),
                ("sched:sched_switch",
                 "zl4-perf-fixt:2619 [120] X ==> zl4-perf-fixt:2613 [120]",
                 {"prev_pid": 2619, "next_pid": 2613}),
                ("sched:sched_wakeup", "python3:2609 [120] CPU:000",
                 {"pid": 2609, "prio": 120, "target_cpu": 0}),
                ("sched:sched_wakeup_new", "zl4-perf-fixt:2619 [120] CPU:001",
                 {"pid": 2619, "target_cpu": 1}),
                ("sched:sched_process_fork",
                 "comm=zl4-perf-fixt pid=2613 child_comm=zl4-perf-fixt child_pid=2619",
                 {"parent_pid": 2613, "child_pid": 2619})):
            with self.subTest(name=name, fields=fields):
                row = capture.parse_event(event(name=name, fields=fields))
                self.assertEqual(row["fields"], fields)  # retained verbatim
                for key, value in expected.items():
                    self.assertEqual(intervals.field(row, key), value)

    def test_a_free_form_field_cannot_impersonate_a_declared_one(self):
        # A comm or filename is bytes the observed process chooses and readers
        # take the first `name=` match. Carrying one into the derived text
        # would let a task named `next_pid=9` be read as a switch's target;
        # so would deciding by substring whether a record already carries the
        # declared names, because that comm suppresses the derivation and is
        # then read from the verbatim rendering instead.
        for name, fields, expected in (
                ("sched:sched_switch", "next_pid=9:3 [120] R ==> real:7 [120]",
                 {"prev_pid": 3, "next_pid": 7}),
                ("sched:sched_switch", "prev_pid=9:3 [120] R ==> next_pid=8:7 [120]",
                 {"prev_pid": 3, "next_pid": 7}),
                ("sched:sched_switch", "prev_state=D:3 [120] R ==> real:7 [120]",
                 {"prev_pid": 3, "next_pid": 7}),
                ("sched:sched_wakeup", "pid=7:2609 [120] CPU:000",
                 {"pid": 2609, "target_cpu": 0}),
                ("sched:sched_wakeup", "target_cpu=9:2609 [120] CPU:000",
                 {"pid": 2609, "target_cpu": 0}),
                ("sched:sched_process_fork",
                 "comm=parent_pid=1 pid=2613 child_comm=child_pid=5 child_pid=99",
                 {"parent_pid": 2613, "child_pid": 99}),
                ("sched:sched_process_exit", "comm=pid=7 pid=2467 prio=120 group_dead=false",
                 {"pid": 2467}),
                ("sched:sched_process_exec", "filename=/x/old_pid=9 pid=2613 old_pid=2613",
                 {"pid": 2613, "old_pid": 2613}),
                # The declared rendering, i.e. any host without the plugin:
                # the free-form field precedes the real one there too.
                ("sched:sched_switch",
                 "prev_comm=prev_pid=7 x prev_pid=100 prev_prio=120 prev_state=R ==> "
                 "next_comm=next_pid=9 next_pid=200 next_prio=120",
                 {"prev_pid": 100, "next_pid": 200}),
                ("sched:sched_wakeup", "comm=pid=9 pid=4 prio=120 target_cpu=3",
                 {"pid": 4, "target_cpu": 3})):
            with self.subTest(fields=fields):
                row = capture.parse_event(event(name=name, fields=fields, verbatim=True))
                for key, value in expected.items():
                    self.assertEqual(intervals.field(row, key), value)
                for free_form in ("comm=", "filename="):
                    self.assertNotIn(free_form, row["canonical_fields"])
                self.assertEqual(row["fields"], fields)  # retained verbatim

    def test_version_specific_fields_are_optional_not_required(self):
        # `group_dead=` only appears in recent exit formats and `success=` only
        # in old wakeup ones. Requiring either made the record underivable on
        # every other kernel -- and for the lifetime barriers a missing field
        # reads as "no barrier", so that failure was favourable, not closed.
        for name, fields, expected in (
                ("sched:sched_process_exit", "comm=victim pid=11 prio=120", {"pid": 11}),
                ("sched:sched_process_exit", "comm=victim pid=11 prio=120 group_dead=false",
                 {"pid": 11}),
                ("sched:sched_wakeup", "comm=x pid=4 prio=120 success=1 target_cpu=3",
                 {"pid": 4, "target_cpu": 3}),
                ("sched:sched_wakeup", "comm=x pid=4 prio=120 target_cpu=3",
                 {"pid": 4, "target_cpu": 3}),
                # The sched plugin prints `success=` too when the running
                # kernel's format still declares it.
                ("sched:sched_wakeup", "woken:2 [120] success=1 CPU:001",
                 {"pid": 2, "target_cpu": 1}),
                # A SCHED_DEADLINE task's priority is -1, printed with %d.
                ("sched:sched_switch", "prev:1 [-1] R ==> next:2 [120]",
                 {"prev_pid": 1, "next_pid": 2}),
                ("sched:sched_wakeup", "comm=a pid=3 prio=-1 target_cpu=1",
                 {"pid": 3, "target_cpu": 1}),
                ("sched:sched_process_exit", "comm=a pid=3 prio=-1", {"pid": 3})):
            with self.subTest(fields=fields):
                row = capture.parse_event(event(name=name, fields=fields, verbatim=True))
                self.assertIsNotNone(row.get("canonical_fields"))
                for key, value in expected.items():
                    self.assertEqual(intervals.field(row, key), value)

    def test_a_rendering_we_cannot_derive_yields_no_payload_at_all(self):
        # For the events a join reads there is no fallback: an unrecognised
        # rendering must cost the row, not be parsed out of whatever bytes it
        # happens to contain.
        row = capture.parse_event(event(name="sched:sched_process_exit",
                                        fields="comm=pid=9 pid=1 unexpected=1", verbatim=True))
        self.assertEqual(capture.trace_fields(row), "")
        self.assertEqual(intervals.payload(row), "")
        self.assertIsNone(intervals.field(row, "pid"))
        # An event no join reads keeps its verbatim text.
        raw = capture.parse_event(event(name="raw_syscalls:sys_exit", fields="NR 425 = -14",
                                        verbatim=True))
        self.assertEqual(capture.trace_fields(raw), "NR 425 = -14")

    def test_a_scheduler_state_carrying_an_assignment_is_refused(self):
        row = capture.parse_event(event(fields="a:3 [120] prev_state=D ==> real:7 [120]"))
        self.assertIsNone(row.get("canonical_fields"))
        self.assertIsNone(intervals.field(row, "next_pid"))

    def test_comm_containing_the_switch_arrow_splits_on_the_separator(self):
        # Only one occurrence yields a reading here: the other leaves a left
        # half with no `comm:pid [prio] state` shape at all.
        row = capture.parse_event(event(fields="a ==> b:7 [120] R ==> next:9 [120]"))
        self.assertEqual(intervals.field(row, "prev_pid"), 7)
        self.assertEqual(intervals.field(row, "next_pid"), 9)

    def test_a_switch_with_two_possible_readings_is_refused(self):
        # A comm shaped like a whole task half makes the separator ambiguous,
        # and both readings are structurally valid. Reading either way would
        # let a task name itself to record a different thread switching out,
        # in a different state; the record is genuinely unreadable and is
        # refused, so the switch chain reports it rather than believing it.
        for fields in ("victim:100 [120] R ==> a:1 [2] R ==> b:4242 [120]",
                       "victim:100 [120] R ==> q:5 [9] W ==> z:2 [120]"):
            with self.subTest(fields=fields):
                self.assertLessEqual(len("a:1 [2] R ==> b"), 15)  # fits TASK_COMM_LEN
                row = capture.parse_event(event(fields=fields))
                self.assertIsNone(row.get("canonical_fields"))
                self.assertIsNone(intervals.field(row, "prev_pid"))
                self.assertIsNone(intervals.field(row, "next_pid"))

    def test_a_declared_rendering_is_derived_too_not_read_as_it_stands(self):
        # Without the plugin loaded perf prints the declared names itself --
        # but behind `prev_comm=`, so reading the rendering as it stands put
        # the free-form field in front of the real one. Both renderings are
        # derived, to the same values.
        for name, fields, expected in (
                ("sched:sched_switch",
                 "prev_comm=a prev_pid=4 prev_prio=120 prev_state=R ==> "
                 "next_comm=b next_pid=5 next_prio=120", {"prev_pid": 4, "next_pid": 5}),
                ("sched:sched_wakeup", "comm=x pid=4 prio=120 target_cpu=3",
                 {"pid": 4, "target_cpu": 3}),
                ("sched:sched_process_fork", "comm=a pid=4 child_comm=b child_pid=5",
                 {"parent_pid": 4, "child_pid": 5})):
            with self.subTest(name=name):
                row = capture.parse_event(event(name=name, fields=fields, verbatim=True))
                self.assertEqual(row["fields"], fields)  # retained verbatim
                for key, value in expected.items():
                    self.assertEqual(intervals.field(row, key), value)

    def test_both_modules_agree_on_which_events_are_derived_only(self):
        # The two modules deliberately do not import each other, so the tuple
        # is duplicated. Drift would be silent and would re-open the whole
        # class: an event in one copy but not the other gets no derived text
        # from the join side and no `underivable-rendering` either, so its
        # comm is read as the field it names, gap-free.
        self.assertEqual(capture.DERIVED_ONLY, intervals.DERIVED_ONLY)

    def test_the_offline_join_reads_the_same_text_as_the_collector(self):
        # `capture.trace_fields` and `intervals.payload` are the same rule in
        # two modules that deliberately do not import each other.
        for name, fields in (("sched:sched_switch", "perf:2615 [120] R ==> migration/0:18 [0]"),
                             ("sched:sched_switch", "prev_pid=4 prev_state=R next_pid=5"),
                             ("sched:sched_wakeup", "python3:2609 [120] CPU:000"),
                             ("sched:sched_process_exit", "comm=x pid=4 prio=120")):
            with self.subTest(fields=fields):
                row = capture.parse_event(event(name=name, fields=fields))
                self.assertTrue(capture.trace_fields(row))  # not vacuously equal
                self.assertEqual(capture.trace_fields(row), intervals.payload(row))

    def test_unrecognised_rendering_stays_unreadable(self):
        for fields in ("prev:1 [120] R ==> next", "woken:2 [120] CPU:x", "1 ==> 2"):
            with self.subTest(fields=fields):
                row = capture.parse_event(event(fields=fields))
                self.assertIsNone(row.get("canonical_fields"))
                self.assertIsNone(intervals.field(row, "next_pid"))

    def test_unresolved_identity_keeps_the_payload_and_refuses_an_identity(self):
        line = ("             :-1    2463/-1      [000]   124.446727174:"
                "           sched:sched_switch: pool-packagekit:2467 [120] X ==> swapper/0:0 [120]\n")
        row = capture.parse_event(line)
        self.assertIsNone(row["tid"])       # perf resolved no thread
        self.assertEqual(row["pid"], 2463)  # but did resolve the group
        self.assertTrue(row["unresolved_identity"])
        self.assertEqual(row["cpu"], 0)
        self.assertEqual(intervals.field(row, "prev_pid"), 2467)
        result = self.run_decode(text=line)
        self.assertEqual(result["parse_errors"], 0)
        self.assertEqual(result["unresolved_identity_records"], 1)
        self.assertTrue(result["loss_free_observed"])

    # `perf record` re-raises the terminating signal once it has finished
    # writing, so the normal stop path is reaped as "killed by SIGINT" even
    # for a capture that wrote every sample. Observed on perf 6.17 (Actions
    # run 34863065008): 18159 samples written, completion line printed,
    # status -2, and the capture nevertheless reported incomplete.
    WROTE = "[ perf record: Captured and wrote 2.3 MB perf.data (18159 samples) ]\n"

    def test_signal_exit_with_perfs_completion_line_is_a_complete_capture(self):
        self.assertTrue(self.run_record(FakePerf(code=-signal.SIGINT),
                                        notices=self.WROTE)["complete"])

    def test_signal_exit_without_the_completion_line_is_not_complete(self):
        self.assertFalse(self.run_record(FakePerf(code=-signal.SIGINT))["complete"])

    def test_other_exits_are_still_incomplete(self):
        for code in (-9, -15, 1, 255):  # SIGKILL/SIGTERM by number: portable here
            with self.subTest(code=code):
                with tempfile.TemporaryDirectory() as fresh:
                    self.out = Path(fresh)
                    result = self.run_record(FakePerf(code=code), notices=self.WROTE)
                    self.assertFalse(result["complete"])

    def test_a_signal_this_collector_did_not_send_is_not_a_clean_stop(self):
        # The child had already exited, or was escalated to SIGKILL: in either
        # case the SIGINT status did not come from this collector's own stop.
        for sent in (None, 9):
            with self.subTest(sent=sent):
                (self.out / "record.stderr").write_text(self.WROTE)
                self.assertFalse(capture.perf_finished(
                    {"returncode": -signal.SIGINT, "forced_kill": False, "reaped": True,
                     "interrupted": False, "sent_signal": sent}, self.out))

    def test_stop_owned_reports_only_a_signal_it_delivered(self):
        self.assertEqual(capture.stop_owned(FakePerf())["sent_signal"], signal.SIGINT)
        # A child that had already exited was sent nothing.
        self.assertIsNone(capture.stop_owned(FakePerf(alive=False))["sent_signal"])
        # An escalated stop did deliver SIGINT first, so it reports it; what
        # makes that stop unclean is `forced_kill`, which `perf_finished`
        # refuses on its own.
        escalated = capture.stop_owned(FakePerf(timeout=True), timeout=0)
        self.assertTrue(escalated["forced_kill"])
        self.assertFalse(capture.perf_finished(
            {**escalated, "returncode": -signal.SIGINT, "reaped": True, "interrupted": False},
            self.out))

    def test_forced_kill_or_interrupt_is_never_complete(self):
        for record in ({"returncode": -signal.SIGINT, "forced_kill": True, "reaped": True,
                        "interrupted": False, "sent_signal": signal.SIGINT},
                       {"returncode": -signal.SIGINT, "forced_kill": False, "reaped": True,
                        "interrupted": True, "sent_signal": signal.SIGINT},
                       {"returncode": -signal.SIGINT, "forced_kill": False, "reaped": False,
                        "interrupted": False, "sent_signal": signal.SIGINT}):
            with self.subTest(record=record):
                (self.out / "record.stderr").write_text(self.WROTE)
                self.assertFalse(capture.perf_finished(record, self.out))

    def test_perf_control_acknowledgements_are_not_loss_diagnostics(self):
        result = self.run_decode(
            record_stderr="Events disabled\nEvents enabled\nEvents disabled\n"
                          "[ perf record: Woken up 3 times to write data ]\n",
            stderr="'trace' not valid for hardware events. Ignoring.\n"
                   "'trace' not valid for hardware-cache events. Ignoring.\n")
        self.assertEqual(result["loss_diagnostics"], [])
        self.assertTrue(result["loss_free_observed"])

    def test_allowlists_do_not_cross_streams_or_admit_unknown_text(self):
        # Only the first two cases are allowlisted: the control acknowledgement
        # belongs to record.stderr and the field notice to script.stderr. The
        # raw dump is run without `-F` so it has no allowlist at all, and text
        # matching nothing is a blocker on every stream.
        notice = "'trace' not valid for hardware events. Ignoring.\n"
        for kwargs, positive in ((dict(record_stderr="Events enabled\n"), True),
                                 (dict(stderr=notice), True),
                                 (dict(stderr="Events enabled\n"), False),
                                 (dict(record_stderr=notice), False),
                                 (dict(dump_stderr=notice), False),
                                 (dict(stderr="perf: something new happened\n"), False)):
            with self.subTest(**kwargs):
                with tempfile.TemporaryDirectory() as fresh:
                    self.out = Path(fresh)
                    self.assertEqual(self.run_decode(**kwargs)["loss_free_observed"], positive)

    def test_empty_raw_dump_not_positive(self):
        self.assertFalse(self.run_decode(dump="")["loss_free_observed"])

    def test_nonzero_decode_not_positive(self):
        self.assertFalse(self.run_decode(code=1)["loss_free_observed"])

    def test_unselected_event_not_positive(self):
        self.assertFalse(self.run_decode(text=event("unexpected:event"))["loss_free_observed"])

    def test_decode_timeout_is_retained(self):
        (self.out / "record.stderr").write_text("")
        def timeout(*args, **kwargs):
            raise subprocess.TimeoutExpired("fixture perf script", 120)
        result = capture.decode(self.out, self.report, run=timeout)
        self.assertFalse(result["loss_free_observed"])
        self.assertIn("script_error", result)
        self.assertTrue((self.out / "decode.json").exists())

    def test_output_never_overwritten(self):
        capture.durable_json(self.out / "x.json", {"first": True})
        with self.assertRaises(FileExistsError):
            capture.durable_json(self.out / "x.json", {"second": True})
        self.assertEqual(json.loads((self.out / "x.json").read_text()), {"first": True})

    def test_actor_disappearance_does_not_clear_pending(self):
        journal = mock.Mock()
        sampler = capture.ProcSampler([111], journal, root=self.out)
        sampler.sample()
        row = journal.put.call_args.args[0]
        self.assertEqual(row["kind"], "actor-unavailable")
        self.assertEqual(row["pending_state"], "unchanged-unknown")
        sampler.close()

    def test_namespace_fd_retained_across_death_and_closed(self):
        task = self.out / "11" / "task" / "11"
        (task / "ns").mkdir(parents=True)
        for name in ("user", "pid", "mnt", "net", "cgroup"):
            (task / "ns" / name).write_text("namespace fixture")
        for name, value in (("stat", stat(11)), ("status", "CapEff: 0000"), ("limits", "Max locked memory 0 0")):
            (task / name).write_text(value)
        journal = mock.Mock()
        sampler = capture.ProcSampler([11], journal, root=self.out)
        sampler.sample()
        row = journal.put.call_args.args[0]
        self.assertTrue(row["identity_consistent"])
        self.assertEqual(len(sampler.handles), 5)
        self.assertTrue(row["namespaces"]["user"]["retained_handle"])
        # Simulate no longer seeing the actor without removing open Windows files.
        sampler.actors = [12]
        sampler.sample()
        self.assertEqual(len(sampler.handles), 5)
        sampler.close()
        self.assertEqual(sampler.handles, {})

    def test_stat_reuse_is_not_identity_consistent(self):
        sampler = capture.ProcSampler([11], mock.Mock(), root=self.out)
        original = Path.read_text
        reads = iter([stat(11, 1), stat(11, 2)])
        def read(path, *args, **kwargs):
            if path.name == "stat":
                return next(reads)
            return original(path, *args, **kwargs)
        with mock.patch.object(Path, "read_text", read):
            sampler.observe(11, 11, self.out)
        self.assertFalse(sampler.journal.put.call_args.args[0]["identity_consistent"])
        sampler.close()

    def selftest_evidence(self):
        (self.out / "fixture.stdout").write_text(json.dumps({"tids": [11, 12], "cpus": [2, 3],
            "syscalls": {str(tid): {"return": -1, "errno": 14} for tid in (11, 12)}}))
        lines = [event("sched:sched_process_exec", fields="pid=11 old_pid=11"),
                 event("sched:sched_process_fork", fields="parent_pid=11 child_pid=12")]
        for tid in (11, 12):
            lines += [event("sched:sched_wakeup", fields="pid=%d target_cpu=2" % tid)]
            for cpu in (2, 3):
                lines += [event(tid=tid, cpu=cpu, fields="next_pid=%d" % tid)]
            for name in ("raw_syscalls:sys_enter", "raw_syscalls:sys_exit", "sched:sched_process_exit"):
                fields = "NR 425 (1, 0, 0, 0, 0, 0)" if name.endswith("sys_enter") else ("NR 425 = -14" if name.endswith("sys_exit") else "pid=%d" % tid)
                lines += [event(name, tid=tid, fields=fields)]
        (self.out / "events.jsonl").write_text("".join(json.dumps(capture.parse_event(line)) + "\n" for line in lines))

    def test_syscall_normalization_preserves_success_and_error_domains(self):
        for value in (0, 5, 4095, 1 << 40, -4096, -(1 << 63)):
            with self.subTest(value=value):
                raw = {"return": value, "errno": 14}
                self.assertEqual(capture.normalize_syscall("libc", raw),
                                 capture.normalize_syscall("kernel", value))
                self.assertEqual(capture.normalize_syscall("kernel", value)["status"], "success")
                self.assertEqual(raw, {"return": value, "errno": 14})
        for errno in (1, 14, 4095):
            self.assertEqual(capture.normalize_syscall("libc", {"return": -1, "errno": errno}),
                             capture.normalize_syscall("kernel", -errno))
        for raw in ({"return": -1}, {"return": -1, "errno": None},
                    {"return": -1, "errno": 0}, {"return": -1, "errno": -14},
                    {"return": -1, "errno": 4096}, {"return": -1, "errno": "14"},
                    {"return": -1, "errno": True}, {}, -1):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                capture.normalize_syscall("libc", raw)
        for value in (True, None, "-14", 1 << 63):
            with self.assertRaises(ValueError):
                capture.normalize_syscall("kernel", value)

    def test_selftest_missing_and_mismatched_errno_are_rejected(self):
        for raw, reason in (({"return": -1, "errno": 13}, "setup-return-mismatch:11"),
                            ({"return": -1}, "invalid-setup-return:11"),
                            (None, "invalid-setup-return:11")):
            self.selftest_evidence()
            path = self.out / "fixture.stdout"
            fixture = json.loads(path.read_text())
            fixture["syscalls"]["11"] = raw
            path.write_text(json.dumps(fixture))
            result = capture.verify_selftest(self.out, 11, 0, {"complete": True}, {"loss_free_observed": True})
            self.assertFalse(result["correctness_selftest_passed"])
            self.assertIn(reason, result["reasons"])

    def test_selftest_requires_actual_fixture_event_evidence(self):
        self.selftest_evidence()
        result = capture.verify_selftest(self.out, 11, 0, {"complete": True}, {"loss_free_observed": True})
        self.assertTrue(result["correctness_selftest_passed"])
        self.assertFalse(result["validation_row"])
        row = result["syscall_comparisons"][0]
        self.assertEqual(row["libc_raw"], {"return": -1, "errno": 14})
        self.assertEqual(row["kernel_raw"], -14)
        self.assertEqual(row["libc_semantic"], row["kernel_semantic"])

    def test_selftest_rejects_missing_migration_or_thread_trace(self):
        self.selftest_evidence()
        path = self.out / "events.jsonl"
        path.write_text("\n".join(line for line in path.read_text().splitlines() if json.loads(line)["cpu"] != 3))
        result = capture.verify_selftest(self.out, 11, 0, {"complete": True}, {"loss_free_observed": True})
        self.assertFalse(result["correctness_selftest_passed"])
        self.assertIn("missing-actual-scheduling-migration:12", result["reasons"])

    def test_selftest_rejects_loss_even_with_all_fixture_events(self):
        self.selftest_evidence()
        result = capture.verify_selftest(self.out, 11, 0, {"complete": True}, {"loss_free_observed": False})
        self.assertFalse(result["correctness_selftest_passed"])

    def test_cli_invalid_roster_or_duration_has_no_output(self):
        for args in (["capture"], ["capture", "--actor", "0"], ["capture", "--actor", "1", "--actor", "1"],
                     ["capture", "--actor", "1", "--duration", "nan"], ["selftest", "--actor", "1"]):
            with self.subTest(args=args), mock.patch("sys.stderr"), self.assertRaises(SystemExit):
                capture.main([*args, "--output", str(self.out / "not-created")])
            self.assertFalse((self.out / "not-created").exists())


if __name__ == "__main__":
    unittest.main()
