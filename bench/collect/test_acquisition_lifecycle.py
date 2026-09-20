"""Public acquire lifecycle, with Linux/process/store boundaries replaced.

These portable tests run acquire and OwnedActors, not extracted callback bodies.
The archive and cgroup doubles model their approved public ownership seams;
they do not establish native containment, filesystem durability or a row verdict.
All runner JSON and raw-import inputs use a real temporary directory.
"""
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import runner
from attempt_runtime import AttemptEnvelope
from attempt_store import AttemptSession
from test_runner_contract import base


class AcquisitionLifecycleTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.folder = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        self.output = self.folder / 'acquisition'
        self.plan = base()
        # base() exercises plan validation only; acquisition's actor adapter
        # requires the backend command's positional argument too.
        for port, actor in enumerate((a for a in self.plan['actors'] if a['role'] == 'backend'), 1003):
            actor['argv'].append('127.0.0.1:' + str(port))
        self.plan['validation']['root'] = str(self.folder / 'store')
        Path(self.plan['validation']['root']).mkdir()
        self.timeline = []
        self.milestones = []
        self.now = 1_000_000_000
        self.capture_error = None
        self.quiescence_error = None
        self.archive_error = None
        self.archive_exit_observed = True
        self.pause_error = None
        self.config_capacity = self.stream_capacity = 65536
        self.children = {}
        self.scope_shutdown = None
        self.descriptors = set()
        self.addCleanup(self.close_descriptors)
        self.envelope = object.__new__(AttemptEnvelope)
        for name, value in dict(start_ns=self.now,
                                deadline_ns=self.now + self.plan['attempt_budget_ns'],
                                primary_pid=9001, guardian_pid=9002, pid=os.getpid(),
                                cgroup=self.folder / 'cgroup', peers=[], namespace_fd=None).items():
            object.__setattr__(self.envelope, name, value)
        self.install_boundaries()

    def close_descriptors(self):
        for fd in self.descriptors:
            os.close(fd)
        self.descriptors.clear()

    def replace(self, target, name, value, **kwargs):
        self.stack.enter_context(patch.object(target, name, value, **kwargs))

    def event(self, name):
        self.timeline.append(name)

    def install_boundaries(self):
        test = self
        # Only check's native authority/OS observation is bypassed; acquire's
        # envelope type and immutable budget admission still execute.
        self.replace(AttemptEnvelope, 'check', lambda envelope: None)
        self.replace(runner.sys, 'platform', 'linux')
        self.replace(runner.os, 'sched_getaffinity', lambda pid: {0, 1, 2, 3}, create=True)
        self.replace(runner.os, 'sched_setaffinity', lambda pid, cpus: None, create=True)
        self.replace(runner.time, 'monotonic_ns', lambda: self.now)
        self.replace(runner.time, 'sleep', self.advance)
        self.replace(runner.capture, 'sync_directory', lambda path: None)
        self.replace(runner, 'thread_ids', lambda pid: [pid])
        self.replace(runner, 'task_identity', lambda pid, tid: {
            'boot_id': 'fixture-boot', 'procfs_ns': {'device': 1, 'inode': 2},
            'tgid': pid, 'tid': tid, 'start_ticks': 10})
        self.replace(runner.attempt_store, 'host_record', lambda: {'hostname': 'fixture'})
        clock = lambda: dict(realtime_ns=self.now, monotonic_ns=self.now, boottime_ns=self.now)
        self.replace(runner.attempt_store, 'clock_anchor', clock)
        # Preserve the real session's terminal-state and abort semantics. Its
        # default clock is bound at definition time, hence explicit injection.
        self.replace(runner, 'AttemptSession', lambda *args: AttemptSession(*args, clock=clock))
        self.replace(runner, 'digest', self.image_digest)
        self.replace(runner, 'startup_sha256', lambda path: 'sha256:' + self.plan['actors'][0]['config_sha256'])
        self.replace(runner, 'verified_echo', lambda *args: self.event('warmup.exchange'))
        self.replace(runner.capture, 'environment', lambda output: {'environment_errors': []})
        self.replace(runner.capture, 'record', self.record)
        self.replace(runner, 'join_capture', self.join)
        self.replace(runner.subprocess, 'Popen', self.launch_actor)
        self.replace(runner.creator_observer, 'launch', self.launch_proxy)

        class Scope:
            def __init__(self, envelope):
                self.path = envelope.cgroup / 'producers'
                self.identity = (7, 8)
                self.admission_closed = False
                test.scope = self
                test.event('scope.init')

            def spawn(self, argv, launcher, **options):
                test.assertFalse(self.admission_closed, 'producer launched after admission closed')
                test.event('scope.spawn')
                return launcher(argv, **options)

            def close_admission(self):
                self.admission_closed = True
                test.event('scope.close_admission')

            def quiesce(self, deadline_ns):
                test.event('scope.quiesce')
                test.assertTrue(self.admission_closed)
                if test.scope_shutdown is not None:
                    test.scope_shutdown()
                else:
                    test.assertTrue(all(c.returncode is not None for c in test.children.values()))
                if test.quiescence_error:
                    raise test.quiescence_error
                from producer_scope import Quiescence
                return Quiescence(str(self.path), 7, 8, test.envelope.start_ns,
                    test.envelope.deadline_ns, os.getpid(), test.now, False, False, False)

            def retire(self):
                test.event('scope.retire')
                from producer_scope import CleanupObservation
                return CleanupObservation(str(self.path), True)

            def close(self):
                test.event('scope.close')

        class Archive:
            def __init__(self, output, envelope, *, ring_bytes, quantum_bytes):
                self.pid, self.argv = 8000, ['fixture-archive']
                self.output = Path(output)
                self.output.mkdir()
                self.registered = {}
                test.archive = self
                test.event('archive.init')

            def register(self, name, pid, directory, scope_identity):
                test.event('archive.register:' + name)
                test.assertEqual(scope_identity, {'cgroup': str(test.scope.path), 'device': 7, 'inode': 8})
                self.registered[name] = pid

            def startup(self, name):
                test.event('archive.startup:' + name)
                test.assertIn(name, self.registered)
                return {'frames': [{'evidence_events': test.stream_capacity}]}

            def finish(self, name, receipt):
                test.event('archive.finish:' + name)
                test.assertTrue(receipt['admission_closed'])
                if test.archive_error:
                    raise test.archive_error
                from test_acquisition_evidence import write_final_witness
                run_id = bytes.fromhex('fe' * 16) if name.endswith('-replacement') else bytes(range(16))
                return write_final_witness(self.output / name, name, self.registered[name], run_id, receipt)

            def close(self):
                test.event('archive.close')
                return test.archive_exit_observed

        class PauseBarrier:
            def __init__(self):
                self.reader, self.writer = os.pipe()
                test.event('reader-barrier.init')

            @property
            def child_fd(self):
                return self.writer

            def after_spawn(self):
                os.close(self.writer)
                self.writer = None

            def observe(self, pid, epoch, count, pause_ns, deadline_ns):
                slow = test.children[pid]
                test.assertEqual(os.read(slow.gate_fd, 1), b'G')
                for child in test.children.values():
                    if child.actor_id in ('v1', 'v2'):
                        with test.assertRaises(BlockingIOError):
                            os.read(child.gate_fd, 1)
                test.event('reader-barrier.observed')
                return {'packet_hex': '00', 'observation': {'min_resume_ns': test.now + pause_ns}}

            def check_pause_window_unexpired(self, receipt):
                test.event('reader-barrier.checked')
                if test.pause_error:
                    raise test.pause_error
                if test.now >= receipt['observation']['min_resume_ns']:
                    raise ValueError('common reader pause expired')
                return test.now

            def close(self):
                if self.writer is not None:
                    os.close(self.writer)
                    self.writer = None
                if self.reader is not None:
                    os.close(self.reader)
                    self.reader = None

        class Cli:
            def __init__(self, executable, sha256, scratch):
                self.sha256 = sha256
                self.raw = {}

            def declare_rows(self, specs):
                return [dict(row_ordinal=0, row_id='r000000-' + 'a' * 16,
                             row_spec_sha256='a' * 64, row_slug='fixture', row_spec=specs[0])]

            def create_run(self, root, document):
                return True

            def declare_attempt(self, root, run_id, document):
                pass

            def publish_arming(self, root, attempt, document):
                test.event('store.arming')

            def milestone(self, root, attempt, document):
                test.milestones.append(document)
                test.event('store.' + document['milestone'])

            def raw_import(self, root, attempt, name, source):
                test.event('store.raw_import')
                data = Path(source).read_bytes()
                self.raw[name] = dict(name=name, bytes=len(data), sha256=hashlib.sha256(data).hexdigest())

            def collect_raw(self, root, attempt):
                test.event('store.collect_raw')
                return list(self.raw.values())

            def classify(self, root, attempt, source_commit):
                test.event('store.classify')
                return dict(classification='invalid', reasons=[], evidence=[], analyzer={'fixture': True})

        self.replace(runner, 'ProducerScope', Scope)
        self.replace(runner, 'AcquisitionEvidence', Archive)
        self.replace(runner, 'StoreCli', Cli)
        self.replace(runner, 'ReaderBarrier', PauseBarrier)
        from incarnations import IncarnationLedger
        from test_stream_archive import LogicalDurability
        self.replace(runner, 'IncarnationLedger', lambda path, **kw:
                     IncarnationLedger(path, durability=LogicalDurability(), **kw))

    def advance(self, seconds):
        self.now += int(seconds * 1e9)

    def image_digest(self, path):
        path = Path(path)
        if path.is_file():
            return hashlib.sha256(path.read_bytes()).hexdigest()
        if path.name == 'exe':
            return self.children[int(path.parent.name)].sha256
        return next(a['sha256'] for a in self.plan['actors'] if a['argv'][0] == str(path).replace('\\', '/'))

    def child(self, actor, hold_fd=None, gate_fd=None):
        test = self
        name = actor['actor_id']

        class Child:
            pid = 10000 + len(test.children)
            sha256 = actor['sha256']
            returncode = None

            def poll(self):
                return self.returncode

            def terminate(self):
                test.event('producer.terminate:' + name)
                self.returncode = 0

            def kill(self):
                test.event('producer.kill:' + name)
                self.returncode = -9

            def wait(self, timeout=None):
                # The simulated actor cannot finish while its real pipe hold
                # is open. Nonblocking EOF makes this deterministic, no sleeps.
                if hold_fd is not None:
                    test.assertEqual(os.read(hold_fd, 1), b'', 'evidence hold still open at wait')
                    test.event('hold.eof:' + name)
                test.event('producer.wait:' + name)
                self.returncode = 0
                return 0

            def release(self):
                test.event('proxy.release')

        child = Child()
        child.actor_id, child.gate_fd = name, gate_fd
        self.children[child.pid] = child
        return child

    def launch_actor(self, argv, **options):
        name = Path(argv[argv.index('--health-journal') + 1]).stem
        self.event('producer.launch:' + name)
        actor = next(a for a in self.plan['actors'] if a['actor_id'] == name)
        duplicates = {}
        for flag in ('--health-hold-fd', '--measurement-gate-fd'):
            if flag in argv:
                fd = os.dup(int(argv[argv.index(flag) + 1]))
                self.descriptors.add(fd)
                os.set_blocking(fd, False)
                duplicates[flag] = fd
        return self.child(actor, duplicates.get('--health-hold-fd'), duplicates.get('--measurement-gate-fd'))

    def launch_proxy(self, argv, **options):
        self.event('producer.launch:p')
        self.proxy_argv = argv
        self.assertIn('--evidence-stream-bytes', argv)
        self.assertGreater(int(argv[argv.index('--evidence-stream-bytes') + 1]), 0)
        self.assertTrue(callable(options.get('on_spawn')), 'creator has no archive registration callback')
        child = self.child(self.plan['actors'][0])
        options['on_spawn'](child.pid)
        # The public creator boundary calls registration before reading any
        # worker startup export or releasing the creator gate.
        export = options['read_worker'](0)
        self.event('creator.gate_observed')
        child.capture = {'gate': {'worker_exports': [export]}, 'attempts': []}
        run_id = list(range(16))
        config = dict(schema='zl4-effective-config', version=1, run_id=run_id,
                      evidence_events=self.config_capacity, slots=8, workers=1, buffers=8192,
                      buffer_size=32768, recv_bundle=False, drain_timeout_ms=10000,
                      sq_entries=4096, listeners=[dict(proto='tcp', idle_timeout_ms=60000,
                                                     recv_high=524288, zerocopy_min=16384,
                                                     rcvbuf=0, sndbuf=0)])
        (self.output / 'effective-config.json').write_text(json.dumps(config))
        (self.output / 'process.json').write_text(json.dumps({'run_id': run_id}))
        return child

    def record(self, output, report, actors, duration, *, on_started, on_sample):
        self.event('capture.begin')
        on_started()
        self.advance(self.plan['lead_s'])
        on_sample()
        self.event('capture.end')
        if self.capture_error:
            raise self.capture_error
        return {'complete': True}

    def join(self, output, plan, joins, report, creator, **options):
        self.event('join_capture')
        retained = json.loads((output / 'stream-archives' / 'p.final.json').read_text())
        self.assertEqual(options['stream_witness'], retained)
        return {'decode_complete': True}, {'gaps': []}, [], [], {}

    def acquire(self):
        state = runner.acquire(self.plan, self.output, envelope=self.envelope)
        retained = json.loads((self.output / runner.RUNNER_SUMMARY).read_text())
        self.assertEqual(retained, state)
        return state

    def assert_order(self, *events):
        for event in events:
            self.assertIn(event, self.timeline, self.timeline)
        positions = [self.timeline.index(event) for event in events]
        self.assertEqual(positions, sorted(positions), self.timeline)

    def test_kernel_import_failure_is_declared_aborted_and_classified_before_workload(self):
        self.plan['kernel_attempt'] = '/absent-kernel-attempt'
        state = self.acquire()
        self.assertFalse(state['software_acquisition_complete'])
        self.assertTrue(state['a7']['classified'])
        self.assert_order('store.declared', 'store.aborted', 'store.classify')
        self.assertEqual(self.children, {})
        self.assertNotIn('capture.start', self.timeline)
        self.assertNotIn('store.armed', self.timeline)
        aborted = next(m for m in self.milestones if m['milestone'] == 'aborted')
        self.assertEqual(aborted['abort']['code'], 'zl4.issue77.harness.collector_not_armed')
        self.assertIn('kernel attempt', state['error'])

    def test_archive_is_commissioned_before_any_producer_and_creator_is_registered(self):
        state = self.acquire()
        self.assertTrue(state['software_acquisition_complete'], state)
        for actor in self.plan['actors']:
            self.assert_order('archive.init', 'producer.launch:' + actor['actor_id'])
        self.assert_order('producer.launch:p', 'archive.register:p', 'archive.startup:p',
                          'creator.gate_observed', 'proxy.release')

    def test_final_prefix_and_closed_archive_precede_join_raw_freeze_and_classification(self):
        state = self.acquire()
        self.assertTrue(state['software_acquisition_complete'], state)
        self.assert_order('capture.end', 'scope.close_admission', 'producer.terminate:p',
                          'producer.wait:p', 'scope.quiesce', 'archive.finish:p', 'archive.close',
                          'join_capture', 'store.raw_import', 'store.collect_raw',
                          'store.collected', 'store.classify')
        self.assertEqual(self.timeline.count('archive.finish:p'), 1)
        self.assertNotIn('store.aborted', self.timeline)

    def test_failed_final_archive_receipt_is_not_retried_or_collected(self):
        self.archive_error = OSError('durable final ACK unavailable')
        state = self.acquire()
        self.assertFalse(state['software_acquisition_complete'])
        self.assertIn('durable final ACK unavailable', state['finalization_error'])
        self.assertEqual(self.timeline.count('archive.finish:p'), 1)
        self.assertNotIn('store.collected', self.timeline)
        self.assertNotIn('store.raw_import', self.timeline)
        self.assert_order('scope.quiesce', 'archive.finish:p', 'archive.close', 'scope.retire', 'store.aborted')

    def test_unobserved_archive_exit_prevents_retirement_and_raw_freeze(self):
        self.archive_exit_observed = False
        state = self.acquire()
        self.assertFalse(state['software_acquisition_complete'])
        self.assertIn('archive writer exit', state['finalization_error'])
        self.assertNotIn('scope.retire', self.timeline)
        self.assertNotIn('store.collected', self.timeline)
        self.assertNotIn('store.raw_import', self.timeline)

    def test_unsettled_recovery_keeps_exclusive_child_wait_ownership(self):
        self.recovery_fixture(stalled=True)

    def test_broker_close_error_does_not_skip_scope_shutdown(self):
        self.recovery_fixture(stalled=True, broker_close_error=True)

    def test_real_runner_replacement_callback_matches_supervisor_interface(self):
        self.recovery_fixture()

    def recovery_fixture(self, *, stalled=False, broker_close_error=False):
        import threading
        root = self.plan['validation']['root']
        self.plan = base('silent-peer')
        self.plan['validation']['root'] = root
        for actor in self.plan['actors']:
            if actor['role'] == 'backend':
                actor['argv'].append('127.0.0.1:1003')
        completed = threading.Event()
        pin_requests = {}
        self.replace(runner.os, 'sched_setaffinity', lambda pid, cpus: pin_requests.__setitem__(pid, set(cpus)))
        entered = threading.Event()
        quiesced = threading.Event()
        allow_exit = threading.Event()
        violations = []
        real_join = threading.Thread.join
        worker = []
        test = self
        if stalled:
            def timed_out_join(thread, timeout=None):
                if thread.name == 'zl4-recovery':
                    worker[:] = [thread]
                    test.assertIsNotNone(timeout)
                    return real_join(thread, timeout=0)
                return real_join(thread, timeout)
            self.replace(threading.Thread, 'join', timed_out_join)
            def shutdown_scope():
                self.event('scope.kill')
                for child in self.children.values():
                    child.returncode = -9
                quiesced.set()
            self.scope_shutdown = shutdown_scope
        class Broker:
            pid, argv = 8100, ['fixture-broker']
            def __init__(self, output, envelope, scope, *, old_pid):
                self.closed = False
                test.assertIn(old_pid, test.children)
                self.old_pid = old_pid
                test.event('replacement-broker.prearmed')
            def launch_observed(self, argv, *, expected_setups, evidence_dir, cpu, on_spawn, on_ready):
                if self.closed:
                    raise RuntimeError('broker admission closed')
                child = test.child({'actor_id': 'p-replacement', 'sha256': test.plan['replacement']['executable_sha256']})
                on_spawn(child.pid)
                test.assertEqual(pin_requests.get(child.pid), {0}, 'replacement must be pinned before exec grant')
                test.event('replacement.exec-released')
                test.assertEqual((expected_setups, cpu), (1, 0))
                child.capture = {'complete': True, 'inventory_complete': True,
                    'startup_inventory': [{'identity': runner.task_identity(child.pid, child.pid)}],
                    'attempts': [], 'interventions': [], 'gate': {'fd': 99}}
                child.authority_observation = {'old_pid': self.old_pid}
                child.release = lambda: test.event('replacement.release')
                child.wait_gate_released = lambda timeout: {'phase': 'released', 'monotonic_ns': test.now}
                on_ready(child)
                test.assertTrue((test.output / 'replacement-startup.json').exists())
                test.event('replacement.release_observed')
                return child
            def close(self):
                test.event('replacement-broker.close')
                was_closed, self.closed = self.closed, True
                if broker_close_error and not was_closed:
                    raise OSError('injected broker exit observation failure')
        def recovered(old, **options):
            try:
                if stalled:
                    def forbidden(*args, **kwargs):
                        if threading.current_thread() is threading.main_thread():
                            violations.append('main touched recovery-owned child')
                            raise AssertionError(violations[-1])
                    for method in ('poll', 'wait', 'terminate', 'kill', 'close'):
                        setattr(old, method, forbidden)
                    entered.set()
                    if not quiesced.wait(2):
                        raise TimeoutError('scope shutdown never attempted')
                    allow_exit.wait(2)
                    with test.assertRaisesRegex(RuntimeError, 'broker admission closed'):
                        options['replacement_launcher'](options['replacement_argv'], None, None)
                    raise RuntimeError('recovery interrupted after scope kill')
                child = options['replacement_launcher'](options['replacement_argv'], None, None)
                spec = options['replacement_spec']
                proof = dict(pid=child.pid, executable_sha256=spec.executable_sha256,
                             config_sha256=spec.config_sha256, run_id='fe' * 16,
                             old_run_id=spec.old_run_id.hex(), effective_view=spec.expected_config)
                report = {'recovery_observed': True, 'startup_proof': proof}
                options['output'].mkdir()
                (options['output'] / 'recovery-result.json').write_text(json.dumps(report))
                return SimpleNamespace(report=report, replacement=child)
            finally:
                completed.set()
        def capture_row(output, report, actors, duration, *, on_started, on_sample):
            on_started()
            self.advance(self.plan['lead_s'])
            on_sample()
            self.advance(self.plan['swap_at_s'])
            on_sample()
            self.assertTrue((entered if stalled else completed).wait(2), 'prearmed recovery was not triggered')
            return {'complete': True}
        def binary_hash(path):
            value = (self.plan['replacement']['executable_sha256'] if Path(path) == Path(self.plan['replacement']['executable'])
                     else self.plan['actors'][0]['config_sha256'])
            return 'sha256:' + value
        self.replace(runner, 'ReplacementLauncher', Broker)
        self.replace(runner, 'recover_from_archive', recovered)
        self.replace(runner.capture, 'record', capture_row)
        self.replace(runner, 'startup_sha256', binary_hash)
        def startup_proof(spec, pid):
            return dict(pid=pid, executable_sha256=spec.executable_sha256,
                        config_sha256=spec.config_sha256, run_id='fe' * 16,
                        old_run_id=spec.old_run_id.hex(), effective_view=spec.expected_config)
        self.replace(runner, 'verify_startup', startup_proof, create=True)
        def bind(directory, pid, fd, attempts, interventions, *, read_worker):
            export = read_worker(0)
            test.event('replacement.startup_bound')
            return dict(proxy_bound=True, worker_exports=[export])
        self.replace(runner.creator_observer, 'bind_proxy_gate', bind)
        try:
            state = self.acquire()
            if stalled:
                self.assertEqual(violations, [])
                self.assertFalse(state['software_acquisition_complete'])
                self.assertIn('recovery supervision', state['finalization_error'])
                self.assertTrue(any(e.get('wait_ownership') == 'deferred' for e in state['cleanup_errors']))
                self.assert_order('scope.close_admission', 'replacement-broker.close', 'scope.kill', 'archive.close')
                for event in ('store.collected', 'store.raw_import', 'archive.finish:p'):
                    self.assertNotIn(event, self.timeline)
                return
        finally:
            if stalled:
                quiesced.set()
                allow_exit.set()
                for thread in worker:
                    real_join(thread, 2)
                    self.assertFalse(thread.is_alive(), 'fixture recovery thread leaked')
        self.assertTrue(state['software_acquisition_complete'], state)
        self.assert_order('replacement-broker.prearmed', 'store.armed', 'archive.register:p-replacement',
                          'replacement.exec-released', 'replacement.startup_bound', 'replacement.release',
                          'replacement.release_observed', 'archive.finish:p-replacement', 'store.collected')
        from incarnations import read_ledger
        ledger = read_ledger(self.output / 'incarnation-ledger.jsonl')
        self.assertTrue(all(ledger['complete'].values()))
        arming = json.loads((self.output / 'arming-observed.json').read_text())
        self.assertNotIn('p-replacement', [actor['actor_id'] for actor in arming['actors']])

    def test_public_acquisition_rejects_wrong_observed_proxy_capacity(self):
        for index, value in enumerate((None, True, 65535, 0)):
            with self.subTest(capacity=value):
                self.output = self.folder / ('capacity-' + str(index))
                self.timeline.clear()
                self.config_capacity = value
                state = self.acquire()
                self.assertFalse(state['software_acquisition_complete'])
                self.assertIn('evidence capacity disagrees', state['error'])
                self.assertNotIn('store.armed', self.timeline)

    def test_archived_startup_capacity_must_match_the_same_cohort(self):
        self.stream_capacity = 65535
        state = self.acquire()
        self.assertFalse(state['software_acquisition_complete'])
        self.assertIn('archived stream event capacity disagrees', state['error'])
        self.assertNotIn('store.armed', self.timeline)

    def test_declared_cadences_reach_actor_commands_and_component_roster(self):
        self.plan['health_periods'] = {'proxy': 4_000_000, 'generator': 2_000_000, 'backend': 3_000_000}
        state = self.acquire()
        self.assertTrue(state['software_acquisition_complete'], state)
        arming = json.loads((self.output / 'arming-observed.json').read_text())
        roster = json.loads((self.output / 'join-plan.json').read_text())
        actors = {actor['actor_id']: actor for actor in arming['actors']}
        for declared in self.plan['actors']:
            argv = actors[declared['actor_id']]['argv']
            self.assertEqual(argv.count('--health-period-ns'), 1)
            self.assertEqual(argv[argv.index('--health-period-ns') + 1],
                             str(self.plan['health_periods'][declared['role']]))
        for component in roster['components']:
            self.assertEqual(component['health']['period_ns'],
                             self.plan['health_periods'].get(component['component']))

    def test_fin_rows_publish_a_paired_a3_descriptor_over_both_producer_exports(self):
        spec = self.plan['validation']['row_specs'][0]
        spec['required_evidence'] = spec['required_evidence'] + [
            {'key': 'a3.fin_eof', 'subject_actor_id': 's', 'producer_actor_id': 'collector'}]
        state = self.acquire()
        self.assertTrue(state['software_acquisition_complete'], state)
        descriptor = json.loads((self.output / 'fin.json').read_text())
        self.assertEqual(descriptor['schema'], 'zl4-fin-bundle')
        self.assertEqual(descriptor['attempt']['attempt_no'], 1)
        self.assertEqual(descriptor['client_stdout']['producer_actor_id'], 's')
        self.assertEqual(descriptor['backend_stdout']['producer_actor_id'], 'b1')
        collected = next(m for m in self.milestones if m['milestone'] == 'collected')
        frozen = {ref['path']: ref for ref in collected['raw_artifacts']}
        for ref in (descriptor['client_stdout'], descriptor['backend_stdout']):
            # The descriptor names sources exactly as the attempt froze them,
            # so the analyzer resolves them instead of trusting this file.
            self.assertEqual(ref, frozen[ref['path']])
            self.assertEqual(ref['clock_domain'], 'monotonic')
            self.assertEqual(ref['evidence_keys'], [])
            self.assertEqual(ref['sha256'],
                             hashlib.sha256((self.output / ref['path'][4:]).read_bytes()).hexdigest())
        # Only the collector's descriptor claims the key.
        claims = [ref['path'] for ref in collected['raw_artifacts'] if 'a3.fin_eof' in ref['evidence_keys']]
        self.assertEqual(claims, ['raw/fin.json'])
        self.assertEqual(frozen['raw/fin.json']['producer_actor_id'], 'collector')
        self.assertEqual(frozen['raw/fin.json']['subject_actor_ids'], ['s'])

    def test_a_row_without_the_a3_requirement_publishes_no_descriptor(self):
        state = self.acquire()
        self.assertTrue(state['software_acquisition_complete'], state)
        self.assertFalse((self.output / 'fin.json').exists())

    def test_arming_retains_each_actor_own_observed_executable(self):
        state = self.acquire()
        self.assertTrue(state['software_acquisition_complete'], state)
        arming = json.loads((self.output / 'arming-observed.json').read_text())
        binaries = {b['role']: b for b in arming['binaries']}
        bound = 0
        for actor in arming['actors']:
            image = actor['executable']
            if actor['role'] == 'collector':
                # The harness is not a cohort binary and claims no image.
                self.assertIsNone(image, actor['actor_id'])
                continue
            self.assertIsNotNone(image, actor['actor_id'])
            self.assertEqual(image['observed_from'], '/proc/%d/exe' % actor['pid'])
            self.assertEqual(image['sha256'], binaries[image['binary_role']]['sha256'])
            self.assertEqual(image['kind'], binaries[image['binary_role']]['kind'])
            bound += 1
        self.assertEqual(bound, len([a for a in self.plan['actors']]))

    def test_an_actor_running_an_image_it_did_not_declare_is_never_armed(self):
        # The declared plan agrees with itself; what diverges is the image one
        # actor was actually observed running. Nothing is armed, so no retained
        # binding can claim that actor ran the cohort image.
        declared = self.image_digest

        def observed(path):
            image = Path(path)
            if image.name == 'exe' and self.children[int(image.parent.name)].actor_id == 'v2':
                return 'c' * 64
            return declared(path)

        self.replace(runner, 'digest', observed)
        state = self.acquire()
        self.assertFalse(state['software_acquisition_complete'])
        self.assertIn('running image mismatch: v2', state['error'])
        self.assertNotIn('store.armed', self.timeline)
        self.assertFalse((self.output / 'arming-observed.json').exists())

    def test_first_exchange_schedule_is_commissioned_and_retained_at_arming(self):
        state = self.acquire()
        self.assertTrue(state['software_acquisition_complete'], state)
        arming = json.loads((self.output / 'arming-observed.json').read_text())
        victims = [a for a in arming['actors'] if a['actor_id'] in ('v1', 'v2')]
        self.assertEqual(len(victims), 2)
        for victim in victims:
            argv = victim['argv']
            self.assertEqual(argv.count('--first-exchanges'), 1)
            self.assertEqual(argv[argv.index('--first-exchanges') + 1], '50')
            self.assertNotIn('--reader-paused-fd', argv)

    def test_successful_readiness_counts_as_the_declared_warmup_exchange(self):
        state = self.acquire()
        self.assertTrue(state['software_acquisition_complete'], state)
        self.assertEqual(self.timeline.count('warmup.exchange'), 1)
        self.assertEqual(json.loads((self.output / 'warmup.json').read_text())['exchanges'], 1)

    def test_victim_arming_waits_for_all_actual_readers_paused(self):
        state = self.acquire()
        self.assertTrue(state['software_acquisition_complete'], state)
        self.assert_order('reader-barrier.observed', 'store.armed', 'reader-barrier.checked', 'store.started')
        self.assertTrue((self.output / 'reader-paused.json').exists())

    def test_release_crossing_common_pause_is_retained_but_not_started(self):
        self.plan['measure_s'] = 15
        workload = self.plan['validation']['row_specs'][0]['shape']
        workload['duration_s'] = 15
        workload['workload']['mixed']['slow_readers']['pause_ms'] = 6000
        for actor in self.plan['actors']:
            if actor.get('mode') == 'slow-reader':
                actor['argv'][5] = '6000'
            elif actor.get('mode') == 'rr':
                actor['argv'][5] = '15'
        write = os.write
        grants = 0
        def delayed_write(fd, data):
            nonlocal grants
            result = write(fd, data)
            if data == b'G':
                grants += 1
                if grants == 2:
                    self.advance(7)
            return result
        self.replace(runner.os, 'write', delayed_write)
        state = self.acquire()
        self.assertFalse(state['software_acquisition_complete'], state)
        self.assertNotIn('store.started', self.timeline)
        release = json.loads((self.output / 'measurement-release.json').read_text())
        self.assertFalse(release['accepted'])
        self.assertIn('common reader pause expired', release['error'])

    def test_expired_reader_pause_never_releases_victims(self):
        self.pause_error = ValueError('common reader pause expired')
        state = self.acquire()
        self.assertFalse(state['software_acquisition_complete'])
        self.assertIn('common reader pause expired', state['error'])
        self.assertNotIn('store.started', self.timeline)
        self.assertNotIn('measurement-release.json', [p.name for p in self.output.iterdir()])

    def test_scope_retirement_is_after_archive_exit_before_raw_publication(self):
        state = self.acquire()
        self.assertTrue(state['software_acquisition_complete'], state)
        self.assert_order('archive.close', 'scope.retire', 'store.raw_import', 'store.collected')

    def test_nonproxy_evidence_holds_are_released_before_waiting_for_rr_exit(self):
        state = self.acquire()
        self.assertTrue(state['software_acquisition_complete'], state)
        for actor in self.plan['actors']:
            if actor['role'] != 'proxy':
                name = actor['actor_id']
                self.assert_order('capture.end', 'hold.eof:' + name, 'producer.wait:' + name)
        self.assert_order('producer.wait:v1', 'scope.quiesce')

    def test_capture_exception_finalizes_producers_before_causal_abort(self):
        self.capture_error = RuntimeError('injected capture failure')
        state = self.acquire()
        self.assertFalse(state['software_acquisition_complete'])
        self.assertIn('injected capture failure', state['error'])
        self.assert_order('capture.end', 'scope.close_admission', 'producer.terminate:p',
                          'producer.wait:p', 'scope.quiesce', 'archive.finish:p',
                          'archive.close', 'store.aborted', 'store.classify')
        self.assertNotIn('join_capture', self.timeline)
        self.assertNotIn('store.collected', self.timeline)

    def test_failed_quiescence_cannot_create_a_positive_final_stream_or_software_completion(self):
        self.capture_error = RuntimeError('injected capture failure')
        self.quiescence_error = RuntimeError('injected populated producer scope')
        state = self.acquire()
        self.assertFalse(state['software_acquisition_complete'])
        self.assertIn('injected populated producer scope', state['finalization_error'])
        self.assert_order('scope.close_admission', 'producer.wait:p', 'scope.quiesce', 'store.aborted')
        self.assertNotIn('archive.finish:p', self.timeline)
        self.assertFalse(state.get('final_streams'))
        self.assertFalse((self.output / 'stream-archives' / 'p.final.json').exists())
        for forbidden in ('join_capture', 'store.raw_import', 'store.collected'):
            self.assertNotIn(forbidden, self.timeline)


if __name__ == '__main__':
    unittest.main()
