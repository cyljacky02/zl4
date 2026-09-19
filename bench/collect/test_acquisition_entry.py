"""Public acquisition entry refuses publication outside owned native launch."""
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from runner import acquire, validate
from test_runner_contract import base


class AcquisitionEntryTests(unittest.TestCase):
    def test_plan_precommits_complete_attempt_budget(self):
        plan = base()
        plan['version'] = 6
        plan['attempt_budget_ns'] = 120_000_000_000
        self.assertIs(validate(plan), plan)
        for bad in (None, True, 0, -1, 2**64, 5_000_000_000):
            with self.subTest(budget=bad), self.assertRaisesRegex(ValueError, 'attempt.*budget'):
                validate(plan | {'attempt_budget_ns': bad})

    def test_direct_acquisition_without_authority_cannot_publish(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / 'attempt'
            with self.assertRaisesRegex(RuntimeError, 'contained acquisition'):
                acquire(base(), output)
            self.assertFalse(output.exists())

    def test_cli_without_native_launch_configuration_cannot_publish(self):
        import json
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            plan = root / 'plan.json'
            plan.write_text(json.dumps(base()), encoding='utf-8')
            output = root / 'attempt'
            result = subprocess.run([sys.executable, '-B', str(Path(__file__).with_name('runner.py')),
                                     '--plan', str(plan), '--output', str(output)],
                                    capture_output=True, text=True, timeout=10)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('--containment-helper', result.stderr)
            self.assertFalse(output.exists())

    def test_rollback_cannot_inherit_silent_peer_acceptance(self):
        import json
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for operation in ('rollback-off', 'rollback-four'):
                with self.subTest(operation=operation):
                    plan = root / (operation + '.json')
                    plan.write_text(json.dumps(base(operation)), encoding='utf-8')
                    output = root / operation
                    result = subprocess.run([sys.executable, '-B', str(Path(__file__).with_name('runner.py')),
                                             '--plan', str(plan), '--output', str(output),
                                             '--containment-helper', str(root / 'missing-helper'),
                                             '--attempt-cgroup', str(root)],
                                            capture_output=True, text=True, timeout=10)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn('rollback acceptance requires a reviewed contract amendment', result.stderr)
                    self.assertFalse(output.exists())

    def test_internal_cli_without_inherited_authority_cannot_publish(self):
        import json
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            plan = root / 'plan.json'
            value = base()
            plan.write_text(json.dumps(value), encoding='utf-8')
            plan_hash = hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':')).encode('utf-8')).hexdigest()
            output = root / 'attempt'
            result = subprocess.run([sys.executable, '-B', str(Path(__file__).with_name('runner.py')),
                                     '--plan', str(plan), '--output', str(output),
                                     '--contained', '--attempt-cgroup', str(root),
                                     '--expected-plan-sha256', plan_hash],
                                    capture_output=True, text=True, timeout=10, close_fds=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('native bootstrap', result.stderr)
            self.assertFalse(output.exists())


@unittest.skipUnless(sys.platform == 'linux' and os.environ.get('ZL4_CONTAINMENT_CGROUP')
                     and os.environ.get('ZL4_CONTAINMENT_HELPER'),
                     'requires explicitly authorized native containment domain; not executed')
class NativeAcquisitionEntryTests(unittest.TestCase):
    def test_real_collector_initial_and_exception_output_share_native_envelope(self):
        import json
        from attempt_runtime import run_contained
        capability = run_contained(Path(os.environ['ZL4_CONTAINMENT_HELPER']),
                                   Path(os.environ['ZL4_CONTAINMENT_CGROUP']),
                                   2_000_000_000, [sys.executable, '-B', '-c', 'pass'])
        if capability.outcome == 'bootstrap':
            self.skipTest('ordinary native containment unavailable; not executed')
        self.assertEqual(capability.outcome, 'natural')
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            plan = root / 'plan.json'
            value = base()
            # An unavailable store exercises real acquisition's exceptional
            # publication path, not a successful workload or A7 result.
            value['validation']['cli'] = str(root / 'missing-validation-cli')
            next(b for b in value['binaries'] if b['role'] == 'validation-cli')['path'] = value['validation']['cli']
            plan.write_text(json.dumps(value), encoding='utf-8')
            output = root / 'attempt'
            result = subprocess.run([sys.executable, '-B', str(Path(__file__).with_name('runner.py')),
                                     '--plan', str(plan), '--output', str(output),
                                     '--containment-helper', os.environ['ZL4_CONTAINMENT_HELPER'],
                                     '--attempt-cgroup', os.environ['ZL4_CONTAINMENT_CGROUP']],
                                    capture_output=True, text=True, timeout=10)
            observed = json.loads(result.stdout)
            self.assertEqual(observed['outcome'], 'target_failed', result.stderr)
            self.assertTrue(observed['subtree_empty'])
            envelope = json.loads((output / 'attempt-envelope.json').read_text())
            self.assertEqual(envelope['start_ns'], observed['start_ns'])
            self.assertEqual(envelope['deadline_ns'], observed['deadline_ns'])
            self.assertEqual(envelope['deadline_ns'] - envelope['start_ns'], 120_000_000_000)
            self.assertEqual(envelope['finality'], 'unestablished')
            state = json.loads((output / 'acquisition-result.json').read_text())
            self.assertFalse(state['software_acquisition_complete'])
            self.assertFalse(state['a7']['classified'])


if __name__ == '__main__':
    unittest.main()
