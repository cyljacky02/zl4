"""Injected perf/tracefs integration, not Linux qualification or child evidence."""
import copy
import json
from pathlib import Path
import subprocess
import unittest

import collect
import normalize as n
import resolve as r
from test_normalize import fixture, flow, render
import test_tools
from test_tools import FakeOS


class LedgerOS(FakeOS):
    def __init__(self, profile):
        super().__init__()
        self.profile = profile
        self.rows = flow()
        self.unknown = False
        self.exported = None

    def run(self, argv):
        if argv[:2] == ['perf', 'probe']:
            self.calls.append(argv)
            name = argv[-1].split('=', 1)[0]
            definition = self.profile['sites']['synthetic:' + name]['definition']
            return subprocess.CompletedProcess(argv, 0, (definition + '\n').encode(), b'')
        if argv[:2] == ['perf', 'record']:
            self.calls.append(argv)
            raw = render(self.rows).replace(b'raw_next_epoch', b'next_allocation_epoch').replace(
                b'raw_next', b'next_notif').replace(b'raw_', b'')
            for name, installed in self.events.items():
                body = installed.strip().split(' ', 1)[1]
                original = next(event for event, site in self.profile['sites'].items()
                                if site['definition'].split(' ', 1)[1] == body)
                raw = raw.replace((original + ':').encode(), (name.replace('/', ':') + ':').encode())
            if self.unknown:
                raw += b'task 1/1 [002] 13.000000001: foreign:event: notif=1\n'
            # Injectable binary transport stands in for perf.data. Both exports
            # below must read this same record output, not another synthetic child.
            Path(argv[argv.index('-o') + 1]).write_bytes(raw)
            return subprocess.CompletedProcess(argv, 0, b'', b'')
        if argv[:3] == ['perf', 'script', '--ns']:
            self.calls.append(argv)
            self.exported = Path(argv[argv.index('-i') + 1]).read_bytes()
            return subprocess.CompletedProcess(argv, 0, self.exported, b'')
        return super().run(argv)


class CaptureLedgerTests(unittest.TestCase):
    setUp = test_tools.ToolsTest.setUp
    args = test_tools.ToolsTest.args
    archive = test_tools.ToolsTest.archive
    resolved = test_tools.ToolsTest.resolved
    collect_args = test_tools.ToolsTest.collect_args

    def prepared(self):
        norm = fixture()
        norm.update(source_identity=self.profile['source_identity'], build_id='aabb',
                    image_sha256=r.sha(self.image.read_bytes()), sources=self.profile['sources'])
        self.profile['sites'] = {}
        for event, site in norm['sites'].items():
            kind = site['kind']
            # Capture explicit canonical ledger operands; no alias or implicit ID.
            serialized = json.dumps(site).replace('raw_next_epoch', 'next_allocation_epoch').replace(
                'raw_next', 'next_notif').replace('raw_', '')
            new = json.loads(serialized)
            new['source_file'] = 'net.c'
            new['definition'] = new['definition'].replace('synthetic_func+4', 'synthetic_' + kind + '+4')
            new['definition_sha256'] = r.sha(new['definition'].encode())
            norm['sites'][event] = new
            role = {'unaccount': 'unaccount_loop', 'retirement': 'retirement_loop'}.get(kind, kind)
            self.profile['sites'][kind] = {
                'role': role, 'source_file': 'net.c', 'location': 'synthetic_func:4',
                'rationale': 'synthetic fixture, NOT source qualification',
                'operands': {key: 'fake->' + key for key in new['operands']}}
        self.os = LedgerOS(norm)
        resolved, args = self.resolved()
        ca = self.collect_args(resolved, args)
        ca.normalization_profile = str(self.root / 'normalization.json')
        ca.attempt_id = 'external-run/row/1'
        self.pin(ca, norm)
        return ca, norm

    def pin(self, args, profile):
        raw = r.encoded(profile)
        Path(args.normalization_profile).write_bytes(raw)
        args.normalization_sha256 = r.sha(raw)

    def run_capture(self, args):
        output = self.archive()
        code = r.finish(output, lambda: collect.collect(output, args))
        return code, output

    def test_actual_capture_to_ledger_and_raw_provenance(self):
        args, norm = self.prepared()
        code, output = self.run_capture(args)
        self.assertEqual(code, 0)
        result = json.loads((output.root / 'ledger-result.json').read_bytes())
        self.assertEqual(result['status'], 'ledger_consistent')
        self.assertFalse(result['live_qualified'])
        self.assertFalse(result['child_identity_verified'])
        self.assertFalse(result['attempt_complete'])
        self.assertEqual(result['attempt_id'], args.attempt_id)
        self.assertEqual(result['normalization']['ledger']['charged_pages'], 3)
        raw = (output.root / 'perf.script').read_bytes()
        self.assertEqual(raw, self.os.exported)
        self.assertEqual(raw, (output.root / 'perf.data').read_bytes())
        self.assertEqual(result['capture_raw_sha256'], r.sha(raw))
        self.assertEqual((output.root / 'normalization-profile.json').read_bytes(), r.encoded(norm))
        self.assertEqual(''.join(ref['raw'] for ref in result['sample_refs']).encode(), raw)
        self.assertNotIn(b'synthetic:binding:', raw)
        self.assertIn(b'synthetic:binding:', (output.root / 'perf.mapped.script').read_bytes())
        commands = [c for c in self.os.calls if c[:2] == ['perf', 'script']]
        self.assertEqual({c[c.index('-i') + 1] for c in commands}, {str(output.root / 'perf.data')})
        self.assertIn('comm,pid,tid,cpu,time,event,trace', commands[-1])
        self.assertFalse(self.os.events)

    def test_independent_inputs_refused_before_attach(self):
        args, original = self.prepared()
        for field, value in [('build_id', 'ccdd'), ('source_mode', 'vendor'),
                             ('source_identity', 'foreign'), ('image_sha256', '0' * 64),
                             ('sources', [{'file': 'net.c', 'sha256': '0' * 64}])]:
            with self.subTest(field=field):
                norm = copy.deepcopy(original)
                norm[field] = value
                self.pin(args, norm)
                self.assertEqual(self.run_capture(args)[0], 3)
                self.assertFalse(self.os.appended)
        norm = copy.deepcopy(original)
        site = norm['sites']['synthetic:binding']
        site['definition'] = site['definition'].replace('synthetic_binding+4', 'synthetic_binding+8')
        site['definition_sha256'] = r.sha(site['definition'].encode())
        self.pin(args, norm)
        self.assertEqual(self.run_capture(args)[0], 3)
        self.assertFalse(self.os.appended)
        self.pin(args, original)
        args.normalization_sha256 = '0' * 64
        self.assertEqual(self.run_capture(args)[0], 3)
        self.assertFalse(self.os.appended)

    def test_unknown_runtime_event_retains_original_and_fails(self):
        args, _ = self.prepared()
        self.os.unknown = True
        code, output = self.run_capture(args)
        self.assertEqual(code, 4)
        result = json.loads((output.root / 'ledger-result.json').read_bytes())
        self.assertIn('unknown runtime event', result['errors'][0])
        self.assertIsNone(result['normalization'])
        self.assertEqual((output.root / 'perf.script').read_bytes(), self.os.exported)
        self.assertFalse(self.os.events)

    def test_missing_ledger_stream_retains_incomplete_result(self):
        args, _ = self.prepared()
        self.os.rows = flow()[:-2]
        code, output = self.run_capture(args)
        self.assertEqual(code, 0)
        self.assertFalse((output.root / 'terminal.json').exists())
        result = json.loads((output.root / 'ledger-result.json').read_bytes())
        self.assertEqual(result['status'], 'unestablished')
        self.assertEqual(result['normalization']['ledger']['live_pages'], 3)
        self.assertFalse(result['normalization']['ledger']['reconciliation_complete'])
        self.assertFalse(self.os.events)

    def test_required_roles_remain_required_and_unknown_roles_rejected(self):
        args, _ = self.prepared()
        for role in r.ROLES:
            profile = copy.deepcopy(self.profile)
            profile['sites'] = {key: value for key, value in profile['sites'].items()
                                if value['role'] != role}
            with self.assertRaises(r.Blocked):
                r.reviewed_roles(profile)
        profile = copy.deepcopy(self.profile)
        profile['sites']['extra'] = {'role': 'guessed_epoch'}
        with self.assertRaises(r.Blocked):
            r.reviewed_roles(profile)

    def test_no_charge_refusal_bypass_and_all_or_none_options(self):
        args, _ = self.prepared()
        for outcome in ('no_charge', 'refusal', 'bypass'):
            self.os.rows = flow(outcome=outcome)
            self.assertEqual(self.run_capture(args)[0], 0)
        self.os.appended.clear()
        args.attempt_id = None
        self.assertEqual(self.run_capture(args)[0], 3)
        self.assertFalse(self.os.appended)


if __name__ == '__main__':
    unittest.main()
