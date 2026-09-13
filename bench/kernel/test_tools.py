"""Synthetic OS behavior tests, not kernel measurements or a live self-test."""
import json
from pathlib import Path
import struct
import subprocess
import tempfile
from types import SimpleNamespace
import unittest

import collect
import resolve as r


class FakeOS(r.OS):
    def __init__(self):
        self.calls = []
        self.events = {}
        self.appended = []
        self.missing = None
        self.optimized = False
        self.fail_install = None
        self.installs = 0
        self.lost = False
        self.no_data = False
        self.misses = 0
        self.access = True
        self.bad_id = False
        self.drop_output = False
        self.stderr_lost = False

    def run(self, argv):
        self.calls.append(argv)
        if argv[0] == self.missing:
            raise FileNotFoundError(argv[0])
        out = b'version test\n'
        err = b''
        code = 0
        if argv[:2] == ['readelf', '-n']:
            out = b'Build ID: aabb\n'
            if self.bad_id and str(argv[-1]).endswith('debug'):
                out = b'Build ID: ccdd\n'
        elif argv[:2] == ['objdump', '-drw']:
            out = b'synthetic disassembly, not real offsets\n'
        elif argv[:2] == ['perf', 'probe']:
            role = argv[-1].split('=', 1)[0]
            operands = argv[-1].split()[1:]
            fields = ' '.join(x.split('=')[0] + '=%ax:u64' for x in operands)
            out = (f'p:probe/{role} fake_function+1 {fields}\n'
                   f'p:probe/{role}_1 fake_function+2 {fields}\n').encode()
            if self.optimized:
                err = b'variable optimized out\n'
        elif argv[:2] == ['perf', 'record']:
            if not self.no_data:
                Path(argv[argv.index('-o') + 1]).write_bytes(b'synthetic perf file')
            if self.stderr_lost:
                err = b'perf: dropped 3 records\n'
        elif argv[:2] == ['perf', 'script']:
            out = b'PERF_RECORD_SAMPLE synthetic\n'
            if self.lost:
                out += b'PERF_RECORD_LOST 10\n'
        return subprocess.CompletedProcess(argv, code, out, err)

    def writable(self, path):
        if not self.access:
            raise PermissionError('tracefs denied')

    def read(self, path):
        p = Path(path)
        if str(path) == '/sys/kernel/notes':
            return struct.pack('=III', 4, 2, 3) + b'GNU\0\xaa\xbb\0\0'
        if str(path) == '/proc/sys/kernel/random/boot_id':
            return b'test-boot'
        if p.name == 'kprobe_events':
            return ''.join(self.events.values()).encode()
        if p.name == 'kprobe_profile':
            return ''.join(f'{name.split("/")[-1]} 1 {int(self.misses)}\n' for name in self.events).encode()
        if p.name == 'trace_clock':
            return b'[mono]'
        if p.name == 'format':
            return b'name: synthetic\nfield:unsigned long notif; offset:8; size:8;\n'
        return super().read(path)

    def append(self, path, data):
        self.appended.append(data)
        line = data.decode()
        if line.startswith('-:'):
            self.events.pop(line[2:].strip(), None)
        else:
            self.installs += 1
            name = line.split()[0][2:]
            self.events[name] = line
            if self.installs == self.fail_install:
                raise OSError('partial setup (event installed before error)')

    def write(self, path, data):
        if self.drop_output and Path(path).name == 'raw-events.txt':
            raise OSError('disk full')
        super().write(path, data)


class ToolsTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.os = FakeOS()
        self.image = self.root / 'image'
        self.debug = self.root / 'debug'
        self.image.write_bytes(b'image')
        self.debug.write_bytes(b'debug')
        self.source = self.root / 'source'
        self.source.mkdir()
        (self.source / 'net.c').write_bytes(b'synthetic source')
        audit = self.root / 'audit'
        audit.write_bytes(b'synthetic audit: NOT authoritative')
        binding = {'path': str(audit), 'sha256': r.sha(audit.read_bytes())}
        self.profile = {
            'version': 1, 'source_mode': 'upstream', 'source_identity': 'test-only',
            'opcode_coverage': ['SEND_ZC', 'SENDMSG_ZC'],
            'coverage_review': {key: 'test-only, no semantic claim' for key in (
                'parent_notification_binding', 'sendmsg_imported_length_not_sqe_len',
                'account_refusal_and_committed_accumulation', 'every_linked_unaccount',
                'every_linked_retirement')}, 
            'source_binding': binding, 'accounting_audit': binding, 'config': binding,
            'build_id': 'aabb',
            'sources': [{'file': 'net.c', 'sha256': r.sha(b'synthetic source')}],
            'sites': {role: {'role': role, 'source_file': 'net.c', 'location': 'fake_function:1',
                            'rationale': 'synthetic test rationale, not semantic evidence',
                            'operands': {key: 'fake->' + key for key in fields}}
                      for role, fields in r.ROLES.items()},
            'review': {'kind': 'synthetic', 'reviewer': 'fixture', 'reference': 'fixture',
                       'instruction_sha256': '', 'definition_sha256': {}},
        }
        self.profile_path = self.root / 'profile.json'
        self.counter = 0

    def args(self):
        self.profile_path.write_bytes(r.encoded(self.profile))
        return SimpleNamespace(profile=str(self.profile_path),
                               profile_sha256=r.sha(self.profile_path.read_bytes()),
                               image=str(self.image), debug=str(self.debug), source=str(self.source))

    def archive(self):
        self.counter += 1
        return r.Archive(self.root / f'out-{self.counter}', self.os)

    def resolved(self):
        # First pass archives generated candidates but cannot ARM. The second
        # pass simulates an external review only to exercise the hash checks.
        arc = self.archive()
        self.assertEqual(r.finish(arc, lambda: r.resolve(arc, self.args())), 3)
        candidate = json.loads((arc.root / 'resolved.json').read_bytes())
        self.profile['review'].update(kind='human-reviewed-kernel',
            instruction_sha256=candidate['disassembly_sha256'],
            definition_sha256={key: r.sha(r.encoded(value))
                               for key, value in candidate['definitions'].items()})
        args = self.args()
        arc = self.archive()
        self.assertEqual(r.finish(arc, lambda: r.resolve(arc, args)), 0)
        return arc, args

    def collect_args(self, arc, args):
        return SimpleNamespace(resolved=str(arc.root), profile_sha256=args.profile_sha256,
            runtime_image=str(self.image), tracefs=str(self.root / 'tracefs'),
            seconds=0.01, preflight=False)

    def assert_not_live(self, arc):
        status = json.loads((arc.root / 'status.json').read_bytes())
        self.assertEqual(status['live_selftest'], 'not-run')
        self.assertEqual(status['acceptance'], 'not-established')

    def test_multiple_inline_definitions_retained_and_synthetic_blocked(self):
        arc = self.archive()
        self.assertEqual(r.finish(arc, lambda: r.resolve(arc, self.args())), 3)
        defs = json.loads((arc.root / 'definitions.json').read_bytes())
        self.assertEqual(set(defs), set(r.ROLES))
        self.assertTrue(all(len(value) == 2 for value in defs.values()))
        self.assertEqual(len([c for c in self.os.calls if c[:2] == ['perf', 'probe']]), 7)
        self.assert_not_live(arc)

    def test_optimized_out_attempts_every_site_archives_errors(self):
        self.os.optimized = True
        arc = self.archive()
        self.assertEqual(r.finish(arc, lambda: r.resolve(arc, self.args())), 3)
        self.assertEqual(len([c for c in self.os.calls if c[:2] == ['perf', 'probe']]), 7)
        self.assertTrue(any(b'optimized out' in p.read_bytes() for p in arc.root.glob('*.stderr')))
        self.assert_not_live(arc)

    def test_missing_tool_class(self):
        self.os.missing = 'perf'
        arc = self.archive()
        self.assertEqual(r.finish(arc, lambda: r.resolve(arc, self.args())), 2)
        self.assert_not_live(arc)

    def test_image_build_id_mismatch(self):
        self.os.bad_id = True
        arc = self.archive()
        self.assertEqual(r.finish(arc, lambda: r.resolve(arc, self.args())), 3)

    def test_source_hash_mismatch(self):
        (self.source / 'net.c').write_bytes(b'changed')
        arc = self.archive()
        self.assertEqual(r.finish(arc, lambda: r.resolve(arc, self.args())), 3)

    def test_multiple_named_sites_for_opcode_paths(self):
        import copy
        self.profile['sites']['sendmsg_binding'] = copy.deepcopy(self.profile['sites']['binding'])
        arc, _ = self.resolved()
        candidate = json.loads((arc.root / 'resolved.json').read_bytes())
        self.assertIn('sendmsg_binding', candidate['definitions'])
        self.assertEqual(len(candidate['definitions']), 8)

    def test_missing_profile_class(self):
        args = self.args()
        self.profile_path.unlink()
        arc = self.archive()
        self.assertEqual(r.finish(arc, lambda: r.resolve(arc, args)), 3)
        self.assert_not_live(arc)

    def test_vendor_requires_audit(self):
        self.profile['source_mode'] = 'vendor'
        arc = self.archive()
        self.assertEqual(r.finish(arc, lambda: r.resolve(arc, self.args())), 3)

    def test_missing_and_duplicate_operands_rejected(self):
        for text in (b'p:probe/a f+1 notif=%ax\n',
                     b'p:probe/a f+1 notif=%ax notif=%bx\n', b'no definition\n'):
            with self.assertRaises(r.Blocked):
                r.definitions(text, 'binding', r.ROLES['binding'])

    def test_reviewed_hash_tampering_blocks_preflight(self):
        arc, args = self.resolved()
        doc = json.loads((arc.root / 'resolved.json').read_bytes())
        doc['definitions']['binding'][0] += ' bogus=%bx'
        (arc.root / 'resolved.json').write_bytes(r.encoded(doc))
        output = self.archive()
        self.assertEqual(r.finish(output, lambda: collect.collect(output, self.collect_args(arc, args))), 3)
        self.assertFalse(self.os.appended)

    def test_runtime_image_mutation_rejected(self):
        arc, args = self.resolved()
        self.image.write_bytes(b'changed')
        output = self.archive()
        self.assertEqual(r.finish(output, lambda: collect.collect(output, self.collect_args(arc, args))), 3)
        self.assertFalse(self.os.appended)

    def test_missing_tracefs_access_preflight(self):
        arc, args = self.resolved()
        self.os.access = False
        output = self.archive()
        self.assertEqual(r.finish(output, lambda: collect.collect(output, self.collect_args(arc, args))), 2)
        self.assertFalse(self.os.appended)

    def test_preflight_never_installs(self):
        arc, args = self.resolved()
        ca = self.collect_args(arc, args)
        ca.preflight = True
        output = self.archive()
        self.assertEqual(r.finish(output, lambda: collect.collect(output, ca)), 0)
        self.assertFalse(self.os.appended)
        self.assert_not_live(output)

    def test_systemwide_monotonic_capture_and_owned_cleanup(self):
        arc, args = self.resolved()
        self.os.events['foreign/keep'] = 'p:foreign/keep function\n'
        output = self.archive()
        self.assertEqual(r.finish(output, lambda: collect.collect(output, self.collect_args(arc, args))), 0)
        command = next(c for c in self.os.calls if c[:2] == ['perf', 'record'])
        self.assertIn('-a', command)
        self.assertEqual(command[command.index('--clockid') + 1], 'mono')
        self.assertNotIn('-p', command)
        self.assertEqual(set(self.os.events), {'foreign/keep'})
        self.assertEqual(len(list(output.root.glob('*.format'))), 14)
        self.assert_not_live(output)

    def test_partial_setup_cleanup(self):
        arc, args = self.resolved()
        self.os.fail_install = 2
        output = self.archive()
        self.assertEqual(r.finish(output, lambda: collect.collect(output, self.collect_args(arc, args))), 2)
        self.assertFalse(self.os.events)
        self.assertEqual(len(json.loads((output.root / 'cleanup.json').read_bytes())['attempted']), 2)
        self.assert_not_live(output)

    def test_duplicate_setup_does_not_delete_foreign_event(self):
        arc, args = self.resolved()
        candidate = json.loads((arc.root / 'resolved.json').read_bytes())
        token = 'a' * 32
        name = f'zl4_{token}/zl4_{token}_binding_0'
        self.os.events[name] = f'p:{name} preexisting\n'
        output = self.archive()
        self.assertEqual(r.finish(output, lambda: collect.capture(output, self.collect_args(arc, args), candidate, token)), 2)
        self.assertIn(name, self.os.events)
        self.assertFalse(self.os.appended)

    def test_loss_misses_missing_data_stderr_loss_and_disk_failure_cannot_pass(self):
        arc, args = self.resolved()
        for flag in ('lost', 'misses', 'no_data', 'stderr_lost', 'drop_output'):
            with self.subTest(flag=flag):
                setattr(self.os, flag, True)
                output = self.archive()
                self.assertEqual(r.finish(output, lambda: collect.collect(output, self.collect_args(arc, args))), 4)
                self.assertFalse(self.os.events)
                self.assert_not_live(output)
                setattr(self.os, flag, False)

    def test_runtime_note_parsing(self):
        self.assertEqual(collect.note_build_id(self.os.read('/sys/kernel/notes')), 'aabb')
        for bad in (b'', b'bad', struct.pack('=III', 4, 100, 3) + b'GNU\0'):
            with self.assertRaises(r.Blocked):
                collect.note_build_id(bad)

    def test_output_directory_never_reused(self):
        arc = self.archive()
        with self.assertRaises(FileExistsError):
            r.Archive(arc.root, self.os)


if __name__ == '__main__':
    unittest.main()
