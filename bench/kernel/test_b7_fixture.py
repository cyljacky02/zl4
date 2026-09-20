"""Producer-generated B7 control, NOT a reviewed kernel or Linux qualification.

Only subprocess/tracefs inputs are synthetic. resolve, collect (including
normalization_inputs/capture), normalization and finalize execute normally.
This is a capture-only diagnostic: no child is launched or attested, and the
terminal explicitly remains incomplete/unestablished. The v6.17 function names
exercise the consumer's audited-site rule, not real DWARF/source semantics.

The checked container preserves one producer archive byte-for-byte. Temporary
input paths are provenance, not rewritten after hashing. Tests regenerate the
path-independent profile/definition/mapping content and independently validate
the checked archive through public producer APIs and its complete terminal chain.
"""
import copy
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import attempt
import collect
import resolve as r
from test_normalize import fixture, flow, render
from test_tools import FakeOS

FIXTURE = Path(__file__).parent / 'fixtures' / 'b7-v617.json'
# Independently pinned input bytes, not values trusted from the container.
PROFILE_SHA256 = 'f0dbe9aaf19023200986bac2c189503d96c7dfb3390187c9a61afadced59a0ce'
NORMALIZATION_SHA256 = 'c980eb63b8803f75282ca2e4da7a6e048dc53c1f3a5a47788b77d8b1720a3643'
TOKEN = '0123456789abcdef0123456789abcdef'
ATTEMPT_ID = 'b7-control/row/1'


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


class FixtureOS(FakeOS):
    """No command reaches a subprocess; only ordinary temporary files are real."""
    def __init__(self, normalization):
        super().__init__()
        self.normalization = normalization

    def read(self, path):
        if str(path) == '/proc/sys/kernel/osrelease':
            return b'6.17.0-SYNTHETIC-B7-CONTROL\n'
        return super().read(path)

    def run(self, argv, **kwargs):
        if argv[:2] == ['perf', 'probe']:
            self.calls.append(argv)
            named = argv[-1].split('=', 1)[0]
            definitions = [self.normalization['sites'][f'synthetic:{named}{suffix}']['definition']
                           for suffix in ('', '_1')]
            return subprocess.CompletedProcess(argv, 0, ('\n'.join(definitions) + '\n').encode(), b'')
        if argv[:2] == ['perf', 'record']:
            self.calls.append(argv)
            raw = render(flow()).replace(b'raw_next_epoch', b'next_allocation_epoch').replace(
                b'raw_next', b'next_notif').replace(b'raw_', b'')
            for name, installed in self.events.items():
                body = installed.strip().split(' ', 1)[1]
                original = next(event for event, site in self.normalization['sites'].items()
                                if site['definition'].split(' ', 1)[1] == body)
                raw = raw.replace((original + ':').encode(), (name.replace('/', ':') + ':').encode())
            Path(argv[argv.index('-o') + 1]).write_bytes(raw)
            return subprocess.CompletedProcess(argv, 0, b'', b'')
        if argv[:3] == ['perf', 'script', '--ns']:
            self.calls.append(argv)
            return subprocess.CompletedProcess(argv, 0, Path(argv[argv.index('-i') + 1]).read_bytes(), b'')
        allowed = (argv in ([tool, '--version'] for tool in ('readelf', 'objdump', 'perf')) or
                   argv[:2] in (['readelf', '-n'], ['objdump', '-drw'], ['perf', 'stat']) or
                   argv[:3] == ['perf', 'script', '-D'])
        if not allowed:
            raise AssertionError('unexpected fixture command: ' + repr(argv))
        return super().run(argv)


def generate(root):
    """Generate without patching any resolver, collector or normalizer decisions."""
    image, debug, source = root / 'image', root / 'debug', root / 'source'
    image.write_bytes(b'image')
    debug.write_bytes(b'debug')
    (source / 'io_uring').mkdir(parents=True)
    sources = []
    for name in ('net.c', 'notif.c'):
        data = ('/* SYNTHETIC v6.17 control, not kernel source: ' + name + ' */\n').encode()
        (source / 'io_uring' / name).write_bytes(data)
        sources.append({'file': 'io_uring/' + name, 'sha256': digest(data)})
    profile = {
        'version': 1, 'source_mode': 'upstream', 'source_identity': 'v6.17',
        'build_id': 'aabb', 'opcode_coverage': ['SEND_ZC', 'SENDMSG_ZC'],
        'coverage_review': {key: 'SYNTHETIC control; no semantic qualification' for key in (
            'parent_notification_binding', 'sendmsg_imported_length_not_sqe_len',
            'account_refusal_and_committed_accumulation', 'every_linked_unaccount',
            'every_linked_retirement')},
        'sources': sources, 'sites': {},
        'review': {'kind': 'synthetic', 'reviewer': 'TEST ONLY',
                   'reference': 'not an independent review or production anchor',
                   'instruction_sha256': '', 'definition_sha256': {}},
    }
    for name in ('config', 'source_binding', 'accounting_audit'):
        data = ('SYNTHETIC ' + name + ': NOT authoritative\n').encode()
        path = root / name
        path.write_bytes(data)
        profile[name] = {'path': str(path), 'sha256': digest(data)}
    norm = fixture()
    norm.update(source_identity='v6.17', build_id='aabb', image_sha256=digest(b'image'), sources=sources)
    templates = norm['sites']
    norm['sites'] = {}
    for index, role in enumerate(r.ROLES):
        kind = r.LEDGER_ROLES[role]
        template = json.loads(json.dumps(templates['synthetic:' + kind]).replace(
            'raw_next_epoch', 'next_allocation_epoch').replace('raw_next', 'next_notif').replace('raw_', ''))
        release = role in ('unaccount_loop', 'retirement_loop')
        function = 'io_notif_tw_complete' if release else 'io_send_zc_prep'
        filename = 'io_uring/notif.c' if release else 'io_uring/net.c'
        template['source_file'] = filename
        profile['sites'][kind] = {
            'role': role, 'source_file': filename, 'location': function + ':' + str(index + 1),
            'rationale': 'SYNTHETIC source/operand assertion, NOT kernel qualification',
            'operands': {key: 'fake->' + key for key in template['operands']},
        }
        for inline, suffix in enumerate(('', '_1')):
            site = copy.deepcopy(template)
            event = 'synthetic:' + kind + suffix
            site['definition'] = 'p:' + event.replace(':', '/') + ' ' + function + '+' + str(
                4 * (2 * index + inline + 1)) + ' ' + ' '.join(
                    f'{name}=%ax:{spec["type"]}' for name, spec in site['operands'].items())
            site['definition_sha256'] = digest(site['definition'].encode())
            norm['sites'][event] = site
    adapter = FixtureOS(norm)
    profile_path = root / 'profile.json'
    def options():
        profile_path.write_bytes(r.encoded(profile))
        return SimpleNamespace(profile=str(profile_path), profile_sha256=digest(profile_path.read_bytes()),
                               image=str(image), debug=str(debug), source=str(source))
    first = r.Archive(root / 'candidate', adapter)
    with unittest.TestCase().assertRaises(r.Blocked):
        r.resolve(first, options())
    candidate = json.loads((first.root / 'resolved.json').read_bytes())
    profile['review'].update(kind='human-reviewed-kernel',
        instruction_sha256=candidate['disassembly_sha256'],
        definition_sha256={name: digest(r.encoded(defs)) for name, defs in candidate['definitions'].items()})
    resolved = r.Archive(root / 'resolved', adapter)
    args = options()
    r.resolve(resolved, args)
    norm_path = root / 'normalization.json'
    norm_path.write_bytes(r.encoded(norm))
    capture_args = SimpleNamespace(resolved=str(resolved.root), profile_sha256=args.profile_sha256,
        runtime_image=str(image), tracefs=str(root / 'tracefs'), seconds=0.01, preflight=False,
        normalization_profile=str(norm_path), normalization_sha256=digest(norm_path.read_bytes()),
        attempt_id=ATTEMPT_ID)
    archive = r.Archive(root / 'capture', adapter)
    with patch('collect.uuid.uuid4', return_value=SimpleNamespace(hex=TOKEN)), patch(
            'collect.time.monotonic_ns', return_value=12000001000):
        if collect.collect(archive, capture_args) != 0:
            raise AssertionError('capture failed')
        if adapter.events:
            raise AssertionError('owned probes not cleaned up')
        archive.save('kernel-osrelease', adapter.read('/proc/sys/kernel/osrelease'))
        context = attempt.AttemptContext(attempt.AttemptIdentity(TOKEN, ATTEMPT_ID))
        # Supply the same record field run_selftest_attempt writes from its
        # verified normalization binding. No child execution is claimed here.
        context.record['profile_sha256'] = capture_args.normalization_sha256
        context.fail(r.Blocked(r.SITES, 'capture-only B7 control; child qualification not attempted'),
                     'fixture-scope', attempt.CauseKind.QUALIFICATION)
        attempt.persist_envelope(archive, context)
        if attempt.finalize(archive, context, []) != r.CODES[r.SITES]:
            raise AssertionError('capture-only control unexpectedly complete')
    terminal = attempt.read_terminal(archive.root)
    if terminal.get('status') != 'unestablished' or terminal['attempt_complete']:
        raise AssertionError('generated terminal chain failed validation')
    files, hex_files = {}, {}
    for path in sorted(archive.root.iterdir()):
        data = path.read_bytes()
        if path.name == 'runtime-notes':
            hex_files[path.name] = data.hex()
        else:
            files[path.name] = data.decode('utf-8')
    return {'schema': 'zl4-b7-test-fixture', 'version': 1, 'tag': 'v6.17',
            'provenance': 'Synthetic OS inputs; producer-generated capture-only archive; NOT qualification',
            'files': files, 'hex_files': hex_files}


def unpack(container, root):
    for name, text in container['files'].items():
        (root / name).write_bytes(text.encode())
    for name, text in container['hex_files'].items():
        (root / name).write_bytes(bytes.fromhex(text))


def profile_content(profile):
    result = copy.deepcopy(profile)
    for name in ('config', 'source_binding', 'accounting_audit'):
        del result[name]['path']
    return result


class B7FixtureTests(unittest.TestCase):
    def test_checked_archive_public_review_normalization_and_terminal(self):
        container = json.loads(FIXTURE.read_bytes())
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            unpack(container, root)
            raw = (root / 'profile.json').read_bytes()
            norm_raw = (root / 'normalization-profile.json').read_bytes()
            self.assertEqual(digest(raw), PROFILE_SHA256)
            self.assertEqual(digest(norm_raw), NORMALIZATION_SHA256)
            profile = json.loads(raw)
            candidate = json.loads((root / 'input-resolved.json').read_bytes())
            self.assertEqual(candidate['profile_sha256'], PROFILE_SHA256)
            r.check_review(profile, candidate)
            args = SimpleNamespace(normalization_profile=str(root / 'normalization-profile.json'),
                normalization_sha256=NORMALIZATION_SHA256, attempt_id=ATTEMPT_ID)
            scratch = r.Archive(root / 'validation', FixtureOS(json.loads(norm_raw)))
            binding = collect.normalization_inputs(scratch, args, candidate, profile)
            self.assertEqual(len(binding['profile']['sites']), 14)
            mapping = json.loads((root / 'runtime-mapping.json').read_bytes())
            self.assertEqual(len({site['original_site'] for site in mapping.values()}), 14)
            self.assertEqual(set(site['original_site'] for site in mapping.values()), set(binding['profile']['sites']))
            terminal = attempt.read_terminal(root)
            self.assertEqual(terminal['status'], 'unestablished')
            self.assertFalse(terminal['attempt_complete'])
            self.assertFalse(terminal['live_qualified'])
            material = json.loads((root / 'attempt-material.json').read_bytes())
            self.assertEqual(material['profile_sha256'], NORMALIZATION_SHA256)
            self.assertNotEqual(material['profile_sha256'], PROFILE_SHA256)
            self.assertEqual(digest((root / 'attempt-material.json').read_bytes()), terminal['material_sha256'])
            for name, expected in material['artifacts'].items():
                self.assertEqual(digest((root / name).read_bytes()), expected, name)
            ownership = json.loads((root / 'ownership.json').read_bytes())
            self.assertEqual(len(ownership['events']), 14)
            for name, _ in ownership['events']:
                self.assertIn(name.split('/')[1] + '.format', material['artifacts'])
            self.assertEqual(collect.note_build_id((root / 'runtime-notes').read_bytes()), profile['build_id'])
            # A changed checked artifact cannot retain terminal authority.
            (root / 'accounting_audit').write_bytes(b'changed')
            self.assertEqual(attempt.read_terminal(root)['status'], 'incomplete')

    def test_regenerate_path_independent_control_through_public_pipeline(self):
        checked = json.loads(FIXTURE.read_bytes())
        with tempfile.TemporaryDirectory() as directory:
            generated = generate(Path(directory))
        for name in ('normalization-profile.json', 'ownership.json', 'runtime-mapping.json',
                     'config', 'source_binding', 'accounting_audit', 'boot-id', 'kernel-osrelease'):
            self.assertEqual(generated['files'][name], checked['files'][name], name)
        self.assertEqual(generated['hex_files'], checked['hex_files'])
        self.assertEqual(profile_content(json.loads(generated['files']['profile.json'])),
                         profile_content(json.loads(checked['files']['profile.json'])))
        actual = json.loads(generated['files']['input-resolved.json'])
        expected = json.loads(checked['files']['input-resolved.json'])
        for doc in (actual, expected):
            for field in ('image', 'debug', 'source', 'profile_sha256'):
                del doc[field]
        self.assertEqual(actual, expected)
        result = json.loads(generated['files']['ledger-result.json'])
        self.assertEqual(result['status'], 'ledger_consistent')
        self.assertFalse(result['child_identity_verified'])
        self.assertEqual(json.loads(generated['files']['terminal.json'])['status'], 'unestablished')


if __name__ == '__main__':
    unittest.main()
