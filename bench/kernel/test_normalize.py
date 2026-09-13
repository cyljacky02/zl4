"""Synthetic actual-shaped perf text only: no reviewed/live-capable sites exist."""
import json
from pathlib import Path
import tempfile
import unittest

import ledger
import normalize as n


def encoded(value):
    return json.dumps(value, sort_keys=True).encode()


def fixture():
    profile = {'version': 2, 'source_mode': 'upstream', 'source_identity': 'synthetic-test-only',
               'build_id': 'abcd', 'image_sha256': 'a' * 64,
               'sources': [{'file': 'io_uring/notif.c', 'sha256': 'b' * 64}],
               'review': {'kind': 'human-reviewed-kernel', 'reviewer': 'synthetic fixture label only',
                          'reference': 'NOT an authenticated review'}, 'sites': {}}
    for kind, schema in ledger.SCHEMAS.items():
        site = {'kind': kind, 'source_file': 'io_uring/notif.c', 'semantics': 'synthetic ' + kind,
                'operands': {}, 'fields': {}}
        for field in sorted((schema | ledger.COMMON) - n.ENVELOPE):
            semantic = 'synthetic observed ' + field
            if field == 'next':
                site['fields'][field] = {'notif': 'raw_next', 'allocation_epoch': 'raw_next_epoch',
                                         'null_pointer': 0, 'semantic': semantic}
                names = ['raw_next', 'raw_next_epoch']
            else:
                site['fields'][field] = {'operand': 'raw_' + field, 'semantic': semantic}
                names = ['raw_' + field]
            for name in names:
                typ = 's32' if field == 'rc' else 'string' if field in ('recipe', 'opcode', 'reason') else 'u64'
                site['operands'][name] = {'type': typ, 'representation': 'signed' if typ == 's32' else
                                         'text' if typ == 'string' else 'unsigned', 'semantic': semantic}
        definition = 'p:synthetic/' + kind + ' synthetic_func+4 ' + ' '.join(
            f'{name}=%ax:{spec["type"]}' for name, spec in site['operands'].items())
        site.update(definition=definition, definition_sha256=n.sha(definition.encode()))
        profile['sites']['synthetic:' + kind] = site
    return profile


def event(kind, **kwargs):
    return dict(kind=kind, notif=0xdead, allocation_epoch=1, **kwargs)


def flow(opcode='SEND_ZC', outcome='success'):
    rows = [event('binding', parent=10, ring=20, opcode=opcode, user_data=55, recipe='observed-recipe',
                  initial_balance=0), event('imported_length', imported_length=65536)]
    if outcome in ('no_charge', 'bypass'):
        rows.append(event(outcome, observed_balance=0, reason='reviewed-edge'))
    else:
        rows += [event('account_entry', invocation=7, requested_pages=3, balance_before=0),
                 event('account_outcome', invocation=7, rc=0 if outcome == 'success' else -12, observed_balance=0)]
        if outcome == 'success':
            rows.append(event('commit', invocation=7, accumulated_pages=3))
    if outcome == 'success':
        rows.append(event('unaccount', released_pages=3, observed_balance=0, next=None))
    else:
        rows.append(event('unaccount_skipped', observed_balance=0, next=None))
    rows.append(event('retirement', observed_balance=0, next=None))
    return rows


def render(rows, hex_rc=False):
    lines = []
    for index, row in enumerate(rows, 1):
        operands = []
        for field, value in row.items():
            if field == 'kind':
                continue
            if field == 'next':
                operands.extend(['raw_next=' + hex(value['notif'] if value else 0),
                                 'raw_next_epoch=' + str(value['allocation_epoch'] if value else 0)])
                continue
            raw = json.dumps(value) if isinstance(value, str) else hex(value) if field == 'notif' else str(value)
            if field == 'rc' and hex_rc and value == -12:
                raw = '-0xc'
            operands.append('raw_' + field + '=' + raw)
        lines.append(f'     child task 123/124     [002]  12.{index:09d}: synthetic:{row["kind"]}: '
                     '(ffffffff81001234) ' + ' '.join(operands))
    return ('\n'.join(lines) + '\n').encode()


class NormalizeTests(unittest.TestCase):
    def run_case(self, raw=None, profile=None, rows=None):
        profile = fixture() if profile is None else profile
        data = encoded(profile)
        return n.normalize(render(flow() if rows is None else rows) if raw is None else raw,
                           data, n.sha(data), 'attempt/1', '/capture/perf.script')

    def test_both_opcodes_and_all_accounting_branches(self):
        for opcode in ('SEND_ZC', 'SENDMSG_ZC'):
            for outcome in ('success', 'refusal', 'no_charge', 'bypass'):
                with self.subTest(opcode=opcode, outcome=outcome):
                    result = self.run_case(rows=flow(opcode, outcome))
                    self.assertEqual(result['status'], 'ledger_consistent', result['errors'])
                    self.assertFalse(result['live_qualified'])
                    self.assertFalse(result['ledger']['live_qualified'])
                    self.assertEqual(result['ledger']['charged_pages'], 3 if outcome == 'success' else 0)
                    self.assertEqual(result['ledger']['refusal_count'], int(outcome == 'refusal'))
                    for row in result['events']:
                        self.assertEqual(set(row), ledger.COMMON | ledger.SCHEMAS[row['kind']])

    def test_exact_provenance_and_no_byte_to_page_formula(self):
        result = self.run_case()
        sample = result['raw_samples'][0]
        self.assertEqual((sample['pid'], sample['tid'], sample['cpu']), (123, 124, 2))
        self.assertEqual(sample['observed_ns'], 12000000001)
        self.assertEqual(sample['operands']['raw_notif'], '0xdead')
        self.assertEqual(sample['line'], 1)
        self.assertEqual(sample['source'], '/capture/perf.script')
        self.assertEqual(sample['site_mapping'], fixture()['sites']['synthetic:binding'])
        self.assertEqual(result['ledger_context']['attempt_id'], 'attempt/1')
        self.assertEqual(result['ledger']['charged_pages'], 3)  # NOT 65536/page_size + 2
        rows = flow()
        del rows[2]['requested_pages']
        result = self.run_case(rows=rows)
        self.assertEqual(result['status'], 'invalid')
        self.assertIsNone(result['ledger'])  # submitted/imported bytes cannot repair it

    def test_signed_decimal_hex_and_explicit_twos_complement(self):
        for raw in (render(flow(outcome='refusal')), render(flow(outcome='refusal'), True)):
            result = self.run_case(raw=raw)
            self.assertEqual(result['ledger']['refusal_count'], 1)
            self.assertEqual(result['events'][3]['rc'], -12)
        profile = fixture()
        profile['sites']['synthetic:account_outcome']['operands']['raw_rc']['representation'] = 'twos-complement'
        raw = render(flow(outcome='refusal')).replace(b'raw_rc=-12', b'raw_rc=0xfffffff4')
        self.assertEqual(self.run_case(raw, profile)['status'], 'ledger_consistent')
        self.assertEqual(self.run_case(raw)['status'], 'invalid')
        self.assertEqual(self.run_case(render(flow(outcome='refusal'), True), profile)['status'], 'invalid')

    def test_reject_every_bad_line_without_skip(self):
        base = render(flow())
        cases = [base.replace(b'raw_ring=20', b'raw_ring=20 raw_ring=20'),
                 base.replace(b'raw_ring=20', b'raw_ring=20 unknown=4'),
                 base.replace(b'raw_ring=20', b''), base.replace(b'raw_ring=20', b'raw_ring=(fault)'),
                 base.replace(b'raw_ring=20', b'raw_ring=-1'),
                 base.replace(b'raw_ring=20', b'raw_ring=18446744073709551616'),
                 base.replace(b'raw_rc=0', b'raw_rc=2147483648'),
                 base.replace(b'raw_rc=0', b'raw_rc=-0'),
                 base.replace(b'12.000000001', b'12.000001'),
                 base.replace(b'synthetic:binding', b'foreign:binding'),
                 base + b'PERF_RECORD_LOST 3\n', base + b'\n', base + b'# comment\n',
                 base.replace(b'raw_ring=20', b'raw_ring=2.0')]
        for raw in cases:
            with self.subTest(raw=raw):
                result = self.run_case(raw)
                self.assertEqual(result['status'], 'invalid')
                self.assertIsNone(result['ledger'])
                self.assertEqual(len(result['raw_samples']), len(raw.decode().splitlines()))
                self.assertTrue(any('error' in row for row in result['raw_samples']))

    def test_ledger_owns_order_and_cross_cpu_ambiguity(self):
        raw = render(flow()).replace(b'[002]  12.000000002', b'[003]  12.000000001')
        result = self.run_case(raw)
        self.assertEqual(result['status'], 'unestablished')
        self.assertIn('ambiguous', result['ledger']['errors'][0])
        rows = flow()
        rows[3], rows[4] = rows[4], rows[3]
        result = self.run_case(rows=rows)
        self.assertIn('commit before', result['ledger']['errors'][0])
        rows = flow(outcome='refusal')
        del rows[-2]
        result = self.run_case(rows=rows)
        self.assertIn('without observed', result['ledger']['errors'][0])

    def test_next_requires_captured_pointer_and_epoch(self):
        raw = render(flow()).replace(b'raw_next=0x0', b'raw_next=0xbeef')
        result = self.run_case(raw)
        self.assertEqual(result['events'][-1]['next'], {'notif': 0xbeef, 'allocation_epoch': 0})
        self.assertIn('missing linked node', result['ledger']['errors'])
        raw = render(flow()).replace(b'raw_next_epoch=0', b'raw_next_epoch=9')
        self.assertEqual(self.run_case(raw)['status'], 'invalid')
        raw = render(flow()).replace(b' raw_next_epoch=0', b'')
        self.assertEqual(self.run_case(raw)['status'], 'invalid')

    def test_profile_hash_definition_hash_and_declared_types(self):
        data = encoded(fixture())
        result = n.normalize(render(flow()), data, '0' * 64, 'attempt')
        self.assertIn('SHA256 mismatch', result['errors'][0])
        for change in ('hash', 'type', 'missing', 'extra', 'v1'):
            profile = fixture()
            site = profile['sites']['synthetic:binding']
            if change == 'hash':
                site['definition_sha256'] = '0' * 64
            elif change == 'type':
                site['operands']['raw_ring']['type'] = 's32'
            elif change == 'missing':
                del site['fields']['allocation_epoch']
            elif change == 'extra':
                site['fields']['new_field'] = {'operand': 'raw_ring', 'semantic': 'bad'}
            else:
                profile['version'] = 1
            self.assertIn('unqualified profile', self.run_case(profile=profile)['errors'][0])
        duplicate = data.replace(b'"version": 2', b'"version": 2, "version": 2')
        self.assertIn('duplicate JSON key', n.normalize(b'', duplicate, n.sha(duplicate), 'a')['errors'][0])

    def test_never_guess_identity_or_accounting(self):
        for kind, field in (('binding', 'allocation_epoch'), ('binding', 'recipe'), ('binding', 'user_data'),
                            ('binding', 'initial_balance'), ('account_entry', 'invocation'),
                            ('account_entry', 'requested_pages')):
            for mapping in ({'constant': 0, 'semantic': 'convenient guess'},
                            {'operand': 'unavailable', 'semantic': 'unavailable capture'},
                            {'expression': 'len / 4096', 'semantic': 'not an observation'}):
                with self.subTest(kind=kind, field=field, mapping=mapping):
                    profile = fixture()
                    profile['sites']['synthetic:' + kind]['fields'][field] = mapping
                    result = self.run_case(profile=profile)
                    self.assertEqual(result['status'], 'unestablished')
                    self.assertIn('unqualified profile', result['errors'][0])

    def test_constants_only_edge_metadata(self):
        profile = fixture()
        site = profile['sites']['synthetic:binding']
        site['fields']['opcode'] = {'constant': 'SEND_ZC', 'semantic': 'reviewed site specific opcode'}
        del site['operands']['raw_opcode']
        site['definition'] = site['definition'].replace(' raw_opcode=%ax:string', '')
        site['definition_sha256'] = n.sha(site['definition'].encode())
        raw = render(flow()).replace(b' raw_opcode="SEND_ZC"', b'')
        self.assertEqual(self.run_case(raw, profile)['status'], 'ledger_consistent')

    def test_enum_is_explicit_no_unknown_default(self):
        profile = fixture()
        site = profile['sites']['synthetic:binding']
        site['fields']['opcode']['enum'] = {'47': 'SEND_ZC', '48': 'SENDMSG_ZC'}
        site['operands']['raw_opcode'].update(type='u8', representation='unsigned')
        site['definition'] = site['definition'].replace('raw_opcode=%ax:string', 'raw_opcode=%ax:u8')
        site['definition_sha256'] = n.sha(site['definition'].encode())
        raw = render(flow()).replace(b'raw_opcode="SEND_ZC"', b'raw_opcode=0x2f')
        self.assertEqual(self.run_case(raw, profile)['status'], 'ledger_consistent')
        self.assertEqual(self.run_case(raw.replace(b'raw_opcode=0x2f', b'raw_opcode=49'), profile)['status'], 'invalid')

    def test_linked_notifications_and_captured_reuse_epochs(self):
        first = flow()
        second = flow('SENDMSG_ZC', 'no_charge')
        for row in second:
            row['notif'] = 0xbeef
            row['allocation_epoch'] = 8
        for row in first[-2:]:
            row['next'] = {'notif': 0xbeef, 'allocation_epoch': 8}
        self.assertEqual(self.run_case(rows=first + second)['status'], 'ledger_consistent')
        reused = flow()
        for row in reused:
            row['allocation_epoch'] = 2
        self.assertEqual(self.run_case(rows=flow() + reused)['status'], 'ledger_consistent')
        reused[0]['allocation_epoch'] = 1
        self.assertEqual(self.run_case(rows=flow() + reused)['status'], 'invalid')

    def test_malformed_sample_retains_header_and_duplicate_tokens(self):
        raw = render(flow()).replace(b'raw_ring=20', b'raw_ring=20 raw_ring=21')
        result = self.run_case(raw)
        sample = result['raw_samples'][0]
        self.assertEqual(sample['tid'], 124)
        self.assertEqual(sample['cpu'], 2)
        self.assertEqual(sample['event'], 'synthetic:binding')
        self.assertEqual(sample['site_mapping'], fixture()['sites']['synthetic:binding'])
        self.assertEqual([t['raw_value'] for t in sample['operand_tokens'] if t['name'] == 'raw_ring'],
                         ['20', '21'])

    def test_aliasing_epoch_to_pointer_is_unqualified(self):
        profile = fixture()
        site = profile['sites']['synthetic:binding']
        site['fields']['allocation_epoch']['operand'] = 'raw_notif'
        del site['operands']['raw_allocation_epoch']
        site['definition'] = site['definition'].replace(' raw_allocation_epoch=%ax:u64', '')
        site['definition_sha256'] = n.sha(site['definition'].encode())
        result = self.run_case(profile=profile)
        self.assertIn('aliased ledger operand', result['errors'][0])

    def test_empty_input_is_not_consistent(self):
        self.assertEqual(self.run_case(b'')['status'], 'unestablished')

    def test_cli_exclusive_json_and_input_unchanged(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            profile = encoded(fixture())
            (root / 'profile.json').write_bytes(profile)
            raw = render(flow())
            (root / 'perf.script').write_bytes(raw)
            args = ['--perf-script', str(root / 'perf.script'), '--profile', str(root / 'profile.json'),
                    '--expected-profile-sha256', n.sha(profile), '--attempt', 'attempt/1',
                    '--output', str(root / 'result.json')]
            self.assertEqual(n.main(args), 0)
            output = (root / 'result.json').read_bytes()
            self.assertEqual(json.loads(output)['status'], 'ledger_consistent')
            with self.assertRaises(FileExistsError):
                n.main(args)
            self.assertEqual((root / 'result.json').read_bytes(), output)
            self.assertEqual((root / 'perf.script').read_bytes(), raw)


if __name__ == '__main__':
    unittest.main()
