"""Portable injected durability tests, not Linux execution or A7 admission."""
import copy
import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import incarnations as ledger


class Durability:
    def __init__(self):
        self.calls = []
        self.fail = None

    def file(self, fd):
        self.calls.append('file')
        if self.fail == 'file': raise OSError('injected file fsync')
        os.fsync(fd)

    def directory(self, path):
        self.calls.append('directory')
        if self.fail == 'directory': raise OSError('injected directory fsync')


class Incarnations(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.path = self.root / 'incarnations.jsonl'
        self.durability = Durability()
        self.tick = 100
        self.identity = dict(boot_id='boot', procfs_ns=dict(device=1, inode=2), tgid=22, tid=22, start_ticks=8)
        self.scope = dict(cgroup='/attempt/producers', device=3, inode=4)
        self.replacement = dict(actor_id='p-replacement', executable_sha256='a'*64,
                                config_sha256='b'*64, expected_config=dict(slots=4), argv=['proxy', '--config', 'config'],
                                component=dict(component_id='p', role='proxy', cpus=[0],
                                               applicability='external-unique-ownership-v1'))
        self.args = dict(attempt_id='run/row/1', plan_sha256='c'*64,
                         envelope=dict(start_ns=1, deadline_ns=1000),
                         predecessor=dict(actor_id='p', pid=11, run_id='1'*32),
                         replacement=self.replacement, durability=self.durability, clock=lambda: self.tick)
        self.owner = ledger.IncarnationLedger(self.path, **self.args)
        self.addCleanup(self.owner.close)
        self.proof = dict(pid=22, executable_sha256='a'*64, config_sha256='b'*64,
                          run_id='2'*32, old_run_id='1'*32, effective_view=dict(slots=4))

    def register(self):
        self.tick += 1
        self.owner.registered(22, self.identity, self.replacement['argv'], self.scope)

    def report(self, proof=None):
        path = self.root / 'output/recovery/recovery-result.json'
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(dict(milestones={'readiness': {'observed_ns': 90}},
                                       startup_proof=proof or self.proof, interrupted_connections=['x'*100]*10000)))
        return path

    def observe(self):
        self.tick += 1
        self.owner.observed(self.report(), self.proof, [self.identity])

    def witness(self, run_id='2'*32):
        receipt = dict(version=1, **self.scope, start_ns=1, deadline_ns=1000,
                       collector_pid=33, admission_closed=True, observed_empty_ns=100,
                       kill_attempted=True, kill_requested=True, kill_failed=False)
        from test_acquisition_evidence import write_final_witness
        directory = self.root / 'output/stream-archives/p-replacement'
        with patch('time.monotonic_ns', return_value=self.tick):
            write_final_witness(directory, 'p-replacement', 22, bytes.fromhex(run_id), receipt)
        return directory.with_name(directory.name + '.final.json')

    def test_complete_and_source_hashes_without_read_bytes(self):
        self.register()
        with patch.object(Path, 'read_bytes', side_effect=AssertionError('whole-file read')):
            self.observe()
            self.tick += 1
            self.owner.final_prefix(self.witness())
        state = ledger.read_ledger(self.path)
        self.assertTrue(all(state['complete'].values()))
        self.assertEqual(state['observed']['report']['name'], 'output/recovery/recovery-result.json')
        self.assertGreater(state['observed']['report']['bytes'], 1000000)
        self.assertEqual(self.durability.calls, ['file', 'directory']*4)
        self.assertNotIn('present', state)
        rows = self.path.read_text().splitlines()
        self.assertEqual(json.loads(rows[2])['observed_ns'], 102)

    def test_logical_slot_is_declared_before_concrete_replacement_and_never_rewritten(self):
        before = ledger.read_ledger(self.path)['declared']
        self.assertEqual(before['replacement']['component'],
                         dict(component_id='p', role='proxy', cpus=[0],
                              applicability='external-unique-ownership-v1'))
        self.assertNotIn('identity', before['replacement'])
        self.register()
        self.observe()
        after = ledger.read_ledger(self.path)
        self.assertEqual(after['declared'], before)
        self.assertEqual(after['registered']['identity'], self.identity)
        self.assertNotIn('applicable', after)

    def test_prefix_and_exclusive_creation(self):
        self.assertEqual(ledger.read_ledger(self.path)['complete'],
                         dict(declared=True, registered=False, observed=False, final_prefix=False))
        with self.assertRaises(FileExistsError): ledger.IncarnationLedger(self.path, **self.args)
        self.register()
        self.assertFalse(ledger.read_ledger(self.path)['complete']['observed'])

    def test_declaration_detaches_mutable_inputs(self):
        self.replacement['argv'][0] = 'foreign'
        with self.assertRaises(ValueError): self.register()
        self.assertFalse(ledger.read_ledger(self.path)['complete']['registered'])

    def test_duplicate_registration_poisoned(self):
        self.register()
        with self.assertRaises(ValueError): self.register()
        with self.assertRaises(ValueError): self.observe()
        self.assertFalse(ledger.read_ledger(self.path)['complete']['observed'])

    def test_bound_reader_rehashes_sources_and_checks_prearmed_declaration(self):
        declaration = ledger.read_ledger(self.path)['declared']
        self.register()
        self.observe()
        self.owner.final_prefix(self.witness())
        bound = ledger.read_bound_ledger(self.path, declaration)
        self.assertEqual(bound['observed_ns']['registered'], 101)
        self.assertEqual(bound['final_witness']['name'], 'p-replacement')
        foreign = copy.deepcopy(declaration)
        foreign['attempt_id'] = 'other/row/1'
        with self.assertRaisesRegex(ValueError, 'declaration'):
            ledger.read_bound_ledger(self.path, foreign)
        with (self.root / bound['observed']['report']['name']).open('ab') as stream:
            stream.write(b' ')
        with self.assertRaisesRegex(ValueError, 'source'):
            ledger.read_bound_ledger(self.path, declaration)

    def test_report_proof_must_match_actual(self):
        self.register()
        wrong = dict(self.proof, run_id='3'*32)
        with self.assertRaises(ValueError): self.owner.observed(self.report(wrong), self.proof, [self.identity])

    def test_proof_rejects_old_run(self):
        self.register()
        self.proof['run_id'] = '1'*32
        with self.assertRaises(ValueError): self.observe()

    def test_external_identity_required(self):
        self.register()
        with self.assertRaises(ValueError): self.owner.observed(self.report(), self.proof, [])

    def test_foreign_final_stream(self):
        self.register(); self.observe()
        with self.assertRaises(ValueError): self.owner.final_prefix(self.witness('3'*32))

    def test_unobserved_final_does_not_fabricate_recovery(self):
        self.register()
        self.owner.final_prefix(self.witness())
        self.assertFalse(ledger.read_ledger(self.path)['complete']['observed'])
        self.assertTrue(ledger.read_ledger(self.path)['complete']['final_prefix'])

    def test_scope_mismatch(self):
        self.register(); self.observe()
        self.scope['inode'] = 99
        with self.assertRaises(ValueError): self.owner.final_prefix(self.witness())

    def test_escape_and_explicit_name(self):
        self.register()
        with self.assertRaises(ValueError):
            self.owner.observed(self.report(), self.proof, [self.identity], source_name='../result.json')

    def test_hardlink_source(self):
        self.register()
        path = self.report()
        os.link(path, self.root / 'alias')
        with self.assertRaises(ValueError): self.owner.observed(path, self.proof, [self.identity])

    def test_source_mutation_during_streamed_read(self):
        self.register()
        path = self.report()
        original = os.read
        mutated = False
        def mutate_on_eof(fd, size):
            nonlocal mutated
            result = original(fd, size)
            if not result and not mutated:
                mutated = True
                with path.open('ab') as stream:
                    stream.write(b' ')
            return result
        with patch.object(os, 'read', mutate_on_eof):
            with self.assertRaises(ValueError):
                self.owner.observed(path, self.proof, [self.identity])
        self.assertTrue(mutated)

    def test_fsync_failure_cannot_retry(self):
        self.durability.fail = 'file'
        with self.assertRaises(OSError): self.register()
        self.durability.fail = None
        with self.assertRaises(ValueError): self.register()
        self.assertFalse(ledger.read_ledger(self.path)['complete']['observed'])

    def test_reader_rejects_noncanonical_truncated_extra_and_bad_chain(self):
        self.owner.close()
        original = self.path.read_bytes()
        row = json.loads(original)
        for raw in (original[:-1], original + original, b' '+original,
                    ledger.canonical(dict(row, previous_sha256='f'*64))+b'\n', b'x'*(ledger.MAX_ROW+1)):
            with self.subTest(raw_length=len(raw)):
                self.path.write_bytes(raw)
                with self.assertRaises((ValueError, json.JSONDecodeError)): ledger.read_ledger(self.path)
        self.path.write_bytes(original)

    def test_reader_rechecks_fields_even_with_recomputed_hash(self):
        self.owner.close()
        row = json.loads(self.path.read_bytes())
        row['data']['predecessor']['extra'] = 1
        row['sha256'] = hashlib.sha256(ledger.canonical({k:v for k,v in row.items() if k != 'sha256'})).hexdigest()
        self.path.write_bytes(ledger.canonical(row)+b'\n')
        with self.assertRaises(ValueError): ledger.read_ledger(self.path)

    def test_clock_regression_and_fixed_deadline(self):
        self.tick = 98
        with self.assertRaises(ValueError): self.register()

    def test_max_row(self):
        self.register()
        huge = copy.deepcopy(self.proof)
        huge['effective_view'] = {'huge': 'x'*ledger.MAX_ROW}
        with self.assertRaises(ValueError): self.owner.observed(self.report(huge), huge, [self.identity])


if __name__ == '__main__':
    unittest.main()
