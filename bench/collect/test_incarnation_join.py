"""Public paired incarnation/archive join; logical durability, not Linux evidence."""
import copy
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from acquisition_evidence import StreamSession
from evidence_archive import MAX_FRAME, StreamId
from incarnations import IncarnationLedger, read_ledger
from intervals import Lifetimes
from stream_archive import StreamArchive
from test_actor_health import observation, proxy
from test_stream_archive import LogicalSource, LogicalAck, LogicalDurability, metadata


class IncarnationJoinTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.tick = 2
        self.scope = dict(cgroup='/attempt/producers', device=3, inode=4)
        self.envelope = dict(start_ns=1, deadline_ns=1000)
        self.old_id = dict(boot_id='boot', procfs_ns=dict(device=1, inode=2), tgid=11, tid=11, start_ticks=1)
        self.new_id = dict(self.old_id, tgid=22, tid=22, start_ticks=8)
        self.component = dict(component_id='p', role='proxy', cpus=[0], applicability='external-unique-ownership-v1')
        self.plan = dict(begin_ns=10, end_ns=90,
            assignments=[dict(thread_id='p:11', actor_id='p', component_id='p', identity=self.old_id,
                              cpus=[0], role='proxy', wire_id=None)],
            components=[dict(component_id='p', component='proxy', actor_id='p', threads=['p:11'],
                             health=dict(producer='proxy-live-journal', source='archives/p', deadline_ns=5, period_ns=1))])
        self.ledger = IncarnationLedger(self.root / 'incarnation-ledger.jsonl',
            attempt_id='run/row/1', plan_sha256='c'*64, envelope=self.envelope,
            predecessor=dict(actor_id='p', pid=11, run_id='1'*32),
            replacement=dict(actor_id='p-replacement', executable_sha256='a'*64, config_sha256='b'*64,
                expected_config=dict(slots=4), argv=['proxy'], component=self.component),
            durability=LogicalDurability(), clock=lambda: self.tick)
        self.addCleanup(self.ledger.close)
        self.declaration = read_ledger(self.ledger.path)['declared']
        self.tick = 40
        self.ledger.registered(22, self.new_id, ['proxy'], self.scope)
        self.proof = dict(pid=22, executable_sha256='a'*64, config_sha256='b'*64,
                          run_id='2'*32, old_run_id='1'*32, effective_view=dict(slots=4))
        report = dict(startup_proof=self.proof, authority_observation=dict(
            old_pid=11, origin_ns=20, hard_stop_deadline_ns=30, recovery_deadline_ns=80,
            term_attempt_ns=20, term_errno=0, kill_attempt_ns=30, kill_errno=0, old_exit_observed_ns=39))
        report_path = self.root / 'recovery-result.json'
        report_path.write_text(json.dumps(report), encoding='utf-8')
        self.tick = 50
        self.ledger.observed(report_path, self.proof, [self.new_id])
        self.old = self.archive('p', self.old_id, bytes.fromhex('1'*32), (10, 14))
        self.new = self.archive('p-replacement', self.new_id, bytes.fromhex('2'*32), (55, 59))
        self.tick = 100
        self.ledger.final_prefix(self.root / 'archives/p-replacement.final.json')
        rows = []
        for identity, times in ((self.old_id, ((5, 6), (35, 36))),
                                (self.new_id, ((45, 46), (94, 95)))):
            for before, after in times:
                rows.append(observation(before, after, boot_id=identity['boot_id'], procfs_ns=identity['procfs_ns'],
                    pid=identity['tgid'], tid=identity['tid'], start_ticks=identity['start_ticks']))
        self.lifetimes = Lifetimes(rows, [])

    def archive(self, name, identity, run_id, times):
        wire = LogicalSource()
        wire.append(1, dict(metadata(), pid=identity['tgid'], tid=identity['tid'], run_id=list(run_id)))
        for sequence, at in enumerate(times, 1):
            wire.append(4, dict(proxy(sequence, at), record_sequence=0))
        directory = self.root / 'archives' / name
        directory.parent.mkdir(exist_ok=True)
        owner = StreamArchive(StreamId(run_id, 0), identity['tgid'], None, None, directory,
            quantum_bytes=MAX_FRAME, source=wire.source(), ack_channel=LogicalAck(), durability=LogicalDurability())
        self.addCleanup(owner.close)
        session = StreamSession(name, owner, self.scope, 1, 1000, 33, corroborate=lambda *args: None)
        receipt = dict(version=1, **self.scope, **self.envelope, collector_pid=33,
                       admission_closed=True, observed_empty_ns=99,
                       kill_attempted=True, kill_requested=True, kill_failed=False)
        with patch('time.monotonic_ns', return_value=100):
            return session.finish(receipt)

    def join(self, **kwargs):
        from incarnation_join import join_proxy_incarnations
        return join_proxy_incarnations(self.root, self.plan, self.declaration,
            self.old, list(bytes.fromhex('1'*32)), self.lifetimes, True, **kwargs)

    def test_each_incarnation_uses_own_identity_run_and_receipt_with_unknown_interruption(self):
        before = copy.deepcopy(self.plan)
        joined = self.join()
        self.assertEqual(self.plan, before, 'arming must not be rewritten')
        self.assertEqual([(r['actor_id'], r['identity']['tgid'], r['begin_ns'], r['end_ns'])
                          for r in joined.health], [('p', 11, 10, 14), ('p-replacement', 22, 55, 59)])
        self.assertEqual({r['component_id'] for r in joined.health}, {'p'})
        self.assertEqual({r['stream']['run_id'] for r in joined.live}, {'1'*32, '2'*32})
        self.assertTrue(any(g['begin_ns'] < 50 and g['end_ns'] > 39 for g in joined.coverage.gaps))

    def test_unobserved_replacement_never_claims_complete_unread_archive(self):
        self.ledger.close()
        path = self.root / 'registered-only.jsonl'
        owner = IncarnationLedger(path, **self.declaration, durability=LogicalDurability(), clock=lambda: 2)
        try:
            # Public ledger API permits a final prefix after registration when
            # startup failed. It must not become complete A6 history by bypass.
            owner.clock = lambda: 40
            owner.registered(22, self.new_id, ['proxy'], self.scope)
            owner.clock = lambda: 100
            owner.final_prefix(self.root / 'archives/p-replacement.final.json')
        finally:
            owner.close()
        path.replace(self.ledger.path)
        (self.root / 'archives/p-replacement/data.bin').unlink()
        result = self.join()
        replacement = [r for r in result.live if r['actor_id'] == 'p-replacement']
        self.assertEqual(len(replacement), 1)
        self.assertEqual(replacement[0]['kind'], 'live-journal-incomplete')
        self.assertFalse(replacement[0].get('complete', False))

    def test_modified_replacement_report_cannot_supply_old_exit_or_new_health(self):
        with (self.root / 'recovery-result.json').open('ab') as stream:
            stream.write(b' ')
        with self.assertRaisesRegex(ValueError, 'source'):
            self.join()


if __name__ == '__main__':
    unittest.main()
