"""Paired archive/health decoding; filesystem durability here is simulated."""
import tempfile
import dataclasses
import copy
import json
import unittest
from pathlib import Path

import actor_health
from evidence_archive import Archive, StreamId, MAX_FRAME
from test_stream_archive import LogicalDurability, frame, metadata
from test_actor_health import PROXY_BINDING, DOMAIN, lifetimes, proxy


class ArchivedHealthTests(unittest.TestCase):
    def test_health_uses_exact_durable_archive_references(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'archive'
            owner = Archive.create(path, StreamId(bytes(range(16)), 0),
                                   max_batch_bytes=MAX_FRAME, durability=LogicalDurability())
            rows = [(1, dict(metadata(), pid=42, tid=43)),
                    (4, dict(proxy(), record_sequence=0)),
                    (4, dict(proxy(2, 14), record_sequence=0))]
            end = 0
            for sequence, (kind, payload) in enumerate(rows, 1):
                raw = frame(sequence, end, kind, payload)
                receipt = owner.append([raw])
                end += len(raw)
            admitted = actor_health.decode_proxy_archive(
                path, receipt, PROXY_BINDING, list(range(16)), 0,
                lifetimes(), DOMAIN, source_flags=0)
            self.assertEqual(len(admitted), 1)
            self.assertEqual(admitted[0]['state'], 'healthy')
            refs = admitted[0]['source_refs'][:2]
            self.assertEqual([r['frame_sequence'] for r in refs], [2, 3])
            self.assertEqual([r['checkpoint'] for r in refs], [2, 3])
            self.assertTrue(all(r['archive_id'] == receipt.archive_id for r in refs))

    def test_incarnation_health_is_limited_to_external_applicability_not_whole_row(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'archive'
            owner = Archive.create(path, StreamId(bytes(range(16)), 0),
                                   max_batch_bytes=MAX_FRAME, durability=LogicalDurability())
            end = 0
            for sequence, (kind, payload) in enumerate([
                    (1, dict(metadata(), pid=42, tid=43)),
                    (4, dict(proxy(), record_sequence=0)),
                    (4, dict(proxy(2, 14), record_sequence=0))], 1):
                raw = frame(sequence, end, kind, payload)
                receipt = owner.append([raw])
                end += len(raw)
            # The declared row remains [5,95); external evidence proves this
            # incarnation only over [5,15). No claim spans the interruption.
            life = lifetimes(brackets=((0, 1), (15, 16)))
            admitted = actor_health.decode_proxy_archive(
                path, receipt, PROXY_BINDING, list(range(16)), 0, life, DOMAIN,
                source_flags=0, applicable_domains=[actor_health.CoverageDomain(5, 15)])
            self.assertEqual([(r['begin_ns'], r['end_ns']) for r in admitted], [(10, 14)])
            self.assertEqual(admitted[0]['state'], 'healthy')
            self.assertEqual(actor_health.decode_proxy_archive(
                path, receipt, PROXY_BINDING, list(range(16)), 0, life, DOMAIN,
                source_flags=0, applicable_domains=[]), [])

    def test_out_of_row_contradiction_is_reported_before_uncovered_row(self):
        from test_intervals import event
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'archive'
            owner = Archive.create(path, StreamId(bytes(range(16)), 0),
                                   max_batch_bytes=MAX_FRAME, durability=LogicalDurability())
            end = 0
            for sequence, (kind, payload) in enumerate([
                    (1, dict(metadata(), pid=42, tid=43)),
                    (4, dict(proxy(), record_sequence=0)),
                    (4, dict(proxy(2, 120), record_sequence=0))], 1):
                raw = frame(sequence, end, kind, payload)
                receipt = owner.append([raw])
                end += len(raw)
            life = lifetimes(brackets=((0, 1),), events=[event(110, 'pid=43', name='sched:sched_process_exit')])
            with self.assertRaisesRegex(ValueError, r'lifetime-barrier at 110'):
                actor_health.decode_proxy_archive(path, receipt, PROXY_BINDING, list(range(16)), 0,
                                                  life, DOMAIN, source_flags=0)

    def test_final_prefix_receipt_is_bound_to_retained_witness(self):
        from acquisition_evidence import StreamSession, final_checkpoint
        from stream_archive import StreamArchive
        from test_stream_archive import LogicalSource, LogicalAck, record
        with tempfile.TemporaryDirectory() as tmp:
            wire = LogicalSource()
            wire.append(1, metadata())
            wire.append(3, record(1))
            owner = StreamArchive(StreamId(bytes(range(16)), 0), 123, None, None,
                Path(tmp) / 'archive', quantum_bytes=MAX_FRAME, source=wire.source(),
                ack_channel=LogicalAck(), durability=LogicalDurability())
            try:
                session = StreamSession('p', owner, {}, 1, 2**63, 42, corroborate=lambda *args: None)
                from test_acquisition_evidence import scope_receipt
                witness = session.finish(scope_receipt())
                self.assertEqual(final_checkpoint(witness), owner.raw_checkpoint)
                changed = copy.deepcopy(witness)
                changed['checkpoint']['sequence'] += 1
                with self.assertRaisesRegex(ValueError, 'header'):
                    final_checkpoint(changed)
                path = Path(tmp) / 'archive.final.json'
                path.write_text(json.dumps(changed))
                with self.assertRaisesRegex(ValueError, 'header'):
                    final_checkpoint(changed)
            finally:
                owner.close()

    def test_archive_faults_and_missing_identity_cannot_admit_health(self):
        for fault in ('cadence', 'sequence', 'identity', 'receipt', 'missing-receipt', 'flags', 'unknown-flags', 'bracket', 'error'):
            with self.subTest(fault=fault), tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / 'archive'
                owner = Archive.create(path, StreamId(bytes(range(16)), 0),
                                       max_batch_bytes=MAX_FRAME, durability=LogicalDurability())
                h = dict(metadata(), pid=42, tid=44 if fault == 'identity' else 43)
                right = dict(proxy(2, 14), record_sequence=0)
                if fault == 'cadence':
                    right['period_ns'] = 2
                if fault == 'sequence':
                    right['sequence'] = 3
                if fault == 'error':
                    right['counters']['io_errors'] = 1
                end = 0
                for seq, (kind, row) in enumerate([(1, h), (4, dict(proxy(), record_sequence=0)), (4, right)], 1):
                    raw = frame(seq, end, kind, row)
                    receipt = owner.append([raw])
                    end += len(raw)
                if fault == 'receipt':
                    receipt = dataclasses.replace(receipt, checkpoint_hash='0' * 64)
                if fault == 'missing-receipt':
                    receipt = None
                life = lifetimes(brackets=((0, 1),)) if fault == 'bracket' else lifetimes()
                def decode():
                    return actor_health.decode_proxy_archive(
                        path, receipt, PROXY_BINDING, list(range(16)), 0, life,
                        DOMAIN, source_flags=8 if fault == 'unknown-flags' else 1 if fault == 'flags' else 0)
                if fault in ('flags', 'error'):
                    self.assertEqual(decode()[0]['state'], 'unknown' if fault == 'flags' else 'unhealthy')
                else:
                    with self.assertRaises(ValueError):
                        decode()


if __name__ == '__main__':
    unittest.main()
