"""Logical I/O fixtures establish no Linux ordering or cgroup result."""
from pathlib import Path
import tempfile
import json
import struct
import os
import platform
import socket
import sys
import time
from types import SimpleNamespace
import unittest

from test_stream_archive import LogicalSource, LogicalAck, LogicalDurability, metadata, record
from evidence_archive import MAX_FRAME, StreamId
from stream_archive import StreamArchive
from acquisition_evidence import AcquisitionEvidence, StreamSession


def scope_receipt():
    """Typed logical fixture, not an externally established kernel observation."""
    return dict(version=1, cgroup='/fixture/producers', device=7, inode=8,
                start_ns=1, deadline_ns=2**63, collector_pid=42,
                admission_closed=True, observed_empty_ns=1,
                kill_attempted=False, kill_requested=False, kill_failed=False)


def write_final_witness(directory, name, pid, run_id, receipt):
    """Paired producer fixture with injected durability and kernel corroboration."""
    wire = LogicalSource()
    wire.append(1, dict(metadata(), pid=pid, tid=pid, run_id=list(run_id)))
    directory = Path(directory)
    directory.parent.mkdir(parents=True, exist_ok=True)
    owner = StreamArchive(StreamId(run_id, 0), pid, None, None, directory,
        quantum_bytes=MAX_FRAME, source=wire.source(), ack_channel=LogicalAck(),
        durability=LogicalDurability())
    try:
        scope = {key: receipt[key] for key in ('cgroup', 'device', 'inode')}
        session = StreamSession(name, owner, scope, receipt['start_ns'], receipt['deadline_ns'],
                                receipt['collector_pid'], corroborate=lambda *args: None)
        return session.finish(receipt)
    finally:
        owner.close()


class SessionTests(unittest.TestCase):
    def make_session(self, root, wire, corroborate=lambda *args: None, durability=None):
        owner = StreamArchive(StreamId(bytes(range(16)), 0), 123, None, None,
            Path(root) / 'archive', quantum_bytes=MAX_FRAME,
            source=wire.source(), ack_channel=LogicalAck(),
            durability=durability or LogicalDurability())
        self.addCleanup(owner.close)
        return StreamSession('proxy', owner, {}, 1, 2**63, 42, corroborate=corroborate)

    def test_hardstop_final_drain_is_durable_without_summary_or_seal(self):
        wire = LogicalSource()
        wire.append(1, metadata())
        wire.append(3, record(1))
        with tempfile.TemporaryDirectory() as root:
            session = self.make_session(root, wire)
            try:
                witness = session.finish(scope_receipt())
                self.assertEqual(witness['checkpoint']['sequence'], 2)
                self.assertEqual(witness['record_sequence'], 1)
                self.assertFalse(witness['summary_observed'])
                self.assertEqual(witness['kernel_reference_release'], 'not-derived')
                self.assertEqual(json.loads((Path(root) / 'archive.final.json').read_text()), witness)
                with self.assertRaisesRegex(ValueError, 'stopped'):
                    session.finish(scope_receipt())
            finally:
                session.owner.close()

    def test_finalization_refuses_intent_flags_and_non_kernel_receipt(self):
        for damage in ('intent', 'flags', 'Boolean', 'not-empty'):
            with self.subTest(damage=damage), tempfile.TemporaryDirectory() as root:
                wire = LogicalSource()
                wire.append(1, metadata())
                wire.append(3, record(1))
                def corroborate(*args):
                    if damage == 'not-empty':
                        raise ValueError('kernel still populated')
                session = self.make_session(root, wire, corroborate)
                try:
                    if damage == 'intent':
                        struct.pack_into('<Q', wire.data, 48, 3)
                    if damage == 'flags':
                        struct.pack_into('<Q', wire.data, 32, 1)
                    with self.assertRaises(ValueError):
                        session.finish(True if damage == 'Boolean' else scope_receipt())
                    self.assertFalse((Path(root) / 'archive.final.json').exists())
                    with self.assertRaises(ValueError):
                        session.pump()
                finally:
                    session.owner.close()

    def test_finalization_refuses_source_change_during_durable_drain(self):
        wire = LogicalSource()
        wire.append(1, metadata())
        wire.append(3, record(1))
        class ChangingDurability(LogicalDurability):
            armed = False
            def file(self, fd):
                if self.armed:
                    struct.pack_into('<Q', wire.data, 56, 1)
        durability = ChangingDurability()
        with tempfile.TemporaryDirectory() as root:
            session = self.make_session(root, wire, durability=durability)
            try:
                durability.armed = True
                with self.assertRaisesRegex(ValueError, 'header changed'):
                    session.finish({})
                self.assertFalse((Path(root) / 'archive.final.json').exists())
            finally:
                session.owner.close()

    def test_finalization_storage_failure_is_terminal(self):
        wire = LogicalSource()
        wire.append(1, metadata())
        wire.append(3, record(1))
        class FailedDurability(LogicalDurability):
            armed = False
            def file(self, fd):
                if self.armed:
                    raise OSError('storage unavailable')
        durability = FailedDurability()
        with tempfile.TemporaryDirectory() as root:
            session = self.make_session(root, wire, durability=durability)
            try:
                durability.armed = True
                with self.assertRaisesRegex(OSError, 'storage unavailable'):
                    session.finish({})
                self.assertFalse((Path(root) / 'archive.final.json').exists())
            finally:
                session.owner.close()

    def test_startup_refuses_more_than_256_frames_without_expanding_history(self):
        from test_stream_archive import health
        wire = LogicalSource()
        wire.append(1, metadata())
        wire.append(3, record(1))
        with tempfile.TemporaryDirectory() as root:
            session = self.make_session(root, wire)
            try:
                session.pump()
                for index in range(1, 256):
                    wire.append(4, health(sequence=index, attempted=1, ns=index + 1))
                    session.pump()
                with self.assertRaisesRegex(ValueError, '256 frames'):
                    session.startup()
            finally:
                session.owner.close()

    def test_final_witness_cannot_overwrite_prior_attempt(self):
        wire = LogicalSource()
        wire.append(1, metadata())
        wire.append(3, record(1))
        with tempfile.TemporaryDirectory() as root:
            session = self.make_session(root, wire)
            path = Path(root) / 'archive.final.json'
            path.write_text('prior attempt')
            try:
                with self.assertRaises(FileExistsError):
                    session.finish(scope_receipt())
                self.assertEqual(path.read_text(), 'prior attempt')
            finally:
                session.owner.close()

    def test_missing_archive_checkpoint_and_semantic_failure_cannot_finalize(self):
        for damage in ('archive-loss', 'record-sequence'):
            with self.subTest(damage=damage), tempfile.TemporaryDirectory() as root:
                wire = LogicalSource()
                wire.append(1, metadata())
                wire.append(3, record(2 if damage == 'record-sequence' else 1))
                session = self.make_session(root, wire)
                try:
                    session.pump()
                    if damage == 'archive-loss':
                        (Path(root) / 'archive/checkpoints.bin').unlink()
                    with self.assertRaises((ValueError, OSError)):
                        session.finish({})
                    self.assertFalse((Path(root) / 'archive.final.json').exists())
                finally:
                    session.owner.close()

    def test_startup_rejects_health_even_with_ready_prefix(self):
        from test_stream_archive import health
        wire = LogicalSource()
        wire.append(1, metadata())
        wire.append(3, record(1))
        wire.append(4, health(attempted=1))
        with tempfile.TemporaryDirectory() as root:
            session = self.make_session(root, wire)
            try:
                session.pump()
                with self.assertRaisesRegex(ValueError, 'health/row'):
                    session.startup()
            finally:
                session.owner.close()

    def test_ack_eof_still_allows_final_raw_drain(self):
        wire = LogicalSource()
        wire.append(1, metadata())
        with tempfile.TemporaryDirectory() as root:
            session = self.make_session(root, wire)
            try:
                session.pump()
                wire.append(3, record(1))
                session.owner.channel.check = lambda: (_ for _ in ()).throw(EOFError())
                witness = session.finish(scope_receipt())
                self.assertEqual(witness['checkpoint']['sequence'], 2)
                self.assertEqual(witness['record_sequence'], 1)
            finally:
                session.owner.close()

    def test_startup_exports_durable_codec_records_not_history(self):
        wire = LogicalSource()
        wire.append(1, metadata())
        wire.append(3, record(1))
        with tempfile.TemporaryDirectory() as root:
            owner = StreamArchive(StreamId(bytes(range(16)), 0), 123, None, None,
                Path(root) / 'archive', quantum_bytes=MAX_FRAME,
                source=wire.source(), ack_channel=LogicalAck(), durability=LogicalDurability())
            session = StreamSession('proxy', owner, {}, 1, 2**63, 42,
                corroborate=lambda *args: None)
            try:
                session.pump()
                export = session.startup()
                self.assertEqual([f['kind'] for f in export['frames']], ['header', 'event'])
                self.assertEqual(export['frames'][1]['record']['event']['kind'], 'worker_ready')
                self.assertEqual(export['checkpoint']['sequence'], 2)
            finally:
                owner.close()


@unittest.skipUnless(sys.platform == 'linux' and platform.machine().lower() in ('x86_64', 'amd64'),
                     'Linux x86_64 subprocess/source ordering fixture')
class SubprocessTests(unittest.TestCase):
    def test_finalization_without_source_reports_missing_evidence_before_expiry(self):
        with tempfile.TemporaryDirectory() as root:
            root = Path(root)
            evidence = root / 'evidence'
            evidence.mkdir()
            envelope = SimpleNamespace(start_ns=time.monotonic_ns(),
                deadline_ns=time.monotonic_ns() + 10_000_000_000,
                cgroup=Path('/not-provisioned'), check=lambda: None)
            service = AcquisitionEvidence(root / 'archives', envelope, 65536, MAX_FRAME)
            try:
                service.register('proxy', os.getpid(), evidence,
                    dict(cgroup='/not-provisioned/zl4-producers', device=1, inode=2))
                before = time.monotonic_ns()
                with self.assertRaisesRegex(ValueError, 'never admitted'):
                    service.finish('proxy', {})
                self.assertLess(time.monotonic_ns() - before, 5_000_000_000)
                self.assertFalse((root / 'archives/proxy.final.json').exists())
            finally:
                service.close()

    def test_owned_worker_drains_without_parent_rpc_and_exports_same_prefix(self):
        # No cgroup is provisioned or sampled: positive finality is intentionally
        # not exercised here. This is source/ACK/archive subprocess correctness.
        with tempfile.TemporaryDirectory() as root:
            root = Path(root)
            evidence = root / 'evidence'
            evidence.mkdir()
            envelope = SimpleNamespace(start_ns=time.monotonic_ns(),
                deadline_ns=time.monotonic_ns() + 10_000_000_000,
                cgroup=Path('/not-provisioned'), check=lambda: None)
            service = AcquisitionEvidence(root / 'archives', envelope, 65536, MAX_FRAME)
            listener = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
            peer = None
            try:
                self.assertNotEqual(service.process.pid, os.getpid())
                self.assertEqual(len(list(Path(f'/proc/{os.getpid()}/task').iterdir())), 1)
                service.register('proxy', os.getpid(), evidence,
                    dict(cgroup='/not-provisioned/zl4-producers', device=1, inode=2))
                wire = LogicalSource()
                wire.append(1, metadata() | dict(pid=os.getpid(), tid=os.getpid()))
                wire.append(3, record(1))
                (evidence / 'process.json').write_text(json.dumps(dict(
                    schema='zl4-process-provenance', run_id=list(range(16)),
                    main_tid=dict(value=os.getpid()))))
                (evidence / 'worker-0.stream').write_bytes(wire.data)
                listener.bind(str(evidence / 'worker-0.ack'))
                listener.listen(1)
                listener.settimeout(5)
                peer, _ = listener.accept()
                peer.settimeout(5)
                # Parent is blocked here, not requesting startup/snapshot/pump.
                ack = peer.recv(64)
                self.assertEqual(struct.unpack_from('<Q', ack, 48)[0], 2)
                self.assertEqual(service.startup('proxy')['checkpoint']['sequence'], 2)
                self.assertEqual(service.snapshot('proxy')['frame_sequence'], 2)
                with self.assertRaisesRegex(ValueError, 'receipt'):
                    service.finish('proxy', True)
                self.assertFalse((root / 'archives/proxy.final.json').exists())
            finally:
                if peer is not None:
                    peer.close()
                listener.close()
                service.close()


if __name__ == '__main__':
    unittest.main()
