"""Portable source tests are logical simulations, not Linux ordering evidence."""
import hashlib
import json
import mmap
import os
import platform
import socket
import sys
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch

try:
    from . import stream_archive as stream
    from .evidence_archive import StreamId, MAX_FRAME, ArchiveReader
except ImportError:
    import stream_archive as stream
    from evidence_archive import StreamId, MAX_FRAME, ArchiveReader


def frame(sequence, start, kind, payload):
    if not isinstance(payload, bytes):
        payload = json.dumps(payload, separators=(',', ':')).encode()
    raw = struct.pack('<QQQQ', sequence, start, len(payload), kind) + hashlib.sha256(payload).digest() + payload
    return raw + bytes(-len(raw) % 8)


class LogicalSource:
    def __init__(self):
        self.data = bytearray(64 + 65536)
        self.end = self.seq = 0
        self.reads = []
        struct.pack_into('<8s7Q', self.data, 0, b'ZL4STRM2', 2, 65536, 0, 0, 0, 0, 0)

    def append(self, kind, payload):
        raw = frame(self.seq + 1, self.end, kind, payload)
        for i, byte in enumerate(raw):
            self.data[64 + (self.end + i) % 65536] = byte
        self.end += len(raw)
        self.seq += 1
        struct.pack_into('<Q', self.data, 24, self.end)
        struct.pack_into('<QQ', self.data, 40, self.seq, self.seq)
        return raw

    def read(self, length, offset):
        self.reads.append((length, offset))
        return bytes(self.data[offset:offset + length])

    def source(self):
        return stream.BoundedSource(None, ordered_read=self.read, identity_check=lambda: ('simulation', 1, len(self.data)))


class SourceTests(unittest.TestCase):
    def test_initialized_but_malformed_header_is_observed_before_rejection(self):
        wire = LogicalSource()
        struct.pack_into('<Q', wire.data, 32, 8)  # unknown producer flag
        observations = []
        with self.assertRaisesRegex(ValueError, 'flags'):
            stream.BoundedSource(None, ordered_read=wire.read,
                identity_check=lambda: (1, 2, len(wire.data)),
                observer=lambda phase, raw: observations.append((phase, raw)))
        self.assertEqual(observations[0][0], 'startup')
        self.assertEqual(observations[0][1]['header_read_hex'], bytes(wire.data[:64]).hex())

    def test_logical_simulation_copies_new_frames_only(self):
        wire = LogicalSource()
        first = wire.append(1, {'hello': 'raw'})
        source = wire.source()
        self.assertEqual(source.scan(MAX_FRAME), [first])
        source.advance(1, len(first))
        wire.reads.clear()
        self.assertEqual(source.scan(MAX_FRAME), [])
        self.assertTrue(all(offset < 64 for _, offset in wire.reads))


    def test_logical_simulation_wrap_and_bounded_reads(self):
        wire = LogicalSource()
        source = wire.source()
        for i in range(900):
            raw = wire.append(3, record(i + 1))
            self.assertEqual(source.scan(MAX_FRAME), [raw])
            source.advance(i + 1, wire.end)
        self.assertGreater(wire.end, 65536)
        self.assertTrue(all(length <= MAX_FRAME and offset + length <= 65600 for length, offset in wire.reads))

    def test_transient_sequence_intent_ahead_and_seal_are_not_quiescence(self):
        wire = LogicalSource()
        raw = wire.append(1, {'header': 'raw'})
        source = wire.source()
        struct.pack_into('<QQQ', wire.data, 40, 100, 101, 1)
        self.assertEqual(source.scan(MAX_FRAME), [raw])
        source.advance(1, len(raw))
        # No finality is inferred from seal: next publication is still readable.
        later = wire.append(3, record(1))
        self.assertEqual(source.scan(MAX_FRAME), [later])

    def test_framing_faults_and_overrun_poison_source(self):
        for offset, replacement in [(64, 7), (72, 8), (80, 255), (96, 0), (-1, 1)]:
            with self.subTest(offset=offset):
                wire = LogicalSource()
                raw = wire.append(1, b'x')
                source = wire.source()
                index = 64 + len(raw) - 1 if offset == -1 else offset
                wire.data[index] = replacement
                with self.assertRaises(ValueError):
                    source.scan(MAX_FRAME)
                with self.assertRaises(ValueError):
                    source.scan(MAX_FRAME)
        wire = LogicalSource()
        source = wire.source()
        struct.pack_into('<Q', wire.data, 24, 65544)
        with self.assertRaisesRegex(ValueError, 'overrun'):
            source.scan(MAX_FRAME)

    def test_sticky_flags_and_source_identity_cannot_regress(self):
        wire = LogicalSource()
        source = wire.source()
        struct.pack_into('<Q', wire.data, 32, 2)
        source.scan(MAX_FRAME)
        self.assertEqual(source.flags, 2)
        struct.pack_into('<Q', wire.data, 32, 0)
        with self.assertRaisesRegex(ValueError, 'regressed'):
            source.scan(MAX_FRAME)
        wire = LogicalSource()
        identity = [1, 2, len(wire.data)]
        source = stream.BoundedSource(None, ordered_read=wire.read, identity_check=lambda: tuple(identity))
        identity[1] = 3
        with self.assertRaisesRegex(ValueError, 'identity'):
            source.scan(MAX_FRAME)


def metadata():
    return dict(kind='header', schema='zl4-stream-evidence', version=2,
                run_id=list(range(16)), worker=0, pid=123, tid=123,
                evidence_events=1, record_staging_capacity=1, pool_capacity=4,
                buffer_capacity=8, slots=4, cancel_capacity=4, clock='MONOTONIC')


def record(seq):
    # Actual RecordCodec layout: version, worker_ready, timestamp presence,
    # worker, sequence, monotonic time. No test-side decoder substitute.
    return struct.pack('<BBIIQQ', 1, 1, 0x80000000, 0, seq, seq)


def health(sequence=1, attempted=2, ns=3):
    return dict(kind='health', version=2, worker=0, sequence=sequence,
        monotonic_ns=ns, record_sequence=attempted, phase='iteration_end',
        error_name=None, counters=dict.fromkeys('io_errors stale_gen stale_free bundle_desync sq_full cq_overflow'.split(), 0),
        scenario_counters=dict.fromkeys('timeouts peer_resets buf_exhausted zc_enomem'.split(), 0),
        progress=dict.fromkeys('loop_iterations enters cqes bytes_up bytes_down conns_accepted conns_closed'.split(), 0),
        period_ns=1000, suppressed=0, waiting=False)


def provenance(index):
    unknown = dict(begin_ns=None, end_ns=None, value=None, errno=None, error_name=None)
    return dict(kind='snapshot', snapshot=dict(worker=0, id=index, purpose='exit',
        begin_ns=None, end_ns=None, tid=unknown, limits=unknown, setup=None,
        status=dict(source='proc_thread_self_status', **dict.fromkeys('open read cap_eff cap_bnd uid gid'.split(), unknown)),
        namespace=dict(method='proc_thread_self_ns_user_handle', **dict.fromkeys('open stat namespace_type parent'.split(), unknown))))


def summary(recorded=2):
    return dict(kind='summary', sequence_exhausted=False, summary=dict(worker=0,
        enabled=True, capacity=1, recorded=recorded, attempted=recorded, dropped=0,
        clock_regressions=0, clock_failures=0, uncorrelated_cancels=0, loss_free=True))


class LogicalDurability:
    """Explicit OS boundary simulation; no claim of filesystem durability."""
    def file(self, fd):
        pass

    def directory(self, path):
        pass


class LogicalAck:
    def __init__(self):
        self.packets = []
        self.blocked = False
        self.lost = False

    def check(self):
        if self.lost:
            raise OSError('socket lost')

    def send(self, packet):
        self.check()
        if self.blocked:
            raise BlockingIOError()
        self.packets.append(packet)
        return len(packet)

    def close(self):
        pass


class OwnerTests(unittest.TestCase):
    def owner(self, root, wire, channel, durability=None):
        return stream.StreamArchive(StreamId(bytes(range(16)), 0), 123, None, None,
            Path(root) / 'archive', quantum_bytes=MAX_FRAME,
            durability=durability or LogicalDurability(), source=wire.source(), ack_channel=channel)

    def test_eof_drains_normal_summary_or_hardstop_prefix_without_reclamation(self):
        class ClosedChannel(LogicalAck):
            def check(self):
                raise EOFError('producer closed ACK channel')
        for sealed in (False, True):
            with self.subTest(sealed=sealed), tempfile.TemporaryDirectory() as root:
                wire, channel = LogicalSource(), ClosedChannel()
                wire.append(1, metadata())
                wire.append(3, record(1))
                if sealed:
                    wire.append(5, summary(1))
                    struct.pack_into('<Q', wire.data, 56, 1)
                owner = self.owner(root, wire, channel)
                try:
                    receipt = owner.pump()
                    self.assertEqual(receipt.sequence, 3 if sealed else 2)
                    self.assertEqual(len(list(ArchiveReader(Path(root) / 'archive').frames(through=receipt))), receipt.sequence)
                    self.assertEqual(channel.packets, [])
                    state = owner.snapshot()
                    self.assertEqual(state['ack_channel_state'], 'closed')
                    self.assertEqual(state['finality'], 'unestablished')
                    observations = [json.loads(line) for line in owner.observations.path.read_text().splitlines()]
                    self.assertIn('ack_channel_closed', [r['phase'] for r in observations])
                    # Even after EOF, later readable bytes must not vanish. A
                    # post-summary frame is retained but invalidates interpretation.
                    wire.append(3, record(2))
                    later = owner.pump()
                    self.assertEqual(later.sequence, receipt.sequence + 1)
                    self.assertEqual(channel.packets, [])
                    if sealed:
                        with self.assertRaises(ValueError): owner.snapshot()
                    else:
                        self.assertEqual(owner.snapshot()['sequence'], 2)
                finally:
                    owner.close()

    def test_closed_channel_does_not_hide_archive_loss_on_idle_pump_or_snapshot(self):
        class ClosedChannel(LogicalAck):
            def check(self):
                raise EOFError('closed')
        for operation in ('pump', 'snapshot'):
            with self.subTest(operation=operation), tempfile.TemporaryDirectory() as root:
                wire = LogicalSource()
                wire.append(1, metadata())
                wire.append(3, record(1))
                owner = self.owner(root, wire, ClosedChannel())
                try:
                    owner.pump()
                    (Path(root) / 'archive' / 'data.bin').unlink()
                    with self.assertRaises((ValueError, OSError)):
                        getattr(owner, operation)()
                    self.assertTrue(owner.failed)
                    with self.assertRaises(ValueError): owner.snapshot()
                finally:
                    owner.close()

    def test_disconnect_during_send_keeps_raw_prefix_and_never_reconnects(self):
        class DisconnectOnSend(LogicalAck):
            def send(self, packet):
                raise BrokenPipeError('peer closed after source scan')
        wire, channel = LogicalSource(), DisconnectOnSend()
        wire.append(1, metadata())
        wire.append(3, record(1))
        with tempfile.TemporaryDirectory() as root:
            owner = self.owner(root, wire, channel)
            try:
                self.assertEqual(owner.pump().sequence, 2)
                self.assertEqual(owner.snapshot()['ack_channel_state'], 'closed')
                wire.append(3, record(2))
                self.assertEqual(owner.pump().sequence, 3)
                self.assertEqual(channel.packets, [])
                self.assertIsNone(owner.pending_ack)
                self.assertEqual(owner.snapshot()['finality'], 'unestablished')
            finally:
                owner.close()

    def test_concurrent_commit_keeps_both_exact_header_reads_without_false_rejection(self):
        wire, channel = LogicalSource(), LogicalAck()
        wire.append(1, metadata())
        armed = False
        raced = False
        old_end = bytes(wire.data[24:32]).hex()
        def read(length, offset):
            nonlocal raced
            raw = wire.read(length, offset)
            if armed and not raced and (length, offset) == (8, 24):
                raced = True
                wire.append(3, record(1))
            return raw
        source = stream.BoundedSource(None, ordered_read=read,
            identity_check=lambda: (1, 2, len(wire.data)))
        with tempfile.TemporaryDirectory() as root:
            owner = stream.StreamArchive(StreamId(bytes(range(16)), 0), 123, None, None,
                Path(root) / 'archive', quantum_bytes=MAX_FRAME, source=source,
                ack_channel=channel, durability=LogicalDurability())
            try:
                armed = True
                self.assertEqual(owner.pump().sequence, 1)
                self.assertEqual(owner.pump().sequence, 2)
                rows = [json.loads(line) for line in (Path(root) / 'archive.source.jsonl').read_bytes().splitlines()]
                raced_observation = rows[1]['source']
                self.assertEqual(raced_observation['end_read_hex'], old_end)
                self.assertNotEqual(raced_observation['header_read_hex'][48:64], old_end)
                self.assertEqual(owner.snapshot()['sequence'], 1)
            finally:
                owner.close()

    def test_flagged_committed_prefix_keeps_raw_headers_and_frames(self):
        wire, channel = LogicalSource(), LogicalAck()
        wire.append(1, metadata())
        wire.append(3, record(1))
        struct.pack_into('<Q', wire.data, 32, 7)
        with tempfile.TemporaryDirectory() as root:
            owner = self.owner(root, wire, channel)
            try:
                self.assertEqual(owner.pump().sequence, 2)
                rows = [json.loads(line) for line in (Path(root) / 'archive.source.jsonl').read_bytes().splitlines()]
                self.assertTrue(all(bytes.fromhex(row['source']['header_read_hex'])[32:40] == b'\x07' + bytes(7) for row in rows))
                self.assertEqual(len(list(ArchiveReader(Path(root) / 'archive').frames())), 2)
                self.assertEqual(len(channel.packets), 1)
                with self.assertRaises(ValueError):
                    owner.snapshot()
            finally:
                owner.close()

    def test_routine_pumps_never_read_archived_history_and_keep_fixed_file_count(self):
        wire, channel = LogicalSource(), LogicalAck()
        wire.append(1, metadata())
        with tempfile.TemporaryDirectory() as root:
            owner = self.owner(root, wire, channel)
            try:
                with patch.object(stream.os, 'read', side_effect=AssertionError('historical read')):
                    for sequence in range(1, 101):
                        wire.append(3, record(sequence))
                        owner.pump()
                self.assertEqual(owner.snapshot()['sequence'], 100)
                self.assertEqual(len(list(Path(root).iterdir())), 2)
                self.assertEqual(len(list((Path(root) / 'archive').iterdir())), 3)
                with (Path(root) / 'archive.source.jsonl').open('rb') as file:
                    for line in file:
                        self.assertLessEqual(len(line), 4096)
            finally:
                owner.close()

    def test_observation_loss_or_mutation_prevents_later_ack(self):
        for change in ('truncate', 'rewrite'):
            with self.subTest(change=change), tempfile.TemporaryDirectory() as root:
                wire, channel = LogicalSource(), LogicalAck()
                wire.append(1, metadata())
                owner = self.owner(root, wire, channel)
                path = Path(root) / 'archive.source.jsonl'
                try:
                    owner.pump()
                    if change == 'truncate':
                        path.write_bytes(b'')
                    elif change == 'rewrite':
                        data = path.read_bytes()
                        path.write_bytes(b'!' + data[1:])
                        info = path.stat()
                        os.utime(path, ns=(info.st_atime_ns, info.st_mtime_ns + 1000000))
                    wire.append(3, record(1))
                    with self.assertRaises((ValueError, OSError)):
                        owner.pump()
                    self.assertEqual(len(channel.packets), 1)
                    self.assertIsNotNone(owner.failure)
                    with self.assertRaises(ValueError):
                        owner.pump()
                finally:
                    owner.close()

    def test_named_observation_loss_and_replacement_at_stat_boundary_block_ack(self):
        # Windows denies unlink/rename while the journal FD is open. Simulate
        # those named-stat observations here; native Linux exercises the syscalls.
        for missing in (True, False):
            with self.subTest(missing=missing), tempfile.TemporaryDirectory() as root:
                wire, channel = LogicalSource(), LogicalAck()
                wire.append(1, metadata())
                owner = self.owner(root, wire, channel)
                path = Path(root) / 'archive.source.jsonl'
                foreign = Path(root) / 'foreign'
                foreign.write_bytes(b'foreign')
                foreign_stat, real_stat = foreign.stat(), Path.stat
                def changed_stat(file, **kwargs):
                    if file == path:
                        if missing:
                            raise FileNotFoundError('observation journal lost')
                        return foreign_stat
                    return real_stat(file, **kwargs)
                try:
                    owner.pump()
                    wire.append(3, record(1))
                    with patch.object(Path, 'stat', changed_stat):
                        with self.assertRaises((ValueError, OSError)):
                            owner.pump()
                    self.assertEqual(len(channel.packets), 1)
                    with self.assertRaises(ValueError):
                        owner.pump()
                finally:
                    owner.close()

    def test_observer_fsync_failure_blocks_ack_even_after_raw_archive_is_durable(self):
        wire, channel = LogicalSource(), LogicalAck()
        wire.append(1, metadata())
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / 'archive.source.jsonl'
            class Durability(LogicalDurability):
                def file(self, fd):
                    if path.exists() and os.fstat(fd).st_ino == path.stat().st_ino:
                        rows = path.read_bytes().splitlines()
                        if rows and json.loads(rows[-1])['phase'] == 'send_check':
                            raise OSError('observer fsync failure')
            owner = self.owner(root, wire, channel, Durability())
            try:
                with self.assertRaisesRegex(OSError, 'observer fsync'):
                    owner.pump()
                self.assertEqual(len(list(ArchiveReader(Path(root) / 'archive').frames())), 1)
                self.assertEqual(channel.packets, [])
                self.assertIn('observer fsync', owner.failure)
                with self.assertRaises(ValueError):
                    owner.pump()
            finally:
                owner.close()

    def test_close_releases_observer_even_if_ack_channel_close_raises(self):
        class BadClose(LogicalAck):
            def close(self):
                raise OSError('close failure')
        wire = LogicalSource()
        with tempfile.TemporaryDirectory() as root:
            owner = self.owner(root, wire, BadClose())
            closed = []
            real_close = os.close
            def close(fd):
                closed.append(os.fstat(fd).st_ino)
                real_close(fd)
            inode = (Path(root) / 'archive.source.jsonl').stat().st_ino
            with patch.object(stream.os, 'close', side_effect=close):
                with self.assertRaisesRegex(OSError, 'close failure'):
                    owner.close()
            self.assertIn(inode, closed)
            owner.close()  # idempotent after failed channel cleanup

    def test_observation_path_is_exclusive_sibling_and_creation_syncs_parent(self):
        with tempfile.TemporaryDirectory() as root:
            root = Path(root)
            path = root / 'explicit.jsonl'
            class Durability(LogicalDurability):
                synced = []
                def directory(self, path):
                    self.synced.append((Path(path), (root / 'explicit.jsonl').exists()))
            durability = Durability()
            owner = stream.StreamArchive(StreamId(bytes(range(16)), 0), 123, None, None,
                root / 'archive', quantum_bytes=MAX_FRAME, source=LogicalSource().source(),
                ack_channel=LogicalAck(), durability=durability, source_observations_path=path)
            owner.close()
            self.assertIn((root, True), durability.synced)
            before = path.read_bytes()
            with self.assertRaises(FileExistsError):
                stream.StreamArchive(StreamId(bytes(range(16)), 0), 123, None, None,
                    root / 'archive2', quantum_bytes=MAX_FRAME, source=LogicalSource().source(),
                    ack_channel=LogicalAck(), durability=LogicalDurability(), source_observations_path=path)
            self.assertEqual(path.read_bytes(), before)
            with self.assertRaisesRegex(ValueError, 'sibling'):
                stream.StreamArchive(StreamId(bytes(range(16)), 0), 123, None, None,
                    root / 'archive3', quantum_bytes=MAX_FRAME, source=LogicalSource().source(),
                    ack_channel=LogicalAck(), durability=LogicalDurability(),
                    source_observations_path=root / 'archive3' / 'bad.jsonl')

    def test_real_adapter_attempts_socket_handshake_before_reading_visible_source(self):
        class RefusedSocket:
            closed = False
            def setblocking(self, value):
                pass
            def connect(self, path):
                raise ConnectionRefusedError('producer has not listened yet')
            def close(self):
                self.closed = True
        channel = RefusedSocket()
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / 'initializing.stream'
            path.write_bytes(bytes(65600))
            with patch.object(stream.sys, 'platform', 'linux'), \
                    patch.object(stream.platform, 'machine', return_value='x86_64'), \
                    patch.object(stream.socket, 'AF_UNIX', 1, create=True), \
                    patch.object(stream.socket, 'SOCK_SEQPACKET', 5, create=True), \
                    patch.object(stream.socket, 'socket', return_value=channel):
                with self.assertRaisesRegex(ConnectionRefusedError, 'not listened'):
                    stream.StreamArchive(StreamId(bytes(range(16)), 0), 123, path,
                        Path(root) / 'not-listening.ack', Path(root) / 'archive',
                        quantum_bytes=MAX_FRAME, durability=LogicalDurability())
            self.assertTrue(channel.closed)
            self.assertFalse((Path(root) / 'archive').exists())

    def test_source_observations_are_durable_before_ack_and_retain_empty_poll_changes(self):
        wire = LogicalSource()
        wire.append(1, metadata())
        # Sequence/intent may describe the next publication, not committed end.
        struct.pack_into('<QQQ', wire.data, 40, 8, 9, 1)
        expected_header = bytes(wire.data[:64]).hex()
        expected_end = bytes(wire.data[24:32]).hex()
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / 'archive.source.jsonl'
            synced_sizes = []
            class Durability(LogicalDurability):
                def file(self, fd):
                    if path.exists() and os.fstat(fd).st_ino == path.stat().st_ino:
                        synced_sizes.append(path.stat().st_size)
            class Ack(LogicalAck):
                def send(inner, packet):
                    rows = [json.loads(line) for line in path.read_bytes().splitlines()]
                    self.assertEqual(synced_sizes[-1], path.stat().st_size)
                    self.assertEqual(rows[-1]['phase'], 'send_check')
                    self.assertEqual(rows[-1]['checkpoint']['sequence'], 1)
                    self.assertEqual(len(rows[-1]['checkpoint']['checkpoint_hash']), 64)
                    return super().send(packet)
            channel = Ack()
            owner = self.owner(root, wire, channel, Durability())
            try:
                ack = owner.pump()
                rows = [json.loads(line) for line in path.read_bytes().splitlines()]
                self.assertEqual([r['phase'] for r in rows],
                    ['startup', 'scan_before', 'scan_after', 'batch', 'post_archive', 'send_check'])
                for row in rows:
                    observed = row['source']
                    self.assertEqual(observed['header_read_hex'], expected_header)
                    self.assertEqual(observed['end_read_hex'], expected_end)
                    self.assertEqual((observed['device'], observed['inode'], observed['size']), ('simulation', 1, 65600))
                    self.assertLessEqual(observed['read_begin_ns'], observed['read_end_ns'])
                    self.assertLessEqual(len(json.dumps(row).encode()), 4096)
                self.assertEqual(rows[-1]['checkpoint']['checkpoint_hash'], ack.checkpoint_hash)
                self.assertEqual(rows[3]['scan_observations'], [2, 3])
                struct.pack_into('<QQ', wire.data, 48, 10, 1)
                struct.pack_into('<Q', wire.data, 32, 2)
                owner.pump()  # no frames, but changed raw header is owed evidence
                later = [json.loads(line) for line in path.read_bytes().splitlines()]
                self.assertEqual(later[-1]['source']['header_read_hex'], bytes(wire.data[:64]).hex())
                self.assertEqual(later[-1]['checkpoint']['checkpoint_hash'], ack.checkpoint_hash)
                self.assertEqual(len(channel.packets), 1)
                self.assertEqual(len(list((Path(root) / 'archive').iterdir())), 3)
                with self.assertRaises(ValueError):
                    owner.snapshot()
            finally:
                owner.close()

    def test_component_error_retains_pending_notification_and_source_backed_health(self):
        wire, channel = LogicalSource(), LogicalAck()
        wire.append(1, metadata())
        wire.append(3, struct.pack('<BBIIQQBHIHBBQ', 1, 2, 0x80001f24,
            0, 1, 1, 2, 0, 0, 0, 0, 0, 0x06000000))
        wire.append(3, struct.pack('<BBIIQQHIHBBQiI', 1, 3, 0x80019f20,
            0, 2, 2, 0, 0, 0, 0, 0, 0x06000000, -12, 2))
        observed = health() | {'phase': 'submit_error', 'error_name': 'InputOutput'}
        observed['counters']['io_errors'] = 1
        wire.append(4, observed)
        with tempfile.TemporaryDirectory() as root:
            owner = self.owner(root, wire, channel)
            try:
                owner.pump()
                snapshot = owner.snapshot()
                self.assertEqual(snapshot['connections'][0]['directions'][0]['slots'][0]['state'], 'owed')
                self.assertEqual(snapshot['health_observation']['value'], observed)
                retained = list(ArchiveReader(Path(root) / 'archive').frames())
                self.assertEqual(snapshot['health_observation']['source_ref'], retained[-1].source)
                snapshot['health_observation']['value']['counters']['io_errors'] = 99
                self.assertEqual(owner.snapshot()['health_observation']['value']['counters']['io_errors'], 1)
                self.assertIsNone(owner.semantic_error)
            finally:
                owner.close()

    def test_health_and_summary_allow_cumulative_recorded_above_staging_capacity(self):
        wire, channel = LogicalSource(), LogicalAck()
        for kind, payload in [(1, metadata()), (3, record(1)), (3, record(2)), (4, health()), (5, summary())]:
            wire.append(kind, payload)
        with tempfile.TemporaryDirectory() as root:
            owner = self.owner(root, wire, channel)
            self.assertEqual(owner.pump().sequence, 5)
            self.assertEqual(owner.snapshot()['sequence'], 2)
            owner.close()

    def test_semantic_failure_still_archives_and_acks_but_never_snapshots(self):
        wire, channel = LogicalSource(), LogicalAck()
        wire.append(1, metadata())
        wire.append(3, record(2))
        with tempfile.TemporaryDirectory() as root:
            owner = self.owner(root, wire, channel)
            self.assertEqual(owner.pump().sequence, 2)
            error = owner.semantic_error
            with self.assertRaises(ValueError):
                owner.snapshot()
            wire.append(3, record(3))
            self.assertEqual(owner.pump().sequence, 3)
            self.assertEqual(owner.semantic_error, error)
            self.assertEqual(len(list(ArchiveReader(Path(root) / 'archive').frames())), 3)
            self.assertEqual(len(channel.packets), 2)
            owner.close()

    def test_snapshot_table_checks_links_and_never_fills_unknown_observations(self):
        for indexes, sid, valid in [([0, 1, 2], 2, True), ([0, 0], 0, False),
                                    ([0, 1, 2, 3], 2, False), ([0], 1, False)]:
            wire, channel = LogicalSource(), LogicalAck()
            wire.append(1, metadata())
            for index in indexes:
                wire.append(2, provenance(index))
            wire.append(3, struct.pack('<BBIIQQB', 1, 0, 0x80000001, 0, 1, 1, sid))
            with tempfile.TemporaryDirectory() as root:
                owner = self.owner(root, wire, channel)
                owner.pump()
                if valid:
                    self.assertEqual(owner.snapshot()['sequence'], 1)
                    self.assertEqual(owner.snapshot()['connections'], [])
                else:
                    with self.assertRaises(ValueError):
                        owner.snapshot()
                self.assertEqual(owner.raw_checkpoint.sequence, len(indexes) + 2)
                self.assertEqual(len(channel.packets), 1)
                owner.close()

    def test_incremental_health_cadence_suppression_and_counter_regressions(self):
        first = health(attempted=0, ns=1) | {'suppressed': 5}
        first['progress']['enters'] = 10
        changes = [{'period_ns': 2000}, {'suppressed': 4}, {'sequence': 4},
                   {'progress': first['progress'] | {'enters': 9}}]
        for change in changes:
            wire, channel = LogicalSource(), LogicalAck()
            wire.append(1, metadata())
            wire.append(4, first)
            with tempfile.TemporaryDirectory() as root:
                owner = self.owner(root, wire, channel)
                owner.pump()
                self.assertIsNone(owner.semantic_error)
                wire.append(4, first | {'sequence': 2, 'monotonic_ns': 2} | change)
                self.assertEqual(owner.pump().sequence, 3)
                with self.assertRaises(ValueError):
                    owner.snapshot()
                owner.close()

    def test_replay_refs_locate_actual_checkpoint_and_within_batch_offset(self):
        wire, channel = LogicalSource(), LogicalAck()
        wire.append(1, metadata())
        with tempfile.TemporaryDirectory() as root:
            owner = self.owner(root, wire, channel)
            owner.pump()
            wire.append(3, record(1))
            # pause_requested: connection=0, generation=0, direction=0.
            payload = struct.pack('<BBIIQQIHB', 1, 6, 0x80000700, 0, 2, 2, 0, 0, 0)
            wire.append(3, payload)
            ack = owner.pump()
            ref = owner.snapshot()['connections'][0]['source_ref']
            retained = list(ArchiveReader(Path(root) / 'archive').frames())
            self.assertEqual(ref, retained[2].source)
            self.assertEqual((ref.segment, ref.offset, ref.sequence), (2, 96, 3))
            self.assertEqual(ref.archive_id, ack.archive_id)
            owner.close()

    def test_bounded_pump_leaves_later_committed_frames_for_next_batch(self):
        wire, channel = LogicalSource(), LogicalAck()
        wire.append(1, metadata())
        for sequence in range(1, 400):
            wire.append(3, record(sequence))
        with tempfile.TemporaryDirectory() as root:
            owner = self.owner(root, wire, channel)
            first = owner.pump()
            self.assertLess(first.logical_end, wire.end)
            self.assertLessEqual(first.logical_end, MAX_FRAME)
            while owner.raw_checkpoint.logical_end < wire.end:
                owner.pump()
            self.assertEqual(owner.snapshot()['sequence'], 399)
            self.assertEqual(owner.snapshot()['storage']['connections'], 0)
            self.assertEqual(len(list(ArchiveReader(Path(root) / 'archive').frames())), 400)
            owner.close()

    def test_pending_ack_coalesces_and_loss_permanently_stops_ack(self):
        wire, channel = LogicalSource(), LogicalAck()
        wire.append(1, metadata())
        channel.blocked = True
        with tempfile.TemporaryDirectory() as root:
            owner = self.owner(root, wire, channel)
            owner.pump()
            wire.append(3, record(1))
            owner.pump()
            self.assertEqual(channel.packets, [])
            channel.blocked = False
            owner.pump()
            self.assertEqual(len(channel.packets), 1)
            self.assertEqual(struct.unpack_from('<Q', channel.packets[0], 48)[0], 2)
            channel.lost = True
            with self.assertRaises(OSError):
                owner.pump()
            channel.lost = False
            with self.assertRaises(ValueError):
                owner.pump()
            owner.close()

    def test_durability_failure_cannot_send_ack(self):
        class FailingDurability(LogicalDurability):
            fail = False
            def file(self, fd):
                if self.fail:
                    raise OSError('simulated fsync failure')
        wire, channel, durability = LogicalSource(), LogicalAck(), FailingDurability()
        wire.append(1, metadata())
        with tempfile.TemporaryDirectory() as root:
            owner = self.owner(root, wire, channel, durability)
            durability.fail = True
            with self.assertRaises(OSError):
                owner.pump()
            self.assertIsNone(owner.raw_checkpoint)
            self.assertEqual(channel.packets, [])
            owner.close()

    def test_foreign_metadata_is_retained_but_never_acknowledged(self):
        for field, value in [('pid', 999), ('worker', 1), ('run_id', None)]:
            wire, channel = LogicalSource(), LogicalAck()
            wire.append(1, metadata() | {field: value})
            with tempfile.TemporaryDirectory() as root:
                owner = self.owner(root, wire, channel)
                with self.assertRaises(ValueError):
                    owner.pump()
                self.assertEqual(channel.packets, [])
                self.assertEqual(len(list(ArchiveReader(Path(root) / 'archive').frames())), 1)
                owner.close()

    def test_semantic_health_faults_keep_raw_receipts(self):
        bad_health = [health(attempted=3), health(ns=1), health() | {'waiting': 1},
                      health() | {'phase': 'wait_enter'}, health() | {'version': 1}]
        bad_summary = [summary() | {'sequence_exhausted': True},
                       summary() | {'summary': summary()['summary'] | {'attempted': 3}}]
        for kind, bad in [(4, h) for h in bad_health] + [(5, s) for s in bad_summary]:
            wire, channel = LogicalSource(), LogicalAck()
            for k, p in [(1, metadata()), (3, record(1)), (3, record(2)), (kind, bad)]:
                wire.append(k, p)
            with tempfile.TemporaryDirectory() as root:
                owner = self.owner(root, wire, channel)
                self.assertEqual(owner.pump().sequence, 4)
                with self.assertRaises(ValueError):
                    owner.snapshot()
                self.assertEqual(len(channel.packets), 1)
                owner.close()

    def test_sticky_flag_racing_durability_retracts_snapshot(self):
        wire, channel = LogicalSource(), LogicalAck()
        wire.append(1, metadata())
        class FlagDurability(LogicalDurability):
            armed = False
            def file(self, fd):
                if self.armed:
                    struct.pack_into('<Q', wire.data, 32, 4)
        durability = FlagDurability()
        with tempfile.TemporaryDirectory() as root:
            owner = self.owner(root, wire, channel, durability)
            durability.armed = True
            owner.pump()
            with self.assertRaises(ValueError):
                owner.snapshot()
            self.assertEqual(len(channel.packets), 1)
            owner.close()

    def test_logical_simulation_real_archive_codec_and_cumulative_records(self):
        wire, channel = LogicalSource(), LogicalAck()
        wire.append(1, metadata())
        wire.append(3, record(1))
        wire.append(3, record(2))
        with tempfile.TemporaryDirectory() as root:
            owner = self.owner(root, wire, channel)
            ack = owner.pump()
            self.assertEqual(owner.snapshot()['sequence'], 2)
            self.assertEqual(len(channel.packets), 1)
            packet = channel.packets[0]
            self.assertEqual(packet[:8], b'ZL4ACK02')
            self.assertEqual(packet[8:24], bytes(range(16)))
            self.assertEqual(struct.unpack_from('<II', packet, 24), (0, 0))
            self.assertEqual(packet[32:48], bytes.fromhex(ack.archive_id))
            self.assertEqual(struct.unpack_from('<QQ', packet, 48), (3, wire.end))
            retained = list(ArchiveReader(Path(root) / 'archive').frames())
            self.assertEqual([f.sequence for f in retained], [1, 2, 3])
            self.assertEqual(owner.raw_checkpoint, ack)
            self.assertFalse(hasattr(owner, 'finalize'))
            owner.close()


@unittest.skipUnless(sys.platform == 'linux' and platform.machine().lower() in ('x86_64', 'amd64'),
                     'native ordered mmap/SEQPACKET requires Linux x86_64; not executed here')
class NativeLinuxTests(unittest.TestCase):
    def test_observation_unlink_and_replacement_syscalls_block_ack(self):
        for replace in (False, True):
            with self.subTest(replace=replace), tempfile.TemporaryDirectory() as root:
                wire, channel = LogicalSource(), LogicalAck()
                wire.append(1, metadata())
                owner = stream.StreamArchive(StreamId(bytes(range(16)), 0), 123, None, None,
                    Path(root) / 'archive', quantum_bytes=MAX_FRAME,
                    source=wire.source(), ack_channel=channel)
                try:
                    owner.pump()
                    path = Path(root) / 'archive.source.jsonl'
                    self.assertEqual(path.stat().st_mode & 0o777, 0o600)
                    if replace:
                        path.rename(Path(root) / 'old')
                        path.write_bytes(b'foreign')
                    else:
                        path.unlink()
                    wire.append(3, record(1))
                    with self.assertRaises((ValueError, OSError)):
                        owner.pump()
                    self.assertEqual(len(channel.packets), 1)
                finally:
                    owner.close()

    def test_real_mmap_source_archive_and_seqpacket_receipt(self):
        with tempfile.TemporaryDirectory() as root:
            root = Path(root)
            path, ack_path = root / 'worker-0.stream', root / 'worker-0.ack'
            wire = LogicalSource()
            wire.append(1, metadata() | {'pid': os.getpid(), 'tid': os.getpid()})
            wire.append(3, record(1))
            path.write_bytes(wire.data)
            listener = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
            listener.bind(str(ack_path))
            listener.listen(1)
            listener.settimeout(2)
            owner = None
            peer = None
            try:
                owner = stream.StreamArchive(StreamId(bytes(range(16)), 0), os.getpid(),
                    path, ack_path, root / 'archive', quantum_bytes=MAX_FRAME)
                peer, _ = listener.accept()
                peer.settimeout(2)
                ack = owner.pump()
                self.assertEqual(struct.unpack_from('<QQ', peer.recv(64), 48), (2, ack.logical_end))
                with path.open('r+b') as file, mmap.mmap(file.fileno(), 0) as shared:
                    raw = frame(3, wire.end, 3, record(2))
                    shared[64 + wire.end:64 + wire.end + len(raw)] = raw
                    # Fixture publishes the end last, like the producer protocol.
                    struct.pack_into('<QQ', shared, 40, 3, 3)
                    struct.pack_into('<Q', shared, 24, wire.end + len(raw))
                    owner.pump()
                self.assertEqual(struct.unpack_from('<Q', peer.recv(64), 48)[0], 3)
                self.assertEqual(owner.snapshot()['sequence'], 2)
                peer.close()
                peer = None
                self.assertEqual(owner.pump().sequence, 3)
                self.assertEqual(owner.snapshot()['ack_channel_state'], 'closed')
                self.assertEqual(owner.snapshot()['finality'], 'unestablished')
            finally:
                if peer is not None:
                    peer.close()
                if owner is not None:
                    owner.close()
                listener.close()

    def test_named_inode_replacement_symlink_and_hardlink_are_refused(self):
        with tempfile.TemporaryDirectory() as root:
            root = Path(root)
            path = root / 'worker-0.stream'
            wire = LogicalSource()
            path.write_bytes(wire.data)
            source = stream.BoundedSource(path)
            try:
                path.rename(root / 'old')
                path.write_bytes(wire.data)
                with self.assertRaises(ValueError):
                    source.scan(MAX_FRAME)
            finally:
                source.close()
            path.unlink()
            path.symlink_to(root / 'old')
            with self.assertRaises(OSError):
                stream.BoundedSource(path)
            path.unlink()
            os.link(root / 'old', path)
            with self.assertRaises(ValueError):
                stream.BoundedSource(path)


if __name__ == '__main__':
    unittest.main()
