"""Incremental bounded source -> durable raw archive -> bounded interpretation.

Live ordered pread is supported ONLY on Linux x86_64 (coherent shared page
cache and producer aligned release stores). Injected reads are logical
simulations, not portable acquire loads. Sealed is never writer quiescence.
Final-prefix witnessing needs an external quiescence authority integration;
this module deliberately has no finalize method or process-exit heuristic.
"""
from copy import deepcopy
import os
from pathlib import Path
import platform
import socket
import stat
import struct
import sys
import time

try:
    from . import evidence_archive as archive, evidence_codec as codec, live_journal as journal
    from .bounded_replay import LifecycleReplay
except ImportError:
    import evidence_archive as archive, evidence_codec as codec, live_journal as journal
    from bounded_replay import LifecycleReplay


def _linux():
    if sys.platform != 'linux' or platform.machine().lower() not in ('x86_64', 'amd64'):
        raise OSError('live source ordering requires Linux x86_64')


class AckChannel:
    """Owned Linux SOCK_SEQPACKET; kernel peer-PID checked against expected PID.

    PID alone does not authenticate a namespace or process lifetime.
    """
    def __init__(self, path, pid):
        _linux()
        self.socket = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        try:
            self.socket.setblocking(False)
            self.socket.connect(os.fspath(path))
            peer = self.socket.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
            if struct.unpack('3i', peer)[0] != pid:
                raise ValueError('ACK peer PID mismatch')
        except BaseException:
            self.close()
            raise

    def check(self):
        try:
            data = self.socket.recv(1, socket.MSG_PEEK | socket.MSG_DONTWAIT)
        except BlockingIOError:
            return
        if not data:
            raise EOFError('ACK peer closed')
        raise ValueError('unexpected ACK peer payload')

    def send(self, packet):
        return self.socket.send(packet, socket.MSG_DONTWAIT | socket.MSG_NOSIGNAL)

    def close(self):
        self.socket.close()


class BoundedSource:
    """Exclusive consumer; scan copies at most Q new bytes, never history.

    ordered_read(length, offset) and identity_check() are an explicit portable
    logical-simulation seam. identity_check returns (device, inode, file_size)
    and must check both named and open single-link regular-file identity.
    advance is only for the owner after Archive.append returns its durable Ack.
    observer(phase, observation) receives exact end/header reads before semantic
    validation, including startup. It must durably retain or raise; exceptions
    stop the owner. Separate reads need not represent one atomic header image.
    """
    def __init__(self, path, *, ordered_read=None, identity_check=None, observer=None):
        self.fd = -1
        self.failed = False
        self.cursor = self.sequence = self.flags = self.state = self.end = 0
        self._pending = None
        self.observer = observer
        self.observation = None
        if ordered_read is None:
            _linux()
            self.path = Path(path)
            self.fd = os.open(self.path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            self._read = lambda length, offset: journal._exact(self.fd, length, offset)
            self._identity = self._file_identity
        else:
            if identity_check is None:
                raise ValueError('simulation requires identity callback')
            self._read, self._identity = ordered_read, identity_check
        try:
            self.identity = self._identity()
            self.ring_bytes = self._header(initial=True, phase='startup')[0]
            if self.identity[2] != 64 + self.ring_bytes:
                raise ValueError('source file extent')
        except BaseException:
            self.close()
            raise

    def _file_identity(self):
        named, opened = self.path.stat(follow_symlinks=False), os.fstat(self.fd)
        for value in (named, opened):
            if not stat.S_ISREG(value.st_mode) or value.st_nlink != 1:
                raise ValueError('source requires single-link regular file')
        a = (named.st_dev, named.st_ino, named.st_size)
        if a != (opened.st_dev, opened.st_ino, opened.st_size):
            raise ValueError('source named/open identity changed')
        return a

    def _exact(self, length, offset):
        raw = self._read(length, offset)
        if type(raw) is not bytes or len(raw) != length:
            raise ValueError('short source read')
        return raw

    def _header(self, initial=False, phase='check'):
        begin = time.monotonic_ns()
        identity = self._identity()
        if identity != self.identity:
            raise ValueError('source identity changed')
        # Commit end is authoritative and published LAST. Read it first; later
        # sequence/intent words may already describe the next publication.
        end_raw = self._exact(8, 24)
        raw = self._exact(64, 0)
        self.observation = dict(device=identity[0], inode=identity[1], size=identity[2],
            end_read_hex=end_raw.hex(), header_read_hex=raw.hex(),
            read_begin_ns=begin, read_end_ns=time.monotonic_ns())
        if self.observer is not None:
            self.observer(phase, self.observation)
        end = struct.unpack('<Q', end_raw)[0]
        magic, version, size, _, flags, seq, intent, state = struct.unpack('<8s7Q', raw)
        if magic != b'ZL4STRM2' or version != 2 or not 65536 <= size <= 256 << 20 or size % 8:
            raise ValueError('source magic/version/ring bounds')
        if end % 8 or flags & ~7 or state & ~1:
            raise ValueError('source end/flags/state')
        if not initial and (size != self.ring_bytes or end < self.end or self.flags & ~flags or self.state & ~state):
            raise ValueError('source end/flags/state regressed')
        self.end, self.flags, self.state = end, flags, state
        return size, end

    def check(self, phase='check'):
        if self.failed:
            raise ValueError('source owner failed')
        try:
            self._header(phase=phase)
            if self.end - self.cursor > self.ring_bytes or self.end < self.cursor:
                raise ValueError('source overrun/regression')
        except Exception:
            self.failed = True
            raise

    def _ring(self, start, length):
        offset = start % self.ring_bytes
        first = min(length, self.ring_bytes - offset)
        raw = self._exact(first, 64 + offset)
        if first < length:
            raw += self._exact(length - first, 64)
        return raw

    def scan(self, quantum_bytes):
        if type(quantum_bytes) is not int or not archive.MAX_FRAME <= quantum_bytes <= self.ring_bytes:
            raise ValueError('quantum must cover max frame and fit ring')
        try:
            self.check('scan_before')
            end, cursor, seq = self.end, self.cursor, self.sequence
            frames, used = [], 0
            while cursor < end:
                if end - cursor < 64:
                    raise ValueError('torn committed frame header')
                head = self._ring(cursor, 64)
                length = struct.unpack_from('<Q', head, 16)[0]
                extent = (64 + length + 7) & ~7
                if not 0 < length <= archive.MAX_PAYLOAD or extent > end - cursor:
                    raise ValueError('committed frame extent')
                if used + extent > quantum_bytes:
                    break
                raw = self._ring(cursor, extent)
                value = archive.decode_frame(raw)
                if value.sequence != seq + 1 or value.logical_start != cursor:
                    raise ValueError('source frame sequence/start')
                frames.append(raw)
                used += extent
                cursor, seq = value.logical_end, value.sequence
            self.check('scan_after')
            self._pending = (seq, cursor)
            return frames
        except Exception:
            self.failed = True
            raise

    def advance(self, sequence, logical_end):
        if self.failed or (sequence, logical_end) != self._pending:
            raise ValueError('advance must name last copied batch')
        self.sequence, self.cursor = sequence, logical_end
        self._pending = None

    def close(self):
        if self.fd >= 0:
            os.close(self.fd)
            self.fd = -1


class SourceObservations:
    """One exclusive append-only sibling journal, bounded records and open state.

    Constant metadata checks detect observable loss/modification, not malicious
    timestamp forgery or undetectable media corruption. Disk grows with polls;
    observations do not assert continuous health or external writer quiescence.
    """
    def __init__(self, path, durability):
        self.path, self.durability = Path(path), durability
        self.fd = -1
        self.sequence = 0
        self.failed = False
        try:
            self.parent = archive._directory(self.path.parent)
            self.fd = archive._open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_EXCL)
            self.fingerprint = archive._fingerprint(self.path)
            archive._bind(self.fd, self.fingerprint)
            self.durability.file(self.fd)
            self.durability.directory(self.path.parent)
            self.check()
        except BaseException:
            self.close()
            raise

    def check(self):
        if self.failed:
            raise ValueError('source observation owner failed')
        try:
            if (archive._directory(self.path.parent) != self.parent or
                    archive._fingerprint(self.path) != self.fingerprint):
                raise ValueError('source observation journal changed')
            archive._bind(self.fd, self.fingerprint)
        except BaseException:
            self.failed = True
            raise

    def append(self, phase, source, checkpoint, scan_observations=None):
        try:
            self.check()
            receipt = None if checkpoint is None else dict(
                archive_id=checkpoint.archive_id, stream=checkpoint.stream.wire(),
                checkpoint=checkpoint.checkpoint, sequence=checkpoint.sequence,
                logical_end=checkpoint.logical_end, checkpoint_hash=checkpoint.checkpoint_hash)
            row = dict(schema='zl4-source-observation', version=1,
                observation_sequence=self.sequence + 1, phase=phase,
                source=source, checkpoint=receipt)
            if scan_observations is not None:
                row['scan_observations'] = scan_observations
            raw = archive._json(row)
            if len(raw) > 4096:
                raise ValueError('source observation record bound')
            size = archive._offset(self.fingerprint[3] + len(raw))
            archive._write_all(self.fd, raw)
            self.durability.file(self.fd)
            after = archive._fingerprint(self.path)
            if after[:3] != self.fingerprint[:3] or after[3] != size:
                raise ValueError('source observation append identity/extent changed')
            archive._bind(self.fd, after)
            self.fingerprint = after
            self.check()
            self.sequence += 1
        except BaseException:
            self.failed = True
            raise

    def close(self):
        self.failed = True
        if self.fd >= 0:
            fd, self.fd = self.fd, -1
            os.close(fd)


class Interpretation:
    """Portable incremental semantics. Raw retention is deliberately separate."""
    def __init__(self, stream, pid):
        self.stream, self.pid = stream, pid
        self.metadata = self.replay = None
        self.sequence = self.last_ns = 0
        self.snapshots = {}
        self.terminal = False
        self.health_sequence = self.health_suppressed = 0
        self.health_period = None
        self.health_counters = None
        self.health_observation = None

    def bind(self, frame):
        if frame.kind != 1 or frame.sequence != 1:
            raise ValueError('metadata must be the first frame')
        h = journal.loads(frame.payload)
        journal.fields(h, 'kind schema version run_id worker pid tid evidence_events record_staging_capacity pool_capacity buffer_capacity slots cancel_capacity clock'.split())
        if (h['kind'] != 'header' or h['schema'] != 'zl4-stream-evidence' or
                journal.integer(h['version']) != 2 or h['clock'] != 'MONOTONIC'):
            raise ValueError('unsupported stream metadata')
        run = h['run_id']
        if type(run) is not list or len(run) != 16:
            raise ValueError('unbound stream identity')
        for byte in run:
            journal.integer(byte, 8)
        for key in ('worker', 'pid', 'tid', 'evidence_events', 'record_staging_capacity',
                    'pool_capacity', 'buffer_capacity', 'slots', 'cancel_capacity'):
            journal.integer(h[key], 32)
        if (bytes(run) != self.stream.run_id or h['worker'] != self.stream.worker or
                h['pid'] != self.pid or not h['tid'] or not h['evidence_events'] or
                h['record_staging_capacity'] != 1):
            raise ValueError('foreign stream identity or staging capacity')
        self.replay = LifecycleReplay(self.stream, h['pool_capacity'], h['buffer_capacity'], h['slots'], h['cancel_capacity'])
        self.metadata = h

    def accept(self, frame, ref):
        if frame.kind == 1:
            if frame.sequence != 1:
                raise ValueError('duplicate metadata')
            return
        if self.terminal:
            raise ValueError('frame after summary')
        if frame.kind == 3:
            r = codec.decode(frame.payload)
            if r['worker'] != self.stream.worker or r['sequence'] != self.sequence + 1:
                raise ValueError('worker/record sequence mismatch')
            self._time(r['monotonic_ns'])
            sid = r['event'].get('snapshot_id')
            if sid is not None and sid not in self.snapshots:
                raise ValueError('missing snapshot reference')
            self.replay.accept(r, ref)
            self.sequence = r['sequence']
        elif frame.kind == 2:
            payload = journal.loads(frame.payload)
            journal.fields(payload, ('kind', 'snapshot'))
            if payload['kind'] != 'snapshot':
                raise ValueError('snapshot kind mismatch')
            value = payload['snapshot']
            journal._snapshot(value)
            if value['worker'] != self.stream.worker or value['id'] in self.snapshots:
                raise ValueError('snapshot identity/duplicate')
            self.snapshots[value['id']] = value
        elif frame.kind == 4:
            value = journal.loads(frame.payload)
            self._health(value)
            self.health_observation = dict(value=value, source_ref=ref)
        elif frame.kind == 5:
            payload = journal.loads(frame.payload)
            journal.fields(payload, ('kind', 'summary', 'sequence_exhausted'))
            if payload['kind'] != 'summary' or type(payload['sequence_exhausted']) is not bool:
                raise ValueError('summary kind/exhaustion')
            s = payload['summary']
            journal.fields(s, 'worker enabled capacity recorded attempted dropped clock_regressions clock_failures uncorrelated_cancels loss_free'.split())
            for name in s.keys() - {'enabled', 'loss_free'}:
                journal.integer(s[name])
            if type(s['enabled']) is not bool or type(s['loss_free']) is not bool:
                raise ValueError('summary boolean')
            if (s['worker'] != self.stream.worker or s['recorded'] != self.sequence or
                    s['attempted'] != s['recorded'] + s['dropped'] or
                    s['capacity'] != self.metadata['record_staging_capacity']):
                raise ValueError('summary accounting')
            clean = s['enabled'] and not payload['sequence_exhausted'] and not any(
                s[n] for n in ('dropped', 'clock_regressions', 'clock_failures', 'uncorrelated_cancels'))
            if s['loss_free'] != clean or not clean:
                raise ValueError('summary recorder failure')
            self.terminal = True
        else:
            raise ValueError('unknown semantic frame')

    def _health(self, h):
        journal.fields(h, journal.HEALTH_FIELDS)
        if h['kind'] != 'health' or journal.integer(h['version'], 32) != 2 or type(h['waiting']) is not bool:
            raise ValueError('health kind/version/wait state')
        if journal.integer(h['worker'], 32) != self.stream.worker or journal.integer(h['sequence']) != self.health_sequence + 1:
            raise ValueError('health worker/sequence')
        attempted = journal.integer(h['record_sequence'])
        if attempted < self.sequence:
            raise ValueError('health attempt behind recorded count')
        if attempted > self.sequence:
            raise ValueError('recorder dropped %d of %d attempted records' % (attempted - self.sequence, attempted))
        period, suppressed = journal.integer(h['period_ns']), journal.integer(h['suppressed'])
        if self.health_period is not None and period != self.health_period:
            raise ValueError('health cadence changed')
        if suppressed < self.health_suppressed:
            raise ValueError('health suppression counter regressed')
        if h['phase'] not in ('loop_entry', 'wait_enter', 'wait_return', 'wait_error', 'copy_error',
                              'iteration_end', 'loop_exit', 'ring_unusable', 'submit_error', 'worker_stopped', 'worker_init_failed'):
            raise ValueError('unknown health phase')
        if ((h['phase'] == 'wait_enter' and not h['waiting']) or
                (h['phase'] in ('wait_return', 'wait_error', 'loop_exit', 'worker_stopped', 'worker_init_failed') and h['waiting'])):
            raise ValueError('health wait state disagrees with phase')
        if h['error_name'] is not None and type(h['error_name']) is not str:
            raise ValueError('health error type')
        groups = dict(counters='io_errors stale_gen stale_free bundle_desync sq_full cq_overflow',
            scenario_counters='timeouts peer_resets buf_exhausted zc_enomem',
            progress='loop_iterations enters cqes bytes_up bytes_down conns_accepted conns_closed')
        counters = {}
        for group, names in groups.items():
            journal.fields(h[group], names.split())
            for name in names.split():
                value = journal.integer(h[group][name], 64, name == 'cq_overflow')
                if self.health_counters is not None and value < self.health_counters[name]:
                    raise ValueError('health counter regressed')
                counters[name] = value
        self._time(h['monotonic_ns'])
        self.health_sequence += 1
        self.health_period, self.health_suppressed = period, suppressed
        self.health_counters = counters
        # Valid component errors are observations for the health classifier, not
        # malformed lifecycle input. Pending notifications must survive them.

    def _time(self, ns):
        journal.integer(ns)
        if ns < self.last_ns:
            raise ValueError('stream clock regression')
        self.last_ns = ns


class StreamArchive:
    """Single owner. pump returns latest durable raw Ack, never a row verdict.

    quantum_bytes is [MAX_FRAME, min(ring_bytes, MAX_BATCH)]. Injected source,
    ack_channel and durability are explicit system-boundary simulation seams.
    Semantic errors latch one bounded diagnostic but continue raw retention;
    framing, identity, archive, observation-journal or socket failures stop ACKs.
    Peer EOF/reset closes reclamation permanently but permits bounded raw drain;
    normal shutdown and hard stop can leave committed frames after channel EOF.
    A closed channel never proves writer quiescence or final-prefix success.
    source_observations_path defaults to <archive_directory>.source.jsonl and
    must be an exclusive sibling, leaving Archive v3's three files unchanged.
    Each <=4096-byte journal row is fsynced before ACK; batch rows associate the
    scan observation range with its durable checkpoint hash. Empty polls retain
    header changes too (no continuous-health claim). failure is a bounded last
    local diagnostic, not a persisted verdict or independent deadline authority.
    snapshot adds only latest source-backed health, not a health/pass Boolean.
    """
    def __init__(self, stream, pid, ring_file, ack_path, archive_directory, *,
                 quantum_bytes, durability=None, source=None, ack_channel=None,
                 source_observations_path=None):
        if type(stream) is not archive.StreamId or not journal.integer(pid, 32):
            raise ValueError('expected stream and PID required')
        self.failed = False
        self.semantic_error = None
        self.failure = None
        self.observations = None
        self.raw_checkpoint = None
        self.pending_ack = None
        self.ack_closed = False
        self.source = source
        self.channel = None
        try:
            # The producer initializes its visible stream header BEFORE listen.
            # Connecting first excludes a partially initialized visible file; it
            # is not metadata/arming proof. Startup retry belongs to the caller's
            # immutable attempt deadline, never to header repair here.
            self.channel = ack_channel if ack_channel is not None else AckChannel(ack_path, pid)
            if type(quantum_bytes) is not int or not archive.MAX_FRAME <= quantum_bytes <= archive.MAX_BATCH:
                raise ValueError('invalid bounded pump quantum')
            self.quantum = quantum_bytes
            directory = Path(archive_directory)
            observation_path = (Path(source_observations_path) if source_observations_path is not None
                                else directory.with_name(directory.name + '.source.jsonl'))
            if (observation_path.parent.resolve() != directory.parent.resolve() or
                    observation_path.name == directory.name):
                raise ValueError('source observation journal must be an archive sibling')
            self.archive = archive.Archive.create(archive_directory, stream,
                max_batch_bytes=quantum_bytes, durability=durability)
            self.observations = SourceObservations(observation_path, self.archive.durability)
            if self.source is None:
                self.source = BoundedSource(ring_file, observer=self._observe)
            else:
                self._observe('startup', self.source.observation)
                self.source.observer = self._observe
            if quantum_bytes > self.source.ring_bytes:
                raise ValueError('invalid bounded pump quantum')
            self.interpretation = Interpretation(stream, pid)
        except BaseException:
            self.close()
            raise

    def _observe(self, phase, observation):
        self.observations.append(phase, observation, self.raw_checkpoint)

    def _latch(self, error):
        if self.semantic_error is None:
            self.semantic_error = str(error)[:512]

    def _close_acknowledgements(self):
        # EOF can precede draining the producer's final committed frames. It
        # closes reclamation irrevocably, not raw retention; it proves neither
        # process exit nor absence of another writer holding the mapping.
        self.ack_closed = True
        self.pending_ack = None
        self.source.check('ack_channel_closed')

    def _check_channel(self):
        if not self.ack_closed:
            try:
                self.channel.check()
            except (EOFError, BrokenPipeError, ConnectionResetError):
                self._close_acknowledgements()

    def _send(self):
        self._check_channel()
        if self.ack_closed or self.pending_ack is None:
            return
        self.source.check('send_check')
        if self.source.flags:
            self._latch('producer sticky flags: %d' % self.source.flags)
        # Revalidate archive identity even when an earlier EAGAIN delayed send.
        ack = self.archive.acknowledgement()
        if ack != self.pending_ack:
            raise ValueError('pending ACK no longer names archive checkpoint')
        self.observations.check()
        packet = struct.pack('<8s16sII16sQQ', b'ZL4ACK02', ack.stream.run_id,
            ack.stream.worker, 0, bytes.fromhex(ack.archive_id), ack.sequence, ack.logical_end)
        try:
            written = self.channel.send(packet)
        except BlockingIOError:
            return
        except (EOFError, BrokenPipeError, ConnectionResetError):
            self._close_acknowledgements()
            return
        if written != 64:
            raise OSError('short ACK packet')
        self.pending_ack = None

    def pump(self):
        if self.failed:
            raise ValueError('stream archive owner failed; no further ACK')
        try:
            self._check_channel()
            self.observations.check()
            scan_first = self.observations.sequence + 1
            frames = self.source.scan(self.quantum)
            scan_last = self.observations.sequence
            if self.source.flags:
                self._latch('producer sticky flags: %d' % self.source.flags)
            if frames:
                ack = self.archive.append(frames)
                self.raw_checkpoint = ack
                self.observations.append('batch', self.source.observation, ack, [scan_first, scan_last])
                if self.interpretation.metadata is None:
                    # Even foreign metadata is retained, but no reclamation ACK
                    # can escape until the independently expected identity binds.
                    self.interpretation.bind(archive.decode_frame(frames[0]))
                self.source.check('post_archive')
                if self.source.flags:
                    self._latch('producer sticky flags: %d' % self.source.flags)
                offset = 0
                for raw in frames:
                    if self.semantic_error is None:
                        value = archive.decode_frame(raw)
                        ref = archive.SourceRef(ack.archive_id, ack.checkpoint, offset, ack.stream, value.sequence)
                        try:
                            self.interpretation.accept(value, ref)
                        except (ValueError, TypeError, KeyError, OverflowError) as exc:
                            self._latch(exc)
                    offset += len(raw)
                self.source.advance(ack.sequence, ack.logical_end)
                self.pending_ack = None if self.ack_closed else ack  # supersede an unsent cumulative ACK
            self._send()
            self._check_retention()
            return self.raw_checkpoint
        except Exception as exc:
            self.failed = True
            self.failure = str(exc)[:512]
            self.pending_ack = None
            raise

    def _check_retention(self):
        try:
            self.observations.check()
            if self.raw_checkpoint is not None and self.archive.acknowledgement() != self.raw_checkpoint:
                raise ValueError('raw checkpoint changed')
        except Exception as exc:
            self.failed = True
            self.failure = str(exc)[:512]
            self.pending_ack = None
            raise

    def snapshot(self):
        if self.failed or self.semantic_error is not None or self.interpretation.replay is None:
            raise ValueError('no trustworthy interpretation: ' + (self.semantic_error or 'unbound/failed owner'))
        self._check_retention()
        return self.interpretation.replay.snapshot() | {
            'health_observation': deepcopy(self.interpretation.health_observation),
            'ack_channel_state': 'closed' if self.ack_closed else 'open',
            'summary_observed': self.interpretation.terminal,
            'finality': 'unestablished'}

    def close(self):
        self.failed = True
        try:
            if self.channel is not None:
                channel, self.channel = self.channel, None
                channel.close()
        finally:
            try:
                if self.source is not None:
                    self.source.close()
            finally:
                if self.observations is not None:
                    self.observations.close()
