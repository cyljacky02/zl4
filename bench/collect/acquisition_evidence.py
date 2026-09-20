"""Collector-owned, single-process continuous archive acquisition.

The subprocess is launched before producers and inherits only the umbrella,
never a producer scope. Native containment, not Python timeouts, bounds blocked
filesystem I/O. No thread, restart, history expansion or quiescence inference.
StreamSession exposes the logical source/durability boundary for portable tests.
"""
from dataclasses import asdict, is_dataclass
import hashlib
import json
import os
from pathlib import Path
import select
import re
import socket
import struct
import subprocess
import sys
import time

try:
    from . import evidence_archive as archive, evidence_codec as codec
    from .stream_archive import StreamArchive, AckChannel
except ImportError:
    import evidence_archive as archive, evidence_codec as codec
    from stream_archive import StreamArchive, AckChannel

MAX_MESSAGE = 16 << 20


class _NotReady(ValueError):
    pass


def _checkpoint(ack):
    if ack is None:
        raise ValueError('missing durable ACK')
    return dict(archive_id=ack.archive_id, stream=ack.stream.wire(),
                checkpoint=ack.checkpoint, checkpoint_hash=ack.checkpoint_hash,
                sequence=ack.sequence, logical_end=ack.logical_end)


def _fields(value, names):
    if type(value) is not dict or set(value) != set(names.split()):
        raise ValueError('invalid final-prefix fields')


def _hex(value, length):
    if type(value) is not str or re.fullmatch('[0-9a-f]{%d}' % length, value) is None:
        raise ValueError('invalid final-prefix hex')
    return bytes.fromhex(value)


def _text(value):
    if type(value) is not str or not value or len(value) > 4096 or '\0' in value:
        raise ValueError('invalid final-prefix text')


def validate_scope_receipt_format(receipt):
    """Grammar only: admission/empty flags are not OS quiescence evidence."""
    _fields(receipt, 'version cgroup device inode start_ns deadline_ns collector_pid admission_closed observed_empty_ns kill_attempted kill_requested kill_failed')
    _text(receipt['cgroup'])
    for key in ('version', 'device', 'inode', 'start_ns', 'deadline_ns', 'observed_empty_ns'):
        archive.integer(receipt[key])
    archive.integer(receipt['collector_pid'], 32)
    for key in ('admission_closed', 'kill_attempted', 'kill_requested', 'kill_failed'):
        if type(receipt[key]) is not bool:
            raise ValueError('invalid final-prefix scope flag')
    if (receipt['version'] != 1 or not receipt['collector_pid'] or
            not receipt['admission_closed'] or
            receipt['kill_attempted'] != (receipt['kill_requested'] or receipt['kill_failed']) or
            not receipt['start_ns'] <= receipt['observed_empty_ns'] < receipt['deadline_ns']):
        raise ValueError('invalid final-prefix scope receipt')


def validate_final_prefix_format(witness):
    """Check the producer's full wire grammar and return its typed receipt.

    No I/O, finality, archive existence, health or kernel-release proof. The
    producer must corroborate quiescence; consumers must independently bind
    declaration/source hashes and validate actual archive bytes through the ACK.
    """
    _fields(witness, 'schema version name checkpoint archive_directory metadata source source_flags scope_receipt scope_receipt_sha256 summary_observed record_sequence kernel_reference_release')
    archive.integer(witness['version'])
    archive.integer(witness['source_flags'])
    archive.integer(witness['record_sequence'])
    _text(witness['name'])
    _text(witness['archive_directory'])
    if (witness['schema'] != 'zl4-final-prefix' or witness['version'] != 1 or
            witness['source_flags'] != 0 or type(witness['summary_observed']) is not bool or
            witness['kernel_reference_release'] != 'not-derived'):
        raise ValueError('invalid final-prefix witness')
    scope = witness['scope_receipt']
    validate_scope_receipt_format(scope)
    _hex(witness['scope_receipt_sha256'], 64)
    if hashlib.sha256(_json(scope)).hexdigest() != witness['scope_receipt_sha256']:
        raise ValueError('final-prefix scope hash mismatch')
    value = dict(witness['checkpoint']) if type(witness['checkpoint']) is dict else witness['checkpoint']
    _fields(value, 'archive_id stream checkpoint checkpoint_hash sequence logical_end')
    _fields(value['stream'], 'run_id worker')
    stream = archive.StreamId(_hex(value['stream']['run_id'], 32), value['stream']['worker'])
    _hex(value['archive_id'], 32)
    _hex(value['checkpoint_hash'], 64)
    for key in ('checkpoint', 'sequence', 'logical_end'):
        archive.integer(value[key])
        if not value[key]:
            raise ValueError('empty final-prefix checkpoint')
    if value['checkpoint'] > value['sequence']:
        raise ValueError('final-prefix checkpoint exceeds sequence')
    value['stream'] = stream
    ack = archive.Ack(**value)
    source = witness['source']
    _fields(source, 'device inode size end_read_hex header_read_hex read_begin_ns read_end_ns')
    for key in ('device', 'inode', 'size', 'read_begin_ns', 'read_end_ns'):
        archive.integer(source[key])
    raw = _hex(source['header_read_hex'], 128)
    end_read = struct.unpack('<Q', _hex(source['end_read_hex'], 16))[0]
    magic, version, size, end, flags, sequence, intent, state = struct.unpack('<8s7Q', raw)
    if (magic != b'ZL4STRM2' or version != 2 or not 65536 <= size <= 256 << 20 or
            size % 8 or source['size'] != size + 64 or state not in (0, 1) or
            flags != 0 or end % 8 or sequence != intent or sequence != ack.sequence or
            end != ack.logical_end or end_read != end or
            not scope['observed_empty_ns'] <= source['read_begin_ns'] <= source['read_end_ns'] < scope['deadline_ns']):
        raise ValueError('final-prefix header differs from archive receipt/envelope')
    metadata = witness['metadata']
    _fields(metadata, 'kind schema version run_id worker pid tid evidence_events record_staging_capacity pool_capacity buffer_capacity slots cancel_capacity clock')
    for key in ('version', 'worker', 'pid', 'tid', 'evidence_events', 'record_staging_capacity',
                'pool_capacity', 'buffer_capacity', 'slots', 'cancel_capacity'):
        archive.integer(metadata[key], 32)
    run = metadata['run_id']
    if type(run) is not list or len(run) != 16:
        raise ValueError('invalid final-prefix metadata run')
    for byte in run:
        archive.integer(byte, 8)
    if (metadata['kind'] != 'header' or metadata['schema'] != 'zl4-stream-evidence' or
            metadata['version'] != 2 or metadata['clock'] != 'MONOTONIC' or
            bytes(run) != stream.run_id or metadata['worker'] != stream.worker or
            not metadata['pid'] or not metadata['tid'] or not metadata['evidence_events'] or
            metadata['record_staging_capacity'] != 1 or witness['record_sequence'] >= ack.sequence):
        raise ValueError('invalid final-prefix metadata binding')
    return ack


def final_checkpoint(witness):
    """Read the retained witness and return its exact typed archive receipt.

    This does not manufacture durability from a file. Acquisition obtains the
    witness from its owned archiver after quiescence; readers bind that same
    object to the retained file and independently validate its archive prefix.
    """
    receipt = validate_final_prefix_format(witness)
    directory = Path(witness['archive_directory'])
    retained = json.loads(archive._read(directory.with_name(directory.name + '.final.json'), MAX_MESSAGE))
    if _json(retained) != _json(witness):
        raise ValueError('final-prefix witness differs from retained observation')
    return receipt


def archived_startup(witness):
    """Re-read the selected final archive; retain only the bounded startup prefix.

    All frames/checkpoints are checked to the final receipt. The returned rows
    are source data for creator correlation, not a saved successful join.
    """
    try:
        from .stream_archive import Interpretation
    except ImportError:
        from stream_archive import Interpretation
    checkpoint = final_checkpoint(witness)
    reader = archive.ArchiveReader(witness['archive_directory'])
    interpreter = Interpretation(checkpoint.stream, witness['metadata']['pid'])
    rows, ready = [], False
    for frame in reader.frames(through=checkpoint):
        if interpreter.metadata is None:
            interpreter.bind(frame)
        interpreter.accept(frame, frame.source)
        if ready:
            continue
        if len(rows) >= 256:
            raise ValueError('startup prefix exceeds 256 frames')
        if frame.kind in (1, 2):
            row = json.loads(frame.payload)
        elif frame.kind == 3:
            row = dict(kind='event', record=codec.decode(frame.payload))
            kind = row['record']['event']['kind']
            if kind not in ('ring_setup_attempt', 'worker_ready'):
                raise ValueError('unexpected event before startup readiness')
            ready = kind == 'worker_ready'
        else:
            raise ValueError('missing startup prefix before health/summary')
        row['source_ref'] = _wire(frame.source)
        rows.append(row)
    if reader.last_ack != checkpoint or interpreter.metadata != witness['metadata'] or not ready:
        raise ValueError('startup prefix/receipt/metadata incomplete')
    return rows


def _wire(value):
    if hasattr(value, 'wire'):
        return _wire(value.wire())
    if is_dataclass(value):
        return _wire(asdict(value))
    if isinstance(value, bytes):
        return value.hex()
    if isinstance(value, dict):
        return {k: _wire(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_wire(v) for v in value]
    return value


def _json(value):
    return json.dumps(_wire(value), sort_keys=True, separators=(',', ':'), allow_nan=False).encode()


class StreamSession:
    """One admitted stream; terminal failures cannot be retried or overwritten."""
    def __init__(self, name, owner, scope_identity, start_ns, deadline_ns,
                 collector_pid, *, corroborate):
        self.name, self.owner, self.scope_identity = name, owner, scope_identity
        self.start_ns, self.deadline_ns = start_ns, deadline_ns
        self.collector_pid, self.corroborate = collector_pid, corroborate
        self.stopped = False
        self.failure = None

    def _check(self):
        if self.failure is not None:
            raise ValueError(self.failure)
        if time.monotonic_ns() >= self.deadline_ns:
            raise TimeoutError('immutable attempt deadline expired')

    def pump(self):
        self._check()
        if not self.stopped:
            try:
                self.owner.pump()
            except Exception as exc:
                self.failure = str(exc)[:512]
                raise

    def snapshot(self):
        self._check()
        return self.owner.snapshot()

    def finish(self, receipt):
        self._check()
        if self.stopped:
            raise ValueError('stream permanently stopped')
        # Even a failed finalization permanently removes this source from pumps.
        self.stopped = True
        owner = self.owner
        try:
            if type(receipt) is not dict:
                raise ValueError('quiescence receipt required, not Boolean')
            self.corroborate(receipt, self.scope_identity, self.start_ns,
                             self.deadline_ns, self.collector_pid)
            source = owner.source
            source.check('final_before')
            frozen = dict(source.observation)
            end = source.end
            while source.cursor < end:
                self._check()
                before = source.cursor
                owner.pump()
                if source.cursor <= before or source.cursor > end:
                    raise ValueError('final drain made no progress or exceeded frozen end')
            source.check('final_after')
            for key in ('device', 'inode', 'size', 'end_read_hex', 'header_read_hex'):
                if source.observation[key] != frozen[key]:
                    raise ValueError('final source header changed')
            raw = bytes.fromhex(frozen['header_read_hex'])
            _, _, _, header_end, flags, seq, intent, _ = struct.unpack('<8s7Q', raw)
            ack = owner.archive.acknowledgement()
            if (ack is None or ack != owner.raw_checkpoint or header_end != end or
                    source.cursor != end or ack.logical_end != end or flags != 0 or
                    seq != intent or seq != ack.sequence):
                raise ValueError('final header intent/flags/end/durable ACK mismatch')
            owner.snapshot()
            self.corroborate(receipt, self.scope_identity, self.start_ns,
                             self.deadline_ns, self.collector_pid)
            witness = dict(schema='zl4-final-prefix', version=1, name=self.name,
                checkpoint=_checkpoint(ack), archive_directory=str(owner.archive.path),
                metadata=owner.interpretation.metadata, source=frozen, source_flags=flags,
                scope_receipt=receipt,
                scope_receipt_sha256=hashlib.sha256(_json(receipt)).hexdigest(),
                summary_observed=owner.interpretation.terminal,
                record_sequence=owner.interpretation.sequence,
                kernel_reference_release='not-derived')
            validate_final_prefix_format(witness)
            path = owner.archive.path.with_name(owner.archive.path.name + '.final.json')
            self._check()
            fd = archive._open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL)
            try:
                archive._write_all(fd, _json(witness) + b'\n')
                owner.archive.durability.file(fd)
            finally:
                os.close(fd)
            owner.archive.durability.directory(path.parent)
            self._check()
            return witness
        except Exception as exc:
            self.failure = str(exc)[:512]
            raise

    def startup(self):
        self._check()
        owner = self.owner
        if owner.interpretation.replay is None:
            raise _NotReady('startup metadata not yet archived')
        owner.snapshot()  # retention and semantic errors are fatal
        ack = owner.raw_checkpoint
        if ack is None or ack.sequence > 256:
            raise ValueError('startup prefix exceeds 256 frames or is absent')
        frames = []
        reader = archive.ArchiveReader(owner.archive.path)
        for frame in reader.frames(through=ack):
            if frame.kind in (1, 2):
                value = json.loads(frame.payload)
            elif frame.kind == 3:
                value = dict(kind='event', record=codec.decode(frame.payload))
                if value['record']['event']['kind'] not in ('ring_setup_attempt', 'worker_ready'):
                    raise ValueError('row event in startup prefix')
            else:
                raise ValueError('health/row data in startup prefix')
            frames.append(value)
        if reader.last_ack != ack:
            raise ValueError('startup archive ACK mismatch')
        events = [f['record'] for f in frames if f['kind'] == 'event']
        if not events or events[-1]['event']['kind'] != 'worker_ready':
            raise _NotReady('startup not ready')
        value = dict(frames=frames, checkpoint=_checkpoint(ack), loss_free=True,
                     finality='unestablished')
        if len(_json(value)) > MAX_MESSAGE:
            raise ValueError('startup export too large')
        return value


def _corroborate(receipt, identity, start_ns, deadline_ns, collector_pid):
    # The scope module performs independent OS corroboration in this process.
    try:
        from .producer_scope import validate_quiescence
    except ImportError:
        from producer_scope import validate_quiescence
    if type(identity) is not dict or any(receipt.get(k) != identity.get(k)
            for k in ('cgroup', 'device', 'inode')):
        raise ValueError('quiescence differs from independently registered scope')
    return validate_quiescence(receipt, dict(start_ns=start_ns, deadline_ns=deadline_ns,
        collector_pid=collector_pid, cgroup=str(Path(identity['cgroup']).parent)))


def _packet(value):
    raw = _json(value)
    if not 0 < len(raw) <= MAX_MESSAGE:
        raise ValueError('RPC frame exceeds 16 MiB')
    return struct.pack('!I', len(raw)) + raw


def _receive(sock, deadline):
    def exact(length):
        result = bytearray()
        while len(result) < length:
            left = (deadline - time.monotonic_ns()) / 1e9
            if left <= 0:
                raise TimeoutError('immutable attempt RPC deadline expired')
            sock.settimeout(left)
            chunk = sock.recv(length - len(result))
            if not chunk:
                raise EOFError('archive subprocess exited')
            result.extend(chunk)
        return bytes(result)
    length = struct.unpack('!I', exact(4))[0]
    if not 0 < length <= MAX_MESSAGE:
        raise ValueError('RPC frame exceeds 16 MiB')
    return json.loads(exact(length))


class AcquisitionEvidence:
    """Prestart before any proxy publication; register in parent's on_spawn.

    start_ns/deadline_ns are copied once from the live AttemptEnvelope. close
    never waits indefinitely and never produces a finality receipt. Subprocess
    remains under native umbrella containment if kernel storage I/O is wedged.
    """
    def __init__(self, output, envelope, ring_bytes, quantum_bytes):
        if sys.platform != 'linux':
            raise OSError('acquisition subprocess requires Linux')
        envelope.check()
        if (type(ring_bytes) is not int or not 65536 <= ring_bytes <= 256 << 20 or
                ring_bytes % 8 or type(quantum_bytes) is not int or
                not archive.MAX_FRAME <= quantum_bytes <= min(ring_bytes, archive.MAX_BATCH)):
            raise ValueError('ring/quantum bounds')
        self.deadline_ns = envelope.deadline_ns
        self.closed = False
        self.failure = None
        self.process = None
        self.socket, child = socket.socketpair()
        try:
            self.argv = [sys.executable, '-B', str(Path(__file__).resolve()),
                         '--worker', str(child.fileno())]
            self.process = subprocess.Popen(self.argv, pass_fds=(child.fileno(),),
                close_fds=True, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
            self.pid = self.process.pid
            child.close()
            self._rpc('initialize', output=str(Path(output).resolve()),
                start_ns=envelope.start_ns, deadline_ns=self.deadline_ns,
                collector_pid=os.getpid(), cgroup=str(envelope.cgroup),
                ring_bytes=ring_bytes, quantum_bytes=quantum_bytes)
        except BaseException:
            child.close()
            self.close()
            raise

    def _rpc(self, operation, *, cutoff_ns=None, **args):
        if self.closed or self.failure is not None:
            raise ValueError('archive service closed/failed: ' + str(self.failure))
        try:
            deadline = self.deadline_ns if cutoff_ns is None else min(cutoff_ns, self.deadline_ns)
            left = (deadline - time.monotonic_ns()) / 1e9
            if left <= 0:
                raise TimeoutError('immutable attempt RPC deadline expired')
            self.socket.settimeout(left)
            self.socket.sendall(_packet(dict(operation=operation, **args)))
            reply = _receive(self.socket, deadline)
            if reply.get('error') is not None:
                raise ValueError(reply['error'])
            return reply['result']
        except Exception as exc:
            self.failure = str(exc)[:512]
            raise

    def register(self, name, pid, evidence_dir, scope_identity):
        return self._rpc('register', name=name, pid=pid,
                         evidence_dir=str(Path(evidence_dir).resolve()), scope_identity=_wire(scope_identity))

    def startup(self, name):
        # Startup refusal preserves time for producer cleanup; it is not a
        # renewal or extension of the independently enforced attempt envelope.
        return self._rpc('startup', name=name, cutoff_ns=time.monotonic_ns() + 10_000_000_000)

    def snapshot(self, name):
        return self._rpc('snapshot', name=name)

    def finish(self, name, quiescence_receipt):
        return self._rpc('finish', name=name, receipt=_wire(quiescence_receipt))

    def close(self):
        if self.closed:
            return self.process is None or self.process.poll() is not None
        self.closed = True
        self.socket.close()
        if self.process is not None:
            if self.process.poll() is None:
                try:
                    self.process.kill()
                except ProcessLookupError:
                    pass
            remaining = max(0, min(.2, (self.deadline_ns - time.monotonic_ns()) / 1e9))
            try:
                self.process.wait(timeout=remaining)
            except subprocess.TimeoutExpired:
                pass  # native umbrella still owns the child; no unbounded wait
        return self.process is None or self.process.poll() is not None


class _Worker:
    def __init__(self, config):
        self.config = config
        self.entries = {}
        self.output = Path(config['output'])
        self.output.mkdir(mode=0o700)  # exclusive, never repair or reuse history
        archive.Durability().directory(self.output.parent)

    def register(self, request):
        name, pid = request['name'], request['pid']
        if (type(name) is not str or not name or len(name) > 128 or
                any(c not in 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_' for c in name) or
                type(pid) is not int or not 0 < pid < 2**32 or
                name in self.entries or len(self.entries) >= 2):
            raise ValueError('invalid/duplicate stream admission or two-stream limit')
        scope = request['scope_identity']
        if (type(scope) is not dict or set(scope) != {'cgroup', 'device', 'inode'} or
                scope['cgroup'] != str(Path(self.config['cgroup']) / 'zl4-producers') or
                any(type(scope[k]) is not int or scope[k] < 0 for k in ('device', 'inode'))):
            raise ValueError('independent producer scope identity required')
        path = Path(request['evidence_dir'])
        if any(e['pid'] == pid or e['path'] == path for e in self.entries.values()):
            raise ValueError('duplicate producer PID/path')
        self.entries[name] = dict(pid=pid, path=path, scope=request['scope_identity'], session=None, error=None)
        return dict(registered=name, pid=pid)

    def pump(self):
        for name, entry in self.entries.items():
            if entry['error'] is not None:
                continue
            try:
                if entry['session'] is None:
                    path = entry['path']
                    # Endpoint publication follows initialization. Absence alone
                    # may wait; any error after admission is permanently latched.
                    try:
                        (path / 'worker-0.ack').lstat()
                    except FileNotFoundError:
                        continue
                    if (path / 'worker-1.stream').exists() or (path / 'worker-1.ack').exists():
                        raise ValueError('only worker0 validation profile is admitted')
                    process = json.loads(archive._read(path / 'process.json', 1 << 20))
                    if (process.get('schema') != 'zl4-process-provenance' or
                            process.get('main_tid', {}).get('value') != entry['pid']):
                        raise ValueError('process provenance PID/schema mismatch')
                    run = process['run_id']
                    if type(run) is not list or len(run) != 16 or any(type(b) is not int or not 0 <= b <= 255 for b in run):
                        raise ValueError('process run identity')
                    try:
                        channel = AckChannel(path / 'worker-0.ack', entry['pid'])
                    except ConnectionRefusedError:
                        # bind publishes the pathname before listen. No archive
                        # name or ACK exists yet; startup may still be in flight.
                        continue
                    owner = StreamArchive(archive.StreamId(bytes(run), 0), entry['pid'],
                        path / 'worker-0.stream', path / 'worker-0.ack', self.output / name,
                        quantum_bytes=self.config['quantum_bytes'], ack_channel=channel)
                    entry['session'] = StreamSession(name, owner, entry['scope'],
                        self.config['start_ns'], self.config['deadline_ns'],
                        self.config['collector_pid'], corroborate=_corroborate)
                    if owner.source.ring_bytes != self.config['ring_bytes']:
                        raise ValueError('source ring differs from precommitted capacity')
                entry['session'].pump()
            except Exception as exc:
                entry['error'] = str(exc)[:512]

    def request(self, request):
        operation = request['operation']
        if operation == 'register':
            return True, self.register(request)
        if operation not in ('startup', 'snapshot', 'finish'):
            raise ValueError('unknown archive operation')
        if operation == 'finish' and type(request.get('receipt')) is not dict:
            raise ValueError('quiescence receipt required, not Boolean')
        entry = self.entries[request['name']]
        if entry['error'] is not None:
            raise ValueError(entry['error'])
        session = entry['session']
        if session is None:
            if operation != 'startup':
                raise ValueError('producer stream was never admitted')
            return False, None
        if operation == 'startup':
            interpretation = session.owner.interpretation
            if session.owner.semantic_error is not None:
                raise ValueError(session.owner.semantic_error)
            if interpretation.metadata is None or interpretation.sequence == 0:
                return False, None
            try:
                return True, session.startup()
            except _NotReady:
                return False, None
        if operation == 'snapshot':
            return True, session.snapshot()
        if operation == 'finish':
            return True, session.finish(request['receipt'])
        raise ValueError('unknown archive operation')

    def close(self):
        for entry in self.entries.values():
            if entry['session'] is not None:
                entry['session'].owner.close()


def _serve(fd):
    sock = socket.socket(fileno=fd)
    worker = None
    try:
        # Parent cannot commission producers until this handshake completes.
        config = _receive(sock, time.monotonic_ns() + 5_000_000_000)
        if config.pop('operation') != 'initialize':
            raise ValueError('initialization required')
        deadline = config['deadline_ns']
        if not config['start_ns'] <= time.monotonic_ns() < deadline:
            raise TimeoutError('attempt expired before archive startup')
        worker = _Worker(config)
        sock.settimeout(max(0, (deadline - time.monotonic_ns()) / 1e9))
        sock.sendall(_packet(dict(result=dict(pid=os.getpid()))))
        sock.setblocking(False)
        incoming, outgoing, pending = bytearray(), bytearray(), None
        while time.monotonic_ns() < deadline:
            worker.pump()
            if pending is not None and not outgoing:
                try:
                    done, result = worker.request(pending)
                    if done:
                        outgoing.extend(_packet(dict(result=result)))
                        pending = None
                except Exception as exc:
                    outgoing.extend(_packet(dict(error=str(exc)[:512])))
                    pending = None
            reads, writes, _ = select.select([sock] if pending is None and not outgoing else [],
                                              [sock] if outgoing else [], [], .002)
            if reads:
                chunk = sock.recv(min(65536, MAX_MESSAGE + 4 - len(incoming)))
                if not chunk:
                    return
                incoming.extend(chunk)
                if len(incoming) >= 4:
                    length = struct.unpack('!I', incoming[:4])[0]
                    if not 0 < length <= MAX_MESSAGE:
                        raise ValueError('RPC frame exceeds 16 MiB')
                    if len(incoming) >= length + 4:
                        if len(incoming) != length + 4:
                            raise ValueError('pipelined RPC not admitted')
                        pending = json.loads(incoming[4:])
                        incoming.clear()
            if writes:
                sent = sock.send(outgoing[:65536])
                if not sent:
                    return
                del outgoing[:sent]
    finally:
        if worker is not None:
            worker.close()
        sock.close()


if __name__ == '__main__':
    if len(sys.argv) != 3 or sys.argv[1] != '--worker':
        raise SystemExit('internal archive worker requires --worker FD')
    _serve(int(sys.argv[2]))
