"""One bounded perf/child attempt. This is not probe qualification or A7.

Control protocol checked against Linux v6.17 tools/perf/util/evlist.{c,h}:
evlist__ctlfd_recv accepts newline; evlist__ctlfd_process enables before ACK;
evlist__ctlfd_ack writes sizeof(EVLIST_CTL_CMD_ACK_TAG), INCLUDING the NUL.
https://github.com/torvalds/linux/blob/v6.17/tools/perf/util/evlist.c
https://github.com/torvalds/linux/blob/v6.17/tools/perf/util/evlist.h
An ACK witnesses command processing, NOT successful kernel probe coverage.
"""
import hashlib
import json
import os
from pathlib import Path
import selectors
import signal
import subprocess
import time
import secrets
import re
from dataclasses import dataclass, field
from enum import Enum
import copy
from contextlib import contextmanager

import ledger
import normalize
import processes
from resolve import Blocked, ENV, OBS, SITES, CODES, encoded, require, sha, absolute

ACK = b'ack\n\0'
HANDSHAKE_SECONDS = 5.0
TAIL_SECONDS = 1.0
CLEANUP_SECONDS = 2.0
OUTPUT_LIMIT = 16 * 1024 * 1024
LINE_LIMIT = 64 * 1024
RECIPES = ((4095,), (4096,), (4097,), (17, 4078), (1, 4095),
           (13, 4083, 1), (4097, 31, 8191))


def file_identity(path):
    with open(path, 'rb') as stream:
        before = os.fstat(stream.fileno())
        digest = hashlib.sha256()
        while chunk := stream.read(65536):
            digest.update(chunk)
        after = os.fstat(stream.fileno())
    require((before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) ==
            (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns),
            'executable changed during hash', OBS)
    return {'device': before.st_dev, 'inode': before.st_ino,
            'sha256': digest.hexdigest()}


def preflight(archive, args, candidate):
    if candidate.get('_normalization') is None:
        raise Blocked(SITES, '--selftest-child requires independently reviewed normalization v2')
    expected = getattr(args, 'child_sha256', None)
    if not (isinstance(expected, str) and normalize.HASH.fullmatch(expected)):
        raise Blocked(SITES, '--child-sha256 external trust anchor required')
    child = absolute(args.selftest_child)
    try:
        ident = file_identity(child)
    except OSError as exc:
        if exc.errno in (2, 20):  # absent path or non-regular image
            raise Blocked(SITES, 'child image absent or not a regular executable: ' + str(exc)) from exc
        if exc.errno in (1, 13):  # execution qualification depends on host access
            raise Blocked(ENV, 'child image unavailable: ' + str(exc)) from exc
        raise
    if ident['sha256'] != expected:
        raise Blocked(SITES, 'child image is not the externally qualified binary')
    require(os.name == 'posix' and Path('/proc/self/stat').exists(),
            'child supervisor requires Linux procfs and POSIX sessions', ENV)
    candidate['_child'] = {'path': str(child), 'expected_sha256': expected,
                           'file_identity': ident}
    archive.save('child-input.json', encoded(candidate['_child']))


def starttime(raw, expected):
    # comm may contain spaces and parentheses; field 22 is 19 after comm.
    left, right = raw.find('('), raw.rfind(')')
    require(left > 0 and right > left and int(raw[:left]) == expected,
            'malformed/foreign proc stat', OBS)
    fields = raw[right + 1:].split()
    require(len(fields) >= 20 and fields[19].isdigit(), 'missing proc starttime', OBS)
    return int(fields[19])


def envelope(raw):
    row = normalize.load(raw)
    require(isinstance(row, dict) and row.get('schema') == 'zl4-kernel-selftest'
            and type(row.get('version')) is int and row['version'] == 1
            and row.get('live_probe_verified') is False
            and type(row.get('monotonic_ns')) is int and row['monotonic_ns'] >= 0
            and isinstance(row.get('detail'), dict), 'invalid child envelope', OBS)
    return row


def ready_identity(archive, child, raw, expected, nonce):
    row = envelope(raw)
    detail = row['detail']
    require(row['kind'] == 'ready' and type(detail.get('pid')) is int
            and type(detail.get('tid')) is int
            and detail['pid'] == detail['tid'] == child.pid
            and detail.get('ring_created') is False
            and detail.get('protocol') == 'stdin:start\\n', 'invalid ready identity/protocol', OBS)
    require(row.get('attempt_nonce') == nonce and row.get('pid') == child.pid
            and row.get('tid') == child.pid, 'child nonce/process mismatch at ready', OBS)
    archive.save('child-ready.jsonl', raw)
    root = Path('/proc') / str(child.pid)
    task = root / 'task' / str(detail['tid'])
    observations = {}
    def read(name, path):
        data = path.read_bytes()
        require(len(data) <= LINE_LIMIT, 'oversize proc observation', OBS)
        archive.save('identity-' + name, data)
        observations[name] = {'path': str(path), 'sha256': sha(data)}
        return data.decode()
    before = [starttime(read('pid-before.stat', root / 'stat'), child.pid),
              starttime(read('tid-before.stat', task / 'stat'), detail['tid'])]
    namespaces = {}
    for subject, base in (('creator', task), ('collector', Path('/proc/self'))):
        for kind in ('user', 'pid', 'mnt'):
            path = base / 'ns' / kind
            fd = os.open(path, os.O_RDONLY)
            try:
                stat = os.fstat(fd)
                namespaces[subject + '-' + kind] = {
                    'path': str(path), 'device': stat.st_dev, 'inode': stat.st_ino,
                    'link': os.readlink(path)}
            finally:
                os.close(fd)
    exe = file_identity(root / 'exe')
    require(exe == expected, 'live /proc executable identity mismatch', OBS)
    status = read('creator.status', task / 'status')
    read('creator.limits', task / 'limits')
    read('collector.status', Path('/proc/self/status'))
    read('collector.mountinfo', Path('/proc/self/mountinfo'))
    boot = read('boot-id', Path('/proc/sys/kernel/random/boot_id')).strip()
    fields = dict(line.split(':', 1) for line in status.splitlines() if ':' in line)
    require(int(fields['Pid']) == detail['tid'] and int(fields['Tgid']) == child.pid,
            'creator status mismatch', OBS)
    for name in ('Uid', 'Gid', 'CapInh', 'CapPrm', 'CapEff', 'CapBnd', 'CapAmb'):
        require(name in fields, 'missing creator ' + name, OBS)
    after = [starttime(read('pid-after.stat', root / 'stat'), child.pid),
             starttime(read('tid-after.stat', task / 'stat'), detail['tid'])]
    require(before == after and child.poll() is None, 'child identity changed/exited', OBS)
    require(file_identity(root / 'exe') == exe, 'live executable changed', OBS)
    require(before[0] == before[1] == after[0] == after[1],
            'creator thread lifetime does not match child lifetime', OBS)
    out = {'pid': child.pid, 'tid': detail['tid'], 'starttime': before[0],
           'starttime_before': before, 'starttime_after': after, 'exe': exe,
           # This is observed on our Popen-owned pipe, not asserted by the child.
           'parent_channel': {'device': os.fstat(child.stdout.fileno()).st_dev,
                              'inode': os.fstat(child.stdout.fileno()).st_ino, 'nonce': nonce},
           'boot_id': boot,
           'namespaces': namespaces, 'observations': observations,
           'status_fields': fields, 'kernel_release': os.uname().release,
           'initial_user_namespace': 'not-attested', 'verified_ns': time.monotonic_ns()}
    archive.save('child-identity.json', encoded(out))
    return out


class Pump:
    """Nonblocking pipes into bounded, fsynced raw files. No communicate buffers.

    Only the first ready line is buffered in memory while waiting. Later child
    rows are parsed from the bounded file after all owned groups are stopped.
    """
    def __init__(self, archive, limit=OUTPUT_LIMIT):
        self.archive, self.limit = archive, limit
        self.selector = selectors.DefaultSelector()
        self.files, self.size = {}, 0
        self.ready, self.prefix, self.ack = None, bytearray(), bytearray()
        self.wait_ready = False

    def add(self, pipe, name):
        fd = pipe if isinstance(pipe, int) else pipe.fileno()
        os.set_blocking(fd, False)
        destination = open(self.archive.root / name, 'xb', buffering=0)
        self.files[name] = destination
        self.selector.register(fd, selectors.EVENT_READ, (name, destination))

    def tick(self, deadline):
        remaining = deadline - time.monotonic()
        require(remaining > 0, 'attempt/handshake deadline exceeded', OBS)
        for key, _ in self.selector.select(min(remaining, 0.025)):
            chunk = os.read(key.fd, min(65536, self.limit - self.size + 1))
            name, output = key.data
            if not chunk:
                self.selector.unregister(key.fd)
                continue
            keep = min(len(chunk), self.limit - self.size)
            if keep:
                require(output.write(chunk[:keep]) == keep, 'partial archive write', OBS)
                os.fsync(output.fileno())
            self.size += keep
            require(keep == len(chunk), 'attempt combined output cap exceeded', OBS)
            if name == 'perf.ack':
                self.ack.extend(chunk)
                require(len(self.ack) <= len(ACK) and ACK.startswith(self.ack),
                        'unexpected perf enable ACK bytes', OBS)
            if name == 'child.stdout' and self.wait_ready:
                self.prefix.extend(chunk)
                require(len(self.prefix) <= LINE_LIMIT, 'oversize ready line', OBS)
                if b'\n' in self.prefix:
                    first, rest = bytes(self.prefix).split(b'\n', 1)
                    require(not rest, 'child ran before start permission', OBS)
                    self.ready = first + b'\n'
                    self.wait_ready = False
                    self.prefix.clear()

    def close(self):
        self.selector.close()
        errors = []
        for stream in self.files.values():
            try:
                os.fsync(stream.fileno())
            except OSError as exc:
                errors.append(str(exc))
            finally:
                try:
                    stream.close()
                except OSError as exc:
                    errors.append(str(exc))
        require(not errors, 'stream durability failure: ' + '; '.join(errors), OBS)


def parse_child(raw, source, identity, attempt_nonce):
    """Validate fixed seven SQE/submit/CQE/result recipes and terminal summary.

    The nonce is retained on every parsed operation; it is not merely consumed
    as a parser argument, so the later child/kernel join can enforce the same
    attempt binding. The v1 producer emits no recipe string. Canonical local
    recipe names are derived only from parsed SQE metadata.
    """
    require(isinstance(attempt_nonce, str) and
            re.fullmatch('[0-9a-f]{32}', attempt_nonce), 'expected nonce required', OBS)
    require(raw.endswith(b'\n') and len(raw) <= OUTPUT_LIMIT, 'incomplete child output', OBS)
    sqes, results, recipes = [], [], []
    current = None
    last_ns = -1
    seen = {}
    rows = raw.splitlines()
    for index, line in enumerate(rows, 1):
        require(len(line) <= LINE_LIMIT, 'oversize child record', OBS)
        row = envelope(line)
        kind, d = row['kind'], row['detail']
        require(row.get('attempt_nonce') == attempt_nonce, 'child nonce missing/mismatch', OBS)
        require(type(row.get('pid')) is int and row['pid'] == identity['pid'] and
                type(row.get('tid')) is int and row['tid'] == identity['tid'],
                'foreign child process/thread', OBS)
        require(identity['spawn_ns'] <= row['monotonic_ns'] <= identity['exit_ns'],
                'child record outside verified lifetime', OBS)
        if kind != 'ready':
            require(row['monotonic_ns'] >= identity['operation_start_ns'],
                    'child operation before parent permission', OBS)
        provenance = {'raw_row': copy.deepcopy(row), 'identity': copy.deepcopy(identity)}
        require(row['monotonic_ns'] >= last_ns, 'child clock regression', OBS)
        last_ns = row['monotonic_ns']
        ref = {'source': source, 'record': index}
        if kind in ('ready', 'start', 'begin', 'ring_created', 'summary'):
            require(kind not in seen, 'duplicate child ' + kind, OBS)
            seen[kind] = d
        if kind in ('ready', 'start', 'begin'):
            require(d.get('pid') == identity['pid'] and d.get('tid') == identity['tid'],
                    'foreign child process record', OBS)
        if kind == 'ready':
            require(index == 1 and d.get('ring_created') is False, 'ready framing', OBS)
        elif kind == 'start':
            require(index == 2 and 'ready' in seen, 'start framing', OBS)
        elif kind == 'begin':
            require(index == 3 and d.get('cases') == 7, 'begin framing', OBS)
        elif kind == 'ring_created':
            require(index == 4 and d.get('status') == 'success', 'ring framing', OBS)
        elif kind == 'sqe':
            uid = len(sqes) + 1
            require(current is None and uid <= 7 and d.get('user_data') == uid,
                    'duplicate/foreign/overlapping SQE', OBS)
            lengths = d.get('iov_lengths')
            opcode = 'SEND_ZC' if uid <= 3 else 'SENDMSG_ZC'
            require(isinstance(lengths, list) and all(type(x) is int for x in lengths)
                    and tuple(lengths) == RECIPES[uid - 1] and d.get('opcode') == opcode
                    and d.get('opcode_number') == (47 if uid <= 3 else 48)
                    and d.get('submitted_bytes') == sum(lengths), 'fixed SQE recipe mismatch', OBS)
            require(type(d.get('len')) is int and d['len'] == (sum(lengths) if uid <= 3 else 1),
                    'SQE length metadata mismatch', OBS)
            sqe = dict({k: d[k] for k in ('user_data', 'opcode', 'len',
                                                'submitted_bytes', 'iov_lengths')}, raw_ref=ref)
            sqe.update(attempt_nonce=row['attempt_nonce'], provenance=copy.deepcopy(provenance))
            sqes.append(sqe)
            recipe = {'recipe': opcode + ':' + ','.join(map(str, lengths)),
                      'user_data': uid, 'opcode': opcode, 'iov_lengths': lengths}
            recipe.update(attempt_nonce=row['attempt_nonce'], provenance=copy.deepcopy(provenance))
            recipes.append(recipe)
            current = {'uid': uid, 'submitted': False, 'byte': None, 'owed': False,
                       'notified': False, 'received': 0, 'verified': 0}
        elif kind in ('submit', 'cqe', 'recv', 'verified', 'case_result'):
            require(current is not None and d.get('user_data') == current['uid'],
                    'foreign/closed child operation', OBS)
            if kind == 'submit':
                require(not current['submitted'] and d.get('submitted') == 1
                        and d.get('status') == 'success', 'submission count/duplicate', OBS)
                current['submitted'] = True
                continue
            require(current['submitted'], 'completion before submission', OBS)
            if kind == 'cqe':
                flags, res = d.get('flags'), d.get('res')
                require(type(flags) is int and flags in (0, 2, 8)
                        and type(res) is int and -4095 <= res <= (1 << 31) - 1
                        and d.get('is_notification') is bool(flags & 8)
                        and d.get('has_more') is bool(flags & 2), 'malformed CQE', OBS)
                if flags == 8:
                    require(current['byte'] is not None and current['owed']
                            and not current['notified'] and res == 0, 'unexpected notification', OBS)
                    current['notified'] = True
                else:
                    require(current['byte'] is None, 'duplicate byte CQE', OBS)
                    current['byte'], current['owed'] = res, bool(flags & 2)
            elif kind == 'recv':
                require(d.get('offset') == current['received'] and d.get('errno') == 0
                        and type(d.get('result')) is int and d['result'] > 0,
                        'receive accounting mismatch', OBS)
                current['received'] += d['result']
            elif kind == 'verified':
                require(d.get('verified_bytes') == current['received'] > current['verified'],
                        'verification accounting mismatch', OBS)
                current['verified'] = d['verified_bytes']
            else:
                require(type(d.get('correctness_passed')) is bool
                        and d.get('byte_result') == current['byte']
                        and current['byte'] is not None
                        and d.get('notification_owed') is current['owed']
                        and d.get('notification_observed') is current['notified']
                        and current['owed'] == current['notified']
                        and d.get('verified_bytes') == current['verified'] == current['received']
                        and current['received'] == max(0, current['byte'])
                        and d.get('resubmissions') == 0
                        and d['correctness_passed'] == (current['byte'] == sqes[-1]['submitted_bytes']),
                        'case result contradicts SQE/CQE/receiver', OBS)
                result = dict({k: d[k] for k in ('user_data', 'byte_result', 'verified_bytes',
                    'correctness_passed', 'notification_owed', 'notification_observed', 'resubmissions')},
                    raw_ref=ref)
                result.update(attempt_nonce=row['attempt_nonce'], provenance=copy.deepcopy(provenance))
                results.append(result)
                current = None
        elif kind == 'summary':
            require(index == len(rows) and current is None and len(results) == 7
                    and d.get('cases') == 7 and d.get('all_obligations_drained') is True
                    and d.get('verified_bytes') == sum(x['verified_bytes'] for x in results)
                    and d.get('correctness_passed') is all(x['correctness_passed'] for x in results),
                    'missing/inconsistent terminal seven-case summary', OBS)
        elif kind == 'syscall':
            require(type(d.get('result')) is int and (d.get('errno') == 0 or
                    (d.get('name') == 'connect' and d.get('errno') == 115 and d['result'] == -115)),

                    'failed/malformed child syscall', OBS)
        elif kind == 'socket_error':
            require(d.get('errno') == 0, 'child socket error', OBS)
        elif kind == 'capability_failure':
            raise Blocked(ENV, 'child scenario unavailable: ' + str(d))
        else:
            require(False, 'unknown/failure child record: ' + str(kind), OBS)
    require(set(seen) == {'ready', 'start', 'begin', 'ring_created', 'summary'},
            'missing child lifecycle/footer', OBS)
    return sqes, results, recipes


class ChildLaunchUnavailable(Blocked):
    def __init__(self, detail):
        super().__init__(ENV, 'child launch unavailable: ' + detail)


def supervise(archive, command, child_command, expected, record, budget,
              identity_reader=ready_identity, handshake=HANDSHAKE_SECONDS,
              tail=TAIL_SECONDS, output_limit=OUTPUT_LIMIT):
    """Only owned private sessions are signalled, including dead-leader groups."""
    require(os.name == 'posix', 'POSIX process supervision required', ENV)
    require(tail < budget <= 300 and 0 < handshake <= 60 and 0 < tail <= 5,
            'invalid fixed attempt budgets', OBS)
    require(isinstance(record.get('attempt_nonce'), str) and len(record['attempt_nonce']) == 32,
            'fresh child nonce required', OBS)
    pump = Pump(archive, output_limit)
    perf = child = None
    fds = []
    deadline = time.monotonic() + budget
    record.update(budget_seconds=budget, handshake_seconds=handshake, tail_seconds=tail,
                  start_ns=time.monotonic_ns(), errors=record.get('errors', []))
    def error(exc, kind=CauseKind.OBSERVATION):
        record['errors'].append({'kind': kind.value, 'stage': 'supervision',
                                 'detail': type(exc).__name__ + ': ' + str(exc)})
    def stamp(name):
        record[name + '_ns'] = time.monotonic_ns()
    def spawn(argv, name, pass_fds=()):
        archive.save(name + '.argv.json', encoded(argv))
        try:
            proc = subprocess.Popen(argv, stdin=subprocess.PIPE if name == 'child' else subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True,
                pass_fds=pass_fds, env={**os.environ, 'LC_ALL': 'C'}, bufsize=0)
        except OSError as exc:
            # Only launch errors are environment blockers, not archive IO errors.
            if name == 'child':
                raise ChildLaunchUnavailable(str(exc)) from exc
            raise Blocked(ENV, 'perf launch unavailable: ' + str(exc)) from exc
        # Assign ownership before pipe registration can fail.
        return proc
    def attach(proc, name):
        pump.add(proc.stdout, name + '.stdout')
        pump.add(proc.stderr, name + '.stderr')
    def live_perf():
        require(perf.poll() is None, 'perf exited before requested stop', OBS)
    def wait_until(predicate, end):
        while not predicate():
            live_perf()
            pump.tick(end)
    try:
        ctl_r, ctl_w = os.pipe()
        fds.extend((ctl_r, ctl_w))
        ack_r, ack_w = os.pipe()
        fds.extend((ack_r, ack_w))
        command = command + ['-D', '-1', '--control', f'fd:{ctl_r},{ack_w}']
        perf = spawn(command, 'perf', (ctl_r, ack_w))
        record['perf_pid'] = perf.pid
        attach(perf, 'perf')
        for fd in (ctl_r, ack_w):
            os.close(fd)
            fds.remove(fd)
        pump.add(ack_r, 'perf.ack')
        archive.save('perf.control', b'enable\n')
        require(os.write(ctl_w, b'enable\n') == 7, 'partial perf enable write', OBS)
        stamp('enable_sent')
        wait_until(lambda: bytes(pump.ack) == ACK, min(deadline, time.monotonic() + handshake))
        stamp('collector_enable_ack')
        live_perf()
        stamp('child_spawn')
        child = spawn(child_command, 'child')
        record['child_pid'] = child.pid
        pump.wait_ready = True
        attach(child, 'child')
        ready_deadline = min(deadline, time.monotonic() + handshake)
        while pump.ready is None:
            require(child.poll() is None, 'child exited before ready', OBS)
            live_perf()
            pump.tick(ready_deadline)
        record['identity'] = identity_reader(archive, child, pump.ready, expected,
                                              record['attempt_nonce'])
        stamp('identity_persisted')
        archive.save('attempt.json', encoded(record))
        require(time.monotonic() < ready_deadline, 'identity handshake deadline', OBS)
        live_perf()
        stamp('child_start_sent')
        require(os.write(child.stdin.fileno(), b'start\n') == 6, 'partial child start write', OBS)
        child.stdin.close()
        child_deadline = deadline - tail
        wait_until(lambda: child.poll() is not None, child_deadline)
        record['child_exit'] = child.returncode
        stamp('child_exit_observed')
    except BaseException as exc:
        if isinstance(exc, ChildLaunchUnavailable):
            error(exc, CauseKind.LAUNCH)
        else:
            error(exc, CauseKind.ENVIRONMENT if isinstance(exc, Blocked) and exc.category == ENV
                  else CauseKind.OBSERVATION)
    finally:
        # Further signals must not interrupt owned-group cleanup or tail capture.
        old = {}
        for sig in (signal.SIGINT, signal.SIGTERM):
            old[sig] = signal.getsignal(sig)
            signal.signal(sig, signal.SIG_IGN)
        try:
            if child is not None:
                try:
                    processes.stop(child, True, allowance=0.2)
                    record['child_exit'] = child.returncode
                    if 'child_exit_observed_ns' not in record:
                        stamp('child_exit_observed')
                    stamp('child_group_cleanup')
                except BaseException as exc:
                    error(exc, CauseKind.CLEANUP)
                # Fixed tail follows EVERY child outcome, not only success.
                stamp('tail_start')
                tail_end = time.monotonic() + tail
                while time.monotonic() < tail_end:
                    try:
                        if perf is None or perf.poll() is not None:
                            raise Blocked(OBS, 'perf unavailable during post-child tail')
                        pump.tick(tail_end)
                    except BaseException as exc:
                        error(exc)
                        break
                stamp('tail_end')
            if perf is not None:
                stamp('collector_stop')
                try:
                    # SIGINT asks perf to flush/finalize perf.data. TERM/KILL is
                    # only the bounded fallback, not the ordinary stop protocol.
                    os.killpg(perf.pid, signal.SIGINT)
                except ProcessLookupError:
                    pass
                except BaseException as exc:
                    error(exc, CauseKind.CLEANUP)
                end = time.monotonic() + CLEANUP_SECONDS
                try:
                    while perf.poll() is None and time.monotonic() < end:
                        pump.tick(end)
                    require(perf.poll() is not None, 'perf flush deadline exceeded', OBS)
                except BaseException as exc:
                    error(exc)
                try:
                    processes.stop(perf, True, allowance=0.2)
                    record['perf_exit'] = perf.returncode
                    require(perf.returncode == 0, 'perf nonzero exit', OBS)
                except BaseException as exc:
                    error(exc, CauseKind.CLEANUP)
                stamp('collector_group_cleanup')
            # Drain only already-owned pipes after descendant kill; finite even
            # if an uncooperative escaped FD holder exists.
            end = time.monotonic() + CLEANUP_SECONDS
            try:
                while pump.selector.get_map():
                    pump.tick(end)
            except BaseException as exc:
                error(exc)
        finally:
            for proc in (child, perf):
                if proc is not None:
                    for pipe in (proc.stdin, proc.stdout, proc.stderr):
                        if pipe is not None:
                            try:
                                pipe.close()
                            except BaseException as exc:
                                error(exc, CauseKind.CLEANUP)
            for fd in fds:
                try:
                    os.close(fd)
                except BaseException as exc:
                    error(exc, CauseKind.CLEANUP)
            try:
                pump.close()
            except BaseException as exc:
                error(exc, CauseKind.CLEANUP)
            stamp('process_cleanup_complete')
            for sig, handler in old.items():
                signal.signal(sig, handler)
    archive.save('attempt.json', encoded(record))
    return record


class CauseKind(str, Enum):
    IMPLEMENTATION = 'implementation_defect'
    OBSERVATION = 'observation_incomplete'
    CLEANUP = 'cleanup_incomplete'
    ENVIRONMENT = 'environment_blocked'
    QUALIFICATION = 'qualification_missing'
    CHILD_IMAGE = 'child_image_unavailable'
    CHILD_QUALIFICATION = 'child_qualification_missing'
    LAUNCH = 'child_launch_unavailable'
    GATE = 'gate_violation'


@dataclass(frozen=True)
class AttemptIdentity:
    nonce: str
    requested_id: str | None

    def __post_init__(self):
        require(isinstance(self.nonce, str) and
                re.fullmatch('[0-9a-f]{32}', self.nonce),
                'invalid initialized attempt identity', OBS)


@dataclass
class AttemptContext:
    identity: AttemptIdentity
    record: dict = field(init=False)
    causes: list = field(default_factory=list)
    terminalized: bool = False

    def __post_init__(self):
        require(isinstance(self.identity, AttemptIdentity), 'invalid attempt context', OBS)
        self.record = {'version': 1, 'attempt_nonce': self.identity.nonce,
                       'attempt_id': self.identity.requested_id, 'errors': [],
                       'attempt_complete': False, 'live_qualified': False}

    def fail(self, exc, stage, kind=None):
        if kind is None:
            detail = str(exc)
            kind = (CauseKind.CHILD_IMAGE if isinstance(exc, Blocked) and exc.category == SITES
                    and 'child image absent' in detail else
                    CauseKind.CHILD_QUALIFICATION if isinstance(exc, Blocked) and exc.category == SITES
                    and 'child image is not' in detail else
                    CauseKind.ENVIRONMENT if isinstance(exc, Blocked) and exc.category == ENV
                    else CauseKind.QUALIFICATION if isinstance(exc, Blocked) and exc.category == SITES
                    else CauseKind.OBSERVATION if isinstance(exc, (Blocked, OSError, KeyboardInterrupt,
                                                                  processes.ProcessFailure))
                    else CauseKind.IMPLEMENTATION)
        self.causes.append({'kind': kind.value, 'stage': stage,
                            'detail': type(exc).__name__ + ': ' + str(exc)})


def initialize(args):
    """In-memory identity boundary, immediately after CLI parsing, before IO.

    If output creation itself fails this identity still exists, but no durable
    outcome can be promised on an unavailable filesystem. Never mint at finalize.
    """
    return AttemptContext(AttemptIdentity(secrets.token_hex(16), getattr(args, 'attempt_id', None)))


def persist_envelope(archive, context):
    require(isinstance(context, AttemptContext), 'initialized attempt required', OBS)
    archive.save('attempt-envelope.json', encoded(context.record))


def run_selftest_attempt(archive, args, candidate, command, mapping, planned):
    """Capture failures still export actual perf.data and attempt normalization."""
    import collect  # narrow integration; avoid module import cycle
    binding = candidate['_normalization']
    context = candidate['_attempt_context']
    record = context.record
    nonce = context.identity.nonce
    record.update(version=1, status='incomplete', live_qualified=False,
              attempt_complete=False, attempt_id=binding['attempt_id'],
              profile_sha256=binding['sha256'],
              child_binding='fresh-nonce-required',
              input=candidate['_child'],
              collector_sources={name: file_identity(Path(__file__).parent / name)['sha256']
                  for name in ('attempt.py', 'collect.py', 'normalize.py', 'ledger.py', 'processes.py')},
              runtime_build_id=candidate['build_id'])
    supervise(archive, command, [args.selftest_child, '--selftest', '--wait-start',
                                  '--attempt-nonce', nonce],
              candidate['_child']['file_identity'], record, args.seconds)
    if 'perf_pid' not in record:
        return record  # unavailable collector never armed; no phantom missing samples
    # Independent observations: none can suppress another export on failure.
    def observe(name, action):
        try:
            return action()
        except (Exception, KeyboardInterrupt) as exc:
            context.fail(exc, name)
            archive.save(name + '.error', str(exc).encode())
            return None
    # The recorder's own stderr is evidence, not incidental process output. A
    # loss warning there invalidates the attempt even when perf script emits no
    # corresponding record. supervise() owns and fsyncs this file before return.
    def recorder_stderr_check():
        path = archive.root / 'perf.stderr'
        # Supervisors normally persist this stream; injected transports may
        # provide no separate stderr artifact and therefore mean empty stderr.
        if not path.exists():
            archive.save('perf.stderr', b'')
        require(path.is_file(), 'missing perf recorder stderr capture', OBS)
        stderr = path.read_bytes()
        require(not re.search(rb'PERF_RECORD_LOST|\blost\b|\bdropped\b', stderr, re.I),
                'perf recorder reports lost/dropped output', OBS)
    observe('perf-recorder-stderr-check', recorder_stderr_check)
    def counters():
        after = archive.os.read(absolute(args.tracefs) / 'kprobe_profile')
        archive.save('kprobe-profile-after', after)
        parsed = {}
        for line in after.decode().splitlines():
            fields = line.split()
            if len(fields) == 3:
                key = fields[0].split('/')[-1]
                require(key not in parsed and fields[1].isdigit() and fields[2].isdigit(),
                        'ambiguous/malformed kprobe counter', OBS)
                parsed[key] = int(fields[2])
        for name, _ in planned:
            require(parsed.get(name.split('/')[-1]) == 0, 'missing/missed kprobe counter', OBS)
    observe('counter-check', counters)
    data = archive.root / 'perf.data'
    def sync_data():
        require(data.stat().st_size > 0, 'missing/empty perf.data', OBS)
        archive.os.sync(data)
    observe('perf-data-check', sync_data)
    def export(raw):
        argv = ['perf', 'script'] + (['-D'] if raw else ['--ns', '-F', 'comm,pid,tid,cpu,time,event,trace'])
        result = archive.run(argv + ['-i', str(data)], OBS, timeout=CLEANUP_SECONDS + 3)
        archive.save('raw-events.txt' if raw else 'perf.script', result.stdout)
        require(not re.search(rb'PERF_RECORD_LOST|\blost\b|\bdropped\b',
                              result.stderr + (result.stdout if raw else b''), re.I),
                'perf reports lost/dropped output', OBS)
        # Empty sample sets remain unestablished diagnostics. The required
        # child/ledger join, not perf text presence, decides attempt completeness.
        return result.stdout
    observe('raw-export', lambda: export(True))
    raw = observe('script-export', lambda: export(False))
    normalized = None
    if raw is not None:
        normalized = observe('normalization', lambda: collect.normalize_capture(archive, raw, binding, mapping))
    def reconcile():
        require(record.get('identity') is not None, 'no verified live child identity', OBS)
        child_raw = (archive.root / 'child.stdout').read_bytes()
        record['identity'].update(spawn_ns=record['child_spawn_ns'],
                                  operation_start_ns=record['child_start_sent_ns'],
                                  exit_ns=record['child_exit_observed_ns'])
        parsed = parse_child(child_raw, str(archive.root / 'child.stdout'), record['identity'],
                             record['attempt_nonce'])
        archive.save('child-parsed.json', encoded({'sqes': parsed[0], 'results': parsed[1], 'recipes': parsed[2]}))
        require(normalized is not None, 'no complete normalized ledger', OBS)
        norm = normalized['normalization']
        joined = ledger.reconcile_child(norm['ledger'], *parsed,
            expected_nonce=record['attempt_nonce'], correlation={
                'identity': record['identity'], 'raw_samples': norm['raw_samples'],
                'capture_end_ns': record['tail_end_ns'], 'attempt_id': binding['attempt_id'],
                'profile_sha256': binding['sha256']})
        archive.save('child-ledger-result.json', encoded(joined))
        require(joined['status'] == 'child_reconciled', 'child/kernel reconciliation failed', OBS)
        gates = joined['operations']['gate_violations']
        require(record.get('child_exit') == (1 if gates else 0), 'unexpected child exit', OBS)
        record['child_reconciled'] = True
        if gates:
            context.fail(RuntimeError('complete fixed recipes violated: ' + str(gates)),
                         'child-gates', CauseKind.GATE)
    # No child exists on an unavailable launch. Keep independent recorder/export
    # diagnostics above, but do not invent missing child evidence as an invalidity.
    launch_unavailable = any(error.get('kind') == CauseKind.LAUNCH.value
                             for error in record['errors'] if isinstance(error, dict))
    if not (launch_unavailable and 'child_pid' not in record):
        observe('child-reconciliation', reconcile)
    archive.save('attempt.json', encoded(record))
    return record


def sync_directory(root):
    if os.name == 'posix':
        fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def classify(causes):
    invalid = {CauseKind.IMPLEMENTATION.value, CauseKind.OBSERVATION.value, CauseKind.CLEANUP.value}
    kinds = {c['kind'] for c in causes}
    require(kinds <= {k.value for k in CauseKind}, 'unknown typed attempt cause', OBS)
    unestablished = {CauseKind.ENVIRONMENT.value, CauseKind.QUALIFICATION.value,
                     CauseKind.CHILD_IMAGE.value, CauseKind.CHILD_QUALIFICATION.value,
                     CauseKind.LAUNCH.value}
    return ('invalid' if kinds & invalid else 'unestablished' if kinds & unestablished else 'failed' if
        CauseKind.GATE.value in kinds else 'unestablished')


@contextmanager
def publication_lock(root, create=False):
    """Stable OS lock inode; never unlink it. Readers fail closed without waiting.

    Separate opens also conflict within a process. Windows uses the same exclusive
    byte lock for readers and writers; POSIX uses flock, not process-owned lockf.
    """
    flags = os.O_RDWR | (os.O_CREAT if create else 0)
    fd = os.open(root / 'terminal.lock', flags, 0o600)
    try:
        if os.name == 'posix':
            import fcntl
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        elif os.name == 'nt':
            import msvcrt
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
        else:
            raise OSError('terminal publication locking unavailable')
        # Closing the descriptor releases either OS lock, even on exceptions.
        yield
    finally:
        os.close(fd)


def read_terminal(root):
    """Hash-bound terminal authority, excluding pending or in-flight publication."""
    root = Path(root)
    try:
        with publication_lock(root):
            require(not (root / 'terminal.pending').exists(), 'publication pending', OBS)
            terminal = json.loads((root / 'terminal.json').read_bytes())
            material = (root / 'attempt-material.json').read_bytes()
            require(sha(material) == terminal['material_sha256'], 'terminal material changed', OBS)
            evidence = json.loads(material)
            require(evidence['attempt_nonce'] == terminal['attempt_nonce'], 'terminal identity mismatch', OBS)
            require(terminal['version'] == 1 and terminal['status'] == classify(evidence['causes']) and
                    terminal['causes'] == evidence['causes'] and terminal['live_qualified'] is False and
                    terminal['acceptance'] == 'not-established' and
                    terminal['attempt_complete'] is (not evidence['causes'] and
                                                      evidence.get('child_reconciled') is True),
                    'terminal classification contradicts evidence', OBS)
            for name, digest in evidence['artifacts'].items():
                require(Path(name).name == name and sha((root / name).read_bytes()) == digest,
                        'terminal evidence changed: ' + name, OBS)
            return terminal
    except (OSError, ValueError, TypeError, KeyError, Blocked):
        return {'status': 'incomplete', 'attempt_complete': False}


def finalize(archive, context, cleanup_errors):
    """Single command-owned publication, only after all resource cleanup.

    Material always says attempt_complete=false. Terminal binds material and its
    evidence hashes; the OS lock hides pending removal until its final fsync.
    A reported error restores durable pending, not a second finalization. A crash
    after pending removal may expose the already-durable terminal, not rollback.
    """
    require(isinstance(context, AttemptContext) and not context.terminalized,
            'attempt lifecycle was not initialized or already terminalized', OBS)
    context.terminalized = True
    record = context.record
    require(record['attempt_nonce'] == context.identity.nonce, 'attempt nonce mutated', OBS)
    for error in cleanup_errors:
        context.fail(RuntimeError(error), 'cleanup', CauseKind.CLEANUP)
    for error in record['errors']:
        if isinstance(error, dict) and error.get('kind') in {k.value for k in CauseKind}:
            context.causes.append(error)
        else:
            context.fail(RuntimeError(str(error)), 'supervision', CauseKind.OBSERVATION)
    if not context.causes and not record.get('child_reconciled'):
        context.fail(RuntimeError('child/ledger incomplete'), 'completion', CauseKind.OBSERVATION)
    kinds = {c['kind'] for c in context.causes}
    status = classify(context.causes)
    complete = not context.causes and record.get('child_reconciled') is True
    material = copy.deepcopy(record)
    material.update(attempt_complete=False, authoritative=False, causes=context.causes,
                    probe_cleanup_ns=time.monotonic_ns(), artifacts={})
    for path in archive.root.iterdir():
        if path.is_file() and path.name not in ('attempt-material.json', 'terminal.tmp', 'terminal.json',
                                                'terminal.pending', 'terminal.lock'):
            material['artifacts'][path.name] = sha(path.read_bytes())
    # Fresh archive + single terminalization owner: material is written only once.
    require(not (archive.root / 'attempt-material.json').exists(), 'material already exists', OBS)
    data = encoded(material)
    archive.save('attempt-material.json', data)
    sync_directory(archive.root)
    terminal = {'version': 1, 'attempt_nonce': context.identity.nonce,
                'material_sha256': sha(data), 'status': status, 'causes': context.causes,
                'attempt_complete': complete, 'live_qualified': False,
                'acceptance': 'not-established'}
    with publication_lock(archive.root, create=True):
        pending = encoded({'attempt_nonce': context.identity.nonce, 'publication': 'pending'})
        try:
            # Persist poison BEFORE rename. A crash cannot expose an undurable
            # terminal merely because this process's memory/OS lock disappeared.
            archive.save('terminal.pending', pending)
            sync_directory(archive.root)
            archive.save('terminal.tmp', encoded(terminal))
            sync_directory(archive.root)
            archive.os.replace(archive.root / 'terminal.tmp', archive.root / 'terminal.json')
            sync_directory(archive.root)
            (archive.root / 'terminal.pending').unlink()
            sync_directory(archive.root)
        except BaseException:
            # Restore durable poison before releasing the lock, including when
            # the last fsync failed after pending removal. Keep terminal bytes:
            # deleting them is not a durable rollback guarantee. If storage also
            # refuses this recovery, durable failure recording cannot be promised.
            archive.save('terminal.pending', pending)
            sync_directory(archive.root)
            raise
    return 0 if complete else CODES[OBS if status in ('invalid', 'failed') else
        ENV if kinds & {CauseKind.ENVIRONMENT.value, CauseKind.LAUNCH.value} else SITES]
