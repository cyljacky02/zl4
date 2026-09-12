#!/usr/bin/env python3
"""Narrow system-wide notification probe capture; no live self-test or row verdict."""
import argparse
import json
from pathlib import Path
import re
import struct
import signal
import sys
import time
import uuid

CAPTURE_DRAIN_ALLOWANCE = 5.0


class CaptureInterrupted(KeyboardInterrupt):
    pass

from resolve import (Archive, Blocked, CODES, ENV, OBS, SITES, absolute, build_id,
                     check_review, encoded, finish, profile_inputs, read_input, require, sha)


def note_build_id(raw):
    """/sys/kernel/notes is an ELF note stream, not an ELF file."""
    ids = []
    offset = 0
    while offset < len(raw):
        require(offset + 12 <= len(raw), 'truncated runtime notes')
        namesz, descsz, kind = struct.unpack_from('=III', raw, offset)
        offset += 12
        name = raw[offset:offset + namesz]
        offset += (namesz + 3) & ~3
        require(offset + descsz <= len(raw), 'truncated runtime build ID')
        desc = raw[offset:offset + descsz]
        offset += (descsz + 3) & ~3
        if name == b'GNU\0' and kind == 3:
            ids.append(desc.hex())
    require(len(ids) == 1 and ids[0], 'missing/ambiguous runtime GNU build ID')
    return ids[0]


def preflight(archive, args):
    root = absolute(args.resolved)
    raw = read_input(archive, root / 'resolved.json')
    archive.save('input-resolved.json', raw)
    candidate = json.loads(raw)
    require(candidate['version'] == 1, 'unsupported resolved artifact')
    require(candidate['profile_sha256'] == args.profile_sha256, 'profile trust anchor mismatch')
    profile = profile_inputs(archive, root / 'profile.json', args.profile_sha256,
                             candidate['image'], candidate['debug'], candidate['source'])
    require(candidate['build_id'] == profile['build_id'], 'resolved build ID mismatch')
    for key in ('image', 'debug'):
        require(sha(archive.os.read(candidate[key])) == candidate[key + '_sha256'],
                f'resolved {key} hash mismatch')
    require(sha(archive.os.read(root / 'disassembly.txt')) == candidate['disassembly_sha256'],
            'archived disassembly hash mismatch')
    # Recompute against the supplied binary, not only self-consistent archive bytes.
    disassembly = archive.run(['objdump', '-drw', candidate['debug']]).stdout
    require(sha(disassembly) == candidate['disassembly_sha256'], 'current instruction hash mismatch')
    check_review(profile, candidate)
    require(build_id(archive, args.runtime_image) == candidate['build_id'], 'runtime image mismatch')
    require(sha(archive.os.read(args.runtime_image)) == candidate['image_sha256'],
            'runtime image SHA256 mismatch')
    try:
        notes = archive.os.read('/sys/kernel/notes')
        archive.save('runtime-notes', notes)
        require(note_build_id(notes) == candidate['build_id'], 'running kernel build ID mismatch')
        archive.save('boot-id', archive.os.read('/proc/sys/kernel/random/boot_id'))
        tracefs = absolute(args.tracefs)
        archive.os.writable(tracefs / 'kprobe_events')
        for name in ('kprobe_events', 'kprobe_profile', 'trace_clock'):
            archive.save('preflight-' + name, archive.os.read(tracefs / name))
    except OSError as e:
        raise Blocked(ENV, f'runtime/tracefs access: {e}') from e
    archive.run(['perf', '--version'])
    # No probe or child workload is installed by preflight. This checks actual
    # system-wide perf permission, not a guessed capability bit or UID.
    archive.run(['perf', 'stat', '-a', '-e', 'cpu-clock', '--', 'sleep', '0.01'])
    return candidate


def event_names(raw):
    return set(re.findall(rb'^[pr]:([^\s]+)', raw, re.M))


def capture(archive, args, candidate, token=None):
    tracefs = absolute(args.tracefs)
    control = tracefs / 'kprobe_events'
    group = 'zl4_' + (token or uuid.uuid4().hex)
    require(re.fullmatch(r'zl4_[a-f0-9]{32}', group), 'invalid ownership token')
    planned = []
    for role, definitions in candidate['definitions'].items():
        for i, definition in enumerate(definitions):
            head, body = definition.split(' ', 1)
            name = f'{group}/{group}_{role}_{i}'
            planned.append((name, head[0] + ':' + name + ' ' + body))
    require(planned, 'no events to install')
    owned = []
    cleanup_errors = []
    previous = {}
    try:
        existing = event_names(archive.os.read(control))
        require(not any(name.encode() in existing for name, _ in planned),
                'owned event name collision; nothing installed', ENV)
        archive.save('ownership.json', encoded({'group': group, 'events': planned}))
        for name, definition in planned:
            # Mark this attempted event only after checking absence immediately
            # before the write. A failed write may still have installed it.
            require(name.encode() not in event_names(archive.os.read(control)),
                    'event appeared before exclusive install', ENV)
            owned.append(name)
            try:
                archive.os.append(control, (definition + '\n').encode())
            except OSError as e:
                raise Blocked(ENV, f'probe installation: {e}') from e
            require(name.encode() in event_names(archive.os.read(control)),
                    'probe not installed', ENV)
            archive.save(name.split('/')[1] + '.format',
                         archive.os.read(tracefs / 'events' / name / 'format'))
        archive.save('kprobe-profile-before', archive.os.read(tracefs / 'kprobe_profile'))
        archive.status('armed-capture-only-not-live-qualified')
        start = time.monotonic_ns()
        archive.save('capture-start.json', encoded({'monotonic_ns': start, 'group': group}))
        command = ['perf', 'record', '-a', '--clockid', 'mono', '--sample-cpu',
                   '-o', str(archive.root / 'perf.data')]
        for name, _ in planned:
            command += ['-e', name.replace('/', ':')]
        command += ['--', 'sleep', str(args.seconds)]
        def interrupt(signum, _frame):
            raise CaptureInterrupted(f'interrupted by {signal.Signals(signum).name}')
        for signum in (signal.SIGINT, signal.SIGTERM):
            previous[signum] = signal.getsignal(signum)
            signal.signal(signum, interrupt)
        result = archive.run(command, OBS, timeout=args.seconds + CAPTURE_DRAIN_ALLOWANCE)
        archive.save('capture-stop.json', encoded({'monotonic_ns': time.monotonic_ns()}))
        after = archive.os.read(tracefs / 'kprobe_profile')
        archive.save('kprobe-profile-after', after)
        require(archive.os.read(archive.root / 'perf.data'), 'missing/empty perf data', OBS)
        archive.os.sync(archive.root / 'perf.data')
        dump = archive.run(['perf', 'script', '-D', '-i', str(archive.root / 'perf.data')], OBS,
                           timeout=CAPTURE_DRAIN_ALLOWANCE)
        archive.save('raw-events.txt', dump.stdout)
        text = dump.stdout + dump.stderr + result.stderr
        require(not re.search(rb'PERF_RECORD_LOST|\blost\b|\bdropped\b', text, re.I),
                'perf reports lost/dropped output; retain raw diagnostics', OBS)
        # Fresh owned events start at zero. Count all misses, not only a delta
        # that could hide a setup-time miss. Missing counters are not zero.
        counters = {}
        for line in after.decode().splitlines():
            parts = line.split()
            if len(parts) == 3:
                key = parts[0].split('/')[-1]
                require(key not in counters, f'ambiguous kprobe counter: {key}', OBS)
                require(parts[1].isdigit() and parts[2].isdigit(),
                        f'malformed kprobe counter: {line}', OBS)
                counters[key] = (int(parts[1]), int(parts[2]))
        for name, _ in planned:
            key = name.split('/')[-1]
            require(key in counters, f'missing kprobe counter: {name}', OBS)
            require(counters[key][1] == 0, f'kprobe misses: {name}', OBS)
        require(b'PERF_RECORD_SAMPLE' in dump.stdout, 'no observed probe samples', OBS)
    finally:
        # Ignore further signals while cleanup is in progress. The owned probe
        # set must be reaped even when the capture was interrupted.
        for signum in (signal.SIGINT, signal.SIGTERM):
            if signum in previous:
                signal.signal(signum, signal.SIG_IGN)
        # Never truncate control or delete a group wildcard. Handle partial setup
        # and continue cleaning other owned events after any individual failure.
        for name in reversed(owned):
            try:
                if name.encode() in event_names(archive.os.read(control)):
                    archive.os.append(control, ('-:' + name + '\n').encode())
                require(name.encode() not in event_names(archive.os.read(control)),
                        f'cleanup left {name}', OBS)
            except (OSError, Blocked) as e:
                cleanup_errors.append(str(e))
        archive.save('cleanup.json', encoded({'attempted': owned, 'errors': cleanup_errors}))
        try:
            require(not cleanup_errors, 'owned probe cleanup failed: ' + '; '.join(cleanup_errors), OBS)
        finally:
            for signum, handler in previous.items():
                signal.signal(signum, handler)
    archive.status('capture-complete-unvalidated')


def collect(archive, args):
    candidate = preflight(archive, args)
    if args.preflight:
        archive.status('preflight-ready-not-live-qualified')
    else:
        require(0 < args.seconds <= 300, 'capture duration must be in (0, 300]')
        capture(archive, args, candidate)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--resolved', required=True, help='absolute resolver output directory')
    parser.add_argument('--profile-sha256', required=True, help='externally reviewed profile trust anchor')
    parser.add_argument('--runtime-image', required=True, help='absolute boot image ELF')
    parser.add_argument('--tracefs', default='/sys/kernel/tracing')
    parser.add_argument('--output', required=True, help='new absolute directory, never reused')
    parser.add_argument('--preflight', action='store_true', help='check prerequisites without attaching')
    parser.add_argument('--seconds', type=float, default=1, help='bounded capture window; no send child yet')
    args = parser.parse_args()
    try:
        archive = Archive(args.output)
    except (OSError, Blocked) as e:
        print(f'{OBS}: cannot create exclusive output: {e}', file=sys.stderr)
        return CODES[OBS]
    return finish(archive, lambda: collect(archive, args))


if __name__ == '__main__':
    sys.exit(main())
