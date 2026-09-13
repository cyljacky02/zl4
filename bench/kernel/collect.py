#!/usr/bin/env python3
"""Narrow system-wide notification probe capture; no live self-test or row verdict."""
import argparse
import copy
import normalize
import attempt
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
                     check_review, encoded, finish, profile_inputs, read_input, require, sha,
                     LEDGER_ROLES)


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


def normalization_inputs(archive, args, candidate, profile):
    """Bind two independent reviewed inputs before any attach; never rename a profile."""
    options = [getattr(args, key, None) for key in
               ('normalization_profile', 'normalization_sha256', 'attempt_id')]
    require(all(value is not None for value in options) or all(value is None for value in options),
            'normalization profile, SHA256 and external attempt ID required together')
    if options[0] is None:
        return None
    path, expected, attempt = options
    raw = read_input(archive, absolute(path))
    archive.save('normalization-profile.json', raw)
    try:
        norm = normalize.validate_profile(raw, expected)
        normalize.text(attempt)
    except (ValueError, TypeError, KeyError) as exc:
        raise Blocked(SITES, 'unqualified normalization profile: ' + str(exc)) from exc
    for key in ('source_mode', 'source_identity', 'build_id'):
        require(norm[key] == profile[key], 'normalization ' + key + ' mismatch')
    require(norm['image_sha256'] == candidate['image_sha256'], 'normalization image hash mismatch')
    require(sorted(norm['sources'], key=lambda x: x['file']) ==
            sorted(profile['sources'], key=lambda x: x['file']), 'normalization source hashes mismatch')
    selected = {}
    for named, defs in candidate['definitions'].items():
        site = profile['sites'][named]
        for definition in defs:
            event = definition.split()[0][2:].replace('/', ':')
            require(event not in selected, 'ambiguous original event name')
            require(event in norm['sites'], 'normalization missing generated site: ' + event)
            mapped = norm['sites'][event]
            require(mapped['definition'] == definition, 'normalization definition mismatch: ' + event)
            require(mapped['kind'] == LEDGER_ROLES[site['role']] and
                    mapped['source_file'] == site['source_file'], 'normalization site semantics mismatch')
            selected[event] = definition
    require(set(selected) == set(norm['sites']), 'normalization contains unreviewed generated sites')
    return {'raw': raw, 'sha256': expected, 'attempt_id': attempt, 'profile': norm}


def normalize_capture(archive, raw, binding, mapping):
    """Verified name-only adapter. Original bytes and line numbers remain authoritative.

    The normalizer consumes a separately archived name-mapped view; it does not
    consume a fabricated runtime profile or an unpinned profile digest.
    """
    original_path = str(archive.root / 'perf.script')
    mapped_path = str(archive.root / 'perf.mapped.script')
    lines, refs, errors = [], [], []
    try:
        for index, line in enumerate(raw.decode('utf-8', errors='strict').splitlines(keepends=True), 1):
            match = normalize.HEADER.fullmatch(line.rstrip('\r\n'))
            require(match is not None, f'malformed runtime sample at line {index}', OBS)
            runtime = match['event']
            require(runtime in mapping, f'unknown runtime event: {runtime}', OBS)
            original = mapping[runtime]['original_site']
            lines.append(line[:match.start('event')] + original + line[match.end('event'):])
            refs.append({'record': index, 'runtime_site': runtime, 'original_site': original,
                         'raw_ref': {'source': original_path, 'record': index},
                         'mapped_ref': {'source': mapped_path, 'record': index}, 'raw': line})
    except (Blocked, UnicodeError) as exc:
        errors.append(str(exc))
    mapped_raw = ''.join(lines).encode()
    archive.save('perf.mapped.script', mapped_raw)
    result = None if errors else normalize.normalize(
        mapped_raw, binding['raw'], binding['sha256'], binding['attempt_id'], mapped_path)
    output = {'version': 1, 'live_qualified': False, 'capture_only': True,
              'child_identity_verified': False, 'attempt_complete': False,
              'attempt_id': binding['attempt_id'],
              'attempt_binding': 'externally-supplied-not-child-verified',
              'capture_raw_sha256': sha(raw), 'mapped_raw_sha256': sha(mapped_raw),
              'original_profile_sha256': binding['sha256'],
              'runtime_mapping': copy.deepcopy(mapping), 'sample_refs': refs,
              'errors': errors, 'normalization': result,
              'status': 'invalid' if errors else result['status']}
    archive.save('ledger-result.json', encoded(output))
    require(output['status'] != 'invalid',
            'captured ledger malformed; retained ledger-result.json', OBS)
    return output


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
    binding = normalization_inputs(archive, args, candidate, profile)
    if binding is not None:
        candidate['_normalization'] = binding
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
    context = candidate.get('_attempt_context')
    if getattr(args, 'selftest_child', None):
        require(isinstance(context, attempt.AttemptContext), 'attempt context required', OBS)
        attempt.preflight(archive, args, candidate)
    tracefs = absolute(args.tracefs)
    control = tracefs / 'kprobe_events'
    group = 'zl4_' + (token or uuid.uuid4().hex)
    require(re.fullmatch(r'zl4_[a-f0-9]{32}', group), 'invalid ownership token')
    planned = []
    mapping = {}
    binding = candidate.get('_normalization')
    for role, definitions in candidate['definitions'].items():
        for i, definition in enumerate(definitions):
            head, body = definition.split(' ', 1)
            name = f'{group}/{group}_{role}_{i}'
            installed = head[0] + ':' + name + ' ' + body
            planned.append((name, installed))
            if binding is not None:
                original = head[2:].replace('/', ':')
                require(original in binding['profile']['sites'] and
                        binding['profile']['sites'][original]['definition'] == definition,
                        'unverified runtime mapping')
                mapping[name.replace('/', ':')] = {
                    'original_site': original, 'original_definition': definition,
                    'installed_definition': installed, 'named_recipe': role,
                    'kind': binding['profile']['sites'][original]['kind'],
                    'original_definition_sha256': sha(definition.encode()),
                    'installed_definition_sha256': sha(installed.encode())}
    if binding is not None:
        require(len(mapping) == len({x['original_site'] for x in mapping.values()}) ==
                len(binding['profile']['sites']), 'runtime site mapping is not bijective')
    require(planned, 'no events to install')
    owned = []
    cleanup_errors = []
    previous = ({sig: signal.getsignal(sig) for sig in (signal.SIGINT, signal.SIGTERM)}
                if context is not None else {})
    try:
        existing = event_names(archive.os.read(control))
        require(not any(name.encode() in existing for name, _ in planned),
                'owned event name collision; nothing installed', ENV)
        archive.save('ownership.json', encoded({'group': group, 'events': planned}))
        if binding is not None:
            archive.save('runtime-mapping.json', encoded(mapping))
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
            installed_control = archive.os.read(control)
            require(name.encode() in event_names(installed_control),
                    'probe not installed', ENV)
            if binding is not None:
                # Do not guess equivalence if tracefs rewrites the requested
                # instruction/fetch syntax. Such a kernel needs a reviewed adapter.
                installed_lines = [line for line in installed_control.decode().splitlines()
                                   if line.split() and line.split()[0][2:] == name]
                require(installed_lines == [definition],
                        'installed definition differs from verified runtime mapping', OBS)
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
        if context is not None:
            attempt.run_selftest_attempt(archive, args, candidate, command, mapping, planned)
            return  # probe cleanup below; command owner terminalizes afterward
        command += ['--', 'sleep', str(args.seconds)]
        def interrupt(signum, _frame):
            raise CaptureInterrupted(f'interrupted by {signal.Signals(signum).name}')
        for signum in (signal.SIGINT, signal.SIGTERM):
            previous[signum] = signal.getsignal(signum)
            signal.signal(signum, interrupt)
        result = archive.run(command, OBS, timeout=args.seconds + CAPTURE_DRAIN_ALLOWANCE)
        # stderr is part of the recorder's loss signal.  A lost-record warning
        # can be emitted there even when perf script's exported stream is clean.
        archive.save('perf.stderr', result.stderr)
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
        # No observed samples is an unarmed diagnostic, not parser corruption.
        if binding is not None:
            exported = archive.run(['perf', 'script', '--ns', '-F',
                'comm,pid,tid,cpu,time,event,trace', '-i', str(archive.root / 'perf.data')],
                OBS, timeout=CAPTURE_DRAIN_ALLOWANCE)
            archive.save('perf.script', exported.stdout)
            require(not re.search(rb'PERF_RECORD_LOST|\blost\b|\bdropped\b',
                                  exported.stderr, re.I), 'perf export reports loss', OBS)
            normalize_capture(archive, exported.stdout, binding, mapping)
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
            except BaseException as e:
                cleanup_errors.append(str(e))
                if context is not None:
                    context.fail(e, 'probe-cleanup', attempt.CauseKind.CLEANUP)
        try:
            archive.save('cleanup.json', encoded({'attempted': owned, 'errors': cleanup_errors}))
            require(not cleanup_errors, 'owned probe cleanup failed: ' + '; '.join(cleanup_errors), OBS)
        finally:
            for signum, handler in previous.items():
                signal.signal(signum, handler)
    diagnostic = (json.loads((archive.root / 'ledger-result.json').read_bytes())['status']
                  if binding is not None else 'not-normalized')
    archive.status('capture-only-diagnostic', {'normalization_status': diagnostic,
                   'capture_only': True, 'attempt_complete': False})


def capture_budget(args):
    child = bool(getattr(args, 'selftest_child', None))
    value = getattr(args, 'seconds', None)
    seconds = (30.0 if child else 1.0) if value is None else value
    minimum = attempt.TAIL_SECONDS if child else 0
    require(minimum < seconds <= 300,
            f'capture duration must be in ({minimum}, 300]; child time excludes tail', OBS)
    return seconds


def collect(archive, args, context=None):
    if not getattr(args, 'selftest_child', None):
        # Diagnostics have no attempt context and can never publish terminal.json.
        candidate = preflight(archive, args)
        if args.preflight:
            archive.status('preflight-ready-not-live-qualified')
        else:
            args.seconds = capture_budget(args)
            capture(archive, args, candidate)
        return 0
    context = context if context is not None else attempt.initialize(args)
    previous = {}
    stage = 'envelope-publication'
    try:
        def interrupt(signum, _frame):
            raise CaptureInterrupted(f'interrupted by {signal.Signals(signum).name}')
        for signum in (signal.SIGINT, signal.SIGTERM):
            previous[signum] = signal.getsignal(signum)
            signal.signal(signum, interrupt)
        attempt.persist_envelope(archive, context)
        stage = 'qualification'
        candidate = preflight(archive, args)
        candidate['_attempt_context'] = context
        require(not args.preflight, 'attempt mode cannot be preflight-only', SITES)
        stage = 'capture'
        args.seconds = capture_budget(args)
        capture(archive, args, candidate)
    except BaseException as exc:
        context.fail(exc, stage)
    finally:
        for signum in previous:
            signal.signal(signum, signal.SIG_IGN)
        try:
            code = attempt.finalize(archive, context, [])
        except BaseException as exc:
            # Never run generic finish() here: it would mutate hash-bound inputs.
            print(f'{OBS}: terminal publication incomplete: {exc}', file=sys.stderr)
            code = CODES[OBS]
        finally:
            for signum, handler in previous.items():
                signal.signal(signum, handler)
    return code


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--resolved', required=True, help='absolute resolver output directory')
    parser.add_argument('--profile-sha256', required=True, help='externally reviewed profile trust anchor')
    parser.add_argument('--runtime-image', required=True, help='absolute boot image ELF')
    parser.add_argument('--tracefs', default='/sys/kernel/tracing')
    parser.add_argument('--output', required=True, help='new absolute directory, never reused')
    parser.add_argument('--preflight', action='store_true', help='check prerequisites without attaching')
    parser.add_argument('--seconds', type=float, help='bounded window: default 1s capture-only, 30s child attempt (includes 1s tail)')
    parser.add_argument('--normalization-profile', help='absolute independently reviewed v2 profile')
    parser.add_argument('--normalization-sha256', help='external v2 profile trust anchor')
    parser.add_argument('--attempt-id', help='external attempt binding, NOT verified child identity')
    parser.add_argument('--selftest-child', help='absolute child executable for the optional live attempt')
    parser.add_argument('--child-sha256', help='external SHA256 trust anchor for --selftest-child')
    args = parser.parse_args()
    context = attempt.initialize(args) if args.selftest_child else None
    try:
        archive = Archive(args.output)
    except (OSError, Blocked) as e:
        print(f'{OBS}: cannot create exclusive output: {e}', file=sys.stderr)
        return CODES[OBS]
    if context is not None:
        return collect(archive, args, context)
    return finish(archive, lambda: collect(archive, args))


if __name__ == '__main__':
    sys.exit(main())
