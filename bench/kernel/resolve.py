#!/usr/bin/env python3
"""Resolve reviewed source operands to candidates; never infer semantic qualification."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import hashlib

from processes import CommandTimeout, ProcessFailure, run as run_owned

TOOL_TIMEOUT = 30.0


class CommandInterrupted(Exception):
    pass


ENV = 'environment-capability-blocker'
SITES = 'unqualified-sites/evidence-prerequisite-blocker'
OBS = 'observation-failure'
CODES = {ENV: 2, SITES: 3, OBS: 4}
# These roles are deliberately specific to io_uring notification accounting.
ROLES = {
    'binding': {'parent', 'opcode', 'user_data', 'notif'},
    'imported_length': {'parent', 'notif', 'imported_length'},
    'account_entry': {'notif', 'requested_pages', 'accumulated_pages'},
    'account_outcome': {'notif', 'result', 'accumulated_pages'},
    'commit': {'notif', 'accumulated_pages'},
    'unaccount_loop': {'notif', 'next', 'accumulated_pages'},
    'retirement_loop': {'notif', 'next'},
}


# Explicit ledger-capable recipes coexist with capture-only v1 minima. These
# are captured operands, not values manufactured by the resolver. A separately
# pinned v2 profile must still review their types and field semantics.
LEDGER_ROLES = {
    'binding': 'binding', 'imported_length': 'imported_length',
    'account_entry': 'account_entry', 'account_outcome': 'account_outcome',
    'commit': 'commit', 'unaccount_loop': 'unaccount',
    'retirement_loop': 'retirement', 'no_charge': 'no_charge',
    'bypass': 'bypass', 'unaccount_skipped': 'unaccount_skipped',
}


def reviewed_roles(profile):
    roles = {site['role'] for site in profile['sites'].values()}
    require(set(ROLES) <= roles <= set(LEDGER_ROLES), 'required site recipe roles differ')


def reviewed_operands(role, operands):
    import ledger
    fields = (ledger.COMMON | ledger.SCHEMAS[LEDGER_ROLES[role]]) - {
        'kind', 'raw_ref', 'observed_ns', 'cpu', 'sequence', 'site',
        'profile_sha256', 'attempt_id'}
    if 'next' in fields:
        fields = (fields - {'next'}) | {'next_notif', 'next_allocation_epoch'}
    require(fields <= set(operands) or
            (role in ROLES and ROLES[role] <= set(operands)),
            f'{role}: incomplete operand recipe')


class Blocked(Exception):
    def __init__(self, category, detail):
        super().__init__(detail)
        self.category = category


def require(ok, detail, category=SITES):
    if not ok:
        raise Blocked(category, detail)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2) + '\n').encode()


class OS:
    """Small injectable OS seam, shared only by these two tools."""
    def read(self, path):
        return Path(path).read_bytes()

    def write(self, path, data):
        with open(path, 'wb') as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())

    def replace(self, source, destination):
        os.replace(source, destination)

    def sync(self, path):
        with open(path, 'r+b') as f:
            os.fsync(f.fileno())

    def append(self, path, data):
        fd = os.open(path, os.O_WRONLY | os.O_APPEND)
        try:
            # One kernel command per write; retrying a partial command is unsafe.
            if os.write(fd, data) != len(data):
                raise OSError('partial tracefs command write')
        finally:
            os.close(fd)

    def writable(self, path):
        fd = os.open(path, os.O_WRONLY | os.O_APPEND)
        os.close(fd)

    def run(self, argv, timeout=None, process_group=True):
        return run_owned(argv, timeout=TOOL_TIMEOUT if timeout is None else timeout,
                         process_group=process_group)


class Archive:
    def __init__(self, output, adapter=None):
        self.os = adapter or OS()
        self.root = Path(output)
        require(self.root.is_absolute(), 'output must be absolute')
        self.root.mkdir(parents=True, exist_ok=False)
        self.serial = 0
        self.status('started')

    def save(self, name, data):
        self.os.write(self.root / name, data)

    def status(self, state, detail=None):
        # The marker is the publication point.  A reader must never infer a
        # terminal result from a partially written status.json.
        classes = {
            'started': 'running', 'review-hashes-matched-not-live-qualified': 'unestablished',
            'armed-capture-only-not-live-qualified': 'unestablished',
            'capture-complete-unvalidated': 'unestablished',
            'capture-ledger-consistent-child-unverified': 'unestablished',
            'child-reconciled-not-live-qualified': 'unestablished',
            'child-attempt-incomplete': 'invalid',
            'capture-only-diagnostic': 'unestablished',
            ENV: 'unestablished', SITES: 'unestablished', OBS: 'invalid',
        }
        payload = encoded({'status': state, 'status_class': classes.get(state, 'invalid'),
                           'detail': detail, 'live_selftest': 'not-run',
                           'acceptance': 'not-established'})
        self.save('status.tmp', payload)
        self.os.replace(self.root / 'status.tmp', self.root / 'status.json')
        marker = encoded({'version': 1, 'status_sha256': hashlib.sha256(payload).hexdigest(),
                          'status': state})
        self.save('status.commit.tmp', marker)
        self.os.replace(self.root / 'status.commit.tmp', self.root / 'status.commit.json')
        # Persist directory entries as well as file contents on Linux.
        if sys.platform == 'linux':
            fd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)

    def run(self, argv, category=ENV, timeout=TOOL_TIMEOUT):
        self.serial += 1
        prefix = f'command-{self.serial:03}'
        self.save(prefix + '.argv.json', encoded(argv))
        try:
            try:
                result = self.os.run(argv, timeout=timeout, process_group=True)
            except TypeError:
                # Existing injected OS fixtures intentionally have the old seam.
                result = self.os.run(argv)
        except (CommandInterrupted, ProcessFailure, KeyboardInterrupt) as e:
            self.save(prefix + '.stdout', getattr(e, 'stdout', b''))
            self.save(prefix + '.stderr', getattr(e, 'stderr', b''))
            self.save(prefix + '.error', str(e).encode())
            raise
        except OSError as e:
            self.save(prefix + '.stdout', getattr(e, 'stdout', b''))
            self.save(prefix + '.stderr', getattr(e, 'stderr', b''))
            self.save(prefix + '.error', str(e).encode())
            raise Blocked(ENV, f'{argv[0]}: {e}') from e
        self.save(prefix + '.stdout', result.stdout)
        self.save(prefix + '.stderr', result.stderr)
        self.save(prefix + '.exit', str(result.returncode).encode())
        require(result.returncode == 0, f'{argv[0]} failed; see {prefix}', category)
        return result


def absolute(path):
    p = Path(path)
    require(p.is_absolute(), f'absolute path required: {path}')
    return p


def build_id(archive, path):
    result = archive.run(['readelf', '-n', str(absolute(path))])
    ids = re.findall(rb'Build ID:\s*([a-fA-F0-9]+)', result.stdout)
    require(len(set(ids)) == 1 and bool(ids), 'missing/ambiguous GNU build ID')
    return ids[0].decode().lower()


def read_input(archive, path):
    try:
        return archive.os.read(absolute(path))
    except FileNotFoundError as e:
        raise Blocked(SITES, f'missing prerequisite: {path}') from e
    except PermissionError as e:
        raise Blocked(ENV, f'prerequisite access denied: {path}') from e


def checked_file(archive, item, name):
    data = read_input(archive, item['path'])
    require(sha(data) == item['sha256'], f'{name} SHA256 mismatch')
    archive.save(name, data)
    return data


def profile_inputs(archive, profile_path, profile_sha256, image, debug, source):
    raw = read_input(archive, profile_path)
    require(sha(raw) == profile_sha256, 'reviewed profile SHA256 mismatch')
    archive.save('profile.json', raw)
    profile = json.loads(raw)
    require(profile['version'] == 1, 'unsupported profile version')
    require(profile['source_mode'] in ('upstream', 'vendor'), 'unknown source mode')
    require(profile['source_identity'].strip(), 'missing source commit/package identity')
    require(set(profile['opcode_coverage']) == {'SEND_ZC', 'SENDMSG_ZC'},
            'recipe must review both opcode paths, including expected no-charge paths')
    for topic in ('parent_notification_binding', 'sendmsg_imported_length_not_sqe_len',
                  'account_refusal_and_committed_accumulation', 'every_linked_unaccount',
                  'every_linked_retirement'):
        require(profile['coverage_review'][topic].strip(), f'missing review: {topic}')
    for name in ('source_binding', 'accounting_audit', 'config'):
        checked_file(archive, profile[name], name)
    if profile['source_mode'] == 'vendor':
        checked_file(archive, profile['vendor_audit'], 'vendor_audit')
    source = absolute(source)
    require(source.is_dir(), 'source must be an absolute directory')
    require(profile['sources'], 'missing source hashes')
    for i, item in enumerate(profile['sources']):
        relative = Path(item['file'])
        require(not relative.is_absolute() and '..' not in relative.parts,
                'source must remain below supplied source directory')
        checked_file(archive, {'path': str(source / relative), 'sha256': item['sha256']},
                     f'source-{i:03}')
    image_id = build_id(archive, image)
    require(image_id == build_id(archive, debug) == profile['build_id'],
            'image/debug/profile build ID mismatch')
    return profile


def definitions(raw, role, operands):
    lines = raw.decode().splitlines()
    require(lines, f'{role}: missing generated definitions')
    result = []
    for line in lines:
        # Perf --definition emits tracefs syntax, not human "Added new event" output.
        match = re.fullmatch(r'([pr]):([^\s]+)\s+(\S+)\s+(.+)', line.strip())
        require(match is not None, f'{role}: unrecognized/ambiguous definition: {line}')
        fields = match[4].split()
        names = [field.split('=', 1)[0] for field in fields]
        require(len(names) == len(set(names)) and set(names) == set(operands),
                f'{role}: missing/ambiguous operand(s)')
        require(not re.search(r'optimized|not found|unavailable|\$arg', line, re.I),
                f'{role}: unavailable operand')
        result.append(line.strip())
    require(len(result) == len(set(result)), f'{role}: duplicate definition')
    return result


def resolve(archive, args):
    for tool in ('readelf', 'objdump', 'perf'):
        archive.run([tool, '--version'])
    profile = profile_inputs(archive, args.profile, args.profile_sha256,
                             args.image, args.debug, args.source)
    disassembly = archive.run(['objdump', '-drw', str(absolute(args.debug))]).stdout
    archive.save('disassembly.txt', disassembly)
    reviewed_roles(profile)
    generated = {}
    errors = []
    error_categories = []
    for role, site in profile['sites'].items():
        try:
            require(re.fullmatch(r'[A-Za-z_]\w*', role), 'invalid named source site')
            reviewed_operands(site['role'], site['operands'])
            require(site['rationale'].strip(), f'{role}: missing semantic review rationale')
            require(site['source_file'] in [s['file'] for s in profile['sources']],
                    f'{role}: source not hash bound')
            require(re.fullmatch(r'[A-Za-z_][\w.]*:[0-9]+', site['location']),
                    f'{role}: expected explicit function:relative-line source location')
            for key, expr in site['operands'].items():
                require(re.fullmatch(r'[A-Za-z_]\w*', key) and expr and
                        not re.search(r'\s', expr), f'{role}: malformed operand')
            function, line = site['location'].rsplit(':', 1)
            query = f"{role}={function}@{site['source_file']}:{line} " + ' '.join(
                f'{key}={expr}' for key, expr in sorted(site['operands'].items()))
            result = archive.run(['perf', 'probe', '--vmlinux', str(absolute(args.debug)),
                                  '--source', str(absolute(args.source)), '--definition', query], SITES)
            # Even successful perf may report missing DWARF locations on stderr.
            require(not re.search(rb'optimized|not found|failed|ambiguous|unavailable',
                                  result.stderr, re.I), f'{role}: unresolved DWARF operands')
            generated[role] = definitions(result.stdout, role, site['operands'])
        except Blocked as e:
            errors.append(f'{role}: {e}')
            error_categories.append(e.category)
    archive.save('definitions.json', encoded(generated))
    candidate = {'version': 1, 'profile_sha256': args.profile_sha256,
                 'image': str(absolute(args.image)), 'debug': str(absolute(args.debug)),
                 'source': str(absolute(args.source)), 'build_id': profile['build_id'],
                 'image_sha256': sha(archive.os.read(args.image)),
                 'debug_sha256': sha(archive.os.read(args.debug)),
                 'disassembly_sha256': sha(disassembly), 'definitions': generated}
    archive.save('resolved.json', encoded(candidate))
    require(not errors, '; '.join(errors), ENV if ENV in error_categories else SITES)
    check_review(profile, candidate)
    archive.status('review-hashes-matched-not-live-qualified')


def check_review(profile, candidate):
    review = profile['review']
    require(review['kind'] == 'human-reviewed-kernel' and review['reviewer'].strip()
            and review['reference'].strip(), 'synthetic/unreviewed recipe cannot ARM')
    require(review['instruction_sha256'] == candidate['disassembly_sha256'],
            'reviewed instruction hash mismatch')
    reviewed_roles(profile)
    require(set(candidate['definitions']) == set(profile['sites']), 'incomplete generated sites')
    for role in profile['sites']:
        defs = candidate['definitions'][role]
        reviewed_operands(profile['sites'][role]['role'], profile['sites'][role]['operands'])
        definitions(('\n'.join(defs) + '\n').encode(), role, profile['sites'][role]['operands'])
        require(sha(encoded(defs)) == review['definition_sha256'][role],
                f'{role}: reviewed generated-definition hash mismatch')


def finish(archive, operation):
    try:
        operation()
        return 0
    except (Blocked, OSError, ValueError, KeyError, TypeError, KeyboardInterrupt,
            CommandInterrupted, ProcessFailure) as e:
        category = e.category if isinstance(e, Blocked) else (OBS if isinstance(e, (OSError, KeyboardInterrupt, CommandInterrupted, ProcessFailure)) else SITES)
        try:
            archive.status(category, str(e))
        except OSError as failure:
            print(f'{OBS}: cannot persist terminal status: {failure}', file=sys.stderr)
            return CODES[OBS]
        print(f'{category}: {e}', file=sys.stderr)
        return CODES[category]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ('image', 'debug', 'source', 'profile', 'profile-sha256', 'output'):
        parser.add_argument('--' + flag, required=True)
    parser.add_argument('--preflight', action='store_true',
                        help='resolve only; never installs probes (also the default)')
    args = parser.parse_args()
    try:
        archive = Archive(args.output)
    except (OSError, Blocked) as e:
        print(f'{OBS}: cannot create exclusive output: {e}', file=sys.stderr)
        return CODES[OBS]
    return finish(archive, lambda: resolve(archive, args))


if __name__ == '__main__':
    sys.exit(main())
