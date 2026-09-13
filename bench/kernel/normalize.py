#!/usr/bin/env python3
"""Offline perf-script -> ledger adapter, not a site qualification or live runner.

API: normalize(raw_bytes, profile_bytes, expected_profile_sha256, attempt_id,
               source='perf.script') -> JSON-compatible result.
CLI writes exclusively (--output), never overwrites, probes, or installs.

Profile v2 is deliberately NOT resolve.py's v1 capture-only profile. Exact keys:
version, source_mode, source_identity, build_id, image_sha256, sources
([{file, sha256}]), review ({kind, reviewer, reference}), sites. Each sites key
is the actual group:event; its value has kind, definition (one tracefs line),
definition_sha256 (SHA256 of that exact UTF-8 line), source_file, semantics,
operands, fields. operands maps captured names to {type, representation,
semantic}; type is u/s/x8/16/32/64 or string; representation is unsigned,
signed (signed magnitude, including -0xc), twos-complement (hex bit pattern,
negative decimal), or text. Definition fetch types must match declarations.
fields maps ALL non-envelope ledger fields to {operand, semantic}, except
opcode/reason may use {constant, semantic}; opcode/reason may also use
{operand, enum, semantic} (exhaustive observed-value lookup, no default).
next uses {notif, allocation_epoch, null_pointer: 0, semantic}, naming TWO
captured unsigned operands. A null pointer requires a captured zero epoch too.
Epoch, invocation, recipe and user_data must be captured, never synthesized.
Missing capability is an unqualified profile, not invented identity. Enum keys
are str(parsed operand), e.g. decimal "47" even when captured as 0x2f.
Envelope semantics are fixed, not profile expressions: kind is the selected
site role; site is the observed group:event; raw_ref.source/record name the
input file and its one-based physical line; sequence is that same line index
(capture order, NOT a kernel sequence counter); observed_ns and cpu are the
captured header values; attempt_id is the externally supplied attempt binding;
profile_sha256 is the externally pinned digest of exact profile file bytes.

The external expected hash is the trust anchor; review labels, source/image
hashes and build ID are declarations, NOT authentication. Parent must validate
source/image/generated definitions/capture clock/loss/child identity separately.
No qualified sites are supplied. Even consistent output is live_qualified=false.

Text grammar source: Linux v6.17 tools/perf/builtin-script.c,
perf_sample__fprintf_start (pid/tid, CPU and --ns seconds.nanoseconds);
https://github.com/torvalds/linux/blob/v6.17/tools/perf/builtin-script.c
Trace payload follows kernel/trace/trace_kprobe.c print_probe_args: optional
parenthesized probe location followed by name=value operands. Unknown lines,
loss diagnostics, fields and unsupported renderings are errors, never skipped.
"""
import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import sys

import ledger

HASH = re.compile(r'[0-9a-f]{64}')
NAME = r'[A-Za-z_][A-Za-z_0-9]*'
EVENT = re.compile(NAME + ':' + NAME)
HEADER = re.compile(r'\s*(?P<comm>\S(?:.*?\S)?)\s+(?P<pid>[0-9]+)/(?P<tid>[0-9]+)\s+'
                    r'\[(?P<cpu>[0-9]+)\]\s+(?P<sec>[0-9]+)\.(?P<ns>[0-9]{9}):\s+'
                    r'(?P<event>' + NAME + ':' + NAME + r'):\s*(?P<trace>.*)')
TOKEN = re.compile(r'(' + NAME + r')=("(?:[^"\\\r\n]|\\.)*"|[^\s]+)')
ENVELOPE = {'kind', 'raw_ref', 'observed_ns', 'cpu', 'sequence', 'site',
            'profile_sha256', 'attempt_id'}


class Invalid(ValueError):
    pass


def require(ok, message):
    if not ok:
        raise Invalid(message)


def shape(value, keys):
    require(type(value) is dict and set(value) == set(keys), 'unknown/missing fields')


def text(value):
    require(type(value) is str and bool(value.strip()), 'nonempty text required')


def sha(value):
    return hashlib.sha256(value).hexdigest()


def digest(value):
    require(type(value) is str and HASH.fullmatch(value), 'invalid SHA256')


def unique(pairs):
    out = {}
    for key, value in pairs:
        require(key not in out, 'duplicate JSON key: ' + key)
        out[key] = value
    return out


def load(raw):
    return json.loads(raw, object_pairs_hook=unique,
                      parse_constant=lambda value: (_ for _ in ()).throw(Invalid('nonfinite JSON')))


def numeric_type(spec):
    match = re.fullmatch(r'([usx])(8|16|32|64)', spec['type'])
    require(match is not None, 'unsupported operand type')
    return match[1] == 's', int(match[2])


def number(raw, spec):
    signed, bits = numeric_type(spec)
    require(re.fullmatch(r'-?(?:0[xX][0-9a-fA-F]+|[0-9]+)', raw), 'malformed numeric operand')
    negative = raw.startswith('-')
    digits = raw[1:] if negative else raw
    hexa = digits.lower().startswith('0x')
    value = int(digits, 16 if hexa else 10)
    require(not negative or signed, 'negative unsigned operand')
    require(not negative or value != 0, 'negative zero representation')
    if signed and hexa and spec['representation'] == 'twos-complement':
        require(not negative and value < 1 << bits, 'invalid signed hex bit pattern')
        if value >= 1 << (bits - 1):
            value -= 1 << bits
    elif negative:
        value = -value
    low, high = (-(1 << (bits - 1)), (1 << (bits - 1)) - 1) if signed else (0, (1 << bits) - 1)
    require(low <= value <= high, 'operand out of range')
    return value


def validate_profile(raw, expected):
    digest(expected)
    require(sha(raw) == expected, 'external profile SHA256 mismatch')
    profile = load(raw)
    shape(profile, {'version', 'source_mode', 'source_identity', 'build_id',
                    'image_sha256', 'sources', 'review', 'sites'})
    require(type(profile['version']) is int and profile['version'] == 2, 'profile v2 required')
    require(profile['source_mode'] in ('upstream', 'vendor'), 'unknown source mode')
    text(profile['source_identity'])
    require(type(profile['build_id']) is str and re.fullmatch(r'(?:[0-9a-f]{2})+', profile['build_id']),
            'invalid build ID declaration')
    digest(profile['image_sha256'])
    shape(profile['review'], {'kind', 'reviewer', 'reference'})
    require(profile['review']['kind'] == 'human-reviewed-kernel', 'unreviewed profile')
    text(profile['review']['reviewer'])
    text(profile['review']['reference'])
    require(type(profile['sources']) is list and profile['sources'], 'missing source declarations')
    sources = set()
    for item in profile['sources']:
        shape(item, {'file', 'sha256'})
        text(item['file'])
        require(item['file'] not in sources, 'duplicate source')
        sources.add(item['file'])
        digest(item['sha256'])
    require(type(profile['sites']) is dict and profile['sites'], 'missing selected sites')
    for name, site in profile['sites'].items():
        require(EVENT.fullmatch(name), 'invalid selected event name')
        shape(site, {'kind', 'definition', 'definition_sha256', 'source_file',
                     'semantics', 'operands', 'fields'})
        kind = site['kind']
        require(type(kind) is str and kind in ledger.SCHEMAS, 'unknown ledger role')
        text(site['semantics'])
        require(site['source_file'] in sources, 'site source not declared')
        text(site['definition'])
        digest(site['definition_sha256'])
        require(sha(site['definition'].encode()) == site['definition_sha256'], 'definition hash mismatch')
        definition = re.fullmatch(r'[pr]:(' + NAME + '/' + NAME + r')\s+\S+\s+(.+)', site['definition'])
        require(definition and definition[1].replace('/', ':') == name, 'definition event mismatch')
        declared = {}
        for token in definition[2].split():
            m = re.fullmatch('(' + NAME + r')=\S+:([usx](?:8|16|32|64)|string)', token)
            require(m and m[1] not in declared, 'missing/duplicate/unsupported definition operand')
            declared[m[1]] = m[2]
        require(type(site['operands']) is dict and set(site['operands']) == set(declared),
                'definition operands differ')
        for operand, spec in site['operands'].items():
            shape(spec, {'type', 'representation', 'semantic'})
            text(spec['semantic'])
            require(spec['type'] == declared[operand], 'definition operand type mismatch')
            if spec['type'] == 'string':
                require(spec['representation'] == 'text', 'invalid string representation')
            else:
                signed, _ = numeric_type(spec)
                require(spec['representation'] in (('signed', 'twos-complement') if signed else ('unsigned',)),
                        'invalid numeric representation')
        required = (ledger.COMMON | ledger.SCHEMAS[kind]) - ENVELOPE
        shape(site['fields'], required)
        used = set()
        for field, mapping in site['fields'].items():
            require(type(mapping) is dict, 'declarative field mapping required')
            text(mapping.get('semantic'))
            if field == 'next':
                shape(mapping, {'notif', 'allocation_epoch', 'null_pointer', 'semantic'})
                require(type(mapping['null_pointer']) is int and mapping['null_pointer'] == 0,
                        'only reviewed zero null pointer supported')
                names = [mapping['notif'], mapping['allocation_epoch']]
            elif 'constant' in mapping:
                shape(mapping, {'constant', 'semantic'})
                require(field in ('opcode', 'reason'), 'constant identity/accounting value forbidden')
                text(mapping['constant'])
                if field == 'opcode':
                    require(mapping['constant'] in ('SEND_ZC', 'SENDMSG_ZC'), 'invalid opcode')
                continue
            else:
                shape(mapping, {'operand', 'semantic', 'enum'} if 'enum' in mapping else {'operand', 'semantic'})
                names = [mapping['operand']]
                if 'enum' in mapping:
                    require(field in ('opcode', 'reason'), 'identity remapping forbidden')
                    require(type(mapping['enum']) is dict and mapping['enum'], 'empty enum')
                    for key, value in mapping['enum'].items():
                        text(key)
                        text(value)
                        if field == 'opcode':
                            require(value in ('SEND_ZC', 'SENDMSG_ZC'), 'invalid opcode enum')
            for operand in names:
                require(type(operand) is str and operand in site['operands'], 'uncaptured field: ' + field)
                require(operand not in used, 'aliased ledger operand: ' + operand)
                used.add(operand)
                spec = site['operands'][operand]
                if field in ('recipe', 'reason', 'opcode'):
                    require(spec['type'] == 'string' or 'enum' in mapping, 'captured text required')
                elif field == 'rc':
                    require(numeric_type(spec)[0], 'signed rc required')
                else:
                    require(not numeric_type(spec)[0], 'unsigned ledger field required')
        require(used == set(site['operands']), 'unmapped captured operand')
    return profile


def sample(line, observation=None):
    match = HEADER.fullmatch(line)
    require(match is not None, 'malformed perf --ns sample or loss/diagnostic line')
    values = match.groupdict()
    trace = values.pop('trace')
    for key in ('pid', 'tid', 'cpu'):
        values[key] = ledger.uint(int(values[key]))
    values['observed_ns'] = ledger.uint(int(values.pop('sec')) * 1000000000 + int(values.pop('ns')))
    if observation is not None:
        observation.update(values)
        observation['operand_tokens'] = []
    location = None
    if trace.startswith('('):
        end = trace.find(')')
        require(end > 1 and '(' not in trace[1:end], 'malformed probe location')
        location, trace = trace[:end + 1], trace[end + 1:].lstrip()
    operands, pos = {}, 0
    while pos < len(trace):
        token = TOKEN.match(trace, pos)
        require(token is not None, 'malformed operand token')
        if observation is not None:
            observation['operand_tokens'].append({'name': token[1], 'raw_value': token[2]})
        require(token[1] not in operands, 'duplicate operand: ' + token[1])
        operands[token[1]] = token[2]
        pos = token.end()
        require(pos == len(trace) or trace[pos].isspace(), 'operand separator required')
        while pos < len(trace) and trace[pos].isspace():
            pos += 1
    return dict(values, operands=operands, trace_location=location)


def mapped(site, operands):
    require(set(operands) == set(site['operands']), 'missing/unknown captured operands')
    parsed = {}
    for name, raw in operands.items():
        spec = site['operands'][name]
        if spec['type'] == 'string':
            require(raw.startswith('"'), 'quoted captured string required')
            parsed[name] = load(raw)
            text(parsed[name])
        else:
            parsed[name] = number(raw, spec)
    fields = {}
    for field, mapping in site['fields'].items():
        if field == 'next':
            pointer, epoch = parsed[mapping['notif']], parsed[mapping['allocation_epoch']]
            require(pointer != 0 or epoch == 0, 'null pointer with nonzero captured epoch')
            fields[field] = None if pointer == 0 else {'notif': pointer, 'allocation_epoch': epoch}
        elif 'constant' in mapping:
            fields[field] = mapping['constant']
        else:
            value = parsed[mapping['operand']]
            if 'enum' in mapping:
                require(str(value) in mapping['enum'], 'unknown enum operand')
                value = mapping['enum'][str(value)]
            fields[field] = value
    return fields, parsed


def normalize(raw_bytes, profile_bytes, expected_profile_sha256, attempt_id, source='perf.script'):
    """Retain every input line; any parse error blocks reconciliation of the stream."""
    out = {'version': 2, 'status': 'unestablished', 'live_qualified': False,
           'errors': [], 'raw_samples': [], 'events': [], 'ledger': None,
           'attempt_id': attempt_id, 'profile_sha256': expected_profile_sha256,
           'raw_sha256': sha(raw_bytes), 'profile': None, 'ledger_context': None}
    try:
        lines = raw_bytes.decode('utf-8', errors='strict').splitlines()
    except UnicodeError as exc:
        out.update(status='invalid', errors=[str(exc)], raw_hex=raw_bytes.hex())
        return out
    for index, line in enumerate(lines, 1):
        observation = {'source': source, 'line': index, 'raw': line,
                       'profile_sha256': expected_profile_sha256, 'site_mapping': None}
        out['raw_samples'].append(observation)
        try:
            observation.update(sample(line, observation))
        except (ValueError, KeyError, TypeError) as exc:
            observation['error'] = str(exc)
            out['errors'].append(f'{source}:{index}: {exc}')
    try:
        text(attempt_id)
        text(source)
        profile = validate_profile(profile_bytes, expected_profile_sha256)
        out['profile'] = copy.deepcopy(profile)
    except (ValueError, TypeError, KeyError) as exc:
        out['errors'].append('unqualified profile: ' + str(exc))
        return out
    context = {'attempt_id': attempt_id, 'profile_sha256': expected_profile_sha256,
               'sites': {name: site['kind'] for name, site in profile['sites'].items()}}
    out['ledger_context'] = context
    for observation in out['raw_samples']:
        index = observation['line']
        if observation.get('event') in profile['sites']:
            observation['site_mapping'] = copy.deepcopy(profile['sites'][observation['event']])
        if 'error' in observation:
            # An explicit earlier parser failure blocks the whole stream below.
            continue
        try:
            parsed = observation
            require(parsed['event'] in profile['sites'], 'unselected event')
            site = profile['sites'][parsed['event']]
            fields, values = mapped(site, parsed['operands'])
            observation['parsed_operands'] = values
            out['events'].append(dict(fields, kind=site['kind'], raw_ref={'source': source, 'record': index},
                                      observed_ns=parsed['observed_ns'], cpu=parsed['cpu'], sequence=index,
                                      site=parsed['event'], profile_sha256=expected_profile_sha256,
                                      attempt_id=attempt_id))
        except (ValueError, KeyError, TypeError) as exc:
            observation['error'] = str(exc)
            out['errors'].append(f'{source}:{index}: {exc}')
    if out['errors']:
        out['status'] = 'invalid'
    else:
        out['ledger'] = ledger.reconcile(out['events'], context)
        out['status'] = out['ledger']['status']
    return out


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('perf-script', 'profile', 'expected-profile-sha256', 'attempt', 'output'):
        parser.add_argument('--' + name, required=True)
    args = parser.parse_args(argv)
    result = normalize(Path(args.perf_script).read_bytes(), Path(args.profile).read_bytes(),
                       args.expected_profile_sha256, args.attempt, str(Path(args.perf_script).resolve()))
    with open(args.output, 'x', encoding='utf-8', newline='\n') as output:
        json.dump(result, output, sort_keys=True, indent=2, allow_nan=False)
        output.write('\n')
        output.flush()
        os.fsync(output.fileno())
    return 0 if result['status'] == 'ledger_consistent' else 2


if __name__ == '__main__':
    sys.exit(main())
