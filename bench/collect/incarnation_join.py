"""Join predeclared proxy incarnations; never rewrite arming or infer gap health.

This is an offline acquisition adapter, not typed A7 admission. Source hashes,
external lifetimes, archive interpretation and logical ownership are independent
checks. A registration or final receipt alone satisfies none of the others.
"""
from dataclasses import dataclass
from pathlib import Path

from acquisition_evidence import final_checkpoint, archived_startup
from actor_health import CoverageDomain, ProducerBinding, decode_proxy_archive
from incarnations import read_bound_ledger, validate_component
from intervals import resolve_incarnation_coverage


@dataclass
class ProxyIncarnationJoin:
    coverage: object
    health: list
    live: list
    creator_sources: list


def _old_exit(state, declaration):
    """An external absence upper bound, not an exact kernel death timestamp."""
    context = state['report_context']
    observed = None if context is None else context.get('authority_observation')
    if observed is None or observed.get('old_exit_observed_ns') is None:
        return None
    at = observed['old_exit_observed_ns']
    envelope = declaration['envelope']
    if (observed.get('old_pid') != declaration['predecessor']['pid'] or
            type(at) is not int or type(observed.get('origin_ns')) is not int or
            not envelope['start_ns'] <= observed['origin_ns'] <= at <= state['observed_ns']['observed'] < envelope['deadline_ns']):
        raise ValueError('foreign or inconsistent old-process exit observation')
    return at


def join_proxy_incarnations(output, plan, declaration, original_witness, original_run_id,
                            lifetimes, transport_ok, *, original_creator=None):
    """Bind every actual stream to its own identity and external applicability.

    plan is the unchanged armed join plan. declaration is retained before arming,
    not loaded from the ledger being checked. The returned coverage carries all
    unknown and ambiguous intervals; callers must pass it to the complete join.
    Current late inventory records establish no earlier replacement ownership.
    """
    output = Path(output)
    state = read_bound_ledger(output / 'incarnation-ledger.jsonl', declaration)
    predecessor, replacement = declaration['predecessor'], declaration['replacement']
    matches = [c for c in plan['components'] if c['component_id'] == predecessor['actor_id']]
    if len(matches) != 1 or matches[0]['component'] != 'proxy':
        raise ValueError('incarnation has no predeclared proxy component')
    component = matches[0]
    original = [a for a in plan['assignments'] if a['thread_id'] in component['threads']]
    if (not original or any(a['actor_id'] != predecessor['actor_id'] or
                           a['identity']['tgid'] != predecessor['pid'] for a in original) or
            bytes(original_run_id).hex() != predecessor['run_id']):
        raise ValueError('original incarnation differs from arming')
    validate_component(replacement['component'], component['component_id'], original[0]['cpus'])
    candidates = [dict(actor_id=predecessor['actor_id'], component_id=component['component_id'],
                       assignments=original, not_before_ns=plan['begin_ns'],
                       source_refs=[{'file': 'join-plan.json', 'line': 1}])]
    exit_ns = _old_exit(state, declaration)
    if exit_ns is not None:
        candidates[0]['not_after_ns'] = exit_ns
        candidates[0]['source_refs'].append(state['observed']['report'])
    streams = [(candidates[0], original_witness, original_run_id)]
    registration = state['registered']
    if registration is not None:
        observed = state['observed']
        identities = observed['identities'] if observed is not None else [registration['identity']]
        assignments = [dict(thread_id=replacement['actor_id'] + ':' + str(identity['tid']),
                            actor_id=replacement['actor_id'], component_id=component['component_id'],
                            identity=identity, cpus=list(replacement['component']['cpus']),
                            role='proxy', wire_id=None) for identity in identities]
        candidate = dict(actor_id=replacement['actor_id'], component_id=component['component_id'],
                         assignments=assignments, not_before_ns=state['observed_ns']['registered'],
                         binding_established=observed is not None,
                         source_refs=[{'file': 'incarnation-ledger.jsonl', 'line': 2}])
        if observed is not None:
            candidate['established_ns'] = state['observed_ns']['observed']
            candidate['source_refs'].append(observed['report'])
        candidates.append(candidate)
        witness = state['final_witness']
        run_id = list(bytes.fromhex(observed['proof']['run_id'])) if observed is not None else None
        streams.append((candidate, witness, run_id))
    coverage = resolve_incarnation_coverage(plan, candidates, lifetimes, transport_ok)
    domain = CoverageDomain(plan['begin_ns'], plan['end_ns'])
    health, live, creator_sources = [], [], []
    for candidate, witness, run_id in streams:
        actor_id = candidate['actor_id']
        # Only the armed original reaches here without the key:
        # resolve_incarnation_coverage above already refuses a replacement that
        # omits its binding provenance, so this default cannot admit one.
        if witness is None or not candidate.get('binding_established', True):
            live.append(dict(kind='live-journal-incomplete', actor_id=actor_id,
                             reason=('incarnation final witness missing' if witness is None
                                     else 'incarnation startup binding missing; archive not admitted'),
                             source_refs=candidate['source_refs']))
            continue
        checkpoint = final_checkpoint(witness)
        metadata = witness['metadata']
        if (witness['name'] != actor_id or
                any(witness['scope_receipt'][key] != value for key, value in declaration['envelope'].items()) or
                metadata['pid'] != candidate['assignments'][0]['identity']['tgid'] or
                (run_id is not None and checkpoint.stream.run_id != bytes(run_id))):
            raise ValueError('incarnation final receipt binding mismatch')
        live.append(dict(kind='live-journal-history', complete=True, actor_id=actor_id,
                         component_id=component['component_id'], final_prefix=witness,
                         stream=checkpoint.stream.wire(), kernel_reference_release='not-derived',
                         source_refs=[witness['checkpoint']]))
        producers = [a for a in candidate['assignments'] if
                     (a['identity']['tgid'], a['identity']['tid']) == (metadata['pid'], metadata['tid'])]
        if len(producers) != 1:
            raise ValueError('incarnation archive producer is not uniquely rostered')
        binding = ProducerBinding(component['component_id'], 'proxy', actor_id,
                                  component['health']['deadline_ns'], producers[0],
                                  component['health']['period_ns'])
        extents = [CoverageDomain(span['begin_ns'], span['end_ns'])
                   for span in coverage.incarnation_domains[actor_id]]
        health.extend(decode_proxy_archive(witness['archive_directory'], checkpoint, binding,
            run_id, 0, lifetimes, domain, source_flags=witness['source_flags'], applicable_domains=extents))
        observation = (original_creator if actor_id == predecessor['actor_id'] else
                       (state['report_context'] or {}).get('creator_observation'))
        if observation is not None:
            creator_sources.append(dict(actor_id=actor_id, stream=checkpoint.stream.wire(),
                startup_rows=archived_startup(witness), creator_observation=observation,
                source_refs=[witness['checkpoint'], *candidate['source_refs']]))
    return ProxyIncarnationJoin(coverage, health, live, creator_sources)
