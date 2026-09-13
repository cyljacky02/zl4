"""Offline, local normalized-observation grammar; NOT A7 or a perf adapter.

Input order is authoritative. Each event has COMMON plus exactly SCHEMAS[kind].
`site` is bound by context.sites (site -> kind); hashes are lowercase SHA256.
Raw references are {source, record}, where record is an observed u64 index.
Pointers/epochs/parent/ring/user_data are u64. Binding observes initial zero.
An invocation orders entry -> account_outcome -> commit on success: outcome
is the inner __io_account_mem return, with notification balance still unchanged;
commit observes the subsequent nd->account_pages increment and closes it.
An -ENOMEM outcome closes without charge, rollback, or accumulation. Successful
outcomes remain pending until commit. Releases are COMPLETED positive unaccount
observations, never entry probes or CQEs. Zero retirement instead requires an
explicit unaccount_skipped observation of the nd->account_pages == 0 branch,
after completed refusals or an explicit no_charge/bypass observation. Binding
zero alone is not accounting evidence. Both release branches precede retirement
and carry observed_balance and next; skipped has no released_pages field.
`next` is null or an exact
{notif, allocation_epoch} identity. No sorting, page-size arithmetic, live
qualification, profile loading, subprocesses, or implicit no-charge paths.
"""
import copy
import re

U64 = (1 << 64) - 1
COMMON = {'kind', 'raw_ref', 'observed_ns', 'cpu', 'sequence', 'site',
          'profile_sha256', 'attempt_id', 'notif', 'allocation_epoch'}
SCHEMAS = {
    'binding': {'parent', 'ring', 'opcode', 'user_data', 'recipe', 'initial_balance'},
    'imported_length': {'imported_length'},
    'account_entry': {'invocation', 'requested_pages', 'balance_before'},
    'commit': {'invocation', 'accumulated_pages'},
    'account_outcome': {'invocation', 'rc', 'observed_balance'},
    'no_charge': {'observed_balance', 'reason'},
    'bypass': {'observed_balance', 'reason'},
    'unaccount': {'released_pages', 'observed_balance', 'next'},
    'unaccount_skipped': {'observed_balance', 'next'},
    'retirement': {'observed_balance', 'next'},
}


class Invalid(ValueError):
    pass


def require(condition, reason):
    if not condition:
        raise Invalid(reason)


def uint(value):
    require(type(value) is int and 0 <= value <= U64, 'expected u64')
    return value


def text(value):
    require(type(value) is str and bool(value.strip()), 'expected nonempty string')
    return value


def shape(value, keys):
    require(type(value) is dict and set(value) == set(keys), 'unknown/missing fields')


def raw(value):
    shape(value, {'source', 'record'})
    text(value['source'])
    uint(value['record'])
    return value['source'], value['record']


def identity(event):
    return uint(event['notif']), uint(event['allocation_epoch'])


def reconcile(events, context):
    """Return JSON-compatible accounting plus all unchanged input observations.

    On malformed input stop at the first defect, retaining the full input and
    the last trustworthy prefix balances. Unprocessed events are unresolved,
    not silently discarded. Empty/incomplete/ambiguous evidence cannot pass.
    """
    result = {'status': 'unestablished', 'live_qualified': False,
              'reconciliation_complete': False, 'errors': [],
              'events': copy.deepcopy(events), 'context': copy.deepcopy(context)}
    nodes, pointers, clocks, refs, links = {}, {}, {}, set(), {}
    charged = released = refused = refusal_pages = processed = 0
    ambiguous = False
    try:
        shape(context, {'attempt_id', 'profile_sha256', 'sites'})
        text(context['attempt_id'])
        require(type(context['profile_sha256']) is str and
                re.fullmatch('[0-9a-f]{64}', context['profile_sha256']), 'invalid hash')
        require(type(context['sites']) is dict and context['sites'], 'missing sites')
        for site, kind in context['sites'].items():
            text(site)
            require(type(kind) is str and kind in SCHEMAS, 'unknown site role')
        require(type(events) is list, 'events must be finite list')
        for index, event in enumerate(events):
            require(type(event) is dict and type(event.get('kind')) is str and
                    event['kind'] in SCHEMAS, 'unknown event')
            kind = event['kind']
            shape(event, COMMON | SCHEMAS[kind])
            reference = raw(event['raw_ref'])
            require(reference not in refs, 'duplicate raw event')
            require(event['attempt_id'] == context['attempt_id'] and
                    event['profile_sha256'] == context['profile_sha256'], 'foreign context')
            require(type(event['site']) is str and
                    context['sites'].get(event['site']) == kind, 'foreign site')
            cpu, seq, ns = (uint(event[k]) for k in ('cpu', 'sequence', 'observed_ns'))
            if cpu in clocks:
                prior_seq, prior_ns = clocks[cpu]
                require(seq > prior_seq and ns >= prior_ns, 'perCPU regression/duplicate')
            key = identity(event)
            node = nodes.get(key)
            if node:
                prior_ns, prior_cpu = node['last_clock']
                require(ns >= prior_ns, 'notification time regression')
                if ns == prior_ns and cpu != prior_cpu:
                    ambiguous = True
                    raise Invalid('ambiguous crossCPU causal timestamp')
            if kind == 'binding':
                require(node is None, 'duplicate binding')
                previous = pointers.get(key[0])
                require(previous is None or nodes[previous]['retired'], 'live pointer reuse')
                if previous is not None:
                    prior_ns, prior_cpu = nodes[previous]['last_clock']
                    require(ns >= prior_ns, 'pointer reuse time regression')
                    if ns == prior_ns and cpu != prior_cpu:
                        ambiguous = True
                        raise Invalid('ambiguous crossCPU pointer reuse')
                require(uint(event['initial_balance']) == 0, 'initial balance not observed zero')
                for field in ('parent', 'ring', 'user_data'):
                    uint(event[field])
                require(event['opcode'] in ('SEND_ZC', 'SENDMSG_ZC'), 'foreign opcode')
                text(event['recipe'])
                node = {'identity': {'notif': key[0], 'allocation_epoch': key[1]},
                        'binding': copy.deepcopy(event), 'balance': 0, 'imported_length': None,
                        'transaction': None, 'invocations': [], 'retired': False,
                        'no_charge_observation': None, 'unaccounted': False,
                        'unaccount_skipped': False, 'successful_charge': False,
                        'event_indices': [], 'last_clock': (ns, cpu)}
                nodes[key] = node
                pointers[key[0]] = key
            else:
                require(node is not None and not node['retired'], 'unknown/retired notification')
                tx = node['transaction']
                if kind == 'imported_length':
                    require(node['imported_length'] is None and not node['invocations'] and
                            node['no_charge_observation'] is None, 'duplicate/reordered import')
                    node['imported_length'] = uint(event['imported_length'])
                elif kind == 'account_entry':
                    invocation = uint(event['invocation'])
                    requested = uint(event['requested_pages'])
                    require(node['imported_length'] is not None and tx is None and
                            not node['unaccounted'] and not node['unaccount_skipped'] and
                            node['no_charge_observation'] is None,
                            'entry out of order')
                    require(invocation not in node['invocations'], 'duplicate invocation')
                    require(uint(event['balance_before']) == node['balance'], 'entry balance mismatch')
                    node['invocations'].append(invocation)
                    node['transaction'] = {'invocation': invocation, 'requested_pages': requested,
                                           'before': node['balance'], 'returned_success': False}
                elif kind in ('commit', 'account_outcome'):
                    require(tx is not None and uint(event['invocation']) == tx['invocation'],
                            'unmatched invocation')
                    if kind == 'commit':
                        after = uint(event['accumulated_pages'])
                        require(tx['returned_success'], 'commit before successful outcome')
                        require(after >= tx['before'] and
                                after - tx['before'] == tx['requested_pages'], 'commit delta mismatch')
                        total = uint(charged + after - tx['before'])
                        node['balance'] = after
                        node['successful_charge'] |= after > tx['before']
                        node['transaction'] = None
                        charged = total
                    else:
                        rc = event['rc']
                        require(not tx['returned_success'], 'duplicate outcome')
                        require(type(rc) is int and rc in (0, -12), 'invalid signed errno')
                        require(uint(event['observed_balance']) == tx['before'] == node['balance'],
                                'outcome balance mismatch')
                        if rc == 0:
                            tx['returned_success'] = True
                        else:
                            refused = uint(refused + 1)
                            refusal_pages = uint(refusal_pages + tx['requested_pages'])
                            node['transaction'] = None
                elif kind in ('no_charge', 'bypass'):
                    require(node['imported_length'] is not None and not node['invocations'] and
                            node['no_charge_observation'] is None and not node['unaccounted'] and
                            not node['unaccount_skipped'] and not node['successful_charge'],
                            'contradictory/duplicate no-charge')
                    require(uint(event['observed_balance']) == node['balance'] == 0, 'no-charge balance')
                    text(event['reason'])
                    node['no_charge_observation'] = index
                else:
                    require(tx is None and node['imported_length'] is not None, 'outstanding transaction/import')
                    after = uint(event['observed_balance'])
                    next_key = None
                    if event['next'] is not None:
                        shape(event['next'], {'notif', 'allocation_epoch'})
                        next_key = identity(event['next'])
                        require(next_key != key, 'linked cycle')
                    require(key not in links or links[key] == next_key, 'changed linked identity')
                    cursor, seen = next_key, {key}
                    while cursor is not None:
                        require(cursor not in seen, 'linked cycle')
                        seen.add(cursor)
                        cursor = links.get(cursor)
                    if kind == 'unaccount':
                        pages = uint(event['released_pages'])
                        require(not node['unaccounted'] and not node['unaccount_skipped'] and
                                pages > 0 and pages == node['balance'] and after == 0,
                                'unmatched/duplicate release')
                        require(bool(node['invocations']) or node['no_charge_observation'] is not None,
                                'release without accounting observation')
                        total = uint(released + pages)
                        node['balance'] = after
                        node['unaccounted'] = True
                        released = total
                    elif kind == 'unaccount_skipped':
                        require(not node['unaccounted'] and not node['unaccount_skipped'] and
                                not node['successful_charge'] and after == node['balance'] == 0,
                                'contradictory/duplicate skipped unaccount')
                        require(bool(node['invocations']) or node['no_charge_observation'] is not None,
                                'skipped unaccount without accounting observation')
                        node['unaccount_skipped'] = True
                    else:
                        require(after == node['balance'] == 0 and
                                (node['unaccounted'] or node['unaccount_skipped']),
                                'retirement without observed release/skipped branch')
                        node['retired'] = True
                    links[key] = next_key
            node['last_clock'] = (ns, cpu)
            node['event_indices'].append(index)
            clocks[cpu] = (seq, ns)
            refs.add(reference)
            processed += 1
        for target in links.values():
            require(target is None or target in nodes, 'missing linked node')
    except (Invalid, TypeError, KeyError) as exc:
        result['errors'].append(str(exc))
    live = [n for n in nodes.values() if not n['retired']]
    result.update(processed_events=processed, unprocessed_events=len(events) - processed
                  if type(events) is list else None, notifications=list(nodes.values()),
                  charged_pages=charged, released_pages=released, refusal_count=refused,
                  refusal_pages=refusal_pages, live_pages=sum(n['balance'] for n in live),
                  live_notifications=len(live), outstanding_transactions=sum(
                      n['transaction'] is not None for n in nodes.values()))
    complete = bool(nodes) and not live and not result['errors']
    result['reconciliation_complete'] = complete
    result['status'] = ('ledger_consistent' if complete else 'unestablished'
                        if ambiguous or not result['errors'] else 'invalid')
    return result


def reconcile_child(ledger, sqes, results, recipes, *, expected_nonce, correlation):
    """Deterministic parent/child/event correlation, NOT source authentication.

    The kernel never emits a nonce or process start time here. Its process-context
    samples join a parent-observed process incarnation within its bounded lifetime.
    Final release/retirement can execute elsewhere: retain their actual PID/TID,
    join only through the already-bound notification+allocation epoch, and bound
    them by the captured post-child tail. Never invent child PID attribution.
    """
    out = {'status': 'invalid', 'live_qualified': False, 'errors': [],
           'correlation': copy.deepcopy(correlation), 'expected_nonce': expected_nonce,
           'external_release_contexts': [], 'every_event_in_child_context': True}
    try:
        require(type(expected_nonce) is str and re.fullmatch('[0-9a-f]{32}', expected_nonce),
                'explicit expected nonce required')
        ident = correlation['identity']
        for key in ('pid', 'tid', 'starttime'):
            require(uint(ident[key]) > 0, 'invalid process incarnation')
        require(ident['pid'] == ident['tid'], 'fixture creator must be child main thread')
        text(ident['boot_id'])
        shape(ident['exe'], {'device', 'inode', 'sha256'})
        uint(ident['exe']['device']); uint(ident['exe']['inode'])
        require(re.fullmatch('[0-9a-f]{64}', ident['exe']['sha256']), 'invalid binary identity')
        require(ident['parent_channel']['nonce'] == expected_nonce, 'foreign parent channel')
        uint(ident['parent_channel']['device']); uint(ident['parent_channel']['inode'])
        require(uint(ident['spawn_ns']) <= uint(ident['operation_start_ns']) <=
                uint(ident['exit_ns']) <= uint(correlation['capture_end_ns']), 'invalid lifetime')
        for key in ('attempt_id', 'profile_sha256'):
            require(correlation[key] == ledger['context'][key], 'foreign kernel context')
        # Do not trust precomputed notification nodes in lieu of their events.
        require(reconcile(ledger['events'], ledger['context']) == ledger, 'ledger derivation mismatch')
        stripped = []
        for group_index, group in enumerate((sqes, results, recipes)):
            clean = []
            for row in group:
                require(row['attempt_nonce'] == expected_nonce, 'foreign operation nonce')
                p = row['provenance']
                require(p['identity'] == ident, 'foreign operation process/starttime/binary/channel/lifetime')
                raw_row = p['raw_row']
                require(raw_row['attempt_nonce'] == expected_nonce and
                        raw_row['pid'] == ident['pid'] and raw_row['tid'] == ident['tid'],
                        'foreign raw child operation')
                require(ident['operation_start_ns'] <= uint(raw_row['monotonic_ns']) <= ident['exit_ns'],
                        'operation outside verified child lifetime')
                require(raw_row['kind'] == ('case_result' if group_index == 1 else 'sqe'),
                        'operation provenance kind mismatch')
                d = raw_row['detail']
                canonical = {k: v for k, v in row.items() if k not in ('attempt_nonce', 'provenance')}
                for key, value in canonical.items():
                    if key not in ('raw_ref', 'recipe'):
                        require(d[key] == value, 'operation differs from retained raw field')
                if group_index == 2:
                    require(row['recipe'] == d['opcode'] + ':' + ','.join(map(str, d['iov_lengths'])),
                            'recipe differs from raw SQE')
                clean.append(canonical)
            stripped.append(clean)
        algebra = reconcile_operations(ledger, *stripped)
        require(algebra['status'] == 'operations_consistent', '; '.join(algebra['errors']))
        samples = {}
        for sample in correlation['raw_samples']:
            ref = (sample['source'], sample['line'])
            require(ref not in samples, 'duplicate kernel raw sample')
            samples[ref] = sample
        require(len(samples) == len(ledger['events']), 'unaccounted raw sample')
        bindings = {identity(n['binding']): n['binding'] for n in ledger['notifications']}
        operations = {s['user_data']: s for s in sqes}
        completed = {r['user_data']: r for r in results}
        release_kinds = {'unaccount', 'unaccount_skipped', 'retirement'}
        for e in ledger['events']:
            s = samples[raw(e['raw_ref'])]
            require(s['observed_ns'] == e['observed_ns'] and s['cpu'] == e['cpu'],
                    'kernel raw clock/cpu mismatch')
            uid = bindings[identity(e)]['user_data']
            begin = operations[uid]['provenance']['raw_row']['monotonic_ns']
            end = completed[uid]['provenance']['raw_row']['monotonic_ns']
            external = s['pid'] != ident['pid'] or s['tid'] != ident['tid']
            if e['kind'] in release_kinds:
                require(begin <= e['observed_ns'] <= correlation['capture_end_ns'],
                        'release outside bounded notification capture lifetime')
                if external or e['observed_ns'] > ident['exit_ns']:
                    out['external_release_contexts'].append(copy.deepcopy(s))
                    out['every_event_in_child_context'] = False
            else:
                require(not external and ident['operation_start_ns'] <= begin <=
                        e['observed_ns'] <= end <= ident['exit_ns'],
                        'kernel event outside child operation identity/lifetime')
        out.update(status='child_reconciled', child_binding='parent-channel-process-lifetime-correlation',
                   operations=algebra, sqes=copy.deepcopy(sqes), results=copy.deepcopy(results),
                   recipes=copy.deepcopy(recipes))
    except (Invalid, KeyError, TypeError, ValueError) as exc:
        out['errors'].append(str(exc))
    return out


def reconcile_operations(ledger, sqes, results, recipes):
    """Join supplied parsed child proof, never mutate/release ledger balances.

    Local SQE schema: raw_ref, user_data, opcode, len (SQE metadata only),
    submitted_bytes, iov_lengths. Result schema: raw_ref, user_data,
    byte_result, verified_bytes, correctness_passed, notification_owed,
    notification_observed, resubmissions. Recipes: recipe, user_data, opcode,
    iov_lengths. The caller parses/archives the child transport separately.
    """
    out = {'status': 'invalid', 'live_qualified': False, 'errors': [], 'gate_violations': [],
           'sqes': copy.deepcopy(sqes), 'results': copy.deepcopy(results),
           'recipes': copy.deepcopy(recipes), 'ledger': copy.deepcopy(ledger)}
    try:
        require(ledger['reconciliation_complete'] and ledger['status'] == 'ledger_consistent',
                'ledger incomplete')
        require(all(type(v) is list for v in (sqes, results, recipes)), 'finite child lists required')
        maps = []
        refs = set()
        for rows, keys in ((recipes, {'recipe', 'user_data', 'opcode', 'iov_lengths'}),
                           (sqes, {'raw_ref', 'user_data', 'opcode', 'len', 'submitted_bytes', 'iov_lengths'}),
                           (results, {'raw_ref', 'user_data', 'byte_result', 'verified_bytes',
                                      'correctness_passed', 'notification_owed',
                                      'notification_observed', 'resubmissions'})):
            mapping = {}
            for row in rows:
                require(set(row) == keys, 'unknown/missing child fields')
                uid = uint(row['user_data'])
                require(uid not in mapping, 'duplicate child identity')
                if 'raw_ref' in keys:
                    ref = raw(row['raw_ref'])
                    require(ref not in refs, 'duplicate child raw reference')
                    refs.add(ref)
                mapping[uid] = row
            maps.append(mapping)
        recipe_map, sqe_map, result_map = maps
        bindings = {}
        for node in ledger['notifications']:
            uid = node['binding']['user_data']
            require(uid not in bindings, 'ambiguous child binding')
            bindings[uid] = node
        require(bool(bindings) and set(bindings) == set(recipe_map) == set(sqe_map) == set(result_map),
                'missing/foreign child identity')
        for uid, node in bindings.items():
            recipe, sqe, result = recipe_map[uid], sqe_map[uid], result_map[uid]
            require(recipe['opcode'] in ('SEND_ZC', 'SENDMSG_ZC') and
                    recipe['opcode'] == sqe['opcode'] == node['binding']['opcode'] and
                    text(recipe['recipe']) == node['binding']['recipe'], 'child recipe/opcode mismatch')
            lengths = recipe['iov_lengths']
            require(type(lengths) is list and lengths and type(sqe['iov_lengths']) is list,
                    'missing iov lengths')
            total = 0
            for length in lengths:
                total = uint(total + uint(length))
            for length in sqe['iov_lengths']:
                uint(length)
            require(lengths == sqe['iov_lengths'], 'iov recipe mismatch')
            uint(sqe['len'])  # SENDMSG len is not imported or submitted bytes.
            require(uint(sqe['submitted_bytes']) == node['imported_length'] == total,
                    'imported/submitted recipe mismatch')
            if recipe['opcode'] == 'SEND_ZC':
                require(len(lengths) == 1 and sqe['len'] == total, 'SEND_ZC length mismatch')
            require(type(result['byte_result']) is int and -4095 <= result['byte_result'] <= (1 << 31)-1,
                    'invalid child signed result')
            require(all(type(result[k]) is bool for k in ('correctness_passed', 'notification_owed',
                                                          'notification_observed')), 'invalid child boolean')
            require(result['correctness_passed'] == (result['byte_result'] == total) and
                    result['byte_result'] <= total and
                    uint(result['verified_bytes']) == max(0, result['byte_result']) and
                    uint(result['resubmissions']) == 0 and
                    result['notification_owed'] == result['notification_observed'], 'child correctness incomplete')
            if not result['correctness_passed']:
                out['gate_violations'].append(uid)
        out['status'] = 'operations_consistent'
        out['child_binding'] = 'unbound-algebra-only'
    except (Invalid, KeyError, TypeError) as exc:
        out['errors'].append(str(exc))
    return out
