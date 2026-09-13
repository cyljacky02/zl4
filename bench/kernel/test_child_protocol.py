"""The real v1 producer grammar, with parent-observed identity enclosure."""
import copy
import json
import unittest

import attempt
import ledger
from test_ledger import CONTEXT, event, ordered, transaction

NONCE = 'a' * 32
IDENTITY = {'pid': 42, 'tid': 42, 'starttime': 101,
            'exe': {'device': 1, 'inode': 2, 'sha256': 'b' * 64},
            'parent_channel': {'device': 3, 'inode': 4, 'nonce': NONCE},
            'boot_id': 'boot', 'spawn_ns': 0, 'operation_start_ns': 2, 'exit_ns': 1000}


def child_rows():
    rows = []
    def add(kind, detail):
        rows.append({'schema': 'zl4-kernel-selftest', 'version': 1, 'kind': kind,
                     'attempt_nonce': NONCE, 'pid': 42, 'tid': 42,
                     'monotonic_ns': len(rows) + 1, 'live_probe_verified': False, 'detail': detail})
    add('ready', {'pid': 42, 'tid': 42, 'protocol': 'stdin:start\\n', 'ring_created': False})
    add('start', {'pid': 42, 'tid': 42})
    add('begin', {'pid': 42, 'tid': 42, 'cases': 7})
    add('ring_created', {'status': 'success'})
    total = 0
    for uid, lengths in enumerate(attempt.RECIPES, 1):
        length = sum(lengths)
        total += length
        add('sqe', {'user_data': uid, 'opcode': 'SEND_ZC' if uid <= 3 else 'SENDMSG_ZC',
                    'opcode_number': 47 if uid <= 3 else 48, 'len': length if uid <= 3 else 1,
                    'iov_lengths': list(lengths), 'submitted_bytes': length})
        add('submit', {'user_data': uid, 'submitted': 1, 'status': 'success'})
        add('cqe', {'user_data': uid, 'res': length, 'flags': 2, 'is_notification': False, 'has_more': True})
        add('recv', {'user_data': uid, 'result': length, 'offset': 0, 'errno': 0})
        add('verified', {'user_data': uid, 'verified_bytes': length})
        add('cqe', {'user_data': uid, 'res': 0, 'flags': 8, 'is_notification': True, 'has_more': False})
        add('case_result', {'user_data': uid, 'byte_result': length, 'verified_bytes': length,
                            'notification_owed': True, 'notification_observed': True,
                            'resubmissions': 0, 'correctness_passed': True})
    add('summary', {'cases': 7, 'all_obligations_drained': True, 'verified_bytes': total,
                    'correctness_passed': True})
    return rows


def raw(rows):
    return b''.join((json.dumps(r) + '\n').encode() for r in rows)


def correlated_proof():
    parsed = attempt.parse_child(raw(child_rows()), 'child.stdout', IDENTITY, NONCE)
    events, samples = [], []
    for sqe, recipe in zip(parsed[0], parsed[2]):
        uid = sqe['user_data']
        ns = sqe['provenance']['raw_row']['monotonic_ns']
        rows = [event('binding', parent=10, ring=20, opcode=sqe['opcode'], user_data=uid,
                      recipe=recipe['recipe'], initial_balance=0),
                event('imported_length', imported_length=sqe['submitted_bytes'])] + transaction() + [
                event('unaccount', released_pages=7, observed_balance=0, next=None),
                event('retirement', observed_balance=0, next=None)]
        for j, row in enumerate(rows):
            seq = len(events) + 1
            row.update(notif=uid * 100, observed_ns=ns + j, sequence=seq,
                       raw_ref={'source': 'perf.raw', 'record': seq})
            samples.append({'source': 'perf.raw', 'line': seq, 'pid': 42, 'tid': 42,
                            'observed_ns': ns + j, 'cpu': 0})
            events.append(row)
    result = ledger.reconcile(events, CONTEXT)
    correlation = {'identity': copy.deepcopy(IDENTITY), 'raw_samples': samples,
                   'capture_end_ns': 1100, 'attempt_id': CONTEXT['attempt_id'],
                   'profile_sha256': CONTEXT['profile_sha256']}
    return result, parsed, correlation


class ChildProtocolTests(unittest.TestCase):
    def test_reconciliation_requires_explicit_nonce_and_complete_correlation(self):
        result, parsed, correlation = correlated_proof()
        joined = ledger.reconcile_child(result, *parsed, expected_nonce=NONCE, correlation=correlation)
        self.assertEqual(joined['status'], 'child_reconciled', joined['errors'])
        with self.assertRaises(TypeError):
            ledger.reconcile_child(result, *parsed)
        for group in range(3):
            for key, value in (('attempt_nonce', 'c' * 32), ('provenance', {})):
                changed = copy.deepcopy(parsed)
                changed[group][0][key] = value
                joined = ledger.reconcile_child(result, *changed, expected_nonce=NONCE, correlation=correlation)
                self.assertEqual(joined['status'], 'invalid')
        for key, value in (('pid', 43), ('starttime', 102), ('exe', {}), ('parent_channel', {}), ('exit_ns', 3)):
            changed = copy.deepcopy(correlation)
            changed['identity'][key] = value
            joined = ledger.reconcile_child(result, *parsed, expected_nonce=NONCE, correlation=changed)
            self.assertEqual(joined['status'], 'invalid', key)

    def test_complete_short_send_is_gate_failure_not_corrupt_observation(self):
        result, _, correlation = correlated_proof()
        rows = child_rows()
        rows[6]['detail']['res'] = 100
        rows[7]['detail']['result'] = 100
        rows[8]['detail']['verified_bytes'] = 100
        rows[10]['detail'].update(byte_result=100, verified_bytes=100, correctness_passed=False)
        rows[-1]['detail']['correctness_passed'] = False
        rows[-1]['detail']['verified_bytes'] -= 3995
        parsed = attempt.parse_child(raw(rows), 'child.stdout', IDENTITY, NONCE)
        joined = ledger.reconcile_child(result, *parsed, expected_nonce=NONCE, correlation=correlation)
        self.assertEqual(joined['status'], 'child_reconciled', joined['errors'])
        self.assertEqual(joined['operations']['gate_violations'], [1])

    def test_kernel_process_context_and_lifetime_foreign_records_rejected(self):
        result, parsed, correlation = correlated_proof()
        for key, value in (('pid', 43), ('tid', 43), ('observed_ns', 1001)):
            changed = copy.deepcopy(correlation)
            changed['raw_samples'][0][key] = value
            joined = ledger.reconcile_child(result, *parsed, expected_nonce=NONCE, correlation=changed)
            self.assertEqual(joined['status'], 'invalid', key)

    def test_external_release_is_retained_not_fabricated_as_child_execution(self):
        result, parsed, correlation = correlated_proof()
        correlation['raw_samples'][5].update(pid=99, tid=100)
        joined = ledger.reconcile_child(result, *parsed, expected_nonce=NONCE, correlation=correlation)
        self.assertEqual(joined['status'], 'child_reconciled', joined['errors'])
        self.assertEqual(joined['external_release_contexts'][0]['pid'], 99)
        self.assertFalse(joined['every_event_in_child_context'])


    def test_producer_protocol_needs_no_child_claim_of_parent_proc_observations(self):
        rows = child_rows()
        sqes, results, recipes = attempt.parse_child(raw(rows), 'child.stdout', IDENTITY, NONCE)
        self.assertEqual(len(sqes), 7)
        self.assertEqual(sqes[0]['provenance']['raw_row'], rows[4])
        self.assertEqual(sqes[0]['provenance']['identity'], IDENTITY)
        self.assertEqual(sqes[0]['attempt_nonce'], NONCE)
        self.assertEqual(results[0]['attempt_nonce'], NONCE)
        self.assertEqual(recipes[0]['attempt_nonce'], NONCE)

    def test_every_record_requires_child_nonce_pid_tid_and_bounded_lifetime(self):
        for i in range(len(child_rows())):
            for field, value in (('attempt_nonce', 'c' * 32), ('pid', 43), ('tid', 43),
                                 ('monotonic_ns', 1001)):
                rows = child_rows()
                rows[i][field] = value
                with self.subTest(row=i, field=field), self.assertRaises(Exception):
                    attempt.parse_child(raw(rows), 'child.stdout', IDENTITY, NONCE)
        with self.assertRaises((TypeError, Exception)):
            attempt.parse_child(raw(child_rows()), 'child.stdout', IDENTITY)


if __name__ == '__main__':
    unittest.main()
