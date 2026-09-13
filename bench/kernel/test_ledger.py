"""Synthetic observations only: no probe, child, or Linux execution."""
import copy
import json
import unittest

from ledger import COMMON, SCHEMAS, U64, reconcile, reconcile_operations as reconcile_child


CONTEXT = {'attempt_id': 'attempt-1', 'profile_sha256': 'a' * 64,
           'sites': {kind: kind for kind in SCHEMAS}}


def event(kind, **fields):
    return dict(kind=kind, raw_ref={'source': 'perf.raw', 'record': 0},
                observed_ns=0, cpu=0, sequence=0, site=kind,
                profile_sha256='a' * 64, attempt_id='attempt-1',
                notif=100, allocation_epoch=1, **fields)


def ordered(events):
    events = copy.deepcopy(events)
    for i, row in enumerate(events, 1):
        row.update(observed_ns=i * 10, sequence=i,
                   raw_ref={'source': 'perf.raw', 'record': i})
    return events


def binding():
    return event('binding', parent=10, ring=20, opcode='SENDMSG_ZC',
                 user_data=1, recipe='unequal-iov', initial_balance=0)


def transaction(invocation=1, before=0, pages=7, rc=0):
    rows = [event('account_entry', invocation=invocation,
                  requested_pages=pages, balance_before=before)]
    rows.append(event('account_outcome', invocation=invocation, rc=rc,
                      observed_balance=before))
    if rc == 0:
        rows.append(event('commit', invocation=invocation, accumulated_pages=before + pages))
    return rows


def full():
    return ordered([binding(), event('imported_length', imported_length=4095)] +
                   transaction() + [event('unaccount', released_pages=7,
                                         observed_balance=0, next=None),
                                    event('retirement', observed_balance=0, next=None)])


class LedgerTests(unittest.TestCase):
    def good(self, rows):
        result = reconcile(rows, CONTEXT)
        self.assertEqual(result['errors'], [])
        self.assertEqual(result['status'], 'ledger_consistent')
        self.assertTrue(result['reconciliation_complete'])
        self.assertFalse(result['live_qualified'])
        self.assertEqual(result['live_pages'], 0)
        self.assertEqual(result['events'], rows)
        json.dumps(result, allow_nan=False)
        return result

    def bad(self, rows, status=None):
        result = reconcile(rows, CONTEXT)
        self.assertFalse(result['reconciliation_complete'])
        self.assertFalse(result['live_qualified'])
        self.assertNotEqual(result['status'], 'ledger_consistent')
        self.assertEqual(result['events'], rows)
        if status:
            self.assertEqual(result['status'], status)
        return result

    def test_full_and_no_pages_from_bytes(self):
        result = self.good(full())
        self.assertEqual(result['charged_pages'], 7)
        self.assertEqual(result['released_pages'], 7)
        rows = full()
        rows[1]['imported_length'] = U64
        self.assertEqual(self.good(rows)['charged_pages'], 7)

    def test_retry_accumulation_and_refusal(self):
        rows = ordered([binding(), event('imported_length', imported_length=4095)] +
                       transaction() + transaction(2, 7, 11, -12) +
                       transaction(3, 7, 5) +
                       [event('unaccount', released_pages=12, observed_balance=0, next=None),
                        event('retirement', observed_balance=0, next=None)])
        result = self.good(rows)
        self.assertEqual((result['charged_pages'], result['refusal_count'], result['refusal_pages']),
                         (12, 1, 11))
        self.assertEqual(result['notifications'][0]['invocations'], [1, 2, 3])

    def test_refusal_only_needs_observed_skipped_branch(self):
        rows = ordered([binding(), event('imported_length', imported_length=1)] +
                       transaction(rc=-12) +
                       [event('unaccount_skipped', observed_balance=0, next=None),
                        event('retirement', observed_balance=0, next=None)])
        result = self.good(rows)
        self.assertEqual(result['refusal_pages'], 7)
        self.assertEqual((result['charged_pages'], result['released_pages']), (0, 0))
        self.assertTrue(result['notifications'][0]['unaccount_skipped'])
        self.assertFalse(result['notifications'][0]['unaccounted'])
        for i in range(len(rows)):
            self.bad(ordered(rows[:i] + rows[i+1:]))
            self.bad(ordered(rows[:i] + [rows[i]] + rows[i:]))
        for i in range(len(rows) - 1):
            swapped = copy.deepcopy(rows)
            swapped[i], swapped[i+1] = swapped[i+1], swapped[i]
            self.bad(ordered(swapped))
        self.bad(ordered(rows[:-2] + [event('unaccount', released_pages=0,
                                          observed_balance=0, next=None)] + rows[-1:]))
        for field in rows[-2]:
            missing = copy.deepcopy(rows)
            del missing[-2][field]
            self.bad(missing, 'invalid')
        changed = copy.deepcopy(rows)
        changed[-1]['next'] = {'notif': 200, 'allocation_epoch': 1}
        self.bad(changed, 'invalid')

    def test_successful_return_requires_commit_before_retry_or_release(self):
        prefix = full()[:4]  # entry -> inner helper success, no mutation yet
        for suffix in ([full()[3]], [full()[5]], [full()[6]],
                       [event('unaccount_skipped', observed_balance=0, next=None)],
                       transaction(2),
                       [event('bypass', observed_balance=0, reason='forged')]):
            result = self.bad(ordered(prefix + suffix), 'invalid')
            self.assertEqual(result['outstanding_transactions'], 1)
            self.assertEqual(result['charged_pages'], 0)
        result = self.bad(ordered(full()[:3] + [full()[4]]), 'invalid')
        self.assertEqual(result['charged_pages'], 0)

    def test_refusal_after_success_does_not_cancel_release_debt(self):
        prefix = full()[:5] + transaction(2, 7, 11, -12)
        result = self.bad(ordered(prefix), 'unestablished')
        self.assertEqual((result['live_pages'], result['refusal_count']), (7, 1))
        self.assertEqual(result['outstanding_transactions'], 0)
        self.good(ordered(prefix + full()[-2:]))
        for terminal in (event('unaccount_skipped', observed_balance=0, next=None),
                         event('unaccount', released_pages=0, observed_balance=0, next=None),
                         event('retirement', observed_balance=0, next=None),
                         event('bypass', observed_balance=0, reason='forged')):
            result = self.bad(ordered(prefix + [terminal]), 'invalid')
            self.assertEqual(result['live_pages'], 7)
        # Even after the positive release, a prior charge cannot become bypass.
        for kind in ('bypass', 'no_charge', 'unaccount_skipped'):
            terminal = (event(kind, observed_balance=0, next=None) if kind == 'unaccount_skipped'
                        else event(kind, observed_balance=0, reason='forged'))
            self.bad(ordered(prefix + [full()[-2], terminal]), 'invalid')

    def test_skipped_branch_cannot_infer_missing_accounting(self):
        rows = [binding(), event('imported_length', imported_length=1),
                event('unaccount_skipped', observed_balance=0, next=None),
                event('retirement', observed_balance=0, next=None)]
        self.bad(ordered(rows), 'invalid')
        self.bad(ordered(rows[:2] + transaction()[:1] + rows[2:]), 'invalid')

    def test_nocharge_and_bypass(self):
        for kind in ('no_charge', 'bypass'):
            rows = ordered([binding(), event('imported_length', imported_length=4095),
                            event(kind, observed_balance=0, reason='observed branch'),
                            event('unaccount_skipped', observed_balance=0, next=None),
                            event('retirement', observed_balance=0, next=None)])
            self.good(rows)
            for i in range(len(rows)):
                with self.subTest(kind=kind, missing=i):
                    self.bad(ordered(rows[:i] + rows[i+1:]))
            self.bad(ordered(rows[:-1] + [rows[2]] + rows[-1:]))
            for i in range(len(rows) - 1):
                swapped = copy.deepcopy(rows)
                swapped[i], swapped[i+1] = swapped[i+1], swapped[i]
                self.bad(ordered(swapped))
            self.bad(ordered(rows[:-2] + [rows[-2], rows[-2], rows[-1]]))
            self.bad(ordered(rows[:-2] + [event('unaccount', released_pages=0,
                                              observed_balance=0, next=None), rows[-1]]))

    def test_every_missing_duplicate_unknown_field(self):
        for index, row in enumerate(full()):
            for field in row:
                with self.subTest(index=index, missing=field):
                    rows = full()
                    del rows[index][field]
                    self.bad(rows, 'invalid')
            rows = full()
            rows[index]['unexpected'] = 0
            self.bad(rows, 'invalid')

    def test_every_duplicate_and_missing_event(self):
        for i in range(len(full())):
            with self.subTest(index=i):
                rows = full()
                self.bad(rows[:i] + [copy.deepcopy(rows[i])] + rows[i:])
                self.bad(ordered(rows[:i] + [copy.deepcopy(rows[i])] + rows[i:]))
                self.bad(ordered(rows[:i] + rows[i+1:]))

    def test_every_adjacent_reordering(self):
        for i in range(len(full()) - 1):
            rows = full()
            rows[i], rows[i+1] = rows[i+1], rows[i]
            self.bad(rows)
            self.bad(ordered(rows))

    def test_every_ambiguous_causal_transition(self):
        for i in range(1, len(full())):
            rows = full()
            rows[i]['cpu'] = 1
            rows[i]['observed_ns'] = rows[i-1]['observed_ns']
            self.bad(rows, 'unestablished')

    def test_every_foreign_event(self):
        for i in range(len(full())):
            for field, value in (('attempt_id', 'other'), ('profile_sha256', 'b'*64),
                                 ('site', 'other'), ('allocation_epoch', 2),
                                 ('notif', 200), ('kind', 'cqe')):
                with self.subTest(i=i, field=field):
                    rows = full()
                    rows[i][field] = value
                    self.bad(rows)

    def test_observed_zero_is_not_default(self):
        rows = full()
        rows[0]['initial_balance'] = 7
        self.bad(rows)
        rows = ordered([binding(), event('imported_length', imported_length=1),
                        event('retirement', observed_balance=0, next=None)])
        self.bad(rows)

    def test_mismatches(self):
        for i, field, value in ((2, 'balance_before', 1), (4, 'accumulated_pages', 8),
                                (4, 'accumulated_pages', 6), (3, 'observed_balance', 7),
                                (3, 'rc', -12), (5, 'released_pages', 6),
                                (5, 'observed_balance', 1), (6, 'observed_balance', 1),
                                (3, 'invocation', 9), (4, 'invocation', 9)):
            rows = full()
            rows[i][field] = value
            self.bad(rows)
        rows = full()
        rows[3]['rc'] = 1
        self.bad(rows)

    def test_types_ranges_and_overflow(self):
        numeric = {'observed_ns', 'cpu', 'sequence', 'notif', 'allocation_epoch',
                   'parent', 'ring', 'user_data', 'initial_balance', 'imported_length',
                   'invocation', 'requested_pages', 'balance_before', 'accumulated_pages',
                   'observed_balance', 'released_pages'}
        for i, row in enumerate(full()):
            for field in numeric & row.keys():
                for value in (True, False, -1, U64 + 1, 1.0, '1', None):
                    with self.subTest(i=i, field=field, value=value):
                        rows = full()
                        rows[i][field] = value
                        self.bad(rows)
        for rc in (True, -4096, 1, 0.0, None):
            rows = full()
            rows[3]['rc'] = rc
            self.bad(rows)
        rows = ordered([binding(), event('imported_length', imported_length=1)] +
                       transaction(pages=U64) + transaction(2, U64, 1))
        self.bad(rows)

    def test_per_cpu_clock_and_sequence(self):
        for field, value in (('sequence', 1), ('sequence', 0), ('observed_ns', 0)):
            rows = full()
            rows[1][field] = value
            self.bad(rows)
        rows = full()
        for row in rows:
            row['observed_ns'] = 10
        self.good(rows)  # Same CPU sequence establishes order.

    def test_live_and_outstanding_prefixes(self):
        result = self.bad(full()[:4], 'unestablished')
        self.assertEqual(result['live_pages'], 0)
        self.assertEqual(result['charged_pages'], 0)
        self.assertEqual(result['outstanding_transactions'], 1)
        self.assertTrue(result['notifications'][0]['transaction']['returned_success'])
        result = self.bad(full()[:5], 'unestablished')
        self.assertEqual(result['live_pages'], 7)
        self.assertEqual(result['outstanding_transactions'], 0)
        result = self.bad(full()[:3], 'unestablished')
        self.assertEqual(result['notifications'][0]['transaction']['requested_pages'], 7)
        self.bad([], 'unestablished')

    def test_pointer_reuse(self):
        first, second = full(), full()
        for row in second:
            row['allocation_epoch'] = 2
        self.good(ordered(first + second))
        self.bad(ordered(first[:-1] + second))
        self.bad(ordered(first + full()))

    def test_linked_retirements_and_cycles(self):
        first, second = full(), full()
        for row in second:
            row['notif'] = 200
        for row in first[-2:]:
            row['next'] = {'notif': 200, 'allocation_epoch': 1}
        rows = ordered(first[:-2] + second[:-2] + first[-2:] + second[-2:])
        self.good(rows)
        self.bad(ordered(first), 'invalid')
        self.bad(rows[:-1], 'unestablished')
        cycle = copy.deepcopy(rows)
        for row in cycle:
            if row['notif'] == 200 and row['kind'] in ('unaccount', 'retirement'):
                row['next'] = {'notif': 100, 'allocation_epoch': 1}
        self.bad(cycle, 'invalid')
        rows[-1]['next'] = {'notif': 100, 'allocation_epoch': 1}
        self.bad(rows, 'invalid')

    def test_raw_references_and_malformed_objects(self):
        for value in (None, {}, {'source': '', 'record': 1},
                      {'source': 'raw', 'record': True},
                      {'source': 'raw', 'record': 1, 'extra': 1}):
            rows = full()
            rows[2]['raw_ref'] = value
            self.bad(rows, 'invalid')
        for value in (None, [], 'binding', 1):
            rows = full()
            rows[0] = value
            self.bad(rows, 'invalid')
        ctx = copy.deepcopy(CONTEXT)
        ctx['sites']['binding'] = []
        self.assertEqual(reconcile(full(), ctx)['status'], 'invalid')
        first, second = full(), full()
        for row in second:
            row['allocation_epoch'] = 2
        rows = ordered(first + second)
        rows[len(first)]['observed_ns'] = rows[len(first)-1]['observed_ns']
        rows[len(first)]['cpu'] = 1
        self.bad(rows, 'unestablished')

    def test_input_not_mutated_and_context_strict(self):
        rows = full()
        before = copy.deepcopy(rows)
        result = self.good(rows)
        result['events'][0]['raw_ref']['source'] = 'changed'
        self.assertEqual(rows, before)
        for key in CONTEXT:
            ctx = copy.deepcopy(CONTEXT)
            del ctx[key]
            self.assertEqual(reconcile(rows, ctx)['status'], 'invalid')
        ctx = dict(CONTEXT, live_qualified=True)
        self.assertEqual(reconcile(rows, ctx)['status'], 'invalid')


# These are deliberately unbound algebra tests, not attempt acceptance tests.
# The mandatory nonce/process/channel/lifetime join is tested in test_child_protocol.
class ChildTests(unittest.TestCase):
    def proof(self):
        return (reconcile(full(), CONTEXT),
                [dict(raw_ref={'source': 'child', 'record': 1}, user_data=1,
                      opcode='SENDMSG_ZC', len=1, submitted_bytes=4095, iov_lengths=[17, 4078])],
                [dict(raw_ref={'source': 'child', 'record': 2}, user_data=1,
                      byte_result=4095, verified_bytes=4095, correctness_passed=True,
                      notification_owed=True, notification_observed=True, resubmissions=0)],
                [dict(recipe='unequal-iov', user_data=1, opcode='SENDMSG_ZC', iov_lengths=[17, 4078])])

    def test_match_ignores_sendmsg_sqe_len_for_import(self):
        args = self.proof()
        self.assertEqual(reconcile_child(*args)['status'], 'operations_consistent')
        args[1][0]['len'] = U64
        result = reconcile_child(*args)
        self.assertEqual(result['status'], 'operations_consistent')
        self.assertFalse(result['live_qualified'])
        self.assertEqual(result['ledger']['charged_pages'], 7)
        json.dumps(result)

    def test_all_seven_child_length_recipes(self):
        lengths = [[4095], [4096], [4097], [17, 4078], [1, 4095],
                   [13, 4083, 1], [4097, 31, 8191]]
        events, sqes, results, recipes = [], [], [], []
        for uid, iov in enumerate(lengths, 1):
            _, sqe_rows, result_rows, recipe_rows = self.proof()
            opcode = 'SEND_ZC' if uid <= 3 else 'SENDMSG_ZC'
            rows = full()
            for row in rows:
                row['notif'] = uid * 100
            rows[0].update(user_data=uid, opcode=opcode, recipe=str(uid))
            rows[1]['imported_length'] = sum(iov)
            events.extend(rows)
            sqe = sqe_rows[0]
            sqe.update(user_data=uid, opcode=opcode, iov_lengths=iov,
                       submitted_bytes=sum(iov), len=sum(iov) if uid <= 3 else 1)
            sqe['raw_ref']['record'] = uid * 2
            sqes.append(sqe)
            result = result_rows[0]
            result.update(user_data=uid, byte_result=sum(iov), verified_bytes=sum(iov))
            result['raw_ref']['record'] = uid * 2 + 1
            results.append(result)
            recipes.append(dict(recipe=str(uid), user_data=uid, opcode=opcode, iov_lengths=iov))
        ledger = reconcile(ordered(events), CONTEXT)
        result = reconcile_child(ledger, sqes, results, recipes)
        self.assertEqual(result['status'], 'operations_consistent', result['errors'])
        self.assertEqual(ledger['charged_pages'], 49)  # Observations, not byte estimates.

    def test_no_cqe_release(self):
        args = list(self.proof())
        args[0] = reconcile(full()[:-2], CONTEXT)
        before = copy.deepcopy(args[0])
        self.assertEqual(reconcile_child(*args)['status'], 'invalid')
        self.assertEqual(args[0], before)
        self.assertEqual(args[0]['live_pages'], 7)

    def test_missing_duplicate_foreign_and_mismatch(self):
        for group in (1, 2, 3):
            args = list(self.proof())
            args[group] = []
            self.assertEqual(reconcile_child(*args)['status'], 'invalid')
            args = list(self.proof())
            args[group].append(copy.deepcopy(args[group][0]))
            self.assertEqual(reconcile_child(*args)['status'], 'invalid')
            for field in self.proof()[group][0]:
                args = self.proof()
                del args[group][0][field]
                self.assertEqual(reconcile_child(*args)['status'], 'invalid')
            args = self.proof()
            args[group][0]['user_data'] = 2
            self.assertEqual(reconcile_child(*args)['status'], 'invalid')
        for field, value in (('submitted_bytes', 4096), ('opcode', 'SEND_ZC'),
                             ('iov_lengths', [4095]), ('len', True)):
            args = self.proof()
            args[1][0][field] = value
            self.assertEqual(reconcile_child(*args)['status'], 'invalid')
        for field, value in (('notification_observed', False), ('byte_result', -12),
                             ('verified_bytes', 4094), ('resubmissions', 1),
                             ('correctness_passed', 1)):
            args = self.proof()
            args[2][0][field] = value
            self.assertEqual(reconcile_child(*args)['status'], 'invalid')


if __name__ == '__main__':
    unittest.main()
