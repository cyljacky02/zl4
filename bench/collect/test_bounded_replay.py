"""Portable public-seam fixtures, not live producer/consumer validation."""
import unittest

try:
    from .bounded_replay import LifecycleReplay
    from .evidence_archive import SourceRef, StreamId
except ImportError:
    from bounded_replay import LifecycleReplay
    from evidence_archive import SourceRef, StreamId


class ReplayTests(unittest.TestCase):
    def setUp(self):
        self.stream = StreamId(bytes(16), 7)
        self.replay = LifecycleReplay(self.stream, 2, 4, 4, 2)
        self.sequence = 0

    def emit(self, kind, **event):
        self.sequence += 1
        ref = SourceRef('a' * 32, 1 + self.sequence // 65536,
                        (self.sequence % 65536) * 128, self.stream, self.sequence * 2)
        self.replay.accept(dict(worker=7, sequence=self.sequence,
                                monotonic_ns=self.sequence, event=dict(kind=kind, **event)), ref)
        return ref

    def send(self, kind, **extra):
        event = dict(connection=0, generation=0, direction=0, slot=0,
                     user_data=0x06000000, refs=1,
                     zc_pending=0, zc_failed=0, zc_pin=0)
        event.update(extra)
        if kind == 'send_selected' and event['refs'] == 1:
            connections = self.replay.snapshot()['connections']
            if not connections or connections[0]['refs'] == 0:
                self.emit('reference_acquired', **event)
        return self.emit(kind, **event)

    def test_error_more_owes_notification_despite_settled_zero_masks(self):
        self.send('send_selected', opcode='send_zc')
        self.send('send_completed', result=-12, cqe_flags=2)
        self.send('send_state_settled')
        slot = self.replay.snapshot()['connections'][0]['directions'][0]['slots'][0]
        self.assertEqual('owed', slot['state'])
        with self.assertRaises(ValueError):
            self.send('send_selected', opcode='send_zc')
        with self.assertRaises(ValueError):
            self.replay.snapshot()

    def test_notification_release_is_distinct_and_snapshot_is_detached(self):
        self.send('send_selected', opcode='send_zc')
        self.send('send_completed', result=32, cqe_flags=2)
        self.send('notification_completed', result=0, cqe_flags=8, zc_pending=1)
        snapshot = self.replay.snapshot()
        self.assertEqual('completion-observed-release-unobserved',
                         snapshot['connections'][0]['directions'][0]['slots'][0]['state'])
        snapshot['connections'].clear()
        self.send('reference_released', refs=0)
        self.send('notification_released', result=0, cqe_flags=8, refs=0)
        self.emit('connection_free', connection=0, generation=0, refs=0)
        self.assertEqual([], self.replay.snapshot()['connections'])

    def test_recycled_connections_retain_only_capacity_highwaters(self):
        for gen in range(4000):
            self.emit('reference_acquired', connection=0, generation=gen, refs=1, user_data=(gen << 32) | (4 << 24))
            self.emit('reference_released', connection=0, generation=gen, refs=0, user_data=(gen << 32) | (4 << 24))
            self.emit('connection_free', connection=0, generation=gen, refs=0)
        self.assertEqual(dict(pool_highwaters=1, cancel_highwaters=0, connections=0,
                              buffers=0, cancellations=0), self.replay.snapshot()['storage'])

    def test_generation_stale_wrap_and_live_reuse_fail_closed(self):
        for original, next_gen, retire in ((0, 1, False), (0, 0, True),
                                           (65535, 0, True), (9, 8, True), (0, 2, True)):
            with self.subTest(original=original, next_gen=next_gen):
                self.setUp()
                for gen in range(original):
                    self.emit('connection_free', connection=0, generation=gen, refs=0)
                self.emit('completion', connection=0, generation=original, refs=0,
                          user_data=(original << 32) | (4 << 24), result=0, cqe_flags=0)
                if retire:
                    self.emit('connection_free', connection=0, generation=original, refs=0)
                with self.assertRaises(ValueError):
                    self.emit('completion', connection=0, generation=next_gen,
                              user_data=(next_gen << 32) | (4 << 24), result=0, cqe_flags=0)
                with self.assertRaises(ValueError):
                    self.emit('worker_ready')

    def test_free_cannot_erase_masks_refs_owned_buffers_or_slot_obligations(self):
        for case in ('mask', 'refs', 'buffer', 'selected', 'owed', 'completion'):
            with self.subTest(case=case):
                self.setUp()
                if case == 'mask':
                    self.send('send_state_settled', refs=0, zc_pending=1)
                elif case == 'refs':
                    self.send('reference_acquired', refs=1)
                elif case == 'buffer':
                    self.emit('buffer_owned', connection=0, generation=0, direction=0,
                              buffer_id=0, ownership='queued', payload_bytes=32)
                else:
                    self.send('send_selected', opcode='send_zc', refs=0)
                    if case != 'selected':
                        self.send('send_completed', result=-12, cqe_flags=2, refs=0)
                    if case == 'completion':
                        self.send('notification_completed', result=0, cqe_flags=8, refs=0)
                with self.assertRaises(ValueError):
                    self.emit('connection_free', connection=0, generation=0, refs=0)

    def test_no_notification_terminal_can_retire(self):
        self.send('send_selected', opcode='send_zc')
        self.send('send_completed', result=-12, cqe_flags=0)
        self.send('reference_released', refs=0)
        self.emit('connection_free', connection=0, generation=0, refs=0)
        self.assertEqual([], self.replay.snapshot()['connections'])

    def test_whole_chain_cannot_release_before_its_notification(self):
        self.send('send_selected', opcode='send_zc')
        self.send('send_completed', result=32, cqe_flags=2)
        self.send('buffer_owned', buffer_id=0, ownership='zc_held', payload_bytes=32)
        with self.assertRaises(ValueError):
            self.send('buffer_released', buffer_id=0, ownership='ring', payload_bytes=32, pin_count=0)
        with self.assertRaises(ValueError):
            self.replay.snapshot()

    def test_foreign_reference_cannot_discharge_connection(self):
        self.emit('reference_acquired', connection=0, generation=0, refs=1, user_data=0x04000000)
        with self.assertRaises(ValueError):
            self.emit('reference_released', connection=0, generation=0, refs=0, user_data=0x05000001)
        with self.assertRaises(ValueError):
            self.replay.snapshot()

    def test_chain_and_older_partial_pin_have_independent_notification_owners(self):
        # tcp.consume parks the remaining buffer under slot 1 after slot 0
        # pinned a prefix. onSend unpins with slot 0 even when category=zc_held.
        for first in (0, 1):
            with self.subTest(first_notification=first):
                self.setUp()
                refs = 0
                def event(kind, slot, **extra):
                    return self.emit(kind, connection=0, generation=0, direction=0,
                                     slot=slot, refs=refs, **extra)
                def send(kind, slot, **extra):
                    return event(kind, slot, user_data=(slot << 48) | 0x06000000, **extra)
                event('buffer_owned', None, buffer_id=0, ownership='queued', payload_bytes=32)
                refs = 1
                send('reference_acquired', 0)
                send('send_selected', 0, opcode='send_zc')
                send('send_completed', 0, result=16, cqe_flags=2)
                event('buffer_pinned', 0, buffer_id=0, ownership='partial_prefix',
                      payload_bytes=32, pin_count=1, partial_prefix_bytes=16)
                refs = 2
                send('reference_acquired', 1)
                send('send_selected', 1, opcode='send_zc')
                send('send_completed', 1, result=16, cqe_flags=2)
                event('buffer_owned', 1, buffer_id=0, ownership='zc_held', payload_bytes=16, pin_count=1)
                self.assertEqual(1, self.replay.snapshot()['buffers'][0]['chain_slot'])
                for slot in (first, 1 - first):
                    send('notification_completed', slot, result=0, cqe_flags=8)
                    if slot == 1:
                        deferred = first == 1
                        event('buffer_release_deferred' if deferred else 'buffer_released', 1,
                              buffer_id=0, ownership='partial_prefix' if deferred else 'ring',
                              payload_bytes=16, pin_count=1 if deferred else 0)
                        event('chain_released', 1, whole_chain_bytes=16)
                    else:
                        event('buffer_unpinned', 0, buffer_id=0,
                              ownership='zc_held' if first == 0 else 'ring', payload_bytes=16,
                              pin_count=0, partial_prefix_bytes=16)
                    if slot == first:
                        buffer = self.replay.snapshot()['buffers'][0]
                        self.assertEqual(1 if first == 0 else None, buffer['chain_slot'])
                    refs -= 1
                    send('reference_released', slot)
                    masks = 1 << (1 - slot) if refs else 0
                    send('send_state_settled', slot, zc_pending=masks, zc_failed=0,
                         zc_pin=1 if first == 1 and refs else 0)
                    send('notification_released', slot, result=0, cqe_flags=8,
                         zc_pending=masks, zc_failed=0, zc_pin=1 if first == 1 and refs else 0)
                self.emit('connection_free', connection=0, generation=0, refs=0)
                self.assertEqual([], self.replay.snapshot()['buffers'])

    def test_chain_cannot_be_erased_by_snapshot_or_wrong_release_slot(self):
        for action in ('notification_released', 'buffer_owned', 'buffer_release_deferred', 'buffer_released'):
            with self.subTest(action=action):
                self.setUp()
                self.send('send_selected', opcode='send_zc')
                self.send('send_completed', result=32, cqe_flags=2)
                self.send('buffer_owned', buffer_id=0, ownership='zc_held', payload_bytes=32)
                self.send('notification_completed', result=0, cqe_flags=8)
                with self.assertRaises(ValueError):
                    if action == 'notification_released':
                        self.send(action, result=0, cqe_flags=8)
                    else:
                        category = {'buffer_owned': 'queued', 'buffer_release_deferred': 'partial_prefix',
                                    'buffer_released': 'ring'}[action]
                        self.send(action, slot=1, buffer_id=0, ownership=category,
                                  payload_bytes=32, pin_count=0)
                with self.assertRaises(ValueError): self.replay.snapshot()

    def test_reference_count_must_equal_owned_tokens_before_snapshot(self):
        for refs in (0, 2, 65535):
            self.setUp()
            with self.subTest(refs=refs), self.assertRaises(ValueError):
                self.emit('reference_acquired', connection=0, generation=0,
                          refs=refs, user_data=0x04000000)
            with self.assertRaises(ValueError):
                self.replay.snapshot()

    def test_malformed_reference_acquisition_cannot_create_an_owner(self):
        for word in (0x84000000, 0x0001000004000000, 0x44000000,
                     0x04000001, 0x104000000, 0x03000000):
            self.setUp()
            with self.subTest(word=hex(word)), self.assertRaises(ValueError):
                self.emit('reference_acquired', connection=0, generation=0,
                          refs=1, user_data=word)
            with self.assertRaises(ValueError):
                self.replay.snapshot()

    def test_reference_tokens_validate_full_identity_and_nullable_fields(self):
        cases = [dict(user_data=0x05000000, direction=0),  # valid but never acquired
                 dict(user_data=0x04000001), dict(user_data=0x104000000),
                 dict(user_data=0x84000000), dict(user_data=0x44000000),
                 dict(user_data=0x1000004000000), dict(user_data=0x03000000),
                 dict(direction=0), dict(slot=0)]
        for changes in cases:
            self.setUp()
            self.emit('reference_acquired', connection=0, generation=0, refs=1, user_data=0x04000000)
            event = dict(connection=0, generation=0, refs=0, user_data=0x04000000)
            event.update(changes)
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                self.emit('reference_released', **event)
            with self.assertRaises(ValueError): self.replay.snapshot()

    def test_reference_multiset_allows_two_identical_closes_but_no_third(self):
        for third in (False, True):
            self.setUp()
            self.emit('reference_acquired', connection=0, generation=0, refs=1, user_data=0x07000000)
            self.emit('reference_acquired', connection=0, generation=0, refs=2, user_data=0x07000000)
            if third:
                with self.assertRaises(ValueError):
                    self.emit('reference_acquired', connection=0, generation=0, refs=3, user_data=0x07000000)
            else:
                self.emit('reference_released', connection=0, generation=0, refs=1, user_data=0x07000000)
                self.assertEqual({0x07000000: 1}, self.replay.snapshot()['connections'][0]['references'])
                self.emit('reference_released', connection=0, generation=0, refs=0, user_data=0x07000000)
                self.assertEqual({}, self.replay.snapshot()['connections'][0]['references'])
                self.emit('connection_free', connection=0, generation=0, refs=0)

    def test_reference_initial_count_and_duplicate_nonclose_tokens_fail_closed(self):
        with self.assertRaises(ValueError):
            self.emit('reference_released', connection=0, generation=0, refs=0, user_data=0x04000000)
        self.setUp()
        with self.assertRaises(ValueError):
            self.emit('send_state_settled', connection=0, generation=0, direction=0, refs=1)
        for word, direction, slot in ((0x04000000, None, None), (0x05000000, 0, None),
                                      (0x06000000, 0, 0), (0xffff000046000000, 1, None)):
            self.setUp()
            identity = dict(connection=0, generation=0, user_data=word, direction=direction, slot=slot)
            self.emit('reference_acquired', **identity, refs=1)
            with self.assertRaises(ValueError): self.emit('reference_acquired', **identity, refs=2)

    def test_owned_buffer_release_allows_free(self):
        identity = dict(connection=0, generation=0, direction=0, buffer_id=0, payload_bytes=32)
        self.emit('buffer_owned', **identity, ownership='queued')
        self.emit('buffer_released', **identity, ownership='ring', pin_count=0)
        self.emit('connection_free', connection=0, generation=0, refs=0)
        self.assertEqual([], self.replay.snapshot()['buffers'])

    def test_pin_ownership_cannot_be_erased_by_release_or_notification_masks(self):
        for action in ('buffer_released', 'notification_released'):
            self.setUp()
            self.send('send_selected', opcode='send_zc')
            self.send('send_completed', result=16, cqe_flags=2)
            self.send('buffer_owned', buffer_id=0, ownership='queued', payload_bytes=32)
            self.send('buffer_pinned', buffer_id=0, ownership='partial_prefix',
                      payload_bytes=32, partial_prefix_bytes=16, pin_count=1, zc_pin=1)
            self.send('notification_completed', result=0, cqe_flags=8)
            with self.assertRaises(ValueError):
                if action == 'buffer_released':
                    self.send(action, buffer_id=0, ownership='ring', payload_bytes=32, pin_count=0)
                else:
                    self.send(action, result=0, cqe_flags=8)

    def test_partial_pin_unpin_release_and_other_slot_pin_mask(self):
        self.send('send_selected', opcode='send_zc')
        self.send('send_completed', result=16, cqe_flags=2)
        self.send('buffer_owned', buffer_id=0, ownership='queued', payload_bytes=32)
        self.send('buffer_pinned', buffer_id=0, ownership='partial_prefix',
                  payload_bytes=32, partial_prefix_bytes=16, pin_count=1, zc_pin=1)
        self.send('buffer_release_deferred', buffer_id=0, ownership='partial_prefix',
                  payload_bytes=16, pin_count=1, zc_pin=1)
        self.send('notification_completed', result=0, cqe_flags=8)
        self.send('buffer_unpinned', buffer_id=0, ownership='ring',
                  payload_bytes=16, partial_prefix_bytes=16, pin_count=0)
        self.send('reference_released', refs=0)
        self.send('notification_released', result=0, cqe_flags=8, refs=0)
        self.emit('connection_free', connection=0, generation=0, refs=0)
        self.assertEqual([], self.replay.snapshot()['buffers'])
        # zc_pin is direction-wide, not the released buffer's pin count.
        self.emit('buffer_owned', connection=1, generation=0, direction=0,
                  buffer_id=1, ownership='queued', payload_bytes=8)
        self.emit('buffer_released', connection=1, generation=0, direction=0,
                  buffer_id=1, ownership='ring', payload_bytes=8, pin_count=0, zc_pin=2)

    def cancel(self, incarnation=1, index=0, **target):
        token = (incarnation << 32) | (13 << 24) | index
        target = dict(dict(target_user_data=0x05000000), **target)
        self.emit('cancel_requested', target_user_data=target['target_user_data'])
        ref = self.emit('cancel_submitted', user_data=token, cause_sequence=self.sequence, **target)
        return token, self.sequence, target, ref

    def test_pending_request_survives_and_matching_failure_retires_it(self):
        ref = self.emit('cancel_requested', target_user_data=0x105000000)
        pending = self.replay.snapshot()['pending_cancel_request']
        self.assertEqual(ref, pending['source_ref'])
        self.assertEqual(1, pending['sequence'])
        self.emit('cancel_submit_failed', target_user_data=0x105000000, cause_sequence=1)
        self.assertIsNone(self.replay.snapshot()['pending_cancel_request'])
        self.assertEqual([], self.replay.snapshot()['cancellations'])

    def test_request_outcomes_require_exact_pending_cause_and_target(self):
        for kind in ('cancel_submitted', 'cancel_submit_failed'):
            for case in ('absent', 'missing_cause', 'foreign_cause', 'foreign_target', 'duplicate'):
                self.setUp()
                event = dict(target_user_data=0x105000000, cause_sequence=1)
                if kind == 'cancel_submitted': event['user_data'] = 0x10d000000
                if case != 'absent': self.emit('cancel_requested', target_user_data=0x105000000)
                if case == 'missing_cause': del event['cause_sequence']
                if case == 'foreign_cause': event['cause_sequence'] += 1 << 32
                if case == 'foreign_target': event['target_user_data'] += 1
                if case == 'duplicate': self.emit(kind, **event)
                with self.subTest(kind=kind, case=case), self.assertRaises(ValueError):
                    self.emit(kind, **event)
                with self.assertRaises(ValueError): self.replay.snapshot()

    def test_request_cannot_reenter_or_omit_target(self):
        with self.assertRaises(ValueError): self.emit('cancel_requested')
        self.setUp()
        self.emit('cancel_requested', target_user_data=0)
        with self.assertRaises(ValueError): self.emit('cancel_requested', target_user_data=1)

    def test_cancel_owner_survives_target_free_reuse_and_raw_cqe_gap(self):
        self.send('reference_acquired')
        token, cause, target, submitted = self.cancel()
        self.send('reference_released', refs=0)
        self.emit('connection_free', connection=0, generation=0, refs=0)
        self.emit('reference_acquired', connection=0, generation=1, direction=0, refs=1, user_data=0x105000000)
        raw = self.emit('completion', user_data=token, result=-2, cqe_flags=0)
        owner = self.replay.snapshot()['cancellations'][0]
        self.assertEqual('raw-completion-observed', owner['state'])
        self.assertEqual(submitted, owner['submitted_ref'])
        self.assertEqual(raw, owner['raw_ref'])
        self.emit('cancel_completed', cause_sequence=cause, result=-2, cqe_flags=0, **target)
        self.assertEqual([], self.replay.snapshot()['cancellations'])
        self.assertEqual(1, self.replay.snapshot()['connections'][0]['generation'])

    def test_receive_cancel_link_uses_submission_and_decoded_target_without_revival(self):
        self.emit('connection_free', connection=0, generation=0, refs=0)
        token, cause, target, _ = self.cancel()
        ref = self.emit('receive_cancel_submitted', cause_sequence=cause, **target,
                        connection=0, generation=0, direction=0)
        state = self.replay.snapshot()
        self.assertEqual([], state['connections'])
        self.assertEqual(ref, state['cancellations'][0]['receive_ref'])
        self.assertIsNone(state['cancellations'][0]['target']['connection'])
        self.emit('completion', user_data=token, result=-2, cqe_flags=0)
        self.emit('cancel_completed', cause_sequence=cause, result=-2, cqe_flags=0, **target)

    def test_receive_cancel_rejects_missing_foreign_stale_and_duplicate_linkage(self):
        for case in ('absent', 'missing_cause', 'request_cause', 'wrong_target', 'wrong_connection',
                     'wrong_generation', 'wrong_direction', 'missing_identity', 'wrong_opcode',
                     'invented_slot', 'invented_word', 'duplicate', 'retired'):
            self.setUp()
            if case == 'wrong_opcode':
                token, cause, target, _ = self.cancel(target_user_data=0x106000000)
            elif case != 'absent':
                token, cause, target, _ = self.cancel()
            else:
                cause, target = 1, dict(target_user_data=0x105000000)
            event = dict(target, cause_sequence=cause, connection=0, generation=0, direction=0)
            if case == 'missing_cause': del event['cause_sequence']
            if case == 'request_cause': event['cause_sequence'] -= 1
            if case == 'wrong_target': event['target_user_data'] += 1
            if case == 'wrong_connection': event['connection'] = 1
            if case == 'wrong_generation': event['generation'] = 2
            if case == 'wrong_direction': event['direction'] = 1
            if case == 'missing_identity': del event['direction']
            if case == 'invented_slot': event['slot'] = 0
            if case == 'invented_word': event['user_data'] = token
            if case == 'duplicate': self.emit('receive_cancel_submitted', **event)
            if case == 'retired':
                self.emit('completion', user_data=token, result=0, cqe_flags=0)
                self.emit('cancel_completed', cause_sequence=cause, result=0, cqe_flags=0, **target)
            with self.subTest(case=case), self.assertRaises(ValueError):
                self.emit('receive_cancel_submitted', **event)
            with self.assertRaises(ValueError): self.replay.snapshot()

    def test_pending_request_rejects_foreign_source_outcome(self):
        self.emit('cancel_requested', target_user_data=0x105000000)
        with self.assertRaises(ValueError):
            self.replay.accept(dict(worker=7, sequence=2, monotonic_ns=2,
                                    event=dict(kind='cancel_submit_failed', target_user_data=0x105000000,
                                               cause_sequence=1)),
                               SourceRef('b' * 32, 1, 256, self.stream, 4))
        with self.assertRaises(ValueError): self.replay.snapshot()

    def test_pending_request_cannot_be_silently_abandoned(self):
        self.emit('cancel_requested', target_user_data=0x105000000)
        with self.assertRaises(ValueError): self.emit('worker_stopped')

    def test_cancel_recycling_is_bounded_and_expected_errno_is_not_failure(self):
        for incarnation in range(1, 2001):
            token, cause, target, _ = self.cancel(incarnation)
            self.emit('completion', user_data=token, result=-114, cqe_flags=0)
            self.emit('cancel_completed', cause_sequence=cause, result=-114, cqe_flags=0, **target)
        self.assertEqual(dict(pool_highwaters=0, cancel_highwaters=1, connections=0,
                              buffers=0, cancellations=0), self.replay.snapshot()['storage'])

    def test_two_cancels_same_target_complete_out_of_order(self):
        first, cause1, target, _ = self.cancel(index=0)
        second, cause2, _, _ = self.cancel(index=1)
        self.emit('completion', user_data=second, result=-2, cqe_flags=0)
        self.emit('cancel_completed', cause_sequence=cause2, result=-2, cqe_flags=0, **target)
        self.assertEqual(cause1, self.replay.snapshot()['cancellations'][0]['submission_sequence'])
        self.emit('completion', user_data=first, result=0, cqe_flags=0)
        self.emit('cancel_completed', cause_sequence=cause1, result=0, cqe_flags=0, **target)
        self.assertEqual([], self.replay.snapshot()['cancellations'])

    def test_cancel_cause_is_not_truncated_to_low_bits(self):
        token, cause, target, _ = self.cancel()
        self.emit('completion', user_data=token, result=0, cqe_flags=0)
        with self.assertRaises(ValueError):
            self.emit('cancel_completed', cause_sequence=cause + (1 << 32),
                      result=0, cqe_flags=0, **target)

    def test_cancel_failures_are_sticky(self):
        for case in ('active', 'raw_duplicate', 'stale', 'wrong_target', 'wrong_result',
                     'wrong_flags', 'missing_cause', 'foreign_cause', 'missing_raw', 'invented_word'):
            with self.subTest(case=case):
                self.setUp()
                token, cause, target, _ = self.cancel()
                if case not in ('active', 'missing_raw'):
                    self.emit('completion', user_data=token, result=-2, cqe_flags=0)
                if case == 'stale':
                    self.emit('cancel_completed', cause_sequence=cause, result=-2, cqe_flags=0, **target)
                    self.cancel(2)
                with self.assertRaises(ValueError):
                    if case == 'active':
                        self.cancel(2)
                    elif case in ('raw_duplicate', 'stale'):
                        self.emit('completion', user_data=token, result=-2, cqe_flags=0)
                    else:
                        event = dict(target, cause_sequence=cause, result=-2, cqe_flags=0)
                        if case == 'wrong_target': event['target_user_data'] += 1
                        if case == 'wrong_result': event['result'] = 0
                        if case == 'wrong_flags': event['cqe_flags'] = 2
                        if case == 'missing_cause': del event['cause_sequence']
                        if case == 'foreign_cause': event['cause_sequence'] += 1
                        if case == 'invented_word': event['user_data'] = token
                        self.emit('cancel_completed', **event)
                with self.assertRaises(ValueError):
                    self.replay.snapshot()

    def test_cancel_wrap_reserved_bits_and_foreign_indexes(self):
        token, cause, target, _ = self.cancel(1)
        self.emit('completion', user_data=token, result=0, cqe_flags=0)
        self.emit('cancel_completed', cause_sequence=cause, result=0, cqe_flags=0, **target)
        with self.assertRaises(ValueError): self.cancel(1)
        for word in (0x10d000002, 0x14d000000, 0x18d000000, 0x10c000000, 0x0d000000):
            self.setUp()
            self.emit('cancel_requested', target_user_data=0)
            with self.assertRaises(ValueError):
                self.emit('cancel_submitted', user_data=word, target_user_data=0, cause_sequence=1)

    def test_cancel_and_connection_initial_or_reused_incarnation_gaps_rejected(self):
        for incarnation in (2, 0xffffffff):
            self.setUp()
            with self.assertRaises(ValueError): self.cancel(incarnation)
        self.setUp()
        token, cause, target, _ = self.cancel()
        self.emit('completion', user_data=token, result=0, cqe_flags=0)
        self.emit('cancel_completed', cause_sequence=cause, result=0, cqe_flags=0, **target)
        with self.assertRaises(ValueError): self.cancel(3)
        self.setUp()
        with self.assertRaises(ValueError):
            self.emit('connection_free', connection=0, generation=1, refs=0)

    def test_missing_notification_and_no_more_slot_identity_rejected(self):
        for kind in ('notification_completed', 'notification_released', 'send_completed'):
            self.setUp()
            self.send('send_selected', opcode='send_zc')
            with self.assertRaises(ValueError):
                self.send(kind, slot=None, result=0, cqe_flags=0 if kind == 'send_completed' else 8)

    def test_record_and_source_schema_errors_poison(self):
        valid = dict(worker=7, sequence=1, monotonic_ns=1, event=dict(kind='worker_ready'))
        ref = SourceRef('a' * 32, 1, 128, self.stream, 2)
        cases = [dict(valid, worker=8), dict(valid, sequence=2), dict(valid, monotonic_ns=None),
                 dict(valid, sequence=True), dict(valid, extra=0),
                 dict(valid, event=dict(kind='worker_ready', surprise=0))]
        for record in cases:
            self.setUp()
            with self.assertRaises(ValueError): self.replay.accept(record, ref)
            with self.assertRaises(ValueError): self.replay.snapshot()
        for bad_ref in (dict(offset=128), SourceRef('a' * 32, 1, 128, StreamId(bytes(16), 8), 2),
                        SourceRef('a' * 32, -1, 128, self.stream, 2)):
            self.setUp()
            with self.assertRaises(ValueError): self.replay.accept(valid, bad_ref)

    def test_clock_and_frame_regression(self):
        for ns, frame in ((0, 4), (2, 2)):
            self.setUp()
            self.emit('worker_ready')
            with self.assertRaises(ValueError):
                self.replay.accept(dict(worker=7, sequence=2, monotonic_ns=ns,
                                        event=dict(kind='worker_stopped')),
                                   SourceRef('a' * 32, 1, 256, self.stream, frame))

    def test_producer_pre_completion_and_post_reference_transition_order(self):
        # recordTransition publishes post-increment/decrement; dispatch and
        # onSend publish the pre-mutation completion snapshots first.
        self.send('reference_acquired', refs=1)
        self.send('send_selected', opcode='send_zc', refs=1)
        self.send('completion', result=-12, cqe_flags=2, refs=1)
        self.send('send_completed', result=-12, cqe_flags=2, refs=1)
        self.send('send_state_settled', zc_pending=1, zc_failed=1, refs=1)
        self.send('completion', result=0, cqe_flags=8, refs=1)
        self.send('notification_completed', result=0, cqe_flags=8, refs=1,
                  zc_pending=1, zc_failed=1)
        self.send('reference_released', refs=0)
        self.send('send_state_settled', refs=0)
        self.send('notification_released', result=0, cqe_flags=8, refs=0)
        self.emit('connection_free', connection=0, generation=0, refs=0)
        self.assertEqual([], self.replay.snapshot()['connections'])

    def test_nullable_cancel_identity_is_copied_not_invented(self):
        target = dict(target_user_data=0x05000000, connection=None, generation=None,
                      direction=None, slot=None)
        self.emit('cancel_requested', **target, cause_sequence=None, user_data=None)
        self.emit('cancel_submitted', **target, cause_sequence=1, user_data=0x10d000000)
        owner = self.replay.snapshot()['cancellations'][0]
        self.assertEqual(target, owner['target'])
        self.assertEqual(1, owner['request_sequence'])
        self.emit('completion', user_data=0x10d000000, result=0, cqe_flags=0)
        self.emit('cancel_completed', **target, cause_sequence=2, result=0, cqe_flags=0, user_data=None)
        self.assertEqual([], self.replay.snapshot()['cancellations'])

    def test_snapshot_cannot_erase_reference_obligation(self):
        self.send('reference_acquired', refs=1)
        with self.assertRaises(ValueError):
            self.send('send_state_settled', refs=0)

    def test_send_selection_requires_opcode_and_wire_identity(self):
        for missing in ('opcode', 'user_data'):
            self.setUp()
            event = dict(opcode='send_zc', user_data=0x06000000,
                         connection=0, generation=0, direction=0, slot=0)
            del event[missing]
            with self.assertRaises(ValueError): self.emit('send_selected', **event)

    def test_raw_tcp_completion_requires_exact_identity(self):
        for changes in ({}, dict(connection=1, generation=1),
                        dict(connection=0, generation=2)):
            self.setUp()
            with self.assertRaises(ValueError):
                self.emit('completion', user_data=0x104000000, result=0, cqe_flags=0, **changes)

    def test_source_extent_and_archive_identity(self):
        for archive, segment, offset in (('arbitrary', 1, 0), ('a' * 32, 0, 0),
                                        ('a' * 32, 1, 3), ('a' * 32, 1, 1 << 24)):
            self.setUp()
            with self.assertRaises(ValueError):
                self.replay.accept(dict(worker=7, sequence=1, monotonic_ns=1,
                                        event=dict(kind='worker_ready')),
                                   SourceRef(archive, segment, offset, self.stream, 2))

    def test_identity_and_allocation_bounds(self):
        for name, value in (('connection', 2), ('buffer_id', 4), ('slot', 4), ('zc_pending', 16)):
            self.setUp()
            with self.assertRaises(ValueError): self.send('send_state_settled', **{name: value})
        for args in ((1 << 32, 4, 4, 2), (2, 65536, 4, 2), (2, 4, 16, 2), (2, 4, 4, 1 << 32)):
            with self.assertRaises(ValueError): LifecycleReplay(self.stream, *args)
        large = LifecycleReplay(self.stream, 1 << 24, 65535, 8, 1 << 24)
        self.assertEqual(0, large.snapshot()['storage']['pool_highwaters'])


if __name__ == '__main__':
    unittest.main()
