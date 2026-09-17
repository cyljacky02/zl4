"""Bounded incremental userspace lifecycle reconstruction, not an A6 verdict.

The archive owns history. This owner retains only active connection directions,
slot obligations, buffer ownership, cancels, and sparse per-index highwaters.
Snapshot refs locate archived records; they do not authenticate archive bytes.
Transport health, provenance, physical occupancy, deadlines and exit authority
must be checked by the caller. A valid prefix need not be a settled lifecycle.
"""
from copy import deepcopy
import re

try:
    from .evidence_archive import MAX_BATCH, SourceRef, StreamId
    from .live_journal import _event, fields, integer
except ImportError:
    from evidence_archive import MAX_BATCH, SourceRef, StreamId
    from live_journal import _event, fields, integer

MASKS = ('zc_pending', 'zc_failed', 'zc_pin')
TARGET = ('target_user_data', 'connection', 'generation', 'direction', 'slot')
TERMINAL = ('released', 'no-notification')
OWNERSHIP = ('buffer_owned', 'buffer_released', 'buffer_release_deferred',
             'buffer_pinned', 'buffer_unpinned')


def require(event, *names):
    if any(event.get(name) is None for name in names):
        raise ValueError('missing event fields: ' + ', '.join(names))


def capacity(value, maximum):
    if not 0 < integer(value, 32) <= maximum:
        raise ValueError('capacity outside producer identity bounds')
    return value


class LifecycleReplay:
    """Single-owner replay. Any rejected input permanently poisons this instance.

    Capacities are identity domains, not eagerly allocated arrays. Highwater
    storage is at most pool_capacity + cancel_capacity entries; active buffers
    at most twice buffer_capacity; slot state at most pool_capacity * 2 * slots.
    Pool and cancel indexes are u24; buffer 65535 is the producer's NILB sentinel.
    One additional request owner bridges synchronous cancel request -> outcome.
    No collection grows with the number of completed generations/operations.
    Requires the worker stream from initialization, not an arbitrary mid-life
    slice: initial pool generations are zero and cancellation incarnations one.
    """
    def __init__(self, stream, pool_capacity, buffer_capacity, slots, cancel_capacity):
        if type(stream) is not StreamId:
            raise ValueError('typed stream required')
        self.stream = stream
        self.pool_capacity = capacity(pool_capacity, 1 << 24)
        self.buffer_capacity = capacity(buffer_capacity, 65535)
        if type(slots) is not int or slots not in (4, 8):
            raise ValueError('unsupported slot layout')
        self.slots = slots
        self.cancel_capacity = capacity(cancel_capacity, 1 << 24)
        self._pool = {}  # index -> (highest generation, retired)
        self._connections = {}
        self._buffers = {}
        self._cancel_high = {}
        self._cancels = {}
        self._causes = {}  # only outstanding submissions
        # Worker.cancelByUserData -> sqe/reserve only submits the ring; it
        # never dispatches CQEs or reenters cancellation. One pending request.
        self._cancel_request = None
        self._sequence = self._frame_sequence = self._ns = 0
        self._archive = None
        self._failed = False

    def _healthy(self):
        if self._failed:
            raise ValueError('replay failed; no trustworthy snapshot')

    def accept(self, record, source_ref):
        self._healthy()
        try:
            self._accept(record, source_ref)
        except Exception:
            self._failed = True
            raise

    def _accept(self, r, ref):
        fields(r, ('worker', 'sequence', 'monotonic_ns', 'event'))
        if integer(r['worker'], 32) != self.stream.worker or integer(r['sequence']) != self._sequence + 1:
            raise ValueError('worker/record sequence mismatch')
        ns = integer(r['monotonic_ns'])
        if ns < self._ns:
            raise ValueError('record clock regression')
        if type(ref) is not SourceRef or type(ref.stream) is not StreamId or ref.stream != self.stream:
            raise ValueError('foreign/untyped source reference')
        if type(ref.archive_id) is not str or re.fullmatch(r'[0-9a-f]{32}', ref.archive_id) is None:
            raise ValueError('invalid archive identity')
        if not integer(ref.segment) or integer(ref.offset) >= MAX_BATCH or ref.offset % 8:
            raise ValueError('invalid archive segment/offset')
        if integer(ref.sequence) <= self._frame_sequence:
            raise ValueError('source frame sequence regression')
        if self._archive is not None and ref.archive_id != self._archive:
            raise ValueError('archive identity changed')
        e = r['event']
        _event(e)
        for name, bound in (('connection', self.pool_capacity), ('buffer_id', self.buffer_capacity), ('slot', self.slots)):
            if e.get(name) is not None and e[name] >= bound:
                raise ValueError(name + ' outside declared capacity')
        for name in MASKS:
            if e.get(name) is not None and e[name] >= 1 << self.slots:
                raise ValueError('mask outside compiled layout')
        if (e.get('connection') is None) != (e.get('generation') is None):
            raise ValueError('partial connection identity')
        # Cancellation target identities may be retired. Never route these
        # through the connection generation owner or reactivate their target.
        if not self._cancel(e, r['sequence'], ref):
            self._connection(e, r['sequence'], ref)
        self._sequence, self._frame_sequence, self._ns = r['sequence'], ref.sequence, ns
        self._archive = ref.archive_id

    def _token(self, word):
        integer(word)
        if (word >> 24) & 255 != 13:
            raise ValueError('malformed evidence_cancel SQE word')
        index, incarnation = word & 0xffffff, word >> 32
        if index >= self.cancel_capacity or not incarnation:
            raise ValueError('cancel index/incarnation outside ledger')
        return index, incarnation

    def _cancel(self, e, sequence, ref):
        kind, word = e['kind'], e.get('user_data')
        if self._cancel_request is not None and kind not in ('cancel_submitted', 'cancel_submit_failed'):
            raise ValueError('pending cancel request has no synchronous outcome')
        if kind == 'cancel_requested':
            require(e, 'target_user_data')
            if self._cancel_request is not None or word is not None or e.get('cause_sequence') is not None:
                raise ValueError('nested/malformed cancel request')
            self._cancel_request = dict(sequence=sequence, target_user_data=e['target_user_data'], source_ref=ref)
            return True
        if kind in ('cancel_submitted', 'cancel_submit_failed'):
            require(e, 'cause_sequence', 'target_user_data')
            request = self._cancel_request
            if request is None or (e['cause_sequence'], e['target_user_data']) != (request['sequence'], request['target_user_data']):
                raise ValueError('cancel outcome missing/mismatched request linkage')
            if kind == 'cancel_submit_failed':
                if word is not None:
                    raise ValueError('failed cancellation has prepared SQE word')
                self._cancel_request = None
                return True
            require(e, 'user_data')
            index, incarnation = self._token(word)
            # Ledger.init starts each entry at zero; reserve increments once.
            # A failed reservation consumes no incarnation. A dropped retained
            # submission is not permission to skip its owner in a complete stream.
            if index in self._cancels or incarnation != self._cancel_high.get(index, 0) + 1:
                raise ValueError('live/stale/skipped cancellation incarnation')
            self._cancel_high[index] = incarnation
            self._cancels[index] = dict(user_data=word, submission_sequence=sequence,
                target={name: e.get(name) for name in TARGET}, state='submitted',
                submitted_ref=ref, raw_ref=None, result=None, cqe_flags=None,
                request_sequence=request['sequence'], request_ref=request['source_ref'],
                receive_ref=None)
            self._causes[sequence] = index
            self._cancel_request = None
            return True
        if kind == 'completion' and word is not None and (word >> 24) & 63 == 13:
            require(e, 'result', 'cqe_flags')
            index, _ = self._token(word)
            owner = self._cancels.get(index)
            if owner is None or owner['user_data'] != word or owner['state'] != 'submitted':
                raise ValueError('unmatched/duplicate raw cancel completion')
            if any(e.get(n) is not None for n in ('connection', 'generation', 'direction', 'slot')):
                raise ValueError('raw cancel completion has target identity')
            owner.update(state='raw-completion-observed', raw_ref=ref,
                         result=e['result'], cqe_flags=e['cqe_flags'])
            return True
        if kind == 'cancel_completed':
            require(e, 'cause_sequence', 'target_user_data', 'result', 'cqe_flags')
            index = self._causes.get(e['cause_sequence'])
            owner = self._cancels.get(index)
            if owner is None or owner['state'] != 'raw-completion-observed':
                raise ValueError('missing cancel submission/raw completion linkage')
            if word is not None or owner['target'] != {n: e.get(n) for n in TARGET} or any(
                    owner[n] != e[n] for n in ('result', 'cqe_flags')):
                raise ValueError('cancel correlation disagrees with raw/submission')
            del self._causes[e['cause_sequence']]
            del self._cancels[index]
            return True
        if kind == 'receive_cancel_submitted':
            require(e, 'cause_sequence', 'target_user_data', 'connection', 'generation', 'direction')
            owner = self._cancels.get(self._causes.get(e['cause_sequence']))
            target = e['target_user_data']
            if (owner is None or owner['state'] != 'submitted' or owner['receive_ref'] is not None or
                    owner['target']['target_user_data'] != target):
                raise ValueError('receive cancellation missing/duplicate submission linkage')
            if ((target >> 24) & 63 != 5 or (target >> 31) & 1 or target >> 48 or
                    (e['connection'], e['generation'], e['direction']) !=
                    (target & 0xffffff, (target >> 32) & 0xffff, (target >> 30) & 1) or
                    e.get('slot') is not None or word is not None):
                raise ValueError('receive cancellation identity disagrees with tcp_recv target')
            owner['receive_ref'] = ref
            return True
        return False

    def _connection(self, e, sequence, ref):
        kind = e['kind']
        if kind == 'completion':
            require(e, 'user_data', 'result', 'cqe_flags')
            word = e['user_data']
            op = (word >> 24) & 63
            if op in (4, 5, 6, 7):  # actual Worker.dispatch TCP identity fields
                require(e, 'connection', 'generation')
                if (e['connection'], e['generation']) != (word & 0xffffff, (word >> 32) & 0xffff):
                    raise ValueError('raw TCP completion identity disagrees with user_data')
                if op in (5, 6) and e.get('direction') != (word >> 30) & 1:
                    raise ValueError('raw TCP completion missing/wrong direction')
                if op == 6 and e.get('slot') != (None if word >> 48 == 0xffff else word >> 48):
                    raise ValueError('raw TCP completion missing/wrong slot')
        if kind == 'send_selected':
            require(e, 'opcode', 'user_data')
        must_name = kind in OWNERSHIP + ('connection_free', 'reference_acquired', 'reference_released',
            'send_state_settled', 'send_selected', 'send_completed', 'notification_completed',
            'notification_released', 'chain_released', 'pause_requested', 'receive_after_pause')
        if must_name:
            require(e, 'connection', 'generation')
        conn, gen = e.get('connection'), e.get('generation')
        if conn is None:
            if e.get('direction') is not None or e.get('slot') is not None:
                raise ValueError('direction/slot without connection')
            return
        old = self._pool.get(conn)
        # Pool.init zeroes gen; alloc does not change it. The sole production
        # conns.free site is tcp.maybeFree, after connection_free, including
        # startConnect's early-failure paths through beginClose. No unrecorded
        # incarnation may explain a jump. u16 wrap deliberately fails closed.
        if old is None and gen != 0:
            raise ValueError('initial connection generation is not zero')
        if old is not None:
            highest, retired = old
            if gen < highest or (gen == highest and retired):
                raise ValueError('event after free/stale or wrapped generation')
            if gen != highest and not retired:
                raise ValueError('connection generation reused before free')
            if retired and gen != highest + 1:
                raise ValueError('skipped connection generation')
        if conn not in self._connections:
            self._pool[conn] = (gen, False)
            self._connections[conn] = dict(connection=conn, generation=gen, refs=0, references={}, directions={})
        c = self._connections[conn]
        if kind == 'connection_free':
            require(e, 'refs')
            if e['refs'] != 0 or c['refs'] not in (None, 0) or any(
                    b['connection'] == conn for b in self._buffers.values()):
                raise ValueError('connection freed with unresolved refs/ownership')
            for d in c['directions'].values():
                if any(d[n] not in (None, 0) for n in MASKS) or any(
                        s['state'] not in TERMINAL for s in d['slots'].values()):
                    raise ValueError('connection freed with unresolved slot state')
            del self._connections[conn]
            self._pool[conn] = (gen, True)
            return
        if kind in ('reference_acquired', 'reference_released'):
            require(e, 'refs', 'user_data')
            word = e['user_data']
            op, direction, aux = (word >> 24) & 63, (word >> 30) & 1, word >> 48
            if (op not in (4, 5, 6, 7) or (word >> 31) & 1 or
                    (word & 0xffffff, (word >> 32) & 0xffff) != (conn, gen) or
                    (op != 6 and aux != 0) or
                    (op == 6 and aux != 0xffff and aux >= self.slots) or
                    (op in (4, 7) and direction != 0) or
                    e.get('direction') != (direction if op in (5, 6) else None) or
                    e.get('slot') != (aux if op == 6 and aux < self.slots else None)):
                raise ValueError('reference identity disagrees with TCP user_data')
            owners = c['references']
            count = owners.get(word, 0)
            if kind == 'reference_acquired':
                if count >= (2 if op == 7 else 1):
                    raise ValueError('duplicate active reference token')
                owners[word] = count + 1
            else:
                if count == 0:
                    raise ValueError('reference released without exact acquisition')
                if count == 1:
                    del owners[word]
                else:
                    owners[word] = count - 1
            if e['refs'] != sum(owners.values()):
                raise ValueError('reference transition disagreement')
        elif e.get('refs') is not None and c['refs'] is not None and e['refs'] != c['refs']:
            raise ValueError('reference snapshot changed without transition')
        if e.get('refs') is not None:
            c['refs'] = e['refs']
        c.update(sequence=sequence, source_ref=ref)
        direction = e.get('direction')
        if kind in OWNERSHIP + ('send_selected', 'send_completed', 'notification_completed', 'notification_released', 'send_state_settled'):
            require(e, 'direction')
        if direction is None:
            return
        d = c['directions'].setdefault(direction, dict(direction=direction, slots={}, **dict.fromkeys(MASKS)))
        for name in MASKS:
            if e.get(name) is not None:
                d[name] = e[name]
        d.update(state=kind, sequence=sequence, source_ref=ref)
        self._slot(e, d, sequence, ref)
        if kind in OWNERSHIP:
            self._ownership(e, ref)

    def _slot(self, e, d, sequence, ref):
        kind, slot = e['kind'], e.get('slot')
        if slot is None:
            if kind in ('buffer_pinned', 'buffer_unpinned'):
                raise ValueError('pin transition missing slot')
            if kind == 'send_completed' and any(s['user_data'] == e['user_data'] and s['state'] == 'selected' for s in d['slots'].values()):
                raise ValueError('byte-count transition missing zero-copy slot')
            return
        current = d['slots'].get(slot)
        if kind == 'send_selected' and e.get('opcode') in ('send_zc', 'sendmsg_zc'):
            if current and current['state'] not in TERMINAL:
                raise ValueError('slot reused with unresolved operation')
            current = dict(slot=slot, state='selected', user_data=e['user_data'],
                           selected_sequence=sequence, selected_ref=ref, pinned_buffer=None,
                           partial_prefix_bytes=None)
            d['slots'][slot] = current
        elif kind in ('send_completed', 'notification_completed', 'notification_released'):
            require(e, 'result', 'cqe_flags', 'user_data')
            if current is None or current['user_data'] != e['user_data']:
                raise ValueError('uncorrelated slot completion')
            flags = e['cqe_flags']
            if kind == 'send_completed':
                if current['state'] != 'selected' or flags & 8:
                    raise ValueError('duplicate/non-byte completion')
                current['state'] = 'owed' if flags & 2 else 'no-notification'
            elif kind == 'notification_completed':
                if current['state'] != 'owed' or not flags & 8:
                    raise ValueError('unexpected notification completion')
                current['state'] = 'completion-observed-release-unobserved'
                current['notification_result'] = e['result']
                current['notification_flags'] = flags
            else:
                if current['state'] != 'completion-observed-release-unobserved' or not flags & 8:
                    raise ValueError('notification release without completion')
                if e['result'] != current['notification_result'] or flags != current['notification_flags']:
                    raise ValueError('notification result changed at release')
                if current.get('pinned_buffer') is not None:
                    raise ValueError('notification release before tracked unpin')
                if any(b['connection'] == e['connection'] and b['direction'] == e['direction']
                       and b['chain_slot'] == slot for b in self._buffers.values()):
                    raise ValueError('notification release before whole-chain release')
                if any(e.get(n) is None or e[n] & (1 << slot) for n in MASKS):
                    raise ValueError('notification release retains slot masks')
                current['state'] = 'released'
        if kind in ('buffer_pinned', 'buffer_unpinned'):
            require(e, 'buffer_id', 'pin_count', 'partial_prefix_bytes')
            if current is None:
                raise ValueError('pin transition without slot owner')
            if kind == 'buffer_pinned':
                if current['state'] != 'owed' or current.get('pinned_buffer') is not None or not e['pin_count']:
                    raise ValueError('unexpected/duplicate partial pin')
                current['pinned_buffer'] = e['buffer_id']
                current['partial_prefix_bytes'] = e['partial_prefix_bytes']
            else:
                if (current['state'] != 'completion-observed-release-unobserved' or
                        current.get('pinned_buffer') != e['buffer_id'] or
                        current['partial_prefix_bytes'] != e['partial_prefix_bytes']):
                    raise ValueError('unpin without matching notification/prefix')
                current['pinned_buffer'] = None
        if current is not None:
            current.update(sequence=sequence, source_ref=ref)

    def _ownership(self, e, ref):
        require(e, 'buffer_id', 'ownership', 'payload_bytes')
        bid, direction, kind = e['buffer_id'], e['direction'], e['kind']
        key = (bid, direction)
        category = e['ownership']
        expected = {'buffer_released': 'ring', 'buffer_release_deferred': 'partial_prefix', 'buffer_pinned': 'partial_prefix'}
        if (kind in expected and category != expected[kind]) or (kind == 'buffer_owned' and category == 'ring'):
            raise ValueError('ownership category disagrees with event')
        for other_direction in (0, 1):
            other = self._buffers.get((bid, other_direction))
            if other and (other['connection'], other['generation']) != (e['connection'], e['generation']):
                raise ValueError('buffer claimed by foreign connection')
        previous = self._buffers.get(key)
        chain_slot = previous['chain_slot'] if previous else None
        slots = self._connections[e['connection']]['directions'][direction]['slots']
        if kind == 'buffer_owned' and category == 'zc_held':
            slot = e.get('slot')
            if chain_slot is not None or slot not in slots or slots[slot]['state'] != 'owed':
                raise ValueError('whole-chain acquisition without matching owed slot')
            chain_slot = slot
        elif chain_slot is not None:
            if kind in ('buffer_released', 'buffer_release_deferred'):
                if (e.get('slot') != chain_slot or
                        slots[chain_slot]['state'] != 'completion-observed-release-unobserved'):
                    raise ValueError('whole-chain release before matching notification')
                chain_slot = None
            elif kind != 'buffer_unpinned' or category != 'zc_held':
                raise ValueError('whole-chain ownership erased without release')
        if category == 'zc_held' and chain_slot is None:
            raise ValueError('whole-chain category without owner')
        if category == 'ring':
            tracked_pin = any(s.get('pinned_buffer') == bid
                for c in self._connections.values() for d in c['directions'].values()
                for s in d['slots'].values())
            if key not in self._buffers or e.get('pin_count', 0) or tracked_pin:
                raise ValueError('release of unowned/pinned buffer')
            del self._buffers[key]
        else:
            other = self._buffers.get((bid, direction ^ 1))
            if other and other['payload_bytes'] != e['payload_bytes']:
                raise ValueError('overlapping buffer payload disagreement')
            self._buffers[key] = {n: e.get(n) for n in ('buffer_id', 'direction', 'connection', 'generation', 'ownership', 'payload_bytes', 'pin_count')}
            self._buffers[key].update(source_ref=ref, chain_slot=chain_slot)

    def snapshot(self):
        """Independent bounded current-state copy, never a complete-history/pass flag."""
        self._healthy()
        connections = []
        for c in self._connections.values():
            value = dict(c)
            value['directions'] = [dict(d, slots=list(d['slots'].values())) for d in c['directions'].values()]
            connections.append(value)
        return deepcopy(dict(kind='bounded-lifecycle-state', stream=self.stream, sequence=self._sequence,
            frame_sequence=self._frame_sequence, monotonic_ns=self._ns,
            connections=connections, buffers=list(self._buffers.values()),
            cancellations=list(self._cancels.values()), pending_cancel_request=self._cancel_request,
            storage=dict(pool_highwaters=len(self._pool), cancel_highwaters=len(self._cancel_high),
                         connections=len(self._connections), buffers=len(self._buffers),
                         cancellations=len(self._cancels))))
