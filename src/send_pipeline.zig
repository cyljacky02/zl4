//! send_pipeline.zig — one relay direction's send side (#127): the backlog
//! of received bytes not yet sent, the zero-copy notification slots and
//! what each one holds, and the decisions that move bytes between them.
//!
//! The relay drives a pipeline with its events and acts on what it returns:
//! - `arrived`: a received buffer joins the backlog;
//! - `status`, then `submit`: what to send next, prepared into an SQE;
//! - `completed`: either completion of a send, its byte count or its
//!   notification;
//! - `inFlight`: at teardown, the aux word that cancels the send in flight;
//! - `freed`: once nothing names the connection, every buffer goes back.
//! The receive side reads `queued` against its bound, and records its own
//! evidence through `record`. `snapshot` is the slot state records carry.
//!
//! The invariants live here, and each was once a defect:
//! - A slot is busy until its notification, not until its chain empties
//!   (`zc_pending`; ADR-0018, #24).
//! - `zc_failed` is always a subset of `zc_pending` (#61).
//! - `send_aux` means something only while `send_busy`, and the cancel
//!   teardown issues must echo it (#21).
//! - Bytes parked on a slot stay in `queued` until the notification
//!   (ADR-0017, #20).
//! - A partial zero-copy send pins its buffer (ADR-0018, #24).
//! - `zc_backoff` is lifted by a notification that was not refused, or by
//!   `submit` when nothing is owed (ADR-0017, #61).
//!
//! The pipeline works against `BufRing` directly: the side records, and the
//! pin and deferral rules that keep a buffer out of the kernel's reach, are
//! what it drives. Its tests lay a ring over their own memory and never
//! register it (`BufRing.layOut`), so they run without io_uring.
//!
//! Evidence builds (`-Devidence-events`) record the send side's events here,
//! where the state they report changes; `Env` carries the connection's
//! identity and the worker's recorder. A send holds one reference on its
//! connection from its submission to its final completion (ADR-0006). The
//! submission owner takes it before `submit`; dispatch drops it only after
//! `completed` returns. The pipeline observes that count but never mutates
//! it. ADR-0028 records the accepted integration contract.

const std = @import("std");
const build_options = @import("build_options");
const sys = @import("sys.zig");
const bufring = @import("bufring.zig");
const pool = @import("pool.zig");
const metrics = @import("metrics.zig");
const evidence = @import("evidence.zig");
const evidence_linux = @import("evidence_linux.zig");

const linux = sys.linux;
const posix = sys.posix;
const BufRing = bufring.BufRing;
const NILB = bufring.NIL;
const MSG_NOSIGNAL: u32 = linux.MSG.NOSIGNAL;

/// As `worker.evidence_enabled`; this module does not import the worker.
const evidence_enabled = build_options.evidence_events != 0;

/// Chunks coalesced into a single scatter/gather write.
const MAX_IOV = 16;
/// Bytes coalesced into a single write.
const MAX_SEND = 1 << 20;
/// Concurrent zero-copy transmits per direction. More than one keeps the
/// pipeline full while earlier notifications wait on TCP acknowledgements.
/// A chain that finds every slot owed is sent copying whatever its size
/// (`submit`). On a link-bound NIC relay, 32 KiB and 16 KiB thresholds
/// carried fewer zero-copy bytes than 64 KiB. The first `zc_no_slot` NIC
/// reading found 41.2-58.4% slot loss and large denied sends at 32 KiB, but
/// only a 3.5-point median separation between 32 and 64 KiB, short of the
/// committed 10-point causal prediction (ADR-0024). Issue #65's amended
/// mechanism program compares the four-slot default with an experimental
/// eight-slot build; it does not authorize changing the default.
pub const ZC_SLOTS = build_options.experimental_zc_slots;
comptime {
    if (ZC_SLOTS != 4 and ZC_SLOTS != 8)
        @compileError("-Dexperimental-zc-slots must be 4 or 8");
}

/// The aux word of a copying send, which occupies no slot.
pub const COPYING: u16 = 0xFFFF;
/// `SendPipeline.sctx` with no scatter/gather context borrowed.
const NO_CTX: u16 = 0xFFFF;

/// The `msghdr` and iovecs of one multi-chunk send, which must stay put
/// until that send completes. A pipeline borrows one from
/// `PerWorker.contexts` for each such send.
pub const SendCtx = struct {
    free_next: u32 = 0,
    gen: u16 = 0,
    msg: linux.msghdr_const = undefined,
    iov: [MAX_IOV]posix.iovec_const = undefined,
};

/// The send state a worker keeps once, for all of its directions' pipelines.
pub const PerWorker = struct {
    /// Scatter/gather contexts, one for each multi-chunk send in flight. A
    /// pipeline holds its index in 16 bits, so there are fewer than `NO_CTX`.
    contexts: pool.Pool(SendCtx) = .{},
    /// Every zero-copy send asks the kernel to report, on its notification,
    /// whether the pages were actually sent zero-copy
    /// (IORING_SEND_ZC_REPORT_USAGE, Linux 6.2; `zc_copied`). An older
    /// kernel rejects the SQE with EINVAL at prep, so the first such refusal
    /// clears this for the worker, is logged once, and the send is reissued
    /// without the flag: zero-copy still applies, the counter just says
    /// nothing (issue #59).
    report_usage: bool = true,

    /// Half the buffer count, between 64 and 4096 contexts.
    pub fn init(self: *PerWorker, buffers: u32) !void {
        try self.contexts.init(@min(4096, @max(64, buffers / 2)));
    }

    pub fn deinit(self: *PerWorker) void {
        self.contexts.deinit();
    }
};

/// What a pipeline needs of its worker and its connection for one event.
pub const Env = struct {
    br: *BufRing,
    sends: *PerWorker,
    stats: *metrics.Stats,
    /// The connection's reference count (ADR-0006): a send holds one from
    /// its submission to its final completion.
    refs: *const u16,
    /// The connection's identity, which evidence records carry.
    connection: u32,
    generation: u16,
    /// 0 carries client→upstream: it picks `zc_held_up`, 1 `zc_held_down`.
    direction: u1,
    /// Evidence builds: the worker's recorder.
    trace: if (evidence_enabled) *evidence_linux.Trace else void,
};

/// Whether the relay should submit.
pub const Status = enum {
    /// A send is in flight: its completion sends what follows.
    busy,
    /// Nothing to send and nothing in flight, so a FIN can follow.
    /// Notifications may still be owed: the kernel has those bytes.
    empty,
    /// Bytes wait and nothing is in flight: `submit`.
    ready,
};

/// What a completion leaves the relay to do, before its own free check.
pub const Next = union(enum) {
    /// Bytes went out, so the connection is active: re-check the receive
    /// bound, then send what is left.
    sent,
    /// A notification freed its slot and released what its send held:
    /// re-check the receive bound, then send what is left.
    released,
    /// Nothing moved and the backlog is intact: send it again.
    retry,
    /// As `retry`, and this was the worker's first refusal of usage
    /// reporting, which it no longer asks for: the relay says so once.
    downgraded,
    /// Cancelled: teardown is under way.
    cancelled,
    /// The send failed for good: close the connection.
    failed: linux.E,
};

/// The slot state every evidence record carries.
pub const Snapshot = struct { zc_pending: u8, zc_failed: u8, zc_pin: u8 };

pub const SendPipeline = struct {
    /// Intrusive chain of buffer ids holding data not yet handed to the kernel.
    head: u16 = NILB,
    tail: u16 = NILB,
    /// Buffers owned by an in-flight zero-copy send, released on notification.
    zc: [ZC_SLOTS]u16 = @splat(NILB),
    /// The buffer whose *sent prefix* each slot's send left kernel-referenced
    /// while the buffer itself stayed in the backlog — pinned in the ring
    /// until that slot's notification unpins it (#24).
    zc_pin: [ZC_SLOTS]u16 = @splat(NILB),
    /// Evidence-only lengths: the buffer offset also advances on later sends.
    evidence_prefix: if (evidence_enabled) [ZC_SLOTS]?u32 else void = if (evidence_enabled) @splat(null) else {},
    /// Bit i set while slot i's notification is owed. This — not the chain —
    /// is what makes a slot busy: a send that parks no whole buffer leaves
    /// `zc[i] == NILB` with its notification still pending, and re-picking
    /// that slot aliases it, so notification 1 releases send 2's in-flight
    /// chain. That aliasing predates the #24 pin work and was reachable the
    /// whole time zero-copy has existed here.
    zc_pending: u8 = 0,
    /// Bit i set while the notification owed on slot i belongs to a send the
    /// kernel refused with ENOMEM (#61). The kernel allocates the
    /// notification before the accounting that fails and flushes it behind
    /// the failure CQE (F_MORE on that CQE says so), so the slot is pending
    /// like any other — but the send pinned nothing: its notification frees
    /// no accounting, so it must not lift `zc_backoff`, and it reports
    /// IORING_NOTIF_USAGE_ZC_COPIED for pages that were never used, so it
    /// must not count in `zc_copied`. Always a subset of `zc_pending`.
    zc_failed: u8 = 0,
    /// Scatter/gather context borrowed for a multi-chunk send. 16 bits, not
    /// a pool's 32, keep `tcp.Conn` at its asserted size; `PerWorker.init` caps
    /// the pool to fit.
    sctx: u16 = NO_CTX,
    /// Payload bytes this direction holds: the unsent backlog, and whole
    /// buffers parked on a slot until its notification (ADR-0017, #20).
    /// `recv_high` bounds it. Read-only outside this module.
    queued: u32 = 0,
    /// Buffers this direction holds for them. The other half of the bound: a
    /// message that arrives alone takes a whole buffer, however short it is.
    /// Read-only outside this module.
    held: u16 = 0,
    /// The in-flight send's aux word — the zero-copy slot, or `COPYING` for
    /// a plain send. `user_data` carries it, so teardown must echo it exactly
    /// for a cancel to match; guessing 0xFFFF left every zero-copy send
    /// uncancellable (#21). Meaningful only while `send_busy`.
    send_aux: u16 = COPYING,
    flags: Flags = .{},

    pub const Flags = packed struct(u8) {
        send_busy: bool = false,
        /// A zero-copy send on this direction failed with ENOMEM — io_uring's
        /// memlock accounting refusing more pinned pages, charged only to a
        /// process without CAP_IPC_LOCK (#26, #59). Sends fall back to copying
        /// until a notification for a send that pinned pages frees the
        /// accounting, or, with no notification owed on any slot
        /// (`zc_pending == 0`), until the next submit clears the flag itself.
        /// The refused send's own notification, owed whenever its failure CQE
        /// carried F_MORE, pinned nothing and lifts nothing: `zc_failed` marks
        /// its slot so that notification clears the mark instead (#61).
        zc_backoff: bool = false,
        /// The send in flight on this direction asked the kernel for zero-copy
        /// usage reporting (IORING_SEND_ZC_REPORT_USAGE). Read on EINVAL: a
        /// kernel below 6.2 refuses every SQE that carried the flag — all of
        /// them in the batch that first met it, not only the first — and each
        /// is reissued without it rather than closed (issue #59).
        zc_reported: bool = false,
        _: u5 = 0,
    };

    /// Bytes arrived: buffer `bid`, which the kernel filled with `len` bytes,
    /// joins the backlog.
    pub fn arrived(self: *SendPipeline, env: Env, bid: u16, len: u32) void {
        env.br.take(bid, 0, len);
        if (self.tail == NILB) self.head = bid else env.br.next[self.tail] = bid;
        self.tail = bid;
        self.queued += len;
        self.held += 1;
        self.recordBuffer(env, .buffer_owned, bid, len, .queued, null, null);
    }

    pub fn status(self: *const SendPipeline) Status {
        if (self.flags.send_busy) return .busy;
        if (self.head == NILB) return .empty;
        return .ready;
    }

    /// Preserve ADR-0017's escape clause at the relay's kick, before a ring
    /// reservation can be refused. No notification remains to lift it.
    pub fn resumeIfUncharged(self: *SendPipeline) void {
        if (self.flags.zc_backoff and self.zc_pending == 0) self.flags.zc_backoff = false;
    }

    /// Prepare the next send into `s`, a fresh SQE, for the relay to submit
    /// to `dst`; only while `status` is `ready`. It carries up to MAX_IOV
    /// buffers from the head of the backlog, adding none once MAX_SEND bytes
    /// are reached, in one write. It goes zero-copy, on the first free slot,
    /// when it carries at least `zerocopy_min` bytes (0 disables) and no
    /// ENOMEM backoff holds. Returns the aux word for its `user_data`: the
    /// slot, or `COPYING`.
    pub fn submit(self: *SendPipeline, env: Env, s: *linux.io_uring_sqe, dst: linux.fd_t, zerocopy_min: u32) u16 {
        std.debug.assert(self.status() == .ready);
        var count: usize = 0;
        var total: usize = 0;
        var b = self.head;
        while (b != NILB and count < MAX_IOV and total < MAX_SEND) : (count += 1) {
            total += env.br.len[b];
            b = env.br.next[b];
        }

        // A backoff is lifted by the notification of a send that pinned pages.
        // With no notification owed on any slot there is nothing left charged
        // to this direction that could lift it, so the next submit does: the
        // pages holding the accounting belong to other directions, and the
        // alternative is copying forever. The test is `zc_pending`, not the
        // chains: a send that parks no whole buffer — the refused send itself
        // included — leaves every chain empty with its notification still
        // owed, and reading the chains lifted the backoff after one copying
        // send (#61).
        self.resumeIfUncharged();
        const zc_eligible = zerocopy_min != 0 and !self.flags.zc_backoff and total >= zerocopy_min;
        var slot: u16 = COPYING;
        if (zc_eligible) {
            // A slot is free only when no notification is owed on it. Picking on
            // the chain instead (`zc[i] == NILB`) aliased any slot whose send
            // parked no whole buffer — the single-buffer partial, the common
            // case — and its notification then released the next send's
            // in-flight chain. `send_busy` still serialises the window between
            // submission and the byte-count completion that sets the bit
            // (issue #22); `consume` asserts the chain invariant at the fill
            // site.
            for (0..ZC_SLOTS) |i| {
                if ((self.zc_pending >> @intCast(i)) & 1 == 0) {
                    std.debug.assert(self.zc[i] == NILB and self.zc_pin[i] == NILB);
                    slot = @intCast(i);
                    break;
                }
            }
        }

        var multi = false;
        var send_size = total;
        if (count > 1) {
            if (env.sends.contexts.alloc()) |sc| {
                const ctx = env.sends.contexts.at(sc);
                var i: usize = 0;
                var bb = self.head;
                while (i < count) : (i += 1) {
                    const p = env.br.payload(bb);
                    ctx.iov[i] = .{ .base = p.ptr, .len = p.len };
                    bb = env.br.next[bb];
                }
                ctx.msg = .{
                    .name = null,
                    .namelen = 0,
                    .iov = &ctx.iov,
                    .iovlen = count,
                    .control = null,
                    .controllen = 0,
                    .flags = 0,
                };
                self.sctx = @intCast(sc);
                multi = true;
                if (slot != COPYING)
                    s.prep_sendmsg_zc(dst, &ctx.msg, MSG_NOSIGNAL)
                else
                    s.prep_sendmsg(dst, &ctx.msg, MSG_NOSIGNAL);
            }
        }
        if (!multi) {
            const p = env.br.payload(self.head);
            send_size = p.len;
            if (slot != COPYING)
                s.prep_send_zc(dst, p, MSG_NOSIGNAL, 0)
            else
                s.prep_send(dst, p, MSG_NOSIGNAL);
        }

        self.flags.zc_reported = false;
        if (slot != COPYING) {
            // Ask the notification to say whether the kernel actually sent
            // from our pages: without scatter-gather on the route
            // (`sk_route_caps & NETIF_F_SG`) tcp_sendmsg copies anyway, a
            // packet delivered to a local socket is copied at delivery (all of
            // loopback), and both still post the notification; nothing else
            // tells us. The bit is also set without a copy, for a notification
            // linked behind the previous send's (`zc_copied`'s doc in
            // metrics.zig has the reading; ADR-0023 measured it on a NIC).
            // Counted by `zc_copied`. Linux 6.2; an older kernel refuses the
            // flag with EINVAL and `completed` drops it for the worker, after
            // which `zc_unreported` counts the sends that could not ask.
            if (env.sends.report_usage) {
                s.ioprio |= linux.IORING_SEND_ZC_REPORT_USAGE;
                self.flags.zc_reported = true;
            } else env.stats.zc_unreported.inc();
            env.stats.recordZcSend(.zerocopy, send_size);
        } else if (zc_eligible) {
            // Every slot still has a notification owed, so this otherwise
            // eligible chain is the exact copying fallback issue #72 measures.
            env.stats.recordZcSend(.no_slot, send_size);
        }
        self.send_aux = slot;
        self.flags.send_busy = true;
        _ = self.record(env, .{
            .kind = .send_selected,
            .opcode = if (slot != COPYING)
                (if (multi) .sendmsg_zc else .send_zc)
            else
                (if (multi) .sendmsg else .send),
            .payload_bytes = @intCast(send_size),
            .whole_chain_bytes = @intCast(total),
            .slot = if (slot != COPYING) @intCast(slot) else null,
            .buffer_id = if (self.head != NILB) self.head else null,
        });
        return slot;
    }

    /// A send submitted with aux word `slot` completed with `cqe`: its byte
    /// count, or, for a zero-copy send that owed one, its notification.
    pub fn completed(self: *SendPipeline, env: Env, slot: u16, cqe: linux.io_uring_cqe) Next {
        if (cqe.flags & linux.IORING_CQE_F_NOTIF != 0) return self.notified(env, slot, cqe);
        return self.sent(env, slot, cqe);
    }

    /// The aux word of the send in flight, which a cancel must echo to match
    /// it (#21); null with nothing in flight.
    pub fn inFlight(self: *const SendPipeline) ?u16 {
        return if (self.flags.send_busy) self.send_aux else null;
    }

    /// The connection is being freed, and no submission names it any more:
    /// every buffer goes back to the ring. Safe now, and only now: none can
    /// still be under kernel control.
    pub fn freed(self: *SendPipeline, env: Env) void {
        // `releaseChain` reports the backlog's whole-chain sum, not `queued`:
        // `queued` is the unsent remainder, so on a chain with a partly-sent
        // head it is smaller than the payload the chain actually holds.
        // Every other `chain_released` site reports the whole-chain sum, and
        // a consumer aggregating the field cannot tell the two apart.
        if (self.head != NILB) _ = self.releaseChain(env, null, self.head);
        self.head = NILB;
        self.tail = NILB;
        for (&self.zc) |*h| {
            if (h.* != NILB) _ = self.releaseHeldChain(env, null, h.*);
            h.* = NILB;
        }
        // refs == 0 means every notification arrived, each notification
        // unpins its slot's partial buffer and clears its pending and
        // failed bits — so none can survive to here.
        std.debug.assert(self.zc_pending == 0);
        std.debug.assert(self.zc_failed == 0);
        self.zc_pending = 0;
        self.zc_failed = 0;
        for (&self.zc_pin) |*p| {
            std.debug.assert(p.* == NILB);
            p.* = NILB;
        }
        if (self.sctx != NO_CTX) {
            env.sends.contexts.free(self.sctx);
            self.sctx = NO_CTX;
        }
    }

    pub fn snapshot(self: *const SendPipeline) Snapshot {
        return .{ .zc_pending = self.zc_pending, .zc_failed = self.zc_failed, .zc_pin = self.pinMask() };
    }

    /// Second completion of a zero-copy send: the kernel is done with the pages.
    fn notified(self: *SendPipeline, env: Env, slot: u16, cqe: linux.io_uring_cqe) Next {
        const notification_buffer: ?u16 = if (slot < ZC_SLOTS)
            (if (self.zc[slot] != NILB) self.zc[slot] else if (self.zc_pin[slot] != NILB) self.zc_pin[slot] else null)
        else
            null;
        if (evidence_enabled) _ = self.record(env, .{
            .kind = .notification_completed,
            .buffer_id = notification_buffer,
            .whole_chain_bytes = if (slot < ZC_SLOTS and self.zc[slot] != NILB) chainBytes(env.br, self.zc[slot]) else null,
            .partial_prefix_bytes = if (slot < ZC_SLOTS and self.zc_pin[slot] != NILB) self.evidence_prefix[slot] else null,
            .pin_count = if (slot < ZC_SLOTS and self.zc_pin[slot] != NILB) env.br.pins[self.zc_pin[slot]] else null,
            .slot = if (slot < ZC_SLOTS) @intCast(slot) else null,
            .result = cqe.res,
            .cqe_flags = cqe.flags,
        });

        // The notification of a send the kernel refused with ENOMEM: it
        // pinned nothing, so it neither copied anything nor freed any
        // accounting (#61); it still frees its slot.
        const failed = slot < ZC_SLOTS and (self.zc_failed >> @intCast(slot)) & 1 != 0;
        // With IORING_SEND_ZC_REPORT_USAGE set at submission, `res` is a
        // flag word here: bit 31 says the kernel copied at least part of
        // the send instead of pinning our pages — or, for a refused send,
        // that its pages were never used, which is not a copy.
        if (!failed and (@as(u32, @bitCast(cqe.res)) & linux.IORING_NOTIF_USAGE_ZC_COPIED) != 0) env.stats.zc_copied.inc();
        var released: u64 = 0;
        if (slot < ZC_SLOTS and self.zc[slot] != NILB) {
            // The released bytes leave the backlog bound only now (#20):
            // until this notification they were pinned relay memory exactly
            // like unsent backlog, and `recv_high` must see them.
            released = self.releaseHeldChain(env, slot, self.zc[slot]);
            self.queued -= @intCast(released);
            self.zc[slot] = NILB;
        }
        // The partially-sent buffer this send left in the backlog is safe to
        // recycle now; the unpin performs any release that was deferred.
        if (slot < ZC_SLOTS and self.zc_pin[slot] != NILB) {
            const pinned = self.zc_pin[slot];
            const deferred = env.br.deferred[pinned] != 0;
            const prefix = if (evidence_enabled) self.evidence_prefix[slot] else null;
            env.br.unpin(pinned);
            self.zc_pin[slot] = NILB;
            if (evidence_enabled) self.evidence_prefix[slot] = null;
            self.recordBuffer(env, .buffer_unpinned, pinned, env.br.len[pinned], self.ownershipAfterUnpin(env.br, pinned, deferred), prefix, slot);
        }
        // Only now is the slot free for the next send.
        if (slot < ZC_SLOTS) {
            self.zc_pending &= ~bit(slot);
            self.zc_failed &= ~bit(slot);
        }
        // The accounting these pages were charged to has room again — unless
        // no pages were charged. A refused send's notification leaves the
        // backoff to the next real notification, or to `submit` once nothing
        // is owed on the direction.
        if (!failed) self.flags.zc_backoff = false;
        _ = self.record(env, .{
            .kind = .notification_released,
            .buffer_id = notification_buffer,
            .slot = if (slot < ZC_SLOTS) @intCast(slot) else null,
            .whole_chain_bytes = @intCast(released),
            .result = cqe.res,
            .cqe_flags = cqe.flags,
        });
        // Draining `queued` here makes a notification an un-pause site, not
        // just a slot-reuse one.
        return .released;
    }

    /// First completion of a send: its byte count, or its error.
    fn sent(self: *SendPipeline, env: Env, slot: u16, cqe: linux.io_uring_cqe) Next {
        if (evidence_enabled) _ = self.record(env, .{
            .kind = .send_completed,
            .payload_bytes = if (cqe.res >= 0) @intCast(cqe.res) else null,
            .buffer_id = if (self.head != NILB) self.head else null,
            .whole_chain_bytes = chainBytes(env.br, self.head),
            .slot = if (slot < ZC_SLOTS) @intCast(slot) else null,
            .result = cqe.res,
            .cqe_flags = cqe.flags,
        });
        const more = hasMore(cqe);
        // Any zero-copy completion that owes a notification — success, partial,
        // or error — keeps its slot busy until that notification arrives.
        if (slot < ZC_SLOTS and more) self.zc_pending |= bit(slot);

        self.flags.send_busy = false;
        if (self.sctx != NO_CTX) {
            env.sends.contexts.free(self.sctx);
            self.sctx = NO_CTX;
        }

        if (cqe.res < 0) return self.refused(env, slot, cqe.err(), more);

        // A zero-copy submission that reported no pending notification owns
        // nothing, so its buffers are reclaimed inline like an ordinary send.
        // Its bytes still went out on a zero-copy submission and are counted
        // as such: `zc_bytes` measures what the knob was asked to carry.
        if (slot < ZC_SLOTS) env.stats.zc_bytes.add(@intCast(cqe.res));
        // Evidence-only (Issue 77 NIC payoff contract §5): bytes that left on a
        // zero-copy submission still owing its notification prove this slot
        // carried a send. Selection, copying sends, errors and notifications
        // never reach here; a zero-byte completion proves nothing.
        if (metrics.SLOT_USED_MASK) {
            if (slot < ZC_SLOTS and more and cqe.res > 0) env.stats.zc_slot_used.set(@intCast(slot));
        }
        const hold: ?u16 = if (slot < ZC_SLOTS and more) slot else null;
        zcHeld(env).add(self.consume(env, @intCast(cqe.res), hold));
        return .sent;
    }

    /// A send's error completion: no bytes moved, so the backlog is intact.
    fn refused(self: *SendPipeline, env: Env, slot: u16, err: linux.E, more: bool) Next {
        switch (err) {
            .CANCELED => return .cancelled,
            // Nothing was consumed and the backlog is intact, but nothing
            // else re-kicks a direction whose send just vanished — without
            // this the relay stalls until an unrelated completion or the
            // idle reap (#30).
            //
            // EAGAIN is the same (#185): io_uring polls a full socket for a
            // request 128 times at most, and then lets a kernel worker try
            // once, whose EAGAIN is final. Sent again, it is polled for anew.
            .INTR, .AGAIN => return .retry,
            .INVAL => {
                // Unreachable at the 6.12 floor (ADR-0027). Removing it is #100:
                // payoff-contract gate E3 reads zc_unreported.
                // IORING_SEND_ZC_REPORT_USAGE is Linux 6.2: an older kernel
                // rejects the SQE at prep, so no bytes moved and the backlog
                // is intact. Every send submitted with the flag in the same
                // batch fails the same way, so the test is this send's own
                // bit, not the worker's: drop the flag for the worker, say
                // so once, and reissue — zero-copy still applies, `zc_copied`
                // just stops meaning anything and `zc_unreported` says so
                // (issue #59). An EINVAL on a send without the flag is
                // genuine.
                if (slot < ZC_SLOTS and self.flags.zc_reported) {
                    if (!env.sends.report_usage) return .retry;
                    env.sends.report_usage = false;
                    return .downgraded;
                }
                return .{ .failed = .INVAL };
            },
            .NOMEM => {
                if (slot < ZC_SLOTS) {
                    // The kernel refusing more pinned pages — io_uring's memlock
                    // accounting, see `zc_enomem`'s doc in metrics.zig (#26,
                    // #59): transient pressure, the moral equivalent of
                    // ENOBUFS, not a socket failure — closing here killed
                    // healthy connections under load (#26). No bytes moved (a
                    // failed zero-copy send is all-or-nothing), the backlog is
                    // intact and the slot was never filled, so fall back to
                    // copying sends for this direction until the notification
                    // of a send that did pin pages — or, nothing owed on any
                    // slot, the next submit — clears the backoff. The refused
                    // send's own notification is still owed when this CQE
                    // carries F_MORE: the kernel allocates it before the
                    // accounting that fails and flushes it behind the error
                    // (v6.12 and v6.17 both). `zc_pending` already holds the
                    // slot for it; mark it so that notification clears the mark
                    // and not the backoff, which it would otherwise do one
                    // copying send later (#61). Without F_MORE nothing is
                    // owed, and the submit lifts the backoff itself once no
                    // other slot is pending.
                    env.stats.zc_enomem.inc();
                    self.flags.zc_backoff = true;
                    if (more) self.zc_failed |= bit(slot);
                    return .retry;
                }
                // A plain send has no zero-copy accounting to blame; treat
                // ENOMEM there as the genuine failure it is.
                return .{ .failed = .NOMEM };
            },
            else => return .{ .failed = err },
        }
    }

    /// Advance the backlog by the `n0` bytes a send carried. Without a hold
    /// slot, whole buffers go back to the ring; with one, they park on that
    /// slot's chain until its notification. Returns the payload bytes parked,
    /// for the caller to settle the direction's zero-copy hold gauge.
    fn consume(self: *SendPipeline, env: Env, n0: u32, hold: ?u16) u32 {
        // `send_busy` is the slot's reservation — the pick site in `submit` (#22).
        if (hold) |s| std.debug.assert(self.zc[s] == NILB);
        var n = n0;
        var zhead: u16 = if (hold) |s| self.zc[s] else NILB;
        var parked: u32 = 0;
        while (n > 0 and self.head != NILB) {
            const b = self.head;
            const avail = env.br.len[b];
            if (n >= avail) {
                n -= avail;
                self.head = env.br.next[b];
                if (self.head == NILB) self.tail = NILB;
                if (hold != null) {
                    // Parked bytes stay in `queued` until the notification:
                    // pinned relay memory is exactly the footprint `recv_high`
                    // exists to bound, and excluding it was issue #20. The
                    // notification path settles it.
                    env.br.next[b] = zhead;
                    zhead = b;
                    self.recordBuffer(env, .buffer_owned, b, avail, .zc_held, self.partialPrefixBytes(b), hold);
                    parked += avail;
                } else {
                    self.queued -= avail;
                    _ = self.releaseBuffer(env, b, avail, null);
                }
            } else {
                // A zero-copy send that ends inside a buffer leaves its sent
                // prefix kernel-referenced while the buffer stays in the
                // backlog. Pin it: whatever chain the buffer moves through from
                // here, its release to the kernel defers until this slot's
                // notification says the prefix is off the wire (#24). The
                // counter keeps measuring how often the hazard arms.
                if (hold) |s2| {
                    std.debug.assert(self.zc_pin[s2] == NILB);
                    env.br.pin(b);
                    self.zc_pin[s2] = b;
                    if (evidence_enabled) self.evidence_prefix[s2] = n;
                    self.recordBuffer(env, .buffer_pinned, b, avail, .partial_prefix, n, s2);
                    env.stats.zc_partial.inc();
                }
                env.br.off[b] += n;
                env.br.len[b] -= n;
                self.queued -= n;
                n = 0;
            }
        }
        if (hold) |s| self.zc[s] = zhead;
        return parked;
    }

    /// Release a slot's parked chain and settle the direction's hold gauge.
    /// Returns the payload bytes it held.
    fn releaseHeldChain(self: *SendPipeline, env: Env, slot: ?u16, head: u16) u64 {
        const bytes = self.releaseChain(env, slot, head);
        zcHeld(env).add(-@as(i64, @intCast(bytes)));
        return bytes;
    }

    /// Release a whole chain, buffer by buffer, and record it as one
    /// `chain_released`. Returns the payload bytes it held: the walk consumes
    /// the links that could count them afterwards.
    fn releaseChain(self: *SendPipeline, env: Env, slot: ?u16, head: u16) u64 {
        var b = head;
        var bytes: u64 = 0;
        var any_deferred = false;
        while (b != NILB) {
            const next = env.br.next[b];
            const len = env.br.len[b];
            if (self.releaseBuffer(env, b, len, slot)) any_deferred = true;
            bytes += len;
            b = next;
        }
        _ = self.record(env, .{
            .kind = .chain_released,
            .whole_chain_bytes = @intCast(bytes),
            .ownership = if (any_deferred) .partial_prefix else .ring,
            .slot = if (slot) |s| @intCast(s) else null,
        });
        return bytes;
    }

    /// Give buffer `b`, holding `len` payload bytes, back to the ring; or,
    /// while a partial send's prefix still pins it, leave that to the last
    /// unpin. Records which, and returns whether the release was deferred.
    fn releaseBuffer(self: *SendPipeline, env: Env, b: u16, len: u32, slot: ?u16) bool {
        const deferred = env.br.pins[b] != 0;
        env.br.release(b);
        self.held -= 1;
        self.recordBuffer(env, if (deferred) .buffer_release_deferred else .buffer_released, b, len, if (deferred) .partial_prefix else .ring, if (deferred) self.partialPrefixBytes(b) else null, slot);
        return deferred;
    }

    fn pinMask(self: *const SendPipeline) u8 {
        var mask: u8 = 0;
        for (self.zc_pin, 0..) |bid, i| {
            if (bid != NILB) mask |= @as(u8, 1) << @intCast(i);
        }
        return mask;
    }

    fn partialPrefixBytes(self: *const SendPipeline, bid: u16) ?u32 {
        if (!evidence_enabled) return null;
        var total: u32 = 0;
        var found = false;
        for (self.zc_pin, self.evidence_prefix) |pinned, bytes| {
            if (pinned == bid) {
                total += bytes orelse return null;
                found = true;
            }
        }
        return if (found) total else null;
    }

    fn ownershipAfterUnpin(self: *const SendPipeline, br: *const BufRing, bid: u16, was_deferred: bool) evidence.Ownership {
        if (!evidence_enabled) return .queued;
        if (was_deferred) return if (br.pins[bid] == 0) .ring else .partial_prefix;
        // A later send may have moved this buffer out of the backlog while the
        // earlier prefix was pinned. Its chain still owns it after the unpin.
        for (self.zc) |head| {
            var b = head;
            while (b != NILB) : (b = br.next[b]) {
                if (b == bid) return .zc_held;
            }
        }
        return if (br.pins[bid] != 0) .partial_prefix else .queued;
    }

    fn recordBuffer(
        self: *const SendPipeline,
        env: Env,
        kind: evidence.Kind,
        bid: u16,
        bytes: u32,
        ownership: evidence.Ownership,
        partial_prefix_bytes: ?u32,
        slot: ?u16,
    ) void {
        if (!evidence_enabled) return;
        _ = self.record(env, .{
            .kind = kind,
            .buffer_id = bid,
            .payload_bytes = bytes,
            .ownership = ownership,
            .partial_prefix_bytes = partial_prefix_bytes,
            .pin_count = env.br.pins[bid],
            .slot = if (slot) |s| @intCast(s) else null,
        });
    }

    /// Record `event`, about this pipeline's direction, stamped with what
    /// every such record carries: the connection's identity and reference
    /// count, and this pipeline's slot state. The relay's receive side
    /// records through here too. Returns the record's sequence if it was
    /// kept; a build without evidence records nothing.
    pub fn record(self: *const SendPipeline, env: Env, event: evidence.Event) ?u64 {
        if (!evidence_enabled) return null;
        var stamped = event;
        stamped.connection = env.connection;
        stamped.generation = env.generation;
        stamped.direction = env.direction;
        stamped.refs = env.refs.*;
        stamped.zc_pending = self.zc_pending;
        stamped.zc_failed = self.zc_failed;
        stamped.zc_pin = self.pinMask();
        return env.trace.record(stamped);
    }
};

/// The direction's zero-copy hold gauge: 0 is client→upstream
/// (`zc_held_up`). Semantics on the field docs in metrics.zig.
fn zcHeld(env: Env) *metrics.Gauge {
    return if (env.direction == 0) &env.stats.zc_held_up else &env.stats.zc_held_down;
}

fn chainBytes(br: *const BufRing, head: u16) u32 {
    var b = head;
    var bytes: u32 = 0;
    while (b != NILB) {
        bytes += br.len[b];
        b = br.next[b];
    }
    return bytes;
}

inline fn hasMore(cqe: linux.io_uring_cqe) bool {
    return (cqe.flags & linux.IORING_CQE_F_MORE) != 0;
}

inline fn bit(slot: u16) u8 {
    return @as(u8, 1) << @intCast(slot);
}

// ---------------------------------------------------------------------------
// tests
// ---------------------------------------------------------------------------

const testing = std.testing;

/// A pipeline's surroundings, as a test drives them: a buffer ring no kernel
/// reads (`BufRing.layOut`), the worker's shared send state over a few
/// scatter/gather contexts, its counters, and one connection's reference
/// count. Both directions share it, as they share a connection. The kernel's
/// side is the test's: it hands out buffers with data in them (`receive`),
/// takes submissions (`send`) and completes them (`complete`), and reads
/// back what the pipeline gave the ring (`released`).
fn Fixture(comptime count: u16, comptime bsize: u32) type {
    return struct {
        const Self = @This();
        const page = std.heap.page_size_min;

        entries: [count]linux.io_uring_buf align(page) = undefined,
        arena: [@as(usize, count) * bsize]u8 align(page) = undefined,
        meta: [BufRing.metaBytes(count)]u8 align(page) = undefined,
        contexts: [4]SendCtx = undefined,
        br: BufRing = .{},
        sends: PerWorker = .{},
        stats: metrics.Stats = .{},
        refs: u16 = 0,
        trace: if (evidence_enabled) evidence_linux.Trace else void = if (evidence_enabled) .{} else {},
        sqe: linux.io_uring_sqe = undefined,
        /// The next buffer id `receive` hands out, cycling through the ring.
        next_bid: u16 = 0,
        /// The absolute ring position up to which `released` has read.
        seen: u16 = 0,
        returned: [count]u16 = undefined,

        fn create() !*Self {
            const f = try testing.allocator.create(Self);
            f.* = .{};
            f.br.layOut(@ptrCast(&f.entries), &f.arena, &f.meta, count, bsize);
            f.sends.contexts.initBuffer(&f.contexts);
            f.seen = f.publishedTo();
            return f;
        }

        fn destroy(f: *Self) void {
            testing.allocator.destroy(f);
        }

        fn env(f: *Self, dir: u1) Env {
            return .{
                .br = &f.br,
                .sends = &f.sends,
                .stats = &f.stats,
                .refs = &f.refs,
                .connection = 7,
                .generation = 3,
                .direction = dir,
                .trace = if (evidence_enabled) &f.trace else {},
            };
        }

        /// The kernel fills the next buffer with `len` bytes and the relay
        /// hands it to `p`.
        fn receive(f: *Self, p: *SendPipeline, dir: u1, len: u32) u16 {
            const bid = f.next_bid;
            f.next_bid = (f.next_bid + 1) % count;
            p.arrived(f.env(dir), bid, len);
            return bid;
        }

        const Sent = struct {
            aux: u16,
            opcode: linux.IORING_OP,
            bytes: usize,
            chunks: usize,
            reports_usage: bool,
        };

        /// Submit what `p` sends next and read the SQE back.
        fn send(f: *Self, p: *SendPipeline, dir: u1, zerocopy_min: u32) Sent {
            // This ring-free adapter owns submissions as Worker does in the
            // relay; the module under test only reads the held count.
            f.refs += 1;
            const aux = p.submit(f.env(dir), &f.sqe, 7, zerocopy_min);
            var sent: Sent = .{
                .aux = aux,
                .opcode = f.sqe.opcode,
                .bytes = f.sqe.len,
                .chunks = 1,
                .reports_usage = f.sqe.ioprio & linux.IORING_SEND_ZC_REPORT_USAGE != 0,
            };
            if (f.sqe.opcode == .SENDMSG or f.sqe.opcode == .SENDMSG_ZC) {
                const msg: *const linux.msghdr_const = @ptrFromInt(f.sqe.addr);
                sent.chunks = msg.iovlen;
                sent.bytes = 0;
                for (msg.iov[0..msg.iovlen]) |v| sent.bytes += v.len;
            }
            return sent;
        }

        /// The kernel completes `p`'s send on `slot`.
        fn complete(f: *Self, p: *SendPipeline, dir: u1, slot: u16, res: i32, flags: u32) Next {
            const next = p.completed(f.env(dir), slot, .{ .user_data = 0, .res = res, .flags = flags });
            // The completion's own submission remains held through every
            // handler record, and the adapter drops it only on return.
            if (flags & MORE == 0) f.refs -= 1;
            return next;
        }

        fn publishedTo(f: *Self) u16 {
            return f.br.ring.tail +% f.br.pending;
        }

        /// The buffers given back to the ring since the last call, in order;
        /// valid until the next call.
        fn released(f: *Self) []const u16 {
            var n: usize = 0;
            const to = f.publishedTo();
            while (f.seen != to) : (f.seen +%= 1) {
                f.returned[n] = f.entries[f.seen & (count - 1)].bid;
                n += 1;
            }
            return f.returned[0..n];
        }
    };
}

const MORE = linux.IORING_CQE_F_MORE;
const NOTIF = linux.IORING_CQE_F_NOTIF;

fn errno(e: linux.E) i32 {
    return -@as(i32, @intCast(@backingInt(e)));
}

test "a backlog below the zero-copy threshold goes out as one copying send, released when it completes" {
    const f = try Fixture(32, 256).create();
    defer f.destroy();
    var p: SendPipeline = .{};
    try testing.expectEqual(Status.empty, p.status());

    const b = f.receive(&p, 0, 100);
    try testing.expectEqual(@as(u32, 100), p.queued);
    try testing.expectEqual(Status.ready, p.status());

    const sent = f.send(&p, 0, 4096);
    try testing.expectEqual(COPYING, sent.aux);
    try testing.expectEqual(linux.IORING_OP.SEND, sent.opcode);
    try testing.expectEqual(@as(usize, 100), sent.bytes);
    try testing.expectEqual(Status.busy, p.status());
    try testing.expectEqual(@as(?u16, COPYING), p.inFlight());
    try testing.expectEqual(@as(u16, 1), f.refs);

    try testing.expectEqual(Next.sent, f.complete(&p, 0, sent.aux, 100, 0));
    try testing.expectEqualSlices(u16, &.{b}, f.released());
    try testing.expectEqual(@as(u32, 0), p.queued);
    try testing.expectEqual(@as(u16, 0), f.refs);
    try testing.expectEqual(Status.empty, p.status());
    try testing.expectEqual(@as(?u16, null), p.inFlight());
    try testing.expectEqual(@as(u64, 0), f.stats.zerocopy_sends.get());
    try testing.expectEqual(@as(u64, 0), f.stats.zc_no_slot.get());
}

test "every record of a send carries its connection and the references it held at that step" {
    if (!evidence_enabled) return error.SkipZigTest;
    const f = try Fixture(32, 256).create();
    defer f.destroy();
    var storage: [16]evidence.Record = undefined;
    f.trace.recorder = evidence.Recorder.init(0, &storage);
    var p: SendPipeline = .{};

    _ = f.receive(&p, 1, 64);
    _ = f.send(&p, 1, 64);
    _ = f.complete(&p, 1, 0, 64, MORE);
    _ = f.complete(&p, 1, 0, 0, NOTIF);
    _ = f.receive(&p, 1, 10);
    _ = f.send(&p, 1, 4096);
    _ = f.complete(&p, 1, COPYING, 10, 0);

    // A send holds one reference from its submission through its handler;
    // dispatch's drop follows all of the final handler's records.
    const expected = [_]struct { evidence.Kind, u16 }{
        .{ .buffer_owned, 0 },
        .{ .send_selected, 1 },
        .{ .send_completed, 1 },
        .{ .buffer_owned, 1 },
        .{ .notification_completed, 1 },
        .{ .buffer_released, 1 },
        .{ .chain_released, 1 },
        .{ .notification_released, 1 },
        .{ .buffer_owned, 0 },
        .{ .send_selected, 1 },
        .{ .send_completed, 1 },
        .{ .buffer_released, 1 },
    };
    const records = f.trace.recorder.records();
    try testing.expectEqual(expected.len, records.len);
    for (expected, records) |want, got| {
        try testing.expectEqual(want[0], got.event.kind);
        try testing.expectEqual(@as(?u16, want[1]), got.event.refs);
        try testing.expectEqual(@as(?u32, 7), got.event.connection);
        try testing.expectEqual(@as(?u16, 3), got.event.generation);
        try testing.expectEqual(@as(?u1, 1), got.event.direction);
    }
    // The parked buffer's record sees its slot owed, and the release
    // record sees the slot free again.
    try testing.expectEqual(evidence.Ownership.zc_held, records[3].event.ownership.?);
    try testing.expectEqual(@as(?u8, 1), records[3].event.zc_pending);
    try testing.expectEqual(@as(?u8, 0), records[7].event.zc_pending);
    try testing.expect(f.trace.recorder.summary().loss_free);
}

test "a zero-copy send holds its bytes and its reference until its notification" {
    const f = try Fixture(32, 256).create();
    defer f.destroy();
    var p: SendPipeline = .{};
    const b = f.receive(&p, 1, 200);

    const sent = f.send(&p, 1, 128);
    try testing.expectEqual(@as(u16, 0), sent.aux);
    try testing.expectEqual(linux.IORING_OP.SEND_ZC, sent.opcode);
    try testing.expectEqual(@as(usize, 200), sent.bytes);
    try testing.expect(sent.reports_usage);
    try testing.expectEqual(@as(u64, 1), f.stats.zerocopy_sends.get());

    // The bytes went out, but the kernel still sends from the buffer: it
    // parks on slot 0, still counted against the receive bound (ADR-0017),
    // and the send keeps its reference until the notification.
    try testing.expectEqual(Next.sent, f.complete(&p, 1, sent.aux, 200, MORE));
    try testing.expectEqual(@as(usize, 0), f.released().len);
    try testing.expectEqual(@as(u32, 200), p.queued);
    try testing.expectEqual(@as(i64, 200), f.stats.zc_held_down.get());
    try testing.expectEqual(@as(i64, 0), f.stats.zc_held_up.get());
    try testing.expectEqual(@as(u64, 200), f.stats.zc_bytes.get());
    try testing.expectEqual(@as(u16, 1), f.refs);
    try testing.expectEqual(Snapshot{ .zc_pending = 1, .zc_failed = 0, .zc_pin = 0 }, p.snapshot());
    try testing.expectEqual(Status.empty, p.status());

    try testing.expectEqual(Next.released, f.complete(&p, 1, sent.aux, 0, NOTIF));
    try testing.expectEqualSlices(u16, &.{b}, f.released());
    try testing.expectEqual(@as(u32, 0), p.queued);
    try testing.expectEqual(@as(i64, 0), f.stats.zc_held_down.get());
    try testing.expectEqual(@as(u16, 0), f.refs);
    try testing.expectEqual(Snapshot{ .zc_pending = 0, .zc_failed = 0, .zc_pin = 0 }, p.snapshot());
    try testing.expectEqual(@as(u64, 0), f.stats.zc_copied.get());
}

test "a slot stays busy until its notification, even when its send parked nothing" {
    const f = try Fixture(32, 256).create();
    defer f.destroy();
    var p: SendPipeline = .{};
    const b = f.receive(&p, 0, 256);

    // The send ends inside its only buffer: it parks no whole buffer on slot
    // 0, but slot 0's notification is owed all the same.
    try testing.expectEqual(@as(u16, 0), f.send(&p, 0, 1).aux);
    try testing.expectEqual(Next.sent, f.complete(&p, 0, 0, 100, MORE));
    try testing.expectEqual(Snapshot{ .zc_pending = 0b01, .zc_failed = 0, .zc_pin = 0b01 }, p.snapshot());

    // So the next send takes slot 1: reusing slot 0 would let its
    // notification release this send's buffers (#24).
    try testing.expectEqual(@as(u16, 1), f.send(&p, 0, 1).aux);
    try testing.expectEqual(Next.sent, f.complete(&p, 0, 1, 156, MORE));
    try testing.expectEqual(Snapshot{ .zc_pending = 0b11, .zc_failed = 0, .zc_pin = 0b01 }, p.snapshot());

    // Slot 0's notification frees slot 0 and nothing else: the buffer stays
    // parked on slot 1.
    try testing.expectEqual(Next.released, f.complete(&p, 0, 0, 0, NOTIF));
    try testing.expectEqual(@as(usize, 0), f.released().len);
    try testing.expectEqual(Snapshot{ .zc_pending = 0b10, .zc_failed = 0, .zc_pin = 0 }, p.snapshot());
    _ = f.receive(&p, 0, 64);
    try testing.expectEqual(@as(u16, 0), f.send(&p, 0, 1).aux);

    try testing.expectEqual(Next.released, f.complete(&p, 0, 1, 0, NOTIF));
    try testing.expectEqualSlices(u16, &.{b}, f.released());
}

test "with every slot owed, an eligible send goes out copying and counts as zc_no_slot" {
    const f = try Fixture(32, 256).create();
    defer f.destroy();
    var p: SendPipeline = .{};
    var slot: u16 = 0;
    while (slot < ZC_SLOTS) : (slot += 1) {
        _ = f.receive(&p, 0, 100);
        try testing.expectEqual(slot, f.send(&p, 0, 64).aux);
        try testing.expectEqual(Next.sent, f.complete(&p, 0, slot, 100, MORE));
    }
    try testing.expectEqual(@as(u64, ZC_SLOTS), f.stats.zerocopy_sends.get());

    _ = f.receive(&p, 0, 100);
    const fallback = f.send(&p, 0, 64);
    try testing.expectEqual(COPYING, fallback.aux);
    try testing.expectEqual(linux.IORING_OP.SEND, fallback.opcode);
    try testing.expectEqual(@as(u64, 1), f.stats.zc_no_slot.get());
    try testing.expectEqual(Next.sent, f.complete(&p, 0, COPYING, 100, 0));
    // A send below the threshold was never eligible: it counts in neither.
    _ = f.receive(&p, 0, 10);
    try testing.expectEqual(COPYING, f.send(&p, 0, 64).aux);
    try testing.expectEqual(@as(u64, 1), f.stats.zc_no_slot.get());
    try testing.expectEqual(Next.sent, f.complete(&p, 0, COPYING, 10, 0));

    // A notification frees exactly its own slot, and the next eligible send
    // takes it.
    try testing.expectEqual(Next.released, f.complete(&p, 0, 2, 0, NOTIF));
    _ = f.receive(&p, 0, 100);
    try testing.expectEqual(@as(u16, 2), f.send(&p, 0, 64).aux);
}

test "a partial zero-copy send pins its buffer, which a later send drains but only the notification releases" {
    const f = try Fixture(32, 256).create();
    defer f.destroy();
    var p: SendPipeline = .{};
    const b = f.receive(&p, 0, 128);

    try testing.expectEqual(@as(u16, 0), f.send(&p, 0, 100).aux);
    try testing.expectEqual(Next.sent, f.complete(&p, 0, 0, 32, MORE));
    try testing.expectEqual(@as(u8, 1), f.br.pins[b]);
    try testing.expectEqual(@as(u64, 1), f.stats.zc_partial.get());
    try testing.expectEqual(@as(u32, 96), p.queued);

    // The rest, 96 bytes from offset 32, is under the threshold: it goes
    // out copying and drains the buffer.
    const rest = f.send(&p, 0, 100);
    try testing.expectEqual(COPYING, rest.aux);
    try testing.expectEqual(@as(usize, 96), rest.bytes);
    try testing.expectEqual(@intFromPtr(f.br.data(b).ptr) + 32, f.sqe.addr);
    try testing.expectEqual(Next.sent, f.complete(&p, 0, COPYING, 96, 0));
    try testing.expectEqual(@as(u32, 0), p.queued);
    // Released, but the kernel still sends slot 0's prefix from it: the
    // release waits for the notification (ADR-0018).
    try testing.expectEqual(@as(usize, 0), f.released().len);
    try testing.expectEqual(@as(u8, 1), f.br.deferred[b]);

    try testing.expectEqual(Next.released, f.complete(&p, 0, 0, 0, NOTIF));
    try testing.expectEqualSlices(u16, &.{b}, f.released());
    try testing.expectEqual(@as(u8, 0), f.br.pins[b]);
}

test "a send coalesces at most 16 buffers, in one SENDMSG with a borrowed context" {
    const f = try Fixture(32, 256).create();
    defer f.destroy();
    var p: SendPipeline = .{};
    var bids: [19]u16 = undefined;
    for (bids[0..17]) |*bid| bid.* = f.receive(&p, 0, 10);

    const first = f.send(&p, 0, 0);
    try testing.expectEqual(linux.IORING_OP.SENDMSG, first.opcode);
    try testing.expectEqual(@as(usize, 16), first.chunks);
    try testing.expectEqual(@as(usize, 160), first.bytes);
    try testing.expectEqual(@as(u32, 1), f.sends.contexts.live);
    try testing.expectEqual(Next.sent, f.complete(&p, 0, COPYING, 160, 0));
    try testing.expectEqualSlices(u16, bids[0..16], f.released());
    try testing.expectEqual(@as(u32, 0), f.sends.contexts.live);

    // The seventeenth waited; two more join it in a zero-copy SENDMSG.
    for (bids[17..19]) |*bid| bid.* = f.receive(&p, 0, 10);
    const next = f.send(&p, 0, 30);
    try testing.expectEqual(linux.IORING_OP.SENDMSG_ZC, next.opcode);
    try testing.expectEqual(@as(u16, 0), next.aux);
    try testing.expectEqual(@as(usize, 3), next.chunks);
    try testing.expectEqual(@as(usize, 30), next.bytes);
    try testing.expectEqual(Next.sent, f.complete(&p, 0, 0, 30, MORE));
    try testing.expectEqual(@as(u32, 0), f.sends.contexts.live);
}

test "with every scatter/gather context borrowed, a send carries the head buffer alone" {
    const f = try Fixture(32, 256).create();
    defer f.destroy();
    var p: SendPipeline = .{};
    while (f.sends.contexts.alloc()) |_| {}
    const b = f.receive(&p, 0, 10);
    _ = f.receive(&p, 0, 10);

    const sent = f.send(&p, 0, 0);
    try testing.expectEqual(linux.IORING_OP.SEND, sent.opcode);
    try testing.expectEqual(@as(usize, 10), sent.bytes);
    try testing.expectEqual(Next.sent, f.complete(&p, 0, COPYING, 10, 0));
    try testing.expectEqualSlices(u16, &.{b}, f.released());
    try testing.expectEqual(Status.ready, p.status());
}

test "a send adds no buffer once it carries 1 MiB" {
    const f = try Fixture(8, 256 * 1024).create();
    defer f.destroy();
    var p: SendPipeline = .{};
    for (0..5) |_| _ = f.receive(&p, 0, 256 * 1024);

    const sent = f.send(&p, 0, 0);
    try testing.expectEqual(linux.IORING_OP.SENDMSG, sent.opcode);
    try testing.expectEqual(@as(usize, 4), sent.chunks);
    try testing.expectEqual(@as(usize, 1 << 20), sent.bytes);
}

test "ENOMEM backs a direction off to copying until the notification of a send that pinned pages" {
    const f = try Fixture(32, 256).create();
    defer f.destroy();
    var p: SendPipeline = .{};
    const b0 = f.receive(&p, 0, 100);
    try testing.expectEqual(@as(u16, 0), f.send(&p, 0, 64).aux);
    try testing.expectEqual(Next.sent, f.complete(&p, 0, 0, 100, MORE));

    // The kernel refuses slot 1's pages, and flushes that send's own
    // notification behind the failure (F_MORE): the slot stays owed.
    const b1 = f.receive(&p, 0, 100);
    try testing.expectEqual(@as(u16, 1), f.send(&p, 0, 64).aux);
    try testing.expectEqual(Next.retry, f.complete(&p, 0, 1, errno(.NOMEM), MORE));
    try testing.expectEqual(@as(u64, 1), f.stats.zc_enomem.get());
    try testing.expectEqual(Snapshot{ .zc_pending = 0b11, .zc_failed = 0b10, .zc_pin = 0 }, p.snapshot());
    try testing.expectEqual(@as(u32, 200), p.queued);
    try testing.expectEqual(@as(u16, 2), f.refs);

    // Backed off, the retry goes out copying; an ineligible send is not a
    // lost slot.
    try testing.expectEqual(COPYING, f.send(&p, 0, 64).aux);
    try testing.expectEqual(@as(u64, 0), f.stats.zc_no_slot.get());
    try testing.expectEqual(Next.sent, f.complete(&p, 0, COPYING, 100, 0));
    try testing.expectEqualSlices(u16, &.{b1}, f.released());

    // The refused send's notification frees its slot, but that send pinned
    // nothing: it lifts no backoff, and the copy it reports never happened.
    const copied: i32 = @bitCast(@as(u32, linux.IORING_NOTIF_USAGE_ZC_COPIED));
    try testing.expectEqual(Next.released, f.complete(&p, 0, 1, copied, NOTIF));
    try testing.expectEqual(Snapshot{ .zc_pending = 0b01, .zc_failed = 0, .zc_pin = 0 }, p.snapshot());
    try testing.expectEqual(@as(u64, 0), f.stats.zc_copied.get());
    const b2 = f.receive(&p, 0, 100);
    try testing.expectEqual(COPYING, f.send(&p, 0, 64).aux);
    try testing.expectEqual(Next.sent, f.complete(&p, 0, COPYING, 100, 0));
    try testing.expectEqualSlices(u16, &.{b2}, f.released());

    // Slot 0's send pinned pages: its notification lifts the backoff.
    try testing.expectEqual(Next.released, f.complete(&p, 0, 0, copied, NOTIF));
    try testing.expectEqualSlices(u16, &.{b0}, f.released());
    try testing.expectEqual(@as(u64, 1), f.stats.zc_copied.get());
    _ = f.receive(&p, 0, 100);
    try testing.expectEqual(@as(u16, 0), f.send(&p, 0, 64).aux);
}

test "with no notification owed, the next send lifts an ENOMEM backoff itself" {
    const f = try Fixture(32, 256).create();
    defer f.destroy();
    var p: SendPipeline = .{};
    _ = f.receive(&p, 0, 100);

    // The refused send's own notification is owed, and the chains are all
    // empty: the backoff holds while that notification is, and copying
    // carries the bytes meanwhile (#61).
    try testing.expectEqual(@as(u16, 0), f.send(&p, 0, 64).aux);
    try testing.expectEqual(Next.retry, f.complete(&p, 0, 0, errno(.NOMEM), MORE));
    try testing.expectEqual(COPYING, f.send(&p, 0, 64).aux);
    try testing.expectEqual(Next.sent, f.complete(&p, 0, COPYING, 100, 0));
    // That notification lifts nothing, but leaves nothing owed, so nothing
    // could lift the backoff but the next send: it goes zero-copy again.
    try testing.expectEqual(Next.released, f.complete(&p, 0, 0, 0, NOTIF));
    _ = f.receive(&p, 0, 100);
    try testing.expectEqual(@as(u16, 0), f.send(&p, 0, 64).aux);

    // Refused with no notification behind it at all: the very next send
    // lifts the backoff.
    try testing.expectEqual(Next.retry, f.complete(&p, 0, 0, errno(.NOMEM), 0));
    try testing.expectEqual(Snapshot{ .zc_pending = 0, .zc_failed = 0, .zc_pin = 0 }, p.snapshot());
    try testing.expectEqual(@as(u16, 0), f.refs);
    try testing.expectEqual(@as(u16, 0), f.send(&p, 0, 64).aux);
}

test "EINVAL on a send that asked for usage reports stops the worker asking, and the send is retried" {
    const f = try Fixture(32, 256).create();
    defer f.destroy();
    var up: SendPipeline = .{};
    var down: SendPipeline = .{};
    _ = f.receive(&up, 0, 100);
    _ = f.receive(&down, 1, 100);
    // Both directions ask, as every send does in the batch that first meets
    // a kernel below 6.2, and the kernel refuses both.
    const a = f.send(&up, 0, 64);
    const b = f.send(&down, 1, 64);
    try testing.expect(a.reports_usage and b.reports_usage);
    try testing.expectEqual(Next.downgraded, f.complete(&up, 0, a.aux, errno(.INVAL), 0));
    try testing.expect(!f.sends.report_usage);
    // The worker has said so already; the other refusal is just retried.
    try testing.expectEqual(Next.retry, f.complete(&down, 1, b.aux, errno(.INVAL), 0));
    try testing.expectEqual(Status.ready, up.status());
    try testing.expectEqual(@as(u32, 100), up.queued);
    try testing.expectEqual(@as(u16, 0), f.refs);

    // Zero-copy still applies; its sends just stop asking.
    const again = f.send(&up, 0, 64);
    try testing.expectEqual(@as(u16, 0), again.aux);
    try testing.expect(!again.reports_usage);
    try testing.expectEqual(@as(u64, 1), f.stats.zc_unreported.get());
    // An EINVAL on a send that did not ask is genuine.
    try testing.expectEqual(Next{ .failed = .INVAL }, f.complete(&up, 0, again.aux, errno(.INVAL), 0));
}

test "teardown cancels the send in flight by the aux word its submission carried" {
    const f = try Fixture(32, 256).create();
    defer f.destroy();
    var p: SendPipeline = .{};
    try testing.expectEqual(@as(?u16, null), p.inFlight());
    _ = f.receive(&p, 0, 100);

    // A zero-copy send's user_data carries its slot, not COPYING (#21).
    const zc = f.send(&p, 0, 64);
    try testing.expectEqual(@as(?u16, 0), p.inFlight());
    try testing.expectEqual(Next.cancelled, f.complete(&p, 0, zc.aux, errno(.CANCELED), 0));
    try testing.expectEqual(@as(?u16, null), p.inFlight());

    _ = f.send(&p, 0, 4096);
    try testing.expectEqual(@as(?u16, COPYING), p.inFlight());
}

test "an interrupted send is retried, and a peer's reset or a copying send's ENOMEM fails it" {
    const f = try Fixture(32, 256).create();
    defer f.destroy();
    var p: SendPipeline = .{};
    _ = f.receive(&p, 0, 100);

    // Nothing moved: without a retry the direction would stall (#30).
    var s = f.send(&p, 0, 64);
    try testing.expectEqual(Next.retry, f.complete(&p, 0, s.aux, errno(.INTR), 0));
    try testing.expectEqual(Status.ready, p.status());
    try testing.expectEqual(@as(u32, 100), p.queued);

    // A copying send has no zero-copy accounting to blame.
    s = f.send(&p, 0, 4096);
    try testing.expectEqual(Next{ .failed = .NOMEM }, f.complete(&p, 0, s.aux, errno(.NOMEM), 0));
    try testing.expectEqual(@as(u64, 0), f.stats.zc_enomem.get());

    s = f.send(&p, 0, 64);
    try testing.expectEqual(Next{ .failed = .CONNRESET }, f.complete(&p, 0, s.aux, errno(.CONNRESET), 0));
    try testing.expectEqual(@as(u16, 0), f.refs);
}

test "freeing the connection gives back every buffer the pipeline still holds" {
    const f = try Fixture(32, 256).create();
    defer f.destroy();
    var p: SendPipeline = .{};
    const b0 = f.receive(&p, 0, 100);
    const b1 = f.receive(&p, 0, 100);
    // One send parks b0 and pins b1's first half.
    try testing.expectEqual(linux.IORING_OP.SENDMSG_ZC, f.send(&p, 0, 64).opcode);
    try testing.expectEqual(Next.sent, f.complete(&p, 0, 0, 150, MORE));
    try testing.expectEqual(Next.released, f.complete(&p, 0, 0, 0, NOTIF));
    try testing.expectEqualSlices(u16, &.{b0}, f.released());
    const b2 = f.receive(&p, 0, 30);
    try testing.expectEqual(@as(u16, 0), f.refs);

    p.freed(f.env(0));
    try testing.expectEqualSlices(u16, &.{ b1, b2 }, f.released());
    try testing.expectEqual(@as(u32, 0), f.br.held);
}
