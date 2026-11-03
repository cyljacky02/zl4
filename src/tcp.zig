//! tcp.zig — the TCP relay state machine.
//!
//! A connection is two independent half-duplex pipelines (`Dir`): direction 0
//! carries client→upstream, direction 1 carries upstream→client. Each owns one
//! multishot receive and at most one in-flight send, so flow control is a
//! purely local decision and neither half can starve the other.
//!
//! Lifetime is reference counted against outstanding submissions. A connection
//! is returned to the pool only once every SQE that named it has produced its
//! final completion, which makes use-after-free structurally impossible even
//! with multishot receives, zero-copy notifications and cancellations racing
//! each other. `Worker.submitFor` takes the reference as it submits, and
//! `dispatch` drops it once the completion's handler has returned.

const std = @import("std");
const build_options = @import("build_options");
const sys = @import("sys.zig");
const config = @import("config.zig");
const pool = @import("pool.zig");
const bufring = @import("bufring.zig");
const rearm = @import("rearm.zig");
const upstream = @import("upstream.zig");
const proxyproto = @import("proxyproto.zig");
const wrk = @import("worker.zig");
const metrics = @import("metrics.zig");
const evidence = @import("evidence.zig");

const linux = sys.linux;
const posix = sys.posix;
const Worker = wrk.Worker;
const UD = wrk.UD;
const NIL = pool.NIL;
const NILB = bufring.NIL;

/// Chunks coalesced into a single scatter/gather write.
pub const MAX_IOV = 16;
/// Bytes coalesced into a single write.
const MAX_SEND = 1 << 20;
/// Concurrent zero-copy transmits per direction. More than one keeps the
/// pipeline full while earlier notifications wait on TCP acknowledgements.
/// A chain that finds every slot owed is sent copying whatever its size
/// (`kick`). On a link-bound NIC relay, 32 KiB and 16 KiB thresholds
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

pub const State = enum(u8) { free = 0, connecting, active, closing };

pub const Flags = packed struct(u8) {
    send_busy: bool = false,
    /// Source half-closed.
    eof: bool = false,
    /// shutdown(dst, SHUT_WR) already issued.
    fin_sent: bool = false,
    /// Receive intentionally stopped: the peer is not draining fast enough.
    paused: bool = false,
    /// A zero-copy send on this direction failed with ENOMEM — io_uring's
    /// memlock accounting refusing more pinned pages, charged only to a
    /// process without CAP_IPC_LOCK (#26, #59). Sends fall back to copying
    /// until a notification for a send that pinned pages frees the
    /// accounting, or, with no notification owed on any slot
    /// (`zc_pending == 0`), until the next kick clears the flag itself. The
    /// refused send's own notification, owed whenever its failure CQE
    /// carried F_MORE, pinned nothing and lifts nothing: `zc_failed` marks
    /// its slot so that notification clears the mark instead (#61).
    zc_backoff: bool = false,
    /// The send in flight on this direction asked the kernel for zero-copy
    /// usage reporting (IORING_SEND_ZC_REPORT_USAGE). Read on EINVAL: a
    /// kernel below 6.2 refuses every SQE that carried the flag — all of
    /// them in the batch that first met it, not only the first — and each
    /// is reissued without it rather than closed (issue #59).
    zc_reported: bool = false,
    _rsv: u2 = 0,
};

pub const Dir = struct {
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
    evidence_prefix: if (wrk.evidence_enabled) [ZC_SLOTS]?u32 else void = if (wrk.evidence_enabled) @splat(null) else {},
    /// Sequence of the pause whose receive completion may arrive late. A
    /// zero value means the pause event was not retained.
    evidence_pause_sequence: if (wrk.evidence_enabled) u32 else void = if (wrk.evidence_enabled) 0 else {},
    /// Evidence-only: a receive that was armed when `pauseRecv` ran has not
    /// yet produced its final CQE, so its late completions still belong to
    /// that pause. `paused` cannot carry this — a send or notification that
    /// drains the backlog clears it under `recv_high` hysteresis while the
    /// old multishot receive is still armed, and the arrivals that pause
    /// cancellation is supposed to be observed against would then lose their
    /// correlation. Held per receive operation, not indefinitely: the
    /// operation's terminal CQE clears it before a new receive is armed.
    evidence_pause_open: if (wrk.evidence_enabled) bool else void = if (wrk.evidence_enabled) false else {},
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
    /// Scatter/gather context borrowed for a multi-chunk send.
    sctx: u32 = NIL,
    queued: u32 = 0,
    /// The in-flight send's aux word — the zero-copy slot, or 0xFFFF for a
    /// plain send. `user_data` carries it, so teardown must echo it exactly
    /// for a cancel to match; guessing 0xFFFF left every zero-copy send
    /// uncancellable (#21). Meaningful only while `send_busy`.
    send_aux: u16 = 0xFFFF,
    flags: Flags = .{},
    /// This direction's multishot receive; rearm.zig says when it is due.
    arm: rearm.Arm = .{},
};

pub const Conn = struct {
    free_next: u32 = 0,
    wheel_next: u32 = NIL,
    wheel_prev: u32 = NIL,
    wheel_slot: u32 = NIL,

    gen: u16 = 0,
    lid: u16 = 0,
    backend: u16 = upstream.NO_SERVER,
    /// Outstanding submissions naming this connection.
    refs: u16 = 0,

    fd_c: sys.fd_t = -1,
    fd_u: sys.fd_t = -1,

    state: State = .free,
    tries: u8 = 0,
    acquired: bool = false,
    /// The ring refused a submission for this connection; the next tick
    /// asks again for what its state still asks for (`retry`).
    refused: bool = false,
    /// A connect is in flight, its completion still to come. `.connecting`
    /// cannot say so once teardown has begun, and a connect the ring refused
    /// leaves a connection connecting with none.
    connect_armed: bool = false,

    last_ms: u64 = 0,
    peer: sys.Addr = .{},
    dirs: [2]Dir = .{ .{}, .{} },
};

inline fn srcFd(c: *const Conn, dir: u1) sys.fd_t {
    return if (dir == 0) c.fd_c else c.fd_u;
}
inline fn dstFd(c: *const Conn, dir: u1) sys.fd_t {
    return if (dir == 0) c.fd_u else c.fd_c;
}
inline fn recvUd(ci: u32, dir: u1, gen: u16) UD {
    return .{ .op = .tcp_recv, .idx = @intCast(ci), .dir = dir, .gen = gen };
}
inline fn sendUd(ci: u32, dir: u1, gen: u16, aux: u16) UD {
    return .{ .op = .tcp_send, .idx = @intCast(ci), .dir = dir, .gen = gen, .aux = aux };
}
/// The zero-copy hold gauge for this direction: 0 is client→upstream
/// (`zc_held_up`). Semantics on the field docs in metrics.zig.
inline fn zcHeld(w: *Worker, dir: u1) *metrics.Gauge {
    return if (dir == 0) &w.stats.zc_held_up else &w.stats.zc_held_down;
}
fn zcPinMask(d: *const Dir) u8 {
    var mask: u8 = 0;
    for (d.zc_pin, 0..) |bid, i| {
        if (bid != NILB) mask |= @as(u8, 1) << @intCast(i);
    }
    return mask;
}

fn chainBytes(w: *Worker, head: u16) u32 {
    var b = head;
    var bytes: u32 = 0;
    while (b != NILB) {
        bytes += w.br.len[b];
        b = w.br.next[b];
    }
    return bytes;
}

fn partialPrefixBytes(d: *const Dir, bid: u16) ?u32 {
    if (!wrk.evidence_enabled) return null;
    var total: u32 = 0;
    var found = false;
    for (d.zc_pin, d.evidence_prefix) |pinned, bytes| {
        if (pinned == bid) {
            total += bytes orelse return null;
            found = true;
        }
    }
    return if (found) total else null;
}

fn ownershipAfterUnpin(w: *Worker, d: *const Dir, bid: u16, was_deferred: bool) evidence.Ownership {
    if (!wrk.evidence_enabled) return .queued;
    if (was_deferred) return if (w.br.pins[bid] == 0) .ring else .partial_prefix;
    // A later send may have moved this buffer out of the backlog while the
    // earlier prefix was pinned. Its chain still owns it after the unpin.
    for (d.zc) |head| {
        var b = head;
        while (b != NILB) : (b = w.br.next[b]) {
            if (b == bid) return .zc_held;
        }
    }
    return if (w.br.pins[bid] != 0) .partial_prefix else .queued;
}

fn recordBufferEvent(
    w: *Worker,
    kind: evidence.Kind,
    ci: u32,
    dir: u1,
    d: *const Dir,
    bid: u16,
    bytes: u32,
    ownership: evidence.Ownership,
    partial_prefix_bytes: ?u32,
    slot: ?u16,
) void {
    if (!wrk.evidence_enabled) return;
    const c = w.conns.at(ci);
    _ = w.recordEvidence(.{
        .kind = kind,
        .buffer_id = bid,
        .payload_bytes = bytes,
        .ownership = ownership,
        .partial_prefix_bytes = partial_prefix_bytes,
        .pin_count = w.br.pins[bid],
        .zc_pin = zcPinMask(d),
        .connection = ci,
        .generation = c.gen,
        .slot = if (slot) |s| @intCast(s) else null,
        .direction = dir,
        .refs = c.refs,
        .zc_pending = d.zc_pending,
        .zc_failed = d.zc_failed,
    });
}

/// Retain per-buffer release evidence and settle the direction's hold gauge.
fn releaseHeldChain(w: *Worker, ci: u32, dir: u1, slot: ?u16, head: u16) u64 {
    const c = w.conns.at(ci);
    const d = &c.dirs[dir];
    var b = head;
    var bytes: u64 = 0;
    var any_deferred = false;
    while (b != NILB) {
        const next = w.br.next[b];
        const len = w.br.len[b];
        const deferred = w.br.pins[b] != 0;
        any_deferred = any_deferred or deferred;
        bytes += len;
        w.br.release(b);
        recordBufferEvent(w, if (deferred) .buffer_release_deferred else .buffer_released, ci, dir, d, b, len, if (deferred) .partial_prefix else .ring, if (deferred) partialPrefixBytes(d, b) else null, slot);
        b = next;
    }
    zcHeld(w, dir).add(-@as(i64, @intCast(bytes)));
    _ = w.recordEvidence(.{
        .kind = .chain_released,
        .whole_chain_bytes = @intCast(bytes),
        .ownership = if (any_deferred) .partial_prefix else .ring,
        .connection = ci,
        .generation = c.gen,
        .slot = if (slot) |s| @intCast(s) else null,
        .direction = dir,
        .refs = c.refs,
        .zc_pending = d.zc_pending,
        .zc_failed = d.zc_failed,
        .zc_pin = zcPinMask(d),
    });
    return bytes;
}

// ---------------------------------------------------------------------------
// completion dispatch
// ---------------------------------------------------------------------------

pub fn dispatch(w: *Worker, ud: UD, cqe: linux.io_uring_cqe) void {
    const ci: u32 = ud.idx;
    const c = w.conns.at(ci);
    if (c.gen != ud.gen or c.state == .free) {
        // A completion for an object that has already been recycled — the
        // one signal that the refcount invariant (ADR-0006) has failed.
        // Counted and logged in noteStale; return any buffer it carries so
        // the pool cannot bleed.
        wrk.noteStale(w, "conn", ci, ud, c.gen, c.state == .free, @tagName(c.state));
        if (ud.op == .tcp_send and (cqe.flags & linux.IORING_CQE_F_NOTIF) != 0) {
            // The object is intentionally not dereferenced: a stale
            // notification proves the lifetime invariant failed, so record
            // its target identity and leave the missing release visible.
            _ = w.recordEvidence(.{
                .kind = .notification_completed,
                .connection = ci,
                .generation = ud.gen,
                .direction = ud.dir,
                .slot = if (ud.aux < ZC_SLOTS) @intCast(ud.aux) else null,
                .result = cqe.res,
                .cqe_flags = cqe.flags,
            });
        }
        if (wrk.bufferOf(cqe)) |bid| {
            // A stale bundle completion consumed a whole span, not just the
            // named buffer — releasing only the first would leak the rest
            // out of both the kernel's and our accounting.
            if (w.shared.cfg.recv_bundle and ud.op == .tcp_recv and cqe.res > 0) {
                var it = w.br.span(bid, @intCast(cqe.res));
                while (it.next()) |part| {
                    w.br.take(part.bid, 0, 0);
                    _ = w.recordEvidence(.{
                        .kind = .buffer_owned,
                        .buffer_id = part.bid,
                        .payload_bytes = part.len,
                        .ownership = .queued,
                        .connection = ci,
                        .generation = ud.gen,
                        .direction = ud.dir,
                    });
                    w.br.release(part.bid);
                    _ = w.recordEvidence(.{
                        .kind = .buffer_released,
                        .buffer_id = part.bid,
                        .payload_bytes = part.len,
                        .ownership = .ring,
                        .connection = ci,
                        .generation = ud.gen,
                        .direction = ud.dir,
                    });
                }
                if (it.desync) w.stats.bundle_desync.inc();
            } else {
                if (!w.br.noteConsumed(bid)) w.stats.bundle_desync.inc();
                w.br.take(bid, 0, 0);
                // An error CQE can still carry a buffer, and that buffer is
                // genuinely owned — it holds no payload. Report zero rather
                // than an absent figure: `OwnershipTracker.apply` treats a
                // missing `payload_bytes` on a non-ring event as malformed
                // and invalidates the whole retention summary, so `null`
                // here would let one stale error erase the arena evidence
                // this record exists to provide.
                _ = w.recordEvidence(.{
                    .kind = .buffer_owned,
                    .buffer_id = bid,
                    .payload_bytes = if (cqe.res > 0) @intCast(cqe.res) else 0,
                    .ownership = .queued,
                    .connection = ci,
                    .generation = ud.gen,
                    .direction = ud.dir,
                });
                w.br.release(bid);
                _ = w.recordEvidence(.{
                    .kind = .buffer_released,
                    .buffer_id = bid,
                    .payload_bytes = if (cqe.res > 0) @intCast(cqe.res) else 0,
                    .ownership = .ring,
                    .connection = ci,
                    .generation = ud.gen,
                    .direction = ud.dir,
                });
            }
        }
        return;
    }
    switch (ud.op) {
        .tcp_connect => onConnect(w, ci, cqe),
        .tcp_recv => onRecv(w, ci, ud.dir, cqe),
        .tcp_send => onSend(w, ci, ud.dir, ud.aux, cqe),
        // A close changes no state: its completion only ends its reference.
        .tcp_close => {},
        else => unreachable,
    }
    // ADR-0006 in one place: the handlers above change state only. A final
    // completion's reference is dropped here, after its handler, so nothing
    // the handler calls can free the connection under it.
    wrk.dropIfFinal(c, cqe);
    maybeFree(w, ci);
}

// ---------------------------------------------------------------------------
// accept and upstream connect
// ---------------------------------------------------------------------------

pub fn onAccept(w: *Worker, lid: u16, fd: sys.fd_t) void {
    w.stats.conns_accepted.inc();
    if (w.draining) {
        sys.closeFd(fd);
        return;
    }
    const ci = w.conns.alloc() orelse {
        w.stats.conns_rejected.inc();
        sys.closeFd(fd);
        return;
    };

    const c = w.conns.at(ci);
    const gen = c.gen;
    c.* = .{};
    c.gen = gen;
    c.lid = lid;
    c.fd_c = fd;
    c.state = .connecting;
    c.last_ms = w.now;

    const l = &w.listeners[lid];
    if (l.needs_peer) c.peer = sys.peerAddr(fd) catch .{};
    // The handshake already delivered packets, so the client socket knows its
    // RX queue by now (`napi_tracking static` only; a no-op otherwise).
    w.noteNapiId(fd);

    startConnect(w, ci);
}

fn startConnect(w: *Worker, ci: u32) void {
    const c = w.conns.at(ci);
    const l = &w.listeners[c.lid];

    const avoid: u16 = if (c.tries == 0) upstream.NO_SERVER else c.backend;
    if (c.acquired) {
        l.group.release(c.backend);
        c.acquired = false;
    }

    const key = if (l.cfg.balance == .hash) c.peer.hashIp() else 0;
    const bi = l.sel.pick(&w.rng, key, avoid) orelse {
        w.stats.connect_failed.inc();
        beginClose(w, ci);
        return;
    };
    c.backend = bi;
    l.group.acquire(bi);
    c.acquired = true;

    const family = l.group.servers[bi].addr.family;
    const fd = sys.makeUpstreamSocket(family, true, .{
        .nodelay = l.cfg.nodelay,
        .keepalive = l.cfg.keepalive,
        .sndbuf = l.cfg.sndbuf,
        .rcvbuf = l.cfg.rcvbuf,
        .notsent_lowat = l.cfg.notsent_lowat,
    }) catch {
        w.stats.connect_failed.inc();
        beginClose(w, ci);
        return;
    };
    c.fd_u = fd;
    connectUpstream(w, ci);
}

/// Connect the upstream socket to the backend `startConnect` chose. The
/// connect deadline rides along as a linked timeout, so a black-holed backend
/// costs no timer bookkeeping of our own. The pair is all or nothing (#54): a
/// ring that cannot seat both leaves the socket and the choice as they are,
/// and the next tick connects them (`retry`) rather than choosing anew.
fn connectUpstream(w: *Worker, ci: u32) void {
    const c = w.conns.at(ci);
    std.debug.assert(c.fd_u >= 0 and !c.connect_armed);
    const l = &w.listeners[c.lid];
    const gid = l.group.servers[c.backend].gid;
    var connect: linux.io_uring_sqe = undefined;
    connect.prep_connect(c.fd_u, @ptrCast(&w.shared.backend_sa[gid]), w.shared.backend_salen[gid]);
    const ud = UD{ .op = .tcp_connect, .idx = @intCast(ci), .gen = c.gen };
    const submitted = if (l.cfg.connect_timeout_ms > 0)
        w.submitForWithDeadline(c, ud, connect, &w.shared.connect_ts[c.lid])
    else
        w.submitFor(c, ud, connect);
    if (submitted) c.connect_armed = true;
}

fn onConnect(w: *Worker, ci: u32, cqe: linux.io_uring_cqe) void {
    const c = w.conns.at(ci);
    // A connect completes once, so this is its final completion.
    c.connect_armed = false;
    if (c.state != .connecting) return;

    const l = &w.listeners[c.lid];
    if (cqe.res < 0) {
        l.group.reportFailure(c.backend);
        if (c.fd_u >= 0) {
            sys.closeFd(c.fd_u);
            c.fd_u = -1;
        }
        if (c.tries < l.cfg.retries) {
            c.tries += 1;
            w.stats.connect_retried.inc();
            startConnect(w, ci);
            return;
        }
        w.stats.connect_failed.inc();
        beginClose(w, ci);
        return;
    }

    l.group.reportSuccess(c.backend);
    c.state = .active;
    c.last_ms = w.now;
    w.stats.conns_active.add(1);
    // The SYN-ACK set the upstream socket's napi id; its RX queue can differ
    // from the client side's.
    w.noteNapiId(c.fd_u);

    if (l.cfg.proxy_protocol != .none and !sendProxyHeader(w, ci)) return;

    armRecv(w, ci, 0);
    armRecv(w, ci, 1);
    if (l.cfg.idle_timeout_ms > 0)
        w.conn_wheel.push(w.conns.items, ci, l.cfg.idle_timeout_ms);
}

/// The PROXY header is written synchronously. The socket has just completed
/// its handshake, so its send buffer is empty and a <=52 byte write cannot
/// block — which buys us one less async state to carry on every connection.
fn sendProxyHeader(w: *Worker, ci: u32) bool {
    const c = w.conns.at(ci);
    const l = &w.listeners[c.lid];
    var buf: [proxyproto.MAX_LEN]u8 = undefined;
    const hdr = proxyproto.encode(
        &buf,
        if (l.cfg.proxy_protocol == .v1) .v1 else .v2,
        .stream,
        c.peer,
        l.local,
    );
    var off: usize = 0;
    while (off < hdr.len) {
        const rc = linux.write(c.fd_u, hdr.ptr + off, hdr.len - off);
        switch (linux.errno(rc)) {
            .SUCCESS => off += rc,
            .INTR => {},
            else => {
                w.stats.io_errors.inc();
                beginClose(w, ci);
                return false;
            },
        }
    }
    return true;
}

// ---------------------------------------------------------------------------
// receive
// ---------------------------------------------------------------------------

pub fn armRecv(w: *Worker, ci: u32, dir: u1) void {
    const c = w.conns.at(ci);
    const d = &c.dirs[dir];
    if (c.state != .active or d.flags.paused or d.flags.eof) return;
    if (!w.receiveDue(Worker.connArm(ci, dir))) return;
    const fd = srcFd(c, dir);
    if (fd < 0) return;

    // Multishot receive with a provided-buffer ring: one submission serves an
    // unbounded number of arrivals, and no memory is committed to the socket
    // until bytes actually show up.
    var op: linux.io_uring_sqe = undefined;
    op.prep_rw(.RECV, fd, 0, 0, 0);
    op.rw_flags = 0;
    op.ioprio |= linux.IORING_RECV_MULTISHOT;
    // Opt-in (issue #43): one completion may then span several provided
    // buffers, FIFO from the ring head; onRecv attributes them via the
    // shadow head in BufRing.span. Feature-checked at startup (kernel.zig).
    if (w.shared.cfg.recv_bundle) op.ioprio |= linux.IORING_RECVSEND_BUNDLE;
    op.flags |= linux.IOSQE_BUFFER_SELECT;
    op.buf_index = w.br.group;
    if (w.submitFor(c, recvUd(ci, dir, c.gen), op)) d.arm.submitted();
}

/// Correlation only: buffer_owned/released are the ownership mutations.
fn recordPausedArrival(w: *Worker, ci: u32, dir: u1, bid: u16, bytes: u32, cqe: linux.io_uring_cqe, pause_sequence: ?u64) void {
    if (!wrk.evidence_enabled) return;
    const c = w.conns.at(ci);
    const d = &c.dirs[dir];
    _ = w.recordEvidence(.{
        .kind = .receive_after_pause,
        .buffer_id = bid,
        .payload_bytes = bytes,
        .ownership = .queued,
        .connection = ci,
        .generation = c.gen,
        .direction = dir,
        .cause_sequence = pause_sequence,
        .result = cqe.res,
        .cqe_flags = cqe.flags,
        .refs = c.refs,
        .zc_pending = d.zc_pending,
        .zc_failed = d.zc_failed,
        .zc_pin = zcPinMask(d),
    });
}

fn onRecv(w: *Worker, ci: u32, dir: u1, cqe: linux.io_uring_cqe) void {
    const c = w.conns.at(ci);
    const d = &c.dirs[dir];
    // A pause the recorder never retained still has arrivals worth marking,
    // so the live flag remains a trigger; `evidence_pause_open` adds the
    // arrivals that outlive an intervening unpause.
    const after_pause = d.flags.paused or (wrk.evidence_enabled and d.evidence_pause_open);
    const pause_sequence: ?u64 = if (wrk.evidence_enabled and d.evidence_pause_sequence != 0)
        d.evidence_pause_sequence
    else
        null;
    const more = wrk.hasMore(cqe);
    if (!more) d.arm.ended();

    if (cqe.res > 0) {
        const bid = wrk.bufferOf(cqe) orelse {
            w.stats.io_errors.inc();
            if (after_pause) {
                _ = w.recordEvidence(.{
                    .kind = .receive_after_pause,
                    .connection = ci,
                    .generation = c.gen,
                    .direction = dir,
                    .cause_sequence = pause_sequence,
                    .result = cqe.res,
                    .cqe_flags = cqe.flags,
                    .refs = c.refs,
                    .zc_pending = d.zc_pending,
                    .zc_failed = d.zc_failed,
                    .zc_pin = zcPinMask(d),
                });
            }
            beginClose(w, ci);
            return;
        };
        const n: u32 = @intCast(cqe.res);
        const active = c.state == .active;
        if (!w.shared.cfg.recv_bundle) {
            // Today's single-buffer path. The shadow head still advances —
            // and its FIFO check still counts — so the accounting a bundle
            // run depends on is exercised and watched on every
            // configuration, not only the one that reads it.
            if (!w.br.noteConsumed(bid)) w.stats.bundle_desync.inc();
            if (!active) {
                w.br.take(bid, 0, n);
                recordBufferEvent(w, .buffer_owned, ci, dir, d, bid, n, .queued, null, null);
                if (after_pause) recordPausedArrival(w, ci, dir, bid, n, cqe, pause_sequence);
                w.br.release(bid);
                recordBufferEvent(w, .buffer_released, ci, dir, d, bid, n, .ring, null, null);
            } else {
                append(w, ci, dir, d, bid, n);
                if (after_pause) recordPausedArrival(w, ci, dir, bid, n, cqe, pause_sequence);
            }
        } else {
            // A bundle completion: `n` bytes across one or more buffers,
            // FIFO from the shadow head, the CQE naming only the first.
            // Parts arrive in stream order, so appending in walk order
            // keeps the relay byte-exact; the inactive branch releases
            // only the part just returned, which is the ordering the
            // span contract requires.
            var it = w.br.span(bid, n);
            var k: u32 = 0;
            while (it.next()) |part| {
                k += 1;
                if (!active) {
                    w.br.take(part.bid, 0, part.len);
                    recordBufferEvent(w, .buffer_owned, ci, dir, d, part.bid, part.len, .queued, null, null);
                    if (after_pause) recordPausedArrival(w, ci, dir, part.bid, part.len, cqe, pause_sequence);
                    w.br.release(part.bid);
                    recordBufferEvent(w, .buffer_released, ci, dir, d, part.bid, part.len, .ring, null, null);
                } else {
                    append(w, ci, dir, d, part.bid, part.len);
                    if (after_pause) recordPausedArrival(w, ci, dir, part.bid, part.len, cqe, pause_sequence);
                }
            }
            if (it.desync) w.stats.bundle_desync.inc();
            if (k > 1) {
                w.stats.recv_bundles.inc();
                w.stats.recv_bundle_bufs.add(k);
            }
        }
        if (active) {
            c.last_ms = w.now;
            if (dir == 0) w.stats.bytes_up.add(n) else w.stats.bytes_down.add(n);
            kick(w, ci, dir);
            if (d.queued >= w.listeners[c.lid].cfg.recv_high) pauseRecv(w, ci, dir);
        }
    } else if (cqe.res == 0) {
        d.flags.eof = true;
        d.flags.paused = false;
        kick(w, ci, dir);
    } else {
        switch (cqe.err()) {
            // An ENOBUFS ends the receive like any other end: the re-arm
            // below parks it if userspace holds every buffer (rearm.zig).
            .NOBUFS, .CANCELED, .INTR => {},
            else => |e| {
                sys.debug("conn {d} dir {d} recv failed: {s}", .{ ci, dir, @tagName(e) });
                if (wrk.isPeerAbort(e)) w.stats.peer_resets.inc() else w.stats.io_errors.inc();
                beginClose(w, ci);
            },
        }
    }

    if (after_pause and cqe.res <= 0) {
        _ = w.recordEvidence(.{
            .kind = .receive_after_pause,
            .payload_bytes = null,
            .connection = ci,
            .generation = c.gen,
            .direction = dir,
            .cause_sequence = pause_sequence,
            .result = cqe.res,
            .cqe_flags = cqe.flags,
            .refs = c.refs,
            .zc_pending = d.zc_pending,
            .zc_failed = d.zc_failed,
            .zc_pin = zcPinMask(d),
        });
    }
    // This receive operation is over, so its pause association ends here:
    // any completion of the receive armed below belongs to a later pause, if
    // one happens, and never to this one.
    if (wrk.evidence_enabled and !more) {
        d.evidence_pause_open = false;
        d.evidence_pause_sequence = 0;
    }
    if (!more) w.receiveEnded(Worker.connArm(ci, dir), wrk.outOfBuffers(cqe));
}

fn pauseRecv(w: *Worker, ci: u32, dir: u1) void {
    const c = w.conns.at(ci);
    const d = &c.dirs[dir];
    if (d.flags.paused) return;
    const pause_sequence = w.recordEvidence(.{
        .kind = .pause_requested,
        .connection = ci,
        .generation = c.gen,
        .direction = dir,
        .refs = c.refs,
        .zc_pending = d.zc_pending,
        .zc_failed = d.zc_failed,
        .zc_pin = zcPinMask(d),
    });
    if (wrk.evidence_enabled) {
        // Only an armed receive can complete after this pause. Re-pausing the
        // same still-armed operation re-associates it with the newer pause,
        // which is the pause its later arrivals actually followed.
        d.evidence_pause_open = d.arm.inFlight();
        d.evidence_pause_sequence = if (d.arm.inFlight()) @intCast(pause_sequence orelse 0) else 0;
    }
    d.flags.paused = true;
    w.stats.backpressure.inc();
    // Stop the multishot receive so one slow destination cannot pin the whole
    // worker's buffer pool. It is re-armed once the backlog drains.
    if (d.arm.inFlight()) w.cancelFor(c, recvUd(ci, dir, c.gen));
}

inline fn append(w: *Worker, ci: u32, dir: u1, d: *Dir, bid: u16, len: u32) void {
    w.br.take(bid, 0, len);
    if (d.tail == NILB) d.head = bid else w.br.next[d.tail] = bid;
    d.tail = bid;
    d.queued += len;
    recordBufferEvent(w, .buffer_owned, ci, dir, d, bid, len, .queued, null, null);
}

// ---------------------------------------------------------------------------
// send
// ---------------------------------------------------------------------------

pub fn kick(w: *Worker, ci: u32, dir: u1) void {
    const c = w.conns.at(ci);
    const d = &c.dirs[dir];
    if (c.state != .active or d.flags.send_busy) return;
    if (d.head == NILB) {
        maybeFin(w, ci, dir);
        return;
    }
    const dst = dstFd(c, dir);
    if (dst < 0) return;

    var count: usize = 0;
    var total: usize = 0;
    var b = d.head;
    while (b != NILB and count < MAX_IOV and total < MAX_SEND) : (count += 1) {
        total += w.br.len[b];
        b = w.br.next[b];
    }

    const lc = w.listeners[c.lid].cfg;
    // A backoff is lifted by the notification of a send that pinned pages.
    // With no notification owed on any slot there is nothing left charged
    // to this direction that could lift it, so the next kick does: the
    // pages holding the accounting belong to other directions, and the
    // alternative is copying forever. The test is `zc_pending`, not the
    // chains: a send that parks no whole buffer — the refused send itself
    // included — leaves every chain empty with its notification still
    // owed, and reading the chains lifted the backoff after one copying
    // send (#61).
    if (d.flags.zc_backoff and d.zc_pending == 0) d.flags.zc_backoff = false;
    const zc_eligible = lc.zerocopy_min != 0 and !d.flags.zc_backoff and total >= lc.zerocopy_min;
    var slot: u16 = 0xFFFF;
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
            if ((d.zc_pending >> @intCast(i)) & 1 == 0) {
                std.debug.assert(d.zc[i] == NILB and d.zc_pin[i] == NILB);
                slot = @intCast(i);
                break;
            }
        }
    }

    var op: linux.io_uring_sqe = undefined;
    var sctx: u32 = NIL;
    var send_size = total;
    if (count > 1) {
        if (w.sendctx.alloc()) |sc| {
            sctx = sc;
            const ctx = w.sendctx.at(sc);
            var i: usize = 0;
            var bb = d.head;
            while (i < count) : (i += 1) {
                const p = w.br.payload(bb);
                ctx.iov[i] = .{ .base = p.ptr, .len = p.len };
                bb = w.br.next[bb];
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
            if (slot != 0xFFFF)
                op.prep_sendmsg_zc(dst, &ctx.msg, wrk.MSG_NOSIGNAL)
            else
                op.prep_sendmsg(dst, &ctx.msg, wrk.MSG_NOSIGNAL);
        }
    }
    const multi = sctx != NIL;
    if (!multi) {
        const p = w.br.payload(d.head);
        send_size = p.len;
        if (slot != 0xFFFF)
            op.prep_send_zc(dst, p, wrk.MSG_NOSIGNAL, 0)
        else
            op.prep_send(dst, p, wrk.MSG_NOSIGNAL);
    }

    // Ask the notification to say whether the kernel actually sent from our
    // pages: without scatter-gather on the route (`sk_route_caps &
    // NETIF_F_SG`) tcp_sendmsg copies anyway, a packet delivered to a local
    // socket is copied at delivery (all of loopback), and both still post
    // the notification; nothing else tells us. The bit is also set without a
    // copy, for a notification linked behind the previous send's
    // (`zc_copied`'s doc in metrics.zig has the reading; ADR-0023 measured
    // it on a NIC). Counted by `zc_copied`. Linux 6.2; an older kernel
    // refuses the flag with EINVAL and `onSend` drops it for the worker,
    // after which `zc_unreported` counts the sends that could not ask.
    const report = slot != 0xFFFF and w.zc_report;
    if (report) op.ioprio |= linux.IORING_SEND_ZC_REPORT_USAGE;
    if (!w.submitFor(c, sendUd(ci, dir, c.gen, slot), op)) {
        // Refused: nothing moved and the backlog is intact. The tick kicks
        // again (`retry`).
        if (multi) w.sendctx.free(sctx);
        return;
    }
    if (multi) d.sctx = sctx;
    d.flags.zc_reported = report;
    if (slot != 0xFFFF) {
        if (!report) w.stats.zc_unreported.inc();
        w.stats.recordZcSend(.zerocopy, send_size);
    } else if (zc_eligible) {
        // Every slot still has a notification owed, so this otherwise
        // eligible chain is the exact copying fallback issue #72 measures.
        w.stats.recordZcSend(.no_slot, send_size);
    }
    d.send_aux = slot;
    d.flags.send_busy = true;
    _ = w.recordEvidence(.{
        .kind = .send_selected,
        .opcode = if (slot != 0xFFFF)
            (if (multi) .sendmsg_zc else .send_zc)
        else
            (if (multi) .sendmsg else .send),
        .payload_bytes = @intCast(send_size),
        .whole_chain_bytes = @intCast(total),
        .connection = ci,
        .generation = c.gen,
        .direction = dir,
        .slot = if (slot != 0xFFFF) @intCast(slot) else null,
        .buffer_id = if (d.head != NILB) d.head else null,
        .refs = c.refs,
        .zc_pending = d.zc_pending,
        .zc_failed = d.zc_failed,
        .zc_pin = zcPinMask(d),
    });
}

fn onSend(w: *Worker, ci: u32, dir: u1, slot: u16, cqe: linux.io_uring_cqe) void {
    const c = w.conns.at(ci);
    const d = &c.dirs[dir];
    const notification_buffer: ?u16 = if (slot < ZC_SLOTS)
        (if (d.zc[slot] != NILB) d.zc[slot] else if (d.zc_pin[slot] != NILB) d.zc_pin[slot] else null)
    else
        null;

    const is_notification = (cqe.flags & linux.IORING_CQE_F_NOTIF) != 0;
    if (is_notification) {
        _ = w.recordEvidence(.{
            .kind = .notification_completed,
            .buffer_id = notification_buffer,
            .whole_chain_bytes = if (slot < ZC_SLOTS and d.zc[slot] != NILB) chainBytes(w, d.zc[slot]) else null,
            .partial_prefix_bytes = if (wrk.evidence_enabled and slot < ZC_SLOTS and d.zc_pin[slot] != NILB) d.evidence_prefix[slot] else null,
            .pin_count = if (slot < ZC_SLOTS and d.zc_pin[slot] != NILB) w.br.pins[d.zc_pin[slot]] else null,
            .connection = ci,
            .generation = c.gen,
            .direction = dir,
            .slot = if (slot < ZC_SLOTS) @intCast(slot) else null,
            .result = cqe.res,
            .cqe_flags = cqe.flags,
            .refs = c.refs,
            .zc_pending = d.zc_pending,
            .zc_failed = d.zc_failed,
            .zc_pin = zcPinMask(d),
        });
    } else {
        _ = w.recordEvidence(.{
            .kind = .send_completed,
            .payload_bytes = if (cqe.res >= 0) @intCast(cqe.res) else null,
            .buffer_id = if (d.head != NILB) d.head else null,
            .whole_chain_bytes = chainBytes(w, d.head),
            .connection = ci,
            .generation = c.gen,
            .direction = dir,
            .slot = if (slot < ZC_SLOTS) @intCast(slot) else null,
            .result = cqe.res,
            .cqe_flags = cqe.flags,
            .refs = c.refs,
            .zc_pending = d.zc_pending,
            .zc_failed = d.zc_failed,
            .zc_pin = zcPinMask(d),
        });
    }

    // Second completion of a zero-copy send: the kernel is done with the pages.
    if (is_notification) {
        // The notification of a send the kernel refused with ENOMEM: it
        // pinned nothing, so it neither copied anything nor freed any
        // accounting (#61); it still frees its slot.
        const failed = slot < ZC_SLOTS and (d.zc_failed >> @intCast(slot)) & 1 != 0;
        // With IORING_SEND_ZC_REPORT_USAGE set at submission, `res` is a
        // flag word here: bit 31 says the kernel copied at least part of
        // the send instead of pinning our pages — or, for a refused send,
        // that its pages were never used, which is not a copy.
        if (!failed and (@as(u32, @bitCast(cqe.res)) & linux.IORING_NOTIF_USAGE_ZC_COPIED) != 0) w.stats.zc_copied.inc();
        var released: u64 = 0;
        if (slot < ZC_SLOTS and d.zc[slot] != NILB) {
            // The released bytes leave the backlog bound only now (#20):
            // until this notification they were pinned relay memory exactly
            // like unsent backlog, and `recv_high` must see them.
            released = releaseHeldChain(w, ci, dir, slot, d.zc[slot]);
            d.queued -= @intCast(released);
            d.zc[slot] = NILB;
        }
        // The partially-sent buffer this send left in the backlog is safe to
        // recycle now; the unpin performs any release that was deferred.
        if (slot < ZC_SLOTS and d.zc_pin[slot] != NILB) {
            const pinned = d.zc_pin[slot];
            const deferred = w.br.deferred[pinned] != 0;
            const prefix = if (wrk.evidence_enabled) d.evidence_prefix[slot] else null;
            w.br.unpin(pinned);
            d.zc_pin[slot] = NILB;
            if (wrk.evidence_enabled) d.evidence_prefix[slot] = null;
            recordBufferEvent(w, .buffer_unpinned, ci, dir, d, pinned, w.br.len[pinned], ownershipAfterUnpin(w, d, pinned, deferred), prefix, slot);
        }
        // Only now is the slot free for the next send.
        if (slot < ZC_SLOTS) {
            d.zc_pending &= ~(@as(u8, 1) << @intCast(slot));
            d.zc_failed &= ~(@as(u8, 1) << @intCast(slot));
        }
        // The accounting these pages were charged to has room again — unless
        // no pages were charged. A refused send's notification leaves the
        // backoff to the next real notification, or to `kick` once nothing
        // is owed on the direction.
        if (!failed) d.flags.zc_backoff = false;
        _ = w.recordEvidence(.{
            .kind = .notification_released,
            .buffer_id = notification_buffer,
            .connection = ci,
            .generation = c.gen,
            .direction = dir,
            .slot = if (slot < ZC_SLOTS) @intCast(slot) else null,
            .whole_chain_bytes = @intCast(released),
            .result = cqe.res,
            .cqe_flags = cqe.flags,
            .refs = c.refs,
            .zc_pending = d.zc_pending,
            .zc_failed = d.zc_failed,
            .zc_pin = zcPinMask(d),
        });
        // Draining `queued` here means this is now also an un-pause site,
        // not just a slot-reuse one.
        maybeUnpause(w, ci, dir);
        kick(w, ci, dir);
        return;
    }

    const more = wrk.hasMore(cqe);
    // Any zero-copy completion that owes a notification — success, partial,
    // or error — keeps its slot busy until that notification arrives.
    if (slot < ZC_SLOTS and more) d.zc_pending |= @as(u8, 1) << @intCast(slot);

    d.flags.send_busy = false;
    if (d.sctx != NIL) {
        w.sendctx.free(d.sctx);
        d.sctx = NIL;
    }

    if (cqe.res < 0) {
        switch (cqe.err()) {
            .CANCELED => {},
            // Nothing was consumed and the backlog is intact, but nothing
            // else re-kicks a direction whose send just vanished — without
            // this the relay stalls until an unrelated completion or the
            // idle reap (#30).
            .INTR => kick(w, ci, dir),
            .INVAL => if (slot < ZC_SLOTS and d.flags.zc_reported) {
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
                if (w.zc_report) {
                    w.zc_report = false;
                    sys.err("worker {d}: kernel refused IORING_SEND_ZC_REPORT_USAGE on a zero-copy send (Linux 6.2 accepts it): zc_copied says nothing from here, zc_unreported counts", .{w.id});
                }
                kick(w, ci, dir);
            } else {
                sys.debug("conn {d} dir {d} send failed: INVAL", .{ ci, dir });
                w.stats.io_errors.inc();
                beginClose(w, ci);
            },
            .NOMEM => if (slot < ZC_SLOTS) {
                // The kernel refusing more pinned pages — io_uring's memlock
                // accounting, see `zc_enomem`'s doc in metrics.zig (#26,
                // #59): transient pressure, the moral equivalent of
                // ENOBUFS, not a socket failure — closing here killed
                // healthy connections under load (#26). No bytes moved (a
                // failed zero-copy send is all-or-nothing), the backlog is
                // intact and the slot was never filled, so fall back to
                // copying sends for this direction until the notification
                // of a send that did pin pages — or, nothing owed on any
                // slot, the next kick — clears the backoff. The refused
                // send's own notification is still owed when this CQE
                // carries F_MORE: the kernel allocates it before the
                // accounting that fails and flushes it behind the error
                // (v6.12 and v6.17 both). `zc_pending` already holds the
                // slot for it; mark it so that notification clears the mark
                // and not the backoff, which it would otherwise do one
                // copying send later (#61). Without F_MORE nothing is
                // owed, and the kick lifts the backoff itself once no other
                // slot is pending.
                w.stats.zc_enomem.inc();
                d.flags.zc_backoff = true;
                if (more) d.zc_failed |= @as(u8, 1) << @intCast(slot);
                kick(w, ci, dir);
            } else {
                // A plain send has no zero-copy accounting to blame; treat
                // ENOMEM there as the genuine failure it is.
                sys.debug("conn {d} dir {d} send failed: NOMEM (plain)", .{ ci, dir });
                w.stats.io_errors.inc();
                beginClose(w, ci);
            },
            else => |e| {
                sys.debug("conn {d} dir {d} send failed: {s}", .{ ci, dir, @tagName(e) });
                if (wrk.isPeerAbort(e)) w.stats.peer_resets.inc() else w.stats.io_errors.inc();
                beginClose(w, ci);
            },
        }
        return;
    }

    // A zero-copy submission that reported no pending notification owns
    // nothing, so its buffers are reclaimed inline like an ordinary send.
    // Its bytes still went out on a zero-copy submission and are counted
    // as such: `zc_bytes` measures what the knob was asked to carry.
    if (slot < ZC_SLOTS) w.stats.zc_bytes.add(@intCast(cqe.res));
    // Evidence-only (Issue 77 NIC payoff contract §5): bytes that left on a
    // zero-copy submission still owing its notification prove this slot
    // carried a send. Selection, copying sends, errors and notifications
    // never reach here; a zero-byte completion proves nothing.
    if (metrics.SLOT_USED_MASK) {
        if (slot < ZC_SLOTS and more and cqe.res > 0) w.stats.zc_slot_used.set(@intCast(slot));
    }
    const hold: ?u16 = if (slot < ZC_SLOTS and more) slot else null;
    zcHeld(w, dir).add(consume(w, ci, dir, d, @intCast(cqe.res), hold));
    c.last_ms = w.now;

    maybeUnpause(w, ci, dir);
    kick(w, ci, dir);
}

/// The one home for the un-pause policy: re-arm a paused receive once the
/// backlog — zero-copy pins included — has drained to half the bound. Two
/// completion paths drain `queued` (ordinary sends and zero-copy
/// notifications), and both must apply the same hysteresis.
fn maybeUnpause(w: *Worker, ci: u32, dir: u1) void {
    const c = w.conns.at(ci);
    const d = &c.dirs[dir];
    const lc = w.listeners[c.lid].cfg;
    if (d.flags.paused and d.queued <= lc.recv_high / 2) {
        d.flags.paused = false;
        armRecv(w, ci, dir);
    }
}

/// Returns the payload bytes parked on the hold slot's chain, so the caller
/// can settle the zero-copy hold gauge for its direction.
fn consume(w: *Worker, ci: u32, dir: u1, d: *Dir, n0: u32, hold: ?u16) u32 {
    // `send_busy` is the slot's reservation — the pick site in `kick` (#22).
    if (hold) |s| std.debug.assert(d.zc[s] == NILB);
    var n = n0;
    var zhead: u16 = if (hold) |s| d.zc[s] else NILB;
    var parked: u32 = 0;
    while (n > 0 and d.head != NILB) {
        const b = d.head;
        const avail = w.br.len[b];
        if (n >= avail) {
            n -= avail;
            d.head = w.br.next[b];
            if (d.head == NILB) d.tail = NILB;
            if (hold != null) {
                // Parked bytes stay in `queued` until the notification:
                // pinned relay memory is exactly the footprint `recv_high`
                // exists to bound, and excluding it was issue #20. The
                // notification path settles it.
                w.br.next[b] = zhead;
                zhead = b;
                recordBufferEvent(w, .buffer_owned, ci, dir, d, b, avail, .zc_held, partialPrefixBytes(d, b), hold);
                parked += avail;
            } else {
                d.queued -= avail;
                const deferred = w.br.pins[b] != 0;
                w.br.release(b);
                recordBufferEvent(w, if (deferred) .buffer_release_deferred else .buffer_released, ci, dir, d, b, avail, if (deferred) .partial_prefix else .ring, if (deferred) partialPrefixBytes(d, b) else null, null);
            }
        } else {
            // A zero-copy send that ends inside a buffer leaves its sent
            // prefix kernel-referenced while the buffer stays in the
            // backlog. Pin it: whatever chain the buffer moves through from
            // here, its release to the kernel defers until this slot's
            // notification says the prefix is off the wire (#24). The
            // counter keeps measuring how often the hazard arms.
            if (hold) |s2| {
                std.debug.assert(d.zc_pin[s2] == NILB);
                w.br.pin(b);
                d.zc_pin[s2] = b;
                if (wrk.evidence_enabled) d.evidence_prefix[s2] = n;
                recordBufferEvent(w, .buffer_pinned, ci, dir, d, b, avail, .partial_prefix, n, s2);
                w.stats.zc_partial.inc();
            }
            w.br.off[b] += n;
            w.br.len[b] -= n;
            d.queued -= n;
            n = 0;
        }
    }
    if (hold) |s| d.zc[s] = zhead;
    return parked;
}

/// Propagate a half-close once everything already received has been forwarded.
fn maybeFin(w: *Worker, ci: u32, dir: u1) void {
    const c = w.conns.at(ci);
    const d = &c.dirs[dir];
    if (!d.flags.eof or d.head != NILB or d.flags.send_busy or d.flags.fin_sent) return;

    const lc = w.listeners[c.lid].cfg;
    if (!lc.half_close) {
        beginClose(w, ci);
        return;
    }

    d.flags.fin_sent = true;
    const dst = dstFd(c, dir);
    if (dst >= 0) {
        // Deliberately synchronous. shutdown(2) never blocks, and issuing it
        // asynchronously means the descriptor can be closed and recycled by
        // another connection before io_uring gets round to the request — at
        // which point the half-close lands on somebody else's socket.
        _ = linux.shutdown(dst, @intCast(wrk.SHUT_WR));
    }
    if (c.dirs[0].flags.fin_sent and c.dirs[1].flags.fin_sent) beginClose(w, ci);
}

// ---------------------------------------------------------------------------
// teardown
// ---------------------------------------------------------------------------

pub fn beginClose(w: *Worker, ci: u32) void {
    const c = w.conns.at(ci);
    if (c.state == .closing or c.state == .free) return;
    const was_active = c.state == .active;
    c.state = .closing;
    // Retire both receives before teardown: parked arms must leave the list,
    // and an in-flight arm keeps its cancellation debt until its final CQE.
    _ = w.parked.retire(w, Worker.connArm(ci, 0));
    _ = w.parked.retire(w, Worker.connArm(ci, 1));
    w.conn_wheel.remove(w.conns.items, ci);
    if (was_active) w.stats.conns_active.add(-1);
    w.stats.conns_closed.inc();
    teardown(w, ci);
    maybeFree(w, ci);
}

/// Ask the ring for what closing still owes: a cancel for each operation in
/// flight and a close for each socket still open. What the ring refuses
/// marks the connection, and the next tick asks again (`retry`).
fn teardown(w: *Worker, ci: u32) void {
    const c = w.conns.at(ci);
    // Cancel by user_data rather than by descriptor: it is independent of the
    // order in which the cancels and closes are issued, and it leaves the
    // zero-copy notifications (which must still arrive) untouched. The send
    // cancel echoes the send's recorded aux word — a zero-copy send carries
    // its slot there, and a cancel guessing 0xFFFF never matched one, which
    // left the connection hostage to the peer draining the send (#21).
    if (c.dirs[0].arm.inFlight()) w.cancelFor(c, recvUd(ci, 0, c.gen));
    if (c.dirs[1].arm.inFlight()) w.cancelFor(c, recvUd(ci, 1, c.gen));
    if (c.dirs[0].flags.send_busy) w.cancelFor(c, sendUd(ci, 0, c.gen, c.dirs[0].send_aux));
    if (c.dirs[1].flags.send_busy) w.cancelFor(c, sendUd(ci, 1, c.gen, c.dirs[1].send_aux));
    if (c.connect_armed) w.cancelFor(c, .{ .op = .tcp_connect, .idx = @intCast(ci), .gen = c.gen });

    const close_ud = UD{ .op = .tcp_close, .idx = @intCast(ci), .gen = c.gen };
    if (c.fd_c >= 0 and w.closeFor(c, c.fd_c, close_ud)) c.fd_c = -1;
    if (c.fd_u >= 0 and w.closeFor(c, c.fd_u, close_ud)) c.fd_u = -1;
}

fn maybeFree(w: *Worker, ci: u32) void {
    const c = w.conns.at(ci);
    if (c.state != .closing or c.refs != 0) return;
    // A socket whose close the ring refused is still this connection's: the
    // next tick closes it (`teardown`), and that close's completion frees.
    if (c.fd_c >= 0 or c.fd_u >= 0) return;

    // Safe now, and only now: no submission still names this object, so no
    // buffer it holds can still be under kernel control.
    for (&c.dirs, 0..) |*d, di| {
        if (d.head != NILB) {
            var b = d.head;
            var bytes: u64 = 0;
            var any_deferred = false;
            while (b != NILB) {
                const next = w.br.next[b];
                const len = w.br.len[b];
                const deferred = w.br.pins[b] != 0;
                any_deferred = any_deferred or deferred;
                bytes += len;
                w.br.release(b);
                recordBufferEvent(w, if (deferred) .buffer_release_deferred else .buffer_released, ci, @intCast(di), d, b, len, if (deferred) .partial_prefix else .ring, if (deferred) partialPrefixBytes(d, b) else null, null);
                b = next;
            }
            // Sum the walk rather than reporting `d.queued`: `queued` is the
            // unsent remainder, so on a chain with a partly-sent head it is
            // smaller than the payload the chain actually holds. Every other
            // `chain_released` site reports the whole-chain sum, and a
            // consumer aggregating the field cannot tell the two apart.
            _ = w.recordEvidence(.{
                .kind = .chain_released,
                .whole_chain_bytes = @intCast(bytes),
                .ownership = if (any_deferred) .partial_prefix else .ring,
                .connection = ci,
                .generation = c.gen,
                .direction = @intCast(di),
                .refs = c.refs,
                .zc_pending = d.zc_pending,
                .zc_failed = d.zc_failed,
                .zc_pin = zcPinMask(d),
            });
        }
        d.head = NILB;
        d.tail = NILB;
        for (&d.zc) |*h| {
            if (h.* != NILB) _ = releaseHeldChain(w, ci, @intCast(di), null, h.*);
            h.* = NILB;
        }
        // refs == 0 means every notification arrived, each notification
        // unpins its slot's partial buffer and clears its pending and
        // failed bits — so none can survive to here.
        std.debug.assert(d.zc_pending == 0);
        std.debug.assert(d.zc_failed == 0);
        d.zc_pending = 0;
        d.zc_failed = 0;
        for (&d.zc_pin) |*p| {
            std.debug.assert(p.* == NILB);
            p.* = NILB;
        }
        if (d.sctx != NIL) {
            w.sendctx.free(d.sctx);
            d.sctx = NIL;
        }
    }
    if (c.acquired) {
        w.listeners[c.lid].group.release(c.backend);
        c.acquired = false;
    }
    _ = w.recordEvidence(.{
        .kind = .connection_free,
        .connection = @intCast(ci),
        .generation = c.gen,
    });
    w.conn_wheel.remove(w.conns.items, ci);
    // `beginClose` retired both receives, which took any parked one off the
    // buffer-starvation list: a slot recycled while still on it would cut
    // off everything parked behind it (#28's review).
    std.debug.assert(c.dirs[0].arm.state != .short_of_buffers and c.dirs[1].arm.state != .short_of_buffers);
    c.state = .free;
    w.conns.free(ci);
}

/// Ask again for what the ring refused this connection (`Worker.submitFor`),
/// from what its state still asks for. The tick after a refusal calls this.
/// Asking again for a cancel the ring accepted earlier is harmless: one that
/// finds its target already gone completes `ENOENT`, and that is ignored.
pub fn retry(w: *Worker, ci: u32) void {
    const c = w.conns.at(ci);
    switch (c.state) {
        .free => {},
        .closing => teardown(w, ci),
        .connecting => if (!c.connect_armed) connectUpstream(w, ci),
        .active => for (0..2) |i| {
            // A kick that finishes the relay begins closing it.
            if (c.state != .active) break;
            const dir: u1 = @intCast(i);
            const d = &c.dirs[dir];
            // A pause whose cancel was refused still has its receive armed.
            if (d.flags.paused and d.arm.inFlight()) w.cancelFor(c, recvUd(ci, dir, c.gen));
            armRecv(w, ci, dir);
            kick(w, ci, dir);
        },
    }
}

pub fn onTimeout(w: *Worker, ci: u32) void {
    const c = w.conns.at(ci);
    if (c.state == .free or c.state == .closing) return;
    const lc = w.listeners[c.lid].cfg;
    if (lc.idle_timeout_ms == 0) return;
    const idle = w.now -| c.last_ms;
    if (idle >= lc.idle_timeout_ms) {
        w.stats.timeouts.inc();
        beginClose(w, ci);
    } else {
        w.conn_wheel.push(w.conns.items, ci, lc.idle_timeout_ms - idle);
    }
}

// ---------------------------------------------------------------------------
// tests
// ---------------------------------------------------------------------------

test "Conn stays compact across supported zero-copy slot layouts" {
    const expected_size: usize = switch (ZC_SLOTS) {
        4 => if (wrk.evidence_enabled) 224 else 152,
        8 => if (wrk.evidence_enabled) 320 else 184,
        else => unreachable,
    };
    try comptime std.testing.expectEqual(expected_size, @sizeOf(Conn));
    // The production layout excludes evidence-only prefix lengths.
    // 1M concurrent connections should cost well under 256 MiB of state.
    if (!wrk.evidence_enabled) try std.testing.expect(@sizeOf(Conn) <= 192);
}

// ---------------------------------------------------------------------------
// relay tests
//
// Each builds its worker through `init` (test_worker.zig), drives the relay
// with the completions the kernel would post, and reads back what the relay
// handed the kernel: the entries it queued on its ring and the buffers it
// gave back. None depends on evidence capture, so all run in every build.
// ---------------------------------------------------------------------------

const TestWorker = @import("test_worker.zig").TestWorker;
const Sqe = linux.io_uring_sqe;

/// A connection a test has driven to `active`: accepted, connected upstream
/// and receiving on both sides.
const TestRelay = struct {
    ci: u32,
    gen: u16,
    client: sys.fd_t,
    backend: sys.fd_t,

    fn recv(r: TestRelay, dir: u1) u64 {
        return recvUd(r.ci, dir, r.gen).pack();
    }
    fn send(r: TestRelay, dir: u1, aux: u16) u64 {
        return sendUd(r.ci, dir, r.gen, aux).pack();
    }
    fn close(r: TestRelay) u64 {
        return (UD{ .op = .tcp_close, .idx = @intCast(r.ci), .gen = r.gen }).pack();
    }
    fn source(r: TestRelay, dir: u1) sys.fd_t {
        return if (dir == 0) r.client else r.backend;
    }
    fn destination(r: TestRelay, dir: u1) sys.fd_t {
        return if (dir == 0) r.backend else r.client;
    }
    fn state(r: TestRelay, t: *TestWorker) State {
        return t.w.conns.at(r.ci).state;
    }
};

/// Hand the worker an accepted client, as its multishot accept would. The
/// connection owns the descriptor from here on.
fn acceptClient(t: *TestWorker) !sys.fd_t {
    const client = try sys.socket(linux.AF.INET, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0);
    onAccept(&t.w, 0, client);
    return client;
}

fn openRelay(t: *TestWorker) !TestRelay {
    const client = try acceptClient(t);
    const connect = try t.expectSqe(.CONNECT);
    _ = try t.expectSqe(.LINK_TIMEOUT);
    const ud = UD.unpack(connect.user_data);
    t.complete(connect.user_data, 0, 0);
    const r = TestRelay{ .ci = ud.idx, .gen = ud.gen, .client = client, .backend = connect.fd };
    for ([_]u1{ 0, 1 }) |dir| {
        const s = try t.expectSqe(.RECV);
        try std.testing.expectEqual(r.source(dir), s.fd);
        try std.testing.expectEqual(r.recv(dir), s.user_data);
    }
    try t.expectNoSqe();
    return r;
}

/// The bytes a send entry hands the kernel.
fn sentBytes(s: Sqe) []const u8 {
    const p: [*]const u8 = @ptrFromInt(s.addr);
    return p[0..s.len];
}

/// The next entry is a send of exactly `bytes`, in place, from `dir`.
fn expectSend(t: *TestWorker, op: linux.IORING_OP, r: TestRelay, dir: u1, aux: u16, bytes: []const u8) !Sqe {
    const s = try t.expectSqe(op);
    try std.testing.expectEqual(r.destination(dir), s.fd);
    try std.testing.expectEqual(r.send(dir, aux), s.user_data);
    try std.testing.expect(s.rw_flags & wrk.MSG_NOSIGNAL != 0);
    try std.testing.expectEqual(@intFromPtr(bytes.ptr), s.addr);
    try std.testing.expectEqual(bytes.len, s.len);
    return s;
}

/// The next entry cancels `target`, by its user_data (ADR-0006), whatever
/// the cancel's own tag: evidence builds tag it for correlation.
fn expectCancel(t: *TestWorker, target: u64) !Sqe {
    const s = try t.expectSqe(.ASYNC_CANCEL);
    try std.testing.expectEqual(target, s.addr);
    return s;
}

/// The next entry closes `fd` for the relay.
fn expectClose(t: *TestWorker, r: TestRelay, fd: sys.fd_t) !Sqe {
    const s = try t.expectSqe(.CLOSE);
    try std.testing.expectEqual(fd, s.fd);
    try std.testing.expectEqual(r.close(), s.user_data);
    return s;
}

/// Complete, in order, what `beginClose` queued: each cancel, then the final
/// completion of the operation it cancelled, and each close. The connection
/// stays until the last of them.
fn completeClose(t: *TestWorker, r: TestRelay, queued: []const Sqe) !void {
    for (queued) |s| {
        try std.testing.expectEqual(State.closing, r.state(t));
        try std.testing.expectEqual(@as(u32, 1), t.w.conns.live);
        switch (s.opcode) {
            .ASYNC_CANCEL => {
                t.complete(s.user_data, 0, 0);
                t.fail(s.addr, .CANCELED, 0);
            },
            .CLOSE => t.complete(s.user_data, 0, 0),
            else => return error.TestUnexpectedSubmission,
        }
    }
    try std.testing.expectEqual(@as(u32, 0), t.w.conns.live);
    try std.testing.expectEqual(State.free, r.state(t));
}

test "relay: an accepted client connects upstream with its deadline linked, then receives on both sides" {
    var t: TestWorker = undefined;
    try t.init(.{});
    defer t.deinit();
    const client = try acceptClient(&t);

    // The connect and its deadline come from one reservation (#54).
    const connect = try t.expectSqe(.CONNECT);
    const ud = UD.unpack(connect.user_data);
    try std.testing.expectEqual(wrk.Op.tcp_connect, ud.op);
    try std.testing.expect(connect.fd >= 0 and connect.fd != client);
    const backend: usize = if (connect.addr == @intFromPtr(&t.addresses[0])) 0 else 1;
    try std.testing.expectEqual(@intFromPtr(&t.addresses[backend]), connect.addr);
    try std.testing.expectEqual(@as(u64, t.address_lengths[backend]), connect.off);
    try std.testing.expect(connect.flags & linux.IOSQE_IO_LINK != 0);
    const deadline = try t.expectSqe(.LINK_TIMEOUT);
    try std.testing.expectEqual(@intFromPtr(&t.deadlines[0]), deadline.addr);
    try std.testing.expectEqual(wrk.Op.ignore, UD.unpack(deadline.user_data).op);
    try t.expectNoSqe();

    // Connected: one multishot receive per side, each picking its buffer
    // from the worker's provided-buffer group.
    t.complete(connect.user_data, 0, 0);
    for ([_]sys.fd_t{ client, connect.fd }, [_]u1{ 0, 1 }) |fd, dir| {
        const s = try t.expectSqe(.RECV);
        try std.testing.expectEqual(fd, s.fd);
        try std.testing.expectEqual(recvUd(ud.idx, dir, ud.gen).pack(), s.user_data);
        try std.testing.expect(s.ioprio & linux.IORING_RECV_MULTISHOT != 0);
        try std.testing.expect(s.flags & linux.IOSQE_BUFFER_SELECT != 0);
        try std.testing.expectEqual(t.w.br.group, s.buf_index);
    }
    try t.expectNoSqe();
}

test "relay: bytes received on one side leave from the same buffer on the other, which goes back to the kernel once sent" {
    var t: TestWorker = undefined;
    try t.init(.{});
    defer t.deinit();
    const r = try openRelay(&t);

    for ([_]u1{ 0, 1 }) |dir| {
        const bid = t.arrive(r.recv(dir), "hello", true);
        const s = try expectSend(&t, .SEND, r, dir, 0xFFFF, t.w.br.data(bid)[0..5]);
        try std.testing.expectEqualStrings("hello", sentBytes(s));
        try t.expectReleased(&.{});
        t.complete(s.user_data, 5, 0);
        try t.expectReleased(&.{bid});
        try t.expectNoSqe();
    }
    try std.testing.expectEqual(@as(u64, 5), t.stats[0].bytes_up.get());
    try std.testing.expectEqual(@as(u64, 5), t.stats[0].bytes_down.get());
}

test "relay: a short send resends the rest of its buffer, which goes back only once all of it is sent" {
    var t: TestWorker = undefined;
    try t.init(.{});
    defer t.deinit();
    const r = try openRelay(&t);

    var payload: [100]u8 = undefined;
    for (&payload, 0..) |*b, i| b.* = @truncate(i);
    const bid = t.arrive(r.recv(0), &payload, true);
    const whole = t.w.br.data(bid);
    const first = try expectSend(&t, .SEND, r, 0, 0xFFFF, whole[0..100]);
    t.complete(first.user_data, 40, 0);
    const rest = try expectSend(&t, .SEND, r, 0, 0xFFFF, whole[40..100]);
    try std.testing.expectEqualSlices(u8, payload[40..], sentBytes(rest));
    try t.expectReleased(&.{});
    t.complete(rest.user_data, 60, 0);
    try t.expectReleased(&.{bid});
    try t.expectNoSqe();
}

test "relay: a backlog of several buffers leaves as one scatter/gather send, in arrival order" {
    var t: TestWorker = undefined;
    try t.init(.{});
    defer t.deinit();
    const r = try openRelay(&t);

    const a = t.arrive(r.recv(0), "one", true);
    const first = try expectSend(&t, .SEND, r, 0, 0xFFFF, t.w.br.data(a)[0..3]);
    // One send in flight per direction: these wait behind it.
    const b = t.arrive(r.recv(0), "two", true);
    const c = t.arrive(r.recv(0), "three", true);
    try t.expectNoSqe();

    t.complete(first.user_data, 3, 0);
    try t.expectReleased(&.{a});
    const s = try t.expectSqe(.SENDMSG);
    try std.testing.expectEqual(r.backend, s.fd);
    try std.testing.expectEqual(r.send(0, 0xFFFF), s.user_data);
    const msg: *const linux.msghdr_const = @ptrFromInt(s.addr);
    try std.testing.expectEqual(@as(usize, 2), msg.iovlen);
    try std.testing.expectEqual(@intFromPtr(t.w.br.data(b).ptr), @intFromPtr(msg.iov[0].base));
    try std.testing.expectEqual(@as(usize, 3), msg.iov[0].len);
    try std.testing.expectEqual(@intFromPtr(t.w.br.data(c).ptr), @intFromPtr(msg.iov[1].base));
    try std.testing.expectEqual(@as(usize, 5), msg.iov[1].len);
    t.complete(s.user_data, 8, 0);
    try t.expectReleased(&.{ b, c });
    try t.expectNoSqe();
}

test "relay: a zero-copy send holds its buffer until its notification, and the next send takes a free slot" {
    var t: TestWorker = undefined;
    try t.init(.{ .zerocopy_min = 1 });
    defer t.deinit();
    const r = try openRelay(&t);

    const a = t.arrive(r.recv(0), &@as([128]u8, @splat('a')), true);
    const first = try expectSend(&t, .SEND_ZC, r, 0, 0, t.w.br.data(a)[0..128]);
    try std.testing.expect(first.ioprio & linux.IORING_SEND_ZC_REPORT_USAGE != 0);
    t.complete(first.user_data, 128, linux.IORING_CQE_F_MORE);
    // Sent, but the kernel may still read the pages: nothing goes back.
    try t.expectReleased(&.{});
    try t.expectNoSqe();

    // Slot 0 still owes its notification, so the next send takes slot 1.
    const b = t.arrive(r.recv(0), &@as([64]u8, @splat('b')), true);
    const second = try expectSend(&t, .SEND_ZC, r, 0, 1, t.w.br.data(b)[0..64]);
    t.complete(second.user_data, 64, linux.IORING_CQE_F_MORE);
    try t.expectReleased(&.{});

    // Each notification gives back its own slot's buffer, in whichever order
    // the kernel posts them.
    t.complete(r.send(0, 1), 0, linux.IORING_CQE_F_NOTIF);
    try t.expectReleased(&.{b});
    t.complete(r.send(0, 0), 0, linux.IORING_CQE_F_NOTIF);
    try t.expectReleased(&.{a});
    try t.expectNoSqe();
    try std.testing.expectEqual(@as(u64, 192), t.stats[0].zc_bytes.get());
}

test "relay: a backlog sent zero-copy leaves as one SENDMSG_ZC, held until its own notification" {
    var t: TestWorker = undefined;
    try t.init(.{ .zerocopy_min = 1 });
    defer t.deinit();
    const r = try openRelay(&t);

    const a = t.arrive(r.recv(1), "one", true);
    const first = try expectSend(&t, .SEND_ZC, r, 1, 0, t.w.br.data(a)[0..3]);
    const b = t.arrive(r.recv(1), "two", true);
    const c = t.arrive(r.recv(1), "three", true);
    try t.expectNoSqe();

    t.complete(first.user_data, 3, linux.IORING_CQE_F_MORE);
    const s = try t.expectSqe(.SENDMSG_ZC);
    try std.testing.expectEqual(r.client, s.fd);
    try std.testing.expectEqual(r.send(1, 1), s.user_data);
    const msg: *const linux.msghdr_const = @ptrFromInt(s.addr);
    try std.testing.expectEqual(@as(usize, 2), msg.iovlen);
    try std.testing.expectEqual(@intFromPtr(t.w.br.data(b).ptr), @intFromPtr(msg.iov[0].base));
    try std.testing.expectEqual(@intFromPtr(t.w.br.data(c).ptr), @intFromPtr(msg.iov[1].base));
    t.complete(s.user_data, 8, linux.IORING_CQE_F_MORE);
    try t.expectReleased(&.{});

    t.complete(r.send(1, 1), 0, linux.IORING_CQE_F_NOTIF);
    try t.expectReleased(&.{ b, c });
    t.complete(r.send(1, 0), 0, linux.IORING_CQE_F_NOTIF);
    try t.expectReleased(&.{a});
    try t.expectNoSqe();
}

// ADR-0018: a zero-copy send that ends inside a buffer leaves its sent
// prefix referenced by the kernel, so the buffer goes back only once every
// notification that references any part of it has arrived.
test "relay: a buffer split across two zero-copy sends goes back only after both notifications, in either order" {
    for ([_][2]u16{ .{ 0, 1 }, .{ 1, 0 } }) |order| {
        var t: TestWorker = undefined;
        try t.init(.{ .zerocopy_min = 1 });
        defer t.deinit();
        const r = try openRelay(&t);

        const bid = t.arrive(r.recv(0), &@as([128]u8, @splat('z')), true);
        const whole = t.w.br.data(bid);
        const first = try expectSend(&t, .SEND_ZC, r, 0, 0, whole[0..128]);
        t.complete(first.user_data, 32, linux.IORING_CQE_F_MORE);
        const rest = try expectSend(&t, .SEND_ZC, r, 0, 1, whole[32..128]);
        t.complete(rest.user_data, 96, linux.IORING_CQE_F_MORE);
        try t.expectNoSqe();

        t.complete(r.send(0, order[0]), 0, linux.IORING_CQE_F_NOTIF);
        try t.expectReleased(&.{});
        t.complete(r.send(0, order[1]), 0, linux.IORING_CQE_F_NOTIF);
        try t.expectReleased(&.{bid});
        try t.expectNoSqe();
    }
}

// ADR-0017: ENOMEM on a zero-copy send is the kernel refusing more pinned
// pages, not a socket failure. The direction resends copying, and returns to
// zero-copy once nothing is owed on any slot.
test "relay: a zero-copy send refused with ENOMEM is resent copying, and zero-copy resumes once nothing is owed" {
    var t: TestWorker = undefined;
    try t.init(.{ .zerocopy_min = 1 });
    defer t.deinit();
    const r = try openRelay(&t);

    const a = t.arrive(r.recv(0), &@as([128]u8, @splat('a')), true);
    const refused = try expectSend(&t, .SEND_ZC, r, 0, 0, t.w.br.data(a)[0..128]);
    t.fail(refused.user_data, .NOMEM, linux.IORING_CQE_F_MORE);
    const copied = try expectSend(&t, .SEND, r, 0, 0xFFFF, t.w.br.data(a)[0..128]);
    try std.testing.expectEqual(@as(u64, 1), t.stats[0].zc_enomem.get());
    try std.testing.expectEqual(State.active, r.state(&t));
    t.complete(copied.user_data, 128, 0);
    try t.expectReleased(&.{a});

    // The refused send's notification frees its slot, and with nothing owed
    // the next chain goes zero-copy again.
    t.complete(r.send(0, 0), 0, linux.IORING_CQE_F_NOTIF);
    try t.expectNoSqe();
    const b = t.arrive(r.recv(0), &@as([64]u8, @splat('b')), true);
    _ = try expectSend(&t, .SEND_ZC, r, 0, 0, t.w.br.data(b)[0..64]);
    try t.expectNoSqe();
}

test "relay: a receive past recv_high is cancelled, and re-armed once the backlog drains to half" {
    var t: TestWorker = undefined;
    // Config's floor: two buffers.
    try t.init(.{ .recv_high = 2 * TestWorker.buffer_size });
    defer t.deinit();
    const r = try openRelay(&t);

    const full: [TestWorker.buffer_size]u8 = @splat('p');
    const a = t.arrive(r.recv(0), &full, true);
    const s = try expectSend(&t, .SEND, r, 0, 0xFFFF, t.w.br.data(a));
    try t.expectNoSqe();
    // The second buffer waits behind the send and reaches recv_high.
    const b = t.arrive(r.recv(0), &full, true);
    const cancel = try expectCancel(&t, r.recv(0));
    try t.expectNoSqe();
    try std.testing.expectEqual(@as(u64, 1), t.stats[0].backpressure.get());

    // The cancelled receive ends, and stays down while the backlog is high.
    t.complete(cancel.user_data, 0, 0);
    t.fail(r.recv(0), .CANCELED, 0);
    try t.expectNoSqe();

    // Half drained: the receive is re-armed before the rest is sent.
    t.complete(s.user_data, TestWorker.buffer_size, 0);
    try t.expectReleased(&.{a});
    const rearmed = try t.expectSqe(.RECV);
    try std.testing.expectEqual(r.client, rearmed.fd);
    try std.testing.expectEqual(r.recv(0), rearmed.user_data);
    _ = try expectSend(&t, .SEND, r, 0, 0xFFFF, t.w.br.data(b));
    try t.expectNoSqe();
}

test "relay: closing cancels each operation by its user_data, closes both sockets, and frees after the last completion" {
    var t: TestWorker = undefined;
    try t.init(.{});
    defer t.deinit();
    const r = try openRelay(&t);
    const bid = t.arrive(r.recv(0), "data", true);
    _ = try expectSend(&t, .SEND, r, 0, 0xFFFF, t.w.br.data(bid)[0..4]);

    // The backend resets: its receive ends, and the relay closes.
    t.fail(r.recv(1), .CONNRESET, 0);
    try std.testing.expectEqual(@as(u64, 1), t.stats[0].peer_resets.get());
    const queued = [_]Sqe{
        try expectCancel(&t, r.recv(0)),
        try expectCancel(&t, r.send(0, 0xFFFF)),
        try expectClose(&t, r, r.client),
        try expectClose(&t, r, r.backend),
    };
    try t.expectNoSqe();

    // The unsent buffer is the connection's until it is freed.
    try t.expectReleased(&.{});
    try completeClose(&t, r, &queued);
    try t.expectReleased(&.{bid});
    try t.expectNoSqe();
}

// ADR-0006, #21: a zero-copy send carries its slot in its user_data, so the
// cancel must echo it. And a send that still owes its notification keeps
// the connection, and the buffer, until that notification arrives.
test "relay: closing cancels a zero-copy send by its slot, and frees only after its notification" {
    var t: TestWorker = undefined;
    try t.init(.{ .zerocopy_min = 1 });
    defer t.deinit();
    const r = try openRelay(&t);
    const bid = t.arrive(r.recv(0), &@as([128]u8, @splat('z')), true);
    _ = try expectSend(&t, .SEND_ZC, r, 0, 0, t.w.br.data(bid)[0..128]);

    beginClose(&t.w, r.ci);
    const queued = [_]Sqe{
        try expectCancel(&t, r.recv(0)),
        try expectCancel(&t, r.recv(1)),
        try expectCancel(&t, r.send(0, 0)),
        try expectClose(&t, r, r.client),
        try expectClose(&t, r, r.backend),
    };
    try t.expectNoSqe();

    // The send had already gone out when its cancel arrived: it completes
    // with its bytes and owes its notification.
    for (queued) |s| t.complete(s.user_data, 0, 0);
    t.fail(r.recv(0), .CANCELED, 0);
    t.fail(r.recv(1), .CANCELED, 0);
    t.complete(r.send(0, 0), 128, linux.IORING_CQE_F_MORE);
    try std.testing.expectEqual(@as(u32, 1), t.w.conns.live);
    try t.expectReleased(&.{});
    try t.expectNoSqe();

    t.complete(r.send(0, 0), 0, linux.IORING_CQE_F_NOTIF);
    try std.testing.expectEqual(@as(u32, 0), t.w.conns.live);
    try t.expectReleased(&.{bid});
    try t.expectNoSqe();
}

test "relay: a completion for a connection already freed only gives back the buffer it carries" {
    var t: TestWorker = undefined;
    try t.init(.{});
    defer t.deinit();
    const r = try openRelay(&t);
    beginClose(&t.w, r.ci);
    const queued = [_]Sqe{
        try expectCancel(&t, r.recv(0)),
        try expectCancel(&t, r.recv(1)),
        try expectClose(&t, r, r.client),
        try expectClose(&t, r, r.backend),
    };
    try t.expectNoSqe();
    try completeClose(&t, r, &queued);

    const bid = t.arrive(r.recv(0), "late", false);
    try t.expectReleased(&.{bid});
    try t.expectNoSqe();
    try std.testing.expectEqual(@as(u64, 1), t.stats[0].stale_free.get());
    try std.testing.expectEqual(@as(u64, 0), t.stats[0].stale_gen.get());
}

test "relay: an end of stream half-closes the other side, and the relay closes once both sides have ended" {
    var t: TestWorker = undefined;
    try t.init(.{});
    defer t.deinit();
    const r = try openRelay(&t);

    // The other tests inspect queued I/O without submitting it. Half-close
    // is synchronous, so give both relay descriptors real connected peers
    // and observe EOF there, not just the absence of an SQE.
    var peers: [2]sys.fd_t = .{ -1, -1 };
    defer for (peers) |fd| sys.closeFd(fd);
    for ([_]sys.fd_t{ r.client, r.backend }, 0..) |fd, i| {
        var pair: [2]sys.fd_t = undefined;
        try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.socketpair(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.CLOEXEC | linux.SOCK.NONBLOCK, 0, &pair)));
        defer sys.closeFd(pair[0]);
        peers[i] = pair[1];
        try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.dup2(pair[0], fd)));
    }
    var byte: [1]u8 = undefined;

    // shutdown(2) is synchronous (ADR-0006), so the first end queues nothing.
    t.complete(r.recv(0), 0, 0);
    try t.expectNoSqe();
    try std.testing.expectEqual(State.active, r.state(&t));
    try std.testing.expectEqual(@as(usize, 0), linux.read(peers[1], &byte, 1));
    try std.testing.expectEqual(linux.E.AGAIN, linux.errno(linux.read(peers[0], &byte, 1)));

    t.complete(r.recv(1), 0, 0);
    try std.testing.expectEqual(@as(usize, 0), linux.read(peers[0], &byte, 1));
    const queued = [_]Sqe{
        try expectClose(&t, r, r.client),
        try expectClose(&t, r, r.backend),
    };
    try t.expectNoSqe();
    try completeClose(&t, r, &queued);
}

test "relay: without half_close, the first end of stream closes the relay" {
    var t: TestWorker = undefined;
    try t.init(.{ .half_close = false });
    defer t.deinit();
    const r = try openRelay(&t);

    t.complete(r.recv(0), 0, 0);
    const queued = [_]Sqe{
        try expectCancel(&t, r.recv(1)),
        try expectClose(&t, r, r.client),
        try expectClose(&t, r, r.backend),
    };
    try t.expectNoSqe();
    try completeClose(&t, r, &queued);
}

test "relay: a refused connect retries the other backend, then closes the client" {
    var t: TestWorker = undefined;
    try t.init(.{ .retries = 1 });
    defer t.deinit();
    const client = try acceptClient(&t);

    const first = try t.expectSqe(.CONNECT);
    _ = try t.expectSqe(.LINK_TIMEOUT);
    t.fail(first.user_data, .CONNREFUSED, 0);
    const retried = try t.expectSqe(.CONNECT);
    _ = try t.expectSqe(.LINK_TIMEOUT);
    try std.testing.expectEqual(first.user_data, retried.user_data);
    try std.testing.expect(retried.addr != first.addr);
    try std.testing.expectEqual(@as(u64, 1), t.stats[0].connect_retried.get());

    // Out of retries: the client is closed. The connect's final completion
    // ends its in-flight state, so no obsolete connect cancel is queued.
    t.fail(retried.user_data, .CONNREFUSED, 0);
    try std.testing.expectEqual(@as(u64, 1), t.stats[0].connect_failed.get());
    const close = try t.expectSqe(.CLOSE);
    try std.testing.expectEqual(client, close.fd);
    try t.expectNoSqe();

    // The close is the last completion; until then the object stays live.
    try std.testing.expectEqual(@as(u32, 1), t.w.conns.live);
    t.complete(close.user_data, 0, 0);
    try std.testing.expectEqual(@as(u32, 0), t.w.conns.live);
}
