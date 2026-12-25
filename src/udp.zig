//! udp.zig — connectionless relay with per-flow session affinity.
//!
//! Because every worker binds the listening port inside the same SO_REUSEPORT
//! group, the kernel hashes each 4-tuple to exactly one worker for the whole
//! life of the flow. The session table can therefore be plain, lock-free,
//! worker-private memory.
//!
//! Each session owns a connected upstream socket. Connecting it means the
//! return path is an ordinary multishot receive — no demultiplexing, and the
//! kernel drops replies from anyone but the chosen backend.
//!
//! One rule holds in both directions: a datagram is relayed whole, an empty
//! one included, or it is dropped whole and counted. UDP keeps message
//! boundaries, so the first `buffer_size` bytes of a longer datagram are a
//! different message, and the peer cannot tell it from the one that was sent.
//! Each direction reads the kernel's own verdict on whether the datagram fit
//! its buffer (`forward`, `onUpstreamRecv`); a datagram that did not is
//! `zl4_udp_oversized`.
//!
//! A reply leaves from the address its client sent to. A listener bound to
//! one address gets that from the kernel. One bound to the wildcard has to
//! ask where each datagram was sent, keep the answer in the session's key,
//! and name it on every eligible unicast reply (pktinfo.zig, #164's ADR-0029).

const std = @import("std");
const sys = @import("sys.zig");
const config = @import("config.zig");
const pool = @import("pool.zig");
const port_search = @import("port_search.zig");
const bufring = @import("bufring.zig");
const rearm = @import("rearm.zig");
const upstream = @import("upstream.zig");
const metrics = @import("metrics.zig");
const pktinfo = @import("pktinfo.zig");
const wrk = @import("worker.zig");
const reuse = @import("reuse.zig");
const recovery = @import("recovery.zig");
const Family = @import("control.zig").Family;

const linux = sys.linux;
const posix = sys.posix;
const Worker = wrk.Worker;
const UD = wrk.UD;
const NIL = pool.NIL;
const NILB = bufring.NIL;

/// Rested ports a worker frees at most in one tick, about a microsecond
/// each. A flow that needs one frees what it needs itself (`admitSession`).
pub const PORTS_PER_TICK = 512;

/// Datagrams in flight towards one peer before we start shedding. UDP has no
/// flow control, so the only honest response to a backlog is to drop.
pub const MAX_INFLIGHT: u16 = 64;

const MSG_TRUNC: u32 = linux.MSG.TRUNC;
const RECVMSG_HDR = @sizeOf(linux.io_uring_recvmsg_out);
const NAME_RESERVED = @sizeOf(posix.sockaddr.in6);
/// Of a reply's SEND or SENDMSG. With MSG_DONTWAIT the ring makes one attempt
/// as it takes the entry and does not poll for room: a full send buffer
/// completes it with EAGAIN, whether or not the socket is O_NONBLOCK.
const REPLY_FLAGS = wrk.MSG_NOSIGNAL | linux.MSG.DONTWAIT;

/// Where the payload of a client's datagram starts in its buffer: the
/// listener's receive writes its header first, then leaves the space its
/// template reserved for the client's address and, on a wildcard listener,
/// for the control data that says where the datagram was sent. The reserved
/// sizes, whatever the kernel wrote into them.
inline fn payloadOffset(reach: pktinfo.Reach) u32 {
    return RECVMSG_HDR + NAME_RESERVED + reach.controlRoom();
}

/// The longest datagram a client can send a listener through a `buffer_size`
/// buffer: what `payloadOffset` leaves. 44 bytes less than the buffer on a
/// listener bound to one address, 72 less on `0.0.0.0`, 112 less on `[::]`.
pub fn requestRoom(buffer_size: u32, reach: pktinfo.Reach) u32 {
    return buffer_size -| payloadOffset(reach);
}

/// The longest datagram a server can answer with: the return receive is on a
/// connected socket and needs no header, so the whole buffer is payload.
pub fn replyRoom(buffer_size: u32) u32 {
    return buffer_size;
}

/// A datagram that did not fit its buffer: dropped whole, never relayed as
/// its prefix. `udp_dropped` counts it with every other shed datagram, and
/// `udp_oversized` by itself, because the remedy differs: a larger
/// `buffer_size`, not less load.
fn reject(w: *Worker, direction: metrics.UdpDirection, bid: u16, reason: metrics.UdpRejection) void {
    w.stats.udp(direction).rejected.inc(reason);
    if (reason == .oversized) w.stats.udp_oversized.inc();
    w.stats.udp_dropped.inc();
    if (bid != NILB) dropBuffer(w, bid);
}

pub const State = enum(u8) { free = 0, open, closing };

pub const Session = struct {
    free_next: u32 = 0,
    wheel_next: u32 = NIL,
    wheel_prev: u32 = NIL,
    wheel_slot: u32 = NIL,
    hash_next: u32 = NIL,

    gen: u16 = 0,
    lid: u16 = 0,
    backend: u16 = upstream.NO_SERVER,
    refs: u16 = 0,
    inflight: u16 = 0,

    state: State = .free,
    acquired: bool = false,
    /// Holds one of its enforced cell's flow credits (budget.zig), from
    /// before its socket was made until `maybeFree` frees its slot.
    budgeted: bool = false,
    /// The ring refused a submission for this session; the next lap asks
    /// again for what its state still asks for (`retry`).
    refused: bool = false,
    /// A request has been sent on `fd_up`, so what it receives may be a
    /// reply (`ask`).
    asked: bool = false,
    /// The return receive; rearm.zig says when it is due.
    arm: rearm.Arm = .{},

    fd_up: sys.fd_t = -1,
    sampled_drops: u32 = 0,
    /// When a datagram of the flow was last seen, relayed or shed: one its
    /// client or its backend sent, and a request once more when the kernel
    /// has sent it. Its idle time counts from here, and so does its source
    /// port's rest once it has ended (reuse.zig): never from before the last
    /// datagram on its upstream tuple.
    last_ms: u64 = 0,

    /// Flow key: the client's address, and with it `from`.
    key: sys.Addr = .{},
    /// Same address in kernel form: the destination of every reply, and it
    /// must stay put for as long as a send references it.
    sa: [28]u8 align(8) = @splat(0),
    // sockaddr_in and sockaddr_in6 are 16 and 28 bytes respectively.
    // One byte keeps the #188 drop sample within the #149 session budget.
    sa_len: u8 = 0,
    /// Where the client sent its datagrams, on a wildcard listener: the other
    /// half of the flow key, and the source every reply names. Unnamed on a
    /// listener bound to one address, and for a destination no reply can come
    /// from (pktinfo.zig). Like `sa` it stays put while a send references it,
    /// and this one the kernel does read again after the submission.
    from: pktinfo.Source = .{},
};

/// What a named reply's SENDMSG reads at its submission and not again: the
/// header and its one iovec. The worker keeps one beside every submission
/// entry (`Worker.replyMsg`), so it lives exactly as long as the entry does
/// and a reply allocates nothing. What the kernel reads later, the client's
/// address aside, is the control message and the payload: the session and
/// the relay buffer hold those until the completion.
pub const ReplyMsg = extern struct {
    msg: linux.msghdr_const,
    iov: posix.iovec_const,
};

/// Linux SO_MEMINFO, uapi/linux/sock_diag.h: SK_MEMINFO_DROPS is the
/// ninth u32. Read while we still own the fd. The kernel reports a running
/// per-socket count; charge only the delta, including across one wrap.
/// Multiple wraps and drops after our last observation remain unknown.
pub fn sampleDrops(work: *metrics.UdpWork, fd: sys.fd_t, previous: *u32) void {
    var info: [9]u32 = undefined;
    var len: linux.socklen_t = @sizeOf(@TypeOf(info));
    const rc = linux.getsockopt(fd, sys.SOL_SOCKET, linux.SO.MEMINFO, @ptrCast(&info), &len);
    if (linux.errno(rc) != .SUCCESS or len < @sizeOf(@TypeOf(info))) {
        work.kernel_drop_sample_errors.inc();
        return;
    }
    work.kernel_drops_observed.add(info[8] -% previous.*);
    previous.* = info[8];
    work.kernel_drop_samples.inc();
}

/// At most one listener slot and one session slot per tick, not a sweep
/// of a potentially huge pool. Sample again on retirement. The pool's peak
/// bounds all ever-used indices because the free list first visits unused
/// slots in ascending order, reusing freed slots first.
pub fn sampleTick(w: *Worker) void {
    if (w.listeners.len != 0) {
        const l = &w.listeners[w.sample_listener];
        w.sample_listener = (w.sample_listener + 1) % w.listeners.len;
        if (l.cfg.proto == .udp and l.fd >= 0) sampleDrops(w.stats.udp(.up), l.fd, &l.sampled_drops);
    }
    if (w.sessions.live != 0) {
        const s = w.sessions.at(w.sample_session);
        w.sample_session = (w.sample_session + 1) % w.sessions.peak;
        if (s.state == .open) sampleDrops(w.stats.udp(.down), s.fd_up, &s.sampled_drops);
    }
}

inline fn recvUd(si: u32, gen: u16) UD {
    return .{ .op = .udp_recv_up, .idx = @intCast(si), .gen = gen };
}

// ---------------------------------------------------------------------------
// flow table
// ---------------------------------------------------------------------------

inline fn bucketOf(w: *Worker, lid: u16, key: sys.Addr, from: *const pktinfo.Source) u32 {
    return @intCast((key.hash() ^ from.hash() ^ (@as(u64, lid) *% 0x9E3779B97F4A7C15)) & w.bucket_mask);
}

fn lookup(w: *Worker, lid: u16, key: sys.Addr, from: *const pktinfo.Source) ?u32 {
    var idx = w.buckets[bucketOf(w, lid, key, from)];
    while (idx != NIL) {
        const s = w.sessions.at(idx);
        if (s.state == .open and s.lid == lid and s.key.eql(key) and s.from.eql(from)) return idx;
        idx = s.hash_next;
    }
    return null;
}

fn hashInsert(w: *Worker, si: u32) void {
    const s = w.sessions.at(si);
    const b = bucketOf(w, s.lid, s.key, &s.from);
    s.hash_next = w.buckets[b];
    w.buckets[b] = si;
}

fn hashRemove(w: *Worker, si: u32) void {
    const s = w.sessions.at(si);
    const b = bucketOf(w, s.lid, s.key, &s.from);
    var idx = w.buckets[b];
    var prev: u32 = NIL;
    while (idx != NIL) {
        if (idx == si) {
            if (prev == NIL) w.buckets[b] = s.hash_next else w.sessions.at(prev).hash_next = s.hash_next;
            s.hash_next = NIL;
            return;
        }
        prev = idx;
        idx = w.sessions.at(idx).hash_next;
    }
}

// ---------------------------------------------------------------------------
// dispatch
// ---------------------------------------------------------------------------

pub fn dispatch(w: *Worker, ud: UD, cqe: linux.io_uring_cqe) void {
    if (ud.op == .udp_recv_listen) {
        onListenRecv(w, @intCast(ud.idx), cqe);
        return;
    }
    const si: u32 = ud.idx;
    const s = w.sessions.at(si);
    if (s.gen != ud.gen or s.state == .free) {
        // Same second line of defence as tcp.dispatch; see noteStale.
        wrk.noteStale(w, "session", si, ud, s.gen, s.state == .free, @tagName(s.state));
        if (wrk.bufferOf(cqe)) |bid| {
            if (!w.br.noteConsumed(bid)) w.stats.bundle_desync.inc();
            dropBuffer(w, bid);
        }
        return;
    }
    switch (ud.op) {
        .udp_recv_up => onUpstreamRecv(w, si, cqe),
        .udp_send_up, .udp_send_cli => onSendDone(w, si, ud, cqe),
        .udp_before_ask => onBeforeAsk(w, si, cqe),
        else => unreachable,
    }
    // As in tcp.dispatch: the handlers change state only, and a final
    // completion's reference is dropped here, after its handler.
    wrk.dropIfFinal(s, cqe);
    maybeFree(w, si);
}

inline fn dropBuffer(w: *Worker, bid: u16) void {
    w.br.take(bid, 0, 0);
    w.br.release(bid);
}

// ---------------------------------------------------------------------------
// client -> upstream
// ---------------------------------------------------------------------------

fn onListenRecv(w: *Worker, lid: u16, cqe: linux.io_uring_cqe) void {
    const l = &w.listeners[lid];
    const more = wrk.hasMore(cqe);
    if (!more) l.arm.ended();
    // Whatever ended it, submitted again on the way out. An ENOBUFS too:
    // re-armed at once, it would fail the same way at once for as long as
    // userspace holds every buffer, so the re-arm parks it until the flush
    // that returns them (rearm.zig, #125).
    defer if (!more) w.receiveEnded(Worker.listenerArm(lid), wrk.outOfBuffers(cqe));

    if (cqe.res <= 0) {
        if (cqe.res < 0) w.stats.udp(.up).receiveError(cqe.err());
        if (cqe.res < 0) switch (cqe.err()) {
            .NOBUFS, .CANCELED, .INTR, .AGAIN => {},
            else => w.stats.io_errors.inc(),
        };
        return;
    }

    w.stats.udp(.up).received.inc();
    const total: u32 = @intCast(cqe.res);
    const bid = wrk.bufferOf(cqe) orelse {
        w.stats.io_errors.inc();
        return reject(w, .up, NILB, .malformed);
    };
    // Every buffer-carrying completion advances the shadow of the kernel's
    // ring head (bufring.zig); recvmsg never bundles, so always one.
    if (!w.br.noteConsumed(bid)) w.stats.bundle_desync.inc();

    forward(w, lid, bid, total);
}

fn forward(w: *Worker, lid: u16, bid: u16, total: u32) void {
    const l = &w.listeners[lid];
    const buf = w.br.data(bid);
    const payload_off = payloadOffset(l.reach);
    if (total < payload_off) return reject(w, .up, bid, .malformed);

    // A buffer starts at a multiple of `buffer_size`, which need not be a
    // multiple of four: read the header where it lies. An aligned cast
    // panicked a Debug build on the second datagram at `buffer_size 4097`.
    const out: *align(1) const linux.io_uring_recvmsg_out = @ptrCast(buf.ptr);
    // The kernel's verdict for this direction: recvmsg reports a datagram
    // longer than the room left after the header and the address.
    if ((out.flags & MSG_TRUNC) != 0) return reject(w, .up, bid, .oversized);
    if (out.namelen == 0 or out.namelen > NAME_RESERVED) return reject(w, .up, bid, .malformed);

    const key = sys.Addr.fromRaw(buf.ptr + RECVMSG_HDR, out.namelen);
    if (key.family == 0) return reject(w, .up, bid, .malformed);
    // Where it was sent, on a listener that takes datagrams for more than
    // one address. The kernel always says; a datagram it said nothing for is
    // dropped, because its reply would come from a guessed address.
    var from: pktinfo.Source = .{};
    if (l.reach != .bound) {
        const control = buf[RECVMSG_HDR + NAME_RESERVED ..][0..@min(out.controllen, l.reach.controlRoom())];
        from = pktinfo.Source.learn(l.reach, control) orelse {
            if (!l.said_unreported) {
                l.said_unreported = true;
                var b: [64]u8 = undefined;
                sys.warn("worker {d}: listen udp {s}: the kernel did not say where a datagram was sent ({d} bytes of control data, flags 0x{x}). It is dropped and counted in zl4_udp_dropped, as each one like it will be: its reply would leave from a guessed address. Something has changed this socket's options, or asked it for other control data", .{ w.id, l.local.str(&b), out.controllen, out.flags });
            }
            return reject(w, .up, bid, .malformed);
        };
    }
    const len = total - payload_off;

    const found = lookup(w, lid, key, &from);
    if (found) |idx| {
        w.sessions.at(idx).last_ms = w.now;
        if (w.sessions.at(idx).inflight >= MAX_INFLIGHT) return reject(w, .up, bid, .backlog);
    }
    // A first send has no binding yet. Check its worker-local costs before
    // acquiring a slot, flow credit or socket. This issuer cannot dispatch
    // another send between this check and queueing. Even an empty request
    // retains the listener's recvmsg buffer.
    if (overBudget(w, lid, found, true, len)) return reject(w, .up, bid, .budget);
    // A budgeted first binding must be able to queue its trigger too.
    // One send, the look before it (`ask`) and at most one return receive;
    // the latter can park.
    // Preserve legacy non-enforced retry semantics on a refusing ring.
    const b = &w.shared.budgets;
    if (found == null and b.active and b.listeners[lid].enforced and !w.ensureSqRoom(3))
        return reject(w, .up, bid, .submission);
    const si = found orelse admitSession(w, lid, key, &from, null) catch
        return reject(w, .up, bid, .admission);
    const s = w.sessions.at(si);

    var op: linux.io_uring_sqe = undefined;
    op.prep_send(s.fd_up, w.br.data(bid)[payload_off..][0..len], wrk.MSG_NOSIGNAL);
    const ud: UD = .{ .op = .udp_send_up, .idx = @intCast(si), .gen = s.gen, .aux = bid };
    // Nothing asked and nothing in flight: this is the first request, or
    // the first after one the kernel did not send.
    const queued = if (s.asked or s.inflight != 0) w.submitFor(s, ud, op) else ask(w, s, ud, op);
    if (!queued) return reject(w, .up, bid, .submission);
    w.stats.udp(.up).pending.add(1);
    charge(w, si, true, len);
    w.br.take(bid, payload_off, len);
    s.inflight += 1;
    w.stats.udp_packets_up.inc();
    w.stats.bytes_up.add(len);
}

/// Queue a flow's first request with, right in front of it, a look at what
/// its upstream socket already holds: that came before the request and is no
/// reply. It can be there because the kernel gives the socket its port, and
/// delivers to it from anyone, before it connects it; and because the request
/// leaves only at the end of the lap, until when the backend, which may still
/// be answering whoever had the port before, can reach it too.
///
/// Two completions can say so, and either ends the flow (`tooEarly`):
///  - the return receive's, if it comes before the request's. The receive is
///    queued first and takes what is there as it is submitted; a reply is
///    received by later task work, whose completion follows the request's.
///  - this look's, if it took a datagram. The receive sees nothing if it is
///    parked or the kernel has no buffer for it, and what waited would look
///    like a reply once it is armed again.
/// The look asks for no bytes, so it needs no buffer, and never waits. The
/// two entries are neighbours in the ring, and as a rule the kernel takes
/// both in one enter. It may stop between them, out of memory for the
/// second, and take that at the worker's next enter. What is still taken for
/// a reply is a datagram the kernel puts on the socket after the look: one
/// that lands between the two entries, or one it had begun to deliver, on
/// another CPU, before the connect and finished after the request.
fn ask(w: *Worker, s: *Session, request: UD, send: linux.io_uring_sqe) bool {
    var look: linux.io_uring_sqe = undefined;
    look.prep_rw(.RECV, s.fd_up, 0, 0, 0);
    look.rw_flags = linux.MSG.DONTWAIT | MSG_TRUNC;
    return w.submitPairFor(s, .{ .{ .op = .udp_before_ask, .idx = request.idx, .gen = request.gen }, request }, .{ look, send });
}

fn onBeforeAsk(w: *Worker, si: u32, cqe: linux.io_uring_cqe) void {
    if (cqe.res < 0) {
        // Only EAGAIN says that nothing was there. A look that failed (no
        // memory, say) saw nothing either way, so what the socket holds
        // could pass for a reply: the flow ends as for an early datagram,
        // but none is counted.
        if (cqe.err() == .AGAIN or w.sessions.at(si).state != .open) return;
        w.stats.udp(.down).receiveError(cqe.err());
        w.stats.io_errors.inc();
        return closeSession(w, si);
    }
    w.stats.udp(.down).received.inc();
    w.sessions.at(si).last_ms = w.now;
    tooEarly(w, si, NILB);
}

/// A datagram that was there before the flow's first request: dropped, and
/// the flow with it. Not only the datagram: what else came before the
/// request may still wait on the socket, behind an empty datagram that ended
/// the receive for one, and nothing would tell it from a reply once the
/// receive is armed again. The client's next datagram opens a new flow on a
/// new socket; the request sent on this one is not replayed.
fn tooEarly(w: *Worker, si: u32, bid: u16) void {
    if (w.sessions.at(si).state != .open) return reject(w, .down, bid, .closing);
    reject(w, .down, bid, .early);
    closeSession(w, si);
}

/// Why a binding was not had. `Deferred`: this worker or host is short of
/// something local (a session slot, a descriptor, a source port, a buffer
/// for the return receive, submission room) or is draining; a later
/// datagram may ask again. `Failed`: no backend that is up could be had
/// (none selectable, its connect refused, or it left the healthy set while
/// being acquired).
pub const Refusal = error{ Deferred, Failed };

/// The enforced budgets' verdict on one more send (#182): true, and
/// counted under its scope and kind, when the datagram is to be shed whole.
/// Always false when no cell is enforced.
inline fn overBudget(w: *Worker, lid: u16, si: ?u32, buffer: bool, bytes: u32) bool {
    const b = &w.shared.budgets;
    if (!b.active) return false;
    const led = &b.ledgers[w.id];
    // A flow's account binds its sends only where the cell asked for flow
    // send limits; one kept for a retiring limit alone does not (#187).
    const ll = b.listeners[lid];
    const flow = if (si != null and ll.enforced and b.cells[ll.cell].flow_sends) led.flow(si.?) else null;
    const why = b.admit(led, lid, .{
        .pending = if (flow) |f| f.pending else 0,
        .held_bytes = if (flow) |f| f.bytes else 0,
        .bytes = bytes,
        .buffer = buffer,
    }, w.br.held, w.br.count) orelse return false;
    b.shed(led, lid, why);
    return true;
}

/// A queued send retains its logical flow account through replacement.
inline fn charge(w: *Worker, si: u32, buffer: bool, bytes: u32) void {
    const b = &w.shared.budgets;
    const s = w.sessions.at(si);
    if (!s.budgeted) return;
    const led = &b.ledgers[w.id];
    if (led.flow(si)) |f| {
        f.pending += 1;
        f.bytes += bytes;
    }
    b.charge(led, s.lid, buffer, bytes);
}

/// Move the open session `old` to a new binding, which this either commits
/// whole or does not make at all. The caller's policy has decided that the
/// flow may move; this decides only whether a replacement can be had now. On
/// success the new binding is in lookup with its return receive submitted,
/// and `old` is closing: its operations still in flight keep their own
/// references and complete on it, never on the new binding, and none of its
/// datagrams is sent again. On refusal nothing has changed: `old` is still
/// the flow's binding, with its socket, receive, backend and timer, and the
/// provisional slot and socket are already given back. The caller must not
/// relay the triggering datagram to `old`'s backend on a refusal: the policy
/// that asked for the move is why it may not go there.
///
/// One move is counted once in `udp_moves_attempted` and in exactly one of
/// `udp_sessions_moved` (committed), `udp_moves_deferred` and
/// `udp_moves_failed`.
///
/// A move retires `old`, so it is the one step that adds a retiring
/// generation by choice. In an enforced cell with a retiring limit (#187) it
/// waits, deferred as `retiring`, while the flow's own replaced generations
/// or its cell's retiring bindings on this worker are at their limit,
/// counted from what is retiring, never from what is open.
pub fn replaceSession(w: *Worker, old: u32, trigger_bytes: u32) (Refusal || error{Budget})!u32 {
    const s = w.sessions.at(old);
    std.debug.assert(s.state == .open);
    w.stats.udp_moves_attempted.inc();
    const b = &w.shared.budgets;
    if (b.active and s.budgeted) {
        const led = &b.ledgers[w.id];
        if (b.admitMove(led, s.lid, led.flowRetiring(old))) |scope| {
            b.deferMove(led, s.lid, scope);
            w.stats.udp_moves_deferred.inc();
            w.stats.udp_moves_refused.inc(.retiring);
            return error.Deferred;
        }
    }
    // The trigger is part of admission. This issuer has exclusive use of
    // the ledger through the immediate send, just as for ensureSqRoom.
    // No credit is charged until queueing succeeds. On Budget the caller
    // must reject this datagram once as .budget, not also as .move.
    if (overBudget(w, s.lid, old, true, trigger_bytes)) {
        w.stats.udp_moves_deferred.inc();
        w.stats.udp_moves_refused.inc(.budget);
        return error.Budget;
    }
    const si = admitSession(w, s.lid, s.key, &s.from, old) catch |e| {
        switch (e) {
            error.Deferred => w.stats.udp_moves_deferred.inc(),
            error.Failed => w.stats.udp_moves_failed.inc(),
        }
        return e;
    };
    w.stats.udp_sessions_moved.inc();
    return si;
}

/// Count one refusal once, under its bounded reason: a new flow's in
/// `udp_flows_refused` (#188), a move's in `udp_moves_refused`. Only the
/// backend's own refusals fail; every local shortage defers.
fn refuse(w: *Worker, moving: bool, why: metrics.UdpMoveRefusal) Refusal {
    if (moving) w.stats.udp_moves_refused.inc(why) else w.stats.udp_flows_refused.inc(why.flow());
    return switch (why) {
        .no_backend, .connect => error.Failed,
        else => error.Deferred,
    };
}

/// Why no socket could be had, as a refusal's reason.
fn noSocket(e: sys.FlowSocketError) metrics.UdpMoveRefusal {
    return switch (e) {
        error.DescriptorsUnavailable => .descriptors,
        error.MemoryUnavailable => .memory,
        error.Sys => .socket,
    };
}

/// No local source port or address for the binding: `refuse`, and the count
/// #168's readers use. While ports of ended flows rest, on any worker, it is
/// their rest that leaves none: the reuse distance's refusal, and no
/// shortage a wider range alone explains.
fn refuseSource(w: *Worker, moving: bool) Refusal {
    for (w.shared.stats) |*st| {
        if (st.udp_ports_resting.get() > 0) return refuse(w, moving, .reuse_distance);
    }
    w.stats.udp_source_unavailable.inc();
    return refuse(w, moving, .source);
}

/// Opens a session for a new flow (`old` null), or the replacement for the
/// open binding `old`, or refuses and counts the refusal once under its
/// bounded reason (`refuse`); the caller drops the datagram, also once.
/// The caller owns eligibility. A non-null `old` is the open binding for
/// this key and requests a replacement, never an eviction. Until commit,
/// neither lookup nor the kernel knows about the provisional slot, so the
/// errdefers below are its complete rollback (no async references).
///
/// A replacement in a cell that funds Recovery (`min_moves`, #173) is made on
/// a reservation its worker holds (`drawn`): its slot, flow credit, socket and
/// submission entries, and nothing Data could have had. With none whole and
/// free it is deferred. recovery.zig says what becomes of the reservation.
fn admitSession(w: *Worker, lid: u16, key: sys.Addr, from: *const pktinfo.Source, old: ?u32) Refusal!u32 {
    const moving = old != null;
    if (w.draining) return refuse(w, moving, .draining);
    // What has rested is anyone's, before the kernel is asked for a port:
    // more is freed than this flow takes. While this run, its worker or the
    // cell must wait for a rest to end, the kernel is not asked. A reservation
    // has its port, and the cell's limit has counted it: only what an earlier
    // run may have used it for holds that one back too.
    freePorts(w, 2);
    if (w.ports.waits(w.now)) return refuse(w, moving, .reuse_distance);
    const drawn: ?recovery.Draw = if (moving) (recovery.draw(w, lid) catch return refuse(w, moving, .recovery)) else null;
    if (drawn == null and (w.ports.full() or (w.shared.budgets.active and
        !w.shared.budgets.mayUsePort(&w.shared.budgets.ledgers[w.id], lid, recovery.portsKept(w, lid)))))
        return refuse(w, moving, .reuse_distance);
    // The cell's flow credit before anything else is taken for the binding:
    // a replacement needs one of its own while the old binding retires.
    const budgets = &w.shared.budgets;
    const claim: @TypeOf(budgets.*).Claim = if (drawn) |d| d.claim() else if (budgets.active) budgets.claimFlow(lid) else .uncharged;
    if (claim == .refused) return refuse(w, moving, .cell_flows);
    errdefer if (claim == .charged and drawn == null) budgets.releaseFlow(lid);
    if (moving) {
        // What a replacement needs from the ring, checked before a socket or
        // a source port is taken for it: room for one new receive, at most
        // the old receive's cancel, and the triggering datagram's send with
        // the look before it (`ask`). The worker is the only issuer, and
        // nothing between here and that send dispatches or reserves. The
        // return receive must be armed, not parked. Even with credit it would
        // queue behind older waiters (#183). A first assignment may wait; a
        // replacement is not usable until its receive is armed.
        if (!w.canArmNewReceive()) {
            w.stats.buf_exhausted.inc();
            return refuse(w, moving, .buffers);
        }
        if (!w.ensureSqRoomKeeping(recovery.SQ_ENTRIES, w.recovery.keepBeside(drawn))) return refuse(w, moving, .submission);
    }
    const si = if (drawn) |d| d.slot() else w.sessions.alloc() orelse {
        w.stats.conns_rejected.inc();
        return refuse(w, moving, .sessions);
    };
    errdefer {
        if (drawn == null) w.sessions.free(si);
        noteHeld(w);
    }
    const s = w.sessions.at(si);
    const gen = s.gen;
    s.* = .{};
    s.gen = gen;
    s.lid = lid;
    s.key = key;
    s.sa_len = @intCast(key.toRaw(&s.sa));
    s.from = from.*;
    s.budgeted = claim == .charged;

    const l = &w.listeners[lid];
    const hash_key = if (l.cfg.balance == .hash) key.hashIp() else 0;
    const avoid = if (old) |idx| w.sessions.at(idx).backend else upstream.NO_SERVER;
    const bi = l.sel.pick(&w.rng, hash_key, avoid) orelse return refuse(w, moving, .no_backend);
    s.backend = bi;

    const server = l.group.servers[bi];
    const family = Family.of(server.addr);
    // With no source port left, or few, the kernel's search for one stalls
    // every flow this worker has. While the last ones are being rested for
    // it is not asked, and the refusal is the one it would have given
    // (port_search.zig). A replacement's search costs the same and waits too,
    // unless it has a held socket, whose port needs none.
    const searches = &w.port_searches[@backingInt(family)];
    const began = sys.nowNs();
    if (drawn == null and !searches.mayAsk(began)) return refuseSource(w, moving);
    // A socket the process or kernel cannot provide is the proxy's
    // shortage: counted by reason and the backend is not blamed. Descriptor
    // and memory shortages are not logged; any other socket failure
    // (`.socket`) is logged by `sys.fail`, once per refused datagram. The
    // flow's next datagram asks again.
    const opts: sys.UpstreamOpts = .{ .sndbuf = l.cfg.sndbuf, .rcvbuf = l.cfg.rcvbuf };
    var fd = if (drawn) |d| d.socket(family, opts) else sys.makeDatagramUpstream(server.addr.family, opts) catch |e| return refuse(w, moving, noSocket(e));
    // Synchronous: no submission has named this descriptor yet.
    errdefer if (drawn) |d| d.rollback(w, family) else if (fd >= 0) sys.closeFd(fd);
    // Where the last search was long, the port behind the one it found is
    // tried first (port_search.zig), unless the table says that it is too
    // young: held, it would take a resting place and one of the flow's tries.
    // Taken, the socket is as it was, and the kernel is asked.
    const neighbour = &w.port_neighbours[@backingInt(family)];
    const guess: ?u16 = if (drawn == null) neighbour.take(&w.shared.automatic_ports) else null;
    const guess_at = sys.nowNs();
    const guessed = if (guess) |p| !w.ports.young(server.addr, p) and sys.bindPort(fd, server.addr.family, p) else false;
    const search_at = if (guess != null) sys.nowNs() else guess_at;
    // What a rest is charged for, on every way out: the socket and the search,
    // not the guess between them.
    const charged_from = began + (search_at -| guess_at);
    // A connected datagram socket gives us source filtering and a plain recv
    // for the return path. The session exists only once that connect has
    // succeeded: before it, nothing is published, acquired or counted, and a
    // refusal undoes the slot and the socket. A socket left unconnected was a
    // phantom session (#168): looked up for its client's later datagrams,
    // each send on it failed, and the first one bound the next freed source
    // port without a peer, so the client never got through and the port was
    // lost to every other client too.
    sys.connectDatagram(fd, server.addr) catch |e| {
        switch (e) {
            // No source port or address left here: the proxy's shortage,
            // not the backend's, so no passive-health penalty. The flow's
            // next datagram asks again, once the search has been rested for.
            error.PortsUnavailable => {
                searches.asked(charged_from, sys.nowNs(), false);
                return refuseSource(w, moving);
            },
            error.SourceUnavailable => return refuseSource(w, moving),
            error.MemoryUnavailable => return refuse(w, moving, .memory),
            error.DescriptorsUnavailable => return refuse(w, moving, .descriptors),
            error.Sys => {
                w.stats.connect_failed.inc();
                l.group.reportFailure(bi);
                return refuse(w, moving, .connect);
            },
        }
    };
    // The kernel gives no port away that this run holds, but it may give one
    // an earlier run used too recently. Then `fd` is another socket, or none
    // (-1).
    // The search this took is rested for like the kernel's own. A held socket
    // has a port that had rested when it was bound.
    const port = if (drawn) |d| d.port(family) else w.ports.settle(&fd, server.addr, opts) catch |e| {
        searches.asked(charged_from, sys.nowNs(), true); // the ports were there
        return refuse(w, moving, noSocket(e));
    };
    if (drawn == null) {
        const ended = sys.nowNs();
        // The guess was no search, unless its port was too young after all (a
        // run beside this one can have used it since the look before the bind)
        // and `settle` has asked the kernel.
        const held = guessed and (port == guess or port == 0);
        if (held) neighbour.hit(guess.?) else {
            searches.asked(charged_from, ended, port != null);
            const long = ended -| search_at > port_search.FREE_NS;
            if (port) |p| neighbour.found(if (p != 0 or !long) p else (sys.localAddr(fd) catch sys.Addr{}).port, long);
        }
    }
    if (port == null) return refuse(w, moving, .reuse_distance);
    // From here the port is marked in use, and `fd` can have been reached.
    errdefer if (drawn == null) {
        w.ports.unused(fd);
        fd = -1;
    };
    // A replacement goes only to a backend that is up. The view fails open
    // when every backend is down, and a health update can land between the
    // pick and here: neither is permission to move a flow to a DOWN peer.
    if (moving and !l.group.isUp(bi)) return refuse(w, moving, .no_backend);
    if (drawn != null and !recovery.enableReplies(fd)) return refuse(w, moving, .socket);

    // Commit. Publish at the head of the bucket before unlinking the old
    // generation by index. Its existing operations still own their refs.
    if (drawn) |d| d.grant(w, family, old.?);
    if (s.budgeted) {
        budgets.ledgers[w.id].attach(si, old, budgets.cells[budgets.listeners[lid].cell].track_flow);
        budgets.opened(&budgets.ledgers[w.id], lid);
    }
    w.ports.use(server.addr, port.?);
    s.fd_up = fd;
    s.state = .open;
    s.last_ms = w.now;
    l.group.acquire(bi);
    s.acquired = true;

    hashInsert(w, si);
    armUpstreamRecv(w, si);
    if (l.cfg.idle_timeout_ms > 0)
        w.sess_wheel.push(w.sessions.items, si, l.cfg.idle_timeout_ms);

    noteHeld(w);
    w.stats.udp_sessions_opened.inc();
    w.stats.udp_sessions_active.add(1);
    if (old) |idx| closeSession(w, idx);
    return si;
}

// ---------------------------------------------------------------------------
// upstream -> client
// ---------------------------------------------------------------------------

/// Submits the session's return receive if it is due. With every buffer held
/// in userspace it parks instead, and the flush that returns buffers submits
/// it: left for the session's own deadline, the return path would be shut
/// for up to `idle_timeout`, and with `idle_timeout 0` for good (#125).
pub fn armUpstreamRecv(w: *Worker, si: u32) void {
    const s = w.sessions.at(si);
    if (s.state != .open or !w.receiveDue(Worker.sessionArm(si))) return;
    var op: linux.io_uring_sqe = undefined;
    op.prep_rw(.RECV, s.fd_up, 0, 0, 0);
    // The kernel's verdict for this direction. A plain receive completes
    // with the bytes it copied, so a datagram longer than the buffer looks
    // exactly like one of the buffer's size. With MSG_TRUNC a datagram socket
    // reports the datagram's real length instead (recv(2)); the copy is
    // still bounded by the buffer, and one buffer is consumed either way. A
    // result above the buffer's size is therefore a datagram that did not
    // fit. This file's own test pins that reading against the lane's kernel.
    //
    // It holds for a ring whose buffers are consumed whole (`.inc = false`,
    // bufring.zig). Incremental consumption (#102) commits by the reported
    // length and would take the following buffers too: this receive must move
    // to recvmsg, as the listener's, before that is adopted.
    op.rw_flags = MSG_TRUNC;
    op.ioprio |= linux.IORING_RECV_MULTISHOT;
    op.flags |= linux.IOSQE_BUFFER_SELECT;
    op.buf_index = w.br.group;
    if (w.submitFor(s, recvUd(si, s.gen), op)) s.arm.submitted();
}

/// Send one whole reply to the session's client: `len` bytes of buffer
/// `bid`, or an empty datagram when there is no buffer (`NILB`).
///
/// It never waits for room (`REPLY_FLAGS`). Every client of a listener shares
/// the socket it leaves on. Once this host's own egress is congested and that
/// socket's send buffer is full, a reply that waited there would keep one of
/// the worker's relay buffers meanwhile, and enough of them would leave no
/// listener, TCP or UDP, a buffer to receive into. So the kernel tries once
/// and the whole datagram is dropped and counted (`onSendDone`).
fn reply(w: *Worker, si: u32, bid: u16, len: u32) void {
    const s = w.sessions.at(si);
    if (s.state != .open) return reject(w, .down, bid, .closing);
    if (s.inflight >= MAX_INFLIGHT) return reject(w, .down, bid, .backlog);
    if (overBudget(w, s.lid, si, bid != NILB, len)) return reject(w, .down, bid, .budget);
    // An empty datagram has no payload to point at; the address only has to
    // be a valid one, and the session's own outlives the send.
    const payload: []const u8 = if (bid != NILB) w.br.data(bid)[0..len] else s.sa[0..0];
    const ud: UD = .{ .op = .udp_send_cli, .idx = @intCast(si), .gen = s.gen, .aux = bid };
    const fd = w.listeners[s.lid].fd;
    const queued = if (s.from.named())
        // A wildcard listener's reply names its source, which takes a
        // control message and so a SENDMSG.
        w.submitForPrepared(s, ud, NamedReply{ .w = w, .s = s, .fd = fd, .payload = payload, .ud = ud }, NamedReply.prepare)
    else sent: {
        // Send-with-address: the reply goes back to the client on the
        // shared listening socket without a msghdr round trip, from the one
        // address the socket has or, with nothing to name, the route's.
        var op: linux.io_uring_sqe = undefined;
        op.prep_send(fd, payload, REPLY_FLAGS);
        op.off = @intFromPtr(&s.sa);
        op.splice_fd_in = @intCast(s.sa_len);
        break :sent w.submitFor(s, ud, op);
    };
    if (!queued) return reject(w, .down, bid, .submission);
    w.stats.udp(.down).pending.add(1);
    charge(w, si, bid != NILB, len);
    if (bid != NILB) w.br.take(bid, 0, len);
    s.inflight += 1;
    w.stats.udp_packets_down.inc();
    w.stats.bytes_down.add(len);
}

/// A reply that names its source: the header and iovec go beside the entry,
/// and point at the session's address and control message and at the payload.
const NamedReply = struct {
    w: *Worker,
    s: *Session,
    fd: sys.fd_t,
    payload: []const u8,
    ud: UD,

    fn prepare(r: NamedReply, e: *linux.io_uring_sqe) UD {
        const m = r.w.replyMsg(e);
        const control = r.s.from.control();
        m.iov = .{ .base = r.payload.ptr, .len = r.payload.len };
        m.msg = .{
            .name = @ptrCast(&r.s.sa),
            .namelen = r.s.sa_len,
            .iov = @ptrCast(&m.iov),
            .iovlen = 1,
            .control = control.ptr,
            .controllen = control.len,
            .flags = 0,
        };
        e.prep_sendmsg(r.fd, &m.msg, REPLY_FLAGS);
        return r.ud;
    }
};

fn onUpstreamRecv(w: *Worker, si: u32, cqe: linux.io_uring_cqe) void {
    const s = w.sessions.at(si);
    const more = wrk.hasMore(cqe);
    if (!more) s.arm.ended();

    if (cqe.res >= 0) {
        w.stats.udp(.down).received.inc();
        s.last_ms = w.now;
    }
    if (cqe.res > 0) {
        const bid = wrk.bufferOf(cqe) orelse {
            w.stats.io_errors.inc();
            reject(w, .down, NILB, .malformed);
            closeSession(w, si);
            return;
        };
        // This receive never sets the bundle flag, so exactly one buffer,
        // whatever length it reports.
        if (!w.br.noteConsumed(bid)) w.stats.bundle_desync.inc();
        // The datagram's real length (`armUpstreamRecv`): above the
        // buffer's size, the buffer holds only its prefix.
        const len: u32 = @intCast(cqe.res);
        if (!s.asked)
            tooEarly(w, si, bid)
        else if (len > replyRoom(w.br.bsize))
            reject(w, .down, bid, .oversized)
        else
            reply(w, si, bid, len);
    } else if (cqe.res == 0) {
        // An empty datagram: the only thing a zero result means on a
        // connected datagram socket, which has no end of stream and is never
        // shut down here. The kernel takes it off the socket, ends the
        // multishot, which is armed again below, and hands back the buffer
        // it had picked, so normally there is none. One that came anyway is
        // consumed all the same.
        if (wrk.bufferOf(cqe)) |bid| {
            if (!w.br.noteConsumed(bid)) w.stats.bundle_desync.inc();
            dropBuffer(w, bid);
        }
        if (s.asked) reply(w, si, NILB, 0) else tooEarly(w, si, NILB);
    } else {
        w.stats.udp(.down).receiveError(cqe.err());
        switch (cqe.err()) {
            // An ENOBUFS ends the receive like any other end: the re-arm
            // below parks it if userspace holds every buffer (rearm.zig).
            .NOBUFS, .CANCELED, .INTR, .AGAIN => {},
            // ECONNREFUSED on a connected UDP socket means an ICMP port
            // unreachable came back: the backend is not listening.
            .CONNREFUSED => {
                w.listeners[s.lid].group.reportFailure(s.backend);
                closeSession(w, si);
            },
            else => {
                w.stats.io_errors.inc();
                closeSession(w, si);
            },
        }
    }

    if (!more) w.receiveEnded(Worker.sessionArm(si), wrk.outOfBuffers(cqe));
}

fn onSendDone(w: *Worker, si: u32, ud: UD, cqe: linux.io_uring_cqe) void {
    const s = w.sessions.at(si);
    const work = w.stats.udp(if (ud.op == .udp_send_up) .up else .down);
    const bid = ud.aux;
    const expected = if (bid == NILB) 0 else w.br.len[bid];
    // Exactly once: this is the send's only final completion, and its
    // session, open or retiring, is alive until it has come.
    const b = &w.shared.budgets;
    if (s.budgeted) {
        const led = &b.ledgers[w.id];
        if (led.flow(si)) |f| {
            f.pending -= 1;
            f.bytes -= expected;
        }
        b.release(led, s.lid, bid != NILB, expected);
    }
    // An empty reply was sent without one (`reply`).
    if (bid != NILB) w.br.release(bid);
    if (s.inflight > 0) s.inflight -= 1;
    work.pending.add(-1);
    // The kernel may have held the request back: it left only now.
    if (ud.op == .udp_send_up) s.last_ms = w.now;
    // A UDP SEND is a single-shot operation. Only this target completion
    // settles the datagram, never a cancel request or a receive error.
    if (cqe.res == expected) {
        if (ud.op == .udp_send_up) s.asked = true;
        return work.local_completed.inc();
    }
    if (cqe.res >= 0) {
        w.stats.io_errors.inc();
        return work.failed.inc(.short);
    }
    switch (cqe.err()) {
        .CANCELED => work.cancelled.inc(),
        .INTR => {
            w.stats.udp_dropped.inc(); // legacy overlap (#30), never retried
            work.failed.inc(.interrupted);
        },
        else => |err| {
            // A reply that found no room (`reply`): shed, not an error.
            if (err == .AGAIN and ud.op == .udp_send_cli) {
                w.stats.udp_dropped.inc();
                return work.failed.inc(.send_buffer_full);
            }
            w.stats.io_errors.inc();
            work.failed.inc(switch (err) {
                .MSGSIZE => .message_size,
                .NOBUFS, .NOMEM, .AGAIN, .MFILE, .NFILE, .ADDRNOTAVAIL => .local_resource,
                else => .socket,
            });
        },
    }
}

// ---------------------------------------------------------------------------
// teardown
// ---------------------------------------------------------------------------

/// The table's free slots and the resting ports, read from what holds them
/// (#187). A slot a reservation holds (recovery.zig) is not free.
pub fn noteHeld(w: *Worker) void {
    w.stats.udp_sessions_allocatable.set(@as(i64, w.sessions.cap) - w.sessions.live);
    w.stats.udp_ports_resting.set(w.ports.count());
}

pub fn closeSession(w: *Worker, si: u32) void {
    const s = w.sessions.at(si);
    if (s.state != .open) return;
    s.state = .closing;
    // Retiring until `maybeFree` frees the slot (#187): its operations and
    // its charges are still out.
    w.stats.udp_sessions_retiring.add(1);
    if (s.budgeted) w.shared.budgets.retire(&w.shared.budgets.ledgers[w.id], s.lid);
    sampleDrops(w.stats.udp(.down), s.fd_up, &s.sampled_drops);
    // Unlink a parked receive now; an in-flight one stays retired_armed
    // until its final CQE, so teardown can retry a refused cancellation.
    _ = w.parked.retire(w, Worker.sessionArm(si));
    hashRemove(w, si);
    w.sess_wheel.remove(w.sessions.items, si);
    w.stats.udp_sessions_active.add(-1);
    teardown(w, si);
    maybeFree(w, si);
}

/// Ask the ring for what closing still owes: the return receive's cancel.
/// Refused, it marks the session, and the next lap asks again (`retry`):
/// nothing else ends that receive. The upstream socket is `maybeFree`'s.
fn teardown(w: *Worker, si: u32) void {
    const s = w.sessions.at(si);
    if (s.arm.inFlight()) w.cancelFor(s, recvUd(si, s.gen));
}

/// The session's upstream socket, which no operation names any more, rests
/// with its source port, or is closed if that has rested already (reuse.zig).
/// A resting port is still charged to its cell, but it is no session. The
/// descriptor it rests on, or null.
fn restPort(w: *Worker, s: *Session) ?sys.fd_t {
    const fd = s.fd_up;
    s.fd_up = -1;
    const rests = w.ports.keep(fd, s.lid, s.last_ms, w.now);
    if (rests and w.shared.budgets.active) w.shared.budgets.portRests(&w.shared.budgets.ledgers[w.id], s.lid);
    noteHeld(w);
    return if (rests) fd else null;
}

/// Free up to `most` ports that have rested, the one silent longest first.
pub fn freePorts(w: *Worker, most: u32) void {
    for (0..most) |_| {
        switch (w.ports.turn(w.now)) {
            .idle => return,
            .again => w.stats.udp_ports_rested_again.inc(),
            .freed => |p| {
                if (p.lid != reuse.Ports.none and w.shared.budgets.active)
                    w.shared.budgets.portFreed(&w.shared.budgets.ledgers[w.id], p.lid);
                recovery.portRested(w, p.fd);
            },
        }
        noteHeld(w);
    }
}

fn maybeFree(w: *Worker, si: u32) void {
    const s = w.sessions.at(si);
    if (s.state != .closing or s.refs != 0) return;
    const rests = if (s.fd_up >= 0) restPort(w, s) else null;
    if (s.acquired) {
        w.listeners[s.lid].group.release(s.backend);
        s.acquired = false;
    }
    const credit = s.budgeted;
    if (credit) {
        w.shared.budgets.retired(&w.shared.budgets.ledgers[w.id], s.lid);
        w.shared.budgets.ledgers[w.id].detach(si);
    }
    s.budgeted = false;
    w.sess_wheel.remove(w.sessions.items, si);
    s.state = .free;
    w.stats.udp_sessions_retiring.add(-1);
    // What a funded replacement retired goes back to its reservation, never
    // to Data (#173).
    if (recovery.refill(w, si, credit, rests)) return;
    if (credit) w.shared.budgets.releaseFlow(s.lid);
    w.sessions.free(si);
    noteHeld(w);
}

/// Ask again for what the ring refused this session (`Worker.submitFor`),
/// from what its state still asks for. Each lap after a refusal comes here
/// once the ring takes entries again (`Worker.retryRefused`).
/// A repeated cancel may complete ENOENT once its target has already ended.
pub fn retry(w: *Worker, si: u32) void {
    switch (w.sessions.at(si).state) {
        .free => {},
        .open => armUpstreamRecv(w, si),
        .closing => teardown(w, si),
    }
}

/// `idle_timeout` ends a session whose client and backend are silent, not one
/// for which something waits until zl4 can read it (#185): a reply ended with
/// the session is lost, and a client's datagram would open another one, from
/// another source port. What waits has been sent, so it starts the clock
/// again, as it will once more when it is read. So does a datagram that zl4
/// sheds: its peer was not silent. A send the kernel has not taken holds the
/// clock at its start (`Worker.noteUntaken`).
pub fn onTimeout(w: *Worker, si: u32) void {
    const s = w.sessions.at(si);
    if (s.state != .open) return;
    const lc = w.listeners[s.lid].cfg;
    if (lc.idle_timeout_ms == 0) return;
    if (w.judged_at -| s.last_ms >= lc.idle_timeout_ms) {
        if (!waitsForUs(w, s)) {
            w.stats.timeouts.inc();
            return closeSession(w, si);
        }
        w.stats.local_waits.inc();
        s.last_ms = w.now;
    }
    // A return receive a full submission queue left unarmed is armed
    // again here; one parked for buffers waits for their flush.
    armUpstreamRecv(w, si);
    w.sess_wheel.push(w.sessions.items, si, lc.idle_timeout_ms - (w.judged_at -| s.last_ms));
}

/// Whether something waits for zl4 that may be this session's: a reply on its
/// own socket, or a datagram on its listener's, whose sender nobody knows
/// before it is read. The listener's counts only while the kernel does not
/// have the receive that would read it, so one that is merely busy keeps no
/// idle session.
fn waitsForUs(w: *Worker, s: *const Session) bool {
    const l = &w.listeners[s.lid];
    return sys.readable(s.fd_up) or ((l.untaken or !l.arm.inFlight()) and sys.readable(l.fd));
}

// ---------------------------------------------------------------------------
// tests
// ---------------------------------------------------------------------------

// Every slot now includes a 36-byte source, even for bound listeners.
test "session record stays compact" {
    try std.testing.expect(@sizeOf(Session) <= 144);
}

test "recvmsg layout matches the kernel ABI" {
    try std.testing.expectEqual(@as(usize, 16), RECVMSG_HDR);
    try std.testing.expectEqual(@as(usize, 28), NAME_RESERVED);
}

/// One worker relaying UDP between real loopback sockets: a client, the
/// worker's listener, and a backend the test answers for, over a 64-buffer
/// arena. A second backend is bound and stays out of the group until a test
/// asks for it (`twoBackends`). Nothing runs the loop: `run` turns it for a bounded time as
/// `Worker.run` would, and a test can also take completions as they come and
/// dispatch them itself. Laid out in place, because the worker points into it.
const Relay = struct {
    cfg: config.Config,
    lc: config.Listener,
    servers: [2]config.Server,
    /// Both servers' state, shared by the plan's group (`twoBackends`).
    states: [2]upstream.ServerState,
    /// The plan's group for the listener: `shared.groups[0]`.
    group: *upstream.Group,
    stop: std.atomic.Value(bool),
    /// Built by the plan from `cfg`, as main builds it.
    shared: wrk.Shared,
    /// The worker's counters: `shared.stats[0]`.
    stats: *metrics.Stats,
    listeners: [1]wrk.Listener,
    buckets: [16]u32,
    w: Worker,
    client: sys.fd_t,
    backend: sys.fd_t,
    backend2: sys.fd_t,
    /// Hold every lap of `run` up past its timer, between the submit and the
    /// reading of its completions, as a stalled machine can.
    stall: bool,

    const timer_ud: u64 = 0x7E57_0000_0000_0001;

    fn init(self: *Relay, idle_timeout_ms: u32, ring_flags: u32) !void {
        if (@import("builtin").target.os.tag != .linux) return error.SkipZigTest;
        const listen_fd = try ownPort();
        errdefer sys.closeFd(listen_fd);
        const backend = try ownPort();
        errdefer sys.closeFd(backend);
        const backend2 = try ownPort();
        errdefer sys.closeFd(backend2);
        const client = try sys.makeUpstreamSocket(sys.Addr.AF_INET, false, .{});
        errdefer sys.closeFd(client);
        const local = try sys.localAddr(listen_fd);
        try sys.connectDatagram(client, local);

        self.* = .{
            .stall = false,
            .cfg = .{ .arena = std.heap.ArenaAllocator.init(std.testing.allocator) },
            .lc = .{ .proto = .udp, .addr = local, .idle_timeout_ms = idle_timeout_ms },
            .servers = .{ .{ .addr = try sys.localAddr(backend) }, .{ .addr = try sys.localAddr(backend2) } },
            .states = .{ .{}, .{} },
            .group = undefined,
            .stop = .init(false),
            .shared = undefined,
            .stats = undefined,
            .listeners = undefined,
            .buckets = @splat(NIL),
            .w = undefined,
            .client = client,
            .backend = backend,
            .backend2 = backend2,
        };
        // The second server stays out of the plan until `twoBackends`.
        self.lc.servers = self.servers[0..1];
        self.cfg.workers = 1;
        self.cfg.listeners = (&self.lc)[0..1];
        self.cfg.servers = self.servers[0..1];
        const run_plan = try @import("plan.zig").compile(&self.cfg, .{ .cpus = 1 });
        self.shared = try run_plan.share(self.cfg.arena.allocator(), &self.stop);
        self.stats = &self.shared.stats[0];
        const group = &self.shared.groups[0];
        // The fixture's own states, so a test reads server 0's both before
        // and after the second server joins.
        group.state = self.states[0..1];
        self.group = group;
        self.listeners[0] = .{ .cfg = &self.lc, .group = group, .fd = listen_fd, .local = local };
        const l = &self.listeners[0];
        l.iov_dummy = .{ .base = @ptrCast(&l.iov_dummy), .len = 0 };
        l.msg = .{
            .name = null,
            .namelen = @sizeOf(posix.sockaddr.in6),
            .iov = @ptrCast(&l.iov_dummy),
            .iovlen = 0,
            .control = null,
            .controllen = 0,
            .flags = 0,
        };
        try l.sel.init(group);
        errdefer l.sel.deinit();

        self.w = .{ .id = 0, .cpu = 0, .shared = &self.shared, .stats = self.stats, .listeners = &self.listeners, .has_udp = true };
        self.w.ring = linux.IoUring.init(128, ring_flags) catch return error.SkipZigTest;
        errdefer self.w.ring.deinit();
        self.w.br.init(self.w.ring.fd, 1, 64, 4096) catch return error.SkipZigTest;
        errdefer self.w.br.deinit();
        try self.w.sessions.init(4);
        errdefer self.w.sessions.deinit();
        try self.w.sess_wheel.init(64, self.cfg.tick_ms, sys.nowMs());
        self.w.buckets = &self.buckets;
        self.w.bucket_mask = self.buckets.len - 1;
        self.w.rng = pool.Rng.init(1);
        self.w.now = sys.nowMs();
    }

    /// A UDP socket on a loopback port nobody else has. Not `makeListener`:
    /// it sets SO_REUSEADDR, and between two UDP sockets that both do, Linux
    /// does not count a held port as taken when it chooses one for port 0.
    /// Now and then the listener and a backend, or both backends, had the
    /// same port, and the datagram went to the wrong one of the two.
    fn ownPort() !sys.fd_t {
        const rc = linux.socket(linux.AF.INET, linux.SOCK.DGRAM | linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC, 0);
        try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(rc));
        const fd: sys.fd_t = @intCast(rc);
        errdefer sys.closeFd(fd);
        const loopback = sys.Addr.parse("127.0.0.1:0") catch unreachable;
        var ss: posix.sockaddr.storage = undefined;
        const len = loopback.toSockaddr(&ss);
        try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.bind(fd, @ptrCast(&ss), len)));
        return fd;
    }

    /// Put the second backend in the group, round robin: the first session
    /// goes to the first backend. With `health_fall 2` for the data path.
    fn twoBackends(self: *Relay) !void {
        self.lc.servers = &self.servers;
        self.group.servers = &self.servers;
        self.group.state = &self.states;
        // The second server joins outside the plan, so the plan's policy
        // table (#179) does not cover it: the configured weights decide.
        self.group.policy = null;
        self.group.balance = .round_robin;
        self.group.passive_fail = 2;
        const l = &self.listeners[0];
        l.sel.deinit();
        try l.sel.init(self.group);
    }

    /// Run a real-ring scenario in a bounded child. It deliberately keeps the
    /// fixture, descriptors and mappings until process exit: a timer bounds
    /// observation, not the lifetime of the multishot I/O still in flight.
    /// Even a failed assertion must not unmap backing the kernel may access.
    fn inChild(idle_timeout_ms: u32, comptime scenario: fn (*Relay) anyerror!void) !void {
        return inChildWith(idle_timeout_ms, 0, scenario);
    }

    /// `inChild` on a ring set up with `ring_flags`: IORING_SETUP_R_DISABLED
    /// for one that refuses every submit until it is enabled.
    fn inChildWith(idle_timeout_ms: u32, ring_flags: u32, comptime scenario: fn (*Relay) anyerror!void) !void {
        if (@import("builtin").target.os.tag != .linux) return error.SkipZigTest;
        const pid = linux.fork();
        try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(pid));
        if (pid == 0) {
            const result = runScenario(idle_timeout_ms, ring_flags, scenario);
            if (result) |_| {
                linux.exit_group(0);
            } else |err| {
                if (err == error.SkipZigTest) linux.exit_group(77);
                std.debug.print("UDP relay child: {s}\n", .{@errorName(err)});
                linux.exit_group(1);
            }
        }
        var status: i32 = undefined;
        const deadline = sys.nowMs() + 15_000;
        while (true) {
            const rc = linux.waitpid(@intCast(pid), &status, linux.W.NOHANG);
            if (linux.errno(rc) == .INTR) continue;
            try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(rc));
            if (rc != 0) break;
            if (sys.nowMs() >= deadline) {
                _ = linux.kill(@intCast(pid), .KILL);
                while (linux.errno(linux.waitpid(@intCast(pid), &status, 0)) == .INTR) {}
                return error.UdpRearmTimedOut;
            }
            sys.sleepMs(1);
        }
        const st: u32 = @bitCast(status);
        try std.testing.expect(linux.W.IFEXITED(st));
        if (linux.W.EXITSTATUS(st) == 77) return error.SkipZigTest;
        try std.testing.expectEqual(@as(u8, 0), linux.W.EXITSTATUS(st));
    }

    fn runScenario(idle_timeout_ms: u32, ring_flags: u32, comptime scenario: fn (*Relay) anyerror!void) !void {
        // Not stack storage: it must survive the scenario returning, including
        // error unwinding, until inChild exits the process. The parent never
        // owns or releases this child-local fixture.
        const r = try std.heap.page_allocator.create(Relay);
        try r.init(idle_timeout_ms, ring_flags);
        try scenario(r);
    }

    /// Queue a `ms` timer behind what the worker queued. The kernel reads
    /// `ts` at submission, which `collect` and `run` make before returning.
    fn timer(self: *Relay, ts: *linux.kernel_timespec, ms: u32) !void {
        ts.* = .{ .sec = 0, .nsec = @as(isize, ms) * std.time.ns_per_ms };
        const t = self.w.sqe() orelse return error.SubmissionQueueFull;
        t.prep_timeout(ts, 0, 0);
        t.user_data = timer_ud;
    }

    /// Submit what the worker queued with a `ms` timer, and wait for the
    /// timer, keeping every other completion in `out`. Fails if more come.
    fn collect(self: *Relay, ms: u32, out: []linux.io_uring_cqe) ![]linux.io_uring_cqe {
        var ts: linux.kernel_timespec = undefined;
        try self.timer(&ts, ms);
        var n: usize = 0;
        while (true) {
            _ = try self.w.ring.submit_and_wait(1);
            var batch: [64]linux.io_uring_cqe = undefined;
            const got = try self.w.ring.copy_cqes(&batch, 0);
            var done = false;
            for (batch[0..got]) |cqe| {
                if (cqe.user_data == timer_ud) {
                    done = true;
                    continue;
                }
                if (n == out.len) return error.TestUnexpectedResult;
                out[n] = cqe;
                n += 1;
            }
            if (done) return out[0..n];
        }
    }

    /// Turn the worker's loop for `ms`: submit, wait, dispatch each batch and
    /// publish buffers, as `Worker.run` does. Returns the completions it
    /// dispatched.
    ///
    /// The worker always has a next lap, which submits what this one queued.
    /// So the timer ends the waiting, not the laps: held up for `ms` between
    /// a submit and reading its completions, one batch carries both a
    /// datagram and the timer, and what that datagram queued (its send, or a
    /// receive a flush brought back) still has to reach the kernel.
    fn run(self: *Relay, ms: u32) !u64 {
        var ts: linux.kernel_timespec = undefined;
        try self.timer(&ts, ms);
        var dispatched: u64 = 0;
        var done = false;
        while (true) {
            _ = try self.w.ring.submit_and_wait(@intFromBool(!done and self.w.judge_by == 0));
            if (self.stall) sys.sleepMs(ms + 5);
            var batch: [256]linux.io_uring_cqe = undefined;
            const got = try self.w.ring.copy_cqes(&batch, 0);
            // Read after the copy, as `Worker.nextBatch` does (#187).
            self.w.now = sys.nowMs();
            const before = dispatched;
            for (batch[0..got]) |cqe| {
                if (cqe.user_data == timer_ud) {
                    done = true;
                    continue;
                }
                self.w.dispatch(cqe);
                dispatched += 1;
            }
            self.w.publishBuffers();
            self.w.judge(@intCast(dispatched - before));
            if (done and self.w.ring.sq_ready() == 0 and self.w.judge_by == 0) return dispatched;
        }
    }

    /// Where the backend answers the client's session: the session's upstream
    /// socket.
    const Peer = struct { sa: posix.sockaddr.storage, len: linux.socklen_t };

    /// Arm the listener and open the client's session with one datagram,
    /// which the backend reads.
    fn open(self: *Relay) !Peer {
        try std.testing.expectEqual(@as(usize, 5), linux.write(self.client, "hello", 5));
        self.w.armListener(0);
        _ = try self.run(50);
        var peer: Peer = .{ .sa = undefined, .len = @sizeOf(posix.sockaddr.storage) };
        var hello: [8]u8 = undefined;
        var pfd = [_]linux.pollfd{.{ .fd = self.backend, .events = linux.POLL.IN, .revents = 0 }};
        try std.testing.expectEqual(@as(usize, 1), linux.poll(&pfd, 1, 1000));
        try std.testing.expectEqual(@as(usize, 5), linux.recvfrom(self.backend, &hello, hello.len, 0, @ptrCast(&peer.sa), &peer.len));
        return peer;
    }

    /// Turn the loop until what was received has also been sent.
    fn settle(self: *Relay) !void {
        _ = try self.run(100);
    }

    /// One datagram from the backend to the session, an empty one included.
    fn answer(self: *Relay, peer: *const Peer, bytes: []const u8) !void {
        try std.testing.expectEqual(bytes.len, linux.sendto(self.backend, bytes.ptr, bytes.len, 0, @ptrCast(&peer.sa), peer.len));
    }

    /// One datagram waiting on `fd` within `ms`, read into `into`: its
    /// length, zero for an empty one, or null when none came.
    fn receiveOne(fd: sys.fd_t, ms: i32, into: []u8) !?usize {
        var pfd = [_]linux.pollfd{.{ .fd = fd, .events = linux.POLL.IN, .revents = 0 }};
        if (linux.poll(&pfd, 1, ms) != 1) return null;
        const rc = linux.recvfrom(fd, into.ptr, into.len, 0, null, null);
        try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(rc));
        return rc;
    }

    /// Datagrams waiting on `fd` within `ms`, read and counted; the last one
    /// read is left in `last`.
    fn receiveAll(fd: sys.fd_t, ms: i32, last: []u8) !struct { count: usize, len: usize } {
        var count: usize = 0;
        var len: usize = 0;
        var pfd = [_]linux.pollfd{.{ .fd = fd, .events = linux.POLL.IN, .revents = 0 }};
        while (linux.poll(&pfd, 1, if (count == 0) ms else 0) == 1) {
            const rc = linux.recvfrom(fd, last.ptr, last.len, 0, null, null);
            if (linux.errno(rc) == .AGAIN) break;
            try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(rc));
            count += 1;
            len = rc;
        }
        return .{ .count = count, .len = len };
    }
};

// #125. io_uring picks a provided buffer before it looks for data, so a
// receive submitted while the ring is empty fails ENOBUFS at once. A UDP
// listener re-armed from that completion therefore costs one completion per
// lap of the loop for as long as userspace holds every buffer. It waits for a
// flush with headroom instead, and then relays the datagram that waited.
test "a UDP listener out of buffers waits for headroom instead of re-arming into an empty ring" {
    try Relay.inChild(60_000, listenerWaitsForHeadroom);
}

fn listenerWaitsForHeadroom(r: *Relay) !void {
    const w = &r.w;

    // 65 datagrams for a 64-buffer arena.
    var payload: [16]u8 = undefined;
    for (0..65) |i| {
        const text = try std.fmt.bufPrint(&payload, "datagram {d}", .{i});
        try std.testing.expectEqual(text.len, linux.write(r.client, text.ptr, text.len));
    }
    w.armListener(0);
    var cqes: [128]linux.io_uring_cqe = undefined;
    const got = try r.collect(100, &cqes);
    // The listener's receive takes all 64 buffers, then ends ENOBUFS.
    try std.testing.expectEqual(@as(usize, 65), got.len);
    var bids: [64]u16 = undefined;
    for (got[0..64], &bids) |cqe, *bid| {
        try std.testing.expect(cqe.res > 0 and wrk.hasMore(cqe));
        bid.* = wrk.bufferOf(cqe).?;
        // Userspace holds it, as sends stuck behind a slow peer would.
        try std.testing.expect(w.br.noteConsumed(bid.*));
        w.br.take(bid.*, 0, 0);
    }
    try std.testing.expectEqual(-@as(i32, @backingInt(linux.E.NOBUFS)), got[64].res);
    try std.testing.expect(!wrk.hasMore(got[64]));
    w.dispatch(got[64]);

    // While every buffer is held, the listener costs nothing more.
    try std.testing.expectEqual(@as(u64, 0), try r.run(50));
    try std.testing.expectEqual(@as(u64, 1), r.stats.buf_exhausted.get());

    // The flush that returns them is headroom: the datagram that waited is
    // relayed, and only it.
    for (bids) |bid| w.br.release(bid);
    w.publishBuffers();
    _ = try r.run(50);
    var last: [64]u8 = undefined;
    const relayed = try Relay.receiveAll(r.backend, 1000, &last);
    try std.testing.expectEqual(@as(usize, 1), relayed.count);
    try std.testing.expectEqualStrings("datagram 64", last[0..relayed.len]);
}

// #143/#183. Below the bulk wake, returned credit is the only thing that will
// come: the other held buffers may sit behind a peer that never reads. A few
// returned buffers give the parked receives turns, oldest first, without a
// tick or another datagram. Here the oldest waiter is a return receive with
// nothing to read, so its turn takes no buffer and completes nothing: the
// listener behind it must still get its turn and relay the datagram that
// waited. The only other completion is a timer far beyond that.
test "a few returned buffers relay a parked listener's datagram past an idle waiter, with no tick" {
    try Relay.inChild(0, turnsPassAnIdleWaiter);
}

fn turnsPassAnIdleWaiter(r: *Relay) !void {
    const w = &r.w;
    _ = try r.open();
    try std.testing.expectEqual(@as(u32, 1), w.sessions.live);
    const si: u32 = 0;
    try std.testing.expect(w.sessions.at(si).state == .open);

    // Every buffer held, as replies stuck behind a slow peer would hold them.
    var bids: [64]u16 = undefined;
    var datagram: [16]u8 = undefined;
    for (0..64) |i| {
        const text = try std.fmt.bufPrint(&datagram, "fill {d}", .{i});
        try std.testing.expectEqual(text.len, linux.write(r.client, text.ptr, text.len));
    }
    try std.testing.expectEqual(@as(usize, 8), linux.write(r.client, "waiting!", 8));
    var cqes: [128]linux.io_uring_cqe = undefined;
    const got = try r.collect(100, &cqes);
    try std.testing.expectEqual(@as(usize, 65), got.len);
    for (got[0..64], &bids) |cqe, *bid| {
        bid.* = wrk.bufferOf(cqe).?;
        try std.testing.expect(w.br.noteConsumed(bid.*));
        w.br.take(bid.*, 0, 0);
    }
    try std.testing.expectEqual(-@as(i32, @backingInt(linux.E.NOBUFS)), got[64].res);

    // The idle return receive ends (its cancel completes), and parks first;
    // then the listener's ENOBUFS parks it behind.
    try std.testing.expect(w.sessions.at(si).arm.inFlight());
    try std.testing.expect(w.cancelByUserData(recvUd(si, w.sessions.at(si).gen).pack()));
    var cancelled: [8]linux.io_uring_cqe = undefined;
    for (try r.collect(50, &cancelled)) |cqe| w.dispatch(cqe);
    try std.testing.expectEqual(rearm.State.short_of_buffers, w.sessions.at(si).arm.state);
    w.dispatch(got[64]);
    try std.testing.expectEqual(rearm.State.short_of_buffers, w.listeners[0].arm.state);
    try std.testing.expectEqual(Worker.sessionArm(si), w.parked.head);

    // Seven come back: below the bulk wake of eight. Turn the loop as
    // `Worker.run` does, with only a 2 s timer besides what the worker queues.
    for (bids[0..7]) |bid| w.br.release(bid);
    w.publishBuffers();
    var ts: linux.kernel_timespec = undefined;
    try r.timer(&ts, 2000);
    const began = sys.nowMs();
    var relayed = false;
    var timer_fired = false;
    while (!relayed and !timer_fired) {
        _ = try w.ring.submit_and_wait(1);
        var batch: [64]linux.io_uring_cqe = undefined;
        const n = try w.ring.copy_cqes(&batch, 0);
        for (batch[0..n]) |cqe| {
            if (cqe.user_data == Relay.timer_ud) timer_fired = true else w.dispatch(cqe);
        }
        w.publishBuffers();
        var pfd = [_]linux.pollfd{.{ .fd = r.backend, .events = linux.POLL.IN, .revents = 0 }};
        relayed = linux.poll(&pfd, 1, 0) == 1;
    }
    try std.testing.expect(!timer_fired);
    try std.testing.expect(sys.nowMs() - began < 1000);
    var last: [64]u8 = undefined;
    const out = try Relay.receiveAll(r.backend, 100, &last);
    try std.testing.expectEqual(@as(usize, 1), out.count);
    try std.testing.expectEqualStrings("waiting!", last[0..out.len]);
    // The idle receive had its turn too: it is armed, not parked.
    try std.testing.expectEqual(rearm.State.armed, w.sessions.at(si).arm.state);
    try std.testing.expectEqual(rearm.NIL, w.parked.head);
}

// #125. A session's return receive that ends while userspace holds every
// buffer cannot be submitted again at once. Retried only at the session's
// wheel deadline, up to `idle_timeout` away, and with `idle_timeout 0` never,
// the backend's replies would be dropped from then on. It parks instead, and
// the flush that returns the buffers submits it again.
test "a UDP session's return receive is armed again by the flush that returns buffers, idle_timeout 0 too" {
    try Relay.inChild(0, sessionWakesOnFlush);
}

fn sessionWakesOnFlush(r: *Relay) !void {
    const w = &r.w;

    // The client's first datagram opens the session.
    try std.testing.expectEqual(@as(usize, 5), linux.write(r.client, "hello", 5));
    w.armListener(0);
    _ = try r.run(50);
    var sa: posix.sockaddr.storage = undefined;
    var salen: linux.socklen_t = @sizeOf(posix.sockaddr.storage);
    var hello: [8]u8 = undefined;
    var pfd = [_]linux.pollfd{.{ .fd = r.backend, .events = linux.POLL.IN, .revents = 0 }};
    try std.testing.expectEqual(@as(usize, 1), linux.poll(&pfd, 1, 1000));
    try std.testing.expectEqual(@as(usize, 5), linux.recvfrom(r.backend, &hello, hello.len, 0, @ptrCast(&sa), &salen));
    try std.testing.expectEqual(@as(u32, 1), w.sessions.live);

    // 65 replies for a 64-buffer arena: the session's receive takes all 64,
    // then ends ENOBUFS. Dispatched as one batch, the 64 replies are sends
    // still queued, holding every buffer, when the ENOBUFS is seen.
    var payload: [16]u8 = undefined;
    for (0..65) |i| {
        const text = try std.fmt.bufPrint(&payload, "reply {d}", .{i});
        try std.testing.expectEqual(text.len, linux.sendto(r.backend, text.ptr, text.len, 0, @ptrCast(&sa), salen));
    }
    var cqes: [128]linux.io_uring_cqe = undefined;
    const got = try r.collect(100, &cqes);
    try std.testing.expectEqual(@as(usize, 65), got.len);
    try std.testing.expectEqual(-@as(i32, @backingInt(linux.E.NOBUFS)), got[64].res);
    w.dispatchBatch(got);
    try std.testing.expectEqual(@as(u32, 0), w.br.available());

    // The sends complete and return every buffer: the 65th reply, which
    // waited in the session's socket, follows the other 64 to the client.
    _ = try r.run(100);
    var last: [64]u8 = undefined;
    const replies = try Relay.receiveAll(r.client, 1000, &last);
    try std.testing.expectEqual(@as(usize, 65), replies.count);
    try std.testing.expectEqualStrings("reply 64", last[0..replies.len]);
    try std.testing.expectEqual(@as(u64, 1), r.stats.buf_exhausted.get());
}

/// What a session has waiting for zl4 when its `idle_timeout` passes.
const Waiting = enum { request, reply, nothing };

// #185. While every buffer is held, zl4 reads neither the listener nor the
// session's own socket. A client or a backend that has sent something is not
// idle: a session ended then loses the reply, or gives the client's next
// datagram another source port, a different client to the backend. One with
// nothing waiting is idle, and ends when it would have without the shortage.
test "a UDP session does not idle out while a datagram of its client waits for a buffer" {
    try Relay.inChild(600, requestWaitsPastIdle);
}

fn requestWaitsPastIdle(r: *Relay) !void {
    try waitsPastIdle(r, .request);
}

test "a UDP session does not idle out while a reply to it waits for a buffer" {
    try Relay.inChild(600, replyWaitsPastIdle);
}

fn replyWaitsPastIdle(r: *Relay) !void {
    try waitsPastIdle(r, .reply);
}

test "a UDP session with nothing waiting idles out on time though every buffer is held" {
    try Relay.inChild(600, nothingWaitsPastIdle);
}

fn nothingWaitsPastIdle(r: *Relay) !void {
    try waitsPastIdle(r, .nothing);
}

fn waitsPastIdle(r: *Relay, waiting: Waiting) !void {
    const w = &r.w;
    const peer = try r.open();

    // Every buffer held, as replies stuck behind a slow peer would hold them:
    // the listener's receive takes them all and ends ENOBUFS, and the
    // session's, cancelled, finds none left. Both wait.
    var bids: [64]u16 = undefined;
    for (0..64) |_| try std.testing.expectEqual(@as(usize, 4), linux.write(r.client, "fill", 4));
    if (waiting == .request) try std.testing.expectEqual(@as(usize, 7), linux.write(r.client, "waiting", 7));
    var cqes: [128]linux.io_uring_cqe = undefined;
    const got = try r.collect(100, &cqes);
    try std.testing.expectEqual(@as(usize, 65), got.len);
    for (got[0..64], &bids) |cqe, *bid| {
        bid.* = wrk.bufferOf(cqe).?;
        try std.testing.expect(w.br.noteConsumed(bid.*));
        w.br.take(bid.*, 0, 0);
    }
    w.dispatch(got[64]);
    const si: u32 = 0;
    try std.testing.expect(w.cancelByUserData(recvUd(si, w.sessions.at(si).gen).pack()));
    var cancelled: [8]linux.io_uring_cqe = undefined;
    for (try r.collect(50, &cancelled)) |cqe| w.dispatch(cqe);
    try std.testing.expectEqual(rearm.State.short_of_buffers, w.sessions.at(si).arm.state);
    try std.testing.expectEqual(rearm.State.short_of_buffers, w.listeners[0].arm.state);
    if (waiting == .reply) try r.answer(&peer, "waiting");

    // Ticks of 250 ms, well past idle_timeout.
    w.dispatch(.{ .user_data = (UD{ .op = .tick }).pack(), .res = 0, .flags = 0 });
    for (0..3) |_| _ = try r.run(500);
    const kept: u32 = @intFromBool(waiting != .nothing);
    try std.testing.expectEqual(kept, w.sessions.live);
    try std.testing.expectEqual(@as(u64, 1 - kept), r.stats.timeouts.get());
    // Kept once an idle_timeout: 600 ms, looked at on ticks of 250.
    try std.testing.expect((r.stats.local_waits.get() > 0) == (kept == 1));
    if (waiting == .nothing) return;

    // The buffers come back, and what waited passes on the same session.
    for (bids) |bid| w.br.release(bid);
    w.publishBuffers();
    _ = try r.run(100);
    var into: [64]u8 = undefined;
    if (waiting == .reply) {
        try std.testing.expectEqual(@as(?usize, 7), try Relay.receiveOne(r.client, 1000, &into));
    } else {
        var from: Relay.Peer = .{ .sa = undefined, .len = @sizeOf(posix.sockaddr.storage) };
        try std.testing.expectEqual(@as(usize, 7), linux.recvfrom(r.backend, &into, into.len, linux.MSG.DONTWAIT, @ptrCast(&from.sa), &from.len));
        try std.testing.expect(sys.Addr.fromSockaddr(&from.sa).eql(sys.Addr.fromSockaddr(&peer.sa)));
    }
    try std.testing.expectEqualStrings("waiting", into[0..7]);
    try std.testing.expectEqual(@as(u64, 1), r.stats.udp_sessions_opened.get());

    // The clock runs from there again.
    _ = try r.run(300);
    try std.testing.expectEqual(@as(u32, 1), w.sessions.live);
    for (0..2) |_| _ = try r.run(500);
    try std.testing.expectEqual(@as(u32, 0), w.sessions.live);
    try std.testing.expectEqual(@as(u64, 1), r.stats.timeouts.get());
}

// #185. As for TCP: the tick's completion can be ahead of the datagram's.
test "a UDP session does not idle out while a datagram of either peer is behind the tick in the completions" {
    // Of the 40 other datagrams the kernel hands over 33, and the rest when it
    // is next entered.
    inline for (.{ .{ Waiting.request, 8, 0 }, .{ Waiting.request, 1, 0 }, .{ Waiting.reply, 8, 0 }, .{ Waiting.reply, 1, 0 }, .{ Waiting.request, 256, 40 } }) |c| {
        try Relay.inChildWith(200, @import("kernel.zig").ring_flags, struct {
            fn scenario(r: *Relay) !void {
                try datagramBehindTick(r, c[0], c[1], c[2]);
            }
        }.scenario);
    }
}

fn datagramBehindTick(r: *Relay, waiting: Waiting, comptime batch: usize, ahead: u32) !void {
    const w = &r.w;
    const peer = try r.open();
    sys.sleepMs(300);
    const tick = w.sqe().?;
    tick.prep_nop();
    tick.user_data = (UD{ .op = .tick }).pack();
    _ = try w.ring.submit();
    const other = try sys.makeUpstreamSocket(sys.Addr.AF_INET, false, .{});
    defer sys.closeFd(other);
    try sys.connectDatagram(other, r.lc.addr);
    for (0..ahead) |_| try std.testing.expectEqual(@as(usize, 5), linux.write(other, "other", 5));
    if (waiting == .request) {
        try std.testing.expectEqual(@as(usize, 7), linux.write(r.client, "waiting", 7));
    } else try r.answer(&peer, "waiting");
    var cqes: [batch]linux.io_uring_cqe = undefined;
    while (true) {
        _ = try w.waitForCompletions();
        w.completeLap(&cqes, true);
        if (w.judge_by == 0) break;
    }
    try std.testing.expectEqual(@as(u32, 1) + @intFromBool(ahead > 0), w.sessions.live);
    try std.testing.expectEqual(@as(u64, 0), r.stats.timeouts.get());
    if (ahead > 0) return;
    _ = try r.run(50);
    var into: [64]u8 = undefined;
    if (waiting == .reply) {
        try std.testing.expectEqual(@as(?usize, 7), try Relay.receiveOne(r.client, 1000, &into));
    } else {
        var from: Relay.Peer = .{ .sa = undefined, .len = @sizeOf(posix.sockaddr.storage) };
        try std.testing.expectEqual(@as(usize, 7), linux.recvfrom(r.backend, &into, into.len, linux.MSG.DONTWAIT, @ptrCast(&from.sa), &from.len));
        try std.testing.expect(sys.Addr.fromSockaddr(&from.sa).eql(sys.Addr.fromSockaddr(&peer.sa)));
    }
}

// Without the lap that submits what the last one queued (`Relay.run`), the
// first datagram's send stays in the submission queue and never reaches the
// backend, with every receive armed: the fixture's fault, not the relay's.
test "a UDP session's return receive is armed again by the flush though every lap is held up past the loop's timer" {
    try Relay.inChild(0, stalledSessionWakesOnFlush);
}

fn stalledSessionWakesOnFlush(r: *Relay) !void {
    r.stall = true;
    try sessionWakesOnFlush(r);
}

// The whole-datagram rule, on real sockets and a real ring. A reply is read by
// a plain receive, whose completion is the bytes it copied: a datagram longer
// than the buffer used to reach the client as its first `buffer_size` bytes,
// with no counter moving. The receive now asks the kernel for the datagram's
// real length (MSG_TRUNC), and this test is also what pins that reading: on a
// kernel that answered with the copied length instead, the oversized reply
// would arrive here as a third datagram.
test "a reply longer than its buffer is dropped whole and counted, and the replies around it arrive whole" {
    try Relay.inChild(60_000, oversizedReplyIsDroppedWhole);
}

fn patterned(comptime n: usize) [n]u8 {
    var bytes: [n]u8 = undefined;
    for (&bytes, 0..) |*b, i| b.* = @truncate(i *% 31 +% 7);
    return bytes;
}

fn oversizedReplyIsDroppedWhole(r: *Relay) !void {
    const peer = try r.open();
    const room = replyRoom(r.w.br.bsize);
    try std.testing.expectEqual(@as(u32, 4096), room);
    const big = patterned(4097);

    // Exactly the buffer's size is whole. One byte more is not, and must not
    // arrive as its first 4096 bytes. The reply after it is untouched.
    try r.answer(&peer, big[0..room]);
    try r.answer(&peer, big[0 .. room + 1]);
    try r.answer(&peer, "after");
    try r.settle();

    var got: [8192]u8 = undefined;
    const first = (try Relay.receiveOne(r.client, 1000, &got)) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualSlices(u8, big[0..room], got[0..first]);
    const second = (try Relay.receiveOne(r.client, 1000, &got)) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("after", got[0..second]);
    try std.testing.expectEqual(@as(?usize, null), try Relay.receiveOne(r.client, 50, &got));

    try std.testing.expectEqual(@as(u64, 1), r.stats.udp_oversized.get());
    try std.testing.expectEqual(@as(u64, 1), r.stats.udp_dropped.get());
    try std.testing.expectEqual(@as(u64, 2), r.stats.udp_packets_down.get());
    // One buffer per completion, the oversized one too, and all of them back.
    try std.testing.expectEqual(@as(u64, 0), r.stats.bundle_desync.get());
    try std.testing.expectEqual(@as(u32, 0), r.w.br.held);
    try std.testing.expectEqual(@as(u64, 0), r.stats.io_errors.get());
}

// An empty datagram is a message (RFC 768 allows a zero-length payload), and
// some protocols use one as a keepalive or an end marker. The return receive
// completes it with a zero result and no buffer, and ends; that used to be
// read as nothing at all.
test "an empty reply reaches the client as an empty datagram, and the reply after it follows" {
    try Relay.inChild(60_000, emptyReplyIsRelayed);
}

fn emptyReplyIsRelayed(r: *Relay) !void {
    const peer = try r.open();
    try r.answer(&peer, "");
    try r.answer(&peer, "next");
    try r.answer(&peer, "");
    try r.settle();

    var got: [64]u8 = undefined;
    try std.testing.expectEqual(@as(?usize, 0), try Relay.receiveOne(r.client, 1000, &got));
    const second = (try Relay.receiveOne(r.client, 1000, &got)) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("next", got[0..second]);
    try std.testing.expectEqual(@as(?usize, 0), try Relay.receiveOne(r.client, 1000, &got));
    try std.testing.expectEqual(@as(?usize, null), try Relay.receiveOne(r.client, 50, &got));

    try std.testing.expectEqual(@as(u64, 3), r.stats.udp_packets_down.get());
    try std.testing.expectEqual(@as(u64, 0), r.stats.udp_dropped.get());
    try std.testing.expectEqual(@as(u64, 0), r.stats.udp_oversized.get());
    try std.testing.expectEqual(@as(u64, 0), r.stats.bundle_desync.get());
    try std.testing.expectEqual(@as(u32, 0), r.w.br.held);
    try std.testing.expectEqual(@as(u64, 0), r.stats.io_errors.get());
}

// What the kernel delivers to a flow's upstream socket before its first
// request leaves is no reply. The backend sends to the port as soon as the
// socket has one, while the flow's receive, look and request are still
// queued; the kernel then runs the three as it would in a lap.
test "what the backend sent before a flow's first request never reaches the client, and the client's next request is answered" {
    try Relay.inChild(60_000, struct {
        fn scenario(r: *Relay) !void {
            // An empty one first: it ends the receive, and the one behind it
            // would be read by the receive armed after the request was sent.
            try strayBeforeRequest(r, &.{ "", "stray" });
        }
    }.scenario);
}

test "with no buffer for the flow's receive, what came before its first request is seen all the same" {
    try Relay.inChild(60_000, struct {
        fn scenario(r: *Relay) !void {
            // Userspace holds all but the one buffer the request will take.
            for (0..63) |i| {
                try std.testing.expect(r.w.br.noteConsumed(@intCast(i)));
                r.w.br.take(@intCast(i), 0, 0);
            }
            try strayBeforeRequest(r, &.{"stray"});
        }
    }.scenario);
}

fn strayBeforeRequest(r: *Relay, strays: []const []const u8) !void {
    const w = &r.w;
    const down = r.stats.udp(.down);
    const held = w.br.held;
    if (held != 0) {
        // The kernel's side of what the test holds: those buffers are gone.
        var spent: [16]u8 = undefined;
        for (0..held) |i| {
            const text = try std.fmt.bufPrint(&spent, "spent {d}", .{i});
            try std.testing.expectEqual(text.len, linux.write(r.client, text.ptr, text.len));
        }
    }
    try std.testing.expectEqual(@as(usize, 5), linux.write(r.client, "first", 5));
    w.armListener(0);
    var cqes: [80]linux.io_uring_cqe = undefined;
    const got = try r.collect(50, &cqes);
    // The last completion with a buffer is the request. The listener's own
    // end, out of buffers once 64 datagrams took them all, may follow it.
    var request: ?usize = null;
    for (got, 0..) |cqe, i| {
        if (cqe.res > 0) request = i;
    }
    for (got[request.?..]) |cqe| w.dispatch(cqe);
    try std.testing.expectEqual(@as(u32, 1), w.sessions.live);
    const s = w.sessions.at(0);
    const port = try sys.localAddr(s.fd_up);
    var peer: Relay.Peer = .{ .sa = undefined, .len = 0 };
    peer.len = port.toSockaddr(&peer.sa);
    for (strays) |stray| try r.answer(&peer, stray);
    try r.settle();
    for (0..held) |i| w.br.release(@intCast(i));
    w.publishBuffers();
    try r.settle();

    var buf: [64]u8 = undefined;
    try std.testing.expectEqual(@as(?usize, null), try Relay.receiveOne(r.client, 50, &buf));
    try std.testing.expectEqual(@as(u64, 1), down.rejected.get(.early));
    try std.testing.expectEqual(@as(u64, 0), r.stats.udp_packets_down.get());
    try std.testing.expectEqual(@as(u32, 0), w.sessions.live);
    try std.testing.expectEqual(@as(u32, 0), w.br.held);
    const first = try peerOf(r.backend, &buf);
    try std.testing.expectEqualStrings("first", buf[0..first.len]);

    // The client asks again: a new flow, whose reply is relayed.
    try std.testing.expectEqual(@as(usize, 6), linux.write(r.client, "second", 6));
    try r.settle();
    const second = try peerOf(r.backend, &buf);
    try std.testing.expectEqualStrings("second", buf[0..second.len]);
    try r.answer(&second.peer, "reply");
    try r.settle();
    const n = (try Relay.receiveOne(r.client, 1000, &buf)) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("reply", buf[0..n]);
    try std.testing.expectEqual(@as(u64, 1), down.rejected.get(.early));
    try std.testing.expectEqual(@as(u64, 2), r.stats.udp_sessions_opened.get());
}

// The same rule towards the backend, where the listener's recvmsg already
// reported a datagram that did not fit: whole up to the buffer's room after
// the header and the client's address, empty ones included, and beyond it
// dropped whole and counted as oversized.
test "a request is relayed whole up to the buffer's room, empty ones included, and dropped whole beyond it" {
    try Relay.inChild(60_000, requestsAreWholeOrDropped);
}

fn requestsAreWholeOrDropped(r: *Relay) !void {
    const room = requestRoom(r.w.br.bsize, .bound);
    try std.testing.expectEqual(@as(u32, 4096 - 44), room);
    const big = patterned(4096);
    for ([_][]const u8{ big[0..room], big[0 .. room + 1], "", "after" }) |datagram| {
        try std.testing.expectEqual(datagram.len, linux.sendto(r.client, datagram.ptr, datagram.len, 0, null, 0));
    }
    r.w.armListener(0);
    try r.settle();

    var got: [8192]u8 = undefined;
    const first = (try Relay.receiveOne(r.backend, 1000, &got)) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualSlices(u8, big[0..room], got[0..first]);
    try std.testing.expectEqual(@as(?usize, 0), try Relay.receiveOne(r.backend, 1000, &got));
    const third = (try Relay.receiveOne(r.backend, 1000, &got)) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("after", got[0..third]);
    try std.testing.expectEqual(@as(?usize, null), try Relay.receiveOne(r.backend, 50, &got));

    try std.testing.expectEqual(@as(u64, 1), r.stats.udp_oversized.get());
    try std.testing.expectEqual(@as(u64, 1), r.stats.udp_dropped.get());
    try std.testing.expectEqual(@as(u64, 3), r.stats.udp_packets_up.get());
    try std.testing.expectEqual(@as(u64, 0), r.stats.bundle_desync.get());
    try std.testing.expectEqual(@as(u32, 0), r.w.br.held);
}

// A drain used to keep UDP sessions until `drain_timeout`, as it keeps TCP
// connections. But a session's replies leave on the listening socket, which
// the drain closes first: nothing could be relayed in either direction, a
// reply that arrived was sent on the closed descriptor and counted as
// relayed, and one live session made every stop take the whole timeout.
test "a drain closes UDP sessions with their listener instead of holding them until drain_timeout" {
    try Relay.inChild(60_000, drainClosesSessions);
}

fn drainClosesSessions(r: *Relay) !void {
    const peer = try r.open();
    try std.testing.expectEqual(@as(u32, 1), r.w.sessions.live);
    try std.testing.expectEqual(@as(u32, 10_000), r.cfg.drain_timeout_ms);

    // A reply the backend sends as the stop arrives: it must not be sent on
    // the closed listener and counted as delivered.
    try r.answer(&peer, "owed");
    r.stop.store(true, .release);
    const began = sys.nowMs();
    try std.testing.expectEqual(Worker.RunEnd.drained, r.w.run());
    try std.testing.expect(sys.nowMs() - began < 2_000);

    try std.testing.expectEqual(@as(u32, 0), r.w.sessions.live);
    try std.testing.expectEqual(@as(i64, 0), r.stats.udp_sessions_active.get());
    try std.testing.expectEqual(@as(u64, 0), r.stats.udp_packets_down.get());
    try std.testing.expectEqual(@as(u64, 0), r.stats.io_errors.get());
    try std.testing.expectEqual(@as(u32, 0), r.w.br.held);
}

// A reply the worker has already taken off the backend's socket when the stop
// arrives has its send queued on the listener's descriptor. The drain submits
// the queue before it closes that descriptor: closed first, the send was
// refused, or went to whatever socket another thread had opened under the
// same number in between.
test "a reply already queued when the stop arrives is sent before its listener closes" {
    try Relay.inChild(60_000, queuedReplyIsSentBeforeTheClose);
}

fn queuedReplyIsSentBeforeTheClose(r: *Relay) !void {
    const peer = try r.open();
    try r.answer(&peer, "queued");
    // Its completion, dispatched but not submitted: the send waits in the
    // submission queue, naming the listener's descriptor.
    var cqes: [8]linux.io_uring_cqe = undefined;
    const got = try r.collect(50, &cqes);
    try std.testing.expectEqual(@as(usize, 1), got.len);
    r.w.dispatchBatch(got);
    try std.testing.expectEqual(@as(u64, 1), r.stats.udp_packets_down.get());

    r.stop.store(true, .release);
    try std.testing.expectEqual(Worker.RunEnd.drained, r.w.run());

    var reply_buf: [64]u8 = undefined;
    const n = (try Relay.receiveOne(r.client, 1000, &reply_buf)) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("queued", reply_buf[0..n]);
    try std.testing.expectEqual(@as(u64, 0), r.stats.io_errors.get());
    try std.testing.expectEqual(@as(u32, 0), r.w.sessions.live);
    try std.testing.expectEqual(@as(u32, 0), r.w.br.held);
}

// #172. Moving a flow used to be an eviction: its binding was closed first,
// and a replacement that could not be had left the flow with none, counted
// as moved all the same. A replacement is now committed only once its slot,
// its connected socket and its return receive are had; the old generation
// retires behind it.
test "a replacement binding is committed only once it is had, and the client's next datagram uses it" {
    try Relay.inChild(60_000, replacementCommits);
}

/// The backend's view of a session: the session's own upstream address.
fn peerOf(fd: sys.fd_t, into: []u8) !struct { len: usize, peer: Relay.Peer } {
    var pfd = [_]linux.pollfd{.{ .fd = fd, .events = linux.POLL.IN, .revents = 0 }};
    if (linux.poll(&pfd, 1, 1000) != 1) return error.TestUnexpectedResult;
    var peer: Relay.Peer = .{ .sa = undefined, .len = @sizeOf(posix.sockaddr.storage) };
    const rc = linux.recvfrom(fd, into.ptr, into.len, 0, @ptrCast(&peer.sa), &peer.len);
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(rc));
    return .{ .len = rc, .peer = peer };
}

fn replacementCommits(r: *Relay) !void {
    try r.twoBackends();
    _ = try r.open(); // round robin: the first session is the first backend's
    const key = try sys.localAddr(r.client);
    const old = lookup(&r.w, 0, key, &.{}) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(u16, 0), r.w.sessions.at(old).backend);

    const si = try replaceSession(&r.w, old, 0);
    try std.testing.expect(si != old);
    try std.testing.expectEqual(@as(?u32, si), lookup(&r.w, 0, key, &.{}));
    try std.testing.expectEqual(@as(u16, 1), r.w.sessions.at(si).backend);
    try std.testing.expectEqual(@as(u64, 1), r.stats.udp_moves_attempted.get());
    try std.testing.expectEqual(@as(u64, 1), r.stats.udp_sessions_moved.get());
    try std.testing.expectEqual(@as(u64, 0), r.stats.udp_moves_deferred.get());
    try std.testing.expectEqual(@as(u64, 0), r.stats.udp_moves_failed.get());
    try std.testing.expectEqual(@as(u64, 2), r.stats.udp_sessions_opened.get());
    try std.testing.expectEqual(@as(i64, 1), r.stats.udp_sessions_active.get());

    // The client's next datagram reaches the new backend once, the old one
    // not at all, and the new backend's answer comes back to the client.
    try std.testing.expectEqual(@as(usize, 4), linux.write(r.client, "next", 4));
    try r.settle();
    var buf: [16]u8 = undefined;
    const got = try peerOf(r.backend2, &buf);
    try std.testing.expectEqualStrings("next", buf[0..got.len]);
    try std.testing.expectEqual(@as(?usize, null), try Relay.receiveOne(r.backend2, 20, &buf));
    try std.testing.expectEqual(@as(?usize, null), try Relay.receiveOne(r.backend, 20, &buf));
    try std.testing.expectEqual(got.len, linux.sendto(r.backend2, "back", 4, 0, @ptrCast(&got.peer.sa), got.peer.len));
    try r.settle();
    const back = (try Relay.receiveOne(r.client, 1000, &buf)) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("back", buf[0..back]);

    // The retired generation's cancel completed and freed its slot, its backend released; nothing completed on a reused slot.
    try std.testing.expectEqual(@as(u32, 1), r.w.sessions.live);
    try std.testing.expectEqual(@as(u32, 0), r.states[0].active.load(.monotonic));
    try std.testing.expectEqual(@as(u32, 1), r.states[1].active.load(.monotonic));
    try std.testing.expectEqual(@as(u64, 0), r.stats.stale_gen.get());
    try std.testing.expectEqual(@as(u64, 0), r.stats.stale_free.get());
    try std.testing.expectEqual(@as(u64, 0), r.stats.io_errors.get());
}

test "a move while the old binding's send is unsettled leaves it to settle once on the old binding, never sent again" {
    try Relay.inChild(60_000, moveWithSendUnsettled);
}

fn failedTotal(work: *const metrics.UdpWork) u64 {
    var n: u64 = 0;
    for (work.failed.counts) |c| n += c.get();
    return n;
}

// #172: an ambiguously executed send. When the move commits, the old binding
// has a datagram queued for its backend whose outcome the worker has not
// seen. That send settles once, on the old generation: at most one copy
// reaches the old backend, none the new one, and the new binding never sends
// it again. Its completion lands on no other slot.
fn moveWithSendUnsettled(r: *Relay) !void {
    try r.twoBackends();
    _ = try r.open(); // round robin: the first session is the first backend's
    const key = try sys.localAddr(r.client);
    const old = lookup(&r.w, 0, key, &.{}) orelse return error.TestUnexpectedResult;
    const up = r.stats.udp(.up);
    const settled = up.local_completed.get() + up.cancelled.get() + failedTotal(up);

    // The listener's completion for the datagram, dispatched alone: the send
    // on the old binding is queued and has no outcome yet.
    try std.testing.expectEqual(@as(usize, 9), linux.write(r.client, "unsettled", 9));
    var cqes: [4]linux.io_uring_cqe = undefined;
    const got = try r.collect(50, &cqes);
    try std.testing.expectEqual(@as(usize, 1), got.len);
    r.w.dispatch(got[0]);
    try std.testing.expectEqual(@as(u16, 1), r.w.sessions.at(old).inflight);
    try std.testing.expectEqual(@as(i64, 1), up.pending.get());

    const si = try replaceSession(&r.w, old, 0);
    try std.testing.expect(si != old);
    try std.testing.expectEqual(@as(u16, 0), r.w.sessions.at(si).inflight);
    try r.settle();

    var buf: [16]u8 = undefined;
    const at_old = try Relay.receiveAll(r.backend, 50, &buf);
    try std.testing.expect(at_old.count <= 1);
    if (at_old.count == 1) try std.testing.expectEqualStrings("unsettled", buf[0..at_old.len]);
    try std.testing.expectEqual(@as(?usize, null), try Relay.receiveOne(r.backend2, 20, &buf));
    // Settled once, as a completion, a cancellation or a failure.
    try std.testing.expectEqual(settled + 1, up.local_completed.get() + up.cancelled.get() + failedTotal(up));
    try std.testing.expectEqual(@as(i64, 0), up.pending.get());
    try std.testing.expectEqual(@as(u32, 1), r.w.sessions.live);
    try std.testing.expectEqual(@as(u64, 0), r.stats.stale_gen.get());
    try std.testing.expectEqual(@as(u64, 0), r.stats.stale_free.get());

    // The client's next datagram reaches the new backend once, by itself.
    try std.testing.expectEqual(@as(usize, 4), linux.write(r.client, "next", 4));
    try r.settle();
    const at_new = try Relay.receiveAll(r.backend2, 50, &buf);
    try std.testing.expectEqual(@as(usize, 1), at_new.count);
    try std.testing.expectEqualStrings("next", buf[0..at_new.len]);
    try std.testing.expectEqual(@as(?usize, null), try Relay.receiveOne(r.backend, 20, &buf));
    try std.testing.expectEqual(@as(u64, 1), r.stats.udp_sessions_moved.get());
    try std.testing.expectEqual(@as(u64, 1), r.stats.udp_moves_attempted.get());
}

/// Open one more flow from a fresh client socket, as `open` opens the
/// fixture's own: one datagram, relayed and read at the backend it went to.
fn openAnother(r: *Relay) !sys.fd_t {
    const client = try sys.makeUpstreamSocket(sys.Addr.AF_INET, false, .{});
    try sys.connectDatagram(client, r.listeners[0].local);
    try std.testing.expectEqual(@as(usize, 2), linux.write(client, "hi", 2));
    try r.settle();
    var buf: [8]u8 = undefined;
    const a = try Relay.receiveOne(r.backend, 20, &buf);
    const b = try Relay.receiveOne(r.backend2, 20, &buf);
    try std.testing.expect((a == null) != (b == null));
    return client;
}

/// One move refused, under `why` alone, and no new flow refused: a move's
/// refusal is not a new flow's (#188's ledger stays the flows').
fn expectMoveRefusedOnly(r: *Relay, why: metrics.UdpMoveRefusal) !void {
    for (std.enums.values(metrics.UdpMoveRefusal)) |each|
        try std.testing.expectEqual(@as(u64, @intFromBool(each == why)), r.stats.udp_moves_refused.get(each));
    for (std.enums.values(metrics.UdpRefusal)) |each|
        try std.testing.expectEqual(@as(u64, 0), r.stats.udp_flows_refused.get(each));
}

/// What a flow's binding is made of, to show a refused move left it as it was.
const Binding = struct {
    si: u32,
    gen: u16,
    fd: sys.fd_t,
    backend: u16,
    state: State,

    fn of(r: *Relay, key: sys.Addr) !Binding {
        const si = lookup(&r.w, 0, key, &.{}) orelse return error.TestUnexpectedResult;
        const s = r.w.sessions.at(si);
        return .{ .si = si, .gen = s.gen, .fd = s.fd_up, .backend = s.backend, .state = s.state };
    }
};

/// The lowest free descriptor number: a provisional socket a refusal failed
/// to give back would hold it.
fn lowestFreeFd() !sys.fd_t {
    const rc = linux.dup(0);
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(rc));
    const fd: sys.fd_t = @intCast(rc);
    sys.closeFd(fd);
    return fd;
}

// #172. With the worker's session table full a replacement cannot be had.
// The flow keeps the binding it has, and once a slot is free again the same
// request commits.
test "a move refused for want of a session slot keeps the prior binding, and commits once a slot is free" {
    try Relay.inChild(60_000, fullTableDefersMove);
}

fn fullTableDefersMove(r: *Relay) !void {
    try r.twoBackends();
    const first = try r.open();
    const key = try sys.localAddr(r.client);
    var others: [3]sys.fd_t = undefined;
    for (&others) |*fd| fd.* = try openAnother(r);
    try std.testing.expectEqual(@as(u32, 4), r.w.sessions.live); // the table's size

    const before = try Binding.of(r, key);
    const fd_free = try lowestFreeFd();
    try std.testing.expectError(error.Deferred, replaceSession(&r.w, before.si, 0));
    try std.testing.expectEqual(before, try Binding.of(r, key));
    try std.testing.expectEqual(fd_free, try lowestFreeFd());
    try std.testing.expectEqual(@as(u64, 1), r.stats.udp_moves_attempted.get());
    try std.testing.expectEqual(@as(u64, 1), r.stats.udp_moves_deferred.get());
    try std.testing.expectEqual(@as(u64, 0), r.stats.udp_sessions_moved.get());
    try std.testing.expectEqual(@as(u64, 0), r.stats.udp_moves_failed.get());
    try std.testing.expectEqual(@as(u64, 1), r.stats.conns_rejected.get());
    try expectMoveRefusedOnly(r, .sessions);
    try std.testing.expectEqual(@as(u64, 4), r.stats.udp_sessions_opened.get());
    try std.testing.expectEqual(@as(i64, 4), r.stats.udp_sessions_active.get());

    // The prior binding still carries the flow, from the same source.
    try std.testing.expectEqual(@as(usize, 4), linux.write(r.client, "kept", 4));
    try r.settle();
    var buf: [16]u8 = undefined;
    const kept = try peerOf(r.backend, &buf);
    try std.testing.expectEqualStrings("kept", buf[0..kept.len]);
    try std.testing.expectEqualSlices(u8, std.mem.asBytes(&first.sa)[0..first.len], std.mem.asBytes(&kept.peer.sa)[0..kept.peer.len]);

    // Another flow ends and its slot comes back: the move commits.
    const other = lookup(&r.w, 0, try sys.localAddr(others[0]), &.{}) orelse return error.TestUnexpectedResult;
    closeSession(&r.w, other);
    try r.settle();
    try std.testing.expectEqual(@as(u32, 3), r.w.sessions.live);
    const si = try replaceSession(&r.w, before.si, 0);
    try std.testing.expectEqual(@as(?u32, si), lookup(&r.w, 0, key, &.{}));
    try std.testing.expectEqual(@as(u16, 1), r.w.sessions.at(si).backend);
    try std.testing.expectEqual(@as(u64, 2), r.stats.udp_moves_attempted.get());
    try std.testing.expectEqual(@as(u64, 1), r.stats.udp_sessions_moved.get());
    try std.testing.expectEqual(@as(u64, 1), r.stats.udp_moves_deferred.get());
}

// #172. No descriptor for the replacement's socket: the process is at
// RLIMIT_NOFILE. A local shortage, so deferred, and the flow keeps what it
// has; with a descriptor to be had the same request commits.
test "a move refused for want of a descriptor keeps the prior binding and takes no descriptor" {
    try Relay.inChild(60_000, noDescriptorDefersMove);
}

fn noDescriptorDefersMove(r: *Relay) !void {
    try r.twoBackends();
    _ = try r.open();
    const key = try sys.localAddr(r.client);
    const before = try Binding.of(r, key);

    // This child's own limit: the next descriptor would be past it.
    var limit: linux.rlimit = undefined;
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.getrlimit(.NOFILE, &limit)));
    const fd_free = try lowestFreeFd();
    const tight: linux.rlimit = .{ .cur = @intCast(fd_free), .max = limit.max };
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.setrlimit(.NOFILE, &tight)));
    try std.testing.expectError(error.Deferred, replaceSession(&r.w, before.si, 0));
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.setrlimit(.NOFILE, &limit)));

    try std.testing.expectEqual(before, try Binding.of(r, key));
    try std.testing.expectEqual(fd_free, try lowestFreeFd());
    try std.testing.expectEqual(@as(u32, 1), r.w.sessions.live);
    try std.testing.expectEqual(@as(u32, 1), r.states[0].active.load(.monotonic));
    try std.testing.expectEqual(@as(u32, 0), r.states[1].active.load(.monotonic));
    try std.testing.expectEqual(@as(u64, 1), r.stats.udp_moves_deferred.get());
    try expectMoveRefusedOnly(r, .descriptors);
    try std.testing.expectEqual(@as(u64, 0), r.stats.connect_failed.get());
    try std.testing.expectEqual(@as(u32, 0), r.states[1].consec_fail.load(.monotonic));

    const si = try replaceSession(&r.w, before.si, 0);
    try std.testing.expectEqual(@as(u16, 1), r.w.sessions.at(si).backend);
    try std.testing.expectEqual(@as(u64, 2), r.stats.udp_moves_attempted.get());
    try std.testing.expectEqual(@as(u64, 1), r.stats.udp_sessions_moved.get());
}

// #172. A replacement goes only to a backend that is up. With none to pick
// but the flow's own, or with every backend down and the view failed open,
// the move fails; the flow keeps its binding, and the socket the attempt
// connected is given back.
test "a move with no backend up to go to fails and keeps the prior binding" {
    try Relay.inChild(60_000, noBackendFailsMove);
}

fn noBackendFailsMove(r: *Relay) !void {
    _ = try r.open(); // one backend: nowhere else to go
    const key = try sys.localAddr(r.client);
    const before = try Binding.of(r, key);
    try std.testing.expectError(error.Failed, replaceSession(&r.w, before.si, 0));
    try std.testing.expectEqual(before, try Binding.of(r, key));

    try r.twoBackends();
    r.group.setUp(0, false);
    r.group.setUp(1, false);
    const fd_free = try lowestFreeFd();
    try std.testing.expectError(error.Failed, replaceSession(&r.w, before.si, 0));
    try std.testing.expectEqual(before, try Binding.of(r, key));
    try std.testing.expectEqual(fd_free, try lowestFreeFd());
    try std.testing.expectEqual(@as(u32, 1), r.w.sessions.live);
    try std.testing.expectEqual(@as(u32, 0), r.states[1].active.load(.monotonic));
    try std.testing.expectEqual(@as(u64, 2), r.stats.udp_moves_attempted.get());
    try std.testing.expectEqual(@as(u64, 2), r.stats.udp_moves_failed.get());
    try std.testing.expectEqual(@as(u64, 2), r.stats.udp_moves_refused.get(.no_backend));
    try std.testing.expectEqual(@as(u64, 0), r.stats.udp_flows_refused.get(.no_backend));
    try std.testing.expectEqual(@as(u64, 0), r.stats.udp_moves_deferred.get());
    try std.testing.expectEqual(@as(u64, 0), r.stats.udp_sessions_moved.get());
    try std.testing.expectEqual(@as(u64, 1), r.stats.udp_sessions_opened.get());

    // The flow's datagrams still reach the backend it has.
    try std.testing.expectEqual(@as(usize, 4), linux.write(r.client, "kept", 4));
    try r.settle();
    var buf: [16]u8 = undefined;
    const kept = (try Relay.receiveOne(r.backend, 1000, &buf)) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("kept", buf[0..kept]);
    try std.testing.expectEqual(@as(?usize, null), try Relay.receiveOne(r.backend2, 20, &buf));
}

// #172. The ring has no room for what a replacement must submit, and will
// not take the queue: deferred before a socket or a source port is taken
// for it, and the flow keeps its binding. Once the ring takes submissions
// again the same request commits, and only the new binding carries the
// client's next datagram.
test "a move refused for want of submission room keeps the prior binding, and commits once the ring takes submissions" {
    try Relay.inChildWith(60_000, linux.IORING_SETUP_R_DISABLED, ringRefusalDefersMove);
}

fn ringRefusalDefersMove(r: *Relay) !void {
    try r.twoBackends();
    // Opened by admission itself: nothing can be submitted yet, so its
    // return receive waits in the queue.
    const key = try sys.localAddr(r.client);
    const old = try admitSession(&r.w, 0, key, &.{}, null);
    const before = try Binding.of(r, key);
    try std.testing.expectEqual(old, before.si);
    while (r.w.ring.get_sqe()) |s| {
        s.prep_nop();
        s.user_data = (UD{ .op = .ignore }).pack();
    } else |_| {}

    const fd_free = try lowestFreeFd();
    try std.testing.expectError(error.Deferred, replaceSession(&r.w, old, 0));
    try std.testing.expectEqual(before, try Binding.of(r, key));
    try std.testing.expectEqual(fd_free, try lowestFreeFd());
    try std.testing.expectEqual(@as(u32, 1), r.w.sessions.live);
    try std.testing.expectEqual(@as(u64, 1), r.stats.sq_full.get());
    try expectMoveRefusedOnly(r, .submission);
    try std.testing.expectEqual(@as(u64, 1), r.stats.udp_moves_deferred.get());
    try std.testing.expectEqual(@as(u64, 0), r.stats.udp_sessions_moved.get());

    if (linux.errno(linux.io_uring_register(r.w.ring.fd, .REGISTER_ENABLE_RINGS, null, 0)) != .SUCCESS)
        return error.Unexpected;
    const si = try replaceSession(&r.w, old, 0);
    try std.testing.expectEqual(@as(?u32, si), lookup(&r.w, 0, key, &.{}));
    try std.testing.expectEqual(@as(u64, 1), r.stats.udp_sessions_moved.get());

    r.w.armListener(0);
    try std.testing.expectEqual(@as(usize, 4), linux.write(r.client, "next", 4));
    try r.settle();
    var buf: [16]u8 = undefined;
    const got = (try Relay.receiveOne(r.backend2, 1000, &buf)) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("next", buf[0..got]);
    try std.testing.expectEqual(@as(?usize, null), try Relay.receiveOne(r.backend2, 20, &buf));
    try std.testing.expectEqual(@as(?usize, null), try Relay.receiveOne(r.backend, 20, &buf));
    try std.testing.expectEqual(@as(u32, 1), r.w.sessions.live);
    try std.testing.expectEqual(@as(u64, 0), r.stats.stale_gen.get());
    try std.testing.expectEqual(@as(u64, 0), r.stats.stale_free.get());
    try std.testing.expectEqual(@as(u64, 0), r.stats.io_errors.get());
}

// #172. With every buffer held in userspace a new return receive would park
// until a flush (#125). A first assignment may wait for it; a replacement
// is not a usable return path until its receive is armed, so it is
// deferred, and the flow keeps the binding whose receive is armed.
test "a move refused for want of a buffer for its return receive keeps the prior binding" {
    try Relay.inChild(60_000, noBufferDefersMove);
}

fn noBufferDefersMove(r: *Relay) !void {
    try r.twoBackends();
    _ = try r.open();
    const key = try sys.localAddr(r.client);
    const before = try Binding.of(r, key);

    // 65 datagrams for a 64-buffer arena, held as sends stuck behind a slow
    // peer would hold them (as `listenerWaitsForHeadroom`).
    var payload: [16]u8 = undefined;
    for (0..65) |i| {
        const text = try std.fmt.bufPrint(&payload, "datagram {d}", .{i});
        try std.testing.expectEqual(text.len, linux.write(r.client, text.ptr, text.len));
    }
    var cqes: [128]linux.io_uring_cqe = undefined;
    const got = try r.collect(100, &cqes);
    try std.testing.expectEqual(@as(usize, 65), got.len);
    var bids: [64]u16 = undefined;
    for (got[0..64], &bids) |cqe, *bid| {
        bid.* = wrk.bufferOf(cqe).?;
        try std.testing.expect(r.w.br.noteConsumed(bid.*));
        r.w.br.take(bid.*, 0, 0);
    }
    r.w.dispatch(got[64]);
    try std.testing.expectEqual(@as(u32, 0), r.w.br.available());

    const exhausted = r.stats.buf_exhausted.get();
    const fd_free = try lowestFreeFd();
    try std.testing.expectError(error.Deferred, replaceSession(&r.w, before.si, 0));
    try std.testing.expectEqual(before, try Binding.of(r, key));
    try std.testing.expectEqual(fd_free, try lowestFreeFd());
    try std.testing.expectEqual(exhausted + 1, r.stats.buf_exhausted.get());
    try expectMoveRefusedOnly(r, .buffers);
    try std.testing.expectEqual(@as(u64, 1), r.stats.udp_moves_deferred.get());
    try std.testing.expectEqual(@as(u32, 1), r.w.sessions.live);

    // A send returns one buffer during dispatch, before publishBuffers
    // gives the parked listener its turn. A new receive would still queue
    // behind it (#183), so the flow must keep its armed return path.
    r.w.br.release(bids[0]);
    try std.testing.expectEqual(@as(u32, 1), r.w.br.available());
    try std.testing.expectEqual(rearm.State.short_of_buffers, r.w.listeners[0].arm.state);
    try std.testing.expectError(error.Deferred, replaceSession(&r.w, before.si, 0));
    try std.testing.expectEqual(before, try Binding.of(r, key));
    try std.testing.expect(r.w.sessions.at(before.si).arm.inFlight());
    try std.testing.expectEqual(fd_free, try lowestFreeFd());
    try std.testing.expectEqual(exhausted + 2, r.stats.buf_exhausted.get());
    try std.testing.expectEqual(@as(u64, 2), r.stats.udp_moves_refused.get(.buffers));
    try std.testing.expectEqual(@as(u64, 2), r.stats.udp_moves_deferred.get());
    try std.testing.expectEqual(@as(u64, 0), r.stats.udp_sessions_moved.get());

    for (bids[1..]) |bid| r.w.br.release(bid);
    r.w.publishBuffers();
    try std.testing.expect(r.w.listeners[0].arm.inFlight());
    const si = try replaceSession(&r.w, before.si, 0);
    try std.testing.expect(r.w.sessions.at(si).arm.inFlight());
    try std.testing.expectEqual(@as(?u32, si), lookup(&r.w, 0, key, &.{}));
    try std.testing.expectEqual(@as(u64, 1), r.stats.udp_sessions_moved.get());
    try std.testing.expectEqual(@as(u64, 3), r.stats.udp_moves_attempted.get());
}

// #180. When a backend goes away, the kernel reports the ICMP port
// unreachable to whichever operation on the flow's connected socket asks
// first. On the wire the armed return receive nearly always does (direction
// down, reason refused) and the flow ends. A send can be the one told
// instead: udp(7) lists ECONNREFUSED for a send after a previous datagram
// drew a port unreachable. That cannot be forced from outside, so here the
// send's own completion carries it, in place of the send it names. The send
// fails alone (direction up, reason socket): the flow keeps its binding and
// its receive, and the client's next datagram leaves from the same source.
test "a send refused by the backend fails that datagram alone, and the flow keeps its binding" {
    try Relay.inChild(60_000, sendRefusedKeepsBinding);
}

fn sendRefusedKeepsBinding(r: *Relay) !void {
    const first = try r.open();
    const key = try sys.localAddr(r.client);
    const before = try Binding.of(r, key);
    const up = r.stats.udp(.up);
    const down = r.stats.udp(.down);

    // The listener's completion for the datagram, dispatched alone: the send
    // it queues is still in the submission queue. It never reaches the
    // kernel; the completion below stands for it.
    try std.testing.expectEqual(@as(usize, 7), linux.write(r.client, "refused", 7));
    var cqes: [4]linux.io_uring_cqe = undefined;
    const got = try r.collect(50, &cqes);
    try std.testing.expectEqual(@as(usize, 1), got.len);
    r.w.dispatch(got[0]);
    const sq = &r.w.ring.sq;
    var send: ?u64 = null;
    var pos = sq.sqe_head;
    while (pos != sq.sqe_tail) : (pos +%= 1) {
        const e = &sq.sqes[pos & sq.mask];
        if (UD.unpack(e.user_data).op != .udp_send_up) continue;
        try std.testing.expectEqual(@as(?u64, null), send);
        send = e.user_data;
        e.prep_nop();
        e.user_data = (UD{ .op = .ignore }).pack();
    }
    const ud = send orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(i64, 1), up.pending.get());
    r.w.dispatch(.{ .user_data = ud, .res = -@as(i32, @backingInt(linux.E.CONNREFUSED)), .flags = 0 });

    try std.testing.expectEqual(@as(u64, 1), up.failed.get(.socket));
    try std.testing.expectEqual(@as(u64, 1), failedTotal(up));
    try std.testing.expectEqual(@as(u64, 1), r.stats.io_errors.get());
    try std.testing.expectEqual(@as(i64, 0), up.pending.get());
    for (std.enums.values(metrics.UdpReceiveError)) |each| {
        try std.testing.expectEqual(@as(u64, 0), up.receive_errors.get(each));
        try std.testing.expectEqual(@as(u64, 0), down.receive_errors.get(each));
    }
    try std.testing.expectEqual(@as(u64, 0), failedTotal(down));
    try std.testing.expectEqual(before, try Binding.of(r, key));
    try std.testing.expectEqual(@as(u16, 0), r.w.sessions.at(before.si).inflight);
    try std.testing.expect(r.w.sessions.at(before.si).arm.inFlight());
    try std.testing.expectEqual(@as(u32, 0), r.states[0].consec_fail.load(.monotonic));
    try std.testing.expectEqual(@as(i64, 1), r.stats.udp_sessions_active.get());
    try std.testing.expectEqual(@as(u64, 1), r.stats.udp_sessions_opened.get());

    // The client's next datagram takes the same binding to the backend, from
    // the same source, and the backend's answer comes back.
    try std.testing.expectEqual(@as(usize, 4), linux.write(r.client, "next", 4));
    try r.settle();
    var buf: [16]u8 = undefined;
    const kept = try peerOf(r.backend, &buf);
    try std.testing.expectEqualStrings("next", buf[0..kept.len]);
    try std.testing.expectEqualSlices(u8, std.mem.asBytes(&first.sa)[0..first.len], std.mem.asBytes(&kept.peer.sa)[0..kept.peer.len]);
    try std.testing.expectEqual(@as(?usize, null), try Relay.receiveOne(r.backend, 20, &buf));
    try r.answer(&first, "back");
    try r.settle();
    const back = (try Relay.receiveOne(r.client, 1000, &buf)) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("back", buf[0..back]);
    try std.testing.expectEqual(before, try Binding.of(r, key));
    try std.testing.expectEqual(@as(u64, 1), failedTotal(up));
    try std.testing.expectEqual(@as(u32, 0), r.w.br.held);
}

// ---------------------------------------------------------------------------
// #173: Recovery reservations
// ---------------------------------------------------------------------------

/// Fund the fixture's cell with `min_moves` reservations and acquire them,
/// through the plan's pools and the acquisition a start makes. Two backends.
fn fundRecovery(r: *Relay, min_moves: u32) !*recovery.Pool {
    try r.twoBackends();
    r.cfg.cells[0].protect.recovery = true;
    r.cfg.cells[0].min_moves = min_moves;
    r.shared.recovery = try recovery.plan(r.cfg.arena.allocator(), &r.cfg);
    r.w.recovery.pools = r.shared.recovery.ofWorker(0);
    recovery.acquire(&r.w);
    const p = &r.w.recovery.pools[0];
    try std.testing.expectEqual(min_moves, p.held.load(.monotonic));
    try std.testing.expectEqual(min_moves * recovery.SQ_ENTRIES, r.w.recovery.sq_keep);
    return p;
}

// A replacement in a cell that funds Recovery takes nothing ordinary Data
// needs: with every session slot in use and the process at its descriptor
// limit, which refuse any other replacement (#172), it commits on the slot
// and the socket its reservation holds, and the new backend sees the reserved
// source port. When the old binding retires, its slot refills the reservation
// and a new socket is held; Data never had it in between.
test "a funded replacement commits on its reservation with the table full and no descriptor free, and the old binding's retirement refills it" {
    try Relay.inChild(60_000, fundedMoveTakesNothingFromData);
}

fn fundedMoveTakesNothingFromData(r: *Relay) !void {
    const p = try fundRecovery(r, 1);
    const reserved = p.items[0];
    _ = try r.open(); // round robin: the first backend
    const key = try sys.localAddr(r.client);
    var others: [2]sys.fd_t = undefined;
    for (&others) |*fd| fd.* = try openAnother(r);
    // The reserved slot is no new flow's: of four, the fourth flow has none.
    const extra = try sys.makeUpstreamSocket(sys.Addr.AF_INET, false, .{});
    try sys.connectDatagram(extra, r.listeners[0].local);
    try std.testing.expectEqual(@as(usize, 2), linux.write(extra, "hi", 2));
    try r.settle();
    try std.testing.expectEqual(@as(u64, 1), r.stats.udp_flows_refused.get(.sessions));

    const old = (try Binding.of(r, key)).si;
    var limit: linux.rlimit = undefined;
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.getrlimit(.NOFILE, &limit)));
    const tight: linux.rlimit = .{ .cur = @intCast(try lowestFreeFd()), .max = limit.max };
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.setrlimit(.NOFILE, &tight)));
    const moved = replaceSession(&r.w, old, 0);
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.setrlimit(.NOFILE, &limit)));
    const si = try moved;
    try std.testing.expectEqual(reserved.si, si);
    try std.testing.expectEqual(@as(?u32, si), lookup(&r.w, 0, key, &.{}));
    try std.testing.expectEqual(@as(u16, 1), r.w.sessions.at(si).backend);
    try std.testing.expectEqual(reserved.fds[0], r.w.sessions.at(si).fd_up);
    try std.testing.expectEqual(@as(u64, 1), r.stats.udp_sessions_moved.get());
    try std.testing.expectEqual(@as(u32, 0), p.held.load(.monotonic));
    try std.testing.expectEqual(@as(u32, 1), p.outstanding.load(.monotonic));
    try std.testing.expectEqual(@as(u32, 0), r.w.recovery.sq_keep);

    try r.settle(); // the old binding retires
    try std.testing.expectEqual(@as(u32, 1), p.held.load(.monotonic));
    try std.testing.expectEqual(@as(u32, 0), p.outstanding.load(.monotonic));
    try std.testing.expectEqual(@as(u64, 1), p.granted.load(.monotonic));
    try std.testing.expectEqual(@as(u64, 1), p.returned.load(.monotonic));
    try std.testing.expectEqual(old, p.items[0].si);
    try std.testing.expect(r.w.sessions.at(old).state == .free);
    try std.testing.expectEqual(@as(u32, 4), r.w.sessions.live); // three flows and the held slot
    try std.testing.expectEqual(@as(u32, recovery.SQ_ENTRIES), r.w.recovery.sq_keep);

    // The client's next datagram reaches the new backend from the port the
    // reservation held before the move was asked for.
    try std.testing.expectEqual(@as(usize, 4), linux.write(r.client, "next", 4));
    try r.settle();
    var buf: [16]u8 = undefined;
    const got = try peerOf(r.backend2, &buf);
    try std.testing.expectEqualStrings("next", buf[0..got.len]);
    try std.testing.expectEqual(reserved.ports[0], sys.Addr.fromSockaddr(&got.peer.sa).port);
    try std.testing.expectEqual(@as(u64, 0), r.stats.stale_gen.get());
    try std.testing.expectEqual(@as(u64, 0), r.stats.stale_free.get());
}

// Two flows ask to move before the first replacement's old binding has
// retired, with one reservation: the second is deferred, its binding untouched
// and nothing taken from Data, though a slot, descriptors and ports are free.
// Once the first old binding retires the same request commits.
test "with its one reservation outstanding a second replacement is deferred and keeps its binding, and commits once the first old binding retires" {
    try Relay.inChild(60_000, outstandingReservationDefers);
}

fn outstandingReservationDefers(r: *Relay) !void {
    const p = try fundRecovery(r, 1);
    _ = try r.open(); // the first backend
    const a = try Binding.of(r, try sys.localAddr(r.client));
    _ = try openAnother(r); // the second
    const second = try sys.localAddr(try openAnother(r)); // the first
    const b = try Binding.of(r, second);
    try std.testing.expectEqual(@as(u16, 0), b.backend);

    _ = try replaceSession(&r.w, a.si, 0);
    const fd_free = try lowestFreeFd();
    try std.testing.expectError(error.Deferred, replaceSession(&r.w, b.si, 0));
    try std.testing.expectEqual(b, try Binding.of(r, second));
    try std.testing.expectEqual(fd_free, try lowestFreeFd());
    try expectMoveRefusedOnly(r, .recovery);
    try std.testing.expectEqual(@as(u64, 1), r.stats.udp_moves_deferred.get());

    try r.settle();
    const si = try replaceSession(&r.w, b.si, 0);
    try std.testing.expectEqual(@as(?u32, si), lookup(&r.w, 0, second, &.{}));
    try std.testing.expectEqual(@as(u16, 1), r.w.sessions.at(si).backend);
    try std.testing.expectEqual(@as(u64, 3), r.stats.udp_moves_attempted.get());
    try std.testing.expectEqual(@as(u64, 2), r.stats.udp_sessions_moved.get());
    try r.settle();
    try std.testing.expectEqual(@as(u64, 2), p.returned.load(.monotonic));
    try std.testing.expectEqual(@as(u32, 1), p.held.load(.monotonic));
}

// The ring does not drain. Ordinary work stops short of the entries the
// reservation keeps, so a funded replacement still has room for its receive,
// the old binding's cancel, and the pair that carries the trigger.
test "a funded replacement has the submission entries its reservation keeps while the ring refuses ordinary work" {
    try Relay.inChildWith(60_000, linux.IORING_SETUP_R_DISABLED, keptEntriesCarryTheMove);
}

fn keptEntriesCarryTheMove(r: *Relay) !void {
    _ = try fundRecovery(r, 1);
    const key = try sys.localAddr(r.client);
    const old = try admitSession(&r.w, 0, key, &.{}, null);
    while (r.w.sqe()) |s| {
        s.prep_nop();
        s.user_data = (UD{ .op = .ignore }).pack();
    }
    const entries: u32 = @intCast(r.w.ring.sq.sqes.len);
    try std.testing.expectEqual(entries - recovery.SQ_ENTRIES, r.w.ring.sq_ready());

    const si = try replaceSession(&r.w, old, 0);
    try std.testing.expectEqual(@as(?u32, si), lookup(&r.w, 0, key, &.{}));
    // Receive and cancel are queued; the look and the request fit.
    try std.testing.expectEqual(entries - 2, r.w.ring.sq_ready());

    if (linux.errno(linux.io_uring_register(r.w.ring.fd, .REGISTER_ENABLE_RINGS, null, 0)) != .SUCCESS)
        return error.Unexpected;
    r.w.armListener(0);
    try std.testing.expectEqual(@as(usize, 4), linux.write(r.client, "next", 4));
    try r.settle();
    var buf: [16]u8 = undefined;
    const got = (try Relay.receiveOne(r.backend2, 1000, &buf)) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("next", buf[0..got]);
    try std.testing.expectEqual(@as(?usize, null), try Relay.receiveOne(r.backend, 20, &buf));
    try std.testing.expectEqual(@as(u64, 0), r.stats.stale_gen.get());
    try std.testing.expectEqual(@as(u64, 0), r.stats.io_errors.get());
}

fn socketCookie(fd: sys.fd_t) !u64 {
    var value: u64 = 0;
    var n: linux.socklen_t = @sizeOf(u64);
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.getsockopt(fd, sys.SOL_SOCKET, linux.SO.COOKIE, @ptrCast(&value), &n)));
    return value;
}

/// The one reservation is whole on another socket than `cookie`'s, connected
/// to nobody, and was not granted. A port or a descriptor number proves
/// neither: both are reused at once.
fn expectFreshReservation(p: *const recovery.Pool, cookie: u64) !void {
    try std.testing.expectEqual(@as(u32, 1), p.held.load(.monotonic));
    try std.testing.expectEqual(@as(u64, 0), p.granted.load(.monotonic));
    const fd = p.items[0].fds[0];
    try std.testing.expect(cookie != try socketCookie(fd));
    var ss: posix.sockaddr.storage = undefined;
    var sl: linux.socklen_t = @sizeOf(posix.sockaddr.storage);
    try std.testing.expectEqual(linux.E.NOTCONN, linux.errno(linux.getpeername(fd, @ptrCast(&ss), &sl)));
}

// A replacement refused after it connected its held socket: the flow keeps
// its binding, and that socket is never used again.
test "a funded replacement refused after its connect leaves a whole reservation on a fresh socket" {
    try Relay.inChild(60_000, refusedAfterConnectGetsFreshSocket);
}

fn refusedAfterConnectGetsFreshSocket(r: *Relay) !void {
    const p = try fundRecovery(r, 1);
    const slot = p.items[0].si;
    const cookie = try socketCookie(p.items[0].fds[0]);
    _ = try r.open();
    const key = try sys.localAddr(r.client);
    const before = try Binding.of(r, key);
    // Every backend down: the view fails open and picks one, which the
    // replacement must not commit to.
    r.group.setUp(0, false);
    r.group.setUp(1, false);
    try std.testing.expectError(error.Failed, replaceSession(&r.w, before.si, 0));
    try std.testing.expectEqual(before, try Binding.of(r, key));
    try expectMoveRefusedOnly(r, .no_backend);
    try expectFreshReservation(p, cookie);
    try std.testing.expectEqual(slot, p.items[0].si);
}

test "a held socket whose guard cannot be lifted defers the move, and the next one has a fresh socket" {
    try Relay.inChild(60_000, lockedGuardDefersMove);
}

fn lockedGuardDefersMove(r: *Relay) !void {
    const p = try fundRecovery(r, 1);
    const cookie = try socketCookie(p.items[0].fds[0]);
    _ = try r.open();
    const key = try sys.localAddr(r.client);
    const before = try Binding.of(r, key);
    try sys.setOpt(p.items[0].fds[0], sys.SOL_SOCKET, linux.SO.LOCK_FILTER, 1);
    try std.testing.expectError(error.Deferred, replaceSession(&r.w, before.si, 0));
    try std.testing.expectEqual(before, try Binding.of(r, key));
    try expectMoveRefusedOnly(r, .socket);
    try expectFreshReservation(p, cookie);
    _ = try replaceSession(&r.w, before.si, 0);
    try std.testing.expectEqual(@as(u64, 1), p.granted.load(.monotonic));
}

// The port-search rest (#171). A held socket has its port, so a funded
// replacement commits while new flows are refused for the rest. Recovery's
// own searches rest on their own account: during it a retired binding's slot
// comes back but no socket is asked for, which is no refusal, and the tick
// after the rest makes the reservation whole.
test "a funded replacement commits during the port-search rest, and Recovery rests from its own searches" {
    try Relay.inChild(60_000, movesDuringPortRest);
}

fn movesDuringPortRest(r: *Relay) !void {
    const p = try fundRecovery(r, 1);
    _ = try r.open();
    const before = try Binding.of(r, try sys.localAddr(r.client));
    // As if the kernel had just looked for 8 ms and found none: 64 ms of rest.
    const now = sys.nowNs();
    for ([_]*@TypeOf(r.w.port_searches[0]){ &r.w.port_searches[0], &r.w.recovery.searches[0] }) |s|
        s.asked(now, now + 8 * std.time.ns_per_ms, false);
    _ = try replaceSession(&r.w, before.si, 0);
    try std.testing.expect(!r.w.port_searches[0].mayAsk(sys.nowNs()));

    try r.settle(); // 100 ms, at the start of which the old binding retires
    try std.testing.expectEqual(@as(u64, 1), p.returned.load(.monotonic));
    try std.testing.expectEqual(before.si, p.items[0].si);
    try std.testing.expectEqual(@as(u32, 0), p.held.load(.monotonic));
    try std.testing.expectEqual(recovery.Shortage.source_port, p.unavailableReason());
    for (&p.refused) |*n| try std.testing.expectEqual(@as(u64, 0), n.load(.monotonic));
    recovery.retry(&r.w);
    try std.testing.expectEqual(@as(u32, 1), p.held.load(.monotonic));
    try std.testing.expectEqual(recovery.Shortage.none, p.unavailableReason());
}

// #187. The first port the kernel offers is too young, and its socket keeps the
// last descriptor while it rests: what the flow is short of is a descriptor.
test "a flow whose second try for a source port finds no descriptor is refused for that" {
    try Relay.inChild(60_000, secondTryWithoutDescriptor);
}

fn secondTryWithoutDescriptor(r: *Relay) !void {
    const table = try std.heap.page_allocator.create(reuse.Table);
    @memset(std.mem.asBytes(table), 0);
    // Every port in use by a run that is gone.
    for (&table.ports[0]) |*p| p.store(std.math.maxInt(u64), .monotonic);
    r.shared.ports = .{ .after_ms = 60_000, .table = table };
    try r.w.ports.init(&r.shared.ports);
    var limit: linux.rlimit = undefined;
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.getrlimit(.NOFILE, &limit)));
    const tight: linux.rlimit = .{ .cur = @intCast(try lowestFreeFd() + 1), .max = limit.max };
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.setrlimit(.NOFILE, &tight)));
    const got = admitSession(&r.w, 0, try sys.localAddr(r.client), &.{}, null);
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.setrlimit(.NOFILE, &limit)));
    try std.testing.expectError(error.Deferred, got);
    try std.testing.expectEqual(@as(u32, 1), r.w.ports.count());
    try std.testing.expectEqual(@as(u64, 0), r.stats.udp_flows_refused.get(.reuse_distance));
    try std.testing.expectEqual(@as(u64, 1), r.stats.udp_flows_refused.get(.descriptors));
    try std.testing.expectEqual(@as(u32, 0), r.w.sessions.live);
}

// #171. A guess is no search: however long its bind takes, no rest is charged
// for it. Neither where the kernel then has no port, nor where the one it gives
// is too young and the next try finds no descriptor.
test "a guess held up in its bind is charged to no search when the kernel then has no port" {
    try Relay.inChild(60_000, heldUpGuessThenNoPort);
}

test "a guess held up in its bind is charged to no search when the next try finds no descriptor" {
    try Relay.inChild(60_000, heldUpGuessThenNoDescriptor);
}

/// Half of what a search can be charged at most. The hold-up, charged, would
/// come to all of it every time. A busy host can hold the real search up as
/// well, but not five times in a row.
const half_cap = port_search.CAP_NS / 2;

/// A trapped `bind`: it takes 20 ms and does nothing. The result that the trap
/// leaves is no error, so the port seems had.
fn heldUp(_: linux.SIG, _: *const linux.siginfo_t, _: ?*anyopaque) callconv(.c) void {
    sys.sleepMs(20);
}

/// From now on seccomp answers `action` to `call` on this thread.
fn intercept(call: linux.SYS, action: u32) !void {
    const filter = [_]sys.SockFilter{
        .{ .code = 0x20, .jt = 0, .jf = 0, .k = @offsetOf(linux.SECCOMP.data, "nr") },
        .{ .code = 0x15, .jt = 0, .jf = 1, .k = @intCast(@backingInt(call)) },
        .{ .code = 0x06, .jt = 0, .jf = 0, .k = action },
        .{ .code = 0x06, .jt = 0, .jf = 0, .k = linux.SECCOMP.RET.ALLOW },
    };
    const program = sys.SockFprog{ .len = filter.len, .filter = &filter };
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.prctl(@backingInt(linux.PR.SET_NO_NEW_PRIVS), 1, 0, 0, 0)));
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.seccomp(linux.SECCOMP.SET_MODE_FILTER, 0, &program)));
}

/// Every bind is held up from now on, and only the port returned is guessed.
fn holdGuessesUp(r: *Relay) !u16 {
    const trap = linux.Sigaction{ .handler = .{ .sigaction = heldUp }, .mask = linux.sigemptyset(), .flags = linux.SA.SIGINFO };
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.sigaction(.SYS, &trap, null)));
    try intercept(.bind, linux.SECCOMP.RET.TRAP);
    r.shared.automatic_ports = .{ .range = .{ .lo = 20_000, .hi = 20_000 } };
    return 20_000;
}

fn heldUpGuessThenNoPort(r: *Relay) !void {
    const guess = try holdGuessesUp(r);
    try intercept(.connect, linux.SECCOMP.RET.ERRNO | @as(u32, @backingInt(linux.E.AGAIN)));
    const key = try sys.localAddr(r.client);
    const searches = &r.w.port_searches[0];
    for (1..6) |tries| {
        searches.* = .{};
        r.w.port_neighbours[0] = .{ .port = guess, .left = 1 };
        const got = admitSession(&r.w, 0, key, &.{}, null);
        const ended = sys.nowNs();
        try std.testing.expectError(error.Deferred, got);
        try std.testing.expectEqual(@as(u64, tries), r.stats.udp_flows_refused.get(.source));
        try std.testing.expectEqual(@as(u16, 0), r.w.port_neighbours[0].port); // it was tried
        if (searches.ask_at < ended + half_cap * port_search.REST_REFUSED) return;
    }
    return error.TestUnexpectedResult;
}

fn heldUpGuessThenNoDescriptor(r: *Relay) !void {
    const guess = try holdGuessesUp(r);
    const table = try std.heap.page_allocator.create(reuse.Table);
    @memset(std.mem.asBytes(table), 0);
    // Every port but the guess's in use by a run that is gone.
    for (&table.ports[0], 0..) |*p, n| {
        if (n != guess) p.store(std.math.maxInt(u64), .monotonic);
    }
    r.shared.ports = .{ .after_ms = 60_000, .table = table };
    try r.w.ports.init(&r.shared.ports);
    const key = try sys.localAddr(r.client);
    const searches = &r.w.port_searches[0];
    var limit: linux.rlimit = undefined;
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.getrlimit(.NOFILE, &limit)));
    for (1..6) |tries| {
        // Ports are short, so a search that finds one is rested for as well.
        searches.* = .{ .short_until = std.math.maxInt(u64) };
        r.w.port_neighbours[0] = .{ .port = guess, .left = 1 };
        // For the first socket, which then rests.
        const tight: linux.rlimit = .{ .cur = @intCast(try lowestFreeFd() + 1), .max = limit.max };
        try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.setrlimit(.NOFILE, &tight)));
        const got = admitSession(&r.w, 0, key, &.{}, null);
        const ended = sys.nowNs();
        try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.setrlimit(.NOFILE, &limit)));
        try std.testing.expectError(error.Deferred, got);
        try std.testing.expectEqual(@as(u64, tries), r.stats.udp_flows_refused.get(.descriptors));
        try std.testing.expectEqual(@as(u16, 0), r.w.port_neighbours[0].port); // it was tried
        if (searches.ask_at < ended + half_cap * port_search.REST_FOUND) return;
    }
    return error.TestUnexpectedResult;
}

// #187 meets #173. The worker's share of resting ports is full, of Data's
// making. A reservation's port was taken before that and is paid for: a funded
// move goes, and what it relays is delivered; an unfunded one is refused.
test "resting ports that fill the worker's share defer an unfunded move, and not a funded one" {
    try Relay.inChild(60_000, fundedMovePassesFullShare);
}

fn fundedMovePassesFullShare(r: *Relay) !void {
    r.shared.ports = .{ .after_ms = 60_000, .limit = 1 };
    try r.w.ports.init(&r.shared.ports);
    const p = try fundRecovery(r, 1);
    _ = try r.open();
    const before = try Binding.of(r, try sys.localAddr(r.client));
    const ended = try sys.makeDatagramUpstream(sys.Addr.AF_INET, .{});
    try sys.connectDatagram(ended, r.servers[0].addr);
    try std.testing.expect(r.w.ports.keep(ended, reuse.Ports.none, r.w.now, r.w.now));

    const pools = r.w.recovery.pools;
    r.w.recovery.pools = &.{};
    try std.testing.expectError(error.Deferred, replaceSession(&r.w, before.si, 0));
    try std.testing.expectEqual(@as(u64, 1), r.stats.udp_moves_refused.get(.reuse_distance));
    r.w.recovery.pools = pools;

    // While it is unknown which ports an earlier run used, a reservation's is
    // no better known than another, and the reservation stays as it is.
    r.shared.ports.opens_at_ms = r.w.now + 1;
    try std.testing.expectError(error.Deferred, replaceSession(&r.w, before.si, 0));
    try std.testing.expectEqual(@as(u64, 2), r.stats.udp_moves_refused.get(.reuse_distance));
    try std.testing.expectEqual(@as(u32, 1), p.held.load(.monotonic));
    r.shared.ports.opens_at_ms = 0;

    _ = try replaceSession(&r.w, before.si, 0);
    try std.testing.expectEqual(@as(u64, 1), p.granted.load(.monotonic));
    try std.testing.expectEqual(@as(usize, 4), linux.write(r.client, "next", 4));
    try r.settle();
    var buf: [16]u8 = undefined;
    const got = (try Relay.receiveOne(r.backend2, 1000, &buf)) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("next", buf[0..got]);
}

// A stop with one reservation held and one outstanding. Neither holds the
// drain: the held slot and socket are given back with the listener, and the
// binding the replacement retired frees like any other.
test "a drain returns held reservations at once, and the binding a replacement retired refills none" {
    try Relay.inChild(60_000, drainReturnsReservations);
}

fn drainReturnsReservations(r: *Relay) !void {
    const p = try fundRecovery(r, 2);
    _ = try r.open();
    _ = try replaceSession(&r.w, (try Binding.of(r, try sys.localAddr(r.client))).si, 0);
    try std.testing.expectEqual(@as(u32, 1), p.held.load(.monotonic));
    try std.testing.expectEqual(@as(u32, 1), p.outstanding.load(.monotonic));
    try std.testing.expectEqual(@as(u32, 10_000), r.cfg.drain_timeout_ms);
    r.stop.store(true, .release);
    const began = sys.nowMs();
    try std.testing.expectEqual(Worker.RunEnd.drained, r.w.run());
    try std.testing.expect(sys.nowMs() - began < 2_000);
    try std.testing.expectEqual(@as(u32, 0), r.w.sessions.live);
    try std.testing.expectEqual(@as(u32, 0), p.held.load(.monotonic));
    try std.testing.expectEqual(@as(u32, 0), p.outstanding.load(.monotonic));
    try std.testing.expectEqual(@as(u64, 1), p.returned.load(.monotonic));
    try std.testing.expectEqual(@as(u64, 0), recovery.slotsHeld(r.w.recovery.pools));
    try std.testing.expectEqual(@as(u64, 0), recovery.portsHeld(r.w.recovery.pools));
}

// The stop, with everything in its way at once: a reply in the ring that the
// kernel stops short of at each submit, so the listener's descriptor has to
// wait (ADR-0006); a port at rest (#187); and a reservation that waits for
// that port (#173). None of them holds the drain, and the port is nobody's
// until the process has gone.
test "a stop ends at once with a reply still queued, a port at rest and a reservation waiting for it" {
    try Relay.inChild(60_000, stopWithPortAtRest);
}

fn stopWithPortAtRest(r: *Relay) !void {
    const w = &r.w;
    r.shared.ports = .{ .after_ms = 60_000 };
    try w.ports.init(&r.shared.ports);
    const p = try fundRecovery(r, 2);
    const left = sys.Addr.fromSockaddr(&(try r.open()).sa).port;
    const key = try sys.localAddr(r.client);
    _ = try replaceSession(w, (try Binding.of(r, key)).si, 0);
    try r.settle(); // the old binding retires; its port rests, and is waited for
    try std.testing.expectEqual(@as(u32, 1), w.ports.count());
    try std.testing.expectEqual(@as(u32, 1), w.recovery.owed);
    try std.testing.expectEqual(@as(u32, 1), p.held.load(.monotonic));

    try std.testing.expectEqual(@as(usize, 4), linux.write(r.client, "next", 4));
    try r.settle();
    var buf: [16]u8 = undefined;
    const next = try peerOf(r.backend2, &buf);
    const moved = sys.Addr.fromSockaddr(&next.peer.sa).port;
    try std.testing.expectEqual(@as(usize, 4), linux.sendto(r.backend2, "back", 4, 0, @ptrCast(&next.peer.sa), next.peer.len));
    var cqes: [4]linux.io_uring_cqe = undefined;
    const got = try r.collect(50, &cqes);
    try std.testing.expectEqual(@as(usize, 1), got.len);
    // The kernel takes entries up to the first it cannot start: one of these
    // a submit, and the reply behind them.
    for (0..4) |_| {
        const bad = w.sqe().?;
        bad.prep_nop();
        bad.opcode = @fromBackingInt(255);
        bad.user_data = (UD{ .op = .ignore }).pack();
    }
    w.dispatch(got[0]);
    try std.testing.expectEqual(@as(u32, 5), w.ring.sq_ready());

    r.stop.store(true, .release);
    const began = sys.nowMs();
    try std.testing.expectEqual(Worker.RunEnd.drained, w.run());
    try std.testing.expect(sys.nowMs() - began < 2_000);
    try std.testing.expectEqual(@as(sys.fd_t, -1), r.listeners[0].fd);
    // The reply met the shutdown, not another socket under the same number.
    try std.testing.expectEqual(@as(?usize, null), try Relay.receiveOne(r.client, 20, &buf));
    try std.testing.expectEqual(@as(i64, 0), r.stats.udp(.down).pending.get());
    try std.testing.expectEqual(@as(u32, 0), w.sessions.live);
    try std.testing.expectEqual(@as(u32, 0), w.recovery.owed);
    try std.testing.expectEqual(@as(u32, 0), p.outstanding.load(.monotonic));
    try std.testing.expectEqual(@as(u64, 0), recovery.portsHeld(w.recovery.pools));
    try std.testing.expectEqual(@as(u32, 0), w.br.held);
    // Both generations' ports rest on; the next run is told since when.
    try std.testing.expectEqual(@as(u32, 2), w.ports.count());
    for ([_]u16{ left, moved }) |port| {
        const other = try sys.makeDatagramUpstream(sys.Addr.AF_INET, .{});
        defer sys.closeFd(other);
        try std.testing.expectError(error.Sys, sys.bind(other, .{ .family = sys.Addr.AF_INET, .port = port }));
    }
}
