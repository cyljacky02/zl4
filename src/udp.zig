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
//! and name it on every reply: pktinfo.zig, ADR-0029.

const std = @import("std");
const sys = @import("sys.zig");
const config = @import("config.zig");
const pool = @import("pool.zig");
const bufring = @import("bufring.zig");
const rearm = @import("rearm.zig");
const upstream = @import("upstream.zig");
const metrics = @import("metrics.zig");
const pktinfo = @import("pktinfo.zig");
const wrk = @import("worker.zig");

const linux = sys.linux;
const posix = sys.posix;
const Worker = wrk.Worker;
const UD = wrk.UD;
const NIL = pool.NIL;
const NILB = bufring.NIL;

/// Datagrams in flight towards one peer before we start shedding. UDP has no
/// flow control, so the only honest response to a backlog is to drop.
const MAX_INFLIGHT: u16 = 64;

const MSG_TRUNC: u32 = linux.MSG.TRUNC;
const RECVMSG_HDR = @sizeOf(linux.io_uring_recvmsg_out);
const NAME_RESERVED = @sizeOf(posix.sockaddr.in6);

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
inline fn dropOversized(w: *Worker, bid: u16) void {
    w.stats.udp_oversized.inc();
    w.stats.udp_dropped.inc();
    dropBuffer(w, bid);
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
    /// The ring refused a submission for this session; the next tick asks
    /// again for what its state still asks for (`retry`).
    refused: bool = false,
    /// The return receive; rearm.zig says when it is due.
    arm: rearm.Arm = .{},

    fd_up: sys.fd_t = -1,
    last_ms: u64 = 0,

    /// Flow key: the client's address, and with it `from`.
    key: sys.Addr = .{},
    /// Same address in kernel form: the destination of every reply, and it
    /// must stay put for as long as a send references it.
    sa: [28]u8 align(8) = @splat(0),
    sa_len: u32 = 0,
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
        .udp_send_up, .udp_send_cli => onSendDone(w, si, ud.aux, cqe),
        // A close changes no state: its completion only ends its reference.
        .udp_close => {},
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
        if (cqe.res < 0) switch (cqe.err()) {
            .NOBUFS, .CANCELED, .INTR => {},
            else => w.stats.io_errors.inc(),
        };
        return;
    }

    const total: u32 = @intCast(cqe.res);
    const bid = wrk.bufferOf(cqe) orelse {
        w.stats.io_errors.inc();
        return;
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
    if (total < payload_off) {
        w.stats.udp_dropped.inc();
        dropBuffer(w, bid);
        return;
    }

    // A buffer starts at a multiple of `buffer_size`, which need not be a
    // multiple of four: read the header where it lies. An aligned cast
    // panicked a Debug build on the second datagram at `buffer_size 4097`.
    const out: *align(1) const linux.io_uring_recvmsg_out = @ptrCast(buf.ptr);
    // The kernel's verdict for this direction: recvmsg reports a datagram
    // longer than the room left after the header and the address.
    if ((out.flags & MSG_TRUNC) != 0) {
        dropOversized(w, bid);
        return;
    }
    if (out.namelen == 0 or out.namelen > NAME_RESERVED) {
        w.stats.udp_dropped.inc();
        dropBuffer(w, bid);
        return;
    }

    const key = sys.Addr.fromRaw(buf.ptr + RECVMSG_HDR, out.namelen);
    if (key.family == 0) {
        w.stats.udp_dropped.inc();
        dropBuffer(w, bid);
        return;
    }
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
            w.stats.udp_dropped.inc();
            dropBuffer(w, bid);
            return;
        };
    }
    const len = total - payload_off;

    const si = lookup(w, lid, key, &from) orelse openSession(w, lid, key, &from) orelse {
        w.stats.udp_dropped.inc();
        dropBuffer(w, bid);
        return;
    };

    const s = w.sessions.at(si);
    if (s.inflight >= MAX_INFLIGHT) {
        w.stats.udp_dropped.inc();
        dropBuffer(w, bid);
        return;
    }

    var op: linux.io_uring_sqe = undefined;
    op.prep_send(s.fd_up, w.br.data(bid)[payload_off..][0..len], wrk.MSG_NOSIGNAL);
    if (!w.submitFor(s, .{ .op = .udp_send_up, .idx = @intCast(si), .gen = s.gen, .aux = bid }, op)) {
        w.stats.udp_dropped.inc();
        dropBuffer(w, bid);
        return;
    }
    w.br.take(bid, payload_off, len);
    s.inflight += 1;
    s.last_ms = w.now;
    w.stats.udp_packets_up.inc();
    w.stats.bytes_up.add(len);
}

fn openSession(w: *Worker, lid: u16, key: sys.Addr, from: *const pktinfo.Source) ?u32 {
    if (w.draining) return null;
    const si = w.sessions.alloc() orelse {
        w.stats.conns_rejected.inc();
        return null;
    };
    const s = w.sessions.at(si);
    const gen = s.gen;
    s.* = .{};
    s.gen = gen;
    s.lid = lid;
    s.key = key;
    s.sa_len = key.toRaw(&s.sa);
    s.from = from.*;

    const l = &w.listeners[lid];
    const hash_key = if (l.cfg.balance == .hash) key.hashIp() else 0;
    const bi = l.sel.pick(&w.rng, hash_key, upstream.NO_SERVER) orelse {
        w.sessions.free(si);
        return null;
    };
    s.backend = bi;

    const server = l.group.servers[bi];
    const fd = sys.makeUpstreamSocket(server.addr.family, false, .{
        .sndbuf = l.cfg.sndbuf,
        .rcvbuf = l.cfg.rcvbuf,
    }) catch {
        w.sessions.free(si);
        return null;
    };
    // A connected datagram socket gives us source filtering and a plain recv
    // for the return path.
    _ = sys.connectNow(fd, server.addr) catch {
        sys.closeFd(fd);
        w.sessions.free(si);
        w.stats.connect_failed.inc();
        l.group.reportFailure(bi);
        return null;
    };
    s.fd_up = fd;
    s.state = .open;
    s.last_ms = w.now;
    l.group.acquire(bi);
    s.acquired = true;

    hashInsert(w, si);
    armUpstreamRecv(w, si);
    if (l.cfg.idle_timeout_ms > 0)
        w.sess_wheel.push(w.sessions.items, si, l.cfg.idle_timeout_ms);

    w.stats.udp_sessions_opened.inc();
    w.stats.udp_sessions_active.add(1);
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
fn reply(w: *Worker, si: u32, bid: u16, len: u32) void {
    const s = w.sessions.at(si);
    if (s.state != .open or s.inflight >= MAX_INFLIGHT) {
        w.stats.udp_dropped.inc();
        if (bid != NILB) dropBuffer(w, bid);
        return;
    }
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
        op.prep_send(fd, payload, wrk.MSG_NOSIGNAL);
        op.off = @intFromPtr(&s.sa);
        op.splice_fd_in = @intCast(s.sa_len);
        break :sent w.submitFor(s, ud, op);
    };
    if (!queued) {
        w.stats.udp_dropped.inc();
        if (bid != NILB) dropBuffer(w, bid);
        return;
    }
    if (bid != NILB) w.br.take(bid, 0, len);
    s.inflight += 1;
    s.last_ms = w.now;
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
        e.prep_sendmsg(r.fd, &m.msg, wrk.MSG_NOSIGNAL);
        return r.ud;
    }
};

fn onUpstreamRecv(w: *Worker, si: u32, cqe: linux.io_uring_cqe) void {
    const s = w.sessions.at(si);
    const more = wrk.hasMore(cqe);
    if (!more) s.arm.ended();

    if (cqe.res > 0) {
        const bid = wrk.bufferOf(cqe) orelse {
            w.stats.io_errors.inc();
            closeSession(w, si);
            return;
        };
        // This receive never sets the bundle flag, so exactly one buffer,
        // whatever length it reports.
        if (!w.br.noteConsumed(bid)) w.stats.bundle_desync.inc();
        // The datagram's real length (`armUpstreamRecv`): above the
        // buffer's size, the buffer holds only its prefix.
        const len: u32 = @intCast(cqe.res);
        if (len > replyRoom(w.br.bsize)) dropOversized(w, bid) else reply(w, si, bid, len);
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
        reply(w, si, NILB, 0);
    } else {
        switch (cqe.err()) {
            // An ENOBUFS ends the receive like any other end: the re-arm
            // below parks it if userspace holds every buffer (rearm.zig).
            .NOBUFS, .CANCELED, .INTR => {},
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

fn onSendDone(w: *Worker, si: u32, bid: u16, cqe: linux.io_uring_cqe) void {
    const s = w.sessions.at(si);
    // An empty reply was sent without one (`reply`).
    if (bid != NILB) w.br.release(bid);
    if (s.inflight > 0) s.inflight -= 1;
    if (cqe.res < 0) {
        switch (cqe.err()) {
            .CANCELED => {},
            // A datagram lost to a signal is a shed datagram like any
            // other: UDP's honest answer is to count it, not retry (#30).
            .INTR => w.stats.udp_dropped.inc(),
            else => w.stats.io_errors.inc(),
        }
    }
}

// ---------------------------------------------------------------------------
// teardown
// ---------------------------------------------------------------------------

pub fn closeSession(w: *Worker, si: u32) void {
    const s = w.sessions.at(si);
    if (s.state != .open) return;
    s.state = .closing;
    // Unlink a parked receive now; an in-flight one stays retired_armed
    // until its final CQE, so teardown can retry a refused cancellation.
    _ = w.parked.retire(w, Worker.sessionArm(si));
    hashRemove(w, si);
    w.sess_wheel.remove(w.sessions.items, si);
    w.stats.udp_sessions_active.add(-1);
    teardown(w, si);
    maybeFree(w, si);
}

/// Ask the ring for what closing still owes: the return receive's cancel
/// and the upstream socket's close. What the ring refuses marks the session,
/// and the next tick asks again (`retry`): only that cancel ends the
/// receive, which holds the socket open whatever happens to its descriptor.
fn teardown(w: *Worker, si: u32) void {
    const s = w.sessions.at(si);
    if (s.arm.inFlight()) w.cancelFor(s, recvUd(si, s.gen));
    if (s.fd_up >= 0 and w.closeFor(s, s.fd_up, .{ .op = .udp_close, .idx = @intCast(si), .gen = s.gen }))
        s.fd_up = -1;
}

fn maybeFree(w: *Worker, si: u32) void {
    const s = w.sessions.at(si);
    if (s.state != .closing or s.refs != 0) return;
    // A socket whose close the ring refused is still this session's: the
    // next tick closes it (`teardown`), and that close's completion frees.
    if (s.fd_up >= 0) return;
    if (s.acquired) {
        w.listeners[s.lid].group.release(s.backend);
        s.acquired = false;
    }
    w.sess_wheel.remove(w.sessions.items, si);
    s.state = .free;
    w.sessions.free(si);
}

/// Ask again for what the ring refused this session (`Worker.submitFor`),
/// from what its state still asks for. The tick after a refusal calls this.
/// A repeated cancel may complete ENOENT once its target has already ended.
pub fn retry(w: *Worker, si: u32) void {
    switch (w.sessions.at(si).state) {
        .free => {},
        .open => armUpstreamRecv(w, si),
        .closing => teardown(w, si),
    }
}

pub fn onTimeout(w: *Worker, si: u32) void {
    const s = w.sessions.at(si);
    if (s.state != .open) return;
    const lc = w.listeners[s.lid].cfg;
    if (lc.idle_timeout_ms == 0) return;
    const idle = w.now -| s.last_ms;
    if (idle >= lc.idle_timeout_ms) {
        w.stats.timeouts.inc();
        closeSession(w, si);
    } else {
        // A return receive a full submission queue left unarmed is armed
        // again here; one parked for buffers waits for their flush.
        armUpstreamRecv(w, si);
        w.sess_wheel.push(w.sessions.items, si, lc.idle_timeout_ms - idle);
    }
}

// ---------------------------------------------------------------------------
// tests
// ---------------------------------------------------------------------------

// 112 bytes until a wildcard listener's sessions had to say where their
// replies come from: 36 of these are `Session.from`, and every slot pays for
// them, whatever its listener.
test "session record stays compact" {
    try std.testing.expect(@sizeOf(Session) <= 144);
    try std.testing.expectEqual(@as(usize, 72), @sizeOf(ReplyMsg));
}

test "recvmsg layout matches the kernel ABI" {
    try std.testing.expectEqual(@as(usize, 16), RECVMSG_HDR);
    try std.testing.expectEqual(@as(usize, 28), NAME_RESERVED);
}

/// One worker relaying UDP between real loopback sockets: a client, the
/// worker's listener, and a backend the test answers for, over a 64-buffer
/// arena. Nothing runs the loop: `run` turns it for a bounded time as
/// `Worker.run` would, and a test can also take completions as they come and
/// dispatch them itself. Laid out in place, because the worker points into it.
///
/// The listener's socket and its receive template are made by the calls a
/// running worker makes (`sys.makeListener`, `Listener.initReceive`), so a
/// wildcard listener here asks the kernel what a real one asks.
const Relay = struct {
    cfg: config.Config,
    lc: config.Listener,
    servers: [1]config.Server,
    states: [1]upstream.ServerState,
    group: upstream.Group,
    stop: std.atomic.Value(bool),
    shared: wrk.Shared,
    stats: metrics.Stats,
    listeners: [1]wrk.Listener,
    buckets: [16]u32,
    reply_msgs: [ring_entries]ReplyMsg,
    w: Worker,
    client: sys.fd_t,
    backend: sys.fd_t,
    /// Where the client sends: `Where.to`, at the listener's port.
    to: sys.Addr,

    const timer_ud: u64 = 0x7E57_0000_0000_0001;
    const ring_entries = 128;

    /// The address the listener binds, and the one the client connects to.
    /// On loopback every 127.x.y.z is the host's, and the route back to a
    /// client there selects 127.0.0.1: a client that connects to 127.0.0.2
    /// gets a wildcard listener's replies only if they are sent from
    /// 127.0.0.2.
    const Where = struct {
        listen: []const u8 = "127.0.0.1:0",
        to: []const u8 = "127.0.0.1:0",
        /// Submission entries. Eight make every few replies wrap the queue.
        ring: u16 = ring_entries,

        const any4: Where = .{ .listen = "0.0.0.0:0", .to = "127.0.0.2:0" };
        /// An IPv6 wildcard socket takes IPv4 too.
        const any6_from_v4: Where = .{ .listen = "[::]:0", .to = "127.0.0.2:0" };
        const any6: Where = .{ .listen = "[::]:0", .to = "[::1]:0" };
        /// 0.0.0.0 as an IPv6 socket spells it.
        const mapped_any4: Where = .{ .listen = "[::ffff:0.0.0.0]:0", .to = "127.0.0.2:0" };
    };

    fn init(self: *Relay, idle_timeout_ms: u32, where: Where) !void {
        if (@import("builtin").target.os.tag != .linux) return error.SkipZigTest;
        const loopback = sys.Addr.parse("127.0.0.1:0") catch unreachable;
        const bind = try sys.Addr.parse(where.listen);
        const listen_fd = try sys.makeListener(bind, .{ .stream = false, .reuseport = false, .reach = .of(.udp, bind) });
        errdefer sys.closeFd(listen_fd);
        const backend = try sys.makeListener(loopback, .{ .stream = false, .reuseport = false });
        errdefer sys.closeFd(backend);
        const local = try sys.localAddr(listen_fd);
        var to = try sys.Addr.parse(where.to);
        to.port = local.port;
        const client = try sys.makeUpstreamSocket(to.family, false, .{});
        errdefer sys.closeFd(client);
        // A machine with IPv6 switched off has no ::1 to connect to.
        _ = sys.connectNow(client, to) catch |e| return if (to.isV4()) e else error.SkipZigTest;

        self.* = .{
            .cfg = .{ .arena = std.heap.ArenaAllocator.init(std.testing.allocator) },
            .lc = .{ .proto = .udp, .addr = local, .idle_timeout_ms = idle_timeout_ms },
            .servers = .{.{ .addr = try sys.localAddr(backend) }},
            .states = .{.{}},
            .group = undefined,
            .stop = .init(false),
            .shared = undefined,
            .stats = .{},
            .listeners = undefined,
            .buckets = @splat(NIL),
            .reply_msgs = undefined,
            .w = undefined,
            .client = client,
            .backend = backend,
            .to = to,
        };
        self.lc.servers = &self.servers;
        self.group = .{ .servers = &self.servers, .state = &self.states, .balance = .p2c, .health = .{} };
        self.shared = .{
            .cfg = &self.cfg,
            .groups = (&self.group)[0..1],
            .backend_sa = &.{},
            .backend_salen = &.{},
            .connect_ts = &.{},
            .stop = &self.stop,
            .stats = (&self.stats)[0..1],
        };
        self.listeners[0] = .{ .cfg = &self.lc, .group = &self.group, .fd = listen_fd, .local = local };
        const l = &self.listeners[0];
        l.initReceive();
        try l.sel.init(&self.group);
        errdefer l.sel.deinit();

        self.w = .{ .id = 0, .cpu = 0, .shared = &self.shared, .stats = &self.stats, .listeners = &self.listeners, .has_udp = true };
        self.w.ring = linux.IoUring.init(where.ring, 0) catch return error.SkipZigTest;
        errdefer self.w.ring.deinit();
        self.w.br.init(self.w.ring.fd, 1, 64, 4096) catch return error.SkipZigTest;
        errdefer self.w.br.deinit();
        try self.w.sessions.init(4);
        errdefer self.w.sessions.deinit();
        try self.w.sess_wheel.init(64, self.cfg.tick_ms, sys.nowMs());
        self.w.buckets = &self.buckets;
        self.w.bucket_mask = self.buckets.len - 1;
        self.w.reply_msgs = self.reply_msgs[0..where.ring];
        self.w.rng = pool.Rng.init(1);
        self.w.now = sys.nowMs();
    }

    /// Run a real-ring scenario in a bounded child. It deliberately keeps the
    /// fixture, descriptors and mappings until process exit: a timer bounds
    /// observation, not the lifetime of the multishot I/O still in flight.
    /// Even a failed assertion must not unmap backing the kernel may access.
    fn inChild(idle_timeout_ms: u32, comptime scenario: fn (*Relay) anyerror!void) !void {
        return inChildOn(.{}, idle_timeout_ms, scenario);
    }

    /// `inChild`, with the listener and the client at the addresses of `where`.
    fn inChildOn(where: Where, idle_timeout_ms: u32, comptime scenario: fn (*Relay) anyerror!void) !void {
        if (@import("builtin").target.os.tag != .linux) return error.SkipZigTest;
        const pid = linux.fork();
        try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(pid));
        if (pid == 0) {
            const result = runScenario(where, idle_timeout_ms, scenario);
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

    fn runScenario(where: Where, idle_timeout_ms: u32, comptime scenario: fn (*Relay) anyerror!void) !void {
        // Not stack storage: it must survive the scenario returning, including
        // error unwinding, until inChild exits the process. The parent never
        // owns or releases this child-local fixture.
        const r = try std.heap.page_allocator.create(Relay);
        try r.init(idle_timeout_ms, where);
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
    fn run(self: *Relay, ms: u32) !u64 {
        var ts: linux.kernel_timespec = undefined;
        try self.timer(&ts, ms);
        var dispatched: u64 = 0;
        while (true) {
            _ = try self.w.ring.submit_and_wait(1);
            self.w.now = sys.nowMs();
            var batch: [256]linux.io_uring_cqe = undefined;
            const got = try self.w.ring.copy_cqes(&batch, 0);
            var done = false;
            for (batch[0..got]) |cqe| {
                if (cqe.user_data == timer_ud) {
                    done = true;
                    continue;
                }
                self.w.dispatch(cqe);
                dispatched += 1;
            }
            self.w.publishBuffers();
            if (done) return dispatched;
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

    /// Turn the loop until what was received has also been sent. `run`
    /// returns with its timer: on a stalled machine that can be the batch
    /// that only queued a send, and a second turn submits it.
    fn settle(self: *Relay) !void {
        _ = try self.run(100);
        _ = try self.run(10);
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

    /// One datagram from `fd`, which is not connected, to `to`.
    fn sendTo(fd: sys.fd_t, to: sys.Addr, bytes: []const u8) !void {
        var sa: posix.sockaddr.storage = undefined;
        const len = to.toSockaddr(&sa);
        try std.testing.expectEqual(bytes.len, linux.sendto(fd, bytes.ptr, bytes.len, 0, @ptrCast(&sa), len));
    }

    const Received = struct { len: usize, from: sys.Addr };

    /// One datagram waiting on `fd` within `ms`, read into `into`, and the
    /// address it came from: what a socket that is not connected is told.
    fn receiveFrom(fd: sys.fd_t, ms: i32, into: []u8) !?Received {
        var pfd = [_]linux.pollfd{.{ .fd = fd, .events = linux.POLL.IN, .revents = 0 }};
        if (linux.poll(&pfd, 1, ms) != 1) return null;
        var sa: posix.sockaddr.storage = undefined;
        var len: linux.socklen_t = @sizeOf(posix.sockaddr.storage);
        const rc = linux.recvfrom(fd, into.ptr, into.len, 0, @ptrCast(&sa), &len);
        try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(rc));
        return .{ .len = rc, .from = sys.Addr.fromSockaddr(&sa) };
    }

    /// The backend reads one request and says which session's socket sent it.
    fn request(self: *Relay, into: []u8) !struct { len: usize, peer: Peer } {
        var peer: Peer = .{ .sa = undefined, .len = @sizeOf(posix.sockaddr.storage) };
        var pfd = [_]linux.pollfd{.{ .fd = self.backend, .events = linux.POLL.IN, .revents = 0 }};
        try std.testing.expectEqual(@as(usize, 1), linux.poll(&pfd, 1, 1000));
        const rc = linux.recvfrom(self.backend, into.ptr, into.len, 0, @ptrCast(&peer.sa), &peer.len);
        try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(rc));
        return .{ .len = rc, .peer = peer };
    }

    /// A socket option as the kernel holds it.
    fn option(fd: sys.fd_t, level: i32, name: u32) !i32 {
        var value: i32 = -1;
        var len: linux.socklen_t = @sizeOf(i32);
        try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.getsockopt(fd, level, name, @ptrCast(&value), &len)));
        return value;
    }

    /// Whether session `si` is in any bucket's chain.
    fn inFlowTable(self: *Relay, si: u32) bool {
        for (self.w.buckets) |head| {
            var idx = head;
            while (idx != NIL) : (idx = self.w.sessions.at(idx).hash_next) {
                if (idx == si) return true;
            }
        }
        return false;
    }

    /// Entries of opcode `op` the worker has queued and not yet submitted.
    fn queued(self: *Relay, op: linux.IORING_OP) usize {
        const sq = &self.w.ring.sq;
        var n: usize = 0;
        var at = sq.sqe_head;
        while (at != sq.sqe_tail) : (at +%= 1) {
            if (sq.sqes[at & sq.mask].opcode == op) n += 1;
        }
        return n;
    }

    /// The one open session.
    fn session(self: *Relay) !*Session {
        try std.testing.expectEqual(@as(u32, 1), self.w.sessions.live);
        for (self.w.sessions.items) |*s| {
            if (s.state == .open) return s;
        }
        return error.TestUnexpectedResult;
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

// The same rule towards the backend, where the listener's recvmsg already
// reported a datagram that did not fit: whole up to the buffer's room after
// the header and the client's address, empty ones included, and beyond it
// dropped whole and counted as oversized.
test "a request is relayed whole up to the buffer's room, empty ones included, and dropped whole beyond it" {
    try Relay.inChild(60_000, requestsAreWholeOrDropped);
}

fn requestsAreWholeOrDropped(r: *Relay) !void {
    const reach = r.listeners[0].reach;
    const room = requestRoom(r.w.br.bsize, reach);
    try std.testing.expectEqual(@as(u32, 4096) - @as(u32, switch (reach) {
        .bound => 44,
        .any4 => 72,
        .any6 => 112,
    }), room);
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

// #149. Replies leave on the listening socket. Bound to the wildcard, that
// socket has no address of its own, and the kernel gave every reply the
// source the route back to the client selects: on loopback 127.0.0.1,
// whatever address the client had sent to. A client that connected its socket
// to another of the host's addresses, as most do, never saw a reply. The
// listener now asks where each datagram was sent and names that address on
// the reply. These clients are connected to 127.0.0.2: receiving anything at
// all is the proof.
test "a wildcard listener answers from the address the client sent to, not the one the route selects" {
    try Relay.inChildOn(.any4, 60_000, answersFromTheAddressReached);
}

// An IPv6 wildcard socket takes IPv4 datagrams too, and reports their
// destination in a second control message.
test "an IPv6 wildcard listener answers an IPv4 client from the address it sent to" {
    try Relay.inChildOn(.any6_from_v4, 60_000, answersFromTheAddressReached);
}

// Loopback has one IPv6 address, so this cannot tell the right source from
// the route's: it shows that a reply naming an IPv6 source is sent and
// arrives. wildcard_e2e.py runs the case with two addresses.
test "an IPv6 wildcard listener answers an IPv6 client, naming the address it sent to" {
    try Relay.inChildOn(.any6, 60_000, answersFromTheAddressReached);
}

fn answersFromTheAddressReached(r: *Relay) !void {
    // What the socket was asked for, read back from the kernel.
    const fd = r.listeners[0].fd;
    try std.testing.expectEqual(@as(i32, 1), try Relay.option(fd, sys.IPPROTO_IP, linux.IP.PKTINFO));
    if (r.listeners[0].reach == .any6) {
        try std.testing.expectEqual(@as(i32, 1), try Relay.option(fd, sys.IPPROTO_IPV6, linux.IPV6.RECVPKTINFO));
        try std.testing.expectEqual(@as(i32, 1), try Relay.option(fd, sys.IPPROTO_IP, sys.IP_FREEBIND));
    }
    const peer = try r.open();
    try std.testing.expect((try r.session()).from.named());

    // Forty replies and an empty one, taken off the backend's socket as one
    // batch: forty-one sends queued before any is submitted, each with its
    // own header beside its submission entry.
    var text: [16]u8 = undefined;
    for (0..40) |i| try r.answer(&peer, try std.fmt.bufPrint(&text, "reply {d}", .{i}));
    try r.answer(&peer, "");
    var cqes: [64]linux.io_uring_cqe = undefined;
    const got = try r.collect(100, &cqes);
    try std.testing.expectEqual(@as(usize, 41), got.len);
    r.w.dispatchBatch(got);
    try std.testing.expectEqual(@as(u64, 41), r.stats.udp_packets_down.get());
    // Each is a SENDMSG whose control message is exactly one pktinfo, the
    // length the kernel keeps on its stack: 28 bytes for IPv4, 36 for IPv6.
    try std.testing.expectEqual(@as(usize, 41), r.queued(.SENDMSG));
    try std.testing.expectEqual(@as(usize, 0), r.queued(.SEND));
    const sq = &r.w.ring.sq;
    var at = sq.sqe_head;
    while (at != sq.sqe_tail) : (at +%= 1) {
        const e = &sq.sqes[at & sq.mask];
        if (e.opcode != .SENDMSG) continue;
        const want: usize = if (r.listeners[0].reach == .any4) 28 else 36;
        try std.testing.expectEqual(want, r.w.replyMsg(e).msg.controllen);
    }
    try r.settle();

    var buf: [64]u8 = undefined;
    for (0..40) |i| {
        const n = (try Relay.receiveOne(r.client, 1000, &buf)) orelse return error.TestUnexpectedResult;
        try std.testing.expectEqualStrings(try std.fmt.bufPrint(&text, "reply {d}", .{i}), buf[0..n]);
    }
    try std.testing.expectEqual(@as(?usize, 0), try Relay.receiveOne(r.client, 1000, &buf));
    try std.testing.expectEqual(@as(?usize, null), try Relay.receiveOne(r.client, 50, &buf));

    try std.testing.expectEqual(@as(u64, 0), r.stats.udp_dropped.get());
    try std.testing.expectEqual(@as(u64, 0), r.stats.io_errors.get());
    try std.testing.expectEqual(@as(u32, 0), r.w.br.held);
}

// `[::ffff:0.0.0.0]` binds every IPv4 address through an IPv6 socket: a
// wildcard under another spelling, which used not to be recognised as one.
test "a listener bound to the IPv4-mapped wildcard answers from the address the client sent to" {
    try Relay.inChildOn(.mapped_any4, 60_000, answersFromTheAddressReached);
}

// The issue left listeners bound to one address on the path they had: their
// socket has one address, and the kernel answers from it.
test "a listener bound to one address still answers with a plain send, and reserves nothing more" {
    try Relay.inChild(60_000, boundListenerKeepsItsSend);
}

fn boundListenerKeepsItsSend(r: *Relay) !void {
    try std.testing.expectEqual(pktinfo.Reach.bound, r.listeners[0].reach);
    try std.testing.expectEqual(@as(usize, 0), r.listeners[0].msg.controllen);
    // Its socket was asked for nothing, so its datagrams cost the kernel
    // nothing more either.
    try std.testing.expectEqual(@as(i32, 0), try Relay.option(r.listeners[0].fd, sys.IPPROTO_IP, linux.IP.PKTINFO));
    try std.testing.expectEqual(@as(i32, 0), try Relay.option(r.listeners[0].fd, sys.IPPROTO_IP, sys.IP_FREEBIND));
    const peer = try r.open();
    try std.testing.expect(!(try r.session()).from.named());
    for (0..3) |_| try r.answer(&peer, "pong");
    var cqes: [8]linux.io_uring_cqe = undefined;
    const got = try r.collect(100, &cqes);
    try std.testing.expectEqual(@as(usize, 3), got.len);
    r.w.dispatchBatch(got);
    try std.testing.expectEqual(@as(usize, 3), r.queued(.SEND));
    try std.testing.expectEqual(@as(usize, 0), r.queued(.SENDMSG));
    try r.settle();
    var buf: [8]u8 = undefined;
    for (0..3) |_| try std.testing.expectEqual(@as(?usize, 4), try Relay.receiveOne(r.client, 1000, &buf));
}

// The promise rests on the kernel saying where each datagram was sent. One it
// says nothing for is dropped and counted: relayed, its reply would leave
// from the route's address, which is the defect itself.
test "a wildcard listener drops a datagram whose destination the kernel did not report" {
    try Relay.inChildOn(.any4, 60_000, unknownDestinationIsDropped);
}

fn unknownDestinationIsDropped(r: *Relay) !void {
    // What a socket that had never asked delivers: the datagram, and no
    // control data.
    try sys.setOpt(r.listeners[0].fd, sys.IPPROTO_IP, linux.IP.PKTINFO, 0);
    try std.testing.expectEqual(@as(usize, 5), linux.write(r.client, "hello", 5));
    r.w.armListener(0);
    _ = try r.run(50);
    try std.testing.expectEqual(@as(u32, 0), r.w.sessions.live);
    try std.testing.expectEqual(@as(u64, 1), r.stats.udp_dropped.get());
    try std.testing.expectEqual(@as(u64, 0), r.stats.udp_packets_up.get());
    var buf: [8]u8 = undefined;
    try std.testing.expectEqual(@as(?usize, null), try Relay.receiveOne(r.backend, 50, &buf));
    try std.testing.expectEqual(@as(u32, 0), r.w.br.held);
}

// A session's key was the client's address alone, so a client that reached
// two of the host's addresses from one socket had one session, one socket
// towards the backend, and no way to tell which address a reply belonged to.
// Where the datagram was sent is now half of the key.
test "one client reaching two addresses of a wildcard listener has a session for each, answered from each" {
    try Relay.inChildOn(.any4, 60_000, twoAddressesTwoSessions);
}

fn twoAddressesTwoSessions(r: *Relay) !void {
    // One bucket for the whole flow table: the two sessions share a chain,
    // and only comparing where each was sent tells them apart.
    r.w.bucket_mask = 0;
    // One socket that is not connected: one client address and port.
    const c = try sys.makeUpstreamSocket(sys.Addr.AF_INET, false, .{});
    var first = r.to;
    first.ip[0..4].* = .{ 127, 0, 0, 1 };
    const second = r.to;
    try std.testing.expect(!first.eql(second));
    try Relay.sendTo(c, first, "to-1");
    try Relay.sendTo(c, second, "to-2");
    r.w.armListener(0);
    _ = try r.run(50);
    try std.testing.expectEqual(@as(u32, 2), r.w.sessions.live);

    // The backend sees two clients, and echoes each its own request.
    var req: [2][8]u8 = undefined;
    var peers: [2]Relay.Peer = undefined;
    for (&req, &peers) |*bytes, *peer| {
        const got = try r.request(bytes);
        try std.testing.expectEqual(@as(usize, 4), got.len);
        peer.* = got.peer;
    }
    try std.testing.expect(!std.mem.eql(u8, std.mem.asBytes(&peers[0].sa)[0..peers[0].len], std.mem.asBytes(&peers[1].sa)[0..peers[1].len]));
    for (&req, &peers) |*bytes, *peer| try r.answer(peer, bytes[0..4]);
    try r.settle();

    // Each reply comes from the address its request was sent to.
    var seen: u2 = 0;
    for (0..2) |_| {
        var buf: [8]u8 = undefined;
        const got = (try Relay.receiveFrom(c, 1000, &buf)) orelse return error.TestUnexpectedResult;
        const to_first = std.mem.eql(u8, buf[0..got.len], "to-1");
        try std.testing.expect(to_first or std.mem.eql(u8, buf[0..got.len], "to-2"));
        try std.testing.expect(got.from.eql(if (to_first) first else second));
        seen |= if (to_first) 1 else 2;
    }
    try std.testing.expectEqual(@as(u2, 3), seen);
    try std.testing.expectEqual(@as(u64, 0), r.stats.io_errors.get());
}

// A wildcard socket also takes datagrams sent to a broadcast address, and no
// reply can come from one. The kernel says which destinations those are, a
// subnet's broadcast address included, and such a session's replies leave as
// they always did, from the address the route selects. Naming the
// destination regardless fails every such reply with EINVAL.
test "a datagram sent to a broadcast address is still answered, from the address the route selects" {
    try Relay.inChildOn(.any4, 60_000, broadcastIsStillAnswered);
}

fn broadcastIsStillAnswered(r: *Relay) !void {
    const c = try sys.makeUpstreamSocket(sys.Addr.AF_INET, false, .{});
    try sys.setOpt(c, linux.SOL.SOCKET, linux.SO.BROADCAST, 1);
    var everyone = r.to;
    everyone.ip[0..4].* = .{ 127, 255, 255, 255 };
    try Relay.sendTo(c, everyone, "anyone?");
    r.w.armListener(0);
    _ = try r.run(50);
    try std.testing.expect(!(try r.session()).from.named());

    var req: [8]u8 = undefined;
    const got = try r.request(&req);
    try std.testing.expectEqualStrings("anyone?", req[0..got.len]);
    try r.answer(&got.peer, "here");
    try r.settle();

    var buf: [8]u8 = undefined;
    const reply_got = (try Relay.receiveFrom(c, 1000, &buf)) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("here", buf[0..reply_got.len]);
    var own = r.to;
    own.ip[0..4].* = .{ 127, 0, 0, 1 };
    try std.testing.expect(reply_got.from.eql(own));
    try std.testing.expectEqual(@as(u64, 0), r.stats.io_errors.get());
    try std.testing.expectEqual(@as(u64, 0), r.stats.udp_dropped.get());
}

// What a wildcard listener learns about a datagram shares the buffer with
// its payload, so its room for a request is its own: 72 bytes less than the
// buffer on 0.0.0.0, 112 less on [::]. The rule is unchanged, whole or not at
// all, and so is everything else the relay does with a reply.
test "a wildcard listener relays requests whole up to its own room, and drops them whole beyond it" {
    try Relay.inChildOn(.any4, 60_000, requestsAreWholeOrDropped);
    try Relay.inChildOn(.any6_from_v4, 60_000, requestsAreWholeOrDropped);
}

test "a wildcard listener's replies keep the relay's other rules: whole or dropped, empty ones, a full arena, the drain" {
    try Relay.inChildOn(.any4, 60_000, oversizedReplyIsDroppedWhole);
    try Relay.inChildOn(.any4, 60_000, emptyReplyIsRelayed);
    try Relay.inChildOn(.any4, 0, sessionWakesOnFlush);
    try Relay.inChildOn(.any4, 60_000, drainClosesSessions);
    try Relay.inChildOn(.any4, 60_000, queuedReplyIsSentBeforeTheClose);
}

// A relay buffer is used again and again, and what the kernel wrote about one
// datagram stays in it. An IPv4 datagram on `[::]` leaves 68 bytes of control
// data; the IPv6 datagram that gets the buffer next writes 40 and says so.
// Read past what the kernel reported for this datagram, the buffer still
// holds the last one's IPv4 address, and the IPv6 client's replies would name
// it. Found by an independent review: nothing failed without the bound.
test "what the kernel wrote about an earlier datagram in the same buffer is never read" {
    try Relay.inChildOn(.any6_from_v4, 60_000, staleControlIsNotRead);
}

fn staleControlIsNotRead(r: *Relay) !void {
    // More IPv4 datagrams than there are buffers: every buffer has held one.
    r.w.armListener(0);
    for (0..70) |_| {
        try std.testing.expectEqual(@as(usize, 2), linux.write(r.client, "v4", 2));
        _ = try r.run(5);
    }
    var buf: [8]u8 = undefined;
    while (try Relay.receiveOne(r.backend, 20, &buf)) |_| {}
    try std.testing.expectEqual(@as(u32, 1), r.w.sessions.live);

    const c6 = try sys.makeUpstreamSocket(sys.Addr.AF_INET6, false, .{});
    var to = try sys.Addr.parse("[::1]:0");
    to.port = r.to.port;
    var sa: posix.sockaddr.storage = undefined;
    const len = to.toSockaddr(&sa);
    // A machine with IPv6 switched off has no ::1 to send to.
    if (linux.errno(linux.sendto(c6, "v6", 2, 0, @ptrCast(&sa), len)) != .SUCCESS) return error.SkipZigTest;
    _ = try r.run(50);

    try std.testing.expectEqual(@as(u32, 2), r.w.sessions.live);
    const loopback6 = pktinfo.Source.v6(to.ip, 0);
    var named_loopback6: usize = 0;
    for (r.w.sessions.items) |*s| {
        if (s.state == .open and s.from.eql(&loopback6)) named_loopback6 += 1;
    }
    try std.testing.expectEqual(@as(usize, 1), named_loopback6);
    try std.testing.expectEqual(@as(u64, 0), r.stats.udp_dropped.get());
}

// A session is taken out of the bucket it was put in, and that bucket depends
// on where its datagrams were sent. Looked for in another, it stays in its
// chain after it is freed, and the next session to get its slot joins two
// chains into one.
test "a closed session of a wildcard listener is in no bucket of the flow table" {
    try Relay.inChildOn(.any4, 60_000, closedSessionLeavesTheFlowTable);
}

fn closedSessionLeavesTheFlowTable(r: *Relay) !void {
    _ = try r.open();
    const s = try r.session();
    try std.testing.expect(s.from.named());
    const si: u32 = @intCast((@intFromPtr(s) - @intFromPtr(r.w.sessions.items.ptr)) / @sizeOf(Session));
    try std.testing.expect(r.inFlowTable(si));
    closeSession(&r.w, si);
    try r.settle();
    try std.testing.expect(!r.inFlowTable(si));
    try std.testing.expectEqual(@as(u32, 0), r.w.sessions.live);
}

// One client address sending to every address of a routed prefix must not
// land all of its sessions in one bucket: the hash takes the address too.
test "the flow table spreads one client's sessions by the address each was sent to" {
    var w: Worker = undefined;
    w.bucket_mask = 0xffff;
    const client = try sys.Addr.parse("192.0.2.7:4242");
    var seen: std.bit_set.Static(0x10000) = .empty;
    for (0..256) |host| {
        const from = pktinfo.Source.v4(.{ 10, 99, 0, @intCast(host) });
        seen.set(bucketOf(&w, 0, client, &from));
    }
    // 256 keys into 65,536 buckets: a handful of collisions at most.
    try std.testing.expect(seen.count() >= 250);
}

// The header and iovec of a named reply live beside its submission entry and
// are rewritten when the entry is handed out again. With eight entries, 200
// replies make the worker submit early some thirty times and rewrite every
// pair as often. Each reply must still arrive whole, in order, and from the
// address the client connected to.
test "a wildcard listener's replies survive a submission queue that wraps under them" {
    try Relay.inChildOn(.{ .listen = "0.0.0.0:0", .to = "127.0.0.2:0", .ring = 8 }, 60_000, repliesSurviveAWrappingQueue);
}

fn repliesSurviveAWrappingQueue(r: *Relay) !void {
    try std.testing.expectEqual(@as(usize, 8), r.w.ring.sq.sqes.len);
    try std.testing.expectEqual(@as(usize, 8), r.w.reply_msgs.len);
    const peer = try r.open();
    var text: [64]u8 = undefined;
    var buf: [64]u8 = undefined;
    var sent: usize = 0;
    var read: usize = 0;
    for (0..5) |_| {
        for (0..40) |_| {
            try r.answer(&peer, try std.fmt.bufPrint(&text, "reply {d:0>6} of a wrapping queue", .{sent}));
            sent += 1;
        }
        var cqes: [64]linux.io_uring_cqe = undefined;
        r.w.dispatchBatch(try r.collect(100, &cqes));
        try r.settle();
        while (read < sent) : (read += 1) {
            const n = (try Relay.receiveOne(r.client, 1000, &buf)) orelse return error.TestUnexpectedResult;
            try std.testing.expectEqualStrings(try std.fmt.bufPrint(&text, "reply {d:0>6} of a wrapping queue", .{read}), buf[0..n]);
        }
    }
    try std.testing.expectEqual(@as(usize, 200), read);
    // Every reply took an entry of its own, 25 times as many as the queue has.
    try std.testing.expect(r.stats.sqes.get() >= 200);
    try std.testing.expectEqual(@as(u64, 0), r.stats.sq_full.get());
    try std.testing.expectEqual(@as(u64, 0), r.stats.io_errors.get());
    try std.testing.expectEqual(@as(u64, 0), r.stats.udp_dropped.get());
    try std.testing.expectEqual(@as(u32, 0), r.w.br.held);
}
