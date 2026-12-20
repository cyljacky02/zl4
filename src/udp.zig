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
    /// The ring refused a submission for this session; the next tick asks
    /// again for what its state still asks for (`retry`).
    refused: bool = false,
    /// The return receive; rearm.zig says when it is due.
    arm: rearm.Arm = .{},

    fd_up: sys.fd_t = -1,
    sampled_drops: u32 = 0,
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
        if (cqe.res < 0) w.stats.udp(.up).receiveError(cqe.err());
        if (cqe.res < 0) switch (cqe.err()) {
            .NOBUFS, .CANCELED, .INTR => {},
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

    const si = lookup(w, lid, key, &from) orelse openSession(w, lid, key, &from) orelse
        return reject(w, .up, bid, .admission);

    const s = w.sessions.at(si);
    if (s.inflight >= MAX_INFLIGHT) return reject(w, .up, bid, .backlog);

    var op: linux.io_uring_sqe = undefined;
    op.prep_send(s.fd_up, w.br.data(bid)[payload_off..][0..len], wrk.MSG_NOSIGNAL);
    if (!w.submitFor(s, .{ .op = .udp_send_up, .idx = @intCast(si), .gen = s.gen, .aux = bid }, op)) {
        return reject(w, .up, bid, .submission);
    }
    w.stats.udp(.up).pending.add(1);
    w.br.take(bid, payload_off, len);
    s.inflight += 1;
    s.last_ms = w.now;
    w.stats.udp_packets_up.inc();
    w.stats.bytes_up.add(len);
}

/// Opens a session for a new flow, or refuses it and counts the refusal once
/// under its bounded reason (`metrics.UdpRefusal`); the caller drops the
/// datagram, also once (#188).
fn openSession(w: *Worker, lid: u16, key: sys.Addr, from: *const pktinfo.Source) ?u32 {
    if (w.draining) {
        w.stats.udp_flows_refused.inc(.draining);
        return null;
    }
    const si = w.sessions.alloc() orelse {
        w.stats.conns_rejected.inc();
        w.stats.udp_flows_refused.inc(.sessions);
        return null;
    };
    const s = w.sessions.at(si);
    const gen = s.gen;
    s.* = .{};
    s.gen = gen;
    s.lid = lid;
    s.key = key;
    s.sa_len = @intCast(key.toRaw(&s.sa));
    s.from = from.*;

    const l = &w.listeners[lid];
    const hash_key = if (l.cfg.balance == .hash) key.hashIp() else 0;
    const bi = l.sel.pick(&w.rng, hash_key, upstream.NO_SERVER) orelse {
        w.sessions.free(si);
        w.stats.udp_flows_refused.inc(.no_backend);
        return null;
    };
    s.backend = bi;

    const server = l.group.servers[bi];
    // A socket the process or kernel cannot provide is the proxy's
    // shortage: counted by reason and the backend is not blamed. Descriptor
    // and memory shortages are not logged; any other socket failure
    // (`.socket`) is logged by `sys.fail`, once per refused datagram. The
    // flow's next datagram asks again.
    const fd = sys.makeDatagramUpstream(server.addr.family, .{
        .sndbuf = l.cfg.sndbuf,
        .rcvbuf = l.cfg.rcvbuf,
    }) catch |e| {
        w.sessions.free(si);
        w.stats.udp_flows_refused.inc(switch (e) {
            error.DescriptorsUnavailable => .descriptors,
            error.MemoryUnavailable => .memory,
            error.Sys => .socket,
        });
        return null;
    };
    // A connected datagram socket gives us source filtering and a plain recv
    // for the return path. The session exists only once that connect has
    // succeeded: before it, nothing is published, acquired or counted, and a
    // refusal undoes the slot and the socket. A socket left unconnected was a
    // phantom session (#168): looked up for its client's later datagrams,
    // each send on it failed, and the first one bound the next freed source
    // port without a peer, so the client never got through and the port was
    // lost to every other client too.
    sys.connectDatagram(fd, server.addr) catch |e| {
        sys.closeFd(fd);
        w.sessions.free(si);
        switch (e) {
            // No source port or address left here: the proxy's shortage,
            // not the backend's, so no passive-health penalty. The flow's
            // next datagram asks again.
            error.SourceUnavailable => {
                w.stats.udp_source_unavailable.inc();
                w.stats.udp_flows_refused.inc(.source);
            },
            error.MemoryUnavailable => w.stats.udp_flows_refused.inc(.memory),
            error.DescriptorsUnavailable => w.stats.udp_flows_refused.inc(.descriptors),
            error.Sys => {
                w.stats.udp_flows_refused.inc(.connect);
                w.stats.connect_failed.inc();
                l.group.reportFailure(bi);
            },
        }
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
    if (s.state != .open) return reject(w, .down, bid, .closing);
    if (s.inflight >= MAX_INFLIGHT) return reject(w, .down, bid, .backlog);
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
    if (!queued) return reject(w, .down, bid, .submission);
    w.stats.udp(.down).pending.add(1);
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

    if (cqe.res >= 0) w.stats.udp(.down).received.inc();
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
        if (len > replyRoom(w.br.bsize)) reject(w, .down, bid, .oversized) else reply(w, si, bid, len);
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
        w.stats.udp(.down).receiveError(cqe.err());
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

fn onSendDone(w: *Worker, si: u32, ud: UD, cqe: linux.io_uring_cqe) void {
    const s = w.sessions.at(si);
    const work = w.stats.udp(if (ud.op == .udp_send_up) .up else .down);
    const bid = ud.aux;
    const expected = if (bid == NILB) 0 else w.br.len[bid];
    // An empty reply was sent without one (`reply`).
    if (bid != NILB) w.br.release(bid);
    if (s.inflight > 0) s.inflight -= 1;
    work.pending.add(-1);
    // A UDP SEND is a single-shot operation. Only this target completion
    // settles the datagram, never a cancel request or a receive error.
    if (cqe.res == expected) return work.local_completed.inc();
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

pub fn closeSession(w: *Worker, si: u32) void {
    const s = w.sessions.at(si);
    if (s.state != .open) return;
    s.state = .closing;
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
/// arena. Nothing runs the loop: `run` turns it for a bounded time as
/// `Worker.run` would, and a test can also take completions as they come and
/// dispatch them itself. Laid out in place, because the worker points into it.
const Relay = struct {
    cfg: config.Config,
    lc: config.Listener,
    servers: [1]config.Server,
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

    const timer_ud: u64 = 0x7E57_0000_0000_0001;

    fn init(self: *Relay, idle_timeout_ms: u32) !void {
        if (@import("builtin").target.os.tag != .linux) return error.SkipZigTest;
        const loopback = sys.Addr.parse("127.0.0.1:0") catch unreachable;
        const listen_fd = try sys.makeListener(loopback, .{ .stream = false, .reuseport = false });
        errdefer sys.closeFd(listen_fd);
        const backend = try sys.makeListener(loopback, .{ .stream = false, .reuseport = false });
        errdefer sys.closeFd(backend);
        const client = try sys.makeUpstreamSocket(sys.Addr.AF_INET, false, .{});
        errdefer sys.closeFd(client);
        const local = try sys.localAddr(listen_fd);
        try sys.connectDatagram(client, local);

        self.* = .{
            .cfg = .{ .arena = std.heap.ArenaAllocator.init(std.testing.allocator) },
            .lc = .{ .proto = .udp, .addr = local, .idle_timeout_ms = idle_timeout_ms },
            .servers = .{.{ .addr = try sys.localAddr(backend) }},
            .stop = .init(false),
            .shared = undefined,
            .stats = undefined,
            .listeners = undefined,
            .buckets = @splat(NIL),
            .w = undefined,
            .client = client,
            .backend = backend,
        };
        self.lc.servers = &self.servers;
        self.cfg.workers = 1;
        self.cfg.listeners = (&self.lc)[0..1];
        self.cfg.servers = &self.servers;
        const run_plan = try @import("plan.zig").compile(&self.cfg, .{ .cpus = 1 });
        self.shared = try run_plan.share(self.cfg.arena.allocator(), &self.stop);
        self.stats = &self.shared.stats[0];
        const group = &self.shared.groups[0];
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
        self.w.ring = linux.IoUring.init(128, 0) catch return error.SkipZigTest;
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

    /// Run a real-ring scenario in a bounded child. It deliberately keeps the
    /// fixture, descriptors and mappings until process exit: a timer bounds
    /// observation, not the lifetime of the multishot I/O still in flight.
    /// Even a failed assertion must not unmap backing the kernel may access.
    fn inChild(idle_timeout_ms: u32, comptime scenario: fn (*Relay) anyerror!void) !void {
        if (@import("builtin").target.os.tag != .linux) return error.SkipZigTest;
        const pid = linux.fork();
        try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(pid));
        if (pid == 0) {
            const result = runScenario(idle_timeout_ms, scenario);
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

    fn runScenario(idle_timeout_ms: u32, comptime scenario: fn (*Relay) anyerror!void) !void {
        // Not stack storage: it must survive the scenario returning, including
        // error unwinding, until inChild exits the process. The parent never
        // owns or releases this child-local fixture.
        const r = try std.heap.page_allocator.create(Relay);
        try r.init(idle_timeout_ms);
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
