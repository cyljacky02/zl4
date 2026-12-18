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

const std = @import("std");
const sys = @import("sys.zig");
const config = @import("config.zig");
const pool = @import("pool.zig");
const bufring = @import("bufring.zig");
const rearm = @import("rearm.zig");
const upstream = @import("upstream.zig");
const metrics = @import("metrics.zig");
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

/// The longest datagram a client can send through a `buffer_size` buffer:
/// the listener's receive writes its header and the client's address ahead of
/// the payload.
pub fn requestRoom(buffer_size: u32) u32 {
    return buffer_size -| (RECVMSG_HDR + NAME_RESERVED);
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
    /// The backend has answered on this session. Its first answer ends the
    /// backend's run of refusals (`Group.reportSuccess`), once per session:
    /// asking on every datagram would put a shared cache line on the reply
    /// path.
    replied: bool = false,
    /// The return receive; rearm.zig says when it is due.
    arm: rearm.Arm = .{},

    fd_up: sys.fd_t = -1,
    last_ms: u64 = 0,

    /// Flow key.
    key: sys.Addr = .{},
    /// Same address in kernel form: the destination of every reply, and it
    /// must stay put for as long as a send references it.
    sa: [28]u8 align(8) = @splat(0),
    sa_len: u32 = 0,
};

inline fn recvUd(si: u32, gen: u16) UD {
    return .{ .op = .udp_recv_up, .idx = @intCast(si), .gen = gen };
}

// ---------------------------------------------------------------------------
// flow table
// ---------------------------------------------------------------------------

inline fn bucketOf(w: *Worker, lid: u16, key: sys.Addr) u32 {
    return @intCast((key.hash() ^ (@as(u64, lid) *% 0x9E3779B97F4A7C15)) & w.bucket_mask);
}

fn lookup(w: *Worker, lid: u16, key: sys.Addr) ?u32 {
    var idx = w.buckets[bucketOf(w, lid, key)];
    while (idx != NIL) {
        const s = w.sessions.at(idx);
        if (s.state == .open and s.lid == lid and s.key.eql(key)) return idx;
        idx = s.hash_next;
    }
    return null;
}

fn hashInsert(w: *Worker, si: u32) void {
    const s = w.sessions.at(si);
    const b = bucketOf(w, s.lid, s.key);
    s.hash_next = w.buckets[b];
    w.buckets[b] = si;
}

fn hashRemove(w: *Worker, si: u32) void {
    const s = w.sessions.at(si);
    const b = bucketOf(w, s.lid, s.key);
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
        .udp_send_up, .udp_send_cli => onSendDone(w, si, ud.aux, cqe, ud.op == .udp_send_up),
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
    const buf = w.br.data(bid);
    const payload_off: u32 = RECVMSG_HDR + NAME_RESERVED;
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
    const len = total - payload_off;

    // A session outlives its backend for as long as its client keeps
    // sending: every datagram restarts the idle timer, and a backend that is
    // gone, or whose ICMP errors are rate-limited away, never ends it. So a
    // session whose backend has left the healthy set ends here, and this
    // datagram opens the next one on a backend that is up (#156). With every
    // backend down the set holds them all, and nothing moves.
    var found = lookup(w, lid, key);
    if (found) |old| {
        if (!w.listeners[lid].sel.serves(w.sessions.at(old).backend)) {
            closeSession(w, old);
            w.stats.udp_sessions_moved.inc();
            found = null;
        }
    }
    const si = found orelse openSession(w, lid, key) orelse {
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

fn openSession(w: *Worker, lid: u16, key: sys.Addr) ?u32 {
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
        l.group.reportFailure(bi, "connects failed");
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
    var op: linux.io_uring_sqe = undefined;
    // An empty datagram has no payload to point at; the address only has to
    // be a valid one, and the session's own outlives the send.
    const payload: []const u8 = if (bid != NILB) w.br.data(bid)[0..len] else s.sa[0..0];
    op.prep_send(w.listeners[s.lid].fd, payload, wrk.MSG_NOSIGNAL);
    // Send-with-address: the reply goes back to the client on the
    // shared listening socket without a msghdr round trip.
    op.off = @intFromPtr(&s.sa);
    op.splice_fd_in = @intCast(s.sa_len);
    if (!w.submitFor(s, .{ .op = .udp_send_cli, .idx = @intCast(si), .gen = s.gen, .aux = bid }, op)) {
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

/// Whether an error on a session's upstream socket is an ICMP error for a
/// datagram sent to the backend: the backend's address is refusing what is
/// relayed to it. These are the errors the kernel reports to a connected UDP
/// socket, by the name each arrives under (`icmp_err_convert` and
/// `icmpv6_err_convert`): a closed port is ECONNREFUSED, an administrative
/// reject EHOSTUNREACH over IPv4 and EACCES over IPv6. EMSGSIZE is left out:
/// it reports the path's MTU, not the backend.
fn isRefusal(e: linux.E) bool {
    return switch (e) {
        .CONNREFUSED, .HOSTUNREACH, .NETUNREACH, .ACCES, .HOSTDOWN, .NONET, .NOPROTOOPT => true,
        else => false,
    };
}

/// The backend refused a relayed datagram. The error is the socket's, and
/// the kernel hands it to whichever call comes next, a send as readily as
/// the receive, so both completions end here. It ends the session: the
/// client's next datagram picks again.
fn onRefused(w: *Worker, si: u32) void {
    const s = w.sessions.at(si);
    if (s.state != .open) return;
    w.stats.udp_refused.inc();
    w.listeners[s.lid].group.reportFailure(s.backend, "relayed datagrams were refused");
    closeSession(w, si);
}

fn onUpstreamRecv(w: *Worker, si: u32, cqe: linux.io_uring_cqe) void {
    const s = w.sessions.at(si);
    const more = wrk.hasMore(cqe);
    if (!more) s.arm.ended();

    // A datagram from the backend, of any length: it is serving.
    if (cqe.res >= 0 and !s.replied) {
        s.replied = true;
        w.listeners[s.lid].group.reportSuccess(s.backend);
    }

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
            else => |e| if (isRefusal(e)) onRefused(w, si) else {
                w.stats.io_errors.inc();
                closeSession(w, si);
            },
        }
    }

    if (!more) w.receiveEnded(Worker.sessionArm(si), wrk.outOfBuffers(cqe));
}

fn onSendDone(w: *Worker, si: u32, bid: u16, cqe: linux.io_uring_cqe, upstream_send: bool) void {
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
            // A send to the backend that came back with the ICMP error for
            // an earlier one: this datagram was not sent, and the refusal
            // counts as it would on the receive.
            else => |e| if (upstream_send and isRefusal(e)) {
                w.stats.udp_dropped.inc();
                onRefused(w, si);
            } else w.stats.io_errors.inc(),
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

test "session record stays compact" {
    try std.testing.expect(@sizeOf(Session) <= 128);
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
    states: [2]upstream.ServerState,
    group: upstream.Group,
    stop: std.atomic.Value(bool),
    shared: wrk.Shared,
    stats: metrics.Stats,
    listeners: [1]wrk.Listener,
    buckets: [16]u32,
    w: Worker,
    client: sys.fd_t,
    backend: sys.fd_t,
    backend2: sys.fd_t,

    const timer_ud: u64 = 0x7E57_0000_0000_0001;

    fn init(self: *Relay, idle_timeout_ms: u32) !void {
        if (@import("builtin").target.os.tag != .linux) return error.SkipZigTest;
        const loopback = sys.Addr.parse("127.0.0.1:0") catch unreachable;
        const listen_fd = try sys.makeListener(loopback, .{ .stream = false, .reuseport = false });
        errdefer sys.closeFd(listen_fd);
        const backend = try sys.makeListener(loopback, .{ .stream = false, .reuseport = false });
        errdefer sys.closeFd(backend);
        const backend2 = try sys.makeListener(loopback, .{ .stream = false, .reuseport = false });
        errdefer sys.closeFd(backend2);
        const client = try sys.makeUpstreamSocket(sys.Addr.AF_INET, false, .{});
        errdefer sys.closeFd(client);
        const local = try sys.localAddr(listen_fd);
        _ = try sys.connectNow(client, local);

        self.* = .{
            .cfg = .{ .arena = std.heap.ArenaAllocator.init(std.testing.allocator) },
            .lc = .{ .proto = .udp, .addr = local, .idle_timeout_ms = idle_timeout_ms },
            .servers = .{ .{ .addr = try sys.localAddr(backend) }, .{ .addr = try sys.localAddr(backend2) } },
            .states = .{ .{}, .{} },
            .group = undefined,
            .stop = .init(false),
            .shared = undefined,
            .stats = .{},
            .listeners = undefined,
            .buckets = @splat(NIL),
            .w = undefined,
            .client = client,
            .backend = backend,
            .backend2 = backend2,
        };
        self.lc.servers = self.servers[0..1];
        self.group = .{ .servers = self.servers[0..1], .state = self.states[0..1], .balance = .p2c, .health = .{} };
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
        try l.sel.init(&self.group);
        errdefer l.sel.deinit();

        self.w = .{ .id = 0, .cpu = 0, .shared = &self.shared, .stats = &self.stats, .listeners = &self.listeners, .has_udp = true };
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

    /// Put the second backend in the group, round robin: the first session
    /// goes to the first backend. With `health_fall 2` for the data path.
    fn twoBackends(self: *Relay) !void {
        self.lc.servers = &self.servers;
        self.group.servers = &self.servers;
        self.group.state = &self.states;
        self.group.balance = .round_robin;
        self.group.passive_fail = 2;
        const l = &self.listeners[0];
        l.sel.deinit();
        try l.sel.init(&self.group);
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

// #156. A session lasts as long as its client keeps sending, so it outlived
// its backend: marked DOWN, the backend still got every datagram of every
// established flow (57 of 57 on the floor).
test "a session whose backend is DOWN moves on its client's next datagram, and stays when nothing is up" {
    try Relay.inChild(60_000, sessionMovesOffADownBackend);
}

fn sessionMovesOffADownBackend(r: *Relay) !void {
    try r.twoBackends();
    _ = try r.open(); // the first backend read "hello": the session is its
    var buf: [16]u8 = undefined;

    r.group.setUp(0, false, "test");
    try std.testing.expectEqual(@as(usize, 5), linux.write(r.client, "again", 5));
    try r.settle();
    const moved = (try Relay.receiveOne(r.backend2, 1000, &buf)) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("again", buf[0..moved]);
    try std.testing.expectEqual(@as(?usize, null), try Relay.receiveOne(r.backend, 20, &buf));
    try std.testing.expectEqual(@as(u64, 1), r.stats.udp_sessions_moved.get());

    // Every backend down: the view fails open, there is nowhere better to
    // go, and the session stays where it is.
    r.group.setUp(1, false, "test");
    try std.testing.expectEqual(@as(usize, 5), linux.write(r.client, "third", 5));
    try r.settle();
    const stayed = (try Relay.receiveOne(r.backend2, 1000, &buf)) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("third", buf[0..stayed]);
    try std.testing.expectEqual(@as(u64, 1), r.stats.udp_sessions_moved.get());
    try std.testing.expectEqual(@as(u64, 0), r.stats.io_errors.get());
}

// #156. The ICMP error for a relayed datagram is the socket's pending error,
// and the kernel hands it to whichever call comes next. On the floor 10 of 13
// came back on a send, where they were counted as I/O errors and never
// reached the backend's run of failures.
test "a refusal on a send to the backend counts once and ends the session; on a reply to the client it is an I/O error" {
    try Relay.inChild(60_000, refusalOnASendCounts);
}

fn refusalOnASendCounts(r: *Relay) !void {
    try r.twoBackends();
    _ = try r.open();
    const si = lookup(&r.w, 0, try sys.localAddr(r.client)) orelse return error.TestUnexpectedResult;
    const refused: linux.io_uring_cqe = .{ .user_data = 0, .res = -@as(i32, @intFromEnum(linux.E.CONNREFUSED)), .flags = 0 };

    // The reply's send goes out on the listener, to the client: its failure
    // says nothing about the backend.
    onSendDone(&r.w, si, NILB, refused, false);
    try std.testing.expectEqual(@as(u64, 1), r.stats.io_errors.get());
    try std.testing.expectEqual(@as(u64, 0), r.stats.udp_refused.get());
    try std.testing.expectEqual(State.open, r.w.sessions.at(si).state);
    try std.testing.expectEqual(@as(u32, 0), r.states[0].consec_fail.load(.monotonic));

    // The same error on a send to the backend is the backend refusing.
    onSendDone(&r.w, si, NILB, refused, true);
    try std.testing.expectEqual(@as(u64, 1), r.stats.udp_refused.get());
    try std.testing.expectEqual(@as(u64, 1), r.stats.io_errors.get());
    try std.testing.expectEqual(@as(u32, 1), r.states[0].consec_fail.load(.monotonic));
    try std.testing.expectEqual(State.closing, r.w.sessions.at(si).state);

    // A later send of the same burst completes on the closed session: the
    // one refusal is not counted twice.
    onSendDone(&r.w, si, NILB, refused, true);
    try std.testing.expectEqual(@as(u64, 1), r.stats.udp_refused.get());
    try std.testing.expectEqual(@as(u32, 1), r.states[0].consec_fail.load(.monotonic));
    try std.testing.expect(r.group.isUp(0));
    try r.settle();
}

test "the errors that mean a backend refused a datagram" {
    // What the kernel reports to a connected UDP socket for an ICMP error:
    // a closed port, an administrative reject over IPv4 and over IPv6, and
    // the unreachables it treats as fatal.
    for ([_]linux.E{ .CONNREFUSED, .HOSTUNREACH, .ACCES, .NETUNREACH, .HOSTDOWN, .NONET, .NOPROTOOPT }) |e|
        try std.testing.expect(isRefusal(e));
    // The path's MTU, this host's own shortages, a cancelled request.
    for ([_]linux.E{ .MSGSIZE, .AGAIN, .NOBUFS, .NOMEM, .PERM, .CANCELED, .INTR }) |e|
        try std.testing.expect(!isRefusal(e));
}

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
    const room = requestRoom(r.w.br.bsize);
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
