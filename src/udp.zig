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

const std = @import("std");
const sys = @import("sys.zig");
const config = @import("config.zig");
const pool = @import("pool.zig");
const bufring = @import("bufring.zig");
const upstream = @import("upstream.zig");
const proxyproto = @import("proxyproto.zig");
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
    recv_armed: bool = false,
    acquired: bool = false,
    /// The ring refused a submission for this session; the next tick asks
    /// again for what its state still asks for (`retry`).
    refused: bool = false,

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
    if (!wrk.hasMore(cqe)) l.armed = false;

    if (cqe.res <= 0) {
        if (cqe.res < 0) switch (cqe.err()) {
            .NOBUFS => w.stats.buf_exhausted.inc(),
            .CANCELED, .INTR => {},
            else => w.stats.io_errors.inc(),
        };
        if (!l.armed) w.armListener(lid);
        return;
    }

    const total: u32 = @intCast(cqe.res);
    const bid = wrk.bufferOf(cqe) orelse {
        w.stats.io_errors.inc();
        if (!l.armed) w.armListener(lid);
        return;
    };
    // Every buffer-carrying completion advances the shadow of the kernel's
    // ring head (bufring.zig); recvmsg never bundles, so always one.
    if (!w.br.noteConsumed(bid)) w.stats.bundle_desync.inc();

    forward(w, lid, bid, total);
    if (!l.armed) w.armListener(lid);
}

fn forward(w: *Worker, lid: u16, bid: u16, total: u32) void {
    const buf = w.br.data(bid);
    const payload_off: u32 = RECVMSG_HDR + NAME_RESERVED;
    if (total < payload_off) {
        w.stats.udp_dropped.inc();
        dropBuffer(w, bid);
        return;
    }

    const out: *const linux.io_uring_recvmsg_out = @ptrCast(@alignCast(buf.ptr));
    if ((out.flags & MSG_TRUNC) != 0 or out.namelen == 0 or out.namelen > NAME_RESERVED) {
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

    const si = lookup(w, lid, key) orelse openSession(w, lid, key) orelse {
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
        l.group.reportFailure(bi);
        return null;
    };
    s.fd_up = fd;
    s.state = .open;
    s.last_ms = w.now;
    l.group.acquire(bi);
    s.acquired = true;

    if (l.cfg.proxy_protocol != .none) sendProxyHeader(w, si);

    hashInsert(w, si);
    armUpstreamRecv(w, si);
    if (l.cfg.idle_timeout_ms > 0)
        w.sess_wheel.push(w.sessions.items, si, l.cfg.idle_timeout_ms);

    w.stats.udp_sessions_opened.inc();
    w.stats.udp_sessions_active.add(1);
    return si;
}

/// PROXY protocol for UDP is a single datagram prepended to the flow, per the
/// spec's connectionless guidance.
fn sendProxyHeader(w: *Worker, si: u32) void {
    const s = w.sessions.at(si);
    const l = &w.listeners[s.lid];
    var buf: [proxyproto.MAX_LEN]u8 = undefined;
    const hdr = proxyproto.encode(
        &buf,
        if (l.cfg.proxy_protocol == .v1) .v1 else .v2,
        .dgram,
        s.key,
        l.local,
    );
    _ = linux.sendto(s.fd_up, hdr.ptr, hdr.len, wrk.MSG_NOSIGNAL, null, 0);
}

// ---------------------------------------------------------------------------
// upstream -> client
// ---------------------------------------------------------------------------

fn armUpstreamRecv(w: *Worker, si: u32) void {
    const s = w.sessions.at(si);
    if (s.state != .open or s.recv_armed) return;
    if (w.br.available() == 0) return; // retried from the timer tick
    var op: linux.io_uring_sqe = undefined;
    op.prep_rw(.RECV, s.fd_up, 0, 0, 0);
    op.rw_flags = 0;
    op.ioprio |= linux.IORING_RECV_MULTISHOT;
    op.flags |= linux.IOSQE_BUFFER_SELECT;
    op.buf_index = w.br.group;
    if (!w.submitFor(s, recvUd(si, s.gen), op)) return;
    s.recv_armed = true;
}

fn onUpstreamRecv(w: *Worker, si: u32, cqe: linux.io_uring_cqe) void {
    const s = w.sessions.at(si);
    const more = wrk.hasMore(cqe);
    if (!more) s.recv_armed = false;

    if (cqe.res > 0) {
        const bid = wrk.bufferOf(cqe) orelse {
            w.stats.io_errors.inc();
            closeSession(w, si);
            return;
        };
        // This receive never sets the bundle flag, so exactly one buffer.
        if (!w.br.noteConsumed(bid)) w.stats.bundle_desync.inc();
        const len: u32 = @intCast(cqe.res);
        if (s.state != .open or s.inflight >= MAX_INFLIGHT) {
            w.stats.udp_dropped.inc();
            dropBuffer(w, bid);
        } else {
            var op: linux.io_uring_sqe = undefined;
            op.prep_send(w.listeners[s.lid].fd, w.br.data(bid)[0..len], wrk.MSG_NOSIGNAL);
            // Send-with-address: the reply goes back to the client on the
            // shared listening socket without a msghdr round trip.
            op.off = @intFromPtr(&s.sa);
            op.splice_fd_in = @intCast(s.sa_len);
            if (w.submitFor(s, .{ .op = .udp_send_cli, .idx = @intCast(si), .gen = s.gen, .aux = bid }, op)) {
                w.br.take(bid, 0, len);
                s.inflight += 1;
                s.last_ms = w.now;
                w.stats.udp_packets_down.inc();
                w.stats.bytes_down.add(len);
            } else {
                w.stats.udp_dropped.inc();
                dropBuffer(w, bid);
            }
        }
    } else if (cqe.res < 0) {
        switch (cqe.err()) {
            .NOBUFS => w.stats.buf_exhausted.inc(),
            .CANCELED, .INTR => {},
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

    if (!more) armUpstreamRecv(w, si);
}

fn onSendDone(w: *Worker, si: u32, bid: u16, cqe: linux.io_uring_cqe) void {
    const s = w.sessions.at(si);
    if (bid != 0xFFFF) w.br.release(bid);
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
    if (s.recv_armed) w.cancelFor(s, recvUd(si, s.gen));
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
        if (!s.recv_armed) armUpstreamRecv(w, si);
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
