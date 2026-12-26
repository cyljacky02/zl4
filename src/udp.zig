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
const net_limit = @import("net_limit.zig");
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

const MSG_TRUNC: u32 = linux.MSG.TRUNC;
const RECVMSG_HDR = @sizeOf(linux.io_uring_recvmsg_out);
const NAME_RESERVED = @sizeOf(posix.sockaddr.in6);
/// Of every UDP SEND and SENDMSG. With MSG_DONTWAIT the ring makes one attempt
/// as it takes the entry and does not poll for room: a full send buffer
/// completes it with EAGAIN, whether or not the socket is O_NONBLOCK. (So does
/// a full queue of packets that wait for an IPsec policy.)
///
/// A datagram that waited there would keep one of the worker's relay buffers
/// meanwhile. Behind this host's own congested egress enough of them left no
/// listener, TCP or UDP, a buffer to receive into: replies soon, because every
/// client of a listener shares its socket, and requests too once 128 flows
/// were blocked, each with a socket of its own. So the kernel tries once, and
/// a datagram without room is dropped whole and counted (`onSendDone`).
const SEND_FLAGS = wrk.MSG_NOSIGNAL | linux.MSG.DONTWAIT;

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
    if (found) |idx| w.sessions.at(idx).last_ms = w.now;
    // The kernel's verdict for this direction: recvmsg reports a datagram
    // longer than the room left after the header and the address. Its client
    // is not silent, but it opens no flow.
    if ((out.flags & MSG_TRUNC) != 0) return reject(w, .up, bid, .oversized);
    // Opening a flow is three entries: its receive, the look and the request
    // (`ask`). Without room for them a flow, and its source port, would be
    // there whose first request never left.
    if (found == null and !w.ensureSqRoom(3)) return reject(w, .up, bid, .submission);
    const si = found orelse admitSession(w, lid, key, &from) catch
        return reject(w, .up, bid, .admission);
    const s = w.sessions.at(si);

    var op: linux.io_uring_sqe = undefined;
    op.prep_send(s.fd_up, w.br.data(bid)[payload_off..][0..len], SEND_FLAGS);
    const ud: UD = .{ .op = .udp_send_up, .idx = @intCast(si), .gen = s.gen, .aux = bid };
    // Nothing asked and nothing in flight: this is the first request, or
    // the first after one the kernel did not send.
    const queued = if (s.asked or s.inflight != 0) w.submitFor(s, ud, op) else ask(w, s, ud, op);
    if (!queued) return reject(w, .up, bid, .submission);
    w.stats.udp(.up).pending.add(1);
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

/// Count one refused new flow once, under its bounded reason (#188). The flow's
/// next datagram asks again.
fn refuse(w: *Worker, why: metrics.UdpRefusal) error{Refused} {
    w.stats.udp_flows_refused.inc(why);
    return error.Refused;
}

/// Why no socket could be had, as a refusal's reason.
fn noSocket(e: (sys.FlowSocketError || reuse.Ports.AtLimit)) metrics.UdpRefusal {
    return switch (e) {
        error.PortLimit => .source_port_limit,
        error.DescriptorsUnavailable => .descriptors,
        error.MemoryUnavailable => .memory,
        error.Sys => .socket,
    };
}

/// No local source port or address for the flow. While ports of ended flows
/// rest, on any worker, it is their rest that leaves none: the reuse distance's
/// refusal, and no shortage a wider range alone explains.
fn refuseSource(w: *Worker) error{Refused} {
    for (w.shared.stats) |*st| {
        if (st.udp_ports_resting.get() > 0) return refuse(w, .reuse_distance);
    }
    return refuse(w, .source);
}

/// Names the network that is over its rate now: at most a line in ten seconds
/// for each listener, so that a flood is no flood of lines.
fn announceNet(w: *Worker, lid: u16, limit: *const net_limit.NetLimit, key: sys.Addr) void {
    var nb: [80]u8 = undefined;
    var lb: [64]u8 = undefined;
    const text = "listen udp {s}: {s} opens more than {d} new flows a second (net_new_flows); {s}. {d} beyond their network's rate so far, over all networks";
    const args = .{ w.listeners[lid].cfg.label(&lb), net_limit.Net.of(key).str(&nb), limit.per_second };
    const so_far = limit.over.load(.monotonic);
    // Only counted, it may be what the site always has: one NAT, say.
    if (limit.refuse) sys.warn(text, args ++ .{ "refused until it slows down, its open flows are served", so_far }) else sys.info(text, args ++ .{ "only counted, net_new_flows_refuse is off", so_far });
}

/// Opens a session for a new flow, or refuses and counts the refusal once under
/// its bounded reason (`refuse`); the caller drops the datagram, also once.
/// Until commit, neither lookup nor the kernel knows about the provisional
/// slot, so the errdefers below are its complete rollback (no async
/// references).
fn admitSession(w: *Worker, lid: u16, key: sys.Addr, from: *const pktinfo.Source) error{Refused}!u32 {
    if (w.draining) return refuse(w, .draining);
    // What has rested is anyone's, before the kernel is asked for a port:
    // more is freed than this flow takes. While this run or its worker must
    // wait for a rest to end, the kernel is not asked.
    freePorts(w, 2);
    if (w.ports.waits(w.now) or w.ports.full()) return refuse(w, .reuse_distance);
    // Before anything is taken for the flow: a flood from one network ends
    // here for the price of a look at two cells. Not while no flow at all can
    // be had: that would spend its network's rate on clients that only retry.
    if (w.shared.net_limits.len > 0) if (w.shared.net_limits[lid]) |limit| if (limit.take(key, w.now) == .over) {
        if (limit.mayAnnounce(w.now)) announceNet(w, lid, limit, key);
        if (limit.refuse) return refuse(w, .net_limit);
    };
    // The credit of the listener's `max_source_ports` before anything is taken
    // for the flow: at the limit a flood's datagram ends here. A port that has rested on another worker is still counted until
    // that worker frees it, at the latest by its next tick (`tick`), or one of
    // the next if more than PORTS_PER_TICK are due there: so long can this
    // refuse a flow for which there is room.
    if (!w.ports.claim(lid)) return refuse(w, .source_port_limit);
    var claimed = true; // until `settle` takes it over with the socket
    errdefer if (claimed) w.ports.unclaim(lid);
    const si = w.sessions.alloc() orelse {
        w.stats.conns_rejected.inc();
        return refuse(w, .sessions);
    };
    errdefer {
        w.sessions.free(si);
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

    const l = &w.listeners[lid];
    const hash_key = if (l.cfg.balance == .hash) key.hashIp() else 0;
    const bi = l.sel.pick(&w.rng, hash_key, upstream.NO_SERVER) orelse return refuse(w, .no_backend);
    s.backend = bi;

    const server = l.group.servers[bi];
    const family = Family.of(server.addr);
    // With no source port left, or few, the kernel's search for one stalls
    // every flow this worker has. While the last ones are being rested for
    // it is not asked, and the refusal is the one it would have given
    // (port_search.zig).
    const searches = &w.port_searches[@backingInt(family)];
    const began = sys.nowNs();
    if (!searches.mayAsk(began)) return refuseSource(w);
    // A socket the process or kernel cannot provide is the proxy's
    // shortage: counted by reason and the backend is not blamed. Descriptor
    // and memory shortages are not logged; any other socket failure
    // (`.socket`) is logged by `sys.fail`, once per refused datagram. The
    // flow's next datagram asks again.
    const opts: sys.UpstreamOpts = .{ .sndbuf = l.cfg.sendBuffer(), .rcvbuf = l.cfg.rcvbuf };
    var fd = sys.makeDatagramUpstream(server.addr.family, opts) catch |e| return refuse(w, noSocket(e));
    // Synchronous: no submission has named this descriptor yet.
    errdefer if (fd >= 0) sys.closeFd(fd);
    // Where the last search was long, the port behind the one it found is
    // tried first (port_search.zig), unless the table says that it is too
    // young: held, it would take a resting place and one of the flow's tries.
    // Taken, the socket is as it was, and the kernel is asked.
    const neighbour = &w.port_neighbours[@backingInt(family)];
    const guess = neighbour.take(&w.shared.automatic_ports);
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
                searches.asked(charged_from, search_at, sys.nowNs(), false);
                return refuseSource(w);
            },
            error.SourceUnavailable => return refuseSource(w),
            error.MemoryUnavailable => return refuse(w, .memory),
            error.DescriptorsUnavailable => return refuse(w, .descriptors),
            error.Sys => {
                w.stats.connect_failed.inc();
                l.group.reportFailure(bi);
                return refuse(w, .connect);
            },
        }
    };
    // The kernel gives no port away that this run holds, but it may give one
    // an earlier run used too recently. Then `fd` is another socket, or none
    // (-1).
    // The search this took is rested for like the kernel's own.
    claimed = false;
    const port = w.ports.settle(&fd, lid, server.addr, opts) catch |e| {
        searches.asked(charged_from, search_at, sys.nowNs(), true); // the ports were there
        return refuse(w, noSocket(e));
    };
    const ended = sys.nowNs();
    // The guess was no search, unless its port was too young after all (a
    // run beside this one can have used it since the look before the bind)
    // and `settle` has asked the kernel.
    const held = guessed and (port == guess or port == 0);
    if (held) neighbour.hit(guess.?) else {
        searches.asked(charged_from, search_at, ended, port != null);
        const long = ended -| search_at > port_search.FREE_NS;
        if (port) |p| neighbour.found(if (p != 0 or !long) p else (sys.localAddr(fd) catch sys.Addr{}).port, long);
    }
    if (port == null) return refuse(w, .reuse_distance);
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
        op.prep_send(fd, payload, SEND_FLAGS);
        op.off = @intFromPtr(&s.sa);
        op.splice_fd_in = @intCast(s.sa_len);
        break :sent w.submitFor(s, ud, op);
    };
    if (!queued) return reject(w, .down, bid, .submission);
    w.stats.udp(.down).pending.add(1);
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
        e.prep_sendmsg(r.fd, &m.msg, SEND_FLAGS);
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
            // No room, and it does not wait (`SEND_FLAGS`): shed, no error.
            if (err == .AGAIN) {
                w.stats.udp_dropped.inc();
                return work.failed.inc(.send_buffer_full);
            }
            w.stats.io_errors.inc();
            work.failed.inc(switch (err) {
                .MSGSIZE => .message_size,
                .NOBUFS, .NOMEM, .MFILE, .NFILE, .ADDRNOTAVAIL => .local_resource,
                else => .socket,
            });
        },
    }
}

// ---------------------------------------------------------------------------
// teardown
// ---------------------------------------------------------------------------

/// The table's free slots and the resting ports, read from what holds them
/// (#187).
pub fn noteHeld(w: *Worker) void {
    w.stats.udp_sessions_allocatable.set(@as(i64, w.sessions.cap) - w.sessions.live);
    w.stats.udp_ports_resting.set(w.ports.count());
}

pub fn closeSession(w: *Worker, si: u32) void {
    const s = w.sessions.at(si);
    if (s.state != .open) return;
    s.state = .closing;
    // Retiring until `maybeFree` frees the slot (#187): its operations are
    // still out.
    w.stats.udp_sessions_retiring.add(1);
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
fn restPort(w: *Worker, s: *Session) void {
    const fd = s.fd_up;
    s.fd_up = -1;
    _ = w.ports.keep(fd, s.lid, s.last_ms, w.now);
    noteHeld(w);
}

/// Free up to `most` ports that have rested, the one silent longest first.
pub fn freePorts(w: *Worker, most: u32) void {
    for (0..most) |_| {
        switch (w.ports.turn(w.now)) {
            .idle => return,
            .again => w.stats.udp_ports_rested_again.inc(),
            .freed => {},
        }
        noteHeld(w);
    }
}

fn maybeFree(w: *Worker, si: u32) void {
    const s = w.sessions.at(si);
    if (s.state != .closing or s.refs != 0) return;
    if (s.fd_up >= 0) restPort(w, s);
    if (s.acquired) {
        w.listeners[s.lid].group.release(s.backend);
        s.acquired = false;
    }
    w.sess_wheel.remove(w.sessions.items, si);
    s.state = .free;
    w.stats.udp_sessions_retiring.add(-1);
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
/// arena. Nothing runs the loop: `run` turns it for a bounded time as
/// `Worker.run` would, and a test can also take completions as they come and
/// dispatch them itself. Laid out in place, because the worker points into it.
const Relay = struct {
    cfg: config.Config,
    lc: config.Listener,
    servers: [1]config.Server,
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
        const client = try sys.makeUpstreamSocket(sys.Addr.AF_INET, false, .{});
        errdefer sys.closeFd(client);
        const local = try sys.localAddr(listen_fd);
        try sys.connectDatagram(client, local);

        self.* = .{
            .stall = false,
            .cfg = .{ .arena = std.heap.ArenaAllocator.init(std.testing.allocator) },
            .lc = .{ .proto = .udp, .addr = local, .idle_timeout_ms = idle_timeout_ms, .max_source_ports = 100 },
            .servers = .{.{ .addr = try sys.localAddr(backend) }},
            .group = undefined,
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
        try self.w.ports.init(&self.shared.ports, self.shared.port_limits);
        self.w.rng = pool.Rng.init(1);
        self.w.now = sys.nowMs();
    }

    /// A UDP socket on a loopback port nobody else has. Not `makeListener`:
    /// it sets SO_REUSEADDR, and between two UDP sockets that both do, Linux
    /// does not count a held port as taken when it chooses one for port 0.
    /// Now and then the listener and the backend had the same port, and the datagram went to the wrong one of the two.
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
        // Whatever was opened, moved, refused, rolled back or ended: each
        // port in use, retiring or resting is counted once, and no other
        // (#167).
        try std.testing.expectEqual(r.w.sessions.live + r.w.ports.count(), r.shared.port_limits[0].used.load(.monotonic));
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

/// The backend's view of a session: the session's own upstream address.
fn peerOf(fd: sys.fd_t, into: []u8) !struct { len: usize, peer: Relay.Peer } {
    var pfd = [_]linux.pollfd{.{ .fd = fd, .events = linux.POLL.IN, .revents = 0 }};
    if (linux.poll(&pfd, 1, 1000) != 1) return error.TestUnexpectedResult;
    var peer: Relay.Peer = .{ .sa = undefined, .len = @sizeOf(posix.sockaddr.storage) };
    const rc = linux.recvfrom(fd, into.ptr, into.len, 0, @ptrCast(&peer.sa), &peer.len);
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(rc));
    return .{ .len = rc, .peer = peer };
}

fn failedTotal(work: *const metrics.UdpWork) u64 {
    var n: u64 = 0;
    for (work.failed.counts) |c| n += c.get();
    return n;
}

/// What a flow's binding is made of, to show that it stayed as it was.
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

/// The lowest free descriptor number: a socket a refusal failed to give back
/// would hold it.
fn lowestFreeFd() !sys.fd_t {
    const rc = linux.dup(0);
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(rc));
    const fd: sys.fd_t = @intCast(rc);
    sys.closeFd(fd);
    return fd;
}

// A send whose outcome the worker has not seen when its flow ends settles once,
// on the session that queued it, which holds its slot until then. The client's
// next datagram opens another flow at once: that one never sends the old
// datagram again, and none of the old one's completions lands on it.
test "a flow that ends with a send unsettled settles it once, and its client's next flow is not touched by it" {
    try Relay.inChild(60_000, endWithSendUnsettled);
}

fn endWithSendUnsettled(r: *Relay) !void {
    _ = try r.open();
    const key = try sys.localAddr(r.client);
    const old = lookup(&r.w, 0, key, &.{}) orelse return error.TestUnexpectedResult;
    const up = r.stats.udp(.up);
    const settled = up.local_completed.get() + up.cancelled.get() + failedTotal(up);

    // The listener's completion for the datagram, dispatched alone: the send
    // is queued and has no outcome yet.
    try std.testing.expectEqual(@as(usize, 9), linux.write(r.client, "unsettled", 9));
    var cqes: [4]linux.io_uring_cqe = undefined;
    const got = try r.collect(50, &cqes);
    try std.testing.expectEqual(@as(usize, 1), got.len);
    r.w.dispatch(got[0]);
    try std.testing.expectEqual(@as(i64, 1), up.pending.get());
    closeSession(&r.w, old);
    try std.testing.expectEqual(@as(?u32, null), lookup(&r.w, 0, key, &.{}));
    const new = try admitSession(&r.w, 0, key, &.{});
    try std.testing.expect(new != old);
    try r.settle();

    var buf: [16]u8 = undefined;
    const first = try Relay.receiveAll(r.backend, 50, &buf);
    try std.testing.expect(first.count <= 1);
    if (first.count == 1) try std.testing.expectEqualStrings("unsettled", buf[0..first.len]);
    // Settled once, as a completion, a cancellation or a failure.
    try std.testing.expectEqual(settled + 1, up.local_completed.get() + up.cancelled.get() + failedTotal(up));
    try std.testing.expectEqual(@as(i64, 0), up.pending.get());
    try std.testing.expectEqual(@as(u32, 1), r.w.sessions.live);

    try std.testing.expectEqual(@as(usize, 4), linux.write(r.client, "next", 4));
    try r.settle();
    const second = try Relay.receiveAll(r.backend, 50, &buf);
    try std.testing.expectEqual(@as(usize, 1), second.count);
    try std.testing.expectEqualStrings("next", buf[0..second.len]);
    try std.testing.expectEqual(@as(?u32, new), lookup(&r.w, 0, key, &.{}));
    try std.testing.expectEqual(@as(u64, 0), r.stats.stale_gen.get());
    try std.testing.expectEqual(@as(u64, 0), r.stats.stale_free.get());
}

test "while no flow can be had, a client that retries does not spend its network's rate" {
    try Relay.inChild(60_000, struct {
        fn scenario(r: *Relay) !void {
            const limit = r.shared.net_limits[0].?;
            limit.per_second = 1;
            limit.refuse = true;
            const key = try sys.localAddr(r.client);
            r.shared.ports.after_ms = 60_000;
            r.shared.ports.opens_at_ms = r.w.now + 1000;
            for (0..50) |_| try std.testing.expectError(error.Refused, admitSession(&r.w, 0, key, &.{}));
            try std.testing.expectEqual(@as(u64, 50), r.stats.udp_flows_refused.get(.reuse_distance));
            try std.testing.expectEqual(@as(u64, 0), limit.over.load(.monotonic));
            r.w.now += 1001;
            _ = try admitSession(&r.w, 0, key, &.{});
        }
    }.scenario);
}

test "beyond its network's rate a new flow is served and counted, or refused: an open one is not looked at" {
    try Relay.inChild(60_000, struct {
        fn scenario(r: *Relay) !void {
            const limit = r.shared.net_limits[0].?;
            limit.per_second = 1; // so 10 at once
            var key = try sys.localAddr(r.client);
            const first = try admitSession(&r.w, 0, key, &.{});
            for (0..9) |_| try std.testing.expectEqual(net_limit.NetLimit.Verdict.within, limit.take(key, r.w.now));
            // Only counted.
            key.port +%= 1;
            _ = try admitSession(&r.w, 0, key, &.{});
            try std.testing.expectEqual(@as(u64, 1), limit.over.load(.monotonic));
            try std.testing.expectEqual(@as(u32, 2), r.w.sessions.live);
            // Refused, before a port or a slot is taken for it.
            limit.refuse = true;
            const fd_free = try lowestFreeFd();
            key.port +%= 1;
            try std.testing.expectError(error.Refused, admitSession(&r.w, 0, key, &.{}));
            try std.testing.expectEqual(@as(u64, 1), r.stats.udp_flows_refused.get(.net_limit));
            try std.testing.expectEqual(@as(u64, 2), limit.over.load(.monotonic));
            try std.testing.expectEqual(@as(u32, 2), r.w.sessions.live);
            try std.testing.expectEqual(fd_free, try lowestFreeFd());
            try std.testing.expectEqual(@as(?u32, first), lookup(&r.w, 0, try sys.localAddr(r.client), &.{}));
            // Another network has its own.
            key.ip[2] +%= 1;
            _ = try admitSession(&r.w, 0, key, &.{});
            try std.testing.expectEqual(@as(u32, 3), r.w.sessions.live);
        }
    }.scenario);
}

// #188. A refused flow is counted once, blames no backend and leaves nothing
// behind; the same client is served once what was short is there again.
test "a flow refused for want of a session slot or a descriptor leaves nothing behind, and is served once there is one" {
    try Relay.inChild(60_000, shortageRefusesFlow);
}

fn shortageRefusesFlow(r: *Relay) !void {
    r.w.armListener(0);
    var clients: [5]sys.fd_t = undefined;
    for (&clients) |*fd| {
        fd.* = try sys.makeUpstreamSocket(sys.Addr.AF_INET, false, .{});
        try sys.connectDatagram(fd.*, r.listeners[0].local);
    }
    const refused = &r.stats.udp_flows_refused;
    var buf: [16]u8 = undefined;
    // The table has four slots.
    const fd_free = try lowestFreeFd();
    for (clients) |fd| try std.testing.expectEqual(@as(usize, 2), linux.write(fd, "hi", 2));
    try r.settle();
    try std.testing.expectEqual(@as(usize, 4), (try Relay.receiveAll(r.backend, 1000, &buf)).count);
    try std.testing.expectEqual(@as(u32, 4), r.w.sessions.live);
    try std.testing.expectEqual(@as(u64, 1), refused.get(.sessions));
    try std.testing.expectEqual(@as(u64, 1), r.stats.conns_rejected.get());
    try std.testing.expectEqual(fd_free + 4, try lowestFreeFd());
    // One flow ends: its slot is there, but no descriptor is.
    const last = try sys.localAddr(clients[4]);
    closeSession(&r.w, lookup(&r.w, 0, try sys.localAddr(clients[0]), &.{}).?);
    try r.settle();
    var limit: linux.rlimit = undefined;
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.getrlimit(.NOFILE, &limit)));
    const tight: linux.rlimit = .{ .cur = @intCast(try lowestFreeFd()), .max = limit.max };
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.setrlimit(.NOFILE, &tight)));
    const got = admitSession(&r.w, 0, last, &.{});
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.setrlimit(.NOFILE, &limit)));
    try std.testing.expectError(error.Refused, got);
    try std.testing.expectEqual(@as(u64, 1), refused.get(.descriptors));
    try std.testing.expectEqual(@as(u32, 3), r.w.sessions.live);
    try std.testing.expectEqual(@as(u32, 3), r.group.state[0].active.load(.monotonic));
    try std.testing.expectEqual(@as(u32, 0), r.group.state[0].consec_fail.load(.monotonic));
    try std.testing.expectEqual(@as(u64, 0), r.stats.connect_failed.get());

    try std.testing.expectEqual(@as(usize, 5), linux.write(clients[4], "again", 5));
    try r.settle();
    const n = (try Relay.receiveOne(r.backend, 1000, &buf)) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("again", buf[0..n]);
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
    try std.testing.expectEqual(@as(u32, 0), r.group.state[0].consec_fail.load(.monotonic));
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
    try r.w.ports.init(&r.shared.ports, r.shared.port_limits);
    var limit: linux.rlimit = undefined;
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.getrlimit(.NOFILE, &limit)));
    const tight: linux.rlimit = .{ .cur = @intCast(try lowestFreeFd() + 1), .max = limit.max };
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.setrlimit(.NOFILE, &tight)));
    const got = admitSession(&r.w, 0, try sys.localAddr(r.client), &.{});
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.setrlimit(.NOFILE, &limit)));
    try std.testing.expectError(error.Refused, got);
    try std.testing.expectEqual(@as(u32, 1), r.w.ports.count());
    try std.testing.expectEqual(@as(u64, 0), r.stats.udp_flows_refused.get(.reuse_distance));
    try std.testing.expectEqual(@as(u64, 1), r.stats.udp_flows_refused.get(.descriptors));
    try std.testing.expectEqual(@as(u32, 0), r.w.sessions.live);
}

// #167. Whatever stands in the way of a flow once its port is claimed, the claim
// is given back, once: `runScenario` counts. What other scenarios refuse for,
// they refuse with a claim as well.
test "a flow refused after its claim on a source port gives it back" {
    const E = linux.E;
    inline for (.{
        .{ E.ACCES, metrics.UdpRefusal.connect },
        .{ E.NOBUFS, metrics.UdpRefusal.memory },
        .{ E.ADDRNOTAVAIL, metrics.UdpRefusal.source },
        .{ E.NFILE, metrics.UdpRefusal.descriptors },
        .{ E.AGAIN, metrics.UdpRefusal.source },
    }) |case| try Relay.inChild(60_000, struct {
        fn scenario(r: *Relay) !void {
            try intercept(.connect, linux.SECCOMP.RET.ERRNO | @as(u32, @backingInt(case[0])));
            const got = admitSession(&r.w, 0, try sys.localAddr(r.client), &.{});
            if (got) |_| return error.TestUnexpectedResult else |_| {}
            try std.testing.expectEqual(@as(u64, 1), r.stats.udp_flows_refused.get(case[1]));
            try std.testing.expectEqual(@as(u32, 0), r.shared.port_limits[0].used.load(.monotonic));
        }
    }.scenario);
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
        const got = admitSession(&r.w, 0, key, &.{});
        const ended = sys.nowNs();
        try std.testing.expectError(error.Refused, got);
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
    try r.w.ports.init(&r.shared.ports, r.shared.port_limits);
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
        const got = admitSession(&r.w, 0, key, &.{});
        const ended = sys.nowNs();
        try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.setrlimit(.NOFILE, &limit)));
        try std.testing.expectError(error.Refused, got);
        try std.testing.expectEqual(@as(u64, tries), r.stats.udp_flows_refused.get(.descriptors));
        try std.testing.expectEqual(@as(u16, 0), r.w.port_neighbours[0].port); // it was tried
        if (searches.ask_at < ended + half_cap * port_search.REST_FOUND) return;
    }
    return error.TestUnexpectedResult;
}

test "a drain right after a flow ended ends at once, with its last completions still out" {
    try Relay.inChild(60_000, drainAfterEnd);
}

fn drainAfterEnd(r: *Relay) !void {
    _ = try r.open();
    const key = try sys.localAddr(r.client);
    closeSession(&r.w, (try Binding.of(r, key)).si);
    _ = try admitSession(&r.w, 0, key, &.{});
    try std.testing.expectEqual(@as(u32, 2), r.w.sessions.live);
    try std.testing.expectEqual(@as(u32, 10_000), r.cfg.drain_timeout_ms);
    r.stop.store(true, .release);
    const began = sys.nowMs();
    try std.testing.expectEqual(Worker.RunEnd.drained, r.w.run());
    try std.testing.expect(sys.nowMs() - began < 2_000);
    try std.testing.expectEqual(@as(u32, 0), r.w.sessions.live);
}

// The stop, with everything in its way at once: a reply in the ring that the
// kernel stops short of at each submit, so the listener's descriptor has to
// wait (ADR-0006), and a port at rest (#187). Neither holds the drain, and the
// port is nobody's until the process has gone.
test "a stop ends at once with a reply still queued and a port at rest" {
    try Relay.inChild(60_000, stopWithPortAtRest);
}

fn stopWithPortAtRest(r: *Relay) !void {
    const w = &r.w;
    r.shared.ports = .{ .after_ms = 60_000 };
    try w.ports.init(&r.shared.ports, r.shared.port_limits);
    const left = sys.Addr.fromSockaddr(&(try r.open()).sa).port;
    const key = try sys.localAddr(r.client);
    closeSession(w, (try Binding.of(r, key)).si);
    try r.settle(); // its last completions come, and its port rests
    try std.testing.expectEqual(@as(u32, 1), w.ports.count());

    try std.testing.expectEqual(@as(usize, 4), linux.write(r.client, "next", 4));
    try r.settle();
    var buf: [16]u8 = undefined;
    const next = try peerOf(r.backend, &buf);
    const second = sys.Addr.fromSockaddr(&next.peer.sa).port;
    try std.testing.expectEqual(@as(usize, 4), linux.sendto(r.backend, "back", 4, 0, @ptrCast(&next.peer.sa), next.peer.len));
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
    try std.testing.expectEqual(@as(u32, 0), w.br.held);
    // Both flows' ports rest on; the next run is told since when.
    try std.testing.expectEqual(@as(u32, 2), w.ports.count());
    for ([_]u16{ left, second }) |port| {
        const other = try sys.makeDatagramUpstream(sys.Addr.AF_INET, .{});
        defer sys.closeFd(other);
        try std.testing.expectError(error.Sys, sys.bind(other, .{ .family = sys.Addr.AF_INET, .port = port }));
    }
}
