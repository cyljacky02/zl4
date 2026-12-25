//! tcp.zig — the TCP relay state machine.
//!
//! A connection is two independent half-duplex pipelines (`Dir`): direction 0
//! carries client→upstream, direction 1 carries upstream→client. Each owns one
//! multishot receive and at most one in-flight send, so flow control is a
//! purely local decision and neither half can starve the other. A direction's
//! send side, from its backlog to its zero-copy slots, is its `SendPipeline`
//! (send_pipeline.zig); this file drives it with the relay's events.
//!
//! Lifetime is reference counted against outstanding submissions. A connection
//! is returned to the pool only once every SQE that named it has produced its
//! final completion, which makes use-after-free structurally impossible even
//! with multishot receives, zero-copy notifications and cancellations racing
//! each other. `Worker.submitFor` takes the reference as it submits, and
//! `dispatch` drops it once the completion's handler has returned.

const std = @import("std");
const sys = @import("sys.zig");
const pool = @import("pool.zig");
const rearm = @import("rearm.zig");
const upstream = @import("upstream.zig");
const proxyproto = @import("proxyproto.zig");
const wrk = @import("worker.zig");
const port_search = @import("port_search.zig");
const evidence = @import("evidence.zig");
const send_pipeline = @import("send_pipeline.zig");

const linux = sys.linux;
const Worker = wrk.Worker;
const UD = wrk.UD;
const NIL = pool.NIL;
const SendPipeline = send_pipeline.SendPipeline;

/// Kept as an alias for connection-layout and worker fixtures.
pub const ZC_SLOTS = send_pipeline.ZC_SLOTS;

pub const State = enum(u8) { free = 0, connecting, active, closing };

pub const Flags = packed struct(u8) {
    /// Source half-closed.
    eof: bool = false,
    /// shutdown(dst, SHUT_WR) already issued.
    fin_sent: bool = false,
    /// Receive intentionally stopped: the peer is not draining fast enough.
    paused: bool = false,
    _rsv: u5 = 0,
};

/// Whether the kernel may have kept a reset to itself (#185).
///
/// A multishot receive reads on while the socket has more, and each completion
/// says so (`IORING_CQE_F_SOCK_NONEMPTY`). After every 33rd of those since it
/// was armed (`MULTISHOT_MAX_RETRY`, io_uring/net.c, 6.12 to 7.4) it is
/// queued to run again, and has by then used up the wake-up of a reset that
/// had come before. If the run then finds the last bytes, the kernel waits for
/// a wake-up that will not come. (An end of stream counts as more waiting.)
pub const Requeue = packed struct(u8) {
    more: u7 = 0,
    /// Queued to run again, and the socket not found empty since.
    again: bool = false,

    /// One completion with data. Returns whether to look for a reset
    /// (`sys.peek`).
    fn look(self: *Requeue, more_waiting: bool) bool {
        if (!more_waiting) {
            defer self.again = false;
            return self.again;
        }
        self.more += 1;
        if (self.more == 33) self.* = .{ .again = true };
        return false;
    }
};

pub const Dir = struct {
    /// The send side: the backlog, the zero-copy slots and what they hold.
    send: SendPipeline = .{},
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
    flags: Flags = .{},
    requeue: Requeue = .{},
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
    /// The ring refused a submission for this connection; the next lap
    /// asks again for what its state still asks for (`retry`).
    refused: bool = false,
    /// A connect is in flight, its completion still to come. `.connecting`
    /// cannot say so once teardown has begun, and a connect the ring refused
    /// leaves a connection connecting with none.
    connect_armed: bool = false,
    /// When it was given to the ring, the low bits of the worker's clock.
    connect_ms: u16 = 0,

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
/// What direction `dir`'s send pipeline needs of the worker and connection
/// `ci` for one event. References are observed here, never owned by the pipeline.
pub fn sendEnv(w: *Worker, ci: u32, dir: u1) send_pipeline.Env {
    const c = w.conns.at(ci);
    return .{
        .br = &w.br,
        .sends = &w.sends,
        .stats = w.stats,
        .refs = &c.refs,
        .connection = ci,
        .generation = c.gen,
        .direction = dir,
        .trace = if (wrk.evidence_enabled) &w.trace else {},
    };
}

/// Evidence for a buffer the receive side takes and gives back itself, which
/// the send pipeline never owns.
fn recordReceived(w: *Worker, kind: evidence.Kind, ci: u32, dir: u1, bid: u16, bytes: u32, ownership: evidence.Ownership) void {
    if (!wrk.evidence_enabled) return;
    _ = w.conns.at(ci).dirs[dir].send.record(sendEnv(w, ci, dir), .{
        .kind = kind,
        .buffer_id = bid,
        .payload_bytes = bytes,
        .ownership = ownership,
        .pin_count = w.br.pins[bid],
    });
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
        .tcp_close => {}, // whatever it answered, the descriptor is gone (ADR-0006)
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
    // An owned listener is shut down when the drain begins, so a connection
    // reaching here afterwards was accepted before it, and is refused with
    // the rest. A borrowed listener stays listening for its holder, and its
    // accept runs until the drain's cancel lands: the connection it took is
    // already out of the holder's backlog, where a successor would have
    // found it, so it is relayed like any connection the drain lets finish.
    if (w.draining and !w.listeners[lid].borrowed) {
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

    // With no source port left towards a backend, the kernel's search for
    // one stalls every flow this worker has. It is asked again only now and
    // then, and a connect in between is refused as the kernel would have
    // refused it (port_search.zig).
    if (!w.connect_searches.mayAsk(l.sel.port_ask_at[bi], w.now)) return connectRefused(w, ci);

    const family = l.group.servers[bi].addr.family;
    const fd = sys.makeUpstreamSocket(family, true, .{
        .nodelay = l.cfg.nodelay,
        .keepalive = l.cfg.keepalive,
        .sndbuf = l.cfg.sendBuffer(),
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
/// and the next lap connects them (`connectAgain`) rather than choosing anew.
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
    if (!submitted) return;
    c.connect_armed = true;
    c.connect_ms = @truncate(w.now);
    const ask_at = &l.sel.port_ask_at[c.backend];
    if (ask_at.* != 0) w.connect_searches.rest(ask_at, w.now);
}

/// Ask again for a connect the ring refused, on the socket and to the backend
/// it chose, unless source ports towards that backend ran out meanwhile and
/// are being rested for: one lap asks for every connect a refusal held back,
/// and each would search for a port in vain (port_search.zig).
fn connectAgain(w: *Worker, ci: u32) void {
    const c = w.conns.at(ci);
    if (w.connect_searches.mayAsk(w.listeners[c.lid].sel.port_ask_at[c.backend], w.now)) return connectUpstream(w, ci);
    // No submission names it: the ring refused the only one that would have.
    sys.closeFd(c.fd_u);
    c.fd_u = -1;
    connectRefused(w, ci);
}

/// Errnos with which this host, not the backend, refused a connect.
pub fn isLocalConnectRefusal(e: linux.E) bool {
    return switch (e) {
        .ADDRNOTAVAIL, .AGAIN, .NOBUFS, .NOMEM => true,
        else => false,
    };
}

/// A connect was refused, by the backend, by this host, or by this worker
/// without asking: try another backend while tries are left. At most
/// `retries` deep, no more than the listener has servers.
fn connectRefused(w: *Worker, ci: u32) void {
    const c = w.conns.at(ci);
    if (c.tries < w.listeners[c.lid].cfg.retries) {
        c.tries += 1;
        w.stats.connect_retried.inc();
        startConnect(w, ci);
        return;
    }
    w.stats.connect_failed.inc();
    beginClose(w, ci);
}

fn onConnect(w: *Worker, ci: u32, cqe: linux.io_uring_cqe) void {
    const c = w.conns.at(ci);
    // A connect completes once, so this is its final completion.
    c.connect_armed = false;
    if (c.state != .connecting) return;

    const l = &w.listeners[c.lid];
    if (cqe.res < 0) {
        // A connect this host could not issue (no source port, no socket
        // memory) says nothing about the backend: it is retried elsewhere
        // like any failure, but it is not a vote to eject the backend (#169).
        if (!isLocalConnectRefusal(cqe.err())) l.group.reportFailure(c.backend);
        const ask_at = &l.sel.port_ask_at[c.backend];
        if (cqe.err() == .ADDRNOTAVAIL) {
            const took = @as(u16, @truncate(w.now)) -% c.connect_ms;
            w.connect_searches.refused(ask_at, took, w.now);
        } else ask_at.* = 0;
        if (c.fd_u >= 0) {
            sys.closeFd(c.fd_u);
            c.fd_u = -1;
        }
        return connectRefused(w, ci);
    }

    l.sel.port_ask_at[c.backend] = 0;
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
    // The header's destination is the address the client reached. A listener
    // bound to the wildcard has none of its own to announce (`l.local` is
    // 0.0.0.0 or ::, which is what the backend used to be told), so the
    // accepted socket is asked: one getsockname, on such listeners only.
    const reached = if (l.local.isUnspecified()) sys.localAddr(c.fd_c) catch l.local else l.local;
    const hdr = proxyproto.encode(
        &buf,
        if (l.cfg.proxy_protocol == .v1) .v1 else .v2,
        .stream,
        c.peer,
        reached,
    );
    var off: usize = 0;
    while (off < hdr.len) {
        const rc = linux.write(c.fd_u, hdr.ptr + off, hdr.len - off);
        switch (linux.errno(rc)) {
            .SUCCESS => off += rc,
            .INTR => {},
            else => {
                w.stats.io_errors.inc();
                cut(w, ci);
                return false;
            },
        }
    }
    return true;
}

// ---------------------------------------------------------------------------
// receive
// ---------------------------------------------------------------------------

/// The full buffers' worth of bytes one direction receives before it is asked
/// for again, in the next lap. Reads that leave their buffers part empty take
/// more of them; that needs bytes to go on arriving between one read and the
/// next, since a read takes all there is. Without a limit the kernel runs a
/// receive that has more to read up to 40 times in one enter, 33 buffers each
/// time: since 7.2 it takes what is queued meanwhile in the same run. On 7.3.11 one stream at full
/// speed then held 1,289 buffers and sixteen the whole arena, and the p99 of
/// a quiet relay beside them was 2.8 and 9.2 ms. With 16 it is 0.2 and 2.6 ms,
/// for 15 % less throughput of sixteen streams and 13 % more of one; 8 is no
/// quicker, and 32 is slower by a third and carries 4 % more.
pub const recv_turn = 16;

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
    op.splice_fd_in = @intCast(recv_turn * w.br.bsize); // `optlen`: all it receives before it ends
    if (w.submitFor(c, recvUd(ci, dir, c.gen), op)) {
        d.arm.submitted();
        d.requeue = .{};
    }
}

/// Correlation only: buffer_owned/released are the ownership mutations.
fn recordPausedArrival(w: *Worker, ci: u32, dir: u1, bid: u16, bytes: u32, cqe: linux.io_uring_cqe, pause_sequence: ?u64) void {
    if (!wrk.evidence_enabled) return;
    _ = w.conns.at(ci).dirs[dir].send.record(sendEnv(w, ci, dir), .{
        .kind = .receive_after_pause,
        .buffer_id = bid,
        .payload_bytes = bytes,
        .ownership = .queued,
        .cause_sequence = pause_sequence,
        .result = cqe.res,
        .cqe_flags = cqe.flags,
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
                _ = d.send.record(sendEnv(w, ci, dir), .{
                    .kind = .receive_after_pause,
                    .cause_sequence = pause_sequence,
                    .result = cqe.res,
                    .cqe_flags = cqe.flags,
                });
            }
            cut(w, ci);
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
                recordReceived(w, .buffer_owned, ci, dir, bid, n, .queued);
                if (after_pause) recordPausedArrival(w, ci, dir, bid, n, cqe, pause_sequence);
                w.br.release(bid);
                recordReceived(w, .buffer_released, ci, dir, bid, n, .ring);
            } else {
                d.send.arrived(sendEnv(w, ci, dir), bid, n);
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
                    recordReceived(w, .buffer_owned, ci, dir, part.bid, part.len, .queued);
                    if (after_pause) recordPausedArrival(w, ci, dir, part.bid, part.len, cqe, pause_sequence);
                    w.br.release(part.bid);
                    recordReceived(w, .buffer_released, ci, dir, part.bid, part.len, .ring);
                } else {
                    d.send.arrived(sendEnv(w, ci, dir), part.bid, part.len);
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
            const lc = w.listeners[c.lid].cfg;
            if (d.send.queued >= lc.recv_high or d.send.held >= buffersHigh(w, lc)) pauseRecv(w, ci, dir);
            if (more and d.requeue.look(cqe.flags & linux.IORING_CQE_F_SOCK_NONEMPTY != 0) and c.state == .active) {
                switch (sys.peek(srcFd(c, dir))) {
                    .failed => |e| recvFailed(w, ci, dir, e),
                    // An end of stream the ring reports itself.
                    .nothing, .bytes, .end => {},
                }
            }
        }
    } else if (cqe.res == 0) {
        d.flags.eof = true;
        d.flags.paused = false;
        kick(w, ci, dir);
    } else {
        switch (cqe.err()) {
            // An ENOBUFS ends the receive like any other end: the re-arm
            // below parks it if userspace holds every buffer (rearm.zig).
            .NOBUFS, .CANCELED, .INTR, .AGAIN => {},
            else => |e| recvFailed(w, ci, dir, e),
        }
    }

    if (after_pause and cqe.res <= 0) {
        _ = d.send.record(sendEnv(w, ci, dir), .{
            .kind = .receive_after_pause,
            .payload_bytes = null,
            .cause_sequence = pause_sequence,
            .result = cqe.res,
            .cqe_flags = cqe.flags,
        });
    }
    // This receive operation is over, so its pause association ends here:
    // any completion of the receive armed below belongs to a later pause, if
    // one happens, and never to this one.
    if (wrk.evidence_enabled and !more) {
        d.evidence_pause_open = false;
        d.evidence_pause_sequence = 0;
    }
    if (more) return;
    const other = &c.dirs[1 - dir];
    if (c.state == .active and other.flags.eof and other.send.status() == .empty and !w.listeners[c.lid].cfg.half_close)
        return maybeFin(w, ci, 1 - dir);
    w.receiveEnded(Worker.connArm(ci, dir), wrk.outOfBuffers(cqe));
}

fn recvFailed(w: *Worker, ci: u32, dir: u1, e: linux.E) void {
    sys.debug("conn {d} dir {d} recv failed: {s}", .{ ci, dir, @tagName(e) });
    if (wrk.isPeerAbort(e)) w.stats.peer_resets.inc() else w.stats.io_errors.inc();
    cut(w, ci);
}

/// The buffers at which a direction stops receiving, whatever is in them:
/// four times what `recv_high` bytes fill. Bytes alone do not bound them
/// (#185): each short message of a stream takes a buffer of its own, and one
/// relay whose peer had stopped reading took a worker's whole arena with a
/// few hundred kilobytes. Bulk data fills its buffers better than a quarter
/// and meets the bound in bytes first, as before.
fn buffersHigh(w: *const Worker, lc: *const @import("config.zig").Listener) u32 {
    return @max(8, 4 * (lc.recv_high / w.br.bsize)); // config: at least two buffers of bytes
}

fn pauseRecv(w: *Worker, ci: u32, dir: u1) void {
    const c = w.conns.at(ci);
    const d = &c.dirs[dir];
    if (d.flags.paused) return;
    const pause_sequence = d.send.record(sendEnv(w, ci, dir), .{ .kind = .pause_requested });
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

// ---------------------------------------------------------------------------
// send
// ---------------------------------------------------------------------------

pub fn kick(w: *Worker, ci: u32, dir: u1) void {
    const c = w.conns.at(ci);
    const d = &c.dirs[dir];
    if (c.state != .active) return;
    switch (d.send.status()) {
        .busy => return,
        .empty => {
            maybeFin(w, ci, dir);
            return;
        },
        .ready => {},
    }
    const dst = dstFd(c, dir);
    if (dst < 0) return;

    // ADR-0017: with no notification owed, this kick lifts backoff even
    // when the ring refuses the send. Keep that transition before reserve.
    d.send.resumeIfUncharged();
    const Prepare = struct {
        pipeline: *SendPipeline,
        env: send_pipeline.Env,
        dst: sys.fd_t,
        threshold: u32,
        ud: UD,

        fn prepare(ctx: @This(), sqe: *linux.io_uring_sqe) UD {
            // Synchronous and no-fail: never reserve or enter the ring here.
            // submitForPrepared already owns the reference records observe.
            const aux = ctx.pipeline.submit(ctx.env, sqe, ctx.dst, ctx.threshold);
            var ud = ctx.ud;
            ud.aux = aux;
            return ud;
        }
    };
    const ud = sendUd(ci, dir, c.gen, send_pipeline.COPYING);
    _ = w.submitForPrepared(c, ud, Prepare{
        .pipeline = &d.send,
        .env = sendEnv(w, ci, dir),
        .dst = dst,
        .threshold = w.listeners[c.lid].cfg.zerocopy_min,
        .ud = ud,
    }, Prepare.prepare);
}

fn onSend(w: *Worker, ci: u32, dir: u1, slot: u16, cqe: linux.io_uring_cqe) void {
    const c = w.conns.at(ci);
    switch (c.dirs[dir].send.completed(sendEnv(w, ci, dir), slot, cqe)) {
        .sent => {
            c.last_ms = w.now;
            maybeUnpause(w, ci, dir);
            kick(w, ci, dir);
        },
        .released => {
            maybeUnpause(w, ci, dir);
            kick(w, ci, dir);
        },
        .retry => kick(w, ci, dir),
        .downgraded => {
            sys.err("worker {d}: kernel refused IORING_SEND_ZC_REPORT_USAGE on a zero-copy send (Linux 6.2 accepts it): zc_copied says nothing from here, zc_unreported counts", .{w.id});
            kick(w, ci, dir);
        },
        .cancelled => {},
        .failed => |e| {
            // Only a plain send fails with ENOMEM: the pipeline backs a
            // zero-copy one off instead.
            sys.debug("conn {d} dir {d} send failed: {s}{s}", .{ ci, dir, @tagName(e), if (e == .NOMEM) " (plain)" else "" });
            if (wrk.isPeerAbort(e)) w.stats.peer_resets.inc() else w.stats.io_errors.inc();
            cut(w, ci);
        },
    }
}

/// The one home for the un-pause policy: re-arm a paused receive once the
/// backlog — zero-copy pins included — has drained to half the bound. Two
/// completion paths drain `queued` (ordinary sends and zero-copy
/// notifications), and both must apply the same hysteresis.
fn maybeUnpause(w: *Worker, ci: u32, dir: u1) void {
    const c = w.conns.at(ci);
    const d = &c.dirs[dir];
    const lc = w.listeners[c.lid].cfg;
    if (d.flags.paused and d.send.queued <= lc.recv_high / 2 and d.send.held <= buffersHigh(w, lc) / 2) {
        d.flags.paused = false;
        armRecv(w, ci, dir);
    }
}

/// Propagate a half-close once everything already received has been forwarded.
fn maybeFin(w: *Worker, ci: u32, dir: u1) void {
    const c = w.conns.at(ci);
    const d = &c.dirs[dir];
    if (!d.flags.eof or d.send.status() != .empty or d.flags.fin_sent) return;

    const lc = w.listeners[c.lid].cfg;
    if (!lc.half_close) {
        // The relay ends here, and what the other direction has is lost. Some
        // of it may be in completions behind this one, where nothing shows
        // it. So its receive is cancelled first: its last completion comes
        // behind them, and leads here again (`onRecv`).
        const other = 1 - dir;
        if (c.dirs[other].arm.inFlight()) return w.cancelFor(c, recvUd(ci, other, c.gen));
        return forceClose(w, ci);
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

/// End a relay before its streams have ended: a peer aborted, an operation
/// failed, or a deadline came with bytes still to pass on. What a peer has by
/// then must not pass for the whole, so each socket is reset, and its peer
/// reads an error after it (#185). That is so with nothing held too: zl4
/// cannot see what the kernel lost, nor whether the stream was whole.
///
/// Not a socket whose peer has been sent its end of stream: that stream was
/// whole, and a reset would take back what the peer has not read of it.
fn cut(w: *Worker, ci: u32) void {
    const c = w.conns.at(ci);
    if (c.state == .active) for (&c.dirs, 0..) |*d, dir| {
        const fd = dstFd(c, @intCast(dir));
        if (fd >= 0 and !d.flags.fin_sent) sys.resetOnClose(fd);
    };
    beginClose(w, ci);
}

/// End a relay that is there at the drain deadline, or at the first end of
/// stream without `half_close`: cut if anything is left to pass on, held here
/// or not yet read, a reset included. An end of stream not yet read leaves
/// nothing. Bytes only pinned for a zero-copy notification are the kernel's
/// already.
pub fn forceClose(w: *Worker, ci: u32) void {
    const c = w.conns.at(ci);
    if (c.state == .active) for (&c.dirs, 0..) |*d, dir| {
        if (d.send.status() != .empty) return cut(w, ci);
        if (!d.flags.eof) switch (sys.peek(srcFd(c, @intCast(dir)))) {
            .bytes, .failed => return cut(w, ci),
            .nothing, .end => {},
        };
    };
    beginClose(w, ci);
}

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
/// marks the connection, and the next lap asks again (`retry`).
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
    if (c.dirs[0].send.inFlight()) |aux| w.cancelFor(c, sendUd(ci, 0, c.gen, aux));
    if (c.dirs[1].send.inFlight()) |aux| w.cancelFor(c, sendUd(ci, 1, c.gen, aux));
    if (c.connect_armed) w.cancelFor(c, .{ .op = .tcp_connect, .idx = @intCast(ci), .gen = c.gen });

    const close_ud = UD{ .op = .tcp_close, .idx = @intCast(ci), .gen = c.gen };
    if (c.fd_c >= 0 and w.closeFor(c, c.fd_c, close_ud)) c.fd_c = -1;
    if (c.fd_u >= 0 and w.closeFor(c, c.fd_u, close_ud)) c.fd_u = -1;
}

/// A cancel found no send, and one is in flight all the same: ask again.
///
/// The kernel tries a send that waited for room again when its socket has
/// some, and queues it as task work for that. Until the task work runs, it is
/// neither among the waiting nor with a kernel worker, which is where a cancel
/// looks. Each enter runs that work, so the send is found, or has ended, after
/// a few: the kernel gives it to a worker after 128 tries (APOLL_MAX_RETRY,
/// io_uring/poll.c), where a cancel finds it. So this does not go on for ever,
/// copying or not. No other operation needs it: a multishot receive stays
/// among the waiting while it is queued, and a connect that is tried again has
/// its answer, and ends.
pub fn cancelMissed(w: *Worker, ud: UD) void {
    // The cancel held no reference: the slot may be another connection's.
    if (ud.idx >= w.conns.cap) return;
    const c = w.conns.at(ud.idx);
    if (c.gen != ud.gen or c.state != .closing) return;
    if (c.dirs[ud.dir].send.inFlight()) |aux| w.cancelFor(c, sendUd(ud.idx, ud.dir, c.gen, aux));
}

fn maybeFree(w: *Worker, ci: u32) void {
    const c = w.conns.at(ci);
    if (c.state != .closing or c.refs != 0) return;
    // A socket whose close the ring refused is still this connection's: the
    // next lap closes it (`teardown`), and that close's completion frees.
    if (c.fd_c >= 0 or c.fd_u >= 0) return;

    // Safe now, and only now: no submission still names this object, so no
    // buffer it holds can still be under kernel control.
    for (&c.dirs, 0..) |*d, di| d.send.freed(sendEnv(w, ci, @intCast(di)));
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
/// from what its state still asks for. Each lap after a refusal comes here
/// once the ring takes entries again (`Worker.retryRefused`).
/// Asking again for a cancel the ring accepted earlier is harmless: one that
/// finds its target already gone completes `ENOENT`, and that is ignored.
pub fn retry(w: *Worker, ci: u32) void {
    const c = w.conns.at(ci);
    switch (c.state) {
        .free => {},
        .closing => teardown(w, ci),
        .connecting => if (!c.connect_armed) connectAgain(w, ci),
        .active => for (0..2) |i| {
            // A kick that finishes the relay begins closing it.
            if (c.state != .active) break;
            const dir: u1 = @intCast(i);
            const d = &c.dirs[dir];
            // A pause whose cancel was refused still has its receive armed.
            if (d.flags.paused and d.arm.inFlight()) w.cancelFor(c, recvUd(ci, dir, c.gen));
            armRecv(w, ci, dir);
            // Bytes that waited for the ring are the peer's only from here.
            if (d.send.status() == .ready) c.last_ms = w.now;
            kick(w, ci, dir);
        },
    }
}

/// `idle_timeout` ends a relay whose peers are silent, not one that waits for
/// zl4 (#185). The clock is not stopped while it waits: the deadline comes
/// when it would have, and what it finds then decides. Kept, the relay is
/// looked at again an `idle_timeout` later at most. Whatever ended the wait
/// was activity and started the clock again, so after a wait a silent peer
/// has one whole `idle_timeout`, as after any other byte. A send the kernel
/// has not taken yet is such a wait too, and holds the clock at its start
/// (`Worker.noteUntaken`).
///
/// It is judged once all that had arrived has been dispatched, so the socket
/// says what is left (`Worker.judge`).
///
/// Ended with bytes a peer has not taken, or that zl4 has not read, a stream
/// is `cut` short. A relay with nothing left to pass on ends with a FIN.
pub fn onTimeout(w: *Worker, ci: u32) void {
    const c = w.conns.at(ci);
    if (c.state == .free or c.state == .closing) return;
    const lc = w.listeners[c.lid].cfg;
    if (lc.idle_timeout_ms == 0) return;
    const idle = w.judged_at -| c.last_ms;
    if (idle < lc.idle_timeout_ms)
        return w.conn_wheel.push(w.conns.items, ci, lc.idle_timeout_ms - idle);
    if (!waitsForUs(w, ci)) {
        w.stats.timeouts.inc();
    } else if (!holdsForPeer(c)) {
        w.stats.local_waits.inc();
        return w.conn_wheel.push(w.conns.items, ci, lc.idle_timeout_ms);
    } else w.stats.local_wait_closed.inc();
    // Bytes left unread mean that it holds some too: without, it was kept.
    if (holdsForPeer(c)) cut(w, ci) else beginClose(w, ci);
}

/// Whether the relay waits for zl4 itself: for room in the ring to send what
/// it has received, or for a buffer to read what a peer has sent, an end of
/// stream included. The kernel says whether anything is there to read, so a
/// relay whose peers said nothing is idle however short zl4 is. A paused
/// direction waits for the peer that does not take what zl4 holds for it.
fn waitsForUs(w: *Worker, ci: u32) bool {
    const c = w.conns.at(ci);
    for (&c.dirs, 0..) |*d, i| {
        if (d.send.status() == .ready) return true;
        if (d.flags.paused or d.flags.eof) continue;
        if (sys.readable(srcFd(c, @intCast(i)))) return true;
    }
    return false;
}

/// Whether the relay holds buffers for a peer: bytes the kernel has been
/// given and the peer has not taken. Such a relay is not kept for what else
/// waits. It is part of the shortage, and relays like it could otherwise hold
/// the whole arena against each other for ever. One that is kept holds none.
fn holdsForPeer(c: *const Conn) bool {
    for (&c.dirs) |*d| if (d.send.queued > 0 and d.send.status() != .ready) return true;
    return false;
}

// ---------------------------------------------------------------------------
// tests
// ---------------------------------------------------------------------------

test "Conn stays compact across supported zero-copy slot layouts" {
    const expected_size: usize = switch (ZC_SLOTS) {
        4 => if (wrk.evidence_enabled) 232 else 160,
        8 => if (wrk.evidence_enabled) 328 else 192,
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
    // Linked or forced async, a close could be cancelled and leave its
    // descriptor open (ADR-0006).
    try std.testing.expectEqual(@as(u8, 0), s.flags);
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
    const backend: usize = if (connect.addr == @intFromPtr(&t.shared.backend_sa[0])) 0 else 1;
    try std.testing.expectEqual(@intFromPtr(&t.shared.backend_sa[backend]), connect.addr);
    try std.testing.expectEqual(@as(u64, t.shared.backend_salen[backend]), connect.off);
    try std.testing.expect(connect.flags & linux.IOSQE_IO_LINK != 0);
    const deadline = try t.expectSqe(.LINK_TIMEOUT);
    try std.testing.expectEqual(@intFromPtr(&t.shared.connect_ts[0]), deadline.addr);
    try std.testing.expectEqual(wrk.Op.deadline, UD.unpack(deadline.user_data).op);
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
    try std.testing.expectEqual(@as(u64, 5), t.shared.stats[0].bytes_up.get());
    try std.testing.expectEqual(@as(u64, 5), t.shared.stats[0].bytes_down.get());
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
    try std.testing.expectEqual(@as(u64, 192), t.shared.stats[0].zc_bytes.get());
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
    try std.testing.expectEqual(@as(u64, 1), t.shared.stats[0].zc_enomem.get());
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
    try std.testing.expectEqual(@as(u64, 1), t.shared.stats[0].backpressure.get());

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

// #185. Short messages that arrive one by one take a whole buffer each. With
// bytes alone to bound them, a relay whose peer has stopped reading held every
// buffer of the worker long before `recv_high`, and nothing else was served.
test "relay: short messages behind a peer that does not read pause the receive by the buffers they hold" {
    var t: TestWorker = undefined;
    // Two buffers' worth of bytes, so eight buffers.
    try t.init(.{ .recv_high = 2 * TestWorker.buffer_size });
    defer t.deinit();
    const r = try openRelay(&t);

    const first = t.arrive(r.recv(0), "0", true);
    const s = try expectSend(&t, .SEND, r, 0, 0xFFFF, t.w.br.data(first)[0..1]);
    for (0..6) |_| _ = t.arrive(r.recv(0), "m", true);
    try t.expectNoSqe();
    _ = t.arrive(r.recv(0), "m", true);
    const cancel = try expectCancel(&t, r.recv(0));
    try std.testing.expectEqual(@as(u64, 1), t.shared.stats[0].backpressure.get());
    try std.testing.expectEqual(@as(u32, 8), t.w.br.held);
    t.complete(cancel.user_data, 0, 0);
    t.fail(r.recv(0), .CANCELED, 0);
    try t.expectNoSqe();

    // The peer reads: one buffer back is not yet half, all of them are.
    t.complete(s.user_data, 1, 0);
    const rest = try t.expectSqe(.SENDMSG);
    try t.expectNoSqe();
    t.complete(rest.user_data, 7, 0);
    try std.testing.expectEqual(r.recv(0), (try t.expectSqe(.RECV)).user_data);
    try std.testing.expectEqual(@as(u32, 0), t.w.br.held);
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
    try std.testing.expectEqual(@as(u64, 1), t.shared.stats[0].peer_resets.get());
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

// #185. io_uring waits for a full socket by polling it, and gives up after 128
// wakes that led to nothing: the send, or the receive, then ends EAGAIN with
// nothing moved. Taken for a socket error, that closed a relay with a healthy,
// slow peer and cut its stream short.
test "relay: a send or a receive the kernel gives back with EAGAIN is asked for again, and the relay stays" {
    var t: TestWorker = undefined;
    try t.init(.{});
    defer t.deinit();
    const r = try openRelay(&t);
    const bid = t.arrive(r.recv(0), "data", true);
    const s = try expectSend(&t, .SEND, r, 0, 0xFFFF, t.w.br.data(bid)[0..4]);
    t.fail(s.user_data, .AGAIN, 0);
    try std.testing.expectEqual(State.active, r.state(&t));
    const again = try expectSend(&t, .SEND, r, 0, 0xFFFF, t.w.br.data(bid)[0..4]);
    try t.expectReleased(&.{});
    t.fail(r.recv(1), .AGAIN, 0);
    try std.testing.expectEqual(State.active, r.state(&t));
    try std.testing.expectEqual(r.recv(1), (try t.expectSqe(.RECV)).user_data);
    t.complete(again.user_data, 4, 0);
    try t.expectReleased(&.{bid});
    try t.expectNoSqe();
    try std.testing.expectEqual(@as(u64, 0), t.shared.stats[0].io_errors.get());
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
    try std.testing.expectEqual(@as(u64, 1), t.shared.stats[0].stale_free.get());
    try std.testing.expectEqual(@as(u64, 0), t.shared.stats[0].stale_gen.get());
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
    // The other receive ends first: its bytes may be behind this completion.
    const cancel = try expectCancel(&t, r.recv(1));
    try t.expectNoSqe();
    t.complete(cancel.user_data, 0, 0);
    t.fail(r.recv(1), .CANCELED, 0);
    const queued = [_]Sqe{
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
    try std.testing.expectEqual(@as(u64, 1), t.shared.stats[0].connect_retried.get());

    // Out of retries: the client is closed. The connect's final completion
    // ends its in-flight state, so no obsolete connect cancel is queued.
    t.fail(retried.user_data, .CONNREFUSED, 0);
    try std.testing.expectEqual(@as(u64, 1), t.shared.stats[0].connect_failed.get());
    const close = try t.expectSqe(.CLOSE);
    try std.testing.expectEqual(client, close.fd);
    try t.expectNoSqe();

    // The close is the last completion; until then the object stays live.
    try std.testing.expectEqual(@as(u32, 1), t.w.conns.live);
    t.complete(close.user_data, 0, 0);
    try std.testing.expectEqual(@as(u32, 0), t.w.conns.live);
}

test "relay: a backend without a source port is asked again once a rest, by one connect, and the other backend takes the rest" {
    var t: TestWorker = undefined;
    try t.init(.{ .retries = 1, .balance = .round_robin });
    defer t.deinit();
    const stats = &t.shared.stats[0];
    const accept = struct {
        /// Accept a client; the one connect the ring is asked for.
        fn next(w: *TestWorker) !Sqe {
            _ = try acceptClient(w);
            const connect = try w.expectSqe(.CONNECT);
            _ = try w.expectSqe(.LINK_TIMEOUT);
            try w.expectNoSqe();
            return connect;
        }
    }.next;

    _ = try acceptClient(&t);
    const first = try t.expectSqe(.CONNECT);
    _ = try t.expectSqe(.LINK_TIMEOUT);
    t.fail(first.user_data, .ADDRNOTAVAIL, 0);
    const other = try t.expectSqe(.CONNECT);
    _ = try t.expectSqe(.LINK_TIMEOUT);
    try std.testing.expect(other.addr != first.addr);

    // Round robin picks it for connections after that: none is sent there.
    for (0..4) |_| try std.testing.expectEqual(other.addr, (try accept(&t)).addr);
    try std.testing.expect(stats.connect_retried.get() > 1);
    try std.testing.expectEqual(@as(u64, 0), stats.connect_failed.get());

    // After a rest one connection asks, and only one.
    t.w.now += port_search.CONNECT_REST_MS;
    var asked: ?Sqe = null;
    for (0..4) |_| {
        const connect = try accept(&t);
        if (connect.addr != first.addr) continue;
        try std.testing.expect(asked == null);
        asked = connect;
    }
    // It finds a port: the backend takes its share again.
    t.complete(asked.?.user_data, 0, 0);
    for ([_]u1{ 0, 1 }) |_| _ = try t.expectSqe(.RECV);
    var shared: u32 = 0;
    for (0..4) |_| shared += @intFromBool((try accept(&t)).addr == first.addr);
    try std.testing.expect(shared > 1);
}

test "relay: with no source port towards any backend a client is closed without another search, and no connect is the backend's failure" {
    var t: TestWorker = undefined;
    try t.init(.{ .retries = 0, .balance = .round_robin });
    defer t.deinit();
    const stats = &t.shared.stats[0];
    // Both backends lose their ports, each by its own search.
    for (0..2) |_| {
        _ = try acceptClient(&t);
        const connect = try t.expectSqe(.CONNECT);
        _ = try t.expectSqe(.LINK_TIMEOUT);
        t.fail(connect.user_data, .ADDRNOTAVAIL, 0);
        _ = try t.expectSqe(.CLOSE);
    }
    for (0..4) |_| {
        const client = try acceptClient(&t);
        const close = try t.expectSqe(.CLOSE);
        try std.testing.expectEqual(client, close.fd);
        try t.expectNoSqe();
    }
    try std.testing.expectEqual(@as(u64, 6), stats.connect_failed.get());
    for (t.shared.groups[0].state) |*s| try std.testing.expectEqual(@as(u32, 0), s.consec_fail.load(.monotonic));

    // One question for both, a rest later.
    t.w.now += port_search.CONNECT_REST_MS;
    _ = try acceptClient(&t);
    _ = try t.expectSqe(.CONNECT);
    _ = try t.expectSqe(.LINK_TIMEOUT);
    _ = try acceptClient(&t);
    _ = try t.expectSqe(.CLOSE);
    try t.expectNoSqe();
}

test "relay: a quiet backend without a source port is asked for though a busy one's clients always come first" {
    var t: TestWorker = undefined;
    try t.init(.{ .retries = 0, .balance = .round_robin });
    defer t.deinit();
    const noPort = struct {
        /// Accept the next client; whether its backend was asked for a port.
        /// There is none.
        fn next(w: *TestWorker) !bool {
            _ = try acceptClient(w);
            const first = (try w.nextSqe()).?;
            const asked = first.opcode == .CONNECT;
            if (asked) {
                _ = try w.expectSqe(.LINK_TIMEOUT);
                w.fail(first.user_data, .ADDRNOTAVAIL, 0);
            }
            const close = if (asked) try w.expectSqe(.CLOSE) else first;
            w.complete(close.user_data, 0, 0);
            return asked;
        }
    }.next;
    // Round robin sends the first client of each pair to one backend and the
    // second to the other. Both lose their ports.
    for (0..2) |_| try std.testing.expect(try noPort(&t));
    var asked: [2]u32 = @splat(0);
    for (0..10) |_| {
        t.w.now += port_search.CONNECT_REST_MS;
        for (&asked) |*n| n.* += @intFromBool(try noPort(&t));
    }
    // Half the turns each, and no more than one a rest together.
    try std.testing.expect(asked[1] >= 4);
    try std.testing.expect(asked[0] + asked[1] <= 11);
}

/// Give a relay's two sockets real peers, so that what the kernel would
/// report of them is real: `peers[0]` the client's end, `peers[1]` the
/// backend's.
fn connectPeers(r: TestRelay) ![2]sys.fd_t {
    var peers: [2]sys.fd_t = .{ -1, -1 };
    errdefer for (peers) |fd| sys.closeFd(fd);
    for ([_]sys.fd_t{ r.client, r.backend }, &peers) |fd, *peer| {
        var pair: [2]sys.fd_t = undefined;
        try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.socketpair(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.CLOEXEC | linux.SOCK.NONBLOCK, 0, &pair)));
        defer sys.closeFd(pair[0]);
        peer.* = pair[1];
        try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.dup2(pair[0], fd)));
    }
    return peers;
}

/// Hold every buffer that is free, as other relays' sends behind a slow peer
/// would. Returns how many of `bids` it filled.
fn holdFreeBuffers(t: *TestWorker, bids: *[TestWorker.buffers]u16) !usize {
    var n: usize = 0;
    while (t.w.br.available() > 0) : (n += 1) {
        bids[n] = t.nextFill();
        try std.testing.expect(t.w.br.noteConsumed(bids[n]));
        t.w.br.take(bids[n], 0, 0);
    }
    return n;
}

/// The worker's tick `ms` later, as its timeout completes: the kernel has had
/// what the laps before it queued.
fn tickAfter(t: *TestWorker, ms: u64) void {
    @import("test_worker.zig").kernelHas(&t.w);
    t.w.now += ms;
    t.fail((UD{ .op = .tick }).pack(), .TIME, 0);
    t.w.judgeNow();
}

// #185. A receive with no buffer to take waits for zl4, not for its peer. The
// peer's bytes, or its end of stream, sit in the socket meanwhile, and a relay
// closed then as idle is a stream cut short that nothing reports.
test "relay: idle_timeout does not end a relay whose peer's bytes or end of stream wait for a buffer" {
    for ([_]enum { bytes, end }{ .bytes, .end }) |waits| {
        var t: TestWorker = undefined;
        try t.init(.{ .idle_timeout_ms = 1000 });
        defer t.deinit();
        const r = try openRelay(&t);
        const peers = try connectPeers(r);
        defer for (peers) |fd| sys.closeFd(fd);

        var bids: [TestWorker.buffers]u16 = undefined;
        const held = try holdFreeBuffers(&t, &bids);
        t.fail(r.recv(0), .NOBUFS, 0);
        try t.expectNoSqe();
        switch (waits) {
            .bytes => try std.testing.expectEqual(@as(usize, 4), linux.write(peers[0], "held", 4)),
            .end => try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.shutdown(peers[0], linux.SHUT.WR))),
        }
        for (0..12) |_| tickAfter(&t, 250);
        try std.testing.expectEqual(State.active, r.state(&t));
        try std.testing.expectEqual(@as(u64, 0), t.shared.stats[0].timeouts.get());
        try std.testing.expectEqual(@as(u64, 3), t.shared.stats[0].local_waits.get());

        // The buffers come back: the receive is submitted, and what waited is
        // relayed.
        for (bids[0..held]) |bid| t.w.br.release(bid);
        t.w.publishBuffers();
        const rearmed = while (try t.nextSqe()) |s| {
            if (s.opcode == .RECV) break s; // past the ticks' own entries
        } else return error.TestExpectedSubmission;
        try std.testing.expectEqual(r.recv(0), rearmed.user_data);
        if (waits == .end) {
            t.complete(r.recv(0), 0, 0);
            var byte: [1]u8 = undefined;
            try std.testing.expectEqual(@as(usize, 0), linux.read(peers[1], &byte, 1));
            continue;
        }
        var got: [8]u8 = undefined;
        try std.testing.expectEqual(@as(usize, 4), linux.read(r.client, &got, got.len));
        const bid = t.arrive(r.recv(0), got[0..4], true);
        const s = try expectSend(&t, .SEND, r, 0, 0xFFFF, t.w.br.data(bid)[0..4]);
        try std.testing.expectEqualStrings("held", sentBytes(s));
        t.complete(s.user_data, 4, 0);

        // The clock runs from there again: a whole idle_timeout, no more.
        for (0..3) |_| tickAfter(&t, 250);
        try std.testing.expectEqual(State.active, r.state(&t));
        for (0..2) |_| tickAfter(&t, 250);
        try std.testing.expectEqual(State.closing, r.state(&t));
        try std.testing.expectEqual(@as(u64, 1), t.shared.stats[0].timeouts.get());
    }
}

// The same shortage excuses nobody whose peers said nothing: their relay ends
// when it would have without one.
test "relay: a relay with nothing waiting ends at idle_timeout though its receives wait for buffers" {
    var t: TestWorker = undefined;
    try t.init(.{ .idle_timeout_ms = 1000 });
    defer t.deinit();
    const r = try openRelay(&t);
    const peers = try connectPeers(r);
    defer for (peers) |fd| sys.closeFd(fd);

    var bids: [TestWorker.buffers]u16 = undefined;
    _ = try holdFreeBuffers(&t, &bids);
    for ([_]u1{ 0, 1 }) |dir| t.fail(r.recv(dir), .NOBUFS, 0);
    for (0..3) |_| tickAfter(&t, 250);
    try std.testing.expectEqual(State.active, r.state(&t));
    for (0..2) |_| tickAfter(&t, 250);
    try std.testing.expectEqual(State.closing, r.state(&t));
    try std.testing.expectEqual(@as(u64, 1), t.shared.stats[0].timeouts.get());
    try std.testing.expectEqual(@as(u64, 0), t.shared.stats[0].local_waits.get());
    // Nothing is missing from either stream: they end as streams do.
    try expectResetOnClose(r, false);
}

/// Whether closing the relay's two sockets resets their peers.
fn expectResetOnClose(r: TestRelay, want: bool) !void {
    try expectResets(r, want, want);
}

/// The same for the client's socket and the backend's, each by itself.
fn expectResets(r: TestRelay, client: bool, backend: bool) !void {
    const resets = @import("test_worker.zig").resetsOnClose;
    try std.testing.expectEqual([2]bool{ client, backend }, .{ try resets(r.client), try resets(r.backend) });
}

/// The relay is closing, and only the sockets towards the directions in
/// `ended` close normally: their peers have had an end of stream.
fn expectCut(t: *TestWorker, r: TestRelay, ended: ?u1) !void {
    try std.testing.expectEqual(State.closing, r.state(t));
    try expectResets(r, ended != 1, ended != 0);
}

// A peer that aborts has not ended its stream, and what zl4 or its socket
// holds of it is lost. A FIN would tell the other peer that it has the whole.
test "relay: a relay whose peer aborts, or whose receive fails, resets both sockets, bytes held or not" {
    for ([_]u1{ 0, 1 }) |dir| for ([_]?u1{ null, 0, 1 }) |held| for ([_]linux.E{ .CONNRESET, .IO }) |e| {
        var t: TestWorker = undefined;
        try t.init(.{});
        defer t.deinit();
        const r = try openRelay(&t);
        if (held) |d| {
            const bid = t.arrive(r.recv(d), "held", true);
            _ = try expectSend(&t, .SEND, r, d, 0xFFFF, t.w.br.data(bid)[0..4]);
        }
        t.fail(r.recv(dir), e, 0);
        try expectCut(&t, r, null);
        const stats = &t.shared.stats[0];
        try std.testing.expectEqual([2]u64{ @intFromBool(e == .CONNRESET), @intFromBool(e == .IO) }, .{ stats.peer_resets.get(), stats.io_errors.get() });
    };
}

test "relay: a relay whose send fails, or whose bytes came without a buffer, resets both sockets" {
    for ([_]u1{ 0, 1 }) |dir| for ([_]?linux.E{ .PIPE, .CONNRESET, .NOMEM, null }) |failed| {
        var t: TestWorker = undefined;
        try t.init(.{});
        defer t.deinit();
        const r = try openRelay(&t);
        if (failed) |e| {
            const bid = t.arrive(r.recv(dir), "lost", true);
            const s = try expectSend(&t, .SEND, r, dir, 0xFFFF, t.w.br.data(bid)[0..4]);
            t.fail(s.user_data, e, 0);
        } else t.complete(r.recv(dir), 4, linux.IORING_CQE_F_MORE);
        try expectCut(&t, r, null);
    };
}

// A cancel can miss a send: the kernel tries one that waited for room again,
// and between two tries it is nowhere a cancel looks. Left at that, the
// connection and its buffers stay until the peer reads (6.12.115).
test "relay: a send whose cancel found nothing is cancelled again until it has ended" {
    for ([_]bool{ false, true }) |zero_copy| {
        var t: TestWorker = undefined;
        try t.init(.{ .zerocopy_min = @intFromBool(zero_copy) });
        defer t.deinit();
        const r = try openRelay(&t);
        const bid = t.arrive(r.recv(0), "held", true);
        const s = try expectSend(&t, if (zero_copy) .SEND_ZC else .SEND, r, 0, if (zero_copy) 0 else 0xFFFF, t.w.br.data(bid)[0..4]);
        t.fail(r.recv(1), .CONNRESET, 0);
        const receive = try expectCancel(&t, r.recv(0));
        var cancel = try expectCancel(&t, s.user_data);
        _ = try expectClose(&t, r, r.client);
        _ = try expectClose(&t, r, r.backend);

        // A multishot receive is always where a cancel finds it.
        t.fail(receive.user_data, .NOENT, 0);
        try t.expectNoSqe();
        for (0..3) |_| {
            t.fail(cancel.user_data, .NOENT, 0);
            cancel = try expectCancel(&t, s.user_data);
        }
        // Found, running or not: the send ends by itself.
        t.fail(cancel.user_data, .ALREADY, 0);
        try t.expectNoSqe();
        // Ended before the cancel came: nothing is left to cancel.
        t.fail(s.user_data, .CANCELED, 0);
        t.fail(cancel.user_data, .NOENT, 0);
        try t.expectNoSqe();
    }
}

/// `client` connects to a peer, which ends its stream like `how`. Returns the
/// peer's socket, closed by then after a reset.
fn endedByPeer(client: sys.fd_t, how: Ending) !sys.fd_t {
    const l = try sys.socket(linux.AF.INET, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0);
    defer sys.closeFd(l);
    try sys.bind(l, try sys.Addr.parse("127.0.0.1:0"));
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.listen(l, 1)));
    var ss: std.posix.sockaddr.storage = undefined;
    const len = (try sys.localAddr(l)).toSockaddr(&ss);
    switch (linux.errno(linux.connect(client, @ptrCast(&ss), len))) {
        .SUCCESS, .INPROGRESS => {}, // the backend's socket does not wait
        else => return error.TestConnectFailed,
    }
    const rc = linux.accept4(l, null, null, linux.SOCK.CLOEXEC);
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(rc));
    how.of(@intCast(rc));
    return @intCast(rc);
}
const Ending = @import("test_worker.zig").Ending;

// io_uring runs a multishot receive again after every 33rd completion that
// says more is waiting. A reset that came before that run is not reported if
// the run finds the socket's last bytes: the relay stood, its other peer
// waiting for what would never come. A stream that ended first was whole, and
// a receive says so, whatever came after its end.
test "relay: a reset the kernel keeps to itself behind the last bytes of a long run ends the relay" {
    for ([_]struct { u32, Ending, State }{
        .{ 33, .reset, .closing },    .{ 32, .reset, .active }, .{ 33, .open, .active },
        .{ 50, .reset, .closing },    .{ 0, .reset, .active },  .{ 33, .end, .active },
        .{ 33, .end_reset, .active },
    }) |c| {
        const run, const how, const then = c;
        var t: TestWorker = undefined;
        try t.init(.{});
        defer t.deinit();
        const r = try openRelay(&t);
        const peer = try endedByPeer(r.client, how);
        defer if (how == .open or how == .end) sys.closeFd(peer);
        for (0..run) |_| _ = t.arriveWith(r.recv(0), "more", true, linux.IORING_CQE_F_SOCK_NONEMPTY);
        try std.testing.expectEqual(State.active, r.state(&t));
        _ = t.arrive(r.recv(0), "last", true);
        try std.testing.expectEqual(then, r.state(&t));
        try std.testing.expectEqual(@as(u64, @intFromBool(then == .closing)), t.shared.stats[0].peer_resets.get());
        try expectResetOnClose(r, then == .closing);
    }
}

test "relay: a relay whose PROXY header cannot be written resets both sockets" {
    var t: TestWorker = undefined;
    try t.init(.{ .proxy_protocol = .v1 });
    defer t.deinit();
    const client = try acceptClient(&t);
    const connect = try t.expectSqe(.CONNECT);
    _ = try t.expectSqe(.LINK_TIMEOUT);
    // It never did connect: the write fails.
    t.complete(connect.user_data, 0, 0);
    const ud = UD.unpack(connect.user_data);
    try expectCut(&t, .{ .ci = ud.idx, .gen = ud.gen, .client = client, .backend = connect.fd }, null);
    try std.testing.expectEqual(@as(u64, 1), t.shared.stats[0].io_errors.get());
}

// Its stream was whole. A reset would take back what it has not read of it,
// and the end of stream behind that.
test "relay: a peer that has had its end of stream is closed normally when the other direction is cut" {
    for ([_]u1{ 0, 1 }) |ended| for ([_]bool{ true, false }) |by_send| {
        var t: TestWorker = undefined;
        try t.init(.{});
        defer t.deinit();
        const r = try openRelay(&t);
        t.complete(r.recv(ended), 0, 0);
        try std.testing.expectEqual(State.active, r.state(&t));
        const other = 1 - ended;
        if (by_send) {
            const bid = t.arrive(r.recv(other), "more", true);
            const s = try expectSend(&t, .SEND, r, other, 0xFFFF, t.w.br.data(bid)[0..4]);
            t.fail(s.user_data, .CONNRESET, 0);
        } else t.fail(r.recv(other), .CONNRESET, 0);
        try expectCut(&t, r, ended);
    };
    // Read by zl4, but not yet passed on: what follows it was never sent.
    var t: TestWorker = undefined;
    try t.init(.{});
    defer t.deinit();
    const r = try openRelay(&t);
    const bid = t.arrive(r.recv(1), "held", true);
    _ = try expectSend(&t, .SEND, r, 1, 0xFFFF, t.w.br.data(bid)[0..4]);
    t.complete(r.recv(1), 0, 0);
    t.fail(r.recv(0), .CONNRESET, 0);
    try expectCut(&t, r, null);
}

// The kernel has the bytes, and only the notification that it has let go of
// them is still to come.
test "relay: an orderly end with a zero-copy notification still owed resets nobody" {
    for ([_]bool{ true, false }) |half_close| {
        var t: TestWorker = undefined;
        try t.init(.{ .zerocopy_min = 1, .half_close = half_close });
        defer t.deinit();
        const r = try openRelay(&t);
        const peers = [2]sys.fd_t{ try endedByPeer(r.client, .open), try endedByPeer(r.backend, .open) };
        defer for (peers) |fd| sys.closeFd(fd);
        const bid = t.arrive(r.recv(0), "taken", true);
        _ = try expectSend(&t, .SEND_ZC, r, 0, 0, t.w.br.data(bid)[0..5]);
        t.complete(r.send(0, 0), 5, linux.IORING_CQE_F_MORE);
        for ([_]u1{ 0, 1 }) |dir| if (r.state(&t) == .active) t.complete(r.recv(dir), 0, 0);
        try std.testing.expect(t.w.conns.at(r.ci).dirs[0].send.queued > 0);
        try std.testing.expectEqual(State.closing, r.state(&t));
        try expectResetOnClose(r, false);
    }
}

test "relay: without half_close, the first end of stream resets a relay that has bytes for the other side" {
    for ([_]u1{ 0, 1 }) |ended| for ([_]bool{ true, false }) |held| {
        var t: TestWorker = undefined;
        try t.init(.{ .half_close = false });
        defer t.deinit();
        const r = try openRelay(&t);
        const peers = [2]sys.fd_t{ try endedByPeer(r.client, .open), try endedByPeer(r.backend, .open) };
        defer for (peers) |fd| sys.closeFd(fd);
        if (held) {
            const bid = t.arrive(r.recv(1 - ended), "answer", true);
            _ = try expectSend(&t, .SEND, r, 1 - ended, 0xFFFF, t.w.br.data(bid)[0..6]);
        }
        t.complete(r.recv(ended), 0, 0);
        // It ends once the other receive has ended, behind its completions.
        try std.testing.expectEqual(State.active, r.state(&t));
        _ = try expectCancel(&t, r.recv(1 - ended));
        t.fail(r.recv(1 - ended), .CANCELED, 0);
        try std.testing.expectEqual(State.closing, r.state(&t));
        try expectResetOnClose(r, held);
    };
}

test "relay: both ends of stream passed on close the relay normally" {
    var t: TestWorker = undefined;
    try t.init(.{});
    defer t.deinit();
    const r = try openRelay(&t);
    for ([_]u1{ 0, 1 }) |dir| t.complete(r.recv(dir), 0, 0);
    try std.testing.expectEqual(State.closing, r.state(&t));
    try expectResetOnClose(r, false);
}

// The peer that reads on after `idle_timeout` would find an end of stream
// behind what the kernel had taken, and the rest missing without a word.
test "relay: a relay ended by idle_timeout with bytes its peer has not taken resets both peers" {
    var t: TestWorker = undefined;
    try t.init(.{ .idle_timeout_ms = 1000 });
    defer t.deinit();
    const r = try openRelay(&t);
    const peers = try connectPeers(r);
    defer for (peers) |fd| sys.closeFd(fd);
    const stuck = t.arrive(r.recv(1), "stuck", true);
    _ = try expectSend(&t, .SEND, r, 1, 0xFFFF, t.w.br.data(stuck)[0..5]);
    for (0..5) |_| tickAfter(&t, 250);
    try std.testing.expectEqual(State.closing, r.state(&t));
    try std.testing.expectEqual(@as(u64, 1), t.shared.stats[0].timeouts.get());
    try expectResetOnClose(r, true);
}

// A relay that holds buffers itself is part of the shortage. Were it kept for
// the bytes it still waits to read, relays whose peers take nothing could hold
// the whole arena against each other for ever.
test "relay: a relay whose peer took nothing for idle_timeout ends though its other side waits for a buffer" {
    var t: TestWorker = undefined;
    try t.init(.{ .idle_timeout_ms = 1000 });
    defer t.deinit();
    const r = try openRelay(&t);
    const peers = try connectPeers(r);
    defer for (peers) |fd| sys.closeFd(fd);

    const stuck = t.arrive(r.recv(0), "stuck", true);
    _ = try expectSend(&t, .SEND, r, 0, 0xFFFF, t.w.br.data(stuck)[0..5]);
    var bids: [TestWorker.buffers]u16 = undefined;
    _ = try holdFreeBuffers(&t, &bids);
    t.fail(r.recv(1), .NOBUFS, 0);
    try std.testing.expectEqual(@as(usize, 4), linux.write(peers[1], "held", 4));
    for (0..5) |_| tickAfter(&t, 250);
    try std.testing.expectEqual(State.closing, r.state(&t));
    // Said for what it was, not as an idle peer.
    try std.testing.expectEqual(@as(u64, 1), t.shared.stats[0].local_wait_closed.get());
    try std.testing.expectEqual(@as(u64, 0), t.shared.stats[0].timeouts.get());
    try expectResetOnClose(r, true);
}
