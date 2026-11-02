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
//! each other.

const std = @import("std");
const sys = @import("sys.zig");
const config = @import("config.zig");
const pool = @import("pool.zig");
const upstream = @import("upstream.zig");
const proxyproto = @import("proxyproto.zig");
const wrk = @import("worker.zig");
const evidence = @import("evidence.zig");
const send_pipeline = @import("send_pipeline.zig");

const linux = sys.linux;
const Worker = wrk.Worker;
const UD = wrk.UD;
const NIL = pool.NIL;
const SendPipeline = send_pipeline.SendPipeline;

pub const State = enum(u8) { free = 0, connecting, active, closing };

pub const Flags = packed struct(u8) {
    recv_armed: bool = false,
    /// Source half-closed.
    eof: bool = false,
    /// shutdown(dst, SHUT_WR) already issued.
    fin_sent: bool = false,
    /// Receive intentionally stopped: the peer is not draining fast enough.
    paused: bool = false,
    /// Parked on the worker's buffer-starvation list.
    in_rearm: bool = false,
    _: u3 = 0,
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
};

pub const Conn = struct {
    free_next: u32 = 0,
    wheel_next: u32 = NIL,
    wheel_prev: u32 = NIL,
    wheel_slot: u32 = NIL,
    rearm_next: [2]u32 = [_]u32{ NIL, NIL },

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
inline fn recvUd(ci: u32, dir: u1, gen: u16) u64 {
    return (UD{ .op = .tcp_recv, .idx = @intCast(ci), .dir = dir, .gen = gen }).pack();
}
inline fn sendUd(ci: u32, dir: u1, gen: u16, aux: u16) u64 {
    return (UD{ .op = .tcp_send, .idx = @intCast(ci), .dir = dir, .gen = gen, .aux = aux }).pack();
}
/// What direction `dir`'s send pipeline needs of the worker and connection
/// `ci` for one event.
pub fn sendEnv(w: *Worker, ci: u32, dir: u1) send_pipeline.Env {
    const c = w.conns.at(ci);
    return .{
        .br = &w.br,
        .shared = &w.sends,
        .stats = w.stats,
        .refs = &c.refs,
        .connection = ci,
        .generation = c.gen,
        .direction = dir,
        .trace = if (wrk.evidence_enabled) &w.trace else {},
    };
}

/// Evidence for a buffer the receive side takes and gives back itself, which
/// the send pipeline never owns. It carries the pipeline's slot state, as
/// every record does.
fn recordReceived(w: *Worker, kind: evidence.Kind, ci: u32, dir: u1, bid: u16, bytes: u32, ownership: evidence.Ownership) void {
    if (!wrk.evidence_enabled) return;
    const c = w.conns.at(ci);
    const slots = c.dirs[dir].send.snapshot();
    _ = w.recordEvidence(.{
        .kind = kind,
        .buffer_id = bid,
        .payload_bytes = bytes,
        .ownership = ownership,
        .pin_count = w.br.pins[bid],
        .zc_pin = slots.zc_pin,
        .connection = ci,
        .generation = c.gen,
        .direction = dir,
        .refs = c.refs,
        .zc_pending = slots.zc_pending,
        .zc_failed = slots.zc_failed,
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
                .slot = if (ud.aux < send_pipeline.ZC_SLOTS) @intCast(ud.aux) else null,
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
        .tcp_close => {
            if (!wrk.hasMore(cqe)) c.refs -= 1;
            maybeFree(w, ci);
        },
        else => unreachable,
    }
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

    const gid = l.group.servers[bi].gid;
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

    // The connect and its linked timeout come from one reservation:
    // acquiring an entry can flush the ring, and a flush takes every entry
    // handed out so far, whether or not it has been filled in (#54). The
    // pair is all or nothing: a ring that cannot seat both fails the
    // connection here, where it used to issue a connect with no deadline.
    const pair: [2]?*linux.io_uring_sqe = if (l.cfg.connect_timeout_ms > 0)
        (if (w.reserve(2)) |p| .{ p[0], p[1] } else .{ null, null })
    else
        .{ w.sqe(), null };
    const s = pair[0] orelse {
        sys.closeFd(fd);
        c.fd_u = -1;
        w.stats.io_errors.inc();
        beginClose(w, ci);
        return;
    };
    const t = pair[1];

    s.prep_connect(fd, @ptrCast(&w.shared.backend_sa[gid]), w.shared.backend_salen[gid]);
    s.user_data = (UD{ .op = .tcp_connect, .idx = @intCast(ci), .gen = c.gen }).pack();
    c.refs += 1;

    // The connect deadline rides along as a linked timeout, so a black-holed
    // backend costs no timer bookkeeping of our own.
    if (t) |timeout_sqe| {
        s.flags |= linux.IOSQE_IO_LINK;
        timeout_sqe.prep_link_timeout(&w.shared.connect_ts[c.lid], 0);
        timeout_sqe.user_data = (UD{ .op = .ignore }).pack();
    }
}

fn onConnect(w: *Worker, ci: u32, cqe: linux.io_uring_cqe) void {
    const c = w.conns.at(ci);
    if (!wrk.hasMore(cqe)) c.refs -= 1;
    if (c.state != .connecting) {
        maybeFree(w, ci);
        return;
    }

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
    if (c.state != .active or d.flags.recv_armed or d.flags.paused or d.flags.eof) return;
    if (w.br.available() == 0) {
        w.parkForBuffers(ci, dir);
        return;
    }
    const fd = srcFd(c, dir);
    if (fd < 0) return;

    const s = w.sqe() orelse return;
    // Multishot receive with a provided-buffer ring: one submission serves an
    // unbounded number of arrivals, and no memory is committed to the socket
    // until bytes actually show up.
    s.prep_rw(.RECV, fd, 0, 0, 0);
    s.rw_flags = 0;
    s.ioprio |= linux.IORING_RECV_MULTISHOT;
    // Opt-in (issue #43): one completion may then span several provided
    // buffers, FIFO from the ring head; onRecv attributes them via the
    // shadow head in BufRing.span. Feature-checked at worker init.
    if (w.shared.cfg.recv_bundle) s.ioprio |= linux.IORING_RECVSEND_BUNDLE;
    s.flags |= linux.IOSQE_BUFFER_SELECT;
    s.buf_index = w.br.group;
    s.user_data = recvUd(ci, dir, c.gen);
    d.flags.recv_armed = true;
    c.refs += 1;
}

/// Correlation only: buffer_owned/released are the ownership mutations.
fn recordPausedArrival(w: *Worker, ci: u32, dir: u1, bid: u16, bytes: u32, cqe: linux.io_uring_cqe, pause_sequence: ?u64) void {
    if (!wrk.evidence_enabled) return;
    const c = w.conns.at(ci);
    const slots = c.dirs[dir].send.snapshot();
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
        .zc_pending = slots.zc_pending,
        .zc_failed = slots.zc_failed,
        .zc_pin = slots.zc_pin,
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
    if (!more) {
        d.flags.recv_armed = false;
        c.refs -= 1;
    }

    if (cqe.res > 0) {
        const bid = wrk.bufferOf(cqe) orelse {
            w.stats.io_errors.inc();
            if (after_pause) {
                const slots = d.send.snapshot();
                _ = w.recordEvidence(.{
                    .kind = .receive_after_pause,
                    .connection = ci,
                    .generation = c.gen,
                    .direction = dir,
                    .cause_sequence = pause_sequence,
                    .result = cqe.res,
                    .cqe_flags = cqe.flags,
                    .refs = c.refs,
                    .zc_pending = slots.zc_pending,
                    .zc_failed = slots.zc_failed,
                    .zc_pin = slots.zc_pin,
                });
            }
            beginClose(w, ci);
            maybeFree(w, ci);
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
            if (d.send.queued >= w.listeners[c.lid].cfg.recv_high) pauseRecv(w, ci, dir);
        }
    } else if (cqe.res == 0) {
        d.flags.eof = true;
        d.flags.paused = false;
        kick(w, ci, dir);
    } else {
        switch (cqe.err()) {
            .NOBUFS => {
                if (c.state == .active) w.parkForBuffers(ci, dir);
            },
            .CANCELED, .INTR => {},
            else => |e| {
                sys.debug("conn {d} dir {d} recv failed: {s}", .{ ci, dir, @tagName(e) });
                if (wrk.isPeerAbort(e)) w.stats.peer_resets.inc() else w.stats.io_errors.inc();
                beginClose(w, ci);
            },
        }
    }

    if (after_pause and cqe.res <= 0) {
        const slots = d.send.snapshot();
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
            .zc_pending = slots.zc_pending,
            .zc_failed = slots.zc_failed,
            .zc_pin = slots.zc_pin,
        });
    }
    // This receive operation is over, so its pause association ends here:
    // any completion of the receive armed below belongs to a later pause, if
    // one happens, and never to this one.
    if (wrk.evidence_enabled and !more) {
        d.evidence_pause_open = false;
        d.evidence_pause_sequence = 0;
    }
    if (!more) armRecv(w, ci, dir);
    maybeFree(w, ci);
}

fn pauseRecv(w: *Worker, ci: u32, dir: u1) void {
    const c = w.conns.at(ci);
    const d = &c.dirs[dir];
    if (d.flags.paused) return;
    const slots = d.send.snapshot();
    const pause_sequence = w.recordEvidence(.{
        .kind = .pause_requested,
        .connection = ci,
        .generation = c.gen,
        .direction = dir,
        .refs = c.refs,
        .zc_pending = slots.zc_pending,
        .zc_failed = slots.zc_failed,
        .zc_pin = slots.zc_pin,
    });
    if (wrk.evidence_enabled) {
        // Only an armed receive can complete after this pause. Re-pausing the
        // same still-armed operation re-associates it with the newer pause,
        // which is the pause its later arrivals actually followed.
        d.evidence_pause_open = d.flags.recv_armed;
        d.evidence_pause_sequence = if (d.flags.recv_armed) @intCast(pause_sequence orelse 0) else 0;
    }
    d.flags.paused = true;
    w.stats.backpressure.inc();
    // Stop the multishot receive so one slow destination cannot pin the whole
    // worker's buffer pool. It is re-armed once the backlog drains.
    if (d.flags.recv_armed) w.cancelByUserData(recvUd(ci, dir, c.gen));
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

    const s = w.sqe() orelse {
        w.stats.io_errors.inc();
        beginClose(w, ci);
        return;
    };
    const aux = d.send.submit(sendEnv(w, ci, dir), s, dst, w.listeners[c.lid].cfg.zerocopy_min);
    s.user_data = sendUd(ci, dir, c.gen, aux);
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
            beginClose(w, ci);
        },
    }
    maybeFree(w, ci);
}

/// The one home for the un-pause policy: re-arm a paused receive once the
/// backlog — zero-copy pins included — has drained to half the bound. Two
/// completion paths drain `queued` (ordinary sends and zero-copy
/// notifications), and both must apply the same hysteresis.
fn maybeUnpause(w: *Worker, ci: u32, dir: u1) void {
    const c = w.conns.at(ci);
    const d = &c.dirs[dir];
    const lc = w.listeners[c.lid].cfg;
    if (d.flags.paused and d.send.queued <= lc.recv_high / 2) {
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

    // Cancel by user_data rather than by descriptor: it is independent of the
    // order in which the cancels and closes are issued, and it leaves the
    // zero-copy notifications (which must still arrive) untouched. The send
    // cancel echoes the send's recorded aux word — a zero-copy send carries
    // its slot there, and a cancel guessing 0xFFFF never matched one, which
    // left the connection hostage to the peer draining the send (#21).
    if (c.dirs[0].flags.recv_armed) w.cancelByUserData(recvUd(ci, 0, c.gen));
    if (c.dirs[1].flags.recv_armed) w.cancelByUserData(recvUd(ci, 1, c.gen));
    if (c.dirs[0].send.inFlight()) |aux| w.cancelByUserData(sendUd(ci, 0, c.gen, aux));
    if (c.dirs[1].send.inFlight()) |aux| w.cancelByUserData(sendUd(ci, 1, c.gen, aux));
    if (!was_active)
        w.cancelByUserData((UD{ .op = .tcp_connect, .idx = @intCast(ci), .gen = c.gen }).pack());

    w.conn_wheel.remove(w.conns.items, ci);

    const close_ud = UD{ .op = .tcp_close, .idx = @intCast(ci), .gen = c.gen };
    if (c.fd_c >= 0) {
        if (w.closeFdAsync(c.fd_c, close_ud)) c.refs += 1;
        c.fd_c = -1;
    }
    if (c.fd_u >= 0) {
        if (w.closeFdAsync(c.fd_u, close_ud)) c.refs += 1;
        c.fd_u = -1;
    }

    if (was_active) w.stats.conns_active.add(-1);
    w.stats.conns_closed.inc();
    maybeFree(w, ci);
}

fn maybeFree(w: *Worker, ci: u32) void {
    const c = w.conns.at(ci);
    if (c.state != .closing or c.refs != 0) return;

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
    // A slot must leave the buffer-starvation list before it can be
    // recycled, or the reused slot's zeroed link truncates the chain and
    // strands everything parked behind it (#28's review).
    if (c.dirs[0].flags.in_rearm or c.dirs[1].flags.in_rearm) w.unparkConn(ci);
    c.state = .free;
    w.conns.free(ci);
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
    const expected_size: usize = switch (send_pipeline.ZC_SLOTS) {
        4 => if (wrk.evidence_enabled) 224 else 152,
        8 => if (wrk.evidence_enabled) 320 else 184,
        else => unreachable,
    };
    try comptime std.testing.expectEqual(expected_size, @sizeOf(Conn));
    // The production layout excludes evidence-only prefix lengths.
    // 1M concurrent connections should cost well under 256 MiB of state.
    if (!wrk.evidence_enabled) try std.testing.expect(@sizeOf(Conn) <= 192);
}
