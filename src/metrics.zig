//! metrics.zig — per-worker counters plus a tiny text exposition endpoint.
//!
//! Counters are written only by their owning worker and read by the stats
//! thread. `unordered` atomics give a data-race-free counter that still
//! compiles to a plain load/add/store on the hot path — no lock prefix.

const std = @import("std");
const sys = @import("sys.zig");
const linux = sys.linux;

pub const Counter = struct {
    raw: u64 = 0,

    pub inline fn add(self: *Counter, n: u64) void {
        @atomicStore(u64, &self.raw, @atomicLoad(u64, &self.raw, .unordered) + n, .unordered);
    }
    pub inline fn inc(self: *Counter) void {
        self.add(1);
    }
    pub inline fn get(self: *const Counter) u64 {
        return @atomicLoad(u64, &self.raw, .unordered);
    }
};

pub const Gauge = struct {
    raw: i64 = 0,

    pub inline fn add(self: *Gauge, n: i64) void {
        @atomicStore(i64, &self.raw, @atomicLoad(i64, &self.raw, .unordered) + n, .unordered);
    }
    pub inline fn get(self: *const Gauge) i64 {
        return @atomicLoad(i64, &self.raw, .unordered);
    }
};

/// One per worker, cache-line isolated so worker N never dirties worker M's line.
pub const Stats = struct {
    conns_accepted: Counter = .{},
    conns_rejected: Counter = .{},
    conns_closed: Counter = .{},
    connect_failed: Counter = .{},
    connect_retried: Counter = .{},
    conns_active: Gauge = .{},
    /// TCP connection objects the pool has not reclaimed, `.closing` ones
    /// included. `conns_active` is decremented the moment close *begins*, so
    /// a connection stuck in `.closing` — an uncancellable zero-copy send
    /// against a dead receiver, issue #21 — can never drift it; this gauge
    /// is the one that returns to zero only when everything actually freed.
    conns_live: Gauge = .{},

    udp_sessions_opened: Counter = .{},
    udp_sessions_active: Gauge = .{},
    udp_packets_up: Counter = .{},
    udp_packets_down: Counter = .{},
    udp_dropped: Counter = .{},

    bytes_up: Counter = .{},
    bytes_down: Counter = .{},
    zerocopy_sends: Counter = .{},
    /// Payload bytes pinned by in-flight zero-copy sends, parked on a slot
    /// chain awaiting the kernel's notification; `up` is client→upstream.
    /// Counted inside `recv_high`'s backlog bound since the issue #20 fix,
    /// so this gauge shows how much of a direction's bound is pins rather
    /// than unsent backlog. A partially-sent buffer's still-pinned prefix
    /// escapes both the bound and this gauge — an accounting residual only,
    /// since issue #24's fix defers that buffer's release to the
    /// notification.
    zc_held_up: Gauge = .{},
    zc_held_down: Gauge = .{},
    /// Zero-copy sends that consumed part of a buffer, leaving its sent
    /// prefix kernel-referenced while the buffer stays in the backlog —
    /// issue #24's hazard. Since the fix, arming it also pins the buffer so
    /// its release defers to the notification; the counter keeps measuring
    /// how often that happens.
    zc_partial: Counter = .{},
    /// Zero-copy sends the kernel refused with ENOMEM and that were retried
    /// as copying sends (#26), one per refused submission. The backoff that
    /// follows holds while any notification is owed on the direction and
    /// lifts on the next one for a send that pinned pages, so under a full
    /// limit the count is paced by notifications; on a direction with
    /// nothing else in flight the retry after the refused send's own
    /// notification is blind, and the count is attempts there (#61; before
    /// its fix the refused send's own notification lifted the backoff, and
    /// the count was attempts everywhere). The refusal is io_uring's
    /// memlock accounting, not optmem (issue #59; this comment is the one
    /// home for the reading):
    /// notif.h's `io_notif_account_mem` charges (len >> PAGE_SHIFT) + 2
    /// pages per in-flight zero-copy send against RLIMIT_MEMLOCK through
    /// rsrc.c's `__io_account_mem`, only when the ring has a `ctx->user`,
    /// which io_uring_create sets only for a process without CAP_IPC_LOCK
    /// (root in the init namespace has it). Which sends are charged moved
    /// between kernels: at v6.12 its one caller is `io_send_zc_import`'s
    /// non-fixed path — single-buffer SEND_ZC only, SENDMSG_ZC charges
    /// nothing — and at v6.17 `io_send_zc_prep` charges both opcodes'
    /// non-fixed paths at prep. Sustained growth means the workload pins
    /// pages faster than notifications return them: zero-copy is being paid
    /// for and not delivered.
    zc_enomem: Counter = .{},
    /// Payload bytes the kernel reported sent on zero-copy submissions,
    /// counted at the byte-count completion so a partial send counts once.
    /// Against `bytes_up + bytes_down` it is the share of relayed bytes that
    /// went out zero-copy (issue #59).
    zc_bytes: Counter = .{},
    /// Zero-copy notifications reporting IORING_NOTIF_USAGE_ZC_COPIED. The
    /// kernel sets the bit for two things (io_uring/notif.c; the same
    /// logic at v6.12, v6.17 and master on 2026-09-04): a send it copied
    /// for at least part of (no scatter-gather on the route, or a packet
    /// delivered to a local socket, which the receive path always copies —
    /// every send, on loopback: `skb_orphan_frags_rx` in
    /// `__netif_receive_skb_core`), and a send whose pages TCP put wholly
    /// into the previous send's still-unsent tail skb: `io_link_skb` then
    /// links its notification behind the previous one instead of
    /// attaching it, no skb ever references it, `io_tx_ubuf_complete`
    /// never sets its `zc_used` (that needs a real skb), and
    /// `io_notif_tw_complete` reports `!zc_used` as copied. A send that
    /// spills past the tail skb attaches its notification to the fresh
    /// skb and reports normally. On a NIC the linked case is what this
    /// counts — 0.5–1.8% of sends on the 2026-09-04 rental against a
    /// kernel-probed copy count of zero (ADR-0023); 4.3–4.7% at a 32 KiB
    /// threshold and 17.4–17.8% at 16 KiB on that rig's second rental,
    /// unprobed, read the same way (ADR-0024) — and on loopback it
    /// equals `zerocopy_sends − zc_enomem`: a send the kernel refused with
    /// ENOMEM posts a notification too, reporting the bit for pages that
    /// were never used, and that is not a copy and is not counted (#61).
    /// Requested with IORING_SEND_ZC_REPORT_USAGE on every zero-copy SQE
    /// (Linux 6.2) until a kernel refuses it; `zc_unreported` counts the
    /// sends after.
    zc_copied: Counter = .{},
    /// Zero-copy sends issued without usage reporting because this worker's
    /// kernel refused the flag (below 6.2). `zc_copied` means nothing on a
    /// scrape where this is non-zero.
    zc_unreported: Counter = .{},

    cq_overflow: Gauge = .{},
    sq_full: Counter = .{},
    buf_exhausted: Counter = .{},
    backpressure: Counter = .{},
    timeouts: Counter = .{},
    /// Relays ended because the peer went away — reset, aborted or gone before
    /// we could write. Routine at scale, and deliberately kept out of
    /// `io_errors` so that counter stays usable as an alert signal.
    peer_resets: Counter = .{},
    io_errors: Counter = .{},
    /// Completions from an earlier life of an object slot that is live
    /// again: generation mismatch on a non-free object. This is the second
    /// line of defence (ADR-0006) actually firing — it must stay zero, and
    /// any nonzero value means a submission escaped reference counting.
    stale_gen: Counter = .{},
    /// Completions naming an object that is back on the freelist — an
    /// operation that outlived its free. Checked before the generation
    /// (worker.noteStale), because a free bumps the generation too. Must
    /// stay zero.
    stale_free: Counter = .{},

    loop_iterations: Counter = .{},
    cqes: Counter = .{},
    sqes: Counter = .{},
    enters: Counter = .{},

    /// Multishot receive completions that spanned more than one provided
    /// buffer (`recv_bundle on`), and the buffers those completions
    /// consumed; their ratio is the mean bundle span where bundling
    /// engaged. Single-buffer completions count in neither.
    recv_bundles: Counter = .{},
    recv_bundle_bufs: Counter = .{},
    /// Completions whose buffer id disagreed with the shadow of the
    /// kernel's ring head — the first bid of a bundle span (bufring.Span)
    /// or the single bid of any other buffer-select completion
    /// (noteConsumed). The FIFO-consumption invariant broken — must stay
    /// zero; any nonzero value means buffer attribution can no longer be
    /// trusted (issue #43). Verified on every consumption in every build,
    /// whether or not `recv_bundle` is on.
    bundle_desync: Counter = .{},

    bufs_held: Gauge = .{},

    /// NAPI ids this worker has registered with its ring (`napi_tracking
    /// static`, issue #47). Each worker learns its own ring's list, so the
    /// aggregate the stats endpoint renders is ~(RX queues visible to that
    /// worker) summed over workers — up to queues x workers, not queues.
    /// Reached in the first seconds of load and flat after; zero on
    /// loopback, where `sk_napi_id` is never set and the whole napi
    /// machinery is inert. Measured 2026-09-03 (issue #47): 126–128 on a
    /// 16-queue virtio-net at 8 workers — every worker sees every queue,
    /// because RSS spreads each worker's connections over all of them.
    napi_ids_tracked: Counter = .{},

    // 40 counter/gauge fields — this pad excluded — fill five cache lines
    // exactly, so the pad is empty. The mod keeps a perfectly-aligned
    // count at zero pad. The count is by hand because the struct cannot
    // introspect itself mid-definition; the size test below is the guard.
    _pad: [(64 - ((40 * 8) % 64)) % 64]u8 = undefined,
};

pub const Registry = struct {
    workers: []Stats,
    start_ms: u64,
};

const Field = struct {
    name: []const u8,
    kind: enum { counter, gauge },
    offset: usize,
};

fn fields() []const Field {
    comptime var list: []const Field = &.{};
    // Walk names + @FieldType rather than @typeInfo(...).@"struct".fields:
    // 0.17-dev reshaped Type.Struct (field_names/field_types/field_attrs) and
    // this form reads the same on both toolchains bench.yml runs.
    inline for (std.meta.fieldNames(Stats)) |name| {
        const T = @FieldType(Stats, name);
        if (T == Counter) {
            list = list ++ [_]Field{.{
                .name = name,
                .kind = .counter,
                .offset = @offsetOf(Stats, name),
            }};
        } else if (T == Gauge) {
            list = list ++ [_]Field{.{
                .name = name,
                .kind = .gauge,
                .offset = @offsetOf(Stats, name),
            }};
        }
    }
    const frozen = list;
    return frozen;
}

fn fieldTotal(reg: *const Registry, comptime f: Field) i128 {
    var total: i128 = 0;
    for (reg.workers) |*w| {
        const base: [*]const u8 = @ptrCast(w);
        switch (f.kind) {
            .counter => {
                const c: *const Counter = @ptrCast(@alignCast(base + f.offset));
                total += c.get();
            },
            .gauge => {
                const g: *const Gauge = @ptrCast(@alignCast(base + f.offset));
                total += g.get();
            },
        }
    }
    return total;
}

/// Render the Prometheus text exposition into `buf`.
pub fn render(reg: *const Registry, buf: []u8) []const u8 {
    var n: usize = 0;
    const uptime = (sys.nowMs() -| reg.start_ms) / 1000;
    n += (std.fmt.bufPrint(buf[n..], "zl4_uptime_seconds {d}\nzl4_workers {d}\n", .{
        uptime, reg.workers.len,
    }) catch return buf[0..n]).len;

    inline for (comptime fields()) |f| {
        const total = fieldTotal(reg, f);
        const kind_txt = if (f.kind == .counter) "counter" else "gauge";
        n += (std.fmt.bufPrint(buf[n..], "# TYPE zl4_{s} {s}\nzl4_{s} {d}\n", .{
            f.name, kind_txt, f.name, total,
        }) catch return buf[0..n]).len;
    }

    // Per-worker series for the one figure whose distribution matters as
    // much as its total: the reuseport hash deals connections to workers,
    // and a skewed deal is invisible in the aggregate. ADR-0002 measured
    // worker CPU as even at saturation; this exposes the connection-count
    // view that measurement did not have. Kept to this one field so the
    // exposition stays small.
    n += (std.fmt.bufPrint(buf[n..], "# TYPE zl4_worker_conns_active gauge\n", .{}) catch return buf[0..n]).len;
    for (reg.workers, 0..) |*w, i| {
        n += (std.fmt.bufPrint(buf[n..], "zl4_worker_conns_active{{worker=\"{d}\"}} {d}\n", .{
            i, w.conns_active.get(),
        }) catch return buf[0..n]).len;
    }
    return buf[0..n];
}

/// Log every final metric separately so registry growth cannot exceed the
/// logger's per-message buffer and discard the whole shutdown record (#67).
pub fn logFinalCounters(reg: *const Registry) void {
    logFinalCountersTo(reg, 2);
}

fn logFinalCountersTo(reg: *const Registry, fd: sys.fd_t) void {
    sys.infoTo(fd, "final counters:", .{});
    const uptime = (sys.nowMs() -| reg.start_ms) / 1000;
    sys.infoTo(fd, "zl4_uptime_seconds {d}", .{uptime});
    sys.infoTo(fd, "zl4_workers {d}", .{reg.workers.len});

    inline for (comptime fields()) |f| {
        const kind_txt = if (f.kind == .counter) "counter" else "gauge";
        sys.infoTo(fd, "# TYPE zl4_{s} {s}", .{ f.name, kind_txt });
        sys.infoTo(fd, "zl4_{s} {d}", .{ f.name, fieldTotal(reg, f) });
    }

    sys.infoTo(fd, "# TYPE zl4_worker_conns_active gauge", .{});
    for (reg.workers, 0..) |*w, i| {
        sys.infoTo(fd, "zl4_worker_conns_active{{worker=\"{d}\"}} {d}", .{
            i, w.conns_active.get(),
        });
    }
}

// ---------------------------------------------------------------------------
// stats listener (off the data path: one thread, blocking accept)
// ---------------------------------------------------------------------------

pub const Server = struct {
    reg: *const Registry,
    addr: sys.Addr,
    stop: *std.atomic.Value(bool),
    fd: sys.fd_t = -1,

    pub fn run(self: *Server) void {
        self.fd = sys.makeListener(self.addr, .{
            .stream = true,
            .backlog = 16,
            .reuseport = false,
            .nodelay = true,
        }) catch {
            sys.err("stats endpoint disabled: cannot bind", .{});
            return;
        };
        defer sys.closeFd(self.fd);

        var addr_buf: [64]u8 = undefined;
        sys.info("stats endpoint on http://{s}/metrics", .{self.addr.str(&addr_buf)});

        var body: [64 * 1024]u8 = undefined;
        var head: [256]u8 = undefined;

        while (!self.stop.load(.acquire)) {
            var pfd = [_]linux.pollfd{.{ .fd = self.fd, .events = 0x0001, .revents = 0 }};
            const ready = linux.poll(&pfd, 1, 200);
            if (linux.errno(ready) != .SUCCESS or ready == 0) continue;

            const rc = linux.accept4(self.fd, null, null, linux.SOCK.CLOEXEC);
            if (linux.errno(rc) != .SUCCESS) continue;
            const cfd: sys.fd_t = @intCast(rc);
            defer sys.closeFd(cfd);

            // Drain (and ignore) the request line; we only serve one document.
            var scratch: [1024]u8 = undefined;
            _ = linux.read(cfd, &scratch, scratch.len);

            const payload = render(self.reg, &body);
            const hdr = std.fmt.bufPrint(&head, "HTTP/1.1 200 OK\r\nContent-Type: text/plain; version=0.0.4\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n", .{payload.len}) catch continue;
            sys.writeAll(cfd, hdr);
            sys.writeAll(cfd, payload);
        }
    }
};

test "Stats stays a whole number of cache lines" {
    // `_pad` is hand-computed from the field count, so adding a counter without
    // bumping it would silently reintroduce the false sharing the padding
    // exists to prevent. Fail here instead.
    try std.testing.expectEqual(@as(usize, 0), @sizeOf(Stats) % 64);
    try std.testing.expectEqual(@as(usize, 0), @alignOf(Stats) % 8);
}

test "peer aborts are counted apart from io_errors" {
    const wrk = @import("worker.zig");
    // The four errnos that mean "the peer went away".
    try std.testing.expect(wrk.isPeerAbort(.CONNRESET));
    try std.testing.expect(wrk.isPeerAbort(.PIPE));
    try std.testing.expect(wrk.isPeerAbort(.NOTCONN));
    try std.testing.expect(wrk.isPeerAbort(.CONNABORTED));
    // Anything else is a genuine failure and must stay in io_errors.
    try std.testing.expect(!wrk.isPeerAbort(.NOBUFS));
    try std.testing.expect(!wrk.isPeerAbort(.MFILE));
    try std.testing.expect(!wrk.isPeerAbort(.INVAL));
    try std.testing.expect(!wrk.isPeerAbort(.CANCELED));

    var workers = [_]Stats{.{}};
    workers[0].peer_resets.add(53);
    const reg = Registry{ .workers = &workers, .start_ms = sys.nowMs() };
    var buf: [8192]u8 = undefined;
    const out = render(&reg, &buf);
    try std.testing.expect(std.mem.indexOf(u8, out, "zl4_peer_resets 53\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "zl4_io_errors 0\n") != null);
}

test "render produces one line per counter" {
    var workers = [_]Stats{ .{}, .{} };
    workers[0].conns_accepted.add(5);
    workers[1].conns_accepted.add(7);
    workers[0].conns_active.add(3);
    const reg = Registry{ .workers = &workers, .start_ms = sys.nowMs() };
    var buf: [8192]u8 = undefined;
    const out = render(&reg, &buf);
    try std.testing.expect(std.mem.indexOf(u8, out, "zl4_conns_accepted 12\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "zl4_conns_active 3\n") != null);
}

test "final counters log reaches the last registry series" {
    if (@import("builtin").os.tag != .linux) return error.SkipZigTest;

    var workers = [_]Stats{ .{}, .{} };
    workers[0].conns_active.add(4);
    workers[1].conns_active.add(1);
    const reg = Registry{ .workers = &workers, .start_ms = sys.nowMs() };

    var fds: [2]sys.fd_t = undefined;
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.pipe2(&fds, .{})));
    defer _ = linux.close(fds[0]);
    logFinalCountersTo(&reg, fds[1]);
    _ = linux.close(fds[1]);

    var got: [16 * 1024]u8 = undefined;
    var n: usize = 0;
    while (n < got.len) {
        const rc = linux.read(fds[0], got[n..].ptr, got.len - n);
        try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(rc));
        if (rc == 0) break;
        n += rc;
    }
    const out = got[0..n];
    try std.testing.expect(std.mem.indexOf(u8, out, "<message truncated>") == null);
    try std.testing.expect(std.mem.startsWith(u8, out, "[info ] final counters:\n"));
    try std.testing.expect(std.mem.indexOf(u8, out, "[info ] zl4_conns_active 5\n") != null);
    try std.testing.expect(std.mem.endsWith(u8, out, "[info ] zl4_worker_conns_active{worker=\"1\"} 1\n"));
}

test "stale counters stay distinct series; per-worker conns_active agrees with the aggregate" {
    var workers = [_]Stats{ .{}, .{} };
    workers[0].stale_gen.inc();
    workers[1].stale_free.add(2);
    workers[0].conns_active.add(4);
    workers[1].conns_active.add(1);
    workers[0].zc_held_up.add(9);
    workers[0].zc_held_up.add(-3);
    workers[1].zc_bytes.add(4096);
    workers[0].zc_copied.inc();
    const reg = Registry{ .workers = &workers, .start_ms = sys.nowMs() };
    var buf: [16384]u8 = undefined;
    const out = render(&reg, &buf);
    // The two stale counters must stay distinct series: gen-mismatch and
    // freed-slot are different failures, and merging them destroys the
    // resolution needed when one fires.
    try std.testing.expect(std.mem.indexOf(u8, out, "zl4_stale_gen 1\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "zl4_stale_free 2\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "zl4_zc_held_up 6\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "zl4_zc_held_down 0\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "zl4_zc_bytes 4096\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "zl4_zc_copied 1\n") != null);
    // Aggregate and per-worker views of the same gauge must agree.
    try std.testing.expect(std.mem.indexOf(u8, out, "zl4_conns_active 5\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "zl4_worker_conns_active{worker=\"0\"} 4\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "zl4_worker_conns_active{worker=\"1\"} 1\n") != null);
}
