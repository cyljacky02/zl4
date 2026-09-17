//! worker.zig — one shared-nothing worker: one io_uring, one buffer pool, one
//! connection table, one CPU.
//!
//! Nothing on the data path is shared between workers except a handful of
//! backend counters. Listening sockets are duplicated per worker inside a
//! SO_REUSEPORT group, so the kernel does the fan-out and there is no shared
//! accept queue, no lock, and no cross-core cache line ping-pong.

const std = @import("std");
const sys = @import("sys.zig");
const config = @import("config.zig");
const pool = @import("pool.zig");
const bufring = @import("bufring.zig");
const upstream = @import("upstream.zig");
const metrics = @import("metrics.zig");
const tcp = @import("tcp.zig");
const udp = @import("udp.zig");
const evidence = @import("evidence.zig");
const evidence_linux = @import("evidence_linux.zig");
pub const evidence_capacity = @import("build_options").evidence_events;
pub const evidence_enabled = evidence_capacity != 0;

const linux = sys.linux;
const posix = sys.posix;
const NIL = pool.NIL;

// ---------------------------------------------------------------------------
// completion tagging
// ---------------------------------------------------------------------------

pub const Op = enum(u6) {
    ignore = 0,
    tick,
    wake,
    accept,
    tcp_connect,
    tcp_recv,
    tcp_send,
    tcp_close,
    udp_recv_listen,
    udp_recv_up,
    udp_send_up,
    udp_send_cli,
    udp_close,
    evidence_cancel,
};

/// Every submission carries its full identity in `user_data`: which object,
/// which generation of that object, which half of the relay, and (for sends)
/// which buffer or zero-copy slot the completion refers to. 8 bytes, no
/// side tables, and a reused slot can never be mistaken for a live one.
pub const UD = packed struct(u64) {
    idx: u24 = 0,
    op: Op = .ignore,
    dir: u1 = 0,
    _rsv: u1 = 0,
    gen: u16 = 0,
    aux: u16 = 0,

    pub inline fn pack(self: UD) u64 {
        return @bitCast(self);
    }
    pub inline fn unpack(v: u64) UD {
        return @bitCast(v);
    }

    pub fn cancel(token: u56) UD {
        return UD.unpack(@import("evidence_cancel.zig").userData(token, @intFromEnum(Op.evidence_cancel)));
    }

    pub fn cancelToken(self: UD) ?u56 {
        if (self.op != .evidence_cancel or self.dir != 0 or self._rsv != 0) return null;
        return @as(u56, self.idx) | (@as(u56, self.gen) << 24) | (@as(u56, self.aux) << 40);
    }
};

pub const SHUT_WR: u32 = 1;
pub const SHUT_RDWR: i32 = 2;
pub const MSG_NOSIGNAL: u32 = 0x4000;

pub inline fn hasMore(cqe: linux.io_uring_cqe) bool {
    return (cqe.flags & linux.IORING_CQE_F_MORE) != 0;
}
pub inline fn bufferOf(cqe: linux.io_uring_cqe) ?u16 {
    if ((cqe.flags & linux.IORING_CQE_F_BUFFER) == 0) return null;
    return @intCast(cqe.flags >> linux.IORING_CQE_BUFFER_SHIFT);
}

/// The lifetime machinery's second line of defence firing: a completion named
/// an object that is no longer the one it was submitted against. Only
/// reachable if a submission escaped reference counting, so it is counted —
/// checked free-first, because a free bumps the generation too and testing
/// the generation first would fold both events into one. `stale_free` is a
/// completion for an object back on the freelist: an operation that outlived
/// its free. `stale_gen` is a completion from an earlier life of a slot that
/// is live again — the pool's LIFO freelist makes that the likely case, which
/// is exactly why the generation field is load-bearing. Both must stay zero.
pub fn noteStale(w: *Worker, comptime noun: []const u8, idx: u32, ud: UD, obj_gen: u16, obj_free: bool, state_name: []const u8) void {
    if (obj_free) w.stats.stale_free.inc() else w.stats.stale_gen.inc();
    sys.debug(noun ++ " {d}: stale {s} completion: cqe gen {d}, object gen {d}, state {s}", .{
        idx, @tagName(ud.op), ud.gen, obj_gen, state_name,
    });
}

/// True for the errnos that mean "the peer went away", as distinct from "an
/// operation failed unexpectedly". A client that vanishes mid-relay is routine
/// at any scale — every abandoned connection produces one of these on the next
/// receive, send or accept — so counting them as I/O errors makes `io_errors`
/// useless for alerting. These four are counted as `peer_resets` instead.
pub inline fn isPeerAbort(e: linux.E) bool {
    return switch (e) {
        .CONNRESET, .PIPE, .NOTCONN, .CONNABORTED => true,
        else => false,
    };
}

// ---------------------------------------------------------------------------
// process-wide, read-mostly state
// ---------------------------------------------------------------------------

pub const Shared = struct {
    cfg: *const config.Config,
    /// One backend group per listener.
    groups: []upstream.Group,
    /// Pre-rendered kernel sockaddrs, indexed by global server id. The kernel
    /// dereferences these during IORING_OP_CONNECT, so they must outlive every
    /// request — making them immutable process-global state is the cheapest
    /// way to guarantee that.
    backend_sa: []posix.sockaddr.storage,
    backend_salen: []linux.socklen_t,
    /// Connect deadlines, indexed by listener id, for IORING_OP_LINK_TIMEOUT.
    connect_ts: []linux.kernel_timespec,
    stop: *std.atomic.Value(bool),
    stats: []metrics.Stats,
    evidence_dir: ?[]const u8 = null,
    health_period_ns: if (evidence_enabled) u64 else void = if (evidence_enabled) 0 else {},
    evidence_stream_bytes: if (evidence_enabled) usize else void = if (evidence_enabled) 0 else {},
    run_id: if (evidence_enabled) ?evidence.RunId else void = if (evidence_enabled) null else {},
    creator_gate: if (evidence_enabled) ?*@import("evidence_gate.zig").Gate else void = if (evidence_enabled) null else {},
};

// ---------------------------------------------------------------------------
// per-worker listener instance
// ---------------------------------------------------------------------------

pub const Listener = struct {
    cfg: *const config.Listener,
    group: *upstream.Group,
    sel: upstream.Selector = .{},
    fd: sys.fd_t = -1,
    armed: bool = false,
    /// Template read by the kernel for multishot recvmsg (UDP only).
    msg: linux.msghdr = undefined,
    iov_dummy: posix.iovec = undefined,
    /// Cached bind address, sent in PROXY protocol as the destination.
    local: sys.Addr = .{},
    /// True when the client address must be resolved for every connection.
    needs_peer: bool = false,
};

pub const SendCtx = struct {
    free_next: u32 = 0,
    gen: u16 = 0,
    msg: linux.msghdr_const = undefined,
    iov: [tcp.MAX_IOV]posix.iovec_const = undefined,
};

// ---------------------------------------------------------------------------
// worker
// ---------------------------------------------------------------------------

pub const Worker = struct {
    id: u32,
    cpu: u32,
    shared: *Shared,
    stats: *metrics.Stats,
    trace: if (evidence_enabled) evidence_linux.Trace else void = if (evidence_enabled) .{} else {},

    ring: linux.IoUring = undefined,
    /// `io_uring_params.features` as reported at ring setup; consulted for
    /// opt-in knobs that need a capability the kernel must confirm.
    features: u32 = 0,
    /// The modern-flags setup was rejected and the ring runs the basic
    /// fallback. Opt-in knobs refuse this configuration outright: the
    /// feature bits alone cannot distinguish it (a 6.10+ kernel still
    /// reports them for a basic ring), and a knob measured only against
    /// the modern setup must not silently run on the other one.
    ring_fallback: bool = false,
    br: bufring.BufRing = .{},

    conns: pool.Pool(tcp.Conn) = .{},
    sessions: pool.Pool(udp.Session) = .{},
    sendctx: pool.Pool(SendCtx) = .{},

    conn_wheel: pool.Wheel(tcp.Conn) = .{},
    sess_wheel: pool.Wheel(udp.Session) = .{},

    /// UDP flow table: client address -> session index.
    buckets: []u32 = &.{},
    bucket_mask: u32 = 0,
    buckets_mem: []align(sys.page_size) u8 = &.{},

    listeners: []Listener = &.{},
    listeners_mem: []align(sys.page_size) u8 = &.{},
    /// Listening sockets bound by `prepare` on the main thread, handed to
    /// `init` here. Each entry is moved into its `Listener.fd` and reset to
    /// -1, so ownership afterwards sits where it always did; anything still
    /// set belongs to a worker that never finished starting, and `deinit`
    /// closes it.
    listener_fds: []sys.fd_t = &.{},

    rng: pool.Rng = undefined,
    now: u64 = 0,
    wake_fd: sys.fd_t = -1,
    wake_buf: u64 = 0,
    tick_ts: linux.kernel_timespec = .{ .sec = 0, .nsec = 0 },

    /// Receivers parked on buffer exhaustion, keyed by (conn_idx << 1 | dir).
    rearm_head: u32 = NIL,
    /// `napi_tracking static`: the NAPI ids this worker has registered with
    /// its ring, deduped so each accept costs one array scan and no syscall
    /// once the box's queues are known. 32 slots outlasts any NIC the fleet
    /// has seen (virtio-net: 1–2 RX queues); a full array logs once and
    /// stops adding rather than churning.
    napi_static: bool = false,
    napi_ids: [32]u32 = undefined,
    napi_ids_n: u8 = 0,
    napi_ids_warned: bool = false,
    /// Every zero-copy send asks the kernel to report, on its notification,
    /// whether the pages were actually sent zero-copy
    /// (IORING_SEND_ZC_REPORT_USAGE, Linux 6.2; `zc_copied`). An older
    /// kernel rejects the SQE with EINVAL at prep, so the first such refusal
    /// clears this for the worker, is logged once, and the send is reissued
    /// without the flag: zero-copy still applies, the counter just says
    /// nothing (issue #59).
    zc_report: bool = true,
    has_tcp: bool = false,
    has_udp: bool = false,
    draining: bool = false,
    drain_deadline: u64 = 0,
    /// Set by the worker thread once `init` has run (or failed).
    ready: std.atomic.Value(u8) = .init(0),
    /// Set by `init` to whether this worker's pin to `cpu` succeeded. Only
    /// meaningful once `ready` has been observed, and only consulted when
    /// `reuseport_steer` is on.
    pinned: std.atomic.Value(u8) = .init(0),

    const CQE_BATCH = 256;

    /// Called on the MAIN thread, once per worker, in worker order. Binds the
    /// worker's listening sockets and the wakeup descriptor the parent uses to
    /// signal a worker that has not finished starting up yet.
    ///
    /// The sockets are bound here rather than on the worker's own thread
    /// because a `SO_REUSEPORT` group orders its sockets by bind order, and
    /// that order is the only handle anything has on which worker owns which
    /// group slot. Bound from the workers themselves — as this used to be —
    /// the order was whatever the scheduler produced, so slot *i* belonged to
    /// an arbitrary worker. Bound from the loop that spawns them, group slot
    /// *i* belongs to worker *i*.
    ///
    /// That is the precondition ADR-0016 needed: its BPF program
    /// returns `raw_smp_processor_id()` and the kernel indexes the group with
    /// it. Note what this does NOT establish. Steering reaches the worker
    /// already running on that CPU only if worker *i* is in fact on CPU *i*,
    /// which needs `affinity on` and no more workers than CPUs — `main`
    /// assigns `cpu = i % ncpu`, so a worker count above `nproc` wraps and the
    /// correspondence breaks. Ordering the group is necessary for steering to
    /// be correct, not sufficient. `main` attaches the program only behind
    /// `reuseport_steer cpu`, after checking both; the default keeps the hash.
    ///
    /// Only descriptors move. Every allocation the worker will touch stays in
    /// `init`, on the worker's own thread, for NUMA first-touch (ADR-0003);
    /// descriptors are process-wide and cost nothing to hand down.
    pub fn prepare(self: *Worker, fds: []sys.fd_t) !void {
        const cfg = self.shared.cfg;
        // A real check, not `assert`: this is compiled out in the ReleaseFast
        // build the proxy actually ships, which is where a mismatched row
        // would do its damage rather than be caught.
        if (fds.len != cfg.listeners.len) return error.ListenersNotPrepared;
        self.listener_fds = fds;
        for (fds) |*fd| fd.* = -1;
        errdefer self.closePrepared();

        self.wake_fd = try sys.eventFd();

        for (cfg.listeners, 0..) |*lc, i| {
            fds[i] = try sys.makeListener(lc.addr, .{
                .stream = lc.proto == .tcp,
                .backlog = lc.backlog,
                .reuseport = true,
                .nodelay = lc.nodelay,
                .defer_accept = lc.defer_accept,
                .fastopen = lc.fastopen,
                .rcvbuf = lc.rcvbuf,
                .sndbuf = lc.sndbuf,
                .transparent = lc.transparent,
                .notsent_lowat = lc.notsent_lowat,
            });
        }
    }

    /// Undo `prepare` for a worker whose thread never started. Safe to call
    /// twice, and safe after `init` has taken the descriptors.
    pub fn closePrepared(self: *Worker) void {
        if (self.wake_fd >= 0) {
            sys.closeFd(self.wake_fd);
            self.wake_fd = -1;
        }
        for (self.listener_fds) |*fd| {
            if (fd.* >= 0) sys.closeFd(fd.*);
            fd.* = -1;
        }
    }

    /// Called on the worker's own thread. IORING_SETUP_SINGLE_ISSUER binds the
    /// ring to the task that created it, and DEFER_TASKRUN requires the waiter
    /// to be that same task — so the ring, and every allocation it will touch,
    /// is set up here rather than by the parent.
    pub fn init(self: *Worker) !void {
        const cfg = self.shared.cfg;
        // Recorded, not just attempted. `reuseport_steer` needs worker i to be
        // on CPU i, and `affinity on` is a request rather than a guarantee —
        // see `sys.pinToCpu`. `main` reads this after the readiness barrier and
        // refuses to attach a steering program if any worker did not land.
        if (cfg.affinity) self.pinned.store(@intFromBool(sys.pinToCpu(self.cpu)), .release);
        // Pre-fault evidence on the assigned CPU, just like the receive arena.
        // main exports it even when a later initialization step fails.
        if (comptime evidence_enabled) {
            self.trace = if (self.shared.evidence_stream_bytes == 0)
                try evidence_linux.Trace.init(self.shared.evidence_dir.?, self.id, evidence_capacity)
            else
                try evidence_linux.Trace.initStreaming(self.shared.evidence_dir.?, self.id, evidence_capacity, .{
                    .run_id = self.shared.run_id,
                    .ring_bytes = self.shared.evidence_stream_bytes,
                    .pool_capacity = perWorkerCap(cfg),
                    .buffer_capacity = cfg.buffers,
                    .slots = tcp.ZC_SLOTS,
                });
            self.trace.recorder.run_id = self.shared.run_id;
            self.trace.health_period_ns = self.shared.health_period_ns;
        }

        for (cfg.listeners) |*l| {
            if (l.proto == .tcp) self.has_tcp = true else self.has_udp = true;
        }

        try self.initRing();
        errdefer self.ring.deinit();
        // Opt-in, so a kernel that cannot do it is a startup failure rather
        // than a fallback: a knob that silently did not apply would make two
        // runs of the same configuration read as a measured difference.
        if (cfg.recv_bundle and (self.features & sys.IORING_FEAT_RECVSEND_BUNDLE) == 0) {
            sys.err("worker {d}: recv_bundle needs IORING_FEAT_RECVSEND_BUNDLE (Linux 6.10+)", .{self.id});
            return error.Sys;
        }
        if (cfg.recv_bundle and self.ring_fallback) {
            sys.err("worker {d}: recv_bundle refused on the basic-ring fallback: measured only against SINGLE_ISSUER|DEFER_TASKRUN", .{self.id});
            return error.Sys;
        }
        if (cfg.recv_bundle and self.id == 0)
            sys.info("recv bundles: multishot receives may span multiple buffers per completion", .{});
        if (cfg.napi_busy_poll_us != 0) {
            switch (cfg.napi_tracking) {
                .dynamic => sys.registerNapi(self.ring.fd, cfg.napi_busy_poll_us, cfg.napi_prefer_busy_poll) catch |e| {
                    sys.err("worker {d}: napi_busy_poll needs IORING_REGISTER_NAPI (Linux 6.8+ with CONFIG_NET_RX_BUSY_POLL)", .{self.id});
                    return e;
                },
                .static => {
                    sys.registerNapiStatic(self.ring.fd, cfg.napi_busy_poll_us, cfg.napi_prefer_busy_poll) catch |e| {
                        sys.err("worker {d}: napi_tracking static needs IO_URING_NAPI_TRACKING_STATIC (Linux 6.13+)", .{self.id});
                        return e;
                    };
                    self.napi_static = true;
                },
            }
            if (self.id == 0) sys.info("napi busy poll: {d} us per ring, prefer_busy_poll={s}, tracking={s}", .{
                cfg.napi_busy_poll_us,
                if (cfg.napi_prefer_busy_poll) "on" else "off",
                @tagName(cfg.napi_tracking),
            });
        }

        try self.br.init(self.ring.fd, 1, @intCast(cfg.buffers), cfg.buffer_size);
        errdefer self.br.deinit();

        const per_worker = perWorkerCap(cfg);
        if (self.has_tcp) {
            try self.conns.init(per_worker);
            try self.conn_wheel.init(1024, cfg.tick_ms, sys.nowMs());
            try self.sendctx.init(@min(4096, @max(64, cfg.buffers / 2)));
        }
        if (self.has_udp) {
            try self.sessions.init(per_worker);
            try self.sess_wheel.init(1024, cfg.tick_ms, sys.nowMs());
            const nbuckets = std.math.ceilPowerOfTwo(u32, per_worker * 2) catch 4096;
            self.buckets_mem = try sys.mapAnon(@as(usize, nbuckets) * @sizeOf(u32));
            const bp: [*]u32 = @ptrCast(@alignCast(self.buckets_mem.ptr));
            self.buckets = bp[0..nbuckets];
            @memset(self.buckets, NIL);
            self.bucket_mask = nbuckets - 1;
        }

        // The descriptors come from `prepare`, on another thread, so the
        // contract is worth enforcing rather than assuming: ReleaseFast drops
        // bounds checks, and an unprepared worker would otherwise read past
        // an empty slice instead of failing.
        if (self.listener_fds.len != cfg.listeners.len) return error.ListenersNotPrepared;

        self.listeners_mem = try sys.mapAnon(cfg.listeners.len * @sizeOf(Listener));
        const lp: [*]Listener = @ptrCast(@alignCast(self.listeners_mem.ptr));
        self.listeners = lp[0..cfg.listeners.len];

        // `mapAnon` returns zeroed pages, and a zeroed Listener has fd 0 — a
        // real descriptor, not the -1 the field defaults to. Give every entry
        // its defaults before anything below can fail, so an error partway
        // through cannot leave `deinit` closing stdin.
        for (self.listeners, 0..) |*l, i| {
            l.* = .{ .cfg = &cfg.listeners[i], .group = &self.shared.groups[i] };
        }

        for (cfg.listeners, 0..) |*lc, i| {
            const l = &self.listeners[i];
            try l.sel.init(l.group);
            // Bound by `prepare` on the main thread. Take ownership, so drain
            // and deinit keep releasing it through `Listener.fd` as before.
            l.fd = self.listener_fds[i];
            self.listener_fds[i] = -1;
            l.local = sys.localAddr(l.fd) catch lc.addr;
            l.needs_peer = lc.proxy_protocol != .none or lc.balance == .hash;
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
        }

        self.rng = pool.Rng.init(@as(u64, self.id) *% 0x9E3779B97F4A7C15 ^ sys.nowMs());
        self.now = sys.nowMs();
    }

    fn initRing(self: *Worker) !void {
        const cfg = self.shared.cfg;
        var flags: u32 = linux.IORING_SETUP_CLAMP | linux.IORING_SETUP_SUBMIT_ALL;
        // SINGLE_ISSUER + DEFER_TASKRUN move completion processing into our own
        // io_uring_enter() instead of running it from IPI/softirq context: far
        // less scheduler noise and measurably better tail latency.
        flags |= linux.IORING_SETUP_SINGLE_ISSUER | linux.IORING_SETUP_DEFER_TASKRUN;
        if (cfg.sqpoll) flags |= linux.IORING_SETUP_SQPOLL;

        var params = std.mem.zeroInit(linux.io_uring_params, .{
            .flags = flags,
            .sq_thread_idle = cfg.sqpoll_idle_ms,
            // A CQ twice the SQ absorbs multishot bursts without overflow.
            .cq_entries = @as(u32, cfg.sq_entries) * 2,
        });
        params.flags |= linux.IORING_SETUP_CQSIZE;

        self.ring = self.setupRing(cfg.sq_entries, &params) catch |e| {
            // DEFER_TASKRUN/SINGLE_ISSUER need >= 6.0; retry without them.
            sys.warn("io_uring setup with modern flags failed ({s}), retrying", .{@errorName(e)});
            var basic = std.mem.zeroInit(linux.io_uring_params, .{
                .flags = linux.IORING_SETUP_CLAMP,
                .sq_thread_idle = cfg.sqpoll_idle_ms,
            });
            self.ring = try self.setupRing(cfg.sq_entries, &basic);
            self.features = basic.features;
            self.ring_fallback = true;
            return;
        };
        self.features = params.features;
    }

    /// Zig 0.16 init_params mirror: only the syscall/outcome boundary differs.
    /// Queue mapping remains in the standard library's public constructors.
    pub fn setupRing(self: *Worker, entries: u16, p: *linux.io_uring_params) !linux.IoUring {
        if (comptime !evidence_enabled) return linux.IoUring.init_params(entries, p);
        const assert = std.debug.assert;
        assert(self.trace.setup_attempts < 2);
        const id = self.trace.setup_attempts;
        self.trace.setup_attempts += 1;
        var captured = evidence_linux.captureSnapshot(self.id, id, .setup);
        defer captured.close(); // Namespace identity stays alive through setup/mapping.
        captured.snapshot.setup = .{ .requested_flags = p.flags };
        const observed = &captured.snapshot.setup.?;
        defer {
            captured.snapshot.end_ns = evidence_linux.nowNs();
            self.trace.snapshots[id] = captured.snapshot;
            _ = self.recordEvidence(.{ .kind = .ring_setup_attempt, .snapshot_id = id });
        }
        errdefer |err| observed.error_name = @errorName(err);
        if (entries == 0) return error.EntriesZero;
        if (!std.math.isPowerOfTwo(entries)) return error.EntriesNotPowerOfTwo;
        assert(p.sq_entries == 0);
        assert(p.cq_entries == 0 or p.flags & linux.IORING_SETUP_CQSIZE != 0);
        assert(p.features == 0);
        assert(p.wq_fd == 0 or p.flags & linux.IORING_SETUP_ATTACH_WQ != 0);
        assert(p.resv[0] == 0);
        assert(p.resv[1] == 0);
        assert(p.resv[2] == 0);
        observed.stage = .raw_setup;
        observed.raw.begin_ns = evidence_linux.nowNs();
        const res = linux.io_uring_setup(entries, p);
        observed.raw.end_ns = evidence_linux.nowNs();
        if (linux.errno(res) == .SUCCESS) {
            observed.raw.value = @intCast(res);
            observed.returned_flags = p.flags;
            observed.returned_features = p.features;
        } else observed.raw.errno = @intCast(@intFromEnum(linux.errno(res)));
        switch (linux.errno(res)) {
            .SUCCESS => {},
            .FAULT => return error.ParamsOutsideAccessibleAddressSpace,
            .INVAL => return error.ArgumentsInvalid,
            .MFILE => return error.ProcessFdQuotaExceeded,
            .NFILE => return error.SystemFdQuotaExceeded,
            .NOMEM => return error.SystemResources,
            .PERM => return error.PermissionDenied,
            .NOSYS => return error.SystemOutdated,
            else => |errno| return @as(error{Unexpected}!linux.IoUring, posix.unexpectedErrno(errno)),
        }
        const fd: linux.fd_t = @intCast(res);
        assert(fd >= 0);
        errdefer _ = linux.close(fd);
        observed.stage = .single_mmap;
        if ((p.features & linux.IORING_FEAT_SINGLE_MMAP) == 0) return error.SystemOutdated;
        assert(p.sq_entries != 0);
        assert(p.cq_entries != 0);
        assert(p.cq_entries >= p.sq_entries);
        observed.stage = .submission_queue;
        var sq = try linux.IoUring.SubmissionQueue.init(fd, p.*);
        errdefer sq.deinit();
        observed.stage = .completion_queue;
        var cq = try linux.IoUring.CompletionQueue.init(fd, p.*, sq);
        errdefer cq.deinit();
        assert(sq.head.* == 0);
        assert(sq.tail.* == 0);
        assert(sq.mask == p.sq_entries - 1);
        assert(sq.dropped.* == 0);
        assert(sq.array.len == p.sq_entries);
        assert(sq.sqes.len == p.sq_entries);
        assert(sq.sqe_head == 0);
        assert(sq.sqe_tail == 0);
        assert(cq.head.* == 0);
        assert(cq.tail.* == 0);
        assert(cq.mask == p.cq_entries - 1);
        assert(cq.overflow.* == 0);
        assert(cq.cqes.len == p.cq_entries);
        observed.stage = .complete;
        return .{ .fd = fd, .sq = sq, .cq = cq, .flags = p.flags, .features = p.features };
    }

    pub fn deinit(self: *Worker) void {
        for (self.listeners) |*l| {
            if (l.fd >= 0) sys.closeFd(l.fd);
            l.sel.deinit();
        }
        // Sockets `prepare` bound for a worker whose `init` never took them,
        // because it failed or never ran.
        for (self.listener_fds) |*fd| {
            if (fd.* >= 0) sys.closeFd(fd.*);
            fd.* = -1;
        }
        if (self.listeners_mem.len > 0) sys.unmap(self.listeners_mem);
        if (self.buckets_mem.len > 0) sys.unmap(self.buckets_mem);
        if (self.wake_fd >= 0) sys.closeFd(self.wake_fd);
        self.conns.deinit();
        self.sessions.deinit();
        self.sendctx.deinit();
        self.conn_wheel.deinit();
        self.sess_wheel.deinit();
        self.br.deinit();
        self.ring.deinit();
    }

    fn perWorkerCap(cfg: *const config.Config) u32 {
        const n = if (cfg.workers == 0) sys.cpuCount() else cfg.workers;
        return @max(16, (cfg.max_conns + n - 1) / n);
    }

    // -----------------------------------------------------------------------
    // submission
    // -----------------------------------------------------------------------

    /// Reserves `n` submission entries in one go, submitting the ring
    /// first if fewer than `n` slots are free. Returns null only if the
    /// kernel refuses to drain, which callers treat as backpressure rather
    /// than as a fatal error. Entries that belong together (a request and
    /// its linked timeout) must come from one call: the submit inside a
    /// later call flushes every slot handed out so far, filled in or not,
    /// and the kernel then runs whatever the slot's memory held while the
    /// request written into it afterwards never leaves userspace (#54).
    pub fn reserve(self: *Worker, comptime n: u32) ?[n]*linux.io_uring_sqe {
        const entries: u32 = @intCast(self.ring.sq.sqes.len);
        var attempts: u8 = 0;
        while (entries - self.ring.sq_ready() < n) : (attempts += 1) {
            if (attempts < 64) {
                if (self.ring.submit()) |_| continue else |_| {}
            }
            // Never observed in practice with a 4096-entry ring, but if it
            // ever happens it is the difference between "slow" and "dropping
            // connections", so it must be visible.
            self.stats.sq_full.inc();
            sys.warn("worker {d}: submission queue exhausted", .{self.id});
            return null;
        }
        var out: [n]*linux.io_uring_sqe = undefined;
        for (&out) |*slot| {
            // The loop above made room for all `n`, and nothing else
            // takes entries from this ring between here and there.
            const s = self.ring.get_sqe() catch unreachable;
            self.stats.sqes.inc();
            s.flags = 0;
            s.ioprio = 0;
            s.buf_index = 0;
            s.personality = 0;
            slot.* = s;
        }
        return out;
    }

    /// One entry; see `reserve`.
    pub fn sqe(self: *Worker) ?*linux.io_uring_sqe {
        return (self.reserve(1) orelse return null)[0];
    }

    pub inline fn recordEvidence(self: *Worker, event: evidence.Event) ?u64 {
        if (evidence_enabled) return self.trace.record(event);
        return null;
    }

    pub fn recordTerminal(self: *Worker, kind: evidence.Kind) void {
        if (comptime evidence_enabled) {
            if (!self.trace.recorder.enabled) return;
            std.debug.assert(kind == .worker_stopped or kind == .worker_init_failed);
            var captured = evidence_linux.captureSnapshot(self.id, 2, .exit);
            defer captured.close();
            self.trace.snapshots[2] = captured.snapshot;
            _ = self.recordEvidence(.{ .kind = kind, .snapshot_id = 2 });
            self.trace.health(self.stats, if (kind == .worker_stopped) .worker_stopped else .worker_init_failed, null);
        }
    }

    pub fn cancelByUserData(self: *Worker, ud: u64) void {
        const request = self.recordEvidence(.{ .kind = .cancel_requested, .target_user_data = ud });
        const s = self.sqe() orelse {
            _ = self.recordEvidence(.{ .kind = .cancel_submit_failed, .target_user_data = ud, .cause_sequence = request });
            return;
        };
        s.prep_cancel(ud, 0);
        s.user_data = (UD{ .op = .ignore }).pack();
        if (evidence_enabled) {
            if (self.trace.cancelSubmitted(.{ .kind = .cancel_submitted, .target_user_data = ud, .cause_sequence = request }, @intFromEnum(Op.evidence_cancel))) |submission| {
                // Ledger index plus incarnation, never a retained-record offset
                // or connection reference. The full token survives CQE dispatch.
                s.user_data = UD.cancel(submission.token).pack();
                const target = UD.unpack(ud);
                if (target.op == .tcp_recv) {
                    _ = self.recordEvidence(.{
                        .kind = .receive_cancel_submitted,
                        .connection = @intCast(target.idx),
                        .generation = target.gen,
                        .direction = target.dir,
                        .target_user_data = ud,
                        .cause_sequence = submission.sequence,
                    });
                }
            }
        }
    }

    pub fn closeFdAsync(self: *Worker, fd: sys.fd_t, ud: UD) bool {
        const s = self.sqe() orelse {
            sys.closeFd(fd);
            return false;
        };
        s.prep_close(fd);
        s.user_data = ud.pack();
        return true;
    }

    // -----------------------------------------------------------------------
    // arming
    // -----------------------------------------------------------------------

    fn armAccept(self: *Worker, lid: u16) void {
        const l = &self.listeners[lid];
        if (l.armed or self.draining) return;
        const s = self.sqe() orelse return;
        // No address buffer: multishot completions would race on it. When the
        // peer address is actually needed we call getpeername once, on the
        // paths that need it.
        s.prep_multishot_accept(l.fd, null, null, linux.SOCK.CLOEXEC);
        s.user_data = (UD{ .op = .accept, .idx = lid }).pack();
        l.armed = true;
    }

    fn armUdpRecv(self: *Worker, lid: u16) void {
        const l = &self.listeners[lid];
        if (l.armed or self.draining) return;
        const s = self.sqe() orelse return;
        s.prep_recvmsg(l.fd, &l.msg, 0);
        s.ioprio |= linux.IORING_RECV_MULTISHOT;
        s.flags |= linux.IOSQE_BUFFER_SELECT;
        s.buf_index = self.br.group;
        s.user_data = (UD{ .op = .udp_recv_listen, .idx = lid }).pack();
        l.armed = true;
    }

    pub fn armListener(self: *Worker, lid: u16) void {
        if (self.listeners[lid].cfg.proto == .tcp) self.armAccept(lid) else self.armUdpRecv(lid);
    }

    fn armTick(self: *Worker) void {
        const s = self.sqe() orelse return;
        self.tick_ts = .{
            .sec = @intCast(self.shared.cfg.tick_ms / 1000),
            .nsec = @intCast((self.shared.cfg.tick_ms % 1000) * 1_000_000),
        };
        s.prep_timeout(&self.tick_ts, 0, 0);
        s.user_data = (UD{ .op = .tick }).pack();
    }

    fn armWake(self: *Worker) void {
        const s = self.sqe() orelse return;
        const buf: []u8 = std.mem.asBytes(&self.wake_buf);
        s.prep_read(self.wake_fd, buf, 0);
        s.user_data = (UD{ .op = .wake }).pack();
    }

    // -----------------------------------------------------------------------
    // buffer starvation parking
    // -----------------------------------------------------------------------

    pub fn parkForBuffers(self: *Worker, ci: u32, dir: u1) void {
        const c = self.conns.at(ci);
        if (c.dirs[dir].flags.in_rearm) return;
        c.dirs[dir].flags.in_rearm = true;
        c.rearm_next[dir] = self.rearm_head;
        self.rearm_head = (ci << 1) | dir;
        self.stats.buf_exhausted.inc();
    }

    /// Remove every parked entry naming `ci` before its slot is recycled.
    /// The list is singly linked *through the connections themselves*, so a
    /// freed slot's zeroed link would truncate the chain and strand every
    /// entry behind it with `in_rearm` still set — never re-armed, never
    /// re-parkable. ADR-0007 learned the same lesson for the timer wheel;
    /// the close path is cold, so a walk is the cheap correct answer here.
    pub fn unparkConn(self: *Worker, ci: u32) void {
        var node = self.rearm_head;
        var prev: u32 = NIL;
        while (node != NIL) {
            const nc = self.conns.at(node >> 1);
            const ndir: u1 = @intCast(node & 1);
            const next = nc.rearm_next[ndir];
            if (node >> 1 == ci) {
                nc.dirs[ndir].flags.in_rearm = false;
                nc.rearm_next[ndir] = NIL;
                if (prev == NIL)
                    self.rearm_head = next
                else
                    self.conns.at(prev >> 1).rearm_next[@intCast(prev & 1)] = next;
            } else prev = node;
            node = next;
        }
    }

    fn drainRearm(self: *Worker) void {
        var node = self.rearm_head;
        self.rearm_head = NIL;
        while (node != NIL) {
            const ci = node >> 1;
            const dir: u1 = @intCast(node & 1);
            const c = self.conns.at(ci);
            const next = c.rearm_next[dir];
            c.dirs[dir].flags.in_rearm = false;
            tcp.armRecv(self, ci, dir);
            node = next;
        }
    }

    // -----------------------------------------------------------------------
    // main loop
    // -----------------------------------------------------------------------

    pub fn run(self: *Worker) void {
        if (comptime evidence_enabled) self.trace.health(self.stats, .loop_entry, null);
        defer if (comptime evidence_enabled) self.trace.health(self.stats, .loop_exit, null);
        var cqes: [CQE_BATCH]linux.io_uring_cqe = undefined;

        for (self.listeners, 0..) |_, i| self.armListener(@intCast(i));
        self.armTick();
        self.armWake();

        var enter_errors: u32 = 0;
        while (true) {
            self.stats.loop_iterations.inc();
            self.stats.enters.inc();
            if (comptime evidence_enabled) self.trace.health(self.stats, .wait_enter, null);
            if (self.ring.submit_and_wait(1)) |_| {
                if (comptime evidence_enabled) self.trace.health(self.stats, .wait_return, null);
                enter_errors = 0;
            } else |e| {
                if (comptime evidence_enabled) self.trace.health(self.stats, .wait_error, @errorName(e));
                switch (e) {
                    error.SignalInterrupt, error.CompletionQueueOvercommitted => {},
                    else => {
                        enter_errors += 1;
                        if (enter_errors <= 3 or enter_errors % 4096 == 0)
                            sys.err("worker {d}: io_uring_enter: {s}", .{ self.id, @errorName(e) });
                        if (enter_errors > 64) {
                            sys.err("worker {d}: ring unusable, stopping", .{self.id});
                            self.shared.stop.store(true, .release);
                            if (comptime evidence_enabled) self.trace.health(self.stats, .ring_unusable, @errorName(e));
                            return;
                        }
                        sys.sleepMs(5);
                    },
                }
            }
            self.now = sys.nowMs();

            while (true) {
                const n = self.ring.copy_cqes(&cqes, 0) catch |err| blk: {
                    if (comptime evidence_enabled) self.trace.health(self.stats, .copy_error, @errorName(err));
                    break :blk 0;
                };
                if (n == 0) break;
                self.stats.cqes.add(n);
                self.dispatchBatch(cqes[0..n]);
                if (n < CQE_BATCH) break;
            }

            // Publish reclaimed buffers once per iteration, then wake anyone
            // that stalled waiting for them.
            // Re-arm buffer-starved receives only once the ring has real
            // headroom: re-arming into a still-dry arena completes ENOBUFS
            // and re-parks, one no-op submission and completion per parked
            // connection per loop — ~100k/s of pure spin derived from
            // ADR-0017's exhaustion window (#28). `starved()` exists for
            // exactly this judgement. Every availability increase passes
            // through a flush, so a skipped re-arm is always retried on the
            // flush that crosses the threshold; the wait is bounded by the
            // holders' own recv_high pauses and, at worst, the idle reap
            // releasing them.
            if (self.br.flush() and self.rearm_head != NIL and !self.br.starved()) self.drainRearm();
            self.stats.bufs_held.add(@as(i64, self.br.held) - self.stats.bufs_held.get());
            self.stats.conns_live.add(@as(i64, self.conns.live) - self.stats.conns_live.get());
            // A completion queue that overflows is stashed by the kernel
            // rather than dropped (IORING_FEAT_NODROP), but it costs an extra
            // copy and signals the ring is undersized for the load.
            const ovf: i64 = @intCast(@atomicLoad(u32, self.ring.cq.overflow, .monotonic));
            self.stats.cq_overflow.add(ovf - self.stats.cq_overflow.get());
            if (comptime evidence_enabled) self.trace.health(self.stats, .iteration_end, null);

            if (self.draining and self.conns.live == 0 and self.sessions.live == 0) break;
        }

        _ = self.ring.submit() catch |err| {
            if (comptime evidence_enabled) self.trace.health(self.stats, .submit_error, @errorName(err));
        };
    }

    /// Batch intake shared by the ring loop and deterministic fixtures. Every
    /// completion here is already owned by userspace: one naming a provided
    /// buffer occupies that buffer from the moment `copy_cqes` returned, not
    /// from the moment it is dispatched. The census is therefore sampled
    /// before any dispatch in the batch, because that instant is the batch's
    /// physical-occupancy maximum — dispatch only trades intake for
    /// ownership. A copied batch must not be dispatched any other way, or its
    /// buffers stay invisible to occupancy accounting.
    pub fn dispatchBatch(self: *Worker, cqes: []const linux.io_uring_cqe) void {
        if (evidence_enabled) {
            _ = self.recordEvidence(.{ .kind = .intake_copied, .intake = .{
                .copied = @intCast(cqes.len),
                .held = self.br.held,
                .unpublished = self.br.pending,
                .cq_ready = self.ring.cq_ready(),
                .bundles = self.shared.cfg.recv_bundle,
            } });
        }
        for (cqes) |cqe| self.dispatch(cqe);
    }

    /// Completion intake shared by the ring loop and deterministic fixtures.
    /// Prefer `dispatchBatch`; a bare single completion is only equivalent
    /// when intake and ownership coincide, which holds for one CQE alone.
    pub fn dispatch(self: *Worker, cqe: linux.io_uring_cqe) void {
        const ud = UD.unpack(cqe.user_data);
        var completion = evidence.Event{
            .kind = .completion,
            .user_data = cqe.user_data,
            .result = cqe.res,
            .cqe_flags = cqe.flags,
        };
        switch (ud.op) {
            .tcp_connect, .tcp_close => {
                completion.connection = @intCast(ud.idx);
                completion.generation = ud.gen;
            },
            .tcp_recv => {
                completion.connection = @intCast(ud.idx);
                completion.generation = ud.gen;
                completion.direction = ud.dir;
                // Names the buffer this completion took physical ownership of
                // at intake, so occupancy can retire it without the consumer
                // decoding io_uring flag layouts.
                if (evidence_enabled) completion.buffer_id = bufferOf(cqe);
            },
            .tcp_send => {
                completion.connection = @intCast(ud.idx);
                completion.generation = ud.gen;
                completion.direction = ud.dir;
                if (ud.aux != 0xFFFF) completion.slot = @intCast(ud.aux);
            },
            else => {},
        }
        if (comptime evidence_enabled) {
            // Only a validated live TCP identity lends its reference snapshot.
            // Cancel correlation indices are not connection indices.
            switch (ud.op) {
                .tcp_connect, .tcp_recv, .tcp_send, .tcp_close => {
                    if (ud.idx < self.conns.items.len) {
                        const c = self.conns.at(ud.idx);
                        if (c.gen == ud.gen and c.state != .free) completion.refs = c.refs;
                    }
                },
                else => {},
            }
            if (cqe.res == -@as(i32, @intFromEnum(linux.E.NOMEM))) {
                const read = evidence_linux.readLimits();
                completion.limit_read = read.value orelse if (read.errno) |errno| evidence.LimitRead.unavailable(errno) else .unknown;
            }
        }
        _ = self.recordEvidence(completion);
        switch (ud.op) {
            .ignore => {},
            .evidence_cancel => {
                if (evidence_enabled)
                    _ = self.trace.cancelCompleted(ud.cancelToken() orelse 0, cqe.res, cqe.flags);
            },
            .tick => self.onTick(cqe),
            .wake => self.onWake(cqe),
            .accept => self.onAccept(ud, cqe),
            .tcp_connect, .tcp_recv, .tcp_send, .tcp_close => tcp.dispatch(self, ud, cqe),
            .udp_recv_listen, .udp_recv_up, .udp_send_up, .udp_send_cli, .udp_close => udp.dispatch(self, ud, cqe),
        }
    }

    fn onAccept(self: *Worker, ud: UD, cqe: linux.io_uring_cqe) void {
        const lid: u16 = @intCast(ud.idx);
        if (!hasMore(cqe)) self.listeners[lid].armed = false;

        if (cqe.res >= 0) {
            tcp.onAccept(self, lid, @intCast(cqe.res));
        } else switch (@as(linux.E, @enumFromInt(@as(u32, @intCast(-cqe.res))))) {
            .CANCELED, .INTR => {},
            .MFILE, .NFILE, .NOMEM => {
                self.stats.conns_rejected.inc();
                sys.warn("worker {d}: accept: out of file descriptors", .{self.id});
            },
            else => |e| {
                sys.debug("accept failed: {s}", .{@tagName(e)});
                // A client that gives up between SYN and accept lands here as
                // ECONNABORTED; that is the peer's business, not a fault.
                if (isPeerAbort(e)) self.stats.peer_resets.inc() else self.stats.io_errors.inc();
            },
        }

        if (!self.listeners[lid].armed) self.armListener(lid);
    }

    /// `napi_tracking static` (issue #47): learn which NAPI instance delivers
    /// a socket's packets and register it with this worker's ring. Called on
    /// every accept and successful upstream connect; after the first
    /// connection per RX queue this is one getsockopt plus an array scan,
    /// and on a device that never sets `sk_napi_id` (loopback) it registers
    /// nothing at all — `zl4_napi_ids_tracked` staying zero is the visible
    /// form of that. A registered id is never deleted: a stale one after a
    /// queue reconfiguration is a silent no-op in the kernel's busy loop.
    pub fn noteNapiId(self: *Worker, fd: sys.fd_t) void {
        if (!self.napi_static) return;
        const id = sys.incomingNapiId(fd) orelse return;
        for (self.napi_ids[0..self.napi_ids_n]) |known| {
            if (known == id) return;
        }
        if (self.napi_ids_n == self.napi_ids.len) {
            if (!self.napi_ids_warned) {
                sys.warn("worker {d}: napi id table full at {d} entries; further RX queues will not be busy-polled", .{ self.id, self.napi_ids.len });
                self.napi_ids_warned = true;
            }
            return;
        }
        sys.napiStaticAddId(self.ring.fd, id) catch return;
        self.napi_ids[self.napi_ids_n] = id;
        self.napi_ids_n += 1;
        self.stats.napi_ids_tracked.inc();
    }

    fn onTick(self: *Worker, cqe: linux.io_uring_cqe) void {
        _ = cqe;
        if (self.has_tcp) {
            var idx = self.conn_wheel.advance(self.conns.items, self.now);
            while (idx != NIL) {
                const next = self.conns.at(idx).wheel_next;
                tcp.onTimeout(self, idx);
                idx = next;
            }
        }
        if (self.has_udp) {
            var idx = self.sess_wheel.advance(self.sessions.items, self.now);
            while (idx != NIL) {
                const next = self.sessions.at(idx).wheel_next;
                udp.onTimeout(self, idx);
                idx = next;
            }
        }
        // A listener that lost its multishot arm (ENOBUFS, cancellation)
        // is revived here rather than being silently dead.
        for (self.listeners, 0..) |*l, i| {
            if (!l.armed and !self.draining) self.armListener(@intCast(i));
        }
        // Connections that outlive the drain window are cut off.
        if (self.draining and self.now >= self.drain_deadline) self.forceClose();
        self.armTick();
    }

    fn onWake(self: *Worker, cqe: linux.io_uring_cqe) void {
        _ = cqe;
        if (self.shared.stop.load(.acquire)) {
            self.beginDrain();
            return;
        }
        self.armWake();
    }

    /// Stop accepting, but let established connections finish. New work is
    /// refused immediately; existing work gets `drain_timeout` to complete.
    fn beginDrain(self: *Worker) void {
        if (self.draining) return;
        self.draining = true;
        self.drain_deadline = self.now + self.shared.cfg.drain_timeout_ms;
        sys.info("worker {d}: draining {d} connections, {d} udp sessions", .{
            self.id, self.conns.live, self.sessions.live,
        });
        for (self.listeners, 0..) |*l, i| {
            if (l.fd < 0) continue;
            // The armed multishot accept holds its own reference to the
            // listening socket, so closing our descriptor does not stop the
            // port accepting, and an async close can be lost if this worker
            // finishes draining before io_uring issues it. shutdown(2) on a
            // listening socket takes it out of service immediately.
            if (l.armed) {
                const op: Op = if (l.cfg.proto == .tcp) .accept else .udp_recv_listen;
                self.cancelByUserData((UD{ .op = op, .idx = @intCast(i) }).pack());
            }
            _ = linux.shutdown(l.fd, SHUT_RDWR);
            sys.closeFd(l.fd);
            l.fd = -1;
            l.armed = true; // never re-arm
        }
        // Leaving the SO_REUSEPORT group promptly hands pending SYNs to the
        // remaining sockets in the group instead of resetting them.
        _ = self.ring.submit() catch {};
    }

    fn forceClose(self: *Worker) void {
        if (self.conns.live == 0 and self.sessions.live == 0) return;
        sys.warn("worker {d}: drain deadline reached, closing {d} connections", .{
            self.id, self.conns.live,
        });
        var i: u32 = 0;
        while (i < self.conns.cap) : (i += 1) {
            if (self.conns.at(i).state != .free) tcp.beginClose(self, i);
        }
        i = 0;
        while (i < self.sessions.cap) : (i += 1) {
            if (self.sessions.at(i).state != .free) udp.closeSession(self, i);
        }
        self.drain_deadline = self.now + 1000;
    }
};

// ---------------------------------------------------------------------------
// tests
// ---------------------------------------------------------------------------

test "ENOMEM handling alone samples limits and terminal snapshot never touches a ring" {
    if (@import("builtin").os.tag != .linux or !evidence_enabled) return error.SkipZigTest;
    var stats = metrics.Stats{};
    // Undefined ring and shared state: ignored completions and exit may not
    // inspect either. The limit is observed now, not at a prior kernel charge.
    var w = Worker{ .id = 3, .cpu = 0, .shared = undefined, .stats = &stats };
    var records: [3]evidence.Record = undefined;
    w.trace.recorder = evidence.Recorder.init(3, &records);
    var cancel_entries: [records.len]@import("evidence_cancel.zig").Entry = undefined;
    w.trace.cancels = try @import("evidence_cancel.zig").Ledger.init(&cancel_entries);
    w.dispatch(.{ .user_data = 0, .res = 0, .flags = 0 });
    w.dispatch(.{ .user_data = 0, .res = -12, .flags = 0 });
    w.recordTerminal(.worker_init_failed);
    const events = w.trace.recorder.records();
    try std.testing.expectEqual(@as(?evidence.LimitRead, null), events[0].event.limit_read);
    try std.testing.expect(events[1].event.limit_read != null);
    try std.testing.expectEqual(@as(?i32, -12), events[1].event.result);
    try std.testing.expectEqual(@as(?u8, 2), events[2].event.snapshot_id);
    try std.testing.expectEqual(@as(?u32, @intCast(linux.gettid())), w.trace.snapshots[2].tid.value);
    try std.testing.expect(w.trace.snapshots[2].setup == null);
    var absent = Worker{ .id = 4, .cpu = 0, .shared = undefined, .stats = &stats };
    absent.recordTerminal(.worker_init_failed);
    try std.testing.expectEqual(@as(usize, 0), absent.trace.recorder.used);
}

test "setup seam matches std constructor and records validation and raw setup outcomes" {
    if (@import("builtin").os.tag != .linux or !evidence_enabled) return error.SkipZigTest;
    var stats = metrics.Stats{};
    var w = Worker{ .id = 3, .cpu = 0, .shared = undefined, .stats = &stats };
    var records: [2]evidence.Record = undefined;
    w.trace.recorder = evidence.Recorder.init(3, &records);
    var cancel_entries: [records.len]@import("evidence_cancel.zig").Entry = undefined;
    w.trace.cancels = try @import("evidence_cancel.zig").Ledger.init(&cancel_entries);
    var invalid = std.mem.zeroes(linux.io_uring_params);
    try std.testing.expectError(error.EntriesZero, w.setupRing(0, &invalid));
    try std.testing.expectEqual(evidence.Kind.ring_setup_attempt, w.trace.recorder.records()[0].event.kind);
    try std.testing.expectEqualStrings("EntriesZero", w.trace.snapshots[0].setup.?.error_name.?);
    try std.testing.expectEqual(@as(?i32, null), w.trace.snapshots[0].setup.?.raw.value);
    invalid.flags = 1 << 31;
    try std.testing.expectError(error.ArgumentsInvalid, w.setupRing(8, &invalid));
    try std.testing.expectEqual(@as(?u16, 22), w.trace.snapshots[1].setup.?.raw.errno);
    try std.testing.expectEqual(@as(?u8, 1), w.trace.recorder.records()[1].event.snapshot_id);
}

test "setup seam modern and basic queues are mapped usable and equivalent to std" {
    if (@import("builtin").os.tag != .linux or !evidence_enabled) return error.SkipZigTest;
    const modern = linux.IORING_SETUP_CLAMP | linux.IORING_SETUP_SUBMIT_ALL | linux.IORING_SETUP_SINGLE_ISSUER | linux.IORING_SETUP_DEFER_TASKRUN;
    for ([_]u32{ modern, linux.IORING_SETUP_CLAMP }) |flags| {
        var reference_params = std.mem.zeroInit(linux.io_uring_params, .{ .flags = flags });
        var reference = linux.IoUring.init_params(8, &reference_params) catch |err| switch (err) {
            error.PermissionDenied, error.SystemOutdated, error.ArgumentsInvalid => continue,
            else => return err,
        };
        defer reference.deinit();
        var stats = metrics.Stats{};
        var w = Worker{ .id = 3, .cpu = 0, .shared = undefined, .stats = &stats };
        var records: [1]evidence.Record = undefined;
        w.trace.recorder = evidence.Recorder.init(3, &records);
        var cancel_entries: [records.len]@import("evidence_cancel.zig").Entry = undefined;
        w.trace.cancels = try @import("evidence_cancel.zig").Ledger.init(&cancel_entries);
        var params = std.mem.zeroInit(linux.io_uring_params, .{ .flags = flags });
        var observed = try w.setupRing(8, &params);
        defer observed.deinit();
        try std.testing.expectEqual(reference.flags, observed.flags);
        try std.testing.expectEqual(reference.features, observed.features);
        try std.testing.expectEqual(reference.sq.sqes.len, observed.sq.sqes.len);
        try std.testing.expectEqual(reference.cq.cqes.len, observed.cq.cqes.len);
        for ([_]*linux.IoUring{ &reference, &observed }) |ring| {
            const sqe = try ring.get_sqe();
            sqe.prep_nop();
            sqe.user_data = 123;
            _ = try ring.submit_and_wait(1);
            const cqe = try ring.copy_cqe();
            try std.testing.expectEqual(@as(u64, 123), cqe.user_data);
            try std.testing.expectEqual(@as(i32, 0), cqe.res);
        }
        try std.testing.expectEqual(@as(?u32, params.features), w.trace.snapshots[0].setup.?.returned_features);
        try std.testing.expectEqual(@as(?i32, observed.fd), w.trace.snapshots[0].setup.?.raw.value);
        try std.testing.expectEqual(@as(?[]const u8, null), w.trace.snapshots[0].setup.?.error_name);
    }
}

test "evidence correlates a real cancel CQE to its exact target without a connection reference" {
    if (@import("builtin").os.tag != .linux or !evidence_enabled) return error.SkipZigTest;
    var stats = metrics.Stats{};
    var w = Worker{ .id = 0, .cpu = 0, .shared = undefined, .stats = &stats };
    w.ring = linux.IoUring.init(8, 0) catch return error.SkipZigTest;
    defer w.ring.deinit();
    var storage: [4]evidence.Record = undefined;
    w.trace.recorder = evidence.Recorder.init(0, &storage);
    var cancel_entries: [storage.len]@import("evidence_cancel.zig").Entry = undefined;
    w.trace.cancels = try @import("evidence_cancel.zig").Ledger.init(&cancel_entries);
    // No SQE has this target, so the kernel must return ENOENT. There is no
    // connection table: cancel completion must never dereference the target.
    const target = (UD{ .op = .tcp_send, .idx = 42, .gen = 9, .dir = 1, .aux = 7 }).pack();
    w.cancelByUserData(target);
    _ = try w.ring.submit_and_wait(1);
    const cqe = try w.ring.copy_cqe();
    w.dispatch(cqe);
    const records = w.trace.recorder.records();
    try std.testing.expectEqual(@as(usize, 4), records.len);
    try std.testing.expectEqual(evidence.Kind.cancel_requested, records[0].event.kind);
    try std.testing.expectEqual(evidence.Kind.cancel_submitted, records[1].event.kind);
    try std.testing.expectEqual(evidence.Kind.cancel_completed, records[3].event.kind);
    try std.testing.expectEqual(@as(?u64, target), records[3].event.target_user_data);
    try std.testing.expectEqual(@as(?u64, 2), records[3].event.cause_sequence);
    try std.testing.expectEqual(@as(?i32, -2), records[3].event.result);
    try std.testing.expect(w.trace.recorder.summary().loss_free);
}

test "receive cancellation submission identifies its operation and direction" {
    if (@import("builtin").os.tag != .linux or !evidence_enabled) return error.SkipZigTest;
    var stats = metrics.Stats{};
    var w = Worker{ .id = 0, .cpu = 0, .shared = undefined, .stats = &stats };
    w.ring = linux.IoUring.init(8, 0) catch return error.SkipZigTest;
    defer w.ring.deinit();
    var storage: [3]evidence.Record = undefined;
    w.trace.recorder = evidence.Recorder.init(0, &storage);
    var cancel_entries: [storage.len]@import("evidence_cancel.zig").Entry = undefined;
    w.trace.cancels = try @import("evidence_cancel.zig").Ledger.init(&cancel_entries);

    const target = (UD{ .op = .tcp_recv, .idx = 11, .dir = 1, .gen = 5 }).pack();
    w.cancelByUserData(target);

    const records = w.trace.recorder.records();
    try std.testing.expectEqual(@as(usize, 3), records.len);
    try std.testing.expectEqual(evidence.Kind.cancel_submitted, records[1].event.kind);
    try std.testing.expectEqual(evidence.Kind.receive_cancel_submitted, records[2].event.kind);
    try std.testing.expectEqual(@as(?u32, 11), records[2].event.connection);
    try std.testing.expectEqual(@as(?u16, 5), records[2].event.generation);
    try std.testing.expectEqual(@as(?u1, 1), records[2].event.direction);
    try std.testing.expectEqual(@as(?u64, target), records[2].event.target_user_data);
}

test "dispatch emits connection-free evidence before recycling the connection" {
    if (@import("builtin").os.tag != .linux or !evidence_enabled) return error.SkipZigTest;
    var stats = metrics.Stats{};
    var w = Worker{ .id = 0, .cpu = 0, .shared = undefined, .stats = &stats };
    w.ring = linux.IoUring.init(8, 0) catch return error.SkipZigTest;
    defer w.ring.deinit();
    try w.conns.init(1);
    defer w.conns.deinit();

    const ci = w.conns.alloc().?;
    const c = w.conns.at(ci);
    c.* = .{ .gen = 37, .state = .closing, .refs = 1 };
    var storage: [3]evidence.Record = undefined;
    w.trace.recorder = evidence.Recorder.init(0, &storage);
    var cancel_entries: [storage.len]@import("evidence_cancel.zig").Entry = undefined;
    w.trace.cancels = try @import("evidence_cancel.zig").Ledger.init(&cancel_entries);

    var cqe = std.mem.zeroes(linux.io_uring_cqe);
    cqe.user_data = (UD{ .op = .tcp_close, .idx = @intCast(ci), .gen = c.gen }).pack();
    w.dispatch(cqe);

    const records = w.trace.recorder.records();
    try std.testing.expectEqual(@as(usize, 3), records.len);
    try std.testing.expectEqual(@as(?u16, 1), records[0].event.refs);
    try std.testing.expectEqual(evidence.Kind.reference_released, records[1].event.kind);
    try std.testing.expectEqual(@as(?u16, 0), records[1].event.refs);
    try std.testing.expectEqual(cqe.user_data, records[1].event.user_data.?);
    try std.testing.expectEqual(@as(?u16, 0), records[2].event.refs);
    try std.testing.expect(w.trace.recorder.summary().loss_free);
    try std.testing.expectEqual(evidence.Kind.completion, records[0].event.kind);
    try std.testing.expectEqual(@as(?u32, ci), records[0].event.connection);
    try std.testing.expectEqual(@as(?u16, 37), records[0].event.generation);
    try std.testing.expectEqual(evidence.Kind.connection_free, records[2].event.kind);
    try std.testing.expectEqual(@as(?u32, ci), records[2].event.connection);
    try std.testing.expectEqual(@as(?u16, 37), records[2].event.generation);
    try std.testing.expectEqual(@as(u32, 0), w.conns.live);
    try std.testing.expectEqual(tcp.State.free, c.state);
}

test "kick emits the selected zero-copy slot and opcode" {
    if (@import("builtin").os.tag != .linux or !evidence_enabled) return error.SkipZigTest;
    var stats = metrics.Stats{};
    var w = Worker{ .id = 0, .cpu = 0, .shared = undefined, .stats = &stats };
    w.ring = linux.IoUring.init(8, 0) catch return error.SkipZigTest;
    defer w.ring.deinit();
    w.br.init(w.ring.fd, 1, 64, 4096) catch return error.SkipZigTest;
    defer w.br.deinit();
    try w.conns.init(1);
    defer w.conns.deinit();

    var lc = config.Listener{ .zerocopy_min = 1 };
    var listeners = [_]Listener{.{ .cfg = &lc, .group = undefined }};
    w.listeners = &listeners;
    const ci = w.conns.alloc().?;
    const c = w.conns.at(ci);
    c.* = .{ .gen = 12, .lid = 0, .fd_c = 1, .fd_u = 1, .state = .active };
    w.br.take(0, 0, 128);
    c.dirs[0] = .{ .head = 0, .tail = 0, .queued = 128 };
    var storage: [2]evidence.Record = undefined;
    w.trace.recorder = evidence.Recorder.init(0, &storage);
    var cancel_entries: [storage.len]@import("evidence_cancel.zig").Entry = undefined;
    w.trace.cancels = try @import("evidence_cancel.zig").Ledger.init(&cancel_entries);

    tcp.kick(&w, ci, 0);

    try std.testing.expectEqual(evidence.Kind.reference_acquired, w.trace.recorder.records()[0].event.kind);
    try std.testing.expect(w.trace.recorder.summary().loss_free);
    const records = w.trace.recorder.records()[1..];
    try std.testing.expectEqual(@as(usize, 1), records.len);
    try std.testing.expectEqual(evidence.Kind.send_selected, records[0].event.kind);
    try std.testing.expectEqual(@as(?u32, ci), records[0].event.connection);
    try std.testing.expectEqual(@as(?u16, 12), records[0].event.generation);
    try std.testing.expectEqual(@as(?u1, 0), records[0].event.direction);
    try std.testing.expectEqual(@as(?u8, 0), records[0].event.slot);
    try std.testing.expectEqual(evidence.Opcode.send_zc, records[0].event.opcode.?);
    try std.testing.expectEqual(@as(?u32, 128), records[0].event.payload_bytes);
    try std.testing.expectEqual(@as(?u32, 128), records[0].event.whole_chain_bytes);
    try std.testing.expectEqual(@as(?u16, 1), records[0].event.refs);
}

test "kick emits SENDMSG_ZC for a multi-buffer chain" {
    if (@import("builtin").os.tag != .linux or !evidence_enabled) return error.SkipZigTest;
    var stats = metrics.Stats{};
    var w = Worker{ .id = 0, .cpu = 0, .shared = undefined, .stats = &stats };
    w.ring = linux.IoUring.init(8, 0) catch return error.SkipZigTest;
    defer w.ring.deinit();
    w.br.init(w.ring.fd, 1, 64, 4096) catch return error.SkipZigTest;
    defer w.br.deinit();
    try w.conns.init(1);
    defer w.conns.deinit();
    try w.sendctx.init(1);
    defer w.sendctx.deinit();

    var lc = config.Listener{ .zerocopy_min = 1 };
    var listeners = [_]Listener{.{ .cfg = &lc, .group = undefined }};
    w.listeners = &listeners;
    const ci = w.conns.alloc().?;
    const c = w.conns.at(ci);
    c.* = .{ .gen = 14, .lid = 0, .fd_c = 1, .fd_u = 1, .state = .active };
    w.br.take(0, 0, 128);
    w.br.take(1, 0, 64);
    w.br.next[0] = 1;
    c.dirs[0] = .{ .head = 0, .tail = 1, .queued = 192 };
    var storage: [2]evidence.Record = undefined;
    w.trace.recorder = evidence.Recorder.init(0, &storage);
    var cancel_entries: [storage.len]@import("evidence_cancel.zig").Entry = undefined;
    w.trace.cancels = try @import("evidence_cancel.zig").Ledger.init(&cancel_entries);

    tcp.kick(&w, ci, 0);

    try std.testing.expect(w.trace.recorder.summary().loss_free);
    const record = w.trace.recorder.records()[1];
    try std.testing.expectEqual(evidence.Kind.send_selected, record.event.kind);
    try std.testing.expectEqual(evidence.Opcode.sendmsg_zc, record.event.opcode.?);
    try std.testing.expectEqual(@as(?u32, 192), record.event.payload_bytes);
    try std.testing.expectEqual(@as(?u32, 192), record.event.whole_chain_bytes);
}

test "dispatch emits a TCP send completion for its exact slot" {
    if (@import("builtin").os.tag != .linux or !evidence_enabled) return error.SkipZigTest;
    var stats = metrics.Stats{};
    var w = Worker{ .id = 0, .cpu = 0, .shared = undefined, .stats = &stats };
    w.ring = linux.IoUring.init(8, 0) catch return error.SkipZigTest;
    defer w.ring.deinit();
    try w.conns.init(1);
    defer w.conns.deinit();

    var lc = config.Listener{};
    var listeners = [_]Listener{.{ .cfg = &lc, .group = undefined }};
    w.listeners = &listeners;
    const ci = w.conns.alloc().?;
    const c = w.conns.at(ci);
    c.* = .{ .gen = 21, .lid = 0, .state = .active, .refs = 1 };
    c.dirs[1].flags.send_busy = true;
    const slot = tcp.ZC_SLOTS - 1;
    c.dirs[1].send_aux = slot;
    var storage: [7]evidence.Record = undefined;
    w.trace.recorder = evidence.Recorder.init(0, &storage);
    var cancel_entries: [storage.len]@import("evidence_cancel.zig").Entry = undefined;
    w.trace.cancels = try @import("evidence_cancel.zig").Ledger.init(&cancel_entries);

    var cqe = std.mem.zeroes(linux.io_uring_cqe);
    cqe.user_data = (UD{ .op = .tcp_send, .idx = @intCast(ci), .dir = 1, .gen = c.gen, .aux = slot }).pack();
    cqe.res = -@as(i32, @intCast(@intFromEnum(linux.E.CANCELED)));
    w.dispatch(cqe);

    const records = w.trace.recorder.records();
    try std.testing.expectEqual(@as(usize, 4), records.len);
    try std.testing.expectEqual(evidence.Kind.send_completed, records[1].event.kind);
    try std.testing.expectEqual(@as(?u32, ci), records[1].event.connection);
    try std.testing.expectEqual(@as(?u16, 21), records[1].event.generation);
    try std.testing.expectEqual(@as(?u1, 1), records[1].event.direction);
    try std.testing.expectEqual(@as(?u8, slot), records[1].event.slot);
    try std.testing.expectEqual(@as(?i32, -125), records[1].event.result);

    c.refs = 1;
    c.dirs[1].flags.send_busy = true;
    var success = std.mem.zeroes(linux.io_uring_cqe);
    success.user_data = (UD{ .op = .tcp_send, .idx = @intCast(ci), .dir = 1, .gen = c.gen, .aux = slot }).pack();
    success.res = 64;
    success.flags = linux.IORING_CQE_F_MORE;
    w.dispatch(success);
    const all_records = w.trace.recorder.records();
    try std.testing.expectEqual(@as(usize, 7), all_records.len);
    try std.testing.expectEqual(evidence.Kind.send_completed, all_records[5].event.kind);
    try std.testing.expectEqual(@as(?u32, 64), all_records[5].event.payload_bytes);
    try std.testing.expectEqual(evidence.Kind.send_state_settled, all_records[6].event.kind);
    try std.testing.expect(w.trace.recorder.summary().loss_free);
}

test "dispatch records notification completion and release separately" {
    if (@import("builtin").os.tag != .linux or !evidence_enabled) return error.SkipZigTest;
    var stats = metrics.Stats{};
    var w = Worker{ .id = 0, .cpu = 0, .shared = undefined, .stats = &stats };
    w.ring = linux.IoUring.init(8, 0) catch return error.SkipZigTest;
    defer w.ring.deinit();
    w.br.init(w.ring.fd, 1, 64, 4096) catch return error.SkipZigTest;
    defer w.br.deinit();
    try w.conns.init(1);
    defer w.conns.deinit();

    var lc = config.Listener{};
    var listeners = [_]Listener{.{ .cfg = &lc, .group = undefined }};
    w.listeners = &listeners;
    const ci = w.conns.alloc().?;
    const c = w.conns.at(ci);
    c.* = .{ .gen = 29, .lid = 0, .state = .active, .refs = 1 };
    w.br.take(0, 0, 128);
    w.br.take(1, 0, 64);
    w.br.off[1] = 32;
    w.br.len[1] = 32;
    w.br.pin(1);
    w.br.release(1);
    c.dirs[0].zc[0] = 0;
    c.dirs[0].zc_pin[0] = 1;
    c.dirs[0].evidence_prefix[0] = 32;
    c.dirs[0].zc_pending = 1;
    c.dirs[0].queued = 128;
    w.stats.zc_held_up.add(128);
    var storage: [8]evidence.Record = undefined;
    w.trace.recorder = evidence.Recorder.init(0, &storage);
    var cancel_entries: [storage.len]@import("evidence_cancel.zig").Entry = undefined;
    w.trace.cancels = try @import("evidence_cancel.zig").Ledger.init(&cancel_entries);

    var cqe = std.mem.zeroes(linux.io_uring_cqe);
    cqe.user_data = (UD{ .op = .tcp_send, .idx = @intCast(ci), .gen = c.gen, .aux = 0 }).pack();
    cqe.flags = linux.IORING_CQE_F_NOTIF;
    w.dispatch(cqe);

    const records = w.trace.recorder.records();
    try std.testing.expectEqual(@as(usize, 8), records.len);
    try std.testing.expectEqual(evidence.Kind.notification_completed, records[1].event.kind);
    try std.testing.expectEqual(evidence.Kind.buffer_released, records[2].event.kind);
    try std.testing.expectEqual(@as(?u16, 0), records[2].event.buffer_id);
    try std.testing.expectEqual(evidence.Ownership.ring, records[2].event.ownership.?);
    try std.testing.expectEqual(@as(?u8, 1), records[2].event.zc_pin);
    try std.testing.expectEqual(evidence.Kind.chain_released, records[3].event.kind);
    try std.testing.expectEqual(@as(?u32, 128), records[3].event.whole_chain_bytes);
    try std.testing.expectEqual(@as(?u8, 0), records[3].event.slot);
    try std.testing.expectEqual(evidence.Kind.buffer_unpinned, records[4].event.kind);
    try std.testing.expectEqual(@as(?u16, 1), records[4].event.buffer_id);
    try std.testing.expectEqual(@as(?u32, 32), records[4].event.partial_prefix_bytes);
    try std.testing.expectEqual(evidence.Ownership.ring, records[4].event.ownership.?);
    try std.testing.expectEqual(evidence.Kind.notification_released, records[7].event.kind);
    try std.testing.expectEqual(@as(?u8, 0), records[7].event.slot);
    try std.testing.expectEqual(@as(?u32, 128), records[7].event.whole_chain_bytes);
    try std.testing.expectEqual(@as(?u8, 0), records[4].event.pin_count);
    try std.testing.expectEqual(@as(?u8, 0), records[7].event.zc_pending);
    try std.testing.expect(w.br.flush());
    try std.testing.expectEqual(@as(u32, 64), w.br.available());
    try std.testing.expect(w.trace.recorder.summary().loss_free);
}

test "dispatch records full-buffer ownership in the zero-copy chain" {
    if (@import("builtin").os.tag != .linux or !evidence_enabled) return error.SkipZigTest;
    var stats = metrics.Stats{};
    var w = Worker{ .id = 0, .cpu = 0, .shared = undefined, .stats = &stats };
    w.ring = linux.IoUring.init(8, 0) catch return error.SkipZigTest;
    defer w.ring.deinit();
    w.br.init(w.ring.fd, 1, 64, 4096) catch return error.SkipZigTest;
    defer w.br.deinit();
    try w.conns.init(1);
    defer w.conns.deinit();

    var lc = config.Listener{};
    var listeners = [_]Listener{.{ .cfg = &lc, .group = undefined }};
    w.listeners = &listeners;
    const ci = w.conns.alloc().?;
    const c = w.conns.at(ci);
    c.* = .{ .gen = 30, .lid = 0, .state = .closing, .refs = 1 };
    w.br.take(4, 0, 128);
    c.dirs[0] = .{ .head = 4, .tail = 4, .queued = 128, .flags = .{ .send_busy = true } };
    var storage: [4]evidence.Record = undefined;
    w.trace.recorder = evidence.Recorder.init(0, &storage);
    var cancel_entries: [storage.len]@import("evidence_cancel.zig").Entry = undefined;
    w.trace.cancels = try @import("evidence_cancel.zig").Ledger.init(&cancel_entries);

    var cqe = std.mem.zeroes(linux.io_uring_cqe);
    cqe.user_data = (UD{ .op = .tcp_send, .idx = @intCast(ci), .gen = c.gen, .aux = 0 }).pack();
    cqe.res = 128;
    cqe.flags = linux.IORING_CQE_F_MORE;
    w.dispatch(cqe);

    const records = w.trace.recorder.records();
    try std.testing.expectEqual(evidence.Kind.buffer_owned, records[2].event.kind);
    try std.testing.expectEqual(@as(?u16, 4), records[2].event.buffer_id);
    try std.testing.expectEqual(evidence.Ownership.zc_held, records[2].event.ownership.?);
    try std.testing.expectEqual(@as(?u8, 0), records[2].event.slot);
    try std.testing.expectEqual(@as(?u32, 128), records[2].event.payload_bytes);
    try std.testing.expectEqual(@as(?u8, 1), records[2].event.zc_pending);
    try std.testing.expectEqual(@as(u32, 63), w.br.available());
    try std.testing.expect(w.trace.recorder.summary().loss_free);
}

test "dispatch records the buffer and partial prefix pinned by a send" {
    if (@import("builtin").os.tag != .linux or !evidence_enabled) return error.SkipZigTest;
    var stats = metrics.Stats{};
    var w = Worker{ .id = 0, .cpu = 0, .shared = undefined, .stats = &stats };
    w.ring = linux.IoUring.init(8, 0) catch return error.SkipZigTest;
    defer w.ring.deinit();
    w.br.init(w.ring.fd, 1, 64, 4096) catch return error.SkipZigTest;
    defer w.br.deinit();
    try w.conns.init(1);
    defer w.conns.deinit();

    var lc = config.Listener{};
    var listeners = [_]Listener{.{ .cfg = &lc, .group = undefined }};
    w.listeners = &listeners;
    const ci = w.conns.alloc().?;
    const c = w.conns.at(ci);
    c.* = .{ .gen = 31, .lid = 0, .state = .closing, .refs = 1 };
    w.br.take(4, 0, 128);
    c.dirs[0] = .{ .head = 4, .tail = 4, .queued = 128, .flags = .{ .send_busy = true } };
    var storage: [4]evidence.Record = undefined;
    w.trace.recorder = evidence.Recorder.init(0, &storage);
    var cancel_entries: [storage.len]@import("evidence_cancel.zig").Entry = undefined;
    w.trace.cancels = try @import("evidence_cancel.zig").Ledger.init(&cancel_entries);

    var cqe = std.mem.zeroes(linux.io_uring_cqe);
    cqe.user_data = (UD{ .op = .tcp_send, .idx = @intCast(ci), .gen = c.gen, .aux = 0 }).pack();
    cqe.res = 32;
    cqe.flags = linux.IORING_CQE_F_MORE;
    w.dispatch(cqe);

    const records = w.trace.recorder.records();
    try std.testing.expectEqual(evidence.Kind.buffer_pinned, records[2].event.kind);
    try std.testing.expectEqual(@as(?u16, 4), records[2].event.buffer_id);
    try std.testing.expectEqual(@as(?u32, 32), records[2].event.partial_prefix_bytes);
    try std.testing.expectEqual(@as(?u8, 1), records[2].event.pin_count);
    try std.testing.expectEqual(@as(?u8, 1), records[2].event.zc_pin);
    try std.testing.expectEqual(evidence.Ownership.partial_prefix, records[2].event.ownership.?);
    try std.testing.expectEqual(@as(?u8, 1), records[2].event.zc_pending);
    try std.testing.expectEqual(@as(u32, 63), w.br.available());
    try std.testing.expect(w.trace.recorder.summary().loss_free);
}

test "dispatch retains a drained buffer until both partial-prefix notifications release it" {
    if (@import("builtin").os.tag != .linux or !evidence_enabled) return error.SkipZigTest;
    var stats = metrics.Stats{};
    var w = Worker{ .id = 0, .cpu = 0, .shared = undefined, .stats = &stats };
    w.ring = linux.IoUring.init(8, 0) catch return error.SkipZigTest;
    defer w.ring.deinit();
    w.br.init(w.ring.fd, 1, 64, 4096) catch return error.SkipZigTest;
    defer w.br.deinit();
    try w.conns.init(1);
    defer w.conns.deinit();

    var lc = config.Listener{};
    var listeners = [_]Listener{.{ .cfg = &lc, .group = undefined }};
    w.listeners = &listeners;
    const ci = w.conns.alloc().?;
    const c = w.conns.at(ci);
    c.* = .{ .gen = 32, .lid = 0, .state = .active, .refs = 1 };
    w.br.take(4, 0, 128);
    c.dirs[0] = .{ .head = 4, .tail = 4, .queued = 128, .flags = .{ .send_busy = true } };
    var storage: [32]evidence.Record = undefined;
    w.trace.recorder = evidence.Recorder.init(0, &storage);
    var cancel_entries: [storage.len]@import("evidence_cancel.zig").Entry = undefined;
    w.trace.cancels = try @import("evidence_cancel.zig").Ledger.init(&cancel_entries);

    var cqe = std.mem.zeroes(linux.io_uring_cqe);
    cqe.user_data = (UD{ .op = .tcp_send, .idx = @intCast(ci), .gen = c.gen, .aux = 0 }).pack();
    cqe.res = 32;
    cqe.flags = linux.IORING_CQE_F_MORE;
    w.dispatch(cqe);
    c.refs += 1;
    c.dirs[0].flags.send_busy = true;
    cqe.user_data = (UD{ .op = .tcp_send, .idx = @intCast(ci), .gen = c.gen, .aux = 1 }).pack();
    cqe.res = 16;
    w.dispatch(cqe);

    // A copying send drains the suffix, but both earlier prefixes still pin it.
    c.refs += 1;
    c.dirs[0].flags.send_busy = true;
    cqe.user_data = (UD{ .op = .tcp_send, .idx = @intCast(ci), .gen = c.gen, .aux = 0xFFFF }).pack();
    cqe.res = 80;
    cqe.flags = 0;
    w.dispatch(cqe);
    const drained = w.trace.recorder.records();
    try std.testing.expectEqual(@as(usize, 13), drained.len);
    try std.testing.expectEqual(evidence.Kind.buffer_release_deferred, drained[11].event.kind);
    try std.testing.expectEqual(evidence.Ownership.partial_prefix, drained[11].event.ownership.?);
    try std.testing.expectEqual(@as(?u32, 48), drained[11].event.partial_prefix_bytes);
    try std.testing.expectEqual(@as(?u8, 2), drained[11].event.pin_count);

    cqe.user_data = (UD{ .op = .tcp_send, .idx = @intCast(ci), .gen = c.gen, .aux = 0 }).pack();
    cqe.res = 0;
    cqe.flags = linux.IORING_CQE_F_NOTIF;
    w.dispatch(cqe);
    const first = w.trace.recorder.records();
    try std.testing.expectEqual(@as(usize, 19), first.len);
    try std.testing.expectEqual(@as(?u32, 32), first[14].event.partial_prefix_bytes);
    try std.testing.expectEqual(evidence.Kind.buffer_unpinned, first[15].event.kind);
    try std.testing.expectEqual(evidence.Ownership.partial_prefix, first[15].event.ownership.?);
    try std.testing.expectEqual(@as(?u32, 32), first[15].event.partial_prefix_bytes);
    try std.testing.expectEqual(@as(?u8, 1), first[15].event.pin_count);
    try std.testing.expectEqual(@as(?u8, 2), first[15].event.zc_pin);
    try std.testing.expectEqual(@as(u32, 63), w.br.available());

    cqe.user_data = (UD{ .op = .tcp_send, .idx = @intCast(ci), .gen = c.gen, .aux = 1 }).pack();
    w.dispatch(cqe);
    const last = w.trace.recorder.records();
    try std.testing.expectEqual(@as(usize, 25), last.len);
    try std.testing.expectEqual(@as(?u32, 16), last[20].event.partial_prefix_bytes);
    try std.testing.expectEqual(evidence.Kind.buffer_unpinned, last[21].event.kind);
    try std.testing.expectEqual(evidence.Ownership.ring, last[21].event.ownership.?);
    try std.testing.expectEqual(@as(?u16, 4), last[21].event.buffer_id);
    try std.testing.expectEqual(@as(?u32, 16), last[21].event.partial_prefix_bytes);
    try std.testing.expectEqual(@as(?u8, 0), last[21].event.pin_count);
    try std.testing.expectEqual(@as(u32, 64), w.br.available());
    try std.testing.expect(w.trace.recorder.summary().loss_free);
}

test "dispatch preserves ownership when a partial pin and a later held chain release in either order" {
    if (@import("builtin").os.tag != .linux or !evidence_enabled) return error.SkipZigTest;
    for ([_][2]u16{ .{ 0, 1 }, .{ 1, 0 } }) |order| {
        var stats = metrics.Stats{};
        var w = Worker{ .id = 0, .cpu = 0, .shared = undefined, .stats = &stats };
        w.ring = linux.IoUring.init(8, 0) catch return error.SkipZigTest;
        defer w.ring.deinit();
        w.br.init(w.ring.fd, 1, 64, 4096) catch return error.SkipZigTest;
        defer w.br.deinit();
        try w.conns.init(1);
        defer w.conns.deinit();

        var lc = config.Listener{};
        var listeners = [_]Listener{.{ .cfg = &lc, .group = undefined }};
        w.listeners = &listeners;
        const ci = w.conns.alloc().?;
        const c = w.conns.at(ci);
        c.* = .{ .gen = 34, .lid = 0, .state = .active, .refs = 1 };
        w.br.take(4, 0, 128);
        c.dirs[0] = .{ .head = 4, .tail = 4, .queued = 128, .flags = .{ .send_busy = true } };
        var storage: [24]evidence.Record = undefined;
        w.trace.recorder = evidence.Recorder.init(0, &storage);
        var cancel_entries: [storage.len]@import("evidence_cancel.zig").Entry = undefined;
        w.trace.cancels = try @import("evidence_cancel.zig").Ledger.init(&cancel_entries);

        var cqe = std.mem.zeroes(linux.io_uring_cqe);
        cqe.user_data = (UD{ .op = .tcp_send, .idx = @intCast(ci), .gen = c.gen, .aux = 0 }).pack();
        cqe.res = 32;
        cqe.flags = linux.IORING_CQE_F_MORE;
        w.dispatch(cqe);
        c.refs += 1;
        c.dirs[0].flags.send_busy = true;
        cqe.user_data = (UD{ .op = .tcp_send, .idx = @intCast(ci), .gen = c.gen, .aux = 1 }).pack();
        cqe.res = 96;
        w.dispatch(cqe);
        const held = w.trace.recorder.records();
        try std.testing.expectEqual(@as(usize, 8), held.len);
        try std.testing.expectEqual(evidence.Ownership.zc_held, held[6].event.ownership.?);
        try std.testing.expectEqual(@as(?u32, 32), held[6].event.partial_prefix_bytes);

        cqe.user_data = (UD{ .op = .tcp_send, .idx = @intCast(ci), .gen = c.gen, .aux = order[0] }).pack();
        cqe.res = 0;
        cqe.flags = linux.IORING_CQE_F_NOTIF;
        w.dispatch(cqe);
        const retained = w.trace.recorder.records()[10].event;
        try std.testing.expectEqual(@as(?u16, 4), retained.buffer_id);
        if (order[0] == 0) {
            try std.testing.expectEqual(evidence.Kind.buffer_unpinned, retained.kind);
            try std.testing.expectEqual(evidence.Ownership.zc_held, retained.ownership.?);
            try std.testing.expectEqual(@as(?u8, 0), retained.pin_count);
        } else {
            try std.testing.expectEqual(evidence.Kind.buffer_release_deferred, retained.kind);
            try std.testing.expectEqual(evidence.Ownership.partial_prefix, retained.ownership.?);
            try std.testing.expectEqual(@as(?u32, 32), retained.partial_prefix_bytes);
            try std.testing.expectEqual(@as(?u8, 1), retained.pin_count);
        }
        try std.testing.expectEqual(@as(u32, 63), w.br.available());

        cqe.user_data = (UD{ .op = .tcp_send, .idx = @intCast(ci), .gen = c.gen, .aux = order[1] }).pack();
        w.dispatch(cqe);
        const released = w.trace.recorder.records();
        try std.testing.expectEqual(@as(usize, 21), released.len);
        try std.testing.expectEqual(evidence.Ownership.ring, released[if (order[0] == 0) 16 else 17].event.ownership.?);
        try std.testing.expectEqual(@as(u32, 64), w.br.available());
        try std.testing.expectEqual(@as(?u8, 0), released[20].event.zc_pending);
        try std.testing.expect(w.trace.recorder.summary().loss_free);
    }
}

test "stale notification completion is classified without dereferencing the freed connection" {
    if (@import("builtin").os.tag != .linux or !evidence_enabled) return error.SkipZigTest;
    var stats = metrics.Stats{};
    var w = Worker{ .id = 0, .cpu = 0, .shared = undefined, .stats = &stats };
    w.ring = linux.IoUring.init(8, 0) catch return error.SkipZigTest;
    defer w.ring.deinit();
    try w.conns.init(1);
    defer w.conns.deinit();
    const ci = w.conns.alloc().?;
    w.conns.free(ci);
    var storage: [2]evidence.Record = undefined;
    w.trace.recorder = evidence.Recorder.init(0, &storage);
    var cancel_entries: [storage.len]@import("evidence_cancel.zig").Entry = undefined;
    w.trace.cancels = try @import("evidence_cancel.zig").Ledger.init(&cancel_entries);

    var cqe = std.mem.zeroes(linux.io_uring_cqe);
    cqe.user_data = (UD{ .op = .tcp_send, .idx = @intCast(ci), .gen = 0, .aux = 0 }).pack();
    cqe.flags = linux.IORING_CQE_F_NOTIF;
    w.dispatch(cqe);

    const records = w.trace.recorder.records();
    try std.testing.expectEqual(@as(usize, 2), records.len);
    try std.testing.expectEqual(evidence.Kind.completion, records[0].event.kind);
    try std.testing.expectEqual(evidence.Kind.notification_completed, records[1].event.kind);
    try std.testing.expectEqual(@as(?u16, null), records[0].event.refs);
    try std.testing.expectEqual(@as(?u16, null), records[1].event.refs);
    try std.testing.expectEqual(@as(?u32, ci), records[1].event.connection);
    try std.testing.expectEqual(@as(?u16, 0), records[1].event.generation);
    try std.testing.expectEqual(@as(?u8, 0), records[1].event.slot);
    try std.testing.expectEqual(@as(u64, 1), stats.stale_free.get());
}

test "stale receive buffer cleanup retains the old generation and signed error result" {
    if (@import("builtin").os.tag != .linux or !evidence_enabled) return error.SkipZigTest;
    for ([_]i32{ 64, -125 }) |result| {
        var stats = metrics.Stats{};
        var cfg = config.Config{ .arena = std.heap.ArenaAllocator.init(std.testing.allocator), .recv_bundle = false };
        defer cfg.deinit();
        var stop = std.atomic.Value(bool).init(false);
        var shared = Shared{
            .cfg = &cfg,
            .groups = &.{},
            .backend_sa = &.{},
            .backend_salen = &.{},
            .connect_ts = &.{},
            .stop = &stop,
            .stats = &.{},
        };
        var w = Worker{ .id = 0, .cpu = 0, .shared = &shared, .stats = &stats };
        w.ring = linux.IoUring.init(8, 0) catch return error.SkipZigTest;
        defer w.ring.deinit();
        w.br.init(w.ring.fd, 1, 64, 4096) catch return error.SkipZigTest;
        defer w.br.deinit();
        try w.conns.init(1);
        defer w.conns.deinit();
        const ci = w.conns.alloc().?;
        w.conns.at(ci).* = .{ .gen = 38, .state = .active, .refs = 1 };
        var storage: [3]evidence.Record = undefined;
        w.trace.recorder = evidence.Recorder.init(0, &storage);
        var cancel_entries: [storage.len]@import("evidence_cancel.zig").Entry = undefined;
        w.trace.cancels = try @import("evidence_cancel.zig").Ledger.init(&cancel_entries);

        var cqe = std.mem.zeroes(linux.io_uring_cqe);
        cqe.user_data = (UD{ .op = .tcp_recv, .idx = @intCast(ci), .gen = 37, .dir = 1 }).pack();
        cqe.res = result;
        cqe.flags = linux.IORING_CQE_F_BUFFER;
        w.dispatch(cqe);

        const records = w.trace.recorder.records();
        try std.testing.expectEqual(@as(usize, 3), records.len);
        try std.testing.expectEqual(@as(?i32, result), records[0].event.result);
        try std.testing.expectEqual(@as(?u16, null), records[0].event.refs);
        try std.testing.expectEqual(@as(u16, 1), w.conns.at(ci).refs);
        try std.testing.expectEqual(evidence.Kind.buffer_owned, records[1].event.kind);
        try std.testing.expectEqual(evidence.Kind.buffer_released, records[2].event.kind);
        for (records[1..]) |record| {
            try std.testing.expectEqual(@as(?u16, 0), record.event.buffer_id);
            try std.testing.expectEqual(@as(?u16, 37), record.event.generation);
            try std.testing.expectEqual(@as(?u1, 1), record.event.direction);
            try std.testing.expectEqual(@as(?u16, null), record.event.refs);
            // An error CQE's buffer carries no payload, reported as zero.
            try std.testing.expectEqual(@as(?u32, if (result == 64) 64 else 0), record.event.payload_bytes);
        }
        try std.testing.expectEqual(evidence.Ownership.ring, records[2].event.ownership.?);
        try std.testing.expectEqual(@as(u32, 64), w.br.available());
        try std.testing.expect(w.trace.recorder.summary().loss_free);

        // The records this path emits must be classifiable: a stale error
        // CQE carrying a buffer must not invalidate the retention summary.
        var tracker = evidence.OwnershipTracker.init(std.testing.allocator);
        defer tracker.deinit();
        for (records) |record| try tracker.apply(record);
        try std.testing.expectEqual(@as(u64, 0), tracker.summary().invalid_events);
        try std.testing.expectEqual(@as(u32, 0), tracker.summary().current_union_buffers);
    }
}

test "a copied batch holds every buffer it names before dispatch retires them" {
    if (@import("builtin").os.tag != .linux or !evidence_enabled) return error.SkipZigTest;
    var stats = metrics.Stats{};
    var cfg = config.Config{ .arena = std.heap.ArenaAllocator.init(std.testing.allocator), .recv_bundle = false };
    defer cfg.deinit();
    var stop = std.atomic.Value(bool).init(false);
    var shared = Shared{
        .cfg = &cfg,
        .groups = &.{},
        .backend_sa = &.{},
        .backend_salen = &.{},
        .connect_ts = &.{},
        .stop = &stop,
        .stats = &.{},
    };
    var w = Worker{ .id = 0, .cpu = 0, .shared = &shared, .stats = &stats };
    w.ring = linux.IoUring.init(8, 0) catch return error.SkipZigTest;
    defer w.ring.deinit();
    w.br.init(w.ring.fd, 1, 64, 4096) catch return error.SkipZigTest;
    defer w.br.deinit();
    try w.conns.init(1);
    defer w.conns.deinit();
    const ci = w.conns.alloc().?;
    w.conns.at(ci).* = .{ .gen = 38, .state = .active, .refs = 1 };
    var storage: [8]evidence.Record = undefined;
    w.trace.recorder = evidence.Recorder.init(0, &storage);
    var cancel_entries: [storage.len]@import("evidence_cancel.zig").Entry = undefined;
    w.trace.cancels = try @import("evidence_cancel.zig").Ledger.init(&cancel_entries);

    // Two already-completed closing receives in one batch. Each is retired
    // inside its own dispatch, so ownership peaks never see them together.
    var batch: [2]linux.io_uring_cqe = undefined;
    for (&batch, 0..) |*cqe, i| {
        cqe.* = std.mem.zeroes(linux.io_uring_cqe);
        cqe.user_data = (UD{ .op = .tcp_recv, .idx = @intCast(ci), .gen = 37, .dir = 0 }).pack();
        cqe.res = 64;
        cqe.flags = linux.IORING_CQE_F_BUFFER | (@as(u32, @intCast(i)) << linux.IORING_CQE_BUFFER_SHIFT);
    }
    w.dispatchBatch(&batch);

    const records = w.trace.recorder.records();
    // The census must precede every completion it accounts for.
    try std.testing.expectEqual(evidence.Kind.intake_copied, records[0].event.kind);
    try std.testing.expectEqual(@as(u16, 2), records[0].event.intake.?.copied);
    try std.testing.expectEqual(@as(u32, 0), records[0].event.intake.?.held);
    try std.testing.expectEqual(@as(u16, 0), records[0].event.intake.?.unpublished);
    try std.testing.expect(!records[0].event.intake.?.bundles);

    var tracker = evidence.OccupancyTracker.init(std.testing.allocator);
    defer tracker.deinit();
    for (records) |record| try tracker.apply(record);
    const summary = tracker.summary();
    try std.testing.expectEqual(@as(u32, 1), summary.ownership.union_peak.buffers);
    try std.testing.expectEqual(@as(u32, 2), summary.physical_peak.buffers);
    try std.testing.expectEqual(@as(u64, 1), summary.batches);
    try std.testing.expectEqual(@as(u64, 0), summary.framing_errors);
    try std.testing.expect(summary.established);
    try std.testing.expect(w.trace.recorder.summary().loss_free);
}

test "dispatch preserves zero-copy snapshots across receive pause and cancellation" {
    if (@import("builtin").os.tag != .linux or !evidence_enabled) return error.SkipZigTest;
    var stats = metrics.Stats{};
    var cfg = config.Config{ .arena = std.heap.ArenaAllocator.init(std.testing.allocator), .recv_bundle = false };
    defer cfg.deinit();
    var stop = std.atomic.Value(bool).init(false);
    var shared = Shared{
        .cfg = &cfg,
        .groups = &.{},
        .backend_sa = &.{},
        .backend_salen = &.{},
        .connect_ts = &.{},
        .stop = &stop,
        .stats = &.{},
    };
    var w = Worker{ .id = 0, .cpu = 0, .shared = &shared, .stats = &stats };
    w.ring = linux.IoUring.init(8, 0) catch return error.SkipZigTest;
    defer w.ring.deinit();
    w.br.init(w.ring.fd, 1, 64, 4096) catch return error.SkipZigTest;
    defer w.br.deinit();
    try w.conns.init(1);
    defer w.conns.deinit();

    var lc = config.Listener{ .recv_high = 128 };
    var listeners = [_]Listener{.{ .cfg = &lc, .group = undefined }};
    w.listeners = &listeners;
    const ci = w.conns.alloc().?;
    const c = w.conns.at(ci);
    c.* = .{ .gen = 39, .lid = 0, .state = .active, .refs = 3 };
    w.br.take(4, 0, 128);
    w.br.off[4] = 32;
    w.br.len[4] = 96;
    w.br.pin(4);
    c.dirs[1] = .{
        .head = 4,
        .tail = 4,
        .queued = 96,
        .zc_pending = 3,
        .zc_failed = 2,
        .flags = .{ .recv_armed = true },
    };
    c.dirs[1].zc_pin[0] = 4;
    c.dirs[1].evidence_prefix[0] = 32;
    var storage: [16]evidence.Record = undefined;
    w.trace.recorder = evidence.Recorder.init(0, &storage);
    var cancel_entries: [storage.len]@import("evidence_cancel.zig").Entry = undefined;
    w.trace.cancels = try @import("evidence_cancel.zig").Ledger.init(&cancel_entries);

    const receive = (UD{ .op = .tcp_recv, .idx = @intCast(ci), .gen = c.gen, .dir = 1 }).pack();
    var cqe = std.mem.zeroes(linux.io_uring_cqe);
    cqe.user_data = receive;
    cqe.res = 64;
    cqe.flags = linux.IORING_CQE_F_BUFFER | linux.IORING_CQE_F_MORE;
    w.dispatch(cqe);
    cqe.res = 64;
    cqe.flags = linux.IORING_CQE_F_BUFFER | linux.IORING_CQE_F_MORE | (1 << linux.IORING_CQE_BUFFER_SHIFT);
    w.dispatch(cqe);
    cqe.res = -125;
    cqe.flags = 0;
    w.dispatch(cqe);

    var pauses: usize = 0;
    var arrivals: usize = 0;
    var pause_sequence: ?u64 = null;
    for (w.trace.recorder.records()) |record| {
        const event = record.event;
        if (event.kind != .pause_requested and event.kind != .receive_after_pause) continue;
        if (event.kind == .pause_requested) {
            pauses += 1;
            pause_sequence = record.sequence;
            try std.testing.expectEqual(@as(?u16, 3), event.refs);
        } else {
            arrivals += 1;
            try std.testing.expectEqual(@as(?u64, pause_sequence.?), event.cause_sequence);
            if (event.payload_bytes) |payload| {
                try std.testing.expectEqual(@as(?u16, 3), event.refs);
                try std.testing.expectEqual(@as(?u16, 1), event.buffer_id);
                try std.testing.expectEqual(@as(u32, 64), payload);
                try std.testing.expectEqual(evidence.Ownership.queued, event.ownership.?);
                try std.testing.expectEqual(@as(?i32, 64), event.result);
            } else {
                try std.testing.expectEqual(@as(?u16, 2), event.refs);
                try std.testing.expectEqual(@as(?u16, null), event.buffer_id);
                try std.testing.expectEqual(@as(?i32, -125), event.result);
                try std.testing.expectEqual(@as(?evidence.Ownership, null), event.ownership);
            }
        }
        try std.testing.expectEqual(@as(?u32, ci), event.connection);
        try std.testing.expectEqual(@as(?u16, 39), event.generation);
        try std.testing.expectEqual(@as(?u1, 1), event.direction);
        try std.testing.expectEqual(@as(?u8, 3), event.zc_pending);
        try std.testing.expectEqual(@as(?u8, 2), event.zc_failed);
        try std.testing.expectEqual(@as(?u8, 1), event.zc_pin);
    }
    try std.testing.expectEqual(@as(usize, 1), pauses);
    try std.testing.expectEqual(@as(usize, 2), arrivals);

    var cancel_events: usize = 0;
    for (w.trace.recorder.records()) |record| {
        const event = record.event;
        if (event.kind != .receive_cancel_submitted) continue;
        cancel_events += 1;
        try std.testing.expectEqual(@as(?u32, ci), event.connection);
        try std.testing.expectEqual(@as(?u16, 39), event.generation);
        try std.testing.expectEqual(@as(?u1, 1), event.direction);
        try std.testing.expectEqual(@as(?u64, receive), event.target_user_data);
        try std.testing.expect(event.cause_sequence != null);
    }
    try std.testing.expectEqual(@as(usize, 1), cancel_events);
    try std.testing.expectEqual(@as(u32, 61), w.br.available());
    try std.testing.expect(w.trace.recorder.summary().loss_free);
}

test "dispatch retains pause correlation through send-driven unpause until a new receive" {
    if (@import("builtin").os.tag != .linux or !evidence_enabled) return error.SkipZigTest;
    var stats = metrics.Stats{};
    var cfg = config.Config{ .arena = std.heap.ArenaAllocator.init(std.testing.allocator), .recv_bundle = false };
    defer cfg.deinit();
    var stop = std.atomic.Value(bool).init(false);
    var shared = Shared{
        .cfg = &cfg,
        .groups = &.{},
        .backend_sa = &.{},
        .backend_salen = &.{},
        .connect_ts = &.{},
        .stop = &stop,
        .stats = &.{},
    };
    var w = Worker{ .id = 0, .cpu = 0, .shared = &shared, .stats = &stats };
    w.ring = linux.IoUring.init(8, 0) catch return error.SkipZigTest;
    defer w.ring.deinit();
    w.br.init(w.ring.fd, 1, 64, 4096) catch return error.SkipZigTest;
    defer w.br.deinit();
    try w.conns.init(1);
    defer w.conns.deinit();
    const source = try sys.socket(linux.AF.INET, linux.SOCK.STREAM, 0);
    defer sys.closeFd(source);
    var lc = config.Listener{ .recv_high = 128 };
    var listeners = [_]Listener{.{ .cfg = &lc, .group = undefined }};
    w.listeners = &listeners;
    const ci = w.conns.alloc().?;
    const c = w.conns.at(ci);
    // Forged completions exercise the real dispatch path. The source socket
    // permits actual rearm SQE preparation; no receive is submitted to Linux.
    // The absent destination prevents kick from submitting another send.
    c.* = .{ .gen = 41, .lid = 0, .state = .active, .refs = 2, .fd_u = source };
    c.dirs[1].flags = .{ .recv_armed = true, .send_busy = true };
    var storage: [32]evidence.Record = undefined;
    w.trace.recorder = evidence.Recorder.init(0, &storage);
    var cancel_entries: [storage.len]@import("evidence_cancel.zig").Entry = undefined;
    w.trace.cancels = try @import("evidence_cancel.zig").Ledger.init(&cancel_entries);
    const receive = (UD{ .op = .tcp_recv, .idx = @intCast(ci), .gen = c.gen, .dir = 1 }).pack();
    var cqe = std.mem.zeroes(linux.io_uring_cqe);
    cqe.user_data = receive;
    cqe.res = 128;
    cqe.flags = linux.IORING_CQE_F_BUFFER | linux.IORING_CQE_F_MORE;
    w.dispatch(cqe);
    try std.testing.expect(c.dirs[1].flags.paused);

    cqe.user_data = (UD{ .op = .tcp_send, .idx = @intCast(ci), .gen = c.gen, .dir = 1, .aux = 0xFFFF }).pack();
    cqe.flags = 0;
    w.dispatch(cqe);
    try std.testing.expect(!c.dirs[1].flags.paused);
    try std.testing.expect(c.dirs[1].flags.recv_armed);
    try std.testing.expectEqual(@as(u32, 0), c.dirs[1].queued);

    cqe.user_data = receive;
    cqe.res = 32;
    cqe.flags = linux.IORING_CQE_F_BUFFER | linux.IORING_CQE_F_MORE | (1 << linux.IORING_CQE_BUFFER_SHIFT);
    w.dispatch(cqe);
    cqe.res = -125;
    cqe.flags = 0;
    w.dispatch(cqe);
    // The terminal CQE rearms a genuinely new receive. Its arrival must not
    // inherit the old pause, even though the encoded user_data is identical.
    try std.testing.expect(c.dirs[1].flags.recv_armed);
    cqe.res = 32;
    cqe.flags = linux.IORING_CQE_F_BUFFER | linux.IORING_CQE_F_MORE | (2 << linux.IORING_CQE_BUFFER_SHIFT);
    w.dispatch(cqe);

    var pause_sequence: ?u64 = null;
    var arrivals: usize = 0;
    for (w.trace.recorder.records()) |record| {
        const event = record.event;
        if (event.kind == .pause_requested) {
            try std.testing.expectEqual(@as(?u64, null), pause_sequence);
            pause_sequence = record.sequence;
        }
        if (event.kind != .receive_after_pause) continue;
        try std.testing.expect(pause_sequence != null);
        try std.testing.expectEqual(pause_sequence, event.cause_sequence);
        try std.testing.expectEqual(@as(?u32, ci), event.connection);
        try std.testing.expectEqual(@as(?u16, 41), event.generation);
        try std.testing.expectEqual(@as(?u1, 1), event.direction);
        switch (arrivals) {
            0 => {
                try std.testing.expectEqual(@as(?i32, 32), event.result);
                try std.testing.expectEqual(@as(?u16, 1), event.buffer_id);
                try std.testing.expectEqual(@as(?evidence.Ownership, .queued), event.ownership);
            },
            1 => {
                try std.testing.expectEqual(@as(?i32, -125), event.result);
                try std.testing.expectEqual(@as(?u16, null), event.buffer_id);
            },
            else => return error.UnexpectedPauseAttribution,
        }
        arrivals += 1;
    }
    try std.testing.expect(pause_sequence != null);
    try std.testing.expectEqual(@as(usize, 2), arrivals);
    try std.testing.expect(w.trace.recorder.summary().loss_free);
}

test "closing paused receives retain per-buffer arrival evidence before release" {
    if (@import("builtin").os.tag != .linux or !evidence_enabled) return error.SkipZigTest;
    inline for (.{ false, true }) |bundled| {
        var stats = metrics.Stats{};
        var cfg = config.Config{ .arena = std.heap.ArenaAllocator.init(std.testing.allocator), .recv_bundle = bundled };
        defer cfg.deinit();
        var stop = std.atomic.Value(bool).init(false);
        var shared = Shared{
            .cfg = &cfg,
            .groups = &.{},
            .backend_sa = &.{},
            .backend_salen = &.{},
            .connect_ts = &.{},
            .stop = &stop,
            .stats = &.{},
        };
        var w = Worker{ .id = 0, .cpu = 0, .shared = &shared, .stats = &stats };
        w.ring = linux.IoUring.init(8, 0) catch return error.SkipZigTest;
        defer w.ring.deinit();
        w.br.init(w.ring.fd, 1, 64, 4096) catch return error.SkipZigTest;
        defer w.br.deinit();
        try w.conns.init(1);
        defer w.conns.deinit();
        const ci = w.conns.alloc().?;
        const c = w.conns.at(ci);
        c.* = .{ .gen = 4, .state = .closing, .refs = 2 };
        c.dirs[0].flags = .{ .paused = true, .recv_armed = true };
        var storage: [16]evidence.Record = undefined;
        w.trace.recorder = evidence.Recorder.init(0, &storage);
        var cancel_entries: [storage.len]@import("evidence_cancel.zig").Entry = undefined;
        w.trace.cancels = try @import("evidence_cancel.zig").Ledger.init(&cancel_entries);
        const pause = w.recordEvidence(.{ .kind = .pause_requested, .connection = ci, .generation = c.gen, .direction = 0 }).?;
        c.dirs[0].evidence_pause_sequence = @intCast(pause);
        var cqe = std.mem.zeroes(linux.io_uring_cqe);
        cqe.user_data = (UD{ .op = .tcp_recv, .idx = @intCast(ci), .gen = c.gen, .dir = 0 }).pack();
        cqe.res = if (bundled) 5000 else 64;
        cqe.flags = linux.IORING_CQE_F_BUFFER | linux.IORING_CQE_F_MORE;
        w.dispatch(cqe);

        var tracker = evidence.OwnershipTracker.init(std.testing.allocator);
        defer tracker.deinit();
        var arrivals: usize = 0;
        for (w.trace.recorder.records()) |record| {
            try tracker.apply(record);
            if (record.event.kind != .receive_after_pause) continue;
            try std.testing.expectEqual(@as(?u16, @intCast(arrivals)), record.event.buffer_id);
            try std.testing.expectEqual(@as(?u32, if (!bundled) 64 else if (arrivals == 0) 4096 else 904), record.event.payload_bytes);
            try std.testing.expectEqual(@as(?i32, cqe.res), record.event.result);
            try std.testing.expectEqual(@as(?u64, pause), record.event.cause_sequence);
            // The observation occurs while the just-arrived buffer is held.
            try std.testing.expectEqual(@as(u32, 1), tracker.summary().current_union_buffers);
            arrivals += 1;
        }
        try std.testing.expectEqual(@as(usize, if (bundled) 2 else 1), arrivals);
        try std.testing.expectEqual(@as(u32, 0), tracker.summary().current_union_buffers);
        try std.testing.expectEqual(@as(u64, 0), tracker.summary().invalid_events);
        try std.testing.expect(w.trace.recorder.summary().loss_free);
    }
}

test "dispatch classifies a receive completion that arrives after pause" {
    if (@import("builtin").os.tag != .linux or !evidence_enabled) return error.SkipZigTest;
    var stats = metrics.Stats{};
    var w = Worker{ .id = 0, .cpu = 0, .shared = undefined, .stats = &stats };
    w.ring = linux.IoUring.init(8, 0) catch return error.SkipZigTest;
    defer w.ring.deinit();
    try w.conns.init(1);
    defer w.conns.deinit();

    var lc = config.Listener{};
    var listeners = [_]Listener{.{ .cfg = &lc, .group = undefined }};
    w.listeners = &listeners;
    const ci = w.conns.alloc().?;
    const c = w.conns.at(ci);
    c.* = .{ .gen = 33, .lid = 0, .state = .active, .refs = 1 };
    c.dirs[1].flags.recv_armed = true;
    c.dirs[1].flags.paused = true;
    var storage: [3]evidence.Record = undefined;
    w.trace.recorder = evidence.Recorder.init(0, &storage);
    var cancel_entries: [storage.len]@import("evidence_cancel.zig").Entry = undefined;
    w.trace.cancels = try @import("evidence_cancel.zig").Ledger.init(&cancel_entries);

    var cqe = std.mem.zeroes(linux.io_uring_cqe);
    cqe.user_data = (UD{ .op = .tcp_recv, .idx = @intCast(ci), .dir = 1, .gen = c.gen }).pack();
    cqe.res = 0;
    w.dispatch(cqe);

    const records = w.trace.recorder.records();
    try std.testing.expectEqual(@as(usize, 3), records.len);
    try std.testing.expectEqual(evidence.Kind.receive_after_pause, records[2].event.kind);
    try std.testing.expectEqual(@as(?u32, ci), records[2].event.connection);
    try std.testing.expectEqual(@as(?u16, 33), records[2].event.generation);
    try std.testing.expectEqual(@as(?u1, 1), records[2].event.direction);
    try std.testing.expectEqual(@as(?i32, 0), records[2].event.result);
    try std.testing.expect(w.trace.recorder.summary().loss_free);
}

/// A bounded real TCP peer; no Unix socket substitutes for the TCP ZC path.
fn opcodeFixturePair() ![2]sys.fd_t {
    const addr = try sys.Addr.parse("127.0.0.1:0");
    const listener = try sys.makeListener(addr, .{ .reuseport = false });
    defer sys.closeFd(listener);
    const client = try sys.makeUpstreamSocket(addr.family, true, .{});
    errdefer sys.closeFd(client);
    _ = try sys.connectNow(client, try sys.localAddr(listener));
    const deadline = (evidence_linux.nowNs() orelse return error.ClockUnavailable) + 5_000_000_000;
    while ((evidence_linux.nowNs() orelse return error.ClockUnavailable) < deadline) {
        const rc = linux.accept4(listener, null, null, linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC);
        switch (linux.errno(rc)) {
            .SUCCESS => return .{ client, @intCast(rc) },
            .AGAIN, .INTR => {},
            else => return error.AcceptFailed,
        }
    }
    return error.AcceptDeadline;
}

// These are producers/fixture observations, not kernel accounting or NIC
// evidence. Notifications are deliberately retained as real CQEs to occupy
// every slot; only dispatchBatch is allowed to release their references.
test "real TCP opcode fixtures inspect submit and drain the same SQE through final slot and copying controls" {
    if (comptime @import("builtin").os.tag != .linux or !evidence_enabled) return error.SkipZigTest;
    const Shape = enum { single, multi, exhausted_context, copy_single, copy_multi };
    inline for (std.meta.tags(Shape)) |shape| {
        var stats = metrics.Stats{};
        var cfg = config.Config{ .arena = std.heap.ArenaAllocator.init(std.testing.allocator), .recv_bundle = false };
        defer cfg.deinit();
        var stop = std.atomic.Value(bool).init(false);
        var shared = Shared{ .cfg = &cfg, .groups = &.{}, .backend_sa = &.{}, .backend_salen = &.{}, .connect_ts = &.{}, .stop = &stop, .stats = &.{} };
        var w = Worker{ .id = 0, .cpu = 0, .shared = &shared, .stats = &stats };
        w.ring = try linux.IoUring.init(32, 0);
        var ring_closed = false;
        defer if (!ring_closed) w.ring.deinit();
        try w.br.init(w.ring.fd, 1, 64, 4096);
        defer w.br.deinit();
        try w.conns.init(1);
        defer w.conns.deinit();
        try w.sendctx.init(1);
        defer w.sendctx.deinit();
        const exhausted = shape == .exhausted_context;
        // Tear down the ring before the arena/context on any assertion error.
        defer {
            if (!ring_closed) {
                w.ring.deinit();
                ring_closed = true;
            }
        }
        if (exhausted) _ = w.sendctx.alloc().?;
        const copying = shape == .copy_single or shape == .copy_multi;
        const multi = shape == .multi or shape == .copy_multi;
        var lc = config.Listener{ .zerocopy_min = if (copying) 0 else 1 };
        var listeners = [_]Listener{.{ .cfg = &lc, .group = undefined }};
        w.listeners = &listeners;
        const pair = try opcodeFixturePair();
        defer sys.closeFd(pair[0]);
        defer sys.closeFd(pair[1]);
        const ci = w.conns.alloc().?;
        const c = w.conns.at(ci);
        c.* = .{ .gen = 47, .state = .active, .fd_u = pair[0] };
        var storage: [512]evidence.Record = undefined;
        w.trace.recorder = evidence.Recorder.init(0, &storage);
        var cancel_entries: [storage.len]@import("evidence_cancel.zig").Entry = undefined;
        w.trace.cancels = try @import("evidence_cancel.zig").Ledger.init(&cancel_entries);
        var owed: [tcp.ZC_SLOTS]linux.io_uring_cqe = undefined;
        var owed_count: usize = 0;
        // Real occupied slots force the last-slot selection and then copying.
        const sends = if (copying) 1 else tcp.ZC_SLOTS + 1;
        for (0..sends) |step| {
            const first: u16 = @intCast(step * 2);
            const two = multi or exhausted;
            w.br.take(first, 0, 128);
            @memset(w.br.payload(first), @intCast(0x30 + step));
            if (two) {
                w.br.take(first + 1, 0, 64);
                @memset(w.br.payload(first + 1), 0xA5);
                w.br.next[first] = first + 1;
            }
            c.dirs[0].head = first;
            c.dirs[0].tail = if (two) first + 1 else first;
            c.dirs[0].queued += if (two) @as(u32, 192) else 128;
            const before = w.trace.recorder.records().len;
            const sq_index = w.ring.sq.sqe_tail & w.ring.sq.mask;
            tcp.kick(&w, ci, 0);
            const sqe = &w.ring.sq.sqes[sq_index];
            const zc = !copying and step < tcp.ZC_SLOTS;
            const expected_op: linux.IORING_OP = if (multi) (if (zc) .SENDMSG_ZC else .SENDMSG) else (if (zc) .SEND_ZC else .SEND);
            try std.testing.expectEqual(expected_op, sqe.opcode);
            try std.testing.expectEqual(pair[0], sqe.fd);
            const token = (UD{ .op = .tcp_send, .idx = @intCast(ci), .gen = 47, .aux = if (zc) @intCast(step) else 0xFFFF }).pack();
            try std.testing.expectEqual(token, sqe.user_data);
            const selected = w.trace.recorder.records()[before + 1].event;
            try std.testing.expectEqual(evidence.Kind.send_selected, selected.kind);
            try std.testing.expectEqual(token, selected.user_data.?);
            try std.testing.expectEqual(@as(?u8, if (zc) @intCast(step) else null), selected.slot);
            try std.testing.expectEqual(evidence_linux.sendOpcode(expected_op), selected.opcode);
            try std.testing.expectEqual(@as(?u32, if (multi) 192 else 128), selected.payload_bytes);
            try std.testing.expectEqual(@as(?u16, @intCast(owed_count + 1)), selected.refs);
            if (multi) {
                const msg: *const linux.msghdr_const = @ptrFromInt(sqe.addr);
                try std.testing.expectEqual(@as(usize, 2), msg.iovlen);
                try std.testing.expectEqual(@intFromPtr(w.br.payload(first).ptr), @intFromPtr(msg.iov[0].base));
                try std.testing.expectEqual(@as(usize, 128), msg.iov[0].len);
                try std.testing.expectEqual(@intFromPtr(w.br.payload(first + 1).ptr), @intFromPtr(msg.iov[1].base));
                try std.testing.expectEqual(@as(usize, 64), msg.iov[1].len);
            } else {
                try std.testing.expectEqual(@intFromPtr(w.br.payload(first).ptr), sqe.addr);
                try std.testing.expectEqual(@as(u32, 128), sqe.len);
            }
            try std.testing.expectEqual(@as(u32, 1), try w.ring.submit());
            // Prevent continuation preparing an uninspected suffix SQE in the
            // exhausted-context case. No socket is closed or replaced.
            c.fd_u = -1;
            var received: [192]u8 = undefined;
            var received_n: usize = 0;
            var byte_done = false;
            var notif_done = !zc;
            const expected_len: usize = if (multi) 192 else 128;
            const deadline = (evidence_linux.nowNs() orelse return error.ClockUnavailable) + 5_000_000_000;
            while (!byte_done or !notif_done or received_n < expected_len) {
                if ((evidence_linux.nowNs() orelse return error.ClockUnavailable) >= deadline) return error.OpcodeDrainDeadline;
                if (received_n < expected_len) {
                    const rc = linux.read(pair[1], received[received_n..].ptr, expected_len - received_n);
                    switch (linux.errno(rc)) {
                        .SUCCESS => {
                            if (rc == 0) return error.UnexpectedEof;
                            received_n += rc;
                        },
                        .AGAIN, .INTR => {},
                        else => return error.PeerReadFailed,
                    }
                }
                var batch: [8]linux.io_uring_cqe = undefined;
                const n = try w.ring.copy_cqes(&batch, 0);
                for (batch[0..n]) |cqe| {
                    try std.testing.expectEqual(token, cqe.user_data);
                    if ((cqe.flags & linux.IORING_CQE_F_NOTIF) != 0) {
                        try std.testing.expect(zc and !notif_done);
                        owed[owed_count] = cqe;
                        owed_count += 1;
                        notif_done = true;
                    } else {
                        try std.testing.expect(!byte_done);
                        try std.testing.expectEqual(@as(i32, @intCast(expected_len)), cqe.res);
                        try std.testing.expectEqual(zc, hasMore(cqe));
                        w.dispatchBatch(&.{cqe});
                        byte_done = true;
                    }
                }
            }
            for (received[0..128]) |byte| try std.testing.expectEqual(@as(u8, @intCast(0x30 + step)), byte);
            if (multi) for (received[128..192]) |byte| {
                try std.testing.expectEqual(@as(u8, 0xA5), byte);
            };
            try std.testing.expectEqual(@as(u16, @intCast(owed_count)), c.refs);
            try std.testing.expectEqual(@as(u8, @intCast((@as(u16, 1) << @intCast(owed_count)) - 1)), c.dirs[0].zc_pending);
            if (exhausted) {
                // The suffix is still queued: fallback used only the first
                // buffer. Explicitly inspect and copy the remaining bytes,
                // without consuming another notification slot in this fixture.
                try std.testing.expectEqual(first + 1, c.dirs[0].head);
                c.fd_u = pair[0];
                lc.zerocopy_min = 0;
                const suffix_index = w.ring.sq.sqe_tail & w.ring.sq.mask;
                tcp.kick(&w, ci, 0);
                lc.zerocopy_min = 1;
                const suffix_sqe = &w.ring.sq.sqes[suffix_index];
                const suffix_token = (UD{ .op = .tcp_send, .idx = @intCast(ci), .gen = 47, .aux = 0xFFFF }).pack();
                try std.testing.expectEqual(linux.IORING_OP.SEND, suffix_sqe.opcode);
                try std.testing.expectEqual(pair[0], suffix_sqe.fd);
                try std.testing.expectEqual(suffix_token, suffix_sqe.user_data);
                try std.testing.expectEqual(@intFromPtr(w.br.payload(first + 1).ptr), suffix_sqe.addr);
                try std.testing.expectEqual(@as(u32, 64), suffix_sqe.len);
                try std.testing.expectEqual(@as(u32, 1), try w.ring.submit());
                c.fd_u = -1;
                var suffix: [64]u8 = undefined;
                var suffix_n: usize = 0;
                var suffix_done = false;
                const suffix_deadline = (evidence_linux.nowNs() orelse return error.ClockUnavailable) + 5_000_000_000;
                while (!suffix_done or suffix_n != suffix.len) {
                    if ((evidence_linux.nowNs() orelse return error.ClockUnavailable) >= suffix_deadline) return error.SuffixDrainDeadline;
                    if (suffix_n < suffix.len) {
                        const rc = linux.read(pair[1], suffix[suffix_n..].ptr, suffix.len - suffix_n);
                        switch (linux.errno(rc)) {
                            .SUCCESS => {
                                if (rc == 0) return error.UnexpectedEof;
                                suffix_n += rc;
                            },
                            .AGAIN, .INTR => {},
                            else => return error.PeerReadFailed,
                        }
                    }
                    var batch: [8]linux.io_uring_cqe = undefined;
                    const n = try w.ring.copy_cqes(&batch, 0);
                    for (batch[0..n]) |cqe| {
                        try std.testing.expect(!suffix_done);
                        try std.testing.expectEqual(suffix_token, cqe.user_data);
                        try std.testing.expectEqual(@as(i32, 64), cqe.res);
                        try std.testing.expectEqual(@as(u32, 0), cqe.flags);
                        w.dispatchBatch(&.{cqe});
                        suffix_done = true;
                    }
                }
                for (suffix) |byte| try std.testing.expectEqual(@as(u8, 0xA5), byte);
                try std.testing.expectEqual(bufring.NIL, c.dirs[0].head);
                try std.testing.expectEqual(@as(u16, @intCast(owed_count)), c.refs);
            }
            c.fd_u = pair[0];
        }
        // Owed references prevent closing/free and pool reuse, even though all
        // bytes have reached the peer and CQ notifications were copied out.
        c.fd_u = -1;
        tcp.beginClose(&w, ci);
        if (!copying) {
            try std.testing.expectEqual(tcp.State.closing, c.state);
            try std.testing.expect(w.conns.alloc() == null);
            try std.testing.expectEqual(@as(u16, tcp.ZC_SLOTS), c.refs);
            for (owed[0..owed_count], 0..) |cqe, i| {
                w.dispatchBatch(&.{cqe});
                if (i + 1 < owed_count) {
                    try std.testing.expectEqual(tcp.State.closing, c.state);
                    try std.testing.expect(w.conns.alloc() == null);
                }
            }
            try std.testing.expectEqual(tcp.State.free, c.state);
            try std.testing.expectEqual(@as(u32, 0), w.conns.live);
        }
        try std.testing.expectEqual(@as(u16, 0), c.refs);
        try std.testing.expectEqual(@as(u8, 0), c.dirs[0].zc_pending);
        try std.testing.expectEqual(@as(u32, 0), w.br.held);
        var refs: u16 = 0;
        var completions: usize = 0;
        for (w.trace.recorder.records()) |record| {
            const event = record.event;
            switch (event.kind) {
                .reference_acquired => {
                    refs += 1;
                    try std.testing.expectEqual(@as(?u16, refs), event.refs);
                },
                .reference_released => {
                    refs -= 1;
                    try std.testing.expectEqual(@as(?u16, refs), event.refs);
                },
                .completion => {
                    completions += 1;
                    try std.testing.expectEqual(@as(?u16, refs), event.refs);
                    try std.testing.expectEqual(@as(?u32, ci), event.connection);
                    try std.testing.expectEqual(@as(?u16, 47), event.generation);
                },
                else => {},
            }
            // Same Event grammar the in-repo analyzer parses: additive enum
            // values and optional refs must survive serialization unchanged.
            var bytes: [2048]u8 = undefined;
            var writer = std.Io.Writer.fixed(&bytes);
            try std.json.Stringify.value(event, .{}, &writer);
            const parsed = try std.json.parseFromSlice(evidence.Event, std.testing.allocator, writer.buffered(), .{});
            defer parsed.deinit();
            try std.testing.expectEqualDeep(event, parsed.value);
        }
        try std.testing.expectEqual(@as(usize, sends + owed_count + if (exhausted) sends else @as(usize, 0)), completions);
        try std.testing.expectEqual(@as(u16, 0), refs);
        try std.testing.expect(w.trace.recorder.summary().loss_free);
    }
}

test "send reference continuity and settled state precede continuation for partial and error completions" {
    if (comptime @import("builtin").os.tag != .linux or !evidence_enabled) return error.SkipZigTest;
    const results = [_]i32{ 32, 128, -4, -12, -22, -32, -125 };
    for (results) |result| {
        for ([_]bool{ false, true }) |more| {
            var stats = metrics.Stats{};
            var cfg = config.Config{ .arena = std.heap.ArenaAllocator.init(std.testing.allocator), .recv_bundle = false };
            defer cfg.deinit();
            var stop = std.atomic.Value(bool).init(false);
            var shared = Shared{ .cfg = &cfg, .groups = &.{}, .backend_sa = &.{}, .backend_salen = &.{}, .connect_ts = &.{}, .stop = &stop, .stats = &.{} };
            var w = Worker{ .id = 0, .cpu = 0, .shared = &shared, .stats = &stats };
            w.ring = try linux.IoUring.init(16, 0);
            defer w.ring.deinit();
            try w.br.init(w.ring.fd, 1, 64, 4096);
            defer w.br.deinit();
            try w.conns.init(1);
            defer w.conns.deinit();
            var lc = config.Listener{ .zerocopy_min = 1 };
            var listeners = [_]Listener{.{ .cfg = &lc, .group = undefined }};
            w.listeners = &listeners;
            const ci = w.conns.alloc().?;
            const c = w.conns.at(ci);
            c.* = .{ .gen = 57, .state = .active, .fd_u = 1 };
            w.zc_report = false; // INVAL is genuine in this matrix.
            w.br.take(0, 0, 128);
            c.dirs[0] = .{ .head = 0, .tail = 0, .queued = 128 };
            var storage: [64]evidence.Record = undefined;
            w.trace.recorder = evidence.Recorder.init(0, &storage);
            var cancel_entries: [storage.len]@import("evidence_cancel.zig").Entry = undefined;
            w.trace.cancels = try @import("evidence_cancel.zig").Ledger.init(&cancel_entries);
            tcp.kick(&w, ci, 0);
            const token = w.trace.recorder.records()[1].event.user_data.?;
            // This is a synthetic completion matrix: never submit the SQE.
            // Prevent re-kick/rearm from creating unrelated operations.
            c.fd_u = -1;
            const cqe = linux.io_uring_cqe{ .user_data = token, .res = result, .flags = if (more) linux.IORING_CQE_F_MORE else 0 };
            w.dispatchBatch(&.{cqe});
            var settled: ?evidence.Event = null;
            for (w.trace.recorder.records()) |record| {
                if (record.event.kind == .send_completed) {
                    try std.testing.expectEqual(@as(?u16, 1), record.event.refs);
                    try std.testing.expectEqual(@as(?u8, 0), record.event.zc_pending);
                    try std.testing.expectEqual(token, record.event.user_data.?);
                }
                if (record.event.kind == .send_state_settled) settled = record.event;
                if (record.event.kind == .connection_free) try std.testing.expect(settled != null);
            }
            const event = settled orelse return error.MissingSettledState;
            try std.testing.expectEqual(token, event.user_data.?);
            try std.testing.expectEqual(@as(?u16, if (more) 1 else 0), event.refs);
            try std.testing.expectEqual(@as(?u8, if (more) 1 else 0), event.zc_pending);
            try std.testing.expectEqual(@as(?u8, if (more and result == -12) 1 else 0), event.zc_failed);
            try std.testing.expectEqual(@as(?u8, if (more and result == 32) 1 else 0), event.zc_pin);
            if (more) {
                try std.testing.expect(w.conns.alloc() == null);
                tcp.beginClose(&w, ci);
                try std.testing.expectEqual(tcp.State.closing, c.state);
                try std.testing.expect(w.conns.alloc() == null);
                w.dispatchBatch(&.{.{ .user_data = token, .res = 0, .flags = linux.IORING_CQE_F_NOTIF }});
            } else if (c.state != .free) tcp.beginClose(&w, ci);
            try std.testing.expectEqual(tcp.State.free, c.state);
            var refs: u16 = 0;
            for (w.trace.recorder.records()) |record| {
                switch (record.event.kind) {
                    .reference_acquired => {
                        refs += 1;
                        try std.testing.expectEqual(@as(?u16, refs), record.event.refs);
                    },
                    .reference_released => {
                        refs -= 1;
                        try std.testing.expectEqual(@as(?u16, refs), record.event.refs);
                    },
                    .connection_free => try std.testing.expectEqual(@as(?u16, 0), record.event.refs),
                    else => {},
                }
            }
            try std.testing.expectEqual(@as(u16, 0), refs);
            try std.testing.expectEqual(@as(u32, 0), w.br.held);
            try std.testing.expect(w.trace.recorder.summary().loss_free);
        }
    }
}

test "evidence cancel token occupies index and incarnation without changing operation tags" {
    comptime {
        std.debug.assert(@intFromEnum(Op.evidence_cancel) == 13);
        for ([_]u56{ 0x1000000, 0x123456abcdef01, 0xffffffffffffff }) |token| {
            const ud = UD.unpack(UD.cancel(token).pack());
            std.debug.assert(ud.op == .evidence_cancel);
            std.debug.assert(ud.cancelToken().? == token);
        }
        std.debug.assert((UD{ .op = .tcp_send }).cancelToken() == null);
        std.debug.assert((UD{ .op = .evidence_cancel, .dir = 1 }).cancelToken() == null);
        std.debug.assert((UD{ .op = .evidence_cancel, ._rsv = 1 }).cancelToken() == null);
    }
}

test "evidence cancel correlation outlives submission storage and stale tokens preserve reused owners" {
    if (@import("builtin").os.tag != .linux or !evidence_enabled) return error.SkipZigTest;
    var stats = metrics.Stats{};
    var w = Worker{ .id = 0, .cpu = 0, .shared = undefined, .stats = &stats };
    w.ring = linux.IoUring.init(8, 0) catch return error.SkipZigTest;
    defer w.ring.deinit();
    var records: [32]evidence.Record = undefined;
    var entries: [1]@import("evidence_cancel.zig").Entry = undefined;
    w.trace.recorder = evidence.Recorder.init(0, &records);
    w.trace.cancels = try @import("evidence_cancel.zig").Ledger.init(&entries);
    const first_target = (UD{ .op = .tcp_send, .idx = 42, .gen = 9, .dir = 1, .aux = 7 }).pack();
    w.cancelByUserData(first_target);
    const first_tag = w.ring.sq.sqes[0].user_data;
    try std.testing.expectEqual(@as(?u64, first_tag), records[1].event.user_data);
    try std.testing.expect(UD.unpack(first_tag).cancelToken().? > std.math.maxInt(u24));
    // Simulate loss of caller-owned historical values, not a valid export.
    // Prepared tags and forged CQEs exercise routing; no SQE is submitted.
    records[1].event = .{ .kind = .worker_ready };
    w.dispatch(.{ .user_data = first_tag, .res = -2, .flags = 0 });
    const first = w.trace.recorder.records()[3].event;
    try std.testing.expectEqual(@as(?u64, first_target), first.target_user_data);
    try std.testing.expectEqual(@as(?u64, 2), first.cause_sequence);
    const second_target = (UD{ .op = .tcp_send, .idx = 43, .gen = 10, .dir = 0, .aux = 3 }).pack();
    w.cancelByUserData(second_target);
    const second_tag = w.ring.sq.sqes[1].user_data;
    try std.testing.expectEqual(@as(?u64, second_tag), w.trace.recorder.records()[5].event.user_data);
    try std.testing.expect(first_tag != second_tag);
    const second_submission = w.trace.recorder.records()[5].sequence;
    w.dispatch(.{ .user_data = first_tag, .res = -114, .flags = 0 });
    try std.testing.expectEqual(@as(u64, 1), w.trace.recorder.uncorrelated_cancels);
    try std.testing.expectEqual(@as(?u64, null), w.trace.recorder.records()[7].event.cause_sequence);
    w.dispatch(.{ .user_data = second_tag, .res = -2, .flags = 0 });
    const second = w.trace.recorder.records()[9].event;
    try std.testing.expectEqual(@as(?u64, second_target), second.target_user_data);
    try std.testing.expectEqual(@as(?u64, second_submission), second.cause_sequence);
}

test "full cancel ledger keeps cancellation SQE and publishes sticky correlation loss" {
    if (@import("builtin").os.tag != .linux or !evidence_enabled) return error.SkipZigTest;
    var stats = metrics.Stats{};
    var w = Worker{ .id = 0, .cpu = 0, .shared = undefined, .stats = &stats };
    w.ring = linux.IoUring.init(8, 0) catch return error.SkipZigTest;
    defer w.ring.deinit();
    var records: [16]evidence.Record = undefined;
    var entries: [1]@import("evidence_cancel.zig").Entry = undefined;
    var mem: [32768]u8 align(sys.page_size) = @splat(0);
    w.trace.recorder = evidence.Recorder.init(0, &records);
    w.trace.cancels = try @import("evidence_cancel.zig").Ledger.init(&entries);
    w.trace.journal = .{ .mem = &mem, .fd = 0 };
    w.cancelByUserData(123);
    const tag = w.ring.sq.sqes[0].user_data;
    w.cancelByUserData(456);
    const untracked = w.ring.sq.sqes[1];
    try std.testing.expectEqual(linux.IORING_OP.ASYNC_CANCEL, untracked.opcode);
    try std.testing.expectEqual(@as(u64, 456), untracked.addr);
    try std.testing.expectEqual(Op.ignore, UD.unpack(untracked.user_data).op);
    try std.testing.expectEqual(@as(?u64, untracked.user_data), w.trace.recorder.records()[3].event.user_data);
    try std.testing.expectEqual(@as(u64, 1), w.trace.recorder.uncorrelated_cancels);
    try std.testing.expectEqual(@as(u64, 2), @import("evidence_live.zig").get(&mem, 32));
    w.dispatch(.{ .user_data = tag, .res = -2, .flags = 0 });
    try std.testing.expectEqual(@as(?u64, 123), w.trace.recorder.records()[5].event.target_user_data);
    try std.testing.expect(!w.trace.recorder.summary().loss_free);
}

test "recorder loss releases a cancellation token that never reached its SQE" {
    if (@import("builtin").os.tag != .linux or !evidence_enabled) return error.SkipZigTest;
    var records: [0]evidence.Record = .{};
    var entries: [1]@import("evidence_cancel.zig").Entry = undefined;
    var trace = evidence_linux.Trace{ .recorder = evidence.Recorder.init(0, &records) };
    trace.cancels = try @import("evidence_cancel.zig").Ledger.init(&entries);
    try std.testing.expectEqual(@as(?evidence_linux.Trace.CancelSubmission, null), trace.cancelSubmitted(.{ .kind = .cancel_submitted, .target_user_data = 123 }, @intFromEnum(Op.evidence_cancel)));
    try std.testing.expectEqual(@as(u64, 1), trace.recorder.dropped);
    const token = try trace.cancels.reserve(2, .{ .target_user_data = 456 });
    try std.testing.expectEqual(@as(u56, 0x2000000), token);
    try std.testing.expectEqual(@as(u64, 456), (try trace.cancels.complete(token)).target.target_user_data);
}

test "user_data round-trips every field" {
    const ud = UD{ .idx = 0xABCDEF, .op = .tcp_send, .dir = 1, .gen = 0x1234, .aux = 0x9876 };
    const back = UD.unpack(ud.pack());
    try std.testing.expectEqual(@as(u24, 0xABCDEF), back.idx);
    try std.testing.expectEqual(Op.tcp_send, back.op);
    try std.testing.expectEqual(@as(u1, 1), back.dir);
    try std.testing.expectEqual(@as(u16, 0x1234), back.gen);
    try std.testing.expectEqual(@as(u16, 0x9876), back.aux);
    try std.testing.expectEqual(@as(usize, 8), @sizeOf(UD));
}

// Issue #54. `sqe()` makes room by submitting the ring, and a submit flushes
// every reserved slot whether or not its caller has filled it in yet. Two
// `sqe()` calls in a row (what `tcp.startConnect` did for the connect and
// its linked timeout) can therefore have the first slot go to the kernel as
// whatever its memory held, with the request then written into it never
// submitted: at this seam, an eight-entry ring with seven filled, the two
// calls completed nine entries, none under the first slot's user_data and
// one under the blank slot's zero (CI run 33726821989). `reserve` exists so
// that entries which belong together are handed out only once there is
// room for all of them.
test "reserving two entries with one slot free submits before handing out either" {
    if (@import("builtin").os.tag != .linux) return error.SkipZigTest;
    var stats = metrics.Stats{};
    var w = Worker{ .id = 0, .cpu = 0, .shared = undefined, .stats = &stats };
    w.ring = linux.IoUring.init(8, 0) catch return error.SkipZigTest;
    defer w.ring.deinit();

    var i: u32 = 0;
    while (i < 7) : (i += 1) {
        const s = w.sqe() orelse return error.SubmissionQueueFull;
        s.prep_nop();
        s.user_data = 1;
    }
    // One slot free, two wanted: the seven above must be submitted first.
    const pair = w.reserve(2) orelse return error.SubmissionQueueFull;
    pair[0].prep_nop();
    pair[0].user_data = 0xA;
    pair[1].prep_nop();
    pair[1].user_data = 0xB;
    _ = try w.ring.submit();

    // NOPs complete inside the submit, so everything is already in the CQ.
    var seen_first = false;
    var seen_second = false;
    var stale: u32 = 0;
    var total: u32 = 0;
    while (w.ring.cq_ready() > 0) {
        const cqe = try w.ring.copy_cqe();
        total += 1;
        switch (cqe.user_data) {
            0xA => seen_first = true,
            0xB => seen_second = true,
            1 => {},
            // A slot flushed before it was filled in completes under
            // whatever its memory held: zero, on a fresh ring.
            else => stale += 1,
        }
    }
    if (!seen_first or stale != 0 or !seen_second or total != 9) {
        std.debug.print("cqes={d} first={} second={} stale={d}\n", .{ total, seen_first, seen_second, stale });
        return error.TestUnexpectedResult;
    }
}
