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
        return @backingInt(self);
    }
    pub inline fn unpack(v: u64) UD {
        return @fromBackingInt(v);
    }
};

pub const SHUT_WR: u32 = linux.SHUT.WR;
pub const SHUT_RDWR: i32 = linux.SHUT.RDWR;
pub const MSG_NOSIGNAL: u32 = linux.MSG.NOSIGNAL;

pub inline fn hasMore(cqe: linux.io_uring_cqe) bool {
    return (cqe.flags & linux.IORING_CQE_F_MORE) != 0;
}

/// The other half of `Worker.submitFor`: a final completion, one without
/// F_MORE, ends its submission and drops the reference the submission held.
/// Only the dispatchers call this, after the handler, so an object is never
/// freed while its own completion is still being handled.
pub inline fn dropIfFinal(obj: anytype, cqe: linux.io_uring_cqe) void {
    if (!hasMore(cqe)) obj.refs -= 1;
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
    run_id: if (evidence_enabled) ?evidence.RunId else void = if (evidence_enabled) null else {},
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
    /// TCP only: when accept on this listener ran out of descriptors, files or
    /// kernel memory, until a tick finds it armed again; null otherwise. One
    /// warning per episode, however many ticks it lasts (#117).
    exhausted_since: ?u64 = null,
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
    /// The tick's timeout is queued or in flight. Refused submissions wait
    /// for the tick (`retryRefused`), so a refused tick is asked for again
    /// before every wait (`armTickIfLost`).
    tick_armed: bool = false,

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
    /// Some connection or session holds a submission the ring refused; the
    /// next tick retries them (`retryRefused`).
    retry_due: bool = false,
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
    /// which needs `affinity on` and no more workers than CPUs — `Workers`
    /// assigns `cpu = i % ncpu`, so a worker count above `nproc` wraps and the
    /// correspondence breaks. Ordering the group is necessary for steering to
    /// be correct, not sufficient. `Workers` attaches the program only behind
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
        // see `sys.pinToCpu`. `Workers` reads this after the readiness barrier and
        // refuses to attach a steering program if any worker did not land.
        if (cfg.affinity) self.pinned.store(@intFromBool(sys.pinToCpu(self.cpu)), .release);
        // Pre-fault evidence on the assigned CPU, just like the receive arena.
        // `workerMain` (workers.zig) exports it even when a later step fails.
        if (comptime evidence_enabled) {
            self.trace = try evidence_linux.Trace.init(self.shared.evidence_dir.?, self.id, evidence_capacity);
            self.trace.recorder.run_id = self.shared.run_id;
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
                    sys.err("worker {d}: napi_busy_poll needs IORING_REGISTER_NAPI (Linux 6.9+ with CONFIG_NET_RX_BUSY_POLL)", .{self.id});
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

        var params = std.mem.zeroInit(linux.io_uring_params, .{
            .flags = flags,
            // A CQ twice the SQ absorbs multishot bursts without overflow.
            .cq_entries = @as(u32, cfg.sq_entries) * 2,
        });
        params.flags |= linux.IORING_SETUP_CQSIZE;

        self.ring = self.setupRing(cfg.sq_entries, &params) catch |e| {
            // Unreachable on a kernel that passed sys.checkKernel at startup
            // (DEFER_TASKRUN is Linux 6.1; ADR-0027). Removing it is #100:
            // ADR-0025's evidence layout reserves this second setup attempt.
            sys.warn("io_uring setup with modern flags failed ({s}), retrying", .{@errorName(e)});
            var basic = std.mem.zeroInit(linux.io_uring_params, .{
                .flags = linux.IORING_SETUP_CLAMP,
            });
            self.ring = try self.setupRing(cfg.sq_entries, &basic);
            self.features = basic.features;
            self.ring_fallback = true;
            return;
        };
        self.features = params.features;
    }

    /// Mirrors std's `IoUring.init_params` (Zig 0.17.0): only the syscall/outcome
    /// boundary differs. Queue mapping remains in the standard library's public
    /// constructors.
    pub fn setupRing(self: *Worker, entries: u16, p: *linux.io_uring_params) !linux.IoUring {
        if (comptime !evidence_enabled) return linux.IoUring.init_params(entries, p);
        std.debug.assert(self.trace.setup_attempts < 2);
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
        // Record the error name before the defer above publishes the snapshot.
        return observedSetup(entries, p, observed) catch |err| {
            observed.error_name = @errorName(err);
            return err;
        };
    }

    fn observedSetup(entries: u16, p: *linux.io_uring_params, observed: *evidence.SetupOutcome) !linux.IoUring {
        const assert = std.debug.assert;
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
        } else observed.raw.errno = @intCast(@backingInt(linux.errno(res)));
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

    /// The owner releases a live worker here, on the main thread, after joining
    /// it. The main thread is not the ring's submitter, and the kernel refuses
    /// `io_uring_register` on a SINGLE_ISSUER ring from any other task, so
    /// nothing here unregisters (Issue 118). Closing the ring releases what
    /// the worker registered on it, the buffer ring and NAPI included, and the
    /// buffer ring's memory is unmapped after that.
    pub fn deinit(self: *Worker) void {
        self.deinitResources();
        self.ring.deinit();
        self.br.deinitAfterRingClose();
    }

    /// After a failed init, its errdefers have already unwound the ring and
    /// completed buffer ring. The owner calls this only after joining the
    /// worker; never touch an absent or already-deinitialized IoUring here.
    pub fn deinitFailedInit(self: *Worker) void {
        self.deinitResources();
    }

    /// Close every listening socket this worker still holds, wherever `init`
    /// left it: moved into its `Listener`, or still in the row `prepare`
    /// filled because `init` failed or never ran. Leaves -1 behind, so it is
    /// safe to call again. The owner calls it for a worker whose `init`
    /// failed, once that is observed, to take the sockets out of service.
    pub fn closeListeners(self: *Worker) void {
        for (self.listeners) |*l| {
            if (l.fd >= 0) sys.closeFd(l.fd);
            l.fd = -1;
        }
        for (self.listener_fds) |*fd| {
            if (fd.* >= 0) sys.closeFd(fd.*);
            fd.* = -1;
        }
    }

    fn deinitResources(self: *Worker) void {
        self.closeListeners();
        for (self.listeners) |*l| l.sel.deinit();
        if (self.listeners_mem.len > 0) sys.unmap(self.listeners_mem);
        if (self.buckets_mem.len > 0) sys.unmap(self.buckets_mem);
        if (self.wake_fd >= 0) sys.closeFd(self.wake_fd);
        self.conns.deinit();
        self.sessions.deinit();
        self.sendctx.deinit();
        self.conn_wheel.deinit();
        self.sess_wheel.deinit();
    }

    fn perWorkerCap(cfg: *const config.Config) u32 {
        const n = if (cfg.workers == 0) sys.cpuCount() else cfg.workers;
        return @max(16, @divCeil(cfg.max_conns, n));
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
            // Never observed in practice with a 4096-entry ring. If it ever
            // happens, every connection and session it refuses stalls until
            // the next tick asks again (`submitFor`), and a datagram is lost,
            // so it must be visible.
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

    /// The one step by which a submission comes to name a connection or a
    /// session (ADR-0006): it queues `op` with `ud` as its `user_data` and
    /// takes the object's reference in the same act, so no submission names
    /// an object without holding it. Dispatch drops the reference at the
    /// final completion (`dropIfFinal`). `prep_*` rewrites a whole entry,
    /// `user_data` included, so the caller describes the operation in `op`
    /// and this step stamps it last.
    ///
    /// A ring still full after `reserve` has submitted refuses, and every
    /// refusal gets the same answer: the object is marked, the caller leaves
    /// its state as it was, and the next tick asks again for whatever that
    /// state still asks for (`retryRefused`).
    pub fn submitFor(self: *Worker, obj: anytype, ud: UD, op: linux.io_uring_sqe) bool {
        const s = self.sqe() orelse {
            self.markRefused(obj);
            return false;
        };
        fillNaming(s, obj, ud, op);
        return true;
    }

    /// `submitFor`, with `op` linked to a timeout that cancels it once
    /// `deadline` passes. Both entries come from one reservation, because a
    /// submit between them would flush the first before it was filled in
    /// (#54). The timeout names nothing and holds no reference.
    pub fn submitForWithDeadline(self: *Worker, obj: anytype, ud: UD, op: linux.io_uring_sqe, deadline: *const linux.kernel_timespec) bool {
        const pair = self.reserve(2) orelse {
            self.markRefused(obj);
            return false;
        };
        var linked = op;
        linked.flags |= linux.IOSQE_IO_LINK;
        fillNaming(pair[0], obj, ud, linked);
        pair[1].prep_link_timeout(deadline, 0);
        pair[1].user_data = (UD{ .op = .ignore }).pack();
        return true;
    }

    fn markRefused(self: *Worker, obj: anytype) void {
        obj.refused = true;
        self.retry_due = true;
    }

    /// Fill entry `s` with `op` as a submission naming `obj`: stamp `ud` and
    /// take the reference.
    fn fillNaming(s: *linux.io_uring_sqe, obj: anytype, ud: UD, op: linux.io_uring_sqe) void {
        std.debug.assert(ud.gen == obj.gen);
        s.* = op;
        s.user_data = ud.pack();
        obj.refs += 1;
    }

    /// Close `fd` asynchronously, as a submission naming `obj`. False when
    /// the ring refused: the descriptor is still the caller's, and the next
    /// tick asks again. It is never closed synchronously instead, because
    /// the ring is full of entries not yet submitted, any of which may name
    /// its number, and a synchronous close frees that number for another
    /// worker's accept to take first (ADR-0006).
    pub fn closeFor(self: *Worker, obj: anytype, fd: sys.fd_t, ud: UD) bool {
        var op: linux.io_uring_sqe = undefined;
        op.prep_close(fd);
        return self.submitFor(obj, ud, op);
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
        }
    }

    /// Cancel the operation whose `user_data` is `ud`. False when the ring
    /// refused the cancel.
    pub fn cancelByUserData(self: *Worker, ud: u64) bool {
        const request = self.recordEvidence(.{ .kind = .cancel_requested, .target_user_data = ud });
        const s = self.sqe() orelse {
            _ = self.recordEvidence(.{ .kind = .cancel_submit_failed, .target_user_data = ud, .cause_sequence = request });
            return false;
        };
        s.prep_cancel(ud, 0);
        s.user_data = (UD{ .op = .ignore }).pack();
        if (evidence_enabled) {
            if (self.recordEvidence(.{ .kind = .cancel_submitted, .target_user_data = ud, .cause_sequence = request })) |sequence| {
                // A record is never reused. Capacity is u24, so every retained
                // submission fits directly in idx without a connection ref.
                s.user_data = (UD{ .op = .evidence_cancel, .idx = @intCast(sequence) }).pack();
                const target = UD.unpack(ud);
                if (target.op == .tcp_recv) {
                    _ = self.recordEvidence(.{
                        .kind = .receive_cancel_submitted,
                        .connection = @intCast(target.idx),
                        .generation = target.gen,
                        .direction = target.dir,
                        .target_user_data = ud,
                        .cause_sequence = sequence,
                    });
                }
            }
        }
        return true;
    }

    /// A cancel on an object's behalf. It names only the operation it
    /// cancels, so it takes no reference, but a refusal marks the object all
    /// the same, and the next tick asks again (`submitFor`).
    pub fn cancelFor(self: *Worker, obj: anytype, target: UD) void {
        if (!self.cancelByUserData(target.pack())) self.markRefused(obj);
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
        self.tick_armed = true;
    }

    fn armTickIfLost(self: *Worker) void {
        if (!self.tick_armed) self.armTick();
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
        var cqes: [CQE_BATCH]linux.io_uring_cqe = undefined;

        for (self.listeners, 0..) |_, i| self.armListener(@intCast(i));
        self.armTick();
        self.armWake();

        var enter_errors: u32 = 0;
        while (true) {
            self.armTickIfLost();
            self.stats.loop_iterations.inc();
            self.stats.enters.inc();
            if (self.ring.submit_and_wait(1)) |_| {
                enter_errors = 0;
            } else |e| switch (e) {
                error.SignalInterrupt, error.CompletionQueueOvercommitted => {},
                else => {
                    enter_errors += 1;
                    if (enter_errors <= 3 or enter_errors % 4096 == 0)
                        sys.err("worker {d}: io_uring_enter: {s}", .{ self.id, @errorName(e) });
                    if (enter_errors > 64) {
                        sys.err("worker {d}: ring unusable, stopping", .{self.id});
                        self.shared.stop.store(true, .release);
                        return;
                    }
                    sys.sleepMs(5);
                },
            }
            self.now = sys.nowMs();

            while (true) {
                const n = self.ring.copy_cqes(&cqes, 0) catch 0;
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

            if (self.draining and self.conns.live == 0 and self.sessions.live == 0) break;
        }

        _ = self.ring.submit() catch {};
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
            if (cqe.res == -@as(i32, @backingInt(linux.E.NOMEM))) {
                const read = evidence_linux.readLimits();
                completion.limit_read = read.value orelse if (read.errno) |errno| evidence.LimitRead.unavailable(errno) else .unknown;
            }
        }
        _ = self.recordEvidence(completion);
        switch (ud.op) {
            .ignore => {},
            .evidence_cancel => {
                if (evidence_enabled)
                    _ = self.trace.recorder.cancelCompleted(evidence_linux.nowNs(), ud.idx, cqe.res, cqe.flags);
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
        const l = &self.listeners[lid];
        if (!hasMore(cqe)) l.armed = false;

        if (cqe.res >= 0) {
            tcp.onAccept(self, lid, @intCast(cqe.res));
        } else switch (cqe.err()) {
            .CANCELED, .INTR => {},
            // io_uring takes the descriptor (`io_accept`), then the socket
            // and its file (`do_accept`), before it dequeues a connection, so
            // this refused none: one that was waiting is still in the listen
            // backlog, and `conns_rejected` does not count it. Re-armed now,
            // accept would fail the same way at once, client or no client,
            // for as long as the shortage lasts: one lap of the loop, one
            // completion and one warning each time (#117). The listener stays
            // unarmed instead and `onTick` re-arms it, so accepting resumes at
            // most a tick after the shortage ends.
            .MFILE, .NFILE, .NOMEM => |e| {
                if (l.exhausted_since == null) {
                    l.exhausted_since = self.now;
                    sys.warn("worker {d}: accept: out of {s}; retrying every tick ({d} ms) while connections wait in the listen backlog", .{
                        self.id, shortage(e), self.shared.cfg.tick_ms,
                    });
                }
                return;
            },
            else => |e| {
                sys.debug("accept failed: {s}", .{@tagName(e)});
                // A client that gives up between SYN and accept lands here as
                // ECONNABORTED; that is the peer's business, not a fault.
                if (isPeerAbort(e)) self.stats.peer_resets.inc() else self.stats.io_errors.inc();
            },
        }

        if (!l.armed) self.armListener(lid);
    }

    /// What an accept that failed with `e` ran out of, for its warning.
    fn shortage(e: linux.E) []const u8 {
        return switch (e) {
            .MFILE => "descriptors (EMFILE: the process is at RLIMIT_NOFILE)",
            .NFILE => "files or socket memory (ENFILE: check fs.file-max and kernel memory)",
            else => "kernel memory (ENOMEM)",
        };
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
        self.tick_armed = false;
        // First, so the timeouts below cancel what the retries submit.
        if (self.retry_due) self.retryRefused();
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
        // A listener that lost its multishot arm (ENOBUFS, cancellation, an
        // accept out of descriptors) is revived here rather than being
        // silently dead. A re-arm still standing at the next tick found what
        // its accept had run out of: that ends the episode.
        for (self.listeners, 0..) |*l, i| {
            if (self.draining) break;
            if (!l.armed) {
                self.armListener(@intCast(i));
            } else if (l.exhausted_since) |since| {
                l.exhausted_since = null;
                sys.info("worker {d}: accept: accepting again, {d} ms after running out", .{ self.id, self.now - since });
            }
        }
        // Connections that outlive the drain window are cut off.
        if (self.draining and self.now >= self.drain_deadline) self.forceClose();
        self.armTick();
    }

    /// Ask again for every submission the ring refused, each from what its
    /// object's state still asks for (`submitFor`). A full sweep of both
    /// pools, on a tick after a refusal only: a ring that refuses is a stall
    /// `zl4_sq_full` counts, never the steady state.
    fn retryRefused(self: *Worker) void {
        self.retry_due = false;
        inline for (.{ .{ &self.conns, tcp.retry }, .{ &self.sessions, udp.retry } }) |p| {
            var i: u32 = 0;
            while (i < p[0].cap) : (i += 1) {
                const obj = p[0].at(i);
                if (!obj.refused) continue;
                obj.refused = false;
                p[1](self, i);
            }
        }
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
                _ = self.cancelByUserData((UD{ .op = op, .idx = @intCast(i) }).pack());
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
    if (@import("builtin").target.os.tag != .linux or !evidence_enabled) return error.SkipZigTest;
    var stats = metrics.Stats{};
    // Undefined ring and shared state: ignored completions and exit may not
    // inspect either. The limit is observed now, not at a prior kernel charge.
    var w = Worker{ .id = 3, .cpu = 0, .shared = undefined, .stats = &stats };
    var records: [3]evidence.Record = undefined;
    w.trace.recorder = evidence.Recorder.init(3, &records);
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
    if (@import("builtin").target.os.tag != .linux or !evidence_enabled) return error.SkipZigTest;
    var stats = metrics.Stats{};
    var w = Worker{ .id = 3, .cpu = 0, .shared = undefined, .stats = &stats };
    var records: [2]evidence.Record = undefined;
    w.trace.recorder = evidence.Recorder.init(3, &records);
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
    if (@import("builtin").target.os.tag != .linux or !evidence_enabled) return error.SkipZigTest;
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
    if (@import("builtin").target.os.tag != .linux or !evidence_enabled) return error.SkipZigTest;
    var stats = metrics.Stats{};
    var w = Worker{ .id = 0, .cpu = 0, .shared = undefined, .stats = &stats };
    w.ring = linux.IoUring.init(8, 0) catch return error.SkipZigTest;
    defer w.ring.deinit();
    var storage: [4]evidence.Record = undefined;
    w.trace.recorder = evidence.Recorder.init(0, &storage);
    // No SQE has this target, so the kernel must return ENOENT. There is no
    // connection table: cancel completion must never dereference the target.
    const target = (UD{ .op = .tcp_send, .idx = 42, .gen = 9, .dir = 1, .aux = 7 }).pack();
    _ = w.cancelByUserData(target);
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
    if (@import("builtin").target.os.tag != .linux or !evidence_enabled) return error.SkipZigTest;
    var stats = metrics.Stats{};
    var w = Worker{ .id = 0, .cpu = 0, .shared = undefined, .stats = &stats };
    w.ring = linux.IoUring.init(8, 0) catch return error.SkipZigTest;
    defer w.ring.deinit();
    var storage: [3]evidence.Record = undefined;
    w.trace.recorder = evidence.Recorder.init(0, &storage);

    const target = (UD{ .op = .tcp_recv, .idx = 11, .dir = 1, .gen = 5 }).pack();
    _ = w.cancelByUserData(target);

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
    if (@import("builtin").target.os.tag != .linux or !evidence_enabled) return error.SkipZigTest;
    var stats = metrics.Stats{};
    var w = Worker{ .id = 0, .cpu = 0, .shared = undefined, .stats = &stats };
    w.ring = linux.IoUring.init(8, 0) catch return error.SkipZigTest;
    defer w.ring.deinit();
    try w.conns.init(1);
    defer w.conns.deinit();

    const ci = w.conns.alloc().?;
    const c = w.conns.at(ci);
    c.* = .{ .gen = 37, .state = .closing };
    try submitStandIn(&w, c, .{ .op = .tcp_close, .idx = @intCast(ci), .gen = 37 });
    var storage: [2]evidence.Record = undefined;
    w.trace.recorder = evidence.Recorder.init(0, &storage);

    var cqe = std.mem.zeroes(linux.io_uring_cqe);
    cqe.user_data = (UD{ .op = .tcp_close, .idx = @intCast(ci), .gen = c.gen }).pack();
    w.dispatch(cqe);

    const records = w.trace.recorder.records();
    try std.testing.expectEqual(@as(usize, 2), records.len);
    try std.testing.expectEqual(evidence.Kind.completion, records[0].event.kind);
    try std.testing.expectEqual(@as(?u32, ci), records[0].event.connection);
    try std.testing.expectEqual(@as(?u16, 37), records[0].event.generation);
    try std.testing.expectEqual(evidence.Kind.connection_free, records[1].event.kind);
    try std.testing.expectEqual(@as(?u32, ci), records[1].event.connection);
    try std.testing.expectEqual(@as(?u16, 37), records[1].event.generation);
    try std.testing.expectEqual(@as(u32, 0), w.conns.live);
    try std.testing.expectEqual(tcp.State.free, c.state);
}

test "kick emits the selected zero-copy slot and opcode" {
    if (@import("builtin").target.os.tag != .linux or !evidence_enabled) return error.SkipZigTest;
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
    var storage: [1]evidence.Record = undefined;
    w.trace.recorder = evidence.Recorder.init(0, &storage);

    tcp.kick(&w, ci, 0);

    const records = w.trace.recorder.records();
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
    if (@import("builtin").target.os.tag != .linux or !evidence_enabled) return error.SkipZigTest;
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
    var storage: [1]evidence.Record = undefined;
    w.trace.recorder = evidence.Recorder.init(0, &storage);

    tcp.kick(&w, ci, 0);

    const record = w.trace.recorder.records()[0];
    try std.testing.expectEqual(evidence.Kind.send_selected, record.event.kind);
    try std.testing.expectEqual(evidence.Opcode.sendmsg_zc, record.event.opcode.?);
    try std.testing.expectEqual(@as(?u32, 192), record.event.payload_bytes);
    try std.testing.expectEqual(@as(?u32, 192), record.event.whole_chain_bytes);
}

test "dispatch emits a TCP send completion for its exact slot" {
    if (@import("builtin").target.os.tag != .linux or !evidence_enabled) return error.SkipZigTest;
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
    c.* = .{ .gen = 21, .lid = 0, .state = .active };
    c.dirs[1].flags.send_busy = true;
    const slot = tcp.ZC_SLOTS - 1;
    c.dirs[1].send_aux = slot;
    try submitStandIn(&w, c, .{ .op = .tcp_send, .idx = @intCast(ci), .dir = 1, .gen = 21, .aux = slot });
    var storage: [4]evidence.Record = undefined;
    w.trace.recorder = evidence.Recorder.init(0, &storage);

    var cqe = std.mem.zeroes(linux.io_uring_cqe);
    cqe.user_data = (UD{ .op = .tcp_send, .idx = @intCast(ci), .dir = 1, .gen = c.gen, .aux = slot }).pack();
    cqe.res = -@as(i32, @intCast(@backingInt(linux.E.CANCELED)));
    w.dispatch(cqe);

    const records = w.trace.recorder.records();
    try std.testing.expectEqual(@as(usize, 2), records.len);
    try std.testing.expectEqual(evidence.Kind.send_completed, records[1].event.kind);
    try std.testing.expectEqual(@as(?u32, ci), records[1].event.connection);
    try std.testing.expectEqual(@as(?u16, 21), records[1].event.generation);
    try std.testing.expectEqual(@as(?u1, 1), records[1].event.direction);
    try std.testing.expectEqual(@as(?u8, slot), records[1].event.slot);
    try std.testing.expectEqual(@as(?i32, -125), records[1].event.result);

    try submitStandIn(&w, c, .{ .op = .tcp_send, .idx = @intCast(ci), .dir = 1, .gen = c.gen, .aux = slot });
    c.dirs[1].flags.send_busy = true;
    var success = std.mem.zeroes(linux.io_uring_cqe);
    success.user_data = (UD{ .op = .tcp_send, .idx = @intCast(ci), .dir = 1, .gen = c.gen, .aux = slot }).pack();
    success.res = 64;
    success.flags = linux.IORING_CQE_F_MORE;
    w.dispatch(success);
    const all_records = w.trace.recorder.records();
    try std.testing.expectEqual(@as(usize, 4), all_records.len);
    try std.testing.expectEqual(evidence.Kind.send_completed, all_records[3].event.kind);
    try std.testing.expectEqual(@as(?u32, 64), all_records[3].event.payload_bytes);
}

test "dispatch records notification completion and release separately" {
    if (@import("builtin").target.os.tag != .linux or !evidence_enabled) return error.SkipZigTest;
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
    c.* = .{ .gen = 29, .lid = 0, .state = .active };
    try submitStandIn(&w, c, .{ .op = .tcp_send, .idx = @intCast(ci), .gen = 29, .aux = 0 });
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
    var storage: [6]evidence.Record = undefined;
    w.trace.recorder = evidence.Recorder.init(0, &storage);

    var cqe = std.mem.zeroes(linux.io_uring_cqe);
    cqe.user_data = (UD{ .op = .tcp_send, .idx = @intCast(ci), .gen = c.gen, .aux = 0 }).pack();
    cqe.flags = linux.IORING_CQE_F_NOTIF;
    w.dispatch(cqe);

    const records = w.trace.recorder.records();
    try std.testing.expectEqual(@as(usize, 6), records.len);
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
    try std.testing.expectEqual(evidence.Kind.notification_released, records[5].event.kind);
    try std.testing.expectEqual(@as(?u8, 0), records[5].event.slot);
    try std.testing.expectEqual(@as(?u32, 128), records[5].event.whole_chain_bytes);
    try std.testing.expectEqual(@as(?u8, 0), records[4].event.pin_count);
    try std.testing.expectEqual(@as(?u8, 0), records[5].event.zc_pending);
    try std.testing.expect(w.br.flush());
    try std.testing.expectEqual(@as(u32, 64), w.br.available());
    try std.testing.expect(w.trace.recorder.summary().loss_free);
}

test "dispatch records full-buffer ownership in the zero-copy chain" {
    if (@import("builtin").target.os.tag != .linux or !evidence_enabled) return error.SkipZigTest;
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
    c.* = .{ .gen = 30, .lid = 0, .state = .closing };
    try submitStandIn(&w, c, .{ .op = .tcp_send, .idx = @intCast(ci), .gen = 30, .aux = 0 });
    w.br.take(4, 0, 128);
    c.dirs[0] = .{ .head = 4, .tail = 4, .queued = 128, .flags = .{ .send_busy = true } };
    var storage: [4]evidence.Record = undefined;
    w.trace.recorder = evidence.Recorder.init(0, &storage);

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
    if (@import("builtin").target.os.tag != .linux or !evidence_enabled) return error.SkipZigTest;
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
    c.* = .{ .gen = 31, .lid = 0, .state = .closing };
    try submitStandIn(&w, c, .{ .op = .tcp_send, .idx = @intCast(ci), .gen = 31, .aux = 0 });
    w.br.take(4, 0, 128);
    c.dirs[0] = .{ .head = 4, .tail = 4, .queued = 128, .flags = .{ .send_busy = true } };
    var storage: [4]evidence.Record = undefined;
    w.trace.recorder = evidence.Recorder.init(0, &storage);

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
    if (@import("builtin").target.os.tag != .linux or !evidence_enabled) return error.SkipZigTest;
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
    c.* = .{ .gen = 32, .lid = 0, .state = .active };
    try submitStandIn(&w, c, .{ .op = .tcp_send, .idx = @intCast(ci), .gen = 32, .aux = 0 });
    w.br.take(4, 0, 128);
    c.dirs[0] = .{ .head = 4, .tail = 4, .queued = 128, .flags = .{ .send_busy = true } };
    var storage: [24]evidence.Record = undefined;
    w.trace.recorder = evidence.Recorder.init(0, &storage);

    var cqe = std.mem.zeroes(linux.io_uring_cqe);
    cqe.user_data = (UD{ .op = .tcp_send, .idx = @intCast(ci), .gen = c.gen, .aux = 0 }).pack();
    cqe.res = 32;
    cqe.flags = linux.IORING_CQE_F_MORE;
    w.dispatch(cqe);
    try submitStandIn(&w, c, .{ .op = .tcp_send, .idx = @intCast(ci), .gen = c.gen, .aux = 1 });
    c.dirs[0].flags.send_busy = true;
    cqe.user_data = (UD{ .op = .tcp_send, .idx = @intCast(ci), .gen = c.gen, .aux = 1 }).pack();
    cqe.res = 16;
    w.dispatch(cqe);

    // A copying send drains the suffix, but both earlier prefixes still pin it.
    try submitStandIn(&w, c, .{ .op = .tcp_send, .idx = @intCast(ci), .gen = c.gen, .aux = 0xFFFF });
    c.dirs[0].flags.send_busy = true;
    cqe.user_data = (UD{ .op = .tcp_send, .idx = @intCast(ci), .gen = c.gen, .aux = 0xFFFF }).pack();
    cqe.res = 80;
    cqe.flags = 0;
    w.dispatch(cqe);
    const drained = w.trace.recorder.records();
    try std.testing.expectEqual(@as(usize, 9), drained.len);
    try std.testing.expectEqual(evidence.Kind.buffer_release_deferred, drained[8].event.kind);
    try std.testing.expectEqual(evidence.Ownership.partial_prefix, drained[8].event.ownership.?);
    try std.testing.expectEqual(@as(?u32, 48), drained[8].event.partial_prefix_bytes);
    try std.testing.expectEqual(@as(?u8, 2), drained[8].event.pin_count);

    cqe.user_data = (UD{ .op = .tcp_send, .idx = @intCast(ci), .gen = c.gen, .aux = 0 }).pack();
    cqe.res = 0;
    cqe.flags = linux.IORING_CQE_F_NOTIF;
    w.dispatch(cqe);
    const first = w.trace.recorder.records();
    try std.testing.expectEqual(@as(usize, 13), first.len);
    try std.testing.expectEqual(@as(?u32, 32), first[10].event.partial_prefix_bytes);
    try std.testing.expectEqual(evidence.Kind.buffer_unpinned, first[11].event.kind);
    try std.testing.expectEqual(evidence.Ownership.partial_prefix, first[11].event.ownership.?);
    try std.testing.expectEqual(@as(?u32, 32), first[11].event.partial_prefix_bytes);
    try std.testing.expectEqual(@as(?u8, 1), first[11].event.pin_count);
    try std.testing.expectEqual(@as(?u8, 2), first[11].event.zc_pin);
    try std.testing.expectEqual(@as(u32, 63), w.br.available());

    cqe.user_data = (UD{ .op = .tcp_send, .idx = @intCast(ci), .gen = c.gen, .aux = 1 }).pack();
    w.dispatch(cqe);
    const last = w.trace.recorder.records();
    try std.testing.expectEqual(@as(usize, 17), last.len);
    try std.testing.expectEqual(@as(?u32, 16), last[14].event.partial_prefix_bytes);
    try std.testing.expectEqual(evidence.Kind.buffer_unpinned, last[15].event.kind);
    try std.testing.expectEqual(evidence.Ownership.ring, last[15].event.ownership.?);
    try std.testing.expectEqual(@as(?u16, 4), last[15].event.buffer_id);
    try std.testing.expectEqual(@as(?u32, 16), last[15].event.partial_prefix_bytes);
    try std.testing.expectEqual(@as(?u8, 0), last[15].event.pin_count);
    try std.testing.expectEqual(@as(u32, 64), w.br.available());
    try std.testing.expect(w.trace.recorder.summary().loss_free);
}

test "dispatch preserves ownership when a partial pin and a later held chain release in either order" {
    if (@import("builtin").target.os.tag != .linux or !evidence_enabled) return error.SkipZigTest;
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
        c.* = .{ .gen = 34, .lid = 0, .state = .active };
        try submitStandIn(&w, c, .{ .op = .tcp_send, .idx = @intCast(ci), .gen = 34, .aux = 0 });
        w.br.take(4, 0, 128);
        c.dirs[0] = .{ .head = 4, .tail = 4, .queued = 128, .flags = .{ .send_busy = true } };
        var storage: [24]evidence.Record = undefined;
        w.trace.recorder = evidence.Recorder.init(0, &storage);

        var cqe = std.mem.zeroes(linux.io_uring_cqe);
        cqe.user_data = (UD{ .op = .tcp_send, .idx = @intCast(ci), .gen = c.gen, .aux = 0 }).pack();
        cqe.res = 32;
        cqe.flags = linux.IORING_CQE_F_MORE;
        w.dispatch(cqe);
        try submitStandIn(&w, c, .{ .op = .tcp_send, .idx = @intCast(ci), .gen = c.gen, .aux = 1 });
        c.dirs[0].flags.send_busy = true;
        cqe.user_data = (UD{ .op = .tcp_send, .idx = @intCast(ci), .gen = c.gen, .aux = 1 }).pack();
        cqe.res = 96;
        w.dispatch(cqe);
        const held = w.trace.recorder.records();
        try std.testing.expectEqual(@as(usize, 6), held.len);
        try std.testing.expectEqual(evidence.Ownership.zc_held, held[5].event.ownership.?);
        try std.testing.expectEqual(@as(?u32, 32), held[5].event.partial_prefix_bytes);

        cqe.user_data = (UD{ .op = .tcp_send, .idx = @intCast(ci), .gen = c.gen, .aux = order[0] }).pack();
        cqe.res = 0;
        cqe.flags = linux.IORING_CQE_F_NOTIF;
        w.dispatch(cqe);
        const retained = w.trace.recorder.records()[8].event;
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
        try std.testing.expectEqual(@as(usize, 15), released.len);
        try std.testing.expectEqual(evidence.Ownership.ring, released[if (order[0] == 0) 12 else 13].event.ownership.?);
        try std.testing.expectEqual(@as(u32, 64), w.br.available());
        try std.testing.expectEqual(@as(?u8, 0), released[14].event.zc_pending);
        try std.testing.expect(w.trace.recorder.summary().loss_free);
    }
}

test "stale notification completion is classified without dereferencing the freed connection" {
    if (@import("builtin").target.os.tag != .linux or !evidence_enabled) return error.SkipZigTest;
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

    var cqe = std.mem.zeroes(linux.io_uring_cqe);
    cqe.user_data = (UD{ .op = .tcp_send, .idx = @intCast(ci), .gen = 0, .aux = 0 }).pack();
    cqe.flags = linux.IORING_CQE_F_NOTIF;
    w.dispatch(cqe);

    const records = w.trace.recorder.records();
    try std.testing.expectEqual(@as(usize, 2), records.len);
    try std.testing.expectEqual(evidence.Kind.completion, records[0].event.kind);
    try std.testing.expectEqual(evidence.Kind.notification_completed, records[1].event.kind);
    try std.testing.expectEqual(@as(?u32, ci), records[1].event.connection);
    try std.testing.expectEqual(@as(?u16, 0), records[1].event.generation);
    try std.testing.expectEqual(@as(?u8, 0), records[1].event.slot);
    try std.testing.expectEqual(@as(u64, 1), stats.stale_free.get());
}

test "stale receive buffer cleanup retains the old generation and signed error result" {
    if (@import("builtin").target.os.tag != .linux or !evidence_enabled) return error.SkipZigTest;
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
        w.conns.at(ci).* = .{ .gen = 38, .state = .active };
        var storage: [3]evidence.Record = undefined;
        w.trace.recorder = evidence.Recorder.init(0, &storage);

        var cqe = std.mem.zeroes(linux.io_uring_cqe);
        cqe.user_data = (UD{ .op = .tcp_recv, .idx = @intCast(ci), .gen = 37, .dir = 1 }).pack();
        cqe.res = result;
        cqe.flags = linux.IORING_CQE_F_BUFFER;
        w.dispatch(cqe);

        const records = w.trace.recorder.records();
        try std.testing.expectEqual(@as(usize, 3), records.len);
        try std.testing.expectEqual(@as(?i32, result), records[0].event.result);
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
    if (@import("builtin").target.os.tag != .linux or !evidence_enabled) return error.SkipZigTest;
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
    w.conns.at(ci).* = .{ .gen = 38, .state = .active };
    var storage: [8]evidence.Record = undefined;
    w.trace.recorder = evidence.Recorder.init(0, &storage);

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
    if (@import("builtin").target.os.tag != .linux or !evidence_enabled) return error.SkipZigTest;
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
    c.* = .{ .gen = 39, .lid = 0, .state = .active };
    // The receive, and the two sends whose notifications slots 0 and 1 owe.
    try submitStandIn(&w, c, .{ .op = .tcp_recv, .idx = @intCast(ci), .dir = 1, .gen = 39 });
    try submitStandIn(&w, c, .{ .op = .tcp_send, .idx = @intCast(ci), .dir = 1, .gen = 39, .aux = 0 });
    try submitStandIn(&w, c, .{ .op = .tcp_send, .idx = @intCast(ci), .dir = 1, .gen = 39, .aux = 1 });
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
                // The receive's final completion still holds its reference
                // while it is handled: dispatch drops it after the handler
                // returns (#129), so the terminal arrival counts it.
                try std.testing.expectEqual(@as(?u16, 3), event.refs);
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
    if (@import("builtin").target.os.tag != .linux or !evidence_enabled) return error.SkipZigTest;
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
    c.* = .{ .gen = 41, .lid = 0, .state = .active, .fd_u = source };
    c.dirs[1].flags = .{ .recv_armed = true, .send_busy = true };
    try submitStandIn(&w, c, .{ .op = .tcp_recv, .idx = @intCast(ci), .dir = 1, .gen = 41 });
    try submitStandIn(&w, c, .{ .op = .tcp_send, .idx = @intCast(ci), .dir = 1, .gen = 41, .aux = 0xFFFF });
    var storage: [32]evidence.Record = undefined;
    w.trace.recorder = evidence.Recorder.init(0, &storage);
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
    if (@import("builtin").target.os.tag != .linux or !evidence_enabled) return error.SkipZigTest;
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
        c.* = .{ .gen = 4, .state = .closing };
        c.dirs[0].flags = .{ .paused = true, .recv_armed = true };
        // Closing: its receive is still armed, and a close is in flight.
        try submitStandIn(&w, c, .{ .op = .tcp_recv, .idx = @intCast(ci), .gen = 4 });
        try submitStandIn(&w, c, .{ .op = .tcp_close, .idx = @intCast(ci), .gen = 4 });
        var storage: [16]evidence.Record = undefined;
        w.trace.recorder = evidence.Recorder.init(0, &storage);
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
    if (@import("builtin").target.os.tag != .linux or !evidence_enabled) return error.SkipZigTest;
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
    c.* = .{ .gen = 33, .lid = 0, .state = .active };
    c.dirs[1].flags.recv_armed = true;
    try submitStandIn(&w, c, .{ .op = .tcp_recv, .idx = @intCast(ci), .dir = 1, .gen = 33 });
    c.dirs[1].flags.paused = true;
    var storage: [2]evidence.Record = undefined;
    w.trace.recorder = evidence.Recorder.init(0, &storage);

    var cqe = std.mem.zeroes(linux.io_uring_cqe);
    cqe.user_data = (UD{ .op = .tcp_recv, .idx = @intCast(ci), .dir = 1, .gen = c.gen }).pack();
    cqe.res = 0;
    w.dispatch(cqe);

    const records = w.trace.recorder.records();
    try std.testing.expectEqual(@as(usize, 2), records.len);
    try std.testing.expectEqual(evidence.Kind.receive_after_pause, records[1].event.kind);
    try std.testing.expectEqual(@as(?u32, ci), records[1].event.connection);
    try std.testing.expectEqual(@as(?u16, 33), records[1].event.generation);
    try std.testing.expectEqual(@as(?u1, 1), records[1].event.direction);
    try std.testing.expectEqual(@as(?i32, 0), records[1].event.result);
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
    if (@import("builtin").target.os.tag != .linux) return error.SkipZigTest;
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

test "accept shortage diagnostics do not infer which ENFILE resource ran out" {
    try std.testing.expectEqualStrings("descriptors (EMFILE: the process is at RLIMIT_NOFILE)", Worker.shortage(.MFILE));
    // do_accept returns ENFILE for sock_alloc failure too, before allocating
    // the file: the errno alone does not establish that fs.file-max was hit.
    try std.testing.expectEqualStrings("files or socket memory (ENFILE: check fs.file-max and kernel memory)", Worker.shortage(.NFILE));
    try std.testing.expectEqualStrings("kernel memory (ENOMEM)", Worker.shortage(.NOMEM));
}

// #117. Accept out of descriptors refused no connection, and re-armed from its
// completion it fails again at once, a lap of the loop each time. The listener
// waits for the tick instead, one warning covers the episode, and the episode
// ends at the first tick that finds the tick's re-arm still standing. Nothing
// here is submitted: the queued entries are the re-arms.
test "accept out of descriptors waits for the tick and warns once an episode" {
    if (@import("builtin").target.os.tag != .linux) return error.SkipZigTest;
    var cfg = config.Config{ .arena = std.heap.ArenaAllocator.init(std.testing.allocator), .tick_ms = 10 };
    defer cfg.deinit();
    var stop = std.atomic.Value(bool).init(false);
    var shared = Shared{ .cfg = &cfg, .groups = &.{}, .backend_sa = &.{}, .backend_salen = &.{}, .connect_ts = &.{}, .stop = &stop, .stats = &.{} };
    var stats = metrics.Stats{};
    const lc = config.Listener{};
    var listeners = [_]Listener{.{ .cfg = &lc, .group = undefined, .armed = true }};
    var w = Worker{ .id = 0, .cpu = 0, .shared = &shared, .stats = &stats, .listeners = &listeners };
    w.ring = linux.IoUring.init(64, 0) catch return error.SkipZigTest;
    defer w.ring.deinit();
    const l = &w.listeners[0];
    const accept_out = linux.io_uring_cqe{ .user_data = (UD{ .op = .accept }).pack(), .res = -@as(i32, @backingInt(linux.E.MFILE)), .flags = 0 };
    const tick = linux.io_uring_cqe{ .user_data = (UD{ .op = .tick }).pack(), .res = -@as(i32, @backingInt(linux.E.TIME)), .flags = 0 };

    // Out: unarmed, and nothing re-armed until the tick.
    w.now = 1000;
    w.dispatch(accept_out);
    try std.testing.expect(!l.armed);
    try std.testing.expectEqual(@as(?u64, 1000), l.exhausted_since);
    try std.testing.expectEqual(@as(u32, 0), w.ring.sq_ready());
    // The tick re-arms accept, and itself; the re-armed accept fails again.
    w.now = 1010;
    w.dispatch(tick);
    try std.testing.expect(l.armed);
    try std.testing.expectEqual(@as(u32, 2), w.ring.sq_ready());
    w.dispatch(accept_out);
    try std.testing.expect(!l.armed);
    try std.testing.expectEqual(@as(u32, 2), w.ring.sq_ready());
    // Still the first episode: no second warning, which is what resetting
    // this would mean.
    try std.testing.expectEqual(@as(?u64, 1000), l.exhausted_since);
    // A re-arm that stands until the next tick ends the episode.
    w.now = 1020;
    w.dispatch(tick);
    try std.testing.expectEqual(@as(u32, 4), w.ring.sq_ready());
    w.now = 1030;
    w.dispatch(tick);
    try std.testing.expect(l.armed);
    try std.testing.expectEqual(@as(?u64, null), l.exhausted_since);
    try std.testing.expectEqual(@as(u32, 5), w.ring.sq_ready());
    // So the next shortage is a new episode, and warns again.
    w.now = 1040;
    w.dispatch(accept_out);
    try std.testing.expectEqual(@as(?u64, 1040), l.exhausted_since);
    try std.testing.expectEqual(@as(u32, 5), w.ring.sq_ready());
    // No connection was refused at any point.
    try std.testing.expectEqual(@as(u64, 0), stats.conns_rejected.get());
}

// Issue 77 NIC payoff contract §3 part 4 and §5: the slot-use mask in the
// sitting's own build (event recorder off, mask on), in both layouts. Every
// completion goes through `dispatch`, the path a real CQE takes.
fn dispatchSlotMaskSend(w: *Worker, ci: u32, dir: u1, slot: u16, res: i32, flags: u32) !void {
    const c = w.conns.at(ci);
    const send = UD{ .op = .tcp_send, .idx = @intCast(ci), .dir = dir, .gen = c.gen, .aux = slot };
    // A notification answers an earlier send, not a submission of its own.
    if (flags & linux.IORING_CQE_F_NOTIF == 0) try submitStandIn(w, c, send);
    c.dirs[dir].flags.send_busy = true;
    c.dirs[dir].send_aux = slot;
    var cqe = std.mem.zeroes(linux.io_uring_cqe);
    cqe.user_data = send.pack();
    cqe.res = res;
    cqe.flags = flags;
    w.dispatch(cqe);
}

// Both run their dispatches in every Linux build. A mask build checks the
// bits and a normal build that no mask exists; both check the bytes the
// zero-copy path counted, so neither passes without the dispatches. Neither
// skips, so test.yml's skip-rejecting worker step holds in both builds.
test "slot-use mask records each zero-copy slot whose data completion owes a notification" {
    if (@import("builtin").target.os.tag != .linux) return error.SkipZigTest;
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
    w.conns.at(ci).* = .{ .gen = 41, .lid = 0, .state = .active };

    const last: u16 = tcp.ZC_SLOTS - 1;
    if (metrics.SLOT_USED_MASK) try std.testing.expectEqual(@as(u64, 0), stats.zc_slot_used.get());
    // The layout's last slot, as SENDMSG_ZC or SEND_ZC would complete it.
    try dispatchSlotMaskSend(&w, ci, 1, last, 64, linux.IORING_CQE_F_MORE);
    if (metrics.SLOT_USED_MASK) try std.testing.expectEqual(@as(u64, 1) << @intCast(last), stats.zc_slot_used.get());
    // The other direction ORs into the same worker mask.
    try dispatchSlotMaskSend(&w, ci, 0, 0, 4096, linux.IORING_CQE_F_MORE);
    if (metrics.SLOT_USED_MASK) try std.testing.expectEqual((@as(u64, 1) << @intCast(last)) | 1, stats.zc_slot_used.get());
    // Every compiled slot used: exactly the layout's bits, none beyond.
    var slot: u16 = 0;
    while (slot < tcp.ZC_SLOTS) : (slot += 1) try dispatchSlotMaskSend(&w, ci, @intCast(slot & 1), slot, 1, linux.IORING_CQE_F_MORE);
    try std.testing.expectEqual(@as(u64, 64 + 4096) + tcp.ZC_SLOTS, stats.zc_bytes.get());
    if (metrics.SLOT_USED_MASK) {
        const layout: u64 = (@as(u64, 1) << tcp.ZC_SLOTS) - 1;
        try std.testing.expectEqual(layout, stats.zc_slot_used.get());
        // Only the eight-slot layout can show the added slots the
        // contract's E4 reads as `(mask & 0xf0) != 0`.
        try std.testing.expectEqual(tcp.ZC_SLOTS > 4, stats.zc_slot_used.get() & 0xf0 != 0);
    } else {
        // A normal build carries no mask: nothing above could set one.
        comptime std.debug.assert(@sizeOf(@FieldType(metrics.Stats, "zc_slot_used")) == 0);
    }
}

test "slot-use mask ignores copying sends, errors, empty and notification-free completions, and notifications" {
    if (@import("builtin").target.os.tag != .linux) return error.SkipZigTest;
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
    c.* = .{ .gen = 43, .lid = 0, .state = .active };
    const last: u16 = tcp.ZC_SLOTS - 1;

    // A copying send (no slot) moved bytes but used no slot.
    try dispatchSlotMaskSend(&w, ci, 0, 0xFFFF, 4096, 0);
    // A zero-copy completion without F_MORE owes no notification.
    try dispatchSlotMaskSend(&w, ci, 0, last, 4096, 0);
    // Zero bytes prove nothing, notification owed or not.
    try dispatchSlotMaskSend(&w, ci, 1, last, 0, linux.IORING_CQE_F_MORE);
    // An error that still owes its notification is not a send.
    try dispatchSlotMaskSend(&w, ci, 1, last, -@as(i32, @intCast(@backingInt(linux.E.CANCELED))), linux.IORING_CQE_F_MORE);
    try std.testing.expect(c.dirs[1].zc_pending & (@as(u8, 1) << @intCast(last)) != 0);
    // The notification itself releases the slot without marking it.
    try dispatchSlotMaskSend(&w, ci, 1, last, 0, linux.IORING_CQE_F_NOTIF);
    try std.testing.expectEqual(@as(u8, 0), c.dirs[1].zc_pending);
    // Of those, only the zero-copy completion without F_MORE counted bytes.
    try std.testing.expectEqual(@as(u64, 4096), stats.zc_bytes.get());
    if (metrics.SLOT_USED_MASK) try std.testing.expectEqual(@as(u64, 0), stats.zc_slot_used.get());
    // Sanity: the same harness does record a real use.
    try dispatchSlotMaskSend(&w, ci, 1, last, 64, linux.IORING_CQE_F_MORE);
    try std.testing.expectEqual(@as(u64, 4096 + 64), stats.zc_bytes.get());
    if (metrics.SLOT_USED_MASK) {
        try std.testing.expectEqual(@as(u64, 1) << @intCast(last), stats.zc_slot_used.get());
    } else {
        comptime std.debug.assert(@sizeOf(@FieldType(metrics.Stats, "zc_slot_used")) == 0);
    }
}

// ---------------------------------------------------------------------------
// #129: one submit step takes the reference, and dispatch drops it
// ---------------------------------------------------------------------------

/// A worker over a real ring and buffer arena, assembled field by field like
/// the fixtures above, with one listener whose backends nothing listens on.
/// The relay queues real entries on the ring and nothing submits them unless
/// the queue fills, so a test reads what the relay asked for off the ring and
/// forges the completions. `pair` stands in for a connection's two sockets.
const Fixture = struct {
    stats: metrics.Stats = .{},
    cfg: config.Config,
    stop: std.atomic.Value(bool) = .init(false),
    shared: Shared,
    lc: config.Listener,
    servers: [2]config.Server,
    server_state: [2]upstream.ServerState = .{ .{}, .{} },
    group: upstream.Group,
    backend_sa: [2]posix.sockaddr.storage = undefined,
    backend_salen: [2]linux.socklen_t = undefined,
    connect_ts: [1]linux.kernel_timespec = .{.{ .sec = 2, .nsec = 0 }},
    listeners: [1]Listener,
    buckets: [4]u32 = @splat(NIL),
    w: Worker,
    pair: [2]sys.fd_t = .{ -1, -1 },

    const Options = struct {
        proto: config.Proto = .tcp,
        /// IORING_SETUP_R_DISABLED for a ring that refuses (`ringRefuses`).
        ring_flags: u32 = 0,
        backends: u16 = 1,
    };

    fn init(fx: *Fixture, opts: Options) !void {
        const backends = [2]sys.Addr{
            sys.Addr.parse("127.0.0.1:9") catch unreachable,
            sys.Addr.parse("127.0.0.1:13") catch unreachable,
        };
        fx.* = .{
            .cfg = .{ .arena = std.heap.ArenaAllocator.init(std.testing.allocator), .tick_ms = 10 },
            .shared = undefined,
            .lc = .{ .proto = opts.proto, .idle_timeout_ms = 0 },
            .servers = .{ .{ .addr = backends[0], .gid = 0 }, .{ .addr = backends[1], .gid = 1 } },
            .group = undefined,
            .listeners = undefined,
            .w = undefined,
        };
        errdefer fx.cfg.deinit();
        fx.group = .{ .servers = fx.servers[0..opts.backends], .state = fx.server_state[0..opts.backends], .balance = .round_robin, .health = .{} };
        for (backends, 0..) |addr, i| fx.backend_salen[i] = addr.toSockaddr(&fx.backend_sa[i]);
        fx.shared = .{
            .cfg = &fx.cfg,
            .groups = (&fx.group)[0..1],
            .backend_sa = &fx.backend_sa,
            .backend_salen = &fx.backend_salen,
            .connect_ts = &fx.connect_ts,
            .stop = &fx.stop,
            .stats = &.{},
        };
        fx.listeners = .{.{ .cfg = &fx.lc, .group = &fx.group, .armed = true }};
        fx.w = .{
            .id = 0,
            .cpu = 0,
            .shared = &fx.shared,
            .stats = &fx.stats,
            .listeners = &fx.listeners,
            .buckets = &fx.buckets,
            .bucket_mask = fx.buckets.len - 1,
            .rng = pool.Rng.init(1),
        };
        try fx.listeners[0].sel.init(&fx.group);
        errdefer fx.listeners[0].sel.deinit();
        fx.w.ring = try linux.IoUring.init(16, opts.ring_flags);
        errdefer fx.w.ring.deinit();
        try fx.w.br.init(fx.w.ring.fd, 1, 64, 4096);
        errdefer fx.w.br.deinit();
        try fx.w.conns.init(2);
        errdefer fx.w.conns.deinit();
        try fx.w.sessions.init(2);
        errdefer fx.w.sessions.deinit();
        if (linux.errno(linux.socketpair(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0, &fx.pair)) != .SUCCESS)
            return error.Unexpected;
    }

    /// Fill the submission queue. On a ring set up with
    /// IORING_SETUP_R_DISABLED every submit fails until the ring is enabled,
    /// so `reserve` finds no room even after submitting: a ring that refuses.
    fn ringRefuses(fx: *Fixture) void {
        while (fx.w.ring.get_sqe()) |s| {
            s.prep_nop();
            s.user_data = (UD{ .op = .ignore }).pack();
        } else |_| {}
    }

    /// Enable the ring: the next reservation submits the fillers and finds room.
    fn ringAccepts(fx: *Fixture) !void {
        if (linux.errno(linux.io_uring_register(fx.w.ring.fd, .REGISTER_ENABLE_RINGS, null, 0)) != .SUCCESS)
            return error.Unexpected;
    }

    /// The worker's tick, as its timeout completes.
    fn tick(fx: *Fixture) void {
        fx.w.dispatch(posted(.{ .op = .tick }, negErrno(.TIME), 0));
    }

    fn deinit(fx: *Fixture) void {
        for (fx.pair) |fd| sys.closeFd(fd);
        fx.w.sessions.deinit();
        fx.w.conns.deinit();
        fx.w.br.deinit();
        fx.w.ring.deinit();
        fx.listeners[0].sel.deinit();
        fx.cfg.deinit();
    }
};

/// Take the reference a forged completion answers, through the step every
/// real submission takes, so no fixture writes `refs` itself (#129). The
/// entry is a NOP: were anything to submit the ring, it would complete
/// harmlessly.
fn submitStandIn(w: *Worker, obj: anytype, ud: UD) !void {
    var op: linux.io_uring_sqe = undefined;
    op.prep_nop();
    if (!w.submitFor(obj, ud, op)) return error.SubmissionQueueFull;
}

/// The entry `back` places behind the newest one queued on the ring: what the
/// relay asked the kernel for, read where the kernel would read it.
fn queued(w: *Worker, back: u32) *const linux.io_uring_sqe {
    return &w.ring.sq.sqes[(w.ring.sq.sqe_tail -% 1 -% back) & w.ring.sq.mask];
}

test "a submission names its object and holds a reference to it" {
    if (@import("builtin").target.os.tag != .linux) return error.SkipZigTest;
    var fx: Fixture = undefined;
    fx.init(.{}) catch return error.SkipZigTest;
    defer fx.deinit();
    const w = &fx.w;

    const ci = w.conns.alloc().?;
    const c = w.conns.at(ci);
    c.* = .{ .gen = 5, .state = .active };
    var recv: linux.io_uring_sqe = undefined;
    recv.prep_rw(.RECV, fx.pair[0], 0, 0, 0);
    const recv_ud = UD{ .op = .tcp_recv, .idx = @intCast(ci), .dir = 1, .gen = 5 };
    try std.testing.expect(w.submitFor(c, recv_ud, recv));
    try std.testing.expectEqual(@as(u16, 1), c.refs);
    try std.testing.expectEqual(recv_ud.pack(), queued(w, 0).user_data);
    try std.testing.expectEqual(linux.IORING_OP.RECV, queued(w, 0).opcode);
    try std.testing.expectEqual(fx.pair[0], queued(w, 0).fd);

    // A session is named the same way, by the same step.
    const si = w.sessions.alloc().?;
    const s = w.sessions.at(si);
    s.* = .{ .gen = 9, .state = .open };
    var close: linux.io_uring_sqe = undefined;
    close.prep_close(fx.pair[1]);
    const close_ud = UD{ .op = .udp_close, .idx = @intCast(si), .gen = 9 };
    try std.testing.expect(w.submitFor(s, close_ud, close));
    try std.testing.expectEqual(@as(u16, 1), s.refs);
    try std.testing.expectEqual(close_ud.pack(), queued(w, 0).user_data);
    try std.testing.expectEqual(linux.IORING_OP.CLOSE, queued(w, 0).opcode);
}

/// A completion as the kernel would post it.
fn posted(ud: UD, res: i32, flags: u32) linux.io_uring_cqe {
    return .{ .user_data = ud.pack(), .res = res, .flags = flags };
}

fn negErrno(e: linux.E) i32 {
    return -@as(i32, @intCast(@backingInt(e)));
}

/// Write a client datagram into buffer `bid` as multishot recvmsg lays it out
/// for the listener's template: the header, the client's address in the
/// space reserved for it, then the payload. Returns the completion's length.
fn datagram(w: *Worker, bid: u16, from: sys.Addr, payload: []const u8) u32 {
    const buf = w.br.data(bid);
    var sa: posix.sockaddr.storage = undefined;
    const namelen = from.toSockaddr(&sa);
    const hdr: *linux.io_uring_recvmsg_out = @ptrCast(@alignCast(buf.ptr));
    hdr.* = .{ .namelen = namelen, .controllen = 0, .payloadlen = @intCast(payload.len), .flags = 0 };
    const name_off = @sizeOf(linux.io_uring_recvmsg_out);
    @memcpy(buf[name_off..][0..namelen], std.mem.asBytes(&sa)[0..namelen]);
    const payload_off = name_off + @sizeOf(posix.sockaddr.in6);
    @memcpy(buf[payload_off..][0..payload.len], payload);
    return @intCast(payload_off + payload.len);
}

const F_MORE = linux.IORING_CQE_F_MORE;
const F_BUFFER = linux.IORING_CQE_F_BUFFER;

test "a connection is freed once every submission naming it has completed, and not before" {
    if (@import("builtin").target.os.tag != .linux) return error.SkipZigTest;
    var fx: Fixture = undefined;
    fx.init(.{}) catch return error.SkipZigTest;
    defer fx.deinit();
    const w = &fx.w;
    const ci = w.conns.alloc().?;
    const c = w.conns.at(ci);
    c.* = .{ .gen = 3, .state = .active, .fd_c = fx.pair[0], .fd_u = fx.pair[1] };

    tcp.armRecv(w, ci, 0);
    tcp.armRecv(w, ci, 1);
    const recv = [2]UD{
        .{ .op = .tcp_recv, .idx = @intCast(ci), .dir = 0, .gen = 3 },
        .{ .op = .tcp_recv, .idx = @intCast(ci), .dir = 1, .gen = 3 },
    };
    try std.testing.expectEqual(recv[0].pack(), queued(w, 1).user_data);
    try std.testing.expectEqual(recv[1].pack(), queued(w, 0).user_data);
    // A copying send of what the client has sent so far.
    w.br.take(1, 0, 64);
    c.dirs[0].head = 1;
    c.dirs[0].tail = 1;
    c.dirs[0].queued = 64;
    tcp.kick(w, ci, 0);
    const send = UD{ .op = .tcp_send, .idx = @intCast(ci), .dir = 0, .gen = 3, .aux = 0xFFFF };
    try std.testing.expectEqual(send.pack(), queued(w, 0).user_data);
    try std.testing.expectEqual(linux.IORING_OP.SEND, queued(w, 0).opcode);

    // Teardown cancels both receives and the send, and closes both sockets.
    tcp.beginClose(w, ci);
    const close = UD{ .op = .tcp_close, .idx = @intCast(ci), .gen = 3 };
    try std.testing.expectEqual(close.pack(), queued(w, 0).user_data);
    try std.testing.expectEqual(close.pack(), queued(w, 1).user_data);

    // A receive that still owes completions holds on, and so does each
    // final completion but the last.
    const before_last = [_]linux.io_uring_cqe{
        posted(recv[1], 64, F_MORE | F_BUFFER),
        posted(send, negErrno(.CANCELED), 0),
        posted(recv[0], negErrno(.CANCELED), 0),
        posted(close, 0, 0),
        posted(recv[1], negErrno(.CANCELED), 0),
    };
    for (before_last) |cqe| {
        w.dispatch(cqe);
        try std.testing.expectEqual(tcp.State.closing, c.state);
        try std.testing.expectEqual(@as(u32, 1), w.conns.live);
    }
    w.dispatch(posted(close, 0, 0));
    try std.testing.expectEqual(tcp.State.free, c.state);
    try std.testing.expectEqual(@as(u32, 0), w.conns.live);
    // The backlog, and the buffer the closing receive delivered, went back
    // to the ring.
    try std.testing.expectEqual(@as(u32, 64), w.br.available());
}

test "a zero-copy send holds its connection until its notification arrives" {
    if (@import("builtin").target.os.tag != .linux) return error.SkipZigTest;
    var fx: Fixture = undefined;
    fx.init(.{}) catch return error.SkipZigTest;
    defer fx.deinit();
    fx.lc.zerocopy_min = 1;
    const w = &fx.w;
    const ci = w.conns.alloc().?;
    const c = w.conns.at(ci);
    c.* = .{ .gen = 4, .state = .active, .fd_c = fx.pair[0], .fd_u = fx.pair[1] };
    w.br.take(0, 0, 128);
    c.dirs[0] = .{ .head = 0, .tail = 0, .queued = 128 };

    tcp.kick(w, ci, 0);
    const send = UD{ .op = .tcp_send, .idx = @intCast(ci), .dir = 0, .gen = 4, .aux = 0 };
    try std.testing.expectEqual(send.pack(), queued(w, 0).user_data);
    try std.testing.expectEqual(linux.IORING_OP.SEND_ZC, queued(w, 0).opcode);

    // Every byte is sent, but the pages stay the kernel's until the
    // notification, and so does the connection.
    w.dispatch(posted(send, 128, F_MORE));
    tcp.beginClose(w, ci);
    const close = UD{ .op = .tcp_close, .idx = @intCast(ci), .gen = 4 };
    w.dispatch(posted(close, 0, 0));
    w.dispatch(posted(close, 0, 0));
    try std.testing.expectEqual(tcp.State.closing, c.state);
    try std.testing.expectEqual(@as(u32, 63), w.br.available());

    w.dispatch(posted(send, 0, linux.IORING_CQE_F_NOTIF));
    try std.testing.expectEqual(tcp.State.free, c.state);
    try std.testing.expectEqual(@as(u32, 0), w.conns.live);
    try std.testing.expectEqual(@as(u32, 64), w.br.available());
}

test "a connect holds its connection until it completes" {
    if (@import("builtin").target.os.tag != .linux) return error.SkipZigTest;
    var fx: Fixture = undefined;
    fx.init(.{}) catch return error.SkipZigTest;
    defer fx.deinit();
    const w = &fx.w;

    // An accepted client: the worker connects upstream at once, with the
    // connect deadline linked behind it.
    tcp.onAccept(w, 0, fx.pair[0]);
    try std.testing.expectEqual(@as(u32, 1), w.conns.live);
    const c = w.conns.at(0);
    const connect = UD{ .op = .tcp_connect, .idx = 0, .gen = c.gen };
    try std.testing.expectEqual(connect.pack(), queued(w, 1).user_data);
    try std.testing.expect(queued(w, 1).flags & linux.IOSQE_IO_LINK != 0);
    try std.testing.expectEqual(linux.IORING_OP.LINK_TIMEOUT, queued(w, 0).opcode);

    // The only backend refuses, so there is nothing to retry: the
    // connection closes, and is freed when its close completes.
    w.dispatch(posted(connect, negErrno(.CONNREFUSED), 0));
    try std.testing.expectEqual(tcp.State.closing, c.state);
    try std.testing.expectEqual(@as(u32, 1), w.conns.live);
    const close = UD{ .op = .tcp_close, .idx = 0, .gen = c.gen };
    try std.testing.expectEqual(close.pack(), queued(w, 0).user_data);
    w.dispatch(posted(close, 0, 0));
    try std.testing.expectEqual(tcp.State.free, c.state);
    try std.testing.expectEqual(@as(u32, 0), w.conns.live);
}

test "a session is freed once every submission naming it has completed, and not before" {
    if (@import("builtin").target.os.tag != .linux) return error.SkipZigTest;
    var fx: Fixture = undefined;
    fx.init(.{ .proto = .udp }) catch return error.SkipZigTest;
    defer fx.deinit();
    const w = &fx.w;

    // A client's first datagram opens a session: its return receive and the
    // datagram's send both name it.
    const client = sys.Addr.parse("127.0.0.1:4000") catch unreachable;
    const n = datagram(w, 0, client, "ping");
    w.dispatch(posted(.{ .op = .udp_recv_listen }, @intCast(n), F_MORE | F_BUFFER));
    try std.testing.expectEqual(@as(u32, 1), w.sessions.live);
    const s = w.sessions.at(0);
    const recv = UD{ .op = .udp_recv_up, .idx = 0, .gen = s.gen };
    const send = UD{ .op = .udp_send_up, .idx = 0, .gen = s.gen, .aux = 0 };
    try std.testing.expectEqual(recv.pack(), queued(w, 1).user_data);
    try std.testing.expectEqual(send.pack(), queued(w, 0).user_data);
    // Its close is queued below and never submitted, so the test closes it.
    const upstream_fd = s.fd_up;
    defer sys.closeFd(upstream_fd);
    // The backend's reply goes back to the client, in a send that names the
    // session as well.
    w.dispatch(posted(recv, 4, F_MORE | F_BUFFER | (1 << linux.IORING_CQE_BUFFER_SHIFT)));
    const reply = UD{ .op = .udp_send_cli, .idx = 0, .gen = s.gen, .aux = 1 };
    try std.testing.expectEqual(reply.pack(), queued(w, 0).user_data);

    udp.closeSession(w, 0);
    const close = UD{ .op = .udp_close, .idx = 0, .gen = s.gen };
    try std.testing.expectEqual(close.pack(), queued(w, 0).user_data);
    for ([_]linux.io_uring_cqe{
        posted(send, 4, 0),
        posted(reply, 4, 0),
        posted(recv, negErrno(.CANCELED), 0),
    }) |cqe| {
        w.dispatch(cqe);
        try std.testing.expectEqual(udp.State.closing, s.state);
        try std.testing.expectEqual(@as(u32, 1), w.sessions.live);
    }
    w.dispatch(posted(close, 0, 0));
    try std.testing.expectEqual(udp.State.free, s.state);
    try std.testing.expectEqual(@as(u32, 0), w.sessions.live);
    try std.testing.expectEqual(@as(u32, 64), w.br.available());
}

/// The entries queued since the last submit, oldest first.
const Queued = struct {
    w: *Worker,
    at: u32,

    fn next(q: *Queued) ?*const linux.io_uring_sqe {
        if (q.at == q.w.ring.sq.sqe_tail) return null;
        defer q.at +%= 1;
        return &q.w.ring.sq.sqes[q.at & q.w.ring.sq.mask];
    }
};

fn queuedEntries(w: *Worker) Queued {
    return .{ .w = w, .at = w.ring.sq.sqe_head };
}

/// The entry queued since the last submit that carries `ud`, if any.
fn queuedFor(w: *Worker, ud: UD) ?*const linux.io_uring_sqe {
    var it = queuedEntries(w);
    while (it.next()) |s| if (s.user_data == ud.pack()) return s;
    return null;
}

test "a receive the ring refuses is armed at the next tick" {
    if (@import("builtin").target.os.tag != .linux) return error.SkipZigTest;
    var fx: Fixture = undefined;
    fx.init(.{ .ring_flags = linux.IORING_SETUP_R_DISABLED }) catch return error.SkipZigTest;
    defer fx.deinit();
    const w = &fx.w;
    const ci = w.conns.alloc().?;
    const c = w.conns.at(ci);
    c.* = .{ .gen = 6, .state = .active, .fd_c = fx.pair[0], .fd_u = fx.pair[1] };

    fx.ringRefuses();
    tcp.armRecv(w, ci, 0);
    try std.testing.expect(!c.dirs[0].flags.recv_armed);
    try std.testing.expectEqual(@as(u64, 1), fx.stats.sq_full.get());

    try fx.ringAccepts();
    fx.tick();
    try std.testing.expect(c.dirs[0].flags.recv_armed);
    try std.testing.expect(queuedFor(w, .{ .op = .tcp_recv, .idx = @intCast(ci), .dir = 0, .gen = 6 }) != null);
    try std.testing.expectEqual(tcp.State.active, c.state);
}

/// The cancel queued since the last submit that targets `target`, if any.
fn cancelQueuedFor(w: *Worker, target: UD) ?*const linux.io_uring_sqe {
    var it = queuedEntries(w);
    while (it.next()) |s| if (s.opcode == .ASYNC_CANCEL and s.addr == target.pack()) return s;
    return null;
}

test "a send the ring refuses is made at the next tick, and the connection stays open" {
    if (@import("builtin").target.os.tag != .linux) return error.SkipZigTest;
    var fx: Fixture = undefined;
    fx.init(.{ .ring_flags = linux.IORING_SETUP_R_DISABLED }) catch return error.SkipZigTest;
    defer fx.deinit();
    const w = &fx.w;
    const ci = w.conns.alloc().?;
    const c = w.conns.at(ci);
    c.* = .{ .gen = 7, .state = .active, .fd_c = fx.pair[0], .fd_u = fx.pair[1] };
    w.br.take(0, 0, 128);
    c.dirs[0] = .{ .head = 0, .tail = 0, .queued = 128 };

    fx.ringRefuses();
    tcp.kick(w, ci, 0);
    try std.testing.expectEqual(tcp.State.active, c.state);
    try std.testing.expect(!c.dirs[0].flags.send_busy);
    try std.testing.expectEqual(@as(u32, 128), c.dirs[0].queued);

    try fx.ringAccepts();
    fx.tick();
    try std.testing.expect(c.dirs[0].flags.send_busy);
    try std.testing.expect(queuedFor(w, .{ .op = .tcp_send, .idx = @intCast(ci), .dir = 0, .gen = 7, .aux = 0xFFFF }) != null);
}

test "a connect the ring refuses is made at the next tick, to the backend and on the socket it chose" {
    if (@import("builtin").target.os.tag != .linux) return error.SkipZigTest;
    var fx: Fixture = undefined;
    fx.init(.{ .ring_flags = linux.IORING_SETUP_R_DISABLED, .backends = 2 }) catch return error.SkipZigTest;
    defer fx.deinit();
    const w = &fx.w;

    fx.ringRefuses();
    tcp.onAccept(w, 0, fx.pair[0]);
    const c = w.conns.at(0);
    try std.testing.expectEqual(tcp.State.connecting, c.state);
    const backend = c.backend;
    const socket = c.fd_u;
    try std.testing.expect(socket >= 0);
    // Nothing queued names the socket, and nothing ever will: its connect is
    // never submitted, so the test closes it.
    defer sys.closeFd(socket);

    // Round robin would pick the other backend if asked again: the tick
    // makes the connect that was refused, it does not choose anew.
    try fx.ringAccepts();
    fx.tick();
    const connect = queuedFor(w, .{ .op = .tcp_connect, .idx = 0, .gen = c.gen }) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(socket, connect.fd);
    try std.testing.expectEqual(@intFromPtr(&fx.backend_sa[fx.servers[backend].gid]), connect.addr);
    try std.testing.expectEqual(backend, c.backend);
    try std.testing.expectEqual(socket, c.fd_u);
}

test "a pause whose cancel the ring refuses is cancelled at the next tick" {
    if (@import("builtin").target.os.tag != .linux) return error.SkipZigTest;
    var fx: Fixture = undefined;
    fx.init(.{ .ring_flags = linux.IORING_SETUP_R_DISABLED }) catch return error.SkipZigTest;
    defer fx.deinit();
    fx.lc.recv_high = 64;
    const w = &fx.w;
    const ci = w.conns.alloc().?;
    const c = w.conns.at(ci);
    c.* = .{ .gen = 9, .state = .active, .fd_c = fx.pair[0], .fd_u = fx.pair[1] };
    tcp.armRecv(w, ci, 0);
    const recv = UD{ .op = .tcp_recv, .idx = @intCast(ci), .dir = 0, .gen = 9 };

    // 64 bytes reach `recv_high`: the direction pauses, and the ring refuses
    // both the cancel that stops its receive and the send of the backlog.
    fx.ringRefuses();
    w.dispatch(posted(recv, 64, F_MORE | F_BUFFER));
    try std.testing.expect(c.dirs[0].flags.paused);
    try std.testing.expect(c.dirs[0].flags.recv_armed);
    try std.testing.expectEqual(tcp.State.active, c.state);

    try fx.ringAccepts();
    fx.tick();
    try std.testing.expect(cancelQueuedFor(w, recv) != null);
    try std.testing.expect(c.dirs[0].flags.send_busy);
}

// A synchronous close here could free a number that an entry still queued
// names, for another worker's accept to take (ADR-0006), and a dropped
// cancel left a receive armed on a socket nothing would close.
test "a teardown the ring refuses keeps its sockets until the next tick closes them" {
    if (@import("builtin").target.os.tag != .linux) return error.SkipZigTest;
    var fx: Fixture = undefined;
    fx.init(.{ .ring_flags = linux.IORING_SETUP_R_DISABLED }) catch return error.SkipZigTest;
    defer fx.deinit();
    const w = &fx.w;
    const ci = w.conns.alloc().?;
    const c = w.conns.at(ci);
    c.* = .{ .gen = 8, .state = .active, .fd_c = fx.pair[0], .fd_u = fx.pair[1] };
    tcp.armRecv(w, ci, 0);
    const recv = UD{ .op = .tcp_recv, .idx = @intCast(ci), .dir = 0, .gen = 8 };

    fx.ringRefuses();
    tcp.beginClose(w, ci);
    try std.testing.expectEqual(tcp.State.closing, c.state);
    try std.testing.expectEqual(fx.pair[0], c.fd_c);
    try std.testing.expectEqual(fx.pair[1], c.fd_u);

    try fx.ringAccepts();
    fx.tick();
    const close = UD{ .op = .tcp_close, .idx = @intCast(ci), .gen = 8 };
    try std.testing.expect(cancelQueuedFor(w, recv) != null);
    try std.testing.expect(queuedFor(w, close) != null);
    try std.testing.expectEqual(@as(sys.fd_t, -1), c.fd_c);
    try std.testing.expectEqual(@as(sys.fd_t, -1), c.fd_u);

    for ([_]linux.io_uring_cqe{ posted(recv, negErrno(.CANCELED), 0), posted(close, 0, 0) }) |cqe| {
        w.dispatch(cqe);
        try std.testing.expectEqual(tcp.State.closing, c.state);
    }
    w.dispatch(posted(close, 0, 0));
    try std.testing.expectEqual(tcp.State.free, c.state);
    try std.testing.expectEqual(@as(u32, 0), w.conns.live);
}

test "a connection whose closes the ring refused is not freed while it holds its sockets" {
    if (@import("builtin").target.os.tag != .linux) return error.SkipZigTest;
    var fx: Fixture = undefined;
    fx.init(.{ .ring_flags = linux.IORING_SETUP_R_DISABLED }) catch return error.SkipZigTest;
    defer fx.deinit();
    const w = &fx.w;
    const ci = w.conns.alloc().?;
    const c = w.conns.at(ci);
    c.* = .{ .gen = 10, .state = .active, .fd_c = fx.pair[0], .fd_u = fx.pair[1] };
    tcp.armRecv(w, ci, 0);
    const recv = UD{ .op = .tcp_recv, .idx = @intCast(ci), .dir = 0, .gen = 10 };

    fx.ringRefuses();
    tcp.beginClose(w, ci);
    // The receive ends of its own accord: its last reference goes, but the
    // sockets are still the connection's to close.
    w.dispatch(posted(recv, 0, 0));
    try std.testing.expectEqual(tcp.State.closing, c.state);
    try std.testing.expectEqual(@as(u32, 1), w.conns.live);
}

test "a session's return receive the ring refuses is armed at the next tick" {
    if (@import("builtin").target.os.tag != .linux) return error.SkipZigTest;
    var fx: Fixture = undefined;
    fx.init(.{ .proto = .udp, .ring_flags = linux.IORING_SETUP_R_DISABLED }) catch return error.SkipZigTest;
    defer fx.deinit();
    const w = &fx.w;

    // The first datagram opens a session on a ring that refuses: its return
    // receive waits for the tick, and the datagram is shed.
    fx.ringRefuses();
    const client = sys.Addr.parse("127.0.0.1:4000") catch unreachable;
    const n = datagram(w, 0, client, "ping");
    w.dispatch(posted(.{ .op = .udp_recv_listen }, @intCast(n), F_MORE | F_BUFFER));
    try std.testing.expectEqual(@as(u32, 1), w.sessions.live);
    const s = w.sessions.at(0);
    defer sys.closeFd(s.fd_up);
    try std.testing.expect(!s.recv_armed);
    try std.testing.expectEqual(@as(u64, 1), fx.stats.udp_dropped.get());
    try std.testing.expectEqual(@as(u32, 64), w.br.available());

    try fx.ringAccepts();
    fx.tick();
    try std.testing.expect(s.recv_armed);
    try std.testing.expect(queuedFor(w, .{ .op = .udp_recv_up, .idx = 0, .gen = s.gen }) != null);
}

test "a session teardown the ring refuses keeps its socket until the next tick closes it" {
    if (@import("builtin").target.os.tag != .linux) return error.SkipZigTest;
    var fx: Fixture = undefined;
    fx.init(.{ .proto = .udp, .ring_flags = linux.IORING_SETUP_R_DISABLED }) catch return error.SkipZigTest;
    defer fx.deinit();
    const w = &fx.w;
    const client = sys.Addr.parse("127.0.0.1:4000") catch unreachable;
    const n = datagram(w, 0, client, "ping");
    w.dispatch(posted(.{ .op = .udp_recv_listen }, @intCast(n), F_MORE | F_BUFFER));
    const s = w.sessions.at(0);
    const upstream_fd = s.fd_up;
    defer sys.closeFd(upstream_fd);
    const recv = UD{ .op = .udp_recv_up, .idx = 0, .gen = s.gen };
    const send = UD{ .op = .udp_send_up, .idx = 0, .gen = s.gen, .aux = 0 };

    fx.ringRefuses();
    udp.closeSession(w, 0);
    try std.testing.expectEqual(udp.State.closing, s.state);
    try std.testing.expectEqual(upstream_fd, s.fd_up);
    // The datagram's send completes: the session still holds its socket.
    w.dispatch(posted(send, 4, 0));
    try std.testing.expectEqual(@as(u32, 1), w.sessions.live);

    try fx.ringAccepts();
    fx.tick();
    const close = UD{ .op = .udp_close, .idx = 0, .gen = s.gen };
    try std.testing.expect(cancelQueuedFor(w, recv) != null);
    try std.testing.expect(queuedFor(w, close) != null);
    try std.testing.expectEqual(@as(sys.fd_t, -1), s.fd_up);
    w.dispatch(posted(recv, negErrno(.CANCELED), 0));
    try std.testing.expectEqual(udp.State.closing, s.state);
    w.dispatch(posted(close, 0, 0));
    try std.testing.expectEqual(udp.State.free, s.state);
    try std.testing.expectEqual(@as(u32, 0), w.sessions.live);
}

/// How many ticks are queued since the last submit.
fn queuedTicks(w: *Worker) u32 {
    var n: u32 = 0;
    var it = queuedEntries(w);
    while (it.next()) |s| {
        if (s.user_data == (UD{ .op = .tick }).pack()) n += 1;
    }
    return n;
}

// Every refused submission waits for the tick, so a refusal must not take the
// tick itself: until now the tick re-armed only from its own completion, and a
// refused re-arm stopped the worker's timer for good.
test "a tick the ring refuses is armed again before the worker waits, and only then" {
    if (@import("builtin").target.os.tag != .linux) return error.SkipZigTest;
    var fx: Fixture = undefined;
    fx.init(.{ .ring_flags = linux.IORING_SETUP_R_DISABLED }) catch return error.SkipZigTest;
    defer fx.deinit();
    const w = &fx.w;

    fx.ringRefuses();
    fx.tick();
    try fx.ringAccepts();
    w.armTickIfLost();
    try std.testing.expectEqual(@as(u32, 1), queuedTicks(w));
    // A tick that is armed is left alone.
    w.armTickIfLost();
    fx.tick();
    w.armTickIfLost();
    try std.testing.expectEqual(@as(u32, 2), queuedTicks(w));
}
