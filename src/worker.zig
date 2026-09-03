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

        self.ring = linux.IoUring.init_params(cfg.sq_entries, &params) catch |e| {
            // DEFER_TASKRUN/SINGLE_ISSUER need >= 6.0; retry without them.
            sys.warn("io_uring setup with modern flags failed ({s}), retrying", .{@errorName(e)});
            var basic = std.mem.zeroInit(linux.io_uring_params, .{
                .flags = linux.IORING_SETUP_CLAMP,
                .sq_thread_idle = cfg.sqpoll_idle_ms,
            });
            self.ring = try linux.IoUring.init_params(cfg.sq_entries, &basic);
            self.features = basic.features;
            self.ring_fallback = true;
            return;
        };
        self.features = params.features;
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

    pub fn cancelByUserData(self: *Worker, ud: u64) void {
        const s = self.sqe() orelse return;
        s.prep_cancel(ud, 0);
        s.user_data = (UD{ .op = .ignore }).pack();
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
        var cqes: [CQE_BATCH]linux.io_uring_cqe = undefined;

        for (self.listeners, 0..) |_, i| self.armListener(@intCast(i));
        self.armTick();
        self.armWake();

        var enter_errors: u32 = 0;
        while (true) {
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
                for (cqes[0..n]) |cqe| self.dispatch(cqe);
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

    fn dispatch(self: *Worker, cqe: linux.io_uring_cqe) void {
        const ud = UD.unpack(cqe.user_data);
        switch (ud.op) {
            .ignore => {},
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
