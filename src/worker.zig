//! worker.zig — one shared-nothing worker: one io_uring, one buffer pool, one
//! connection table, one CPU.
//!
//! Nothing on the data path is shared between workers except a handful of
//! backend counters. Listening sockets are duplicated per worker inside a
//! SO_REUSEPORT group, so the kernel does the fan-out and there is no shared
//! accept queue, no lock, and no cross-core cache line ping-pong.

const std = @import("std");
const sys = @import("sys.zig");
const kernel = @import("kernel.zig");
const config = @import("config.zig");
const pool = @import("pool.zig");
const bufring = @import("bufring.zig");
const rearm = @import("rearm.zig");
const upstream = @import("upstream.zig");
const metrics = @import("metrics.zig");
const tcp = @import("tcp.zig");
const send_pipeline = @import("send_pipeline.zig");
const udp = @import("udp.zig");
const pktinfo = @import("pktinfo.zig");
const port_search = @import("port_search.zig");
const reuse = @import("reuse.zig");
const recovery = @import("recovery.zig");
const evidence = @import("evidence.zig");
const evidence_linux = @import("evidence_linux.zig");
const budget = @import("budget.zig");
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
    /// What was on a UDP flow's upstream socket right before its first
    /// request (`udp.ask`).
    udp_before_ask,
    evidence_cancel,
    /// An ASYNC_CANCEL. Its completion ends only itself, never its target.
    cancel,
    /// A connect's IORING_OP_LINK_TIMEOUT. It names no object.
    deadline,
    /// A no-op whose completion is the lap that gives parked receives their
    /// next credit turn (`publishBuffers`). It names no object.
    turn,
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
/// A receive that ended because the provided-buffer ring was empty.
pub inline fn outOfBuffers(cqe: linux.io_uring_cqe) bool {
    return cqe.res == -@as(i32, @backingInt(linux.E.NOBUFS));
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
    /// Per listener, while the workers are being prepared on the main thread:
    /// the inherited descriptor a borrowed listener's workers take their own
    /// reference from, or -1 (inherit.zig). Empty when nothing is borrowed,
    /// and emptied once the workers have started: main has closed them.
    inherited: []const sys.fd_t = &.{},
    /// Per listener, for the whole run: whether it is borrowed. Empty when
    /// none is.
    borrowed: []const bool = &.{},
    /// The enforced cells' budgets and each worker's ledger (#182);
    /// inactive when no cell is enforced.
    budgets: budget.Budgets = .{},
    /// When a UDP source port may carry another flow (reuse.zig).
    ports: reuse.Rule = .{},
    /// The ports the kernel may choose for a UDP flow, read at the start:
    /// where a worker may guess one (`port_search.Neighbour`).
    automatic_ports: sys.AutomaticPorts = .{},
    /// Every worker's Recovery reservations for the cells that fund them
    /// (#173); empty when none does.
    recovery: recovery.Pools = .{},
    /// Started and serving workers, for the metrics (#167 G3, #178).
    worker_counts: metrics.WorkerCounts = .{},
};

// ---------------------------------------------------------------------------
// per-worker listener instance
// ---------------------------------------------------------------------------

pub const Listener = struct {
    cfg: *const config.Listener,
    group: *upstream.Group,
    sel: upstream.Selector = .{},
    fd: sys.fd_t = -1,
    /// Its accept (TCP) or recvmsg (UDP); rearm.zig says when it is due.
    arm: rearm.Arm = .{},
    /// The first listener also backs the worker's eventfd read. Unlike the
    /// owner-allocated Worker record, this mapping survives fatal retention.
    wake_buf: u64 = 0,
    /// The drain retired this arm while it was in flight, and the ring
    /// refused the cancel: the next lap asks again (`retryRefused`).
    cancel_owed: bool = false,
    /// UDP only: its receive is still in the ring, so nothing reads the
    /// socket yet though `arm` is in flight (`noteUntaken`).
    untaken: bool = false,
    sampled_drops: u32 = 0,
    /// TCP only: accept out of descriptors, files or kernel memory, from the
    /// failure until a tick finds the arm standing again. One warning per
    /// episode, however many ticks it lasts (#117).
    episode: rearm.Episode = .{},
    /// Template read by the kernel for multishot recvmsg (UDP only).
    msg: linux.msghdr = undefined,
    iov_dummy: posix.iovec = undefined,
    /// Cached bind address, sent in PROXY protocol as the destination.
    local: sys.Addr = .{},
    /// True when the client address must be resolved for every connection.
    needs_peer: bool = false,
    /// How a UDP listener learns where each datagram was sent: asked of the
    /// kernel when the socket was made (`prepare`), and here what its receive
    /// reserves room for and its replies name (pktinfo.zig).
    reach: pktinfo.Reach = .bound,
    /// This worker has said that the kernel reported no destination for one
    /// of this listener's datagrams. Once is enough: whatever causes it holds
    /// for every datagram, and each is counted.
    said_unreported: bool = false,
    /// The socket is borrowed (inherit.zig): `fd` is this worker's reference
    /// to a socket its holder keeps listening. Withdrawal closes the
    /// reference and never shuts the socket down.
    borrowed: bool = false,

    /// The template of a UDP listener's multishot recvmsg, which says how
    /// much of every buffer the kernel keeps for the client's address and for
    /// control data. `udp.forward` reads a buffer by the same two sizes.
    pub fn initReceive(l: *Listener) void {
        l.reach = .of(l.cfg.proto, l.cfg.addr);
        l.iov_dummy = .{ .base = @ptrCast(&l.iov_dummy), .len = 0 };
        l.msg = .{
            .name = null,
            .namelen = @sizeOf(posix.sockaddr.in6),
            .iov = @ptrCast(&l.iov_dummy),
            .iovlen = 0,
            .control = null,
            .controllen = l.reach.controlRoom(),
            .flags = 0,
        };
    }
};

pub const SendCtx = send_pipeline.SendCtx;

// ---------------------------------------------------------------------------
// worker
// ---------------------------------------------------------------------------

pub const Worker = struct {
    id: u32,
    cpu: u32,
    shared: *Shared,
    stats: *metrics.Stats,
    trace: if (evidence_enabled) evidence_linux.Trace else void = if (evidence_enabled) .{} else {},

    /// Its `fd` stays -1 until `init` sets the ring up, which is how `deinit`
    /// tells a ring that was never made.
    ring: linux.IoUring = .{ .sq = undefined, .cq = undefined, .flags = 0, .features = 0 },
    /// The modern-flags setup was rejected and the ring runs the basic
    /// fallback. Opt-in knobs refuse this configuration outright: the
    /// feature bits alone cannot distinguish it (a 6.10+ kernel still
    /// reports them for a basic ring), and a knob measured only against
    /// the modern setup must not silently run on the other one.
    ring_fallback: bool = false,
    br: bufring.BufRing = .{},

    conns: pool.Pool(tcp.Conn) = .{},
    sessions: pool.Pool(udp.Session) = .{},
    sends: send_pipeline.PerWorker = .{},

    conn_wheel: pool.Wheel(tcp.Conn) = .{},
    sess_wheel: pool.Wheel(udp.Session) = .{},

    /// UDP flow table: client address, and on a wildcard listener the address
    /// it sent to -> session index.
    buckets: []u32 = &.{},
    bucket_mask: u32 = 0,
    /// One mapping for the flow table and, behind it, `reply_msgs`.
    buckets_mem: []align(sys.page_size) u8 = &.{},
    /// One header and iovec beside every submission entry, for the replies
    /// that name their source (`replyMsg`). Empty unless a UDP listener is
    /// bound to the wildcard.
    reply_msgs: []udp.ReplyMsg = &.{},

    listeners: []Listener = &.{},
    listeners_mem: []align(sys.page_size) u8 = &.{},
    /// The row of listening sockets `prepare` binds on the main thread, which
    /// serves only to hand them over: before anything that can fail, `init`
    /// moves each socket into its `Listener.fd` and leaves -1 here, so from
    /// then on a socket's one home is its `Listener`. Anything still set
    /// belongs to a worker whose thread never started, and the owner's
    /// `closePrepared` closes it.
    listener_fds: []sys.fd_t = &.{},

    rng: pool.Rng = undefined,
    now: u64 = 0,
    /// The owner's, for the worker's whole life: `prepare` makes it on the
    /// main thread, `stopAndJoin` posts to it, and `Workers.finish` closes it
    /// once the worker is joined.
    wake_fd: sys.fd_t = -1,
    tick_ts: linux.kernel_timespec = .{ .sec = 0, .nsec = 0 },
    /// The tick's timeout is queued or in flight. Idle timers and an accept
    /// short of descriptors wait for the tick, so a refused tick is asked for
    /// again before every wait (`armTickIfLost`).
    tick_armed: bool = false,
    /// A tick has come since the last judgement was begun (`judge`).
    expiry_due: bool = false,
    /// When the judgement that has begun is made at the latest. 0: none has.
    judge_by: u64 = 0,
    /// The time it judges by: when its deadline was met.
    judged_at: u64 = 0,
    /// This lap's completions so far, a tick's aside (`dispatchReady`).
    came: usize = 0,
    /// Enters that have failed one after the other, for whatever reason.
    failed_enters: u32 = 0,
    /// Entries were in the ring at the last look (`noteUntaken`).
    enter_short: bool = false,
    /// The eventfd read must not be silently lost to a full SQ either.
    wake_armed: bool = false,
    /// The drain's cancel of the wake read was refused; the next lap asks again.
    wake_cancel_owed: bool = false,
    /// Cancels, connect deadlines and credit-turn no-ops submitted whose
    /// completions have not arrived. None is an object reference, but the
    /// worker is not quiescent until all have posted (`settle`).
    control_inflight: u32 = 0,
    /// At most one credit continuation is outstanding, counted above.
    turn_armed: bool = false,
    /// Everything else has settled and the tick, the drain's progress source,
    /// is being retired: it is never armed again (`settle`).
    tick_retiring: bool = false,
    /// When a drain that has not settled gives up (`settle`). It runs from
    /// the forced close. Before that (`cut_off`) it counts only for a ring
    /// that no enter works on.
    abandon_at: u64 = 0,
    /// The drain deadline has been judged, and what was left closed.
    cut_off: bool = false,

    /// Receives parked for want of a buffer: TCP directions, UDP sessions and
    /// UDP listeners alike, named by `ArmPlace`.
    parked: rearm.Parked = .{},
    /// `napi_tracking static`: the NAPI ids this worker has registered with
    /// its ring, deduped so each accept costs one array scan and no syscall
    /// once the box's queues are known. 32 slots outlasts any NIC the fleet
    /// has seen (virtio-net: 1–2 RX queues); a full array logs once and
    /// stops adding rather than churning.
    napi_static: bool = false,
    napi_ids: [32]u32 = undefined,
    napi_ids_n: u8 = 0,
    napi_ids_warned: bool = false,
    /// The ring refused a submission some connection, session, listener or the
    /// drain still needs. Each lap asks again (`retryRefused`), and no lap
    /// waits long while this is set (`mayWait`).
    retry_due: bool = false,
    has_tcp: bool = false,
    has_udp: bool = false,
    /// What searches for a source port have cost this worker, IPv4's and
    /// IPv6's apart: whether a new UDP flow may ask for one (port_search.zig).
    port_searches: [2]port_search.Searches = @splat(.{}),
    /// The port each family's next new UDP flow tries by itself first.
    port_neighbours: [2]port_search.Neighbour = @splat(.{}),
    /// The source ports of ended UDP flows that still rest. None is a
    /// session: neither a drain nor `settle` waits for one.
    ports: reuse.Ports = .{},
    /// The same for TCP connects, whose search the ring makes.
    connect_searches: port_search.Connects = .{},
    /// What this worker holds for UDP binding replacements (recovery.zig).
    recovery: recovery.State = .{},
    sample_listener: usize = 0,
    sample_session: u32 = 0,
    draining: bool = false,
    drain_deadline: u64 = 0,
    /// The drain has said its listeners are withdrawn (`noteWithdrawn`).
    withdrawn: bool = false,
    /// Published by the worker thread once `init` has settled: 1 when it
    /// succeeded, 2 when it failed, and then only once `deinit` has run, so
    /// the worker's listening sockets are already closed.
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

        const inherited = self.shared.inherited;
        for (cfg.listeners, 0..) |*lc, i| {
            // A borrowed listener: this worker's own reference to the
            // holder's socket. Nothing is bound and no option is set.
            if (i < inherited.len and inherited[i] >= 0) {
                const rc = linux.fcntl(inherited[i], linux.F.DUPFD_CLOEXEC, 0);
                if (linux.errno(rc) != .SUCCESS) return sys.fail("fcntl(F_DUPFD_CLOEXEC) of an inherited listener", rc);
                fds[i] = @intCast(rc);
                continue;
            }
            fds[i] = try sys.makeListener(lc.addr, .{
                .name = if (lc.proto == .tcp) "listen tcp" else "listen udp",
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

    /// Undo `prepare` for a worker whose thread never started: close its
    /// eventfd and the sockets in its row. Safe to call twice.
    pub fn closePrepared(self: *Worker) void {
        if (self.wake_fd >= 0) {
            sys.closeFd(self.wake_fd);
            self.wake_fd = -1;
        }
        self.closeRow();
    }

    /// Close every socket still in the row, leaving -1 behind.
    fn closeRow(self: *Worker) void {
        for (self.listener_fds) |*fd| {
            if (fd.* >= 0) sys.closeFd(fd.*);
            fd.* = -1;
        }
    }

    /// Called on the worker's own thread. IORING_SETUP_SINGLE_ISSUER binds the
    /// ring to the task that created it, and DEFER_TASKRUN requires the waiter
    /// to be that same task — so the ring, and every allocation it will touch,
    /// is set up here rather than by the parent. On error, what `init` made
    /// stays with the worker, for `deinit` to release on this same thread.
    pub fn init(self: *Worker) !void {
        const cfg = self.shared.cfg;
        // Recorded, not just attempted. `reuseport_steer` needs worker i to be
        // on CPU i, and `affinity on` is a request rather than a guarantee —
        // see `sys.pinToCpu`. `Workers` reads this after the readiness barrier and
        // refuses to attach a steering program if any worker did not land.
        if (cfg.affinity) self.pinned.store(@intFromBool(sys.pinToCpu(self.cpu)), .release);
        // Before anything else can fail: from here on, `deinit` finds every
        // socket in its `Listener`.
        try self.takeListeners();
        // Pre-fault evidence on the assigned CPU, just like the receive arena.
        // `workerMain` (workers.zig) exports it even when a later step fails;
        // a failure in `takeListeners`, before it, leaves no artifact.
        if (comptime evidence_enabled) {
            self.trace = try evidence_linux.Trace.init(self.shared.evidence_dir.?, self.id, evidence_capacity);
            self.trace.recorder.run_id = self.shared.run_id;
        }

        for (cfg.listeners) |*l| {
            if (l.proto == .tcp) self.has_tcp = true else self.has_udp = true;
        }

        try self.initRing();
        // `kernel.check` decided every knob below before any worker started,
        // on a probe ring with this ring's flags, so nothing here asks the
        // kernel whether it can. The basic-ring fallback is not such a ring,
        // and recv_bundle was measured only against the other one.
        if (cfg.recv_bundle and self.ring_fallback) {
            sys.err("worker {d}: recv_bundle refused on the basic-ring fallback: measured only against SINGLE_ISSUER|DEFER_TASKRUN", .{self.id});
            return error.Sys;
        }
        if (cfg.recv_bundle and self.id == 0)
            sys.info("recv bundles: multishot receives may span multiple buffers per completion", .{});
        if (kernel.Needs.of(cfg).napi) |napi| {
            // The registration the probe ring took, through the same function.
            // Refused here even so, it fails this worker's start, as any failed
            // syscall in `init` does: no worker runs without the knob.
            const rc = kernel.registerNapi(self.ring.fd, napi);
            if (linux.errno(rc) != .SUCCESS) return sys.fail("io_uring_register(NAPI)", rc);
            self.napi_static = napi.tracking == .static;
            if (self.id == 0) sys.info("napi busy poll: {d} us per ring, prefer_busy_poll={s}, tracking={s}", .{
                napi.busy_poll_us,
                if (napi.prefer) "on" else "off",
                @tagName(napi.tracking),
            });
        }

        try self.br.init(self.ring.fd, 1, @intCast(cfg.buffers), cfg.buffer_size);

        const per_worker = perWorkerCap(cfg);
        if (self.has_tcp) {
            try self.conns.init(per_worker);
            try self.conn_wheel.init(1024, cfg.tick_ms, sys.nowMs());
            try self.sends.init(cfg.buffers);
        }
        if (self.has_udp) {
            try self.sessions.init(per_worker);
            self.stats.udp_sessions_allocatable.set(per_worker);
            try self.ports.init(&self.shared.ports);
            try self.sess_wheel.init(1024, cfg.tick_ms, sys.nowMs());
            // Planned; main acquires them before activation.
            self.recovery.pools = self.shared.recovery.ofWorker(self.id);
            const nbuckets = std.math.ceilPowerOfTwo(u32, per_worker * 2) catch 4096;
            // A power of two of u32s ends on the alignment `ReplyMsg` needs.
            const bucket_bytes = std.mem.alignForward(usize, @as(usize, nbuckets) * @sizeOf(u32), @alignOf(udp.ReplyMsg));
            var named_replies: usize = 0;
            for (self.listeners) |*l| {
                if (l.reach != .bound) named_replies = self.ring.sq.sqes.len;
            }
            self.buckets_mem = try sys.mapAnon(bucket_bytes + named_replies * @sizeOf(udp.ReplyMsg));
            const bp: [*]u32 = @ptrCast(@alignCast(self.buckets_mem.ptr));
            self.buckets = bp[0..nbuckets];
            @memset(self.buckets, NIL);
            self.bucket_mask = nbuckets - 1;
            const rp: [*]udp.ReplyMsg = @ptrCast(@alignCast(self.buckets_mem.ptr + bucket_bytes));
            self.reply_msgs = rp[0..named_replies];
        }

        for (self.listeners) |*l| try l.sel.init(l.group);

        self.rng = pool.Rng.init(@as(u64, self.id) *% 0x9E3779B97F4A7C15 ^ sys.nowMs());
        self.now = sys.nowMs();
    }

    /// The handover, which `init` makes once pinned and before anything that
    /// can fail: each socket `prepare` bound moves out of the owner's row into
    /// its `Listener`, and drain or `deinit` closes it there. Once the
    /// `Listener` array exists nothing here can fail; if it cannot be made,
    /// the sockets are closed in the row instead.
    fn takeListeners(self: *Worker) !void {
        const cfg = self.shared.cfg;
        errdefer self.closeRow();
        // The descriptors come from `prepare`, on another thread, so the
        // contract is worth enforcing rather than assuming: ReleaseFast drops
        // bounds checks, and an unprepared worker would otherwise read past
        // an empty slice instead of failing.
        if (self.listener_fds.len != cfg.listeners.len) return error.ListenersNotPrepared;

        self.listeners_mem = try sys.mapAnon(cfg.listeners.len * @sizeOf(Listener));
        const lp: [*]Listener = @ptrCast(@alignCast(self.listeners_mem.ptr));
        self.listeners = lp[0..cfg.listeners.len];

        // `mapAnon` returns zeroed pages, and a zeroed Listener has fd 0 — a
        // real descriptor, not the -1 the field defaults to. Each entry gets
        // its defaults and its socket together, so `deinit` never closes
        // stdin.
        for (cfg.listeners, 0..) |*lc, i| {
            const l = &self.listeners[i];
            const borrowed = i < self.shared.borrowed.len and self.shared.borrowed[i];
            l.* = .{ .cfg = lc, .group = &self.shared.groups[i], .fd = self.listener_fds[i], .borrowed = borrowed };
            self.listener_fds[i] = -1;
            l.local = sys.localAddr(l.fd) catch lc.addr;
            l.needs_peer = lc.proxy_protocol != .none or lc.balance == .hash;
            l.initReceive();
        }
    }

    fn initRing(self: *Worker) !void {
        const cfg = self.shared.cfg;
        // The flags `kernel.check` set its probe ring up with.
        var params = std.mem.zeroInit(linux.io_uring_params, .{
            .flags = kernel.ring_flags | linux.IORING_SETUP_CQSIZE,
            // A CQ twice the SQ absorbs multishot bursts without overflow.
            .cq_entries = @as(u32, cfg.sq_entries) * 2,
        });

        self.ring = self.setupRing(cfg.sq_entries, &params) catch |e| {
            // Unreachable on a kernel that passed kernel.check at startup
            // (DEFER_TASKRUN is Linux 6.1; ADR-0027). Removing it is #100:
            // ADR-0025's evidence layout reserves this second setup attempt.
            sys.warn("io_uring setup with modern flags failed ({s}), retrying", .{@errorName(e)});
            var basic = std.mem.zeroInit(linux.io_uring_params, .{
                .flags = linux.IORING_SETUP_CLAMP,
            });
            self.ring = try self.setupRing(cfg.sq_entries, &basic);
            self.ring_fallback = true;
            return;
        };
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

    /// Full cleanup is safe only after initialization failed or run drained.
    /// A ring failure does not establish that in-flight I/O has stopped, and
    /// neither does a drain that gave up waiting (`unsettled`): both retain.
    pub const RunEnd = enum { drained, ring_unusable, unsettled };

    /// How long a drain may run past `drain_timeout` before it stops waiting
    /// for final completions and fails instead (#189, #155).
    pub const retire_grace_ms: u64 = 2_000;

    /// How long a judgement may wait for a lap that brings nothing (`judge`).
    /// A drain's may come behind another: together at most a fifth of the room
    /// `stop_timeout` has past `drain_timeout` (`plan.stop_room_ms`).
    pub const judge_within_ms: u64 = 50;

    /// More enters than this that fail one after the other are no accident:
    /// the ring is given up, or a drain that waits for one (`settle`).
    const most_failed_enters = 64;

    /// Withdraw listeners after `run` requested process stop on an unusable
    /// ring, or after a drain that never settled (`RunEnd.unsettled`). Do not unregister, close the ring, or release any worker backing:
    /// ordinary sends/receives can still access payload virtual addresses;
    /// registering the provided-buffer ring does not pin the payload arena.
    /// Ring close alone is not quiescence, nor can zero-copy notifications be
    /// synchronously cancelled as a shortcut. Retain everything until process
    /// exit; no callbacks or further ring operations run on this worker.
    ///
    /// An owned listener is shut down, which takes it out of service whatever
    /// still references it. A borrowed one is not: shutdown(2) would disable
    /// the holder's socket, and its successor's, too. Only this worker's
    /// descriptor is closed, or kept until the process exits if an entry the
    /// ring never took names it (`closeListeners`). The accept this ring
    /// armed on the socket cannot be cancelled through an unusable ring, so it keeps a reference until
    /// the process exits, and is said so; the run's endpoint claim, held
    /// until then too, keeps a successor from starting before it has gone.
    pub fn retainAfterRingFailure(self: *Worker) void {
        for (self.listeners) |*l| {
            // A drain may have closed the descriptor already and still owe
            // the accept's cancel: that reference is said too.
            if (l.borrowed and (l.fd >= 0 or l.arm.inFlight())) {
                var ab: [64]u8 = undefined;
                sys.err("worker {d}: borrowed listener tcp {s} not shut down: its holder keeps it listening. What this worker and the accept its unusable ring armed still hold of it is released only when this process exits, before which no successor can claim the port", .{
                    self.id, l.local.str(&ab),
                });
            }
            if (l.fd >= 0 and !l.borrowed) _ = linux.shutdown(l.fd, SHUT_RDWR);
        }
        self.closeListeners();
    }

    /// Release what `init` made, on this worker's own thread: all of it once
    /// `run` returned `.drained`, or whatever `init` made before it failed,
    /// skipping what was never made. Never call after `.ring_unusable` or
    /// `.unsettled`.
    /// `workerMain` exports the evidence trace itself.
    /// The eventfd is not released here: `prepare` made it for the owner.
    ///
    /// The buffer ring is unregistered while its ring is still open, by this
    /// thread: a SINGLE_ISSUER ring refuses `io_uring_register` from any other
    /// task (ADR-0003, Issue 118). Closing the ring then releases whatever
    /// else the worker registered on it, NAPI included.
    pub fn deinit(self: *Worker) void {
        // The drain returned these already, unless the worker never served.
        recovery.close(self);
        // Drain has closed these already, unless `init` failed.
        for (self.listeners) |*l| {
            if (l.fd >= 0) sys.closeFd(l.fd);
            l.fd = -1;
            l.sel.deinit();
        }
        if (self.listeners_mem.len > 0) sys.unmap(self.listeners_mem);
        self.listeners = &.{};
        self.listeners_mem = &.{};
        if (self.buckets_mem.len > 0) sys.unmap(self.buckets_mem);
        self.buckets = &.{};
        self.reply_msgs = &.{};
        self.buckets_mem = &.{};
        self.conns.deinit();
        self.sessions.deinit();
        self.ports.deinit();
        self.sends.deinit();
        self.conn_wheel.deinit();
        self.sess_wheel.deinit();
        self.br.deinit();
        if (self.ring.fd >= 0) self.ring.deinit();
    }

    /// Slots each worker maps per transport it serves: `max_conns` split
    /// evenly, at least 16. The run plan reports the same figure.
    pub fn perWorkerCap(cfg: *const config.Config) u32 {
        const n = if (cfg.workers == 0) sys.cpuCount() else cfg.workers;
        return @max(16, @divCeil(cfg.max_conns, n));
    }

    // -----------------------------------------------------------------------
    // submission
    // -----------------------------------------------------------------------

    /// Establish capacity without handing out uninitialized SQEs. The
    /// worker is the sole issuer; until the next dispatch or reservation,
    /// nothing can consume this room. A synchronous transaction can then
    /// use the normal submission owners, within its checked entry budget.
    /// Leaves the entries Recovery's reservations keep (recovery.zig), which
    /// makes a difference only while the ring does not drain.
    pub fn ensureSqRoom(self: *Worker, n: u32) bool {
        return self.ensureSqRoomKeeping(n, self.recovery.sq_keep);
    }

    /// `ensureSqRoom`, leaving `keep` entries free beyond the `n` asked for.
    pub fn ensureSqRoomKeeping(self: *Worker, n: u32, keep: u32) bool {
        const entries: u32 = @intCast(self.ring.sq.sqes.len);
        var attempts: u8 = 0;
        while (entries - self.ring.sq_ready() < n + keep) : (attempts += 1) {
            if (attempts < 64) {
                if (self.ring.submit()) |_| continue else |_| {}
            }
            // Never observed in practice with a 4096-entry ring. If it ever
            // happens, everything it refuses stalls until the ring takes
            // entries again (`retryRefused`), and a datagram is lost, so it
            // must be visible.
            self.stats.sq_full.inc();
            sys.warn("worker {d}: submission queue exhausted", .{self.id});
            return false;
        }
        return true;
    }

    /// Reserves `n` submission entries in one go, submitting the ring
    /// first if fewer than `n` slots are free. Returns null only if the
    /// kernel refuses to drain, which callers treat as backpressure rather
    /// than as a fatal error. Entries that belong together (a request and
    /// its linked timeout) must come from one call: the submit inside a
    /// later call flushes every slot handed out so far, filled in or not,
    /// and the kernel then runs whatever the slot's memory held while the
    /// request written into it afterwards never leaves userspace (#54).
    pub fn reserve(self: *Worker, comptime n: u32) ?[n]*linux.io_uring_sqe {
        if (!self.ensureSqRoom(n)) return null;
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

    /// The header and iovec that go with submission entry `e`, for a SENDMSG
    /// it is about to describe. The kernel copies both when it consumes the
    /// entry, and the ring hands an entry out again only after that, so the
    /// pair is free to be rewritten exactly when its entry is.
    pub fn replyMsg(self: *Worker, e: *const linux.io_uring_sqe) *udp.ReplyMsg {
        const at = (@intFromPtr(e) - @intFromPtr(self.ring.sq.sqes.ptr)) / @sizeOf(linux.io_uring_sqe);
        return &self.reply_msgs[at];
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
    /// its state as it was, and each lap from then on asks again for whatever
    /// that state still asks for (`retryRefused`).
    pub fn submitFor(self: *Worker, obj: anytype, ud: UD, op: linux.io_uring_sqe) bool {
        const s = self.sqe() orelse {
            self.markRefused(obj);
            return false;
        };
        fillNaming(s, obj, ud, op);
        return true;
    }

    /// Reserve and hold the object before synchronous, no-fail preparation
    /// commits pipeline state or emits evidence. `prepare_op(context, s)` must
    /// fill this entry and return the same identity, changing only `aux`.
    /// It MUST NOT reserve entries, enter the ring, or publish the SQ: the
    /// temporary NOP below is replaced before any submission can see it.
    pub fn submitForPrepared(self: *Worker, obj: anytype, ud: UD, context: anytype, comptime prepare_op: anytype) bool {
        std.debug.assert(ud.gen == obj.gen);
        const s = self.sqe() orelse {
            self.markRefused(obj);
            return false;
        };
        var nop: linux.io_uring_sqe = undefined;
        nop.prep_nop();
        fillNaming(s, obj, ud, nop);
        const final_ud: UD = prepare_op(context, s);
        std.debug.assert(final_ud.gen == obj.gen);
        std.debug.assert(final_ud.idx == ud.idx and final_ud.op == ud.op and
            final_ud.dir == ud.dir and final_ud.gen == ud.gen and final_ud._rsv == ud._rsv);
        s.user_data = final_ud.pack();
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
        pair[1].user_data = (UD{ .op = .deadline }).pack();
        self.control_inflight += 1;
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

    /// Two submissions naming `obj`, one right behind the other in the ring:
    /// from one reservation, so no submit of the worker's falls between them.
    /// Both or neither are queued. The kernel may still take the first alone
    /// and the second at the next enter.
    pub fn submitPairFor(self: *Worker, obj: anytype, uds: [2]UD, ops: [2]linux.io_uring_sqe) bool {
        const pair = self.reserve(2) orelse {
            self.markRefused(obj);
            return false;
        };
        for (pair, uds, ops) |s, ud, op| fillNaming(s, obj, ud, op);
        return true;
    }

    /// Close `fd` asynchronously, as a submission naming `obj`. False when
    /// the ring refused: the descriptor is still the caller's, and the next
    /// lap asks again. It is never closed synchronously instead, because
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
        s.user_data = (UD{ .op = .cancel }).pack();
        const t = UD.unpack(ud);
        // Named, so that one which finds nothing asks again (`cancelEnded`).
        if (t.op == .tcp_send) s.user_data = (UD{ .op = .cancel, .idx = t.idx, .dir = t.dir, .gen = t.gen, .aux = 1 }).pack();
        self.control_inflight += 1;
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
    /// the same, and the next lap asks again (`submitFor`).
    pub fn cancelFor(self: *Worker, obj: anytype, target: UD) void {
        if (!self.cancelByUserData(target.pack())) self.markRefused(obj);
    }

    // -----------------------------------------------------------------------
    // arming
    // -----------------------------------------------------------------------

    fn armAccept(self: *Worker, lid: u16) void {
        const l = &self.listeners[lid];
        if (!l.arm.due()) return;
        const s = self.sqe() orelse {
            self.retry_due = true; // left due, for `retryRefused` to find
            return;
        };
        // No address buffer: multishot completions would race on it. When the
        // peer address is actually needed we call getpeername once, on the
        // paths that need it.
        s.prep_multishot_accept(l.fd, null, null, linux.SOCK.CLOEXEC);
        s.user_data = (UD{ .op = .accept, .idx = lid }).pack();
        l.arm.submitted();
    }

    fn armUdpRecv(self: *Worker, lid: u16) void {
        const l = &self.listeners[lid];
        if (!self.receiveDue(listenerArm(lid))) return;
        const s = self.sqe() orelse {
            self.retry_due = true; // left due, for `retryRefused` to find
            return;
        };
        s.prep_recvmsg(l.fd, &l.msg, 0);
        s.ioprio |= linux.IORING_RECV_MULTISHOT;
        s.flags |= linux.IOSQE_BUFFER_SELECT;
        s.buf_index = self.br.group;
        s.user_data = (UD{ .op = .udp_recv_listen, .idx = lid }).pack();
        l.arm.submitted();
    }

    pub fn armListener(self: *Worker, lid: u16) void {
        if (self.listeners[lid].cfg.proto == .tcp) self.armAccept(lid) else self.armUdpRecv(lid);
    }

    fn armTick(self: *Worker) void {
        // Retiring, its completion is what the worker waits for.
        if (self.tick_retiring) return;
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
        if (self.wake_armed or self.draining) return;
        const s = self.sqe() orelse return;
        const buf: []u8 = std.mem.asBytes(&self.listeners[0].wake_buf);
        s.prep_read(self.wake_fd, buf, 0);
        s.user_data = (UD{ .op = .wake }).pack();
        self.wake_armed = true;
    }

    fn armControls(self: *Worker) void {
        self.armTickIfLost();
        self.armWake();
    }

    /// Whether the lap may wait for a completion, however long one takes. Not
    /// while the ring has refused something the worker still needs: a control
    /// (there may be no timeout or wake read among the entries it holds), work
    /// marked for `retryRefused`, or a parked receive's turn or the no-op that
    /// carries the turns on (`publishBuffers`). Nothing else need complete,
    /// so waiting on would make the tick the only way back.
    fn mayWait(self: *const Worker) bool {
        if (!self.tick_armed or (!self.wake_armed and !self.draining)) return false;
        if (self.retry_due) return false;
        // Withdrawn listeners wait for the ring to take what names them.
        if (self.draining) for (self.listeners) |*l| if (l.fd >= 0) return false;
        return self.turn_armed or !self.parked.waiting() or self.br.available() == 0;
    }

    /// Enter the ring: submit what is queued and wait for a completion. Not
    /// at all while a deadline waits to be judged (`judge`), and for a
    /// millisecond at most while something the ring refused is still needed
    /// (`mayWait`): the next lap asks again whatever completes, and does not
    /// spin. An enter the kernel refuses returns at once instead, and `run`
    /// paces and counts those.
    pub fn waitForCompletions(self: *Worker) !u32 {
        defer self.noteUntaken();
        if (self.judge_by != 0) return self.submitAndWaitUntil(0);
        if (self.draining) return self.submitAndWaitUntil(self.drainWakeAt());
        if (!self.mayWait()) return self.submitAndWaitUntil(sys.nowMs() + 1);
        return self.ring.submit_and_wait(1);
    }

    /// An enter may stop short, for want of kernel memory say, and leave
    /// entries behind. What they ask for has not begun, so no peer can have
    /// answered it: that wait is zl4's, not the peer's (#185). The idle clock
    /// of the relay or session a send left behind names starts again, until
    /// the kernel has the send. It takes entries in order, each once, and a
    /// ring that takes nothing at all ends the worker (`run`), so this keeps
    /// nothing for ever. After a whole enter it is one look at the ring.
    ///
    /// `expire` looks again, with its own clock, before it judges any: the
    /// enter may have taken long, and what this lap has queued since is no
    /// more with the kernel than what an enter left.
    fn noteUntaken(self: *Worker) void {
        const left = self.ring.sq_ready();
        if (left == 0 and !self.enter_short) return;
        self.enter_short = left != 0;
        for (self.listeners) |*l| l.untaken = false;
        const sq = &self.ring.sq;
        var at = sq.sqe_tail -% left;
        while (at != sq.sqe_tail) : (at +%= 1) {
            const ud = UD.unpack(sq.sqes[at & sq.mask].user_data);
            switch (ud.op) {
                .tcp_send => self.conns.at(ud.idx).last_ms = self.now,
                .udp_send_up, .udp_send_cli => self.sessions.at(ud.idx).last_ms = self.now,
                .udp_recv_listen => self.listeners[ud.idx].untaken = true,
                else => {},
            }
        }
    }

    /// When a draining worker must act whether or not anything completes:
    /// at once while something the ring refused is owed (`mayWait`), its
    /// drain deadline, and its abandonment bound. The tick is only a cadence,
    /// and may be longer than the grace.
    fn drainWakeAt(self: *const Worker) u64 {
        const now = sys.nowMs();
        if (!self.mayWait()) return @min(now + 1, self.abandon_at);
        // A deadline already passed is still due while there is something
        // left to close: `judge` has not acted on it yet (a zero
        // `drain_timeout`, or a lap that ran late), and `forceClose` moves it
        // on, so this does not spin. With nothing left, it is not.
        const due = self.drain_deadline > now or self.conns.live != 0 or self.sessions.live != 0;
        if (due and self.drain_deadline < self.abandon_at) return self.drain_deadline;
        return self.abandon_at;
    }

    /// `submit_and_wait(1)`, but the wait ends by `at_ms` (a relative timeout
    /// passed with the enter, IORING_ENTER_EXT_ARG, Linux 5.11, a core kernel
    /// feature `kernel.check` requires): no entry is queued for it, so
    /// nothing new is left for the kernel to complete.
    fn submitAndWaitUntil(self: *Worker, at_ms: u64) !u32 {
        const now = sys.nowMs();
        const ms = if (at_ms > now) at_ms - now else 0;
        var ts = linux.kernel_timespec{ .sec = @intCast(ms / 1000), .nsec = @intCast((ms % 1000) * 1_000_000) };
        var arg = linux.io_uring_getevents_arg{ .sigmask = 0, .sigmask_sz = 0, .pad = 0, .ts = @intFromPtr(&ts) };
        const submitted = self.ring.flush_sq();
        // std asserts the flags it is given start at zero.
        var flags: u32 = 0;
        _ = self.ring.sq_ring_needs_enter(&flags);
        flags |= linux.IORING_ENTER_GETEVENTS | linux.IORING_ENTER_EXT_ARG;
        const rc = linux.syscall6(.io_uring_enter, @as(u32, @bitCast(self.ring.fd)), submitted, 1, flags, @intFromPtr(&arg), @sizeOf(linux.io_uring_getevents_arg));
        return switch (linux.errno(rc)) {
            .SUCCESS => @intCast(rc),
            // The bound passed with nothing completed (and nothing submitted).
            .TIME => 0,
            .INTR => error.SignalInterrupt,
            .BUSY => error.CompletionQueueOvercommitted,
            .AGAIN => error.SystemResources,
            else => |e| posix.unexpectedErrno(e),
        };
    }

    // -----------------------------------------------------------------------
    // the re-arm rule's view of this worker (rearm.zig)
    // -----------------------------------------------------------------------

    /// Where an arm lives, as `rearm.Node` numbers it: a TCP connection's
    /// direction 0 or 1 receive, a UDP session's return receive, or a
    /// listener's accept or recvmsg.
    const ArmPlace = packed struct(rearm.Node) {
        kind: enum(u2) { dir0, dir1, session, listener },
        idx: u27,
    };

    pub fn connArm(ci: u32, dir: u1) rearm.Node {
        return @bitCast(ArmPlace{ .kind = @fromBackingInt(@intCast(dir)), .idx = @intCast(ci) });
    }

    pub fn sessionArm(si: u32) rearm.Node {
        return @bitCast(ArmPlace{ .kind = .session, .idx = @intCast(si) });
    }

    pub fn listenerArm(lid: u16) rearm.Node {
        return @bitCast(ArmPlace{ .kind = .listener, .idx = lid });
    }

    /// The arm `node` names; `rearm.Parked` reaches arms through this.
    pub fn armOf(self: *Worker, node: rearm.Node) *rearm.Arm {
        const at: ArmPlace = @bitCast(node);
        return switch (at.kind) {
            .dir0, .dir1 => &self.conns.at(at.idx).dirs[@backingInt(at.kind)].arm,
            .session => &self.sessions.at(at.idx).arm,
            .listener => &self.listeners[at.idx].arm,
        };
    }

    /// Submit an arm the rule made due. Its kind's own arm function still
    /// applies its relay's conditions (a paused or half-closed direction
    /// stays unarmed) and parks it if no buffer is left.
    fn submitArm(self: *Worker, node: rearm.Node) void {
        const at: ArmPlace = @bitCast(node);
        switch (at.kind) {
            .dir0, .dir1 => tcp.armRecv(self, at.idx, @intCast(@backingInt(at.kind))),
            .session => udp.armUpstreamRecv(self, at.idx),
            .listener => self.armListener(@intCast(at.idx)),
        }
    }

    /// Would a new receive pass buffer admission immediately, without
    /// parking? A prospective replacement can ask before committing (#172).
    /// This reserves nothing; SQ room and relay eligibility are separate.
    pub fn canArmNewReceive(self: *const Worker) bool {
        return self.parked.canAdmitNew(self.br.available());
    }

    /// Whether the receive `node` names is to be submitted now. One due while
    /// userspace holds every buffer would fail ENOBUFS at once, because
    /// io_uring picks the buffer before it looks for data: it parks instead,
    /// until returned buffers give it a turn (`publishBuffers`), and
    /// `buf_exhausted` counts it. One due while buffers are free but other
    /// receives wait for them queues behind those, uncounted.
    pub fn receiveDue(self: *Worker, node: rearm.Node) bool {
        switch (self.parked.admit(self, node, self.br.available())) {
            .submit => return true,
            .parked => self.stats.buf_exhausted.inc(),
            .queued, .not_due => {},
        }
        return false;
    }

    /// A receive's completion without MORE: submit it again. An ENOBUFS
    /// (`nobufs`) counts in `buf_exhausted` once, whether its re-arm parks,
    /// which counts it there, or goes ahead or queues because buffers came
    /// back in the meantime; a retired receive's does not count.
    pub fn receiveEnded(self: *Worker, node: rearm.Node, nobufs: bool) void {
        self.submitArm(node);
        if (!nobufs) return;
        switch (self.armOf(node).state) {
            .retired, .retired_armed => return,
            // Only a dry park already counted this shortage. Submitting an
            // arm cannot change buffer ownership or dispatch completions.
            .short_of_buffers => if (self.br.available() == 0) return,
            else => {},
        }
        self.stats.buf_exhausted.inc();
    }

    // -----------------------------------------------------------------------
    // main loop
    // -----------------------------------------------------------------------

    pub fn run(self: *Worker) RunEnd {
        var cqes: [CQE_BATCH]linux.io_uring_cqe = undefined;

        for (self.listeners, 0..) |_, i| self.armListener(@intCast(i));
        self.armTick();
        self.armWake();

        var enter_errors: u32 = 0;
        while (true) {
            // The wake normally makes this immediate. Even if its submission
            // was refused, a retry lap must still honor process shutdown.
            if (self.shared.stop.load(.acquire)) self.beginDrain();
            self.armControls();
            self.stats.loop_iterations.inc();
            self.stats.enters.inc();
            var entered = false;
            if (self.waitForCompletions()) |_| {
                enter_errors = 0;
                entered = true;
            } else |e| switch (e) {
                error.SignalInterrupt, error.CompletionQueueOvercommitted => {},
                else => {
                    enter_errors += 1;
                    if (enter_errors <= 3 or enter_errors % 4096 == 0)
                        sys.err("worker {d}: io_uring_enter: {s}", .{ self.id, @errorName(e) });
                    if (enter_errors > most_failed_enters) {
                        sys.err("worker {d}: ring unusable, stopping", .{self.id});
                        @import("stop_deadline.zig").request(self.shared.stop);
                        return .ring_unusable;
                    }
                    sys.sleepMs(5);
                },
            }

            self.completeLap(&cqes, entered);
            self.stats.bufs_held.add(@as(i64, self.br.held) - self.stats.bufs_held.get());
            self.stats.conns_live.add(@as(i64, self.conns.live) - self.stats.conns_live.get());
            // A completion queue that overflows is stashed by the kernel
            // rather than dropped (IORING_FEAT_NODROP), but it costs an extra
            // copy and signals the ring is undersized for the load.
            const ovf: i64 = @intCast(@atomicLoad(u32, self.ring.cq.overflow, .monotonic));
            self.stats.cq_overflow.add(ovf - self.stats.cq_overflow.get());

            if (self.draining) switch (self.settle()) {
                .busy => {},
                .retired => break,
                .abandoned => {
                    @import("stop_deadline.zig").request(self.shared.stop);
                    return .unsettled;
                },
            };
        }

        _ = self.ring.submit() catch {};
        return .drained;
    }

    pub const Settle = enum {
        /// Something the kernel may still complete names this worker.
        busy,
        /// Nothing does: `deinit` may release the backing.
        retired,
        /// Still busy past the drain bound. Nothing proves the backing free,
        /// so it is retained and the process fails (`RunEnd.unsettled`).
        abandoned,
    };

    /// A draining worker's quiescence, asked once per lap after dispatch.
    /// Empty pools are not enough: every listener arm, the wake read, every
    /// cancel, connect deadline and credit continuation, and then the tick
    /// must have posted its final completion. A cancel's completion is not
    /// its target's. Each lap enforces the drain deadline before (`judge`),
    /// whatever the tick, and asks again for what the ring refused
    /// (`finishLap`). The tick keeps running while
    /// anything else is out; once nothing else is, it is cancelled, never
    /// re-armed, and waited out like the rest.
    pub fn settle(self: *Worker) Settle {
        std.debug.assert(self.draining);
        if (!self.withdrawn) self.noteWithdrawn();
        // The deadline is judged by a lap whose enter worked, and the grace
        // runs from there. If none works any more, neither will ever come.
        const dead = self.failed_enters > most_failed_enters;
        if (self.now >= self.abandon_at and (self.cut_off or dead)) {
            if (!self.cut_off) {
                sys.err("worker {d}: no enter of the ring has worked for {d} laps: the drain deadline passed without one", .{ self.id, self.failed_enters });
                // The ring closes nothing any more, but what still holds
                // bytes is marked, and reset when the process ends.
                self.forceClose();
            }
            sys.err("worker {d}: operations still in flight {d} ms after the drain closed what was left (connections {d}, sessions {d}, cancels, deadlines and credit turns {d}, wake reads {d}, ticks {d}); retaining worker memory and failing the stop", .{
                self.id,                       self.now - (self.abandon_at - retire_grace_ms), self.conns.live, self.sessions.live, self.control_inflight,
                @intFromBool(self.wake_armed), @intFromBool(self.tick_armed),
            });
            return .abandoned;
        }
        if (self.conns.live != 0 or self.sessions.live != 0) return .busy;
        if (self.wake_armed or self.control_inflight != 0) return .busy;
        for (self.listeners) |*l| if (l.arm.inFlight()) return .busy;
        if (!self.tick_armed) return .retired;
        if (!self.tick_retiring) {
            self.tick_retiring = true;
            // Refused, the timeout still ends by itself within a tick.
            _ = self.cancelByUserData((UD{ .op = .tick }).pack());
        }
        return .busy;
    }

    /// Say, once, when every listener of this draining worker is withdrawn:
    /// each descriptor closed and each accept or receive armed on it ended by
    /// its final completion. A UDP reply already submitted on a listener
    /// can still hold its file: the send belongs to the session, not the
    /// listener arm. This is not a receipt for port availability.
    fn noteWithdrawn(self: *Worker) void {
        var owned: usize = 0;
        var borrowed: usize = 0;
        for (self.listeners) |*l| {
            if (l.fd >= 0 or l.arm.inFlight()) return;
            if (l.borrowed) borrowed += 1 else owned += 1;
        }
        self.withdrawn = true;
        self.shared.worker_counts.withdrawn();
        sys.receipt("worker {d}: listeners withdrawn: {d} owned descriptors closed, {d} borrowed references closed with the sockets left listening; {d} connections still draining", .{
            self.id, owned, borrowed, self.conns.live,
        });
    }

    /// A cancel's completion. `send` names the relay's send it was for.
    fn cancelEnded(self: *Worker, send: ?UD, cqe: linux.io_uring_cqe) void {
        self.controlEnded();
        if (send) |ud| if (cqe.res < 0 and cqe.err() == .NOENT) tcp.cancelMissed(self, ud);
    }

    /// A cancel's, connect deadline's or credit continuation's completion.
    fn controlEnded(self: *Worker) void {
        std.debug.assert(self.control_inflight > 0);
        // Wrapping keeps a miscount failing safe: never settled, abandoned.
        self.control_inflight -%= 1;
    }

    /// A lap once the ring was entered: whether that worked is `entered`.
    pub fn completeLap(self: *Worker, buf: []linux.io_uring_cqe, entered: bool) void {
        const came = self.dispatchReady(buf);
        self.finishLap();
        if (!entered) {
            self.failed_enters +|= 1;
            return;
        }
        self.failed_enters = 0;
        self.judge(came);
    }

    /// The rest of a lap once its completions are dispatched: ask again for
    /// what the ring refused, then give the receives waiting for buffers
    /// their turns. Every lap, never the tick's work: a tick may be seconds
    /// long, and longer than a drain's grace.
    fn finishLap(self: *Worker) void {
        if (self.retry_due) self.retryRefused();
        if (self.draining) self.closeListeners();
        self.publishBuffers();
    }

    /// Publish once, then attempt a bounded FIFO batch, or just one below
    /// an eighth free. A turn is taken only once the ring has room for its
    /// receive, so a refusal leaves every waiter in its place, the oldest at
    /// the head, for the next lap. An arm its relay does not want submitted
    /// (a paused direction) still spends its turn. Idle receives may never
    /// complete, so continue on a counted no-op while credit and waiters
    /// remain. No credit means neither receives nor a continuation:
    /// submitting into a dry arena would spin on ENOBUFS.
    pub fn publishBuffers(self: *Worker) void {
        _ = self.br.flush();
        if (!self.parked.waiting()) return;
        const available = self.br.available();
        if (available == 0) return;
        for (0..rearm.Parked.budget(available, self.br.count)) |_| {
            if (!self.parked.waiting()) return;
            // Refused, here or for the no-op below: `mayWait` keeps the next
            // lap at most a millisecond away.
            if (!self.ensureSqRoom(1)) return;
            const node = self.parked.turn(self, available).?;
            self.submitArm(node);
            self.parked.endTurn();
        }
        if (!self.parked.waiting() or self.turn_armed) return;
        const s = self.sqe() orelse return;
        s.prep_nop();
        s.user_data = (UD{ .op = .turn }).pack();
        self.turn_armed = true;
        self.control_inflight += 1;
    }

    /// The next completions of this lap, at most `out`, and the worker's clock
    /// read after they were copied: what they report has happened by `now`,
    /// however long the batches before them took (#187, `reuse.slack_ms`).
    fn nextBatch(self: *Worker, out: []linux.io_uring_cqe) []linux.io_uring_cqe {
        const n = self.ring.copy_cqes(out, 0) catch 0;
        self.now = sys.nowMs();
        return out[0..n];
    }

    /// Dispatch the completions there are, as many at a time as `buf` holds.
    /// Returns how many there were, a tick's aside.
    fn dispatchReady(self: *Worker, buf: []linux.io_uring_cqe) usize {
        self.came = 0;
        while (true) {
            const batch = self.nextBatch(buf);
            self.stats.cqes.add(batch.len);
            self.came += batch.len;
            if (batch.len != 0) self.dispatchBatch(batch);
            if (batch.len < buf.len) return self.came;
        }
    }

    /// The end of a lap whose completions, but for a tick, were `came`: end
    /// what a deadline ends, `idle_timeout`'s on a tick and the drain's, once
    /// what had arrived by the deadline has been dispatched. That may be
    /// behind the tick, however long the worker was held up, and the kernel
    /// hands over only so much at a time.
    ///
    /// Until then the worker goes on in ordinary laps, which pass on what they
    /// take in, and only does not sleep (`waitForCompletions`). The lap that
    /// brings nothing is the sign that nothing is left. Under load without a
    /// pause none comes, so the judgement waits `judge_within_ms` at most.
    /// What it has not seen by then is in its socket: a stream with bytes
    /// there is not ended as idle, and is reset when a drain ends it. What
    /// arrives meanwhile is judged as of the time the deadline was met, by a
    /// later tick if need be. A lap whose enter failed says nothing, and does
    /// not come here.
    pub fn judge(self: *Worker, came: usize) void {
        if (self.judge_by == 0) {
            const drained = self.draining and self.now >= self.drain_deadline;
            if (!self.expiry_due and !drained) return;
            self.expiry_due = false;
            self.judged_at = self.now;
            if ((drained and self.conns.live != 0) or (self.has_tcp and self.conn_wheel.due(self.now)) or (self.has_udp and self.sess_wheel.due(self.now))) {
                self.judge_by = self.now + judge_within_ms;
                return;
            }
        } else if (came != 0 and self.now < self.judge_by) return;
        self.judge_by = 0;
        self.expire();
        if (self.draining and self.judged_at >= self.drain_deadline) self.forceClose();
    }

    /// For tests that turn no laps: `judge`, with nothing left to come.
    pub fn judgeNow(self: *Worker) void {
        self.judge(0);
        if (self.judge_by != 0) self.judge(0);
    }

    /// Look at what the wheels hold for the ticks up to `judged_at`.
    fn expire(self: *Worker) void {
        self.noteUntaken();
        if (self.has_tcp) {
            var idx = self.conn_wheel.advance(self.conns.items, self.judged_at);
            while (idx != NIL) {
                const next = self.conns.at(idx).wheel_next;
                tcp.onTimeout(self, idx);
                idx = next;
            }
        }
        if (self.has_udp) {
            var idx = self.sess_wheel.advance(self.sessions.items, self.judged_at);
            while (idx != NIL) {
                const next = self.sessions.at(idx).wheel_next;
                udp.onTimeout(self, idx);
                idx = next;
            }
        }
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
            .cancel => self.cancelEnded(if (ud.aux == 1) ud else null, cqe),
            .deadline => self.controlEnded(),
            .turn => {
                self.turn_armed = false;
                self.controlEnded();
            },
            .evidence_cancel => {
                var send: ?UD = null;
                if (evidence_enabled) {
                    _ = self.trace.recorder.cancelCompleted(evidence_linux.nowNs(), ud.idx, cqe.res, cqe.flags);
                    // The record names the target, by its sequence from 1.
                    const records = self.trace.recorder.records();
                    if (ud.idx > 0 and ud.idx <= records.len) if (records[ud.idx - 1].event.target_user_data) |t| {
                        if (UD.unpack(t).op == .tcp_send) send = UD.unpack(t);
                    };
                }
                self.cancelEnded(send, cqe);
            },
            .tick => self.onTick(cqe),
            .wake => self.onWake(cqe),
            .accept => self.onAccept(ud, cqe),
            .tcp_connect, .tcp_recv, .tcp_send, .tcp_close => tcp.dispatch(self, ud, cqe),
            .udp_recv_listen, .udp_recv_up, .udp_send_up, .udp_send_cli, .udp_before_ask => udp.dispatch(self, ud, cqe),
        }
    }

    fn onAccept(self: *Worker, ud: UD, cqe: linux.io_uring_cqe) void {
        const lid: u16 = @intCast(ud.idx);
        const l = &self.listeners[lid];
        const more = hasMore(cqe);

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
            // completion and one warning each time (#117). The arm waits for
            // the tick instead (rearm.zig), so accepting resumes at most a
            // tick after the shortage ends.
            .MFILE, .NFILE, .NOMEM => |e| {
                if (!more) l.arm.ranOut();
                if (l.episode.begin(self.now)) {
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

        if (!more) {
            l.arm.ended();
            self.armListener(lid);
        }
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
        self.expiry_due = true;
        // One that comes in every lap, shorter than they are, puts off no
        // judgement.
        self.came -|= 1;
        if (self.has_udp) {
            udp.sampleTick(self);
            udp.freePorts(self, udp.PORTS_PER_TICK);
            recovery.retry(self);
        }
        // A listener whose accept ran out of descriptors is armed again here.
        // So is one the ring refused, though the end of the lap would do it
        // (`retryRefused`). One waiting for buffers waits for the flush that
        // returns them, and a drained one is retired (rearm.zig). A re-arm
        // still standing at the next tick found what its accept had run out
        // of: that ends the episode.
        for (self.listeners, 0..) |*l, i| switch (l.arm.tick()) {
            .submit => self.armListener(@intCast(i)),
            .standing => if (l.episode.end(self.now)) |ms|
                sys.info("worker {d}: accept: accepting again, {d} ms after running out", .{ self.id, ms }),
            .waiting => {},
        };
        self.armTick();
    }

    /// Ask again for every submission the ring refused, each from what its
    /// object's state still asks for (`submitFor`). Each lap after a refusal
    /// comes here (`finishLap`), but the sweep of both pools starts only once
    /// the ring takes entries again, and it ends at the first refusal, whose
    /// mark and those not reached yet stand for the next lap. So a ring that
    /// goes on refusing costs a lap one enter, not one an object: it is a
    /// stall `zl4_sq_full` counts, never the steady state.
    fn retryRefused(self: *Worker) void {
        if (!self.ensureSqRoom(1)) return;
        self.retry_due = false;
        // A drain's cancels, by operation: the descriptors are closed, and
        // their numbers may already name something else. Before a drain, an
        // accept or receive whose own submission was refused.
        for (self.listeners, 0..) |*l, i| {
            if (l.cancel_owed) {
                l.cancel_owed = false;
                if (l.arm.inFlight()) self.cancelListener(@intCast(i));
            } else if (l.arm.due()) self.armListener(@intCast(i));
            if (self.retry_due) return;
        }
        if (self.wake_cancel_owed) {
            self.wake_cancel_owed = false;
            if (self.wake_armed) self.cancelWake();
            if (self.retry_due) return;
        }
        inline for (.{ .{ &self.conns, tcp.retry }, .{ &self.sessions, udp.retry } }) |p| {
            var i: u32 = 0;
            while (i < p[0].cap) : (i += 1) {
                const obj = p[0].at(i);
                if (!obj.refused) continue;
                obj.refused = false;
                p[1](self, i);
                if (self.retry_due) return;
            }
        }
    }

    fn onWake(self: *Worker, cqe: linux.io_uring_cqe) void {
        _ = cqe;
        self.wake_armed = false;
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
        // First: no submission names what they hold, and their slots are no
        // sessions, neither to the line below nor to the drain (#173).
        recovery.close(self);
        sys.receipt("worker {d}: draining {d} connections, closing {d} udp sessions", .{
            self.id, self.conns.live, self.sessions.live,
        });
        // Entries queued so far may name a listening socket: a UDP reply is
        // sent on one. Submitted now, each takes its file before the
        // shutdown below. This is not a delivery guarantee: the ring may
        // refuse, or take only some, and those left fail at the shutdown.
        // `closeListeners` keeps their descriptor until they are taken.
        _ = self.ring.submit() catch {};
        // The drain is bounded: past this, `settle` gives up waiting. Closed
        // later than its deadline, what is left has the grace from there
        // (`forceClose`).
        self.abandon_at = self.drain_deadline + retire_grace_ms;
        // The wake read writes into listener memory; it is not read again
        // (`armWake`), and until its own completion arrives it is waited for.
        if (self.wake_armed) self.cancelWake();
        for (self.listeners, 0..) |*l, i| {
            // The armed multishot accept holds its own reference to the
            // listening socket, so closing our descriptor does not stop the
            // port accepting, and an async close can be lost if this worker
            // finishes draining before io_uring issues it. shutdown(2) on a
            // listening socket takes it out of service immediately. Retired,
            // the arm is never submitted again, whatever completes it, and
            // the worker stays until that completion (`settle`). A refused
            // cancel is owed, and the next lap asks again.
            //
            // A borrowed socket is not this worker's to take out of service:
            // shutdown(2) acts on the socket, not on a reference, and would
            // disable it for its holder and for the successor the holder
            // passes it to. Its withdrawal is the cancel above and the close
            // (`closeListeners`). Until the cancel lands, the accept may still take a
            // connection; `tcp.onAccept` relays it like any connection this
            // run already holds.
            if (self.parked.retire(self, listenerArm(@intCast(i)))) self.cancelListener(@intCast(i));
            if (l.fd < 0) continue;
            if (l.cfg.proto == .udp) udp.sampleDrops(self.stats.udp(.up), l.fd, &l.sampled_drops);
            if (!l.borrowed) _ = linux.shutdown(l.fd, SHUT_RDWR);
        }
        self.closeListeners();
        // UDP has nothing left to drain. A session's replies leave on its
        // listener's socket, which is now shut down, and no further request can
        // reach it. Held open, a session relays nothing: a reply that arrived
        // was sent on the closed descriptor, failed, and still counted as
        // relayed, and every session kept the worker here until
        // `drain_timeout` cut it. So the sessions close with their listener.
        if (self.has_udp) {
            var i: u32 = 0;
            while (i < self.sessions.cap) : (i += 1) {
                if (self.sessions.at(i).state == .open) udp.closeSession(self, i);
            }
        }
        // Leaving the SO_REUSEPORT group promptly hands pending SYNs to the
        // remaining sockets in the group instead of resetting them.
        _ = self.ring.submit() catch {};
        self.closeListeners();
    }

    /// Close each withdrawn listener's descriptor unless an entry the kernel
    /// has not taken names it: the kernel has yet to look that number up, and
    /// closed, it may by then be whatever another thread has opened
    /// (ADR-0006). Asked again every lap (`finishLap`). On a ring that never
    /// takes the entry, the descriptor lasts until the process exits, which
    /// that ring causes.
    fn closeListeners(self: *Worker) void {
        const sq = &self.ring.sq;
        next: for (self.listeners) |*l| {
            if (l.fd < 0) continue;
            var at = @atomicLoad(u32, sq.head, .acquire);
            while (at != sq.sqe_tail) : (at +%= 1)
                if (sq.sqes[at & sq.mask].fd == l.fd) continue :next;
            sys.closeFd(l.fd);
            l.fd = -1;
        }
    }

    fn cancelListener(self: *Worker, lid: u16) void {
        const l = &self.listeners[lid];
        const op: Op = if (l.cfg.proto == .tcp) .accept else .udp_recv_listen;
        if (self.cancelByUserData((UD{ .op = op, .idx = lid }).pack())) return;
        l.cancel_owed = true;
        self.retry_due = true;
    }

    fn cancelWake(self: *Worker) void {
        if (self.cancelByUserData((UD{ .op = .wake }).pack())) return;
        self.wake_cancel_owed = true;
        self.retry_due = true;
    }

    fn forceClose(self: *Worker) void {
        // Once: held up past the grace, the worker would otherwise give up on
        // its first lap, and leave the closes to the end of the process.
        if (!self.cut_off) self.abandon_at = self.now + retire_grace_ms;
        self.cut_off = true;
        if (self.conns.live == 0 and self.sessions.live == 0) return;
        sys.deviation("worker {d}: drain deadline reached, closing {d} connections", .{
            self.id, self.conns.live,
        });
        var i: u32 = 0;
        while (i < self.conns.cap) : (i += 1) {
            if (self.conns.at(i).state != .free) tcp.forceClose(self, i);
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
    const modern = kernel.ring_flags;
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
    // connection table: cancel completion must not dereference a target that
    // it has not found there, by index and generation (`tcp.cancelMissed`).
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
    c.dirs[0].send.arrived(tcp.sendEnv(&w, ci, 0), 0, 128);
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
    try w.sends.contexts.init(1);
    defer w.sends.contexts.deinit();

    var lc = config.Listener{ .zerocopy_min = 1 };
    var listeners = [_]Listener{.{ .cfg = &lc, .group = undefined }};
    w.listeners = &listeners;
    const ci = w.conns.alloc().?;
    const c = w.conns.at(ci);
    c.* = .{ .gen = 14, .lid = 0, .fd_c = 1, .fd_u = 1, .state = .active };
    const env = tcp.sendEnv(&w, ci, 0);
    c.dirs[0].send.arrived(env, 0, 128);
    c.dirs[0].send.arrived(env, 1, 64);
    var storage: [1]evidence.Record = undefined;
    w.trace.recorder = evidence.Recorder.init(0, &storage);

    tcp.kick(&w, ci, 0);

    const record = w.trace.recorder.records()[0];
    try std.testing.expectEqual(evidence.Kind.send_selected, record.event.kind);
    try std.testing.expectEqual(evidence.Opcode.sendmsg_zc, record.event.opcode.?);
    try std.testing.expectEqual(@as(?u32, 192), record.event.payload_bytes);
    try std.testing.expectEqual(@as(?u32, 192), record.event.whole_chain_bytes);
    try std.testing.expectEqual(@as(?u16, 1), record.event.refs);
    try std.testing.expectEqual(@as(u16, 1), c.refs);
}

/// Deliberately forge a send state when no ordinary selection can pick the
/// requested slot or the completed bytes never existed in the backlog.
/// This never takes a reference: submitStandIn must already hold the object.
fn forgeInFlight(c: *tcp.Conn, dir: u1, aux: u16) void {
    c.dirs[dir].send.flags.send_busy = true;
    c.dirs[dir].send.send_aux = aux;
}

/// Prepare pipeline-only fixture state under one real queued reference.
/// Dispatch, not the pipeline, retires that reference on the final CQE.
fn submitPipeline(w: *Worker, ci: u32, dir: u1, dst: sys.fd_t, zerocopy_min: u32) !u16 {
    const c = w.conns.at(ci);
    try submitStandIn(w, c, .{ .op = .tcp_send, .idx = @intCast(ci), .dir = dir, .gen = c.gen });
    var op: linux.io_uring_sqe = undefined;
    return c.dirs[dir].send.submit(tcp.sendEnv(w, ci, dir), &op, dst, zerocopy_min);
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
    const slot = send_pipeline.ZC_SLOTS - 1;
    try submitStandIn(&w, c, .{ .op = .tcp_send, .idx = @intCast(ci), .dir = 1, .gen = 21, .aux = slot });
    forgeInFlight(c, 1, slot);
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
    try std.testing.expectEqual(@as(?u16, 1), records[1].event.refs);
    try std.testing.expectEqual(@as(u16, 0), c.refs);

    try submitStandIn(&w, c, .{ .op = .tcp_send, .idx = @intCast(ci), .dir = 1, .gen = c.gen, .aux = slot });
    forgeInFlight(c, 1, slot);
    var success = std.mem.zeroes(linux.io_uring_cqe);
    success.user_data = (UD{ .op = .tcp_send, .idx = @intCast(ci), .dir = 1, .gen = c.gen, .aux = slot }).pack();
    success.res = 64;
    success.flags = linux.IORING_CQE_F_MORE;
    w.dispatch(success);
    const all_records = w.trace.recorder.records();
    try std.testing.expectEqual(@as(usize, 4), all_records.len);
    try std.testing.expectEqual(evidence.Kind.send_completed, all_records[3].event.kind);
    try std.testing.expectEqual(@as(?u32, 64), all_records[3].event.payload_bytes);
    try std.testing.expectEqual(@as(?u16, 1), all_records[3].event.refs);
    try std.testing.expectEqual(@as(u16, 1), c.refs);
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
    try w.sends.contexts.init(1);
    defer w.sends.contexts.deinit();
    // Slot 0 holds buffer 0 whole and pins the first 32 bytes of buffer 1.
    // A copying send drains the suffix before slot 0's notification arrives.
    const env = tcp.sendEnv(&w, ci, 0);
    const p = &c.dirs[0].send;
    p.arrived(env, 0, 128);
    p.arrived(env, 1, 64);
    try std.testing.expectEqual(@as(u16, 0), try submitPipeline(&w, ci, 0, 1, 128));
    const send = UD{ .op = .tcp_send, .idx = @intCast(ci), .gen = c.gen, .aux = 0 };
    w.dispatch(posted(send, 160, F_MORE));
    try std.testing.expectEqual(send_pipeline.COPYING, try submitPipeline(&w, ci, 0, 1, 128));
    w.dispatch(posted(.{ .op = .tcp_send, .idx = @intCast(ci), .gen = c.gen, .aux = send_pipeline.COPYING }, 32, 0));
    try std.testing.expectEqual(@as(u16, 1), c.refs);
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
    try std.testing.expectEqual(@as(?u16, 1), records[1].event.refs);
    try std.testing.expectEqual(@as(?u16, 1), records[5].event.refs);
    try std.testing.expectEqual(@as(u16, 0), c.refs);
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
    c.dirs[0].send.arrived(tcp.sendEnv(&w, ci, 0), 4, 128);
    try std.testing.expectEqual(@as(u16, 0), try submitPipeline(&w, ci, 0, 1, 1));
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
    c.dirs[0].send.arrived(tcp.sendEnv(&w, ci, 0), 4, 128);
    try std.testing.expectEqual(@as(u16, 0), try submitPipeline(&w, ci, 0, 1, 1));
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
    // Two partial zero-copy sends (128, then 96 bytes offered); the final
    // 80-byte suffix falls below this threshold and goes copying.
    c.dirs[0].send.arrived(tcp.sendEnv(&w, ci, 0), 4, 128);
    try std.testing.expectEqual(@as(u16, 0), try submitPipeline(&w, ci, 0, 1, 96));
    var storage: [24]evidence.Record = undefined;
    w.trace.recorder = evidence.Recorder.init(0, &storage);

    var cqe = std.mem.zeroes(linux.io_uring_cqe);
    cqe.user_data = (UD{ .op = .tcp_send, .idx = @intCast(ci), .gen = c.gen, .aux = 0 }).pack();
    cqe.res = 32;
    cqe.flags = linux.IORING_CQE_F_MORE;
    w.dispatch(cqe);
    try std.testing.expectEqual(@as(u16, 1), try submitPipeline(&w, ci, 0, 1, 96));
    cqe.user_data = (UD{ .op = .tcp_send, .idx = @intCast(ci), .gen = c.gen, .aux = 1 }).pack();
    cqe.res = 16;
    w.dispatch(cqe);

    // A copying send drains the suffix, but both earlier prefixes still pin it.
    try std.testing.expectEqual(send_pipeline.COPYING, try submitPipeline(&w, ci, 0, 1, 96));
    cqe.user_data = (UD{ .op = .tcp_send, .idx = @intCast(ci), .gen = c.gen, .aux = 0xFFFF }).pack();
    cqe.res = 80;
    cqe.flags = 0;
    w.dispatch(cqe);
    // Later selections now come from the pipeline, so each contributes a
    // send_selected before its three completion records.
    const drained = w.trace.recorder.records();
    try std.testing.expectEqual(@as(usize, 11), drained.len);
    try std.testing.expectEqual(evidence.Kind.send_selected, drained[3].event.kind);
    try std.testing.expectEqual(@as(?u16, 2), drained[3].event.refs);
    try std.testing.expectEqual(evidence.Kind.send_selected, drained[7].event.kind);
    try std.testing.expectEqual(@as(?u16, 3), drained[7].event.refs);
    try std.testing.expectEqual(evidence.Kind.buffer_release_deferred, drained[10].event.kind);
    try std.testing.expectEqual(evidence.Ownership.partial_prefix, drained[10].event.ownership.?);
    try std.testing.expectEqual(@as(?u32, 48), drained[10].event.partial_prefix_bytes);
    try std.testing.expectEqual(@as(?u8, 2), drained[10].event.pin_count);
    try std.testing.expectEqual(@as(?u16, 3), drained[10].event.refs);
    try std.testing.expectEqual(@as(u16, 2), c.refs);

    cqe.user_data = (UD{ .op = .tcp_send, .idx = @intCast(ci), .gen = c.gen, .aux = 0 }).pack();
    cqe.res = 0;
    cqe.flags = linux.IORING_CQE_F_NOTIF;
    w.dispatch(cqe);
    const first = w.trace.recorder.records();
    try std.testing.expectEqual(@as(usize, 15), first.len);
    try std.testing.expectEqual(@as(?u32, 32), first[12].event.partial_prefix_bytes);
    try std.testing.expectEqual(evidence.Kind.buffer_unpinned, first[13].event.kind);
    try std.testing.expectEqual(evidence.Ownership.partial_prefix, first[13].event.ownership.?);
    try std.testing.expectEqual(@as(?u32, 32), first[13].event.partial_prefix_bytes);
    try std.testing.expectEqual(@as(?u8, 1), first[13].event.pin_count);
    try std.testing.expectEqual(@as(?u8, 2), first[13].event.zc_pin);
    try std.testing.expectEqual(@as(?u16, 2), first[14].event.refs);
    try std.testing.expectEqual(@as(u16, 1), c.refs);
    try std.testing.expectEqual(@as(u32, 63), w.br.available());

    cqe.user_data = (UD{ .op = .tcp_send, .idx = @intCast(ci), .gen = c.gen, .aux = 1 }).pack();
    w.dispatch(cqe);
    const last = w.trace.recorder.records();
    try std.testing.expectEqual(@as(usize, 19), last.len);
    try std.testing.expectEqual(@as(?u32, 16), last[16].event.partial_prefix_bytes);
    try std.testing.expectEqual(evidence.Kind.buffer_unpinned, last[17].event.kind);
    try std.testing.expectEqual(evidence.Ownership.ring, last[17].event.ownership.?);
    try std.testing.expectEqual(@as(?u16, 4), last[17].event.buffer_id);
    try std.testing.expectEqual(@as(?u32, 16), last[17].event.partial_prefix_bytes);
    try std.testing.expectEqual(@as(?u8, 0), last[17].event.pin_count);
    try std.testing.expectEqual(@as(?u16, 1), last[18].event.refs);
    try std.testing.expectEqual(@as(u16, 0), c.refs);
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
        // Slot 0 pins a 32-byte prefix; slot 1 then holds the whole buffer.
        c.dirs[0].send.arrived(tcp.sendEnv(&w, ci, 0), 4, 128);
        try std.testing.expectEqual(@as(u16, 0), try submitPipeline(&w, ci, 0, 1, 64));
        var storage: [24]evidence.Record = undefined;
        w.trace.recorder = evidence.Recorder.init(0, &storage);

        var cqe = std.mem.zeroes(linux.io_uring_cqe);
        cqe.user_data = (UD{ .op = .tcp_send, .idx = @intCast(ci), .gen = c.gen, .aux = 0 }).pack();
        cqe.res = 32;
        cqe.flags = linux.IORING_CQE_F_MORE;
        w.dispatch(cqe);
        try std.testing.expectEqual(@as(u16, 1), try submitPipeline(&w, ci, 0, 1, 64));
        cqe.user_data = (UD{ .op = .tcp_send, .idx = @intCast(ci), .gen = c.gen, .aux = 1 }).pack();
        cqe.res = 96;
        w.dispatch(cqe);
        const held = w.trace.recorder.records();
        try std.testing.expectEqual(@as(usize, 7), held.len);
        try std.testing.expectEqual(evidence.Kind.send_selected, held[3].event.kind);
        try std.testing.expectEqual(@as(?u16, 2), held[3].event.refs);
        try std.testing.expectEqual(evidence.Ownership.zc_held, held[6].event.ownership.?);
        try std.testing.expectEqual(@as(?u32, 32), held[6].event.partial_prefix_bytes);

        cqe.user_data = (UD{ .op = .tcp_send, .idx = @intCast(ci), .gen = c.gen, .aux = order[0] }).pack();
        cqe.res = 0;
        cqe.flags = linux.IORING_CQE_F_NOTIF;
        w.dispatch(cqe);
        const retained = w.trace.recorder.records()[9].event;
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
        try std.testing.expectEqual(@as(usize, 16), released.len);
        try std.testing.expectEqual(evidence.Ownership.ring, released[if (order[0] == 0) 13 else 14].event.ownership.?);
        try std.testing.expectEqual(@as(u32, 64), w.br.available());
        try std.testing.expectEqual(@as(?u8, 0), released[15].event.zc_pending);
        try std.testing.expectEqual(@as(?u16, 1), released[15].event.refs);
        try std.testing.expectEqual(@as(u16, 0), c.refs);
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
    // Keep the receive and both owed notifications under actual queued refs.
    // Slot 0 pins a partial prefix; slot 1's ENOMEM still owes a notification.
    try submitStandIn(&w, c, .{ .op = .tcp_recv, .idx = @intCast(ci), .dir = 1, .gen = 39 });
    c.dirs[1].arm.state = .armed;
    c.dirs[1].send.arrived(tcp.sendEnv(&w, ci, 1), 4, 128);
    try std.testing.expectEqual(@as(u16, 0), try submitPipeline(&w, ci, 1, 1, 1));
    w.dispatch(posted(.{ .op = .tcp_send, .idx = @intCast(ci), .dir = 1, .gen = c.gen, .aux = 0 }, 32, F_MORE));
    try std.testing.expectEqual(@as(u16, 1), try submitPipeline(&w, ci, 1, 1, 1));
    w.dispatch(posted(.{ .op = .tcp_send, .idx = @intCast(ci), .dir = 1, .gen = c.gen, .aux = 1 }, negErrno(.NOMEM), F_MORE));
    try std.testing.expectEqual(@as(u16, 3), c.refs);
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
    c.dirs[1].arm.state = .armed;
    try submitStandIn(&w, c, .{ .op = .tcp_recv, .idx = @intCast(ci), .dir = 1, .gen = 41 });
    try submitStandIn(&w, c, .{ .op = .tcp_send, .idx = @intCast(ci), .dir = 1, .gen = 41, .aux = 0xFFFF });
    forgeInFlight(c, 1, send_pipeline.COPYING);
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
    try std.testing.expectEqual(rearm.State.armed, c.dirs[1].arm.state);
    try std.testing.expectEqual(@as(u32, 0), c.dirs[1].send.queued);

    cqe.user_data = receive;
    cqe.res = 32;
    cqe.flags = linux.IORING_CQE_F_BUFFER | linux.IORING_CQE_F_MORE | (1 << linux.IORING_CQE_BUFFER_SHIFT);
    w.dispatch(cqe);
    cqe.res = -125;
    cqe.flags = 0;
    w.dispatch(cqe);
    // The terminal CQE rearms a genuinely new receive. Its arrival must not
    // inherit the old pause, even though the encoded user_data is identical.
    try std.testing.expectEqual(rearm.State.armed, c.dirs[1].arm.state);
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
        c.dirs[0].flags = .{ .paused = true };
        c.dirs[0].arm.state = .retired_armed;
        // Closing: its receive still owes its final CQE, and a close is in flight.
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
    c.dirs[1].arm.state = .armed;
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

// Issue 77 NIC payoff contract §3 part 4 and §5: the slot-use mask in the
// sitting's own build (event recorder off, mask on), in both layouts. Every
// completion goes through `dispatch`, the path a real CQE takes.
fn dispatchSlotMaskSend(w: *Worker, ci: u32, dir: u1, slot: u16, res: i32, flags: u32) !void {
    const c = w.conns.at(ci);
    const send = UD{ .op = .tcp_send, .idx = @intCast(ci), .dir = dir, .gen = c.gen, .aux = slot };
    // A notification answers an earlier send, not a submission of its own.
    if (flags & linux.IORING_CQE_F_NOTIF == 0) try submitStandIn(w, c, send);
    forgeInFlight(c, dir, slot);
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
    try std.testing.expect(c.dirs[1].send.snapshot().zc_pending & (@as(u8, 1) << @intCast(last)) != 0);
    // The notification itself releases the slot without marking it.
    try dispatchSlotMaskSend(&w, ci, 1, last, 0, linux.IORING_CQE_F_NOTIF);
    try std.testing.expectEqual(@as(u8, 0), c.dirs[1].send.snapshot().zc_pending);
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

test "a refused control re-arm never waits after the ring accepts only idle receives" {
    try Fixture.inChild(.{ .ring_flags = linux.IORING_SETUP_R_DISABLED }, struct {
        fn scenario(fx: *Fixture) !void {
            const w = &fx.w;
            // Every entry waits on an idle peer: unlike NOP fillers, none
            // can make an unguarded submit_and_wait(1) return by itself.
            while (w.ring.get_sqe()) |s| {
                s.prep_rw(.RECV, fx.pair[0], 0, 0, 0);
                s.ioprio |= linux.IORING_RECV_MULTISHOT;
                s.flags |= linux.IOSQE_BUFFER_SELECT;
                s.buf_index = w.br.group;
                s.user_data = (UD{ .op = .ignore }).pack();
            } else |_| {}
            w.armControls();
            try std.testing.expect(!w.tick_armed and !w.wake_armed);
            try std.testing.expect(!w.mayWait());
            // Acceptance returns at the enter after failed preparation,
            // exactly the window a retry-before-wait alone does not cover.
            try fx.ringAccepts();
            _ = try w.waitForCompletions();
            try std.testing.expectEqual(@as(u32, 0), w.ring.cq_ready());
            w.armControls();
            try std.testing.expect(w.tick_armed and w.wake_armed);
            try std.testing.expect(w.mayWait());
        }
    }.scenario);
}

test "a refused wake re-arm still observes shutdown and does not duplicate a queued wake" {
    try Fixture.inChild(.{ .ring_flags = linux.IORING_SETUP_R_DISABLED }, struct {
        fn scenario(fx: *Fixture) !void {
            const w = &fx.w;
            fx.ringRefuses();
            w.armWake();
            try std.testing.expect(!w.wake_armed);
            try std.testing.expect(!w.mayWait());
            try fx.ringAccepts();
            w.armWake();
            try std.testing.expect(w.wake_armed);
            const tail = w.ring.sq.sqe_tail;
            w.armWake();
            try std.testing.expectEqual(tail, w.ring.sq.sqe_tail);
        }
    }.scenario);
    try Fixture.inChild(.{ .ring_flags = linux.IORING_SETUP_R_DISABLED }, struct {
        fn scenario(fx: *Fixture) !void {
            const w = &fx.w;
            fx.ringRefuses();
            w.armWake();
            try std.testing.expect(!w.wake_armed);
            // Do not enable this ring: no successful wake, BADF completion,
            // or forged CQE can rescue a missing per-lap stop observation.
            // Nothing ever reaches this ring, so no listener arm is in flight
            // for the drain to wait out (#189): the fixture's default forges
            // one, which only a completion could retire.
            fx.listeners[0].arm = .{};
            fx.stop.store(true, .release);
            try std.testing.expectEqual(Worker.RunEnd.drained, w.run());
            try std.testing.expect(w.draining);
            try std.testing.expect(!w.wake_armed);
        }
    }.scenario);
}

/// A worker over a real ring and buffer arena, assembled field by field like
/// the fixtures above, with one listener whose backends nothing listens on.
/// The relay queues real entries on the ring and nothing submits them unless
/// the queue fills, so a test reads what the relay asked for off the ring and
/// forges the completions. `pair` stands in for a connection's two sockets.
const Fixture = struct {
    /// The worker's counters: `shared.stats[0]`.
    stats: *metrics.Stats,
    cfg: config.Config,
    stop: std.atomic.Value(bool) = .init(false),
    /// Built by the plan from `cfg`, as main builds it.
    shared: Shared,
    lc: config.Listener,
    servers: [2]config.Server,
    /// The listener's cell, when a test gives it one (`Options.cell`).
    cells: [1]config.Cell = undefined,
    listeners: [1]Listener,
    buckets: [4]u32 = @splat(NIL),
    w: Worker,
    pair: [2]sys.fd_t = .{ -1, -1 },

    const Options = struct {
        proto: config.Proto = .tcp,
        /// IORING_SETUP_R_DISABLED for a ring that refuses (`ringRefuses`).
        ring_flags: u32 = 0,
        backends: u16 = 1,
        sq_entries: u16 = 16,
        sessions: u32 = 2,
        /// A cell for the listener, compiled by the plan with it (#182).
        cell: ?config.Cell = null,
        listener_max_buffers: ?u32 = null,
    };

    fn init(fx: *Fixture, opts: Options) !void {
        const backends = [2]sys.Addr{
            sys.Addr.parse("127.0.0.1:9") catch unreachable,
            sys.Addr.parse("127.0.0.1:13") catch unreachable,
        };
        fx.* = .{
            // Process exit, not std.testing's allocator leak check, reclaims
            // successful fixtures whose kernel lifetimes are still outstanding.
            .cfg = .{ .arena = std.heap.ArenaAllocator.init(std.heap.page_allocator), .tick_ms = 10, .workers = 1 },
            .stats = undefined,
            .shared = undefined,
            .lc = .{ .proto = opts.proto, .idle_timeout_ms = 0, .balance = .round_robin },
            .servers = .{ .{ .addr = backends[0], .gid = 0 }, .{ .addr = backends[1], .gid = 1 } },
            .listeners = undefined,
            .w = undefined,
        };
        errdefer fx.cfg.deinit();
        fx.lc.servers = fx.servers[0..opts.backends];
        fx.cfg.listeners = (&fx.lc)[0..1];
        fx.cfg.servers = fx.servers[0..opts.backends];
        if (opts.cell) |c| {
            fx.cells = .{c};
            fx.cfg.cells = &fx.cells;
            fx.lc.cell = c.name;
            fx.lc.max_buffers = opts.listener_max_buffers;
        }
        const run_plan = try @import("plan.zig").compile(&fx.cfg, .{ .cpus = 1 });
        fx.shared = try run_plan.share(fx.cfg.arena.allocator(), &fx.stop);
        fx.stats = &fx.shared.stats[0];
        const group = &fx.shared.groups[0];
        fx.listeners = .{.{ .cfg = &fx.lc, .group = group, .arm = .{ .state = .armed } }};
        fx.w = .{
            .id = 0,
            .cpu = 0,
            .shared = &fx.shared,
            .stats = fx.stats,
            .listeners = &fx.listeners,
            .buckets = &fx.buckets,
            .bucket_mask = fx.buckets.len - 1,
            .rng = pool.Rng.init(1),
        };
        try fx.listeners[0].sel.init(group);
        errdefer fx.listeners[0].sel.deinit();
        fx.w.ring = linux.IoUring.init(opts.sq_entries, opts.ring_flags) catch |err| switch (err) {
            error.PermissionDenied, error.SystemOutdated, error.ArgumentsInvalid => {
                // Keep policy/unsupported setup distinct from a test failure.
                // Required Linux coverage must still reject every named skip.
                std.debug.print("worker fixture skip: io_uring setup flags=0x{x}: {s}\n", .{ opts.ring_flags, @errorName(err) });
                return error.SkipZigTest;
            },
            else => return err,
        };
        errdefer fx.w.ring.deinit();
        try fx.w.br.init(fx.w.ring.fd, 1, 64, 4096);
        errdefer fx.w.br.deinit();
        try fx.w.conns.init(2);
        errdefer fx.w.conns.deinit();
        try fx.w.sessions.init(opts.sessions);
        errdefer fx.w.sessions.deinit();
        if (opts.proto == .tcp) try fx.w.sends.init(64);
        errdefer fx.w.sends.deinit();
        fx.w.now = sys.nowMs();
        fx.w.wake_fd = try sys.eventFd();
        errdefer sys.closeFd(fx.w.wake_fd);
        try fx.w.conn_wheel.init(64, fx.cfg.tick_ms, fx.w.now);
        errdefer fx.w.conn_wheel.deinit();
        try fx.w.sess_wheel.init(64, fx.cfg.tick_ms, fx.w.now);
        errdefer fx.w.sess_wheel.deinit();
        fx.w.has_tcp = opts.proto == .tcp;
        fx.w.has_udp = opts.proto == .udp;
        if (linux.errno(linux.socketpair(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0, &fx.pair)) != .SUCCESS)
            return error.Unexpected;
    }

    /// Fill the submission queue. On a ring set up with
    /// IORING_SETUP_R_DISABLED every submit fails until the ring is enabled,
    /// so `reserve` finds no room even after submitting: a ring that refuses.
    fn ringRefuses(fx: *Fixture) void {
        fx.ringRefusesAfter(0);
    }

    /// The same, with room left for `n` entries before it refuses.
    fn ringRefusesAfter(fx: *Fixture, n: u32) void {
        const entries: u32 = @intCast(fx.w.ring.sq.sqes.len);
        while (entries - fx.w.ring.sq_ready() > n) {
            const s = fx.w.ring.get_sqe() catch unreachable;
            s.prep_nop();
            s.user_data = (UD{ .op = .ignore }).pack();
        }
    }

    /// Enable the ring: the next reservation submits the fillers and finds room.
    fn ringAccepts(fx: *Fixture) !void {
        if (linux.errno(linux.io_uring_register(fx.w.ring.fd, .REGISTER_ENABLE_RINGS, null, 0)) != .SUCCESS)
            return error.Unexpected;
    }

    /// The worker's tick, as its timeout completes.
    fn tick(fx: *Fixture) void {
        fx.w.dispatch(posted(.{ .op = .tick }, negErrno(.TIME), 0));
        fx.w.judgeNow();
    }

    /// The same, once the kernel has had what the laps before it queued.
    fn laterTick(fx: *Fixture) void {
        @import("test_worker.zig").kernelHas(&fx.w);
        fx.tick();
    }

    /// The fixture is child-local and stays heap-resident through scenario
    /// success or error unwinding. Real submissions and forged completions
    /// do not prove quiescence; only process exit reclaims this backing.
    fn inChild(opts: Options, comptime scenario: fn (*Fixture) anyerror!void) !void {
        if (@import("builtin").target.os.tag != .linux) return error.SkipZigTest;
        const pid = linux.fork();
        try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(pid));
        if (pid == 0) {
            const result = runScenario(opts, scenario);
            if (result) |_| {
                linux.exit_group(0);
            } else |err| {
                if (err == error.SkipZigTest) linux.exit_group(77);
                std.debug.print("worker submission child: {s}\n", .{@errorName(err)});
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
                return error.WorkerSubmissionTimedOut;
            }
            sys.sleepMs(1);
        }
        const st: u32 = @bitCast(status);
        try std.testing.expect(linux.W.IFEXITED(st));
        if (linux.W.EXITSTATUS(st) == 77) return error.SkipZigTest;
        try std.testing.expectEqual(@as(u8, 0), linux.W.EXITSTATUS(st));
    }

    fn runScenario(opts: Options, comptime scenario: fn (*Fixture) anyerror!void) !void {
        const fx = try std.heap.page_allocator.create(Fixture);
        try fx.init(opts);
        try scenario(fx);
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
    try Fixture.inChild(.{}, submissionNamesObject);
}

fn submissionNamesObject(fx: *Fixture) !void {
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
    const close_ud = UD{ .op = .udp_send_up, .idx = @intCast(si), .gen = 9 };
    try std.testing.expect(w.submitFor(s, close_ud, close));
    try std.testing.expectEqual(@as(u16, 1), s.refs);
    try std.testing.expectEqual(close_ud.pack(), queued(w, 0).user_data);
    try std.testing.expectEqual(linux.IORING_OP.CLOSE, queued(w, 0).opcode);

    // Preparation runs only after reserving exactly one entry and holding
    // the real reference, and may replace only the aux part of its identity.
    var held_during_prepare = false;
    const Context = struct {
        c: *tcp.Conn,
        observed: *bool,
        fd: sys.fd_t,
        payload: []const u8,
        ud: UD,

        fn build(ctx: @This(), entry: *linux.io_uring_sqe) UD {
            ctx.observed.* = ctx.c.refs == 2;
            entry.prep_send(ctx.fd, ctx.payload, MSG_NOSIGNAL);
            var ud = ctx.ud;
            ud.aux = 3;
            return ud;
        }
    };
    const send_ud = UD{ .op = .tcp_send, .idx = @intCast(ci), .dir = 1, .gen = c.gen };
    const before = w.ring.sq.sqe_tail;
    try std.testing.expect(w.submitForPrepared(c, send_ud, Context{
        .c = c,
        .observed = &held_during_prepare,
        .fd = fx.pair[0],
        .payload = w.br.data(0)[0..1],
        .ud = send_ud,
    }, Context.build));
    try std.testing.expect(held_during_prepare);
    try std.testing.expectEqual(@as(u16, 2), c.refs);
    try std.testing.expectEqual(before +% 1, w.ring.sq.sqe_tail);
    try std.testing.expectEqual(linux.IORING_OP.SEND, queued(w, 0).opcode);
    var final_ud = send_ud;
    final_ud.aux = 3;
    try std.testing.expectEqual(final_ud.pack(), queued(w, 0).user_data);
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
    try Fixture.inChild(.{}, connectionWaitsForEverySubmission);
}

fn connectionWaitsForEverySubmission(fx: *Fixture) !void {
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
    c.dirs[0].send.arrived(tcp.sendEnv(w, ci, 0), 1, 64);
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
    try Fixture.inChild(.{}, zeroCopyWaitsForNotification);
}

fn zeroCopyWaitsForNotification(fx: *Fixture) !void {
    fx.lc.zerocopy_min = 1;
    const w = &fx.w;
    const ci = w.conns.alloc().?;
    const c = w.conns.at(ci);
    c.* = .{ .gen = 4, .state = .active, .fd_c = fx.pair[0], .fd_u = fx.pair[1] };
    c.dirs[0].send.arrived(tcp.sendEnv(w, ci, 0), 0, 128);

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
    try Fixture.inChild(.{}, connectHoldsConnection);
}

fn connectHoldsConnection(fx: *Fixture) !void {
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
    try Fixture.inChild(.{ .proto = .udp }, sessionWaitsForEverySubmission);
}

fn sessionWaitsForEverySubmission(fx: *Fixture) !void {
    const w = &fx.w;

    // A client's first datagram opens a session: its return receive, the
    // datagram's send and the look right before it all name it.
    const client = sys.Addr.parse("127.0.0.1:4000") catch unreachable;
    const n = datagram(w, 0, client, "ping");
    w.dispatch(posted(.{ .op = .udp_recv_listen }, @intCast(n), F_MORE | F_BUFFER));
    try std.testing.expectEqual(@as(u32, 1), w.sessions.live);
    const s = w.sessions.at(0);
    const recv = UD{ .op = .udp_recv_up, .idx = 0, .gen = s.gen };
    const send = UD{ .op = .udp_send_up, .idx = 0, .gen = s.gen, .aux = 0 };
    const look = UD{ .op = .udp_before_ask, .idx = 0, .gen = s.gen };
    try std.testing.expectEqual(recv.pack(), queued(w, 2).user_data);
    try std.testing.expectEqual(look.pack(), queued(w, 1).user_data);
    try std.testing.expectEqual(send.pack(), queued(w, 0).user_data);
    s.asked = true; // an earlier request of the flow has been sent
    // Even queued entries can become real I/O at a later reservation. The
    // child's process exit retains and reclaims the descriptor, not a defer.
    // The backend's reply goes back to the client, in a send that names the
    // session as well.
    w.dispatch(posted(recv, 4, F_MORE | F_BUFFER | (1 << linux.IORING_CQE_BUFFER_SHIFT)));
    const reply = UD{ .op = .udp_send_cli, .idx = 0, .gen = s.gen, .aux = 1 };
    try std.testing.expectEqual(reply.pack(), queued(w, 0).user_data);

    // The socket stays the session's until then: a submission still queued
    // may name it (ADR-0006).
    const fd = s.fd_up;
    udp.closeSession(w, 0);
    try std.testing.expect(cancelQueuedFor(w, recv) != null);
    for ([_]linux.io_uring_cqe{
        posted(look, negErrno(.AGAIN), 0),
        posted(send, 4, 0),
        posted(reply, 4, 0),
    }) |cqe| {
        w.dispatch(cqe);
        try std.testing.expectEqual(udp.State.closing, s.state);
        try std.testing.expectEqual(@as(u32, 1), w.sessions.live);
        try std.testing.expectEqual(fd, s.fd_up);
    }
    w.dispatch(posted(recv, negErrno(.CANCELED), 0));
    try std.testing.expectEqual(udp.State.free, s.state);
    try std.testing.expectEqual(@as(u32, 0), w.sessions.live);
    try std.testing.expectEqual(@as(u32, 64), w.br.available());
}

test "an enforced cell sheds whole what its budgets would exceed and releases each send once, retiring included" {
    try Fixture.inChild(.{
        .proto = .udp,
        .cell = .{ .name = "bulk", .guarantee = .enforced, .overload = .shed, .max_buffers = 2, .max_pending = 3, .max_flows = 1 },
    }, budgetedSession);
}

/// Every send queued for session 0 towards its client, oldest first.
fn queuedReplies(w: *Worker, out: *[8]UD) []UD {
    var n: usize = 0;
    var it = queuedEntries(w);
    while (it.next()) |e| {
        const ud = UD.unpack(e.user_data);
        if (ud.op != .udp_send_cli) continue;
        out[n] = ud;
        n += 1;
    }
    return out[0..n];
}

fn budgetedSession(fx: *Fixture) !void {
    const w = &fx.w;
    const b = &w.shared.budgets;
    try std.testing.expect(b.active);
    const led = &b.ledgers[0];
    const cell = &led.cells[0];
    const down = fx.stats.udp(.down);
    const budget_shed = @backingInt(metrics.UdpRejection.budget);

    // The first datagram opens a binding, which holds the cell's one flow
    // credit, and its send holds a buffer and an operation.
    const client = try sys.Addr.parse("127.0.0.1:4000");
    w.dispatch(posted(.{ .op = .udp_recv_listen }, @intCast(datagram(w, 0, client, "ping")), F_MORE | F_BUFFER));
    try std.testing.expectEqual(@as(u32, 1), w.sessions.live);
    const s = w.sessions.at(0);
    const recv = UD{ .op = .udp_recv_up, .idx = 0, .gen = s.gen };
    const send = UD{ .op = .udp_send_up, .idx = 0, .gen = s.gen, .aux = 0 };
    try std.testing.expect(queuedFor(w, send) != null);
    try std.testing.expectEqual(@as(u32, 1), b.flows[0].live.load(.monotonic));
    try std.testing.expectEqual(@as(u32, 1), cell.held.get());
    try std.testing.expectEqual(@as(u32, 1), cell.pending.get());
    try std.testing.expectEqual(@as(u64, 4), cell.pendingBytes());
    s.asked = true; // an earlier request of the flow has been sent

    // A reply takes the second buffer; a third would exceed max_buffers 2,
    // so it is shed whole: nothing queued, its buffer straight back.
    const shift = linux.IORING_CQE_BUFFER_SHIFT;
    w.dispatch(posted(recv, 4, F_MORE | F_BUFFER | (1 << shift)));
    const tail = w.ring.sq.sqe_tail;
    w.dispatch(posted(recv, 1200, F_MORE | F_BUFFER | (2 << shift)));
    try std.testing.expectEqual(tail, w.ring.sq.sqe_tail);
    try std.testing.expectEqual(@as(u64, 1), down.rejected.counts[budget_shed].get());
    try std.testing.expectEqual(@as(u64, 1), led.shedCount(0, .{ .scope = .cell, .kind = .buffers }));
    try std.testing.expectEqual(@as(u32, 2), w.br.held);
    try std.testing.expectEqual(@as(u32, 2), cell.held.get());

    // An empty reply holds no buffer but is an operation: the third fits
    // max_pending 3, a fourth does not.
    w.dispatch(posted(recv, 0, 0));
    try std.testing.expectEqual(@as(u32, 3), cell.pending.get());
    try std.testing.expectEqual(@as(u32, 2), cell.held.get());
    w.dispatch(posted(recv, 0, 0));
    try std.testing.expectEqual(@as(u64, 2), down.rejected.counts[budget_shed].get());
    try std.testing.expectEqual(@as(u64, 1), led.shedCount(0, .{ .scope = .cell, .kind = .pending }));
    try std.testing.expectEqual(@as(u32, 3), cell.pending.getPeak());
    try std.testing.expectEqual(@as(u64, 2), fx.stats.udp_dropped.get());

    // The parent is full as well as the flow pool. The send is shed
    // before claiming any flow credit: no second rejection for cell_flows.
    const other = try sys.Addr.parse("127.0.0.1:4001");
    w.dispatch(posted(.{ .op = .udp_recv_listen }, @intCast(datagram(w, 3, other, "x")), F_MORE | F_BUFFER | (3 << shift)));
    try std.testing.expectEqual(@as(u64, 0), fx.stats.udp_flows_refused.get(.cell_flows));
    try std.testing.expectEqual(@as(u64, 0), b.flows[0].refused.load(.monotonic));
    try std.testing.expectEqual(@as(u64, 1), fx.stats.udp(.up).rejected.get(.budget));
    try std.testing.expectEqual(@as(u32, 1), w.sessions.live);
    try std.testing.expectEqual(@as(u32, 2), w.br.held);

    // Retire the binding with every send still out: its buffers, operations
    // and flow credit stay charged, each released by its own completion.
    var replies_buf: [8]UD = undefined;
    const replies = queuedReplies(w, &replies_buf);
    try std.testing.expectEqual(@as(usize, 2), replies.len);
    udp.closeSession(w, 0);
    try std.testing.expectEqual(@as(u32, 1), b.flows[0].live.load(.monotonic));
    try std.testing.expectEqual(@as(u32, 3), cell.pending.get());
    w.dispatch(posted(.{ .op = .udp_before_ask, .idx = 0, .gen = s.gen }, negErrno(.AGAIN), 0));
    w.dispatch(posted(send, 4, 0));
    try std.testing.expectEqual(@as(u32, 2), cell.pending.get());
    try std.testing.expectEqual(@as(u32, 1), cell.held.get());
    w.dispatch(posted(replies[0], 4, 0));
    w.dispatch(posted(replies[1], 0, 0));
    try std.testing.expectEqual(@as(u32, 0), cell.pending.get());
    try std.testing.expectEqual(@as(u32, 0), cell.held.get());
    try std.testing.expectEqual(@as(u64, 0), cell.pendingBytes());
    // Send capacity is now available, but retirement still owns the
    // flow credit. The same client is refused exactly once at that limit.
    w.dispatch(posted(.{ .op = .udp_recv_listen }, @intCast(datagram(w, 4, other, "x")), F_MORE | F_BUFFER | (4 << shift)));
    try std.testing.expectEqual(@as(u64, 1), fx.stats.udp_flows_refused.get(.cell_flows));
    try std.testing.expectEqual(@as(u64, 1), b.flows[0].refused.load(.monotonic));
    try std.testing.expectEqual(@as(u32, 1), b.flows[0].live.load(.monotonic));
    w.dispatch(posted(recv, negErrno(.CANCELED), 0));
    try std.testing.expectEqual(udp.State.free, s.state);
    try std.testing.expectEqual(@as(u32, 0), b.flows[0].live.load(.monotonic));
    try std.testing.expectEqual(@as(u32, 64), w.br.available());
    // The listener's own levels came back as its cell's did.
    try std.testing.expectEqual(@as(u32, 0), led.listeners[0].pending.get());
    try std.testing.expectEqual(@as(u32, 0), led.listeners[0].held.get());

    // The credit is back: the refused client is admitted now.
    w.dispatch(posted(.{ .op = .udp_recv_listen }, @intCast(datagram(w, 5, other, "x")), F_MORE | F_BUFFER | (5 << shift)));
    try std.testing.expectEqual(@as(u32, 1), w.sessions.live);
    try std.testing.expectEqual(@as(u32, 1), b.flows[0].live.load(.monotonic));
}

// #185. A datagram zl4 sheds for a budget of its own is one its peer sent:
// a flow that only loses datagrams to the cell's overload is not silent, and
// ending it as idle would hand its next datagram to a new flow.
test "a UDP flow whose datagrams are shed for its cell's budget does not idle out" {
    try Fixture.inChild(.{ .proto = .udp, .cell = .{ .name = "bulk", .guarantee = .enforced, .overload = .shed, .max_buffers = 1 } }, shedIsNotIdle);
}

fn shedIsNotIdle(fx: *Fixture) !void {
    const w = &fx.w;
    fx.lc.idle_timeout_ms = 100;
    const client = try sys.Addr.parse("127.0.0.1:4000");
    const shift = linux.IORING_CQE_BUFFER_SHIFT;
    w.dispatch(posted(.{ .op = .udp_recv_listen }, @intCast(datagram(w, 0, client, "ping")), F_MORE | F_BUFFER));
    const s = w.sessions.at(0);
    s.asked = true; // the request has been sent; its completion is still out
    const recv = UD{ .op = .udp_recv_up, .idx = 0, .gen = s.gen };

    // The request holds the cell's one buffer: a reply, then another request,
    // are shed, each 80 ms after the last thing heard.
    w.now += 80;
    w.dispatch(posted(recv, 4, F_MORE | F_BUFFER | (1 << shift)));
    w.now += 80;
    fx.laterTick();
    try std.testing.expectEqual(udp.State.open, s.state);
    w.dispatch(posted(.{ .op = .udp_recv_listen }, @intCast(datagram(w, 2, client, "more")), F_MORE | F_BUFFER | (2 << shift)));
    w.now += 80;
    fx.laterTick();
    try std.testing.expectEqual(udp.State.open, s.state);
    try std.testing.expectEqual(@as(u64, 1), fx.stats.udp(.down).rejected.get(.budget));
    try std.testing.expectEqual(@as(u64, 1), fx.stats.udp(.up).rejected.get(.budget));

    // Silent since: it ends on time.
    w.now += 80;
    fx.laterTick();
    try std.testing.expectEqual(udp.State.closing, s.state);
    try std.testing.expectEqual(@as(u64, 1), fx.stats.timeouts.get());
}

// #185 and #187 read one time: what is shed keeps the flow from idling out,
// and its port rests from the last datagram seen, never from an earlier one.
const LastSeen = enum { shed_reply, shed_request, late_send };

test "the port of a flow that idles out rests from its last datagram, one shed or sent late included" {
    inline for (comptime std.enums.values(LastSeen)) |last| {
        try Fixture.inChild(.{ .proto = .udp, .cell = .{ .name = "bulk", .guarantee = .enforced, .overload = .shed, .max_buffers = 1 } }, struct {
            fn scenario(fx: *Fixture) !void {
                try restsFromLastSeen(fx, last);
            }
        }.scenario);
    }
}

fn restsFromLastSeen(fx: *Fixture, last: LastSeen) !void {
    const w = &fx.w;
    const shift = linux.IORING_CQE_BUFFER_SHIFT;
    fx.lc.idle_timeout_ms = 100;
    fx.shared.ports = .{ .after_ms = 60_000 };
    try w.ports.init(&fx.shared.ports);
    const recv, const look, const request = try opensFlow(w, 4000, 0);
    w.dispatch(posted(look, negErrno(.AGAIN), 0));
    var seen = w.now;
    switch (last) {
        .shed_reply => {
            w.dispatch(posted(request, 4, 0));
            w.now += 80;
            w.dispatch(posted(recv, 4, F_MORE | F_BUFFER | (1 << shift)));
            w.now += 80;
            w.dispatch(posted(recv, 4, F_MORE | F_BUFFER | (2 << shift)));
            try std.testing.expectEqual(@as(u64, 1), fx.stats.udp(.down).rejected.get(.budget));
            seen = w.now;
        },
        .shed_request => {
            w.now += 80;
            const client = try sys.Addr.parse("127.0.0.1:4000");
            w.dispatch(posted(.{ .op = .udp_recv_listen }, @intCast(datagram(w, 1, client, "more")), F_MORE | F_BUFFER | (1 << shift)));
            try std.testing.expectEqual(@as(u64, 1), fx.stats.udp(.up).rejected.get(.budget));
            w.dispatch(posted(request, 4, 0));
            seen = w.now;
        },
        .late_send => {},
    }
    w.now += 90;
    fx.laterTick();
    try std.testing.expectEqual(udp.State.open, w.sessions.at(0).state);
    w.now += 90;
    fx.laterTick();
    try std.testing.expectEqual(udp.State.closing, w.sessions.at(0).state);
    try std.testing.expectEqual(@as(u64, 1), fx.stats.timeouts.get());
    if (last == .late_send) {
        // The kernel had held the request back.
        w.now += 5_000;
        w.dispatch(posted(request, 4, 0));
        seen = w.now;
    }
    if (last == .shed_reply) w.dispatch(posted(.{ .op = .udp_send_cli, .idx = recv.idx, .gen = recv.gen, .aux = 1 }, 4, 0));
    w.dispatch(posted(recv, negErrno(.CANCELED), 0));
    try std.testing.expectEqual(@as(u32, 0), w.sessions.live);
    w.now = seen + 59_990;
    udp.freePorts(w, 2);
    try std.testing.expectEqual(@as(i64, 1), fx.stats.udp_ports_resting.get());
    w.now = seen + 60_020;
    udp.freePorts(w, 2);
    try std.testing.expectEqual(@as(i64, 0), fx.stats.udp_ports_resting.get());
}

// What a refused flow costs in the kernel is the wire suite's to show
// (udp_admission_pressure). Here: a flow refused without asking is counted as
// one the kernel refused and holds nothing, and only its own address family's
// searches refuse it.
test "a new UDP flow is refused as source, once, while its own family's port searches are rested for" {
    try Fixture.inChild(.{ .proto = .udp }, udpSearchRested);
}

fn udpSearchRested(fx: *Fixture) !void {
    const w = &fx.w;
    const now = sys.nowNs();
    w.port_searches[1].asked(now, now + 8 * std.time.ns_per_ms, false);
    const n = datagram(w, 0, try sys.Addr.parse("127.0.0.1:4000"), "ping");
    w.dispatch(posted(.{ .op = .udp_recv_listen }, @intCast(n), F_MORE | F_BUFFER));
    try std.testing.expectEqual(@as(u64, 1), fx.stats.udp_sessions_opened.get());
    try std.testing.expectEqual(@as(u64, 0), fx.stats.udp_dropped.get());

    w.port_searches[0].asked(now, now + 8 * std.time.ns_per_ms, false);
    const sqes = fx.stats.sqes.get();
    const refused = datagram(w, 1, try sys.Addr.parse("127.0.0.1:4001"), "ping");
    w.dispatch(posted(.{ .op = .udp_recv_listen }, @intCast(refused), F_MORE | F_BUFFER | (1 << linux.IORING_CQE_BUFFER_SHIFT)));
    try std.testing.expectEqual(@as(u64, 1), fx.stats.udp_flows_refused.get(.source));
    try std.testing.expectEqual(@as(u64, 1), fx.stats.udp_source_unavailable.get());
    try std.testing.expectEqual(@as(u64, 1), fx.stats.udp(.up).rejected.get(.admission));
    try std.testing.expectEqual(@as(u64, 1), fx.stats.udp_dropped.get());
    try std.testing.expectEqual(@as(u64, 0), fx.stats.connect_failed.get());
    try std.testing.expectEqual(@as(u64, 1), fx.stats.udp_sessions_opened.get());
    try std.testing.expectEqual(sqes, fx.stats.sqes.get());
    try std.testing.expectEqual(@as(u32, 1), w.sessions.live);
    try std.testing.expectEqual(@as(u32, 1), w.br.held); // the first flow's request
}

// #171. Where the kernel finds a port only after a long search, the free ports
// are few and may be neighbours: the next flow tries the port behind it first.
// How long a search takes is the wire suite's to show (udp_admission_pressure).
const Guess = struct {
    fx: *Fixture,
    /// Eight neighbouring ports outside the kernel's own range, all free.
    at: u16,
    flows: u16 = 0,

    fn init(fx: *Fixture) !Guess {
        var at: u16 = 20_000;
        next: while (at < 30_000) : (at += 8) {
            for (at..at + 8) |p| {
                const fd = try sys.makeDatagramUpstream(sys.Addr.AF_INET, .{});
                defer sys.closeFd(fd);
                if (!sys.bindPort(fd, sys.Addr.AF_INET, @intCast(p))) continue :next;
            }
            break;
        }
        fx.shared.automatic_ports = .{ .range = .{ .lo = at, .hi = at + 5 } };
        return .{ .fx = fx, .at = at };
    }

    /// As after a long search that found `port`.
    fn found(g: *Guess, family: usize, port: u16) void {
        g.fx.w.port_neighbours[family] = .{};
        g.fx.w.port_neighbours[family].found(port, true);
    }

    /// The source port of one more flow.
    fn flow(g: *Guess) !u16 {
        const w = &g.fx.w;
        g.flows += 1;
        var client = try sys.Addr.parse("127.0.0.1:1");
        client.port = 4000 + g.flows;
        const bid = g.flows;
        const n = datagram(w, bid, client, "ping");
        const si = w.sessions.live;
        w.dispatch(posted(.{ .op = .udp_recv_listen }, @intCast(n), F_MORE | F_BUFFER | (@as(u32, bid) << linux.IORING_CQE_BUFFER_SHIFT)));
        try std.testing.expectEqual(@as(u64, g.flows), g.fx.stats.udp_sessions_opened.get());
        const fd = w.sessions.at(si).fd_up;
        // Connected to the backend, whoever chose the port.
        try std.testing.expect((try sys.peerAddr(fd)).eql(g.fx.servers[0].addr));
        return (try sys.localAddr(fd)).port;
    }

    /// One more flow's port is the kernel's own choice: its range is not `at`'s.
    fn kernels(g: *Guess) !void {
        const port = try g.flow();
        try std.testing.expect(port < g.at or port >= g.at + 8);
    }
};

const guessing = Fixture.Options{ .proto = .udp, .sessions = 16, .sq_entries = 128 };

test "after a long search new flows take the ports behind the one it found, in turn, until one is taken or the range ends" {
    try Fixture.inChild(guessing, neighboursInTurn);
}

fn neighboursInTurn(fx: *Fixture) !void {
    var g = try Guess.init(fx);
    const at = g.at;
    // No search before: the kernel is asked.
    try g.kernels();
    const other = try sys.makeDatagramUpstream(sys.Addr.AF_INET, .{});
    try std.testing.expect(sys.bindPort(other, sys.Addr.AF_INET, at + 3));
    // Ports are short: whatever counts as a long search is rested for.
    fx.w.port_searches[0].short_until = std.math.maxInt(u64);
    g.found(0, at);
    try std.testing.expectEqual(at + 1, try g.flow());
    try std.testing.expectEqual(at + 2, try g.flow());
    try std.testing.expectEqual(@as(u64, 0), fx.w.port_searches[0].ask_at); // no search, however long it took
    fx.w.port_searches[0].short_until = 0;
    // The next is another program's. The flow gets a port all the same, on
    // the socket it has, and the guess is spent.
    try g.kernels();
    try g.kernels();
    // The last port of the range is one, and there is none behind it.
    g.found(0, at + 4);
    try std.testing.expectEqual(at + 5, try g.flow());
    try g.kernels();
    g.found(0, 65535);
    try g.kernels();
    try std.testing.expectEqual(@as(u64, 0), fx.stats.udp_dropped.get());
}

test "a reserved port is never guessed, and none is while the automatic ports are unknown" {
    try Fixture.inChild(guessing, reservedIsNotGuessed);
}

fn reservedIsNotGuessed(fx: *Fixture) !void {
    var g = try Guess.init(fx);
    const reserved = g.at + 2;
    fx.shared.automatic_ports.reserved[reserved >> 6] |= @as(u64, 1) << @truncate(reserved);
    g.found(0, g.at);
    try std.testing.expectEqual(g.at + 1, try g.flow());
    try g.kernels();
    fx.shared.automatic_ports = .{};
    g.found(0, g.at + 2);
    try g.kernels();
}

test "IPv4's and IPv6's guesses are apart, and an IPv4-mapped backend's flow uses IPv6's" {
    try Fixture.inChild(guessing, guessesByFamily);
}

fn guessesByFamily(fx: *Fixture) !void {
    var g = try Guess.init(fx);
    g.found(1, g.at);
    try g.kernels(); // IPv4's: none
    fx.servers[0].addr = try sys.Addr.parse("[::ffff:127.0.0.1]:9");
    try std.testing.expectEqual(g.at + 1, try g.flow());
    const six = try sys.socket(sys.Addr.AF_INET6, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC, 0);
    sys.bind(six, try sys.Addr.parse("[::1]:0")) catch return; // no IPv6 here
    fx.servers[0].addr = try sys.Addr.parse("[::1]:9");
    try std.testing.expectEqual(g.at + 2, try g.flow());
    g.found(0, g.at + 3);
    fx.servers[0].addr = try sys.Addr.parse("127.0.0.1:9");
    try std.testing.expectEqual(g.at + 4, try g.flow());
}

test "a port the table knows to be too young is not guessed, so it costs a flow neither a try nor the last resting place" {
    try Fixture.inChild(guessing, youngNeighbourIsNotGuessed);
}

fn youngNeighbourIsNotGuessed(fx: *Fixture) !void {
    var g = try Guess.init(fx);
    const w = &fx.w;
    const table = try std.heap.page_allocator.create(reuse.Table);
    @memset(std.mem.asBytes(table), 0);
    const in_use = std.math.maxInt(u64);
    // In use over IPv4 by a run that is gone.
    for ([_]u16{ g.at + 1, g.at + 4 }) |p| table.ports[0][p].store(in_use, .monotonic);
    // One more port may rest, and then no flow gets one.
    fx.shared.ports = .{ .after_ms = 60_000, .limit = 1, .table = table };
    try w.ports.init(&fx.shared.ports);
    g.found(0, g.at);
    try g.kernels();
    try std.testing.expectEqual(@as(u32, 0), w.ports.count());
    try std.testing.expectEqual(@as(u64, 0), fx.stats.udp_flows_refused.get(.reuse_distance));
    const other = try sys.makeDatagramUpstream(sys.Addr.AF_INET, .{});
    try std.testing.expect(sys.bindPort(other, sys.Addr.AF_INET, g.at + 1));
    sys.closeFd(other);
    // One that is not too young is, and is marked as any other.
    g.found(0, g.at + 1);
    try std.testing.expectEqual(g.at + 2, try g.flow());
    try std.testing.expectEqual(@as(u64, in_use), table.ports[0][g.at + 2].load(.monotonic));
    // A mapped backend's datagrams are IPv4, and so is its port's last use;
    // IPv6 has one of its own.
    fx.servers[0].addr = try sys.Addr.parse("[::ffff:127.0.0.1]:9");
    g.found(1, g.at + 3);
    try g.kernels();
    try std.testing.expectEqual(@as(u32, 0), w.ports.count());
    const six = try sys.socket(sys.Addr.AF_INET6, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC, 0);
    sys.bind(six, try sys.Addr.parse("[::1]:0")) catch return; // no IPv6 here
    fx.servers[0].addr = try sys.Addr.parse("[::1]:9");
    g.found(1, g.at + 3);
    try std.testing.expectEqual(g.at + 4, try g.flow());
}

// What is on a flow's upstream socket before its first request is no reply.
// The kernel's side of it, real strays against the real binary, is the wire
// suite's (udp_early_datagram).
test "a datagram received before a flow's first request was sent is dropped as early and ends the flow, and one after it is relayed" {
    try Fixture.inChild(.{ .proto = .udp }, udpEarlyDatagram);
}

/// Open client `port`'s flow with a request in buffer `bid`: the return
/// receive, the look and the request it queued, in that order.
fn opensFlow(w: *Worker, port: u16, bid: u16) ![3]UD {
    var client = try sys.Addr.parse("127.0.0.1:1");
    client.port = port;
    const n = datagram(w, bid, client, "ping");
    w.dispatch(posted(.{ .op = .udp_recv_listen }, @intCast(n), F_MORE | F_BUFFER | (@as(u32, bid) << linux.IORING_CQE_BUFFER_SHIFT)));
    const out: [3]UD = .{ UD.unpack(queued(w, 2).user_data), UD.unpack(queued(w, 1).user_data), UD.unpack(queued(w, 0).user_data) };
    for (out, [_]Op{ .udp_recv_up, .udp_before_ask, .udp_send_up }) |ud, op| try std.testing.expectEqual(op, ud.op);
    // The look waits for nothing and takes no buffer.
    const look = queued(w, 1);
    try std.testing.expectEqual(linux.IORING_OP.RECV, look.opcode);
    try std.testing.expectEqual(@as(u32, 0), look.len);
    try std.testing.expectEqual(@as(u8, 0), look.flags & linux.IOSQE_BUFFER_SELECT);
    try std.testing.expectEqual(@as(u32, linux.MSG.DONTWAIT | linux.MSG.TRUNC), look.rw_flags);
    return out;
}

fn udpEarlyDatagram(fx: *Fixture) !void {
    const w = &fx.w;
    const down = fx.stats.udp(.down);
    const shift = linux.IORING_CQE_BUFFER_SHIFT;

    // Before the request's completion, an empty one: dropped, and the flow
    // with it, for what is behind it could be anything.
    const recv, const look, const request = try opensFlow(w, 4000, 0);
    w.dispatch(posted(recv, 0, 0));
    try std.testing.expectEqual(@as(u64, 1), down.rejected.get(.early));
    try std.testing.expectEqual(@as(i64, 0), fx.stats.udp_sessions_active.get());
    w.dispatch(posted(look, 5, 0));
    try std.testing.expectEqual(@as(u64, 1), down.rejected.get(.closing));
    w.dispatch(posted(request, 4, 0));
    try std.testing.expectEqual(@as(u64, 2), down.received.get());
    try std.testing.expectEqual(@as(u64, 2), fx.stats.udp_dropped.get());
    try std.testing.expectEqual(@as(i64, 0), down.pending.get());
    try std.testing.expectEqual(@as(u32, 0), w.br.held);
    try std.testing.expectEqual(@as(u32, 0), w.sessions.live);

    // Only the look sees it: the receive found no buffer.
    const recv2, const look2, const request2 = try opensFlow(w, 4000, 1);
    w.dispatch(posted(recv2, negErrno(.NOBUFS), 0));
    try std.testing.expectEqual(@as(i64, 1), fx.stats.udp_sessions_active.get());
    w.dispatch(posted(look2, 5, 0));
    try std.testing.expectEqual(@as(u64, 2), down.rejected.get(.early));
    try std.testing.expectEqual(@as(i64, 0), fx.stats.udp_sessions_active.get());
    w.dispatch(posted(request2, 4, 0));

    // Nothing there: what comes after the request is a reply, and the flow's
    // next request goes without a look.
    const recv3, const look3, const request3 = try opensFlow(w, 4001, 2);
    w.dispatch(posted(look3, negErrno(.AGAIN), 0));
    w.dispatch(posted(request3, 4, 0));
    w.dispatch(posted(recv3, 4, F_MORE | F_BUFFER | (3 << shift)));
    try std.testing.expectEqual(@as(i64, 1), down.pending.get());
    try std.testing.expectEqual(@as(u64, 2), down.rejected.get(.early));
    const sqes = fx.stats.sqes.get();
    const again = datagram(w, 4, try sys.Addr.parse("127.0.0.1:4001"), "more");
    w.dispatch(posted(.{ .op = .udp_recv_listen }, @intCast(again), F_MORE | F_BUFFER | (4 << shift)));
    try std.testing.expectEqual(sqes + 1, fx.stats.sqes.get());
}

test "a look that failed ends the flow, and what waited on its socket is no reply" {
    try Fixture.inChild(.{ .proto = .udp }, udpFailedLook);
}

fn udpFailedLook(fx: *Fixture) !void {
    const w = &fx.w;
    const down = fx.stats.udp(.down);
    // The receive found no buffer; the look could not be made; the request
    // was sent all the same.
    const recv, const look, const request = try opensFlow(w, 4000, 0);
    w.dispatch(posted(look, negErrno(.NOMEM), 0));
    w.dispatch(posted(request, 4, 0));
    // What was there all along is received once a buffer is back.
    w.dispatch(posted(recv, 5, F_MORE | F_BUFFER | (1 << linux.IORING_CQE_BUFFER_SHIFT)));
    try std.testing.expectEqual(@as(u64, 0), fx.stats.udp_packets_down.get());
    try std.testing.expectEqual(@as(u64, 0), down.rejected.get(.early));
    try std.testing.expectEqual(@as(u64, 1), down.rejected.get(.closing));
    try std.testing.expectEqual(@as(i64, 0), fx.stats.udp_sessions_active.get());
    try std.testing.expectEqual(@as(u64, 1), fx.stats.io_errors.get());
    // The client's next datagram opens a flow of its own.
    _ = try opensFlow(w, 4000, 2);
    try std.testing.expectEqual(@as(u64, 2), fx.stats.udp_sessions_opened.get());
}

// #171's look and #187's rest: the look says nothing about the port. The flow
// it ended may still send its request, and the port rests from that.
test "a flow ended by a look that failed rests its port from its request, however late the kernel sent it" {
    try Fixture.inChild(.{ .proto = .udp }, failedLookRestsPort);
}

fn failedLookRestsPort(fx: *Fixture) !void {
    const w = &fx.w;
    fx.shared.ports = .{ .after_ms = 60_000 };
    try w.ports.init(&fx.shared.ports);
    const recv, const look, const request = try opensFlow(w, 4000, 0);
    const port = (try sys.localAddr(w.sessions.at(0).fd_up)).port;
    w.dispatch(posted(look, negErrno(.NOMEM), 0));
    try std.testing.expectEqual(udp.State.closing, w.sessions.at(0).state);
    w.now += 50_000;
    w.dispatch(posted(request, 4, 0));
    w.dispatch(posted(recv, negErrno(.CANCELED), 0));
    try std.testing.expectEqual(@as(u32, 0), w.sessions.live);
    try std.testing.expectEqual(@as(i64, 1), fx.stats.udp_ports_resting.get());
    const other = try sys.makeDatagramUpstream(sys.Addr.AF_INET, .{});
    w.now += 59_900;
    udp.freePorts(w, 2);
    try std.testing.expectError(error.Sys, sys.bind(other, .{ .family = sys.Addr.AF_INET, .port = port }));
    w.now += 200;
    udp.freePorts(w, 2);
    try std.testing.expectEqual(@as(i64, 0), fx.stats.udp_ports_resting.get());
    try sys.bind(other, .{ .family = sys.Addr.AF_INET, .port = port });
}

test "a first request the kernel did not send leaves the flow unasked: the next one looks again" {
    try Fixture.inChild(.{ .proto = .udp }, udpUnsentFirstRequest);
}

fn udpUnsentFirstRequest(fx: *Fixture) !void {
    const w = &fx.w;
    _, const look, const request = try opensFlow(w, 4000, 0);
    w.dispatch(posted(look, negErrno(.AGAIN), 0));
    w.dispatch(posted(request, negErrno(.MSGSIZE), 0));
    const n = datagram(w, 1, try sys.Addr.parse("127.0.0.1:4000"), "ping");
    w.dispatch(posted(.{ .op = .udp_recv_listen }, @intCast(n), F_MORE | F_BUFFER | (1 << linux.IORING_CQE_BUFFER_SHIFT)));
    try std.testing.expectEqual(Op.udp_before_ask, UD.unpack(queued(w, 1).user_data).op);
    try std.testing.expectEqual(@as(u64, 1), fx.stats.udp_sessions_opened.get());
}

// #187. A replaced binding retires until its last completion, charged to
// its flow and cell all the while. A move that would retire one more than
// the flow's declared limit waits, however few bindings are open, and goes
// once that last completion has freed the old generation's slot.
test "a move waits while its flow's replaced generation still retires, and goes once its last completion frees it" {
    try Fixture.inChild(.{
        .proto = .udp,
        .backends = 2,
        .sessions = 4,
        .sq_entries = 32,
        .cell = .{ .name = "svc", .guarantee = .enforced, .max_flows = 8, .flow_max_retiring = 1 },
    }, retiringGenerationWaits);
}

fn retiringGenerationWaits(fx: *Fixture) !void {
    const w = &fx.w;
    const b = &w.shared.budgets;
    const led = &b.ledgers[0];
    const cell = &led.cells[0];
    const shift = linux.IORING_CQE_BUFFER_SHIFT;
    const listen = UD{ .op = .udp_recv_listen };

    // A flow opens on the first backend, and its backend's reply is queued
    // towards the client: the generation owes a send.
    const client = try sys.Addr.parse("127.0.0.1:4000");
    w.dispatch(posted(listen, @intCast(datagram(w, 0, client, "ping")), F_MORE | F_BUFFER));
    const s0 = w.sessions.at(0);
    try std.testing.expectEqual(@as(u16, 0), s0.backend);
    w.dispatch(posted(.{ .op = .udp_before_ask, .idx = 0, .gen = s0.gen }, negErrno(.AGAIN), 0));
    s0.asked = true; // an earlier request of the flow has been sent
    const recv0 = UD{ .op = .udp_recv_up, .idx = 0, .gen = s0.gen };
    const send0 = UD{ .op = .udp_send_up, .idx = 0, .gen = s0.gen, .aux = 0 };
    w.dispatch(posted(recv0, 4, F_MORE | F_BUFFER | (1 << shift)));
    var replies_buf: [8]UD = undefined;
    const replies = queuedReplies(w, &replies_buf);
    try std.testing.expectEqual(@as(usize, 1), replies.len);
    const reply0 = replies[0];
    try std.testing.expectEqual(@as(u32, 1), cell.active.get());
    try std.testing.expectEqual(@as(u32, 0), cell.retiring.get());
    try std.testing.expectEqual(@as(i64, 3), fx.stats.udp_sessions_allocatable.get());

    // The first move commits; generation 0 retires with its sends out, and
    // keeps its slot, flow credit and charges.
    const s1i = try udp.replaceSession(w, 0, 0);
    const s1 = w.sessions.at(s1i);
    try std.testing.expectEqual(@as(u16, 1), s1.backend);
    try std.testing.expectEqual(udp.State.closing, s0.state);
    try std.testing.expectEqual(@as(u32, 1), cell.active.get());
    try std.testing.expectEqual(@as(u32, 1), cell.retiring.get());
    try std.testing.expectEqual(@as(i64, 1), fx.stats.udp_sessions_active.get());
    try std.testing.expectEqual(@as(i64, 1), fx.stats.udp_sessions_retiring.get());
    try std.testing.expectEqual(@as(i64, 2), fx.stats.udp_sessions_allocatable.get());
    try std.testing.expectEqual(@as(u32, 2), b.flows[0].live.load(.monotonic));
    try std.testing.expectEqual(@as(u32, 1), led.flowRetiring(s1i));

    // The second move waits for it: nothing is taken or queued, the flow
    // keeps the binding it has.
    const tail = w.ring.sq.sqe_tail;
    try std.testing.expectError(error.Deferred, udp.replaceSession(w, s1i, 0));
    try std.testing.expectEqual(tail, w.ring.sq.sqe_tail);
    try std.testing.expectEqual(udp.State.open, s1.state);
    try std.testing.expectEqual(@as(u32, 2), w.sessions.live);
    try std.testing.expectEqual(@as(u64, 1), fx.stats.udp_moves_refused.get(.retiring));
    try std.testing.expectEqual(@as(u64, 1), led.movesDeferred(0, .flow));
    try std.testing.expectEqual(@as(u64, 0), fx.stats.udp_flows_refused.get(.sessions));

    // An unrelated flow opens and ends, its last completion frees its slot:
    // the active count falls and a slot is free. The flow still waits.
    const other = try sys.Addr.parse("127.0.0.1:4001");
    w.dispatch(posted(listen, @intCast(datagram(w, 2, other, "x")), F_MORE | F_BUFFER | (2 << shift)));
    const s2 = w.sessions.at(2);
    try std.testing.expectEqual(udp.State.open, s2.state);
    try std.testing.expectEqual(@as(u32, 2), cell.active.get());
    udp.closeSession(w, 2);
    w.dispatch(posted(.{ .op = .udp_before_ask, .idx = 2, .gen = s2.gen }, negErrno(.AGAIN), 0));
    w.dispatch(posted(.{ .op = .udp_send_up, .idx = 2, .gen = s2.gen, .aux = 2 }, 1, 0));
    w.dispatch(posted(.{ .op = .udp_recv_up, .idx = 2, .gen = s2.gen }, negErrno(.CANCELED), 0));
    try std.testing.expectEqual(udp.State.free, s2.state);
    try std.testing.expectEqual(@as(u32, 1), cell.active.get());
    try std.testing.expectEqual(@as(i64, 2), fx.stats.udp_sessions_allocatable.get());
    try std.testing.expectError(error.Deferred, udp.replaceSession(w, s1i, 0));
    try std.testing.expectEqual(@as(u64, 2), led.movesDeferred(0, .flow));

    // Generation 0's completions: only the last one ends its retirement and
    // returns what it was charged.
    w.dispatch(posted(send0, 4, 0));
    w.dispatch(posted(reply0, 4, 0));
    try std.testing.expectEqual(@as(u32, 1), cell.retiring.get());
    try std.testing.expectEqual(@as(i64, 1), fx.stats.udp_sessions_retiring.get());
    try std.testing.expectEqual(@as(u32, 2), b.flows[0].live.load(.monotonic));
    w.dispatch(posted(recv0, negErrno(.CANCELED), 0));
    try std.testing.expectEqual(udp.State.free, s0.state);
    try std.testing.expectEqual(@as(u32, 0), cell.retiring.get());
    try std.testing.expectEqual(@as(i64, 0), fx.stats.udp_sessions_retiring.get());
    try std.testing.expectEqual(@as(i64, 3), fx.stats.udp_sessions_allocatable.get());
    try std.testing.expectEqual(@as(u32, 1), b.flows[0].live.load(.monotonic));
    try std.testing.expectEqual(@as(u32, 0), led.flowRetiring(s1i));

    // Now the same flow moves.
    const s3i = try udp.replaceSession(w, s1i, 0);
    try std.testing.expectEqual(@as(u16, 0), w.sessions.at(s3i).backend);
    try std.testing.expectEqual(@as(u64, 2), fx.stats.udp_sessions_moved.get());
    try std.testing.expectEqual(@as(u64, 4), fx.stats.udp_moves_attempted.get());
    try std.testing.expectEqual(@as(u64, 2), fx.stats.udp_moves_deferred.get());
    try std.testing.expectEqual(@as(u64, 2), fx.stats.udp_moves_refused.get(.retiring));
}

// #187. A port's rest counts from the last datagram on it, by this clock. A
// lap goes on for as long as there are completions, those posted while it ran
// included, so a clock read once a lap would date them before they happened.
test "a batch copied late in a lap is dated when it was copied, not when the lap began" {
    try Fixture.inChild(.{ .proto = .udp }, laterBatchIsLater);
}

fn laterBatchIsLater(fx: *Fixture) !void {
    const w = &fx.w;
    var cqes: [4]linux.io_uring_cqe = undefined;
    var last: u64 = 0;
    for (0..2) |_| {
        const e = w.sqe().?;
        e.prep_nop();
        e.user_data = (UD{ .op = .ignore }).pack();
        _ = try w.ring.submit_and_wait(1);
        const posted_at = sys.nowMs();
        try std.testing.expectEqual(@as(usize, 1), w.nextBatch(&cqes).len);
        try std.testing.expect(w.now >= posted_at and w.now > last);
        last = w.now;
        sys.sleepMs(30); // the batch takes its time
    }
}

// #187. The end of a binding is not the end of its source port: the slot and
// the flow credit go back at the last completion, the port only once it has
// been silent for the reuse distance. Meanwhile it is no session, is charged
// to its cell, and is refused as what it is, never as a backend's failure.
test "an ended flow's port rests after its slot is free, and new flows wait for it at the cell's limit of ports" {
    try Fixture.inChild(.{
        .proto = .udp,
        .sq_entries = 32,
        .cell = .{ .name = "svc", .guarantee = .enforced, .max_source_ports = 1 },
    }, portRestsAfterItsFlow);
}

fn portRestsAfterItsFlow(fx: *Fixture) !void {
    const w = &fx.w;
    const cell = &w.shared.budgets.ledgers[0].cells[0];
    fx.shared.ports = .{ .after_ms = 60_000 };
    try w.ports.init(&fx.shared.ports);
    const opened = &fx.stats.udp_sessions_opened;
    const refused = &fx.stats.udp_flows_refused;

    const recv, const look, const request = try opensFlow(w, 4000, 0);
    w.dispatch(posted(look, negErrno(.AGAIN), 0));
    w.dispatch(posted(request, 4, 0));
    // The cell may have one port, and its open flow has it.
    const listen = UD{ .op = .udp_recv_listen };
    const shift = linux.IORING_CQE_BUFFER_SHIFT;
    const client = try sys.Addr.parse("127.0.0.1:4001");
    w.dispatch(posted(listen, @intCast(datagram(w, 4, client, "ping")), F_MORE | F_BUFFER | (4 << shift)));
    try std.testing.expectEqual(@as(u64, 1), refused.get(.reuse_distance));
    const port = (try sys.localAddr(w.sessions.at(0).fd_up)).port;
    udp.closeSession(w, 0);
    try std.testing.expectEqual(@as(i64, 0), fx.stats.udp_ports_resting.get());
    w.dispatch(posted(recv, negErrno(.CANCELED), 0));
    try std.testing.expectEqual(@as(u32, 0), w.sessions.live);
    try std.testing.expectEqual(@as(i64, 0), fx.stats.udp_sessions_retiring.get());
    try std.testing.expectEqual(@as(i64, 1), fx.stats.udp_ports_resting.get());
    try std.testing.expectEqual(@as(u32, 1), cell.ports.get());
    const other = try sys.makeDatagramUpstream(sys.Addr.AF_INET, .{});
    try std.testing.expectError(error.Sys, sys.bind(other, .{ .family = sys.Addr.AF_INET, .port = port }));

    // It rests, and is still the cell's one: the next flow is refused, once.
    w.dispatch(posted(listen, @intCast(datagram(w, 1, client, "ping")), F_MORE | F_BUFFER | (1 << shift)));
    try std.testing.expectEqual(@as(u64, 2), refused.get(.reuse_distance));
    try std.testing.expectEqual(@as(u64, 1), opened.get());
    try std.testing.expectEqual(@as(u64, 0), fx.stats.udp_source_unavailable.get());
    try std.testing.expectEqual(@as(u64, 0), fx.stats.connect_failed.get());
    try std.testing.expectEqual(@as(u32, 0), w.sessions.live);

    // Silent for the distance, the port is given back by the next flow that
    // asks, without a tick, and that flow is served.
    w.now += 60_100;
    w.dispatch(posted(listen, @intCast(datagram(w, 2, client, "ping")), F_MORE | F_BUFFER | (2 << shift)));
    try std.testing.expectEqual(@as(u64, 2), opened.get());
    try std.testing.expectEqual(@as(i64, 0), fx.stats.udp_ports_resting.get());
    try std.testing.expectEqual(@as(u32, 0), cell.ports.get());

    // A run that may not open flows yet refuses under the same reason.
    fx.shared.ports.opens_at_ms = w.now + 1;
    w.dispatch(posted(listen, @intCast(datagram(w, 3, try sys.Addr.parse("127.0.0.1:4002"), "ping")), F_MORE | F_BUFFER | (3 << shift)));
    try std.testing.expectEqual(@as(u64, 3), refused.get(.reuse_distance));
    try std.testing.expectEqual(@as(u64, 2), opened.get());
}

test "UDP cancellation settles only its target and does not consume another pending send" {
    try Fixture.inChild(.{ .proto = .udp }, udpCancelledSend);
}

fn udpCancelledSend(fx: *Fixture) !void {
    const w = &fx.w;
    const client = try sys.Addr.parse("127.0.0.1:4000");
    const n = datagram(w, 0, client, "ping");
    w.dispatch(posted(.{ .op = .udp_recv_listen }, @intCast(n), F_MORE | F_BUFFER));
    const request = UD.unpack(queued(w, 0).user_data);
    const recv = UD.unpack(queued(w, 2).user_data);
    try std.testing.expectEqual(Op.udp_send_up, request.op);
    try std.testing.expectEqual(Op.udp_recv_up, recv.op);
    w.sessions.at(0).asked = true; // an earlier request of the flow has been sent
    // Empty reply: no payload buffer, but a full send obligation.
    w.dispatch(posted(recv, 0, 0));
    const reply = UD.unpack(queued(w, 1).user_data);
    try std.testing.expectEqual(Op.udp_send_cli, reply.op);
    try std.testing.expect(w.cancelByUserData(request.pack()));
    const cancel = UD.unpack(queued(w, 0).user_data);
    w.dispatch(posted(cancel, 0, 0));
    const up = fx.stats.udp(.up);
    const down = fx.stats.udp(.down);
    try std.testing.expectEqual(@as(i64, 1), up.pending.get());
    try std.testing.expectEqual(@as(i64, 1), down.pending.get());
    try std.testing.expectEqual(@as(u64, 0), up.cancelled.get());
    w.dispatch(posted(request, negErrno(.CANCELED), 0));
    try std.testing.expectEqual(@as(i64, 0), up.pending.get());
    try std.testing.expectEqual(@as(u64, 1), up.cancelled.get());
    try std.testing.expectEqual(@as(u64, 0), up.local_completed.get());
    try std.testing.expectEqual(@as(i64, 1), down.pending.get());
    w.dispatch(posted(reply, 0, 0));
    try std.testing.expectEqual(@as(i64, 0), down.pending.get());
    try std.testing.expectEqual(@as(u64, 1), down.local_completed.get());
    try std.testing.expectEqual(@as(u64, 0), fx.stats.udp_dropped.get());
    try std.testing.expectEqual(@as(u32, 64), w.br.available());
}

test "a UDP send never waits for room, either way: a full send buffer drops it whole, by its own reason, and the next one is offered" {
    try Fixture.inChild(.{ .proto = .udp }, sendFindsNoRoom);
}

fn sendFindsNoRoom(fx: *Fixture) !void {
    const w = &fx.w;
    const shift = linux.IORING_CQE_BUFFER_SHIFT;
    const up = fx.stats.udp(.up);
    const down = fx.stats.udp(.down);
    const client = try sys.Addr.parse("127.0.0.1:4000");
    w.dispatch(posted(.{ .op = .udp_recv_listen }, @intCast(datagram(w, 0, client, "ping")), F_MORE | F_BUFFER));
    const request = UD.unpack(queued(w, 0).user_data);
    const recv = UD.unpack(queued(w, 2).user_data);
    try std.testing.expectEqual(Op.udp_send_up, request.op);
    try std.testing.expectEqual(MSG_NOSIGNAL | linux.MSG.DONTWAIT, queued(w, 0).rw_flags);
    w.dispatch(posted(request, 4, 0));

    w.dispatch(posted(recv, 4, F_MORE | F_BUFFER | (1 << shift)));
    const reply = UD.unpack(queued(w, 0).user_data);
    try std.testing.expectEqual(Op.udp_send_cli, reply.op);
    try std.testing.expectEqual(MSG_NOSIGNAL | linux.MSG.DONTWAIT, queued(w, 0).rw_flags);
    try std.testing.expectEqual(@as(u32, 63), w.br.available());
    w.dispatch(posted(reply, negErrno(.AGAIN), 0));
    try std.testing.expectEqual(@as(u32, 64), w.br.available());
    try std.testing.expectEqual(@as(i64, 0), down.pending.get());
    try std.testing.expectEqual(@as(u64, 1), down.failed.get(.send_buffer_full));
    try std.testing.expectEqual(@as(u64, 0), down.failed.get(.local_resource));
    try std.testing.expectEqual(@as(u64, 1), fx.stats.udp_dropped.get());
    // Asked for, so no error of this host's: `io_errors` stays an alert.
    try std.testing.expectEqual(@as(u64, 0), fx.stats.io_errors.get());

    // The flow is open, and nothing is remembered of the drop.
    try std.testing.expectEqual(@as(u32, 1), w.sessions.live);
    w.dispatch(posted(recv, 4, F_MORE | F_BUFFER | (2 << shift)));
    w.dispatch(posted(UD.unpack(queued(w, 0).user_data), 4, 0));
    try std.testing.expectEqual(@as(u64, 1), down.local_completed.get());

    // Any other shortage is still an error.
    w.dispatch(posted(recv, 4, F_MORE | F_BUFFER | (3 << shift)));
    w.dispatch(posted(UD.unpack(queued(w, 0).user_data), negErrno(.NOBUFS), 0));
    try std.testing.expectEqual(@as(u64, 1), down.failed.get(.local_resource));
    try std.testing.expectEqual(@as(u64, 1), fx.stats.io_errors.get());

    // A request the same: the flow, its backend and its binding stay.
    w.dispatch(posted(.{ .op = .udp_recv_listen }, @intCast(datagram(w, 4, client, "ping")), F_MORE | F_BUFFER | (4 << shift)));
    try std.testing.expectEqual(MSG_NOSIGNAL | linux.MSG.DONTWAIT, queued(w, 0).rw_flags);
    try std.testing.expectEqual(@as(u32, 63), w.br.available());
    w.dispatch(posted(UD.unpack(queued(w, 0).user_data), negErrno(.AGAIN), 0));
    try std.testing.expectEqual(@as(u32, 64), w.br.available());
    try std.testing.expectEqual(@as(i64, 0), up.pending.get());
    try std.testing.expectEqual(@as(u64, 1), up.failed.get(.send_buffer_full));
    try std.testing.expectEqual(@as(u64, 0), up.failed.get(.local_resource));
    try std.testing.expectEqual(@as(u64, 1), fx.stats.io_errors.get());
    try std.testing.expectEqual(@as(u64, 2), fx.stats.udp_dropped.get());
    try std.testing.expectEqual(@as(u32, 1), w.sessions.live);
    try std.testing.expectEqual(@as(u64, 1), fx.stats.udp_sessions_opened.get());
}

test "UDP cancellation of a named reply releases the session only at the target completion" {
    try Fixture.inChild(.{ .proto = .udp }, cancelledNamedReply);
}

fn cancelledNamedReply(fx: *Fixture) !void {
    const w = &fx.w;
    fx.lc.addr = try sys.Addr.parse("0.0.0.0:5300");
    fx.listeners[0].initReceive();
    w.reply_msgs = try fx.cfg.arena.allocator().alloc(udp.ReplyMsg, w.ring.sq.sqes.len);
    const client = try sys.Addr.parse("127.0.0.1:4000");
    // Empty IPv4 request, Linux cmsghdr + in_pktinfo. A recycled buffer
    // with the same bytes but no reported control data must not open a flow.
    const n = datagram(w, 0, client, "");
    const ctl = w.br.data(0)[n..][0..28];
    std.mem.writeInt(usize, ctl[0..8], 28, .native);
    std.mem.writeInt(i32, ctl[8..12], linux.IPPROTO.IP, .native);
    std.mem.writeInt(i32, ctl[12..16], linux.IP.PKTINFO, .native);
    std.mem.writeInt(i32, ctl[16..20], 1, .native);
    ctl[20..28].* = .{ 127, 0, 0, 2, 127, 0, 0, 2 };
    const hdr: *linux.io_uring_recvmsg_out = @ptrCast(@alignCast(w.br.data(0).ptr));
    @memcpy(w.br.data(2)[0 .. n + 28], w.br.data(0)[0 .. n + 28]);
    hdr.controllen = 28;
    const listen = UD{ .op = .udp_recv_listen };
    w.dispatch(posted(listen, @intCast(n + 28), F_MORE | F_BUFFER));
    const request = UD.unpack(queued(w, 0).user_data);
    const look = UD.unpack(queued(w, 1).user_data);
    const recv = UD.unpack(queued(w, 2).user_data);
    w.dispatch(posted(look, negErrno(.AGAIN), 0));
    w.dispatch(posted(request, 0, 0));
    w.dispatch(posted(recv, 4, F_MORE | F_BUFFER | (1 << linux.IORING_CQE_BUFFER_SHIFT)));
    const reply = UD.unpack(queued(w, 0).user_data);
    try std.testing.expectEqual(linux.IORING_OP.SENDMSG, queued(w, 0).opcode);
    try std.testing.expectEqual(MSG_NOSIGNAL | linux.MSG.DONTWAIT, queued(w, 0).rw_flags);
    try std.testing.expect(w.cancelByUserData(reply.pack()));
    w.dispatch(posted(UD.unpack(queued(w, 0).user_data), 0, 0));
    udp.closeSession(w, 0);
    w.dispatch(posted(recv, negErrno(.CANCELED), 0));
    const down = fx.stats.udp(.down);
    try std.testing.expectEqual(@as(i64, 1), down.pending.get());
    try std.testing.expectEqual(@as(u32, 1), w.sessions.live);
    try std.testing.expectEqual(@as(u32, 63), w.br.available());
    w.dispatch(posted(reply, negErrno(.CANCELED), 0));
    try std.testing.expectEqual(@as(i64, 0), down.pending.get());
    try std.testing.expectEqual(@as(u64, 1), down.cancelled.get());
    try std.testing.expectEqual(@as(u64, 0), down.local_completed.get());
    try std.testing.expectEqual(@as(u32, 0), w.sessions.live);
    try std.testing.expectEqual(@as(u32, 64), w.br.available());

    w.dispatch(posted(listen, @intCast(n + 28), F_MORE | F_BUFFER | (2 << linux.IORING_CQE_BUFFER_SHIFT)));
    try std.testing.expectEqual(@as(u64, 1), fx.stats.udp(.up).rejected.counts[@backingInt(metrics.UdpRejection.malformed)].get());
    try std.testing.expectEqual(@as(u64, 1), fx.stats.udp_dropped.get());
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

test "a receive the ring refuses is armed on the next lap, without a tick" {
    try Fixture.inChild(.{ .ring_flags = linux.IORING_SETUP_R_DISABLED }, refusedReceiveRetries);
}

fn refusedReceiveRetries(fx: *Fixture) !void {
    const w = &fx.w;
    const ci = w.conns.alloc().?;
    const c = w.conns.at(ci);
    c.* = .{ .gen = 6, .state = .active, .fd_c = fx.pair[0], .fd_u = fx.pair[1] };

    fx.ringRefuses();
    tcp.armRecv(w, ci, 0);
    try std.testing.expect(!c.dirs[0].arm.inFlight());
    try std.testing.expectEqual(@as(u64, 1), fx.stats.sq_full.get());

    try fx.ringAccepts();
    w.finishLap();
    try std.testing.expect(c.dirs[0].arm.inFlight());
    try std.testing.expect(queuedFor(w, .{ .op = .tcp_recv, .idx = @intCast(ci), .dir = 0, .gen = 6 }) != null);
    try std.testing.expectEqual(tcp.State.active, c.state);
}

/// The cancel queued since the last submit that targets `target`, if any.
fn cancelQueuedFor(w: *Worker, target: UD) ?*const linux.io_uring_sqe {
    var it = queuedEntries(w);
    while (it.next()) |s| if (s.opcode == .ASYNC_CANCEL and s.addr == target.pack()) return s;
    return null;
}

test "a send the ring refuses is made on the next lap, and the connection stays open" {
    try Fixture.inChild(.{ .ring_flags = linux.IORING_SETUP_R_DISABLED }, refusedSendRetries);
}

fn refusedSendRetries(fx: *Fixture) !void {
    const w = &fx.w;
    const ci = w.conns.alloc().?;
    const c = w.conns.at(ci);
    c.* = .{ .gen = 7, .state = .active, .fd_c = fx.pair[0], .fd_u = fx.pair[1] };
    c.dirs[0].send.arrived(tcp.sendEnv(w, ci, 0), 0, 128);

    fx.ringRefuses();
    tcp.kick(w, ci, 0);
    try std.testing.expectEqual(tcp.State.active, c.state);
    try std.testing.expectEqual(send_pipeline.Status.ready, c.dirs[0].send.status());
    try std.testing.expectEqual(@as(u32, 128), c.dirs[0].send.queued);

    try fx.ringAccepts();
    w.finishLap();
    try std.testing.expectEqual(send_pipeline.Status.busy, c.dirs[0].send.status());
    try std.testing.expect(queuedFor(w, .{ .op = .tcp_send, .idx = @intCast(ci), .dir = 0, .gen = 7, .aux = 0xFFFF }) != null);
}

// #185. Bytes zl4 has and the ring will not take wait for zl4: the peer that
// sent them is not idle, however long the ring refuses.
test "idle_timeout does not end a relay whose bytes the ring refuses to send" {
    try Fixture.inChild(.{ .ring_flags = linux.IORING_SETUP_R_DISABLED }, refusedSendIsNotIdle);
}

fn refusedSendIsNotIdle(fx: *Fixture) !void {
    const w = &fx.w;
    fx.lc.idle_timeout_ms = 100;
    const ci = w.conns.alloc().?;
    const c = w.conns.at(ci);
    c.* = .{ .gen = 9, .state = .active, .fd_c = fx.pair[0], .fd_u = fx.pair[1], .last_ms = w.now };
    w.conn_wheel.push(w.conns.items, ci, 100);
    c.dirs[0].send.arrived(tcp.sendEnv(w, ci, 0), 0, 128);
    fx.ringRefuses();
    tcp.kick(w, ci, 0);
    w.now += 150;
    fx.tick();
    try std.testing.expectEqual(tcp.State.active, c.state);
    try std.testing.expectEqual(@as(u64, 0), fx.stats.timeouts.get());
    try std.testing.expectEqual(@as(u64, 1), fx.stats.local_waits.get());

    try fx.ringAccepts();
    w.finishLap();
    try std.testing.expect(queuedFor(w, .{ .op = .tcp_send, .idx = @intCast(ci), .dir = 0, .gen = 9, .aux = 0xFFFF }) != null);
    // With the kernel, they wait for the peer that does not read them.
    _ = try w.waitForCompletions();
    w.now += 150;
    fx.tick();
    try std.testing.expectEqual(tcp.State.closing, c.state);
}

// #185. A send prepared in the ring is not yet the peer's to answer: the
// kernel may take entries later than the enter that offered them. Until it
// has this one the relay is kept, however often the deadline passes. From
// then on the peer has one idle_timeout, and no more.
test "idle_timeout does not end a relay whose send the kernel has not taken" {
    try Fixture.inChild(.{ .ring_flags = linux.IORING_SETUP_R_DISABLED }, untakenSendIsNotIdle);
}

fn untakenSendIsNotIdle(fx: *Fixture) !void {
    const w = &fx.w;
    fx.lc.idle_timeout_ms = 100;
    const ci = w.conns.alloc().?;
    const c = w.conns.at(ci);
    c.* = .{ .gen = 9, .state = .active, .fd_c = fx.pair[0], .fd_u = fx.pair[1], .last_ms = w.now };
    w.conn_wheel.push(w.conns.items, ci, 100);
    c.dirs[0].send.arrived(tcp.sendEnv(w, ci, 0), 0, 128);
    tcp.kick(w, ci, 0);
    try std.testing.expectEqual(send_pipeline.Status.busy, c.dirs[0].send.status());
    // The time passes before the enter that stops short, or during it.
    for ([_]u64{ 150, 0, 150, 0 }) |before| {
        w.now += before;
        _ = w.waitForCompletions() catch {};
        w.now += 150 - before;
        fx.tick();
        try std.testing.expectEqual(tcp.State.active, c.state);
    }
    try std.testing.expectEqual(@as(u64, 0), fx.stats.timeouts.get());

    try fx.ringAccepts();
    _ = try w.waitForCompletions();
    try std.testing.expectEqual(@as(u32, 0), w.ring.sq_ready());
    // `pair` is one socket pair: what the relay sends would be its own to read.
    var sent: [256]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 128), linux.read(fx.pair[0], &sent, sent.len));
    w.now += 60;
    fx.tick();
    try std.testing.expectEqual(tcp.State.active, c.state);
    w.now += 60;
    fx.tick();
    try std.testing.expectEqual(tcp.State.closing, c.state);
    try std.testing.expectEqual(@as(u64, 1), fx.stats.timeouts.get());
}

// The same for a relay whose bytes the ring refused until just now: the peer
// has not had them for idle_timeout, only zl4 has.
test "a send the ring takes after a refusal gives the peer a whole idle_timeout" {
    try Fixture.inChild(.{ .ring_flags = linux.IORING_SETUP_R_DISABLED }, refusedSendStartsTheClock);
}

fn refusedSendStartsTheClock(fx: *Fixture) !void {
    const w = &fx.w;
    fx.lc.idle_timeout_ms = 100;
    const ci = w.conns.alloc().?;
    const c = w.conns.at(ci);
    c.* = .{ .gen = 9, .state = .active, .fd_c = fx.pair[0], .fd_u = fx.pair[1], .last_ms = w.now };
    w.conn_wheel.push(w.conns.items, ci, 100);
    c.dirs[0].send.arrived(tcp.sendEnv(w, ci, 0), 0, 128);
    fx.ringRefuses();
    tcp.kick(w, ci, 0);
    w.now += 150;
    fx.tick();
    w.now += 90;
    try fx.ringAccepts();
    w.finishLap();
    try std.testing.expectEqual(send_pipeline.Status.busy, c.dirs[0].send.status());
    _ = try w.waitForCompletions();
    w.now += 60;
    fx.tick();
    try std.testing.expectEqual(tcp.State.active, c.state);
    w.now += 60;
    fx.tick();
    try std.testing.expectEqual(tcp.State.closing, c.state);
}

// #185, for UDP: a request or a reply still in the ring, or a receive of the
// listener still in it while a client's datagram waits on the socket.
test "idle_timeout does not end a UDP session whose datagram the kernel has not taken" {
    inline for (.{ Op.udp_send_up, Op.udp_send_cli, Op.udp_recv_listen }) |op|
        try Fixture.inChild(.{ .proto = .udp, .ring_flags = linux.IORING_SETUP_R_DISABLED }, struct {
            fn scenario(fx: *Fixture) !void {
                try untakenDatagramIsNotIdle(fx, op);
            }
        }.scenario);
}

fn untakenDatagramIsNotIdle(fx: *Fixture, op: Op) !void {
    const w = &fx.w;
    const l = &fx.listeners[0];
    fx.lc.idle_timeout_ms = 100;
    l.fd = fx.pair[1];
    const si = w.sessions.alloc().?;
    const s = w.sessions.at(si);
    s.* = .{ .gen = 17, .lid = 0, .state = .open, .fd_up = fx.pair[1], .arm = .{ .state = .armed }, .last_ms = w.now };
    w.sess_wheel.push(w.sessions.items, si, 100);
    if (op == .udp_recv_listen) {
        // The session's own socket is another, with nothing to read.
        s.fd_up = fx.pair[0];
        l.initReceive();
        l.arm = .{};
        w.armListener(0);
        try std.testing.expect(l.arm.inFlight());
        try std.testing.expectEqual(@as(usize, 4), linux.write(fx.pair[0], "ping", 4));
    } else try submitStandIn(w, s, .{ .op = op, .idx = @intCast(si), .gen = 17 });
    for ([_]u64{ 150, 0, 150, 0 }) |before| {
        w.now += before;
        _ = w.waitForCompletions() catch {};
        w.now += 150 - before;
        fx.tick();
        try std.testing.expectEqual(udp.State.open, s.state);
    }
    try std.testing.expectEqual(@as(u64, 0), fx.stats.timeouts.get());

    // Taken: a listener's receive in flight keeps nobody (#185), and the
    // peers have one idle_timeout from here.
    try fx.ringAccepts();
    _ = try w.waitForCompletions();
    try std.testing.expectEqual(@as(u32, 0), w.ring.sq_ready());
    for (0..2) |_| {
        try std.testing.expectEqual(udp.State.open, s.state);
        w.now += 60;
        fx.tick();
    }
    try std.testing.expect(s.state != .open);
    try std.testing.expectEqual(@as(u64, 1), fx.stats.timeouts.get());
}

// The listener's receive ends after the look that follows the enter, in the
// batch of the tick: armed again, it is in the ring and not with the kernel.
test "idle_timeout does not end a UDP session while its listener's receive, armed again in the tick's own batch, is in the ring" {
    try Fixture.inChild(.{ .proto = .udp }, rearmedListenerIsNotIdle);
}

fn rearmedListenerIsNotIdle(fx: *Fixture) !void {
    const w = &fx.w;
    const l = &fx.listeners[0];
    fx.lc.idle_timeout_ms = 100;
    l.fd = fx.pair[1];
    l.initReceive();
    const si = w.sessions.alloc().?;
    const s = w.sessions.at(si);
    s.* = .{ .gen = 17, .lid = 0, .state = .open, .fd_up = fx.pair[0], .arm = .{ .state = .armed }, .last_ms = w.now };
    w.sess_wheel.push(w.sessions.items, si, 100);
    try std.testing.expectEqual(@as(usize, 4), linux.write(fx.pair[0], "ping", 4));
    _ = try w.waitForCompletions();
    w.now += 150;
    w.dispatch(posted(.{ .op = .udp_recv_listen }, negErrno(.NOBUFS), 0));
    try std.testing.expect(l.arm.inFlight());
    try std.testing.expect(queuedFor(w, .{ .op = .udp_recv_listen }) != null);
    fx.tick();
    try std.testing.expectEqual(udp.State.open, s.state);
    try std.testing.expectEqual(@as(u64, 1), fx.stats.local_waits.get());
}

// The failed send has no notification debt. Its handler re-kicks against a
// full ring: backoff must lift before refusal, without committing a selection,
// reference, counter or context borrow. A later lap recovers the same backlog.
test "a full-ring deferred kick lifts uncharged ENOMEM backoff before refusal and recovers on the next lap" {
    try Fixture.inChild(.{ .ring_flags = linux.IORING_SETUP_R_DISABLED }, refusedUnchargedBackoffRecovers);
}

fn refusedUnchargedBackoffRecovers(fx: *Fixture) !void {
    fx.lc.zerocopy_min = 1;
    const w = &fx.w;
    const ci = w.conns.alloc().?;
    const c = w.conns.at(ci);
    c.* = .{ .gen = 19, .state = .active, .fd_c = fx.pair[0], .fd_u = fx.pair[1] };
    // Isolate the send retry: these receive arms must not add submissions.
    c.dirs[0].arm.state = .retired;
    c.dirs[1].arm.state = .retired;
    const env = tcp.sendEnv(w, ci, 0);
    const p = &c.dirs[0].send;
    p.arrived(env, 0, 128);
    p.arrived(env, 1, 64);
    try std.testing.expectEqual(@as(u16, 0), try submitPipeline(w, ci, 0, fx.pair[1], 1));
    try std.testing.expectEqual(@as(u16, 1), c.refs);
    try std.testing.expectEqual(@as(u32, 1), w.sends.contexts.live);
    try std.testing.expectEqual(@as(u64, 1), fx.stats.zerocopy_sends.get());

    var storage: [32]evidence.Record = undefined;
    if (evidence_enabled) w.trace.recorder = evidence.Recorder.init(0, &storage);
    fx.ringRefuses();
    const tail = w.ring.sq.sqe_tail;
    const sqes = fx.stats.sqes.get();
    const send = UD{ .op = .tcp_send, .idx = @intCast(ci), .gen = c.gen, .aux = 0 };
    w.dispatch(posted(send, negErrno(.NOMEM), 0));
    try std.testing.expectEqual(@as(u64, 1), fx.stats.zc_enomem.get());
    try std.testing.expectEqual(@as(u64, 1), fx.stats.sq_full.get());
    try std.testing.expect(!p.flags.zc_backoff);
    try std.testing.expectEqual(@as(u8, 0), p.snapshot().zc_pending);
    try std.testing.expectEqual(@as(u8, 0), p.snapshot().zc_failed);
    try std.testing.expectEqual(send_pipeline.Status.ready, p.status());
    try std.testing.expectEqual(@as(u32, 192), p.queued);
    try std.testing.expectEqual(@as(u16, 0), p.head);
    try std.testing.expectEqual(@as(u16, 1), p.tail);
    try std.testing.expectEqual(@as(u16, 0), c.refs);
    try std.testing.expectEqual(@as(u32, 0), w.sends.contexts.live);
    try std.testing.expectEqual(@as(u64, 1), fx.stats.zerocopy_sends.get());
    try std.testing.expectEqual(@as(u64, 0), fx.stats.zc_no_slot.get());
    try std.testing.expectEqual(sqes, fx.stats.sqes.get());
    try std.testing.expectEqual(tail, w.ring.sq.sqe_tail);
    try std.testing.expect(c.refused and w.retry_due);
    try std.testing.expectEqual(tcp.State.active, c.state);
    if (evidence_enabled) {
        for (w.trace.recorder.records()) |record| try std.testing.expect(record.event.kind != .send_selected);
    }

    try fx.ringAccepts();
    w.finishLap();
    const selected = queuedFor(w, send) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(linux.IORING_OP.SENDMSG_ZC, selected.opcode);
    try std.testing.expectEqual(fx.pair[1], selected.fd);
    try std.testing.expectEqual(send_pipeline.Status.busy, p.status());
    try std.testing.expectEqual(@as(?u16, 0), p.inFlight());
    try std.testing.expectEqual(@as(u32, 192), p.queued);
    try std.testing.expectEqual(@as(u16, 1), c.refs);
    try std.testing.expectEqual(@as(u32, 1), w.sends.contexts.live);
    try std.testing.expectEqual(@as(u64, 2), fx.stats.zerocopy_sends.get());
    try std.testing.expect(!c.refused and !w.retry_due);
    if (evidence_enabled) {
        var selections: usize = 0;
        for (w.trace.recorder.records()) |record| {
            if (record.event.kind != .send_selected) continue;
            selections += 1;
            try std.testing.expectEqual(@as(?u16, 1), record.event.refs);
            try std.testing.expectEqual(@as(?u8, 0), record.event.slot);
            try std.testing.expectEqual(@as(?u32, 192), record.event.payload_bytes);
            try std.testing.expectEqual(evidence.Opcode.sendmsg_zc, record.event.opcode.?);
        }
        try std.testing.expectEqual(@as(usize, 1), selections);
        try std.testing.expect(w.trace.recorder.summary().loss_free);
    }
    const recovered_tail = w.ring.sq.sqe_tail;
    w.finishLap();
    // Another lap queues nothing, a tick only its control timeout.
    try std.testing.expectEqual(recovered_tail, w.ring.sq.sqe_tail);
    fx.tick();
    try std.testing.expectEqual(recovered_tail +% 1, w.ring.sq.sqe_tail);
    try std.testing.expectEqual(@as(u16, 1), c.refs);
    try std.testing.expectEqual(@as(u32, 1), w.sends.contexts.live);
}

test "a connect the ring refuses is made on the next lap, to the backend and on the socket it chose" {
    try Fixture.inChild(.{ .ring_flags = linux.IORING_SETUP_R_DISABLED, .backends = 2 }, refusedConnectKeepsChoice);
}

fn refusedConnectKeepsChoice(fx: *Fixture) !void {
    const w = &fx.w;

    fx.ringRefuses();
    tcp.onAccept(w, 0, fx.pair[0]);
    const c = w.conns.at(0);
    try std.testing.expectEqual(tcp.State.connecting, c.state);
    const backend = c.backend;
    const socket = c.fd_u;
    try std.testing.expect(socket >= 0);
    // Retain the chosen socket through child exit even if a later reservation
    // submits its connect.

    // Round robin would pick the other backend if asked again: the lap
    // makes the connect that was refused, it does not choose anew.
    try fx.ringAccepts();
    w.finishLap();
    const connect = queuedFor(w, .{ .op = .tcp_connect, .idx = 0, .gen = c.gen }) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(socket, connect.fd);
    try std.testing.expectEqual(@intFromPtr(&fx.shared.backend_sa[fx.servers[backend].gid]), connect.addr);
    try std.testing.expectEqual(backend, c.backend);
    try std.testing.expectEqual(socket, c.fd_u);
}

// #171 with #183. One lap asks again for every connect a refusal held back.
// Where the backend's source ports ran out meanwhile, each would cost the
// kernel a search for a port there is none of, inside one enter.
// #187 meets #173. A reservation's port is one of the ports its cell may have,
// from the start, held or not: new flows leave it, so that the move it funds
// finds room under the limit, and the cell never has more than the limit.
test "a funded cell's flows leave its reservations their share of the cell's source ports" {
    try Fixture.inChild(.{
        .proto = .udp,
        .backends = 2,
        .sessions = 4,
        .sq_entries = 32,
        .cell = .{ .name = "svc", .guarantee = .enforced, .max_source_ports = 2 },
    }, flowsLeaveReservedPorts);
}

fn flowsLeaveReservedPorts(fx: *Fixture) !void {
    const w = &fx.w;
    const cell = &w.shared.budgets.ledgers[0].cells[0];
    fx.shared.ports = .{ .after_ms = 60_000 };
    try w.ports.init(&fx.shared.ports);
    fx.cells[0].protect.recovery = true;
    fx.cells[0].min_moves = 1;
    fx.shared.recovery = try recovery.plan(fx.cfg.arena.allocator(), &fx.cfg);
    w.recovery.pools = fx.shared.recovery.ofWorker(0);
    recovery.acquire(w);
    const p = &w.recovery.pools[0];
    try std.testing.expectEqual(@as(u32, 1), p.held.load(.monotonic));

    // Two ports: one flow's, and the reservation's.
    const recv, const look, const request = try opensFlow(w, 4000, 0);
    const listen = UD{ .op = .udp_recv_listen };
    const shift = linux.IORING_CQE_BUFFER_SHIFT;
    const other = try sys.Addr.parse("127.0.0.1:4001");
    w.dispatch(posted(listen, @intCast(datagram(w, 1, other, "ping")), F_MORE | F_BUFFER | (1 << shift)));
    try std.testing.expectEqual(@as(u64, 1), fx.stats.udp_flows_refused.get(.reuse_distance));

    _ = try udp.replaceSession(w, @intCast(recv.idx), 0);
    try std.testing.expectEqual(@as(u64, 1), p.granted.load(.monotonic));
    // The old binding retires and its port rests: both are the cell's still,
    // and neither a flow nor another move gets one.
    w.dispatch(posted(look, negErrno(.AGAIN), 0));
    w.dispatch(posted(request, 4, 0));
    w.dispatch(posted(recv, negErrno(.CANCELED), 0));
    try std.testing.expectEqual(@as(u32, 1), cell.active.get());
    try std.testing.expectEqual(@as(u32, 1), cell.ports.get());
    w.dispatch(posted(listen, @intCast(datagram(w, 2, other, "ping")), F_MORE | F_BUFFER | (2 << shift)));
    try std.testing.expectEqual(@as(u64, 2), fx.stats.udp_flows_refused.get(.reuse_distance));

    // Rested, the port is the reservation's again before a flow can ask.
    w.now += 60_100;
    w.dispatch(posted(listen, @intCast(datagram(w, 3, other, "ping")), F_MORE | F_BUFFER | (3 << shift)));
    try std.testing.expectEqual(@as(u64, 3), fx.stats.udp_flows_refused.get(.reuse_distance));
    try std.testing.expectEqual(@as(u32, 1), p.held.load(.monotonic));
    try std.testing.expectEqual(@as(u64, 1), fx.stats.udp_sessions_opened.get() - fx.stats.udp_sessions_moved.get());
}

test "connects the ring refused share one question to a backend whose source ports ran out meanwhile" {
    try Fixture.inChild(.{ .ring_flags = linux.IORING_SETUP_R_DISABLED }, refusedConnectsShareTheRest);
}

fn refusedConnectsShareTheRest(fx: *Fixture) !void {
    const w = &fx.w;
    fx.lc.retries = 0;
    fx.ringRefuses();
    for (fx.pair) |client| tcp.onAccept(w, 0, client);
    for (0..2) |i| {
        const c = w.conns.at(@intCast(i));
        try std.testing.expect(c.state == .connecting and c.refused and !c.connect_armed);
    }
    // The last connect made before them found no port, a rest ago.
    w.connect_searches.rest(&fx.listeners[0].sel.port_ask_at[0], w.now);
    w.now += @import("port_search.zig").CONNECT_REST_MS;

    try fx.ringAccepts();
    w.finishLap();
    var asked: u32 = 0;
    for (0..2) |i| {
        const c = w.conns.at(@intCast(i));
        if (queuedFor(w, .{ .op = .tcp_connect, .idx = @intCast(i), .gen = c.gen }) != null) {
            asked += 1;
            try std.testing.expect(c.state == .connecting and c.fd_u >= 0);
        } else try std.testing.expect(c.state == .closing and c.fd_u < 0);
    }
    try std.testing.expectEqual(@as(u32, 1), asked);
    try std.testing.expectEqual(@as(u64, 1), fx.stats.connect_failed.get());
}

test "a connect whose turn to ask for a port the ring refused still has it on the next lap" {
    try Fixture.inChild(.{ .ring_flags = linux.IORING_SETUP_R_DISABLED }, refusedConnectKeepsItsTurn);
}

fn refusedConnectKeepsItsTurn(fx: *Fixture) !void {
    const w = &fx.w;
    fx.lc.retries = 0;
    // A first connect finds no source port.
    tcp.onAccept(w, 0, fx.pair[0]);
    w.dispatch(posted(.{ .op = .tcp_connect, .idx = 0, .gen = w.conns.at(0).gen }, negErrno(.ADDRNOTAVAIL), 0));
    try std.testing.expectEqual(@as(u64, 1), fx.stats.connect_failed.get());
    // A rest later the next one may ask, and the ring takes nothing.
    w.now += @import("port_search.zig").CONNECT_REST_MS;
    fx.ringRefuses();
    tcp.onAccept(w, 0, fx.pair[1]);
    const c = w.conns.at(1);
    try std.testing.expect(c.state == .connecting and c.refused and !c.connect_armed);
    // The ring has room again within that rest.
    w.now += 1;
    try fx.ringAccepts();
    w.finishLap();
    try std.testing.expectEqual(tcp.State.connecting, c.state);
    try std.testing.expect(queuedFor(w, .{ .op = .tcp_connect, .idx = 1, .gen = c.gen }) != null);
    try std.testing.expectEqual(@as(u64, 1), fx.stats.connect_failed.get());
}

test "a pause whose cancel the ring refuses is cancelled on the next lap" {
    try Fixture.inChild(.{ .ring_flags = linux.IORING_SETUP_R_DISABLED }, refusedPauseCancelRetries);
}

fn refusedPauseCancelRetries(fx: *Fixture) !void {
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
    try std.testing.expect(c.dirs[0].arm.inFlight());
    try std.testing.expectEqual(tcp.State.active, c.state);

    try fx.ringAccepts();
    w.finishLap();
    try std.testing.expect(cancelQueuedFor(w, recv) != null);
    try std.testing.expectEqual(send_pipeline.Status.busy, c.dirs[0].send.status());
}

// A synchronous close here could free a number that an entry still queued
// names, for another worker's accept to take (ADR-0006), and a dropped
// cancel left a receive armed on a socket nothing would close.
test "a teardown the ring refuses keeps its sockets until the next lap closes them" {
    try Fixture.inChild(.{ .ring_flags = linux.IORING_SETUP_R_DISABLED }, refusedTeardownKeepsSockets);
}

fn refusedTeardownKeepsSockets(fx: *Fixture) !void {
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
    w.finishLap();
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
    try Fixture.inChild(.{ .ring_flags = linux.IORING_SETUP_R_DISABLED }, refusedClosesKeepConnection);
}

fn refusedClosesKeepConnection(fx: *Fixture) !void {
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

test "a move cannot reset an unsettled send's byte credit and cancellation releases only the old charge" {
    try Fixture.inChild(.{
        .proto = .udp,
        .backends = 2,
        .cell = .{ .name = "small", .guarantee = .enforced, .overload = .shed, .max_flows = 2, .flow_max_bytes = 7 },
    }, struct {
        fn scenario(fx: *Fixture) !void {
            const w = &fx.w;
            const b = &w.shared.budgets;
            const client = try sys.Addr.parse("127.0.0.1:4000");
            const listen = UD{ .op = .udp_recv_listen };
            const shift = linux.IORING_CQE_BUFFER_SHIFT;
            w.dispatch(posted(listen, @intCast(datagram(w, 0, client, "old!")), F_MORE | F_BUFFER));
            const old = UD.unpack(queued(w, 0).user_data);
            try std.testing.expectEqual(Op.udp_send_up, old.op);
            try std.testing.expectError(error.Budget, udp.replaceSession(w, old.idx, 4));
            try std.testing.expectEqual(@as(u64, 1), fx.stats.udp_moves_refused.get(.budget));
            try std.testing.expectEqual(@as(u32, 1), b.flows[0].live.load(.monotonic));
            const next = try udp.replaceSession(w, old.idx, 3);
            w.dispatch(posted(listen, @intCast(datagram(w, 1, client, "new")), F_MORE | F_BUFFER | (1 << shift)));
            const send = UD.unpack(queued(w, 0).user_data);
            try std.testing.expectEqual(Op.udp_send_up, send.op);
            try std.testing.expectEqual(next, send.idx);
            w.dispatch(posted(listen, @intCast(datagram(w, 2, client, "x")), F_MORE | F_BUFFER | (2 << shift)));
            try std.testing.expectEqual(@as(u64, 2), fx.stats.udp_packets_up.get());
            try std.testing.expectEqual(@as(u64, 7), b.ledgers[0].cells[0].pendingBytes());
            w.dispatch(posted(old, negErrno(.CANCELED), 0));
            try std.testing.expectEqual(@as(u64, 3), b.ledgers[0].cells[0].pendingBytes());
            w.dispatch(posted(listen, @intCast(datagram(w, 3, client, "fits")), F_MORE | F_BUFFER | (3 << shift)));
            try std.testing.expectEqual(@as(u64, 3), fx.stats.udp_packets_up.get());
            try std.testing.expectEqual(@as(u64, 7), b.ledgers[0].cells[0].pendingBytes());
        }
    }.scenario);
}

test "a first send refused by the ring in a budgeted cell owns no flow, buffer, byte or operation" {
    try Fixture.inChild(.{
        .proto = .udp,
        .ring_flags = linux.IORING_SETUP_R_DISABLED,
        .cell = .{ .name = "small", .guarantee = .enforced, .overload = .shed, .max_flows = 1, .flow_max_bytes = 4 },
    }, struct {
        fn scenario(fx: *Fixture) !void {
            const w = &fx.w;
            const b = &w.shared.budgets;
            const client = try sys.Addr.parse("127.0.0.1:4000");
            fx.ringRefuses();
            const listen = UD{ .op = .udp_recv_listen };
            w.dispatch(posted(listen, @intCast(datagram(w, 0, client, "ping")), F_MORE | F_BUFFER));
            try std.testing.expectEqual(@as(u64, 1), fx.stats.udp(.up).rejected.get(.submission));
            try std.testing.expectEqual(@as(u64, 0), fx.stats.udp_sessions_opened.get());
            try std.testing.expectEqual(@as(u32, 0), b.flows[0].live.load(.monotonic));
            try std.testing.expectEqual(@as(u32, 0), b.ledgers[0].cells[0].pending.get());
            try std.testing.expectEqual(@as(u64, 0), b.ledgers[0].cells[0].pendingBytes());
            try std.testing.expectEqual(@as(u32, 0), w.br.held);
            try fx.ringAccepts();
            w.dispatch(posted(listen, @intCast(datagram(w, 1, client, "next")), F_MORE | F_BUFFER | (1 << linux.IORING_CQE_BUFFER_SHIFT)));
            try std.testing.expectEqual(@as(u64, 1), fx.stats.udp_packets_up.get());
            try std.testing.expectEqual(@as(u64, 4), b.ledgers[0].cells[0].pendingBytes());
        }
    }.scenario);
}

test "a session's return receive the ring refuses is armed on the next lap" {
    try Fixture.inChild(.{ .proto = .udp, .ring_flags = linux.IORING_SETUP_R_DISABLED }, refusedReturnReceiveRetries);
}

fn refusedReturnReceiveRetries(fx: *Fixture) !void {
    const w = &fx.w;

    // The first datagram opens a session on a ring that refuses: its return
    // receive waits for the next lap, and the datagram is shed.
    fx.ringRefuses();
    const client = sys.Addr.parse("127.0.0.1:4000") catch unreachable;
    const n = datagram(w, 0, client, "ping");
    w.dispatch(posted(.{ .op = .udp_recv_listen }, @intCast(n), F_MORE | F_BUFFER));
    try std.testing.expectEqual(@as(u32, 1), w.sessions.live);
    const s = w.sessions.at(0);
    try std.testing.expect(!s.arm.inFlight());
    try std.testing.expectEqual(@as(u64, 1), fx.stats.udp_dropped.get());
    try std.testing.expectEqual(@as(u32, 64), w.br.available());

    try fx.ringAccepts();
    w.finishLap();
    try std.testing.expect(s.arm.inFlight());
    try std.testing.expect(queuedFor(w, .{ .op = .udp_recv_up, .idx = 0, .gen = s.gen }) != null);
}

// #171 with #183. The flow is open and its receive armed a lap later, but no
// request of it has been sent: what waited on its socket is no reply.
test "a datagram that waited on a flow's socket while the ring refused its first request is early" {
    try Fixture.inChild(.{ .proto = .udp, .ring_flags = linux.IORING_SETUP_R_DISABLED }, refusedFirstRequestStaysUnasked);
}

fn refusedFirstRequestStaysUnasked(fx: *Fixture) !void {
    const w = &fx.w;
    fx.ringRefuses();
    const n = datagram(w, 0, try sys.Addr.parse("127.0.0.1:4000"), "ping");
    w.dispatch(posted(.{ .op = .udp_recv_listen }, @intCast(n), F_MORE | F_BUFFER));
    const s = w.sessions.at(0);
    try std.testing.expect(s.refused and !s.asked);
    try fx.ringAccepts();
    w.finishLap();
    try std.testing.expect(s.arm.inFlight());
    w.dispatch(posted(.{ .op = .udp_recv_up, .idx = 0, .gen = s.gen }, 5, F_BUFFER | (1 << linux.IORING_CQE_BUFFER_SHIFT)));
    try std.testing.expectEqual(@as(u64, 1), fx.stats.udp(.down).rejected.get(.early));
    try std.testing.expectEqual(@as(u64, 0), fx.stats.udp_packets_down.get());
    try std.testing.expectEqual(@as(i64, 0), fx.stats.udp_sessions_active.get());
}

test "a session teardown the ring refuses keeps its socket until its receive has ended" {
    try Fixture.inChild(.{ .proto = .udp, .ring_flags = linux.IORING_SETUP_R_DISABLED }, refusedSessionTeardownKeepsSocket);
}

fn refusedSessionTeardownKeepsSocket(fx: *Fixture) !void {
    const w = &fx.w;
    const client = sys.Addr.parse("127.0.0.1:4000") catch unreachable;
    const n = datagram(w, 0, client, "ping");
    w.dispatch(posted(.{ .op = .udp_recv_listen }, @intCast(n), F_MORE | F_BUFFER));
    const s = w.sessions.at(0);
    const upstream_fd = s.fd_up;
    const recv = UD{ .op = .udp_recv_up, .idx = 0, .gen = s.gen };
    const send = UD{ .op = .udp_send_up, .idx = 0, .gen = s.gen, .aux = 0 };

    fx.ringRefuses();
    udp.closeSession(w, 0);
    try std.testing.expectEqual(udp.State.closing, s.state);
    try std.testing.expectEqual(upstream_fd, s.fd_up);
    w.dispatch(posted(.{ .op = .udp_before_ask, .idx = 0, .gen = s.gen }, negErrno(.AGAIN), 0));
    // The datagram's send completes: the session still holds its socket.
    w.dispatch(posted(send, 4, 0));
    try std.testing.expectEqual(@as(u32, 1), w.sessions.live);

    try fx.ringAccepts();
    w.finishLap();
    try std.testing.expect(cancelQueuedFor(w, recv) != null);
    try std.testing.expectEqual(upstream_fd, s.fd_up);
    w.dispatch(posted(recv, negErrno(.CANCELED), 0));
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

// Idle timers wait for the tick, so a refusal must not take the tick itself:
// once the tick re-armed only from its own completion, and a refused re-arm
// stopped the worker's timer for good.
test "a tick the ring refuses is armed again before the worker waits, and only then" {
    try Fixture.inChild(.{ .ring_flags = linux.IORING_SETUP_R_DISABLED }, refusedTickRearmsOnce);
}

fn refusedTickRearmsOnce(fx: *Fixture) !void {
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

// #183. More waiters than a bulk turn, even with the entire arena back.
// Observe only submitted identities and the continuation's completion. No
// traffic or tick helps the second batch, and a latecomer cannot pass it.
test "bulk credit batches at most 32 parked receives per lap and continues oldest first" {
    try Fixture.inChild(.{ .proto = .udp, .sq_entries = 64, .sessions = 41 }, boundedBulkTurns);
}

fn boundedBulkTurns(fx: *Fixture) !void {
    const w = &fx.w;
    for (0..64) |i| {
        const bid: u16 = @intCast(i);
        try std.testing.expect(w.br.noteConsumed(bid));
        w.br.take(bid, 0, 1);
    }
    var expected: [41]UD = undefined;
    for (&expected) |*recv| {
        const si = w.sessions.alloc().?;
        w.sessions.at(si).* = .{ .gen = 17, .lid = 0, .state = .open, .fd_up = fx.pair[0] };
        recv.* = .{ .op = .udp_recv_up, .idx = @intCast(si), .gen = 17 };
    }
    try std.testing.expect(!w.canArmNewReceive());
    for (expected[0..40]) |recv| udp.armUpstreamRecv(w, recv.idx);
    var it = queuedEntries(w);
    w.publishBuffers();
    try std.testing.expect(it.next() == null);

    for (0..64) |i| w.br.release(@intCast(i));
    w.publishBuffers();
    for (expected[0..32]) |recv| {
        const sqe = it.next() orelse return error.MissingBulkReceive;
        try std.testing.expectEqual(recv.pack(), sqe.user_data);
    }
    const next = it.next() orelse return error.MissingContinuation;
    try std.testing.expectEqual(linux.IORING_OP.NOP, next.opcode);
    try std.testing.expect(!w.canArmNewReceive());
    udp.armUpstreamRecv(w, expected[40].idx);
    try std.testing.expect(it.next() == null);

    w.dispatch(posted(UD.unpack(next.user_data), 0, 0));
    w.publishBuffers();
    for (expected[32..]) |recv| {
        const sqe = it.next() orelse return error.MissingBulkReceive;
        try std.testing.expectEqual(recv.pack(), sqe.user_data);
    }
    try std.testing.expect(it.next() == null);
    try std.testing.expect(w.canArmNewReceive());
}

/// `n` open sessions whose return receives parked, in order, with every
/// buffer held, as the identities their receives will carry.
fn parkedSessions(fx: *Fixture, comptime n: usize) ![n]UD {
    const w = &fx.w;
    for (0..64) |i| {
        const bid: u16 = @intCast(i);
        try std.testing.expect(w.br.noteConsumed(bid));
        w.br.take(bid, 0, 1);
    }
    var recvs: [n]UD = undefined;
    for (&recvs) |*recv| {
        const si = w.sessions.alloc().?;
        w.sessions.at(si).* = .{ .gen = 17, .lid = 0, .state = .open, .fd_up = fx.pair[0] };
        recv.* = .{ .op = .udp_recv_up, .idx = @intCast(si), .gen = 17 };
        udp.armUpstreamRecv(w, si);
        try std.testing.expectEqual(rearm.State.short_of_buffers, w.sessions.at(si).arm.state);
    }
    return recvs;
}

/// The next receive in `it`, whatever fillers and no-ops stand before it.
fn nextReceive(it: *Queued) ?UD {
    while (it.next()) |s| if (s.opcode == .RECV) return UD.unpack(s.user_data);
    return null;
}

// #183. A turn spent on a ring that refuses took its waiter off the queue
// with nothing submitted, and each lap of a refusal spent another one: the
// tick was then the only way back for all of them. The refusal can fall on
// any turn of a batch, or after the last.
test "a ring that refuses at any turn of a batch leaves the waiters it did not seat in their places" {
    inline for (0..5) |room| try Fixture.inChild(.{
        .proto = .udp,
        .ring_flags = linux.IORING_SETUP_R_DISABLED,
        .sessions = 4,
    }, struct {
        fn scenario(fx: *Fixture) !void {
            const w = &fx.w;
            fx.cfg.tick_ms = 60_000;
            const recvs = try parkedSessions(fx, 4);
            fx.ringRefusesAfter(room);
            for (0..64) |i| w.br.release(@intCast(i));

            // Laps of a refusal: the first seats what has room, and none
            // after it spends a turn or submits anything.
            var it = queuedEntries(w);
            for (0..3) |_| w.finishLap();
            for (recvs[0..room]) |recv| try std.testing.expectEqual(recv, nextReceive(&it).?);
            try std.testing.expect(nextReceive(&it) == null);
            for (recvs[room..]) |recv|
                try std.testing.expectEqual(rearm.State.short_of_buffers, w.sessions.at(recv.idx).arm.state);
            // One refused enter a lap, however many wait.
            try std.testing.expectEqual(@as(u64, if (room < 4) 3 else 0), fx.stats.sq_full.get());
            w.tick_armed = true;
            w.wake_armed = true;
            try std.testing.expectEqual(room == 4, w.mayWait());

            try fx.ringAccepts();
            w.finishLap();
            for (recvs[room..]) |recv| try std.testing.expectEqual(recv, nextReceive(&it).?);
            w.finishLap();
            try std.testing.expect(nextReceive(&it) == null);
            for (recvs) |recv| try std.testing.expectEqual(@as(u16, 1), w.sessions.at(recv.idx).refs);
            try std.testing.expect(w.mayWait());
        }
    }.scenario);
}

// One buffer back gives one turn a lap, carried on by a no-op. Refused, the
// no-op is not what is lost either: the next lap gives the next turn.
test "a refused continuation after a turn leaves the next waiter the next lap's turn" {
    try Fixture.inChild(.{ .proto = .udp, .ring_flags = linux.IORING_SETUP_R_DISABLED, .sessions = 3 }, struct {
        fn scenario(fx: *Fixture) !void {
            const w = &fx.w;
            const recvs = try parkedSessions(fx, 3);
            w.tick_armed = true;
            w.wake_armed = true;
            try std.testing.expect(w.mayWait());
            fx.ringRefusesAfter(1);
            w.br.release(0);
            var it = queuedEntries(w);
            for (0..3) |_| w.finishLap();
            try std.testing.expectEqual(recvs[0], nextReceive(&it).?);
            try std.testing.expect(nextReceive(&it) == null);
            try std.testing.expect(!w.turn_armed and !w.mayWait());

            try fx.ringAccepts();
            w.finishLap();
            try std.testing.expectEqual(recvs[1], nextReceive(&it).?);
            try std.testing.expect(nextReceive(&it) == null);
            // The no-op is out now: its completion, not a timer, brings the
            // last turn.
            try std.testing.expect(w.turn_armed and w.mayWait());
            w.dispatch(posted(.{ .op = .turn }, 0, 0));
            w.finishLap();
            try std.testing.expectEqual(recvs[2], nextReceive(&it).?);
        }
    }.scenario);
}

// The waiter at the head closes while the ring refuses its turn: it leaves
// the queue, nothing submits its receive, and the next one is the head.
test "a waiter retired while the ring refuses its turn is not submitted, and the next takes its place" {
    try Fixture.inChild(.{ .proto = .udp, .ring_flags = linux.IORING_SETUP_R_DISABLED, .sessions = 3 }, struct {
        fn scenario(fx: *Fixture) !void {
            const w = &fx.w;
            const recvs = try parkedSessions(fx, 3);
            fx.ringRefuses();
            for (0..64) |i| w.br.release(@intCast(i));
            w.finishLap();
            try std.testing.expect(!w.parked.retire(w, Worker.sessionArm(recvs[0].idx)));
            w.finishLap();
            var it: Queued = .{ .w = w, .at = w.ring.sq.sqe_tail };
            try fx.ringAccepts();
            w.finishLap();
            try std.testing.expectEqual(recvs[1], nextReceive(&it).?);
            try std.testing.expectEqual(recvs[2], nextReceive(&it).?);
            try std.testing.expect(nextReceive(&it) == null);
            try std.testing.expectEqual(rearm.State.retired, w.sessions.at(recvs[0].idx).arm.state);
        }
    }.scenario);
}

// A listener names no object to mark, so its refused arm was left to the
// tick alone.
test "a listener's accept or receive the ring refuses is armed again on the next lap, without a tick" {
    inline for (.{ config.Proto.tcp, config.Proto.udp }) |proto| try Fixture.inChild(.{
        .proto = proto,
        .ring_flags = linux.IORING_SETUP_R_DISABLED,
    }, struct {
        fn scenario(fx: *Fixture) !void {
            const w = &fx.w;
            const arm = try armControlFixture(fx);
            fx.ringRefuses();
            w.dispatch(posted(arm, negErrno(.CANCELED), 0));
            w.finishLap();
            try std.testing.expect(w.listeners[0].arm.due());
            try std.testing.expect(!w.mayWait());

            try fx.ringAccepts();
            w.finishLap();
            try std.testing.expect(w.listeners[0].arm.inFlight());
            try std.testing.expect(queuedFor(w, arm) != null);
            try std.testing.expect(w.mayWait());
        }
    }.scenario);
}

// A refusal must not cost a lap one failed enter for each thing it refused.
test "a lap asks a ring that refuses once for its retries, and once it accepts nothing marked is missed" {
    try Fixture.inChild(.{ .proto = .udp, .ring_flags = linux.IORING_SETUP_R_DISABLED, .sessions = 12, .sq_entries = 8 }, struct {
        fn scenario(fx: *Fixture) !void {
            const w = &fx.w;
            fx.ringRefuses();
            for (0..12) |_| {
                const si = w.sessions.alloc().?;
                w.sessions.at(si).* = .{ .gen = 17, .lid = 0, .state = .open, .fd_up = fx.pair[0] };
                udp.armUpstreamRecv(w, si);
            }
            try std.testing.expectEqual(@as(u64, 12), fx.stats.sq_full.get());
            for (0..5) |_| w.finishLap();
            try std.testing.expectEqual(@as(u64, 17), fx.stats.sq_full.get());
            try std.testing.expect(w.retry_due);

            // More receives than the ring has entries: the sweep submits as
            // it goes.
            try fx.ringAccepts();
            w.finishLap();
            for (0..12) |i| try std.testing.expect(w.sessions.at(@intCast(i)).arm.inFlight());
            try std.testing.expect(!w.retry_due);
            try std.testing.expectEqual(@as(u64, 17), fx.stats.sq_full.get());
        }
    }.scenario);
}

// The bound on the wait is the worker's own: no completion, tick or traffic
// ends it. A lap that owes nothing still waits for a completion.
test "a wait while a turn or a retry is owed ends within a millisecond or so, and does not return at once" {
    try Fixture.inChild(.{ .proto = .udp, .sessions = 1 }, struct {
        fn scenario(fx: *Fixture) !void {
            const w = &fx.w;
            fx.cfg.tick_ms = 60_000;
            w.armTick();
            w.armWake();
            _ = try parkedSessions(fx, 1);
            try std.testing.expect(w.mayWait());
            w.br.release(0);
            _ = w.br.flush();
            for ([_]bool{ false, true }) |retry| {
                if (retry) w.publishBuffers();
                w.retry_due = retry;
                try std.testing.expect(!w.mayWait());
                const start = sys.nowMs();
                for (0..50) |_| _ = try w.waitForCompletions();
                const took = sys.nowMs() - start;
                try std.testing.expect(took >= 25 and took < 2_000);
            }
        }
    }.scenario);
}

// #125/#129/#183: returned buffers give a parked return receive a turn even
// without an idle deadline, below the bulk wake too. A ring that refuses the
// turn leaves the receive its place, and the next lap with room submits it
// once; a retired neighbor is not resurrected.
test "a timeout-zero UDP turn refused by the ring keeps its place and queues one return receive on the next lap" {
    try Fixture.inChild(.{ .proto = .udp, .ring_flags = linux.IORING_SETUP_R_DISABLED }, refusedUdpHeadroomWakeRetries);
}

fn refusedUdpHeadroomWakeRetries(fx: *Fixture) !void {
    const w = &fx.w;
    try std.testing.expectEqual(@as(u32, 0), fx.lc.idle_timeout_ms);
    const si = w.sessions.alloc().?;
    const s = w.sessions.at(si);
    s.* = .{ .gen = 17, .lid = 0, .state = .open, .fd_up = fx.pair[0] };
    const retired_si = w.sessions.alloc().?;
    const retired = w.sessions.at(retired_si);
    retired.* = .{ .gen = 18, .lid = 0, .state = .open, .fd_up = fx.pair[1] };
    const recv = UD{ .op = .udp_recv_up, .idx = @intCast(si), .gen = s.gen };
    const retired_recv = UD{ .op = .udp_recv_up, .idx = @intCast(retired_si), .gen = retired.gen };

    // Model consumption in FIFO order before holding every arena buffer.
    // take/release alone would leave the buffer ring's shadow head wrong.
    for (0..64) |i| {
        const bid: u16 = @intCast(i);
        try std.testing.expect(w.br.noteConsumed(bid));
        w.br.take(bid, 0, 1);
    }
    try std.testing.expectEqual(@as(u32, 0), w.br.available());
    udp.armUpstreamRecv(w, si);
    udp.armUpstreamRecv(w, retired_si);
    try std.testing.expectEqual(rearm.State.short_of_buffers, s.arm.state);
    try std.testing.expectEqual(rearm.State.short_of_buffers, retired.arm.state);
    try std.testing.expect(!w.parked.retire(w, Worker.sessionArm(retired_si)));
    try std.testing.expectEqual(Worker.sessionArm(si), w.parked.head);

    // Nothing free: neither a flush nor a tick submits anything.
    w.publishBuffers();
    fx.tick();
    try std.testing.expectEqual(rearm.State.short_of_buffers, s.arm.state);
    try std.testing.expect(queuedFor(w, recv) == null);
    try std.testing.expectEqual(rearm.State.retired, retired.arm.state);

    fx.ringRefuses();
    const refused_before = fx.stats.sq_full.get();
    // One back, below the bulk wake of eight: a turn is due, and the full
    // SQ has no room for its receive.
    w.br.release(0);
    w.publishBuffers();
    try std.testing.expectEqual(refused_before + 1, fx.stats.sq_full.get());
    try std.testing.expectEqual(rearm.State.short_of_buffers, s.arm.state);
    try std.testing.expectEqual(Worker.sessionArm(si), w.parked.head);
    try std.testing.expect(!s.refused and !w.retry_due and !w.mayWait());
    try std.testing.expectEqual(@as(u16, 0), s.refs);
    try std.testing.expect(queuedFor(w, recv) == null);
    try std.testing.expectEqual(rearm.State.retired, retired.arm.state);

    try fx.ringAccepts();
    w.finishLap();
    const receive = queuedFor(w, recv) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(linux.IORING_OP.RECV, receive.opcode);
    try std.testing.expectEqual(fx.pair[0], receive.fd);
    try std.testing.expectEqual(rearm.State.armed, s.arm.state);
    try std.testing.expectEqual(@as(u16, 1), s.refs);
    try std.testing.expect(!s.refused and !w.retry_due);
    try std.testing.expectEqual(udp.State.open, s.state);
    try std.testing.expectEqual(rearm.State.retired, retired.arm.state);
    try std.testing.expect(queuedFor(w, retired_recv) == null);

    // Neither another tick nor another publication duplicates that receive.
    fx.tick();
    for (1..64) |i| w.br.release(@intCast(i));
    w.publishBuffers();
    var receives: u32 = 0;
    var it = queuedEntries(w);
    while (it.next()) |op| {
        if (op.user_data == recv.pack()) receives += 1;
    }
    try std.testing.expectEqual(@as(u32, 1), receives);
    try std.testing.expectEqual(@as(u16, 1), s.refs);
    try std.testing.expectEqual(rearm.State.retired, retired.arm.state);
    try std.testing.expect(queuedFor(w, retired_recv) == null);
    try std.testing.expectEqual(@as(u32, 64), w.br.available());
    try std.testing.expectEqual(@as(u32, 0), w.br.held);
    try std.testing.expectEqual(@as(u32, 64), w.br.khead);
    try std.testing.expectEqual(@as(u64, 0), fx.stats.bundle_desync.get());
}

// ---------------------------------------------------------------------------
// #189: a stopping worker retires its control operations
// ---------------------------------------------------------------------------

/// Give the fixture's listener a real socket and an armed accept or
/// receive, as `takeListeners` and `run` would, and arm the tick and the wake
/// read: the control operations a drain has to withdraw and then wait out.
fn armControlFixture(fx: *Fixture) !UD {
    const w = &fx.w;
    const l = &w.listeners[0];
    const tcp_listener = fx.lc.proto == .tcp;
    const kind: u32 = if (tcp_listener) linux.SOCK.STREAM else linux.SOCK.DGRAM;
    const rc = linux.socket(linux.AF.INET, kind | linux.SOCK.CLOEXEC, 0);
    if (linux.errno(rc) != .SUCCESS) return error.Unexpected;
    l.fd = @intCast(rc);
    l.iov_dummy = .{ .base = @ptrCast(&l.iov_dummy), .len = 0 };
    l.msg = .{ .name = null, .namelen = @sizeOf(posix.sockaddr.in6), .iov = @ptrCast(&l.iov_dummy), .iovlen = 0, .control = null, .controllen = 0, .flags = 0 };
    l.arm = .{};
    w.armListener(0);
    w.armTick();
    w.armWake();
    try std.testing.expect(l.arm.inFlight() and w.tick_armed and w.wake_armed);
    return if (tcp_listener) .{ .op = .accept, .idx = 0 } else .{ .op = .udp_recv_listen, .idx = 0 };
}

/// The completion of the newest cancel written for `target`, submitted or
/// not (a drain submits as it goes), tagged exactly as the worker tagged that
/// cancel's own entry.
fn cancelCompletion(w: *Worker, target: UD, res: i32) !linux.io_uring_cqe {
    const entries: u32 = @intCast(w.ring.sq.sqes.len);
    var back: u32 = 0;
    while (back < entries) : (back += 1) {
        const s = queued(w, back);
        if (s.opcode == .ASYNC_CANCEL and s.addr == target.pack())
            return .{ .user_data = s.user_data, .res = res, .flags = 0 };
    }
    return error.TestExpectedCancel;
}

// #183/#189. Both a dry park and an ENOBUFS queued behind it at positive
// credit count once. The receive and its cancel can end before the no-op
// that would have given the second waiter a turn; the worker must wait.
test "a credit continuation still outstanding after both listeners retire delays quiescence" {
    try Fixture.inChild(.{ .proto = .udp, .ring_flags = linux.IORING_SETUP_R_DISABLED }, drainDuringTurn);
}

fn drainDuringTurn(fx: *Fixture) !void {
    const w = &fx.w;
    var listeners = [_]Listener{ fx.listeners[0], fx.listeners[0] };
    w.listeners = &listeners;
    const first = try armControlFixture(fx);
    const second = UD{ .op = .udp_recv_listen, .idx = 1 };
    for (0..64) |i| {
        const bid: u16 = @intCast(i);
        try std.testing.expect(w.br.noteConsumed(bid));
        w.br.take(bid, 0, 1);
    }
    w.dispatch(posted(first, negErrno(.NOBUFS), 0));
    w.br.release(0);
    w.dispatch(posted(second, negErrno(.NOBUFS), 0));
    try std.testing.expectEqual(@as(u64, 2), fx.stats.buf_exhausted.get());
    w.publishBuffers();
    const turn = queuedFor(w, .{ .op = .turn }) orelse return error.MissingContinuation;
    const completion = posted(UD.unpack(turn.user_data), 0, 0);

    fx.stop.store(true, .release);
    w.beginDrain();
    w.dispatch(try cancelCompletion(w, first, 0));
    w.dispatch(posted(first, negErrno(.CANCELED), 0));
    w.dispatch(try cancelCompletion(w, .{ .op = .wake }, 0));
    w.dispatch(posted(.{ .op = .wake }, negErrno(.CANCELED), 0));
    const tick = UD{ .op = .tick };
    try std.testing.expectEqual(Worker.Settle.busy, w.settle());
    try std.testing.expectError(error.TestExpectedCancel, cancelCompletion(w, tick, 0));
    w.dispatch(completion);
    w.publishBuffers();
    try std.testing.expect(queuedFor(w, second) == null);
    try std.testing.expectEqual(Worker.Settle.busy, w.settle());
    w.dispatch(try cancelCompletion(w, tick, 0));
    w.dispatch(posted(tick, negErrno(.CANCELED), 0));
    try std.testing.expectEqual(Worker.Settle.retired, w.settle());
}

test "a listener and wake cancel refused during drain are asked for again on the next lap, and only their own final completions retire them" {
    try Fixture.inChild(.{ .proto = .udp, .ring_flags = linux.IORING_SETUP_R_DISABLED }, refusedDrainCancelsRetry);
}

fn refusedDrainCancelsRetry(fx: *Fixture) !void {
    const w = &fx.w;
    const listen = try armControlFixture(fx);
    const wake = UD{ .op = .wake };
    const tick = UD{ .op = .tick };
    const old_fd = w.listeners[0].fd;

    // The stop arrives while the queue refuses: no cancel leaves, and with no
    // connection or session a flow count alone would call the worker done.
    fx.ringRefuses();
    fx.stop.store(true, .release);
    w.beginDrain();
    try std.testing.expectEqual(@as(u32, 0), w.conns.live + w.sessions.live);
    try std.testing.expect(cancelQueuedFor(w, listen) == null);
    try std.testing.expectEqual(Worker.Settle.busy, w.settle());

    // The descriptor stays while the ring holds entries that may name it, and
    // goes on the lap that finds them taken. Something else takes the number
    // at once: nothing the worker still owes may name it.
    try std.testing.expectEqual(old_fd, w.listeners[0].fd);
    try fx.ringAccepts();
    w.finishLap();
    try std.testing.expectEqual(@as(sys.fd_t, -1), w.listeners[0].fd);
    const reuse_rc = linux.socket(linux.AF.INET, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC, 0);
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(reuse_rc));
    const reused: sys.fd_t = @intCast(reuse_rc);
    try std.testing.expectEqual(old_fd, reused);

    // That lap asked again for both cancels, by operation, not by descriptor.
    const listen_cancel = try cancelCompletion(w, listen, 0);
    const wake_cancel = try cancelCompletion(w, wake, negErrno(.ALREADY));
    try std.testing.expect(cancelQueuedFor(w, listen).?.fd != reused);
    try std.testing.expect(queuedFor(w, listen) == null);

    // A cancel's own completion is not its target's, whatever it reports.
    w.dispatch(listen_cancel);
    w.dispatch(wake_cancel);
    try std.testing.expectEqual(Worker.Settle.busy, w.settle());

    // The wake read ends and is not read again.
    w.dispatch(posted(wake, negErrno(.CANCELED), 0));
    try std.testing.expect(queuedFor(w, wake) == null);
    try std.testing.expectEqual(Worker.Settle.busy, w.settle());

    // A continuing completion leaves the receive in flight.
    w.dispatch(posted(listen, negErrno(.INTR), linux.IORING_CQE_F_MORE));
    try std.testing.expectEqual(Worker.Settle.busy, w.settle());
    // While it is, the tick stays the progress source: never cancelled, and
    // armed again each time it fires.
    try std.testing.expectError(error.TestExpectedCancel, cancelCompletion(w, tick, 0));
    const before = queuedTicks(w);
    fx.tick();
    try std.testing.expectEqual(before + 1, queuedTicks(w));
    try std.testing.expectEqual(Worker.Settle.busy, w.settle());
    try std.testing.expectError(error.TestExpectedCancel, cancelCompletion(w, tick, 0));
    // Its final completion ends it, and the retired listener is not re-armed.
    w.dispatch(posted(listen, negErrno(.CANCELED), 0));
    try std.testing.expect(queuedFor(w, listen) == null);

    // Only the tick is left: cancelled, not re-armed, and waited out.
    const ticks = queuedTicks(w);
    try std.testing.expectEqual(Worker.Settle.busy, w.settle());
    const tick_cancel = try cancelCompletion(w, tick, 0);
    try std.testing.expectEqual(Worker.Settle.busy, w.settle());
    try std.testing.expectEqual(@as(usize, 1), cancelsQueuedFor(w, tick));
    w.dispatch(posted(tick, negErrno(.CANCELED), 0));
    try std.testing.expectEqual(ticks, queuedTicks(w));
    w.armControls();
    try std.testing.expectEqual(ticks, queuedTicks(w));
    // The tick is gone, but the cancel that stopped it is still out.
    try std.testing.expectEqual(Worker.Settle.busy, w.settle());
    w.dispatch(tick_cancel);
    try std.testing.expectEqual(Worker.Settle.retired, w.settle());

    // The descriptor that took the old number was never touched.
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.fcntl(reused, linux.F.GETFD, 0)));
}

fn cancelsQueuedFor(w: *Worker, target: UD) usize {
    var n: usize = 0;
    var it = queuedEntries(w);
    while (it.next()) |s| {
        if (s.opcode == .ASYNC_CANCEL and s.addr == target.pack()) n += 1;
    }
    return n;
}

/// A UDP flow with a reply in the ring that names the listener's descriptor,
/// and the socket of the client it is for.
fn queueReply(fx: *Fixture) !struct { client: sys.fd_t, reply: UD } {
    const w = &fx.w;
    const loopback = try sys.Addr.parse("127.0.0.1:0");
    const client = try sys.makeListener(loopback, .{ .stream = false, .reuseport = false });
    w.listeners[0].fd = try sys.makeListener(loopback, .{ .stream = false, .reuseport = false });
    w.listeners[0].arm = .{};
    const recv, const look, const request = try opensFlow(w, (try sys.localAddr(client)).port, 0);
    w.dispatch(posted(look, negErrno(.AGAIN), 0));
    w.dispatch(posted(request, 4, 0));
    w.dispatch(posted(recv, 4, F_MORE | F_BUFFER | (1 << linux.IORING_CQE_BUFFER_SHIFT)));
    const reply = queued(w, 0);
    try std.testing.expectEqual(w.listeners[0].fd, reply.fd);
    return .{ .client = client, .reply = UD.unpack(reply.user_data) };
}

// ADR-0006 at the stop. The kernel looks a queued entry's descriptor up when
// it takes the entry, and it may refuse the drain's submit or take only some.
test "a reply the ring has not taken at the stop never leaves on what another thread opens meanwhile" {
    try Fixture.inChild(.{ .proto = .udp, .ring_flags = linux.IORING_SETUP_R_DISABLED }, struct {
        fn scenario(fx: *Fixture) !void {
            const w = &fx.w;
            const flow = try queueReply(fx);
            fx.stop.store(true, .release);
            w.beginDrain();
            // Another thread's socket gets the lowest free number.
            const rc = linux.socket(linux.AF.INET, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC, 0);
            try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(rc));
            try fx.ringAccepts();
            _ = try w.waitForCompletions();
            var pfd = [_]linux.pollfd{.{ .fd = flow.client, .events = linux.POLL.IN, .revents = 0 }};
            try std.testing.expectEqual(@as(usize, 0), linux.poll(&pfd, 1, 100));
            // Taken, nothing names the descriptor any more.
            w.finishLap();
            try std.testing.expectEqual(@as(sys.fd_t, -1), w.listeners[0].fd);
        }
    }.scenario);
}

test "a reply behind the entry the drain's submit stopped at still finds the listener's own socket" {
    try Fixture.inChild(.{ .proto = .udp }, struct {
        fn scenario(fx: *Fixture) !void {
            const w = &fx.w;
            // The kernel takes entries up to the first it cannot start.
            const bad = w.sqe().?;
            bad.prep_nop();
            bad.opcode = @fromBackingInt(255);
            bad.user_data = (UD{ .op = .ignore }).pack();
            const flow = try queueReply(fx);
            fx.stop.store(true, .release);
            w.beginDrain();
            try std.testing.expectEqual(@as(sys.fd_t, -1), w.listeners[0].fd);
            var cqes: [16]linux.io_uring_cqe = undefined;
            for (cqes[0..try w.ring.copy_cqes(&cqes, 0)]) |cqe| {
                if (cqe.user_data != flow.reply.pack()) continue;
                // Shut down, not a number that names nothing or another's.
                return std.testing.expectEqual(negErrno(.PIPE), cqe.res);
            }
            return error.TestExpectedReply;
        }
    }.scenario);
}

test "a drain on a ring that takes nothing ends, with the listener out of service and its descriptor kept" {
    try Fixture.inChild(.{ .ring_flags = linux.IORING_SETUP_R_DISABLED }, struct {
        fn scenario(fx: *Fixture) !void {
            const w = &fx.w;
            const other = try armSharedListener(fx, false);
            const fd = w.listeners[0].fd;
            fx.stop.store(true, .release);
            const began = sys.nowMs();
            try std.testing.expectEqual(Worker.RunEnd.ring_unusable, w.run());
            // By itself, and not because drain_timeout has passed.
            const took = sys.nowMs() - began;
            if (took >= fx.cfg.drain_timeout_ms) std.debug.print("the drain took {d} ms\n", .{took});
            try std.testing.expect(took < fx.cfg.drain_timeout_ms);
            w.retainAfterRingFailure();
            try std.testing.expect(!listening(other));
            try std.testing.expect(descriptorOpen(fd));
        }
    }.scenario);
}

test "a tick refused while it is being retired is waited out, not asked for again" {
    try Fixture.inChild(.{ .ring_flags = linux.IORING_SETUP_R_DISABLED }, retiringTickRefused);
}

fn retiringTickRefused(fx: *Fixture) !void {
    const w = &fx.w;
    const listen = try armControlFixture(fx);
    fx.stop.store(true, .release);
    w.beginDrain();
    w.dispatch(try cancelCompletion(w, listen, 0));
    w.dispatch(try cancelCompletion(w, .{ .op = .wake }, 0));
    w.dispatch(posted(.{ .op = .wake }, negErrno(.CANCELED), 0));
    w.dispatch(posted(listen, negErrno(.CANCELED), 0));
    // Its cancel is refused: the tick still ends by itself within a tick.
    fx.ringRefuses();
    try std.testing.expectEqual(Worker.Settle.busy, w.settle());
    try std.testing.expectEqual(Worker.Settle.busy, w.settle());
    const ticks = queuedTicks(w);
    w.dispatch(posted(.{ .op = .tick }, negErrno(.TIME), 0));
    try std.testing.expectEqual(ticks, queuedTicks(w));
    try std.testing.expectEqual(Worker.Settle.retired, w.settle());
}

test "a final completion withheld past the drain bound is given up on, not released" {
    try Fixture.inChild(.{}, withheldFinalCompletion);
}

fn withheldFinalCompletion(fx: *Fixture) !void {
    const w = &fx.w;
    const listen = try armControlFixture(fx);
    const start = w.now;
    fx.stop.store(true, .release);
    w.beginDrain();
    w.dispatch(try cancelCompletion(w, listen, 0));
    w.dispatch(try cancelCompletion(w, .{ .op = .wake }, 0));
    w.dispatch(posted(.{ .op = .wake }, negErrno(.CANCELED), 0));
    // The accept's final completion never comes. Ticks keep coming, and the
    // drain deadline's forced close has nothing to close.
    var now = start;
    while (now < start + fx.cfg.drain_timeout_ms + 1_990) : (now += fx.cfg.tick_ms * 50) {
        w.now = now;
        fx.tick();
        try std.testing.expectEqual(Worker.Settle.busy, w.settle());
    }
    // Two seconds past the drain deadline the worker stops waiting, and says
    // so: nothing has proved the backing free.
    w.now = start + fx.cfg.drain_timeout_ms + 2_000;
    try std.testing.expectEqual(Worker.Settle.abandoned, w.settle());
}

/// An idle relay held open at the stop: both receives armed, nothing to send.
fn heldRelay(fx: *Fixture) u32 {
    const w = &fx.w;
    const ci = w.conns.alloc().?;
    w.conns.at(ci).* = .{ .gen = 3, .state = .active, .fd_c = fx.pair[0], .fd_u = fx.pair[1] };
    tcp.armRecv(w, ci, 0);
    tcp.armRecv(w, ci, 1);
    return ci;
}

/// A relay whose peers the test has: its connection, and the client's and the
/// backend's ends of its two sockets. Its receives are with the kernel.
const Relayed = struct {
    ci: u32,
    fd: [2]sys.fd_t,
    peer: [2]sys.fd_t,

    fn open(fx: *Fixture) !Relayed {
        var pairs: [2][2]sys.fd_t = undefined;
        for (&pairs) |*pair|
            try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.socketpair(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.CLOEXEC | linux.SOCK.NONBLOCK, 0, pair)));
        return on(fx, pairs);
    }

    /// On the client's pair of sockets and the backend's: zl4's, and the peer's.
    fn on(fx: *Fixture, pairs: [2][2]sys.fd_t) !Relayed {
        const w = &fx.w;
        const r: Relayed = .{ .ci = w.conns.alloc().?, .fd = .{ pairs[0][0], pairs[1][0] }, .peer = .{ pairs[0][1], pairs[1][1] } };
        w.conns.at(r.ci).* = .{ .gen = 3, .state = .active, .fd_c = r.fd[0], .fd_u = r.fd[1], .last_ms = w.now };
        if (fx.lc.idle_timeout_ms > 0) w.conn_wheel.push(w.conns.items, r.ci, fx.lc.idle_timeout_ms);
        for (0..2) |dir| tcp.armRecv(w, r.ci, @intCast(dir));
        return r;
    }

    fn recv(r: Relayed, dir: u1) UD {
        return .{ .op = .tcp_recv, .idx = @intCast(r.ci), .dir = dir, .gen = 3 };
    }

    /// Whether closing resets the client's socket, and the backend's.
    fn expectResets(r: Relayed, client: bool, backend: bool) !void {
        try std.testing.expectEqual([2]bool{ client, backend }, .{ try resetsOnClose(r.fd[0]), try resetsOnClose(r.fd[1]) });
    }
};
const resetsOnClose = @import("test_worker.zig").resetsOnClose;

/// One lap of `run`: enter the ring, and what follows.
fn lap(w: *Worker) !void {
    return lapOf(w, Worker.CQE_BATCH);
}

/// The same, with room for `batch` completions at a time.
fn lapOf(w: *Worker, comptime batch: usize) !void {
    var cqes: [batch]linux.io_uring_cqe = undefined;
    _ = try w.waitForCompletions();
    w.completeLap(&cqes, true);
}

/// Everything `peer` can read now.
fn readAll(peer: sys.fd_t) usize {
    var into: [8192]u8 = undefined;
    var got: usize = 0;
    while (true) {
        const rc = linux.recvfrom(peer, &into, into.len, linux.MSG.DONTWAIT, null, null);
        if (linux.errno(rc) != .SUCCESS or rc == 0) return got;
        got += rc;
    }
}

/// The kernel posts the tick's completion now, and `after` more behind it.
/// What the test's sockets get from here on comes behind those.
fn postTick(w: *Worker, after: u32) !void {
    for (0..after + 1) |i| {
        const s = w.sqe() orelse return error.SubmissionQueueFull;
        s.prep_nop();
        s.user_data = (UD{ .op = if (i == 0) .tick else .ignore }).pack();
    }
    _ = try w.ring.submit();
}

// #185. The worker was held up. The tick was due first, so its completion is
// ahead of what a peer sent before the deadline, in the same batch, in a later
// one, or in one that the queue had no room for. On the ring zl4 uses, the
// kernel does not even post it before it is entered again.
test "idle_timeout is judged after the bytes that have arrived, whichever batch brings them" {
    inline for (.{ .{ 0, 8 }, .{ 0, 1 }, .{ 5, 2 }, .{ 60, 64 } }) |c| {
        try Fixture.inChild(.{ .ring_flags = kernel.ring_flags }, struct {
            fn scenario(fx: *Fixture) !void {
                try bytesBehindTick(fx, c[0], c[1]);
            }
        }.scenario);
    }
}

fn bytesBehindTick(fx: *Fixture, between: u32, comptime batch: usize) !void {
    const w = &fx.w;
    fx.lc.idle_timeout_ms = 50;
    const r = try Relayed.open(fx);
    _ = try w.ring.submit();
    sys.sleepMs(100);
    try postTick(w, between);
    try std.testing.expectEqual(@as(usize, 7), linux.write(r.peer[0], "in time", 7));
    try lapOf(w, batch);
    while (w.judge_by != 0) try lapOf(w, batch);
    try std.testing.expectEqual(tcp.State.active, w.conns.at(r.ci).state);
    try std.testing.expectEqual(@as(u64, 0), fx.stats.timeouts.get());
    try std.testing.expectEqual(@as(usize, 7), readAll(r.peer[1]));

    // Silent from here on, it ends as ever.
    sys.sleepMs(100);
    try postTick(w, 0);
    try lapOf(w, batch);
    // The tick's lap begins the judgement, and is not itself the quiet one.
    try std.testing.expectEqual(tcp.State.active, w.conns.at(r.ci).state);
    try lapOf(w, batch);
    try std.testing.expectEqual(tcp.State.closing, w.conns.at(r.ci).state);
    try std.testing.expectEqual(@as(u64, 1), fx.stats.timeouts.get());
    try r.expectResets(false, false);
}

// Waiting for what has arrived, the worker went on receiving without a lap
// that sends: a relay at full speed filled the whole arena on every tick with
// a deadline due (bufs_held 320 -> 7,800 of 8,192).
test "with a deadline due, a lap takes in no more than any other before it passes it on" {
    try Fixture.inChild(.{ .ring_flags = kernel.ring_flags, .sq_entries = 128 }, struct {
        fn scenario(fx: *Fixture) !void {
            const w = &fx.w;
            const bulk = try Relayed.open(fx);
            fx.lc.idle_timeout_ms = 50;
            const idle = try Relayed.open(fx);
            _ = try w.ring.submit();
            sys.sleepMs(100);
            const bytes: [45 * 4096]u8 = @splat('b');
            try postTick(w, 0);
            try std.testing.expectEqual(bytes.len, linux.write(bulk.peer[0], &bytes, bytes.len));
            var got: usize = 0;
            for (0..20) |_| {
                const before = w.br.held;
                try lap(w);
                // One run of a multishot receive.
                if (w.br.held > before + 33) std.debug.print("one lap took in {d} buffers\n", .{w.br.held - before});
                try std.testing.expect(w.br.held <= before + 33);
                got += readAll(bulk.peer[1]);
            }
            try std.testing.expectEqual(bytes.len, got);
            // The deadline is judged all the same.
            try std.testing.expect(w.conns.at(idle.ci).state != .active);
            try std.testing.expectEqual(@as(u64, 1), fx.stats.timeouts.get());
            try std.testing.expectEqual(tcp.State.active, w.conns.at(bulk.ci).state);
        }
    }.scenario);
}

// What had arrived is not known to have been dispatched.
test "a lap whose enter failed judges no deadline" {
    try Fixture.inChild(.{ .ring_flags = linux.IORING_SETUP_R_DISABLED }, struct {
        fn scenario(fx: *Fixture) !void {
            const w = &fx.w;
            fx.lc.idle_timeout_ms = 50;
            const r = try Relayed.open(fx);
            w.now += 100;
            var cqes: [8]linux.io_uring_cqe = undefined;
            sys.sleepMs(100);
            w.dispatch(posted(.{ .op = .tick }, negErrno(.TIME), 0));
            for (0..3) |_| {
                // The ring is not enabled yet.
                try std.testing.expectEqual(linux.E.BADFD, linux.errno(linux.io_uring_enter(w.ring.fd, 0, 0, linux.IORING_ENTER_GETEVENTS, null)));
                w.completeLap(&cqes, false);
                try std.testing.expectEqual(tcp.State.active, w.conns.at(r.ci).state);
            }
            try fx.ringAccepts();
            for (0..3) |_| try lap(w);
            try std.testing.expect(w.conns.at(r.ci).state != .active);
            try std.testing.expectEqual(@as(u64, 1), fx.stats.timeouts.get());
        }
    }.scenario);
}

// 45 buffers unread and then the end, all there before the kernel first looks:
// the receive runs again after the 33rd, and finds the last bytes.
test "however a stream ends behind a long run of its bytes, the relay does not stand" {
    inline for (.{ Ending.end, Ending.end_reset, Ending.reset }) |how| {
        try Fixture.inChild(.{ .ring_flags = kernel.ring_flags, .sq_entries = 128 }, struct {
            fn scenario(fx: *Fixture) !void {
                try endsBehindRun(fx, how);
            }
        }.scenario);
    }
}
const Ending = @import("test_worker.zig").Ending;

fn endsBehindRun(fx: *Fixture, how: Ending) !void {
    const w = &fx.w;
    const tcpPair = @import("test_worker.zig").tcpPair;
    const r = try Relayed.on(fx, .{ try tcpPair(1 << 20), try tcpPair(1 << 20) });
    _ = try w.ring.submit();
    const bytes: [45 * 4096 + 100]u8 = @splat('b');
    var sent: usize = 0;
    while (sent < bytes.len) {
        const rc = linux.write(r.peer[0], bytes[sent..].ptr, bytes.len - sent);
        try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(rc));
        sent += rc;
    }
    sys.sleepMs(20);
    how.of(r.peer[0]);
    sys.sleepMs(20);
    const c = w.conns.at(r.ci);
    var got: usize = 0;
    for (0..60) |_| {
        try lap(w);
        got += readAll(r.peer[1]);
        if (c.state != .active) break;
    }
    if (how == .reset) {
        try std.testing.expectEqual(tcp.State.closing, c.state);
        try std.testing.expectEqual(@as(u64, 1), fx.stats.peer_resets.get());
        return;
    }
    try std.testing.expectEqual(bytes.len, got);
    try std.testing.expect(c.dirs[0].flags.fin_sent);
    try std.testing.expectEqual(@as(u64, 0), fx.stats.peer_resets.get());
}

// A judgement costs a lap that does not sleep, and a tick comes four times a
// second or oftener: with nothing to end, it begins none.
test "a tick with no deadline to judge does not enter the kernel again" {
    inline for (.{ .{ 0, false }, .{ 60_000, false }, .{ 50, true } }) |c| {
        try Fixture.inChild(.{ .ring_flags = kernel.ring_flags }, struct {
            fn scenario(fx: *Fixture) !void {
                const w = &fx.w;
                fx.lc.idle_timeout_ms = c[0];
                _ = try Relayed.open(fx);
                _ = try w.ring.submit();
                sys.sleepMs(100);
                try postTick(w, 0);
                try lap(w);
                try std.testing.expectEqual(c[1], w.judge_by != 0);
                try std.testing.expect(!w.expiry_due);
            }
        }.scenario);
    }
}

// Every lap brings some, for ever.
test "a flood of completions does not put idle_timeout off" {
    try Fixture.inChild(.{ .ring_flags = kernel.ring_flags }, floodBehindTick);
}

fn floodBehindTick(fx: *Fixture) !void {
    const w = &fx.w;
    fx.lc.idle_timeout_ms = 50;
    const r = try Relayed.open(fx);
    _ = try w.ring.submit();
    sys.sleepMs(100);
    try postTick(w, 0);
    try lap(w);
    const began = w.now;
    while (w.conns.at(r.ci).state == .active) {
        // Behind the deadline by a bound of its own, however many relays the
        // worker has and however slow it is: a stop is cut by the clock.
        try std.testing.expect(w.now < began + Worker.judge_within_ms);
        try nopLap(w);
    }
    try std.testing.expect(w.now >= began + Worker.judge_within_ms);
    try std.testing.expectEqual(@as(u64, 1), fx.stats.timeouts.get());
}

/// A lap that brings something, whatever the sockets have.
fn nopLap(w: *Worker) !void {
    const s = w.sqe() orelse return error.SubmissionQueueFull;
    s.prep_nop();
    s.user_data = (UD{ .op = .ignore }).pack();
    try lap(w);
}

// What came while the judgement waited is not held against the deadline, nor
// for it: silent for all of `idle_timeout` when the tick came, a relay ends,
// and one that was not yet does not, however long the judgement took.
test "a deadline is judged as of the time it was met" {
    try Fixture.inChild(.{ .ring_flags = kernel.ring_flags }, struct {
        fn scenario(fx: *Fixture) !void {
            const w = &fx.w;
            fx.lc.idle_timeout_ms = 1_000;
            const met = try Relayed.open(fx);
            const not_yet = try Relayed.open(fx);
            _ = try w.ring.submit();
            try postTick(w, 0);
            w.conn_wheel.remove(w.conns.items, met.ci);
            w.conn_wheel.remove(w.conns.items, not_yet.ci);
            for ([_]Relayed{ met, not_yet }) |r| w.conn_wheel.push(w.conns.items, r.ci, 0);
            sys.sleepMs(300);
            try nopLap(w);
            try std.testing.expect(w.judge_by != 0);
            w.conns.at(met.ci).last_ms = w.judged_at - 1_000;
            w.conns.at(not_yet.ci).last_ms = w.judged_at - 1_000 + 1;
            while (w.judge_by != 0) try nopLap(w);
            try std.testing.expect(w.conns.at(met.ci).state != .active);
            try std.testing.expectEqual(tcp.State.active, w.conns.at(not_yet.ci).state);
        }
    }.scenario);
}

// Nothing else is about to complete: asleep, it would judge at the next tick.
test "a worker with a deadline to judge does not sleep" {
    try Fixture.inChild(.{ .ring_flags = kernel.ring_flags }, struct {
        fn scenario(fx: *Fixture) !void {
            const w = &fx.w;
            fx.cfg.tick_ms = 5_000;
            fx.lc.idle_timeout_ms = 50;
            w.armWake(); // Without it no lap sleeps (`mayWait`).
            const r = try Relayed.open(fx);
            _ = try w.ring.submit();
            sys.sleepMs(100);
            try postTick(w, 0);
            try lap(w);
            try std.testing.expect(w.judge_by != 0);
            const before = sys.nowMs();
            try lap(w);
            try std.testing.expect(sys.nowMs() < before + 2_000);
            try std.testing.expect(w.conns.at(r.ci).state != .active);
        }
    }.scenario);
}

// A tick shorter than a lap comes in every one of them.
test "a tick in every lap does not put idle_timeout off" {
    try Fixture.inChild(.{ .ring_flags = kernel.ring_flags }, struct {
        fn scenario(fx: *Fixture) !void {
            const w = &fx.w;
            fx.lc.idle_timeout_ms = 50;
            const r = try Relayed.open(fx);
            _ = try w.ring.submit();
            sys.sleepMs(100);
            for (0..2) |_| {
                try std.testing.expectEqual(tcp.State.active, w.conns.at(r.ci).state);
                try postTick(w, 0);
                try lap(w);
            }
            try std.testing.expectEqual(tcp.State.closing, w.conns.at(r.ci).state);
        }
    }.scenario);
}

/// What a relay has at the drain deadline.
const AtDeadline = enum {
    nothing,
    /// Bytes for the client, sent and not yet taken by the kernel.
    held,
    /// The client's bytes, which no buffer was free to read.
    unread,
    /// The backend's whole stream passed on, and bytes for the backend.
    answered,
    /// Bytes for the backend that the kernel has, and zl4 still pins.
    pinned,
    /// The client's bytes, in a completion behind the tick's.
    arrived,
};

// `drain_timeout` cuts a relay as `idle_timeout` does (#185): what a peer has
// must not pass for the whole. With nothing left to pass on it ends normally.
test "the drain deadline resets a relay that has bytes to pass on, but no peer that has had its whole stream" {
    inline for (comptime std.enums.values(AtDeadline)) |has| {
        try Fixture.inChild(.{ .ring_flags = kernel.ring_flags }, struct {
            fn scenario(fx: *Fixture) !void {
                try endsAtDeadline(fx, has);
            }
        }.scenario);
    }
}

fn endsAtDeadline(fx: *Fixture, has: AtDeadline) !void {
    const w = &fx.w;
    fx.cfg.drain_timeout_ms = 50;
    if (has == .pinned) fx.lc.zerocopy_min = 1;
    if (has == .unread) for (0..64) |bid| w.br.take(@intCast(bid), 0, 1);
    const r = try Relayed.open(fx);
    const c = w.conns.at(r.ci);
    if (has == .arrived) _ = try w.ring.submit();
    w.now = sys.nowMs();
    fx.stop.store(true, .release);
    w.beginDrain();
    switch (has) {
        .nothing, .arrived => {},
        .held => c.dirs[1].send.arrived(tcp.sendEnv(w, r.ci, 1), 0, 100),
        .unread => {
            try std.testing.expectEqual(rearm.State.short_of_buffers, c.dirs[0].arm.state);
            try std.testing.expectEqual(@as(usize, 1), linux.write(r.peer[0], "x", 1));
        },
        .answered => {
            w.dispatch(posted(r.recv(1), 0, 0));
            try std.testing.expect(c.dirs[1].flags.fin_sent);
            c.dirs[0].send.arrived(tcp.sendEnv(w, r.ci, 0), 0, 100);
        },
        .pinned => {
            c.dirs[0].send.arrived(tcp.sendEnv(w, r.ci, 0), 0, 100);
            tcp.kick(w, r.ci, 0);
            w.dispatch(posted(.{ .op = .tcp_send, .idx = @intCast(r.ci), .dir = 0, .gen = 3, .aux = 0 }, 100, F_MORE));
            try std.testing.expectEqual(send_pipeline.Status.empty, c.dirs[0].send.status());
            try std.testing.expect(c.dirs[0].send.queued > 0);
        },
    }
    for (0..2) |dir| tcp.kick(w, r.ci, @intCast(dir));
    if (has == .arrived) {
        // Held up past the deadline. The byte is behind the tick, and came
        // in time: it is passed on, and nothing is left.
        sys.sleepMs(100);
        try postTick(w, 0);
        try std.testing.expectEqual(@as(usize, 1), linux.write(r.peer[0], "x", 1));
        for (0..4) |_| if (c.state == .active) try lapOf(w, 1);
        try std.testing.expectEqual(@as(usize, 1), readAll(r.peer[1]));
    } else {
        w.now = w.drain_deadline;
        w.judgeNow();
    }
    try std.testing.expectEqual(Worker.Settle.busy, w.settle());
    try std.testing.expectEqual(tcp.State.closing, c.state);
    switch (has) {
        .nothing, .pinned, .arrived => try r.expectResets(false, false),
        .held, .unread => try r.expectResets(true, true),
        .answered => try r.expectResets(false, true),
    }
}

/// What the backend has sent when `half_close off` meets the client's end of
/// stream.
const AtFirstEnd = enum {
    nothing,
    /// Bytes no buffer was free to read.
    unread,
    /// Its own end of stream, which zl4 has not read either.
    ended,
    /// Bytes in a completion behind the one of the client's end of stream.
    behind,
};

// Without `half_close` the first end of stream ends the relay. What the other
// peer had sent by then is lost only if the relay says so.
test "without half_close, bytes that had arrived are passed on or the relay is reset" {
    inline for (comptime std.enums.values(AtFirstEnd)) |has| {
        try Fixture.inChild(.{ .ring_flags = kernel.ring_flags }, struct {
            fn scenario(fx: *Fixture) !void {
                try endsAtFirstEnd(fx, has);
            }
        }.scenario);
    }
}

fn endsAtFirstEnd(fx: *Fixture, has: AtFirstEnd) !void {
    const w = &fx.w;
    fx.lc.half_close = false;
    const r = try Relayed.open(fx);
    const c = w.conns.at(r.ci);
    if (has == .unread or has == .ended) {
        // Every buffer is held, and the backend's receive waits for one.
        for (0..64) |bid| w.br.take(@intCast(bid), 0, 1);
        w.dispatch(posted(r.recv(1), negErrno(.NOBUFS), 0));
        try std.testing.expectEqual(rearm.State.short_of_buffers, c.dirs[1].arm.state);
        if (has == .unread) try std.testing.expectEqual(@as(usize, 1), linux.write(r.peer[1], "x", 1));
        if (has == .ended) _ = linux.shutdown(r.peer[1], linux.SHUT.WR);
        w.dispatch(posted(r.recv(0), 0, 0));
    } else {
        _ = try w.ring.submit();
        _ = linux.shutdown(r.peer[0], linux.SHUT.WR);
        if (has == .behind) try std.testing.expectEqual(@as(usize, 6), linux.write(r.peer[1], "answer", 6));
        for (0..6) |_| if (c.state == .active) try lap(w);
    }
    errdefer std.debug.print("the backend had sent: {s}\n", .{@tagName(has)});
    try std.testing.expectEqual(tcp.State.closing, c.state);
    const reset = try resetsOnClose(r.fd[0]);
    try std.testing.expectEqual(reset, try resetsOnClose(r.fd[1]));
    switch (has) {
        .nothing, .ended => try std.testing.expect(!reset),
        .unread => try std.testing.expect(reset),
        .behind => {
            // What the relay sent on its way out counts.
            _ = try w.ring.submit();
            try std.testing.expect(reset or readAll(r.peer[0]) == 6);
        },
    }
}

// The drain deadline and the 2 s grace are the worker's own, the tick only
// its cadence. A tick longer than the grace (#184's smoke: `tick 5s`,
// `drain_timeout 3s`) left the forced close to the first tick past the
// deadline, the same lap that gave up: `WorkerUnsettled` with the relay's
// cancels just written.
test "a held relay is closed on the lap that reaches the drain deadline, not at a later tick" {
    try Fixture.inChild(.{}, heldRelayClosedAtDeadline);
}

fn heldRelayClosedAtDeadline(fx: *Fixture) !void {
    const w = &fx.w;
    fx.cfg.tick_ms = 5_000;
    fx.cfg.drain_timeout_ms = 3_000;
    const listen = try armControlFixture(fx);
    const ci = heldRelay(fx);
    const c = w.conns.at(ci);
    fx.stop.store(true, .release);
    w.beginDrain();
    w.dispatch(try cancelCompletion(w, listen, 0));
    w.dispatch(posted(listen, negErrno(.CANCELED), 0));
    w.dispatch(try cancelCompletion(w, .{ .op = .wake }, 0));
    w.dispatch(posted(.{ .op = .wake }, negErrno(.CANCELED), 0));
    // Before the deadline the relay keeps running.
    try std.testing.expectEqual(Worker.Settle.busy, w.settle());
    try std.testing.expectEqual(tcp.State.active, c.state);

    // The deadline falls between ticks: no tick completes here.
    w.now = w.drain_deadline;
    w.judgeNow();
    try std.testing.expectEqual(Worker.Settle.busy, w.settle());
    try std.testing.expectEqual(tcp.State.closing, c.state);
    const recv = [2]UD{
        .{ .op = .tcp_recv, .idx = @intCast(ci), .dir = 0, .gen = 3 },
        .{ .op = .tcp_recv, .idx = @intCast(ci), .dir = 1, .gen = 3 },
    };
    const close = UD{ .op = .tcp_close, .idx = @intCast(ci), .gen = 3 };
    for (recv) |r| {
        w.dispatch(try cancelCompletion(w, r, 0));
        w.dispatch(posted(r, negErrno(.CANCELED), 0));
    }
    w.dispatch(posted(close, 0, 0));
    w.dispatch(posted(close, 0, 0));
    try std.testing.expectEqual(@as(u32, 0), w.conns.live);

    // Inside the grace, the tick is retired and waited out like the rest.
    w.now += 1;
    try std.testing.expectEqual(Worker.Settle.busy, w.settle());
    const tick = UD{ .op = .tick };
    const tick_cancel = try cancelCompletion(w, tick, 0);
    w.dispatch(posted(tick, negErrno(.CANCELED), 0));
    w.dispatch(tick_cancel);
    try std.testing.expectEqual(Worker.Settle.retired, w.settle());
}

// A worker held up from the drain's start until past the grace gave up on its
// first lap, without having closed anything: exit 1, and the kernel's closes
// told each peer that a part was the whole.
test "a drain whose first lap at the deadline comes later than the grace closes what is left before the grace runs" {
    try Fixture.inChild(.{ .ring_flags = kernel.ring_flags }, struct {
        fn scenario(fx: *Fixture) !void {
            const w = &fx.w;
            w.listeners[0].arm = .{};
            const r = try Relayed.open(fx);
            w.armTick();
            _ = try w.ring.submit();
            w.now = sys.nowMs();
            fx.stop.store(true, .release);
            w.beginDrain();
            // Held up for the drain, the grace and 700 ms.
            const held_up = fx.cfg.drain_timeout_ms + Worker.retire_grace_ms + 700;
            w.drain_deadline -= held_up;
            w.abandon_at -= held_up;
            var laps: u32 = 0;
            while (w.conns.at(r.ci).state == .active) : (laps += 1) {
                try std.testing.expect(laps < 10);
                try lap(w);
                try std.testing.expectEqual(Worker.Settle.busy, w.settle());
            }
            try std.testing.expect(w.abandon_at >= sys.nowMs() + Worker.retire_grace_ms - 500);
            // Nothing holds it up any more, and it ends cleanly.
            const end = while (laps < 200) : (laps += 1) {
                try lap(w);
                const s = w.settle();
                if (s != .busy) break s;
            } else .busy;
            try std.testing.expectEqual(Worker.Settle.retired, end);
        }
    }.scenario);
}

// One failed enter says nothing, and the next lap judges. When none works any
// more, no lap would: the worker gives up at the end of the grace all the same,
// and what it leaves to the kernel does not pass for a whole stream.
test "a drain whose every enter fails gives up at the end of the grace, and resets what holds bytes" {
    try Fixture.inChild(.{}, struct {
        fn scenario(fx: *Fixture) !void {
            const w = &fx.w;
            w.listeners[0].arm = .{};
            const r = try Relayed.open(fx);
            w.now = sys.nowMs();
            fx.stop.store(true, .release);
            w.beginDrain();
            w.conns.at(r.ci).dirs[1].send.arrived(tcp.sendEnv(w, r.ci, 1), 0, 100);
            var cqes: [8]linux.io_uring_cqe = undefined;
            const past = fx.cfg.drain_timeout_ms + Worker.retire_grace_ms;
            // Inside the grace, however many fail.
            w.drain_deadline -= past - 500;
            w.abandon_at -= past - 500;
            for (0..100) |_| {
                w.completeLap(&cqes, false);
                try std.testing.expectEqual(Worker.Settle.busy, w.settle());
            }
            // Past it, after a lap that worked, a few that fail say nothing.
            w.completeLap(&cqes, true);
            w.drain_deadline -= 600;
            w.abandon_at -= 600;
            for (0..64) |_| {
                w.completeLap(&cqes, false);
                try std.testing.expectEqual(Worker.Settle.busy, w.settle());
            }
            w.completeLap(&cqes, false);
            try std.testing.expectEqual(Worker.Settle.abandoned, w.settle());
            try r.expectResets(true, true);
        }
    }.scenario);
}

// The same, through the ring: a draining worker's wait must end by its next
// deadline. Nothing completes here unless the worker acts, and the only timer
// armed is a 5 s tick.
test "a draining worker's wait ends at its drain deadline, not at a longer tick" {
    try Fixture.inChild(.{}, drainWaitBoundedByDeadline);
}

fn drainWaitBoundedByDeadline(fx: *Fixture) !void {
    const w = &fx.w;
    fx.cfg.tick_ms = 5_000;
    fx.cfg.drain_timeout_ms = 200;
    w.listeners[0].arm = .{};
    const ci = heldRelay(fx);
    w.armTick();
    w.armWake();
    w.now = sys.nowMs();
    const start = w.now;
    fx.stop.store(true, .release);
    w.beginDrain();
    while (w.conns.at(ci).state == .active and sys.nowMs() - start < 4_000) {
        try lap(w);
        try std.testing.expectEqual(Worker.Settle.busy, w.settle());
    }
    try std.testing.expectEqual(tcp.State.closing, w.conns.at(ci).state);
    // Closed at the deadline (200 ms), well before the tick (5 s).
    try std.testing.expect(sys.nowMs() - start < 1_000);
}

/// Laps of `run`'s draining loop, without the stop check, until the drain
/// deadline has been judged. Returns how long they took, in ms.
fn drainJudged(w: *Worker) !u64 {
    const before = sys.nowMs();
    for (0..10) |_| {
        try lap(w);
        try std.testing.expectEqual(Worker.Settle.busy, w.settle());
        if (w.cut_off) break;
    }
    return sys.nowMs() - before;
}

// A drain deadline that has already passed when the worker waits, before
// `settle` has acted on it: a zero `drain_timeout`, or a lap that ran late
// across the deadline. The next lap is due at once, not at the give-up bound
// (the grace, 2 s), which would leave the relay to the lap that gives up.
test "a drain deadline already passed when a draining worker waits takes the next lap at once" {
    try Fixture.inChild(.{}, drainDeadlinePassedBeforeWait);
}

fn drainDeadlinePassedBeforeWait(fx: *Fixture) !void {
    const w = &fx.w;
    fx.cfg.tick_ms = 5_000;
    fx.cfg.drain_timeout_ms = 0;
    w.listeners[0].arm = .{};
    const ci = heldRelay(fx);
    // No wake read: its cancel's completions would end the wait by themselves.
    w.armTick();
    w.now = sys.nowMs();
    fx.stop.store(true, .release);
    w.beginDrain();
    try std.testing.expect(w.drainWakeAt() <= sys.nowMs());
    try std.testing.expect(try drainJudged(w) < 500);
    try std.testing.expectEqual(tcp.State.closing, w.conns.at(ci).state);
}

test "a lap delayed across the drain deadline takes the next lap at once" {
    try Fixture.inChild(.{}, drainLapLateAcrossDeadline);
}

fn drainLapLateAcrossDeadline(fx: *Fixture) !void {
    const w = &fx.w;
    fx.cfg.tick_ms = 5_000;
    fx.cfg.drain_timeout_ms = 200;
    w.listeners[0].arm = .{};
    const ci = heldRelay(fx);
    w.armTick();
    w.now = sys.nowMs();
    fx.stop.store(true, .release);
    w.beginDrain();
    try std.testing.expectEqual(Worker.Settle.busy, w.settle());
    try std.testing.expectEqual(tcp.State.active, w.conns.at(ci).state);
    // The worker is held up past the deadline between this lap and the next.
    sys.sleepMs(300);
    try std.testing.expect(try drainJudged(w) < 500);
    try std.testing.expectEqual(tcp.State.closing, w.conns.at(ci).state);
    // `forceClose` moved the deadline on, so the expired deadline does not
    // spin: the next wake is a second out (or the give-up, if sooner).
    try std.testing.expect(w.drainWakeAt() > sys.nowMs() + 500);
}

// Once nothing is left for the forced close, a passed deadline is not a
// reason to wake: the worker waits for completions, bounded by the give-up.
test "a passed drain deadline with nothing left to close does not shorten the wait" {
    try Fixture.inChild(.{}, drainDeadlinePassedNothingLive);
}

fn drainDeadlinePassedNothingLive(fx: *Fixture) !void {
    const w = &fx.w;
    fx.cfg.tick_ms = 5_000;
    fx.cfg.drain_timeout_ms = 0;
    w.listeners[0].arm = .{};
    w.armTick();
    w.now = sys.nowMs();
    fx.stop.store(true, .release);
    w.beginDrain();
    try std.testing.expectEqual(w.abandon_at, w.drainWakeAt());
}

// A cancel the ring refuses during the drain is asked for again on the next
// lap, and the wait is short while one is owed: with a tick longer than the
// grace, the tick alone would ask only after the drain had given up.
test "a drain cancel the ring refused is asked for again on the next lap, not at a longer tick" {
    try Fixture.inChild(.{ .ring_flags = linux.IORING_SETUP_R_DISABLED }, refusedDrainCancelNextLap);
}

fn refusedDrainCancelNextLap(fx: *Fixture) !void {
    const w = &fx.w;
    fx.cfg.tick_ms = 5_000;
    fx.cfg.drain_timeout_ms = 3_000;
    const listen = try armControlFixture(fx);
    fx.ringRefuses();
    fx.stop.store(true, .release);
    w.beginDrain();
    try std.testing.expect(cancelQueuedFor(w, listen) == null);
    try std.testing.expect(w.retry_due);
    // Owed, the next lap is due within the recovery cadence.
    try std.testing.expect(w.drainWakeAt() <= sys.nowMs() + 1);

    // The ring accepts again; no tick completes.
    try fx.ringAccepts();
    w.now += 1;
    w.finishLap();
    try std.testing.expectEqual(Worker.Settle.busy, w.settle());
    _ = try cancelCompletion(w, listen, 0);
    _ = try cancelCompletion(w, .{ .op = .wake }, 0);
    try std.testing.expect(!w.retry_due);
    // Nothing owed: the wait is no longer cut short.
    try std.testing.expect(w.drainWakeAt() > sys.nowMs() + 1_000);
}

// ---------------------------------------------------------------------------
// #190: owned and borrowed listeners withdraw differently
// ---------------------------------------------------------------------------

/// A holder's listening socket, and the fixture's listener holding a second
/// reference to it with an accept armed, as `prepare` and `run` leave a
/// worker's listener. The holder's descriptor stays the test's.
fn armSharedListener(fx: *Fixture, borrowed: bool) !sys.fd_t {
    const holder = try sys.makeListener(try sys.Addr.parse("127.0.0.1:0"), .{ .stream = true, .reuseport = false, .backlog = 8 });
    const w = &fx.w;
    const l = &w.listeners[0];
    const rc = linux.fcntl(holder, linux.F.DUPFD_CLOEXEC, 0);
    if (linux.errno(rc) != .SUCCESS) return error.Unexpected;
    l.fd = @intCast(rc);
    l.borrowed = borrowed;
    l.arm = .{};
    w.armListener(0);
    w.armTick();
    w.armWake();
    try std.testing.expect(l.arm.inFlight());
    return holder;
}

fn listening(fd: sys.fd_t) bool {
    var v: i32 = 0;
    var len: linux.socklen_t = @sizeOf(i32);
    if (linux.errno(linux.getsockopt(fd, sys.SOL_SOCKET, linux.SO.ACCEPTCONN, @ptrCast(&v), &len)) != .SUCCESS) return false;
    return v == 1;
}

fn descriptorOpen(fd: sys.fd_t) bool {
    return linux.errno(linux.fcntl(fd, linux.F.GETFD, 0)) == .SUCCESS;
}

test "a drain closes a borrowed listener's reference and leaves its holder's socket listening" {
    try Fixture.inChild(.{}, borrowedListenerDrain);
}

fn borrowedListenerDrain(fx: *Fixture) !void {
    const w = &fx.w;
    const holder = try armSharedListener(fx, true);
    const accept = UD{ .op = .accept, .idx = 0 };
    fx.stop.store(true, .release);
    w.beginDrain();
    // The worker's reference is gone and its accept is being cancelled; the
    // socket itself still listens for its holder.
    try std.testing.expectEqual(@as(sys.fd_t, -1), w.listeners[0].fd);
    try std.testing.expect(listening(holder));
    // Withdrawal ends with the accept's final completion, not the cancel's,
    // and the retired accept is never armed again.
    w.dispatch(try cancelCompletion(w, accept, 0));
    try std.testing.expect(w.listeners[0].arm.inFlight());
    w.dispatch(posted(accept, negErrno(.CANCELED), 0));
    try std.testing.expect(!w.listeners[0].arm.inFlight());
    try std.testing.expect(queuedFor(w, accept) == null);
    try std.testing.expect(listening(holder));
}

test "a drain still takes an owned listener out of service whoever else holds it (ADR-0008)" {
    try Fixture.inChild(.{}, ownedListenerDrain);
}

fn ownedListenerDrain(fx: *Fixture) !void {
    const w = &fx.w;
    const stray = try armSharedListener(fx, false);
    fx.stop.store(true, .release);
    w.beginDrain();
    try std.testing.expectEqual(@as(sys.fd_t, -1), w.listeners[0].fd);
    try std.testing.expect(!listening(stray));
}

test "a connection a borrowed listener accepts during the drain is relayed, an owned listener's is closed" {
    inline for (.{ true, false }) |borrowed| {
        try Fixture.inChild(.{}, struct {
            fn scenario(fx: *Fixture) !void {
                const w = &fx.w;
                const holder = try armSharedListener(fx, borrowed);
                _ = holder;
                fx.stop.store(true, .release);
                w.beginDrain();
                // The accept took a connection before its cancel landed.
                var pair: [2]i32 = undefined;
                if (linux.errno(linux.socketpair(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0, &pair)) != .SUCCESS)
                    return error.Unexpected;
                w.dispatch(posted(.{ .op = .accept, .idx = 0 }, pair[0], linux.IORING_CQE_F_MORE));
                if (borrowed) {
                    // Out of the holder's backlog, where a successor would
                    // have found it: this run relays it as the drain allows.
                    try std.testing.expectEqual(@as(u32, 1), w.conns.live);
                    try std.testing.expect(descriptorOpen(pair[0]));
                } else {
                    try std.testing.expectEqual(@as(u32, 0), w.conns.live);
                    try std.testing.expect(!descriptorOpen(pair[0]));
                }
            }
        }.scenario);
    }
}

test "a fatal ring stop closes a borrowed listener's reference without shutting the socket down" {
    inline for (.{ true, false }) |borrowed| {
        try Fixture.inChild(.{}, struct {
            fn scenario(fx: *Fixture) !void {
                const w = &fx.w;
                const holder = try armSharedListener(fx, borrowed);
                _ = try w.ring.submit();
                w.retainAfterRingFailure();
                try std.testing.expectEqual(@as(sys.fd_t, -1), w.listeners[0].fd);
                try std.testing.expectEqual(borrowed, listening(holder));
            }
        }.scenario);
    }
}
