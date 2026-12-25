//! metrics.zig — per-worker counters plus a tiny text exposition endpoint.
//!
//! Counters are written only by their owning worker and read by the stats
//! thread. `unordered` atomics give a data-race-free counter that still
//! compiles to a plain load/add/store on the hot path — no lock prefix.

const std = @import("std");
const sys = @import("sys.zig");
const linux = sys.linux;
const build_options = @import("build_options");
const upstream = @import("upstream.zig");
const config = @import("config.zig");
const control = @import("control.zig");
const recovery = @import("recovery.zig");
const budget = @import("budget.zig");

/// Evidence-only slot-use mask (Issue 77 NIC payoff contract §3 part 4 and
/// §5), compiled in by `-Dzc-slot-used-mask`. An option set that predates
/// the option (test.yml writes its own) builds the normal proxy.
pub const SLOT_USED_MASK: bool = if (@hasDecl(build_options, "zc_slot_used_mask"))
    build_options.zc_slot_used_mask
else
    false;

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

/// Why a new UDP flow was refused before it had a session: one bounded label
/// per cause, so the series never grows with traffic (#188). Every refusal is
/// one datagram, also in `udp_dropped`; the reasons are disjoint, and a
/// datagram shed for any other cause (malformed, oversized, backlogged) is
/// not a refusal.
pub const UdpRefusal = enum {
    /// The worker is draining and admits no new flow.
    draining,
    /// No backend was eligible for a new assignment.
    no_backend,
    /// The worker's session table was full; also in `conns_rejected`.
    sessions,
    /// No descriptor for the upstream socket: the process's limit (EMFILE)
    /// or the system's (ENFILE).
    descriptors,
    /// The kernel had no memory for the upstream socket (ENOBUFS, ENOMEM).
    memory,
    /// The upstream socket could not be created for another reason.
    socket,
    /// No local source port or address for the upstream connect; the same
    /// events as `udp_source_unavailable`, which stays for #168's readers.
    source,
    /// The upstream connect failed for another reason: the one refusal that
    /// is the backend's, also in `connect_failed` and its passive health.
    connect,
    /// The flow's enforced cell already holds its `max_flows` bindings,
    /// retiring ones included (#182).
    cell_flows,
    /// No source port that has been silent for `udp_reuse_after` was to be
    /// had (reuse.zig): the ports not in use still rest, this worker holds as
    /// many resting ones or the flow's enforced cell as many of any kind as
    /// it may, or the run waits because an earlier one's uses are unknown (#187).
    reuse_distance,
};

pub const UdpRefusals = struct {
    counts: [@typeInfo(UdpRefusal).@"enum".field_names.len]Counter = @splat(.{}),

    pub inline fn inc(self: *UdpRefusals, reason: UdpRefusal) void {
        self.counts[@backingInt(reason)].inc();
    }
    pub inline fn get(self: *const UdpRefusals, reason: UdpRefusal) u64 {
        return self.counts[@backingInt(reason)].get();
    }
};

/// Per-direction datagrams. Only a received datagram can be rejected; a
/// parked receive has not taken a datagram yet. Admission is broken down
/// further by UdpRefusal, not counted again as separate losses.
/// `move`: a move a policy asked for was refused (`udp.replaceSession`);
/// broken down by UdpMoveRefusal as `admission` is by UdpRefusal (#172).
/// `budget`: an enforced cell's flow, listener, cell or reserve budget bound
/// (#182); broken down by cell, scope and kind in `zl4_cell_shed`.
/// `early`: `down` only. It was on the flow's upstream socket before the
/// flow's first request was sent, so it is no reply (`udp.ask`).
pub const UdpRejection = enum { oversized, malformed, admission, backlog, closing, submission, move, budget, early };

/// Why the replacement binding a move asked for was not had (#172): the
/// reasons a new flow is refused for (`UdpRefusal`, same meanings), and three
/// that only a replacement has, because it must be usable when it commits.
/// Only `no_backend` and `connect` are failures (`udp_moves_failed`); the
/// rest are local and deferred (`udp_moves_deferred`).
pub const UdpMoveRefusal = enum {
    draining,
    /// No backend that is up other than the flow's own, including a pick
    /// that found every backend down (the view's fail-open) or a backend
    /// that left the healthy set while it was being acquired.
    no_backend,
    sessions,
    descriptors,
    memory,
    socket,
    source,
    connect,
    cell_flows,
    reuse_distance,
    /// A move trigger would exceed a prequeue send budget.
    budget,
    /// Every buffer was held in userspace: the replacement's return receive
    /// would park instead of being armed.
    buffers,
    /// The ring had no room for the replacement's receive, the old binding's
    /// cancel, and the triggering send.
    submission,
    /// The flow's enforced cell already has as many bindings retiring as its
    /// `flow_max_retiring` or `max_retiring` allows (#187): the move waits
    /// for one to finish. By scope in `zl4_cell_moves_deferred`.
    retiring,
    /// The flow's cell funds Recovery (`min_moves`, #173) and this worker
    /// held no whole reservation: each was granted to a replacement whose
    /// old binding has not retired or whose port still rests (#187), or could
    /// not be acquired.
    recovery,

    /// The same refusal for a new flow. A new flow is never refused for
    /// `buffers`, `submission`, `budget`, `retiring` or `recovery`.
    pub fn flow(self: UdpMoveRefusal) UdpRefusal {
        return switch (self) {
            .buffers, .submission, .budget, .retiring, .recovery => unreachable,
            inline else => |r| @field(UdpRefusal, @tagName(r)),
        };
    }
};

/// `send_buffer_full`: a datagram found no room in the send buffer of the
/// socket it leaves on. It does not wait there (`udp.SEND_FLAGS`), so it was
/// dropped whole. Also in `udp_dropped`, and not in `io_errors`.
pub const UdpFailure = enum { message_size, send_buffer_full, local_resource, interrupted, socket, short };
pub const UdpReceiveError = enum { buffers, interrupted, refused, socket };

fn Reasons(comptime Reason: type) type {
    return struct {
        const labels = std.enums.values(Reason);
        counts: [labels.len]Counter = @splat(.{}),

        pub inline fn inc(self: *@This(), reason: Reason) void {
            self.counts[@backingInt(reason)].inc();
        }
        pub inline fn get(self: *const @This(), reason: Reason) u64 {
            return self.counts[@backingInt(reason)].get();
        }
    };
}

pub const UdpWork = struct {
    received: Counter = .{},
    rejected: Reasons(UdpRejection) = .{},
    // No pre-queue waiters in the current relay: it sheds on refusal.
    deferred: Gauge = .{},
    pending: Gauge = .{},
    local_completed: Counter = .{},

    failed: Reasons(UdpFailure) = .{},
    cancelled: Counter = .{},
    // Negative receive completions do not identify lost datagrams.
    receive_cancelled: Counter = .{},
    receive_errors: Reasons(UdpReceiveError) = .{},
    // Socket observations are outside the datagram ledger. Omit the loss
    // series entirely until a successful observation in that direction.
    kernel_drops_observed: Counter = .{},
    kernel_drop_samples: Counter = .{},
    kernel_drop_sample_errors: Counter = .{},

    pub fn receiveError(self: *UdpWork, err: linux.E) void {
        self.receive_errors.inc(switch (err) {
            .CANCELED => return self.receive_cancelled.inc(),
            .NOBUFS => .buffers,
            .INTR => .interrupted,
            .CONNREFUSED => .refused,
            else => .socket,
        });
    }
};

pub const UdpDirection = enum { up, down };

pub const Gauge = struct {
    raw: i64 = 0,

    pub inline fn add(self: *Gauge, n: i64) void {
        @atomicStore(i64, &self.raw, @atomicLoad(i64, &self.raw, .unordered) + n, .unordered);
    }
    pub inline fn set(self: *Gauge, n: i64) void {
        @atomicStore(i64, &self.raw, n, .unordered);
    }
    pub inline fn get(self: *const Gauge) i64 {
        return @atomicLoad(i64, &self.raw, .unordered);
    }
};

/// One bit per zero-copy slot that carried a send: bit `n` is set when a
/// positive-byte data completion of a SEND_ZC/SENDMSG_ZC submission in slot
/// `n` still owes its notification (F_MORE). It proves use, not copy
/// avoidance, simultaneous occupancy, notification release or lifecycle
/// safety. Written only by the owning worker, like `Counter`; never reset
/// during a process's life, so a fresh proxy starts at zero.
pub const SlotUseMask = struct {
    raw: u64 = 0,

    pub inline fn set(self: *SlotUseMask, slot: u6) void {
        @atomicStore(u64, &self.raw, @atomicLoad(u64, &self.raw, .unordered) | (@as(u64, 1) << slot), .unordered);
    }
    pub inline fn get(self: *const SlotUseMask) u64 {
        return @atomicLoad(u64, &self.raw, .unordered);
    }
};

pub const ZcSendPath = enum(u1) { zerocopy, no_slot };

const ZC_SEND_PATHS = [_]ZcSendPath{ .zerocopy, .no_slot };
const ZC_SEND_SIZE_UPPER_BOUNDS = [_]usize{
    16 * 1024,
    32 * 1024,
    64 * 1024,
    128 * 1024,
    256 * 1024,
    512 * 1024,
    1024 * 1024,
};
const ZC_SEND_SIZE_BINS = ZC_SEND_SIZE_UPPER_BOUNDS.len + 1;

/// Non-cumulative per-worker bins. Prometheus's cumulative buckets are built
/// while the registry is read, keeping each hot-path observation to one bin
/// increment and one sum addition.
const ZcSendSizes = struct {
    bins: [ZC_SEND_PATHS.len][ZC_SEND_SIZE_BINS]Counter = @splat(@splat(.{})),
    sums: [ZC_SEND_PATHS.len]Counter = @splat(.{}),

    inline fn observe(self: *ZcSendSizes, path: ZcSendPath, size: usize) void {
        const p: usize = @backingInt(path);
        var bin: usize = 0;
        while (bin < ZC_SEND_SIZE_UPPER_BOUNDS.len and size > ZC_SEND_SIZE_UPPER_BOUNDS[bin]) : (bin += 1) {}
        self.bins[p][bin].inc();
        self.sums[p].add(@intCast(size));
    }
};

/// One per worker, cache-line isolated so worker N never dirties worker M's line.
pub const Stats = struct {
    conns_accepted: Counter = .{},
    /// Connections refused for want of a slot: one accepted into a full TCP
    /// connection table and closed at once, or a new UDP flow, or a move of an
    /// open one (`udp_moves_refused` `sessions`), with the session table full. An accept that fails for want of a descriptor, a file or
    /// kernel memory refuses none and is not counted: io_uring takes those
    /// before it dequeues a connection, so one that was waiting stays in the
    /// listen backlog. Until #117 each such failure counted, one per lap of
    /// the worker's loop, for as long as the shortage lasted.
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
    /// UDP bindings that left lookup (replaced by a move, idle, refused,
    /// drained) and still hold their slot until their last completion
    /// (#187). A slot is active, retiring or allocatable.
    udp_sessions_retiring: Gauge = .{},
    /// Session slots free on this worker: the table's size less every slot
    /// in use, open, retiring or being acquired, read from the table itself,
    /// never from the active count. Summed over workers;
    /// `zl4_udp_sessions_allocatable_min` is the fewest on any one, because
    /// a flow can only use its own worker's (#187).
    udp_sessions_allocatable: Gauge = .{},
    /// Source ports of ended flows that no flow may have yet (reuse.zig):
    /// each is a socket and a descriptor, and no session.
    udp_ports_resting: Gauge = .{},
    /// Ports that a datagram reached while they rested, and that rest again.
    udp_ports_rested_again: Counter = .{},
    /// New UDP flows, and moves of open ones (`udp_moves_refused` `source`),
    /// refused because this host had no local source for their upstream
    /// socket: its connect found no free port in the automatic range, or no
    /// usable source address. Each refused datagram is also in `udp_dropped`.
    /// The proxy's shortage, so neither `connect_failed` nor the backend's
    /// passive health moves, and no session is opened (a refused move keeps
    /// its binding): the flow's next datagram asks again (#168, #172).
    udp_source_unavailable: Counter = .{},
    /// New UDP flows refused before a session existed, by bounded reason
    /// (`UdpRefusal`). Rendered as `zl4_udp_flows_refused{reason=...}`.
    udp_flows_refused: UdpRefusals = .{},
    udp_work: [2]UdpWork = @splat(.{}),
    udp_packets_up: Counter = .{},
    udp_packets_down: Counter = .{},
    udp_dropped: Counter = .{},
    /// Datagrams longer than their relay buffer had room for, in either
    /// direction: dropped whole, because a datagram's prefix is a different
    /// message. Also in `udp_dropped`. Counted apart because the remedy is a
    /// larger `buffer_size`, not less load (udp.zig).
    udp_oversized: Counter = .{},
    /// Moves of an open UDP flow to a new binding that its listener's policy
    /// asked for (`udp.replaceSession`). Each attempt ends in exactly one of
    /// the three below, so `attempted = moved + deferred + failed`.
    udp_moves_attempted: Counter = .{},
    /// Moves committed: the new binding was had whole (slot, connected
    /// socket, return receive) before the old one began to retire.
    udp_sessions_moved: Counter = .{},
    /// Moves refused for a local shortage or a drain; the flow kept its
    /// binding, and the datagram that asked was dropped (`udp_dropped`).
    udp_moves_deferred: Counter = .{},
    /// Moves refused because no backend that is up could be had; the flow
    /// kept its binding, and the datagram that asked was dropped.
    udp_moves_failed: Counter = .{},
    /// Each refused move once, by bounded reason (`UdpMoveRefusal`); their
    /// sum is `udp_moves_deferred + udp_moves_failed`. Rendered as
    /// `zl4_udp_moves_refused{reason=...}`.
    udp_moves_refused: Reasons(UdpMoveRefusal) = .{},

    bytes_up: Counter = .{},
    bytes_down: Counter = .{},
    zerocopy_sends: Counter = .{},
    /// Otherwise eligible zero-copy sends issued through the copying path
    /// because every per-direction slot still had a notification owed. Sends
    /// below `zerocopy_min` and sends held off by `zc_backoff` count in neither
    /// this counter nor the associated send-size histogram (issue #72).
    zc_no_slot: Counter = .{},
    /// Payload bytes prepared on each eligible send SQE. This is the whole
    /// chain for SENDMSG and the first buffer when SendCtx exhaustion falls
    /// back to SEND; a partial completion does not rewrite the observation.
    zc_send_sizes: ZcSendSizes = .{},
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
    /// Relays and sessions ended by `idle_timeout`: their peers were silent.
    timeouts: Counter = .{},
    /// Idle deadlines that found the relay or session waiting for zl4 itself,
    /// with what a peer had sent still unread for want of a buffer or unsent
    /// because the ring refused it (#185). Its peer is not idle: it was kept.
    local_waits: Counter = .{},
    /// The TCP relays such a deadline ended all the same, because they also
    /// held buffers for a peer that had taken nothing for `idle_timeout`
    /// (`tcp.holdsForPeer`). What waited was not relayed. Not in `timeouts`.
    local_wait_closed: Counter = .{},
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

    /// Evidence-only, `void` in a normal build; see `SlotUseMask`. Neither a
    /// Counter nor a Gauge, so the summed series below never include it.
    zc_slot_used: if (SLOT_USED_MASK) SlotUseMask else void = if (SLOT_USED_MASK) .{} else {},

    // 96 words (45 scalar counter/gauge fields, the histogram's 18 counter
    // words, the 9 flow refusal reasons, #172's 4 move counters and its 12
    // move refusal reasons, #182 adding `cell_flows` to both and `budget`
    // to moves, #187 adding three gauges, a counter, `retiring` to moves
    // and `reuse_distance` to both, #173 adding `recovery` to moves) plus the two
    // directional ledgers. Keep both
    // builds on whole cache lines; the size tests below guard the count.
    _pad: [(64 - ((96 * 8 + 2 * @sizeOf(UdpWork) + (if (SLOT_USED_MASK) 8 else 0)) % 64)) % 64]u8 = undefined,

    pub inline fn udp(self: *Stats, direction: UdpDirection) *UdpWork {
        return &self.udp_work[@backingInt(direction)];
    }

    pub inline fn recordZcSend(self: *Stats, path: ZcSendPath, size: usize) void {
        switch (path) {
            .zerocopy => self.zerocopy_sends.inc(),
            .no_slot => self.zc_no_slot.inc(),
        }
        self.zc_send_sizes.observe(path, size);
    }
};

/// How many of the configured workers started a thread and how many serve
/// (#167 G3, #178). Both are 0 until activation, when metrics first answer:
/// `started` is then the threads the start created and `serving` the workers
/// that initialized and were let serve. A serving worker leaves `serving`
/// once its listeners are withdrawn, at the stop. `zl4_workers` stays the
/// configured count.
pub const WorkerCounts = struct {
    started: std.atomic.Value(u32) = .init(0),
    serving: std.atomic.Value(u32) = .init(0),

    pub fn activated(self: *WorkerCounts, started: usize, serving: usize) void {
        self.started.store(@intCast(started), .release);
        self.serving.store(@intCast(serving), .release);
    }

    /// Never below zero, even for a worker withdrawn without activation.
    pub fn withdrawn(self: *WorkerCounts) void {
        var n = self.serving.load(.acquire);
        while (n > 0) n = self.serving.cmpxchgWeak(n, n - 1, .acq_rel, .acquire) orelse return;
    }
};

pub const Registry = struct {
    workers: []Stats,
    /// Started and serving workers; the series are absent without it.
    worker_counts: ?*const WorkerCounts = null,
    start_ms: u64,
    /// Each listener's effective cell, from the run plan (#181).
    cells: []const ListenerCell = &.{},
    /// One per listener; health series are rendered for those with checks.
    groups: []const upstream.Group = &.{},
    /// The funded cells' check slots (#171), one pool per cell and family.
    control: []const control.Pool = &.{},
    /// The funded cells' Recovery reservations (#173), per worker and cell.
    recovery: recovery.Pools = .{},
    /// The enforced cells' budgets and ledgers (#182), and each cell's name
    /// in plan order; the budget series are absent unless `active`.
    budgets: ?*const budget.Budgets = null,
    cell_names: []const []const u8 = &.{},

    /// Reserve 32 KiB for aggregate series and TYPE lines, then size all
    /// configuration-dependent families independently. A worker sample is
    /// at most 60 bytes (four-digit id and signed 64-bit value); a cell
    /// sample at most 181 (64 bytes each for listener and cell). Budget
    /// series: 29 per cell (#187 adding six and two deferral scopes) and 6
    /// per listener, each under 192 bytes.
    pub fn bodyBytes(self: *const Registry) usize {
        var n: usize = 32 * 1024 + POLICY_BYTES + self.workers.len * 64 + self.cells.len * 192 + self.control.len * CONTROL_BYTES_PER_POOL + self.recovery.per_worker * RECOVERY_BYTES_PER_CELL;
        n += (self.cell_names.len * (17 + budget.shed_kinds) + self.cells.len * 6) * 192;
        for (self.groups) |*g| {
            n += g.evidence.len * HEALTH_BYTES_PER_SERVER;
            if (g.evidence.len > 0) n += HEALTH_BYTES_PER_LISTENER;
        }
        return n;
    }
};

/// One `zl4_listener_cell` series per listener.
pub const ListenerCell = struct {
    proto: []const u8,
    listener: []const u8,
    cell: []const u8,
};

/// Per checked backend, including its share of the listener's fail-open
/// series. Even charging that line per server and using a 62-byte listener
/// label, 58-byte backend and 20-digit counters takes under 2 KiB.
const HEALTH_BYTES_PER_SERVER = 2048;
/// Five per-listener series of at most ~140 bytes each.
const HEALTH_BYTES_PER_LISTENER = 1024;
/// Eleven series of at most ~150 bytes each (a 64-byte cell name).
const CONTROL_BYTES_PER_POOL = 2048;
/// `renderRecovery`: 12 samples a cell, each under 160 bytes.
const RECOVERY_BYTES_PER_CELL = 2048;
/// The routing policy's nine series and three TYPE lines (#180), fixed.
const POLICY_BYTES = 1024;

const Field = struct {
    name: []const u8,
    kind: enum { counter, gauge },
    offset: usize,
};

fn fields() []const Field {
    comptime var list: []const Field = &.{};
    inline for (@typeInfo(Stats).@"struct".field_names) |name| {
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

const ZcSendSizeTotals = struct {
    bins: [ZC_SEND_PATHS.len][ZC_SEND_SIZE_BINS]u128 = @splat(@splat(0)),
    sums: [ZC_SEND_PATHS.len]u128 = @splat(0),
};

fn zcSendSizeTotals(reg: *const Registry) ZcSendSizeTotals {
    var totals = ZcSendSizeTotals{};
    for (reg.workers) |*w| {
        for (ZC_SEND_PATHS, 0..) |_, p| {
            for (0..ZC_SEND_SIZE_BINS) |bin| totals.bins[p][bin] += w.zc_send_sizes.bins[p][bin].get();
            totals.sums[p] += w.zc_send_sizes.sums[p].get();
        }
    }
    return totals;
}

const ZcSendSizeOutput = union(enum) {
    buffer: struct { buf: []u8, n: usize = 0 },
    log: sys.fd_t,

    fn line(self: *ZcSendSizeOutput, comptime fmt: []const u8, args: anytype) bool {
        switch (self.*) {
            .buffer => |*out| {
                const rendered = std.mem.print(out.buf[out.n..], fmt ++ "\n", args) catch return false;
                out.n += rendered.len;
            },
            .log => |fd| sys.infoTo(fd, fmt, args),
        }
        return true;
    }
};

fn emitZcSendSizeHistogram(reg: *const Registry, out: *ZcSendSizeOutput) bool {
    const totals = zcSendSizeTotals(reg);
    if (!out.line("# TYPE zl4_zc_send_size_bytes histogram", .{})) return false;
    for (ZC_SEND_PATHS, 0..) |path, p| {
        var cumulative: u128 = 0;
        for (ZC_SEND_SIZE_UPPER_BOUNDS, 0..) |upper, bin| {
            cumulative += totals.bins[p][bin];
            if (!out.line("zl4_zc_send_size_bytes_bucket{{path=\"{s}\",le=\"{d}\"}} {d}", .{
                @tagName(path), upper, cumulative,
            })) return false;
        }
        cumulative += totals.bins[p][ZC_SEND_SIZE_UPPER_BOUNDS.len];
        if (!out.line("zl4_zc_send_size_bytes_bucket{{path=\"{s}\",le=\"+Inf\"}} {d}", .{
            @tagName(path), cumulative,
        })) return false;
        if (!out.line("zl4_zc_send_size_bytes_sum{{path=\"{s}\"}} {d}", .{
            @tagName(path), totals.sums[p],
        })) return false;
        if (!out.line("zl4_zc_send_size_bytes_count{{path=\"{s}\"}} {d}", .{
            @tagName(path), cumulative,
        })) return false;
    }
    return true;
}

/// The scrape's single slot-use value: every worker's bits ORed, never
/// summed — two workers using slot 0 is still bit 0.
fn slotUsedMask(reg: *const Registry) u64 {
    var mask: u64 = 0;
    for (reg.workers) |*w| mask |= w.zc_slot_used.get();
    return mask;
}

fn renderZcSendSizeHistogram(reg: *const Registry, buf: []u8) ?usize {
    var out = ZcSendSizeOutput{ .buffer = .{ .buf = buf } };
    if (!emitZcSendSizeHistogram(reg, &out)) return null;
    return out.buffer.n;
}

fn logZcSendSizeHistogramTo(reg: *const Registry, fd: sys.fd_t) void {
    var out = ZcSendSizeOutput{ .log = fd };
    _ = emitZcSendSizeHistogram(reg, &out);
}

fn refusalTotal(reg: *const Registry, reason: UdpRefusal) u128 {
    var total: u128 = 0;
    for (reg.workers) |*w| total += w.udp_flows_refused.get(reason);
    return total;
}

/// One series per move refusal reason, for the endpoint and the shutdown
/// record alike (#172).
fn emitMoveRefusals(reg: *const Registry, out: *ZcSendSizeOutput) bool {
    if (!out.line("# TYPE zl4_udp_moves_refused counter", .{})) return false;
    inline for (comptime std.enums.values(UdpMoveRefusal), 0..) |reason, i| {
        var total: u128 = 0;
        for (reg.workers) |*w| total += w.udp_moves_refused.counts[i].get();
        if (!out.line("zl4_udp_moves_refused{{reason=\"{s}\"}} {d}", .{ @tagName(reason), total })) return false;
    }
    // A flow can use only the slots of the worker the kernel's hash gives
    // it: the sum of free slots overstates what any one flow can have.
    var least: ?i64 = null;
    for (reg.workers) |*w| {
        const free = w.udp_sessions_allocatable.get();
        least = if (least) |l| @min(l, free) else free;
    }
    if (!out.line("# TYPE zl4_udp_sessions_allocatable_min gauge", .{})) return false;
    if (!out.line("zl4_udp_sessions_allocatable_min {d}", .{least orelse 0})) return false;
    return true;
}

/// The enforced cells' budgets (#182), for the endpoint and the shutdown
/// record alike. Labels are configuration names and fixed enumerations, never
/// a client: per enforced cell its retained buffers, pending UDP sends and
/// their bytes summed over workers, the largest any one worker reached, and
/// its process-wide flows; per cell what was shed, by scope and kind; per
/// listener in an enforced cell its own buffers and sends.
fn emitBudgets(reg: *const Registry, out: *ZcSendSizeOutput) bool {
    const b = reg.budgets orelse return true;
    if (!b.active) return true;
    // #187: `flows` is every binding holding a credit; `flows_active` those
    // open in lookup, `flows_retiring` those owed a last completion, each
    // counted at its own event; `flows_allocatable` the credits left under
    // max_flows (absent without one). The difference `flows - active -
    // retiring` is replacements being acquired at the moment of the scrape.
    // `ports_resting` outlive their flows: a port's claim ends with its rest.
    const Cell = enum { buffers_held, buffers_peak, pending, pending_peak, pending_bytes, pending_bytes_peak, flows, flows_peak, flows_refused, flows_active, flows_retiring, flows_retiring_peak, flows_allocatable, ports_resting, ports_resting_peak };
    inline for (comptime std.enums.values(Cell)) |series| {
        const kind = if (series == .flows_refused) "counter" else "gauge";
        if (!out.line("# TYPE zl4_cell_{s} {s}", .{ @tagName(series), kind })) return false;
        for (b.cells, 0..) |c, i| {
            if (!c.enforced) continue;
            if (series == .flows_allocatable and c.max_flows == null) continue;
            var v: u64 = 0;
            for (b.ledgers) |*led| {
                const u = &led.cells[i];
                switch (series) {
                    .buffers_held => v += u.held.get(),
                    .buffers_peak => v = @max(v, u.held.getPeak()),
                    .pending => v += u.pending.get(),
                    .pending_peak => v = @max(v, u.pending.getPeak()),
                    .pending_bytes => v += u.pendingBytes(),
                    .pending_bytes_peak => v = @max(v, u.peakBytes()),
                    .flows_active => v += u.active.get(),
                    .flows_retiring => v += u.retiring.get(),
                    .flows_retiring_peak => v = @max(v, u.retiring.getPeak()),
                    .ports_resting => v += u.ports.get(),
                    .ports_resting_peak => v = @max(v, u.ports.getPeak()),
                    else => {},
                }
            }
            switch (series) {
                .flows => v = b.flows[i].live.load(.monotonic),
                .flows_peak => v = b.flows[i].peak.load(.monotonic),
                .flows_refused => v = b.flows[i].refused.load(.monotonic),
                .flows_allocatable => v = c.max_flows.? -| b.flows[i].live.load(.monotonic),
                else => {},
            }
            if (!out.line("zl4_cell_{s}{{cell=\"{s}\"}} {d}", .{ @tagName(series), reg.cell_names[i], v })) return false;
        }
    }
    if (!out.line("# TYPE zl4_cell_moves_deferred counter", .{})) return false;
    for (b.cells, 0..) |c, i| {
        if (!c.enforced) continue;
        for (std.enums.values(budget.RetireScope)) |scope| {
            var v: u64 = 0;
            for (b.ledgers) |*led| v += led.movesDeferred(i, scope);
            if (!out.line("zl4_cell_moves_deferred{{cell=\"{s}\",scope=\"{s}\"}} {d}", .{ reg.cell_names[i], @tagName(scope), v })) return false;
        }
    }
    if (!out.line("# TYPE zl4_cell_shed counter", .{})) return false;
    for (reg.cell_names, 0..) |name, i| {
        for (std.enums.values(budget.Scope)) |scope| {
            for (std.enums.values(budget.Kind)) |kind| {
                var v: u64 = 0;
                for (b.ledgers) |*led| v += led.shedCount(i, .{ .scope = scope, .kind = kind });
                if (!out.line("zl4_cell_shed{{cell=\"{s}\",scope=\"{s}\",kind=\"{s}\"}} {d}", .{ name, @tagName(scope), @tagName(kind), v })) return false;
            }
        }
    }
    const Lst = enum { buffers_held, buffers_peak, pending, pending_peak, pending_bytes, pending_bytes_peak };
    inline for (comptime std.enums.values(Lst)) |series| {
        if (!out.line("# TYPE zl4_listener_{s} gauge", .{@tagName(series)})) return false;
        for (b.listeners, 0..) |l, i| {
            if (!l.enforced or i >= reg.cells.len) continue;
            var v: u64 = 0;
            for (b.ledgers) |*led| {
                const u = &led.listeners[i];
                switch (series) {
                    .buffers_held => v += u.held.get(),
                    .buffers_peak => v = @max(v, u.held.getPeak()),
                    .pending => v += u.pending.get(),
                    .pending_peak => v = @max(v, u.pending.getPeak()),
                    .pending_bytes => v += u.pendingBytes(),
                    .pending_bytes_peak => v = @max(v, u.peakBytes()),
                }
            }
            if (!out.line("zl4_listener_{s}{{proto=\"{s}\",listener=\"{s}\"}} {d}", .{ @tagName(series), reg.cells[i].proto, reg.cells[i].listener, v })) return false;
        }
    }
    return true;
}

/// The live endpoint and shutdown record must expose exactly the same ledger.
fn emitUdpWork(reg: *const Registry, out: *ZcSendSizeOutput) bool {
    inline for (@typeInfo(UdpWork).@"struct".field_names) |name| {
        const T = @FieldType(UdpWork, name);
        const kind = if (T == Gauge) "gauge" else "counter";
        if (!out.line("# TYPE zl4_udp_{s} {s}", .{ name, kind })) return false;
        for (std.enums.values(UdpDirection)) |dir| {
            if (T == Counter or T == Gauge) {
                if (comptime std.mem.eql(u8, name, "kernel_drops_observed")) {
                    for (reg.workers) |*w| {
                        if (w.udp(dir).kernel_drop_samples.get() != 0) break;
                    } else continue;
                }
                var total: i128 = 0;
                for (reg.workers) |*w| total += @field(w.udp(dir), name).get();
                if (!out.line("zl4_udp_{s}{{direction=\"{s}\"}} {d}", .{ name, @tagName(dir), total })) return false;
            } else {
                for (T.labels, 0..) |reason, i| {
                    var total: u128 = 0;
                    for (reg.workers) |*w| total += @field(w.udp(dir), name).counts[i].get();
                    if (!out.line("zl4_udp_{s}{{direction=\"{s}\",reason=\"{s}\"}} {d}", .{ name, @tagName(dir), @tagName(reason), total })) return false;
                }
            }
        }
    }
    return true;
}

/// Render the Prometheus text exposition into `buf`.
pub fn render(reg: *const Registry, buf: []u8) []const u8 {
    var n: usize = 0;
    const uptime = (sys.nowMs() -| reg.start_ms) / 1000;
    n += (std.mem.print(buf[n..], "zl4_uptime_seconds {d}\nzl4_workers {d}\n", .{
        uptime, reg.workers.len,
    }) catch return buf[0..n]).len;
    if (reg.worker_counts) |c| {
        // Configured, started, serving: serving <= started <= configured.
        n += (std.mem.print(buf[n..], "# TYPE zl4_workers_configured gauge\nzl4_workers_configured {d}\n# TYPE zl4_workers_started gauge\nzl4_workers_started {d}\n# TYPE zl4_workers_serving gauge\nzl4_workers_serving {d}\n", .{
            reg.workers.len, c.started.load(.acquire), c.serving.load(.acquire),
        }) catch return buf[0..n]).len;
    }

    inline for (comptime fields()) |f| {
        const total = fieldTotal(reg, f);
        const kind_txt = if (f.kind == .counter) "counter" else "gauge";
        n += (std.mem.print(buf[n..], "# TYPE zl4_{s} {s}\nzl4_{s} {d}\n", .{
            f.name, kind_txt, f.name, total,
        }) catch return buf[0..n]).len;
    }
    n += renderZcSendSizeHistogram(reg, buf[n..]) orelse return buf[0..n];
    var udp_out = ZcSendSizeOutput{ .buffer = .{ .buf = buf[n..] } };
    if (!emitUdpWork(reg, &udp_out)) return buf[0..n];
    if (!emitMoveRefusals(reg, &udp_out)) return buf[0..n];
    if (!emitBudgets(reg, &udp_out)) return buf[0..n];
    n += udp_out.buffer.n;
    n += (std.mem.print(buf[n..], "# TYPE zl4_udp_flows_refused counter\n", .{}) catch return buf[0..n]).len;
    inline for (comptime std.enums.values(UdpRefusal)) |reason| {
        n += (std.mem.print(buf[n..], "zl4_udp_flows_refused{{reason=\"{s}\"}} {d}\n", .{
            @tagName(reason), refusalTotal(reg, reason),
        }) catch return buf[0..n]).len;
    }
    n += (std.mem.print(buf[n..], "# TYPE zl4_listener_cell gauge\n", .{}) catch return buf[0..n]).len;
    for (reg.cells) |c| {
        n += (std.mem.print(buf[n..], "zl4_listener_cell{{proto=\"{s}\",listener=\"{s}\",cell=\"{s}\"}} 1\n", .{
            c.proto, c.listener, c.cell,
        }) catch return buf[0..n]).len;
    }
    if (SLOT_USED_MASK) {
        n += (std.mem.print(buf[n..], "# TYPE zl4_zc_slot_used_mask gauge\nzl4_zc_slot_used_mask {d}\n", .{
            slotUsedMask(reg),
        }) catch return buf[0..n]).len;
    }

    n += renderHealth(reg, buf[n..], sys.nowMs()) orelse return buf[0..n];
    n += renderControl(reg, buf[n..]) orelse return buf[0..n];
    n += renderRecovery(reg, buf[n..]) orelse return buf[0..n];
    n += renderPolicy(reg, buf[n..]) orelse return buf[0..n];

    // Per-worker series for the one figure whose distribution matters as
    // much as its total: the reuseport hash deals connections to workers,
    // and a skewed deal is invisible in the aggregate. ADR-0002 measured
    // worker CPU as even at saturation; this exposes the connection-count
    // view that measurement did not have. Kept to this one field so the
    // exposition stays small.
    n += (std.mem.print(buf[n..], "# TYPE zl4_worker_conns_active gauge\n", .{}) catch return buf[0..n]).len;
    for (reg.workers, 0..) |*w, i| {
        n += (std.mem.print(buf[n..], "zl4_worker_conns_active{{worker=\"{d}\"}} {d}\n", .{
            i, w.conns_active.get(),
        }) catch return buf[0..n]).len;
    }
    return buf[0..n];
}

/// What each health-checked backend's last check tested and when (#169).
/// Labels are the listener (`proto/address`), the server's index within it,
/// and fixed enumerations, so the series count is bounded by configuration:
///
///   zl4_backend_up                 1 while health says UP, whatever the policy
///   zl4_backend_eligible           1 if it takes new assignments in this
///                                  scrape's view: assignable under the
///                                  view's generation and UP, or assignable
///                                  while the listener fails open (#179)
///   zl4_health_last_result         result="pass|fail|none" of the last real
///                                  check, with its transport and target
///   zl4_health_last_result_age_ms  absent while there is none
///   zl4_health_stale               1 once that result is older than
///                                  2 x health_interval + health_timeout
///   zl4_health_unavailable         reason="none" when the latest check was
///                                  issued, else why this host could not
///   zl4_health_checks              outcome="pass|fail|unknown" counters
///   zl4_health_unissued            the unknowns by reason
///   zl4_health_late_turns          turns that began more than one interval
///                                  after they fell due (#170)
///   zl4_listener_fail_open         1 if every server the view's generation
///                                  assigns is DOWN in the same view
///
/// The first and last two come from one view per listener (`Group.View`).
///
/// and per listener, the checker's schedule (#170):
///
///   zl4_health_in_flight           checks in flight
///   zl4_health_waiting             backends due and not yet started
///   zl4_health_oldest_wait_ms      how long the oldest of those has waited
///   zl4_health_turn_wait_max_ms    the longest a turn has waited since start
fn renderHealth(reg: *const Registry, buf: []u8, now: u64) ?usize {
    var out = ZcSendSizeOutput{ .buffer = .{ .buf = buf } };
    // One coherent view per listener (#179), taken before anything is
    // written: health, eligibility and fail-open in this scrape all come
    // from it, each listener's from one policy generation. The loan covers
    // copying the weights, never the rendering. A listener whose health or
    // policy moved during every look renders health live and leaves the other two
    // out, saying so, rather than combining two readings.
    const Set = upstream.Group.View.Set;
    const GroupSet = std.bit_set.Static(config.MAX_LISTENERS_HINT);
    var up_at: Set = .empty;
    var eligible_at: Set = .empty;
    var open_at: GroupSet = .empty;
    var viewed: GroupSet = .empty;
    var base: [config.MAX_LISTENERS_HINT]u16 = undefined;
    {
        var off: usize = 0;
        for (reg.groups, 0..) |*g, gi| {
            if (g.evidence.len == 0 or gi >= base.len or off + g.servers.len > Set.bit_length) continue;
            base[gi] = @intCast(off);
            off += g.servers.len;
            const v = g.view() orelse continue;
            viewed.set(gi);
            if (v.open) open_at.set(gi);
            for (0..g.servers.len) |i| {
                if (v.up.isSet(i)) up_at.set(base[gi] + i);
                if (v.eligible(i)) eligible_at.set(base[gi] + i);
            }
        }
    }
    const Series = enum { up, eligible, result, age, stale, unavailable, checks, unissued, late };
    inline for (comptime std.enums.values(Series)) |series| {
        const name = switch (series) {
            .up => "zl4_backend_up",
            .eligible => "zl4_backend_eligible",
            .result => "zl4_health_last_result",
            .age => "zl4_health_last_result_age_ms",
            .stale => "zl4_health_stale",
            .unavailable => "zl4_health_unavailable",
            .checks => "zl4_health_checks",
            .unissued => "zl4_health_unissued",
            .late => "zl4_health_late_turns",
        };
        const kind = if (series == .checks or series == .unissued or series == .late) "counter" else "gauge";
        var any = false;
        for (reg.groups) |*g| any = any or g.evidence.len > 0;
        if (any and !out.line("# TYPE {s} {s}", .{ name, kind })) return null;
        for (reg.groups, 0..) |*g, gi| {
            const seen = gi < base.len and viewed.isSet(gi);
            if (series == .eligible and g.evidence.len > 0 and !seen and
                !out.line("# zl4_backend_eligible and zl4_listener_fail_open of listener {s} are left out: its health or policy moved during every look", .{g.label()})) return null;
            for (g.evidence, 0..) |*ev, i| {
                var abuf: [64]u8 = undefined;
                const lst = g.label();
                const result = ev.lastResult();
                const ok = switch (series) {
                    .up => out.line("{s}{{listener=\"{s}\",server=\"{d}\",addr=\"{s}\"}} {d}", .{
                        name, lst, i, g.servers[i].addr.str(&abuf), @intFromBool(if (seen) up_at.isSet(base[gi] + i) else g.isUp(@intCast(i))),
                    }),
                    .eligible => !seen or out.line("{s}{{listener=\"{s}\",server=\"{d}\",addr=\"{s}\"}} {d}", .{
                        name, lst, i, g.servers[i].addr.str(&abuf), @intFromBool(eligible_at.isSet(base[gi] + i)),
                    }),
                    // The connect check is the only one on this build: it
                    // tests a TCP port, never a UDP response.
                    .result => out.line("{s}{{listener=\"{s}\",server=\"{d}\",transport=\"tcp\",target=\"{s}\",result=\"{s}\"}} 1", .{
                        name, lst, i, g.servers[i].check_addr.str(&abuf), @tagName(result),
                    }),
                    .age => result == .none or out.line("{s}{{listener=\"{s}\",server=\"{d}\"}} {d}", .{
                        name, lst, i, now -| ev.result_ms.load(.monotonic),
                    }),
                    .stale => blk: {
                        const at = if (result == .none) reg.start_ms else ev.result_ms.load(.monotonic);
                        break :blk out.line("{s}{{listener=\"{s}\",server=\"{d}\"}} {d}", .{
                            name, lst, i, @intFromBool(now -| at > g.fresh_bound_ms),
                        });
                    },
                    .unavailable => out.line("{s}{{listener=\"{s}\",server=\"{d}\",reason=\"{s}\"}} 1", .{
                        name, lst, i, @tagName(ev.unavailableReason()),
                    }),
                    .checks => out.line("{s}{{listener=\"{s}\",server=\"{d}\",outcome=\"pass\"}} {d}", .{ name, lst, i, ev.passes.load(.monotonic) }) and
                        out.line("{s}{{listener=\"{s}\",server=\"{d}\",outcome=\"fail\"}} {d}", .{ name, lst, i, ev.fails.load(.monotonic) }) and
                        out.line("{s}{{listener=\"{s}\",server=\"{d}\",outcome=\"unknown\"}} {d}", .{ name, lst, i, ev.unknowns() }),
                    .unissued => blk: {
                        for (upstream.Unissued.reasons, 0..) |r, k| {
                            if (!out.line("{s}{{listener=\"{s}\",server=\"{d}\",reason=\"{s}\"}} {d}", .{
                                name, lst, i, @tagName(r), ev.unissued[k].load(.monotonic),
                            })) break :blk false;
                        }
                        break :blk true;
                    },
                    .late => out.line("{s}{{listener=\"{s}\",server=\"{d}\"}} {d}", .{ name, lst, i, ev.late_turns.load(.monotonic) }),
                };
                if (!ok) return null;
            }
        }
    }
    var any = false;
    for (reg.groups) |*g| any = any or g.evidence.len > 0;
    if (any and !out.line("# TYPE zl4_listener_fail_open gauge", .{})) return null;
    for (reg.groups, 0..) |*g, gi| {
        if (g.evidence.len == 0 or gi >= base.len or !viewed.isSet(gi)) continue;
        if (!out.line("zl4_listener_fail_open{{listener=\"{s}\"}} {d}", .{ g.label(), @intFromBool(open_at.isSet(gi)) })) return null;
    }
    const Schedule = enum { in_flight, waiting, oldest_wait_ms, turn_wait_max_ms };
    inline for (comptime std.enums.values(Schedule)) |series| {
        if (any and !out.line("# TYPE zl4_health_{s} gauge", .{@tagName(series)})) return null;
        for (reg.groups) |*g| {
            if (g.evidence.len == 0) continue;
            const v: u64 = switch (series) {
                .in_flight => g.health_in_flight.load(.monotonic),
                .waiting => g.health_waiting.load(.monotonic),
                .oldest_wait_ms => g.health_oldest_wait_ms.load(.monotonic),
                .turn_wait_max_ms => g.health_turn_wait_max_ms.load(.monotonic),
            };
            if (!out.line("zl4_health_{s}{{listener=\"{s}\"}} {d}", .{ @tagName(series), g.label(), v })) return null;
        }
    }
    return out.buffer.n;
}

/// What each funded cell's check slots are doing (#171), per cell and
/// address family, absent when no cell funds its checks:
///
///   zl4_control_slots           state="requested|acquired|in_use"
///   zl4_control_unavailable     reason="none" when every requested slot is
///                               held, else why the rest are not
///   zl4_control_granted         checks started on a held slot
///   zl4_control_returned        slots given back when their check settled,
///                               was abandoned at stop or failed to start;
///                               granted - returned is in_use
///   zl4_control_acquire_refused attempts to hold a slot refused, by reason
fn renderControl(reg: *const Registry, buf: []u8) ?usize {
    var out = ZcSendSizeOutput{ .buffer = .{ .buf = buf } };
    if (reg.control.len == 0) return 0;
    if (!out.line("# TYPE zl4_control_slots gauge", .{})) return null;
    for (reg.control) |*p| {
        const fam = @tagName(p.family);
        if (!out.line("zl4_control_slots{{cell=\"{s}\",family=\"{s}\",state=\"requested\"}} {d}", .{ p.cell_name, fam, p.requested() })) return null;
        if (!out.line("zl4_control_slots{{cell=\"{s}\",family=\"{s}\",state=\"acquired\"}} {d}", .{ p.cell_name, fam, p.acquired.load(.monotonic) })) return null;
        if (!out.line("zl4_control_slots{{cell=\"{s}\",family=\"{s}\",state=\"in_use\"}} {d}", .{ p.cell_name, fam, p.in_use.load(.monotonic) })) return null;
    }
    if (!out.line("# TYPE zl4_control_unavailable gauge", .{})) return null;
    for (reg.control) |*p| {
        if (!out.line("zl4_control_unavailable{{cell=\"{s}\",family=\"{s}\",reason=\"{s}\"}} 1", .{ p.cell_name, @tagName(p.family), @tagName(p.unavailableReason()) })) return null;
    }
    if (!out.line("# TYPE zl4_control_granted counter", .{})) return null;
    for (reg.control) |*p| {
        if (!out.line("zl4_control_granted{{cell=\"{s}\",family=\"{s}\"}} {d}", .{ p.cell_name, @tagName(p.family), p.granted.load(.monotonic) })) return null;
    }
    if (!out.line("# TYPE zl4_control_returned counter", .{})) return null;
    for (reg.control) |*p| {
        if (!out.line("zl4_control_returned{{cell=\"{s}\",family=\"{s}\"}} {d}", .{ p.cell_name, @tagName(p.family), p.returned.load(.monotonic) })) return null;
    }
    if (!out.line("# TYPE zl4_control_acquire_refused counter", .{})) return null;
    for (reg.control) |*p| {
        for (upstream.Unissued.reasons, 0..) |r, k| {
            if (!out.line("zl4_control_acquire_refused{{cell=\"{s}\",family=\"{s}\",reason=\"{s}\"}} {d}", .{ p.cell_name, @tagName(p.family), @tagName(r), p.refused[k].load(.monotonic) })) return null;
        }
    }
    return out.buffer.n;
}

/// What each funded cell's Recovery reservations are doing (#173), summed
/// over the workers, absent when no cell funds Recovery:
///
///   zl4_recovery_reservations     state="requested|held|outstanding": held
///                                 is whole and free; outstanding is granted
///                                 to a replacement whose old binding has
///                                 not retired, or left a port that
///                                 still rests
///   zl4_recovery_unavailable      reason="none" when every worker holds
///                                 every reservation it did not grant, else
///                                 why one does not
///   zl4_recovery_granted          replacements committed on a reservation
///   zl4_recovery_returned         reservations given back when the binding
///                                 their replacement retired was freed;
///                                 granted - returned is outstanding
///   zl4_recovery_acquire_refused  attempts to acquire a part refused, by
///                                 reason
fn renderRecovery(reg: *const Registry, buf: []u8) ?usize {
    var out = ZcSendSizeOutput{ .buffer = .{ .buf = buf } };
    const per = reg.recovery.per_worker;
    if (per == 0) return 0;
    const cells = reg.recovery.all[0..per];
    if (!out.line("# TYPE zl4_recovery_reservations gauge", .{})) return null;
    for (cells, 0..) |*c, i| {
        if (!out.line("zl4_recovery_reservations{{cell=\"{s}\",state=\"requested\"}} {d}", .{ c.cell_name, c.items.len * reg.recovery.all.len / per })) return null;
        inline for (.{ "held", "outstanding" }) |state| {
            if (!out.line("zl4_recovery_reservations{{cell=\"{s}\",state=\"{s}\"}} {d}", .{ c.cell_name, state, recoverySum(reg, i, state) })) return null;
        }
    }
    if (!out.line("# TYPE zl4_recovery_unavailable gauge", .{})) return null;
    for (cells, 0..) |*c, i| {
        var why: recovery.Shortage = .none;
        var at = i;
        while (at < reg.recovery.all.len and why == .none) : (at += per) why = reg.recovery.all[at].unavailableReason();
        if (!out.line("zl4_recovery_unavailable{{cell=\"{s}\",reason=\"{s}\"}} 1", .{ c.cell_name, @tagName(why) })) return null;
    }
    inline for (.{ "granted", "returned" }) |name| {
        if (!out.line("# TYPE zl4_recovery_{s} counter", .{name})) return null;
        for (cells, 0..) |*c, i| {
            if (!out.line("zl4_recovery_{s}{{cell=\"{s}\"}} {d}", .{ name, c.cell_name, recoverySum(reg, i, name) })) return null;
        }
    }
    if (!out.line("# TYPE zl4_recovery_acquire_refused counter", .{})) return null;
    for (cells, 0..) |*c, i| {
        for (recovery.Shortage.reasons, 0..) |r, k| {
            var n: u64 = 0;
            var at = i;
            while (at < reg.recovery.all.len) : (at += per) n += reg.recovery.all[at].refused[k].load(.monotonic);
            if (!out.line("zl4_recovery_acquire_refused{{cell=\"{s}\",reason=\"{s}\"}} {d}", .{ c.cell_name, @tagName(r), n })) return null;
        }
    }
    return out.buffer.n;
}

/// One counter of funded cell `i`, over every worker's pool of it.
fn recoverySum(reg: *const Registry, i: usize, comptime name: []const u8) u64 {
    var n: u64 = 0;
    var at = i;
    while (at < reg.recovery.all.len) : (at += reg.recovery.per_worker) n += @field(reg.recovery.all[at], name).load(.monotonic);
    return n;
}

/// The run's routing policy for new assignments (#179, #180), one set for the
/// whole plan, so a fixed number of series:
///
///   zl4_policy_generation   the generation new assignments use
///   zl4_policy_borrowers    generation="active|retiring": workers counted in
///                           the active slot and in the replaced one; the
///                           replaced generation is retained only while its
///                           count is above 0, and an update that needs its
///                           slot then is refused as busy. Counted between
///                           two equal reads of the generation; absent, with
///                           a comment saying so, when that never held
///   zl4_policy_updates      outcome="applied|unchanged|rejected|busy";
///                           applied is the generation's own (generation-1)
///
/// Generations say nothing about existing flows: they keep their backends.
fn renderPolicy(reg: *const Registry, buf: []u8) ?usize {
    var out = ZcSendSizeOutput{ .buffer = .{ .buf = buf } };
    if (reg.groups.len == 0) return 0;
    const p = reg.groups[0].policy orelse return 0;
    const s = p.stats();
    if (!out.line("# TYPE zl4_policy_generation gauge\nzl4_policy_generation {d}", .{s.generation})) return null;
    if (s.borrowers) |b| {
        if (!out.line("# TYPE zl4_policy_borrowers gauge\nzl4_policy_borrowers{{generation=\"active\"}} {d}\nzl4_policy_borrowers{{generation=\"retiring\"}} {d}", .{ b.active, b.retiring })) return null;
    } else if (!out.line("# zl4_policy_borrowers unavailable: a publication happened during every count; not attributed to a generation", .{})) return null;
    if (!out.line("# TYPE zl4_policy_updates counter\nzl4_policy_updates{{outcome=\"applied\"}} {d}\nzl4_policy_updates{{outcome=\"unchanged\"}} {d}\nzl4_policy_updates{{outcome=\"rejected\"}} {d}\nzl4_policy_updates{{outcome=\"busy\"}} {d}", .{ s.applied, s.unchanged, s.rejected, s.busy })) return null;
    return out.buffer.n;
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
    logZcSendSizeHistogramTo(reg, fd);
    var udp_out = ZcSendSizeOutput{ .log = fd };
    _ = emitUdpWork(reg, &udp_out) and emitMoveRefusals(reg, &udp_out) and emitBudgets(reg, &udp_out);
    sys.infoTo(fd, "# TYPE zl4_udp_flows_refused counter", .{});
    inline for (comptime std.enums.values(UdpRefusal)) |reason| {
        sys.infoTo(fd, "zl4_udp_flows_refused{{reason=\"{s}\"}} {d}", .{
            @tagName(reason), refusalTotal(reg, reason),
        });
    }
    sys.infoTo(fd, "# TYPE zl4_listener_cell gauge", .{});
    for (reg.cells) |c| {
        sys.infoTo(fd, "zl4_listener_cell{{proto=\"{s}\",listener=\"{s}\",cell=\"{s}\"}} 1", .{ c.proto, c.listener, c.cell });
    }
    if (SLOT_USED_MASK) {
        sys.infoTo(fd, "# TYPE zl4_zc_slot_used_mask gauge", .{});
        sys.infoTo(fd, "zl4_zc_slot_used_mask {d}", .{slotUsedMask(reg)});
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
    /// The configured address until `open`, then the address the kernel
    /// bound: a configured port 0 becomes the port actually served.
    addr: sys.Addr,
    stop: *std.atomic.Value(bool),
    fd: sys.fd_t = -1,
    /// Bound on the wait for a client's request, and separately on writing
    /// the whole answer, however the client paces its reads. One thread
    /// serves one client at a time, so a client that sends nothing, or reads
    /// slowly or not at all, delays later scrapes by at most twice this
    /// (#109). The waits are poll(2) on a nonblocking socket, which needs no
    /// socket option the kernel could refuse (#177), in slices of at most
    /// STOP_LOOK_MS with `stop` checked between them and before every
    /// write: once the stats thread sees the stop it drops the client. That
    /// bounds the stats thread's own wait, not the scheduling of the thread
    /// or the process's exit.
    client_timeout_ms: u32 = 2000,
    /// The exposition storage `open` mapped when the document outgrows
    /// `fixed_body` (#181's per-cell series); empty otherwise.
    mapped: []align(sys.page_size) u8 = &.{},
    /// A client the start-up accept took off the listen queue (#177): it
    /// connected while the run was staged, and is answered first once the
    /// endpoint serves. -1 when that accept found the queue empty.
    early: sys.fd_t = -1,

    /// Bytes `serve` keeps on its own stack for the document.
    const fixed_body = 64 * 1024;

    /// Everything the endpoint needs, acquired on the caller's thread before
    /// anything serves (#177): the listening socket, bound before the
    /// control check slots (#171), and the storage for the largest document
    /// `reg` can render. A configured endpoint that cannot have either is a
    /// refused start, never a run without metrics. Then the calls a scrape
    /// makes are asked before anything serves: `preflight` (a client's I/O)
    /// and `preflightAccept` (the listener's poll and accept). On error
    /// nothing is held, and the log has said which and why.
    pub fn open(self: *Server) (sys.Error || error{OutOfMemory})!void {
        var b: [64]u8 = undefined;
        const want = self.reg.bodyBytes();
        if (want > fixed_body) {
            self.mapped = sys.mapAnon(want) catch {
                sys.err("stats endpoint {s}: no memory for a {d}-byte exposition; not opened", .{ self.addr.str(&b), want });
                return error.OutOfMemory;
            };
        }
        errdefer self.close();
        self.fd = try sys.makeListener(self.addr, .{
            .name = "stats endpoint",
            .stream = true,
            .backlog = 16,
            .reuseport = false,
            .nodelay = true,
        });
        // What the serving receipt names (#178): with port 0 in the
        // configuration, only the kernel knows the port scrapes must use.
        self.addr = sys.localAddr(self.fd) catch |e| {
            sys.err("stats endpoint {s}: its bound address could not be read ({s}); not opened", .{ self.addr.str(&b), @errorName(e) });
            return e;
        };
        try self.preflight();
        try self.preflightAccept();
    }

    /// The listener's side of a scrape, asked once on the listener itself
    /// before anything serves (#177): the poll `serve` makes (one
    /// descriptor, POLLIN; with no wait here, where `serve` waits up to
    /// STOP_LOOK_MS), then, whatever the poll said, accept4 with the flags
    /// `serve` uses. The kernel checks the caller's right to accept and
    /// takes a descriptor before it looks at the queue, so EAGAIN (nothing
    /// queued) shows the accept works. A client it returns connected while
    /// the run was staged: it is kept in `early` and answered first once the
    /// endpoint serves, not dropped. Anything else is not verified and
    /// refuses the start: a shortage (EMFILE, ENFILE, ENOBUFS, ENOMEM) is
    /// said as one, which may pass by a later start; any other errno is a
    /// refusal by this host. This proves the calls work when asked, not that
    /// a later accept cannot be refused: that is `serve`'s to report and
    /// outlive.
    fn preflightAccept(self: *Server) sys.Error!void {
        var b: [64]u8 = undefined;
        var pfd = [_]linux.pollfd{.{ .fd = self.fd, .events = linux.POLL.IN, .revents = 0 }};
        const polled = for (0..intr_tries) |_| {
            const e = linux.errno(linux.poll(&pfd, 1, 0));
            if (e != .INTR) break e;
        } else linux.E.INTR;
        if (polled != .SUCCESS) {
            sys.err("stats endpoint {s}: poll of its listener failed with {s} (errno {d}) before anything served; scrapes could not be waited for, so not opened", .{ self.addr.str(&b), sys.errnoName(polled), @backingInt(polled) });
            return error.Sys;
        }
        const accepted = for (0..intr_tries) |_| {
            const rc = linux.accept4(self.fd, null, null, accept_flags);
            const e = linux.errno(rc);
            if (e == .SUCCESS) {
                self.early = @intCast(rc);
                return;
            }
            if (e != .INTR) break e;
        } else linux.E.INTR;
        switch (accepted) {
            // Nothing queued, or a client that left again: the accept works.
            .AGAIN, .CONNABORTED => return,
            .MFILE, .NFILE, .NOBUFS, .NOMEM => sys.err("stats endpoint {s}: its accept met a shortage before anything served: accept4 answered {s} (errno {d}); a shortage may pass, but an accept that did not work is not verified, so not opened", .{ self.addr.str(&b), sys.errnoName(accepted), @backingInt(accepted) }),
            else => sys.err("stats endpoint {s}: its accept was refused before anything served: accept4 answered {s} (errno {d}), so no scrape could be accepted; under a seccomp profile, allow accept4; not opened", .{ self.addr.str(&b), sys.errnoName(accepted), @backingInt(accepted) }),
        }
        return error.Sys;
    }

    /// What a scrape needs of this process on a client's socket: the waits,
    /// the request read and the answer's writes, exercised by `receive` and
    /// `deliver` themselves on a private AF_UNIX socketpair (two transient
    /// descriptors), before anything serves (#177). It passes only when the
    /// request it sent was read back whole and its answer arrived whole,
    /// within one `client_timeout_ms`, however often a call is interrupted.
    /// The listener and its queue are not touched and nothing is counted. A
    /// refusal names the call, its errno and the bytes it moved. It does not
    /// exercise TCP client sockets: a refusal specific to them is first met
    /// by a real scrape, and a failure after this is `serve`'s to report and
    /// outlive.
    fn preflight(self: *Server) sys.Error!void {
        var b: [64]u8 = undefined;
        var pair: [2]i32 = undefined;
        const prc = linux.socketpair(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.CLOEXEC | linux.SOCK.NONBLOCK, 0, &pair);
        if (linux.errno(prc) != .SUCCESS) {
            sys.err("stats endpoint {s}: no socketpair to test a scrape's client I/O ({s}); not opened", .{ self.addr.str(&b), @tagName(linux.errno(prc)) });
            return error.Sys;
        }
        defer sys.closeFd(pair[0]);
        defer sys.closeFd(pair[1]);
        const request = "GET /metrics HTTP/1.1\r\n\r\n";
        const reply = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        var private_stop = std.atomic.Value(bool).init(false);
        const end = sys.nowMs() + self.client_timeout_ms;
        const head = "stats endpoint {s}: a test of a scrape's client I/O on a private socket";
        const tail = "; a scrape's client I/O is not verified, so not opened";
        const sent = linux.write(pair[1], request, request.len);
        if (linux.errno(sent) != .SUCCESS) {
            const e = linux.errno(sent);
            sys.err(head ++ ": the write of its {d}-byte test request failed with {s} (errno {d})" ++ tail, .{ self.addr.str(&b), request.len, sys.errnoName(e), @backingInt(e) });
            return error.Sys;
        }
        if (sent != request.len) {
            sys.err(head ++ ": the write of its test request took {d} of {d} bytes" ++ tail, .{ self.addr.str(&b), sent, request.len });
            return error.Sys;
        }
        var drained: usize = 0;
        if (receive(&private_stop, pair[0], end, &drained)) |a| {
            switch (a) {
                .failed => |f| sys.err(head ++ ": {s} failed with {s} (errno {d}) after {d} of the {d} request bytes" ++ tail, .{ self.addr.str(&b), f.what, sys.errnoName(f.errno), @backingInt(f.errno), drained, request.len }),
                else => sys.err(head ++ ": reading the request ended ({s}) after {d} of its {d} bytes" ++ tail, .{ self.addr.str(&b), endedWhy(a), drained, request.len }),
            }
            return error.Sys;
        }
        if (drained != request.len) {
            // A silent client still gets the document; this one was not
            // silent, so anything short of its request is a read that
            // does not work (end of file, nothing, or interrupted until
            // the deadline).
            sys.err(head ++ " read {d} of the {d} request bytes it sent within {d} ms" ++ tail, .{ self.addr.str(&b), drained, request.len, self.client_timeout_ms });
            return error.Sys;
        }
        var written: usize = 0;
        const outcome = deliver(&private_stop, pair[0], &.{reply}, end, &written);
        if (outcome != .answered) {
            switch (outcome) {
                .failed => |f| sys.err(head ++ ": the answer's {s} failed with {s} (errno {d}) after {d} of {d} bytes" ++ tail, .{ self.addr.str(&b), f.what, sys.errnoName(f.errno), @backingInt(f.errno), written, reply.len }),
                else => sys.err(head ++ ": the answer's write ended ({s}) after {d} of {d} bytes" ++ tail, .{ self.addr.str(&b), endedWhy(outcome), written, reply.len }),
            }
            return error.Sys;
        }
        var got: [reply.len + 1]u8 = undefined;
        var n: usize = 0;
        var why: []const u8 = "the client bound passed";
        var errno: linux.E = .SUCCESS;
        while (n < got.len and sys.nowMs() < end) {
            const rc = linux.read(pair[1], got[n..].ptr, got.len - n);
            switch (linux.errno(rc)) {
                .SUCCESS => if (rc == 0) {
                    why = "end of file";
                    break;
                } else {
                    n += rc;
                },
                .INTR => {},
                // All the answer was written before this read: nothing more
                // to read is the end of it.
                .AGAIN => {
                    why = "nothing more to read";
                    break;
                },
                else => |e| {
                    errno = e;
                    break;
                },
            }
        }
        if (errno == .SUCCESS and std.mem.eql(u8, got[0..n], reply)) return;
        if (errno != .SUCCESS)
            sys.err(head ++ ": it read back {d} of the {d} answer bytes it sent, then read failed with {s} (errno {d})" ++ tail, .{ self.addr.str(&b), n, reply.len, sys.errnoName(errno), @backingInt(errno) })
        else if (n >= reply.len)
            sys.err(head ++ ": it read back {d} bytes for the {d} answer bytes it sent, and they differ" ++ tail, .{ self.addr.str(&b), n, reply.len })
        else
            sys.err(head ++ ": it read back {d} of the {d} answer bytes it sent ({s})" ++ tail, .{ self.addr.str(&b), n, reply.len, why });
        return error.Sys;
    }

    /// Release what `open` acquired, once nothing serves on it. Repeatable.
    pub fn close(self: *Server) void {
        if (self.early >= 0) sys.closeFd(self.early);
        self.early = -1;
        if (self.fd >= 0) sys.closeFd(self.fd);
        self.fd = -1;
        if (self.mapped.len > 0) sys.unmap(self.mapped);
        self.mapped = &.{};
    }

    /// Serves the endpoint `open` acquired until `stop` is set. The owner
    /// closes it after joining this thread.
    pub fn run(self: *Server) void {
        if (self.fd < 0) return;
        self.serve();
    }

    /// Answers clients on the bound `fd` until `stop` is set, first the one
    /// the start-up accept kept, if any.
    ///
    /// An accept refused for a reason that persists (no descriptor, no
    /// kernel memory) leaves the client in the listen queue, so the listener
    /// stays readable and asking again at once would spin this thread for as
    /// long as the shortage lasts. It pauses instead, ACCEPT_PAUSE_MIN_MS
    /// doubling to ACCEPT_PAUSE_MAX_MS, in steps of at most
    /// ACCEPT_PAUSE_STEP_MS between looks at `stop`; the first accept that
    /// works ends the episode. A failed poll of the listener is paused the
    /// same way. A queued scrape is answered at most one pause after a
    /// descriptor is free again; the log says once per episode that accepts
    /// are refused and when they work again.
    ///
    /// A scrape zl4 itself fails to answer (a failed poll, read or write on
    /// the client's socket, not the client's silence or departure) is an
    /// error, said once per run of such failures, with the next answered
    /// scrape said too.
    fn serve(self: *Server) void {
        var fixed: [fixed_body]u8 = undefined;
        // Do not rely on mapAnon's huge-page rounding to hide a short
        // estimate of the exposition size.
        const want = self.reg.bodyBytes();
        const body: []u8 = if (self.mapped.len > 0) self.mapped[0..@min(want, self.mapped.len)] else &fixed;
        var head: [256]u8 = undefined;
        var pause_ms: u32 = 0;
        var refused: u64 = 0;
        var unanswered: u64 = 0;

        while (!self.stop.load(.acquire)) {
            var cfd: sys.fd_t = self.early;
            self.early = -1;
            if (cfd < 0) {
                if (pause_ms > 0 and !pauseUnlessStopped(self.stop, pause_ms)) break;
                var pfd = [_]linux.pollfd{.{ .fd = self.fd, .events = linux.POLL.IN, .revents = 0 }};
                const ready = linux.poll(&pfd, 1, STOP_LOOK_MS);
                var what: []const u8 = "accept";
                const rc = switch (linux.errno(ready)) {
                    .SUCCESS => if (ready == 0) continue else linux.accept4(self.fd, null, null, accept_flags),
                    .INTR => continue,
                    else => failed: {
                        what = "poll";
                        break :failed ready;
                    },
                };
                switch (linux.errno(rc)) {
                    .SUCCESS => {},
                    // Gone or interrupted: nothing is left in the queue for it.
                    .AGAIN, .INTR, .CONNABORTED => continue,
                    else => |e| {
                        if (refused == 0)
                            sys.warn("stats endpoint: {s} refused ({s}); scrapes wait in the listen queue, asked again after pauses of {d} to {d} ms", .{ what, @tagName(e), ACCEPT_PAUSE_MIN_MS, ACCEPT_PAUSE_MAX_MS });
                        refused += 1;
                        pause_ms = nextAcceptPause(pause_ms);
                        continue;
                    },
                }
                if (refused > 0) {
                    sys.info("stats endpoint: accepting again after {d} refused accepts", .{refused});
                    refused = 0;
                    pause_ms = 0;
                }
                cfd = @intCast(rc);
            }
            defer sys.closeFd(cfd);
            switch (self.answer(cfd, body, &head)) {
                .answered => if (unanswered > 0) {
                    sys.info("stats endpoint: answering again after {d} scrapes it failed to answer", .{unanswered});
                    unanswered = 0;
                },
                // The client's doing, not zl4's: silent past every bound,
                // or gone. A stop ends the loop at its next look.
                .client, .stopped => {},
                .failed => |f| {
                    if (unanswered == 0)
                        sys.err("stats endpoint: a scrape was not answered: {s} on the client's socket failed ({s}); said once until a scrape is answered again", .{ f.what, @tagName(f.errno) });
                    unanswered += 1;
                },
            }
        }
    }

    /// The flags of every accept on the listener: `serve`'s and the
    /// start-up one's.
    const accept_flags = linux.SOCK.CLOEXEC | linux.SOCK.NONBLOCK;
    /// An interrupted start-up call is asked again this many times.
    const intr_tries = 4;

    const Answer = union(enum) {
        answered,
        /// The client's doing: gone (the errno that said so) or silent
        /// past the bound, or a write that moved nothing (null).
        client: ?linux.E,
        stopped,
        failed: struct { what: []const u8, errno: linux.E },
    };

    /// Words for an outcome that is not a failed call, for the start-up
    /// test's refusal.
    fn endedWhy(a: Answer) []const u8 {
        return switch (a) {
            .client => |e| if (e) |x| sys.errnoName(x) else "no progress within the client bound",
            .stopped => "stopped",
            .answered => "answered",
            .failed => |f| sys.errnoName(f.errno),
        };
    }

    /// One scrape on the accepted, nonblocking `cfd`: the request read (or
    /// `client_timeout_ms` waited for it; a client that sends nothing still
    /// gets the document), then the document written within one budget of
    /// `client_timeout_ms` in all, by the monotonic clock: a client that
    /// takes it a little at a time does not renew the budget with each part.
    /// `stop` is checked before every write and between poll slices.
    fn answer(self: *Server, cfd: sys.fd_t, body: []u8, head: *[256]u8) Answer {
        var drained: usize = 0;
        if (receive(self.stop, cfd, sys.nowMs() + self.client_timeout_ms, &drained)) |a| return a;
        const payload = render(self.reg, body);
        // About 110 bytes and the length's digits: it always fits `head`.
        const hdr = std.mem.print(head, "HTTP/1.1 200 OK\r\nContent-Type: text/plain; version=0.0.4\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n", .{payload.len}) catch unreachable;
        var written: usize = 0;
        return deliver(self.stop, cfd, &.{ hdr, payload }, sys.nowMs() + self.client_timeout_ms, &written);
    }

    /// Waits for the request until `end` and drains (and ignores) it: we
    /// only serve one document. Null when the answer may be written, with
    /// `drained` the bytes read: none for a client silent until `end` or
    /// gone, and none when reads are interrupted until `end`.
    fn receive(stop: *const std.atomic.Value(bool), cfd: sys.fd_t, end: u64, drained: *usize) ?Answer {
        switch (awaitClient(stop, cfd, linux.POLL.IN, end)) {
            .ready, .timed_out => {},
            .stopped => return .stopped,
            .failed => |e| return .{ .failed = .{ .what = "poll", .errno = e } },
        }
        var scratch: [1024]u8 = undefined;
        while (true) {
            const rc = linux.read(cfd, &scratch, scratch.len);
            switch (linux.errno(rc)) {
                .SUCCESS => {
                    drained.* = rc;
                    break;
                },
                .AGAIN => break,
                .INTR => {
                    if (stop.load(.acquire)) return .stopped;
                    if (sys.nowMs() >= end) break;
                    continue;
                },
                .CONNRESET, .PIPE, .NOTCONN, .TIMEDOUT => |e| return .{ .client = e },
                else => |e| return .{ .failed = .{ .what = "read", .errno = e } },
            }
        }
        return null;
    }

    /// Writes `parts` in order by `end`, waiting for the client between
    /// partial writes; `stop` is checked before every write. `written`
    /// counts the bytes the client took, across the parts.
    fn deliver(stop: *const std.atomic.Value(bool), cfd: sys.fd_t, parts: []const []const u8, end: u64, written: *usize) Answer {
        for (parts) |part| {
            var off: usize = 0;
            while (off < part.len) {
                if (stop.load(.acquire)) return .stopped;
                if (sys.nowMs() >= end) return .{ .client = null };
                const rc = linux.write(cfd, part.ptr + off, part.len - off);
                switch (linux.errno(rc)) {
                    .SUCCESS => {
                        if (rc == 0) return .{ .client = null };
                        off += rc;
                        written.* += rc;
                    },
                    .INTR => {},
                    .AGAIN => switch (awaitClient(stop, cfd, linux.POLL.OUT, end)) {
                        .ready => {},
                        .timed_out => return .{ .client = null },
                        .stopped => return .stopped,
                        .failed => |e| return .{ .failed = .{ .what = "poll", .errno = e } },
                    },
                    .CONNRESET, .PIPE, .NOTCONN, .TIMEDOUT => |e| return .{ .client = e },
                    else => |e| return .{ .failed = .{ .what = "write", .errno = e } },
                }
            }
        }
        return .answered;
    }
};

/// The longest the stats thread goes without looking at the stop flag while
/// it waits for the listener or for a client.
const STOP_LOOK_MS: u32 = 200;

const Wait = union(enum) { ready, timed_out, stopped, failed: linux.E };

/// Waits until `end` (sys.nowMs) at most for `events` (or an error or
/// hangup) on `fd`, in polls of at most STOP_LOOK_MS with `stop` checked
/// between them.
fn awaitClient(stop: *const std.atomic.Value(bool), fd: sys.fd_t, events: i16, end: u64) Wait {
    while (true) {
        if (stop.load(.acquire)) return .stopped;
        const now = sys.nowMs();
        if (now >= end) return .timed_out;
        var pfd = [_]linux.pollfd{.{ .fd = fd, .events = events, .revents = 0 }};
        const rc = linux.poll(&pfd, 1, @intCast(@min(end - now, STOP_LOOK_MS)));
        switch (linux.errno(rc)) {
            .SUCCESS => if (rc > 0) return .ready,
            .INTR => {},
            else => |e| return .{ .failed = e },
        }
    }
}

const ACCEPT_PAUSE_MIN_MS: u32 = 10;
const ACCEPT_PAUSE_MAX_MS: u32 = 500;
const ACCEPT_PAUSE_STEP_MS: u32 = 50;

fn nextAcceptPause(ms: u32) u32 {
    return if (ms == 0) ACCEPT_PAUSE_MIN_MS else @min(ms * 2, ACCEPT_PAUSE_MAX_MS);
}

/// Sleeps `ms` in steps of at most ACCEPT_PAUSE_STEP_MS; false as soon as
/// `stop` is seen set.
fn pauseUnlessStopped(stop: *const std.atomic.Value(bool), ms: u32) bool {
    var left = ms;
    while (left > 0) {
        if (stop.load(.acquire)) return false;
        const step = @min(left, ACCEPT_PAUSE_STEP_MS);
        sys.sleepMs(step);
        left -= step;
    }
    return !stop.load(.acquire);
}

test "Stats stays a whole number of cache lines" {
    // `_pad` is hand-computed from the field count, so adding a counter without
    // bumping it would silently reintroduce the false sharing the padding
    // exists to prevent. Fail here instead.
    try std.testing.expectEqual(@as(usize, 0), @sizeOf(Stats) % 64);
    try std.testing.expectEqual(@as(usize, 0), @alignOf(Stats) % 8);
}

test "the slot-use mask costs a normal build nothing and a mask build no cache line" {
    // Checked at compile time, so a cross-compile already catches a slip.
    comptime {
        if (@sizeOf(Stats) != 1216) @compileError("Stats is no longer nineteen cache lines");
        if (!SLOT_USED_MASK and @sizeOf(@FieldType(Stats, "zc_slot_used")) != 0)
            @compileError("a normal build carries the slot-use mask");
    }
    var workers = [_]Stats{.{}};
    const reg = Registry{ .workers = &workers, .start_ms = sys.nowMs() };
    var buf: [16 * 1024]u8 = undefined;
    const out = render(&reg, &buf);
    try std.testing.expectEqual(SLOT_USED_MASK, std.mem.find(u8, out, "zc_slot_used_mask") != null);
}

test "slot-use mask scrapes the bitwise OR of every worker, never a sum" {
    if (!SLOT_USED_MASK) return error.SkipZigTest;
    var workers = [_]Stats{ .{}, .{} };
    workers[0].zc_slot_used.set(0);
    workers[1].zc_slot_used.set(0);
    workers[1].zc_slot_used.set(7);
    const reg = Registry{ .workers = &workers, .start_ms = sys.nowMs() };
    var buf: [16 * 1024]u8 = undefined;
    const out = render(&reg, &buf);
    // 0x81: bit 0 from both workers counted once, bit 7 from one.
    try std.testing.expect(std.mem.find(u8, out, "# TYPE zl4_zc_slot_used_mask gauge\nzl4_zc_slot_used_mask 129\n") != null);
    var fresh = [_]Stats{.{}};
    const empty = Registry{ .workers = &fresh, .start_ms = sys.nowMs() };
    try std.testing.expect(std.mem.find(u8, render(&empty, &buf), "zl4_zc_slot_used_mask 0\n") != null);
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
    try std.testing.expect(std.mem.find(u8, out, "zl4_peer_resets 53\n") != null);
    try std.testing.expect(std.mem.find(u8, out, "zl4_io_errors 0\n") != null);
}

test "render produces one line per counter" {
    var workers = [_]Stats{ .{}, .{} };
    workers[0].conns_accepted.add(5);
    workers[1].conns_accepted.add(7);
    workers[0].conns_active.add(3);
    const reg = Registry{ .workers = &workers, .start_ms = sys.nowMs() };
    var buf: [8192]u8 = undefined;
    const out = render(&reg, &buf);
    try std.testing.expect(std.mem.find(u8, out, "zl4_conns_accepted 12\n") != null);
    try std.testing.expect(std.mem.find(u8, out, "zl4_conns_active 3\n") != null);
}

test "render exposes eligible send sizes by zero-copy outcome" {
    var workers = [_]Stats{ .{}, .{} };
    workers[0].recordZcSend(.zerocopy, 16 * 1024);
    workers[1].recordZcSend(.zerocopy, 200 * 1024);
    workers[0].recordZcSend(.no_slot, 64 * 1024);
    workers[1].recordZcSend(.no_slot, 600 * 1024);
    const reg = Registry{ .workers = &workers, .start_ms = sys.nowMs() };
    var buf: [16 * 1024]u8 = undefined;
    const out = render(&reg, &buf);

    try std.testing.expect(std.mem.find(u8, out, "zl4_zerocopy_sends 2\n") != null);
    try std.testing.expect(std.mem.find(u8, out, "zl4_zc_no_slot 2\n") != null);
    try std.testing.expect(std.mem.find(u8, out, "zl4_zc_send_size_bytes_bucket{path=\"zerocopy\",le=\"16384\"} 1\n") != null);
    try std.testing.expect(std.mem.find(u8, out, "zl4_zc_send_size_bytes_bucket{path=\"zerocopy\",le=\"262144\"} 2\n") != null);
    try std.testing.expect(std.mem.find(u8, out, "zl4_zc_send_size_bytes_bucket{path=\"zerocopy\",le=\"+Inf\"} 2\n") != null);
    try std.testing.expect(std.mem.find(u8, out, "zl4_zc_send_size_bytes_sum{path=\"zerocopy\"} 221184\n") != null);
    try std.testing.expect(std.mem.find(u8, out, "zl4_zc_send_size_bytes_count{path=\"zerocopy\"} 2\n") != null);
    try std.testing.expect(std.mem.find(u8, out, "zl4_zc_send_size_bytes_bucket{path=\"no_slot\",le=\"65536\"} 1\n") != null);
    try std.testing.expect(std.mem.find(u8, out, "zl4_zc_send_size_bytes_bucket{path=\"no_slot\",le=\"524288\"} 1\n") != null);
    try std.testing.expect(std.mem.find(u8, out, "zl4_zc_send_size_bytes_bucket{path=\"no_slot\",le=\"1048576\"} 2\n") != null);
    try std.testing.expect(std.mem.find(u8, out, "zl4_zc_send_size_bytes_sum{path=\"no_slot\"} 679936\n") != null);
    try std.testing.expect(std.mem.find(u8, out, "zl4_zc_send_size_bytes_count{path=\"no_slot\"} 2\n") != null);
}

test "final counters log reaches the last registry series" {
    if (@import("builtin").target.os.tag != .linux) return error.SkipZigTest;

    var workers = [_]Stats{ .{}, .{} };
    workers[0].conns_active.add(4);
    workers[1].conns_active.add(1);
    workers[1].recordZcSend(.no_slot, 128 * 1024);
    const reg = Registry{ .workers = &workers, .start_ms = sys.nowMs() };

    // A full ledger can exceed an 8 KiB pipe before this thread reads it.
    const rc_fd = linux.memfd_create("zl4-final", 0);
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(rc_fd));
    const fd: sys.fd_t = @intCast(rc_fd);
    defer _ = linux.close(fd);
    logFinalCountersTo(&reg, fd);

    var got: [16 * 1024]u8 = undefined;
    var n: usize = 0;
    while (n < got.len) {
        const rc = linux.pread(fd, got[n..].ptr, got.len - n, @intCast(n));
        try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(rc));
        if (rc == 0) break;
        n += rc;
    }
    const out = got[0..n];
    try std.testing.expect(std.mem.find(u8, out, "<message truncated>") == null);
    try std.testing.expect(std.mem.startsWith(u8, out, "[info ] final counters:\n"));
    try std.testing.expect(std.mem.find(u8, out, "[info ] zl4_conns_active 5\n") != null);
    try std.testing.expect(std.mem.find(u8, out, "[info ] zl4_zc_send_size_bytes_count{path=\"no_slot\"} 1\n") != null);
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
    try std.testing.expect(std.mem.find(u8, out, "zl4_stale_gen 1\n") != null);
    try std.testing.expect(std.mem.find(u8, out, "zl4_stale_free 2\n") != null);
    try std.testing.expect(std.mem.find(u8, out, "zl4_zc_held_up 6\n") != null);
    try std.testing.expect(std.mem.find(u8, out, "zl4_zc_held_down 0\n") != null);
    try std.testing.expect(std.mem.find(u8, out, "zl4_zc_bytes 4096\n") != null);
    try std.testing.expect(std.mem.find(u8, out, "zl4_zc_copied 1\n") != null);
    // Aggregate and per-worker views of the same gauge must agree.
    try std.testing.expect(std.mem.find(u8, out, "zl4_conns_active 5\n") != null);
    try std.testing.expect(std.mem.find(u8, out, "zl4_worker_conns_active{worker=\"0\"} 4\n") != null);
    try std.testing.expect(std.mem.find(u8, out, "zl4_worker_conns_active{worker=\"1\"} 1\n") != null);
}

test "stats endpoint: a silent client neither stalls a scrape nor holds the thread" {
    if (@import("builtin").target.os.tag != .linux) return error.SkipZigTest;
    // As in `main`: a write to a closed client fails with EPIPE, not a kill.
    sys.ignoreSigpipe();

    var workers = [_]Stats{.{}};
    workers[0].conns_accepted.add(3);
    const reg = Registry{ .workers = &workers, .start_ms = sys.nowMs() };
    var stop = std.atomic.Value(bool).init(false);
    var server = Server{ .reg = &reg, .addr = .{}, .stop = &stop, .client_timeout_ms = 100 };

    // A loopback listener on a free port, where `open` would bind `addr`.
    const ok = linux.E.SUCCESS;
    const lrc = linux.socket(linux.AF.INET, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0);
    try std.testing.expectEqual(ok, linux.errno(lrc));
    server.fd = @intCast(lrc);
    defer sys.closeFd(server.fd);
    var sa: linux.sockaddr.in = .{ .port = 0, .addr = std.mem.nativeToBig(u32, 0x7F000001) };
    try std.testing.expectEqual(ok, linux.errno(linux.bind(server.fd, @ptrCast(&sa), @sizeOf(linux.sockaddr.in))));
    var salen: linux.socklen_t = @sizeOf(linux.sockaddr.in);
    try std.testing.expectEqual(ok, linux.errno(linux.getsockname(server.fd, @ptrCast(&sa), &salen)));
    try std.testing.expectEqual(ok, linux.errno(linux.listen(server.fd, 16)));

    const thread = try std.Thread.spawn(.{}, Server.serve, .{&server});
    defer {
        stop.store(true, .release);
        thread.join();
    }

    // Connected first and silent throughout, so it is accepted first. Its
    // close runs before the join, which releases even an unbounded server:
    // a failure below fails the test instead of hanging the suite.
    const silent = try testClient(&sa);
    defer sys.closeFd(silent);
    // The scrape waits at most 20x the server's bound.
    const scraper = try testClient(&sa);
    defer sys.closeFd(scraper);
    try testRecvTimeout(scraper, 2000);
    sys.writeAll(scraper, "GET /metrics HTTP/1.1\r\nHost: zl4\r\n\r\n");
    // After the rest of the suite, this thread's read fails with EINTR two to
    // four times in its first 3 ms, and never when the test runs alone: state
    // an earlier test leaves, most likely io_uring task work for this thread's
    // rings. A read under SO_RCVTIMEO is not restarted (signal(7)), so retry
    // it, as a client would, within an overall deadline.
    var got: [64 * 1024]u8 = undefined;
    var n: usize = 0;
    const deadline = sys.nowMs() + 2000;
    while (n < got.len and sys.nowMs() < deadline) {
        const rc = linux.read(scraper, got[n..].ptr, got.len - n);
        switch (linux.errno(rc)) {
            .SUCCESS => {
                if (rc == 0) break;
                n += rc;
            },
            .INTR => continue,
            else => break,
        }
    }
    const out = got[0..n];
    try std.testing.expect(std.mem.startsWith(u8, out, "HTTP/1.1 200 OK\r\n"));
    try std.testing.expect(std.mem.find(u8, out, "zl4_conns_accepted 3\n") != null);
}

/// A blocking TCP connection to `sa`, for the stats endpoint test.
fn testClient(sa: *const linux.sockaddr.in) !sys.fd_t {
    const rc = linux.socket(linux.AF.INET, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0);
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(rc));
    const fd: sys.fd_t = @intCast(rc);
    errdefer sys.closeFd(fd);
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.connect(fd, sa, @sizeOf(linux.sockaddr.in))));
    return fd;
}

/// The test client's own bound on its reads, so a failure cannot hang it.
fn testRecvTimeout(fd: sys.fd_t, ms: u32) !void {
    const tv: linux.timeval = .{ .sec = ms / 1000, .usec = (ms % 1000) * 1000 };
    const rc = linux.setsockopt(fd, sys.SOL_SOCKET, linux.SO.RCVTIMEO, @ptrCast(&tv), @sizeOf(linux.timeval));
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(rc));
}

/// Reads `fd` until EOF, its read timeout or `got` is full.
fn testReadAll(fd: sys.fd_t, got: []u8) []u8 {
    var n: usize = 0;
    const deadline = sys.nowMs() + 2000;
    while (n < got.len and sys.nowMs() < deadline) {
        const rc = linux.read(fd, got[n..].ptr, got.len - n);
        switch (linux.errno(rc)) {
            .SUCCESS => {
                if (rc == 0) break;
                n += rc;
            },
            .INTR => continue,
            else => break,
        }
    }
    return got[0..n];
}

test "stats endpoint: a stop ends the wait for a silent client at once, not after its bound" {
    if (@import("builtin").target.os.tag != .linux) return error.SkipZigTest;
    sys.ignoreSigpipe();
    var workers = [_]Stats{.{}};
    const reg = Registry{ .workers = &workers, .start_ms = sys.nowMs() };
    var stop = std.atomic.Value(bool).init(false);
    // A bound far beyond the stop the test expects.
    var server = Server{ .reg = &reg, .addr = try sys.Addr.parse("127.0.0.1:0"), .stop = &stop, .client_timeout_ms = 10_000 };
    try server.open();
    defer server.close();
    var ss: std.posix.sockaddr.storage = undefined;
    _ = server.addr.toSockaddr(&ss);
    const sa: *const linux.sockaddr.in = @ptrCast(@alignCast(&ss));

    var joined = std.atomic.Value(bool).init(false);
    const thread = try std.Thread.spawn(.{}, struct {
        fn run(s: *Server, done: *std.atomic.Value(bool)) void {
            s.serve();
            done.store(true, .release);
        }
    }.run, .{ &server, &joined });
    // Joined on every path, a failed connect included; on the measured path
    // only after the stop, with the silent client still open.
    var thread_joined = false;
    defer if (!thread_joined) {
        stop.store(true, .release);
        thread.join();
    };
    const silent = try testClient(sa);
    // Closed only after the join: a server still waiting for it would then
    // be released by the stop alone, or not at all.
    defer sys.closeFd(silent);
    // Accepted within one look at the listener; then the server waits for
    // the request that never comes.
    sys.sleepMs(2 * STOP_LOOK_MS);
    const t0 = sys.nowMs();
    stop.store(true, .release);
    while (!joined.load(.acquire) and sys.nowMs() - t0 < 5000) sys.sleepMs(5);
    const took = sys.nowMs() - t0;
    // A server that ignores the stop is joined after its 10 s bound.
    thread.join();
    thread_joined = true;
    try std.testing.expect(took <= 2 * STOP_LOOK_MS + 100);
}

/// A connected loopback pair for `Server.answer`: the server's end is
/// nonblocking, as `serve` accepts it, and both ends have small buffers, so
/// a large document is written in many parts as `trickle` takes it.
const TestPair = struct {
    server: sys.fd_t,
    client: sys.fd_t,

    fn open() !TestPair {
        const ok = linux.E.SUCCESS;
        const lrc = linux.socket(linux.AF.INET, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0);
        try std.testing.expectEqual(ok, linux.errno(lrc));
        const lfd: sys.fd_t = @intCast(lrc);
        defer sys.closeFd(lfd);
        var sa: linux.sockaddr.in = .{ .port = 0, .addr = std.mem.nativeToBig(u32, 0x7F000001) };
        try std.testing.expectEqual(ok, linux.errno(linux.bind(lfd, @ptrCast(&sa), @sizeOf(linux.sockaddr.in))));
        var salen: linux.socklen_t = @sizeOf(linux.sockaddr.in);
        try std.testing.expectEqual(ok, linux.errno(linux.getsockname(lfd, @ptrCast(&sa), &salen)));
        try std.testing.expectEqual(ok, linux.errno(linux.listen(lfd, 1)));
        const crc = linux.socket(linux.AF.INET, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0);
        try std.testing.expectEqual(ok, linux.errno(crc));
        const cfd: sys.fd_t = @intCast(crc);
        errdefer sys.closeFd(cfd);
        try testBuffer(cfd, linux.SO.RCVBUF, 8192);
        try std.testing.expectEqual(ok, linux.errno(linux.connect(cfd, &sa, @sizeOf(linux.sockaddr.in))));
        const arc = linux.accept4(lfd, null, null, linux.SOCK.CLOEXEC | linux.SOCK.NONBLOCK);
        try std.testing.expectEqual(ok, linux.errno(arc));
        const sfd: sys.fd_t = @intCast(arc);
        try testBuffer(sfd, linux.SO.SNDBUF, 8192);
        return .{ .server = sfd, .client = cfd };
    }

    fn testBuffer(fd: sys.fd_t, opt: u32, bytes: i32) !void {
        const rc = linux.setsockopt(fd, sys.SOL_SOCKET, opt, @ptrCast(&bytes), @sizeOf(i32));
        try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(rc));
    }

    /// What `trickle` read: how many bytes, and the first of them.
    const Read = struct {
        total: usize = 0,
        first: [1024]u8 = undefined,

        /// Bytes read after the end of the answer's headers: none until
        /// they ended within the first bytes read.
        fn body(self: *const Read) usize {
            const seen = self.first[0..@min(self.total, self.first.len)];
            const end = std.mem.find(u8, seen, "\r\n\r\n") orelse return 0;
            return self.total - (end + 4);
        }
    };

    /// Sends a request, then reads `chunk` bytes every `every_ms` until EOF
    /// or `for_ms`, so each wait of the writer sees progress well within any
    /// bound above `every_ms`. Records the bytes read.
    fn trickle(fd: sys.fd_t, chunk: usize, every_ms: u64, for_ms: u64, read: *Read) void {
        sys.writeAll(fd, "GET /metrics HTTP/1.1\r\n\r\n");
        var buf: [4096]u8 = undefined;
        const end = sys.nowMs() + for_ms;
        while (sys.nowMs() < end) {
            const rc = linux.read(fd, &buf, @min(chunk, buf.len));
            switch (linux.errno(rc)) {
                .SUCCESS => if (rc == 0) return else {
                    if (read.total < read.first.len) {
                        const n = @min(rc, read.first.len - read.total);
                        @memcpy(read.first[read.total..][0..n], buf[0..n]);
                    }
                    read.total += rc;
                },
                .INTR => continue,
                else => return,
            }
            sys.sleepMs(every_ms);
        }
    }
};

/// A registry whose document is several times the pair's buffers.
fn testLargeRegistry(workers: []Stats, cells: []ListenerCell) Registry {
    for (cells, 0..) |*c, i| c.* = .{ .proto = "tcp", .listener = if (i % 2 == 0) "192.0.2.255:65535" else "198.51.100.255:65534", .cell = "a-cell-with-a-long-name" };
    return .{ .workers = workers, .start_ms = sys.nowMs(), .cells = cells };
}

test "stats endpoint: an answer has one write budget in all, however the client paces its reads" {
    if (@import("builtin").target.os.tag != .linux) return error.SkipZigTest;
    sys.ignoreSigpipe();
    var workers = [_]Stats{.{}};
    var cells: [1200]ListenerCell = undefined;
    const reg = testLargeRegistry(&workers, &cells);
    var stop = std.atomic.Value(bool).init(false);
    var server = Server{ .reg = &reg, .addr = .{}, .stop = &stop, .client_timeout_ms = 500 };
    const body = try std.testing.allocator.alloc(u8, 256 * 1024);
    defer std.testing.allocator.free(body);
    // Precondition: at 512 bytes per 10 ms through 8 KiB buffers the whole
    // document takes the client about 2 s, four budgets, while the writer
    // waits under 300 ms for each part (measured on 6.18 loopback).
    try std.testing.expect(render(&reg, body).len >= 96 * 1024);
    var head: [256]u8 = undefined;

    const pair = try TestPair.open();
    defer sys.closeFd(pair.client);
    defer sys.closeFd(pair.server);
    var got: TestPair.Read = .{};
    const reader = try std.Thread.spawn(.{}, TestPair.trickle, .{ pair.client, 512, 10, 6000, &got });
    const t0 = sys.nowMs();
    const outcome = server.answer(pair.server, body, &head);
    const took = sys.nowMs() - t0;
    // Ends the reader: it sees EOF once what was sent is read. Joined
    // before `got` is read, so the count is the reader's last.
    _ = linux.shutdown(pair.server, linux.SHUT.WR);
    reader.join();
    try std.testing.expect(outcome == .client);
    try std.testing.expect(took <= 500 + STOP_LOOK_MS);
    // The budget ended a delivery in progress: part of the document's
    // body, not none of it (the headers alone) and not all of it, reached
    // the client.
    try std.testing.expect(got.body() > 0 and got.body() < render(&reg, body).len);
}

test "stats endpoint: a stop ends an answer being written, between its partial writes" {
    if (@import("builtin").target.os.tag != .linux) return error.SkipZigTest;
    sys.ignoreSigpipe();
    var workers = [_]Stats{.{}};
    var cells: [1200]ListenerCell = undefined;
    const reg = testLargeRegistry(&workers, &cells);
    var stop = std.atomic.Value(bool).init(false);
    var server = Server{ .reg = &reg, .addr = .{}, .stop = &stop, .client_timeout_ms = 10_000 };
    const body = try std.testing.allocator.alloc(u8, 256 * 1024);
    defer std.testing.allocator.free(body);
    try std.testing.expect(render(&reg, body).len >= 96 * 1024);
    var head: [256]u8 = undefined;

    const pair = try TestPair.open();
    defer sys.closeFd(pair.client);
    defer sys.closeFd(pair.server);
    var got: TestPair.Read = .{};
    const reader = try std.Thread.spawn(.{}, TestPair.trickle, .{ pair.client, 512, 10, 6000, &got });
    const stopper = std.Thread.spawn(.{}, struct {
        fn run(s: *std.atomic.Value(bool)) void {
            sys.sleepMs(150);
            s.store(true, .release);
        }
    }.run, .{&stop}) catch |e| {
        _ = linux.shutdown(pair.server, linux.SHUT.WR);
        reader.join();
        return e;
    };
    const t0 = sys.nowMs();
    const outcome = server.answer(pair.server, body, &head);
    const took = sys.nowMs() - t0;
    _ = linux.shutdown(pair.server, linux.SHUT.WR);
    stopper.join();
    reader.join();
    try std.testing.expect(outcome == .stopped);
    try std.testing.expect(took <= 150 + STOP_LOOK_MS + 100);
    // The stop came between partial writes: part of the document's body,
    // not the headers alone, reached the client first.
    try std.testing.expect(got.body() > 0 and got.body() < render(&reg, body).len);
}

test "stats endpoint: port 0 is opened on a port the kernel chose, and `addr` names it" {
    if (@import("builtin").target.os.tag != .linux) return error.SkipZigTest;
    sys.ignoreSigpipe();
    var workers = [_]Stats{.{}};
    workers[0].conns_accepted.add(5);
    const reg = Registry{ .workers = &workers, .start_ms = sys.nowMs() };
    var stop = std.atomic.Value(bool).init(false);
    var server = Server{ .reg = &reg, .addr = try sys.Addr.parse("127.0.0.1:0"), .stop = &stop, .client_timeout_ms = 500 };
    try server.open();
    defer server.close();
    try std.testing.expect(server.addr.port != 0);
    try std.testing.expect(server.addr.eql(try sys.localAddr(server.fd)));
    var b: [64]u8 = undefined;
    try std.testing.expect(!std.mem.endsWith(u8, server.addr.str(&b), ":0"));

    const thread = try std.Thread.spawn(.{}, Server.serve, .{&server});
    defer {
        stop.store(true, .release);
        thread.join();
    }
    // A scrape at the address `addr` names gets the real document.
    var ss: std.posix.sockaddr.storage = undefined;
    _ = server.addr.toSockaddr(&ss);
    const scraper = try testClient(@ptrCast(@alignCast(&ss)));
    defer sys.closeFd(scraper);
    try testRecvTimeout(scraper, 2000);
    sys.writeAll(scraper, "GET /metrics HTTP/1.1\r\nHost: zl4\r\n\r\n");
    var got: [64 * 1024]u8 = undefined;
    const out = testReadAll(scraper, &got);
    try std.testing.expect(std.mem.startsWith(u8, out, "HTTP/1.1 200 OK\r\n"));
    try std.testing.expect(std.mem.find(u8, out, "zl4_conns_accepted 5\n") != null);
}

test "UDP flow refusals render one bounded series per reason" {
    var workers = [_]Stats{ .{}, .{} };
    workers[0].udp_flows_refused.inc(.descriptors);
    workers[1].udp_flows_refused.inc(.descriptors);
    workers[1].udp_flows_refused.inc(.source);
    const reg = Registry{ .workers = &workers, .start_ms = sys.nowMs() };
    var buf: [16 * 1024]u8 = undefined;
    const out = render(&reg, &buf);
    try std.testing.expect(std.mem.find(u8, out, "zl4_udp_flows_refused{reason=\"descriptors\"} 2\n") != null);
    try std.testing.expect(std.mem.find(u8, out, "zl4_udp_flows_refused{reason=\"source\"} 1\n") != null);
    try std.testing.expect(std.mem.find(u8, out, "zl4_udp_flows_refused{reason=\"draining\"} 0\n") != null);
    try std.testing.expect(std.mem.find(u8, out, "zl4_udp_flows_refused{reason=\"connect\"} 0\n") != null);
    var lines: usize = 0;
    var it = std.mem.splitScalar(u8, out, '\n');
    while (it.next()) |line| {
        if (std.mem.startsWith(u8, line, "zl4_udp_flows_refused{")) lines += 1;
    }
    try std.testing.expect(std.mem.find(u8, out, "zl4_udp_flows_refused{reason=\"cell_flows\"} 0\n") != null);
    try std.testing.expectEqual(@as(usize, 10), lines);
}

test "UDP move refusals render one bounded series per reason" {
    var workers = [_]Stats{ .{}, .{} };
    workers[0].udp_moves_refused.inc(.submission);
    workers[1].udp_moves_refused.inc(.submission);
    workers[1].udp_moves_refused.inc(.no_backend);
    const reg = Registry{ .workers = &workers, .start_ms = sys.nowMs() };
    var buf: [16 * 1024]u8 = undefined;
    const out = render(&reg, &buf);
    try std.testing.expect(std.mem.find(u8, out, "zl4_udp_moves_refused{reason=\"submission\"} 2\n") != null);
    try std.testing.expect(std.mem.find(u8, out, "zl4_udp_moves_refused{reason=\"no_backend\"} 1\n") != null);
    try std.testing.expect(std.mem.find(u8, out, "zl4_udp_moves_refused{reason=\"buffers\"} 0\n") != null);
    try std.testing.expect(std.mem.find(u8, out, "zl4_udp_rejected{direction=\"up\",reason=\"move\"} 0\n") != null);
    var lines: usize = 0;
    var it = std.mem.splitScalar(u8, out, '\n');
    while (it.next()) |line| {
        if (std.mem.startsWith(u8, line, "zl4_udp_moves_refused{")) lines += 1;
    }
    try std.testing.expectEqual(@as(usize, 15), lines);
}

// #173: one set of series per cell, summed over the workers' pools.
test "Recovery reservations render per cell, summed over workers, with the reason one is short" {
    var workers = [_]Stats{ .{}, .{} };
    var items: [6]recovery.Reservation = @splat(.{});
    var pools: [4]recovery.Pool = undefined;
    for (&pools, 0..) |*p, i| p.* = .{
        .cell = @intCast(i % 2),
        .cell_name = if (i % 2 == 0) "rec" else "two",
        .worker = @intCast(i / 2),
        .lid = 0,
        .families = 1,
        .needs_credit = false,
        .items = if (i % 2 == 0) items[0..2] else items[2..3],
    };
    pools[0].held.store(2, .monotonic);
    pools[2].held.store(1, .monotonic);
    pools[2].outstanding.store(1, .monotonic);
    pools[0].granted.store(4, .monotonic);
    pools[2].granted.store(3, .monotonic);
    pools[2].returned.store(2, .monotonic);
    pools[2].unavailable.store(@backingInt(recovery.Shortage.source_port), .monotonic);
    pools[2].refused[@backingInt(recovery.Shortage.source_port) - 1].store(4, .monotonic);
    const reg = Registry{ .workers = &workers, .start_ms = sys.nowMs(), .recovery = .{ .all = &pools, .per_worker = 2 } };
    var buf: [32 * 1024]u8 = undefined;
    const out = render(&reg, &buf);
    for ([_][]const u8{
        "zl4_recovery_reservations{cell=\"rec\",state=\"requested\"} 4\n",
        "zl4_recovery_reservations{cell=\"rec\",state=\"held\"} 3\n",
        "zl4_recovery_reservations{cell=\"rec\",state=\"outstanding\"} 1\n",
        "zl4_recovery_reservations{cell=\"two\",state=\"requested\"} 2\n",
        "zl4_recovery_unavailable{cell=\"rec\",reason=\"source_port\"} 1\n",
        "zl4_recovery_unavailable{cell=\"two\",reason=\"none\"} 1\n",
        "zl4_recovery_granted{cell=\"rec\"} 7\n",
        "zl4_recovery_returned{cell=\"rec\"} 2\n",
        "zl4_recovery_acquire_refused{cell=\"rec\",reason=\"source_port\"} 4\n",
        "zl4_recovery_acquire_refused{cell=\"rec\",reason=\"descriptor\"} 0\n",
    }) |want| std.testing.expect(std.mem.find(u8, out, want) != null) catch |e| {
        std.debug.print("missing: {s}", .{want});
        return e;
    };
    // Absent without a funded cell.
    const none = Registry{ .workers = &workers, .start_ms = sys.nowMs() };
    try std.testing.expect(std.mem.find(u8, render(&none, &buf), "zl4_recovery_") == null);
}

test "budget series name cells, listeners and fixed enumerations only, and only when a cell is enforced" {
    var workers = [_]Stats{ .{}, .{} };
    const listeners = [_]ListenerCell{
        .{ .proto = "udp", .listener = "0.0.0.0:53", .cell = "bulk" },
        .{ .proto = "udp", .listener = "127.0.0.1:54", .cell = "default" },
    };
    const names = [_][]const u8{ "bulk", "default" };
    // Inactive: no budget series at all, whatever the registry is given.
    var idle: budget.Budgets = .{};
    const plain = Registry{ .workers = &workers, .start_ms = sys.nowMs(), .cells = &listeners, .budgets = &idle, .cell_names = &names };
    var buf: [32 * 1024]u8 = undefined;
    try std.testing.expect(std.mem.find(u8, render(&plain, &buf), "zl4_cell_") == null);

    const cells = [_]budget.CellLimits{ .{ .enforced = true, .max_buffers = 4, .max_flows = 3 }, .{} };
    const lims = [_]budget.ListenerLimits{ .{ .cell = 0, .enforced = true, .max_buffers = 4 }, .{ .cell = 1 } };
    var flows = [_]budget.Flows{ .{}, .{} };
    var cu: [2][2]budget.Use = @splat(@splat(.{}));
    var lu: [2][2]budget.Use = @splat(@splat(.{}));
    var shed: [2][2 * budget.shed_kinds]u64 = @splat(@splat(0));
    var deferred: [2][2 * budget.retire_scopes]u64 = @splat(@splat(0));
    var ledgers = [_]budget.Ledger{
        .{ .cells = &cu[0], .listeners = &lu[0], .shed = &shed[0], .moves_deferred = &deferred[0] },
        .{ .cells = &cu[1], .listeners = &lu[1], .shed = &shed[1], .moves_deferred = &deferred[1] },
    };
    var b = budget.Budgets{ .active = true, .cells = &cells, .listeners = &lims, .flows = &flows, .ledgers = &ledgers };
    // Worker 0 holds three and releases one; worker 1 holds one, sheds one.
    for (0..3) |_| b.charge(&ledgers[0], 0, true, 100);
    b.release(&ledgers[0], 0, true, 100);
    b.charge(&ledgers[1], 0, true, 7);
    b.shed(&ledgers[1], 0, .{ .scope = .cell, .kind = .buffers });
    b.shed(&ledgers[0], 1, .{ .scope = .reserve, .kind = .buffers });
    try std.testing.expectEqual(budget.Budgets.Claim.charged, b.claimFlow(0));
    // #187: worker 0 opens two and retires one, worker 1 opens and retires
    // one and defers a move at its flow's limit.
    b.opened(&ledgers[0], 0);
    b.opened(&ledgers[0], 0);
    b.retire(&ledgers[0], 0);
    b.opened(&ledgers[1], 0);
    b.retire(&ledgers[1], 0);
    b.deferMove(&ledgers[1], 0, .flow);
    b.portRests(&ledgers[0], 0);
    b.portRests(&ledgers[1], 0);
    workers[0].udp_sessions_allocatable.set(5);
    workers[1].udp_sessions_allocatable.set(2);
    workers[0].udp_sessions_retiring.set(1);
    const reg = Registry{ .workers = &workers, .start_ms = sys.nowMs(), .cells = &listeners, .budgets = &b, .cell_names = &names };
    const out = render(&reg, &buf);
    for ([_][]const u8{
        "zl4_cell_flows_active{cell=\"bulk\"} 1\n",
        "zl4_cell_flows_retiring{cell=\"bulk\"} 2\n",
        "zl4_cell_flows_retiring_peak{cell=\"bulk\"} 1\n",
        "zl4_cell_flows_allocatable{cell=\"bulk\"} 2\n",
        "zl4_cell_ports_resting{cell=\"bulk\"} 2\n",
        "zl4_cell_ports_resting_peak{cell=\"bulk\"} 1\n",
        "zl4_cell_moves_deferred{cell=\"bulk\",scope=\"flow\"} 1\n",
        "zl4_cell_moves_deferred{cell=\"bulk\",scope=\"cell\"} 0\n",
        "zl4_udp_sessions_retiring 1\n",
        "zl4_udp_sessions_allocatable 7\n",
        "zl4_udp_sessions_allocatable_min 2\n",
        "zl4_udp_moves_refused{reason=\"retiring\"} 0\n",
        "zl4_cell_buffers_held{cell=\"bulk\"} 3\n",
        "zl4_cell_buffers_peak{cell=\"bulk\"} 3\n",
        "zl4_cell_pending{cell=\"bulk\"} 3\n",
        "zl4_cell_pending_bytes{cell=\"bulk\"} 207\n",
        "zl4_cell_flows{cell=\"bulk\"} 1\n",
        "zl4_cell_shed{cell=\"bulk\",scope=\"cell\",kind=\"buffers\"} 1\n",
        "zl4_cell_shed{cell=\"default\",scope=\"reserve\",kind=\"buffers\"} 1\n",
        "zl4_listener_buffers_peak{proto=\"udp\",listener=\"0.0.0.0:53\"} 3\n",
    }) |want| std.testing.expect(std.mem.find(u8, out, want) != null) catch |e| {
        std.debug.print("missing: {s}\n", .{want});
        return e;
    };
    // Gauges for enforced cells and their listeners only; shed for every cell.
    try std.testing.expect(std.mem.find(u8, out, "zl4_cell_buffers_held{cell=\"default\"}") == null);
    try std.testing.expect(std.mem.find(u8, out, "zl4_cell_flows_retiring{cell=\"default\"}") == null);
    try std.testing.expect(std.mem.find(u8, out, "zl4_listener_buffers_held{proto=\"udp\",listener=\"127.0.0.1:54\"}") == null);
    var shed_lines: usize = 0;
    var it = std.mem.splitScalar(u8, out, '\n');
    while (it.next()) |line| {
        if (std.mem.startsWith(u8, line, "zl4_cell_shed{")) shed_lines += 1;
    }
    try std.testing.expectEqual(@as(usize, 2 * budget.shed_kinds), shed_lines);
}

test "health series fit their budget at the longest labels and 20-digit values, viewed or not" {
    const n = 3;
    var servers: [n]config.Server = undefined;
    var state: [n]upstream.ServerState = @splat(.{});
    var evidence: [n]upstream.Evidence = @splat(.{});
    for (&servers, &evidence, 0..) |*s, *ev, i| {
        // 58 bytes: a scoped (link-local) address, every group 4 digits.
        var ip: [16]u8 = @splat(0xff);
        ip[0] = 0xfe;
        ip[1] = 0xbf;
        s.* = .{ .addr = .{ .ip = ip, .port = 65535, .family = sys.Addr.AF_INET6, .scope = std.math.maxInt(u32) }, .gid = @intCast(i) };
        s.check_addr = s.addr;
        ev.result.store(@backingInt(upstream.Result.pass), .monotonic);
        ev.unavailable.store(@backingInt(upstream.Unissued.local_other), .monotonic);
        ev.passes.store(std.math.maxInt(u64), .monotonic);
        ev.fails.store(std.math.maxInt(u64), .monotonic);
        for (&ev.unissued) |*c| c.store(std.math.maxInt(u64) / 4, .monotonic);
        ev.late_turns.store(std.math.maxInt(u64), .monotonic);
    }
    var abuf: [64]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 58), servers[0].addr.str(&abuf).len);
    servers[2].assign = false;
    var groups = [_]upstream.Group{.{ .servers = &servers, .state = &state, .balance = .round_robin, .evidence = &evidence }};
    @memset(groups[0].label_buf[0..62], 'x');
    groups[0].label_len = 62;
    groups[0].health_in_flight.store(std.math.maxInt(u32), .monotonic);
    groups[0].health_waiting.store(std.math.maxInt(u32), .monotonic);
    groups[0].health_oldest_wait_ms.store(std.math.maxInt(u64), .monotonic);
    groups[0].health_turn_wait_max_ms.store(std.math.maxInt(u64), .monotonic);
    state[0].up.store(0, .monotonic);
    state[1].up.store(0, .monotonic);
    var workers = [_]Stats{.{}};
    const reg = Registry{ .workers = &workers, .start_ms = 0, .groups = &groups };
    // The series' TYPE lines are charged to the 32 KiB aggregate reserve.
    var buf: [n * HEALTH_BYTES_PER_SERVER + HEALTH_BYTES_PER_LISTENER + 1024]u8 = undefined;
    const len = renderHealth(&reg, &buf, std.math.maxInt(u64)) orelse return error.OverBudget;
    const out = buf[0..len];
    const lst: [62]u8 = @splat('x');
    const addr = "[febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff%4294967295]:65535";
    // Both assignable servers DOWN: fail-open to them, never to the excluded one.
    try std.testing.expect(std.mem.find(u8, out, "zl4_listener_fail_open{listener=\"" ++ lst ++ "\"} 1\n") != null);
    try std.testing.expect(std.mem.find(u8, out, "zl4_backend_eligible{listener=\"" ++ lst ++ "\",server=\"1\",addr=\"" ++ addr ++ "\"} 1\n") != null);
    try std.testing.expect(std.mem.find(u8, out, "zl4_backend_eligible{listener=\"" ++ lst ++ "\",server=\"2\",addr=\"" ++ addr ++ "\"} 0\n") != null);
    try std.testing.expect(std.mem.find(u8, out, "zl4_backend_up{listener=\"" ++ lst ++ "\",server=\"2\",addr=\"" ++ addr ++ "\"} 1\n") != null);
    // A health change in progress during every look: health is rendered,
    // eligibility and fail-open are left out with a comment.
    groups[0].health_changing.store(1, .monotonic);
    const len2 = renderHealth(&reg, &buf, std.math.maxInt(u64)) orelse return error.OverBudget;
    const out2 = buf[0..len2];
    try std.testing.expect(std.mem.find(u8, out2, "zl4_backend_eligible{") == null);
    try std.testing.expect(std.mem.find(u8, out2, "zl4_listener_fail_open{") == null);
    try std.testing.expect(std.mem.find(u8, out2, "are left out: its health or policy moved during every look\n") != null);
    try std.testing.expect(std.mem.find(u8, out2, "zl4_backend_up{") != null);
}
