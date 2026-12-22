//! upstream.zig — backend bookkeeping and selection.
//!
//! `Group` is shared across workers and holds only atomics. `Selector` is
//! per-worker private state (candidates, smooth-WRR credits, affinity table)
//! looked at again lazily whenever the group's version counter or the policy
//! generation moves, and rebuilt only when its effective input changed, so
//! the data path never takes a lock. What workers share is atomics only:
//! flows write the per-backend counters (`ServerState`); a failed connect
//! that ejects a backend also writes `up`, the listener's `version` and its
//! fail-open atomics (`setUp`, `noteFailOpen`); and a look at a new
//! generation takes a policy loan (the reader counts). ADR-0002 and the
//! README's "Shared-nothing workers" list each one and its writers (#179).

const std = @import("std");
const sys = @import("sys.zig");
const cfg = @import("config.zig");
const pool = @import("pool.zig");
const build_options = @import("build_options");

/// Test adapter only (#180), never in a release build: `-Dpolicy-hold-test`
/// (named by `-V`). While the file `policy_hold_path` exists, a selector that
/// copies the policy keeps its borrow of that generation instead of ending it,
/// and ends it at its next turn once the file is gone: a real borrower held
/// for as long as a Process / Wire test needs, which a copy otherwise is not.
pub const POLICY_HOLD_TEST: bool = if (@hasDecl(build_options, "policy_hold_test")) build_options.policy_hold_test else false;
/// `<policy_socket>.hold`, set by main in the adapter build; empty: no hold.
pub var policy_hold_path: [116:0]u8 = @splat(0);

fn holdRequested() bool {
    if (policy_hold_path[0] == 0) return false;
    return std.os.linux.errno(std.os.linux.faccessat(std.os.linux.AT.FDCWD, &policy_hold_path, 0, 0)) == .SUCCESS;
}

pub const NO_SERVER: u16 = 0xFFFF;

/// Padded to a cache line: `active` is written from every worker.
pub const ServerState = struct {
    active: std.atomic.Value(u32) = .init(0),
    consec_fail: std.atomic.Value(u32) = .init(0),
    conns: std.atomic.Value(u64) = .init(0),
    fails: std.atomic.Value(u64) = .init(0),
    up: std.atomic.Value(u8) = .init(1),
    /// Owned by the health-check thread.
    rise_n: u8 = 0,
    fall_n: u8 = 0,
    _pad: [37]u8 = @splat(0),

    comptime {
        std.debug.assert(@sizeOf(ServerState) == 64);
    }
};

/// Why a health check was not issued: this host could not send it, so it is
/// evidence about neither the backend nor its absence (#169). The set is
/// fixed, so a metric labelled with it has bounded cardinality.
pub const Unissued = enum(u8) {
    none,
    /// No descriptor for the probe's socket (EMFILE, ENFILE).
    descriptor,
    /// No automatic source port towards the target (EADDRNOTAVAIL, EAGAIN).
    source_port,
    /// No socket memory or buffer for the probe (ENOBUFS, ENOMEM).
    send_resource,
    /// Any other refusal by this host before the probe left it; also an
    /// issued probe whose answer this host could not read or date (#170).
    local_other,
    /// Refused by this host's policy (EPERM, EACCES from socket or connect:
    /// a seccomp filter, an LSM, a cgroup's connect hook, a netfilter rule,
    /// a `prohibit` route), never the backend's answer (#169).
    denied,

    pub const reasons = [_]Unissued{ .descriptor, .source_port, .send_resource, .local_other, .denied };

    pub fn text(self: Unissued) []const u8 {
        return switch (self) {
            .none => "issued",
            .descriptor => "no descriptor",
            .source_port => "no source port",
            .send_resource => "no send resources",
            .local_other => "a local error",
            .denied => "denied by local policy",
        };
    }
};

/// The last real health result of a backend: a probe that left this host and
/// was answered (`pass`) or was refused or unanswered in time (`fail`).
pub const Result = enum(u8) { none, pass, fail };

/// What the health checker last learnt about one backend, and when. Written
/// by the health thread only; read by the stats thread.
pub const Evidence = struct {
    result: std.atomic.Value(u8) = .init(@backingInt(Result.none)),
    /// `sys.nowMs()` of the last real result. Only a real result moves it.
    result_ms: std.atomic.Value(u64) = .init(0),
    /// Why the latest attempt was not issued, `.none` if it was.
    unavailable: std.atomic.Value(u8) = .init(@backingInt(Unissued.none)),
    /// Set by the health thread when the result outlives the freshness bound
    /// and it has said so in the log; cleared by the next real result.
    stale_logged: bool = false,
    passes: std.atomic.Value(u64) = .init(0),
    fails: std.atomic.Value(u64) = .init(0),
    unissued: [Unissued.reasons.len]std.atomic.Value(u64) = @splat(.init(0)),
    /// Turns that began more than one interval after they fell due: a round
    /// this backend missed while it waited for a slot or a resource (#170).
    late_turns: std.atomic.Value(u64) = .init(0),

    pub fn lastResult(self: *const Evidence) Result {
        return @fromBackingInt(@intCast(self.result.load(.acquire)));
    }

    pub fn unavailableReason(self: *const Evidence) Unissued {
        return @fromBackingInt(@intCast(self.unavailable.load(.monotonic)));
    }

    pub fn unknowns(self: *const Evidence) u64 {
        var n: u64 = 0;
        // Saturating: five reasons at a quarter of the range each sum past it.
        for (&self.unissued) |*c| n +|= c.load(.monotonic);
        return n;
    }
};

/// How old a real result may grow before it is reported stale: one missed
/// round. A check is due every `interval_ms` and settles within `timeout_ms`,
/// so results normally arrive at most `interval + timeout` apart.
pub fn freshnessBoundMs(h: cfg.Health) u64 {
    return 2 * @as(u64, h.interval_ms) + h.timeout_ms;
}

/// The run's routing policy for new assignments (#179): every server's
/// weight, 0 for one that takes no new assignments, indexed by `gid`, for the
/// whole plan at once. Two slots allocated at the start and never again: the
/// active one, which readers copy, and an inactive one, where the single
/// writer (the main thread) stages the next policy in full. Publication is
/// one store of `active`: every listener moves to the new generation at the
/// same instant. A reader never waits for the writer: the active slot is
/// always complete. The writer reuses a slot only once no reader counted in
/// it remains, and otherwise reports it busy instead of waiting or
/// overwriting what a reader may still be copying.
///
/// So at most two generations exist (#180): the active one and the one it
/// replaced, retiring until its last borrower (a worker counted in its slot)
/// releases it. Borrowers are copies in progress only: a flow holds its
/// server, never a generation, so long-lived flows neither pin a slot nor
/// stop a rollback. An update that needs a slot still borrowed is refused,
/// never queued, and counted as `busy`.
pub const Policy = struct {
    slots: [2][]u16,
    /// `generation << 1 | active slot`.
    active: std.atomic.Value(u64),
    readers: [2]std.atomic.Value(u32) = .{ .init(0), .init(0) },
    /// Update outcomes other than `applied`, written by the one writer,
    /// read by /metrics. `applied` is not counted: it is the generation's
    /// own (every applied update is exactly one publication), so no reader
    /// can see a publication without it.
    outcomes: [3]std.atomic.Value(u64) = @splat(.init(0)),

    pub const Read = struct { slot: u1, generation: u64, weights: []const u16 };
    pub const Outcome = enum(u2) { applied, unchanged, rejected, busy };
    pub const Borrowers = struct { active: u32, retiring: u32 };

    /// What /metrics says: bounded, two generations at most.
    pub const Stats = struct {
        generation: u64,
        /// Workers counted in the active slot and in the replaced
        /// generation's, read between two equal loads of `active`, so
        /// attributed to `generation` and the one before it. Null when a
        /// publication happened during every one of a few tries: not
        /// attributed rather than attributed to the wrong generation.
        borrowers: ?Borrowers,
        applied: u64,
        unchanged: u64,
        rejected: u64,
        busy: u64,
    };

    /// `servers` is the plan's flat server table (`Config.servers`).
    pub fn init(gpa: std.mem.Allocator, servers: []const cfg.Server) std.mem.Allocator.Error!Policy {
        const mem = try gpa.alloc(u16, 2 * servers.len);
        const p = Policy{ .slots = .{ mem[0..servers.len], mem[servers.len..] }, .active = .init(1 << 1) };
        for (servers, p.slots[0]) |sv, *w| w.* = if (sv.assign) sv.weight else 0;
        @memcpy(p.slots[1], p.slots[0]);
        return p;
    }

    pub fn generation(self: *const Policy) u64 {
        return self.active.load(.seq_cst) >> 1;
    }

    pub fn note(self: *Policy, o: Outcome) void {
        if (o == .applied) return;
        _ = self.outcomes[@backingInt(o) - 1].fetchAdd(1, .monotonic);
    }

    pub fn stats(self: *const Policy) Stats {
        var a = self.active.load(.seq_cst);
        var borrowers: ?Borrowers = null;
        for (0..8) |_| {
            const i: u1 = @intCast(a & 1);
            const b = Borrowers{ .active = self.readers[i].load(.seq_cst), .retiring = self.readers[i ^ 1].load(.seq_cst) };
            const again = self.active.load(.seq_cst);
            if (again == a) {
                borrowers = b;
                break;
            }
            a = again;
        }
        return .{
            .generation = a >> 1,
            .borrowers = borrowers,
            .applied = (a >> 1) - 1,
            .unchanged = self.outcomes[0].load(.monotonic),
            .rejected = self.outcomes[1].load(.monotonic),
            .busy = self.outcomes[2].load(.monotonic),
        };
    }

    /// Counts the caller as a reader of the active slot. Retries only if a
    /// publication happened between its two loads; never waits for one.
    /// Unbounded only while publications keep racing it; the bounded form is
    /// `tryAcquire`.
    pub fn acquire(self: *Policy) Read {
        while (true) {
            if (self.tryAcquire()) |r| return r;
        }
    }

    /// One attempt of `acquire`: null, with the count it took given back,
    /// if a publication happened between its two loads.
    pub fn tryAcquire(self: *Policy) ?Read {
        const a = self.active.load(.seq_cst);
        const i: u1 = @intCast(a & 1);
        _ = self.readers[i].fetchAdd(1, .seq_cst);
        if (self.active.load(.seq_cst) == a) return .{ .slot = i, .generation = a >> 1, .weights = self.slots[i] };
        _ = self.readers[i].fetchSub(1, .seq_cst);
        return null;
    }

    pub fn release(self: *Policy, r: Read) void {
        _ = self.readers[r.slot].fetchSub(1, .seq_cst);
    }

    /// The writer's view of what is published. Only the writer may call it:
    /// the active slot changes only through `publish`.
    pub fn current(self: *const Policy) []const u16 {
        return self.slots[@intCast(self.active.load(.seq_cst) & 1)];
    }

    /// Stages `servers` (same table, same order as at `init`) in the inactive
    /// slot and publishes it as the next generation. One writer only.
    /// `error.SlotBusy`: a reader is still counted in the inactive slot;
    /// nothing was written.
    pub fn publish(self: *Policy, servers: []const cfg.Server) error{SlotBusy}!u64 {
        return switch (self.tryPublish(servers)) {
            .published => |gen| gen,
            .busy => error.SlotBusy,
        };
    }

    /// `publish`, saying on refusal how many borrowers it saw in the slot it
    /// needed (always above 0): the count the refusal was made on.
    pub const Publication = union(enum) { published: u64, busy: u32 };

    pub fn tryPublish(self: *Policy, servers: []const cfg.Server) Publication {
        const a = self.active.load(.seq_cst);
        const j: u1 = @intCast((a & 1) ^ 1);
        const n = self.readers[j].load(.seq_cst);
        if (n != 0) return .{ .busy = n };
        std.debug.assert(servers.len == self.slots[j].len);
        for (servers, self.slots[j]) |sv, *w| w.* = if (sv.assign) sv.weight else 0;
        const gen = (a >> 1) + 1;
        self.active.store(gen << 1 | j, .seq_cst);
        return .{ .published = gen };
    }
};

pub const Group = struct {
    servers: []const cfg.Server,
    state: []ServerState,
    balance: cfg.Balance,
    /// Bumped whenever the healthy set changes; workers watch it.
    version: std.atomic.Value(u32) = .init(1),
    /// The run's routing policy for new assignments (#179), shared by every
    /// group; null: the configured weights, fixed (unit fixtures).
    policy: ?*Policy = null,
    /// `gid` of this group's first server: its slice of the policy.
    first_gid: u16 = 0,
    /// Passive-failure threshold before ejecting a backend (0 = never).
    passive_fail: u32 = 0,
    /// One per server when health checks are on, else empty.
    evidence: []Evidence = &.{},
    /// `freshnessBoundMs` of the listener's health settings.
    fresh_bound_ms: u64 = 0,
    /// `proto/address` of the listener, for the log and metrics.
    label_buf: [72]u8 = @splat(0),
    label_len: u8 = 0,
    /// The fail-open state last logged (`noteFailOpen`): every server the
    /// published policy assigns was DOWN in one coherent `View`. A server it
    /// excludes, UP or not, does not count. /metrics takes its own view.
    fail_open: std.atomic.Value(u8) = .init(0),
    /// Health transitions in progress (`setUp`): a `View` is taken only
    /// while none is and none completed meanwhile.
    health_changing: std.atomic.Value(u32) = .init(0),
    /// `noteFailOpen`: one thread at a time looks and logs; another that
    /// changed an input marks it dirty instead of waiting.
    fail_open_busy: std.atomic.Value(u8) = .init(0),
    fail_open_dirty: std.atomic.Value(u8) = .init(0),
    /// The health checker's schedule for this listener (#170), written by
    /// its thread for /metrics: checks in flight, backends due and not yet
    /// started, the oldest such wait, and the longest wait a turn has had.
    health_in_flight: std.atomic.Value(u32) = .init(0),
    health_waiting: std.atomic.Value(u32) = .init(0),
    health_oldest_wait_ms: std.atomic.Value(u64) = .init(0),
    health_turn_wait_max_ms: std.atomic.Value(u64) = .init(0),

    pub fn setLabel(self: *Group, listener: *const cfg.Listener) void {
        var buf: [64]u8 = undefined;
        const s = std.mem.print(&self.label_buf, "{s}/{s}", .{ @tagName(listener.proto), listener.label(&buf) }) catch unreachable;
        self.label_len = @intCast(s.len);
    }

    pub fn label(self: *const Group) []const u8 {
        return self.label_buf[0..self.label_len];
    }

    pub fn isUp(self: *const Group, i: u16) bool {
        return self.state[i].up.load(.monotonic) != 0;
    }

    pub fn setUp(self: *Group, i: u16, up: bool) void {
        if ((self.state[i].up.load(.seq_cst) != 0) == up) return;
        // Bracketed for `view`: a reader that overlaps this change, or sees
        // it half done, looks again instead of combining old and new.
        _ = self.health_changing.fetchAdd(1, .seq_cst);
        const prev = self.state[i].up.swap(@intFromBool(up), .seq_cst);
        if ((prev != 0) != up) _ = self.version.fetchAdd(1, .seq_cst);
        _ = self.health_changing.fetchSub(1, .seq_cst);
        if ((prev != 0) != up) {
            var buf: [64]u8 = undefined;
            if (up) {
                sys.info("backend {s} is UP", .{self.servers[i].addr.str(&buf)});
                self.state[i].consec_fail.store(0, .monotonic);
            } else {
                sys.warn("backend {s} is DOWN", .{self.servers[i].addr.str(&buf)});
            }
            self.noteFailOpen();
        }
    }

    /// One coherent reading of what decides new assignments on this listener:
    /// the assignable set from one loan of one policy generation, and every
    /// server's health read while no health transition was in progress or
    /// completed. Not a record of past assignments: a worker applies a
    /// generation when it next assigns.
    pub const View = struct {
        pub const Set = std.bit_set.Static(cfg.MAX_SERVERS);
        generation: u64,
        assignable: Set = .empty,
        up: Set = .empty,
        n_assignable: usize = 0,
        /// Every assignable server is DOWN: new work falls back to all of
        /// them, at their weights.
        open: bool = false,

        /// Takes new assignments in this view: assignable and UP, or
        /// assignable while the listener fails open.
        pub fn eligible(self: *const View, i: usize) bool {
            return self.assignable.isSet(i) and (self.up.isSet(i) or self.open);
        }
    };

    /// Looks at most `view_tries` times; null if, in every look, health moved
    /// or a publication raced the policy loan. A look takes at most one loan
    /// (one `tryAcquire`, never retried within the look), covering the copy
    /// of this listener's weights only and released before the next look.
    pub fn view(self: *const Group) ?View {
        for (0..view_tries) |_| {
            if (self.health_changing.load(.seq_cst) != 0) continue;
            const v = self.version.load(.seq_cst);
            var out = View{ .generation = 1 };
            if (self.policy) |p| {
                const r = p.tryAcquire() orelse continue;
                out.generation = r.generation;
                for (r.weights[self.first_gid..][0..self.servers.len], 0..) |w, i| {
                    if (w != 0) out.assignable.set(i);
                }
                p.release(r);
            } else for (self.servers, 0..) |sv, i| {
                if (sv.assign and sv.weight != 0) out.assignable.set(i);
            }
            var any_up = false;
            for (self.state, 0..) |*st, i| {
                if (st.up.load(.seq_cst) != 0) out.up.set(i);
            }
            if (self.health_changing.load(.seq_cst) != 0 or self.version.load(.seq_cst) != v) continue;
            for (0..self.servers.len) |i| {
                if (!out.assignable.isSet(i)) continue;
                out.n_assignable += 1;
                any_up = any_up or out.up.isSet(i);
            }
            out.open = out.n_assignable != 0 and !any_up;
            return out;
        }
        return null;
    }

    const view_tries = 4;
    const fail_open_turns = 8;

    /// Says when selection starts and stops failing open (`Selector.refresh`
    /// picks from every assignable server while none of them is up). Called
    /// after either input changed: a health transition or a publication.
    /// Bounded and never waits: one caller at a time looks (a coherent
    /// `View`) and logs a transition only from one; a caller that finds
    /// another looking marks the inputs dirty and returns, and the one
    /// looking looks again, at most `fail_open_turns` times. Inputs still
    /// moving after that stay dirty: the next caller, or else the main
    /// thread's `recheckFailOpen`, looks again. The log says what a look saw,
    /// not every state between looks: a change undone before any look is
    /// not logged. Neither selection nor /metrics reads `fail_open`; it is
    /// what the log last said.
    pub fn noteFailOpen(self: *Group) void {
        self.fail_open_dirty.store(1, .seq_cst);
        for (0..2) |_| {
            if (self.fail_open_busy.cmpxchgStrong(0, 1, .acquire, .monotonic) != null) return;
            var turns: usize = 0;
            while (turns < fail_open_turns and self.fail_open_dirty.swap(0, .seq_cst) != 0) : (turns += 1) {
                const v = self.view() orelse {
                    self.fail_open_dirty.store(1, .seq_cst);
                    continue;
                };
                const prev = self.fail_open.swap(@intFromBool(v.open), .acq_rel) != 0;
                if (prev == v.open) continue;
                if (v.open)
                    sys.warn("listener {s}: every assignable backend is DOWN under generation {d}, failing open to the {d} assignable", .{ self.label(), v.generation, v.n_assignable })
                else
                    sys.info("listener {s}: an assignable backend is UP under generation {d}, fail-open ended", .{ self.label(), v.generation });
            }
            self.fail_open_busy.store(0, .release);
            if (self.fail_open_dirty.load(.seq_cst) == 0) return;
        }
    }

    /// Looks again if a change was left dirty (`noteFailOpen` ran out of
    /// turns or looks while inputs moved), so the last change is logged once
    /// inputs hold still for a look even if no later input arrives. The main
    /// thread calls it for every listener each time it wakes, about every 200 ms
    /// while serving. One load when nothing is dirty; bounded as
    /// `noteFailOpen` is.
    pub fn recheckFailOpen(self: *Group) void {
        if (self.fail_open_dirty.load(.seq_cst) != 0) self.noteFailOpen();
    }

    /// Copies the policy for new assignments into `weights`: a server's
    /// weight, or 0 when it takes no new assignments. Returns its generation.
    /// Never waits for a writer (`Policy.acquire`).
    pub fn copyPolicy(self: *const Group, weights: []u16) u64 {
        const p = self.policy orelse {
            for (self.servers, weights) |sv, *w| w.* = if (sv.assign) sv.weight else 0;
            return 1;
        };
        const r = p.acquire();
        defer p.release(r);
        @memcpy(weights, r.weights[self.first_gid..][0..weights.len]);
        return r.generation;
    }

    pub fn acquire(self: *Group, i: u16) void {
        _ = self.state[i].active.fetchAdd(1, .monotonic);
        _ = self.state[i].conns.fetchAdd(1, .monotonic);
    }

    pub fn release(self: *Group, i: u16) void {
        _ = self.state[i].active.fetchSub(1, .monotonic);
    }

    pub fn reportSuccess(self: *Group, i: u16) void {
        if (self.state[i].consec_fail.load(.monotonic) != 0)
            self.state[i].consec_fail.store(0, .monotonic);
    }

    /// Passive health: a run of connect failures ejects the backend until the
    /// active checker (or the next successful connect) brings it back.
    pub fn reportFailure(self: *Group, i: u16) void {
        _ = self.state[i].fails.fetchAdd(1, .monotonic);
        const n = self.state[i].consec_fail.fetchAdd(1, .monotonic) + 1;
        if (self.passive_fail != 0 and n >= self.passive_fail and self.isUp(i))
            self.setUp(i, false);
    }
};

/// Size of the source-affinity table. Fixed, so that a backend going away
/// only remaps that backend's slots (consistent hashing) rather than all.
const TABLE_SIZE: u32 = 2048;

pub const Selector = struct {
    group: *Group = undefined,
    version: u32 = 0,
    /// The policy generation `weights` was copied from; 0 before the first.
    policy_gen: u64 = 0,

    /// The candidates for a new assignment, in server order: assignable and
    /// UP, or every assignable server while none is UP (`fail_open`).
    healthy: []u16 = &.{},
    n_healthy: u16 = 0,
    /// The weight each candidate had when the state was built, parallel to
    /// `healthy`: with it and `fail_open`, the effective input of the state.
    cand_w: []u16 = &.{},
    fail_open: bool = false,
    /// Scratch for the candidates `refresh` is comparing.
    next: []u16 = &.{},
    built: bool = false,
    /// The policy for new assignments this worker last copied (#179):
    /// each server's weight, 0 for one that takes no new assignments.
    /// Kept whole: a weight the candidates do not use yet (a DOWN server's)
    /// is the one used once that server is a candidate.
    weights: []u16 = &.{},
    /// Smooth weighted round-robin credits, indexed like `group.servers`.
    credits: []i32 = &.{},
    /// When this worker may ask for a source port towards each server again,
    /// on its millisecond clock; 0 for one the last TCP connect found a port
    /// for (port_search.zig). Indexed like `group.servers`. Not health: it
    /// says nothing about the server, and `pick` does not look at it.
    port_ask_at: []u64 = &.{},
    total_weight: u32 = 0,
    uniform: bool = true,

    table: []u16 = &.{},
    mem: []align(sys.page_size) u8 = &.{},
    /// The borrow the test adapter keeps (`POLICY_HOLD_TEST`); `void`, no
    /// storage, in any other build.
    held: if (POLICY_HOLD_TEST) ?Policy.Read else void = if (POLICY_HOLD_TEST) null else {},

    pub fn init(self: *Selector, group: *Group) !void {
        const n = group.servers.len;
        const table_len: usize = if (group.balance == .hash) TABLE_SIZE else 0;
        const bytes = 4 * (std.mem.alignForward(usize, n * @sizeOf(u16), 8)) + std.mem.alignForward(usize, n * @sizeOf(i32), 8) + table_len * @sizeOf(u16) + n * @sizeOf(u64) + 64;
        self.mem = try sys.mapAnon(bytes);

        var p: usize = 0;
        var u16s: [4][*]u16 = undefined;
        for (&u16s) |*u| {
            u.* = @ptrCast(@alignCast(self.mem.ptr + p));
            p += std.mem.alignForward(usize, n * @sizeOf(u16), 8);
        }
        const credits_ptr: [*]i32 = @ptrCast(@alignCast(self.mem.ptr + p));
        p += std.mem.alignForward(usize, n * @sizeOf(i32), 8);

        self.group = group;
        self.healthy = u16s[0][0..n];
        self.weights = u16s[1][0..n];
        self.cand_w = u16s[2][0..n];
        self.next = u16s[3][0..n];
        self.credits = credits_ptr[0..n];
        // Mapped zeroed: no server starts without ports.
        self.port_ask_at = @as([*]u64, @ptrCast(@alignCast(self.mem.ptr + p)))[0..n];
        p += n * @sizeOf(u64);
        if (table_len > 0) {
            const table_ptr: [*]u16 = @ptrCast(@alignCast(self.mem.ptr + p));
            self.table = table_ptr[0..table_len];
        }
        self.version = 0;
        self.refresh();
    }

    pub fn deinit(self: *Selector) void {
        if (comptime POLICY_HOLD_TEST) {
            if (self.held) |h| self.group.policy.?.release(h);
        }
        if (self.mem.len > 0) sys.unmap(self.mem);
        self.* = .{};
    }

    fn refresh(self: *Selector) void {
        if (comptime POLICY_HOLD_TEST) {
            if (self.held) |h| {
                if (!holdRequested()) {
                    self.group.policy.?.release(h);
                    self.held = null;
                }
            }
        }
        const v = self.group.version.load(.acquire);
        const g = if (self.group.policy) |p| p.generation() else 1;
        if (v == self.version and g == self.policy_gen) return;
        if (g != self.policy_gen) {
            // The whole policy, weights of servers that are not candidates
            // now included (#179).
            if (self.group.policy) |pol| {
                const r = pol.acquire();
                @memcpy(self.weights, r.weights[self.group.first_gid..][0..self.weights.len]);
                self.policy_gen = r.generation;
                if (comptime POLICY_HOLD_TEST) {
                    if (self.held == null and holdRequested()) self.held = r else pol.release(r);
                } else pol.release(r);
            } else {
                self.policy_gen = self.group.copyPolicy(self.weights);
            }
        }
        self.version = v;

        // Eligibility for a new assignment is the policy's (weight above 0)
        // and health's (UP) together; neither writes the other (#179).
        var n: u16 = 0;
        for (self.weights, 0..) |wt, i| {
            if (wt == 0 or !self.group.isUp(@intCast(i))) continue;
            self.next[n] = @intCast(i);
            n += 1;
        }
        // Every assignable backend down: fail open rather than blackhole,
        // and let the connect attempt itself decide. Mirrors haproxy/nginx
        // behaviour. A backend the policy excludes stays excluded.
        const open = n == 0;
        if (open) {
            for (self.weights, 0..) |wt, i| {
                if (wt == 0) continue;
                self.next[n] = @intCast(i);
                n += 1;
            }
        }
        // The state (credits, table, sequence) depends only on the
        // candidates, their weights and the fail-open mode. A health
        // transition or a publication that leaves all three as they were
        // (an excluded or DOWN server's health or weight, another listener's
        // policy) keeps it; a real change rebuilds it from the start, as a
        // new listener would (#179).
        if (self.built and open == self.fail_open and self.sameCandidates(n)) return;
        self.built = true;
        self.fail_open = open;
        self.n_healthy = n;
        self.total_weight = 0;
        self.uniform = true;
        @memset(self.credits, 0);
        for (self.next[0..n], 0..) |si, k| {
            const wt = self.weights[si];
            self.healthy[k] = si;
            self.cand_w[k] = wt;
            self.total_weight += wt;
            if (wt != 1) self.uniform = false;
        }
        if (self.table.len > 0) self.buildTable();
    }

    fn sameCandidates(self: *const Selector, n: u16) bool {
        if (n != self.n_healthy) return false;
        for (self.next[0..n], self.healthy[0..n], self.cand_w[0..n]) |si, was, wt| {
            if (si != was or self.weights[si] != wt) return false;
        }
        return true;
    }

    /// Weighted rendezvous ("highest random weight") hashing. With uniform
    /// weights it degenerates to picking the largest hash, which needs no
    /// floating point at all.
    fn buildTable(self: *Selector) void {
        if (self.n_healthy == 0) return;
        for (self.table, 0..) |*slot, i| {
            var best_idx: u16 = self.healthy[0];
            var best: f64 = -std.math.inf(f64);
            var best_u: u64 = 0;
            for (self.healthy[0..self.n_healthy]) |si| {
                const h = mix(@as(u64, i) *% 0x9E3779B97F4A7C15 ^
                    (@as(u64, self.group.servers[si].gid) +% 0xD1B54A32D192ED03));
                if (self.uniform) {
                    if (h > best_u) {
                        best_u = h;
                        best_idx = si;
                    }
                } else {
                    const u = @as(f64, @floatFromInt(h >> 11)) * 0x1.0p-53;
                    const denom = -@log(@max(u, 1e-300));
                    const score = @as(f64, @floatFromInt(self.weights[si])) / denom;
                    if (score > best) {
                        best = score;
                        best_idx = si;
                    }
                }
            }
            slot.* = best_idx;
        }
    }

    inline fn load(self: *Selector, si: u16) u64 {
        const a = self.group.state[si].active.load(.monotonic);
        return (@as(u64, a) << 16) / @max(1, self.weights[si]);
    }

    /// Choose a backend. `key` drives source affinity, `avoid` skips a backend
    /// that just failed (pass `NO_SERVER` for none).
    pub fn pick(self: *Selector, rng: *pool.Rng, key: u64, avoid: u16) ?u16 {
        self.refresh();
        const n = self.n_healthy;
        if (n == 0) return null;
        if (n == 1) {
            const only = self.healthy[0];
            return if (only == avoid) null else only;
        }

        const chosen = switch (self.group.balance) {
            .round_robin => self.pickSmoothWrr(),
            .least_conn => self.pickLeastConn(),
            .p2c => self.pickP2c(rng),
            .random => self.pickRandom(rng),
            .hash => self.table[@intCast(key % self.table.len)],
        };

        if (chosen != avoid) return chosen;
        // Deterministic fallback so a retry never re-picks the dead backend.
        var i: u16 = 0;
        while (i < n) : (i += 1) {
            if (self.healthy[i] != avoid) return self.healthy[i];
        }
        return null;
    }

    fn pickSmoothWrr(self: *Selector) u16 {
        var best: u16 = self.healthy[0];
        var best_credit: i32 = std.math.minInt(i32);
        for (self.healthy[0..self.n_healthy]) |si| {
            self.credits[si] += @intCast(self.weights[si]);
            if (self.credits[si] > best_credit) {
                best_credit = self.credits[si];
                best = si;
            }
        }
        self.credits[best] -= @intCast(self.total_weight);
        return best;
    }

    fn pickLeastConn(self: *Selector) u16 {
        var best: u16 = self.healthy[0];
        var best_load = self.load(best);
        for (self.healthy[1..self.n_healthy]) |si| {
            const l = self.load(si);
            if (l < best_load) {
                best_load = l;
                best = si;
            }
        }
        return best;
    }

    /// Power of two choices: O(1), and avoids the stampede where every worker
    /// simultaneously agrees on the same "least loaded" backend.
    fn pickP2c(self: *Selector, rng: *pool.Rng) u16 {
        const n = self.n_healthy;
        const a = self.healthy[rng.below(n)];
        var b = self.healthy[rng.below(n)];
        if (a == b) b = self.healthy[(rng.below(n -| 1) + 1) % n];
        return if (self.load(a) <= self.load(b)) a else b;
    }

    fn pickRandom(self: *Selector, rng: *pool.Rng) u16 {
        if (self.uniform) return self.healthy[rng.below(self.n_healthy)];
        var r = rng.below(self.total_weight);
        for (self.healthy[0..self.n_healthy]) |si| {
            const w = self.weights[si];
            if (r < w) return si;
            r -= w;
        }
        return self.healthy[self.n_healthy - 1];
    }
};

inline fn mix(x0: u64) u64 {
    var x = x0;
    x ^= x >> 30;
    x *%= 0xBF58476D1CE4E5B9;
    x ^= x >> 27;
    x *%= 0x94D049BB133111EB;
    return x ^ (x >> 31);
}

// ---------------------------------------------------------------------------
// tests
// ---------------------------------------------------------------------------

fn testGroup(n: usize, balance: cfg.Balance, buf_s: []cfg.Server, buf_st: []ServerState) Group {
    for (0..n) |i| {
        buf_s[i] = .{ .addr = .{ .family = 2, .port = @intCast(1000 + i) }, .gid = @intCast(i) };
        buf_st[i] = .{};
    }
    return .{
        .servers = buf_s[0..n],
        .state = buf_st[0..n],
        .balance = balance,
    };
}

test "round robin honours weights" {
    var s: [3]cfg.Server = undefined;
    var st: [3]ServerState = undefined;
    var g = testGroup(3, .round_robin, &s, &st);
    s[0].weight = 3;
    s[1].weight = 1;
    s[2].weight = 1;

    var sel: Selector = .{};
    try sel.init(&g);
    defer sel.deinit();
    var rng = pool.Rng.init(1);

    var counts: [3]u32 = @splat(0);
    for (0..500) |_| counts[sel.pick(&rng, 0, NO_SERVER).?] += 1;
    try std.testing.expectEqual(@as(u32, 300), counts[0]);
    try std.testing.expectEqual(@as(u32, 100), counts[1]);
    try std.testing.expectEqual(@as(u32, 100), counts[2]);
}

test "hash balance is stable and consistent under removal" {
    var s: [4]cfg.Server = undefined;
    var st: [4]ServerState = undefined;
    var g = testGroup(4, .hash, &s, &st);

    var sel: Selector = .{};
    try sel.init(&g);
    defer sel.deinit();
    var rng = pool.Rng.init(7);

    var before: [256]u16 = undefined;
    for (0..256) |i| before[i] = sel.pick(&rng, i, NO_SERVER).?;
    // stable
    for (0..256) |i| try std.testing.expectEqual(before[i], sel.pick(&rng, i, NO_SERVER).?);

    g.setUp(2, false);
    var moved: u32 = 0;
    for (0..256) |i| {
        const now = sel.pick(&rng, i, NO_SERVER).?;
        try std.testing.expect(now != 2);
        if (now != before[i]) moved += 1;
    }
    // Only keys that hashed to the removed backend should move.
    try std.testing.expect(moved <= 100);
}

test "least_conn and p2c prefer idle backends" {
    var s: [4]cfg.Server = undefined;
    var st: [4]ServerState = undefined;
    var g = testGroup(4, .least_conn, &s, &st);
    st[0].active.store(50, .monotonic);
    st[1].active.store(50, .monotonic);
    st[2].active.store(50, .monotonic);
    st[3].active.store(0, .monotonic);

    var sel: Selector = .{};
    try sel.init(&g);
    defer sel.deinit();
    var rng = pool.Rng.init(3);
    try std.testing.expectEqual(@as(u16, 3), sel.pick(&rng, 0, NO_SERVER).?);

    g.balance = .p2c;
    var hits: u32 = 0;
    for (0..1000) |_| {
        if (sel.pick(&rng, 0, NO_SERVER).? == 3) hits += 1;
    }
    try std.testing.expect(hits > 400); // ~7/16 of draws include the idle one
}

fn picks(sel: *Selector, rng: *pool.Rng, n: usize, out: []u8) []const u8 {
    for (out[0..n]) |*c| c.* = 'A' + @as(u8, @intCast(sel.pick(rng, 0, NO_SERVER).?));
    return out[0..n];
}

test "an excluded server's health flips keep round robin where it was" {
    var s: [3]cfg.Server = undefined;
    var st: [3]ServerState = undefined;
    var g = testGroup(3, .round_robin, &s, &st);
    s[2].assign = false;
    var sel: Selector = .{};
    try sel.init(&g);
    defer sel.deinit();
    var rng = pool.Rng.init(1);
    var buf: [8]u8 = undefined;
    try std.testing.expectEqualStrings("ABA", picks(&sel, &rng, 3, &buf));
    var seen: [6]u8 = undefined;
    for (&seen, 0..) |*c, j| {
        g.setUp(2, j % 2 == 1);
        c.* = picks(&sel, &rng, 1, &buf)[0];
    }
    try std.testing.expectEqualStrings("BABABA", &seen);
    try std.testing.expectEqual(@as(u8, 0), g.fail_open.load(.monotonic));
}

test "a DOWN server's new weight keeps the others' cycle and is used once it is UP" {
    var s: [3]cfg.Server = undefined;
    var st: [3]ServerState = undefined;
    var g = testGroup(3, .round_robin, &s, &st);
    s[0].weight = 2;
    s[2].weight = 6;
    var pol = try Policy.init(std.testing.allocator, &s);
    defer std.testing.allocator.free(pol.slots[0].ptr[0 .. 2 * s.len]);
    g.policy = &pol;
    g.setUp(2, false);
    var sel: Selector = .{};
    try sel.init(&g);
    defer sel.deinit();
    var rng = pool.Rng.init(1);
    var buf: [18]u8 = undefined;
    try std.testing.expectEqualStrings("A", picks(&sel, &rng, 1, &buf));
    s[2].weight = 3;
    _ = try pol.publish(&s);
    try std.testing.expectEqualStrings("BA", picks(&sel, &rng, 2, &buf));
    // A true change (A:B 2:1 -> 4:2) restarts the cycle, as before.
    s[0].weight = 4;
    s[1].weight = 2;
    _ = try pol.publish(&s);
    try std.testing.expectEqualStrings("A", picks(&sel, &rng, 1, &buf));
    s[0].weight = 2;
    s[1].weight = 1;
    _ = try pol.publish(&s);
    g.setUp(2, true);
    var n: [3]u32 = @splat(0);
    for (picks(&sel, &rng, 18, &buf)) |c| n[c - 'A'] += 1;
    try std.testing.expectEqual([3]u32{ 6, 3, 9 }, n);
}

test "fail-open follows the published policy, not health alone" {
    var s: [2]cfg.Server = undefined;
    var st: [2]ServerState = undefined;
    var g = testGroup(2, .round_robin, &s, &st);
    var pol = try Policy.init(std.testing.allocator, &s);
    defer std.testing.allocator.free(pol.slots[0].ptr[0 .. 2 * s.len]);
    g.policy = &pol;
    g.setUp(1, false);
    try std.testing.expectEqual(@as(u8, 0), g.fail_open.load(.monotonic));
    try std.testing.expect(g.view().?.eligible(0) and !g.view().?.eligible(1));
    s[0].assign = false;
    _ = try pol.publish(&s);
    g.noteFailOpen();
    try std.testing.expectEqual(@as(u8, 1), g.fail_open.load(.monotonic));
    const v = g.view().?;
    try std.testing.expect(v.up.isSet(0) and !v.eligible(0) and v.eligible(1) and v.open and v.generation == 2);
    g.setUp(1, true);
    try std.testing.expectEqual(@as(u8, 0), g.fail_open.load(.monotonic));
    g.setUp(1, false);
    try std.testing.expectEqual(@as(u8, 1), g.fail_open.load(.monotonic));
    var sel: Selector = .{};
    try sel.init(&g);
    defer sel.deinit();
    var rng = pool.Rng.init(1);
    try std.testing.expectEqual(@as(u16, 1), sel.pick(&rng, 0, NO_SERVER).?);
    s[0].assign = true;
    _ = try pol.publish(&s);
    g.noteFailOpen();
    try std.testing.expectEqual(@as(u8, 0), g.fail_open.load(.monotonic));
    try std.testing.expectEqual(@as(u16, 0), sel.pick(&rng, 0, NO_SERVER).?);
}

test "a fail-open change left dirty while health kept moving is looked at again with no later input" {
    var s: [1]cfg.Server = undefined;
    var st: [1]ServerState = undefined;
    var g = testGroup(1, .round_robin, &s, &st);
    // Another transition is in progress during every look the change gets:
    // it is left dirty and not logged.
    g.health_changing.store(1, .seq_cst);
    g.setUp(0, false);
    try std.testing.expectEqual(@as(u8, 0), g.fail_open.load(.monotonic));
    g.health_changing.store(0, .seq_cst);
    // Nothing changes again; the periodic recheck alone settles it.
    g.recheckFailOpen();
    try std.testing.expectEqual(@as(u8, 1), g.fail_open.load(.monotonic));
    try std.testing.expectEqual(@as(u8, 0), g.fail_open_dirty.load(.monotonic));
    // Clean: a recheck looks at nothing and changes nothing.
    g.recheckFailOpen();
    try std.testing.expectEqual(@as(u8, 1), g.fail_open.load(.monotonic));
}

test "views stay one generation each and return while publications race them" {
    var s: [2]cfg.Server = undefined;
    var st: [2]ServerState = undefined;
    var g = testGroup(2, .round_robin, &s, &st);
    var pol = try Policy.init(std.testing.allocator, &s);
    defer std.testing.allocator.free(pol.slots[0].ptr[0 .. 2 * s.len]);
    g.policy = &pol;
    const Writer = struct {
        fn run(p: *Policy, stop: *std.atomic.Value(bool)) void {
            // Even generations assign only server 0, odd ones from 3 only server 1.
            var a: [2]cfg.Server = undefined;
            var b: [2]cfg.Server = undefined;
            for (0..2) |i| {
                a[i] = .{ .addr = .{ .family = 2, .port = @intCast(1000 + i) }, .gid = @intCast(i), .assign = i == 0 };
                b[i] = .{ .addr = .{ .family = 2, .port = @intCast(1000 + i) }, .gid = @intCast(i), .assign = i == 1 };
            }
            while (!stop.load(.acquire)) {
                const next: []const cfg.Server = if (p.generation() % 2 == 1) &a else &b;
                _ = p.publish(next) catch {};
            }
        }
    };
    var stop: std.atomic.Value(bool) = .init(false);
    const t = try std.Thread.spawn(.{}, Writer.run, .{ &pol, &stop });
    // Stopped and joined on every path, a failed expectation included,
    // before the slots it publishes into are freed.
    defer {
        stop.store(true, .release);
        t.join();
    }
    // At least 20000 looks, and on until one view came from a publication
    // (a generation past the first), within a deadline: a run whose views
    // all predate the writer's first publication proves nothing.
    var seen: usize = 0;
    var published: usize = 0;
    var looks: usize = 0;
    const deadline = sys.nowMs() + 10_000;
    while ((looks < 20000 or published == 0) and sys.nowMs() < deadline) : (looks += 1) {
        const v = g.view() orelse continue;
        seen += 1;
        if (v.generation > 1) published += 1;
        const want: [2]bool = if (v.generation == 1) .{ true, true } else if (v.generation % 2 == 0) .{ true, false } else .{ false, true };
        try std.testing.expectEqual(want[0], v.assignable.isSet(0));
        try std.testing.expectEqual(want[1], v.assignable.isSet(1));
    }
    try std.testing.expect(pol.generation() > 1);
    try std.testing.expect(seen > 0);
    try std.testing.expect(published > 0);
}

test "pick avoids the failed backend on retry" {
    var s: [2]cfg.Server = undefined;
    var st: [2]ServerState = undefined;
    var g = testGroup(2, .p2c, &s, &st);
    var sel: Selector = .{};
    try sel.init(&g);
    defer sel.deinit();
    var rng = pool.Rng.init(11);
    for (0..100) |_| try std.testing.expectEqual(@as(u16, 1), sel.pick(&rng, 0, 0).?);
}
