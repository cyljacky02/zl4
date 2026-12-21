//! upstream.zig — backend bookkeeping and selection.
//!
//! `Group` is shared across workers and holds only atomics. `Selector` is
//! per-worker private state (healthy set, smooth-WRR credits, affinity table)
//! rebuilt lazily whenever the group's version counter moves, so the data path
//! never takes a lock and never touches another worker's cache lines except
//! for the two counters that genuinely must be global.

const std = @import("std");
const sys = @import("sys.zig");
const cfg = @import("config.zig");
const pool = @import("pool.zig");

pub const NO_SERVER: u16 = 0xFFFF;

/// Padded to a cache line: `active` is written from every worker.
pub const ServerState = struct {
    active: std.atomic.Value(u32) = .init(0),
    consec_fail: std.atomic.Value(u32) = .init(0),
    conns: std.atomic.Value(u64) = .init(0),
    fails: std.atomic.Value(u64) = .init(0),
    up: std.atomic.Value(u8) = .init(1),
    /// The routing policy for new assignments (#179): the server's weight and
    /// whether it takes new assignments at all. Written only by a policy
    /// publication (`Group.publishPolicy`), under the group's `policy_seq`;
    /// health never writes them, and they never move an existing flow.
    weight: std.atomic.Value(u16) = .init(1),
    assign: std.atomic.Value(u8) = .init(1),
    /// Owned by the health-check thread.
    rise_n: u8 = 0,
    fall_n: u8 = 0,
    _pad: [34]u8 = @splat(0),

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

    pub const reasons = [_]Unissued{ .descriptor, .source_port, .send_resource, .local_other };

    pub fn text(self: Unissued) []const u8 {
        return switch (self) {
            .none => "issued",
            .descriptor => "no descriptor",
            .source_port => "no source port",
            .send_resource => "no send resources",
            .local_other => "a local error",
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
        for (&self.unissued) |*c| n += c.load(.monotonic);
        return n;
    }
};

/// How old a real result may grow before it is reported stale: one missed
/// round. A check is due every `interval_ms` and settles within `timeout_ms`,
/// so results normally arrive at most `interval + timeout` apart.
pub fn freshnessBoundMs(h: cfg.Health) u64 {
    return 2 * @as(u64, h.interval_ms) + h.timeout_ms;
}

pub const Group = struct {
    servers: []const cfg.Server,
    state: []ServerState,
    balance: cfg.Balance,
    /// Bumped whenever the healthy set or the routing policy changes;
    /// workers watch it.
    version: std.atomic.Value(u32) = .init(1),
    /// Sequence lock over every server's `weight` and `assign` (#179): odd
    /// while a publication writes them, so a worker never copies a mix of
    /// two policies.
    policy_seq: std.atomic.Value(u32) = .init(0),
    /// The policy generation this group's servers carry: 1 at the start,
    /// raised by every applied update.
    policy_gen: std.atomic.Value(u64) = .init(1),
    /// Passive-failure threshold before ejecting a backend (0 = never).
    passive_fail: u32 = 0,
    /// One per server when health checks are on, else empty.
    evidence: []Evidence = &.{},
    /// `freshnessBoundMs` of the listener's health settings.
    fresh_bound_ms: u64 = 0,
    /// `proto/address` of the listener, for the log and metrics.
    label_buf: [72]u8 = @splat(0),
    label_len: u8 = 0,
    /// Every backend is DOWN and selection fails open to all of them.
    fail_open: std.atomic.Value(u8) = .init(0),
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
        const prev = self.state[i].up.swap(@intFromBool(up), .release);
        if ((prev != 0) != up) {
            _ = self.version.fetchAdd(1, .release);
            var buf: [64]u8 = undefined;
            if (up) {
                sys.info("backend {s} is UP", .{self.servers[i].addr.str(&buf)});
                self.state[i].consec_fail.store(0, .monotonic);
            } else {
                sys.warn("backend {s} is DOWN", .{self.servers[i].addr.str(&buf)});
            }
            self.noteFailOpen(i);
        }
    }

    /// Says when selection starts and stops failing open (`Selector.refresh`
    /// picks from every backend while none is up). Once per transition, from
    /// whichever thread made it.
    fn noteFailOpen(self: *Group, i: u16) void {
        var buf: [64]u8 = undefined;
        const open = !self.anyUp();
        if (open) {
            if (self.fail_open.swap(1, .acq_rel) == 0)
                sys.warn("listener {s}: every backend is DOWN, failing open to all {d}", .{ self.label(), self.servers.len });
        } else if (self.fail_open.swap(0, .acq_rel) == 1) {
            sys.info("listener {s}: backend {s} is UP, fail-open ended", .{ self.label(), self.servers[i].addr.str(&buf) });
        }
    }

    /// Sets each server's start policy from the configuration. Before any
    /// worker or thread reads the group.
    pub fn initPolicy(self: *Group) void {
        for (self.servers, self.state) |s, *st| {
            st.weight.store(s.weight, .monotonic);
            st.assign.store(@intFromBool(s.assign), .monotonic);
        }
    }

    /// Publishes a validated policy for new assignments (#179). `servers`
    /// is the candidate's server list for this listener, already checked to
    /// be the same servers in the same order (`policy.stage`). One writer
    /// only: the main thread. Existing flows keep their backend; health
    /// state is untouched.
    pub fn publishPolicy(self: *Group, servers: []const cfg.Server, generation: u64) void {
        std.debug.assert(servers.len == self.state.len);
        _ = self.policy_seq.fetchAdd(1, .seq_cst); // odd: writing
        for (servers, self.state) |s, *st| {
            st.weight.store(s.weight, .seq_cst);
            st.assign.store(@intFromBool(s.assign), .seq_cst);
        }
        _ = self.policy_seq.fetchAdd(1, .seq_cst); // even: published
        self.policy_gen.store(generation, .seq_cst);
        _ = self.version.fetchAdd(1, .seq_cst);
    }

    /// Copies the published policy into `weights`: a server's weight, or 0
    /// when it takes no new assignments. Never a mix of two publications.
    pub fn copyPolicy(self: *const Group, weights: []u16) void {
        while (true) {
            const s1 = self.policy_seq.load(.seq_cst);
            if (s1 & 1 != 0) {
                std.atomic.spinLoopHint();
                continue;
            }
            for (self.state, weights) |*st, *w| {
                const wt = st.weight.load(.seq_cst);
                w.* = if (st.assign.load(.seq_cst) != 0) wt else 0;
            }
            if (self.policy_seq.load(.seq_cst) == s1) return;
        }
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

    pub fn anyUp(self: *const Group) bool {
        for (0..self.servers.len) |i| if (self.isUp(@intCast(i))) return true;
        return false;
    }
};

/// Size of the source-affinity table. Fixed, so that a backend going away
/// only remaps that backend's slots (consistent hashing) rather than all.
const TABLE_SIZE: u32 = 2048;

pub const Selector = struct {
    group: *Group = undefined,
    version: u32 = 0,

    healthy: []u16 = &.{},
    n_healthy: u16 = 0,
    /// The policy for new assignments this worker last copied (#179):
    /// each server's weight, 0 for one that takes no new assignments.
    weights: []u16 = &.{},
    /// Smooth weighted round-robin credits, indexed like `group.servers`.
    credits: []i32 = &.{},
    total_weight: u32 = 0,
    uniform: bool = true,

    table: []u16 = &.{},
    mem: []align(sys.page_size) u8 = &.{},

    pub fn init(self: *Selector, group: *Group) !void {
        const n = group.servers.len;
        const table_len: usize = if (group.balance == .hash) TABLE_SIZE else 0;
        const bytes = 2 * n * @sizeOf(u16) + n * @sizeOf(i32) + table_len * @sizeOf(u16) + 64;
        self.mem = try sys.mapAnon(bytes);

        var p: usize = 0;
        const healthy_ptr: [*]u16 = @ptrCast(@alignCast(self.mem.ptr + p));
        p += std.mem.alignForward(usize, n * @sizeOf(u16), 8);
        const weights_ptr: [*]u16 = @ptrCast(@alignCast(self.mem.ptr + p));
        p += std.mem.alignForward(usize, n * @sizeOf(u16), 8);
        const credits_ptr: [*]i32 = @ptrCast(@alignCast(self.mem.ptr + p));
        p += std.mem.alignForward(usize, n * @sizeOf(i32), 8);

        self.group = group;
        self.healthy = healthy_ptr[0..n];
        self.weights = weights_ptr[0..n];
        self.credits = credits_ptr[0..n];
        if (table_len > 0) {
            const table_ptr: [*]u16 = @ptrCast(@alignCast(self.mem.ptr + p));
            self.table = table_ptr[0..table_len];
        }
        self.version = 0;
        self.refresh();
    }

    pub fn deinit(self: *Selector) void {
        if (self.mem.len > 0) sys.unmap(self.mem);
        self.* = .{};
    }

    fn refresh(self: *Selector) void {
        const v = self.group.version.load(.acquire);
        if (v == self.version) return;
        self.version = v;

        self.n_healthy = 0;
        self.total_weight = 0;
        self.uniform = true;
        // Eligibility for a new assignment is the policy's (weight above 0)
        // and health's (UP) together; neither writes the other (#179).
        self.group.copyPolicy(self.weights);
        for (self.weights, 0..) |wt, i| {
            self.credits[i] = 0;
            if (wt == 0 or !self.group.isUp(@intCast(i))) continue;
            self.healthy[self.n_healthy] = @intCast(i);
            self.n_healthy += 1;
            self.total_weight += wt;
            if (wt != 1) self.uniform = false;
        }
        // Every assignable backend down: fail open rather than blackhole,
        // and let the connect attempt itself decide. Mirrors haproxy/nginx
        // behaviour. A backend the policy excludes stays excluded.
        if (self.n_healthy == 0) {
            for (self.weights, 0..) |wt, i| {
                if (wt == 0) continue;
                self.healthy[self.n_healthy] = @intCast(i);
                self.n_healthy += 1;
                self.total_weight += wt;
                if (wt != 1) self.uniform = false;
            }
        }
        if (self.table.len > 0) self.buildTable();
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
    g.initPolicy();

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
