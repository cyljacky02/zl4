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
    /// Owned by the health-check thread.
    rise_n: u8 = 0,
    fall_n: u8 = 0,
    _pad: [37]u8 = @splat(0),

    comptime {
        std.debug.assert(@sizeOf(ServerState) == 64);
    }
};

pub const Group = struct {
    servers: []const cfg.Server,
    state: []ServerState,
    balance: cfg.Balance,
    health: cfg.Health,
    /// Bumped whenever the healthy set changes; workers watch it.
    version: std.atomic.Value(u32) = .init(1),
    /// Passive-failure threshold before ejecting a backend (0 = never).
    passive_fail: u32 = 0,

    pub fn isUp(self: *const Group, i: u16) bool {
        return self.state[i].up.load(.monotonic) != 0;
    }

    /// `why` is what decided it, and goes in the log line. The checker and
    /// the data path can both take a backend down, and when they test
    /// different things (a TCP `check=` for a UDP service) they undo each
    /// other: the line that names its source is how that is told apart from
    /// a backend that really comes and goes (#156).
    pub fn setUp(self: *Group, i: u16, up: bool, why: []const u8) void {
        const prev = self.state[i].up.swap(@intFromBool(up), .release);
        if ((prev != 0) != up) {
            _ = self.version.fetchAdd(1, .release);
            var buf: [64]u8 = undefined;
            if (up) {
                sys.info("backend {s} is UP: {s}", .{ self.servers[i].addr.str(&buf), why });
                self.state[i].consec_fail.store(0, .monotonic);
            } else {
                sys.warn("backend {s} is DOWN: {s}", .{ self.servers[i].addr.str(&buf), why });
            }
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

    /// Passive health: a run of failures on the data path ejects the backend
    /// until the active checker brings it back. `what` names the failures
    /// for the log line: "connects failed", "relayed datagrams were refused".
    pub fn reportFailure(self: *Group, i: u16, what: []const u8) void {
        _ = self.state[i].fails.fetchAdd(1, .monotonic);
        const n = self.state[i].consec_fail.fetchAdd(1, .monotonic) + 1;
        if (self.passive_fail != 0 and n >= self.passive_fail and self.isUp(i)) {
            var buf: [96]u8 = undefined;
            self.setUp(i, false, std.mem.print(&buf, "{d} {s} in a row", .{ n, what }) catch what);
        }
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
    /// Smooth weighted round-robin credits, indexed like `group.servers`.
    credits: []i32 = &.{},
    total_weight: u32 = 0,
    uniform: bool = true,
    /// Whether each server is in `healthy`, indexed like `group.servers`.
    listed: []bool = &.{},

    table: []u16 = &.{},
    mem: []align(sys.page_size) u8 = &.{},

    pub fn init(self: *Selector, group: *Group) !void {
        const n = group.servers.len;
        const table_len: usize = if (group.balance == .hash) TABLE_SIZE else 0;
        const bytes = n * @sizeOf(u16) + n * @sizeOf(i32) + table_len * @sizeOf(u16) + n + 64;
        self.mem = try sys.mapAnon(bytes);

        var p: usize = 0;
        const healthy_ptr: [*]u16 = @ptrCast(@alignCast(self.mem.ptr + p));
        p += std.mem.alignForward(usize, n * @sizeOf(u16), 8);
        const credits_ptr: [*]i32 = @ptrCast(@alignCast(self.mem.ptr + p));
        p += std.mem.alignForward(usize, n * @sizeOf(i32), 8);

        self.group = group;
        self.healthy = healthy_ptr[0..n];
        self.credits = credits_ptr[0..n];
        if (table_len > 0) {
            const table_ptr: [*]u16 = @ptrCast(@alignCast(self.mem.ptr + p));
            self.table = table_ptr[0..table_len];
            p += table_len * @sizeOf(u16);
        }
        const listed_ptr: [*]bool = @ptrCast(self.mem.ptr + p);
        self.listed = listed_ptr[0..n];
        @memset(self.listed, false);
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
        for (self.group.servers, 0..) |s, i| {
            self.credits[i] = 0;
            self.listed[i] = false;
            if (!self.group.isUp(@intCast(i))) continue;
            self.listed[i] = true;
            self.healthy[self.n_healthy] = @intCast(i);
            self.n_healthy += 1;
            self.total_weight += s.weight;
            if (s.weight != 1) self.uniform = false;
        }
        // Every backend down: fail open rather than blackhole, and let the
        // connect attempt itself decide. Mirrors haproxy/nginx behaviour.
        if (self.n_healthy == 0) {
            for (self.group.servers, 0..) |s, i| {
                self.listed[i] = true;
                self.healthy[self.n_healthy] = @intCast(i);
                self.n_healthy += 1;
                self.total_weight += s.weight;
                if (s.weight != 1) self.uniform = false;
            }
        }
        if (self.table.len > 0) self.buildTable();
    }

    /// Weighted rendezvous ("highest random weight") hashing. With uniform
    /// weights it degenerates to picking the largest hash, which needs no
    /// floating point at all.
    fn buildTable(self: *Selector) void {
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
                    const score = @as(f64, @floatFromInt(self.group.servers[si].weight)) / denom;
                    if (score > best) {
                        best = score;
                        best_idx = si;
                    }
                }
            }
            slot.* = best_idx;
        }
    }

    /// Whether `pick` could still choose this backend: it is up, or every
    /// backend is down and the view has failed open. A UDP session asks
    /// before each datagram it relays to its backend, because nothing else
    /// ends a session whose client keeps sending (#156). Costs one load of
    /// the group's version, which only a health change writes.
    pub fn serves(self: *Selector, si: u16) bool {
        self.refresh();
        return self.listed[si];
    }

    inline fn load(self: *Selector, si: u16) u64 {
        const a = self.group.state[si].active.load(.monotonic);
        return (@as(u64, a) << 16) / @max(1, self.group.servers[si].weight);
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
            self.credits[si] += @intCast(self.group.servers[si].weight);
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
            const w = self.group.servers[si].weight;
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
        .health = .{},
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

    g.setUp(2, false, "test");
    var moved: u32 = 0;
    for (0..256) |i| {
        const now = sel.pick(&rng, i, NO_SERVER).?;
        try std.testing.expect(now != 2);
        if (now != before[i]) moved += 1;
    }
    // Only keys that hashed to the removed backend should move.
    try std.testing.expect(moved <= 100);
}

// #156: a UDP session outlives its backend for as long as its client keeps
// sending, so the session asks whether its backend is still served.
test "serves follows the healthy view, and fails open with it" {
    var s: [3]cfg.Server = undefined;
    var st: [3]ServerState = undefined;
    var g = testGroup(3, .hash, &s, &st);
    var sel: Selector = .{};
    try sel.init(&g);
    defer sel.deinit();
    for (0..3) |i| try std.testing.expect(sel.serves(@intCast(i)));

    g.setUp(1, false, "test");
    try std.testing.expect(sel.serves(0));
    try std.testing.expect(!sel.serves(1));
    try std.testing.expect(sel.serves(2));

    // Every backend down: nowhere better to go, so nothing is moved.
    g.setUp(0, false, "test");
    g.setUp(2, false, "test");
    for (0..3) |i| try std.testing.expect(sel.serves(@intCast(i)));

    g.setUp(1, true, "test");
    try std.testing.expect(!sel.serves(0));
    try std.testing.expect(sel.serves(1));
    try std.testing.expect(!sel.serves(2));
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
