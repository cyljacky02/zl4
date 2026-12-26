//! How many new UDP flows a second one client network opens at a listener
//! (`net_new_flows`): IPv4 by its /24, IPv6 by its /56.
//!
//! A new flow takes a source port, and the port rests for `udp_reuse_after`
//! after the flow. So the automatic ports carry a fixed number of new flows a
//! second, by default some 470, and one network that opens as many leaves none
//! for anybody else. Beyond its rate a network's new flows are counted, and
//! with `net_new_flows_refuse on` refused; the flows that are open are never
//! looked at. It bounds one network, not a flood from many, and a spoofed
//! source is as good as a real one.
//!
//! The networks are not kept. Each falls into one cell in each of two rows,
//! by a hash whose seed is the run's own, and a cell is the time at which it
//! would be empty again (the generic cell rate algorithm). A network is over
//! its rate only if both its cells are. Networks that share a cell add up
//! there, so a crowd of others can push one over; none is ever let through
//! for it. The memory is fixed, and nothing has to be swept.

const std = @import("std");
const sys = @import("sys.zig");
const config = @import("config.zig");
const reuse = @import("reuse.zig");

/// What a network that was quiet may open at once, in seconds of its rate.
pub const burst_s = 10;
const horizon_us = burst_s * std.time.us_per_s;
/// Of what the automatic ports sustain, the part one network may open unless
/// `net_new_flows` says otherwise.
pub const default_share = 4;
/// Cells in a row.
const width = 4096;
/// Between two log lines of one listener.
const say_every_ms = 10_000;

/// A listener's rate for one network: `net_new_flows`, or a share of what the
/// automatic ports sustain. Null for none: a TCP listener, 0, or no range read.
pub fn rate(cfg: *const config.Config, l: *const config.Listener, ports: u64) ?u32 {
    if (l.proto != .udp) return null;
    const n = l.net_new_flows orelse std.math.cast(u32, reuse.flowsPerSecond(cfg, ports) / default_share) orelse std.math.maxInt(u32);
    return if (n > 0) n else null;
}

/// Each listener's, or nothing at all when none has one.
pub fn share(gpa: std.mem.Allocator, cfg: *const config.Config, ports: u64) std.mem.Allocator.Error![]const ?*NetLimit {
    for (cfg.listeners) |*l| {
        if (rate(cfg, l, ports) != null) break;
    } else return &.{};
    var seed: u64 = sys.nowNs();
    // Without it the cells could be worked out by who knows the start's time.
    _ = sys.linux.getrandom(std.mem.asBytes(&seed), @sizeOf(u64), 0);
    const all = try gpa.alloc(?*NetLimit, cfg.listeners.len);
    for (cfg.listeners, all) |*l, *slot| {
        slot.* = null;
        const n = rate(cfg, l, ports) orelse continue;
        const one = try gpa.create(NetLimit);
        one.* = .{ .per_second = n, .refuse = l.net_new_flows_refuse, .seed = seed };
        slot.* = one;
    }
    return all;
}

/// What the plan says of them.
pub fn report(cfg: *const config.Config, ports: u64) void {
    for (cfg.listeners) |*l| {
        if (l.proto != .udp) continue;
        var lb: [64]u8 = undefined;
        const n = rate(cfg, l, ports) orelse continue;
        sys.info("listen udp {s} net_new_flows={d}{s}: of one client network (IPv4 /24, IPv6 /56), {d} new flows at once and then that many a second; beyond it they are {s}", .{
            l.label(&lb), n, if (l.net_new_flows == null) " (default, a quarter of what the automatic ports sustain)" else "", @as(u64, n) * burst_s,
            if (l.net_new_flows_refuse) "refused (zl4_udp_flows_refused reason net_limit)" else "counted (zl4_udp_net_new_flows_over) and served; net_new_flows_refuse on refuses them",
        });
    }
}

/// One listener's, for all its workers: a network's flows spread over them.
pub const NetLimit = struct {
    per_second: u32,
    refuse: bool = false,
    seed: u64,
    /// New flows beyond their network's rate, refused or not.
    over: std.atomic.Value(u64) align(std.atomic.cache_line) = .init(0),
    said_ms: std.atomic.Value(u64) = .init(0),
    rows: [2][width]std.atomic.Value(u64) align(std.atomic.cache_line) = @splat(@splat(.init(0))),

    pub const Verdict = enum { within, over };

    /// One new flow of `client`, at `now_ms` on the workers' clock.
    pub fn take(self: *NetLimit, client: sys.Addr, now_ms: u64) Verdict {
        const now = now_ms * std.time.us_per_ms;
        const cost = @max(1, std.time.us_per_s / self.per_second);
        const h = Net.of(client).hash(self.seed);
        const cells = [2]*std.atomic.Value(u64){
            &self.rows[0][@as(u32, @truncate(h)) % width],
            &self.rows[1][@as(u32, @truncate(h >> 32)) % width],
        };
        const full = now + horizon_us;
        for (cells) |cell| {
            if (cell.load(.monotonic) + cost <= full) break;
        } else {
            _ = self.over.fetchAdd(1, .monotonic);
            return .over;
        }
        // Two workers can both see room for one: over by as many as there are
        // workers, at the most.
        for (cells) |cell| {
            var at = cell.load(.monotonic);
            while (true) at = cell.cmpxchgWeak(at, @min(@max(at, now) + cost, full), .monotonic, .monotonic) orelse break;
        }
        return .within;
    }

    /// Whether to name the network in the log: once in ten seconds, whichever
    /// is over then.
    pub fn mayAnnounce(self: *NetLimit, now_ms: u64) bool {
        const last = self.said_ms.load(.monotonic);
        if (last != 0 and now_ms < last + say_every_ms) return false;
        return self.said_ms.cmpxchgStrong(last, @max(1, now_ms), .monotonic, .monotonic) == null;
    }
};

/// A client's network: the first bytes of its address, the rest zero.
pub const Net = struct {
    ip: [16]u8 = @splat(0),
    v4: bool,

    pub fn of(client: sys.Addr) Net {
        var net: Net = .{ .v4 = true };
        const four: ?[4]u8 = if (client.isV4()) client.ip[0..4].* else client.mappedV4();
        if (four) |ip| {
            net.ip[0..3].* = ip[0..3].*;
        } else {
            net.v4 = false;
            net.ip[0..7].* = client.ip[0..7].*;
        }
        return net;
    }

    fn hash(self: Net, seed: u64) u64 {
        var h = std.hash.Wyhash.init(seed);
        h.update(&.{@intFromBool(self.v4)});
        h.update(&self.ip);
        return h.final();
    }

    /// "203.0.113.0/24", "2001:db8:1:200:0:0:0:0/56".
    pub fn str(self: Net, buf: []u8) []const u8 {
        var addr: sys.Addr = .{ .family = if (self.v4) sys.Addr.AF_INET else sys.Addr.AF_INET6 };
        addr.ip = self.ip;
        var ab: [64]u8 = undefined;
        const text = addr.str(&ab);
        // Without the port 0 and the brackets around an IPv6 address.
        const end = std.mem.findScalarLast(u8, text, ':') orelse text.len;
        const ip = std.mem.trim(u8, text[0..end], "[]");
        return std.fmt.bufPrint(buf, "{s}/{d}", .{ ip, @as(u8, if (self.v4) 24 else 56) }) catch "?";
    }
};

// ---------------------------------------------------------------------------
// tests
// ---------------------------------------------------------------------------

const testing = std.testing;

fn addrOf(text: []const u8) sys.Addr {
    return sys.Addr.parse(text) catch unreachable;
}

fn taken(l: *NetLimit, who: []const u8, n: u32, now_ms: u64) u32 {
    var within: u32 = 0;
    for (0..n) |_| within += @intFromBool(l.take(addrOf(who), now_ms) == .within);
    return within;
}

test "a network has its burst, then its rate, and all of it back after a pause" {
    const l = try testing.allocator.create(NetLimit);
    defer testing.allocator.destroy(l);
    l.* = .{ .per_second = 100, .seed = 1 };
    const t0 = 5_000_000;
    try testing.expectEqual(@as(u32, 1000), taken(l, "198.51.100.7:1000", 3000, t0));
    try testing.expectEqual(@as(u64, 2000), l.over.load(.monotonic));
    // The refused cost nothing: a second later there is a second's worth.
    try testing.expectEqual(@as(u32, 100), taken(l, "198.51.100.200:9", 500, t0 + 1000));
    var steady: u32 = 0;
    for (1..101) |i| steady += taken(l, "198.51.100.7:1", 5, t0 + 1000 + i * 10);
    try testing.expectEqual(@as(u32, 100), steady);
    try testing.expectEqual(@as(u32, 1000), taken(l, "198.51.100.7:1", 3000, t0 + 60_000));
}

test "another network is not touched by one that is over" {
    const l = try testing.allocator.create(NetLimit);
    defer testing.allocator.destroy(l);
    l.* = .{ .per_second = 100, .seed = 7 };
    _ = taken(l, "198.51.100.7:1000", 100_000, 1000);
    try testing.expectEqual(@as(u32, 900), taken(l, "198.51.101.7:1000", 900, 1000));
    try testing.expectEqual(@as(u32, 900), taken(l, "[2001:db8::1]:1000", 900, 1000));
    // Hundreds of networks at a tenth of their rate, beside the flood: every
    // one of their flows is within, though some share a cell with it.
    var over: u32 = 0;
    for (0..20) |s| for (0..300) |i| {
        var a = addrOf("10.0.0.1:53");
        a.ip[1] = @intCast(i >> 8);
        a.ip[2] = @truncate(i);
        for (0..10) |_| over += @intFromBool(l.take(a, 2000 + s * 1000) == .over);
        if (i % 30 == 0) _ = taken(l, "198.51.100.7:1000", 100, 2000 + s * 1000);
    };
    try testing.expectEqual(@as(u32, 0), over);
}

test "an IPv4 client is its /24 however the socket names it, an IPv6 client its /56" {
    var a: [64]u8 = undefined;
    var b: [64]u8 = undefined;
    for ([_][3][]const u8{
        .{ "203.0.113.1:5", "203.0.113.254:6", "203.0.113.0/24" },
        .{ "203.0.113.1:5", "[::ffff:203.0.113.77]:6", "203.0.113.0/24" },
        .{ "[2001:db8:1:2ff::1]:5", "[2001:db8:1:200:9::]:6", "2001:db8:1:200:0:0:0:0/56" },
    }) |c| {
        try testing.expectEqualStrings(c[2], Net.of(addrOf(c[0])).str(&a));
        try testing.expectEqualStrings(c[2], Net.of(addrOf(c[1])).str(&b));
        try testing.expectEqual(Net.of(addrOf(c[0])).hash(3), Net.of(addrOf(c[1])).hash(3));
    }
    try testing.expect(Net.of(addrOf("203.0.112.1:5")).hash(3) != Net.of(addrOf("203.0.113.1:5")).hash(3));
    try testing.expect(Net.of(addrOf("[2001:db8:1:300::1]:5")).hash(3) != Net.of(addrOf("[2001:db8:1:200::1]:5")).hash(3));
}

test "the network that is over is named once in ten seconds" {
    const l = try testing.allocator.create(NetLimit);
    defer testing.allocator.destroy(l);
    l.* = .{ .per_second = 1, .seed = 1 };
    try testing.expect(l.mayAnnounce(500));
    try testing.expect(!l.mayAnnounce(501));
    try testing.expect(!l.mayAnnounce(10_499));
    try testing.expect(l.mayAnnounce(10_500));
}

test "several workers let in no more than one over each" {
    const l = try testing.allocator.create(NetLimit);
    defer testing.allocator.destroy(l);
    l.* = .{ .per_second = 1000, .seed = 1 };
    var in = std.atomic.Value(u32).init(0);
    var threads: [4]std.Thread = undefined;
    for (&threads) |*t| t.* = try std.Thread.spawn(.{}, struct {
        fn run(lim: *NetLimit, sum: *std.atomic.Value(u32)) void {
            _ = sum.fetchAdd(taken(lim, "192.0.2.1:1", 20_000, 77), .monotonic);
        }
    }.run, .{ l, &in });
    for (threads) |t| t.join();
    const n = in.load(.monotonic);
    try testing.expect(n >= 10_000 and n <= 10_000 + threads.len);
    try testing.expectEqual(@as(u64, 80_000 - n), l.over.load(.monotonic));
}
