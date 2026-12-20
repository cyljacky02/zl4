//! plan.zig — the run plan: what a parsed configuration means on this host,
//! decided once, before anything is bound.
//!
//! `zl4 -t`, startup and the test fixtures all go through `compile` and
//! `Plan.share`, so they agree about which listeners cover which traffic, how
//! many workers run, whether steering can hold, and the derived facts the
//! workers read: balance, connect deadlines, the passive-failure threshold
//! and one counter block per worker.
//!
//! A plan states intent. It binds nothing and asks the kernel nothing, so a
//! plan that compiles is not a claim that a port, a permission, a kernel
//! feature or any capacity is available. Startup acquires those afterwards
//! and reports what it got (`kernel.check`, `claim.Claims.acquire`,
//! `Workers.start`).

const std = @import("std");
const sys = @import("sys.zig");
const config = @import("config.zig");
const upstream = @import("upstream.zig");
const metrics = @import("metrics.zig");
const wrk = @import("worker.zig");

const linux = sys.linux;
const posix = sys.posix;
const Addr = sys.Addr;

/// The most workers one run starts. `Workers` relies on it too.
pub const max_workers = 1024;

/// What the plan needs to know about the host it will run on.
pub const Host = struct {
    cpus: u32,

    pub fn this() Host {
        return .{ .cpus = sys.cpuCount() };
    }
};

pub const Error = error{
    /// The configuration contradicts itself on this host. Every reason has
    /// been logged, naming the directives involved.
    PlanRefused,
};

pub const Plan = struct {
    cfg: *const config.Config,

    pub fn workers(self: Plan) u32 {
        return self.cfg.workers;
    }

    /// Every public bind the run makes, listeners in file order and then the
    /// stats endpoint: what `claim.zig` claims before any of them is bound.
    pub fn endpoints(self: Plan, buf: *[max_endpoints]Endpoint) []const Endpoint {
        return endpointsOf(self.cfg, buf);
    }

    /// The run's shared, read-mostly state, allocated from `gpa`: one backend
    /// group per listener with its state aligned to the servers' `gid`,
    /// pre-rendered backend addresses, connect deadlines and one counter block
    /// per planned worker. Everything a worker or auxiliary borrows for the
    /// run, except the evidence settings, which main adds.
    pub fn share(self: Plan, gpa: std.mem.Allocator, stop: *std.atomic.Value(bool)) std.mem.Allocator.Error!wrk.Shared {
        const cfg = self.cfg;
        const groups = try gpa.alloc(upstream.Group, cfg.listeners.len);
        const states = try gpa.alignedAlloc(upstream.ServerState, .@"64", cfg.servers.len);
        for (states) |*s| s.* = .{};
        for (cfg.listeners, groups) |*l, *g| {
            const first = l.servers[0].gid;
            g.* = .{
                .servers = l.servers,
                .state = states[first..][0..l.servers.len],
                .balance = l.balance,
                // Ejection on relayed-traffic failures follows the active
                // checker's threshold, and only where the checker runs.
                .passive_fail = if (l.health.enabled) l.health.fall else 0,
                .fresh_bound_ms = upstream.freshnessBoundMs(l.health),
            };
            g.setLabel(l.proto, l.addr);
            // What the checker learns about each server, for /metrics (#169).
            if (l.health.enabled) {
                const ev = try gpa.alloc(upstream.Evidence, l.servers.len);
                for (ev) |*e| e.* = .{};
                g.evidence = ev;
            }
        }

        const backend_sa = try gpa.alloc(posix.sockaddr.storage, cfg.servers.len);
        const backend_salen = try gpa.alloc(linux.socklen_t, cfg.servers.len);
        for (cfg.servers, backend_sa, backend_salen) |s, *sa, *len| len.* = s.addr.toSockaddr(sa);

        const connect_ts = try gpa.alloc(linux.kernel_timespec, cfg.listeners.len);
        for (cfg.listeners, connect_ts) |*l, *ts| ts.* = .{
            .sec = @intCast(l.connect_timeout_ms / 1000),
            .nsec = @intCast((l.connect_timeout_ms % 1000) * 1_000_000),
        };

        const stats = try gpa.alignedAlloc(metrics.Stats, .@"64", cfg.workers);
        for (stats) |*s| s.* = .{};

        return .{
            .cfg = cfg,
            .groups = groups,
            .backend_sa = backend_sa,
            .backend_salen = backend_salen,
            .connect_ts = connect_ts,
            .stop = stop,
            .stats = stats,
        };
    }
};

/// Decide what `cfg` means on `host`, or refuse it. Resolves `workers 0` (one
/// per CPU) in place. Refuses, logging every reason, when two endpoints would
/// claim the same traffic, when there are more workers than a run starts, or
/// when `reuseport_steer` cannot hold whatever the kernel says.
pub fn compile(cfg: *config.Config, host: Host) Error!Plan {
    if (cfg.workers == 0) cfg.workers = host.cpus;
    var refused = false;
    if (cfg.workers > max_workers) {
        sys.err("workers {d} is more than one run starts ({d})", .{ cfg.workers, max_workers });
        refused = true;
    }
    if (!endpointsDisjoint(cfg)) refused = true;
    if (!steeringPossible(cfg, cfg.workers, host.cpus)) refused = true;
    if (refused) return error.PlanRefused;
    return .{ .cfg = cfg };
}

/// Whether `reuseport_steer cpu`, if set, can hold for `workers` workers on
/// `cpus` CPUs, judged from the configuration alone; logs why not. `Workers`
/// asks again with the workers that actually started, then checks what they
/// actually did (pinned, still running).
pub fn steeringPossible(cfg: *const config.Config, workers: usize, cpus: u32) bool {
    if (cfg.reuseport_steer != .cpu) return true;
    var ok = true;
    if (!cfg.affinity) {
        sys.err("reuseport_steer cpu requires `affinity on`: steering indexes the group by CPU id, and an unpinned worker is not on the CPU its slot names", .{});
        ok = false;
    }
    if (workers > cpus) {
        sys.err("reuseport_steer cpu requires no more workers than CPUs ({d} workers, {d} cpus): worker {d} onwards is pinned to a CPU another worker already owns", .{ workers, cpus, cpus });
        ok = false;
    }
    for (cfg.listeners) |*l| {
        if (l.proto == .tcp) break;
    } else {
        sys.err("reuseport_steer cpu is set but no listener is TCP; steering is not applied to UDP", .{});
        ok = false;
    }
    return ok;
}

/// What a bound address receives. zl4 binds IPv6 listeners with
/// `IPV6_V6ONLY` off (`sys.makeListener`), so `[::]` takes IPv4 too and an
/// IPv4-mapped address is the IPv4 address it maps.
const Cover = union(enum) {
    /// `[::]`: every IPv4 and IPv6 address.
    everything,
    /// `0.0.0.0` or `[::ffff:0.0.0.0]`.
    ipv4_any,
    ipv4: [4]u8,
    ipv6: struct { ip: [16]u8, scope: u32 },

    fn of(a: Addr) Cover {
        if (a.isV4()) return if (a.isUnspecified()) .ipv4_any else .{ .ipv4 = a.ip[0..4].* };
        if (a.isUnspecified()) return .everything;
        const mapped_prefix = [12]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff };
        if (std.mem.eql(u8, a.ip[0..12], &mapped_prefix)) {
            const v4 = a.ip[12..16].*;
            return if (std.mem.allEqual(u8, &v4, 0)) .ipv4_any else .{ .ipv4 = v4 };
        }
        return .{ .ipv6 = .{ .ip = a.ip, .scope = if (scoped(a.ip)) a.scope else 0 } };
    }

    /// Whether Linux binds `ip` to the interface its scope names. It does so
    /// only for link-local unicast (fe80::/10) and interface- or link-local
    /// multicast (ff01::/16, ff02::/16); for every other address `bind`
    /// ignores `sin6_scope_id`, so `[::1%1]` and `[::1%2]` are one endpoint.
    fn scoped(ip: [16]u8) bool {
        if (ip[0] == 0xfe and ip[1] & 0xc0 == 0x80) return true;
        return ip[0] == 0xff and (ip[1] & 0x0f == 1 or ip[1] & 0x0f == 2);
    }

    /// Why two covers share traffic, or null when they do not.
    fn overlap(a: Cover, b: Cover) ?[]const u8 {
        if (a == .everything or b == .everything)
            return "[::] takes IPv4 as well as IPv6 (zl4 listens dual-stack), so it covers every address";
        if (a == .ipv4_any or b == .ipv4_any) {
            if (a == .ipv6 or b == .ipv6) return null;
            return "0.0.0.0 covers every IPv4 address";
        }
        if (a == .ipv4 and b == .ipv4)
            return if (std.mem.eql(u8, &a.ipv4, &b.ipv4)) "they are the same IPv4 address" else null;
        if (a == .ipv6 and b == .ipv6) {
            if (!std.mem.eql(u8, &a.ipv6.ip, &b.ipv6.ip)) return null;
            if (a.ipv6.scope != b.ipv6.scope and a.ipv6.scope != 0 and b.ipv6.scope != 0) return null;
            return "they are the same IPv6 address";
        }
        return null;
    }
};

/// The most public binds one run makes: every listener and the stats endpoint.
pub const max_endpoints = config.MAX_LISTENERS_HINT + 1;

/// One public bind the run makes.
pub const Endpoint = struct {
    proto: config.Proto,
    addr: Addr,
    /// The `listen` directive's line; 0 when not parsed from a file.
    line: u32 = 0,
    stats: bool = false,

    pub fn describe(self: Endpoint, buf: []u8) []const u8 {
        var addr: [64]u8 = undefined;
        const text = self.addr.str(&addr);
        if (self.stats) return std.mem.print(buf, "stats {s}", .{text}) catch buf;
        if (self.line == 0) return std.mem.print(buf, "listen {s} {s}", .{ @tagName(self.proto), text }) catch buf;
        return std.mem.print(buf, "listen {s} {s} (line {d})", .{ @tagName(self.proto), text, self.line }) catch buf;
    }
};

fn endpointsOf(cfg: *const config.Config, buf: *[max_endpoints]Endpoint) []const Endpoint {
    var n: usize = 0;
    for (cfg.listeners) |*l| {
        buf[n] = .{ .proto = l.proto, .addr = l.addr, .line = l.line };
        n += 1;
    }
    if (cfg.stats) |s| {
        buf[n] = .{ .proto = .tcp, .addr = s, .stats = true };
        n += 1;
    }
    return buf[0..n];
}

/// Whether every pair of public binds is disjoint; logs each pair that is
/// not. Same transport and port, and addresses whose covers overlap, is a
/// pair the kernel would have to choose between: hashed across both blocks'
/// sockets, or always to one of them, but in no case what the file says.
/// Port 0 asks for a fresh port per bind, so it never collides.
fn endpointsDisjoint(cfg: *const config.Config) bool {
    var buf: [max_endpoints]Endpoint = undefined;
    const all = endpointsOf(cfg, &buf);
    var ok = true;
    for (all, 0..) |a, i| {
        for (all[i + 1 ..]) |b| {
            if (a.proto != b.proto or a.addr.port != b.addr.port or a.addr.port == 0) continue;
            const why = Cover.overlap(.of(a.addr), .of(b.addr)) orelse continue;
            const mapped = a.addr.isV4() != b.addr.isV4() and !a.addr.isUnspecified() and !b.addr.isUnspecified();
            const unscoped = !a.addr.isV4() and !b.addr.isV4() and a.addr.scope != b.addr.scope and
                !Cover.scoped(a.addr.ip) and !Cover.scoped(b.addr.ip);
            var ba: [128]u8 = undefined;
            var bb: [128]u8 = undefined;
            sys.err("{s} and {s} claim the same {s}: {s}{s}{s}. Which block gets them would be the kernel's choice, not this file's. Give each its own port, or addresses that do not overlap", .{
                a.describe(&ba),
                b.describe(&bb),
                if (a.proto == .tcp) "connections" else "datagrams",
                why,
                if (mapped) " (an IPv4-mapped IPv6 address is the IPv4 address it maps)" else "",
                if (unscoped) " (the kernel ignores a %scope on an address that is not link-local)" else "",
            });
            ok = false;
        }
    }
    return ok;
}

// ---------------------------------------------------------------------------
// tests: the Plan / Admission seam, through `config.parse` as main calls it
// ---------------------------------------------------------------------------

const testing = std.testing;
const four_cpus = Host{ .cpus = 4 };

fn compileText(text: []const u8, host: Host) !config.Config {
    var cfg = try config.parse(testing.allocator, text);
    errdefer cfg.deinit();
    _ = try compile(&cfg, host);
    return cfg;
}

fn expectRefused(text: []const u8) !void {
    var cfg = try config.parse(testing.allocator, text);
    defer cfg.deinit();
    try testing.expectError(error.PlanRefused, compile(&cfg, four_cpus));
}

test "listeners that claim the same traffic are refused before anything is bound" {
    for ([_][]const u8{
        // duplicate
        "listen tcp 127.0.0.1:80 { server 10.0.0.1:1 }\nlisten tcp 127.0.0.1:80 { server 10.0.0.2:1 }",
        "listen udp 127.0.0.1:53 { server 10.0.0.1:1 }\nlisten udp 127.0.0.1:53 { server 10.0.0.2:1 }",
        // wildcard over a bound address, either order
        "listen tcp 0.0.0.0:80 { server 10.0.0.1:1 }\nlisten tcp 127.0.0.1:80 { server 10.0.0.2:1 }",
        "listen udp 127.0.0.1:53 { server 10.0.0.1:1 }\nlisten udp *:53 { server 10.0.0.2:1 }",
        "listen tcp [::]:80 { server 10.0.0.1:1 }\nlisten tcp [::1]:80 { server 10.0.0.2:1 }",
        // an IPv4-mapped address is the IPv4 address
        "listen tcp [::ffff:127.0.0.1]:80 { server 10.0.0.1:1 }\nlisten tcp 127.0.0.1:80 { server 10.0.0.2:1 }",
        "listen tcp [::ffff:0.0.0.0]:80 { server 10.0.0.1:1 }\nlisten tcp 10.1.2.3:80 { server 10.0.0.2:1 }",
        // dual-stack [::] covers IPv4
        "listen tcp [::]:80 { server 10.0.0.1:1 }\nlisten tcp 0.0.0.0:80 { server 10.0.0.2:1 }",
        "listen udp [::]:53 { server 10.0.0.1:1 }\nlisten udp 127.0.0.1:53 { server 10.0.0.2:1 }",
        // the stats endpoint is a TCP bind too
        "stats 127.0.0.1:9600\nlisten tcp 0.0.0.0:9600 { server 10.0.0.1:1 }",
        // same link-local address, one without a scope
        "listen tcp [fe80::1%2]:80 { server 10.0.0.1:1 }\nlisten tcp [fe80::1]:80 { server 10.0.0.2:1 }",
        // the kernel ignores a scope on an address that is not link-local
        "listen tcp [::1%1]:80 { server 10.0.0.1:1 }\nlisten tcp [::1%2]:80 { server 10.0.0.2:1 }",
        "listen udp [2001:db8::1%1]:53 { server 10.0.0.1:1 }\nlisten udp [2001:db8::1]:53 { server 10.0.0.2:1 }",
        "listen udp [fec0::1%1]:53 { server 10.0.0.1:1 }\nlisten udp [fec0::1%2]:53 { server 10.0.0.2:1 }",
    }) |text| expectRefused(text) catch |e| {
        std.debug.print("not refused:\n{s}\n", .{text});
        return e;
    };
}

test "disjoint addresses, other ports and other transports compile" {
    for ([_][]const u8{
        "listen tcp 127.0.0.1:80 { server 10.0.0.1:1 }\nlisten tcp 127.0.0.2:80 { server 10.0.0.2:1 }",
        "listen tcp 127.0.0.1:80 { server 10.0.0.1:1 }\nlisten udp 127.0.0.1:80 { server 10.0.0.2:1 }",
        "listen tcp 0.0.0.0:80 { server 10.0.0.1:1 }\nlisten tcp 0.0.0.0:81 { server 10.0.0.2:1 }",
        "listen tcp [::1]:80 { server 10.0.0.1:1 }\nlisten tcp 127.0.0.1:80 { server 10.0.0.2:1 }",
        "listen tcp 0.0.0.0:80 { server 10.0.0.1:1 }\nlisten tcp [::1]:80 { server 10.0.0.2:1 }",
        "listen tcp [::ffff:127.0.0.2]:80 { server 10.0.0.1:1 }\nlisten tcp 127.0.0.1:80 { server 10.0.0.2:1 }",
        "listen tcp [fe80::1%2]:80 { server 10.0.0.1:1 }\nlisten tcp [fe80::1%3]:80 { server 10.0.0.2:1 }",
        "listen tcp [febf::1%2]:80 { server 10.0.0.1:1 }\nlisten tcp [febf::1%3]:80 { server 10.0.0.2:1 }",
        // interface- and link-local multicast are scoped too
        "listen udp [ff02::1%2]:53 { server 10.0.0.1:1 }\nlisten udp [ff02::1%3]:53 { server 10.0.0.2:1 }",
        "listen udp [ff01::1%1]:53 { server 10.0.0.1:1 }\nlisten udp [ff01::1%2]:53 { server 10.0.0.2:1 }",
        "listen tcp [::1%1]:80 { server 10.0.0.1:1 }\nlisten udp [::1%2]:80 { server 10.0.0.2:1 }",
        "listen tcp 127.0.0.1:0 { server 10.0.0.1:1 }\nlisten tcp 127.0.0.1:0 { server 10.0.0.2:1 }",
        "stats 127.0.0.1:9600\nlisten tcp 127.0.0.1:80 { server 10.0.0.1:1 }\nlisten udp 127.0.0.1:9600 { server 10.0.0.1:1 }",
    }) |text| {
        var cfg = compileText(text, four_cpus) catch |e| {
            std.debug.print("refused:\n{s}\n", .{text});
            return e;
        };
        cfg.deinit();
    }
}

test "steering that cannot hold is refused from the configuration alone" {
    for ([_][]const u8{
        "workers 2\naffinity off\nreuseport_steer cpu\nlisten tcp :80 { server 10.0.0.1:1 }",
        "workers 8\nreuseport_steer cpu\nlisten tcp :80 { server 10.0.0.1:1 }",
        "workers 2\nreuseport_steer cpu\nlisten udp :53 { server 10.0.0.1:1 }",
        "workers 1025\nlisten tcp :80 { server 10.0.0.1:1 }",
    }) |text| try expectRefused(text);
    var cfg = try compileText("workers 4\nreuseport_steer cpu\nlisten tcp :80 { server 10.0.0.1:1 }\nlisten udp :53 { server 10.0.0.1:1 }", four_cpus);
    cfg.deinit();
}

test "workers 0 becomes one per CPU of the host the plan is for" {
    var cfg = try compileText("listen tcp :80 { server 10.0.0.1:1 }", .{ .cpus = 3 });
    defer cfg.deinit();
    try testing.expectEqual(@as(u32, 3), cfg.workers);
    // `auto` too, and steering is then judged against that count.
    var auto = try compileText("workers auto\nreuseport_steer cpu\nlisten tcp :80 { server 10.0.0.1:1 }", .{ .cpus = 6 });
    defer auto.deinit();
    try testing.expectEqual(@as(u32, 6), auto.workers);
}

test "the shared state carries each listener's balance, deadline and thresholds" {
    var cfg = try config.parse(testing.allocator,
        \\workers 3
        \\listen tcp 127.0.0.1:80 {
        \\  balance round_robin
        \\  connect_timeout 1500ms
        \\  health on
        \\  health_fall 4
        \\  server 10.0.0.1:1 weight=3
        \\  server [2001:db8::1]:2
        \\}
        \\listen udp 127.0.0.1:53 {
        \\  balance hash
        \\  health_fall 5
        \\  server 10.0.0.3:53
        \\}
    );
    defer cfg.deinit();
    const plan = try compile(&cfg, four_cpus);
    var stop = std.atomic.Value(bool).init(false);
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const shared = try plan.share(arena.allocator(), &stop);

    try testing.expectEqual(@as(usize, 3), shared.stats.len);
    try testing.expectEqual(@as(usize, 2), shared.groups.len);
    try testing.expectEqual(config.Balance.round_robin, shared.groups[0].balance);
    try testing.expectEqual(config.Balance.hash, shared.groups[1].balance);
    // Checked servers eject after `health_fall` relayed failures; unchecked never.
    try testing.expectEqual(@as(u32, 4), shared.groups[0].passive_fail);
    try testing.expectEqual(@as(u32, 0), shared.groups[1].passive_fail);
    try testing.expectEqual(@as(i64, 1), shared.connect_ts[0].sec);
    try testing.expectEqual(@as(i64, 500_000_000), shared.connect_ts[0].nsec);
    try testing.expectEqual(@as(i64, 2), shared.connect_ts[1].sec);
    try testing.expectEqual(@as(i64, 0), shared.connect_ts[1].nsec);
    // One state per server, the second group's starting where the first's ends.
    try testing.expectEqual(@as(usize, 2), shared.groups[0].state.len);
    try testing.expectEqual(@as(usize, 1), shared.groups[1].state.len);
    try testing.expectEqual(@intFromPtr(shared.groups[0].state.ptr) + 2 * @sizeOf(upstream.ServerState), @intFromPtr(shared.groups[1].state.ptr));
    try testing.expectEqual(@as(u16, 3), shared.groups[0].servers[0].weight);
    try testing.expectEqual(@as(linux.socklen_t, 16), shared.backend_salen[0]);
    try testing.expectEqual(@as(linux.socklen_t, 28), shared.backend_salen[1]);
    try testing.expectEqual(@as(linux.socklen_t, 16), shared.backend_salen[2]);
    try testing.expectEqual(&stop, shared.stop);
}
