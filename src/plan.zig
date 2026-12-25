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
//! `Workers.stage`, `Acquired`).
//!
//! Control minimum (#171). `health_min_checks N` funds a listener's health
//! checks: the start acquires N check slots for each address family its checks
//! use (`control.zig`), each a held socket with its own descriptor and TCP
//! source port. The plan refuses one that funds nothing, and slots that with
//! every unfunded checked listener's own exceed the checker's 256 checks in
//! flight. Acquisition, not the plan, says what is held.

const std = @import("std");
const sys = @import("sys.zig");
const config = @import("config.zig");
const upstream = @import("upstream.zig");
const metrics = @import("metrics.zig");
const wrk = @import("worker.zig");
const udp = @import("udp.zig");
const health = @import("health.zig");
const control = @import("control.zig");
const stop_deadline = @import("stop_deadline.zig");
const reuse = @import("reuse.zig");

const linux = sys.linux;
const posix = sys.posix;
const Addr = sys.Addr;

/// The most workers one run starts. `Workers` relies on it too.
pub const max_workers = 1024;

/// The least a `stop_timeout` leaves past `drain_timeout`: main cuts the stop
/// `stop_deadline.lead_ms` before it, and until then a drain that ran to its
/// end closes what is left and the run settles.
pub const stop_room_ms = 2 * stop_deadline.lead_ms;

/// The longest `start_wait`. A socket that has not left by then is not one
/// the kernel is still releasing, and the start would hide a port conflict.
pub const max_start_wait_ms = 10_000;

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

    /// What the configuration asks each worker to set up, from the
    /// configuration alone. A worker serves every listener, so these are
    /// shared by all of them.
    pub fn estimate(self: Plan) Estimate {
        const cfg = self.cfg;
        var tcp = false;
        var dgram = false;
        for (cfg.listeners) |*l| switch (l.proto) {
            .tcp => tcp = true,
            .udp => dgram = true,
        };
        const per_worker = wrk.Worker.perWorkerCap(cfg);
        const e = Estimate{
            .per_worker_tcp_slots = if (tcp) per_worker else 0,
            .per_worker_udp_slots = if (dgram) per_worker else 0,
            .per_worker_buffers = cfg.buffers,
            .workers = cfg.workers,
        };
        return e;
    }

    /// Logs what the listeners share, what one keeps for itself, and the
    /// resources requested and estimated. The same lines for `-t` and a start.
    pub fn report(self: Plan) void {
        const cfg = self.cfg;
        sys.info("contention: every listener shares each worker's connection and session slots, relay buffers and submission queue, the process's descriptors and the network namespace's automatic source ports; the kernel's hash picks each flow's worker, so one worker can refuse a flow while another has room. Only max_source_ports keeps a flood of new clients at one UDP listener from leaving the others no source port", .{});
        for (cfg.listeners) |*l| reportListener(l);
        sys.info("resources requested: max_conns={d} workers={d} buffers={d} buffer_size={d} sq_entries={d}; max_conns is a limit, not an entitlement", .{
            cfg.max_conns, cfg.workers, cfg.buffers, cfg.buffer_size, cfg.sq_entries,
        });
        var probe_targets: usize = 0;
        for (cfg.listeners) |*l| {
            if (l.health.enabled) probe_targets += l.servers.len;
        }
        const e = self.estimate();
        sys.info("resources estimated: per_worker_tcp_slots={d} per_worker_udp_slots={d} tcp_slots={d} udp_slots={d} per_worker_buffers={d} buffer_bytes={d} descriptors_needed={d} stats_listener={d} probe_targets={d}; descriptors_needed counts relays alone; stats and probes compete for descriptors later", .{
            e.per_worker_tcp_slots, e.per_worker_udp_slots,         e.tcpSlots(),          e.udpSlots(),
            e.per_worker_buffers,   e.bufferBytes(cfg.buffer_size), e.descriptorsNeeded(), @intFromBool(cfg.stats != null),
            probe_targets,
        });
        // Below this, a worker's own give-up (`fatal: WorkerUnsettled`, which
        // says what it waited for) comes too late to be the end of the stop.
        const named_ms = @as(u64, cfg.drain_timeout_ms) + wrk.Worker.retire_grace_ms + stop_room_ms;
        const note = if (cfg.stop_timeout_ms < named_ms) "; that is before a worker that cannot settle gives up and names what it waited for" else "";
        sys.info("stop: drain_timeout={d}ms stop_timeout={d}ms; the process ends within stop_timeout of the first stop request, settled or not: main cuts a stop that has not settled {d} ms before that with status {d}, and the kernel kills the process at it (signal 9){s}", .{
            cfg.drain_timeout_ms, cfg.stop_timeout_ms, stop_deadline.lead_ms, stop_deadline.cut_status, note,
        });
        sys.info("start: start_wait={d}ms, the longest it waits for a socket still bound to one of its endpoints to leave; an endpoint a live zl4 run claims is refused at once", .{cfg.start_wait_ms});
        reuse.report(cfg);
    }

    /// What a listener keeps for itself.
    fn reportListener(l: *const config.Listener) void {
        var lb: [64]u8 = undefined;
        if (l.health.min_checks > 0) {
            const fams = control.familiesOf(l);
            sys.info("listen {s} {s} health_min_checks={d} for each address family its checks use ({s}{s}{s}), {d} check slots in all; funded only by what the start acquires: each slot is a socket held for the run, one descriptor and one TCP source port that only this listener's checks use; a funded check ends with a reset, so its port is never left in TIME_WAIT", .{
                @tagName(l.proto),                               l.label(&lb),
                l.health.min_checks,                             if (fams & 1 != 0) "ipv4" else "",
                if (fams == 3) "," else "",                      if (fams & 2 != 0) "ipv6" else "",
                @as(u64, l.health.min_checks) * @popCount(fams),
            });
        }
    }

    /// Logs what the start acquired, with the bounds that follow from it.
    pub fn reportAcquired(self: Plan, a: Acquired) void {
        const b = a.bounds();
        var ib: [24]u8 = undefined;
        var fb: [24]u8 = undefined;
        var pb: [32]u8 = undefined;
        var nb: [24]u8 = undefined;
        const in_use = if (a.descriptors_in_use) |n| std.mem.print(&ib, "{d}", .{n}) catch "?" else "unknown";
        const free = if (b.descriptors_free) |n| std.mem.print(&fb, "{d}", .{n}) catch "?" else "unknown";
        const ports = if (a.source_ports) |r| std.mem.print(&pb, "{d}-{d}", .{ r.lo, r.hi }) catch "?" else "unknown";
        const nports = if (a.source_ports) |r| std.mem.print(&nb, "{d}", .{r.count()}) catch "?" else "unknown";
        const basis = if (b.descriptors_free == null) "limit_only" else "snapshot";
        sys.info("resources acquired: workers={d}/{d} tcp_slots={d} udp_slots={d} buffers={d} nofile={d} descriptors_in_use={s} descriptors_free={s} tcp_relays_at_most={d} udp_sessions_at_most={d} source_ports={s} source_port_count={s} descriptor_ceiling={s} control_check_slots={d}; after the listeners and any stats endpoint are bound, before unfunded probes; the descriptors and source ports are shared by every listener, and the source ports with every socket in this network namespace: none is reserved but the control check slots held for the listeners with health_min_checks", .{
            a.workers_running, self.cfg.workers,     a.tcp_slots,            a.udp_slots, a.buffers, a.nofile, in_use,
            free,              b.tcp_relays_at_most, b.udp_sessions_at_most, ports,       nports,    basis,    a.control_slots,
        });
        if (b.tcp_relays_at_most < a.tcp_slots)
            sys.warn("resources acquired: the descriptor limit allows at most {d} TCP relays at once, fewer than the {d} slots max_conns asked for: max_conns is a limit, not an entitlement. Each relay holds two descriptors; raise the hard RLIMIT_NOFILE (LimitNOFILE= under systemd) to hold more", .{ b.tcp_relays_at_most, a.tcp_slots });
        if (b.udp_sessions_at_most < a.udp_slots)
            sys.warn("resources acquired: descriptors and automatic source ports allow at most {d} UDP sessions at once, fewer than the {d} session slots max_conns asked for. Each session holds one descriptor and one source port, shared with every other socket in this network namespace", .{ b.udp_sessions_at_most, a.udp_slots });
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
        // The routing policy for new assignments, both slots, for the run.
        const pol = try gpa.create(upstream.Policy);
        pol.* = try upstream.Policy.init(gpa, cfg.servers);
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
            g.setLabel(l);
            g.policy = pol;
            g.first_gid = first;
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

        // One for all workers, and none at all unless a listener has a limit.
        const limited = for (cfg.listeners) |*l| {
            if (l.max_source_ports != null) break true;
        } else false;
        const port_limits = try gpa.alloc(reuse.PortLimit, if (limited) cfg.listeners.len else 0);
        for (cfg.listeners[0..port_limits.len], port_limits) |*l, *p| p.* = .{ .max = l.max_source_ports };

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
            .port_limits = port_limits,
        };
    }
};

/// What the configuration asks each worker to set up (`Plan.estimate`).
pub const Estimate = struct {
    per_worker_tcp_slots: u32,
    per_worker_udp_slots: u32,
    per_worker_buffers: u32,
    workers: u32,

    pub fn tcpSlots(e: Estimate) u64 {
        return @as(u64, e.per_worker_tcp_slots) * e.workers;
    }
    pub fn udpSlots(e: Estimate) u64 {
        return @as(u64, e.per_worker_udp_slots) * e.workers;
    }
    pub fn bufferBytes(e: Estimate, buffer_size: u32) u64 {
        return @as(u64, e.per_worker_buffers) * buffer_size * e.workers;
    }
    /// Descriptors the relays alone need with every slot full: two per TCP
    /// relay, one per UDP session. Listeners, rings and auxiliaries come on
    /// top.
    pub fn descriptorsNeeded(e: Estimate) u64 {
        return 2 * e.tcpSlots() + e.udpSlots();
    }
};

/// What a start actually got: from the running workers, the process's
/// descriptor limit and table, and the namespace's automatic port range.
pub const Acquired = struct {
    workers_running: u32,
    tcp_slots: u64,
    udp_slots: u64,
    buffers: u64,
    /// RLIMIT_NOFILE after raising it to the hard limit.
    nofile: u64,
    /// Open descriptors once the workers run; null when /proc cannot say.
    descriptors_in_use: ?u64,
    /// `net.ipv4.ip_local_port_range`; null when it cannot be read.
    source_ports: ?sys.PortRange,
    /// Check slots held for health checks (#171): a descriptor and a TCP
    /// source port each, in the snapshot above.
    control_slots: u64 = 0,

    pub const Bounds = struct {
        descriptors_free: ?u64,
        /// TCP relays the process can hold at once if nothing else used a
        /// descriptor: a slot and two descriptors each.
        tcp_relays_at_most: u64,
        /// UDP sessions likewise: a slot, a descriptor and an automatic
        /// source port each.
        udp_sessions_at_most: u64,
    };

    pub fn bounds(a: Acquired) Bounds {
        const free = if (a.descriptors_in_use) |used| a.nofile -| used else null;
        // Even without a table snapshot, NOFILE imposes a ceiling; it
        // does not tell us how many descriptors are free.
        const ceiling = free orelse a.nofile;
        var dgram = @min(a.udp_slots, ceiling);
        if (a.source_ports) |r| dgram = @min(dgram, r.count());
        return .{
            .descriptors_free = free,
            .tcp_relays_at_most = @min(a.tcp_slots, ceiling / 2),
            .udp_sessions_at_most = dgram,
        };
    }
};

/// Decide what `cfg` means on `host`, or refuse it. Resolves `workers 0` (one
/// per CPU) in place. Refuses, logging every reason, when two endpoints would
/// claim the same traffic, when there are more workers than a run starts, when
/// `reuseport_steer` cannot hold whatever the kernel says, when `stop_timeout`
/// leaves the drain no room (`boundsHold`), when a listener asks for checks
/// that cannot be funded (`checksFunded`), or when a `max_source_ports` leaves
/// it no port or is not a UDP listener's (`portLimitsHold`).
pub fn compile(cfg: *config.Config, host: Host) Error!Plan {
    if (cfg.workers == 0) cfg.workers = host.cpus;
    var refused = false;
    if (cfg.workers > max_workers) {
        sys.err("workers {d} is more than one run starts ({d})", .{ cfg.workers, max_workers });
        refused = true;
    }
    if (!endpointsDisjoint(cfg)) refused = true;
    for (cfg.listeners) |*l| {
        var assignable = false;
        for (l.servers) |s| assignable = assignable or s.assign;
        if (!assignable and l.servers.len > 0) {
            var buf: [64]u8 = undefined;
            sys.err("listen {s} {s}: every server has assign=off, so no new client could be assigned a backend", .{ @tagName(l.proto), l.label(&buf) });
            refused = true;
        }
    }
    if (!steeringPossible(cfg, cfg.workers, host.cpus)) refused = true;
    if (!boundsHold(cfg)) refused = true;
    if (!checksFunded(cfg)) refused = true;
    if (!portLimitsHold(cfg)) refused = true;
    if (refused) return error.PlanRefused;
    return .{ .cfg = cfg };
}

/// `stop_timeout` against `drain_timeout`, `start_wait` and
/// `udp_reuse_after`; logs why not.
fn boundsHold(cfg: *const config.Config) bool {
    var ok = true;
    const least = @as(u64, cfg.drain_timeout_ms) + stop_room_ms;
    if (cfg.stop_timeout_ms < least) {
        sys.err("stop_timeout {d} ms cannot hold with drain_timeout {d} ms: a stop lets connections drain for drain_timeout and then needs {d} ms to close them, settle and exit, or every stop that uses its drain would be cut short. Give stop_timeout at least {d} ms, or lower drain_timeout", .{ cfg.stop_timeout_ms, cfg.drain_timeout_ms, stop_room_ms, least });
        ok = false;
    }
    if (cfg.start_wait_ms > max_start_wait_ms) {
        sys.err("start_wait {d} ms is more than {d} ms: it is for a previous run's sockets, which the kernel releases within milliseconds of its exit; a longer wait would only hide that something else holds the port", .{ cfg.start_wait_ms, max_start_wait_ms });
        ok = false;
    }
    if (cfg.udp_reuse_after_ms) |ms| if (ms < reuse.min_ms or ms > reuse.max_ms) {
        sys.err("udp_reuse_after {d} ms is outside {d} ms to {d} ms: with none, or too little, a backend's late reply to a client that is gone reaches the client its source port went to; with more, a port is as good as used once", .{ ms, reuse.min_ms, reuse.max_ms });
        ok = false;
    };
    return ok;
}

/// Whether each `max_source_ports` is a UDP listener's and lets it serve; logs
/// why not.
fn portLimitsHold(cfg: *const config.Config) bool {
    var ok = true;
    for (cfg.listeners) |*l| {
        const max = l.max_source_ports orelse continue;
        var lb: [128]u8 = undefined;
        const who = (Endpoint{ .proto = l.proto, .addr = l.addr, .line = l.line }).describe(&lb);
        if (l.proto != .udp) {
            sys.err("{s}: max_source_ports limits a UDP listener's source ports, which rest after each flow; a TCP listener has no such limit. Remove it", .{who});
            ok = false;
        } else if (max == 0) {
            sys.err("{s}: max_source_ports 0 would refuse every flow, for each has a source port of its own. Give it at least 1, or remove it for no limit", .{who});
            ok = false;
        }
    }
    return ok;
}

/// The listeners' `health_min_checks` against their own checks and the
/// checker; logs why not.
fn checksFunded(cfg: *const config.Config) bool {
    var ok = true;
    var funded: u64 = 0;
    var unfunded: u64 = 0;
    for (cfg.listeners) |*l| {
        const n = l.health.min_checks;
        if (!l.health.enabled) {
            if (n == 0) continue;
            var lb: [128]u8 = undefined;
            sys.err("{s}: health_min_checks {d} funds health checks, but the listener has none: add `health on`, or remove it", .{ (Endpoint{ .proto = l.proto, .addr = l.addr, .line = l.line }).describe(&lb), n });
            ok = false;
        } else if (n == 0) {
            unfunded += 1;
        } else funded += @as(u64, n) * @popCount(control.familiesOf(l));
    }
    if (funded + unfunded > health.MAX_IN_FLIGHT) {
        sys.err("the listeners fund {d} check slots in all (health_min_checks for each address family), and {d} unfunded checked listeners keep one check each: more than the {d} checks the health checker keeps in flight", .{ funded, unfunded, health.MAX_IN_FLIGHT });
        ok = false;
    }
    return ok;
}

/// What a run needs of its configured workers before it may serve (#178;
/// standing decision 2026-12-21: full membership for plans relying on fixed
/// capacity, explicit partial-start reporting for the others).
pub const Membership = enum {
    /// Fewer workers than configured may serve, and the start says so.
    partial_permitted,
    /// An evidence build records every worker.
    evidence_build,
    /// `reuseport_steer cpu` gives each worker a fixed slot of the group.
    steering,

    pub fn describe(self: Membership) []const u8 {
        return switch (self) {
            .partial_permitted => "a partial start is permitted",
            .evidence_build => "an evidence build records every worker",
            .steering => "reuseport_steer cpu gives each worker a fixed slot of every steered group",
        };
    }
};

/// Whether the plan relies on fixed capacity, and so on every configured
/// worker.
pub fn membership(cfg: *const config.Config, evidence: bool) Membership {
    if (evidence) return .evidence_build;
    if (cfg.reuseport_steer == .cpu) return .steering;
    return .partial_permitted;
}

test "membership: fixed capacity needs every configured worker, any other plan may start partially" {
    var cfg = config.Config{ .arena = std.heap.ArenaAllocator.init(testing.allocator) };
    defer cfg.arena.deinit();
    try testing.expect(membership(&cfg, false) == .partial_permitted);
    try testing.expect(membership(&cfg, true) == .evidence_build);
    cfg.reuseport_steer = .cpu;
    try testing.expect(membership(&cfg, false) == .steering);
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
        if (a.mappedV4()) |v4| {
            return if (std.mem.allEqual(u8, &v4, 0)) .ipv4_any else .{ .ipv4 = v4 };
        }
        return .{ .ipv6 = .{ .ip = a.ip, .scope = if (a.scoped()) a.scope else 0 } };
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
                !a.addr.scoped() and !b.addr.scoped();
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
        "listen udp [::ffff:0.0.0.0]:53 { server 10.0.0.1:1 }\nlisten udp [::1]:53 { server 10.0.0.2:1 }",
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

test "a stop_timeout that would cut every full drain, and an unbounded start_wait, are refused" {
    const listen = "listen udp 127.0.0.1:1 { server 10.0.0.1:1 }\n";
    try expectRefused("drain_timeout 10s\nstop_timeout 9s\n" ++ listen);
    try expectRefused("stop_timeout 10s\n" ++ listen);
    try expectRefused("drain_timeout 1s\nstop_timeout 1499ms\n" ++ listen);
    try expectRefused("drain_timeout 0\nstop_timeout 0\n" ++ listen);
    try expectRefused("start_wait 10001ms\n" ++ listen);
    // The reuse distance (#187): no reuse at once, and none beyond a day.
    try expectRefused("udp_reuse_after 0\n" ++ listen);
    try expectRefused("udp_reuse_after 999ms\n" ++ listen);
    try expectRefused("udp_reuse_after 86400001ms\n" ++ listen);
    for ([_][]const u8{
        "drain_timeout 1s\nstop_timeout 1500ms\nstart_wait 10s\n" ++ listen,
        // The default leaves room whatever the drain.
        "drain_timeout 0\n" ++ listen,
        "drain_timeout 4294967295ms\nstart_wait 0\n" ++ listen,
    }) |text| {
        var cfg = try compileText(text, .{ .cpus = 4 });
        cfg.deinit();
    }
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

test "the estimate splits max_conns per worker and per transport served" {
    var tcp_only = try compileText("workers 3\nmax_conns 100\nlisten tcp :80 { server 10.0.0.1:1 }", four_cpus);
    defer tcp_only.deinit();
    const e = (Plan{ .cfg = &tcp_only }).estimate();
    try testing.expectEqual(@as(u32, 34), e.per_worker_tcp_slots);
    try testing.expectEqual(@as(u32, 0), e.per_worker_udp_slots);
    try testing.expectEqual(@as(u64, 102), e.tcpSlots());
    try testing.expectEqual(@as(u64, 204), e.descriptorsNeeded());
    // Below 16 a worker still maps 16, so the slots exceed max_conns.
    var both = try compileText("workers 2\nmax_conns 20\nlisten tcp :80 { server 10.0.0.1:1 }\nlisten udp :53 { server 10.0.0.1:1 }", four_cpus);
    defer both.deinit();
    const f = (Plan{ .cfg = &both }).estimate();
    try testing.expectEqual(@as(u64, 32), f.tcpSlots());
    try testing.expectEqual(@as(u64, 32), f.udpSlots());
}

test "acquired bounds follow descriptors and source ports, not the requested slots" {
    const a = Acquired{
        .workers_running = 1,
        .tcp_slots = 4096,
        .udp_slots = 4096,
        .buffers = 256,
        .nofile = 128,
        .descriptors_in_use = 12,
        .source_ports = .{ .lo = 40000, .hi = 40031 },
    };
    const b = a.bounds();
    try testing.expectEqual(@as(u64, 116), b.descriptors_free);
    try testing.expectEqual(@as(u64, 58), b.tcp_relays_at_most);
    try testing.expectEqual(@as(u64, 32), b.udp_sessions_at_most);
    // Plenty of descriptors and ports: the slots bind.
    const roomy = Acquired{ .workers_running = 2, .tcp_slots = 40, .udp_slots = 40, .buffers = 0, .nofile = 1 << 19, .descriptors_in_use = 30, .source_ports = .{ .lo = 32768, .hi = 60999 } };
    try testing.expectEqual(@as(u64, 40), roomy.bounds().tcp_relays_at_most);
    try testing.expectEqual(@as(u64, 40), roomy.bounds().udp_sessions_at_most);
    // Nothing known about /proc: only the limit and the slots bound.
    const blind = Acquired{ .workers_running = 1, .tcp_slots = 10, .udp_slots = 0, .buffers = 0, .nofile = 8, .descriptors_in_use = null, .source_ports = null };
    try testing.expectEqual(null, blind.bounds().descriptors_free);
    try testing.expectEqual(@as(u64, 4), blind.bounds().tcp_relays_at_most);
}

// `max_source_ports` (#167).

test "max_source_ports must leave a UDP listener a port, and means nothing on a TCP one" {
    for ([_][]const u8{
        "listen udp :53 { max_source_ports 0 server 10.0.0.1:1 }",
        "listen tcp :80 { max_source_ports 10 server 10.0.0.1:1 }",
        "listen udp :53 { server 10.0.0.1:1 }\nlisten tcp :80 { max_source_ports 0 server 10.0.0.1:1 }",
    }) |text| expectRefused(text) catch |e| {
        std.debug.print("not refused:\n{s}\n", .{text});
        return e;
    };
}

test "one limit of source ports is shared by all workers, and a run without any has nothing to count" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var stop = std.atomic.Value(bool).init(false);
    var none = try compileText("listen udp :53 { server 10.0.0.1:1 }", four_cpus);
    defer none.deinit();
    try testing.expectEqual(@as(usize, 0), (try (Plan{ .cfg = &none }).share(arena.allocator(), &stop)).port_limits.len);
    var cfg = try compileText("workers 4\nlisten tcp :80 { server 10.0.0.1:1 }\nlisten udp :53 { max_source_ports 1 server 10.0.0.1:1 }\nlisten udp :54 { server 10.0.0.1:1 }", four_cpus);
    defer cfg.deinit();
    // It needs no worker in particular: a partial start keeps the same total.
    try testing.expectEqual(Membership.partial_permitted, membership(&cfg, false));
    const shared = try (Plan{ .cfg = &cfg }).share(arena.allocator(), &stop);
    try testing.expectEqual(@as(usize, 3), shared.port_limits.len);
    for (shared.port_limits, [_]?u32{ null, 1, null }) |*p, max| try testing.expectEqual(max, p.max);
    // Each on cache lines of its own.
    try testing.expect(@intFromPtr(&shared.port_limits[1].used) % std.atomic.cache_line == 0);
    try testing.expect(@sizeOf(reuse.PortLimit) % std.atomic.cache_line == 0);
}

// Control minimum (#171), through `config.parse`, `compile` and the
// acquisition startup makes from the same plan.

test "health_min_checks must fund checks the listener makes and the checker can keep in flight" {
    for ([_][]const u8{
        // the listener makes none
        "listen udp :53 { health_min_checks 2 server 10.0.0.1:1 }",
        // 2 families x 128 slots and one unfunded checked listener: 257 > 256
        "listen udp :53 { health on health_min_checks 128 server 10.0.0.1:1 server [2001:db8::1]:1 }\nlisten tcp :80 { health on server 10.0.0.1:1 }",
        // so do two listeners' together
        "listen udp :53 { health on health_min_checks 128 server 10.0.0.1:1 }\nlisten tcp :80 { health on health_min_checks 129 server 10.0.0.1:1 }",
        "listen udp :53 { health on health_min_checks 4294967295 server 10.0.0.1:1 server [2001:db8::1]:1 }",
    }) |text| expectRefused(text) catch |e| {
        std.debug.print("not refused:\n{s}\n", .{text});
        return e;
    };
    // At the edge: 2 x 127 slots and two unfunded checked listeners are 256.
    var edge = try compileText("listen udp :53 { health on health_min_checks 127 server 10.0.0.1:1 server [2001:db8::1]:1 }\nlisten tcp :80 { health on server 10.0.0.1:1 }\nlisten tcp :81 { health on server 10.0.0.1:1 }", four_cpus);
    edge.deinit();
}

test "what a funded listener asks for is acquired as held sockets that nothing else can bind" {
    if (@import("builtin").target.os.tag != .linux) return error.SkipZigTest;
    var cfg = try compileText("listen udp 127.0.0.1:53 { health on health_min_checks 2 server 127.0.0.1:1 server 127.0.0.1:2 }\nlisten tcp 127.0.0.1:80 { health on server 127.0.0.1:3 }", four_cpus);
    defer cfg.deinit();
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var stop = std.atomic.Value(bool).init(false);
    const run = try (Plan{ .cfg = &cfg }).share(arena.allocator(), &stop);
    var held = try control.Control.init(arena.allocator(), &cfg, run.groups);
    // Planned, not held: nothing is bound until the plan's ports are.
    try testing.expectEqual(@as(u64, 0), held.held());
    held.acquire();
    // One pool, for the first listener's IPv4 checks; the other funds none.
    try testing.expectEqual(@as(usize, 1), held.pools.len);
    const pool = &held.pools[0];
    try testing.expectEqualStrings("udp/127.0.0.1:53", pool.listener);
    try testing.expectEqual(@as(u32, 2), pool.requested());
    try testing.expectEqual(@as(u32, 2), pool.acquired.load(.monotonic));
    try testing.expectEqual(upstream.Unissued.none, pool.unavailableReason());
    try testing.expectEqual(@as(u64, 2), held.held());
    // Each slot is a socket bound to a port of its own, and no other socket
    // can bind that port, with SO_REUSEADDR or without.
    try testing.expect(pool.slots[0].port != pool.slots[1].port);
    for (pool.slots) |slot| {
        try testing.expectEqual(slot.port, (try sys.localAddr(slot.fd)).port);
        for ([_]i32{ 0, 1 }) |shared| {
            const other = try sys.socket(linux.AF.INET, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0);
            defer sys.closeFd(other);
            try sys.setOpt(other, sys.SOL_SOCKET, linux.SO.REUSEADDR, shared);
            try testing.expectError(error.Sys, sys.bind(other, .{ .family = linux.AF.INET, .port = slot.port }));
        }
    }
    // Granted and returned balance, and a returned slot keeps its port.
    const k = pool.take().?;
    const port = pool.slots[k].port;
    try testing.expectEqual(@as(u32, 1), pool.in_use.load(.monotonic));
    pool.give(k);
    try testing.expectEqual(pool.granted.load(.monotonic), pool.returned.load(.monotonic));
    try testing.expectEqual(port, (try sys.localAddr(pool.slots[k].fd)).port);
    // Closing returns the ports to the namespace.
    const ports = [2]u16{ pool.slots[0].port, pool.slots[1].port };
    held.close();
    try testing.expectEqual(@as(u32, 0), pool.acquired.load(.monotonic));
    for (ports) |p| {
        const again = try sys.socket(linux.AF.INET, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0);
        defer sys.closeFd(again);
        try sys.bind(again, .{ .family = linux.AF.INET, .port = p });
    }
}
