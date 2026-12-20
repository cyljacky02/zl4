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
//! Cells (#181). A cell is a set of listeners the operator allows to
//! interfere with each other, with what it asks for: protected work, flow
//! limits, an overload outcome, a recovery policy and a service objective.
//! The plan resolves every listener to exactly one cell, refuses what
//! contradicts itself or what this build cannot keep, and reports the rest
//! as requested, not promised. A listener without a `cell` directive is in
//! the implicit cell `default`: best effort, `overload refuse_new`,
//! `recovery pinned`, which is what zl4 did before cells existed. Nothing
//! enforces a per-cell limit yet, so the report says which resources every
//! cell still shares.
//!
//! Control minimum (#171). `min_checks N` with `protect control` funds a
//! cell's health checks: the start acquires N check slots per address
//! family its checks use (`control.zig`), each a held socket with its own
//! descriptor and TCP source port. The plan refuses a minimum that funds
//! nothing, one smaller than the cell's checked listeners (each keeps a
//! slot), and minima that with every unfunded checked listener's own slot
//! exceed the checker's 256 checks in flight. Acquisition, not the plan,
//! says what is held.

const std = @import("std");
const sys = @import("sys.zig");
const config = @import("config.zig");
const upstream = @import("upstream.zig");
const metrics = @import("metrics.zig");
const wrk = @import("worker.zig");
const udp = @import("udp.zig");
const health = @import("health.zig");
const control = @import("control.zig");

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

/// The cell every listener without a `cell` directive belongs to.
pub const implicit_cell = "default";

pub const Plan = struct {
    cfg: *const config.Config,

    pub fn workers(self: Plan) u32 {
        return self.cfg.workers;
    }

    /// The cell `l` belongs to.
    pub fn cellOf(self: Plan, l: *const config.Listener) *const config.Cell {
        return &self.cfg.cells[l.cell_index];
    }

    /// What the configuration asks each worker to set up, from the
    /// configuration alone. A worker serves every listener, so these are
    /// shared by every cell.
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

    /// Logs each cell, what every cell shares, and the resources requested
    /// and estimated. The same lines for `-t` and a start.
    pub fn report(self: Plan) void {
        const cfg = self.cfg;
        for (cfg.cells, 0..) |*c, i| self.reportCell(c, @intCast(i));
        sys.info("contention: cells are declared, not enforced: every cell shares each worker's connection and session slots, relay buffers and submission queue, the process's descriptors and the network namespace's automatic source ports; the kernel's hash picks each flow's worker, so one worker can refuse a flow while another has room", .{});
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
    }

    fn reportCell(self: Plan, c: *const config.Cell, index: u16) void {
        const cfg = self.cfg;
        var tcp: u32 = 0;
        var dgram: u32 = 0;
        var request_room: u32 = std.math.maxInt(u32);
        for (cfg.listeners) |*l| {
            if (l.cell_index != index) continue;
            switch (l.proto) {
                .tcp => tcp += 1,
                .udp => {
                    dgram += 1;
                    // A wildcard listener keeps room in each buffer for the
                    // destination's packet info (pktinfo.zig), so the cell
                    // says what its most constrained listener relays whole.
                    request_room = @min(request_room, udp.requestRoom(cfg.buffer_size, .of(l.proto, l.addr)));
                },
            }
        }
        var pb: [32]u8 = undefined;
        const protects = protectList(c.protect, &pb);
        sys.info("cell {s}{s}: {d} listener(s), {d} tcp and {d} udp; guarantee {s}, overload {s}, recovery {s}, protects {s}", .{
            c.name,
            if (c.implicit) " (implicit: every listener without a `cell` directive)" else "",
            tcp + dgram,
            tcp,
            dgram,
            @tagName(c.guarantee),
            @tagName(c.overload),
            @tagName(c.recovery),
            protects,
        });
        var mb: [24]u8 = undefined;
        sys.info("cell {s} limits: max_flows={s} min_flows={d}; requested only: this build reserves and enforces no per-cell limit", .{
            c.name, if (c.max_flows) |m| std.mem.print(&mb, "{d}", .{m}) catch "?" else "none", c.min_flows,
        });
        if (c.min_checks > 0) {
            const fams = control.familiesOf(cfg, index);
            sys.info("cell {s} control: min_checks={d} for each address family its checks use ({s}{s}{s}), {d} check slots in all; funded only by what the start acquires: each slot is a socket held for the run, one descriptor and one TCP source port that only this cell's checks use; a funded check ends with a reset, so its port is never left in TIME_WAIT", .{
                c.name,                                       c.min_checks,
                if (fams & 1 != 0) "ipv4" else "",            if (fams == 3) "," else "",
                if (fams & 2 != 0) "ipv6" else "",            @as(u64, c.min_checks) * @popCount(fams),
            });
        } else if (c.protect.control) {
            sys.info("cell {s} control: protect control without min_checks funds nothing: its checks take free descriptors and source ports like any other socket", .{c.name});
        }
        if (c.deadline_ms != null or c.burst != null or c.link_rate != null) {
            var db: [24]u8 = undefined;
            var bb: [24]u8 = undefined;
            var rb: [24]u8 = undefined;
            const deadline = if (c.deadline_ms) |d| std.mem.print(&db, "{d}ms", .{d}) catch "?" else "none";
            const burst = if (c.burst) |b| std.mem.print(&bb, "{d}", .{b}) catch "?" else "none";
            const rate = if (c.link_rate) |r| std.mem.print(&rb, "{d}", .{r}) catch "?" else "unknown";
            // `compile` refused a burst the declared rate cannot carry, so
            // a declared rate here fits; it is still not a verified bound.
            if (c.link_rate == null) {
                sys.info("cell {s} objective: deadline={s} burst={s} link_rate={s} status=unverified; the link rate is unknown, so no bound follows and the cell is served best effort", .{ c.name, deadline, burst, rate });
            } else {
                sys.info("cell {s} objective: deadline={s} burst={s} link_rate={s} status=declared; the link rate is the operator's declaration, which zl4 does not measure, so the objective is not a bound zl4 verified and the cell is served best effort", .{ c.name, deadline, burst, rate });
            }
        }
        const e = self.estimate();
        if (dgram > 0) {
            sys.info("cell {s} enforced by zl4, shared with every other cell: {d} connection and {d} session slots per worker; whole datagrams up to {d} bytes from clients and {d} from servers, at most {d} in flight per session", .{
                c.name, e.per_worker_tcp_slots, e.per_worker_udp_slots, request_room, udp.replyRoom(cfg.buffer_size), udp.MAX_INFLIGHT,
            });
        } else {
            sys.info("cell {s} enforced by zl4, shared with every other cell: {d} connection and {d} session slots per worker", .{
                c.name, e.per_worker_tcp_slots, e.per_worker_udp_slots,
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
        sys.info("resources acquired: workers={d}/{d} tcp_slots={d} udp_slots={d} buffers={d} nofile={d} descriptors_in_use={s} descriptors_free={s} tcp_relays_at_most={d} udp_sessions_at_most={d} source_ports={s} source_port_count={s} descriptor_ceiling={s} control_check_slots={d}; before stats and unfunded probes; the descriptors and source ports are shared by every cell, and the source ports with every socket in this network namespace: none is reserved but the control check slots held for funded cells' checks", .{
            a.workers_running, self.cfg.workers,     a.tcp_slots,            a.udp_slots, a.buffers, a.nofile, in_use,
            free,              b.tcp_relays_at_most, b.udp_sessions_at_most, ports,       nports,    basis,
            a.control_slots,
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
    /// Check slots the funded cells hold (#171): a descriptor and a TCP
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

fn protectList(p: config.Protect, buf: *[32]u8) []const u8 {
    var n: usize = 0;
    inline for (.{ "data", "control", "recovery" }) |name| {
        if (@field(p, name)) {
            if (n > 0) {
                buf[n] = ',';
                n += 1;
            }
            @memcpy(buf[n..][0..name.len], name);
            n += name.len;
        }
    }
    return if (n == 0) "nothing" else buf[0..n];
}

/// Decide what `cfg` means on `host`, or refuse it. Resolves `workers 0` (one
/// per CPU) in place, and each listener to its cell, adding the implicit cell
/// when a listener names none. Refuses, logging every reason, when two
/// endpoints would claim the same traffic, when there are more workers than a
/// run starts, when `reuseport_steer` cannot hold whatever the kernel says,
/// or when the cells contradict themselves or ask for what this build cannot
/// keep (`cellsHold`).
pub fn compile(cfg: *config.Config, host: Host) Error!Plan {
    if (cfg.workers == 0) cfg.workers = host.cpus;
    var refused = false;
    if (cfg.workers > max_workers) {
        sys.err("workers {d} is more than one run starts ({d})", .{ cfg.workers, max_workers });
        refused = true;
    }
    if (!endpointsDisjoint(cfg)) refused = true;
    if (!steeringPossible(cfg, cfg.workers, host.cpus)) refused = true;
    if (!(cellsHold(cfg) catch {
        sys.err("out of memory resolving the cells", .{});
        return error.PlanRefused;
    })) refused = true;
    if (refused) return error.PlanRefused;
    return .{ .cfg = cfg };
}

/// Resolves every listener to exactly one cell and checks each cell's
/// requests; logs every reason it refuses. Refused: a name declared twice or
/// reserved for the implicit cell, a listener naming two cells or an
/// undeclared one, a cell with no listener, a minimum above its own maximum,
/// minima that together exceed `max_conns`, an objective the declared link
/// cannot carry, and what this build cannot keep: `guarantee enforced`, any
/// overload outcome but `refuse_new`, any recovery but `pinned`.
fn cellsHold(cfg: *config.Config) std.mem.Allocator.Error!bool {
    const alloc = cfg.arena.allocator();
    const declared = cfg.cells;
    var ok = true;
    const members = try alloc.alloc(u32, declared.len);
    @memset(members, 0);
    const twice = try alloc.alloc(bool, declared.len);
    @memset(twice, false);

    for (declared, 0..) |*c, i| {
        if (std.mem.eql(u8, c.name, implicit_cell)) {
            sys.err("cell {s} (line {d}): `{s}` names the implicit cell, which holds every listener without a `cell` directive. Give this cell another name", .{ c.name, c.line, implicit_cell });
            ok = false;
        }
        for (declared[0..i]) |*prev| {
            if (!std.mem.eql(u8, prev.name, c.name)) continue;
            sys.err("cell {s} is declared twice (lines {d} and {d}): a cell has one declaration", .{ c.name, prev.line, c.line });
            twice[i] = true;
            ok = false;
            break;
        }
    }

    var unassigned = false;
    for (cfg.listeners) |*l| {
        var lb: [128]u8 = undefined;
        const who = (Endpoint{ .proto = l.proto, .addr = l.addr, .line = l.line }).describe(&lb);
        if (l.cell_also.len > 0) {
            sys.err("{s} names two cells, {s} and {s}: a listener belongs to exactly one cell", .{ who, l.cell, l.cell_also });
            ok = false;
        }
        if (l.cell.len == 0) {
            unassigned = true;
            l.cell_index = @intCast(declared.len);
            continue;
        }
        for (declared, 0..) |*c, i| {
            if (!std.mem.eql(u8, c.name, l.cell)) continue;
            l.cell_index = @intCast(i);
            members[i] += 1;
            break;
        } else {
            sys.err("{s} names cell {s}, which is not declared: add a `cell {s} {{ }}` block or remove the directive", .{ who, l.cell, l.cell });
            ok = false;
        }
    }

    var minima: u64 = 0;
    for (declared, members, twice) |*c, n, dup| {
        if (dup) continue;
        // A cell only some listener names second is that listener's
        // contradiction, already said, not an empty cell.
        const named_second = for (cfg.listeners) |*l| {
            if (std.mem.eql(u8, l.cell_also, c.name)) break true;
        } else false;
        if (n == 0 and !named_second) {
            sys.err("cell {s} (line {d}) has no listener: its requests would protect nothing. Name it in a listen block with `cell {s}`, or remove it", .{ c.name, c.line, c.name });
            ok = false;
        }
        if (!cellRequestsHold(c)) ok = false;
        minima += c.min_flows;
    }
    if (!controlFunded(cfg, declared, twice)) ok = false;
    if (minima > cfg.max_conns) {
        sys.err("the cells ask to keep room for {d} flows in all (min_flows), more than max_conns {d} lets the process hold at once: those minima cannot all be met", .{ minima, cfg.max_conns });
        ok = false;
    }

    if (unassigned) {
        const all = try alloc.alloc(config.Cell, declared.len + 1);
        @memcpy(all[0..declared.len], declared);
        all[declared.len] = .{ .name = implicit_cell, .implicit = true };
        cfg.cells = all;
    }
    return ok;
}

/// The cells' Control minima against their listeners and the checker; logs
/// why not. Run before the implicit cell exists, so a listener with
/// `cell_index == declared.len` is in it, and it funds nothing.
fn controlFunded(cfg: *const config.Config, declared: []const config.Cell, twice: []const bool) bool {
    var ok = true;
    var funded: u64 = 0;
    var unfunded: u64 = 0;
    for (cfg.listeners) |*l| {
        if (!l.health.enabled) continue;
        if (l.cell_index >= declared.len or declared[l.cell_index].min_checks == 0) unfunded += 1;
    }
    for (declared, twice, 0..) |*c, dup, i| {
        if (dup or c.min_checks == 0) continue;
        if (!c.protect.control) {
            sys.err("cell {s}: min_checks funds the cell's health checks, which it does not protect: add `protect control`, or remove min_checks", .{c.name});
            ok = false;
        }
        var checked: u32 = 0;
        for (cfg.listeners) |*l| {
            if (l.cell_index == i and l.health.enabled) checked += 1;
        }
        if (checked == 0) {
            sys.err("cell {s}: min_checks {d} funds health checks, but no listener of the cell has `health on`: the slots would check nothing", .{ c.name, c.min_checks });
            ok = false;
        } else if (c.min_checks < checked) {
            sys.err("cell {s}: min_checks {d} is fewer than its {d} checked listeners: each keeps one of the cell's check slots, so no listener queues behind another", .{ c.name, c.min_checks, checked });
            ok = false;
        }
        funded += @as(u64, c.min_checks) * @popCount(control.familiesOf(cfg, @intCast(i)));
    }
    if (funded + unfunded > health.MAX_IN_FLIGHT) {
        sys.err("the cells fund {d} check slots in all (min_checks per address family), and {d} unfunded checked listeners keep one check each: more than the {d} checks the health checker keeps in flight", .{ funded, unfunded, health.MAX_IN_FLIGHT });
        ok = false;
    }
    return ok;
}

/// One cell's own requests, judged alone; logs why not.
fn cellRequestsHold(c: *const config.Cell) bool {
    var ok = true;
    if (c.max_flows) |max| {
        if (c.min_flows > max) {
            sys.err("cell {s}: min_flows {d} is more than its max_flows {d}", .{ c.name, c.min_flows, max });
            ok = false;
        }
    }
    if (c.guarantee != .best_effort) {
        sys.err("cell {s}: guarantee {s} is not supported: this build enforces no per-cell limit, and every cell shares each worker's slots, buffers and submission queue, the process's descriptors and the namespace's source ports. `guarantee best_effort` reports the requests without promising them", .{ c.name, @tagName(c.guarantee) });
        ok = false;
    }
    if (c.overload != .refuse_new) {
        sys.err("cell {s}: overload {s} is not supported: the one overload outcome this build has is refuse_new (a new flow without room is refused and counted, and established flows carry on); another needs an approved policy", .{ c.name, @tagName(c.overload) });
        ok = false;
    }
    if (c.recovery != .pinned) {
        sys.err("cell {s}: recovery {s} is not supported: zl4 keeps an established flow on its backend (pinned), and health decides only new assignments; moving existing flows is a migration policy that is not approved", .{ c.name, @tagName(c.recovery) });
        ok = false;
    }
    if (c.burst != null and c.deadline_ms == null) {
        sys.err("cell {s}: burst needs a deadline: it is the bytes to deliver within one", .{c.name});
        ok = false;
    }
    if (c.burst != null and c.deadline_ms != null and c.link_rate != null) {
        const burst = c.burst.?;
        const deadline = c.deadline_ms.?;
        const rate = c.link_rate.?;
        const fit = fitsInDeadline(rate, deadline);
        if (burst > fit) {
            sys.err("cell {s}: burst {d} bytes cannot arrive within deadline {d}ms at the declared link_rate {d} bit/s: at most {d} bytes fit. Lower the burst, lengthen the deadline or declare the real rate", .{ c.name, burst, deadline, rate, fit });
            ok = false;
        }
    }
    return ok;
}

/// Bytes a link of `rate` bits per second carries in `deadline_ms`, before
/// any header.
pub fn fitsInDeadline(rate: u64, deadline_ms: u32) u64 {
    const bytes = @as(u128, rate) * deadline_ms / 8000;
    return std.math.cast(u64, bytes) orelse std.math.maxInt(u64);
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

// Cells (#181), through the same `config.parse` and `compile` as main.

test "an existing configuration is one implicit cell with today's behaviour" {
    var cfg = try compileText("listen tcp :80 { server 10.0.0.1:1 }\nlisten udp :53 { server 10.0.0.1:1 }", four_cpus);
    defer cfg.deinit();
    try testing.expectEqual(@as(usize, 1), cfg.cells.len);
    const c = cfg.cells[0];
    try testing.expect(c.implicit);
    try testing.expectEqualStrings("default", c.name);
    try testing.expectEqual(config.Guarantee.best_effort, c.guarantee);
    try testing.expectEqual(config.Overload.refuse_new, c.overload);
    try testing.expectEqual(config.Recovery.pinned, c.recovery);
    try testing.expectEqual(config.Protect{}, c.protect);
    try testing.expectEqual(@as(?u32, null), c.max_flows);
    try testing.expectEqual(@as(u32, 0), c.min_flows);
    for (cfg.listeners) |l| try testing.expectEqual(@as(u16, 0), l.cell_index);
}

test "each listener resolves to its declared cell, and one without a directive to the implicit cell" {
    var cfg = try compileText(
        \\cell dns_a { protect data }
        \\cell dns_b { protect data max_flows 64 }
        \\cell app { protect data protect control min_flows 8 }
        \\listen udp 127.0.0.1:53 { cell dns_a server 10.0.0.1:1 }
        \\listen udp 127.0.0.2:53 { cell dns_b server 10.0.0.2:1 }
        \\listen tcp 127.0.0.1:80 { cell app server 10.0.0.3:1 }
        \\listen udp 127.0.0.1:80 { cell app server 10.0.0.3:1 }
        \\listen tcp 127.0.0.1:81 { server 10.0.0.4:1 }
    , four_cpus);
    defer cfg.deinit();
    const plan = Plan{ .cfg = &cfg };
    const want = [_][]const u8{ "dns_a", "dns_b", "app", "app", "default" };
    for (cfg.listeners, want) |*l, name| try testing.expectEqualStrings(name, plan.cellOf(l).name);
    try testing.expectEqual(@as(usize, 4), cfg.cells.len);
    try testing.expect(cfg.cells[3].implicit);
    try testing.expectEqual(@as(?u32, 64), cfg.cells[1].max_flows);
    try testing.expect(cfg.cells[2].protect.data and cfg.cells[2].protect.control and !cfg.cells[2].protect.recovery);
}

test "contradictory ownership is refused before anything is bound" {
    for ([_][]const u8{
        // a listener in two cells
        "cell a {}\ncell b {}\nlisten udp :53 { cell a cell b server 10.0.0.1:1 }",
        // an undeclared cell
        "listen udp :53 { cell nope server 10.0.0.1:1 }",
        // one name declared twice
        "cell a {}\ncell a { max_flows 8 }\nlisten udp :53 { cell a server 10.0.0.1:1 }",
        // a cell nobody is in
        "cell a {}\ncell idle {}\nlisten udp :53 { cell a server 10.0.0.1:1 }",
        // the implicit cell's name
        "cell default {}\nlisten udp :53 { cell default server 10.0.0.1:1 }",
    }) |text| expectRefused(text) catch |e| {
        std.debug.print("not refused:\n{s}\n", .{text});
        return e;
    };
}

test "unsatisfiable minima and guarantees this build cannot keep are refused" {
    for ([_][]const u8{
        "cell a { min_flows 100 max_flows 10 }\nlisten udp :53 { cell a server 10.0.0.1:1 }",
        // 200 + 200 > max_conns 256
        "max_conns 256\ncell a { min_flows 200 }\ncell b { min_flows 200 }\nlisten udp :53 { cell a server 10.0.0.1:1 }\nlisten tcp :80 { cell b server 10.0.0.1:1 }",
        "cell a { guarantee enforced }\nlisten udp :53 { cell a server 10.0.0.1:1 }",
        "cell a { overload shed }\nlisten udp :53 { cell a server 10.0.0.1:1 }",
        "cell a { overload queue }\nlisten udp :53 { cell a server 10.0.0.1:1 }",
        "cell a { recovery move }\nlisten udp :53 { cell a server 10.0.0.1:1 }",
        // 387,600 bytes cannot cross a declared 1 Mibit/s link in 500 ms
        "cell a { link_rate 1024k deadline 500ms burst 387600 }\nlisten udp :53 { cell a server 10.0.0.1:1 }",
        "cell a { burst 64k }\nlisten udp :53 { cell a server 10.0.0.1:1 }",
    }) |text| expectRefused(text) catch |e| {
        std.debug.print("not refused:\n{s}\n", .{text});
        return e;
    };
    // At the edge: minima equal to max_conns, and a burst that just fits.
    var cfg = try compileText("max_conns 256\ncell a { min_flows 128 }\ncell b { min_flows 128 }\nlisten udp :53 { cell a server 10.0.0.1:1 }\nlisten tcp :80 { cell b server 10.0.0.1:1 }", four_cpus);
    cfg.deinit();
    var fits = try compileText("cell a { link_rate 1024k deadline 500ms burst 65536 }\nlisten udp :53 { cell a server 10.0.0.1:1 }", four_cpus);
    fits.deinit();
}

test "an objective on an unknown link rate is served best effort, not refused" {
    var cfg = try compileText("cell a { deadline 500ms burst 10m }\nlisten udp :53 { cell a server 10.0.0.1:1 }", four_cpus);
    defer cfg.deinit();
    try testing.expectEqual(@as(?u64, null), cfg.cells[0].link_rate);
    try testing.expectEqual(@as(u64, 65536), fitsInDeadline(1024 * 1024, 500));
    try testing.expectEqual(@as(u64, 655360), fitsInDeadline(10 * 1024 * 1024, 500));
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

// Control minimum (#171), through `config.parse`, `compile` and the
// acquisition startup makes from the same plan.

test "a Control minimum must fund protected checks that the checker can keep in flight" {
    for ([_][]const u8{
        // funds checks the cell does not protect
        "cell c { min_checks 2 }\nlisten udp :53 { cell c health on server 10.0.0.1:1 server 10.0.0.2:1 }",
        // no listener of the cell is checked
        "cell c { protect control min_checks 2 }\nlisten udp :53 { cell c server 10.0.0.1:1 }",
        // fewer slots than checked listeners, each of which keeps one
        "cell c { protect control min_checks 1 }\nlisten udp :53 { cell c health on server 10.0.0.1:1 }\nlisten udp :54 { cell c health on server 10.0.0.1:2 }",
        // 2 families x 128 slots and one unfunded checked listener: 257 > 256
        "cell c { protect control min_checks 128 }\nlisten udp :53 { cell c health on server 10.0.0.1:1 server [2001:db8::1]:1 }\nlisten tcp :80 { health on server 10.0.0.1:1 }",
    }) |text| expectRefused(text) catch |e| {
        std.debug.print("not refused:\n{s}\n", .{text});
        return e;
    };
    // At the edge: 2 x 127 slots and two unfunded checked listeners are 256.
    var edge = try compileText("cell c { protect control min_checks 127 }\nlisten udp :53 { cell c health on server 10.0.0.1:1 server [2001:db8::1]:1 }\nlisten tcp :80 { health on server 10.0.0.1:1 }\nlisten tcp :81 { health on server 10.0.0.1:1 }", four_cpus);
    edge.deinit();
    // `protect control` alone stays a request that funds nothing.
    var bare = try compileText("cell c { protect control }\nlisten udp :53 { cell c health on server 10.0.0.1:1 }", four_cpus);
    defer bare.deinit();
    try testing.expectEqual(@as(u32, 0), bare.cells[0].min_checks);
}

test "what a funded cell declares is acquired as held sockets that nothing else can bind" {
    if (@import("builtin").target.os.tag != .linux) return error.SkipZigTest;
    var cfg = try compileText("cell c { protect control min_checks 2 }\nlisten udp 127.0.0.1:53 { cell c health on server 127.0.0.1:1 server 127.0.0.1:2 }\nlisten tcp 127.0.0.1:80 { health on server 127.0.0.1:3 }", four_cpus);
    defer cfg.deinit();
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var held = try control.Control.acquire(arena.allocator(), &cfg);
    // One pool, for the funded cell's IPv4 checks; the implicit cell has none.
    try testing.expectEqual(@as(usize, 1), held.pools.len);
    const pool = &held.pools[0];
    try testing.expectEqualStrings("c", pool.cell_name);
    try testing.expectEqual(@as(u32, 2), pool.requested());
    try testing.expectEqual(@as(u32, 2), pool.acquired.load(.monotonic));
    try testing.expectEqual(upstream.Unissued.none, pool.unavailableReason());
    try testing.expectEqual(@as(u64, 2), held.held());
    // Each slot is a socket bound to a port of its own, and no other socket
    // can bind that port, with SO_REUSEADDR or without.
    try testing.expect(pool.slots[0].port != pool.slots[1].port);
    for (pool.slots) |slot| {
        try testing.expectEqual(slot.port, (try sys.localAddr(slot.fd)).port);
        for ([_]i32{ 0, 1 }) |reuse| {
            const other = try sys.socket(linux.AF.INET, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0);
            defer sys.closeFd(other);
            try sys.setOpt(other, sys.SOL_SOCKET, linux.SO.REUSEADDR, reuse);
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
