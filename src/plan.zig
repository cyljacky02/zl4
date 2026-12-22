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
//! `recovery pinned`, which is what zl4 did before cells existed, and its
//! requests are reported, not enforced.
//!
//! Enforced cells (#182). A cell with `guarantee enforced` opts into
//! hierarchical admission (budget.zig) inside one envelope, which the plan
//! states and outside which it refuses: UDP listeners only; per-worker
//! `max_buffers`, `min_buffers`, `max_pending` and `max_bytes`, flow limits
//! `flow_max_pending` and `flow_max_bytes`, and per-listener `max_buffers`,
//! `max_pending` and `max_bytes`. Send limits require `overload shed`.
//! There is a process-wide `max_flows`
//! counting retiring and replacement bindings; no `min_flows`; a reserve only
//! in a run without TCP listeners, because a TCP receive is never deferred.
//! A configuration without an enforced cell compiles and runs as before.
//!
//! Control minimum (#171). `min_checks N` with `protect control` funds a
//! cell's health checks: the start acquires N check slots per address
//! family its checks use (`control.zig`), each a held socket with its own
//! descriptor and TCP source port. The plan refuses a minimum that funds
//! nothing, one smaller than the cell's checked listeners (each keeps a
//! slot), and minima that with every unfunded checked listener's own slot
//! exceed the checker's 256 checks in flight. Acquisition, not the plan,
//! says what is held.
//!
//! Recovery minimum (#173). `min_moves N` with `protect recovery` would fund
//! a cell's UDP binding replacements: the start acquires N reservations on
//! each worker (`recovery.zig`). The product moves no flow, so its plan
//! refuses `min_moves`, as it refuses `recovery move`. A build that does
//! (`Host.moves_flows`) refuses a minimum without `protect recovery`, one in
//! a cell with no UDP listener that has a second server to move to, and
//! minima that would leave a worker no session slot, too few submission
//! entries or, in an enforced cell, no flow credit for Data.

const std = @import("std");
const sys = @import("sys.zig");
const config = @import("config.zig");
const upstream = @import("upstream.zig");
const metrics = @import("metrics.zig");
const wrk = @import("worker.zig");
const udp = @import("udp.zig");
const health = @import("health.zig");
const control = @import("control.zig");
const budget = @import("budget.zig");
const recovery = @import("recovery.zig");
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
    /// Whether the build that runs there moves flows (`cellsHold`).
    moves_flows: bool = recovery.moves_flows,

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
        self.reportContention();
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
        const max_flows = if (c.max_flows) |m| std.mem.print(&mb, "{d}", .{m}) catch "?" else "none";
        if (c.guarantee == .enforced) {
            sys.info("cell {s} limits: max_flows={s} min_flows={d}; enforced: max_flows is process-wide and counts every binding from before its socket exists until its slot is free, retiring and replacement bindings included; a new flow above it is refused (zl4_udp_flows_refused reason cell_flows) and a move deferred", .{ c.name, max_flows, c.min_flows });
            if (c.max_retiring != null or c.flow_max_retiring != null) {
                var rb: [24]u8 = undefined;
                var fb: [24]u8 = undefined;
                sys.info("cell {s} retiring limits enforced on each worker: max_retiring={s} flow_max_retiring={s}; a replaced or closed binding retires until its last completion, and a move that would retire one more than either limit waits: deferred (zl4_udp_moves_refused reason retiring, zl4_cell_moves_deferred by scope), its flow keeping its binding and its datagram dropped. New flows are not refused for it", .{
                    c.name,
                    if (c.max_retiring) |m| std.mem.print(&rb, "{d}", .{m}) catch "?" else "none",
                    if (c.flow_max_retiring) |m| std.mem.print(&fb, "{d}", .{m}) catch "?" else "none",
                });
            }
            if (c.max_source_ports) |m|
                sys.info("cell {s} source ports enforced on each worker: max_source_ports={d}; while its open flows, its retiring bindings and the ports of its ended flows that still rest (udp_reuse_after) have that many, its new flows are refused and its moves deferred (reason reuse_distance), and the other ports are left to other cells", .{ c.name, m });
            if (c.overload == .shed) self.reportBudgets(c, index);
        } else {
            sys.info("cell {s} limits: max_flows={s} min_flows={d}; requested only: a best_effort cell reserves and enforces no per-cell limit", .{ c.name, max_flows, c.min_flows });
        }
        if (c.min_checks > 0) {
            const fams = control.familiesOf(cfg, index);
            sys.info("cell {s} control: min_checks={d} for each address family its checks use ({s}{s}{s}), {d} check slots in all; funded only by what the start acquires: each slot is a socket held for the run, one descriptor and one TCP source port that only this cell's checks use; a funded check ends with a reset, so its port is never left in TIME_WAIT", .{
                c.name,                            c.min_checks,
                if (fams & 1 != 0) "ipv4" else "", if (fams == 3) "," else "",
                if (fams & 2 != 0) "ipv6" else "", @as(u64, c.min_checks) * @popCount(fams),
            });
        } else if (c.protect.control) {
            sys.info("cell {s} control: protect control without min_checks funds nothing: its checks take free descriptors and source ports like any other socket", .{c.name});
        }
        if (c.min_moves > 0) {
            sys.info("cell {s} recovery: min_moves={d} on each of {d} workers, {d} reservations in all, funded only by what the start acquires: each is a session slot off its worker's free list, a UDP socket on its own source port for each address family of the cell's servers, {d} submission entries ordinary work leaves free{s}. A replacement uses one or is deferred (zl4_udp_moves_refused reason recovery), never Data's capacity", .{
                c.name, c.min_moves, cfg.workers, @as(u64, c.min_moves) * cfg.workers, recovery.SQ_ENTRIES, if (c.guarantee == .enforced) " and one of its max_flows credits" else "",
            });
        } else if (c.protect.recovery) {
            sys.info("cell {s} recovery: protect recovery alone funds nothing: a replacement would take a free session slot, descriptor, source port and submission room like any new flow", .{c.name});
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

    /// What an enforced cell's budgets bind, per worker, and its listeners'.
    fn reportBudgets(self: Plan, c: *const config.Cell, index: u16) void {
        const cfg = self.cfg;
        var bb: [24]u8 = undefined;
        var pb: [24]u8 = undefined;
        var fb: [24]u8 = undefined;
        var bytes: [24]u8 = undefined;
        var flow_bytes: [24]u8 = undefined;
        sys.info("cell {s} budgets enforced on each worker: max_buffers={s} min_buffers={d} max_pending={s} flow_max_pending={s} max_bytes={s} flow_max_bytes={s} (pending payload bytes, including retiring sends), of {d} relay buffers of {d} bytes; new and established UDP traffic in either direction: a datagram exceeding a flow, listener, cell or reserve budget is shed whole before it is queued (zl4_udp_rejected reason budget, zl4_cell_shed by scope and kind), an empty one counting as an operation; each send is released once, by its own completion, retiring flows included; nothing waits", .{
            c.name,
            if (c.max_buffers) |m| std.mem.print(&bb, "{d}", .{m}) catch "?" else "none",
            c.min_buffers,
            if (c.max_pending) |m| std.mem.print(&pb, "{d}", .{m}) catch "?" else "none",
            std.mem.print(&fb, "{d}", .{c.flow_max_pending orelse udp.MAX_INFLIGHT}) catch "?",
            if (c.max_bytes) |m| std.mem.print(&bytes, "{d}", .{m}) catch "?" else "none",
            if (c.flow_max_bytes) |m| std.mem.print(&flow_bytes, "{d}", .{m}) catch "?" else "none",
            cfg.buffers,
            cfg.buffer_size,
        });
        for (cfg.listeners) |*l| {
            if (l.cell_index != index or (l.max_buffers == null and l.max_pending == null and l.max_bytes == null)) continue;
            var lb: [64]u8 = undefined;
            var lbb: [24]u8 = undefined;
            var lpb: [24]u8 = undefined;
            sys.info("cell {s} listener udp {s} budgets enforced on each worker: max_buffers={s} max_pending={s} max_bytes={s}, within the cell's", .{
                c.name,
                l.label(&lb),
                if (l.max_buffers) |m| std.mem.print(&lbb, "{d}", .{m}) catch "?" else "none",
                if (l.max_pending) |m| std.mem.print(&lpb, "{d}", .{m}) catch "?" else "none",
                if (l.max_bytes) |m| std.mem.print(&bytes, "{d}", .{m}) catch "?" else "none",
            });
        }
    }

    fn reportContention(self: Plan) void {
        const cfg = self.cfg;
        var enforced: usize = 0;
        var reserve: u64 = 0;
        for (cfg.cells) |*c| {
            if (c.guarantee == .enforced) enforced += 1;
            reserve += c.min_buffers;
        }
        if (enforced == 0) {
            sys.info("contention: cells are declared, not enforced: every cell shares each worker's connection and session slots, relay buffers and submission queue, the process's descriptors and the network namespace's automatic source ports; the kernel's hash picks each flow's worker, so one worker can refuse a flow while another has room", .{});
            return;
        }
        sys.info("contention: {d} enforced cell(s) hold their buffers and UDP sends within their budgets on each worker and their flows within max_flows; best_effort cells are bounded by no budget of their own, nor is a cell with no send or buffer limit. Isolation is between listeners of different cells: clients of one UDP listener share its socket and can delay or lose each other's replies. Every cell still shares each worker's connection and session slots and submission queue, the process's descriptors and the network namespace's automatic source ports, and the kernel's hash picks each flow's worker; a buffer the kernel picks for a datagram that is then shed is back at the next flush; kernel socket and queue memory is not charged", .{enforced});
        if (reserve > 0)
            sys.info("contention: reserves keep {d} of each worker's {d} relay buffers for the cells that declared min_buffers: every UDP holder explicitly allows whole-datagram prequeue shedding, including established traffic in best_effort cells", .{ reserve, cfg.buffers });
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
        sys.info("resources acquired: workers={d}/{d} tcp_slots={d} udp_slots={d} buffers={d} nofile={d} descriptors_in_use={s} descriptors_free={s} tcp_relays_at_most={d} udp_sessions_at_most={d} source_ports={s} source_port_count={s} descriptor_ceiling={s} control_check_slots={d} recovery_reservations={d}; after the listeners and any stats endpoint are bound, before unfunded probes; the descriptors and source ports are shared by every cell, and the source ports with every socket in this network namespace: none is reserved but the control check slots held for funded cells' checks and the recovery reservations held for their binding replacements", .{
            a.workers_running,       self.cfg.workers,     a.tcp_slots,            a.udp_slots, a.buffers, a.nofile, in_use,
            free,                    b.tcp_relays_at_most, b.udp_sessions_at_most, ports,       nports,    basis,    a.control_slots,
            a.recovery_reservations,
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
            .budgets = try self.budgets(gpa),
            .recovery = try recovery.plan(gpa, cfg),
        };
    }

    /// The budgets the workers apply (budget.zig): inactive, allocating
    /// nothing, unless some cell is enforced. One ledger per planned worker.
    pub fn budgets(self: Plan, gpa: std.mem.Allocator) std.mem.Allocator.Error!budget.Budgets {
        const cfg = self.cfg;
        for (cfg.cells) |*c| {
            if (c.guarantee == .enforced) break;
        } else return .{};
        const cells = try gpa.alloc(budget.CellLimits, cfg.cells.len);
        var nreserving: usize = 0;
        var flow_limits = false;
        for (cfg.cells, cells) |*c, *out| {
            const enforced = c.guarantee == .enforced;
            out.* = if (!enforced) .{} else .{
                .enforced = true,
                .max_buffers = c.max_buffers,
                .min_buffers = c.min_buffers,
                .max_pending = c.max_pending,
                .max_bytes = c.max_bytes,
                .track_flow = c.flow_max_pending != null or c.flow_max_bytes != null or c.flow_max_retiring != null,
                .flow_sends = c.flow_max_pending != null or c.flow_max_bytes != null,
                .flow_max_bytes = c.flow_max_bytes,
                .flow_max_pending = c.flow_max_pending orelse udp.MAX_INFLIGHT,
                .max_flows = c.max_flows,
                .max_retiring = c.max_retiring,
                .flow_max_retiring = c.flow_max_retiring,
                .max_source_ports = c.max_source_ports,
            };
            if (out.min_buffers > 0) nreserving += 1;
            if (out.track_flow) flow_limits = true;
        }
        const reserving = try gpa.alloc(u16, nreserving);
        var k: usize = 0;
        for (cells, 0..) |c, i| {
            if (c.min_buffers == 0) continue;
            reserving[k] = @intCast(i);
            k += 1;
        }
        const listeners = try gpa.alloc(budget.ListenerLimits, cfg.listeners.len);
        for (cfg.listeners, listeners) |*l, *out| out.* = .{
            .cell = l.cell_index,
            .enforced = cells[l.cell_index].enforced,
            .max_buffers = l.max_buffers,
            .max_pending = l.max_pending,
            .max_bytes = l.max_bytes,
        };
        const flows = try gpa.alloc(budget.Flows, cfg.cells.len);
        for (flows) |*f| f.* = .{};
        const ledgers = try gpa.alloc(budget.Ledger, cfg.workers);
        for (ledgers) |*led| {
            const cu = try gpa.alloc(budget.Use, cfg.cells.len);
            for (cu) |*u| u.* = .{};
            const lu = try gpa.alloc(budget.Use, cfg.listeners.len);
            for (lu) |*u| u.* = .{};
            const shed = try gpa.alloc(u64, cfg.cells.len * budget.shed_kinds);
            @memset(shed, 0);
            const moves_deferred = try gpa.alloc(u64, cfg.cells.len * budget.retire_scopes);
            @memset(moves_deferred, 0);
            led.* = .{ .cells = cu, .listeners = lu, .shed = shed, .moves_deferred = moves_deferred };
            if (flow_limits) {
                const slots = wrk.Worker.perWorkerCap(cfg);
                led.account_of = try gpa.alloc(u32, slots);
                led.accounts.initBuffer(try gpa.alloc(budget.Flow, slots));
            }
        }
        return .{ .active = true, .cells = cells, .listeners = listeners, .reserving = reserving, .flows = flows, .ledgers = ledgers };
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
    /// Whole Recovery reservations the funded cells hold (#173), over the
    /// workers; their descriptors and source ports are in the snapshot above.
    recovery_reservations: u64 = 0,
    /// Session slots and automatic source ports the reservations hold, whole
    /// or not: no new flow can have them.
    recovery_slots: u64 = 0,
    recovery_ports: u64 = 0,

    pub const Bounds = struct {
        descriptors_free: ?u64,
        /// TCP relays the process can hold at once if nothing else used a
        /// descriptor: a slot and two descriptors each.
        tcp_relays_at_most: u64,
        /// UDP sessions likewise: a slot, a descriptor and an automatic
        /// source port each, beside the slots and ports Recovery holds.
        udp_sessions_at_most: u64,
    };

    pub fn bounds(a: Acquired) Bounds {
        const free = if (a.descriptors_in_use) |used| a.nofile -| used else null;
        // Even without a table snapshot, NOFILE imposes a ceiling; it
        // does not tell us how many descriptors are free.
        const ceiling = free orelse a.nofile;
        var dgram = @min(a.udp_slots -| a.recovery_slots, ceiling);
        if (a.source_ports) |r| dgram = @min(dgram, r.count() -| a.recovery_ports);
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
/// when `stop_timeout` leaves the drain no room (`boundsHold`), or when the
/// cells contradict themselves or ask for what this build cannot keep
/// (`cellsHold`).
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
    if (!(cellsHold(cfg, host.moves_flows) catch {
        sys.err("out of memory resolving the cells", .{});
        return error.PlanRefused;
    })) refused = true;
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

/// Resolves every listener to exactly one cell and checks each cell's
/// requests; logs every reason it refuses. Refused: a name declared twice or
/// reserved for the implicit cell, a listener naming two cells or an
/// undeclared one, a cell with no listener, a minimum above its own maximum,
/// minima that together exceed `max_conns`, an objective the declared link
/// cannot carry, and what this build cannot keep: unsupported overload,
/// any recovery but `pinned`, capacity for moves in a build that makes none
/// (`recoveryFunded`), and budgets outside the enforced envelope
/// (`budgetsHold`).
fn cellsHold(cfg: *config.Config, moves_flows: bool) std.mem.Allocator.Error!bool {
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
    if (!recoveryFunded(cfg, declared, twice, moves_flows)) ok = false;
    if (minima > cfg.max_conns) {
        sys.err("the cells ask to keep room for {d} flows in all (min_flows), more than max_conns {d} lets the process hold at once: those minima cannot all be met", .{ minima, cfg.max_conns });
        ok = false;
    }
    if (!budgetsHold(cfg, declared)) ok = false;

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

/// Submission entries the most demanding ordinary step asks for at once: an
/// enforced cell's first datagram (`udp.forward`).
const ordinary_entries = 3;

/// The cells' Recovery minima against their listeners and what each worker
/// has; logs why not. Run before the implicit cell exists, like
/// `controlFunded`; `cfg.workers` is resolved. A build that moves no flow
/// refuses every one, and says only that.
fn recoveryFunded(cfg: *const config.Config, declared: []const config.Cell, twice: []const bool, moves_flows: bool) bool {
    var ok = true;
    var reservations: u64 = 0;
    for (declared, twice, 0..) |*c, dup, i| {
        if (dup or c.min_moves == 0) continue;
        if (!moves_flows) {
            sys.err("cell {s}: min_moves {d} is not supported: this build moves no flow (recovery {s}), so the session slots, sockets and source ports held for replacements would serve nothing. Remove min_moves", .{ c.name, c.min_moves, @tagName(c.recovery) });
            ok = false;
            continue;
        }
        if (!c.protect.recovery) {
            sys.err("cell {s}: min_moves funds the cell's binding replacements, which it does not protect: add `protect recovery`, or remove min_moves", .{c.name});
            ok = false;
        }
        for (cfg.listeners) |*l| {
            if (l.cell_index == i and l.proto == .udp and l.servers.len > 1) break;
        } else {
            sys.err("cell {s}: min_moves {d} funds UDP binding replacements, but no UDP listener of the cell has a second server to move a flow to: the reservations would fund nothing", .{ c.name, c.min_moves });
            ok = false;
        }
        const held = @as(u64, c.min_moves) * cfg.workers;
        if (c.guarantee == .enforced and c.max_flows != null and held >= c.max_flows.?) {
            sys.err("cell {s}: min_moves {d} on each of {d} workers holds {d} of its max_flows {d} credits, leaving none for a flow: lower min_moves or raise max_flows", .{ c.name, c.min_moves, cfg.workers, held, c.max_flows.? });
            ok = false;
        }
        const ports = @as(u64, c.min_moves) * @popCount(recovery.familiesOf(cfg, @intCast(i)));
        if (c.max_source_ports) |m| if (ports >= m) {
            sys.err("cell {s}: min_moves {d} keeps {d} of its max_source_ports {d} on each worker, one for each address family of its servers, leaving none for a flow: lower min_moves or raise max_source_ports", .{ c.name, c.min_moves, ports, m });
            ok = false;
        };
        reservations += c.min_moves;
    }
    if (reservations == 0) return ok;
    const slots = wrk.Worker.perWorkerCap(cfg);
    if (reservations >= slots) {
        sys.err("the cells fund {d} replacement reservations on each worker (min_moves), each a session slot, and a worker has {d}: none is left for a flow. Lower min_moves or raise max_conns", .{ reservations, slots });
        ok = false;
    }
    if (reservations * recovery.SQ_ENTRIES + ordinary_entries > cfg.sq_entries) {
        sys.err("the cells fund {d} replacement reservations on each worker (min_moves), {d} submission entries each, and ordinary work needs {d} at once: more than sq_entries {d}. Lower min_moves or raise sq_entries", .{ reservations, recovery.SQ_ENTRIES, ordinary_entries, cfg.sq_entries });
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
    if (c.overload == .queue) {
        sys.err("cell {s}: overload queue is not supported: UDP budget admission never waits", .{c.name});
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

/// Whether every budget lies inside the envelope this build enforces
/// (budget.zig); logs each reason it does not. `declared` are the cells as
/// written, every listener already resolved to one of them or, past the
/// end, to the implicit cell.
fn budgetsHold(cfg: *const config.Config, declared: []const config.Cell) bool {
    var ok = true;
    var reserve: u64 = 0;
    var reserving: ?*const config.Cell = null;
    // A reserve can shed another cell's established traffic. Every holder
    // must opt in itself; a declaration can never consent for a sibling.
    for (declared) |*c| reserve += c.min_buffers;
    for (declared, 0..) |*c, i| {
        const asks = c.max_buffers != null or c.min_buffers != 0 or c.max_pending != null or c.flow_max_pending != null or c.max_bytes != null or c.flow_max_bytes != null;
        var tcp = false;
        var listener_asks = false;
        for (cfg.listeners) |*l| {
            if (l.cell_index != i) continue;
            if (l.proto == .tcp) tcp = true;
            if (l.max_buffers != null or l.max_pending != null or l.max_bytes != null) listener_asks = true;
        }
        const can_shed = asks or listener_asks or reserve != 0;
        if (can_shed and c.overload != .shed) {
            sys.err("cell {s}: UDP send limits and shared buffer reserves require explicit `overload shed` in every affected cell: established as well as new datagrams may be shed whole before queueing", .{c.name});
            ok = false;
        } else if (!can_shed and c.overload == .shed) {
            sys.err("cell {s}: overload shed is not supported without a UDP send budget or a shared buffer reserve", .{c.name});
            ok = false;
        }
        if (c.guarantee != .enforced) {
            if (asks) {
                sys.err("cell {s}: max_buffers, min_buffers, max_pending, max_bytes, flow_max_pending and flow_max_bytes need `guarantee enforced`: a best_effort cell promises nothing", .{c.name});
                ok = false;
            }
            if (c.max_retiring != null or c.flow_max_retiring != null or c.max_source_ports != null) {
                sys.err("cell {s}: max_retiring, flow_max_retiring and max_source_ports need `guarantee enforced`: a best_effort cell promises nothing", .{c.name});
                ok = false;
            }
            continue;
        }
        if (tcp) {
            sys.err("cell {s}: guarantee enforced with a TCP listener is not supported: this build bounds a TCP relay only by recv_high per direction and does not defer a TCP receive at a cell budget. Put the TCP listeners in a best_effort cell", .{c.name});
            ok = false;
        }
        if (c.min_flows != 0) {
            sys.err("cell {s}: guarantee enforced with min_flows {d} is not supported: a flow reserve would need a free slot on the worker the kernel's hash picks, which this build cannot keep. Enforced cells cap flows (max_flows) and reserve buffers (min_buffers)", .{ c.name, c.min_flows });
            ok = false;
        }
        if (!asks and !listener_asks and c.max_flows == null and c.max_retiring == null and c.flow_max_retiring == null and c.max_source_ports == null) {
            sys.err("cell {s}: guarantee enforced declares nothing to enforce: give it a UDP send or buffer limit, a listener limit, max_flows, a retiring limit or max_source_ports", .{c.name});
            ok = false;
        }
        if (c.max_source_ports == 0) {
            sys.err("cell {s}: max_source_ports must be at least 1: every flow has a source port, so 0 would refuse every flow", .{c.name});
            ok = false;
        }
        if (c.max_retiring == 0 or c.flow_max_retiring == 0) {
            sys.err("cell {s}: max_retiring and flow_max_retiring must be at least 1: a moved flow's old binding retires until its last completion, so 0 would refuse every move", .{c.name});
            ok = false;
        }
        if (c.max_buffers) |m| {
            if (m == 0 or m > cfg.buffers) {
                sys.err("cell {s}: max_buffers {d} must be between 1 and the {d} relay buffers each worker has", .{ c.name, m, cfg.buffers });
                ok = false;
            }
            if (c.min_buffers > m) {
                sys.err("cell {s}: min_buffers {d} is more than its max_buffers {d}", .{ c.name, c.min_buffers, m });
                ok = false;
            }
        }
        if (c.max_bytes == 0 or c.flow_max_bytes == 0) {
            sys.err("cell {s}: max_bytes and flow_max_bytes must be positive", .{c.name});
            ok = false;
        }
        if (c.max_pending) |m| if (m == 0) {
            sys.err("cell {s}: max_pending 0 would shed every datagram", .{c.name});
            ok = false;
        };
        if (c.flow_max_pending) |m| if (m == 0 or m > udp.MAX_INFLIGHT) {
            sys.err("cell {s}: flow_max_pending {d} must be between 1 and {d}, the relay's own bound per flow", .{ c.name, m, udp.MAX_INFLIGHT });
            ok = false;
        };
        if (c.min_buffers > 0) reserving = c;
    }
    for (cfg.listeners) |*l| {
        if (reserve > 0 and l.cell_index >= declared.len and l.proto == .udp) {
            sys.err("cell default: an implicit UDP listener cannot consent to a shared reserve. Assign a named cell with `overload shed`", .{});
            ok = false;
        }
        if (l.max_buffers == null and l.max_pending == null and l.max_bytes == null) continue;
        var lb: [128]u8 = undefined;
        const who = (Endpoint{ .proto = l.proto, .addr = l.addr, .line = l.line }).describe(&lb);
        if (l.cell_index >= declared.len or declared[l.cell_index].guarantee != .enforced) {
            sys.err("{s}: max_buffers, max_bytes and max_pending need the listener's cell to declare `guarantee enforced`", .{who});
            ok = false;
            continue;
        }
        if (l.max_buffers) |m| if (m == 0 or m > cfg.buffers) {
            sys.err("{s}: max_buffers {d} must be between 1 and the {d} relay buffers each worker has", .{ who, m, cfg.buffers });
            ok = false;
        };
        if (l.max_bytes == 0) {
            sys.err("{s}: max_bytes must be positive", .{who});
            ok = false;
        }
        if (l.max_pending) |m| if (m == 0) {
            sys.err("{s}: max_pending 0 would shed every datagram", .{who});
            ok = false;
        };
    }
    if (reserve > cfg.buffers) {
        sys.err("the cells reserve {d} relay buffers on each worker (min_buffers), more than its {d}: those reserves cannot all be kept", .{ reserve, cfg.buffers });
        ok = false;
    }
    if (reserving) |c| {
        for (cfg.listeners) |*l| {
            if (l.proto != .tcp) continue;
            var lb: [128]u8 = undefined;
            sys.err("cell {s}: min_buffers with {s} in the run is not supported: a TCP receive takes relay buffers this build does not defer at a reserve, so the reserve could not be kept", .{ c.name, (Endpoint{ .proto = l.proto, .addr = l.addr, .line = l.line }).describe(&lb) });
            ok = false;
            break;
        }
    }
    if (!limitsLeaveRoom(cfg, declared)) ok = false;
    return ok;
}

/// Whether the enforced cells' limits leave every cell beside them a relay
/// buffer on each worker (#185); logs why not. The limits are what the other
/// cells rely on: a cell that may hold the whole arena can stop every one of
/// them, enforced or not. A cell with `min_buffers` relies on its own reserve
/// instead, and one that asks for no send or buffer limit promises none.
fn limitsLeaveRoom(cfg: *const config.Config, declared: []const config.Cell) bool {
    var ok = true;
    for (0..declared.len + 1) |beside| {
        if (beside < declared.len and declared[beside].min_buffers > 0) continue;
        for (cfg.listeners) |*l| {
            if (l.cell_index == beside) break;
        } else continue;
        const name = if (beside < declared.len) declared[beside].name else implicit_cell;
        var taken: u64 = 0;
        for (declared, 0..) |*c, i| {
            if (i == beside or c.guarantee != .enforced or !limitsSends(cfg, c, i)) continue;
            taken += mostBuffers(cfg, c, i) orelse {
                sys.err("cell {s}: its limits bound no number of relay buffers, so it could hold all {d} of a worker and leave cell {s} none: a datagram holds a buffer whatever its size. Give it max_buffers or max_pending below that, or give cell {s} min_buffers", .{ c.name, cfg.buffers, name, name });
                return false;
            };
        }
        if (taken >= cfg.buffers) {
            sys.err("cell {s} would be left no relay buffer: the enforced cells beside it may hold {d} on each worker together, which has {d}. Lower their max_buffers or max_pending so that some are left, or give cell {s} min_buffers", .{ name, taken, cfg.buffers, name });
            ok = false;
        }
    }
    return ok;
}

/// Whether cell `i` asks for a limit on what its UDP sends hold.
fn limitsSends(cfg: *const config.Config, c: *const config.Cell, i: usize) bool {
    if (c.max_buffers != null or c.max_pending != null or c.max_bytes != null or
        c.flow_max_pending != null or c.flow_max_bytes != null) return true;
    for (cfg.listeners) |*l| {
        if (l.cell_index == i and (l.max_buffers != null or l.max_pending != null or l.max_bytes != null)) return true;
    }
    return false;
}

/// The most relay buffers cell `i` can hold on one worker under its limits,
/// or null when none of them bounds that. A pending send holds one buffer at
/// most; bytes bound no buffers, since an empty request holds one too.
fn mostBuffers(cfg: *const config.Config, c: *const config.Cell, i: usize) ?u64 {
    var of_listeners: ?u64 = 0;
    for (cfg.listeners) |*l| {
        if (l.cell_index != i) continue;
        const own = lower(l.max_buffers, l.max_pending);
        of_listeners = if (of_listeners != null and own != null) of_listeners.? + own.? else null;
    }
    const of_flows: ?u64 = if (c.max_flows) |flows| @as(u64, flows) * (c.flow_max_pending orelse udp.MAX_INFLIGHT) else null;
    return lower(lower(lower(c.max_buffers, c.max_pending), of_listeners), of_flows);
}

/// The lower of two limits, either of which may be absent.
fn lower(a: anytype, b: anytype) ?u64 {
    const x: u64 = a orelse return if (b) |only| only else null;
    const y: u64 = b orelse return x;
    return @min(x, y);
}

/// Bytes a link of `rate` bits per second carries in `deadline_ms`, before
/// any header.
pub fn fitsInDeadline(rate: u64, deadline_ms: u32) u64 {
    const bytes = @as(u128, rate) * deadline_ms / 8000;
    return std.math.cast(u64, bytes) orelse std.math.maxInt(u64);
}

/// What a run needs of its configured workers before it may serve (#178;
/// standing decision 2026-12-21: full membership for plans relying on fixed
/// capacity, explicit partial-start reporting for the others).
pub const Membership = union(enum) {
    /// Fewer workers than configured may serve, and the start says so.
    partial_permitted,
    /// An evidence build records every worker.
    evidence_build,
    /// `reuseport_steer cpu` gives each worker a fixed slot of the group.
    steering,
    /// This enforced cell's budgets bind on each worker: fewer workers is
    /// less capacity than the plan states.
    enforced_cell: []const u8,

    pub fn describe(self: Membership, buf: []u8) []const u8 {
        return switch (self) {
            .partial_permitted => "a partial start is permitted",
            .evidence_build => "an evidence build records every worker",
            .steering => "reuseport_steer cpu gives each worker a fixed slot of every steered group",
            .enforced_cell => |name| std.fmt.bufPrint(buf, "cell {s} is enforced and its budgets bind on each worker, so fewer workers is less capacity than the plan states", .{name}) catch "an enforced cell's budgets bind on each worker",
        };
    }
};

/// Whether the plan relies on fixed capacity, and so on every configured
/// worker. A best_effort cell promises nothing per worker.
pub fn membership(cfg: *const config.Config, evidence: bool) Membership {
    if (evidence) return .evidence_build;
    if (cfg.reuseport_steer == .cpu) return .steering;
    for (cfg.cells) |*c| if (c.guarantee == .enforced) return .{ .enforced_cell = c.name };
    return .partial_permitted;
}

test "membership: fixed capacity needs every configured worker, a best_effort plan may start partially" {
    var cells = [_]config.Cell{ .{ .name = "loose" }, .{ .name = "tight", .guarantee = .enforced } };
    var cfg = config.Config{ .arena = std.heap.ArenaAllocator.init(testing.allocator) };
    defer cfg.arena.deinit();
    try testing.expect(membership(&cfg, false) == .partial_permitted);
    try testing.expect(membership(&cfg, true) == .evidence_build);
    cfg.cells = cells[0..1];
    try testing.expect(membership(&cfg, false) == .partial_permitted);
    cfg.cells = cells[0..];
    try testing.expectEqualStrings("tight", membership(&cfg, false).enforced_cell);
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
    // Slots and ports Recovery holds are no new flow's (#173).
    var held = roomy;
    held.recovery_slots = 3;
    try testing.expectEqual(roomy.bounds().udp_sessions_at_most - 3, held.bounds().udp_sessions_at_most);
    var narrow = a;
    narrow.recovery_ports = 4;
    try testing.expectEqual(a.bounds().udp_sessions_at_most - 4, narrow.bounds().udp_sessions_at_most);
}

// Enforced cells (#182): the envelope, through the same parse, compile and
// share as main.

test "enforced budgets compile into the budgets the workers apply; a run without one has none" {
    var legacy = try compileText("cell a { max_flows 8 }\nlisten udp :53 { cell a server 10.0.0.1:1 }\nlisten tcp :80 { server 10.0.0.1:1 }", four_cpus);
    defer legacy.deinit();
    const none = try (Plan{ .cfg = &legacy }).budgets(testing.allocator);
    try testing.expect(!none.active);
    try testing.expectEqual(@as(usize, 0), none.ledgers.len);

    var cfg = try compileText(
        \\workers 2
        \\buffers 64
        \\cell bulk { guarantee enforced overload shed max_buffers 40 max_pending 20 flow_max_pending 8 max_flows 100 }
        \\cell quiet { guarantee enforced overload shed min_buffers 16 }
        \\cell shared { overload shed }
        \\listen udp 127.0.0.1:53 { cell bulk max_buffers 32 server 10.0.0.1:1 }
        \\listen udp 127.0.0.2:53 { cell bulk max_buffers 32 max_pending 9 server 10.0.0.1:1 }
        \\listen udp 127.0.0.3:53 { cell quiet server 10.0.0.1:1 }
        \\listen udp 127.0.0.4:53 { cell shared server 10.0.0.1:1 }
    , four_cpus);
    defer cfg.deinit();
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const b = try (Plan{ .cfg = &cfg }).budgets(arena.allocator());
    try testing.expect(b.active);
    try testing.expectEqual(@as(usize, 2), b.ledgers.len);
    try testing.expectEqual(@as(usize, 3), b.cells.len);
    try testing.expectEqual(budget.CellLimits{ .enforced = true, .track_flow = true, .flow_sends = true, .max_buffers = 40, .max_pending = 20, .flow_max_pending = 8, .max_flows = 100 }, b.cells[0]);
    try testing.expectEqual(budget.CellLimits{ .enforced = true, .min_buffers = 16, .flow_max_pending = udp.MAX_INFLIGHT }, b.cells[1]);
    // The consenting best-effort cell is uncharged; it respects quiet's reserve.
    try testing.expect(!b.cells[2].enforced);
    try testing.expectEqualSlices(u16, &.{1}, b.reserving);
    try testing.expectEqual(budget.ListenerLimits{ .cell = 0, .enforced = true, .max_buffers = 32, .max_pending = 9 }, b.listeners[1]);
    try testing.expectEqual(budget.ListenerLimits{ .cell = 2 }, b.listeners[3]);
    // Admission through the plan's own budgets: the second listener's
    // pending cap binds before its cell's.
    var n: u32 = 0;
    while (b.admit(&b.ledgers[0], 1, .{ .pending = n % 8 }, 0, 64) == null) : (n += 1) b.charge(&b.ledgers[0], 1, false, 0);
    try testing.expectEqual(@as(u32, 9), n);
    // Worker 1's ledger is its own.
    try testing.expect(b.admit(&b.ledgers[1], 1, .{}, 0, 64) == null);
}

// #187: retiring limits, through the same parse, compile and share as main.
test "retiring limits compile into the budgets the workers apply, need nothing else and track flows" {
    var cfg = try compileText(
        \\workers 2
        \\cell svc { guarantee enforced flow_max_retiring 1 max_retiring 4 }
        \\cell any { guarantee enforced max_retiring 2 max_source_ports 3 }
        \\listen udp 127.0.0.1:53 { cell svc server 10.0.0.1:1 server 10.0.0.2:1 }
        \\listen udp 127.0.0.2:53 { cell any server 10.0.0.1:1 }
    , four_cpus);
    defer cfg.deinit();
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const b = try (Plan{ .cfg = &cfg }).budgets(arena.allocator());
    try testing.expect(b.active);
    try testing.expectEqual(budget.CellLimits{ .enforced = true, .track_flow = true, .flow_max_pending = udp.MAX_INFLIGHT, .max_retiring = 4, .flow_max_retiring = 1 }, b.cells[0]);
    try testing.expectEqual(budget.CellLimits{ .enforced = true, .flow_max_pending = udp.MAX_INFLIGHT, .max_retiring = 2, .max_source_ports = 3 }, b.cells[1]);
    // Per-flow accounts exist on each worker, and the deferral counters.
    for (b.ledgers) |*led| {
        try testing.expectEqual(@as(usize, wrk.Worker.perWorkerCap(&cfg)), led.account_of.len);
        try testing.expectEqual(cfg.cells.len * budget.retire_scopes, led.moves_deferred.len);
    }
    // The plan's own admission: listener 1's cell waits at two retiring.
    b.opened(&b.ledgers[0], 1);
    b.retire(&b.ledgers[0], 1);
    b.opened(&b.ledgers[0], 1);
    b.retire(&b.ledgers[0], 1);
    try testing.expectEqual(@as(?budget.RetireScope, .cell), b.admitMove(&b.ledgers[0], 1, 0));
    try testing.expectEqual(@as(?budget.RetireScope, null), b.admitMove(&b.ledgers[1], 1, 0));
    try testing.expectEqual(@as(?budget.RetireScope, .flow), b.admitMove(&b.ledgers[1], 0, 1));
}

test "budgets outside the enforced envelope are refused before anything is bound" {
    for ([_][]const u8{
        // a TCP listener in an enforced cell
        "cell a { guarantee enforced overload shed max_buffers 8 }\nlisten tcp :80 { cell a server 10.0.0.1:1 }",
        // a flow reserve (the #181 control's configuration)
        "cell a { guarantee enforced min_flows 8 }\nlisten udp :53 { cell a server 10.0.0.1:1 }",
        // nothing to enforce
        "cell a { guarantee enforced }\nlisten udp :53 { cell a server 10.0.0.1:1 }",
        // budgets in a best_effort cell, or on a listener outside an enforced one
        "cell a { max_buffers 8 }\nlisten udp :53 { cell a server 10.0.0.1:1 }",
        "cell a { min_buffers 8 }\nlisten udp :53 { cell a server 10.0.0.1:1 }",
        "listen udp :53 { max_buffers 8 server 10.0.0.1:1 }",
        "cell a { max_flows 8 }\nlisten udp :53 { cell a max_pending 8 server 10.0.0.1:1 }",
        // contradictions and impossible sizes
        "buffers 64\ncell a { guarantee enforced overload shed max_buffers 65 }\nlisten udp :53 { cell a server 10.0.0.1:1 }",
        "cell a { guarantee enforced overload shed max_buffers 0 }\nlisten udp :53 { cell a server 10.0.0.1:1 }",
        "cell a { guarantee enforced overload shed max_buffers 8 min_buffers 9 }\nlisten udp :53 { cell a server 10.0.0.1:1 }",
        "cell a { guarantee enforced overload shed flow_max_pending 65 }\nlisten udp :53 { cell a server 10.0.0.1:1 }",
        "cell a { guarantee enforced overload shed max_bytes 0 }\nlisten udp :53 { cell a server 10.0.0.1:1 }",
        "cell a { guarantee enforced overload shed flow_max_bytes 0 }\nlisten udp :53 { cell a server 10.0.0.1:1 }",
        "cell a { guarantee enforced overload shed }\nlisten udp :53 { cell a max_bytes 0 server 10.0.0.1:1 }",
        "cell a { guarantee enforced max_bytes 2k }\nlisten udp :53 { cell a server 10.0.0.1:1 }",
        "cell a { guarantee enforced overload shed max_pending 0 }\nlisten udp :53 { cell a server 10.0.0.1:1 }",
        "buffers 64\ncell a { guarantee enforced overload shed max_flows 1 }\nlisten udp :53 { cell a max_buffers 65 server 10.0.0.1:1 }",
        "buffers 64\ncell a { guarantee enforced overload shed min_buffers 40 }\ncell b { guarantee enforced overload shed min_buffers 40 }\nlisten udp :53 { cell a server 10.0.0.1:1 }\nlisten udp :54 { cell b server 10.0.0.1:1 }",
        // a reserve in a run with a TCP listener anywhere
        "cell a { guarantee enforced overload shed min_buffers 8 }\nlisten udp :53 { cell a server 10.0.0.1:1 }\nlisten tcp :80 { server 10.0.0.1:1 }",
        // #187: retiring limits in a best_effort cell, at zero, or with a
        // shed they give no reason for
        "cell a { max_retiring 1 }\nlisten udp :53 { cell a server 10.0.0.1:1 }",
        "cell a { max_flows 8 flow_max_retiring 1 }\nlisten udp :53 { cell a server 10.0.0.1:1 }",
        "cell a { guarantee enforced max_retiring 0 }\nlisten udp :53 { cell a server 10.0.0.1:1 }",
        "cell a { guarantee enforced flow_max_retiring 0 }\nlisten udp :53 { cell a server 10.0.0.1:1 }",
        "cell a { guarantee enforced overload shed flow_max_retiring 1 }\nlisten udp :53 { cell a server 10.0.0.1:1 }",
        "cell a { max_flows 8 max_source_ports 1 }\nlisten udp :53 { cell a server 10.0.0.1:1 }",
        "cell a { guarantee enforced max_source_ports 0 }\nlisten udp :53 { cell a server 10.0.0.1:1 }",
    }) |text| expectRefused(text) catch |e| {
        std.debug.print("not refused:\n{s}\n", .{text});
        return e;
    };
    // At the edges: reserves summing to the arena, a TCP listener beside an
    // enforced UDP cell that leaves it one buffer, and caps at the arena.
    for ([_][]const u8{
        "buffers 64\ncell a { guarantee enforced overload shed min_buffers 32 }\ncell b { guarantee enforced overload shed min_buffers 32 }\nlisten udp :53 { cell a server 10.0.0.1:1 }\nlisten udp :54 { cell b server 10.0.0.1:1 }",
        "buffers 64\ncell a { guarantee enforced overload shed max_buffers 63 flow_max_pending 64 }\nlisten udp :53 { cell a server 10.0.0.1:1 }\nlisten tcp :80 { server 10.0.0.1:1 }",
        "buffers 64\ncell a { guarantee enforced overload shed max_buffers 64 }\nlisten udp :53 { cell a server 10.0.0.1:1 }",
        "cell a { guarantee enforced overload shed flow_max_bytes 1 }\nlisten udp :53 { cell a server 10.0.0.1:1 }",
        "cell a { guarantee enforced overload shed max_bytes 1k }\nlisten udp :53 { cell a server 10.0.0.1:1 }",
        "cell a { guarantee enforced overload shed }\nlisten udp :53 { cell a max_bytes 4k server 10.0.0.1:1 }",
        "cell a { guarantee enforced overload shed max_flows 1 }\nlisten udp :53 { cell a max_pending 1 server 10.0.0.1:1 }",
    }) |text| {
        var cfg = compileText(text, four_cpus) catch |e| {
            std.debug.print("refused:\n{s}\n", .{text});
            return e;
        };
        cfg.deinit();
    }
}

// #185. An enforced cell's limits are what the cells beside it rely on. If
// together they let a worker's every buffer go, a busy cell can still stop all
// the others, and the run would say it is enforced.
test "enforced limits that leave a cell beside them no buffer are refused" {
    const beside = "\nlisten tcp :80 { server 10.0.0.1:1 }";
    for ([_][]const u8{
        // one cap, or several together, at the arena
        "buffers 64\ncell a { guarantee enforced overload shed max_buffers 64 }\nlisten udp :53 { cell a server 10.0.0.1:1 }" ++ beside,
        "buffers 64\ncell a { guarantee enforced overload shed max_buffers 32 }\ncell b { guarantee enforced overload shed max_buffers 32 }\nlisten udp :53 { cell a server 10.0.0.1:1 }\nlisten udp :54 { cell b server 10.0.0.1:1 }" ++ beside,
        // limits that bound no number of buffers: an empty request holds one
        "buffers 64\ncell a { guarantee enforced overload shed max_bytes 1k }\nlisten udp :53 { cell a server 10.0.0.1:1 }" ++ beside,
        "buffers 64\ncell a { guarantee enforced overload shed flow_max_pending 1 }\nlisten udp :53 { cell a server 10.0.0.1:1 }" ++ beside,
        // one listener of the cell without the limit the other has
        "buffers 64\ncell a { guarantee enforced overload shed }\nlisten udp :53 { cell a max_buffers 8 server 10.0.0.1:1 }\nlisten udp :54 { cell a server 10.0.0.1:1 }" ++ beside,
    }) |text| testing.expectError(error.PlanRefused, compileText(text, four_cpus)) catch |e| {
        std.debug.print("not refused:\n{s}\n", .{text});
        return e;
    };
    // Any limit that bounds the buffers will do, and a cell with a reserve of
    // its own needs none from its neighbours.
    for ([_][]const u8{
        "buffers 64\ncell a { guarantee enforced overload shed max_pending 20 }\nlisten udp :53 { cell a server 10.0.0.1:1 }" ++ beside,
        "buffers 64\ncell a { guarantee enforced overload shed flow_max_pending 4 max_flows 15 }\nlisten udp :53 { cell a server 10.0.0.1:1 }" ++ beside,
        "buffers 64\ncell a { guarantee enforced overload shed }\nlisten udp :53 { cell a max_buffers 31 server 10.0.0.1:1 }\nlisten udp :54 { cell a max_pending 32 server 10.0.0.1:1 }" ++ beside,
        "buffers 64\ncell a { guarantee enforced overload shed max_bytes 1k }\ncell b { guarantee enforced overload shed min_buffers 16 }\nlisten udp :53 { cell a server 10.0.0.1:1 }\nlisten udp :54 { cell b server 10.0.0.1:1 }",
        // no send limit asked for: only its flows are capped, and it says so
        "buffers 64\ncell a { guarantee enforced max_flows 4096 }\nlisten udp :53 { cell a server 10.0.0.1:1 }" ++ beside,
    }) |text| {
        var cfg = compileText(text, four_cpus) catch |e| {
            std.debug.print("refused:\n{s}\n", .{text});
            return e;
        };
        cfg.deinit();
    }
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
    var held = try control.Control.init(arena.allocator(), &cfg);
    // Planned, not held: nothing is bound until the plan's ports are.
    try testing.expectEqual(@as(u64, 0), held.held());
    held.acquire();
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

// Recovery minimum (#173), through the same parse, compile and acquisition
// as a start.

/// A build that moves flows, as the movement test adapter is (#172).
const four_cpus_moving = Host{ .cpus = 4, .moves_flows = true };

const two_servers = "listen udp :53 { cell c server 10.0.0.1:1 server 10.0.0.2:1 }";

test "a build that moves no flow refuses a Recovery minimum, and takes the same configuration without it" {
    var cfg = try config.parse(testing.allocator, "cell c { protect recovery min_moves 1 }\n" ++ two_servers);
    defer cfg.deinit();
    try testing.expectError(error.PlanRefused, compile(&cfg, .{ .cpus = 4, .moves_flows = false }));
    // Named at all: 0 would hold nothing in any build.
    try testing.expectError(error.BadValue, config.parse(testing.allocator, "cell c { protect recovery min_moves 0 }\n" ++ two_servers));
    var without = try compileText("cell c { protect recovery }\n" ++ two_servers, .{ .cpus = 4, .moves_flows = false });
    without.deinit();
}

test "a Recovery minimum must fund replacements the cell protects and leave every worker room to serve" {
    inline for (.{
        // funds replacements the cell does not protect
        "cell c { min_moves 1 }\n" ++ two_servers,
        // no UDP listener of the cell has a second server to move to
        "cell c { protect recovery min_moves 1 }\nlisten udp :53 { cell c server 10.0.0.1:1 }",
        "cell c { protect recovery min_moves 1 }\nlisten tcp :80 { cell c server 10.0.0.1:1 server 10.0.0.2:1 }",
        // all 16 session slots of a worker (max(16, 64/4))
        "max_conns 64\ncell c { protect recovery min_moves 16 }\n" ++ two_servers,
        // 32 x 4 submission entries and 3 for ordinary work are 131 > 128
        "sq_entries 128\ncell c { protect recovery min_moves 32 }\n" ++ two_servers,
        // all 4 of an enforced cell's credits, one on each worker
        "cell c { protect recovery min_moves 1 guarantee enforced max_flows 4 }\n" ++ two_servers,
        // its one source port
        "cell c { protect recovery min_moves 1 guarantee enforced max_source_ports 1 }\n" ++ two_servers,
    }) |text| {
        var cfg = try config.parse(testing.allocator, text);
        defer cfg.deinit();
        testing.expectError(error.PlanRefused, compile(&cfg, four_cpus_moving)) catch |e| {
            std.debug.print("not refused:\n{s}\n", .{text});
            return e;
        };
    }
    // At the edges: 15 slots of 16, 31 x 4 + 3 = 127 entries, 4 credits of 5.
    inline for (.{
        "max_conns 64\ncell c { protect recovery min_moves 15 }\n" ++ two_servers,
        "sq_entries 128\ncell c { protect recovery min_moves 31 }\n" ++ two_servers,
        "cell c { protect recovery min_moves 1 guarantee enforced max_flows 5 }\n" ++ two_servers,
        "cell c { protect recovery min_moves 1 guarantee enforced max_source_ports 2 }\n" ++ two_servers,
    }) |text| {
        var edge = try compileText(text, four_cpus_moving);
        edge.deinit();
    }
}

test "Recovery reservations are planned per worker, acquired as slots, held sockets and flow credits Data cannot have, and returned at close" {
    if (@import("builtin").target.os.tag != .linux) return error.SkipZigTest;
    var cfg = try compileText(
        \\workers 2
        \\max_conns 32
        \\cell rec { protect recovery min_moves 2 guarantee enforced max_flows 10 }
        \\listen udp 127.0.0.1:53 { cell rec server 127.0.0.1:1 server 127.0.0.1:2 }
        \\listen udp 127.0.0.1:54 { server 127.0.0.1:3 server 127.0.0.1:4 }
    , four_cpus_moving);
    defer cfg.deinit();
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var stop = std.atomic.Value(bool).init(false);
    var shared = try (Plan{ .cfg = &cfg }).share(arena.allocator(), &stop);
    // One pool per worker for the funded cell; the implicit cell has none.
    try testing.expectEqual(@as(usize, 1), shared.recovery.per_worker);
    try testing.expectEqual(@as(usize, 2), shared.recovery.all.len);
    const p = &shared.recovery.ofWorker(0)[0];
    try testing.expectEqualStrings("rec", p.cell_name);
    try testing.expectEqual(@as(u32, 2), p.requested());
    // Planned, not held.
    try testing.expectEqual(@as(u64, 0), recovery.wholeHeld(shared.recovery.all));

    var w = wrk.Worker{ .id = 0, .cpu = 0, .shared = &shared, .stats = &shared.stats[0] };
    try w.sessions.init(wrk.Worker.perWorkerCap(&cfg));
    defer w.sessions.deinit();
    w.recovery.pools = shared.recovery.ofWorker(0);
    recovery.acquire(&w);
    try testing.expectEqual(recovery.Shortage.none, p.unavailableReason());
    try testing.expectEqual(@as(u64, 2), recovery.wholeHeld(shared.recovery.all)); // worker 1's are its own
    try testing.expectEqual(@as(u64, 2), recovery.slotsHeld(shared.recovery.all));
    try testing.expectEqual(@as(u64, 2), recovery.portsHeld(shared.recovery.all)); // IPv4 only
    try testing.expectEqual(@as(u32, 2), w.sessions.live);
    try testing.expectEqual(@as(u32, 2), shared.budgets.flows[0].live.load(.monotonic));
    try testing.expectEqual(@as(u32, 8), w.recovery.sq_keep);
    // Each socket has a port of its own that no other socket can bind.
    try testing.expect(p.items[0].ports[0] != p.items[1].ports[0]);
    for (p.items) |*r| {
        try testing.expectEqual(r.ports[0], (try sys.localAddr(r.fds[0])).port);
        const other = try sys.socket(linux.AF.INET, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC, 0);
        defer sys.closeFd(other);
        try testing.expectError(error.Sys, sys.bind(other, .{ .family = linux.AF.INET, .port = r.ports[0] }));
    }

    recovery.close(&w);
    try testing.expectEqual(@as(u64, 0), recovery.slotsHeld(shared.recovery.all));
    try testing.expectEqual(@as(u64, 0), recovery.portsHeld(shared.recovery.all));
    try testing.expectEqual(@as(u32, 0), w.sessions.live);
    try testing.expectEqual(@as(u32, 0), shared.budgets.flows[0].live.load(.monotonic));
    try testing.expectEqual(@as(u32, 0), w.recovery.sq_keep);
}
