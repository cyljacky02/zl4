//! recovery.zig — Recovery capacity a cell's binding replacements hold for
//! themselves (#173).
//!
//! A cell that declares `protect recovery` and `min_moves N` asks that N UDP
//! binding replacements (`udp.replaceSession`) can be made at once on each
//! worker, whatever ordinary Data and the health checks are doing. A count
//! cannot promise that: a replacement needs a slot in its worker's session
//! table, a descriptor from the process's table, a source port from the
//! network namespace's automatic range (checks and every other program take
//! those too), room in the worker's submission queue and, in an enforced
//! cell, one of the cell's flow credits (#182). So the start *acquires* them,
//! once the plan's listeners, stats endpoint and Control slots are held and
//! before any worker serves. Each reservation is:
//!
//!   * a session slot taken off its worker's free list, which no new flow can
//!     allocate;
//!   * one fresh UDP socket per address family the cell's servers use, bound
//!     by bind(0) to a source port of its own. It drops whatever arrives
//!     until a replacement is committed on it (`guard`);
//!   * `SQ_ENTRIES` submission entries ordinary work leaves free
//!     (`Worker.ensureSqRoom`);
//!   * in an enforced cell, one flow credit counted in its `max_flows`.
//!
//! A replacement in a funded cell draws on a reservation alone: it connects
//! the held socket to the new backend and commits into the held slot. With no
//! reservation free on its worker it is deferred
//! (`zl4_udp_moves_refused{reason="recovery"}`), never taken from Data's
//! capacity, and the flow keeps its binding. A replacement refused after it
//! touched the socket closes it, and the reservation gets a fresh one: a
//! disconnect resets neither what a socket has queued nor its error or
//! options. On commit the reservation is outstanding until the old binding
//! has retired (its last completion), when that slot and that flow credit
//! refill it, and that binding's source port has rested (`udp_reuse_after`,
//! reuse.zig), when a new socket is bound. So the cost of a move is charged
//! until its last claim ends, is never handed to Data in between, and takes
//! no port from Data either: `min_moves` is what a worker can move in the
//! time a port rests. What cannot be acquired, at the start or
//! at a refill, is said by reason, in the log and on /metrics, and asked for
//! again from the worker's tick.
//!
//! How a held reservation meets the worker's other rules:
//!
//!   * Port-search rest (port_search.zig, #171). A replacement on a held
//!     socket searches for no port, so it is not refused while new flows
//!     rest. Acquiring a socket is such a search, made by the worker, and
//!     obeys the same rule on an account of its own (`State.searches`): on
//!     the new flows' account it would starve, since a flood of refused flows
//!     takes every turn the moment a rest ends.
//!   * Resting ports (reuse.zig, #187). Data's can fill the worker's share or
//!     the cell's `max_source_ports`, and then hold back what must still take
//!     a port. A replacement on a reservation does not; the cell's limit has
//!     counted its port from the start (`portsKept`). After a start that does
//!     not know what an earlier run used it waits like any other.
//!   * Datagrams before the first request (`udp.ask`). The guard drops what
//!     reaches a held port from anyone, and comes off once the socket is
//!     connected and the backend is still up. From then on the replacement is
//!     like any new flow: what its backend sent before the triggering request
//!     ends the binding, and is no reply.
//!   * Retry of refused submissions (#183). No submission names a held slot
//!     or socket, so there is nothing to retry for one. The laps' retries are
//!     ordinary work and leave Recovery's entries free.
//!   * Drain and the kernel-armed stop (#189, #191). A draining worker closes
//!     its reservations first and takes no more, so a held slot is no session
//!     the drain waits for, and nothing here can move `stop_timeout`.
//!
//! What a reservation does not cover: relay buffers for the return receive
//! (a replacement is still deferred `buffers` with every buffer held; an
//! enforced cell's `min_buffers` reserves those), the backend's own answer,
//! kernel memory for the connected socket, and a submission queue the kernel
//! refuses to drain beyond the entries kept.
//!
//! The product moves no flow: it has no caller of `replaceSession`, and the
//! recovery policy is `pinned`. Reservations would cost a run what they hold
//! and serve nothing, so its plan refuses `min_moves` (`moves_flows`). What
//! is here is judged on the labelled movement test adapter (#172).
//!
//! Pools live in `Shared` for the run, one per worker and funded cell. A
//! worker's pools are written by main before the worker is activated (the
//! worker waits at its gate), then only by that worker; the counters are read
//! by the stats thread.

const std = @import("std");
const sys = @import("sys.zig");
const budget = @import("budget.zig");
const config = @import("config.zig");
const control = @import("control.zig");
const pool = @import("pool.zig");
const port_search = @import("port_search.zig");
const reuse = @import("reuse.zig");
const udp = @import("udp.zig");
const wrk = @import("worker.zig");

const linux = sys.linux;
const posix = sys.posix;
const Family = control.Family;
const NIL = pool.NIL;

/// A worker asks again for what it could not acquire at most this often. It
/// asks from its tick, so a longer `tick` asks less often.
pub const RETRY_MS = 50;
/// Submission entries one replacement needs (`udp.admitSession`): its return
/// receive, the old binding's cancel, and the triggering datagram's
/// send with the look before it (`udp.ask`).
pub const SQ_ENTRIES = 4;

/// Whether this build has something that moves a flow, and so a use for
/// reservations. The plan refuses `min_moves` without it. The movement test
/// adapter (#172) sets it with the caller it adds; the product has neither.
pub const moves_flows = false;

/// Why a reservation is not whole.
pub const Shortage = enum(u8) {
    none,
    /// No descriptor: the process's limit (EMFILE) or the system's (ENFILE).
    descriptor,
    /// No automatic source port was free to bind.
    source_port,
    /// The kernel had no memory for the socket.
    memory,
    /// The socket could not be made, guarded or bound for another reason.
    socket,
    /// The worker's session table had no free slot.
    session_slot,
    /// The enforced cell's `max_flows` credits were all held.
    flow_credit,

    pub const reasons = std.enums.values(Shortage)[1..];

    pub fn text(self: Shortage) []const u8 {
        return switch (self) {
            .none => "none",
            .descriptor => "no descriptor",
            .source_port => "no source port",
            .memory => "no kernel memory for a socket",
            .socket => "the socket could not be made, guarded or bound",
            .session_slot => "no free session slot",
            .flow_credit => "the cell's max_flows credits are all held",
        };
    }
};

pub const Reservation = struct {
    /// The session slot, off the worker's free list; NIL when not held.
    si: u32 = NIL,
    /// Per `Family`: the held socket and its port; -1 when not held or not
    /// used by the cell.
    fds: [2]sys.fd_t = .{ -1, -1 },
    ports: [2]u16 = .{ 0, 0 },
    /// Holds one of the cell's flow credits (enforced cells only).
    credit: bool = false,
    /// Granted to a replacement: the old binding whose retirement refills
    /// this reservation. NIL when not granted.
    old: u32 = NIL,
    /// The old binding has retired, and its slot and credit are back, but its
    /// source port still rests, on this descriptor: the reservation takes no
    /// port until then. -1 when it does not wait.
    rests: sys.fd_t = -1,

    fn outstanding(self: *const Reservation) bool {
        return self.old != NIL or self.rests >= 0;
    }
};

/// What one worker keeps for Recovery: `Worker.recovery`.
pub const State = struct {
    /// One pool per funded cell.
    pools: []Pool = &.{},
    /// Reservations granted to replacements whose old binding has not
    /// retired yet, or left a port that still rests.
    owed: u32 = 0,
    /// Submission entries ordinary work leaves free: those of every whole
    /// reservation.
    sq_keep: u32 = 0,
    /// What Recovery's own searches for a source port have cost, per family.
    searches: [2]port_search.Searches = @splat(.{}),

    /// Submission entries a replacement leaves free beside its own.
    pub fn keepBeside(self: *const State, drawn: ?Draw) u32 {
        return if (drawn != null) self.sq_keep - SQ_ENTRIES else self.sq_keep;
    }
};

/// One worker's reservations for one funded cell.
pub const Pool = struct {
    cell: u16,
    cell_name: []const u8,
    worker: u16,
    /// A listener of the cell: flow credits are claimed through it.
    lid: u16,
    /// A bit per `Family` the cell's UDP servers use.
    families: u2,
    /// The cell is enforced: a reservation holds a flow credit.
    needs_credit: bool,
    items: []Reservation,
    held: std.atomic.Value(u32) = .init(0),
    outstanding: std.atomic.Value(u32) = .init(0),
    granted: std.atomic.Value(u64) = .init(0),
    returned: std.atomic.Value(u64) = .init(0),
    /// Why the reservations not whole are not, `.none` when all are.
    unavailable: std.atomic.Value(u8) = .init(@backingInt(Shortage.none)),
    /// Acquisition attempts refused, by reason (`Shortage.reasons`).
    refused: [Shortage.reasons.len]std.atomic.Value(u64) = @splat(.init(0)),
    next_try_ms: u64 = 0,
    closed: bool = false,
    /// What the log last said, so a change is said once.
    said: ?struct { held: u32, why: Shortage } = null,

    pub fn requested(self: *const Pool) u32 {
        return @intCast(self.items.len);
    }

    pub fn unavailableReason(self: *const Pool) Shortage {
        return @fromBackingInt(@intCast(self.unavailable.load(.monotonic)));
    }

    fn uses(self: *const Pool, f: Family) bool {
        return self.families & (@as(u2, 1) << @backingInt(f)) != 0;
    }

    fn whole(self: *const Pool, r: *const Reservation) bool {
        if (r.outstanding() or r.si == NIL) return false;
        if (self.needs_credit and !r.credit) return false;
        for (std.enums.values(Family)) |f| {
            if (self.uses(f) and r.fds[@backingInt(f)] < 0) return false;
        }
        return true;
    }

    fn count(self: *Pool) void {
        var n: u32 = 0;
        for (self.items) |*r| {
            if (self.whole(r)) n += 1;
        }
        self.held.store(n, .monotonic);
    }

    /// Acquires every part not held of every reservation not granted, in
    /// order (sockets, slot, credit), until one is refused. What is held is
    /// kept: a reservation's slot is Recovery's whether or not its socket
    /// can be had yet.
    fn acquireMissing(self: *Pool, w: *wrk.Worker) void {
        var why: Shortage = .none;
        var asked = true;
        outer: for (self.items) |*r| {
            if (r.outstanding()) continue;
            for (std.enums.values(Family)) |f| {
                const k = @backingInt(f);
                if (!self.uses(f) or r.fds[k] >= 0) continue;
                // Rested for like a new flow's search, and no attempt.
                const searches = &w.recovery.searches[k];
                if (!searches.mayAsk(sys.nowNs())) {
                    why = .source_port;
                    asked = false;
                    break :outer;
                }
                const p = takeRested(&w.ports, f, searches) catch |e| {
                    why = shortage(e);
                    break :outer;
                };
                r.fds[k] = p.fd;
                r.ports[k] = p.port;
            }
            if (r.si == NIL) {
                r.si = w.sessions.alloc() orelse {
                    why = .session_slot;
                    break :outer;
                };
            }
            if (self.needs_credit and !r.credit) {
                if (w.shared.budgets.claimFlow(self.lid) != .charged) {
                    why = .flow_credit;
                    break :outer;
                }
                r.credit = true;
            }
        }
        if (why != .none and asked) _ = self.refused[@backingInt(why) - 1].fetchAdd(1, .monotonic);
        self.unavailable.store(@backingInt(why), .monotonic);
        self.count();
        udp.noteHeld(w);
        self.say();
    }

    /// A granted reservation is outstanding no more: its replacement's old
    /// binding has retired and that one's port has rested, or the run stops.
    fn settled(self: *Pool, w: *wrk.Worker, r: *Reservation) void {
        r.rests = -1;
        w.recovery.owed -= 1;
        _ = self.outstanding.fetchSub(1, .monotonic);
        _ = self.returned.fetchAdd(1, .monotonic);
    }

    /// Logs what is held when it, or the reason the rest is not, changed.
    fn say(self: *Pool) void {
        const held = self.held.load(.monotonic);
        const why = self.unavailableReason();
        if (self.said) |s| if (s.held == held and s.why == why) return;
        self.said = .{ .held = held, .why = why };
        var ports: [160]u8 = undefined;
        var n: usize = 0;
        for (self.items) |*r| {
            for (r.fds, r.ports) |fd, p| {
                if (fd < 0) continue;
                const w = std.mem.print(ports[n..], "{s}{d}", .{ if (n == 0) "" else ",", p }) catch break;
                n += w.len;
            }
        }
        const on: []const u8 = if (n == 0) "none" else ports[0..n];
        if (why == .none) {
            sys.info("recovery: cell {s} worker {d} holds {d} of {d} replacement reservations (udp source ports {s}): each is a session slot off this worker's free list, a socket bound to its own source port per address family, {d} submission entries{s}; Data, checks and other programs cannot take them", .{
                self.cell_name, self.worker, held, self.requested(), on, SQ_ENTRIES, if (self.needs_credit) " and a max_flows credit" else "",
            });
        } else {
            sys.warn("recovery: cell {s} worker {d} holds {d} of {d} replacement reservations (udp source ports {s}); {d} not whole: {s}. A replacement that finds none free is deferred (zl4_udp_moves_refused reason recovery) and its flow keeps its binding; asked again on this worker's tick, at most every {d} ms", .{
                self.cell_name, self.worker, held, self.requested(), on, self.requested() - held, why.text(), RETRY_MS,
            });
        }
    }

    /// Returns and closes every held part, once. A granted reservation is
    /// left to its old binding, which then frees as any other.
    fn release(self: *Pool, w: *wrk.Worker) void {
        if (self.closed) return;
        self.closed = true;
        var closed: u32 = 0;
        for (self.items) |*r| {
            if (self.whole(r)) closed += 1;
            if (r.rests >= 0) self.settled(w, r);
            for (&r.fds, &r.ports) |*fd, *p| {
                if (fd.* >= 0) w.ports.unused(fd.*);
                fd.* = -1;
                p.* = 0;
            }
            if (r.si != NIL) w.sessions.free(r.si);
            r.si = NIL;
            if (r.credit) w.shared.budgets.releaseFlow(self.lid);
            r.credit = false;
        }
        self.count();
        udp.noteHeld(w);
        // A worker released before `acquire` ran held nothing to say.
        if (self.said == null) return;
        sys.info("recovery: cell {s} worker {d} returned {d} of {d} reservations at stop; granted={d} returned={d}", .{
            self.cell_name, self.worker, closed, self.requested(), self.granted.load(.monotonic), self.returned.load(.monotonic),
        });
    }
};

/// The pools of every worker for the run: `per_worker` consecutive pools per
/// worker, one per funded cell.
pub const Pools = struct {
    all: []Pool = &.{},
    per_worker: usize = 0,

    pub fn ofWorker(self: Pools, id: u32) []Pool {
        return self.all[@as(usize, id) * self.per_worker ..][0..self.per_worker];
    }
};

/// The families of a cell's UDP servers, a bit per `Family`.
pub fn familiesOf(cfg: *const config.Config, cell: u16) u2 {
    var bits: u2 = 0;
    for (cfg.listeners) |*l| {
        if (l.cell_index != cell or l.proto != .udp) continue;
        for (l.servers) |srv| bits |= @as(u2, 1) << @backingInt(Family.of(srv.addr));
    }
    return bits;
}

/// One pool per worker and funded cell, holding nothing yet: what can fail
/// is allocated before the workers are staged.
pub fn plan(gpa: std.mem.Allocator, cfg: *const config.Config) std.mem.Allocator.Error!Pools {
    var per: usize = 0;
    for (cfg.cells) |*c| {
        if (c.min_moves > 0) per += 1;
    }
    if (per == 0) return .{};
    const all = try gpa.alloc(Pool, per * cfg.workers);
    for (0..cfg.workers) |wi| {
        var k: usize = 0;
        for (cfg.cells, 0..) |*c, ci| {
            if (c.min_moves == 0) continue;
            const items = try gpa.alloc(Reservation, c.min_moves);
            for (items) |*r| r.* = .{};
            const lid = for (cfg.listeners, 0..) |*l, li| {
                if (l.cell_index == ci and l.proto == .udp) break li;
            } else 0; // the plan refused such a cell
            all[wi * per + k] = .{
                .cell = @intCast(ci),
                .cell_name = c.name,
                .worker = @intCast(wi),
                .lid = @intCast(lid),
                .families = familiesOf(cfg, @intCast(ci)),
                .needs_credit = c.guarantee == .enforced,
                .items = items,
            };
            k += 1;
        }
    }
    return .{ .all = all, .per_worker = per };
}

/// Acquires a staged worker's reservations as far as they can be now, and
/// says what is held. Called by main once, before the worker serves.
pub fn acquire(w: *wrk.Worker) void {
    for (w.recovery.pools) |*p| p.acquireMissing(w);
    keep(w);
}

/// Asks again for what is not whole, at most every `RETRY_MS`; the worker's
/// tick calls this.
pub fn retry(w: *wrk.Worker) void {
    for (w.recovery.pools) |*p| {
        if (p.closed or p.unavailableReason() == .none or w.now < p.next_try_ms) continue;
        p.next_try_ms = w.now + RETRY_MS;
        p.acquireMissing(w);
        keep(w);
    }
}

fn keep(w: *wrk.Worker) void {
    var n: u32 = 0;
    for (w.recovery.pools) |*p| n += p.held.load(.monotonic);
    w.recovery.sq_keep = n * SQ_ENTRIES;
}

/// The whole reservation a replacement is being made on. Nothing is granted
/// until `grant`; a refusal before `socket` leaves the reservation as it was.
pub const Draw = struct {
    pool: *Pool,
    k: u32,

    fn item(self: Draw) *Reservation {
        return &self.pool.items[self.k];
    }

    pub fn slot(self: Draw) u32 {
        return self.item().si;
    }

    pub fn claim(self: Draw) budget.Budgets.Claim {
        return if (self.item().credit) .charged else .uncharged;
    }

    /// The held socket's source port.
    pub fn port(self: Draw, family: Family) u16 {
        return self.item().ports[@backingInt(family)];
    }

    /// The held socket for `family`, with the listener's options.
    pub fn socket(self: Draw, family: Family, opts: sys.UpstreamOpts) sys.fd_t {
        const fd = self.item().fds[@backingInt(family)];
        sys.setDatagramBuffers(fd, opts);
        return fd;
    }

    /// Refused after the socket was touched: it is never used again,
    /// whatever failed. The slot and the credit stay; a socket that cannot
    /// be had again now is a shortage like any other.
    pub fn rollback(self: Draw, w: *wrk.Worker, family: Family) void {
        const r = self.item();
        w.ports.unused(r.fds[@backingInt(family)]);
        r.fds[@backingInt(family)] = -1;
        r.ports[@backingInt(family)] = 0;
        self.pool.acquireMissing(w);
        keep(w);
    }

    /// The replacement is committed: the new binding owns the slot, the
    /// socket and the credit from here, and the reservation is outstanding
    /// until `old` retires.
    pub fn grant(self: Draw, w: *wrk.Worker, family: Family, old: u32) void {
        const r = self.item();
        r.si = NIL;
        r.fds[@backingInt(family)] = -1;
        r.ports[@backingInt(family)] = 0;
        r.credit = false;
        r.old = old;
        _ = self.pool.outstanding.fetchAdd(1, .monotonic);
        _ = self.pool.granted.fetchAdd(1, .monotonic);
        w.recovery.owed += 1;
        self.pool.count();
        keep(w);
    }
};

/// A whole reservation for a replacement on listener `lid`; null when its
/// cell funds no Recovery, and the replacement takes what is free.
pub fn draw(w: *wrk.Worker, lid: u16) error{NoneFree}!?Draw {
    const cell = w.listeners[lid].cfg.cell_index;
    for (w.recovery.pools) |*p| {
        if (p.cell != cell) continue;
        for (p.items, 0..) |*r, k| {
            if (p.whole(r)) return .{ .pool = p, .k = @intCast(k) };
        }
        return error.NoneFree;
    }
    return null;
}

/// Source ports of its `max_source_ports` that listener `lid`'s cell keeps for
/// its reservations: one for each and address family, held yet or not. A move
/// takes one with it, and the old binding's takes its place at the end of that
/// one's rest, so the cell never has more than its limit.
pub fn portsKept(w: *const wrk.Worker, lid: u16) u32 {
    for (w.recovery.pools) |*p| {
        if (p.cell == w.listeners[lid].cfg.cell_index)
            return p.requested() * @popCount(p.families) - p.outstanding.load(.monotonic);
    }
    return 0;
}

/// Session `si` has retired: its last operation completed. If a funded
/// replacement retired it, its slot and its flow credit (`credit`) refill the
/// reservation that replacement drew on, and true is returned: the caller
/// neither frees the slot nor releases the credit. Its source port may rest
/// on, on descriptor `rests` (reuse.zig). The move's claim on ports lasts as
/// long: until `portRested` the reservation takes none, or each move would
/// take one more of the ports new flows and checks share.
pub fn refill(w: *wrk.Worker, si: u32, credit: bool, rests: ?sys.fd_t) bool {
    if (w.recovery.owed == 0) return false;
    for (w.recovery.pools) |*p| {
        for (p.items) |*r| {
            if (r.old != si) continue;
            r.old = NIL;
            if (p.closed) {
                p.settled(w, r);
                return false;
            }
            // Freed and taken again at once: the free list is LIFO, so this
            // is the same slot with its generation advanced.
            w.sessions.free(si);
            r.si = w.sessions.alloc().?;
            std.debug.assert(r.si == si);
            r.credit = credit;
            if (rests) |fd| {
                r.rests = fd;
                udp.noteHeld(w);
                return true;
            }
            p.settled(w, r);
            p.acquireMissing(w);
            keep(w);
            return true;
        }
    }
    return false;
}

/// The port that rested on descriptor `fd` is anyone's. If a reservation
/// waited for it, it takes a port again now.
pub fn portRested(w: *wrk.Worker, fd: sys.fd_t) void {
    if (w.recovery.owed == 0) return;
    for (w.recovery.pools) |*p| {
        for (p.items) |*r| {
            if (r.rests != fd) continue;
            p.settled(w, r);
            p.acquireMissing(w);
            keep(w);
            return;
        }
    }
}

/// Returns and closes every reservation of this worker, once: when it
/// drains, or when it is released without serving.
pub fn close(w: *wrk.Worker) void {
    for (w.recovery.pools) |*p| p.release(w);
    w.recovery.sq_keep = 0;
}

/// Session slots the reservations hold, whole or not: off their worker's
/// free list, yet no flow's session.
pub fn slotsHeld(pools: []const Pool) u64 {
    var n: u64 = 0;
    for (pools) |*p| {
        for (p.items) |*r| n += @intFromBool(r.si != NIL);
    }
    return n;
}

/// Automatic source ports the reservations' sockets hold, whole or not.
pub fn portsHeld(pools: []const Pool) u64 {
    var n: u64 = 0;
    for (pools) |*p| {
        for (p.items) |*r| {
            for (r.fds) |fd| n += @intFromBool(fd >= 0);
        }
    }
    return n;
}

/// Reservations whole and free across pools.
pub fn wholeHeld(pools: []const Pool) u64 {
    var n: u64 = 0;
    for (pools) |*p| n += p.held.load(.monotonic);
    return n;
}

const Fail = error{ descriptor, source_port, memory, socket };

fn shortage(e: Fail) Shortage {
    return switch (e) {
        error.descriptor => .descriptor,
        error.source_port => .source_port,
        error.memory => .memory,
        error.socket => .socket,
    };
}

/// A reservation's source port, and the socket that holds it.
const Port = struct { fd: sys.fd_t, port: u16 };

/// The one way Recovery takes a source port (#187): one that no flow used too
/// recently, of this run or an earlier one. This run's still rest, so the
/// kernel does not offer them; one an earlier run used is turned down like a
/// new flow's, and rests without its guard, or no late datagram would be heard.
/// Held, a port is no flow's, so it stays rested unless something reaches it.
/// `Ports.unused` finds that out when Recovery gives it back: one a replacement
/// was refused on, or one still held at the stop. No submission has named the
/// socket, so that is at once. A port a replacement committed on is that
/// binding's from then on, and rests once that has ended.
fn takeRested(ports: *reuse.Ports, family: Family, searches: *port_search.Searches) Fail!Port {
    for (0..reuse.Ports.tries) |_| {
        const h = try takePort(family, searches);
        if (ports.accept(h.fd, .guarded) != null) return h;
    }
    return error.source_port;
}

/// A new socket, guarded and then bound to an automatic port. No gap between
/// finding the port and holding it.
fn takePort(family: Family, searches: *port_search.Searches) Fail!Port {
    const af: u16 = if (family == .ipv4) linux.AF.INET else linux.AF.INET6;
    const fd = sys.makeDatagramUpstream(af, .{}) catch |e| return switch (e) {
        error.DescriptorsUnavailable => error.descriptor,
        error.MemoryUnavailable => error.memory,
        error.Sys => error.socket,
    };
    errdefer sys.closeFd(fd);
    // Both ways while it is still unbound: a host that refuses either could
    // never commit a replacement on this socket.
    if (!guard(fd) or !enableReplies(fd) or !guard(fd)) return error.socket;
    const any = sys.Addr{ .family = af };
    var ss: posix.sockaddr.storage = undefined;
    const len = any.toSockaddr(&ss);
    const began = sys.nowNs();
    const bound = linux.errno(linux.bind(fd, @ptrCast(&ss), len));
    if (bound == .SUCCESS or bound == .ADDRINUSE)
        searches.asked(began, sys.nowNs(), bound == .SUCCESS);
    switch (bound) {
        .SUCCESS => {},
        .ADDRINUSE, .ADDRNOTAVAIL => return error.source_port,
        .NOBUFS, .NOMEM => return error.memory,
        else => return error.socket,
    }
    const local = sys.localAddr(fd) catch return error.socket;
    return .{ .fd = fd, .port = local.port };
}

/// An unconnected UDP socket accepts any sender, and connect(2) filters only
/// what comes after it: what was queued before stays. So everything is
/// dropped from before the bind on.
fn guard(fd: sys.fd_t) bool {
    const drop = [_]sys.SockFilter{.{ .code = 0x06, .jt = 0, .jf = 0, .k = 0 }}; // BPF_RET | BPF_K, 0 bytes
    const prog = sys.SockFprog{ .len = drop.len, .filter = &drop };
    return linux.errno(linux.setsockopt(fd, sys.SOL_SOCKET, linux.SO.ATTACH_FILTER, @ptrCast(&prog), @sizeOf(sys.SockFprog))) == .SUCCESS;
}

/// Lifts the guard: the socket is connected, so only its backend reaches it.
pub fn enableReplies(fd: sys.fd_t) bool {
    const ignored: i32 = 0;
    return linux.errno(linux.setsockopt(fd, sys.SOL_SOCKET, linux.SO.DETACH_FILTER, std.mem.asBytes(&ignored), @sizeOf(i32))) == .SUCCESS;
}

test "a port too young for Recovery rests where a late datagram is heard" {
    if (@import("builtin").target.os.tag != .linux) return error.SkipZigTest;
    const table = try std.heap.page_allocator.create(reuse.Table);
    defer std.heap.page_allocator.destroy(table);
    @memset(std.mem.asBytes(table), 0);
    // Every port in use by a run that is gone.
    for (&table.ports[0]) |*p| p.store(std.math.maxInt(u64), .monotonic);
    const rule = reuse.Rule{ .after_ms = 10_000, .table = table };
    var ports = reuse.Ports{};
    try ports.init(&rule);
    defer ports.deinit();
    var searches: port_search.Searches = .{};
    try std.testing.expectError(error.source_port, takeRested(&ports, .ipv4, &searches));
    try std.testing.expectEqual(@as(u32, reuse.Ports.tries), ports.count());
    const backend = try sys.socket(linux.AF.INET, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC, 0);
    defer sys.closeFd(backend);
    for (ports.resting.items) |r| {
        var to = sys.Addr.parse("127.0.0.1:0") catch unreachable;
        to.port = (try sys.localAddr(r.fd)).port;
        var ss: posix.sockaddr.storage = undefined;
        const len = to.toSockaddr(&ss);
        try std.testing.expectEqual(@as(usize, 4), linux.sendto(backend, "late", 4, 0, @ptrCast(&ss), len));
    }
    // Past every first rest, and before the end of any that began again.
    sys.sleepMs(20);
    const due = sys.nowMs() + 10_000;
    for (0..reuse.Ports.tries) |_| try std.testing.expectEqual(reuse.Ports.Turn.again, ports.turn(due));
    try std.testing.expectEqual(reuse.Ports.Turn.idle, ports.turn(due));
}

// The guard drops what reaches a held port, and the kernel counts it.
test "a held port that something reached rests when it is given back, and another is free at once" {
    if (@import("builtin").target.os.tag != .linux) return error.SkipZigTest;
    const table = try std.heap.page_allocator.create(reuse.Table);
    defer std.heap.page_allocator.destroy(table);
    @memset(std.mem.asBytes(table), 0);
    const rule = reuse.Rule{ .after_ms = 10_000, .table = table };
    var ports = reuse.Ports{};
    try ports.init(&rule);
    defer ports.deinit();
    var searches: port_search.Searches = .{};
    const peer = try sys.socket(linux.AF.INET, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC, 0);
    defer sys.closeFd(peer);
    for ([_]bool{ false, true }) |late| {
        const h = try takeRested(&ports, .ipv4, &searches);
        try std.testing.expectEqual(@as(u64, std.math.maxInt(u64)), table.ports[0][h.port].load(.monotonic));
        if (late) {
            var to = sys.Addr.parse("127.0.0.1:0") catch unreachable;
            to.port = h.port;
            var ss: posix.sockaddr.storage = undefined;
            const len = to.toSockaddr(&ss);
            try std.testing.expectEqual(@as(usize, 4), linux.sendto(peer, "late", 4, 0, @ptrCast(&ss), len));
        }
        ports.unused(h.fd);
        try std.testing.expectEqual(late, table.ports[0][h.port].load(.monotonic) == std.math.maxInt(u64));
        try std.testing.expectEqual(@as(u32, @intFromBool(late)), ports.count());
    }
}

test "a held socket keeps its port through connect, drops what came before the guard is lifted, and no other socket can bind the port" {
    if (@import("builtin").target.os.tag != .linux) return error.SkipZigTest;
    var searches: port_search.Searches = .{};
    const h = try takePort(.ipv4, &searches);
    defer sys.closeFd(h.fd);
    try std.testing.expect(h.port != 0);
    // The backend, and a stranger on another port.
    var peers: [2]sys.fd_t = undefined;
    for (&peers) |*fd| {
        fd.* = try sys.socket(linux.AF.INET, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC, 0);
        try sys.bind(fd.*, sys.Addr.parse("127.0.0.1:0") catch unreachable);
    }
    defer for (peers) |fd| sys.closeFd(fd);
    var ss: posix.sockaddr.storage = undefined;
    var to = sys.Addr.parse("127.0.0.1:0") catch unreachable;
    to.port = h.port;
    const len = to.toSockaddr(&ss);
    for (peers) |fd| try std.testing.expectEqual(@as(usize, 5), linux.sendto(fd, "early", 5, 0, @ptrCast(&ss), len));
    try sys.connectDatagram(h.fd, try sys.localAddr(peers[0]));
    try std.testing.expectEqual(@as(usize, 7), linux.sendto(peers[0], "guarded", 7, 0, @ptrCast(&ss), len));
    sys.sleepMs(10); // loopback delivers within the send, or just after it
    try std.testing.expect(enableReplies(h.fd));
    try std.testing.expectEqual(h.port, (try sys.localAddr(h.fd)).port);
    var buf: [16]u8 = undefined;
    try std.testing.expectEqual(linux.E.AGAIN, linux.errno(linux.recvfrom(h.fd, &buf, buf.len, 0, null, null)));
    // Now its backend reaches it, and the stranger does not.
    _ = linux.sendto(peers[1], "stranger", 8, 0, @ptrCast(&ss), len);
    try std.testing.expectEqual(@as(usize, 5), linux.sendto(peers[0], "reply", 5, 0, @ptrCast(&ss), len));
    var pfd = [_]linux.pollfd{.{ .fd = h.fd, .events = linux.POLL.IN, .revents = 0 }};
    try std.testing.expectEqual(@as(usize, 1), linux.poll(&pfd, 1, 1000));
    const got = linux.recvfrom(h.fd, &buf, buf.len, 0, null, null);
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(got));
    try std.testing.expectEqualStrings("reply", buf[0..got]);
    try std.testing.expectEqual(linux.E.AGAIN, linux.errno(linux.recvfrom(h.fd, &buf, buf.len, 0, null, null)));
    const other = try sys.socket(linux.AF.INET, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC, 0);
    defer sys.closeFd(other);
    try std.testing.expectError(error.Sys, sys.bind(other, .{ .family = linux.AF.INET, .port = h.port }));
}

// One socket per address family, each on a port of its own: a held IPv4
// socket cannot be connected to an IPv6 backend, nor give it its port.
test "a held IPv6 socket has its own port and reaches an IPv6 backend from it" {
    if (@import("builtin").target.os.tag != .linux) return error.SkipZigTest;
    var searches: [2]port_search.Searches = @splat(.{});
    const backend = try sys.socket(linux.AF.INET6, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC, 0);
    defer sys.closeFd(backend);
    sys.bind(backend, sys.Addr.parse("[::1]:0") catch unreachable) catch return error.SkipZigTest; // no IPv6 here
    const v4 = try takePort(.ipv4, &searches[0]);
    defer sys.closeFd(v4.fd);
    const v6 = try takePort(.ipv6, &searches[1]);
    defer sys.closeFd(v6.fd);
    try std.testing.expect(v6.port != 0 and v6.port != v4.port);
    try sys.connectDatagram(v6.fd, try sys.localAddr(backend));
    try std.testing.expect(enableReplies(v6.fd));
    try std.testing.expectEqual(@as(usize, 3), linux.write(v6.fd, "six", 3));
    var pfd = [_]linux.pollfd{.{ .fd = backend, .events = linux.POLL.IN, .revents = 0 }};
    try std.testing.expectEqual(@as(usize, 1), linux.poll(&pfd, 1, 1000));
    var from: posix.sockaddr.storage = undefined;
    var from_len: linux.socklen_t = @sizeOf(posix.sockaddr.storage);
    var buf: [8]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 3), linux.recvfrom(backend, &buf, buf.len, 0, @ptrCast(&from), &from_len));
    try std.testing.expectEqual(v6.port, sys.Addr.fromSockaddr(&from).port);
}
