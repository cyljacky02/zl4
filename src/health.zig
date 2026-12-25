//! health.zig — active backend probing, off the data path.
//!
//! One thread probes every checked backend, many at once over one poll set,
//! so a group of slow backends costs one timeout, not N of them. Workers see
//! the result through a single atomic version counter and rebuild their
//! local view lazily.
//!
//! Turns (#170). Every checked backend is a target with its own due time: a
//! turn falls due `health_interval` after the previous one began. Due targets
//! go oldest first, by the time a probe last left this host for them, so a
//! target that could not be probed goes ahead of one that was, whatever its
//! position in the configuration. At most `MAX_IN_FLIGHT` checks are in
//! flight, and every listener with checks keeps one slot for itself. With
//! N checked servers on H listeners, a due check starts within
//! ceil(N / (256 - H + 1)) x the longest
//! `health_timeout` (plus one tick), but only while this host can issue
//! checks, this thread runs, and issuing and settling checks take next to no
//! time: a pass starts checks for at most one tick and then looks at those in
//! flight, so slow socket or connect calls, or a paused or starved thread,
//! stretch the bound by that time. It is not a guarantee.
//!
//! A probe has three outcomes (#169). `pass`: the TCP handshake completed in
//! time. `fail`: the backend refused, the network said it is unreachable, or
//! nothing came back in time. `unknown`: this host could not issue the probe
//! (no descriptor, no source port, no socket memory, or its own policy
//! denied the socket or the connect; see `connectRefusal`). Only the first two are
//! evidence about the backend: they move the rise and fall counts and the
//! time of the last real result. An unknown moves neither; it is counted by
//! reason, and the result it could not refresh is reported stale once it is
//! older than `upstream.freshnessBoundMs`.
//!
//! Shortage (#171). A probe that cannot have a socket of its own, because the
//! descriptors, the source ports or the kernel's memory for one are used up,
//! runs on the check slot that is held for its address family (`control.zig`).
//! While another probe is on it, it waits, and so does everything due later in
//! that family. So checks go on through any shortage of descriptors and ports,
//! one at a time for each family in the worst case. Due targets go oldest first,
//! so every other target of the family goes at most once before a due one:
//! between two turns of a backend lie at most the longer of its
//! `health_interval` and `health_timeout`, and the `health_timeout` of every
//! other checked backend of the family (plus one tick for each). `health_fall` such rounds and one timeout later at most, an outage
//! is DOWN. No result is guessed meanwhile: what is not checked grows stale.
//! Only where no slot is held is a turn spent as an unknown, unless this
//! checker's own probes hold what is short: then it waits for one to settle.
//! Turns more than one
//! interval late are counted, and what is waiting is on /metrics. A stop ends
//! the sweep within one tick: no probe starts after it, and the checks in
//! flight, including any the last poll saw settle, are closed without a
//! result.
//!
//! Clocks (#170). Each turn is timed when it actually begins, and its
//! deadline runs from there; one pass starts checks for at most one tick
//! before it looks at those in flight again. A check counts by when the
//! backend answered, not when this thread looked. A look by the deadline is
//! a pass. After it, the kernel's `TCP_INFO` time decides: a handshake it
//! places by the deadline is a pass, one it places after is a fail, and one
//! it cannot place on either side (the backend sent a banner after the
//! handshake, so the last ACK is the banner's) is an unknown, never a fail.
//! A probe that a poll saw pending is looked at again before it fails at its
//! deadline. A pass is dated by the earliest its handshake can have been, a
//! fail by the deadline it missed. An unreadable SO_ERROR is an unknown,
//! never a pass. See `answer` for the kernel assumptions.
//!

const std = @import("std");
const sys = @import("sys.zig");
const config = @import("config.zig");
const upstream = @import("upstream.zig");
const wrk = @import("worker.zig");
const control = @import("control.zig");

const linux = sys.linux;
const Unissued = upstream.Unissued;
const Family = control.Family;

const POLLOUT: i16 = linux.POLL.OUT;
const POLLERR: i16 = linux.POLL.ERR;
const POLLHUP: i16 = linux.POLL.HUP;
/// Checks in flight at once, across every listener (main's batch size).
pub const MAX_IN_FLIGHT = 256;
/// The longest the checker sleeps, and so how late it can notice a stop.
pub const TICK_MS = 50;
/// How long the checker rests after a poll that failed.
const RETRY_MS = 10;

comptime {
    // Every listener can keep a slot of its own.
    std.debug.assert(config.MAX_LISTENERS_HINT <= MAX_IN_FLIGHT);
}

/// What one probe found.
pub const Outcome = union(enum) {
    pass,
    fail,
    unknown: Unissued,
};

pub const Checker = struct {
    shared: *wrk.Shared,
    /// The held check slots (#171).
    slots: *control.Slots,
    /// What `prepare` allocated: one entry per checked backend.
    targets: []Target = &.{},
    order: []u32 = &.{},

    /// Checked backends across every listener with `health on`: the checker
    /// is required when there is one.
    pub fn checkedTargets(cfg: *const config.Config) usize {
        var n: usize = 0;
        for (cfg.listeners) |*l| {
            if (l.health.enabled) n += l.servers.len;
        }
        return n;
    }

    /// Allocates what the sweep needs, on the caller's thread before the
    /// start can succeed (#177): a checker that could not have it would
    /// otherwise leave configured checks silently unrun. Nothing is held on
    /// error, and the log has said why.
    pub fn prepare(self: *Checker) error{OutOfMemory}!void {
        const n = checkedTargets(self.shared.cfg);
        if (n == 0) return;
        const alloc = std.heap.page_allocator;
        self.targets = alloc.alloc(Target, n) catch {
            sys.err("health checker: no memory for its {d} targets", .{n});
            return error.OutOfMemory;
        };
        self.order = alloc.alloc(u32, n) catch {
            sys.err("health checker: no memory for its {d} targets", .{n});
            alloc.free(self.targets);
            self.targets = &.{};
            return error.OutOfMemory;
        };
    }

    /// What every probe needs of this host besides a backend's answer,
    /// asked once per address family the checks use, on the caller's thread
    /// before anything is staged (#177): a TCP socket opened as `start`
    /// opens it, a connect on it and its socket error read back. The
    /// connect is to AF_UNSPEC (what a check slot's reset asks): it reaches
    /// no address and sends nothing, so it needs no backend, yet it is the
    /// same connect(2) a seccomp filter or an LSM is asked about. A refusal
    /// refuses the start, naming the call and its errno; a shortage (EMFILE,
    /// ENFILE, ENOBUFS, ENOMEM) is said as one, as it may pass by a later
    /// start. Not covered: a policy that refuses only some destinations (a
    /// netfilter rule, a cgroup connect hook, a `prohibit` route). The
    /// checks meet it, each such check an unknown (`denied`), never a vote
    /// against the backend; nor the checker's polls of its probes.
    pub fn verify(self: *const Checker) error{HealthProbeRefused}!void {
        var families: [2]u16 = undefined;
        var nf: usize = 0;
        var servers: usize = 0;
        for (self.shared.cfg.listeners) |*l| {
            if (!l.health.enabled) continue;
            for (l.servers) |srv| {
                servers += 1;
                const f = srv.check_addr.family;
                if (std.mem.indexOfScalar(u16, families[0..nf], f) == null and nf < families.len) {
                    families[nf] = f;
                    nf += 1;
                }
            }
        }
        for (families[0..nf]) |f| {
            const name = if (f == linux.AF.INET6) "IPv6" else "IPv4";
            const rc = linux.socket(f, linux.SOCK.STREAM | linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC, 0);
            if (linux.errno(rc) != .SUCCESS) return probeRefused(servers, name, "socket", linux.errno(rc));
            const fd: sys.fd_t = @intCast(rc);
            defer sys.closeFd(fd);
            var sa = std.mem.zeroes(std.posix.sockaddr);
            sa.family = linux.AF.UNSPEC;
            const c = linux.errno(linux.connect(fd, @ptrCast(&sa), @sizeOf(std.posix.sockaddr)));
            if (c != .SUCCESS) return probeRefused(servers, name, "connect", c);
            if (sys.sockError(fd) == null) {
                sys.err("health checker: `health` asks for active checks of {d} server(s), and the socket error of an {s} TCP socket could not be read, so no check's answer could be; the start is refused before anything is staged", .{ servers, name });
                return error.HealthProbeRefused;
            }
        }
    }

    fn probeRefused(servers: usize, family: []const u8, comptime call: []const u8, e: linux.E) error{HealthProbeRefused} {
        const kind = switch (e) {
            .MFILE, .NFILE, .NOBUFS, .NOMEM => "met a shortage",
            else => "was refused",
        };
        sys.err("health checker: `health` asks for active checks of {d} server(s), and " ++ call ++ " on an {s} TCP socket {s} with {s} (errno {d}) before anything was staged, so no check could be issued; the start is refused. A shortage may pass by a later start; under a seccomp profile, allow socket and connect", .{ servers, family, kind, sys.errnoName(e), @backingInt(e) });
        return error.HealthProbeRefused;
    }

    /// Frees what `prepare` allocated, once no thread runs the checker.
    pub fn release(self: *Checker) void {
        const alloc = std.heap.page_allocator;
        if (self.targets.len > 0) alloc.free(self.targets);
        if (self.order.len > 0) alloc.free(self.order);
        self.targets = &.{};
        self.order = &.{};
    }

    /// Sweeps until the stop flag is set, with what `prepare` allocated.
    pub fn run(self: *Checker) void {
        if (self.targets.len == 0) return;
        var sweep = Sweep{ .shared = self.shared, .slots = self.slots, .targets = self.targets, .order = self.order, .since = sys.nowMs() };
        sweep.init();
        sys.info("health checker started", .{});
        sweep.run();
        // Every check has given its slot back.
        control.close(self.slots);
    }
};

/// One checked backend, as the checker schedules it. Checker thread only.
const Target = struct {
    group: u16,
    server: u16,
    /// When its next turn is due.
    due_ms: u64,
    /// When a probe last left this host for it; 0 before the first.
    issued_ms: u64 = 0,
    in_flight: bool = false,
    family: Family,
};

const Probe = struct {
    target: u32,
    /// When this probe's turn began, just before its connect.
    issued_ms: u64,
    deadline_ms: u64,
    /// It runs on its family's check slot, not on a socket of its own.
    on_slot: bool = false,
};

/// What a probe found, and when the backend gave that answer.
const Settled = struct {
    outcome: Outcome,
    at_ms: u64,
    /// Set when an issued check is an unknown because this host could not
    /// read or date its answer; it is counted as `local_other`.
    unresolved: ?Unresolved = null,
};

/// Why this host could not tell what an issued check's answer was.
const Unresolved = union(enum) {
    /// SO_ERROR could not be read from its socket.
    error_unreadable,
    /// Its socket could not be polled again at its deadline.
    poll_unreadable,
    /// Looked at `late_ms` after its deadline, and the kernel cannot place
    /// the handshake on either side of it. `ack_after_ms`: the kernel's
    /// last ACK, that long after the probe left, if it gave one.
    undated: struct { late_ms: u64, ack_after_ms: ?u64 },
};

const Sweep = struct {
    shared: *wrk.Shared,
    slots: *control.Slots,
    targets: []Target,
    /// Scratch for ordering the due targets.
    order: []u32,
    since: u64,
    /// The checks in flight, densely packed; `fds[k]` belongs to `probes[k]`.
    fds: [MAX_IN_FLIGHT]linux.pollfd = undefined,
    probes: [MAX_IN_FLIGHT]Probe = undefined,
    n: usize = 0,
    /// Checks in flight per listener, and how many of all of them are beyond
    /// each listener's first: the part of the slots the listeners share.
    per_group: [config.MAX_LISTENERS_HINT]u16 = @splat(0),
    shared_used: usize = 0,
    /// Listeners with checks; each keeps one of the checks in flight.
    checked_groups: usize = 0,
    /// By family: when a target that waits for a socket asks again, unless a
    /// probe settles first. Until then none of its family is started.
    wait_until: [2]u64 = .{ 0, 0 },
    /// Due targets were left for the next pass when its time ran out.
    more: bool = false,
    stale_ms: u64 = 0,

    fn init(self: *Sweep) void {
        var k: usize = 0;
        for (self.shared.cfg.listeners, 0..) |*l, gi| {
            if (!l.health.enabled) continue;
            self.checked_groups += 1;
            for (l.servers, 0..) |srv, si| {
                self.targets[k] = .{ .group = @intCast(gi), .server = @intCast(si), .due_ms = self.since, .family = .of(srv.check_addr) };
                k += 1;
            }
        }
    }

    fn listener(self: *const Sweep, t: *const Target) *const config.Listener {
        return &self.shared.cfg.listeners[t.group];
    }

    fn group(self: *const Sweep, t: *const Target) *upstream.Group {
        return &self.shared.groups[t.group];
    }

    /// One pass: start what is due, wait, settle what has answered.
    fn lap(self: *Sweep) void {
        // What the start could not hold is asked for again (#171).
        control.acquire(self.slots);
        self.startDue(sys.nowMs());
        // Starting takes time of its own: wait from when it ended.
        var now = sys.nowMs();
        const wake = self.nextWake(now);
        const rc = linux.poll(&self.fds, @intCast(self.n), @intCast(wake -| now));
        // A stop that arrived while polling: nothing it saw is a result.
        if (self.shared.stop.load(.acquire)) return;
        now = sys.nowMs();
        switch (linux.errno(rc)) {
            .SUCCESS => self.settle(now),
            .INTR => {},
            // This host stopped watching for a reason of its own: what
            // was in flight is unknown, not unanswered.
            .NOMEM => {
                self.closeAll(.{ .unknown = .send_resource });
                sys.sleepMs(RETRY_MS);
            },
            else => {
                self.closeAll(.{ .unknown = .local_other });
                sys.sleepMs(RETRY_MS);
            },
        }
        if (now < self.stale_ms) return;
        self.stale_ms = now + TICK_MS;
        for (self.shared.cfg.listeners, self.shared.groups) |*l, *g| {
            if (l.health.enabled) noteStale(g, self.since, now);
        }
    }

    fn run(self: *Sweep) void {
        while (!self.shared.stop.load(.acquire)) self.lap();
        // Stopped: nothing starts, and nothing in flight becomes a result.
        const abandoned = self.n;
        self.closeAll(null);
        sys.info("health checker stopped: {d} checks in flight closed without a result", .{abandoned});
    }

    /// Starts due targets, oldest first, while there are slots, for at most
    /// one tick: the checks in flight are looked at again, and a stop is
    /// seen, within a tick however many targets fall due at once.
    fn startDue(self: *Sweep, now: u64) void {
        self.more = false;
        var m: usize = 0;
        for (self.targets, 0..) |*t, i| {
            if (t.in_flight or t.due_ms > now or now < self.wait_until[@backingInt(t.family)]) continue;
            self.order[m] = @intCast(i);
            m += 1;
        }
        if (m == 0) return;
        std.mem.sort(u32, self.order[0..m], self.targets, before);
        for (self.order[0..m]) |i| {
            if (self.shared.stop.load(.acquire) or self.n == MAX_IN_FLIGHT) return;
            if (sys.nowMs() -| now >= TICK_MS) {
                self.more = true;
                return;
            }
            // One that waits keeps every later one of its family waiting, and
            // so its place; the other family goes on.
            const until = &self.wait_until[@backingInt(self.targets[i].family)];
            if (now < until.* or !self.canStart(self.targets[i].group)) continue;
            if (!self.start(i)) until.* = sys.nowMs() + TICK_MS;
        }
    }

    /// Whose probe left this host longest ago, then whose turn fell due
    /// first, then declaration order.
    fn before(targets: []Target, a: u32, b: u32) bool {
        const x = targets[a];
        const y = targets[b];
        if (x.issued_ms != y.issued_ms) return x.issued_ms < y.issued_ms;
        if (x.due_ms != y.due_ms) return x.due_ms < y.due_ms;
        return a < b;
    }

    /// A listener with nothing in flight may always start one check; beyond
    /// that it draws on the slots every listener's own one leaves over.
    fn canStart(self: *const Sweep, gi: u16) bool {
        if (self.per_group[gi] == 0) return true;
        return self.shared_used < MAX_IN_FLIGHT - self.checked_groups;
    }

    /// One target's turn, timed when it actually begins: on a socket of its
    /// own, or on its family's check slot when this host has none for it
    /// (#171). False if it must wait for a probe to settle; it keeps its place.
    fn start(self: *Sweep, i: u32) bool {
        const t = &self.targets[i];
        const slot = &self.slots[@backingInt(t.family)];
        slot.acquireNow();
        // The search for the slot's port can take milliseconds; they are not
        // the backend's.
        const now = sys.nowMs();
        const rc = linux.socket(
            self.group(t).servers[t.server].check_addr.family,
            linux.SOCK.STREAM | linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC,
            0,
        );
        // With no slot held, a port that came back a moment later than the slot
        // was asked for is this check's. Its close resets, as the slot's does,
        // so that the port is the slot's next and not in TIME_WAIT for a minute.
        if (linux.errno(rc) == .SUCCESS and slot.fd < 0) sys.resetOnClose(@intCast(rc));
        var why = if (linux.errno(rc) == .SUCCESS)
            self.issue(i, @intCast(rc), false, now) orelse return true
        else
            socketRefusal(linux.errno(rc));
        // This host's policy would refuse the slot's check as well.
        if (why != .denied) {
            if (slot.take()) |fd| {
                // Timed anew: the search for a port that ended in vain can have
                // taken a good part of the check's time.
                why = self.issue(i, fd, true, sys.nowMs()) orelse return true;
            } else if (slot.busy or (self.n > 0 and (why == .descriptor or why == .send_resource))) return false;
        }
        self.turn(t, now, false);
        self.recordTarget(t, .{ .outcome = .{ .unknown = why }, .at_ms = now });
        return true;
    }

    /// Connects `fd` to target `i`, whose turn this is unless this host could
    /// not issue the probe: then the reason, with `fd` given back.
    fn issue(self: *Sweep, i: u32, fd: sys.fd_t, on_slot: bool, now: u64) ?Unissued {
        const t = &self.targets[i];
        const g = self.group(t);
        var ss: std.posix.sockaddr.storage = undefined;
        const len = g.servers[t.server].check_addr.toSockaddr(&ss);
        const e = linux.errno(linux.connect(fd, @ptrCast(&ss), len));
        if (e == .INPROGRESS) {
            self.turn(t, now, true);
            t.in_flight = true;
            if (self.per_group[t.group] > 0) self.shared_used += 1;
            self.per_group[t.group] += 1;
            self.fds[self.n] = .{ .fd = fd, .events = POLLOUT, .revents = 0 };
            self.probes[self.n] = .{ .target = i, .issued_ms = now, .deadline_ms = now + self.listener(t).health.timeout_ms, .on_slot = on_slot };
            self.n += 1;
            _ = g.health_in_flight.fetchAdd(1, .monotonic);
            return null;
        }
        const alone = e == .SUCCESS and toItself(fd);
        self.release(t, fd, on_slot);
        const outcome: Outcome = if (e == .SUCCESS) (if (alone) .fail else .pass) else connectRefusal(e);
        if (outcome == .unknown) return outcome.unknown;
        self.turn(t, now, true);
        self.recordTarget(t, .{ .outcome = outcome, .at_ms = now });
        return null;
    }

    /// A probe is over: the slot's socket is reset and kept, any other closed.
    fn release(self: *Sweep, t: *const Target, fd: sys.fd_t, on_slot: bool) void {
        if (on_slot) self.slots[@backingInt(t.family)].give(self.group(t).servers[t.server].check_addr) else sys.closeFd(fd);
    }

    /// A turn begins; the next falls due one interval later. A probe that
    /// left this host puts the target behind every other due one.
    fn turn(self: *Sweep, t: *Target, now: u64, issued: bool) void {
        const h = self.listener(t).health;
        const g = self.group(t);
        const waited = now -| t.due_ms;
        t.due_ms = now + h.interval_ms;
        if (issued) t.issued_ms = now;
        if (waited > g.health_turn_wait_max_ms.load(.monotonic)) g.health_turn_wait_max_ms.store(waited, .monotonic);
        if (waited > h.interval_ms and g.evidence.len > t.server)
            _ = g.evidence[t.server].late_turns.fetchAdd(1, .monotonic);
    }

    fn recordTarget(self: *Sweep, t: *const Target, s: Settled) void {
        record(self.group(t), t.server, s, self.listener(t).health);
    }

    /// When to look again: the next deadline, due time or retry, at most one
    /// tick away. Publishes what is waiting while it looks.
    fn nextWake(self: *Sweep, now: u64) u64 {
        // A pass that ran out of time continues at once.
        var wake = if (self.more) now else now + TICK_MS;
        for (self.probes[0..self.n]) |p| wake = @min(wake, p.deadline_ms);
        var waiting: [config.MAX_LISTENERS_HINT]u32 = @splat(0);
        var oldest: [config.MAX_LISTENERS_HINT]u64 = @splat(0);
        for (self.targets) |*t| {
            if (t.in_flight) continue;
            if (t.due_ms > now) {
                wake = @min(wake, t.due_ms);
                continue;
            }
            // Due and not started: it waits for a slot or a resource, and
            // the next settled probe or deadline wakes the loop for it.
            waiting[t.group] += 1;
            oldest[t.group] = @max(oldest[t.group], now - t.due_ms);
        }
        for (self.shared.cfg.listeners, self.shared.groups, 0..) |*l, *g, gi| {
            if (!l.health.enabled) continue;
            g.health_waiting.store(waiting[gi], .monotonic);
            g.health_oldest_wait_ms.store(oldest[gi], .monotonic);
        }
        return wake;
    }

    /// Settles every check that has answered, and every one past its
    /// deadline as unanswered. Its socket is closed before the result is
    /// recorded, so its descriptor and port are free at once. A stop seen
    /// on the way leaves the rest without a result.
    fn settle(self: *Sweep, now: u64) void {
        var k = self.n;
        while (k > 0) {
            k -= 1;
            if (self.shared.stop.load(.acquire)) return;
            const p = self.fds[k];
            const probe = self.probes[k];
            const s = look(p.fd, p.revents, probe, now) orelse continue;
            const t = &self.targets[probe.target];
            self.remove(k);
            self.recordTarget(t, s);
        }
    }

    /// Closes every check in flight, recording `outcome` for each, or nothing.
    fn closeAll(self: *Sweep, outcome: ?Outcome) void {
        while (self.n > 0) {
            const t = &self.targets[self.probes[self.n - 1].target];
            self.remove(self.n - 1);
            if (outcome) |o| self.recordTarget(t, .{ .outcome = o, .at_ms = sys.nowMs() });
        }
    }

    fn remove(self: *Sweep, k: usize) void {
        const t = &self.targets[self.probes[k].target];
        t.in_flight = false;
        self.per_group[t.group] -= 1;
        if (self.per_group[t.group] > 0) self.shared_used -= 1;
        self.release(t, self.fds[k].fd, self.probes[k].on_slot);
        // What it held is free: whoever waits asks again.
        self.wait_until = .{ 0, 0 };
        self.n -= 1;
        self.fds[k] = self.fds[self.n];
        self.probes[k] = self.probes[self.n];
        _ = self.group(t).health_in_flight.fetchSub(1, .monotonic);
    }
};

/// Says once when a backend's last real result outlives the freshness bound.
/// A missing observation never freshens it: only `record` of a pass or fail
/// clears the flag.
fn noteStale(group: *upstream.Group, since: u64, now: u64) void {
    const bound = group.fresh_bound_ms;
    for (group.evidence, 0..) |*ev, i| {
        if (ev.stale_logged) continue;
        const result = ev.lastResult();
        const at = if (result == .none) since else ev.result_ms.load(.monotonic);
        const age = now -| at;
        if (age <= bound) continue;
        ev.stale_logged = true;
        var buf: [64]u8 = undefined;
        sys.warn("backend {s} health evidence is stale: last real result {s} {d} ms ago, bound {d} ms ({s})", .{
            group.servers[i].addr.str(&buf), @tagName(result), age, bound, ev.unavailableReason().text(),
        });
    }
}

/// What a probe's socket counts as when this thread looks at it: `revents`
/// from a poll that returned no later than `now`. Null while it is pending
/// before its deadline.
fn look(fd: sys.fd_t, revents: i16, probe: Probe, now: u64) ?Settled {
    if (revents != 0) return answer(fd, revents, probe, now);
    if (now < probe.deadline_ms) return null;
    // The poll that saw nothing may have looked before the deadline and this
    // thread only now, so a handshake may have completed in between. Look
    // again: a probe still pending now, after its deadline, was pending at it.
    var pfd = [1]linux.pollfd{.{ .fd = fd, .events = POLLOUT, .revents = 0 }};
    const rc = linux.poll(&pfd, 1, 0);
    const seen = sys.nowMs();
    if (linux.errno(rc) != .SUCCESS) return unresolved(.poll_unreadable, seen);
    if (pfd[0].revents == 0) return .{ .outcome = .fail, .at_ms = probe.deadline_ms };
    return answer(fd, pfd[0].revents, probe, seen);
}

/// What a check that became ready says, and when the backend said it.
/// `seen` is no earlier than the poll that saw it ready, so the handshake
/// (or refusal) happened between the probe's issue and `seen`.
///
/// A look by the deadline is a pass. A later look (a paused or starved
/// checker) is this host's delay, so the kernel's time decides: a handshake
/// it places by the deadline is a pass, and one it places after the deadline
/// is a fail. Where the kernel cannot place the handshake on one side (the
/// backend sent something after it, or there is no kernel time) the check is
/// an unknown: no evidence either way, and never a fail.
///
/// A pass is dated by the earliest the handshake can have been, so its age is
/// never understated; a fail by the deadline it missed.
fn answer(fd: sys.fd_t, revents: i16, probe: Probe, seen: u64) Settled {
    // An unreadable SO_ERROR is no observation of the backend at all.
    const so_error = sys.sockError(fd) orelse return unresolved(.error_unreadable, seen);
    if ((revents & (POLLERR | POLLHUP)) != 0 or so_error != 0) {
        // Late or not, a refusal is no pass; its time is when it was seen,
        // at the latest the deadline.
        return .{ .outcome = completionRefusal(so_error), .at_ms = @min(seen, probe.deadline_ms) };
    }
    if (toItself(fd)) return .{ .outcome = .fail, .at_ms = @min(seen, probe.deadline_ms) };
    const window = handshakeWindow(fd, probe.issued_ms, seen);
    const earliest = if (window) |w| w.earliest else probe.issued_ms;
    if (seen <= probe.deadline_ms) return .{ .outcome = .pass, .at_ms = earliest };
    if (window) |w| {
        if (w.latest <= probe.deadline_ms) return .{ .outcome = .pass, .at_ms = earliest };
        if (w.earliest > probe.deadline_ms) return .{ .outcome = .fail, .at_ms = probe.deadline_ms };
    }
    return unresolved(.{ .undated = .{
        .late_ms = seen - probe.deadline_ms,
        .ack_after_ms = if (window) |w| w.last_ack_ms -| probe.issued_ms else null,
    } }, seen);
}

/// Whether `fd` is connected to itself. With no listener on a local port, a
/// connect to it from a socket the kernel gave that same port succeeds, rarely
/// with ports to spare and surely when that one is the last free: nobody else
/// answered.
fn toItself(fd: sys.fd_t) bool {
    const peer = sys.peerAddr(fd) catch return false;
    return peer.eql(sys.localAddr(fd) catch return false);
}

fn unresolved(why: Unresolved, seen: u64) Settled {
    return .{ .outcome = .{ .unknown = .local_other }, .at_ms = seen, .unresolved = why };
}

/// The head of Linux `struct tcp_info` (include/uapi/linux/tcp.h), through
/// `tcpi_segs_in` (Linux 4.2).
const TcpInfo = extern struct {
    state: u8,
    _a: [55]u8,
    /// Milliseconds since the connection last received an ACK. `tcp_ack`
    /// stamps it (`tp->rcv_tstamp`) for the SYN-ACK that completes the
    /// handshake, and again for any later segment from the backend that
    /// reaches it, such as a banner: so it dates the handshake only while the
    /// SYN-ACK is the one segment received, and is otherwise only a bound
    /// after it.
    last_ack_recv: u32,
    _b: [80]u8,
    /// Segments received, the SYN-ACK included.
    segs_in: u32,

    comptime {
        std.debug.assert(@offsetOf(TcpInfo, "last_ack_recv") == 56);
        std.debug.assert(@offsetOf(TcpInfo, "segs_in") == 140);
    }
};
const TCP_ESTABLISHED = 1;
const TCP_CLOSE_WAIT = 8;
/// How far the kernel's time for an ACK can sit from this thread's clock,
/// either way. `tcpi_last_ack_recv` is a whole number of jiffies in ms, and
/// `sys.nowMs` (CLOCK_MONOTONIC_COARSE) advances on the same tick. A jiffy
/// is at most 10 ms (CONFIG_HZ >= 100); allow for reading the two a tick
/// apart at each end, and a ms of truncation. On 6.18 at HZ=1000 the
/// observed difference is within 1 ms.
const KERNEL_SLACK_MS = 2 * 10 + 2;

/// When the handshake completed, by the kernel's record: between `earliest`
/// and `latest` on this thread's clock.
const Window = struct {
    earliest: u64,
    latest: u64,
    /// The kernel's time of the last ACK received, unwidened.
    last_ack_ms: u64,
};

/// The kernel's bounds on when this probe's handshake completed, narrowed by
/// what is known without it: not before the probe was issued, not after it
/// was `seen` ready. The last ACK received is the handshake's if the SYN-ACK
/// is the only segment received; otherwise it is only a bound after it.
/// Null if the kernel cannot say, or says what cannot be.
fn handshakeWindow(fd: sys.fd_t, issued_ms: u64, seen: u64) ?Window {
    var info: TcpInfo = std.mem.zeroes(TcpInfo);
    var len: linux.socklen_t = @sizeOf(TcpInfo);
    const before = sys.nowMs();
    const rc = linux.getsockopt(fd, sys.IPPROTO_TCP, linux.TCP.INFO, @ptrCast(&info), &len);
    const after = sys.nowMs();
    if (linux.errno(rc) != .SUCCESS or len < @offsetOf(TcpInfo, "_b")) return null;
    if (info.state != TCP_ESTABLISHED and info.state != TCP_CLOSE_WAIT) return null;
    const exact = len >= @sizeOf(TcpInfo) and info.segs_in == 1;
    const latest = @min(seen, (after -| info.last_ack_recv) + KERNEL_SLACK_MS);
    const earliest = if (exact) @max(issued_ms, (before -| info.last_ack_recv) -| KERNEL_SLACK_MS) else issued_ms;
    if (latest < issued_ms or earliest > seen) return null;
    return .{ .earliest = earliest, .latest = latest, .last_ack_ms = before -| info.last_ack_recv };
}

/// socket(2) failed: nothing was sent, whatever the reason. EPERM and
/// EACCES are this host's policy (a seccomp filter, an LSM).
fn socketRefusal(e: linux.E) Unissued {
    return switch (e) {
        .MFILE, .NFILE => .descriptor,
        .NOBUFS, .NOMEM => .send_resource,
        .PERM, .ACCES => .denied,
        else => .local_other,
    };
}

/// connect(2) failed at once (#169). Only the network's answers about the
/// target are a fail: a refusal (ECONNREFUSED; a reset), an unreachable
/// network or host (ENETUNREACH, EHOSTUNREACH: no route, or a neighbour
/// that does not answer), a timeout, a reset, a host or network down.
/// Port exhaustion is EADDRNOTAVAIL for TCP (and EAGAIN where autobind
/// fails). EPERM and EACCES at once come only from this host's policy: a
/// seccomp filter, an LSM, a cgroup's connect hook, a netfilter rule that
/// refuses the SYN, a `prohibit` route (EACCES); a remote answer arrives
/// later, as the socket error, never in the call. Any other errno (EINVAL
/// for a blackhole route, an unsupported family, a bad descriptor) is this
/// host's own as well. None of these is a vote against the backend.
fn connectRefusal(e: linux.E) Outcome {
    return switch (e) {
        .CONNREFUSED, .NETUNREACH, .HOSTUNREACH, .TIMEDOUT, .CONNRESET, .HOSTDOWN, .NETDOWN => .fail,
        .ADDRNOTAVAIL, .AGAIN => .{ .unknown = .source_port },
        .NOBUFS, .NOMEM => .{ .unknown = .send_resource },
        .PERM, .ACCES => .{ .unknown = .denied },
        else => .{ .unknown = .local_other },
    };
}

/// A connect that completed with an error. A buffer shortage reported here
/// is still this host's, and so is EPERM, which no network answer becomes.
/// Anything else came from the path to the backend: an ICMP or ICMPv6 error
/// (EACCES included: ICMPv6 administratively prohibited, a source policy
/// failure or a reject route, sent by any router on the way), a reset or a
/// timeout.
fn completionRefusal(so_error: i32) Outcome {
    const e: linux.E = @fromBackingInt(@as(u16, @intCast(@max(so_error, 0))));
    return switch (e) {
        .NOBUFS, .NOMEM => .{ .unknown = .send_resource },
        .PERM => .{ .unknown = .denied },
        else => .fail,
    };
}

fn record(group: *upstream.Group, i: u16, s: Settled, h: config.Health) void {
    const outcome = s.outcome;
    const st = &group.state[i];
    var buf: [64]u8 = undefined;
    if (group.evidence.len > i) {
        const ev = &group.evidence[i];
        switch (outcome) {
            .unknown => |why| {
                _ = ev.unissued[@backingInt(why) - 1].fetchAdd(1, .monotonic);
                const prev = ev.unavailableReason();
                ev.unavailable.store(@backingInt(why), .monotonic);
                if (s.unresolved) |u| {
                    // Rare (a failed syscall, or a checker that looked late
                    // at an undatable answer): said every time, with the
                    // deadline it missed.
                    const addr = group.servers[i].addr.str(&buf);
                    switch (u) {
                        .error_unreadable => sys.warn("backend {s} health check unresolved: its socket error could not be read; counted unknown ({s}), backend state unchanged", .{ addr, @tagName(why) }),
                        .poll_unreadable => sys.warn("backend {s} health check unresolved: its socket could not be polled at its deadline; counted unknown ({s}), backend state unchanged", .{ addr, @tagName(why) }),
                        .undated => |d| if (d.ack_after_ms) |ack|
                            sys.warn("backend {s} health check unresolved: looked {d} ms after its deadline, and the kernel's last ACK, {d} ms after the probe left, may be a later segment than the handshake; counted unknown ({s}), backend state unchanged", .{ addr, d.late_ms, ack, @tagName(why) })
                        else
                            sys.warn("backend {s} health check unresolved: looked {d} ms after its deadline, and the kernel gave no time for the handshake; counted unknown ({s}), backend state unchanged", .{ addr, d.late_ms, @tagName(why) }),
                    }
                } else if (prev != why) {
                    const result = ev.lastResult();
                    const age = sys.nowMs() -| ev.result_ms.load(.monotonic);
                    if (result == .none)
                        sys.warn("backend {s} health check not issued: {s}; no real result yet, backend state unchanged", .{ group.servers[i].addr.str(&buf), why.text() })
                    else
                        sys.warn("backend {s} health check not issued: {s}; last real result {s} {d} ms ago, backend state unchanged", .{ group.servers[i].addr.str(&buf), why.text(), @tagName(result), age });
                }
                return;
            },
            .pass, .fail => {
                const result: upstream.Result = if (outcome == .pass) .pass else .fail;
                _ = (if (result == .pass) &ev.passes else &ev.fails).fetchAdd(1, .monotonic);
                // When the backend answered, or failed to by its deadline;
                // not when this thread got round to recording it.
                ev.result_ms.store(s.at_ms, .monotonic);
                ev.result.store(@backingInt(result), .release);
                ev.unavailable.store(@backingInt(Unissued.none), .monotonic);
                if (ev.stale_logged) {
                    ev.stale_logged = false;
                    sys.info("backend {s} health evidence is fresh again: {s}", .{ group.servers[i].addr.str(&buf), @tagName(result) });
                }
            },
        }
    } else if (outcome == .unknown) return;

    if (outcome == .pass) {
        st.fall_n = 0;
        if (group.isUp(i)) {
            st.rise_n = 0;
            group.reportSuccess(i);
            return;
        }
        st.rise_n +|= 1;
        if (st.rise_n >= h.rise) {
            st.rise_n = 0;
            group.setUp(i, true);
        }
    } else {
        st.rise_n = 0;
        if (!group.isUp(i)) return;
        st.fall_n +|= 1;
        if (st.fall_n >= h.fall) {
            st.fall_n = 0;
            group.setUp(i, false);
        }
    }
}

// Probe sockets on loopback, judged by `look` the way `settle` judges them.
// The kernel completes and dates these handshakes for real; only the probe's
// issue time and deadline are placed around the connect by the test.

const testing = std.testing;

const TestPeer = struct {
    listener: sys.fd_t,
    addr: sys.Addr,

    fn open(backlog: u32) !TestPeer {
        const fd = try sys.makeListener(try sys.Addr.parse("127.0.0.1:0"), .{ .reuseport = false, .nodelay = false, .backlog = backlog });
        return .{ .listener = fd, .addr = try sys.localAddr(fd) };
    }

    fn close(self: TestPeer) void {
        sys.closeFd(self.listener);
    }

    /// The backend's side of the next queued connection.
    fn accept(self: TestPeer) !sys.fd_t {
        try testing.expect(waitFor(self.listener, linux.POLL.IN, 1000));
        const rc = linux.accept4(self.listener, null, null, linux.SOCK.CLOEXEC);
        try testing.expectEqual(linux.E.SUCCESS, linux.errno(rc));
        return @intCast(rc);
    }
};

/// A probe's connect, as `start` issues it, and the coarse clock either side
/// of its handshake: before the connect and after its socket is writable.
const TestProbe = struct {
    fd: sys.fd_t,
    before_ms: u64,
    after_ms: u64,

    fn connect(peer: TestPeer, wait: bool) !TestProbe {
        const rc = linux.socket(linux.AF.INET, linux.SOCK.STREAM | linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC, 0);
        try testing.expectEqual(linux.E.SUCCESS, linux.errno(rc));
        const fd: sys.fd_t = @intCast(rc);
        errdefer sys.closeFd(fd);
        const before = sys.nowMs();
        _ = try sys.connectStream(fd, peer.addr);
        if (wait) try testing.expect(waitFor(fd, POLLOUT, 1000));
        return .{ .fd = fd, .before_ms = before, .after_ms = sys.nowMs() };
    }
};

fn waitFor(fd: sys.fd_t, events: i16, ms: i32) bool {
    var pfd = [1]linux.pollfd{.{ .fd = fd, .events = events, .revents = 0 }};
    return linux.poll(&pfd, 1, ms) == 1 and (pfd[0].revents & events) != 0;
}

fn testProbe(issued_ms: u64, deadline_ms: u64) Probe {
    return .{ .target = 0, .issued_ms = issued_ms, .deadline_ms = deadline_ms };
}

/// A sweep over a configuration, run lap by lap as the checker thread would.
const Rig = struct {
    cfg: config.Config,
    arena: std.heap.ArenaAllocator,
    stop: std.atomic.Value(bool) = .init(false),
    shared: wrk.Shared,
    slots: control.Slots,
    targets: [8]Target = undefined,
    order: [8]u32 = undefined,
    sweep: Sweep,

    fn init(rig: *Rig, text: []const u8) !void {
        rig.* = .{ .cfg = try config.parse(testing.allocator, text), .arena = .init(testing.allocator), .shared = undefined, .slots = undefined, .sweep = undefined };
        const run_plan = try @import("plan.zig").compile(&rig.cfg, .{ .cpus = 1 });
        rig.shared = try run_plan.share(rig.arena.allocator(), &rig.stop);
        rig.slots = control.wantedBy(&rig.cfg);
        const n = Checker.checkedTargets(&rig.cfg);
        rig.sweep = .{ .shared = &rig.shared, .slots = &rig.slots, .targets = rig.targets[0..n], .order = rig.order[0..n], .since = sys.nowMs() };
        rig.sweep.init();
    }

    fn deinit(rig: *Rig) void {
        rig.sweep.closeAll(null);
        control.close(&rig.slots);
        rig.arena.deinit();
        rig.cfg.deinit();
    }

    fn run(rig: *Rig, ms: u64) void {
        const until = sys.nowMs() + ms;
        while (sys.nowMs() < until) rig.sweep.lap();
    }

    fn evidence(rig: *Rig, server: usize) *upstream.Evidence {
        return &rig.shared.groups[0].evidence[server];
    }
};

/// No descriptor is to be had while this holds, or `spare` of them: every other
/// number below the limit is in use.
const NoDescriptors = struct {
    limit: linux.rlimit,

    fn begin() !NoDescriptors {
        return but(0);
    }

    fn but(spare: usize) !NoDescriptors {
        var limit: linux.rlimit = undefined;
        try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.getrlimit(.NOFILE, &limit)));
        const free = linux.dup(0);
        try testing.expectEqual(linux.E.SUCCESS, linux.errno(free));
        sys.closeFd(@intCast(free));
        const tight: linux.rlimit = .{ .cur = free + spare, .max = limit.max };
        try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.setrlimit(.NOFILE, &tight)));
        return .{ .limit = limit };
    }

    fn end(self: *const NoDescriptors) void {
        _ = linux.setrlimit(.NOFILE, &self.limit);
    }
};

/// A backend that drops every SYN: its accept queue is full.
const Silent = struct {
    peer: TestPeer,
    fill: [2]TestProbe,

    fn open() !Silent {
        const peer = try TestPeer.open(0);
        var self = Silent{ .peer = peer, .fill = undefined };
        self.fill[0] = try TestProbe.connect(peer, true);
        self.fill[1] = try TestProbe.connect(peer, false);
        return self;
    }

    fn close(self: *Silent) void {
        for (self.fill) |p| sys.closeFd(p.fd);
        self.peer.close();
    }
};

// #171. Data can take every descriptor. The one held socket then carries every
// check in turn: an outage is seen, a backend that answers stays UP, one that
// does not is failed by its own deadline, and nothing is guessed.
test "with no descriptor to be had every backend is still checked in its turn, and each result is its own" {
    if (@import("builtin").target.os.tag != .linux) return error.SkipZigTest;
    const up = try TestPeer.open(128);
    defer up.close();
    const gone = try TestPeer.open(128);
    gone.close();
    var silent = try Silent.open();
    defer silent.close();
    var text: [256]u8 = undefined;
    const rig = try testing.allocator.create(Rig);
    defer testing.allocator.destroy(rig);
    try rig.init(try std.mem.print(&text, "listen udp 127.0.0.1:53 {{ health_interval 20ms health_timeout 60ms server 127.0.0.1:{d} server 127.0.0.1:{d} server 127.0.0.1:{d} }}", .{ silent.peer.addr.port, up.addr.port, gone.addr.port }));
    defer rig.deinit();
    control.acquire(&rig.slots);
    const slot = &rig.slots[0];
    {
        const none = try NoDescriptors.begin();
        defer none.end();
        rig.run(1000);
    }
    // A round takes the silent one's 60 ms and at most two ticks: at least
    // five in a second even here.
    var results: u64 = 0;
    for (0..3, [_]bool{ false, true, false }) |i, passes| {
        const ev = rig.evidence(i);
        const good = ev.passes.load(.monotonic);
        const bad = ev.fails.load(.monotonic);
        try testing.expect((if (passes) good else bad) >= 5);
        try testing.expectEqual(@as(u64, 0), if (passes) bad else good);
        try testing.expectEqual(@as(u64, 0), ev.unknowns());
        try testing.expectEqual(passes, rig.shared.groups[0].isUp(@intCast(i)));
        results += good + bad;
    }
    // Each ran on the slot, one at a time.
    const ran = slot.checks.load(.monotonic);
    try testing.expectEqual(results + @intFromBool(slot.busy), ran);
    // With descriptors to be had again, none does.
    rig.run(200);
    try testing.expect(slot.checks.load(.monotonic) == ran and !slot.busy);
    try testing.expect(rig.evidence(1).passes.load(.monotonic) + rig.evidence(2).fails.load(.monotonic) > results - rig.evidence(0).fails.load(.monotonic));
}

test "a check slot that is busy holds up its own address family alone" {
    if (@import("builtin").target.os.tag != .linux) return error.SkipZigTest;
    const six = sys.makeListener(try sys.Addr.parse("[::1]:0"), .{ .reuseport = false, .nodelay = false }) catch return error.SkipZigTest; // no IPv6 here
    defer sys.closeFd(six);
    var silent = try Silent.open();
    defer silent.close();
    var text: [256]u8 = undefined;
    const rig = try testing.allocator.create(Rig);
    defer testing.allocator.destroy(rig);
    // The silent one would hold the only turn for the whole test.
    try rig.init(try std.mem.print(&text, "listen udp 127.0.0.1:53 {{ health_interval 20ms health_timeout 10s server 127.0.0.1:{d} server 127.0.0.1:{d} server [::1]:{d} }}", .{ silent.peer.addr.port, silent.peer.addr.port, (try sys.localAddr(six)).port }));
    defer rig.deinit();
    control.acquire(&rig.slots);
    try testing.expectEqual(@as(u32, 2), control.count(&rig.slots));
    const none = try NoDescriptors.begin();
    defer none.end();
    rig.run(400);
    try testing.expect(rig.slots[0].busy);
    try testing.expectEqual(@as(u64, 1), rig.slots[0].checks.load(.monotonic));
    try testing.expect(rig.evidence(2).passes.load(.monotonic) >= 3);
    for (0..3) |i| try testing.expectEqual(@as(u64, 0), rig.evidence(i).unknowns());
}

test "without a held slot a check that finds no descriptor is an unknown with that reason, until the slot can be had" {
    if (@import("builtin").target.os.tag != .linux) return error.SkipZigTest;
    const up = try TestPeer.open(128);
    defer up.close();
    var text: [128]u8 = undefined;
    const rig = try testing.allocator.create(Rig);
    defer testing.allocator.destroy(rig);
    try rig.init(try std.mem.print(&text, "listen udp 127.0.0.1:53 {{ health_interval 20ms server 127.0.0.1:{d} }}", .{up.addr.port}));
    defer rig.deinit();
    {
        const none = try NoDescriptors.begin();
        defer none.end();
        rig.run(150);
        try testing.expectEqual(@as(u32, 0), control.count(&rig.slots));
        try testing.expect(rig.evidence(0).unissued[@backingInt(Unissued.descriptor) - 1].load(.monotonic) > 0);
        try testing.expectEqual(upstream.Result.none, rig.evidence(0).lastResult());
    }
    rig.run(150);
    try testing.expectEqual(@as(u32, 1), control.count(&rig.slots));
    try testing.expectEqual(upstream.Result.pass, rig.evidence(0).lastResult());
}

// A check on a socket of its own leaves its port in TIME_WAIT. Were it to take the
// one that comes back first, the slot, asked for only every 50 ms, could miss
// every one, and no check would be sure of its turn.
test "what comes back while no slot is held goes to the slot, not to a check" {
    if (@import("builtin").target.os.tag != .linux) return error.SkipZigTest;
    const up = try TestPeer.open(128);
    defer up.close();
    var text: [128]u8 = undefined;
    const rig = try testing.allocator.create(Rig);
    defer testing.allocator.destroy(rig);
    try rig.init(try std.mem.print(&text, "listen udp 127.0.0.1:53 {{ health_interval 20ms server 127.0.0.1:{d} }}", .{up.addr.port}));
    defer rig.deinit();
    // Just asked for in vain, so not to be asked for by the lap.
    const slot = &rig.slots[0];
    slot.next_try_ms = sys.nowMs() + 10_000;
    const one = try NoDescriptors.but(1);
    defer one.end();
    rig.run(200);
    try testing.expectEqual(@as(u32, 1), control.count(&rig.slots));
    try testing.expect(slot.checks.load(.monotonic) >= 2);
    try testing.expectEqual(upstream.Result.pass, rig.evidence(0).lastResult());
    try testing.expectEqual(@as(u64, 0), rig.evidence(0).unknowns());
}

// A connect to a local port that nobody listens on, from a socket the kernel
// happened to give that very port, succeeds: the socket talks to itself.
test "a check that is connected to itself is no pass" {
    if (@import("builtin").target.os.tag != .linux) return error.SkipZigTest;
    var a = try sys.Addr.parse("127.0.0.1:0");
    const rc = linux.socket(linux.AF.INET, linux.SOCK.STREAM | linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC, 0);
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(rc));
    const fd: sys.fd_t = @intCast(rc);
    defer sys.closeFd(fd);
    var ss: std.posix.sockaddr.storage = undefined;
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.bind(fd, @ptrCast(&ss), a.toSockaddr(&ss))));
    a = try sys.localAddr(fd);
    _ = linux.connect(fd, @ptrCast(&ss), a.toSockaddr(&ss));
    const now = sys.nowMs();
    const s = look(fd, POLLOUT, .{ .target = 0, .issued_ms = now, .deadline_ms = now + 1000, .on_slot = false }, now).?;
    try testing.expectEqual(Outcome.fail, s.outcome);

    const up = try TestPeer.open(128);
    defer up.close();
    const good = try TestProbe.connect(up, true);
    defer sys.closeFd(good.fd);
    try testing.expectEqual(Outcome.pass, look(good.fd, POLLOUT, .{ .target = 0, .issued_ms = now, .deadline_ms = now + 1000, .on_slot = false }, sys.nowMs()).?.outcome);
}

test "a check on a socket of its own while no slot is held leaves nothing in TIME_WAIT" {
    if (@import("builtin").target.os.tag != .linux) return error.SkipZigTest;
    const up = try TestPeer.open(128);
    defer up.close();
    for ([_]bool{ false, true }) |held| {
        var text: [128]u8 = undefined;
        const rig = try testing.allocator.create(Rig);
        defer testing.allocator.destroy(rig);
        try rig.init(try std.mem.print(&text, "listen udp 127.0.0.1:53 {{ health_interval 10s server 127.0.0.1:{d} }}", .{up.addr.port}));
        defer rig.deinit();
        const slot = &rig.slots[0];
        if (held) control.acquire(&rig.slots) else slot.wanted = false; // as one that cannot be had
        try testing.expect(rig.sweep.start(0));
        const fd = rig.sweep.fds[0].fd;
        var linger: [2]i32 = undefined;
        var len: linux.socklen_t = @sizeOf(@TypeOf(linger));
        try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.getsockopt(fd, sys.SOL_SOCKET, linux.SO.LINGER, @ptrCast(&linger), &len)));
        try testing.expectEqual(@as(i32, @intFromBool(!held)), linger[0]);
        try testing.expectEqual(@as(i32, 0), linger[1]);
    }
}

test "a probe whose socket error cannot be read is unknown, never a pass" {
    // An eventfd is writable at once, as a connected probe would be, but it
    // is no socket: SO_ERROR cannot be read from it, so nothing about a
    // backend was learnt.
    const fd = try sys.eventFd();
    defer sys.closeFd(fd);
    const now = sys.nowMs();
    const s = look(fd, POLLOUT, testProbe(now -| 5, now + 5000), now).?;
    try testing.expectEqual(Outcome{ .unknown = .local_other }, s.outcome);
}

test "a handshake completed in time is a pass however late this thread looks" {
    const peer = try TestPeer.open(16);
    defer peer.close();
    const c = try TestProbe.connect(peer, true);
    defer sys.closeFd(c.fd);
    sys.sleepMs(150);
    const deadline = c.after_ms + 60;
    const s = look(c.fd, POLLOUT, testProbe(c.before_ms, deadline), sys.nowMs()).?;
    try testing.expectEqual(Outcome.pass, s.outcome);
    // Dated no later than the handshake, and not before the probe left.
    try testing.expect(s.at_ms >= c.before_ms and s.at_ms <= c.after_ms);
}

test "a handshake completed after the deadline is a fail, dated by the deadline" {
    const peer = try TestPeer.open(16);
    defer peer.close();
    const c = try TestProbe.connect(peer, true);
    defer sys.closeFd(c.fd);
    sys.sleepMs(20);
    const deadline = c.before_ms -| 100;
    const s = look(c.fd, POLLOUT, testProbe(c.before_ms -| 300, deadline), sys.nowMs()).?;
    try testing.expectEqual(Outcome.fail, s.outcome);
    try testing.expectEqual(deadline, s.at_ms);
}

test "a greeting after a timely handshake, looked at late, is no fail" {
    // The backend answers in time, then sends a banner after the deadline.
    // The kernel's last-ACK time is then the banner's, not the handshake's:
    // this thread cannot tell when the handshake was, so it is no evidence
    // either way, and above all no fail.
    const peer = try TestPeer.open(16);
    defer peer.close();
    const c = try TestProbe.connect(peer, true);
    defer sys.closeFd(c.fd);
    const served = try peer.accept();
    defer sys.closeFd(served);
    const deadline = c.after_ms + 60;
    sys.sleepMs(120);
    try testing.expectEqual(@as(usize, 6), linux.write(served, "hello\n", 6));
    try testing.expect(waitFor(c.fd, linux.POLL.IN, 1000));
    sys.sleepMs(30);
    const s = look(c.fd, POLLOUT | linux.POLL.IN, testProbe(c.before_ms, deadline), sys.nowMs()).?;
    try testing.expectEqual(Outcome{ .unknown = .local_other }, s.outcome);
}

test "a probe the last poll saw pending is no fail if its handshake beat the deadline" {
    // The poll looked before the deadline and saw nothing; the handshake
    // completed after that poll but before the deadline, and this thread got
    // round to the probe only after it.
    const peer = try TestPeer.open(16);
    defer peer.close();
    const c = try TestProbe.connect(peer, true);
    defer sys.closeFd(c.fd);
    sys.sleepMs(100);
    const s = look(c.fd, 0, testProbe(c.before_ms, c.after_ms + 40), sys.nowMs()).?;
    try testing.expectEqual(Outcome.pass, s.outcome);
}

test "a probe still pending after its deadline is a fail, dated by the deadline" {
    // A full accept queue drops the probe's SYN: no handshake at all.
    const peer = try TestPeer.open(0);
    defer peer.close();
    const filler = try TestProbe.connect(peer, true);
    defer sys.closeFd(filler.fd);
    const c = try TestProbe.connect(peer, false);
    defer sys.closeFd(c.fd);
    sys.sleepMs(20);
    try testing.expect(!waitFor(c.fd, POLLOUT, 0));
    const deadline = c.before_ms + 10;
    const s = look(c.fd, 0, testProbe(c.before_ms, deadline), sys.nowMs()).?;
    try testing.expectEqual(Outcome.fail, s.outcome);
    try testing.expectEqual(deadline, s.at_ms);
    // Before its deadline it is still pending.
    try testing.expectEqual(@as(?Settled, null), look(c.fd, 0, testProbe(c.before_ms, c.before_ms + 5000), sys.nowMs()));
}

test "the kernel's window for a handshake holds the connect that made it" {
    // The assumptions behind KERNEL_SLACK_MS, on the running kernel: the last
    // ACK of a probe that received only its SYN-ACK falls between the coarse
    // clock before its connect and after it was writable, after any sleep.
    const peer = try TestPeer.open(64);
    defer peer.close();
    for (0..40) |i| {
        const c = try TestProbe.connect(peer, true);
        defer sys.closeFd(c.fd);
        sys.sleepMs(i * 7 % 60);
        const seen = sys.nowMs();
        const w = handshakeWindow(c.fd, c.before_ms, seen).?;
        // The kernel's time, unwidened, is within the slack of the connect.
        try testing.expect(w.last_ack_ms + KERNEL_SLACK_MS >= c.before_ms and w.last_ack_ms <= c.after_ms + KERNEL_SLACK_MS);
        // So the window holds the handshake: it starts no later than the
        // connect ended and ends no earlier than it began.
        try testing.expect(w.earliest >= c.before_ms and w.earliest <= c.after_ms);
        try testing.expect(w.latest >= c.before_ms and w.latest <= seen);
    }
}
