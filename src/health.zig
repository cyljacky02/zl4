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
//! flight, and every listener with checks keeps one of those slots for
//! itself: a quiet listener never queues behind a congested one. A settled
//! check closes its socket at once and an unanswered one at its deadline, so
//! a late answer has nothing left to reach. With N checked servers on H
//! listeners, a due check starts within ceil(N / (256 - H + 1)) x the longest
//! `health_timeout` (plus one tick) while this host can issue checks.
//!
//! A probe has three outcomes (#169). `pass`: the TCP handshake completed in
//! time. `fail`: the backend refused, the network said it is unreachable, or
//! nothing came back in time. `unknown`: this host could not issue the probe
//! (no descriptor, no source port, no socket memory). Only the first two are
//! evidence about the backend: they move the rise and fall counts and the
//! time of the last real result. An unknown moves neither; it is counted by
//! reason, and the result it could not refresh is reported stale once it is
//! older than `upstream.freshnessBoundMs`.
//!
//! A probe refused a descriptor or socket memory while the checker's own
//! probes are in flight waits for one of them to settle: that shortage is the
//! checker's, and the next settled probe hands its descriptor to the oldest
//! waiting target. With nothing of its own in flight the shortage is the
//! host's, and the turn is spent as an unknown. Turns that begin more than one
//! interval late are counted, and what is waiting is on /metrics. A stop ends
//! the sweep within one tick: no probe starts after it, and the checks in
//! flight, including any the last poll saw settle, are closed without a
//! result.
//!
//! Clocks (#170). Each turn is timed when it actually begins, and its
//! deadline runs from there; one pass starts checks for at most one tick
//! before it looks at those in flight again. A check counts by when the
//! backend answered, not when this thread looked: a handshake the kernel
//! completed by the deadline is a pass even if a paused or starved checker
//! sees it later, and one completed after the deadline is a fail however
//! soon it is seen. A result is dated by the handshake, or by the deadline
//! it missed.

const std = @import("std");
const sys = @import("sys.zig");
const config = @import("config.zig");
const upstream = @import("upstream.zig");
const wrk = @import("worker.zig");

const linux = sys.linux;
const Unissued = upstream.Unissued;

const POLLOUT: i16 = linux.POLL.OUT;
const POLLERR: i16 = linux.POLL.ERR;
const POLLHUP: i16 = linux.POLL.HUP;
/// Checks in flight at once, across every listener (main's batch size).
pub const MAX_IN_FLIGHT = 256;
/// The longest the checker sleeps, and so how late it can notice a stop.
pub const TICK_MS = 50;
/// How soon a target that waited on the checker's own probes asks again if
/// none of them settles first.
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

    pub fn run(self: *Checker) void {
        const cfg = self.shared.cfg;
        var n: usize = 0;
        for (cfg.listeners) |*l| {
            if (l.health.enabled) n += l.servers.len;
        }
        if (n == 0) return;

        const alloc = std.heap.page_allocator;
        const targets = alloc.alloc(Target, n) catch {
            sys.err("health checker not started: no memory for {d} targets", .{n});
            return;
        };
        defer alloc.free(targets);
        const order = alloc.alloc(u32, n) catch {
            sys.err("health checker not started: no memory for {d} targets", .{n});
            return;
        };
        defer alloc.free(order);

        var sweep = Sweep{ .shared = self.shared, .targets = targets, .order = order, .since = sys.nowMs() };
        sweep.init();
        sys.info("health checker started", .{});
        sweep.run();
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
};

const Probe = struct {
    target: u32,
    /// When this probe's turn began, just before its connect.
    issued_ms: u64,
    deadline_ms: u64,
};

/// What a probe found, and when the backend gave that answer.
const Settled = struct {
    outcome: Outcome,
    at_ms: u64,
};

const Sweep = struct {
    shared: *wrk.Shared,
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
    /// Listeners with checks; each keeps one slot.
    checked_groups: usize = 0,
    /// No start before this (a target is waiting on the checker's own probes).
    retry_ms: u64 = 0,
    /// Due targets were left for the next pass when its time ran out.
    more: bool = false,
    stale_ms: u64 = 0,

    fn init(self: *Sweep) void {
        var k: usize = 0;
        for (self.shared.cfg.listeners, 0..) |*l, gi| {
            if (!l.health.enabled) continue;
            self.checked_groups += 1;
            for (0..l.servers.len) |si| {
                self.targets[k] = .{ .group = @intCast(gi), .server = @intCast(si), .due_ms = self.since };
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

    fn run(self: *Sweep) void {
        const stop = self.shared.stop;
        while (!stop.load(.acquire)) {
            self.startDue(sys.nowMs());
            // Starting takes time of its own: wait from when it ended.
            var now = sys.nowMs();
            const wake = self.nextWake(now);
            const rc = linux.poll(&self.fds, @intCast(self.n), @intCast(wake -| now));
            // A stop that arrived while polling: nothing it saw is a result.
            if (stop.load(.acquire)) break;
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
            if (now >= self.stale_ms) {
                self.stale_ms = now + TICK_MS;
                for (self.shared.cfg.listeners, self.shared.groups) |*l, *g| {
                    if (l.health.enabled) noteStale(g, self.since, now);
                }
            }
        }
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
        if (now < self.retry_ms) return;
        var m: usize = 0;
        for (self.targets, 0..) |*t, i| {
            if (t.in_flight or t.due_ms > now) continue;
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
            if (!self.canStart(self.targets[i].group)) continue;
            if (!self.start(i)) {
                self.retry_ms = sys.nowMs() + RETRY_MS;
                return;
            }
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
        if (self.n == MAX_IN_FLIGHT) return false;
        if (self.per_group[gi] == 0) return true;
        return self.shared_used < MAX_IN_FLIGHT - self.checked_groups;
    }

    /// One target's turn, timed when it actually begins. False if it must
    /// wait for the checker's own probes to release what it needs; it keeps
    /// its place.
    fn start(self: *Sweep, i: u32) bool {
        const now = sys.nowMs();
        const t = &self.targets[i];
        const g = self.group(t);
        const srv = g.servers[t.server];
        const src = linux.socket(
            srv.check_addr.family,
            linux.SOCK.STREAM | linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC,
            0,
        );
        if (linux.errno(src) != .SUCCESS) return self.refused(t, socketRefusal(linux.errno(src)), now);
        const fd: sys.fd_t = @intCast(src);
        var ss: std.posix.sockaddr.storage = undefined;
        const len = srv.check_addr.toSockaddr(&ss);
        switch (linux.errno(linux.connect(fd, @ptrCast(&ss), len))) {
            .SUCCESS => {
                sys.closeFd(fd);
                self.turn(t, now, true);
                self.recordTarget(t, .{ .outcome = .pass, .at_ms = now });
            },
            .INPROGRESS => {
                self.turn(t, now, true);
                t.in_flight = true;
                if (self.per_group[t.group] > 0) self.shared_used += 1;
                self.per_group[t.group] += 1;
                self.fds[self.n] = .{ .fd = fd, .events = POLLOUT, .revents = 0 };
                self.probes[self.n] = .{ .target = i, .issued_ms = now, .deadline_ms = now + self.listener(t).health.timeout_ms };
                self.n += 1;
                _ = g.health_in_flight.fetchAdd(1, .monotonic);
            },
            else => |e| {
                sys.closeFd(fd);
                switch (connectRefusal(e)) {
                    .unknown => |why| return self.refused(t, why, now),
                    else => |outcome| {
                        self.turn(t, now, true);
                        self.recordTarget(t, .{ .outcome = outcome, .at_ms = now });
                    },
                }
            },
        }
        return true;
    }

    /// This host could not issue the probe. A descriptor or socket memory
    /// the checker's own probes hold comes back when one of them settles, so
    /// the target waits for it. Otherwise the turn is spent as an unknown.
    fn refused(self: *Sweep, t: *Target, why: Unissued, now: u64) bool {
        if (self.n > 0 and (why == .descriptor or why == .send_resource)) return false;
        self.turn(t, now, false);
        self.recordTarget(t, .{ .outcome = .{ .unknown = why }, .at_ms = now });
        return true;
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
        if (self.retry_ms > now) wake = @min(wake, self.retry_ms);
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
        sys.closeFd(self.fds[k].fd);
        t.in_flight = false;
        self.per_group[t.group] -= 1;
        if (self.per_group[t.group] > 0) self.shared_used -= 1;
        self.n -= 1;
        self.fds[k] = self.fds[self.n];
        self.probes[k] = self.probes[self.n];
        // A descriptor is free again: a waiting target may ask now.
        self.retry_ms = 0;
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
    if (revents != 0) return answer(fd, revents, probe);
    if (now >= probe.deadline_ms) return .{ .outcome = .fail, .at_ms = probe.deadline_ms };
    return null;
}

/// What a check that became ready says, and when the backend said it. The
/// kernel's time of the handshake decides whether it beat the deadline, not
/// the time this thread looked: a late look (a paused or starved checker) is
/// this host's delay and does not fail a backend that answered in time, and
/// a handshake completed after the deadline does not pass however soon it is
/// seen. Without the kernel's time, only a look by the deadline is in time.
fn answer(fd: sys.fd_t, revents: i16, probe: Probe) Settled {
    const so_error = sys.sockError(fd);
    if ((revents & (POLLERR | POLLHUP)) != 0 or so_error != 0) {
        // Late or not, a refusal is no pass; its time is when it was seen,
        // at the latest the deadline.
        return .{ .outcome = completionRefusal(so_error), .at_ms = @min(sys.nowMs(), probe.deadline_ms) };
    }
    const at = handshakeMs(fd, probe.issued_ms) orelse sys.nowMs();
    if (at > probe.deadline_ms) return .{ .outcome = .fail, .at_ms = probe.deadline_ms };
    return .{ .outcome = .pass, .at_ms = at };
}

/// The head of Linux `struct tcp_info`, through `tcpi_last_ack_recv`.
const TcpInfoHead = extern struct {
    state: u8,
    _skip: [55]u8,
    /// Milliseconds since the connection last received an ACK: for a probe,
    /// which sends nothing, its SYN-ACK, or anything the backend sent after
    /// it, which can only make the handshake look later.
    last_ack_recv: u32,
};
const TCP_ESTABLISHED = 1;

/// When this connection's handshake completed, on this thread's clock, from
/// the kernel's own record. Null if the kernel cannot say, or its answer
/// would predate the probe.
fn handshakeMs(fd: sys.fd_t, issued_ms: u64) ?u64 {
    var info: TcpInfoHead = undefined;
    var len: linux.socklen_t = @sizeOf(TcpInfoHead);
    const rc = linux.getsockopt(fd, sys.IPPROTO_TCP, linux.TCP.INFO, @ptrCast(&info), &len);
    // Read after the kernel's: the age can only make the handshake later.
    const now = sys.nowMs();
    if (linux.errno(rc) != .SUCCESS or len < @sizeOf(TcpInfoHead) or info.state != TCP_ESTABLISHED) return null;
    if (info.last_ack_recv > now -| issued_ms) return null;
    return now - info.last_ack_recv;
}

/// socket(2) failed: nothing was sent, whatever the reason.
fn socketRefusal(e: linux.E) Unissued {
    return switch (e) {
        .MFILE, .NFILE => .descriptor,
        .NOBUFS, .NOMEM => .send_resource,
        else => .local_other,
    };
}

/// connect(2) failed at once. Port exhaustion is EADDRNOTAVAIL for TCP (and
/// EAGAIN where autobind fails); refusals and unreachable routes are the
/// network's answer about the target.
fn connectRefusal(e: linux.E) Outcome {
    return switch (e) {
        .ADDRNOTAVAIL, .AGAIN => .{ .unknown = .source_port },
        .NOBUFS, .NOMEM => .{ .unknown = .send_resource },
        .INTR => .{ .unknown = .local_other },
        else => .fail,
    };
}

/// A connect that completed with an error. A buffer shortage reported here
/// is still this host's; anything else came from the path to the backend.
fn completionRefusal(so_error: i32) Outcome {
    const e: linux.E = @fromBackingInt(@as(u16, @intCast(@max(so_error, 0))));
    return switch (e) {
        .NOBUFS, .NOMEM => .{ .unknown = .send_resource },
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
                if (prev != why) {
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
