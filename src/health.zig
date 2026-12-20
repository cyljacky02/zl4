//! health.zig — active backend probing, off the data path.
//!
//! One thread probes every configured backend concurrently (issue all the
//! connects, then wait on one poll set) so a group of slow backends costs one
//! timeout, not N of them. Workers see the result through a single atomic
//! version counter and rebuild their local view lazily.
//!
//! A probe has three outcomes (#169). `pass`: the TCP handshake completed in
//! time. `fail`: the backend refused, the network said it is unreachable, or
//! nothing came back in time. `unknown`: this host could not issue the probe
//! (no descriptor, no source port, no socket memory). Only the first two are
//! evidence about the backend: they move the rise and fall counts and the
//! time of the last real result. An unknown moves neither; it is counted by
//! reason, and the result it could not refresh is reported stale once it is
//! older than `upstream.freshnessBoundMs`.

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
const MAX_BATCH = 256;

/// What one probe found.
pub const Outcome = union(enum) {
    pass,
    fail,
    unknown: Unissued,
};

pub const Checker = struct {
    shared: *wrk.Shared,
    next_due: [config.MAX_LISTENERS_HINT]u64 = @splat(0),

    pub fn run(self: *Checker) void {
        const cfg = self.shared.cfg;
        var any = false;
        for (cfg.listeners) |*l| {
            if (l.health.enabled) any = true;
        }
        if (!any) return;

        sys.info("health checker started", .{});
        const since = sys.nowMs();
        while (!self.shared.stop.load(.acquire)) {
            const now = sys.nowMs();
            for (cfg.listeners, 0..) |*l, i| {
                if (!l.health.enabled) continue;
                if (now >= self.next_due[i]) {
                    self.next_due[i] = now + l.health.interval_ms;
                    probeGroup(&self.shared.groups[i], l);
                }
                noteStale(&self.shared.groups[i], since, sys.nowMs());
            }
            sys.sleepMs(50);
        }
    }
};

/// Says once when a backend's last real result outlives the freshness bound.
/// A missing observation never freshens it: only `record` of a pass or fail
/// clears the flag.
fn noteStale(group: *upstream.Group, since: u64, now: u64) void {
    const bound = upstream.freshnessBoundMs(group.health);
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

fn probeGroup(group: *upstream.Group, l: *const config.Listener) void {
    var fds: [MAX_BATCH]linux.pollfd = undefined;
    var owner: [MAX_BATCH]u16 = undefined;
    var settled: [MAX_BATCH]bool = undefined;
    var n: usize = 0;

    for (group.servers, 0..) |srv, i| {
        if (n == MAX_BATCH) break;
        const src = linux.socket(
            srv.check_addr.family,
            linux.SOCK.STREAM | linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC,
            0,
        );
        if (linux.errno(src) != .SUCCESS) {
            record(group, @intCast(i), .{ .unknown = socketRefusal(linux.errno(src)) }, l.health);
            continue;
        }
        const fd: sys.fd_t = @intCast(src);
        var ss: std.posix.sockaddr.storage = undefined;
        const len = srv.check_addr.toSockaddr(&ss);
        const crc = linux.connect(fd, @ptrCast(&ss), len);
        switch (linux.errno(crc)) {
            .SUCCESS => {
                sys.closeFd(fd);
                record(group, @intCast(i), .pass, l.health);
                continue;
            },
            .INPROGRESS => {},
            else => |e| {
                sys.closeFd(fd);
                record(group, @intCast(i), connectRefusal(e), l.health);
                continue;
            },
        }
        fds[n] = .{ .fd = fd, .events = POLLOUT, .revents = 0 };
        owner[n] = @intCast(i);
        settled[n] = false;
        n += 1;
    }
    if (n == 0) return;

    // What an unsettled probe is when the wait ends: unanswered in time,
    // unless this host stopped waiting for a reason of its own.
    var unsettled: Outcome = .fail;
    const deadline = sys.nowMs() + l.health.timeout_ms;
    while (true) {
        const now = sys.nowMs();
        if (now >= deadline) break;
        const rc = linux.poll(&fds, @intCast(n), @intCast(deadline - now));
        switch (linux.errno(rc)) {
            .SUCCESS => {},
            .INTR => continue,
            .NOMEM => {
                unsettled = .{ .unknown = .send_resource };
                break;
            },
            else => {
                unsettled = .{ .unknown = .local_other };
                break;
            },
        }
        if (rc == 0) break;

        var pending = false;
        for (fds[0..n], 0..) |*p, k| {
            if (settled[k]) continue;
            if (p.revents == 0) {
                pending = true;
                continue;
            }
            const so_error = sys.sockError(p.fd);
            const outcome: Outcome = if ((p.revents & (POLLERR | POLLHUP)) == 0 and so_error == 0)
                .pass
            else
                completionRefusal(so_error);
            record(group, owner[k], outcome, l.health);
            settled[k] = true;
            p.events = 0;
        }
        if (!pending) break;
    }

    for (fds[0..n], 0..) |p, k| {
        if (!settled[k]) record(group, owner[k], unsettled, l.health);
        sys.closeFd(p.fd);
    }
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
    const e: linux.E = @enumFromInt(@as(u16, @intCast(@max(so_error, 0))));
    return switch (e) {
        .NOBUFS, .NOMEM => .{ .unknown = .send_resource },
        else => .fail,
    };
}

fn record(group: *upstream.Group, i: u16, outcome: Outcome, h: config.Health) void {
    const st = &group.state[i];
    var buf: [64]u8 = undefined;
    if (group.evidence.len > i) {
        const ev = &group.evidence[i];
        switch (outcome) {
            .unknown => |why| {
                _ = ev.unissued[@intFromEnum(why) - 1].fetchAdd(1, .monotonic);
                const prev = ev.unavailableReason();
                ev.unavailable.store(@intFromEnum(why), .monotonic);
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
                ev.result_ms.store(sys.nowMs(), .monotonic);
                ev.result.store(@intFromEnum(result), .release);
                ev.unavailable.store(@intFromEnum(Unissued.none), .monotonic);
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
