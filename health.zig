//! health.zig — active backend probing, off the data path.
//!
//! One thread probes every configured backend concurrently (issue all the
//! connects, then wait on one poll set) so a group of slow backends costs one
//! timeout, not N of them. Workers see the result through a single atomic
//! version counter and rebuild their local view lazily.

const std = @import("std");
const sys = @import("sys.zig");
const config = @import("config.zig");
const upstream = @import("upstream.zig");
const wrk = @import("worker.zig");

const linux = sys.linux;

const POLLOUT: i16 = 0x0004;
const POLLERR: i16 = 0x0008;
const POLLHUP: i16 = 0x0010;
const MAX_BATCH = 256;

pub const Checker = struct {
    shared: *wrk.Shared,
    next_due: [config.MAX_LISTENERS_HINT]u64 = [_]u64{0} ** config.MAX_LISTENERS_HINT,

    pub fn run(self: *Checker) void {
        const cfg = self.shared.cfg;
        var any = false;
        for (cfg.listeners) |*l| {
            if (l.health.enabled) any = true;
        }
        if (!any) return;

        sys.info("health checker started", .{});
        while (!self.shared.stop.load(.acquire)) {
            const now = sys.nowMs();
            for (cfg.listeners, 0..) |*l, i| {
                if (!l.health.enabled) continue;
                if (now < self.next_due[i]) continue;
                self.next_due[i] = now + l.health.interval_ms;
                self.probeGroup(&self.shared.groups[i], l);
            }
            sys.sleepMs(50);
        }
    }

    fn probeGroup(self: *Checker, group: *upstream.Group, l: *const config.Listener) void {
        _ = self;
        var fds: [MAX_BATCH]linux.pollfd = undefined;
        var owner: [MAX_BATCH]u16 = undefined;
        var settled: [MAX_BATCH]bool = undefined;
        var n: usize = 0;

        for (group.servers, 0..) |srv, i| {
            if (n == MAX_BATCH) break;
            const fd = sys.socket(
                srv.check_addr.family,
                linux.SOCK.STREAM | linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC,
                0,
            ) catch continue;
            const done = sys.connectNow(fd, srv.check_addr) catch {
                sys.closeFd(fd);
                record(group, @intCast(i), false, l.health);
                continue;
            };
            if (done) {
                sys.closeFd(fd);
                record(group, @intCast(i), true, l.health);
                continue;
            }
            fds[n] = .{ .fd = fd, .events = POLLOUT, .revents = 0 };
            owner[n] = @intCast(i);
            settled[n] = false;
            n += 1;
        }
        if (n == 0) return;

        const deadline = sys.nowMs() + l.health.timeout_ms;
        while (true) {
            const now = sys.nowMs();
            if (now >= deadline) break;
            const rc = linux.poll(&fds, @intCast(n), @intCast(deadline - now));
            if (linux.errno(rc) != .SUCCESS) break;
            if (rc == 0) break;

            var pending = false;
            for (fds[0..n], 0..) |*p, k| {
                if (settled[k]) continue;
                if (p.revents == 0) {
                    pending = true;
                    continue;
                }
                const ok = (p.revents & (POLLERR | POLLHUP)) == 0 and sys.sockError(p.fd) == 0;
                record(group, owner[k], ok, l.health);
                settled[k] = true;
                p.events = 0;
            }
            if (!pending) break;
        }

        for (fds[0..n], 0..) |p, k| {
            if (!settled[k]) record(group, owner[k], false, l.health);
            sys.closeFd(p.fd);
        }
    }
};

fn record(group: *upstream.Group, i: u16, ok: bool, h: config.Health) void {
    const st = &group.state[i];
    if (ok) {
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
