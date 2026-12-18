//! health.zig — active backend probing, off the data path.
//!
//! One thread probes every configured backend concurrently (issue all the
//! probes, then wait on one poll set) so a group of slow backends costs one
//! timeout, not N of them. Workers see the result through a single atomic
//! version counter and rebuild their local view lazily.
//!
//! A probe is one of two things (ADR-0029):
//!
//! * a TCP connect, to the server or to its `check=` address. Up means the
//!   handshake completed in time.
//! * on a UDP listener with `health_send`, that datagram sent to the server's
//!   own address. Up means a datagram came back in time.
//!
//! There is no probe that passes when nothing comes back. A datagram that
//! draws no ICMP error has reached an open port, or a host that is gone, or
//! a firewall that drops, or a closed port whose host had spent its ICMP
//! allowance (one error a second per destination by default): four states a
//! sender cannot tell apart. Only an answer separates the first from the
//! rest, so a UDP listener without one to ask for must name a TCP port
//! instead, and `config.zig` refuses `health on` otherwise.

const std = @import("std");
const sys = @import("sys.zig");
const config = @import("config.zig");
const upstream = @import("upstream.zig");
const wrk = @import("worker.zig");

const linux = sys.linux;

const POLLIN: i16 = linux.POLL.IN;
const POLLOUT: i16 = linux.POLL.OUT;
const POLLERR: i16 = linux.POLL.ERR;
const POLLHUP: i16 = linux.POLL.HUP;
const MAX_BATCH = 256;

/// What a listener's servers are probed with.
pub const Kind = enum {
    tcp,
    udp,

    pub fn of(l: *const config.Listener) Kind {
        return if (l.proto == .udp and l.health.send.len > 0) .udp else .tcp;
    }
};

/// What one probe found. `unknown` is a probe that never left this host (no
/// descriptor, no socket memory): it says nothing about the backend, so it
/// moves neither count.
const Result = enum { pass, fail, unknown };

pub const Checker = struct {
    shared: *wrk.Shared,
    next_due: [config.MAX_LISTENERS_HINT]u64 = @splat(0),

    pub fn run(self: *Checker) void {
        const cfg = self.shared.cfg;
        var any = false;
        for (cfg.listeners) |*l| {
            if (!l.health.enabled) continue;
            any = true;
            if (l.proto == .udp) describe(l);
        }
        if (!any) return;

        sys.info("health checker started", .{});
        while (!self.shared.stop.load(.acquire)) {
            const now = sys.nowMs();
            for (cfg.listeners, 0..) |*l, i| {
                if (!l.health.enabled) continue;
                if (now < self.next_due[i]) continue;
                self.next_due[i] = now + l.health.interval_ms;
                probeGroup(&self.shared.groups[i], l);
            }
            sys.sleepMs(50);
        }
    }
};

/// One line per UDP listener: what its check is and what it cannot see.
fn describe(l: *const config.Listener) void {
    var buf: [64]u8 = undefined;
    const at = l.addr.str(&buf);
    switch (Kind.of(l)) {
        .udp => sys.info("listen udp {s}: each server is sent the {d}-byte health_send datagram every {d} ms and is up when a datagram comes back within {d} ms", .{
            at, l.health.send.len, l.health.interval_ms, l.health.timeout_ms,
        }),
        .tcp => sys.info("listen udp {s}: each server is checked by a TCP connect to its check= address. That shows the TCP port, not the UDP service: a server whose UDP port alone fails is taken out by refused datagrams and put back by the next passing checks", .{at}),
    }
}

fn probeGroup(group: *upstream.Group, l: *const config.Listener) void {
    var fds: [MAX_BATCH]linux.pollfd = undefined;
    var owner: [MAX_BATCH]u16 = undefined;
    var settled: [MAX_BATCH]bool = undefined;
    var n: usize = 0;
    const kind = Kind.of(l);

    for (group.servers, 0..) |srv, i| {
        if (n == MAX_BATCH) break;
        const target = if (kind == .udp) srv.addr else srv.check_addr;
        const stype: u32 = if (kind == .udp) linux.SOCK.DGRAM else linux.SOCK.STREAM;
        const fd = sys.socket(
            target.family,
            stype | linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC,
            0,
        ) catch continue;
        const done = sys.connectNow(fd, target) catch {
            sys.closeFd(fd);
            record(group, @intCast(i), .fail, l);
            continue;
        };
        if (kind == .udp) {
            // Connected, so the kernel hands this socket only what the
            // server's own address and port send: any datagram that arrives
            // is its answer.
            const sent = sendProbe(fd, l.health.send);
            if (sent != .pass) {
                sys.closeFd(fd);
                record(group, @intCast(i), sent, l);
                continue;
            }
        } else if (done) {
            sys.closeFd(fd);
            record(group, @intCast(i), .pass, l);
            continue;
        }
        fds[n] = .{ .fd = fd, .events = if (kind == .udp) POLLIN else POLLOUT, .revents = 0 };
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
            // An ICMP error for the datagram arrives as POLLERR with the
            // socket's error set; a refused or reset connect likewise.
            const ok = (p.revents & (POLLERR | POLLHUP)) == 0 and sys.sockError(p.fd) == 0;
            record(group, owner[k], if (ok) .pass else .fail, l);
            settled[k] = true;
            p.events = 0;
        }
        if (!pending) break;
    }

    // Nothing by the deadline: a connect that did not complete, or a
    // datagram that drew no answer.
    for (fds[0..n], 0..) |p, k| {
        if (!settled[k]) record(group, owner[k], .fail, l);
        sys.closeFd(p.fd);
    }
}

/// `.pass` here means sent, with the answer still to come.
fn sendProbe(fd: sys.fd_t, payload: []const u8) Result {
    const rc = linux.sendto(fd, payload.ptr, payload.len, 0, null, 0);
    return switch (linux.errno(rc)) {
        .SUCCESS => .pass,
        // This host could not send it: not evidence about the server.
        .AGAIN, .NOBUFS, .NOMEM, .INTR => .unknown,
        else => .fail,
    };
}

fn record(group: *upstream.Group, i: u16, result: Result, l: *const config.Listener) void {
    const st = &group.state[i];
    const h = l.health;
    const kind = Kind.of(l);
    var addr: [64]u8 = undefined;
    var why: [128]u8 = undefined;
    switch (result) {
        .unknown => {},
        .pass => {
            st.fall_n = 0;
            if (group.isUp(i)) {
                st.rise_n = 0;
                // The data path counts its own failures towards an ejection,
                // and a passing check forgets them only when it tested what
                // the data path uses. A TCP connect to a UDP server's
                // `check=` port did not: forgetting on it hid a dead UDP port
                // for as long as the TCP port stayed up (#156).
                if (l.proto == .tcp or kind == .udp) group.reportSuccess(i);
                return;
            }
            st.rise_n +|= 1;
            if (st.rise_n >= h.rise) {
                const n = st.rise_n;
                st.rise_n = 0;
                group.setUp(i, true, switch (kind) {
                    .udp => std.mem.print(&why, "{d} health_send datagrams answered in a row", .{n}),
                    .tcp => std.mem.print(&why, "{d} TCP checks of {s} passed in a row", .{ n, group.servers[i].check_addr.str(&addr) }),
                } catch "its checks pass");
            }
        },
        .fail => {
            st.rise_n = 0;
            if (!group.isUp(i)) return;
            st.fall_n +|= 1;
            if (st.fall_n >= h.fall) {
                const n = st.fall_n;
                st.fall_n = 0;
                group.setUp(i, false, switch (kind) {
                    .udp => std.mem.print(&why, "{d} health_send datagrams unanswered in a row", .{n}),
                    .tcp => std.mem.print(&why, "{d} TCP checks of {s} failed in a row", .{ n, group.servers[i].check_addr.str(&addr) }),
                } catch "its checks fail");
            }
        },
    }
}

// ---------------------------------------------------------------------------
// tests
// ---------------------------------------------------------------------------

const Fixture = struct {
    servers: [1]config.Server,
    states: [1]upstream.ServerState = .{.{}},
    group: upstream.Group = undefined,
    l: config.Listener,

    fn init(self: *Fixture, proto: config.Proto, server: sys.Addr, send: []const u8, check_set: bool) void {
        self.* = .{
            .servers = .{.{ .addr = server, .check_addr = server, .check_set = check_set }},
            .l = .{ .proto = proto, .health = .{ .enabled = true, .timeout_ms = 200, .rise = 2, .fall = 2, .send = send } },
        };
        self.l.servers = &self.servers;
        self.group = .{ .servers = &self.servers, .state = &self.states, .balance = .p2c, .health = self.l.health, .passive_fail = 2 };
    }
};

// #156, twin_slow: a UDP server's port refused datagrams while its TCP
// `check=` port stayed up. Every passing TCP check zeroed the data path's
// failure run, so the dead port was never ejected.
test "a passing check forgets relay failures only when it tested what the relay uses" {
    const server = sys.Addr.parse("127.0.0.1:9") catch unreachable;
    var fx: Fixture = undefined;

    // UDP listener, TCP `check=`: the run survives the pass and ejects.
    fx.init(.udp, server, &.{}, true);
    fx.group.reportFailure(0, "relayed datagrams were refused");
    record(&fx.group, 0, .pass, &fx.l);
    try std.testing.expectEqual(@as(u32, 1), fx.states[0].consec_fail.load(.monotonic));
    fx.group.reportFailure(0, "relayed datagrams were refused");
    try std.testing.expect(!fx.group.isUp(0));

    // UDP listener, `health_send`: an answer from the port itself forgets it.
    fx.init(.udp, server, &.{0}, false);
    fx.group.reportFailure(0, "relayed datagrams were refused");
    record(&fx.group, 0, .pass, &fx.l);
    try std.testing.expectEqual(@as(u32, 0), fx.states[0].consec_fail.load(.monotonic));

    // TCP listener: unchanged.
    fx.init(.tcp, server, &.{}, false);
    fx.group.reportFailure(0, "connects failed");
    record(&fx.group, 0, .pass, &fx.l);
    try std.testing.expectEqual(@as(u32, 0), fx.states[0].consec_fail.load(.monotonic));
}

test "rise and fall count results in a row, and a probe that never left counts for nothing" {
    const server = sys.Addr.parse("127.0.0.1:9") catch unreachable;
    var fx: Fixture = undefined;
    fx.init(.udp, server, &.{0}, false);

    record(&fx.group, 0, .fail, &fx.l);
    record(&fx.group, 0, .unknown, &fx.l);
    try std.testing.expect(fx.group.isUp(0));
    record(&fx.group, 0, .fail, &fx.l);
    try std.testing.expect(!fx.group.isUp(0));

    record(&fx.group, 0, .pass, &fx.l);
    record(&fx.group, 0, .unknown, &fx.l);
    try std.testing.expect(!fx.group.isUp(0));
    record(&fx.group, 0, .fail, &fx.l);
    record(&fx.group, 0, .pass, &fx.l);
    try std.testing.expect(!fx.group.isUp(0));
    record(&fx.group, 0, .pass, &fx.l);
    try std.testing.expect(fx.group.isUp(0));
}

/// A UDP server on loopback for one probe round: it answers each datagram
/// with `reply`, or says nothing when `reply` is null.
const Answerer = struct {
    fd: sys.fd_t,
    reply: ?[]const u8,
    got: std.atomic.Value(u32) = .init(0),

    fn serve(self: *Answerer) void {
        var buf: [64]u8 = undefined;
        var from: std.posix.sockaddr.storage = undefined;
        var pfd = [_]linux.pollfd{.{ .fd = self.fd, .events = POLLIN, .revents = 0 }};
        if (linux.poll(&pfd, 1, 1000) != 1) return;
        var len: linux.socklen_t = @sizeOf(std.posix.sockaddr.storage);
        const rc = linux.recvfrom(self.fd, &buf, buf.len, 0, @ptrCast(&from), &len);
        if (linux.errno(rc) != .SUCCESS) return;
        self.got.store(@intCast(rc + 1), .release);
        if (self.reply) |r| _ = linux.sendto(self.fd, r.ptr, r.len, 0, @ptrCast(&from), len);
    }
};

// The definition of up for a UDP server (ADR-0029), against real sockets:
// answered is up, and silence, like a closed port, is not.
test "a health_send probe passes on an answer and on nothing else" {
    if (@import("builtin").target.os.tag != .linux) return error.SkipZigTest;
    const loopback = sys.Addr.parse("127.0.0.1:0") catch unreachable;
    const cases = [_]struct { reply: ?[]const u8, bound: bool, up: bool }{
        .{ .reply = "pong", .bound = true, .up = true },
        // An empty datagram is an answer too.
        .{ .reply = "", .bound = true, .up = true },
        // Bound and silent: the port is open and nothing came back.
        .{ .reply = null, .bound = true, .up = false },
        // Closed: the kernel answers with ICMP port unreachable.
        .{ .reply = null, .bound = false, .up = false },
    };
    for (cases) |c| {
        const sock = try sys.makeListener(loopback, .{ .stream = false, .reuseport = false });
        const server = try sys.localAddr(sock);
        var answerer = Answerer{ .fd = sock, .reply = c.reply };
        var thread: ?std.Thread = null;
        if (c.bound) thread = try std.Thread.spawn(.{}, Answerer.serve, .{&answerer}) else sys.closeFd(sock);

        var fx: Fixture = undefined;
        fx.init(.udp, server, "ping", false);
        fx.l.health.fall = 1;
        probeGroup(&fx.group, &fx.l);
        if (thread) |t| {
            t.join();
            sys.closeFd(sock);
            // The server got the configured datagram, whole.
            try std.testing.expectEqual(@as(u32, 4 + 1), answerer.got.load(.acquire));
        }
        try std.testing.expectEqual(c.up, fx.group.isUp(0));
    }
}
