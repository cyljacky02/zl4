//! inherit.zig — listening sockets a run borrows from the process that
//! started it.
//!
//! A supervisor may bind and listen on a TCP socket itself and pass it to zl4
//! with the sd_listen_fds(3) protocol: the sockets at descriptors 3 onward,
//! `LISTEN_FDS` saying how many and `LISTEN_PID` naming the process they are
//! for. zl4 then borrows that listener. Its workers take their own references
//! to the socket (`Worker.prepare`) and bind nothing on its endpoint; main
//! closes the descriptor it was given once they have. At a stop each worker
//! withdraws by cancelling its own accept and closing its own reference
//! (`Worker.beginDrain`), never by shutting the socket down: a socket's
//! shutdown(2) takes it out of service for every process holding it, so the
//! holder, and the successor it passes the socket to, would find it dead.
//! Connections that arrive while no run accepts wait in the socket's backlog
//! for whichever run accepts next.
//!
//! A listener zl4 binds itself is owned, not borrowed, and withdraws as
//! before (ADR-0008): shut down, then closed, whoever else holds it.
//!
//! What borrowing is not:
//! - A takeover. Two runs never serve one endpoint at once: a borrowing run
//!   still takes its endpoint claims (claim.zig), so a successor is refused
//!   while its predecessor lives, and starts once it has gone. Established
//!   connections end with the run that accepted them (its drain).
//! - UDP. A successor handed a UDP socket would receive datagrams of flows it
//!   never saw, while the replies owed to them were lost with the old run's
//!   sessions. zl4 refuses an inherited UDP socket rather than imply a
//!   handover it cannot make.
//! - Configuration of the holder's socket. zl4 changes nothing on a socket it
//!   borrows. A listen block whose socket options zl4 would have to set is
//!   refused, and `nodelay` must agree with the socket's TCP_NODELAY, which
//!   accepted connections inherit.
//! - A change of listeners. Every inherited socket must match exactly one
//!   `listen tcp` block by address; one that matches none refuses the start.
//!   A run that needs other listeners binds its own, after its predecessor
//!   has gone: a fenced restart.

const std = @import("std");
const sys = @import("sys.zig");
const config = @import("config.zig");
const plan = @import("plan.zig");

const linux = sys.linux;

/// sd_listen_fds(3): the first passed descriptor.
pub const first_fd: sys.fd_t = 3;

pub const Error = error{
    /// The inherited sockets and the configuration disagree, or one is
    /// something zl4 does not borrow. Each reason has been logged.
    InheritedRefused,
};

/// What the run borrows, by listener.
pub const Inherited = struct {
    /// Per `listen` block, in file order: the inherited descriptor it
    /// borrows, or -1 where the run binds its own socket.
    by_listener: [plan.max_endpoints]sys.fd_t = @splat(-1),
    nlisteners: usize = 0,

    /// The per-listener row the workers and the claims read.
    pub fn row(self: *const Inherited) []const sys.fd_t {
        return self.by_listener[0..self.nlisteners];
    }

    pub fn any(self: *const Inherited) bool {
        for (self.row()) |fd| if (fd >= 0) return true;
        return false;
    }

    /// Close the run's own descriptors for the inherited sockets: a close,
    /// never a shutdown. The workers keep their references. Safe to repeat.
    pub fn release(self: *Inherited) void {
        for (self.by_listener[0..self.nlisteners]) |*fd| {
            if (fd.* >= 0) sys.closeFd(fd.*);
            fd.* = -1;
        }
    }
};

/// How many descriptors the environment passes to this process, or null when
/// it passes none. `LISTEN_FDS` meant for another process (a `LISTEN_PID`
/// that is not ours, or none) passes nothing; a malformed count refuses.
pub fn passedCount(listen_pid: ?[]const u8, listen_fds: ?[]const u8, self_pid: i32) Error!?usize {
    const count_text = listen_fds orelse return null;
    const pid_text = listen_pid orelse {
        sys.warn("LISTEN_FDS is set without LISTEN_PID, so it is not meant for this process: no descriptor is borrowed", .{});
        return null;
    };
    const pid = std.fmt.parseInt(i32, pid_text, 10) catch {
        sys.err("LISTEN_PID '{s}' is not a process id", .{pid_text});
        return error.InheritedRefused;
    };
    if (pid != self_pid) {
        sys.warn("LISTEN_FDS is meant for pid {d}, not this process (pid {d}): no descriptor is borrowed", .{ pid, self_pid });
        return null;
    }
    const n = std.fmt.parseInt(usize, count_text, 10) catch {
        sys.err("LISTEN_FDS '{s}' is not a count of descriptors", .{count_text});
        return error.InheritedRefused;
    };
    if (n == 0) return null;
    if (n > plan.max_endpoints) {
        sys.err("LISTEN_FDS passes {d} descriptors, more than a run has listeners ({d})", .{ n, plan.max_endpoints });
        return error.InheritedRefused;
    }
    return n;
}

/// Match each of `fds` to the `listen tcp` block whose address it is bound
/// to, or refuse, logging every reason. On success the run owns `fds` (each
/// is marked close-on-exec, or the start is refused) and `release` closes
/// them; on refusal no socket has been changed or closed: the process's exit
/// closes the descriptors, which leaves the holder's sockets listening.
pub fn adopt(cfg: *const config.Config, fds: []const sys.fd_t) Error!Inherited {
    var self = Inherited{ .nlisteners = cfg.listeners.len };
    var refused = false;
    for (fds) |fd| {
        const lid = match(cfg, fd) orelse {
            refused = true;
            continue;
        };
        if (self.by_listener[lid] >= 0) {
            var ab: [64]u8 = undefined;
            sys.err("inherited descriptors {d} and {d} are both bound to {s}: one listen block borrows one socket", .{
                self.by_listener[lid], fd, cfg.listeners[lid].addr.str(&ab),
            });
            refused = true;
            continue;
        }
        self.by_listener[lid] = fd;
    }
    if (self.any() and cfg.reuseport_steer == .cpu) {
        sys.err("reuseport_steer cpu attaches a program to the listeners' SO_REUSEPORT group, and an inherited socket's group is its holder's: refused rather than change it", .{});
        refused = true;
    }
    // Last, once every socket is accepted. The flag is this process's own
    // descriptor's: the holder's is not touched.
    if (!refused) for (self.row()) |fd| {
        if (fd < 0) continue;
        const err = linux.errno(linux.fcntl(fd, linux.F.SETFD, linux.FD_CLOEXEC));
        if (err == .SUCCESS) continue;
        sys.err("inherited descriptor {d} could not be marked close-on-exec: fcntl(F_SETFD, FD_CLOEXEC) was refused with {s} (errno {d})", .{ fd, std.enums.tagName(linux.E, err) orelse "an unnamed errno", @backingInt(err) });
        refused = true;
    };
    if (refused) {
        sys.err("the inherited sockets were left as they were: nothing was bound, shut down or changed", .{});
        return error.InheritedRefused;
    }
    return self;
}

/// An unreadable or short result is not an option set to zero.
fn getInt(fd: sys.fd_t, level: i32, opt: u32, name: []const u8) ?i32 {
    var v: i32 = undefined;
    var len: linux.socklen_t = @sizeOf(i32);
    const err = linux.errno(linux.getsockopt(fd, level, opt, @ptrCast(&v), &len));
    if (err != .SUCCESS) {
        sys.err("inherited descriptor {d}: cannot read {s}: {s}", .{ fd, name, @tagName(err) });
        return null;
    }
    if (len != @sizeOf(i32)) {
        sys.err("inherited descriptor {d}: expected an integer for {s}, got {d} bytes", .{ fd, name, len });
        return null;
    }
    return v;
}

/// The listener `fd` belongs to, or null after logging why it belongs to none.
fn match(cfg: *const config.Config, fd: sys.fd_t) ?usize {
    const stype = getInt(fd, sys.SOL_SOCKET, linux.SO.TYPE, "SO_TYPE") orelse return null;
    const domain = getInt(fd, sys.SOL_SOCKET, linux.SO.DOMAIN, "SO_DOMAIN") orelse return null;
    if (domain != linux.AF.INET and domain != linux.AF.INET6) {
        sys.err("inherited descriptor {d} is not an IPv4 or IPv6 socket", .{fd});
        return null;
    }
    const local = sys.localAddr(fd) catch {
        sys.err("inherited descriptor {d}: getsockname failed", .{fd});
        return null;
    };
    var ab: [64]u8 = undefined;
    const where = local.str(&ab);
    const protocol = getInt(fd, sys.SOL_SOCKET, linux.SO.PROTOCOL, "SO_PROTOCOL") orelse return null;
    if (stype == linux.SOCK.DGRAM and protocol == linux.IPPROTO.UDP) {
        sys.err("inherited descriptor {d} is a UDP socket ({s}): zl4 borrows TCP listeners only. A successor handed a UDP socket would receive datagrams of flows it never saw while the replies owed to them were lost; restart a UDP listener by letting its run stop and the next bind it", .{ fd, where });
        return null;
    }
    if (stype != linux.SOCK.STREAM or protocol != sys.IPPROTO_TCP) {
        sys.err("inherited descriptor {d} ({s}) has SO_TYPE {d}, SO_PROTOCOL {d}: zl4 borrows TCP listeners only", .{ fd, where, stype, protocol });
        return null;
    }
    const listening = getInt(fd, sys.SOL_SOCKET, linux.SO.ACCEPTCONN, "SO_ACCEPTCONN") orelse return null;
    if (listening != 1) {
        sys.err("inherited descriptor {d} ({s}) is a TCP socket that is not listening", .{ fd, where });
        return null;
    }
    const lid = for (cfg.listeners, 0..) |*l, i| {
        if (l.proto == .tcp and l.addr.eql(local)) break i;
    } else {
        sys.err("inherited descriptor {d} is listening on tcp {s}, which no `listen tcp` block names. A run borrows exactly the listeners it was given; a different set needs a restart that binds its own sockets once the previous run has stopped", .{ fd, where });
        return null;
    };
    const l = &cfg.listeners[lid];
    // Only [::] promises both families (plan.Cover). Linux also reports
    // V6ONLY on specific IPv6 binds; those need no IPv4 coverage.
    if (!local.isV4() and local.isUnspecified()) {
        const only = getInt(fd, sys.IPPROTO_IPV6, sys.IPV6_V6ONLY, "IPV6_V6ONLY") orelse return null;
        if (only != 0) {
            sys.err("listen tcp {s} (line {d}) requires IPv4 and IPv6, but inherited descriptor {d} has IPV6_V6ONLY on: pass a dual-stack listener", .{ where, l.line, fd });
            return null;
        }
    }
    var ok = true;
    const nodelay = (getInt(fd, sys.IPPROTO_TCP, linux.TCP.NODELAY, "TCP_NODELAY") orelse return null) != 0;
    if (nodelay != l.nodelay) {
        sys.err("listen tcp {s} (line {d}) says nodelay {s}, but the inherited socket's TCP_NODELAY is {s}, and accepted connections inherit it: zl4 does not change a socket it borrows. Set it on the holder's socket, or match the listen block to it", .{
            where, l.line, if (l.nodelay) "on" else "off", if (nodelay) "on" else "off",
        });
        ok = false;
    }
    const set = [_]struct { name: []const u8, on: bool }{
        .{ .name = "defer_accept", .on = l.defer_accept != 0 },
        .{ .name = "fastopen", .on = l.fastopen != 0 },
        .{ .name = "rcvbuf", .on = l.rcvbuf != 0 },
        .{ .name = "sndbuf", .on = (l.sndbuf orelse 0) != 0 },
        .{ .name = "notsent_lowat", .on = l.notsent_lowat != 0 },
        .{ .name = "transparent", .on = l.transparent },
    };
    for (set) |o| {
        if (!o.on) continue;
        sys.err("listen tcp {s} (line {d}) sets {s}, a socket option zl4 would have to set on the inherited socket: zl4 does not change a socket it borrows. Set it on the holder's socket and drop it from the listen block", .{ where, l.line, o.name });
        ok = false;
    }
    return if (ok) lid else null;
}

// ---------------------------------------------------------------------------
// tests: the Plan / Admission seam, through `config.parse` and `plan.compile`
// as main calls them, with real sockets standing in for a holder's.
// ---------------------------------------------------------------------------

const testing = std.testing;

const Planned = struct {
    cfg: config.Config,

    fn init(comptime fmt: []const u8, args: anytype) !Planned {
        var text: [1024]u8 = undefined;
        var cfg = try config.parse(testing.allocator, try std.mem.print(&text, fmt, args));
        errdefer cfg.deinit();
        _ = try plan.compile(&cfg, .{ .cpus = 4 });
        return .{ .cfg = cfg };
    }

    fn deinit(self: *Planned) void {
        self.cfg.deinit();
    }
};

/// A holder's socket: TCP listening (or UDP bound) on loopback, port chosen
/// by the kernel, TCP_NODELAY as asked.
fn holderSocket(stream: bool, nodelay: bool) !sys.fd_t {
    const fd = try sys.makeListener(try sys.Addr.parse("127.0.0.1:0"), .{ .stream = stream, .reuseport = false, .nodelay = false, .backlog = 8 });
    if (nodelay) try sys.setOpt(fd, sys.IPPROTO_TCP, linux.TCP.NODELAY, 1);
    return fd;
}

fn accepting(fd: sys.fd_t) bool {
    return getInt(fd, sys.SOL_SOCKET, linux.SO.ACCEPTCONN, "SO_ACCEPTCONN") == 1;
}

test "a passed count is honoured only for this process" {
    try testing.expectEqual(@as(?usize, null), try passedCount(null, null, 7));
    try testing.expectEqual(@as(?usize, null), try passedCount("8", "1", 7));
    try testing.expectEqual(@as(?usize, null), try passedCount(null, "1", 7));
    try testing.expectEqual(@as(?usize, 2), try passedCount("7", "2", 7));
    try testing.expectEqual(@as(?usize, null), try passedCount("7", "0", 7));
    try testing.expectError(error.InheritedRefused, passedCount("7", "two", 7));
    try testing.expectError(error.InheritedRefused, passedCount("seven", "1", 7));
}

test "a listening TCP socket is borrowed by the listen block that names its address" {
    const h = try holderSocket(true, true);
    defer sys.closeFd(h);
    const port = (try sys.localAddr(h)).port;
    var run = try Planned.init("listen udp 127.0.0.1:{d} {{ server 10.0.0.1:1 }}\nlisten tcp 127.0.0.1:{d} {{ server 10.0.0.1:1 }}", .{ port, port });
    defer run.deinit();
    const given = try linux_dup(h);
    var got = try adopt(&run.cfg, &.{given});
    try testing.expectEqual(@as(usize, 2), got.row().len);
    try testing.expectEqual(@as(sys.fd_t, -1), got.row()[0]);
    try testing.expectEqual(given, got.row()[1]);
    try testing.expect(got.any());
    try testing.expectEqual(@as(usize, linux.FD_CLOEXEC), linux.fcntl(given, linux.F.GETFD, 0) & linux.FD_CLOEXEC);
    // Releasing the run's own descriptor closes it and nothing else: the
    // holder's socket still listens.
    got.release();
    got.release();
    try testing.expectEqual(linux.E.BADF, linux.errno(linux.fcntl(given, linux.F.GETFD, 0)));
    try testing.expect(accepting(h));
}

fn linux_dup(fd: sys.fd_t) !sys.fd_t {
    const rc = linux.fcntl(fd, linux.F.DUPFD, 0);
    if (linux.errno(rc) != .SUCCESS) return error.Unexpected;
    return @intCast(rc);
}

test "an inherited socket zl4 does not borrow refuses the start and is left as it was" {
    const tcp_h = try holderSocket(true, true);
    defer sys.closeFd(tcp_h);
    const udp_h = try holderSocket(false, false);
    defer sys.closeFd(udp_h);
    const idle = try sys.socket(sys.Addr.AF_INET, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0);
    defer sys.closeFd(idle);
    try sys.bind(idle, try sys.Addr.parse("127.0.0.1:0"));
    const tcp_port = (try sys.localAddr(tcp_h)).port;
    const udp_port = (try sys.localAddr(udp_h)).port;
    const idle_port = (try sys.localAddr(idle)).port;

    // A UDP socket, a TCP socket that is not listening, one on an address no
    // block names, a descriptor that is not a socket, and the same socket
    // twice: each refused on its own.
    var udp_run = try Planned.init("listen udp 127.0.0.1:{d} {{ server 10.0.0.1:1 }}", .{udp_port});
    defer udp_run.deinit();
    try testing.expectError(error.InheritedRefused, adopt(&udp_run.cfg, &.{udp_h}));
    var idle_run = try Planned.init("listen tcp 127.0.0.1:{d} {{ server 10.0.0.1:1 }}", .{idle_port});
    defer idle_run.deinit();
    try testing.expectError(error.InheritedRefused, adopt(&idle_run.cfg, &.{idle}));
    var other = try Planned.init("listen tcp 127.0.0.1:{d} {{ server 10.0.0.1:1 }}", .{tcp_port +% 1});
    defer other.deinit();
    try testing.expectError(error.InheritedRefused, adopt(&other.cfg, &.{tcp_h}));
    var same = try Planned.init("listen tcp 127.0.0.1:{d} {{ server 10.0.0.1:1 }}", .{tcp_port});
    defer same.deinit();
    try testing.expectError(error.InheritedRefused, adopt(&same.cfg, &.{ tcp_h, tcp_h }));
    const not_socket = try sys.eventFd();
    defer sys.closeFd(not_socket);
    try testing.expectError(error.InheritedRefused, adopt(&same.cfg, &.{not_socket}));

    // Nothing was closed or changed: the holder's sockets are as they were.
    try testing.expect(accepting(tcp_h));
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.fcntl(udp_h, linux.F.GETFD, 0)));
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.fcntl(idle, linux.F.GETFD, 0)));
}

test "a borrowed socket's options are the holder's: zl4 refuses to need different ones" {
    const plain = try holderSocket(true, false);
    defer sys.closeFd(plain);
    const port = (try sys.localAddr(plain)).port;
    // nodelay is on by default, and the socket's TCP_NODELAY is off.
    var dflt = try Planned.init("listen tcp 127.0.0.1:{d} {{ server 10.0.0.1:1 }}", .{port});
    defer dflt.deinit();
    try testing.expectError(error.InheritedRefused, adopt(&dflt.cfg, &.{plain}));
    var off = try Planned.init("listen tcp 127.0.0.1:{d} {{\n nodelay off\n server 10.0.0.1:1\n}}", .{port});
    defer off.deinit();
    const got = try adopt(&off.cfg, &.{plain});
    try testing.expectEqual(plain, got.row()[0]);
    for ([_][]const u8{ "defer_accept 2s", "fastopen 16", "rcvbuf 65536", "sndbuf 65536", "notsent_lowat 16384", "transparent on" }) |opt| {
        var with = try Planned.init("listen tcp 127.0.0.1:{d} {{\n nodelay off\n {s}\n server 10.0.0.1:1\n}}", .{ port, opt });
        defer with.deinit();
        if (adopt(&with.cfg, &.{plain})) |_| {
            std.debug.print("not refused: {s}\n", .{opt});
            return error.TestUnexpectedResult;
        } else |e| try testing.expectEqual(error.InheritedRefused, e);
    }
    var steer = try Planned.init("affinity on\nworkers 1\nreuseport_steer cpu\nlisten tcp 127.0.0.1:{d} {{\n nodelay off\n server 10.0.0.1:1\n}}", .{port});
    defer steer.deinit();
    try testing.expectError(error.InheritedRefused, adopt(&steer.cfg, &.{plain}));
    try testing.expect(accepting(plain));
}
