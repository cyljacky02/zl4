//! claim.zig — endpoint ownership, acquired before any public bind.
//!
//! Every listener socket joins a `SO_REUSEPORT` group, and the kernel lets
//! any socket of the same user, with the same option, join that group. So
//! a second zl4 run started on a serving run's port would be handed part of
//! its traffic the moment it bound, whatever happened after. A run therefore
//! claims every transport and port its plan binds first, all of them or none,
//! and binds nothing until it holds them.
//!
//! A claim is an abstract Unix socket named `zl4/endpoint/<proto>/<port>`.
//! The kernel lets one socket hold a name, scopes abstract names to the
//! network namespace (the same scope as the ports they stand for), and frees
//! the name when the holder's last descriptor closes, crash included. The key
//! is deliberately the transport and port alone: one run owns a port across
//! every address, so a wildcard, `[::]` (zl4 listens dual-stack), an
//! IPv4-mapped or a `%scope` form of the same port is the same claim. Two runs
//! on different addresses of one port are refused too; within one run, the
//! plan already judges which addresses overlap (`plan.zig`).
//!
//! What a claim is not:
//! - Fencing. Only zl4 runs take claims. Any other program of the same user
//!   can still bind into the group after zl4 has bound, and any program can
//!   squat a claim's name. Exclusive ingress needs the deployment's own
//!   control: a dedicated network namespace, another user, a firewall.
//! - Proof that a previous run's sockets have left the kernel. The name is
//!   freed when the holder exits; its listeners can outlive it (a ring torn
//!   down asynchronously, a descriptor inherited elsewhere). So after taking
//!   its claims a run asks the kernel too: a plain bind of each endpoint,
//!   without `SO_REUSEPORT`, must not answer `EADDRINUSE`. That is a check at
//!   one instant, not a lock against a program that binds afterwards. The
//!   check's socket is bound for that instant and closed before `acquire`
//!   returns, so a refused start leaves no public socket behind. A socket
//!   still bound may be one the kernel is about to release (#191), so the
//!   check is asked again until `start_wait` is spent, with the claims held.
//!   Nothing else is waited for: a claim another run holds means it is alive,
//!   and refuses the start at once.
//! - Anything across hosts.
//!
//! A borrowed listener (inherit.zig) is claimed like any other: one run per
//! transport and port, so a successor is refused while its predecessor
//! lives. Its endpoint is exempt from the plain-bind check alone, because
//! the run binds nothing there and the socket bound there is the one it was
//! given; nothing joins a group by borrowing.

const std = @import("std");
const sys = @import("sys.zig");
const config = @import("config.zig");
const plan = @import("plan.zig");

const linux = sys.linux;
const posix = sys.posix;

pub const Error = error{
    /// Another run in this network namespace holds a claim this plan needs.
    EndpointClaimed,
    /// The claims were free, but a socket is still bound to an endpoint.
    EndpointStillBound,
    /// A claim could not be taken for a local reason (descriptors, memory).
    ClaimUnavailable,
};

/// One transport and port. Claims are taken in ascending port order, TCP
/// before UDP, whatever order the file declares them in: two runs that want
/// overlapping sets then meet at the same first contested claim, and one of
/// them gets them all.
const Key = struct {
    port: u16,
    proto: config.Proto,

    fn before(_: void, a: Key, b: Key) bool {
        if (a.port != b.port) return a.port < b.port;
        return @backingInt(a.proto) < @backingInt(b.proto);
    }

    fn name(self: Key, buf: []u8) []const u8 {
        return std.mem.print(buf, "zl4/endpoint/{s}/{d}", .{ @tagName(self.proto), self.port }) catch unreachable;
    }
};

/// The claims a run holds. Released after its listeners are closed, or by
/// the kernel when the process ends.
pub const Claims = struct {
    fds: [plan.max_endpoints]sys.fd_t = undefined,
    n: usize = 0,

    /// Claim every transport and port `p` binds, in `Key` order, then check
    /// that no socket is still bound to any of its endpoints, waiting at most
    /// `start_wait` in all for one that is, and saying so once. On any refusal
    /// every claim taken so far is released, the reason is logged naming the
    /// endpoint, and no listener has been bound. Port 0 asks the kernel for a
    /// fresh port, so it needs no claim. `borrowed` is the per-listener row of
    /// inherited descriptors (`inherit.Inherited.row`, empty when none): a
    /// listener borrowing one is not checked for a socket still bound.
    pub fn acquire(p: plan.Plan, borrowed: []const sys.fd_t) Error!Claims {
        var eps_buf: [plan.max_endpoints]plan.Endpoint = undefined;
        const eps = p.endpoints(&eps_buf);
        var keys: [plan.max_endpoints]Key = undefined;
        var nkeys: usize = 0;
        for (eps) |e| {
            if (e.addr.port == 0) continue;
            const k = Key{ .port = e.addr.port, .proto = e.proto };
            for (keys[0..nkeys]) |seen| {
                if (seen.port == k.port and seen.proto == k.proto) break;
            } else {
                keys[nkeys] = k;
                nkeys += 1;
            }
        }
        std.mem.sort(Key, keys[0..nkeys], {}, Key.before);

        var self = Claims{};
        errdefer self.release();
        for (keys[0..nkeys]) |k| {
            self.fds[self.n] = try take(k, self.n, eps);
            self.n += 1;
        }
        const began = sys.nowMs();
        var waited: ?plan.Endpoint = null;
        for (eps, 0..) |e, i| {
            // Endpoints are the listeners in file order, then stats.
            if (!e.stats and i < borrowed.len and borrowed[i] >= 0) continue;
            if (e.addr.port == 0) continue;
            const transparent = !e.stats and p.cfg.listeners[i].transparent;
            const left = while (stillBound(e, transparent)) {
                if (sys.nowMs() - began >= p.cfg.start_wait_ms) break false;
                waited = waited orelse e;
                sys.sleepMs(1);
            } else true;
            if (left) continue;
            var eb: [160]u8 = undefined;
            sys.err("{s}: zl4's claim on {s} port {d} was free, but a plain bind there answered ADDRINUSE: a socket is still bound to it. That is a previous run's listener the kernel has not retired yet, or a program that takes no zl4 claim. No listener was bound (the check's own plain binds were closed at once) and the claims were released; start again once the port is free. The start had waited start_wait, {d} ms, for it to leave", .{
                e.describe(&eb), @tagName(e.proto), e.addr.port, p.cfg.start_wait_ms,
            });
            return error.EndpointStillBound;
        }
        if (waited) |e| {
            var eb: [160]u8 = undefined;
            sys.receipt("start waited {d} ms (start_wait {d} ms) for a socket still bound to {s}, whose zl4 claim was free; it has left", .{ sys.nowMs() - began, p.cfg.start_wait_ms, e.describe(&eb) });
        }
        return self;
    }

    pub fn release(self: *Claims) void {
        for (self.fds[0..self.n]) |fd| sys.closeFd(fd);
        self.n = 0;
    }
};

/// The endpoint that first needs `k`, for the log.
fn firstUser(k: Key, eps: []const plan.Endpoint) plan.Endpoint {
    for (eps) |e| if (e.proto == k.proto and e.addr.port == k.port) return e;
    unreachable;
}

fn abstractAddr(k: Key, sa: *linux.sockaddr.un) linux.socklen_t {
    sa.* = .{ .path = @splat(0) };
    const n = k.name(sa.path[1..]).len;
    return @intCast(@offsetOf(linux.sockaddr.un, "path") + 1 + n);
}

fn take(k: Key, held: usize, eps: []const plan.Endpoint) Error!sys.fd_t {
    var eb: [160]u8 = undefined;
    const e = firstUser(k, eps);
    const rc = linux.socket(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0);
    if (linux.errno(rc) != .SUCCESS) {
        sys.err("{s}: could not claim {s} port {d}: socket answered {s}. Without the claim another zl4 run could join this one's sockets, so nothing was bound", .{
            e.describe(&eb), @tagName(k.proto), k.port, errnoName(linux.errno(rc)),
        });
        return error.ClaimUnavailable;
    }
    const fd: sys.fd_t = @intCast(rc);
    var sa: linux.sockaddr.un = undefined;
    const len = abstractAddr(k, &sa);
    const bound = linux.errno(linux.bind(fd, @ptrCast(&sa), len));
    if (bound == .SUCCESS) return fd;
    sys.closeFd(fd);
    var nb: [48]u8 = undefined;
    var released: [96]u8 = undefined;
    const rel = if (held == 0) "" else std.mem.print(&released, "; the {d} claim{s} taken before it were released", .{ held, if (held == 1) "" else "s" }) catch "";
    if (bound != .ADDRINUSE) {
        sys.err("{s}: could not claim {s} port {d}: bind of the abstract name {s} answered {s}. Without the claim another zl4 run could join this one's sockets, so nothing was bound{s}", .{
            e.describe(&eb), @tagName(k.proto), k.port, k.name(&nb), errnoName(bound), rel,
        });
        return error.ClaimUnavailable;
    }
    var ob: [96]u8 = undefined;
    const owner = if (ownerOf(k.name(&nb))) |pid|
        std.mem.print(&ob, "pid {d}", .{pid}) catch ""
    else
        "its process is not visible from here: another user's, or in another PID namespace";
    sys.err("{s} needs {s} port {d}, which another zl4 run in this network namespace already owns ({s}). One run owns a transport and port across all of its addresses: a wildcard, [::], an IPv4-mapped or %scope form of the port is the same claim. Nothing was bound{s}. Stop that run and confirm its sockets are gone, or give this one another port", .{
        e.describe(&eb), @tagName(k.proto), k.port, owner, rel,
    });
    return error.EndpointClaimed;
}

/// Whether a plain bind of `e` (no `SO_REUSEPORT`) is refused because a
/// socket is still bound there. TCP keeps `SO_REUSEADDR`, as the listeners
/// do, so connections lingering in TIME_WAIT do not count; a listening
/// socket does. A listener that may bind an address no interface has
/// (`transparent`) asks with that option too: without it the kernel answers
/// EADDRNOTAVAIL before it looks at the port, and its predecessor's socket
/// would go unseen. Any other refusal is left to the real bind to report.
fn stillBound(e: plan.Endpoint, transparent: bool) bool {
    const base: u32 = if (e.proto == .tcp) linux.SOCK.STREAM else linux.SOCK.DGRAM;
    const stype: u32 = base | linux.SOCK.CLOEXEC;
    const fd = sys.socket(e.addr.family, stype, 0) catch return false;
    defer sys.closeFd(fd);
    if (e.proto == .tcp) sys.setOptSoft(fd, sys.SOL_SOCKET, sys.SO_REUSEADDR, 1);
    if (transparent) sys.setOptSoft(fd, sys.IPPROTO_IP, sys.IP_TRANSPARENT, 1);
    // As the listeners bind: `[::]` covers IPv4 too.
    if (e.addr.family == sys.Addr.AF_INET6) sys.setOptSoft(fd, sys.IPPROTO_IPV6, sys.IPV6_V6ONLY, 0);
    var ss: posix.sockaddr.storage = undefined;
    const len = e.addr.toSockaddr(&ss);
    return linux.errno(linux.bind(fd, @ptrCast(&ss), len)) == .ADDRINUSE;
}

fn errnoName(e: linux.E) []const u8 {
    return std.enums.tagName(linux.E, e) orelse "an unnamed errno";
}

/// The process holding the abstract name `name`, from the kernel's own
/// tables: the socket's inode in /proc/net/unix, then a process with a
/// descriptor on that inode. Null when none is visible. Read only when a
/// claim is refused, to say whose it is.
fn ownerOf(name: []const u8) ?i32 {
    const inode = inodeOf(name) orelse return null;
    const proc = openDir("/proc") orelse return null;
    defer sys.closeFd(proc);
    var want: [40]u8 = undefined;
    const link = std.mem.print(&want, "socket:[{d}]", .{inode}) catch return null;
    var buffer: [4096]u8 align(8) = undefined;
    while (true) {
        const n = linux.getdents64(proc, &buffer, buffer.len);
        if (linux.errno(n) == .INTR) continue;
        if (linux.errno(n) != .SUCCESS or n == 0) return null;
        var offset: usize = 0;
        while (offset < n) {
            const entry: *align(1) const linux.dirent64 = @ptrCast(&buffer[offset]);
            const entry_name: [*:0]const u8 = @ptrCast(&buffer[offset + @offsetOf(linux.dirent64, "name")]);
            offset += entry.reclen;
            const pid = std.fmt.parseInt(i32, std.mem.span(entry_name), 10) catch continue;
            if (holds(pid, link)) return pid;
        }
    }
}

fn openDir(path: [*:0]const u8) ?sys.fd_t {
    const rc = linux.openat(linux.AT.FDCWD, path, .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .CLOEXEC = true }, 0);
    if (linux.errno(rc) != .SUCCESS) return null;
    return @intCast(rc);
}

fn holds(pid: i32, link: []const u8) bool {
    var pb: [32]u8 = undefined;
    const path = std.mem.printSentinel(&pb, "/proc/{d}/fd", .{pid}, 0) catch return false;
    const dir = openDir(path) orelse return false;
    defer sys.closeFd(dir);
    var buffer: [4096]u8 align(8) = undefined;
    var target: [64]u8 = undefined;
    while (true) {
        const n = linux.getdents64(dir, &buffer, buffer.len);
        if (linux.errno(n) == .INTR) continue;
        if (linux.errno(n) != .SUCCESS or n == 0) return false;
        var offset: usize = 0;
        while (offset < n) {
            const entry: *align(1) const linux.dirent64 = @ptrCast(&buffer[offset]);
            const entry_name: [*:0]const u8 = @ptrCast(&buffer[offset + @offsetOf(linux.dirent64, "name")]);
            offset += entry.reclen;
            const got = linux.readlinkat(dir, entry_name, &target, target.len);
            if (linux.errno(got) != .SUCCESS) continue;
            if (std.mem.eql(u8, target[0..got], link)) return true;
        }
    }
}

/// The inode of the socket bound to abstract `name`, from /proc/net/unix,
/// whose last two columns are the inode and the path (`@` for the leading
/// NUL of an abstract name).
fn inodeOf(name: []const u8) ?u64 {
    const rc = linux.openat(linux.AT.FDCWD, "/proc/net/unix", .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
    if (linux.errno(rc) != .SUCCESS) return null;
    const fd: sys.fd_t = @intCast(rc);
    defer sys.closeFd(fd);
    var buf: [16384]u8 = undefined;
    var have: usize = 0;
    while (true) {
        const got = linux.read(fd, buf[have..].ptr, buf.len - have);
        if (linux.errno(got) == .INTR) continue;
        if (linux.errno(got) != .SUCCESS) return null;
        have += got;
        var start: usize = 0;
        while (std.mem.findScalarPos(u8, buf[0..have], start, '\n')) |end| : (start = end + 1) {
            if (inodeOnLine(buf[start..end], name)) |inode| return inode;
        }
        if (got == 0) return if (start < have) inodeOnLine(buf[start..have], name) else null;
        // Keep the unfinished line; a line longer than the buffer is skipped.
        if (start == 0 and have == buf.len) {
            have = 0;
            continue;
        }
        std.mem.copyForwards(u8, buf[0 .. have - start], buf[start..have]);
        have -= start;
    }
}

fn inodeOnLine(line: []const u8, name: []const u8) ?u64 {
    var cols = std.mem.tokenizeScalar(u8, line, ' ');
    var prev: ?[]const u8 = null;
    while (cols.next()) |col| {
        if (col.len == name.len + 1 and col[0] == '@' and std.mem.eql(u8, col[1..], name) and cols.peek() == null)
            return std.fmt.parseInt(u64, prev orelse return null, 10) catch null;
        prev = col;
    }
    return null;
}

// ---------------------------------------------------------------------------
// tests: the Plan / Admission seam, through `config.parse` and `plan.compile`
// as main calls them. Ports are derived from the pid, so test binaries run
// side by side in one network namespace do not meet, and lie below the
// automatic range (32768 up), so the kernel gives none of them to a socket of
// another test or program.
// ---------------------------------------------------------------------------

const testing = std.testing;

fn basePort() u16 {
    return @intCast(16000 + @as(u32, @intCast(linux.getpid())) % 1000 * 16);
}

const Planned = struct {
    cfg: config.Config,

    fn init(comptime fmt: []const u8, args: anytype) !Planned {
        var text: [1024]u8 = undefined;
        var cfg = try config.parse(testing.allocator, try std.mem.print(&text, fmt, args));
        errdefer cfg.deinit();
        _ = try plan.compile(&cfg, .{ .cpus = 4 });
        return .{ .cfg = cfg };
    }

    fn acquire(self: *Planned) Error!Claims {
        return Claims.acquire(.{ .cfg = &self.cfg }, &.{});
    }

    fn deinit(self: *Planned) void {
        self.cfg.deinit();
    }
};

test "a second run on a claimed port is refused whatever address form it names" {
    const p = basePort();
    var first = try Planned.init("listen udp 127.0.0.1:{d} {{ server 10.0.0.1:1 }}", .{p});
    defer first.deinit();
    var held = try first.acquire();
    defer held.release();
    for ([_][]const u8{ "127.0.0.1", "0.0.0.0", "[::]", "[::ffff:127.0.0.1]", "127.0.0.2", "[::1]", "[::1%1]" }) |host| {
        var second = try Planned.init("listen udp {s}:{d} {{ server 10.0.0.2:1 }}", .{ host, p });
        defer second.deinit();
        if (second.acquire()) |claims| {
            var c = claims;
            c.release();
            std.debug.print("not refused: {s}\n", .{host});
            return error.TestUnexpectedResult;
        } else |e| try testing.expectEqual(error.EndpointClaimed, e);
    }
    // Once the first run releases, the same plan is a legitimate start.
    held.release();
    var later = try Planned.init("listen udp [::]:{d} {{ server 10.0.0.2:1 }}", .{p});
    defer later.deinit();
    var got = try later.acquire();
    got.release();
}

test "another port and the other transport are separate claims" {
    const p = basePort() + 1;
    var first = try Planned.init("listen udp 127.0.0.1:{d} {{ server 10.0.0.1:1 }}", .{p});
    defer first.deinit();
    var a = try first.acquire();
    defer a.release();
    var second = try Planned.init("listen tcp 127.0.0.1:{d} {{ server 10.0.0.2:1 }}\nlisten udp 127.0.0.1:{d} {{ server 10.0.0.2:1 }}", .{ p, p + 1 });
    defer second.deinit();
    var b = try second.acquire();
    b.release();
}

test "a plan whose last claim is taken releases the claims it took before it" {
    const p = basePort() + 3;
    var holder = try Planned.init("listen udp 127.0.0.1:{d} {{ server 10.0.0.1:1 }}", .{p + 2});
    defer holder.deinit();
    var held = try holder.acquire();
    defer held.release();
    // Declared last-first: the claims are still taken in port order.
    var contender = try Planned.init(
        "listen udp 127.0.0.1:{d} {{ server 10.0.0.2:1 }}\nlisten udp 127.0.0.1:{d} {{ server 10.0.0.2:1 }}\nlisten tcp 127.0.0.1:{d} {{ server 10.0.0.2:1 }}",
        .{ p + 2, p, p + 1 },
    );
    defer contender.deinit();
    try testing.expectError(error.EndpointClaimed, contender.acquire());
    var later = try Planned.init("listen udp 127.0.0.1:{d} {{ server 10.0.0.3:1 }}\nlisten tcp 127.0.0.1:{d} {{ server 10.0.0.3:1 }}", .{ p, p + 1 });
    defer later.deinit();
    var got = try later.acquire();
    got.release();
}

test "one run's endpoints on a shared port are one claim, and port 0 needs none" {
    const p = basePort() + 6;
    var run = try Planned.init(
        "stats 127.0.0.1:{d}\nlisten udp 127.0.0.1:{d} {{ server 10.0.0.1:1 }}\nlisten udp 127.0.0.2:{d} {{ server 10.0.0.1:1 }}\nlisten tcp 127.0.0.1:{d} {{ server 10.0.0.1:1 }}",
        .{ p, p, p, p + 1 },
    );
    defer run.deinit();
    var a = try run.acquire();
    defer a.release();
    try testing.expectEqual(@as(usize, 3), a.n);
    var fresh = try Planned.init("listen udp 127.0.0.1:0 {{ server 10.0.0.1:1 }}", .{});
    defer fresh.deinit();
    var b = try fresh.acquire();
    defer b.release();
    var c = try fresh.acquire();
    defer c.release();
    try testing.expectEqual(@as(usize, 0), b.n + c.n);
}

test "a socket still bound without a claim refuses the start and releases the claims" {
    const p = basePort() + 8;
    for ([_]config.Proto{ .udp, .tcp }) |proto| {
        // Same user, SO_REUSEPORT: it would let the run's listeners join it.
        // TCP on the wildcard: the bind domain, not one textual address.
        const stream = proto == .tcp;
        var bound = try sys.Addr.parse(if (stream) "0.0.0.0:0" else "127.0.0.1:0");
        bound.port = p;
        const fd = try sys.makeListener(bound, .{ .stream = stream, .reuseport = true });
        var run = try Planned.init("listen {s} 127.0.0.1:{d} {{ server 10.0.0.1:1 }}", .{ @tagName(proto), p });
        defer run.deinit();
        run.cfg.start_wait_ms = 0;
        try testing.expectError(error.EndpointStillBound, run.acquire());
        sys.closeFd(fd);
        // Nothing of the refused start is left: the same plan now starts.
        var got = try run.acquire();
        got.release();
    }
}

test "a start waits start_wait for a socket to leave, holding its claims, and never for a live claim" {
    const p = basePort() + 12;
    var addr = try sys.Addr.parse("127.0.0.1:0");
    addr.port = p;
    var fd = try sys.makeListener(addr, .{ .stream = false, .reuseport = true });
    var run = try Planned.init("start_wait 300ms\nlisten udp 127.0.0.1:{d} {{ server 10.0.0.1:1 }}", .{p});
    defer run.deinit();
    const t0 = sys.nowMs();
    try testing.expectError(error.EndpointStillBound, run.acquire());
    try testing.expect(sys.nowMs() - t0 >= 300);
    // It leaves while another start waits. Meanwhile the waiting start's
    // claim refuses a third at once.
    const closer = try std.Thread.spawn(.{}, struct {
        fn close(which: *sys.fd_t) void {
            sys.sleepMs(100);
            sys.closeFd(which.*);
        }
    }.close, .{&fd});
    run.cfg.start_wait_ms = 5_000;
    const t1 = sys.nowMs();
    var held = try run.acquire();
    defer held.release();
    closer.join();
    const took = sys.nowMs() - t1;
    try testing.expect(took >= 50 and took < 2_000);
    const t2 = sys.nowMs();
    try testing.expectError(error.EndpointClaimed, run.acquire());
    try testing.expect(sys.nowMs() - t2 < 500);
}

test "a borrowed listener is still claimed, and only its own socket is exempt from the bound check" {
    const p = basePort() + 10;
    var listening = try sys.Addr.parse("127.0.0.1:0");
    listening.port = p;
    // The holder's socket, listening where the run's listen block points.
    const holder = try sys.makeListener(listening, .{ .stream = true, .reuseport = false });
    defer sys.closeFd(holder);
    var run = try Planned.init("listen tcp 127.0.0.1:{d} {{ server 10.0.0.1:1 }}\nlisten udp 127.0.0.1:{d} {{ server 10.0.0.1:1 }}", .{ p, p + 1 });
    defer run.deinit();
    run.cfg.start_wait_ms = 0;
    // Bound there and not borrowed: refused, as before.
    try testing.expectError(error.EndpointStillBound, run.acquire());
    // Borrowed: claimed, and a second run is refused by the claim.
    var held = try Claims.acquire(.{ .cfg = &run.cfg }, &.{ holder, -1 });
    defer held.release();
    try testing.expectEqual(@as(usize, 2), held.n);
    try testing.expectError(error.EndpointClaimed, Claims.acquire(.{ .cfg = &run.cfg }, &.{ holder, -1 }));
    held.release();
    // The exemption covers the borrowing listener only: a socket still bound
    // under the owned UDP listener refuses the start.
    var udp_addr = listening;
    udp_addr.port = p + 1;
    const stray = try sys.makeListener(udp_addr, .{ .stream = false, .reuseport = true });
    defer sys.closeFd(stray);
    try testing.expectError(error.EndpointStillBound, Claims.acquire(.{ .cfg = &run.cfg }, &.{ holder, -1 }));
}
