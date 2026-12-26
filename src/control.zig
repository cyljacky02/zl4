//! control.zig: the sockets that health checks hold in reserve (#171).
//!
//! A health check needs a descriptor and a TCP source port. The process's
//! threads share the first and every socket of the network namespace the
//! second, so ordinary Data, or another program, can take them all, and then no
//! check could be issued: an outage would go unseen for as long as that lasts.
//! So one *check slot* is held for each address family that is checked, from
//! the start to the stop: a TCP socket bound by number to a source port of its
//! own.
//!
//!   * Its descriptor is in the process's table already, so nothing that fills
//!     the table later can have it.
//!   * Its port is bound explicitly, so neither another program's connect nor
//!     its bind (with or without SO_REUSEADDR) can take it, nor zl4's own data
//!     path.
//!
//! A check uses a socket of its own as long as there is one to be had, and the
//! slot only when there is none (`health.Sweep.start`). One slot for a family is
//! enough: due checks take turns on it, oldest first, so each backend's comes
//! round however long the shortage lasts. More slots would only make that
//! faster, at the price of a setting.
//!
//! The slot carries one check at a time: `connect` to the target and, when the
//! check settles, `connect(AF_UNSPEC)`, which ends the connection with a
//! reset and keeps the socket, its descriptor and its port. A reset leaves no
//! TIME_WAIT on the held port, so the next check can use the same tuple; a
//! late answer to a finished check meets a socket that no longer expects it
//! and is reset by the kernel, never counted.
//!
//! It is acquired once the plan's own listeners and stats endpoint are bound,
//! so that bind(0) cannot take a port of theirs, and before any worker serves.
//! What cannot be had then is said, and asked for again by the checker.
//!
//! What a slot does not cover: the network's own capacity, kernel memory for
//! the connection (ENOBUFS still makes a check unknown), and a reset lost on
//! the way, which can cost the next check on that tuple a SYN retransmission.

const std = @import("std");
const sys = @import("sys.zig");
const config = @import("config.zig");
const upstream = @import("upstream.zig");

const linux = sys.linux;
const posix = sys.posix;
const Unissued = upstream.Unissued;

pub const Family = enum(u1) {
    ipv4,
    ipv6,

    /// An address's family. An IPv4-mapped address is reached from an IPv6
    /// socket (dual stack).
    pub fn of(a: sys.Addr) Family {
        return if (a.isV4()) .ipv4 else .ipv6;
    }

    fn af(self: Family) u16 {
        return switch (self) {
            .ipv4 => linux.AF.INET,
            .ipv6 => linux.AF.INET6,
        };
    }
};

/// How often a slot that is not held is asked for again.
const RETRY_MS = 50;
/// Times a port learnt from bind(0) is asked for again when another socket
/// took it between the two binds.
const BIND_TRIES = 4;

/// One family's slot. Main's until the checker starts, then the checker's; the
/// stats thread reads `held` and `checks`.
pub const Slot = struct {
    family: Family,
    /// Some checked backend has a check address of this family. Not written
    /// once the threads run: the stats thread reads it.
    wanted: bool = false,
    cfg: *const config.Config,
    fd: sys.fd_t = -1,
    port: u16 = 0,
    busy: bool = false,
    held: std.atomic.Value(bool) = .init(false),
    /// Checks started on it: there was no other socket to be had.
    checks: std.atomic.Value(u64) = .init(0),
    next_try_ms: u64 = 0,
    /// Why it is not held, as the log last said, so a change is said once.
    said: Unissued = .none,

    /// Asks for the slot if it is wanted and not held, at most every `RETRY_MS`.
    fn acquire(self: *Slot) void {
        const now = sys.nowMs();
        if (!self.wanted or self.fd >= 0 or now < self.next_try_ms) return;
        self.next_try_ms = now + RETRY_MS;
        const name = @tagName(self.family);
        switch (acquireOne(self.family, self.cfg)) {
            .held => |h| {
                self.fd = h.fd;
                self.port = h.port;
                self.said = .none;
                self.held.store(true, .monotonic);
                sys.info("health checks: a check slot is held for {s}, on TCP source port {d}: while no other descriptor or source port is to be had, checks take turns on it", .{ name, self.port });
            },
            .refused => |why| {
                if (why == self.said) return;
                self.said = why;
                sys.warn("health checks: no check slot for {s}: {s}. Until one is held, a check that finds no free descriptor or source port is not issued; asked again every {d} ms", .{ name, why.text(), RETRY_MS });
            },
        }
    }

    /// Before a check opens a socket of its own: what has come back since the
    /// last try is the slot's first.
    pub fn acquireNow(self: *Slot) void {
        if (self.fd >= 0) return;
        self.next_try_ms = 0;
        self.acquire();
    }

    /// The held socket for one check, or null while it is not held or busy.
    pub fn take(self: *Slot) ?sys.fd_t {
        if (self.fd < 0 or self.busy) return null;
        self.busy = true;
        _ = self.checks.fetchAdd(1, .monotonic);
        return self.fd;
    }

    /// Ends the slot's check of `target` and keeps its socket for the next. A
    /// socket that cannot be returned to its unconnected state is closed and
    /// asked for again. So is one that was connected over a named interface
    /// (`fe80::1%eth0`): a disconnect leaves it on that interface, and only
    /// CAP_NET_RAW takes it off.
    pub fn give(self: *Slot, target: sys.Addr) void {
        std.debug.assert(self.busy);
        self.busy = false;
        if (target.scope != 0) {
            sys.resetOnClose(self.fd); // or its port is in TIME_WAIT when it is asked for
            self.drop();
            self.next_try_ms = 0;
            return self.acquire();
        }
        if (disconnect(self.fd)) return;
        sys.warn("health checks: the check slot for {s} on port {d} could not be reset to unconnected; closed, and asked for again", .{ @tagName(self.family), self.port });
        self.drop();
    }

    fn drop(self: *Slot) void {
        sys.closeFd(self.fd);
        self.fd = -1;
        self.held.store(false, .monotonic);
    }
};

/// The slots by `Family`.
pub const Slots = [2]Slot;

/// The slots that the configured checks want; none is held yet.
pub fn wantedBy(cfg: *const config.Config) Slots {
    var slots = Slots{ .{ .family = .ipv4, .cfg = cfg }, .{ .family = .ipv6, .cfg = cfg } };
    for (cfg.listeners) |*l| {
        if (!l.health.enabled) continue;
        for (l.servers) |srv| slots[@backingInt(Family.of(srv.check_addr))].wanted = true;
    }
    return slots;
}

/// Acquires every slot that is wanted and not held, as far as it can be now.
pub fn acquire(slots: *Slots) void {
    for (slots) |*s| s.acquire();
}

/// How many are held.
pub fn count(slots: *const Slots) u32 {
    var n: u32 = 0;
    for (slots) |*s| n += @intFromBool(s.held.load(.monotonic));
    return n;
}

/// Closes every held slot; no check is on one any more.
pub fn close(slots: *Slots) void {
    for (slots) |*s| {
        if (s.fd < 0) continue;
        std.debug.assert(!s.busy);
        s.drop();
        sys.info("health checks: the check slot for {s} is closed; {d} checks ran on it", .{ @tagName(s.family), s.checks.load(.monotonic) });
    }
}

/// Why a slot could not be acquired; the names are `Unissued`'s.
const Refusal = error{ descriptor, source_port, send_resource, local_other, denied };

fn reason(e: Refusal) Unissued {
    return switch (e) {
        error.descriptor => .descriptor,
        error.source_port => .source_port,
        error.send_resource => .send_resource,
        error.local_other => .local_other,
        error.denied => .denied,
    };
}

const Acquired = union(enum) {
    held: struct { fd: sys.fd_t, port: u16 },
    refused: Unissued,
};

/// One slot: bind(0) finds a free automatic port, then a second socket binds
/// that port by number, which is what keeps it through every disconnect
/// (the kernel releases a port bound as 0 when its connection ends). Another
/// socket may take the port between the two; then the next is asked for, and
/// for one that the configuration names: the slot would keep a local backend
/// from its port for the whole run, and a check of it would connect to itself.
fn acquireOne(family: Family, cfg: *const config.Config) Acquired {
    var tries: usize = 0;
    while (tries < BIND_TRIES) : (tries += 1) {
        const probe = open(family) catch |why| return .{ .refused = reason(why) };
        const port = bindPort(probe, family, 0) catch |why| {
            sys.closeFd(probe);
            return .{ .refused = reason(why) };
        };
        sys.closeFd(probe);
        if (named(cfg, port)) continue;
        const fd = open(family) catch |why| return .{ .refused = reason(why) };
        if (bindPort(fd, family, port)) |_| {
            return .{ .held = .{ .fd = fd, .port = port } };
        } else |why| {
            sys.closeFd(fd);
            if (why != error.source_port) return .{ .refused = reason(why) };
        }
    }
    return .{ .refused = .source_port };
}

/// Whether some server, or its check, is on `port`, at whatever address.
fn named(cfg: *const config.Config, port: u16) bool {
    for (cfg.listeners) |*l| {
        for (l.servers) |srv| if (srv.addr.port == port or srv.check_addr.port == port) return true;
    }
    return false;
}

fn open(family: Family) Refusal!sys.fd_t {
    const rc = linux.socket(family.af(), linux.SOCK.STREAM | linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC, 0);
    switch (linux.errno(rc)) {
        .SUCCESS => {},
        .MFILE, .NFILE => return error.descriptor,
        .NOBUFS, .NOMEM => return error.send_resource,
        .PERM, .ACCES => return error.denied,
        else => return error.local_other,
    }
    const fd: sys.fd_t = @intCast(rc);
    if (family == .ipv6) {
        // Dual stack, so an IPv4-mapped check address is reachable from it.
        const off: i32 = 0;
        if (linux.errno(linux.setsockopt(fd, sys.IPPROTO_IPV6, linux.IPV6.V6ONLY, std.mem.asBytes(&off), @sizeOf(i32))) != .SUCCESS) {
            sys.closeFd(fd);
            return error.local_other;
        }
    }
    return fd;
}

/// Binds the wildcard address of `family` at `port` (0: any free automatic
/// port) and returns the port bound.
fn bindPort(fd: sys.fd_t, family: Family, port: u16) Refusal!u16 {
    var a = sys.Addr{ .family = family.af(), .port = port };
    var ss: posix.sockaddr.storage = undefined;
    const len = a.toSockaddr(&ss);
    switch (linux.errno(linux.bind(fd, @ptrCast(&ss), len))) {
        .SUCCESS => {},
        .ADDRINUSE, .ADDRNOTAVAIL => return error.source_port,
        .NOBUFS, .NOMEM => return error.send_resource,
        .PERM, .ACCES => return error.denied,
        else => return error.local_other,
    }
    a = sys.localAddr(fd) catch return error.local_other;
    return a.port;
}

/// connect(AF_UNSPEC): ends a connection or a pending connect with a reset,
/// keeps the explicitly bound port, and leaves ECONNRESET in SO_ERROR, which
/// is read here so the next check does not see it.
fn disconnect(fd: sys.fd_t) bool {
    var sa = std.mem.zeroes(posix.sockaddr);
    sa.family = linux.AF.UNSPEC;
    if (linux.errno(linux.connect(fd, @ptrCast(&sa), @sizeOf(posix.sockaddr))) != .SUCCESS) return false;
    return sys.sockError(fd) != null;
}

// A slot keeps its port for the whole run. Were it a local backend's, that
// backend could not start again, and a check from the port to itself connects
// to itself and passes.
test "a check slot never holds a port that a server or its check names" {
    if (@import("builtin").target.os.tag != .linux) return error.SkipZigTest;
    const testing = std.testing;
    var cfg = try config.parse(testing.allocator, "listen udp 127.0.0.1:53 { health on server 127.0.0.1:1 }\nlisten tcp 127.0.0.1:80 { server 127.0.0.1:2 }");
    defer cfg.deinit();
    for ([_]u8{ 0, 1 }) |other| {
        // The port the kernel would give next is not known, so the server's is
        // made to be what was learnt: `free` sees it taken by name.
        const learnt: u16 = 40_000;
        cfg.listeners[other].servers[0].addr.port = learnt;
        try testing.expect(named(&cfg, learnt));
        cfg.listeners[other].servers[0].addr.port = 1;
        cfg.listeners[other].servers[0].check_addr.port = learnt;
        try testing.expect(named(&cfg, learnt));
        cfg.listeners[other].servers[0].check_addr.port = 1;
        try testing.expect(!named(&cfg, learnt));
    }
}

test "a check slot is held for each checked family, on a port that nothing else can bind, through every check until it is closed" {
    if (@import("builtin").target.os.tag != .linux) return error.SkipZigTest;
    const testing = std.testing;
    var cfg = try config.parse(testing.allocator, "listen udp 127.0.0.1:53 { health on server 127.0.0.1:1 }\nlisten tcp 127.0.0.1:80 { server [::1]:3 }");
    defer cfg.deinit();
    var slots = wantedBy(&cfg);
    // Only what is checked.
    try testing.expect(slots[0].wanted and !slots[1].wanted);
    try testing.expectEqual(@as(u32, 0), count(&slots));
    acquire(&slots);
    try testing.expectEqual(@as(u32, 1), count(&slots));
    const s = &slots[0];
    const port = s.port;
    // One check at a time, and the socket keeps its port through each.
    for (1..3) |n| {
        const fd = s.take().?;
        try testing.expectEqual(@as(?sys.fd_t, null), s.take());
        _ = sys.connectStream(fd, try sys.Addr.parse("127.0.0.1:1")) catch {};
        s.give(.{});
        try testing.expectEqual(@as(u64, n), s.checks.load(.monotonic));
        try testing.expectEqual(port, (try sys.localAddr(s.fd)).port);
        for ([_]i32{ 0, 1 }) |shared| {
            const other = try sys.socket(linux.AF.INET, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0);
            defer sys.closeFd(other);
            try sys.setOpt(other, sys.SOL_SOCKET, linux.SO.REUSEADDR, shared);
            try testing.expectError(error.Sys, sys.bind(other, .{ .family = linux.AF.INET, .port = port }));
        }
    }
    // Closed, the port is anyone's, and the slot is not asked for again.
    close(&slots);
    acquire(&slots);
    try testing.expectEqual(@as(u32, 0), count(&slots));
    const again = try sys.socket(linux.AF.INET, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0);
    defer sys.closeFd(again);
    try sys.bind(again, .{ .family = linux.AF.INET, .port = port });
}
