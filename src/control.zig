//! control.zig — Control capacity a cell's checks hold for themselves (#171).
//!
//! A cell that declares `protect control` and `min_checks N` asks for N
//! health checks at once, per address family its checks use, whatever
//! ordinary Data is doing. A count cannot promise that: descriptors are
//! shared by every thread of the process, automatic source ports by every
//! socket in the network namespace, and a check needs one of each. So the
//! start *acquires* them, once the plan's own listeners and stats endpoint
//! are bound and before any worker serves: a slot's bind(0) can then never
//! take a port the plan binds, since the kernel hands out only ports no
//! socket holds. Each check slot is one TCP socket held for the whole run,
//! bound to a source port of its own:
//!
//!   * its descriptor is taken from the process's table, so UDP flows that
//!     fill the table later cannot have it;
//!   * its port is bound explicitly, so neither another program's connect
//!     nor its bind (with or without SO_REUSEADDR) can take it, and this
//!     process's own data path cannot either.
//!
//! A slot carries one check at a time: `connect` to the target, and when the
//! check settles, `connect(AF_UNSPEC)`, which ends the connection with a
//! reset and keeps the socket, its descriptor and its port. A reset leaves no
//! TIME_WAIT on the held port, so the next check can use the same tuple; a
//! late answer to a finished check meets a socket that no longer expects it
//! and is reset by the kernel, never counted.
//!
//! What the start could not acquire is reported, by reason, in the log and on
//! /metrics, and retried every tick from the checker thread until it is held;
//! nothing claims a slot it does not hold. A funded check that finds no slot
//! acquired at all spends its turn as an unknown with that reason (#169): no
//! false pass, no false fail. Granted and returned slots are counted, so
//! `granted - returned` is the number in use at any time, and every held slot
//! is returned and closed at stop.
//!
//! What a slot does not cover: the network's own capacity, kernel memory for
//! the connection (ENOBUFS still makes a check unknown), and a reset lost on
//! the way, which can cost the next check on that tuple a SYN retransmission.
//! Checks beyond the funded slots of a cell wait for one; nothing else in the
//! process is reserved.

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

    /// A check address's family. An IPv4-mapped address is checked from an
    /// IPv6 socket (dual stack), as zl4 connects to it.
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

/// How often the checker asks again for what the start could not acquire.
pub const RETRY_MS = 50;
/// Times a port learnt from bind(0) is asked for again when another socket
/// took it between the two binds.
const BIND_TRIES = 4;

pub const Slot = struct {
    fd: sys.fd_t = -1,
    port: u16 = 0,
    busy: bool = false,
};

/// One cell's slots for one family. Slots are written by the thread that
/// owns the pool (main before the checker starts, then the checker); the
/// counters are read by the stats thread.
pub const Pool = struct {
    cell: u16,
    cell_name: []const u8,
    family: Family,
    slots: []Slot,
    /// Listeners of the cell with checks of this family.
    groups: []const u16,
    acquired: std.atomic.Value(u32) = .init(0),
    in_use: std.atomic.Value(u32) = .init(0),
    granted: std.atomic.Value(u64) = .init(0),
    returned: std.atomic.Value(u64) = .init(0),
    /// Why the slots not held are not, `.none` when all are.
    unavailable: std.atomic.Value(u8) = .init(@backingInt(Unissued.none)),
    /// Acquisition attempts refused, by reason.
    refused: [Unissued.reasons.len]std.atomic.Value(u64) = @splat(.init(0)),
    next_try_ms: u64 = 0,
    /// What the log last said: slots held and the reason, so a change is
    /// said once.
    said: ?struct { held: u32, why: Unissued } = null,

    pub fn requested(self: *const Pool) u32 {
        return @intCast(self.slots.len);
    }

    pub fn unavailableReason(self: *const Pool) Unissued {
        return @fromBackingInt(@intCast(self.unavailable.load(.monotonic)));
    }

    pub fn free(self: *const Pool) u32 {
        return self.acquired.load(.monotonic) - self.in_use.load(.monotonic);
    }

    /// Acquires every slot not held yet, in order, until one is refused.
    /// Logs when what is held, or why not, changes.
    pub fn acquireMissing(self: *Pool, now: u64) void {
        if (now < self.next_try_ms) return;
        self.next_try_ms = now + RETRY_MS;
        var why: Unissued = .none;
        for (self.slots) |*s| {
            if (s.fd >= 0) continue;
            switch (acquireOne(self.family)) {
                .held => |h| {
                    s.* = .{ .fd = h.fd, .port = h.port };
                    _ = self.acquired.fetchAdd(1, .monotonic);
                },
                .refused => |r| {
                    why = r;
                    _ = self.refused[@backingInt(r) - 1].fetchAdd(1, .monotonic);
                    break;
                },
            }
        }
        self.unavailable.store(@backingInt(why), .monotonic);
        self.say();
    }

    fn say(self: *Pool) void {
        const held = self.acquired.load(.monotonic);
        const why = self.unavailableReason();
        if (self.said) |s| if (s.held == held and s.why == why) return;
        self.said = .{ .held = held, .why = why };
        var ports: [128]u8 = undefined;
        var n: usize = 0;
        for (self.slots) |s| {
            if (s.fd < 0) continue;
            const w = std.mem.print(ports[n..], "{s}{d}", .{ if (n == 0) "" else ",", s.port }) catch break;
            n += w.len;
        }
        if (why == .none) {
            sys.info("control: cell {s} {s} holds {d} of {d} check slots (TCP source ports {s}): its checks use these descriptors and ports alone, and nothing else in this process or namespace can take them", .{
                self.cell_name, @tagName(self.family), held, self.requested(), ports[0..n],
            });
        } else {
            sys.warn("control: cell {s} {s} holds {d} of {d} check slots (TCP source ports {s}); {d} unavailable: {s}. Its checks wait for a held slot and are not issued while none is; asked again every {d} ms", .{
                self.cell_name, @tagName(self.family), held, self.requested(), if (n == 0) "none" else ports[0..n], self.requested() - held, why.text(), RETRY_MS,
            });
        }
    }

    /// A held slot that is free, or null.
    pub fn take(self: *Pool) ?u32 {
        for (self.slots, 0..) |*s, i| {
            if (s.fd < 0 or s.busy) continue;
            s.busy = true;
            _ = self.in_use.fetchAdd(1, .monotonic);
            _ = self.granted.fetchAdd(1, .monotonic);
            return @intCast(i);
        }
        return null;
    }

    /// Ends the slot's check and keeps its socket for the next. A socket
    /// that cannot be returned to its unconnected state is closed and asked
    /// for again later.
    pub fn give(self: *Pool, i: u32) void {
        const s = &self.slots[i];
        std.debug.assert(s.busy);
        s.busy = false;
        _ = self.in_use.fetchSub(1, .monotonic);
        _ = self.returned.fetchAdd(1, .monotonic);
        if (disconnect(s.fd)) return;
        sys.warn("control: cell {s} {s} check slot on port {d} could not be reset to unconnected; closed, and asked for again", .{ self.cell_name, @tagName(self.family), s.port });
        sys.closeFd(s.fd);
        s.* = .{};
        _ = self.acquired.fetchSub(1, .monotonic);
        self.unavailable.store(@backingInt(Unissued.local_other), .monotonic);
        self.next_try_ms = 0;
    }

    /// Closes every held slot. Any still marked busy is returned first.
    fn close(self: *Pool) void {
        var closed: u32 = 0;
        for (self.slots, 0..) |*s, i| {
            if (s.busy) self.give(@intCast(i));
            if (s.fd < 0) continue;
            sys.closeFd(s.fd);
            s.* = .{};
            closed += 1;
        }
        const held = self.acquired.swap(0, .monotonic);
        sys.info("control: cell {s} {s} returned {d} of {d} check slots at stop; granted={d} returned={d}", .{
            self.cell_name, @tagName(self.family), closed, held, self.granted.load(.monotonic), self.returned.load(.monotonic),
        });
    }
};

/// Every funded cell's pools for the run.
pub const Control = struct {
    pools: []Pool = &.{},
    closed: bool = false,

    /// One pool per funded cell and family its checks use, holding nothing
    /// yet: what can fail is allocated before the workers are staged, and
    /// `acquire` takes the slots once the plan's own ports are bound.
    pub fn init(gpa: std.mem.Allocator, cfg: *const config.Config) std.mem.Allocator.Error!Control {
        var n: usize = 0;
        for (cfg.cells, 0..) |*c, ci| {
            if (c.min_checks == 0) continue;
            n += @popCount(familiesOf(cfg, @intCast(ci)));
        }
        if (n == 0) return .{};
        const pools = try gpa.alloc(Pool, n);
        var k: usize = 0;
        for (cfg.cells, 0..) |*c, ci| {
            if (c.min_checks == 0) continue;
            const fams = familiesOf(cfg, @intCast(ci));
            for (std.enums.values(Family)) |f| {
                if (fams & (@as(u2, 1) << @backingInt(f)) == 0) continue;
                const slots = try gpa.alloc(Slot, c.min_checks);
                for (slots) |*s| s.* = .{};
                const gs = try gpa.alloc(u16, cfg.listeners.len);
                var ng: usize = 0;
                for (cfg.listeners, 0..) |*l, li| {
                    if (l.cell_index != ci or !l.health.enabled) continue;
                    for (l.servers) |srv| {
                        if (Family.of(srv.check_addr) == f) {
                            gs[ng] = @intCast(li);
                            ng += 1;
                            break;
                        }
                    }
                }
                pools[k] = .{ .cell = @intCast(ci), .cell_name = c.name, .family = f, .slots = slots, .groups = gs[0..ng] };
                k += 1;
            }
        }
        return .{ .pools = pools };
    }

    /// Acquires every pool's slots as far as they can be now, and says what
    /// is held. Called once, after every listener and the stats endpoint are
    /// bound (so no slot takes their ports) and before any worker serves or
    /// the checker starts (so Data has not taken what is free, and the pools
    /// are still main's to write).
    pub fn acquire(self: *Control) void {
        for (self.pools) |*p| p.acquireMissing(0);
    }

    /// The pool that funds a listener's checks of `family`, or null.
    pub fn poolOf(self: *Control, cell: u16, family: Family) ?u16 {
        for (self.pools, 0..) |*p, i| {
            if (p.cell == cell and p.family == family) return @intCast(i);
        }
        return null;
    }

    pub fn held(self: *const Control) u64 {
        var n: u64 = 0;
        for (self.pools) |*p| n += p.acquired.load(.monotonic);
        return n;
    }

    /// Asks again for what is not held, at most every `RETRY_MS`.
    pub fn retry(self: *Control, now: u64) void {
        for (self.pools) |*p| {
            if (p.acquired.load(.monotonic) < p.requested()) p.acquireMissing(now);
        }
    }

    /// Returns and closes every slot, once; logs each pool's ledger.
    pub fn close(self: *Control) void {
        if (self.closed) return;
        self.closed = true;
        for (self.pools) |*p| p.close();
    }
};

/// The families of the check addresses of a cell's checked listeners, as a
/// bit per `Family`.
pub fn familiesOf(cfg: *const config.Config, cell: u16) u2 {
    var bits: u2 = 0;
    for (cfg.listeners) |*l| {
        if (l.cell_index != cell or !l.health.enabled) continue;
        for (l.servers) |srv| bits |= @as(u2, 1) << @backingInt(Family.of(srv.check_addr));
    }
    return bits;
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
/// socket may take the port between the two; then the next is asked for.
fn acquireOne(family: Family) Acquired {
    var tries: usize = 0;
    while (tries < BIND_TRIES) : (tries += 1) {
        const probe = open(family) catch |why| return .{ .refused = reason(why) };
        const port = bindPort(probe, family, 0) catch |why| {
            sys.closeFd(probe);
            return .{ .refused = reason(why) };
        };
        sys.closeFd(probe);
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
