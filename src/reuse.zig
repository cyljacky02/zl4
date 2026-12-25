//! reuse.zig: how long a UDP source port is silent before it carries another
//! flow (`udp_reuse_after`, the reuse distance Q; #187).
//!
//! A backend's datagram names two addresses and two ports, and nothing else.
//! Once the port of a flow that ended carries another flow to the same
//! backend, a late reply to the first is the second's as far as anything here
//! can tell. So no port carries a second flow until no datagram has been seen
//! on it, in either direction, for Q:
//!
//!  - An ended flow's socket is not closed but rests: still bound and
//!    connected, so that the kernel gives its port to nobody, and with the
//!    smallest receive buffer, so that it costs its 2 to 3 kB and one
//!    descriptor, and holds little more than one datagram. What arrives on it
//!    is dropped unread.
//!  - The rest counts from the last datagram, not from the flow's end. A flow
//!    that ended because it was idle for Q has rested already, and its socket
//!    is closed at once.
//!  - The socket silent the longest is closed first, once it has rested. One
//!    that something reached meanwhile rests again.
//!  - When the kernel has no other port, or this process holds as many
//!    resting sockets as it may, a new flow is refused and counted
//!    (`reuse_distance`). A port is never given out early.
//!
//! The kernel stays the only one to choose ports. It knows what zl4 cannot
//! see without asking for each port in turn: other programs' ports, reserved
//! ones, the other workers'. Choosing here, the longest unused first, would
//! mean up to 28,232 binds to find the last free port (#168 forbids refusing
//! while there is one), and a closed port cannot tell that a late reply came.
//!
//! Across runs. The last use of each port, and which are in use, are in a
//! small table in shared memory, a file on tmpfs that outlives the process
//! however it ends. It is written when a port is taken, before anything is
//! done with it, and when it has rested, not per datagram: in between the port
//! is marked in use, for what reaches it while it rests is known only once
//! somebody looks. A run that
//! ends in order looks at each resting socket once more and writes down when
//! its port was last used. A run looks up the port the kernel gave it. Too
//! young, its socket rests for what is left; still marked in use although the
//! kernel gave it away, its user is gone without a word, so it rests for Q
//! from now. Either way the kernel is asked again and does not offer that port
//! again.
//! Runs side by side share the table: a port one of them holds is never given
//! to another, so no entry has two writers. A run that has no table it can
//! trust opens no new UDP flow until Q after its start.
//!
//! A listener's own limit (`max_source_ports`). A port rests long after its
//! flow, so a flood of new clients at one service can leave every other one
//! without ports. A listener can therefore be kept to a number of them, over all
//! workers. One credit goes with each port it uses or keeps: taken before the
//! port's socket exists (`claim`), given back when the socket is closed, and
//! kept in between, whether the flow is being opened, open, ended with
//! operations still out, or its port rests. So does a port that a run before
//! this one used too recently: the listener whose flow drew it pays for its
//! rest. A listener without a limit counts nothing.
//!
//! Not covered: a reply later than Q; what other programs do with a port
//! before or after zl4; address translation behind zl4; a run of another
//! user, on another tmpfs, in another time namespace, or before a reboot; and
//! a datagram that lands between the last look at a socket and its close, two
//! steps between which the thread can be held up. Nor one that lands on a port
//! nobody holds, or on one the kernel has just chosen, inside connect(2) or
//! bind(2), if that call then fails or the run is killed before it has marked it.

const std = @import("std");
const sys = @import("sys.zig");
const config = @import("config.zig");

const linux = sys.linux;
const posix = sys.posix;

/// What a file may set `udp_reuse_after` to. Not 0: that is the reuse at once
/// that delivered a late reply to another client (#187).
pub const min_ms = 1_000;
pub const max_ms = 24 * 60 * 60 * 1000;
/// Unset, it is the longest UDP `idle_timeout`: the silence after which zl4
/// already calls a flow over. At least `floor_ms`, above the 3 s for which
/// Linux may hold a sent datagram back waiting for a neighbour's address;
/// `unaided_ms` when no listener ends flows by idleness.
const floor_ms = 5_000;
const unaided_ms = 60_000;

/// `udp_reuse_after`, as set or by default.
pub fn afterMs(cfg: *const config.Config) u32 {
    if (cfg.udp_reuse_after_ms) |ms| return ms;
    const idle = longestIdle(cfg);
    return if (idle == 0) unaided_ms else std.math.clamp(idle, floor_ms, max_ms);
}

fn longestIdle(cfg: *const config.Config) u32 {
    var idle: u32 = 0;
    for (cfg.listeners) |*l| {
        if (l.proto == .udp) idle = @max(idle, l.idle_timeout_ms);
    }
    return idle;
}

fn hasUdp(cfg: *const config.Config) bool {
    for (cfg.listeners) |*l| if (l.proto == .udp) return true;
    return false;
}

/// How many new flows a second `ports` ports carry for good: each serves one
/// flow in Q or in the idle time that ends it, whichever is longer.
pub fn flowsPerSecond(cfg: *const config.Config, ports: u64) u64 {
    return ports * 1000 / @max(afterMs(cfg), longestIdle(cfg));
}

/// What the plan says of the rule.
pub fn report(cfg: *const config.Config) void {
    if (!hasUdp(cfg)) return;
    const range = sys.localPortRange();
    const ports = if (range) |r| r.count() else 0;
    sys.info("udp source ports: udp_reuse_after={d}ms{s}: a port carries another flow only after that long without a datagram on it in either direction; the {d} automatic ports then sustain at most {d} new UDP flows a second, over all listeners and backends, and one beyond that is refused (zl4_udp_flows_refused reason reuse_distance)", .{
        afterMs(cfg), if (cfg.udp_reuse_after_ms == null) " (default, from the longest UDP idle_timeout)" else "",
        ports,        flowsPerSecond(cfg, ports),
    });
    for (cfg.listeners) |*l| {
        const max = l.max_source_ports orelse continue;
        var lb: [64]u8 = undefined;
        sys.info("listen udp {s} max_source_ports={d}, in total over all {d} workers: a flow being opened, an open one, an ended one with operations still out and a port that rests, one an earlier run used too recently included, count one each; for good that is at most {d} new flows a second. At the limit a new flow is refused (zl4_udp_flows_refused reason source_port_limit) and the open ones are served{s}", .{
            l.label(&lb),                                                                                                                         max, cfg.workers, @as(u64, max) * 1000 / @max(afterMs(cfg), l.idle_timeout_ms),
            if (range != null and max >= ports) ". The automatic range has no more than that, so the limit leaves no other listener any" else "",
        });
    }
}

/// One run's rule, the same for all its workers and not written once they
/// exist. The default rests nothing: a run without UDP listeners.
pub const Rule = struct {
    after_ms: u32 = 0,
    /// No new flow before this, on the workers' millisecond clock.
    opens_at_ms: u64 = 0,
    /// Resting sockets one worker may hold and still open flows.
    limit: u32 = std.math.maxInt(u32),
    table: ?*Table = null,
};

/// The run's rule. Called once, on the main thread, before the workers exist.
/// It does not fail: a table that cannot be had or trusted is a wait, said.
pub fn begin(cfg: *const config.Config, nofile: u64) Rule {
    if (!hasUdp(cfg)) return .{};
    var rule = Rule{ .after_ms = afterMs(cfg), .limit = restingLimit(nofile, cfg.workers) };
    var path: [config.max_reuse_dir + 64]u8 = undefined;
    const got = Table.open(cfg.udp_reuse_dir, &path);
    rule.table = got.table;
    const wait: u64 = if (got.table) |t| t.closedFor(rule.after_ms) else rule.after_ms;
    if (wait > 0) rule.opens_at_ms = freshMs() + wait;
    if (got.why) |why| {
        sys.deviation("udp source ports: which ports an earlier run used, and when, is unknown: {s}: {s}. No new UDP flow is opened for {d} ms (udp_reuse_after); each one asked for is refused and counted in zl4_udp_flows_refused reason reuse_distance{s}", .{
            got.path, why, wait, if (got.table == null) ". This run records none either: what it uses is unknown to the next one, which does not wait for that if it has a table" else "",
        });
    } else if (wait > 0) {
        sys.deviation("udp source ports: an earlier run ended while it was still waiting out udp_reuse_after ({s}); no new UDP flow is opened for {d} ms", .{ got.path, wait });
    } else {
        sys.receipt("udp source ports: last uses are kept in {s}; one an earlier run used within the last {d} ms is not used until it has rested", .{ got.path, rule.after_ms });
    }
    return rule;
}

/// Resting sockets may take half of the descriptors, evenly over the workers;
/// the rest are for connections and flows.
fn restingLimit(nofile: u64, workers: u32) u32 {
    return @intCast(std.math.clamp(nofile / 2 / @max(1, workers), 1, std.math.maxInt(u32)));
}

/// How many descriptors resting sockets can add, for sizing the table once.
pub fn restingAtMost(cfg: *const config.Config, nofile: u64) u64 {
    if (!hasUdp(cfg)) return 0;
    const range = sys.localPortRange() orelse return 0;
    return @min(range.count(), nofile / 2);
}

/// How far the clock a worker reads for each batch of completions can be behind
/// the time it was read at: one step of the kernel's coarse clock at its slowest (HZ 100) and
/// the millisecond it is cut to.
const slack_ms = 11;

/// Now, never too early: for the start of a rest.
fn freshMs() u64 {
    return sys.nowNs() / std.time.ns_per_ms + 1;
}

/// A UDP listener's `max_source_ports`: one for all its workers, so that the
/// limit is its total, and never exceeded. Written when a port is taken and
/// when it is given back, never for a datagram of an open flow.
pub const PortLimit = struct {
    /// Null: no limit, and nothing is counted.
    max: ?u32 = null,
    /// On a cache line of its own: every worker writes it.
    used: std.atomic.Value(u32) align(std.atomic.cache_line) = .init(0),

    fn take(self: *PortLimit) bool {
        const max = self.max orelse return true;
        var n = self.used.load(.monotonic);
        while (n < max) n = self.used.cmpxchgWeak(n, n + 1, .monotonic, .monotonic) orelse return true;
        return false;
    }

    fn give(self: *PortLimit) void {
        if (self.max == null) return;
        const was = self.used.fetchSub(1, .monotonic);
        std.debug.assert(was > 0);
    }
};

const Resting = struct {
    due_ms: u64,
    fd: sys.fd_t,
    /// The listener whose flow used or drew it.
    lid: u16,

    fn order(_: void, a: Resting, b: Resting) std.math.Order {
        return std.math.order(a.due_ms, b.due_ms);
    }
};

/// One worker's resting sockets.
pub const Ports = struct {
    rule: *const Rule = &.{},
    /// The run's, by listener; empty when none has a limit.
    limits: []PortLimit = &.{},
    resting: std.PriorityQueue(Resting, void, Resting.order) = .empty,

    /// How many ports one flow may be offered and turn down (`settle`).
    pub const tries = 16;
    /// Each resting socket has a port of its own, twice with
    /// `net.ipv6.bindv6only` 1. Room for all of them is taken once; pages
    /// never touched cost nothing.
    const room = 2 * 65536;

    pub fn init(self: *Ports, rule: *const Rule, limits: []PortLimit) std.mem.Allocator.Error!void {
        self.rule = rule;
        self.limits = limits;
        if (rule.after_ms > 0) try self.resting.ensureTotalCapacityPrecise(std.heap.page_allocator, room);
    }

    /// The run is over. What rests is looked at once more, and the table then
    /// says when its port was last used. A run that ends without this leaves
    /// them marked in use.
    pub fn deinit(self: *Ports) void {
        for (self.resting.items) |r| self.free(r.fd, r.lid, if (heard(r.fd)) freshMs() else r.due_ms - self.rule.after_ms);
        self.resting.deinit(std.heap.page_allocator);
        self.* = .{};
    }

    pub fn count(self: *const Ports) u32 {
        return @intCast(self.resting.items.len);
    }

    /// Whether no port may be used yet: an earlier run's uses are unknown.
    pub fn waits(self: *const Ports, now_ms: u64) bool {
        return now_ms < self.rule.opens_at_ms;
    }

    /// Whether as many rest as may for this worker to take another port.
    pub fn full(self: *const Ports) bool {
        return self.count() >= self.rule.limit;
    }

    /// Take the credit of one more port for listener `lid`, before there is a
    /// socket. False at its limit, and nothing was taken.
    pub fn claim(self: *Ports, lid: u16) bool {
        return self.limits.len == 0 or self.limits[lid].take();
    }

    /// Give back a credit that no port has: `claim`'s, when no socket was had
    /// or it is closed again, or a port's that is closed now.
    pub fn unclaim(self: *Ports, lid: u16) void {
        if (self.limits.len > 0) self.limits[lid].give();
    }

    /// The flow of listener `lid` that used `fd` has ended, and every
    /// operation that named the socket has completed, so it can be closed
    /// here (ADR-0006). `last_ms` is when a datagram was last seen on it.
    /// True when it now rests, false when it has rested and is closed.
    pub fn keep(self: *Ports, fd: sys.fd_t, lid: u16, last_ms: u64, now_ms: u64) bool {
        if (self.rule.after_ms == 0) {
            sys.closeFd(fd);
            self.unclaim(lid);
            return false;
        }
        quiet(fd);
        // What came and was never received is a use too, made just now.
        const last = if (heard(fd)) freshMs() else last_ms + slack_ms;
        const due = last + self.rule.after_ms;
        if (due <= now_ms) {
            self.free(fd, lid, last);
            return false;
        }
        self.push(.{ .due_ms = due, .fd = fd, .lid = lid });
        return true;
    }

    pub const Turn = union(enum) {
        /// None is due.
        idle,
        /// One was due, but a datagram had reached it: it rests again.
        again,
        /// One had rested and is closed: its port is anyone's. The listener
        /// whose flow used or drew it.
        freed: u16,
    };

    /// Close the socket silent the longest, if its port has rested.
    pub fn turn(self: *Ports, now_ms: u64) Turn {
        const r = self.resting.peek() orelse return .idle;
        if (r.due_ms > now_ms) return .idle;
        _ = self.resting.pop();
        if (heard(r.fd)) {
            self.push(.{ .due_ms = freshMs() + self.rule.after_ms, .fd = r.fd, .lid = r.lid });
            return .again;
        }
        self.free(r.fd, r.lid, r.due_ms - self.rule.after_ms);
        return .{ .freed = r.lid };
    }

    /// Give `fd`'s port back, last used at `last_ms`, and with it `lid`'s
    /// credit. The table says so before anyone can have it.
    fn free(self: *Ports, fd: sys.fd_t, lid: u16, last_ms: u64) void {
        if (self.rule.table) |t| if (sourceOf(fd)) |a| t.used(a, last_ms);
        sys.closeFd(fd);
        self.unclaim(lid);
    }

    /// Listener `lid` has as many ports as it may (`settle`).
    pub const AtLimit = error{PortLimit};

    /// `fd` is a new flow's socket, connected to `addr` on the port the kernel
    /// chose. Its port, once one is found that no run used within Q (0
    /// without a table: this run's own are held); the socket is then `fd`.
    /// Each port found too young keeps its socket, resting for what is left,
    /// and the kernel is asked for another. Null, with `fd` -1, when none was
    /// found in `tries`: what was turned down is not offered again, so the
    /// flows after this one get further. An error, with `fd` -1 as well, when
    /// what the next try lacked was something else than a port.
    ///
    /// The credit that listener `lid` has claimed for `fd` goes with it: the
    /// port returned has it, or the one that rests. Another try claims another.
    pub fn settle(self: *Ports, fd: *sys.fd_t, lid: u16, addr: sys.Addr, opts: sys.UpstreamOpts) (sys.FlowSocketError || AtLimit)!?u16 {
        for (0..tries) |n| {
            if (n > 0) {
                if (self.full()) return null;
                if (!self.claim(lid)) return error.PortLimit;
                const next = sys.makeDatagramUpstream(addr.family, opts) catch |e| {
                    self.unclaim(lid);
                    return e;
                };
                sys.connectDatagram(next, addr) catch |e| {
                    sys.closeFd(next);
                    self.unclaim(lid);
                    return switch (e) {
                        error.PortsUnavailable, error.SourceUnavailable => null,
                        error.DescriptorsUnavailable, error.MemoryUnavailable, error.Sys => |other| other,
                    };
                };
                fd.* = next;
            }
            if (self.accept(fd.*, lid)) |port| return port;
            fd.* = -1;
        }
        return null;
    }

    /// Whether the table says already that `port` is too young for a flow to
    /// `backend`. A look before a bind that names the port, to spare it: once
    /// the port is held, `settle` decides.
    pub fn young(self: *const Ports, backend: sys.Addr, port: u16) bool {
        const t = self.rule.table orelse return false;
        var source = backend;
        source.port = port;
        return t.restLeft(source, self.rule.after_ms) > 0;
    }

    /// The port the kernel gave `fd`, if no run used it within Q (0 without a
    /// table). Else null, and the socket is no longer the caller's: it rests
    /// for what is left. Either way the port is marked in use from here on, for
    /// a run that is killed: a socket can be reached before its flow is open.
    fn accept(self: *Ports, fd: sys.fd_t, lid: u16) ?u16 {
        const t = self.rule.table orelse return 0;
        const source = sourceOf(fd) orelse {
            sys.closeFd(fd);
            self.unclaim(lid);
            return null;
        };
        const left = t.restLeft(source, self.rule.after_ms);
        t.inUse(source);
        if (left == 0) return source.port;
        self.rest(fd, lid, left);
        return null;
    }

    /// `fd`, whose port `settle` returned, carries no flow after
    /// all: nothing was sent on it. If nothing reached it either, its port is
    /// as rested as it was, and closed. Else it rests, like an ended flow's.
    pub fn unused(self: *Ports, fd: sys.fd_t, lid: u16) void {
        if (self.rule.after_ms > 0 and reached(fd)) return self.rest(fd, lid, self.rule.after_ms);
        if (self.rule.table) |t| if (sourceOf(fd)) |a| t.rested(a, self.rule.after_ms);
        sys.closeFd(fd);
        self.unclaim(lid);
    }

    /// No flow of this run's used `fd`; it rests for `ms`, and hears.
    fn rest(self: *Ports, fd: sys.fd_t, lid: u16, ms: u64) void {
        quiet(fd);
        self.push(.{ .due_ms = freshMs() + ms, .fd = fd, .lid = lid });
    }

    fn push(self: *Ports, r: Resting) void {
        // `room` cannot run out; were it to, the socket stays open, its port
        // unusable, and nobody is served early.
        if (self.resting.items.len < self.resting.cap) self.resting.push(std.heap.page_allocator, r) catch unreachable;
    }
};

/// From now on `fd` keeps a datagram or two, and the kernel drops the rest.
fn quiet(fd: sys.fd_t) void {
    const least: i32 = 1; // raised by the kernel to its own minimum
    _ = linux.setsockopt(fd, sys.SOL_SOCKET, linux.SO.RCVBUF, @ptrCast(&least), @sizeOf(i32));
}

/// Whether a datagram waits on `fd`; whatever does is dropped unread. The
/// smallest buffer still takes one of any size, so one that came is here. Only
/// EAGAIN says that none does: a look that keeps failing is no silence.
fn heard(fd: sys.fd_t) bool {
    var none: [1]u8 = undefined;
    var any = false;
    var failed: linux.E = .SUCCESS;
    for (0..4096) |_| {
        const rc = linux.recvfrom(fd, &none, 0, linux.MSG.DONTWAIT | linux.MSG.TRUNC, null, null);
        switch (linux.errno(rc)) {
            .SUCCESS => any = true,
            .AGAIN => return any,
            // A pending error (ICMP) is reported once and cleared.
            else => |e| if (e == failed) return true else {
                failed = e;
            },
        }
    }
    return true;
}

/// Whether a datagram has reached `fd`, which nobody has read: one waits, or
/// the kernel counts one it dropped there for want of room.
/// A count that cannot be read is no silence.
fn reached(fd: sys.fd_t) bool {
    var info: [9]u32 = undefined; // SK_MEMINFO_VARS; the last is SK_MEMINFO_DROPS
    var len: linux.socklen_t = @sizeOf(@TypeOf(info));
    const rc = linux.getsockopt(fd, sys.SOL_SOCKET, linux.SO.MEMINFO, @ptrCast(&info), &len);
    return heard(fd) or linux.errno(rc) != .SUCCESS or len < @sizeOf(@TypeOf(info)) or info[8] != 0;
}

/// The source address and port of a flow's socket.
fn sourceOf(fd: sys.fd_t) ?sys.Addr {
    return sys.localAddr(fd) catch null;
}

// ---------------------------------------------------------------------------
// what outlives the run
// ---------------------------------------------------------------------------

const SO_NETNS_COOKIE = 71; // Linux 5.14, asm-generic/socket.h
const TMPFS_MAGIC = 0x01021994; // linux/magic.h

/// When each UDP source port of this network namespace was last used by a
/// run of this user, in shared memory. One port number is two ports, IPv4's
/// and IPv6's: with `net.ipv6.bindv6only` 1 the kernel has two sockets on it at
/// a time, and no datagram for one reaches the other.
pub const Table = extern struct {
    magic: u64,
    /// The namespace, by the number the kernel gives no other until it
    /// reboots, and the boot. A file of another is started afresh.
    netns: u64,
    boot: [40]u8,
    /// Uses before this are unknown (`bootNs`).
    unknown_until: u64,
    _: [4096 - 64]u8,
    ports: [2][65536]Stamp,

    /// 0: never used. `in_use`: by a flow, or resting after one, of a run that
    /// lives or did. Otherwise the last use (`bootNs`), rested since or not:
    /// the next run's distance may be longer than this one's.
    const Stamp = std.atomic.Value(u64);
    const in_use = std.math.maxInt(u64);
    /// Its last bytes are the version of this layout, as is the file's name.
    const the_magic: u64 = 0x7a6c_3470_6f72_7432; // "zl4port2"

    /// Nanoseconds since boot, time suspended included.
    fn bootNs() u64 {
        var ts: linux.timespec = undefined;
        _ = linux.clock_gettime(.BOOTTIME, &ts);
        return @as(u64, @intCast(ts.sec)) * std.time.ns_per_s + @as(u64, @intCast(ts.nsec));
    }

    /// The entry of the port of `source`: IPv4's where that is what its
    /// datagrams are, from an IPv6 socket to a mapped address as well.
    fn at(t: *Table, source: sys.Addr) *Stamp {
        const as_v4 = source.isV4() or source.mappedV4() != null;
        return &t.ports[@intFromBool(!as_v4)][source.port];
    }

    fn inUse(t: *Table, source: sys.Addr) void {
        t.at(source).store(in_use, .release);
    }

    /// The port was last used at `last_ms` on the workers' millisecond clock.
    fn used(t: *Table, source: sys.Addr, last_ms: u64) void {
        // The clocks in this order: a thread held up between them writes a
        // later use, not an earlier one.
        const ago = sys.nowNs() -| last_ms * std.time.ns_per_ms;
        t.at(source).store(bootNs() -| ago, .release);
    }

    /// The port had rested when it was taken, and nothing was seen on it
    /// since: its last use is `after_ms` ago at least. 0, never used, where
    /// that is before the boot.
    fn rested(t: *Table, source: sys.Addr, after_ms: u32) void {
        t.at(source).store(bootNs() -| @as(u64, after_ms) * std.time.ns_per_ms, .release);
    }

    /// How long the port, which the kernel has just given to this run, must
    /// still rest. One marked in use has lost its user: found now, it rests
    /// from now.
    fn restLeft(t: *Table, source: sys.Addr, after_ms: u32) u64 {
        const was = t.at(source).load(.acquire);
        if (was == 0) return 0;
        if (was == in_use) return after_ms;
        return left(was, after_ms);
    }

    /// Milliseconds until `after_ms` have passed since `since`; all of them
    /// while `since` is still to come.
    fn left(since: u64, after_ms: u32) u64 {
        const ns = since +| @as(u64, after_ms) * std.time.ns_per_ms -| bootNs();
        return @min(@divCeil(ns, std.time.ns_per_ms), after_ms);
    }

    /// How long no flow may be opened, because an earlier run's uses are
    /// unknown: what is left since the start that found that out.
    fn closedFor(t: *const Table, after_ms: u32) u64 {
        if (t.unknown_until == 0) return 0;
        return left(t.unknown_until, after_ms);
    }

    const Opened = struct {
        path: []const u8,
        table: ?*Table = null,
        /// Why what earlier runs did is not known.
        why: ?[]const u8 = null,
    };

    fn no(path: []const u8, why: []const u8) Opened {
        return .{ .path = path, .why = why };
    }

    /// The table of this user and network namespace in `dir`, made if there
    /// is none: then no earlier run left one.
    fn open(dir: []const u8, path: []u8) Opened {
        var st: linux.Statx = undefined;
        const nsrc = linux.errno(linux.statx(linux.AT.FDCWD, "/proc/self/ns/net", 0, .{ .INO = true }, &st));
        const name = std.mem.printSentinel(path, "{s}/zl4-udp-ports-2-{d}-{d}", .{ dir, linux.geteuid(), if (nsrc == .SUCCESS) st.ino else 0 }, 0) catch
            return no(dir, "the path is too long");
        if (nsrc != .SUCCESS) return no(name, "the network namespace could not be identified");
        const cookie = netnsCookie() orelse return no(name, "the network namespace could not be identified");
        var boot: [40]u8 = @splat(0);
        if (!bootId(&boot)) return no(name, "the boot could not be identified");

        // Made by this run, or there already: only the first can be new.
        var how: linux.O = .{ .ACCMODE = .RDWR, .CREAT = true, .EXCL = true, .CLOEXEC = true, .NOFOLLOW = true, .NONBLOCK = true };
        var rc = linux.openat(linux.AT.FDCWD, name.ptr, how, 0o600);
        const made = linux.errno(rc) == .SUCCESS;
        if (linux.errno(rc) == .EXIST) {
            how.CREAT = false;
            how.EXCL = false;
            rc = linux.openat(linux.AT.FDCWD, name.ptr, how, 0);
        }
        if (linux.errno(rc) != .SUCCESS) return no(name, sys.errnoName(linux.errno(rc)));
        const fd: sys.fd_t = @intCast(rc);
        defer sys.closeFd(fd); // the mapping needs none
        if (linux.errno(linux.statx(fd, "", linux.AT.EMPTY_PATH, .{ .TYPE = true, .MODE = true, .UID = true, .NLINK = true, .SIZE = true }, &st)) != .SUCCESS)
            return no(name, "the file could not be examined");
        if (st.mode & linux.S.IFMT != linux.S.IFREG or st.uid != linux.geteuid() or st.mode & 0o7777 != 0o600 or st.nlink != 1)
            return no(name, "not a regular file of this user alone (mode 0600, one name); remove it");
        // On a disk a worker's store could wait for a write.
        var fs: [16]u64 = undefined;
        if (linux.errno(linux.syscall2(.fstatfs, @as(u32, @bitCast(fd)), @intFromPtr(&fs))) != .SUCCESS or fs[0] != TMPFS_MAGIC)
            return no(name, "not on tmpfs; set udp_reuse_dir to a directory that is");
        return adopt(fd, name, cookie, boot, made);
    }

    /// Map the file, which this run has just `made` or found, and make it this
    /// namespace's, one run at a time.
    fn adopt(fd: sys.fd_t, path: []const u8, cookie: u64, boot: [40]u8, made: bool) Opened {
        const LOCK_EX_NB = 2 | 4;
        const LOCK_UN = 8;
        // Not left to the close: the mapping keeps the open file, and with it
        // the lock, for as long as this run lives.
        defer _ = linux.flock(fd, LOCK_UN);
        var st: linux.Statx = undefined;
        var waited: u32 = 0;
        while (true) : (waited += 10) {
            if (linux.errno(linux.flock(fd, LOCK_EX_NB)) == .SUCCESS) {
                if (linux.errno(linux.statx(fd, "", linux.AT.EMPTY_PATH, .{ .SIZE = true }, &st)) != .SUCCESS)
                    return no(path, "the file could not be examined");
                // The run that made an empty one may be about to fill it.
                if (made or st.size != 0 or waited >= 100) break;
                _ = linux.flock(fd, LOCK_UN);
            } else if (waited >= 1000) return no(path, "another program holds its lock");
            sys.sleepMs(10);
        }
        // An empty file that this run did not make was left by one that then
        // ran without a table: no less unknown than a half-written one.
        const fresh = made and st.size == 0;
        if (st.size != 0 and st.size != @sizeOf(Table)) return no(path, "not of the size this version writes; remove it");
        // Every page of it now, whoever made it: a store that tmpfs has no
        // page for kills the process.
        const e = linux.errno(linux.fallocate(fd, 0, 0, @sizeOf(Table)));
        if (e != .SUCCESS) return no(path, sys.errnoName(e));
        const mem = posix.mmap(null, @sizeOf(Table), .{ .READ = true, .WRITE = true }, .{ .TYPE = .SHARED }, fd, 0) catch
            return no(path, "it could not be mapped");
        const t: *Table = @ptrCast(mem.ptr);
        if (!fresh and t.magic != the_magic and t.magic != 0) {
            posix.munmap(mem);
            return no(path, "not written by this version; remove it");
        }
        if (!fresh and t.magic == the_magic and t.netns == cookie and std.mem.eql(u8, &t.boot, &boot)) return .{ .path = path, .table = t };
        // Another namespace had the name, and is gone. Or the file was left
        // half written, or empty: ports may have been used that it does not
        // name.
        const broken = !fresh and t.magic == 0;
        t.magic = 0;
        for (&t.ports) |*f| for (f) |*p| p.store(0, .monotonic);
        t.netns = cookie;
        t.boot = boot;
        t.unknown_until = if (broken) bootNs() else 0;
        // Last: a run killed anywhere above leaves a file that is unknown.
        @atomicStore(u64, &t.magic, the_magic, .release);
        return .{ .path = path, .table = t, .why = if (broken) "it was left empty or half written" else null };
    }

    fn netnsCookie() ?u64 {
        const fd = sys.socket(sys.Addr.AF_INET, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC, 0) catch return null;
        defer sys.closeFd(fd);
        var cookie: u64 = 0;
        var len: linux.socklen_t = @sizeOf(u64);
        const rc = linux.getsockopt(fd, sys.SOL_SOCKET, SO_NETNS_COOKIE, @ptrCast(&cookie), &len);
        return if (linux.errno(rc) == .SUCCESS and len == @sizeOf(u64)) cookie else null;
    }

    fn bootId(out: *[40]u8) bool {
        const rc = linux.openat(linux.AT.FDCWD, "/proc/sys/kernel/random/boot_id", .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
        if (linux.errno(rc) != .SUCCESS) return false;
        const fd: sys.fd_t = @intCast(rc);
        defer sys.closeFd(fd);
        const got = linux.read(fd, out, out.len);
        return linux.errno(got) == .SUCCESS and got >= 36;
    }
};

// ---------------------------------------------------------------------------
// tests
// ---------------------------------------------------------------------------

const testing = std.testing;

fn portOf(fd: sys.fd_t) ?u16 {
    return (sourceOf(fd) orelse return null).port;
}

/// An IPv4 source port.
fn four(port: u16) sys.Addr {
    return .{ .family = sys.Addr.AF_INET, .port = port };
}

/// A backend on loopback and flow sockets connected to it.
const Lab = struct {
    backend: sys.fd_t,
    addr: sys.Addr,

    fn init() !Lab {
        const fd = try sys.makeListener(try sys.Addr.parse("127.0.0.1:0"), .{ .stream = false, .reuseport = false });
        return .{ .backend = fd, .addr = try sys.localAddr(fd) };
    }

    fn flow(lab: *const Lab) !sys.fd_t {
        const fd = try sys.makeDatagramUpstream(sys.Addr.AF_INET, .{});
        try sys.connectDatagram(fd, lab.addr);
        return fd;
    }

    /// The backend sends `payload` to `port`, whoever has it.
    fn late(lab: *const Lab, port: u16, payload: []const u8) !void {
        var to: posix.sockaddr.storage = undefined;
        var a = try sys.Addr.parse("127.0.0.1:1");
        a.port = port;
        const len = a.toSockaddr(&to);
        try testing.expectEqual(payload.len, linux.sendto(lab.backend, payload.ptr, payload.len, 0, @ptrCast(&to), len));
    }

    /// Whether another socket can have `port`.
    fn free(port: u16) !bool {
        const fd = try sys.makeDatagramUpstream(sys.Addr.AF_INET, .{});
        defer sys.closeFd(fd);
        var ss: posix.sockaddr.storage = undefined;
        const len = (sys.Addr{ .family = sys.Addr.AF_INET, .port = port }).toSockaddr(&ss);
        return switch (linux.errno(linux.bind(fd, @ptrCast(&ss), len))) {
            .SUCCESS => true,
            .ADDRINUSE => false,
            else => error.Unexpected,
        };
    }
};

test "an ended flow's port is nobody's until it has been silent for the distance, and a late datagram of any size starts that again" {
    if (@import("builtin").target.os.tag != .linux) return error.SkipZigTest;
    const lab = try Lab.init();
    defer sys.closeFd(lab.backend);
    const rule = Rule{ .after_ms = 60_000 };
    const big: [60_000]u8 = @splat('x');
    for ([_]?[]const u8{ null, "", "late", &big }) |stray| {
        var ports = Ports{};
        try ports.init(&rule, &.{});
        defer ports.deinit();
        const now = sys.nowMs();
        const fd = try lab.flow();
        const port = portOf(fd).?;
        try testing.expect(ports.keep(fd, 3, now, now));
        try testing.expectEqual(@as(u32, 1), ports.count());
        try testing.expect(!try Lab.free(port));
        try testing.expectEqual(Ports.Turn.idle, ports.turn(now + 60_000));
        if (stray) |payload| {
            // Forty of them: the first is kept, whatever its size.
            for (0..40) |_| try lab.late(port, payload);
            try testing.expectEqual(Ports.Turn.again, ports.turn(now + 60_000 + slack_ms));
            // From now on, by the real clock.
            try testing.expectEqual(Ports.Turn.idle, ports.turn(now + 60_000));
            try testing.expect(!try Lab.free(port));
        }
        try testing.expectEqual(@as(u16, 3), ports.turn(now + 90_000).freed);
        try testing.expect(try Lab.free(port));
        try testing.expectEqual(@as(u32, 0), ports.count());
    }
}

test "a flow that was silent for the distance when it ended leaves its port at once, unless something waits on its socket" {
    if (@import("builtin").target.os.tag != .linux) return error.SkipZigTest;
    const lab = try Lab.init();
    defer sys.closeFd(lab.backend);
    const rule = Rule{ .after_ms = 1_000 };
    var ports = Ports{};
    try ports.init(&rule, &.{});
    defer ports.deinit();
    const now = sys.nowMs();
    const idle = try lab.flow();
    const port = portOf(idle).?;
    try testing.expect(!ports.keep(idle, 0, now - 1_000 - slack_ms, now));
    try testing.expect(try Lab.free(port));
    const unheard = try lab.flow();
    try lab.late(portOf(unheard).?, "x");
    try testing.expect(ports.keep(unheard, 0, now - 5_000, now));
}

test "a socket that cannot be looked at is not silent" {
    if (@import("builtin").target.os.tag != .linux) return error.SkipZigTest;
    const rule = Rule{ .after_ms = 1_000 };
    var ports = Ports{};
    try ports.init(&rule, &.{});
    defer ports.deinit();
    // Every recvfrom on it fails, and not for want of a datagram.
    const now = sys.nowMs();
    try testing.expect(ports.keep(try sys.eventFd(), 0, now - 5_000, now));
    try testing.expectEqual(Ports.Turn.again, ports.turn(now + 2_000));
    // An error that is reported once is none: nobody listens there now.
    const lab = try Lab.init();
    const fd = try lab.flow();
    sys.closeFd(lab.backend);
    try testing.expectEqual(@as(usize, 1), linux.write(fd, "x", 1));
    try testing.expect(!ports.keep(fd, 0, now - 5_000, now));
}

test "the port silent the longest is freed first, and a full worker opens no flow until one is" {
    if (@import("builtin").target.os.tag != .linux) return error.SkipZigTest;
    const lab = try Lab.init();
    defer sys.closeFd(lab.backend);
    const rule = Rule{ .after_ms = 10_000, .limit = 3 };
    var ports = Ports{};
    try ports.init(&rule, &.{});
    defer ports.deinit();
    const now = sys.nowMs();
    for ([_]u16{ 0, 1, 2 }, [_]u64{ 1_000, 9_000, 4_000 }) |lid, silent| {
        try testing.expect(!ports.full());
        try testing.expect(ports.keep(try lab.flow(), lid, now - silent, now));
    }
    try testing.expect(ports.full());
    try testing.expectEqual(@as(u16, 1), ports.turn(now + 1_100).freed);
    try testing.expect(!ports.full());
    try testing.expectEqual(Ports.Turn.idle, ports.turn(now + 1_100));
    try testing.expectEqual(@as(u16, 2), ports.turn(now + 20_000).freed);
    try testing.expectEqual(@as(u16, 0), ports.turn(now + 20_000).freed);
}

/// A table as a start finds it: `adopt` on a file with no name.
fn unnamed() !sys.fd_t {
    const rc = linux.memfd_create("zl4-test", 1);
    if (linux.errno(rc) != .SUCCESS) return error.Unexpected;
    return @intCast(rc);
}

const boot_a: [40]u8 = @splat('a');

test "a run turns down the ports an earlier one used too recently or never gave back, and takes the others at once" {
    if (@import("builtin").target.os.tag != .linux) return error.SkipZigTest;
    const lab = try Lab.init();
    defer sys.closeFd(lab.backend);
    const file = try unnamed();
    defer sys.closeFd(file);
    const first = Table.adopt(file, "t", 7, boot_a, true);
    try testing.expectEqual(@as(?[]const u8, null), first.why);
    const t = first.table.?;
    const rule = Rule{ .after_ms = 60_000, .table = t };

    // One run ends a flow and dies with another open: no socket is left.
    const ended = try lab.flow();
    const killed = try lab.flow();
    const young = portOf(ended).?;
    const lost = portOf(killed).?;
    {
        var run = Ports{};
        try run.init(&rule, &.{});
        defer run.deinit();
        for ([_]sys.fd_t{ ended, killed }) |fd| try testing.expect(run.accept(fd, 0) != null);
        const now = sys.nowMs();
        try testing.expect(run.keep(ended, 0, now, now));
        sys.closeFd(killed);
    }
    try testing.expect(try Lab.free(young) and try Lab.free(lost));

    // The next finds the file as it is.
    const again = Table.adopt(file, "t", 7, boot_a, false);
    try testing.expectEqual(@as(?[]const u8, null), again.why);
    try testing.expectEqual(@as(u64, 0), again.table.?.closedFor(60_000));
    const next_rule = Rule{ .after_ms = 60_000, .table = again.table };
    var next = Ports{};
    try next.init(&next_rule, &.{});
    defer next.deinit();
    for ([_]u16{ young, lost }, 1..) |port, n| {
        var fd = try sys.makeDatagramUpstream(sys.Addr.AF_INET, .{});
        try sys.bind(fd, .{ .family = sys.Addr.AF_INET, .port = port }); // as if the kernel chose it
        try sys.connectDatagram(fd, lab.addr);
        const got = (try next.settle(&fd, 0, lab.addr, .{})).?;
        try testing.expect(got != young and got != lost);
        try testing.expectEqual(got, portOf(fd).?);
        try testing.expectEqual(@as(u32, @intCast(n)), next.count());
        try testing.expect(!try Lab.free(port));
        sys.closeFd(fd);
    }
    // Rested, both are free, and the table still says when they were used.
    try testing.expectEqual(Ports.Turn.idle, next.turn(sys.nowMs() + 58_000));
    for ([_]u16{ young, lost }) |_| try testing.expectEqual(@as(u16, 0), next.turn(sys.nowMs() + 61_000).freed);
    for ([_]u16{ young, lost }) |port| try testing.expect(t.restLeft(four(port), 60_000) > 50_000);
    t.used(four(young), sys.nowMs() - 1_000);
    try testing.expectEqual(@as(u64, 0), t.restLeft(four(young), 500));

    // Every port too young: a flow is turned away after a bounded search,
    // with no socket, and what it was offered rests.
    for (&t.ports[0]) |*p| p.store(Table.bootNs(), .monotonic);
    var fd = try lab.flow();
    try testing.expectEqual(@as(?u16, null), try next.settle(&fd, 0, lab.addr, .{}));
    try testing.expectEqual(@as(sys.fd_t, -1), fd);
    try testing.expectEqual(@as(u32, Ports.tries), next.count());
}

// A run killed right after the kernel gave it a port has no flow on it yet,
// and a datagram can have reached it all the same.
test "a port is marked in use as soon as it is taken, and is as rested as before if no flow opens and nothing reached it" {
    if (@import("builtin").target.os.tag != .linux) return error.SkipZigTest;
    const lab = try Lab.init();
    defer sys.closeFd(lab.backend);
    const file = try unnamed();
    defer sys.closeFd(file);
    const t = Table.adopt(file, "t", 7, boot_a, true).table.?;
    const rule = Rule{ .after_ms = 1_000, .table = t };
    var run = Ports{};
    try run.init(&rule, &.{});
    defer run.deinit();
    const Case = enum { never, long_ago, late };
    for (std.enums.values(Case)) |case| {
        const fd = try lab.flow();
        const port = portOf(fd).?;
        if (case == .long_ago) t.used(four(port), sys.nowMs() - 2_000);
        try testing.expectEqual(@as(?u16, port), run.accept(fd, 0));
        try testing.expectEqual(@as(u64, Table.in_use), t.at(four(port)).load(.monotonic));
        if (case == .late) try lab.late(port, "late");
        run.unused(fd, 0);
        const rests = case == .late;
        try testing.expectEqual(@as(u64, if (rests) 1_000 else 0), t.restLeft(four(port), 1_000));
        try testing.expectEqual(!rests, try Lab.free(port));
        try testing.expectEqual(@as(u32, @intFromBool(rests)), run.count());
        // Not forgotten, for a run with a longer distance.
        if (case == .long_ago) try testing.expect(t.restLeft(four(port), 60_000) > 55_000);
    }
}

test "a port rests as long for the next run, whether this one ends in order or not, and a late datagram counts for both" {
    if (@import("builtin").target.os.tag != .linux) return error.SkipZigTest;
    const lab = try Lab.init();
    defer sys.closeFd(lab.backend);
    const file = try unnamed();
    defer sys.closeFd(file);
    const t = Table.adopt(file, "t", 7, boot_a, true).table.?;
    const rule = Rule{ .after_ms = 10_000, .table = t };
    // Both ports were last used 9 s ago; since then something reached one.
    var run = Ports{};
    try run.init(&rule, &.{});
    var ports: [2]u16 = undefined;
    for (&ports) |*port| {
        const fd = try lab.flow();
        port.* = portOf(fd).?;
        try testing.expectEqual(@as(?u16, port.*), run.accept(fd, 0));
        const now = sys.nowMs();
        try testing.expect(run.keep(fd, 0, now - 9_000, now));
    }
    try lab.late(ports[1], "late");
    // Killed now, the run could not have said so: both rest from discovery.
    for (ports) |port| try testing.expectEqual(@as(u64, 10_000), t.restLeft(four(port), 10_000));
    // Ended in order, it looks again.
    run.deinit();
    const quiet_left = t.restLeft(four(ports[0]), 10_000);
    try testing.expect(quiet_left > 0 and quiet_left <= 1_000 + slack_ms);
    try testing.expect(t.restLeft(four(ports[1]), 10_000) > 9_000);
}

test "a port that has rested is this run's to use at once, and still young to a run with a longer distance" {
    if (@import("builtin").target.os.tag != .linux) return error.SkipZigTest;
    const lab = try Lab.init();
    defer sys.closeFd(lab.backend);
    const file = try unnamed();
    defer sys.closeFd(file);
    const t = Table.adopt(file, "t", 7, boot_a, true).table.?;
    const rule = Rule{ .after_ms = 1, .table = t };
    var run = Ports{};
    try run.init(&rule, &.{});
    defer run.deinit();
    // By the real clocks, and right when it is due, whatever they round to.
    for (0..50) |_| {
        const fd = try lab.flow();
        const port = portOf(fd).?;
        try testing.expectEqual(@as(?u16, port), run.accept(fd, 0));
        const now = sys.nowMs();
        if (run.keep(fd, 0, now, now)) while (run.turn(sys.nowMs()) == .idle) {};
        try testing.expectEqual(@as(u64, 0), t.restLeft(four(port), rule.after_ms));
        try testing.expect(t.restLeft(four(port), 60_000) > 59_000);
    }
}

// `max_source_ports` (#167). Two workers' `Ports` share the one limit.
test "a listener's limit counts its ports over all workers from the claim to the close, and gives each back once" {
    if (@import("builtin").target.os.tag != .linux) return error.SkipZigTest;
    const lab = try Lab.init();
    defer sys.closeFd(lab.backend);
    const rule = Rule{ .after_ms = 60_000 };
    var limits = [_]PortLimit{ .{ .max = 3 }, .{} };
    const used = &limits[0].used;
    var a = Ports{};
    try a.init(&rule, &limits);
    var b = Ports{};
    try b.init(&rule, &limits);
    const now = sys.nowMs();
    // One open on worker a, one on b, one that b is about to open.
    var fds: [2]sys.fd_t = undefined;
    for ([_]*Ports{ &a, &b }, &fds) |ports, *fd| {
        try testing.expect(ports.claim(0));
        fd.* = try lab.flow();
        try testing.expectEqual(@as(?u16, 0), try ports.settle(fd, 0, lab.addr, .{}));
    }
    try testing.expect(b.claim(0));
    try testing.expectEqual(@as(u32, 3), used.load(.monotonic));
    for ([_]*Ports{ &a, &b }) |ports| try testing.expect(!ports.claim(0));
    try testing.expectEqual(@as(u32, 3), used.load(.monotonic));
    // A listener without a limit neither waits nor counts.
    for (0..10) |_| try testing.expect(a.claim(1));
    a.unclaim(1);
    try testing.expectEqual(@as(u32, 0), limits[1].used.load(.monotonic));
    // The third gets no socket after all: once back, once to be had.
    b.unclaim(0);
    try testing.expect(a.claim(0) and !b.claim(0));
    a.unclaim(0);
    // Ended, both ports rest, and are still the listener's.
    try testing.expect(a.keep(fds[0], 0, now, now) and b.keep(fds[1], 0, now, now));
    try testing.expectEqual(@as(u32, 2), used.load(.monotonic));
    // One that something reached goes on resting on the credit it has.
    try lab.late(portOf(fds[0]).?, "late");
    try testing.expectEqual(Ports.Turn.again, a.turn(now + 60_100));
    try testing.expectEqual(@as(u32, 2), used.load(.monotonic));
    try testing.expectEqual(@as(u16, 0), b.turn(now + 60_100).freed);
    try testing.expectEqual(@as(u32, 1), used.load(.monotonic));
    try testing.expectEqual(Ports.Turn.idle, b.turn(now + 200_000));
    // A flow that was silent for the distance leaves port and credit at once.
    try testing.expect(b.claim(0));
    try testing.expect(!b.keep(try lab.flow(), 0, now - 60_100, now));
    try testing.expectEqual(@as(u32, 1), used.load(.monotonic));
    // So does a socket no flow opens on, unless something reached it.
    for ([_]bool{ false, true }) |late| {
        try testing.expect(b.claim(0));
        const fd = try lab.flow();
        if (late) try lab.late(portOf(fd).?, "late");
        b.unused(fd, 0);
        try testing.expectEqual(@as(u32, if (late) 2 else 1), used.load(.monotonic));
    }
    // The run ends: what rests is closed, and nothing is owed.
    a.deinit();
    b.deinit();
    try testing.expectEqual(@as(u32, 0), used.load(.monotonic));
    // A run whose ports do not rest gives each back as its flow ends.
    var c = Ports{};
    try c.init(&.{}, &limits);
    try testing.expect(c.claim(0));
    try testing.expect(!c.keep(try lab.flow(), 0, now, now));
    try testing.expectEqual(@as(u32, 0), used.load(.monotonic));
}

test "a port too young for a flow rests at the cost of the listener that drew it, and at the limit no other is drawn" {
    if (@import("builtin").target.os.tag != .linux) return error.SkipZigTest;
    const lab = try Lab.init();
    defer sys.closeFd(lab.backend);
    const file = try unnamed();
    defer sys.closeFd(file);
    const t = Table.adopt(file, "t", 7, boot_a, true).table.?;
    // Every port used by a run that is gone.
    for (&t.ports[0]) |*p| p.store(Table.bootNs(), .monotonic);
    const rule = Rule{ .after_ms = 60_000, .table = t };
    var limits = [_]PortLimit{ .{ .max = 3 }, .{ .max = 1 } };
    var ports = Ports{};
    try ports.init(&rule, &limits);
    defer ports.deinit();
    try testing.expect(ports.claim(0));
    var fd = try lab.flow();
    try testing.expectError(error.PortLimit, ports.settle(&fd, 0, lab.addr, .{}));
    try testing.expectEqual(@as(sys.fd_t, -1), fd);
    try testing.expectEqual(@as(u32, 3), ports.count());
    try testing.expectEqual(@as(u32, 3), limits[0].used.load(.monotonic));
    try testing.expect(!ports.claim(0));
    // Held, they are nobody's, and heard; another listener is not charged.
    for (ports.resting.items) |r| {
        try testing.expectEqual(@as(u16, 0), r.lid);
        try testing.expect(!try Lab.free(portOf(r.fd).?));
    }
    try testing.expectEqual(@as(u32, 0), limits[1].used.load(.monotonic));
    try lab.late(portOf(ports.resting.peek().?.fd).?, "late");
    try testing.expectEqual(Ports.Turn.again, ports.turn(sys.nowMs() + 60_100));
    try testing.expectEqual(@as(u32, 3), limits[0].used.load(.monotonic));
    for (0..2) |_| try testing.expectEqual(@as(u16, 0), ports.turn(sys.nowMs() + 60_100).freed);
    try testing.expectEqual(@as(u32, 1), limits[0].used.load(.monotonic));
    // Its search ends for want of a try: each of them rests on its credit.
    limits[0].max = 100;
    try testing.expect(ports.claim(0));
    fd = try lab.flow();
    try testing.expectEqual(@as(?u16, null), try ports.settle(&fd, 0, lab.addr, .{}));
    try testing.expectEqual(ports.count(), limits[0].used.load(.monotonic));
    try testing.expectEqual(@as(u32, 1 + Ports.tries), ports.count());
}

test "workers that claim at the same time never come above the limit" {
    var limits = [_]PortLimit{.{ .max = 3 }};
    const Claims = struct {
        had: std.atomic.Value(u32) = .init(0),
        over: std.atomic.Value(u32) = .init(0),
        got: std.atomic.Value(u32) = .init(0),

        fn worker(self: *@This(), shared: []PortLimit) void {
            var ports = Ports{ .limits = shared };
            for (0..20_000) |_| {
                if (!ports.claim(0)) continue;
                _ = self.got.fetchAdd(1, .monotonic);
                if (self.had.fetchAdd(1, .seq_cst) >= 3) _ = self.over.fetchAdd(1, .monotonic);
                _ = self.had.fetchSub(1, .seq_cst);
                ports.unclaim(0);
            }
        }
    };
    var claims = Claims{};
    var threads: [4]std.Thread = undefined;
    for (&threads) |*th| th.* = try std.Thread.spawn(.{}, Claims.worker, .{ &claims, &limits });
    for (threads) |th| th.join();
    try testing.expectEqual(@as(u32, 0), claims.over.load(.monotonic));
    try testing.expect(claims.got.load(.monotonic) > 0);
    try testing.expectEqual(@as(u32, 0), limits[0].used.load(.monotonic));
}

test "one port number used over IPv4 and over IPv6 is two ports: neither's rest says anything of the other's" {
    if (@import("builtin").target.os.tag != .linux) return error.SkipZigTest;
    const lab = try Lab.init();
    defer sys.closeFd(lab.backend);
    const six = try sys.socket(sys.Addr.AF_INET6, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC, 0);
    defer sys.closeFd(six);
    sys.bind(six, try sys.Addr.parse("[::1]:0")) catch return error.SkipZigTest; // no IPv6 here
    const file = try unnamed();
    defer sys.closeFd(file);
    const rule = Rule{ .after_ms = 4_000, .table = Table.adopt(file, "t", 7, boot_a, true).table.? };
    var ports = Ports{};
    try ports.init(&rule, &.{});
    defer ports.deinit();
    // A flow over IPv4 is open on the port.
    const open = try lab.flow();
    defer sys.closeFd(open);
    const port = portOf(open).?;
    try testing.expectEqual(@as(?u16, port), ports.accept(open, 0));
    // With net.ipv6.bindv6only 1 the kernel gives an IPv6 flow the same one.
    const fd = try sys.makeDatagramUpstream(sys.Addr.AF_INET6, .{});
    try sys.setOpt(fd, linux.IPPROTO.IPV6, linux.IPV6.V6ONLY, 1);
    try sys.bind(fd, .{ .family = sys.Addr.AF_INET6, .port = port });
    const backend = try sys.localAddr(six);
    try sys.connectDatagram(fd, backend);
    try testing.expectEqual(@as(?u16, port), ports.accept(fd, 0));
    // It ends, long silent; the other is still in use.
    const now = sys.nowMs();
    try testing.expect(!ports.keep(fd, 0, now - 5_000, now));
    try testing.expectEqual(@as(u64, 4_000), rule.table.?.restLeft(four(port), 4_000));
    // An IPv6 socket to an IPv4-mapped backend sends and receives IPv4.
    var mapped = try sys.Addr.parse("[::ffff:127.0.0.1]:0");
    mapped.port = lab.addr.port;
    const sent = try sys.makeDatagramUpstream(sys.Addr.AF_INET6, .{});
    try sys.connectDatagram(sent, mapped);
    const its = portOf(sent).?;
    try testing.expectEqual(@as(?u16, its), ports.accept(sent, 0));
    try testing.expectEqual(@as(u64, 4_000), rule.table.?.restLeft(four(its), 4_000));
    try testing.expect(!ports.keep(sent, 0, now - 5_000, now));
    try testing.expectEqual(@as(u64, 0), rule.table.?.restLeft(four(its), 4_000));
}

test "a table is trusted only as this version wrote it for this namespace; otherwise it is started afresh, or the run waits" {
    if (@import("builtin").target.os.tag != .linux) return error.SkipZigTest;
    const file = try unnamed();
    defer sys.closeFd(file);
    const t = Table.adopt(file, "t", 7, boot_a, true).table.?;
    t.inUse(four(5));
    // Another namespace, or boot, that got the same name: nothing is known
    // against its ports.
    try testing.expectEqual(@as(u32, 0), Table.adopt(file, "t", 8, boot_a, false).table.?.ports[0][5].load(.monotonic));
    t.inUse(four(5));
    try testing.expectEqual(@as(?[]const u8, null), Table.adopt(file, "t", 8, @splat('b'), false).why);
    try testing.expectEqual(@as(u32, 0), t.ports[0][5].load(.monotonic));
    // A run that died making the file: known from now on, and the next start
    // waits for what is left of that.
    t.magic = 0;
    const broken = Table.adopt(file, "t", 8, boot_a, false);
    try testing.expect(broken.why != null);
    try testing.expectEqual(@as(u64, 60_000), broken.table.?.closedFor(60_000));
    const after = Table.adopt(file, "t", 8, boot_a, false);
    try testing.expectEqual(@as(?[]const u8, null), after.why);
    try testing.expect(after.table.?.closedFor(60_000) > 59_000);
    // A last use that no clock can have shown yet is no rest either.
    t.ports[0][5].store(Table.in_use - 1, .monotonic);
    try testing.expectEqual(@as(u64, 60_000), t.restLeft(four(5), 60_000));
    // Not this version's: left alone.
    t.magic = 1;
    try testing.expectEqual(@as(?*Table, null), Table.adopt(file, "t", 8, boot_a, false).table);
    try testing.expectEqual(@as(u64, 1), t.magic);
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.ftruncate(file, @sizeOf(Table) + 1)));
    try testing.expectEqual(@as(?*Table, null), Table.adopt(file, "t", 8, boot_a, false).table);
}

test "a table found with a hole in it is filled before any store can meet it" {
    if (@import("builtin").target.os.tag != .linux) return error.SkipZigTest;
    const file = try unnamed();
    defer sys.closeFd(file);
    const t = Table.adopt(file, "t", 7, boot_a, true).table.?;
    t.inUse(four(5));
    var st: linux.Statx = undefined;
    const whole = (@sizeOf(Table) + 511) / 512;
    // PUNCH_HOLE | KEEP_SIZE over the ports from 1024 on.
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.fallocate(file, 2 | 1, 4096 * 3, @sizeOf(Table) - 4096 * 3)));
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.statx(file, "", linux.AT.EMPTY_PATH, .{ .BLOCKS = true }, &st)));
    try testing.expect(st.blocks < whole);
    const again = Table.adopt(file, "t", 7, boot_a, false);
    try testing.expectEqual(@as(?[]const u8, null), again.why);
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.statx(file, "", linux.AT.EMPTY_PATH, .{ .BLOCKS = true }, &st)));
    try testing.expect(st.blocks >= whole);
    try testing.expectEqual(@as(u64, 1_000), again.table.?.restLeft(four(5), 1_000));
}

/// A directory on tmpfs for one test's table.
const Shm = struct {
    buf: [64]u8 = undefined,

    fn path(self: *Shm) ![:0]const u8 {
        return std.mem.printSentinel(&self.buf, "/dev/shm/zl4-unit-{d}", .{linux.getpid()}, 0);
    }

    fn make(self: *Shm) ![:0]const u8 {
        const p = try self.path();
        try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.mkdirat(linux.AT.FDCWD, p.ptr, 0o700)));
        return p;
    }

    fn remove(self: *Shm, file: ?[]const u8) void {
        var b: [config.max_reuse_dir + 64]u8 = undefined;
        if (file) |f| _ = linux.unlinkat(linux.AT.FDCWD, (std.mem.printSentinel(&b, "{s}", .{f}, 0) catch return).ptr, 0);
        _ = linux.unlinkat(linux.AT.FDCWD, (self.path() catch return).ptr, linux.AT.REMOVEDIR);
    }
};

test "runs side by side share one table, and a file that is empty or half written is unknown, not new" {
    if (@import("builtin").target.os.tag != .linux) return error.SkipZigTest;
    var shm = Shm{};
    const dir = try shm.make();
    var names: [3][config.max_reuse_dir + 64]u8 = undefined;
    const a = Table.open(dir, &names[0]);
    defer shm.remove(a.path);
    try testing.expectEqual(@as(?[]const u8, null), a.why);
    // The first run lives, and holds its table, when the second starts.
    const b = Table.open(dir, &names[1]);
    try testing.expectEqual(@as(?[]const u8, null), b.why);
    a.table.?.inUse(four(5));
    try testing.expectEqual(@as(u64, 60_000), b.table.?.restLeft(four(5), 60_000));
    // A run made the file and got no further, for want of memory, say. It
    // went on without a table, and what it used is written nowhere.
    var file: [config.max_reuse_dir + 64]u8 = undefined;
    const name = try std.mem.printSentinel(&file, "{s}", .{a.path}, 0);
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.unlinkat(linux.AT.FDCWD, name.ptr, 0)));
    const rc = linux.openat(linux.AT.FDCWD, name.ptr, .{ .ACCMODE = .RDWR, .CREAT = true, .CLOEXEC = true }, 0o600);
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(rc));
    sys.closeFd(@intCast(rc));
    const c = Table.open(dir, &names[2]);
    try testing.expect(c.table != null and c.why != null);
    // The start after that one is told as well, until the wait is over.
    var again: [config.max_reuse_dir + 64]u8 = undefined;
    const d = Table.open(dir, &again);
    try testing.expectEqual(@as(?[]const u8, null), d.why);
    try testing.expect(d.table.?.closedFor(60_000) > 59_000);
}

test "a run without a table it can trust opens no flow for the distance, and one without UDP has no rule" {
    if (@import("builtin").target.os.tag != .linux) return error.SkipZigTest;
    var cfg = try config.parse(testing.allocator, "workers 2\nudp_reuse_after 2s\nudp_reuse_dir /nonexistent\nlisten udp 127.0.0.1:53 { server 10.0.0.1:1 }");
    defer cfg.deinit();
    const rule = begin(&cfg, 1024);
    try testing.expectEqual(@as(?*Table, null), rule.table);
    try testing.expectEqual(@as(u32, 256), rule.limit);
    var ports = Ports{ .rule = &rule };
    try testing.expect(ports.waits(sys.nowMs() + 1_900));
    try testing.expect(!ports.waits(sys.nowMs() + 2_100));
    var tcp = try config.parse(testing.allocator, "udp_reuse_after 2s\nlisten tcp 127.0.0.1:53 { server 10.0.0.1:1 }");
    defer tcp.deinit();
    try testing.expectEqual(Rule{}, begin(&tcp, 1024));
}

test "unset, the distance is the longest UDP idle_timeout, at least five seconds, and a minute when no flow ends by idleness" {
    const Case = struct { text: []const u8, after: u32, rate: u64 };
    for ([_]Case{
        .{ .text = "listen udp :53 { server 10.0.0.1:1 }", .after = 60_000, .rate = 470 },
        .{ .text = "listen udp :53 { idle_timeout 90s server 10.0.0.1:1 } listen udp :54 { server 10.0.0.1:1 }", .after = 90_000, .rate = 313 },
        .{ .text = "listen udp :53 { idle_timeout 1s server 10.0.0.1:1 }", .after = 5_000, .rate = 5_646 },
        .{ .text = "listen udp :53 { idle_timeout 0 server 10.0.0.1:1 }", .after = 60_000, .rate = 470 },
        .{ .text = "listen udp :53 { idle_timeout 48h server 10.0.0.1:1 }", .after = max_ms, .rate = 0 },
        // A TCP listener's idle time says nothing about UDP.
        .{ .text = "listen udp :53 { server 10.0.0.1:1 } listen tcp :53 { idle_timeout 2h server 10.0.0.1:1 }", .after = 60_000, .rate = 470 },
        .{ .text = "udp_reuse_after 2s listen udp :53 { server 10.0.0.1:1 }", .after = 2_000, .rate = 470 },
        .{ .text = "udp_reuse_after 120s listen udp :53 { server 10.0.0.1:1 }", .after = 120_000, .rate = 235 },
    }) |want| {
        var cfg = try config.parse(testing.allocator, want.text);
        defer cfg.deinit();
        try testing.expectEqual(want.after, afterMs(&cfg));
        try testing.expectEqual(want.rate, flowsPerSecond(&cfg, 28_232));
    }
}
