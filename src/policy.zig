//! policy.zig — live routing-policy updates for new assignments (#179).
//!
//! Opt-in: only a configuration with `policy_socket <path>` has an update
//! path. An operator submits a complete configuration file with
//! `zl4 -c <file> --update <path>`; the running process parses and compiles
//! it with the same plan constructor a start uses, compares it with the
//! running plan, and either publishes it or rejects it with a reason.
//!
//! The supported live subset is a server's `weight` and `assign`, the policy
//! for new assignments. Everything else — listeners, addresses, the server
//! list and its order, workers, cells, timers, health settings, balance,
//! options, `log` — is the serving group's shape: a change to it is rejected,
//! naming the first difference, and needs a restart. The serving group
//! (listening sockets, workers, upstream bindings) is never touched.
//!
//! An update is staged in full — parsed, compiled, compared — before anything
//! is written. A rejected update publishes nothing. An applied update raises
//! one generation and is written per listener under that group's sequence
//! lock (`upstream.Group.publishPolicy`), so a worker copies either the old
//! or the new policy of a listener, never a mix. Existing TCP connections and
//! UDP flows keep their backend: the policy decides new assignments only,
//! and an update is not a drain, a termination, a migration or a rollback of
//! admitted cohorts.
//!
//! Health evidence is per server and the server list cannot change live, so
//! a check issued before an update and settled after it is evidence about
//! the same server it was sent to; it moves that server's UP/DOWN state only
//! and can neither make a server the policy excludes eligible nor change
//! another server's eligibility.
//!
//! Retained memory is fixed: one receive buffer of `max_update_bytes`, the
//! two per-server policy fields in the shared state and one copy per worker.
//! A candidate's own allocations are released once it is applied or
//! rejected; no old generation is retained.

const std = @import("std");
const linux = std.os.linux;
const sys = @import("sys.zig");
const config = @import("config.zig");
const plan = @import("plan.zig");
const upstream = @import("upstream.zig");

/// The largest update accepted, in bytes: one datagram.
pub const max_update_bytes: usize = 64 * 1024;

fn ename(e: linux.E) []const u8 {
    return std.enums.tagName(linux.E, e) orelse "an unnamed errno";
}

pub const Verdict = enum { applied, unchanged, rejected };

pub const Reply = struct {
    buf: [400]u8 = undefined,
    len: usize = 0,

    fn set(self: *Reply, comptime fmt: []const u8, args: anytype) void {
        const s = std.mem.print(&self.buf, fmt, args) catch {
            self.len = self.buf.len;
            return;
        };
        self.len = s.len;
    }

    pub fn text(self: *const Reply) []const u8 {
        return self.buf[0..self.len];
    }
};

/// The first field in which two plans' serving shape differs, as a path.
const Path = struct {
    buf: [160]u8 = undefined,
    len: usize = 0,

    fn push(self: *Path, comptime fmt: []const u8, args: anytype) usize {
        const mark = self.len;
        const s = std.mem.print(self.buf[self.len..], fmt, args) catch return mark;
        self.len += s.len;
        return mark;
    }

    fn text(self: *const Path) []const u8 {
        return if (self.len > 0 and self.buf[0] == '.') self.buf[1..self.len] else self.buf[0..self.len];
    }
};

/// Fields that are not the serving shape: the routing policy, which may
/// change live, and where a directive sits in the file.
fn ignored(comptime T: type, comptime name: []const u8) bool {
    if (T == config.Config and std.mem.eql(u8, name, "arena")) return true;
    if (T == config.Server and (std.mem.eql(u8, name, "weight") or std.mem.eql(u8, name, "assign"))) return true;
    return std.mem.eql(u8, name, "line");
}

fn differs(comptime T: type, a: *const T, b: *const T, path: *Path) bool {
    if (T == sys.Addr) return !a.eql(b.*);
    switch (@typeInfo(T)) {
        .@"struct" => {
            const info = @typeInfo(T).@"struct";
            inline for (info.field_names, info.field_types) |name, FT| {
                if (comptime !ignored(T, name)) {
                    const mark = path.push(".{s}", .{name});
                    if (differs(FT, &@field(a.*, name), &@field(b.*, name), path)) return true;
                    path.len = mark;
                }
            }
            return false;
        },
        .pointer => |p| {
            if (p.size != .slice) @compileError("policy: unexpected pointer in the configuration");
            if (p.child == u8) return !std.mem.eql(u8, a.*, b.*);
            if (a.len != b.len) {
                _ = path.push(" (count {d} -> {d})", .{ a.len, b.len });
                return true;
            }
            for (a.*, b.*, 0..) |*x, *y, i| {
                const mark = path.push("[{d}]", .{i});
                if (differs(p.child, x, y, path)) return true;
                path.len = mark;
            }
            return false;
        },
        .optional => |o| {
            if (a.* == null and b.* == null) return false;
            if (a.* == null or b.* == null) return true;
            return differs(o.child, &a.*.?, &b.*.?, path);
        },
        .array => |arr| return !std.mem.eql(arr.child, &a.*, &b.*),
        else => return a.* != b.*,
    }
}

/// Stages `text` against the running plan and, if it is a supported change,
/// publishes it to `groups` as generation `generation.* + 1`. Nothing is
/// written unless every step passed. `workers_override` is the running
/// process's `-w`, applied to the candidate as it was to the running plan.
pub fn apply(
    gpa: std.mem.Allocator,
    running: *const config.Config,
    groups: []upstream.Group,
    text: []const u8,
    workers_override: u32,
    host: plan.Host,
    generation: *u64,
    reply: *Reply,
) Verdict {
    // `log` sets the process's level while it is parsed: a candidate must
    // not change it, applied or not.
    const level = sys.level;
    var candidate = config.parse(gpa, text) catch |e| {
        sys.level = level;
        reply.set("rejected generation={d} reason=the update does not parse ({s}); nothing was published", .{ generation.*, @errorName(e) });
        return .rejected;
    };
    sys.level = level;
    defer candidate.deinit();
    if (workers_override != 0) candidate.workers = workers_override;
    _ = plan.compile(&candidate, host) catch {
        reply.set("rejected generation={d} reason=the plan refused the update (see the log); nothing was published", .{generation.*});
        return .rejected;
    };
    var path = Path{};
    if (differs(config.Config, running, &candidate, &path)) {
        reply.set("rejected generation={d} reason={s} differs: only a server's weight and assign may change live; this change needs a restart; nothing was published", .{ generation.*, path.text() });
        return .rejected;
    }
    // Shape equal: same listeners, same servers in the same order.
    std.debug.assert(groups.len == candidate.listeners.len);
    var changed = false;
    for (groups, candidate.listeners) |*g, *l| {
        for (g.state, l.servers) |*st, s| {
            if (st.weight.load(.monotonic) != s.weight or (st.assign.load(.monotonic) != 0) != s.assign) changed = true;
        }
    }
    if (!changed) {
        reply.set("unchanged generation={d}", .{generation.*});
        return .unchanged;
    }
    const next = generation.* + 1;
    for (groups, candidate.listeners) |*g, *l| g.publishPolicy(l.servers, next);
    generation.* = next;
    reply.set("applied generation={d}", .{next});
    return .applied;
}

/// The running side of the update path: a Unix datagram socket the main
/// thread reads between its stop-signal polls. One datagram is one complete
/// update; a reply goes back to the sender's address.
pub const Control = struct {
    fd: sys.fd_t,
    path: [108:0]u8 = @splat(0),
    ino: u64 = 0,
    dev: u64 = 0,
    gpa: std.mem.Allocator,
    running: *const config.Config,
    groups: []upstream.Group,
    workers_override: u32,
    generation: u64 = 1,
    buf: []u8,

    pub const Error = error{ PolicySocketUnavailable, OutOfMemory };

    /// Binds `cfg.policy_socket`; null when the configuration has none. A
    /// file already at the path refuses the start: zl4 does not remove what
    /// it did not create.
    pub fn open(gpa: std.mem.Allocator, running: *const config.Config, groups: []upstream.Group, workers_override: u32) Error!?Control {
        const p = running.policy_socket;
        if (p.len == 0) return null;
        const buf = try gpa.alloc(u8, max_update_bytes + 1);
        const rc = linux.socket(linux.AF.UNIX, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC | linux.SOCK.NONBLOCK, 0);
        if (linux.errno(rc) != .SUCCESS) {
            sys.err("policy_socket {s}: socket answered {s}; the update path is required by the configuration, so the start is refused", .{ p, ename(linux.errno(rc)) });
            return error.PolicySocketUnavailable;
        }
        var self = Control{ .fd = @intCast(rc), .gpa = gpa, .running = running, .groups = groups, .workers_override = workers_override, .buf = buf };
        @memcpy(self.path[0..p.len], p);
        var sa = linux.sockaddr.un{ .path = @splat(0) };
        @memcpy(sa.path[0..p.len], p);
        const len: linux.socklen_t = @intCast(@offsetOf(linux.sockaddr.un, "path") + p.len + 1);
        const bound = linux.errno(linux.bind(self.fd, @ptrCast(&sa), len));
        if (bound != .SUCCESS) {
            sys.closeFd(self.fd);
            if (bound == .ADDRINUSE)
                sys.err("policy_socket {s}: the path exists. Another zl4 may be using it, or an earlier run left it; zl4 does not remove a file it did not create. Remove it, then start", .{p})
            else
                sys.err("policy_socket {s}: bind answered {s}; the update path is required by the configuration, so the start is refused", .{ p, ename(bound) });
            return error.PolicySocketUnavailable;
        }
        // Only this user may submit; the directory's permissions decide who
        // can reach the path in the first place.
        const ch = linux.errno(linux.fchmodat(linux.AT.FDCWD, &self.path, 0o600));
        var st: linux.Statx = undefined;
        const sx = linux.errno(linux.statx(linux.AT.FDCWD, &self.path, 0, .{ .INO = true }, &st));
        if (ch != .SUCCESS or sx != .SUCCESS) {
            sys.err("policy_socket {s}: could not restrict or identify the socket (chmod {s}, statx {s}), so the start is refused", .{ p, ename(ch), ename(sx) });
            _ = linux.unlinkat(linux.AT.FDCWD, &self.path, 0);
            sys.closeFd(self.fd);
            return error.PolicySocketUnavailable;
        }
        self.ino = st.ino;
        self.dev = (@as(u64, st.dev_major) << 32) | st.dev_minor;
        sys.info("policy updates: accepted on {s} (mode 0600), at most {d} bytes each; a server's weight and assign may change live, anything else needs a restart; generation 1", .{ p, max_update_bytes });
        return self;
    }

    /// Reads and answers what is queued, at most four updates per call so
    /// a sender cannot hold off the stop signals.
    pub fn serve(self: *Control) void {
        var turns: u8 = 0;
        while (turns < 4) : (turns += 1) {
            var from: linux.sockaddr.un = undefined;
            var flen: linux.socklen_t = @sizeOf(linux.sockaddr.un);
            const rc = linux.recvfrom(self.fd, self.buf.ptr, self.buf.len, linux.MSG.DONTWAIT, @ptrCast(&from), &flen);
            switch (linux.errno(rc)) {
                .SUCCESS => {},
                .INTR => continue,
                .AGAIN => return,
                // Waited out like a failed poll, never spun on: the stop
                // signals are looked at again within 200 ms.
                else => |e| {
                    sys.warn("policy_socket: receive answered {s}; updates wait 200 ms", .{ename(e)});
                    sys.sleepMs(200);
                    return;
                },
            }
            var reply = Reply{};
            const verdict: Verdict = if (rc > max_update_bytes) blk: {
                reply.set("rejected generation={d} reason=the update is larger than {d} bytes; nothing was published", .{ self.generation, max_update_bytes });
                break :blk .rejected;
            } else apply(self.gpa, self.running, self.groups, self.buf[0..rc], self.workers_override, .this(), &self.generation, &reply);
            switch (verdict) {
                .applied => sys.info("policy update: {s}; new assignments use it from now on, existing TCP connections and UDP flows keep their backends", .{reply.text()}),
                .unchanged => sys.info("policy update: {s}; nothing was published", .{reply.text()}),
                .rejected => sys.warn("policy update: {s}", .{reply.text()}),
            }
            if (flen > @sizeOf(linux.sa_family_t)) {
                _ = linux.sendto(self.fd, &reply.buf, reply.len, linux.MSG.DONTWAIT, @ptrCast(&from), flen);
            }
        }
    }

    /// Closes the socket and removes its path if it is still the one this
    /// run bound.
    pub fn close(self: *Control) void {
        sys.closeFd(self.fd);
        var st: linux.Statx = undefined;
        if (linux.errno(linux.statx(linux.AT.FDCWD, &self.path, 0, .{ .INO = true }, &st)) == .SUCCESS and
            st.ino == self.ino and ((@as(u64, st.dev_major) << 32) | st.dev_minor) == self.dev)
            _ = linux.unlinkat(linux.AT.FDCWD, &self.path, 0);
    }
};

/// `zl4 -c <file> --update <socket>`: submits `text` and prints the reply.
/// 0 applied or unchanged, 1 rejected, 2 no answer.
pub fn submit(socket_path: []const u8, text: []const u8) u8 {
    if (socket_path.len == 0 or socket_path.len >= 108) {
        sys.err("--update: bad socket path", .{});
        return 2;
    }
    const rc = linux.socket(linux.AF.UNIX, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC, 0);
    if (linux.errno(rc) != .SUCCESS) {
        sys.err("--update: socket answered {s}", .{ename(linux.errno(rc))});
        return 2;
    }
    const fd: sys.fd_t = @intCast(rc);
    defer sys.closeFd(fd);
    // An unnamed sender gets no reply: autobind an abstract name.
    var mine = linux.sockaddr.un{ .path = @splat(0) };
    if (linux.errno(linux.bind(fd, @ptrCast(&mine), @sizeOf(linux.sa_family_t))) != .SUCCESS) {
        sys.err("--update: could not bind a reply address", .{});
        return 2;
    }
    var sa = linux.sockaddr.un{ .path = @splat(0) };
    @memcpy(sa.path[0..socket_path.len], socket_path);
    const len: linux.socklen_t = @intCast(@offsetOf(linux.sockaddr.un, "path") + socket_path.len + 1);
    const sent = linux.sendto(fd, text.ptr, text.len, 0, @ptrCast(&sa), len);
    if (linux.errno(sent) != .SUCCESS) {
        sys.err("--update: sending to {s} answered {s}; nothing was submitted", .{ socket_path, ename(linux.errno(sent)) });
        return 2;
    }
    var pfd = [_]linux.pollfd{.{ .fd = fd, .events = linux.POLL.IN, .revents = 0 }};
    var waited: u32 = 0;
    while (waited < 10) : (waited += 1) {
        const pr = linux.poll(&pfd, 1, 1000);
        if (linux.errno(pr) == .SUCCESS and pr > 0) break;
    } else {
        sys.err("--update: no answer from {s} within 10 s; the update may or may not have been applied", .{socket_path});
        return 2;
    }
    var buf: [512]u8 = undefined;
    const got = linux.recvfrom(fd, &buf, buf.len, 0, null, null);
    if (linux.errno(got) != .SUCCESS or got == 0) {
        sys.err("--update: reading the answer failed; the update may or may not have been applied", .{});
        return 2;
    }
    const answer = buf[0..got];
    sys.writeAll(1, answer);
    sys.writeAll(1, "\n");
    if (std.mem.startsWith(u8, answer, "applied") or std.mem.startsWith(u8, answer, "unchanged")) return 0;
    return 1;
}

// ---------------------------------------------------------------------------
// tests (Plan / Admission: the same compile and the same selection workers use)
// ---------------------------------------------------------------------------

const testing = std.testing;

const base_text =
    \\workers 1
    \\listen tcp 127.0.0.1:7001 {
    \\  balance round_robin
    \\  server 127.0.0.1:9001
    \\  server 127.0.0.1:9002 assign=off
    \\}
    \\listen udp 127.0.0.1:7002 {
    \\  balance round_robin
    \\  server 127.0.0.1:9101
    \\  server 127.0.0.1:9102 assign=off
    \\}
;

const Fixture = struct {
    arena: std.heap.ArenaAllocator,
    cfg: config.Config,
    groups: []upstream.Group,
    stop: std.atomic.Value(bool) = .init(false),

    fn init(self: *Fixture) !void {
        self.stop = .init(false);
        self.arena = std.heap.ArenaAllocator.init(testing.allocator);
        self.cfg = try config.parse(testing.allocator, base_text);
        const p = try plan.compile(&self.cfg, .{ .cpus = 4 });
        const shared = try p.share(self.arena.allocator(), &self.stop);
        self.groups = shared.groups;
    }

    fn deinit(self: *Fixture) void {
        self.cfg.deinit();
        self.arena.deinit();
    }

    fn submitText(self: *Fixture, text: []const u8, gen: *u64, reply: *Reply) Verdict {
        return apply(testing.allocator, &self.cfg, self.groups, text, 0, .{ .cpus = 4 }, gen, reply);
    }

    /// The backend new work on listener `lid` gets, through a worker's own
    /// selector, as the data path picks.
    fn picks(self: *Fixture, lid: usize) !u16 {
        var sel: upstream.Selector = .{};
        try sel.init(&self.groups[lid]);
        defer sel.deinit();
        var rng = @import("pool.zig").Rng.init(7);
        const first = sel.pick(&rng, 0, upstream.NO_SERVER).?;
        for (0..16) |_| try testing.expectEqual(first, sel.pick(&rng, 0, upstream.NO_SERVER).?);
        return first;
    }
};

fn replaced(comptime from: []const u8, comptime to: []const u8) []const u8 {
    @setEvalBranchQuota(100_000);
    const i = comptime std.mem.find(u8, base_text, from).?;
    return base_text[0..i] ++ to ++ base_text[i + from.len ..];
}

const policy_b = replaced(
    "  server 127.0.0.1:9001\n  server 127.0.0.1:9002 assign=off",
    "  server 127.0.0.1:9001 assign=off\n  server 127.0.0.1:9002",
);

test "an identical update publishes nothing and keeps the generation" {
    var fx: Fixture = undefined;
    try fx.init();
    defer fx.deinit();
    var gen: u64 = 1;
    var r = Reply{};
    try testing.expectEqual(Verdict.unchanged, fx.submitText(base_text, &gen, &r));
    try testing.expectEqual(@as(u64, 1), gen);
    try testing.expectEqual(@as(u32, 1), fx.groups[0].version.load(.monotonic));
    try testing.expectEqual(@as(u16, 0), try fx.picks(0));
}

test "a weight and assign change moves new assignments only on its listener" {
    var fx: Fixture = undefined;
    try fx.init();
    defer fx.deinit();
    var gen: u64 = 1;
    var r = Reply{};
    try testing.expectEqual(@as(u16, 0), try fx.picks(0));
    try testing.expectEqual(Verdict.applied, fx.submitText(policy_b, &gen, &r));
    try testing.expectEqual(@as(u64, 2), gen);
    try testing.expectEqualStrings("applied generation=2", r.text());
    try testing.expectEqual(@as(u16, 1), try fx.picks(0));
    try testing.expectEqual(@as(u16, 0), try fx.picks(1));
    try testing.expectEqual(@as(u64, 2), fx.groups[0].policy_gen.load(.monotonic));
}

test "unsupported live changes are rejected with the first difference, publishing nothing" {
    var fx: Fixture = undefined;
    try fx.init();
    defer fx.deinit();
    const cases = comptime [_]struct { text: []const u8, says: []const u8 }{
        .{ .text = replaced("127.0.0.1:9102 assign=off", "127.0.0.1:9103 assign=off"), .says = "listeners[1].servers[1].addr differs" },
        .{ .text = replaced("127.0.0.1:7002", "127.0.0.1:7003"), .says = "listeners[1].addr differs" },
        .{ .text = replaced("workers 1", "workers 2"), .says = "workers differs" },
        .{ .text = replaced("listen udp 127.0.0.1:7002 {\n  balance round_robin", "listen udp 127.0.0.1:7002 {\n  balance hash"), .says = "listeners[1].balance differs" },
        .{ .text = base_text ++ "\nlisten udp 127.0.0.1:7009 {\n  server 127.0.0.1:9109\n}\n", .says = "listeners (count 2 -> 3)" },
        .{ .text = replaced("  server 127.0.0.1:9102 assign=off\n", ""), .says = "listeners[1].servers (count 2 -> 1)" },
        .{ .text = replaced("workers 1", "workers 1\nlog debug"), .says = "log_level differs" },
        .{ .text = base_text[0 .. base_text.len - 20], .says = "does not parse" },
        .{ .text = replaced("127.0.0.1:9101", "127.0.0.1:9101 assign=off"), .says = "the plan refused" },
    };
    var gen: u64 = 1;
    @setEvalBranchQuota(100_000);
    for (cases) |c| {
        var r = Reply{};
        try testing.expectEqual(Verdict.rejected, fx.submitText(c.text, &gen, &r));
        if (std.mem.find(u8, r.text(), c.says) == null) {
            std.debug.print("reply: {s}\nwanted: {s}\n", .{ r.text(), c.says });
            return error.TestUnexpectedResult;
        }
        try testing.expectEqual(@as(u64, 1), gen);
        try testing.expectEqual(@as(u32, 1), fx.groups[0].version.load(.monotonic));
        try testing.expectEqual(@as(u32, 1), fx.groups[1].version.load(.monotonic));
    }
    const mixed = comptime blk: {
        @setEvalBranchQuota(100_000);
        const t = policy_b;
        const i = std.mem.find(u8, t, "127.0.0.1:9102 assign=off").?;
        break :blk t[0..i] ++ "127.0.0.1:9103 assign=off" ++ t[i + "127.0.0.1:9102 assign=off".len ..];
    };
    var r = Reply{};
    try testing.expectEqual(Verdict.rejected, fx.submitText(mixed, &gen, &r));
    try testing.expectEqual(@as(u16, 0), try fx.picks(0));
    try testing.expectEqual(@as(u32, 0), fx.groups[0].policy_seq.load(.monotonic));
    try testing.expectEqual(@as(u64, 1), gen);
}

test "health and policy are separate: an UP excluded server stays excluded, a DOWN one is not replaced by it" {
    var fx: Fixture = undefined;
    try fx.init();
    defer fx.deinit();
    var gen: u64 = 1;
    var r = Reply{};
    try testing.expectEqual(Verdict.applied, fx.submitText(policy_b, &gen, &r));
    // A late check result for server 0 (now assign=off) says UP: still
    // excluded. One for server 1 says DOWN: selection fails open within the
    // policy, never to the excluded server.
    fx.groups[0].setUp(0, true);
    fx.groups[0].setUp(1, false);
    try testing.expectEqual(@as(u16, 1), try fx.picks(0));
}

test "a comment or a moved line is not a shape change" {
    var fx: Fixture = undefined;
    try fx.init();
    defer fx.deinit();
    var gen: u64 = 1;
    var r = Reply{};
    try testing.expectEqual(Verdict.unchanged, fx.submitText("# a comment\n\n" ++ base_text, &gen, &r));
}

test "a worker copying while policies are published sees one whole policy or the other" {
    var servers: [8]config.Server = undefined;
    var states: [8]upstream.ServerState = undefined;
    for (&servers, &states, 0..) |*sv, *st, i| {
        sv.* = .{ .addr = .{ .family = 2, .port = @intCast(1000 + i) }, .gid = @intCast(i), .weight = 1 };
        st.* = .{};
    }
    var g = upstream.Group{ .servers = &servers, .state = &states, .balance = .round_robin };
    g.initPolicy();
    var a: [8]config.Server = servers;
    var b: [8]config.Server = servers;
    for (&b) |*sv| sv.weight = 7;
    const Writer = struct {
        fn run(grp: *upstream.Group, pa: []const config.Server, pb: []const config.Server, done: *std.atomic.Value(bool)) void {
            var gen: u64 = 1;
            while (!done.load(.acquire)) {
                gen += 1;
                grp.publishPolicy(if (gen & 1 == 0) pb else pa, gen);
            }
        }
    };
    var done = std.atomic.Value(bool).init(false);
    const t = try std.Thread.spawn(.{}, Writer.run, .{ &g, &a, &b, &done });
    var copy: [8]u16 = undefined;
    var mixed: usize = 0;
    for (0..200_000) |_| {
        g.copyPolicy(&copy);
        for (copy[1..]) |w| {
            if (w != copy[0]) mixed += 1;
        }
    }
    done.store(true, .release);
    t.join();
    try testing.expectEqual(@as(usize, 0), mixed);
}
