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
//! list and its order, workers, timers, health settings, balance,
//! options, `log` — is the serving group's shape: a change to it is rejected,
//! naming the first difference, and needs a restart. The serving group
//! (listening sockets, workers, upstream bindings) is never touched.
//!
//! An update is staged in full — parsed, compiled, compared — before anything
//! is written, with its own allocations (page-backed, returned when it is
//! applied or rejected). A rejected update publishes nothing. An applied one
//! is written into the inactive slot of the run's one `upstream.Policy` and
//! published by a single store: every listener moves to the new generation
//! at once, and a worker never waits for the writer. If a worker is still
//! counted in the inactive slot, the update is refused as busy, never written
//! over it. A listener the update leaves as it was keeps its selection
//! state. Existing TCP connections and UDP flows keep their backend: the
//! policy decides new assignments only, and an update is not a drain, a
//! termination, a migration or a rollback of admitted cohorts.
//!
//! Health evidence is per server and the server list cannot change live, so
//! a check issued before an update and settled after it is evidence about
//! the same server it was sent to; it moves that server's UP/DOWN state only
//! and can neither make a server the policy excludes eligible nor change
//! another server's eligibility.
//!
//! Retained memory is fixed: one receive buffer of `max_update_bytes`, the
//! policy's two slots (two `u16` per server) and one copy per worker. No
//! earlier generation is retained.
//!
//! The socket is created mode 0600 before it is bound, in a directory owned
//! by this user (or root) that nobody else may write. The `--update` client
//! connects to it, so only that socket can answer, sends without blocking
//! and waits at most 10 s for the answer.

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

/// `busy`: refused because the replaced generation still has a borrower
/// (#180); answered as `rejected`, counted apart from a refused update.
pub const Verdict = enum { applied, unchanged, rejected, busy };

/// The retry budget an update has for the replaced generation's last
/// borrower before it is refused as busy (#180); a budget, not a promised
/// end-to-end time. A borrower is a copy in progress, a
/// few microseconds unless its thread was preempted mid-copy.
pub const busy_bound_ms: u64 = 20;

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
/// publishes it as the next generation of `pol`. Nothing is written unless
/// every step passed. `workers_override` is the running process's `-w`,
/// applied to the candidate as it was to the running plan. Never writes a
/// process-wide setting: parsing records `log` without applying it.
pub fn apply(
    running: *const config.Config,
    pol: *upstream.Policy,
    text: []const u8,
    workers_override: u32,
    host: plan.Host,
    reply: *Reply,
) Verdict {
    const v = stage(running, pol, text, workers_override, host, reply);
    pol.note(switch (v) {
        .applied => .applied,
        .unchanged => .unchanged,
        .rejected => .rejected,
        .busy => .busy,
    });
    return v;
}

fn stage(
    running: *const config.Config,
    pol: *upstream.Policy,
    text: []const u8,
    workers_override: u32,
    host: plan.Host,
    reply: *Reply,
) Verdict {
    const gen = pol.generation();
    // Its own pages, returned to the kernel when it is released.
    var candidate = config.parse(std.heap.page_allocator, text) catch |e| {
        reply.set("rejected generation={d} reason=the update does not parse ({s}); nothing was published", .{ gen, @errorName(e) });
        return .rejected;
    };
    defer candidate.deinit();
    if (workers_override != 0) candidate.workers = workers_override;
    _ = plan.compile(&candidate, host) catch {
        reply.set("rejected generation={d} reason=the plan refused the update (see the log); nothing was published", .{gen});
        return .rejected;
    };
    var path = Path{};
    if (differs(config.Config, running, &candidate, &path)) {
        reply.set("rejected generation={d} reason={s} differs: only a server's weight and assign may change live; this change needs a restart; nothing was published", .{ gen, path.text() });
        return .rejected;
    }
    // Shape equal: the same flat server table, in the same order.
    var changed = false;
    for (pol.current(), candidate.servers) |w, sv| {
        if (w != (if (sv.assign) sv.weight else 0)) changed = true;
    }
    if (!changed) {
        reply.set("unchanged generation={d}", .{gen});
        return .unchanged;
    }
    // A worker copying the previous policy holds its slot for a few
    // microseconds; one preempted there holds it longer. Asked again a few
    // times, then refused rather than written over or waited for.
    // `busy_bound_ms` is the retry budget, not a promised wall time: the
    // writer can be scheduled late like any thread.
    const deadline = sys.nowMs() + busy_bound_ms;
    while (true) {
        switch (pol.tryPublish(candidate.servers)) {
            .published => |next| {
                reply.set("applied generation={d}", .{next});
                return .applied;
            },
            // `n` is the count this refusal was made on, never a later one.
            .busy => |n| {
                if (sys.nowMs() < deadline) {
                    sys.sleepMs(1);
                    continue;
                }
                reply.set("rejected generation={d} reason=generation {d} still has {d} borrower{s} (a worker still reading the previous policy) at the end of a {d} ms retry budget; nothing was published; submit again once it is released", .{ gen, gen -| 1, n, if (n == 1) "" else "s", busy_bound_ms });
                return .busy;
            },
        }
    }
}

/// The running side of the update path: a Unix datagram socket the main
/// thread reads between its stop-signal polls. One datagram is one complete
/// update; a reply goes back to the sender's address.
pub const Control = struct {
    fd: sys.fd_t,
    path: [108:0]u8 = @splat(0),
    ino: u64 = 0,
    dev: u64 = 0,
    running: *const config.Config,
    policy: *upstream.Policy,
    /// Every listener's group: fail-open is looked at again on publication.
    groups: []upstream.Group,
    workers_override: u32,
    buf: []u8,

    pub const Error = error{ PolicySocketUnavailable, OutOfMemory };

    /// Binds `cfg.policy_socket`; null when the configuration has none. A
    /// file already at the path refuses the start: zl4 does not remove what
    /// it did not create. So does a directory this user does not own, or one
    /// others may write: they could replace the socket.
    pub fn open(gpa: std.mem.Allocator, running: *const config.Config, groups: []upstream.Group, workers_override: u32) Error!?Control {
        const p = running.policy_socket;
        if (p.len == 0) return null;
        const pol = (if (groups.len > 0) groups[0].policy else null) orelse return null;
        var self = Control{ .fd = -1, .running = running, .policy = pol, .groups = groups, .workers_override = workers_override, .buf = undefined };
        @memcpy(self.path[0..p.len], p);
        // The directory: owned by this user or root, written by no one else.
        const slash = std.mem.findScalarLast(u8, p, '/').?;
        var dir: [108:0]u8 = @splat(0);
        @memcpy(dir[0..@max(slash, 1)], p[0..@max(slash, 1)]);
        var dst: linux.Statx = undefined;
        const dsx = linux.errno(linux.statx(linux.AT.FDCWD, &dir, 0, .{ .UID = true, .MODE = true, .TYPE = true }, &dst));
        const euid = linux.geteuid();
        if (dsx != .SUCCESS or (dst.uid != euid and dst.uid != 0) or (dst.mode & 0o022) != 0) {
            sys.err("policy_socket {s}: its directory must exist, belong to this user or root, and be writable by nobody else (statx {s}, owner {d}, mode {o}); anyone who can write there could replace the socket, so the start is refused", .{ p, ename(dsx), if (dsx == .SUCCESS) dst.uid else 0, if (dsx == .SUCCESS) dst.mode & 0o7777 else 0 });
            return error.PolicySocketUnavailable;
        }
        self.buf = try gpa.alloc(u8, max_update_bytes + 1);
        const rc = linux.socket(linux.AF.UNIX, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC | linux.SOCK.NONBLOCK, 0);
        if (linux.errno(rc) != .SUCCESS) {
            sys.err("policy_socket {s}: socket answered {s}; the update path is required by the configuration, so the start is refused", .{ p, ename(linux.errno(rc)) });
            return error.PolicySocketUnavailable;
        }
        self.fd = @intCast(rc);
        // 0600 from the moment the path exists: Linux takes the new socket
        // file's mode from the socket's inode at bind.
        const fch = linux.errno(linux.fchmod(self.fd, 0o600));
        if (fch != .SUCCESS) {
            sys.err("policy_socket {s}: fchmod answered {s}, so the socket could not be created private; the start is refused", .{ p, ename(fch) });
            sys.closeFd(self.fd);
            return error.PolicySocketUnavailable;
        }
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
        var st: linux.Statx = undefined;
        const sx = linux.errno(linux.statx(linux.AT.FDCWD, &self.path, linux.AT.SYMLINK_NOFOLLOW, .{ .INO = true, .UID = true, .MODE = true, .TYPE = true }, &st));
        if (sx != .SUCCESS or st.uid != euid or (st.mode & 0o777) != 0o600) {
            sys.err("policy_socket {s}: the bound socket is not this user's with mode 0600 (statx {s}), so the start is refused", .{ p, ename(sx) });
            if (sx == .SUCCESS and st.uid == euid) _ = linux.unlinkat(linux.AT.FDCWD, &self.path, 0);
            sys.closeFd(self.fd);
            return error.PolicySocketUnavailable;
        }
        self.ino = st.ino;
        self.dev = (@as(u64, st.dev_major) << 32) | st.dev_minor;
        sys.info("policy updates: accepted on {s} (mode 0600), at most {d} bytes each; a server's weight and assign may change live, anything else needs a restart; generation {d}", .{ p, max_update_bytes, pol.generation() });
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
                reply.set("rejected generation={d} reason=the update is larger than {d} bytes; nothing was published", .{ self.policy.generation(), max_update_bytes });
                self.policy.note(.rejected);
                break :blk .rejected;
            } else apply(self.running, self.policy, self.buf[0..rc], self.workers_override, .this(), &reply);
            // The answer goes before the log line (#178): what was decided
            // is published already, and the sender's acknowledgement must
            // not wait for a log reader.
            if (flen > @sizeOf(linux.sa_family_t)) {
                _ = linux.sendto(self.fd, &reply.buf, reply.len, linux.MSG.DONTWAIT, @ptrCast(&from), flen);
            }
            // A publication can start or end fail-open with no health
            // transition (excluding the only UP server, or assigning one):
            // look again, as the health path does (#179). Bounded and never
            // waits: a thread already looking at a listener looks again.
            if (verdict == .applied) {
                for (self.groups) |*g| g.noteFailOpen();
            }
            switch (verdict) {
                .applied => sys.info("policy update: {s}; new assignments use it from now on, existing TCP connections and UDP flows keep their backends", .{reply.text()}),
                .unchanged => sys.info("policy update: {s}; nothing was published", .{reply.text()}),
                .rejected, .busy => sys.warn("policy update: {s}", .{reply.text()}),
            }
        }
    }

    /// Closes the socket and removes its path if it is still the one this
    /// run bound.
    pub fn close(self: *Control) void {
        sys.closeFd(self.fd);
        self.removePath();
    }

    /// Removes the path if it is still the socket this run bound. System
    /// calls only: main's deadline (stop_deadline.zig) calls it from a signal
    /// handler.
    pub fn removePath(self: *const Control) void {
        var st: linux.Statx = undefined;
        if (linux.errno(linux.statx(linux.AT.FDCWD, &self.path, 0, .{ .INO = true }, &st)) == .SUCCESS and
            st.ino == self.ino and ((@as(u64, st.dev_major) << 32) | st.dev_minor) == self.dev)
            _ = linux.unlinkat(linux.AT.FDCWD, &self.path, 0);
    }
};

/// `zl4 -c <file> --update <socket>`: submits `text` and prints the reply.
/// 0 applied or unchanged, 1 rejected, 2 not submitted or no answer. Never
/// blocks: the send does not wait for room, and the answer is waited for at
/// most 10 s. The socket is connected to the running zl4's, so the kernel
/// delivers an answer from that socket only.
pub fn submit(socket_path: []const u8, text: []const u8) u8 {
    if (socket_path.len == 0 or socket_path.len >= 108) {
        sys.err("--update: bad socket path; nothing was submitted", .{});
        return 2;
    }
    const rc = linux.socket(linux.AF.UNIX, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC | linux.SOCK.NONBLOCK, 0);
    if (linux.errno(rc) != .SUCCESS) {
        sys.err("--update: socket answered {s}; nothing was submitted", .{ename(linux.errno(rc))});
        return 2;
    }
    const fd: sys.fd_t = @intCast(rc);
    defer sys.closeFd(fd);
    // A reply needs a name: autobind an abstract one.
    var mine = linux.sockaddr.un{ .path = @splat(0) };
    if (linux.errno(linux.bind(fd, @ptrCast(&mine), @sizeOf(linux.sa_family_t))) != .SUCCESS) {
        sys.err("--update: could not bind a reply address; nothing was submitted", .{});
        return 2;
    }
    var sa = linux.sockaddr.un{ .path = @splat(0) };
    @memcpy(sa.path[0..socket_path.len], socket_path);
    const len: linux.socklen_t = @intCast(@offsetOf(linux.sockaddr.un, "path") + socket_path.len + 1);
    const conn = linux.errno(linux.connect(fd, @ptrCast(&sa), len));
    if (conn != .SUCCESS) {
        sys.err("--update: connecting to {s} answered {s}; nothing was submitted", .{ socket_path, ename(conn) });
        return 2;
    }
    while (true) {
        const sent = linux.sendto(fd, text.ptr, text.len, linux.MSG.DONTWAIT, null, 0);
        switch (linux.errno(sent)) {
            .SUCCESS => break,
            .INTR => continue,
            .AGAIN => {
                sys.err("--update: {s} has no room for the update (its queue is full); nothing was submitted", .{socket_path});
                return 2;
            },
            else => |e| {
                sys.err("--update: sending to {s} answered {s}; nothing was submitted", .{ socket_path, ename(e) });
                return 2;
            },
        }
    }
    const deadline = sys.nowMs() + 10_000;
    var buf: [512]u8 = undefined;
    while (true) {
        const now = sys.nowMs();
        if (now >= deadline) break;
        var pfd = [_]linux.pollfd{.{ .fd = fd, .events = linux.POLL.IN, .revents = 0 }};
        const pr = linux.poll(&pfd, 1, @intCast(@min(deadline - now, 1000)));
        if (linux.errno(pr) != .SUCCESS or pr == 0) continue;
        const got = linux.recvfrom(fd, &buf, buf.len, linux.MSG.DONTWAIT, null, null);
        switch (linux.errno(got)) {
            .SUCCESS => {},
            .AGAIN, .INTR => continue,
            else => |e| {
                sys.err("--update: reading the answer answered {s}; the update was sent and may or may not have been applied", .{ename(e)});
                return 2;
            },
        }
        const answer = buf[0..got];
        sys.writeAll(1, answer);
        sys.writeAll(1, "\n");
        if (std.mem.startsWith(u8, answer, "applied") or std.mem.startsWith(u8, answer, "unchanged")) return 0;
        if (std.mem.startsWith(u8, answer, "rejected")) return 1;
        sys.err("--update: the answer is not one zl4 gives; the update may or may not have been applied", .{});
        return 2;
    }
    sys.err("--update: no answer from {s} within 10 s; the update was sent and may or may not have been applied; read the running zl4's zl4_policy_generation and the routes it serves, not its log alone, which may not have been read", .{socket_path});
    return 2;
}

// ---------------------------------------------------------------------------
// tests (Plan / Admission: the same compile and the same selection workers use)
// ---------------------------------------------------------------------------

const testing = std.testing;
const pool = @import("pool.zig");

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

    fn pol(self: *Fixture) *upstream.Policy {
        return self.groups[0].policy.?;
    }

    fn submitText(self: *Fixture, text: []const u8, reply: *Reply) Verdict {
        return apply(&self.cfg, self.pol(), text, 0, .{ .cpus = 4 }, reply);
    }

    /// The backend new work on listener `lid` gets, through a worker's own
    /// selector, as the data path picks.
    fn picks(self: *Fixture, lid: usize) !u16 {
        var sel: upstream.Selector = .{};
        try sel.init(&self.groups[lid]);
        defer sel.deinit();
        var rng = pool.Rng.init(7);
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

const policy_b = blk: {
    @setEvalBranchQuota(100_000);
    const t = replaced("  server 127.0.0.1:9001\n  server 127.0.0.1:9002 assign=off", "  server 127.0.0.1:9001 assign=off\n  server 127.0.0.1:9002");
    const i = std.mem.find(u8, t, "  server 127.0.0.1:9101\n  server 127.0.0.1:9102 assign=off").?;
    const old = "  server 127.0.0.1:9101\n  server 127.0.0.1:9102 assign=off";
    break :blk t[0..i] ++ "  server 127.0.0.1:9101 assign=off\n  server 127.0.0.1:9102" ++ t[i + old.len ..];
};

test "an identical update publishes nothing and keeps the generation" {
    var fx: Fixture = undefined;
    try fx.init();
    defer fx.deinit();
    var r = Reply{};
    try testing.expectEqual(Verdict.unchanged, fx.submitText(base_text, &r));
    try testing.expectEqual(@as(u64, 1), fx.pol().generation());
    try testing.expectEqual(@as(u16, 0), try fx.picks(0));
}

test "one update moves new assignments on every listener it changes, in one generation" {
    var fx: Fixture = undefined;
    try fx.init();
    defer fx.deinit();
    var r = Reply{};
    try testing.expectEqual(@as(u16, 0), try fx.picks(0));
    try testing.expectEqual(@as(u16, 0), try fx.picks(1));
    try testing.expectEqual(Verdict.applied, fx.submitText(policy_b, &r));
    try testing.expectEqualStrings("applied generation=2", r.text());
    try testing.expectEqual(@as(u64, 2), fx.pol().generation());
    try testing.expectEqual(@as(u16, 1), try fx.picks(0));
    try testing.expectEqual(@as(u16, 1), try fx.picks(1));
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
        .{ .text = replaced("127.0.0.1:7002 {", "127.0.0.1:7002 {\n  max_source_ports 100"), .says = "listeners[1].max_source_ports differs" },
        .{ .text = replaced("127.0.0.1:7002 {", "127.0.0.1:7002 {\n  health on\n  health_min_checks 1"), .says = "listeners[1].health.enabled differs" },
        .{ .text = base_text ++ "\nlisten udp 127.0.0.1:7009 {\n  server 127.0.0.1:9109\n}\n", .says = "listeners (count 2 -> 3)" },
        .{ .text = replaced("  server 127.0.0.1:9102 assign=off\n", ""), .says = "listeners[1].servers (count 2 -> 1)" },
        .{ .text = replaced("workers 1", "workers 1\nlog debug"), .says = "log_level differs" },
        .{ .text = base_text[0 .. base_text.len - 20], .says = "does not parse" },
        .{ .text = replaced("127.0.0.1:9101", "127.0.0.1:9101 assign=off"), .says = "the plan refused" },
        // A valid change on listener 0 with an unsupported one on listener 1.
        .{ .text = replaced("  server 127.0.0.1:9001\n  server 127.0.0.1:9002 assign=off", "  server 127.0.0.1:9001 assign=off\n  server 127.0.0.1:9002") ++ "\nlisten udp 127.0.0.1:7009 {\n  server 127.0.0.1:9109\n}\n", .says = "listeners (count 2 -> 3)" },
    };
    @setEvalBranchQuota(100_000);
    const before = sys.level;
    for (cases) |c| {
        var r = Reply{};
        try testing.expectEqual(Verdict.rejected, fx.submitText(c.text, &r));
        if (std.mem.find(u8, r.text(), c.says) == null) {
            std.debug.print("reply: {s}\nwanted: {s}\n", .{ r.text(), c.says });
            return error.TestUnexpectedResult;
        }
        try testing.expectEqual(@as(u64, 1), fx.pol().generation());
        try testing.expectEqual(@as(u16, 0), try fx.picks(0));
        try testing.expectEqual(@as(u16, 0), try fx.picks(1));
    }
    // Parsing a candidate, `log debug` included, never touched the level.
    try testing.expectEqual(before, sys.level);
}

test "parsing records log without applying it" {
    const before = sys.level;
    var c = try config.parse(testing.allocator, "log debug\n" ++ base_text);
    defer c.deinit();
    try testing.expectEqual(sys.Level.debug, c.log_level.?);
    try testing.expectEqual(before, sys.level);
}

test "health and policy are separate: an UP excluded server stays excluded, a DOWN one is not replaced by it" {
    var fx: Fixture = undefined;
    try fx.init();
    defer fx.deinit();
    var r = Reply{};
    try testing.expectEqual(Verdict.applied, fx.submitText(policy_b, &r));
    fx.groups[0].setUp(0, true);
    fx.groups[0].setUp(1, false);
    try testing.expectEqual(@as(u16, 1), try fx.picks(0));
}

test "a comment or a moved line is not a shape change" {
    var fx: Fixture = undefined;
    try fx.init();
    defer fx.deinit();
    var r = Reply{};
    try testing.expectEqual(Verdict.unchanged, fx.submitText("# a comment\n\n" ++ base_text, &r));
}

fn fourServers(buf: *[4]config.Server) void {
    for (buf, 0..) |*sv, i| sv.* = .{ .addr = .{ .family = 2, .port = @intCast(1000 + i) }, .gid = @intCast(i) };
}

test "the writer never overwrites a slot a reader holds, and the reader never waits" {
    var servers: [4]config.Server = undefined;
    fourServers(&servers);
    var pol = try upstream.Policy.init(testing.allocator, &servers);
    defer testing.allocator.free(pol.slots[0].ptr[0 .. 2 * servers.len]);
    const held = pol.acquire(); // generation 1, a worker paused mid-copy
    var next = servers;
    next[0].weight = 5;
    try testing.expectEqual(@as(u64, 2), try pol.publish(&next));
    next[0].weight = 6;
    try testing.expectError(error.SlotBusy, pol.publish(&next));
    try testing.expectEqual(@as(u16, 1), held.weights[0]);
    const fresh = pol.acquire(); // not blocked by the held one
    try testing.expectEqual(@as(u64, 2), fresh.generation);
    try testing.expectEqual(@as(u16, 5), fresh.weights[0]);
    pol.release(fresh);
    pol.release(held);
    try testing.expectEqual(@as(u64, 3), try pol.publish(&next));
}

test "rollback A to B to A: a borrower of B's generation withholds its slot; the next update is refused busy within the bound, counted, and applies once it is released (#180)" {
    var fx: Fixture = undefined;
    try fx.init();
    defer fx.deinit();
    const pol = fx.pol();
    var r = Reply{};
    try testing.expectEqual(Verdict.applied, fx.submitText(policy_b, &r));
    try testing.expectEqualStrings("applied generation=2", r.text());
    // A worker still counted in generation 2 (B): a real borrower.
    const borrower = pol.acquire();
    try testing.expectEqual(@as(u64, 2), borrower.generation);
    // Rollback to A uses the other slot: it never waits for B's borrowers.
    r = .{};
    try testing.expectEqual(Verdict.applied, fx.submitText(base_text, &r));
    try testing.expectEqualStrings("applied generation=3", r.text());
    try testing.expectEqual(@as(u16, 0), try fx.picks(0));
    try testing.expectEqual(@as(u16, 0), try fx.picks(1));
    var s = pol.stats();
    try testing.expectEqual(@as(u64, 3), s.generation);
    try testing.expectEqual(@as(u32, 1), s.borrowers.?.retiring);
    // Another update needs B's slot: refused within the bound, nothing
    // published, counted as busy, not as a shape rejection.
    // 20 ms is the retry budget, not a promised wall time: no timing check.
    r = .{};
    try testing.expectEqual(Verdict.busy, fx.submitText(policy_b, &r));
    if (std.mem.find(u8, r.text(), "rejected generation=3 reason=generation 2 still has 1 borrower") == null) {
        std.debug.print("reply: {s}\n", .{r.text()});
        return error.TestUnexpectedResult;
    }
    try testing.expectEqual(@as(u64, 3), pol.generation());
    try testing.expectEqual(@as(u16, 0), try fx.picks(0));
    s = pol.stats();
    try testing.expectEqual(@as(u64, 1), s.busy);
    try testing.expectEqual(@as(u64, 2), s.applied);
    try testing.expectEqual(@as(u64, 0), s.rejected);
    // The last borrower settles: the slot is reclaimed and the same
    // update applies.
    pol.release(borrower);
    try testing.expectEqual(@as(u32, 0), pol.stats().borrowers.?.retiring);
    r = .{};
    try testing.expectEqual(Verdict.applied, fx.submitText(policy_b, &r));
    try testing.expectEqualStrings("applied generation=4", r.text());
    try testing.expectEqual(@as(u16, 1), try fx.picks(0));
    try testing.expectEqual(@as(u64, 3), pol.stats().applied);
}

test "a selector that keeps serving does not borrow a generation: rollback and the next update apply with every worker's selector alive (#180)" {
    var fx: Fixture = undefined;
    try fx.init();
    defer fx.deinit();
    var sels: [2]upstream.Selector = .{ .{}, .{} };
    for (&sels, 0..) |*sel, i| try sel.init(&fx.groups[i]);
    defer for (&sels) |*sel| sel.deinit();
    var rng = pool.Rng.init(3);
    const texts = [_][]const u8{ policy_b, base_text, policy_b, base_text };
    for (texts, 0..) |t, k| {
        var r = Reply{};
        try testing.expectEqual(Verdict.applied, fx.submitText(t, &r));
        const want: u16 = if (k % 2 == 0) 1 else 0;
        for (&sels) |*sel| try testing.expectEqual(want, sel.pick(&rng, 0, upstream.NO_SERVER).?);
        const s = fx.pol().stats();
        try testing.expectEqual(@as(u32, 0), s.borrowers.?.active);
        try testing.expectEqual(@as(u32, 0), s.borrowers.?.retiring);
    }
    try testing.expectEqual(@as(u64, 5), fx.pol().generation());
}

test "a publication is never seen without its applied count: applied is the generation's own (#180)" {
    var servers: [4]config.Server = undefined;
    fourServers(&servers);
    var pol = try upstream.Policy.init(testing.allocator, &servers);
    defer testing.allocator.free(pol.slots[0].ptr[0 .. 2 * servers.len]);
    var next = servers;
    next[0].weight = 5;
    // Published, and no outcome noted yet (the writer notes after the store).
    try testing.expectEqual(@as(u64, 2), try pol.publish(&next));
    const s = pol.stats();
    try testing.expectEqual(@as(u64, 2), s.generation);
    try testing.expectEqual(@as(u64, 1), s.applied);
}

test "a production selector carries no test-adapter storage (#180)" {
    try testing.expect(upstream.POLICY_HOLD_TEST or @FieldType(upstream.Selector, "held") == void);
}

/// What one reader-writer run saw (#179). Said in full when a check fails.
const OverlapCounts = struct {
    launch_delay_ms: u64,
    reads: u64 = 0,
    first_generation: u64 = 0,
    newest_generation: u64 = 0,
    saw_a: bool = false,
    saw_b: bool = false,
    mixed: u64 = 0,
    wrong_for_generation: u64 = 0,
    published: u64 = 0,
    refused: u64 = 0,
    writer_timed_out: bool = false,
    reader_timed_out: bool = false,
};

/// A writer and a reader that must overlap. The writer starts `launch_delay_ms`
/// after the reader and publishes only once the reader has read; it alternates
/// B (weight 7) and A (weight 1) by its successful publications, so
/// generation g holds B when g is even and A when it is odd. A refusal
/// (SlotBusy) writes nothing and is counted. The reader stops only once it has
/// seen a generation newer than its first and both states, or at a deadline.
/// Every bound is a deadline; both threads end and are joined on every path.
fn overlapScenario(launch_delay_ms: u64) !OverlapCounts {
    var servers: [4]config.Server = undefined;
    fourServers(&servers);
    var pol = try upstream.Policy.init(testing.allocator, &servers);
    defer testing.allocator.free(pol.slots[0].ptr[0 .. 2 * servers.len]);
    var a = servers;
    var b = servers;
    for (&b) |*sv| sv.weight = 7;

    const deadline_ms: u64 = 10_000;
    const Shared = struct {
        reader_started: std.atomic.Value(bool) = .init(false),
        done: std.atomic.Value(bool) = .init(false),
        published: std.atomic.Value(u64) = .init(0),
        refused: std.atomic.Value(u64) = .init(0),
        writer_timed_out: std.atomic.Value(bool) = .init(false),
    };
    const Writer = struct {
        fn run(p: *upstream.Policy, pa: []const config.Server, pb: []const config.Server, sh: *Shared, delay: u64, end_ms: u64) void {
            sys.sleepMs(delay);
            // Wait for the reader to have read: only then is a publication
            // one it can see change.
            while (!sh.reader_started.load(.acquire)) {
                if (sh.done.load(.acquire)) return;
                if (sys.nowMs() > end_ms) {
                    sh.writer_timed_out.store(true, .release);
                    return;
                }
                std.Thread.yield() catch {};
            }
            while (!sh.done.load(.acquire)) {
                if (sys.nowMs() > end_ms) {
                    sh.writer_timed_out.store(true, .release);
                    return;
                }
                const n = sh.published.load(.monotonic);
                // Publication n+1 makes generation n+2: B for an even one.
                _ = p.publish(if (n & 1 == 0) pb else pa) catch {
                    _ = sh.refused.fetchAdd(1, .monotonic);
                    std.Thread.yield() catch {};
                    continue;
                };
                sh.published.store(n + 1, .release);
            }
        }
    };
    var sh = Shared{};
    var c = OverlapCounts{ .launch_delay_ms = launch_delay_ms };
    const end_ms = sys.nowMs() + deadline_ms;
    const t = try std.Thread.spawn(.{}, Writer.run, .{ &pol, &a, &b, &sh, launch_delay_ms, end_ms });
    {
        defer {
            sh.done.store(true, .release);
            t.join();
        }
        while (true) {
            const r = pol.acquire();
            const l0 = r.weights[0..2];
            const l1 = r.weights[2..4];
            const g = r.generation;
            if (l0[0] != l0[1] or l1[0] != l1[1] or l0[0] != l1[0]) c.mixed += 1;
            const want: u16 = if (g % 2 == 0) 7 else 1;
            if (l0[0] != want or l0[1] != want or l1[0] != want or l1[1] != want) c.wrong_for_generation += 1;
            if (l0[0] == 1) c.saw_a = true;
            if (l0[0] == 7) c.saw_b = true;
            pol.release(r);
            if (c.reads == 0) c.first_generation = g;
            c.newest_generation = @max(c.newest_generation, g);
            c.reads += 1;
            if (c.reads == 1) sh.reader_started.store(true, .release);
            if (c.newest_generation > c.first_generation and c.saw_a and c.saw_b and c.reads >= 1000) break;
            if (sys.nowMs() > end_ms) {
                c.reader_timed_out = true;
                break;
            }
        }
    }
    c.published = sh.published.load(.acquire);
    c.refused = sh.refused.load(.acquire);
    c.writer_timed_out = sh.writer_timed_out.load(.acquire);
    return c;
}

test "every listener a reader copies under one acquisition comes from the same publication" {
    // Writer launched with the reader, and well after the reader's first
    // reads (where the earlier fixed-count loop could finish unseen).
    for ([_]u64{ 0, 50 }) |delay| {
        const c = try overlapScenario(delay);
        const ok = c.mixed == 0 and c.wrong_for_generation == 0 and c.published > 0 and
            c.newest_generation > c.first_generation and c.saw_a and c.saw_b and
            !c.reader_timed_out and !c.writer_timed_out and c.newest_generation <= c.published + 1;
        if (!ok) {
            std.debug.print("reader-writer overlap failed: {any}\n", .{c});
            return error.TestUnexpectedResult;
        }
    }
}

test "an update leaves an unrelated listener's round robin where it was, and rebuilds a changed hash table" {
    var servers: [4]config.Server = undefined;
    fourServers(&servers);
    var pol = try upstream.Policy.init(testing.allocator, &servers);
    defer testing.allocator.free(pol.slots[0].ptr[0 .. 2 * servers.len]);
    var states: [4]upstream.ServerState = @splat(.{});
    var hashed = upstream.Group{ .servers = servers[0..2], .state = states[0..2], .balance = .hash, .policy = &pol, .first_gid = 0 };
    var rr = upstream.Group{ .servers = servers[2..4], .state = states[2..4], .balance = .round_robin, .policy = &pol, .first_gid = 2 };
    var hs: upstream.Selector = .{};
    try hs.init(&hashed);
    defer hs.deinit();
    var rs: upstream.Selector = .{};
    try rs.init(&rr);
    defer rs.deinit();
    var rng = pool.Rng.init(3);
    var seq: [6]u16 = undefined;
    for (seq[0..3]) |*x| x.* = rs.pick(&rng, 0, upstream.NO_SERVER).?;
    var to_1: usize = 0;
    for (0..2048) |k| to_1 += @intFromBool(hs.pick(&rng, k, upstream.NO_SERVER).? == 1);
    var next = servers;
    next[1].weight = 200; // the hash listener only
    _ = try pol.publish(&next);
    for (seq[3..]) |*x| x.* = rs.pick(&rng, 0, upstream.NO_SERVER).?;
    try testing.expectEqualSlices(u16, &.{ 0, 1, 0, 1, 0, 1 }, &seq);
    var after_1: usize = 0;
    for (0..2048) |k| after_1 += @intFromBool(hs.pick(&rng, k, upstream.NO_SERVER).? == 1);
    try testing.expect(to_1 > 700 and to_1 < 1350);
    try testing.expect(after_1 > 2000);
}
