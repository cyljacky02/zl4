//! Owned-launch authority with optional bounded bootstrap IPC, not a durable witness.
//! Requires exclusive ownership of an already delegated, fresh empty domain.
//! Trusted targets must not escape/mutate cgroups or attack same-UID authorities.
//! This is not protection against privileged adversaries, simultaneous authority
//! loss, host failure, or unbounded kernel/scheduler latency.
const std = @import("std");
const linux = std.os.linux;
const builtin = @import("builtin");

pub fn deadline(start: u64, budget: u64) !u64 {
    if (budget == 0) return error.InvalidBudget;
    return std.math.add(u64, start, budget) catch error.DeadlineOverflow;
}

const Observation = struct {
    start_ns: u64 = 0,
    deadline_ns: u64 = 0,
    outcome: []const u8 = "bootstrap",
    kill_attempted: bool = false,
    kill_requested: bool = false, // at least one primary cgroup.kill write succeeded
    kill_failed: bool = false, // any primary write failed, even if a retry succeeded
    subtree_empty: bool = false,
    target_status: ?u32 = null,
};

fn checked(r: usize) !usize {
    if (linux.errno(r) != .SUCCESS) return error.KernelCapabilityOrOperation;
    return r;
}
fn fd(r: usize) !i32 {
    return @intCast(try checked(r));
}
fn now() !u64 {
    var ts: linux.timespec = undefined;
    _ = try checked(linux.clock_gettime(.MONOTONIC, &ts));
    if (ts.sec < 0 or ts.nsec < 0 or ts.nsec >= 1_000_000_000) return error.Clock;
    return std.math.add(u64, try std.math.mul(u64, @intCast(ts.sec), 1_000_000_000), @intCast(ts.nsec));
}
fn arm(end: u64) !i32 {
    const t = try fd(linux.timerfd_create(.MONOTONIC, .{ .CLOEXEC = true, .NONBLOCK = true }));
    errdefer _ = linux.close(t);
    const value: linux.itimerspec = .{ .it_interval = .{ .sec = 0, .nsec = 0 }, .it_value = .{ .sec = @intCast(end / 1_000_000_000), .nsec = @intCast(end % 1_000_000_000) } };
    _ = try checked(linux.timerfd_settime(t, .{ .ABSTIME = true }, &value, null));
    return t;
}
fn pipe() ![2]i32 {
    var p: [2]i32 = undefined;
    _ = try checked(linux.pipe2(&p, .{ .CLOEXEC = true, .NONBLOCK = true }));
    return p;
}
fn byteWrite(f: i32, b: u8) !void {
    var v = b;
    if (try checked(linux.write(f, @ptrCast(&v), 1)) != 1) return error.Protocol;
}
fn byteRead(f: i32, b: u8) !void {
    var v: u8 = 0;
    if (try checked(linux.read(f, @ptrCast(&v), 1)) != 1 or v != b) return error.Protocol;
}
fn killTree(k: i32) bool {
    // The action is first, before any diagnostics, allocation, or disk work.
    while (true) {
        const r = linux.write(k, "1", 1);
        if (linux.errno(r) == .INTR) continue;
        return linux.errno(r) == .SUCCESS and r == 1;
    }
}
fn requestKill(obs: *Observation, k: i32) void {
    obs.kill_attempted = true;
    const succeeded = killTree(k);
    obs.kill_requested = succeeded or obs.kill_requested;
    obs.kill_failed = !succeeded or obs.kill_failed;
}
fn readAt(f: i32, b: []u8) ![]const u8 {
    const n = try checked(linux.pread(f, b.ptr, b.len, 0));
    if (n == b.len) return error.OversizedKernelRecord;
    return b[0..n];
}
fn empty(events: i32) !bool {
    var b: [256]u8 = undefined;
    var lines = std.mem.splitScalar(u8, try readAt(events, &b), '\n');
    var result: ?bool = null;
    while (lines.next()) |line| {
        if (std.mem.startsWith(u8, line, "populated ")) {
            if (result != null) return error.MalformedEvents;
            if (std.mem.eql(u8, line, "populated 0")) result = true else if (std.mem.eql(u8, line, "populated 1")) result = false else return error.MalformedEvents;
        }
    }
    return result orelse error.MalformedEvents;
}
fn openAt(dir: i32, name: [*:0]const u8, flags: linux.O) !i32 {
    return fd(linux.openat(dir, name, flags, 0));
}
// Ready fd is last: expiry and peer death take precedence over success/IPC.
fn waitReady(timer: i32, peer: i32, ready: i32) !void {
    var fds = [_]linux.pollfd{
        .{ .fd = timer, .events = linux.POLL.IN, .revents = 0 },
        .{ .fd = peer, .events = linux.POLL.IN, .revents = 0 },
        .{ .fd = ready, .events = linux.POLL.IN, .revents = 0 },
    };
    while (true) {
        const r = linux.poll(&fds, fds.len, -1);
        if (linux.errno(r) == .INTR) continue;
        _ = try checked(r);
        if (fds[0].revents != 0) return error.Expired;
        if (fds[1].revents != 0) return error.PeerDied;
        if (fds[2].revents != 0) return;
    }
}
fn guardian(k: i32, events: i32, parent: i32, ready: i32, stop: i32, end: u64) noreturn {
    const timer = arm(end) catch {
        _ = killTree(k);
        linux.exit(2);
    };
    byteWrite(ready, 'A') catch {
        _ = killTree(k);
        linux.exit(2);
    };
    waitReady(timer, parent, stop) catch {
        _ = killTree(k);
        linux.exit(2);
    };
    byteRead(stop, 'S') catch {
        _ = killTree(k);
        linux.exit(2);
    };
    // Expected primary shutdown is admissible only after the whole subtree is empty.
    if (!(empty(events) catch false) or (now() catch end) >= end) {
        _ = killTree(k);
        linux.exit(2);
    }
    linux.exit(0);
}
const CloneArgs = extern struct {
    flags: u64 = 0,
    pidfd: u64 = 0,
    child_tid: u64 = 0,
    parent_tid: u64 = 0,
    exit_signal: u64 = 17,
    stack: u64 = 0,
    stack_size: u64 = 0,
    tls: u64 = 0,
    set_tid: u64 = 0,
    set_tid_size: u64 = 0,
    cgroup: u64 = 0,
};
fn launch(init: std.process.Init.Minimal, obs: *Observation) !void {
    obs.start_ns = try now(); // before argument parsing, opening, or forking
    const ignore: linux.Sigaction = .{ .handler = .{ .handler = linux.SIG.IGN }, .mask = linux.sigemptyset(), .flags = 0 };
    _ = try checked(linux.sigaction(.PIPE, &ignore, null));
    var args = std.process.Args.Iterator.init(init.args);
    _ = args.skip();
    if (!std.mem.eql(u8, args.next() orelse "", "--cgroup")) return error.Usage;
    const path = args.next() orelse return error.Usage;
    if (path.len == 0 or path[0] != '/') return error.Usage;
    if (!std.mem.eql(u8, args.next() orelse "", "--budget-ns")) return error.Usage;
    obs.deadline_ns = try deadline(obs.start_ns, try std.fmt.parseInt(u64, args.next() orelse return error.Usage, 10));
    var handoff = false;
    var namespace: ?i32 = null;
    while (true) {
        const option = args.next() orelse return error.Usage;
        if (std.mem.eql(u8, option, "--")) break;
        if (std.mem.eql(u8, option, "--handoff")) {
            if (handoff) return error.Usage;
            handoff = true;
        } else if (std.mem.eql(u8, option, "--namespace-fd")) {
            if (namespace != null) return error.Usage;
            const value = args.next() orelse return error.Usage;
            if (value.len == 0) return error.Usage;
            for (value) |digit| if (digit < '0' or digit > '9') return error.Usage;
            const source = try std.fmt.parseInt(u8, value, 10);
            if (source < 3 or source > 127) return error.Usage;
            namespace = source;
        } else return error.Usage;
    }
    if (namespace) |source| {
        if (!handoff) return error.Usage;
        // NS_GET_NSTYPE: establish a user namespace handle, never accept a
        // caller-supplied writable file as an inherited management capability.
        if (try checked(linux.ioctl(source, 0xb703, 0)) != linux.CLONE.NEWUSER)
            return error.NotUserNamespace;
    }
    var argv: [257:null]?[*:0]const u8 = @splat(null);
    var count: usize = 0;
    while (args.next()) |a| {
        if (count == 256) return error.TooManyArguments;
        argv[count] = a.ptr;
        count += 1;
    }
    if (count == 0 or argv[0].?[0] != '/') return error.AbsoluteExecutableRequired;
    const dir = try openAt(linux.AT.FDCWD, path, .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .NOFOLLOW = true, .CLOEXEC = true });
    defer _ = linux.close(dir);
    // Kernel filesystem identity, not an arbitrary directory with similarly named files.
    // x86_64 Linux statfs ABI: 120 bytes, f_type first.
    var fs: [15]u64 = undefined;
    _ = try checked(linux.syscall2(.fstatfs, @intCast(dir), @intFromPtr(&fs)));
    if (fs[0] != 0x63677270) return error.NotCgroupV2;
    const typ = try openAt(dir, "cgroup.type", .{ .CLOEXEC = true, .NOFOLLOW = true });
    defer _ = linux.close(typ);
    var b: [256]u8 = undefined;
    if (!std.mem.eql(u8, try readAt(typ, &b), "domain\n")) return error.NotDomain;
    const events = try openAt(dir, "cgroup.events", .{ .CLOEXEC = true, .NOFOLLOW = true });
    defer _ = linux.close(events);
    if (!try empty(events)) return error.NotEmpty;
    const stat = try openAt(dir, "cgroup.stat", .{ .CLOEXEC = true, .NOFOLLOW = true });
    defer _ = linux.close(stat);
    const stat_text = try readAt(stat, &b);
    if (!std.mem.startsWith(u8, stat_text, "nr_descendants 0\n") or
        std.mem.indexOf(u8, stat_text, "\nnr_dying_descendants 0\n") == null) return error.NotFreshDomain;
    const k = try openAt(dir, "cgroup.kill", .{ .ACCMODE = .WRONLY, .CLOEXEC = true, .NOFOLLOW = true });
    defer _ = linux.close(k);
    var success = false;
    defer if (!success) {
        requestKill(obs, k);
        obs.subtree_empty = empty(events) catch false;
    };
    const timer = try arm(obs.deadline_ns);
    // Keep the primary timer live through failure cleanup. Process exit closes
    // it only AFTER the direct kill action; natural completion closes it below.
    const parent = try fd(linux.pidfd_open(linux.getpid(), 0));
    defer _ = linux.close(parent);
    var ready = try pipe();
    defer {
        _ = linux.close(ready[0]);
        _ = linux.close(ready[1]);
    }
    var stop = try pipe();
    defer {
        _ = linux.close(stop[0]);
        _ = linux.close(stop[1]);
    }
    const guard_pid = try checked(linux.fork());
    if (guard_pid == 0) {
        _ = linux.close(timer);
        _ = linux.close(ready[0]);
        _ = linux.close(stop[1]);
        _ = linux.close(dir);
        guardian(k, events, parent, ready[1], stop[0], obs.deadline_ns);
    }
    _ = linux.close(ready[1]);
    ready[1] = -1;
    _ = linux.close(stop[0]);
    stop[0] = -1;
    const peer = try fd(linux.pidfd_open(@intCast(guard_pid), 0));
    defer _ = linux.close(peer);
    try waitReady(timer, peer, ready[0]);
    try byteRead(ready[0], 'A');
    var gate = try pipe();
    defer {
        _ = linux.close(gate[0]);
        _ = linux.close(gate[1]);
    }
    // Created after guardian fork: no authority/target can retain a writer.
    // The complete bounded envelope and EOF exist before clone or gate release.
    var envelope: [2]i32 = .{ -1, -1 };
    defer {
        _ = linux.close(envelope[0]);
        _ = linux.close(envelope[1]);
    }
    if (handoff) {
        envelope = try pipe();
        var buffer: [512]u8 = undefined;
        const text = try std.fmt.bufPrint(&buffer, "{{\"version\":1,\"start_ns\":{d},\"deadline_ns\":{d},\"primary_pid\":{d},\"guardian_pid\":{d}}}\n", .{ obs.start_ns, obs.deadline_ns, linux.getpid(), guard_pid });
        if (try checked(linux.write(envelope[1], text.ptr, text.len)) != text.len) return error.Protocol;
        _ = linux.close(envelope[1]);
        envelope[1] = -1;
    }
    var target_fd: i32 = -1;
    var ca: CloneArgs = .{ .flags = linux.CLONE.INTO_CGROUP | linux.CLONE.PIDFD, .pidfd = @intFromPtr(&target_fd), .cgroup = @intCast(dir) };
    const pid = try checked(linux.syscall2(.clone3, @intFromPtr(&ca), @sizeOf(CloneArgs)));
    if (pid == 0) {
        _ = linux.close(gate[1]);
        // Nonblocking gate is waited by poll; all management FDs close before exec.
        var g = [_]linux.pollfd{.{ .fd = gate[0], .events = linux.POLL.IN, .revents = 0 }};
        while (linux.errno(linux.poll(&g, 1, -1)) == .INTR) {}
        byteRead(gate[0], 'G') catch linux.exit(126);
        if ((now() catch obs.deadline_ns) >= obs.deadline_ns) linux.exit(126);
        if (handoff) {
            // Preserve both sources before overwriting either reserved destination.
            // Inherited/opened management FDs may themselves occupy 198/199.
            const envelope_spare = fd(linux.fcntl(envelope[0], linux.F.DUPFD_CLOEXEC, 200)) catch linux.exit(126);
            const namespace_spare = if (namespace) |source|
                fd(linux.fcntl(source, linux.F.DUPFD_CLOEXEC, 200)) catch linux.exit(126)
            else
                null;
            _ = checked(linux.dup2(envelope_spare, 198)) catch linux.exit(126);
            if (namespace_spare) |source| {
                _ = checked(linux.dup2(source, 199)) catch linux.exit(126);
            }
            _ = checked(linux.syscall3(.close_range, 3, 197, 0)) catch linux.exit(126);
            _ = checked(linux.syscall3(.close_range, if (namespace != null) 200 else 199, std.math.maxInt(u32), 0)) catch linux.exit(126);
        } else {
            _ = checked(linux.syscall3(.close_range, 3, std.math.maxInt(u32), 0)) catch linux.exit(126);
        }
        const devnull = openAt(linux.AT.FDCWD, "/dev/null", .{ .ACCMODE = .RDWR }) catch linux.exit(126);
        // Only authority emits stdout observations; targets cannot forge them.
        _ = checked(linux.dup2(devnull, 0)) catch linux.exit(126);
        _ = checked(linux.dup2(devnull, 1)) catch linux.exit(126);
        _ = checked(linux.dup2(devnull, 2)) catch linux.exit(126);
        if (devnull > 2) _ = linux.close(devnull);
        const default_pipe: linux.Sigaction = .{ .handler = .{ .handler = linux.SIG.DFL }, .mask = linux.sigemptyset(), .flags = 0 };
        _ = checked(linux.sigaction(.PIPE, &default_pipe, null)) catch linux.exit(126);
        _ = linux.execve(argv[0].?, &argv, @ptrCast(init.environ.block.slice.ptr));
        linux.exit(127);
    }
    obs.outcome = "authority"; // From here, no failure is a capability skip.
    defer _ = linux.close(target_fd);
    _ = linux.close(gate[0]);
    gate[0] = -1;
    if (try now() >= obs.deadline_ns) {
        requestKill(obs, k);
        obs.outcome = "deadline";
        return error.Expired;
    }
    try byteWrite(gate[1], 'G');
    waitReady(timer, peer, target_fd) catch |err| {
        requestKill(obs, k);
        obs.outcome = if (err == error.Expired) "deadline" else "authority";
        return err;
    };
    var status: u32 = 0;
    _ = try checked(linux.wait4(@intCast(pid), &status, 0, null));
    obs.target_status = status;
    obs.subtree_empty = try empty(events);
    if (!obs.subtree_empty) {
        obs.outcome = "descendants";
        return error.Descendants;
    }
    // Both authorities remain armed until quiescence. Guardian confirms it too.
    try byteWrite(stop[1], 'S');
    var fds = [_]linux.pollfd{
        .{ .fd = timer, .events = linux.POLL.IN, .revents = 0 },
        .{ .fd = peer, .events = linux.POLL.IN, .revents = 0 },
    };
    while (true) {
        const r = linux.poll(&fds, 2, -1);
        if (linux.errno(r) == .INTR) continue;
        _ = try checked(r);
        if (fds[0].revents != 0) {
            requestKill(obs, k);
            obs.outcome = "deadline";
            return error.Expired;
        }
        if (fds[1].revents != 0) break;
    }
    var gs: u32 = 0;
    _ = try checked(linux.wait4(@intCast(guard_pid), &gs, 0, null));
    if (gs != 0) {
        obs.outcome = "authority";
        return error.Guardian;
    }
    if (try now() >= obs.deadline_ns) {
        obs.outcome = "deadline";
        return error.Expired;
    }
    obs.outcome = if (status == 0) "natural" else "target_failed";
    _ = linux.close(timer); // Both authorities have observed subtree quiescence.
    success = true;
}

pub fn main(init: std.process.Init.Minimal) u8 {
    if (builtin.os.tag != .linux or builtin.cpu.arch != .x86_64) return 2;
    var obs: Observation = .{};
    launch(init, &obs) catch |err| {
        // Expiry/authority loss during bootstrap is not unavailable capability.
        if (err == error.Expired) obs.outcome = "deadline";
        if (err == error.PeerDied) obs.outcome = "authority";
    };
    var buf: [512]u8 = undefined;
    const text = std.fmt.bufPrint(&buf, "{{\"version\":1,\"start_ns\":{d},\"deadline_ns\":{d},\"outcome\":\"{s}\",\"kill_attempted\":{},\"kill_requested\":{},\"kill_failed\":{},\"subtree_empty\":{},\"target_status\":{s}}}\n", .{ obs.start_ns, obs.deadline_ns, obs.outcome, obs.kill_attempted, obs.kill_requested, obs.kill_failed, obs.subtree_empty, if (obs.target_status) |v| std.fmt.bufPrint(buf[400..], "{d}", .{v}) catch "null" else "null" }) catch return 2;
    // Bounded, best-effort observation only AFTER actions; never a durable witness.
    const flags = linux.fcntl(1, linux.F.GETFL, 0);
    if (linux.errno(flags) != .SUCCESS) return 2;
    _ = checked(linux.fcntl(1, linux.F.SETFL, flags | 0x800)) catch return 2;
    if ((checked(linux.write(1, text.ptr, text.len)) catch return 2) != text.len) return 2;
    return if (std.mem.eql(u8, obs.outcome, "natural")) 0 else 2;
}

test "owned launch rejects zero and overflowing immutable envelopes" {
    try std.testing.expectError(error.InvalidBudget, deadline(12, 0));
    try std.testing.expectError(error.DeadlineOverflow, deadline(std.math.maxInt(u64), 1));
    try std.testing.expectEqual(@as(u64, 42), try deadline(12, 30));
}
