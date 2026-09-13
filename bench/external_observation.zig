//! External task-stat observations only: not scheduling intervals, health,
//! creator attestation, namespace evidence, or surviving notification history.
const std = @import("std");
const linux = std.os.linux;
pub const Identity = struct { pid: u32, tid: u32, starttime: u64 };
pub const Stat = struct { identity: Identity, processor: i32 };
pub const Snapshot = struct {
    pid: u32,
    tid: u32,
    identity: ?Identity = null,
    processor_last_observed: ?i32 = null,
    before_ns: u64,
    after_ns: u64,
    failure: ?[]const u8 = null,
};

/// Field 22 is starttime; field 39 is last-executed CPU, not a live CPU sample.
/// comm may contain spaces, newlines and closing parentheses.
pub fn parseStat(line: []const u8, pid: u32, tid: u32) !Stat {
    const open = std.mem.indexOf(u8, line, " (") orelse return error.MalformedStat;
    const close = std.mem.lastIndexOfScalar(u8, line, ')') orelse return error.MalformedStat;
    if (close <= open or close + 2 >= line.len or line[close + 1] != ' ') return error.MalformedStat;
    const observed_tid = try std.fmt.parseInt(u32, line[0..open], 10);
    if (observed_tid != tid or pid == 0 or tid == 0) return error.IdentityMismatch;
    var it = std.mem.tokenizeAny(u8, line[close + 2 ..], " \t\n");
    const state = it.next() orelse return error.MalformedStat;
    if (state.len != 1 or std.mem.indexOfScalar(u8, "RSDZTWtXxKPI", state[0]) == null) return error.MalformedStat;
    var start: u64 = 0;
    var cpu: i32 = -1;
    for (4..40) |field| {
        const value = it.next() orelse return error.MalformedStat;
        if (field == 22) start = try std.fmt.parseInt(u64, value, 10);
        if (field == 39) cpu = try std.fmt.parseInt(i32, value, 10);
    }
    return .{ .identity = .{ .pid = pid, .tid = tid, .starttime = start }, .processor = cpu };
}
pub fn sameIdentity(a: Identity, b: Identity) bool {
    return a.pid == b.pid and a.tid == b.tid and a.starttime == b.starttime;
}
fn now() !u64 {
    var ts: linux.timespec = undefined;
    if (linux.errno(linux.clock_gettime(.MONOTONIC, &ts)) != .SUCCESS or ts.sec < 0 or ts.nsec < 0 or ts.nsec >= 1_000_000_000) return error.ClockUnavailable;
    return std.math.add(u64, try std.math.mul(u64, @intCast(ts.sec), 1_000_000_000), @intCast(ts.nsec));
}
fn readStat(pid: u32, tid: u32) !Stat {
    var path: [128]u8 = undefined;
    const name = try std.fmt.bufPrintZ(&path, "/proc/{d}/task/{d}/stat", .{ pid, tid });
    const opened = linux.openat(linux.AT.FDCWD, name, .{ .ACCMODE = .RDONLY, .CLOEXEC = true, .NOFOLLOW = true }, 0);
    if (linux.errno(opened) != .SUCCESS) return error.StatOpenFailed;
    const fd: i32 = @intCast(opened);
    defer _ = linux.close(fd);
    var buffer: [4096]u8 = undefined;
    var used: usize = 0;
    while (used < buffer.len) {
        const rc = linux.read(fd, buffer[used..].ptr, buffer.len - used);
        switch (linux.errno(rc)) {
            .SUCCESS => if (rc == 0) return parseStat(buffer[0..used], pid, tid) else {
                used += rc;
            },
            .INTR => continue,
            else => return error.StatReadFailed,
        }
    }
    return error.StatTooLarge;
}
/// Two task-stat reads bracket each observation; a changed identity is rejected.
/// PID/TID are relative to this procfs view. There is no host/boot attestation.
pub fn snapshot(allocator: std.mem.Allocator, pid: u32, tids: []const u32) ![]Snapshot {
    if (@import("builtin").os.tag != .linux) return error.UnsupportedPlatform;
    const out = try allocator.alloc(Snapshot, tids.len);
    errdefer allocator.free(out);
    for (tids, out) |tid, *row| {
        row.* = .{ .pid = pid, .tid = tid, .before_ns = try now(), .after_ns = 0 };
        observe(row) catch |err| {
            row.failure = @errorName(err);
        };
        row.after_ns = try now();
        if (row.after_ns < row.before_ns) return error.ClockRegression;
    }
    return out;
}
fn observe(row: *Snapshot) !void {
    const first = try readStat(row.pid, row.tid);
    const second = try readStat(row.pid, row.tid);
    if (!sameIdentity(first.identity, second.identity)) return error.IdentityChanged;
    row.identity = second.identity;
    row.processor_last_observed = second.processor;
}

fn statFixture(buffer: []u8) ![]const u8 {
    var w = std.Io.Writer.fixed(buffer);
    try w.writeAll("12 (worker ) (x)\n) S");
    for (4..40) |field| try w.print(" {d}", .{if (field == 22) @as(u64, 123456) else if (field == 39) @as(u64, 7) else @as(u64, 0)});
    return w.buffered();
}
test "task stat parses field identities and last CPU with complex comm" {
    var buf: [1024]u8 = undefined;
    const text = try statFixture(&buf);
    const a = try parseStat(text, 11, 12);
    try std.testing.expectEqual(@as(u64, 123456), a.identity.starttime);
    try std.testing.expectEqual(@as(i32, 7), a.processor);
    try std.testing.expect(!sameIdentity(a.identity, .{ .pid = 11, .tid = 12, .starttime = 123457 }));
    try std.testing.expectError(error.IdentityMismatch, parseStat(text, 11, 13));
    try std.testing.expectError(error.MalformedStat, parseStat("12 (short) S 1 2", 11, 12));
}
test "Linux task observations execute and preserve unavailable sources" {
    if (@import("builtin").os.tag != .linux) return error.SkipZigTest;
    const pid: u32 = @intCast(linux.getpid());
    const tid: u32 = @intCast(linux.gettid());
    const rows = try snapshot(std.testing.allocator, pid, &.{ tid, 0 });
    defer std.testing.allocator.free(rows);
    try std.testing.expect(rows[0].failure == null);
    try std.testing.expect(rows[0].identity != null);
    try std.testing.expectEqual(tid, rows[0].identity.?.tid);
    try std.testing.expect(rows[0].processor_last_observed != null);
    try std.testing.expect(rows[0].after_ns >= rows[0].before_ns);
    try std.testing.expect(rows[1].failure != null);
    try std.testing.expect(rows[1].identity == null);
    try std.testing.expect(rows[1].processor_last_observed == null);
}
