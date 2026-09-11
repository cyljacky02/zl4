const std = @import("std");

pub const Identity = struct { pid: u32, tid: u32, starttime: u64 };
pub const Snapshot = struct {
    identity: Identity,
    before_ns: i128,
    after_ns: i128,
    uid: ?u32 = null,
    gid: ?u32 = null,
    affinity: ?[]u8 = null,
    errors: []const []const u8 = &.{},
    processor_last_observed: bool = true,
};

/// Parse /proc/[pid]/stat without being confused by parentheses in comm.
pub fn parseStat(line: []const u8, pid: u32, tid: u32) !Identity {
    const close = std.mem.lastIndexOfScalar(u8, line, ')') orelse return error.MalformedStat;
    if (close + 2 > line.len) return error.MalformedStat;
    var it = std.mem.tokenizeScalar(u8, line[close + 2 ..], ' ');
    _ = it.next() orelse return error.MalformedStat; // state, field 3
    var field: usize = 4;
    while (field < 22) : (field += 1) _ = it.next() orelse return error.MalformedStat;
    const start = try std.fmt.parseInt(u64, it.next() orelse return error.MalformedStat, 10);
    return .{ .pid = pid, .tid = tid, .starttime = start };
}

pub fn sameIdentity(a: Identity, b: Identity) bool {
    return a.pid == b.pid and a.tid == b.tid and a.starttime == b.starttime;
}

/// External, last-observed snapshot. It deliberately does not claim interval health.
pub fn snapshot(allocator: std.mem.Allocator, pid: u32, tids: []const u32) ![]Snapshot {
    var out = try allocator.alloc(Snapshot, tids.len);
    errdefer allocator.free(out);
    for (tids, 0..) |tid, i| {
        const stat_path = try std.fmt.allocPrint(allocator, "/proc/{d}/task/{d}/stat", .{ pid, tid });
        defer allocator.free(stat_path);
        const before = std.time.nanoTimestamp();
        const data = std.fs.cwd().readFileAlloc(allocator, stat_path, 64 * 1024) catch |e| {
            out[i] = .{ .identity = .{ .pid = pid, .tid = tid, .starttime = 0 }, .before_ns = before, .after_ns = std.time.nanoTimestamp(), .errors = &.{@errorName(e)} };
            continue;
        };
        defer allocator.free(data);
        const id = parseStat(data, pid, tid) catch .{ .pid = pid, .tid = tid, .starttime = 0 };
        out[i] = .{ .identity = id, .before_ns = before, .after_ns = std.time.nanoTimestamp() };
    }
    return out;
}

test "stat parser handles parentheses and identity reuse" {
    const a = try parseStat("12 (worker (x)) S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20", 12, 12);
    try std.testing.expectEqual(@as(u64, 19), a.starttime);
    try std.testing.expect(!sameIdentity(a, .{ .pid = 12, .tid = 12, .starttime = 21 }));
}

test "linux observes self task" {
    if (@import("builtin").os.tag != .linux) return;
    const pid: u32 = @intCast(std.os.linux.getpid());
    const rows = try snapshot(std.testing.allocator, pid, &.{pid});
    defer std.testing.allocator.free(rows);
    try std.testing.expect(rows[0].identity.starttime != 0);
    try std.testing.expect(rows[0].processor_last_observed);
}
