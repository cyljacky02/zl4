const std = @import("std");
const health = @import("actor_health.zig");
const l = std.os.linux;

test "hold option is explicit unique and distinct from measurement gate" {
    const options = try health.parseLeading(&.{ "--health-journal", "j", "server", "--health-hold-fd", "8", "--measurement-gate-fd", "9", "--health-epoch", "ab" ** 16, "--health-period-ns", "1000000", "9000" });
    try std.testing.expectEqual(@as(?i32, 8), options.hold_fd);
    try std.testing.expectEqual(@as(usize, 11), options.consumed);
    for ([_][]const []const u8{
        &.{ "--health-hold-fd", "8", "server" },
        &.{ "--health-journal", "j", "server", "--health-hold-fd", "-1" },
        &.{ "--health-journal", "j", "server", "--health-hold-fd", "2" },
        &.{ "--health-journal", "j", "server", "--health-hold-fd", "8", "--health-hold-fd", "9" },
        &.{ "--health-journal", "j", "server", "--health-hold-fd", "8", "--measurement-gate-fd", "8" },
    }) |args| try std.testing.expectError(error.HealthArguments, health.parseLeading(args));
}

test "post-work hold publishes cadence until collector closes pipe and preserves actual state" {
    if (@import("builtin").os.tag != .linux) return error.SkipZigTest;
    const mem = try std.posix.mmap(null, 1 << 20, .{ .READ = true, .WRITE = true }, .{ .TYPE = .SHARED, .ANONYMOUS = true }, -1, 0);
    defer std.posix.munmap(mem);
    @memset(mem, 0);
    var pipe: [2]i32 = undefined;
    try std.testing.expectEqual(l.E.SUCCESS, l.errno(l.pipe2(&pipe, .{})));
    try health.validateHoldFd(pipe[0]);
    try std.testing.expectError(error.HealthHoldFd, health.validateHoldFd(pipe[1]));
    var writer_open = true;
    defer if (writer_open) { _ = l.close(pipe[1]); };
    const forked = l.fork();
    try std.testing.expectEqual(l.E.SUCCESS, l.errno(forked));
    if (forked == 0) {
        _ = l.close(pipe[1]);
        var journal = health.Journal{ .mem = @alignCast(mem), .period_ns = 5_000_000, .pending = 7, .requests = 19 };
        health.active = &journal;
        journal.emit("start", "setup", -1, 0);
        health.holdAfterWork(pipe[0]) catch l.exit(11);
        // The hold owns/closes its inherited read fd.
        if (l.errno(l.fcntl(pipe[0], l.F.GETFL, 0)) != .BADF) l.exit(12);
        journal.emit("finish", "return", -1, 0);
        l.exit(0);
    }
    const child: i32 = @intCast(forked);
    _ = l.close(pipe[0]);
    var reaped = false;
    defer if (!reaped) {
        _ = l.kill(child, l.SIG.KILL);
        var status: u32 = 0;
        _ = l.waitpid(child, &status, 0);
    };
    var cursor: usize = 64;
    var frames: usize = 0;
    var waits: usize = 0;
    var first: i64 = 0;
    var last: i64 = 0;
    // A bounded rendezvous on actual publications, not an assumed sleep.
    for (0..1000) |_| {
        const end = @atomicLoad(u64, @as(*u64, @ptrCast(@alignCast(mem.ptr + 24))), .acquire);
        if (end >= 64) while (try health.nextFrame(mem, &cursor, std.mem.littleToNative(u64, end))) |bytes| {
            const parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, bytes, .{});
            defer parsed.deinit();
            const row = parsed.value.object;
            try std.testing.expect(!std.mem.eql(u8, "finish", row.get("kind").?.string));
            try std.testing.expectEqual(@as(i64, 7), row.get("pending").?.integer);
            try std.testing.expectEqual(@as(i64, 19), row.get("requests").?.integer);
            if (std.mem.startsWith(u8, row.get("kind").?.string, "wait_")) {
                try std.testing.expectEqualStrings("post_work", row.get("phase").?.string);
                waits += 1;
            }
            if (frames == 0) first = row.get("at").?.integer;
            last = row.get("at").?.integer;
            frames += 1;
        };
        if (frames >= 4) break;
        const nap = l.timespec{ .sec = 0, .nsec = 5_000_000 };
        _ = l.nanosleep(&nap, null);
    }
    try std.testing.expect(frames >= 4);
    try std.testing.expect(waits > 0);
    try std.testing.expect(last - first >= 15_000_000);
    _ = l.close(pipe[1]);
    writer_open = false;
    // EOF must release, not run to an unrelated deadline.
    var status: u32 = 0;
    for (0..1000) |_| {
        if (l.waitpid(child, &status, l.W.NOHANG) == forked) { reaped = true; break; }
        const nap = l.timespec{ .sec = 0, .nsec = 5_000_000 };
        _ = l.nanosleep(&nap, null);
    }
    try std.testing.expect(reaped);
    try std.testing.expectEqual(@as(u32, 0), status);
}

test "uncommissioned mode is unchanged and bad hold descriptors fail observed" {
    if (@import("builtin").os.tag != .linux) return error.SkipZigTest;
    var mem: [16384]u8 align(4096) = @splat(0);
    var journal = health.Journal{ .mem = &mem };
    health.active = &journal;
    defer health.active = null;
    try health.holdAfterWork(null);
    try std.testing.expectEqual(@as(u64, 0), journal.sequence);
    var pipe: [2]i32 = undefined;
    try std.testing.expectEqual(l.E.SUCCESS, l.errno(l.pipe2(&pipe, .{})));
    _ = l.close(pipe[0]);
    _ = l.close(pipe[1]);
    try std.testing.expectError(error.HealthHoldFd, health.validateHoldFd(pipe[0]));
    try std.testing.expectError(error.HealthHoldFd, health.holdAfterWork(pipe[0]));
    try std.testing.expectEqual(@as(u64, 1), journal.errors.workload);
}
