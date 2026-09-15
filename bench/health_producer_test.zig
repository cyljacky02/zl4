const std = @import("std");
const health = @import("actor_health.zig");
test { _ = @import("health_hold_test.zig"); }

test "actual socket operations export retry progress and error without output contamination" {
    if (@import("builtin").os.tag != .linux) return error.SkipZigTest;
    const l = std.os.linux;
    var memory: [16384]u8 align(4096) = @splat(0);
    var journal = health.Journal{ .mem = &memory, .role = "generator", .mode = "rr" };
    health.active = &journal;
    defer health.active = null;
    journal.emit("start", "setup", -1, 0);
    var fds: [2]i32 = undefined;
    try std.testing.expectEqual(l.E.SUCCESS, l.errno(l.socketpair(l.AF.UNIX, l.SOCK.STREAM | l.SOCK.NONBLOCK, 0, &fds)));
    defer for (fds) |fd| { _ = l.close(fd); };
    var bytes: [8]u8 = undefined;
    try std.testing.expectEqual(l.E.AGAIN, l.errno(health.sys.read(fds[0], &bytes, bytes.len)));
    try std.testing.expectEqual(@as(usize, 4), health.sys.write(fds[1], "ping", 4));
    try std.testing.expectEqual(@as(usize, 4), health.sys.read(fds[0], &bytes, bytes.len));
    try std.testing.expectEqual(l.E.BADF, l.errno(health.sys.read(-1, &bytes, bytes.len)));
    journal.emit("finish", "return", -1, 0);
    var cursor: usize = 64;
    var retries: usize = 0;
    var last: ?std.json.Parsed(std.json.Value) = null;
    defer if (last) |p| p.deinit();
    while (try health.nextFrame(&memory, &cursor, health.get(&memory, 24))) |frame| {
        if (last) |p| p.deinit();
        last = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, frame, .{});
        const object = last.?.value.object;
        if (std.mem.eql(u8, object.get("kind").?.string, "retry")) retries += 1;
    }
    try std.testing.expectEqual(@as(usize, 1), retries);
    const result = last.?.value.object;
    try std.testing.expectEqualStrings("rr", result.get("mode").?.string);
    try std.testing.expectEqual(@as(i64, 4), result.get("sent").?.integer);
    try std.testing.expectEqual(@as(i64, 4), result.get("received").?.integer);
    try std.testing.expectEqual(@as(i64, 1), result.get("errors").?.object.get("read").?.integer);
}

test "leading health option preserves mode and leaves legacy arguments untouched" {
    const options = try health.parseLeading(&.{ "--health-journal", "journal", "rr", "9000", "16" });
    try std.testing.expectEqualStrings("journal", options.path.?);
    try std.testing.expectEqualStrings("rr", options.mode);
    try std.testing.expectEqual(@as(usize, 3), options.consumed);
    const legacy = try health.parseLeading(&.{ "rr", "9000", "--health-journal" });
    try std.testing.expect(legacy.path == null);
    try std.testing.expectEqual(@as(usize, 1), legacy.consumed);
    try std.testing.expectError(error.HealthArguments, health.parseLeading(&.{"--health-journal", "journal"}));
    try std.testing.expectError(error.HealthArguments, health.parseLeading(&.{"--health-journal", "", "rr"}));
}

test "a cadence bounds publication without eliding what a snapshot cannot recover" {
    if (@import("builtin").os.tag != .linux) return error.SkipZigTest;
    var memory: [1 << 20]u8 align(4096) = @splat(0);
    // An hour of cadence and no sleeping, so no runner stall can turn an
    // elided frame into a published one and make this flake. Every elidable
    // frame after `start` must be suppressed and every unelidable one kept.
    var journal = health.Journal{ .mem = &memory, .role = "generator", .mode = "rr",
                                  .period_ns = 3_600_000_000_000 };
    journal.emit("start", "setup", -1, 0);
    for (0..500) |_| {
        journal.emit("wait_enter", "epoll", -1, 0);
        journal.emit("wait_leave", "epoll", -1, 0);
        journal.emit("operation", "read", 3, 64);
        journal.emit("retry", "read", 3, -11);
        journal.emit("state", "workload", -1, 0);
    }
    journal.emit("operation", "write", 3, -32);
    journal.emit("error", "workload", -1, 0);
    journal.emit("finish", "return", -1, 0);

    // `start` opens the cadence; the 2500 elidable frames that follow all
    // fall inside one period and none of them is published. What survives is
    // exactly the set a later cumulative snapshot could not have recovered.
    // Each frame is compared inside the loop: the parsed value owns its
    // strings and they do not outlive its arena.
    const expected = [_][]const u8{ "start", "operation", "error", "finish" };
    var cursor: usize = 64;
    const end = health.get(&memory, 24);
    var count: usize = 0;
    var last_suppressed: i64 = -1;
    while (try health.nextFrame(&memory, &cursor, end)) |bytes| {
        const parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, bytes, .{});
        defer parsed.deinit();
        const row = parsed.value.object;
        try std.testing.expectEqual(@as(i64, 2), row.get("version").?.integer);
        try std.testing.expectEqual(@as(i64, 3_600_000_000_000), row.get("period_ns").?.integer);
        try std.testing.expect(count < expected.len);
        try std.testing.expectEqual(@as(i64, @intCast(count + 1)), row.get("sequence").?.integer);
        try std.testing.expectEqualStrings(expected[count], row.get("kind").?.string);
        const suppressed = row.get("suppressed").?.integer;
        try std.testing.expect(suppressed >= last_suppressed);
        last_suppressed = suppressed;
        count += 1;
    }
    try std.testing.expectEqual(@as(usize, 4), count);
    try std.testing.expectEqual(@as(u64, 2500), journal.suppressed);
}

test "an elided wait still states itself on the next published frame" {
    if (@import("builtin").os.tag != .linux) return error.SkipZigTest;
    var memory: [1 << 20]u8 align(4096) = @splat(0);
    var journal = health.Journal{ .mem = &memory, .role = "generator", .mode = "rr",
                                  .period_ns = 3_600_000_000_000 };
    journal.emit("start", "setup", -1, 0);
    journal.emit("wait_enter", "epoll", -1, 0); // elided: inside the cadence
    journal.emit("error", "workload", -1, 0);   // unelidable, and inside the wait
    var cursor: usize = 64;
    const end = health.get(&memory, 24);
    var count: usize = 0;
    var saw_wait_state_on_the_error = false;
    while (try health.nextFrame(&memory, &cursor, end)) |bytes| {
        const parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, bytes, .{});
        defer parsed.deinit();
        const row = parsed.value.object;
        const kind = row.get("kind").?.string;
        const waiting: ?[]const u8 = switch (row.get("waiting").?) {
            .string => |s| s,
            else => null,
        };
        if (count == 0) {
            try std.testing.expectEqualStrings("start", kind);
            try std.testing.expect(waiting == null);
        } else {
            try std.testing.expectEqualStrings("error", kind);
            try std.testing.expectEqualStrings("epoll", waiting.?);
            saw_wait_state_on_the_error = true;
        }
        count += 1;
    }
    try std.testing.expectEqual(@as(usize, 2), count);
    try std.testing.expect(saw_wait_state_on_the_error);
}

test "a release byte buffered behind a closed write end still releases the gate" {
    if (@import("builtin").os.tag != .linux) return error.SkipZigTest;
    var memory: [16384]u8 align(4096) = @splat(0);
    var journal = health.Journal{ .mem = &memory, .role = "generator", .mode = "rr" };
    health.active = &journal;
    defer health.active = null;
    // Exactly what `runner.release_generators` does: write the byte, then drop
    // the write end before the reader has been scheduled. Treating the HUP as
    // EOF here killed all three generators inside the first 100 ms of the row
    // on run 6 (+66.5, +78.4, +82.7 ms) and the first 40 ms on run 5 (+24,
    // +28, +37 ms). The gate is a pipe, so it is written with `l.write`: the
    // instrumented `sys` facade is for network operations and would append a
    // frame to the journal this test asserts on.
    const l = std.os.linux;
    var released: [2]i32 = undefined;
    try std.testing.expectEqual(l.E.SUCCESS, l.errno(l.pipe2(&released, .{})));
    defer _ = l.close(released[0]);
    try std.testing.expectEqual(@as(usize, 1), l.write(released[1], "G", 1));
    _ = l.close(released[1]);
    try health.waitGate(released[0], 1000);
    try std.testing.expectEqual(@as(u64, 0), journal.errors.workload);
    // A closed write end with nothing buffered is still EOF, and still counts.
    var empty: [2]i32 = undefined;
    try std.testing.expectEqual(l.E.SUCCESS, l.errno(l.pipe2(&empty, .{})));
    defer _ = l.close(empty[0]);
    _ = l.close(empty[1]);
    try std.testing.expectError(error.MeasurementGateEof, health.waitGate(empty[0], 1000));
    try std.testing.expectEqual(@as(u64, 1), journal.errors.workload);
}
