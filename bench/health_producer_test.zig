const std = @import("std");
const health = @import("actor_health.zig");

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
