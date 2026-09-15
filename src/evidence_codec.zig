//! Portable, lossless Record payload only; not live framing or lifecycle validation.
const std = @import("std");
const evidence = @import("evidence.zig");
pub const Record = evidence.Record;

// Explicit version-1 schema: reflection verifies these lists, never extends them.
const kinds = [_][]const u8{
    "ring_setup_attempt",     "worker_ready",          "send_selected",      "send_completed",
    "notification_completed", "notification_released", "pause_requested",    "receive_cancel_submitted",
    "receive_after_pause",    "worker_stopped",        "worker_init_failed", "completion",
    "cancel_requested",       "cancel_submit_failed",  "cancel_submitted",   "cancel_completed",
    "connection_free",        "buffer_owned",          "buffer_released",    "buffer_release_deferred",
    "buffer_pinned",          "buffer_unpinned",       "chain_released",     "intake_copied",
    "reference_acquired",     "reference_released",    "send_state_settled",
};
const event_schema = .{
    .{ "kind", evidence.Kind },             .{ "snapshot_id", ?u8 },
    .{ "limit_read", ?evidence.LimitRead }, .{ "opcode", ?evidence.Opcode },
    .{ "payload_bytes", ?u32 },             .{ "whole_chain_bytes", ?u32 },
    .{ "refs", ?u16 },                      .{ "zc_pending", ?u8 },
    .{ "zc_failed", ?u8 },                  .{ "connection", ?u32 },
    .{ "generation", ?u16 },                .{ "direction", ?u1 },
    .{ "slot", ?u8 },                       .{ "user_data", ?u64 },
    .{ "target_user_data", ?u64 },          .{ "cause_sequence", ?u64 },
    .{ "result", ?i32 },                    .{ "cqe_flags", ?u32 },
    .{ "buffer_id", ?u16 },                 .{ "ownership", ?evidence.Ownership },
    .{ "partial_prefix_bytes", ?u32 },      .{ "pin_count", ?u8 },
    .{ "zc_pin", ?u8 },                     .{ "intake", ?evidence.Census },
};
fn guardFields(comptime T: type, comptime schema: anytype) void {
    const fields = std.meta.fields(T);
    if (fields.len != schema.len) @compileError("codec v1 field count drift: " ++ @typeName(T));
    for (fields, schema) |field, spec| {
        if (!std.mem.eql(u8, field.name, spec[0]) or field.type != spec[1])
            @compileError("codec v1 field drift: " ++ @typeName(T));
    }
}
fn guardEnum(comptime T: type, comptime names: []const []const u8) void {
    const info = @typeInfo(T).@"enum";
    if (!info.is_exhaustive or info.fields.len != names.len) @compileError("codec v1 enum drift");
    for (info.fields, names, 0..) |field, name, code| {
        if (!std.mem.eql(u8, field.name, name) or field.value != code) @compileError("codec v1 enum code drift");
    }
}
comptime {
    guardEnum(evidence.Kind, &kinds);
    guardEnum(evidence.Opcode, &.{ "send", "sendmsg", "send_zc", "sendmsg_zc" });
    guardEnum(evidence.Ownership, &.{ "ring", "queued", "zc_held", "partial_prefix" });
    guardFields(Record, .{ .{ "worker", u32 }, .{ "sequence", u64 }, .{ "monotonic_ns", ?u64 }, .{ "event", evidence.Event } });
    guardFields(evidence.Event, event_schema);
    guardFields(evidence.Census, .{ .{ "copied", u16 }, .{ "held", u32 }, .{ "unpublished", u16 }, .{ "cq_ready", u32 }, .{ "bundles", bool } });
    const limits = std.meta.fields(evidence.LimitRead);
    if (limits.len != 3) @compileError("codec v1 LimitRead drift");
    guardEnum(std.meta.Tag(evidence.LimitRead), &.{ "unknown", "failure", "values" });
    if (limits[0].type != void or limits[1].type != u16) @compileError("codec v1 LimitRead payload drift");
    guardFields(limits[2].type, .{ .{ "soft", u64 }, .{ "hard", u64 } });
}

fn maxValueBytes(comptime T: type) usize {
    return switch (@typeInfo(T)) {
        .int => (@bitSizeOf(T) + 7) / 8,
        .@"enum", .bool => 1,
        .@"struct" => blk: {
            var n: usize = 0;
            for (std.meta.fields(T)) |field| n += maxValueBytes(field.type);
            break :blk n;
        },
        .@"union" => blk: {
            var n: usize = 0;
            for (std.meta.fields(T)) |field| n = @max(n, maxValueBytes(field.type));
            break :blk 1 + n;
        },
        .void => 0,
        else => @compileError("unsupported codec type"),
    };
}
pub const min_size = 1 + 1 + maxValueBytes(u32) + maxValueBytes(u32) + maxValueBytes(u64);
pub const max_size = blk: {
    var n: usize = min_size + maxValueBytes(u64);
    for (event_schema, 0..) |field, index| {
        if (index != 0) n += maxValueBytes(@typeInfo(field[1]).optional.child);
    }
    break :blk n;
};
comptime {
    if (min_size != 18 or max_size != 119) @compileError("codec v1 size drift");
}

/// Writes one payload into borrowed storage. ShortOutput may leave a partial
/// prefix in out; no allocation, I/O, framing, or lifecycle interpretation.
pub fn encode(record: Record, out: []u8) ![]const u8 {
    var w = Writer{ .bytes = out };
    try w.int(u8, 1);
    try w.int(u8, @intCast(@intFromEnum(record.event.kind)));
    var mask: u32 = if (record.monotonic_ns != null) 0x80000000 else 0;
    inline for (event_schema, 0..) |field, index| {
        if (index != 0) {
            if (@field(record.event, field[0]) != null) mask |= @as(u32, 1) << (index - 1);
        }
    }
    try w.int(u32, mask);
    try w.int(u32, record.worker);
    try w.int(u64, record.sequence);
    if (record.monotonic_ns) |ns| try w.int(u64, ns);
    inline for (event_schema, 0..) |field, index| {
        if (index != 0) {
            if (@field(record.event, field[0])) |value| try w.value(@TypeOf(value), value);
        }
    }
    return out[0..w.pos];
}
/// Requires exactly one complete payload; returns an owned value, not a view.
pub fn decode(payload: []const u8) !Record {
    var r = Reader{ .bytes = payload };
    if (try r.int(u8) != 1) return error.UnknownVersion;
    const code = try r.int(u8);
    if (code >= kinds.len) return error.InvalidEnum;
    const kind: evidence.Kind = @enumFromInt(code);
    const mask = try r.int(u32);
    if (mask & 0x7f800000 != 0) return error.InvalidMask;
    const worker = try r.int(u32);
    const sequence = try r.int(u64);
    const ns = if (mask & 0x80000000 != 0) try r.int(u64) else null;
    var event = evidence.Event{ .kind = kind };
    inline for (event_schema, 0..) |field, index| {
        if (index != 0) {
            if (mask & (@as(u32, 1) << (index - 1)) != 0)
                @field(event, field[0]) = try r.value(@typeInfo(field[1]).optional.child);
        }
    }
    if (r.pos != payload.len) return error.TrailingBytes;
    return .{ .worker = worker, .sequence = sequence, .monotonic_ns = ns, .event = event };
}

const Writer = struct {
    bytes: []u8,
    pos: usize = 0,
    fn value(self: *Writer, comptime T: type, v: T) error{ShortOutput}!void {
        if (T == evidence.LimitRead) {
            switch (v) {
                .unknown => try self.int(u8, 0),
                .failure => |errno| {
                    try self.int(u8, 1);
                    try self.int(u16, errno);
                },
                .values => |limits| {
                    try self.int(u8, 2);
                    try self.int(u64, limits.soft);
                    try self.int(u64, limits.hard);
                },
            }
        } else switch (@typeInfo(T)) {
            .int => if (T == u1) try self.int(u8, v) else try self.int(T, v),
            .@"enum" => try self.int(u8, @intCast(@intFromEnum(v))),
            .bool => try self.int(u8, @intFromBool(v)),
            .@"struct" => inline for (std.meta.fields(T)) |field| {
                try self.value(field.type, @field(v, field.name));
            },
            else => @compileError("unsupported codec type"),
        }
    }
    fn int(self: *Writer, comptime T: type, v: T) error{ShortOutput}!void {
        const n = @divExact(@bitSizeOf(T), 8);
        if (self.bytes.len - self.pos < n) return error.ShortOutput;
        std.mem.writeInt(T, self.bytes[self.pos..][0..n], v, .little);
        self.pos += n;
    }
};
const Reader = struct {
    bytes: []const u8,
    pos: usize = 0,
    fn value(self: *Reader, comptime T: type) error{ Truncated, InvalidEnum, InvalidTag, InvalidBoolean, InvalidDirection }!T {
        if (T == evidence.LimitRead) {
            return switch (try self.int(u8)) {
                0 => .unknown,
                1 => .{ .failure = try self.int(u16) },
                2 => .{ .values = .{ .soft = try self.int(u64), .hard = try self.int(u64) } },
                else => error.InvalidTag,
            };
        }
        return switch (@typeInfo(T)) {
            .int => if (T == u1) blk: {
                const v = try self.int(u8);
                if (v > 1) return error.InvalidDirection;
                break :blk @intCast(v);
            } else try self.int(T),
            .bool => switch (try self.int(u8)) {
                0 => false,
                1 => true,
                else => error.InvalidBoolean,
            },
            .@"enum" => blk: {
                const v = try self.int(u8);
                if (v >= std.meta.fields(T).len) return error.InvalidEnum;
                break :blk @enumFromInt(v);
            },
            .@"struct" => blk: {
                var v: T = undefined;
                inline for (std.meta.fields(T)) |field| @field(v, field.name) = try self.value(field.type);
                break :blk v;
            },
            else => @compileError("unsupported codec type"),
        };
    }
    fn int(self: *Reader, comptime T: type) error{Truncated}!T {
        const n = @divExact(@bitSizeOf(T), 8);
        if (self.bytes.len - self.pos < n) return error.Truncated;
        const v = std.mem.readInt(T, self.bytes[self.pos..][0..n], .little);
        self.pos += n;
        return v;
    }
};

test "shared literal goldens pin the actual producer and decoder" {
    // Runtime fixture access keeps `zig test src/evidence_codec.zig` portable:
    // Zig disallows embedding a path outside that command's src module root.
    // Run from the checkout root. No file access exists in either codec API.
    const text = try std.Io.Dir.cwd().readFileAlloc(std.testing.io, "bench/collect/fixtures/evidence_codec_v1.json", std.testing.allocator, .limited(16384));
    defer std.testing.allocator.free(text);
    const Fixture = struct { name: []const u8, hex: []const u8, record: Record };
    const fixtures = try std.json.parseFromSlice([]Fixture, std.testing.allocator, text, .{});
    defer fixtures.deinit();
    const names = [_][]const u8{ "minimal", "zero_time", "unknown_limit", "failed_limit", "full", "census", "infinity_soft_zero_hard" };
    const sizes = [_]usize{ 18, 26, 19, 21, 119, 31, 35 };
    try std.testing.expectEqual(@as(usize, 66), fixtures.value.len);
    for (fixtures.value, 0..) |fixture, index| {
        if (index < names.len) try std.testing.expectEqualStrings(names[index], fixture.name);
        var literal: [119]u8 = undefined;
        var hex: [238]u8 = undefined;
        var n: usize = 0;
        for (fixture.hex) |ch| {
            if (ch == ' ') continue;
            if (n == hex.len) return error.FixtureTooLarge;
            hex[n] = ch;
            n += 1;
        }
        const expected = try std.fmt.hexToBytes(&literal, hex[0..n]);
        if (index < sizes.len) try std.testing.expectEqual(sizes[index], expected.len);
        try std.testing.expect(expected.len >= min_size and expected.len <= max_size);
        var output: [119]u8 = undefined;
        try std.testing.expectEqualSlices(u8, expected, try encode(fixture.record, output[0..expected.len]));
        try std.testing.expectEqualDeep(fixture.record, try decode(expected));
        for (0..expected.len) |cut| {
            try std.testing.expectError(error.Truncated, decode(expected[0..cut]));
            @memset(&output, 0xaa);
            try std.testing.expectError(error.ShortOutput, encode(fixture.record, output[0..cut]));
            for (output[cut..]) |byte| try std.testing.expectEqual(@as(u8, 0xaa), byte);
        }
        var suffixed: [max_size + 1]u8 = undefined;
        @memcpy(suffixed[0..expected.len], expected);
        for (0..256) |suffix| {
            suffixed[expected.len] = @intCast(suffix);
            try std.testing.expectError(error.TrailingBytes, decode(suffixed[0 .. expected.len + 1]));
        }
    }
}

fn roundtrip(record: Record) !void {
    var bytes: [max_size]u8 = undefined;
    try std.testing.expectEqualDeep(record, try decode(try encode(record, &bytes)));
}

test "all kinds and each optional field preserve representable values without lifecycle rules" {
    var record = Record{ .worker = 0, .sequence = 0, .monotonic_ns = null, .event = .{ .kind = .worker_ready } };
    inline for (kinds, 0..) |_, code| {
        record.event.kind = @enumFromInt(code);
        try roundtrip(record);
    }
    inline for (event_schema, 0..) |field, index| {
        if (index != 0) {
            const T = @typeInfo(field[1]).optional.child;
            record.event = .{ .kind = .cancel_submitted };
            if (T == evidence.LimitRead) {
                const limits = [_]evidence.LimitRead{ .unknown, .{ .failure = 0 }, .{ .failure = 65535 }, .{ .values = .{ .soft = 0, .hard = 0 } }, .{ .values = .{ .soft = 0xffffffffffffffff, .hard = 0xffffffffffffffff } } };
                for (limits) |v| {
                    @field(record.event, field[0]) = v;
                    try roundtrip(record);
                }
            } else if (T == evidence.Census) {
                record.event.intake = .{ .copied = 0, .held = 0, .unpublished = 0, .cq_ready = 0, .bundles = false };
                try roundtrip(record);
                record.event.intake = .{ .copied = 12, .held = 34, .unpublished = 56, .cq_ready = 78, .bundles = true };
                try roundtrip(record);
            } else switch (@typeInfo(T)) {
                .int => {
                    for ([_]T{ 0, std.math.minInt(T), std.math.maxInt(T) }) |v| {
                        @field(record.event, field[0]) = v;
                        try roundtrip(record);
                    }
                },
                .@"enum" => {
                    inline for (std.meta.fields(T)) |variant| {
                        @field(record.event, field[0]) = @enumFromInt(variant.value);
                        try roundtrip(record);
                    }
                },
                else => unreachable,
            }
        }
    }
}

test "reserved masks and all illegal byte discriminants fail closed" {
    const minimal = Record{ .worker = 7, .sequence = 1, .monotonic_ns = null, .event = .{ .kind = .worker_ready } };
    var bytes: [max_size]u8 = undefined;
    _ = try encode(minimal, &bytes);
    for (0..256) |code| {
        bytes[0] = @intCast(code);
        if (code != 1) try std.testing.expectError(error.UnknownVersion, decode(bytes[0..18]));
        bytes[0] = 1;
        bytes[1] = @intCast(code);
        if (code >= 27) try std.testing.expectError(error.InvalidEnum, decode(bytes[0..18]));
        bytes[1] = 1;
    }
    for (23..31) |bit| {
        std.mem.writeInt(u32, bytes[2..6], @as(u32, 1) << @intCast(bit), .little);
        try std.testing.expectError(error.InvalidMask, decode(bytes[0..18]));
    }
    const cases = .{
        .{ @as(u32, 1) << 1, 3, error.InvalidTag, 19 },
        .{ @as(u32, 1) << 2, 4, error.InvalidEnum, 19 },
        .{ @as(u32, 1) << 10, 2, error.InvalidDirection, 19 },
        .{ @as(u32, 1) << 18, 4, error.InvalidEnum, 19 },
        .{ @as(u32, 1) << 22, 2, error.InvalidBoolean, 31 },
    };
    inline for (cases) |case| {
        @memset(bytes[18..], 0);
        std.mem.writeInt(u32, bytes[2..6], case[0], .little);
        for (case[1]..256) |code| {
            bytes[case[3] - 1] = @intCast(code);
            try std.testing.expectError(case[2], decode(bytes[0..case[3]]));
        }
    }
}
