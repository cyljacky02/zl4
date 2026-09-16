//! Bounded, single-owner transport mechanics, not a concurrent or durable adapter.
const std = @import("std");

pub const header_size = 64;
pub const max_payload = 16384;
pub const max_frame = header_size + max_payload;
pub const Kind = enum(u64) { metadata = 1, snapshot = 2, record = 3, health = 4, summary = 5 };
pub const Descriptor = struct { sequence: u64, logical_start: u64, logical_end: u64 };
pub const Frame = struct { descriptor: Descriptor, kind: Kind, payload: []const u8 };
pub const Error = error{ InvalidLength, InvalidKind, InvalidSequence, Overflow, ShortOutput, InvalidFrame, Checksum, Padding, Faulted, Full, InvalidAck };

pub fn frameSize(kind: Kind, length: u64) Error!usize {
    const maximum: u64 = switch (kind) {
        .record => 119,
        .health => 2048,
        else => max_payload,
    };
    if (length == 0 or length > maximum) return error.InvalidLength;
    return header_size + ((@as(usize, @intCast(length)) + 7) & ~@as(usize, 7));
}

/// One exact frame, with no commit marker. The enclosing adapter must publish
/// logical_end with release ordering only after all frame bytes are copied.
/// Payload/output must not alias. Metadata versioning belongs to that adapter.
pub fn encodeFrame(kind: Kind, sequence: u64, logical_start: u64, payload: []const u8, out: []u8) Error![]const u8 {
    const size = try frameSize(kind, payload.len);
    if (logical_start % 8 != 0) return error.InvalidFrame;
    if (sequence == 0) return error.InvalidSequence;
    _ = std.math.add(u64, logical_start, size) catch return error.Overflow;
    if (out.len < size) return error.ShortOutput;
    std.mem.writeInt(u64, out[0..8], sequence, .little);
    std.mem.writeInt(u64, out[8..16], logical_start, .little);
    std.mem.writeInt(u64, out[16..24], payload.len, .little);
    std.mem.writeInt(u64, out[24..32], @intFromEnum(kind), .little);
    std.crypto.hash.sha2.Sha256.hash(payload, out[32..64], .{});
    @memcpy(out[64..][0..payload.len], payload);
    @memset(out[64 + payload.len .. size], 0);
    return out[0..size];
}

/// Checks one complete frame, not stream continuity, authentication or durability.
pub fn decodeFrame(bytes: []const u8) Error!Frame {
    if (bytes.len < header_size) return error.InvalidFrame;
    const sequence = std.mem.readInt(u64, bytes[0..8], .little);
    if (sequence == 0) return error.InvalidSequence;
    const start = std.mem.readInt(u64, bytes[8..16], .little);
    if (start % 8 != 0) return error.InvalidFrame;
    const length = std.mem.readInt(u64, bytes[16..24], .little);
    const code = std.mem.readInt(u64, bytes[24..32], .little);
    if (code < 1 or code > 5) return error.InvalidKind;
    const kind: Kind = @enumFromInt(code);
    const size = try frameSize(kind, length);
    if (bytes.len != size) return error.InvalidFrame;
    const end = std.math.add(u64, start, size) catch return error.Overflow;
    const payload = bytes[64..][0..@intCast(length)];
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(payload, &digest, .{});
    if (!std.mem.eql(u8, &digest, bytes[32..64])) return error.Checksum;
    for (bytes[64 + payload.len ..]) |byte| if (byte != 0) return error.Padding;
    return .{ .descriptor = .{ .sequence = sequence, .logical_start = start, .logical_end = end }, .kind = kind, .payload = payload };
}

/// Caller owns storage and serializes every call; no concurrent readers here.
/// An ACK is a structural assertion only. External archive ownership, fsync,
/// authentication, release publication and final-prefix witnessing are not supplied.
pub const Ring = struct {
    storage: []u8,
    published: u64 = 0,
    sequence: u64 = 0,
    ack_end: u64 = 0,
    ack_sequence: u64 = 0,
    fault: bool = false,

    pub fn init(storage: []u8) Ring {
        return .{ .storage = storage };
    }

    pub fn append(self: *Ring, kind: Kind, payload: []const u8) Error!Descriptor {
        if (self.fault) return error.Faulted;
        errdefer self.fault = true;
        const size = try frameSize(kind, payload.len);
        const next = std.math.add(u64, self.sequence, 1) catch return error.Overflow;
        const end = std.math.add(u64, self.published, size) catch return error.Overflow;
        if (size > self.storage.len or size > self.storage.len - (self.published - self.ack_end)) return error.Full;
        var scratch: [max_frame]u8 = undefined;
        const bytes = try encodeFrame(kind, next, self.published, payload, &scratch);
        const offset: usize = @intCast(self.published % self.storage.len);
        const first = @min(size, self.storage.len - offset);
        @memcpy(self.storage[offset..][0..first], bytes[0..first]);
        @memcpy(self.storage[0 .. size - first], bytes[first..]);
        const result = Descriptor{ .sequence = next, .logical_start = self.published, .logical_end = end };
        self.sequence = next;
        self.published = end;
        return result;
    }

    fn copy(self: *const Ring, start: u64, out: []u8) void {
        const offset: usize = @intCast(start % self.storage.len);
        const first = @min(out.len, self.storage.len - offset);
        @memcpy(out[0..first], self.storage[offset..][0..first]);
        @memcpy(out[first..], self.storage[0 .. out.len - first]);
    }

    /// Bounded replay into caller scratch; returned bytes borrow out. A start
    /// must name a retained frame. Calls must not race append/acknowledge.
    pub fn copyFrame(self: *const Ring, start: u64, out: []u8) Error![]const u8 {
        if (start < self.ack_end or start >= self.published or self.published - start < header_size) return error.InvalidFrame;
        var header: [header_size]u8 = undefined;
        self.copy(start, &header);
        const code = std.mem.readInt(u64, header[24..32], .little);
        if (code < 1 or code > 5) return error.InvalidKind;
        const size = try frameSize(@enumFromInt(code), std.mem.readInt(u64, header[16..24], .little));
        if (size > self.published - start or size > self.storage.len) return error.InvalidFrame;
        if (out.len < size) return error.ShortOutput;
        self.copy(start, out[0..size]);
        const frame = try decodeFrame(out[0..size]);
        if (frame.descriptor.logical_start != start) return error.InvalidFrame;
        return out[0..size];
    }

    /// Cumulative ACK must terminate exactly at a currently retained frame.
    /// Only an identical last ACK is idempotent, not an older reclaimed ACK.
    pub fn acknowledge(self: *Ring, sequence: u64, logical_end: u64) Error!void {
        if (self.fault) return error.Faulted;
        errdefer self.fault = true;
        if (sequence == self.ack_sequence and logical_end == self.ack_end) return;
        if (sequence <= self.ack_sequence or sequence > self.sequence or logical_end <= self.ack_end or logical_end > self.published) return error.InvalidAck;
        var start = self.ack_end;
        var expected = self.ack_sequence;
        var scratch: [max_frame]u8 = undefined;
        while (start < logical_end) {
            const frame = try decodeFrame(try self.copyFrame(start, &scratch));
            expected = std.math.add(u64, expected, 1) catch return error.Overflow;
            if (frame.descriptor.sequence != expected) return error.InvalidAck;
            start = frame.descriptor.logical_end;
        }
        if (start != logical_end or expected != sequence) return error.InvalidAck;
        self.ack_sequence = sequence;
        self.ack_end = logical_end;
    }
};

test "ring counter exhaustion is sticky and never modifies storage or publication" {
    // Narrow boundary setup: reaching these states by public append would need
    // centuries. Mutate only counters; drive and observe failure through append.
    for ([_]bool{ false, true }) |position_overflow| {
        var storage: [512]u8 = @splat(0x5a);
        var ring = Ring.init(&storage);
        if (position_overflow) {
            ring.published = std.math.maxInt(u64) - 7;
            ring.ack_end = ring.published;
        } else {
            ring.sequence = std.math.maxInt(u64);
            ring.ack_sequence = ring.sequence;
        }
        const before = storage;
        const sequence = ring.sequence;
        const published = ring.published;
        try std.testing.expectError(error.Overflow, ring.append(.record, "x"));
        try std.testing.expectEqualSlices(u8, &before, &storage);
        try std.testing.expectEqual(sequence, ring.sequence);
        try std.testing.expectEqual(published, ring.published);
        try std.testing.expectError(error.Faulted, ring.append(.record, "x"));
    }
}

test "logical frame positions reject unaligned starts in both directions" {
    var bytes: [72]u8 = undefined;
    _ = try encodeFrame(.metadata, 1, 0, "abc", &bytes);
    bytes[8] |= 1;
    try std.testing.expectError(error.InvalidFrame, decodeFrame(&bytes));
    try std.testing.expectError(error.InvalidFrame, encodeFrame(.metadata, 1, 1, "abc", &bytes));
}

test "frame rejects malformed header checksum padding truncation and numeric overflow" {
    var bytes: [max_frame + 1]u8 = undefined;
    _ = try encodeFrame(.metadata, 1, 0, "abc", &bytes);
    for (0..72) |cut| try std.testing.expectError(error.InvalidFrame, decodeFrame(bytes[0..cut]));
    try std.testing.expectError(error.InvalidFrame, decodeFrame(bytes[0..73]));
    bytes[64] ^= 1;
    try std.testing.expectError(error.Checksum, decodeFrame(bytes[0..72]));
    bytes[64] ^= 1;
    bytes[71] = 1;
    try std.testing.expectError(error.Padding, decodeFrame(bytes[0..72]));
    bytes[71] = 0;
    std.mem.writeInt(u64, bytes[24..32], 6, .little);
    try std.testing.expectError(error.InvalidKind, decodeFrame(bytes[0..72]));
    std.mem.writeInt(u64, bytes[24..32], 1, .little);
    std.mem.writeInt(u64, bytes[16..24], std.math.maxInt(u64), .little);
    try std.testing.expectError(error.InvalidLength, decodeFrame(bytes[0..72]));
    std.mem.writeInt(u64, bytes[16..24], 3, .little);
    std.mem.writeInt(u64, bytes[8..16], std.math.maxInt(u64) - 71, .little);
    try std.testing.expectError(error.Overflow, decodeFrame(bytes[0..72]));
    try std.testing.expectError(error.Overflow, encodeFrame(.metadata, 1, std.math.maxInt(u64) - 71, "abc", &bytes));
    try std.testing.expectError(error.InvalidSequence, encodeFrame(.metadata, 0, 0, "abc", &bytes));
    _ = try encodeFrame(.metadata, std.math.maxInt(u64), std.math.maxInt(u64) - 79, "abc", &bytes);
    try std.testing.expectEqual(std.math.maxInt(u64) - 7, (try decodeFrame(bytes[0..72])).descriptor.logical_end);
    std.mem.writeInt(u64, bytes[0..8], 0, .little);
    try std.testing.expectError(error.InvalidSequence, decodeFrame(bytes[0..72]));
    var payload: [max_payload + 1]u8 = @splat(0x5a);
    for ([_]Kind{ .metadata, .snapshot, .record, .health, .summary }) |kind| {
        const limit: usize = switch (kind) {
            .record => 119,
            .health => 2048,
            else => 16384,
        };
        _ = try decodeFrame(try encodeFrame(kind, 1, 0, payload[0..limit], &bytes));
        try std.testing.expectError(error.InvalidLength, encodeFrame(kind, 1, 0, payload[0 .. limit + 1], &bytes));
        try std.testing.expectError(error.InvalidLength, encodeFrame(kind, 1, 0, "", &bytes));
    }
}

test "future regressing and conflicting ACKs fault without reclaiming" {
    for ([_][2]u64{ .{ 3, 216 }, .{ 1, 71 }, .{ 2, 72 }, .{ 0, 0 }, .{ 1, 144 } }) |bad| {
        var storage: [216]u8 = undefined;
        var ring = Ring.init(&storage);
        const first = try ring.append(.metadata, "a");
        _ = try ring.append(.metadata, "b");
        try ring.acknowledge(first.sequence, first.logical_end);
        try std.testing.expectError(error.InvalidAck, ring.acknowledge(bad[0], bad[1]));
        try std.testing.expectError(error.Faulted, ring.append(.metadata, "c"));
        var out: [72]u8 = undefined;
        try std.testing.expectEqualStrings("b", (try decodeFrame(try ring.copyFrame(72, &out))).payload);
    }
    var storage: [216]u8 = undefined;
    var ring = Ring.init(&storage);
    _ = try ring.append(.metadata, "a");
    _ = try ring.append(.metadata, "b");
    try ring.acknowledge(2, 144);
    try std.testing.expectError(error.InvalidAck, ring.acknowledge(1, 72));
}

test "full or oversized append preserves retained bytes and permanently faults" {
    var storage: [72]u8 = undefined;
    var ring = Ring.init(&storage);
    const d = try ring.append(.record, "x");
    const before = storage;
    try std.testing.expectError(error.Full, ring.append(.record, "y"));
    try std.testing.expectEqualSlices(u8, &before, &storage);
    try std.testing.expectError(error.Faulted, ring.append(.record, "z"));
    var out: [72]u8 = undefined;
    try std.testing.expectEqualStrings("x", (try decodeFrame(try ring.copyFrame(d.logical_start, &out))).payload);
    var tiny: [1]u8 = undefined;
    ring = Ring.init(&tiny);
    try std.testing.expectError(error.Full, ring.append(.record, "x"));
    try std.testing.expectError(error.Faulted, ring.append(.record, "x"));
}

test "ACK reclaims only a retained prefix and wrapped frame is readable" {
    var storage: [150]u8 = undefined;
    var ring = Ring.init(&storage);
    const first = try ring.append(.metadata, "abc");
    const second = try ring.append(.metadata, "def");
    try ring.acknowledge(first.sequence, first.logical_end);
    const third = try ring.append(.metadata, "ghi");
    var out: [72]u8 = undefined;
    const frame = try decodeFrame(try ring.copyFrame(third.logical_start, &out));
    try std.testing.expectEqualStrings("ghi", frame.payload);
    try std.testing.expectEqual(@as(u64, 3), frame.descriptor.sequence);
    try ring.acknowledge(second.sequence, second.logical_end);
    try ring.acknowledge(third.sequence, third.logical_end);
    try ring.acknowledge(third.sequence, third.logical_end);
    _ = try ring.append(.metadata, "jkl");
}

test "frame round trip has fixed little endian header and zero padding" {
    var bytes: [72]u8 = undefined;
    const wire = try encodeFrame(.metadata, 1, 0, "abc", &bytes);
    try std.testing.expectEqual(@as(usize, 72), wire.len);
    try std.testing.expectEqual(@as(u8, 1), wire[0]);
    try std.testing.expectEqual(@as(u8, 3), wire[16]);
    const abc_sha256 = [_]u8{ 0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad };
    try std.testing.expectEqualSlices(u8, &abc_sha256, wire[32..64]);
    try std.testing.expectEqualSlices(u8, &.{ 0, 0, 0, 0, 0 }, wire[67..]);
    const frame = try decodeFrame(wire);
    try std.testing.expectEqualStrings("abc", frame.payload);
    try std.testing.expectEqual(@as(u64, 72), frame.descriptor.logical_end);
}
