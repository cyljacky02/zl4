//! Portable RR payload identity and byte verification (`rr-identity-v1`).
//!
//! Every request payload is a sequence of 64-byte blocks. Each block names the
//! run, generator, connection slot, connection generation, per-connection
//! request sequence, total request length, and the block's own absolute byte
//! offset. The response is compared byte-for-byte against the identical
//! expected payload, so a stale echo of an earlier request, an echo belonging
//! to another connection or generation, a wrong-length response, a shifted
//! offset, or any substituted byte is a mismatch, whatever the read
//! fragmentation. Identical substituted bytes are indistinguishable from
//! correct bytes by construction: this is exact byte integrity, not source
//! authentication.
//!
//! The payload run identifier is the wire seed for one generator invocation.
//! It is not the future manifest's canonical run/attempt key.
const std = @import("std");

pub const SCHEME = "rr-identity-v1";
pub const MAGIC = "ZL4RRV01";
pub const BLOCK: usize = 64;
pub const RunId = [16]u8;

pub const Identity = struct {
    run_id: RunId,
    generator: u32,
    connection: u32,
    generation: u64,
    sequence: u64,
    length: u64,
};

pub const Mismatch = struct {
    offset: u64,
    expected: u8,
    actual: u8,
};

/// Exactly 32 hexadecimal digits, in display order. Anything else is an
/// argument error before any network activity.
pub fn parseRunId(text: []const u8) !RunId {
    if (text.len != 32) return error.InvalidRunId;
    var id: RunId = undefined;
    for (&id, 0..) |*byte, i| {
        byte.* = std.fmt.parseInt(u8, text[i * 2 ..][0..2], 16) catch return error.InvalidRunId;
    }
    return id;
}

pub fn formatRunId(id: RunId, out: *[32]u8) []const u8 {
    const digits = "0123456789abcdef";
    for (id, 0..) |byte, i| {
        out[i * 2] = digits[byte >> 4];
        out[i * 2 + 1] = digits[byte & 0xf];
    }
    return out;
}

pub fn supportedLength(length: usize) bool {
    return length != 0 and length % BLOCK == 0;
}

pub fn writeBlock(block: *[BLOCK]u8, id: Identity, offset: u64) void {
    @memcpy(block[0..8], MAGIC);
    @memcpy(block[8..24], &id.run_id);
    std.mem.writeInt(u32, block[24..28], id.generator, .little);
    std.mem.writeInt(u32, block[28..32], id.connection, .little);
    std.mem.writeInt(u64, block[32..40], id.generation, .little);
    std.mem.writeInt(u64, block[40..48], id.sequence, .little);
    std.mem.writeInt(u64, block[48..56], id.length, .little);
    std.mem.writeInt(u64, block[56..64], offset, .little);
}

/// Fill a whole request payload once per admitted request. Retries reuse the
/// filled buffer unchanged.
pub fn fill(payload: []u8, id: Identity) !void {
    if (!supportedLength(payload.len)) return error.UnsupportedPayloadLength;
    if (payload.len != id.length) return error.LengthMismatch;
    var offset: usize = 0;
    while (offset < payload.len) : (offset += BLOCK) {
        writeBlock(payload[offset..][0..BLOCK], id, offset);
    }
}

pub const Outcome = enum { incomplete, complete, mismatch, excess };

/// Compares response bytes against one immutable expected payload at the
/// running response offset. Fragment boundaries never reset the offset.
pub const Verifier = struct {
    expected: []const u8 = &.{},
    /// Bytes matched so far; the verified prefix.
    verified: usize = 0,
    /// Bytes observed at or beyond the expected length, all unaccepted.
    excess: u64 = 0,
    mismatch: ?Mismatch = null,

    pub fn reset(self: *Verifier, expected: []const u8) void {
        self.* = .{ .expected = expected };
    }

    pub fn complete(self: *const Verifier) bool {
        return self.mismatch == null and self.excess == 0 and self.verified == self.expected.len;
    }

    /// A mismatch inside the expected range takes precedence over bytes beyond
    /// it; a fully matched prefix followed by extra bytes is excess. Neither
    /// terminal outcome can be fed past.
    pub fn feed(self: *Verifier, bytes: []const u8) Outcome {
        if (self.mismatch != null) return .mismatch;
        if (self.excess != 0) return .excess;
        const remaining = self.expected.len - self.verified;
        const in_range = @min(remaining, bytes.len);
        for (bytes[0..in_range], self.expected[self.verified..][0..in_range], 0..) |actual, want, i| {
            if (actual != want) {
                self.mismatch = .{ .offset = self.verified + i, .expected = want, .actual = actual };
                self.verified += i;
                return .mismatch;
            }
        }
        self.verified += in_range;
        if (bytes.len > in_range) {
            self.excess = bytes.len - in_range;
            return .excess;
        }
        return if (self.verified == self.expected.len) .complete else .incomplete;
    }
};

// ---------------------------------------------------------------------------

const test_id = Identity{
    .run_id = .{ 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff },
    .generator = 7,
    .connection = 3,
    .generation = 2,
    .sequence = 41,
    .length = 128,
};

test "block layout pins every field, endianness and the absolute offset" {
    var block: [BLOCK]u8 = undefined;
    writeBlock(&block, test_id, 64);
    const expected = [_]u8{
        'Z',  'L',  '4',  'R',  'R',  'V',  '0',  '1',
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
        0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
        7,    0,    0,    0,    3,    0,    0,    0,
        2,    0,    0,    0,    0,    0,    0,    0,
        41,   0,    0,    0,    0,    0,    0,    0,
        128,  0,    0,    0,    0,    0,    0,    0,
        64,   0,    0,    0,    0,    0,    0,    0,
    };
    try std.testing.expectEqualSlices(u8, &expected, &block);
}

test "run identifiers are exactly 32 hexadecimal digits and round-trip" {
    const id = try parseRunId("00112233445566778899aabbccddeeff");
    try std.testing.expectEqualSlices(u8, &test_id.run_id, &id);
    var text: [32]u8 = undefined;
    try std.testing.expectEqualStrings("00112233445566778899aabbccddeeff", formatRunId(id, &text));
    try std.testing.expectEqualSlices(u8, &id, &(try parseRunId("00112233445566778899AABBCCDDEEFF")));
    try std.testing.expectError(error.InvalidRunId, parseRunId(""));
    try std.testing.expectError(error.InvalidRunId, parseRunId("0011223344556677"));
    try std.testing.expectError(error.InvalidRunId, parseRunId("00112233445566778899aabbccddeeff0"));
    try std.testing.expectError(error.InvalidRunId, parseRunId("0011223344556677 899aabbccddeeff"));
    try std.testing.expectError(error.InvalidRunId, parseRunId("0011223344556677889gaabbccddeeff"));
}

test "every required validation size fills whole blocks with advancing offsets" {
    for ([_]usize{ 64, 16 * 1024, 32 * 1024, 64 * 1024, 128 * 1024 }) |size| {
        const payload = try std.testing.allocator.alloc(u8, size);
        defer std.testing.allocator.free(payload);
        var id = test_id;
        id.length = size;
        try fill(payload, id);
        var offset: usize = 0;
        while (offset < size) : (offset += BLOCK) {
            var block: [BLOCK]u8 = undefined;
            writeBlock(&block, id, offset);
            try std.testing.expectEqualSlices(u8, &block, payload[offset..][0..BLOCK]);
        }
        var verifier = Verifier{ .expected = payload };
        try std.testing.expectEqual(Outcome.complete, verifier.feed(payload));
        try std.testing.expect(verifier.complete());
    }
    var short: [63]u8 = undefined;
    var wrong = test_id;
    wrong.length = 63;
    try std.testing.expectError(error.UnsupportedPayloadLength, fill(&short, wrong));
    try std.testing.expectError(error.UnsupportedPayloadLength, fill(short[0..0], wrong));
    var two: [128]u8 = undefined;
    wrong.length = 64;
    try std.testing.expectError(error.LengthMismatch, fill(&two, wrong));
    try std.testing.expect(!supportedLength(0));
    try std.testing.expect(!supportedLength(65));
    try std.testing.expect(supportedLength(64));
}

fn filled(comptime size: usize, id: Identity) [size]u8 {
    var payload: [size]u8 = undefined;
    var sized = id;
    sized.length = size;
    fill(&payload, sized) catch unreachable;
    return payload;
}

test "fragmented reads verify at the running offset across block and field boundaries" {
    const payload = filled(128, test_id);
    var verifier = Verifier{ .expected = &payload };
    // One byte, a fragment crossing the first block's identity fields, a
    // fragment crossing the block boundary, then the remainder.
    try std.testing.expectEqual(Outcome.incomplete, verifier.feed(payload[0..1]));
    try std.testing.expectEqual(Outcome.incomplete, verifier.feed(payload[1..29]));
    try std.testing.expectEqual(Outcome.incomplete, verifier.feed(payload[29..71]));
    try std.testing.expectEqual(Outcome.incomplete, verifier.feed(payload[71..71]));
    try std.testing.expectEqual(Outcome.complete, verifier.feed(payload[71..]));
    try std.testing.expect(verifier.complete());
    try std.testing.expectEqual(@as(usize, 128), verifier.verified);
    try std.testing.expectEqual(@as(u64, 0), verifier.excess);
    try std.testing.expectEqual(@as(?Mismatch, null), verifier.mismatch);
}

test "first, middle and final byte corruption is a mismatch at its exact offset" {
    const payload = filled(128, test_id);
    for ([_]usize{ 0, 65, 127 }) |bad| {
        var corrupt = payload;
        corrupt[bad] ^= 0x01;
        var verifier = Verifier{ .expected = &payload };
        try std.testing.expectEqual(Outcome.mismatch, verifier.feed(&corrupt));
        try std.testing.expectEqual(bad, verifier.verified);
        try std.testing.expectEqual(bad, verifier.mismatch.?.offset);
        try std.testing.expectEqual(payload[bad], verifier.mismatch.?.expected);
        try std.testing.expectEqual(corrupt[bad], verifier.mismatch.?.actual);
        try std.testing.expect(!verifier.complete());
        // A terminal mismatch cannot be fed past.
        try std.testing.expectEqual(Outcome.mismatch, verifier.feed(payload[bad..]));
        try std.testing.expectEqual(bad, verifier.verified);
    }
    // A corrupt byte split across two fragments is found in the fragment
    // that carries it, with the earlier fragment's bytes verified.
    var corrupt = payload;
    corrupt[70] ^= 0x80;
    var verifier = Verifier{ .expected = &payload };
    try std.testing.expectEqual(Outcome.incomplete, verifier.feed(corrupt[0..70]));
    try std.testing.expectEqual(Outcome.mismatch, verifier.feed(corrupt[70..]));
    try std.testing.expectEqual(@as(u64, 70), verifier.mismatch.?.offset);
}

test "stale, foreign and misframed echoes are mismatches" {
    const payload = filled(128, test_id);
    var variants: [5]Identity = .{ test_id, test_id, test_id, test_id, test_id };
    variants[0].sequence = 40; // stale prior request
    variants[1].connection = 4; // another connection
    variants[2].generation = 1; // an earlier generation of this slot
    variants[3].generator = 8; // another generator
    variants[4].run_id[15] ^= 1; // another run
    for (variants) |variant| {
        const other = filled(128, variant);
        var verifier = Verifier{ .expected = &payload };
        try std.testing.expectEqual(Outcome.mismatch, verifier.feed(&other));
        try std.testing.expect(verifier.mismatch.?.offset < BLOCK);
    }
    // Two 64-byte responses concatenated: the declared length field differs.
    const half = filled(64, test_id);
    var doubled: [128]u8 = undefined;
    @memcpy(doubled[0..64], &half);
    @memcpy(doubled[64..128], &half);
    var lengths = Verifier{ .expected = &payload };
    try std.testing.expectEqual(Outcome.mismatch, lengths.feed(&doubled));
    try std.testing.expectEqual(@as(u64, 48), lengths.mismatch.?.offset);
    // The right payload shifted by one block: the block offset field differs.
    var shifted: [128]u8 = undefined;
    @memcpy(shifted[0..64], payload[64..128]);
    @memcpy(shifted[64..128], payload[0..64]);
    var verifier = Verifier{ .expected = &payload };
    try std.testing.expectEqual(Outcome.mismatch, verifier.feed(&shifted));
    try std.testing.expectEqual(@as(u64, 56), verifier.mismatch.?.offset);
}

test "a truncated response is incomplete, never complete" {
    const payload = filled(128, test_id);
    for ([_]usize{ 0, 1, 64, 127 }) |received| {
        var verifier = Verifier{ .expected = &payload };
        try std.testing.expectEqual(Outcome.incomplete, verifier.feed(payload[0..received]));
        try std.testing.expect(!verifier.complete());
        try std.testing.expectEqual(received, verifier.verified);
    }
}

test "bytes beyond the expected length are excess and are never accepted" {
    const payload = filled(128, test_id);
    var oversized: [130]u8 = undefined;
    @memcpy(oversized[0..128], &payload);
    oversized[128] = 'Z';
    oversized[129] = 'L';
    // Excess arriving in the completing read.
    var verifier = Verifier{ .expected = &payload };
    try std.testing.expectEqual(Outcome.excess, verifier.feed(&oversized));
    try std.testing.expectEqual(@as(usize, 128), verifier.verified);
    try std.testing.expectEqual(@as(u64, 2), verifier.excess);
    try std.testing.expect(!verifier.complete());
    try std.testing.expectEqual(Outcome.excess, verifier.feed(payload[0..1]));
    try std.testing.expectEqual(@as(u64, 2), verifier.excess);
    // Excess arriving after a complete response, before the next admission.
    var complete = Verifier{ .expected = &payload };
    try std.testing.expectEqual(Outcome.complete, complete.feed(&payload));
    try std.testing.expectEqual(Outcome.excess, complete.feed(oversized[128..]));
    try std.testing.expect(!complete.complete());
    // A mismatch inside the range wins over bytes beyond it.
    var both = oversized;
    both[5] ^= 1;
    var mixed = Verifier{ .expected = &payload };
    try std.testing.expectEqual(Outcome.mismatch, mixed.feed(&both));
    try std.testing.expectEqual(@as(u64, 0), mixed.excess);
    // Stale bytes for request 41 arriving during request 42 are caught by
    // the sequence field of the new expected payload.
    var next = test_id;
    next.sequence = 42;
    const next_payload = filled(128, next);
    var later = Verifier{ .expected = &next_payload };
    try std.testing.expectEqual(Outcome.mismatch, later.feed(payload[0..64]));
    try std.testing.expectEqual(@as(u64, 40), later.mismatch.?.offset);
}

test "verification is deterministic across identical inputs and reset clears state" {
    const a = filled(64, test_id);
    const b = filled(64, test_id);
    try std.testing.expectEqualSlices(u8, &a, &b);
    var verifier = Verifier{ .expected = &a };
    try std.testing.expectEqual(Outcome.excess, verifier.feed(&(a ++ [_]u8{0})));
    verifier.reset(&b);
    try std.testing.expectEqual(@as(usize, 0), verifier.verified);
    try std.testing.expectEqual(@as(u64, 0), verifier.excess);
    try std.testing.expectEqual(@as(?Mismatch, null), verifier.mismatch);
    try std.testing.expectEqual(Outcome.complete, verifier.feed(&b));
}
