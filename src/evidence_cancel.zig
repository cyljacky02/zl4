//! Bounded outstanding-cancellation correlation, independent of retained trace.
//! Tokens identify ledger entries, not trace offsets or connection references.
//! This module alone establishes neither A6 history nor deadline ownership.
const std = @import("std");

/// The operation occupies UD's six tag bits; direction/reserved stay zero.
/// Worker compile-time tests compare this encoding with its actual packed UD.
/// Publishing this exact word in the submission preserves correlation if death
/// interrupts dispatch after its raw CQE but before its correlated event.
pub fn userData(token: u56, operation: u6) u64 {
    return @as(u64, @as(u24, @truncate(token))) | (@as(u64, operation) << 24) | (@as(u64, token >> 24) << 32);
}

pub const Target = struct {
    target_user_data: u64,
    connection: ?u32 = null,
    generation: ?u16 = null,
    direction: ?u1 = null,
    slot: ?u8 = null,
};
pub const Correlation = struct {
    submission_sequence: u64,
    target: Target,
};

/// Caller-owned storage; fields are ledger-private after initialization.
pub const Entry = struct {
    next_free: ?u24,
    incarnation: u32,
    correlation: ?Correlation,
};

/// Single owner, no allocations. Do not copy an active Ledger or mutate its
/// storage. init is a once-per-lifetime operation: do not reinitialize/recycle
/// backing storage until completion routing to this ledger has permanently
/// ended (including stale completions). This is not kernel-release evidence.
/// Tokens are scoped by the caller's stream identity, not globally
/// unique; never route a token from another stream to this ledger.
pub const Ledger = struct {
    storage: []Entry = &.{},
    free_head: ?u24 = null,

    pub fn storageBytes(capacity: usize) !usize {
        if (capacity > 0x1000000) return error.StorageTooLarge;
        return std.math.mul(usize, capacity, @sizeOf(Entry));
    }

    pub fn init(storage: []Entry) !Ledger {
        _ = try storageBytes(storage.len);
        for (storage, 0..) |*entry, i| entry.* = .{
            .next_free = if (i + 1 < storage.len) @intCast(i + 1) else null,
            .incarnation = 0,
            .correlation = null,
        };
        return .{ .storage = storage, .free_head = if (storage.len == 0) null else 0 };
    }

    /// Low 24 token bits are the entry index; upper 32 are its incarnation.
    /// Errors leave all owners and the free list unchanged. An exhausted head
    /// fails closed (does not scan past it); callers must surface this loss.
    pub fn reserve(self: *Ledger, submission_sequence: u64, target: Target) !u56 {
        if (submission_sequence == 0) return error.InvalidSubmissionSequence;
        const index = self.free_head orelse return error.Full;
        const entry = &self.storage[index];
        if (entry.incarnation == std.math.maxInt(u32)) return error.IncarnationExhausted;
        self.free_head = entry.next_free;
        entry.incarnation += 1;
        entry.correlation = .{ .submission_sequence = submission_sequence, .target = target };
        return (@as(u56, entry.incarnation) << 24) | @as(u56, index);
    }

    pub fn complete(self: *Ledger, token: u56) !Correlation {
        const index: u24 = @truncate(token);
        if (index >= self.storage.len) return error.InvalidToken;
        const entry = &self.storage[index];
        if (entry.incarnation != @as(u32, @intCast(token >> 24))) return error.InvalidToken;
        const correlation = entry.correlation orelse return error.InvalidToken;
        entry.correlation = null;
        entry.next_free = self.free_head;
        self.free_head = index;
        return correlation;
    }
};

test "cancellation wire word preserves every token bit and isolates the operation" {
    try std.testing.expectEqual(@as(u64, 0xffffffff0dffffff), userData(0xffffffffffffff, 13));
    try std.testing.expectEqual(@as(u64, 0x123456780dabcdef), userData(0x12345678abcdef, 13));
}

test "ledger allocation budget rejects an unrepresentable entry index" {
    try std.testing.expectEqual(@as(usize, 0), try Ledger.storageBytes(0));
    try std.testing.expectEqual(@as(usize, 0x1000000) * @sizeOf(Entry), try Ledger.storageBytes(0x1000000));
    try std.testing.expectError(error.StorageTooLarge, Ledger.storageBytes(0x1000001));
}

test "empty and full ledgers refuse reservations without overwriting live entries" {
    var empty: Ledger = .{};
    try std.testing.expectError(error.Full, empty.reserve(1, .{ .target_user_data = 0 }));
    try std.testing.expectError(error.InvalidToken, empty.complete(0));
    var no_entries: [0]Entry = .{};
    var initialized_empty = try Ledger.init(&no_entries);
    try std.testing.expectError(error.Full, initialized_empty.reserve(1, .{ .target_user_data = 0 }));
    var storage: [2]Entry = undefined;
    var ledger = try Ledger.init(&storage);
    const a = try ledger.reserve(7, .{ .target_user_data = 70 });
    const b = try ledger.reserve(8, .{ .target_user_data = 80 });
    try std.testing.expectEqual(@as(u56, 0x1000000), a);
    try std.testing.expectEqual(@as(u56, 0x1000001), b);
    try std.testing.expectError(error.Full, ledger.reserve(9, .{ .target_user_data = 90 }));
    try std.testing.expectError(error.InvalidToken, ledger.complete(0));
    try std.testing.expectError(error.InvalidToken, ledger.complete(0x1000002));
    try std.testing.expectEqualDeep(Correlation{ .submission_sequence = 7, .target = .{ .target_user_data = 70 } }, try ledger.complete(a));
    try std.testing.expectEqualDeep(Correlation{ .submission_sequence = 8, .target = .{ .target_user_data = 80 } }, try ledger.complete(b));
    const reused = try ledger.reserve(9, .{ .target_user_data = 90 });
    try std.testing.expectEqual(@as(u64, 9), (try ledger.complete(reused)).submission_sequence);
}

test "correlation copies target values and retains the full submission sequence" {
    var storage: [1]Entry = undefined;
    var ledger = try Ledger.init(&storage);
    var target = Target{
        .target_user_data = 0xffffffffffffffff,
        .connection = 0xffffffff,
        .generation = 0xffff,
        .direction = 1,
        .slot = 0xff,
    };
    const expected = target;
    const token = try ledger.reserve(0xfedcba9876543210, target);
    target = .{ .target_user_data = 0, .connection = 0, .generation = 0, .direction = 0, .slot = 0 };
    try std.testing.expectEqualDeep(Correlation{
        .submission_sequence = 0xfedcba9876543210,
        .target = expected,
    }, try ledger.complete(token));
    const absent = try ledger.reserve(0xffffffffffffffff, .{ .target_user_data = 0 });
    try std.testing.expectEqualDeep(Correlation{
        .submission_sequence = 0xffffffffffffffff,
        .target = .{ .target_user_data = 0 },
    }, try ledger.complete(absent));
}

test "last incarnation issues once then fails closed without touching another owner" {
    var storage: [2]Entry = undefined;
    var ledger = try Ledger.init(&storage);
    const other = try ledger.reserve(1, .{ .target_user_data = 1 });
    // Narrow overflow fixture only: avoid billions of public reserve/complete
    // cycles. No injection parameter is added to the production interface.
    storage[1].incarnation = 0xfffffffe;
    const last = try ledger.reserve(2, .{ .target_user_data = 2 });
    try std.testing.expectEqual(@as(u56, 0xffffffff000001), last);
    try std.testing.expectError(error.InvalidToken, ledger.complete(0xffffffffffffff));
    try std.testing.expectError(error.InvalidToken, ledger.complete(0xffffffffff0000));
    _ = try ledger.complete(last);
    try std.testing.expectError(error.IncarnationExhausted, ledger.reserve(3, .{ .target_user_data = 3 }));
    try std.testing.expectError(error.IncarnationExhausted, ledger.reserve(4, .{ .target_user_data = 4 }));
    try std.testing.expectError(error.InvalidToken, ledger.complete(last));
    try std.testing.expectEqual(@as(u64, 1), (try ledger.complete(other)).submission_sequence);
}

test "zero submission is refused without consuming capacity" {
    var storage: [1]Entry = undefined;
    var ledger = try Ledger.init(&storage);
    try std.testing.expectError(error.InvalidSubmissionSequence, ledger.reserve(0, .{ .target_user_data = 9 }));
    const token = try ledger.reserve(1, .{ .target_user_data = 9 });
    try std.testing.expectEqual(@as(u64, 1), (try ledger.complete(token)).submission_sequence);
}

test "stale token cannot consume a reused entry" {
    var storage: [1]Entry = undefined;
    var ledger = try Ledger.init(&storage);
    const old = try ledger.reserve(1, .{ .target_user_data = 7 });
    _ = try ledger.complete(old);
    try std.testing.expectError(error.InvalidToken, ledger.complete(old));
    const current = try ledger.reserve(2, .{ .target_user_data = 8 });
    try std.testing.expectError(error.InvalidToken, ledger.complete(old));
    try std.testing.expectEqual(@as(u64, 2), (try ledger.complete(current)).submission_sequence);
}

test "repeated cancels of one target complete out of order" {
    var storage: [2]Entry = undefined;
    var ledger = try Ledger.init(&storage);
    const target = Target{ .target_user_data = 0xfedcba9876543210 };
    const first = try ledger.reserve(1, target);
    const second = try ledger.reserve(2, target);
    try std.testing.expect(first != second);
    try std.testing.expectEqualDeep(Correlation{ .submission_sequence = 2, .target = target }, try ledger.complete(second));
    try std.testing.expectEqualDeep(Correlation{ .submission_sequence = 1, .target = target }, try ledger.complete(first));
}
