const std = @import("std");

/// A precommitted number of full slot generations. Nonfinal generations
/// perform only their first verified exchange; the final one is closed-loop.
/// A failed slot is never replaced to satisfy the target.
pub const Schedule = struct {
    target: u64,
    slots: u32,
    generations: u32,
    planned: usize,

    pub fn init(target: u64, slots: usize, capacity: usize) !Schedule {
        if (target == 0 or slots == 0) return error.EmptyFirstSchedule;
        if (slots > std.math.maxInt(u32)) return error.TooManyConnections;
        if (target > capacity) return error.FirstScheduleCapacity;
        const generations = (target - 1) / slots + 1;
        if (generations > std.math.maxInt(u32)) return error.GenerationExhausted;
        const planned = try std.math.mul(u64, generations, slots);
        if (planned > capacity) return error.FirstScheduleCapacity;
        return .{ .target = target, .slots = @intCast(slots), .generations = @intCast(generations), .planned = std.math.cast(usize, planned) orelse return error.FirstScheduleCapacity };
    }

    /// Called only after a successful byte-verified first exchange is retired.
    pub fn rotate(self: Schedule, generation: u64, now: u64, cutoff: u64) !bool {
        if (generation == 0 or generation > self.generations) return error.GenerationExhausted;
        return generation < self.generations and now < cutoff;
    }
};

pub fn eventTag(slot: u32, generation: u64) !u64 {
    if (generation == 0 or generation > std.math.maxInt(u32)) return error.GenerationExhausted;
    return (generation << 32) | slot;
}

pub fn eventSlot(word: u64) u32 {
    return @truncate(word);
}

pub fn eventMatches(word: u64, generation: u64) bool {
    return word >> 32 == generation;
}

test "recycled slot rejects old generation and generation never wraps" {
    const word = try eventTag(17, 2);
    try std.testing.expectEqual(@as(u32, 17), eventSlot(word));
    try std.testing.expect(eventMatches(word, 2));
    try std.testing.expect(!eventMatches(word, 3));
    try std.testing.expectError(error.GenerationExhausted, eventTag(0, 0));
    try std.testing.expectError(error.GenerationExhausted, eventTag(0, 0x1_0000_0000));
    try std.testing.expectError(error.FirstScheduleCapacity, Schedule.init(9, 8, 10));
    try std.testing.expectError(error.EmptyFirstSchedule, Schedule.init(0, 8, 100));
    try std.testing.expectError(error.GenerationExhausted, Schedule.init(0x1_0000_0000, 1, 0x1_0000_0000));
}

test "first-only full generations round target up without extra steady batches" {
    const plan = try Schedule.init(50, 8, 1_000_000);
    try std.testing.expectEqual(@as(u32, 7), plan.generations);
    try std.testing.expectEqual(@as(usize, 56), plan.planned);
    try std.testing.expect(try plan.rotate(1, 99, 100));
    try std.testing.expect(!try plan.rotate(7, 99, 100));
    try std.testing.expect(!try plan.rotate(1, 100, 100));
}
