//! pool.zig — the per-worker data structures that must never allocate on the
//! hot path: a slab pool addressed by 32-bit index, a lazy timing wheel, and a
//! per-worker PRNG.
//!
//! Indices rather than pointers keep every object reference 4 bytes, let us
//! pack a full object identity (index + generation) into an io_uring
//! `user_data` word, and make stale-completion detection trivial.

const std = @import("std");
const sys = @import("sys.zig");

pub const NIL: u32 = 0xFFFF_FFFF;

/// `T` must expose `free_next: u32` and `gen: u16`.
pub fn Pool(comptime T: type) type {
    return struct {
        const Self = @This();

        items: []T = &.{},
        mem: []align(sys.page_size) u8 = &.{},
        free_head: u32 = NIL,
        live: u32 = 0,
        cap: u32 = 0,
        peak: u32 = 0,

        pub fn init(self: *Self, capacity: u32) !void {
            const bytes = @as(usize, capacity) * @sizeOf(T);
            self.mem = try sys.mapAnon(bytes);
            const ptr: [*]T = @ptrCast(@alignCast(self.mem.ptr));
            self.initBuffer(ptr[0..capacity]);
        }

        /// Pool `items`, which the caller owns: what `init` does once it has
        /// mapped them. `deinit` unmaps nothing it did not map.
        pub fn initBuffer(self: *Self, items: []T) void {
            const capacity: u32 = @intCast(items.len);
            self.items = items;
            self.cap = capacity;
            self.free_head = if (capacity == 0) NIL else 0;
            var i: u32 = 0;
            while (i < capacity) : (i += 1) {
                self.items[i] = std.mem.zeroes(T);
                self.items[i].free_next = if (i + 1 == capacity) NIL else i + 1;
            }
        }

        pub fn deinit(self: *Self) void {
            if (self.mem.len > 0) sys.unmap(self.mem);
            self.* = .{};
        }

        pub inline fn at(self: *Self, idx: u32) *T {
            return &self.items[idx];
        }

        pub fn alloc(self: *Self) ?u32 {
            const idx = self.free_head;
            if (idx == NIL) return null;
            const obj = &self.items[idx];
            self.free_head = obj.free_next;
            obj.free_next = NIL;
            self.live += 1;
            if (self.live > self.peak) self.peak = self.live;
            return idx;
        }

        pub fn free(self: *Self, idx: u32) void {
            const obj = &self.items[idx];
            obj.gen +%= 1;
            obj.free_next = self.free_head;
            self.free_head = idx;
            self.live -= 1;
        }

        pub inline fn full(self: *const Self) bool {
            return self.free_head == NIL;
        }
    };
}

/// Lazy hashed timing wheel.
///
/// Objects are inserted once and only touched again when their slot fires, so
/// per-packet activity costs a single timestamp store instead of a list
/// re-link. On expiry the owner compares `last_active` against the deadline and
/// either reaps the object or re-arms it.
///
/// Entries are doubly linked so an object that dies early can leave the wheel
/// in O(1) — a pooled index must never be recycled while a stale wheel link
/// still points at it. `T` must expose `wheel_next`, `wheel_prev` and
/// `wheel_slot` (all `u32`); `wheel_slot == NIL` means "not in the wheel".
pub fn Wheel(comptime T: type) type {
    return struct {
        const Self = @This();

        slots: []u32 = &.{},
        mem: []align(sys.page_size) u8 = &.{},
        mask: u32 = 0,
        cur: u32 = 0,
        tick_ms: u32 = 250,
        next_tick_at: u64 = 0,
        /// Ticks the hand is short of the time the last `advance` was for.
        behind: u32 = 0,

        pub fn init(self: *Self, slot_count: u32, tick_ms: u32, now: u64) !void {
            const n = std.math.ceilPowerOfTwo(u32, @max(slot_count, 64)) catch 1024;
            self.mem = try sys.mapAnon(@as(usize, n) * @sizeOf(u32));
            const ptr: [*]u32 = @ptrCast(@alignCast(self.mem.ptr));
            self.slots = ptr[0..n];
            @memset(self.slots, NIL);
            self.mask = n - 1;
            self.cur = 0;
            self.tick_ms = tick_ms;
            self.next_tick_at = now + tick_ms;
        }

        pub fn deinit(self: *Self) void {
            if (self.mem.len > 0) sys.unmap(self.mem);
            self.* = .{};
        }

        /// Schedule `idx` to be examined in roughly `delay_ms`.
        pub fn push(self: *Self, items: []T, idx: u32, delay_ms: u64) void {
            if (items[idx].wheel_slot != NIL) self.remove(items, idx);
            var ticks = delay_ms / self.tick_ms;
            if (ticks == 0) ticks = 1;
            ticks += self.behind;
            if (ticks > self.mask) ticks = self.mask; // clamp: re-armed on expiry
            const slot = (self.cur +% @as(u32, @intCast(ticks))) & self.mask;
            const head = self.slots[slot];
            items[idx].wheel_next = head;
            items[idx].wheel_prev = NIL;
            items[idx].wheel_slot = slot;
            if (head != NIL) items[head].wheel_prev = idx;
            self.slots[slot] = idx;
        }

        pub fn remove(self: *Self, items: []T, idx: u32) void {
            const slot = items[idx].wheel_slot;
            if (slot == NIL) return;
            const prev = items[idx].wheel_prev;
            const next = items[idx].wheel_next;
            if (prev == NIL) self.slots[slot] = next else items[prev].wheel_next = next;
            if (next != NIL) items[next].wheel_prev = prev;
            items[idx].wheel_slot = NIL;
            items[idx].wheel_next = NIL;
            items[idx].wheel_prev = NIL;
        }

        /// Whether `advance` to `now` would return any.
        pub fn due(self: *const Self, now: u64) bool {
            if (self.slots[self.cur] != NIL) return true;
            var at = self.next_tick_at;
            var n: u32 = 1;
            while (now >= at and n <= self.mask + 1) : (n += 1) {
                if (self.slots[(self.cur +% n) & self.mask] != NIL) return true;
                at += self.tick_ms;
            }
            return false;
        }

        /// Advance the hand to `now`, returning a chain of indices to examine,
        /// `most` at the most: the rest stay in the hand's slot, where an entry
        /// can still leave and nothing new is put, for the next call (`due`).
        /// Walk the chain with `items[i].wheel_next`, capturing the next link
        /// before touching an entry, since the callback may re-push or free it.
        pub fn advance(self: *Self, items: []T, now: u64, most: u32) u32 {
            var head: u32 = NIL;
            var n: u32 = 0;
            self.behind = 0;
            while (true) {
                while (self.slots[self.cur] != NIL) : (n += 1) {
                    if (n == most) {
                        if (now >= self.next_tick_at)
                            self.behind = @intCast(@min((now - self.next_tick_at) / self.tick_ms + 1, self.mask));
                        return head;
                    }
                    const idx = self.slots[self.cur];
                    self.remove(items, idx);
                    items[idx].wheel_next = head;
                    head = idx;
                }
                if (now < self.next_tick_at) return head;
                self.next_tick_at += self.tick_ms;
                self.cur = (self.cur +% 1) & self.mask;
            }
        }
    };
}

/// xoshiro256++ — cheap, per-worker, no shared state.
pub const Rng = struct {
    s: [4]u64,

    pub fn init(seed: u64) Rng {
        var z = seed +% 0x9E3779B97F4A7C15;
        var out: Rng = .{ .s = undefined };
        for (&out.s) |*slot| {
            z +%= 0x9E3779B97F4A7C15;
            var x = z;
            x = (x ^ (x >> 30)) *% 0xBF58476D1CE4E5B9;
            x = (x ^ (x >> 27)) *% 0x94D049BB133111EB;
            slot.* = x ^ (x >> 31);
        }
        return out;
    }

    pub inline fn next(self: *Rng) u64 {
        const result = std.math.rotl(u64, self.s[0] +% self.s[3], 23) +% self.s[0];
        const t = self.s[1] << 17;
        self.s[2] ^= self.s[0];
        self.s[3] ^= self.s[1];
        self.s[1] ^= self.s[2];
        self.s[0] ^= self.s[3];
        self.s[2] ^= t;
        self.s[3] = std.math.rotl(u64, self.s[3], 45);
        return result;
    }

    /// Unbiased enough for load balancing, one multiply instead of a modulo.
    pub inline fn below(self: *Rng, n: u32) u32 {
        if (n <= 1) return 0;
        const r: u64 = self.next() >> 32;
        return @intCast((r *% n) >> 32);
    }
};

// ---------------------------------------------------------------------------
// tests
// ---------------------------------------------------------------------------

test "wheel: due says what advance would return, and moves nothing" {
    var items: [1]TestObj = .{.{}};
    var w: Wheel(TestObj) = .{};
    try w.init(64, 10, 1000);
    defer w.deinit();
    try std.testing.expect(!w.due(100_000));
    w.push(&items, 0, 30);
    for ([_]struct { u64, bool }{ .{ 1000, false }, .{ 1029, false }, .{ 1030, true }, .{ 100_000, true } }) |c|
        try std.testing.expectEqual(c[1], w.due(c[0]));
    try std.testing.expectEqual(NIL, w.advance(&items, 1029, NIL));
    try std.testing.expect(!w.due(1029) and w.due(1030));
    try std.testing.expectEqual(@as(u32, 0), w.advance(&items, 1030, NIL));
    try std.testing.expect(!w.due(1030));
}

const TestObj = struct {
    free_next: u32 = 0,
    wheel_next: u32 = NIL,
    wheel_prev: u32 = NIL,
    wheel_slot: u32 = NIL,
    gen: u16 = 0,
    value: u32 = 0,
};

test "pool alloc/free reuses slots and bumps generation" {
    var p: Pool(TestObj) = .{};
    try p.init(4);
    defer p.deinit();

    const a = p.alloc().?;
    const b = p.alloc().?;
    p.at(a).value = 7;
    try std.testing.expectEqual(@as(u32, 2), p.live);
    const gen_before = p.at(a).gen;
    p.free(a);
    try std.testing.expect(p.at(a).gen != gen_before);
    const c = p.alloc().?;
    try std.testing.expectEqual(a, c);
    _ = p.alloc();
    _ = p.alloc();
    try std.testing.expect(p.full());
    try std.testing.expect(p.alloc() == null);
    _ = b;
}

test "wheel fires entries once" {
    var items: [8]TestObj = undefined;
    for (&items) |*it| it.* = .{};
    var w: Wheel(TestObj) = .{};
    try w.init(64, 100, 1000);
    defer w.deinit();

    w.push(&items, 3, 250);
    w.push(&items, 4, 250);
    try std.testing.expectEqual(NIL, w.advance(&items, 1100, NIL));

    // an entry that dies early must be able to leave the wheel
    w.remove(&items, 4);
    try std.testing.expectEqual(NIL, items[4].wheel_slot);

    const head = w.advance(&items, 1400, NIL);
    try std.testing.expectEqual(@as(u32, 3), head);
    try std.testing.expectEqual(NIL, items[3].wheel_next);
    try std.testing.expectEqual(NIL, items[3].wheel_slot);
    try std.testing.expectEqual(NIL, w.advance(&items, 5000, NIL));

    // re-pushing an already-queued entry relocates rather than duplicates it
    w.push(&items, 5, 250);
    w.push(&items, 5, 1000);
    var count: u32 = 0;
    var h = w.advance(&items, 20000, NIL);
    while (h != NIL) : (count += 1) h = items[h].wheel_next;
    try std.testing.expectEqual(@as(u32, 1), count);
}

test "wheel: a bounded advance hands out every due entry once, whatever leaves or comes meanwhile" {
    var items: [6]TestObj = @splat(.{});
    var w: Wheel(TestObj) = .{};
    try w.init(64, 100, 1000);
    defer w.deinit();
    for (0..5) |i| w.push(&items, @intCast(i), 100);
    w.push(&items, 5, 200);

    var seen: [6]u32 = @splat(0);
    var h = w.advance(&items, 1100, 2);
    var n: u32 = 0;
    while (h != NIL) : (n += 1) {
        const next = items[h].wheel_next;
        seen[h] += 1;
        // Looked at and still wanted: the shortest delay is a later slot, not
        // this one, or a lap after the other would look at it again.
        w.push(&items, h, 1);
        h = next;
    }
    try std.testing.expectEqual(@as(u32, 2), n);
    try std.testing.expect(w.due(1100));
    // One of the three left dies before its turn.
    const gone: u32 = for (seen[0..5], 0..) |c, i| {
        if (c == 0) break @intCast(i);
    } else unreachable;
    w.remove(&items, gone);
    h = w.advance(&items, 1100, 2);
    while (h != NIL) : (n += 1) {
        seen[h] += 1;
        h = items[h].wheel_next;
    }
    try std.testing.expectEqual(@as(u32, 4), n);
    for (seen[0..5], 0..) |c, i| try std.testing.expectEqual(@as(u32, @intFromBool(i != gone)), c);
    try std.testing.expect(!w.due(1100));
    try std.testing.expectEqual(NIL, w.advance(&items, 1199, 2));
    // The next tick has the two pushed again and the one that was due then.
    h = w.advance(&items, 1200, NIL);
    n = 0;
    while (h != NIL) : (n += 1) h = items[h].wheel_next;
    try std.testing.expectEqual(@as(u32, 3), n);
}

// A worker held up for many ticks catches up a part at a time. What is looked at
// and still wanted is put where the time asked for says, not where the hand,
// still behind, would have it: looked at once, not once for each tick missed.
test "wheel: an entry pushed again while the hand catches up is not examined for the ticks it missed" {
    var items: [32]TestObj = @splat(.{});
    var w: Wheel(TestObj) = .{};
    try w.init(64, 100, 1000);
    defer w.deinit();
    for (0..32) |i| w.push(&items, @intCast(i), 100);
    const now = 1000 + 100 * 10;
    var looks: u32 = 0;
    while (w.due(now)) {
        var h = w.advance(&items, now, 4);
        while (h != NIL) : (looks += 1) {
            const next = items[h].wheel_next;
            w.push(&items, h, 100);
            h = next;
        }
    }
    try std.testing.expectEqual(@as(u32, 32), looks);
    try std.testing.expectEqual(NIL, w.advance(&items, now + 99, NIL));
    var n: u32 = 0;
    var h = w.advance(&items, now + 100, NIL);
    while (h != NIL) : (n += 1) h = items[h].wheel_next;
    try std.testing.expectEqual(@as(u32, 32), n);
}

test "rng stays in range" {
    var r = Rng.init(42);
    var i: usize = 0;
    while (i < 10_000) : (i += 1) {
        try std.testing.expect(r.below(7) < 7);
    }
}
