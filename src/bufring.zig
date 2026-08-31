//! bufring.zig — the relay buffer arena and its io_uring provided-buffer ring.
//!
//! Buffers are never attached to a connection up front. The kernel picks one
//! out of the ring at the moment data actually arrives, which is what lets a
//! worker hold a million idle connections on a few megabytes of memory instead
//! of one read buffer per socket.
//!
//! Each buffer id also carries a small side record (`next`/`off`/`len`) so a
//! direction's unsent backlog can be an intrusive chain of buffer ids with no
//! extra allocation, and so a multi-chunk backlog can be flushed with one
//! coalesced `sendmsg`.

const std = @import("std");
const sys = @import("sys.zig");
const linux = sys.linux;

pub const NIL: u16 = 0xFFFF;

pub const BufRing = struct {
    ring: *align(sys.page_size) linux.io_uring_buf_ring = undefined,
    /// Contiguous, hugepage-hinted arena: buffer `i` is arena[i*bsize..][0..bsize].
    arena: []align(sys.page_size) u8 = &.{},
    meta: []align(sys.page_size) u8 = &.{},

    next: []u16 = &.{},
    off: []u32 = &.{},
    len: []u32 = &.{},

    count: u16 = 0,
    mask: u16 = 0,
    bsize: u32 = 0,
    group: u16 = 0,
    ring_fd: i32 = -1,

    /// Buffers currently owned by userspace (in a backlog chain or in flight).
    held: u32 = 0,
    /// Released but not yet published to the kernel; flushed once per loop.
    pending: u16 = 0,

    pub fn init(self: *BufRing, ring_fd: i32, group: u16, count: u16, bsize: u32) !void {
        std.debug.assert(std.math.isPowerOfTwo(count));

        self.ring = linux.IoUring.setup_buf_ring(ring_fd, count, group, .{ .inc = false }) catch |e| {
            sys.err("io_uring buffer ring registration failed: {s}", .{@errorName(e)});
            return error.Sys;
        };
        linux.IoUring.buf_ring_init(self.ring);

        self.arena = try sys.mapAnon(@as(usize, count) * bsize);
        const meta_bytes = @as(usize, count) * (@sizeOf(u16) + @sizeOf(u32) * 2);
        self.meta = try sys.mapAnon(meta_bytes);

        // count is a power of two >= 64, so every sub-array starts 4-aligned.
        const base = self.meta.ptr;
        const off_start = @as(usize, count) * @sizeOf(u16);
        const len_start = off_start + @as(usize, count) * @sizeOf(u32);
        const next_ptr: [*]u16 = @ptrCast(@alignCast(base));
        const off_ptr: [*]u32 = @ptrCast(@alignCast(base + off_start));
        const len_ptr: [*]u32 = @ptrCast(@alignCast(base + len_start));
        self.next = next_ptr[0..count];
        self.off = off_ptr[0..count];
        self.len = len_ptr[0..count];

        self.count = count;
        self.mask = linux.IoUring.buf_ring_mask(count);
        self.bsize = bsize;
        self.group = group;
        self.ring_fd = ring_fd;
        self.held = 0;
        self.pending = 0;

        // Hand every buffer to the kernel.
        var i: u16 = 0;
        while (i < count) : (i += 1) {
            self.next[i] = NIL;
            self.off[i] = 0;
            self.len[i] = 0;
            linux.IoUring.buf_ring_add(self.ring, self.data(i), i, self.mask, i);
        }
        linux.IoUring.buf_ring_advance(self.ring, count);
    }

    pub fn deinit(self: *BufRing) void {
        if (self.ring_fd >= 0)
            linux.IoUring.free_buf_ring(self.ring_fd, self.ring, self.count, self.group);
        if (self.arena.len > 0) sys.unmap(self.arena);
        if (self.meta.len > 0) sys.unmap(self.meta);
        self.* = .{};
    }

    pub inline fn data(self: *BufRing, bid: u16) []u8 {
        return self.arena[@as(usize, bid) * self.bsize ..][0..self.bsize];
    }

    /// The still-unsent slice of a held buffer.
    pub inline fn payload(self: *BufRing, bid: u16) []u8 {
        const start = @as(usize, bid) * self.bsize + self.off[bid];
        return self.arena[start..][0..self.len[bid]];
    }

    /// Record a buffer the kernel just filled for us.
    pub inline fn take(self: *BufRing, bid: u16, off: u32, length: u32) void {
        self.next[bid] = NIL;
        self.off[bid] = off;
        self.len[bid] = length;
        self.held += 1;
    }

    /// Give a buffer back. Publication to the kernel is batched: `flush` is
    /// called once per event-loop iteration so a burst of releases costs one
    /// release-store instead of one per buffer.
    pub inline fn release(self: *BufRing, bid: u16) void {
        linux.IoUring.buf_ring_add(self.ring, self.data(bid), bid, self.mask, self.pending);
        self.pending += 1;
        self.held -= 1;
    }

    /// Give back a whole chain. The walk consumes the chain — each buffer's
    /// link is dead once it returns to the kernel — so the payload bytes it
    /// held are summed here and returned: a caller settling its own
    /// accounting (the zero-copy hold gauges) has no way to recover them
    /// afterwards.
    pub inline fn releaseChain(self: *BufRing, head: u16) u64 {
        var b = head;
        var bytes: u64 = 0;
        while (b != NIL) {
            const nxt = self.next[b];
            bytes += self.len[b];
            self.release(b);
            b = nxt;
        }
        return bytes;
    }

    pub inline fn flush(self: *BufRing) bool {
        if (self.pending == 0) return false;
        linux.IoUring.buf_ring_advance(self.ring, self.pending);
        self.pending = 0;
        return true;
    }

    pub inline fn available(self: *const BufRing) u32 {
        return self.count - self.held;
    }

    /// True when the kernel is running low on buffers, used to decide whether
    /// re-arming a paused receiver is worthwhile yet.
    pub inline fn starved(self: *const BufRing) bool {
        return self.available() < self.count / 8;
    }
};

test "buffer ring hands out and reclaims buffers" {
    if (@import("builtin").os.tag != .linux) return error.SkipZigTest;
    var ring = linux.IoUring.init(8, 0) catch return error.SkipZigTest;
    defer ring.deinit();

    var br: BufRing = .{};
    br.init(ring.fd, 1, 64, 4096) catch return error.SkipZigTest;
    defer br.deinit();

    try std.testing.expectEqual(@as(u32, 64), br.available());
    br.take(3, 10, 100);
    try std.testing.expectEqual(@as(u32, 63), br.available());
    try std.testing.expectEqual(@as(usize, 100), br.payload(3).len);
    br.release(3);
    try std.testing.expect(br.flush());
    try std.testing.expectEqual(@as(u32, 64), br.available());
}
