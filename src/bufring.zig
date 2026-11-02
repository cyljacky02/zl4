//! bufring.zig — the relay buffer arena and its io_uring provided-buffer ring.
//!
//! Buffers are never attached to a connection up front. The kernel picks one
//! out of the ring at the moment data actually arrives, which is what lets a
//! worker hold a million idle connections on a few megabytes of memory instead
//! of one read buffer per socket.
//!
//! Each buffer id also carries a small side record (`next`/`off`/`len`, plus
//! the `pins`/`deferred` pair that holds a buffer out of the kernel's reach
//! while a zero-copy notification is owed on it) so a direction's unsent
//! backlog can be an intrusive chain of buffer ids with no extra allocation,
//! and so a multi-chunk backlog can be flushed with one coalesced `sendmsg`.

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
    /// Pin counts: a pinned buffer's release is deferred until the last
    /// unpin. A zero-copy send that consumed only part of a buffer leaves
    /// its sent prefix kernel-referenced until the notification, while the
    /// buffer stays in the backlog — releasing it before the notification
    /// lets the kernel refill pages still on the wire (issue #24).
    pins: []u8 = &.{},
    /// A release arrived while pinned; performed by the last unpin.
    deferred: []u8 = &.{},

    count: u16 = 0,
    mask: u16 = 0,
    bsize: u32 = 0,
    group: u16 = 0,
    ring_fd: i32 = -1,

    /// Shadow of the kernel's consumption position: the absolute number of
    /// ring entries the kernel has taken, mod 2^32. The kernel consumes
    /// entries strictly FIFO in publish order and its head is not mapped to
    /// userspace, so this counter — advanced once per consumed buffer by
    /// every completion that carries one — is the only way to know *which*
    /// entries a multi-buffer (bundle) completion took: the CQE names only
    /// the first. Entry contents are read back from the ring memory, which
    /// only userspace writes (`.inc = false`).
    khead: u32 = 0,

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
        // Own the registration before any later allocation can fail.
        self.count = count;
        self.group = group;
        self.ring_fd = ring_fd;
        errdefer self.deinit();

        self.arena = try sys.mapAnon(@as(usize, count) * bsize);
        self.meta = try sys.mapAnon(metaBytes(count));
        self.layOut(self.ring, self.arena, self.meta, count, bsize);
    }

    /// Bytes of side records a ring of `count` buffers keeps in `meta`.
    pub fn metaBytes(count: u16) usize {
        return @as(usize, count) * (@sizeOf(u16) + @sizeOf(u32) * 2 + 2);
    }

    /// Lay a ring of `count` buffers of `bsize` bytes out over `ring`, `arena`
    /// and `meta`, and publish every buffer: all of `init` but registering the
    /// ring and mapping its memory. Over memory a test owns, and never
    /// registered, this is a ring no kernel reads: its side records, pins and
    /// deferred releases work as they do in production, and nothing consumes
    /// what it publishes. Relay code runs against one without io_uring
    /// (#127). It is never `deinit`ed: its memory is not `init`'s to unmap.
    pub fn layOut(
        self: *BufRing,
        ring: *align(sys.page_size) linux.io_uring_buf_ring,
        arena: []align(sys.page_size) u8,
        meta: []align(sys.page_size) u8,
        count: u16,
        bsize: u32,
    ) void {
        std.debug.assert(count >= 2 and std.math.isPowerOfTwo(count));
        std.debug.assert(arena.len >= @as(usize, count) * bsize);
        std.debug.assert(meta.len >= metaBytes(count));
        self.ring = ring;
        self.arena = arena;
        self.meta = meta;
        self.count = count;
        linux.IoUring.buf_ring_init(ring);

        // count is a power of two >= 2, so every sub-array starts 4-aligned;
        // the two byte arrays sit last and need no alignment.
        const base = meta.ptr;
        const off_start = @as(usize, count) * @sizeOf(u16);
        const len_start = off_start + @as(usize, count) * @sizeOf(u32);
        const pins_start = len_start + @as(usize, count) * @sizeOf(u32);
        const next_ptr: [*]u16 = @ptrCast(@alignCast(base));
        const off_ptr: [*]u32 = @ptrCast(@alignCast(base + off_start));
        const len_ptr: [*]u32 = @ptrCast(@alignCast(base + len_start));
        self.next = next_ptr[0..count];
        self.off = off_ptr[0..count];
        self.len = len_ptr[0..count];
        self.pins = (base + pins_start)[0..count];
        self.deferred = (base + pins_start + count)[0..count];

        self.mask = linux.IoUring.buf_ring_mask(count);
        self.bsize = bsize;
        self.held = 0;
        self.pending = 0;
        self.khead = 0;

        // Hand every buffer to the kernel.
        var i: u16 = 0;
        while (i < count) : (i += 1) {
            self.next[i] = NIL;
            self.off[i] = 0;
            self.len[i] = 0;
            self.pins[i] = 0;
            self.deferred[i] = 0;
            linux.IoUring.buf_ring_add(self.ring, self.data(i), i, self.mask, i);
        }
        linux.IoUring.buf_ring_advance(self.ring, count);
    }

    /// Unregister the buffer ring, then unmap it, the arena and the metadata.
    /// Only on the ring's submitter task: a ring set up with
    /// `IORING_SETUP_SINGLE_ISSUER` refuses `io_uring_register` from any other
    /// task with EEXIST (ADR-0003). `init` unwinds its own failure here, on
    /// the worker thread, as `Worker.init` does a later one. The owner releasing
    /// a live worker runs on the main thread and uses `deinitAfterRingClose`.
    pub fn deinit(self: *BufRing) void {
        if (self.ring_fd >= 0)
            linux.IoUring.free_buf_ring(self.ring_fd, self.ring, self.count, self.group);
        if (self.arena.len > 0) sys.unmap(self.arena);
        if (self.meta.len > 0) sys.unmap(self.meta);
        self.* = .{};
    }

    /// Unmap what `deinit` unmaps, once the ring's descriptor is closed. The
    /// close releases the registration with the rest of the ring, so nothing
    /// is left to unregister, and `ring_fd` is only read as a record that
    /// `init` registered. Nor could the owner have unregistered before the
    /// close: it releases workers from the main thread, where the worker's
    /// ring refuses it, and a Debug build prints the refusal with a stack
    /// trace (Issue 118).
    pub fn deinitAfterRingClose(self: *BufRing) void {
        if (self.ring_fd >= 0) {
            const ring_bytes: [*]align(sys.page_size) u8 = @ptrCast(self.ring);
            sys.unmap(ring_bytes[0 .. @as(usize, self.count) * @sizeOf(linux.io_uring_buf)]);
        }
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
    /// release-store instead of one per buffer. A pinned buffer is not given
    /// back — the release is remembered and performed by the last `unpin`,
    /// because until then the kernel still references its sent prefix (#24)
    /// and refilling it would corrupt data already on the wire.
    pub inline fn release(self: *BufRing, bid: u16) void {
        if (self.pins[bid] > 0) {
            self.deferred[bid] = 1;
            return;
        }
        self.push(bid);
    }

    inline fn push(self: *BufRing, bid: u16) void {
        linux.IoUring.buf_ring_add(self.ring, self.data(bid), bid, self.mask, self.pending);
        self.pending += 1;
        self.held -= 1;
    }

    /// Hold `bid` out of the kernel's reach until `unpin`, however its chain
    /// ownership moves in the meantime.
    pub inline fn pin(self: *BufRing, bid: u16) void {
        self.pins[bid] += 1;
    }

    pub inline fn unpin(self: *BufRing, bid: u16) void {
        self.pins[bid] -= 1;
        if (self.pins[bid] == 0 and self.deferred[bid] != 0) {
            self.deferred[bid] = 0;
            self.push(bid);
        }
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

    inline fn entryAt(self: *BufRing, pos: u32) *linux.io_uring_buf {
        const bufs: [*]linux.io_uring_buf = @ptrCast(self.ring);
        return &bufs[pos & self.mask];
    }

    /// Record that a completion consumed exactly one buffer — every
    /// non-bundle buffer-select completion. Keeps `khead` true so a bundle
    /// completion arriving later attributes its span from the right
    /// position. Returns whether the entry at the shadow position named
    /// this bid — the FIFO invariant, verified on every consumption; a
    /// false return is counted by the caller into `zl4_bundle_desync`
    /// (this module stays metrics-free).
    pub inline fn noteConsumed(self: *BufRing, bid: u16) bool {
        const in_sync = self.entryAt(self.khead).bid == bid;
        self.khead +%= 1;
        return in_sync;
    }

    pub const Part = struct { bid: u16, len: u32 };

    /// Walk the buffers one completion consumed: entries from `khead` in
    /// ring order, each contributing up to its published length, until
    /// `total` bytes are covered — the kernel's own `io_bundle_nbufs`
    /// arithmetic. Lengths are read back from the ring entries rather than
    /// assumed uniform because kernels through v7.0 write truncated lengths
    /// back into the shared ring (semantics research doc, §1; removed in 7.1
    /// by `70f4886bcbb9`, backported to 6.12.94, 6.18.36 and 7.0.13); a
    /// released buffer is republished at full size, which also heals any
    /// entry shrunk that way.
    ///
    /// Ordering constraint on callers: a release rewrites a ring slot
    /// inline (`push` â†’ `buf_ring_add`), so process parts strictly in
    /// iteration order and never release a later part's buffer before
    /// `next` has returned it. Under that discipline a slot cannot be
    /// rewritten before it is read: when reading the entry at absolute
    /// position q, total publishes so far are at most `count` (init) plus
    /// one per already-dispatched consumed entry (< q), so the highest
    /// slot written is position q + count - 1 — one short of wrapping onto
    /// q.
    ///
    /// `desync` reports the CQE's first bid disagreeing with the shadow
    /// position — the FIFO invariant broken. The walk then cannot be
    /// trusted: the span degrades to the one buffer the CQE names, clamped
    /// to a buffer's capacity, and the caller must count it (it must never
    /// happen; the counter is its second line of defence).
    pub const Span = struct {
        br: *BufRing,
        remaining: u32,
        expect: u16,
        first: bool = true,
        desync: bool = false,

        pub fn next(self: *Span) ?Part {
            if (self.remaining == 0) return null;
            const e = self.br.entryAt(self.br.khead);
            if (self.first) {
                self.first = false;
                if (e.bid != self.expect) {
                    self.desync = true;
                    self.br.khead +%= 1;
                    const portion = @min(self.remaining, self.br.bsize);
                    self.remaining = 0;
                    return .{ .bid = self.expect, .len = portion };
                }
            }
            // A zero-length entry would spin the walk forever; it cannot
            // happen (the kernel never maps a zero-length iovec), so treat
            // it as the same broken-invariant case.
            if (e.len == 0) {
                self.desync = true;
                self.remaining = 0;
                return null;
            }
            const portion = @min(e.len, self.remaining);
            self.remaining -= portion;
            self.br.khead +%= 1;
            return .{ .bid = e.bid, .len = portion };
        }
    };

    pub fn span(self: *BufRing, first_bid: u16, total: u32) Span {
        return .{ .br = self, .remaining = total, .expect = first_bid };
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

test "span walks entries FIFO and degrades loudly on desync" {
    if (@import("builtin").target.os.tag != .linux) return error.SkipZigTest;
    var ring = linux.IoUring.init(8, 0) catch return error.SkipZigTest;
    defer ring.deinit();

    var br: BufRing = .{};
    br.init(ring.fd, 1, 64, 4096) catch return error.SkipZigTest;
    defer br.deinit();

    // init published bids 0..63 in order, so the shadow head starts aligned
    // with entry 0. A 2.5-buffer span: full, full, remainder.
    var it = br.span(0, 4096 * 2 + 100);
    var got: [4]BufRing.Part = undefined;
    var k: usize = 0;
    while (it.next()) |p| : (k += 1) got[k] = p;
    try std.testing.expect(!it.desync);
    try std.testing.expectEqual(@as(usize, 3), k);
    try std.testing.expectEqual(BufRing.Part{ .bid = 0, .len = 4096 }, got[0]);
    try std.testing.expectEqual(BufRing.Part{ .bid = 1, .len = 4096 }, got[1]);
    try std.testing.expectEqual(BufRing.Part{ .bid = 2, .len = 100 }, got[2]);
    try std.testing.expectEqual(@as(u32, 3), br.khead);

    // An exact multiple consumes exactly its buffers, no zero-length tail.
    it = br.span(3, 4096);
    k = 0;
    while (it.next()) |p| : (k += 1) got[k] = p;
    try std.testing.expect(!it.desync);
    try std.testing.expectEqual(@as(usize, 1), k);
    try std.testing.expectEqual(BufRing.Part{ .bid = 3, .len = 4096 }, got[0]);

    // First bid disagreeing with the shadow position: the walk cannot be
    // trusted, so it degrades to the CQE's own buffer, clamped, and flags.
    it = br.span(9, 4096 * 3);
    k = 0;
    while (it.next()) |p| : (k += 1) got[k] = p;
    try std.testing.expect(it.desync);
    try std.testing.expectEqual(@as(usize, 1), k);
    try std.testing.expectEqual(BufRing.Part{ .bid = 9, .len = 4096 }, got[0]);
}

test "recv bundle spans multiple buffers FIFO on the real kernel" {
    if (@import("builtin").target.os.tag != .linux) return error.SkipZigTest;

    // Feature-gate the whole test on what the kernel reports.
    var params = std.mem.zeroes(linux.io_uring_params);
    var ring = linux.IoUring.init_params(8, &params) catch return error.SkipZigTest;
    defer ring.deinit();
    if ((params.features & sys.IORING_FEAT_RECVSEND_BUNDLE) == 0) return error.SkipZigTest;

    var br: BufRing = .{};
    br.init(ring.fd, 1, 8, 256) catch return error.SkipZigTest;
    defer br.deinit();

    // TCP loopback rather than a socketpair: bundle spans depend on the
    // kernel knowing how much is queued (msg_inq), which TCP reports.
    const ok = linux.E.SUCCESS;
    const lrc = linux.socket(linux.AF.INET, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0);
    if (linux.errno(lrc) != ok) return error.SkipZigTest;
    const listener: i32 = @intCast(lrc);
    defer sys.closeFd(listener);
    var sa: linux.sockaddr.in = .{ .port = 0, .addr = std.mem.nativeToBig(u32, 0x7F000001) };
    try std.testing.expectEqual(ok, linux.errno(linux.bind(listener, @ptrCast(&sa), @sizeOf(linux.sockaddr.in))));
    var salen: linux.socklen_t = @sizeOf(linux.sockaddr.in);
    try std.testing.expectEqual(ok, linux.errno(linux.getsockname(listener, @ptrCast(&sa), &salen)));
    try std.testing.expectEqual(ok, linux.errno(linux.listen(listener, 1)));

    const crc = linux.socket(linux.AF.INET, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0);
    try std.testing.expectEqual(ok, linux.errno(crc));
    const client: i32 = @intCast(crc);
    defer sys.closeFd(client);
    try std.testing.expectEqual(ok, linux.errno(linux.connect(client, @ptrCast(&sa), @sizeOf(linux.sockaddr.in))));
    const arc = linux.accept4(listener, null, null, linux.SOCK.CLOEXEC);
    try std.testing.expectEqual(ok, linux.errno(arc));
    const served: i32 = @intCast(arc);
    defer sys.closeFd(served);

    // 700 bytes of patterned data queued before the receive is armed, so
    // every completion is deterministic-in-total even where per-CQE spans
    // differ by kernel version (semantics research doc, §2).
    const TOTAL = 700;
    var payload: [TOTAL]u8 = undefined;
    for (&payload, 0..) |*b, i| b.* = @truncate(i);
    try std.testing.expectEqual(@as(usize, TOTAL), linux.write(client, &payload, TOTAL));

    // Multishot + bundle, exactly zl4's arm shape (tcp.armRecv).
    {
        const s = try ring.get_sqe();
        s.prep_rw(.RECV, served, 0, 0, 0);
        s.rw_flags = 0;
        s.ioprio |= linux.IORING_RECV_MULTISHOT | linux.IORING_RECVSEND_BUNDLE;
        s.flags |= linux.IOSQE_BUFFER_SELECT;
        s.buf_index = br.group;
        s.user_data = 1;
    }
    // Bound the wait: if the kernel never completes the recv, this timeout
    // fails the test instead of hanging the runner.
    var ts: linux.kernel_timespec = .{ .sec = 5, .nsec = 0 };
    {
        const s = try ring.get_sqe();
        s.prep_timeout(&ts, 0, 0);
        s.user_data = 2;
    }
    _ = try ring.submit();

    var received: u32 = 0;
    var next_bid: u16 = 0;
    var spanned = false;
    while (received < TOTAL) {
        const cqe = try ring.copy_cqe();
        if (cqe.user_data == 2) return error.TestUnexpectedResult; // timed out
        try std.testing.expect(cqe.res > 0);
        try std.testing.expect((cqe.flags & linux.IORING_CQE_F_BUFFER) != 0);
        const first: u16 = @intCast(cqe.flags >> linux.IORING_CQE_BUFFER_SHIFT);
        var it = br.span(first, @intCast(cqe.res));
        var k: u32 = 0;
        while (it.next()) |part| : (k += 1) {
            // FIFO in publish order: bids run 0,1,2,... and the payload
            // bytes land contiguously — verify the data, not just the ids.
            try std.testing.expectEqual(next_bid, part.bid);
            try std.testing.expectEqualSlices(
                u8,
                payload[received..][0..part.len],
                br.data(part.bid)[0..part.len],
            );
            // Released buffers republish in walk order, so consumption
            // cycles the bids mod the ring size.
            next_bid = (next_bid + 1) % 8;
            received += part.len;
            br.take(part.bid, 0, part.len);
            br.release(part.bid);
        }
        try std.testing.expect(!it.desync);
        if (k > 1) spanned = true;
        _ = br.flush();
    }
    try std.testing.expectEqual(@as(u32, TOTAL), received);
    // The point of the flag: at least one completion covered several
    // buffers. Every supported kernel bundles by the second completion at
    // the latest (msg_inq is known after the first receive).
    try std.testing.expect(spanned);

    // EOF: consumes nothing, carries no buffer (research doc §3).
    _ = linux.shutdown(client, 1); // SHUT_WR
    while (true) {
        const cqe = try ring.copy_cqe();
        if (cqe.user_data == 2) return error.TestUnexpectedResult;
        if (cqe.res > 0) continue; // late data completion; not expected, tolerated
        try std.testing.expectEqual(@as(i32, 0), cqe.res);
        try std.testing.expect((cqe.flags & linux.IORING_CQE_F_BUFFER) == 0);
        try std.testing.expect((cqe.flags & linux.IORING_CQE_F_MORE) == 0);
        break;
    }
}

test "buffer ring hands out and reclaims buffers" {
    if (@import("builtin").target.os.tag != .linux) return error.SkipZigTest;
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

test "a pinned buffer's release defers to the last unpin" {
    if (@import("builtin").target.os.tag != .linux) return error.SkipZigTest;
    var ring = linux.IoUring.init(8, 0) catch return error.SkipZigTest;
    defer ring.deinit();

    var br: BufRing = .{};
    br.init(ring.fd, 1, 64, 4096) catch return error.SkipZigTest;
    defer br.deinit();

    br.take(5, 0, 200);
    br.pin(5);
    br.pin(5);
    // The release lands while pinned: the buffer must stay held.
    br.release(5);
    try std.testing.expect(!br.flush());
    try std.testing.expectEqual(@as(u32, 63), br.available());
    // First unpin: still pinned once, still held.
    br.unpin(5);
    try std.testing.expect(!br.flush());
    try std.testing.expectEqual(@as(u32, 63), br.available());
    // Last unpin performs the deferred release.
    br.unpin(5);
    try std.testing.expect(br.flush());
    try std.testing.expectEqual(@as(u32, 64), br.available());
    // A pin with no deferred release must not release on unpin.
    br.take(7, 0, 8);
    br.pin(7);
    br.unpin(7);
    try std.testing.expect(!br.flush());
    try std.testing.expectEqual(@as(u32, 63), br.available());
    br.release(7);
    try std.testing.expect(br.flush());
}
