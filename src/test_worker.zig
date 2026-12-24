//! test_worker.zig — a worker built the way `Workers` builds one, for tests
//! that drive the relay and read what it does about it.
//!
//! `TestWorker` binds one TCP listener on loopback, with two loopback backend
//! addresses that nothing listens on (no connect is ever submitted), then runs
//! the worker's own `prepare` and `init`: the production ring setup
//! (`SINGLE_ISSUER | DEFER_TASKRUN`), the registered provided-buffer ring, the
//! pools and the listener table. Nothing is assembled field by field, so a
//! fixture sees what a running worker has, in every build, with or without
//! evidence capture.
//!
//! The ring is the test adapter, not a stand-in for one. A test feeds the
//! worker completions through `dispatchBatch`, the ring loop's own intake, and
//! observes two things the relay hands the kernel:
//! - **Submissions.** Every entry the worker queues stays in its submission
//!   queue. Nothing here calls `submit`, and on the paths a relay test drives
//!   the worker submits only when its queue fills (`Worker.reserve`); the ring
//!   loop and a drain also submit, and no test runs those. `nextSqe` reads the
//!   entries in queue order, in place. Zig's `IoUring` follows liburing:
//!   `get_sqe` fills `sqes[sqe_tail & mask]` and advances `sqe_tail`, and only
//!   a flush moves `sqe_head`. So the entries between the two are exactly the
//!   unsubmitted ones. A std change that renamed those fields fails to compile
//!   here; one that changed what they mean fails this file's own test. And if
//!   the worker ever flushes, the kernel may reuse those slots: `nextSqe` then
//!   fails instead of reading them.
//! - **Released buffers.** `nextReleased` reads the provided-buffer ring's
//!   entries in publication order, from the ring's own memory, flushed or not.
//!
//! This file's own test checks both readings against the kernel.
//!
//! Unsubmitted entries never reach the kernel. `deinit` therefore closes the
//! descriptors a queued close names and those live connections hold, as a
//! drained worker would have.

const std = @import("std");
const builtin = @import("builtin");
const sys = @import("sys.zig");
const config = @import("config.zig");
const upstream = @import("upstream.zig");
const metrics = @import("metrics.zig");
const evidence_linux = @import("evidence_linux.zig");
const wrk = @import("worker.zig");

const linux = sys.linux;

/// From here on the kernel has every entry queued so far, as after an enter
/// that took them all: the worker asks the ring (`Worker.noteUntaken`). Only
/// for a ring that nothing submits; the entries stay where a test reads them.
pub fn kernelHas(w: *wrk.Worker) void {
    @atomicStore(u32, w.ring.sq.head, w.ring.sq.sqe_tail, .release);
}

/// Whether closing socket `fd` resets its peer.
pub fn resetsOnClose(fd: sys.fd_t) !bool {
    var now: sys.Linger = .{ .seconds = -1 };
    var len: linux.socklen_t = @sizeOf(sys.Linger);
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.getsockopt(fd, sys.SOL_SOCKET, linux.SO.LINGER, @ptrCast(&now), &len)));
    return now.onoff != 0 and now.seconds == 0;
}

/// A TCP connection over loopback: the accepted end, which has room for
/// `rcvbuf` bytes unread, and its peer.
pub fn tcpPair(rcvbuf: i32) ![2]sys.fd_t {
    const l = try sys.socket(linux.AF.INET, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0);
    defer sys.closeFd(l);
    try sys.setOpt(l, sys.SOL_SOCKET, linux.SO.RCVBUF, rcvbuf);
    try sys.bind(l, try sys.Addr.parse("127.0.0.1:0"));
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.listen(l, 1)));
    var ss: std.posix.sockaddr.storage = undefined;
    const len = (try sys.localAddr(l)).toSockaddr(&ss);
    const peer = try sys.socket(linux.AF.INET, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0);
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.connect(peer, @ptrCast(&ss), len)));
    const rc = linux.accept4(l, null, null, linux.SOCK.CLOEXEC | linux.SOCK.NONBLOCK);
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(rc));
    return .{ @intCast(rc), peer };
}

/// How a peer ends its stream.
pub const Ending = enum {
    open,
    /// An end of stream.
    end,
    /// An end of stream, and then a reset: it had bytes unread, or got more.
    end_reset,
    reset,

    pub fn of(how: Ending, peer: sys.fd_t) void {
        if (how == .end or how == .end_reset) _ = linux.shutdown(peer, linux.SHUT.WR);
        if (how != .end_reset and how != .reset) return;
        sys.resetOnClose(peer);
        sys.closeFd(peer);
    }
};

pub const TestWorker = struct {
    cfg: config.Config,
    stop: std.atomic.Value(bool) = .init(false),
    /// Two backends, so that a retry has one to move to.
    servers: [2]config.Server,
    listeners: [1]config.Listener,
    /// Built by the plan from `cfg`, as main builds it.
    shared: wrk.Shared,
    listener_fds: [1]sys.fd_t = .{-1},
    /// An evidence build's `init` writes its artifact here.
    evidence_path: [256]u8 = undefined,
    evidence_path_len: usize = 0,
    w: wrk.Worker,
    /// Absolute queue position of the next entry the test has not read.
    read_sqe: u32 = 0,
    /// Absolute ring position of the next released buffer the test has not read.
    read_buffer: u16 = 0,

    /// Ring entries, config's floor. Enough for any one test's submissions: a
    /// flush would end the observation, so the queue must never fill.
    pub const sq_entries = 128;
    pub const buffers = 64;
    pub const buffer_size = 4096;

    /// Builds the worker in place: `Shared` and the listener table point
    /// into `self`, so it must not move afterwards. `listener` carries the
    /// relay settings a test varies; its address and servers are the
    /// fixture's. Settings must be ones config accepts: `recv_high` at least
    /// `2 * buffer_size`, `retries` at most the two servers.
    pub fn init(self: *TestWorker, listener: config.Listener) !void {
        if (builtin.target.os.tag != .linux) return error.SkipZigTest;
        self.* = .{
            .cfg = .{
                .arena = std.heap.ArenaAllocator.init(std.testing.allocator),
                .workers = 1,
                .affinity = false,
                .buffers = buffers,
                .buffer_size = buffer_size,
                .sq_entries = sq_entries,
                .max_conns = 16,
            },
            .servers = .{
                .{ .addr = try sys.Addr.parse("127.0.0.1:9"), .gid = 0 },
                .{ .addr = try sys.Addr.parse("127.0.0.1:10"), .gid = 1 },
            },
            .listeners = .{listener},
            .shared = undefined,
            .w = undefined,
        };
        errdefer self.cfg.deinit();
        self.listeners[0].addr = try sys.Addr.parse("127.0.0.1:0");
        self.listeners[0].servers = &self.servers;
        self.cfg.listeners = &self.listeners;
        self.cfg.servers = &self.servers;
        const run_plan = try @import("plan.zig").compile(&self.cfg, .{ .cpus = 1 });
        self.shared = try run_plan.share(self.cfg.arena.allocator(), &self.stop);
        if (wrk.evidence_enabled) {
            const path = try std.mem.printSentinel(&self.evidence_path, "/tmp/zl4-test-worker-{d}-{d}", .{ linux.getpid(), evidence_linux.nowNs().? }, 0);
            if (linux.errno(linux.mkdir(path, 0o700)) != .SUCCESS) return error.TestDirectoryFailed;
            self.evidence_path_len = path.len;
            self.shared.evidence_dir = path;
        }
        errdefer self.removeEvidence();

        self.w = .{ .id = 0, .cpu = 0, .shared = &self.shared, .stats = &self.shared.stats[0] };
        try self.w.prepare(&self.listener_fds);
        self.w.init() catch |e| {
            // Match `workerMain`: release even a partial init on the ring's
            // creator thread. This harness also owns what `prepare` made.
            self.w.deinit();
            sys.closeFd(self.w.wake_fd);
            if (wrk.evidence_enabled) self.w.trace.finish();
            return e;
        };
        self.read_sqe = self.w.ring.sq.sqe_tail;
        self.read_buffer = self.w.br.ring.tail +% self.w.br.pending;
    }

    pub fn deinit(self: *TestWorker) void {
        const sq = &self.w.ring.sq;
        var pos = sq.sqe_head;
        while (pos != sq.sqe_tail) : (pos +%= 1) {
            const s = &sq.sqes[pos & sq.mask];
            if (s.opcode == .CLOSE) sys.closeFd(s.fd);
        }
        var i: u32 = 0;
        while (i < self.w.conns.cap) : (i += 1) {
            const c = self.w.conns.at(i);
            if (c.state == .free) continue;
            if (c.fd_c >= 0) sys.closeFd(c.fd_c);
            if (c.fd_u >= 0) sys.closeFd(c.fd_u);
        }
        self.w.deinit();
        sys.closeFd(self.w.wake_fd);
        if (wrk.evidence_enabled) self.w.trace.finish();
        self.removeEvidence();
        self.cfg.deinit();
    }

    fn removeEvidence(self: *TestWorker) void {
        if (self.evidence_path_len == 0) return;
        var buffer: [512]u8 = undefined;
        const artifact = std.mem.printSentinel(&buffer, "{s}/worker-0.jsonl", .{self.evidence_path[0..self.evidence_path_len]}, 0) catch unreachable;
        _ = linux.unlink(artifact);
        _ = linux.rmdir(self.evidence_path[0..self.evidence_path_len :0]);
        self.evidence_path_len = 0;
    }

    // -----------------------------------------------------------------------
    // driving
    // -----------------------------------------------------------------------

    /// Complete one submission as the kernel would, through the ring loop's
    /// own intake, then publish released buffers as the loop does after each
    /// batch. The loop's re-arm of buffer-starved receives is not run.
    pub fn complete(self: *TestWorker, user_data: u64, res: i32, flags: u32) void {
        const cqe = linux.io_uring_cqe{ .user_data = user_data, .res = res, .flags = flags };
        self.w.dispatchBatch(&.{cqe});
        _ = self.w.br.flush();
    }

    /// Complete a submission with an errno.
    pub fn fail(self: *TestWorker, user_data: u64, e: linux.E, flags: u32) void {
        self.complete(user_data, -@as(i32, @intCast(@backingInt(e))), flags);
    }

    /// The buffer the kernel fills next: provided buffers are consumed in
    /// publication order.
    pub fn nextFill(self: *TestWorker) u16 {
        const bufs: [*]linux.io_uring_buf = @ptrCast(self.w.br.ring);
        return bufs[self.w.br.khead & self.w.br.mask].bid;
    }

    /// Deliver `payload` to the multishot receive `user_data` as the kernel
    /// would: written into the next provided buffer, which the completion
    /// names. `more` keeps the receive armed. Returns the buffer.
    pub fn arrive(self: *TestWorker, user_data: u64, payload: []const u8, more: bool) u16 {
        return self.arriveWith(user_data, payload, more, 0);
    }

    /// The same, and the completion says `also` too.
    pub fn arriveWith(self: *TestWorker, user_data: u64, payload: []const u8, more: bool, also: u32) u16 {
        const bid = self.nextFill();
        @memcpy(self.w.br.data(bid)[0..payload.len], payload);
        var flags: u32 = also | linux.IORING_CQE_F_BUFFER | (@as(u32, bid) << linux.IORING_CQE_BUFFER_SHIFT);
        if (more) flags |= linux.IORING_CQE_F_MORE;
        self.complete(user_data, @intCast(payload.len), flags);
        return bid;
    }

    // -----------------------------------------------------------------------
    // observing
    // -----------------------------------------------------------------------

    /// The next entry the worker queued that the test has not read, in queue
    /// order, or null once all are read.
    pub fn nextSqe(self: *TestWorker) !?linux.io_uring_sqe {
        const sq = &self.w.ring.sq;
        // A flush hands entries to the kernel, which may then reuse their
        // slots: past `sqe_head`, an unread entry can no longer be read.
        if (sq.sqe_head != self.read_sqe and sq.sqe_head -% self.read_sqe <= sq.sqe_tail -% self.read_sqe)
            return error.SubmittedBeforeRead;
        if (self.read_sqe == sq.sqe_tail) return null;
        const s = sq.sqes[self.read_sqe & sq.mask];
        self.read_sqe +%= 1;
        return s;
    }

    /// The next queued entry, which must be `op`.
    pub fn expectSqe(self: *TestWorker, op: linux.IORING_OP) !linux.io_uring_sqe {
        const s = try self.nextSqe() orelse {
            std.debug.print("expected {s}, found no queued entry\n", .{@tagName(op)});
            return error.TestExpectedSubmission;
        };
        if (s.opcode != op) {
            std.debug.print("expected {s}, found {s} (user_data 0x{x})\n", .{ @tagName(op), @tagName(s.opcode), s.user_data });
            return error.TestUnexpectedSubmission;
        }
        return s;
    }

    /// Every queued entry has been read.
    pub fn expectNoSqe(self: *TestWorker) !void {
        if (try self.nextSqe()) |s| {
            std.debug.print("expected no queued entry, found {s} (user_data 0x{x})\n", .{ @tagName(s.opcode), s.user_data });
            return error.TestUnexpectedSubmission;
        }
    }

    /// The next buffer the worker gave back to the kernel that the test has
    /// not read, or null once all are read. The entry must hand the kernel
    /// the whole buffer its id names.
    pub fn nextReleased(self: *TestWorker) !?u16 {
        const br = &self.w.br;
        if (self.read_buffer == br.ring.tail +% br.pending) return null;
        const bufs: [*]linux.io_uring_buf = @ptrCast(br.ring);
        const entry = bufs[self.read_buffer & br.mask];
        self.read_buffer +%= 1;
        const whole = br.data(entry.bid);
        if (entry.addr != @intFromPtr(whole.ptr) or entry.len != whole.len) return error.TestMalformedRelease;
        return entry.bid;
    }

    /// Exactly these buffers were given back since the last read, in any
    /// order: the kernel takes them in publication order, but which order a
    /// chain is walked in is the relay's own business.
    pub fn expectReleased(self: *TestWorker, expected: []const u16) !void {
        var got: [buffers]u16 = undefined;
        var n: usize = 0;
        while (try self.nextReleased()) |bid| : (n += 1) {
            if (n == got.len) return error.TestUnexpectedRelease;
            got[n] = bid;
        }
        var want: [buffers]u16 = undefined;
        if (expected.len > want.len) return error.TestUnexpectedRelease;
        @memcpy(want[0..expected.len], expected);
        std.mem.sort(u16, want[0..expected.len], {}, std.sort.asc(u16));
        std.mem.sort(u16, got[0..n], {}, std.sort.asc(u16));
        try std.testing.expectEqualSlices(u16, want[0..expected.len], got[0..n]);
    }
};

test "a test worker releases its own eventfd as well as the worker's descriptors" {
    var t: TestWorker = undefined;
    try t.init(.{});
    const fds = [_]sys.fd_t{ t.w.wake_fd, t.w.ring.fd, t.w.listeners[0].fd };
    t.deinit();
    for (fds) |fd| try std.testing.expectEqual(linux.E.BADF, linux.errno(linux.fcntl(fd, linux.F.GETFD, 0)));
}

// What a test reads in place is what the kernel runs. A NOP read before
// submission completes under the user_data the read reported. A real
// receive fills the buffer `nextFill` named, as `arrive` assumes. Once that
// buffer is released, the entry read back gives it to the kernel whole. And
// an entry flushed before it was read can no longer be read.
test "a test worker's queued entries and released buffers are the ones the kernel uses" {
    var t: TestWorker = undefined;
    try t.init(.{});
    defer t.deinit();
    const w = &t.w;

    const s = w.sqe() orelse return error.SubmissionQueueFull;
    s.prep_nop();
    s.user_data = 0x5A5A;
    try std.testing.expectEqual(@as(u64, 0x5A5A), (try t.expectSqe(.NOP)).user_data);

    var pair: [2]sys.fd_t = undefined;
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.socketpair(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0, &pair)));
    defer sys.closeFd(pair[0]);
    defer sys.closeFd(pair[1]);
    try std.testing.expectEqual(@as(usize, 3), linux.write(pair[1], "abc", 3));
    const fill = t.nextFill();
    const r = w.sqe() orelse return error.SubmissionQueueFull;
    r.prep_rw(.RECV, pair[0], 0, 0, 0);
    r.flags |= linux.IOSQE_BUFFER_SELECT;
    r.buf_index = w.br.group;
    r.user_data = 0xB0B;
    try std.testing.expectEqual(@as(u64, 0xB0B), (try t.expectSqe(.RECV)).user_data);
    try t.expectNoSqe();

    var seen_nop = false;
    var seen_recv = false;
    _ = try w.ring.submit_and_wait(2);
    while (w.ring.cq_ready() > 0) {
        const cqe = try w.ring.copy_cqe();
        switch (cqe.user_data) {
            0x5A5A => seen_nop = true,
            0xB0B => {
                seen_recv = true;
                try std.testing.expectEqual(@as(i32, 3), cqe.res);
                try std.testing.expectEqual(@as(?u16, fill), wrk.bufferOf(cqe));
                try std.testing.expectEqualStrings("abc", w.br.data(fill)[0..3]);
            },
            else => return error.TestUnexpectedResult,
        }
    }
    try std.testing.expect(seen_nop and seen_recv);

    try std.testing.expect(w.br.noteConsumed(fill));
    w.br.take(fill, 0, 3);
    try t.expectReleased(&.{});
    w.br.release(fill);
    try t.expectReleased(&.{fill});

    const unread = w.sqe() orelse return error.SubmissionQueueFull;
    unread.prep_nop();
    _ = try w.ring.submit_and_wait(1);
    _ = try w.ring.copy_cqe();
    try std.testing.expectError(error.SubmittedBeforeRead, t.nextSqe());
}
