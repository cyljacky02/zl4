//! stderr.zig — where a run's stderr lines go once `detach` succeeded (#178): a
//! write that would block is kept here instead, and the writer goes on.
//! No thread whose progress the run depends on (the main thread's stop and
//! activation, the policy update's answer, a worker) then waits for a
//! reader, or for another thread writing a line. The descriptor zl4
//! inherited as stderr is shared with whoever started it, so its status
//! flags are never changed: a pipe is written through a description of its
//! own, opened non-blocking; a socket with MSG_DONTWAIT. A regular file or
//! anything else is written as before.
//!
//! What this promises is that zl4 does not wait for stderr, not that a
//! line arrives. Lines are kept, in order, while 256 KiB holds them; past
//! that a line is dropped and counted, and the count is written as soon as
//! the reader has taken the rest. Kept lines go out with the next line
//! written, or `pump`. At exit, `finish` writes what the reader has room
//! for at that moment and no more: zl4 does not wait at exit either, so
//! lines a stalled reader never took are lost.
//!
//! No writer waits for another (#178 review). A writer first copies its
//! line, then claims room in the store with a compare-and-swap (at most
//! `claim_tries`; each failure is another writer's claim succeeding),
//! fills it from that copy and marks it written. Whichever thread then
//! takes the drain flag writes records in order; a thread that finds the
//! flag taken leaves its line to the holder and returns. The holder stops
//! at a claimed record not yet marked, or when the reader has no room, and
//! never waits for either. So a thread stopped while it holds the flag or a
//! claim (preempted, traced) holds back later lines until it runs again,
//! and holds no thread: lines past the store are dropped and counted.

const std = @import("std");
const sys = @import("sys.zig");
const linux = std.os.linux;
const fd_t = linux.fd_t;

const ring_size = 256 * 1024;
const Mode = enum(u8) { direct, pipe, socket };

/// `sys.emitTo` writes no longer line.
const line_max = 2048;
const note_max = 128;
/// A claim that loses this many races to other writers drops its line.
const claim_tries = 1024;
/// EINTR on a non-blocking write: retried this many times, then kept.
const intr_tries = 4;
/// Passes a drainer makes for lines written while it held the flag.
const drain_passes = 8;

var mode: Mode = .direct;
var fd: fd_t = 2;
/// Records at 8-byte offsets: a header word, then the bytes. A header is
/// `marked | size << 32 | len` once written, 0 until then: the drainer
/// zeroes what it has written before giving the room back.
var ring: [ring_size / 8]u64 = @splat(0);
const marked: u64 = 1 << 63;
/// Monotonic byte offsets: `head` is the next record to write (moved only
/// by the drainer), `tail` the next free byte (claimed by writers).
var head: std.atomic.Value(usize) = .init(0);
var tail: std.atomic.Value(usize) = .init(0);
var draining: std.atomic.Value(bool) = .init(false);
/// Bytes of the head record already written (a socket's short send).
/// The drainer's alone.
var head_done: usize = 0;
var dropped: std.atomic.Value(u64) = .init(0);

pub const Detached = enum {
    pipe,
    socket,
    /// A regular file, a terminal or another kind: written as before.
    direct,
    /// A pipe, and no description of its own could be opened (no /proc,
    /// or the reader has gone): writes stay blocking.
    unavailable,
    /// What stderr is could not be read (statx refused): written as before.
    unidentified,
};

/// Before any thread exists. Every result but `.pipe` and `.socket` leaves
/// the writes blocking; the caller names `.unavailable` and `.unidentified`.
pub fn detach() Detached {
    var st: linux.Statx = undefined;
    if (linux.errno(linux.statx(2, "", linux.AT.EMPTY_PATH, .{ .TYPE = true, .INO = true }, &st)) != .SUCCESS or !st.mask.TYPE) return .unidentified;
    if (linux.S.ISSOCK(st.mode)) {
        mode = .socket;
        return .socket;
    }
    if (!linux.S.ISFIFO(st.mode)) return .direct;
    const rc = linux.openat(linux.AT.FDCWD, "/proc/self/fd/2", .{ .ACCMODE = .WRONLY, .NONBLOCK = true, .CLOEXEC = true }, 0);
    if (linux.errno(rc) != .SUCCESS) return .unavailable;
    const own: fd_t = @intCast(rc);
    var again: linux.Statx = undefined;
    if (linux.errno(linux.statx(own, "", linux.AT.EMPTY_PATH, .{ .TYPE = true, .INO = true }, &again)) != .SUCCESS or
        again.ino != st.ino or again.dev_major != st.dev_major or again.dev_minor != st.dev_minor)
    {
        sys.closeFd(own);
        return .unavailable;
    }
    fd = own;
    mode = .pipe;
    return .pipe;
}

/// Bytes written now, never waiting: 0 when the reader has no room.
/// A refusal other than that (no reader, a closed descriptor) counts
/// as written, as a blocking write's refusal always has.
fn tryWrite(bytes: []const u8) usize {
    for (0..intr_tries) |_| {
        const rc = switch (mode) {
            .pipe => linux.write(fd, bytes.ptr, bytes.len),
            .socket => linux.sendto(fd, bytes.ptr, bytes.len, linux.MSG.DONTWAIT | linux.MSG.NOSIGNAL, null, 0),
            .direct => unreachable,
        };
        switch (linux.errno(rc)) {
            .SUCCESS => return rc,
            .INTR => continue,
            .AGAIN => return 0,
            else => return bytes.len,
        }
    }
    return 0;
}

/// Whether lines go through here rather than straight to descriptor 2.
pub fn active() bool {
    return mode != .direct;
}

fn bytesAt(at: usize) *u8 {
    const all: *[ring_size]u8 = @ptrCast(&ring);
    return &all[at % ring_size];
}

fn headerAt(at: usize) *u64 {
    return &ring[(at % ring_size) / 8];
}

/// The count of lines dropped, as a line.
fn note(buf: *[note_max]u8, count: u64) []const u8 {
    return std.fmt.bufPrint(buf, "[warn ] {d} log line(s) were dropped here: stderr was not read while they were written\n", .{count}) catch unreachable;
}

fn sizeOf(len: usize) usize {
    return 8 + std.mem.alignForward(usize, len, 8);
}

/// Room for a record of `size` bytes, or null when the store has none.
/// Never waits: each failed swap is another writer's claim made.
fn claim(size: usize) ?usize {
    var at = tail.load(.monotonic);
    for (0..claim_tries) |_| {
        if (at + size > head.load(.acquire) + ring_size) return null;
        at = tail.cmpxchgWeak(at, at + size, .monotonic, .monotonic) orelse return at;
    }
    return null;
}

fn mark(at: usize, size: usize, len: usize) void {
    @atomicStore(u64, headerAt(at), marked | @as(u64, size) << 32 | len, .seq_cst);
}

/// Keeps a line, after the count of any dropped just before it.
fn keep(line: []const u8) void {
    const gap = dropped.load(.monotonic) > 0;
    const size = sizeOf(line.len + @as(usize, if (gap) note_max else 0));
    const at = claim(size) orelse {
        _ = dropped.fetchAdd(1, .monotonic);
        return;
    };
    var len: usize = 0;
    if (gap) {
        const count = dropped.swap(0, .monotonic);
        if (count > 0) {
            var buf: [note_max]u8 = undefined;
            for (note(&buf, count)) |c| {
                bytesAt(at + 8 + len).* = c;
                len += 1;
            }
        }
    }
    for (line) |c| {
        bytesAt(at + 8 + len).* = c;
        len += 1;
    }
    mark(at, size, len);
}

const Stop = enum {
    /// Nothing is kept, or only a record still being written.
    clear,
    /// The reader has no room.
    full,
    /// Another thread holds the drain flag.
    busy,
};

/// Writes marked records while the reader has room. The drainer's alone.
fn drainLocked() Stop {
    var buf: [line_max + note_max]u8 = undefined;
    while (true) {
        const h = head.load(.monotonic);
        if (h == tail.load(.acquire)) {
            const count = dropped.swap(0, .monotonic);
            if (count == 0) return .clear;
            // The reader took everything kept: the gap's count, as a record,
            // so a short send of it is finished, not repeated.
            var nb: [note_max]u8 = undefined;
            const text = note(&nb, count);
            const at = claim(sizeOf(text.len)) orelse {
                _ = dropped.fetchAdd(count, .monotonic);
                return .clear;
            };
            for (text, 0..) |c, i| bytesAt(at + 8 + i).* = c;
            mark(at, sizeOf(text.len), text.len);
            continue;
        }
        const header = @atomicLoad(u64, headerAt(h), .seq_cst);
        if (header & marked == 0) return .clear;
        const len: usize = @intCast(header & 0xffff_ffff);
        const size: usize = @intCast((header & ~marked) >> 32);
        for (buf[0..len], 0..) |*b, i| b.* = bytesAt(h + 8 + i).*;
        const rest = buf[head_done..len];
        const n = tryWrite(rest);
        if (n < rest.len) {
            head_done += n;
            return .full;
        }
        head_done = 0;
        var i: usize = 0;
        while (i < size) : (i += 8) headerAt(h + i).* = 0;
        head.store(h + size, .release);
    }
}

/// Whether a marked record or an unwritten count waits at the head.
fn ready() bool {
    const h = head.load(.seq_cst);
    if (h == tail.load(.seq_cst)) return dropped.load(.seq_cst) > 0;
    return @atomicLoad(u64, headerAt(h), .seq_cst) & marked != 0;
}

/// Drains unless another thread is: never waits for one. A writer that
/// marked its record while this thread held the flag found the flag taken
/// and left the record to it, so the flag is looked at again after it is
/// let go, a bounded number of times: what remains goes with the next
/// line or `pump`.
fn drain() Stop {
    var stop: Stop = .busy;
    for (0..drain_passes) |_| {
        if (draining.cmpxchgStrong(false, true, .seq_cst, .monotonic) != null) return stop;
        stop = drainLocked();
        draining.store(false, .seq_cst);
        if (stop == .full or !ready()) return stop;
    }
    return stop;
}

pub fn put(line: []const u8) void {
    // The line is read here, before anything is claimed: a writer stopped
    // while it reads holds nothing another writer needs.
    var copy: [line_max]u8 = undefined;
    const n = @min(line.len, line_max);
    @memcpy(copy[0..n], line[0..n]);
    keep(copy[0..n]);
    _ = drain();
}

/// Writes what is kept, as far as the reader has room. Never waits.
pub fn pump() void {
    if (mode == .direct) return;
    _ = drain();
}

/// At exit, once: writes kept lines while the reader has room right now.
/// Returns as soon as the reader has none, a write made no progress
/// though the poll said it could, another thread holds the drain flag or
/// a record is still being written: none of them is waited for. Each pass
/// writes at least a byte or returns, so there are at most `ring_size`.
pub fn finish() bool {
    if (mode == .direct) return true;
    if (draining.cmpxchgStrong(false, true, .seq_cst, .monotonic) != null) return false;
    defer draining.store(false, .seq_cst);
    var last: ?[2]usize = null;
    for (0..ring_size) |_| {
        if (drainLocked() == .clear) return head.load(.monotonic) == tail.load(.monotonic) and dropped.load(.monotonic) == 0;
        const now = [2]usize{ head.load(.monotonic), head_done };
        if (last) |l| if (l[0] == now[0] and l[1] == now[1]) return false;
        last = now;
        var pfd = [_]linux.pollfd{.{ .fd = fd, .events = linux.POLL.OUT, .revents = 0 }};
        const rc = linux.poll(&pfd, 1, 0);
        if (linux.errno(rc) != .SUCCESS or rc == 0 or pfd[0].revents & linux.POLL.OUT == 0 or
            pfd[0].revents & (linux.POLL.ERR | linux.POLL.HUP | linux.POLL.NVAL) != 0) return false;
    }
    return false;
}

fn testReset() void {
    if (mode != .direct and fd != 2) sys.closeFd(fd);
    mode = .direct;
    fd = 2;
    head.store(0, .monotonic);
    tail.store(0, .monotonic);
    head_done = 0;
    dropped.store(0, .monotonic);
    draining.store(false, .monotonic);
    ring = @splat(0);
}

// ---------------------------------------------------------------------------
// tests: stderr is a real pipe the test holds, given to `detach` as
// descriptor 2; writers are real threads.
// ---------------------------------------------------------------------------

const testing = std.testing;

const TestPipe = struct {
    r: fd_t,
    w: fd_t,
    got: []u8,
    n: usize = 0,

    var store: [1 << 20]u8 = undefined;

    fn init() !TestPipe {
        var fds: [2]fd_t = undefined;
        try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.pipe2(&fds, .{ .CLOEXEC = true, .NONBLOCK = true })));
        // One page: a reader with no room is quick to make.
        _ = linux.fcntl(fds[1], linux.F.SETPIPE_SZ, 4096);
        const saved = linux.dup(2);
        try testing.expectEqual(linux.E.SUCCESS, linux.errno(saved));
        _ = linux.dup2(fds[1], 2);
        const d = detach();
        _ = linux.dup2(@intCast(saved), 2);
        sys.closeFd(@intCast(saved));
        try testing.expectEqual(Detached.pipe, d);
        return .{ .r = fds[0], .w = fds[1], .got = &store };
    }

    fn deinit(self: *TestPipe) void {
        testReset();
        sys.closeFd(self.r);
        sys.closeFd(self.w);
    }

    /// Leaves the reader no room: '~' bytes, which `read` skips.
    fn fill(self: *TestPipe) void {
        const tilde: [4096]u8 = @splat('~');
        _ = linux.write(self.w, &tilde, tilde.len);
        while (linux.errno(linux.write(self.w, &tilde, 1)) == .SUCCESS) {}
    }

    /// Takes what the pipe holds now.
    fn read(self: *TestPipe) void {
        var buf: [4096]u8 = undefined;
        while (true) {
            const rc = linux.read(self.r, &buf, buf.len);
            if (linux.errno(rc) != .SUCCESS or rc == 0) return;
            for (buf[0..rc]) |c| if (c != '~') {
                self.got[self.n] = c;
                self.n += 1;
            };
        }
    }

    /// Reads and pumps until `want` has arrived or a second has passed.
    fn readUntil(self: *TestPipe, want: []const u8) bool {
        const end = sys.nowMs() + 1000;
        while (sys.nowMs() < end) {
            self.read();
            if (std.mem.indexOf(u8, self.got[0..self.n], want) != null) return true;
            pump();
            sys.sleepMs(1);
        }
        return false;
    }

    fn text(self: *const TestPipe) []const u8 {
        return self.got[0..self.n];
    }
};

/// A writer that stops in the middle of reading its line: the line lives
/// on a page it may not read, and the fault waits until `released`.
const Stall = struct {
    var page: [*]align(4096) u8 = undefined;
    var entered: std.atomic.Value(bool) = .init(false);
    var released: std.atomic.Value(bool) = .init(false);

    fn onFault(_: linux.SIG, _: *const linux.siginfo_t, _: ?*anyopaque) callconv(.c) void {
        entered.store(true, .release);
        var waited: u32 = 0;
        while (!released.load(.acquire) and waited < 20_000) : (waited += 1) sys.sleepMs(1);
        _ = linux.mprotect(page, 4096, .{ .READ = true, .WRITE = true });
    }

    fn writer(len: usize) void {
        put(page[0..len]);
    }
};

test "a writer stalled in the middle of its line holds up no other writer" {
    var p = try TestPipe.init();
    defer p.deinit();
    p.fill();
    // A line kept already: the next writer copies its line into the store.
    put("[info ] kept before\n");
    const addr = linux.mmap(null, 4096, .{ .READ = true, .WRITE = true }, .{ .TYPE = .PRIVATE, .ANONYMOUS = true }, -1, 0);
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(addr));
    Stall.page = @ptrFromInt(addr);
    defer _ = linux.munmap(Stall.page, 4096);
    const stalled_line = "[info ] the stalled writer's line\n";
    @memcpy(Stall.page[0..stalled_line.len], stalled_line);
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.mprotect(Stall.page, 4096, .{})));
    Stall.entered.store(false, .monotonic);
    Stall.released.store(false, .monotonic);
    var act: linux.Sigaction = .{ .handler = .{ .sigaction = Stall.onFault }, .mask = linux.sigemptyset(), .flags = linux.SA.SIGINFO };
    var old: linux.Sigaction = undefined;
    _ = linux.sigaction(.SEGV, &act, &old);
    defer _ = linux.sigaction(.SEGV, &old, null);

    const a = try std.Thread.spawn(.{}, Stall.writer, .{stalled_line.len});
    var end = sys.nowMs() + 2000;
    while (!Stall.entered.load(.acquire) and sys.nowMs() < end) sys.sleepMs(1);
    const stalled = Stall.entered.load(.acquire);

    var peer_done: std.atomic.Value(bool) = .init(false);
    const b = try std.Thread.spawn(.{}, struct {
        fn run(done: *std.atomic.Value(bool)) void {
            put("[info ] the peer's line\n");
            done.store(true, .release);
        }
    }.run, .{&peer_done});
    end = sys.nowMs() + 1000;
    while (!peer_done.load(.acquire) and sys.nowMs() < end) sys.sleepMs(1);
    const peer_returned = peer_done.load(.acquire);
    // The peer's line reaches the reader while the writer is still stalled.
    const peer_arrived = peer_returned and p.readUntil("the peer's line");

    Stall.released.store(true, .release);
    a.join();
    b.join();
    const both = p.readUntil("the stalled writer's line") and p.readUntil("the peer's line");
    try testing.expect(stalled);
    try testing.expect(peer_returned);
    try testing.expect(peer_arrived);
    try testing.expect(both);
}

test "concurrent writers: every line arrives, each writer's in its order, none dropped" {
    var p = try TestPipe.init();
    defer p.deinit();
    const writers = 4;
    const per = 1500;
    var stop_reader: std.atomic.Value(bool) = .init(false);
    const Reader = struct {
        fn run(pp: *TestPipe, stop: *std.atomic.Value(bool)) void {
            while (!stop.load(.acquire)) {
                pp.read();
                sys.sleepMs(1);
            }
        }
    };
    const reader = try std.Thread.spawn(.{}, Reader.run, .{ &p, &stop_reader });
    var ts: [writers]std.Thread = undefined;
    for (&ts, 0..) |*t, i| t.* = try std.Thread.spawn(.{}, struct {
        fn run(w: usize) void {
            var buf: [64]u8 = undefined;
            for (0..per) |j| put(std.fmt.bufPrint(&buf, "[info ] w{d} n={d}\n", .{ w, j }) catch unreachable);
        }
    }.run, .{i});
    for (ts) |t| t.join();
    var buf: [64]u8 = undefined;
    var ok = true;
    for (0..writers) |w| ok = ok and p.readUntil(std.fmt.bufPrint(&buf, "w{d} n={d}\n", .{ w, per - 1 }) catch unreachable);
    stop_reader.store(true, .release);
    reader.join();
    p.read();
    try testing.expect(ok);
    try testing.expect(std.mem.indexOf(u8, p.text(), "dropped") == null);
    var next: [writers]usize = @splat(0);
    var lines = std.mem.splitScalar(u8, p.text(), '\n');
    while (lines.next()) |l| {
        if (l.len == 0) continue;
        const at_w = std.mem.indexOf(u8, l, "] w").? + 3;
        const at_n = std.mem.indexOf(u8, l, " n=").?;
        const w = try std.fmt.parseInt(usize, l[at_w..at_n], 10);
        const j = try std.fmt.parseInt(usize, l[at_n + 3 ..], 10);
        try testing.expectEqual(next[w], j);
        next[w] += 1;
    }
    for (next) |n| try testing.expectEqual(@as(usize, per), n);
}

test "a stalled reader: lines are kept in order, then dropped and counted once, kept + dropped = written" {
    var p = try TestPipe.init();
    defer p.deinit();
    p.fill();
    const total = 20_000;
    var buf: [64]u8 = undefined;
    for (0..total) |j| put(std.fmt.bufPrint(&buf, "[info ] line n={d}\n", .{j}) catch unreachable);
    try testing.expect(p.readUntil("were dropped here"));
    put("[info ] after\n");
    try testing.expect(p.readUntil("after\n"));
    var kept: usize = 0;
    var notes: usize = 0;
    var count: usize = 0;
    var lines = std.mem.splitScalar(u8, p.text(), '\n');
    while (lines.next()) |l| {
        if (std.mem.indexOf(u8, l, "line n=")) |at| {
            try testing.expectEqual(@as(usize, 0), notes);
            try testing.expectEqual(kept, try std.fmt.parseInt(usize, l[at + 7 ..], 10));
            kept += 1;
        } else if (std.mem.indexOf(u8, l, " log line(s) were dropped here")) |at| {
            notes += 1;
            count += try std.fmt.parseInt(usize, l["[warn ] ".len..at], 10);
        }
    }
    try testing.expectEqual(@as(usize, 1), notes);
    try testing.expect(kept > 0);
    try testing.expectEqual(@as(usize, total), kept + count);
    // At exit nothing is left to write, and nothing waits.
    try testing.expect(finish());
}
