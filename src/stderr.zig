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
//! that a line is dropped and counted. The count is written ahead of the
//! first line claimed after the drops, or on its own as soon as the reader
//! has taken the rest, whichever comes first. Kept lines go out with the
//! next line written, or `pump`. At exit, `finish` writes what the reader has room
//! for at that moment and no more: zl4 does not wait at exit either, so
//! lines a stalled reader never took are lost.
//!
//! No writer waits for another (#178 review). A writer first copies its
//! line, then claims room in the store with a strong compare-and-swap (at
//! most `claim_tries` attempts; a strong swap fails only when another
//! writer moved the tail first). The same swap takes the count of lines
//! dropped since the last claim, kept in the tail's word, so that count is
//! written in this record, ahead of its line, even if a later writer
//! finishes first. It fills the record from its copy, marks it written and
//! raises `wanted`. Whichever thread then takes the drain flag writes
//! records in order, up to the tail it saw when it began and at most one
//! record of its own for a count no claim took, which it claims only where
//! the tail still is; so a drain ends however fast others write. Drops past
//! 65535 in one gap, or a drop that lost every race, are counted aside and
//! go with the next count written, possibly after a line claimed later.
//! A thread that finds the flag taken leaves its line to the holder and
//! returns; the holder looks at `wanted` after letting the flag go and
//! drains again, at most `drain_passes` times. Only the flag's holder reads
//! the store, and a writer touches only the record it claimed. The holder
//! stops at a claimed record not yet marked, or when the reader has no
//! room, and never waits for either. So a thread stopped while it holds the
//! flag or a claim (preempted, traced) holds back later lines until it runs
//! again, and holds no thread: lines past the store are dropped and counted.

const std = @import("std");
const builtin = @import("builtin");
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
/// by the drainer). `tail` packs the next free byte (claimed by writers) in
/// its low `offset_bits` with, above them, the lines dropped since the last
/// claim (`pending`, at most `max_pending`): a claim takes that count with
/// the same compare-and-swap that takes its room, so the count goes with
/// the first record claimed after the lines it counts, never a later one.
var head: std.atomic.Value(usize) = .init(0);
var tail: std.atomic.Value(u64) = .init(0);
var draining: std.atomic.Value(bool) = .init(false);
/// Bytes of the head record already written (a socket's short send).
/// The drainer's alone.
var head_done: usize = 0;
/// Lines dropped that `tail` could not count: past `max_pending` in one
/// gap, or a drop that lost `claim_tries` races. Taken by the next claim
/// that reserves room for a count, so only these can be counted after a
/// line claimed later than they were dropped.
var excess: std.atomic.Value(u64) = .init(0);
const offset_bits = 48;
const offset_mask: u64 = (1 << offset_bits) - 1;
const max_pending: u64 = (1 << (64 - offset_bits)) - 1;

fn offsetOf(w: u64) usize {
    return @intCast(w & offset_mask);
}

fn pendingOf(w: u64) u64 {
    return w >> offset_bits;
}

fn pack(offset: usize, pending: u64) u64 {
    return (@as(u64, offset) & offset_mask) | pending << offset_bits;
}
/// Raised by a writer after marking its record (or dropping its line),
/// lowered by the drainer before each pass: a record marked after a pass
/// began is drained again once the flag is let go.
var wanted: std.atomic.Value(bool) = .init(false);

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

/// A record's room, and the count of lines dropped before it that it must
/// write ahead of its line.
const Claim = struct { at: usize, size: usize, count: u64 };

/// Room for a record of a `len`-byte line, with room for a count of dropped
/// lines ahead of it when there is one to take, or null when the line is
/// dropped: the store has no room (the drop is counted in `tail`, or in
/// `excess` past `max_pending`), or `claim_tries` attempts all lost (counted
/// in `excess`). Never waits: a strong swap fails only when another writer
/// moved the tail first.
fn claim(len: usize) ?Claim {
    var w = tail.load(.monotonic);
    for (0..claim_tries) |_| {
        const at = offsetOf(w);
        const pending = pendingOf(w);
        const gap = pending > 0 or excess.load(.monotonic) > 0;
        const size = sizeOf(len + @as(usize, if (gap) note_max else 0));
        if (at + size > head.load(.acquire) + ring_size) {
            if (pending == max_pending) {
                _ = excess.fetchAdd(1, .monotonic);
                return null;
            }
            w = tail.cmpxchgStrong(w, pack(at, pending + 1), .monotonic, .monotonic) orelse return null;
            continue;
        }
        if (tail.cmpxchgStrong(w, pack(at + size, 0), .monotonic, .monotonic)) |seen| {
            w = seen;
            continue;
        }
        return .{ .at = at, .size = size, .count = pending + if (gap) excess.swap(0, .monotonic) else 0 };
    }
    _ = excess.fetchAdd(1, .monotonic);
    return null;
}

fn mark(at: usize, size: usize, len: usize) void {
    @atomicStore(u64, headerAt(at), marked | @as(u64, size) << 32 | len, .seq_cst);
}

/// Keeps a line, after the count of any dropped just before it.
fn keep(line: []const u8) void {
    const c = claim(line.len) orelse {
        wanted.store(true, .seq_cst);
        return;
    };
    testHold(.claim);
    var len: usize = 0;
    if (c.count > 0) {
        var buf: [note_max]u8 = undefined;
        for (note(&buf, c.count)) |b| {
            bytesAt(c.at + 8 + len).* = b;
            len += 1;
        }
    }
    for (line) |b| {
        bytesAt(c.at + 8 + len).* = b;
        len += 1;
    }
    mark(c.at, c.size, len);
    wanted.store(true, .seq_cst);
}

const Stop = enum {
    /// Nothing is kept, or only a record still being written.
    clear,
    /// The reader has no room.
    full,
    /// Another thread holds the drain flag.
    busy,
};

/// Writes marked records while the reader has room, up to the tail seen
/// when it began and at most one count of dropped lines: bounded however
/// fast other threads write. The flag holder's alone.
fn drainLocked() Stop {
    testHold(.drain);
    var buf: [line_max + note_max]u8 = undefined;
    var end = offsetOf(tail.load(.acquire));
    var noted = false;
    while (true) {
        const h = head.load(.monotonic);
        if (h == end) {
            // The reader took everything kept. A count of lines dropped since
            // goes out now, as a record of its own (so a short send of it is
            // finished, not repeated), but only where the tail still is: the
            // swap that claims it fails if any writer claimed meanwhile, and
            // that writer's record took the count. So the drain ends at its
            // snapshot plus at most this one record.
            const w = tail.load(.acquire);
            if (noted or offsetOf(w) != h) return .clear;
            if (pendingOf(w) == 0 and excess.load(.monotonic) == 0) return .clear;
            testHold(.note);
            const size = sizeOf(note_max);
            if (tail.cmpxchgStrong(w, pack(h + size, 0), .monotonic, .monotonic) != null) return .clear;
            noted = true;
            const count = pendingOf(w) + excess.swap(0, .monotonic);
            var nb: [note_max]u8 = undefined;
            const text = if (count > 0) note(&nb, count) else "";
            for (text, 0..) |c, i| bytesAt(h + 8 + i).* = c;
            mark(h, size, text.len);
            end = h + size;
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

/// Drains unless another thread is: never waits for one. A writer that
/// marked its record while this thread held the flag found the flag taken
/// and left the record to it; it raised `wanted`, so this thread drains
/// again after letting the flag go, a bounded number of times: what
/// remains goes with the next line or `pump`.
fn drain() Stop {
    var stop: Stop = .busy;
    for (0..drain_passes) |_| {
        if (draining.cmpxchgStrong(false, true, .seq_cst, .monotonic) != null) return stop;
        wanted.store(false, .seq_cst);
        stop = drainLocked();
        draining.store(false, .seq_cst);
        if (stop == .full or !wanted.load(.seq_cst)) return stop;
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

/// One line at once, ahead of anything kept, then what is kept: for a caller
/// about to end the process that may have interrupted any writer, on its own
/// thread too (stop_deadline.zig). Never waits: without room the line is lost.
pub fn lastWords(line: []const u8) void {
    if (mode == .direct) {
        var pfd = [_]linux.pollfd{.{ .fd = 2, .events = linux.POLL.OUT, .revents = 0 }};
        if (linux.errno(linux.poll(&pfd, 1, 0)) != .SUCCESS or pfd[0].revents & linux.POLL.OUT == 0) return;
        _ = linux.write(2, line.ptr, line.len);
        return;
    }
    if (tryWrite(line) == line.len) _ = finish();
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
        if (drainLocked() == .clear) {
            const w = tail.load(.monotonic);
            return head.load(.monotonic) == offsetOf(w) and pendingOf(w) == 0 and excess.load(.monotonic) == 0;
        }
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

/// Tests only: one thread stops at `at` with what it holds there (a claim
/// not yet marked, or the drain flag) until `hold_release`. Compiled out
/// of the program.
const Hold = enum(u8) { none, claim, drain, note };
var hold_at: std.atomic.Value(Hold) = .init(.none);
var holding: std.atomic.Value(bool) = .init(false);
var hold_release: std.atomic.Value(bool) = .init(false);

inline fn testHold(at: Hold) void {
    if (!builtin.is_test) return;
    if (hold_at.load(.seq_cst) != at or hold_at.cmpxchgStrong(at, .none, .seq_cst, .seq_cst) != null) return;
    holding.store(true, .seq_cst);
    var waited: u32 = 0;
    while (!hold_release.load(.seq_cst) and waited < 10_000) : (waited += 1) sys.sleepMs(1);
    holding.store(false, .seq_cst);
}

fn testReset() void {
    if (mode != .direct and fd != 2) sys.closeFd(fd);
    mode = .direct;
    fd = 2;
    head.store(0, .monotonic);
    tail.store(0, .monotonic);
    head_done = 0;
    excess.store(0, .monotonic);
    draining.store(false, .monotonic);
    wanted.store(false, .monotonic);
    ring = @splat(0);
    hold_at.store(.none, .monotonic);
    hold_release.store(false, .monotonic);
    holding.store(false, .monotonic);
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

    var store: [1 << 22]u8 = undefined;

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

    /// Takes what the pipe holds now, while `got` has room for a whole
    /// read: a test that reads more than `got` holds fails on what it did
    /// not read, never writes past it.
    fn read(self: *TestPipe) void {
        var buf: [4096]u8 = undefined;
        while (self.n + buf.len <= self.got.len) {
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

    /// Forgets the first `n` bytes read, keeping the rest in order: for a
    /// reader that has parsed them and reads on for longer than `got` holds.
    fn consume(self: *TestPipe, n: usize) void {
        std.mem.copyForwards(u8, self.got[0 .. self.n - n], self.got[n..self.n]);
        self.n -= n;
    }
};

/// A writer thread whose `put` stops at `at` (holding a claim or the drain
/// flag), the hold released and the thread joined on every path.
const Held = struct {
    thread: std.Thread,

    fn start(at: Hold, line: []const u8) !Held {
        hold_release.store(false, .seq_cst);
        holding.store(false, .seq_cst);
        hold_at.store(at, .seq_cst);
        const t = try std.Thread.spawn(.{}, put, .{line});
        const end = sys.nowMs() + 2000;
        while (!holding.load(.seq_cst) and sys.nowMs() < end) sys.sleepMs(1);
        return .{ .thread = t };
    }

    /// A thread that only pumps, stopping at `at`.
    fn startPump(at: Hold) !Held {
        hold_release.store(false, .seq_cst);
        holding.store(false, .seq_cst);
        hold_at.store(at, .seq_cst);
        const t = try std.Thread.spawn(.{}, pump, .{});
        const end = sys.nowMs() + 2000;
        while (!holding.load(.seq_cst) and sys.nowMs() < end) sys.sleepMs(1);
        return .{ .thread = t };
    }

    fn stop(self: Held) void {
        hold_at.store(.none, .seq_cst);
        hold_release.store(true, .seq_cst);
        self.thread.join();
    }
};

/// Writes `n` lines on a thread of its own; whether it finished within `ms`.
fn writesWithin(n: usize, ms: u64) !bool {
    var done: std.atomic.Value(bool) = .init(false);
    const t = try std.Thread.spawn(.{}, struct {
        fn run(count: usize, d: *std.atomic.Value(bool)) void {
            var buf: [64]u8 = undefined;
            for (0..count) |j| put(std.fmt.bufPrint(&buf, "[info ] peer n={d}\n", .{j}) catch unreachable);
            d.store(true, .release);
        }
    }.run, .{ n, &done });
    const end = sys.nowMs() + ms;
    while (!done.load(.acquire) and sys.nowMs() < end) sys.sleepMs(1);
    const ok = done.load(.acquire);
    t.join();
    return ok;
}

/// The peer lines read, in order and accounted: kept + counted = `n`.
fn accountPeer(p: *const TestPipe, n: usize) !void {
    var kept: usize = 0;
    var last: ?usize = null;
    var count: usize = 0;
    var lines = std.mem.splitScalar(u8, p.text(), '\n');
    while (lines.next()) |l| {
        if (std.mem.indexOf(u8, l, "peer n=")) |at| {
            const j = try std.fmt.parseInt(usize, l[at + 7 ..], 10);
            if (last) |x| try testing.expect(j > x);
            last = j;
            kept += 1;
        } else if (std.mem.indexOf(u8, l, " log line(s) were dropped here")) |at| {
            count += try std.fmt.parseInt(usize, l["[warn ] ".len..at], 10);
        }
    }
    try testing.expectEqual(n, kept + count);
}

/// Lines dropped and counted, their count not yet written, with room in the
/// store: the reader had no room while `n` lines were written past the
/// store's end, then took one pipe's worth, which a drain refilled from the
/// store's oldest records without reaching its end.
fn dropsPending(p: *TestPipe, n: usize) !void {
    p.fill();
    var buf: [64]u8 = undefined;
    for (0..n) |j| put(std.fmt.bufPrint(&buf, "[info ] peer n={d}\n", .{j}) catch unreachable);
    p.read();
    pump();
    p.read();
    try testing.expect(std.mem.indexOf(u8, p.text(), "peer n=") != null);
    try testing.expect(std.mem.indexOf(u8, p.text(), "were dropped here") == null);
}

/// Where `what` first is in what was read; fails if it never came.
fn placeOf(p: *const TestPipe, what: []const u8) !usize {
    return std.mem.indexOf(u8, p.text(), what) orelse error.TestExpectedLine;
}

test "the count of dropped lines comes before the first line kept after them, though its writer pauses after its claim" {
    var p = try TestPipe.init();
    defer p.deinit();
    const n = 20_000;
    try dropsPending(&p, n);
    // The first line claimed after the gap; its writer stops before it
    // fills its record. A later writer then keeps its own line.
    const held = try Held.start(.claim, "[info ] first after the gap\n");
    var released = false;
    defer if (!released) held.stop();
    try testing.expect(holding.load(.seq_cst));
    put("[info ] second after the gap\n");
    held.stop();
    released = true;
    _ = linux.fcntl(p.w, linux.F.SETPIPE_SZ, 1 << 20);
    try testing.expect(p.readUntil("second after the gap"));
    const at_note = try placeOf(&p, "were dropped here");
    try testing.expect(at_note < try placeOf(&p, "first after the gap"));
    try testing.expect(try placeOf(&p, "first after the gap") < try placeOf(&p, "second after the gap"));
    try testing.expectEqual(@as(usize, 1), std.mem.count(u8, p.text(), "were dropped here"));
    try accountPeer(&p, n);
}

test "a drain writing the count of dropped lines puts it before a line claimed meanwhile, and stops at its snapshot" {
    var p = try TestPipe.init();
    defer p.deinit();
    const n = 20_000;
    try dropsPending(&p, n);
    // Room for the whole store: the drain reaches its end and is about to
    // write the count when it stops; a writer keeps a line meanwhile.
    _ = linux.fcntl(p.w, linux.F.SETPIPE_SZ, 1 << 20);
    const held = try Held.startPump(.note);
    var released = false;
    defer if (!released) held.stop();
    try testing.expect(holding.load(.seq_cst));
    put("[info ] claimed meanwhile\n");
    held.stop();
    released = true;
    try testing.expect(p.readUntil("claimed meanwhile"));
    try testing.expect(try placeOf(&p, "were dropped here") < try placeOf(&p, "claimed meanwhile"));
    try testing.expectEqual(@as(usize, 1), std.mem.count(u8, p.text(), "were dropped here"));
    try accountPeer(&p, n);
}

test "a writer stopped holding a claim holds up no other writer, only the lines after its own" {
    var p = try TestPipe.init();
    defer p.deinit();
    const held = try Held.start(.claim, "[info ] the held writer's line\n");
    var released = false;
    defer if (!released) held.stop();
    const was_held = holding.load(.seq_cst);
    const returned = try writesWithin(100, 1000);
    // The peer's lines wait behind the held claim: kept, not written.
    p.read();
    const early = std.mem.indexOf(u8, p.text(), "peer n=") != null;
    held.stop();
    released = true;
    const both = p.readUntil("the held writer's line") and p.readUntil("peer n=99\n");
    try testing.expect(was_held);
    try testing.expect(returned);
    try testing.expect(!early);
    try testing.expect(both);
    try testing.expect(std.mem.indexOf(u8, p.text(), "the held writer's line").? < std.mem.indexOf(u8, p.text(), "peer n=0\n").?);
    try accountPeer(&p, 100);
}

test "a writer stopped while it holds the drain flag holds up no other writer; past the store lines are dropped and counted" {
    var p = try TestPipe.init();
    defer p.deinit();
    const held = try Held.start(.drain, "[info ] the draining writer's line\n");
    var released = false;
    defer if (!released) held.stop();
    const was_held = holding.load(.seq_cst);
    // More than the store holds, while the drain flag's holder is stopped.
    const n = 20_000;
    const returned = try writesWithin(n, 5000);
    held.stop();
    released = true;
    const all = p.readUntil("were dropped here") and p.readUntil("the draining writer's line");
    put("[info ] after\n");
    const after = p.readUntil("after\n");
    try testing.expect(was_held);
    try testing.expect(returned);
    try testing.expect(all and after);
    try accountPeer(&p, n);
    try testing.expect(finish());
}

/// How the reader of `concurrentWriters` takes what is written: the pipe's
/// size (0 leaves the one page `TestPipe.init` sets), and a pause after
/// each look, which makes it a slow reader.
const Pace = struct { pipe_bytes: i32, pause_ms: u64 };

/// Four writers write lines of their own numbering and length until the
/// reader has itself read more than twice the store in kept records, so
/// the store has wrapped more than twice however slow the reader is: then
/// each stops and reports how many it wrote. A run that reaches no such
/// point by `deadline_ms` is its own failure, `error.WorkloadDeadline`, not
/// a pass. Every line read must be whole, each writer's in order and each
/// once, and the lines read plus the dropped ones counted must be exactly
/// the lines the writers report.
fn concurrentWriters(pace: Pace) !void {
    var p = try TestPipe.init();
    defer p.deinit();
    if (pace.pipe_bytes > 0) _ = linux.fcntl(p.w, linux.F.SETPIPE_SZ, @intCast(pace.pipe_bytes));
    const writers = 4;
    const deadline_ms = 30_000;
    const deadline = sys.nowMs() + deadline_ms;
    var enough: std.atomic.Value(bool) = .init(false);
    var counts: [writers]std.atomic.Value(usize) = @splat(.init(0));
    var finished: std.atomic.Value(usize) = .init(0);
    var ts: [writers]std.Thread = undefined;
    var spawned: usize = 0;
    // Joined on every path: a failure below first lets the writers stop.
    defer {
        enough.store(true, .release);
        for (ts[0..spawned]) |t| t.join();
    }
    for (&ts, 0..) |*t, i| {
        t.* = try std.Thread.spawn(.{}, struct {
            fn run(w: usize, stop: *std.atomic.Value(bool), count: *std.atomic.Value(usize), f: *std.atomic.Value(usize), until: u64) void {
                var buf: [128]u8 = undefined;
                const pad: [64]u8 = @splat('p');
                var j: usize = 0;
                while (!stop.load(.acquire) and sys.nowMs() < until) : (j += 1)
                    put(std.fmt.bufPrint(&buf, "[info ] w{d} n={d} {s}\n", .{ w, j, pad[0 .. j % 41] }) catch unreachable);
                count.store(j, .release);
                _ = f.fetchAdd(1, .release);
            }
        }.run, .{ i, &enough, &counts[i], &finished, deadline });
        spawned += 1;
    }
    // This thread is the only reader.
    var seen: usize = 0;
    var notes: usize = 0;
    var next: [writers]usize = @splat(0);
    var written_bytes: usize = 0;
    var total: ?usize = null;
    var at: usize = 0;
    // The writers stop by `deadline`; what they kept is read within 10 s more.
    while (sys.nowMs() < deadline + 10_000) {
        p.read();
        pump();
        while (std.mem.indexOfScalarPos(u8, p.text(), at, '\n')) |nl| {
            const l = p.text()[at..nl];
            at = nl + 1;
            if (std.mem.indexOf(u8, l, " log line(s) were dropped here")) |k| {
                notes += try std.fmt.parseInt(usize, l["[warn ] ".len..k], 10);
                continue;
            }
            written_bytes += sizeOf(l.len + 1);
            const at_w = std.mem.indexOf(u8, l, "] w").? + 3;
            const at_n = std.mem.indexOf(u8, l, " n=").?;
            const sp = std.mem.lastIndexOfScalar(u8, l, ' ').?;
            const w = try std.fmt.parseInt(usize, l[at_w..at_n], 10);
            const j = try std.fmt.parseInt(usize, l[at_n + 3 .. sp], 10);
            try testing.expect(j >= next[w]);
            try testing.expectEqual(j % 41, l.len - sp - 1);
            for (l[sp + 1 ..]) |c| try testing.expectEqual(@as(u8, 'p'), c);
            next[w] = j + 1;
            seen += 1;
        }
        // Parsed: forgotten, so an open-ended run never outgrows `got`.
        p.consume(at);
        at = 0;
        if (written_bytes > 2 * ring_size) enough.store(true, .release);
        if (total == null and finished.load(.acquire) == writers) {
            var sum: usize = 0;
            for (&counts) |*c| sum += c.load(.acquire);
            total = sum;
        }
        if (total) |t| if (seen + notes >= t) break;
        if (pace.pause_ms > 0) sys.sleepMs(pace.pause_ms);
    }
    std.debug.print("concurrent: pipe {d} pause {d} ms: kept {d} counted {d} of {?d} written, record bytes {d}\n", .{ pace.pipe_bytes, pace.pause_ms, seen, notes, total, written_bytes });
    // The writers stopped at the deadline, not because the reader had read
    // enough: the workload never reached what this test is about.
    if (!enough.load(.acquire) or written_bytes <= 2 * ring_size) return error.WorkloadDeadline;
    try testing.expect(total != null);
    try testing.expectEqual(total.?, seen + notes);
    try testing.expect(written_bytes > 2 * ring_size);
}

test "concurrent writers, the store wrapped many times: each line whole, each writer's in order, kept + counted = written" {
    for (0..3) |_| try concurrentWriters(.{ .pipe_bytes = 1 << 20, .pause_ms = 0 });
}

test "concurrent writers and a slow reader on a one-page pipe: the store still wraps more than twice, every line accounted" {
    try concurrentWriters(.{ .pipe_bytes = 0, .pause_ms = 5 });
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
