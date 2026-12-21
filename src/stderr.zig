//! stderr.zig — where a run's stderr lines go once `detach` succeeded (#178): a
//! write that would block is kept here instead, and the writer goes on.
//! No thread whose progress the run depends on (the main thread's stop and
//! activation, the policy update's answer, a worker) then waits for a
//! reader. The descriptor zl4 inherited as stderr is shared with whoever
//! started it, so its status flags are never changed: a pipe is written
//! through a description of its own, opened non-blocking; a socket with
//! MSG_DONTWAIT. A regular file or anything else is written as before.
//!
//! What this promises is that zl4 does not wait for stderr, not that a
//! line arrives. Lines are kept, in order, while 256 KiB holds them; past
//! that a line is dropped and counted, and the count is written as soon as
//! the reader has taken the rest. Kept lines go out with the next line
//! written, or `pump`. At exit, `finish` writes what the reader has room
//! for at that moment and no more: zl4 does not wait at exit either, so
//! lines a stalled reader never took are lost.

const std = @import("std");
const sys = @import("sys.zig");
const linux = std.os.linux;
const fd_t = linux.fd_t;

const ring_size = 256 * 1024;
const Mode = enum(u8) { direct, pipe, socket };

var mode: Mode = .direct;
var fd: fd_t = 2;
var lock: std.atomic.Value(bool) = .init(false);
var ring: [ring_size]u8 = undefined;
/// Monotonic byte offsets: `head` is the next byte to write, `tail` the
/// next free one. A record is a u16 length, then its bytes.
var head: usize = 0;
var tail: usize = 0;
/// Bytes of the head record already written (a socket's short send).
var head_done: usize = 0;
var dropped: u64 = 0;

pub const Detached = enum { pipe, socket, direct, unavailable };

/// Before any thread exists. `.unavailable`: stderr is a pipe and no
/// description of its own could be opened (no /proc, or the reader
/// has gone), so writes stay blocking.
pub fn detach() Detached {
    var st: linux.Statx = undefined;
    if (linux.errno(linux.statx(2, "", linux.AT.EMPTY_PATH, .{ .TYPE = true, .INO = true }, &st)) != .SUCCESS) return .direct;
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

fn acquire() void {
    while (lock.cmpxchgWeak(false, true, .acquire, .monotonic) != null) std.atomic.spinLoopHint();
}
fn release() void {
    lock.store(false, .release);
}

/// Bytes written now, never waiting: 0 when the reader has no room.
/// A refusal other than that (no reader, a closed descriptor) counts
/// as written, as a blocking write's refusal always has.
fn tryWrite(bytes: []const u8) usize {
    while (true) {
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
}

/// Whether lines go through here rather than straight to descriptor 2.
pub fn active() bool {
    return mode != .direct;
}

fn pending() bool {
    return head != tail;
}

fn peekLen() usize {
    return @as(usize, ring[head % ring_size]) | @as(usize, ring[(head + 1) % ring_size]) << 8;
}

/// Writes kept records while the reader has room. True if all went.
fn pumpLocked() bool {
    var buf: [2048 + 64]u8 = undefined;
    while (pending()) {
        const len = peekLen();
        for (buf[0..len], 0..) |*b, i| b.* = ring[(head + 2 + i) % ring_size];
        const rest = buf[head_done..len];
        const n = tryWrite(rest);
        if (n < rest.len) {
            head_done += n;
            return false;
        }
        head += 2 + len;
        head_done = 0;
    }
    if (dropped > 0) {
        const note = std.fmt.bufPrint(&buf, "[warn ] {d} log line(s) were dropped: stderr was not read while they were written\n", .{dropped}) catch return true;
        if (tryWrite(note) < note.len) return false;
        dropped = 0;
    }
    return true;
}

fn keep(bytes: []const u8) void {
    if (ring_size - (tail - head) < 2 + bytes.len) {
        dropped += 1;
        return;
    }
    ring[tail % ring_size] = @truncate(bytes.len);
    ring[(tail + 1) % ring_size] = @truncate(bytes.len >> 8);
    for (bytes, 0..) |b, i| ring[(tail + 2 + i) % ring_size] = b;
    tail += 2 + bytes.len;
}

pub fn put(line: []const u8) void {
    acquire();
    defer release();
    if (pumpLocked() and dropped == 0) {
        const n = tryWrite(line);
        if (n == line.len) return;
        // A short send of a stream socket: the rest, as a record.
        keep(line[n..]);
        return;
    }
    keep(line);
}

/// Writes what is kept, as far as the reader has room. Never waits.
pub fn pump() void {
    if (mode == .direct) return;
    acquire();
    defer release();
    _ = pumpLocked();
}

/// At exit: writes kept lines while the reader has room right now, and
/// returns as soon as it has none. True if nothing was left behind.
pub fn finish() bool {
    if (mode == .direct) return true;
    acquire();
    defer release();
    while (!pumpLocked()) {
        var pfd = [_]linux.pollfd{.{ .fd = fd, .events = linux.POLL.OUT, .revents = 0 }};
        const rc = linux.poll(&pfd, 1, 0);
        if (linux.errno(rc) != .SUCCESS or rc == 0 or pfd[0].revents & linux.POLL.OUT == 0 or
            pfd[0].revents & (linux.POLL.ERR | linux.POLL.HUP | linux.POLL.NVAL) != 0) return false;
    }
    return true;
}
