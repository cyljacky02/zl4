//! SCRATCH, Issue 118 minimisation. Not for merge.
//!
//! Each case builds one io_uring ring and one provided-buffer ring on a
//! spawned thread, then releases the buffer ring (BufRing.deinit) on the
//! thread named, and reports how many `unexpected errno: 17` traces the
//! release printed. One element varies per case, so each line says whether
//! that element is load-bearing. Observation only: no case fails on a count.

const std = @import("std");
const sys = @import("sys.zig");
const bufring = @import("bufring.zig");
const linux = sys.linux;

const zl4_flags = linux.IORING_SETUP_SINGLE_ISSUER | linux.IORING_SETUP_DEFER_TASKRUN;

const Built = struct {
    flags: u32,
    release_on_builder: bool,
    ring: linux.IoUring = undefined,
    br: bufring.BufRing = .{},
    failed: ?anyerror = null,
    traces_on_builder: usize = 0,

    fn build(self: *Built) void {
        var params = std.mem.zeroInit(linux.io_uring_params, .{ .flags = self.flags });
        self.ring = linux.IoUring.init_params(8, &params) catch |e| {
            self.failed = e;
            return;
        };
        self.br.init(self.ring.fd, 1, 64, 4096) catch |e| {
            self.ring.deinit();
            self.failed = e;
            return;
        };
        if (self.release_on_builder) {
            self.traces_on_builder = tracesDuring(self) catch 0;
        }
    }
};

fn releaseBufRing(self: *Built) void {
    self.br.deinit();
}

/// Release the buffer ring with fd 2 captured; count the traces it printed.
fn tracesDuring(self: *Built) !usize {
    var fds: [2]sys.fd_t = undefined;
    if (linux.errno(linux.pipe2(&fds, .{ .CLOEXEC = true, .NONBLOCK = true })) != .SUCCESS) return error.Pipe;
    defer {
        sys.closeFd(fds[0]);
        sys.closeFd(fds[1]);
    }
    const rc = linux.dup(2);
    if (linux.errno(rc) != .SUCCESS) return error.Dup;
    const saved: sys.fd_t = @intCast(rc);
    defer sys.closeFd(saved);
    _ = linux.dup2(fds[1], 2);
    releaseBufRing(self);
    _ = linux.dup2(saved, 2);
    var buf: [64 * 1024]u8 = undefined;
    var n: usize = 0;
    while (n < buf.len) {
        const got = linux.read(fds[0], buf[n..].ptr, buf.len - n);
        if (linux.errno(got) != .SUCCESS or got == 0) break;
        n += got;
    }
    return std.mem.count(u8, buf[0..n], "unexpected errno: 17");
}

fn case(name: []const u8, flags: u32, release_on_builder: bool) !void {
    if (@import("builtin").target.os.tag != .linux) return error.SkipZigTest;
    var b: Built = .{ .flags = flags, .release_on_builder = release_on_builder };
    const t = try std.Thread.spawn(.{}, Built.build, .{&b});
    t.join(); // the builder has exited, as a worker has by the time `finish` runs
    if (b.failed) |e| {
        std.debug.print("\nMIN {s}: setup failed: {s}\n", .{ name, @errorName(e) });
        return error.SkipZigTest;
    }
    const traces = if (release_on_builder) b.traces_on_builder else try tracesDuring(&b);
    b.ring.deinit();
    std.debug.print("\nMIN {s}: flags=0x{x} released_on={s} traces={d}\n", .{
        name, flags, if (release_on_builder) "builder" else "other-thread", traces,
    });
}

test "M1 zl4 flags, released on another thread (zl4's shutdown)" {
    try case("M1", zl4_flags, false);
}
test "M2 SINGLE_ISSUER alone, released on another thread" {
    try case("M2", linux.IORING_SETUP_SINGLE_ISSUER, false);
}
test "M3 no setup flags, released on another thread" {
    try case("M3", 0, false);
}
test "M4 zl4 flags, released on the builder thread" {
    try case("M4", zl4_flags, true);
}

/// M5 keeps the builder (the submitter) alive while another thread releases.
const Alive = struct {
    b: Built,
    built: std.atomic.Value(bool) = .init(false),
    released: std.atomic.Value(bool) = .init(false),

    fn run(self: *Alive) void {
        self.b.build();
        self.built.store(true, .release);
        while (!self.released.load(.acquire)) sys.sleepMs(1);
    }
};

test "M5 zl4 flags, released on another thread while the builder is alive" {
    if (@import("builtin").target.os.tag != .linux) return error.SkipZigTest;
    var a: Alive = .{ .b = .{ .flags = zl4_flags, .release_on_builder = false } };
    const t = try std.Thread.spawn(.{}, Alive.run, .{&a});
    while (!a.built.load(.acquire)) sys.sleepMs(1);
    if (a.b.failed) |e| {
        a.released.store(true, .release);
        t.join();
        std.debug.print("\nMIN M5: setup failed: {s}\n", .{@errorName(e)});
        return error.SkipZigTest;
    }
    const traces = try tracesDuring(&a.b);
    a.released.store(true, .release);
    t.join();
    a.b.ring.deinit();
    std.debug.print("\nMIN M5: flags=0x{x} released_on=other-thread builder=alive traces={d}\n", .{ zl4_flags, traces });
}
