//! One bounded observation of the existing FIN pause, never a read gate.
const std = @import("std");
const l = std.os.linux;
pub const max_clients = 64;
pub const header_size = 56;
pub const max_packet = header_size + max_clients * 8;
pub const Options = struct { fd: i32, epoch: [16]u8 };

/// Wire: magic[8], LE u32 version/pid/count/reserved, epoch[16],
/// LE u64 emitted/min_resume, then count LE u64 pauses in FIN connection order.
/// No native struct layout, padding, optional fields or implicit size.
pub fn encode(out: []u8, pid: u32, epoch: [16]u8, emitted: u64, pause_ns: u64, pauses: []const u64) ![]const u8 {
    if (pid == 0 or pid > std.math.maxInt(i32) or pauses.len == 0 or pauses.len > max_clients or pause_ns == 0) return error.ReaderPauseState;
    const size = header_size + pauses.len * 8;
    if (out.len < size) return error.ReaderPauseCapacity;
    var minimum: u64 = std.math.maxInt(u64);
    for (pauses) |at| {
        if (at == 0 or at > emitted) return error.ReaderPauseClock;
        minimum = @min(minimum, try std.math.add(u64, at, pause_ns));
    }
    if (emitted >= minimum) return error.ReaderPauseExpired;
    @memcpy(out[0..8], "ZL4PAUS1");
    std.mem.writeInt(u32, out[8..12], 1, .little);
    std.mem.writeInt(u32, out[12..16], pid, .little);
    std.mem.writeInt(u32, out[16..20], @intCast(pauses.len), .little);
    @memset(out[20..24], 0);
    @memcpy(out[24..40], &epoch);
    std.mem.writeInt(u64, out[40..48], emitted, .little);
    std.mem.writeInt(u64, out[48..56], minimum, .little);
    for (pauses, 0..) |at, i| std.mem.writeInt(u64, out[56 + i * 8 ..][0..8], at, .little);
    return out[0..size];
}

/// Validate before any journal open can recycle an invalid descriptor number.
pub fn validateFd(fd: i32) !void {
    if (fd < 3) return error.ReaderPauseFd;
    const flags = l.fcntl(fd, l.F.GETFL, 0);
    const nonblock: u32 = @bitCast(l.O{ .NONBLOCK = true });
    if (l.errno(flags) != .SUCCESS or flags & nonblock == 0) return error.ReaderPauseFd;
    var kind: u32 = 0;
    var size: l.socklen_t = @sizeOf(u32);
    if (l.errno(l.getsockopt(fd, l.SOL.SOCKET, l.SO.TYPE, std.mem.asBytes(&kind), &size)) != .SUCCESS or size != 4 or kind != l.SOCK.SEQPACKET) return error.ReaderPauseFd;
    var address: std.posix.sockaddr = undefined;
    size = @sizeOf(@TypeOf(address));
    if (l.errno(l.getsockname(fd, &address, &size)) != .SUCCESS or address.family != l.AF.UNIX) return error.ReaderPauseFd;
    size = @sizeOf(@TypeOf(address));
    if (l.errno(l.getpeername(fd, &address, &size)) != .SUCCESS or address.family != l.AF.UNIX) return error.ReaderPauseFd;
}

/// Single owner; no retry/wait on publication failure. The caller retains a
/// failure while finishing ordinary FIN work, rather than delaying reads.
pub const Publisher = struct {
    options: Options,
    sent: bool = false,
    failed: bool = false,
    last_now: u64 = 0,

    /// `pause_evidence_usable` is the caller's negative screen over its own
    /// health publication (no publication fault, no observed errors). Under
    /// ADR-0027 that is not health: absence of observed errors is not health,
    /// and this publisher never derives one. It only declines to publish a
    /// barrier whose covering evidence is already known to be defective.
    pub fn afterScan(self: *Publisher, states: anytype, initial_read: usize, pause_ns: u64, now: u64, pause_evidence_usable: bool) !void {
        if (self.sent) return;
        if (self.failed) return error.ReaderPauseState;
        errdefer self.failed = true;
        if (!pause_evidence_usable or states.len == 0 or states.len > max_clients) return error.ReaderPauseState;
        if (now == 0 or now < self.last_now) return error.ReaderPauseClock;
        self.last_now = now;
        var pauses: [max_clients]u64 = undefined;
        var ready = true;
        for (states, 0..) |s, i| {
            if (s.failure != null or s.resume_ns != null or s.eof_ns != null or s.close_ns != null or s.mismatch_offset != null) return error.ReaderPauseState;
            if (s.pause_ns) |at| {
                if (s.received != initial_read or s.verified != initial_read) return error.ReaderPauseState;
                if (at == 0 or at > now) return error.ReaderPauseClock;
                if (now >= try std.math.add(u64, at, pause_ns)) return error.ReaderPauseExpired;
                pauses[i] = at;
            } else ready = false;
        }
        if (!ready) return;
        var packet: [max_packet]u8 = undefined;
        const bytes = try encode(&packet, @intCast(l.getpid()), self.options.epoch, now, pause_ns, pauses[0..states.len]);
        // MSG_DONTWAIT is defensive even after FD validation; MSG_NOSIGNAL
        // makes peer loss an explicit failure, never process death.
        const n = l.sendto(self.options.fd, bytes.ptr, bytes.len, l.MSG.DONTWAIT | l.MSG.NOSIGNAL, null, 0);
        if (l.errno(n) != .SUCCESS or n != bytes.len) return error.ReaderPauseSend;
        self.sent = true;
    }
};

test "reader pause refuses future expired overflow and excessive observations" {
    var packet: [max_packet]u8 = undefined;
    try std.testing.expectError(error.ReaderPauseClock, encode(&packet, 42, @splat(0), 99, 1000, &.{100}));
    try std.testing.expectError(error.ReaderPauseExpired, encode(&packet, 42, @splat(0), 1100, 1000, &.{100}));
    try std.testing.expectError(error.Overflow, encode(&packet, 42, @splat(0), 100, std.math.maxInt(u64), &.{100}));
    try std.testing.expectError(error.ReaderPauseState, encode(&packet, 42, @splat(0), 100, 1000, &.{}));
    const too_many: [65]u64 = @splat(100);
    try std.testing.expectError(error.ReaderPauseState, encode(&packet, 42, @splat(0), 100, 1000, &too_many));
}

test "reader pause scan waits for every actual state and refuses resumed or failed states" {
    const fin = @import("fin.zig");
    var states = [_]fin.State{ .{ .received = 3, .verified = 3, .pause_ns = 100 }, .{} };
    var p = Publisher{ .options = .{ .fd = -1, .epoch = @splat(0) } };
    try p.afterScan(&states, 3, 1000, 120, true); // no send to invalid fd
    try std.testing.expect(!p.sent);
    try std.testing.expectEqual(@as(?u64, 100), states[0].pause_ns);
    states[1].resume_ns = 125;
    try std.testing.expectError(error.ReaderPauseState, p.afterScan(&states, 3, 1000, 130, true));
    states[1].resume_ns = null;
    try std.testing.expectError(error.ReaderPauseState, p.afterScan(&states, 3, 1000, 131, true)); // sticky
    p = .{ .options = .{ .fd = -1, .epoch = @splat(0) } };
    try p.afterScan(&states, 3, 1000, 120, true);
    try std.testing.expectError(error.ReaderPauseClock, p.afterScan(&states, 3, 1000, 119, true));
    p = .{ .options = .{ .fd = -1, .epoch = @splat(0) } };
    try std.testing.expectError(error.ReaderPauseState, p.afterScan(&states, 3, 1000, 120, false));
    p = .{ .options = .{ .fd = -1, .epoch = @splat(0) } };
    try std.testing.expectError(error.ReaderPauseExpired, p.afterScan(&states, 3, 1000, 1100, true));
}

test "Linux reader pause publisher sends one bounded packet without changing pause state" {
    if (@import("builtin").os.tag != .linux) return error.SkipZigTest;
    var pair: [2]i32 = undefined;
    try std.testing.expectEqual(l.E.SUCCESS, l.errno(l.socketpair(l.AF.UNIX, l.SOCK.SEQPACKET | l.SOCK.NONBLOCK | l.SOCK.CLOEXEC, 0, &pair)));
    defer _ = l.close(pair[0]);
    defer _ = l.close(pair[1]);
    try validateFd(pair[1]);
    const fin = @import("fin.zig");
    var states = [_]fin.State{ .{ .received = 3, .verified = 3, .pause_ns = 100 }, .{ .received = 3, .verified = 3, .pause_ns = 110 } };
    var p = Publisher{ .options = .{ .fd = pair[1], .epoch = @splat(0x11) } };
    try p.afterScan(&states, 3, 1000, 120, true);
    try p.afterScan(&states, 3, 1000, 121, true);
    var packet: [max_packet]u8 = undefined;
    const n = l.read(pair[0], &packet, packet.len);
    try std.testing.expectEqual(@as(usize, 72), n);
    try std.testing.expectEqual(@as(u64, 100), std.mem.readInt(u64, packet[56..64], .little));
    try std.testing.expectEqual(@as(u64, 110), std.mem.readInt(u64, packet[64..72], .little));
    try std.testing.expectEqual(l.E.AGAIN, l.errno(l.read(pair[0], &packet, packet.len)));
    try std.testing.expectEqual(@as(?u64, null), states[0].resume_ns);
    try std.testing.expectEqual(@as(?u64, 100), states[0].pause_ns);
    p = .{ .options = .{ .fd = -1, .epoch = @splat(0) } };
    try std.testing.expectError(error.ReaderPauseSend, p.afterScan(&states, 3, 1000, 120, true));
    try std.testing.expectError(error.ReaderPauseState, p.afterScan(&states, 3, 1000, 121, true));
}

test "reader pause encoder matches the paired Python literal golden" {
    var packet: [max_packet]u8 = undefined;
    const bytes = try encode(&packet, 42, @splat(0x11), 120, 1000, &.{ 100, 110 });
    const golden = "5a4c345041555331010000002a00000002000000000000001111111111111111111111111111111178000000000000004c0400000000000064000000000000006e00000000000000";
    var expected: [72]u8 = undefined;
    _ = try std.fmt.hexToBytes(&expected, golden);
    try std.testing.expectEqualSlices(u8, &expected, bytes);
}
