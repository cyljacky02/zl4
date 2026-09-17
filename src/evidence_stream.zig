//! Single-worker Linux x86_64 source transport. ACKs assert external archive
//! durability over an exclusively owned channel; not authentication against
//! same-UID or privileged interference.
//! No per-frame file I/O/allocation. Prefaulting is not a hard real-time promise:
//! kernel scheduling and reclaimed pages may still delay the writer.
//!
//! worker-N.stream: 64-byte outer header, then ring_bytes physical storage.
//! Magic ZL4STRM2 at 0; LE u64 version=2 at 8, ring_bytes at 16,
//! committed logical end at 24, sticky flags at 32, committed sequence at 40,
//! intent sequence at 48, state (1=sealed, otherwise 0) at 56.
//! Readers use ordered pread on coherent Linux x86_64 page-cache pages. End is
//! release-stored last; a quiescent intent/sequence mismatch is incomplete.
//! Logical frame identity does not reset on physical wrap. Only an external
//! archive ACK permits reuse; SIGKILL survival is not power-loss durability.
//! The initial stream is empty: Trace must publish typed metadata first.
const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;
const transport = @import("evidence_transport.zig");

pub const header_size = 64;
pub const wire_version = 2;
pub const publication_failure: u64 = 1;
pub const recorder_failure: u64 = 2;
pub const export_failure: u64 = 4;
pub const Kind = transport.Kind;
pub const Descriptor = transport.Descriptor;
pub const Ack = struct { archive_id: [16]u8, sequence: u64, logical_end: u64 };

/// Structural decoding only. The owner validates archive continuity and boundary.
pub fn decodeAck(bytes: []const u8, run_id: [16]u8, worker: u32) !Ack {
    if (bytes.len != 64 or !std.mem.eql(u8, bytes[0..8], "ZL4ACK02") or
        !std.mem.eql(u8, bytes[8..24], &run_id) or
        std.mem.readInt(u32, bytes[24..28], .little) != worker or
        std.mem.readInt(u32, bytes[28..32], .little) != 0) return error.InvalidAck;
    return .{ .archive_id = bytes[32..48].*, .sequence = get(bytes, 48), .logical_end = get(bytes, 56) };
}

pub fn get(bytes: []const u8, at: usize) u64 {
    return std.mem.readInt(u64, bytes[at..][0..8], .little);
}

/// Serialized owner: do not copy after init, share across threads, or fork with
/// this owner live. Containment must already exist before calling init.
/// seal is only a writer assertion, never external quiescence or finality.
pub const Journal = struct {
    mem: []align(std.heap.page_size_min) u8 = &.{},
    fd: i32 = -1,
    listener: i32 = -1,
    consumer: i32 = -1,
    run_id: [16]u8,
    worker: u32,
    archive_id: ?[16]u8 = null,
    ring: transport.Ring,
    failed: bool = false,
    sealed: bool = false,

    pub fn init(directory: []const u8, worker: u32, run_id: [16]u8, ring_bytes: usize) !Journal {
        if (builtin.os.tag != .linux or builtin.cpu.arch != .x86_64) return error.UnsupportedPlatform;
        if (ring_bytes < 65536 or ring_bytes > 256 << 20 or ring_bytes % 8 != 0) return error.InvalidCapacity;
        if (std.mem.indexOfScalar(u8, directory, 0) != null) return error.InvalidDirectory;
        var path: [4096]u8 = undefined;
        const source = try std.fmt.bufPrintZ(&path, "{s}/worker-{d}.stream", .{ directory, worker });
        const fd = try checkedFd(linux.openat(linux.AT.FDCWD, source, .{ .ACCMODE = .RDWR, .CREAT = true, .EXCL = true, .CLOEXEC = true }, 0o600));
        errdefer closeFd(fd);
        const size = header_size + ring_bytes;
        try checked(linux.fallocate(fd, 0, 0, @intCast(size)));
        const mem = try std.posix.mmap(null, size, .{ .READ = true, .WRITE = true }, .{ .TYPE = .SHARED }, fd, 0);
        errdefer std.posix.munmap(mem);
        @memset(mem, 0); // prefault every byte before the worker can publish
        @memcpy(mem[0..8], "ZL4STRM2");
        std.mem.writeInt(u64, mem[8..16], wire_version, .little);
        std.mem.writeInt(u64, mem[16..24], ring_bytes, .little);
        errdefer _ = @atomicRmw(u64, word(mem, 32), .Or, publication_failure, .release);
        const listener = try checkedFd(linux.socket(linux.AF.UNIX, linux.SOCK.SEQPACKET | linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC, 0));
        errdefer closeFd(listener);
        const socket_name = try std.fmt.bufPrintZ(&path, "{s}/worker-{d}.ack", .{ directory, worker });
        var address = try unixAddress(socket_name);
        // No unlink: bind refuses every already occupied name, including stale ones.
        try checked(linux.bind(listener, @ptrCast(&address), @sizeOf(linux.sockaddr.un)));
        try checked(linux.listen(listener, 1));
        if (linux.errno(linux.fsync(fd)) != .SUCCESS) {
            _ = @atomicRmw(u64, word(mem, 32), .Or, export_failure, .release);
            return error.SourceSyncFailed;
        }
        const dir_name = try std.fmt.bufPrintZ(&path, "{s}", .{directory});
        const dir_fd = try checkedFd(linux.openat(linux.AT.FDCWD, dir_name, .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .CLOEXEC = true }, 0));
        defer closeFd(dir_fd);
        try checked(linux.fsync(dir_fd));
        return .{ .mem = mem, .fd = fd, .listener = listener, .run_id = run_id, .worker = worker, .ring = transport.Ring.init(mem[64..]) };
    }

    pub fn flag(self: *Journal, bits: u64) void {
        if (self.mem.len == 0) return;
        const allowed = (bits & 7) | (if (bits & ~@as(u64, 7) != 0) publication_failure else @as(u64, 0));
        if (allowed != 0) self.failed = true;
        _ = @atomicRmw(u64, word(self.mem, 32), .Or, allowed, .release);
    }

    pub fn append(self: *Journal, kind: Kind, payload: []const u8) !Descriptor {
        if (self.fd < 0) return error.Closed;
        if (self.sealed) return error.Sealed;
        if (self.failed) return error.Faulted;
        errdefer self.flag(publication_failure);
        try self.refreshAck();
        const next = std.math.add(u64, self.ring.sequence, 1) catch return error.Overflow;
        // Acquire/release RMW also keeps subsequent frame writes after intent;
        // a release-only store would order earlier writes, not later ones.
        _ = @atomicRmw(u64, word(self.mem, 48), .Xchg, std.mem.nativeToLittle(u64, next), .seq_cst);
        const descriptor = try self.ring.append(kind, payload);
        store(self.mem, 40, descriptor.sequence);
        store(self.mem, 24, descriptor.logical_end); // release-last commit
        return descriptor;
    }

    pub fn refreshAck(self: *Journal) !void {
        if (self.fd < 0) return error.Closed;
        if (self.failed) return error.Faulted;
        errdefer self.flag(publication_failure);
        if (self.consumer < 0) {
            const accepted = linux.accept4(self.listener, null, null, linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC);
            switch (linux.errno(accepted)) {
                .AGAIN, .INTR => return,
                .SUCCESS => {},
                else => return error.AckChannelFailed,
            }
            self.consumer = @intCast(accepted);
            closeFd(self.listener); // exactly one owned channel; no replacement
            self.listener = -1;
        }
        for (0..4) |_| {
            var packet: [64]u8 = undefined;
            // Linux MSG_TRUNC returns the full packet length even when larger
            // than our buffer. Neither oversized nor short packets are ACKs.
            const count = linux.recvfrom(self.consumer, &packet, packet.len, linux.MSG.DONTWAIT | linux.MSG.TRUNC, null, null);
            switch (linux.errno(count)) {
                .AGAIN, .INTR => return,
                .SUCCESS => {},
                else => return error.AckChannelFailed,
            }
            if (count == 0) return error.AckDisconnected;
            if (count != packet.len) return error.InvalidAck;
            const ack = try decodeAck(&packet, self.run_id, self.worker);
            if (self.archive_id) |id| {
                if (!std.mem.eql(u8, &id, &ack.archive_id)) return error.InvalidAck;
            }
            try self.ring.acknowledge(ack.sequence, ack.logical_end);
            self.archive_id = ack.archive_id;
        }
    }

    pub fn seal(self: *Journal) !void {
        if (self.fd < 0) return error.Closed;
        self.sealed = true;
        store(self.mem, 56, 1);
        if (self.failed) return error.Faulted;
    }

    /// Source fsync is checked but is NOT an archive durability witness. Names
    /// survive both successful and failed cleanup for provenance retention.
    pub fn close(self: *Journal) !void {
        if (self.fd < 0) return;
        defer {
            closeFd(self.consumer);
            closeFd(self.listener);
            closeFd(self.fd);
            std.posix.munmap(self.mem);
            self.fd = -1;
            self.consumer = -1;
            self.listener = -1;
            self.mem = &.{};
            self.ring.storage = &.{};
        }
        if (linux.errno(linux.fsync(self.fd)) != .SUCCESS) {
            self.flag(export_failure);
            return error.SourceSyncFailed;
        }
    }
};

fn word(mem: []u8, at: usize) *u64 {
    return @ptrCast(@alignCast(mem.ptr + at));
}
fn store(mem: []u8, at: usize, value: u64) void {
    @atomicStore(u64, word(mem, at), std.mem.nativeToLittle(u64, value), .release);
}
fn checked(rc: usize) !void {
    if (linux.errno(rc) != .SUCCESS) return error.StreamSyscallFailed;
}
fn checkedFd(rc: usize) !i32 {
    try checked(rc);
    return @intCast(rc);
}
fn closeFd(fd: i32) void {
    if (fd >= 0) _ = linux.close(fd);
}
fn unixAddress(path: []const u8) !linux.sockaddr.un {
    var address: linux.sockaddr.un = .{ .family = linux.AF.UNIX, .path = @splat(0) };
    if (path.len >= address.path.len) return error.SocketPathTooLong;
    @memcpy(address.path[0..path.len], path);
    return address;
}

const Fixture = struct {
    path: [96]u8,
    length: usize,
    fn init() !Fixture {
        var result: Fixture = undefined;
        var ts: linux.timespec = undefined;
        try checked(linux.clock_gettime(.MONOTONIC, &ts));
        const name = try std.fmt.bufPrintZ(&result.path, "/tmp/zl4-stream-{d}-{d}-{d}", .{ linux.getpid(), ts.sec, ts.nsec });
        result.length = name.len;
        try checked(linux.mkdir(name, 0o700));
        return result;
    }
    fn directory(self: *const Fixture) [:0]const u8 {
        return self.path[0..self.length :0];
    }
    fn deinit(self: *const Fixture) void {
        var path: [160]u8 = undefined;
        inline for (.{ "stream", "ack" }) |suffix| {
            const name = std.fmt.bufPrintZ(&path, "{s}/worker-3.{s}", .{ self.directory(), suffix }) catch unreachable;
            _ = linux.unlink(name);
        }
        _ = linux.rmdir(self.directory());
    }
    fn connect(self: *const Fixture) !i32 {
        var path: [160]u8 = undefined;
        const name = try std.fmt.bufPrintZ(&path, "{s}/worker-3.ack", .{self.directory()});
        var address = try unixAddress(name);
        const fd = try checkedFd(linux.socket(linux.AF.UNIX, linux.SOCK.SEQPACKET | linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC, 0));
        errdefer closeFd(fd);
        try checked(linux.connect(fd, &address, @sizeOf(linux.sockaddr.un)));
        return fd;
    }
    fn readSource(self: *const Fixture, out: []u8) !void {
        var path: [160]u8 = undefined;
        const name = try std.fmt.bufPrintZ(&path, "{s}/worker-3.stream", .{self.directory()});
        const fd = try checkedFd(linux.openat(linux.AT.FDCWD, name, .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0));
        defer closeFd(fd);
        const rc = linux.pread(fd, out.ptr, out.len, 0);
        try checked(rc);
        try std.testing.expectEqual(out.len, rc);
    }
};

test "Linux source starts empty and publishes exact frame header before sealing" {
    if (builtin.os.tag != .linux or builtin.cpu.arch != .x86_64) return error.SkipZigTest;
    var fixture = try Fixture.init();
    defer fixture.deinit();
    var journal = try Journal.init(fixture.directory(), 3, @splat(7), 65536);
    defer journal.close() catch {};
    var bytes: [136]u8 = undefined;
    try fixture.readSource(bytes[0..64]);
    try std.testing.expectEqualStrings("ZL4STRM2", bytes[0..8]);
    try std.testing.expectEqual(@as(u64, 2), get(&bytes, 8));
    try std.testing.expectEqual(@as(u64, 65536), get(&bytes, 16));
    try std.testing.expectEqualSlices(u8, &@as([40]u8, @splat(0)), bytes[24..64]);
    const d = try journal.append(.metadata, "abc");
    try std.testing.expectEqual(@as(u64, 72), d.logical_end);
    try fixture.readSource(&bytes);
    try std.testing.expectEqual(@as(u64, 72), get(&bytes, 24));
    try std.testing.expectEqual(@as(u64, 1), get(&bytes, 40));
    try std.testing.expectEqual(@as(u64, 1), get(&bytes, 48));
    try std.testing.expectEqualStrings("abc", (try transport.decodeFrame(bytes[64..])).payload);
    try journal.seal();
    try std.testing.expectError(error.Sealed, journal.append(.record, "x"));
    try fixture.readSource(bytes[0..64]);
    try std.testing.expectEqual(@as(u64, 1), get(&bytes, 56));
}

fn ackPacket(sequence: u64, end: u64) [64]u8 {
    var packet: [64]u8 = @splat(0);
    @memcpy(packet[0..8], "ZL4ACK02");
    @memset(packet[8..24], 7);
    packet[24] = 3;
    std.mem.writeInt(u64, packet[48..56], sequence, .little);
    std.mem.writeInt(u64, packet[56..64], end, .little);
    return packet;
}
fn sendPacket(fd: i32, packet: []const u8) !void {
    const rc = linux.sendto(fd, packet.ptr, packet.len, linux.MSG.DONTWAIT | linux.MSG.NOSIGNAL, null, 0);
    try checked(rc);
    try std.testing.expectEqual(packet.len, rc);
}

test "Linux structurally valid ACK permits wrap but archive replacement permanently stops publication" {
    if (builtin.os.tag != .linux or builtin.cpu.arch != .x86_64) return error.SkipZigTest;
    var fixture = try Fixture.init();
    defer fixture.deinit();
    var journal = try Journal.init(fixture.directory(), 3, @splat(7), 65536);
    defer journal.close() catch {};
    const peer = try fixture.connect();
    defer closeFd(peer);
    try sendPacket(peer, &ackPacket(0, 0)); // zero UUID is not invented authentication
    try journal.refreshAck();
    const payload: [16384]u8 = @splat('x');
    var end: u64 = 0;
    for (0..12) |i| {
        const d = try journal.append(.snapshot, &payload);
        end = d.logical_end;
        // Exercise the external reader's physical-wrap mapping, independently
        // of Ring.copyFrame, before allowing the producer to reuse these bytes.
        var source: [65536 + 64]u8 = undefined;
        try fixture.readSource(&source);
        var frame: [16448]u8 = undefined;
        const at: usize = @intCast(d.logical_start % 65536);
        const first = @min(frame.len, 65536 - at);
        @memcpy(frame[0..first], source[64 + at ..][0..first]);
        @memcpy(frame[first..], source[64..][0 .. frame.len - first]);
        const decoded = try transport.decodeFrame(&frame);
        try std.testing.expectEqual(@as(u64, i + 1), decoded.descriptor.sequence);
        try std.testing.expectEqualSlices(u8, &payload, decoded.payload);
        try sendPacket(peer, &ackPacket(i + 1, end));
        try journal.refreshAck();
    }
    try std.testing.expectEqual(@as(u64, 197376), end);
    var changed = ackPacket(12, end);
    changed[32] = 1;
    try sendPacket(peer, &changed);
    try std.testing.expectError(error.InvalidAck, journal.refreshAck());
    try std.testing.expectError(error.Faulted, journal.append(.record, "x"));
    var header: [64]u8 = undefined;
    try fixture.readSource(&header);
    try std.testing.expectEqual(@as(u64, 1), get(&header, 32));
    try std.testing.expectEqual(end, get(&header, 24));
}

test "Linux malformed ACKs and disconnect fail closed without reclaiming" {
    if (builtin.os.tag != .linux or builtin.cpu.arch != .x86_64) return error.SkipZigTest;
    for (0..8) |case| {
        var fixture = try Fixture.init();
        defer fixture.deinit();
        var journal = try Journal.init(fixture.directory(), 3, @splat(7), 65536);
        defer journal.close() catch {};
        const d = try journal.append(.metadata, "abc");
        const peer = try fixture.connect();
        var peer_open = true;
        defer if (peer_open) closeFd(peer);
        var packet: [65]u8 = @splat(0);
        @memcpy(packet[0..64], &ackPacket(1, d.logical_end));
        var length: usize = 64;
        switch (case) {
            0 => length = 63,
            1 => length = 65,
            2 => packet[8] ^= 1,
            3 => packet[24] ^= 1,
            4 => packet[28] = 1,
            5 => packet[56] = 71,
            6 => packet[48] = 2,
            else => {
                try journal.refreshAck(); // accepted, but no ACK is not loss
                closeFd(peer);
                peer_open = false;
            },
        }
        if (peer_open) try sendPacket(peer, packet[0..length]);
        if (case == 7) {
            try std.testing.expectError(error.AckDisconnected, journal.refreshAck());
        } else {
            try std.testing.expectError(error.InvalidAck, journal.refreshAck());
        }
        try std.testing.expectError(error.Faulted, journal.append(.record, "x"));
        try std.testing.expectError(error.Faulted, journal.refreshAck());
        var source: [136]u8 = undefined;
        try fixture.readSource(&source);
        try std.testing.expectEqual(@as(u64, 1), get(&source, 32));
        try std.testing.expectEqual(@as(u64, 72), get(&source, 24));
        try std.testing.expectEqualStrings("abc", (try transport.decodeFrame(source[64..])).payload);
    }
}

test "Linux each refresh consumes at most four packets" {
    if (builtin.os.tag != .linux or builtin.cpu.arch != .x86_64) return error.SkipZigTest;
    var fixture = try Fixture.init();
    defer fixture.deinit();
    var journal = try Journal.init(fixture.directory(), 3, @splat(7), 65536);
    defer journal.close() catch {};
    const peer = try fixture.connect();
    defer closeFd(peer);
    for (0..4) |_| try sendPacket(peer, &ackPacket(0, 0));
    try sendPacket(peer, "invalid");
    try journal.refreshAck();
    try std.testing.expectError(error.InvalidAck, journal.refreshAck());
}

test "Linux fullness preserves unacknowledged bytes and records incomplete intent" {
    if (builtin.os.tag != .linux or builtin.cpu.arch != .x86_64) return error.SkipZigTest;
    var fixture = try Fixture.init();
    defer fixture.deinit();
    var journal = try Journal.init(fixture.directory(), 3, @splat(7), 65536);
    defer journal.close() catch {};
    const payload: [16384]u8 = @splat('x');
    for (0..3) |_| _ = try journal.append(.snapshot, &payload);
    var before: [65536 + 64]u8 = undefined;
    try fixture.readSource(&before);
    try std.testing.expectError(error.Full, journal.append(.snapshot, &payload));
    try std.testing.expectError(error.Faulted, journal.append(.record, "x"));
    var after: [65536 + 64]u8 = undefined;
    try fixture.readSource(&after);
    try std.testing.expectEqualSlices(u8, before[64..], after[64..]);
    try std.testing.expectEqual(@as(u64, 49344), get(&after, 24));
    try std.testing.expectEqual(@as(u64, 3), get(&after, 40));
    try std.testing.expectEqual(@as(u64, 4), get(&after, 48));
    try std.testing.expectEqual(@as(u64, 1), get(&after, 32));
}

test "Linux exclusive names retained after close and preexisting socket refused" {
    if (builtin.os.tag != .linux or builtin.cpu.arch != .x86_64) return error.SkipZigTest;
    var fixture = try Fixture.init();
    defer fixture.deinit();
    var journal = try Journal.init(fixture.directory(), 3, @splat(7), 65536);
    try journal.close();
    try journal.close();
    try std.testing.expectError(error.Closed, journal.append(.metadata, "x"));
    try std.testing.expectError(error.StreamSyscallFailed, Journal.init(fixture.directory(), 3, @splat(7), 65536));
    var path: [160]u8 = undefined;
    const name = try std.fmt.bufPrintZ(&path, "{s}/worker-3.stream", .{fixture.directory()});
    try checked(linux.unlink(name)); // test cleanup only; retained socket still exists
    try std.testing.expectError(error.StreamSyscallFailed, Journal.init(fixture.directory(), 3, @splat(7), 65536));
    var header: [64]u8 = undefined;
    try fixture.readSource(&header);
    try std.testing.expectEqual(@as(u64, 1), get(&header, 32));
}

test "Linux recorder and export flags are sticky and prevent later appends" {
    if (builtin.os.tag != .linux or builtin.cpu.arch != .x86_64) return error.SkipZigTest;
    var fixture = try Fixture.init();
    defer fixture.deinit();
    var journal = try Journal.init(fixture.directory(), 3, @splat(7), 65536);
    defer journal.close() catch {};
    journal.flag(recorder_failure);
    journal.flag(export_failure);
    try std.testing.expectError(error.Faulted, journal.append(.metadata, "abc"));
    try std.testing.expectError(error.Faulted, journal.seal());
    var header: [64]u8 = undefined;
    try fixture.readSource(&header);
    try std.testing.expectEqual(@as(u64, 6), get(&header, 32));
    try std.testing.expectEqual(@as(u64, 1), get(&header, 56));
    try std.testing.expectEqual(@as(u64, 0), get(&header, 24));
}

test "ACK wire binds exact run worker and reserved bytes" {
    var bytes: [64]u8 = @splat(0);
    @memcpy(bytes[0..8], "ZL4ACK02");
    bytes[8] = 7;
    bytes[24] = 3;
    bytes[48] = 2;
    bytes[56] = 144;
    const run: [16]u8 = .{7} ++ @as([15]u8, @splat(0));
    const ack = try decodeAck(&bytes, run, 3);
    try std.testing.expectEqual(@as(u64, 2), ack.sequence);
    try std.testing.expectEqual(@as(u64, 144), ack.logical_end);
    try std.testing.expectError(error.InvalidAck, decodeAck(bytes[0..63], run, 3));
    try std.testing.expectError(error.InvalidAck, decodeAck(&bytes, run, 4));
    for (0..32) |at| {
        bytes[at] ^= 1;
        try std.testing.expectError(error.InvalidAck, decodeAck(&bytes, run, 3));
        bytes[at] ^= 1;
    }
    var oversized: [65]u8 = @splat(0);
    @memcpy(oversized[0..64], &bytes);
    try std.testing.expectError(error.InvalidAck, decodeAck(&oversized, run, 3));
}

test "ACK decoding retains full width identity and counters without inventing boundary proof" {
    var packet: [64]u8 = @splat(255);
    @memcpy(packet[0..8], "ZL4ACK02");
    @memset(packet[28..32], 0);
    const ack = try decodeAck(&packet, @splat(255), std.math.maxInt(u32));
    try std.testing.expectEqualSlices(u8, &@as([16]u8, @splat(255)), &ack.archive_id);
    try std.testing.expectEqual(std.math.maxInt(u64), ack.sequence);
    try std.testing.expectEqual(std.math.maxInt(u64), ack.logical_end);
    @memset(packet[32..64], 0);
    const empty = try decodeAck(&packet, @splat(255), std.math.maxInt(u32));
    try std.testing.expectEqual(@as(u64, 0), empty.sequence);
    try std.testing.expectEqual(@as(u64, 0), empty.logical_end);
    try std.testing.expectEqualSlices(u8, &@as([16]u8, @splat(0)), &empty.archive_id);
}

test "Linux invalid capacities and encoding faults fail closed" {
    if (builtin.os.tag != .linux or builtin.cpu.arch != .x86_64) return error.SkipZigTest;
    var fixture = try Fixture.init();
    defer fixture.deinit();
    for ([_]usize{ 0, 65528, 65537, (256 << 20) + 8 }) |capacity| {
        try std.testing.expectError(error.InvalidCapacity, Journal.init(fixture.directory(), 3, @splat(7), capacity));
    }
    var journal = try Journal.init(fixture.directory(), 3, @splat(7), 65536);
    defer journal.close() catch {};
    try std.testing.expectError(error.InvalidLength, journal.append(.record, ""));
    try std.testing.expectError(error.Faulted, journal.append(.record, "x"));
    var header: [64]u8 = undefined;
    try fixture.readSource(&header);
    try std.testing.expectEqual(@as(u64, 1), get(&header, 32));
    try std.testing.expectEqual(@as(u64, 0), get(&header, 24));
    try std.testing.expectEqual(@as(u64, 0), get(&header, 40));
    try std.testing.expectEqual(@as(u64, 1), get(&header, 48));
}
