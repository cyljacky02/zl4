//! Evidence-only, single-writer, file-backed MAP_SHARED journal. Not kernel
//! notification truth: payloads are the actual retained userspace Record values.
//! Normal builds never instantiate this owner. No per-frame syscall/allocation.
//!
//! Wire v1 (little endian; external live reader supports Linux x86_64 only), worker-N.live:
//! 64-byte header: [0:8] ASCII ZL4LIVE1; u64 at 8 = version (1), 16 = total
//! file bytes, 24 = committed end offset (initially 64), 32 = sticky flags;
//! bytes 40..64 reserved zero. Flags: 1 capacity/encoding failure, 2 recorder
//! health failure (drop/clock/regression/cancel), 4 final artifact export failure.
//! Each 8-aligned frame: u64 JSON byte length, u64 commit (= length), then UTF-8
//! JSON without newline, padded with zero to 8 alignment. Length is stored first,
//! payload next, commit release-stored last, then header end release-stored.
//! No committed frame is ever modified. Header counters alone are mutable.
//! Readers acquire-load end, validate bounds and every frame's length/commit,
//! parse only that prefix, and ignore the suffix. A nonzero length beyond end
//! is an incomplete terminal publication, NOT a release. Missing summary means
//! no normal-finish proof. An external owner may instead witness the final end
//! after its Popen poll observes exit; this never establishes pending release.
//! The Python reader uses ordered pread on coherent Linux x86_64 MAP_SHARED
//! page-cache pages, relying on aligned stores and x86 store ordering; this is
//! explicitly not a portable acquire-load implementation.
//! A live copy must freeze its chosen
//! end/flags, copy only that prefix, and recheck sticky flags after copying.
//!
//! First JSON frame is {kind:"header",schema:"zl4-live-evidence",version:1,
//! run_id:[16 bytes] or null,worker,pid,tid,capacity,clock:"MONOTONIC"}.
//! Null run_id is explicitly unbound, never accepted as provenance. Remaining
//! JSON frames match exit JSONL rows: {kind:"snapshot",snapshot:Snapshot},
//! {kind:"event",record:Record}, {kind:"summary",summary:Summary}.
//! Health frames: {kind:"health",version:2,period_ns,suppressed,waiting,
//! worker,sequence,monotonic_ns,record_sequence,phase,error_name,counters,
//! scenario_counters,progress}. Health sequence starts
//! at 1 independently of Record sequence; record_sequence is latest recording
//! attempt. phase is the HealthPhase enum string in evidence_linux.zig. Counters
//! are owner-thread coherent Stats snapshots: counters={io_errors,stale_gen,
//! stale_free,bundle_desync,sq_full,cq_overflow}; scenario_counters={timeouts,
//! peer_resets,buf_exhausted,zc_enomem}; progress={loop_iterations,enters,cqes,
//! bytes_up,bytes_down,conns_accepted,conns_closed}. cq_overflow is signed i64,
//! others u64; null timestamp/error retain unknown/not-applicable. No healthy
//! label is derived. waiting states the observed ring-wait state even when a
//! transition was suppressed. It is not scheduling/CPU or continuous health.
//! Period zero keeps standalone per-phase publication; configured cadence
//! elides only recoverable snapshots, never errors or lifetime boundaries.
//! Gauges/counters reflect their existing Stats update sites (cq_overflow is
//! refreshed at iteration end); kernel changes between samples are not observed.
//! Snapshot precedes its referencing event. Parse integers exactly (Python int).
//! A stopped process cannot imply any pending notification/pin release.
//!
//! Allocation is min(256 MiB, 64 + 16384 + capacity*2048), separate from the
//! recorder's event storage. Preallocation and prefault happen at startup only;
//! page reclaim can still fault/block a mapping (not a real-time guarantee).
//! SIGKILL preserves the inode/page-cache prefix, not power-loss durability.
//! The external collector must copy/fsync it and its directory while alive;
//! producer fsync at init/normal finish is not a substitute for that collector.
const std = @import("std");
const linux = std.os.linux;
const sys = @import("sys.zig");

pub const header_size = 64;
pub const health_payload_bytes = 2048;
pub const max_health_frame_bytes = std.mem.alignForward(usize, 16 + health_payload_bytes, 8);
/// The framing version in the 64-byte header. `bench/collect/live_journal.py`
/// and `bench/collect/actor_health.py` accept exactly this value; a change
/// here without a change there makes every live wire unreadable at freeze,
/// which is what a bump to the ZL4HLTH1 header cost the actor journal once.
pub const wire_version = 1;
pub const Journal = struct {
    mem: []align(sys.page_size) u8 = &.{},
    fd: i32 = -1,
    end: usize = header_size,

    pub fn init(directory: []const u8, worker: u32, capacity: u24) !Journal {
        var path: [4096]u8 = undefined;
        const name = try std.fmt.bufPrintZ(&path, "{s}/worker-{d}.live", .{ directory, worker });
        const rc = linux.openat(linux.AT.FDCWD, name, .{ .ACCMODE = .RDWR, .CREAT = true, .EXCL = true, .CLOEXEC = true }, 0o600);
        if (linux.errno(rc) != .SUCCESS) return error.LiveOpenFailed;
        const fd: i32 = @intCast(rc);
        errdefer sys.closeFd(fd);
        const size = @min(@as(usize, 256 << 20), header_size + 16384 + @as(usize, capacity) * 2048);
        if (linux.errno(linux.fallocate(fd, 0, 0, @intCast(size))) != .SUCCESS) return error.LivePreallocateFailed;
        const mem = try std.posix.mmap(null, size, .{ .READ = true, .WRITE = true }, .{ .TYPE = .SHARED }, fd, 0);
        errdefer std.posix.munmap(mem);
        @memset(mem, 0);
        @memcpy(mem[0..8], "ZL4LIVE1");
        put(mem, 8, wire_version);
        put(mem, 16, size);
        put(mem, 24, header_size);
        if (linux.errno(linux.fsync(fd)) != .SUCCESS) return error.LiveSyncFailed;
        const dir = try std.fmt.bufPrintZ(&path, "{s}", .{directory});
        const drc = linux.openat(linux.AT.FDCWD, dir, .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .CLOEXEC = true }, 0);
        if (linux.errno(drc) != .SUCCESS) return error.LiveDirectoryFailed;
        defer sys.closeFd(@intCast(drc));
        if (linux.errno(linux.fsync(@intCast(drc))) != .SUCCESS) return error.LiveSyncFailed;
        return .{ .mem = mem, .fd = fd };
    }

    pub fn flag(self: *Journal, bits: u64) void {
        if (self.mem.len == 0) return;
        const p: *u64 = @ptrCast(@alignCast(self.mem.ptr + 32));
        _ = @atomicRmw(u64, p, .Or, std.mem.nativeToLittle(u64, bits), .release);
    }

    pub fn append(self: *Journal, value: anytype) !void {
        return self.appendBounded(value, 16384);
    }

    pub fn appendBounded(self: *Journal, value: anytype, comptime capacity: usize) !void {
        if (self.mem.len == 0) return;
        if (get(self.mem, 32) & 1 != 0) return error.LivePublicationStopped;
        // Health has its own scratch bound; events/provenance retain theirs.
        var scratch: [capacity]u8 = undefined;
        var writer = std.Io.Writer.fixed(&scratch);
        std.json.Stringify.value(value, .{}, &writer) catch {
            self.flag(1);
            return error.LiveEncodingFailed;
        };
        const payload = writer.buffered();
        const next = self.end + std.mem.alignForward(usize, 16 + payload.len, 8);
        if (next > self.mem.len) {
            self.flag(1);
            return error.LiveOverflow;
        }
        put(self.mem, self.end, payload.len);
        @memcpy(self.mem[self.end + 16 ..][0..payload.len], payload);
        store(self.mem, self.end + 8, payload.len);
        store(self.mem, 24, next);
        self.end = next;
    }

    pub fn close(self: *Journal) !void {
        if (self.fd < 0) return;
        defer {
            std.posix.munmap(self.mem);
            sys.closeFd(self.fd);
            self.* = .{};
        }
        if (linux.errno(linux.fsync(self.fd)) != .SUCCESS) {
            self.flag(4);
            return error.LiveSyncFailed;
        }
    }
};

fn put(mem: []u8, at: usize, value: u64) void {
    std.mem.writeInt(u64, mem[at..][0..8], value, .little);
}
fn store(mem: []u8, at: usize, value: u64) void {
    @atomicStore(u64, @as(*u64, @ptrCast(@alignCast(mem.ptr + at))), std.mem.nativeToLittle(u64, value), .release);
}
pub fn get(mem: []const u8, at: usize) u64 {
    return std.mem.readInt(u64, mem[at..][0..8], .little);
}

/// Offline/copy reader. A corrupt committed prefix is an error, never skipped.
pub fn nextFrame(mem: []const u8, cursor: *usize, end: usize) !?[]const u8 {
    if (end < header_size or end > mem.len or end % 8 != 0) return error.InvalidPrefix;
    if (cursor.* == end) return null;
    if (cursor.* < header_size or cursor.* > end or end - cursor.* < 16) return error.InvalidPrefix;
    const len = get(mem, cursor.*);
    if (len == 0 or len != get(mem, cursor.* + 8) or len > end - cursor.* - 16) return error.IncompleteFrame;
    const payload = mem[cursor.* + 16 ..][0..@intCast(len)];
    cursor.* += std.mem.alignForward(usize, 16 + @as(usize, @intCast(len)), 8);
    if (cursor.* > end) return error.InvalidPrefix;
    return payload;
}

test "health scratch bound is distinct from event and snapshot capacity" {
    var mem: [32768]u8 align(sys.page_size) = @splat(0);
    var journal = Journal{ .mem = &mem };
    const long: [health_payload_bytes]u8 = @splat('x');
    try journal.append(.{ .kind = "snapshot", .text = &long });
    const end = journal.end;
    try std.testing.expectError(error.LiveEncodingFailed, journal.appendBounded(.{ .kind = "health", .text = &long }, health_payload_bytes));
    try std.testing.expectEqual(end, journal.end);
    try std.testing.expectEqual(@as(u64, 1), get(&mem, 32));
    try std.testing.expectEqual(@as(usize, 2064), max_health_frame_bytes);
}

test "live wire keeps committed prefix and rejects torn terminal frame" {
    var mem: [256]u8 align(sys.page_size) = @splat(0);
    var journal = Journal{ .mem = @alignCast(&mem) };
    try journal.append(.{ .kind = "event", .sequence = @as(u64, 1) });
    const end = journal.end;
    put(&mem, end, 24); // death during next payload: no commit, no end advance
    var cursor: usize = header_size;
    try std.testing.expect((try nextFrame(&mem, &cursor, end)) != null);
    try std.testing.expectEqual(@as(?[]const u8, null), try nextFrame(&mem, &cursor, end));
    try std.testing.expectError(error.IncompleteFrame, nextFrame(&mem, &cursor, end + 40));
    journal.end = 248;
    try std.testing.expectError(error.LiveOverflow, journal.append(.{ .kind = "lost" }));
    try std.testing.expectEqual(@as(u64, 1), get(&mem, 32));
    try std.testing.expectEqual(end, get(&mem, 24));
}
