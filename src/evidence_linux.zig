//! Linux storage/clock adapter for opt-in worker evidence. No I/O on record;
//! the worker serializes only after its event loop stops. Hard stops therefore
//! leave an incomplete artifact, never a substitute for live kernel tracing.
const std = @import("std");
const sys = @import("sys.zig");
const evidence = @import("evidence.zig");
const linux = sys.linux;

pub const Trace = struct {
    recorder: evidence.Recorder = .{},
    mem: []align(sys.page_size) u8 = &.{},
    fd: sys.fd_t = -1,
    failed: bool = false,

    pub fn init(directory: []const u8, worker: u32, capacity: u24) !Trace {
        if (capacity == 0) return error.EmptyEvidenceCapacity;
        var path: [4096]u8 = undefined;
        const name = try std.fmt.bufPrintZ(&path, "{s}/worker-{d}.jsonl", .{ directory, worker });
        // Each row needs a fresh directory. Never overwrite a previous attempt.
        const rc = linux.openat(linux.AT.FDCWD, name, .{
            .ACCMODE = .WRONLY,
            .CREAT = true,
            .EXCL = true,
            .CLOEXEC = true,
        }, 0o600);
        if (linux.errno(rc) != .SUCCESS) return error.EvidenceOpenFailed;
        const fd: sys.fd_t = @intCast(rc);
        errdefer sys.closeFd(fd);
        const bytes = try std.math.mul(usize, capacity, @sizeOf(evidence.Record));
        const mem = try sys.mapAnon(bytes);
        const records: [*]evidence.Record = @ptrCast(@alignCast(mem.ptr));
        return .{ .recorder = evidence.Recorder.init(worker, records[0..capacity]), .mem = mem, .fd = fd };
    }

    pub inline fn record(self: *Trace, event: evidence.Event) ?u64 {
        return self.recorder.record(nowNs(), event);
    }

    pub fn finish(self: *Trace) void {
        if (self.fd < 0) return;
        defer {
            sys.closeFd(self.fd);
            self.fd = -1;
            sys.unmap(self.mem);
            self.mem = &.{};
            self.recorder = .{};
        }
        const summary = self.recorder.summary();
        if (!summary.loss_free) {
            self.failed = true;
            sys.err("worker {d}: invalid evidence: dropped={d} clock_regressions={d} clock_failures={d} uncorrelated_cancels={d}", .{
                summary.worker, summary.dropped, summary.clock_regressions, summary.clock_failures, summary.uncorrelated_cancels,
            });
        }
        var buffer: [8192]u8 = undefined;
        var sink = FileWriter{ .fd = self.fd, .writer = .{ .vtable = &.{ .drain = FileWriter.drain }, .buffer = &buffer } };
        self.recorder.serialize(&sink.writer) catch {
            self.failed = true;
            sys.err("worker {d}: evidence serialization failed; artifact incomplete", .{self.recorder.worker});
            return;
        };
        if (linux.errno(linux.fsync(self.fd)) != .SUCCESS) {
            self.failed = true;
            sys.err("worker {d}: evidence fsync failed; artifact not established", .{self.recorder.worker});
        }
    }
};

test "trace exports JSONL to a new artifact and refuses to overwrite an attempt" {
    if (@import("builtin").os.tag != .linux) return error.SkipZigTest;
    var path: [256]u8 = undefined;
    const directory = try std.fmt.bufPrintZ(&path, "/tmp/zl4-evidence-test-{d}-{d}", .{ linux.getpid(), nowNs().? });
    if (linux.errno(linux.mkdir(directory, 0o700)) != .SUCCESS) return error.TestDirectoryFailed;
    defer _ = linux.rmdir(directory);
    var artifact_path: [512]u8 = undefined;
    const artifact = try std.fmt.bufPrintZ(&artifact_path, "{s}/worker-3.jsonl", .{directory});
    defer _ = linux.unlink(artifact);

    var trace = try Trace.init(directory, 3, 2);
    defer trace.finish();
    try std.testing.expectError(error.EvidenceOpenFailed, Trace.init(directory, 3, 2));
    _ = trace.record(.{ .kind = .worker_ready });
    _ = trace.record(.{ .kind = .worker_stopped });
    trace.finish();
    try std.testing.expect(!trace.failed);

    const rc = linux.openat(linux.AT.FDCWD, artifact, .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
    if (linux.errno(rc) != .SUCCESS) return error.TestReadFailed;
    const fd: sys.fd_t = @intCast(rc);
    defer sys.closeFd(fd);
    var output: [8192]u8 = undefined;
    var used: usize = 0;
    while (used < output.len) {
        const n = linux.read(fd, output[used..].ptr, output.len - used);
        if (linux.errno(n) == .INTR) continue;
        if (linux.errno(n) != .SUCCESS) return error.TestReadFailed;
        if (n == 0) break;
        used += n;
    }
    var lines = std.mem.tokenizeScalar(u8, output[0..used], '\n');
    _ = lines.next().?;
    const Row = struct { kind: []const u8, record: evidence.Record };
    const row = try std.json.parseFromSlice(Row, std.testing.allocator, lines.next().?, .{});
    defer row.deinit();
    try std.testing.expectEqual(@as(u32, 3), row.value.record.worker);
    try std.testing.expectEqual(evidence.Kind.worker_ready, row.value.record.event.kind);
    _ = lines.next().?;
    const End = struct { kind: []const u8, summary: evidence.Summary };
    const end = try std.json.parseFromSlice(End, std.testing.allocator, lines.next().?, .{});
    defer end.deinit();
    try std.testing.expectEqualStrings("summary", end.value.kind);
    try std.testing.expectEqual(@as(usize, 2), end.value.summary.recorded);
    try std.testing.expect(end.value.summary.loss_free);
    try std.testing.expectEqual(@as(?[]const u8, null), lines.next());
}

pub fn nowNs() ?u64 {
    var ts: linux.timespec = undefined;
    if (linux.errno(linux.clock_gettime(.MONOTONIC, &ts)) != .SUCCESS or ts.sec < 0 or ts.nsec < 0) return null;
    return @as(u64, @intCast(ts.sec)) * 1_000_000_000 + @as(u64, @intCast(ts.nsec));
}

/// Unlike diagnostic logging, evidence writes must propagate short-write and
/// disk errors. std.Io handles formatting; this adapter only drains to the fd.
const FileWriter = struct {
    fd: sys.fd_t,
    writer: std.Io.Writer,

    fn writeAll(self: *FileWriter, bytes: []const u8) std.Io.Writer.Error!void {
        var offset: usize = 0;
        while (offset < bytes.len) {
            const rc = linux.write(self.fd, bytes.ptr + offset, bytes.len - offset);
            switch (linux.errno(rc)) {
                .SUCCESS => {
                    if (rc == 0) return error.WriteFailed;
                    offset += rc;
                },
                .INTR => continue,
                else => return error.WriteFailed,
            }
        }
    }

    fn drain(writer: *std.Io.Writer, data: []const []const u8, splat: usize) std.Io.Writer.Error!usize {
        const self: *FileWriter = @fieldParentPtr("writer", writer);
        try self.writeAll(writer.buffered());
        writer.end = 0;
        var written: usize = 0;
        for (data[0 .. data.len - 1]) |bytes| {
            try self.writeAll(bytes);
            written += bytes.len;
        }
        const pattern = data[data.len - 1];
        for (0..splat) |_| {
            try self.writeAll(pattern);
            written += pattern.len;
        }
        return written;
    }
};
