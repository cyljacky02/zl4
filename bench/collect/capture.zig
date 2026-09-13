//! A6 live capture: collector-owned, append-only publication of lifecycle and
//! externally-produced notification snapshots. This module deliberately knows
//! nothing about io_uring internals.
const std = @import("std");
const builtin = @import("builtin");

pub const Snapshot = struct {
    pending: u64,
    owed: u64,
    released: u64,
    source_seq: u64,
};

pub const SnapshotProducer = struct {
    context: *anyopaque,
    nextFn: *const fn (*anyopaque) anyerror!?Snapshot,
    pub fn next(self: SnapshotProducer) !?Snapshot { return self.nextFn(self.context); }
};

pub const Kind = enum { armed, target_alive, snapshot, hard_stop, target_exit, capture_complete };
pub const Record = struct {
    schema: []const u8 = "zl4-a6-live-capture",
    version: u32 = 1,
    seq: u64,
    monotonic_ns: u64,
    kind: Kind,
    pid: u32,
    snapshot: ?Snapshot = null,
};

pub const Verdict = enum { unestablished, established };
pub const Report = struct { verdict: Verdict, records: usize, snapshots: usize, last_pending: u64, reason: []const u8 };

pub fn monotonicNs() !u64 {
    if (comptime builtin.os.tag != .linux) return error.UnsupportedPlatform;
    var ts: std.os.linux.timespec = undefined;
    const rc = std.os.linux.clock_gettime(.MONOTONIC, &ts);
    if (std.os.linux.errno(rc) != .SUCCESS) return error.ClockFailed;
    return @as(u64, @intCast(ts.sec)) * 1_000_000_000 + @as(u64, @intCast(ts.nsec));
}

pub const Publisher = struct {
    fd: i32,
    next_seq: u64 = 1,
    last_ns: ?u64 = null,

    pub fn create(path: []const u8) !Publisher {
        if (comptime builtin.os.tag != .linux) return error.UnsupportedPlatform;
        var zpath: [4096]u8 = undefined;
        const z = try std.fmt.bufPrintZ(&zpath, "{s}", .{path});
        const rc = std.os.linux.open(z.ptr, .{ .ACCMODE = .WRONLY, .CREAT = true, .EXCL = true, .CLOEXEC = true }, 0o600);
        if (std.os.linux.errno(rc) != .SUCCESS) return error.OpenFailed;
        return .{ .fd = @intCast(rc) }; 
    }
    pub fn close(self: *Publisher) void { _ = std.os.linux.close(self.fd); }
    pub fn publish(self: *Publisher, record: Record) !void {
        if (record.seq != self.next_seq) return error.Sequence;
        if (self.last_ns) |last| if (record.monotonic_ns < last) return error.ClockRegression;
        var bytes: [1024]u8 = undefined;
        var writer = std.Io.Writer.fixed(&bytes);
        try std.json.Stringify.value(record, .{}, &writer);
        try writer.writeByte('\n');
        const bytes_out = writer.buffered();
        var done: usize = 0;
        while (done < bytes_out.len) {
            const rc = std.os.linux.write(self.fd, bytes_out[done..].ptr, bytes_out.len - done);
            if (std.os.linux.errno(rc) != .SUCCESS or rc == 0) return error.WriteFailed;
            done += rc;
        }
        const sync_rc = std.os.linux.fsync(self.fd);
        if (std.os.linux.errno(sync_rc) != .SUCCESS) return error.SyncFailed;
        self.next_seq += 1;
        self.last_ns = record.monotonic_ns;
    }
    pub fn lifecycle(self: *Publisher, kind: Kind, pid: u32, snapshot: ?Snapshot) !void {
        try self.publish(.{ .seq = self.next_seq, .monotonic_ns = try monotonicNs(), .kind = kind, .pid = pid, .snapshot = snapshot });
    }
    pub fn capture(self: *Publisher, pid: u32, producer: SnapshotProducer) !?Snapshot {
        try self.lifecycle(.armed, pid, null);
        try self.lifecycle(.target_alive, pid, null);
        var last: ?Snapshot = null;
        while (try producer.next()) |snapshot| {
            last = snapshot;
            try self.lifecycle(.snapshot, pid, snapshot);
        }
        return last;
    }
};

pub fn verify(bytes: []const u8) !Report {
    var it = std.mem.splitScalar(u8, bytes, '\n');
    var expected: u64 = 1;
    var last_ns: ?u64 = null;
    var armed = false;
    var alive = false;
    var stopped = false;
    var exited = false;
    var complete = false;
    var snapshots: usize = 0;
    var pending: u64 = 0;
    var count: usize = 0;
    while (it.next()) |line| {
        if (line.len == 0) { if (it.rest().len == 0) break; return error.IncompleteCapture; }
        const parsed = std.json.parseFromSlice(Record, std.heap.page_allocator, line, .{}) catch return error.MalformedCapture;
        defer parsed.deinit();
        const r = parsed.value;
        if (r.schema.len == 0 or !std.mem.eql(u8, r.schema, "zl4-a6-live-capture") or r.version != 1) return error.WrongSchema;
        if (r.seq != expected) return error.Sequence;
        if (last_ns) |last| if (r.monotonic_ns < last) return error.ClockRegression;
        expected += 1; last_ns = r.monotonic_ns; count += 1;
        switch (r.kind) {
            .armed => if (armed or alive) return error.Lifecycle,
            .target_alive => if (!armed or alive) return error.Lifecycle,
            .snapshot => {
                if (!alive or stopped) return error.Lifecycle;
                const s = r.snapshot orelse return error.SnapshotMissing;
                if (s.released > s.owed or s.owed < s.pending) return error.SnapshotContradiction;
                pending = s.pending; snapshots += 1;
            },
            .hard_stop => {
                if (!alive or stopped) return error.Lifecycle;
                const s = r.snapshot orelse return error.SnapshotMissing;
                if (s.released > s.owed or s.owed < s.pending) return error.SnapshotContradiction;
                pending = s.pending;
            },
            .target_exit => if (!stopped or exited) return error.Lifecycle,
            .capture_complete => if (!exited or complete) return error.Lifecycle,
        }
        armed = armed or r.kind == .armed;
        if (r.kind == .target_alive) alive = true;
        if (r.kind == .hard_stop) stopped = true;
        if (r.kind == .target_exit) exited = true;
        if (r.kind == .capture_complete) complete = true;
    }
    if (!complete or snapshots == 0) return .{ .verdict = .unestablished, .records = count, .snapshots = snapshots, .last_pending = pending, .reason = "incomplete lifecycle" };
    return .{ .verdict = .established, .records = count, .snapshots = snapshots, .last_pending = pending, .reason = "complete armed capture through hard stop" };
}

test "monotonic milestones and pending state are verified" {
    const text = "{\"schema\":\"zl4-a6-live-capture\",\"version\":1,\"seq\":1,\"monotonic_ns\":1,\"kind\":\"armed\",\"pid\":7}\n" ++
        "{\"schema\":\"zl4-a6-live-capture\",\"version\":1,\"seq\":2,\"monotonic_ns\":2,\"kind\":\"target_alive\",\"pid\":7}\n" ++
        "{\"schema\":\"zl4-a6-live-capture\",\"version\":1,\"seq\":3,\"monotonic_ns\":3,\"kind\":\"snapshot\",\"pid\":7,\"snapshot\":{\"pending\":2,\"owed\":2,\"released\":0,\"source_seq\":1}}\n" ++
        "{\"schema\":\"zl4-a6-live-capture\",\"version\":1,\"seq\":4,\"monotonic_ns\":4,\"kind\":\"hard_stop\",\"pid\":7,\"snapshot\":{\"pending\":2,\"owed\":2,\"released\":0,\"source_seq\":1}}\n" ++
        "{\"schema\":\"zl4-a6-live-capture\",\"version\":1,\"seq\":5,\"monotonic_ns\":5,\"kind\":\"target_exit\",\"pid\":7}\n" ++
        "{\"schema\":\"zl4-a6-live-capture\",\"version\":1,\"seq\":6,\"monotonic_ns\":6,\"kind\":\"capture_complete\",\"pid\":7}\n";
    const report = try verify(text);
    try std.testing.expectEqual(Verdict.established, report.verdict);
    try std.testing.expectEqual(@as(u64, 2), report.last_pending);
}

test "published prefix remains readable when capture stops abruptly" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    var path: [128]u8 = undefined;
    const name = try std.fmt.bufPrint(&path, "/tmp/zl4-a6-test-{d}.jsonl", .{std.os.linux.getpid()});
    const child = try std.posix.fork();
    if (child == 0) {
        var publisher = Publisher.create(name) catch std.process.exit(3);
        publisher.lifecycle(.armed, 9, null) catch std.process.exit(3);
        publisher.lifecycle(.target_alive, 9, null) catch std.process.exit(3);
        std.posix.kill(std.posix.getpid(), std.posix.SIG.KILL);
    }
    _ = std.posix.waitpid(child, 0);
    const bytes = try std.Io.Dir.cwd().readFileAlloc(.{}, name, std.testing.allocator, .limited(4096));
    defer std.testing.allocator.free(bytes);
    defer std.Io.Dir.cwd().deleteFile(.{}, name) catch {};
    try std.testing.expect(std.mem.indexOf(u8, bytes, "target_alive") != null);
    try std.testing.expectEqual(Verdict.unestablished, (try verify(bytes)).verdict);
}

test "incomplete and regressed captures are rejected" {
    const partial = "{\"schema\":\"zl4-a6-live-capture\",\"version\":1,\"seq\":1,\"monotonic_ns\":2,\"kind\":\"armed\",\"pid\":7}\n";
    try std.testing.expectEqual(Verdict.unestablished, (try verify(partial)).verdict);
    const regressed = "{\"schema\":\"zl4-a6-live-capture\",\"version\":1,\"seq\":1,\"monotonic_ns\":2,\"kind\":\"armed\",\"pid\":7}\n" ++ "{\"schema\":\"zl4-a6-live-capture\",\"version\":1,\"seq\":2,\"monotonic_ns\":1,\"kind\":\"target_alive\",\"pid\":7}\n";
    try std.testing.expectError(error.ClockRegression, verify(regressed));
}
