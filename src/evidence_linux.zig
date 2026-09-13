//! Linux storage/clock adapter for opt-in worker evidence. No I/O on record;
//! the worker serializes only after its event loop stops. Hard stops therefore
//! leave an incomplete artifact, never a substitute for live kernel tracing.
const std = @import("std");
const sys = @import("sys.zig");
const evidence = @import("evidence.zig");
const linux = sys.linux;

const enabled = @import("build_options").evidence_events != 0;

/// The prepared SQE is authoritative; chain shape is not opcode evidence.
pub fn sendOpcode(opcode: linux.IORING_OP) ?evidence.Opcode {
    return switch (opcode) {
        .SEND => .send,
        .SENDMSG => .sendmsg,
        .SEND_ZC => .send_zc,
        .SENDMSG_ZC => .sendmsg_zc,
        else => null,
    };
}
// Linux nsfs UAPI: NS_GET_PARENT and NS_GET_NSTYPE, kept local because
// Zig 0.16 does not expose these ioctl constants in std.os.linux.
const NS_GET_PARENT: usize = (0xB7 << 8) | 2;
const NS_GET_NSTYPE: usize = (0xB7 << 8) | 3;

pub const Captured = struct {
    snapshot: evidence.Snapshot,
    namespace_fd: sys.fd_t = -1,

    pub fn close(self: *Captured) void {
        if (comptime enabled) {
            if (self.namespace_fd >= 0) sys.closeFd(self.namespace_fd);
            self.namespace_fd = -1;
        }
    }
};

pub fn readLimits() evidence.Observation(evidence.LimitRead) {
    if (comptime !enabled) return .{};
    var result = evidence.Observation(evidence.LimitRead){ .begin_ns = nowNs() };
    var limits: linux.rlimit = undefined;
    const rc = linux.getrlimit(.MEMLOCK, &limits);
    result.end_ns = nowNs();
    if (linux.errno(rc) == .SUCCESS) {
        result.value = evidence.LimitRead.observed(limits.cur, limits.max);
    } else {
        result.errno = @intCast(@intFromEnum(linux.errno(rc)));
    }
    return result;
}

fn outcome(comptime T: type, rc: usize, begin: ?u64) evidence.Observation(T) {
    return if (linux.errno(rc) == .SUCCESS)
        .{ .begin_ns = begin, .end_ns = nowNs(), .value = @intCast(rc) }
    else
        .{ .begin_ns = begin, .end_ns = nowNs(), .errno = @intCast(@intFromEnum(linux.errno(rc))) };
}

pub fn captureSnapshot(worker: u32, id: u8, purpose: @FieldType(evidence.Snapshot, "purpose")) Captured {
    var captured = Captured{ .snapshot = .{ .worker = worker, .id = id, .purpose = purpose } };
    if (comptime !enabled) return captured;
    const s = &captured.snapshot;
    s.begin_ns = nowNs();
    const tid_at = nowNs();
    s.tid = outcome(u32, linux.syscall0(.gettid), tid_at);
    s.status = readStatus();
    s.limits = readLimits();
    const open_at = nowNs();
    const rc = linux.openat(linux.AT.FDCWD, "/proc/thread-self/ns/user", .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
    s.namespace.open = outcome(i32, rc, open_at);
    if (s.namespace.open.value) |fd| {
        captured.namespace_fd = fd;
        var st: linux.Statx = undefined;
        const stat_at = nowNs();
        const stat_rc = linux.statx(fd, "", linux.AT.EMPTY_PATH, .{ .INO = true }, &st);
        s.namespace.stat = .{ .begin_ns = stat_at, .end_ns = nowNs() };
        if (linux.errno(stat_rc) != .SUCCESS) {
            s.namespace.stat.errno = @intCast(@intFromEnum(linux.errno(stat_rc)));
        } else if (!st.mask.INO) {
            s.namespace.stat.error_name = "StatxInodeUnavailable";
        } else {
            // Device identity encoded as major in the high 32 bits, minor low.
            s.namespace.stat.value = .{ .dev = (@as(u64, st.dev_major) << 32) | st.dev_minor, .inode = st.ino };
        }
        const type_at = nowNs();
        s.namespace.namespace_type = outcome(u32, linux.ioctl(fd, NS_GET_NSTYPE, 0), type_at); // NS_GET_NSTYPE
        const parent_at = nowNs();
        s.namespace.parent = outcome(i32, linux.ioctl(fd, NS_GET_PARENT, 0), parent_at); // NS_GET_PARENT
        if (s.namespace.parent.value) |parent_fd| sys.closeFd(parent_fd);
    } else {
        s.namespace.stat.error_name = "NamespaceOpenUnavailable";
        s.namespace.namespace_type.error_name = "NamespaceOpenUnavailable";
        s.namespace.parent.error_name = "NamespaceOpenUnavailable";
    }
    s.end_ns = nowNs();
    return captured;
}

fn readStatus() evidence.ThreadStatus {
    var result = evidence.ThreadStatus{};
    if (comptime !enabled) return result;
    const at = nowNs();
    result.open = outcome(i32, linux.openat(linux.AT.FDCWD, "/proc/thread-self/status", .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0), at);
    const fd = result.open.value orelse {
        result.read.error_name = "StatusOpenUnavailable";
        return result;
    };
    defer sys.closeFd(fd);
    var bytes: [16384]u8 = undefined;
    var used: usize = 0;
    result.read.begin_ns = nowNs();
    while (used < bytes.len) {
        const rc = linux.read(fd, bytes[used..].ptr, bytes.len - used);
        if (linux.errno(rc) == .INTR) continue;
        if (linux.errno(rc) != .SUCCESS) {
            result.read.errno = @intCast(@intFromEnum(linux.errno(rc)));
            result.read.end_ns = nowNs();
            return result;
        }
        if (rc == 0) break;
        used += rc;
    }
    result.read.end_ns = nowNs();
    if (used == bytes.len) {
        result.read.error_name = "StatusTooLarge";
        return result;
    }
    result.read.value = used;
    inline for (.{ .{ "cap_eff", "CapEff:" }, .{ "cap_bnd", "CapBnd:" }, .{ "uid", "Uid:" }, .{ "gid", "Gid:" } }) |field| {
        const dest = &@field(result, field[0]);
        dest.begin_ns = result.read.begin_ns;
        dest.end_ns = result.read.end_ns;
        dest.error_name = "StatusFieldMissing";
        var lines = std.mem.tokenizeScalar(u8, bytes[0..used], '\n');
        while (lines.next()) |line| {
            if (!std.mem.startsWith(u8, line, field[1])) continue;
            const text = std.mem.trim(u8, line[field[1].len..], " \t\r");
            if (comptime std.mem.startsWith(u8, field[0], "cap")) {
                if (std.fmt.parseInt(u64, text, 16)) |v| {
                    dest.value = v;
                    dest.error_name = null;
                } else |_| dest.error_name = "StatusFieldMalformed";
            } else {
                var ids: [4]u32 = undefined;
                var tokens = std.mem.tokenizeAny(u8, text, " \t");
                var n: usize = 0;
                while (tokens.next()) |token| {
                    if (n == 4) {
                        n = 5;
                        break;
                    }
                    ids[n] = std.fmt.parseInt(u32, token, 10) catch break;
                    n += 1;
                }
                if (n == 4) {
                    dest.value = ids;
                    dest.error_name = null;
                } else dest.error_name = "StatusFieldMalformed";
            }
            break;
        }
    }
    return result;
}

/// Synchronous main-thread observation and the existing soft-to-hard policy.
/// No observation error is a relay startup error, including failed readback.
pub fn observeStartup() evidence.ProcessProvenance {
    var p = evidence.ProcessProvenance{};
    if (comptime !enabled) return p;
    p.begin_ns = nowNs();
    var id: evidence.RunId = undefined;
    var used: usize = 0;
    while (used < id.len) {
        const rc = linux.getrandom(id[used..].ptr, id.len - used, 0);
        if (linux.errno(rc) == .INTR) continue;
        if (linux.errno(rc) != .SUCCESS) {
            p.run_id_errno = @intCast(@intFromEnum(linux.errno(rc)));
            break;
        }
        if (rc == 0) {
            p.run_id_error = "EntropyUnavailable";
            break;
        }
        used += rc;
    }
    if (used == id.len) p.run_id = id;
    var uts: linux.utsname = undefined;
    p.kernel_release.begin_ns = nowNs();
    const uname_rc = linux.uname(&uts);
    p.kernel_release.end_ns = nowNs();
    if (linux.errno(uname_rc) == .SUCCESS) {
        p.kernel_release.value = .{ .bytes = uts.release[0..64].* };
    } else p.kernel_release.errno = @intCast(@intFromEnum(linux.errno(uname_rc)));
    var main_capture = captureSnapshot(0, 2, .exit);
    defer main_capture.close();
    p.main_tid = main_capture.snapshot.tid;
    p.main_status = main_capture.snapshot.status;
    p.main_namespace = main_capture.snapshot.namespace;
    p.memlock.before = main_capture.snapshot.limits;
    if (p.memlock.before.value) |limit| {
        switch (limit) {
            .values => |v| if (v.soft < v.hard) {
                p.memlock.attempted = true;
                p.memlock.requested = evidence.LimitRead.observed(v.hard, v.hard);
                const requested = linux.rlimit{ .cur = v.hard, .max = v.hard };
                const at = nowNs();
                p.memlock.setter = outcome(i32, linux.setrlimit(.MEMLOCK, &requested), at);
            },
            else => {},
        }
    }
    p.memlock.after = readLimits(); // independent even if before/set failed
    p.end_ns = nowNs();
    return p;
}

pub fn writeProcess(directory: []const u8, p: evidence.ProcessProvenance) !void {
    if (comptime !enabled) return;
    var path: [4096]u8 = undefined;
    const name = try std.fmt.bufPrintZ(&path, "{s}", .{directory});
    const dir_rc = linux.openat(linux.AT.FDCWD, name, .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .CLOEXEC = true }, 0);
    if (linux.errno(dir_rc) != .SUCCESS) return error.ProvenanceDirectoryOpenFailed;
    const dir_fd: sys.fd_t = @intCast(dir_rc);
    defer sys.closeFd(dir_fd);
    const rc = linux.openat(dir_fd, "process.json", .{ .ACCMODE = .WRONLY, .CREAT = true, .EXCL = true, .CLOEXEC = true }, 0o600);
    if (linux.errno(rc) != .SUCCESS) return error.ProvenanceOpenFailed;
    const fd: sys.fd_t = @intCast(rc);
    defer sys.closeFd(fd);
    var buffer: [8192]u8 = undefined;
    var sink = FileWriter{ .fd = fd, .writer = .{ .vtable = &.{ .drain = FileWriter.drain }, .buffer = &buffer } };
    try std.json.Stringify.value(p, .{}, &sink.writer);
    try sink.writer.writeByte('\n');
    try sink.writer.flush();
    if (linux.errno(linux.fsync(fd)) != .SUCCESS) return error.ProvenanceFileSyncFailed;
    if (linux.errno(linux.fsync(dir_fd)) != .SUCCESS) return error.ProvenanceDirectorySyncFailed;
}

pub fn publishStartup(directory: []const u8) ?evidence.RunId {
    if (comptime !enabled) return null;
    const p = observeStartup();
    writeProcess(directory, p) catch |err| sys.err("process provenance unavailable: {s}; relay continues", .{@errorName(err)});
    if (p.run_id == null) sys.warn("process provenance run identity unknown", .{});
    if (p.memlock.before.errno != null or p.memlock.setter.errno != null or p.memlock.after.errno != null)
        sys.warn("process memlock observation/raise failed; see per-source provenance errors", .{});
    return p.run_id;
}

pub const Trace = struct {
    recorder: evidence.Recorder = .{},
    /// The only topology: two setup attempts and the worker-thread exit.
    snapshots: [3]evidence.Snapshot = undefined,
    setup_attempts: u8 = 0,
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
        self.recorder.snapshots = &self.snapshots;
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

test "startup provenance exports one exclusive sidecar with independent memlock readback" {
    if (@import("builtin").os.tag != .linux or !enabled) return error.SkipZigTest;
    var path: [256]u8 = undefined;
    const directory = try std.fmt.bufPrintZ(&path, "/tmp/zl4-process-test-{d}-{d}", .{ linux.getpid(), nowNs().? });
    if (linux.errno(linux.mkdir(directory, 0o700)) != .SUCCESS) return error.TestDirectoryFailed;
    defer _ = linux.rmdir(directory);
    var file_path: [512]u8 = undefined;
    const artifact = try std.fmt.bufPrintZ(&file_path, "{s}/process.json", .{directory});
    defer _ = linux.unlink(artifact);
    // This fixture performs the same soft-to-hard raise as startup, then
    // restores the previous soft limit. It is Linux-only, not a load test.
    var previous: linux.rlimit = undefined;
    if (linux.errno(linux.getrlimit(.MEMLOCK, &previous)) != .SUCCESS) return error.SkipZigTest;
    defer _ = linux.setrlimit(.MEMLOCK, &previous);
    const p = observeStartup();
    try std.testing.expect(p.memlock.before.begin_ns != null);
    try std.testing.expect(p.memlock.after.begin_ns != null);
    try std.testing.expect(p.memlock.before.end_ns.? <= p.memlock.after.begin_ns.?);
    try std.testing.expect(p.run_id != null or p.run_id_errno != null or p.run_id_error != null);
    try writeProcess(directory, p);
    try std.testing.expectError(error.ProvenanceOpenFailed, writeProcess(directory, p));
    const fd_rc = linux.openat(linux.AT.FDCWD, artifact, .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
    if (linux.errno(fd_rc) != .SUCCESS) return error.TestReadFailed;
    const fd: i32 = @intCast(fd_rc);
    defer sys.closeFd(fd);
    var bytes: [16384]u8 = undefined;
    const n = linux.read(fd, &bytes, bytes.len);
    if (linux.errno(n) != .SUCCESS) return error.TestReadFailed;
    const parsed = try std.json.parseFromSlice(evidence.ProcessProvenance, std.testing.allocator, bytes[0..n], .{});
    defer parsed.deinit();
    try std.testing.expectEqualDeep(p, parsed.value);
}

test "creator snapshot observes the accessing thread and retains its namespace handle" {
    if (@import("builtin").os.tag != .linux or @import("build_options").evidence_events == 0) return error.SkipZigTest;
    var captured = captureSnapshot(9, 0, .setup);
    defer captured.close();
    const s = captured.snapshot;
    try std.testing.expectEqual(@as(?u32, @intCast(linux.gettid())), s.tid.value);
    try std.testing.expect(s.begin_ns != null);
    try std.testing.expect(s.status.uid.value != null or s.status.open.errno != null or s.status.read.errno != null or s.status.uid.error_name != null);
    try std.testing.expect(s.limits.value != null or s.limits.errno != null);
    if (captured.namespace_fd >= 0) {
        try std.testing.expectEqual(@as(?i32, captured.namespace_fd), s.namespace.open.value);
        const rc = linux.ioctl(captured.namespace_fd, 0xb703, 0);
        try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(rc));
        try std.testing.expectEqual(@as(usize, 0x10000000), rc);
    }
}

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
