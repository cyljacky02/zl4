//! Evidence-only startup barrier. The owned observer sees the acknowledgement
//! write at a ptrace stop, detaches every creator, then sends G. Workers cannot
//! enter Worker.run until the main thread has durably recorded that release.
const std = @import("std");
const sys = @import("sys.zig");
const linux = sys.linux;
const evidence = @import("evidence.zig");
const nowNs = @import("evidence_linux.zig").nowNs;

pub const Gate = struct {
    fd: i32 = -1,
    journal: i32 = -1,
    run_id: ?evidence.RunId = null,
    workers: u32 = 0,
    sequence: u32 = 0,
    state: std.atomic.Value(u8) = .init(0), // 0 parked, 1 released, 2 aborted
    pub const timeout_ms = 10_000;

    pub fn init(environ: std.process.Environ, directory: []const u8, run_id: ?evidence.RunId, workers: u32) !Gate {
        var value: ?[]const u8 = null;
        for (environ.block.slice) |item| {
            const text = std.mem.span(item orelse continue);
            const prefix = "ZL4_CREATOR_MEASUREMENT_GATE_FD=";
            if (std.mem.startsWith(u8, text, prefix)) value = text[prefix.len..];
        }
        var self = Gate{ .run_id = run_id, .workers = workers };
        if (value == null) return self;
        var path: [4096]u8 = undefined;
        const name = try std.fmt.bufPrintZ(&path, "{s}/creator-gate.jsonl", .{directory});
        const rc = linux.openat(linux.AT.FDCWD, name, .{ .ACCMODE = .WRONLY, .CREAT = true, .EXCL = true, .CLOEXEC = true }, 0o600);
        if (linux.errno(rc) != .SUCCESS) return error.GateJournalOpen;
        self.journal = @intCast(rc);
        errdefer self.deinit();
        self.fd = std.fmt.parseInt(i32, value.?, 10) catch {
            self.abort("InvalidGateFd");
            return error.InvalidGateFd;
        };
        if (self.fd < 3 or self.fd == self.journal) {
            self.fd = -1;
            self.abort("InvalidGateFd");
            return error.InvalidGateFd;
        }
        const flags = linux.fcntl(self.fd, linux.F.GETFL, 0);
        const nonblock: u32 = @bitCast(linux.O{ .NONBLOCK = true });
        if (linux.errno(flags) != .SUCCESS or linux.errno(linux.fcntl(self.fd, linux.F.SETFL, flags | nonblock)) != .SUCCESS) {
            self.abort("InvalidGateFd");
            return error.InvalidGateFd;
        }
        try self.record("armed", null);
        return self;
    }

    pub fn deinit(self: *Gate) void {
        if (self.fd >= 0) sys.closeFd(self.fd);
        if (self.journal >= 0) sys.closeFd(self.journal);
    }

    pub fn active(self: *const Gate) bool {
        return self.fd >= 0;
    }

    pub fn abort(self: *Gate, reason: []const u8) void {
        self.state.store(2, .release);
        if (self.journal >= 0) self.record("error", reason) catch {};
    }

    pub fn awaitRelease(self: *Gate) bool {
        if (!self.active()) return true;
        while (self.state.load(.acquire) == 0) sys.sleepMs(1);
        return self.state.load(.acquire) == 1;
    }

    pub fn release(self: *Gate) !void {
        if (!self.active()) return;
        errdefer |err| self.abort(@errorName(err));
        try self.record("workers_ready", null);
        // Exactly one startup acknowledgement, after ALL ready stores. This
        // syscall is the observer's detach barrier, not the final setup exit.
        if (linux.write(self.fd, "R", 1) != 1) return error.GateAcknowledge;
        const begin = nowNs() orelse return error.GateClock;
        var byte: [1]u8 = undefined;
        while (true) {
            const now = nowNs() orelse return error.GateClock;
            if (now < begin or now - begin >= timeout_ms * 1_000_000) return error.GateTimeout;
            var polls = [_]linux.pollfd{.{ .fd = self.fd, .events = 1, .revents = 0 }};
            const rc = linux.poll(&polls, 1, 100);
            if (linux.errno(rc) == .INTR) continue;
            if (linux.errno(rc) != .SUCCESS) return error.GatePoll;
            if (rc == 0) continue;
            if (polls[0].revents & 1 == 0) return error.GateClosed;
            const n = linux.read(self.fd, &byte, 1);
            if (linux.errno(n) == .INTR) continue;
            if (linux.errno(n) != .SUCCESS) return error.GateRead;
            if (n == 0) return error.GateEof;
            if (byte[0] != 'G') return error.GateProtocol;
            break;
        }
        _ = nowNs() orelse return error.GateClock;
        try self.record("released", null);
        self.state.store(1, .release);
    }

    fn record(self: *Gate, phase: []const u8, error_name: ?[]const u8) !void {
        self.sequence += 1;
        var buffer: [2048]u8 = undefined;
        var writer = std.Io.Writer.fixed(&buffer);
        try std.json.Stringify.value(.{ .schema = "zl4-creator-gate", .version = 1, .sequence = self.sequence, .phase = phase, .monotonic_ns = nowNs(), .run_id = self.run_id, .pid = linux.getpid(), .tid = linux.gettid(), .workers = self.workers, .gate_fd = self.fd, .error_name = error_name }, .{}, &writer);
        try writer.writeByte('\n');
        const bytes = writer.buffered();
        var offset: usize = 0;
        while (offset < bytes.len) {
            const rc = linux.write(self.journal, bytes.ptr + offset, bytes.len - offset);
            if (linux.errno(rc) == .INTR) continue;
            if (linux.errno(rc) != .SUCCESS or rc == 0) return error.GateJournalWrite;
            offset += rc;
        }
        if (linux.errno(linux.fsync(self.journal)) != .SUCCESS) return error.GateJournalSync;
    }
};
