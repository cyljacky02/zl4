//! A2 correctness child, not a pressure row, probe, supervisor, or A7 verifier.
//! stdout: zl4-kernel-selftest v1 JSONL; retain stderr and exit status too.
//! --selftest --wait-start emits ready BEFORE socket/ring creation and consumes
//! exactly "start\n" on stdin (60 s deadline). --selftest alone starts directly.
//! Each fixed recipe is attempted once. Short/error sends are failures, never
//! retried with a changed length. Their F_MORE notifications are still drained.
//! Storage is process-lifetime, including on fatal paths; failure exits without
//! pretending ring close synchronously releases references. Success is ONLY
//! loopback send/CQE correctness: live_probe_verified is always false.
const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;
const more: u32 = linux.IORING_CQE_F_MORE;
const notif: u32 = linux.IORING_CQE_F_NOTIF;
const budget_ns = 15 * std.time.ns_per_s;

const Recipe = struct { msg: bool, lengths: [3]usize, count: usize };
// x86_64 Linux's base page is 4096. These are submitted-byte recipes, NOT
// page-charge predictions. Unequal iovecs are independently backed/aligned.
const recipes = [_]Recipe{
    .{ .msg = false, .lengths = .{ 4095, 0, 0 }, .count = 1 },
    .{ .msg = false, .lengths = .{ 4096, 0, 0 }, .count = 1 },
    .{ .msg = false, .lengths = .{ 4097, 0, 0 }, .count = 1 },
    .{ .msg = true, .lengths = .{ 17, 4078, 0 }, .count = 2 },
    .{ .msg = true, .lengths = .{ 1, 4095, 0 }, .count = 2 },
    .{ .msg = true, .lengths = .{ 13, 4083, 1 }, .count = 3 },
    .{ .msg = true, .lengths = .{ 4097, 31, 8191 }, .count = 3 },
};
const Storage = struct {
    data: [3][12288]u8 align(4096) = undefined,
    iov: [3]std.posix.iovec_const = undefined,
    msg: linux.msghdr_const = undefined,
};
var storage: [recipes.len]Storage = undefined;
var attempt_nonce: ?[]const u8 = null;

const Options = struct {
    wait_start: bool = false,
    nonce: ?[]const u8 = null,

    fn parse(argv: []const []const u8) !Options {
        var result = Options{};
        var i: usize = 0;
        while (i < argv.len) : (i += 1) {
            if (std.mem.eql(u8, argv[i], "--wait-start") and !result.wait_start) {
                result.wait_start = true;
            } else if (std.mem.eql(u8, argv[i], "--attempt-nonce") and result.nonce == null) {
                i += 1;
                if (i == argv.len or argv[i].len != 32) return error.Usage;
                for (argv[i]) |c| if (!((c >= '0' and c <= '9') or (c >= 'a' and c <= 'f'))) return error.Usage;
                result.nonce = argv[i];
            } else return error.Usage;
        }
        if (result.wait_start != (result.nonce != null)) return error.Usage;
        return result;
    }
};

const Accounting = struct {
    id: u64,
    expected: usize,
    result: ?i32 = null,
    owed: bool = false,
    notified: bool = false,
    fn accept(self: *Accounting, cqe: linux.io_uring_cqe) !void {
        if (cqe.user_data != self.id) return error.ForeignUserData;
        if (cqe.flags & ~(more | notif) != 0) return error.UnexpectedFlags;
        if (cqe.flags & notif != 0) {
            if (self.result == null or !self.owed or self.notified or cqe.flags & more != 0)
                return error.UnexpectedNotification;
            // No REPORT_USAGE requested; do not interpret notification res as bytes.
            if (cqe.res != 0) return error.NotificationResult;
            self.notified = true;
        } else {
            if (self.result != null) return error.DuplicateByteCompletion;
            self.result = cqe.res;
            self.owed = cqe.flags & more != 0;
            if (cqe.res > 0 and @as(usize, @intCast(cqe.res)) > self.expected)
                return error.ExcessByteCompletion;
        }
    }
    fn drained(self: Accounting) bool {
        return self.result != null and (!self.owed or self.notified);
    }
    fn sent(self: Accounting) usize {
        return if (self.result != null and self.result.? > 0) @intCast(self.result.?) else 0;
    }
};

fn timestamp() !u64 {
    var ts: linux.timespec = undefined;
    if (linux.errno(linux.clock_gettime(.MONOTONIC, &ts)) != .SUCCESS) return error.ClockUnavailable;
    if (ts.sec < 0 or ts.nsec < 0 or ts.nsec >= std.time.ns_per_s) return error.InvalidClock;
    return try std.math.add(u64, try std.math.mul(u64, @intCast(ts.sec), std.time.ns_per_s), @intCast(ts.nsec));
}
fn writeAll(bytes: []const u8) !void {
    const deadline = try timestamp() + std.time.ns_per_s;
    var offset: usize = 0;
    while (offset < bytes.len) {
        if (try timestamp() >= deadline) return error.OutputDeadline;
        const rc = linux.write(1, bytes[offset..].ptr, bytes.len - offset);
        switch (linux.errno(rc)) {
            .SUCCESS => {
                if (rc == 0) return error.OutputClosed;
                offset += rc;
            },
            .INTR, .AGAIN => continue,
            else => return error.OutputFailed,
        }
    }
}
fn recordBytes(kind: []const u8, detail: anytype, nonce: ?[]const u8, pid: i32, tid: i32, ns: ?u64) ![]u8 {
    return std.json.Stringify.valueAlloc(std.heap.page_allocator, .{
        .schema = "zl4-kernel-selftest",
        .version = 1,
        .kind = kind,
        .monotonic_ns = ns,
        .attempt_nonce = nonce,
        .pid = pid,
        .tid = tid,
        .live_probe_verified = false,
        .detail = detail,
    }, .{});
}
fn emit(kind: []const u8, detail: anytype) !void {
    const bytes = try recordBytes(kind, detail, attempt_nonce, linux.getpid(), linux.gettid(), timestamp() catch null);
    defer std.heap.page_allocator.free(bytes);
    try writeAll(bytes);
    try writeAll("\n");
}
fn observed(name: []const u8, rc: usize) !usize {
    try emit("syscall", .{ .name = name, .result = @as(isize, @bitCast(rc)), .errno = @intFromEnum(linux.errno(rc)) });
    if (linux.errno(rc) != .SUCCESS) return error.SyscallFailed;
    return rc;
}
fn nonblock(fd: i32) !void {
    const flags = linux.fcntl(fd, linux.F.GETFL, 0);
    if (linux.errno(flags) != .SUCCESS) return error.FcntlFailed;
    const bits: u32 = @bitCast(linux.O{ .NONBLOCK = true });
    if (linux.errno(linux.fcntl(fd, linux.F.SETFL, flags | bits)) != .SUCCESS) return error.FcntlFailed;
}
fn waitFd(fd: i32, events: i16, deadline: u64) !void {
    while (try timestamp() < deadline) {
        var p = [_]linux.pollfd{.{ .fd = fd, .events = events, .revents = 0 }};
        const rc = linux.poll(&p, 1, 1);
        switch (linux.errno(rc)) {
            .SUCCESS => if (rc > 0) return,
            .INTR => {},
            else => {
                _ = try observed("poll", rc);
            },
        }
    }
    return error.Deadline;
}
fn handshake() !void {
    try nonblock(0);
    try emit("ready", .{ .pid = linux.getpid(), .tid = linux.gettid(), .protocol = "stdin:start\\n", .ring_created = false, .deadline_ms = 60000 });
    const deadline = try timestamp() + 60 * std.time.ns_per_s;
    const expected = "start\n";
    var offset: usize = 0;
    while (offset < expected.len) {
        try waitFd(0, linux.POLL.IN, deadline);
        var b: [1]u8 = undefined;
        const rc = linux.read(0, &b, 1);
        switch (linux.errno(rc)) {
            .SUCCESS => {
                if (rc == 0 or b[0] != expected[offset]) return error.InvalidStart;
                offset += 1;
            },
            .INTR, .AGAIN => continue,
            else => {
                _ = try observed("read_start", rc);
            },
        }
    }
    try emit("start", .{ .pid = linux.getpid(), .tid = linux.gettid() });
}
fn pair(deadline: u64) ![2]i32 {
    const flags = linux.SOCK.STREAM | linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC;
    const listener: i32 = @intCast(try observed("socket_listener", linux.socket(linux.AF.INET, flags, linux.IPPROTO.TCP)));
    defer _ = linux.close(listener);
    var address = linux.sockaddr.in{ .port = 0, .addr = std.mem.nativeToBig(u32, 0x7f000001) };
    _ = try observed("bind", linux.bind(listener, @ptrCast(&address), @sizeOf(@TypeOf(address))));
    _ = try observed("listen", linux.listen(listener, 1));
    var len: linux.socklen_t = @sizeOf(@TypeOf(address));
    _ = try observed("getsockname", linux.getsockname(listener, @ptrCast(&address), &len));
    const sender: i32 = @intCast(try observed("socket_sender", linux.socket(linux.AF.INET, flags, linux.IPPROTO.TCP)));
    const rc = linux.connect(sender, &address, len);
    try emit("syscall", .{ .name = "connect", .result = @as(isize, @bitCast(rc)), .errno = @intFromEnum(linux.errno(rc)) });
    if (linux.errno(rc) != .SUCCESS and linux.errno(rc) != .INPROGRESS) return error.ConnectFailed;
    try waitFd(sender, linux.POLL.OUT, deadline);
    var socket_error: i32 = 0;
    len = @sizeOf(i32);
    _ = try observed("getsockopt_SO_ERROR", linux.getsockopt(sender, linux.SOL.SOCKET, linux.SO.ERROR, @ptrCast(&socket_error), &len));
    try emit("socket_error", .{ .errno = socket_error });
    if (socket_error != 0) return error.ConnectFailed;
    try waitFd(listener, linux.POLL.IN, deadline);
    const receiver: i32 = @intCast(try observed("accept4", linux.accept4(listener, null, null, linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC)));
    return .{ sender, receiver };
}
fn pattern(id: usize, offset: usize) u8 {
    return @truncate((offset *% 131) ^ (offset >> 8) ^ (id *% 73));
}
fn prepare(index: usize) usize {
    const recipe = recipes[index];
    const s = &storage[index];
    var total: usize = 0;
    for (recipe.lengths[0..recipe.count], 0..) |length, i| {
        for (s.data[i][0..length], 0..) |*byte, j| byte.* = pattern(index, total + j);
        s.iov[i] = .{ .base = &s.data[i], .len = length };
        total += length;
    }
    s.msg = std.mem.zeroes(linux.msghdr_const);
    s.msg.iov = &s.iov;
    s.msg.iovlen = recipe.count;
    return total;
}
fn run() !void {
    const deadline = try timestamp() + budget_ns;
    try emit("begin", .{ .pid = linux.getpid(), .tid = linux.gettid(), .cases = recipes.len, .deadline_ns = deadline, .scope = "loopback-send-cqe-correctness-only", .base_page_bytes = 4096 });
    var ring = linux.IoUring.init(8, 0) catch |err| {
        try emit("capability_failure", .{ .operation = "IoUring.init", .error_name = @errorName(err) });
        return err;
    };
    // No defer: errors leave storage/ring live until process exit, not reclaimed
    // while outstanding kernel references may still exist.
    try emit("ring_created", .{ .fd = ring.fd, .features = ring.features, .flags = ring.flags, .status = "success" });
    var failed: bool = false;
    var verified_total: usize = 0;
    for (recipes, 0..) |recipe, index| {
        const sockets = try pair(deadline);
        const total = prepare(index);
        const s = &storage[index];
        var account = Accounting{ .id = index + 1, .expected = total };
        const sqe = try ring.get_sqe();
        if (recipe.msg) sqe.prep_sendmsg_zc(sockets[0], &s.msg, linux.MSG.NOSIGNAL) else sqe.prep_send_zc(sockets[0], s.data[0][0..total], linux.MSG.NOSIGNAL, 0);
        sqe.user_data = account.id;
        try emit("sqe", .{ .user_data = sqe.user_data, .opcode = @tagName(sqe.opcode), .opcode_number = @intFromEnum(sqe.opcode), .fd = sqe.fd, .addr = sqe.addr, .len = sqe.len, .submitted_bytes = total, .iov_lengths = recipe.lengths[0..recipe.count], .iov_addresses = .{ @intFromPtr(&s.data[0]), @intFromPtr(&s.data[1]), @intFromPtr(&s.data[2]) }, .flags = sqe.flags, .send_flags = sqe.rw_flags, .ioprio = sqe.ioprio });
        const submitted = ring.submit() catch |err| {
            try emit("capability_failure", .{ .operation = "IoUring.submit", .error_name = @errorName(err) });
            return err;
        };
        try emit("submit", .{ .user_data = account.id, .submitted = submitted, .status = "success" });
        if (submitted != 1) return error.SubmissionCount;
        var received: usize = 0;
        while (true) {
            if (try timestamp() >= deadline) {
                try emit("deadline", .{ .user_data = account.id, .byte_result = account.result, .notification_owed = account.owed, .notification_observed = account.notified, .verified_bytes = received, .storage_retained_until_process_exit = true });
                return error.Deadline;
            }
            var cqes: [8]linux.io_uring_cqe = undefined;
            const count = try ring.copy_cqes(&cqes, 0);
            for (cqes[0..count]) |cqe| {
                try emit("cqe", .{ .user_data = cqe.user_data, .res = cqe.res, .flags = cqe.flags, .is_notification = cqe.flags & notif != 0, .has_more = cqe.flags & more != 0 });
                try account.accept(cqe);
            }
            if (@atomicLoad(u32, ring.cq.overflow, .acquire) != 0 or @atomicLoad(u32, ring.sq.dropped, .acquire) != 0) return error.RingLoss;
            var buffer: [16384]u8 = undefined;
            const rc = linux.recvfrom(sockets[1], &buffer, buffer.len, linux.MSG.DONTWAIT, null, null);
            switch (linux.errno(rc)) {
                .SUCCESS => {
                    try emit("recv", .{ .user_data = account.id, .result = rc, .errno = 0, .offset = received });
                    if (rc == 0) return error.UnexpectedEof;
                    for (buffer[0..rc], 0..) |byte, j| {
                        if (received + j >= total or byte != pattern(index, received + j)) {
                            try emit("mismatch", .{ .user_data = account.id, .offset = received + j, .actual = byte, .expected = pattern(index, received + j) });
                            return error.ByteMismatch;
                        }
                    }
                    received += rc;
                    try emit("verified", .{ .user_data = account.id, .verified_bytes = received });
                },
                .INTR, .AGAIN => {},
                else => {
                    _ = try observed("recvfrom", rc);
                },
            }
            if (account.drained() and received >= account.sent()) break;
        }
        if (received != account.sent()) return error.ExcessReceived;
        const full = account.sent() == total;
        if (account.result.? == -@as(i32, @intFromEnum(linux.E.INVAL)) or
            account.result.? == -@as(i32, @intFromEnum(linux.E.OPNOTSUPP)) or
            account.result.? == -@as(i32, @intFromEnum(linux.E.NOSYS)))
        {
            try emit("capability_failure", .{ .operation = if (recipe.msg) "SENDMSG_ZC" else "SEND_ZC", .user_data = account.id, .result = account.result, .reason = "opcode_recipe_unavailable_or_rejected" });
        }
        failed = failed or !full;
        try emit("case_result", .{ .user_data = account.id, .correctness_passed = full, .byte_result = account.result, .verified_bytes = received, .notification_owed = account.owed, .notification_observed = account.notified, .outcome = if (full) "full" else if (account.result.? < 0) "send_error" else "partial_or_zero", .resubmissions = 0 });
        verified_total += received;
        _ = try observed("close_sender", linux.close(sockets[0]));
        _ = try observed("close_receiver", linux.close(sockets[1]));
    }
    ring.deinit();
    try emit("summary", .{ .correctness_passed = !failed, .cases = recipes.len, .verified_bytes = verified_total, .all_obligations_drained = true, .scope = "loopback-send-cqe-correctness-only" });
    if (failed) return error.FixedRecipeFailed;
}

pub fn main(init: std.process.Init.Minimal) void {
    if (builtin.os.tag != .linux) {
        std.debug.print("{{\"schema\":\"zl4-kernel-selftest\",\"version\":1,\"kind\":\"capability_failure\",\"reason\":\"LinuxRequired\",\"live_probe_verified\":false}}\n", .{});
        std.process.exit(1);
    }
    cli(init) catch |err| {
        // A complete failed recipe already has its authoritative child summary.
        // Do not append a second footer and turn a measured gate into corruption.
        if (err == error.FixedRecipeFailed) std.process.exit(1);
        emit("failure", .{ .error_name = @errorName(err), .correctness_passed = false, .kernel_release_at_exit = "unobserved" }) catch {};
        std.process.exit(1);
    };
}
fn cli(init: std.process.Init.Minimal) !void {
    try nonblock(1);
    var args = init.args.iterate();
    _ = args.next();
    const command = args.next() orelse return error.Usage;
    if (std.mem.eql(u8, command, "--help")) {
        if (args.next() != null) return error.Usage;
        try writeAll("Usage: selftest --help | --selftest [--wait-start --attempt-nonce <32 lowercase hex>]\n--wait-start: ready JSONL before ring creation; send exact start\\n on stdin within 60s.\nFixed 15s execution budget, no retries of partial/error sends. Exit 0 proves send/CQE correctness only; live_probe_verified=false.\n");
        return;
    }
    if (!std.mem.eql(u8, command, "--selftest")) return error.Usage;
    var argv: [3][]const u8 = undefined;
    var count: usize = 0;
    while (args.next()) |option| {
        if (count == argv.len) return error.Usage;
        argv[count] = option;
        count += 1;
    }
    const options = try Options.parse(argv[0..count]);
    attempt_nonce = options.nonce;
    if (options.wait_start) try handshake();
    try run();
}

test "protocol options accept parent invocation and reject missing duplicate foreign nonce" {
    const nonce = "0123456789abcdef0123456789abcdef";
    const options = try Options.parse(&.{ "--wait-start", "--attempt-nonce", nonce });
    try std.testing.expect(options.wait_start);
    try std.testing.expectEqualStrings(nonce, options.nonce.?);
    try std.testing.expectError(error.Usage, Options.parse(&.{"--wait-start"}));
    try std.testing.expectError(error.Usage, Options.parse(&.{ "--attempt-nonce", nonce }));
    try std.testing.expectError(error.Usage, Options.parse(&.{ "--wait-start", "--attempt-nonce", "bad" }));
    try std.testing.expectError(error.Usage, Options.parse(&.{ "--wait-start", "--wait-start" }));
    try std.testing.expect((try Options.parse(&.{})).nonce == null);
}

test "protocol envelope confirms nonce pid tid on operation without claiming parent observations" {
    const bytes = try recordBytes("sqe", .{ .user_data = 1 }, "0123456789abcdef0123456789abcdef", 42, 42, 5);
    defer std.heap.page_allocator.free(bytes);
    const parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, bytes, .{});
    defer parsed.deinit();
    const row = parsed.value.object;
    try std.testing.expectEqualStrings("0123456789abcdef0123456789abcdef", row.get("attempt_nonce").?.string);
    try std.testing.expectEqual(@as(i64, 42), row.get("pid").?.integer);
    try std.testing.expectEqual(@as(i64, 42), row.get("tid").?.integer);
    try std.testing.expectEqual(@as(i64, 5), row.get("monotonic_ns").?.integer);
    try std.testing.expect(!row.get("live_probe_verified").?.bool);
    try std.testing.expect(row.get("exe") == null);
}

test "accounting full, partial and error completions keep every F_MORE obligation" {
    for ([_]i32{ 100, 37, -12 }) |result| {
        var a = Accounting{ .id = 9, .expected = 100 };
        try a.accept(.{ .user_data = 9, .res = result, .flags = more });
        try std.testing.expect(!a.drained());
        try a.accept(.{ .user_data = 9, .res = 0, .flags = notif });
        try std.testing.expect(a.drained());
        try std.testing.expectEqual(if (result > 0) @as(usize, @intCast(result)) else 0, a.sent());
    }
}
test "accounting rejects foreign duplicate unsolicited and malformed completions" {
    var a = Accounting{ .id = 1, .expected = 100 };
    try std.testing.expectError(error.ForeignUserData, a.accept(.{ .user_data = 2, .res = 100, .flags = 0 }));
    try std.testing.expectError(error.UnexpectedNotification, a.accept(.{ .user_data = 1, .res = 0, .flags = notif }));
    try a.accept(.{ .user_data = 1, .res = -22, .flags = 0 });
    try std.testing.expect(a.drained());
    try std.testing.expectError(error.DuplicateByteCompletion, a.accept(.{ .user_data = 1, .res = 100, .flags = 0 }));
    try std.testing.expectError(error.UnexpectedNotification, a.accept(.{ .user_data = 1, .res = 0, .flags = notif }));
    var b = Accounting{ .id = 3, .expected = 1 };
    try b.accept(.{ .user_data = 3, .res = 1, .flags = more });
    try std.testing.expectError(error.NotificationResult, b.accept(.{ .user_data = 3, .res = -1, .flags = notif }));
    try b.accept(.{ .user_data = 3, .res = 0, .flags = notif });
    try std.testing.expectError(error.UnexpectedNotification, b.accept(.{ .user_data = 3, .res = 0, .flags = notif }));
    var c = Accounting{ .id = 4, .expected = 1 };
    try std.testing.expectError(error.UnexpectedFlags, c.accept(.{ .user_data = 4, .res = 1, .flags = 1 }));
    try std.testing.expectError(error.ExcessByteCompletion, c.accept(.{ .user_data = 4, .res = 2, .flags = 0 }));
}
test "accounting recipes preserve unequal iovec lengths and byte identity across boundaries" {
    const totals = [_]usize{ 4095, 4096, 4097, 4095, 4096, 4097, 12319 };
    for (recipes, 0..) |recipe, index| {
        try std.testing.expectEqual(totals[index], prepare(index));
        var offset: usize = 0;
        for (recipe.lengths[0..recipe.count], 0..) |length, i| {
            try std.testing.expectEqual(length, storage[index].iov[i].len);
            for (storage[index].data[i][0..length], 0..) |byte, j|
                try std.testing.expectEqual(pattern(index, offset + j), byte);
            offset += length;
        }
    }
}
test "Linux explicit SQE and receiver correctness (capability absence fails, never skips)" {
    if (builtin.os.tag != .linux) return error.LinuxRequired;
    try nonblock(1);
    try run();
}
