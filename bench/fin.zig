//! Strict FIN client accounting. No row verdict or A7 admission.
const std = @import("std");
pub const Options = struct {
    connections: usize = 10,
    bytes: usize = 8 << 20,
    pause_ms: u64 = 6000,
    initial_read: usize = 128 << 10,
    deadline_ms: u64 = 60000,

    pub fn validate(o: Options) !void {
        if (o.connections == 0 or o.connections > 65536 or o.initial_read == 0 or o.bytes <= o.initial_read or o.pause_ms == 0 or o.deadline_ms <= o.pause_ms) return error.InvalidOptions;
        _ = try std.math.mul(usize, o.connections, o.bytes);
        _ = try std.math.mul(u64, o.deadline_ms, 1_000_000);
        _ = try std.math.mul(u64, o.pause_ms, 1_000_000);
    }
    pub fn parseBackend(args: []const []const u8) !Options {
        if (args.len > 3) return error.TrailingArgument;
        return parse(args);
    }
    pub fn parse(args: []const []const u8) !Options {
        if (args.len > 4) return error.TrailingArgument;
        var o = Options{};
        if (args.len > 0) o.connections = try decimal(usize, args[0]);
        if (args.len > 1) o.bytes = try decimal(usize, args[1]);
        if (args.len > 2) o.pause_ms = try decimal(u64, args[2]);
        if (args.len > 3 and !std.mem.eql(u8, args[3], "fin")) return error.InvalidMode;
        try o.validate();
        return o;
    }
};
fn decimal(comptime T: type, text: []const u8) !T {
    if (text.len == 0) return error.InvalidNumber;
    for (text) |c| if (c < '0' or c > '9') return error.InvalidNumber;
    return std.fmt.parseInt(T, text, 10);
}
/// Observations, including terminal success, must be strictly before cutoff.
/// Call after recording actual I/O timestamps; never replace them with cutoff.
pub fn observedDeadline(observed: u64, cutoff: u64) error{Deadline}!void {
    if (observed >= cutoff) return error.Deadline;
}
pub fn pattern(connection: usize, offset: usize) u8 {
    return @truncate((offset *% 131) ^ (offset >> 13) ^ (connection *% 251));
}
pub fn fill(bytes: []u8, connection: usize, offset: usize) void {
    for (bytes, 0..) |*b, i| b.* = pattern(connection, offset + i);
}
pub const State = struct {
    sent: usize = 0,
    received: usize = 0,
    observed_bytes: usize = 0,
    verified: usize = 0,
    shutdown_ns: ?u64 = null,
    pause_ns: ?u64 = null,
    /// Bytes verified and consumed when the pause began. Exported so a reader
    /// can see the pause started at the declared initial read instead of
    /// trusting this producer's own read limiting.
    pause_consumed: ?usize = null,
    resume_ns: ?u64 = null,
    eof_ns: ?u64 = null,
    close_ns: ?u64 = null,
    failure: ?[]const u8 = null,
    mismatch_offset: ?usize = null,

    pub fn readLimit(s: *State, o: Options, now: u64, capacity: usize) usize {
        if (s.pause_ns) |start| {
            if (s.resume_ns == null) {
                if (now - start < o.pause_ms * 1_000_000) return 0;
                s.resume_ns = now;
            }
        } else return @min(capacity, o.initial_read - s.received);
        return capacity; // Deliberately includes the EOF probe and excess bytes.
    }
    pub fn receive(s: *State, o: Options, connection: usize, bytes: []const u8, now: u64) !void {
        if (bytes.len == 0) {
            s.eof_ns = now;
            if (s.received != o.bytes) return error.Truncated;
            if (s.shutdown_ns == null or s.sent != o.bytes) return error.PrematureEof;
            return;
        }
        s.observed_bytes = try std.math.add(usize, s.observed_bytes, bytes.len);
        if (bytes.len > o.bytes - s.received) return error.Excess;
        for (bytes, 0..) |b, i| {
            if (b != pattern(connection, s.received + i)) {
                s.mismatch_offset = s.received + i;
                return error.Corruption;
            }
            s.verified += 1;
        }
        s.received += bytes.len;
        if (s.pause_ns == null and s.received == o.initial_read) {
            s.pause_ns = now;
            s.pause_consumed = s.received;
        }
    }
    pub fn expired(s: State, o: Options) error{ MissingEof, Deadline } {
        return if (s.received == o.bytes and s.eof_ns == null) error.MissingEof else error.Deadline;
    }
    pub fn complete(s: State) bool {
        return s.failure == null and s.eof_ns != null and s.shutdown_ns != null and s.resume_ns != null;
    }

    pub fn withinDeadline(s: State, deadline: u64) bool {
        return (s.eof_ns orelse deadline) < deadline and
            (s.shutdown_ns orelse deadline) < deadline and
            (s.close_ns orelse deadline) < deadline;
    }
};
/// Wire format of both FIN exports. Version 2 adds the client's observed pause
/// boundary; version 1 could not show where the stall actually began.
pub const wire_version = "2";
/// The backend's own per-connection accounting, exported through the same
/// producer the strict backend uses. Consumers replay these exact lines; no
/// second, test-only rendering of the format exists.
pub const BackendRecord = struct { received: usize, sent: usize, eof_ns: ?u64, shutdown_ns: ?u64 };
pub fn backendHeader(w: *std.Io.Writer, o: Options, started: u64, stopped: u64) !void {
    try w.print("fin-evidence version:" ++ wire_version ++ " role:backend connections:{d} deadline-ms:{d} started:{d} stopped:{d} buffer-bytes:16384\n", .{ o.connections, o.deadline_ms, started, stopped });
}
pub fn backendRecord(w: *std.Io.Writer, id: usize, b: BackendRecord) !void {
    try w.print("fin-backend id:{d} received:{d} sent:{d} eof:{?d} shutdown:{?d}\n", .{ id, b.received, b.sent, b.eof_ns, b.shutdown_ns });
}
pub fn backendSummary(w: *std.Io.Writer, accepted: usize, completed: usize, failure: ?[]const u8) !void {
    try w.print("fin-summary accepted:{d} completed:{d} failure:{s}\n", .{ accepted, completed, failure orelse "none" });
    try w.flush();
}

pub fn serialize(w: *std.Io.Writer, o: Options, states: []const State, started: u64, stopped: u64, failure: ?[]const u8) !void {
    try w.print("fin-evidence version:" ++ wire_version ++ " role:client connections:{d} bytes:{d} initial-read:{d} pause-ms:{d} deadline-ms:{d} started:{d} stopped:{d} backend-observation:separate\n", .{ o.connections, o.bytes, o.initial_read, o.pause_ms, o.deadline_ms, started, stopped });
    var completed: usize = 0;
    for (states, 0..) |s, id| {
        if (s.complete()) completed += 1;
        try w.print("fin-connection id:{d} sent:{d} received:{d} consumed:{d} verified:{d} shutdown:{?d} pause:{?d} pause-consumed:{?d} resume:{?d} eof:{?d} close:{?d} mismatch:{?d} failure:{s}\n", .{ id, s.sent, s.observed_bytes, s.received, s.verified, s.shutdown_ns, s.pause_ns, s.pause_consumed, s.resume_ns, s.eof_ns, s.close_ns, s.mismatch_offset, s.failure orelse "none" });
    }
    try w.print("fin-summary connections:{d} completed:{d} failure:{s}\n", .{ states.len, completed, failure orelse "none" });
    try w.flush();
}

test "FIN options reject malformed overflow and trailing before transport" {
    const d = try Options.parse(&.{});
    try std.testing.expectEqual(@as(usize, 10), d.connections);
    try std.testing.expectEqual(@as(usize, 8388608), d.bytes);
    try std.testing.expectEqual(@as(u64, 6000), d.pause_ms);
    for ([_][]const u8{ "0", "-1", "+1", "1x", "18446744073709551616" }) |bad| try std.testing.expectError(if (std.mem.eql(u8, bad, "0")) error.InvalidOptions else if (bad.len == 20) error.Overflow else error.InvalidNumber, Options.parse(&.{bad}));
    try std.testing.expectError(error.TrailingArgument, Options.parse(&.{ "10", "8388608", "6000", "fin", "extra" }));
}
test "FIN backend parser rejects client mode and trailing arguments" {
    _ = try Options.parseBackend(&.{ "10", "8388608", "6000" });
    _ = try Options.parse(&.{ "10", "8388608", "6000", "fin" });
    try std.testing.expectError(error.TrailingArgument, Options.parseBackend(&.{ "10", "8388608", "6000", "fin" }));
    try std.testing.expectError(error.TrailingArgument, Options.parseBackend(&.{ "10", "8388608", "6000", "fin", "extra" }));
    try std.testing.expectError(error.InvalidOptions, Options.parseBackend(&.{"0"}));
    try std.testing.expectError(error.InvalidNumber, Options.parseBackend(&.{"1x"}));
}

test "FIN observed deadline retains EOF shutdown and close at strict boundary" {
    const o = Options{};
    for ([_]u64{ 99, 100, 101 }) |observed| {
        var s = State{ .sent = o.bytes, .received = o.bytes, .verified = o.bytes, .shutdown_ns = 1, .resume_ns = 2 };
        try s.receive(o, 0, &.{}, observed);
        try std.testing.expect(s.complete()); // EOF alone cannot waive the cutoff.
        if (observed < 100) try observedDeadline(s.eof_ns.?, 100) else try std.testing.expectError(error.Deadline, observedDeadline(s.eof_ns.?, 100));
        s.close_ns = observed;
        if (observed < 100) try observedDeadline(s.close_ns.?, 100) else try std.testing.expectError(error.Deadline, observedDeadline(s.close_ns.?, 100));
        try std.testing.expectEqual(@as(?u64, observed), s.eof_ns);
        try std.testing.expectEqual(@as(?u64, observed), s.close_ns);
        // Backend EOF may already be timely while shutdown is observed late,
        // including suspension between the syscall and its clock observation.
        const backend_eof: u64 = 1;
        const backend_shutdown = observed;
        try observedDeadline(backend_eof, 100);
        if (observed < 100) try observedDeadline(backend_shutdown, 100) else try std.testing.expectError(error.Deadline, observedDeadline(backend_shutdown, 100));
    }
}

test "FIN fragmented bytes pause exactly and require observed EOF" {
    const o = Options{ .connections = 1, .bytes = 9, .initial_read = 3, .pause_ms = 1 };
    var s = State{ .sent = 9, .shutdown_ns = 1 };
    var bytes: [9]u8 = undefined;
    fill(&bytes, 0, 0);
    try std.testing.expectEqualSlices(u8, &.{ 0, 131, 6 }, bytes[0..3]);
    try s.receive(o, 0, bytes[0..2], 2);
    try std.testing.expectEqual(@as(usize, 1), s.readLimit(o, 2, 8));
    try s.receive(o, 0, bytes[2..3], 3);
    try std.testing.expectEqual(@as(usize, 0), s.readLimit(o, 1000002, 8));
    try std.testing.expectEqual(@as(usize, 8), s.readLimit(o, 1000003, 8));
    try s.receive(o, 0, bytes[3..], 1000004);
    try std.testing.expect(!s.complete());
    try s.receive(o, 0, &.{}, 1000005);
    try std.testing.expect(s.complete());
}
test "FIN contract initial read cannot overshoot 128 KiB and six seconds cannot read" {
    const o = Options{};
    var s = State{};
    var bytes: [32768]u8 = undefined;
    while (s.received < o.initial_read) {
        const n = s.readLimit(o, 100, bytes.len);
        fill(bytes[0..n], 9, s.received);
        try s.receive(o, 9, bytes[0..n], 100);
    }
    try std.testing.expectEqual(@as(usize, 131072), s.received);
    try std.testing.expectEqual(@as(usize, 0), s.readLimit(o, 6000000099, bytes.len));
    try std.testing.expectEqual(bytes.len, s.readLimit(o, 6000000100, bytes.len));
    try std.testing.expect(!s.complete());
}

test "FIN rejects truncation excess and corrupt offset" {
    const o = Options{ .bytes = 4, .initial_read = 1 };
    var s = State{};
    try std.testing.expectError(error.Truncated, s.receive(o, 0, &.{}, 1));
    s = .{};
    try std.testing.expectError(error.Excess, s.receive(o, 0, &.{ 0, 1, 2, 3, 4 }, 1));
    try std.testing.expectError(error.Corruption, s.receive(o, 0, &.{ 0, 0 }, 1));
    try std.testing.expectEqual(@as(?usize, 1), s.mismatch_offset);
}
test "FIN deadline distinguishes withheld EOF from incomplete bytes" {
    const o = Options{};
    var s = State{ .sent = o.bytes, .received = o.bytes, .shutdown_ns = 1 };
    try std.testing.expectEqual(error.MissingEof, s.expired(o));
    s.received -= 1;
    try std.testing.expectEqual(error.Deadline, s.expired(o));
}

test "FIN terminal observations at or after deadline are rejected" {
    var s = State{ .eof_ns = 10, .shutdown_ns = 9, .close_ns = 8 };
    try std.testing.expect(s.withinDeadline(11));
    try std.testing.expect(!s.withinDeadline(10));
    s.eof_ns = 12;
    try std.testing.expect(!s.withinDeadline(12));
}

test "FIN checked output includes footer and fails closed on capacity" {
    var small: [4]u8 = undefined;
    var w = std.Io.Writer.fixed(&small);
    try std.testing.expectError(error.WriteFailed, serialize(&w, .{}, &.{}, 1, 2, "Deadline"));
    var storage: [2048]u8 = undefined;
    w = std.Io.Writer.fixed(&storage);
    try serialize(&w, .{}, &.{State{ .failure = "Deadline" }}, 1, 2, "Deadline");
    try std.testing.expect(std.mem.indexOf(u8, w.buffered(), "fin-summary connections:1 completed:0 failure:Deadline\n") != null);
}
