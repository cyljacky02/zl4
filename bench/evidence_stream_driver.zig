//! Linux correctness fixture for the actual Trace producer and Python archive.
//! Pacing waits belong ONLY to this fixture, never to Trace.record/Journal.append.
//! No io_uring operation or validation row is executed; Records exercise the wire.
const std = @import("std");
const linux = std.os.linux;
const worker = @import("worker");
const Trace = @FieldType(worker.Worker, "trace");

pub fn main(init: std.process.Init.Minimal) u8 {
    exercise(init) catch |err| {
        var buf: [256]u8 = undefined;
        const msg = std.fmt.bufPrint(&buf, "stream fixture failed: {s}\n", .{@errorName(err)}) catch return 2;
        _ = linux.write(2, msg.ptr, msg.len);
        return 2;
    };
    return 0;
}

fn exercise(init: std.process.Init.Minimal) !void {
    var args = std.process.Args.Iterator.init(init.args);
    _ = args.skip();
    const directory = args.next() orelse return error.Arguments;
    const count = try std.fmt.parseInt(u32, args.next() orelse return error.Arguments, 10);
    const mode = args.next() orelse return error.Arguments;
    const gap = std.mem.eql(u8, mode, "raw-gap");
    if ((!gap and !std.mem.eql(u8, mode, "normal")) or count == 0 or count > 1024 or args.next() != null)
        return error.Arguments;
    const deadline = try std.math.add(u64, try nowNs(), 20_000_000_000);
    const run_id = [16]u8{ 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 };
    var trace = try Trace.initStreaming(directory, 0, 16, .{
        .run_id = run_id,
        .ring_bytes = 65536,
        .pool_capacity = 4,
        .buffer_capacity = 8,
        .slots = 4,
    });
    defer trace.finish();
    _ = trace.record(.{ .kind = .worker_ready });
    try awaitArchive(&trace, deadline);
    const send_word: u64 = 0xffff000006000000; // copying TCP send, connection 0, generation 0
    for (0..count) |i| {
        _ = trace.record(.{ .kind = .reference_acquired, .connection = 0, .generation = 0, .direction = 0, .user_data = send_word, .refs = 1 });
        _ = trace.record(.{ .kind = .send_selected, .opcode = .send, .connection = 0, .generation = 0, .direction = 0, .user_data = send_word, .refs = 1, .payload_bytes = 64 });
        _ = trace.record(.{ .kind = .completion, .connection = 0, .generation = 0, .direction = 0, .user_data = send_word, .result = 64, .cqe_flags = 0 });
        _ = trace.record(.{ .kind = .send_completed, .connection = 0, .generation = 0, .direction = 0, .user_data = send_word, .refs = 1, .result = 64, .cqe_flags = 0 });
        _ = trace.record(.{ .kind = .reference_released, .connection = 0, .generation = 0, .direction = 0, .user_data = send_word, .refs = 0 });
        if (trace.failed) return error.Publication;
        if ((i + 1) % 16 == 0) try awaitArchive(&trace, deadline);
    }
    try awaitArchive(&trace, deadline);
    _ = trace.record(.{ .kind = .connection_free, .connection = 0, .generation = 0, .refs = 0 });
    const request = trace.record(.{ .kind = .cancel_requested, .target_user_data = send_word }) orelse return error.Publication;
    const submission = trace.cancelSubmitted(.{ .kind = .cancel_submitted, .target_user_data = send_word, .cause_sequence = request }, 13) orelse return error.Publication;
    _ = trace.record(.{ .kind = .completion, .user_data = worker.UD.cancel(submission.token).pack(), .result = -2, .cqe_flags = 0 });
    if (trace.failed) return error.Publication;
    if (gap) {
        // Actual hard stop after raw CQE publication, before correlation/finish.
        _ = linux.kill(linux.getpid(), linux.SIG.KILL);
        linux.exit_group(125);
    }
    _ = trace.cancelCompleted(submission.token, -2, 0);
    _ = trace.record(.{ .kind = .worker_stopped });
    try awaitArchive(&trace, deadline);
    trace.finish(); // summary + seal + socket EOF; consumer must still drain it
    if (trace.failed) return error.Publication;
}

fn nowNs() !u64 {
    var value: linux.timespec = undefined;
    if (linux.errno(linux.clock_gettime(.MONOTONIC, &value)) != .SUCCESS or value.sec < 0 or value.nsec < 0 or value.nsec >= 1_000_000_000)
        return error.Clock;
    return std.math.add(u64, try std.math.mul(u64, @intCast(value.sec), 1_000_000_000), @intCast(value.nsec));
}

fn awaitArchive(trace: *Trace, deadline: u64) !void {
    const source = &trace.stream.?;
    const end = source.ring.published;
    while (source.ring.ack_end < end) {
        if (trace.failed) return error.Publication;
        if (try nowNs() >= deadline) return error.ArchiveDeadline;
        try source.refreshAck();
        const delay = linux.timespec{ .sec = 0, .nsec = 1_000_000 };
        _ = linux.nanosleep(&delay, null);
    }
}
