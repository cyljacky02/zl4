//! Portable deterministic interoperability fixture, not a production live producer,
//! lifecycle reconciliation, or validation evidence. Optional --interactive uses
//! the actual ring and blocks for structural ACKs; durability belongs to the peer.
//! stdout contains only record frames. Arguments: [copy-send pairs [--interactive]].
const std = @import("std");
const transport = @import("transport");
const codec = @import("codec");

pub fn main(init: std.process.Init) !void {
    var args = try std.process.Args.Iterator.initAllocator(init.minimal.args, init.gpa);
    defer args.deinit();
    _ = args.skip();
    const count_arg = args.next();
    const mode_arg = args.next();
    const options = try parseOptions(count_arg, mode_arg, args.next());
    const count = options.count;
    var buffer: [4096]u8 = undefined;
    var stdout = std.Io.File.stdout().writer(init.io, &buffer);
    var stdin_buffer: [16]u8 = undefined;
    var stdin = std.Io.File.stdin().reader(init.io, &stdin_buffer);
    var storage: [512]u8 = undefined;
    var emitter = Emitter{
        .writer = &stdout.interface,
        .acks = if (options.interactive) &stdin.interface else null,
        .ring = transport.Ring.init(&storage),
    };
    var sequence: u64 = 1;
    try emitter.emit(.{ .worker = 0, .sequence = sequence, .monotonic_ns = sequence, .event = .{ .kind = .worker_ready } });
    var i: u64 = 0;
    while (i < count) : (i += 1) {
        sequence = try std.math.add(u64, sequence, 1);
        try emitter.emit(.{ .worker = 0, .sequence = sequence, .monotonic_ns = sequence, .event = .{
            .kind = .reference_acquired,
            .user_data = 0xffff000006000001,
            .connection = 1,
            .generation = 0,
            .direction = 0,
            .refs = 1,
        } });
        sequence = try std.math.add(u64, sequence, 1);
        try emitter.emit(.{
            .worker = 0,
            .sequence = sequence,
            .monotonic_ns = sequence,
            .event = .{
                .kind = .send_selected,
                .opcode = .send,
                .user_data = 0xffff000006000001, // Worker.UD: aux=FFFF, initial gen=0, tcp_send=6, idx=1
                .payload_bytes = 64,
                .connection = 1,
                .generation = 0,
                .direction = 0,
                .refs = 1,
            },
        });
        sequence = try std.math.add(u64, sequence, 1);
        try emitter.emit(.{ .worker = 0, .sequence = sequence, .monotonic_ns = sequence, .event = .{
            .kind = .send_completed,
            .opcode = .send,
            .user_data = 0xffff000006000001,
            .result = 64,
            .cqe_flags = 0,
            .connection = 1,
            .generation = 0,
            .direction = 0,
            .refs = 1,
        } });
        sequence = try std.math.add(u64, sequence, 1);
        try emitter.emit(.{ .worker = 0, .sequence = sequence, .monotonic_ns = sequence, .event = .{
            .kind = .reference_released,
            .user_data = 0xffff000006000001,
            .connection = 1,
            .generation = 0,
            .direction = 0,
            .refs = 0,
        } });
    }
    sequence = try std.math.add(u64, sequence, 1);
    try emitter.emit(.{ .worker = 0, .sequence = sequence, .monotonic_ns = sequence, .event = .{ .kind = .worker_stopped } });
    try stdout.interface.flush();
}

const Options = struct { count: u64, interactive: bool };
fn parseOptions(count_arg: ?[]const u8, mode_arg: ?[]const u8, extra: ?[]const u8) !Options {
    const count = try std.fmt.parseInt(u64, count_arg orelse "100", 10);
    if (extra != null or count > (std.math.maxInt(u64) - 2) / 4) return error.InvalidArguments;
    if (mode_arg) |mode| if (!std.mem.eql(u8, mode, "--interactive")) return error.InvalidArguments;
    return .{ .count = count, .interactive = mode_arg != null };
}

const Emitter = struct {
    writer: *std.Io.Writer,
    acks: ?*std.Io.Reader,
    ring: transport.Ring,
    start: u64 = 0,

    fn emit(self: *Emitter, record: codec.Record) !void {
        var payload: [codec.max_size]u8 = undefined;
        var bytes: [transport.header_size + 120]u8 = undefined;
        const encoded = try codec.encode(record, &payload);
        if (self.acks) |acks| {
            const descriptor = try self.ring.append(.record, encoded);
            try self.writer.writeAll(try self.ring.copyFrame(descriptor.logical_start, &bytes));
            try self.writer.flush();
            // Blocking is confined to this test driver, never Ring.append.
            var ack: [16]u8 = undefined;
            try acks.readSliceAll(&ack);
            try self.ring.acknowledge(std.mem.readInt(u64, ack[0..8], .little), std.mem.readInt(u64, ack[8..16], .little));
        } else {
            const wire = try transport.encodeFrame(.record, record.sequence, self.start, encoded, &bytes);
            try self.writer.writeAll(wire);
            self.start = try std.math.add(u64, self.start, wire.len);
        }
    }
};
