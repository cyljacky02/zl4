const std = @import("std");
const capture = @import("capture");

const FileProducer = struct {
    lines: std.mem.SplitIterator(u8, .scalar),
    pub fn next(context: *anyopaque) anyerror!?capture.Snapshot {
        const self: *FileProducer = @ptrCast(@alignCast(context));
        const line = self.lines.next() orelse return null;
        if (line.len == 0) return null;
        const parsed = std.json.parseFromSlice(capture.Snapshot, std.heap.page_allocator, line, .{}) catch return error.MalformedSnapshot;
        defer parsed.deinit();
        return parsed.value;
    }
};

fn usage() noreturn {
    std.debug.print("usage: collect --output <path> --pid <pid> --snapshot-file <jsonl>\n", .{});
    std.process.exit(2);
}

pub fn main(init: std.process.Init) !void {
    var args = std.process.Args.Iterator.init(init.minimal.args);
    _ = args.skip();
    var output: ?[]const u8 = null;
    var snapshot_file: ?[]const u8 = null;
    var pid: ?u32 = null;
    while (args.next()) |arg| {
        if (std.mem.eql(u8, arg, "--output")) output = args.next() orelse usage()
        else if (std.mem.eql(u8, arg, "--snapshot-file")) snapshot_file = args.next() orelse usage()
        else if (std.mem.eql(u8, arg, "--pid")) pid = std.fmt.parseInt(u32, args.next() orelse usage(), 10) catch usage()
        else usage();
    }
    const out_path = output orelse usage();
    const snapshot_path = snapshot_file orelse usage();
    const target_pid = pid orelse usage();
    const snapshot_bytes = try std.Io.Dir.cwd().readFileAlloc(init.io, snapshot_path, std.heap.page_allocator, .limited(1 << 20));
    var producer = FileProducer{ .lines = std.mem.splitScalar(u8, snapshot_bytes, '\n') };
    var publisher = try capture.Publisher.create(out_path);
    defer publisher.close();
    const last = try publisher.capture(target_pid, .{ .context = &producer, .nextFn = FileProducer.next });
    try publisher.lifecycle(.hard_stop, target_pid, last);
    try publisher.lifecycle(.target_exit, target_pid, null);
    try publisher.lifecycle(.capture_complete, target_pid, null);
}
