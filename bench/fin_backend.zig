//! Opt-in finite strict echo backend; ordinary bench server is untouched.
const std = @import("std");
const l = std.os.linux;
const transport = @import("fin_linux.zig");
const fin = @import("fin.zig");
pub fn run(address: std.posix.sockaddr.in, options: fin.Options, allocator: std.mem.Allocator, writer: *std.Io.Writer) !void {
    try options.validate();
    const started = try transport.now();
    const deadline = try std.math.add(u64, started, options.deadline_ms * 1_000_000);
    const backends = try allocator.alloc(transport.Backend, options.connections);
    defer allocator.free(backends);
    for (backends) |*b| b.* = .{ .fd = -1 };
    defer for (backends) |b| {
        if (b.fd >= 0) _ = l.close(b.fd);
    };
    var accepted: usize = 0;
    var failure: ?[]const u8 = null;
    pump(address, backends, &accepted, deadline) catch |err| {
        failure = @errorName(err);
    };
    try writer.print("fin-evidence version:1 role:backend connections:{d} deadline-ms:{d} started:{d} stopped:{d} buffer-bytes:16384\n", .{ options.connections, options.deadline_ms, started, try transport.now() });
    var completed: usize = 0;
    for (backends[0..accepted], 0..) |b, id| {
        if (b.shutdown_ns != null) completed += 1;
        try writer.print("fin-backend id:{d} received:{d} sent:{d} eof:{?d} shutdown:{?d}\n", .{ id, b.received, b.sent, b.eof_ns, b.shutdown_ns });
    }
    try writer.print("fin-summary accepted:{d} completed:{d} failure:{s}\n", .{ accepted, completed, failure orelse "none" });
    try writer.flush();
    if (failure != null) return error.FinBackendFailed;
}
fn pump(address: std.posix.sockaddr.in, backends: []transport.Backend, accepted: *usize, deadline: u64) !void {
    const fd = try transport.socket();
    defer _ = l.close(fd);
    var sa = address;
    if (l.errno(l.bind(fd, @ptrCast(&sa), @sizeOf(@TypeOf(sa)))) != .SUCCESS) return error.Bind;
    if (l.errno(l.listen(fd, 128)) != .SUCCESS) return error.Listen;
    while (true) {
        try fin.observedDeadline(try transport.now(), deadline);
        if (accepted.* < backends.len) {
            const rc = l.accept4(fd, null, null, l.SOCK.NONBLOCK | l.SOCK.CLOEXEC);
            switch (l.errno(rc)) {
                .SUCCESS => {
                    backends[accepted.*].fd = @intCast(rc);
                    accepted.* += 1;
                },
                .AGAIN, .INTR => {},
                else => return error.Accept,
            }
        }
        var completed: usize = 0;
        for (backends[0..accepted.*]) |*b| {
            if (b.shutdown_ns == null) try b.pump(deadline);
            if (b.shutdown_ns != null) completed += 1;
        }
        if (completed == backends.len) return fin.observedDeadline(try transport.now(), deadline);
        try transport.wait();
    }
}
