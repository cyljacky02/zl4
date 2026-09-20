//! Bounded nonblocking transport used by the FIN command and correctness peers.
const std = @import("std");
const l = std.os.linux;
const fin = @import("fin.zig");
pub fn now() !u64 {
    var ts: l.timespec = undefined;
    if (l.errno(l.clock_gettime(.MONOTONIC, &ts)) != .SUCCESS or ts.sec < 0 or ts.nsec < 0 or ts.nsec >= 1_000_000_000) return error.Clock;
    return std.math.add(u64, try std.math.mul(u64, @intCast(ts.sec), 1_000_000_000), @intCast(ts.nsec));
}
/// One client invocation's own flow run identifier, from the kernel entropy
/// source. A run that cannot obtain one does not fall back to a predictable
/// identity: it fails, because a shared flow identity that two runs could
/// repeat would not distinguish their exports.
pub fn mintRunId() !fin.RunId {
    var id: fin.RunId = undefined;
    var filled: usize = 0;
    while (filled < id.len) {
        const rc = l.getrandom(id[filled..].ptr, id.len - filled, 0);
        switch (l.errno(rc)) {
            .SUCCESS => {
                if (rc == 0) return error.Entropy;
                filled += rc;
            },
            .INTR => {},
            else => return error.Entropy,
        }
    }
    return id;
}
pub fn socket() !i32 {
    const rc = l.socket(l.AF.INET, l.SOCK.STREAM | l.SOCK.NONBLOCK | l.SOCK.CLOEXEC, 0);
    if (l.errno(rc) != .SUCCESS) return error.Socket;
    return @intCast(rc);
}
pub fn halfClose(fd: i32) !void {
    // EINTR is not retried: do not claim a second call is exactly-once shutdown.
    if (l.errno(l.shutdown(fd, l.SHUT.WR)) != .SUCCESS) return error.Shutdown;
}
fn send(fd: i32, bytes: []const u8) !usize {
    const rc = l.sendto(fd, bytes.ptr, bytes.len, l.MSG.NOSIGNAL, null, 0);
    return switch (l.errno(rc)) {
        .SUCCESS => if (rc == 0) error.ZeroWrite else rc,
        .AGAIN, .INTR => 0,
        else => error.Send,
    };
}
pub const Client = struct {
    fd: i32 = -1,
    connecting: bool = false,
    pub fn pump(c: *Client, s: *fin.State, o: fin.Options, flow: fin.Flow, deadline: u64) !void {
        const t = try now();
        if (t >= deadline) return s.expired(o);
        if (c.connecting) {
            var p = [_]l.pollfd{.{ .fd = c.fd, .events = l.POLL.OUT, .revents = 0 }};
            const rc = l.poll(&p, 1, 0);
            if (l.errno(rc) == .INTR) return;
            if (l.errno(rc) != .SUCCESS) return error.Poll;
            if (rc == 0) return;
            var e: i32 = 0;
            var len: l.socklen_t = @sizeOf(i32);
            if (l.errno(l.getsockopt(c.fd, l.SOL.SOCKET, l.SO.ERROR, @ptrCast(&e), &len)) != .SUCCESS or e != 0) return error.Connect;
            c.connecting = false;
        }
        var bytes: [16384]u8 = undefined;
        if (s.sent < o.bytes) {
            const n = @min(bytes.len, o.bytes - s.sent);
            fin.fill(bytes[0..n], flow, s.sent);
            s.sent += try send(c.fd, bytes[0..n]);
            try fin.observedDeadline(try now(), deadline);
        }
        if (s.sent == o.bytes and s.shutdown_ns == null) {
            try halfClose(c.fd);
            s.shutdown_ns = try now();
            try fin.observedDeadline(s.shutdown_ns.?, deadline);
        }
        const read_time = try now();
        fin.observedDeadline(read_time, deadline) catch return s.expired(o);
        const limit = s.readLimit(o, read_time, bytes.len);
        if (limit == 0 or s.eof_ns != null) return;
        const rc = l.read(c.fd, &bytes, limit);
        switch (l.errno(rc)) {
            .SUCCESS => {
                const observed = try now();
                try s.receive(o, flow, bytes[0..rc], observed);
                try fin.observedDeadline(observed, deadline);
            },
            .AGAIN, .INTR => {},
            else => return error.Read,
        }
    }
};
pub const Backend = struct {
    fd: i32,
    bytes: [16384]u8 = undefined,
    start: usize = 0,
    end: usize = 0,
    received: usize = 0,
    sent: usize = 0,
    eof_ns: ?u64 = null,
    shutdown_ns: ?u64 = null,
    /// The request prefix as actually delivered on this connection, retained
    /// across reads because a stream may fragment anywhere. Nothing else is
    /// interpreted from the payload: the backend echoes, it does not verify.
    prefix: [fin.flow_prefix_bytes]u8 = undefined,
    prefix_len: usize = 0,

    /// The flow identity this connection actually carried, or null when it
    /// never delivered a whole prefix.
    pub fn flow(b: Backend) ?fin.Flow {
        return if (b.prefix_len == b.prefix.len) fin.Flow.parse(&b.prefix) else null;
    }
    fn observePrefix(b: *Backend, bytes: []const u8) void {
        const n = @min(bytes.len, b.prefix.len - b.prefix_len);
        @memcpy(b.prefix[b.prefix_len..][0..n], bytes[0..n]);
        b.prefix_len += n;
    }
    pub fn pump(b: *Backend, deadline: u64) !void {
        try fin.observedDeadline(try now(), deadline);
        if (b.start < b.end) {
            const n = try send(b.fd, b.bytes[b.start..b.end]);
            b.start += n;
            b.sent += n;
            try fin.observedDeadline(try now(), deadline);
            if (b.start != b.end) return; // bounded storage backpressure
            b.start = 0;
            b.end = 0;
        }
        if (b.eof_ns == null) {
            const rc = l.read(b.fd, &b.bytes, b.bytes.len);
            switch (l.errno(rc)) {
                .SUCCESS => {
                    const observed = try now();
                    if (rc == 0) b.eof_ns = observed else {
                        b.end = rc;
                        b.received += rc;
                        b.observePrefix(b.bytes[0..rc]);
                    }
                    try fin.observedDeadline(observed, deadline);
                },
                .AGAIN, .INTR => {},
                else => return error.BackendRead,
            }
        }
        if (b.eof_ns != null and b.end == 0 and b.shutdown_ns == null) {
            try halfClose(b.fd);
            b.shutdown_ns = try now();
            try fin.observedDeadline(b.shutdown_ns.?, deadline);
        }
    }
};
/// Polling, not epoll: no unchecked registration/rearm operations exist here.
/// Sleeping poll has no descriptors so HUP during the pause cannot spin it.
pub fn wait() !void {
    var p: [0]l.pollfd = .{};
    const rc = l.poll(&p, 0, 1);
    if (l.errno(rc) != .SUCCESS and l.errno(rc) != .INTR) return error.Poll;
}
pub fn run(address: std.posix.sockaddr.in, o: fin.Options, allocator: std.mem.Allocator, w: *std.Io.Writer) !void {
    try o.validate();
    if (address.port == 0) return error.InvalidPort;
    const run_id = try mintRunId();
    const started = try now(); // Deadline includes allocation and every connect.
    const deadline = try std.math.add(u64, started, o.deadline_ms * 1_000_000);
    const states = try allocator.alloc(fin.State, o.connections);
    defer allocator.free(states);
    @memset(states, .{});
    const clients = try allocator.alloc(Client, o.connections);
    defer allocator.free(clients);
    @memset(clients, .{});
    defer for (clients) |c| {
        if (c.fd >= 0) _ = l.close(c.fd);
    };
    var failure: ?[]const u8 = null;
    setupAndPump(address, o, run_id, clients, states, deadline) catch |err| {
        failure = @errorName(err);
        for (states) |*s| if (!s.complete() and s.failure == null) {
            s.failure = "AbortedWithoutTerminalObservation";
        };
    };
    try fin.serialize(w, o, run_id, states, started, try now(), failure);
    if (failure != null) return error.FinFailed;
}
fn setupAndPump(address: std.posix.sockaddr.in, o: fin.Options, run_id: fin.RunId, clients: []Client, states: []fin.State, deadline: u64) !void {
    var sa = address;
    for (clients) |*c| {
        if (try now() >= deadline) return error.Deadline;
        c.fd = try socket();
        const rc = l.connect(c.fd, @ptrCast(&sa), @sizeOf(@TypeOf(sa)));
        switch (l.errno(rc)) {
            .SUCCESS => {},
            .INPROGRESS, .INTR, .AGAIN => c.connecting = true,
            else => return error.Connect,
        }
    }
    while (true) {
        var complete: usize = 0;
        for (clients, states, 0..) |*c, *s, id| {
            if (!s.complete()) c.pump(s, o, .{ .run_id = run_id, .connection = @intCast(id) }, deadline) catch |err| {
                s.failure = @errorName(err);
                return err;
            };
            if (s.complete()) {
                if (c.fd >= 0) {
                    const fd = c.fd;
                    c.fd = -1; // close EINTR must never retry a possibly recycled fd.
                    if (l.errno(l.close(fd)) != .SUCCESS) {
                        s.failure = "Close";
                        return error.Close;
                    }
                    s.close_ns = try now();
                    fin.observedDeadline(s.close_ns.?, deadline) catch |err| {
                        s.failure = @errorName(err);
                        return err;
                    };
                }
                complete += 1;
            }
        }
        if (complete == clients.len) return fin.observedDeadline(try now(), deadline);
        try wait();
    }
}

pub const Peer = enum { echo, corrupt, excess, truncated, withheld };
pub fn fixture(tcp: bool, peer: Peer) !void {
    var fds: [2]i32 = undefined;
    if (tcp) {
        const listener = try socket();
        defer _ = l.close(listener);
        var sa = std.posix.sockaddr.in{ .family = l.AF.INET, .port = 0, .addr = std.mem.nativeToBig(u32, 0x7f000001), .zero = @splat(0) };
        if (l.errno(l.bind(listener, @ptrCast(&sa), @sizeOf(@TypeOf(sa)))) != .SUCCESS) return error.Bind;
        if (l.errno(l.listen(listener, 1)) != .SUCCESS) return error.Listen;
        var len: l.socklen_t = @sizeOf(@TypeOf(sa));
        if (l.errno(l.getsockname(listener, @ptrCast(&sa), &len)) != .SUCCESS) return error.GetSockName;
        fds[0] = try socket();
        errdefer _ = l.close(fds[0]);
        const rc = l.connect(fds[0], @ptrCast(&sa), @sizeOf(@TypeOf(sa)));
        if (l.errno(rc) != .SUCCESS and l.errno(rc) != .INPROGRESS) return error.Connect;
        const until = try now() + 1_000_000_000;
        while (true) {
            const accepted = l.accept4(listener, null, null, l.SOCK.NONBLOCK | l.SOCK.CLOEXEC);
            if (l.errno(accepted) == .SUCCESS) {
                fds[1] = @intCast(accepted);
                break;
            }
            if (l.errno(accepted) != .AGAIN and l.errno(accepted) != .INTR) return error.Accept;
            if (try now() >= until) return error.Deadline;
            try wait();
        }
    } else if (l.errno(l.socketpair(l.AF.UNIX, l.SOCK.STREAM | l.SOCK.NONBLOCK | l.SOCK.CLOEXEC, 0, &fds)) != .SUCCESS) return error.SocketPair;
    defer for (fds) |fd| {
        _ = l.close(fd);
    };
    const o = fin.Options{ .connections = 1, .bytes = 262144, .initial_read = 1024, .pause_ms = 20, .deadline_ms = 1000 };
    const flow = fin.Flow{ .run_id = try mintRunId(), .connection = 0 };
    var c = Client{ .fd = fds[0], .connecting = tcp };
    var s = fin.State{};
    var b = Backend{ .fd = fds[1] };
    const deadline = try now() + o.deadline_ms * 1_000_000;
    var modified = false;
    var observed: ?anyerror = null;
    var sent_while_paused = false;
    while (!s.complete()) {
        const sent_before = s.sent;
        const paused_before = s.pause_ns != null and s.resume_ns == null;
        c.pump(&s, o, flow, deadline) catch |err| {
            observed = err;
            break;
        };
        if (paused_before and s.sent > sent_before) sent_while_paused = true;
        if (peer == .echo) {
            try b.pump(deadline);
        } else {
            // Drive the same bounded backend pump, modifying only peer behavior.
            if (b.eof_ns != null and peer == .withheld) {
                try wait();
                continue;
            }
            if (peer == .truncated and b.received > 0 and !modified) {
                try halfClose(b.fd);
                modified = true;
            }
            if (modified and peer == .truncated) {
                try wait();
                continue;
            }
            if (b.end > 0 and !modified) {
                if (peer == .corrupt) b.bytes[0] ^= 1;
                if (peer == .corrupt) modified = true;
            }
            if ((peer == .withheld or peer == .excess) and b.received == o.bytes) {
                if (b.start < b.end) b.start += try send(b.fd, b.bytes[b.start..b.end]);
                if (b.start == b.end and peer == .excess and !modified) {
                    if (try send(b.fd, &.{99}) == 1) {
                        try halfClose(b.fd);
                        modified = true;
                    }
                }
                try wait();
                continue;
            }
            try b.pump(deadline);
        }
        try wait();
    }
    const expected: ?anyerror = switch (peer) {
        .echo => null,
        .corrupt => error.Corruption,
        .excess => error.Excess,
        .truncated => error.Truncated,
        .withheld => error.MissingEof,
    };
    try std.testing.expectEqual(expected, observed);
    if (peer == .echo) {
        try std.testing.expect(s.complete());
        try std.testing.expect(sent_while_paused);
        try std.testing.expect(b.eof_ns != null and b.shutdown_ns != null);
        try std.testing.expectEqual(o.bytes, b.sent);
        // The backend read this client's own prefix off the wire, so the two
        // independent records name one flow.
        try std.testing.expect(b.flow() != null and b.flow().?.eql(flow));
        try std.testing.expect(s.resume_ns.? - s.pause_ns.? >= 20_000_000);
    }
}
