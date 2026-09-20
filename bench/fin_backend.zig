//! Opt-in finite strict echo backend; ordinary bench server is untouched.
const std = @import("std");
const health = @import("actor_health.zig");
const l = health.sys;
const transport = @import("fin_linux.zig");
const fin = @import("fin.zig");
const reader_pause = @import("reader_pause.zig");
pub fn run(address: std.posix.sockaddr.in, options: fin.Options, allocator: std.mem.Allocator, writer: *std.Io.Writer) !void {
    try options.validate();
    errdefer health.failure("workload");
    health.event("state", "strict_fin_backend");
    health.pending(options.connections);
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
    try fin.backendHeader(writer, options, started, try transport.now());
    var completed: usize = 0;
    for (backends[0..accepted], 0..) |b, id| {
        if (b.shutdown_ns != null) completed += 1;
        try fin.backendRecord(writer, id, .{ .received = b.received, .sent = b.sent, .eof_ns = b.eof_ns, .shutdown_ns = b.shutdown_ns, .flow = b.flow() });
    }
    try fin.backendSummary(writer, accepted, completed, failure);
    if (failure != null) return error.FinBackendFailed;
}
/// Aggregate public-pump observations: internal retries are deliberately not
/// invented. A pump with no progress is not an error or a health verdict.
fn observePump(fd: i32, sent: usize, received: usize, eof: ?u64, shutdown: ?u64) void {
    if (health.active) |j| {
        j.add(&j.sent, sent);
        j.add(&j.received, received);
        j.emit("progress", "fin_pump", fd, 0);
        if (eof != null) j.emit("state", "fin_eof_observed", fd, 0);
        if (shutdown != null) j.emit("state", "fin_shutdown_observed", fd, 0);
    }
}
fn wait() !void {
    var p: [0]l.pollfd = .{};
    const rc = l.poll(&p, 0, 1);
    if (l.errno(rc) != .SUCCESS and l.errno(rc) != .INTR) return error.Poll;
}

/// Instrumented command runner around the existing public FIN state/transport
/// seams. The disabled command still uses transport.run without this adapter.
pub fn runClient(address: std.posix.sockaddr.in, o: fin.Options, allocator: std.mem.Allocator, writer: *std.Io.Writer, paused: ?reader_pause.Options) !void {
    try o.validate();
    var publisher: ?reader_pause.Publisher = null;
    if (paused) |options| {
        if (health.active == null or o.connections > reader_pause.max_clients) return error.ReaderPauseState;
        try reader_pause.validateFd(options.fd);
        publisher = .{ .options = options };
    }
    if (address.port == 0) return error.InvalidPort;
    errdefer health.failure("workload");
    health.event("state", "strict_fin_client");
    health.pending(o.connections);
    const run_id = try transport.mintRunId();
    const started = try transport.now();
    const deadline = try std.math.add(u64, started, o.deadline_ms * 1_000_000);
    const states = try allocator.alloc(fin.State, o.connections);
    defer allocator.free(states);
    @memset(states, .{});
    const clients = try allocator.alloc(transport.Client, o.connections);
    defer allocator.free(clients);
    @memset(clients, .{});
    defer for (clients) |c| { if (c.fd >= 0) _ = l.close(c.fd); };
    var failure: ?[]const u8 = null;
    clientPump(address, o, run_id, clients, states, deadline, if (publisher) |*p| p else null) catch |err| {
        failure = @errorName(err);
        for (states) |*s| if (!s.complete() and s.failure == null) { s.failure = "AbortedWithoutTerminalObservation"; };
    };
    try fin.serialize(writer, o, run_id, states, started, try transport.now(), failure);
    if (failure != null) return error.FinFailed;
}
fn clientPump(address: std.posix.sockaddr.in, o: fin.Options, run_id: fin.RunId, clients: []transport.Client, states: []fin.State, deadline: u64, publisher: ?*reader_pause.Publisher) !void {
    var barrier_failure: ?anyerror = null;
    var sa = address;
    for (clients) |*c| {
        if (try transport.now() >= deadline) return error.Deadline;
        const fd = l.socket(l.AF.INET, l.SOCK.STREAM | l.SOCK.NONBLOCK | l.SOCK.CLOEXEC, 0);
        if (l.errno(fd) != .SUCCESS) return error.Socket;
        c.fd = @intCast(fd);
        const rc = l.connect(c.fd, @ptrCast(&sa), @sizeOf(@TypeOf(sa)));
        switch (l.errno(rc)) {
            .SUCCESS => {},
            .INPROGRESS, .INTR, .AGAIN => c.connecting = true,
            else => return error.Connect,
        }
    }
    while (true) {
        var completed: usize = 0;
        for (clients, states, 0..) |*c, *s, id| {
            if (!s.complete()) {
                const sent = s.sent;
                const received = s.received;
                defer observePump(c.fd, s.sent - sent, s.received - received, s.eof_ns, s.shutdown_ns);
                c.pump(s, o, .{ .run_id = run_id, .connection = @intCast(id) }, deadline) catch |err| { s.failure = @errorName(err); return err; };
            }
            if (s.complete()) {
                if (c.fd >= 0) {
                    const fd = c.fd;
                    c.fd = -1;
                    if (l.errno(l.close(fd)) != .SUCCESS) { s.failure = "Close"; return error.Close; }
                    s.close_ns = try transport.now();
                    fin.observedDeadline(s.close_ns.?, deadline) catch |err| { s.failure = @errorName(err); return err; };
                }
                completed += 1;
            }
        }
        if (publisher) |p| {
            if (!p.sent and barrier_failure == null) {
                var pause_evidence_usable = false;
                if (health.active) |j| {
                    const status = j.snapshotStatus();
                    pause_evidence_usable = !status.publication_fault and !status.observed_errors;
                }
                // A publication error retracts the barrier, not the mandated
                // FIN schedule. No wait/retry and no alteration of State.
                p.afterScan(states, o.initial_read, o.pause_ms * 1_000_000, try transport.now(), pause_evidence_usable) catch |err| {
                    barrier_failure = err;
                    health.failure("workload");
                };
            }
        }
        health.snapshot(0, completed, clients.len - completed);
        if (completed == clients.len) {
            try fin.observedDeadline(try transport.now(), deadline);
            if (barrier_failure) |err| return err;
            if (publisher) |p| { if (!p.sent) return error.ReaderPauseMissing; }
            return;
        }
        try wait();
    }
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
            if (b.shutdown_ns == null) {
                const sent = b.sent;
                const received = b.received;
                defer observePump(b.fd, b.sent - sent, b.received - received, b.eof_ns, b.shutdown_ns);
                try b.pump(deadline);
            }
            if (b.shutdown_ns != null) completed += 1;
        }
        health.snapshot(0, completed, backends.len - completed);
        if (completed == backends.len) return fin.observedDeadline(try transport.now(), deadline);
        try wait();
    }
}
