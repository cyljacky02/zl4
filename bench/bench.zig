//! bench.zig — a small, low-overhead load generator for layer 4 proxies.
//!
//! Everything is single threaded and epoll driven so the harness itself costs
//! as little CPU as possible: on a one-core box the load generator competes
//! with the thing it is measuring, and a Python client would measure Python.
//!
//! Modes:
//!   bench server   <[host:]port>                        epoll echo server (the backend)
//!   bench rr       <[host:]port> <conns> <size> <secs>  request/response, latency
//!                                                       optional: --generator-id N
//!                                                                 --backend-id N
//!                                                                 --request-evidence
//!                                                                 --verify-payload
//!                                                                 --payload-run-id <32 hex>
//!   bench bulk     <[host:]port> <conns> <bytes>        bulk transfer, throughput
//!   bench churn    <[host:]port> <conns> <secs>         connect/request/close rate
//!   bench idle     <[host:]port> <conns>                hold N idle connections
//!   bench burst    <[host:]port> <conns> <size> <stagger_us> [hold_s]
//!                                                       N connections, one exchange
//!                                                       each, connects stagger_us apart
//!   bench slowread <[host:]port> <conns> <bytes> <stall_ms> <fin|rst|hold>
//!                                                       slow receiver: byte-verified
//!                                                       echo, reads paused mid-stream
//!   bench zcslots  <[host:]port> [bursts]               close the receive window,
//!                                                       then pace eligible echo data
//!
//! The address is what `server` binds and what every other mode connects to.
//! It defaults to 127.0.0.1, which is every single-host sweep in this
//! directory; a two-host run over a real NIC (`bench/nic.sh`) needs the
//! backends bound to `0.0.0.0:` and the generators pointed at the proxy's
//! address, which is the only reason the argument exists.
//!
//! Dotted-quad only — there is no resolver here, deliberately. This binary is
//! libc-free, so DNS would mean writing one, and every address a benchmark
//! points at is a numeric VPC or loopback address anyway. A name is rejected
//! at startup rather than silently falling back to loopback, because a
//! generator that quietly measures loopback while you believe it is crossing a
//! NIC produces a plausible number and no error.

const std = @import("std");
const health = @import("actor_health.zig");
const linux = health.sys;
const posix = std.posix;
const requestEvidence = @import("request_evidence.zig");
const requestPayload = requestEvidence.payload;
const fin = @import("fin.zig");
const finLinux = @import("fin_linux.zig");

const MAX_EVENTS = 512;
/// Latency samples a histogram keeps per run. Evidence rows must report
/// overflow rather than silently dropping samples. 32 MiB of u64 per
/// histogram, touched only as filled.
const MAX_SAMPLES = 4_000_000;
const IOBUF = 1 << 20;

var buf: [IOBUF]u8 = undefined;

fn die(comptime fmt: []const u8, args: anytype) noreturn {
    var b: [512]u8 = undefined;
    const s = std.fmt.bufPrint(&b, fmt ++ "\n", args) catch "error\n";
    health.failure("fatal");
    health.event("finish", "fatal");
    _ = std.os.linux.write(2, s.ptr, s.len);
    linux.exit(1);
}

const OutputSink = struct {
    fd: i32,

    pub fn write(self: OutputSink, bytes: []const u8) !usize {
        const rc = std.os.linux.write(self.fd, bytes.ptr, bytes.len);
        return switch (linux.errno(rc)) {
            .SUCCESS => rc,
            .INTR => error.Interrupted,
            else => error.WriteFailed,
        };
    }
};

fn outputDrain(writer: *std.Io.Writer, data: []const []const u8, splat: usize) std.Io.Writer.Error!usize {
    const sink = OutputSink{ .fd = 1 };
    requestEvidence.writeAll(sink, writer.buffered()) catch return error.WriteFailed;
    writer.end = 0;
    for (data[0 .. data.len - 1]) |bytes|
        requestEvidence.writeAll(sink, bytes) catch return error.WriteFailed;
    for (0..splat) |_|
        requestEvidence.writeAll(sink, data[data.len - 1]) catch return error.WriteFailed;
    return std.Io.Writer.countSplat(data, splat);
}

fn out(comptime fmt: []const u8, args: anytype) void {
    var b: [2048]u8 = undefined;
    const s = std.fmt.bufPrint(&b, fmt ++ "\n", args) catch die("output record too long", .{});
    requestEvidence.writeAll(OutputSink{ .fd = 1 }, s) catch |err| die("output: {s}", .{@errorName(err)});
}

fn nowNs() u64 {
    var ts: linux.timespec = undefined;
    const rc = linux.clock_gettime(.MONOTONIC, &ts);
    if (linux.errno(rc) != .SUCCESS) die("clock_gettime: {s}", .{@tagName(linux.errno(rc))});
    return requestEvidence.monotonicNs(ts.sec, ts.nsec) catch |err| die("monotonic clock: {s}", .{@errorName(err)});
}

/// The address every mode uses, in network order: what `server` binds and what
/// the client modes connect to. Set once from argv before any mode runs, so
/// there is a single target and no way for the two halves to disagree.
var g_addr: u32 = std.mem.nativeToBig(u32, 0x7f000001); // 127.0.0.1

fn addrOf(port: u16) posix.sockaddr.in {
    return .{
        .family = linux.AF.INET,
        .port = std.mem.nativeToBig(u16, port),
        .addr = g_addr,
        .zero = @splat(0),
    };
}

/// Dotted-quad to network order. Rejects anything else — see the note at the
/// top on why this does not fall back to loopback.
fn parseIpv4(s: []const u8) ?u32 {
    var host: u32 = 0;
    var octets: usize = 0;
    var it = std.mem.splitScalar(u8, s, '.');
    while (it.next()) |part| {
        if (octets == 4) return null;
        if (part.len == 0 or part.len > 3) return null;
        var v: u32 = 0;
        for (part) |c| {
            if (c < '0' or c > '9') return null;
            v = v * 10 + (c - '0');
        }
        if (v > 255) return null;
        host = (host << 8) | v;
        octets += 1;
    }
    if (octets != 4) return null;
    return std.mem.nativeToBig(u32, host);
}

const Target = struct { addr: u32, port: u16 };

/// Parse the `[host:]port` argument. A bare port keeps the loopback default,
/// so every existing caller in this directory and in CI is unaffected.
/// Pure — `main` is the one place that installs the result into `g_addr`.
fn parseTarget(s: []const u8) Target {
    var port_s = s;
    var addr = g_addr;
    if (std.mem.lastIndexOfScalar(u8, s, ':')) |i| {
        addr = parseIpv4(s[0..i]) orelse die("bad address {s}: dotted-quad only, no names", .{s[0..i]});
        port_s = s[i + 1 ..];
    }
    return .{
        .addr = addr,
        .port = std.fmt.parseInt(u16, port_s, 10) catch die("bad port {s}", .{port_s}),
    };
}

fn tcpSocket() i32 {
    const rc = linux.socket(linux.AF.INET, linux.SOCK.STREAM | linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC, 0);
    if (linux.errno(rc) != .SUCCESS) die("socket: {s}", .{@tagName(linux.errno(rc))});
    const fd: i32 = @intCast(rc);
    var one: i32 = 1;
    _ = linux.setsockopt(fd, linux.IPPROTO.TCP, linux.TCP.NODELAY, @ptrCast(&one), 4);
    return fd;
}

fn setIntOpt(fd: i32, level: i32, opt: u32, value: i32) void {
    var v = value;
    const rc = linux.setsockopt(fd, level, opt, @ptrCast(&v), @sizeOf(i32));
    if (linux.errno(rc) != .SUCCESS) die("setsockopt {d}: {s}", .{ opt, @tagName(linux.errno(rc)) });
}

fn getIntOpt(fd: i32, level: i32, opt: u32) i32 {
    var v: i32 = 0;
    var len: linux.socklen_t = @sizeOf(i32);
    const rc = linux.getsockopt(fd, level, opt, @ptrCast(&v), &len);
    if (linux.errno(rc) != .SUCCESS) die("getsockopt {d}: {s}", .{ opt, @tagName(linux.errno(rc)) });
    return v;
}

fn sleepMs(ms: u64) void {
    const ts = linux.timespec{
        .sec = @intCast(ms / 1000),
        .nsec = @intCast((ms % 1000) * 1_000_000),
    };
    _ = linux.nanosleep(&ts, null);
}

fn waitWritable(fd: i32, timeout_ms: i32) void {
    var pfds = [_]linux.pollfd{.{ .fd = fd, .events = linux.POLL.OUT, .revents = 0 }};
    const rc = linux.poll(&pfds, pfds.len, timeout_ms);
    if (linux.errno(rc) != .SUCCESS) die("poll: {s}", .{@tagName(linux.errno(rc))});
    if (rc == 0) die("poll: write timeout", .{});
    if ((pfds[0].revents & (linux.POLL.ERR | linux.POLL.HUP | linux.POLL.NVAL)) != 0)
        die("poll: socket error 0x{x}", .{pfds[0].revents});
}

fn connectReady(fd: i32, port: u16) void {
    var sa = addrOf(port);
    const rc = linux.connect(fd, @ptrCast(&sa), @sizeOf(posix.sockaddr.in));
    const e = linux.errno(rc);
    if (e != .SUCCESS and e != .INPROGRESS and e != .AGAIN) die("connect: {s}", .{@tagName(e)});
    if (e != .SUCCESS) waitWritable(fd, 5000);
    const so_error = getIntOpt(fd, linux.SOL.SOCKET, linux.SO.ERROR);
    if (so_error != 0) die("connect: SO_ERROR={d}", .{so_error});
}

fn writeAll(fd: i32, bytes: []const u8) void {
    var off: usize = 0;
    const deadline = nowNs() + 5_000_000_000;
    while (off < bytes.len) {
        const rc = linux.write(fd, bytes.ptr + off, bytes.len - off);
        const e = linux.errno(rc);
        if (e == .SUCCESS) {
            if (rc == 0) die("write: zero progress", .{});
            off += rc;
        } else if (e == .AGAIN) {
            if (nowNs() >= deadline) die("write: timeout at {d}/{d}", .{ off, bytes.len });
            waitWritable(fd, 1000);
        } else {
            die("write: {s}", .{@tagName(e)});
        }
    }
}

fn epollAdd(ep: i32, fd: i32, events: u32, data: u64) void {
    var ev = linux.epoll_event{ .events = events, .data = .{ .u64 = data } };
    _ = linux.epoll_ctl(ep, linux.EPOLL.CTL_ADD, fd, &ev);
}

fn epollMod(ep: i32, fd: i32, events: u32, data: u64) void {
    var ev = linux.epoll_event{ .events = events, .data = .{ .u64 = data } };
    _ = linux.epoll_ctl(ep, linux.EPOLL.CTL_MOD, fd, &ev);
}

const EPOLLIN: u32 = 0x001;
const EPOLLOUT: u32 = 0x004;
const EPOLLERR: u32 = 0x008;
const EPOLLHUP: u32 = 0x010;

// ---------------------------------------------------------------------------
// echo server (the backend under every proxy)
// ---------------------------------------------------------------------------

fn runServer(port: u16) noreturn {
    const lfd = tcpSocket();
    var one: i32 = 1;
    _ = linux.setsockopt(lfd, linux.SOL.SOCKET, linux.SO.REUSEADDR, @ptrCast(&one), 4);
    var sa = addrOf(port);
    if (linux.errno(linux.bind(lfd, @ptrCast(&sa), @sizeOf(posix.sockaddr.in))) != .SUCCESS)
        die("bind {d}", .{port});
    _ = linux.listen(lfd, 8192);

    const ep: i32 = @intCast(linux.epoll_create1(0));
    epollAdd(ep, lfd, EPOLLIN, 0);

    var events: [MAX_EVENTS]linux.epoll_event = undefined;
    out("echo server listening on {d}", .{port});

    while (true) {
        const n = linux.epoll_wait(ep, &events, MAX_EVENTS, -1);
        if (linux.errno(n) != .SUCCESS) continue;
        for (events[0..n]) |ev| {
            const fd: i32 = @intCast(ev.data.u64);
            if (fd == 0) {
                while (true) {
                    const rc = linux.accept4(lfd, null, null, linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC);
                    if (linux.errno(rc) != .SUCCESS) break;
                    const cfd: i32 = @intCast(rc);
                    _ = linux.setsockopt(cfd, linux.IPPROTO.TCP, linux.TCP.NODELAY, @ptrCast(&one), 4);
                    epollAdd(ep, cfd, EPOLLIN, @intCast(cfd));
                }
                continue;
            }
            // Echo: read what is there, write it straight back. Blocking on a
            // full socket buffer is acceptable here — it is what a real
            // backend does under backpressure.
            while (true) {
                const rc = linux.read(fd, &buf, buf.len);
                const e = linux.errno(rc);
                if (e == .AGAIN) break;
                if (e != .SUCCESS or rc == 0) {
                    _ = linux.epoll_ctl(ep, linux.EPOLL.CTL_DEL, fd, null);
                    _ = linux.close(fd);
                    break;
                }
                var off: usize = 0;
                while (off < rc) {
                    const w = linux.write(fd, @as([*]const u8, &buf) + off, rc - off);
                    const we = linux.errno(w);
                    if (we == .AGAIN) continue;
                    if (we != .SUCCESS) break;
                    off += w;
                }
                if (rc < buf.len) break;
            }
        }
    }
}

// ---------------------------------------------------------------------------
// latency bookkeeping
// ---------------------------------------------------------------------------

const Hist = struct {
    samples: []u64,
    n: usize = 0,
    dropped: u64 = 0,

    fn add(self: *Hist, ns: u64) void {
        if (self.n < self.samples.len) {
            self.samples[self.n] = ns;
            self.n += 1;
        } else {
            self.dropped += 1;
        }
    }
    fn pct(self: *Hist, p: f64) f64 {
        if (self.n == 0) return 0;
        const i: usize = @min(self.n - 1, @as(usize, @intFromFloat(p * @as(f64, @floatFromInt(self.n)))));
        return @as(f64, @floatFromInt(self.samples[i])) / 1000.0; // microseconds
    }
    fn sort(self: *Hist) void {
        std.mem.sort(u64, self.samples[0..self.n], {}, std.sort.asc(u64));
    }
    /// Smallest sample, in microseconds; call after `sort`.
    fn min(self: *Hist) f64 {
        if (self.n == 0) return 0;
        return @as(f64, @floatFromInt(self.samples[0])) / 1000.0;
    }
    /// Largest sample, in microseconds; call after `sort`.
    fn max(self: *Hist) f64 {
        if (self.n == 0) return 0;
        return @as(f64, @floatFromInt(self.samples[self.n - 1])) / 1000.0;
    }
};

// ---------------------------------------------------------------------------
// request/response
// ---------------------------------------------------------------------------

const rrRotation = @import("rr_rotation.zig");

const Conn = struct {
    fd: i32 = -1,
    sent: usize = 0,
    got: usize = 0,
    start: u64 = 0,
    connecting: bool = true,
    /// Exchanges completed on this connection. The first one is timed from
    /// the client's handshake completing, so it carries the proxy's accept
    /// and its upstream connect on top of one round trip; every later one
    /// is a steady-state round trip on warm sockets.
    reqs: u64 = 0,
    request: requestEvidence.Request = .{},
    /// Armed verification only: this connection's expected payload, filled
    /// once per admitted request and reused unchanged by every retry.
    payload: []u8 = &.{},
    /// Evidence event tags and payload identities share this checked generation.
    generation: u64 = 1,
    /// Per-connection request sequence, incremented on admission.
    sequence: u64 = 0,
    verifier: requestPayload.Verifier = .{},
};

const RequestRecord = requestEvidence.Record;
const RequestTrace = requestEvidence.Trace;

/// `rr` options after the positional arguments. Payload verification is an
/// explicit evidence mode: ordinary `rr` never verifies, and a validation row
/// that needs it must ask for it by name.
const RrOptions = struct {
    generator: ?u32 = null,
    backend: ?u32 = null,
    request_evidence: bool = false,
    verify_payload: bool = false,
    payload_run_id: ?requestPayload.RunId = null,
    first_exchanges: ?u64 = null,

    fn armed(self: RrOptions) bool {
        return self.verify_payload;
    }
};

/// Every option error is reported before any socket is opened.
fn parseRrOptions(args: anytype) !RrOptions {
    var opts = RrOptions{};
    while (args.next()) |arg| {
        if (std.mem.eql(u8, arg, "--generator-id")) {
            opts.generator = std.fmt.parseInt(u32, args.next() orelse return error.GeneratorIdRequiresInteger, 10) catch
                return error.BadGeneratorId;
        } else if (std.mem.eql(u8, arg, "--backend-id")) {
            opts.backend = std.fmt.parseInt(u32, args.next() orelse return error.BackendIdRequiresInteger, 10) catch
                return error.BadBackendId;
        } else if (std.mem.eql(u8, arg, "--request-evidence")) {
            opts.request_evidence = true;
        } else if (std.mem.eql(u8, arg, "--verify-payload")) {
            opts.verify_payload = true;
        } else if (std.mem.eql(u8, arg, "--first-exchanges")) {
            if (opts.first_exchanges != null) return error.DuplicateFirstExchanges;
            opts.first_exchanges = std.fmt.parseInt(u64, args.next() orelse return error.FirstExchangesRequiresInteger, 10) catch return error.BadFirstExchanges;
        } else if (std.mem.eql(u8, arg, "--payload-run-id")) {
            opts.payload_run_id = try requestPayload.parseRunId(args.next() orelse return error.PayloadRunIdRequiresHex);
        } else return error.UnknownRrOption;
    }
    if (opts.request_evidence and (opts.generator == null or opts.backend == null))
        return error.EvidenceRequiresIds;
    if (opts.verify_payload and !opts.request_evidence) return error.VerifyRequiresEvidence;
    if (opts.verify_payload and opts.payload_run_id == null) return error.VerifyRequiresRunId;
    if (opts.payload_run_id != null and !opts.verify_payload) return error.RunIdRequiresVerify;
    if (opts.first_exchanges != null and !opts.armed()) return error.FirstExchangesRequiresVerification;
    return opts;
}

/// Request evidence is opt-in because emitting and retaining every request is
/// intentionally more expensive than the normal benchmark output. Overflow
/// is explicit and invalidates the evidence consumer rather than dropping a
/// sample silently.
const REQUEST_TRACE_CAP = 1_000_000;

fn currentCpu() i32 {
    // Portable request-admission fixtures cannot execute Linux syscall numbers
    // on another kernel. Unknown remains -1, never an invented CPU observation.
    if (@import("builtin").os.tag != .linux) return -1;
    var cpu: usize = 0;
    const rc = linux.getcpu(&cpu, null);
    if (linux.errno(rc) != .SUCCESS) return -1;
    return @intCast(cpu);
}

fn beginRequest(trace: *RequestTrace, c: *Conn, connection: usize, at: u64) !bool {
    if (trace.enabled() and !try trace.begin(&c.request, @intCast(connection), c.reqs == 0, at, currentCpu()))
        return false;
    c.start = at;
    return true;
}

/// Byte progress at a terminal outcome. Unarmed traces ignore it.
fn progressOf(c: *const Conn) requestEvidence.Progress {
    return .{
        .sent = c.sent,
        .received = c.got,
        .verified = c.verifier.verified,
        .excess = c.verifier.excess,
        .mismatch = c.verifier.mismatch,
    };
}

fn recordRequestFailure(trace: *RequestTrace, c: *Conn, failure: requestEvidence.Failure) !void {
    if (!trace.enabled()) return;
    try trace.finishObserved(&c.request, .failed, nowNs(), currentCpu(), failure, progressOf(c));
}

/// Armed only: assign the wire identity and fill the expected payload once for
/// this request. Sequence overflow is an error, never a wrap.
fn armRequest(trace: *const RequestTrace, c: *Conn, connection: usize) !void {
    const verify = trace.verify orelse return error.NotArmed;
    c.sequence = try std.math.add(u64, c.sequence, 1);
    c.request.generation = c.generation;
    c.request.sequence = c.sequence;
    try requestPayload.fill(c.payload, .{
        .run_id = verify.run_id,
        .generator = trace.generator,
        .connection = @intCast(connection),
        .generation = c.generation,
        .sequence = c.sequence,
        .length = c.payload.len,
    });
    c.verifier.reset(c.payload);
}

fn admitRequest(trace: *RequestTrace, c: *Conn, connection: usize, at: u64) !bool {
    if (!try beginRequest(trace, c, connection, at)) return false;
    if (trace.armed()) try armRequest(trace, c, connection);
    return true;
}

const ReadOutcome = union(enum) {
    /// Nothing more to read now, or the request deadline passed mid-read;
    /// the caller re-arms and the deadline sweep decides.
    pending,
    complete,
    eof,
    err: linux.E,
    mismatch,
    /// Bytes observed beyond the expected response; none were accepted.
    excess: u64,
};

/// Armed read phase. The read is not clipped to the remaining expected bytes,
/// so a completing read can reveal bytes beyond the response; after a complete
/// response one bounded nonblocking probe reports any already-queued byte as
/// excess. Stale bytes that arrive later are caught by the next request's
/// identity. Nothing here requires or awaits EOF.
fn readVerified(c: *Conn, deadline_ns: u64) ReadOutcome {
    while (true) {
        const r = linux.read(c.fd, &buf, buf.len);
        const re = linux.errno(r);
        if (re == .AGAIN) return .pending;
        if (re == .INTR) {
            if (nowNs() >= deadline_ns) return .pending;
            continue;
        }
        if (re != .SUCCESS) return .{ .err = re };
        if (r == 0) return .eof;
        c.got += r;
        switch (c.verifier.feed(buf[0..r])) {
            .mismatch => return .mismatch,
            .excess => return .{ .excess = c.verifier.excess },
            .incomplete => if (nowNs() >= deadline_ns) return .pending,
            .complete => {
                const p = linux.read(c.fd, &buf, buf.len);
                if (linux.errno(p) == .SUCCESS and p > 0) {
                    c.got += p;
                    _ = c.verifier.feed(buf[0..p]);
                    return .{ .excess = c.verifier.excess };
                }
                // EOF or an error here is left for the next request to observe.
                return .complete;
            },
        }
    }
}

fn rearmRequest(trace: *RequestTrace, c: *Conn, ep: i32, mask: u32, idx: usize) !bool {
    if (!trace.enabled()) {
        epollMod(ep, c.fd, mask, idx);
        return true;
    }
    var event = linux.epoll_event{ .events = mask, .data = .{ .u64 = try rrRotation.eventTag(@intCast(idx), c.generation) } };
    const err = linux.errno(linux.epoll_ctl(ep, linux.EPOLL.CTL_MOD, c.fd, &event));
    if (err == .SUCCESS) return true;
    try recordRequestFailure(trace, c, .{ .kind = .epoll, .code = @intCast(@intFromEnum(err)) });
    _ = linux.close(c.fd);
    c.fd = -1;
    return false;
}

/// One exchange at or above `SLOW_NS`, with the monotonic time it completed
/// at and the connection it ran on (issue #64). On the Linode rig at 256
/// connections per generator every contender's whole-run p99.9 sits in a
/// 230–243 ms steady-state mode that nothing the rig counts explains: not
/// RTO (one exchange in flight per connection makes one RTO one slow sample,
/// and a p99.9 needs thousands per row against a `TCPTimeouts` of 0–32 in
/// fourteen of fifteen rows and 403 in the fifteenth),
/// not the rig's `ss` sampler (absent with the sampler off and on). What the
/// arithmetic fits is a stall of everything in flight at once — one 240 ms
/// stall of the proxy or the path is 256 slow samples per generator,
/// completing within a few ms of each other. A percentile cannot say
/// whether its slow samples cluster in time; the `rr-slow` lines can.
///
/// Consecutive slow completions no more than `SLOW_GAP_NS` apart form one
/// cluster,
/// printed with its first completion's time (relative to this generator's
/// start, and absolute CLOCK_MONOTONIC — every generator on the load host
/// shares that clock, so clusters line up across the per-generator files),
/// its spread, its sample and distinct-connection counts, how many of its
/// samples were first exchanges (the cohort `rr-split` reports; its slow
/// samples are the accept-plus-connect burst, not the mode), and its
/// latency range. The reading: a stall of the proxy or the path is one
/// cluster with n ≈ conns ≈ the in-flight count at the same monotonic time
/// in every generator's output; a stall of one generator's core is that
/// cluster in one file; per-connection RTOs are singletons scattered in
/// time, each naming its connection.
const Slow = struct {
    /// CLOCK_MONOTONIC ns at which the exchange completed.
    at: u64,
    conn: u32,
    /// Its complete latency in ns; unlike the old histogram this is never
    /// saturated to u32.
    lat: u64,
    first: bool,
};
/// The slow line: above every steady p99.9 the Linode rig's zl4 rows read
/// outside the mode (38–196 ms), below the mode itself.
const SLOW_NS: u64 = 200 * 1_000_000;
/// Consecutive slow completions no more than this far apart belong to one
/// transitive cluster. This matches the validation contract's 100 ms window.
const SLOW_GAP_NS: u64 = 100 * 1_000_000;
/// Slow samples kept per run; past it only `dropped:` grows. 1.5 MiB. A
/// run in the mode at one sample per thousand is a few hundred per
/// generator; 15 s of nothing but 240 ms stalls at 256 in flight is about
/// 16,000.
const MAX_SLOW = 65_536;
/// Index one past the cluster that starts at `i`: the run of samples each
/// within `SLOW_GAP_NS` of the one before it. `slow` is in completion order
/// by construction, so no sort is needed.
fn clusterEnd(slow: []const Slow, i: usize) usize {
    var j = i + 1;
    while (j < slow.len and slow[j].at - slow[j - 1].at <= SLOW_GAP_NS) j += 1;
    return j;
}

/// One setup attempt, shared by initial slots and precommitted rotations.
/// Failure is terminal for the slot, never a reason to retry.
fn setupEvidenceRr(c: *Conn, idx: usize, ep: i32, sa: *const posix.sockaddr.in, setup: *requestEvidence.Setup) !bool {
    const tag = try rrRotation.eventTag(@intCast(idx), c.generation);
    setup.attempted += 1;
    const socket = linux.socket(linux.AF.INET, linux.SOCK.STREAM | linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC, 0);
    if (linux.errno(socket) != .SUCCESS) {
        setup.failed += 1;
        return false;
    }
    c.fd = @intCast(socket);
    var success = false;
    defer if (!success) {
        setup.failed += 1;
        _ = linux.close(c.fd);
        c.fd = -1;
    };
    var one: i32 = 1;
    if (linux.errno(linux.setsockopt(c.fd, linux.IPPROTO.TCP, linux.TCP.NODELAY, @ptrCast(&one), 4)) != .SUCCESS) return false;
    const connected = linux.errno(linux.connect(c.fd, @ptrCast(sa), @sizeOf(posix.sockaddr.in)));
    if (connected != .SUCCESS and connected != .INPROGRESS and connected != .AGAIN) return false;
    var event = linux.epoll_event{ .events = EPOLLOUT, .data = .{ .u64 = tag } };
    if (linux.errno(linux.epoll_ctl(ep, linux.EPOLL.CTL_ADD, c.fd, &event)) != .SUCCESS) return false;
    success = true;
    return true;
}

fn runRr(port: u16, nconns: usize, size: usize, secs: u64, opts: RrOptions, gpa: std.mem.Allocator) !void {
    const request_evidence = opts.request_evidence;
    const armed = opts.armed();
    if (armed and !request_evidence) return error.VerifyRequiresEvidence;
    if (request_evidence) {
        _ = try requestEvidence.budgetNs(size);
        if (nconns > std.math.maxInt(u32)) return error.TooManyConnections;
        if (nconns == 0 or secs == 0) return error.EmptyEvidenceRun;
    }
    if (armed and !requestPayload.supportedLength(size)) return error.UnsupportedPayloadLength;
    const schedule: ?rrRotation.Schedule = if (opts.first_exchanges) |target| blk: {
        if (!armed or !request_evidence or opts.generator == null or opts.backend == null or opts.payload_run_id == null)
            return error.FirstExchangesRequiresVerification;
        break :blk try rrRotation.Schedule.init(target, nconns, REQUEST_TRACE_CAP);
    } else null;
    const duration_ns = try std.math.mul(u64, secs, 1_000_000_000);
    const conns = try gpa.alloc(Conn, nconns);
    const hist_mem = try gpa.alloc(u64, MAX_SAMPLES);
    var hist = Hist{ .samples = hist_mem };
    // The same samples split by cohort: each connection's first exchange
    // versus everything after it (issue #45). Without rotations, N connections
    // contribute at most N first exchanges; the explicit schedule reserves its
    // checked full-generation count instead. At N / total of 0.1–0.3% a
    // whole-run p99.9 is read from inside that cohort, and reads it whenever
    // the cohort is slower than the steady tail — so the two are
    // reported apart, and `hist` above stays the whole run so every earlier
    // number remains comparable. Once MAX_SAMPLES is reached, additional
    // samples are counted as dropped, so the split describes the same samples
    // as the whole run only below the cap;
    // overflow is reported explicitly by the evidence output.
    const first_count = if (schedule) |plan| plan.planned else nconns;
    _ = try std.math.mul(usize, first_count, @sizeOf(u64));
    const first_mem = try gpa.alloc(u64, first_count);
    var first = Hist{ .samples = first_mem };
    const steady_mem = try gpa.alloc(u64, MAX_SAMPLES);
    var steady = Hist{ .samples = steady_mem };
    // The slow samples, in completion order (issue #64; the doc on `Slow`).
    const slow_mem = try gpa.alloc(Slow, MAX_SLOW);
    var slow_n: usize = 0;
    var slow_dropped: u64 = 0;
    var no_request_mem: [0]RequestRecord = .{};
    const request_mem: []RequestRecord = if (request_evidence)
        try gpa.alloc(RequestRecord, REQUEST_TRACE_CAP)
    else
        &no_request_mem;
    var request_trace = RequestTrace{
        .rows = request_mem,
        .size = size,
        .run_cutoff_ns = 0,
        .generator = opts.generator orelse 0,
        .backend = opts.backend orelse 0,
        .verify = if (armed) .{ .run_id = opts.payload_run_id orelse return error.VerifyRequiresRunId } else null,
    };
    var setup = requestEvidence.Setup{};
    // Ordinary rr: one shared constant payload, never verified.
    const payload = try gpa.alloc(u8, size);
    @memset(payload, 'a');

    const ep_result = linux.epoll_create1(0);
    if (linux.errno(ep_result) != .SUCCESS) return error.EpollCreateFailed;
    const ep: i32 = @intCast(ep_result);
    defer _ = linux.close(ep);
    var sa = addrOf(port);

    var setup_errors: u64 = 0;
    for (conns, 0..) |*c, i| {
        c.* = .{};
        if (armed) c.payload = try gpa.alloc(u8, size);
        if (request_evidence) {
            if (!try setupEvidenceRr(c, i, ep, &sa, &setup)) setup_errors += 1;
            continue;
        }
        c.fd = tcpSocket();
        const connected = linux.errno(linux.connect(c.fd, @ptrCast(&sa), @sizeOf(posix.sockaddr.in)));
        if (connected != .SUCCESS and connected != .INPROGRESS and connected != .AGAIN) {
            if (request_evidence) setup.failed += 1;
            setup_errors += 1;
            _ = linux.close(c.fd);
            c.fd = -1;
            continue;
        }
        epollAdd(ep, c.fd, EPOLLOUT, i);
    }

    var events: [MAX_EVENTS]linux.epoll_event = undefined;
    const deadline = try std.math.add(u64, nowNs(), duration_ns);
    request_trace.run_cutoff_ns = deadline;
    var completed: u64 = 0;
    var window_completed: u64 = 0;
    var errors: u64 = setup_errors;
    var stale_events: u64 = 0;
    const t0 = nowNs();

    defer health.snapshot(errors, completed, 0);
    while (true) {
        defer if (health.active != null) {
            var unfinished: u64 = 0;
            for (conns) |c| { if (c.fd >= 0) unfinished += 1; }
            health.snapshot(errors, completed, unfinished);
        };
        const at = nowNs();
        if (!request_trace.shouldContinue(at)) break;
        var wait_ms: i32 = 200;
        if (request_evidence) {
            var wake_at: u64 = if (at < deadline) deadline else std.math.maxInt(u64);
            for (conns) |*c| {
                if (c.request.active) wake_at = @min(wake_at, c.request.deadline_ns);
            }
            wait_ms = requestEvidence.waitMillis(at, wake_at);
        }
        const waited = linux.epoll_wait(ep, &events, MAX_EVENTS, wait_ms);
        const wait_error = linux.errno(waited);
        if (wait_error == .INTR and !request_evidence) continue;
        if (wait_error != .SUCCESS and wait_error != .INTR) return error.EpollWaitFailed;
        // An interrupted evidence wait still runs the deadline sweep.
        const n = if (wait_error == .INTR) 0 else waited;
        for (events[0..n]) |ev| {
            const idx: usize = if (request_evidence) rrRotation.eventSlot(ev.data.u64) else @intCast(ev.data.u64);
            if (request_evidence and (idx >= conns.len or !rrRotation.eventMatches(ev.data.u64, conns[idx].generation))) {
                stale_events += 1;
                errors += 1;
                continue;
            }
            const c = &conns[idx];
            if (c.fd < 0) continue;
            if ((ev.events & (EPOLLERR | EPOLLHUP)) != 0) {
                if (c.connecting) {
                    if (request_evidence) setup.failed += 1;
                } else {
                    try recordRequestFailure(&request_trace, c, .{ .kind = .epoll, .code = @intCast(ev.events) });
                }
                errors += 1;
                _ = linux.close(c.fd);
                c.fd = -1;
                continue;
            }
            if (c.connecting) {
                if (request_evidence) {
                    var socket_error: i32 = 0;
                    var len: linux.socklen_t = @sizeOf(i32);
                    const rc = linux.getsockopt(c.fd, linux.SOL.SOCKET, linux.SO.ERROR, @ptrCast(&socket_error), &len);
                    if (linux.errno(rc) != .SUCCESS or socket_error != 0) {
                        setup.failed += 1;
                        errors += 1;
                        _ = linux.close(c.fd);
                        c.fd = -1;
                        continue;
                    }
                    setup.ready += 1;
                }
                c.connecting = false;
                // Readiness observation is not the kernel handshake timestamp.
                if (!try admitRequest(&request_trace, c, idx, nowNs())) {
                    _ = linux.close(c.fd);
                    c.fd = -1;
                    continue;
                }
            }
            // write phase
            const source = if (armed) c.payload else payload;
            while (c.sent < size) {
                const w = linux.write(c.fd, source.ptr + c.sent, size - c.sent);
                const we = linux.errno(w);
                if (we == .AGAIN) break;
                if (we == .INTR) {
                    if (request_evidence and nowNs() >= c.request.deadline_ns) break;
                    continue;
                }
                if (we != .SUCCESS or w == 0) {
                    try recordRequestFailure(&request_trace, c, .{
                        .kind = if (we == .SUCCESS) .write_zero else .write,
                        .code = @intCast(@intFromEnum(we)),
                    });
                    errors += 1;
                    _ = linux.close(c.fd);
                    c.fd = -1;
                    break;
                }
                c.sent += w;
                if (request_evidence and c.sent < size and nowNs() >= c.request.deadline_ns) break;
            }
            if (c.fd < 0) continue;
            if (c.sent < size) {
                if (!try rearmRequest(&request_trace, c, ep, EPOLLOUT, idx)) errors += 1;
                continue;
            }
            // read phase
            if (armed) {
                switch (readVerified(c, c.request.deadline_ns)) {
                    .pending => {
                        if (!try rearmRequest(&request_trace, c, ep, EPOLLIN, idx)) errors += 1;
                        continue;
                    },
                    .complete => {},
                    .eof => try recordRequestFailure(&request_trace, c, .{ .kind = .peer_eof }),
                    .err => |e| try recordRequestFailure(&request_trace, c, .{ .kind = .read, .code = @intCast(@intFromEnum(e)) }),
                    .mismatch => try recordRequestFailure(&request_trace, c, .{ .kind = .payload_mismatch }),
                    .excess => |extra| try recordRequestFailure(&request_trace, c, .{ .kind = .excess, .code = @intCast(@min(extra, std.math.maxInt(i32))) }),
                }
                if (!c.verifier.complete()) {
                    errors += 1;
                    _ = linux.close(c.fd);
                    c.fd = -1;
                    continue;
                }
            } else while (c.got < size) {
                const r = linux.read(c.fd, &buf, @min(buf.len, size - c.got));
                const re = linux.errno(r);
                if (re == .AGAIN) break;
                if (re == .INTR) {
                    if (request_evidence and nowNs() >= c.request.deadline_ns) break;
                    continue;
                }
                if (re != .SUCCESS or r == 0) {
                    try recordRequestFailure(&request_trace, c, .{
                        .kind = if (re == .SUCCESS) .peer_eof else .read,
                        .code = @intCast(@intFromEnum(re)),
                    });
                    errors += 1;
                    _ = linux.close(c.fd);
                    c.fd = -1;
                    break;
                }
                c.got += r;
                if (request_evidence and c.got < size and nowNs() >= c.request.deadline_ns) break;
            }
            if (c.fd < 0) continue;
            if (c.got < size) {
                if (!try rearmRequest(&request_trace, c, ep, EPOLLIN, idx)) errors += 1;
                continue;
            }
            // Armed: only a fully byte-verified response reaches this point.
            const done = nowNs();
            if (request_evidence)
                try request_trace.finishObserved(&c.request, .completed, done, currentCpu(), .{}, progressOf(c));
            const lat = done - c.start;
            hist.add(lat);
            if (c.reqs == 0) first.add(lat) else steady.add(lat);
            if (lat >= SLOW_NS) {
                if (slow_n < slow_mem.len) {
                    slow_mem[slow_n] = .{
                        .at = done,
                        .conn = @intCast(idx),
                        .lat = lat,
                        .first = c.reqs == 0,
                    };
                    slow_n += 1;
                } else slow_dropped += 1;
            }
            c.reqs += 1;
            completed += 1;
            if (request_evidence and done < deadline) window_completed += 1;
            if (schedule) |plan| {
                if (try plan.rotate(c.generation, nowNs(), deadline)) {
                    // finishObserved has retired the old request. Reuse only its
                    // payload backing, never its per-connection identity/state.
                    _ = linux.close(c.fd);
                    const backing = c.payload;
                    const generation = try std.math.add(u64, c.generation, 1);
                    c.* = .{ .payload = backing, .generation = generation };
                    if (!try setupEvidenceRr(c, idx, ep, &sa, &setup)) errors += 1;
                    continue;
                }
            }
            // Include the wait for the next writable event in steady latency.
            if (!try admitRequest(&request_trace, c, idx, nowNs())) {
                _ = linux.close(c.fd);
                c.fd = -1;
                continue;
            }
            c.sent = 0;
            c.got = 0;
            if (!try rearmRequest(&request_trace, c, ep, EPOLLOUT, idx)) errors += 1;
        }
        if (request_evidence) {
            // Ready outcomes above retain their exact observation. Only requests
            // still unresolved after this batch may expire as outstanding.
            for (conns) |*c| {
                if (c.fd < 0) continue;
                const observed = nowNs();
                if (c.connecting) {
                    if (observed < deadline) continue;
                    setup.outstanding += 1;
                } else {
                    if (!c.request.active or observed < c.request.deadline_ns) continue;
                    if (!try request_trace.expire(&c.request, observed, currentCpu())) continue;
                }
                _ = linux.close(c.fd);
                c.fd = -1;
            }
        }
    }
    const stopped_at = nowNs();
    for (conns) |*c| {
        if (c.fd < 0) continue;
        if (request_evidence) {
            if (c.connecting) {
                setup.outstanding += 1;
            } else if (c.request.active) {
                try request_trace.finish(&c.request, .outstanding, stopped_at, currentCpu(), .{});
            }
        }
        _ = linux.close(c.fd);
        c.fd = -1;
    }
    const elapsed_ns = if (request_evidence) duration_ns else stopped_at - t0;
    const el = @as(f64, @floatFromInt(elapsed_ns)) / 1e9;
    hist.sort();
    first.sort();
    steady.sort();
    out("rr conns={d} size={d}: {d:.0} req/s  p50={d:.0}us p99={d:.0}us p99.9={d:.0}us  errors={d}", .{
        nconns,
        size,
        @as(f64, @floatFromInt(if (request_evidence) window_completed else completed)) / el,
        hist.pct(0.50),
        hist.pct(0.99),
        hist.pct(0.999),
        errors,
    });
    if (request_evidence)
        out("rr-window duration:{d} cutoff:{d} stopped:{d} completed:{d} drain-completed:{d} drain-ns:{d} latency-cohort:all-admitted", .{
            duration_ns, deadline, stopped_at, window_completed, completed - window_completed, stopped_at -| deadline,
        });
    if (hist.dropped != 0 or first.dropped != 0 or steady.dropped != 0)
        out("rr-samples dropped:{d} whole:{d} first:{d} steady:{d}", .{
            hist.dropped + first.dropped + steady.dropped,
            hist.dropped,
            first.dropped,
            steady.dropped,
        });
    // The split, on its own line with colon-separated keys. Every rig
    // script harvests the line above with `sed 's/.*p99=\([0-9]*\)us.*/'`
    // and folds each matching line into a worst-of; `p99:` matches none of
    // those patterns, and there is no `req/s` here for the throughput sums
    // to pick up. A script that wants the split must ask for it by name.
    out("rr-split conns={d}: first n={d} p50:{d:.0}us p99:{d:.0}us max:{d:.0}us | steady n={d} p50:{d:.0}us p99:{d:.0}us p99.9:{d:.0}us max:{d:.0}us", .{
        nconns,
        first.n,
        first.pct(0.50),
        first.pct(0.99),
        first.max(),
        steady.n,
        steady.pct(0.50),
        steady.pct(0.99),
        steady.pct(0.999),
        steady.max(),
    });
    // The slow samples clustered in completion order, header first so a
    // reader knows how many cluster lines follow (issue #64; the doc on
    // `Slow`). Colon-separated keys, as on `rr-split` and for the same
    // reason: no rig script's harvest of `p99=`, `errors=` or `req/s`
    // matches here.
    const slow = slow_mem[0..slow_n];
    var clusters: usize = 0;
    var i: usize = 0;
    while (i < slow.len) : (i = clusterEnd(slow, i)) clusters += 1;
    out("rr-slow conns={d}: ge:{d}ms n:{d} dropped:{d} clusters:{d} listed:{d} gap:{d}ms", .{
        nconns,
        SLOW_NS / 1_000_000,
        slow.len,
        slow_dropped,
        clusters,
        clusters,
        SLOW_GAP_NS / 1_000_000,
    });
    // Per connection, the 1-based id of the last cluster it was counted
    // in (0: none yet), so a cluster's distinct-connection count is one
    // pass over it.
    const seen = try gpa.alloc(usize, nconns);
    @memset(seen, 0);
    var id: usize = 0;
    i = 0;
    while (i < slow.len) {
        const j = clusterEnd(slow, i);
        id += 1;
        var n_first: usize = 0;
        var distinct: usize = 0;
        var lo: u64 = std.math.maxInt(u64);
        var hi: u64 = 0;
        for (slow[i..j]) |s| {
            if (s.first) n_first += 1;
            if (seen[s.conn] != id) {
                seen[s.conn] = id;
                distinct += 1;
            }
            lo = @min(lo, s.lat);
            hi = @max(hi, s.lat);
        }
        const t_ms = (slow[i].at - t0) / 1_000_000;
        const mono_ms = slow[i].at / 1_000_000;
        const span_ms = (slow[j - 1].at - slow[i].at) / 1_000_000;
        if (j - i == 1) {
            out("rr-slow-cluster t:+{d}ms mono:{d}ms span:{d}ms n:1 first:{d} conn:{d} lat:{d:.1}ms", .{
                t_ms,
                mono_ms,
                span_ms,
                n_first,
                slow[i].conn,
                @as(f64, @floatFromInt(lo)) / 1e6,
            });
        } else {
            out("rr-slow-cluster t:+{d}ms mono:{d}ms span:{d}ms n:{d} first:{d} conns:{d} lat:{d:.1}-{d:.1}ms", .{
                t_ms,
                mono_ms,
                span_ms,
                j - i,
                n_first,
                distinct,
                @as(f64, @floatFromInt(lo)) / 1e6,
                @as(f64, @floatFromInt(hi)) / 1e6,
            });
        }
        i = j;
    }
    if (request_evidence) {
        if (schedule) |plan| out("rr-first-schedule policy:first-only-full-generations target:{d} generations:{d} slots:{d} planned:{d}", .{ plan.target, plan.generations, plan.slots, plan.planned });
        if (stale_events != 0) out("rr-stale-events count:{d}", .{stale_events});
        var output_buffer: [4096]u8 = undefined;
        var writer = std.Io.Writer{ .buffer = &output_buffer, .vtable = &.{ .drain = outputDrain } };
        try request_trace.emit(&writer, @intCast(linux.getpid()), setup);
        // The evidence is exported first; an observed integrity failure then
        // makes the armed run exit nonzero, distinct from an export failure.
        if (armed and request_trace.integrityFailures() != 0) return error.IntegrityFailure;
        if (stale_events != 0) return error.StaleGenerationEvent;
    }
}

// ---------------------------------------------------------------------------
// connection-setup burst (issue #52)
// ---------------------------------------------------------------------------
//
// `rr` opens every connection in one burst, and its first-exchange cohort
// (the `rr-split` line) showed zl4 completing all N first exchanges
// together, ~80 µs per connection on loopback, none before the batch. This
// mode isolates that shape: N connections, exactly one exchange each, then
// hold. With `stagger_us` > 0 the connects are issued that far apart while
// the earlier connections are serviced, so each first exchange sees a batch
// of about one — the pipelined regime — and its latency is the proxy's
// setup cost with no queue behind it. At stagger 0 it is the burst `rr`
// opens with. Nothing else is sent, so a proxy's CPU over this window (read
// by the rig from /proc/<pid>/task/*/schedstat) is its setup work.

const BurstConn = struct {
    fd: i32 = -1,
    sent: usize = 0,
    got: usize = 0,
    start: u64 = 0,
    connecting: bool = true,
    /// This connection's one exchange, ns; 0 until it completes.
    lat: u64 = 0,
};

/// This process's on-CPU time in ns, from /proc/self/schedstat; 0 if the
/// file is unavailable. The generator is single threaded, so the main
/// thread's figure is the process's.
fn selfCpuNs() u64 {
    const fd = linux.openat(linux.AT.FDCWD, "/proc/self/schedstat", .{ .ACCMODE = .RDONLY }, 0);
    if (linux.errno(fd) != .SUCCESS) return 0;
    defer _ = std.os.linux.close(@intCast(fd));
    var b: [128]u8 = undefined;
    const n = std.os.linux.read(@intCast(fd), &b, b.len);
    if (linux.errno(n) != .SUCCESS) return 0;
    var it = std.mem.tokenizeScalar(u8, b[0..n], ' ');
    const first = it.next() orelse return 0;
    return std.fmt.parseInt(u64, first, 10) catch 0;
}

/// epoll_wait with a nanosecond timeout (kernel 5.11+): a 100 µs stagger
/// cannot be paced by epoll_wait's millisecond one.
fn epollPwait2(ep: i32, events: [*]linux.epoll_event, ts: *const linux.timespec) usize {
    return health.epollPwait2(ep, events, MAX_EVENTS, ts);
}

fn runBurst(port: u16, nconns: usize, size: usize, stagger_us: u64, hold_secs: u64, gpa: std.mem.Allocator) !void {
    const conns = try gpa.alloc(BurstConn, nconns);
    @memset(conns, .{});
    var lat = Hist{ .samples = try gpa.alloc(u64, nconns) };
    const payload = try gpa.alloc(u8, size);
    @memset(payload, 'a');

    const ep: i32 = @intCast(linux.epoll_create1(0));
    var sa = addrOf(port);
    var events: [MAX_EVENTS]linux.epoll_event = undefined;

    const cpu0 = selfCpuNs();
    const t0 = nowNs();
    // The ramp, plus 30 s for the last exchange: a proxy that never answers
    // ends the run with `incomplete` > 0 rather than hanging the rig.
    const deadline = t0 + stagger_us * nconns * 1000 + 30_000_000_000;
    var opened: usize = 0;
    var done: usize = 0;
    var errors: u64 = 0;
    var first_done: u64 = 0;
    var last_done: u64 = 0;
    var last_connect: u64 = t0;

    defer health.snapshot(errors, done, nconns - done - errors);
    while (done + errors < nconns) {
        defer health.snapshot(errors, done, nconns - done - errors);
        var now = nowNs();
        if (now >= deadline) break;
        // Issue every connect that is due. At stagger 0 that is all of them
        // in one pass before any is serviced — the burst `rr` opens with.
        while (opened < nconns and now >= t0 + opened * stagger_us * 1000) {
            const c = &conns[opened];
            c.fd = tcpSocket();
            _ = linux.connect(c.fd, @ptrCast(&sa), @sizeOf(posix.sockaddr.in));
            epollAdd(ep, c.fd, EPOLLOUT, opened);
            opened += 1;
            now = nowNs();
            last_connect = now;
        }
        // Wait for I/O no longer than the next connect is away, or 200 ms
        // once every connect is out.
        var wait_ns: u64 = 200_000_000;
        if (opened < nconns) {
            const next = t0 + opened * stagger_us * 1000;
            wait_ns = if (next > now) next - now else 0;
        }
        const ts = linux.timespec{ .sec = @intCast(wait_ns / 1_000_000_000), .nsec = @intCast(wait_ns % 1_000_000_000) };
        const n = epollPwait2(ep, &events, &ts);
        if (linux.errno(n) == .NOSYS) die("epoll_pwait2 needs kernel 5.11+", .{});
        if (linux.errno(n) != .SUCCESS) continue;
        for (events[0..n]) |ev| {
            const idx: usize = @intCast(ev.data.u64);
            const c = &conns[idx];
            if (c.fd < 0) continue;
            if ((ev.events & (EPOLLERR | EPOLLHUP)) != 0) {
                errors += 1;
                _ = linux.close(c.fd);
                c.fd = -1;
                continue;
            }
            if (c.connecting) {
                // Timed from the moment the generator services the
                // writable event, not from the handshake itself: later
                // entries of one epoll batch start a little late. `rr`'s
                // first-exchange cohort uses the same clock, so the two
                // are comparable.
                c.connecting = false;
                c.start = nowNs();
            }
            while (c.sent < size) {
                const w = linux.write(c.fd, payload.ptr + c.sent, size - c.sent);
                const we = linux.errno(w);
                if (we == .AGAIN) break;
                if (we != .SUCCESS) {
                    errors += 1;
                    _ = linux.close(c.fd);
                    c.fd = -1;
                    break;
                }
                c.sent += w;
            }
            if (c.fd < 0) continue;
            if (c.sent < size) {
                epollMod(ep, c.fd, EPOLLOUT, idx);
                continue;
            }
            while (c.got < size) {
                const r = linux.read(c.fd, &buf, @min(buf.len, size - c.got));
                const re = linux.errno(r);
                if (re == .AGAIN) break;
                if (re != .SUCCESS or r == 0) {
                    errors += 1;
                    _ = linux.close(c.fd);
                    c.fd = -1;
                    break;
                }
                c.got += r;
            }
            if (c.fd < 0) continue;
            if (c.got < size) {
                epollMod(ep, c.fd, EPOLLIN, idx);
                continue;
            }
            const t = nowNs();
            c.lat = t - c.start;
            lat.add(c.lat);
            if (done == 0) first_done = t;
            last_done = t;
            done += 1;
            // Held open and silent from here: the proxy sees N idle
            // connections, not a close storm, while the rig reads its CPU.
            _ = linux.epoll_ctl(ep, linux.EPOLL.CTL_DEL, c.fd, null);
        }
    }
    const cpu_ms = @as(f64, @floatFromInt(selfCpuNs() -| cpu0)) / 1e6;
    // The five slowest connections, slowest first, as index@µs: a stall
    // that hits whichever connections arrive during it shows up as a cluster
    // of neighbouring indices, and where the clusters sit says what the
    // stall was.
    var slow_buf: [256]u8 = undefined;
    var slow_len: usize = 0;
    var picked: [5]usize = @splat(std.math.maxInt(usize));
    var k: usize = 0;
    while (k < 5) : (k += 1) {
        var best: usize = std.math.maxInt(usize);
        var best_lat: u64 = 0;
        for (conns, 0..) |c, i| {
            if (c.fd < 0 or c.connecting or c.lat == 0) continue;
            var taken = false;
            for (picked[0..k]) |p| taken = taken or p == i;
            if (taken) continue;
            if (c.lat > best_lat) {
                best_lat = c.lat;
                best = i;
            }
        }
        if (best == std.math.maxInt(usize)) break;
        picked[k] = best;
        const part = std.fmt.bufPrint(slow_buf[slow_len..], "{s}{d}@{d}", .{ if (k == 0) "" else ",", best, best_lat / 1000 }) catch break;
        slow_len += part.len;
    }
    const ms = struct {
        fn f(from: u64, to: u64) f64 {
            return if (to > from) @as(f64, @floatFromInt(to - from)) / 1e6 else 0;
        }
    }.f;
    lat.sort();
    // Colon keys, no `req/s`, no `p99=`: nothing another rig's sed harvests.
    // `wall` runs from the first connect() call, so at stagger 0 it includes
    // the generator's own connect loop (`last-connect`); `lat` does not.
    out("burst conns={d} size={d} stagger:{d}us: n={d} wall:{d:.1}ms first-done:{d:.1}ms last-connect:{d:.1}ms | lat min:{d:.0}us p50:{d:.0}us p99:{d:.0}us max:{d:.0}us | self-cpu:{d:.1}ms slowest:{s} errors={d} incomplete={d}", .{
        nconns,
        size,
        stagger_us,
        done,
        ms(t0, last_done),
        ms(t0, first_done),
        ms(t0, last_connect),
        lat.min(),
        lat.pct(0.50),
        lat.pct(0.99),
        lat.max(),
        cpu_ms,
        slow_buf[0..slow_len],
        errors,
        nconns - done - @as(usize, @intCast(errors)),
    });
    if (hold_secs > 0) {
        const hold = linux.timespec{ .sec = @intCast(hold_secs), .nsec = 0 };
        _ = linux.nanosleep(&hold, null);
    }
    for (conns) |c| {
        if (c.fd >= 0) _ = linux.close(c.fd);
    }
}

// ---------------------------------------------------------------------------
// bulk transfer
// ---------------------------------------------------------------------------

fn runBulk(port: u16, nconns: usize, total: usize, gpa: std.mem.Allocator) !void {
    const conns = try gpa.alloc(Conn, nconns);
    const chunk = try gpa.alloc(u8, 256 << 10);
    @memset(chunk, 'b');

    const ep: i32 = @intCast(linux.epoll_create1(0));
    var sa = addrOf(port);
    for (conns, 0..) |*c, i| {
        c.* = .{ .fd = tcpSocket() };
        _ = linux.connect(c.fd, @ptrCast(&sa), @sizeOf(posix.sockaddr.in));
        epollAdd(ep, c.fd, EPOLLIN | EPOLLOUT, i);
    }

    var events: [MAX_EVENTS]linux.epoll_event = undefined;
    var done: usize = 0;
    const t0 = nowNs();
    var errors: u64 = 0;

    defer health.snapshot(errors, done -| errors, nconns - done);
    while (done < nconns) {
        defer health.snapshot(errors, done -| errors, nconns - done);
        const n = linux.epoll_wait(ep, &events, MAX_EVENTS, 1000);
        if (linux.errno(n) != .SUCCESS) continue;
        if (n == 0 and nowNs() - t0 > 120_000_000_000) break;
        for (events[0..n]) |ev| {
            const idx: usize = @intCast(ev.data.u64);
            const c = &conns[idx];
            if (c.fd < 0) continue;
            if ((ev.events & (EPOLLERR | EPOLLHUP)) != 0) {
                errors += 1;
                _ = linux.close(c.fd);
                c.fd = -1;
                done += 1;
                continue;
            }
            if ((ev.events & EPOLLOUT) != 0) {
                while (c.sent < total) {
                    const want = @min(chunk.len, total - c.sent);
                    const w = linux.write(c.fd, chunk.ptr, want);
                    const we = linux.errno(w);
                    if (we == .AGAIN) break;
                    if (we != .SUCCESS) break;
                    c.sent += w;
                }
            }
            if ((ev.events & EPOLLIN) != 0) {
                while (c.got < total) {
                    const r = linux.read(c.fd, &buf, @min(buf.len, total - c.got));
                    const re = linux.errno(r);
                    if (re == .AGAIN) break;
                    if (re != .SUCCESS or r == 0) {
                        errors += 1;
                        break;
                    }
                    c.got += r;
                }
            }
            if (c.got >= total) {
                _ = linux.close(c.fd);
                c.fd = -1;
                done += 1;
            } else {
                const want: u32 = EPOLLIN | (if (c.sent < total) EPOLLOUT else 0);
                epollMod(ep, c.fd, want, idx);
            }
        }
    }
    const el = @as(f64, @floatFromInt(nowNs() - t0)) / 1e9;
    const bytes = @as(f64, @floatFromInt(total * nconns * 2));
    out("bulk conns={d} bytes={d}: {d:.0} MB/s relayed in {d:.2}s  errors={d}", .{
        nconns, total, bytes / el / 1e6, el, errors,
    });
}

// ---------------------------------------------------------------------------
// connection churn
// ---------------------------------------------------------------------------

fn runChurn(port: u16, parallel: usize, secs: u64, gpa: std.mem.Allocator) !void {
    const conns = try gpa.alloc(Conn, parallel);
    const hist_mem = try gpa.alloc(u64, MAX_SAMPLES);
    var hist = Hist{ .samples = hist_mem };
    const msg = "ping";

    const ep: i32 = @intCast(linux.epoll_create1(0));
    var sa = addrOf(port);
    for (conns, 0..) |*c, i| {
        c.* = .{ .fd = tcpSocket(), .start = nowNs() };
        _ = linux.connect(c.fd, @ptrCast(&sa), @sizeOf(posix.sockaddr.in));
        epollAdd(ep, c.fd, EPOLLOUT, i);
    }

    var events: [MAX_EVENTS]linux.epoll_event = undefined;
    const deadline = nowNs() + secs * 1_000_000_000;
    var completed: u64 = 0;
    var errors: u64 = 0;
    const t0 = nowNs();

    defer health.snapshot(errors, completed, parallel);
    while (nowNs() < deadline) {
        defer health.snapshot(errors, completed, parallel);
        const n = linux.epoll_wait(ep, &events, MAX_EVENTS, 200);
        if (linux.errno(n) != .SUCCESS) continue;
        for (events[0..n]) |ev| {
            const idx: usize = @intCast(ev.data.u64);
            const c = &conns[idx];
            if (c.fd < 0) continue;
            var failed = (ev.events & (EPOLLERR | EPOLLHUP)) != 0;
            if (!failed and c.sent == 0) {
                const w = linux.write(c.fd, msg.ptr, msg.len);
                if (linux.errno(w) == .SUCCESS) {
                    c.sent = w;
                    epollMod(ep, c.fd, EPOLLIN, idx);
                    continue;
                } else if (linux.errno(w) == .AGAIN) {
                    continue;
                } else failed = true;
            }
            if (!failed) {
                const r = linux.read(c.fd, &buf, buf.len);
                if (linux.errno(r) == .AGAIN) continue;
                if (linux.errno(r) != .SUCCESS or r == 0) failed = true else {
                    hist.add(nowNs() - c.start);
                    completed += 1;
                }
            }
            if (failed) errors += 1;
            _ = linux.epoll_ctl(ep, linux.EPOLL.CTL_DEL, c.fd, null);
            _ = linux.close(c.fd);
            // start the next connection in this slot
            c.* = .{ .fd = tcpSocket(), .start = nowNs() };
            _ = linux.connect(c.fd, @ptrCast(&sa), @sizeOf(posix.sockaddr.in));
            epollAdd(ep, c.fd, EPOLLOUT, idx);
        }
    }
    const el = @as(f64, @floatFromInt(nowNs() - t0)) / 1e9;
    hist.sort();
    out("churn parallel={d}: {d:.0} conn/s  p50={d:.0}us p99={d:.0}us  errors={d}", .{
        parallel, @as(f64, @floatFromInt(completed)) / el, hist.pct(0.50), hist.pct(0.99), errors,
    });
    if (hist.dropped != 0)
        out("churn-samples dropped:{d}", .{hist.dropped});
}

// ---------------------------------------------------------------------------
// idle connection holding (memory scaling)
// ---------------------------------------------------------------------------

fn runIdle(port: u16, nconns: usize, gpa: std.mem.Allocator) !void {
    const fds = try gpa.alloc(i32, nconns);
    var sa = addrOf(port);
    var opened: usize = 0;
    for (fds) |*fd| {
        fd.* = tcpSocket();
        const rc = linux.connect(fd.*, @ptrCast(&sa), @sizeOf(posix.sockaddr.in));
        const e = linux.errno(rc);
        if (e != .SUCCESS and e != .INPROGRESS and e != .AGAIN) break;
        opened += 1;
        health.pending(opened);
        if (opened % 500 == 0) {
            var ts = linux.timespec{ .sec = 0, .nsec = 20_000_000 };
            var rem: linux.timespec = undefined;
            _ = linux.nanosleep(&ts, &rem);
        }
    }
    // Let every connection settle, and let the proxy finish its upstream connects.
    var ts = linux.timespec{ .sec = 3, .nsec = 0 };
    var rem: linux.timespec = undefined;
    _ = linux.nanosleep(&ts, &rem);
    health.event("state", "idle_hold_connects_unverified");
    out("idle: {d} connections held", .{opened});
    // Hold until killed.
    while (true) {
        ts = .{ .sec = 3600, .nsec = 0 };
        _ = linux.nanosleep(&ts, &rem);
    }
}

// ---------------------------------------------------------------------------
// closed-window zero-copy slot fixture (issue #72)
// ---------------------------------------------------------------------------

fn runZcSlots(port: u16, bursts: usize) void {
    const rcvbuf = 4096;
    const prefill = 12 << 10; // Below the fixture listener's 16 KiB threshold.
    const burst = 32 << 10;

    const fd = tcpSocket();
    defer _ = linux.close(fd);
    setIntOpt(fd, linux.SOL.SOCKET, linux.SO.RCVBUF, rcvbuf);
    setIntOpt(fd, linux.IPPROTO.TCP, linux.TCP.WINDOW_CLAMP, rcvbuf);
    connectReady(fd, port);

    var payload: [burst]u8 = @splat('z');
    writeAll(fd, payload[0..prefill]);
    // The tiny advertised window must close before any eligible echo arrives.
    sleepMs(250);

    for (0..bursts) |_| {
        writeAll(fd, &payload);
        // Pacing keeps the whole fixture from becoming one backlog arrival;
        // TCP segmentation still decides the relay send boundaries. The
        // closed window keeps notifications owed across those decisions.
        sleepMs(10);
    }
    sleepMs(500);

    const effective_rcvbuf = getIntOpt(fd, linux.SOL.SOCKET, linux.SO.RCVBUF);
    const effective_clamp = getIntOpt(fd, linux.IPPROTO.TCP, linux.TCP.WINDOW_CLAMP);
    out("zcslots prefill={d} burst={d} bursts={d} rcvbuf={d} window_clamp={d}", .{
        prefill, burst, bursts, effective_rcvbuf, effective_clamp,
    });

    const linger = extern struct { onoff: i32, linger: i32 }{ .onoff = 1, .linger = 0 };
    _ = linux.setsockopt(fd, linux.SOL.SOCKET, linux.SO.LINGER, @ptrCast(&linger), @sizeOf(@TypeOf(linger)));
}

// ---------------------------------------------------------------------------
// slow reader — the zero-copy defect rig (issues #20, #21, #24)
// ---------------------------------------------------------------------------
//
// Each connection writes `total` bytes of a position-dependent pattern and
// verifies the echo byte-for-byte, so any buffer-reuse corruption in the
// proxy (issue #24) is caught at the exact offset, not inferred from counts.
// After `PRE` bytes of echo have been read, the connection stops reading for
// `stall_ms` while the writes continue — the shape that pins the proxy's
// zero-copy slots (notifications wait on a receiver that is not draining)
// and backs its buffers up against `recv_high`. What happens when the stall
// ends is the experiment:
//
//   fin   resume reading, verify to the end, close cleanly — the #20/#24
//         measurement run.
//   rst   SO_LINGER(0) close mid-stall — the abortive-teardown arm of #21.
//   hold  never read and never close, until this process is killed — the
//         silent-peer arm of #21: the proxy's idle timeout will try to tear
//         the connection down while a zero-copy send it cannot cancel is
//         still in flight.

const End = enum { fin, rst, hold };

const SlowConn = struct {
    fd: i32 = -1,
    sent: usize = 0,
    got: usize = 0,
    /// 0 while pre-stall; set when `PRE` bytes have been read.
    stall_until: u64 = 0,
    resumed: bool = false,
    held: bool = false,
    corrupt: u64 = 0,
    first_bad: u64 = std.math.maxInt(u64),
    /// The first corrupt bytes as received, for source identification: the
    /// pattern is invertible, so whatever stream the bytes actually belong
    /// to can be named rather than guessed at.
    bad_actual: [32]u8 = undefined,
    bad_len: usize = 0,

    inline fn reading(c: *const SlowConn) bool {
        return c.stall_until == 0 or c.resumed;
    }
};

/// Name the source of a corrupt region: brute-match the captured bytes
/// against every connection's pattern at every offset. A 16-byte match is
/// conclusive (collision odds are negligible against ~10^8 candidates).
fn classifyBad(conns: []SlowConn, total: usize, victim: usize) void {
    const c = &conns[victim];
    if (c.bad_len < 16) return;
    var seed: usize = 0;
    while (seed < conns.len) : (seed += 1) {
        var o: usize = 0;
        while (o + 16 <= total) : (o += 1) {
            if (c.bad_actual[0] != pat(seed, o)) continue;
            var j: usize = 1;
            while (j < 16) : (j += 1) {
                if (c.bad_actual[j] != pat(seed, o + j)) break;
            }
            if (j == 16) {
                out("slowread corrupt-id: conn {d} at {d} carries conn {d}'s bytes for offset {d} (delta {d})", .{
                    victim,                                                  c.first_bad, seed, o,
                    @as(i64, @intCast(o)) - @as(i64, @intCast(c.first_bad)),
                });
                return;
            }
        }
    }
    out("slowread corrupt-id: conn {d} at {d} carries bytes matching no connection's pattern", .{ victim, c.first_bad });
}

fn failConn(c: *SlowConn, errors: *u64, done: *usize) void {
    errors.* += 1;
    health.failure("workload");
    _ = linux.close(c.fd);
    c.fd = -1;
    done.* += 1;
}

/// Position-dependent, connection-dependent byte: corruption from a reused
/// buffer or a crossed stream cannot reproduce it by accident.
inline fn pat(seed: usize, off: usize) u8 {
    return @truncate((off *% 131) ^ (off >> 13) ^ (seed *% 251));
}

fn runSlowread(port: u16, nconns: usize, total: usize, stall_ms: u64, end: End, gpa: std.mem.Allocator, reader_paused: ?@import("reader_pause.zig").Options) !void {
    if (end == .fin) {
        var storage: [4096]u8 = undefined;
        var writer = std.Io.Writer{ .buffer = &storage, .vtable = &.{ .drain = outputDrain } };
        if (health.active != null) return @import("fin_backend.zig").runClient(addrOf(port), .{ .connections = nconns, .bytes = total, .pause_ms = stall_ms }, gpa, &writer, reader_paused);
        return finLinux.run(addrOf(port), .{ .connections = nconns, .bytes = total, .pause_ms = stall_ms }, gpa, &writer);
    }
    const PRE: usize = 128 << 10;
    if (total <= PRE) die("slowread bytes must exceed the {d}-byte pre-stall read", .{PRE});
    const conns = try gpa.alloc(SlowConn, nconns);
    const chunk = try gpa.alloc(u8, 256 << 10);

    const ep: i32 = @intCast(linux.epoll_create1(0));
    var sa = addrOf(port);
    for (conns, 0..) |*c, i| {
        c.* = .{ .fd = tcpSocket() };
        _ = linux.connect(c.fd, @ptrCast(&sa), @sizeOf(posix.sockaddr.in));
        epollAdd(ep, c.fd, EPOLLIN | EPOLLOUT, i);
    }

    var events: [MAX_EVENTS]linux.epoll_event = undefined;
    var errors: u64 = 0;
    var done: usize = 0;
    var held: usize = 0;
    var announced = false;
    const t0 = nowNs();
    var last_beat = t0;
    // Safety net so a wedged run cannot hang CI; `hold` legitimately blocks
    // and is expected to be killed by its driver well before this.
    const deadline = t0 + 300 * 1_000_000_000;

    defer health.snapshot(errors, done -| errors, nconns - done);
    while (done < nconns) {
        defer health.snapshot(errors, done -| errors, nconns - done);
        const now = nowNs();
        if (now > deadline) {
            errors += nconns - done;
            out("slowread: deadline hit with {d}/{d} unfinished", .{ nconns - done, nconns });
            break;
        }
        // Once-a-second aggregate heartbeat: where the state machine actually
        // is, so a silent run is diagnosable from its log alone.
        if (now - last_beat >= 1_000_000_000) {
            last_beat = now;
            var sent: usize = 0;
            var got: usize = 0;
            var stalled: usize = 0;
            for (conns) |*c| {
                sent += c.sent;
                got += c.got;
                if (c.fd >= 0 and !c.held and !c.resumed and c.stall_until != 0) stalled += 1;
            }
            out("slowread t={d}s sent={d} got={d} stalled={d} held={d} done={d} errors={d}", .{
                (now - t0) / 1_000_000_000, sent, got, stalled, held, done, errors,
            });
        }
        // Announce once every connection has reached an end state — held, or
        // dead. Requiring all of them to hold was wrong: a connection whose
        // stream the proxy freezes below PRE (seen live: upstream zero-copy
        // pins backpressuring the whole pipeline) never stalls, and the
        // experiment on the ones that did hold is still the experiment.
        if (end == .hold and !announced and held > 0 and held + done == nconns) {
            announced = true;
            out("slowread holding {d} conns", .{held});
        }

        // Stall expiry is time-driven, not event-driven.
        for (conns, 0..) |*c, i| {
            if (c.fd < 0 or c.held or c.resumed or c.stall_until == 0) continue;
            if (now < c.stall_until) continue;
            switch (end) {
                .fin => {
                    c.resumed = true;
                    rearm(ep, c, i, total);
                },
                .rst => {
                    const lg = extern struct { onoff: i32, linger: i32 }{ .onoff = 1, .linger = 0 };
                    _ = linux.setsockopt(c.fd, linux.SOL.SOCKET, linux.SO.LINGER, @ptrCast(&lg), @sizeOf(@TypeOf(lg)));
                    _ = linux.close(c.fd);
                    c.fd = -1;
                    done += 1;
                    health.event("state", "intentional_reset");
                },
                .hold => {
                    c.held = true;
                    held += 1;
                    health.event("state", "intentional_hold");
                    // Deleted, not masked to 0: EPOLLERR/EPOLLHUP are
                    // delivered regardless of the mask, so once the proxy
                    // reaps the connection a masked fd would busy-spin the
                    // wait loop for the rest of the hold.
                    _ = linux.epoll_ctl(ep, linux.EPOLL.CTL_DEL, c.fd, null);
                },
            }
        }

        const n = linux.epoll_wait(ep, &events, MAX_EVENTS, 50);
        if (linux.errno(n) != .SUCCESS) continue;
        for (events[0..n]) |ev| {
            const idx: usize = @intCast(ev.data.u64);
            const c = &conns[idx];
            if (c.fd < 0 or c.held) continue;
            if ((ev.events & (EPOLLERR | EPOLLHUP)) != 0) {
                failConn(c, &errors, &done);
                continue;
            }
            if ((ev.events & EPOLLOUT) != 0) {
                while (c.sent < total) {
                    const want = @min(chunk.len, total - c.sent);
                    for (chunk[0..want], 0..) |*b, j| b.* = pat(idx, c.sent + j);
                    const w = linux.write(c.fd, chunk.ptr, want);
                    const we = linux.errno(w);
                    if (we == .AGAIN) break;
                    if (we != .SUCCESS) {
                        failConn(c, &errors, &done);
                        break;
                    }
                    c.sent += w;
                }
                if (c.fd < 0) continue;
            }
            if (c.reading() and (ev.events & EPOLLIN) != 0) {
                while (c.got < total) {
                    const r = linux.read(c.fd, &buf, @min(buf.len, total - c.got));
                    const re = linux.errno(r);
                    if (re == .AGAIN) break;
                    if (re != .SUCCESS or r == 0) {
                        failConn(c, &errors, &done);
                        break;
                    }
                    for (buf[0..r], 0..) |b, j| {
                        if (b != pat(idx, c.got + j)) {
                            c.corrupt += 1;
                            if (c.first_bad == std.math.maxInt(u64)) {
                                health.failure("corruption");
                                c.first_bad = c.got + j;
                                const take = @min(@as(usize, 32), r - j);
                                @memcpy(c.bad_actual[0..take], buf[j..][0..take]);
                                c.bad_len = take;
                            }
                        }
                    }
                    c.got += r;
                    if (c.stall_until == 0 and c.got >= PRE) {
                        c.stall_until = nowNs() + stall_ms * 1_000_000;
                        health.event("state", "intentional_read_pause");
                        break;
                    }
                }
                if (c.fd < 0) continue;
            }
            if (c.resumed and c.got >= total) {
                _ = linux.close(c.fd);
                c.fd = -1;
                done += 1;
                continue;
            }
            rearm(ep, c, idx, total);
        }
    }

    var corrupt: u64 = 0;
    var first_bad: u64 = std.math.maxInt(u64);
    var verified: u64 = 0;
    for (conns, 0..) |*c, ci| {
        corrupt += c.corrupt;
        verified += c.got;
        if (c.first_bad < first_bad) first_bad = c.first_bad;
        if (c.corrupt > 0) classifyBad(conns, total, ci);
    }
    const el = @as(f64, @floatFromInt(nowNs() - t0)) / 1e9;
    out("slowread conns={d} bytes={d} mode={s}: verified={d} corrupt={d} first_bad={d} errors={d} in {d:.2}s", .{
        nconns,                                                  total,  @tagName(end), verified, corrupt,
        if (first_bad == std.math.maxInt(u64)) 0 else first_bad, errors, el,
    });
}

fn rearm(ep: i32, c: *SlowConn, idx: usize, total: usize) void {
    var mask: u32 = 0;
    if (c.reading() and c.got < total) mask |= EPOLLIN;
    if (c.sent < total) mask |= EPOLLOUT;
    epollMod(ep, c.fd, mask, idx);
}

// ---------------------------------------------------------------------------

test "latency samples retain u64 values and report overflow" {
    var storage: [1]u64 = undefined;
    var hist = Hist{ .samples = &storage };
    const large = @as(u64, std.math.maxInt(u32)) + 1;
    hist.add(large);
    hist.add(7);
    try std.testing.expectEqual(@as(usize, 1), hist.n);
    try std.testing.expectEqual(@as(u64, 1), hist.dropped);
    try std.testing.expectEqual(large, hist.samples[0]);
}

test "portable FIN regressions" {
    std.testing.refAllDecls(fin);
}

test "Linux FIN socketpair production pump positive and negative peers" {
    if (@import("builtin").os.tag != .linux) return error.SkipZigTest;
    inline for (std.meta.tags(finLinux.Peer)) |peer| try finLinux.fixture(false, peer);
}

test "Linux FIN ephemeral TCP production pump positive and negative peers" {
    if (@import("builtin").os.tag != .linux) return error.SkipZigTest;
    inline for (std.meta.tags(finLinux.Peer)) |peer| try finLinux.fixture(true, peer);
}

test "portable request evidence regressions" {
    std.testing.refAllDecls(requestEvidence);
}

test "steady timing and accounting precede writable readiness" {
    var storage: [2]RequestRecord = undefined;
    var trace = RequestTrace{ .rows = &storage, .size = 64, .run_cutoff_ns = 1000 };
    var c = Conn{};
    try std.testing.expect(try beginRequest(&trace, &c, 4, 100));
    try trace.finish(&c.request, .completed, 150, -1, .{});
    c.reqs += 1;
    try std.testing.expect(try beginRequest(&trace, &c, 4, 151));
    try std.testing.expectEqual(@as(u64, 151), c.start);
    try std.testing.expectEqual(@as(u64, 2), trace.started);
    try std.testing.expect(c.request.active);
    try trace.finish(&c.request, .completed, 250, -1, .{});
    try std.testing.expectEqual(@as(u64, 99), storage[1].latency_ns);
    try std.testing.expect(!storage[1].first);
    try std.testing.expect(!try beginRequest(&trace, &c, 4, 1000));

    var disabled = RequestTrace{ .rows = &.{}, .size = 1, .run_cutoff_ns = 0 };
    try std.testing.expect(try beginRequest(&disabled, &c, 4, 2000));
    try std.testing.expectEqual(@as(u64, 2000), c.start);
    try std.testing.expectEqual(@as(u64, 0), disabled.started);
}

const ArgList = struct {
    items: []const []const u8,
    index: usize = 0,
    fn next(self: *ArgList) ?[]const u8 {
        if (self.index == self.items.len) return null;
        self.index += 1;
        return self.items[self.index - 1];
    }
};

fn parseArgs(items: []const []const u8) !RrOptions {
    var list = ArgList{ .items = items };
    return parseRrOptions(&list);
}

const RUN_ID_TEXT = "0123456789abcdef0123456789abcdef";

test "ordinary rr options never arm verification" {
    const plain = try parseArgs(&.{});
    try std.testing.expect(!plain.request_evidence);
    try std.testing.expect(!plain.armed());
    try std.testing.expect(plain.payload_run_id == null);
    const evidence = try parseArgs(&.{ "--generator-id", "1", "--backend-id", "2", "--request-evidence" });
    try std.testing.expect(evidence.request_evidence);
    try std.testing.expect(!evidence.armed());
    try std.testing.expectEqual(@as(?u32, 1), evidence.generator);
    try std.testing.expectEqual(@as(?u32, 2), evidence.backend);
}

test "verification is armed only by the complete explicit option set" {
    const armed = try parseArgs(&.{ "--request-evidence", "--verify-payload", "--payload-run-id", RUN_ID_TEXT, "--generator-id", "3", "--backend-id", "4" });
    try std.testing.expect(armed.armed());
    try std.testing.expectEqualSlices(u8, &(try requestPayload.parseRunId(RUN_ID_TEXT)), &armed.payload_run_id.?);
    try std.testing.expectError(error.VerifyRequiresEvidence, parseArgs(&.{ "--verify-payload", "--payload-run-id", RUN_ID_TEXT }));
    try std.testing.expectError(error.VerifyRequiresRunId, parseArgs(&.{ "--request-evidence", "--verify-payload", "--generator-id", "3", "--backend-id", "4" }));
    try std.testing.expectError(error.RunIdRequiresVerify, parseArgs(&.{ "--request-evidence", "--payload-run-id", RUN_ID_TEXT, "--generator-id", "3", "--backend-id", "4" }));
    try std.testing.expectError(error.EvidenceRequiresIds, parseArgs(&.{ "--request-evidence", "--verify-payload", "--payload-run-id", RUN_ID_TEXT, "--generator-id", "3" }));
    try std.testing.expectError(error.EvidenceRequiresIds, parseArgs(&.{"--request-evidence"}));
    try std.testing.expectError(error.InvalidRunId, parseArgs(&.{ "--request-evidence", "--verify-payload", "--payload-run-id", "abc", "--generator-id", "3", "--backend-id", "4" }));
    try std.testing.expectError(error.PayloadRunIdRequiresHex, parseArgs(&.{ "--request-evidence", "--verify-payload", "--payload-run-id" }));
    try std.testing.expectError(error.GeneratorIdRequiresInteger, parseArgs(&.{"--generator-id"}));
    try std.testing.expectError(error.BadBackendId, parseArgs(&.{ "--backend-id", "x" }));
    try std.testing.expectError(error.UnknownRrOption, parseArgs(&.{"--verify"}));
    // Shape errors are rejected before any socket exists.
    var opts = armed;
    opts.request_evidence = false;
    try std.testing.expectError(error.VerifyRequiresEvidence, runRr(1, 1, 64, 1, opts, std.testing.allocator));
    try std.testing.expectError(error.UnsupportedEvidenceShape, runRr(1, 1, 4096, 1, armed, std.testing.allocator));
    try std.testing.expectError(error.UnsupportedEvidenceShape, runRr(1, 1, 65, 1, armed, std.testing.allocator));
}

fn armedTrace(rows: []RequestRecord, size: usize) RequestTrace {
    return .{
        .rows = rows,
        .size = size,
        .run_cutoff_ns = 1_000_000_000_000,
        .generator = 9,
        .backend = 1,
        .verify = .{ .run_id = requestPayload.parseRunId(RUN_ID_TEXT) catch unreachable },
    };
}

test "admission assigns wire identity and fills the payload once per request" {
    var rows: [4]RequestRecord = undefined;
    var trace = armedTrace(&rows, 64);
    var storage: [64]u8 = undefined;
    var c = Conn{ .payload = &storage };
    try std.testing.expect(try admitRequest(&trace, &c, 5, 10));
    try std.testing.expectEqual(@as(u64, 1), c.sequence);
    try std.testing.expectEqual(@as(u64, 1), c.request.sequence);
    try std.testing.expectEqual(@as(u64, 1), c.request.generation);
    var expected: [64]u8 = undefined;
    try requestPayload.fill(&expected, .{ .run_id = trace.verify.?.run_id, .generator = 9, .connection = 5, .generation = 1, .sequence = 1, .length = 64 });
    try std.testing.expectEqualSlices(u8, &expected, c.payload);
    try std.testing.expectEqual(c.payload.ptr, c.verifier.expected.ptr);
    // A verified response completes; the next admission changes the sequence
    // and therefore the bytes, so the previous echo is stale.
    try std.testing.expectEqual(requestPayload.Outcome.complete, c.verifier.feed(&expected));
    c.got = 64;
    c.sent = 64;
    try trace.finishObserved(&c.request, .completed, 20, -1, .{}, progressOf(&c));
    c.reqs += 1;
    try std.testing.expect(try admitRequest(&trace, &c, 5, 21));
    try std.testing.expectEqual(@as(u64, 2), c.request.sequence);
    try std.testing.expect(!std.mem.eql(u8, &expected, c.payload));
    try std.testing.expectEqual(@as(usize, 0), c.verifier.verified);
    try std.testing.expectEqual(requestPayload.Outcome.mismatch, c.verifier.feed(&expected));
    try std.testing.expectEqual(@as(u64, 40), c.verifier.mismatch.?.offset);
    c.got = 64;
    try trace.finishObserved(&c.request, .failed, 25, -1, .{ .kind = .payload_mismatch }, progressOf(&c));
    try std.testing.expectEqual(requestEvidence.Integrity.verified, rows[0].integrity);
    try std.testing.expectEqual(requestEvidence.Integrity.mismatch, rows[1].integrity);
    try std.testing.expectEqual(@as(u64, 40), rows[1].progress.verified);
    try std.testing.expectEqual(@as(u64, 1), trace.completed);
    try std.testing.expectEqual(@as(u64, 1), trace.mismatches);
    // Sequence overflow is an error, not a wrap.
    c.reqs += 1;
    c.sequence = std.math.maxInt(u64);
    try std.testing.expectError(error.Overflow, admitRequest(&trace, &c, 5, 30));
    // Admission past the cutoff neither assigns identity nor fills anything.
    var late = Conn{ .payload = &storage };
    try std.testing.expect(!try admitRequest(&trace, &late, 5, trace.run_cutoff_ns));
    try std.testing.expectEqual(@as(u64, 0), late.sequence);
}

test "unarmed admission leaves the verifier and identity untouched" {
    var rows: [1]RequestRecord = undefined;
    var trace = RequestTrace{ .rows = &rows, .size = 64, .run_cutoff_ns = 1000 };
    var c = Conn{};
    try std.testing.expect(try admitRequest(&trace, &c, 0, 1));
    try std.testing.expectEqual(@as(u64, 0), c.sequence);
    try std.testing.expectEqual(@as(u64, 0), c.request.sequence);
    try std.testing.expectEqual(@as(usize, 0), c.payload.len);
    try std.testing.expectEqual(@as(usize, 0), c.verifier.expected.len);
    try std.testing.expectError(error.NotArmed, armRequest(&trace, &c, 0));
    var disabled = RequestTrace{ .rows = &.{}, .size = 64, .run_cutoff_ns = 0 };
    var d = Conn{};
    try std.testing.expect(try admitRequest(&disabled, &d, 0, 5));
    try std.testing.expectEqual(@as(u64, 0), d.sequence);
}

// Linux: the armed read phase over a real nonblocking stream socket pair.

const Pair = struct {
    client: Conn,
    peer: i32,
    storage: [64]u8 = undefined,

    fn open() !Pair {
        var fds: [2]i32 = undefined;
        if (linux.errno(linux.socketpair(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC, 0, &fds)) != .SUCCESS)
            return error.SocketPairFailed;
        return .{ .client = .{ .fd = fds[0] }, .peer = fds[1] };
    }

    fn close(self: *Pair) void {
        if (self.client.fd >= 0) _ = linux.close(self.client.fd);
        self.closePeer();
        self.client.fd = -1;
    }

    fn closePeer(self: *Pair) void {
        if (self.peer >= 0) _ = linux.close(self.peer);
        self.peer = -1;
    }

    fn peerWrite(self: *Pair, bytes: []const u8) !void {
        const n = linux.write(self.peer, bytes.ptr, bytes.len);
        if (linux.errno(n) != .SUCCESS or n != bytes.len) return error.PeerWriteFailed;
    }

    fn peerReadAll(self: *Pair, into: []u8) !void {
        var got: usize = 0;
        while (got < into.len) {
            const n = linux.read(self.peer, into.ptr + got, into.len - got);
            if (linux.errno(n) != .SUCCESS or n == 0) return error.PeerReadFailed;
            got += n;
        }
    }

    fn arm(self: *Pair, trace: *RequestTrace) !void {
        self.client.payload = &self.storage;
        try std.testing.expect(try admitRequest(trace, &self.client, 2, 1));
    }
};

const FAR: u64 = std.math.maxInt(u64);

test "linux: a correct echo completes only once every byte is verified" {
    if (@import("builtin").os.tag != .linux) return error.SkipZigTest;
    var rows: [1]RequestRecord = undefined;
    var trace = armedTrace(&rows, 64);
    var pair = try Pair.open();
    defer pair.close();
    try pair.arm(&trace);
    // Nothing queued: pending, nothing consumed.
    try std.testing.expectEqual(ReadOutcome.pending, readVerified(&pair.client, FAR));
    try std.testing.expectEqual(@as(usize, 0), pair.client.got);
    // The request travels the socket unchanged; the echo arrives fragmented.
    var echoed: [64]u8 = undefined;
    const written = linux.write(pair.client.fd, pair.client.payload.ptr, 64);
    if (written != 64) return error.ClientWriteFailed;
    pair.client.sent = written;
    try pair.peerReadAll(&echoed);
    try std.testing.expectEqualSlices(u8, pair.client.payload, &echoed);
    try pair.peerWrite(echoed[0..1]);
    try std.testing.expectEqual(ReadOutcome.pending, readVerified(&pair.client, FAR));
    try std.testing.expectEqual(@as(usize, 1), pair.client.got);
    try std.testing.expectEqual(@as(usize, 1), pair.client.verifier.verified);
    try pair.peerWrite(echoed[1..40]);
    try std.testing.expectEqual(ReadOutcome.pending, readVerified(&pair.client, FAR));
    try std.testing.expect(!pair.client.verifier.complete());
    try pair.peerWrite(echoed[40..]);
    try std.testing.expectEqual(ReadOutcome.complete, readVerified(&pair.client, FAR));
    try std.testing.expect(pair.client.verifier.complete());
    try std.testing.expectEqual(@as(usize, 64), pair.client.got);
    try std.testing.expectEqual(@as(usize, 64), pair.client.sent);
    try trace.finishObserved(&pair.client.request, .completed, 50, -1, .{}, progressOf(&pair.client));
    try std.testing.expectEqual(requestEvidence.Integrity.verified, rows[0].integrity);
    try std.testing.expectEqual(@as(u64, 64), rows[0].progress.verified);
}

test "linux: a corrupt echo is a mismatch at its offset and never a completion" {
    if (@import("builtin").os.tag != .linux) return error.SkipZigTest;
    var rows: [1]RequestRecord = undefined;
    var trace = armedTrace(&rows, 64);
    var pair = try Pair.open();
    defer pair.close();
    try pair.arm(&trace);
    var corrupt: [64]u8 = undefined;
    @memcpy(&corrupt, pair.client.payload);
    corrupt[63] ^= 0x40;
    try pair.peerWrite(corrupt[0..50]);
    try std.testing.expectEqual(ReadOutcome.pending, readVerified(&pair.client, FAR));
    try pair.peerWrite(corrupt[50..]);
    try std.testing.expectEqual(ReadOutcome.mismatch, readVerified(&pair.client, FAR));
    try std.testing.expectEqual(@as(u64, 63), pair.client.verifier.mismatch.?.offset);
    try std.testing.expectEqual(@as(usize, 63), pair.client.verifier.verified);
    try std.testing.expectEqual(@as(usize, 64), pair.client.got);
    try std.testing.expect(!pair.client.verifier.complete());
    try recordRequestFailure(&trace, &pair.client, .{ .kind = .payload_mismatch });
    try std.testing.expectEqual(requestEvidence.Integrity.mismatch, rows[0].integrity);
    try std.testing.expectEqual(@as(u64, 0), trace.completed);
    try std.testing.expectEqual(@as(u64, 1), trace.mismatches);
}

test "linux: bytes beyond the response are excess whether they arrive with it or are already queued" {
    if (@import("builtin").os.tag != .linux) return error.SkipZigTest;
    var rows: [2]RequestRecord = undefined;
    var trace = armedTrace(&rows, 64);
    // Excess inside the completing read: the read is not clipped to the response.
    {
        var pair = try Pair.open();
        defer pair.close();
        try pair.arm(&trace);
        var over: [67]u8 = undefined;
        @memcpy(over[0..64], pair.client.payload);
        @memset(over[64..], 'Z');
        try pair.peerWrite(&over);
        const outcome = readVerified(&pair.client, FAR);
        try std.testing.expectEqual(ReadOutcome{ .excess = 3 }, outcome);
        try std.testing.expectEqual(@as(usize, 67), pair.client.got);
        try std.testing.expectEqual(@as(usize, 64), pair.client.verifier.verified);
        try std.testing.expect(!pair.client.verifier.complete());
        try recordRequestFailure(&trace, &pair.client, .{ .kind = .excess, .code = 3 });
    }
    // Excess found by the bounded probe: the response was already consumed by
    // an exact-length read, then a later byte is queued before the probe.
    {
        var pair = try Pair.open();
        defer pair.close();
        try pair.arm(&trace);
        try pair.peerWrite(pair.client.payload[0..63]);
        try std.testing.expectEqual(ReadOutcome.pending, readVerified(&pair.client, FAR));
        try pair.peerWrite(pair.client.payload[63..64]);
        try pair.peerWrite("q");
        // Both writes may coalesce into one read or split across read and
        // probe; either way the byte is excess and nothing is accepted.
        try std.testing.expectEqual(ReadOutcome{ .excess = 1 }, readVerified(&pair.client, FAR));
        try std.testing.expectEqual(@as(usize, 65), pair.client.got);
        try recordRequestFailure(&trace, &pair.client, .{ .kind = .excess, .code = 1 });
    }
    try std.testing.expectEqual(requestEvidence.Integrity.excess, rows[0].integrity);
    try std.testing.expectEqual(requestEvidence.Integrity.excess, rows[1].integrity);
    try std.testing.expectEqual(@as(u64, 3), rows[0].progress.excess);
    try std.testing.expectEqual(@as(u64, 1), rows[1].progress.excess);
    try std.testing.expectEqual(@as(u64, 2), trace.excess);
    try std.testing.expectEqual(@as(u64, 0), trace.completed);
}

test "linux: peer EOF truncates the response and a clean close after completion is not a failure" {
    if (@import("builtin").os.tag != .linux) return error.SkipZigTest;
    var rows: [2]RequestRecord = undefined;
    var trace = armedTrace(&rows, 64);
    {
        var pair = try Pair.open();
        defer pair.close();
        try pair.arm(&trace);
        try pair.peerWrite(pair.client.payload[0..32]);
        pair.closePeer();
        try std.testing.expectEqual(ReadOutcome.eof, readVerified(&pair.client, FAR));
        try std.testing.expectEqual(@as(usize, 32), pair.client.got);
        try std.testing.expectEqual(@as(usize, 32), pair.client.verifier.verified);
        try recordRequestFailure(&trace, &pair.client, .{ .kind = .peer_eof });
        try std.testing.expectEqual(requestEvidence.Integrity.truncated, rows[0].integrity);
    }
    {
        var pair = try Pair.open();
        defer pair.close();
        try pair.arm(&trace);
        try pair.peerWrite(pair.client.payload);
        pair.closePeer();
        // No EOF is required or awaited: the response is complete on its own.
        try std.testing.expectEqual(ReadOutcome.complete, readVerified(&pair.client, FAR));
        pair.client.sent = 64; // the 64-byte request was written in full
        try trace.finishObserved(&pair.client.request, .completed, 9, -1, .{}, progressOf(&pair.client));
        try std.testing.expectEqual(requestEvidence.Integrity.verified, rows[1].integrity);
    }
    try std.testing.expectEqual(@as(u64, 1), trace.truncated);
    try std.testing.expectEqual(@as(u64, 1), trace.completed);
}

test "linux: a stale prior echo is rejected by the new request identity" {
    if (@import("builtin").os.tag != .linux) return error.SkipZigTest;
    var rows: [2]RequestRecord = undefined;
    var trace = armedTrace(&rows, 64);
    var pair = try Pair.open();
    defer pair.close();
    try pair.arm(&trace);
    var first: [64]u8 = undefined;
    @memcpy(&first, pair.client.payload);
    try pair.peerWrite(&first);
    try std.testing.expectEqual(ReadOutcome.complete, readVerified(&pair.client, FAR));
    pair.client.sent = 64; // the 64-byte request was written in full
    try trace.finishObserved(&pair.client.request, .completed, 5, -1, .{}, progressOf(&pair.client));
    pair.client.reqs += 1;
    pair.client.sent = 0;
    pair.client.got = 0;
    try std.testing.expect(try admitRequest(&trace, &pair.client, 2, 6));
    try std.testing.expectEqual(@as(u64, 2), pair.client.request.sequence);
    // The peer replays the previous response instead of echoing the new one.
    try pair.peerWrite(&first);
    try std.testing.expectEqual(ReadOutcome.mismatch, readVerified(&pair.client, FAR));
    try std.testing.expectEqual(@as(u64, 40), pair.client.verifier.mismatch.?.offset);
    try recordRequestFailure(&trace, &pair.client, .{ .kind = .payload_mismatch });
    try std.testing.expectEqual(requestEvidence.Integrity.verified, rows[0].integrity);
    try std.testing.expectEqual(requestEvidence.Integrity.mismatch, rows[1].integrity);
    try std.testing.expectEqual(@as(u64, 2), rows[1].sequence);
}

test "evidence rearm errors terminate the request instead of silently waiting" {
    if (@import("builtin").os.tag != .linux) return error.SkipZigTest;
    var rows: [1]RequestRecord = undefined;
    var trace = RequestTrace{ .rows = &rows, .size = 64, .run_cutoff_ns = std.math.maxInt(u64) };
    var c = Conn{};
    try std.testing.expect(try beginRequest(&trace, &c, 0, nowNs()));
    try std.testing.expect(!try rearmRequest(&trace, &c, -1, EPOLLIN, 0));
    try std.testing.expectEqual(@as(usize, 1), trace.used);
    try std.testing.expectEqual(requestEvidence.Status.failed, rows[0].status);
    try std.testing.expectEqual(requestEvidence.FailureKind.epoll, rows[0].failure.kind);
    try std.testing.expect(rows[0].failure.code != 0);
    try std.testing.expectEqual(@as(u64, 0), trace.active);
    try std.testing.expectEqual(@as(i32, -1), c.fd);
}

test "slow completion clusters use a transitive 100ms gap" {
    const samples = [_]Slow{
        .{ .at = 100, .conn = 1, .lat = SLOW_NS, .first = false },
        .{ .at = 100 + SLOW_GAP_NS, .conn = 2, .lat = SLOW_NS, .first = false },
        .{ .at = 100 + 2 * SLOW_GAP_NS, .conn = 3, .lat = SLOW_NS, .first = false },
    };
    try std.testing.expectEqual(@as(usize, 3), clusterEnd(&samples, 0));
}

test { _ = @import("health_producer_test.zig"); _ = @import("reader_pause.zig"); }

pub fn main(init: std.process.Init.Minimal) u8 {
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    const gpa = arena.allocator();

    var args = std.process.Args.Iterator.init(init.args);
    _ = args.skip();
    var leading: [13][]const u8 = undefined;
    leading[0] = args.next() orelse die("usage: bench [--health-journal <path>] <mode> <[host:]port> ...", .{});
    var leading_count: usize = if (std.mem.eql(u8, leading[0], "--health-journal")) 3 else 1;
    for (1..leading_count) |i| leading[i] = args.next() orelse die("missing health journal path or mode", .{});
    if (leading_count == 3) {
        // Peek rather than consume. `health.parseLeading` treats these pairs as
        // optional, but consuming the token after the mode unconditionally and
        // rejecting anything that was not the gate flag made the gate
        // mandatory: every actor launched with a journal and no gate -- that
        // is, every backend -- died on its own `[host:]port` with "unknown
        // leading option".
        while (leading_count + 2 <= leading.len) {
            var peek = args;
            const flag = peek.next() orelse break;
            if (!std.mem.eql(u8, flag, "--measurement-gate-fd") and
                !std.mem.eql(u8, flag, "--health-epoch") and
                !std.mem.eql(u8, flag, "--health-period-ns") and
                !std.mem.eql(u8, flag, "--health-hold-fd") and
                !std.mem.eql(u8, flag, "--reader-paused-fd")) break;
            args = peek;
            leading[leading_count] = flag;
            leading[leading_count + 1] = args.next() orelse die("missing value for {s}", .{flag});
            leading_count += 2;
        }
    }
    const leading_options = health.parseLeading(leading[0..leading_count]) catch die("invalid health journal arguments", .{});
    const mode = leading_options.mode;
    if (leading_options.hold_fd) |fd| health.validateHoldFd(fd) catch |err| die("health hold: {s}", .{@errorName(err)});
    var reader_paused: ?@import("reader_pause.zig").Options = null;
    if (leading_options.reader_paused_fd) |fd| {
        @import("reader_pause.zig").validateFd(fd) catch |err| die("reader pause: {s}", .{@errorName(err)});
        var epoch: [16]u8 = undefined;
        _ = std.fmt.hexToBytes(&epoch, leading_options.epoch.?) catch die("reader pause epoch", .{});
        reader_paused = .{ .fd = fd, .epoch = epoch };
        // Inspect the complete FIN command before journal setup or the launch
        // gate. The normal parser below still owns legacy RST/hold behavior.
        var check = args;
        _ = check.next() orelse die("missing [host:]port", .{});
        var values: [4][]const u8 = undefined;
        var count: usize = 0;
        while (check.next()) |value| {
            if (count == values.len) die("trailing reader pause FIN argument", .{});
            values[count] = value;
            count += 1;
        }
        const options = fin.Options.parse(values[0..count]) catch |err| die("reader pause requires FIN: {s}", .{@errorName(err)});
        if (options.connections > @import("reader_pause.zig").max_clients) die("reader pause supports at most 64 connections", .{});
    }
    var journal: health.Journal = .{};
    if (leading_options.path) |path| {
        journal = health.Journal.open(path, mode, leading_options.epoch, leading_options.period_ns orelse 0) catch |err| die("health journal: {s}", .{@errorName(err)});
        health.active = &journal;
    }
    if (leading_options.gate_fd) |gate_fd| {
        health.waitGate(gate_fd, 60_000) catch |err| die("measurement gate: {s}", .{@errorName(err)});
        _ = std.os.linux.close(gate_fd);
    }
    defer {
        health.holdAfterWork(leading_options.hold_fd) catch |err| die("health hold: {s}", .{@errorName(err)});
        health.event("finish", "return");
        health.active = null;
        journal.closeJournal();
    }
    // FIN observation ownership ends with socket work, before the separate
    // health hold. The hold must not keep a dead pause publisher apparently open.
    defer if (reader_paused) |o| { _ = std.os.linux.close(o.fd); };

    const target = parseTarget(args.next() orelse die("missing [host:]port", .{}));
    g_addr = target.addr;
    const port = target.port;

    if (std.mem.eql(u8, mode, "server")) {
        if (args.next()) |option| {
            if (!std.mem.eql(u8, option, "--fin")) runServer(port);
            var values: [4][]const u8 = undefined;
            var count: usize = 0;
            while (args.next()) |value| {
                if (count == values.len) die("too many FIN backend arguments", .{});
                values[count] = value;
                count += 1;
            }
            const options = fin.Options.parseBackend(values[0..count]) catch |err| die("FIN backend options: {s}", .{@errorName(err)});
            var storage: [4096]u8 = undefined;
            var writer = std.Io.Writer{ .buffer = &storage, .vtable = &.{ .drain = outputDrain } };
            @import("fin_backend.zig").run(addrOf(port), options, gpa, &writer) catch |err| die("FIN backend: {s}", .{@errorName(err)});
            return 0;
        }
        runServer(port);
    }

    // FIN is parsed before the legacy permissive numeric defaults. RST/hold
    // retain their existing parser and transport unchanged.
    if (std.mem.eql(u8, mode, "slowread")) {
        var peek = args;
        var values: [5][]const u8 = undefined;
        var count: usize = 0;
        while (count < 4) {
            const value = peek.next() orelse break;
            values[count] = value;
            count += 1;
        }
        const legacy = count >= 4 and (std.mem.eql(u8, values[3], "rst") or std.mem.eql(u8, values[3], "hold"));
        if (!legacy) {
            if (peek.next() != null) die("trailing FIN argument", .{});
            const options = fin.Options.parse(values[0..count]) catch |err| die("FIN options: {s}", .{@errorName(err)});
            runSlowread(port, options.connections, options.bytes, options.pause_ms, .fin, gpa, reader_paused) catch |err| die("FIN: {s}", .{@errorName(err)});
            return 0;
        }
    }

    const a1_text = args.next();
    const a1 = std.fmt.parseInt(usize, a1_text orelse "1", 10) catch 1;
    const a2 = std.fmt.parseInt(usize, args.next() orelse "0", 10) catch 0;
    const a3_given = args.next();
    const a3 = std.fmt.parseInt(u64, a3_given orelse "5", 10) catch 5;

    if (std.mem.eql(u8, mode, "rr")) {
        const opts = parseRrOptions(&args) catch |err| switch (err) {
            error.EvidenceRequiresIds => die("--request-evidence requires --generator-id and --backend-id", .{}),
            error.VerifyRequiresEvidence => die("--verify-payload requires --request-evidence", .{}),
            error.VerifyRequiresRunId => die("--verify-payload requires --payload-run-id <32 hex digits>", .{}),
            error.RunIdRequiresVerify => die("--payload-run-id requires --verify-payload", .{}),
            error.InvalidRunId => die("--payload-run-id must be exactly 32 hexadecimal digits", .{}),
            error.UnknownRrOption => die("unknown rr option", .{}),
            else => die("bad rr option: {s}", .{@errorName(err)}),
        };
        if (opts.armed() and !requestPayload.supportedLength(a2))
            die("--verify-payload needs a nonzero payload size that is a multiple of {d}", .{requestPayload.BLOCK});
        runRr(port, a1, a2, a3, opts, gpa) catch |err| die("rr failed: {s}", .{@errorName(err)});
    } else if (std.mem.eql(u8, mode, "bulk")) {
        runBulk(port, a1, a2, gpa) catch die("bulk failed", .{});
    } else if (std.mem.eql(u8, mode, "churn")) {
        runChurn(port, a1, a2, gpa) catch die("churn failed", .{});
    } else if (std.mem.eql(u8, mode, "burst")) {
        // rr's default of 5 s would silently become a 5 µs stagger here,
        // and so would a typo.
        const stagger = std.fmt.parseInt(u64, a3_given orelse "", 10) catch
            die("usage: bench burst <[host:]port> <conns> <size> <stagger_us> [hold_s]", .{});
        const hold = std.fmt.parseInt(u64, args.next() orelse "0", 10) catch 0;
        runBurst(port, a1, a2, stagger, hold, gpa) catch die("burst failed", .{});
    } else if (std.mem.eql(u8, mode, "idle")) {
        runIdle(port, a1, gpa) catch die("idle failed", .{});
    } else if (std.mem.eql(u8, mode, "zcslots")) {
        const bursts = std.fmt.parseInt(usize, a1_text orelse "8", 10) catch
            die("usage: bench zcslots <[host:]port> [bursts]", .{});
        if (bursts == 0) die("zcslots bursts must be positive", .{});
        runZcSlots(port, bursts);
    } else if (std.mem.eql(u8, mode, "slowread")) {
        const end_s = args.next() orelse "fin";
        const end: End = if (std.mem.eql(u8, end_s, "rst"))
            .rst
        else if (std.mem.eql(u8, end_s, "hold"))
            .hold
        else if (std.mem.eql(u8, end_s, "fin"))
            .fin
        else
            die("slowread mode must be fin, rst or hold, not {s}", .{end_s});
        runSlowread(port, a1, a2, a3, end, gpa, null) catch die("slowread failed", .{});
    } else die("unknown mode {s}", .{mode});
    return 0;
}
