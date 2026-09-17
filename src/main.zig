//! main.zig — startup, worker supervision, shutdown.

const std = @import("std");
const sys = @import("sys.zig");
const config = @import("config.zig");
const tcp = @import("tcp.zig");
const upstream = @import("upstream.zig");
const metrics = @import("metrics.zig");
const health = @import("health.zig");
const wrk = @import("worker.zig");

const linux = sys.linux;
const posix = sys.posix;

const VERSION = "zl4 1.0.0";

const USAGE =
    \\zl4 — layer 4 (TCP/UDP) reverse proxy
    \\
    \\Usage: zl4 [options]
    \\
    \\  -c, --config <path>   configuration file (default: ./zl4.conf)
    \\  -t, --test            parse the configuration and exit
    \\  -w, --workers <n>     override the worker count
    \\  -v, --verbose         debug logging
    \\  -V, --version         print version and exit
    \\  -h, --help            this message
    \\
++ (if (wrk.evidence_enabled)
    \\  --evidence-dir <dir>  existing fresh directory for per-worker evidence
    \\  --evidence-stream-bytes <N>  opt-in bounded live transport (65536..268435456, multiple of 8)
    \\
else
    "");

var g_stop = std.atomic.Value(bool).init(false);
var g_wake: [1024]sys.fd_t = undefined;
var g_wake_n: usize = 0;

pub fn main(init: std.process.Init.Minimal) u8 {
    var arena_state = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena_state.deinit();
    const gpa = arena_state.allocator();

    var path: []const u8 = "zl4.conf";
    var test_only = false;
    var verbose = false;
    var workers_override: u32 = 0;
    var evidence_dir: ?[]const u8 = null;
    var health_period_ns: u64 = 0;
    var stream_bytes: usize = 0;

    var args = std.process.Args.Iterator.init(init.args);
    _ = args.skip(); // argv[0]
    while (args.next()) |a| {
        if (eq(a, "-h") or eq(a, "--help")) {
            sys.writeAll(1, USAGE);
            return 0;
        } else if (eq(a, "-V") or eq(a, "--version")) {
            sys.writeAll(1, VERSION ++ "\n");
            return 0;
        } else if (eq(a, "-t") or eq(a, "--test")) {
            test_only = true;
        } else if (eq(a, "-v") or eq(a, "--verbose")) {
            verbose = true;
        } else if (eq(a, "-c") or eq(a, "--config")) {
            path = args.next() orelse {
                sys.err("missing argument to -c", .{});
                return 2;
            };
        } else if (eq(a, "--evidence-dir")) {
            if (!wrk.evidence_enabled) {
                sys.err("--evidence-dir requires a build with -Devidence-events=N", .{});
                return 2;
            }
            evidence_dir = args.next() orelse {
                sys.err("missing argument to --evidence-dir", .{});
                return 2;
            };
        } else if (eq(a, "--health-period-ns")) {
            health_period_ns = parseHealthPeriod(wrk.evidence_enabled, health_period_ns, args.next()) catch {
                sys.err("--health-period-ns requires an evidence build and one positive u64 argument (no duplicates)", .{});
                return 2;
            };
        } else if (eq(a, "--evidence-stream-bytes")) {
            stream_bytes = parseStreamBytes(wrk.evidence_enabled, stream_bytes, args.next()) catch {
                sys.err("--evidence-stream-bytes requires an evidence build and one aligned byte capacity in [65536,268435456] (no duplicates)", .{});
                return 2;
            };
        } else if (eq(a, "-w") or eq(a, "--workers")) {
            const v = args.next() orelse return 2;
            workers_override = std.fmt.parseInt(u32, v, 10) catch {
                sys.err("bad worker count", .{});
                return 2;
            };
        } else {
            sys.err("unknown argument '{s}'", .{a});
            sys.writeAll(2, USAGE);
            return 2;
        }
    }

    const text = readFile(gpa, path) catch {
        sys.err("cannot read configuration '{s}'", .{path});
        return 2;
    };

    var cfg = config.parse(gpa, text) catch |e| {
        sys.err("configuration error: {s}", .{@errorName(e)});
        return 2;
    };
    defer cfg.deinit();
    // Command line wins over the file's `log` directive.
    if (verbose) sys.level = .debug;
    if (workers_override != 0) cfg.workers = workers_override;
    if (cfg.workers == 0) cfg.workers = sys.cpuCount();

    if (test_only) {
        summarise(&cfg);
        sys.info("configuration OK", .{});
        return 0;
    }

    if (wrk.evidence_enabled and evidence_dir == null) {
        sys.err("evidence build requires --evidence-dir pointing to a fresh existing directory", .{});
        return 2;
    }

    run(gpa, &cfg, evidence_dir, health_period_ns, stream_bytes, init.environ) catch |e| {
        sys.err("fatal: {s}", .{@errorName(e)});
        return 1;
    };
    return 0;
}

fn eq(a: []const u8, b: []const u8) bool {
    return std.mem.eql(u8, a, b);
}

/// Warn when this host has been doing its receive processing somewhere other
/// than the cores the workers run on.
///
/// The condition is worth warning about; the fix is usually "stop having
/// broken it" rather than "go and tune".
///
/// On the virtio-net box this was measured on, a stock NIC already puts each
/// worker's receive interrupts on that worker's core: the device mirrors the
/// queue the guest transmitted a flow on, and the driver installs a 1:1
/// CPU-to-queue XPS map at boot. So a host that trips this warning has usually
/// had that map cleared by something — and clearing it cost 40.8% of requests
/// per core when measured directly (docs/adr/0016, second rental).
///
/// Deliberately not a nudge towards pinning the interrupts by hand. An earlier
/// version of this comment cited +32.6% for doing exactly that; re-measured
/// against a stock NIC rather than against one the benchmark had itself
/// un-tuned, the same pinning is -28.9%. What this warning detects is the
/// broken state, not an untapped optimisation.
///
/// `NET_RX` in `/proc/softirqs` is used rather than hunting the NIC's IRQs
/// through `/proc/interrupts`, for two reasons. It needs no guessing at driver
/// naming — `virtio1-input.3`, `eth0-TxRx-0`, `mlx5_comp0@pci...` are all the
/// same thing and none of them parses the same way — and it measures the
/// quantity that actually matters, which is where the receive work ran, not
/// where an affinity mask said it was allowed to.
///
/// Two things it deliberately will not do. It says nothing when the counters
/// are small, because they are cumulative since boot and a freshly booted host
/// has no history to judge. And it never fails the start: every error path
/// returns quietly, since a diagnostic that can stop a proxy from booting is a
/// worse bug than the one it reports.
fn checkReceiveLocality(alloc: std.mem.Allocator, nworkers: usize, ncpu: u32) void {
    // With a worker on every CPU there is nowhere else for the interrupts to
    // be, and the advice would be vacuous.
    if (nworkers == 0 or nworkers >= ncpu) return;

    const text = readFile(alloc, "/proc/softirqs") catch return;
    defer alloc.free(text);

    var lines = std.mem.tokenizeScalar(u8, text, '\n');
    while (lines.next()) |line| {
        const row = std.mem.trim(u8, line, " \t\r");
        if (!std.mem.startsWith(u8, row, "NET_RX:")) continue;

        var cols = std.mem.tokenizeAny(u8, row["NET_RX:".len..], " \t");
        var total: u64 = 0;
        var on_worker: u64 = 0;
        var cpu: usize = 0;
        while (cols.next()) |tok| : (cpu += 1) {
            const v = std.fmt.parseInt(u64, tok, 10) catch continue;
            total +|= v;
            if (cpu < nworkers) on_worker +|= v;
        }

        // Too little history to draw a conclusion from.
        if (total < 100_000) return;
        const pct = on_worker * 100 / total;
        if (pct >= 50) return;

        sys.warn("only {d}% of this host's receive softirq since boot has run on cores 0-{d}, where the workers are pinned", .{ pct, nworkers - 1 });
        sys.warn("on a stock virtio-net they already land there; an all-zero xps_cpus map is the state that produces this, and clearing it measured -40.8% requests per core; see \"Tuning\" in the README and docs/adr/0016", .{});
        return;
    }
}

fn readFile(alloc: std.mem.Allocator, path: []const u8) ![]u8 {
    var pathz: [4096]u8 = undefined;
    if (path.len >= pathz.len) return error.NameTooLong;
    @memcpy(pathz[0..path.len], path);
    pathz[path.len] = 0;

    const rc = linux.openat(
        linux.AT.FDCWD,
        @ptrCast(&pathz),
        .{ .ACCMODE = .RDONLY, .CLOEXEC = true },
        0,
    );
    if (linux.errno(rc) != .SUCCESS) return error.OpenFailed;
    const fd: sys.fd_t = @intCast(rc);
    defer sys.closeFd(fd);

    const buf = try alloc.alloc(u8, 1 << 20);
    var n: usize = 0;
    while (n < buf.len) {
        const got = linux.read(fd, buf.ptr + n, buf.len - n);
        if (linux.errno(got) != .SUCCESS) return error.ReadFailed;
        if (got == 0) break;
        n += got;
    }
    return buf[0..n];
}

fn summarise(cfg: *const config.Config) void {
    var b1: [64]u8 = undefined;
    var b2: [64]u8 = undefined;
    sys.info("zero-copy transmit: {d} notification slots per direction (build-time; default 4)", .{tcp.ZC_SLOTS});
    for (cfg.listeners) |*l| {
        sys.info("listen {s} {s}  balance={s} servers={d}", .{
            @tagName(l.proto), l.addr.str(&b1), @tagName(l.balance), l.servers.len,
        });
        // The knob's proof of application for a rig, as `recv bundles:` is
        // for recv_bundle: on a small-message load the zero-copy counters
        // stay zero by construction, and without this line a zero-copy row
        // could be a plain row under another name (issue #59).
        if (l.proto == .tcp and l.zerocopy_min != 0)
            sys.info("    zero-copy transmit: coalesced sends of {d}+ bytes go SEND_ZC/SENDMSG_ZC, usage reporting requested (Linux 6.2; refused once per worker below it)", .{l.zerocopy_min});
        for (l.servers) |s| {
            sys.info("    server {s} weight={d}", .{ s.addr.str(&b2), s.weight });
        }
    }
}

// ---------------------------------------------------------------------------
// startup
// ---------------------------------------------------------------------------

const WorkerThread = struct {
    worker: wrk.Worker,
    thread: std.Thread = undefined,
};

test "health period option requires unique positive decimal u64 and evidence" {
    try std.testing.expectEqual(@as(u64, 1), try parseHealthPeriod(true, 0, "1"));
    try std.testing.expectEqual(std.math.maxInt(u64), try parseHealthPeriod(true, 0, "18446744073709551615"));
    inline for (.{ "", "0", "-1", "+1", "1_000", "1x", "18446744073709551616" }) |text|
        try std.testing.expectError(error.InvalidHealthPeriod, parseHealthPeriod(true, 0, text));
    try std.testing.expectError(error.InvalidHealthPeriod, parseHealthPeriod(true, 0, null));
    try std.testing.expectError(error.InvalidHealthPeriod, parseHealthPeriod(true, 1, "2"));
    try std.testing.expectError(error.InvalidHealthPeriod, parseHealthPeriod(false, 0, "1"));
}

test "stream byte option is evidence-only bounded aligned and unique" {
    try std.testing.expectEqual(@as(usize, 65536), try parseStreamBytes(true, 0, "65536"));
    try std.testing.expectEqual(@as(usize, 256 << 20), try parseStreamBytes(true, 0, "268435456"));
    inline for (.{ "", "0", "65535", "65537", "268435464", "-65536", "+65536", "65_536", "18446744073709551616" }) |value|
        try std.testing.expectError(error.InvalidStreamBytes, parseStreamBytes(true, 0, value));
    try std.testing.expectError(error.InvalidStreamBytes, parseStreamBytes(true, 0, null));
    try std.testing.expectError(error.InvalidStreamBytes, parseStreamBytes(true, 65536, "65536"));
    try std.testing.expectError(error.InvalidStreamBytes, parseStreamBytes(false, 0, "65536"));
}

fn parseHealthPeriod(evidence_enabled: bool, previous: u64, text: ?[]const u8) !u64 {
    if (!evidence_enabled or previous != 0) return error.InvalidHealthPeriod;
    const value = text orelse return error.InvalidHealthPeriod;
    if (value.len == 0) return error.InvalidHealthPeriod;
    for (value) |c| if (c < '0' or c > '9') return error.InvalidHealthPeriod;
    const period = std.fmt.parseInt(u64, value, 10) catch return error.InvalidHealthPeriod;
    if (period == 0) return error.InvalidHealthPeriod;
    return period;
}

fn parseStreamBytes(evidence_enabled: bool, previous: usize, text: ?[]const u8) !usize {
    const bytes = parseHealthPeriod(evidence_enabled, previous, text) catch return error.InvalidStreamBytes;
    if (bytes < 65536 or bytes > 256 << 20 or bytes % 8 != 0) return error.InvalidStreamBytes;
    return @intCast(bytes);
}

fn run(gpa: std.mem.Allocator, cfg: *config.Config, evidence_dir: ?[]const u8, health_period_ns: u64, stream_bytes: usize, environ: std.process.Environ) !void {
    sys.ignoreSigpipe();
    const nofile = sys.raiseFileLimit();
    const run_id = if (comptime wrk.evidence_enabled)
        @import("evidence_linux.zig").publishStartup(evidence_dir.?)
    else {};
    var gate = if (comptime wrk.evidence_enabled)
        try @import("evidence_gate.zig").Gate.init(environ, evidence_dir.?, run_id, cfg.workers)
    else {};
    defer if (comptime wrk.evidence_enabled) gate.deinit();
    errdefer if (comptime wrk.evidence_enabled) gate.abort("StartupFailed");
    if (comptime !wrk.evidence_enabled) sys.raiseMemlockLimit();
    // Two fds per connection plus the rings, listeners and probes. This must
    // run before the first thread is spawned: after that, every doubling of
    // the table is an RCU grace period on the data path (issue #52).
    if (cfg.presize_fds) {
        const reach = sys.presizeFdTable(2 * @as(u64, cfg.max_conns) + 128);
        if (reach > 0) sys.info("fd table presized to {d} descriptors", .{reach});
    }

    const nworkers = cfg.workers;
    if (nworkers > g_wake.len) return error.TooManyWorkers;

    // --- shared, read-mostly state -----------------------------------------
    const groups = try gpa.alloc(upstream.Group, cfg.listeners.len);
    const states = try gpa.alignedAlloc(upstream.ServerState, .@"64", cfg.servers.len);
    for (states) |*s| s.* = .{};
    for (cfg.listeners, 0..) |*l, i| {
        const first = l.servers[0].gid;
        groups[i] = .{
            .servers = l.servers,
            .state = states[first..][0..l.servers.len],
            .balance = l.balance,
            .health = l.health,
            .passive_fail = if (l.health.enabled) l.health.fall else 0,
        };
    }

    const backend_sa = try gpa.alloc(posix.sockaddr.storage, cfg.servers.len);
    const backend_salen = try gpa.alloc(linux.socklen_t, cfg.servers.len);
    for (cfg.servers, 0..) |s, i| backend_salen[i] = s.addr.toSockaddr(&backend_sa[i]);

    const connect_ts = try gpa.alloc(linux.kernel_timespec, cfg.listeners.len);
    for (cfg.listeners, 0..) |*l, i| connect_ts[i] = .{
        .sec = @intCast(l.connect_timeout_ms / 1000),
        .nsec = @intCast((l.connect_timeout_ms % 1000) * 1_000_000),
    };

    const stats = try gpa.alignedAlloc(metrics.Stats, .@"64", nworkers);
    for (stats) |*s| s.* = .{};

    var shared = wrk.Shared{
        .cfg = cfg,
        .groups = groups,
        .backend_sa = backend_sa,
        .backend_salen = backend_salen,
        .connect_ts = connect_ts,
        .stop = &g_stop,
        .stats = stats,
        .evidence_dir = evidence_dir,
        .health_period_ns = if (comptime wrk.evidence_enabled) health_period_ns else {},
        .evidence_stream_bytes = if (comptime wrk.evidence_enabled) stream_bytes else {},
        .run_id = run_id,
        .creator_gate = if (comptime wrk.evidence_enabled) &gate else {},
    };

    // --- signals ------------------------------------------------------------
    // Blocked before any thread exists, so every thread inherits the mask and
    // only this one ever observes the signal.
    var mask = linux.sigemptyset();
    linux.sigaddset(&mask, linux.SIG.INT);
    linux.sigaddset(&mask, linux.SIG.TERM);
    linux.sigaddset(&mask, linux.SIG.QUIT);
    _ = linux.sigprocmask(linux.SIG.BLOCK, &mask, null);
    const sfd_rc = linux.signalfd(-1, &mask, linux.SFD.CLOEXEC);
    const sfd: sys.fd_t = if (linux.errno(sfd_rc) == .SUCCESS) @intCast(sfd_rc) else -1;
    defer if (sfd >= 0) sys.closeFd(sfd);

    // --- workers ------------------------------------------------------------
    summarise(cfg);
    if (wrk.evidence_enabled) {
        if (stream_bytes == 0)
            sys.info("evidence: schema=1 events_per_worker={d} directory={s}; partial worker/cancel coverage, serialized at worker exit", .{ wrk.evidence_capacity, evidence_dir.? })
        else
            sys.info("evidence: stream=2 ring_bytes_per_worker={d} staging_records=1 directory={s}; external archive ACK and final witness required", .{ stream_bytes, evidence_dir.? });
        try writeEvidenceConfig(evidence_dir.?, cfg, run_id);
    }
    sys.info("{s}: {d} workers, {d} x {d}B buffers per worker, max {d} conns, nofile={d}", .{
        VERSION, nworkers, cfg.buffers, cfg.buffer_size, cfg.max_conns, nofile,
    });

    const threads = try gpa.alloc(WorkerThread, nworkers);
    // One row of listening sockets per worker. `prepare` binds them from this
    // loop, so each `SO_REUSEPORT` group receives worker 0's socket first,
    // then worker 1's, and so on: group slot i belongs to worker i. Whether
    // that slot is also *on* CPU i depends on `affinity` and on nworkers not
    // exceeding ncpu, since `cpu` below wraps. See `Worker.prepare`, ADR-0016.
    const nlisteners = cfg.listeners.len;
    const listener_fds = try gpa.alloc(sys.fd_t, nworkers * nlisteners);
    const ncpu = sys.cpuCount();
    // Worker 0's row of listening sockets, copied before its thread starts.
    // The attach below needs one member of each reuseport group and cannot read
    // it out of `listener_fds`: `Worker.init` moves each entry into its
    // `Listener` and leaves -1 behind, on the worker's own thread, so by then
    // the read races the worker and would intermittently attach to nothing.
    // The descriptors themselves stay open and stay in the group, so a copy of
    // the numbers taken here is good for the life of the process.
    var steer_fds: []sys.fd_t = &.{};
    if (cfg.reuseport_steer == .cpu) steer_fds = try gpa.alloc(sys.fd_t, nlisteners);
    defer if (steer_fds.len > 0) gpa.free(steer_fds);

    var started: usize = 0;
    for (threads, 0..) |*t, i| {
        t.* = .{ .worker = .{
            .id = @intCast(i),
            .cpu = @intCast(i % ncpu),
            .shared = &shared,
            .stats = &stats[i],
        } };
        t.worker.prepare(listener_fds[i * nlisteners ..][0..nlisteners]) catch |e| {
            sys.err("worker {d} failed to start: {s}", .{ i, @errorName(e) });
            break;
        };
        if (i == 0 and steer_fds.len > 0) @memcpy(steer_fds, listener_fds[0..nlisteners]);
        g_wake[i] = t.worker.wake_fd;
        g_wake_n = i + 1;
        t.thread = std.Thread.spawn(.{ .stack_size = 512 * 1024 }, workerMain, .{&t.worker}) catch |e| {
            sys.err("worker {d} thread spawn failed: {s}", .{ i, @errorName(e) });
            // This worker is not in threads[0..started], so nothing else will
            // ever call its deinit: release what prepare bound here, or the
            // sockets and its eventfd leak for the life of the process.
            g_wake_n = i;
            t.worker.closePrepared();
            break;
        };
        started += 1;
    }
    if (started == 0) return error.NoWorkers;
    // Evidence startup errors must unpark and join every owned thread before
    // stack-backed Shared/gate disappears. Failed init already unwinds its ring.
    var workers_joined = if (comptime wrk.evidence_enabled) false else {};
    errdefer if (wrk.evidence_enabled and !workers_joined) {
        gate.abort("StartupFailed");
        g_stop.store(true, .release);
        for (g_wake[0..g_wake_n]) |fd| sys.eventFdPost(fd);
        for (threads[0..started]) |*t| {
            t.thread.join();
            if (t.worker.ready.load(.acquire) == 1) t.worker.deinit() else t.worker.closePrepared();
        }
    };

    // Wait for every worker to finish binding its ring before declaring the
    // proxy up, so a startup failure is reported as one instead of as traffic
    // errors later.
    var live: usize = 0;
    while (true) {
        var pending = false;
        live = 0;
        for (threads[0..started]) |*t| {
            switch (t.worker.ready.load(.acquire)) {
                0 => pending = true,
                1 => live += 1,
                else => {},
            }
        }
        if (!pending) break;
        sys.sleepMs(1);
    }
    if (live == 0 or (wrk.evidence_enabled and live != nworkers)) {
        if (comptime !wrk.evidence_enabled) {
            g_stop.store(true, .release);
            for (g_wake[0..g_wake_n]) |fd| sys.eventFdPost(fd);
            for (threads[0..started]) |*t| t.thread.join();
        }
        return error.NoWorkers;
    }
    if (comptime wrk.evidence_enabled) try gate.release();
    sys.info("{d}/{d} workers running", .{ live, started });

    // Only meaningful when the workers are actually on cores 0..live-1;
    // unpinned, "the worker cores" names nothing.
    if (cfg.affinity) checkReceiveLocality(gpa, live, ncpu);

    // ADR-0016's steering, attached once per reuseport group. Deliberately
    // after the readiness barrier: the check below reads what each worker
    // actually managed to do, and that is only settled once it has run `init`.
    //
    // `started`, not `nworkers`, is the modulus — a worker that failed to start
    // leaves a smaller group, and a program indexing past the end of one is
    // answered by the kernel with a fallback to the 4-tuple hash, i.e. by
    // silently not steering.
    if (cfg.reuseport_steer == .cpu) {
        // Checked as outcome, not as intent. `affinity on` is a request:
        // `sys.pinToCpu` warns and carries on, so a process confined to a
        // cpuset that does not start at 0 fails every pin while `cpuCount`
        // still reports a plausible number. Asking the workers whether they
        // landed is the only way to tell that apart from a healthy start, and
        // the failure it prevents is the silent one — every connection steered
        // to a worker that is not on the interrupt's CPU.
        if (!cfg.affinity) {
            sys.err("reuseport_steer cpu requires `affinity on`: steering indexes the group by CPU id, and an unpinned worker is not on the CPU its slot names", .{});
            return error.SteerPreconditions;
        }
        if (started > ncpu) {
            sys.err("reuseport_steer cpu requires no more workers than CPUs ({d} workers, {d} cpus): worker {d} onwards is pinned to a CPU another worker already owns", .{ started, ncpu, ncpu });
            return error.SteerPreconditions;
        }
        // Every worker that bound a socket must still be running. `started`
        // counts workers whose sockets joined the group, and it is the modulus
        // the program divides by; a worker that bound and then failed `init`
        // has had its socket closed again, leaving a group smaller than that
        // modulus. The kernel answers an index past the end of a group by
        // falling back to the 4-tuple hash — so the proxy would run with
        // steering configured, no error anywhere, and a share of connections
        // quietly not steered at all.
        if (live != started) {
            sys.err("reuseport_steer cpu requires every worker to be running ({d} of {d} started): the group is smaller than the program's modulus, so some connections would fall back to the hash", .{ live, started });
            return error.SteerPreconditions;
        }
        for (threads[0..started], 0..) |*t, i| {
            if (t.worker.ready.load(.acquire) == 1 and t.worker.pinned.load(.acquire) == 0) {
                sys.err("reuseport_steer cpu: worker {d} is not pinned to cpu {d}, so steering would send its share of the traffic to whichever worker is", .{ i, i });
                return error.SteerPreconditions;
            }
        }
        // TCP only. ADR-0002 rests the lock-free, worker-private UDP session
        // table on the kernel hashing a 4-tuple to one worker for the flow's
        // lifetime; steering by `raw_smp_processor_id()` replaces that with
        // "wherever this datagram's interrupt landed", which is not a property
        // of the flow. ADR-0016 asks for none of this on UDP, and taking the
        // pinning guarantee away from the session table is not something to do
        // as a side effect of a TCP experiment.
        var attached: usize = 0;
        for (cfg.listeners, 0..) |*lc, j| {
            if (lc.proto != .tcp) continue;
            try sys.attachReuseportCbpf(steer_fds[j], @intCast(started));
            attached += 1;
        }
        if (attached == 0) {
            sys.err("reuseport_steer cpu is set but no listener is TCP; steering is not applied to UDP", .{});
            return error.SteerPreconditions;
        }
        sys.info("reuseport steering: cpu -> worker, {d} slots across {d} tcp listener(s)", .{ started, attached });
    }

    // --- auxiliary threads --------------------------------------------------
    var checker = health.Checker{ .shared = &shared };
    const health_thread = std.Thread.spawn(
        .{ .stack_size = 256 * 1024 },
        health.Checker.run,
        .{&checker},
    ) catch null;

    const registry = metrics.Registry{ .workers = stats, .start_ms = sys.nowMs() };
    var stats_server = metrics.Server{
        .reg = &registry,
        .addr = cfg.stats orelse .{},
        .stop = &g_stop,
    };
    const stats_thread = if (cfg.stats != null)
        std.Thread.spawn(.{ .stack_size = 256 * 1024 }, metrics.Server.run, .{&stats_server}) catch null
    else
        null;

    // --- wait for a signal --------------------------------------------------
    waitForSignal(sfd);

    sys.info("shutting down", .{});
    g_stop.store(true, .release);
    for (g_wake[0..g_wake_n]) |fd| sys.eventFdPost(fd);

    for (threads[0..started]) |*t| t.thread.join();
    if (health_thread) |h| h.join();
    if (stats_thread) |s| s.join();
    for (threads[0..started]) |*t| t.worker.deinit();
    // No error cleanup may join/deinit these threads twice.
    if (comptime wrk.evidence_enabled) workers_joined = true;

    metrics.logFinalCounters(&registry);
    if (wrk.evidence_enabled) {
        for (threads[0..started]) |*t| {
            if (t.worker.trace.failed) return error.EvidenceIncomplete;
        }
    }
}

fn writeEvidenceConfig(directory: []const u8, cfg: *const config.Config, run_id: ?@import("evidence.zig").RunId) !void {
    var path: [4096]u8 = undefined;
    const name = try std.fmt.bufPrintZ(&path, "{s}/effective-config.json", .{directory});
    const rc = linux.openat(linux.AT.FDCWD, name, .{ .ACCMODE = .WRONLY, .CREAT = true, .EXCL = true, .CLOEXEC = true }, 0o600);
    if (linux.errno(rc) != .SUCCESS) return error.EvidenceConfigOpen;
    const fd: sys.fd_t = @intCast(rc);
    defer sys.closeFd(fd);
    var buf: [8192]u8 = undefined;
    var writer = std.Io.Writer.fixed(&buf);
    // Additive within schema version 1 under ADR-0025's single in-repo
    // consumer rule: `slots` is the compiled notification-slot layout and
    // `evidence_events` the evidence capacity, so a startup proof can compare
    // the running artifact against its declared layout without inferring it
    // from a log line.
    try std.json.Stringify.value(.{ .schema = "zl4-effective-config", .version = 1, .run_id = run_id, .slots = tcp.ZC_SLOTS, .evidence_events = wrk.evidence_capacity, .workers = cfg.workers, .buffers = cfg.buffers, .buffer_size = cfg.buffer_size, .sq_entries = cfg.sq_entries, .recv_bundle = cfg.recv_bundle, .drain_timeout_ms = cfg.drain_timeout_ms, .listeners = cfg.listeners }, .{}, &writer);
    try writer.writeByte('\n');
    const bytes = writer.buffered();
    var off: usize = 0;
    while (off < bytes.len) {
        const n = linux.write(fd, bytes.ptr + off, bytes.len - off);
        if (linux.errno(n) == .INTR) continue;
        if (linux.errno(n) != .SUCCESS or n == 0) return error.EvidenceConfigWrite;
        off += n;
    }
    if (linux.errno(linux.fsync(fd)) != .SUCCESS) return error.EvidenceConfigSync;
}

fn workerMain(w: *wrk.Worker) void {
    defer if (wrk.evidence_enabled) w.trace.finish();
    w.init() catch |e| {
        sys.err("worker {d}: {s}", .{ w.id, @errorName(e) });
        w.recordTerminal(.worker_init_failed);
        w.ready.store(2, .release);
        return;
    };
    _ = w.recordEvidence(.{ .kind = .worker_ready });
    w.ready.store(1, .release);
    if (comptime wrk.evidence_enabled) {
        if (w.shared.creator_gate) |gate| {
            if (!gate.awaitRelease()) {
                w.recordTerminal(.worker_stopped);
                return;
            }
        }
    }
    w.run();
    w.recordTerminal(.worker_stopped);
}

fn waitForSignal(sfd: sys.fd_t) void {
    if (sfd < 0) {
        while (!g_stop.load(.acquire)) sys.sleepMs(200);
        return;
    }
    var buf: [128]u8 = undefined;
    while (!g_stop.load(.acquire)) {
        var pfd = [_]linux.pollfd{.{ .fd = sfd, .events = 0x0001, .revents = 0 }};
        const rc = linux.poll(&pfd, 1, 200);
        if (linux.errno(rc) != .SUCCESS or rc == 0) continue;
        _ = linux.read(sfd, &buf, buf.len);
        return;
    }
}

comptime {
    _ = @import("config.zig");
    _ = @import("pool.zig");
    _ = @import("bufring.zig");
    _ = @import("upstream.zig");
    _ = @import("proxyproto.zig");
    _ = @import("metrics.zig");
    _ = @import("worker.zig");
    _ = @import("tcp.zig");
    _ = @import("udp.zig");
    _ = @import("sys.zig");
}
