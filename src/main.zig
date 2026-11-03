//! main.zig — CLI, shared state, auxiliaries, signals and the shutdown order;
//! `Workers` in workers.zig owns the workers themselves.

const std = @import("std");
const sys = @import("sys.zig");
const kernel = @import("kernel.zig");
const config = @import("config.zig");
const send_pipeline = @import("send_pipeline.zig");
const upstream = @import("upstream.zig");
const metrics = @import("metrics.zig");
const health = @import("health.zig");
const wrk = @import("worker.zig");
const worker_set = @import("workers.zig");

const linux = sys.linux;
const posix = sys.posix;

const build_options = @import("build_options");
/// From build.zig (#110); the option sets test.yml writes itself carry none.
const VERSION = "zl4 " ++ if (@hasDecl(build_options, "version")) build_options.version else "unversioned";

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
    \\  --evidence-dir <dir>  existing fresh directory for per-worker JSONL evidence
    \\
else
    "");

var g_stop = std.atomic.Value(bool).init(false);

pub fn main(init: std.process.Init.Minimal) u8 {
    var arena_state = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena_state.deinit();
    const gpa = arena_state.allocator();

    var path: []const u8 = "zl4.conf";
    var test_only = false;
    var verbose = false;
    var workers_override: u32 = 0;
    var evidence_dir: ?[]const u8 = null;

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

    run(gpa, &cfg, evidence_dir) catch |e| {
        sys.err("fatal: {s}", .{@errorName(e)});
        return 1;
    };
    return 0;
}

fn eq(a: []const u8, b: []const u8) bool {
    return std.mem.eql(u8, a, b);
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
    sys.info("zero-copy transmit: {d} notification slots per direction (build-time; default 4)", .{send_pipeline.ZC_SLOTS});
    if (metrics.SLOT_USED_MASK)
        sys.info("zero-copy transmit: slot-use mask exported as zl4_zc_slot_used_mask (evidence-only build)", .{});
    for (cfg.listeners) |*l| {
        sys.info("listen {s} {s}  balance={s} servers={d}", .{
            @tagName(l.proto), l.addr.str(&b1), @tagName(l.balance), l.servers.len,
        });
        // The knob's proof of application for a rig, as `recv bundles:` is
        // for recv_bundle: on a small-message load the zero-copy counters
        // stay zero by construction, and without this line a zero-copy row
        // could be a plain row under another name (issue #59).
        if (kernel.sendsZeroCopy(l))
            sys.info("    zero-copy transmit: coalesced sends of {d}+ bytes go SEND_ZC/SENDMSG_ZC, usage reporting requested (Linux 6.2; refused once per worker below it)", .{l.zerocopy_min});
        for (l.servers) |s| {
            sys.info("    server {s} weight={d}", .{ s.addr.str(&b2), s.weight });
        }
    }
}

// ---------------------------------------------------------------------------
// startup
// ---------------------------------------------------------------------------

fn run(gpa: std.mem.Allocator, cfg: *config.Config, evidence_dir: ?[]const u8) !void {
    // Every core kernel feature, and every optional one the configuration
    // turns on, before anything else touches the kernel (ADR-0027).
    try kernel.check(.of(cfg));
    sys.ignoreSigpipe();
    const nofile = sys.raiseFileLimit();
    const run_id = if (comptime wrk.evidence_enabled)
        @import("evidence_linux.zig").publishStartup(evidence_dir.?)
    else {};
    if (comptime !wrk.evidence_enabled) sys.raiseMemlockLimit();
    // Two fds per connection plus the rings, listeners and probes. This must
    // run before the first thread is spawned: after that, every doubling of
    // the table is an RCU grace period on the data path (issue #52).
    if (cfg.presize_fds) {
        const reach = sys.presizeFdTable(2 * @as(u64, cfg.max_conns) + 128);
        if (reach > 0) sys.info("fd table presized to {d} descriptors", .{reach});
    }

    const nworkers = cfg.workers;
    if (nworkers > worker_set.Workers.max_workers) return error.TooManyWorkers;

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
        .run_id = run_id,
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
    if (wrk.evidence_enabled)
        sys.info("evidence: schema=1 events_per_worker={d} directory={s}; partial worker/cancel coverage, serialized at worker exit", .{ wrk.evidence_capacity, evidence_dir.? });
    sys.info("{s}: {d} workers, {d} x {d}B buffers per worker, max {d} conns, nofile={d}", .{
        VERSION, nworkers, cfg.buffers, cfg.buffer_size, cfg.max_conns, nofile,
    });

    // Nothing between here and the shutdown below can fail: the workers and
    // the auxiliaries borrow this frame until that sequence has joined them.
    const owned_workers = try worker_set.Workers.start(gpa, &shared);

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
    owned_workers.stopAndJoin();
    if (health_thread) |h| h.join();
    if (stats_thread) |s| s.join();
    const completion = owned_workers.finish();

    metrics.logFinalCounters(&registry);
    if (completion.evidence_incomplete) return error.EvidenceIncomplete;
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
    _ = @import("rearm.zig");
    _ = @import("upstream.zig");
    _ = @import("proxyproto.zig");
    _ = @import("metrics.zig");
    _ = @import("worker.zig");
    _ = @import("workers.zig");
    _ = @import("tcp.zig");
    _ = @import("send_pipeline.zig");
    _ = @import("udp.zig");
    _ = @import("sys.zig");
    _ = @import("test_worker.zig");
    _ = @import("kernel.zig");
}
