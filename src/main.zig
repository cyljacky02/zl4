//! main.zig — CLI, auxiliaries, signals and the shutdown order. The run plan
//! and the shared state built from it are plan.zig's; `Workers` in
//! workers.zig owns the workers themselves.

const std = @import("std");
const sys = @import("sys.zig");
const kernel = @import("kernel.zig");
const config = @import("config.zig");
const plan = @import("plan.zig");
const claim = @import("claim.zig");
const inherit = @import("inherit.zig");
const send_pipeline = @import("send_pipeline.zig");
const upstream = @import("upstream.zig");
const metrics = @import("metrics.zig");
const health = @import("health.zig");
const control = @import("control.zig");
const recovery = @import("recovery.zig");
const udp = @import("udp.zig");
const pktinfo = @import("pktinfo.zig");
const wrk = @import("worker.zig");
const worker_set = @import("workers.zig");
const policy = @import("policy.zig");
const stop_deadline = @import("stop_deadline.zig");
const port_search = @import("port_search.zig");
const reuse = @import("reuse.zig");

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
    \\  -t, --test            check the configuration's run plan and exit; binds nothing
    \\  -w, --workers <n>     override the worker count
    \\  --update <socket>     submit the -c file as a routing-policy update to a
    \\                        running zl4's policy_socket; prints its answer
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

/// Whether this run passed its one activation decision (#178): before it,
/// a refusal has relayed nothing; after it, a failure ends a run that served.
var g_served = false;

/// `-w`, applied to a policy update's candidate as to the start (#179).
var g_workers_override: u32 = 0;

pub fn main(init: std.process.Init.Minimal) u8 {
    var arena_state = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena_state.deinit();
    const gpa = arena_state.allocator();

    var path: []const u8 = "zl4.conf";
    var test_only = false;
    var verbose = false;
    var workers_override: u32 = 0;
    var evidence_dir: ?[]const u8 = null;
    var update_socket: ?[]const u8 = null;
    var workers_given = false;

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
        } else if (eq(a, "--update")) {
            update_socket = args.next() orelse {
                sys.err("missing argument to --update", .{});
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
            workers_given = true;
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

    // `--update` submits a file to a running zl4; `-t`, `-w` and
    // `--evidence-dir` are a start's. Together they are refused, in any
    // order, before anything is read or sent (#179).
    if (update_socket != null and (test_only or workers_given or evidence_dir != null)) {
        sys.err("--update submits the -c file to a running zl4 and cannot be combined with -t, -w or --evidence-dir; nothing was submitted. To check a file alone, run -t without --update", .{});
        return 2;
    }

    const text = readFile(gpa, path) catch {
        sys.err("cannot read configuration '{s}'", .{path});
        return 2;
    };
    // The running process parses and compiles it; this one only sends it.
    if (update_socket) |sock| return policy.submit(sock, text);

    var cfg = config.parse(gpa, text) catch |e| {
        sys.err("configuration error: {s}", .{@errorName(e)});
        return 2;
    };
    defer cfg.deinit();
    // Command line wins over the file's `log` directive.
    if (cfg.log_level) |l| sys.level = l;
    if (verbose) sys.level = .debug;
    if (workers_override != 0) cfg.workers = workers_override;
    g_workers_override = workers_override;

    // The same plan for `-t` and for a start: whatever one refuses, the
    // other refuses with the same words, before anything is bound.
    const run_plan = plan.compile(&cfg, .this()) catch |e| {
        sys.err("configuration error: {s}", .{@errorName(e)});
        return 2;
    };

    if (test_only) {
        summarise(run_plan);
        sys.info("resources acquired: none; -t binds nothing and acquires nothing", .{});
        sys.info("configuration OK: this checked the plan only. Nothing was bound, and no kernel feature, permission or capacity was checked or acquired; a start does that and reports what it got", .{});
        return 0;
    }

    // From here on, no thread waits for stderr's reader (#178): a stalled
    // reader must not hold the activation, the stop or an update's answer.
    // Before any thread exists, so every thread writes through it.
    // A regular file, a terminal or another kind is written as before:
    // only a pipe and a socket are covered (README, Activation).
    switch (sys.Stderr.detach()) {
        .pipe, .socket, .direct => {},
        .unavailable => sys.deviation("stderr is a pipe and zl4 could not open a non-blocking description of its own (/proc/self/fd/2); its log writes stay blocking, so a reader that stops reading can hold this run, its stop included", .{}),
        .unidentified => sys.deviation("what stderr is could not be read (statx on descriptor 2 refused); its log writes stay blocking, so a reader that stops reading can hold this run, its stop included", .{}),
    }
    // Lines the reader has room for at exit go out; zl4 does not wait.
    defer _ = sys.Stderr.finish();

    if (wrk.evidence_enabled and evidence_dir == null) {
        sys.err("evidence build requires --evidence-dir pointing to a fresh existing directory", .{});
        return 2;
    }

    // Listening sockets the process that started this one passed to it
    // (inherit.zig). Matched to the plan before anything is claimed or bound;
    // a mismatch is the configuration's or the supervisor's to fix, not a
    // start to retry, and it leaves the sockets listening.
    var inherited = adoptInherited(init.environ, &cfg) catch return 2;
    defer inherited.release();

    run(gpa, run_plan, evidence_dir, &inherited) catch |e| {
        stop_deadline.settled(1);
        sys.err("fatal: {s}", .{@errorName(e)});
        // Two terminal outcomes, said apart (#178).
        if (g_served)
            sys.err("failed after serving: the run had passed its activation decision and served; its workers stopped as said above", .{})
        else
            sys.receipt("start refused before serving: no worker armed a listener, no check was sent and no metrics were answered; what this run bound or took is released, so the kernel resets or drops what it may have queued on listeners this run bound, while inherited listeners are only closed here, never shut down, and stay with their holder", .{});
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

fn summarise(run_plan: plan.Plan) void {
    const cfg = run_plan.cfg;
    var b1: [64]u8 = undefined;
    var b2: [64]u8 = undefined;
    sys.info("zero-copy transmit: {d} notification slots per direction (build-time; default 4)", .{send_pipeline.ZC_SLOTS});
    if (metrics.SLOT_USED_MASK)
        sys.info("zero-copy transmit: slot-use mask exported as zl4_zc_slot_used_mask (evidence-only build)", .{});
    for (cfg.listeners) |*l| {
        sys.info("listen {s} {s}  balance={s} servers={d} cell={s}", .{
            @tagName(l.proto), l.label(&b1), @tagName(l.balance), l.servers.len, run_plan.cellOf(l).name,
        });
        // The knob's proof of application for a rig, as `recv bundles:` is
        // for recv_bundle: on a small-message load the zero-copy counters
        // stay zero by construction, and without this line a zero-copy row
        // could be a plain row under another name (issue #59).
        if (kernel.sendsZeroCopy(l))
            sys.info("    zero-copy transmit: coalesced sends of {d}+ bytes go SEND_ZC/SENDMSG_ZC, usage reporting requested (Linux 6.2; refused once per worker below it)", .{l.zerocopy_min});
        if (l.proto == .udp) {
            // What `buffer_size` means for this listener, said once at start
            // rather than discovered from a counter. 65,527 bytes is the
            // longest payload an IPv6 datagram carries; IPv4's is 65,507.
            const reach: pktinfo.Reach = .of(l.proto, l.addr);
            if (udp.requestRoom(cfg.buffer_size, reach) < 65_527)
                sys.info("    datagrams are relayed whole up to {d} bytes from clients and {d} from servers; longer ones are dropped and counted in zl4_udp_oversized (`buffer_size 65k` has room for any UDP datagram)", .{
                    udp.requestRoom(cfg.buffer_size, reach), udp.replyRoom(cfg.buffer_size),
                });
            if (reach != .bound)
                sys.info("    wildcard UDP requires packet info to reply from the reached address for eligible unicast", .{});
        }
        for (l.servers) |s| {
            sys.info("    server {s} weight={d}", .{ s.addr.str(&b2), s.weight });
        }
    }
    run_plan.report();
}

/// What a start got, beside what the workers report: the descriptor limit
/// and table, and the namespace's automatic port range, before auxiliaries.
fn acquired(got: worker_set.Workers.Acquired, nofile: u64, control_slots: u64, reserved: []const recovery.Pool) plan.Acquired {
    return .{
        .control_slots = control_slots,
        // Read before any worker is activated: main still owns the pools.
        .recovery_reservations = recovery.wholeHeld(reserved),
        .recovery_slots = recovery.slotsHeld(reserved),
        .recovery_ports = recovery.portsHeld(reserved),
        .workers_running = got.running,
        .tcp_slots = got.tcp_slots,
        .udp_slots = got.udp_slots,
        .buffers = got.buffers,
        .nofile = nofile,
        .descriptors_in_use = sys.openDescriptorCount(),
        .source_ports = sys.localPortRange(),
    };
}

/// `zl4_listener_cell` series, one per listener, rendered once.
fn listenerCells(gpa: std.mem.Allocator, run_plan: plan.Plan) ![]metrics.ListenerCell {
    const cfg = run_plan.cfg;
    const out = try gpa.alloc(metrics.ListenerCell, cfg.listeners.len);
    for (cfg.listeners, out) |*l, *m| {
        var b: [64]u8 = undefined;
        m.* = .{
            .proto = @tagName(l.proto),
            .listener = try gpa.dupe(u8, l.label(&b)),
            .cell = run_plan.cellOf(l).name,
        };
    }
    return out;
}

// ---------------------------------------------------------------------------
// startup
// ---------------------------------------------------------------------------

fn adoptInherited(environ: std.process.Environ, cfg: *const config.Config) inherit.Error!inherit.Inherited {
    const n = try inherit.passedCount(environ.getPosix("LISTEN_PID"), environ.getPosix("LISTEN_FDS"), linux.getpid()) orelse
        return .{ .nlisteners = cfg.listeners.len };
    var fds: [plan.max_endpoints]sys.fd_t = undefined;
    for (fds[0..n], 0..) |*fd, i| fd.* = inherit.first_fd + @as(sys.fd_t, @intCast(i));
    return inherit.adopt(cfg, fds[0..n]);
}

fn run(gpa: std.mem.Allocator, run_plan: plan.Plan, evidence_dir: ?[]const u8, inherited: *inherit.Inherited) !void {
    const cfg = run_plan.cfg;
    // Every core kernel feature, and every optional one the configuration
    // turns on, before anything else touches the kernel (ADR-0027).
    try kernel.check(.of(cfg));
    // Every transport and port this run binds is claimed before the first
    // public bind, or the start is refused with no listener bound: a second
    // zl4 run must not join a serving run's SO_REUSEPORT groups (#175). Held
    // until the listeners have been closed below; the kernel frees them if
    // the process dies. claim.zig says what a claim does not protect from.
    sys.ignoreSigpipe();
    var admitted = try admitEndpoints(run_plan, inherited.row());
    defer admitted.claims.release();
    const nofile = admitted.nofile;
    const run_id = if (comptime wrk.evidence_enabled)
        @import("evidence_linux.zig").publishStartup(evidence_dir.?)
    else {};
    if (comptime !wrk.evidence_enabled) sys.raiseMemlockLimit();
    // Two fds per connection plus the rings, listeners and probes. This must
    // run before the first thread is spawned: after that, every doubling of
    // the table is an RCU grace period on the data path (issue #52).
    if (cfg.presize_fds) {
        const reach = sys.presizeFdTable(2 * @as(u64, cfg.max_conns) + 128 + reuse.restingAtMost(cfg, nofile));
        if (reach > 0) sys.info("fd table presized to {d} descriptors", .{reach});
    }

    const nworkers = run_plan.workers();

    // --- shared, read-mostly state -----------------------------------------
    var shared = try run_plan.share(gpa, &g_stop);
    const stats = shared.stats;
    shared.evidence_dir = evidence_dir;
    shared.run_id = run_id;
    shared.inherited = inherited.row();
    shared.ports = reuse.begin(cfg, nofile);
    shared.automatic_ports = port_search.automaticPorts(cfg);
    if (inherited.any()) {
        const borrowed = try gpa.alloc(bool, cfg.listeners.len);
        for (borrowed, inherited.row()) |*b, fd| b.* = fd >= 0;
        shared.borrowed = borrowed;
    }

    // --- signals ------------------------------------------------------------
    // Before any thread exists, and before any listener is bound: a start
    // that could not be stopped again is refused here (`StopSignals`).
    const signals = try StopSignals.open();
    defer signals.close();
    // How long the process outlives a stop request is the kernel's to hold
    // (#191): a run whose stop could not be bounded is refused here too.
    try stop_deadline.prepare(cfg.stop_timeout_ms, stats);

    // --- policy updates (#179) -------------------------------------------
    // Opt-in, and then required: bound before anything is staged, read only
    // by this thread once the run serves.
    var policy_ctl = try policy.Control.open(gpa, cfg, shared.groups, g_workers_override);
    if (policy_ctl) |*c| stop_deadline.policySocket(c);
    defer if (policy_ctl) |*c| {
        c.close();
        stop_deadline.policySocket(null);
    };
    if (upstream.POLICY_HOLD_TEST and cfg.policy_socket.len > 0 and cfg.policy_socket.len + 5 < upstream.policy_hold_path.len) {
        @memcpy(upstream.policy_hold_path[0..cfg.policy_socket.len], cfg.policy_socket);
        @memcpy(upstream.policy_hold_path[cfg.policy_socket.len..][0..5], ".hold");
        sys.warn("test adapter -Dpolicy-hold-test: a worker keeps its policy borrow while {s}.hold exists; not a release build", .{cfg.policy_socket});
    }

    // --- workers ------------------------------------------------------------
    summarise(run_plan);
    // --- control capacity (#171) ---------------------------------------
    // The check slots funded cells declared, planned here and acquired
    // below, once the plan's own ports are bound.
    var held_control = control.Control.init(gpa, cfg) catch |e| {
        inherited.release();
        return e;
    };
    defer held_control.close();
    // Every allocation the metrics document needs (#181, #182), made before
    // anything is staged: one that fails refuses the start with nothing to
    // release but the claims.
    const cells = try listenerCells(gpa, run_plan);
    const cell_names = try gpa.alloc([]const u8, cfg.cells.len);
    for (cfg.cells, cell_names) |*c, *name| name.* = c.name;
    const registry = metrics.Registry{
        .workers = stats,
        .start_ms = sys.nowMs(),
        .cells = cells,
        .groups = shared.groups,
        .budgets = &shared.budgets,
        .cell_names = cell_names,
        .control = held_control.pools,
        .recovery = shared.recovery,
        .worker_counts = &shared.worker_counts,
    };
    if (wrk.evidence_enabled)
        sys.info("evidence: schema=1 events_per_worker={d} directory={s}; partial worker/cancel coverage, serialized at worker exit", .{ wrk.evidence_capacity, evidence_dir.? });
    sys.info("{s}: {d} workers, {d} x {d}B buffers per worker, max {d} conns, nofile={d}", .{
        VERSION, nworkers, cfg.buffers, cfg.buffer_size, cfg.max_conns, nofile,
    });

    // --- auxiliaries (#177) -------------------------------------------------
    // What the configuration asks for besides the workers and the stop
    // signals is required: the health checker's allocations and a probe's
    // socket and connect, and the stats endpoint's socket, storage, client
    // I/O and accept are had or asked here, before any worker is staged, or
    // the start is refused, naming which and why. The stats port
    // is bound before any check slot, with the plan's listeners, so a slot's
    // bind(0) cannot take it (#171).
    var aux = Auxiliaries{
        .checker = .{ .shared = &shared, .control = &held_control },
        .stats = .{ .reg = &registry, .addr = cfg.stats orelse .{}, .stop = &g_stop },
        .stop = &g_stop,
    };
    // A refusal here returns with the inherited sockets untouched: no worker
    // has taken a reference yet and nothing here sets an option on them. The
    // caller's `defer inherited.release()` closes the run's own descriptors,
    // a close and never a shutdown, so the holder's listeners keep serving.
    try aux.prepare(cfg);

    // Staged, not serving: a start refused here has relayed nothing (#176).
    const owned_workers = worker_set.Workers.stage(gpa, &shared) catch |e| {
        aux.abandon();
        inherited.release();
        return e;
    };
    // Held from here to the stop: no worker serves yet, so Data has not
    // taken what is free. What cannot be held now is said, and the checker
    // asks for it again.
    held_control.acquire();
    owned_workers.acquireRecovery();
    run_plan.reportAcquired(acquired(owned_workers.acquired(), nofile, held_control.held(), shared.recovery.all));
    // Each worker took its own reference to every borrowed socket while it
    // was prepared, before staging; a staged worker holds that reference
    // until it is activated or abandoned. The run's own descriptors would otherwise keep a
    // reference until the process ends, past the workers' withdrawal.
    shared.inherited = &.{};
    inherited.release();

    // --- auxiliary threads --------------------------------------------------
    // Started gated: they probe and answer nothing until activation. A
    // thread that cannot be started refuses the start; the staged workers
    // are then released unserved, on their own threads (#176), and whatever
    // the auxiliaries had is closed and joined.
    aux.spawn() catch |e| {
        _ = owned_workers.finish();
        aux.abandon();
        return e;
    };

    // --- the activation decision (#178) -----------------------------------
    // Every required facility is staged: workers, signals, health, stats.
    // One decision lets all of them serve. A stop signal that arrived while
    // the run was staged is honoured here, whether main can read it or
    // another thread has it still: the run ends before it serves,
    // releasing the staged workers and auxiliaries unserved. A signal after
    // this point stops a serving run, through the drain below.
    const queued = signals.pending() catch |e| {
        _ = owned_workers.finish();
        aux.abandon();
        return e;
    };
    if (queued orelse stop_deadline.taken()) |signo| {
        _ = owned_workers.finish();
        aux.abandon();
        stop_deadline.settled(0);
        sys.receipt("stopped before serving: signal {d} arrived while the start was staged; no worker armed a listener and nothing was relayed, checked or answered. Closing the listening sockets this run bound resets or drops whatever the kernel may have queued on them; an inherited listener is only closed here, never shut down, so what is queued on it stays with its holder", .{signo});
        return;
    }

    // Nothing between here and the shutdown below can fail: the workers and
    // the auxiliaries borrow this frame until that sequence has joined them.
    // The one serving receipt comes first, then metrics answer, checks begin
    // and the workers serve. The listeners were bound when the workers were
    // staged: the kernel has been completing TCP handshakes and queueing
    // datagrams on them since, and an application gate cannot stop that.
    g_served = true;
    stop_deadline.serving();
    serving(&aux, owned_workers, cfg);
    // The decision's worker counts, published before the stats gate opens:
    // a scrape queued while staged gets them in its first answer.
    shared.worker_counts.activated(owned_workers.started, owned_workers.serving());
    aux.activate();
    owned_workers.activate();

    // --- wait for a signal --------------------------------------------------
    _ = signals.wait(&g_stop, if (policy_ctl) |*c| c else null, shared.groups);
    stop_deadline.arm();

    sys.receipt("shutting down: connections have {d} ms to finish (drain_timeout), and the process ends within {d} ms of the stop request (stop_timeout) whatever its threads do: status 0 once all has settled, 1 for a failure named below, {d} if main has to cut the stop, signal 9 if main cannot (137 as PID 1)", .{ cfg.drain_timeout_ms, cfg.stop_timeout_ms, stop_deadline.cut_status });
    owned_workers.stopAndJoin();
    aux.join();
    const completion = owned_workers.finish();
    // Every thread is joined: past here only the log and the exit are left,
    // and a deadline that passes meanwhile is no cut.
    const failed = completion.evidence_incomplete or completion.ring_unusable > 0 or completion.unsettled > 0;
    stop_deadline.settled(@intFromBool(failed));

    metrics.logFinalCounters(&registry);
    if (completion.evidence_incomplete) return error.EvidenceIncomplete;
    // A worker that stopped on an unusable ring stopped the proxy: nobody
    // asked for this exit. It drained what it could, like a shutdown, but it
    // must not also look like one, or a supervisor that restarts on failure
    // leaves the service down (`Restart=on-failure` sees status 0).
    if (completion.ring_unusable > 0) return error.WorkerRingUnusable;
    // A drain that could not prove its operations finished retained their
    // memory instead of releasing it: not a clean stop either (#189).
    if (completion.unsettled > 0) return error.WorkerUnsettled;
}

/// The health checker and the stats endpoint, when the configuration asks
/// for them (#177). Each one asked for is required: `prepare` acquires what
/// can fail before any worker is staged, `spawn` starts their threads gated,
/// and only `activate` lets them probe and answer. A start refused at any
/// step calls `abandon`, which joins what was started and releases what was
/// acquired. `self` must not move once `spawn` was called.
const Auxiliaries = struct {
    checker: health.Checker,
    stats: metrics.Server,
    stop: *const std.atomic.Value(bool),
    gate: std.atomic.Value(Gate) = .init(.closed),
    health_thread: ?std.Thread = null,
    stats_thread: ?std.Thread = null,

    const Gate = enum(u8) { closed, open, abandoned };

    fn prepare(self: *Auxiliaries, cfg: *const config.Config) !void {
        errdefer self.abandon();
        const checked = health.Checker.checkedTargets(cfg);
        if (checked > 0) self.checker.prepare() catch |e| {
            sys.err("health checker: `health` asks for active checks of {d} server(s), and the checker could not be prepared ({s}), so the start is refused before anything is staged", .{ checked, @errorName(e) });
            return e;
        };
        // A checker whose probes this host refuses would serve checks that
        // can never be issued: asked once here, needing no backend.
        if (checked > 0) try self.checker.verify();
        if (cfg.stats) |addr| {
            var b: [64]u8 = undefined;
            self.stats.open() catch |e| {
                sys.err("stats {s} is configured and its endpoint could not be opened (above), so the start is refused before anything is staged", .{addr.str(&b)});
                return e;
            };
        }
    }

    fn spawn(self: *Auxiliaries) !void {
        const cfg = self.checker.shared.cfg;
        var b: [64]u8 = undefined;
        if (self.checker.targets.len > 0) {
            self.health_thread = std.Thread.spawn(.{ .stack_size = 256 * 1024 }, healthMain, .{self}) catch |e| {
                sys.err("health checker: its thread could not be started ({s}); `health` asks for active checks of {d} server(s), so the start is refused before anything served", .{ @errorName(e), self.checker.targets.len });
                return e;
            };
        }
        if (cfg.stats) |addr| {
            self.stats_thread = std.Thread.spawn(.{ .stack_size = 256 * 1024 }, statsMain, .{self}) catch |e| {
                sys.err("stats endpoint {s}: its thread could not be started ({s}); `stats` asks for metrics, so the start is refused before anything served", .{ addr.str(&b), @errorName(e) });
                return e;
            };
        }
    }

    fn activate(self: *Auxiliaries) void {
        self.gate.store(.open, .release);
    }

    /// A start refused: nothing served. Joins and releases. Repeatable.
    fn abandon(self: *Auxiliaries) void {
        const held = self.stats.fd >= 0 or self.health_thread != null or self.stats_thread != null;
        self.gate.store(.abandoned, .release);
        stop_deadline.arm();
        self.join();
        if (held) sys.receipt("start refused: the auxiliaries it had acquired are joined and closed; none served", .{});
    }

    /// After the stop flag is set or the gate abandoned: join, then release.
    fn join(self: *Auxiliaries) void {
        // One that never returns holds this join until `stop_timeout`.
        if (self.health_thread) |t| {
            stop_deadline.waitingFor(.health);
            t.join();
        }
        if (self.stats_thread) |t| {
            stop_deadline.waitingFor(.stats);
            t.join();
        }
        stop_deadline.waitingFor(.nothing);
        self.health_thread = null;
        self.stats_thread = null;
        self.stats.close();
        self.checker.release();
    }

    /// True once the gate opens; false when the start is abandoned or the
    /// run stops first.
    fn awaitActivation(self: *Auxiliaries) bool {
        while (true) {
            switch (self.gate.load(.acquire)) {
                .open => return true,
                .abandoned => return false,
                .closed => if (self.stop.load(.acquire)) return false,
            }
            sys.sleepMs(2);
        }
    }

    fn healthMain(self: *Auxiliaries) void {
        stop_deadline.letStopsIn();
        if (self.awaitActivation()) self.checker.run();
    }

    fn statsMain(self: *Auxiliaries) void {
        stop_deadline.letStopsIn();
        if (self.awaitActivation()) self.stats.run();
    }
};

/// The run's one serving receipt (#178): what passed the activation
/// decision, and what the kernel did before it.
fn serving(aux: *const Auxiliaries, workers: *const worker_set.Workers, cfg: *const config.Config) void {
    var sb: [96]u8 = undefined;
    var ab: [64]u8 = undefined;
    // The address the endpoint bound, not the configured one: port 0 names
    // the port the kernel chose.
    const stats = if (cfg.stats != null)
        std.fmt.bufPrint(&sb, "stats endpoint on http://{s}/metrics", .{aux.stats.addr.str(&ab)}) catch "stats endpoint on"
    else
        "no stats endpoint";
    sys.receipt("serving: {d}/{d} workers running; health checks of {d} server(s); {s}; stop signals read through signalfd. Activation gates zl4 alone: its listeners were bound while staged, so the kernel may have completed TCP handshakes and queued datagrams on them before this line; the workers take those from now on, which is not a delivery. A promise that no client is accepted before this line needs an exposure gate outside zl4", .{
        workers.serving(), cfg.workers, aux.checker.targets.len, stats,
    });
}

const Admitted = struct { claims: claim.Claims, nofile: u64 };

/// The descriptor limit raised, then every endpoint claimed. A claim is a
/// descriptor, so a soft limit below the claim count that the hard limit
/// would allow must not refuse the start before it has been raised.
fn admitEndpoints(run_plan: plan.Plan, borrowed: []const sys.fd_t) claim.Error!Admitted {
    const nofile = sys.raiseFileLimit();
    return .{ .claims = try claim.Claims.acquire(run_plan, borrowed), .nofile = nofile };
}

/// The signals that stop zl4, and the descriptor that reads them.
///
/// SIGINT, SIGTERM and SIGQUIT are blocked before any thread exists, and only
/// main ever acts on one, by polling and reading a `signalfd`. The other
/// threads let them in, but only to start `stop_timeout` and pass the signal
/// on to main (stop_deadline.zig, #191). That makes the descriptor the only
/// way a signal can ask for the drain. Blocked with nothing reading them, the
/// three would stay pending for good: the proxy would serve, and only SIGKILL,
/// which drains nothing, would end it. So `open` either returns a reader it
/// has seen work or fails with the signal mask as it found it, and main
/// refuses the start before a listener is bound. There is no mode that waits
/// without one.
const StopSignals = struct {
    fd: sys.fd_t,

    const Cause = enum { signal, stop_flag };

    fn set() linux.sigset_t {
        var mask = linux.sigemptyset();
        linux.sigaddset(&mask, linux.SIG.INT);
        linux.sigaddset(&mask, linux.SIG.TERM);
        linux.sigaddset(&mask, linux.SIG.QUIT);
        return mask;
    }

    fn open() !StopSignals {
        const mask = set();
        var before = linux.sigemptyset();
        const blocked = linux.errno(linux.sigprocmask(linux.SIG.BLOCK, &mask, &before));
        if (blocked != .SUCCESS) {
            sys.err("the stop signals could not be blocked: sigprocmask answered {s} (errno {d})", .{ errnoName(blocked), @backingInt(blocked) });
            return error.StopSignalsUnavailable;
        }
        // On any refusal below: the mask as it was found, not merely the
        // three unblocked, since one may have been blocked on purpose.
        errdefer _ = linux.sigprocmask(linux.SIG.SETMASK, &before, null);
        const rc = linux.signalfd(-1, &mask, linux.SFD.CLOEXEC);
        const refused = linux.errno(rc);
        if (refused != .SUCCESS) {
            sys.err("signalfd was refused with {s} (errno {d}): SIGTERM, SIGINT and SIGQUIT are read through it, so without it zl4 could only be stopped with SIGKILL, which drains nothing. Under a seccomp profile, allow signalfd4; EMFILE, ENFILE and ENOMEM are descriptor and memory limits", .{ errnoName(refused), @backingInt(refused) });
            return error.StopSignalsUnavailable;
        }
        const fd: sys.fd_t = @intCast(rc);
        errdefer sys.closeFd(fd);
        // `wait` polls the descriptor. A policy that allows signalfd4 and
        // refuses the poll would leave the same process nobody can stop, so
        // the poll is asked once here, where a refusal can still be one: the
        // very call `wait` makes (two descriptors and WAIT_MS), not a
        // smaller one a filter could tell apart: seccomp sees a call's
        // arguments, not the descriptors they point to. The second is
        // `never_open`, which poll reports (POLLNVAL) without waiting, so a
        // start does not sit out WAIT_MS. Nothing is read: a signal it sees
        // stays queued for the activation decision.
        var pfd = waitSet(fd, never_open);
        const polled = linux.errno(linux.poll(&pfd, pfd.len, WAIT_MS));
        if (polled != .SUCCESS and polled != .INTR) {
            sys.err("poll on the signalfd was refused with {s} (errno {d}): the stop signals could not be waited for. Under a seccomp profile, allow poll and ppoll", .{ errnoName(polled), @backingInt(polled) });
            return error.StopSignalsUnavailable;
        }
        return .{ .fd = fd };
    }

    /// The longest `wait` goes without looking at the stop flag, and its
    /// poll's timeout.
    const WAIT_MS = 200;

    /// A number no descriptor can have: Linux keeps `fs.nr_open` below it.
    const never_open: sys.fd_t = std.math.maxInt(sys.fd_t);

    /// What `wait` polls: the signalfd first, then the policy socket (-1
    /// when there is none, which poll skips).
    fn waitSet(signal_fd: sys.fd_t, updates_fd: sys.fd_t) [2]linux.pollfd {
        return .{
            .{ .fd = signal_fd, .events = linux.POLL.IN, .revents = 0 },
            .{ .fd = updates_fd, .events = linux.POLL.IN, .revents = 0 },
        };
    }

    /// At the activation decision (#178): a stop signal already queued,
    /// consumed, as its number; null when the descriptor verifiably has
    /// none. Interrupted calls are asked again. Anything else (a failed
    /// poll, an error or hangup flag, ready without POLLIN, a failed or
    /// short read) means the stop signals cannot be verified: named, and
    /// an error, so the start is refused before serving. Never blocks: the
    /// read is made only once the poll reported POLLIN.
    fn pending(self: StopSignals) error{StopSignalsUnverified}!?u32 {
        var pfd = [_]linux.pollfd{.{ .fd = self.fd, .events = linux.POLL.IN, .revents = 0 }};
        const rc = while (true) {
            pfd[0].revents = 0;
            const r = linux.poll(&pfd, 1, 0);
            switch (linux.errno(r)) {
                .SUCCESS => break r,
                .INTR => continue,
                else => |e| {
                    sys.err("the activation decision could not verify the stop signals: poll on the signalfd answered {s} (errno {d}), so the start is refused before serving", .{ errnoName(e), @backingInt(e) });
                    return error.StopSignalsUnverified;
                },
            }
        };
        if (rc == 0) return null;
        const bad = linux.POLL.ERR | linux.POLL.HUP | linux.POLL.NVAL;
        if (pfd[0].revents & bad != 0 or pfd[0].revents & linux.POLL.IN == 0) {
            sys.err("the activation decision could not verify the stop signals: poll on the signalfd answered {d} with revents 0x{x} (error, hangup or invalid, or ready without POLLIN), so the start is refused before serving", .{ rc, pfd[0].revents });
            return error.StopSignalsUnverified;
        }
        var info: linux.signalfd_siginfo = undefined;
        const n = while (true) {
            const r = linux.read(self.fd, std.mem.asBytes(&info), @sizeOf(linux.signalfd_siginfo));
            switch (linux.errno(r)) {
                .SUCCESS => break r,
                .INTR => continue,
                else => |e| {
                    sys.err("the activation decision could not verify the stop signals: reading the signalfd answered {s} (errno {d}) after POLLIN, so the start is refused before serving", .{ errnoName(e), @backingInt(e) });
                    return error.StopSignalsUnverified;
                },
            }
        };
        if (n != @sizeOf(linux.signalfd_siginfo)) {
            sys.err("the activation decision could not verify the stop signals: reading the signalfd returned {d} of {d} bytes, so the start is refused before serving", .{ n, @sizeOf(linux.signalfd_siginfo) });
            return error.StopSignalsUnverified;
        }
        return info.signo;
    }

    /// Returns when a stop signal arrives, or when `stop` is set: a worker
    /// whose ring became unusable sets it (worker.zig). The flag is looked at
    /// every WAIT_MS.
    /// A poll that fails is asked again every WAIT_MS, never spun on. While
    /// it fails no stop signal is read: the log says so once, with the
    /// errno, and once more when the poll works again. The stop flag still
    /// ends the wait; whether a run whose signals cannot be read should end
    /// is not decided here (#177).
    /// `updates`, when the configuration has a policy socket, is served
    /// between polls; the signal descriptor is always looked at first.
    /// Every wake also looks again at any listener's fail-open change left
    /// dirty (`Group.recheckFailOpen`, #179), so one is not stranded when no
    /// later input arrives.
    fn wait(self: StopSignals, stop: *const std.atomic.Value(bool), updates: ?*policy.Control, groups: []upstream.Group) Cause {
        var info: [128]u8 = undefined; // one signalfd_siginfo
        var failed: u64 = 0;
        while (!stop.load(.acquire)) {
            // Lines a slow reader left kept go out when it has room.
            sys.Stderr.pump();
            for (groups) |*g| g.recheckFailOpen();
            var pfd = waitSet(self.fd, if (updates) |u| u.fd else -1);
            const rc = linux.poll(&pfd, pfd.len, WAIT_MS);
            switch (linux.errno(rc)) {
                .SUCCESS => if (failed > 0) {
                    sys.info("stop signals: poll on the signalfd works again after {d} failed polls; stop signals are read again", .{failed});
                    failed = 0;
                },
                .INTR => {},
                // `open` saw this very poll work. Waited out, never spun on.
                else => |e| {
                    if (failed == 0)
                        sys.err("stop signals: poll on the signalfd failed with {s} (errno {d}); no stop signal is read while it fails; asked every {d} ms, and said once until it works", .{ errnoName(e), @backingInt(e), WAIT_MS });
                    failed +|= 1;
                    sys.sleepMs(WAIT_MS);
                    continue;
                },
            }
            if (linux.errno(rc) == .INTR or rc == 0) continue;
            if (pfd[0].revents == 0) {
                if (updates) |u| u.serve();
                continue;
            }
            // Ready: a stop signal is pending, or the descriptor is broken.
            // Either way the wait is over. Only an interrupted read is
            // asked again; any other answer cannot un-ask the stop.
            if (linux.errno(linux.read(self.fd, &info, info.len)) == .INTR) continue;
            return .signal;
        }
        return .stop_flag;
    }

    /// The signals stay blocked: unblocked here, one that arrived during the
    /// drain would kill the process on the way to its exit status.
    fn close(self: StopSignals) void {
        sys.closeFd(self.fd);
    }
};

fn errnoName(e: linux.E) []const u8 {
    return std.enums.tagName(linux.E, e) orelse "an unnamed errno";
}

/// Runs `body` in a forked child and requires it to succeed: a seccomp filter
/// and a signal mask cannot be undone, and neither may reach the test runner.
fn inChild(comptime body: fn () anyerror!void) !void {
    if (@import("builtin").target.os.tag != .linux) return error.SkipZigTest;
    const pid = linux.fork();
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(pid));
    if (pid == 0) {
        body() catch |e| {
            if (e == error.SkipZigTest) linux.exit_group(77);
            std.debug.print("stop signal child: {s}\n", .{@errorName(e)});
            linux.exit_group(1);
        };
        linux.exit_group(0);
    }
    var status: i32 = undefined;
    const deadline = sys.nowMs() + 15_000;
    while (true) {
        const rc = linux.waitpid(@intCast(pid), &status, linux.W.NOHANG);
        if (linux.errno(rc) == .INTR) continue;
        try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(rc));
        if (rc != 0) break;
        if (sys.nowMs() >= deadline) {
            _ = linux.kill(@intCast(pid), .KILL);
            while (linux.errno(linux.waitpid(@intCast(pid), &status, 0)) == .INTR) {}
            return error.StopSignalChildTimedOut;
        }
        sys.sleepMs(1);
    }
    const st: u32 = @bitCast(status);
    try std.testing.expect(linux.W.IFEXITED(st));
    if (linux.W.EXITSTATUS(st) == 77) return error.SkipZigTest;
    try std.testing.expectEqual(@as(u8, 0), linux.W.EXITSTATUS(st));
}

/// Which of SIGINT, SIGTERM and SIGQUIT the calling thread has blocked.
fn blockedStopSignals() ![3]bool {
    var now = linux.sigemptyset();
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.sigprocmask(linux.SIG.BLOCK, null, &now)));
    return .{ linux.sigismember(&now, linux.SIG.INT), linux.sigismember(&now, linux.SIG.TERM), linux.sigismember(&now, linux.SIG.QUIT) };
}

/// `open` under a seccomp filter that answers `errno` to `denied`, which must
/// refuse and leave the signal mask exactly as it was: here SIGINT blocked
/// beforehand, as a parent may leave it, and the other two not.
fn refusedOpenRestoresTheMask(denied: linux.SYS, errno: linux.E) !void {
    var int_only = linux.sigemptyset();
    linux.sigaddset(&int_only, linux.SIG.INT);
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.sigprocmask(linux.SIG.BLOCK, &int_only, null)));
    const before = try blockedStopSignals();
    try std.testing.expectEqual([3]bool{ true, false, false }, before);

    const filter = [_]sys.SockFilter{
        .{ .code = 0x20, .jt = 0, .jf = 0, .k = @offsetOf(linux.SECCOMP.data, "nr") },
        .{ .code = 0x15, .jt = 0, .jf = 1, .k = @intCast(@backingInt(denied)) },
        .{ .code = 0x06, .jt = 0, .jf = 0, .k = linux.SECCOMP.RET.ERRNO | @as(u32, @backingInt(errno)) },
        .{ .code = 0x06, .jt = 0, .jf = 0, .k = linux.SECCOMP.RET.ALLOW },
    };
    const program = sys.SockFprog{ .len = filter.len, .filter = &filter };
    if (linux.errno(linux.prctl(@backingInt(linux.PR.SET_NO_NEW_PRIVS), 1, 0, 0, 0)) != .SUCCESS) return error.SkipZigTest;
    if (linux.errno(linux.seccomp(linux.SECCOMP.SET_MODE_FILTER, 0, &program)) != .SUCCESS) return error.SkipZigTest;
    try std.testing.expectError(error.StopSignalsUnavailable, StopSignals.open());
    try std.testing.expectEqual(before, try blockedStopSignals());
}

// Until this was required, a refused signalfd left the three signals blocked
// and the wait watching the stop flag alone: the proxy reported its workers
// running and SIGTERM stayed pending for good. EMFILE is one way to be
// refused; a seccomp profile that omits signalfd4 answers EPERM or ENOSYS the
// same way.
test "a refused signal reader refuses the start and leaves the signal mask as it was" {
    try inChild(struct {
        fn body() !void {
            try refusedOpenRestoresTheMask(.signalfd4, .MFILE);
        }
    }.body);
}

// A reader that opens but cannot be polled is the same process nobody can
// stop. Zig's `poll` is `ppoll` where the architecture has no `poll`.
test "a signal reader that cannot be polled refuses the start too" {
    try inChild(struct {
        fn body() !void {
            const polling: linux.SYS = if (@hasField(linux.SYS, "poll")) .poll else .ppoll;
            try refusedOpenRestoresTheMask(polling, .PERM);
        }
    }.body);
}

test "a stop signal ends the wait, and so does the stop flag set while it waits" {
    try inChild(signalOrFlagEndsTheWait);
}

fn signalOrFlagEndsTheWait() !void {
    const signals = try StopSignals.open();
    defer signals.close();
    try std.testing.expectEqual([3]bool{ true, true, true }, try blockedStopSignals());
    var stop = std.atomic.Value(bool).init(false);
    for ([_]linux.SIG{ .TERM, .INT, .QUIT }) |sig| {
        // Blocked, it stays pending until the wait reads it.
        try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.kill(linux.getpid(), sig)));
        try std.testing.expectEqual(StopSignals.Cause.signal, signals.wait(&stop, null, &.{}));
    }
    // No signal now: only the flag, set by another thread as a worker would.
    const setter = try std.Thread.spawn(.{}, struct {
        fn run(flag: *std.atomic.Value(bool)) void {
            sys.sleepMs(20);
            flag.store(true, .release);
        }
    }.run, .{&stop});
    try std.testing.expectEqual(StopSignals.Cause.stop_flag, signals.wait(&stop, null, &.{}));
    setter.join();
}

// A claim is a descriptor, one per transport and port, up to 257 of them. A
// soft descriptor limit lower than that, which startup raises to the hard
// limit anyway, must not refuse the start on the way there (#175).
test "endpoint claims are taken once the descriptor limit has been raised" {
    try inChild(claimsAfterRaisingTheLimit);
}

fn claimsAfterRaisingTheLimit() !void {
    const ports = 48;
    var rl = try posix.getrlimit(.NOFILE);
    if (rl.max < 256) return error.SkipZigTest;
    rl.cur = 32;
    try posix.setrlimit(.NOFILE, rl);
    // Above the default ephemeral range, and apart per test binary.
    const base: u16 = @intCast(61000 + @as(u32, @intCast(linux.getpid())) % 60 * 64);
    var text: [ports * 64]u8 = undefined;
    var n: usize = 0;
    for (0..ports) |i| {
        n += (try std.mem.print(text[n..], "listen udp 127.0.0.1:{d} {{ server 10.0.0.1:1 }}\n", .{base + i})).len;
    }
    var cfg = try config.parse(std.heap.page_allocator, text[0..n]);
    defer cfg.deinit();
    const p = try plan.compile(&cfg, .{ .cpus = 4 });
    var admitted = try admitEndpoints(p, &.{});
    defer admitted.claims.release();
    try std.testing.expectEqual(@as(usize, ports), admitted.claims.n);
    try std.testing.expect(admitted.nofile >= 256);
}

comptime {
    _ = @import("config.zig");
    _ = @import("plan.zig");
    _ = @import("control.zig");
    _ = @import("budget.zig");
    _ = @import("claim.zig");
    _ = @import("stop_deadline.zig");
    _ = @import("inherit.zig");
    _ = @import("pool.zig");
    _ = @import("bufring.zig");
    _ = @import("rearm.zig");
    _ = @import("upstream.zig");
    _ = @import("policy.zig");
    _ = @import("health.zig");
    _ = @import("proxyproto.zig");
    _ = @import("metrics.zig");
    _ = @import("worker.zig");
    _ = @import("workers.zig");
    _ = @import("tcp.zig");
    _ = @import("send_pipeline.zig");
    _ = @import("udp.zig");
    _ = @import("pktinfo.zig");
    _ = @import("port_search.zig");
    _ = @import("recovery.zig");
    _ = @import("reuse.zig");
    _ = @import("sys.zig");
    _ = @import("test_worker.zig");
    _ = @import("kernel.zig");
}
