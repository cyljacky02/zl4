//! workers.zig — ownership of one proxy run's workers, from bind to release.
//!
//! A run's workers are staged, then activated (#176). `stage` binds every
//! worker's sockets, starts its thread and waits until each has initialized
//! or failed, then checks what the run needs of them; a staged worker holds
//! its ring and its sockets and arms nothing, so nothing it was sent is
//! relayed. Only `activate` lets them serve. A start refused before that
//! releases the staged workers on their own threads, and a connection the
//! kernel queued for one of them is reset when its socket closes: no backend
//! sees anything from a run that was refused.
//!
//! Shared configuration, backend state, counters and the stop flag are borrowed
//! until finish and until main has joined its auxiliary threads. Worker records
//! never move after spawning. Each worker creates its ring and every allocation
//! it touches on its own thread, and normally releases them there too. An
//! unusable ring instead retains its backing until process exit. The owner
//! keeps only what it made before handover. No relay behavior lives here.

const std = @import("std");
const sys = @import("sys.zig");
const wrk = @import("worker.zig");
const recovery = @import("recovery.zig");
const plan = @import("plan.zig");
const stop_deadline = @import("stop_deadline.zig");
const linux = sys.linux;

/// How the run ended, read from the worker records before `finish` frees
/// them: afterwards nothing else says why the workers stopped. What it means
/// for the process's exit status is main's to decide.
pub const Completion = struct {
    evidence_incomplete: bool = false,
    /// Workers whose `run` returned on an unusable ring instead of draining.
    /// Any such worker also set the stop flag, so the others drained because
    /// of it and not because a signal asked.
    ring_unusable: u32 = 0,
    /// Workers whose drain gave up waiting for final completions (#189): they
    /// retained their backing like an unusable ring, and also set the stop
    /// flag. The stop did not complete as asked.
    unsettled: u32 = 0,
};

/// Whether staged workers may serve: decided once, by the owner.
pub const Gate = enum(u8) {
    /// Initialized workers wait, armed with nothing.
    staged,
    /// `activate`: they arm their listeners and serve.
    active,
    /// The start was refused: they release what they made, unserved.
    abandoned,
};

pub const Workers = struct {
    /// The plan refuses more (`plan.compile`), and sizes the counters to match.
    pub const max_workers = plan.max_workers;

    allocator: std.mem.Allocator,
    shared: *wrk.Shared,
    threads: []WorkerThread,
    listener_fds: []sys.fd_t,
    /// Workers whose sockets were bound and whose thread was spawned.
    started: usize = 0,
    /// Of those, the ones that initialized: staged at the gate until
    /// `activate`, and serving from then on.
    staged: usize = 0,
    gate: std.atomic.Value(Gate) = .init(.staged),
    joined: bool = false,

    const WorkerThread = struct {
        worker: wrk.Worker,
        thread: std.Thread = undefined,
        end: wrk.Worker.RunEnd = .drained,
        gate: *const std.atomic.Value(Gate),
    };

    // The partial-start policy: a run may serve with fewer workers than
    // configured, as long as one serves, unless its plan relies on fixed
    // capacity (`plan.membership`: an evidence build, `reuseport_steer cpu`
    // or an enforced cell), which needs every configured worker (#178).
    // Where a partial start applies, `activate` says so, with the
    // configured count.

    /// Every kernel feature the configuration needs must already be checked
    /// (`kernel.check`, ADR-0027), the fd table presized when configured
    /// (ADR-0022) and signals blocked, all before any thread exists. Success
    /// means every started worker has crossed the readiness barrier, the run
    /// meets what it needs of its workers (`plan.membership`) and
    /// configured steering is attached, and that no worker serves yet: each
    /// initialized one waits, staged, for `activate`, while the kernel queues
    /// whatever arrives on its sockets. On error nothing has served: every
    /// started worker is joined, having released what `init` made on its own
    /// thread and closed its sockets, before the error returns.
    pub fn stage(allocator: std.mem.Allocator, shared: *wrk.Shared) !*Workers {
        const nworkers = shared.cfg.workers;
        if (nworkers > max_workers) return error.TooManyWorkers;
        // `Plan.share` sized them: worker i counts into stats[i], unchecked.
        if (shared.stats.len != nworkers) return error.StatsNotPlanned;
        const self = try allocator.create(Workers);
        const threads = allocator.alloc(WorkerThread, nworkers) catch |e| {
            allocator.destroy(self);
            return e;
        };
        const fds = allocator.alloc(sys.fd_t, nworkers * shared.cfg.listeners.len) catch |e| {
            allocator.free(threads);
            allocator.destroy(self);
            return e;
        };
        self.* = .{ .allocator = allocator, .shared = shared, .threads = threads, .listener_fds = fds };
        self.launch() catch |e| {
            const staged = self.staged; // `finish` frees `self`
            _ = self.finish();
            if (staged > 0) sys.receipt("start refused before serving: {d} staged worker(s) released their sockets without arming a listener; nothing was relayed", .{staged});
            return e;
        };
        return self;
    }

    /// Let the staged workers serve: each arms its listeners, and takes what
    /// the kernel queued while it waited. Once, after `stage` succeeded and
    /// before `stopAndJoin`. Warns of a partial start; the run's one serving
    /// receipt, which counts `serving` against the configured, is main's.
    pub fn activate(self: *Workers) void {
        std.debug.assert(!self.joined);
        const configured = self.shared.cfg.workers;
        if (self.staged < configured)
            sys.deviation("partial start: {d} of {d} configured workers serve ({d} started); this plan relies on no fixed capacity, so a partial start is permitted and the rest are not replaced", .{ self.staged, configured, self.started });
        self.gate.store(.active, .release);
        for (self.threads[0..self.started]) |*t| sys.eventFdPost(t.worker.wake_fd);
    }

    /// Workers that initialized: staged until `activate`, serving after it.
    pub fn serving(self: *const Workers) usize {
        return self.staged;
    }

    fn launch(self: *Workers) !void {
        const cfg = self.shared.cfg;
        const nworkers = cfg.workers;
        const nlisteners = cfg.listeners.len;
        const ncpu = sys.cpuCount();
        // Worker 0's row of listening sockets, copied before its thread starts.
        // The attach below needs one member of each reuseport group and cannot
        // read it out of `listener_fds`: `Worker.init` moves each entry into
        // its `Listener` and leaves -1 behind, on the worker's own thread, so
        // by then the read races the worker and would intermittently attach to
        // nothing. The attach happens only once every started worker has
        // staged, and only when every one of them initialized: worker 0 then
        // still holds these descriptors, since a staged worker closes nothing
        // until it is activated or abandoned.
        const steer_fds: []sys.fd_t = if (cfg.reuseport_steer == .cpu)
            try self.allocator.alloc(sys.fd_t, nlisteners)
        else
            &.{};
        defer self.allocator.free(steer_fds);

        // One row of listening sockets per worker. `prepare` binds them from
        // this loop, so each `SO_REUSEPORT` group receives worker 0's socket
        // first, then worker 1's, and so on: group slot i belongs to worker i.
        // Whether that slot is also *on* CPU i depends on `affinity` and on
        // nworkers not exceeding ncpu, since `cpu` below wraps. See
        // `Worker.prepare`, ADR-0016.
        for (self.threads, 0..) |*t, i| {
            t.* = .{ .worker = .{
                .id = @intCast(i),
                .cpu = @intCast(i % ncpu),
                .shared = self.shared,
                .stats = &self.shared.stats[i],
            }, .gate = &self.gate };
            t.worker.prepare(self.listener_fds[i * nlisteners ..][0..nlisteners]) catch |e| {
                sys.err("worker {d} failed to start: {s}", .{ i, @errorName(e) });
                break;
            };
            if (i == 0 and steer_fds.len > 0) @memcpy(steer_fds, self.listener_fds[0..nlisteners]);
            t.thread = std.Thread.spawn(.{ .stack_size = 512 * 1024 }, workerMain, .{t}) catch |e| {
                sys.err("worker {d} thread spawn failed: {s}", .{ i, @errorName(e) });
                // This worker is not in threads[0..started], so `finish` will
                // never release it: release what prepare bound here, or the
                // sockets and its eventfd leak for the life of the process.
                t.worker.closePrepared();
                break;
            };
            self.started += 1;
        }
        if (self.started == 0) return error.NoWorkers;

        // Wait for every worker to finish binding its ring before deciding
        // anything, so a startup failure is reported as one instead of as
        // traffic errors later. None serves yet: each waits at the gate. A
        // worker that failed has already closed its listening sockets
        // (`workerMain`), so a partial start serves from staged workers only.
        stop_deadline.waitingFor(.staging);
        var live: usize = 0;
        while (true) {
            var pending = false;
            live = 0;
            for (self.threads[0..self.started]) |*t| {
                switch (t.worker.ready.load(.acquire)) {
                    0 => pending = true,
                    1 => live += 1,
                    else => {},
                }
            }
            if (!pending) break;
            // A stop may come now, with no other thread able to see it.
            stop_deadline.look();
            sys.sleepMs(1);
        }
        stop_deadline.waitingFor(.nothing);
        self.staged = live;
        if (live == 0) return error.NoWorkers;
        // A plan that relies on fixed capacity needs every configured
        // worker (#178): a worker whose thread was refused, or whose `init`
        // failed, refuses the start before anything serves.
        const needs = plan.membership(cfg, wrk.evidence_enabled);
        if (needs != .partial_permitted and live != nworkers) {
            var why: [192]u8 = undefined;
            sys.err("{d} of {d} configured workers initialized ({d} started), and this plan needs every worker it configured: {s}; a partial start is refused", .{ live, nworkers, self.started, needs.describe(&why) });
            return error.PartialStartRefused;
        }

        // Only meaningful when the workers are actually on cores 0..live-1;
        // unpinned, "the worker cores" names nothing.
        if (cfg.affinity) checkReceiveLocality(self.allocator, live, ncpu);

        // ADR-0016's steering, attached once per reuseport group. Deliberately
        // after the readiness barrier: the check below reads what each worker
        // actually managed to do, and that is only settled once it has run
        // `init`.
        //
        // `started`, not `nworkers`, is the modulus — a worker that failed to
        // start leaves a smaller group, and a program indexing past the end of
        // one is answered by the kernel with a fallback to the 4-tuple hash,
        // i.e. by silently not steering.
        if (cfg.reuseport_steer == .cpu) {
            // What the configuration alone can rule out, the plan already
            // has, for the workers it planned. Asked again for the workers
            // that started; then what they did is checked below.
            if (!plan.steeringPossible(cfg, self.started, ncpu)) return error.SteerPreconditions;
            // The rest is checked as outcome, not as intent. `affinity on` is a request:
            // `sys.pinToCpu` warns and carries on, so a process confined to a
            // cpuset that does not start at 0 fails every pin while `cpuCount`
            // still reports a plausible number. Asking the workers whether they
            // landed is the only way to tell that apart from a healthy start,
            // and the failure it prevents is the silent one — every connection
            // steered to a worker that is not on the interrupt's CPU.
            // Every worker that bound a socket must still be running.
            // `started` counts workers whose sockets joined the group, and it
            // is the modulus the program divides by; a worker that bound and
            // then failed `init` closed its sockets before the barrier saw
            // it fail, leaving a group smaller than that modulus. The kernel
            // answers an index past the end of a group by falling back to the
            // 4-tuple hash — so the proxy would run with steering configured,
            // no error anywhere, and a share of connections quietly not
            // steered at all.
            if (live != self.started) {
                sys.err("reuseport_steer cpu requires every worker to be running ({d} of {d} started): the group is smaller than the program's modulus, so some connections would fall back to the hash", .{ live, self.started });
                return error.SteerPreconditions;
            }
            for (self.threads[0..self.started], 0..) |*t, i| {
                if (t.worker.ready.load(.acquire) == 1 and t.worker.pinned.load(.acquire) == 0) {
                    sys.err("reuseport_steer cpu: worker {d} is not pinned to cpu {d}, so steering would send its share of the traffic to whichever worker is", .{ i, i });
                    return error.SteerPreconditions;
                }
            }
            // TCP only. ADR-0002 rests the lock-free, worker-private UDP
            // session table on the kernel hashing a 4-tuple to one worker for
            // the flow's lifetime; steering by `raw_smp_processor_id()`
            // replaces that with "wherever this datagram's interrupt landed",
            // which is not a property of the flow. ADR-0016 asks for none of
            // this on UDP, and taking the pinning guarantee away from the
            // session table is not something to do as a side effect of a TCP
            // experiment.
            var attached: usize = 0;
            for (cfg.listeners, 0..) |*lc, j| {
                if (lc.proto != .tcp) continue;
                try sys.attachReuseportCbpf(steer_fds[j], @intCast(self.started));
                attached += 1;
            }
            sys.info("reuseport steering: cpu -> worker, {d} slots across {d} tcp listener(s)", .{ self.started, attached });
        }
    }

    /// Signal the same stop flag auxiliary threads observe, wake every spawned
    /// worker, and join it. Repeatable while the owned handle remains valid.
    /// This preserves graceful drain on usable rings. Before join returns,
    /// each worker either released what `init` made on its own thread or
    /// withdrew listeners and retained backing after a fatal ring failure.
    /// Workers never activated are abandoned: they release unserved.
    /// A worker that never returns holds this join: `stop_timeout`, started
    /// here if no signal or failure did already, ends the process then.
    pub fn stopAndJoin(self: *Workers) void {
        if (self.joined) return;
        _ = self.gate.cmpxchgStrong(.staged, .abandoned, .acq_rel, .acquire);
        stop_deadline.request(self.shared.stop);
        for (self.threads[0..self.started]) |*t| sys.eventFdPost(t.worker.wake_fd);
        for (self.threads[0..self.started]) |*t| {
            stop_deadline.waitingFor(.{ .worker = @intCast(t.worker.id) });
            t.thread.join();
        }
        stop_deadline.waitingFor(.nothing);
        self.joined = true;
    }

    /// Every running worker's Recovery reservations (#173), acquired by main
    /// while the workers wait at the gate, whose release hands them over: so
    /// before any serves, and Data has not taken what is free.
    pub fn acquireRecovery(self: *Workers) void {
        for (self.threads[0..self.started]) |*t| {
            if (t.worker.ready.load(.acquire) == 1) recovery.acquire(&t.worker);
        }
    }

    /// What the running workers actually set up, summed: the slots each one
    /// mapped and the buffers it registered. Read once `stage` returned, so
    /// every running worker has crossed the readiness barrier, after which
    /// it changes none of these until it drains.
    pub fn acquired(self: *const Workers) Acquired {
        var a = Acquired{};
        for (self.threads[0..self.started]) |*t| {
            if (t.worker.ready.load(.acquire) != 1) continue;
            a.running += 1;
            a.tcp_slots += t.worker.conns.cap;
            a.udp_slots += t.worker.sessions.cap;
            a.buffers += t.worker.br.count;
        }
        return a;
    }

    pub const Acquired = struct {
        running: u32 = 0,
        tcp_slots: u64 = 0,
        udp_slots: u64 = 0,
        buffers: u64 = 0,
    };

    /// Consume the handle, after main has joined auxiliary borrowers. Never
    /// clean up a worker's ring or backing here: usable workers released it
    /// before join; unusable rings retain it until process exit. Close the
    /// owner's eventfds and free its arrays and handle. Pending wake reads
    /// target the retained listener mapping, not these owner-allocated records.
    /// Completion reporting remains main's concern.
    pub fn finish(self: *Workers) Completion {
        self.stopAndJoin();
        var completion = Completion{};
        for (self.threads[0..self.started]) |*t| {
            if (wrk.evidence_enabled and t.worker.trace.failed) completion.evidence_incomplete = true;
            // A worker that never became ready kept the default: it did not run.
            switch (t.end) {
                .drained => {},
                .ring_unusable => completion.ring_unusable += 1,
                .unsettled => completion.unsettled += 1,
            }
            sys.closeFd(t.worker.wake_fd);
        }
        const allocator = self.allocator;
        allocator.free(self.listener_fds);
        allocator.free(self.threads);
        allocator.destroy(self);
        return completion;
    }
};

/// A worker releases initialization failures and drained runs on its own
/// thread. A fatal ring return only withdraws listeners, retaining all backing
/// until process exit. The terminal evidence is recorded exactly as before;
/// the trace is exported as the thread ends, with no later worker callbacks.
fn workerMain(t: *Workers.WorkerThread) void {
    const w = &t.worker;
    stop_deadline.letStopsIn();
    defer if (wrk.evidence_enabled) w.trace.finish();
    w.init() catch |e| {
        sys.err("worker {d}: {s}", .{ w.id, @errorName(e) });
        w.recordTerminal(.worker_init_failed);
        // Until they are closed, its listening sockets stay in their
        // SO_REUSEPORT groups, and the kernel goes on handing them
        // connections and datagrams that nobody accepts or reads. Released
        // before the failure is published, they are gone by the time the
        // readiness barrier settles.
        w.deinit();
        w.ready.store(2, .release);
        return;
    };
    _ = w.recordEvidence(.{ .kind = .worker_ready });
    w.ready.store(1, .release);
    if (!awaitActivation(w, t.gate)) {
        // Refused before serving: nothing was submitted on the ring, so it
        // is released here, on its issuer, as after a failed `init`. Its
        // sockets close with it, and what the kernel queued on them is
        // reset or dropped there, never relayed.
        w.recordTerminal(.worker_stopped);
        w.deinit();
        return;
    }
    t.end = w.run();
    w.recordTerminal(.worker_stopped);
    switch (t.end) {
        .drained => w.deinit(),
        .ring_unusable, .unsettled => w.retainAfterRingFailure(),
    }
}

/// A staged worker's wait: true once activated, false once abandoned. The
/// owner sets the gate before it posts the worker's eventfd, which is left
/// unread here for `run`'s first wake read; the timeout only bounds the wait.
fn awaitActivation(w: *wrk.Worker, gate: *const std.atomic.Value(Gate)) bool {
    while (true) {
        switch (gate.load(.acquire)) {
            .active => return true,
            .abandoned => return false,
            .staged => {},
        }
        var pfd = [_]linux.pollfd{.{ .fd = w.wake_fd, .events = linux.POLL.IN, .revents = 0 }};
        const rc = linux.poll(&pfd, 1, 50);
        // Readable before a decision is visible: never spin on it.
        if (linux.errno(rc) != .SUCCESS or rc > 0) sys.sleepMs(1);
    }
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
fn checkReceiveLocality(allocator: std.mem.Allocator, nworkers: usize, ncpu: u32) void {
    // With a worker on every CPU there is nowhere else for the interrupts to
    // be, and the advice would be vacuous.
    if (nworkers == 0 or nworkers >= ncpu) return;
    const rc = linux.openat(linux.AT.FDCWD, "/proc/softirqs", .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
    if (linux.errno(rc) != .SUCCESS) return;
    const fd: sys.fd_t = @intCast(rc);
    defer sys.closeFd(fd);
    const text = allocator.alloc(u8, 1 << 20) catch return;
    defer allocator.free(text);
    var n: usize = 0;
    while (n < text.len) {
        const got = linux.read(fd, text[n..].ptr, text.len - n);
        if (linux.errno(got) != .SUCCESS) return;
        if (got == 0) break;
        n += got;
    }
    var lines = std.mem.tokenizeScalar(u8, text[0..n], '\n');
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

// Lifecycle regressions cross the same three operations as main. Processes
// isolate irreversible seccomp filters and ensure a failing ownership test
// cannot leave worker threads referring to expired fixture storage.
const TestFixture = struct {
    cfg: @import("config.zig").Config,
    stop: std.atomic.Value(bool) = .init(false),
    servers: [1]@import("config.zig").Server,
    listeners: [1]@import("config.zig").Listener,
    /// Built by the plan, as main builds it, from the configuration's arena.
    shared: wrk.Shared,
    path: [256]u8 = undefined,
    path_len: usize = 0,

    const Options = struct {
        workers: u32 = 1,
        /// Where the one backend is; by default a port nothing listens on.
        server: []const u8 = "127.0.0.1:9",
    };

    fn init(self: *TestFixture, opts: Options) !void {
        const config = @import("config.zig");
        sys.level = .info; // Child-local: arming diagnostics must not be filtered.
        // The owner borrows an already-prepared process. Fault filters below
        // are installed only after the same Core kernel feature check as main.
        try @import("kernel.zig").check(.{});
        self.* = .{
            .cfg = .{ .arena = std.heap.ArenaAllocator.init(std.testing.allocator), .workers = opts.workers, .affinity = false, .buffers = 64, .buffer_size = 4096, .sq_entries = 8, .max_conns = 16, .tick_ms = 10 },
            .servers = .{.{ .addr = try sys.Addr.parse(opts.server) }},
            .listeners = .{config.Listener{ .addr = try sys.Addr.parse("127.0.0.1:0"), .connect_timeout_ms = 1000 }},
            .shared = undefined,
        };
        errdefer self.cfg.deinit();
        self.listeners[0].servers = &self.servers;
        self.cfg.listeners = &self.listeners;
        self.cfg.servers = &self.servers;
        const run_plan = try plan.compile(&self.cfg, .this());
        self.shared = try run_plan.share(self.cfg.arena.allocator(), &self.stop);
        if (wrk.evidence_enabled) {
            const path = try std.mem.printSentinel(&self.path, "/tmp/zl4-workers-{d}-{d}", .{ linux.getpid(), @import("evidence_linux.zig").nowNs().? }, 0);
            if (linux.errno(linux.mkdir(path, 0o700)) != .SUCCESS) return error.TestDirectoryFailed;
            self.path_len = path.len;
            self.shared.evidence_dir = path;
        }
    }

    fn deinit(self: *TestFixture) void {
        if (self.path_len > 0) {
            var buffer: [512]u8 = undefined;
            for (0..self.shared.stats.len) |i| {
                const artifact = std.mem.printSentinel(&buffer, "{s}/worker-{d}.jsonl", .{ self.path[0..self.path_len], i }, 0) catch unreachable;
                _ = linux.unlink(artifact);
            }
            _ = linux.rmdir(self.path[0..self.path_len :0]);
        }
        self.cfg.deinit();
    }
};

const Descriptors = std.bit_set.Static(1024);

const OpenDescriptors = struct {
    /// Which of the lowest descriptor numbers are open.
    low: Descriptors = .empty,
    /// How many descriptors are open in all.
    total: usize = 0,
};

/// The process's open descriptors, without the one used to list them.
fn openDescriptors() !OpenDescriptors {
    const rc = linux.openat(linux.AT.FDCWD, "/proc/self/fd", .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .CLOEXEC = true }, 0);
    if (linux.errno(rc) != .SUCCESS) return error.TestDirectoryFailed;
    const dir: sys.fd_t = @intCast(rc);
    defer sys.closeFd(dir);
    var open: OpenDescriptors = .{};
    var buffer: [4096]u8 align(8) = undefined;
    while (true) {
        const n = linux.getdents64(dir, &buffer, buffer.len);
        if (linux.errno(n) == .INTR) continue;
        if (linux.errno(n) != .SUCCESS) return error.TestDirectoryFailed;
        if (n == 0) return open;
        var offset: usize = 0;
        while (offset < n) {
            const entry: *align(1) const linux.dirent64 = @ptrCast(&buffer[offset]);
            const name: [*:0]const u8 = @ptrCast(&buffer[offset + @offsetOf(linux.dirent64, "name")]);
            offset += entry.reclen;
            // "." and ".." are not descriptors.
            const fd = std.fmt.parseInt(usize, std.mem.span(name), 10) catch continue;
            if (fd == @as(usize, @intCast(dir))) continue;
            open.total += 1;
            if (fd < Descriptors.bit_length) open.low.set(fd);
        }
    }
}

fn descriptorCount() !usize {
    return (try openDescriptors()).total;
}

/// The RLIMIT_NOFILE soft limit below which exactly `free` descriptor numbers
/// are unused: the kernel hands out the lowest free number and refuses one at
/// or above the limit with EMFILE.
fn limitLeaving(open: Descriptors, free: usize) !u64 {
    var left = free;
    var limit: usize = 0;
    while (left > 0) : (limit += 1) {
        if (limit >= Descriptors.bit_length) return error.TestDescriptorOutOfRange;
        if (!open.isSet(limit)) left -= 1;
    }
    return limit;
}

fn inChild(comptime body: fn () anyerror!void) !void {
    if (@import("builtin").target.os.tag != .linux) return error.SkipZigTest;
    const pid = linux.fork();
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(pid));
    if (pid == 0) {
        body() catch |e| {
            std.debug.print("worker lifecycle child: {s}\n", .{@errorName(e)});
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
            return error.WorkerLifecycleTimedOut;
        }
        sys.sleepMs(1);
    }
    const st: u32 = @bitCast(status);
    try std.testing.expect(linux.W.IFEXITED(st));
    try std.testing.expectEqual(@as(u8, 0), linux.W.EXITSTATUS(st));
}

const TestLog = struct {
    fds: [2]sys.fd_t,
    saved: sys.fd_t,
    restored: bool = false,

    fn begin() !TestLog {
        var fds: [2]sys.fd_t = undefined;
        try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.pipe2(&fds, .{ .CLOEXEC = true, .NONBLOCK = true })));
        errdefer {
            sys.closeFd(fds[0]);
            sys.closeFd(fds[1]);
        }
        const rc = linux.dup(2);
        try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(rc));
        const saved: sys.fd_t = @intCast(rc);
        errdefer sys.closeFd(saved);
        try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.dup2(fds[1], 2)));
        return .{ .fds = fds, .saved = saved };
    }

    fn read(self: *TestLog, output: []u8) ![]const u8 {
        return self.readWhen(output, "", 0);
    }

    /// `read`, once the log holds `needle` or `ms` have passed.
    fn readWhen(self: *TestLog, output: []u8, needle: []const u8, ms: u64) ![]const u8 {
        const deadline = sys.nowMs() + ms;
        var len: usize = 0;
        while (std.mem.find(u8, output[0..len], needle) == null and len < output.len and sys.nowMs() < deadline) {
            const n = linux.read(self.fds[0], output[len..].ptr, output.len - len);
            const e = linux.errno(n);
            if (e == .AGAIN or e == .INTR) {
                sys.sleepMs(1);
                continue;
            }
            try std.testing.expectEqual(linux.E.SUCCESS, e);
            len += n;
        }
        try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.dup2(self.saved, 2)));
        self.restored = true;
        // And whatever was logged before stderr was restored.
        while (len < output.len) {
            const n = linux.read(self.fds[0], output[len..].ptr, output.len - len);
            const e = linux.errno(n);
            if (e == .INTR) continue;
            if (e == .AGAIN) break;
            try std.testing.expectEqual(linux.E.SUCCESS, e);
            if (n == 0) break;
            len += n;
        }
        sys.writeAll(2, output[0..len]);
        return output[0..len];
    }

    fn deinit(self: *TestLog) void {
        if (!self.restored) _ = linux.dup2(self.saved, 2);
        sys.closeFd(self.saved);
        sys.closeFd(self.fds[0]);
        sys.closeFd(self.fds[1]);
    }
};

fn refusedRingReleasesPreparation() !void {
    var fixture: TestFixture = undefined;
    try fixture.init(.{});
    defer fixture.deinit();
    const Filter = extern struct { code: u16, jt: u8, jf: u8, k: u32 };
    const Program = extern struct { len: u16, filter: [*]const Filter };
    const filter = [_]Filter{
        .{ .code = 0x20, .jt = 0, .jf = 0, .k = @offsetOf(linux.SECCOMP.data, "nr") },
        .{ .code = 0x15, .jt = 0, .jf = 1, .k = @intCast(@backingInt(linux.SYS.io_uring_setup)) },
        .{ .code = 0x06, .jt = 0, .jf = 0, .k = linux.SECCOMP.RET.ERRNO | @as(u32, @backingInt(linux.E.PERM)) },
        .{ .code = 0x06, .jt = 0, .jf = 0, .k = linux.SECCOMP.RET.ALLOW },
    };
    const program = Program{ .len = filter.len, .filter = &filter };
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.prctl(@backingInt(linux.PR.SET_NO_NEW_PRIVS), 1, 0, 0, 0)));
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.seccomp(linux.SECCOMP.SET_MODE_FILTER, 0, &program)));
    // Require the actual worker initialization diagnostic, not just NoWorkers:
    // preparation/spawn refusal would otherwise pass without reaching the ring.
    var logs = try TestLog.begin();
    defer logs.deinit();
    var tracked: std.heap.SafeAllocator = .init(std.heap.page_allocator, .{});
    const before = try descriptorCount();
    const result = Workers.stage(tracked.allocator(), &fixture.shared);
    var output: [2048]u8 = undefined;
    const text = try logs.read(&output);
    try std.testing.expect(std.mem.find(u8, text, "io_uring setup with modern flags failed") != null);
    try std.testing.expect(std.mem.find(u8, text, "worker 0:") != null);
    try std.testing.expectError(error.NoWorkers, result);
    try std.testing.expectEqual(@as(usize, 0), tracked.deinit());
    try std.testing.expectEqual(before, try descriptorCount());
}

test "failed worker initialization releases prepared descriptors before returning" {
    try inChild(refusedRingReleasesPreparation);
}

fn usableWorkersReleaseOwnership() !void {
    var fixture: TestFixture = undefined;
    try fixture.init(.{});
    defer fixture.deinit();
    // The runner checks std.testing.allocator in the parent, never in this
    // child; the owner's allocations are counted here instead.
    var tracked: std.heap.SafeAllocator = .init(std.heap.page_allocator, .{});
    const before = try descriptorCount();
    const owned = try Workers.stage(tracked.allocator(), &fixture.shared);
    var finished = false;
    defer if (!finished) {
        _ = owned.finish();
    };
    owned.activate();
    // An auxiliary borrower uses the same shared stop flag, not a worker
    // handle or private readiness state. Main owns and joins this thread.
    var saw_stop = std.atomic.Value(bool).init(false);
    const auxiliary = try std.Thread.spawn(.{}, struct {
        fn run(shared: *wrk.Shared, observed: *std.atomic.Value(bool)) void {
            while (!shared.stop.load(.acquire)) sys.sleepMs(1);
            _ = shared.stats[0].loop_iterations.get();
            observed.store(true, .release);
        }
    }.run, .{ &fixture.shared, &saw_stop });
    owned.stopAndJoin();
    owned.stopAndJoin();
    auxiliary.join();
    try std.testing.expect(saw_stop.load(.acquire));
    const completion = owned.finish();
    finished = true;
    try std.testing.expect(!completion.evidence_incomplete);
    // A drained run is not a failed one.
    try std.testing.expectEqual(@as(u32, 0), completion.ring_unusable);
    try std.testing.expect(fixture.shared.stats[0].loop_iterations.get() > 0);
    try std.testing.expectEqual(@as(usize, 0), tracked.deinit());
    try std.testing.expectEqual(before, try descriptorCount());
}

test "worker ownership survives repeated shutdown and auxiliary borrowers" {
    try inChild(usableWorkersReleaseOwnership);
}

fn expectBackingMapped(memory: []const u8) !void {
    try std.testing.expect(memory.len > 0);
    var resident: [1]u8 = undefined;
    const first = std.mem.alignBackward(usize, @intFromPtr(memory.ptr), sys.page_size);
    const last = std.mem.alignBackward(usize, @intFromPtr(memory.ptr) + memory.len - 1, sys.page_size);
    for ([_]usize{ first, last }) |address| {
        try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.mincore(@ptrFromInt(address), sys.page_size, &resident)));
    }
}

fn fatalRingRetainsInFlightBacking() !void {
    var fixture: TestFixture = undefined;
    try fixture.init(.{});
    defer fixture.deinit();
    // One page of provided-buffer descriptors, not registered payload pages:
    // keep the existing fixture's small ring compatible with 8-MiB memlock.
    fixture.listeners[0].proto = .udp;
    // Freeing this allocator after finish must not release any kernel-facing
    // backing, even the pending eventfd read's payload (main uses an arena).
    var owner = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    var owner_released = false;
    defer if (!owner_released) owner.deinit();
    const owned = try Workers.stage(owner.allocator(), &fixture.shared);
    var finished = false;
    defer if (!finished) {
        _ = owned.finish();
    };
    owned.activate();
    const w = &owned.threads[0].worker;
    const stats = &fixture.shared.stats[0];
    const submitted_by = sys.nowMs() + 5_000;
    while (stats.loop_iterations.get() < 2 and sys.nowMs() < submitted_by) sys.sleepMs(1);
    // The first enter submitted the multishot provided-buffer UDP receive
    // and returned before the second iteration incremented this counter.
    try std.testing.expect(stats.loop_iterations.get() >= 2);
    try std.testing.expect(!fixture.stop.load(.acquire));
    const arena = w.br.arena; // Immutable after the readiness barrier.
    const queue = w.ring.sq.mmap;
    const sqes = w.ring.sq.mmap_sqes;
    const listener_fd = w.listeners[0].fd;
    const wake_fd = w.wake_fd;
    const ring_fd = w.ring.fd;
    const listener_memory = w.listeners_mem;
    const wake_memory = std.mem.asBytes(&w.listeners[0].wake_buf);
    const loops_before = stats.loop_iterations.get();

    const Filter = extern struct { code: u16, jt: u8, jf: u8, k: u32 };
    const Program = extern struct { len: u16, filter: [*]const Filter };
    const filter = [_]Filter{
        .{ .code = 0x20, .jt = 0, .jf = 0, .k = @offsetOf(linux.SECCOMP.data, "nr") },
        .{ .code = 0x15, .jt = 0, .jf = 1, .k = @intCast(@backingInt(linux.SYS.io_uring_enter)) },
        .{ .code = 0x06, .jt = 0, .jf = 0, .k = linux.SECCOMP.RET.ERRNO | @as(u32, @backingInt(linux.E.AGAIN)) },
        .{ .code = 0x06, .jt = 0, .jf = 0, .k = linux.SECCOMP.RET.ALLOW },
    };
    const program = Program{ .len = filter.len, .filter = &filter };
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.prctl(@backingInt(linux.PR.SET_NO_NEW_PRIVS), 1, 0, 0, 0)));
    // TSYNC reaches the already-running worker. A positive TID is failure,
    // despite errno() reporting SUCCESS: require the raw return to be zero.
    try std.testing.expectEqual(@as(usize, 0), linux.seccomp(linux.SECCOMP.SET_MODE_FILTER, linux.SECCOMP.FILTER_FLAG.TSYNC, &program));
    const stopped_by = sys.nowMs() + 5_000;
    while (!fixture.stop.load(.acquire) and sys.nowMs() < stopped_by) sys.sleepMs(1);
    // Prove the fault, not owner shutdown, set stop. Only now may we join.
    try std.testing.expect(fixture.stop.load(.acquire));
    owned.stopAndJoin();
    try std.testing.expectEqual(wrk.Worker.RunEnd.ring_unusable, owned.threads[0].end);
    // The first refusal may be in the iteration already counted above.
    try std.testing.expect(stats.loop_iterations.get() >= loops_before + 64);
    // Check retained storage before indexing it, so premature cleanup fails
    // as a lifetime assertion rather than an out-of-bounds panic.
    try std.testing.expectEqual(arena.len, w.br.arena.len);
    try std.testing.expectEqual(arena.ptr, w.br.arena.ptr);
    try std.testing.expect(w.listeners.len > 0);
    try std.testing.expectEqual(@as(sys.fd_t, -1), w.listeners[0].fd);
    try std.testing.expectEqual(linux.E.BADF, linux.errno(linux.fcntl(listener_fd, linux.F.GETFD, 0)));
    try std.testing.expect(w.br.meta.len > 0);
    try std.testing.expect(w.listeners_mem.len > 0);
    try std.testing.expect(w.sessions.mem.len > 0);
    try std.testing.expect(w.sess_wheel.mem.len > 0);
    try std.testing.expect(w.buckets_mem.len > 0);
    try expectBackingMapped(arena);
    try expectBackingMapped(queue);
    try expectBackingMapped(sqes);
    const completion = owned.finish();
    finished = true;
    owner.deinit();
    owner_released = true;
    try std.testing.expect(!completion.evidence_incomplete);
    // The cause outlives the records `finish` freed: main turns it into a
    // failing exit status. Until it was carried here the run ended like a
    // requested shutdown, status 0.
    try std.testing.expectEqual(@as(u32, 1), completion.ring_unusable);
    try std.testing.expectEqual(linux.E.BADF, linux.errno(linux.fcntl(wake_fd, linux.F.GETFD, 0)));
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.fcntl(ring_fd, linux.F.GETFD, 0)));
    // No dereference of the consumed owner or worker records after finish.
    // mincore checks mappings, not a reproduction of actual data corruption.
    try expectBackingMapped(arena);
    try expectBackingMapped(queue);
    try expectBackingMapped(sqes);
    try expectBackingMapped(listener_memory);
    try expectBackingMapped(wake_memory);
    // inChild exits immediately, reclaiming this shutdown-only retention.
}

test "fatal ring shutdown retains in-flight backing through owner finish" {
    try inChild(fatalRingRetainsInFlightBacking);
}

/// The owner thread's trapped `io_uring_register` calls; see below.
var owner_registers = std.atomic.Value(u32).init(0);

fn countOwnerRegister(_: linux.SIG, _: *const linux.siginfo_t, _: ?*anyopaque) callconv(.c) void {
    _ = owner_registers.fetchAdd(1, .monotonic);
}

fn ownerReleasesWithoutRegistering() !void {
    var fixture: TestFixture = undefined;
    try fixture.init(.{});
    defer fixture.deinit();
    const before = try descriptorCount();
    const before_mapped = try mappedBytes();
    const owned = try Workers.stage(std.heap.page_allocator, &fixture.shared);
    var finished = false;
    defer if (!finished) {
        _ = owned.finish();
    };
    owned.activate();
    // The worker's ring is SINGLE_ISSUER, so the kernel refuses
    // io_uring_register on it from any task but the worker, with EEXIST, and
    // a Debug build prints that with a stack trace (Issue 118). The worker
    // thread exists already, and a thread inherits seccomp filters only when
    // it is created, so this filter binds the owner alone. It traps rather
    // than kills: the call never reaches the kernel, the count says what
    // happened, and the release still runs to its end and is checked below.
    const trap = linux.Sigaction{
        .handler = .{ .sigaction = countOwnerRegister },
        .mask = linux.sigemptyset(),
        .flags = linux.SA.SIGINFO,
    };
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.sigaction(.SYS, &trap, null)));
    const Filter = extern struct { code: u16, jt: u8, jf: u8, k: u32 };
    const Program = extern struct { len: u16, filter: [*]const Filter };
    const filter = [_]Filter{
        .{ .code = 0x20, .jt = 0, .jf = 0, .k = @offsetOf(linux.SECCOMP.data, "nr") },
        .{ .code = 0x15, .jt = 0, .jf = 1, .k = @intCast(@backingInt(linux.SYS.io_uring_register)) },
        .{ .code = 0x06, .jt = 0, .jf = 0, .k = linux.SECCOMP.RET.TRAP },
        .{ .code = 0x06, .jt = 0, .jf = 0, .k = linux.SECCOMP.RET.ALLOW },
    };
    const program = Program{ .len = filter.len, .filter = &filter };
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.prctl(@backingInt(linux.PR.SET_NO_NEW_PRIVS), 1, 0, 0, 0)));
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.seccomp(linux.SECCOMP.SET_MODE_FILTER, 0, &program)));
    _ = owned.finish();
    finished = true;
    try std.testing.expectEqual(@as(u32, 0), owner_registers.load(.monotonic));
    // Whichever thread releases it, every mapping the worker made must be
    // gone, the buffer ring's own included.
    try std.testing.expectEqual(before, try descriptorCount());
    try std.testing.expectEqual(before_mapped, try mappedBytes());
}

test "the owner releases a live worker without io_uring_register on its ring" {
    try inChild(ownerReleasesWithoutRegistering);
}

/// The owner's arrays, in memory the process maps already, so that
/// `mappedBytes` sees only what the worker maps.
var owner_memory: [64 * 1024]u8 = undefined;

fn joinedWorkerLeavesOwnerItsEventfd() !void {
    var fixture: TestFixture = undefined;
    try fixture.init(.{});
    defer fixture.deinit();
    var owner = std.heap.FixedBufferAllocator.init(&owner_memory);
    const before = try descriptorCount();
    const before_mapped = try mappedBytes();
    const owned = try Workers.stage(owner.allocator(), &fixture.shared);
    var finished = false;
    defer if (!finished) {
        _ = owned.finish();
    };
    owned.activate();
    owned.stopAndJoin();
    // The worker released what it made before it was joined: its ring, its
    // buffer ring, its tables and its sockets. What is left is what the
    // owner made before the handover, the eventfd stopAndJoin posted to.
    try std.testing.expectEqual(before + 1, try descriptorCount());
    try std.testing.expectEqual(before_mapped, try mappedBytes());
    _ = owned.finish();
    finished = true;
    try std.testing.expectEqual(before, try descriptorCount());
    try std.testing.expectEqual(before_mapped, try mappedBytes());
}

test "a joined worker leaves the owner only its eventfd" {
    try inChild(joinedWorkerLeavesOwnerItsEventfd);
}

fn rejectedSteeringReleasesWorkers() !void {
    var fixture: TestFixture = undefined;
    try fixture.init(.{});
    defer fixture.deinit();
    fixture.cfg.reuseport_steer = .cpu;
    var tracked: std.heap.SafeAllocator = .init(std.heap.page_allocator, .{});
    const before = try descriptorCount();
    // This error is reached only after a live worker has crossed readiness,
    // and the worker never served: it never entered its loop.
    try std.testing.expectError(error.SteerPreconditions, Workers.stage(tracked.allocator(), &fixture.shared));
    try std.testing.expect(fixture.stop.load(.acquire));
    try std.testing.expectEqual(@as(u64, 0), fixture.shared.stats[0].loop_iterations.get());
    try std.testing.expectEqual(@as(usize, 0), tracked.deinit());
    try std.testing.expectEqual(before, try descriptorCount());
}

test "startup rejection after readiness joins and releases staged workers that never served" {
    try inChild(rejectedSteeringReleasesWorkers);
}

fn failedPreparationReleasesEarlierListener() !void {
    var fixture: TestFixture = undefined;
    try fixture.init(.{});
    defer fixture.deinit();
    const blocked = try sys.makeListener(fixture.listeners[0].addr, .{ .reuseport = false });
    defer sys.closeFd(blocked);
    const first = try sys.makeListener(fixture.listeners[0].addr, .{ .reuseport = false });
    const first_addr = try sys.localAddr(first);
    sys.closeFd(first);
    var listeners = [_]@import("config.zig").Listener{ fixture.listeners[0], fixture.listeners[0] };
    listeners[0].addr = first_addr;
    listeners[1].addr = try sys.localAddr(blocked);
    fixture.cfg.listeners = &listeners;
    var tracked: std.heap.SafeAllocator = .init(std.heap.page_allocator, .{});
    const before = try descriptorCount();
    try std.testing.expectError(error.NoWorkers, Workers.stage(tracked.allocator(), &fixture.shared));
    try std.testing.expectEqual(@as(usize, 0), tracked.deinit());
    try std.testing.expectEqual(before, try descriptorCount());
    const rebound = try sys.makeListener(first_addr, .{ .reuseport = false });
    sys.closeFd(rebound);
}

test "preparation refusal releases an earlier listener before returning" {
    try inChild(failedPreparationReleasesEarlierListener);
}

fn exhaustedDescriptorsLeaveOneWorkerServing() !void {
    var fixture: TestFixture = undefined;
    try fixture.init(.{ .workers = 2 });
    defer fixture.deinit();
    // UDP, so the running worker opens nothing while the limit is low. A TCP
    // worker arms accept as soon as it runs, and io_uring takes accept's
    // descriptor before it looks for a connection: under this limit that
    // completes at once with EMFILE, again and again, and can also take a
    // slot the second worker's preparation needs.
    fixture.listeners[0].proto = .udp;
    var logs = try TestLog.begin();
    defer logs.deinit();
    var tracked: std.heap.SafeAllocator = .init(std.heap.page_allocator, .{});
    const before = try descriptorCount();
    // Preparation opens an eventfd and a listening socket per worker, on this
    // thread, and each worker's init then opens its ring. Room for both
    // preparations and one ring: exactly one of the two workers fails init.
    // `launch` starts worker 0's thread before it prepares worker 1, so worker
    // 0's init runs alongside that preparation. Without evidence that init
    // opens only its ring, so it cannot take the room worker 1's preparation
    // needs; an evidence build's can (below).
    const original = try sys.posix.getrlimit(.NOFILE);
    var limited = original;
    limited.cur = try limitLeaving((try openDescriptors()).low, 2 * 2 + 1);
    try sys.posix.setrlimit(.NOFILE, limited);
    const result = Workers.stage(tracked.allocator(), &fixture.shared);
    try sys.posix.setrlimit(.NOFILE, original);
    var output: [2048]u8 = undefined;
    if (wrk.evidence_enabled) {
        const text = try logs.read(&output);
        // Under this limit an evidence build's init opens more descriptors
        // than are left, so at least one worker fails it. Which outcome
        // follows is a race between the two threads, not a policy: a worker
        // that fails closes what its init opened, and the other may then
        // open its ring in the room just freed (observed: the failed worker
        // closes fd 10, the survivor's io_uring_setup returns 10). Either way
        // the start is refused before anything serves, and the refusal must
        // match what actually staged: no worker initialized (NoWorkers), or
        // one of two did and `plan.membership` refused the partial start.
        // Success, or any other error, fails.
        //
        // The same race reaches preparation. `launch` starts worker 0's
        // thread before it prepares worker 1, and an evidence init can hold
        // the room worker 1's eventfd and socket need (observed: worker 1's
        // socket refused with EMFILE while worker 0's init held it, then
        // worker 0 initialized in the room worker 1 released). Worker 1 then
        // never starts, and the refusal must count one started worker.
        // Worker 0 prepares before any thread exists, with room for it, so
        // its preparation must not fail, and no thread spawn may. Worker 1's
        // may fail only for want of a descriptor, shown by its own refusal.
        try std.testing.expect(std.mem.find(u8, text, "worker 0 failed to start") == null);
        try std.testing.expect(std.mem.find(u8, text, "thread spawn failed") == null);
        const started: usize = if (try preparationExhausted(text, fixture.listeners[0].addr)) 1 else 2;
        var failed: usize = 0;
        if (std.mem.find(u8, text, "[error] worker 0: ") != null) failed += 1;
        if (std.mem.find(u8, text, "[error] worker 1: ") != null) failed += 1;
        var refused_buffer: [128]u8 = undefined;
        const refused_partial = try std.fmt.bufPrint(&refused_buffer, "1 of 2 configured workers initialized ({d} started), and this plan needs every worker it configured", .{started});
        const released_staged = "start refused before serving: 1 staged worker(s) released their sockets";
        if (result) |owned| {
            _ = owned.finish();
            return error.TestUnexpectedStart;
        } else |e| switch (e) {
            error.NoWorkers => {
                // Every started worker failed its init; none staged.
                try std.testing.expectEqual(started, failed);
                try std.testing.expect(std.mem.find(u8, text, "configured workers initialized") == null);
                try std.testing.expect(std.mem.find(u8, text, "start refused before serving") == null);
            },
            error.PartialStartRefused => {
                // One worker staged; the other failed init or never started.
                try std.testing.expectEqual(started - 1, failed);
                try std.testing.expect(std.mem.find(u8, text, refused_partial) != null);
                try std.testing.expect(std.mem.find(u8, text, released_staged) != null);
            },
            else => return e,
        }
        // Never activated: no partial-start warning, and no worker looped.
        try std.testing.expect(std.mem.find(u8, text, "partial start:") == null);
        for (fixture.shared.stats) |*stats| try std.testing.expectEqual(@as(u64, 0), stats.loop_iterations.get());
    } else {
        const owned = try result;
        var finished = false;
        defer if (!finished) {
            _ = owned.finish();
        };
        owned.activate();
        const text = try logs.read(&output);
        // Counted against the configured workers, and said to be partial.
        try std.testing.expectEqual(@as(usize, 1), owned.serving());
        try std.testing.expect(std.mem.find(u8, text, "partial start: 1 of 2 configured workers serve (2 started)") != null);
        // The running worker's eventfd, socket and ring, and the failed
        // worker's eventfd, which stopAndJoin still posts to. The failed
        // worker's socket must be gone: left in its reuseport group, it is
        // handed connections that nobody will ever accept.
        try std.testing.expectEqual(before + 4, try descriptorCount());
        _ = owned.finish();
        finished = true;
    }
    try std.testing.expectEqual(@as(usize, 0), tracked.deinit());
    try std.testing.expectEqual(before, try descriptorCount());
}

/// Whether worker 1's preparation was refused, which `exhaustedDescriptors
/// LeaveOneWorkerServing` accepts only for want of a descriptor. Then the log
/// holds exactly one "failed to start" line, worker 1's, and the last line
/// before it from the preparing thread is that preparation's own EMFILE: its
/// eventfd, or its UDP listening socket. Only `prepare` opens either, so
/// worker 0's init cannot write one; its own lines, which may land between
/// the two, are skipped. Any other refusal, or such a line without a
/// failed preparation, fails.
fn preparationExhausted(text: []const u8, addr: sys.Addr) !bool {
    var addr_buffer: [64]u8 = undefined;
    var socket_buffer: [160]u8 = undefined;
    const socket_line = try std.fmt.bufPrint(&socket_buffer, "[error] listen udp {s}: socket refused with MFILE (errno 24); not opened", .{addr.str(&addr_buffer)});
    const eventfd_line = "[error] eventfd: MFILE";
    var failures: usize = 0;
    var refusals: usize = 0;
    var witnessed = false;
    var preparing: []const u8 = "";
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |line| {
        if (std.mem.find(u8, line, "failed to start") != null) {
            failures += 1;
            try std.testing.expectEqualStrings("[error] worker 1 failed to start: Sys", line);
            witnessed = std.mem.eql(u8, preparing, socket_line) or std.mem.eql(u8, preparing, eventfd_line);
            continue;
        }
        if (std.mem.startsWith(u8, line, "[error] eventfd: ") or std.mem.find(u8, line, ": socket refused with ") != null) refusals += 1;
        const worker0 = std.mem.startsWith(u8, line, "[error] worker 0: ") or
            std.mem.startsWith(u8, line, "[info ] worker 0: ") or
            std.mem.startsWith(u8, line, "[warn ] io_uring setup with modern flags failed ");
        if (!worker0) preparing = line;
    }
    if (failures == 0) {
        try std.testing.expectEqual(@as(usize, 0), refusals);
        return false;
    }
    try std.testing.expectEqual(@as(usize, 1), failures);
    try std.testing.expectEqual(@as(usize, 1), refusals);
    try std.testing.expect(witnessed);
    return true;
}

test "a partial start takes a failed worker's listening sockets out of service" {
    try inChild(exhaustedDescriptorsLeaveOneWorkerServing);
}

fn exhaustedDescriptorsPaceAcceptByTheTick() !void {
    var fixture: TestFixture = undefined;
    try fixture.init(.{});
    defer fixture.deinit();
    var logs = try TestLog.begin();
    defer logs.deinit();
    var tracked: std.heap.SafeAllocator = .init(std.heap.page_allocator, .{});
    const before = try descriptorCount();
    // io_uring reads RLIMIT_NOFILE when it prepares an accept, so the worker
    // must arm its accept under the limit this test then exhausts. It starts
    // with room to spare, because an evidence build's init opens descriptors
    // and closes some again; a low limit leaves only a few dozen to take.
    const original = try sys.posix.getrlimit(.NOFILE);
    var limited = original;
    limited.cur = try limitLeaving((try openDescriptors()).low, 32);
    try sys.posix.setrlimit(.NOFILE, limited);
    errdefer sys.posix.setrlimit(.NOFILE, original) catch {};
    const owned = try Workers.stage(tracked.allocator(), &fixture.shared);
    var finished = false;
    defer if (!finished) {
        _ = owned.finish();
    };
    owned.activate();
    const stats = &fixture.shared.stats[0];
    // The worker arms accept in its first submission, where io_uring takes a
    // descriptor and gives it back because no connection is waiting yet. Let
    // its loop come round once before the fill below: a fill that runs out of
    // numbers while that one is held would leave it free for the client.
    const armed_by = sys.nowMs() + 5_000;
    while (stats.loop_iterations.get() < 2 and sys.nowMs() < armed_by) sys.sleepMs(1);
    const client = try sys.makeUpstreamSocket(sys.Addr.AF_INET, true, .{});
    var client_open = true;
    defer if (client_open) sys.closeFd(client);

    // Take every descriptor number left under the limit, then connect: the
    // armed accept wakes for the client and finds no descriptor to give it.
    var fillers: [64]sys.fd_t = undefined;
    var filled: usize = 0;
    defer for (fillers[0..filled]) |fd| sys.closeFd(fd);
    while (filled < fillers.len) : (filled += 1) {
        const rc = linux.dup(client);
        if (linux.errno(rc) == .MFILE) break;
        try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(rc));
        fillers[filled] = @intCast(rc);
    } else return error.TestDescriptorOutOfRange;
    const loops_before = stats.loop_iterations.get();
    const start_ms = sys.nowMs();
    _ = try sys.connectStream(client, owned.threads[0].worker.listeners[0].local);
    sys.sleepMs(200); // Twenty ticks out of descriptors.
    const loops = stats.loop_iterations.get() - loops_before;
    const elapsed = sys.nowMs() - start_ms;
    const accepted_while_out = stats.conns_accepted.get();
    const rejected = stats.conns_rejected.get();

    // Descriptors again: the client that waited in the backlog is accepted.
    for (fillers[0..filled]) |fd| sys.closeFd(fd);
    filled = 0;
    try sys.posix.setrlimit(.NOFILE, original);
    const deadline = sys.nowMs() + 5_000;
    while (stats.conns_accepted.get() == 0 and sys.nowMs() < deadline) sys.sleepMs(1);
    const accepted = stats.conns_accepted.get();
    sys.closeFd(client);
    client_open = false;

    // The episode ends at the first tick that finds accept armed again.
    var output: [64 * 1024]u8 = undefined;
    const text = try logs.readWhen(&output, "accepting again", 5_000);
    const warnings = std.mem.count(u8, text, "[warn ] worker 0: accept");
    const ended = std.mem.count(u8, text, "accepting again");
    const tick = fixture.cfg.tick_ms;
    errdefer std.debug.print("out of descriptors for {d} ms at a {d} ms tick: {d} loop iterations, {d} accept warnings, {d} episode ends, conns_rejected {d}, accepted {d} while out and {d} after\n", .{ elapsed, tick, loops, warnings, ended, rejected, accepted_while_out, accepted });
    // Nothing was accepted while out, so the episode really happened, and it
    // was reported once, naming what ran out, and ended once.
    try std.testing.expectEqual(@as(u64, 0), accepted_while_out);
    try std.testing.expectEqual(@as(usize, 1), warnings);
    try std.testing.expect(std.mem.find(u8, text, "EMFILE") != null);
    try std.testing.expectEqual(@as(usize, 1), ended);
    // Each tick re-arms accept once, and it fails at once: the tick's
    // completion and the accept's, about two loop iterations per tick. A
    // worker that re-arms from the failed completion runs thousands.
    try std.testing.expect(loops <= 4 * (elapsed / tick + 1));
    // No connection was refused: io_uring takes accept's descriptor before it
    // looks for a connection, so the client waited in the backlog.
    try std.testing.expectEqual(@as(u64, 0), rejected);
    try std.testing.expectEqual(@as(u64, 1), accepted);

    _ = owned.finish();
    finished = true;
    try std.testing.expectEqual(@as(usize, 0), tracked.deinit());
    try std.testing.expectEqual(before, try descriptorCount());
}

test "a worker out of descriptors retries accept on its tick, then accepts the connection that waited" {
    try inChild(exhaustedDescriptorsPaceAcceptByTheTick);
}

// The PROXY header tells the backend which address the client reached. A
// listener bound to the wildcard announced its own bound address instead,
// 0.0.0.0, whichever of the host's addresses the connection arrived on.
fn wildcardListenerAnnouncesTheAddressReached() !void {
    // A backend that accepts, in place of the fixture's port nothing listens on.
    const backend = try sys.makeListener(try sys.Addr.parse("127.0.0.1:0"), .{ .stream = true, .backlog = 4, .reuseport = false });
    defer sys.closeFd(backend);
    var text: [64]u8 = undefined;
    var fixture: TestFixture = undefined;
    try fixture.init(.{ .server = (try sys.localAddr(backend)).str(&text) });
    defer fixture.deinit();
    fixture.listeners[0].addr = try sys.Addr.parse("0.0.0.0:0");
    fixture.listeners[0].proxy_protocol = .v2;
    const owned = try Workers.stage(std.heap.page_allocator, &fixture.shared);
    var finished = false;
    defer if (!finished) {
        _ = owned.finish();
    };
    owned.activate();
    const bound = owned.threads[0].worker.listeners[0].local;
    try std.testing.expect(bound.isUnspecified());

    // Any 127/8 address is the host's: the client reaches the listener on one
    // that is neither the wildcard nor the address the backend is on.
    var reached = try sys.Addr.parse("127.0.0.2:0");
    reached.port = bound.port;
    const client = try sys.makeUpstreamSocket(sys.Addr.AF_INET, true, .{});
    var open = true;
    defer if (open) sys.closeFd(client);
    _ = try sys.connectStream(client, reached);

    var pfd = [_]linux.pollfd{.{ .fd = backend, .events = linux.POLL.IN, .revents = 0 }};
    try std.testing.expectEqual(@as(usize, 1), linux.poll(&pfd, 1, 5_000));
    const rc = linux.accept4(backend, null, null, linux.SOCK.CLOEXEC);
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(rc));
    const upstream_fd: sys.fd_t = @intCast(rc);
    defer if (open) sys.closeFd(upstream_fd);
    // A v2 header for TCP over IPv4: 16 bytes, then source address,
    // destination address, source port, destination port.
    var header: [28]u8 = undefined;
    var got: usize = 0;
    while (got < header.len) {
        pfd[0] = .{ .fd = upstream_fd, .events = linux.POLL.IN, .revents = 0 };
        try std.testing.expectEqual(@as(usize, 1), linux.poll(&pfd, 1, 5_000));
        const n = linux.read(upstream_fd, header[got..].ptr, header.len - got);
        try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(n));
        try std.testing.expect(n > 0);
        got += n;
    }
    try std.testing.expectEqualSlices(u8, "\r\n\r\n\x00\r\nQUIT\n", header[0..12]);
    try std.testing.expectEqual(@as(u8, 0x21), header[12]);
    try std.testing.expectEqual(@as(u8, 0x11), header[13]);
    try std.testing.expectEqual(@as(u16, 12), std.mem.readInt(u16, header[14..16], .big));
    try std.testing.expectEqualSlices(u8, &.{ 127, 0, 0, 2 }, header[20..24]);
    try std.testing.expectEqual(bound.port, std.mem.readInt(u16, header[26..28], .big));

    // Both ends gone before the stop, so the drain has nothing to wait for.
    sys.closeFd(client);
    sys.closeFd(upstream_fd);
    open = false;
    _ = owned.finish();
    finished = true;
}

test "a wildcard listener's PROXY header names the address the client reached" {
    try inChild(wildcardListenerAnnouncesTheAddressReached);
}

// A staged worker's socket is in its group, so the kernel completes a
// client's handshake and queues its bytes. Nothing reaches the backend until
// `activate`; then the connection that waited is relayed (#176).
fn stagedWorkerRelaysOnlyOnceActivated() !void {
    const backend = try sys.makeListener(try sys.Addr.parse("127.0.0.1:0"), .{ .stream = true, .backlog = 4, .reuseport = false });
    defer sys.closeFd(backend);
    var text: [64]u8 = undefined;
    var fixture: TestFixture = undefined;
    try fixture.init(.{ .server = (try sys.localAddr(backend)).str(&text) });
    defer fixture.deinit();
    const owned = try Workers.stage(std.heap.page_allocator, &fixture.shared);
    var finished = false;
    defer if (!finished) {
        _ = owned.finish();
    };
    const client = try sys.makeUpstreamSocket(sys.Addr.AF_INET, true, .{});
    var open = true;
    defer if (open) sys.closeFd(client);
    _ = try sys.connectStream(client, owned.threads[0].worker.listeners[0].local);
    var pfd = [_]linux.pollfd{.{ .fd = client, .events = linux.POLL.OUT, .revents = 0 }};
    try std.testing.expectEqual(@as(usize, 1), linux.poll(&pfd, 1, 5_000));
    try std.testing.expectEqual(@as(usize, 1), linux.write(client, "q", 1));

    // Staged: the backend is never asked, and the worker has not looped.
    pfd[0] = .{ .fd = backend, .events = linux.POLL.IN, .revents = 0 };
    try std.testing.expectEqual(@as(usize, 0), linux.poll(&pfd, 1, 300));
    const stats = &fixture.shared.stats[0];
    try std.testing.expectEqual(@as(u64, 0), stats.loop_iterations.get());
    try std.testing.expectEqual(@as(u64, 0), stats.conns_accepted.get());

    owned.activate();
    pfd[0] = .{ .fd = backend, .events = linux.POLL.IN, .revents = 0 };
    try std.testing.expectEqual(@as(usize, 1), linux.poll(&pfd, 1, 5_000));
    const rc = linux.accept4(backend, null, null, linux.SOCK.CLOEXEC);
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(rc));
    const upstream_fd: sys.fd_t = @intCast(rc);
    defer if (open) sys.closeFd(upstream_fd);
    pfd[0] = .{ .fd = upstream_fd, .events = linux.POLL.IN, .revents = 0 };
    try std.testing.expectEqual(@as(usize, 1), linux.poll(&pfd, 1, 5_000));
    var byte: [1]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 1), linux.read(upstream_fd, &byte, 1));
    try std.testing.expectEqual(@as(u8, 'q'), byte[0]);
    try std.testing.expectEqual(@as(u64, 1), stats.conns_accepted.get());

    // Both ends gone before the stop, so the drain has nothing to wait for.
    sys.closeFd(client);
    sys.closeFd(upstream_fd);
    open = false;
    _ = owned.finish();
    finished = true;
}

test "a staged worker relays nothing until activated, then relays the connection that waited" {
    try inChild(stagedWorkerRelaysOnlyOnceActivated);
}

// Abandoned before activation, a staged worker releases on its own thread
// what `init` made, as a joined live worker does, and its sockets close: a
// client the kernel had queued on one is reset, never relayed.
fn abandonedStagedWorkerReleasesUnserved() !void {
    var fixture: TestFixture = undefined;
    try fixture.init(.{});
    defer fixture.deinit();
    var owner = std.heap.FixedBufferAllocator.init(&owner_memory);
    const before = try descriptorCount();
    const before_mapped = try mappedBytes();
    const owned = try Workers.stage(owner.allocator(), &fixture.shared);
    var finished = false;
    defer if (!finished) {
        _ = owned.finish();
    };
    const client = try sys.makeUpstreamSocket(sys.Addr.AF_INET, true, .{});
    defer sys.closeFd(client);
    _ = try sys.connectStream(client, owned.threads[0].worker.listeners[0].local);
    var pfd = [_]linux.pollfd{.{ .fd = client, .events = linux.POLL.OUT, .revents = 0 }};
    try std.testing.expectEqual(@as(usize, 1), linux.poll(&pfd, 1, 5_000));
    owned.stopAndJoin();
    try std.testing.expectEqual(@as(u64, 0), fixture.shared.stats[0].loop_iterations.get());
    // Only the owner's eventfd is left, and every mapping the worker made
    // is gone.
    try std.testing.expectEqual(before + 2, try descriptorCount()); // + client
    try std.testing.expectEqual(before_mapped, try mappedBytes());
    var byte: [1]u8 = undefined;
    pfd[0] = .{ .fd = client, .events = linux.POLL.IN, .revents = 0 };
    try std.testing.expectEqual(@as(usize, 1), linux.poll(&pfd, 1, 5_000));
    try std.testing.expectEqual(linux.E.CONNRESET, linux.errno(linux.read(client, &byte, 1)));
    _ = owned.finish();
    finished = true;
    try std.testing.expectEqual(before + 1, try descriptorCount());
    try std.testing.expectEqual(before_mapped, try mappedBytes());
}

test "a staged worker abandoned before activation releases unserved and resets what waited" {
    try inChild(abandonedStagedWorkerReleasesUnserved);
}

fn mappedBytes() !usize {
    const rc = linux.openat(linux.AT.FDCWD, "/proc/self/maps", .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(rc));
    const fd: sys.fd_t = @intCast(rc);
    defer sys.closeFd(fd);
    var buffer: [64 * 1024]u8 = undefined;
    // Grow/touch this thread's stack before procfs snapshots its mappings.
    @memset(&buffer, 0);
    var n: usize = 0;
    while (n < buffer.len) {
        const got = linux.read(fd, buffer[n..].ptr, buffer.len - n);
        if (linux.errno(got) == .INTR) continue;
        try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(got));
        if (got == 0) break;
        n += got;
    }
    if (n == buffer.len) return error.TestMapsTooLarge;
    var total: usize = 0;
    var lines = std.mem.tokenizeScalar(u8, buffer[0..n], '\n');
    while (lines.next()) |line| {
        const dash = std.mem.findScalar(u8, line, '-').?;
        const space = std.mem.findScalar(u8, line, ' ').?;
        total += try std.fmt.parseInt(usize, line[dash + 1 .. space], 16) - try std.fmt.parseInt(usize, line[0..dash], 16);
    }
    return total;
}

fn refusedArenaReleasesAllMappings() !void {
    var fixture: TestFixture = undefined;
    try fixture.init(.{});
    defer fixture.deinit();
    fixture.cfg.buffers = 128;
    fixture.cfg.buffer_size = 32 * 1024;
    const Filter = extern struct { code: u16, jt: u8, jf: u8, k: u32 };
    const Program = extern struct { len: u16, filter: [*]const Filter };
    // Refuse this arena's 4-MiB mmap, after the provided-buffer ring was
    // registered; unrelated thread, queue and recorder mappings still work.
    const filter = [_]Filter{
        .{ .code = 0x20, .jt = 0, .jf = 0, .k = @offsetOf(linux.SECCOMP.data, "nr") },
        .{ .code = 0x15, .jt = 0, .jf = 3, .k = @intCast(@backingInt(linux.SYS.mmap)) },
        .{ .code = 0x20, .jt = 0, .jf = 0, .k = @offsetOf(linux.SECCOMP.data, "arg1") },
        .{ .code = 0x15, .jt = 0, .jf = 1, .k = 4 * 1024 * 1024 },
        .{ .code = 0x06, .jt = 0, .jf = 0, .k = linux.SECCOMP.RET.ERRNO | @as(u32, @backingInt(linux.E.NOMEM)) },
        .{ .code = 0x06, .jt = 0, .jf = 0, .k = linux.SECCOMP.RET.ALLOW },
    };
    const program = Program{ .len = filter.len, .filter = &filter };
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.prctl(@backingInt(linux.PR.SET_NO_NEW_PRIVS), 1, 0, 0, 0)));
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.seccomp(linux.SECCOMP.SET_MODE_FILTER, 0, &program)));
    var logs = try TestLog.begin();
    defer logs.deinit();
    const before = try mappedBytes();
    const before_fds = try descriptorCount();
    const result = Workers.stage(std.heap.page_allocator, &fixture.shared);
    var output: [2048]u8 = undefined;
    const text = try logs.read(&output);
    try std.testing.expect(std.mem.find(u8, text, "mmap(4194304) failed") != null);
    try std.testing.expectError(error.NoWorkers, result);
    try std.testing.expectEqual(before_fds, try descriptorCount());
    try std.testing.expectEqual(before, try mappedBytes());
}

test "arena refusal during worker startup releases every mapping" {
    try inChild(refusedArenaReleasesAllMappings);
}
