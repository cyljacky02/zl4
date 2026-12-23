//! stop_deadline.zig: the end of a stop, whatever zl4's own threads do (#191).
//!
//! `drain_timeout` and its grace are looked at by the workers, and main joins
//! the workers and the auxiliaries: a thread that never returns from a system
//! call, or is never run, holds all of that for good. So the bound on the whole
//! stop belongs to the kernel. Two one-shot timers are created at the start,
//! where a refusal can still refuse it, and armed together by the first stop
//! request, a signal or a failure inside zl4:
//!
//!   main's    `lead_ms` before `stop_timeout`: SIGALRM to the main thread
//!             alone. Its handler interrupts whatever main waits for, removes
//!             this run's policy socket path, writes one receipt of what was
//!             still held and ends the process with `cut_status`.
//!   the last  at `stop_timeout`: SIGKILL from the kernel. No zl4 thread takes
//!             part, so nothing is written and the path stays.
//!
//! As PID 1 of its PID namespace, a container's entry point, no process gets a
//! SIGKILL from itself: the kernel drops it, from a timer too. There the last
//! timer sends SIGALRM to the process, which any thread that can run takes,
//! and its handler ends the process with SIGKILL's status, 137. That is less:
//! it takes one zl4 thread that is neither stopped nor asleep in the kernel.
//!
//! Main reads the stop signals through its signalfd (main.zig), so a main that
//! is stopped or asleep would never arm them. Every other thread therefore lets
//! the stop signals in: the kernel gives a signal sent to the process to a
//! thread that can take it, and its handler arms the timers and passes the
//! signal on to main, which stays the one thread that acts on it. While main
//! waits for the workers to stage it looks for a pending signal itself, since
//! no other thread may be able to.
//!
//! Both timers are set to one absolute time, stored once by whoever comes
//! first: arming again never extends a stop, and completes the arming of a
//! thread that was stopped half way through it.
//!
//! What this cannot bound: a process whose threads were all stopped or frozen
//! before the stop was asked (nobody sees it), a thread in uninterruptible
//! sleep (SIGKILL is delivered when it wakes), a core dump being written, and
//! a tracer that does not reap its thread. It also says nothing about when the
//! kernel has freed the ports: the next start asks for that (claim.zig).
//!
//! Past the arming nothing here takes a lock, allocates or waits for a thread.

const std = @import("std");
const sys = @import("sys.zig");
const metrics = @import("metrics.zig");
const policy = @import("policy.zig");
const linux = sys.linux;

/// The exit status of a stop main cut. 0 is a stop that settled, 1 a refused
/// start or a named failure, 2 a refused command line or configuration.
pub const cut_status: u8 = 3;

/// The exit status of PID 1 ended by the last timer: what a shell or a
/// container runtime reports for SIGKILL.
const last_status = 128 + 9;

/// How long before `stop_timeout` main acts: room to be scheduled late and
/// still end the run with a receipt and a status of its own.
pub const lead_ms = 250;

pub const Error = error{StopDeadlineUnavailable};

/// What main is waiting for, for the receipt.
pub const Waiting = union(enum) { nothing, staging, worker: u16, health, stats };

/// `prepare` stores it; 0, as in every unit test, arms nothing.
var stop_ms: u64 = 0;
/// CLOCK_MONOTONIC ns at which the stop was first asked for; 0 before.
var asked_ns: std.atomic.Value(u64) = .init(0);
/// The stop signal another thread has taken, before it passes it on; 0 for none.
var taken_signo: std.atomic.Value(u32) = .init(0);
var ids: [2]c_int = undefined; // main's, the last
var main_tid: linux.pid_t = 0;
/// Written by main alone, read by main's handler.
var waiting: std.atomic.Value(u32) = .init(0);
var ended: std.atomic.Value(i32) = .init(-1);
var served: std.atomic.Value(bool) = .init(false);
var control: std.atomic.Value(?*const policy.Control) = .init(null);
/// The run's counters, for the receipt. Set before any thread exists.
var stats: []const metrics.Stats = &.{};

const stops = [_]linux.SIG{ .INT, .TERM, .QUIT };

/// `struct sigevent` as the kernel reads it: 64 bytes on a 64-bit target.
const Event = extern struct {
    value: u64 = 0,
    signo: c_int,
    notify: c_int,
    tid: c_int = 0,
    pad: [11]c_int = @splat(0),

    /// `value` of the last timer's signal, where that is a SIGALRM too.
    const last = 1;
    const signal = 0; // SIGEV_SIGNAL
    const thread_id = 4; // SIGEV_THREAD_ID

    comptime {
        std.debug.assert(@sizeOf(Event) == 64);
    }
};
/// `si_code` of a signal a POSIX timer sent.
const SI_TIMER = -2;
const TIMER_ABSTIME = 1;

/// On main, once it has blocked the stop signals for good and before any
/// other thread exists. An error refuses the start: a stop that could not be
/// bounded is a stop signal that does not work.
pub fn prepare(timeout_ms: u64, counters: []const metrics.Stats) Error!void {
    std.debug.assert(timeout_ms > lead_ms);
    main_tid = linux.gettid();
    stats = counters;
    try create(0, .{ .signo = @intCast(@backingInt(linux.SIG.ALRM)), .notify = Event.thread_id, .tid = main_tid });
    const last: linux.SIG = if (isInit()) .ALRM else .KILL;
    try create(1, .{ .value = Event.last, .signo = @intCast(@backingInt(last)), .notify = Event.signal });
    const alarm = linux.Sigaction{ .handler = .{ .sigaction = onAlarm }, .mask = linux.sigemptyset(), .flags = linux.SA.SIGINFO };
    const stop = linux.Sigaction{ .handler = .{ .handler = onStop }, .mask = linux.sigemptyset(), .flags = linux.SA.RESTART };
    try require("sigaction", linux.sigaction(.ALRM, &alarm, null));
    for (stops) |s| try require("sigaction", linux.sigaction(s, &stop, null));
    // A mask the parent left must not hold main's own deadline.
    var set = linux.sigemptyset();
    linux.sigaddset(&set, .ALRM);
    try require("sigprocmask", linux.sigprocmask(linux.SIG.UNBLOCK, &set, null));
    // Signal 0 is sent to nobody: `onStop` passes a stop to main with this
    // call, and refused, the run would never drain.
    try require("tgkill", linux.tgkill(linux.getpid(), main_tid, @fromBackingInt(0)));
    // `look` asks this while no other thread may be able to see a stop.
    try require("rt_sigpending", sigpending(&set));
    stop_ms = timeout_ms;
}

fn sigpending(set: *linux.sigset_t) usize {
    return linux.syscall2(.rt_sigpending, @intFromPtr(set), linux.NSIG / 8);
}

/// Whether this is PID 1 of its PID namespace, to which the kernel gives no
/// signal from inside that it has no handler for, SIGKILL included.
fn isInit() bool {
    return linux.getpid() == 1;
}

fn create(which: usize, event: Event) Error!void {
    var e = event;
    try require("timer_create", linux.syscall3(.timer_create, @backingInt(linux.clockid_t.MONOTONIC), @intFromPtr(&e), @intFromPtr(&ids[which])));
    // Asked once, disarmed: a profile that refuses it must refuse the start.
    try require("timer_settime", settime(which, 0));
}

fn require(comptime what: []const u8, rc: usize) Error!void {
    const e = linux.errno(rc);
    if (e == .SUCCESS) return;
    sys.err("the stop deadline (stop_timeout) could not be prepared: {s} answered {s} (errno {d}); a stop could not be bounded, so the start is refused. Under a seccomp profile, allow timer_create, timer_settime, rt_sigaction, rt_sigprocmask, rt_sigpending and tgkill; EAGAIN from timer_create is RLIMIT_SIGPENDING", .{ what, sys.errnoName(e), @backingInt(e) });
    return error.StopDeadlineUnavailable;
}

/// Absolute CLOCK_MONOTONIC ns; 0 disarms.
fn settime(which: usize, at_ns: u64) usize {
    const at = linux.itimerspec{
        .it_interval = .{ .sec = 0, .nsec = 0 },
        .it_value = .{ .sec = @intCast(at_ns / std.time.ns_per_s), .nsec = @intCast(at_ns % std.time.ns_per_s) },
    };
    return linux.syscall4(.timer_settime, @intCast(ids[which]), TIMER_ABSTIME, @intFromPtr(&at), 0);
}

fn nowNs() u64 {
    var ts: linux.timespec = undefined;
    _ = linux.clock_gettime(.MONOTONIC, &ts);
    return @as(u64, @intCast(ts.sec)) * std.time.ns_per_s + @as(u64, @intCast(ts.nsec));
}

/// Start the stop's clock: the first request counts, a later one changes
/// nothing. Any thread, or a signal handler, may call it.
pub fn arm() void {
    if (stop_ms == 0) return;
    const t = nowNs();
    const first = asked_ns.cmpxchgStrong(0, t, .acq_rel, .acquire) orelse t;
    _ = settime(1, first + stop_ms * std.time.ns_per_ms);
    _ = settime(0, first + (stop_ms - lead_ms) * std.time.ns_per_ms);
}

/// Ask every thread that looks at `stop` to stop, with the deadline running.
pub fn request(stop: *std.atomic.Value(bool)) void {
    arm();
    stop.store(true, .release);
}

/// On main while it waits for the workers to stage: a stop signal that is
/// pending starts the clock. It is not consumed; the activation decision
/// reads it.
pub fn look() void {
    if (stop_ms == 0) return;
    var set = linux.sigemptyset();
    if (linux.errno(sigpending(&set)) != .SUCCESS) return;
    for (stops) |s| if (linux.sigismember(&set, s)) return arm();
}

/// On every thread but main, as it starts.
pub fn letStopsIn() void {
    if (stop_ms == 0) return;
    var set = linux.sigemptyset();
    for (stops) |s| linux.sigaddset(&set, s);
    _ = linux.sigprocmask(linux.SIG.UNBLOCK, &set, null);
}

/// The stop signal another thread has taken, which main's signalfd may not
/// show yet: that thread may have been stopped before it passed it on.
pub fn taken() ?u32 {
    const signo = taken_signo.load(.acquire);
    return if (signo == 0) null else signo;
}

/// What main waits for from now on.
pub fn waitingFor(what: Waiting) void {
    const index: u32 = if (what == .worker) what.worker else 0;
    waiting.store(@as(u32, @backingInt(std.meta.activeTag(what))) << 16 | index, .release);
}

/// The run passed its activation decision.
pub fn serving() void {
    served.store(true, .release);
}

/// The policy socket this run bound, so that a cut removes its path too; null
/// once it is closed.
pub fn policySocket(c: ?*const policy.Control) void {
    control.store(c, .release);
}

/// Everything is settled, or its failure named, and only the exit is left,
/// with this status: a deadline that passes now ends it with that, and does
/// not call it a cut.
pub fn settled(status: u8) void {
    ended.store(status, .release);
}

/// On whichever thread the kernel chose. Main has the signal blocked, so it
/// stays pending there and its signalfd reads it as if it had come first.
fn onStop(s: linux.SIG) callconv(.c) void {
    taken_signo.store(@intCast(@backingInt(s)), .release);
    arm();
    _ = linux.tgkill(linux.getpid(), main_tid, s);
}

/// Main's deadline, on main, wherever it was. If one of these system calls
/// does not return, the last timer still ends the process: as PID 1 through
/// this handler too, on another thread, since main has the signal blocked
/// while it is here.
fn onAlarm(s: linux.SIG, info: *const linux.siginfo_t, _: ?*anyopaque) callconv(.c) void {
    const asked = asked_ns.load(.acquire);
    if (info.code != SI_TIMER or asked == 0) {
        // Somebody else's SIGALRM: it ends the process, as without a handler,
        // or as PID 1 does nothing, and must not cost it this handler.
        if (isInit()) return;
        const default = linux.Sigaction{ .handler = .{ .handler = linux.SIG.DFL }, .mask = linux.sigemptyset(), .flags = 0 };
        _ = linux.sigaction(s, &default, null);
        _ = linux.tgkill(linux.getpid(), linux.gettid(), s);
        return;
    }
    if (info.fields.common.second.value.int == Event.last) linux.exit_group(last_status);
    if (control.load(.acquire)) |c| c.removePath();
    const status = ended.load(.acquire);
    if (status >= 0) linux.exit_group(status);
    var buf: [1024]u8 = undefined;
    sys.Stderr.lastWords(receipt(&buf, (nowNs() - asked) / std.time.ns_per_ms));
    linux.exit_group(cut_status);
}

/// What main knows of what it cuts: which thread it waited for, and the
/// workers' own counts, each as old as that worker's last lap.
fn receipt(buf: []u8, after_ms: u64) []const u8 {
    var conns: i64 = 0;
    var sessions: i64 = 0;
    var datagrams: i64 = 0;
    for (stats) |*w| {
        conns += w.conns_live.get();
        sessions += w.udp_sessions_active.get();
        for (&w.udp_work) |*d| datagrams += d.pending.get() + d.deferred.get();
    }
    var wb: [48]u8 = undefined;
    const w = waiting.load(.acquire);
    const what: std.meta.Tag(Waiting) = @fromBackingInt(@as(@typeInfo(std.meta.Tag(Waiting)).@"enum".tag_type, @intCast(w >> 16)));
    const who = switch (what) {
        .nothing => "no thread",
        .staging => "a worker to finish starting",
        .worker => std.mem.print(&wb, "worker {d} to return", .{w & 0xffff}) catch unreachable,
        .health => "the health checker to return",
        .stats => "the stats endpoint to return",
    };
    const what_served = if (served.load(.acquire)) "" else " Nothing was served: the run was still starting.";
    return std.mem.print(buf, "[error] stop cut at its deadline: {d} ms after the stop was first asked for the run had not settled and main was waiting for {s}, so it ends here with status {d} (stop_timeout {d} ms, main acts {d} ms before it).{s} Cut, by the workers' last counts: {d} TCP connection(s), {d} UDP session(s) and {d} datagram(s) whose send had not completed. What any peer received, and when the kernel frees the ports, is not known here\n", .{
        after_ms, who, cut_status, stop_ms, lead_ms, what_served, conns, sessions, datagrams,
    }) catch "[error] stop cut at its deadline\n";
}

// ---------------------------------------------------------------------------
// tests: each in a child, since every outcome ends the process. How it ended
// is the kernel's wait status, and when is this process's clock.
// ---------------------------------------------------------------------------

const testing = std.testing;

const End = struct {
    st: u32,
    ms: u64,

    fn exited(e: End, status: u8) !void {
        try testing.expect(linux.W.IFEXITED(e.st));
        try testing.expectEqual(status, linux.W.EXITSTATUS(e.st));
    }

    fn killedBy(e: End, sig: linux.SIG) !void {
        try testing.expect(!linux.W.IFEXITED(e.st));
        try testing.expectEqual(sig, linux.W.TERMSIG(e.st));
    }
};

const test_timeout_ms = lead_ms + 200;

/// Runs `body` in a child that has prepared a deadline as a start does, then
/// never returns; `sig`, if any, is sent to it from here 100 ms later.
fn outcome(comptime body: fn () void, sig: ?linux.SIG) !End {
    if (@import("builtin").target.os.tag != .linux) return error.SkipZigTest;
    const pid = linux.fork();
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(pid));
    if (pid == 0) {
        // The receipt is the Process / Wire tests' to read, not this log's.
        _ = linux.close(2);
        var set = linux.sigemptyset();
        for (stops) |s| linux.sigaddset(&set, s);
        _ = linux.sigprocmask(linux.SIG.BLOCK, &set, null);
        prepare(test_timeout_ms, &.{}) catch linux.exit_group(99);
        body();
        while (true) sys.sleepMs(1000);
    }
    if (sig) |s| {
        sys.sleepMs(100);
        try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.kill(@intCast(pid), s)));
    }
    const t0 = nowNs();
    var st: i32 = undefined;
    while (linux.waitpid(@intCast(pid), &st, linux.W.NOHANG) == 0) {
        if (nowNs() - t0 > 5 * std.time.ns_per_s) {
            _ = linux.kill(@intCast(pid), .KILL);
            _ = linux.waitpid(@intCast(pid), &st, 0);
            return error.TheDeadlineDidNotEndTheProcess;
        }
        sys.sleepMs(1);
    }
    return .{ .st = @bitCast(st), .ms = (nowNs() - t0) / std.time.ns_per_ms };
}

test "main ends an unsettled stop before the deadline, with a status of its own" {
    const e = try outcome(struct {
        fn body() void {
            arm();
            // Asked again: neither extends the first.
            sys.sleepMs(100);
            arm();
        }
    }.body, null);
    try e.exited(cut_status);
    try testing.expect(e.ms >= test_timeout_ms - lead_ms - 20 and e.ms < test_timeout_ms - lead_ms + 95);
}

test "the kernel ends it at the deadline when main cannot act" {
    const e = try outcome(struct {
        fn body() void {
            const all = linux.sigfillset();
            _ = linux.sigprocmask(linux.SIG.SETMASK, &all, null);
            arm();
        }
    }.body, null);
    try e.killedBy(.KILL);
    try testing.expect(e.ms >= test_timeout_ms - 20);
}

test "a stop signal main never reads is seen by another thread" {
    const e = try outcome(struct {
        fn body() void {
            _ = std.Thread.spawn(.{}, struct {
                fn run() void {
                    letStopsIn();
                    while (true) sys.sleepMs(1000);
                }
            }.run, .{}) catch linux.exit_group(98);
        }
    }.body, .TERM);
    try e.exited(cut_status);
}

test "a stop signal only main could see is seen while it waits for the workers" {
    const e = try outcome(struct {
        fn body() void {
            while (true) {
                look();
                sys.sleepMs(1);
            }
        }
    }.body, .TERM);
    try e.exited(cut_status);
}

test "a deadline that passes once everything has settled reports that end" {
    const e = try outcome(struct {
        fn body() void {
            arm();
            settled(0);
        }
    }.body, null);
    try e.exited(0);
}

test "a SIGALRM from elsewhere ends the process as it did without a handler" {
    try (try outcome(struct {
        fn body() void {}
    }.body, .ALRM)).killedBy(.ALRM);
    try (try outcome(arm, .ALRM)).killedBy(.ALRM);
}

test "the receipt says what was held and what main waited for, and that delivery is unknown" {
    var counters = [_]metrics.Stats{ .{}, .{} };
    counters[0].conns_live.add(2);
    counters[1].conns_live.add(1);
    counters[1].udp_sessions_active.add(4);
    counters[0].udp(.up).pending.add(5);
    counters[1].udp(.down).pending.add(6);
    stats = &counters;
    defer stats = &.{};
    waitingFor(.{ .worker = 1 });
    defer waitingFor(.nothing);
    var buf: [1024]u8 = undefined;
    const line = receipt(&buf, 14750);
    for ([_][]const u8{
        "14750 ms after the stop was first asked for",
        "waiting for worker 1 to return",
        "with status 3",
        "3 TCP connection(s), 4 UDP session(s) and 11 datagram(s)",
        "Nothing was served",
        "What any peer received, and when the kernel frees the ports, is not known here\n",
    }) |words| try testing.expect(std.mem.find(u8, line, words) != null);
}
