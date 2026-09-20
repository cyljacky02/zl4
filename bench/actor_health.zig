//! Actual single-thread benchmark syscall/loop health, opt-in only.
//! Publication is bounded by a collector-supplied cadence, not by the
//! workload: with `--health-period-ns` set, a frame is published only when at
//! least that much has elapsed since the last one, except for frames that may
//! never be elided -- start, finish, an observed error, a failed operation and
//! the measurement-gate transitions. Every frame states the wait it is inside
//! (`waiting`), how many publications the cadence has elided (`suppressed`)
//! and the cadence it was given (`period_ns`), so a reader never reconstructs
//! producer state by pairing frames and can tell a cadence sample from a
//! complete trace. Period 0 publishes every event, which is what a standalone
//! `bench` run wants and what no acquisition may declare. A long wait
//! self-publishes on return, because its own emission point is already past
//! the cadence; a wait shorter than the period cannot breach a deadline that
//! is at least the period.
//! Wire: ZL4HLTH1 header (64 bytes), LE u64 version@8=1, capacity@16,
//! committed end@24, sticky flags@32 (1 overflow/encoding, 2 clock failure).
//! The header version is the FRAMING version and the cadence did not change
//! it: length/commit/JSON/pad is what it was. What changed is the JSON payload
//! schema, which each frame states in its own `version` field (now 2). Bumping
//! the header instead made every real journal unreadable -- `FrozenStream`
//! requires 1 -- while the suite stayed green, because the Python fixture
//! writes its own header rather than taking one from this producer.
//! Frames: LE u64 length, LE u64 commit=length, JSON bytes, zero pad to 8.
//! Payload then release commit then release end; committed frames NEVER mutate.
//! External readers use os.pread(header), then pread the chosen prefix, validate
//! length==commit and bounds, then re-read flags. Only committed prefix is data.
//! Kernel pread of MAP_SHARED page-cache bytes is supported on Linux x86_64;
//! no foreign mmap relaxed loads/native pointer layouts are part of this API.
//! JSON integers are exact. Epoch is 128 random bits (32 hex); source identity
//! is (epoch,pid,tid). Sequence starts at 1, CLOCK_MONOTONIC timestamps.
//! state covers [at,next.at); wait_enter persists until wait_leave, even if killed.
//! wait/retry is NOT a generator fault: peer backpressure needs external joining.
//! EOF is an observation, not stream completeness. Loop-level errors/pending
//! remain authoritative; a finish is not a healthy verdict. Missing finish is
//! incomplete lifetime. Overflow stops publication permanently and invalidates.
//! Preallocated/prefaulted 256 MiB; no per-event IO/allocation. Page reclaim can
//! still fault. SIGKILL survives in page cache, NOT power loss: collector fsyncs.
//! Existing nonempty paths are refused; fresh path or existing empty regular
//! single-link file admitted under exclusive flock (no truncation of evidence).
const std = @import("std");
const l = std.os.linux;
pub const header_size = 64;
/// The framing version in the 64-byte header. `bench/collect/actor_health.py`
/// (`FrozenStream.frames`) accepts exactly this value; a change here without a
/// change there makes every journal unreadable at freeze.
pub const wire_version = 1;
pub const capacity = 256 << 20;
pub var active: ?*Journal = null;

pub const Leading = struct { path: ?[]const u8 = null, gate_fd: ?i32 = null, hold_fd: ?i32 = null, reader_paused_fd: ?i32 = null, epoch: ?[]const u8 = null, period_ns: ?u64 = null, mode: []const u8, consumed: usize };
/// Only a leading option is consumed; all positional/trailing legacy syntax stays owned by its mode.
pub fn parseLeading(args: []const []const u8) !Leading {
    if (args.len == 0) return error.HealthArguments;
    if (std.mem.eql(u8, args[0], "--health-hold-fd") or std.mem.eql(u8, args[0], "--reader-paused-fd")) return error.HealthArguments;
    if (!std.mem.eql(u8, args[0], "--health-journal")) return .{ .mode = args[0], .consumed = 1 };
    if (args.len < 3 or args[1].len == 0 or args[2].len == 0 or std.mem.startsWith(u8, args[2], "--")) return error.HealthArguments;
    // Optional leading pairs follow the mode, in any order, each consuming two
    // arguments. The run epoch is supplied by the collector rather than being
    // self-generated: `decode_actor` binds every journal to the declared run's
    // epoch, and a self-generated one can never satisfy that binding.
    var result: Leading = .{ .path = args[1], .mode = args[2], .consumed = 3 };
    while (args.len >= result.consumed + 2) {
        const flag = args[result.consumed];
        const value = args[result.consumed + 1];
        if (std.mem.eql(u8, flag, "--measurement-gate-fd")) {
            if (result.gate_fd != null) return error.HealthArguments;
            result.gate_fd = std.fmt.parseInt(i32, value, 10) catch return error.HealthArguments;
        } else if (std.mem.eql(u8, flag, "--health-hold-fd")) {
            if (result.hold_fd != null) return error.HealthArguments;
            result.hold_fd = std.fmt.parseInt(i32, value, 10) catch return error.HealthArguments;
            if (result.hold_fd.? < 3) return error.HealthArguments;
        } else if (std.mem.eql(u8, flag, "--reader-paused-fd")) {
            if (result.reader_paused_fd != null) return error.HealthArguments;
            result.reader_paused_fd = std.fmt.parseInt(i32, value, 10) catch return error.HealthArguments;
            if (result.reader_paused_fd.? < 3) return error.HealthArguments;
        } else if (std.mem.eql(u8, flag, "--health-epoch")) {
            if (result.epoch != null or value.len != 32) return error.HealthArguments;
            for (value) |c| if (!std.ascii.isHex(c) or std.ascii.isUpper(c)) return error.HealthArguments;
            result.epoch = value;
        } else if (std.mem.eql(u8, flag, "--health-period-ns")) {
            // The cadence is supplied by the collector for the same reason the
            // epoch is: a producer that chose its own publication density
            // would be choosing how much evidence it owed.
            if (result.period_ns != null) return error.HealthArguments;
            result.period_ns = std.fmt.parseInt(u64, value, 10) catch return error.HealthArguments;
            if (result.period_ns.? == 0) return error.HealthArguments;
        } else break;
        result.consumed += 2;
    }
    if (args.len > result.consumed and std.mem.eql(u8, args[result.consumed], "--reader-paused-fd")) return error.HealthArguments;
    if (result.hold_fd != null and result.hold_fd == result.gate_fd) return error.HealthArguments;
    if (result.reader_paused_fd != null and
        (!std.mem.eql(u8, result.mode, "slowread") or result.epoch == null or
        result.reader_paused_fd == result.hold_fd or result.reader_paused_fd == result.gate_fd)) return error.HealthArguments;
    return result;
}
pub const Counters = struct { read: u64 = 0, write: u64 = 0, connect: u64 = 0, socket: u64 = 0, accept: u64 = 0, epoll: u64 = 0, poll: u64 = 0, listen: u64 = 0, bind: u64 = 0, shutdown: u64 = 0, close: u64 = 0, option: u64 = 0, zero_write: u64 = 0, truncated: u64 = 0, corruption: u64 = 0, workload: u64 = 0, fatal: u64 = 0 };
pub const Journal = struct {
    mem: []align(4096) u8 = &.{}, fd: i32 = -1, end: usize = 64,
    epoch: [32]u8 = @splat('0'), role: []const u8 = "unknown", mode: []const u8 = "unknown", pid: i32 = 0, tid: i32 = 0,
    sequence: u64 = 0, started: u64 = 0, errors: Counters = .{},
    sent: u64 = 0, received: u64 = 0, requests: u64 = 0, pending: u64 = 0,
    period_ns: u64 = 0, published_ns: u64 = 0, suppressed: u64 = 0, waiting: ?[]const u8 = null,
    /// Raw observation facts, not responsiveness or a component-health verdict.
    pub fn snapshotStatus(self: *const Journal) struct { publication_fault: bool, observed_errors: bool } {
        var observed_errors = false;
        inline for (@typeInfo(Counters).@"struct".fields) |field| {
            if (@field(self.errors, field.name) != 0) observed_errors = true;
        }
        return .{ .publication_fault = self.mem.len < 40 or get(self.mem, 32) != 0,
                  .observed_errors = observed_errors };
    }

    pub fn open(path: []const u8, mode: []const u8, epoch: ?[]const u8, period_ns: u64) !Journal {
        var name: [4096]u8 = undefined;
        const z = try std.fmt.bufPrintZ(&name, "{s}", .{path});
        const rc = l.openat(l.AT.FDCWD, z, .{ .ACCMODE = .RDWR, .CREAT = true, .NOFOLLOW = true, .NONBLOCK = true, .CLOEXEC = true }, 0o600);
        if (l.errno(rc) != .SUCCESS) return error.HealthOpen;
        const fd: i32 = @intCast(rc);
        errdefer _ = l.close(fd);
        if (l.errno(l.flock(fd, 2 | 4 // LOCK_EX | LOCK_NB
        )) != .SUCCESS) return error.HealthLocked;
        var st: l.Statx = undefined;
        if (l.errno(l.statx(fd, "", l.AT.EMPTY_PATH, .{ .TYPE = true, .INO = true, .NLINK = true, .SIZE = true }, &st)) != .SUCCESS or st.size != 0 or st.nlink != 1 or (st.mode & l.S.IFMT) != l.S.IFREG) return error.HealthNotEmptyRegular;
        if (l.errno(l.fallocate(fd, 0, 0, capacity)) != .SUCCESS) return error.HealthAllocate;
        const mem = try std.posix.mmap(null, capacity, .{ .READ = true, .WRITE = true }, .{ .TYPE = .SHARED }, fd, 0);
        errdefer std.posix.munmap(mem);
        @memset(mem, 0);
        @memcpy(mem[0..8], "ZL4HLTH1"); put(mem, 8, wire_version); put(mem, 16, capacity); put(mem, 24, 64);
        var random: [16]u8 = undefined;
        if (epoch == null and l.getrandom(&random, random.len, 0) != random.len) return error.HealthEpoch;
        var self = Journal{ .mem = @alignCast(mem), .fd = fd, .role = if (std.mem.eql(u8, mode, "server")) "backend" else "generator", .mode = mode, .pid = l.getpid(), .tid = l.gettid(), .period_ns = period_ns };
        // A collector-supplied epoch binds this journal to the declared run;
        // the random fallback keeps standalone `bench` runs self-identifying.
        if (epoch) |given| @memcpy(self.epoch[0..], given) else self.epoch = std.fmt.bytesToHex(random, .lower);
        self.started = self.clock(); self.emit("start", "setup", -1, 0);
        if (l.errno(l.fsync(fd)) != .SUCCESS) return error.HealthSync;
        return self;
    }
    pub fn closeJournal(self: *Journal) void {
        if (self.fd < 0) return;
        std.posix.munmap(self.mem); _ = l.close(self.fd); self.fd = -1;
    }
    fn clock(self: *Journal) u64 {
        var ts: l.timespec = undefined;
        if (l.errno(l.clock_gettime(.MONOTONIC, &ts)) != .SUCCESS or ts.sec < 0 or ts.nsec < 0) { self.flag(2); return 0; }
        return @as(u64, @intCast(ts.sec)) * 1_000_000_000 + @as(u64, @intCast(ts.nsec));
    }
    pub fn add(self: *Journal, counter: *u64, amount: u64) void {
        const sum = @addWithOverflow(counter.*, amount);
        if (sum[1] != 0) { counter.* = std.math.maxInt(u64); self.flag(1); } else counter.* = sum[0];
    }
    pub fn flag(self: *Journal, bits: u64) void { store(self.mem, 32, get(self.mem, 32) | bits); }
    pub fn append(self: *Journal, value: anytype) void {
        if (get(self.mem, 32) & 1 != 0) return;
        var scratch: [2048]u8 = undefined;
        var w = std.Io.Writer.fixed(&scratch);
        std.json.Stringify.value(value, .{}, &w) catch { self.flag(1); return; };
        const bytes = w.buffered();
        const next = self.end + std.mem.alignForward(usize, 16 + bytes.len, 8);
        if (next > self.mem.len) { self.flag(1); return; }
        put(self.mem, self.end, bytes.len); @memcpy(self.mem[self.end + 16 ..][0..bytes.len], bytes);
        store(self.mem, self.end + 8, bytes.len); store(self.mem, 24, next); self.end = next;
    }
    /// A frame the cadence may never elide. These are the four things a
    /// reader cannot recover from a later cumulative snapshot: the two
    /// lifetime boundaries, an observed error (the decoder reads
    /// `unexpected_error` off the kind and a failed operation's result) and
    /// the measurement-gate transitions, which are still read as a pair.
    fn notable(kind: []const u8, result: i64) bool {
        for ([_][]const u8{ "start", "finish", "error", "gate_wait", "gate_release" }) |name| {
            if (std.mem.eql(u8, kind, name)) return true;
        }
        return result < 0 and std.mem.eql(u8, kind, "operation");
    }
    pub fn emit(self: *Journal, kind: []const u8, phase: []const u8, fd: i32, result: i64) void {
        if (@import("builtin").os.tag != .linux) return;
        if (get(self.mem, 32) & 1 != 0) return;
        // The wait state is the producer's, not the frame's: it is updated
        // whether or not this frame is published, so the next published frame
        // states it correctly. A reader never pairs frames to recover it.
        if (std.mem.eql(u8, kind, "wait_enter")) self.waiting = phase;
        const at = self.clock();
        if (std.mem.eql(u8, kind, "wait_leave")) self.waiting = null;
        if (self.period_ns != 0 and !notable(kind, result) and
            at -| self.published_ns < self.period_ns)
        {
            self.add(&self.suppressed, 1);
            return;
        }
        self.published_ns = at;
        self.add(&self.sequence, 1);
        self.append(.{ .schema = "zl4-actor-health", .version = 2, .epoch = self.epoch[0..], .role = self.role, .mode = self.mode, .pid = self.pid, .tid = self.tid, .sequence = self.sequence, .at = at, .started = self.started, .kind = kind, .phase = phase, .fd = fd, .result = result, .errors = self.errors, .sent = self.sent, .received = self.received, .requests = self.requests, .pending = self.pending, .waiting = self.waiting, .suppressed = self.suppressed, .period_ns = self.period_ns });
    }
};
pub fn get(m: []const u8, at: usize) u64 { return std.mem.readInt(u64, m[at..][0..8], .little); }
fn put(m: []u8, at: usize, n: u64) void { std.mem.writeInt(u64, m[at..][0..8], n, .little); }
fn store(m: []u8, at: usize, n: u64) void { @atomicStore(u64, @as(*u64, @ptrCast(@alignCast(m.ptr + at))), std.mem.nativeToLittle(u64, n), .release); }
pub fn nextFrame(m: []const u8, cursor: *usize, end: usize) !?[]const u8 {
    if (end > m.len or end < 64 or end % 8 != 0 or cursor.* < 64 or cursor.* > end) return error.BadPrefix;
    if (cursor.* == end) return null;
    if (end - cursor.* < 16) return error.BadFrame;
    const n = get(m, cursor.*);
    if (n == 0 or n != get(m, cursor.* + 8) or n > end - cursor.* - 16) return error.BadFrame;
    const bytes = m[cursor.* + 16 ..][0..@intCast(n)];
    cursor.* += std.mem.alignForward(usize, 16 + @as(usize, @intCast(n)), 8);
    if (cursor.* > end) return error.BadFrame;
    return bytes;
}
pub fn event(kind: []const u8, phase: []const u8) void { if (active) |j| j.emit(kind, phase, -1, 0); }
/// Validate before opening the journal, which could otherwise reuse a bad fd.
pub fn validateHoldFd(fd: i32) !void {
    if (fd < 3) return error.HealthHoldFd;
    var flags: usize = undefined;
    while (true) {
        flags = l.fcntl(fd, l.F.GETFL, 0);
        if (l.errno(flags) != .INTR) break;
    }
    if (l.errno(flags) != .SUCCESS or flags & 3 != 0) return error.HealthHoldFd;
    var st: l.Statx = undefined;
    while (true) {
        const rc = l.statx(fd, "", l.AT.EMPTY_PATH, .{ .TYPE = true }, &st);
        if (l.errno(rc) == .INTR) continue;
        if (l.errno(rc) != .SUCCESS or (st.mode & l.S.IFMT) != l.S.IFIFO) return error.HealthHoldFd;
        break;
    }
}
/// Collector-owned EOF releases evidence lifetime, not socket/workload lifetime.
/// Called only after workload output and socket cleanup; never resets pending.
pub fn holdAfterWork(fd: ?i32) !void {
    const reader = fd orelse return;
    defer _ = l.close(reader);
    const journal = active orelse return error.HealthHoldRequiresJournal;
    if (reader < 3) { failure("workload"); return error.HealthHoldFd; }
    // Round up to milliseconds, but never block for more than 50 ms.
    const period = @min(journal.period_ns, 50_000_000);
    const ms: i32 = @intCast(@max(1, (period + 999_999) / 1_000_000));
    while (true) {
        event("state", "post_work");
        var fds = [_]l.pollfd{.{ .fd = reader, .events = l.POLL.IN, .revents = 0 }};
        const rc = pollPhase(&fds, 1, ms, "post_work");
        switch (l.errno(rc)) {
            .INTR => continue,
            .SUCCESS => {},
            else => { failure("workload"); return error.HealthHoldFd; },
        }
        if ((fds[0].revents & (l.POLL.ERR | l.POLL.NVAL)) != 0) {
            failure("workload"); return error.HealthHoldFd;
        }
        if (rc == 0) continue;
        // The control pipe carries no data. Read raw: not workload bytes.
        if ((fds[0].revents & (l.POLL.IN | l.POLL.HUP)) == 0) {
            failure("workload"); return error.HealthHoldFd;
        }
        var byte: [1]u8 = undefined;
        const n = l.read(reader, &byte, 1);
        if (l.errno(n) == .INTR) continue;
        if (l.errno(n) == .SUCCESS and n == 0) return;
        failure("workload"); return error.HealthHoldFd;
    }
}
pub fn waitGate(fd: i32, timeout_ms: i32) !void {
    if (active == null) return error.HealthGateRequiresJournal;
    event("gate_wait", "measurement");
    var p = [_]l.pollfd{.{ .fd = fd, .events = l.POLL.IN, .revents = 0 }};
    const rc = l.poll(&p, 1, timeout_ms);
    const e = l.errno(rc);
    if (e != .SUCCESS and e != .INTR) { failure("workload"); return error.MeasurementGate;
    }
    if (rc == 0) { failure("workload"); return error.MeasurementGateTimeout; }
    // POLLHUP is not EOF while the release byte is still buffered. The
    // collector writes "G" and closes the write end immediately, so a
    // generator woken by the write but scheduled after the close sees
    // POLLIN|POLLHUP and would discard a release it was actually given.
    // Read first and let a zero-length read be the only EOF: the three
    // generators share one CPU, so losing that race is the common case.
    if ((p[0].revents & (l.POLL.ERR | l.POLL.NVAL)) != 0) { failure("workload"); return error.MeasurementGateEof; }
    var b: [1]u8 = undefined;
    const n = l.read(fd, &b, 1);
    if (l.errno(n) != .SUCCESS or n == 0) { failure("workload"); return error.MeasurementGateEof; }
    event("gate_release", "measurement");
}
pub fn failure(comptime name: []const u8) void { if (active) |j| { j.add(&@field(j.errors, name), 1); j.emit("error", name, -1, 0); } }
/// Loop-owned cumulative outcomes; pending is mode-defined unfinished work,
/// not kernel operations or proof of a stalled/unhealthy component.
pub fn snapshot(errors: u64, requests: u64, unfinished: u64) void {
    if (active) |j| {
        j.errors.workload = @max(j.errors.workload, errors);
        j.requests = @max(j.requests, requests);
        j.pending = unfinished;
        j.emit("state", "workload", -1, 0);
    }
}
pub fn pending(n: u64) void { if (active) |j| { j.pending = n; j.emit("state", "pending", -1, 0); } }
pub fn completed() void { if (active) |j| { j.add(&j.requests, 1); j.emit("progress", "request", -1, 0); } }
fn outcome(comptime name: []const u8, fd: i32, rc: usize) usize {
    if (active) |j| {
        const e = l.errno(rc);
        if (e != .SUCCESS and e != .INTR and e != .AGAIN and e != .INPROGRESS) j.add(&@field(j.errors, name), 1);
        if (e == .SUCCESS) {
            if (comptime std.mem.eql(u8, name, "write")) { j.add(&j.sent, rc); if (rc == 0) j.add(&j.errors.zero_write, 1); }
            if (comptime std.mem.eql(u8, name, "read")) j.add(&j.received, rc);
        }
        j.emit(if (e == .AGAIN or e == .INPROGRESS or e == .INTR) "retry" else "operation", name, fd, @bitCast(rc));
    }
    return rc;
}
pub fn read(fd: i32, ptr: [*]u8, len: usize) usize { return outcome("read", fd, l.read(fd, ptr, len)); }
pub fn write(fd: i32, ptr: [*]const u8, len: usize) usize { return outcome("write", fd, l.write(fd, ptr, len)); }
pub fn sendto(fd: i32, ptr: [*]const u8, len: usize, flags: u32, sa: ?*const std.posix.sockaddr, sl: l.socklen_t) usize { return outcome("write", fd, l.sendto(fd, ptr, len, flags, sa, sl)); }
pub fn connect(fd: i32, sa: *const std.posix.sockaddr, len: l.socklen_t) usize { return outcome("connect", fd, l.connect(fd, sa, len)); }
pub fn listen(fd: i32, n: u32) usize { return outcome("listen", fd, l.listen(fd, n)); }
pub fn bind(fd: i32, sa: *const std.posix.sockaddr, len: l.socklen_t) usize { return outcome("bind", fd, l.bind(fd, sa, len)); }
pub fn epoll_ctl(ep: i32, op: u32, fd: i32, ev: ?*l.epoll_event) usize { return outcome("epoll", fd, l.epoll_ctl(ep, op, fd, ev)); }
pub fn epoll_create1(flags: u32) usize { return outcome("epoll", -1, l.epoll_create1(flags)); }
pub fn epoll_wait(ep: i32, ev: [*]l.epoll_event, max: u32, ms: i32) usize { event("wait_enter", "epoll"); const rc = l.epoll_wait(ep, ev, max, ms); event("wait_leave", "epoll"); return outcome("epoll", ep, rc); }
pub fn poll(fds: [*]l.pollfd, n: u32, ms: i32) usize { return pollPhase(fds, n, ms, "poll"); }
fn pollPhase(fds: [*]l.pollfd, n: u32, ms: i32, phase: []const u8) usize {
    event("wait_enter", phase);
    const rc = l.poll(fds, n, ms);
    event("wait_leave", phase);
    return outcome("poll", -1, rc);
}
pub fn nanosleep(ts: *const l.timespec, rem: ?*l.timespec) usize { event("wait_enter", "sleep"); const rc = l.nanosleep(ts, rem); event("wait_leave", "sleep"); return rc; }
pub fn socket(domain: u32, typ: u32, protocol: u32) usize { return outcome("socket", -1, l.socket(domain, typ, protocol)); }
pub fn accept4(fd: i32, sa: ?*std.posix.sockaddr, len: ?*l.socklen_t, flags: u32) usize { return outcome("accept", fd, l.accept4(fd, sa, len, flags)); }
pub fn shutdown(fd: i32, how: i32) usize { return outcome("shutdown", fd, l.shutdown(fd, how)); }
pub fn close(fd: i32) usize { return outcome("close", fd, l.close(fd)); }

pub fn setsockopt(fd: i32, level: i32, opt: u32, value: [*]const u8, len: l.socklen_t) usize { return outcome("option", fd, l.setsockopt(fd, level, opt, value, len)); }
pub fn getsockopt(fd: i32, level: i32, opt: u32, value: [*]u8, len: *l.socklen_t) usize {
    const rc = l.getsockopt(fd, level, opt, value, len);
    if (active) |j| {
        if (l.errno(rc) == .SUCCESS and level == l.SOL.SOCKET and opt == l.SO.ERROR and len.* == 4) {
            const e = std.mem.bytesToValue(i32, value[0..4]);
            if (e != 0) { j.add(&j.errors.connect, 1); j.emit("error", "connect_so_error", fd, e); }
        }
    }
    return outcome("option", fd, rc);
}
pub fn epollPwait2(ep: i32, events: [*]l.epoll_event, max: u32, ts: *const l.timespec) usize {
    event("wait_enter", "epoll_pwait2");
    const rc = l.syscall6(.epoll_pwait2, @as(usize, @bitCast(@as(isize, ep))), @intFromPtr(events), max, @intFromPtr(ts), 0, 0);
    event("wait_leave", "epoll_pwait2");
    return outcome("epoll", ep, rc);
}

// Explicit syscall facade: bench's actual operation sites use these wrappers.
// Non-network output/provenance must use std.os.linux directly. No allocation,
// clock or publication occurs with active=null (one predictable pointer check).
const Health = @This();
pub const sys = struct {
    pub const read = Health.read;
    pub const write = Health.write;
    pub const sendto = Health.sendto;
    pub const connect = Health.connect;
    pub const listen = Health.listen;
    pub const bind = Health.bind;
    pub const epoll_ctl = Health.epoll_ctl;
    pub const epoll_create1 = Health.epoll_create1;
    pub const epoll_wait = Health.epoll_wait;
    pub const poll = Health.poll;
    pub const nanosleep = Health.nanosleep;
    pub const socket = Health.socket;
    pub const accept4 = Health.accept4;
    pub const shutdown = Health.shutdown;
    pub const close = Health.close;
    pub const setsockopt = Health.setsockopt;
    pub const getsockopt = Health.getsockopt;
    pub const AF = l.AF;
    pub const SOCK = l.SOCK;
    pub const IPPROTO = l.IPPROTO;
    pub const TCP = l.TCP;
    pub const SOL = l.SOL;
    pub const SO = l.SO;
    pub const POLL = l.POLL;
    pub const EPOLL = l.EPOLL;
    pub const AT = l.AT;
    pub const E = l.E;
    pub const timespec = l.timespec;
    pub const pollfd = l.pollfd;
    pub const epoll_event = l.epoll_event;
    pub const socklen_t = l.socklen_t;
    pub const errno = l.errno;
    pub const clock_gettime = l.clock_gettime;
    pub const getcpu = l.getcpu;
    pub const getpid = l.getpid;
    pub const exit = l.exit;
    pub const openat = l.openat;
    pub const socketpair = l.socketpair;
};

test "the framing version the reader accepts is the one the header states" {
    // The external reader (`FrozenStream.frames`) refuses any other value, so
    // a producer that writes one makes every real journal unreadable at
    // freeze. The cadence changed the JSON payload schema, which each frame
    // carries itself; it did not change the framing.
    try std.testing.expectEqual(@as(u64, 1), @as(u64, wire_version));
    var m: [4096]u8 align(4096) = @splat(0);
    put(&m, 8, wire_version);
    try std.testing.expectEqual(@as(u64, 1), get(&m, 8));
}

test "the cadence may never elide a boundary, an error or a gate transition" {
    // Publication density is bounded by the period; what a later cumulative
    // snapshot cannot recover is not.
    for ([_][]const u8{ "start", "finish", "error", "gate_wait", "gate_release" }) |kind| {
        try std.testing.expect(Journal.notable(kind, 0));
    }
    try std.testing.expect(Journal.notable("operation", -11));
    for ([_][]const u8{ "operation", "retry", "state", "progress", "wait_enter", "wait_leave" }) |kind| {
        try std.testing.expect(!Journal.notable(kind, 0));
    }
    // A retry carries EAGAIN/EINPROGRESS/EINTR and is expected backpressure,
    // not an observed error: it must stay elidable or the cadence buys
    // nothing on a busy wire, where retries were 17% of run 7's frames.
    try std.testing.expect(!Journal.notable("retry", -11));
}

test "reader paused descriptor requires a unique slowread journal epoch and control fd" {
    const epoch = "11111111111111111111111111111111";
    const options = try parseLeading(&.{ "--health-journal", "j", "slowread", "--reader-paused-fd", "7", "--health-epoch", epoch });
    try std.testing.expectEqual(@as(?i32, 7), options.reader_paused_fd);
    try std.testing.expectEqual(@as(usize, 7), options.consumed);
    try std.testing.expectError(error.HealthArguments, parseLeading(&.{ "--reader-paused-fd", "7" }));
    try std.testing.expectError(error.HealthArguments, parseLeading(&.{ "--health-journal", "j", "slowread", "--reader-paused-fd" }));
    try std.testing.expectError(error.HealthArguments, parseLeading(&.{ "--health-journal", "j", "slowread", "--reader-paused-fd", "7" }));
    for ([_][]const u8{ "rr", "server", "bulk" }) |mode| {
        try std.testing.expectError(error.HealthArguments, parseLeading(&.{ "--health-journal", "j", mode, "--reader-paused-fd", "7", "--health-epoch", epoch }));
    }
    for ([_][]const u8{ "--health-hold-fd", "--measurement-gate-fd", "--reader-paused-fd" }) |flag| {
        try std.testing.expectError(error.HealthArguments, parseLeading(&.{ "--health-journal", "j", "slowread", "--reader-paused-fd", "7", "--health-epoch", epoch, flag, "7" }));
    }
}

test "an acquisition cadence is a positive integer the producer is given" {
    const with = try parseLeading(&.{ "--health-journal", "j", "rr", "--health-period-ns", "1000000" });
    try std.testing.expectEqual(@as(?u64, 1_000_000), with.period_ns);
    try std.testing.expectEqual(@as(usize, 5), with.consumed);
    const without = try parseLeading(&.{ "--health-journal", "j", "rr" });
    try std.testing.expectEqual(@as(?u64, null), without.period_ns);
    try std.testing.expectError(error.HealthArguments, parseLeading(&.{ "--health-journal", "j", "rr", "--health-period-ns", "0" }));
    try std.testing.expectError(error.HealthArguments, parseLeading(&.{ "--health-journal", "j", "rr", "--health-period-ns", "-1" }));
}

test "portable checked wire immutable prefix and sticky exhaustion" {
    var m: [4096]u8 align(4096) = @splat(0);
    var j = Journal{ .mem = &m };
    j.append(.{ .sequence = @as(u64, 9007199254740993), .kind = "wait_enter" });
    const end = j.end;
    var copy: [4096]u8 = m;
    var cursor: usize = 64;
    const bytes = (try nextFrame(&m, &cursor, end)).?;
    const parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, bytes, .{});
    defer parsed.deinit();
    try std.testing.expectEqual(@as(i64, 9007199254740993), parsed.value.object.get("sequence").?.integer);
    put(&m, end, 8); // killed before commit
    try std.testing.expectEqual(@as(?[]const u8, null), try nextFrame(&m, &cursor, end));
    try std.testing.expectError(error.BadFrame, nextFrame(&m, &cursor, end + 24));
    j.end = 4088; j.append(.{ .kind = "overflow" }); j.append(.{ .kind = "cannot_resume" });
    try std.testing.expectEqual(@as(u64, 1), get(&m, 32));
    try std.testing.expectEqualSlices(u8, copy[64..end], m[64..end]);
    try std.testing.expectEqual(end, get(&m, 24));
}
