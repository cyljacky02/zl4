//! Actual single-thread benchmark syscall/loop health, opt-in only.
//! Wire: ZL4HLTH1 header (64 bytes), LE u64 version@8=1, capacity@16,
//! committed end@24, sticky flags@32 (1 overflow/encoding, 2 clock failure).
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
pub const capacity = 256 << 20;
pub var active: ?*Journal = null;
pub const Counters = struct { read: u64 = 0, write: u64 = 0, connect: u64 = 0, socket: u64 = 0, accept: u64 = 0, epoll: u64 = 0, poll: u64 = 0, listen: u64 = 0, bind: u64 = 0, shutdown: u64 = 0, close: u64 = 0, option: u64 = 0, zero_write: u64 = 0, truncated: u64 = 0, corruption: u64 = 0, workload: u64 = 0, fatal: u64 = 0 };
pub const Journal = struct {
    mem: []align(4096) u8 = &.{}, fd: i32 = -1, end: usize = 64,
    epoch: [32]u8 = @splat('0'), role: []const u8 = "unknown", pid: i32 = 0, tid: i32 = 0,
    sequence: u64 = 0, started: u64 = 0, errors: Counters = .{},
    sent: u64 = 0, received: u64 = 0, requests: u64 = 0, pending: u64 = 0,
    pub fn open(path: []const u8, role: []const u8) !Journal {
        var name: [4096]u8 = undefined;
        const z = try std.fmt.bufPrintZ(&name, "{s}", .{path});
        const rc = l.openat(l.AT.FDCWD, z, .{ .ACCMODE = .RDWR, .CREAT = true, .NOFOLLOW = true, .NONBLOCK = true, .CLOEXEC = true }, 0o600);
        if (l.errno(rc) != .SUCCESS) return error.HealthOpen;
        const fd: i32 = @intCast(rc);
        errdefer _ = l.close(fd);
        if (l.errno(l.flock(fd, l.LOCK.EX | l.LOCK.NB)) != .SUCCESS) return error.HealthLocked;
        var st: l.Stat = undefined;
        if (l.errno(l.fstat(fd, &st)) != .SUCCESS or st.size != 0 or st.nlink != 1 or (st.mode & l.S.IFMT) != l.S.IFREG) return error.HealthNotEmptyRegular;
        if (l.errno(l.fallocate(fd, 0, 0, capacity)) != .SUCCESS) return error.HealthAllocate;
        const mem = try std.posix.mmap(null, capacity, .{ .READ = true, .WRITE = true }, .{ .TYPE = .SHARED }, fd, 0);
        errdefer std.posix.munmap(mem);
        @memset(mem, 0);
        @memcpy(mem[0..8], "ZL4HLTH1"); put(mem, 8, 1); put(mem, 16, capacity); put(mem, 24, 64);
        var random: [16]u8 = undefined;
        if (l.getrandom(&random, random.len, 0) != random.len) return error.HealthEpoch;
        var self = Journal{ .mem = @alignCast(mem), .fd = fd, .role = role, .pid = l.getpid(), .tid = l.gettid() };
        self.epoch = std.fmt.bytesToHex(random, .lower);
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
    pub fn emit(self: *Journal, kind: []const u8, phase: []const u8, fd: i32, result: i64) void {
        if (@import("builtin").os.tag != .linux) return;
        self.sequence += 1;
        self.append(.{ .schema = "zl4-actor-health", .version = 1, .epoch = self.epoch[0..], .role = self.role, .pid = self.pid, .tid = self.tid, .sequence = self.sequence, .at = self.clock(), .started = self.started, .kind = kind, .phase = phase, .fd = fd, .result = result, .errors = self.errors, .sent = self.sent, .received = self.received, .requests = self.requests, .pending = self.pending });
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
pub fn failure(comptime name: []const u8) void { if (active) |j| { @field(j.errors, name) += 1; j.emit("error", name, -1, 0); } }
pub fn pending(n: u64) void { if (active) |j| { j.pending = n; j.emit("state", "pending", -1, 0); } }
pub fn completed() void { if (active) |j| { j.requests += 1; j.emit("progress", "request", -1, 0); } }
fn outcome(comptime name: []const u8, fd: i32, rc: usize) usize {
    if (active) |j| {
        const e = l.errno(rc);
        if (e != .SUCCESS and e != .INTR and e != .AGAIN and e != .INPROGRESS) @field(j.errors, name) += 1;
        if (e == .SUCCESS) {
            if (comptime std.mem.eql(u8, name, "write")) { j.sent += rc; if (rc == 0) j.errors.zero_write += 1; }
            if (comptime std.mem.eql(u8, name, "read")) j.received += rc;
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
pub fn poll(fds: [*]l.pollfd, n: u32, ms: i32) usize { event("wait_enter", "poll"); const rc = l.poll(fds, n, ms); event("wait_leave", "poll"); return outcome("poll", -1, rc); }
pub fn nanosleep(ts: *const l.timespec, rem: ?*l.timespec) usize { event("wait_enter", "sleep"); const rc = l.nanosleep(ts, rem); event("wait_leave", "sleep"); return rc; }
pub fn socket(domain: u32, typ: u32, protocol: u32) usize { return outcome("socket", -1, l.socket(domain, typ, protocol)); }
pub fn accept4(fd: i32, sa: ?*std.posix.sockaddr, len: ?*l.socklen_t, flags: u32) usize { return outcome("accept", fd, l.accept4(fd, sa, len, flags)); }
pub fn shutdown(fd: i32, how: i32) usize { return outcome("shutdown", fd, l.shutdown(fd, how)); }
pub fn close(fd: i32) usize { return outcome("close", fd, l.close(fd)); }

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
