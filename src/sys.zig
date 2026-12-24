//! sys.zig — thin, allocation-free layer over raw Linux syscalls.
//!
//! Everything here is deliberately independent of `std.Io` / `std.net` so the
//! proxy keeps compiling across Zig releases: we only touch `std.os.linux`
//! (a direct mirror of the kernel ABI) and a handful of stable `std.posix`
//! helpers.

const std = @import("std");
const pktinfo = @import("pktinfo.zig");
/// Non-blocking stderr for a run (#178); `emitTo` writes through it.
pub const Stderr = @import("stderr.zig");

pub const linux = std.os.linux;
pub const posix = std.posix;
pub const E = linux.E;
pub const fd_t = linux.fd_t;

pub const page_size = std.heap.page_size_min;

// ---------------------------------------------------------------------------
// logging
// ---------------------------------------------------------------------------

pub const Level = enum(u8) { err = 0, warn = 1, info = 2, debug = 3 };
pub var level: Level = .info;

fn emitTo(fd: fd_t, comptime tag: []const u8, comptime fmt: []const u8, args: anytype) void {
    var buf: [2048]u8 = undefined;
    @memcpy(buf[0..tag.len], tag);
    var n: usize = tag.len;
    if (std.mem.print(buf[n..], fmt, args)) |body| {
        n += body.len;
    } else |_| {
        const trunc = "<message truncated>";
        const room = @min(trunc.len, buf.len - n);
        @memcpy(buf[n..][0..room], trunc[0..room]);
        n += room;
    }
    if (n < buf.len) {
        buf[n] = '\n';
        n += 1;
    }
    if (fd == 2 and Stderr.active()) return Stderr.put(buf[0..n]);
    _ = linux.write(fd, &buf, n);
}

pub fn err(comptime fmt: []const u8, args: anytype) void {
    emitTo(2, "[error] ", fmt, args);
}
/// A lifecycle receipt the contract promises (#178): the serving receipt,
/// a refusal or stop before serving, the stop and a listener withdrawal.
/// Written at every `log` level, `log err` included; tagged as info.
pub fn receipt(comptime fmt: []const u8, args: anytype) void {
    emitTo(2, "[info ] ", fmt, args);
}
/// A permitted deviation the contract requires to be named: a partial
/// start, best-effort tuning refused or adjusted. Written at every `log`
/// level; tagged as a warning.
pub fn deviation(comptime fmt: []const u8, args: anytype) void {
    emitTo(2, "[warn ] ", fmt, args);
}
pub fn warn(comptime fmt: []const u8, args: anytype) void {
    if (@backingInt(level) >= @backingInt(Level.warn)) emitTo(2, "[warn ] ", fmt, args);
}
pub fn infoTo(fd: fd_t, comptime fmt: []const u8, args: anytype) void {
    if (@backingInt(level) >= @backingInt(Level.info)) emitTo(fd, "[info ] ", fmt, args);
}
pub fn info(comptime fmt: []const u8, args: anytype) void {
    infoTo(2, fmt, args);
}
pub fn debug(comptime fmt: []const u8, args: anytype) void {
    if (@backingInt(level) >= @backingInt(Level.debug)) emitTo(2, "[debug] ", fmt, args);
}

pub fn writeAll(fd: fd_t, bytes: []const u8) void {
    var off: usize = 0;
    while (off < bytes.len) {
        const rc = linux.write(fd, bytes.ptr + off, bytes.len - off);
        switch (linux.errno(rc)) {
            .SUCCESS => {
                if (rc == 0) return;
                off += rc;
            },
            .INTR => continue,
            else => return,
        }
    }
}

// ---------------------------------------------------------------------------
// syscall result helpers
// ---------------------------------------------------------------------------

pub const Error = error{Sys};

pub inline fn errnoOf(rc: usize) E {
    return linux.errno(rc);
}

pub fn fail(comptime what: []const u8, rc: usize) Error {
    err("{s}: {s}", .{ what, @tagName(linux.errno(rc)) });
    return error.Sys;
}

inline fn check(comptime what: []const u8, rc: usize) Error!void {
    if (linux.errno(rc) != .SUCCESS) return fail(what, rc);
}

inline fn checkFd(comptime what: []const u8, rc: usize) Error!fd_t {
    if (linux.errno(rc) != .SUCCESS) return fail(what, rc);
    return @intCast(rc);
}

// ---------------------------------------------------------------------------
// time
// ---------------------------------------------------------------------------

/// Monotonic milliseconds. Uses the coarse clock: a pure vDSO read, ~2ns, and
/// millisecond granularity is all the timeout machinery needs.
pub fn nowMs() u64 {
    var ts: linux.timespec = undefined;
    _ = linux.clock_gettime(.MONOTONIC_COARSE, &ts);
    return @as(u64, @intCast(ts.sec)) * 1000 + @as(u64, @intCast(ts.nsec)) / 1_000_000;
}

/// Monotonic nanoseconds, the precise clock: a vDSO read too, but one that
/// reads the counter. For timing one call, not for deadlines.
pub fn nowNs() u64 {
    var ts: linux.timespec = undefined;
    _ = linux.clock_gettime(.MONOTONIC, &ts);
    return @as(u64, @intCast(ts.sec)) * std.time.ns_per_s + @as(u64, @intCast(ts.nsec));
}

pub fn sleepMs(ms: u64) void {
    var req: linux.timespec = .{
        .sec = @intCast(ms / 1000),
        .nsec = @intCast((ms % 1000) * 1_000_000),
    };
    var rem: linux.timespec = undefined;
    while (linux.errno(linux.nanosleep(&req, &rem)) == .INTR) req = rem;
}

// ---------------------------------------------------------------------------
// memory
// ---------------------------------------------------------------------------

/// Anonymous mapping, transparent-hugepage hinted and pre-faulted. Called from
/// the worker thread that owns the memory so first-touch puts the pages on the
/// right NUMA node.
pub fn mapAnon(bytes: usize) Error![]align(page_size) u8 {
    const len = std.mem.alignForward(usize, bytes, 2 << 20);
    const mem = posix.mmap(
        null,
        len,
        .{ .READ = true, .WRITE = true },
        .{ .TYPE = .PRIVATE, .ANONYMOUS = true },
        -1,
        0,
    ) catch |e| {
        err("mmap({d}) failed: {s}", .{ len, @errorName(e) });
        return error.Sys;
    };
    posix.madvise(mem.ptr, mem.len, MADV_HUGEPAGE) catch {};
    // Touch every page now. Faulting lazily means the first pass through the
    // buffer ring pays a page fault per buffer on live traffic, and with
    // transparent huge pages a single fault can cost tens of milliseconds if
    // the allocator has to compact. That showed up as a p99.9 an order of
    // magnitude worse than the median until this memset was added.
    @memset(mem, 0);
    return mem;
}

pub fn unmap(mem: []align(page_size) u8) void {
    posix.munmap(mem);
}

const MADV_HUGEPAGE: u32 = linux.MADV.HUGEPAGE;

// ---------------------------------------------------------------------------
// process / scheduling
// ---------------------------------------------------------------------------

pub fn cpuCount() u32 {
    return @intCast(std.Thread.getCpuCount() catch 1);
}

/// Pin the calling thread to one CPU. Returns whether it actually happened:
/// a failed pin is a warning for an ordinary run, but `reuseport_steer` is only
/// correct when worker *i* really is on CPU *i*, and it has no other way to find
/// out. `cpu` here is an id, and a process confined to a cpuset that does not
/// start at 0 will fail every one of these while `cpuCount` still reports a
/// plausible number.
pub fn pinToCpu(cpu: u32) bool {
    var set: linux.cpu_set_t = std.mem.zeroes(linux.cpu_set_t);
    const Elem = @typeInfo(linux.cpu_set_t).array.child;
    const bits = @bitSizeOf(Elem);
    const idx = cpu / bits;
    if (idx >= set.len) {
        warn("cpu {d} is outside the affinity mask this kernel accepts", .{cpu});
        return false;
    }
    set[idx] |= @as(Elem, 1) << @intCast(cpu % bits);
    linux.sched_setaffinity(0, &set) catch {
        warn("could not pin thread to cpu {d}", .{cpu});
        return false;
    };
    return true;
}

/// Raise RLIMIT_NOFILE to the hard limit. A million-connection proxy is
/// pointless if the fd table caps out at 1024.
pub fn raiseFileLimit() u64 {
    var rl = posix.getrlimit(.NOFILE) catch return 0;
    if (rl.cur < rl.max) {
        rl.cur = rl.max;
        posix.setrlimit(.NOFILE, rl) catch {};
        rl = posix.getrlimit(.NOFILE) catch return 0;
    }
    return rl.cur;
}

/// Grow the process's fd table to hold `want` descriptors now, while the
/// process is still single-threaded. The kernel grows the table by doubling
/// on demand and, once the process has more than one thread, every doubling
/// waits out an RCU grace period (`expand_fdtable` in fs/file.c calls
/// `synchronize_rcu()` when `files->count > 1`): 12-17 ms per doubling on
/// the CI runners, six doublings in a fresh proxy's first 1024 connections,
/// each stalling whichever connections arrive during it (issue #52,
/// ADR-0022). A dup2 onto the highest fd wanted sizes the table in one step,
/// and with no other thread yet there is no grace period to wait for.
/// Returns the descriptor count asked for (the kernel rounds the table up
/// to a power of two beyond it), or 0 when the
/// limit is too small to matter or the socket/dup2 failed (logged by the
/// caller's silence: no "presized" line at startup).
pub fn presizeFdTable(want: u64) u64 {
    const rl = posix.getrlimit(.NOFILE) catch return 0;
    if (rl.cur < 8) return 0;
    const hi: u64 = @min(want, rl.cur, @as(u64, std.math.maxInt(i32))) - 1;
    if (hi < 8) return 0;
    const target: i32 = @intCast(hi);
    const tmp_rc = linux.socket(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0);
    if (linux.errno(tmp_rc) != .SUCCESS) return 0;
    const tmp: i32 = @intCast(tmp_rc);
    defer _ = linux.close(tmp);
    if (linux.errno(linux.dup2(tmp, target)) != .SUCCESS) return 0;
    _ = linux.close(target);
    return hi + 1;
}

/// How many descriptors this process has open, from /proc/self/fd, not
/// counting the one used to list them; null when /proc cannot say.
pub fn openDescriptorCount() ?u64 {
    const rc = linux.openat(linux.AT.FDCWD, "/proc/self/fd", .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .CLOEXEC = true }, 0);
    if (linux.errno(rc) != .SUCCESS) return null;
    const dir: fd_t = @intCast(rc);
    defer closeFd(dir);
    var total: u64 = 0;
    var buffer: [4096]u8 align(8) = undefined;
    while (true) {
        const n = linux.getdents64(dir, &buffer, buffer.len);
        if (linux.errno(n) == .INTR) continue;
        if (linux.errno(n) != .SUCCESS) return null;
        if (n == 0) return total;
        var offset: usize = 0;
        while (offset < n) {
            const entry: *align(1) const linux.dirent64 = @ptrCast(&buffer[offset]);
            const name: [*:0]const u8 = @ptrCast(&buffer[offset + @offsetOf(linux.dirent64, "name")]);
            offset += entry.reclen;
            // "." and ".." are not descriptors.
            const fd = std.fmt.parseInt(u64, std.mem.span(name), 10) catch continue;
            if (fd == @as(u64, @intCast(dir))) continue;
            total += 1;
        }
    }
}

/// An inclusive range of ports.
pub const PortRange = struct {
    lo: u32,
    hi: u32,

    pub fn count(r: PortRange) u64 {
        return if (r.hi < r.lo) 0 else @as(u64, r.hi - r.lo) + 1;
    }
};

/// `net.ipv4.ip_local_port_range` in this network namespace: the ports the
/// kernel picks a source port from for an unbound socket. Null when it
/// cannot be read. IPv6 sockets draw from the same range.
pub fn localPortRange() ?PortRange {
    const rc = linux.openat(linux.AT.FDCWD, "/proc/sys/net/ipv4/ip_local_port_range", .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
    if (linux.errno(rc) != .SUCCESS) return null;
    const fd: fd_t = @intCast(rc);
    defer closeFd(fd);
    var buf: [64]u8 = undefined;
    const got = linux.read(fd, &buf, buf.len);
    if (linux.errno(got) != .SUCCESS) return null;
    return parsePortRange(buf[0..got]);
}

/// The ports the kernel gives a socket that asks for none, in this network
/// namespace: its automatic range less the reserved ones. A bind that names a
/// port heeds neither. Empty unless both were read.
pub const AutomaticPorts = struct {
    range: PortRange = .{ .lo = 1, .hi = 0 },
    /// `net.ipv4.ip_local_reserved_ports`, IPv6's too: a bit for each port.
    reserved: [1024]u64 = @splat(0),

    pub fn has(self: *const AutomaticPorts, port: u16) bool {
        return port >= self.range.lo and port <= self.range.hi and
            self.reserved[port >> 6] >> @truncate(port) & 1 == 0;
    }

    /// Null when one of the two cannot be read or understood.
    pub fn read() ?AutomaticPorts {
        const range = localPortRange() orelse return null;
        // Read in one go: the kernel gives the list to the first read alone,
        // cut to what the buffer takes.
        var buf: [32 * 1024]u8 = undefined;
        const rc = linux.openat(linux.AT.FDCWD, "/proc/sys/net/ipv4/ip_local_reserved_ports", .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
        if (linux.errno(rc) != .SUCCESS) return null;
        const fd: fd_t = @intCast(rc);
        defer closeFd(fd);
        const got = linux.read(fd, &buf, buf.len);
        if (linux.errno(got) != .SUCCESS) return null;
        return parse(range, buf[0..got]);
    }

    /// `reserved` as the kernel writes it: `8080,9148-9150` and a newline,
    /// without which it is cut short.
    fn parse(range: PortRange, reserved: []const u8) ?AutomaticPorts {
        var self = AutomaticPorts{ .range = range };
        if (!std.mem.endsWith(u8, reserved, "\n")) return null;
        var it = std.mem.tokenizeAny(u8, reserved, ",\n");
        while (it.next()) |part| {
            const dash = std.mem.indexOfScalar(u8, part, '-') orelse part.len;
            const first = std.fmt.parseInt(u16, part[0..dash], 10) catch return null;
            const last = if (dash == part.len) first else std.fmt.parseInt(u16, part[dash + 1 ..], 10) catch return null;
            if (last < first) return null;
            for (first..@as(usize, last) + 1) |p| self.reserved[p >> 6] |= @as(u64, 1) << @truncate(p);
        }
        return self;
    }
};

fn parsePortRange(text: []const u8) ?PortRange {
    var it = std.mem.tokenizeAny(u8, text, " \t\n");
    const lo = std.fmt.parseInt(u32, it.next() orelse return null, 10) catch return null;
    const hi = std.fmt.parseInt(u32, it.next() orelse return null, 10) catch return null;
    return .{ .lo = lo, .hi = hi };
}

pub fn raiseMemlockLimit() void {
    var rl = posix.getrlimit(.MEMLOCK) catch return;
    if (rl.cur < rl.max) {
        rl.cur = rl.max;
        posix.setrlimit(.MEMLOCK, rl) catch {};
    }
}

pub fn ignoreSigpipe() void {
    var act: linux.Sigaction = .{
        .handler = .{ .handler = linux.SIG.IGN },
        .mask = linux.sigemptyset(),
        .flags = 0,
    };
    _ = linux.sigaction(linux.SIG.PIPE, &act, null);
}

// ---------------------------------------------------------------------------
// addresses
// ---------------------------------------------------------------------------

/// Compact, copyable socket address: 24 bytes instead of the 128-byte
/// `sockaddr_storage`. At a million UDP sessions that difference is 100 MiB.
pub const Addr = extern struct {
    ip: [16]u8 align(8) = @splat(0),
    port: u16 = 0,
    family: u16 = 0,
    scope: u32 = 0,

    pub const AF_INET: u16 = linux.AF.INET;
    pub const AF_INET6: u16 = linux.AF.INET6;

    pub fn isV4(self: Addr) bool {
        return self.family == AF_INET;
    }

    pub fn eql(a: Addr, b: Addr) bool {
        if (a.family != b.family or a.port != b.port) return false;
        if (a.family == AF_INET) return std.mem.eql(u8, a.ip[0..4], b.ip[0..4]);
        return std.mem.eql(u8, &a.ip, &b.ip) and a.scope == b.scope;
    }

    pub fn hash(self: Addr) u64 {
        var h: u64 = 0xcbf29ce484222325;
        const n: usize = if (self.family == AF_INET) 4 else 16;
        for (self.ip[0..n]) |b| {
            h = (h ^ b) *% 0x100000001b3;
        }
        h = (h ^ self.port) *% 0x100000001b3;
        // final avalanche (splitmix64 finaliser)
        h ^= h >> 30;
        h *%= 0xbf58476d1ce4e5b9;
        h ^= h >> 27;
        h *%= 0x94d049bb133111eb;
        return h ^ (h >> 31);
    }

    /// Hash of the address only (no port) — used for source-IP affinity so
    /// that a client's connections all land on the same backend.
    pub fn hashIp(self: Addr) u64 {
        var h: u64 = 0xcbf29ce484222325;
        const n: usize = if (self.family == AF_INET) 4 else 16;
        for (self.ip[0..n]) |b| {
            h = (h ^ b) *% 0x100000001b3;
        }
        h ^= h >> 33;
        h *%= 0xff51afd7ed558ccd;
        return h ^ (h >> 29);
    }

    /// The wildcard, 0.0.0.0 or ::, which a listener binds to take datagrams
    /// and connections for every address the host has.
    pub fn isUnspecified(self: Addr) bool {
        const n: usize = if (self.family == AF_INET) 4 else 16;
        return std.mem.allEqual(u8, self.ip[0..n], 0);
    }

    /// Mapped addresses cover only IPv4, even when the IPv4 part is zero.
    pub fn mappedV4(self: Addr) ?[4]u8 {
        const prefix = [12]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff };
        if (self.family != AF_INET6 or !std.mem.eql(u8, self.ip[0..12], &prefix)) return null;
        return self.ip[12..16].*;
    }

    pub fn sockLen(self: Addr) linux.socklen_t {
        return if (self.family == AF_INET)
            @sizeOf(posix.sockaddr.in)
        else
            @sizeOf(posix.sockaddr.in6);
    }

    pub fn toSockaddr(self: Addr, out: *posix.sockaddr.storage) linux.socklen_t {
        if (self.family == AF_INET) {
            const sa: *posix.sockaddr.in = @ptrCast(@alignCast(out));
            sa.* = .{
                .family = AF_INET,
                .port = std.mem.nativeToBig(u16, self.port),
                .addr = std.mem.bytesToValue(u32, self.ip[0..4]), // sin_addr is network order: the bytes, not a number
                .zero = @splat(0),
            };
            return @sizeOf(posix.sockaddr.in);
        }
        const sa: *posix.sockaddr.in6 = @ptrCast(@alignCast(out));
        sa.* = .{
            .family = AF_INET6,
            .port = std.mem.nativeToBig(u16, self.port),
            .flowinfo = 0,
            .addr = self.ip,
            .scope_id = self.scope,
        };
        return @sizeOf(posix.sockaddr.in6);
    }

    /// Render into the smallest kernel representation (16 or 28 bytes). Used
    /// where a `sockaddr` must persist for the lifetime of an async request
    /// without paying for a 128-byte `sockaddr_storage`.
    pub fn toRaw(self: Addr, buf: *align(8) [28]u8) linux.socklen_t {
        if (self.family == AF_INET) {
            const sa: *posix.sockaddr.in = @ptrCast(buf);
            sa.* = .{
                .family = AF_INET,
                .port = std.mem.nativeToBig(u16, self.port),
                .addr = std.mem.bytesToValue(u32, self.ip[0..4]),
                .zero = @splat(0),
            };
            return @sizeOf(posix.sockaddr.in);
        }
        const sa: *posix.sockaddr.in6 = @ptrCast(buf);
        sa.* = .{
            .family = AF_INET6,
            .port = std.mem.nativeToBig(u16, self.port),
            .flowinfo = 0,
            .addr = self.ip,
            .scope_id = self.scope,
        };
        return @sizeOf(posix.sockaddr.in6);
    }

    pub fn fromRaw(ptr: [*]const u8, len: usize) Addr {
        var out: Addr = .{};
        if (len < 8) return out;
        // `ptr` is wherever the kernel wrote the address, inside a relay
        // buffer at any offset: nothing here may assume it is aligned.
        const generic: *align(1) const posix.sockaddr = @ptrCast(ptr);
        if (generic.family == AF_INET) {
            const in: *align(1) const posix.sockaddr.in = @ptrCast(ptr);
            out.family = AF_INET;
            out.port = std.mem.bigToNative(u16, in.port);
            const raw = std.mem.toBytes(in.addr); // sin_addr is network order: the bytes, not a number
            @memcpy(out.ip[0..4], &raw);
        } else if (generic.family == AF_INET6 and len >= @sizeOf(posix.sockaddr.in6)) {
            const in6: *align(1) const posix.sockaddr.in6 = @ptrCast(ptr);
            out.family = AF_INET6;
            out.port = std.mem.bigToNative(u16, in6.port);
            out.ip = in6.addr;
            out.scope = in6.scope_id;
        }
        return out;
    }

    pub fn fromSockaddr(sa: *const posix.sockaddr.storage) Addr {
        var out: Addr = .{};
        const generic: *const posix.sockaddr = @ptrCast(sa);
        if (generic.family == AF_INET) {
            const in: *const posix.sockaddr.in = @ptrCast(@alignCast(sa));
            out.family = AF_INET;
            out.port = std.mem.bigToNative(u16, in.port);
            const raw = std.mem.toBytes(in.addr);
            @memcpy(out.ip[0..4], &raw);
        } else if (generic.family == AF_INET6) {
            const in6: *const posix.sockaddr.in6 = @ptrCast(@alignCast(sa));
            out.family = AF_INET6;
            out.port = std.mem.bigToNative(u16, in6.port);
            out.ip = in6.addr;
            out.scope = in6.scope_id;
        }
        return out;
    }

    /// Render as `1.2.3.4:80` / `[::1]:80` into caller storage.
    /// Linux binds a scope only for link-local unicast (fe80::/10) and
    /// interface- or link-local multicast. Use the same identity for
    /// collision checks, listener logs and metrics.
    pub fn scoped(self: Addr) bool {
        if (self.family != AF_INET6) return false;
        if (self.ip[0] == 0xfe and self.ip[1] & 0xc0 == 0x80) return true;
        return self.ip[0] == 0xff and (self.ip[1] & 0x0f == 1 or self.ip[1] & 0x0f == 2);
    }

    pub fn str(self: Addr, buf: *[64]u8) []const u8 {
        var n: usize = 0;
        if (self.family == AF_INET) {
            for (self.ip[0..4], 0..) |b, i| {
                if (i != 0) {
                    buf[n] = '.';
                    n += 1;
                }
                n += (std.mem.print(buf[n..], "{d}", .{b}) catch return buf[0..n]).len;
            }
        } else if (self.family == AF_INET6) {
            buf[n] = '[';
            n += 1;
            var i: usize = 0;
            while (i < 8) : (i += 1) {
                if (i != 0) {
                    buf[n] = ':';
                    n += 1;
                }
                const grp = (@as(u16, self.ip[i * 2]) << 8) | self.ip[i * 2 + 1];
                n += (std.mem.print(buf[n..], "{x}", .{grp}) catch return buf[0..n]).len;
            }
            if (self.scope != 0 and self.scoped())
                n += (std.mem.print(buf[n..], "%{d}", .{self.scope}) catch unreachable).len;
            buf[n] = ']';
            n += 1;
        } else {
            return "<none>";
        }
        n += (std.mem.print(buf[n..], ":{d}", .{self.port}) catch return buf[0..n]).len;
        return buf[0..n];
    }

    pub const ParseError = error{BadAddress};

    /// Accepts `host:port`, `[v6]:port`, `*:port` and bare `:port`.
    pub fn parse(text: []const u8) ParseError!Addr {
        var host: []const u8 = undefined;
        var port_txt: []const u8 = undefined;

        if (text.len > 0 and text[0] == '[') {
            const close = std.mem.findScalar(u8, text, ']') orelse return error.BadAddress;
            host = text[1..close];
            if (close + 1 >= text.len or text[close + 1] != ':') return error.BadAddress;
            port_txt = text[close + 2 ..];
        } else {
            const colon = std.mem.findScalarLast(u8, text, ':') orelse return error.BadAddress;
            host = text[0..colon];
            port_txt = text[colon + 1 ..];
        }

        const port = std.fmt.parseInt(u16, port_txt, 10) catch return error.BadAddress;

        if (host.len == 0 or std.mem.eql(u8, host, "*")) {
            return .{ .family = AF_INET, .port = port };
        }
        if (std.mem.eql(u8, host, "::")) {
            return .{ .family = AF_INET6, .port = port };
        }
        var a = try parseIp(host);
        a.port = port;
        return a;
    }

    pub fn parseIp(text: []const u8) ParseError!Addr {
        if (std.mem.findScalar(u8, text, ':') != null) return parseIp6(text);
        return parseIp4(text);
    }

    fn parseIp4(text: []const u8) ParseError!Addr {
        var out: Addr = .{ .family = AF_INET };
        var it = std.mem.splitScalar(u8, text, '.');
        var i: usize = 0;
        while (it.next()) |part| : (i += 1) {
            if (i >= 4 or part.len == 0) return error.BadAddress;
            out.ip[i] = std.fmt.parseInt(u8, part, 10) catch return error.BadAddress;
        }
        if (i != 4) return error.BadAddress;
        return out;
    }

    fn parseIp6(text_in: []const u8) ParseError!Addr {
        var out: Addr = .{ .family = AF_INET6 };
        var text = text_in;

        // optional %scope suffix
        if (std.mem.findScalar(u8, text, '%')) |pct| {
            out.scope = std.fmt.parseInt(u32, text[pct + 1 ..], 10) catch 0;
            text = text[0..pct];
        }

        // trailing embedded IPv4 (::ffff:1.2.3.4)
        var tail4: ?[4]u8 = null;
        if (std.mem.findScalarLast(u8, text, ':')) |last_colon| {
            const tail = text[last_colon + 1 ..];
            if (std.mem.findScalar(u8, tail, '.') != null) {
                const v4 = try parseIp4(tail);
                tail4 = v4.ip[0..4].*;
                text = text[0 .. last_colon + 1];
                if (text.len >= 2 and text[text.len - 1] == ':' and text[text.len - 2] != ':') {
                    text = text[0 .. text.len - 1];
                }
            }
        }

        var head: [16]u8 = @splat(0);
        var head_len: usize = 0;
        var tail_buf: [16]u8 = @splat(0);
        var tail_len: usize = 0;
        var after_gap = false;

        var i: usize = 0;
        while (i < text.len) {
            if (text[i] == ':') {
                if (i + 1 < text.len and text[i + 1] == ':') {
                    if (after_gap) return error.BadAddress;
                    after_gap = true;
                    i += 2;
                    continue;
                }
                i += 1;
                continue;
            }
            var j = i;
            while (j < text.len and text[j] != ':') : (j += 1) {}
            const grp = std.fmt.parseInt(u16, text[i..j], 16) catch return error.BadAddress;
            const dst = if (after_gap) &tail_buf else &head;
            const dlen = if (after_gap) &tail_len else &head_len;
            if (dlen.* + 2 > 16) return error.BadAddress;
            dst[dlen.*] = @intCast(grp >> 8);
            dst[dlen.* + 1] = @truncate(grp);
            dlen.* += 2;
            i = j;
        }

        if (tail4) |v4| {
            const dst = if (after_gap) &tail_buf else &head;
            const dlen = if (after_gap) &tail_len else &head_len;
            if (dlen.* + 4 > 16) return error.BadAddress;
            @memcpy(dst[dlen.*..][0..4], &v4);
            dlen.* += 4;
        }

        if (head_len + tail_len > 16) return error.BadAddress;
        if (!after_gap and head_len != 16) return error.BadAddress;

        @memcpy(out.ip[0..head_len], head[0..head_len]);
        @memcpy(out.ip[16 - tail_len ..], tail_buf[0..tail_len]);
        return out;
    }
};

// ---------------------------------------------------------------------------
// sockets
// ---------------------------------------------------------------------------

pub const SOL_SOCKET: i32 = linux.SOL.SOCKET;
pub const IPPROTO_TCP: i32 = linux.IPPROTO.TCP;
pub const IPPROTO_IP: i32 = linux.IPPROTO.IP;
pub const IPPROTO_IPV6: i32 = linux.IPPROTO.IPV6;

pub const TCP_DEFER_ACCEPT: u32 = linux.TCP.DEFER_ACCEPT;
pub const TCP_FASTOPEN: u32 = linux.TCP.FASTOPEN;
pub const TCP_KEEPIDLE: u32 = linux.TCP.KEEPIDLE;
pub const TCP_KEEPINTVL: u32 = linux.TCP.KEEPINTVL;
pub const TCP_KEEPCNT: u32 = linux.TCP.KEEPCNT;
pub const TCP_NOTSENT_LOWAT: u32 = linux.TCP.NOTSENT_LOWAT;
pub const IPV6_V6ONLY: u32 = linux.IPV6.V6ONLY;
pub const IP_TRANSPARENT: u32 = linux.IP.TRANSPARENT;
pub const IPV6_TRANSPARENT: u32 = linux.IPV6.TRANSPARENT;
pub const IP_FREEBIND: u32 = linux.IP.FREEBIND;
pub const SO_REUSEPORT: u32 = linux.SO.REUSEPORT;
pub const SO_REUSEADDR: u32 = linux.SO.REUSEADDR;
pub const SO_ATTACH_REUSEPORT_CBPF: u32 = linux.SO.ATTACH_REUSEPORT_CBPF;

// Classic BPF, as `SO_ATTACH_REUSEPORT_CBPF` and seccomp take. Only the few
// opcodes the steering program needs are named here; the full instruction set
// is in the kernel's linux/filter.h and linux/bpf_common.h.
const BPF_LD_W_ABS: u16 = 0x20; // A = *(u32 *)(pkt + k)
const BPF_ALU_MOD_K: u16 = 0x94; // A %= k
const BPF_RET_A: u16 = 0x16; // return A
// Negative offsets index the "ancillary data" pseudo-packet rather than the
// packet, which is how a classic program reads things the wire never carried.
const SKF_AD_OFF: u32 = 0xffff_f000; // -4096
const SKF_AD_CPU: u32 = 36;

pub const SockFilter = extern struct { code: u16, jt: u8, jf: u8, k: u32 };
pub const SockFprog = extern struct { len: u16, filter: [*]const SockFilter };

comptime {
    // setsockopt hands these straight to the kernel, so the layout has to match
    // `struct sock_filter` and `struct sock_fprog` exactly. The one that is easy
    // to get wrong is `sock_fprog`: a 2-byte length followed by six bytes of
    // padding before the pointer, on any 64-bit target. Getting it wrong would
    // not fail loudly — the kernel would read a garbage length.
    std.debug.assert(@sizeOf(SockFilter) == 8);
    std.debug.assert(@sizeOf(SockFprog) == 16);
    std.debug.assert(@offsetOf(SockFprog, "filter") == 8);
}

/// Attach the ADR-0016 steering program to a `SO_REUSEPORT` group: the kernel
/// indexes the group with the value the program returns, so returning the CPU
/// that took the interrupt hands each connection to the listener belonging to
/// the worker already running there.
///
/// `slots` is the number of sockets actually in the group, and the program takes
/// the CPU id modulo it. The modulo is not a formality, and the alternative is
/// worse in a specific way: the kernel treats an out-of-range index as "no
/// opinion" and falls back to the 4-tuple hash. So a program returning a bare
/// CPU id on a box whose receive interrupts land above `slots` would steer
/// nothing, distribute perfectly evenly, and look exactly like a correctly
/// attached program that simply did not help — a wrong configuration reading as
/// a result, which is the failure this repo keeps meeting. With the modulo the
/// same misconfiguration piles connections onto the wrong workers instead, and
/// the per-worker spread the benchmarks already check goes visibly bad.
///
/// Attach once per group, after every member has been bound. The prog lives on
/// the group rather than the socket, and the kernel carries it across as the
/// group grows, so attaching to any one member covers all of them.
pub fn attachReuseportCbpf(fd: fd_t, slots: u32) Error!void {
    // BPF_MOD by a literal zero is rejected by the kernel's filter checker, and
    // a group with no members is meaningless anyway.
    if (slots == 0) {
        err("attachReuseportCbpf: empty group", .{});
        return error.Sys;
    }
    const prog = [_]SockFilter{
        .{ .code = BPF_LD_W_ABS, .jt = 0, .jf = 0, .k = SKF_AD_OFF +% SKF_AD_CPU },
        .{ .code = BPF_ALU_MOD_K, .jt = 0, .jf = 0, .k = slots },
        .{ .code = BPF_RET_A, .jt = 0, .jf = 0, .k = 0 },
    };
    const fprog = SockFprog{ .len = prog.len, .filter = &prog };
    const bytes: [*]const u8 = @ptrCast(&fprog);
    return check("setsockopt(SO_ATTACH_REUSEPORT_CBPF)", linux.setsockopt(fd, SOL_SOCKET, SO_ATTACH_REUSEPORT_CBPF, bytes, @sizeOf(SockFprog)));
}

pub fn socket(family: u16, stype: u32, proto: u32) Error!fd_t {
    return checkFd("socket", linux.socket(family, stype, proto));
}

pub fn closeFd(fd: fd_t) void {
    _ = linux.close(fd);
}

pub fn setOpt(fd: fd_t, levelv: i32, opt: u32, value: i32) Error!void {
    var v = value;
    const bytes: [*]const u8 = @ptrCast(&v);
    return check("setsockopt", linux.setsockopt(fd, levelv, opt, bytes, @sizeOf(i32)));
}

pub fn setOptSoft(fd: fd_t, levelv: i32, opt: u32, value: i32) void {
    setOpt(fd, levelv, opt, value) catch {};
}

/// `struct linger` (include/linux/socket.h).
pub const Linger = extern struct { onoff: i32 = 0, seconds: i32 = 0 };

/// Closed from now on, TCP socket `fd` is reset: its peer reads an error
/// after what it already has, not an end of stream.
pub fn resetOnClose(fd: fd_t) void {
    const now = Linger{ .onoff = 1, .seconds = 0 };
    check("setsockopt SO_LINGER", linux.setsockopt(fd, SOL_SOCKET, linux.SO.LINGER, @ptrCast(&now), @sizeOf(Linger))) catch {};
}

pub fn bind(fd: fd_t, addr: Addr) Error!void {
    var ss: posix.sockaddr.storage = undefined;
    const len = addr.toSockaddr(&ss);
    return check("bind", linux.bind(fd, @ptrCast(&ss), len));
}

/// Bind `fd` to `port` on every address of its family, as the kernel does
/// when it chooses the port itself (ADDR_ANY). False when it may not: the port
/// is taken, mostly. The socket is then as it was, and nothing is logged.
pub fn bindPort(fd: fd_t, family: u16, port: u16) bool {
    var ss: posix.sockaddr.storage = undefined;
    const len = (Addr{ .family = family, .port = port }).toSockaddr(&ss);
    return linux.errno(linux.bind(fd, @ptrCast(&ss), len)) == .SUCCESS;
}

pub fn listenFd(fd: fd_t, backlog: u32) Error!void {
    return check("listen", linux.listen(fd, backlog));
}

/// Non-blocking connect of a stream socket; `false` means the connect is
/// still in flight, and its outcome comes later (POLLOUT, SO_ERROR).
/// Datagram sockets use `connectDatagram`: they have no connect in flight.
pub fn connectStream(fd: fd_t, addr: Addr) Error!bool {
    var ss: posix.sockaddr.storage = undefined;
    const len = addr.toSockaddr(&ss);
    const rc = linux.connect(fd, @ptrCast(&ss), len);
    return switch (linux.errno(rc)) {
        .SUCCESS => true,
        .INPROGRESS, .AGAIN => false,
        else => fail("connect", rc),
    };
}

pub const DatagramConnectError = error{
    /// The kernel had no local source for the socket. A local shortage, not
    /// the peer's failure. No free port in the automatic range: EAGAIN from
    /// the implicit bind, which looks at no address, so it holds for every
    /// destination and only after a search of the whole range (port_search.zig).
    PortsUnavailable,
    /// No usable source address for this destination (EADDRNOTAVAIL).
    SourceUnavailable,
    MemoryUnavailable,
    DescriptorsUnavailable,
} || Error;

/// Connect a datagram socket. It completes in the call or not at all: a
/// datagram socket has no connect in flight, so the EAGAIN that a stream
/// connect could read as pending is a refusal here. The socket is usable for
/// `send` and filters its receives to `addr` only when this returns.
/// Local resource failures are counted by the caller, not logged once per
/// datagram while the shortage lasts.
pub fn connectDatagram(fd: fd_t, addr: Addr) DatagramConnectError!void {
    var ss: posix.sockaddr.storage = undefined;
    const len = addr.toSockaddr(&ss);
    const rc = linux.connect(fd, @ptrCast(&ss), len);
    return switch (linux.errno(rc)) {
        .SUCCESS => {},
        .AGAIN => error.PortsUnavailable,
        .ADDRNOTAVAIL, .ADDRINUSE => error.SourceUnavailable,
        .NOMEM, .NOBUFS => error.MemoryUnavailable,
        .MFILE, .NFILE => error.DescriptorsUnavailable,
        else => fail("connect", rc),
    };
}

pub fn peerAddr(fd: fd_t) Error!Addr {
    var ss: posix.sockaddr.storage = undefined;
    var len: linux.socklen_t = @sizeOf(posix.sockaddr.storage);
    try check("getpeername", linux.getpeername(fd, @ptrCast(&ss), &len));
    return Addr.fromSockaddr(&ss);
}

pub fn localAddr(fd: fd_t) Error!Addr {
    var ss: posix.sockaddr.storage = undefined;
    var len: linux.socklen_t = @sizeOf(posix.sockaddr.storage);
    try check("getsockname", linux.getsockname(fd, @ptrCast(&ss), &len));
    return Addr.fromSockaddr(&ss);
}

/// The socket's pending error (SO_ERROR), 0 for none; null if it could not
/// be read, which says nothing about the peer.
pub fn sockError(fd: fd_t) ?i32 {
    var v: i32 = 0;
    var len: linux.socklen_t = @sizeOf(i32);
    const bytes: [*]u8 = @ptrCast(&v);
    if (linux.errno(linux.getsockopt(fd, SOL_SOCKET, linux.SO.ERROR, bytes, &len)) != .SUCCESS) return null;
    if (len != @sizeOf(i32)) return null;
    return v;
}

/// What a receive on TCP socket `fd` would find now. It takes nothing and does
/// not wait. SO_ERROR would not do: a stream that ended and was then reset is
/// whole, and a receive says so, while SO_ERROR says EPIPE.
pub fn peek(fd: fd_t) union(enum) { nothing, bytes, end, failed: linux.E } {
    var one: [1]u8 = undefined;
    while (true) {
        const rc = linux.recvfrom(fd, &one, one.len, linux.MSG.PEEK | linux.MSG.DONTWAIT, null, null);
        switch (linux.errno(rc)) {
            .SUCCESS => return if (rc == 0) .end else .bytes,
            .INTR => {}, // a worker takes stop signals (stop_deadline.zig)
            .AGAIN => return .nothing,
            else => |e| return .{ .failed = e },
        }
    }
}

pub const ListenOpts = struct {
    /// What the socket is for, as the log names it ("listen tcp", "stats
    /// endpoint"); every refusal and deviation below starts with it and the
    /// address.
    name: []const u8 = "listener",
    stream: bool = true,
    backlog: u32 = 4096,
    reuseport: bool = true,
    nodelay: bool = true,
    defer_accept: u32 = 0,
    fastopen: u32 = 0,
    rcvbuf: u32 = 0,
    sndbuf: u32 = 0,
    transparent: bool = false,
    freebind: bool = false,
    notsent_lowat: u32 = 0,
};

/// One listening socket per worker, all in the same SO_REUSEPORT group: the
/// kernel hashes incoming connections (and UDP 4-tuples) across the group, so
/// there is no shared accept queue, no thundering herd, and UDP flows keep
/// worker affinity for free.
///
/// Two kinds of option (#177; ADR-0027 §5, #166). A required one decides
/// which traffic the socket takes or whether it can share its port: the reuse
/// options (SO_REUSEADDR on TCP only), dual-stack on IPv6 (the run plan's
/// endpoint checks rely on it), `freebind`, `transparent` and wildcard UDP's
/// packet info (#186). The
/// kernel refusing one refuses the socket, with a line naming the socket, the
/// option and the errno. The rest are named best-effort tuning: buffer sizes,
/// `nodelay`, `defer_accept`, `fastopen` and `notsent_lowat`. A refused one is
/// a deviation the log names once, and the socket serves without it.
pub fn makeListener(addr: Addr, opts: ListenOpts) Error!fd_t {
    const reach = pktinfo.Reach.of(if (opts.stream) .tcp else .udp, addr);
    // Only wildcard UDP uses SENDMSG with pktinfo. On the floor, O_NONBLOCK
    // can turn even io-wq's waiting attempt into a terminal EAGAIN (#186).
    // The worker uses only ring I/O on these sockets, never synchronous reads
    // or writes. Keep nonblocking files for TCP and the bound UDP SEND path.
    const base: u32 = if (opts.stream) linux.SOCK.STREAM else linux.SOCK.DGRAM;
    const mode: u32 = if (reach == .bound) linux.SOCK.NONBLOCK else 0;
    const stype: u32 = base | mode | linux.SOCK.CLOEXEC;
    const at = Opening{ .name = opts.name, .addr = addr };
    const rc = linux.socket(addr.family, stype, 0);
    if (linux.errno(rc) != .SUCCESS) return at.refused("socket", linux.errno(rc), "");
    const fd: fd_t = @intCast(rc);
    errdefer closeFd(fd);

    // TCP alone, so that a start does not wait out connections in TIME_WAIT;
    // no other socket can bind a port that is listened on. On a UDP port it
    // would let any local user bind beside us with the same option, and the
    // kernel then gives the newcomer every datagram. SO_REUSEPORT is what the
    // workers' sockets share a port by, and only with their own user.
    if (opts.stream) try at.require(fd, SOL_SOCKET, SO_REUSEADDR, "SO_REUSEADDR", "");
    if (opts.reuseport) try at.require(fd, SOL_SOCKET, SO_REUSEPORT, "SO_REUSEPORT", ": each worker's socket joins one group on this port");
    if (addr.family == Addr.AF_INET6) {
        var v6only: i32 = 0;
        const r6 = linux.setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, @ptrCast(&v6only), @sizeOf(i32));
        if (linux.errno(r6) != .SUCCESS) return at.refused("setsockopt IPV6_V6ONLY=0", linux.errno(r6), ": an IPv6 listener takes IPv4 as well, and the run plan's endpoint checks rely on it");
    }
    if (opts.freebind) try at.require(fd, IPPROTO_IP, IP_FREEBIND, "IP_FREEBIND", "");
    if (opts.transparent) try at.require(fd, IPPROTO_IP, IP_TRANSPARENT, "IP_TRANSPARENT", ": `transparent on` needs CAP_NET_ADMIN or CAP_NET_RAW in the socket's network namespace");
    if (opts.rcvbuf > 0) at.tune(fd, SOL_SOCKET, linux.SO.RCVBUF, opts.rcvbuf, "rcvbuf", "SO_RCVBUF");
    if (opts.sndbuf > 0) at.tune(fd, SOL_SOCKET, linux.SO.SNDBUF, opts.sndbuf, "sndbuf", "SO_SNDBUF");

    if (opts.stream) {
        // TCP_NODELAY and the keepalive settings are inherited by accepted
        // sockets, which saves two setsockopt calls per connection.
        if (opts.nodelay) at.tune(fd, IPPROTO_TCP, linux.TCP.NODELAY, 1, "nodelay", "TCP_NODELAY");
        if (opts.defer_accept > 0) at.tune(fd, IPPROTO_TCP, TCP_DEFER_ACCEPT, opts.defer_accept, "defer_accept", "TCP_DEFER_ACCEPT");
        if (opts.fastopen > 0) at.tune(fd, IPPROTO_TCP, TCP_FASTOPEN, opts.fastopen, "fastopen", "TCP_FASTOPEN");
        if (opts.notsent_lowat > 0) at.tune(fd, IPPROTO_TCP, TCP_NOTSENT_LOWAT, opts.notsent_lowat, "notsent_lowat", "TCP_NOTSENT_LOWAT");
    }

    // Required before bind: no queued datagram may lack its destination.
    reach.ask(fd) catch |e| {
        var b: [64]u8 = undefined;
        err("{s} {s}: packet info was refused (above): wildcard UDP needs it to reply from the address a datagram reached; not opened", .{ opts.name, addr.str(&b) });
        return e;
    };
    var ss: posix.sockaddr.storage = undefined;
    const len = addr.toSockaddr(&ss);
    const bound = linux.bind(fd, @ptrCast(&ss), len);
    if (linux.errno(bound) != .SUCCESS) return at.refused("bind", linux.errno(bound), "");
    if (opts.stream) {
        const listening = linux.listen(fd, opts.backlog);
        if (linux.errno(listening) != .SUCCESS) return at.refused("listen", linux.errno(listening), "");
    }
    return fd;
}

/// The socket `makeListener` is opening, for its messages.
const Opening = struct {
    name: []const u8,
    addr: Addr,

    fn refused(self: Opening, comptime what: []const u8, e: E, comptime why: []const u8) Error {
        var b: [64]u8 = undefined;
        err("{s} {s}: " ++ what ++ " refused with {s} (errno {d})" ++ why ++ "; not opened", .{
            self.name, self.addr.str(&b), errnoName(e), @backingInt(e),
        });
        return error.Sys;
    }

    fn require(self: Opening, fd: fd_t, lvl: i32, opt: u32, comptime opt_name: []const u8, comptime why: []const u8) Error!void {
        var v: i32 = 1;
        const rc = linux.setsockopt(fd, lvl, opt, @ptrCast(&v), @sizeOf(i32));
        if (linux.errno(rc) != .SUCCESS) return self.refused("setsockopt " ++ opt_name, linux.errno(rc), why);
    }

    fn tune(self: Opening, fd: fd_t, lvl: i32, opt: u32, value: u32, comptime knob: []const u8, comptime opt_name: []const u8) void {
        // setsockopt takes an int: a larger request is asked as the
        // largest int, and said so, never silently (#178).
        var v: i32 = tuningInt(value);
        const rc = linux.setsockopt(fd, lvl, opt, @ptrCast(&v), @sizeOf(i32));
        const e = linux.errno(rc);
        var b: [64]u8 = undefined;
        if (e == .SUCCESS) {
            if (value > std.math.maxInt(i32))
                deviation("{s} {s}: `" ++ knob ++ " {d}` adjusted: setsockopt " ++ opt_name ++ " takes an int, so {d} was asked; the kernel may limit it further (best-effort tuning)", .{
                    self.name, self.addr.str(&b), value, v,
                });
            return;
        }
        if (value > std.math.maxInt(i32))
            deviation("{s} {s}: `" ++ knob ++ " {d}` not applied: setsockopt " ++ opt_name ++ " takes an int, so {d} was asked, and it was refused with {s} (errno {d}); serving without it (best-effort tuning)", .{
                self.name, self.addr.str(&b), value, v, errnoName(e), @backingInt(e),
            })
        else
            deviation("{s} {s}: `" ++ knob ++ " {d}` not applied: setsockopt " ++ opt_name ++ " refused with {s} (errno {d}); serving without it (best-effort tuning)", .{
                self.name, self.addr.str(&b), value, errnoName(e), @backingInt(e),
            });
    }
};

/// An errno's name, or words saying it has none.
pub fn errnoName(e: E) []const u8 {
    return std.enums.tagName(E, e) orelse "an unnamed errno";
}

/// A tuning value as setsockopt's int: a larger request is the largest int,
/// never a wrapped one.
fn tuningInt(value: u32) i32 {
    return @intCast(@min(value, std.math.maxInt(i32)));
}

/// The best-effort options upstream sockets take from their listener (#178),
/// one per kernel option: `nodelay on` asks TCP_NODELAY, `keepalive on` asks
/// SO_KEEPALIVE and the three keepalive timers. `port_range` is no setting:
/// every TCP upstream socket asks it (`searchEveryPort`).
const UpstreamKnob = enum { sndbuf, rcvbuf, notsent_lowat, nodelay, keepalive, keepidle, keepintvl, keepcnt, port_range };

/// Whether this run has named an upstream knob's adjustment or refusal.
const UpstreamSaid = struct {
    adjusted: std.atomic.Value(bool) = .init(false),
    refused: std.atomic.Value(bool) = .init(false),
};
var upstream_said: [std.enums.values(UpstreamKnob).len]UpstreamSaid = @splat(.{});

/// True the first time in the run only. Once set, a flag is only read: flow
/// after flow refused does not write the shared cache line again.
fn firstTime(flag: *std.atomic.Value(bool)) bool {
    return !flag.load(.monotonic) and !flag.swap(true, .monotonic);
}

/// One best-effort option on an upstream socket. The value is asked as a
/// listener's is (`Opening.tune`). Upstream sockets are made per flow, so an
/// adjustment or a refusal is a deviation named the first time it happens in
/// the run, at every log level, not once per flow (#178).
fn upstreamTune(fd: fd_t, lvl: i32, opt: u32, value: u32, comptime knob: UpstreamKnob, comptime opt_name: []const u8) void {
    var v: i32 = tuningInt(value);
    const rc = linux.setsockopt(fd, lvl, opt, @ptrCast(&v), @sizeOf(i32));
    const e = linux.errno(rc);
    const said = &upstream_said[@backingInt(knob)];
    if (e != .SUCCESS) {
        if (firstTime(&said.refused)) switch (knob) {
            .sndbuf, .rcvbuf, .notsent_lowat => if (value > std.math.maxInt(i32))
                deviation("upstream sockets: `" ++ @tagName(knob) ++ " {d}` not applied: setsockopt " ++ opt_name ++ " takes an int, so {d} was asked, and it was refused with {s} (errno {d}); flows go on without it (best-effort tuning; named once per run)", .{
                    value, v, errnoName(e), @backingInt(e),
                })
            else
                deviation("upstream sockets: `" ++ @tagName(knob) ++ " {d}` not applied: setsockopt " ++ opt_name ++ " refused with {s} (errno {d}); flows go on without it (best-effort tuning; named once per run)", .{
                    value, errnoName(e), @backingInt(e),
                }),
            .nodelay, .keepalive => deviation("upstream sockets: `" ++ @tagName(knob) ++ " on` not applied: setsockopt " ++ opt_name ++ " refused with {s} (errno {d}); flows go on without it (best-effort tuning; named once per run)", .{
                errnoName(e), @backingInt(e),
            }),
            // About this timer alone: SO_KEEPALIVE has its own line if refused.
            // The value asked, which is the configured one unless it was
            // more than an int holds.
            .keepidle, .keepintvl, .keepcnt => deviation("upstream sockets: `keepalive on` timer not applied: setsockopt " ++ opt_name ++ " {d} refused with {s} (errno {d}); flows go on without this timer setting (best-effort tuning; named once per run)", .{
                v, errnoName(e), @backingInt(e),
            }),
            .port_range => comptime unreachable, // searchEveryPort
        };
        return;
    }
    if (value > std.math.maxInt(i32) and firstTime(&said.adjusted))
        deviation("upstream sockets: `" ++ @tagName(knob) ++ " {d}` adjusted: setsockopt " ++ opt_name ++ " takes an int, so {d} is asked; the kernel may limit it further (best-effort tuning; named once per run)", .{
            value, v,
        });
}

/// IP_LOCAL_PORT_RANGE, uapi/linux/in.h (Linux 6.3): the low port in the low
/// half, the high port in the high half. An IPv6 socket takes it too, at
/// IPPROTO_IP.
const IP_LOCAL_PORT_RANGE: u32 = 51;
const EVERY_PORT: u32 = 65535 << 16 | 1;

/// Have a TCP socket's connect look for its source port among all of them at
/// once. By default the kernel tries every port of one parity before the
/// first of the other, so once more than half the range has a connection to
/// one backend, each further connect to it first walks the full half: 0.3 to
/// 0.6 ms at 14,500 connections on a range of 28,232, against 5 us, inside
/// the worker's own io_uring_enter, and every flow the worker has waits.
/// A socket with a range of its own is searched port by port from a random
/// start instead, whatever that range is. The kernel ignores an end outside
/// the namespace's `ip_local_port_range`, so 1 to 65535 leaves that range in
/// force, as it is at each connect. Best-effort: a refusal is named once and
/// costs time only. What is lost is the parity itself, which the kernel keeps
/// free for programs that bind port 0.
fn searchEveryPort(fd: fd_t) void {
    var v = EVERY_PORT;
    const e = linux.errno(linux.setsockopt(fd, IPPROTO_IP, IP_LOCAL_PORT_RANGE, @ptrCast(&v), @sizeOf(u32)));
    if (e != .SUCCESS and firstTime(&upstream_said[@backingInt(UpstreamKnob.port_range)].refused))
        deviation("upstream sockets: the search of every source port at once not applied: setsockopt IP_LOCAL_PORT_RANGE refused with {s} (errno {d}); a connect takes longer once half the port range is in use towards its backend (best-effort tuning; named once per run)", .{
            errnoName(e), @backingInt(e),
        });
}

pub const UpstreamOpts = struct {
    nodelay: bool = true,
    keepalive: bool = false,
    keepidle: u32 = 60,
    keepintvl: u32 = 10,
    keepcnt: u32 = 3,
    sndbuf: u32 = 0,
    rcvbuf: u32 = 0,
    notsent_lowat: u32 = 0,
};

pub fn makeUpstreamSocket(family: u16, stream: bool, opts: UpstreamOpts) Error!fd_t {
    const base: u32 = if (stream) linux.SOCK.STREAM else linux.SOCK.DGRAM;
    const stype: u32 = base | linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC;
    const fd = try socket(family, stype, 0);
    errdefer closeFd(fd);
    if (stream) {
        searchEveryPort(fd);
        if (opts.nodelay) upstreamTune(fd, IPPROTO_TCP, linux.TCP.NODELAY, 1, .nodelay, "TCP_NODELAY");
        if (opts.keepalive) {
            upstreamTune(fd, SOL_SOCKET, linux.SO.KEEPALIVE, 1, .keepalive, "SO_KEEPALIVE");
            upstreamTune(fd, IPPROTO_TCP, TCP_KEEPIDLE, opts.keepidle, .keepidle, "TCP_KEEPIDLE");
            upstreamTune(fd, IPPROTO_TCP, TCP_KEEPINTVL, opts.keepintvl, .keepintvl, "TCP_KEEPINTVL");
            upstreamTune(fd, IPPROTO_TCP, TCP_KEEPCNT, opts.keepcnt, .keepcnt, "TCP_KEEPCNT");
        }
    }
    if (opts.sndbuf > 0) upstreamTune(fd, SOL_SOCKET, linux.SO.SNDBUF, opts.sndbuf, .sndbuf, "SO_SNDBUF");
    if (opts.rcvbuf > 0) upstreamTune(fd, SOL_SOCKET, linux.SO.RCVBUF, opts.rcvbuf, .rcvbuf, "SO_RCVBUF");
    if (stream and opts.notsent_lowat > 0)
        upstreamTune(fd, IPPROTO_TCP, TCP_NOTSENT_LOWAT, opts.notsent_lowat, .notsent_lowat, "TCP_NOTSENT_LOWAT");
    return fd;
}

pub const FlowSocketError = error{
    /// No descriptor: the process's limit (EMFILE) or the system's (ENFILE).
    DescriptorsUnavailable,
    /// No kernel memory for the socket (ENOBUFS, ENOMEM).
    MemoryUnavailable,
} || Error;

/// A UDP flow's upstream socket. The local shortages are returned, not
/// logged: the caller counts them, and they can recur once per datagram for
/// as long as the shortage lasts (#188). Any other failure is logged.
pub fn makeDatagramUpstream(family: u16, opts: UpstreamOpts) FlowSocketError!fd_t {
    const rc = linux.socket(family, linux.SOCK.DGRAM | linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC, 0);
    const fd: fd_t = switch (linux.errno(rc)) {
        .SUCCESS => @intCast(rc),
        .MFILE, .NFILE => return error.DescriptorsUnavailable,
        .NOBUFS, .NOMEM => return error.MemoryUnavailable,
        else => return fail("socket", rc),
    };
    setDatagramBuffers(fd, opts);
    return fd;
}

/// A listener's `sndbuf` and `rcvbuf` on a UDP upstream socket. Apart from
/// `makeDatagramUpstream` for a socket made before it was known which
/// listener's flow would use it (recovery.zig).
pub fn setDatagramBuffers(fd: fd_t, opts: UpstreamOpts) void {
    if (opts.sndbuf > 0) upstreamTune(fd, SOL_SOCKET, linux.SO.SNDBUF, opts.sndbuf, .sndbuf, "SO_SNDBUF");
    if (opts.rcvbuf > 0) upstreamTune(fd, SOL_SOCKET, linux.SO.RCVBUF, opts.rcvbuf, .rcvbuf, "SO_RCVBUF");
}

pub fn eventFd() Error!fd_t {
    return checkFd("eventfd", linux.eventfd(0, linux.EFD.CLOEXEC | linux.EFD.NONBLOCK));
}

pub fn eventFdPost(fd: fd_t) void {
    const one: u64 = 1;
    const bytes: [*]const u8 = @ptrCast(&one);
    _ = linux.write(fd, bytes, 8);
}

// ---------------------------------------------------------------------------
// io_uring feature bits std does not carry yet
// ---------------------------------------------------------------------------

/// `IORING_FEAT_RECVSEND_BUNDLE` (Linux 6.10): recv/send may span multiple
/// provided buffers per completion when the SQE sets `IORING_RECVSEND_BUNDLE`.
/// std's feature list currently stops at `IORING_FEAT_LINKED_FILE` (1 << 12);
/// bit 13 is `IORING_FEAT_REG_REG_RING`, this is bit 14
/// (include/uapi/linux/io_uring.h, v6.10).
pub const IORING_FEAT_RECVSEND_BUNDLE: u32 = 1 << 14;

/// Whether a receive on `fd` would find something now: bytes or a datagram,
/// an end of stream, or a reset. Does not wait.
pub fn readable(fd: fd_t) bool {
    var pfd = [_]linux.pollfd{.{ .fd = fd, .events = linux.POLL.IN, .revents = 0 }};
    while (true) switch (linux.errno(linux.poll(&pfd, pfd.len, 0))) {
        .SUCCESS => return pfd[0].revents & linux.POLL.IN != 0,
        .INTR => {}, // a worker takes stop signals (stop_deadline.zig)
        else => return false,
    };
}

// ---------------------------------------------------------------------------
// io_uring NAPI busy polling
// ---------------------------------------------------------------------------

/// `IORING_REGISTER_NAPI` (Linux 6.9+) on `ring_fd`, returning the syscall's
/// raw result for the caller to judge. Once registered, a wait on the ring
/// with nothing to complete spends up to `usecs` polling the NAPI instances
/// the ring's sockets were last seen on — the id is read from `sk->sk_napi_id`
/// whenever a request arms poll, so a multishot receive keeps it fresh — before
/// it sleeps on the interrupt (`__io_napi_busy_loop`, io_uring/napi.c; the
/// budget is `busy_poll_to * NSEC_PER_USEC`, capped by any wait timeout and,
/// from 6.12.114/6.18.33/7.0.10, silently at 10 ms; an id is meant to go stale
/// after 60 s unseen, which it does only from 6.12.115/6.18.60/7.2.14,
/// `9c151648780d`). `prefer` asks the busy loop to leave a
/// polled queue's interrupt masked and re-arm it from `gro_flush_timeout`,
/// which `busy_poll_stop` (net/core/dev.c) only does when the device's
/// `napi_defer_hard_irqs` and `gro_flush_timeout` are both set.
///
/// `static` asks for `IO_URING_NAPI_TRACKING_STATIC` (Linux 6.13): the kernel
/// stops learning ids from poll arms, and the application owns the list via
/// `napiStaticAddId`. The busy-poll loop is identical in both modes
/// (`io_napi_busy_loop`, io_uring/napi.c, v6.13); what static removes is the
/// per-event `io_napi_add` bookkeeping and the 60 s stale scan. Dynamic
/// tracking zeroes `opcode` and `op_param`, so its 16 bytes are the 6.9
/// layout's.
///
/// EINVAL from a kernel before 6.9, from a static request before 6.13 (the
/// mode lands in a must-be-zero byte there) or, from 6.11, an IOPOLL ring;
/// EOPNOTSUPP from one built without CONFIG_NET_RX_BUSY_POLL (io_uring/napi.h's
/// stubs). One quirk the test below leans on: the call writes the ring's
/// PREVIOUS setting back into the struct it was given.
pub fn registerNapi(ring_fd: fd_t, usecs: u32, prefer: bool, static: bool) usize {
    var napi = io_uring_napi_613{
        .busy_poll_to = usecs,
        .prefer_busy_poll = @intFromBool(prefer),
        .opcode = NAPI_REGISTER_OP,
        .op_param = if (static) NAPI_TRACKING_STATIC else NAPI_TRACKING_DYNAMIC,
    };
    return linux.io_uring_register(ring_fd, .REGISTER_NAPI, &napi, 1);
}

/// The 6.13 `struct io_uring_napi`: `opcode` and `op_param` overlay bytes
/// every 6.9–6.12 kernel requires to be zero, so a static-mode call on an
/// older kernel is a clean -EINVAL, never a misread. std still carries the
/// 6.9 layout (pad[3] + resv), hence this local definition — same 16 bytes
/// (include/uapi/linux/io_uring.h, v6.13; verified unchanged through
/// master in docs/research/2026-09-02-wait-regions-and-napi-static-tracking.md).
const io_uring_napi_613 = extern struct {
    busy_poll_to: u32 = 0,
    prefer_busy_poll: u8 = 0,
    /// IO_URING_NAPI_REGISTER_OP / STATIC_ADD_ID / STATIC_DEL_ID.
    opcode: u8 = 0,
    pad: [2]u8 = @splat(0),
    /// REGISTER_OP: the tracking strategy. ADD/DEL: the napi id.
    op_param: u32 = 0,
    resv: u32 = 0,
};

comptime {
    std.debug.assert(@sizeOf(io_uring_napi_613) == @sizeOf(linux.io_uring_napi));
}

const NAPI_REGISTER_OP: u8 = 0; // IO_URING_NAPI_REGISTER_OP
const NAPI_STATIC_ADD_ID: u8 = 1; // IO_URING_NAPI_STATIC_ADD_ID
const NAPI_STATIC_DEL_ID: u8 = 2; // IO_URING_NAPI_STATIC_DEL_ID
const NAPI_TRACKING_DYNAMIC: u32 = 0; // IO_URING_NAPI_TRACKING_DYNAMIC
const NAPI_TRACKING_STATIC: u32 = 1; // IO_URING_NAPI_TRACKING_STATIC

/// Add one NAPI id to a ring in static tracking mode. EEXIST — the id is
/// already listed — is the goal state, not a failure. A registered id that
/// no longer names a live NAPI instance (queue reconfiguration) is a silent
/// no-op in the kernel's busy loop, so there is no staleness to handle here.
pub fn napiStaticAddId(ring_fd: fd_t, id: u32) Error!void {
    var napi = io_uring_napi_613{ .opcode = NAPI_STATIC_ADD_ID, .op_param = id };
    const rc = linux.io_uring_register(ring_fd, .REGISTER_NAPI, &napi, 1);
    if (linux.errno(rc) == .EXIST) return;
    return check("io_uring_register(NAPI static add)", rc);
}

/// `SO_INCOMING_NAPI_ID`: the NAPI instance that delivered this socket's
/// most recent packets. Null when there is no id to act on — a socket that
/// has not seen NAPI-delivered traffic, or any non-NAPI device: loopback
/// never sets it (real ids start above NR_CPUS; the reserved low range is
/// `sender_cpu`, include/net/busy_poll.h).
pub fn incomingNapiId(fd: fd_t) ?u32 {
    var id: u32 = 0;
    var len: u32 = @sizeOf(u32);
    const rc = linux.getsockopt(fd, SOL_SOCKET, linux.SO.INCOMING_NAPI_ID, @ptrCast(&id), &len);
    if (linux.errno(rc) != .SUCCESS or id == 0) return null;
    return id;
}

test "a TCP upstream socket has its source port searched among all of them, a UDP one as the kernel likes" {
    if (@import("builtin").target.os.tag != .linux) return error.SkipZigTest;
    for ([_]u16{ Addr.AF_INET, Addr.AF_INET6 }) |family| for ([_]bool{ true, false }) |stream| {
        const fd = try makeUpstreamSocket(family, stream, .{});
        defer closeFd(fd);
        var range: u32 = undefined;
        var len: linux.socklen_t = @sizeOf(u32);
        try std.testing.expectEqual(E.SUCCESS, linux.errno(linux.getsockopt(fd, IPPROTO_IP, IP_LOCAL_PORT_RANGE, @ptrCast(&range), &len)));
        try std.testing.expectEqual(@as(u32, if (stream) 0xffff0001 else 0), range);
    };
}

// poll(2) can end with EINTR although it was not to wait, and SA_RESTART does
// not change that.
test "whether a socket is readable is answered right while signals keep arriving" {
    if (@import("builtin").target.os.tag != .linux) return error.SkipZigTest;
    const Storm = struct {
        var taken: std.atomic.Value(u32) = .init(0);
        fn handler(_: linux.SIG) callconv(.c) void {
            _ = taken.fetchAdd(1, .monotonic);
        }
        fn run(tid: linux.pid_t, done: *std.atomic.Value(bool)) void {
            while (!done.load(.acquire)) _ = linux.tgkill(linux.getpid(), tid, .USR1);
        }
    };
    var before: linux.Sigaction = undefined;
    const during = linux.Sigaction{ .handler = .{ .handler = Storm.handler }, .mask = linux.sigemptyset(), .flags = linux.SA.RESTART };
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.sigaction(.USR1, &during, &before)));
    defer _ = linux.sigaction(.USR1, &before, null);
    var pair: [2]fd_t = undefined;
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.socketpair(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0, &pair)));
    defer for (pair) |fd| closeFd(fd);
    try std.testing.expectEqual(@as(usize, 1), linux.write(pair[0], "x", 1));
    var done: std.atomic.Value(bool) = .init(false);
    const storm = try std.Thread.spawn(.{}, Storm.run, .{ linux.gettid(), &done });
    defer storm.join();
    defer done.store(true, .release);
    const end = nowMs() + 5_000;
    while (Storm.taken.load(.monotonic) < 1_000 and nowMs() < end) {
        try std.testing.expect(!readable(pair[0]));
        try std.testing.expect(readable(pair[1]));
    }
    try std.testing.expect(Storm.taken.load(.monotonic) >= 1_000);
}

test "the reserved ports are read as the kernel lists them, and a list cut short is none" {
    const range = PortRange{ .lo = 100, .hi = 65535 };
    const none = AutomaticPorts.parse(range, "\n").?;
    try std.testing.expect(!none.has(99) and none.has(100) and none.has(65535));
    const some = AutomaticPorts.parse(range, "99,127-129,65535\n").?;
    for ([_]u16{ 100, 126, 130, 65534 }) |p| try std.testing.expect(some.has(p));
    for ([_]u16{ 0, 99, 127, 128, 129, 65535 }) |p| try std.testing.expect(!some.has(p));
    for ([_][]const u8{ "", "127-1", "127,", "9-7\n", "a\n", "65536\n" }) |text|
        try std.testing.expectEqual(@as(?AutomaticPorts, null), AutomaticPorts.parse(range, text));
    try std.testing.expect(!(AutomaticPorts{}).has(1) and !(AutomaticPorts{}).has(0));
}

test "no socket can bind a UDP listener's port by asking for SO_REUSEADDR" {
    if (@import("builtin").target.os.tag != .linux) return error.SkipZigTest;
    const listener = try makeListener(try Addr.parse("127.0.0.1:0"), .{ .stream = false });
    defer closeFd(listener);
    const other = try socket(Addr.AF_INET, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC, 0);
    defer closeFd(other);
    try setOpt(other, SOL_SOCKET, SO_REUSEADDR, 1);
    var ss: posix.sockaddr.storage = undefined;
    const len = (try localAddr(listener)).toSockaddr(&ss);
    try std.testing.expectEqual(E.ADDRINUSE, linux.errno(linux.bind(other, @ptrCast(&ss), len)));
}

test "an address is read from kernel form at any offset, aligned or not" {
    var raw: [28]u8 align(8) = undefined;
    var room: [64]u8 align(8) = undefined;
    for ([_][]const u8{ "192.0.2.7:5300", "[2001:db8::7]:5300" }) |text| {
        const addr = try Addr.parse(text);
        const len = addr.toRaw(&raw);
        for (0..8) |offset| {
            @memcpy(room[offset..][0..len], raw[0..len]);
            try std.testing.expect(addr.eql(Addr.fromRaw(room[offset..].ptr, len)));
        }
    }
}

test "the wildcard address is recognised in both families, and nothing else is" {
    try std.testing.expect((try Addr.parse("0.0.0.0:53")).isUnspecified());
    try std.testing.expect((try Addr.parse("[::]:53")).isUnspecified());
    try std.testing.expect(!(try Addr.parse("127.0.0.1:53")).isUnspecified());
    try std.testing.expect(!(try Addr.parse("[::1]:53")).isUnspecified());
    try std.testing.expect(!(try Addr.parse("10.0.0.0:53")).isUnspecified());
}

test "IORING_REGISTER_NAPI takes microseconds, or the kernel predates it" {
    if (@import("builtin").target.os.tag != .linux) return error.SkipZigTest;
    var ring = linux.IoUring.init(8, 0) catch return error.SkipZigTest;
    defer ring.deinit();
    // Probed raw first, so a kernel without the op — EINVAL before 6.9,
    // EOPNOTSUPP without CONFIG_NET_RX_BUSY_POLL — is a skip rather than an
    // [error] line from `check` in the test output.
    var probe = std.mem.zeroes(linux.io_uring_napi);
    switch (linux.errno(linux.io_uring_register(ring.fd, .REGISTER_NAPI, &probe, 1))) {
        .SUCCESS => {},
        .INVAL, .OPNOTSUPP => return error.SkipZigTest,
        else => return error.TestUnexpectedResult,
    }
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(registerNapi(ring.fd, 50, true, false)));
    // Registering again hands back what the ring had before the call: the
    // 50 us and the flag it was just given, in the kernel's own unit.
    var back = std.mem.zeroes(linux.io_uring_napi);
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.io_uring_register(ring.fd, .REGISTER_NAPI, &back, 1)));
    try std.testing.expectEqual(@as(u32, 50), back.busy_poll_to);
    try std.testing.expectEqual(@as(u8, 1), back.prefer_busy_poll);
    // Unregister takes the same struct and nr_args == 1 as register does (a
    // null argument is refused with EINVAL) and hands the setting back too.
    _ = linux.io_uring_register(ring.fd, .UNREGISTER_NAPI, &back, 1);
}

test "NAPI static tracking (6.13): mode switch, add/del semantics, read-back" {
    // Issue #47's P1, against the real kernel. Skips where the napi op is
    // missing entirely (pre-6.9, or no CONFIG_NET_RX_BUSY_POLL) or where
    // static mode is (pre-6.13: the mode value lands in a must-be-zero byte
    // and the whole call is refused, which is also this test pinning the
    // fail-loud downlevel story the config comment promises).
    if (@import("builtin").target.os.tag != .linux) return error.SkipZigTest;
    var ring = linux.IoUring.init(8, 0) catch return error.SkipZigTest;
    defer ring.deinit();
    var probe = std.mem.zeroes(linux.io_uring_napi);
    switch (linux.errno(linux.io_uring_register(ring.fd, .REGISTER_NAPI, &probe, 1))) {
        .SUCCESS => {},
        .INVAL, .OPNOTSUPP => return error.SkipZigTest,
        else => return error.TestUnexpectedResult,
    }
    var reg = io_uring_napi_613{ .busy_poll_to = 50, .opcode = NAPI_REGISTER_OP, .op_param = NAPI_TRACKING_STATIC };
    switch (linux.errno(linux.io_uring_register(ring.fd, .REGISTER_NAPI, &reg, 1))) {
        .SUCCESS => {},
        .INVAL => return error.SkipZigTest, // 6.9–6.12
        else => return error.TestUnexpectedResult,
    }

    // An id the kernel will accept on any config: MIN_NAPI_ID is NR_CPUS+1,
    // and no build has 2^30 CPUs. The id need not name a live NAPI instance —
    // a dead id is legal to register and a silent no-op to poll.
    const id: u32 = 1 << 30;
    try napiStaticAddId(ring.fd, id);
    // The wrapper swallows EEXIST as success; the raw call shows it.
    try napiStaticAddId(ring.fd, id);
    var raw = io_uring_napi_613{ .opcode = NAPI_STATIC_ADD_ID, .op_param = id };
    try std.testing.expectEqual(linux.E.EXIST, linux.errno(linux.io_uring_register(ring.fd, .REGISTER_NAPI, &raw, 1)));

    // Delete once: success. Twice: NOENT.
    var del = io_uring_napi_613{ .opcode = NAPI_STATIC_DEL_ID, .op_param = id };
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.io_uring_register(ring.fd, .REGISTER_NAPI, &del, 1)));
    del = io_uring_napi_613{ .opcode = NAPI_STATIC_DEL_ID, .op_param = id };
    try std.testing.expectEqual(linux.E.NOENT, linux.errno(linux.io_uring_register(ring.fd, .REGISTER_NAPI, &del, 1)));

    // The read-back quirk carries the mode: registering again hands back the
    // 50 us and STATIC in op_param.
    var back = io_uring_napi_613{ .busy_poll_to = 50, .opcode = NAPI_REGISTER_OP, .op_param = NAPI_TRACKING_STATIC };
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.io_uring_register(ring.fd, .REGISTER_NAPI, &back, 1)));
    try std.testing.expectEqual(@as(u32, 50), back.busy_poll_to);
    try std.testing.expectEqual(NAPI_TRACKING_STATIC, back.op_param);

    // Adds require static mode: switch to dynamic (which also clears the
    // list) and the same add is refused.
    var dyn = io_uring_napi_613{ .busy_poll_to = 50, .opcode = NAPI_REGISTER_OP, .op_param = 0 };
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.io_uring_register(ring.fd, .REGISTER_NAPI, &dyn, 1)));
    var add2 = io_uring_napi_613{ .opcode = NAPI_STATIC_ADD_ID, .op_param = id };
    try std.testing.expectEqual(linux.E.INVAL, linux.errno(linux.io_uring_register(ring.fd, .REGISTER_NAPI, &add2, 1)));

    var out = std.mem.zeroes(linux.io_uring_napi);
    _ = linux.io_uring_register(ring.fd, .UNREGISTER_NAPI, &out, 1);
}
