//! sys.zig — thin, allocation-free layer over raw Linux syscalls.
//!
//! Everything here is deliberately independent of `std.Io` / `std.net` so the
//! proxy keeps compiling across Zig releases: we only touch `std.os.linux`
//! (a direct mirror of the kernel ABI) and a handful of stable `std.posix`
//! helpers.

const std = @import("std");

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
    _ = linux.write(fd, &buf, n);
}

pub fn err(comptime fmt: []const u8, args: anytype) void {
    emitTo(2, "[error] ", fmt, args);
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
        const generic: *const posix.sockaddr = @ptrCast(@alignCast(ptr));
        if (generic.family == AF_INET) {
            const in: *const posix.sockaddr.in = @ptrCast(@alignCast(ptr));
            out.family = AF_INET;
            out.port = std.mem.bigToNative(u16, in.port);
            const raw = std.mem.toBytes(in.addr); // sin_addr is network order: the bytes, not a number
            @memcpy(out.ip[0..4], &raw);
        } else if (generic.family == AF_INET6 and len >= @sizeOf(posix.sockaddr.in6)) {
            const in6: *const posix.sockaddr.in6 = @ptrCast(@alignCast(ptr));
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

// Classic BPF, as `SO_ATTACH_REUSEPORT_CBPF` still takes. Only the handful of
// opcodes the steering program needs are named here; the full instruction set
// is in the kernel's linux/filter.h and linux/bpf_common.h.
const BPF_LD_W_ABS: u16 = 0x20; // A = *(u32 *)(pkt + k)
const BPF_ALU_MOD_K: u16 = 0x94; // A %= k
const BPF_RET_A: u16 = 0x16; // return A
// Negative offsets index the "ancillary data" pseudo-packet rather than the
// packet, which is how a classic program reads things the wire never carried.
const SKF_AD_OFF: u32 = 0xffff_f000; // -4096
const SKF_AD_CPU: u32 = 36;

const SockFilter = extern struct { code: u16, jt: u8, jf: u8, k: u32 };
const SockFprog = extern struct { len: u16, filter: [*]const SockFilter };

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

pub fn bind(fd: fd_t, addr: Addr) Error!void {
    var ss: posix.sockaddr.storage = undefined;
    const len = addr.toSockaddr(&ss);
    return check("bind", linux.bind(fd, @ptrCast(&ss), len));
}

pub fn listenFd(fd: fd_t, backlog: u32) Error!void {
    return check("listen", linux.listen(fd, backlog));
}

/// Non-blocking connect; `false` means the connect is still in flight.
pub fn connectNow(fd: fd_t, addr: Addr) Error!bool {
    var ss: posix.sockaddr.storage = undefined;
    const len = addr.toSockaddr(&ss);
    const rc = linux.connect(fd, @ptrCast(&ss), len);
    return switch (linux.errno(rc)) {
        .SUCCESS => true,
        .INPROGRESS, .AGAIN => false,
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

pub fn sockError(fd: fd_t) i32 {
    var v: i32 = 0;
    var len: linux.socklen_t = @sizeOf(i32);
    const bytes: [*]u8 = @ptrCast(&v);
    _ = linux.getsockopt(fd, SOL_SOCKET, linux.SO.ERROR, bytes, &len);
    return v;
}

pub const ListenOpts = struct {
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
pub fn makeListener(addr: Addr, opts: ListenOpts) Error!fd_t {
    const base: u32 = if (opts.stream) linux.SOCK.STREAM else linux.SOCK.DGRAM;
    const stype: u32 = base | linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC;
    const fd = try socket(addr.family, stype, 0);
    errdefer closeFd(fd);

    try setOpt(fd, SOL_SOCKET, SO_REUSEADDR, 1);
    if (opts.reuseport) try setOpt(fd, SOL_SOCKET, SO_REUSEPORT, 1);
    if (addr.family == Addr.AF_INET6) setOptSoft(fd, IPPROTO_IPV6, IPV6_V6ONLY, 0);
    if (opts.freebind) setOptSoft(fd, IPPROTO_IP, IP_FREEBIND, 1);
    if (opts.transparent) setOptSoft(fd, IPPROTO_IP, IP_TRANSPARENT, 1);
    if (opts.rcvbuf > 0) setOptSoft(fd, SOL_SOCKET, linux.SO.RCVBUF, @intCast(opts.rcvbuf));
    if (opts.sndbuf > 0) setOptSoft(fd, SOL_SOCKET, linux.SO.SNDBUF, @intCast(opts.sndbuf));

    if (opts.stream) {
        // TCP_NODELAY and the keepalive settings are inherited by accepted
        // sockets, which saves two setsockopt calls per connection.
        if (opts.nodelay) setOptSoft(fd, IPPROTO_TCP, linux.TCP.NODELAY, 1);
        if (opts.defer_accept > 0)
            setOptSoft(fd, IPPROTO_TCP, TCP_DEFER_ACCEPT, @intCast(opts.defer_accept));
        if (opts.fastopen > 0)
            setOptSoft(fd, IPPROTO_TCP, TCP_FASTOPEN, @intCast(opts.fastopen));
        if (opts.notsent_lowat > 0)
            setOptSoft(fd, IPPROTO_TCP, TCP_NOTSENT_LOWAT, @intCast(opts.notsent_lowat));
    }

    try bind(fd, addr);
    if (opts.stream) try listenFd(fd, opts.backlog);
    return fd;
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
        if (opts.nodelay) setOptSoft(fd, IPPROTO_TCP, linux.TCP.NODELAY, 1);
        if (opts.keepalive) {
            setOptSoft(fd, SOL_SOCKET, linux.SO.KEEPALIVE, 1);
            setOptSoft(fd, IPPROTO_TCP, TCP_KEEPIDLE, @intCast(opts.keepidle));
            setOptSoft(fd, IPPROTO_TCP, TCP_KEEPINTVL, @intCast(opts.keepintvl));
            setOptSoft(fd, IPPROTO_TCP, TCP_KEEPCNT, @intCast(opts.keepcnt));
        }
    }
    if (opts.sndbuf > 0) setOptSoft(fd, SOL_SOCKET, linux.SO.SNDBUF, @intCast(opts.sndbuf));
    if (opts.rcvbuf > 0) setOptSoft(fd, SOL_SOCKET, linux.SO.RCVBUF, @intCast(opts.rcvbuf));
    if (stream and opts.notsent_lowat > 0)
        setOptSoft(fd, IPPROTO_TCP, TCP_NOTSENT_LOWAT, @intCast(opts.notsent_lowat));
    return fd;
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
// kernel support (ADR-0027)
// ---------------------------------------------------------------------------

/// The kernel floor: the oldest release zl4 is tested and supported on. A
/// kernel below it still starts when its io_uring has every core kernel
/// feature, because a vendor kernel can carry newer io_uring than its release
/// says; `checkKernel` then says it is unsupported.
pub const kernel_floor: KernelVersion = .{ .major = 6, .minor = 12 };

pub const KernelVersion = struct {
    major: u32,
    minor: u32,

    /// "6.12.115-generic" -> 6.12; null when the release does not start with
    /// two dotted numbers.
    pub fn parse(release: []const u8) ?KernelVersion {
        var it = std.mem.tokenizeAny(u8, release, ".-+_ ");
        const major = std.fmt.parseInt(u32, it.next() orelse return null, 10) catch return null;
        const minor = std.fmt.parseInt(u32, it.next() orelse return null, 10) catch return null;
        return .{ .major = major, .minor = minor };
    }

    pub fn atLeast(self: KernelVersion, other: KernelVersion) bool {
        return self.major > other.major or (self.major == other.major and self.minor >= other.minor);
    }
};

/// The io_uring opcodes zl4 issues on every kernel: core kernel features.
const core_ops = [_]linux.IORING_OP{
    .NOP,     .READ, .ACCEPT,  .CONNECT, .CLOSE,        .RECV,
    .RECVMSG, .SEND, .SENDMSG, .TIMEOUT, .LINK_TIMEOUT, .ASYNC_CANCEL,
};

/// The opcodes `zerocopy_min` issues: an optional kernel feature, required
/// only when a TCP listener turns it on.
const zero_copy_ops = [_]linux.IORING_OP{ .SEND_ZC, .SENDMSG_ZC };

/// The optional kernel features a configuration turns on that `checkKernel`
/// verifies. Each worker refuses `recv_bundle` and the NAPI knobs itself as it
/// registers its ring.
pub const KernelNeeds = struct {
    zero_copy: bool = false,
};

pub const KernelError = error{
    /// io_uring was refused: `kernel.io_uring_disabled`, a seccomp profile or
    /// a security module.
    IoUringBlocked,
    /// An io_uring syscall does not exist here, or a filter answers ENOSYS.
    IoUringMissing,
    /// io_uring is there but lacks a core kernel feature.
    KernelTooOld,
    /// io_uring lacks an optional kernel feature the configuration turns on.
    FeatureUnavailable,
    /// Something else failed (resources, limits); the message has the errno.
    IoUringSetupFailed,
};

/// Before any worker ring exists, checks that this kernel's io_uring has every
/// core kernel feature, and every optional one `needs` turns on, and that the
/// process may use it. It sets up a ring with the flags every worker ring
/// uses, requires the single mmap, lists the opcodes, and submits a NOP and
/// waits for its completion, so a policy that allows setup but refuses
/// `io_uring_enter` or `io_uring_register` is caught here too, not after the
/// workers report running. A refusal names its cause, with the errno, and the
/// fix. Capabilities decide, not the release string; a release below the
/// floor only earns a warning (ADR-0027).
pub fn checkKernel(needs: KernelNeeds) KernelError!void {
    var uts: linux.utsname = undefined;
    const release: []const u8 = if (linux.errno(linux.uname(&uts)) == .SUCCESS)
        std.mem.sliceTo(&uts.release, 0)
    else
        "(unknown)";

    var p = std.mem.zeroInit(linux.io_uring_params, .{
        .flags = linux.IORING_SETUP_CLAMP | linux.IORING_SETUP_SUBMIT_ALL |
            linux.IORING_SETUP_SINGLE_ISSUER | linux.IORING_SETUP_DEFER_TASKRUN,
    });
    const rc = linux.io_uring_setup(2, &p);
    switch (linux.errno(rc)) {
        .SUCCESS => {},
        .PERM, .ACCES => {
            explainBlocked(release);
            return error.IoUringBlocked;
        },
        .NOSYS => {
            err("io_uring is not available on kernel {s}: io_uring_setup answered ENOSYS. The kernel is built without CONFIG_IO_URING, or a seccomp profile answers ENOSYS for it; see \"Deployment\" in the README", .{release});
            return error.IoUringMissing;
        },
        .INVAL => {
            err("kernel {s} lacks io_uring features zl4 always uses: SINGLE_ISSUER with DEFER_TASKRUN needs Linux 6.1, and the supported floor is {d}.{d}", .{ release, kernel_floor.major, kernel_floor.minor });
            return error.KernelTooOld;
        },
        else => |e| {
            err("io_uring_setup failed on kernel {s}: {s} (errno {d})", .{ release, errnoName(e), @backingInt(e) });
            return error.IoUringSetupFailed;
        },
    }
    const fd: fd_t = @intCast(rc);
    if (p.features & linux.IORING_FEAT_SINGLE_MMAP == 0) {
        closeFd(fd);
        err("kernel {s} lacks IORING_FEAT_SINGLE_MMAP (Linux 5.4), which zl4 always uses; the supported floor is {d}.{d}", .{ release, kernel_floor.major, kernel_floor.minor });
        return error.KernelTooOld;
    }
    // Map the queues with std's constructors, as `Worker.observedSetup` does.
    var sq = linux.IoUring.SubmissionQueue.init(fd, p) catch |e| {
        closeFd(fd);
        err("kernel {s}: mapping an io_uring submission queue failed: {s}", .{ release, @errorName(e) });
        return error.IoUringSetupFailed;
    };
    const cq = linux.IoUring.CompletionQueue.init(fd, p, sq) catch |e| {
        sq.deinit();
        closeFd(fd);
        err("kernel {s}: mapping an io_uring completion queue failed: {s}", .{ release, @errorName(e) });
        return error.IoUringSetupFailed;
    };
    var ring: linux.IoUring = .{ .fd = fd, .sq = sq, .cq = cq, .flags = p.flags, .features = p.features };
    defer ring.deinit();

    var probe = std.mem.zeroInit(linux.io_uring_probe, .{});
    const prc = linux.io_uring_register(ring.fd, .REGISTER_PROBE, &probe, probe.ops.len);
    if (linux.errno(prc) != .SUCCESS) {
        const e = linux.errno(prc);
        const kind = classify(e);
        switch (kind) {
            error.IoUringBlocked, error.IoUringMissing => err("io_uring_register was refused on kernel {s} with {s} (errno {d}) after io_uring_setup was allowed: a seccomp profile or a security module blocks part of io_uring. Allow io_uring_setup, io_uring_enter and io_uring_register; see \"Deployment\" in the README", .{ release, errnoName(e), @backingInt(e) }),
            error.KernelTooOld => err("kernel {s} cannot list its io_uring opcodes (IORING_REGISTER_PROBE, Linux 5.6, answered {s}); the supported floor is {d}.{d}", .{ release, errnoName(e), kernel_floor.major, kernel_floor.minor }),
            else => err("io_uring_register(IORING_REGISTER_PROBE) failed on kernel {s}: {s} (errno {d})", .{ release, errnoName(e), @backingInt(e) }),
        }
        return kind;
    }
    if (missingOp(&probe, needs)) |op| {
        if (std.mem.findScalar(linux.IORING_OP, &core_ops, op) != null) {
            err("kernel {s} lacks the io_uring opcode {s}, which zl4 always uses; the supported floor is {d}.{d}", .{ release, @tagName(op), kernel_floor.major, kernel_floor.minor });
            return error.KernelTooOld;
        }
        err("zerocopy_min is on, but kernel {s} lacks the io_uring opcode {s} (SEND_ZC is Linux 6.0, SENDMSG_ZC 6.1): turn zerocopy_min off, or run a kernel that has both", .{ release, @tagName(op) });
        return error.FeatureUnavailable;
    }

    // Advertised opcodes are not permission to submit or wait: run one.
    const nop_tag: u64 = 0x7a6c_345f_6e6f_70; // "zl4_nop"
    const sqe = ring.get_sqe() catch unreachable; // a fresh two-entry ring has room
    sqe.prep_nop();
    sqe.user_data = nop_tag;
    const erc = linux.io_uring_enter(ring.fd, ring.flush_sq(), 1, linux.IORING_ENTER_GETEVENTS, null);
    if (linux.errno(erc) != .SUCCESS) {
        const e = linux.errno(erc);
        const kind = classify(e);
        switch (kind) {
            error.IoUringBlocked, error.IoUringMissing => err("io_uring_enter was refused on kernel {s} with {s} (errno {d}) after io_uring_setup was allowed: a seccomp profile or a security module blocks part of io_uring. Allow io_uring_setup, io_uring_enter and io_uring_register; see \"Deployment\" in the README", .{ release, errnoName(e), @backingInt(e) }),
            else => err("io_uring_enter failed on kernel {s}: {s} (errno {d})", .{ release, errnoName(e), @backingInt(e) }),
        }
        return if (kind == error.KernelTooOld) error.IoUringSetupFailed else kind;
    }
    const cqe: ?linux.io_uring_cqe = if (ring.cq_ready() > 0) ring.copy_cqe() catch null else null;
    if (cqe == null or cqe.?.user_data != nop_tag or cqe.?.res != 0) {
        err("kernel {s}: io_uring_enter returned without the probe NOP's completion", .{release});
        return error.IoUringSetupFailed;
    }

    if (KernelVersion.parse(release)) |v| if (!v.atLeast(kernel_floor))
        warn("kernel {s} is older than the supported floor {d}.{d}: zl4 starts because its io_uring has every core kernel feature, but this kernel is not tested (ADR-0027)", .{ release, kernel_floor.major, kernel_floor.minor });
}

/// The first opcode `probe` lacks of those `needs` require: every core one,
/// then the zero-copy pair when `zerocopy_min` is on.
fn missingOp(probe: *const linux.io_uring_probe, needs: KernelNeeds) ?linux.IORING_OP {
    for (core_ops) |op| if (!probe.is_supported(op)) return op;
    if (needs.zero_copy) for (zero_copy_ops) |op| if (!probe.is_supported(op)) return op;
    return null;
}

/// What a refused `io_uring_register` or `io_uring_enter` means. EPERM and
/// EACCES are a policy (seccomp, a security module), ENOSYS a missing or
/// filtered syscall, EINVAL or EOPNOTSUPP an operation this kernel lacks;
/// anything else (ENOMEM, EINTR, ...) is reported with its errno.
fn classify(e: linux.E) KernelError {
    return switch (e) {
        .PERM, .ACCES => error.IoUringBlocked,
        .NOSYS => error.IoUringMissing,
        .INVAL, .OPNOTSUPP => error.KernelTooOld,
        else => error.IoUringSetupFailed,
    };
}

fn errnoName(e: linux.E) []const u8 {
    return std.enums.tagName(linux.E, e) orelse "an unnamed errno";
}

/// EPERM from `io_uring_setup`: `kernel.io_uring_disabled` (Linux 6.6+; RHEL
/// 9.3+ and 10 default it to 2) or, when that allows io_uring, a seccomp
/// profile or a security module.
fn explainBlocked(release: []const u8) void {
    switch (firstByte("/proc/sys/kernel/io_uring_disabled") orelse '0') {
        '2' => err("io_uring is disabled on this host (kernel.io_uring_disabled = 2, the RHEL 9.3+ and 10 default): set it to 0, e.g. sysctl -w kernel.io_uring_disabled=0", .{}),
        '1' => err("io_uring is limited to members of kernel.io_uring_group (kernel.io_uring_disabled = 1): run zl4 in that group, or set kernel.io_uring_disabled to 0", .{}),
        else => err("io_uring_setup was refused on kernel {s} although kernel.io_uring_disabled allows it, so a seccomp profile or a security module is blocking io_uring. Docker 25+, containerd 2.0+, CRI-O and Podman block it by default: run zl4 with a profile that allows io_uring_setup, io_uring_enter and io_uring_register; see \"Deployment\" in the README", .{release}),
    }
}

fn firstByte(path: [*:0]const u8) ?u8 {
    const rc = linux.openat(linux.AT.FDCWD, path, .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
    if (linux.errno(rc) != .SUCCESS) return null;
    const fd: fd_t = @intCast(rc);
    defer closeFd(fd);
    var b: [1]u8 = undefined;
    const n = linux.read(fd, &b, 1);
    if (linux.errno(n) != .SUCCESS or n != 1) return null;
    return b[0];
}

test "kernel releases parse to major.minor and compare against the floor" {
    const t = std.testing;
    try t.expectEqual(KernelVersion{ .major = 6, .minor = 12 }, KernelVersion.parse("6.12.115-generic").?);
    try t.expectEqual(KernelVersion{ .major = 7, .minor = 0 }, KernelVersion.parse("7.0.0-1017-azure").?);
    try t.expectEqual(KernelVersion{ .major = 5, .minor = 14 }, KernelVersion.parse("5.14.0-570.el9_6.x86_64").?);
    try t.expectEqual(KernelVersion{ .major = 6, .minor = 18 }, KernelVersion.parse("6.18.60").?);
    try t.expect(KernelVersion.parse("Linux") == null);
    try t.expect(KernelVersion.parse("6") == null);
    try t.expect(KernelVersion.parse("7.0.0-1017-azure").?.atLeast(kernel_floor));
    try t.expect(KernelVersion.parse("6.12.0-55.el10").?.atLeast(kernel_floor));
    try t.expect(!KernelVersion.parse("6.11.9").?.atLeast(kernel_floor));
    try t.expect(!KernelVersion.parse("5.14.0-570.el9_6.x86_64").?.atLeast(kernel_floor));
}

test "a probe lacks the zero-copy opcodes only when zerocopy_min needs them" {
    const t = std.testing;
    var probe = std.mem.zeroInit(linux.io_uring_probe, .{});
    probe.last_op = .SENDMSG_ZC;
    probe.ops_len = @backingInt(linux.IORING_OP.SENDMSG_ZC) + 1;
    for (core_ops) |op| probe.ops[@backingInt(op)].flags = linux.IO_URING_OP_SUPPORTED;

    // Neither zero-copy opcode: only a configuration with zerocopy_min cares.
    try t.expectEqual(@as(?linux.IORING_OP, null), missingOp(&probe, .{}));
    try t.expectEqual(@as(?linux.IORING_OP, .SEND_ZC), missingOp(&probe, .{ .zero_copy = true }));
    // SEND_ZC alone is not enough: multi-buffer chains go SENDMSG_ZC.
    probe.ops[@backingInt(linux.IORING_OP.SEND_ZC)].flags = linux.IO_URING_OP_SUPPORTED;
    try t.expectEqual(@as(?linux.IORING_OP, .SENDMSG_ZC), missingOp(&probe, .{ .zero_copy = true }));
    probe.ops[@backingInt(linux.IORING_OP.SENDMSG_ZC)].flags = linux.IO_URING_OP_SUPPORTED;
    try t.expectEqual(@as(?linux.IORING_OP, null), missingOp(&probe, .{ .zero_copy = true }));
    // A missing core opcode is reported whatever the configuration needs.
    probe.ops[@backingInt(linux.IORING_OP.RECV)].flags = 0;
    try t.expectEqual(@as(?linux.IORING_OP, .RECV), missingOp(&probe, .{}));
    try t.expectEqual(@as(?linux.IORING_OP, .RECV), missingOp(&probe, .{ .zero_copy = true }));
}

test "a refused io_uring_register or io_uring_enter keeps its cause" {
    const t = std.testing;
    try t.expectEqual(error.IoUringBlocked, classify(.PERM));
    try t.expectEqual(error.IoUringBlocked, classify(.ACCES));
    try t.expectEqual(error.IoUringMissing, classify(.NOSYS));
    try t.expectEqual(error.KernelTooOld, classify(.INVAL));
    try t.expectEqual(error.IoUringSetupFailed, classify(.NOMEM));
    try t.expectEqual(error.IoUringSetupFailed, classify(.INTR));
}

test "the test kernel has every core kernel feature, and zero-copy" {
    if (@import("builtin").target.os.tag != .linux) return error.SkipZigTest;
    checkKernel(.{ .zero_copy = true }) catch |e| switch (e) {
        // Consistent with the ring fixtures: no io_uring here at all.
        error.IoUringBlocked, error.IoUringMissing => return error.SkipZigTest,
        else => return e,
    };
}

/// Runs `checkKernel` in a child whose seccomp filter answers EPERM to one
/// io_uring syscall, and requires the check to refuse with `IoUringBlocked`.
/// The filter cannot be lifted once installed, hence the child.
fn expectBlockedUnderSeccomp(denied: linux.SYS) !void {
    if (@import("builtin").target.os.tag != .linux) return error.SkipZigTest;
    // Classic BPF, as seccomp takes it: load the syscall number, compare,
    // return EPERM for the denied one and allow everything else.
    const BPF_JMP_JEQ_K: u16 = 0x15;
    const BPF_RET_K: u16 = 0x06;
    const filter = [_]SockFilter{
        .{ .code = BPF_LD_W_ABS, .jt = 0, .jf = 0, .k = @offsetOf(linux.SECCOMP.data, "nr") },
        .{ .code = BPF_JMP_JEQ_K, .jt = 0, .jf = 1, .k = @intCast(@backingInt(denied)) },
        .{ .code = BPF_RET_K, .jt = 0, .jf = 0, .k = linux.SECCOMP.RET.ERRNO | @as(u32, @backingInt(linux.E.PERM)) },
        .{ .code = BPF_RET_K, .jt = 0, .jf = 0, .k = linux.SECCOMP.RET.ALLOW },
    };
    const prog = SockFprog{ .len = filter.len, .filter = &filter };

    const pid_rc = linux.fork();
    if (linux.errno(pid_rc) != .SUCCESS) return error.SkipZigTest;
    if (pid_rc == 0) {
        const code: i32 = code: {
            if (linux.errno(linux.prctl(@backingInt(linux.PR.SET_NO_NEW_PRIVS), 1, 0, 0, 0)) != .SUCCESS) break :code 10;
            if (linux.errno(linux.seccomp(linux.SECCOMP.SET_MODE_FILTER, 0, &prog)) != .SUCCESS) break :code 11;
            checkKernel(.{}) catch |e| break :code if (e == error.IoUringBlocked) 0 else 12;
            break :code 13;
        };
        linux.exit_group(code);
    }
    var status: i32 = undefined;
    if (linux.errno(linux.waitpid(@intCast(pid_rc), &status, 0)) != .SUCCESS) return error.TestUnexpectedResult;
    const st: u32 = @bitCast(status);
    if (!linux.W.IFEXITED(st)) return error.TestUnexpectedResult;
    switch (linux.W.EXITSTATUS(st)) {
        0 => {},
        10, 11 => return error.SkipZigTest, // no seccomp here
        12 => return error.TestUnexpectedResult, // refused, but not as blocked
        else => return error.TestUnexpectedResult, // passed despite the filter
    }
}

test "a seccomp filter on io_uring_setup is refused as blocked" {
    try expectBlockedUnderSeccomp(.io_uring_setup);
}

test "a seccomp filter on io_uring_register is refused as blocked, not as an old kernel" {
    try expectBlockedUnderSeccomp(.io_uring_register);
}

test "a seccomp filter on io_uring_enter is refused before any worker starts" {
    try expectBlockedUnderSeccomp(.io_uring_enter);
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

// ---------------------------------------------------------------------------
// io_uring NAPI busy polling
// ---------------------------------------------------------------------------

/// `IORING_REGISTER_NAPI` (Linux 6.9+). Once registered, a wait on the ring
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
/// EINVAL from a kernel before 6.9 or an IOPOLL ring; EOPNOTSUPP from a kernel
/// built without CONFIG_NET_RX_BUSY_POLL (the stubs in io_uring/napi.h). One
/// quirk the test below leans on: the call writes the ring's PREVIOUS setting
/// back into the struct it was given.
pub fn registerNapi(ring_fd: fd_t, usecs: u32, prefer: bool) Error!void {
    var napi = std.mem.zeroes(linux.io_uring_napi);
    napi.busy_poll_to = usecs;
    napi.prefer_busy_poll = @intFromBool(prefer);
    return check("io_uring_register(NAPI)", linux.io_uring_register(ring_fd, .REGISTER_NAPI, &napi, 1));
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
const NAPI_TRACKING_STATIC: u32 = 1; // IO_URING_NAPI_TRACKING_STATIC

/// `IO_URING_NAPI_TRACKING_STATIC` (Linux 6.13): same registration as
/// `registerNapi`, but the kernel stops learning ids from poll arms — the
/// application owns the list via `napiStaticAddId`. The busy-poll loop is
/// identical in both modes (`io_napi_busy_loop`, io_uring/napi.c, v6.13);
/// what static removes is the per-event `io_napi_add` bookkeeping and the
/// 60 s stale scan. EINVAL from any pre-6.13 kernel (the mode lands in a
/// must-be-zero byte there).
pub fn registerNapiStatic(ring_fd: fd_t, usecs: u32, prefer: bool) Error!void {
    var napi = io_uring_napi_613{
        .busy_poll_to = usecs,
        .prefer_busy_poll = @intFromBool(prefer),
        .opcode = NAPI_REGISTER_OP,
        .op_param = NAPI_TRACKING_STATIC,
    };
    return check("io_uring_register(NAPI static)", linux.io_uring_register(ring_fd, .REGISTER_NAPI, &napi, 1));
}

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
    try registerNapi(ring.fd, 50, true);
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
