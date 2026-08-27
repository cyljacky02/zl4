//! sockmap_probe.zig — does BPF sockmap splicing actually work here?
//!
//! Before touching zl4, prove the mechanism end to end with the smallest
//! possible test:
//!
//!   C <-> A          A and B are put in a sockmap
//!   D <-> B          an SK_SKB verdict program redirects A's rx to B's tx
//!
//! Write on C. If the bytes come out of D without any userspace relay, the
//! kernel spliced the two sockets and the technique is viable.
//!
//! Everything is raw syscalls: no libbpf, no clang, no BTF. The verdict
//! program is hand-assembled, which for six instructions is less work than
//! taking on a toolchain dependency.

const std = @import("std");
const linux = std.os.linux;
const posix = std.posix;

const SYS_bpf = 321;

// bpf() commands
const BPF_MAP_CREATE = 0;
const BPF_MAP_UPDATE_ELEM = 2;
const BPF_PROG_LOAD = 5;
const BPF_PROG_ATTACH = 8;

const BPF_MAP_TYPE_SOCKMAP = 15;
const BPF_PROG_TYPE_SK_SKB = 14;

// attach types
const BPF_SK_SKB_STREAM_VERDICT = 5;
const BPF_SK_SKB_VERDICT = 38; // verdict-only mode, no stream parser (5.13+)

const BPF_PSEUDO_MAP_FD = 1;
const BPF_FUNC_sk_redirect_map = 52;

const Insn = packed struct {
    code: u8,
    dst: u4,
    src: u4,
    off: i16,
    imm: i32,
};

fn insn(code: u8, dst: u4, src: u4, off: i16, imm: i32) Insn {
    return .{ .code = code, .dst = dst, .src = src, .off = off, .imm = imm };
}

fn out(comptime fmt: []const u8, args: anytype) void {
    var b: [4096]u8 = undefined;
    const s = std.fmt.bufPrint(&b, fmt ++ "\n", args) catch return;
    _ = linux.write(1, s.ptr, s.len);
}

fn bpf(cmd: u32, attr: *align(8) anyopaque, size: u32) isize {
    return @bitCast(linux.syscall3(@enumFromInt(SYS_bpf), cmd, @intFromPtr(attr), size));
}

fn errName(rc: isize) []const u8 {
    if (rc >= 0) return "SUCCESS";
    const e: linux.E = @enumFromInt(@as(u32, @intCast(-rc)));
    return @tagName(e);
}

// ---------------------------------------------------------------------------

fn createSockmap(entries: u32) !i32 {
    var attr: [64]u8 align(8) = [_]u8{0} ** 64;
    std.mem.writeInt(u32, attr[0..4], BPF_MAP_TYPE_SOCKMAP, .little); // map_type
    std.mem.writeInt(u32, attr[4..8], 4, .little); // key_size
    std.mem.writeInt(u32, attr[8..12], 4, .little); // value_size (fd)
    std.mem.writeInt(u32, attr[12..16], entries, .little); // max_entries
    const name = "zl4_splice";
    @memcpy(attr[28..][0..name.len], name);
    const rc = bpf(BPF_MAP_CREATE, &attr, 64);
    out("  BPF_MAP_CREATE(SOCKMAP) -> {d} ({s})", .{ rc, errName(rc) });
    if (rc < 0) return error.MapCreate;
    return @intCast(rc);
}

fn loadVerdict(map_fd: i32, attach_type: u32, log: []u8) !i32 {
    // r1 already holds the skb on entry.
    //   r2 = &sockmap
    //   r3 = 1            target slot
    //   r4 = 0            flags: 0 = egress (transmit out the peer socket)
    //   call sk_redirect_map
    //   exit
    var prog = [_]Insn{
        insn(0x18, 2, BPF_PSEUDO_MAP_FD, 0, map_fd), // ld_imm64 r2, map
        insn(0x00, 0, 0, 0, 0), //   (second half)
        insn(0xb7, 3, 0, 0, 1), // mov64 r3, 1
        insn(0xb7, 4, 0, 0, 0), // mov64 r4, 0
        insn(0x85, 0, 0, 0, BPF_FUNC_sk_redirect_map), // call
        insn(0x95, 0, 0, 0, 0), // exit
    };

    const license = "Dual BSD/GPL";
    var attr: [128]u8 align(8) = [_]u8{0} ** 128;
    std.mem.writeInt(u32, attr[0..4], BPF_PROG_TYPE_SK_SKB, .little);
    std.mem.writeInt(u32, attr[4..8], @intCast(prog.len), .little);
    std.mem.writeInt(u64, attr[8..16], @intFromPtr(&prog), .little);
    std.mem.writeInt(u64, attr[16..24], @intFromPtr(license.ptr), .little);
    std.mem.writeInt(u32, attr[24..28], 1, .little); // log_level
    std.mem.writeInt(u32, attr[28..32], @intCast(log.len), .little);
    std.mem.writeInt(u64, attr[32..40], @intFromPtr(log.ptr), .little);
    const pname = "zl4_verdict";
    @memcpy(attr[48..][0..pname.len], pname);
    std.mem.writeInt(u32, attr[68..72], attach_type, .little); // expected_attach_type

    const rc = bpf(BPF_PROG_LOAD, &attr, 128);
    out("  BPF_PROG_LOAD(SK_SKB, attach={d}) -> {d} ({s})", .{ attach_type, rc, errName(rc) });
    if (rc < 0) {
        const end = std.mem.indexOfScalar(u8, log, 0) orelse log.len;
        if (end > 0) out("  verifier log:\n{s}", .{log[0..@min(end, 1200)]});
        return error.ProgLoad;
    }
    return @intCast(rc);
}

fn attachProg(map_fd: i32, prog_fd: i32, attach_type: u32) !void {
    var attr: [32]u8 align(8) = [_]u8{0} ** 32;
    std.mem.writeInt(u32, attr[0..4], @intCast(map_fd), .little); // target_fd
    std.mem.writeInt(u32, attr[4..8], @intCast(prog_fd), .little); // attach_bpf_fd
    std.mem.writeInt(u32, attr[8..12], attach_type, .little);
    const rc = bpf(BPF_PROG_ATTACH, &attr, 32);
    out("  BPF_PROG_ATTACH(type={d}) -> {d} ({s})", .{ attach_type, rc, errName(rc) });
    if (rc < 0) return error.Attach;
}

fn addSock(map_fd: i32, slot: u32, sock: i32) !void {
    var key = slot;
    var val = sock;
    var attr: [40]u8 align(8) = [_]u8{0} ** 40;
    std.mem.writeInt(u32, attr[0..4], @intCast(map_fd), .little);
    std.mem.writeInt(u64, attr[8..16], @intFromPtr(&key), .little);
    std.mem.writeInt(u64, attr[16..24], @intFromPtr(&val), .little);
    std.mem.writeInt(u64, attr[24..32], 0, .little); // BPF_ANY
    const rc = bpf(BPF_MAP_UPDATE_ELEM, &attr, 40);
    out("  sockmap[{d}] = fd {d} -> {d} ({s})", .{ slot, sock, rc, errName(rc) });
    if (rc < 0) return error.MapUpdate;
}

// ---------------------------------------------------------------------------
// a connected TCP pair on loopback
// ---------------------------------------------------------------------------

const Pair = struct { client: i32, server: i32 };

fn tcpPair(port: u16) !Pair {
    const lfd: i32 = @intCast(linux.socket(linux.AF.INET, linux.SOCK.STREAM, 0));
    var one: i32 = 1;
    _ = linux.setsockopt(lfd, linux.SOL.SOCKET, linux.SO.REUSEADDR, @ptrCast(&one), 4);
    var sa = posix.sockaddr.in{
        .family = linux.AF.INET,
        .port = std.mem.nativeToBig(u16, port),
        .addr = std.mem.nativeToBig(u32, 0x7f000001),
        .zero = [_]u8{0} ** 8,
    };
    if (linux.errno(linux.bind(lfd, @ptrCast(&sa), @sizeOf(posix.sockaddr.in))) != .SUCCESS)
        return error.Bind;
    _ = linux.listen(lfd, 4);

    const c: i32 = @intCast(linux.socket(linux.AF.INET, linux.SOCK.STREAM, 0));
    if (linux.errno(linux.connect(c, @ptrCast(&sa), @sizeOf(posix.sockaddr.in))) != .SUCCESS)
        return error.Connect;
    const s: i32 = @intCast(linux.accept4(lfd, null, null, 0));
    _ = linux.close(lfd);
    return .{ .client = c, .server = s };
}

pub fn main(init: std.process.Init.Minimal) u8 {
    _ = init;
    out("sockmap splice feasibility probe", .{});

    const map_fd = createSockmap(64) catch return 1;

    var log: [16384]u8 = [_]u8{0} ** 16384;
    var attach_type: u32 = BPF_SK_SKB_VERDICT;
    var prog_fd = loadVerdict(map_fd, attach_type, &log) catch blk: {
        // Older kernels only accept the parser-paired STREAM_VERDICT type.
        out("  retrying with STREAM_VERDICT", .{});
        @memset(&log, 0);
        attach_type = BPF_SK_SKB_STREAM_VERDICT;
        break :blk loadVerdict(map_fd, attach_type, &log) catch return 1;
    };

    attachProg(map_fd, prog_fd, attach_type) catch {
        if (attach_type == BPF_SK_SKB_VERDICT) {
            out("  retrying attach as STREAM_VERDICT", .{});
            @memset(&log, 0);
            attach_type = BPF_SK_SKB_STREAM_VERDICT;
            prog_fd = loadVerdict(map_fd, attach_type, &log) catch return 1;
            attachProg(map_fd, prog_fd, attach_type) catch return 1;
        } else return 1;
    };

    const p1 = tcpPair(19801) catch |e| {
        out("  tcp pair 1 failed: {s}", .{@errorName(e)});
        return 1;
    };
    const p2 = tcpPair(19802) catch |e| {
        out("  tcp pair 2 failed: {s}", .{@errorName(e)});
        return 1;
    };

    // A (server side of pair 1) at slot 0, B (server side of pair 2) at slot 1.
    addSock(map_fd, 0, p1.server) catch return 1;
    addSock(map_fd, 1, p2.server) catch return 1;

    const msg = "spliced-by-the-kernel";
    _ = linux.write(p1.client, msg.ptr, msg.len);
    out("  wrote {d} bytes to C", .{msg.len});

    // No userspace relay anywhere: if this arrives, the kernel did it.
    var ts = linux.timespec{ .sec = 0, .nsec = 200 * 1000 * 1000 };
    var rem: linux.timespec = undefined;
    _ = linux.nanosleep(&ts, &rem);

    var buf: [256]u8 = undefined;
    const flags: u32 = 0x40; // MSG_DONTWAIT
    const r: isize = @bitCast(linux.recvfrom(p2.client, &buf, buf.len, flags, null, null));
    if (r > 0) {
        out("  D received {d} bytes: '{s}'", .{ r, buf[0..@intCast(r)] });
        if (std.mem.eql(u8, buf[0..@intCast(r)], msg)) {
            out("RESULT: sockmap splice WORKS (attach type {d})", .{attach_type});
            return 0;
        }
        out("RESULT: data arrived but did not match", .{});
        return 1;
    }
    out("  D recv -> {d} ({s})", .{ r, errName(r) });
    out("RESULT: no data redirected", .{});
    return 1;
}
