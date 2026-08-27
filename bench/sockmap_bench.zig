//! sockmap_bench.zig — is kernel-side splicing actually faster than relaying
//! through userspace?
//!
//! Identical sockets, identical data, identical direction. The only variable
//! is who moves the bytes:
//!
//!   user     a thread doing read(A) -> write(B)
//!   sockmap  an SK_SKB verdict program redirecting A's rx to B's tx
//!
//! One-way only. Bidirectional splicing needs per-connection pairing in the
//! BPF program, which is the actual project; this measures whether that
//! project is worth starting.

const std = @import("std");
const linux = std.os.linux;
const posix = std.posix;

const SYS_bpf = 321;
const BPF_MAP_CREATE = 0;
const BPF_MAP_UPDATE_ELEM = 2;
const BPF_PROG_LOAD = 5;
const BPF_PROG_ATTACH = 8;
const BPF_MAP_TYPE_SOCKMAP = 15;
const BPF_PROG_TYPE_SK_SKB = 14;
const BPF_SK_SKB_VERDICT = 38;
const BPF_PSEUDO_MAP_FD = 1;
const BPF_FUNC_sk_redirect_map = 52;

const Insn = packed struct { code: u8, dst: u4, src: u4, off: i16, imm: i32 };
fn insn(code: u8, dst: u4, src: u4, off: i16, imm: i32) Insn {
    return .{ .code = code, .dst = dst, .src = src, .off = off, .imm = imm };
}

fn out(comptime fmt: []const u8, args: anytype) void {
    var b: [2048]u8 = undefined;
    const s = std.fmt.bufPrint(&b, fmt ++ "\n", args) catch return;
    _ = linux.write(1, s.ptr, s.len);
}

fn bpf(cmd: u32, attr: *align(8) anyopaque, size: u32) isize {
    return @bitCast(linux.syscall3(@enumFromInt(SYS_bpf), cmd, @intFromPtr(attr), size));
}

fn nowNs() u64 {
    var ts: linux.timespec = undefined;
    _ = linux.clock_gettime(.MONOTONIC, &ts);
    return @as(u64, @intCast(ts.sec)) * 1_000_000_000 + @as(u64, @intCast(ts.nsec));
}

fn setupBpf(a: i32, b: i32) !void {
    var attr: [128]u8 align(8) = [_]u8{0} ** 128;
    std.mem.writeInt(u32, attr[0..4], BPF_MAP_TYPE_SOCKMAP, .little);
    std.mem.writeInt(u32, attr[4..8], 4, .little);
    std.mem.writeInt(u32, attr[8..12], 4, .little);
    std.mem.writeInt(u32, attr[12..16], 8, .little);
    const map_fd: i32 = @intCast(bpf(BPF_MAP_CREATE, &attr, 64));
    if (map_fd < 0) return error.MapCreate;

    var prog = [_]Insn{
        insn(0x18, 2, BPF_PSEUDO_MAP_FD, 0, map_fd),
        insn(0x00, 0, 0, 0, 0),
        insn(0xb7, 3, 0, 0, 1), // target slot 1
        insn(0xb7, 4, 0, 0, 0), // egress
        insn(0x85, 0, 0, 0, BPF_FUNC_sk_redirect_map),
        insn(0x95, 0, 0, 0, 0),
    };
    const license = "Dual BSD/GPL";
    @memset(&attr, 0);
    std.mem.writeInt(u32, attr[0..4], BPF_PROG_TYPE_SK_SKB, .little);
    std.mem.writeInt(u32, attr[4..8], @intCast(prog.len), .little);
    std.mem.writeInt(u64, attr[8..16], @intFromPtr(&prog), .little);
    std.mem.writeInt(u64, attr[16..24], @intFromPtr(license.ptr), .little);
    std.mem.writeInt(u32, attr[68..72], BPF_SK_SKB_VERDICT, .little);
    const prog_fd: i32 = @intCast(bpf(BPF_PROG_LOAD, &attr, 128));
    if (prog_fd < 0) return error.ProgLoad;

    @memset(&attr, 0);
    std.mem.writeInt(u32, attr[0..4], @intCast(map_fd), .little);
    std.mem.writeInt(u32, attr[4..8], @intCast(prog_fd), .little);
    std.mem.writeInt(u32, attr[8..12], BPF_SK_SKB_VERDICT, .little);
    if (bpf(BPF_PROG_ATTACH, &attr, 32) < 0) return error.Attach;

    for ([_]struct { k: u32, v: i32 }{ .{ .k = 0, .v = a }, .{ .k = 1, .v = b } }) |e| {
        var key = e.k;
        var val = e.v;
        @memset(&attr, 0);
        std.mem.writeInt(u32, attr[0..4], @intCast(map_fd), .little);
        std.mem.writeInt(u64, attr[8..16], @intFromPtr(&key), .little);
        std.mem.writeInt(u64, attr[16..24], @intFromPtr(&val), .little);
        if (bpf(BPF_MAP_UPDATE_ELEM, &attr, 40) < 0) return error.MapUpdate;
    }
}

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
    _ = linux.setsockopt(c, linux.IPPROTO.TCP, linux.TCP.NODELAY, @ptrCast(&one), 4);
    _ = linux.setsockopt(s, linux.IPPROTO.TCP, linux.TCP.NODELAY, @ptrCast(&one), 4);
    return .{ .client = c, .server = s };
}

var relay_stop: bool = false;

fn relayLoop(a: i32, b: i32) void {
    var buf: [64 * 1024]u8 = undefined;
    while (!@atomicLoad(bool, &relay_stop, .acquire)) {
        const r = linux.read(a, &buf, buf.len);
        if (linux.errno(r) != .SUCCESS or r == 0) {
            if (linux.errno(r) == .AGAIN) continue;
            return;
        }
        var off: usize = 0;
        while (off < r) {
            const w = linux.write(b, @as([*]const u8, &buf) + off, r - off);
            if (linux.errno(w) != .SUCCESS) return;
            off += w;
        }
    }
}

var received: u64 = 0;

fn readerLoop(d: i32, total: u64) void {
    var buf: [64 * 1024]u8 = undefined;
    var got: u64 = 0;
    while (got < total) {
        const r = linux.read(d, &buf, buf.len);
        if (linux.errno(r) != .SUCCESS or r == 0) break;
        got += r;
        @atomicStore(u64, &received, got, .release);
    }
    @atomicStore(u64, &received, got, .release);
}

pub fn main(init: std.process.Init.Minimal) u8 {
    var args = std.process.Args.Iterator.init(init.args);
    _ = args.skip();
    const mode = args.next() orelse "user";
    const mb = std.fmt.parseInt(u64, args.next() orelse "256", 10) catch 256;
    const chunk_kb = std.fmt.parseInt(usize, args.next() orelse "64", 10) catch 64;

    const use_bpf = std.mem.eql(u8, mode, "sockmap");
    const total = mb * 1024 * 1024;

    const p1 = tcpPair(19811) catch return 1;
    const p2 = tcpPair(19812) catch return 1;

    var relay: ?std.Thread = null;
    if (use_bpf) {
        setupBpf(p1.server, p2.server) catch |e| {
            out("bpf setup failed: {s}", .{@errorName(e)});
            return 1;
        };
    } else {
        relay = std.Thread.spawn(.{}, relayLoop, .{ p1.server, p2.server }) catch return 1;
    }

    const reader = std.Thread.spawn(.{}, readerLoop, .{ p2.client, total }) catch return 1;

    const chunk = std.heap.page_allocator.alloc(u8, chunk_kb * 1024) catch return 1;
    @memset(chunk, 'x');

    const t0 = nowNs();
    var sent: u64 = 0;
    while (sent < total) {
        const want = @min(chunk.len, total - sent);
        const w = linux.write(p1.client, chunk.ptr, want);
        if (linux.errno(w) != .SUCCESS) break;
        sent += w;
    }
    reader.join();
    const el = @as(f64, @floatFromInt(nowNs() - t0)) / 1e9;

    @atomicStore(bool, &relay_stop, true, .release);
    _ = linux.close(p1.client);
    if (relay) |t| {
        _ = linux.close(p1.server);
        t.detach();
    }

    const got = @atomicLoad(u64, &received, .acquire);
    out("{s:<8} chunk={d}k moved {d} MiB in {d:.3}s -> {d:.0} MB/s (received {d})", .{
        mode, chunk_kb, mb, el, @as(f64, @floatFromInt(got)) / el / 1e6, got,
    });
    return 0;
}
