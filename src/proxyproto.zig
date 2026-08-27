//! proxyproto.zig — HAProxy PROXY protocol header emission.
//!
//! A layer 4 proxy hides the client address from the backend; PROXY protocol
//! is the standard way to hand it back. v2 (binary) is preferred: fixed size,
//! trivially parsed, and unambiguous for UDP.

const std = @import("std");
const sys = @import("sys.zig");
const Addr = sys.Addr;

pub const MAX_LEN = 108;

const SIG_V2 = [_]u8{ 0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A };

pub const Version = enum { v1, v2 };
pub const Transport = enum { stream, dgram };

/// Writes a header describing `src -> dst` into `buf` (which must be at least
/// `MAX_LEN` bytes) and returns the written slice.
pub fn encode(
    buf: []u8,
    version: Version,
    transport: Transport,
    src: Addr,
    dst: Addr,
) []const u8 {
    std.debug.assert(buf.len >= MAX_LEN);
    return switch (version) {
        .v2 => encodeV2(buf, transport, src, dst),
        .v1 => encodeV1(buf, src, dst),
    };
}

fn encodeV2(buf: []u8, transport: Transport, src: Addr, dst: Addr) []const u8 {
    @memcpy(buf[0..12], &SIG_V2);
    buf[12] = 0x21; // version 2, command PROXY

    // Fall back to LOCAL when the families do not match: the receiver must not
    // be told a v4 source reached a v6 destination.
    const v6 = src.family == Addr.AF_INET6;
    if (src.family == 0 or src.family != dst.family) {
        buf[12] = 0x20; // version 2, command LOCAL
        buf[13] = 0x00;
        std.mem.writeInt(u16, buf[14..16], 0, .big);
        return buf[0..16];
    }

    buf[13] = (if (v6) @as(u8, 0x20) else @as(u8, 0x10)) |
        (if (transport == .stream) @as(u8, 0x1) else @as(u8, 0x2));

    const alen: usize = if (v6) 16 else 4;
    const body: u16 = @intCast(alen * 2 + 4);
    std.mem.writeInt(u16, buf[14..16], body, .big);

    var p: usize = 16;
    @memcpy(buf[p..][0..alen], src.ip[0..alen]);
    p += alen;
    @memcpy(buf[p..][0..alen], dst.ip[0..alen]);
    p += alen;
    std.mem.writeInt(u16, buf[p..][0..2], src.port, .big);
    p += 2;
    std.mem.writeInt(u16, buf[p..][0..2], dst.port, .big);
    p += 2;
    return buf[0..p];
}

fn encodeV1(buf: []u8, src: Addr, dst: Addr) []const u8 {
    if (src.family == 0 or src.family != dst.family) {
        const unknown = "PROXY UNKNOWN\r\n";
        @memcpy(buf[0..unknown.len], unknown);
        return buf[0..unknown.len];
    }
    var sb: [64]u8 = undefined;
    var db: [64]u8 = undefined;
    const st = src.str(&sb);
    const dt = dst.str(&db);
    // str() renders host:port; v1 wants them separated, so trim the port off.
    const s_host = trimPort(st, src.family == Addr.AF_INET6);
    const d_host = trimPort(dt, dst.family == Addr.AF_INET6);
    const proto = if (src.family == Addr.AF_INET6) "TCP6" else "TCP4";
    const out = std.fmt.bufPrint(buf, "PROXY {s} {s} {s} {d} {d}\r\n", .{
        proto, s_host, d_host, src.port, dst.port,
    }) catch buf[0..0];
    return out;
}

fn trimPort(text: []const u8, v6: bool) []const u8 {
    if (v6) {
        const close = std.mem.indexOfScalar(u8, text, ']') orelse return text;
        return text[1..close];
    }
    const colon = std.mem.lastIndexOfScalar(u8, text, ':') orelse return text;
    return text[0..colon];
}

// ---------------------------------------------------------------------------
// tests
// ---------------------------------------------------------------------------

test "v2 ipv4 header" {
    var buf: [MAX_LEN]u8 = undefined;
    const src = try Addr.parse("192.168.0.1:56324");
    const dst = try Addr.parse("10.0.0.7:443");
    const out = encode(&buf, .v2, .stream, src, dst);
    try std.testing.expectEqual(@as(usize, 28), out.len);
    try std.testing.expectEqualSlices(u8, &SIG_V2, out[0..12]);
    try std.testing.expectEqual(@as(u8, 0x21), out[12]);
    try std.testing.expectEqual(@as(u8, 0x11), out[13]);
    try std.testing.expectEqual(@as(u16, 12), std.mem.readInt(u16, out[14..16], .big));
    try std.testing.expectEqualSlices(u8, &.{ 192, 168, 0, 1 }, out[16..20]);
    try std.testing.expectEqualSlices(u8, &.{ 10, 0, 0, 7 }, out[20..24]);
    try std.testing.expectEqual(@as(u16, 56324), std.mem.readInt(u16, out[24..26], .big));
    try std.testing.expectEqual(@as(u16, 443), std.mem.readInt(u16, out[26..28], .big));
}

test "v2 ipv6 udp header" {
    var buf: [MAX_LEN]u8 = undefined;
    const src = try Addr.parse("[2001:db8::1]:5300");
    const dst = try Addr.parse("[2001:db8::2]:53");
    const out = encode(&buf, .v2, .dgram, src, dst);
    try std.testing.expectEqual(@as(usize, 52), out.len);
    try std.testing.expectEqual(@as(u8, 0x22), out[13]);
}

test "v1 header text" {
    var buf: [MAX_LEN]u8 = undefined;
    const src = try Addr.parse("192.168.0.1:56324");
    const dst = try Addr.parse("10.0.0.7:443");
    const out = encode(&buf, .v1, .stream, src, dst);
    try std.testing.expectEqualStrings("PROXY TCP4 192.168.0.1 10.0.0.7 56324 443\r\n", out);
}

test "mismatched families degrade to LOCAL" {
    var buf: [MAX_LEN]u8 = undefined;
    const src = try Addr.parse("192.168.0.1:1");
    const dst = try Addr.parse("[::1]:2");
    const out = encode(&buf, .v2, .stream, src, dst);
    try std.testing.expectEqual(@as(usize, 16), out.len);
    try std.testing.expectEqual(@as(u8, 0x20), out[12]);
}
