//! pktinfo.zig — where a datagram was sent, and how its reply says so.
//!
//! A UDP socket bound to one address answers from that address. A socket bound
//! to the wildcard takes datagrams for every address the host has, and the
//! kernel picks each reply's source from the route back to the client. That is
//! the address the client sent to only by coincidence: a second address on the
//! interface, an address on another interface, a prefix routed to the host,
//! and in IPv6 whichever of two addresses the kernel does not prefer, were all
//! answered from somewhere else, and a client that connected its socket never
//! saw the reply (#149).
//!
//! So a wildcard listener asks the kernel where each datagram was sent
//! (`IP_PKTINFO`, `IPV6_RECVPKTINFO`). The answer is the second half of a
//! session's key, and every reply of that session names it as its source with
//! one control message (`Source`). Four rules decide what is named; each one
//! is a way the obvious implementation loses replies that arrive today
//! (ADR-0029 has the run behind each):
//!
//! - **The address, not the interface.** The interface index is left zero, so
//!   the route chooses where the reply leaves. Echoing the arrival interface
//!   loses the reply whenever the route back leaves by another one.
//! - **Except for an IPv6 link-local address**, which names no host without
//!   its interface: there the arrival interface is kept, and is part of the
//!   key, because the same address can exist on two links.
//! - **Never a group.** A datagram sent to a broadcast or multicast address
//!   cannot be answered from it. The kernel reports such a destination, and
//!   the session is left unnamed: its replies go out as they always have,
//!   from the address the route selects.
//! - **For IPv4, the kernel's verdict, not a guess.** `IP_PKTINFO` carries the
//!   header's destination and, beside it, the local address that received the
//!   datagram. The two differ exactly for a group destination, a subnet's
//!   broadcast address included, which no rule on the address alone can spot.
//!   An IPv6 socket that also takes IPv4 reports only the header's
//!   destination, so it asks for `IP_PKTINFO` as well.

const std = @import("std");
const sys = @import("sys.zig");
const config = @import("config.zig");

const linux = sys.linux;

/// `struct cmsghdr`, then the data, padded to the alignment of `usize`.
const Cmsghdr = extern struct { len: usize, level: i32, type: i32 };
const HDR = @sizeOf(Cmsghdr);
/// `struct in_pktinfo`: the interface, the local address that received the
/// datagram (`ipi_spec_dst`), the header's destination (`ipi_addr`).
const V4_INFO = 12;
/// `struct in6_pktinfo`: the destination, then the interface.
const V6_INFO = 20;

const SOL_IP: i32 = linux.IPPROTO.IP;
const SOL_IPV6: i32 = linux.IPPROTO.IPV6;
const IP_PKTINFO: i32 = linux.IP.PKTINFO;
const IPV6_PKTINFO: i32 = linux.IPV6.PKTINFO;

inline fn cmsgLen(data: usize) usize {
    return HDR + data;
}

inline fn cmsgSpace(data: usize) usize {
    return std.mem.alignForward(usize, HDR + data, @alignOf(usize));
}

/// How a UDP listener learns where a datagram was sent.
pub const Reach = enum(u8) {
    /// Bound to one address: every datagram was sent to it, and the kernel
    /// answers from it. Nothing is asked and nothing is named.
    bound,
    /// Bound to `0.0.0.0`: `IP_PKTINFO`.
    any4,
    /// Bound to `[::]`: `IPV6_PKTINFO`, and `IP_PKTINFO` for the IPv4
    /// datagrams such a socket also takes. `[::ffff:0.0.0.0]` too, which
    /// takes nothing else.
    any6,

    pub fn of(proto: config.Proto, addr: sys.Addr) Reach {
        if (proto != .udp or !addr.isUnspecified()) return .bound;
        return if (addr.isV4()) .any4 else .any6;
    }

    /// Bytes of control data the listener's receive reserves in every buffer,
    /// ahead of the payload: what the kernel writes for one datagram, and not
    /// a byte more. The last message needs no padding after it.
    pub fn controlRoom(self: Reach) u32 {
        return switch (self) {
            .bound => 0,
            .any4 => @intCast(cmsgLen(V4_INFO)),
            // An IPv4 datagram brings both, IPV6_PKTINFO first.
            .any6 => @intCast(cmsgSpace(V6_INFO) + cmsgLen(V4_INFO)),
        };
    }

    /// Ask the kernel for each datagram's destination. Before the bind, so no
    /// datagram is queued without it. A refusal fails the listener: without
    /// the answer it would go back to replying from the wrong address, and
    /// say nothing.
    pub fn ask(self: Reach, fd: sys.fd_t) sys.Error!void {
        switch (self) {
            .bound => {},
            .any4 => try sys.setOpt(fd, sys.IPPROTO_IP, linux.IP.PKTINFO, 1),
            .any6 => {
                try sys.setOpt(fd, sys.IPPROTO_IPV6, linux.IPV6.RECVPKTINFO, 1);
                try sys.setOpt(fd, sys.IPPROTO_IP, linux.IP.PKTINFO, 1);
                // IPv6 refuses to send from an address no interface carries,
                // which is what every address in a prefix routed to the host
                // is (`ip -6 route add local <prefix> dev lo`); IPv4 accepts
                // those as they are. With this the reply to such an address
                // is sent from it, and one to an address the host has since
                // lost still leaves from that address.
                try sys.setOpt(fd, sys.IPPROTO_IP, sys.IP_FREEBIND, 1);
            },
        }
    }
};

/// The source address of a session's replies, kept as the control message
/// that names it: `IP_PKTINFO` on an IPv4 socket, `IPV6_PKTINFO` on an IPv6
/// one (which takes an IPv4-mapped address for an IPv4 client). All zero when
/// there is nothing to name: the kernel then picks, as it does on a listener
/// bound to one address.
///
/// It is handed to `sendmsg` as it lies here, and that is why it lives in the
/// session and not beside the submission: io_uring reads a send's control
/// message again each time it retries the send, and a reply that had to wait
/// for room in the socket's send buffer is retried long after its submission.
pub const Source = extern struct {
    bytes: [SIZE]u8 align(4) = @splat(0),

    /// One `IPV6_PKTINFO` message, the longer of the two. The kernel keeps
    /// this many bytes of control on its stack (`____sys_sendmsg`) and
    /// allocates for more, which is why `control` is the message's exact
    /// length and never its padded size.
    pub const SIZE = HDR + V6_INFO;

    const DATA = HDR;

    pub fn named(self: *const Source) bool {
        return self.len() != 0;
    }

    inline fn len(self: *const Source) usize {
        return std.mem.readInt(usize, self.bytes[0..@sizeOf(usize)], .native);
    }

    /// The control message, to be read by the kernel where it lies.
    pub fn control(self: *const Source) []const u8 {
        return self.bytes[0..self.len()];
    }

    pub fn eql(a: *const Source, b: *const Source) bool {
        return std.mem.eql(u8, &a.bytes, &b.bytes);
    }

    /// Folded into the flow table's hash with the client's address. Left out,
    /// one client address sending to every address of a routed prefix would
    /// put all of its sessions in one bucket.
    pub fn hash(self: *const Source) u64 {
        if (!self.named()) return 0;
        const lo = std.mem.readInt(u64, self.bytes[DATA..][0..8], .native);
        const hi = std.mem.readInt(u64, self.bytes[DATA + 8 ..][0..8], .native);
        const tail = std.mem.readInt(u32, self.bytes[DATA + 16 ..][0..4], .native);
        var h = (lo ^ 0x9E3779B97F4A7C15) *% 0xbf58476d1ce4e5b9;
        h = (h ^ hi ^ (h >> 29)) *% 0x94d049bb133111eb;
        return h ^ tail ^ (h >> 32);
    }

    fn header(self: *Source, data: usize, level: i32, typ: i32) void {
        std.mem.writeInt(usize, self.bytes[0..@sizeOf(usize)], cmsgLen(data), .native);
        std.mem.writeInt(i32, self.bytes[@sizeOf(usize)..][0..4], level, .native);
        std.mem.writeInt(i32, self.bytes[@sizeOf(usize) + 4 ..][0..4], typ, .native);
    }

    /// `IP_PKTINFO` with `ipi_spec_dst`, the field the kernel reads the
    /// source from. The interface and `ipi_addr` stay zero.
    pub fn v4(addr: [4]u8) Source {
        var s: Source = .{};
        s.header(V4_INFO, SOL_IP, IP_PKTINFO);
        s.bytes[DATA + 4 ..][0..4].* = addr;
        return s;
    }

    /// `IPV6_PKTINFO`. `ifindex` is zero unless the address is link-local.
    pub fn v6(addr: [16]u8, ifindex: u32) Source {
        var s: Source = .{};
        s.header(V6_INFO, SOL_IPV6, IPV6_PKTINFO);
        s.bytes[DATA..][0..16].* = addr;
        std.mem.writeInt(u32, s.bytes[DATA + 16 ..][0..4], ifindex, .native);
        return s;
    }

    fn v4Mapped(addr: [4]u8) Source {
        return v6(mapped(addr), 0);
    }

    /// What a datagram's replies must name, from the control data the kernel
    /// wrote for it on a listener that asked (`Reach.ask`). Null when the
    /// kernel did not say where the datagram was sent: the caller drops it,
    /// because answering from a guessed address is the defect this exists to
    /// remove.
    pub fn learn(reach: Reach, ctl: []const u8) ?Source {
        var info4: ?[]const u8 = null;
        var info6: ?[]const u8 = null;
        // The buffer starts wherever the receive header and the client's
        // address ended: every field is read where it lies, unaligned.
        var off: usize = 0;
        while (ctl.len - off >= HDR) {
            const at = ctl[off..];
            const mlen = std.mem.readInt(usize, at[0..@sizeOf(usize)], .native);
            if (mlen < HDR or mlen > at.len) break;
            const level = std.mem.readInt(i32, at[@sizeOf(usize)..][0..4], .native);
            const typ = std.mem.readInt(i32, at[@sizeOf(usize) + 4 ..][0..4], .native);
            const data = at[HDR..mlen];
            if (level == SOL_IP and typ == IP_PKTINFO and data.len >= V4_INFO) info4 = data;
            if (level == SOL_IPV6 and typ == IPV6_PKTINFO and data.len >= V6_INFO) info6 = data;
            off += @min(cmsgSpace(mlen - HDR), at.len);
        }

        if (info4) |d| {
            // An IPv4 datagram, on either kind of socket. The address that
            // received it and the header's destination are the same address
            // unless the destination was a group.
            const spec_dst = d[4..8].*;
            const dst = d[8..12].*;
            if (!std.mem.eql(u8, &spec_dst, &dst)) return .{};
            return if (reach == .any4) v4(dst) else v4Mapped(dst);
        }
        if (reach != .any6) return null;
        const d = info6 orelse return null;
        const dst = d[0..16].*;
        // An IPv4 datagram whose IPv4 message is missing: only the header's
        // destination is known, which may be a subnet's broadcast address.
        if (std.mem.eql(u8, dst[0..12], &mapped_prefix)) return null;
        if (dst[0] == 0xff) return .{}; // multicast
        const link_local = dst[0] == 0xfe and dst[1] & 0xc0 == 0x80;
        return v6(dst, if (link_local) std.mem.readInt(u32, d[16..20], .native) else 0);
    }
};

const mapped_prefix = [12]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff };

/// `::ffff:a.b.c.d`, the form an IPv6 socket gives an IPv4 address.
fn mapped(addr: [4]u8) [16]u8 {
    var out: [16]u8 = undefined;
    out[0..12].* = mapped_prefix;
    out[12..16].* = addr;
    return out;
}

// ---------------------------------------------------------------------------
// tests
// ---------------------------------------------------------------------------

const t = std.testing;

/// Control data as the kernel lays it out: each message padded, except that
/// the last may end at its own length.
const Wire = struct {
    buf: [128]u8 = undefined,
    n: usize = 0,

    fn add(self: *Wire, level: i32, typ: i32, data: []const u8) *Wire {
        self.n = std.mem.alignForward(usize, self.n, @alignOf(usize));
        const h: Cmsghdr = .{ .len = cmsgLen(data.len), .level = level, .type = typ };
        @memcpy(self.buf[self.n..][0..HDR], std.mem.asBytes(&h));
        @memcpy(self.buf[self.n + HDR ..][0..data.len], data);
        self.n += HDR + data.len;
        return self;
    }

    fn v4info(self: *Wire, ifindex: u32, spec_dst: [4]u8, dst: [4]u8) *Wire {
        var d: [V4_INFO]u8 = undefined;
        std.mem.writeInt(u32, d[0..4], ifindex, .native);
        d[4..8].* = spec_dst;
        d[8..12].* = dst;
        return self.add(SOL_IP, IP_PKTINFO, &d);
    }

    fn v6info(self: *Wire, dst: [16]u8, ifindex: u32) *Wire {
        var d: [V6_INFO]u8 = undefined;
        d[0..16].* = dst;
        std.mem.writeInt(u32, d[16..20], ifindex, .native);
        return self.add(SOL_IPV6, IPV6_PKTINFO, &d);
    }

    fn bytes(self: *const Wire) []const u8 {
        return self.buf[0..self.n];
    }
};

fn ip6(comptime text: []const u8) [16]u8 {
    return (sys.Addr.parse("[" ++ text ++ "]:1") catch unreachable).ip;
}

test "the control messages match the kernel ABI, and one of either kind fits the kernel's stack" {
    try t.expectEqual(@as(usize, 16), HDR);
    try t.expectEqual(@as(usize, 28), cmsgLen(V4_INFO));
    try t.expectEqual(@as(usize, 36), cmsgLen(V6_INFO));
    // net/socket.c, ____sys_sendmsg: `ctl[sizeof(struct cmsghdr) + 20]`.
    try t.expectEqual(@as(usize, 36), Source.SIZE);
    try t.expectEqual(@as(usize, 36), @sizeOf(Source));
    try t.expectEqual(@as(usize, 28), Source.v4(.{ 10, 9, 0, 100 }).control().len);
    try t.expectEqual(@as(usize, 36), Source.v6(ip6("fd00:9::100"), 0).control().len);
    try t.expectEqual(@as(usize, 0), (Source{}).control().len);

    try t.expectEqual(@as(u32, 0), Reach.bound.controlRoom());
    try t.expectEqual(@as(u32, 28), Reach.any4.controlRoom());
    try t.expectEqual(@as(u32, 68), Reach.any6.controlRoom());
}

test "only a UDP listener bound to the wildcard asks where its datagrams were sent" {
    const parse = sys.Addr.parse;
    try t.expectEqual(Reach.any4, Reach.of(.udp, try parse("0.0.0.0:53")));
    try t.expectEqual(Reach.any6, Reach.of(.udp, try parse("[::]:53")));
    try t.expectEqual(Reach.any6, Reach.of(.udp, try parse("[::ffff:0.0.0.0]:53")));
    try t.expectEqual(Reach.bound, Reach.of(.udp, try parse("[::ffff:10.9.0.100]:53")));
    try t.expectEqual(Reach.bound, Reach.of(.udp, try parse("10.9.0.100:53")));
    try t.expectEqual(Reach.bound, Reach.of(.udp, try parse("[fd00:9::100]:53")));
    try t.expectEqual(Reach.bound, Reach.of(.tcp, try parse("0.0.0.0:53")));
    try t.expectEqual(Reach.bound, Reach.of(.tcp, try parse("[::]:53")));
}

test "an IPv4 datagram is answered from the address it was sent to, whatever interface it came in on" {
    var w: Wire = .{};
    const got = Source.learn(.any4, w.v4info(7, .{ 10, 9, 0, 100 }, .{ 10, 9, 0, 100 }).bytes()).?;
    try t.expect(got.named());
    // ipi_ifindex 0, ipi_spec_dst the address, ipi_addr 0.
    const want = [_]u8{ 0, 0, 0, 0, 10, 9, 0, 100, 0, 0, 0, 0 };
    try t.expectEqualSlices(u8, &want, got.control()[HDR..]);
    try t.expect(got.eql(&Source.v4(.{ 10, 9, 0, 100 })));

    var other: Wire = .{};
    const second = Source.learn(.any4, other.v4info(7, .{ 10, 9, 0, 1 }, .{ 10, 9, 0, 1 }).bytes()).?;
    try t.expect(!got.eql(&second));
    try t.expect(got.hash() != second.hash());
}

test "a datagram sent to a broadcast or multicast address leaves its replies unnamed" {
    // What 6.12.115 reported for each (pktinfo_facts.py): the address that
    // received the datagram differs from the header's destination.
    for ([_][4]u8{ .{ 255, 255, 255, 255 }, .{ 10, 9, 0, 255 }, .{ 239, 1, 2, 3 } }) |dst| {
        var w: Wire = .{};
        const got = Source.learn(.any4, w.v4info(7, .{ 10, 9, 0, 1 }, dst).bytes()).?;
        try t.expect(!got.named());
        // The same on an IPv6 socket that takes IPv4.
        var w6: Wire = .{};
        const on6 = Source.learn(.any6, w6.v6info(mapped(dst), 7).v4info(7, .{ 10, 9, 0, 1 }, dst).bytes()).?;
        try t.expect(!on6.named());
    }
    var w: Wire = .{};
    const group = Source.learn(.any6, w.v6info(ip6("ff02::1234"), 7).bytes()).?;
    try t.expect(!group.named());
    try t.expect(group.eql(&Source{}));
    try t.expectEqual(@as(u64, 0), group.hash());
}

test "an IPv6 datagram is answered from its destination, with the interface only for a link-local one" {
    var w: Wire = .{};
    const global = Source.learn(.any6, w.v6info(ip6("fd00:9::100"), 7).bytes()).?;
    try t.expect(global.eql(&Source.v6(ip6("fd00:9::100"), 0)));

    var l1: Wire = .{};
    var l2: Wire = .{};
    const on7 = Source.learn(.any6, l1.v6info(ip6("fe80::1"), 7).bytes()).?;
    const on8 = Source.learn(.any6, l2.v6info(ip6("fe80::1"), 8).bytes()).?;
    try t.expect(on7.eql(&Source.v6(ip6("fe80::1"), 7)));
    // The same address on two links is two addresses.
    try t.expect(!on7.eql(&on8));
    try t.expect(on7.hash() != on8.hash());

    // Link-local is fe80::/10: its last address keeps the interface, and its
    // neighbours on either side, site-local and plain global, do not.
    for ([_]struct { []const u8, u32 }{ .{ "febf::1", 7 }, .{ "fec0::1", 0 }, .{ "fe7f::1", 0 }, .{ "fd80::1", 0 } }) |c| {
        var w2: Wire = .{};
        const addr = (try sys.Addr.parseIp(c[0])).ip;
        try t.expect(Source.learn(.any6, w2.v6info(addr, 7).bytes()).?.eql(&Source.v6(addr, c[1])));
    }
}

// The bytes `sendmsg` is handed, written out by hand: nothing here goes
// through the code that builds them. The kernel checks most of this itself
// on loopback (udp.zig's tests fail on a wrong header or address), but no
// loopback has a link-local address, so the interface index is checked
// nowhere else in this suite. Written in the wrong byte order, it passed
// every test and lost every reply to a link-local address.
test "a reply's control message is the kernel's struct, byte for byte" {
    const native = @import("builtin").cpu.arch.endian();
    const little = native == .little;

    // struct cmsghdr { size_t len; int level; int type; } and then
    // struct in_pktinfo { int ifindex; in_addr spec_dst; in_addr addr; }.
    const v4 = Source.v4(.{ 10, 9, 0, 100 });
    const want4 = if (little)
        [_]u8{ 28, 0, 0, 0, 0, 0, 0, 0 } ++ [_]u8{ 0, 0, 0, 0 } ++ [_]u8{ 8, 0, 0, 0 } ++
            [_]u8{ 0, 0, 0, 0, 10, 9, 0, 100, 0, 0, 0, 0 }
    else
        [_]u8{ 0, 0, 0, 0, 0, 0, 0, 28 } ++ [_]u8{ 0, 0, 0, 0 } ++ [_]u8{ 0, 0, 0, 8 } ++
            [_]u8{ 0, 0, 0, 0, 10, 9, 0, 100, 0, 0, 0, 0 };
    try t.expectEqualSlices(u8, &want4, v4.control());

    // struct in6_pktinfo { in6_addr addr; unsigned int ifindex; }, here
    // fe80::1 on interface 7. SOL_IPV6 is 41 and IPV6_PKTINFO 50.
    const v6 = Source.v6(ip6("fe80::1"), 7);
    const addr = [_]u8{ 0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
    const want6 = if (little)
        [_]u8{ 36, 0, 0, 0, 0, 0, 0, 0 } ++ [_]u8{ 41, 0, 0, 0 } ++ [_]u8{ 50, 0, 0, 0 } ++ addr ++ [_]u8{ 7, 0, 0, 0 }
    else
        [_]u8{ 0, 0, 0, 0, 0, 0, 0, 36 } ++ [_]u8{ 0, 0, 0, 41 } ++ [_]u8{ 0, 0, 0, 50 } ++ addr ++ [_]u8{ 0, 0, 0, 7 };
    try t.expectEqualSlices(u8, &want6, v6.control());

    // And read the same way: the index the kernel wrote is the index named.
    var w: Wire = .{};
    const learned = Source.learn(.any6, w.add(SOL_IPV6, IPV6_PKTINFO, &(addr ++ (if (little) [_]u8{ 7, 0, 0, 0 } else [_]u8{ 0, 0, 0, 7 }))).bytes()).?;
    try t.expectEqualSlices(u8, &want6, learned.control());
}

test "an IPv4 datagram on an IPv6 socket is answered from its IPv4 destination, mapped" {
    var w: Wire = .{};
    const dst = [4]u8{ 10, 9, 0, 100 };
    const got = Source.learn(.any6, w.v6info(mapped(dst), 7).v4info(7, dst, dst).bytes()).?;
    try t.expect(got.eql(&Source.v6(ip6("::ffff:10.9.0.100"), 0)));
    try t.expectEqual(@as(usize, 68), w.n);
}

test "control data that does not say where the datagram was sent is refused, not guessed from" {
    const dst = [4]u8{ 10, 9, 0, 100 };
    // Nothing at all, and a message of another kind.
    try t.expectEqual(@as(?Source, null), Source.learn(.any4, &.{}));
    try t.expectEqual(@as(?Source, null), Source.learn(.any6, &.{}));
    var w: Wire = .{};
    try t.expectEqual(@as(?Source, null), Source.learn(.any4, w.add(SOL_IP, 99, &dst).bytes()));
    // An IPv6 socket's IPv4 datagram with its IPv4 message cut off: what a
    // control area sized for one message returns (MSG_CTRUNC).
    var full: Wire = .{};
    const both = full.v6info(mapped(dst), 7).v4info(7, dst, dst).bytes();
    for ([_]usize{ 36, 40, 48, 56, 64, 67 }) |n| try t.expectEqual(@as(?Source, null), Source.learn(.any6, both[0..n]));
    try t.expect(Source.learn(.any6, both).?.named());
    // A message that claims more than there is, or less than a header.
    var lying: Wire = .{};
    const bytes = lying.v4info(7, dst, dst).bytes();
    var copy: [28]u8 = bytes[0..28].*;
    std.mem.writeInt(usize, copy[0..@sizeOf(usize)], 64, .native);
    try t.expectEqual(@as(?Source, null), Source.learn(.any4, &copy));
    std.mem.writeInt(usize, copy[0..@sizeOf(usize)], 8, .native);
    try t.expectEqual(@as(?Source, null), Source.learn(.any4, &copy));
    // An IPv6 message alone says nothing to an IPv4 socket.
    var six: Wire = .{};
    try t.expectEqual(@as(?Source, null), Source.learn(.any4, six.v6info(ip6("fd00:9::100"), 7).bytes()));
}

test "control data is read where it lies, at any offset" {
    const dst = [4]u8{ 10, 9, 0, 100 };
    var w: Wire = .{};
    const both = w.v6info(mapped(dst), 7).v4info(7, dst, dst).bytes();
    var shifted: [80]u8 align(8) = undefined;
    for (1..8) |shift| {
        @memcpy(shifted[shift..][0..both.len], both);
        const got = Source.learn(.any6, shifted[shift..][0..both.len]).?;
        try t.expect(got.eql(&Source.v6(ip6("::ffff:10.9.0.100"), 0)));
    }
}
