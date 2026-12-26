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
//! Adapted from #164 (a71671e, as held at 293dd2f); its wildcard ADR-0029
//! records the kernel observations behind these rules.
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
        if (proto != .udp) return .bound;
        if (addr.mappedV4()) |v4| {
            // IPv4-only coverage (#174), but an IPv6 socket and cmsg ABI.
            return if (std.mem.allEqual(u8, &v4, 0)) .any6 else .bound;
        }
        if (!addr.isUnspecified()) return .bound;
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
