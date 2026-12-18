// Appended to the end of src/udp.zig in copies under /tmp/explore-149b/demo*.
// The last test needs `const ring_entries = 8;` in Relay (demo_small only).

// explore-149b: a [::] listener whose buffers all held an IPv4 datagram's
// control data (IPV6_PKTINFO then IP_PKTINFO, 68 bytes) then takes an IPv6
// datagram (36 bytes of control, 40 reported). The bytes past what the kernel
// reported must not be read: the session must name ::1, not the stale IPv4.
test "explore149b stale control bytes are never read" {
    try Relay.inChildOn(.any6_from_v4, 60_000, staleControl);
}

fn staleControl(r: *Relay) !void {
    r.w.armListener(0);
    var i: usize = 0;
    while (i < 70) : (i += 1) {
        try std.testing.expectEqual(@as(usize, 2), linux.write(r.client, "v4", 2));
        _ = try r.run(5);
    }
    const c6 = try sys.makeUpstreamSocket(sys.Addr.AF_INET6, false, .{});
    var to6 = try sys.Addr.parse("[::1]:0");
    to6.port = r.to.port;
    try Relay.sendTo(c6, to6, "v6");
    _ = try r.run(30);
    const want = pktinfo.Source.v6((try sys.Addr.parse("[::1]:1")).ip, 0);
    var v6_named: usize = 0;
    var open: usize = 0;
    for (r.w.sessions.items) |*s| {
        if (s.state != .open) continue;
        open += 1;
        if (s.from.eql(&want)) v6_named += 1;
    }
    std.debug.print("explore149b: open sessions={d} named ::1={d} dropped={d}\n", .{ open, v6_named, r.stats.udp_dropped.get() });
    try std.testing.expectEqual(@as(usize, 2), open);
    try std.testing.expectEqual(@as(usize, 1), v6_named);
}

// explore-149b: a named session, once closed, is in no bucket's chain.
test "explore149b a closed named session leaves the flow table" {
    try Relay.inChildOn(.any4, 60_000, closedLeavesTable);
}

fn closedLeavesTable(r: *Relay) !void {
    _ = try r.open();
    const s = try r.session();
    try std.testing.expect(s.from.named());
    const si: u32 = @intCast((@intFromPtr(s) - @intFromPtr(r.w.sessions.items.ptr)) / @sizeOf(Session));
    closeSession(&r.w, si);
    try r.settle();
    for (r.w.buckets) |head| {
        var idx = head;
        while (idx != NIL) : (idx = r.w.sessions.at(idx).hash_next) {
            try std.testing.expect(idx != si);
        }
    }
}


// explore-149b: an 8-entry ring, 200 named replies dispatched in batches: the
// queue fills, `reserve` submits early, and the ring wraps many times while
// headers beside the entries are rewritten. Every reply must arrive intact,
// in order, from the address the client connected to (the client is connected
// to 127.0.0.2, so a wrong source is dropped by its kernel).
test "explore149b small ring wraps under named replies" {
    try Relay.inChildOn(.any4, 60_000, smallRingWraps);
}

fn smallRingWraps(r: *Relay) !void {
    try std.testing.expectEqual(@as(usize, 8), r.w.ring.sq.sqes.len);
    try sys.setOpt(r.client, linux.SOL.SOCKET, linux.SO.RCVBUFFORCE, 8 << 20);
    const peer = try r.open();
    var text: [64]u8 = undefined;
    var sent: usize = 0;
    var round: usize = 0;
    while (round < 5) : (round += 1) {
        for (0..40) |_| {
            const msg = try std.fmt.bufPrint(&text, "reply {d:0>6} {s}", .{ sent, "xxxxxxxxxxxxxxxxxxxx" });
            try r.answer(&peer, msg);
            sent += 1;
        }
        var cqes: [64]linux.io_uring_cqe = undefined;
        const got = try r.collect(100, &cqes);
        r.w.dispatchBatch(got);
        try r.settle();
    }
    var buf: [64]u8 = undefined;
    var i: usize = 0;
    while (i < sent) : (i += 1) {
        const n = (try Relay.receiveOne(r.client, 1000, &buf)) orelse {
            std.debug.print("explore149b: only {d} of {d} arrived\n", .{ i, sent });
            return error.TestUnexpectedResult;
        };
        const want = try std.fmt.bufPrint(&text, "reply {d:0>6} {s}", .{ i, "xxxxxxxxxxxxxxxxxxxx" });
        try std.testing.expectEqualStrings(want, buf[0..n]);
    }
    std.debug.print("explore149b: {d} replies in order; sq_full={d} sqes={d} io_errors={d} dropped={d}\n", .{ sent, r.stats.sq_full.get(), r.stats.sqes.get(), r.stats.io_errors.get(), r.stats.udp_dropped.get() });
    try std.testing.expectEqual(@as(u64, 0), r.stats.io_errors.get());
}
