//! What one worker may spend looking for source ports for new UDP flows.
//!
//! An unbound datagram socket gets its port inside connect(2), and the kernel
//! finds it by walking its table of bound UDP sockets: under a microsecond
//! with most of the range free, tens of them with one port in a hundred left,
//! milliseconds to find that there is none. The worker makes that call itself,
//! so every flow it already has waits for it. With the range full, 400 new
//! flows a second took an established flow from thousands of exchanges a
//! second to ten.
//!
//! So a search is rested for: for some times as long as it took, new flows of
//! that family are refused without asking the kernel.
//!
//! - A search that found no port is rested for `REST_REFUSED` times its
//!   length: refusals take a ninth of the worker's time at most. The rest
//!   also says when to ask again: a port another program or another worker
//!   frees goes to the first flow that comes after it, `CAP_NS` times that
//!   (64 ms) at the longest.
//! - A search that found one, but took over `FREE_NS`, is rested for
//!   `REST_FOUND` times its length, a quarter of the worker's time at most,
//!   if the kernel found none within the last `SHORT_NS`. Ports that come
//!   back one by one would otherwise each cost nearly a whole search.
//!
//! Until the kernel itself has found no port, no flow is refused here: the
//! last free ports are searched for at whatever they cost, as each is had.
//!
//! Ports of the worker's own flows need no signal of their own. Were each
//! close to end a rest, a worker whose flows end as fast as new ones come
//! would search all the time; and as the rest goes on, freed ports collect
//! and the next searches are short.
//!
//! Per worker, like the time it bounds, and nothing is shared (ADR-0002). Per
//! address family, because with `net.ipv6.bindv6only` 1 a range that is full
//! for IPv4 is not for IPv6, and IPv6 sockets never fill it for IPv4. Not per
//! backend or local address: the kernel binds before it looks at either, so
//! a port held on any address is taken for all of them.
//!
//! TCP has the same search and the same harm: 1.7 ms to find no port on a
//! range of 28,232 (Linux 6.12), and 400 refused connects a second took an
//! established relay to a seventh of its rate. (Long before the end it is slow
//! for another reason, which `sys.searchEveryPort` removes.) But its ports are
//! taken per destination, and the ring makes the connect, where it cannot be
//! timed. So what is kept is which backends the last connect found no port
//! for, and those, however many, share one question every `CONNECT_REST_MS`.
//! A backend with ports left is never held for another's, and one that a port
//! is found for is asked freely again.

const std = @import("std");

/// Rest for this many times what a search took that found no port, or one.
pub const REST_REFUSED = 8;
pub const REST_FOUND = 3;
/// A search this short is not one: the port was found at once.
pub const FREE_NS = 20 * std.time.ns_per_us;
/// No search is taken to have been longer: beyond it the worker was not
/// running. Longer than any measured (3.3 ms, Linux 6.12, 28,232 ports).
pub const CAP_NS = 8 * std.time.ns_per_ms;
/// Ports count as short this long after the kernel last found none.
pub const SHORT_NS = std.time.ns_per_s;

/// One address family's searches. Times are monotonic nanoseconds.
pub const Searches = struct {
    /// When the kernel may be asked again.
    ask_at: u64 = 0,
    /// Until when ports count as short.
    short_until: u64 = 0,

    /// Whether the kernel may be asked for a port now.
    pub fn mayAsk(self: *const Searches, now: u64) bool {
        return self.ask_at <= now;
    }

    /// The kernel was asked from `began` to `ended`, and `found` a port.
    pub fn asked(self: *Searches, began: u64, ended: u64, found: bool) void {
        const took: u64 = @min(ended -| began, CAP_NS); // u64: @min's own type is CAP_NS's
        if (!found) {
            self.short_until = ended +| SHORT_NS;
            self.ask_at = ended +| took * REST_REFUSED;
        } else if (took > FREE_NS and ended < self.short_until) {
            self.ask_at = ended +| took * REST_FOUND;
        }
    }
};

/// How often a TCP connect may ask for a port where the last one found none.
/// Eight times and more what such a search was measured to take.
pub const CONNECT_REST_MS = 25;

/// A worker's TCP connects to the backends without a port, together.
pub const Connects = struct {
    /// When one may ask again, on the worker's millisecond clock.
    ask_at: u64 = 0,

    /// Whether a connect may be made to a backend the last one found a port
    /// for, or none (`portless`).
    pub fn mayAsk(self: *const Connects, portless: bool, now_ms: u64) bool {
        return !portless or now_ms >= self.ask_at;
    }

    /// The ring took a connect to such a backend, which is the question: the
    /// next comes a rest later, whatever this one finds. One the ring refused
    /// asked nothing and takes nobody's turn.
    pub fn asked(self: *Connects, portless: bool, now_ms: u64) void {
        if (portless) self.ask_at = now_ms + CONNECT_REST_MS;
    }

    /// The kernel found no port for a connect.
    pub fn refused(self: *Connects, now_ms: u64) void {
        self.ask_at = now_ms + CONNECT_REST_MS;
    }
};

const ms = std.time.ns_per_ms;
const us = std.time.ns_per_us;

test "a refused search rests eight times as long as it took, and no longer" {
    var s: Searches = .{};
    const t = 1000 * ms;
    try std.testing.expect(s.mayAsk(t));
    s.asked(t, t + 3 * ms, false);
    try std.testing.expect(!s.mayAsk(t + 3 * ms));
    try std.testing.expect(!s.mayAsk(t + 27 * ms - 1));
    try std.testing.expect(s.mayAsk(t + 27 * ms));
    // A short one, as in a small range, rests as briefly.
    s = .{};
    s.asked(t, t + 50 * us, false);
    try std.testing.expect(!s.mayAsk(t + 449 * us));
    try std.testing.expect(s.mayAsk(t + 450 * us));
}

test "a worker stopped inside a search rests 64 ms, not eight times the stop" {
    var s: Searches = .{};
    s.asked(1000 * ms, 9000 * ms, false);
    try std.testing.expect(!s.mayAsk(9063 * ms));
    try std.testing.expect(s.mayAsk(9064 * ms));
}

test "until the kernel has found no port no flow is refused, however long the searches took" {
    var s: Searches = .{};
    var t: u64 = 1000 * ms;
    for (0..1000) |_| {
        try std.testing.expect(s.mayAsk(t));
        s.asked(t, t + 3 * ms, true);
        t += 3 * ms;
    }
    // And again once it has found some for a while.
    s.asked(t, t + 3 * ms, false);
    t += 3 * ms + std.time.ns_per_s;
    try std.testing.expect(s.mayAsk(t));
    s.asked(t, t + 3 * ms, true);
    try std.testing.expect(s.mayAsk(t + 3 * ms));
}

test "while ports are short, finding one takes at most a quarter of the time, and ports found at once are free" {
    var s: Searches = .{};
    var t: u64 = 1000 * ms;
    var searched: u64 = 0;
    const began = t;
    // A new flow every 100 us for ten seconds, each search 1 ms; every 50th
    // finds none.
    var n: u32 = 0;
    while (t < began + 10_000 * ms) {
        if (s.mayAsk(t)) {
            n += 1;
            s.asked(t, t + ms, n % 50 != 1);
            searched += ms;
            t += ms;
        } else t += 100 * us;
    }
    try std.testing.expect(searched <= 10_000 * ms / 4);
    try std.testing.expect(searched >= 10_000 * ms / 5);
    t = s.ask_at;
    for (0..1000) |_| {
        try std.testing.expect(s.mayAsk(t));
        s.asked(t, t + 20 * us, true);
        t += 20 * us;
    }
}

test "backends without a port share one question a rest; one with ports is never held" {
    var c: Connects = .{};
    c.refused(1000);
    try std.testing.expect(c.mayAsk(false, 1000));
    try std.testing.expect(!c.mayAsk(true, 1000));
    try std.testing.expect(!c.mayAsk(true, 1024));
    try std.testing.expect(c.mayAsk(true, 1025));
    // The next, for this backend or another, in the same lap: allowed until
    // the ring has taken one.
    try std.testing.expect(c.mayAsk(true, 1025));
    c.asked(true, 1025);
    try std.testing.expect(!c.mayAsk(true, 1025));
    try std.testing.expect(c.mayAsk(false, 1025));
    try std.testing.expect(c.mayAsk(true, 1050));
}
