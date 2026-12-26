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
//! - A search that found one, but took over `FREE_NS`, as the one before it
//!   did or that found none, is rested for `REST_FOUND` times its length, a
//!   quarter of the worker's time at most, if the kernel found none within
//!   the last `SHORT_NS`. Ports that come back one by one would otherwise
//!   each cost nearly a whole search. One long search between short ones is
//!   no want of ports: one in a hundred took 140 us with 24 of 32 ports free
//!   (a virtual machine, Linux 7.3), and the next client was refused for it.
//!
//! Until the kernel itself has found no port, no flow is refused here: the
//! last free ports are searched for at whatever they cost, as each is had.
//!
//! What they cost depends on where they are. The kernel walks from a random
//! place, so to one block of neighbours it goes a long way each time: with 300
//! of 28,232 left, 0.4 ms in the median and up to 4 (Linux 6.18), and a
//! machine slow at it did nothing else. So after a search that took over
//! `FREE_NS` the next new flow of the family binds the port behind the one it
//! found by itself, before the kernel is asked, and after a port had that way
//! the one behind it (`Neighbour`). It is a guess, tried once: if the port may
//! not be had, the kernel searches as it would have. None is made at a port
//! that the table knows to be too young (`reuse.Ports.young`). In a block it is
//! right until the block ends. After `GUESSES` right ones the kernel is asked all
//! the same, for with ports to spare they would never end, and one search that
//! was held up for other reasons would give every later flow a port that can
//! be foreseen. With the free ports scattered a guess is mostly wrong, and
//! that costs a bind that fails, some microseconds beside a search of tens.
//! Where flows end in about the order they began in, what was taken in turn is
//! also free again in turn. That is up to the traffic: one flow that outlives
//! those after it leaves a gap. A guess refuses no flow, and is no search:
//! neither rest is charged for it.
//!
//! A bind that names its port heeds neither the automatic range nor the
//! reserved ports, so a guess stays within both as they were at the start
//! (`automaticPorts`). A port that is reserved or put outside the range while
//! the run lasts can still be guessed, until the next start; one that is added
//! is only the kernel's to give.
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
//! timed. So what is kept is, for each backend the last connect found no port
//! for, when it may be asked for again. Those times are given out
//! `CONNECT_REST_MS` apart, in the order the backends were asked, so however
//! many there are they cost one question every `CONNECT_REST_MS`, the time the
//! searches take not counted, and the turn
//! that comes up belongs to the one asked longest ago. It keeps that turn until
//! a connect to it comes: were the turn whoever's came first, a busy backend
//! that stays without ports would take every one, and a quiet one whose ports
//! are back would never be asked. The price is that quiet ones may each ask
//! once at the same moment. A backend with ports left is never held for
//! another's, and one that a port is found for is asked freely again.

const std = @import("std");
const sys = @import("sys.zig");
const config = @import("config.zig");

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
    /// The last search was long, or found none.
    long: bool = false,

    /// Whether the kernel may be asked for a port now.
    pub fn mayAsk(self: *const Searches, now: u64) bool {
        return self.ask_at <= now;
    }

    /// The worker was at it from `began` to `ended`, with the kernel's search
    /// from `search_at` on, and `found` a port. A rest is charged for all of
    /// it; whether the search was long is its own length's to say. Making the
    /// socket before it takes longer than most searches do.
    pub fn asked(self: *Searches, began: u64, search_at: u64, ended: u64, found: bool) void {
        const took: u64 = @min(ended -| began, CAP_NS); // u64: @min's own type is CAP_NS's
        if (!found) {
            self.short_until = ended +| SHORT_NS;
            self.ask_at = ended +| took * REST_REFUSED;
            self.long = true;
            return;
        }
        const before = self.long;
        self.long = ended -| search_at > FREE_NS;
        if (self.long and before and ended < self.short_until)
            self.ask_at = @min(ended +| took * REST_FOUND, self.short_until);
    }
};

/// This many guesses in a row are had for one long search. Then the kernel is
/// asked again: with ports to spare every guess is right, and only its search
/// says that there are. If it is long, the guesses go on where they were.
pub const GUESSES = 32;

/// One address family's guess at the next flow's port.
pub const Neighbour = struct {
    /// The port to bind before the kernel is asked, 0 for none.
    port: u16 = 0,
    /// Guesses left before the kernel is asked again.
    left: u8 = 0,

    /// The guess, if it is a guess's turn. It is spent, unless it `hit`s.
    pub fn take(self: *Neighbour, automatic: *const sys.AutomaticPorts) ?u16 {
        if (self.left == 0) return null;
        const p = self.port;
        self.port = 0;
        return if (p != 0 and automatic.has(p)) p else null;
    }

    /// The flow has the guessed `port`: the next one is behind it.
    pub fn hit(self: *Neighbour, port: u16) void {
        self.port = port +% 1; // none behind the last
        self.left -= 1;
    }

    /// The kernel found `port`. If its search was `long`, over `FREE_NS`, the
    /// next guess is where the last ones got to, or else behind this port.
    pub fn found(self: *Neighbour, port: u16, long: bool) void {
        if (!long) {
            self.* = .{};
            return;
        }
        if (self.port == 0 and port != 0) self.port = port +% 1;
        self.left = GUESSES;
    }
};

/// Where this run's workers may guess: the automatic ports as they are now.
/// Called once, before the workers exist. If what they are cannot be read,
/// nowhere: the kernel is asked for every port, as it is without a guess.
pub fn automaticPorts(cfg: *const config.Config) sys.AutomaticPorts {
    for (cfg.listeners) |*l| {
        if (l.proto == .udp) break;
    } else return .{};
    return sys.AutomaticPorts.read() orelse {
        sys.deviation("udp source ports: net.ipv4.ip_local_port_range or net.ipv4.ip_local_reserved_ports could not be read, so no port is tried before the kernel is asked for one: where few are left, each new UDP flow can cost its worker a long search", .{});
        return .{};
    };
}

/// How often a TCP connect may ask for a port where the last one found none.
/// Eight times and more what such a search was measured to take.
pub const CONNECT_REST_MS = 25;

/// A worker's TCP connects to the backends without a port, together.
///
/// Turns are times on a clock that stands still while the kernel searches in
/// vain. On the worker's own, a machine that takes half a rest for a search
/// would search for half the time, and one that takes a whole one always.
pub const Connects = struct {
    /// The last turn given out.
    last_turn: u64 = 0,
    /// How long searches that found no port have taken in all, and until when
    /// on the worker's clock that is counted.
    searched: u64 = 0,
    counted_to: u64 = 0,

    /// Whether a connect may ask for a port towards the backend whose next
    /// turn is `ask_at`; one with ports has 0.
    pub fn mayAsk(self: *const Connects, ask_at: u64, now_ms: u64) bool {
        return now_ms -| self.searched >= ask_at;
    }

    /// A connect found no port, `took_ms` after it was given to the ring.
    pub fn refused(self: *Connects, ask_at: *u64, took_ms: u64, now_ms: u64) void {
        // Of searches in one enter each took the others' time too.
        self.searched += @min(took_ms, now_ms -| self.counted_to);
        self.counted_to = now_ms;
        self.rest(ask_at, now_ms);
    }

    /// Give a backend its next turn, in `ask_at`: a rest behind the last one
    /// given out. When the ring has taken a connect to one without a port,
    /// whatever that will find, and when a connect found none. One that has
    /// its turn still to come keeps it. A connect the ring refused asked
    /// nothing, and its backend's turn stands.
    pub fn rest(self: *Connects, ask_at: *u64, now_ms: u64) void {
        if (!self.mayAsk(ask_at.*, now_ms)) return;
        self.last_turn = @max(self.last_turn, now_ms -| self.searched) + CONNECT_REST_MS;
        ask_at.* = self.last_turn;
    }
};

const ms = std.time.ns_per_ms;
const us = std.time.ns_per_us;

test "a refused search rests eight times as long as it took, and no longer" {
    var s: Searches = .{};
    const t = 1000 * ms;
    try std.testing.expect(s.mayAsk(t));
    s.asked(t, t, t + 3 * ms, false);
    try std.testing.expect(!s.mayAsk(t + 3 * ms));
    try std.testing.expect(!s.mayAsk(t + 27 * ms - 1));
    try std.testing.expect(s.mayAsk(t + 27 * ms));
    // A short one, as in a small range, rests as briefly.
    s = .{};
    s.asked(t, t, t + 50 * us, false);
    try std.testing.expect(!s.mayAsk(t + 449 * us));
    try std.testing.expect(s.mayAsk(t + 450 * us));
}

test "a worker stopped inside a search rests 64 ms, not eight times the stop" {
    var s: Searches = .{};
    s.asked(1000 * ms, 1000 * ms, 9000 * ms, false);
    try std.testing.expect(!s.mayAsk(9063 * ms));
    try std.testing.expect(s.mayAsk(9064 * ms));
}

test "until the kernel has found no port no flow is refused, however long the searches took" {
    var s: Searches = .{};
    var t: u64 = 1000 * ms;
    for (0..1000) |_| {
        try std.testing.expect(s.mayAsk(t));
        s.asked(t, t, t + 3 * ms, true);
        t += 3 * ms;
    }
    // And again once it has found some for a while.
    s.asked(t, t, t + 3 * ms, false);
    t += 3 * ms + std.time.ns_per_s;
    try std.testing.expect(s.mayAsk(t));
    s.asked(t, t, t + 3 * ms, true);
    try std.testing.expect(s.mayAsk(t + 3 * ms));
}

test "a rest after a found port ends with the second after the last refusal" {
    var s: Searches = .{};
    s.asked(1000 * ms, 1000 * ms, 1001 * ms, false);
    s.asked(1999 * ms, 1999 * ms, 2000 * ms, true);
    try std.testing.expect(!s.mayAsk(2001 * ms - 1));
    try std.testing.expect(s.mayAsk(2001 * ms));
}

test "one long search between short ones refuses nobody, a second in a row does" {
    var s: Searches = .{};
    const t = 1000 * ms;
    s.asked(t, t, t + 100 * us, false);
    // Ports are back. What came before the search does not make it long.
    s.asked(t + 10 * ms, t + 10 * ms + 40 * us, t + 10 * ms + 45 * us, true);
    try std.testing.expect(s.mayAsk(t + 10 * ms + 45 * us));
    s.asked(t + 20 * ms, t + 20 * ms, t + 20 * ms + 140 * us, true);
    try std.testing.expect(s.mayAsk(t + 20 * ms + 140 * us));
    s.asked(t + 21 * ms, t + 21 * ms, t + 21 * ms + 140 * us, true);
    try std.testing.expect(!s.mayAsk(t + 21 * ms + 560 * us - 1));
    try std.testing.expect(s.mayAsk(t + 21 * ms + 560 * us));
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
            s.asked(t, t, t + ms, n % 50 != 1);
            searched += ms;
            t += ms;
        } else t += 100 * us;
    }
    try std.testing.expect(searched <= 10_000 * ms / 4);
    try std.testing.expect(searched >= 10_000 * ms / 5);
    t = s.ask_at;
    for (0..1000) |_| {
        try std.testing.expect(s.mayAsk(t));
        s.asked(t, t, t + 20 * us, true);
        t += 20 * us;
    }
}

test "guesses go on behind one long search, stop for the kernel to be asked again, and go on only if that is long too" {
    const all = sys.AutomaticPorts{ .range = .{ .lo = 1, .hi = 65535 } };
    var n: Neighbour = .{};
    try std.testing.expectEqual(@as(?u16, null), n.take(&all));
    n.found(100, false);
    try std.testing.expectEqual(@as(?u16, null), n.take(&all));
    n.found(100, true);
    var next: u16 = 101;
    for (0..3) |_| {
        for (0..GUESSES) |_| {
            try std.testing.expectEqual(@as(?u16, next), n.take(&all));
            n.hit(next);
            next += 1;
        }
        try std.testing.expectEqual(@as(?u16, null), n.take(&all));
        n.found(500, true); // the block is not left for where the kernel found one
    }
    // A miss: from where the kernel found one next.
    try std.testing.expectEqual(@as(?u16, next), n.take(&all));
    try std.testing.expectEqual(@as(?u16, null), n.take(&all));
    n.found(700, true);
    try std.testing.expectEqual(@as(?u16, 701), n.take(&all));
    n.hit(701);
    for (702..700 + GUESSES + 1) |p| {
        try std.testing.expectEqual(@as(?u16, @intCast(p)), n.take(&all));
        n.hit(@intCast(p));
    }
    // Ports to spare by now.
    try std.testing.expectEqual(@as(?u16, null), n.take(&all));
    n.found(900, false);
    try std.testing.expectEqual(@as(?u16, null), n.take(&all));
}

test "backends without a port are asked for in turn, a rest apart, and a busy one takes no other's turn" {
    var c: Connects = .{};
    var busy: u64 = 0;
    var quiet: u64 = 0;
    c.rest(&busy, 1000);
    try std.testing.expectEqual(@as(u64, 1025), busy);
    // Refused again before its turn: nothing changes.
    c.rest(&busy, 1010);
    try std.testing.expectEqual(@as(u64, 1025), busy);
    c.rest(&quiet, 1010);
    try std.testing.expectEqual(@as(u64, 1050), quiet);
    // The busy one is asked for whenever it may be, for a second.
    var asked: u32 = 0;
    for (1010..2010) |now| {
        if (now < busy) continue;
        c.rest(&busy, now);
        asked += 1;
    }
    try std.testing.expect(asked >= 38 and asked <= 40);
    try std.testing.expectEqual(@as(u64, 1050), quiet);
}

test "the rest between two connects that find no port is a rest however long a search takes" {
    for ([_]u64{ 1, 15, 40 }) |search| {
        var c: Connects = .{};
        // Two backends, and clients for both at any time.
        var ask_at: [2]u64 = @splat(0);
        var now: u64 = 1000;
        for (&ask_at) |*at| c.refused(at, 0, now);
        var searching: u64 = 0;
        var asked: [2]u32 = @splat(0);
        while (now < 11_000) : (now += 1) {
            for (&ask_at, &asked) |*at, *n| {
                if (!c.mayAsk(at.*, now)) continue;
                c.rest(at, now);
                now += search;
                c.refused(at, search, now);
                searching += search;
                n.* += 1;
            }
        }
        // One search, one rest, and the clock's own milliseconds.
        const most = 10_000 * search / (search + CONNECT_REST_MS);
        try std.testing.expect(searching <= most + search and searching >= most * 9 / 10);
        try std.testing.expect(asked[0] -| asked[1] <= 1 and asked[1] -| asked[0] <= 1);
    }
    // Four refusals of one enter: its time counts once.
    var c: Connects = .{};
    var at: [4]u64 = @splat(0);
    for (&at) |*a| c.refused(a, 60, 2000);
    try std.testing.expectEqual(@as(u64, 60), c.searched);
}
