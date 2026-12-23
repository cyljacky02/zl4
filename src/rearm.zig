//! rearm.zig — one rule for when a multishot arm is submitted again (#125).
//!
//! A worker keeps four kinds of multishot operation armed: each TCP
//! listener's accept, each UDP listener's recvmsg, each TCP direction's
//! receive and each UDP session's return receive. Each ends with a completion
//! that lacks IORING_CQE_F_MORE. Submitted again while what it needs is gone,
//! it fails the same way at once: accept with no descriptor to take (#117),
//! and a receive while the buffer ring is empty, data or no data, because
//! io_uring picks the buffer before it looks for data (#28). So:
//!
//! - An arm that ends is due again at once, unless its accept ran out of
//!   descriptors, files or kernel memory. That one waits for the tick: nothing
//!   else tells the worker one has been freed.
//! - A receive due while userspace holds every buffer parks instead of being
//!   submitted. With any free buffers, the oldest waiters get a bounded
//!   turn each lap (#143, #183): a batch at an eighth free or more, one
//!   otherwise. The held buffers may never come back, so the bulk wake
//!   alone could strand a receive with buffers free. A newly due receive
//!   queues behind earlier waiters even with headroom. Zero credit gives
//!   no turn, so nothing is submitted into a dry ring (#28). Nor does a
//!   submission queue that refuses: the worker finds room before it takes a
//!   turn, so every waiter keeps its place until the queue drains (#183).
//! - A retired arm (its listener drains, its connection or session closes)
//!   is never due again. Retiring one in flight owes a cancel.
//!
//! The worker issues every submission this asks for, and only the worker:
//! nothing here touches a ring, so the rule is tested without one.

const std = @import("std");

/// An arm's place in its worker, as the worker numbers its arms.
pub const Node = u29;
pub const NIL: Node = std.math.maxInt(Node);

/// Where an arm stands, and so what makes it due.
pub const State = enum(u3) {
    /// Wanted and not in flight: the worker submits it at its next chance.
    unarmed = 0,
    /// In flight. Its completion without MORE ends it.
    armed,
    /// An accept that ran out of descriptors, files or kernel memory. Nothing
    /// tells the worker when one frees, so the tick tries again.
    short_of_descriptors,
    /// A due receive waiting on its worker's `Parked` list for a buffer
    /// or for earlier waiters to take their turns.
    short_of_buffers,
    /// Never submitted again: its listener drains, or its connection or
    /// session closes.
    retired,
    /// Retired, but its last CQE has not arrived. Cancellation can still be
    /// owed after a full-ring refusal; retirement must not erase that debt.
    retired_armed,
};

/// One multishot arm.
pub const Arm = packed struct(u32) {
    state: State = .unarmed,
    /// While `short_of_buffers`: the next arm on its worker's `Parked` list.
    next: Node = NIL,

    /// Whether the worker should submit it now. A receive passes
    /// `Parked.admit` too, which parks it if userspace holds every buffer.
    pub fn due(self: Arm) bool {
        return self.state == .unarmed;
    }

    /// Whether it is in flight: what a cancel would find.
    pub fn inFlight(self: Arm) bool {
        return self.state == .armed or self.state == .retired_armed;
    }

    /// The worker submitted it.
    pub fn submitted(self: *Arm) void {
        std.debug.assert(self.state == .unarmed);
        self.state = .armed;
    }

    /// A completion without MORE ended it, for any reason but `ranOut`'s.
    pub fn ended(self: *Arm) void {
        std.debug.assert(self.inFlight() or self.state == .retired);
        self.state = switch (self.state) {
            .retired, .retired_armed => .retired,
            else => .unarmed,
        };
    }

    /// Its accept ended for want of a descriptor, a file or kernel memory:
    /// submitted again, it would fail the same way at once.
    pub fn ranOut(self: *Arm) void {
        std.debug.assert(self.inFlight() or self.state == .retired);
        self.state = switch (self.state) {
            .retired, .retired_armed => .retired,
            else => .short_of_descriptors,
        };
    }

    pub const Tick = enum {
        /// Due: short of descriptors until now, or left unsubmitted by a
        /// full submission queue.
        submit,
        /// In flight: if it ran out of descriptors since the last tick, it
        /// has found them again.
        standing,
        /// Parked for buffers, which a flush brings back, or retired.
        waiting,
    };

    /// The worker's tick, for a listener's arm.
    pub fn tick(self: *Arm) Tick {
        switch (self.state) {
            .unarmed => return .submit,
            .short_of_descriptors => {
                self.state = .unarmed;
                return .submit;
            },
            .armed => return .standing,
            .short_of_buffers, .retired, .retired_armed => return .waiting,
        }
    }
};

/// One worker's receives parked for want of a buffer, in the order they
/// parked, linked through the arms themselves, so parking allocates nothing.
/// The worker passes itself as `host`, and `host.armOf(node)` is the arm
/// `node` names.
pub const Parked = struct {
    /// The oldest waiter, which the next turn goes to.
    head: Node = NIL,
    /// The newest waiter, behind which the next one parks.
    tail: Node = NIL,
    /// The waiter `turn` let through, until `endTurn`: admitted ahead of the
    /// queue once.
    granted: Node = NIL,

    pub const Admission = enum {
        /// Due, with a buffer left: the worker submits it now.
        submit,
        /// Due while userspace holds every buffer: parked until a turn.
        parked,
        /// Due with buffers free, but behind receives already waiting:
        /// queued until its turn. It does not count as a shortage.
        queued,
        /// In flight, parked already, short of descriptors, or retired.
        not_due,
    };

    /// Attempts per lap, not successful submissions. Keep bulk re-arms to
    /// at most a quarter of the smallest configured SQ (128 entries), even
    /// when the entire arena comes back. A multishot can take more than one
    /// buffer; this is a bound on worker work, not a reservation of buffers.
    pub fn budget(available: u32, count: u32) u32 {
        if (available < count / 8) return @min(available, 1);
        return @min(available, 32);
    }

    /// A new arm is never the waiter granted the current turn. This check
    /// does not link a provisional arm into the queue or reserve a buffer.
    pub fn canAdmitNew(self: *const Parked, available: u32) bool {
        return available != 0 and !self.waiting();
    }

    /// Even with bulk headroom, only a granted waiter may pass the queue.
    pub fn admit(self: *Parked, host: anytype, node: Node, available: u32) Admission {
        const a = host.armOf(node);
        if (!a.due()) return .not_due;
        if (self.canAdmitNew(available) or (available != 0 and node == self.granted))
            return .submit;
        a.state = .short_of_buffers;
        a.next = NIL;
        if (self.tail == NIL) self.head = node else host.armOf(self.tail).next = node;
        self.tail = node;
        return if (available == 0) .parked else .queued;
    }

    /// With `available` buffers free, the oldest waiter's turn: it leaves the
    /// queue due, and `admit` lets it past the queue until `endTurn`. With
    /// none free, or nobody waiting, no turn. It does not come back to the
    /// head, so the caller makes sure first that its submission cannot be
    /// refused for want of a submission entry. One receive per turn: the work
    /// a turn admits is what that one receive takes of `available`.
    pub fn turn(self: *Parked, host: anytype, available: u32) ?Node {
        if (available == 0 or self.head == NIL) return null;
        const node = self.head;
        const a = host.armOf(node);
        std.debug.assert(a.state == .short_of_buffers);
        self.head = a.next;
        if (self.head == NIL) self.tail = NIL;
        a.next = NIL;
        a.state = .unarmed;
        self.granted = node;
        return node;
    }

    /// The worker has submitted the turn's receive, or its relay did not want
    /// it (a paused direction): the turn is spent either way.
    pub fn endTurn(self: *Parked) void {
        self.granted = NIL;
    }

    /// Whether a receive waits.
    pub fn waiting(self: *const Parked) bool {
        return self.head != NIL;
    }

    /// Never again. Returns whether a cancel is owed: the arm was in flight.
    /// A parked arm leaves the list now: the list runs through the arms, and
    /// a slot recycled while still on it would cut off every arm behind it
    /// (#28's review; ADR-0007 learned the same lesson for the timer wheel).
    /// Retiring is the cold path, so a walk is the cheap correct answer.
    pub fn retire(self: *Parked, host: anytype, node: Node) bool {
        const a = host.armOf(node);
        const was = a.state;
        a.state = if (a.inFlight()) .retired_armed else .retired;
        switch (was) {
            .armed, .retired_armed => return true,
            .short_of_buffers => self.unlink(host, node),
            else => {},
        }
        return false;
    }

    fn unlink(self: *Parked, host: anytype, node: Node) void {
        var prev: Node = NIL;
        var at = self.head;
        while (at != NIL) {
            const next = host.armOf(at).next;
            if (at == node) {
                if (prev == NIL) self.head = next else host.armOf(prev).next = next;
                if (self.tail == node) self.tail = prev;
                host.armOf(node).next = NIL;
                return;
            }
            prev = at;
            at = next;
        }
    }
};

/// How long an accept stayed out of what it needs, for the log: one warning
/// when it begins, one line when it ends (#117).
pub const Episode = struct {
    since: ?u64 = null,

    /// The accept ran out at `now`. Returns whether this begins an episode.
    pub fn begin(self: *Episode, now: u64) bool {
        if (self.since != null) return false;
        self.since = now;
        return true;
    }

    /// A tick found its arm standing at `now`. Returns how long the episode
    /// lasted, if this ends one.
    pub fn end(self: *Episode, now: u64) ?u64 {
        const since = self.since orelse return null;
        self.since = null;
        return now - since;
    }
};

// ---------------------------------------------------------------------------
// tests
// ---------------------------------------------------------------------------

const testing = std.testing;

// #117. Accept out of descriptors refused no connection, and resubmitted at
// once it fails the same way at once, a lap of the loop each time. It waits
// for the tick instead, one warning covers the episode, and the episode ends
// at the first tick that finds the tick's re-arm still standing.
test "an accept out of descriptors waits for the tick and warns once an episode" {
    var arm: Arm = .{};
    var episode: Episode = .{};
    try testing.expect(arm.due());
    arm.submitted();

    // Out at 1000: it waits, and the episode begins with its one warning.
    arm.ranOut();
    try testing.expect(episode.begin(1000));
    try testing.expect(!arm.due());
    // The tick submits it again, and it fails again at once: the same episode.
    try testing.expectEqual(Arm.Tick.submit, arm.tick());
    try testing.expect(arm.due());
    arm.submitted();
    arm.ranOut();
    try testing.expect(!episode.begin(1012));
    // Submitted at the next tick and still standing at the one after: over.
    try testing.expectEqual(Arm.Tick.submit, arm.tick());
    arm.submitted();
    try testing.expectEqual(Arm.Tick.standing, arm.tick());
    try testing.expectEqual(@as(?u64, 30), episode.end(1030));
    try testing.expectEqual(@as(?u64, null), episode.end(1040));
    // So the next shortage is a new episode, and warns again.
    arm.ranOut();
    try testing.expect(episode.begin(1050));
}

/// Arms numbered 0..7, as a worker numbers its own.
const TestArms = struct {
    arms: [8]Arm = @splat(.{}),

    pub fn armOf(self: *TestArms, node: Node) *Arm {
        return &self.arms[node];
    }
};

// #28. A receive submitted into an empty ring fails at once with ENOBUFS,
// data or no data: io_uring picks the buffer before it looks for data. A
// receive due while userspace holds every buffer parks instead, and the tick
// does not move it. Returned credit permits one or a batch of attempts.
test "a dry ring parks receives and returned credit sets a bounded budget" {
    var arms: TestArms = .{};
    var parked: Parked = .{};
    // One buffer left is enough: submitted at once.
    try testing.expectEqual(Parked.Admission.submit, parked.admit(&arms, 0, 1));
    // None left: parked, and while parked it is not due, not even at a tick.
    try testing.expectEqual(Parked.Admission.parked, parked.admit(&arms, 1, 0));
    try testing.expectEqual(Parked.Admission.parked, parked.admit(&arms, 4, 0));
    try testing.expectEqual(Parked.Admission.not_due, parked.admit(&arms, 1, 64));
    try testing.expect(!arms.armOf(4).due());
    try testing.expectEqual(Arm.Tick.waiting, arms.armOf(1).tick());

    try testing.expectEqual(@as(u32, 0), Parked.budget(0, 64));
    try testing.expectEqual(@as(u32, 1), Parked.budget(7, 64));
    try testing.expectEqual(@as(u32, 8), Parked.budget(8, 64));
    try testing.expectEqual(@as(u32, 32), Parked.budget(8192, 8192));
}

// Cancellation, an error, ENOBUFS, the kernel ending a multishot: whatever
// ends an arm leaves it due at once. A receive's submission then parks it if
// userspace holds every buffer, which is how ENOBUFS waits for buffers.
test "an arm that ends for any other reason is due again at once" {
    var arm: Arm = .{};
    arm.submitted();
    try testing.expect(!arm.due());
    arm.ended();
    try testing.expect(arm.due());
    // A tick finds it due too: a full submission queue can leave it so.
    try testing.expectEqual(Arm.Tick.submit, arm.tick());
}

// A listener retired by the drain (ADR-0008), a connection or session retired
// by its close: nothing submits the arm again, whatever ends it afterwards.
// Only an arm in flight owes a cancel. A parked one leaves the list at once:
// the list runs through the arms, and a slot recycled while still on it would
// cut off every arm behind it (#28's review).
test "a retired arm is never due again, and leaves the parked list whole" {
    var arms: TestArms = .{};
    var parked: Parked = .{};
    arms.armOf(0).submitted();
    arms.armOf(1).submitted();
    for ([_]Node{ 2, 3, 4 }) |node| try testing.expectEqual(Parked.Admission.parked, parked.admit(&arms, node, 0));

    // In flight: the cancel is owed, and neither its final completion nor a
    // shortage it reports makes it due, nor does a tick.
    try testing.expect(parked.retire(&arms, 0));
    // A refused cancel still has a target at the next retry. Retirement
    // never makes the receive due, and its final CQE alone clears the debt.
    try testing.expect(arms.armOf(0).inFlight());
    try testing.expect(!arms.armOf(0).due());
    try testing.expectEqual(Arm.Tick.waiting, arms.armOf(0).tick());
    try testing.expect(parked.retire(&arms, 0));
    arms.armOf(0).ended();
    try testing.expect(!arms.armOf(0).inFlight());
    try testing.expect(!parked.retire(&arms, 0));
    try testing.expect(!arms.armOf(0).due());
    try testing.expectEqual(Arm.Tick.waiting, arms.armOf(0).tick());
    try testing.expect(parked.retire(&arms, 1));
    arms.armOf(1).ranOut();
    try testing.expectEqual(Arm.Tick.waiting, arms.armOf(1).tick());
    try testing.expect(!arms.armOf(1).due());

    // Parked, in the middle of the list: no cancel, and the arms on either
    // side of it still wake; it does not.
    try testing.expect(!parked.retire(&arms, 3));
    var order: [8]Node = undefined;
    try testing.expectEqualSlices(Node, &.{ 2, 4 }, try turns(&arms, &parked, 64, &order));
    try testing.expect(!arms.armOf(3).due());

    // Never submitted (a connection that never connected): nothing owed.
    try testing.expect(!parked.retire(&arms, 5));
    try testing.expect(!arms.armOf(5).due());
    try testing.expectEqual(Arm.Tick.waiting, arms.armOf(5).tick());
}

/// Turns until `parked` has none to give at `available`, each admitted and
/// submitted as the worker would, as the nodes they went to, in order.
fn turns(arms: *TestArms, parked: *Parked, available: u32, out: []Node) ![]Node {
    var n: usize = 0;
    while (parked.turn(arms, available)) |node| {
        try testing.expectEqual(Parked.Admission.submit, parked.admit(arms, node, available));
        parked.endTurn();
        arms.armOf(node).submitted();
        out[n] = node;
        n += 1;
    }
    return out[0..n];
}

// #143/#183. A 64-buffer arena with 1 to 7 free is below the bulk wake, and
// nothing else may ever return a buffer: the held ones can sit behind a peer
// that never reads. Positive credit still gives a parked receive a turn, the
// oldest first, one receive per turn. Zero credit gives none (#28).
test "positive credit below the bulk wake gives the oldest parked receive a turn, and zero credit none" {
    var arms: TestArms = .{};
    var parked: Parked = .{};
    for ([_]Node{ 1, 4, 2 }) |node| try testing.expectEqual(Parked.Admission.parked, parked.admit(&arms, node, 0));
    // Zero credit: no turn, nobody due.
    try testing.expectEqual(@as(?Node, null), parked.turn(&arms, 0));
    try testing.expect(!arms.armOf(1).due());

    // One free buffer: the oldest gets the turn, and only it.
    try testing.expectEqual(@as(?Node, 1), parked.turn(&arms, 1));
    try testing.expect(arms.armOf(1).due() and !arms.armOf(4).due() and !arms.armOf(2).due());
    try testing.expectEqual(Parked.Admission.submit, parked.admit(&arms, 1, 1));
    parked.endTurn();
    arms.armOf(1).submitted();
    // Its turn took the buffer, and its receive ran out again: it waits
    // behind the others now, not ahead of them.
    arms.armOf(1).ended();
    try testing.expectEqual(Parked.Admission.parked, parked.admit(&arms, 1, 0));
    var order: [8]Node = undefined;
    try testing.expectEqualSlices(Node, &.{ 4, 2, 1 }, try turns(&arms, &parked, 3, &order));
    try testing.expectEqual(@as(?Node, null), parked.turn(&arms, 3));
}

// Without a queue, a receive that ends while a few buffers are free would be
// submitted at once and take them, ahead of every receive already waiting:
// a busy one could pass a quiet one forever. This holds above the bulk
// threshold too: there can be more waiters than fit in a single batch.
test "a due receive queues behind earlier waiters at any credit" {
    var arms: TestArms = .{};
    var parked: Parked = .{};
    try testing.expectEqual(Parked.Admission.parked, parked.admit(&arms, 1, 0));
    try testing.expectEqual(Parked.Admission.queued, parked.admit(&arms, 3, 5));
    try testing.expect(!arms.armOf(3).due());
    try testing.expectEqual(Parked.Admission.queued, parked.admit(&arms, 5, 8));
    var order: [8]Node = undefined;
    try testing.expectEqualSlices(Node, &.{ 1, 3, 5 }, try turns(&arms, &parked, 8, &order));
    // Nobody waiting: a due receive with any credit goes at once.
    try testing.expectEqual(Parked.Admission.submit, parked.admit(&arms, 6, 1));
}

// Retirement can take any waiter out: the head, one in the middle, the tail.
// The queue stays whole and in order, a receive parked after it still gets
// its turn, and a retired arm is never handed one.
test "retiring a waiter at the head, middle or tail leaves the queue whole and in order" {
    var arms: TestArms = .{};
    var parked: Parked = .{};
    for ([_]Node{ 0, 1, 2, 3, 4 }) |node| try testing.expectEqual(Parked.Admission.parked, parked.admit(&arms, node, 0));
    for ([_]Node{ 0, 2, 4 }) |node| try testing.expect(!parked.retire(&arms, node));
    try testing.expectEqual(Parked.Admission.parked, parked.admit(&arms, 5, 0));
    var order: [8]Node = undefined;
    try testing.expectEqualSlices(Node, &.{ 1, 3, 5 }, try turns(&arms, &parked, 1, &order));
    for ([_]Node{ 0, 2, 4 }) |node| try testing.expectEqual(State.retired, arms.armOf(node).state);
    // Emptied by retirement alone, it takes new waiters as before.
    try testing.expectEqual(Parked.Admission.parked, parked.admit(&arms, 6, 0));
    try testing.expect(!parked.retire(&arms, 6));
    try testing.expectEqual(@as(?Node, null), parked.turn(&arms, 64));
    try testing.expectEqual(Parked.Admission.submit, parked.admit(&arms, 7, 1));
}

// A turn the worker could not use (a paused TCP direction is not submitted)
// is spent: the next due receive is not mistaken for it.
test "an unused turn does not let a later receive past the queue" {
    var arms: TestArms = .{};
    var parked: Parked = .{};
    for ([_]Node{ 1, 2 }) |node| try testing.expectEqual(Parked.Admission.parked, parked.admit(&arms, node, 0));
    try testing.expectEqual(@as(?Node, 1), parked.turn(&arms, 2));
    parked.endTurn();
    try testing.expectEqual(Parked.Admission.queued, parked.admit(&arms, 3, 2));
    var order: [8]Node = undefined;
    try testing.expectEqualSlices(Node, &.{ 2, 3 }, try turns(&arms, &parked, 2, &order));
    // Arm 1 kept its turn's state: due, for when its relay wants it again.
    try testing.expect(arms.armOf(1).due());
}

// A session or connection closes while its receive waits, and its slot is
// reused at once by a new one (a new generation of the same node). The old
// waiter left the queue when it retired; the new one is a new waiter, behind
// those already waiting, and nobody is cut off or served twice.
test "a waiter retired and its slot reused at once rejoins at the tail, cutting nobody off" {
    var arms: TestArms = .{};
    var parked: Parked = .{};
    for ([_]Node{ 1, 2, 3 }) |node| try testing.expectEqual(Parked.Admission.parked, parked.admit(&arms, node, 0));
    try testing.expect(!parked.retire(&arms, 2));
    arms.armOf(2).* = .{};
    try testing.expectEqual(Parked.Admission.parked, parked.admit(&arms, 2, 0));
    var order: [8]Node = undefined;
    try testing.expectEqualSlices(Node, &.{ 1, 3, 2 }, try turns(&arms, &parked, 1, &order));
    try testing.expectEqual(@as(?Node, null), parked.turn(&arms, 1));
}
