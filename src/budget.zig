//! budget.zig — hierarchical resource admission for opted-in cells (#182).
//!
//! A cell that declares `guarantee enforced` has budgets, and they bind. A
//! UDP send that would hold a relay buffer, or be one more operation in
//! flight, is admitted only if every level above it has room:
//!
//!   flow      `flow_max_pending` and `flow_max_bytes` across replacements
//!   listener  `max_pending`, `max_bytes` and `max_buffers` on this worker
//!   cell      the same caps aggregated over its listeners on this worker
//!   reserve   the worker's arena, the shared owner: a buffer is held only
//!             if every other cell's unmet `min_buffers` stays free
//!
//! A child within its own limit therefore cannot take what its parent or a
//! sibling cell's minimum is owed: two listeners that each fit their cap are
//! still bounded by their cell's, and any number of compliant cells are
//! bounded by the reserve. The reserve applies to every UDP holder on the
//! worker. A reserve therefore needs explicit `overload shed` even from a
//! best-effort sibling; an implicit holder cannot consent. TCP receives are never deferred here, which is
//! why the plan refuses a reserve in a run with a TCP listener and a TCP
//! listener in an enforced cell.
//!
//! What binds is shed whole: the datagram is dropped before it is queued,
//! counted once in `zl4_udp_rejected{reason="budget"}` and once in
//! `zl4_cell_shed{cell,scope,kind}`. Nothing is truncated and nothing
//! waits. A send is charged once its submission is queued, and released
//! once, by its own final completion, whether its flow is still open or is
//! retiring. A cell's `max_flows` is process-wide: a binding holds its flow
//! credit from before its socket exists until its slot is freed, after its
//! last operation and its close, so a retiring binding and a replacement
//! being made both count.
//!
//! Retiring bindings (#187). A binding that was replaced, or closed with
//! operations still in flight, retires: it has left lookup but holds its
//! slot, flow credit and sends until its last completion, and its socket
//! (descriptor, source port) until that socket's close completes. Each
//! enforced cell counts its open and retiring bindings per worker, released
//! at those true events: open at commit, retiring from close until the slot
//! is free. `flow_max_retiring` bounds one logical flow's replaced
//! generations still retiring, `max_retiring` the cell's on each worker. A
//! move that would retire one more waits (`admitMove`): it is deferred, its
//! flow keeps its binding, and nothing else is refused for it. The limits
//! count retiring bindings themselves, never infer them from how many are
//! open, so they hold however far the active count falls.
//!
//! Buffers here are retained buffers: the kernel picks a buffer from the
//! shared ring when a datagram arrives, before anything here sees it, so a
//! datagram that is then shed held its buffer until the next flush, never
//! longer. Kernel socket and qdisc queues are not charged.
//!
//! Worker-local counts are written only by their worker and read by the
//! stats thread with `unordered` atomics, like `metrics.Counter`.

const std = @import("std");
const pool = @import("pool.zig");

pub const Scope = enum { flow, listener, cell, reserve };
pub const Kind = enum { pending, buffers, bytes };
pub const Denial = struct { scope: Scope, kind: Kind };

/// One cell's budgets, as the plan resolved them.
pub const CellLimits = struct {
    enforced: bool = false,
    /// Track send limits across replacements only for cells that requested
    /// them; another cell's request must not change this cell's behavior.
    track_flow: bool = false,
    /// The cell requested flow send limits (`flow_max_pending`,
    /// `flow_max_bytes`): only then do a flow's charges across replacements
    /// bind its sends. An account kept for a retiring limit alone (#187)
    /// sheds nothing.
    flow_sends: bool = false,
    max_buffers: ?u32 = null,
    min_buffers: u32 = 0,
    max_pending: ?u32 = null,
    max_bytes: ?u64 = null,
    flow_max_bytes: ?u64 = null,
    flow_max_pending: u32 = std.math.maxInt(u32),
    max_flows: ?u32 = null,
    /// Retiring bindings on each worker (#187); null when uncapped.
    max_retiring: ?u32 = null,
    /// One flow's retiring generations (#187); null when uncapped.
    flow_max_retiring: ?u32 = null,
    /// Source ports on each worker, in use, retiring and resting together
    /// (#187); null when uncapped.
    max_source_ports: ?u32 = null,
};

/// One listener's budgets and its cell.
pub const ListenerLimits = struct {
    cell: u16 = 0,
    /// Its cell is enforced: its sends and flows are charged.
    enforced: bool = false,
    max_buffers: ?u32 = null,
    max_pending: ?u32 = null,
    max_bytes: ?u64 = null,
};

/// A level a worker writes and the stats thread reads: the count now and
/// the most it has been.
pub const Level = struct {
    now: u32 = 0,
    peak: u32 = 0,

    pub inline fn get(self: *const Level) u32 {
        return @atomicLoad(u32, &self.now, .unordered);
    }
    pub inline fn getPeak(self: *const Level) u32 {
        return @atomicLoad(u32, &self.peak, .unordered);
    }
    inline fn up(self: *Level) void {
        const n = self.now + 1;
        @atomicStore(u32, &self.now, n, .unordered);
        if (n > self.peak) @atomicStore(u32, &self.peak, n, .unordered);
    }
    inline fn down(self: *Level) void {
        // Wrapping keeps a double release visible as a huge level instead of
        // a silent zero, which the quiescent checks then catch.
        @atomicStore(u32, &self.now, self.now -% 1, .unordered);
    }
};

/// One owner's use on one worker: a listener's or a cell's.
pub const Use = struct {
    held: Level = .{},
    pending: Level = .{},
    /// Bindings open in lookup, and bindings retiring (#187): cells only.
    active: Level = .{},
    retiring: Level = .{},
    /// Source ports of its ended flows that still rest (reuse.zig): cells
    /// only. A port's claim ends with its rest, after its binding's.
    ports: Level = .{},
    /// Payload bytes of the pending sends.
    bytes: u64 = 0,
    bytes_peak: u64 = 0,

    pub inline fn peakBytes(self: *const Use) u64 {
        return @atomicLoad(u64, &self.bytes_peak, .unordered);
    }

    pub inline fn pendingBytes(self: *const Use) u64 {
        return @atomicLoad(u64, &self.bytes, .unordered);
    }
};

const kinds = @typeInfo(Kind).@"enum".field_names.len;
pub const shed_kinds = @typeInfo(Scope).@"enum".field_names.len * kinds;

pub inline fn shedIndex(cell: usize, d: Denial) usize {
    return cell * shed_kinds + @as(usize, @backingInt(d.scope)) * kinds + @as(usize, @backingInt(d.kind));
}

/// Worker-private, separate from the process-wide cap on binding count.
/// The relay bounds one flow at 64 sends, each at most 1 MiB.
pub const Flow = struct {
    free_next: u32 = 0,
    gen: u16 = 0,
    pending: u16 = 0,
    bytes: u32 = 0,
    bindings: u32 = 0,
};

pub const Send = struct {
    pending: u32 = 0,
    held_bytes: u32 = 0,
    bytes: u32 = 0,
    buffer: bool = false,
};

/// One worker's charges.
pub const Ledger = struct {
    // Only needed for requested per-flow limits. One entry per possible
    // binding is sufficient: a replacement shares the retiring binding's
    // account, and its final completion can outlive either generation.
    accounts: pool.Pool(Flow) = .{},
    account_of: []u32 = &.{},
    cells: []Use = &.{},
    listeners: []Use = &.{},
    /// Per cell, `shed_kinds` counters (`shedIndex`).
    shed: []u64 = &.{},
    /// Per cell, moves deferred at a retiring limit, by `RetireScope`.
    moves_deferred: []u64 = &.{},

    pub fn attach(self: *Ledger, si: u32, old: ?u32, track: bool) void {
        if (self.account_of.len == 0) return;
        if (!track) {
            self.account_of[si] = pool.NIL;
            return;
        }
        const id = if (old) |idx| self.account_of[idx] else self.accounts.alloc() orelse unreachable;
        self.account_of[si] = id;
        self.accounts.at(id).bindings += 1;
    }

    pub fn detach(self: *Ledger, si: u32) void {
        const f = self.flow(si) orelse return;
        const id = self.account_of[si];
        f.bindings -= 1;
        if (f.bindings == 0) {
            std.debug.assert(f.pending == 0 and f.bytes == 0);
            self.accounts.free(id);
        }
    }

    pub fn flow(self: *Ledger, si: u32) ?*Flow {
        if (self.account_of.len == 0 or self.account_of[si] == pool.NIL) return null;
        return self.accounts.at(self.account_of[si]);
    }

    pub inline fn shedCount(self: *const Ledger, cell: usize, d: Denial) u64 {
        return @atomicLoad(u64, &self.shed[shedIndex(cell, d)], .unordered);
    }

    pub inline fn movesDeferred(self: *const Ledger, cell: usize, scope: RetireScope) u64 {
        return @atomicLoad(u64, &self.moves_deferred[cell * retire_scopes + @backingInt(scope)], .unordered);
    }

    /// Replaced generations of the flow `si` serves that are still retiring:
    /// every binding attached to its account but the open one. Zero when
    /// its cell tracks no flow accounts.
    pub fn flowRetiring(self: *Ledger, si: u32) u32 {
        const f = self.flow(si) orelse return 0;
        return f.bindings -| 1;
    }
};

/// Which retiring limit made a move wait (#187).
pub const RetireScope = enum { flow, cell };
pub const retire_scopes = @typeInfo(RetireScope).@"enum".field_names.len;

/// A cell's process-wide flow credits, shared by every worker.
pub const Flows = struct {
    live: std.atomic.Value(u32) = .init(0),
    peak: std.atomic.Value(u32) = .init(0),
    refused: std.atomic.Value(u64) = .init(0),
};

/// The run's budgets: limits fixed by the plan, one ledger per worker and
/// the process-wide flow credits.
pub const Budgets = struct {
    /// Some cell is enforced. When false nothing here is read or written,
    /// and every relay path is what it was before cells were enforced.
    active: bool = false,
    cells: []const CellLimits = &.{},
    listeners: []const ListenerLimits = &.{},
    /// The cells with `min_buffers`: the only ones the reserve reads.
    reserving: []const u16 = &.{},
    flows: []Flows = &.{},
    ledgers: []Ledger = &.{},

    /// Whether worker `led` may queue one more send for listener `lid`:
    /// null when it may, else the first level that binds, flow first. The
    /// send holds a buffer when `buffer`; `arena_held` of `arena_count`
    /// buffers are retained on the worker now, the send's own not yet.
    /// `send` includes the actual payload and the flow's current charges.
    pub fn admit(b: *const Budgets, led: *const Ledger, lid: u16, send: Send, arena_held: u32, arena_count: u32) ?Denial {
        const buffer = send.buffer;
        const ll = b.listeners[lid];
        const cl = b.cells[ll.cell];
        if (ll.enforced) {
            if (send.pending >= cl.flow_max_pending) return .{ .scope = .flow, .kind = .pending };
            if (cl.flow_max_bytes) |m| if (@as(u64, send.held_bytes) + send.bytes > m) return .{ .scope = .flow, .kind = .bytes };
            const lu = &led.listeners[lid];
            if (ll.max_pending) |m| if (lu.pending.now >= m) return .{ .scope = .listener, .kind = .pending };
            if (buffer) if (ll.max_buffers) |m| if (lu.held.now >= m) return .{ .scope = .listener, .kind = .buffers };
            if (ll.max_bytes) |m| if (lu.bytes + send.bytes > m) return .{ .scope = .listener, .kind = .bytes };
            const cu = &led.cells[ll.cell];
            if (cl.max_pending) |m| if (cu.pending.now >= m) return .{ .scope = .cell, .kind = .pending };
            if (cl.max_bytes) |m| if (cu.bytes + send.bytes > m) return .{ .scope = .cell, .kind = .bytes };
            if (buffer) if (cl.max_buffers) |m| if (cu.held.now >= m) return .{ .scope = .cell, .kind = .buffers };
        }
        if (buffer and b.reserving.len > 0) {
            // Inside its own reserve a cell needs nothing else.
            const own = ll.enforced and led.cells[ll.cell].held.now < cl.min_buffers;
            if (!own) {
                var owed: u64 = 0;
                for (b.reserving) |c| {
                    if (c == ll.cell) continue;
                    owed += b.cells[c].min_buffers -| led.cells[c].held.now;
                }
                if (@as(u64, arena_held) + 1 + owed > arena_count) return .{ .scope = .reserve, .kind = .buffers };
            }
        }
        return null;
    }

    /// A send for listener `lid` was queued: charge it to the listener and
    /// its cell. Uncharged unless the listener's cell is enforced.
    pub fn charge(b: *const Budgets, led: *Ledger, lid: u16, buffer: bool, bytes: u32) void {
        const ll = b.listeners[lid];
        if (!ll.enforced) return;
        inline for (.{ &led.listeners[lid], &led.cells[ll.cell] }) |u| {
            u.pending.up();
            if (buffer) u.held.up();
            const n = u.bytes + bytes;
            @atomicStore(u64, &u.bytes, n, .unordered);
            if (n > u.bytes_peak) @atomicStore(u64, &u.bytes_peak, n, .unordered);
        }
    }

    /// The final completion of a send `charge` took: release it, once.
    pub fn release(b: *const Budgets, led: *Ledger, lid: u16, buffer: bool, bytes: u32) void {
        const ll = b.listeners[lid];
        if (!ll.enforced) return;
        inline for (.{ &led.listeners[lid], &led.cells[ll.cell] }) |u| {
            u.pending.down();
            if (buffer) u.held.down();
            @atomicStore(u64, &u.bytes, u.bytes -% bytes, .unordered);
        }
    }

    /// Count a send `admit` refused, under its listener's cell.
    pub fn shed(b: *const Budgets, led: *Ledger, lid: u16, d: Denial) void {
        const at = &led.shed[shedIndex(b.listeners[lid].cell, d)];
        @atomicStore(u64, at, at.* + 1, .unordered);
    }

    /// Whether worker `led` may retire one more binding of listener `lid`'s
    /// cell to move a flow that already has `flow_retiring` generations
    /// retiring: null when it may, else the first limit that binds, flow
    /// first. Reads the retiring counts, never the open ones.
    pub fn admitMove(b: *const Budgets, led: *const Ledger, lid: u16, flow_retiring: u32) ?RetireScope {
        const ll = b.listeners[lid];
        if (!ll.enforced) return null;
        const cl = b.cells[ll.cell];
        if (cl.flow_max_retiring) |m| if (flow_retiring >= m) return .flow;
        if (cl.max_retiring) |m| if (led.cells[ll.cell].retiring.now >= m) return .cell;
        return null;
    }

    /// Count a move `admitMove` made wait, under its listener's cell.
    pub fn deferMove(b: *const Budgets, led: *Ledger, lid: u16, scope: RetireScope) void {
        const at = &led.moves_deferred[@as(usize, b.listeners[lid].cell) * retire_scopes + @backingInt(scope)];
        @atomicStore(u64, at, at.* + 1, .unordered);
    }

    /// A binding of listener `lid` was committed to lookup.
    pub fn opened(b: *const Budgets, led: *Ledger, lid: u16) void {
        const ll = b.listeners[lid];
        if (ll.enforced) led.cells[ll.cell].active.up();
    }

    /// An open binding left lookup and retires until its slot is free.
    pub fn retire(b: *const Budgets, led: *Ledger, lid: u16) void {
        const ll = b.listeners[lid];
        if (!ll.enforced) return;
        led.cells[ll.cell].active.down();
        led.cells[ll.cell].retiring.up();
    }

    /// A retiring binding's last completion came: its slot is free.
    pub fn retired(b: *const Budgets, led: *Ledger, lid: u16) void {
        const ll = b.listeners[lid];
        if (ll.enforced) led.cells[ll.cell].retiring.down();
    }

    /// Whether listener `lid`'s cell may use one more source port on worker
    /// `led`. Each open flow and each retiring binding has one, which will
    /// rest: counted from the start, they cannot come to more than the limit
    /// by ending together. `reserved` more are Recovery's (`recovery.portsKept`).
    pub fn mayUsePort(b: *const Budgets, led: *const Ledger, lid: u16, reserved: u32) bool {
        const cell = b.listeners[lid].cell;
        const m = b.cells[cell].max_source_ports orelse return true;
        const u = &led.cells[cell];
        return @as(u64, u.active.now) + u.retiring.now + u.ports.now + reserved < m;
    }

    /// A port that a flow of listener `lid` used rests, or has rested.
    pub fn portRests(b: *const Budgets, led: *Ledger, lid: u16) void {
        const ll = b.listeners[lid];
        if (ll.enforced) led.cells[ll.cell].ports.up();
    }
    pub fn portFreed(b: *const Budgets, led: *Ledger, lid: u16) void {
        const ll = b.listeners[lid];
        if (ll.enforced) led.cells[ll.cell].ports.down();
    }

    pub const Claim = enum {
        /// Not an enforced cell's flow: nothing was charged.
        uncharged,
        /// One flow credit is held; `releaseFlow` gives it back.
        charged,
        /// The cell's `max_flows` is reached; nothing was charged.
        refused,
    };

    /// A new binding for listener `lid`, a replacement included, asks for
    /// its cell's flow credit before its socket is made.
    pub fn claimFlow(b: *Budgets, lid: u16) Claim {
        const ll = b.listeners[lid];
        if (!ll.enforced) return .uncharged;
        const f = &b.flows[ll.cell];
        const max = b.cells[ll.cell].max_flows orelse std.math.maxInt(u32);
        var n = f.live.load(.monotonic);
        while (true) {
            if (n >= max) {
                _ = f.refused.fetchAdd(1, .monotonic);
                return .refused;
            }
            n = f.live.cmpxchgWeak(n, n + 1, .monotonic, .monotonic) orelse break;
        }
        _ = f.peak.fetchMax(n + 1, .monotonic);
        return .charged;
    }

    /// The binding `claimFlow` charged is gone: its slot is free.
    pub fn releaseFlow(b: *Budgets, lid: u16) void {
        _ = b.flows[b.listeners[lid].cell].live.fetchSub(1, .monotonic);
    }
};

// ---------------------------------------------------------------------------
// tests: the admission rule alone. The plan builds `Budgets` from a parsed
// configuration (plan.zig tests that path); the relay applies it (udp.zig).
// ---------------------------------------------------------------------------

const testing = std.testing;

const Fixture = struct {
    cells: [3]CellLimits,
    listeners: [4]ListenerLimits,
    reserving: [1]u16 = .{2},
    flows: [3]Flows = .{ .{}, .{}, .{} },
    cell_use: [3]Use = .{ .{}, .{}, .{} },
    listener_use: [4]Use = .{ .{}, .{}, .{}, .{} },
    shed: [3 * shed_kinds]u64 = @splat(0),
    moves_deferred: [3 * retire_scopes]u64 = @splat(0),
    led: Ledger = .{},
    b: Budgets = .{},

    /// Cell 0 `bulk`: enforced, 40 buffers, 20 pending, 8 per flow, 2
    /// flows; listeners 0 and 1 in it at 32 buffers each. Cell 1: the
    /// implicit cell with listener 2. Cell 2 `quiet`: enforced, a reserve
    /// of 16, listener 3.
    fn init(fx: *Fixture) void {
        fx.* = .{
            .cells = .{
                .{ .enforced = true, .max_buffers = 40, .max_pending = 20, .flow_max_pending = 8, .max_flows = 2 },
                .{},
                .{ .enforced = true, .min_buffers = 16 },
            },
            .listeners = .{
                .{ .cell = 0, .enforced = true, .max_buffers = 32 },
                .{ .cell = 0, .enforced = true, .max_buffers = 32 },
                .{ .cell = 1 },
                .{ .cell = 2, .enforced = true },
            },
        };
        fx.led = .{ .cells = &fx.cell_use, .listeners = &fx.listener_use, .shed = &fx.shed, .moves_deferred = &fx.moves_deferred };
        fx.b = .{ .active = true, .cells = &fx.cells, .listeners = &fx.listeners, .reserving = &fx.reserving, .flows = &fx.flows, .ledgers = (&fx.led)[0..1] };
    }

    /// Admit and charge sends for `lid` while the rule lets them, as the
    /// relay does, the arena's retained count following; returns how many.
    fn fill(fx: *Fixture, lid: u16, flows: u32, arena_held: *u32) u32 {
        var n: u32 = 0;
        var per_flow: [64]u32 = @splat(0);
        var refused_in_a_row: u32 = 0;
        var f: u32 = 0;
        while (refused_in_a_row < flows) : (f = (f + 1) % flows) {
            if (fx.b.admit(&fx.led, lid, .{ .pending = per_flow[f], .bytes = 1200, .buffer = true }, arena_held.*, 64)) |_| {
                refused_in_a_row += 1;
                continue;
            }
            refused_in_a_row = 0;
            fx.b.charge(&fx.led, lid, true, 1200);
            per_flow[f] += 1;
            arena_held.* += 1;
            n += 1;
        }
        return n;
    }
};

test "two individually compliant listeners are bounded by their cell" {
    var fx: Fixture = undefined;
    fx.init();
    fx.reserving = .{2};
    fx.cells[2].min_buffers = 0; // no reserve: the cell alone binds
    var held: u32 = 0;
    // Eight flows, so neither the flow nor the cell pending cap binds first.
    fx.cells[0].max_pending = null;
    try testing.expectEqual(@as(u32, 32), fx.fill(0, 8, &held));
    try testing.expectEqual(Denial{ .scope = .listener, .kind = .buffers }, fx.b.admit(&fx.led, 0, .{ .buffer = true }, held, 64).?);
    try testing.expectEqual(@as(u32, 8), fx.fill(1, 8, &held));
    try testing.expectEqual(Denial{ .scope = .cell, .kind = .buffers }, fx.b.admit(&fx.led, 1, .{ .buffer = true }, held, 64).?);
    try testing.expectEqual(@as(u32, 40), fx.cell_use[0].held.get());
    try testing.expectEqual(@as(u32, 40), fx.cell_use[0].held.getPeak());
    try testing.expectEqual(@as(u64, 40 * 1200), fx.cell_use[0].pendingBytes());
}

test "a reserve binds every other holder, the implicit cell included" {
    var fx: Fixture = undefined;
    fx.init();
    fx.cells[0].max_buffers = null;
    fx.cells[0].max_pending = null;
    fx.listeners[0].max_buffers = 40;
    fx.listeners[1].max_buffers = 40;
    var held: u32 = 0;
    // Each enforced bulk listener fits its own cap (40); together, and with
    // the implicit cell's listener, they stop at 64 - 16 = 48.
    try testing.expectEqual(@as(u32, 40), fx.fill(0, 8, &held));
    try testing.expectEqual(@as(u32, 8), fx.fill(1, 8, &held));
    try testing.expectEqual(Denial{ .scope = .reserve, .kind = .buffers }, fx.b.admit(&fx.led, 2, .{ .buffer = true }, held, 64).?);
    // The reserving cell takes its own 16 although the others hold 48.
    try testing.expectEqual(@as(u32, 16), fx.fill(3, 8, &held));
    try testing.expectEqual(@as(u32, 64), held);
    // Beyond its reserve it competes like anyone: the arena is full.
    try testing.expect(fx.b.admit(&fx.led, 3, .{ .buffer = true }, held, 64) != null);
    // A send without a buffer needs no reserve.
    try testing.expect(fx.b.admit(&fx.led, 2, .{}, held, 64) == null);
}

test "an empty datagram is an operation: pending caps bind without a buffer" {
    var fx: Fixture = undefined;
    fx.init();
    // One flow stops at its own eight.
    var n: u32 = 0;
    while (fx.b.admit(&fx.led, 0, .{ .pending = n }, 0, 64) == null) : (n += 1) fx.b.charge(&fx.led, 0, false, 0);
    try testing.expectEqual(@as(u32, 8), n);
    try testing.expectEqual(Denial{ .scope = .flow, .kind = .pending }, fx.b.admit(&fx.led, 0, .{ .pending = n }, 0, 64).?);
    // More flows stop at the cell's twenty, across both listeners.
    var more: u32 = 0;
    while (fx.b.admit(&fx.led, 1, .{ .pending = more % 8 }, 0, 64) == null) : (more += 1) fx.b.charge(&fx.led, 1, false, 0);
    try testing.expectEqual(@as(u32, 12), more);
    try testing.expectEqual(Denial{ .scope = .cell, .kind = .pending }, fx.b.admit(&fx.led, 1, .{}, 0, 64).?);
    try testing.expectEqual(@as(u32, 0), fx.cell_use[0].held.get());
    try testing.expectEqual(@as(u32, 20), fx.cell_use[0].pending.getPeak());
}

test "each completion releases exactly what its send was charged" {
    var fx: Fixture = undefined;
    fx.init();
    fx.b.charge(&fx.led, 0, true, 1200);
    fx.b.charge(&fx.led, 1, false, 0);
    fx.b.charge(&fx.led, 2, true, 99); // the implicit cell is not charged
    try testing.expectEqual(@as(u32, 2), fx.cell_use[0].pending.get());
    try testing.expectEqual(@as(u32, 1), fx.cell_use[0].held.get());
    try testing.expectEqual(@as(u32, 0), fx.cell_use[1].pending.get());
    fx.b.release(&fx.led, 1, false, 0);
    fx.b.release(&fx.led, 0, true, 1200);
    fx.b.release(&fx.led, 2, true, 99);
    for (fx.cell_use ++ fx.listener_use) |u| {
        try testing.expectEqual(@as(u32, 0), u.pending.get());
        try testing.expectEqual(@as(u32, 0), u.held.get());
        try testing.expectEqual(@as(u64, 0), u.pendingBytes());
    }
    try testing.expectEqual(@as(u32, 2), fx.cell_use[0].pending.getPeak());
}

test "flow credits are process-wide, refused at the cap and returned once" {
    var fx: Fixture = undefined;
    fx.init();
    try testing.expectEqual(Budgets.Claim.charged, fx.b.claimFlow(0));
    try testing.expectEqual(Budgets.Claim.charged, fx.b.claimFlow(1));
    try testing.expectEqual(Budgets.Claim.refused, fx.b.claimFlow(0));
    try testing.expectEqual(Budgets.Claim.uncharged, fx.b.claimFlow(2));
    try testing.expectEqual(@as(u64, 1), fx.flows[0].refused.load(.monotonic));
    fx.b.releaseFlow(1);
    try testing.expectEqual(Budgets.Claim.charged, fx.b.claimFlow(1));
    try testing.expectEqual(@as(u32, 2), fx.flows[0].peak.load(.monotonic));
    fx.b.releaseFlow(0);
    fx.b.releaseFlow(1);
    try testing.expectEqual(@as(u32, 0), fx.flows[0].live.load(.monotonic));
}

// #187. Overlap is bounded by what is retiring, whatever is open.
test "a move waits at its flow's or its cell's retiring limit, counted by scope, however few are open" {
    var fx: Fixture = undefined;
    fx.init();
    fx.cells[0].flow_max_retiring = 1;
    fx.cells[0].max_retiring = 2;
    // Three bindings open in bulk, none retiring: any move may go.
    for (0..3) |_| fx.b.opened(&fx.led, 0);
    try testing.expectEqual(@as(?RetireScope, null), fx.b.admitMove(&fx.led, 0, 0));
    // One moves: its old generation retires.
    fx.b.opened(&fx.led, 0);
    fx.b.retire(&fx.led, 0);
    try testing.expectEqual(@as(u32, 3), fx.cell_use[0].active.get());
    try testing.expectEqual(@as(u32, 1), fx.cell_use[0].retiring.get());
    // That flow already retires one: it waits. Another flow in the cell,
    // on the other listener, may still move.
    try testing.expectEqual(@as(?RetireScope, .flow), fx.b.admitMove(&fx.led, 0, 1));
    try testing.expectEqual(@as(?RetireScope, null), fx.b.admitMove(&fx.led, 1, 0));
    fx.b.opened(&fx.led, 1);
    fx.b.retire(&fx.led, 1);
    // The cell retires two on this worker: a third flow waits too.
    try testing.expectEqual(@as(?RetireScope, .cell), fx.b.admitMove(&fx.led, 0, 0));
    // The open bindings close and the active count falls to zero; the two
    // generations still retire, and the limit still binds.
    for (0..3) |_| fx.b.retire(&fx.led, 0);
    try testing.expectEqual(@as(u32, 0), fx.cell_use[0].active.get());
    for (0..3) |_| fx.b.retired(&fx.led, 0);
    try testing.expectEqual(@as(?RetireScope, .cell), fx.b.admitMove(&fx.led, 0, 0));
    // One generation's last completion: room for one more.
    fx.b.retired(&fx.led, 0);
    try testing.expectEqual(@as(?RetireScope, null), fx.b.admitMove(&fx.led, 0, 0));
    try testing.expectEqual(@as(u32, 5), fx.cell_use[0].retiring.getPeak());
    // Counted under the cell, by scope; a best-effort cell never waits.
    fx.b.deferMove(&fx.led, 0, .flow);
    fx.b.deferMove(&fx.led, 1, .cell);
    try testing.expectEqual(@as(u64, 1), fx.led.movesDeferred(0, .flow));
    try testing.expectEqual(@as(u64, 1), fx.led.movesDeferred(0, .cell));
    try testing.expectEqual(@as(?RetireScope, null), fx.b.admitMove(&fx.led, 2, 99));
    fx.b.retire(&fx.led, 2);
    try testing.expectEqual(@as(u32, 0), fx.cell_use[1].retiring.get());
}

test "a cell with as many source ports as it may have, in use, retiring or resting, gets no more on that worker until one is freed; no other cell waits" {
    var fx: Fixture = undefined;
    fx.init();
    fx.cells[0].max_source_ports = 2;
    for ([_]u16{ 0, 1 }) |lid| {
        try testing.expect(fx.b.mayUsePort(&fx.led, lid, 0));
        fx.b.opened(&fx.led, lid);
    }
    // Both open, one retiring, both at rest: two ports all the while.
    try testing.expect(!fx.b.mayUsePort(&fx.led, 0, 0));
    fx.b.retire(&fx.led, 0);
    try testing.expect(!fx.b.mayUsePort(&fx.led, 0, 0));
    fx.b.retire(&fx.led, 1);
    for ([_]u16{ 0, 1 }) |lid| {
        fx.b.portRests(&fx.led, lid);
        fx.b.retired(&fx.led, lid);
        try testing.expect(!fx.b.mayUsePort(&fx.led, lid, 0));
    }
    try testing.expect(fx.b.mayUsePort(&fx.led, 2, 0) and fx.b.mayUsePort(&fx.led, 3, 0));
    fx.b.portFreed(&fx.led, 1);
    try testing.expect(fx.b.mayUsePort(&fx.led, 0, 0));
    try testing.expect(!fx.b.mayUsePort(&fx.led, 0, 1)); // the free one is reserved
    try testing.expectEqual(@as(u32, 1), fx.cell_use[0].ports.get());
    try testing.expectEqual(@as(u32, 2), fx.cell_use[0].ports.getPeak());
    // A best-effort cell is not charged.
    fx.b.portRests(&fx.led, 2);
    try testing.expectEqual(@as(u32, 0), fx.cell_use[1].ports.get());
}

test "shed counts land under the listener's cell, by scope and kind" {
    var fx: Fixture = undefined;
    fx.init();
    fx.b.shed(&fx.led, 1, .{ .scope = .cell, .kind = .buffers });
    fx.b.shed(&fx.led, 2, .{ .scope = .reserve, .kind = .buffers });
    try testing.expectEqual(@as(u64, 1), fx.led.shedCount(0, .{ .scope = .cell, .kind = .buffers }));
    try testing.expectEqual(@as(u64, 1), fx.led.shedCount(1, .{ .scope = .reserve, .kind = .buffers }));
    try testing.expectEqual(@as(u64, 0), fx.led.shedCount(0, .{ .scope = .listener, .kind = .buffers }));
}
