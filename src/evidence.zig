//! Bounded, worker-local evidence recording. Callers supply CLOCK_MONOTONIC
//! nanoseconds; serialization is outside the event-recording path.
const std = @import("std");

/// Compact in-memory observation; JSON preserves semantic infinity and missing
/// reads rather than exposing the kernel's all-ones sentinel as finite bytes.
pub const LimitRead = union(enum) {
    unknown,
    failure: u16,
    values: struct { soft: u64, hard: u64 },

    const Value = struct { state: enum { finite, infinity }, bytes: ?u64 = null };
    const Wire = struct { soft: ?Value = null, hard: ?Value = null, errno: ?u16 = null };

    pub fn observed(soft: u64, hard: u64) LimitRead {
        return .{ .values = .{ .soft = soft, .hard = hard } };
    }
    pub fn unavailable(errno: u16) LimitRead {
        return .{ .failure = errno };
    }
    fn value(number: u64) Value {
        return if (number == std.math.maxInt(u64)) .{ .state = .infinity } else .{ .state = .finite, .bytes = number };
    }
    fn raw(v: Value) !u64 {
        return switch (v.state) {
            .infinity => if (v.bytes == null) std.math.maxInt(u64) else error.UnexpectedToken,
            .finite => if (v.bytes != null and v.bytes.? != std.math.maxInt(u64)) v.bytes.? else error.UnexpectedToken,
        };
    }
    pub fn jsonStringify(self: LimitRead, jws: anytype) !void {
        const wire: Wire = switch (self) {
            .unknown => .{},
            .failure => |e| .{ .errno = e },
            .values => |v| .{ .soft = value(v.soft), .hard = value(v.hard) },
        };
        try jws.write(wire);
    }
    pub fn jsonParse(allocator: std.mem.Allocator, source: anytype, options: std.json.ParseOptions) !LimitRead {
        const wire = try std.json.innerParse(Wire, allocator, source, options);
        if (wire.errno) |e| {
            if (wire.soft != null or wire.hard != null or e == 0) return error.UnexpectedToken;
            return unavailable(e);
        }
        if (wire.soft) |soft| return observed(try raw(soft), try raw(wire.hard orelse return error.UnexpectedToken));
        if (wire.hard != null) return error.UnexpectedToken;
        return .unknown;
    }
};

pub const RunId = [16]u8;
pub const ProcessProvenance = struct {
    schema: []const u8 = "zl4-process-provenance",
    version: u32 = 1,
    run_id: ?RunId = null,
    run_id_errno: ?u16 = null,
    run_id_error: ?[]const u8 = null,
    begin_ns: ?u64 = null,
    end_ns: ?u64 = null,
    kernel_release: Observation(KernelRelease) = .{},
    main_tid: Observation(u32) = .{},
    main_status: ThreadStatus = .{},
    main_namespace: Namespace = .{},
    memlock: struct {
        units: enum { bytes } = .bytes,
        before: Observation(LimitRead) = .{},
        attempted: bool = false,
        requested: ?LimitRead = null,
        setter: Observation(i32) = .{},
        after: Observation(LimitRead) = .{},
    } = .{},
};
pub const KernelRelease = struct {
    bytes: [64]u8,
    pub fn jsonStringify(self: KernelRelease, jws: anytype) !void {
        try jws.write(std.mem.sliceTo(&self.bytes, 0));
    }
    pub fn jsonParse(allocator: std.mem.Allocator, source: anytype, options: std.json.ParseOptions) !KernelRelease {
        const text = try std.json.innerParse([]const u8, allocator, source, options);
        if (text.len > 64 or std.mem.indexOfScalar(u8, text, 0) != null) return error.UnexpectedToken;
        var result = KernelRelease{ .bytes = @splat(0) };
        @memcpy(result.bytes[0..text.len], text);
        return result;
    }
};
/// Read times bracket handling on the observing thread, not a kernel charge.
/// Null value with neither errno nor error_name means the source was not read.
pub fn Observation(comptime T: type) type {
    return struct {
        begin_ns: ?u64 = null,
        end_ns: ?u64 = null,
        value: ?T = null,
        errno: ?u16 = null,
        error_name: ?[]const u8 = null,
    };
}
pub const ThreadStatus = struct {
    source: enum { proc_thread_self_status } = .proc_thread_self_status,
    open: Observation(i32) = .{},
    read: Observation(usize) = .{},
    cap_eff: Observation(u64) = .{},
    cap_bnd: Observation(u64) = .{},
    uid: Observation([4]u32) = .{},
    gid: Observation([4]u32) = .{},
};
pub const Namespace = struct {
    method: enum { proc_thread_self_ns_user_handle } = .proc_thread_self_ns_user_handle,
    open: Observation(i32) = .{},
    stat: Observation(struct { dev: u64, inode: u64 }) = .{},
    namespace_type: Observation(u32) = .{},
    parent: Observation(i32) = .{},
};
pub const NamespaceAssessment = enum { unknown_no_authenticated_initial_reference, inferred_descendant };
pub fn assessNamespace(ns: Namespace) NamespaceAssessment {
    // Even the v6.17 UAPI inode is not a source match for an arbitrary release.
    // EPERM is ambiguous on self-query in both initial and child namespaces.
    if (ns.open.value != null and ns.stat.value != null and ns.namespace_type.value == 0x10000000 and ns.parent.value != null and ns.parent.errno == null)
        return .inferred_descendant;
    return .unknown_no_authenticated_initial_reference;
}
pub const SetupOutcome = struct {
    requested_flags: u32,
    returned_flags: ?u32 = null,
    returned_features: ?u32 = null,
    raw: Observation(i32) = .{},
    stage: enum { validation, raw_setup, single_mmap, submission_queue, completion_queue, complete } = .validation,
    error_name: ?[]const u8 = null,
};
pub const Snapshot = struct {
    worker: u32,
    id: u8,
    purpose: enum { setup, exit },
    begin_ns: ?u64 = null,
    end_ns: ?u64 = null,
    tid: Observation(u32) = .{},
    status: ThreadStatus = .{},
    namespace: Namespace = .{},
    limits: Observation(LimitRead) = .{},
    setup: ?SetupOutcome = null,
};

pub const Kind = enum {
    ring_setup_attempt,
    worker_ready,
    send_selected,
    send_completed,
    notification_completed,
    notification_released,
    pause_requested,
    receive_cancel_submitted,
    receive_after_pause,
    worker_stopped,
    worker_init_failed,
    completion,
    cancel_requested,
    cancel_submit_failed,
    cancel_submitted,
    cancel_completed,
    connection_free,
    buffer_owned,
    buffer_released,
    buffer_release_deferred,
    buffer_pinned,
    buffer_unpinned,
    chain_released,
    intake_copied,
    reference_acquired,
    reference_released,
    send_state_settled,
};

/// Provided-buffer-ring census sampled once per `copy_cqes` batch, before any
/// completion in it is dispatched. `held` and `unpublished` are read from the
/// ring's own production bookkeeping, so combined physical occupancy is
/// measured rather than reconstructed from ownership mutations: a buffer named
/// by a copied but undispatched completion is in neither count yet, and a
/// buffer released back to the ring stays in `unpublished` until the next
/// flush publishes it. `cq_ready` bounds the buffers named by completions the
/// kernel has posted but this worker has not copied, at most one each.
pub const Census = struct {
    /// Completions in this batch; exactly this many `completion` records follow.
    copied: u16,
    /// Taken by userspace and not yet pushed back.
    held: u32,
    /// Pushed back but not yet published to the kernel.
    unpublished: u16,
    /// Added to the bound as `slack`. Unattributable to a direction, so it
    /// widens the combined figure while leaving the split incomplete.
    cq_ready: u32,
    /// One completion can name a whole span, so the bound does not hold.
    bundles: bool = false,
};

/// The category held by a buffer after an ownership event. `ring` means the
/// buffer has been returned to the provided-buffer ring; it is not retained by
/// userspace even if publication is deferred until the next flush. A whole
/// zero-copy chain takes category precedence over partial pins; otherwise any
/// remaining pin takes precedence over queued data. Pin events retain each
/// slot's identity independently of this single buffer category.
pub const Ownership = enum {
    ring,
    queued,
    zc_held,
    partial_prefix,
};

/// Absent fields mean unobserved or inapplicable, never an inferred zero.
pub const Opcode = enum {
    send,
    sendmsg,
    send_zc,
    sendmsg_zc,
};

pub const Event = struct {
    kind: Kind,
    snapshot_id: ?u8 = null,
    /// Only ENOMEM dispatch samples this. Record time follows the read on the
    /// handling thread; neither is the earlier kernel charging instant.
    limit_read: ?LimitRead = null,
    opcode: ?Opcode = null,
    payload_bytes: ?u32 = null,
    whole_chain_bytes: ?u32 = null,
    refs: ?u16 = null,
    zc_pending: ?u8 = null,
    zc_failed: ?u8 = null,
    connection: ?u32 = null,
    generation: ?u16 = null,
    direction: ?u1 = null,
    slot: ?u8 = null,
    user_data: ?u64 = null,
    target_user_data: ?u64 = null,
    cause_sequence: ?u64 = null,
    result: ?i32 = null,
    cqe_flags: ?u32 = null,
    buffer_id: ?u16 = null,
    ownership: ?Ownership = null,
    /// Pin/unpin and notification completion: this slot's prefix length.
    /// Other buffer ownership events: sum of its still-pinned prefixes.
    /// Unknown or inapplicable lengths remain null.
    partial_prefix_bytes: ?u32 = null,
    pin_count: ?u8 = null,
    /// Bit i identifies a slot with a partial-prefix pin. The corresponding
    /// buffer ID is carried by `buffer_id` on pin/unpin events.
    zc_pin: ?u8 = null,
    /// Present only on `intake_copied`.
    intake: ?Census = null,
};

pub const Record = struct {
    worker: u32,
    sequence: u64,
    monotonic_ns: ?u64,
    event: Event,
};

/// Single writer; backing storage belongs to the caller and must outlive this
/// recorder. Staged records are not overwritten until consumePublished transfers
/// them to protected transport; their absolute sequences never change.
pub const Recorder = struct {
    worker: u32 = 0,
    run_id: ?RunId = null,
    snapshots: []const Snapshot = &.{},
    storage: []Record = &.{},
    enabled: bool = false,
    used: usize = 0,
    consumed: u64 = 0,
    attempted: u64 = 0,
    sequence_exhausted: bool = false,
    dropped: u64 = 0,
    clock_regressions: u64 = 0,
    clock_failures: u64 = 0,
    uncorrelated_cancels: u64 = 0,
    last_ns: ?u64 = null,

    pub fn init(worker: u32, storage: []Record) Recorder {
        return .{ .worker = worker, .storage = storage, .enabled = true };
    }

    pub fn record(self: *Recorder, monotonic_ns: ?u64, event: Event) ?u64 {
        if (!self.enabled) return null;
        self.attempted = std.math.add(u64, self.attempted, 1) catch {
            self.sequence_exhausted = true;
            return null;
        };
        if (monotonic_ns) |ns| {
            if (self.last_ns) |last| {
                if (ns < last) self.clock_regressions += 1;
            }
            self.last_ns = ns;
        } else self.clock_failures += 1;
        if (self.used == self.storage.len) {
            self.dropped += 1;
            return null;
        }
        const sequence = self.attempted;
        self.storage[self.used] = .{
            .worker = self.worker,
            .sequence = sequence,
            .monotonic_ns = monotonic_ns,
            .event = event,
        };
        self.used += 1;
        return sequence;
    }

    /// Correlation is owned outside retained trace storage. A missing match
    /// retains the observed result but invalidates evidence, never dereferences
    /// a connection or interprets an opaque cancel token as a record offset.
    pub fn cancelCompleted(self: *Recorder, monotonic_ns: ?u64, correlation: ?@import("evidence_cancel.zig").Correlation, result: i32, flags: u32) ?u64 {
        if (!self.enabled) return null;
        var event = Event{
            .kind = .cancel_completed,
            .cause_sequence = if (correlation) |c| c.submission_sequence else null,
            .result = result,
            .cqe_flags = flags,
        };
        if (correlation) |c| {
            event.connection = c.target.connection;
            event.generation = c.target.generation;
            event.direction = c.target.direction;
            event.slot = c.target.slot;
            event.target_user_data = c.target.target_user_data;
        }
        if (event.target_user_data == null) self.uncorrelated_cancels += 1;
        return self.record(monotonic_ns, event);
    }

    pub fn records(self: *const Recorder) []const Record {
        return self.storage[0..self.used];
    }

    /// Transfer a staged prefix only after the live adapter has committed its
    /// copy to protected transport. This does not retire transport bytes: that
    /// owner must retain them until durable archive acknowledgement. Legacy
    /// callers need not consume; their complete retained export is unchanged.
    pub fn consumePublished(self: *Recorder, count: usize) !void {
        if (count > self.used) return error.InvalidStagingPrefix;
        const consumed = try std.math.add(u64, self.consumed, @intCast(count));
        const remaining = self.used - count;
        std.mem.copyForwards(Record, self.storage[0..remaining], self.storage[count..self.used]);
        self.used = remaining;
        self.consumed = consumed;
    }

    /// Serialize only while recording is stopped. A missing terminal summary
    /// or any writer/flush error means the artifact is incomplete. Consumers
    /// must not interpret loss_free as proof that the workload or lifecycle passed.
    pub fn serialize(self: *const Recorder, writer: *std.Io.Writer) !void {
        if (self.sequence_exhausted) return error.SequenceExhausted;
        if (self.consumed != 0) return error.IncompleteRetainedHistory;
        if (self.run_id) |id| {
            try std.json.Stringify.value(.{ .kind = "header", .schema = "zl4-evidence", .version = 1, .run_id = id }, .{}, writer);
        } else {
            try std.json.Stringify.value(.{ .kind = "header", .schema = "zl4-evidence", .version = 1 }, .{}, writer);
        }
        try writer.writeByte('\n');
        for (self.records()) |entry| {
            if (entry.event.snapshot_id) |id| {
                if (id >= self.snapshots.len or id >= 3) return error.InvalidSnapshotReference;
                try std.json.Stringify.value(.{ .kind = "snapshot", .snapshot = self.snapshots[id] }, .{}, writer);
                try writer.writeByte('\n');
            }
            try std.json.Stringify.value(.{ .kind = "event", .record = entry }, .{}, writer);
            try writer.writeByte('\n');
        }
        try std.json.Stringify.value(.{ .kind = "summary", .summary = self.summary() }, .{}, writer);
        try writer.writeByte('\n');
        try writer.flush();
    }

    pub fn summary(self: *const Recorder) Summary {
        return .{
            .worker = self.worker,
            .enabled = self.enabled,
            .capacity = self.storage.len,
            .recorded = self.consumed + @as(u64, @intCast(self.used)),
            .attempted = self.attempted,
            .dropped = self.dropped,
            .clock_regressions = self.clock_regressions,
            .clock_failures = self.clock_failures,
            .uncorrelated_cancels = self.uncorrelated_cancels,
            .loss_free = self.enabled and !self.sequence_exhausted and self.dropped == 0 and self.clock_regressions == 0 and self.clock_failures == 0 and self.uncorrelated_cancels == 0,
        };
    }
};

pub const Summary = struct {
    worker: u32,
    enabled: bool,
    capacity: usize,
    recorded: u64,
    attempted: u64,
    dropped: u64,
    clock_regressions: u64,
    clock_failures: u64,
    uncorrelated_cancels: u64,
    loss_free: bool,
};

/// Payload fields sum the latest event snapshots, not physical arena bytes.
pub const Peak = struct {
    buffers: u32 = 0,
    bytes: u64 = 0,
    monotonic_ns: ?u64 = null,
    queued: u32 = 0,
    zc_held: u32 = 0,
    partial_prefix: u32 = 0,
};

pub const OwnershipSummary = struct {
    invalid_events: u64,
    current_buffers: [2]u32,
    /// Latest observed payload snapshots; partial copying sends may advance
    /// queued bytes without emitting another ownership mutation.
    current_bytes: [2]u64,
    current_union_buffers: u32,
    current_union_bytes: u64,
    /// Count maxima with payload bytes and categories at that instant.
    peaks: [2]Peak,
    union_peak: Peak,
    /// Independent payload-byte maxima; these are not physical arena bytes.
    payload_peaks: [2]Peak,
    union_payload_peak: Peak,
};

const Holding = struct {
    bytes: u32,
    ownership: Ownership,
    connection: u32,
    generation: u16,
};

/// Reconciles buffer snapshots, not per-slot notification/pin lifecycles.
/// Stream worker/sequence/clock checks belong to the JSONL consumer. This
/// deliberately allocates only offline, never in the worker's recording path.
pub const OwnershipTracker = struct {
    holdings: std.AutoHashMap(u32, Holding),
    union_holds: std.AutoHashMap(u16, Holding),
    direction_buffers: [2]u32 = .{ 0, 0 },
    direction_bytes: [2]u64 = .{ 0, 0 },
    invalid_events: u64 = 0,
    peaks: [2]Peak = .{ .{}, .{} },
    union_peak: Peak = .{},
    payload_peaks: [2]Peak = .{ .{}, .{} },
    union_payload_peak: Peak = .{},

    pub fn init(allocator: std.mem.Allocator) OwnershipTracker {
        return .{
            .holdings = std.AutoHashMap(u32, Holding).init(allocator),
            .union_holds = std.AutoHashMap(u16, Holding).init(allocator),
        };
    }

    pub fn deinit(self: *OwnershipTracker) void {
        self.holdings.deinit();
        self.union_holds.deinit();
    }

    pub fn apply(self: *OwnershipTracker, record: Record) !void {
        const event = record.event;
        if (event.kind == .connection_free) {
            const connection = event.connection orelse return self.invalidate();
            _ = event.generation orelse return self.invalidate();
            var it = self.holdings.valueIterator();
            while (it.next()) |holding| {
                if (holding.connection == connection) return self.invalidate();
            }
            return;
        }
        if (!isOwnershipEvent(event)) return;
        const direction = event.direction orelse return self.invalidate();
        const bid = event.buffer_id orelse return self.invalidate();
        const ownership = event.ownership orelse return self.invalidate();
        const connection = event.connection orelse return self.invalidate();
        const generation = event.generation orelse return self.invalidate();
        const key = (@as(u32, @intCast(direction)) << 16) | bid;
        if ((event.kind == .buffer_released and ownership != .ring) or
            (event.kind == .buffer_release_deferred and ownership != .partial_prefix) or
            (event.kind == .buffer_pinned and ownership != .partial_prefix) or
            (event.kind == .buffer_owned and ownership == .ring)) return self.invalidate();
        if (self.union_holds.get(bid)) |old| {
            if (old.connection != connection or old.generation != generation) return self.invalidate();
        }
        if (ownership == .ring) {
            const removed = self.holdings.fetchRemove(key) orelse {
                self.invalidate();
                return;
            };
            self.direction_buffers[direction] -= 1;
            self.direction_bytes[direction] -= removed.value.bytes;
        } else {
            const bytes = event.payload_bytes orelse {
                self.invalidate();
                return;
            };
            if (self.holdings.get(key ^ 0x10000)) |other| {
                if (other.bytes != bytes) return self.invalidate();
            }
            if (self.holdings.get(key)) |old| {
                self.direction_bytes[direction] -= old.bytes;
            } else {
                self.direction_buffers[direction] += 1;
            }
            try self.holdings.put(key, .{ .bytes = bytes, .ownership = ownership, .connection = connection, .generation = generation });
            self.direction_bytes[direction] += bytes;
        }
        try self.refreshUnion(bid);
        self.capturePeaks(record.monotonic_ns);
    }

    pub fn summary(self: *const OwnershipTracker) OwnershipSummary {
        return .{
            .invalid_events = self.invalid_events,
            .current_buffers = self.direction_buffers,
            .current_bytes = self.direction_bytes,
            .current_union_buffers = @intCast(self.union_holds.count()),
            .current_union_bytes = unionBytes(self),
            .peaks = self.peaks,
            .union_peak = self.union_peak,
            .payload_peaks = self.payload_peaks,
            .union_payload_peak = self.union_payload_peak,
        };
    }

    fn invalidate(self: *OwnershipTracker) void {
        self.invalid_events += 1;
    }

    fn refreshUnion(self: *OwnershipTracker, bid: u16) !void {
        const first = self.holdings.get((@as(u32, 0) << 16) | bid);
        const second = self.holdings.get((@as(u32, 1) << 16) | bid);
        const selected = if (first == null) second else if (second == null) first else if (ownershipRank(first.?.ownership) >= ownershipRank(second.?.ownership)) first else second;
        if (selected) |holding| {
            try self.union_holds.put(bid, holding);
        } else {
            _ = self.union_holds.remove(bid);
        }
    }

    fn capturePeaks(self: *OwnershipTracker, at: ?u64) void {
        for (0..2) |direction| {
            var peak = Peak{ .buffers = self.direction_buffers[direction], .bytes = self.direction_bytes[direction], .monotonic_ns = at };
            var it = self.holdings.iterator();
            while (it.next()) |entry| {
                if ((entry.key_ptr.* >> 16) != direction) continue;
                switch (entry.value_ptr.ownership) {
                    .queued => peak.queued += 1,
                    .zc_held => peak.zc_held += 1,
                    .partial_prefix => peak.partial_prefix += 1,
                    .ring => {},
                }
            }
            if (peak.buffers > self.peaks[direction].buffers or (peak.buffers != 0 and peak.buffers == self.peaks[direction].buffers and peak.bytes >= self.peaks[direction].bytes))
                self.peaks[direction] = peak;
            if (peak.bytes > self.payload_peaks[direction].bytes)
                self.payload_peaks[direction] = peak;
        }

        var peak = Peak{ .buffers = @intCast(self.union_holds.count()), .bytes = unionBytes(self), .monotonic_ns = at };
        var it = self.union_holds.iterator();
        while (it.next()) |entry| {
            switch (entry.value_ptr.ownership) {
                .queued => peak.queued += 1,
                .zc_held => peak.zc_held += 1,
                .partial_prefix => peak.partial_prefix += 1,
                .ring => {},
            }
        }
        if (peak.buffers > self.union_peak.buffers or (peak.buffers != 0 and peak.buffers == self.union_peak.buffers and peak.bytes >= self.union_peak.bytes))
            self.union_peak = peak;
        if (peak.bytes > self.union_payload_peak.bytes)
            self.union_payload_peak = peak;
    }
};

/// A physical-occupancy maximum, selected by `bound`. `buffers` counts the
/// arena buffers userspace measurably held at the sampled instant, counting a
/// buffer once across both directions. `slack` bounds the buffers named by
/// completions the kernel had posted but the worker had not yet copied, at
/// one each: physically occupied, in none of the measured terms, and
/// unattributable to a direction. `bound` is their sum and is the figure the
/// headroom gate reads. The two addends are kept separate so a reader can see
/// how much of the bound was measured and how much was uncopied arrival.
/// Because the peak is selected by `bound`, `buffers` here is the measured
/// share *of that instant*, not the run-wide measured maximum: a census that
/// measured more but had nothing uncopied may have lost to it. Read `bound`
/// as the gate figure, never `buffers`.
pub const Occupancy = struct {
    buffers: u32 = 0,
    slack: u32 = 0,
    bound: u32 = 0,
    monotonic_ns: ?u64 = null,
    /// Physical occupancy per direction at the peak instant, derived from the
    /// live owned set plus the buffers this batch carries. A buffer claimed in
    /// both directions appears in both rows and once in `buffers`, so the rows
    /// may sum to more than `buffers`; that excess is cross-direction
    /// ownership, not a miscount. `slack` is in neither row.
    /// Diagnostic composition, not directional budget inputs. Like
    /// `direction_peak`, these rows require `split_established`: replay
    /// reconciliation errors retract it.
    direction: [2]u32 = .{ 0, 0 },
    /// Occupied buffers no direction can be attributed to: the unpublished
    /// set, whose direction is gone once a release lands, plus any carried
    /// buffer whose completion named no direction. Included in `buffers`,
    /// absent from `direction`. Non-zero means the split is incomplete.
    unattributed: u32 = 0,
};

/// Independent directional budget input, sampled at census instants.
/// Requires `split_established` because replay errors retract the split.
/// Maxima may occur at different instants: never sum them; use
/// `physical_peak.bound` for the combined figure. Strict increases retain
/// the first maximum's timestamp; an all-zero direction keeps null.
pub const DirectionPeak = struct {
    buffers: u32 = 0,
    monotonic_ns: ?u64 = null,
};

pub const OccupancySummary = struct {
    ownership: OwnershipSummary,
    batches: u64,
    /// A batch whose completion count disagreed with its census, a completion
    /// outside any batch, or a census without its figures.
    framing_errors: u64,
    bundles_seen: bool,
    physical_peak: Occupancy,
    /// Independent budget inputs, not composition at the combined peak.
    /// May describe different instants and must not be summed; the combined
    /// figure is `physical_peak.bound`. Both these and `physical_peak.direction`
    /// require `split_established` because replay errors retract it.
    direction_peak: [2]DirectionPeak,
    /// A census whose `held` disagreed with the live owned union at that
    /// instant. The two are independent paths to the same quantity, so a
    /// disagreement means one of them is wrong and neither may gate.
    reconcile_errors: u64,
    /// False whenever any observed figure cannot bound physical occupancy.
    /// An unestablished peak is still reported; it just cannot gate.
    established: bool,
    /// Censuses whose occupancy could not be fully attributed to a direction.
    /// Reported because the peak census may be clean while a smaller one is
    /// not: without this, a retracted split has no visible cause.
    unattributed_censuses: u64,
    /// Censuses with a non-zero `cq_ready`. Slack widens the combined bound
    /// and belongs to no row, so like `unattributed` it retracts the split
    /// over the run; counted separately so the two causes stay distinguishable.
    slack_censuses: u64,
    /// The combined bound can hold while the per-direction split does not:
    /// an unattributed remainder bounds the total without saying whose it is.
    /// The headroom gate needs per-direction rows, so it needs this flag.
    split_established: bool,
};

/// Physical arena occupancy, composed over `OwnershipTracker` rather than
/// duplicating it. Ownership events describe retention *after* an event;
/// intake describes what the worker already holds because a batch was copied.
/// The gate needs the upper bound, so the two are reconciled here.
///
/// A framing violation increments its own counter and clears `established`; it
/// never invalidates the ownership summary, so one unclassifiable completion
/// degrades a row instead of poisoning the run.
pub const OccupancyTracker = struct {
    ownership: OwnershipTracker,
    open: ?Census = null,
    open_at: ?u64 = null,
    seen: u16 = 0,
    carrying: u32 = 0,
    /// Snapshotted when a census opens: the census instant is the peak, and
    /// dispatching the batch mutates the owned set out from under it.
    open_owned_dir: [2]u32 = .{ 0, 0 },
    carried_dir: [2]u32 = .{ 0, 0 },
    carried_unattributed: u32 = 0,
    /// Per-batch dedup. `carried_keys` is (direction, buffer) so one buffer
    /// named twice in a direction counts once in that row; `carried_bids` is
    /// the buffer alone, so the union counts it once across both.
    carried_keys: std.AutoHashMap(u32, void),
    carried_bids: std.AutoHashMap(u16, void),
    batches: u64 = 0,
    framing_errors: u64 = 0,
    reconcile_errors: u64 = 0,
    /// Censuses carrying occupancy no direction could claim. Counted over
    /// every census, not just the peak: the peak is chosen by the *combined*
    /// figure, so a smaller census can be the one whose rows were incomplete.
    unattributed_censuses: u64 = 0,
    /// Censuses with uncopied completions outstanding, counted over every
    /// census for the same reason.
    slack_censuses: u64 = 0,
    bundles_seen: bool = false,
    physical_peak: Occupancy = .{},
    direction_peak: [2]DirectionPeak = .{ .{}, .{} },

    pub fn init(allocator: std.mem.Allocator) OccupancyTracker {
        return .{
            .ownership = OwnershipTracker.init(allocator),
            .carried_keys = std.AutoHashMap(u32, void).init(allocator),
            .carried_bids = std.AutoHashMap(u16, void).init(allocator),
        };
    }

    pub fn deinit(self: *OccupancyTracker) void {
        self.ownership.deinit();
        self.carried_keys.deinit();
        self.carried_bids.deinit();
    }

    /// Records in stream order. Every record reaches the ownership tracker.
    pub fn apply(self: *OccupancyTracker, record: Record) !void {
        try self.ownership.apply(record);
        switch (record.event.kind) {
            .intake_copied => {
                const census = record.event.intake orelse {
                    self.framing_errors += 1;
                    return;
                };
                // A census while a batch is open means the previous batch's
                // completions went missing: close it, but do not trust it.
                if (self.open != null) {
                    self.framing_errors += 1;
                    self.close();
                }
                if (census.bundles) self.bundles_seen = true;
                self.batches += 1;
                self.open = census;
                self.open_at = record.monotonic_ns;
                self.seen = 0;
                self.carrying = 0;
                // `held` and the live owned union are independent paths to the
                // buffers userspace already holds: the ring's own bookkeeping
                // and the replayed ownership events. The batch's own buffers
                // are not in either yet -- the ring counts them when dispatch
                // consumes them, which is after this instant.
                self.open_owned_dir = self.ownership.direction_buffers;
                if (census.held != @as(u32, @intCast(self.ownership.union_holds.count())))
                    self.reconcile_errors += 1;
                self.carried_dir = .{ 0, 0 };
                self.carried_unattributed = 0;
                self.carried_keys.clearRetainingCapacity();
                self.carried_bids.clearRetainingCapacity();
                if (census.copied == 0) self.close();
            },
            .completion => {
                const census = self.open orelse {
                    self.framing_errors += 1;
                    return;
                };
                self.seen += 1;
                // The buffer this completion names is held from the census
                // instant; it is retired by the ownership events that follow.
                if (record.event.buffer_id) |bid| {
                    if (record.event.direction) |dir| {
                        const key = (@as(u32, dir) << 16) | bid;
                        if (!self.carried_keys.contains(key)) {
                            try self.carried_keys.put(key, {});
                            self.carried_dir[dir] += 1;
                        }
                    } else self.carried_unattributed += 1;
                    // Deduped within the batch only: two records naming one
                    // buffer are one physical buffer. Deliberately *not*
                    // deduped against the replayed owned set -- that would
                    // make the combined bound depend on an identity whose
                    // disagreement (`reconcile_errors`) does not clear
                    // `established`, so a spurious replay hold would lower
                    // the gate figure unflagged. Overlap is counted twice and
                    // the bound errs high, which is the safe direction.
                    if (!self.carried_bids.contains(bid)) {
                        try self.carried_bids.put(bid, {});
                        self.carrying += 1;
                    }
                }
                if (self.seen >= census.copied) self.close();
            },
            else => {},
        }
    }

    pub fn summary(self: *const OccupancyTracker) OccupancySummary {
        const ownership = self.ownership.summary();
        // Slack is not a condition here: it is added into the bound, so a
        // census with uncopied completions still yields a valid upper bound.
        const established = self.framing_errors == 0 and
            !self.bundles_seen and
            self.open == null and
            ownership.invalid_events == 0;
        return .{
            .ownership = ownership,
            .batches = self.batches,
            .framing_errors = self.framing_errors,
            .bundles_seen = self.bundles_seen,
            .physical_peak = self.physical_peak,
            .direction_peak = self.direction_peak,
            .reconcile_errors = self.reconcile_errors,
            .unattributed_censuses = self.unattributed_censuses,
            .slack_censuses = self.slack_censuses,
            .established = established,
            // Subsumes `physical_peak.unattributed == 0` and `.slack == 0`,
            // since the peak is itself a census; a run-wide claim needs the
            // run-wide counts.
            .split_established = established and
                self.reconcile_errors == 0 and
                self.unattributed_censuses == 0 and
                self.slack_censuses == 0,
        };
    }

    /// The peak is the census instant: every buffer the batch names is still
    /// undispatched there, while dispatch only trades intake for ownership.
    /// It is selected by the bound, not by measured occupancy alone: a census
    /// measuring less but with more completions still uncopied can be the
    /// instant whose true occupancy was highest. When every census has zero
    /// slack the two keys coincide.
    fn close(self: *OccupancyTracker) void {
        const census = self.open orelse return;
        const buffers = census.held + census.unpublished + self.carrying;
        const bound = buffers + census.cq_ready;
        const unattributed = census.unpublished + self.carried_unattributed;
        if (unattributed > 0) self.unattributed_censuses += 1;
        if (census.cq_ready > 0) self.slack_censuses += 1;
        const rows: [2]u32 = .{
            self.open_owned_dir[0] + self.carried_dir[0],
            self.open_owned_dir[1] + self.carried_dir[1],
        };
        for (rows, 0..) |count, direction| {
            if (count > self.direction_peak[direction].buffers) self.direction_peak[direction] = .{
                .buffers = count,
                .monotonic_ns = self.open_at,
            };
        }
        if (bound > self.physical_peak.bound) self.physical_peak = .{
            .buffers = buffers,
            .slack = census.cq_ready,
            .bound = bound,
            .monotonic_ns = self.open_at,
            .direction = rows,
            .unattributed = unattributed,
        };
        self.open = null;
        self.open_at = null;
        self.seen = 0;
        self.carrying = 0;
        self.carried_dir = .{ 0, 0 };
        self.carried_unattributed = 0;
    }
};

fn isOwnershipEvent(event: Event) bool {
    return switch (event.kind) {
        .buffer_owned, .buffer_released, .buffer_release_deferred, .buffer_pinned, .buffer_unpinned => true,
        else => false,
    };
}

fn ownershipRank(ownership: Ownership) u2 {
    return switch (ownership) {
        .ring => 0,
        .queued => 1,
        .partial_prefix => 2,
        .zc_held => 3,
    };
}

fn unionBytes(self: *const OwnershipTracker) u64 {
    var bytes: u64 = 0;
    var it = self.union_holds.iterator();
    while (it.next()) |entry| bytes += entry.value_ptr.bytes;
    return bytes;
}

test "reference transitions retain optional exact fields through version one JSONL" {
    var storage: [3]Record = undefined;
    var recorder = Recorder.init(7, &storage);
    for ([_]Kind{ .reference_acquired, .reference_released, .send_state_settled }, 0..) |kind, i| {
        _ = recorder.record(i + 1, .{
            .kind = kind,
            .refs = if (i == 0) 65535 else 0,
            .connection = 0xFFFFFF,
            .generation = 65535,
            .direction = 1,
            .slot = 7,
            .user_data = 0xFFFFFFFFFFFFFFFF,
            .zc_pending = 128,
            .zc_failed = 128,
            .zc_pin = 0,
        });
    }
    var bytes: [8192]u8 = undefined;
    var writer = std.Io.Writer.fixed(&bytes);
    try recorder.serialize(&writer);
    var lines = std.mem.tokenizeScalar(u8, writer.buffered(), '\n');
    _ = lines.next().?;
    const Row = struct { kind: []const u8, record: Record };
    for (recorder.records()) |expected| {
        const parsed = try std.json.parseFromSlice(Row, std.testing.allocator, lines.next().?, .{});
        defer parsed.deinit();
        try std.testing.expectEqualDeep(expected, parsed.value.record);
    }
    try std.testing.expect(recorder.summary().loss_free);
    _ = recorder.record(4, .{ .kind = .reference_acquired, .refs = null });
    try std.testing.expectEqual(@as(u64, 1), recorder.summary().dropped);
    try std.testing.expect(!recorder.summary().loss_free);
}

test "raw creator evidence roundtrips and EPERM never proves initial namespace membership" {
    var snapshot = Snapshot{ .worker = 7, .id = 0, .purpose = .setup };
    snapshot.tid = .{ .value = 123 };
    snapshot.status.cap_eff = .{ .value = 0x4000 };
    snapshot.status.cap_bnd = .{ .value = 0xffff };
    snapshot.status.uid = .{ .value = .{ 1000, 1000, 1000, 1000 } };
    snapshot.status.gid = .{ .value = .{ 1001, 1001, 1001, 1001 } };
    snapshot.namespace.open = .{ .value = 4 };
    snapshot.namespace.stat = .{ .value = .{ .dev = 5, .inode = 4026531837 } };
    snapshot.namespace.namespace_type = .{ .value = 0x10000000 };
    snapshot.namespace.parent = .{ .errno = 1 };
    snapshot.limits = .{ .value = LimitRead.observed(4096, std.math.maxInt(u64)) };
    snapshot.setup = .{ .requested_flags = 0x1000, .raw = .{ .errno = 12 }, .stage = .raw_setup, .error_name = "SystemResources" };
    try std.testing.expectEqual(NamespaceAssessment.unknown_no_authenticated_initial_reference, assessNamespace(snapshot.namespace));
    var bytes: [8192]u8 = undefined;
    var writer = std.Io.Writer.fixed(&bytes);
    try std.json.Stringify.value(snapshot, .{}, &writer);
    const parsed = try std.json.parseFromSlice(Snapshot, std.testing.allocator, writer.buffered(), .{});
    defer parsed.deinit();
    try std.testing.expectEqualDeep(snapshot, parsed.value);
    snapshot.namespace.parent = .{ .value = 8 };
    try std.testing.expectEqual(NamespaceAssessment.inferred_descendant, assessNamespace(snapshot.namespace));
}

test "memlock observations roundtrip infinity and independent read failures without invented zero" {
    const reads = [_]LimitRead{
        LimitRead.observed(4096, std.math.maxInt(u64)),
        LimitRead.unavailable(1),
        LimitRead.unavailable(5),
    };
    var bytes: [2048]u8 = undefined;
    var writer = std.Io.Writer.fixed(&bytes);
    try std.json.Stringify.value(reads, .{}, &writer);
    try std.testing.expect(std.mem.indexOf(u8, writer.buffered(), "infinity") != null);
    try std.testing.expect(std.mem.indexOf(u8, writer.buffered(), "\"soft\":null") != null);
    const parsed = try std.json.parseFromSlice([3]LimitRead, std.testing.allocator, writer.buffered(), .{});
    defer parsed.deinit();
    try std.testing.expectEqualDeep(reads, parsed.value);
    try std.testing.expect(@sizeOf(LimitRead) <= 24);
}

test "disabled recording is inert while bounded recording reports every lost event" {
    var disabled = Recorder{};
    try std.testing.expectEqual(@as(?u64, null), disabled.record(1, .{ .kind = .completion }));
    try std.testing.expectEqual(@as(u64, 0), disabled.summary().attempted);
    try std.testing.expect(!disabled.summary().enabled);

    var storage: [1]Record = undefined;
    var recorder = Recorder.init(0, &storage);
    _ = recorder.record(10, .{ .kind = .completion });
    try std.testing.expectEqual(@as(?u64, null), recorder.record(20, .{ .kind = .completion }));
    try std.testing.expectEqual(@as(?u64, null), recorder.record(30, .{ .kind = .connection_free }));
    try std.testing.expectEqual(@as(u64, 3), recorder.summary().attempted);
    try std.testing.expectEqual(@as(u64, 2), recorder.summary().dropped);
    try std.testing.expectEqual(@as(usize, 1), recorder.records().len);
    try std.testing.expectEqual(@as(u64, 10), recorder.records()[0].monotonic_ns);
    try std.testing.expect(!recorder.summary().loss_free);

    var empty = Recorder.init(1, &.{});
    _ = empty.record(1, .{ .kind = .completion });
    try std.testing.expect(empty.summary().enabled);
    try std.testing.expectEqual(@as(u64, 1), empty.summary().dropped);
}

test "clock regressions invalidate evidence without rewriting observed timestamps" {
    var storage: [3]Record = undefined;
    var recorder = Recorder.init(0, &storage);
    _ = recorder.record(100, .{ .kind = .completion });
    _ = recorder.record(99, .{ .kind = .completion });
    _ = recorder.record(100, .{ .kind = .completion });
    _ = recorder.record(90, .{ .kind = .completion });
    try std.testing.expectEqual(@as(u64, 99), recorder.records()[1].monotonic_ns);
    try std.testing.expectEqual(@as(u64, 2), recorder.summary().clock_regressions);
    try std.testing.expect(!recorder.summary().loss_free);
}

test "cancel completions correlate repeated targets by submission sequence" {
    var storage: [4]Record = undefined;
    var recorder = Recorder.init(2, &storage);
    const first = recorder.record(100, .{ .kind = .cancel_submitted, .target_user_data = 0xfedcba9876543210 }).?;
    const second = recorder.record(101, .{ .kind = .cancel_submitted, .target_user_data = 0xfedcba9876543210 }).?;
    const cancels = @import("evidence_cancel.zig");
    var entries: [2]cancels.Entry = undefined;
    var ledger = try cancels.Ledger.init(&entries);
    const target = cancels.Target{ .target_user_data = 0xfedcba9876543210 };
    const first_token = try ledger.reserve(first, target);
    const second_token = try ledger.reserve(second, target);
    // Deliberately poison the retained submission values. This tests ownership
    // independence, not permission to recycle a live trace or export this wire.
    storage[0].event = .{ .kind = .worker_ready };
    storage[1].event = .{ .kind = .worker_ready };
    _ = recorder.cancelCompleted(102, try ledger.complete(second_token), -114, 0);
    _ = recorder.cancelCompleted(103, try ledger.complete(first_token), -2, 0);
    const records = recorder.records();
    try std.testing.expectEqual(@as(?u64, 2), records[2].event.cause_sequence);
    try std.testing.expectEqual(@as(?u64, 1), records[3].event.cause_sequence);
    try std.testing.expectEqual(@as(?u64, 0xfedcba9876543210), records[2].event.target_user_data);
    try std.testing.expectEqual(@as(?i32, -114), records[2].event.result);
    try std.testing.expectEqual(@as(?i32, -2), records[3].event.result);
    try std.testing.expect(recorder.summary().loss_free);
}

test "uncorrelated cancellations retain their raw result and invalidate evidence" {
    var storage: [4]Record = undefined;
    var recorder = Recorder.init(0, &storage);
    _ = recorder.record(1, .{ .kind = .completion });
    _ = recorder.cancelCompleted(2, null, -2, 0);
    _ = recorder.cancelCompleted(3, null, -114, 0);
    _ = recorder.cancelCompleted(4, null, 0, 0);
    try std.testing.expectEqual(@as(u64, 3), recorder.summary().uncorrelated_cancels);
    try std.testing.expectEqual(@as(usize, 4), recorder.records().len);
    try std.testing.expectEqual(@as(?u64, null), recorder.records()[1].event.target_user_data);
    try std.testing.expectEqual(@as(?i32, -2), recorder.records()[1].event.result);
    try std.testing.expect(!recorder.summary().loss_free);
}

test "ownership tracking reconciles overlapping claims and records peaks" {
    var tracker = OwnershipTracker.init(std.testing.allocator);
    defer tracker.deinit();

    try tracker.apply(.{ .worker = 0, .sequence = 1, .monotonic_ns = 10, .event = .{
        .kind = .buffer_owned,
        .buffer_id = 7,
        .payload_bytes = 64,
        .ownership = .queued,
        .direction = 0,
        .connection = 1,
        .generation = 1,
    } });
    try tracker.apply(.{ .worker = 0, .sequence = 2, .monotonic_ns = 20, .event = .{
        .kind = .buffer_owned,
        .buffer_id = 7,
        .payload_bytes = 64,
        .ownership = .partial_prefix,
        .direction = 1,
        .connection = 1,
        .generation = 1,
    } });
    var current = tracker.summary();
    try std.testing.expectEqual(@as([2]u32, .{ 1, 1 }), current.current_buffers);
    try std.testing.expectEqual(@as(u32, 1), current.current_union_buffers);
    try std.testing.expectEqual(@as(u64, 64), current.current_union_bytes);
    try std.testing.expectEqual(@as(u32, 1), current.union_peak.buffers);
    try std.testing.expectEqual(@as(u32, 1), current.union_peak.partial_prefix);

    try tracker.apply(.{ .worker = 0, .sequence = 3, .monotonic_ns = 30, .event = .{
        .kind = .buffer_released,
        .buffer_id = 7,
        .ownership = .ring,
        .direction = 0,
        .connection = 1,
        .generation = 1,
    } });
    try tracker.apply(.{ .worker = 0, .sequence = 4, .monotonic_ns = 40, .event = .{
        .kind = .buffer_unpinned,
        .buffer_id = 7,
        .payload_bytes = 64,
        .ownership = .ring,
        .direction = 1,
        .connection = 1,
        .generation = 1,
    } });
    current = tracker.summary();
    try std.testing.expectEqual(@as(u32, 0), current.current_union_buffers);
    try std.testing.expectEqual(@as(u64, 0), current.current_union_bytes);
    try std.testing.expectEqual(@as(u64, 0), current.invalid_events);
}

test "buffer count peak survives a lower payload byte total" {
    var tracker = OwnershipTracker.init(std.testing.allocator);
    defer tracker.deinit();
    const events = [_]Event{
        .{ .kind = .buffer_owned, .buffer_id = 1, .direction = 0, .ownership = .queued, .payload_bytes = 1000, .connection = 1, .generation = 1 },
        .{ .kind = .buffer_released, .buffer_id = 1, .direction = 0, .ownership = .ring, .connection = 1, .generation = 1 },
        .{ .kind = .buffer_owned, .buffer_id = 2, .direction = 0, .ownership = .queued, .payload_bytes = 1, .connection = 1, .generation = 1 },
        .{ .kind = .buffer_owned, .buffer_id = 3, .direction = 0, .ownership = .queued, .payload_bytes = 1, .connection = 1, .generation = 1 },
    };
    for (events, 1..) |event, sequence| {
        try tracker.apply(.{ .worker = 0, .sequence = sequence, .monotonic_ns = sequence, .event = event });
    }
    const result = tracker.summary();
    try std.testing.expectEqual(@as(u32, 2), result.peaks[0].buffers);
    try std.testing.expectEqual(@as(u32, 2), result.union_peak.buffers);
    try std.testing.expectEqual(@as(u64, 2), result.union_peak.bytes);
    try std.testing.expectEqual(@as(u64, 1000), result.payload_peaks[0].bytes);
    try std.testing.expectEqual(@as(u64, 1000), result.union_payload_peak.bytes);
    try std.testing.expectEqual(@as(?u64, 1), result.union_payload_peak.monotonic_ns);
}

test "after-pause observations cannot overwrite or resurrect ownership" {
    var tracker = OwnershipTracker.init(std.testing.allocator);
    defer tracker.deinit();
    const events = [_]Event{
        .{ .kind = .buffer_owned, .buffer_id = 1, .direction = 0, .ownership = .queued, .payload_bytes = 32, .connection = 1, .generation = 1 },
        .{ .kind = .receive_after_pause, .buffer_id = 1, .direction = 0, .ownership = .queued, .payload_bytes = 96 },
        .{ .kind = .buffer_released, .buffer_id = 1, .direction = 0, .ownership = .ring, .connection = 1, .generation = 1 },
        .{ .kind = .receive_after_pause, .buffer_id = 1, .direction = 0, .ownership = .ring, .payload_bytes = 32 },
    };
    for (events, 1..) |event, sequence| {
        try tracker.apply(.{ .worker = 0, .sequence = sequence, .monotonic_ns = sequence, .event = event });
    }
    const result = tracker.summary();
    try std.testing.expectEqual(@as(u64, 32), result.union_payload_peak.bytes);
    try std.testing.expectEqual(@as(u32, 0), result.current_union_buffers);
    try std.testing.expectEqual(@as(u64, 0), result.invalid_events);
}

test "ownership cannot be released by another connection or generation" {
    inline for (.{ false, true }) |different_connection| {
        var tracker = OwnershipTracker.init(std.testing.allocator);
        defer tracker.deinit();
        try tracker.apply(.{ .worker = 0, .sequence = 1, .monotonic_ns = 1, .event = .{
            .kind = .buffer_owned,
            .buffer_id = 1,
            .direction = 0,
            .ownership = .queued,
            .payload_bytes = 64,
            .connection = 2,
            .generation = 3,
        } });
        try tracker.apply(.{ .worker = 0, .sequence = 2, .monotonic_ns = 2, .event = .{
            .kind = .buffer_released,
            .buffer_id = 1,
            .direction = 0,
            .ownership = .ring,
            .connection = if (different_connection) 9 else 2,
            .generation = if (different_connection) 3 else 9,
        } });
        try std.testing.expectEqual(@as(u64, 1), tracker.summary().invalid_events);
        try std.testing.expectEqual(@as(u32, 1), tracker.summary().current_union_buffers);
    }
}

test "ownership rejects conflicting overlaps and free with live buffers" {
    const cases = [_]Event{
        .{ .kind = .buffer_owned, .buffer_id = 1, .direction = 1, .ownership = .queued, .payload_bytes = 64, .connection = 9, .generation = 3 },
        .{ .kind = .buffer_owned, .buffer_id = 1, .direction = 1, .ownership = .queued, .payload_bytes = 32, .connection = 2, .generation = 3 },
        .{ .kind = .buffer_owned, .buffer_id = 1, .direction = 0, .ownership = .queued, .payload_bytes = 64 },
        .{ .kind = .buffer_released, .buffer_id = 1, .direction = 0, .ownership = .queued, .payload_bytes = 64, .connection = 2, .generation = 3 },
        .{ .kind = .connection_free, .connection = 2, .generation = 3 },
    };
    for (cases) |event| {
        var tracker = OwnershipTracker.init(std.testing.allocator);
        defer tracker.deinit();
        try tracker.apply(.{ .worker = 0, .sequence = 1, .monotonic_ns = 1, .event = .{
            .kind = .buffer_owned,
            .buffer_id = 1,
            .direction = 0,
            .ownership = .queued,
            .payload_bytes = 64,
            .connection = 2,
            .generation = 3,
        } });
        try tracker.apply(.{ .worker = 0, .sequence = 2, .monotonic_ns = 2, .event = event });
        try std.testing.expectEqual(@as(u64, 1), tracker.summary().invalid_events);
        try std.testing.expectEqual(@as(u32, 1), tracker.summary().current_union_buffers);
        try std.testing.expectEqual(@as(u64, 64), tracker.summary().current_union_bytes);
    }
}

test "intake accounting counts buffers a batch holds before dispatch retires them" {
    // Two already-completed closing receives copied in one batch. Each is
    // acquired and released inside its own dispatch, so ownership peaks see
    // one buffer at a time; physically the arena held both from the instant
    // `copy_cqes` returned. Worked example from the design: `bid 3` and
    // `bid 9`, both direction 0, ring empty of other holdings.
    var tracker = OccupancyTracker.init(std.testing.allocator);
    defer tracker.deinit();
    var sequence: u64 = 0;
    const emit = struct {
        fn f(t: *OccupancyTracker, s: *u64, at: u64, event: Event) !void {
            s.* += 1;
            try t.apply(.{ .worker = 0, .sequence = s.*, .monotonic_ns = at, .event = event });
        }
    }.f;

    try emit(&tracker, &sequence, 10, .{ .kind = .intake_copied, .intake = .{
        .copied = 2,
        .held = 0,
        .unpublished = 0,
        .cq_ready = 0,
    } });
    for ([_]u16{ 3, 9 }) |bid| {
        try emit(&tracker, &sequence, 11, .{ .kind = .completion, .buffer_id = bid, .direction = 0, .connection = 7, .generation = 1, .result = 0 });
        try emit(&tracker, &sequence, 11, .{ .kind = .buffer_owned, .buffer_id = bid, .direction = 0, .connection = 7, .generation = 1, .ownership = .queued, .payload_bytes = 0 });
        try emit(&tracker, &sequence, 11, .{ .kind = .buffer_released, .buffer_id = bid, .direction = 0, .connection = 7, .generation = 1, .ownership = .ring, .payload_bytes = 0 });
    }

    const summary = tracker.summary();
    // The defect this exists to correct: ownership alone reports one.
    try std.testing.expectEqual(@as(u32, 1), summary.ownership.union_peak.buffers);
    try std.testing.expectEqual(@as(u32, 2), summary.physical_peak.buffers);
    // Nothing uncopied, so the bound is the measured figure.
    try std.testing.expectEqual(@as(u32, 2), summary.physical_peak.bound);
    try std.testing.expectEqual(@as(?u64, 10), summary.physical_peak.monotonic_ns);
    try std.testing.expectEqual(@as(u64, 1), summary.batches);
    try std.testing.expectEqual(@as(u64, 0), summary.framing_errors);
    try std.testing.expect(summary.established);
}

test "a batch holding buffers in both directions reports each direction separately and the union once" {
    // Worked example. Userspace already holds three distinct buffers when the
    // batch is copied: `bid 1` in direction 0, `bid 2` in direction 1, and
    // `bid 3` in *both* directions -- one physical buffer, two directional
    // claims. The ring's `held` therefore reads 3, not 4. The batch then
    // carries one further buffer per direction.
    //
    // Rows: direction 0 holds bids 1, 3, 5 = 3. Direction 1 holds bids 2, 3,
    // 6 = 3. They sum to 6, but only 5 physical buffers exist -- `bid 3` is
    // counted once in the union and once in each row, which is exactly what
    // "report each direction separately and count cross-direction ownership
    // once" asks for.
    var tracker = OccupancyTracker.init(std.testing.allocator);
    defer tracker.deinit();
    var sequence: u64 = 0;
    const emit = struct {
        fn f(t: *OccupancyTracker, s: *u64, at: u64, event: Event) !void {
            s.* += 1;
            try t.apply(.{ .worker = 0, .sequence = s.*, .monotonic_ns = at, .event = event });
        }
    }.f;

    // Prior ownership, established before this batch is copied.
    try emit(&tracker, &sequence, 10, .{ .kind = .buffer_owned, .buffer_id = 1, .direction = 0, .connection = 7, .generation = 1, .ownership = .queued, .payload_bytes = 100 });
    try emit(&tracker, &sequence, 11, .{ .kind = .buffer_owned, .buffer_id = 2, .direction = 1, .connection = 8, .generation = 1, .ownership = .queued, .payload_bytes = 200 });
    try emit(&tracker, &sequence, 12, .{ .kind = .buffer_owned, .buffer_id = 3, .direction = 0, .connection = 9, .generation = 1, .ownership = .queued, .payload_bytes = 300 });
    try emit(&tracker, &sequence, 13, .{ .kind = .buffer_owned, .buffer_id = 3, .direction = 1, .connection = 9, .generation = 1, .ownership = .queued, .payload_bytes = 300 });

    try emit(&tracker, &sequence, 20, .{ .kind = .intake_copied, .intake = .{
        .copied = 2,
        .held = 3,
        .unpublished = 0,
        .cq_ready = 0,
    } });
    try emit(&tracker, &sequence, 21, .{ .kind = .completion, .buffer_id = 5, .direction = 0, .connection = 7, .generation = 1, .result = 0 });
    try emit(&tracker, &sequence, 21, .{ .kind = .completion, .buffer_id = 6, .direction = 1, .connection = 8, .generation = 1, .result = 0 });

    const summary = tracker.summary();
    const peak = summary.physical_peak;
    try std.testing.expectEqual(@as(u32, 3), peak.direction[0]);
    try std.testing.expectEqual(@as(u32, 3), peak.direction[1]);
    // The union counts `bid 3` once, so it is one less than the rows' sum.
    try std.testing.expectEqual(@as(u32, 5), peak.buffers);
    try std.testing.expectEqual(@as(u32, 0), peak.unattributed);
    // `held` agreed with the live owned union at the census instant.
    try std.testing.expectEqual(@as(u64, 0), summary.reconcile_errors);
    try std.testing.expectEqual(@as(u64, 0), summary.framing_errors);
    try std.testing.expect(summary.established);
    try std.testing.expect(summary.split_established);
    try std.testing.expectEqual(@as(u64, 0), summary.unattributed_censuses);
}

test "directional maximum advances at a smaller combined census" {
    var tracker = OccupancyTracker.init(std.testing.allocator);
    defer tracker.deinit();
    // First census carries three direction-0 buffers; the next carries two
    // direction-1 buffers. Neither batch leaves replayed ownership behind.
    const events = [_]Event{
        .{ .kind = .intake_copied, .intake = .{ .copied = 3, .held = 0, .unpublished = 0, .cq_ready = 0 } },
        .{ .kind = .completion, .buffer_id = 1, .direction = 0 },
        .{ .kind = .completion, .buffer_id = 2, .direction = 0 },
        .{ .kind = .completion, .buffer_id = 3, .direction = 0 },
        .{ .kind = .intake_copied, .intake = .{ .copied = 2, .held = 0, .unpublished = 0, .cq_ready = 0 } },
        .{ .kind = .completion, .buffer_id = 4, .direction = 1 },
        .{ .kind = .completion, .buffer_id = 5, .direction = 1 },
    };
    for (events, 1..) |event, sequence| {
        try tracker.apply(.{ .worker = 0, .sequence = sequence, .monotonic_ns = sequence * 10, .event = event });
    }
    const summary = tracker.summary();
    try std.testing.expect(summary.split_established);
    try std.testing.expectEqual(@as(u32, 3), summary.physical_peak.bound);
    try std.testing.expectEqual(@as([2]u32, .{ 3, 0 }), summary.physical_peak.direction);
    try std.testing.expectEqual(@as(u32, 2), summary.direction_peak[1].buffers);
    try std.testing.expectEqual(@as(?u64, 50), summary.direction_peak[1].monotonic_ns);
}

test "directional budgets retain distinct first maxima rather than combined peak composition" {
    var tracker = OccupancyTracker.init(std.testing.allocator);
    defer tracker.deinit();
    var sequence: u64 = 0;
    const emit = struct {
        fn f(t: *OccupancyTracker, s: *u64, at: u64, event: Event) !void {
            s.* += 1;
            try t.apply(.{ .worker = 0, .sequence = s.*, .monotonic_ns = at, .event = event });
        }
    }.f;
    // One persistent owned buffer in each direction. Carried buffers are
    // distinct from those holdings; this does not decide owned/carried dedup.
    for (0..2) |direction| {
        try emit(&tracker, &sequence, 1, .{ .kind = .buffer_owned, .buffer_id = @intCast(direction), .direction = @intCast(direction), .connection = 7, .generation = 1, .ownership = .queued, .payload_bytes = 64 });
    }
    // Census rows are (3,1), (1,4), (3,1). The last ties direction 0,
    // which must retain time 10. Independent maxima sum to 7, not total 5.
    for ([_]u16{ 2, 3, 2 }, 0..) |copied, index| {
        const at: u64 = (index + 1) * 10;
        try emit(&tracker, &sequence, at, .{ .kind = .intake_copied, .intake = .{ .copied = copied, .held = 2, .unpublished = 0, .cq_ready = 0 } });
        for (0..copied) |bid| {
            try emit(&tracker, &sequence, at + 1, .{ .kind = .completion, .buffer_id = @intCast(bid + 10), .direction = if (index == 1) 1 else 0 });
        }
    }
    const summary = tracker.summary();
    try std.testing.expect(summary.split_established);
    try std.testing.expectEqualDeep([2]DirectionPeak{
        .{ .buffers = 3, .monotonic_ns = 10 },
        .{ .buffers = 4, .monotonic_ns = 20 },
    }, summary.direction_peak);
    try std.testing.expectEqual(@as(u32, 5), summary.physical_peak.bound);
    try std.testing.expectEqual(@as(?u64, 20), summary.physical_peak.monotonic_ns);
    try std.testing.expectEqual(@as([2]u32, .{ 1, 4 }), summary.physical_peak.direction);
    try std.testing.expectEqual(@as(u32, 0), summary.physical_peak.unattributed);
}

test "an unpublished remainder bounds occupancy without attributing a direction" {
    // A buffer released to `ring` stays physically occupied until the next
    // flush, and its direction is gone by then. Two such buffers must widen
    // the combined bound while leaving the per-direction split unestablished.
    var tracker = OccupancyTracker.init(std.testing.allocator);
    defer tracker.deinit();
    try tracker.apply(.{ .worker = 0, .sequence = 1, .monotonic_ns = 30, .event = .{ .kind = .intake_copied, .intake = .{
        .copied = 0,
        .held = 0,
        .unpublished = 2,
        .cq_ready = 0,
    } } });

    const summary = tracker.summary();
    try std.testing.expectEqual(@as(u32, 2), summary.physical_peak.buffers);
    try std.testing.expectEqual(@as(u32, 2), summary.physical_peak.unattributed);
    try std.testing.expectEqual(@as(u32, 0), summary.physical_peak.direction[0]);
    try std.testing.expectEqual(@as(u32, 0), summary.physical_peak.direction[1]);
    // The combined bound still holds; only the split does not.
    try std.testing.expect(summary.established);
    try std.testing.expect(!summary.split_established);
    // Reported, so a consumer can see the split was retracted by an
    // unattributed census rather than by the reconcile identity.
    try std.testing.expectEqual(@as(u64, 1), summary.unattributed_censuses);
}

test "a batch naming an already-owned buffer keeps the combined bound ring-authoritative" {
    // The combined bound is `held + unpublished + carrying`. `held` and
    // `unpublished` are the ring's own production bookkeeping; `carrying` is
    // reconstructed, but only from framing-checked records inside the batch,
    // and a framing violation clears `established`. `carrying` must not also
    // depend on the replayed ownership set, because a disagreement there
    // increments `reconcile_errors`, which deliberately does not clear
    // `established` -- so a spurious replay hold would silently *lower* the
    // figure the headroom gate reads, with no flag raised.
    //
    // `bid 3` is owned in direction 0 when the batch is copied, and the
    // batch's single completion names that same buffer. Excluding it because
    // the replay claims to hold it yields a combined figure of 1; counting it
    // yields 2. An upper bound must err high: a loose bound fails a gate it
    // should have passed, an undercount passes one it should have failed.
    var tracker = OccupancyTracker.init(std.testing.allocator);
    defer tracker.deinit();
    var sequence: u64 = 0;
    const emit = struct {
        fn f(t: *OccupancyTracker, s: *u64, at: u64, event: Event) !void {
            s.* += 1;
            try t.apply(.{ .worker = 0, .sequence = s.*, .monotonic_ns = at, .event = event });
        }
    }.f;

    try emit(&tracker, &sequence, 40, .{ .kind = .buffer_owned, .buffer_id = 3, .direction = 0, .connection = 7, .generation = 1, .ownership = .queued, .payload_bytes = 128 });
    try emit(&tracker, &sequence, 41, .{ .kind = .intake_copied, .intake = .{
        .copied = 1,
        .held = 1,
        .unpublished = 0,
        .cq_ready = 0,
    } });
    try emit(&tracker, &sequence, 42, .{ .kind = .completion, .buffer_id = 3, .direction = 0, .connection = 7, .generation = 1, .result = 0 });

    const summary = tracker.summary();
    try std.testing.expectEqual(@as(u32, 2), summary.physical_peak.buffers);
    // Decision 3 retains this conservative overlap in the row intentionally,
    // keeping the diagnostic convention without additional bookkeeping.
    // Directional dedup could tighten the estimate under split_established;
    // it is declined, not unsafe. Production reachability remains unproved.
    try std.testing.expectEqual(@as(u32, 2), summary.physical_peak.direction[0]);
    try std.testing.expectEqual(@as(u32, 0), summary.physical_peak.direction[1]);
    try std.testing.expectEqual(@as(u32, 0), summary.physical_peak.unattributed);
    // `held` agreed with the live owned union, so the identity is not what
    // this test exercises: the bound must be conservative even with a clean
    // reconcile.
    try std.testing.expectEqual(@as(u64, 0), summary.reconcile_errors);
    try std.testing.expectEqual(@as(u64, 0), summary.framing_errors);
    try std.testing.expect(summary.established);
    try std.testing.expect(summary.split_established);
}

test "an unattributed census clears the split even when an earlier census is the peak" {
    // `split_established` is a claim about the run, not about one instant.
    // Two censuses: the first is the combined peak and is fully attributed,
    // the second is smaller but carries an unpublished remainder whose
    // direction is gone. Reading `unattributed` from the peak census alone
    // would report a split the run cannot deliver, because the second
    // census's rows were incomplete and no flag would say so.
    //
    // The combined bound is untouched -- it still holds at every census --
    // so `established` stays true and only the split is retracted.
    var tracker = OccupancyTracker.init(std.testing.allocator);
    defer tracker.deinit();
    var sequence: u64 = 0;
    const emit = struct {
        fn f(t: *OccupancyTracker, s: *u64, at: u64, event: Event) !void {
            s.* += 1;
            try t.apply(.{ .worker = 0, .sequence = s.*, .monotonic_ns = at, .event = event });
        }
    }.f;

    // Five buffers owned in direction 0, so the first census's `held` agrees
    // with the live owned union and `reconcile_errors` stays out of this.
    for ([_]u16{ 1, 2, 3, 4, 5 }) |bid| {
        try emit(&tracker, &sequence, 50, .{ .kind = .buffer_owned, .buffer_id = bid, .direction = 0, .connection = 7, .generation = 1, .ownership = .queued, .payload_bytes = 64 });
    }
    try emit(&tracker, &sequence, 51, .{ .kind = .intake_copied, .intake = .{
        .copied = 0,
        .held = 5,
        .unpublished = 0,
        .cq_ready = 0,
    } });

    // All five released to the ring, so the next census reads `held` 0 and the
    // owned union is empty again.
    for ([_]u16{ 1, 2, 3, 4, 5 }) |bid| {
        try emit(&tracker, &sequence, 52, .{ .kind = .buffer_released, .buffer_id = bid, .direction = 0, .connection = 7, .generation = 1, .ownership = .ring, .payload_bytes = 0 });
    }
    try emit(&tracker, &sequence, 53, .{ .kind = .intake_copied, .intake = .{
        .copied = 0,
        .held = 0,
        .unpublished = 2,
        .cq_ready = 0,
    } });

    const summary = tracker.summary();
    // The first census remains the peak: 5 beats 2.
    try std.testing.expectEqual(@as(u32, 5), summary.physical_peak.buffers);
    try std.testing.expectEqual(@as(u32, 0), summary.physical_peak.unattributed);
    try std.testing.expectEqual(@as(u64, 0), summary.reconcile_errors);
    try std.testing.expectEqual(@as(u64, 0), summary.framing_errors);
    try std.testing.expectEqual(@as(u64, 2), summary.batches);
    // Combined bound survives; the split does not.
    try std.testing.expect(summary.established);
    try std.testing.expect(!summary.split_established);
    // The peak census reports `unattributed` 0, so without this count an
    // artifact would show a retracted split and nothing explaining it.
    try std.testing.expectEqual(@as(u64, 1), summary.unattributed_censuses);
}

test "slack at the peak census widens the combined bound instead of retracting it" {
    // `cq_ready` bounds buffers the kernel has posted but this worker has not
    // yet copied, at one each. Those buffers are physically occupied at the
    // census instant and appear in none of `held`, `unpublished` or the
    // batch's own completions, so `buffers + cq_ready` is the upper bound.
    // Worked example: one buffer owned in direction 0, a batch carrying one
    // more, and one completion still uncopied. Measured occupancy is 2; the
    // bound is 3. Refusing to establish anything here would leave the gate
    // with no figure at all when a valid one exists.
    //
    // The uncopied buffer belongs to *some* direction, but which is
    // unobservable, so the rows are incomplete and the split is retracted --
    // exactly as an unpublished remainder retracts it.
    var tracker = OccupancyTracker.init(std.testing.allocator);
    defer tracker.deinit();
    var sequence: u64 = 0;
    const emit = struct {
        fn f(t: *OccupancyTracker, s: *u64, at: u64, event: Event) !void {
            s.* += 1;
            try t.apply(.{ .worker = 0, .sequence = s.*, .monotonic_ns = at, .event = event });
        }
    }.f;

    try emit(&tracker, &sequence, 60, .{ .kind = .buffer_owned, .buffer_id = 1, .direction = 0, .connection = 7, .generation = 1, .ownership = .queued, .payload_bytes = 64 });
    try emit(&tracker, &sequence, 61, .{ .kind = .intake_copied, .intake = .{
        .copied = 1,
        .held = 1,
        .unpublished = 0,
        .cq_ready = 1,
    } });
    try emit(&tracker, &sequence, 62, .{ .kind = .completion, .buffer_id = 2, .direction = 0, .connection = 7, .generation = 1, .result = 0 });

    const summary = tracker.summary();
    const peak = summary.physical_peak;
    // Measured and slack stay legible as separate quantities; the bound is
    // their sum.
    try std.testing.expectEqual(@as(u32, 2), peak.buffers);
    try std.testing.expectEqual(@as(u32, 1), peak.slack);
    try std.testing.expectEqual(@as(u32, 3), peak.bound);
    try std.testing.expectEqual(@as(u32, 2), peak.direction[0]);
    try std.testing.expectEqual(@as(u32, 0), peak.direction[1]);
    try std.testing.expectEqual(@as(u64, 0), summary.reconcile_errors);
    try std.testing.expectEqual(@as(u64, 0), summary.framing_errors);
    try std.testing.expect(summary.established);
    try std.testing.expect(!summary.split_established);
    try std.testing.expectEqual(@as(u64, 1), summary.slack_censuses);
    try std.testing.expectEqual(@as(u64, 0), summary.unattributed_censuses);
}

test "a smaller census carrying slack can be the run's bound peak" {
    // The defect this exists to correct. Two censuses: the first measures 5
    // with nothing uncopied; the second measures 3 with 3 completions still
    // in the completion queue. Selecting the peak on measured occupancy alone
    // picks the first (5 > 3) and reads its slack of zero, so the run reports
    // an established figure of 5 while the second instant could have held 6.
    // Selecting on the bound picks the second: 6 > 5.
    var tracker = OccupancyTracker.init(std.testing.allocator);
    defer tracker.deinit();
    var sequence: u64 = 0;
    const emit = struct {
        fn f(t: *OccupancyTracker, s: *u64, at: u64, event: Event) !void {
            s.* += 1;
            try t.apply(.{ .worker = 0, .sequence = s.*, .monotonic_ns = at, .event = event });
        }
    }.f;

    for ([_]u16{ 1, 2, 3, 4, 5 }) |bid| {
        try emit(&tracker, &sequence, 70, .{ .kind = .buffer_owned, .buffer_id = bid, .direction = 0, .connection = 7, .generation = 1, .ownership = .queued, .payload_bytes = 64 });
    }
    try emit(&tracker, &sequence, 71, .{ .kind = .intake_copied, .intake = .{
        .copied = 0,
        .held = 5,
        .unpublished = 0,
        .cq_ready = 0,
    } });
    for ([_]u16{ 4, 5 }) |bid| {
        try emit(&tracker, &sequence, 72, .{ .kind = .buffer_released, .buffer_id = bid, .direction = 0, .connection = 7, .generation = 1, .ownership = .ring, .payload_bytes = 0 });
    }
    try emit(&tracker, &sequence, 73, .{ .kind = .intake_copied, .intake = .{
        .copied = 0,
        .held = 3,
        .unpublished = 0,
        .cq_ready = 3,
    } });

    const summary = tracker.summary();
    const peak = summary.physical_peak;
    try std.testing.expectEqual(@as(u32, 6), peak.bound);
    try std.testing.expectEqual(@as(u32, 3), peak.buffers);
    try std.testing.expectEqual(@as(u32, 3), peak.slack);
    try std.testing.expectEqual(@as(?u64, 73), peak.monotonic_ns);
    try std.testing.expectEqual(@as(u64, 0), summary.reconcile_errors);
    try std.testing.expectEqual(@as(u64, 0), summary.framing_errors);
    try std.testing.expectEqual(@as(u64, 2), summary.batches);
    try std.testing.expect(summary.established);
    try std.testing.expect(!summary.split_established);
    try std.testing.expectEqual(@as(u64, 1), summary.slack_censuses);
}

test "ownership tracking marks incomplete ownership records invalid" {
    var tracker = OwnershipTracker.init(std.testing.allocator);
    defer tracker.deinit();
    try tracker.apply(.{ .worker = 0, .sequence = 1, .monotonic_ns = 1, .event = .{
        .kind = .buffer_owned,
        .ownership = .queued,
        .direction = 0,
    } });
    try std.testing.expectEqual(@as(u64, 1), tracker.summary().invalid_events);
}

test "JSONL serialization preserves records and ends with explicit evidence health" {
    var storage: [1]Record = undefined;
    var recorder = Recorder.init(7, &storage);
    _ = recorder.record(5_000_000_001, .{ .kind = .completion, .user_data = 0xfffffffffffffffe, .result = -12 });
    _ = recorder.record(5_000_000_002, .{ .kind = .connection_free });
    var bytes: [8192]u8 = undefined;
    var writer = std.Io.Writer.fixed(&bytes);
    try recorder.serialize(&writer);
    var lines = std.mem.tokenizeScalar(u8, writer.buffered(), '\n');
    const Header = struct { kind: []const u8, schema: []const u8, version: u32 };
    const header = try std.json.parseFromSlice(Header, std.testing.allocator, lines.next().?, .{});
    defer header.deinit();
    try std.testing.expectEqualStrings("header", header.value.kind);
    try std.testing.expectEqualStrings("zl4-evidence", header.value.schema);
    try std.testing.expectEqual(@as(u32, 1), header.value.version);
    const Row = struct { kind: []const u8, record: Record };
    const row = try std.json.parseFromSlice(Row, std.testing.allocator, lines.next().?, .{});
    defer row.deinit();
    try std.testing.expectEqualStrings("event", row.value.kind);
    try std.testing.expectEqual(@as(u64, 5_000_000_001), row.value.record.monotonic_ns);
    try std.testing.expectEqual(@as(?u64, 0xfffffffffffffffe), row.value.record.event.user_data);
    try std.testing.expectEqual(@as(?i32, -12), row.value.record.event.result);
    const End = struct { kind: []const u8, summary: Summary };
    const end = try std.json.parseFromSlice(End, std.testing.allocator, lines.next().?, .{});
    defer end.deinit();
    try std.testing.expectEqualStrings("summary", end.value.kind);
    try std.testing.expectEqual(@as(u64, 1), end.value.summary.dropped);
    try std.testing.expect(!end.value.summary.loss_free);
    try std.testing.expectEqual(@as(?[]const u8, null), lines.next());
}

test "staging transfer preserves absolute accounting but forbids retained-history export" {
    var storage: [1]Record = undefined;
    var recorder = Recorder.init(0, &storage);
    try std.testing.expectEqual(@as(?u64, 1), recorder.record(1, .{ .kind = .worker_ready }));
    // The live adapter must first copy this prefix into protected transport.
    // Transferring staging is not permission to recycle transport before ACK.
    try recorder.consumePublished(1);
    try std.testing.expectEqual(@as(?u64, 2), recorder.record(2, .{ .kind = .worker_stopped }));
    try std.testing.expectEqual(@as(usize, 1), recorder.records().len);
    try std.testing.expectEqual(@as(u64, 2), recorder.records()[0].sequence);
    try std.testing.expectEqual(@as(u64, 2), recorder.summary().recorded);
    try std.testing.expect(recorder.summary().loss_free);
    var bytes: [2048]u8 = undefined;
    var writer = std.Io.Writer.fixed(&bytes);
    try std.testing.expectError(error.IncompleteRetainedHistory, recorder.serialize(&writer));
    try std.testing.expectEqual(@as(usize, 0), writer.buffered().len);
}

test "staging prefix transfer keeps remaining records and lifetime health" {
    var storage: [3]Record = undefined;
    var recorder = Recorder.init(0, &storage);
    _ = recorder.record(3, .{ .kind = .worker_ready });
    _ = recorder.record(4, .{ .kind = .completion });
    _ = recorder.record(5, .{ .kind = .completion });
    try recorder.consumePublished(2);
    try std.testing.expectEqual(@as(u64, 3), recorder.records()[0].sequence);
    try std.testing.expectEqual(@as(?u64, 4), recorder.record(4, .{ .kind = .worker_stopped }));
    try std.testing.expectEqual(@as(u64, 4), recorder.summary().recorded);
    try std.testing.expectEqual(@as(u64, 1), recorder.summary().clock_regressions);
    try std.testing.expect(!recorder.summary().loss_free);
    try std.testing.expectError(error.InvalidStagingPrefix, recorder.consumePublished(3));
    try recorder.consumePublished(0);
    try std.testing.expectEqual(@as(usize, 2), recorder.records().len);
    try std.testing.expectEqual(@as(u64, 3), recorder.records()[0].sequence);
    try std.testing.expectEqual(@as(u64, 4), recorder.records()[1].sequence);
}

test "record sequence exhaustion is sticky and never wraps or exports clean history" {
    var storage: [1]Record = undefined;
    var recorder = Recorder.init(0, &storage);
    // Reach the numeric boundary without attempting 2^64 publications.
    recorder.attempted = std.math.maxInt(u64);
    try std.testing.expectEqual(@as(?u64, null), recorder.record(1, .{ .kind = .completion }));
    try std.testing.expect(!recorder.summary().loss_free);
    try std.testing.expectEqual(@as(?u64, null), recorder.record(2, .{ .kind = .completion }));
    try std.testing.expectEqual(std.math.maxInt(u64), recorder.summary().attempted);
    var bytes: [2048]u8 = undefined;
    var writer = std.Io.Writer.fixed(&bytes);
    try std.testing.expectError(error.SequenceExhausted, recorder.serialize(&writer));
    try std.testing.expectEqual(@as(usize, 0), writer.buffered().len);
}

test "serialization failure is returned rather than silently truncating evidence" {
    var recorder = Recorder.init(0, &.{});
    var bytes: [8]u8 = undefined;
    var writer = std.Io.Writer.fixed(&bytes);
    try std.testing.expectError(error.WriteFailed, recorder.serialize(&writer));
}

test "a missing clock reading is explicit and cannot make loss-free evidence" {
    var storage: [1]Record = undefined;
    var recorder = Recorder.init(0, &storage);
    _ = recorder.record(null, .{ .kind = .completion });
    try std.testing.expectEqual(@as(?u64, null), recorder.records()[0].monotonic_ns);
    try std.testing.expectEqual(@as(u64, 1), recorder.summary().clock_failures);
    try std.testing.expect(!recorder.summary().loss_free);
}

test "recorded events retain exact identities and nanoseconds in worker order" {
    var storage: [2]Record = undefined;
    var recorder = Recorder.init(3, &storage);
    try std.testing.expectEqual(@as(?u64, 1), recorder.record(5_000_000_001, .{
        .kind = .completion,
        .connection = 42,
        .generation = 9,
        .direction = 1,
        .slot = 7,
        .user_data = 18_446_744_073_709_551_614,
        .result = -12,
        .cqe_flags = 2,
    }));
    try std.testing.expectEqual(@as(?u64, 2), recorder.record(5_000_000_001, .{ .kind = .connection_free }));
    const records = recorder.records();
    try std.testing.expectEqual(@as(usize, 2), records.len);
    try std.testing.expectEqual(@as(u32, 3), records[0].worker);
    try std.testing.expectEqual(@as(u64, 5_000_000_001), records[0].monotonic_ns);
    try std.testing.expectEqual(@as(?u64, 18_446_744_073_709_551_614), records[0].event.user_data);
    try std.testing.expectEqual(@as(?i32, -12), records[0].event.result);
    try std.testing.expectEqual(@as(?u8, 7), records[0].event.slot);
    try std.testing.expectEqual(@as(u64, 2), records[1].sequence);
}
