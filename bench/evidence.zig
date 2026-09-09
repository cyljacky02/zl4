//! Offline, single-worker JSONL structural and ownership checks.
//! Successful parsing is not a notification/cancellation lifecycle or row verdict.
const std = @import("std");
const evidence = @import("evidence");

const Envelope = struct { kind: []const u8 };
const Header = struct { kind: []const u8, schema: []const u8, version: u32, run_id: ?evidence.RunId = null };
const SnapshotRow = struct { kind: []const u8, snapshot: evidence.Snapshot };
const ProvenanceStatus = enum { sidecar_not_supplied, missing_run_id, matched };
const SourceState = enum { observed, unknown_not_observed, unknown_read_failed, unknown_conflicting_observation, not_applicable };
fn sourceState(observation: anytype) SourceState {
    if (observation.errno != null or observation.error_name != null)
        return if (observation.value != null) .unknown_conflicting_observation else .unknown_read_failed;
    return if (observation.value != null) .observed else .unknown_not_observed;
}
fn limitState(observation: evidence.Observation(evidence.LimitRead)) SourceState {
    const state = sourceState(observation);
    if (state != .observed) return state;
    return switch (observation.value.?) {
        .values => .observed,
        .failure => .unknown_read_failed,
        .unknown => .unknown_not_observed,
    };
}
const SnapshotSources = struct {
    id: u8,
    purpose: @FieldType(evidence.Snapshot, "purpose"),
    tid: SourceState,
    cap_eff: SourceState,
    cap_bnd: SourceState,
    uid: SourceState,
    gid: SourceState,
    namespace_handle: SourceState,
    namespace_type: SourceState,
    parent_query: SourceState,
    limits: SourceState,
    setup: enum { unknown_raw_or_mapping_outcome, observed_raw_failure, observed_mapping_failure, observed_complete, not_applicable },
    namespace_assessment: evidence.NamespaceAssessment,

    fn from(s: evidence.Snapshot) SnapshotSources {
        return .{
            .id = s.id,
            .purpose = s.purpose,
            .tid = sourceState(s.tid),
            .cap_eff = sourceState(s.status.cap_eff),
            .cap_bnd = sourceState(s.status.cap_bnd),
            .uid = sourceState(s.status.uid),
            .gid = sourceState(s.status.gid),
            .namespace_handle = if (sourceState(s.namespace.open) == .observed) sourceState(s.namespace.stat) else sourceState(s.namespace.open),
            .namespace_type = sourceState(s.namespace.namespace_type),
            .parent_query = sourceState(s.namespace.parent),
            .limits = limitState(s.limits),
            .namespace_assessment = evidence.assessNamespace(s.namespace),
            .setup = if (s.setup) |o| if (o.raw.errno != null) .observed_raw_failure else if (o.raw.value == null) .unknown_raw_or_mapping_outcome else if (o.error_name != null) .observed_mapping_failure else if (o.returned_flags == null or o.returned_features == null) .unknown_raw_or_mapping_outcome else if (o.stage == .complete) .observed_complete else .unknown_raw_or_mapping_outcome else if (s.purpose == .exit) .not_applicable else .unknown_raw_or_mapping_outcome,
        };
    }
    /// Every source on this creator-thread snapshot resolved to something.
    /// A parent query that returned an errno counts as resolved: `EPERM` is an
    /// observed refusal, and the initial user namespace — the expected
    /// production case — can never return a parent FD, so requiring one would
    /// hold completeness permanently false exactly there. Resolution is not
    /// membership; `namespace_assessment` stays
    /// `unknown_no_authenticated_initial_reference` for that refusal. A source
    /// that was never read stays incomplete rather than becoming a false.
    fn complete(self: SnapshotSources) bool {
        inline for (.{ "tid", "cap_eff", "cap_bnd", "uid", "gid", "namespace_handle", "namespace_type", "limits" }) |field| {
            if (@field(self, field) != .observed) return false;
        }
        if (self.parent_query == .unknown_not_observed) return false;
        return self.setup == .observed_complete or self.setup == .not_applicable;
    }
};
const Provenance = struct {
    run_id: ?evidence.RunId = null,
    status: ProvenanceStatus = .sidecar_not_supplied,
    snapshots: u8 = 0,
    sources: [3]?SnapshotSources = .{ null, null, null },
    /// Main-process sidecar observations only. The io_uring creator thread is
    /// the load-bearing subject at the setup seam, and this field says nothing
    /// about it; read `creator_observation_complete` for that.
    main_observation_complete: bool = false,
    /// Every recorded creator-thread snapshot resolved all of its sources, and
    /// at least one snapshot was recorded. This does not claim the expected
    /// number of snapshots arrived — `snapshots` reports that — and neither
    /// field establishes charge-time or security-hook outcomes.
    creator_observation_complete: bool = false,
    runtime_accounting: enum { unknown_security_hooks_and_charge_context } = .unknown_security_hooks_and_charge_context,
};
const EventRow = struct { kind: []const u8, record: evidence.Record };
const SummaryRow = struct { kind: []const u8, summary: evidence.Summary };
const Analysis = struct {
    provenance: Provenance = .{},
    recorder: evidence.Summary,
    /// Embeds the ownership summary. `valid` reports stream integrity;
    /// whether a headroom row may be gated is `occupancy.established`.
    occupancy: evidence.OccupancySummary,
    parsed_events: usize,
    valid: bool,
};

pub fn main(init: std.process.Init) u8 {
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    var args = std.process.Args.Iterator.initAllocator(init.minimal.args, arena.allocator()) catch {
        std.debug.print("cannot read process arguments\n", .{});
        return 2;
    };
    defer args.deinit();
    _ = args.skip();
    const usage = "usage: evidence <worker.jsonl> [--provenance <sidecar.json>]\n";
    const path = args.next() orelse {
        std.debug.print(usage, .{});
        return 2;
    };
    var provenance_path: ?[]const u8 = null;
    if (args.next()) |option| {
        if (!std.mem.eql(u8, option, "--provenance")) {
            std.debug.print(usage, .{});
            return 2;
        }
        provenance_path = args.next() orelse {
            std.debug.print(usage, .{});
            return 2;
        };
        if (args.next() != null) {
            std.debug.print(usage, .{});
            return 2;
        }
    }
    const result = analyze(init.io, path, provenance_path, arena.allocator()) catch |err| {
        std.debug.print("evidence error: {s}\n", .{@errorName(err)});
        return analysisExitCode(err);
    };
    std.debug.print("provenance={s}; runtime accounting unestablished\n", .{@tagName(result.provenance.status)});
    std.debug.print("ownership status={s} lifecycle=unverified physical_arena_bytes=unobserved worker={d} parsed_events={d}\n", .{
        if (result.valid) @as([]const u8, "structurally_checked") else "invalid",
        result.recorder.worker,
        result.parsed_events,
    });
    // All ownership byte fields below are last-observed payload snapshots.
    var buffer: [8192]u8 = undefined;
    const json = formatAnalysis(result, &buffer) catch return 2;
    std.debug.print("{s}\n", .{json});
    return analysisExitCode(result);
}

fn analysisExitCode(result: anyerror!Analysis) u8 {
    const value = result catch return 2;
    return if (value.valid) 0 else 1;
}

fn formatAnalysis(result: Analysis, buffer: *[8192]u8) ![]const u8 {
    var writer = std.Io.Writer.fixed(buffer);
    try std.json.Stringify.value(result, .{}, &writer);
    return writer.buffered();
}

fn analyze(io: std.Io, path: []const u8, provenance_path: ?[]const u8, allocator: std.mem.Allocator) !Analysis {
    const text = try std.Io.Dir.cwd().readFileAlloc(io, path, allocator, .limited(1 << 32));
    defer allocator.free(text);
    const sidecar = if (provenance_path) |p| try std.Io.Dir.cwd().readFileAlloc(io, p, allocator, .limited(1 << 20)) else null;
    defer if (sidecar) |bytes| allocator.free(bytes);
    return analyzeWithProvenance(text, sidecar, allocator);
}

fn analyzeText(text: []const u8, allocator: std.mem.Allocator) !Analysis {
    return analyzeWithProvenance(text, null, allocator);
}

fn analyzeWithProvenance(text: []const u8, sidecar: ?[]const u8, allocator: std.mem.Allocator) !Analysis {
    var tracker = evidence.OccupancyTracker.init(allocator);
    defer tracker.deinit();
    var saw_header = false;
    var run_id: ?evidence.RunId = null;
    var pending_snapshot: ?struct { worker: u32, id: u8, purpose: @FieldType(evidence.Snapshot, "purpose") } = null;
    var sources: [3]?SnapshotSources = .{ null, null, null };
    var snapshot_count: u8 = 0;
    var snapshot_seen: [3]bool = @splat(false);
    var setup_count: u8 = 0;
    var init_failed = false;
    var summary: ?evidence.Summary = null;
    var worker: ?u32 = null;
    var last_ns: ?u64 = null;
    var saw_ready = false;
    var saw_stopped = false;
    var event_count: usize = 0;
    var lines = std.mem.tokenizeScalar(u8, text, '\n');
    while (lines.next()) |line| {
        const envelope = try std.json.parseFromSlice(Envelope, allocator, line, .{ .ignore_unknown_fields = true });
        defer envelope.deinit();
        if (summary != null) return error.RecordAfterSummary;
        if (pending_snapshot != null and !std.mem.eql(u8, envelope.value.kind, "event")) return error.DanglingSnapshot;
        if (std.mem.eql(u8, envelope.value.kind, "header")) {
            if (saw_header) return error.DuplicateHeader;
            const header = try std.json.parseFromSlice(Header, allocator, line, .{});
            defer header.deinit();
            if (!std.mem.eql(u8, header.value.schema, "zl4-evidence") or header.value.version != 1)
                return error.UnsupportedSchema;
            run_id = header.value.run_id;
            saw_header = true;
        } else if (std.mem.eql(u8, envelope.value.kind, "snapshot")) {
            if (!saw_header or saw_stopped) return error.InvalidSnapshotPlacement;
            const row = try std.json.parseFromSlice(SnapshotRow, allocator, line, .{});
            defer row.deinit();
            const s = row.value.snapshot;
            if (s.purpose == .setup and saw_ready) return error.InvalidSnapshotPlacement;
            if (s.id >= 3 or (s.purpose == .exit and s.id != 2)) return error.InvalidSnapshotReference;
            if (snapshot_seen[s.id]) return error.DuplicateSnapshot;
            if (s.purpose == .setup and s.id != setup_count) return error.InvalidSnapshotReference;
            snapshot_seen[s.id] = true;
            sources[s.id] = SnapshotSources.from(s);
            pending_snapshot = .{ .worker = s.worker, .id = s.id, .purpose = s.purpose };
            snapshot_count += 1;
        } else if (std.mem.eql(u8, envelope.value.kind, "event")) {
            if (!saw_header) return error.EventBeforeHeader;
            const row = try std.json.parseFromSlice(EventRow, allocator, line, .{});
            defer row.deinit();
            const record = row.value.record;
            if (record.event.snapshot_id) |id| {
                const snapshot = pending_snapshot orelse return error.MissingSnapshot;
                if (snapshot.id != id or snapshot.worker != record.worker) return error.InvalidSnapshotReference;
                const purpose: @TypeOf(snapshot.purpose) = switch (record.event.kind) {
                    .ring_setup_attempt => .setup,
                    .worker_stopped, .worker_init_failed => .exit,
                    else => return error.InvalidSnapshotReference,
                };
                if (snapshot.purpose != purpose) return error.InvalidSnapshotReference;
            } else if (pending_snapshot != null) return error.DanglingSnapshot;
            pending_snapshot = null;
            if (record.sequence != event_count + 1) return error.SequenceDiscontinuity;
            if (worker) |id| {
                if (record.worker != id) return error.WorkerMismatch;
            } else worker = record.worker;
            const ns = record.monotonic_ns orelse return error.MissingClock;
            if (last_ns) |last| {
                if (ns < last) return error.ClockRegression;
            }
            last_ns = ns;
            if (saw_stopped) return error.EventAfterWorkerStopped;
            switch (record.event.kind) {
                .worker_ready => {
                    if (saw_ready) return error.InvalidWorkerReady;
                    saw_ready = true;
                },
                .ring_setup_attempt => {
                    if (saw_ready or setup_count == 2) return error.InvalidSetupPlacement;
                    if (record.event.snapshot_id == null) return error.MissingSnapshot;
                    setup_count += 1;
                },
                .worker_stopped => {
                    if (!saw_ready) return error.RuntimeBeforeReady;
                    saw_stopped = true;
                },
                .worker_init_failed => {
                    if (saw_ready) return error.InvalidInitFailedPlacement;
                    init_failed = true;
                    saw_stopped = true;
                },
                else => if (!saw_ready) return error.RuntimeBeforeReady,
            }
            try tracker.apply(record);
            event_count += 1;
        } else if (std.mem.eql(u8, envelope.value.kind, "summary")) {
            if (!saw_header) return error.InvalidSummaryPlacement;
            const row = try std.json.parseFromSlice(SummaryRow, allocator, line, .{});
            defer row.deinit();
            summary = row.value.summary;
        } else return error.UnknownRecordKind;
    }

    if (pending_snapshot != null) return error.DanglingSnapshot;
    const recorder = summary orelse return error.MissingSummary;
    const occupancy = tracker.summary();
    const ownership = occupancy.ownership;
    const valid = recorder.enabled and recorder.loss_free and
        recorder.dropped == 0 and recorder.clock_failures == 0 and
        recorder.clock_regressions == 0 and recorder.uncorrelated_cancels == 0 and
        recorder.recorded == event_count and recorder.attempted == event_count and
        recorder.capacity >= recorder.recorded and worker != null and recorder.worker == worker.? and
        saw_ready and saw_stopped and !init_failed and ownership.invalid_events == 0 and ownership.current_union_buffers == 0;
    var provenance = Provenance{ .run_id = run_id, .snapshots = snapshot_count, .sources = sources };
    provenance.creator_observation_complete = snapshot_count > 0;
    for (sources) |maybe_source| {
        const source = maybe_source orelse continue;
        if (!source.complete()) provenance.creator_observation_complete = false;
    }
    if (sidecar) |bytes| {
        const parsed = try std.json.parseFromSlice(evidence.ProcessProvenance, allocator, bytes, .{});
        defer parsed.deinit();
        if (!std.mem.eql(u8, parsed.value.schema, "zl4-process-provenance") or parsed.value.version != 1) return error.UnsupportedProvenanceSchema;
        if (run_id) |worker_id| {
            if (parsed.value.run_id) |sidecar_id| {
                if (!std.mem.eql(u8, &worker_id, &sidecar_id)) return error.RunIdMismatch;
                provenance.status = .matched;
            } else provenance.status = .missing_run_id;
        } else provenance.status = .missing_run_id;
        provenance.main_observation_complete = parsed.value.run_id != null and
            sourceState(parsed.value.main_tid) == .observed and
            sourceState(parsed.value.main_status.cap_eff) == .observed and
            sourceState(parsed.value.main_status.cap_bnd) == .observed and
            sourceState(parsed.value.main_status.uid) == .observed and
            sourceState(parsed.value.main_status.gid) == .observed and
            sourceState(parsed.value.main_namespace.open) == .observed and
            sourceState(parsed.value.main_namespace.stat) == .observed and
            sourceState(parsed.value.main_namespace.namespace_type) == .observed and
            limitState(parsed.value.memlock.before) != .unknown_not_observed and
            limitState(parsed.value.memlock.after) != .unknown_not_observed;
    }
    return .{ .provenance = provenance, .recorder = recorder, .occupancy = occupancy, .parsed_events = event_count, .valid = valid };
}

fn cleanFixture(writer: *std.Io.Writer) !void {
    var storage: [2]evidence.Record = undefined;
    var recorder = evidence.Recorder.init(7, &storage);
    _ = recorder.record(10, .{ .kind = .worker_ready });
    _ = recorder.record(20, .{ .kind = .worker_stopped });
    try recorder.serialize(writer);
}

test "provenance matching has an exit two seam and legacy identity stays explicitly unknown" {
    var storage: [2]evidence.Record = undefined;
    var recorder = evidence.Recorder.init(7, &storage);
    recorder.run_id = @splat(0xab);
    _ = recorder.record(1, .{ .kind = .worker_ready });
    _ = recorder.record(2, .{ .kind = .worker_stopped });
    var bytes: [8192]u8 = undefined;
    var writer = std.Io.Writer.fixed(&bytes);
    try recorder.serialize(&writer);
    var sidecar: evidence.ProcessProvenance = .{ .run_id = @splat(0xab) };
    var side_bytes: [8192]u8 = undefined;
    var side_writer = std.Io.Writer.fixed(&side_bytes);
    try std.json.Stringify.value(sidecar, .{}, &side_writer);
    const matched = try analyzeWithProvenance(writer.buffered(), side_writer.buffered(), std.testing.allocator);
    try std.testing.expectEqual(ProvenanceStatus.matched, matched.provenance.status);
    try std.testing.expectEqual(@as(u8, 0), analysisExitCode(matched));
    sidecar.run_id = @splat(0xcd);
    side_writer.end = 0;
    try std.json.Stringify.value(sidecar, .{}, &side_writer);
    try std.testing.expectEqual(@as(u8, 2), analysisExitCode(analyzeWithProvenance(writer.buffered(), side_writer.buffered(), std.testing.allocator)));
    try std.testing.expectError(error.RunIdMismatch, analyzeWithProvenance(writer.buffered(), side_writer.buffered(), std.testing.allocator));
    sidecar.run_id = null;
    side_writer.end = 0;
    try std.json.Stringify.value(sidecar, .{}, &side_writer);
    try std.testing.expectEqual(ProvenanceStatus.missing_run_id, (try analyzeWithProvenance(writer.buffered(), side_writer.buffered(), std.testing.allocator)).provenance.status);
    sidecar.version = 2;
    side_writer.end = 0;
    try std.json.Stringify.value(sidecar, .{}, &side_writer);
    try std.testing.expectError(error.UnsupportedProvenanceSchema, analyzeWithProvenance(writer.buffered(), side_writer.buffered(), std.testing.allocator));
    writer.end = 0;
    try cleanFixture(&writer);
    try std.testing.expectEqual(ProvenanceStatus.sidecar_not_supplied, (try analyzeText(writer.buffered(), std.testing.allocator)).provenance.status);
    var failed_storage: [1]evidence.Record = undefined;
    var failed = evidence.Recorder.init(7, &failed_storage);
    _ = failed.record(1, .{ .kind = .worker_init_failed });
    writer.end = 0;
    try failed.serialize(&writer);
    try std.testing.expectEqual(@as(u8, 1), analysisExitCode(analyzeText(writer.buffered(), std.testing.allocator)));
}

test "analyzer enforces setup prefix terminal and adjacent bounded snapshot references" {
    const header = "{\"kind\":\"header\",\"schema\":\"zl4-evidence\",\"version\":1}\n";
    const setup = "{\"kind\":\"snapshot\",\"snapshot\":{\"worker\":7,\"id\":0,\"purpose\":\"setup\"}}\n";
    const attempt = "{\"kind\":\"event\",\"record\":{\"worker\":7,\"sequence\":1,\"monotonic_ns\":1,\"event\":{\"kind\":\"ring_setup_attempt\",\"snapshot_id\":0}}}\n";
    const ready = "{\"kind\":\"event\",\"record\":{\"worker\":7,\"sequence\":2,\"monotonic_ns\":2,\"event\":{\"kind\":\"worker_ready\"}}}\n";
    const stop = "{\"kind\":\"event\",\"record\":{\"worker\":7,\"sequence\":3,\"monotonic_ns\":3,\"event\":{\"kind\":\"worker_stopped\"}}}\n";
    const cases = .{
        .{ setup, error.InvalidSnapshotPlacement },
        .{ header ++ setup, error.DanglingSnapshot },
        .{ header ++ setup ++ setup, error.DanglingSnapshot },
        .{ header ++ attempt, error.MissingSnapshot },
        .{ header ++ setup ++ attempt ++ setup, error.DuplicateSnapshot },
        .{ header ++ setup ++ attempt ++ ready ++ setup, error.InvalidSnapshotPlacement },
        .{ header ++ setup ++ attempt ++ ready ++ stop ++ setup, error.InvalidSnapshotPlacement },
    };
    inline for (cases) |c| try std.testing.expectError(c[1], analyzeText(c[0], std.testing.allocator));
    const mutations = .{
        .{ "\"id\":0", "\"id\":3", error.InvalidSnapshotReference },
        .{ "\"id\":0", "\"id\":1", error.InvalidSnapshotReference },
        .{ "\"worker\":7,\"id\"", "\"worker\":8,\"id\"", error.InvalidSnapshotReference },
        .{ "\"purpose\":\"setup\"", "\"purpose\":\"exit\"", error.InvalidSnapshotReference },
        .{ "\"snapshot_id\":0", "\"snapshot_id\":null", error.DanglingSnapshot },
        .{ "\"kind\":\"ring_setup_attempt\"", "\"kind\":\"completion\"", error.InvalidSnapshotReference },
    };
    inline for (mutations) |m| {
        const bad = try std.mem.replaceOwned(u8, std.testing.allocator, header ++ setup ++ attempt, m[0], m[1]);
        defer std.testing.allocator.free(bad);
        try std.testing.expectError(m[2], analyzeText(bad, std.testing.allocator));
    }
}

test "setup and exit snapshots roundtrip without consuming event capacity" {
    var storage: [3]evidence.Record = undefined;
    const snapshots = [_]evidence.Snapshot{
        .{ .worker = 7, .id = 0, .purpose = .setup },
        .{ .worker = 7, .id = 2, .purpose = .exit },
    };
    var slots: [3]evidence.Snapshot = undefined;
    slots[0] = snapshots[0];
    slots[2] = snapshots[1];
    var recorder = evidence.Recorder.init(7, &storage);
    recorder.run_id = @splat(0xab);
    recorder.snapshots = &slots;
    _ = recorder.record(10, .{ .kind = .ring_setup_attempt, .snapshot_id = 0 });
    _ = recorder.record(20, .{ .kind = .worker_ready });
    _ = recorder.record(30, .{ .kind = .worker_stopped, .snapshot_id = 2 });
    var bytes: [16384]u8 = undefined;
    var writer = std.Io.Writer.fixed(&bytes);
    try recorder.serialize(&writer);
    const result = try analyzeText(writer.buffered(), std.testing.allocator);
    try std.testing.expect(result.valid);
    try std.testing.expectEqual(@as(u8, 2), result.provenance.snapshots);
    try std.testing.expectEqual(SourceState.unknown_not_observed, result.provenance.sources[0].?.cap_eff);
    try std.testing.expectEqual(evidence.NamespaceAssessment.unknown_no_authenticated_initial_reference, result.provenance.sources[0].?.namespace_assessment);
    try std.testing.expect(!result.provenance.main_observation_complete);
    try std.testing.expect(!result.provenance.creator_observation_complete);
    try std.testing.expectEqual(@as(usize, 3), result.parsed_events);
    try std.testing.expectEqual(ProvenanceStatus.sidecar_not_supplied, result.provenance.status);
}

/// Every source a creator-thread snapshot can resolve, with the parent query
/// refused the way the initial user namespace refuses it.
fn observedSnapshot(id: u8, purpose: @FieldType(evidence.Snapshot, "purpose")) evidence.Snapshot {
    return .{
        .worker = 7,
        .id = id,
        .purpose = purpose,
        .tid = .{ .value = 4242 },
        .status = .{
            .open = .{ .value = 3 },
            .read = .{ .value = 512 },
            .cap_eff = .{ .value = 0 },
            .cap_bnd = .{ .value = 0 },
            .uid = .{ .value = .{ 1000, 1000, 1000, 1000 } },
            .gid = .{ .value = .{ 1000, 1000, 1000, 1000 } },
        },
        .namespace = .{
            .open = .{ .value = 4 },
            .stat = .{ .value = .{ .dev = 4, .inode = 4026531837 } },
            .namespace_type = .{ .value = 0x10000000 },
            .parent = .{ .errno = 1 },
        },
        .limits = .{ .value = evidence.LimitRead.observed(65536, 65536) },
        .setup = if (purpose == .setup) .{
            .requested_flags = 0,
            .returned_flags = 0,
            .returned_features = 0,
            .raw = .{ .value = 5 },
            .stage = .complete,
        } else null,
    };
}

fn completeMainSidecar(run_id: evidence.RunId) evidence.ProcessProvenance {
    return .{
        .run_id = run_id,
        .main_tid = .{ .value = 41 },
        .main_status = .{
            .cap_eff = .{ .value = 0 },
            .cap_bnd = .{ .value = 0 },
            .uid = .{ .value = .{ 1000, 1000, 1000, 1000 } },
            .gid = .{ .value = .{ 1000, 1000, 1000, 1000 } },
        },
        .main_namespace = .{
            .open = .{ .value = 3 },
            .stat = .{ .value = .{ .dev = 4, .inode = 4026531837 } },
            .namespace_type = .{ .value = 0x10000000 },
            .parent = .{ .errno = 1 },
        },
        .memlock = .{
            .before = .{ .value = evidence.LimitRead.observed(65536, 65536) },
            .after = .{ .value = evidence.LimitRead.observed(65536, 65536) },
        },
    };
}

fn creatorFixture(slots: *[3]evidence.Snapshot, storage: *[3]evidence.Record, run_id: ?evidence.RunId, writer: *std.Io.Writer) !void {
    var recorder = evidence.Recorder.init(7, storage);
    recorder.run_id = run_id;
    recorder.snapshots = slots;
    _ = recorder.record(10, .{ .kind = .ring_setup_attempt, .snapshot_id = 0 });
    _ = recorder.record(20, .{ .kind = .worker_ready });
    _ = recorder.record(30, .{ .kind = .worker_stopped, .snapshot_id = 2 });
    writer.end = 0;
    try recorder.serialize(writer);
}

test "a complete main sidecar cannot vouch for creator-thread provenance" {
    const run_id: evidence.RunId = @splat(0xab);
    var side_bytes: [8192]u8 = undefined;
    var side_writer = std.Io.Writer.fixed(&side_bytes);
    try std.json.Stringify.value(completeMainSidecar(run_id), .{}, &side_writer);
    const sidecar = side_writer.buffered();

    var bytes: [16384]u8 = undefined;
    var writer = std.Io.Writer.fixed(&bytes);
    var slots: [3]evidence.Snapshot = undefined;
    var storage: [3]evidence.Record = undefined;

    // One creator source never read; the sidecar beside it is complete.
    slots[0] = observedSnapshot(0, .setup);
    slots[0].status.cap_bnd = .{};
    slots[2] = observedSnapshot(2, .exit);
    try creatorFixture(&slots, &storage, run_id, &writer);
    const gap = try analyzeWithProvenance(writer.buffered(), sidecar, std.testing.allocator);
    try std.testing.expectEqual(ProvenanceStatus.matched, gap.provenance.status);
    try std.testing.expect(gap.provenance.main_observation_complete);
    try std.testing.expect(!gap.provenance.creator_observation_complete);
    try std.testing.expectEqual(SourceState.unknown_not_observed, gap.provenance.sources[0].?.cap_bnd);

    // Restored, the creator rows resolve even though the parent query was
    // refused; a refusal is not an unread source, and is still not membership.
    slots[0] = observedSnapshot(0, .setup);
    try creatorFixture(&slots, &storage, run_id, &writer);
    const whole = try analyzeWithProvenance(writer.buffered(), sidecar, std.testing.allocator);
    try std.testing.expect(whole.provenance.main_observation_complete);
    try std.testing.expect(whole.provenance.creator_observation_complete);
    try std.testing.expectEqual(SourceState.unknown_read_failed, whole.provenance.sources[0].?.parent_query);
    try std.testing.expectEqual(evidence.NamespaceAssessment.unknown_no_authenticated_initial_reference, whole.provenance.sources[0].?.namespace_assessment);

    // The two fields are independent: no sidecar retracts neither.
    try creatorFixture(&slots, &storage, null, &writer);
    const creator_only = try analyzeText(writer.buffered(), std.testing.allocator);
    try std.testing.expectEqual(ProvenanceStatus.sidecar_not_supplied, creator_only.provenance.status);
    try std.testing.expect(!creator_only.provenance.main_observation_complete);
    try std.testing.expect(creator_only.provenance.creator_observation_complete);
}

test "main JSON output fits 8 KiB with maximum-width populated numeric fields" {
    const u32_max = std.math.maxInt(u32);
    const u64_max = std.math.maxInt(u64);
    const usize_max = std.math.maxInt(usize);
    const peak = evidence.Peak{ .buffers = u32_max, .bytes = u64_max, .monotonic_ns = u64_max, .queued = u32_max, .zc_held = u32_max, .partial_prefix = u32_max };
    // A serialization stress shape, not a claim that these counters describe
    // a possible run. False is the longer JSON boolean representation.
    const widest_source = SnapshotSources{
        .id = 255,
        .purpose = .setup,
        .tid = .unknown_conflicting_observation,
        .cap_eff = .unknown_conflicting_observation,
        .cap_bnd = .unknown_conflicting_observation,
        .uid = .unknown_conflicting_observation,
        .gid = .unknown_conflicting_observation,
        .namespace_handle = .unknown_conflicting_observation,
        .namespace_type = .unknown_conflicting_observation,
        .parent_query = .unknown_conflicting_observation,
        .limits = .unknown_conflicting_observation,
        .setup = .unknown_raw_or_mapping_outcome,
        .namespace_assessment = .unknown_no_authenticated_initial_reference,
    };
    const analysis = Analysis{
        .provenance = .{ .run_id = @splat(255), .status = .sidecar_not_supplied, .snapshots = 255, .sources = .{ widest_source, widest_source, widest_source }, .main_observation_complete = false, .creator_observation_complete = false },
        .recorder = .{ .worker = u32_max, .enabled = false, .capacity = usize_max, .recorded = usize_max, .attempted = u64_max, .dropped = u64_max, .clock_regressions = u64_max, .clock_failures = u64_max, .uncorrelated_cancels = u64_max, .loss_free = false },
        .occupancy = .{
            .ownership = .{
                .invalid_events = u64_max,
                .current_buffers = .{ u32_max, u32_max },
                .current_bytes = .{ u64_max, u64_max },
                .current_union_buffers = u32_max,
                .current_union_bytes = u64_max,
                .peaks = .{ peak, peak },
                .union_peak = peak,
                .payload_peaks = .{ peak, peak },
                .union_payload_peak = peak,
            },
            .batches = u64_max,
            .framing_errors = u64_max,
            .bundles_seen = false,
            .physical_peak = .{ .buffers = u32_max, .slack = u32_max, .bound = u32_max, .monotonic_ns = u64_max, .direction = .{ u32_max, u32_max }, .unattributed = u32_max },
            .direction_peak = .{
                .{ .buffers = u32_max, .monotonic_ns = u64_max },
                .{ .buffers = u32_max, .monotonic_ns = u64_max },
            },
            .reconcile_errors = u64_max,
            .established = false,
            .unattributed_censuses = u64_max,
            .slack_censuses = u64_max,
            .split_established = false,
        },
        .parsed_events = usize_max,
        .valid = false,
    };
    var buffer: [8192]u8 = undefined;
    const json = try formatAnalysis(analysis, &buffer);
    const parsed = try std.json.parseFromSlice(Analysis, std.testing.allocator, json, .{});
    defer parsed.deinit();
    try std.testing.expectEqualDeep(analysis, parsed.value);
}

test "analyzer reports physical occupancy a batch held before dispatch retired it" {
    var storage: [9]evidence.Record = undefined;
    var recorder = evidence.Recorder.init(7, &storage);
    _ = recorder.record(10, .{ .kind = .worker_ready });
    _ = recorder.record(20, .{ .kind = .intake_copied, .intake = .{
        .copied = 2,
        .held = 0,
        .unpublished = 0,
        .cq_ready = 0,
    } });
    for ([_]u16{ 3, 9 }) |bid| {
        _ = recorder.record(21, .{ .kind = .completion, .buffer_id = bid, .direction = 0, .connection = 7, .generation = 1, .result = 64 });
        _ = recorder.record(21, .{ .kind = .buffer_owned, .buffer_id = bid, .direction = 0, .connection = 7, .generation = 1, .ownership = .queued, .payload_bytes = 64 });
        _ = recorder.record(21, .{ .kind = .buffer_released, .buffer_id = bid, .direction = 0, .connection = 7, .generation = 1, .ownership = .ring, .payload_bytes = 64 });
    }
    _ = recorder.record(30, .{ .kind = .worker_stopped });

    var bytes: [16384]u8 = undefined;
    var writer = std.Io.Writer.fixed(&bytes);
    try recorder.serialize(&writer);
    const analysis = try analyzeText(writer.buffered(), std.testing.allocator);
    try std.testing.expect(analysis.valid);
    // Ownership alone undercounts: each buffer is retired inside its own CQE.
    try std.testing.expectEqual(@as(u32, 1), analysis.occupancy.ownership.union_peak.buffers);
    try std.testing.expectEqual(@as(u32, 2), analysis.occupancy.physical_peak.buffers);
    try std.testing.expectEqual(@as(?u64, 20), analysis.occupancy.physical_peak.monotonic_ns);
    try std.testing.expectEqual(@as(u64, 1), analysis.occupancy.batches);
    try std.testing.expect(analysis.occupancy.established);
}

test "analyzer refuses to establish occupancy when batch framing is broken" {
    var storage: [4]evidence.Record = undefined;
    var recorder = evidence.Recorder.init(7, &storage);
    _ = recorder.record(10, .{ .kind = .worker_ready });
    // A completion outside any batch: its buffer cannot be attributed.
    _ = recorder.record(20, .{ .kind = .completion, .buffer_id = 1, .direction = 0, .connection = 7, .generation = 1, .result = 64 });
    _ = recorder.record(30, .{ .kind = .worker_stopped });
    var bytes: [8192]u8 = undefined;
    var writer = std.Io.Writer.fixed(&bytes);
    try recorder.serialize(&writer);
    const analysis = try analyzeText(writer.buffered(), std.testing.allocator);
    try std.testing.expectEqual(@as(u64, 1), analysis.occupancy.framing_errors);
    try std.testing.expect(!analysis.occupancy.established);
    // Stream integrity is a separate question from gate establishment.
    try std.testing.expect(analysis.valid);
}

test "analyzer rejects contradictory recorder health and truncated export" {
    var bytes: [8192]u8 = undefined;
    var writer = std.Io.Writer.fixed(&bytes);
    try cleanFixture(&writer);
    const original = writer.buffered();
    try std.testing.expect((try analyzeText(original, std.testing.allocator)).valid);
    const cases = .{
        .{ "\"attempted\":2", "\"attempted\":3" },
        .{ "\"recorded\":2", "\"recorded\":1" },
        .{ "\"capacity\":2", "\"capacity\":1" },
        .{ "\"dropped\":0", "\"dropped\":1" },
        .{ "\"clock_failures\":0", "\"clock_failures\":1" },
        .{ "\"clock_regressions\":0", "\"clock_regressions\":1" },
        .{ "\"uncorrelated_cancels\":0", "\"uncorrelated_cancels\":1" },
        .{ "\"enabled\":true", "\"enabled\":false" },
        .{ "\"loss_free\":true", "\"loss_free\":false" },
        .{ "\"summary\":{\"worker\":7", "\"summary\":{\"worker\":8" },
        .{ "\"worker_stopped\"", "\"completion\"" },
    };
    inline for (cases) |pair| {
        try std.testing.expect(std.mem.indexOf(u8, original, pair[0]) != null);
        const bad = try std.mem.replaceOwned(u8, std.testing.allocator, original, pair[0], pair[1]);
        defer std.testing.allocator.free(bad);
        try std.testing.expect(!(try analyzeText(bad, std.testing.allocator)).valid);
    }
    const before_ready = try std.mem.replaceOwned(u8, std.testing.allocator, original, "\"worker_ready\"", "\"completion\"");
    defer std.testing.allocator.free(before_ready);
    try std.testing.expectError(error.RuntimeBeforeReady, analyzeText(before_ready, std.testing.allocator));
    const footer = std.mem.indexOf(u8, original, "{\"kind\":\"summary\"").?;
    try std.testing.expectError(error.MissingSummary, analyzeText(original[0..footer], std.testing.allocator));
    try std.testing.expectError(error.UnexpectedEndOfInput, analyzeText(original[0 .. original.len - 3], std.testing.allocator));
}

test "analyzer checks event identities order clocks and envelope placement" {
    var bytes: [8192]u8 = undefined;
    var writer = std.Io.Writer.fixed(&bytes);
    try cleanFixture(&writer);
    const original = writer.buffered();
    const cases = .{
        .{ "\"sequence\":2", "\"sequence\":1", error.SequenceDiscontinuity },
        .{ "\"sequence\":2", "\"sequence\":3", error.SequenceDiscontinuity },
        .{ "\"worker\":7,\"sequence\":2", "\"worker\":8,\"sequence\":2", error.WorkerMismatch },
        .{ "\"monotonic_ns\":20", "\"monotonic_ns\":9", error.ClockRegression },
        .{ "\"monotonic_ns\":20", "\"monotonic_ns\":null", error.MissingClock },
        .{ "\"worker_stopped\"", "\"worker_ready\"", error.InvalidWorkerReady },
        .{ "\"version\":1", "\"version\":2", error.UnsupportedSchema },
        .{ "\"kind\":\"event\"", "\"kind\":\"bogus\"", error.UnknownRecordKind },
    };
    inline for (cases) |item| {
        try std.testing.expect(std.mem.indexOf(u8, original, item[0]) != null);
        const bad = try std.mem.replaceOwned(u8, std.testing.allocator, original, item[0], item[1]);
        defer std.testing.allocator.free(bad);
        try std.testing.expectError(item[2], analyzeText(bad, std.testing.allocator));
    }
    const equal_time = try std.mem.replaceOwned(u8, std.testing.allocator, original, "\"monotonic_ns\":20", "\"monotonic_ns\":10");
    defer std.testing.allocator.free(equal_time);
    try std.testing.expect((try analyzeText(equal_time, std.testing.allocator)).valid);
    const no_header = original[std.mem.indexOfScalar(u8, original, '\n').? + 1 ..];
    try std.testing.expectError(error.EventBeforeHeader, analyzeText(no_header, std.testing.allocator));
    try writer.writeAll("{\"kind\":\"header\"}\n");
    try std.testing.expectError(error.RecordAfterSummary, analyzeText(writer.buffered(), std.testing.allocator));
}

test "analyzer cannot accept malformed or still-retained ownership" {
    inline for (.{ true, false }) |malformed| {
        var storage: [3]evidence.Record = undefined;
        var recorder = evidence.Recorder.init(7, &storage);
        _ = recorder.record(10, .{ .kind = .worker_ready });
        _ = recorder.record(11, .{ .kind = .buffer_owned, .connection = 1, .generation = 1, .direction = 0, .buffer_id = if (malformed) null else 1, .payload_bytes = 64, .ownership = .queued });
        _ = recorder.record(12, .{ .kind = .worker_stopped });
        var bytes: [8192]u8 = undefined;
        var writer = std.Io.Writer.fixed(&bytes);
        try recorder.serialize(&writer);
        try std.testing.expect(!(try analyzeText(writer.buffered(), std.testing.allocator)).valid);
    }
}
