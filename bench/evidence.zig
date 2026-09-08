//! Offline, single-worker JSONL structural and ownership checks.
//! Successful parsing is not a notification/cancellation lifecycle or row verdict.
const std = @import("std");
const evidence = @import("evidence");

const Envelope = struct { kind: []const u8 };
const Header = struct { kind: []const u8, schema: []const u8, version: u32 };
const EventRow = struct { kind: []const u8, record: evidence.Record };
const SummaryRow = struct { kind: []const u8, summary: evidence.Summary };
const Analysis = struct {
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
    const path = args.next() orelse {
        std.debug.print("usage: evidence <worker.jsonl>\n", .{});
        return 2;
    };
    if (args.next() != null) {
        std.debug.print("usage: evidence <worker.jsonl>\n", .{});
        return 2;
    }
    const result = analyze(init.io, path, arena.allocator()) catch |err| {
        std.debug.print("evidence error: {s}\n", .{@errorName(err)});
        return 2;
    };
    std.debug.print("ownership status={s} lifecycle=unverified physical_arena_bytes=unobserved worker={d} parsed_events={d}\n", .{
        if (result.valid) @as([]const u8, "structurally_checked") else "invalid",
        result.recorder.worker,
        result.parsed_events,
    });
    // All ownership byte fields below are last-observed payload snapshots.
    var buffer: [8192]u8 = undefined;
    const json = formatAnalysis(result, &buffer) catch return 2;
    std.debug.print("{s}\n", .{json});
    return if (result.valid) 0 else 1;
}

fn formatAnalysis(result: Analysis, buffer: *[8192]u8) ![]const u8 {
    var writer = std.Io.Writer.fixed(buffer);
    try std.json.Stringify.value(result, .{}, &writer);
    return writer.buffered();
}

fn analyze(io: std.Io, path: []const u8, allocator: std.mem.Allocator) !Analysis {
    const text = try std.Io.Dir.cwd().readFileAlloc(io, path, allocator, .limited(1 << 32));
    defer allocator.free(text);
    return analyzeText(text, allocator);
}

fn analyzeText(text: []const u8, allocator: std.mem.Allocator) !Analysis {
    var tracker = evidence.OccupancyTracker.init(allocator);
    defer tracker.deinit();
    var saw_header = false;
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
        if (std.mem.eql(u8, envelope.value.kind, "header")) {
            if (saw_header) return error.DuplicateHeader;
            const header = try std.json.parseFromSlice(Header, allocator, line, .{});
            defer header.deinit();
            if (!std.mem.eql(u8, header.value.schema, "zl4-evidence") or header.value.version != 1)
                return error.UnsupportedSchema;
            saw_header = true;
        } else if (std.mem.eql(u8, envelope.value.kind, "event")) {
            if (!saw_header) return error.EventBeforeHeader;
            const row = try std.json.parseFromSlice(EventRow, allocator, line, .{});
            defer row.deinit();
            const record = row.value.record;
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
                    if (saw_ready or event_count != 0) return error.InvalidWorkerReady;
                    saw_ready = true;
                },
                .worker_stopped => saw_stopped = true,
                else => {},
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

    const recorder = summary orelse return error.MissingSummary;
    const occupancy = tracker.summary();
    const ownership = occupancy.ownership;
    const valid = recorder.enabled and recorder.loss_free and
        recorder.dropped == 0 and recorder.clock_failures == 0 and
        recorder.clock_regressions == 0 and recorder.uncorrelated_cancels == 0 and
        recorder.recorded == event_count and recorder.attempted == event_count and
        recorder.capacity >= recorder.recorded and worker != null and recorder.worker == worker.? and
        saw_ready and saw_stopped and ownership.invalid_events == 0 and ownership.current_union_buffers == 0;
    return .{ .recorder = recorder, .occupancy = occupancy, .parsed_events = event_count, .valid = valid };
}

fn cleanFixture(writer: *std.Io.Writer) !void {
    var storage: [2]evidence.Record = undefined;
    var recorder = evidence.Recorder.init(7, &storage);
    _ = recorder.record(10, .{ .kind = .worker_ready });
    _ = recorder.record(20, .{ .kind = .worker_stopped });
    try recorder.serialize(writer);
}

test "main JSON output fits 8 KiB with maximum-width populated numeric fields" {
    const u32_max = std.math.maxInt(u32);
    const u64_max = std.math.maxInt(u64);
    const usize_max = std.math.maxInt(usize);
    const peak = evidence.Peak{ .buffers = u32_max, .bytes = u64_max, .monotonic_ns = u64_max, .queued = u32_max, .zc_held = u32_max, .partial_prefix = u32_max };
    // A serialization stress shape, not a claim that these counters describe
    // a possible run. False is the longer JSON boolean representation.
    const analysis = Analysis{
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
        .{ "\"worker_ready\"", "\"completion\"" },
        .{ "\"worker_stopped\"", "\"completion\"" },
    };
    inline for (cases) |pair| {
        try std.testing.expect(std.mem.indexOf(u8, original, pair[0]) != null);
        const bad = try std.mem.replaceOwned(u8, std.testing.allocator, original, pair[0], pair[1]);
        defer std.testing.allocator.free(bad);
        try std.testing.expect(!(try analyzeText(bad, std.testing.allocator)).valid);
    }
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
