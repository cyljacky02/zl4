//! A3: paired FIN/EOF admission (§4, contract review A3).
//!
//! The descriptor names two raw stdout artifacts inside the judged attempt's
//! collected inventory. Admission replays both producers' own evidence and
//! requires, end to end: the client wrote its whole request, half-closed,
//! held its reads for the declared pause, resumed, verified every byte and
//! observed EOF and a clean close; the backend echoed the request, observed
//! EOF and half-closed its own write side.
//!
//! Nothing here is admitted from a descriptor's self-description. The judged
//! producers must be bound to the arming record's observed executables (the
//! collector's hash of each actor's own live process image). Every numeric
//! parameter is taken from the row specification; the commanded argv and both
//! exports are checked against it and are never the source of it. Missing,
//! mismatched, incomplete or ambiguous evidence stays fail-closed.
//!
//! What this does NOT establish, first: an independent observation of either
//! wire. Each side is admitted from that producer's own export. The stall
//! point and the verified byte count are counters the producing process
//! maintained about itself (`fin.State.pause_consumed`, `.verified`). The two
//! are not checked the same way. `verified` is cross-checked against that
//! record's other independently maintained counters: a stream may not claim to
//! have consumed more bytes than it verified, nor more than it observed, and a
//! clean stream requires `sent`, `received`, `consumed` and `verified` all to
//! equal the declared byte count -- so an internally inconsistent record is
//! rejected. `pause_consumed` has no such peer: it is
//! checked for presence-consistency with the `pause` timestamp and for
//! equality with the row specification's declared initial read, and nothing
//! else in the record can contradict it. In neither case is a producer whose
//! accounting was uniformly wrong caught here. Exporting `pause-consumed` removes the weaker
//! assumption that read limiting implies the stall point; it does not convert
//! a self-report into an external observation. `Nothing admitted from a
//! descriptor's self-description` above is a statement about the collector's
//! descriptor, not about the producers.
//!
//! What this does NOT establish, second: that client stream `i` and backend
//! stream `j` are the same TCP connection. Neither producer exports a connection identity
//! the other can see, so the two id spaces stay independent and the contract
//! behaviour is admitted per side, with only aggregate ordering checked across
//! them. A per-stream causal pairing would need a producer that carries a
//! shared connection identity; inventing one from ids, order or timing would
//! be a fabricated join.
const std = @import("std");
const m = @import("validation_manifest.zig");
const fin = @import("fin.zig");

pub const descriptor_limit = 16384;
pub const line_limit = 2048;
pub const schema = "zl4-fin-bundle";
pub const Bundle = struct {
    schema: []const u8,
    schema_version: u32,
    attempt: m.AttemptId,
    client_stdout: m.ArtifactRef,
    backend_stdout: m.ArtifactRef,
};
pub const binary_binding_gap = "no retained actor-to-observed-binary binding for the judged FIN producer (arming.actors.executable absent, unresolved or contradicted)";

const Error = error{Malformed};

pub fn verify(input: m.VerifyInput) m.VerifyOutcome {
    const context = input.context orelse return .{ .state = .unverifiable, .admission_gap = "validated attempt context unavailable" };
    var reader = input.artifact.open() catch return .{ .state = .malformed };
    defer reader.close() catch {};
    var buffer: [descriptor_limit]u8 = undefined;
    const bytes = m.artifact_reader.bounded(&reader, &buffer) catch return .{ .state = .malformed };
    reader.close() catch return .{ .state = .malformed };
    // Bounded descriptor size also bounds parser allocation. Neither stdout is
    // ever materialized: the replay below streams them a line at a time.
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    const bundle = m.parseStrictLeaky(Bundle, arena.allocator(), bytes, schema) catch return .{ .state = .malformed };
    if (!bundle.attempt.eql(context.manifest.attempt)) return .{ .state = .mismatched };
    const client = context.resolve(bundle.client_stdout) catch return .{ .state = .mismatched };
    const backend = context.resolve(bundle.backend_stdout) catch return .{ .state = .mismatched };
    if (std.mem.eql(u8, client.ref.path, backend.ref.path) or
        std.mem.eql(u8, client.ref.path, input.artifact.ref.path) or
        std.mem.eql(u8, backend.ref.path, input.artifact.ref.path) or
        std.mem.eql(u8, client.ref.producer_actor_id, backend.ref.producer_actor_id)) return .{ .state = .mismatched };
    const ca = actor(context.arming, client.ref.producer_actor_id, "generator") orelse return .{ .state = .mismatched };
    const ba = actor(context.arming, backend.ref.producer_actor_id, "backend") orelse return .{ .state = .mismatched };
    if (!sourceRole(client.ref) or !sourceRole(backend.ref) or
        !std.mem.eql(u8, input.subject_actor_id, ca.actor_id)) return .{ .state = .mismatched };
    // The descriptor is the collector's; a producer under test does not write
    // the file that pairs its own evidence.
    if (actor(context.arming, input.artifact.ref.producer_actor_id, "collector") == null) return .{ .state = .mismatched };
    const params = switch (context.manifest.row_spec.shape.workload) {
        .fin_slow_reader => |p| p,
        .mixed => |p| p.slow_readers,
        .exhaustion => |p| p.mixed.slow_readers,
        else => return .{ .state = .mismatched },
    };
    if (params.slow_reader_generators != 1 or !params.shutdown_write_required or !params.require_eof or !params.backend_half_close) return .{ .state = .mismatched };
    const deadline_ms = @as(u64, context.manifest.row_spec.shape.harness_deadline_s) * 1000;
    const co = command(ca.argv, false) catch return .{ .state = .mismatched };
    const bo = command(ba.argv, true) catch return .{ .state = .mismatched };
    for ([_]fin.Options{ co, bo }) |o| {
        if (o.connections != params.slow_readers or o.bytes != params.request_bytes or
            o.initial_read != params.initial_read_bytes or o.pause_ms != params.pause_ms or
            o.deadline_ms != deadline_ms) return .{ .state = .mismatched };
    }
    // The commanded parameters above are argv. What actually executed is
    // established only by the collector's hash of each producer's own live
    // process image, resolved against the cohort binaries observed at arming.
    // An attempt whose bindings do not resolve is already refused before a
    // context exists; this verifier re-establishes its own precondition rather
    // than inheriting that gate, and reports the gap if it is ever reached.
    const client_image = m.resolveExecutable(context.arming, ca) orelse return .{ .state = .unverifiable, .admission_gap = binary_binding_gap };
    const backend_image = m.resolveExecutable(context.arming, ba) orelse return .{ .state = .unverifiable, .admission_gap = binary_binding_gap };
    if (client_image.kind != .bench) return .{ .state = .mismatched };
    if (backend_image.kind != .bench and backend_image.kind != .backend) return .{ .state = .mismatched };

    const seen = replay(client, backend, params, deadline_ms) catch |err| switch (err) {
        error.Malformed => return .{ .state = .malformed },
    };
    return switch (seen) {
        .mismatched => .{ .state = .mismatched },
        .observed => |o| .{ .state = .present, .fin_failures = o.fin_failures, .generator_failures = o.generator_failures },
    };
}

const Observed = struct { fin_failures: u64, generator_failures: u64 };
const Replay = union(enum) { mismatched, observed: Observed };

/// Both sides' own exports, replayed and then cross-checked. CLOCK_MONOTONIC
/// on one boot is the join domain; per-connection identity is deliberately
/// not paired across the two sides, because the two id spaces are independent.
fn replay(client: m.ArtifactInput, backend: m.ArtifactInput, params: m.FinSlowReaderParams, deadline_ms: u64) Error!Replay {
    const c = try replayClient(client, params, deadline_ms);
    const b = try replayBackend(backend, params, deadline_ms);
    // Two runs that never overlapped are not one exchange, whatever the
    // descriptor paired.
    if (c.started >= b.stopped or b.started >= c.stopped) return .mismatched;
    // A backend cannot observe EOF before some client half-closed, and a
    // client cannot observe EOF before some backend half-closed.
    if (b.min_eof) |eof| if (c.min_shutdown == null or eof < c.min_shutdown.?) return error.Malformed;
    if (c.min_eof) |eof| if (b.min_shutdown == null or eof < b.min_shutdown.?) return error.Malformed;
    return .{ .observed = .{
        .fin_failures = c.failures + b.failures,
        .generator_failures = (if (c.run_failure) @as(u64, 1) else 0) + (if (b.run_failure) @as(u64, 1) else 0),
    } };
}

const Side = struct {
    started: u64,
    stopped: u64,
    /// The producer's own deadline, derived from the declared row.
    cutoff: u64,
    /// Declared streams that did not meet the strict contract on this side.
    failures: u64 = 0,
    run_failure: bool = false,
    min_shutdown: ?u64 = null,
    min_eof: ?u64 = null,
};

/// The prologue both exports share: schema line, producer role and the run
/// window. The cutoff is computed from the row's declared deadline, which the
/// header must also carry.
fn prologue(line: []const u8, role: []const u8, deadline_ms: u64) Error!Side {
    if (!std.mem.startsWith(u8, line, "fin-evidence ")) return error.Malformed;
    try expect(line, "version", fin.wire_version);
    try expect(line, "role", role);
    if (try required(line, "deadline-ms") != deadline_ms) return error.Malformed;
    const started = try required(line, "started");
    const stopped = try required(line, "stopped");
    if (stopped < started) return error.Malformed;
    const span = std.math.mul(u64, deadline_ms, 1_000_000) catch return error.Malformed;
    return .{ .started = started, .stopped = stopped, .cutoff = std.math.add(u64, started, span) catch return error.Malformed };
}

const Optional = union(enum) { missing, none, value: u64 };

fn optional(line: []const u8, key: []const u8) Optional {
    const value = m.tokenValue(line, key) orelse return .missing;
    if (std.mem.eql(u8, value, "null")) return .none;
    return .{ .value = std.fmt.parseInt(u64, value, 10) catch return .missing };
}

fn required(line: []const u8, key: []const u8) Error!u64 {
    return m.tokenInt(line, key) orelse error.Malformed;
}

fn text(line: []const u8, key: []const u8) Error![]const u8 {
    return m.tokenValue(line, key) orelse error.Malformed;
}

fn expect(line: []const u8, key: []const u8, value: []const u8) Error!void {
    if (!std.mem.eql(u8, try text(line, key), value)) return error.Malformed;
}

/// A recorded observation that cannot exist on a monotonic clock that started
/// the run is a defective record, not a late one.
fn atOrAfter(start: u64, ts: Optional) Error!?u64 {
    return switch (ts) {
        .missing => error.Malformed,
        .none => null,
        .value => |v| if (v < start) error.Malformed else v,
    };
}

fn earliest(current: *?u64, ts: ?u64) void {
    if (ts) |v| {
        if (current.* == null or v < current.*.?) current.* = v;
    }
}

fn replayClient(artifact: m.ArtifactInput, params: m.FinSlowReaderParams, deadline_ms: u64) Error!Side {
    var reader = artifact.open() catch return error.Malformed;
    errdefer reader.close() catch {};
    var lines: m.artifact_reader.Lines = .{ .reader = &reader };
    var buffer: [line_limit]u8 = undefined;
    const header = (lines.next(&buffer) catch return error.Malformed) orelse return error.Malformed;
    var side = try prologue(header, "client", deadline_ms);
    // The client exports its own side only: it never claims to have witnessed
    // the backend, so a combined record would not be this producer's evidence.
    try expect(header, "backend-observation", "separate");
    const bytes = params.request_bytes;
    if (try required(header, "connections") != params.slow_readers or
        try required(header, "bytes") != bytes or
        try required(header, "initial-read") != params.initial_read_bytes or
        try required(header, "pause-ms") != params.pause_ms) return error.Malformed;
    const started = side.started;
    const cutoff = side.cutoff;
    const pause_ns = std.math.mul(u64, params.pause_ms, 1_000_000) catch return error.Malformed;
    var complete_rows: u64 = 0;
    var id: u64 = 0;
    while (id < params.slow_readers) : (id += 1) {
        const line = (lines.next(&buffer) catch return error.Malformed) orelse return error.Malformed;
        if (!std.mem.startsWith(u8, line, "fin-connection ") or try required(line, "id") != id) return error.Malformed;
        const sent = try required(line, "sent");
        const observed = try required(line, "received");
        const consumed = try required(line, "consumed");
        const verified = try required(line, "verified");
        // Over-accounting or a verified prefix the stream never consumed is a
        // defective record, not a negative observation.
        if (sent > bytes or consumed > bytes or verified > bytes or verified < consumed or observed < consumed) return error.Malformed;
        const shutdown = try atOrAfter(started, optional(line, "shutdown"));
        const paused = try atOrAfter(started, optional(line, "pause"));
        // Where the stall actually began, read from the producer's own record
        // rather than assumed from its read-limiting logic.
        const pause_consumed: ?u64 = switch (optional(line, "pause-consumed")) {
            .missing => return error.Malformed,
            .none => null,
            .value => |v| v,
        };
        if ((paused == null) != (pause_consumed == null)) return error.Malformed;
        const resumed = try atOrAfter(started, optional(line, "resume"));
        const eof = try atOrAfter(started, optional(line, "eof"));
        const closed = try atOrAfter(started, optional(line, "close"));
        const mismatch: ?u64 = switch (optional(line, "mismatch")) {
            .missing => return error.Malformed,
            .none => null,
            .value => |v| v,
        };
        const failure = try text(line, "failure");
        const clean_record = std.mem.eql(u8, failure, "none");
        // The producer marks every stream it could not carry to a terminal
        // observation; a silent incomplete row contradicts its own accounting.
        const producer_complete = clean_record and shutdown != null and resumed != null and eof != null;
        if (clean_record and (mismatch != null or !producer_complete)) return error.Malformed;
        if (producer_complete) complete_rows += 1;
        earliest(&side.min_shutdown, shutdown);
        earliest(&side.min_eof, eof);
        const strict = producer_complete and closed != null and paused != null and
            pause_consumed.? == params.initial_read_bytes and
            sent == bytes and observed == bytes and consumed == bytes and verified == bytes and
            shutdown.? < cutoff and paused.? < cutoff and resumed.? < cutoff and eof.? < cutoff and closed.? < cutoff and
            paused.? <= resumed.? and (resumed.? - paused.?) >= pause_ns and
            shutdown.? < eof.? and resumed.? <= eof.? and eof.? <= closed.?;
        if (!strict) side.failures += 1;
    }
    const summary = (lines.next(&buffer) catch return error.Malformed) orelse return error.Malformed;
    if (!std.mem.startsWith(u8, summary, "fin-summary ") or
        try required(summary, "connections") != params.slow_readers or
        try required(summary, "completed") != complete_rows) return error.Malformed;
    side.run_failure = !std.mem.eql(u8, try text(summary, "failure"), "none");
    if ((lines.next(&buffer) catch return error.Malformed) != null) return error.Malformed;
    reader.close() catch return error.Malformed;
    return side;
}

fn replayBackend(artifact: m.ArtifactInput, params: m.FinSlowReaderParams, deadline_ms: u64) Error!Side {
    var reader = artifact.open() catch return error.Malformed;
    errdefer reader.close() catch {};
    var lines: m.artifact_reader.Lines = .{ .reader = &reader };
    var buffer: [line_limit]u8 = undefined;
    const header = (lines.next(&buffer) catch return error.Malformed) orelse return error.Malformed;
    var side = try prologue(header, "backend", deadline_ms);
    const bytes = params.request_bytes;
    if (try required(header, "connections") != params.slow_readers) return error.Malformed;
    // Read for format completeness only: the backend's buffer size decides
    // nothing about the contract and is not consumed below.
    _ = try required(header, "buffer-bytes");
    const started = side.started;
    const cutoff = side.cutoff;
    var accepted: u64 = 0;
    var half_closed: u64 = 0;
    var summary: []const u8 = &.{};
    while (true) {
        const line = (lines.next(&buffer) catch return error.Malformed) orelse return error.Malformed;
        if (std.mem.startsWith(u8, line, "fin-summary ")) {
            summary = line;
            break;
        }
        if (accepted == params.slow_readers) return error.Malformed;
        if (!std.mem.startsWith(u8, line, "fin-backend ") or try required(line, "id") != accepted) return error.Malformed;
        const received = try required(line, "received");
        const sent = try required(line, "sent");
        if (received > bytes or sent > received) return error.Malformed;
        const eof = try atOrAfter(started, optional(line, "eof"));
        const shutdown = try atOrAfter(started, optional(line, "shutdown"));
        accepted += 1;
        if (shutdown != null) half_closed += 1;
        earliest(&side.min_eof, eof);
        earliest(&side.min_shutdown, shutdown);
        const strict = received == bytes and sent == bytes and eof != null and shutdown != null and
            eof.? < cutoff and shutdown.? < cutoff and eof.? <= shutdown.?;
        if (!strict) side.failures += 1;
    }
    // Declared streams the backend never accepted owe the same contract; they
    // are counted here rather than disappearing from the evidence.
    if (try required(summary, "accepted") != accepted or try required(summary, "completed") != half_closed) return error.Malformed;
    side.failures += params.slow_readers - accepted;
    side.run_failure = !std.mem.eql(u8, try text(summary, "failure"), "none");
    if ((lines.next(&buffer) catch return error.Malformed) != null) return error.Malformed;
    reader.close() catch return error.Malformed;
    return side;
}

fn sourceRole(ref: m.ArtifactRef) bool {
    return ref.role == .evidence and ref.clock_domain == .monotonic and
        ref.evidence_keys.len == 0 and ref.subject_actor_ids.len == 1 and
        std.mem.eql(u8, ref.subject_actor_ids[0], ref.producer_actor_id);
}
fn actor(arming: m.Arming, id: []const u8, role: []const u8) ?m.Actor {
    var found: ?m.Actor = null;
    for (arming.actors) |a| if (std.mem.eql(u8, a.actor_id, id)) {
        if (found != null or !std.mem.eql(u8, a.role, role)) return null;
        found = a;
    };
    return found;
}

/// The actual bench CLI has optional health options after the mode, not before
/// it. Parse their syntax through its public parser; do not substring-scan argv.
fn command(argv: []const []const u8, backend: bool) !fin.Options {
    if (argv.len < 3) return error.Command;
    var end: usize = 2;
    if (std.mem.eql(u8, argv[1], "--health-journal")) {
        if (argv.len < 5) return error.Command;
        end = 4;
        while (end < argv.len and std.mem.startsWith(u8, argv[end], "--")) {
            if (end + 1 >= argv.len) return error.Command;
            end += 2;
        }
    }
    const leading = try @import("actor_health.zig").parseLeading(argv[1..end]);
    if (!std.mem.eql(u8, leading.mode, if (backend) "server" else "slowread") or end >= argv.len or argv[end].len == 0) return error.Command;
    end += 1; // endpoint: retained provenance; never used as connection pairing
    if (backend) {
        if (end >= argv.len or !std.mem.eql(u8, argv[end], "--fin")) return error.Command;
        return fin.Options.parseBackend(argv[end + 1 ..]);
    }
    return fin.Options.parse(argv[end..]);
}
