const std = @import("std");
const m = @import("validation_manifest.zig");
const f = m.fixtures;
const a3 = @import("validation_fin.zig");
const finmod = @import("fin.zig");

fn json(a: std.mem.Allocator, value: anytype) ![]const u8 {
    var w: std.Io.Writer.Allocating = .init(a);
    try m.writeJson(value, &w.writer);
    return w.written();
}

const request_bytes: usize = 8388608;
const initial_read: usize = 131072;
const readers: u32 = 10;
/// The flow run identifier the scenario's client minted, and its rendering on
/// the wire. Both exports below carry it, so the backend records join this
/// client's streams and no other run's.
const run_id: finmod.RunId = .{ 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00 };
const run_hex = "112233445566778899aabbccddeeff00";

/// One complete, hash-bound FIN attempt: the row, the arming record with its
/// retained actor-to-observed-binary bindings, both producers' own exports and
/// the collector's descriptor. Every case below is this scenario with one
/// mutation, so a rejection is attributable to that mutation alone.
const Scenario = struct {
    arena: std.mem.Allocator,
    manifest: m.Manifest,
    run: m.Run,
    arming: m.Arming,
    actors: []m.Actor,
    artifacts: []m.ArtifactInput,
    bundle: a3.Bundle,

    const slow = 1;
    const backend = 2;
    const collector = 3;

    fn init(arena: std.mem.Allocator, slugs: []u8) !Scenario {
        var spec = f.spec(.zc4, 0);
        spec.shape.workload = .{ .fin_slow_reader = .{ .request_bytes = request_bytes, .initial_read_bytes = initial_read, .pause_ms = 6000, .shutdown_write_required = true, .require_eof = true, .backend_half_close = true, .slow_readers = readers, .slow_reader_generators = 1 } };
        const requirement = try arena.dupe(m.EvidenceRequirement, &.{.{ .key = .a3_fin_eof, .subject_actor_id = "slow", .producer_actor_id = "collector" }});
        spec.required_evidence = requirement;
        const rows = try m.declareRows(arena, &.{spec}, slugs);
        const manifest = f.manifest(rows[0]);
        const declared = f.binaries(4);
        const bins = try arena.dupe(m.ObservedBinary, &declared);
        var arming = f.arming(manifest, bins);
        const actors = try arena.dupe(m.Actor, &.{ f.actors[0], f.actors[1], f.actors[1], f.actors[1] });
        actors[slow].actor_id = "slow";
        actors[slow].identity = null;
        actors[slow].argv = &.{ "bench", "slowread", "9000", "10", "8388608", "6000", "fin" };
        actors[backend].actor_id = "backend";
        actors[backend].role = "backend";
        actors[backend].identity = null;
        actors[backend].argv = &.{ "bench", "server", "9001", "--fin", "10", "8388608", "6000" };
        actors[collector].actor_id = "collector";
        actors[collector].role = "collector";
        actors[collector].identity = null;
        // The harness itself is not a cohort binary and claims no image.
        actors[collector].executable = null;
        arming.actors = actors;
        var self: Scenario = .{
            .arena = arena,
            .manifest = manifest,
            .run = f.run(rows),
            .arming = arming,
            .actors = actors,
            .artifacts = try arena.alloc(m.ArtifactInput, 4),
            .bundle = undefined,
        };
        try self.wire(try cleanClient(arena), try cleanBackend(arena, readers, null));
        return self;
    }

    /// Re-hash both exports and rebuild the descriptor over them.
    fn wire(self: *Scenario, client_text: []const u8, backend_text: []const u8) !void {
        self.artifacts[0] = f.processArtifact(f.process_json);
        self.artifacts[slow] = f.artifactFrom("raw/client.stdout", "slow", &.{"slow"}, client_text, &.{}, .monotonic);
        self.artifacts[backend] = f.artifactFrom("raw/backend.stdout", "backend", &.{"backend"}, backend_text, &.{}, .monotonic);
        self.bundle = .{ .schema = a3.schema, .schema_version = 1, .attempt = self.manifest.attempt, .client_stdout = self.artifacts[slow].ref, .backend_stdout = self.artifacts[backend].ref };
        try self.seal();
    }

    /// Re-encode the descriptor after a caller mutated it.
    fn seal(self: *Scenario) !void {
        self.artifacts[collector] = f.artifactFrom("raw/fin.json", "collector", &.{"slow"}, try json(self.arena, self.bundle), &.{.a3_fin_eof}, .monotonic);
        for (self.artifacts) |*artifact| artifact.boot_id = f.boot_id;
    }

    fn classify(self: *Scenario) !m.Classified {
        const refs = try self.arena.alloc(m.ArtifactRef, self.artifacts.len);
        for (self.artifacts, refs) |artifact, *ref| ref.* = artifact.ref;
        const lifecycle = f.lifecycle(self.manifest.attempt, refs);
        const milestones = try self.arena.dupe(m.Milestone, &lifecycle);
        var history: std.Io.Writer.Allocating = .init(self.arena);
        for (milestones) |milestone| try m.writeJson(milestone, &history.writer);
        return m.classifyAttempt(self.arena, .{
            .run = self.run,
            .run_bytes = try json(self.arena, self.run),
            .manifest = self.manifest,
            .manifest_bytes = try json(self.arena, self.manifest),
            .arming = self.arming,
            .arming_bytes = try json(self.arena, self.arming),
            .milestones = milestones,
            .milestones_bytes = history.written(),
            .artifacts = self.artifacts,
            .classified = self.arming.clock,
            .analyzer_source_commit = f.commit,
        });
    }
};

fn state(states: []finmod.State) void {
    for (states) |*s| s.* = .{ .sent = request_bytes, .received = request_bytes, .observed_bytes = request_bytes, .verified = request_bytes, .shutdown_ns = 10, .pause_ns = 20, .pause_consumed = initial_read, .resume_ns = 6000000020, .eof_ns = 6000000030, .close_ns = 6000000040 };
}

/// The real client producer's own export for ten byte-perfect streams.
fn cleanClient(arena: std.mem.Allocator) ![]const u8 {
    var states: [readers]finmod.State = undefined;
    state(&states);
    return clientFrom(arena, &states, null);
}

fn clientFrom(arena: std.mem.Allocator, states: []const finmod.State, failure: ?[]const u8) ![]const u8 {
    var w: std.Io.Writer.Allocating = .init(arena);
    try finmod.serialize(&w.writer, .{}, run_id, states, 1, 6000000050, failure);
    return w.written();
}

/// The real backend producer's own export: `accepted` echoed streams, each
/// observing EOF and half-closing, unless `open` names one that did not.
fn cleanBackend(arena: std.mem.Allocator, accepted: u64, open: ?u64) ![]const u8 {
    var w: std.Io.Writer.Allocating = .init(arena);
    try finmod.backendHeader(&w.writer, .{}, 1, 6000000050);
    var completed: usize = 0;
    var id: u64 = 0;
    while (id < accepted) : (id += 1) {
        const half_closed = open == null or open.? != id;
        if (half_closed) completed += 1;
        try finmod.backendRecord(&w.writer, @intCast(id), .{
            .received = request_bytes,
            .sent = request_bytes,
            .eof_ns = 6000000000,
            .shutdown_ns = if (half_closed) 6000000010 else null,
            // Accept order and flow identity coincide in a clean run; the
            // join below is the identity, and the mutation cases separate
            // the two deliberately.
            .flow = .{ .run_id = run_id, .connection = @intCast(id) },
        });
    }
    try finmod.backendSummary(&w.writer, @intCast(accepted), completed, null);
    return w.written();
}

fn replaceOnce(arena: std.mem.Allocator, text: []const u8, needle: []const u8, value: []const u8) ![]const u8 {
    const at = std.mem.indexOf(u8, text, needle) orelse return error.NeedleMissing;
    return std.mem.concat(arena, u8, &.{ text[0..at], value, text[at + needle.len ..] });
}

fn entry(result: m.Result) m.EvidenceEntry {
    return result.evidence[0];
}

test "A3 admits the paired FIN/EOF wire only behind the retained executable binding" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var slugs: [128]u8 = undefined;
    var s = try Scenario.init(arena, &slugs);

    const clean = try s.classify();
    try std.testing.expectEqual(m.EvidenceState.present, entry(clean.result).state);
    try std.testing.expectEqualStrings("a3.fin_eof", entry(clean.result).verifier.?);
    try std.testing.expectEqual(@as(u32, 2), entry(clean.result).verifier_version.?);
    try std.testing.expectEqual(m.Classification.pass, clean.result.classification);
    try std.testing.expectEqual(@as(usize, 0), clean.result.reasons.len);
    try m.verifyResult(clean.result);

    // Without the validated attempt context no admission is possible at all.
    const standalone = try m.assess(arena, s.manifest, s.artifacts);
    try std.testing.expectEqual(m.EvidenceState.unverifiable, standalone.entries[0].state);
}

test "A3 refuses every unbound or contradicted executable claim" {
    // An attempt whose actor-to-binary bindings do not hold is refused before
    // any verifier sees it: the validated context is withheld, so the A3 entry
    // can only be `unverifiable`. The last case is the one whose binding is
    // internally consistent but wrong for this role, which only the verifier
    // can judge.
    const Case = struct {
        name: []const u8,
        mutate: *const fn (*Scenario) void,
        state: m.EvidenceState,
        code: ?m.ReasonCode,
        field: []const u8,
    };
    const cases = [_]Case{
        .{ .name = "no retained binding", .state = .unverifiable, .code = .provenance_missing_field, .field = "arming.actors.executable", .mutate = &struct {
            fn go(s: *Scenario) void {
                s.actors[Scenario.slow].executable = null;
            }
        }.go },
        .{ .name = "hash disagrees with the observed cohort image", .state = .unverifiable, .code = .provenance_cohort_mismatch, .field = "executable.sha256", .mutate = &struct {
            fn go(s: *Scenario) void {
                s.actors[Scenario.slow].executable.?.sha256 = m.sha256Hex("another build");
            }
        }.go },
        .{ .name = "another actor's process image", .state = .unverifiable, .code = .provenance_actor_identity_mismatch, .field = "executable.observed_from", .mutate = &struct {
            fn go(s: *Scenario) void {
                s.actors[Scenario.backend].executable.?.observed_from = "/proc/100/exe";
            }
        }.go },
        .{ .name = "binary role is not in the arming record", .state = .unverifiable, .code = .provenance_cohort_mismatch, .field = "executable.binary_role", .mutate = &struct {
            fn go(s: *Scenario) void {
                s.actors[Scenario.backend].executable.?.binary_role = "bench-variant";
            }
        }.go },
        .{ .name = "kind disagrees with the named binary", .state = .unverifiable, .code = .provenance_cohort_mismatch, .field = "executable.kind", .mutate = &struct {
            fn go(s: *Scenario) void {
                s.actors[Scenario.slow].executable.?.kind = .backend;
            }
        }.go },
        .{ .name = "the harness claims a cohort image", .state = .unverifiable, .code = .provenance_cohort_mismatch, .field = "executable.collector_claims_cohort_binary", .mutate = &struct {
            fn go(s: *Scenario) void {
                s.actors[Scenario.collector].executable = f.benchExecutable(200);
            }
        }.go },
        .{ .name = "client ran the proxy image", .state = .mismatched, .code = null, .field = "executable.", .mutate = &struct {
            fn go(s: *Scenario) void {
                s.actors[Scenario.slow].executable = .{ .binary_role = "proxy", .kind = .proxy, .sha256 = f.proxy4_sha, .observed_from = "/proc/200/exe" };
            }
        }.go },
    };
    for (cases) |case| {
        var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
        defer arena_state.deinit();
        const arena = arena_state.allocator();
        var slugs: [128]u8 = undefined;
        var s = try Scenario.init(arena, &slugs);
        case.mutate(&s);
        const c = try s.classify();
        errdefer std.debug.print("case: {s}\n", .{case.name});
        try std.testing.expectEqual(case.state, entry(c.result).state);
        try std.testing.expectEqual(m.Classification.invalid, c.result.classification);
        var named = false;
        for (c.result.reasons) |r| {
            if (r.detail.field) |field| named = named or (r.code == case.code and std.mem.eql(u8, field, case.field));
            if (r.detail.path) |path| named = named or (r.code == case.code and std.mem.eql(u8, path, case.field));
        }
        if (case.code) |_| {
            try std.testing.expect(named);
            try std.testing.expectEqualStrings("validated attempt context unavailable", c.result.reasons[c.result.reasons.len - 1].detail.actual.?);
        } else {
            // A binding that resolves cleanly but names the wrong image for
            // this role reaches the verifier, which refuses it there.
            for (c.result.reasons) |r| if (r.detail.field) |field| try std.testing.expect(!std.mem.startsWith(u8, field, "executable."));
        }
    }
}

test "A3 descriptor must name this attempt's own paired sources" {
    for (0..9) |mutation| {
        var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
        defer arena_state.deinit();
        const arena = arena_state.allocator();
        var slugs: [128]u8 = undefined;
        var s = try Scenario.init(arena, &slugs);
        switch (mutation) {
            0 => s.bundle.client_stdout = s.artifacts[Scenario.backend].ref, // one source, claimed twice
            1 => s.bundle.backend_stdout.sha256 = m.sha256Hex("changed"),
            2 => s.bundle.attempt.attempt_no += 1,
            3 => s.actors[Scenario.slow].argv = &.{ "bench", "slowread", "9000", "9" },
            4 => s.bundle.backend_stdout.path = "raw/missing",
            5 => s.artifacts[Scenario.slow].content = "changed after collection",
            6 => s.arming.attempt.attempt_no += 1,
            7 => s.bundle.client_stdout.producer_actor_id = "backend",
            8 => s.actors[Scenario.backend].role = "generator",
            else => unreachable,
        }
        try s.seal();
        const c = try s.classify();
        errdefer std.debug.print("descriptor mutation: {d}\n", .{mutation});
        try std.testing.expect(entry(c.result).state != .present);
        try std.testing.expect(c.result.classification != .pass);
    }
}

test "A3 replays both producers and keeps negative observations as counted evidence" {
    // Each case is a real producer export with one contract deviation. A
    // complete, internally consistent record stays `present` and carries its
    // count; a record that contradicts its own producer is defective evidence.
    const Case = struct { name: []const u8, fin_failures: u64, generator_failures: u64 };
    const Build = struct {
        fn client(arena: std.mem.Allocator, index: usize) ![]const u8 {
            var states: [readers]finmod.State = undefined;
            state(&states);
            return switch (index) {
                0 => clientFrom(arena, &states, null),
                1 => blk: { // corruption: the producer stopped mid-stream
                    states[3] = .{ .sent = request_bytes, .received = 4096, .observed_bytes = 8192, .verified = 4100, .shutdown_ns = 10, .pause_ns = 20, .pause_consumed = initial_read, .resume_ns = 6000000020, .mismatch_offset = 4100, .failure = "Corruption" };
                    break :blk clientFrom(arena, &states, "Corruption");
                },
                2 => blk: { // resumed before the declared pause elapsed
                    states[0].resume_ns = states[0].pause_ns.? + 5_999_999_999;
                    break :blk clientFrom(arena, &states, null);
                },
                3 => blk: { // all bytes read, EOF never observed
                    states[7] = .{ .sent = request_bytes, .received = request_bytes, .observed_bytes = request_bytes, .verified = request_bytes, .shutdown_ns = 10, .pause_ns = 20, .pause_consumed = initial_read, .resume_ns = 6000000020, .failure = "MissingEof" };
                    break :blk clientFrom(arena, &states, "MissingEof");
                },
                4, 5 => clientFrom(arena, &states, null),
                6 => clientFrom(arena, &states, "ReaderPauseMissing"),
                7 => blk: { // the stall began away from the declared boundary
                    states[2].pause_consumed = initial_read - 1;
                    break :blk clientFrom(arena, &states, null);
                },
                else => unreachable,
            };
        }
        fn backend(arena: std.mem.Allocator, index: usize) ![]const u8 {
            return switch (index) {
                4 => cleanBackend(arena, readers, 2), // echoed, never half-closed
                5 => cleanBackend(arena, readers - 1, null), // one stream never accepted
                else => cleanBackend(arena, readers, null),
            };
        }
    };
    const cases = [_]Case{
        .{ .name = "clean pair", .fin_failures = 0, .generator_failures = 0 },
        .{ .name = "corrupt stream", .fin_failures = 1, .generator_failures = 1 },
        .{ .name = "short pause", .fin_failures = 1, .generator_failures = 0 },
        .{ .name = "missing EOF", .fin_failures = 1, .generator_failures = 1 },
        .{ .name = "backend never half-closed", .fin_failures = 1, .generator_failures = 0 },
        .{ .name = "declared stream never accepted", .fin_failures = 1, .generator_failures = 0 },
        .{ .name = "producer-level abort with clean streams", .fin_failures = 0, .generator_failures = 1 },
        .{ .name = "pause away from the declared initial read", .fin_failures = 1, .generator_failures = 0 },
    };
    for (cases, 0..) |case, index| {
        var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
        defer arena_state.deinit();
        const arena = arena_state.allocator();
        var slugs: [128]u8 = undefined;
        var s = try Scenario.init(arena, &slugs);
        try s.wire(try Build.client(arena, index), try Build.backend(arena, index));
        const c = try s.classify();
        errdefer std.debug.print("wire case: {s}\n", .{case.name});
        try std.testing.expectEqual(m.EvidenceState.present, entry(c.result).state);
        var fin_failures: u64 = 0;
        var generator_failures: u64 = 0;
        for (c.result.reasons) |r| switch (r.code) {
            .gate_fin_streams_not_byte_perfect => fin_failures = r.detail.count.?,
            .evidence_generator_failure => generator_failures = r.detail.count.?,
            else => {},
        };
        try std.testing.expectEqual(case.fin_failures, fin_failures);
        try std.testing.expectEqual(case.generator_failures, generator_failures);
        const expected: m.Classification = if (case.generator_failures != 0) .invalid else if (case.fin_failures != 0) .failed else .pass;
        try std.testing.expectEqual(expected, c.result.classification);
    }
}

test "A3 joins the two exports only through the identity the wire carried" {
    // Each case keeps both producers internally clean and mutates only the
    // shared flow identity or a fact the join now cross-checks. A positive
    // case runs first so every rejection below is attributable to its own
    // mutation rather than to an earlier, unrelated rule.
    const Edit = struct { needle: []const u8, value: []const u8, client_side: bool = false };
    const Case = struct {
        name: []const u8,
        edits: []const Edit,
        state: m.EvidenceState,
        /// Streams the pair is expected to count as failures.
        fin_failures: u64 = 0,
    };
    const flow0 = "flow-run:" ++ run_hex ++ " flow-id:0";
    const flow1 = "flow-run:" ++ run_hex ++ " flow-id:1";
    const cases = [_]Case{
        // Positive control: the clean pair, unmutated, joins every declared
        // stream and fails none. Every rejection below is therefore
        // attributable to its own mutation and not to an earlier rule.
        .{ .name = "clean pair joins the whole roster", .state = .present, .edits = &.{} },
        .{ .name = "a connection that carried no identity joins nothing", .state = .present, .fin_failures = 1, .edits = &.{
            .{ .needle = flow0, .value = "flow-run:none flow-id:none" },
        } },
        .{ .name = "another run's flow space", .state = .malformed, .edits = &.{
            .{ .needle = flow0, .value = "flow-run:00000000000000000000000000000000 flow-id:0" },
        } },
        .{ .name = "a stream the row never declared", .state = .malformed, .edits = &.{
            .{ .needle = flow0, .value = "flow-run:" ++ run_hex ++ " flow-id:10" },
        } },
        .{ .name = "two connections claiming one flow", .state = .malformed, .edits = &.{
            .{ .needle = flow1, .value = flow0 },
        } },
        .{ .name = "half an identity", .state = .malformed, .edits = &.{
            .{ .needle = flow0, .value = "flow-run:none flow-id:0" },
        } },
        // Both directions of the per-flow byte bound. Each mutation stays
        // inside every rule that runs before the join -- the backend row keeps
        // `received <= request_bytes` and `sent <= received`, and the client
        // row keeps `sent <= request_bytes` -- so only the joined comparison
        // can reject it.
        .{ .name = "this flow's backend received more than this flow's client sent", .state = .malformed, .edits = &.{
            .{ .needle = "id:0 sent:8388608", .value = "id:0 sent:8388607", .client_side = true },
        } },
        .{ .name = "this flow's client observed more than this flow's backend sent", .state = .malformed, .edits = &.{
            .{ .needle = "received:8388608 sent:8388608", .value = "received:8388608 sent:8388607" },
        } },
    };
    for (cases) |case| {
        var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
        defer arena_state.deinit();
        const arena = arena_state.allocator();
        var slugs: [128]u8 = undefined;
        var s = try Scenario.init(arena, &slugs);
        var backend = try cleanBackend(arena, readers, null);
        var client = try cleanClient(arena);
        for (case.edits) |edit| {
            if (edit.client_side) {
                client = try replaceOnce(arena, client, edit.needle, edit.value);
            } else {
                backend = try replaceOnce(arena, backend, edit.needle, edit.value);
            }
        }
        try s.wire(client, backend);
        const c = try s.classify();
        errdefer std.debug.print("flow case: {s}\n", .{case.name});
        try std.testing.expectEqual(case.state, entry(c.result).state);
        if (case.state == .present) {
            var fin_failures: u64 = 0;
            for (c.result.reasons) |r| if (r.code == .gate_fin_streams_not_byte_perfect) {
                fin_failures = r.detail.count.?;
            };
            try std.testing.expectEqual(case.fin_failures, fin_failures);
        }
    }
}

test "A3 joins by the identity and not by the backend's accept order" {
    // The roster is deliberately not uniform: one client stream is a byte
    // short, and the backend record that carries *that stream's identity* is
    // the first one this backend accepted. Joining by the shared identity
    // reconciles both rows; joining by accept order instead would compare the
    // short backend row against the whole client row and reject the pair. A
    // uniform roster could not tell the two join keys apart at all.
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var slugs: [128]u8 = undefined;
    var s = try Scenario.init(arena, &slugs);
    const short = request_bytes - 1;
    const short_flow: u32 = readers - 1;

    var states: [readers]finmod.State = undefined;
    state(&states);
    states[short_flow] = .{ .sent = short, .received = short, .observed_bytes = short, .verified = short, .shutdown_ns = 10, .pause_ns = 20, .pause_consumed = initial_read, .resume_ns = 6000000020, .eof_ns = 6000000030, .close_ns = 6000000040 };
    const client = try clientFrom(arena, &states, null);

    var w: std.Io.Writer.Allocating = .init(arena);
    try finmod.backendHeader(&w.writer, .{}, 1, 6000000050);
    var accepted: u32 = 0;
    while (accepted < readers) : (accepted += 1) {
        // Accept order 0 served the short flow; accept order `short_flow`
        // served flow 0. Every other connection's order and identity coincide.
        const flow: u32 = if (accepted == 0) short_flow else if (accepted == short_flow) 0 else accepted;
        const bytes: usize = if (flow == short_flow) short else request_bytes;
        try finmod.backendRecord(&w.writer, accepted, .{
            .received = bytes,
            .sent = bytes,
            .eof_ns = 6000000000,
            .shutdown_ns = 6000000010,
            .flow = .{ .run_id = run_id, .connection = flow },
        });
    }
    try finmod.backendSummary(&w.writer, readers, readers, null);
    try s.wire(client, w.written());

    const c = try s.classify();
    try std.testing.expectEqual(m.EvidenceState.present, entry(c.result).state);
    // The short stream fails the contract on both sides and is counted; the
    // other nine join and pass. A pair rejected as `malformed` here would mean
    // the join had followed accept order.
    var fin_failures: u64 = 0;
    for (c.result.reasons) |r| if (r.code == .gate_fin_streams_not_byte_perfect) {
        fin_failures = r.detail.count.?;
    };
    try std.testing.expectEqual(@as(u64, 2), fin_failures);
}

test "A3 refuses a client export with no flow identity at all" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var slugs: [128]u8 = undefined;
    var s = try Scenario.init(arena, &slugs);
    // A version-2 client header carried no flow space, so nothing on the
    // backend side could be joined to it. The replay refuses it rather than
    // falling back to the aggregate ordering it replaced.
    const client = try replaceOnce(arena, try cleanClient(arena), " flow-run:" ++ run_hex, "");
    try s.wire(client, try cleanBackend(arena, readers, null));
    const c = try s.classify();
    try std.testing.expectEqual(m.EvidenceState.malformed, entry(c.result).state);
    try std.testing.expectEqual(m.Classification.invalid, c.result.classification);
}

test "A3 rejects evidence that contradicts its own producer" {
    const Mutation = struct {
        needle: []const u8,
        value: []const u8,
        backend_side: bool = false,
        append: []const u8 = "",
    };
    const mutations = [_]Mutation{
        .{ .needle = "completed:10", .value = "completed:9" }, // summary disagrees with the rows
        .{ .needle = "verified:8388608 ", .value = "verified:8388609 " }, // more bytes verified than declared
        .{ .needle = "eof:6000000030 close:6000000040 mismatch:null failure:none", .value = "eof:null close:6000000040 mismatch:null failure:none" }, // clean row without its terminal observation
        .{ .needle = "mismatch:null failure:none", .value = "mismatch:17 failure:none" }, // a mismatch offset with no failure
        .{ .needle = "shutdown:10 ", .value = "shutdown:0 " }, // before the run started
        .{ .needle = "pause:20 pause-consumed:131072", .value = "pause:20 pause-consumed:null" }, // a stall with no boundary
        .{ .needle = "pause:20 pause-consumed:131072", .value = "pause:null pause-consumed:131072" }, // a boundary with no stall
        .{ .needle = "id:1 ", .value = "id:4 " }, // rows out of the producer's order
        .{ .needle = "connections:10 completed:10", .value = "connections:9 completed:10" }, // summary disagrees with the header
        .{ .needle = "eof:6000000000", .value = "eof:5", .backend_side = true }, // backend EOF before any client half-close
        .{ .needle = "accepted:10", .value = "accepted:9", .backend_side = true }, // summary disagrees with the rows
        .{ .needle = "role:backend", .value = "role:client", .backend_side = true }, // the wrong side's export
        .{ .needle = "fin-summary connections:10", .value = "fin-summary connections:10", .append = "fin-connection id:0 sent:0 received:0 consumed:0 verified:0 shutdown:null pause:null resume:null eof:null close:null mismatch:null failure:none\n" },
    };
    for (mutations, 0..) |mutation, index| {
        var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
        defer arena_state.deinit();
        const arena = arena_state.allocator();
        var slugs: [128]u8 = undefined;
        var s = try Scenario.init(arena, &slugs);
        var client = try cleanClient(arena);
        var backend = try cleanBackend(arena, readers, null);
        if (mutation.backend_side) {
            backend = try replaceOnce(arena, backend, mutation.needle, mutation.value);
        } else {
            client = try replaceOnce(arena, client, mutation.needle, mutation.value);
            if (mutation.append.len != 0) client = try std.mem.concat(arena, u8, &.{ client, mutation.append });
        }
        try s.wire(client, backend);
        const c = try s.classify();
        errdefer std.debug.print("contradiction {d}\n", .{index});
        try std.testing.expectEqual(m.EvidenceState.malformed, entry(c.result).state);
        try std.testing.expectEqual(m.Classification.invalid, c.result.classification);
    }
}

test "A3 refuses two exports that were never the same exchange" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var slugs: [128]u8 = undefined;
    var s = try Scenario.init(arena, &slugs);
    // A backend run that ended before the client run began.
    var backend: std.Io.Writer.Allocating = .init(arena);
    try finmod.backendHeader(&backend.writer, .{}, 1, 1);
    try finmod.backendSummary(&backend.writer, 0, 0, null);
    try s.wire(try cleanClient(arena), backend.written());
    const c = try s.classify();
    try std.testing.expectEqual(m.EvidenceState.mismatched, entry(c.result).state);
    try std.testing.expect(c.result.classification != .pass);
}
