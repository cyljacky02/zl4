const std = @import("std");
const m = @import("validation_manifest.zig");
const f = m.fixtures;
const trace = @import("validation_trace.zig");
const ev = @import("evidence").evidence;

fn json(a: std.mem.Allocator, value: anytype) ![]const u8 {
    var w: std.Io.Writer.Allocating = .init(a);
    try m.writeJson(value, &w.writer);
    return w.written();
}

/// The 16 identity bytes the proxy fixture's `process.json` carries, which
/// `fixtures.proxy_run_id` renders as hex. The trace header must carry the
/// same process identity or it is not this attempt's proxy.
const proxy_run_id: ev.RunId = .{ 0, 17, 34, 51, 68, 85, 102, 119, 136, 153, 170, 187, 204, 221, 238, 255 };
const other_run_id: ev.RunId = .{ 1, 17, 34, 51, 68, 85, 102, 119, 136, 153, 170, 187, 204, 221, 238, 255 };

/// One complete hash-bound attempt whose proxy exported a worker trace. Each
/// case below is this scenario with one mutation, so a refusal is attributable
/// to that mutation alone.
const Scenario = struct {
    arena: std.mem.Allocator,
    manifest: m.Manifest,
    run: m.Run,
    arming: m.Arming,
    actors: []m.Actor,
    artifacts: []m.ArtifactInput,

    const process = 0;
    const gen = 1;
    const worker = 2;

    fn init(arena: std.mem.Allocator, slugs: []u8, contender: m.Contender, content: []const u8) !Scenario {
        var spec = f.spec(contender, 0);
        spec.required_evidence = try arena.dupe(m.EvidenceRequirement, &.{
            f.required_a8[0],
            .{ .key = .a1_opcode_identity, .subject_actor_id = "proxy", .producer_actor_id = "proxy" },
            .{ .key = .a4_transition_refcount, .subject_actor_id = "proxy", .producer_actor_id = "proxy" },
        });
        const rows = try m.declareRows(arena, &.{spec}, slugs);
        const manifest = f.manifest(rows[0]);
        const bins = try arena.dupe(m.ObservedBinary, &f.binaries(contender.slots()));
        var arming = f.arming(manifest, bins);
        const actors = try arena.dupe(m.Actor, &f.actors);
        if (contender.slots() != 4) actors[0].executable = .{ .binary_role = "proxy", .kind = .proxy, .sha256 = f.proxy8_sha, .observed_from = "/proc/100/exe" };
        arming.actors = actors;
        var self: Scenario = .{
            .arena = arena,
            .manifest = manifest,
            .run = f.run(rows),
            .arming = arming,
            .actors = actors,
            .artifacts = try arena.alloc(m.ArtifactInput, 3),
        };
        self.artifacts[process] = f.processArtifact(f.process_json);
        self.artifacts[gen] = f.artifactFrom("raw/gen0.rr", "gen0", &f.subject_gen0, f.a8Text("0"), &f.a8_keys, .monotonic);
        self.wire(content);
        return self;
    }

    fn wire(self: *Scenario, content: []const u8) void {
        self.artifacts[worker] = f.artifactFrom("raw/worker.jsonl", "proxy", &f.subject_proxy, content, &keys, .monotonic);
        for (self.artifacts) |*artifact| artifact.boot_id = f.boot_id;
    }

    fn classify(self: *Scenario) !m.Classified {
        const refs = try self.arena.alloc(m.ArtifactRef, self.artifacts.len);
        for (self.artifacts, refs) |artifact, *ref| ref.* = artifact.ref;
        const history_milestones = f.lifecycle(self.manifest.attempt, refs);
        const milestones = try self.arena.dupe(m.Milestone, &history_milestones);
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

const keys = [_]m.EvidenceKey{ .a1_opcode_identity, .a4_transition_refcount };

fn entryFor(result: m.Result, key: m.EvidenceKey) m.EvidenceEntry {
    for (result.evidence) |e| if (e.key == key) return e;
    unreachable;
}

fn countFor(result: m.Result, code: m.ReasonCode, field: []const u8) ?u64 {
    for (result.reasons) |r| {
        if (r.code != code) continue;
        const named = r.detail.field orelse continue;
        if (std.mem.eql(u8, named, field)) return r.detail.count orelse 0;
    }
    return null;
}

/// Build one export through the producer's own serializer. `capacity` below
/// the event count is how the real recorder reports overflow. `cancel_at`
/// routes one record through `cancelCompleted`, the producer's own
/// correlation seam, so the retained tally is the recorder's and not the
/// fixture's.
const Cancel = struct { index: usize, correlated: bool };

fn export_(arena: std.mem.Allocator, events: []const ev.Event, run_id: ?ev.RunId, capacity: usize) ![]const u8 {
    return exportWithCancel(arena, events, run_id, capacity, null);
}

fn exportWithCancel(arena: std.mem.Allocator, events: []const ev.Event, run_id: ?ev.RunId, capacity: usize, cancel: ?Cancel) ![]const u8 {
    const storage = try arena.alloc(ev.Record, capacity);
    var recorder = ev.Recorder.init(0, storage);
    recorder.run_id = run_id;
    for (events, 0..) |event, i| {
        const ns = 1_000 + @as(u64, i);
        if (cancel != null and cancel.?.index == i) {
            _ = recorder.cancelCompleted(ns, if (cancel.?.correlated)
                .{ .submission_sequence = @as(u64, i), .target = .{ .target_user_data = 77, .connection = 0, .generation = 1, .direction = 0, .slot = 0 } }
            else
                null, 0, 0);
            continue;
        }
        _ = recorder.record(ns, event);
    }
    var w: std.Io.Writer.Allocating = .init(arena);
    try recorder.serialize(&w.writer);
    return w.written();
}

/// One connection opened, one zero-copy send carried to its notification
/// release, the connection freed at zero references and the worker stopped.
fn clean(arena: std.mem.Allocator, opcode: ev.Opcode, slot: ?u8) ![]const u8 {
    return export_(arena, &sendLifecycle(opcode, slot), proxy_run_id, 16);
}

fn sendLifecycle(opcode: ev.Opcode, slot: ?u8) [10]ev.Event {
    return .{
        .{ .kind = .worker_ready },
        .{ .kind = .reference_acquired, .connection = 0, .generation = 1, .refs = 1 },
        .{ .kind = .reference_acquired, .connection = 0, .generation = 1, .refs = 2 },
        .{ .kind = .send_selected, .opcode = opcode, .connection = 0, .generation = 1, .direction = 0, .slot = slot, .refs = 2, .payload_bytes = 65536 },
        .{ .kind = .notification_completed, .connection = 0, .generation = 1, .direction = 0, .slot = slot, .refs = 2 },
        .{ .kind = .reference_released, .connection = 0, .generation = 1, .refs = 1 },
        .{ .kind = .notification_released, .connection = 0, .generation = 1, .direction = 0, .slot = slot, .refs = 1 },
        .{ .kind = .reference_released, .connection = 0, .generation = 1, .refs = 0 },
        .{ .kind = .connection_free, .connection = 0, .generation = 1, .refs = 0 },
        .{ .kind = .worker_stopped },
    };
}

fn replaceOnce(arena: std.mem.Allocator, text: []const u8, needle: []const u8, value: []const u8) ![]const u8 {
    const at = std.mem.indexOf(u8, text, needle) orelse return error.NeedleMissing;
    return std.mem.concat(arena, u8, &.{ text[0..at], value, text[at + needle.len ..] });
}

test "A1 and A4 admit the proxy's own worker trace behind the retained executable binding" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var slugs: [128]u8 = undefined;
    var s = try Scenario.init(arena, &slugs, .zc4, try clean(arena, .send_zc, 0));

    const c = try s.classify();
    const a1 = entryFor(c.result, .a1_opcode_identity);
    const a4 = entryFor(c.result, .a4_transition_refcount);
    try std.testing.expectEqual(m.EvidenceState.present, a1.state);
    try std.testing.expectEqual(m.EvidenceState.present, a4.state);
    try std.testing.expectEqualStrings("a1.opcode_identity", a1.verifier.?);
    try std.testing.expectEqualStrings("a4.transition_refcount", a4.verifier.?);
    try std.testing.expectEqual(@as(u32, 1), a1.verifier_version.?);
    try std.testing.expectEqualStrings("raw/worker.jsonl", a1.artifact.?);
    try std.testing.expectEqualStrings("raw/worker.jsonl", a4.artifact.?);
    try std.testing.expectEqual(m.Classification.pass, c.result.classification);
    try std.testing.expectEqual(@as(usize, 0), c.result.reasons.len);
    try m.verifyResult(c.result);

    // Without the validated attempt context neither key can be admitted.
    const standalone = try m.assess(arena, s.manifest, s.artifacts);
    defer standalone.deinit(arena);
    for (standalone.entries) |e| if (e.key != .a8_payload_verification) try std.testing.expectEqual(m.EvidenceState.unverifiable, e.state);
}

test "A1 reads the submitted opcode, never the row's label" {
    const Case = struct {
        name: []const u8,
        contender: m.Contender,
        opcode: ev.Opcode,
        slot: ?u8,
        violations: u64,
        classification: m.Classification,
    };
    const cases = [_]Case{
        .{ .name = "declared send_zc, submitted send_zc", .contender = .zc4, .opcode = .send_zc, .slot = 0, .violations = 0, .classification = .pass },
        .{ .name = "declared send_zc, submitted sendmsg_zc", .contender = .zc4, .opcode = .sendmsg_zc, .slot = 0, .violations = 1, .classification = .invalid },
        .{ .name = "zero-copy off, copied send", .contender = .off4, .opcode = .send, .slot = null, .violations = 0, .classification = .pass },
    };
    for (cases) |case| {
        var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
        defer arena_state.deinit();
        const arena = arena_state.allocator();
        var slugs: [128]u8 = undefined;
        var s = try Scenario.init(arena, &slugs, case.contender, try clean(arena, case.opcode, case.slot));
        const c = try s.classify();
        errdefer std.debug.print("opcode case: {s}\n", .{case.name});
        // A complete negative is still an observation: it stays present and
        // carries its count rather than disappearing.
        try std.testing.expectEqual(m.EvidenceState.present, entryFor(c.result, .a1_opcode_identity).state);
        try std.testing.expectEqual(case.violations, countFor(c.result, .harness_required_config_wrong, "opcode-identity") orelse 0);
        try std.testing.expectEqual(@as(?u64, null), countFor(c.result, .harness_required_config_wrong, "config.zerocopy"));
        try std.testing.expectEqual(case.classification, c.result.classification);
    }
}

test "A1 separates a mislabelled opcode cell from a configuration that was not in effect" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var slugs: [128]u8 = undefined;
    // The row disabled zero-copy and the proxy submitted it anyway: the
    // required configuration was not in effect, which is a different finding
    // from measuring the wrong opcode cell.
    var s = try Scenario.init(arena, &slugs, .off4, try clean(arena, .send_zc, 0));
    const c = try s.classify();
    try std.testing.expectEqual(m.EvidenceState.present, entryFor(c.result, .a1_opcode_identity).state);
    try std.testing.expectEqual(@as(u64, 1), countFor(c.result, .harness_required_config_wrong, "config.zerocopy") orelse 0);
    try std.testing.expectEqual(@as(?u64, null), countFor(c.result, .harness_required_config_wrong, "opcode-identity"));
    try std.testing.expectEqual(m.Classification.invalid, c.result.classification);
}

test "a zero-copy row whose trace holds no zero-copy submission never armed the case" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var slugs: [128]u8 = undefined;
    // Every send copied on a row that enabled zero-copy. Saying "no send
    // selection" here would be factually false, so the gap is its own.
    var s = try Scenario.init(arena, &slugs, .zc4, try clean(arena, .send, null));
    const c = try s.classify();
    try std.testing.expectEqual(m.EvidenceState.unverifiable, entryFor(c.result, .a1_opcode_identity).state);
    var named = false;
    for (c.result.reasons) |r| if (r.detail.actual) |g| {
        named = named or std.mem.eql(u8, g, trace.no_zero_copy_send_gap.text);
    };
    try std.testing.expect(named);
    // The lifecycle beside it is complete, so A4 is unaffected.
    try std.testing.expectEqual(m.EvidenceState.present, entryFor(c.result, .a4_transition_refcount).state);
}

test "A4 refuses a trace that records no reference transition" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var slugs: [128]u8 = undefined;
    const silent = [_]ev.Event{
        .{ .kind = .worker_ready },
        .{ .kind = .send_selected, .opcode = .send_zc, .connection = 0, .generation = 1, .direction = 0, .slot = 0, .refs = 1 },
        .{ .kind = .worker_stopped },
    };
    var s = try Scenario.init(arena, &slugs, .zc4, try export_(arena, &silent, proxy_run_id, 16));
    const c = try s.classify();
    try std.testing.expectEqual(m.EvidenceState.unverifiable, entryFor(c.result, .a4_transition_refcount).state);
    // A1 read a real submission from the same trace and is unaffected.
    try std.testing.expectEqual(m.EvidenceState.present, entryFor(c.result, .a1_opcode_identity).state);
    var named = false;
    for (c.result.reasons) |r| if (r.detail.actual) |g| {
        named = named or std.mem.eql(u8, g, trace.no_connection_gap.text);
    };
    try std.testing.expect(named);
}

test "a cancellation completion must name the exact target it cancelled" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var slugs: [128]u8 = undefined;
    // The producer's own recorder tallies this when it cannot correlate a
    // cancel completion; the replay finds the same record and the two must
    // agree. Read from the history, not only from the summary.
    const events = sendLifecycle(.send_zc, 0);
    var s = try Scenario.init(arena, &slugs, .zc4, try exportWithCancel(arena, &events, proxy_run_id, 16, .{ .index = 4, .correlated = false }));
    const c = try s.classify();
    try std.testing.expectEqual(m.EvidenceState.present, entryFor(c.result, .a4_transition_refcount).state);
    try std.testing.expectEqual(@as(u64, 1), countFor(c.result, .evidence_malformed, "uncorrelated-cancels") orelse 0);
    try std.testing.expectEqual(m.Classification.invalid, c.result.classification);

    // A correlated completion names its target and the submission it answers.
    var ok = try Scenario.init(arena, &slugs, .zc4, try exportWithCancel(arena, &events, proxy_run_id, 16, .{ .index = 4, .correlated = true }));
    const clear = try ok.classify();
    try std.testing.expectEqual(m.Classification.pass, clear.result.classification);

    // A summary that understates what the retained history shows is a record
    // disagreeing with itself.
    var forged = try Scenario.init(arena, &slugs, .zc4, try exportWithCancel(arena, &events, proxy_run_id, 16, .{ .index = 4, .correlated = false }));
    forged.wire(try replaceOnce(arena, forged.artifacts[Scenario.worker].content, "\"uncorrelated_cancels\":1,\"loss_free\":false", "\"uncorrelated_cancels\":0,\"loss_free\":true"));
    const lying = try forged.classify();
    try std.testing.expectEqual(m.EvidenceState.malformed, entryFor(lying.result, .a4_transition_refcount).state);
}

test "A1 refuses a trace that observed no send it could read an opcode from" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var slugs: [128]u8 = undefined;
    const quiet = [_]ev.Event{
        .{ .kind = .worker_ready },
        .{ .kind = .reference_acquired, .connection = 0, .generation = 1, .refs = 1 },
        .{ .kind = .reference_released, .connection = 0, .generation = 1, .refs = 0 },
        .{ .kind = .connection_free, .connection = 0, .generation = 1, .refs = 0 },
        .{ .kind = .worker_stopped },
    };
    var s = try Scenario.init(arena, &slugs, .zc4, try export_(arena, &quiet, proxy_run_id, 16));
    const c = try s.classify();
    // A1 has nothing to admit; A4's lifecycle is complete and stays present.
    try std.testing.expectEqual(m.EvidenceState.unverifiable, entryFor(c.result, .a1_opcode_identity).state);
    try std.testing.expectEqual(m.EvidenceState.present, entryFor(c.result, .a4_transition_refcount).state);
    // A trace that records no send is a scenario that was never observed, not a
    // defective harness: §8 puts "could not be observed" in `unestablished`.
    // Before the gap classes this row was reported `invalid` under a code
    // claiming A1 had no typed verifier, which was false in both halves.
    try std.testing.expectEqual(m.Classification.unestablished, c.result.classification);
    var named = false;
    for (c.result.reasons) |r| if (r.detail.actual) |gap| {
        named = named or (r.code == .evidence_admission_refused and
            std.mem.eql(u8, gap, trace.no_send_gap.text));
    };
    try std.testing.expect(named);
}

test "the hand-written artifact the store round trip offers is refused by the verifier it is offered to, under a code that names a refusal and not a missing verifier" {
    // This is the fixture `validation_cli.zig`'s store round trip and
    // `test_attempt_store.py`'s RealStoreCliTests publish: a file that simply
    // claims presence, offered for keys that DO have registered verifiers.
    // Both of those run only on Linux. The refusal they record is decided
    // here, in portable analyzer logic over the same complete arming record,
    // so the exact code is pinned natively rather than left to a host that
    // cannot run them.
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var slugs: [128]u8 = undefined;
    const claimed = "{\"boot_id\":\"" ++ f.boot_id ++ "\",\"present\":true,\"classification\":\"pass\"}\n";
    var s = try Scenario.init(arena, &slugs, .zc4, claimed);
    const c = try s.classify();
    // With a validated attempt context the verifier reaches the bytes and the
    // file is simply not a worker trace, so it is `malformed` -- a state, not
    // a gap, and `evidence.malformed` has always been the right code for it.
    try std.testing.expectEqual(m.EvidenceState.malformed, entryFor(c.result, .a1_opcode_identity).state);
    try std.testing.expectEqual(m.EvidenceState.malformed, entryFor(c.result, .a4_transition_refcount).state);
    try std.testing.expectEqual(m.Classification.invalid, c.result.classification);
    // Whatever else it records, it never records the code that says no
    // verifier is registered for a key that has one.
    for (c.result.reasons) |r| try std.testing.expect(r.code != .evidence_no_typed_verifier);
    // This is what settles the two Linux-only store round trips. They offer
    // this same file and observe `"state":"unverifiable"`, which the branch
    // above cannot produce; the only refusal left for a registered verifier
    // whose bytes are never reached is the missing validated attempt context,
    // which is an analyzer limit and stays invalid. `validation_manifest.zig`'s
    // completeness test pins that path directly.
    try std.testing.expectEqual(m.ReasonCode.evidence_analyzer_limit, m.refusalCode(m.context_gap.class));
    try std.testing.expectEqual(m.StatusClass.invalid, m.ReasonCode.evidence_analyzer_limit.statusClass());
}

test "A4 admits an open connection history without judging teardown" {
    // ADR-0006: a connection with parked zero-copy chains legitimately waits
    // for the kernel to release its pages, and this artifact contains neither
    // a peer death nor the five-second window §8's teardown gate is stated
    // against. An end-of-history live set is therefore admitted evidence, not
    // a product failure; teardown is judged from the collector's own evidence.
    const Case = struct { name: []const u8, events: []const ev.Event };
    const never_freed = [_]ev.Event{
        .{ .kind = .worker_ready },
        .{ .kind = .reference_acquired, .connection = 0, .generation = 1, .refs = 1 },
        .{ .kind = .send_selected, .opcode = .send_zc, .connection = 0, .generation = 1, .direction = 0, .slot = 0, .refs = 1 },
        .{ .kind = .worker_stopped },
    };
    const reused_index = [_]ev.Event{
        .{ .kind = .worker_ready },
        .{ .kind = .reference_acquired, .connection = 0, .generation = 1, .refs = 1 },
        .{ .kind = .send_selected, .opcode = .send_zc, .connection = 0, .generation = 1, .direction = 0, .slot = 0, .refs = 1 },
        // The pool hands index 0 out again under a fresh generation.
        .{ .kind = .reference_acquired, .connection = 0, .generation = 2, .refs = 1 },
        .{ .kind = .reference_released, .connection = 0, .generation = 2, .refs = 0 },
        .{ .kind = .connection_free, .connection = 0, .generation = 2, .refs = 0 },
        .{ .kind = .worker_stopped },
    };
    const cases = [_]Case{
        .{ .name = "never freed", .events = &never_freed },
        .{ .name = "index reused under a fresh generation", .events = &reused_index },
    };
    for (cases) |case| {
        var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
        defer arena_state.deinit();
        const arena = arena_state.allocator();
        var slugs: [128]u8 = undefined;
        var s = try Scenario.init(arena, &slugs, .zc4, try export_(arena, case.events, proxy_run_id, 16));
        const c = try s.classify();
        errdefer std.debug.print("lifecycle case: {s}\n", .{case.name});
        try std.testing.expectEqual(m.EvidenceState.present, entryFor(c.result, .a4_transition_refcount).state);
        try std.testing.expectEqual(m.Classification.pass, c.result.classification);
        for (c.result.reasons) |r| try std.testing.expect(r.code != .gate_cleanup_5s);
    }
}

/// Snapshot slots as the producer declares them: two setup attempts and the
/// worker-thread exit. Each case below alters exactly one of the three and is
/// otherwise the producer's own serialization, so the rule it reaches is the
/// rule it names.
fn snapshots(purposes: [3]SnapshotPurpose) [3]ev.Snapshot {
    var slots: [3]ev.Snapshot = undefined;
    for (&slots, purposes, 0..) |*slot, purpose, id| slot.* = .{ .worker = 0, .id = @intCast(id), .purpose = switch (purpose) {
        .setup => .setup,
        .exit => .exit,
    } };
    return slots;
}
const SnapshotPurpose = enum { setup, exit };

fn exportWithSnapshots(arena: std.mem.Allocator, events: []const ev.Event, slots: []const ev.Snapshot) ![]const u8 {
    const storage = try arena.alloc(ev.Record, 16);
    var recorder = ev.Recorder.init(0, storage);
    recorder.run_id = proxy_run_id;
    recorder.snapshots = slots;
    for (events, 0..) |event, i| _ = recorder.record(1_000 + @as(u64, i), event);
    var w: std.Io.Writer.Allocating = .init(arena);
    try recorder.serialize(&w.writer);
    return w.written();
}

test "the snapshot topology is the producer's own" {
    const Case = struct { name: []const u8, events: []const ev.Event, purposes: [3]SnapshotPurpose, duplicate: bool = false };
    // An exit snapshot is legal only in the last slot, so pairing that legal
    // exit snapshot with a setup attempt is the only way to reach the
    // purpose-versus-event-kind rule without tripping a slot rule first.
    const exit_for_setup = [_]ev.Event{
        .{ .kind = .ring_setup_attempt, .snapshot_id = 2 },
        .{ .kind = .worker_ready },
        .{ .kind = .worker_stopped },
    };
    const first_slot = [_]ev.Event{
        .{ .kind = .ring_setup_attempt, .snapshot_id = 0 },
        .{ .kind = .worker_ready },
        .{ .kind = .worker_stopped },
    };
    const two_attempts = [_]ev.Event{
        .{ .kind = .ring_setup_attempt, .snapshot_id = 0 },
        .{ .kind = .ring_setup_attempt, .snapshot_id = 1 },
        .{ .kind = .worker_ready },
        .{ .kind = .worker_stopped },
    };
    const cases = [_]Case{
        .{ .name = "an exit snapshot answering a setup attempt", .events = &exit_for_setup, .purposes = .{ .setup, .setup, .exit } },
        .{ .name = "an exit snapshot in a setup slot", .events = &first_slot, .purposes = .{ .exit, .setup, .exit } },
        // Republishing slot zero for the second attempt breaks both the
        // once-per-slot rule and the slot-follows-attempt rule; the first is
        // the one the replay reaches.
        .{ .name = "a setup slot republished for a second attempt", .events = &two_attempts, .purposes = .{ .setup, .setup, .exit }, .duplicate = true },
    };
    for (cases) |case| {
        var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
        defer arena_state.deinit();
        const arena = arena_state.allocator();
        var slugs: [128]u8 = undefined;
        const slots = snapshots(case.purposes);
        var text = try exportWithSnapshots(arena, case.events, &slots);
        if (case.duplicate) text = try replaceOnce(arena, text, "\"id\":1,\"purpose\":\"setup\"", "\"id\":0,\"purpose\":\"setup\"");
        var s = try Scenario.init(arena, &slugs, .zc4, text);
        const c = try s.classify();
        errdefer std.debug.print("snapshot case: {s}\n", .{case.name});
        try std.testing.expectEqual(m.EvidenceState.malformed, entryFor(c.result, .a4_transition_refcount).state);
        try std.testing.expectEqual(m.EvidenceState.malformed, entryFor(c.result, .a1_opcode_identity).state);
        try std.testing.expectEqual(m.Classification.invalid, c.result.classification);
    }

    // The same topology, published as the producer actually would, is read
    // without complaint: the cases above fail on their mutation, not on the
    // presence of snapshots.
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var slugs: [128]u8 = undefined;
    const slots = snapshots(.{ .setup, .setup, .exit });
    const legal = [_]ev.Event{
        .{ .kind = .ring_setup_attempt, .snapshot_id = 0 },
        .{ .kind = .ring_setup_attempt, .snapshot_id = 1 },
        .{ .kind = .worker_ready },
        .{ .kind = .reference_acquired, .connection = 0, .generation = 1, .refs = 1 },
        .{ .kind = .send_selected, .opcode = .send_zc, .connection = 0, .generation = 1, .direction = 0, .slot = 0, .refs = 1 },
        .{ .kind = .reference_released, .connection = 0, .generation = 1, .refs = 0 },
        .{ .kind = .connection_free, .connection = 0, .generation = 1, .refs = 0 },
        .{ .kind = .worker_stopped, .snapshot_id = 2 },
    };
    var s = try Scenario.init(arena, &slugs, .zc4, try exportWithSnapshots(arena, &legal, &slots));
    const c = try s.classify();
    try std.testing.expectEqual(m.EvidenceState.present, entryFor(c.result, .a1_opcode_identity).state);
    try std.testing.expectEqual(m.EvidenceState.present, entryFor(c.result, .a4_transition_refcount).state);
    try std.testing.expectEqual(m.Classification.pass, c.result.classification);
}

test "A1 and A4 reject a trace that contradicts its own producer" {
    const Case = struct { name: []const u8, events: []const ev.Event };
    const zc_without_slot = [_]ev.Event{
        .{ .kind = .worker_ready },
        .{ .kind = .send_selected, .opcode = .send_zc, .connection = 0, .generation = 1, .direction = 0, .refs = 1 },
        .{ .kind = .worker_stopped },
    };
    const copy_holding_slot = [_]ev.Event{
        .{ .kind = .worker_ready },
        .{ .kind = .send_selected, .opcode = .send, .connection = 0, .generation = 1, .direction = 0, .slot = 0, .refs = 1 },
        .{ .kind = .worker_stopped },
    };
    const slot_above_layout = [_]ev.Event{
        .{ .kind = .worker_ready },
        .{ .kind = .send_selected, .opcode = .send_zc, .connection = 0, .generation = 1, .direction = 0, .slot = 4, .refs = 1 },
        .{ .kind = .worker_stopped },
    };
    const opcode_missing = [_]ev.Event{
        .{ .kind = .worker_ready },
        .{ .kind = .send_selected, .connection = 0, .generation = 1, .direction = 0, .refs = 1 },
        .{ .kind = .worker_stopped },
    };
    const refcount_jump = [_]ev.Event{
        .{ .kind = .worker_ready },
        .{ .kind = .reference_acquired, .connection = 0, .generation = 1, .refs = 1 },
        .{ .kind = .reference_acquired, .connection = 0, .generation = 1, .refs = 3 },
        .{ .kind = .worker_stopped },
    };
    const restated_wrong = [_]ev.Event{
        .{ .kind = .worker_ready },
        .{ .kind = .reference_acquired, .connection = 0, .generation = 1, .refs = 1 },
        .{ .kind = .notification_completed, .connection = 0, .generation = 1, .direction = 0, .slot = 0, .refs = 2 },
        .{ .kind = .worker_stopped },
    };
    const free_while_owed = [_]ev.Event{
        .{ .kind = .worker_ready },
        .{ .kind = .reference_acquired, .connection = 0, .generation = 1, .refs = 1 },
        .{ .kind = .connection_free, .connection = 0, .generation = 1, .refs = 1 },
        .{ .kind = .worker_stopped },
    };
    const after_free = [_]ev.Event{
        .{ .kind = .worker_ready },
        .{ .kind = .reference_acquired, .connection = 0, .generation = 1, .refs = 1 },
        .{ .kind = .reference_released, .connection = 0, .generation = 1, .refs = 0 },
        .{ .kind = .connection_free, .connection = 0, .generation = 1, .refs = 0 },
        .{ .kind = .reference_acquired, .connection = 0, .generation = 1, .refs = 1 },
        .{ .kind = .worker_stopped },
    };
    const silent_release = [_]ev.Event{
        .{ .kind = .worker_ready },
        .{ .kind = .reference_acquired, .connection = 0, .generation = 1, .refs = 1 },
        .{ .kind = .reference_released, .connection = 0, .generation = 1 },
        .{ .kind = .worker_stopped },
    };
    const generation_without_connection = [_]ev.Event{
        .{ .kind = .worker_ready },
        .{ .kind = .send_state_settled, .generation = 1, .refs = 1 },
        .{ .kind = .worker_stopped },
    };
    const runtime_before_ready = [_]ev.Event{
        .{ .kind = .reference_acquired, .connection = 0, .generation = 1, .refs = 1 },
        .{ .kind = .worker_ready },
        .{ .kind = .worker_stopped },
    };
    const cases = [_]Case{
        .{ .name = "zero-copy opcode with no notification slot", .events = &zc_without_slot },
        .{ .name = "copying opcode holding a notification slot", .events = &copy_holding_slot },
        .{ .name = "slot index above the compiled layout", .events = &slot_above_layout },
        .{ .name = "send with no opcode at all", .events = &opcode_missing },
        .{ .name = "reference acquired by more than one", .events = &refcount_jump },
        .{ .name = "a restated count that is not the current one", .events = &restated_wrong },
        .{ .name = "connection freed while it still owed a reference", .events = &free_while_owed },
        .{ .name = "an event for a generation already freed", .events = &after_free },
        .{ .name = "a release that states no count", .events = &silent_release },
        .{ .name = "a generation with no connection", .events = &generation_without_connection },
        .{ .name = "runtime before the worker was ready", .events = &runtime_before_ready },
    };
    for (cases) |case| {
        var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
        defer arena_state.deinit();
        const arena = arena_state.allocator();
        var slugs: [128]u8 = undefined;
        var s = try Scenario.init(arena, &slugs, .zc4, try export_(arena, case.events, proxy_run_id, 16));
        const c = try s.classify();
        errdefer std.debug.print("contradiction: {s}\n", .{case.name});
        // Both keys replay the same history, so a contradiction in it refuses
        // both; neither may admit what the other rejected.
        try std.testing.expectEqual(m.EvidenceState.malformed, entryFor(c.result, .a4_transition_refcount).state);
        try std.testing.expectEqual(m.EvidenceState.malformed, entryFor(c.result, .a1_opcode_identity).state);
        try std.testing.expectEqual(m.Classification.invalid, c.result.classification);
    }
}

test "A1 and A4 reject a stream mutated after its producer wrote it" {
    const Mutation = struct { name: []const u8, needle: []const u8, value: []const u8 };
    const mutations = [_]Mutation{
        .{ .name = "sequence repeat", .needle = "\"sequence\":3", .value = "\"sequence\":2" },
        .{ .name = "clock regression", .needle = "\"monotonic_ns\":1003", .value = "\"monotonic_ns\":1001" },
        .{ .name = "summary recorded disagrees with the rows", .needle = "\"recorded\":10", .value = "\"recorded\":9" },
        .{ .name = "loss-free claimed over a drop", .needle = "\"dropped\":0", .value = "\"dropped\":1" },
        .{ .name = "another worker's record", .needle = "\"worker\":0,\"sequence\":4", .value = "\"worker\":1,\"sequence\":4" },
        .{ .name = "another schema", .needle = "zl4-evidence", .value = "zl4-evidenceX" },
        .{ .name = "another schema version", .needle = "\"version\":1", .value = "\"version\":2" },
    };
    for (mutations) |mutation| {
        var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
        defer arena_state.deinit();
        const arena = arena_state.allocator();
        var slugs: [128]u8 = undefined;
        var s = try Scenario.init(arena, &slugs, .zc4, try clean(arena, .send_zc, 0));
        s.wire(try replaceOnce(arena, s.artifacts[Scenario.worker].content, mutation.needle, mutation.value));
        const c = try s.classify();
        errdefer std.debug.print("mutation: {s}\n", .{mutation.name});
        try std.testing.expectEqual(m.EvidenceState.malformed, entryFor(c.result, .a1_opcode_identity).state);
        try std.testing.expectEqual(m.EvidenceState.malformed, entryFor(c.result, .a4_transition_refcount).state);
        try std.testing.expectEqual(m.Classification.invalid, c.result.classification);
    }
}

test "the worker trace must be this attempt's own proxy process and image" {
    const Case = struct { name: []const u8, mutate: *const fn (*Scenario) void, state: m.EvidenceState };
    const cases = [_]Case{
        .{ .name = "no retained executable binding", .state = .unverifiable, .mutate = &struct {
            fn go(s: *Scenario) void {
                s.actors[0].executable = null;
            }
        }.go },
        .{ .name = "the proxy ran a bench image", .state = .mismatched, .mutate = &struct {
            fn go(s: *Scenario) void {
                s.actors[0].executable = f.benchExecutable(100);
            }
        }.go },
        .{ .name = "the trace is another actor's evidence", .state = .mismatched, .mutate = &struct {
            fn go(s: *Scenario) void {
                s.artifacts[Scenario.worker].ref.subject_actor_ids = &f.subject_gen0;
            }
        }.go },
    };
    for (cases) |case| {
        var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
        defer arena_state.deinit();
        const arena = arena_state.allocator();
        var slugs: [128]u8 = undefined;
        var s = try Scenario.init(arena, &slugs, .zc4, try clean(arena, .send_zc, 0));
        case.mutate(&s);
        const c = try s.classify();
        errdefer std.debug.print("provenance case: {s}\n", .{case.name});
        try std.testing.expect(entryFor(c.result, .a1_opcode_identity).state != .present);
        try std.testing.expect(entryFor(c.result, .a4_transition_refcount).state != .present);
        try std.testing.expect(c.result.classification != .pass);
    }
}

test "a trace naming another process is not this attempt's proxy" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var slugs: [128]u8 = undefined;
    var s = try Scenario.init(arena, &slugs, .zc4, try export_(arena, &sendLifecycle(.send_zc, 0), other_run_id, 16));
    const c = try s.classify();
    try std.testing.expectEqual(m.EvidenceState.mismatched, entryFor(c.result, .a1_opcode_identity).state);
    try std.testing.expectEqual(m.Classification.invalid, c.result.classification);

    // A trace that names no process at all cannot be bound either.
    var anonymous = try Scenario.init(arena, &slugs, .zc4, try export_(arena, &sendLifecycle(.send_zc, 0), null, 16));
    const unnamed = try anonymous.classify();
    try std.testing.expectEqual(m.EvidenceState.mismatched, entryFor(unnamed.result, .a4_transition_refcount).state);
}

test "an overflowing recorder stays present and reports its own loss" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var slugs: [128]u8 = undefined;
    // Capacity below the event count is exactly how the bounded recorder
    // reports overflow; the retained prefix is still a real observation.
    const overflowing = [_]ev.Event{
        .{ .kind = .worker_ready },
        .{ .kind = .send_selected, .opcode = .send_zc, .connection = 0, .generation = 1, .direction = 0, .slot = 0, .refs = 1 },
        .{ .kind = .worker_stopped },
        .{ .kind = .worker_stopped },
    };
    var s = try Scenario.init(arena, &slugs, .zc4, try export_(arena, &overflowing, proxy_run_id, 3));
    const c = try s.classify();
    try std.testing.expectEqual(m.EvidenceState.present, entryFor(c.result, .a1_opcode_identity).state);
    try std.testing.expectEqual(@as(u64, 1), countFor(c.result, .evidence_dropped_samples, "dropped") orelse 0);
    try std.testing.expectEqual(m.Classification.invalid, c.result.classification);
}
