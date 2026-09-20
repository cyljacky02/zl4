const std = @import("std");
const m = @import("validation_manifest.zig");
const f = m.fixtures;
const a2 = @import("validation_a2.zig");

const t = std.testing;

fn json(a: std.mem.Allocator, value: anytype) ![]const u8 {
    var w: std.Io.Writer.Allocating = .init(a);
    try m.writeJson(value, &w.writer);
    return w.written();
}

// ---------------------------------------------------------------------------
// the kernel tool's own document shapes
//
// Field names, defaults and the diagnostic fields none of them is judged on
// are taken from a real archive produced by the producer's own pipeline
// (`bench/kernel/test_attempt_pipeline.py`'s full orchestration), not from a
// shape invented here: a fixture that omitted `perf_pid`, `collector_sources`
// or `raw_samples` would not prove that the verifier reads past them.
// ---------------------------------------------------------------------------

const nonce = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const profile_sha = "81dc1a6e27af20865eb34bdecc36a51c43a1f98d7f2a746c130ecd706e6e1e9b";
const other_sha = "0000000000000000000000000000000000000000000000000000000000000000";

const spawn_ns: u64 = 12_000_000_000;
const start_ns: u64 = 12_000_000_002;
const exit_ns: u64 = 12_000_001_000;
const tail_ns: u64 = 12_000_001_100;

const Cause = struct {
    kind: []const u8,
    stage: []const u8,
    detail: []const u8 = "OSError: injected",
};

const Exe = struct {
    device: u64 = 16480605630325805602,
    inode: u64 = 105553116266770099,
    /// The image the collector observed off the proxy's own live process.
    sha256: []const u8 = &f.proxy4_sha.bytes,
};

const Channel = struct { device: u64 = 3, inode: u64 = 4, nonce: []const u8 = nonce };

const Identity = struct {
    boot_id: []const u8 = f.boot_id,
    exe: Exe = .{},
    parent_channel: Channel = .{},
    pid: u32 = 100,
    tid: u32 = 100,
    starttime: u64 = 101,
    spawn_ns: u64 = spawn_ns,
    operation_start_ns: u64 = start_ns,
    exit_ns: u64 = exit_ns,
};

/// One normalized kernel raw sample. The real correlation carries one per
/// ledger event; the verifier must skip the whole list.
const Sample = struct {
    source: []const u8 = "perf.script",
    line: u64 = 1,
    pid: u32 = 100,
    tid: u32 = 100,
    cpu: u32 = 2,
    observed_ns: u64 = 12_000_000_100,
};

const Correlation = struct {
    identity: Identity = .{},
    raw_samples: []const Sample = &.{ .{}, .{ .line = 2 } },
    capture_end_ns: u64 = tail_ns,
    attempt_id: []const u8,
    profile_sha256: []const u8 = profile_sha,
};

/// The event algebra the verifier deliberately does not read. It is present in
/// the fixture so that skipping it is exercised rather than assumed.
const Operations = struct {
    status: []const u8 = "operations_consistent",
    gate_violations: []const u64 = &.{},
    ledger: struct {
        status: []const u8 = "ledger_consistent",
        reconciliation_complete: bool = true,
        charged_pages: u64 = 3,
        released_pages: u64 = 3,
        refusal_count: u64 = 0,
        events: []const struct {
            kind: []const u8 = "binding",
            notif: u64 = 100,
            allocation_epoch: u64 = 1,
            observed_ns: u64 = 12_000_000_100,
        } = &.{ .{}, .{ .kind = "retirement" } },
    } = .{},
};

const Ledger = struct {
    status: []const u8 = "child_reconciled",
    live_qualified: bool = false,
    errors: []const []const u8 = &.{},
    correlation: Correlation,
    expected_nonce: []const u8 = nonce,
    external_release_contexts: []const Sample = &.{},
    every_event_in_child_context: bool = true,
    child_binding: ?[]const u8 = "parent-channel-process-lifetime-correlation",
    operations: Operations = .{},
    sqes: []const u64 = &.{ 1, 2, 3 },
};

const Material = struct {
    version: u32 = 1,
    attempt_nonce: []const u8 = nonce,
    attempt_id: ?[]const u8,
    errors: []const []const u8 = &.{},
    attempt_complete: bool = false,
    authoritative: bool = false,
    live_qualified: bool = false,
    status: []const u8 = "incomplete",
    child_reconciled: bool = true,
    child_binding: []const u8 = "fresh-nonce-required",
    profile_sha256: ?[]const u8 = profile_sha,
    /// Diagnostics the verifier must read past.
    perf_pid: u32 = 17,
    probe_cleanup_ns: u64 = 229752187000000,
    runtime_build_id: []const u8 = "aabb",
    collector_sources: struct { @"attempt.py": []const u8 = other_sha } = .{},
    causes: []const Cause = &.{},
    artifacts: std.json.ArrayHashMap([]const u8),
};

const Terminal = struct {
    version: u32 = 1,
    attempt_nonce: []const u8 = nonce,
    material_sha256: []const u8,
    status: []const u8 = "unestablished",
    causes: []const Cause = &.{},
    attempt_complete: bool = true,
    live_qualified: bool = false,
    acceptance: []const u8 = "not-established",
};

// ---------------------------------------------------------------------------
// scenario
// ---------------------------------------------------------------------------

const terminal_path = "raw/kernel-attempt__terminal.json";
const material_path = "raw/kernel-attempt__attempt-material.json";
const ledger_path = "raw/kernel-attempt__child-ledger-result.json";
const descriptor_path = "raw/a2-accounting.json";

/// A complete kernel accounting attempt, correlated to the proxy's own
/// process, retained by the collector and described by the collector's
/// descriptor. Everything below mutates one part of it.
const Scenario = struct {
    arena: std.mem.Allocator,
    manifest: m.Manifest,
    run: m.Run,
    arming: m.Arming,
    artifacts: []m.ArtifactInput,
    attempt_id: []const u8,
    ledger: Ledger,
    material: Material,
    terminal: Terminal,
    bundle: a2.Bundle,
    /// Overrides for the bytes of one source, so a fixture can hand the
    /// verifier something its typed builders cannot express.
    raw_terminal: ?[]const u8 = null,
    raw_material: ?[]const u8 = null,
    raw_ledger: ?[]const u8 = null,
    raw_descriptor: ?[]const u8 = null,

    const terminal_index = 1;
    const material_index = 2;
    const ledger_index = 3;
    const descriptor_index = 4;

    fn init(arena: std.mem.Allocator, slugs: []u8) !Scenario {
        var spec = f.spec(.zc4, 0);
        spec.required_evidence = try arena.dupe(m.EvidenceRequirement, &.{
            .{ .key = .a2_charged_pages, .subject_actor_id = "proxy", .producer_actor_id = "collector" },
        });
        const rows = try m.declareRows(arena, &.{spec}, slugs);
        var manifest = f.manifest(rows[0]);
        manifest.assigned_identities = &.{};
        const bins = try arena.dupe(m.ObservedBinary, &f.binaries(4));
        var arming = f.arming(manifest, bins);
        const actors = try arena.dupe(m.Actor, &.{ f.actors[0], f.actors[1] });
        actors[1].actor_id = "collector";
        actors[1].role = "collector";
        actors[1].pid = 300;
        actors[1].tids = &.{300};
        actors[1].affinity_effective = "3";
        actors[1].identity = null;
        actors[1].executable = null;
        arming.actors = actors;
        var buffer: [128]u8 = undefined;
        const rendered = try manifest.attempt.render(&buffer);
        var self: Scenario = .{
            .arena = arena,
            .manifest = manifest,
            .run = f.run(rows),
            .arming = arming,
            .artifacts = try arena.alloc(m.ArtifactInput, 5),
            .attempt_id = try arena.dupe(u8, rendered),
            .ledger = undefined,
            .material = undefined,
            .terminal = undefined,
            .bundle = undefined,
        };
        self.ledger = .{ .correlation = .{ .attempt_id = self.attempt_id } };
        self.material = .{ .attempt_id = self.attempt_id, .artifacts = .{} };
        self.terminal = .{ .material_sha256 = "" };
        try self.seal();
        return self;
    }

    /// Rebuild the chain in the order the producer builds it: the ledger is
    /// hashed into the material's artifact map, and the material into the
    /// terminal's `material_sha256`.
    fn seal(self: *Scenario) !void {
        self.artifacts[0] = f.processArtifact(f.process_json);
        const ledger_bytes = self.raw_ledger orelse try json(self.arena, self.ledger);
        self.artifacts[ledger_index] = source(ledger_path, ledger_bytes, .monotonic);
        if (self.material.artifacts.map.get(a2.ledger_name) == null) {
            // Built at the measured archive's own scale, so the map grammar is
            // walked over the number of entries a real attempt retains rather
            // than over two.
            try self.material.artifacts.map.put(self.arena, a2.ledger_name, "");
            try self.material.artifacts.map.put(self.arena, "attempt.json", other_sha);
            var i: usize = self.material.artifacts.map.count();
            while (i < a2.retained_artifacts) : (i += 1) {
                const name = try std.fmt.allocPrint(self.arena, "command-{d:0>3}.stdout", .{i});
                try self.material.artifacts.map.put(self.arena, name, other_sha);
            }
        }
        self.material.artifacts.map.putAssumeCapacity(a2.ledger_name, self.artifacts[ledger_index].ref.sha256.slice());
        const material_bytes = self.raw_material orelse try json(self.arena, self.material);
        self.artifacts[material_index] = source(material_path, material_bytes, .monotonic);
        self.terminal.material_sha256 = self.artifacts[material_index].ref.sha256.slice();
        const terminal_bytes = self.raw_terminal orelse try json(self.arena, self.terminal);
        self.artifacts[terminal_index] = source(terminal_path, terminal_bytes, .none);
        self.bundle = .{
            .schema = a2.schema,
            .schema_version = 1,
            .attempt = self.manifest.attempt,
            .terminal = self.artifacts[terminal_index].ref,
            .material = self.artifacts[material_index].ref,
            .child_ledger = self.artifacts[ledger_index].ref,
        };
        try self.reseal();
    }

    fn reseal(self: *Scenario) !void {
        const bytes = self.raw_descriptor orelse try json(self.arena, self.bundle);
        self.artifacts[descriptor_index] = f.artifactFrom(descriptor_path, "collector", &.{"proxy"}, bytes, &.{.a2_charged_pages}, .monotonic);
        for (self.artifacts) |*artifact| artifact.boot_id = f.boot_id;
    }

    fn source(path: []const u8, content: []const u8, domain: m.ClockDomain) m.ArtifactInput {
        return f.artifactFrom(path, "collector", &.{"collector"}, content, &.{}, domain);
    }

    fn context(self: *Scenario) !*m.AttemptContext {
        const refs = try self.arena.alloc(m.ArtifactRef, self.artifacts.len);
        for (self.artifacts, refs) |artifact, *ref| ref.* = artifact.ref;
        const lifecycle = f.lifecycle(self.manifest.attempt, refs);
        const ctx = try self.arena.create(m.AttemptContext);
        ctx.* = .{
            .run = self.run,
            .manifest = self.manifest,
            .arming = self.arming,
            .milestones = try self.arena.dupe(m.Milestone, &lifecycle),
            .collected = refs,
            .artifacts = self.artifacts,
        };
        return ctx;
    }

    fn input(self: *Scenario) !m.VerifyInput {
        return .{
            .key = .a2_charged_pages,
            .subject_actor_id = "proxy",
            .artifact = self.artifacts[descriptor_index],
            .assigned_identity = null,
            .context = try self.context(),
        };
    }

    fn outcome(self: *Scenario) !m.VerifyOutcome {
        return a2.verify(try self.input());
    }

    /// Reseal and judge. Every mutation test goes through here so that no test
    /// judges a chain it forgot to rebuild.
    fn judge(self: *Scenario) !m.VerifyOutcome {
        try self.seal();
        return self.outcome();
    }

    fn expectGap(self: *Scenario, gap: []const u8) !void {
        const seen = try self.judge();
        try t.expectEqual(m.EvidenceState.unverifiable, seen.state);
        try t.expectEqualStrings(gap, seen.admission_gap.?);
    }

    fn expectState(self: *Scenario, state: m.EvidenceState) !void {
        try t.expectEqual(state, (try self.judge()).state);
    }
};

fn scenario(arena: std.mem.Allocator, slugs: []u8) !Scenario {
    return Scenario.init(arena, slugs);
}

const Fixture = struct {
    arena: std.heap.ArenaAllocator,
    slugs: [64]u8 = undefined,
    fn deinit(self: *Fixture) void {
        self.arena.deinit();
    }
};

// ---------------------------------------------------------------------------
// what the verifier can and cannot reach
// ---------------------------------------------------------------------------

test "borrowed storage is exactly what the module comment states" {
    try t.expectEqual(@as(usize, 16384), a2.descriptor_limit);
    try t.expectEqual(@as(usize, 4096), a2.terminal_limit);
    try t.expectEqual(@as(usize, 262144), a2.material_limit);
    try t.expectEqual(@as(usize, 1048576), a2.ledger_limit);
    // The measured archive this fixture's shapes come from: 298, 9,017 and
    // 260,162 bytes for the producer's fixed seven-recipe program, over 73
    // retained archive files.
    try t.expect(a2.terminal_limit > 298 and a2.material_limit > 9017 and a2.ledger_limit > 260162);
    try t.expectEqual(@as(usize, 73), a2.retained_artifacts);
    // And the fixture is built at that scale, so the figure is one this suite
    // exercises rather than one a reader has to take on trust.
    var fx: Fixture = .{ .arena = std.heap.ArenaAllocator.init(t.allocator) };
    defer fx.deinit();
    var s = try scenario(fx.arena.allocator(), &fx.slugs);
    try t.expectEqual(@as(usize, a2.retained_artifacts), s.material.artifacts.map.count());
    try t.expect(s.artifacts[Scenario.material_index].content.len < a2.material_limit);
    const seen = try s.outcome();
    try t.expectEqual(m.EvidenceState.unverifiable, seen.state);
    try t.expectEqualStrings(a2.qualification_gap, seen.admission_gap.?);
}

test "a complete, self-consistent, subject-scoped attempt is still refused, and for the qualification it does not have" {
    var fx: Fixture = .{ .arena = std.heap.ArenaAllocator.init(t.allocator) };
    defer fx.deinit();
    var s = try scenario(fx.arena.allocator(), &fx.slugs);
    const seen = try s.outcome();
    try t.expectEqual(m.EvidenceState.unverifiable, seen.state);
    try t.expectEqualStrings(a2.qualification_gap, seen.admission_gap.?);
    // No aggregate the producer derived is reported, in either direction: the
    // fixture's ledger carries `charged_pages: 3` and nothing carries it out.
    try t.expectEqual(@as(u64, 0), seen.dropped);
    try t.expectEqual(@as(u64, 0), seen.generator_failures);
    try t.expectEqual(@as(?u64, null), seen.integrity_failures);
}

test "the registered verifier admits nothing, so a forged result cannot cite it" {
    const entry = for (m.production_verifiers) |v| {
        if (v.key == .a2_charged_pages) break v;
    } else return error.TestUnexpectedResult;
    try t.expectEqualStrings("a2.charged_pages", entry.name);
    try t.expectEqual(@as(u32, 1), entry.version);
    try t.expect(entry.requires_context);
    try t.expect(!entry.admits_present);
}

test "without a validated attempt context the verifier establishes nothing" {
    var fx: Fixture = .{ .arena = std.heap.ArenaAllocator.init(t.allocator) };
    defer fx.deinit();
    var s = try scenario(fx.arena.allocator(), &fx.slugs);
    var without = try s.input();
    without.context = null;
    const seen = a2.verify(without);
    try t.expectEqual(m.EvidenceState.unverifiable, seen.state);
    try t.expectEqualStrings("validated attempt context unavailable", seen.admission_gap.?);
}

// ---------------------------------------------------------------------------
// the descriptor's own provenance
// ---------------------------------------------------------------------------

test "the descriptor must be the collector's, name this attempt, and name three distinct keyless sources" {
    var fx: Fixture = .{ .arena = std.heap.ArenaAllocator.init(t.allocator) };
    defer fx.deinit();
    const a = fx.arena.allocator();
    var s = try scenario(a, &fx.slugs);

    // A descriptor for another attempt.
    var other = s.bundle;
    other.attempt.attempt_no = 2;
    s.bundle = other;
    try s.reseal();
    try t.expectEqual(m.EvidenceState.mismatched, (try s.outcome()).state);
    s.bundle.attempt = s.manifest.attempt;
    try s.reseal();
    try t.expectEqual(m.EvidenceState.unverifiable, (try s.outcome()).state);

    // A producer that is not the collector writes no descriptor pairing its
    // own evidence. The role is what decides, not the name: an actor called
    // `collector` whose declared role is something else fails here, and
    // naming it is what keeps this case away from the source-role rule, which
    // would otherwise reject a differently named producer first.
    const actors = try a.dupe(m.Actor, s.arming.actors);
    s.arming.actors = actors;
    actors[1].role = "generator";
    try t.expectEqual(m.EvidenceState.mismatched, (try s.outcome()).state);
    actors[1].role = "collector";
    try t.expectEqual(m.EvidenceState.unverifiable, (try s.outcome()).state);

    // A producer the arming record does not carry at all.
    var not_collector = s.artifacts[Scenario.descriptor_index];
    not_collector.ref.producer_actor_id = "ghost";
    var input = try s.input();
    input.artifact = not_collector;
    try t.expectEqual(m.EvidenceState.mismatched, a2.verify(input).state);

    // A subject the arming record does not carry.
    input = try s.input();
    input.subject_actor_id = "ghost";
    try t.expectEqual(m.EvidenceState.mismatched, a2.verify(input).state);

    // A source claiming a key of its own, or the wrong clock domain, or a
    // subject other than the collector that retained it.
    //
    // The declared reference and the collected one are mutated together. A
    // fixture that changed only the descriptor's copy would be rejected by
    // `AttemptContext.resolve`, which requires the two to be equal, and would
    // never reach the source-role rule it claims to test.
    const indices = [_]usize{ Scenario.terminal_index, Scenario.material_index, Scenario.ledger_index };
    const slots = [_]*m.ArtifactRef{ &s.bundle.terminal, &s.bundle.material, &s.bundle.child_ledger };
    const originals = [_]m.ArtifactRef{ s.bundle.terminal, s.bundle.material, s.bundle.child_ledger };
    for (indices, slots, originals) |index, slot, original| {
        const cases = [_]m.ArtifactRef{
            ref: {
                var r = original;
                r.evidence_keys = &.{.a2_charged_pages};
                break :ref r;
            },
            ref: {
                var r = original;
                r.subject_actor_ids = &.{"proxy"};
                break :ref r;
            },
            ref: {
                var r = original;
                r.producer_actor_id = "proxy";
                break :ref r;
            },
            ref: {
                var r = original;
                r.role = .proxy_process_provenance;
                r.evidence_keys = &.{};
                break :ref r;
            },
            ref: {
                var r = original;
                // The terminal marker carries no clock; the material and the
                // reconciliation carry MONOTONIC.
                r.clock_domain = if (original.clock_domain == .none) .monotonic else .none;
                break :ref r;
            },
        };
        for (cases) |case| {
            s.artifacts[index].ref = case;
            slot.* = case;
            try s.reseal();
            try t.expectEqual(m.EvidenceState.mismatched, (try s.outcome()).state);
        }
        s.artifacts[index].ref = original;
        slot.* = original;
        try s.reseal();
        try t.expectEqual(m.EvidenceState.unverifiable, (try s.outcome()).state);
    }

    // One file offered under two slots.
    s.bundle.child_ledger = s.bundle.material;
    try s.reseal();
    try t.expectEqual(m.EvidenceState.mismatched, (try s.outcome()).state);
    s.bundle.child_ledger = originals[2];
    try s.reseal();

    // A descriptor that names itself as one of its own sources. Reaching this
    // rule needs an artifact whose reference is source-shaped, because the
    // source-role rule would otherwise reject the descriptor's own reference
    // first; the check is the second barrier behind it.
    var self_named = s.artifacts[Scenario.descriptor_index];
    self_named.ref = originals[0];
    var self_input = try s.input();
    self_input.artifact = self_named;
    try t.expectEqual(m.EvidenceState.mismatched, a2.verify(self_input).state);

    // A source that is not in the collected inventory at all.
    var absent = originals[2];
    absent.path = "raw/not-collected.json";
    s.bundle.child_ledger = absent;
    try s.reseal();
    try t.expectEqual(m.EvidenceState.mismatched, (try s.outcome()).state);
    s.bundle.child_ledger = originals[2];
    try s.reseal();

    // Wrong schema, and a schema version this verifier does not know.
    s.raw_descriptor = try std.mem.replaceOwned(u8, a, try json(a, s.bundle), a2.schema, "zl4-a5-coverage");
    try s.reseal();
    try t.expectEqual(m.EvidenceState.malformed, (try s.outcome()).state);
    s.raw_descriptor = try std.mem.replaceOwned(u8, a, try json(a, s.bundle), "\"schema_version\":1", "\"schema_version\":2");
    try s.reseal();
    try t.expectEqual(m.EvidenceState.malformed, (try s.outcome()).state);
    s.raw_descriptor = null;
    try s.reseal();
    try t.expectEqual(m.EvidenceState.unverifiable, (try s.outcome()).state);
}

test "a subject with no resolvable observed executable is refused with the binding gap" {
    var fx: Fixture = .{ .arena = std.heap.ArenaAllocator.init(t.allocator) };
    defer fx.deinit();
    const a = fx.arena.allocator();
    var s = try scenario(a, &fx.slugs);
    const actors = try a.dupe(m.Actor, s.arming.actors);
    s.arming.actors = actors;

    // No observed executable at all.
    actors[0].executable = null;
    try s.expectGap(a2.binary_binding_gap);

    // An executable hash the arming record's binaries contradict.
    actors[0].executable = .{ .binary_role = "proxy", .kind = .proxy, .sha256 = f.proxy8_sha, .observed_from = "/proc/100/exe" };
    try s.expectGap(a2.binary_binding_gap);

    // A hash read from something other than that actor's own live process.
    actors[0].executable = .{ .binary_role = "proxy", .kind = .proxy, .sha256 = f.proxy4_sha, .observed_from = "/proc/999/exe" };
    try s.expectGap(a2.binary_binding_gap);

    actors[0].executable = f.proxy_executable;
    try s.expectGap(a2.qualification_gap);
}

// ---------------------------------------------------------------------------
// the producer's hash chain
// ---------------------------------------------------------------------------

test "every link of the terminal's own hash chain is required" {
    var fx: Fixture = .{ .arena = std.heap.ArenaAllocator.init(t.allocator) };
    defer fx.deinit();
    const a = fx.arena.allocator();
    var s = try scenario(a, &fx.slugs);

    // The terminal must bind the material that was actually collected.
    s.raw_terminal = try json(a, Terminal{ .material_sha256 = other_sha });
    try s.expectState(.malformed);
    s.raw_terminal = null;

    // The material must bind the ledger that was actually collected.
    s.material.artifacts.map.putAssumeCapacity(a2.ledger_name, other_sha);
    const chained = try json(a, s.material);
    s.raw_material = chained;
    try s.expectState(.malformed);
    s.raw_material = null;
    try s.expectGap(a2.qualification_gap);

    // The material must name the ledger at all.
    var without = s.material;
    without.artifacts = .{};
    try without.artifacts.map.put(a, "attempt.json", other_sha);
    s.raw_material = try json(a, without);
    try s.expectState(.malformed);

    // `finalize` never lists its own material or the terminal files.
    for ([_][]const u8{ a2.material_name, a2.terminal_name }) |name| {
        var listed = s.material;
        listed.artifacts = .{};
        try listed.artifacts.map.put(a, a2.ledger_name, s.artifacts[Scenario.ledger_index].ref.sha256.slice());
        try listed.artifacts.map.put(a, name, other_sha);
        s.raw_material = try json(a, listed);
        try s.expectState(.malformed);
    }

    // The map keys bare archive file names and lowercase digests.
    for ([_][]const u8{ "sub/dir.json", "..", "back\\slash.json" }) |name| {
        var pathy = s.material;
        pathy.artifacts = .{};
        try pathy.artifacts.map.put(a, a2.ledger_name, s.artifacts[Scenario.ledger_index].ref.sha256.slice());
        try pathy.artifacts.map.put(a, name, other_sha);
        s.raw_material = try json(a, pathy);
        try s.expectState(.malformed);
    }
    var upper = s.material;
    upper.artifacts = .{};
    try upper.artifacts.map.put(a, a2.ledger_name, s.artifacts[Scenario.ledger_index].ref.sha256.slice());
    try upper.artifacts.map.put(a, "attempt.json", "AB" ++ other_sha[2..]);
    s.raw_material = try json(a, upper);
    try s.expectState(.malformed);

    s.raw_material = null;
    try s.expectGap(a2.qualification_gap);
}

test "the terminal and its material must agree about identity and causes" {
    var fx: Fixture = .{ .arena = std.heap.ArenaAllocator.init(t.allocator) };
    defer fx.deinit();
    const a = fx.arena.allocator();
    var s = try scenario(a, &fx.slugs);

    // A nonce the material does not share, and a nonce both sides agree on
    // that is still not 32 lowercase hex characters. The second needs both
    // documents changed, or the equality rule answers before the grammar one.
    s.terminal.attempt_nonce = "b" ** 32;
    try s.expectState(.malformed);
    s.terminal.attempt_nonce = "not-a-nonce";
    s.material.attempt_nonce = "not-a-nonce";
    s.ledger.expected_nonce = "not-a-nonce";
    try s.expectState(.malformed);
    s.terminal.attempt_nonce = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    s.material.attempt_nonce = s.terminal.attempt_nonce;
    s.ledger.expected_nonce = s.terminal.attempt_nonce;
    try s.expectState(.malformed);
    s.terminal.attempt_nonce = nonce;
    s.material.attempt_nonce = nonce;
    s.ledger.expected_nonce = nonce;


    // Causes present on one side only, and causes that differ in a field.
    const cause = Cause{ .kind = "observation_incomplete", .stage = "capture" };
    s.terminal.causes = &.{cause};
    s.terminal.status = "invalid";
    s.terminal.attempt_complete = false;
    try s.expectState(.malformed);
    s.material.causes = &.{cause};
    try s.expectGap(a2.attempt_incomplete_gap);
    s.material.causes = &.{.{ .kind = "observation_incomplete", .stage = "cleanup" }};
    try s.expectState(.malformed);
    s.material.causes = &.{.{ .kind = "observation_incomplete", .stage = "capture", .detail = "OSError: other" }};
    try s.expectState(.malformed);

    s.terminal.causes = &.{};
    s.material.causes = &.{};
    s.terminal.status = "unestablished";
    s.terminal.attempt_complete = true;
    try s.expectGap(a2.qualification_gap);
}

test "the terminal marker is a fixed document and an unknown field in it is not a diagnostic" {
    var fx: Fixture = .{ .arena = std.heap.ArenaAllocator.init(t.allocator) };
    defer fx.deinit();
    const a = fx.arena.allocator();
    var s = try scenario(a, &fx.slugs);
    // Serialized after the chain is sealed, so the only thing this fixture
    // changes is the unknown field: a stale `material_sha256` would be
    // rejected by the chain rule before the parse rule was reached.
    const widened = try json(a, s.terminal);
    s.raw_terminal = try std.fmt.allocPrint(a, "{{\"acceptance_note\":\"ok\",{s}", .{widened[1..]});
    try s.expectState(.malformed);
    // The same bytes without the extra field are the clean chain, which is
    // what makes the rejection above the parse rule and not a hash mismatch.
    s.raw_terminal = widened;
    try s.seal();
    const seen = try s.outcome();
    try t.expectEqual(m.EvidenceState.unverifiable, seen.state);
    try t.expectEqualStrings(a2.qualification_gap, seen.admission_gap.?);
}

test "the two constants the kernel tool can never publish otherwise" {
    var fx: Fixture = .{ .arena = std.heap.ArenaAllocator.init(t.allocator) };
    defer fx.deinit();
    var s = try scenario(fx.arena.allocator(), &fx.slugs);

    s.terminal.version = 2;
    try s.expectState(.malformed);
    s.terminal.version = 1;

    s.terminal.live_qualified = true;
    try s.expectState(.malformed);
    s.terminal.live_qualified = false;

    s.terminal.acceptance = "accepted";
    try s.expectState(.malformed);
    s.terminal.acceptance = "not-established";

    // The material always says it is neither complete nor authoritative, and
    // publishes no qualification of its own.
    s.material.attempt_complete = true;
    try s.expectState(.malformed);
    s.material.attempt_complete = false;
    s.material.authoritative = true;
    try s.expectState(.malformed);
    s.material.authoritative = false;
    s.material.live_qualified = true;
    try s.expectState(.malformed);
    s.material.live_qualified = false;

    try s.expectGap(a2.qualification_gap);
}

test "completion is exactly no cause and a reconciled child" {
    var fx: Fixture = .{ .arena = std.heap.ArenaAllocator.init(t.allocator) };
    defer fx.deinit();
    var s = try scenario(fx.arena.allocator(), &fx.slugs);

    // Complete without a reconciled child.
    s.material.child_reconciled = false;
    try s.expectState(.malformed);
    s.terminal.attempt_complete = false;
    try s.expectGap(a2.attempt_incomplete_gap);
    s.material.child_reconciled = true;

    // Incomplete with nothing to be incomplete about.
    try s.expectState(.malformed);
    s.terminal.attempt_complete = true;
    try s.expectGap(a2.qualification_gap);
}

test "the terminal's status must be the classification its own causes produce" {
    var fx: Fixture = .{ .arena = std.heap.ArenaAllocator.init(t.allocator) };
    defer fx.deinit();
    var s = try scenario(fx.arena.allocator(), &fx.slugs);
    s.terminal.attempt_complete = false;

    // `attempt.classify`, kind by kind, with invalid taking precedence over
    // unestablished and unestablished over a gate violation.
    const cases = [_]struct { kind: []const u8, status: []const u8 }{
        .{ .kind = "implementation_defect", .status = "invalid" },
        .{ .kind = "observation_incomplete", .status = "invalid" },
        .{ .kind = "cleanup_incomplete", .status = "invalid" },
        .{ .kind = "environment_blocked", .status = "unestablished" },
        .{ .kind = "qualification_missing", .status = "unestablished" },
        .{ .kind = "child_image_unavailable", .status = "unestablished" },
        .{ .kind = "child_qualification_missing", .status = "unestablished" },
        .{ .kind = "child_launch_unavailable", .status = "unestablished" },
        .{ .kind = "gate_violation", .status = "failed" },
    };
    for (cases) |case| {
        const causes: []const Cause = &.{.{ .kind = case.kind, .stage = "capture" }};
        s.terminal.causes = causes;
        s.material.causes = causes;
        s.terminal.status = case.status;
        try s.expectGap(a2.attempt_incomplete_gap);
        s.terminal.status = if (std.mem.eql(u8, case.status, "invalid")) "unestablished" else "invalid";
        try s.expectState(.malformed);
    }

    // Precedence, not first-wins: a gate violation beside an environment
    // blocker is unestablished, and an implementation defect beside either is
    // invalid.
    const mixed: []const Cause = &.{
        .{ .kind = "gate_violation", .stage = "child-gates" },
        .{ .kind = "environment_blocked", .stage = "preflight" },
    };
    s.terminal.causes = mixed;
    s.material.causes = mixed;
    s.terminal.status = "failed";
    try s.expectState(.malformed);
    s.terminal.status = "unestablished";
    try s.expectGap(a2.attempt_incomplete_gap);
    const worst: []const Cause = &.{
        .{ .kind = "gate_violation", .stage = "child-gates" },
        .{ .kind = "environment_blocked", .stage = "preflight" },
        .{ .kind = "implementation_defect", .stage = "supervision" },
    };
    s.terminal.causes = worst;
    s.material.causes = worst;
    try s.expectState(.malformed);
    s.terminal.status = "invalid";
    try s.expectGap(a2.attempt_incomplete_gap);

    // A cause kind outside the producer's own closed set is not classifiable
    // and is not quietly treated as one of the known classes.
    const foreign: []const Cause = &.{.{ .kind = "budget_exceeded", .stage = "capture" }};
    s.terminal.causes = foreign;
    s.material.causes = foreign;
    for ([_][]const u8{ "invalid", "unestablished", "failed" }) |status| {
        s.terminal.status = status;
        try s.expectState(.malformed);
    }
}

test "an incomplete attempt is refused before its ledger is read at all" {
    var fx: Fixture = .{ .arena = std.heap.ArenaAllocator.init(t.allocator) };
    defer fx.deinit();
    var s = try scenario(fx.arena.allocator(), &fx.slugs);
    // A ledger no parser could accept. The clean chain reads past it only
    // because the attempt never claimed to have established anything.
    s.raw_ledger = "{ this is not json";
    s.terminal.causes = &.{.{ .kind = "environment_blocked", .stage = "preflight" }};
    s.material.causes = s.terminal.causes;
    s.terminal.status = "unestablished";
    s.terminal.attempt_complete = false;
    s.material.child_reconciled = false;
    try s.expectGap(a2.attempt_incomplete_gap);

    // The same ledger under a completed attempt is a defect, which is what
    // makes the ordering above observable rather than incidental.
    s.terminal.causes = &.{};
    s.material.causes = &.{};
    s.material.child_reconciled = true;
    s.terminal.attempt_complete = true;
    try s.expectState(.malformed);
    s.raw_ledger = null;
    try s.expectGap(a2.qualification_gap);
}

// ---------------------------------------------------------------------------
// the reconciliation's correlation classes
// ---------------------------------------------------------------------------

test "a completed attempt whose reconciliation contradicts its own classes is malformed" {
    var fx: Fixture = .{ .arena = std.heap.ArenaAllocator.init(t.allocator) };
    defer fx.deinit();
    var s = try scenario(fx.arena.allocator(), &fx.slugs);

    // The nonce the caller had to state explicitly.
    s.ledger.expected_nonce = "b" ** 32;
    try s.expectState(.malformed);
    s.ledger.expected_nonce = nonce;

    // A status other than the reconciliation's own, and retained errors.
    s.ledger.status = "invalid";
    try s.expectState(.malformed);
    s.ledger.status = "child_reconciled";
    s.ledger.errors = &.{"ledger derivation mismatch"};
    try s.expectState(.malformed);
    s.ledger.errors = &.{};

    // `reconcile_operations`'s unbound algebra can never be a reconciliation,
    // and a reconciliation with no named binding class is not one either.
    s.ledger.child_binding = "unbound-algebra-only";
    try s.expectState(.malformed);
    s.ledger.child_binding = null;
    try s.expectState(.malformed);
    s.ledger.child_binding = "parent-channel-process-lifetime-correlation";

    // The module publishes no live qualification at this level either.
    s.ledger.live_qualified = true;
    try s.expectState(.malformed);
    s.ledger.live_qualified = false;

    try s.expectGap(a2.qualification_gap);
}

test "the synchronous and asynchronous release classes must agree with each other" {
    var fx: Fixture = .{ .arena = std.heap.ArenaAllocator.init(t.allocator) };
    defer fx.deinit();
    var s = try scenario(fx.arena.allocator(), &fx.slugs);

    // A retained external release context with the whole-context flag still
    // set: the producer recorded a release it did not account for.
    s.ledger.external_release_contexts = &.{.{ .pid = 500, .tid = 500 }};
    try s.expectState(.malformed);

    // A cleared flag is what a retained external context means, and it is not
    // itself a defect: an unaccount or retirement may legitimately execute on
    // a workqueue or another task.
    s.ledger.every_event_in_child_context = false;
    try s.expectGap(a2.qualification_gap);

    // A cleared flag with nothing retained is the same contradiction pointed
    // the other way.
    s.ledger.external_release_contexts = &.{};
    try s.expectState(.malformed);
    s.ledger.every_event_in_child_context = true;
    try s.expectGap(a2.qualification_gap);
}

test "the reconciliation's context must be the material's and this attempt's" {
    var fx: Fixture = .{ .arena = std.heap.ArenaAllocator.init(t.allocator) };
    defer fx.deinit();
    var s = try scenario(fx.arena.allocator(), &fx.slugs);

    // A profile the material does not name, and a profile that is not a hash.
    s.ledger.correlation.profile_sha256 = other_sha;
    try s.expectState(.malformed);
    s.ledger.correlation.profile_sha256 = profile_sha;
    // Both sides agreeing on something that is not a hash is still not a
    // profile: changing only one would be answered by the equality rule.
    s.ledger.correlation.profile_sha256 = "not-a-hash";
    s.material.profile_sha256 = "not-a-hash";
    try s.expectState(.malformed);
    s.ledger.correlation.profile_sha256 = profile_sha;
    // A completed attempt that names no profile at all never reached the
    // accounting phase, whatever its terminal says.
    s.material.profile_sha256 = null;
    try s.expectState(.malformed);
    s.material.profile_sha256 = profile_sha;

    // A ledger captured for another row's attempt.
    s.ledger.correlation.attempt_id = "0123456789abcdef0123456789abcdef/r000000-0000000000000000/1";
    try s.expectState(.malformed);
    s.ledger.correlation.attempt_id = s.attempt_id;
    s.material.attempt_id = "external-run/row/1";
    try s.expectState(.malformed);
    s.material.attempt_id = null;
    try s.expectState(.malformed);
    s.material.attempt_id = s.attempt_id;

    try s.expectGap(a2.qualification_gap);
}

test "the correlated child incarnation must satisfy the producer's own lifetime rules" {
    var fx: Fixture = .{ .arena = std.heap.ArenaAllocator.init(t.allocator) };
    defer fx.deinit();
    var s = try scenario(fx.arena.allocator(), &fx.slugs);
    const clean = s.ledger.correlation.identity;

    // `reconcile_child` requires the creator to be the child's main thread and
    // every numeric incarnation field to be positive.
    s.ledger.correlation.identity.tid = 101;
    try s.expectState(.malformed);
    s.ledger.correlation.identity = clean;
    for ([_]usize{ 0, 1, 2 }) |field| {
        s.ledger.correlation.identity = clean;
        switch (field) {
            0 => s.ledger.correlation.identity.pid = 0,
            1 => s.ledger.correlation.identity.tid = 0,
            else => s.ledger.correlation.identity.starttime = 0,
        }
        try s.expectState(.malformed);
    }
    s.ledger.correlation.identity = clean;

    // spawn <= operation start <= exit <= captured tail.
    s.ledger.correlation.identity.operation_start_ns = spawn_ns - 1;
    try s.expectState(.malformed);
    s.ledger.correlation.identity = clean;
    s.ledger.correlation.identity.exit_ns = start_ns - 1;
    try s.expectState(.malformed);
    s.ledger.correlation.identity = clean;
    s.ledger.correlation.capture_end_ns = exit_ns - 1;
    try s.expectState(.malformed);
    s.ledger.correlation.capture_end_ns = tail_ns;

    // The observed image identity must at least be one.
    s.ledger.correlation.identity.exe.sha256 = "short";
    try s.expectState(.malformed);
    s.ledger.correlation.identity = clean;

    try s.expectGap(a2.qualification_gap);
}

// ---------------------------------------------------------------------------
// whose notifications these are
// ---------------------------------------------------------------------------

test "accounting scoped to another process establishes nothing for the judged subject" {
    var fx: Fixture = .{ .arena = std.heap.ArenaAllocator.init(t.allocator) };
    defer fx.deinit();
    var s = try scenario(fx.arena.allocator(), &fx.slugs);
    const clean = s.ledger.correlation.identity;

    // Another boot: a ledger captured before this host rebooted cannot be
    // joined onto this row.
    s.ledger.correlation.identity.boot_id = "5f1b6c2e-0000-4000-8000-000000000002";
    try s.expectGap(a2.subject_scope_gap);
    s.ledger.correlation.identity = clean;

    // Another process. This is the standing case for the kernel tool as it
    // exists: its `--selftest-child` is not the judged proxy, so its
    // accounting says nothing about the proxy's notifications.
    s.ledger.correlation.identity.pid = 4242;
    s.ledger.correlation.identity.tid = 4242;
    try s.expectGap(a2.subject_scope_gap);
    s.ledger.correlation.identity = clean;

    // The subject's own process running some other image.
    s.ledger.correlation.identity.exe.sha256 = &f.proxy8_sha.bytes;
    try s.expectGap(a2.subject_scope_gap);
    s.ledger.correlation.identity = clean;

    // Changing only the process identity flips the verdict, which is what
    // makes the check above a discrimination rather than a constant.
    try s.expectGap(a2.qualification_gap);
    try t.expect(!std.mem.eql(u8, a2.subject_scope_gap, a2.qualification_gap));
}

test "a thread the subject actor never had is not the subject's process" {
    var fx: Fixture = .{ .arena = std.heap.ArenaAllocator.init(t.allocator) };
    defer fx.deinit();
    const a = fx.arena.allocator();
    var s = try scenario(a, &fx.slugs);
    const actors = try a.dupe(m.Actor, s.arming.actors);
    s.arming.actors = actors;
    // The arming record's proxy has threads 100 and 101; the correlated child
    // is thread 100. An arming record that never had it is a scope gap, not a
    // malformed document.
    actors[0].tids = &.{101};
    try s.expectGap(a2.subject_scope_gap);
    actors[0].tids = &.{ 100, 101 };
    try s.expectGap(a2.qualification_gap);
    // An actor whose PID was never recorded cannot be the one that ran.
    actors[0].pid = null;
    try s.expectGap(a2.binary_binding_gap);
}

// ---------------------------------------------------------------------------
// bounds and readers
// ---------------------------------------------------------------------------

test "each bounded window reports the bound it reached rather than judging a prefix" {
    var fx: Fixture = .{ .arena = std.heap.ArenaAllocator.init(t.allocator) };
    defer fx.deinit();
    const a = fx.arena.allocator();
    var s = try scenario(a, &fx.slugs);

    // The terminal window. Padding goes into a cause detail, so the document
    // stays a document the parser would otherwise accept.
    const long = try a.alloc(u8, a2.terminal_limit);
    @memset(long, 'x');
    s.terminal.causes = &.{.{ .kind = "environment_blocked", .stage = "preflight", .detail = long }};
    s.material.causes = s.terminal.causes;
    s.terminal.status = "unestablished";
    s.terminal.attempt_complete = false;
    try s.expectGap(a2.source_bound_gap);
    s.terminal.causes = &.{};
    s.material.causes = &.{};
    s.terminal.attempt_complete = true;

    // The material window.
    const wide = try a.alloc(u8, a2.material_limit);
    @memset(wide, 'y');
    s.material.runtime_build_id = wide;
    try s.expectGap(a2.source_bound_gap);
    s.material.runtime_build_id = "aabb";

    // The ledger window.
    const deep = try a.alloc(u8, a2.ledger_limit);
    @memset(deep, 'z');
    s.ledger.status = "child_reconciled";
    s.ledger.sqes = &.{};
    const padded = try std.fmt.allocPrint(a, "{{\"pad\":\"{s}\",\"rest\":{s}", .{ deep, (try json(a, s.ledger))[1..] });
    s.raw_ledger = padded;
    try s.expectGap(a2.source_bound_gap);
    s.raw_ledger = null;

    // The descriptor window.
    s.raw_descriptor = try std.fmt.allocPrint(a, "{{\"pad\":\"{s}\",\"rest\":{s}", .{ deep[0..a2.descriptor_limit], (try json(a, s.bundle))[1..] });
    try s.reseal();
    const seen = try s.outcome();
    try t.expectEqual(m.EvidenceState.unverifiable, seen.state);
    try t.expectEqualStrings(a2.source_bound_gap, seen.admission_gap.?);
    s.raw_descriptor = null;

    try s.expectGap(a2.qualification_gap);
    // The gap a bound reports is not the gap an unqualified probe reports.
    try t.expect(!std.mem.eql(u8, a2.source_bound_gap, a2.qualification_gap));
}

test "a source that changes under the verifier is an evidence failure, not a pass" {
    var fx: Fixture = .{ .arena = std.heap.ArenaAllocator.init(t.allocator) };
    defer fx.deinit();
    const a = fx.arena.allocator();
    // Every source is read through the bounded reader, whose close is the
    // final identity check. A close that reports the artifact changed must
    // reach the verdict.
    const indices = [_]usize{ Scenario.descriptor_index, Scenario.terminal_index, Scenario.material_index, Scenario.ledger_index };
    for (indices) |index| {
        var s2 = try scenario(a, &fx.slugs);
        const content = s2.artifacts[index].content;
        const holder = try a.create(m.artifact_reader.TestSource);
        holder.* = .{ .content = content, .max_read = 29, .fail_close = true };
        s2.artifacts[index].source = holder.source();
        s2.artifacts[index].content = &.{};
        try t.expectEqual(m.EvidenceState.malformed, (try s2.outcome()).state);
        holder.fail_close = false;
        const seen = try s2.outcome();
        try t.expectEqual(m.EvidenceState.unverifiable, seen.state);
        try t.expectEqualStrings(a2.qualification_gap, seen.admission_gap.?);
        try t.expectEqual(holder.opens, holder.closes);
    }
}

test "the verifier reads past the event algebra it does not judge" {
    var fx: Fixture = .{ .arena = std.heap.ArenaAllocator.init(t.allocator) };
    defer fx.deinit();
    var s = try scenario(fx.arena.allocator(), &fx.slugs);
    // The retained totals may say anything at all: this verifier neither reads
    // them nor reports them, because §3 makes them conditional on a probe the
    // producer states it does not have.
    s.ledger.operations.ledger.charged_pages = 9_999;
    s.ledger.operations.ledger.refusal_count = 17;
    s.ledger.operations.ledger.status = "unestablished";
    s.ledger.operations.status = "invalid";
    s.ledger.operations.gate_violations = &.{ 1, 2 };
    const seen = try s.judge();
    try t.expectEqual(m.EvidenceState.unverifiable, seen.state);
    try t.expectEqualStrings(a2.qualification_gap, seen.admission_gap.?);
    try t.expectEqual(@as(u64, 0), seen.nonintegrity_failures);
    try t.expectEqual(@as(u64, 0), seen.outstanding);
}
