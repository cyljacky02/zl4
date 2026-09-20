const std = @import("std");
const m = @import("validation_manifest.zig");
const f = m.fixtures;
const b6 = @import("validation_b6.zig");

const t = std.testing;

fn json(a: std.mem.Allocator, value: anytype) ![]const u8 {
    var w: std.Io.Writer.Allocating = .init(a);
    try m.writeJson(value, &w.writer);
    return w.written();
}

// ---------------------------------------------------------------------------
// the producers' own document shapes
//
// Field names, defaults and the diagnostic members none of them is judged on
// follow `creator_observer.StartupObservation`'s capture, `host_reference`'s
// signed payload and unsigned topology observation, and
// `reference_session`'s retained collection context.
// ---------------------------------------------------------------------------

const challenge = "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2";
const signature = "9f" ** 32;
const narrative = "operator-reviewed: no container or user-namespace wrapper around collector or target";

/// The proxy's own PID and the second of its two armed TIDs: the creator
/// thread is a thread of the judged actor, not the actor's main thread by
/// definition.
const proxy_pid: u32 = 100;
const creator_tid: u32 = 101;
const collector_pid: u32 = 300;

const view_device: u64 = 4;
const view_inode: u64 = 4026531836;
const user_inode: u64 = 4026531837;
const mount_inode: u64 = 4026531840;

const entry_ns: u64 = 1_000;
const read_ns: u64 = 1_003;
const resume_ns: u64 = 1_004;
const exit_ns: u64 = 1_006;
const validity_begin: u64 = 500;
const validity_end: u64 = 60_000_000_000;
const observed_begin: u64 = 600;
const observed_end: u64 = 700;
const collected_ns: u64 = 2_000;

const Namespace = struct { device: u64 = view_device, inode: u64 };
const Handle = struct { device: u64 = view_device, inode: u64 = user_inode, retained_handle: bool = true };

const Identity = struct {
    boot_id: []const u8 = f.boot_id,
    procfs_ns: Namespace = .{ .inode = view_inode },
    tgid: u32 = proxy_pid,
    tid: u32 = creator_tid,
    start_ticks: u64 = 5_551_234,
};

const Observation = struct {
    identity: Identity = .{},
    before_ns: u64 = 1_001,
    after_ns: u64 = 1_002,
    user_ns: Handle = .{},
    status: []const u8 = "Tgid:\t100\nPid:\t101\n",
    stat_before: []const u8 = "101 (zl4) t 1 100 100",
    stat_after: []const u8 = "101 (zl4) t 1 100 100",
};

/// One transcript row. Absent per-kind members are written as JSON nulls,
/// which the producer omits and the verifier accepts either way; the members
/// a rule reads are always set on the rows that carry them.
const Row = struct {
    sequence: u32,
    kind: []const u8,
    tid: u32,
    monotonic_ns: u64,
    signal: ?u32 = null,
    event: ?u32 = null,
    syscall: ?u32 = null,
    result_raw: ?i64 = null,
    observation: ?Observation = null,
};

const Attempt = struct {
    sequence: u32 = 1,
    entry: u32 = 2,
    read: u32 = 3,
    @"resume": u32 = 4,
    exit: u32 = 6,
    identity: Identity = .{},
};

/// The diagnostics the verifier must read past: the parked-thread inventory,
/// its bracketed enumeration and the whole gate record, worker exports and
/// all. They are in the fixture so that skipping them is exercised rather
/// than assumed.
const Gate = struct {
    acknowledged: bool = true,
    proxy_bound: bool = true,
    @"error": ?[]const u8 = null,
    observed_ns: u64 = 1_010,
    fd: u32 = 20,
    startup_rows: []const struct {
        schema: []const u8 = "zl4-creator-gate",
        version: u32 = 1,
        sequence: u32 = 1,
        phase: []const u8 = "armed",
    } = &.{ .{}, .{ .sequence = 2, .phase = "workers_ready" } },
};

const Capture = struct {
    schema: []const u8 = b6.capture_schema,
    version: u32 = 1,
    complete: bool = true,
    owned_pid: u32 = proxy_pid,
    attempts: []const Attempt = &.{.{}},
    interventions: []const Row = &.{},
    @"error": ?[]const u8 = null,
    inventory_complete: bool = true,
    startup_inventory: []const Observation = &.{ .{}, .{ .identity = .{ .tid = proxy_pid } } },
    inventory_source: struct { before_ns: u64 = 990, after_ns: u64 = 995, tids: []const u32 = &.{ 100, 101 } } = .{},
    gate: Gate = .{},
};

/// `replacement-startup.json`: the same capture, carried beside the startup
/// proof and the authority observation the incarnation binding owns.
const StartupDocument = struct {
    startup_proof: struct {
        pid: u32 = proxy_pid,
        executable_sha256: []const u8 = "sha256:" ++ ("44" ** 32),
        config_sha256: []const u8 = "sha256:" ++ ("55" ** 32),
        run_id: []const u8 = f.proxy_run_id,
        old_run_id: []const u8 = "ffffffffffffffffffffffffffffffff",
    } = .{},
    authority_observation: struct { ready_ns: u64 = 1_009 } = .{},
    creator_observation: Capture,
};

const CollectorTask = struct {
    identity: Identity = .{ .tgid = collector_pid, .tid = collector_pid, .start_ticks = 99 },
    user_ns: Namespace = .{ .inode = user_inode },
    pid_ns: Namespace = .{ .inode = view_inode },
    mount_ns: Namespace = .{ .inode = mount_inode },
};

const Binding = struct {
    boot_id: []const u8 = f.boot_id,
    run_id: []const u8,
    attempt_id: []const u8,
    challenge: []const u8 = challenge,
    collector: CollectorTask = .{},
    subject: Identity = .{},
};

const Reference = struct {
    device_major_minor: []const u64 = &.{ 0, 4 },
    inode: u64 = user_inode,
    binding: Binding,
    validity: struct { begin_ns: u64 = validity_begin, end_ns: u64 = validity_end } = .{},
    observation: struct {
        begin_ns: u64 = observed_begin,
        end_ns: u64 = observed_end,
        reference_source: []const u8 = narrative,
        collector_topology: []const u8 = narrative,
        target_topology: []const u8 = narrative,
    } = .{},
    provenance: struct {
        operator_id: []const u8 = "operator-7",
        host_id: []const u8 = "bench",
        topology_source: []const u8 = "host-topology.json",
        topology_sha256: []const u8,
        initial_namespace_basis: []const u8 = narrative,
        wrapper_audit: []const u8 = narrative,
    },
};

const ReferenceArtifact = struct {
    schema: []const u8 = b6.reference_schema,
    version: u32 = b6.reference_version,
    reference: Reference,
    signature: []const u8 = signature,
};

const CollectionContext = struct {
    expected_binding: Binding,
    now_ns: u64 = collected_ns,
};

const TopologyTask = struct {
    tgid: u32 = proxy_pid,
    tid: u32 = creator_tid,
    start_ticks: u64 = 5_551_234,
    namespaces: struct {
        user: Namespace = .{ .inode = user_inode },
        pid: Namespace = .{ .inode = view_inode },
        mnt: Namespace = .{ .inode = mount_inode },
    } = .{},
    stat_before: []const u8 = "101 (zl4) t 1 100 100",
    stat_after: []const u8 = "101 (zl4) t 1 100 100",
    status: []const u8 = "Tgid:\t100\nPid:\t101\n",
    mountinfo: []const u8 = "24 30 0:22 / /proc rw,nosuid",
};

const Topology = struct {
    kind: []const u8 = b6.topology_kind,
    version: u32 = 1,
    boot_id: []const u8 = f.boot_id,
    proc_root: []const u8 = "/proc",
    procfs_ns: Namespace = .{ .inode = view_inode },
    begin_ns: u64 = observed_begin,
    end_ns: u64 = observed_end,
    reference_namespace: Namespace = .{ .inode = user_inode },
    collector: TopologyTask = .{ .tgid = collector_pid, .tid = collector_pid, .start_ticks = 99 },
    target: TopologyTask = .{},
};

/// The transcript a one-creator startup writes, with the middle syscall-exit
/// stop the bracket requires and the initial and terminal rows around it.
fn transcript(a: std.mem.Allocator, extra: []const Row) ![]const Row {
    const base = [_]Row{
        .{ .sequence = 1, .kind = "stop", .tid = proxy_pid, .monotonic_ns = 990, .signal = 19, .event = 0 },
        .{ .sequence = 2, .kind = "setup-entry-stop", .tid = creator_tid, .monotonic_ns = entry_ns, .syscall = 425 },
        .{ .sequence = 3, .kind = "namespace-read", .tid = creator_tid, .monotonic_ns = read_ns, .observation = .{} },
        .{ .sequence = 4, .kind = "syscall-resume", .tid = creator_tid, .monotonic_ns = resume_ns, .signal = 0 },
        .{ .sequence = 5, .kind = "stop", .tid = creator_tid, .monotonic_ns = 1_005, .signal = 133, .event = 0 },
        .{ .sequence = 6, .kind = "setup-exit-stop", .tid = creator_tid, .monotonic_ns = exit_ns, .result_raw = 7 },
    };
    var rows: std.ArrayList(Row) = .empty;
    try rows.appendSlice(a, &base);
    for (extra) |row| {
        var copy = row;
        copy.sequence = @intCast(rows.items.len + 1);
        try rows.append(a, copy);
    }
    try rows.append(a, .{ .sequence = @intCast(rows.items.len + 1), .kind = "detach-complete", .tid = proxy_pid, .monotonic_ns = 1_008 });
    return rows.toOwnedSlice(a);
}

// ---------------------------------------------------------------------------
// scenario
// ---------------------------------------------------------------------------

const capture_path = "raw/creator-observation.json";
const reference_path = "raw/host-reference.json";
const context_path = "raw/reference-context.json";
const topology_path = "raw/host-topology.json";
const descriptor_path = "raw/b6-attestation.json";

/// A complete, correlated, subject-scoped attestation chain for the proxy's
/// own creator thread. Everything below mutates one part of it.
const Scenario = struct {
    arena: std.mem.Allocator,
    manifest: m.Manifest,
    run: m.Run,
    arming: m.Arming,
    artifacts: []m.ArtifactInput,
    attempt_id: []const u8,
    capture: Capture,
    binding: Binding,
    reference: ReferenceArtifact,
    collection: CollectionContext,
    topology: Topology,
    bundle: b6.Bundle,
    subject_actor_id: []const u8 = "proxy",
    /// The actor the published chain names, when it is not the judged one.
    entry_subject: ?[]const u8 = null,
    /// A second chain for another subject, published in the same descriptor.
    extra_entry: ?b6.Entry = null,
    /// Overrides for the bytes of one source, so a fixture can hand the
    /// verifier something its typed builders cannot express.
    raw_capture: ?[]const u8 = null,
    raw_reference: ?[]const u8 = null,
    raw_context: ?[]const u8 = null,
    raw_topology: ?[]const u8 = null,
    raw_descriptor: ?[]const u8 = null,
    /// Replaces the whole capture document with the replacement incarnation's
    /// startup document, which carries the same capture one level down.
    wrap_capture: bool = false,

    const capture_index = 1;
    const reference_index = 2;
    const context_index = 3;
    const topology_index = 4;
    const descriptor_index = 5;

    fn init(arena: std.mem.Allocator, slugs: []u8) !Scenario {
        var spec = f.spec(.zc4, 0);
        spec.required_evidence = try arena.dupe(m.EvidenceRequirement, &.{
            .{ .key = .b6_creator_attestation, .subject_actor_id = "proxy", .producer_actor_id = "collector" },
        });
        const rows = try m.declareRows(arena, &.{spec}, slugs);
        var manifest = f.manifest(rows[0]);
        manifest.assigned_identities = &.{};
        const bins = try arena.dupe(m.ObservedBinary, &f.binaries(4));
        var arming = f.arming(manifest, bins);
        const actors = try arena.dupe(m.Actor, &.{ f.actors[0], f.actors[1] });
        actors[1].actor_id = "collector";
        actors[1].role = "collector";
        actors[1].pid = collector_pid;
        actors[1].tids = &.{collector_pid};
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
            .artifacts = try arena.alloc(m.ArtifactInput, 6),
            .attempt_id = try arena.dupe(u8, rendered),
            .capture = undefined,
            .binding = undefined,
            .reference = undefined,
            .collection = undefined,
            .topology = undefined,
            .bundle = undefined,
        };
        self.capture = .{ .interventions = try transcript(arena, &.{}) };
        self.binding = .{ .run_id = f.run_id.slice(), .attempt_id = self.attempt_id };
        self.topology = .{};
        self.reference = .{ .reference = .{ .binding = self.binding, .provenance = .{ .topology_sha256 = "" } } };
        self.collection = .{ .expected_binding = self.binding };
        try self.seal();
        return self;
    }

    /// Rebuild the chain in the order the producer builds it: the topology is
    /// observed and hashed, the operator signs a reference over that digest,
    /// and the context retains the binding the collector generated.
    fn seal(self: *Scenario) !void {
        self.artifacts[0] = f.processArtifact(f.process_json);
        const capture_bytes = self.raw_capture orelse if (self.wrap_capture)
            try json(self.arena, StartupDocument{ .creator_observation = self.capture })
        else
            try json(self.arena, self.capture);
        self.artifacts[capture_index] = source(capture_path, capture_bytes);
        const topology_bytes = self.raw_topology orelse try json(self.arena, self.topology);
        self.artifacts[topology_index] = source(topology_path, topology_bytes);
        self.reference.reference.provenance.topology_sha256 = self.artifacts[topology_index].ref.sha256.slice();
        self.reference.reference.binding = self.binding;
        const reference_bytes = self.raw_reference orelse try json(self.arena, self.reference);
        self.artifacts[reference_index] = source(reference_path, reference_bytes);
        const context_bytes = self.raw_context orelse try json(self.arena, self.collection);
        self.artifacts[context_index] = source(context_path, context_bytes);
        var entries: std.ArrayList(b6.Entry) = .empty;
        try entries.append(self.arena, .{
            .subject_actor_id = self.entry_subject orelse self.subject_actor_id,
            .creator_capture = self.artifacts[capture_index].ref,
            .reference = self.artifacts[reference_index].ref,
            .collection_context = self.artifacts[context_index].ref,
            .topology = self.artifacts[topology_index].ref,
        });
        if (self.extra_entry) |extra| try entries.append(self.arena, extra);
        self.bundle = .{
            .schema = b6.schema,
            .schema_version = 1,
            .attempt = self.manifest.attempt,
            .subjects = try entries.toOwnedSlice(self.arena),
        };
        try self.reseal();
    }

    /// Rebuild only the descriptor. A `raw_*` byte override on a source needs
    /// `seal`, not this: the descriptor carries each source's frozen digest.
    fn reseal(self: *Scenario) !void {
        const bytes = self.raw_descriptor orelse try json(self.arena, self.bundle);
        self.artifacts[descriptor_index] = f.artifactFrom(descriptor_path, "collector", &.{ "proxy", "proxy-replacement" }, bytes, &.{.b6_creator_attestation}, .none);
        for (self.artifacts) |*artifact| artifact.boot_id = f.boot_id;
    }

    fn source(path: []const u8, content: []const u8) m.ArtifactInput {
        return f.artifactFrom(path, "collector", &.{"collector"}, content, &.{}, .monotonic);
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
            .key = .b6_creator_attestation,
            .subject_actor_id = self.subject_actor_id,
            .artifact = self.artifacts[descriptor_index],
            .assigned_identity = null,
            .context = try self.context(),
        };
    }

    fn outcome(self: *Scenario) !m.VerifyOutcome {
        return b6.verify(try self.input());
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

const Fixture = struct {
    arena: std.heap.ArenaAllocator,
    slugs: [64]u8 = undefined,
    fn deinit(self: *Fixture) void {
        self.arena.deinit();
    }
};

fn scenario(arena: std.mem.Allocator, slugs: []u8) !Scenario {
    return Scenario.init(arena, slugs);
}

// ---------------------------------------------------------------------------
// what the verifier can and cannot reach
// ---------------------------------------------------------------------------

test "borrowed storage is exactly what the module comment states" {
    try t.expectEqual(@as(usize, 16384), b6.descriptor_limit);
    try t.expectEqual(@as(usize, 1048576), b6.capture_limit);
    try t.expectEqual(@as(usize, 262144), b6.reference_limit);
    try t.expectEqual(@as(usize, 65536), b6.context_limit);
    try t.expectEqual(@as(usize, 262144), b6.topology_limit);
    // The measured captures the capture window is sized against, from the
    // producer's own orchestration. Both are inside the window and the
    // 64-worker figure is exercised against it below.
    try t.expect(b6.measured_capture_bytes < b6.capture_limit);
    try t.expect(b6.measured_capture_bytes_64 < b6.capture_limit);
    try t.expect(b6.measured_capture_bytes < b6.measured_capture_bytes_64);
}

test "a complete, correlated, subject-scoped chain is still refused, and for the authentication it does not have" {
    var fixture: Fixture = .{ .arena = .init(t.allocator) };
    defer fixture.deinit();
    var s = try scenario(fixture.arena.allocator(), &fixture.slugs);
    try s.expectGap(b6.authentication_gap);
    // Nothing about membership, capability or a bypass is reported, in either
    // direction: the outcome carries a gap and no counter at all.
    const seen = try s.judge();
    try t.expectEqual(@as(u64, 0), seen.fin_failures + seen.generator_failures + seen.dropped);
    try t.expectEqual(@as(?u64, null), seen.integrity_failures);
}

test "the registered verifier admits nothing, so a forged result cannot cite it" {
    const entry = for (m.production_verifiers) |v| {
        if (v.key == .b6_creator_attestation) break v;
    } else return error.NotRegistered;
    try t.expectEqualStrings("b6.creator_attestation", entry.name);
    try t.expectEqual(@as(u32, 1), entry.version);
    try t.expect(entry.requires_context);
    try t.expect(!entry.admits_present);
}

test "without a validated attempt context the verifier establishes nothing" {
    var fixture: Fixture = .{ .arena = .init(t.allocator) };
    defer fixture.deinit();
    var s = try scenario(fixture.arena.allocator(), &fixture.slugs);
    var in = try s.input();
    in.context = null;
    const seen = b6.verify(in);
    try t.expectEqual(m.EvidenceState.unverifiable, seen.state);
    try t.expectEqualStrings("validated attempt context unavailable", seen.admission_gap.?);
}

test "the replacement incarnation's startup document carries the same capture" {
    var fixture: Fixture = .{ .arena = .init(t.allocator) };
    defer fixture.deinit();
    var s = try scenario(fixture.arena.allocator(), &fixture.slugs);
    s.wrap_capture = true;
    // The shape is taken from the producer's own schema tag, so the same
    // chain reaches the same terminal refusal through either document.
    try s.expectGap(b6.authentication_gap);
    // A document that is neither is not read as either.
    s.raw_capture = "{\"creator_capture\":{}}\n";
    try s.expectState(.malformed);
}

// ---------------------------------------------------------------------------
// the descriptor
// ---------------------------------------------------------------------------

test "the descriptor must be the collector's, name this attempt, and name four distinct keyless sources" {
    var fixture: Fixture = .{ .arena = .init(t.allocator) };
    defer fixture.deinit();
    const a = fixture.arena.allocator();
    var s = try scenario(a, &fixture.slugs);
    try s.expectGap(b6.authentication_gap);

    // A descriptor for another attempt is not this row's evidence.
    var other = s;
    other.bundle.attempt.attempt_no = 2;
    other.raw_descriptor = try json(a, other.bundle);
    try other.reseal();
    try t.expectEqual(m.EvidenceState.mismatched, (try other.outcome()).state);

    // The producer under test does not write the file that pairs its own
    // evidence: the descriptor's producer must be the armed collector. The
    // sources are re-registered under the same producer so that the role rule
    // is what rejects, and not the producer agreement between descriptor and
    // sources.
    var forged = try scenario(a, &fixture.slugs);
    try forged.seal();
    for ([_]usize{ Scenario.capture_index, Scenario.reference_index, Scenario.context_index, Scenario.topology_index }) |index| {
        const was = forged.artifacts[index];
        forged.artifacts[index] = f.artifactFrom(was.ref.path, "proxy", &.{"collector"}, was.content, &.{}, .monotonic);
        forged.artifacts[index].boot_id = f.boot_id;
    }
    const reproduced = try a.dupe(b6.Entry, forged.bundle.subjects);
    reproduced[0].creator_capture = forged.artifacts[Scenario.capture_index].ref;
    reproduced[0].reference = forged.artifacts[Scenario.reference_index].ref;
    reproduced[0].collection_context = forged.artifacts[Scenario.context_index].ref;
    reproduced[0].topology = forged.artifacts[Scenario.topology_index].ref;
    forged.bundle.subjects = reproduced;
    try forged.reseal();
    forged.artifacts[Scenario.descriptor_index] = f.artifactFrom(descriptor_path, "proxy", &.{"proxy"}, forged.artifacts[Scenario.descriptor_index].content, &.{.b6_creator_attestation}, .none);
    forged.artifacts[Scenario.descriptor_index].boot_id = f.boot_id;
    try t.expectEqual(m.EvidenceState.mismatched, (try forged.outcome()).state);

    // A producer the arming record does not know at all is refused before the
    // role is even read.
    var unknown = s;
    try unknown.seal();
    unknown.artifacts[Scenario.descriptor_index] = f.artifactFrom(descriptor_path, "nobody", &.{"proxy"}, unknown.artifacts[Scenario.descriptor_index].content, &.{.b6_creator_attestation}, .none);
    unknown.artifacts[Scenario.descriptor_index].boot_id = f.boot_id;
    try t.expectEqual(m.EvidenceState.mismatched, (try unknown.outcome()).state);

    // A source that claims a key of its own, or the wrong clock domain, or
    // another subject, is not a source this descriptor may name.
    for ([_]u8{ 0, 1, 2 }) |mutation| {
        var bad = try scenario(a, &fixture.slugs);
        try bad.seal();
        const original = bad.artifacts[Scenario.reference_index];
        bad.artifacts[Scenario.reference_index] = switch (mutation) {
            0 => f.artifactFrom(reference_path, "collector", &.{"collector"}, original.content, &.{.b6_creator_attestation}, .monotonic),
            1 => f.artifactFrom(reference_path, "collector", &.{"collector"}, original.content, &.{}, .none),
            else => f.artifactFrom(reference_path, "collector", &.{"proxy"}, original.content, &.{}, .monotonic),
        };
        bad.artifacts[Scenario.reference_index].boot_id = f.boot_id;
        const mutated = try a.dupe(b6.Entry, bad.bundle.subjects);
        mutated[0].reference = bad.artifacts[Scenario.reference_index].ref;
        bad.bundle.subjects = mutated;
        try bad.reseal();
        try t.expectEqual(m.EvidenceState.mismatched, (try bad.outcome()).state);
    }

    // The descriptor may not name itself as one of its own sources, and may
    // not name one file twice.
    var recursive = s;
    try recursive.seal();
    var recursive_entries = try a.dupe(b6.Entry, recursive.bundle.subjects);
    recursive_entries[0].topology = recursive.artifacts[Scenario.descriptor_index].ref;
    recursive.bundle.subjects = recursive_entries;
    try recursive.reseal();
    try t.expectEqual(m.EvidenceState.mismatched, (try recursive.outcome()).state);

    var duplicated = s;
    try duplicated.seal();
    var duplicated_entries = try a.dupe(b6.Entry, duplicated.bundle.subjects);
    duplicated_entries[0].topology = duplicated_entries[0].reference;
    duplicated.bundle.subjects = duplicated_entries;
    try duplicated.reseal();
    try t.expectEqual(m.EvidenceState.mismatched, (try duplicated.outcome()).state);

    // A source that is not in the collected inventory resolves to nothing.
    var absent = s;
    try absent.seal();
    var absent_entries = try a.dupe(b6.Entry, absent.bundle.subjects);
    absent_entries[0].topology.path = "raw/not-collected.json";
    absent.bundle.subjects = absent_entries;
    try absent.reseal();
    try t.expectEqual(m.EvidenceState.mismatched, (try absent.outcome()).state);
}

test "one chain per subject, and no chain shared between subjects" {
    var fixture: Fixture = .{ .arena = .init(t.allocator) };
    defer fixture.deinit();
    const a = fixture.arena.allocator();
    var s = try scenario(a, &fixture.slugs);
    try s.seal();
    const mine = s.bundle.subjects[0];

    // A descriptor that claims no subject at all claims nothing.
    var empty = s;
    empty.bundle.subjects = &.{};
    try empty.reseal();
    try t.expectEqual(m.EvidenceState.malformed, (try empty.outcome()).state);

    // Two chains for one actor offer a choice, and choosing is what a
    // verifier may not do.
    var twice = try scenario(a, &fixture.slugs);
    twice.extra_entry = .{
        .subject_actor_id = "proxy",
        .creator_capture = mine.creator_capture,
        .reference = mine.reference,
        .collection_context = mine.collection_context,
        .topology = mine.topology,
    };
    try t.expectEqual(m.EvidenceState.malformed, (try twice.judge()).state);

    // The substitution §6's binding rule exists to refuse, refused earlier and
    // structurally: a second subject may not be handed this subject's files.
    var shared = try scenario(a, &fixture.slugs);
    shared.extra_entry = .{
        .subject_actor_id = "proxy-replacement",
        .creator_capture = mine.creator_capture,
        .reference = mine.reference,
        .collection_context = mine.collection_context,
        .topology = mine.topology,
    };
    try t.expectEqual(m.EvidenceState.malformed, (try shared.judge()).state);

    // A descriptor that describes other subjects but not this one describes
    // nothing about this one.
    var elsewhere = try scenario(a, &fixture.slugs);
    elsewhere.entry_subject = "proxy-replacement";
    try t.expectEqual(m.EvidenceState.mismatched, (try elsewhere.judge()).state);
}

// ---------------------------------------------------------------------------
// leg 1 and leg 2: the transcript and the live handle
// ---------------------------------------------------------------------------

test "the capture must be the producer's own completed startup observation" {
    var fixture: Fixture = .{ .arena = .init(t.allocator) };
    defer fixture.deinit();
    const a = fixture.arena.allocator();
    const Case = struct { name: []const u8, apply: *const fn (*Scenario) void };
    const cases = [_]Case{
        .{ .name = "schema", .apply = &struct {
            fn go(s: *Scenario) void {
                s.capture.schema = "zl4-something-else";
            }
        }.go },
        .{ .name = "version", .apply = &struct {
            fn go(s: *Scenario) void {
                s.capture.version = 2;
            }
        }.go },
        .{ .name = "incomplete", .apply = &struct {
            fn go(s: *Scenario) void {
                s.capture.complete = false;
            }
        }.go },
        .{ .name = "error", .apply = &struct {
            fn go(s: *Scenario) void {
                s.capture.@"error" = "bounded startup ptrace wait expired";
            }
        }.go },
        .{ .name = "no owned pid", .apply = &struct {
            fn go(s: *Scenario) void {
                s.capture.owned_pid = 0;
            }
        }.go },
        .{ .name = "no attempts", .apply = &struct {
            fn go(s: *Scenario) void {
                s.capture.attempts = &.{};
            }
        }.go },
    };
    for (cases) |case| {
        var s = try scenario(a, &fixture.slugs);
        try s.expectGap(b6.authentication_gap);
        case.apply(&s);
        t.expectEqual(m.EvidenceState.malformed, (try s.judge()).state) catch |err| {
            std.debug.print("capture mutation not rejected: {s}\n", .{case.name});
            return err;
        };
    }
}

test "the transcript must be dense, ordered and terminated by the detach it records" {
    var fixture: Fixture = .{ .arena = .init(t.allocator) };
    defer fixture.deinit();
    const a = fixture.arena.allocator();

    // A transcript whose last row is not the detach is a startup whose
    // observation never completed.
    var open = try scenario(a, &fixture.slugs);
    const rows = try a.dupe(Row, open.capture.interventions);
    rows[rows.len - 1].kind = "parked-thread-read";
    open.capture.interventions = rows;
    try t.expectEqual(m.EvidenceState.malformed, (try open.judge()).state);

    // A gap in the sequence numbering is a transcript with a row missing.
    var sparse = try scenario(a, &fixture.slugs);
    const gapped = try a.dupe(Row, sparse.capture.interventions);
    gapped[gapped.len - 1].sequence += 1;
    sparse.capture.interventions = gapped;
    try t.expectEqual(m.EvidenceState.malformed, (try sparse.judge()).state);

    // Observation time may not run backwards inside one boot.
    var backwards = try scenario(a, &fixture.slugs);
    const reordered = try a.dupe(Row, backwards.capture.interventions);
    reordered[reordered.len - 1].monotonic_ns = 1;
    backwards.capture.interventions = reordered;
    try t.expectEqual(m.EvidenceState.malformed, (try backwards.judge()).state);

    // An empty transcript records nothing at all.
    var empty = try scenario(a, &fixture.slugs);
    empty.capture.interventions = &.{};
    try t.expectEqual(m.EvidenceState.malformed, (try empty.judge()).state);
}

test "each setup attempt is the producer's own four-row bracket" {
    var fixture: Fixture = .{ .arena = .init(t.allocator) };
    defer fixture.deinit();
    const a = fixture.arena.allocator();
    const Case = struct { name: []const u8, apply: *const fn (*Scenario, []Row, []Attempt) void };
    const cases = [_]Case{
        .{ .name = "index out of range", .apply = &struct {
            fn go(_: *Scenario, _: []Row, attempts: []Attempt) void {
                attempts[0].exit = 99;
            }
        }.go },
        .{ .name = "index zero", .apply = &struct {
            fn go(_: *Scenario, _: []Row, attempts: []Attempt) void {
                attempts[0].entry = 0;
            }
        }.go },
        .{ .name = "indices out of order", .apply = &struct {
            fn go(_: *Scenario, _: []Row, attempts: []Attempt) void {
                attempts[0].read = 5;
                attempts[0].@"resume" = 3;
            }
        }.go },
        .{ .name = "one row claimed twice inside an attempt", .apply = &struct {
            fn go(_: *Scenario, _: []Row, attempts: []Attempt) void {
                attempts[0].read = attempts[0].entry;
            }
        }.go },
        .{ .name = "wrong row kind", .apply = &struct {
            fn go(_: *Scenario, rows: []Row, _: []Attempt) void {
                rows[1].kind = "stop";
            }
        }.go },
        .{ .name = "row owned by another thread", .apply = &struct {
            fn go(_: *Scenario, rows: []Row, _: []Attempt) void {
                rows[3].tid = proxy_pid;
            }
        }.go },
        .{ .name = "another syscall", .apply = &struct {
            fn go(_: *Scenario, rows: []Row, _: []Attempt) void {
                rows[1].syscall = 426;
            }
        }.go },
        .{ .name = "no syscall recorded", .apply = &struct {
            fn go(_: *Scenario, rows: []Row, _: []Attempt) void {
                rows[1].syscall = null;
            }
        }.go },
        .{ .name = "resume delivered a signal", .apply = &struct {
            fn go(_: *Scenario, rows: []Row, _: []Attempt) void {
                rows[3].signal = 19;
            }
        }.go },
        .{ .name = "no exit result", .apply = &struct {
            fn go(_: *Scenario, rows: []Row, _: []Attempt) void {
                rows[5].result_raw = null;
            }
        }.go },
        .{ .name = "an extra intervention inside the syscall", .apply = &struct {
            fn go(_: *Scenario, rows: []Row, attempts: []Attempt) void {
                rows[4].kind = "namespace-read";
                attempts[0].exit = 6;
            }
        }.go },
        .{ .name = "the middle stop is not a syscall stop", .apply = &struct {
            fn go(_: *Scenario, rows: []Row, _: []Attempt) void {
                rows[4].signal = 19;
            }
        }.go },
        .{ .name = "the middle stop carries a ptrace event", .apply = &struct {
            fn go(_: *Scenario, rows: []Row, _: []Attempt) void {
                rows[4].event = 3;
            }
        }.go },
        .{ .name = "no intervening syscall-exit stop", .apply = &struct {
            fn go(_: *Scenario, rows: []Row, _: []Attempt) void {
                rows[4].tid = proxy_pid;
            }
        }.go },
        .{ .name = "attempt numbering restarts", .apply = &struct {
            fn go(_: *Scenario, _: []Row, attempts: []Attempt) void {
                attempts[0].sequence = 2;
            }
        }.go },
    };
    for (cases) |case| {
        var s = try scenario(a, &fixture.slugs);
        const rows = try a.dupe(Row, s.capture.interventions);
        const attempts = try a.dupe(Attempt, s.capture.attempts);
        s.capture.interventions = rows;
        s.capture.attempts = attempts;
        // The positive control on the same fixture, immediately before the
        // mutation: without it a rejection proves nothing about the rule.
        try s.expectGap(b6.authentication_gap);
        case.apply(&s, rows, attempts);
        t.expectEqual(m.EvidenceState.malformed, (try s.judge()).state) catch |err| {
            std.debug.print("bracket mutation not rejected: {s}\n", .{case.name});
            return err;
        };
    }
}

test "the namespace read is the exact record the producer writes, inside the stop" {
    var fixture: Fixture = .{ .arena = .init(t.allocator) };
    defer fixture.deinit();
    const a = fixture.arena.allocator();
    const Case = struct { name: []const u8, apply: *const fn (*Observation) void };
    const cases = [_]Case{
        .{ .name = "identity differs from the attempt", .apply = &struct {
            fn go(o: *Observation) void {
                o.identity.start_ticks += 1;
            }
        }.go },
        .{ .name = "read attributed to another process", .apply = &struct {
            fn go(o: *Observation) void {
                o.identity.tgid = 999;
            }
        }.go },
        .{ .name = "handle was not retained", .apply = &struct {
            fn go(o: *Observation) void {
                o.user_ns.retained_handle = false;
            }
        }.go },
        .{ .name = "handle names no inode", .apply = &struct {
            fn go(o: *Observation) void {
                o.user_ns.inode = 0;
            }
        }.go },
        .{ .name = "read before the syscall entry", .apply = &struct {
            fn go(o: *Observation) void {
                o.before_ns = 1;
            }
        }.go },
        .{ .name = "read after the resume", .apply = &struct {
            fn go(o: *Observation) void {
                o.after_ns = resume_ns + 1;
            }
        }.go },
        .{ .name = "bracket inverted", .apply = &struct {
            fn go(o: *Observation) void {
                o.before_ns = 1_002;
                o.after_ns = 1_001;
            }
        }.go },
        .{ .name = "no procfs text", .apply = &struct {
            fn go(o: *Observation) void {
                o.status = "";
            }
        }.go },
        .{ .name = "no boot identity", .apply = &struct {
            fn go(o: *Observation) void {
                o.identity.boot_id = "";
            }
        }.go },
    };
    for (cases) |case| {
        var s = try scenario(a, &fixture.slugs);
        const rows = try a.dupe(Row, s.capture.interventions);
        s.capture.interventions = rows;
        // The attempt's declared identity follows the read for the cases that
        // do not mutate the identity, so the rule under test is the one that
        // rejects, not the attempt/read equality rule.
        try s.expectGap(b6.authentication_gap);
        case.apply(&rows[2].observation.?);
        t.expectEqual(m.EvidenceState.malformed, (try s.judge()).state) catch |err| {
            std.debug.print("namespace-read mutation not rejected: {s}\n", .{case.name});
            return err;
        };
    }

    // The exact key set `matched_observation` requires: a field the producer
    // does not write is a producer this verifier has not been taught to read,
    // and it cannot be expressed through the typed builder at all.
    var extra = try scenario(a, &fixture.slugs);
    try extra.seal();
    const text = extra.artifacts[Scenario.capture_index].content;
    const marker = "\"user_ns\":";
    const at = std.mem.indexOf(u8, text, marker).?;
    extra.raw_capture = try std.mem.concat(a, u8, &.{ text[0..at], "\"ns_parent\":{\"device\":4,\"inode\":1},", text[at..] });
    try t.expectEqual(m.EvidenceState.malformed, (try extra.judge()).state);

    // A namespace-read row with no observation at all records nothing.
    var missing = try scenario(a, &fixture.slugs);
    const rows = try a.dupe(Row, missing.capture.interventions);
    rows[2].observation = null;
    missing.capture.interventions = rows;
    try t.expectEqual(m.EvidenceState.malformed, (try missing.judge()).state);
}

test "one creator thread, because §6's subject is a thread" {
    var fixture: Fixture = .{ .arena = .init(t.allocator) };
    defer fixture.deinit();
    const a = fixture.arena.allocator();

    // A second attempt by the same thread is a retry and is accepted; the
    // attested window must then cover both.
    var retried = try scenario(a, &fixture.slugs);
    const extra = [_]Row{
        .{ .sequence = 0, .kind = "setup-entry-stop", .tid = creator_tid, .monotonic_ns = 1_007, .syscall = 425 },
        .{ .sequence = 0, .kind = "namespace-read", .tid = creator_tid, .monotonic_ns = 1_007, .observation = .{} },
        .{ .sequence = 0, .kind = "syscall-resume", .tid = creator_tid, .monotonic_ns = 1_007, .signal = 0 },
        .{ .sequence = 0, .kind = "stop", .tid = creator_tid, .monotonic_ns = 1_007, .signal = 133, .event = 0 },
        .{ .sequence = 0, .kind = "setup-exit-stop", .tid = creator_tid, .monotonic_ns = 1_007, .result_raw = 8 },
    };
    retried.capture.interventions = try transcript(a, &extra);
    retried.capture.attempts = &.{ .{}, .{ .sequence = 2, .entry = 7, .read = 8, .@"resume" = 9, .exit = 11 } };
    // The retry's namespace read is inside its own bracket, so the observation
    // times must move with it.
    const rows = try a.dupe(Row, retried.capture.interventions);
    rows[7].observation.?.before_ns = 1_007;
    rows[7].observation.?.after_ns = 1_007;
    retried.capture.interventions = rows;
    try retried.expectGap(b6.authentication_gap);

    // A second creator thread names no single subject. Its attempt is
    // numbered 2 so that the numbering rule cannot be what rejects it: the
    // rule under test is the single-creator one.
    var two = try scenario(a, &fixture.slugs);
    const second = [_]Row{
        .{ .sequence = 0, .kind = "setup-entry-stop", .tid = 102, .monotonic_ns = 1_007, .syscall = 425 },
        .{ .sequence = 0, .kind = "namespace-read", .tid = 102, .monotonic_ns = 1_007, .observation = .{ .identity = .{ .tid = 102 }, .before_ns = 1_007, .after_ns = 1_007 } },
        .{ .sequence = 0, .kind = "syscall-resume", .tid = 102, .monotonic_ns = 1_007, .signal = 0 },
        .{ .sequence = 0, .kind = "stop", .tid = 102, .monotonic_ns = 1_007, .signal = 133, .event = 0 },
        .{ .sequence = 0, .kind = "setup-exit-stop", .tid = 102, .monotonic_ns = 1_007, .result_raw = 8 },
    };
    two.capture.interventions = try transcript(a, &second);
    two.capture.attempts = &.{ .{}, .{ .sequence = 2, .entry = 7, .read = 8, .@"resume" = 9, .exit = 11, .identity = .{ .tid = 102 } } };
    try t.expectEqual(m.EvidenceState.malformed, (try two.judge()).state);

    // Two attempts may not claim one transcript row between them: each row is
    // claimed by exactly one attempt, which the per-attempt ordering rule
    // cannot see.
    var overlapping = try scenario(a, &fixture.slugs);
    overlapping.capture.interventions = try transcript(a, &extra);
    const rows_before = try a.dupe(Row, overlapping.capture.interventions);
    rows_before[7].observation.?.before_ns = 1_007;
    rows_before[7].observation.?.after_ns = 1_007;
    overlapping.capture.interventions = rows_before;
    overlapping.capture.attempts = &.{ .{}, .{ .sequence = 2, .entry = 2, .read = 8, .@"resume" = 9, .exit = 11 } };
    try t.expectEqual(m.EvidenceState.malformed, (try overlapping.judge()).state);

    // The read's own process must be the process the observer owned, before
    // any later rule can infer it from the arming record.
    var foreign = try scenario(a, &fixture.slugs);
    foreign.capture.owned_pid = 400;
    try t.expectEqual(m.EvidenceState.malformed, (try foreign.judge()).state);
}

// ---------------------------------------------------------------------------
// leg 3: the reference, its context and its topology
// ---------------------------------------------------------------------------

test "the signed reference must be the producer's own bounded payload" {
    var fixture: Fixture = .{ .arena = .init(t.allocator) };
    defer fixture.deinit();
    const a = fixture.arena.allocator();
    const Case = struct { name: []const u8, apply: *const fn (*Scenario) void };
    const cases = [_]Case{
        .{ .name = "schema", .apply = &struct {
            fn go(s: *Scenario) void {
                s.reference.schema = "zl4-host-reference";
            }
        }.go },
        .{ .name = "version", .apply = &struct {
            fn go(s: *Scenario) void {
                s.reference.version = 1;
            }
        }.go },
        .{ .name = "signature shape", .apply = &struct {
            fn go(s: *Scenario) void {
                s.reference.signature = "not-a-digest";
            }
        }.go },
        .{ .name = "device pair too short", .apply = &struct {
            fn go(s: *Scenario) void {
                s.reference.reference.device_major_minor = &.{0};
            }
        }.go },
        .{ .name = "device pair too long", .apply = &struct {
            fn go(s: *Scenario) void {
                s.reference.reference.device_major_minor = &.{ 0, 4, 0 };
            }
        }.go },
        .{ .name = "no inode", .apply = &struct {
            fn go(s: *Scenario) void {
                s.reference.reference.inode = 0;
            }
        }.go },
        .{ .name = "empty validity", .apply = &struct {
            fn go(s: *Scenario) void {
                s.reference.reference.validity.end_ns = validity_begin;
            }
        }.go },
        .{ .name = "validity beyond 120 seconds", .apply = &struct {
            fn go(s: *Scenario) void {
                s.reference.reference.validity.end_ns = validity_begin + 120_000_000_001;
            }
        }.go },
        .{ .name = "observation before the validity", .apply = &struct {
            fn go(s: *Scenario) void {
                s.reference.reference.observation.begin_ns = validity_begin - 1;
            }
        }.go },
        .{ .name = "observation outside the validity", .apply = &struct {
            fn go(s: *Scenario) void {
                s.reference.reference.observation.end_ns = validity_end;
            }
        }.go },
        .{ .name = "blank narrative", .apply = &struct {
            fn go(s: *Scenario) void {
                s.reference.reference.observation.target_topology = "   ";
            }
        }.go },
        .{ .name = "blank provenance", .apply = &struct {
            fn go(s: *Scenario) void {
                s.reference.reference.provenance.wrapper_audit = "";
            }
        }.go },
        .{ .name = "challenge format", .apply = &struct {
            fn go(s: *Scenario) void {
                s.binding.challenge = "short";
                s.collection.expected_binding.challenge = "short";
            }
        }.go },
        .{ .name = "collector on another boot", .apply = &struct {
            fn go(s: *Scenario) void {
                s.binding.collector.identity.boot_id = "another-boot";
                s.collection.expected_binding.collector.identity.boot_id = "another-boot";
            }
        }.go },
        .{ .name = "subject on another boot than the binding", .apply = &struct {
            fn go(s: *Scenario) void {
                s.binding.subject.boot_id = "another-boot";
                s.collection.expected_binding.subject.boot_id = "another-boot";
            }
        }.go },
        .{ .name = "collector in another procfs view", .apply = &struct {
            fn go(s: *Scenario) void {
                s.binding.collector.identity.procfs_ns = .{ .inode = 77 };
                s.collection.expected_binding.collector.identity.procfs_ns = .{ .inode = 77 };
            }
        }.go },
    };
    for (cases) |case| {
        var s = try scenario(a, &fixture.slugs);
        try s.expectGap(b6.authentication_gap);
        case.apply(&s);
        t.expectEqual(m.EvidenceState.malformed, (try s.judge()).state) catch |err| {
            std.debug.print("reference mutation not rejected: {s}\n", .{case.name});
            return err;
        };
    }
}

test "the retained collection context is the binding the collector generated" {
    var fixture: Fixture = .{ .arena = .init(t.allocator) };
    defer fixture.deinit();
    const a = fixture.arena.allocator();

    // A context whose binding differs from the signed one is the collector
    // contradicting itself: both files are written by the same call.
    var drifted = try scenario(a, &fixture.slugs);
    try drifted.expectGap(b6.authentication_gap);
    drifted.collection.expected_binding.challenge = "b" ** 64;
    try t.expectEqual(m.EvidenceState.malformed, (try drifted.judge()).state);

    // The collection happened before the observation it claims to follow.
    var early = try scenario(a, &fixture.slugs);
    early.collection.now_ns = observed_end - 1;
    try t.expectEqual(m.EvidenceState.malformed, (try early.judge()).state);

    // The collection happened after the window expired.
    var late = try scenario(a, &fixture.slugs);
    late.collection.now_ns = validity_end;
    try t.expectEqual(m.EvidenceState.malformed, (try late.judge()).state);
}

test "the reference's provenance names the topology by the digest the attempt froze" {
    var fixture: Fixture = .{ .arena = .init(t.allocator) };
    defer fixture.deinit();
    const a = fixture.arena.allocator();
    var s = try scenario(a, &fixture.slugs);
    try s.expectGap(b6.authentication_gap);
    // The chain link is checked against the collected digest, not against a
    // hash this verifier recomputed from a path the descriptor chose.
    try s.seal();
    s.raw_reference = blk: {
        var copy = s.reference;
        copy.reference.provenance.topology_sha256 = "0" ** 64;
        break :blk try json(a, copy);
    };
    try t.expectEqual(m.EvidenceState.malformed, (try s.judge()).state);
}

test "the unsigned topology must be the observation the binding was derived from" {
    var fixture: Fixture = .{ .arena = .init(t.allocator) };
    defer fixture.deinit();
    const a = fixture.arena.allocator();
    const Case = struct { name: []const u8, apply: *const fn (*Topology) void };
    const cases = [_]Case{
        .{ .name = "kind", .apply = &struct {
            fn go(x: *Topology) void {
                x.kind = "signed-host-topology";
            }
        }.go },
        .{ .name = "version", .apply = &struct {
            fn go(x: *Topology) void {
                x.version = 2;
            }
        }.go },
        .{ .name = "another boot", .apply = &struct {
            fn go(x: *Topology) void {
                x.boot_id = "another-boot";
            }
        }.go },
        .{ .name = "another procfs view", .apply = &struct {
            fn go(x: *Topology) void {
                x.procfs_ns = .{ .inode = 77 };
            }
        }.go },
        .{ .name = "inverted bracket", .apply = &struct {
            fn go(x: *Topology) void {
                x.begin_ns = observed_end + 1;
            }
        }.go },
        .{ .name = "another target thread", .apply = &struct {
            fn go(x: *Topology) void {
                x.target.tid = 102;
            }
        }.go },
        .{ .name = "another target incarnation", .apply = &struct {
            fn go(x: *Topology) void {
                x.target.start_ticks += 1;
            }
        }.go },
        .{ .name = "another collector thread", .apply = &struct {
            fn go(x: *Topology) void {
                x.collector.tgid = 301;
            }
        }.go },
        .{ .name = "collector namespaces disagree with the binding", .apply = &struct {
            fn go(x: *Topology) void {
                x.collector.namespaces.mnt = .{ .inode = 1 };
            }
        }.go },
        .{ .name = "the signed device is not the handle's", .apply = &struct {
            fn go(x: *Topology) void {
                x.reference_namespace.device = 0x1200;
            }
        }.go },
        .{ .name = "the signed inode is not the handle's", .apply = &struct {
            fn go(x: *Topology) void {
                x.reference_namespace.inode = user_inode + 1;
            }
        }.go },
        .{ .name = "no retained procfs text", .apply = &struct {
            fn go(x: *Topology) void {
                x.target.status = "";
            }
        }.go },
        .{ .name = "blank procfs root", .apply = &struct {
            fn go(x: *Topology) void {
                x.proc_root = "  ";
            }
        }.go },
    };
    for (cases) |case| {
        var s = try scenario(a, &fixture.slugs);
        try s.expectGap(b6.authentication_gap);
        case.apply(&s.topology);
        t.expectEqual(m.EvidenceState.malformed, (try s.judge()).state) catch |err| {
            std.debug.print("topology mutation not rejected: {s}\n", .{case.name});
            return err;
        };
    }
}

// ---------------------------------------------------------------------------
// the joins between the legs
// ---------------------------------------------------------------------------

test "the reference must be this attempt's, and the producer already states that rule" {
    var fixture: Fixture = .{ .arena = .init(t.allocator) };
    defer fixture.deinit();
    const a = fixture.arena.allocator();

    var run = try scenario(a, &fixture.slugs);
    run.binding.run_id = "ffffffffffffffffffffffffffffffff";
    run.collection.expected_binding.run_id = run.binding.run_id;
    try t.expectEqual(m.EvidenceState.mismatched, (try run.judge()).state);

    var attempt = try scenario(a, &fixture.slugs);
    attempt.binding.attempt_id = try std.fmt.allocPrint(a, "{s}/{s}/2", .{ f.run_id.slice(), attempt.manifest.attempt.row_id.slice() });
    attempt.collection.expected_binding.attempt_id = attempt.binding.attempt_id;
    try t.expectEqual(m.EvidenceState.mismatched, (try attempt.judge()).state);
}

test "an authenticated reference attests one task incarnation and no other" {
    var fixture: Fixture = .{ .arena = .init(t.allocator) };
    defer fixture.deinit();
    const a = fixture.arena.allocator();

    // The standing gap in its exact form: a reference acquired for the
    // original creator thread cannot attest a replacement incarnation, which
    // differs in every one of the five identity fields that can differ.
    const Case = struct { name: []const u8, apply: *const fn (*Identity) void };
    const cases = [_]Case{
        .{ .name = "another incarnation of the same thread", .apply = &struct {
            fn go(id: *Identity) void {
                id.start_ticks += 1;
            }
        }.go },
        .{ .name = "another thread", .apply = &struct {
            fn go(id: *Identity) void {
                id.tid = 102;
            }
        }.go },
        .{ .name = "another process", .apply = &struct {
            fn go(id: *Identity) void {
                id.tgid = 400;
            }
        }.go },
    };
    for (cases) |case| {
        var s = try scenario(a, &fixture.slugs);
        try s.expectGap(b6.authentication_gap);
        case.apply(&s.binding.subject);
        s.collection.expected_binding.subject = s.binding.subject;
        // The topology follows the binding, so the refusal is the binding
        // rule and not the topology's own consistency pass.
        s.topology.target.tgid = s.binding.subject.tgid;
        s.topology.target.tid = s.binding.subject.tid;
        s.topology.target.start_ticks = s.binding.subject.start_ticks;
        t.expectEqualStrings(b6.attestation_binding_gap, (try s.judge()).admission_gap.?) catch |err| {
            std.debug.print("binding mutation not refused: {s}\n", .{case.name});
            return err;
        };
    }

    // The attested window must cover the setup the attestation is about.
    var outside = try scenario(a, &fixture.slugs);
    outside.reference.reference.validity = .{ .begin_ns = exit_ns + 1, .end_ns = exit_ns + 2 };
    outside.reference.reference.observation = .{
        .begin_ns = exit_ns + 1,
        .end_ns = exit_ns + 1,
        .reference_source = narrative,
        .collector_topology = narrative,
        .target_topology = narrative,
    };
    outside.collection.now_ns = exit_ns + 1;
    outside.topology.begin_ns = exit_ns + 1;
    outside.topology.end_ns = exit_ns + 1;
    try outside.expectGap(b6.attestation_binding_gap);
}

test "the collector's two live reads of the handle must agree" {
    var fixture: Fixture = .{ .arena = .init(t.allocator) };
    defer fixture.deinit();
    const a = fixture.arena.allocator();
    var s = try scenario(a, &fixture.slugs);
    try s.expectGap(b6.authentication_gap);
    // The topology bracket saw a different user namespace for the same
    // thread than the ptrace-stopped read did: leg 2 is not correlated.
    s.topology.target.namespaces.user = .{ .inode = user_inode + 1 };
    try s.expectGap(b6.handle_correlation_gap);
}

test "a creator handle that is not the attested namespace correlates no membership" {
    var fixture: Fixture = .{ .arena = .init(t.allocator) };
    defer fixture.deinit();
    const a = fixture.arena.allocator();
    var s = try scenario(a, &fixture.slugs);
    try s.expectGap(b6.authentication_gap);
    // The creator thread is in some other user namespace. Both live reads
    // agree, the reference is internally sound, and the chain still
    // correlates nothing -- and nothing negative is claimed either, because
    // the reference it would be claimed against is not authenticated here.
    const rows = try a.dupe(Row, s.capture.interventions);
    rows[2].observation.?.user_ns.inode = 4026532100;
    s.capture.interventions = rows;
    s.topology.target.namespaces.user = .{ .inode = 4026532100 };
    try s.expectGap(b6.namespace_unmatched_gap);
}

// ---------------------------------------------------------------------------
// whose creator thread this is
// ---------------------------------------------------------------------------

test "a subject the arming record does not attribute has no armed identity to scope to" {
    var fixture: Fixture = .{ .arena = .init(t.allocator) };
    defer fixture.deinit();
    const a = fixture.arena.allocator();
    var s = try scenario(a, &fixture.slugs);
    s.subject_actor_id = "proxy-replacement";
    const seen = try s.judge();
    try t.expectEqual(m.EvidenceState.unverifiable, seen.state);
    try t.expectEqualStrings(b6.subject_unarmed_gap, seen.admission_gap.?);
}

test "a subject with no resolvable observed executable is refused with the binding gap" {
    var fixture: Fixture = .{ .arena = .init(t.allocator) };
    defer fixture.deinit();
    const a = fixture.arena.allocator();
    var s = try scenario(a, &fixture.slugs);
    try s.expectGap(b6.authentication_gap);
    const actors = try a.dupe(m.Actor, s.arming.actors);
    actors[0].executable = null;
    s.arming.actors = actors;
    try s.expectGap(b6.binary_binding_gap);

    // A hash read from anywhere but the actor's own live process image is not
    // that actor's executable, whatever it hashes to.
    var elsewhere = try scenario(a, &fixture.slugs);
    const others = try a.dupe(m.Actor, elsewhere.arming.actors);
    var observed = others[0].executable.?;
    observed.observed_from = "/proc/999/exe";
    others[0].executable = observed;
    elsewhere.arming.actors = others;
    try elsewhere.expectGap(b6.binary_binding_gap);
}

test "a creator thread the subject actor never had establishes nothing for it" {
    var fixture: Fixture = .{ .arena = .init(t.allocator) };
    defer fixture.deinit();
    const a = fixture.arena.allocator();
    const Case = struct { name: []const u8, apply: *const fn (*Scenario, []Row) void };
    const cases = [_]Case{
        .{ .name = "another boot", .apply = &struct {
            fn go(s: *Scenario, rows: []Row) void {
                rows[2].observation.?.identity.boot_id = "5f1b6c2e-0000-4000-8000-000000000002";
                s.capture.attempts = &.{.{ .identity = .{ .boot_id = "5f1b6c2e-0000-4000-8000-000000000002" } }};
                s.binding.boot_id = "5f1b6c2e-0000-4000-8000-000000000002";
                s.binding.subject.boot_id = s.binding.boot_id;
                s.binding.collector.identity.boot_id = s.binding.boot_id;
                s.collection.expected_binding = s.binding;
                s.topology.boot_id = s.binding.boot_id;
            }
        }.go },
        .{ .name = "another process", .apply = &struct {
            fn go(s: *Scenario, rows: []Row) void {
                rows[2].observation.?.identity.tgid = 400;
                s.capture.owned_pid = 400;
                s.capture.attempts = &.{.{ .identity = .{ .tgid = 400 } }};
                s.binding.subject.tgid = 400;
                s.collection.expected_binding.subject.tgid = 400;
                s.topology.target.tgid = 400;
            }
        }.go },
        .{ .name = "a thread the actor never had", .apply = &struct {
            fn go(s: *Scenario, rows: []Row) void {
                rows[2].observation.?.identity.tid = 150;
                rows[1].tid = 150;
                rows[2].tid = 150;
                rows[3].tid = 150;
                rows[4].tid = 150;
                rows[5].tid = 150;
                s.capture.attempts = &.{.{ .identity = .{ .tid = 150 } }};
                s.binding.subject.tid = 150;
                s.collection.expected_binding.subject.tid = 150;
                s.topology.target.tid = 150;
            }
        }.go },
    };
    for (cases) |case| {
        var s = try scenario(a, &fixture.slugs);
        const rows = try a.dupe(Row, s.capture.interventions);
        s.capture.interventions = rows;
        try s.expectGap(b6.authentication_gap);
        case.apply(&s, rows);
        t.expectEqualStrings(b6.subject_scope_gap, (try s.judge()).admission_gap.?) catch |err| {
            std.debug.print("scope mutation not refused: {s}\n", .{case.name});
            return err;
        };
    }
}

// ---------------------------------------------------------------------------
// bounds
// ---------------------------------------------------------------------------

test "each bounded window reports the bound it reached rather than judging a prefix" {
    var fixture: Fixture = .{ .arena = .init(t.allocator) };
    defer fixture.deinit();
    const a = fixture.arena.allocator();

    const Case = struct { index: usize, limit: usize };
    for ([_]Case{
        .{ .index = Scenario.capture_index, .limit = b6.capture_limit },
        .{ .index = Scenario.reference_index, .limit = b6.reference_limit },
        .{ .index = Scenario.context_index, .limit = b6.context_limit },
        .{ .index = Scenario.topology_index, .limit = b6.topology_limit },
    }) |case| {
        var big = try scenario(a, &fixture.slugs);
        const bytes = try a.alloc(u8, case.limit + 1);
        @memset(bytes, ' ');
        @memcpy(bytes[0..2], "{}");
        switch (case.index) {
            Scenario.capture_index => big.raw_capture = bytes,
            Scenario.reference_index => big.raw_reference = bytes,
            Scenario.context_index => big.raw_context = bytes,
            else => big.raw_topology = bytes,
        }
        try big.expectGap(b6.source_bound_gap);
    }

    // The descriptor's own window, reached through a descriptor the typed
    // builder cannot produce.
    var wide = try scenario(a, &fixture.slugs);
    const descriptor = try a.alloc(u8, b6.descriptor_limit + 1);
    @memset(descriptor, ' ');
    @memcpy(descriptor[0..2], "{}");
    wide.raw_descriptor = descriptor;
    try wide.expectGap(b6.source_bound_gap);

    // The gap a bound reports is not the gap an unauthenticated chain reports.
    try t.expect(!std.mem.eql(u8, b6.source_bound_gap, b6.authentication_gap));
}

test "the capture window covers the measured 64-worker startup" {
    var fixture: Fixture = .{ .arena = .init(t.allocator) };
    defer fixture.deinit();
    const a = fixture.arena.allocator();
    var s = try scenario(a, &fixture.slugs);
    // Parked-thread reads are the rows a wide startup adds, and they are the
    // diagnostics the verifier skips. Enough of them to exceed the measured
    // 64-worker capture, so the window is exercised at that scale rather than
    // asserted about.
    var wide: std.ArrayList(Observation) = .empty;
    var i: usize = 0;
    while (i < 2400) : (i += 1) try wide.append(a, .{ .identity = .{ .tid = @intCast(200 + i) } });
    s.capture.startup_inventory = wide.items;
    try s.seal();
    const bytes = s.artifacts[Scenario.capture_index].ref.bytes;
    try t.expect(bytes > b6.measured_capture_bytes_64);
    try t.expect(bytes < b6.capture_limit);
    try t.expectEqualStrings(b6.authentication_gap, (try s.outcome()).admission_gap.?);
}

test "a source that changes under the verifier is an evidence failure, not a pass" {
    var fixture: Fixture = .{ .arena = .init(t.allocator) };
    defer fixture.deinit();
    const a = fixture.arena.allocator();
    // Every source is read through the bounded reader, whose close is the
    // final identity check. A close that reports the artifact changed must
    // reach the verdict rather than being swallowed on the success path.
    const indices = [_]usize{
        Scenario.descriptor_index, Scenario.capture_index,
        Scenario.reference_index, Scenario.context_index,
        Scenario.topology_index,
    };
    for (indices) |index| {
        var s = try scenario(a, &fixture.slugs);
        try s.seal();
        const content = s.artifacts[index].content;
        const holder = try a.create(m.artifact_reader.TestSource);
        holder.* = .{ .content = content, .max_read = 29, .fail_close = true };
        s.artifacts[index].source = holder.source();
        s.artifacts[index].content = &.{};
        try t.expectEqual(m.EvidenceState.malformed, (try s.outcome()).state);
        holder.fail_close = false;
        try t.expectEqualStrings(b6.authentication_gap, (try s.outcome()).admission_gap.?);
        try t.expectEqual(holder.opens, holder.closes);
    }
}

test "the verifier reads past the diagnostics it does not judge" {
    var fixture: Fixture = .{ .arena = .init(t.allocator) };
    defer fixture.deinit();
    var s = try scenario(fixture.arena.allocator(), &fixture.slugs);
    // The parked-thread inventory, its bracketed enumeration and the whole
    // gate record may say anything at all: none of them is part of §6's chain
    // and none is read, reported or believed here.
    s.capture.inventory_complete = false;
    s.capture.gate.acknowledged = false;
    s.capture.gate.proxy_bound = false;
    s.capture.gate.@"error" = "proxy gate reported failure";
    s.capture.startup_inventory = &.{};
    const seen = try s.judge();
    try t.expectEqual(m.EvidenceState.unverifiable, seen.state);
    try t.expectEqualStrings(b6.authentication_gap, seen.admission_gap.?);
    try t.expectEqual(@as(u64, 0), seen.dropped + seen.outstanding);
}
