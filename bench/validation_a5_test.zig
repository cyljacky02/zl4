const std = @import("std");
const m = @import("validation_manifest.zig");
const f = m.fixtures;
const a5 = @import("validation_a5.zig");

const t = std.testing;

fn json(a: std.mem.Allocator, value: anytype) ![]const u8 {
    var w: std.Io.Writer.Allocating = .init(a);
    try m.writeJson(value, &w.writer);
    return w.written();
}

// ---------------------------------------------------------------------------
// the collector's own record shapes
// ---------------------------------------------------------------------------

const row_begin: u64 = 1_000_000_000;
const row_end: u64 = 11_000_000_000;
const proxy_deadline: u64 = 500_000_000;
const proxy_period: u64 = 50_000_000;

const Ns = struct { device: u64 = 66306, inode: u64 = 4026531836 };

const Identity = struct {
    boot_id: []const u8 = f.boot_id,
    procfs_ns: Ns = .{},
    tgid: u32,
    tid: u32,
    start_ticks: u64,
};

fn identity(tgid: u32, tid: u32) Identity {
    return .{ .tgid = tgid, .tid = tid, .start_ticks = 5000 + @as(u64, tid) };
}

const Assignment = struct {
    thread_id: []const u8,
    actor_id: []const u8,
    component_id: []const u8,
    identity: Identity,
    cpus: []const u32,
    role: []const u8,
    wire_id: ?[]const u8 = null,
};

const Health = struct {
    producer: []const u8,
    source: []const u8,
    deadline_ns: u64,
    period_ns: ?u64,
};

const Component = struct {
    component_id: []const u8,
    component: []const u8,
    actor_id: []const u8,
    threads: []const []const u8,
    health: Health,
};

const Plan = struct {
    begin_ns: u64 = row_begin,
    end_ns: u64 = row_end,
    assignments: []const Assignment,
    components: []const Component,
};

const Ref = struct { file: []const u8 = "events.jsonl", line: u64 = 1 };

/// A CPU interval exactly as `bench/collect/intervals.py` writes one. The
/// running and off-CPU shapes differ in which fields they carry, and both are
/// produced here rather than one normalized shape, so the parse under test
/// meets what the producer actually emits.
const CpuRow = struct {
    kind: []const u8 = "cpu-interval",
    begin_ns: u64,
    end_ns: u64,
    cpu: ?u32,
    state: []const u8 = "running",
    prev_state: ?[]const u8 = null,
    tid: u32,
    identity: ?Identity,
    thread_id: ?[]const u8,
    outside_assignment: ?bool,
    migration: bool = false,
    source_refs: []const Ref = &.{.{}},
};

const HealthRow = struct {
    kind: []const u8 = "health-interval",
    component_id: []const u8,
    component: []const u8,
    actor_id: []const u8,
    thread_id: []const u8,
    identity: Identity,
    begin_ns: u64,
    end_ns: u64,
    raw_begin_ns: u64,
    raw_end_ns: u64,
    state: []const u8,
    /// The collector carries its decoder's own explanation beside every
    /// statement. It is no part of the coverage judgment and the verifier must
    /// read past it; a fixture without it would not prove that.
    reason: []const u8 = "published-within-declared-deadline",
    producer_flags: u64 = 0,
    progress_begin: ?u64 = 1,
    progress_end: ?u64 = 2,
    deadline_ns: ?u64,
    counters: struct { errors: u64 = 0 } = .{},
    source_refs: []const Ref = &.{.{}},
};

fn lines(arena: std.mem.Allocator, rows: anytype) ![]const u8 {
    var out: std.ArrayList(u8) = .empty;
    for (rows) |row| {
        try out.appendSlice(arena, try json(arena, row));
        try out.append(arena, '\n');
    }
    return out.items;
}

// ---------------------------------------------------------------------------
// scenario
// ---------------------------------------------------------------------------

/// Two proxy threads and one collector thread, the roster the runner builds at
/// arming: one component per actor, owning every thread that actor has.
const Scenario = struct {
    arena: std.mem.Allocator,
    manifest: m.Manifest,
    run: m.Run,
    arming: m.Arming,
    artifacts: []m.ArtifactInput,
    plan: Plan,
    cpu: []const CpuRow,
    health: []const HealthRow,
    bundle: a5.Bundle,

    const plan_index = 1;
    const cpu_index = 2;
    const health_index = 3;
    const descriptor_index = 4;

    fn init(arena: std.mem.Allocator, slugs: []u8) !Scenario {
        var spec = f.spec(.zc4, 0);
        spec.required_evidence = try arena.dupe(m.EvidenceRequirement, &.{
            .{ .key = .a5_cpu_attribution, .subject_actor_id = "proxy", .producer_actor_id = "collector" },
            .{ .key = .a5_component_health, .subject_actor_id = "proxy", .producer_actor_id = "collector" },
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
        // The collector pins itself to the contract's collector CPU before it
        // arms, so the affinity it records for itself is that one CPU.
        actors[1].affinity_effective = "3";
        actors[1].identity = null;
        // The collector's own process is not a cohort binary and carries no
        // observed executable, which is why the binding below is required
        // exactly where the arming record states one.
        actors[1].executable = null;
        arming.actors = actors;
        var self: Scenario = .{
            .arena = arena,
            .manifest = manifest,
            .run = f.run(rows),
            .arming = arming,
            .artifacts = try arena.alloc(m.ArtifactInput, 5),
            .plan = .{ .assignments = &.{}, .components = &.{} },
            .cpu = &.{},
            .health = &.{},
            .bundle = undefined,
        };
        self.plan = .{
            .assignments = try arena.dupe(Assignment, &.{
                .{ .thread_id = "proxy:100", .actor_id = "proxy", .component_id = "proxy", .identity = identity(100, 100), .cpus = &.{0}, .role = "proxy" },
                .{ .thread_id = "proxy:101", .actor_id = "proxy", .component_id = "proxy", .identity = identity(100, 101), .cpus = &.{0}, .role = "proxy" },
                .{ .thread_id = "collector:300", .actor_id = "collector", .component_id = "collector", .identity = identity(300, 300), .cpus = &.{3}, .role = "collector" },
            }),
            .components = try arena.dupe(Component, &.{
                .{ .component_id = "proxy", .component = "proxy", .actor_id = "proxy", .threads = &.{ "proxy:100", "proxy:101" }, .health = .{ .producer = "proxy-live-journal", .source = "stream-archives/proxy", .deadline_ns = proxy_deadline, .period_ns = proxy_period } },
                .{ .component_id = "collector", .component = "collector", .actor_id = "collector", .threads = &.{"collector:300"}, .health = .{ .producer = "collector-sampler", .source = "collector-health-source.jsonl", .deadline_ns = 100_000_000, .period_ns = null } },
            }),
        };
        self.cpu = try cleanCpu(arena);
        self.health = try cleanHealth(arena);
        try self.seal();
        return self;
    }

    fn seal(self: *Scenario) !void {
        self.artifacts[0] = f.processArtifact(f.process_json);
        self.artifacts[plan_index] = source("raw/join-plan.json", try json(self.arena, self.plan), .none);
        self.artifacts[cpu_index] = source("raw/cpu-intervals.jsonl", try lines(self.arena, self.cpu), .monotonic);
        self.artifacts[health_index] = source("raw/health-intervals.jsonl", try lines(self.arena, self.health), .monotonic);
        self.bundle = .{
            .schema = a5.schema,
            .schema_version = 1,
            .attempt = self.manifest.attempt,
            .join_plan = self.artifacts[plan_index].ref,
            .cpu_intervals = self.artifacts[cpu_index].ref,
            .health_intervals = self.artifacts[health_index].ref,
        };
        try self.reseal();
    }

    fn reseal(self: *Scenario) !void {
        self.artifacts[descriptor_index] = f.artifactFrom("raw/a5-coverage.json", "collector", &.{"proxy"}, try json(self.arena, self.bundle), &.{ .a5_cpu_attribution, .a5_component_health }, .monotonic);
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

    fn input(self: *Scenario, key: m.EvidenceKey, subject: []const u8) !m.VerifyInput {
        return .{
            .key = key,
            .subject_actor_id = subject,
            .artifact = self.artifacts[descriptor_index],
            .assigned_identity = null,
            .context = try self.context(),
        };
    }

    fn cpuOutcome(self: *Scenario) !m.VerifyOutcome {
        return a5.verifyCpuAttribution(try self.input(.a5_cpu_attribution, "proxy"));
    }

    fn healthOutcome(self: *Scenario) !m.VerifyOutcome {
        return a5.verifyComponentHealth(try self.input(.a5_component_health, "proxy"));
    }
};

/// The row tiled end to end for both proxy threads and the collector's, split
/// so no thread's coverage is one record: a tiling test that never joins two
/// records cannot tell a tiling from a single span.
fn cleanCpu(arena: std.mem.Allocator) ![]const CpuRow {
    const middle = row_begin + (row_end - row_begin) / 2;
    return arena.dupe(CpuRow, &.{
        .{ .begin_ns = row_begin, .end_ns = middle, .cpu = 0, .tid = 100, .identity = identity(100, 100), .thread_id = "proxy:100", .outside_assignment = false },
        .{ .begin_ns = row_begin, .end_ns = middle, .cpu = 0, .tid = 101, .identity = identity(100, 101), .thread_id = "proxy:101", .outside_assignment = false },
        .{ .begin_ns = row_begin, .end_ns = row_end, .cpu = 3, .tid = 300, .identity = identity(300, 300), .thread_id = "collector:300", .outside_assignment = false },
        // The second half of each proxy thread is off-CPU: a bounded sleeping
        // state covers scheduling and names no CPU.
        .{ .begin_ns = middle, .end_ns = row_end, .cpu = null, .state = "sleeping", .prev_state = "S", .tid = 100, .identity = identity(100, 100), .thread_id = "proxy:100", .outside_assignment = false },
        .{ .begin_ns = middle, .end_ns = row_end, .cpu = null, .state = "sleeping", .prev_state = "S", .tid = 101, .identity = identity(100, 101), .thread_id = "proxy:101", .outside_assignment = false },
    });
}

fn healthRow(begin: u64, end: u64, state: []const u8) HealthRow {
    return .{
        .component_id = "proxy",
        .component = "proxy",
        .actor_id = "proxy",
        .thread_id = "proxy:101",
        .identity = identity(100, 101),
        .begin_ns = begin,
        .end_ns = end,
        .raw_begin_ns = begin,
        .raw_end_ns = end,
        .state = state,
        .deadline_ns = begin + proxy_deadline,
    };
}

/// The publication interval the fixture's producer keeps: inside the proxy's
/// precommitted deadline, so every clean interval is punctual on its own raw
/// pair, and short enough that the row takes many of them. A fixture whose
/// coverage is one span could not tell a tiling from a single statement.
const publication: u64 = 400_000_000;

/// Consecutive punctual publications covering the row, and the collector's own
/// component covering it too, so a subject-scoped judgment is distinguishable
/// from a file-wide one.
fn cleanHealth(arena: std.mem.Allocator) ![]const HealthRow {
    var rows: std.ArrayList(HealthRow) = .empty;
    var at = row_begin;
    while (at < row_end) : (at += publication) {
        try rows.append(arena, healthRow(at, @min(at + publication, row_end), "healthy"));
    }
    // The collector is judged against its own sampling period and no external
    // observation can bracket it (ADR-0027); its interval here is honestly
    // `unknown` and still covers the row.
    var collector = healthRow(row_begin, row_end, "unknown");
    collector.component_id = "collector";
    collector.component = "collector";
    collector.actor_id = "collector";
    collector.thread_id = "collector:300";
    collector.identity = identity(300, 300);
    collector.reason = "publication-deadline-exceeded";
    collector.deadline_ns = null;
    try rows.append(arena, collector);
    return rows.items;
}

fn scenario(arena: std.mem.Allocator, slugs: []u8) !Scenario {
    return Scenario.init(arena, slugs);
}

// ---------------------------------------------------------------------------
// storage bounds
// ---------------------------------------------------------------------------

test "borrowed storage is exactly what the module comment states" {
    try t.expectEqual(@as(usize, 16384), a5.descriptor_limit);
    try t.expectEqual(@as(usize, 262144), a5.plan_limit);
    try t.expectEqual(@as(usize, 8192), a5.line_limit);
    try t.expectEqual(@as(usize, 32768), a5.parse_scratch);
    try t.expectEqual(@as(usize, 512), a5.thread_table);
    try t.expectEqual(@as(usize, 8), a5.component_table);
    try t.expectEqual(@as(usize, 1024), a5.extent_table);
}

test "each bounded table reports the bound it actually reached" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var slugs: [64]u8 = undefined;
    var s = try scenario(a, &slugs);
    try t.expectEqual(m.EvidenceState.present, (try s.healthOutcome()).state);
    // More components for one subject than the component table covers. The
    // extent table is untouched, so a report of an extent overflow here would
    // be a gap string describing something that did not happen.
    // Each surplus component must own a declared thread, because `checkPlan`
    // refuses a component that owns none before the table is ever built. The
    // threads belong to auxiliary actors, so the proxy's own thread roster --
    // and with it `bindRoster` -- is untouched, and the only thing that
    // changes is how many components name the proxy as their actor.
    var components: std.ArrayList(Component) = .empty;
    var assignments: std.ArrayList(Assignment) = .empty;
    try components.appendSlice(a, s.plan.components);
    try assignments.appendSlice(a, s.plan.assignments);
    var i: u32 = 0;
    while (i <= a5.component_table) : (i += 1) {
        var extra = s.plan.components[0];
        extra.component_id = try std.fmt.allocPrint(a, "proxy-{d}", .{i});
        const thread = try std.fmt.allocPrint(a, "aux-{d}:{d}", .{ i, 900 + i });
        extra.threads = try a.dupe([]const u8, &.{thread});
        try components.append(a, extra);
        var assignment = s.plan.assignments[0];
        assignment.thread_id = thread;
        assignment.actor_id = try std.fmt.allocPrint(a, "aux-{d}", .{i});
        assignment.component_id = extra.component_id;
        assignment.identity = identity(400 + i, 900 + i);
        try assignments.append(a, assignment);
    }
    s.plan = .{ .assignments = assignments.items, .components = components.items };
    try s.seal();
    const outcome = try s.healthOutcome();
    try t.expectEqual(m.EvidenceState.unverifiable, outcome.state);
    try m.expectAdmissionGap(a5.component_bound_gap, outcome.admission_gap);
    try t.expect(!std.mem.eql(u8, a5.component_bound_gap.text, a5.extent_bound_gap.text));
}

// ---------------------------------------------------------------------------
// the positive admissions
// ---------------------------------------------------------------------------

test "a row tiled by every declared thread admits with no shortfall" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    var slugs: [64]u8 = undefined;
    var s = try scenario(arena.allocator(), &slugs);
    const outcome = try s.cpuOutcome();
    try t.expectEqual(m.EvidenceState.present, outcome.state);
    try t.expectEqual(@as(u64, 0), outcome.cpu_uncovered);
    try t.expectEqual(@as(u64, 0), outcome.cpu_violations);
}

test "a row covered by every declared component admits with no observed error" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    var slugs: [64]u8 = undefined;
    var s = try scenario(arena.allocator(), &slugs);
    const outcome = try s.healthOutcome();
    try t.expectEqual(m.EvidenceState.present, outcome.state);
    try t.expectEqual(@as(u64, 0), outcome.health_unhealthy);
}

test "health coverage is not assumed to arrive in order" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var slugs: [64]u8 = undefined;
    var s = try scenario(a, &slugs);
    const ordered = try s.healthOutcome();
    try t.expectEqual(m.EvidenceState.present, ordered.state);
    const shuffled = try a.dupe(HealthRow, s.health);
    const first = shuffled[0];
    shuffled[0] = shuffled[2];
    shuffled[2] = first;
    s.health = shuffled;
    try s.seal();
    const outcome = try s.healthOutcome();
    try t.expectEqual(m.EvidenceState.present, outcome.state);
    try t.expectEqual(@as(u64, 0), outcome.health_unhealthy);
}

// ---------------------------------------------------------------------------
// whole-row CPU attribution (§2)
// ---------------------------------------------------------------------------

test "a hole in one thread's timeline is a counted coverage shortfall" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var slugs: [64]u8 = undefined;
    var s = try scenario(a, &slugs);
    try t.expectEqual(@as(u64, 0), (try s.cpuOutcome()).cpu_uncovered);
    const rows = try a.dupe(CpuRow, s.cpu);
    // The running interval of `proxy:100` ends early, leaving the row's middle
    // attributed to nothing before its off-CPU tail picks up. The journal's
    // declared ordering is untouched, so only the tiling can reject this.
    rows[0].end_ns -= 1_000;
    s.cpu = rows;
    try s.seal();
    const outcome = try s.cpuOutcome();
    try t.expectEqual(m.EvidenceState.present, outcome.state);
    try t.expectEqual(@as(u64, 1), outcome.cpu_uncovered);
    try t.expectEqual(@as(u64, 0), outcome.cpu_violations);
}

test "a declared thread with no record at all owes the whole row" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var slugs: [64]u8 = undefined;
    var s = try scenario(a, &slugs);
    try t.expectEqual(@as(u64, 0), (try s.cpuOutcome()).cpu_uncovered);
    var kept: std.ArrayList(CpuRow) = .empty;
    for (s.cpu) |row| {
        if (row.thread_id) |label| if (std.mem.eql(u8, label, "proxy:101")) continue;
        try kept.append(a, row);
    }
    s.cpu = kept.items;
    try s.seal();
    const outcome = try s.cpuOutcome();
    try t.expectEqual(m.EvidenceState.present, outcome.state);
    try t.expectEqual(@as(u64, 1), outcome.cpu_uncovered);
}

test "a record placing a thread off its assignment is a row violation" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var slugs: [64]u8 = undefined;
    var s = try scenario(a, &slugs);
    try t.expectEqual(@as(u64, 0), (try s.cpuOutcome()).cpu_violations);
    const rows = try a.dupe(CpuRow, s.cpu);
    // The producer agrees with itself: it ran on CPU 2, which the plan does
    // not assign, and it says so. The verdict must come from the plan, so the
    // flag is set consistently here and contradicted in the next test.
    rows[0].cpu = 2;
    rows[0].outside_assignment = true;
    s.cpu = rows;
    try s.seal();
    const outcome = try s.cpuOutcome();
    try t.expectEqual(m.EvidenceState.present, outcome.state);
    try t.expectEqual(@as(u64, 1), outcome.cpu_violations);
    try t.expectEqual(@as(u64, 0), outcome.cpu_uncovered);
}

test "the producer's own assignment flag may not disagree with the plan" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var slugs: [64]u8 = undefined;
    var s = try scenario(a, &slugs);
    const rows = try a.dupe(CpuRow, s.cpu);
    // Same CPU as the case above, and the only difference is the flag: a
    // producer claiming CPU 2 was inside an assignment of {0} contradicts the
    // row it was joined over.
    rows[0].cpu = 2;
    rows[0].outside_assignment = false;
    s.cpu = rows;
    try s.seal();
    try t.expectEqual(m.EvidenceState.malformed, (try s.cpuOutcome()).state);
}

test "a migration inside the row is a violation even on an assigned CPU" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var slugs: [64]u8 = undefined;
    var s = try scenario(a, &slugs);
    const rows = try a.dupe(CpuRow, s.cpu);
    rows[0].migration = true;
    s.cpu = rows;
    try s.seal();
    const outcome = try s.cpuOutcome();
    try t.expectEqual(m.EvidenceState.present, outcome.state);
    try t.expectEqual(@as(u64, 1), outcome.cpu_violations);
}

test "an unresolved lifetime attributes to no thread and covers nothing" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var slugs: [64]u8 = undefined;
    var s = try scenario(a, &slugs);
    const rows = try a.dupe(CpuRow, s.cpu);
    rows[3].identity = null;
    rows[3].thread_id = null;
    rows[3].outside_assignment = null;
    s.cpu = rows;
    try s.seal();
    const outcome = try s.cpuOutcome();
    try t.expectEqual(m.EvidenceState.present, outcome.state);
    try t.expectEqual(@as(u64, 1), outcome.cpu_uncovered);
}

test "a record labelled with another thread's name contradicts the plan" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var slugs: [64]u8 = undefined;
    var s = try scenario(a, &slugs);
    const rows = try a.dupe(CpuRow, s.cpu);
    rows[0].thread_id = "proxy:101";
    s.cpu = rows;
    try s.seal();
    try t.expectEqual(m.EvidenceState.malformed, (try s.cpuOutcome()).state);
}

test "a CPU journal out of its declared order is refused, not tiled" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var slugs: [64]u8 = undefined;
    var s = try scenario(a, &slugs);
    const rows = try a.dupe(CpuRow, s.cpu);
    const first = rows[0];
    rows[0] = rows[3];
    rows[3] = first;
    s.cpu = rows;
    try s.seal();
    try t.expectEqual(m.EvidenceState.malformed, (try s.cpuOutcome()).state);
}

test "a record outside the declared row contradicts the plan it was joined over" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var slugs: [64]u8 = undefined;
    var s = try scenario(a, &slugs);
    const rows = try a.dupe(CpuRow, s.cpu);
    rows[0].begin_ns = row_begin - 1;
    s.cpu = rows;
    try s.seal();
    try t.expectEqual(m.EvidenceState.malformed, (try s.cpuOutcome()).state);
}

// ---------------------------------------------------------------------------
// the roster binding
// ---------------------------------------------------------------------------

test "a roster that drops a thread the actor had is refused" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var slugs: [64]u8 = undefined;
    var s = try scenario(a, &slugs);
    try t.expectEqual(m.EvidenceState.present, (try s.cpuOutcome()).state);
    // Drop `proxy:101` from both rosters and every record of it, so the
    // remaining evidence tiles the row perfectly for every thread the plan
    // still names. Only the arming record can catch this.
    var assignments: std.ArrayList(Assignment) = .empty;
    for (s.plan.assignments) |assignment| {
        if (std.mem.eql(u8, assignment.thread_id, "proxy:101")) continue;
        try assignments.append(a, assignment);
    }
    const components = try a.dupe(Component, s.plan.components);
    components[0].threads = &.{"proxy:100"};
    var cpu: std.ArrayList(CpuRow) = .empty;
    for (s.cpu) |row| {
        if (row.thread_id) |label| if (std.mem.eql(u8, label, "proxy:101")) continue;
        try cpu.append(a, row);
    }
    var health: std.ArrayList(HealthRow) = .empty;
    for (s.health) |row| {
        var kept = row;
        if (std.mem.eql(u8, row.thread_id, "proxy:101")) {
            kept.thread_id = "proxy:100";
            kept.identity = identity(100, 100);
        }
        try health.append(a, kept);
    }
    s.plan = .{ .assignments = assignments.items, .components = components };
    s.cpu = cpu.items;
    s.health = health.items;
    try s.seal();
    try t.expectEqual(m.EvidenceState.mismatched, (try s.cpuOutcome()).state);
    try t.expectEqual(m.EvidenceState.mismatched, (try s.healthOutcome()).state);
}

test "a declared assignment must be the affinity the collector recorded" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var slugs: [64]u8 = undefined;
    var s = try scenario(a, &slugs);
    // The attack this closes: the plan widens the assignment to cover a CPU
    // the actor was never permitted to run on, and a record lands on it. With
    // the assignment read only off the plan, the two agree and no violation is
    // raised -- which is the record §2 asks this key to catch.
    const widened = try a.dupe(Assignment, s.plan.assignments);
    for (widened) |*assignment| {
        if (std.mem.eql(u8, assignment.actor_id, "proxy")) assignment.cpus = &.{ 0, 2 };
    }
    const rows = try a.dupe(CpuRow, s.cpu);
    rows[0].cpu = 2;
    rows[0].outside_assignment = false;
    s.plan = .{ .assignments = widened, .components = s.plan.components };
    s.cpu = rows;
    try s.seal();
    try t.expectEqual(m.EvidenceState.mismatched, (try s.cpuOutcome()).state);
    // Positive control: the same widened plan, with the arming record
    // actually carrying that affinity, is a coherent row again -- and the
    // record on CPU 2 then raises no violation, which is exactly why the
    // arming record has to be the authority.
    const actors = try a.dupe(m.Actor, s.arming.actors);
    actors[0].affinity_effective = "0,2";
    s.arming.actors = actors;
    const allowed = try s.cpuOutcome();
    try t.expectEqual(m.EvidenceState.present, allowed.state);
    try t.expectEqual(@as(u64, 0), allowed.cpu_violations);
}

test "a declared assignment narrower than the recorded affinity is refused too" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var slugs: [64]u8 = undefined;
    var s = try scenario(a, &slugs);
    try t.expectEqual(m.EvidenceState.present, (try s.cpuOutcome()).state);
    // The actor could in fact run on two CPUs; declaring one would judge the
    // row against an isolation the host never enforced.
    const actors = try a.dupe(m.Actor, s.arming.actors);
    actors[0].affinity_effective = "0-1";
    s.arming.actors = actors;
    try t.expectEqual(m.EvidenceState.mismatched, (try s.cpuOutcome()).state);
}

test "a duplicated CPU in an assignment is a plan defect" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var slugs: [64]u8 = undefined;
    var s = try scenario(a, &slugs);
    const assignments = try a.dupe(Assignment, s.plan.assignments);
    // Left unchecked this would let a two-entry declaration match a one-CPU
    // affinity by count, which is what set equality rests on.
    assignments[0].cpus = &.{ 0, 0 };
    s.plan = .{ .assignments = assignments, .components = s.plan.components };
    try s.seal();
    try t.expectEqual(m.EvidenceState.malformed, (try s.cpuOutcome()).state);
}

test "a subject whose effective affinity was never recorded is refused" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var slugs: [64]u8 = undefined;
    var s = try scenario(a, &slugs);
    const actors = try a.dupe(m.Actor, s.arming.actors);
    actors[0].affinity_effective = null;
    s.arming.actors = actors;
    try t.expectEqual(m.EvidenceState.mismatched, (try s.cpuOutcome()).state);
}

test "a roster assembled on another boot cannot be joined onto this row" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var slugs: [64]u8 = undefined;
    var s = try scenario(a, &slugs);
    const assignments = try a.dupe(Assignment, s.plan.assignments);
    for (assignments) |*assignment| assignment.identity.boot_id = "5f1b6c2e-0000-4000-8000-000000000002";
    s.plan = .{ .assignments = assignments, .components = s.plan.components };
    // Every record still names the identity the roster declares, so the
    // journals and the plan agree with each other and disagree only with the
    // host the attempt was armed on.
    const cpu = try a.dupe(CpuRow, s.cpu);
    for (cpu) |*row| if (row.identity) |*id| {
        id.boot_id = "5f1b6c2e-0000-4000-8000-000000000002";
    };
    const health = try a.dupe(HealthRow, s.health);
    for (health) |*row| row.identity.boot_id = "5f1b6c2e-0000-4000-8000-000000000002";
    s.cpu = cpu;
    s.health = health;
    try s.seal();
    try t.expectEqual(m.EvidenceState.mismatched, (try s.cpuOutcome()).state);
}

test "a subject the arming record does not carry is refused" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var slugs: [64]u8 = undefined;
    var s = try scenario(a, &slugs);
    const outcome = a5.verifyCpuAttribution(try s.input(.a5_cpu_attribution, "gen0"));
    try t.expectEqual(m.EvidenceState.mismatched, outcome.state);
}

test "a subject with no declared component discharges no health obligation" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var slugs: [64]u8 = undefined;
    var s = try scenario(a, &slugs);
    try t.expectEqual(m.EvidenceState.present, (try s.healthOutcome()).state);
    // The proxy keeps its threads and its CPU coverage; only its component is
    // withdrawn, so the health question has no subject while the CPU one is
    // untouched.
    const components = try a.dupe(Component, s.plan.components);
    components[0].actor_id = "collector";
    const health = try a.dupe(HealthRow, s.health);
    for (health) |*row| row.actor_id = "collector";
    s.plan = .{ .assignments = s.plan.assignments, .components = components };
    s.health = health;
    try s.seal();
    const outcome = try s.healthOutcome();
    try t.expectEqual(m.EvidenceState.unverifiable, outcome.state);
    try m.expectAdmissionGap(a5.no_component_gap, outcome.admission_gap);
    try t.expectEqual(m.EvidenceState.present, (try s.cpuOutcome()).state);
}

// ---------------------------------------------------------------------------
// component health (§5)
// ---------------------------------------------------------------------------

test "an uncovered span of the row leaves that component's health unestablished" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var slugs: [64]u8 = undefined;
    var s = try scenario(a, &slugs);
    try t.expectEqual(m.EvidenceState.present, (try s.healthOutcome()).state);
    const health = try a.dupe(HealthRow, s.health);
    // The first publication's admitted extent ends early, so the span between
    // it and the next statement is covered by nothing. Its own publication
    // pair, its bound and its state are untouched, so the statement stays a
    // valid one and only the tiling can reject it.
    health[0].end_ns -= 1_000;
    s.health = health;
    try s.seal();
    const outcome = try s.healthOutcome();
    try t.expectEqual(m.EvidenceState.unverifiable, outcome.state);
    try m.expectAdmissionGap(a5.health_uncovered_gap, outcome.admission_gap);
}

test "an observed error is a counted complete negative, not a refusal" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var slugs: [64]u8 = undefined;
    var s = try scenario(a, &slugs);
    const health = try a.dupe(HealthRow, s.health);
    health[1].state = "unhealthy";
    health[1].reason = "unexpected-error-observed";
    health[1].deadline_ns = null;
    s.health = health;
    try s.seal();
    const outcome = try s.healthOutcome();
    try t.expectEqual(m.EvidenceState.present, outcome.state);
    try t.expectEqual(@as(u64, 1), outcome.health_unhealthy);
}

test "an unknown interval covers the row and is neither healthy nor a defect" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var slugs: [64]u8 = undefined;
    var s = try scenario(a, &slugs);
    const health = try a.dupe(HealthRow, s.health);
    health[1].state = "unknown";
    health[1].reason = "publication-deadline-exceeded";
    health[1].deadline_ns = null;
    s.health = health;
    try s.seal();
    const outcome = try s.healthOutcome();
    try t.expectEqual(m.EvidenceState.present, outcome.state);
    try t.expectEqual(@as(u64, 0), outcome.health_unhealthy);
}

test "a positive claim must name the bound the plan precommitted" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var slugs: [64]u8 = undefined;
    var s = try scenario(a, &slugs);
    try t.expectEqual(m.EvidenceState.present, (try s.healthOutcome()).state);
    const health = try a.dupe(HealthRow, s.health);
    // A deadline the statement chose for itself, loose enough to make its own
    // raw span punctual. Only the plan's value may set it.
    health[1].deadline_ns = health[1].raw_begin_ns + 10 * proxy_deadline;
    s.health = health;
    try s.seal();
    try t.expectEqual(m.EvidenceState.malformed, (try s.healthOutcome()).state);
}

test "a positive claim whose own raw span exceeds its bound is refused" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var slugs: [64]u8 = undefined;
    var s = try scenario(a, &slugs);
    try t.expectEqual(m.EvidenceState.present, (try s.healthOutcome()).state);
    const health = try a.dupe(HealthRow, s.health);
    // The publication pair is wider than the precommitted deadline, which is
    // the condition ADR-0027 requires to read `unknown` and never `healthy`.
    // The admitted extent, the component and the bound are untouched, so the
    // only thing that moved is the observation the positive claim rests on.
    try t.expectEqual(health[1].raw_begin_ns + proxy_deadline, health[1].deadline_ns.?);
    health[1].raw_end_ns = health[1].deadline_ns.? + 1;
    try t.expect(health[1].raw_end_ns >= health[1].end_ns);
    s.health = health;
    try s.seal();
    try t.expectEqual(m.EvidenceState.malformed, (try s.healthOutcome()).state);
    // The same widened pair, stated honestly, is admitted and claims nothing.
    health[1].state = "unknown";
    health[1].reason = "publication-deadline-exceeded";
    health[1].deadline_ns = null;
    try s.seal();
    const honest = try s.healthOutcome();
    try t.expectEqual(m.EvidenceState.present, honest.state);
    try t.expectEqual(@as(u64, 0), honest.health_unhealthy);
}

test "a statement naming a component the plan never declared is a fault" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var slugs: [64]u8 = undefined;
    var s = try scenario(a, &slugs);
    const health = try a.dupe(HealthRow, s.health);
    health[1].component_id = "backend0";
    s.health = health;
    try s.seal();
    try t.expectEqual(m.EvidenceState.malformed, (try s.healthOutcome()).state);
}

test "a statement naming a thread its component does not own is a fault" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var slugs: [64]u8 = undefined;
    var s = try scenario(a, &slugs);
    const health = try a.dupe(HealthRow, s.health);
    health[1].thread_id = "collector:300";
    health[1].identity = identity(300, 300);
    s.health = health;
    try s.seal();
    try t.expectEqual(m.EvidenceState.malformed, (try s.healthOutcome()).state);
}

test "a statement whose identity is not the one the plan assigned is a fault" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var slugs: [64]u8 = undefined;
    var s = try scenario(a, &slugs);
    const health = try a.dupe(HealthRow, s.health);
    health[1].identity.start_ticks += 1;
    s.health = health;
    try s.seal();
    try t.expectEqual(m.EvidenceState.malformed, (try s.healthOutcome()).state);
}

test "an admitted extent outside its own publication pair is a fault" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var slugs: [64]u8 = undefined;
    var s = try scenario(a, &slugs);
    const health = try a.dupe(HealthRow, s.health);
    health[1].raw_begin_ns += 1;
    s.health = health;
    try s.seal();
    try t.expectEqual(m.EvidenceState.malformed, (try s.healthOutcome()).state);
}

// ---------------------------------------------------------------------------
// the declared row itself
// ---------------------------------------------------------------------------

test "a component bound at or above the row could never be measured" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var slugs: [64]u8 = undefined;
    var s = try scenario(a, &slugs);
    const components = try a.dupe(Component, s.plan.components);
    components[0].health.deadline_ns = row_end - row_begin;
    components[0].health.period_ns = row_end - row_begin;
    s.plan = .{ .assignments = s.plan.assignments, .components = components };
    try s.seal();
    try t.expectEqual(m.EvidenceState.malformed, (try s.healthOutcome()).state);
    try t.expectEqual(m.EvidenceState.malformed, (try s.cpuOutcome()).state);
}

test "a cadence looser than the bound it must meet is a plan defect" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var slugs: [64]u8 = undefined;
    var s = try scenario(a, &slugs);
    const components = try a.dupe(Component, s.plan.components);
    components[0].health.period_ns = proxy_deadline + 1;
    s.plan = .{ .assignments = s.plan.assignments, .components = components };
    try s.seal();
    try t.expectEqual(m.EvidenceState.malformed, (try s.healthOutcome()).state);
}

test "a thread claimed by two components is a plan defect" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var slugs: [64]u8 = undefined;
    var s = try scenario(a, &slugs);
    const components = try a.dupe(Component, s.plan.components);
    components[1].threads = &.{ "collector:300", "proxy:101" };
    s.plan = .{ .assignments = s.plan.assignments, .components = components };
    try s.seal();
    try t.expectEqual(m.EvidenceState.malformed, (try s.cpuOutcome()).state);
}

test "a thread no component claims is a plan defect" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var slugs: [64]u8 = undefined;
    var s = try scenario(a, &slugs);
    const components = try a.dupe(Component, s.plan.components);
    components[0].threads = &.{"proxy:100"};
    s.plan = .{ .assignments = s.plan.assignments, .components = components };
    try s.seal();
    try t.expectEqual(m.EvidenceState.malformed, (try s.cpuOutcome()).state);
}

// ---------------------------------------------------------------------------
// provenance
// ---------------------------------------------------------------------------

test "a descriptor for another attempt is refused" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var slugs: [64]u8 = undefined;
    var s = try scenario(a, &slugs);
    s.bundle.attempt.attempt_no += 1;
    try s.reseal();
    try t.expectEqual(m.EvidenceState.mismatched, (try s.cpuOutcome()).state);
    try t.expectEqual(m.EvidenceState.mismatched, (try s.healthOutcome()).state);
}

test "a named source that claims a key of its own is refused" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var slugs: [64]u8 = undefined;
    var s = try scenario(a, &slugs);
    s.artifacts[Scenario.cpu_index].ref.evidence_keys = &.{.a5_cpu_attribution};
    s.bundle.cpu_intervals = s.artifacts[Scenario.cpu_index].ref;
    try s.reseal();
    try t.expectEqual(m.EvidenceState.mismatched, (try s.cpuOutcome()).state);
}

test "a descriptor written by the subject under test is refused" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var slugs: [64]u8 = undefined;
    var s = try scenario(a, &slugs);
    s.artifacts[Scenario.descriptor_index].ref.producer_actor_id = "proxy";
    try t.expectEqual(m.EvidenceState.mismatched, (try s.cpuOutcome()).state);
}

test "the CPU journal's clock domain is not interchangeable with the row's" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var slugs: [64]u8 = undefined;
    var s = try scenario(a, &slugs);
    s.artifacts[Scenario.cpu_index].ref.clock_domain = .boottime;
    s.bundle.cpu_intervals = s.artifacts[Scenario.cpu_index].ref;
    try s.reseal();
    try t.expectEqual(m.EvidenceState.mismatched, (try s.cpuOutcome()).state);
}

test "a subject running a cohort binary needs its retained binding" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var slugs: [64]u8 = undefined;
    var s = try scenario(a, &slugs);
    try t.expectEqual(m.EvidenceState.present, (try s.cpuOutcome()).state);
    const actors = try a.dupe(m.Actor, s.arming.actors);
    actors[0].executable.?.binary_role = "nonesuch";
    s.arming.actors = actors;
    const outcome = try s.cpuOutcome();
    try t.expectEqual(m.EvidenceState.unverifiable, outcome.state);
    try m.expectAdmissionGap(a5.binary_binding_gap, outcome.admission_gap);
}

test "both keys are registered and neither inherits the other's admission" {
    var found_cpu: ?m.Verifier = null;
    var found_health: ?m.Verifier = null;
    for (m.production_verifiers) |v| {
        if (v.key == .a5_cpu_attribution) found_cpu = v;
        if (v.key == .a5_component_health) found_health = v;
    }
    try t.expect(found_cpu != null and found_health != null);
    try t.expect(found_cpu.?.admits_present and found_health.?.admits_present);
    try t.expect(found_cpu.?.requires_context and found_health.?.requires_context);
    try t.expect(found_cpu.?.verify != found_health.?.verify);
}

