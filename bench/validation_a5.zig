//! A5: whole-row CPU attribution (§2) and component health (§5).
//!
//! The collector's descriptor names three raw artifacts inside the judged
//! attempt's collected inventory: the row it declared before the measurement
//! began (`join-plan.json`, carrying the window and both rosters) and the two
//! interval journals it joined over that window (`cpu-intervals.jsonl`,
//! `health-intervals.jsonl`). Admission streams both journals a line at a
//! time under a fixed line bound and **re-derives** coverage here. Neither
//! journal is materialized.
//!
//! Why the interval records and not the collector's own coverage verdict:
//! `bench/collect/intervals.py::join_request` already computes whole-row
//! coverage, and `bench/collect/joins.py::emit_joins` discards the row-wide
//! result after forwarding its health gaps. Persisting that verdict and
//! admitting it would be reading a producer's self-reported aggregate, which
//! this project's recorded review lessons name as a defect class. The
//! underlying records are already frozen raw artifacts, so the coverage
//! question is answered here from them.
//!
//! Two keys, two populations, and they are not interchangeable (ADR-0027).
//! `a5.cpu_attribution` is owed per **actor thread**: every entry of the
//! declared thread roster belonging to the subject actor owes running-CPU
//! evidence across the complete declared row, and a migration or a CPU
//! outside the thread's assignment invalidates the row. `a5.component_health`
//! is owed per **component**: a component with several threads owes one
//! health stream, a thread never owes one of its own, and the mapping is read
//! off the plan rather than inferred from the evidence.
//!
//! The row window and both rosters are taken from the plan the collector
//! published **before** the row began, never from the journals being judged.
//! A journal that names a component or a thread the plan does not declare is
//! a producer contradiction, not an ignored row.
//!
//! The rosters are bound to the arming record: every declared thread of the
//! subject actor must be a thread that actor actually had when the attempt
//! was armed, and every thread it had must be declared. A roster that
//! silently narrows -- dropping a thread and with it the obligation that
//! thread owed -- is refused rather than credited with covering what remains.
//! The boot identity on every declared task identity must be the host's, so a
//! roster assembled on another boot cannot be joined onto this row.
//!
//! The declared CPU assignment is bound there too, and for the same reason.
//! §2 requires the effective affinity to be recorded before the row and a
//! thread that ran outside its assignment to invalidate it, so the set a
//! violation is judged against may not be read off the same artifact whose
//! per-record CPU is being judged. `bench/collect/runner.py` pins each actor
//! to its declared CPU and then records the affinity it read back off the
//! live process; every declared thread's `cpus` must be exactly that recorded
//! set. A plan that widened an assignment to cover a CPU the actor was never
//! permitted to run on would otherwise excuse the very record §2 asks this
//! key to catch.
//!
//! What this does NOT establish, first: that any component was *healthy*.
//! `present` on `a5.component_health` means the declared components' health
//! statements cover the whole declared row, name only declared components and
//! threads, are self-consistent, and report no observed error. An interval
//! whose producer did not publish again inside its precommitted deadline is
//! honestly `unknown` (ADR-0027), and ADR-0027 records that a parked rr
//! generator's interval straddling the row's first instant is `unknown` by
//! construction. Counting `unknown` as a defect would convert a documented
//! expected condition into an evidence failure; counting it as health would
//! be the favourable reading pointed the other way. It is neither, so the
//! §5 per-request cluster-health verdict -- which is what "healthy and within
//! their declared CPU assignments for the cluster" is asked for -- is not
//! this key's to raise and is not raised here.
//!
//! What this does NOT establish, second: an independent observation of the
//! components. Every health statement replayed here is a producer's own
//! record of its own publication cadence, adapted by the collector's
//! decoders. The collector's own health is the one claim in the row that no
//! external evidence can contradict, because the sampler that would supply
//! the bracket is the thing being judged (ADR-0027). What is caught here is a
//! roster that does not cover the row, a producer that contradicts the plan
//! or itself, and an observed error.
//!
//! What this does NOT establish, third: the per-request obligations. §5 owes
//! health and CPU covering **each request** in addition to the whole row, and
//! `bench/collect/validation.py::validate_requests` enforces that separately
//! and independently downstream. The row window is the wider domain of the
//! two by construction -- the runner admits a request as a measurement sample
//! only when it lies wholly inside the window (ADR-0026) -- so a positive
//! reading here owes at least as much as the request union owes, and still
//! says nothing about any individual request.
//!
//! What this does NOT establish, fourth: that the scheduler trace saw
//! everything. The CPU journal is what `bench/collect/intervals.py` could
//! reconstruct from the perf records it decoded; its own transport-loss,
//! hotplug-boundary and ambiguity findings land in `gaps.jsonl`, which is a
//! different artifact with no typed verifier. A complete tiling here is a
//! statement that the records present tile the row, not that no record was
//! lost before they were written.
//!
//! Retained duplication, deliberate: the coverage tiling below restates the
//! `cover` helper in `bench/collect/intervals.py::join_request`, and the
//! roster/row checks restate part of `emit_joins`'s plan gate. Those are the
//! collector's own consumers, computed before these artifacts were frozen and
//! not published in them; a verifier that read their conclusions would be
//! reading a self-reported aggregate. So the rules are reimplemented here
//! under a bound. This is a drift risk and is recorded as one in
//! `bench/EVIDENCE.md`, beside the `validation_trace.zig` and
//! `validation_live.zig` entries of the same class.
//!
//! Borrowed storage, measured rather than estimated and asserted in
//! `bench/validation_a5_test.zig`: one 16,384-byte descriptor window, one
//! 262,144-byte plan window, one 8,192-byte line window, one 32,768-byte line
//! parse scratch, and, from the bounded arena, one 512-entry thread cursor
//! table, one 8-entry component table, and, per subject component, one
//! 1,024-entry extent table.
const std = @import("std");
const m = @import("validation_manifest.zig");

/// The collector's descriptor. Bounded, so the parser's arena is bounded.
pub const descriptor_limit = 16384;
/// `join-plan.json`: the row window plus one assignment per thread of every
/// actor and one component per actor. The contract's widest row declares ten
/// slow readers and sixteen victims alongside the proxy and the collector.
pub const plan_limit = 262144;
/// One interval record. The widest is a CPU row carrying its identity and the
/// source references of a switch pair, its lifetime brackets and its wakeups.
pub const line_limit = 8192;
/// Borrowed scratch for one line's typed parse. Bounded, never heap.
pub const parse_scratch = 32768;
/// Declared threads of one subject actor the bounded cursor table covers. A
/// roster larger than this is reported with a stated gap, never judged over a
/// silently truncated prefix of the obligation.
pub const thread_table = 512;
/// Declared components **of one subject actor** -- not of the row. The roster
/// `bench/collect/runner.py` builds gives each actor exactly one, so the table
/// is sized so a roster that gave a subject several would still be judged
/// rather than refused. A subject that exceeds it is reported as itself and
/// never judged over a truncated prefix of its components.
pub const component_table = 8;
/// Merged coverage extents held per component. A ten-second row at the
/// tightest cadence any component may be handed publishes a few hundred
/// statements; a component that exceeds this is reported with a stated gap.
pub const extent_table = 1024;

pub const schema = "zl4-a5-coverage";
pub const cpu_kind = "cpu-interval";
pub const health_kind = "health-interval";

pub const binary_binding_gap: m.AdmissionGap = .{ .text = "no retained actor-to-observed-binary binding for the judged A5 subject (arming.actors.executable absent, unresolved or contradicted)", .class = .unestablished };
pub const thread_bound_gap: m.AdmissionGap = .{ .text = "the subject actor declares more threads than the bounded coverage table covers", .class = .analyzer_limit };
pub const component_bound_gap: m.AdmissionGap = .{ .text = "the subject actor declares more components than the bounded coverage table covers", .class = .analyzer_limit };
pub const extent_bound_gap: m.AdmissionGap = .{ .text = "a declared component publishes more health extents than the bounded coverage table covers", .class = .analyzer_limit };
pub const health_uncovered_gap: m.AdmissionGap = .{ .text = "a declared component's health statements do not cover the whole declared row, so its health over the uncovered span is unestablished", .class = .unestablished };
pub const no_component_gap: m.AdmissionGap = .{ .text = "the declared component roster gives the subject actor no component, so no health obligation is stated for it", .class = .unestablished };

/// The collector's A5 descriptor. It asserts nothing about coverage; the two
/// journals it names are replayed and the coverage re-derived.
pub const Bundle = struct {
    schema: []const u8,
    schema_version: u32,
    attempt: m.AttemptId,
    /// The row the collector declared before the measurement began.
    join_plan: m.ArtifactRef,
    /// The per-thread scheduling records and the per-component health
    /// statements joined over that row.
    cpu_intervals: m.ArtifactRef,
    health_intervals: m.ArtifactRef,
};

const Error = error{Malformed};
/// The CPU pass can also reach its one stated bound. The two passes carry
/// separate error sets rather than one shared set: a single set left each
/// pass with a dead branch for a variant it cannot raise, so a later change
/// that raised the wrong variant would compile into that branch instead of
/// failing loudly -- which is exactly how the mislabelled component-overflow
/// gap this review round found got there.
const CpuError = error{ Malformed, UnboundedThreads };
/// The health pass can reach either of its two, and they are different faults:
/// too many components declared for one subject, or too many merged extents
/// inside one of them.
const HealthError = error{ Malformed, UnboundedComponents, UnboundedExtents };

// ---------------------------------------------------------------------------
// the declared row
// ---------------------------------------------------------------------------

/// The procfs view a task identity was read through. Two tasks with equal
/// numeric identity in different procfs namespaces are different tasks.
const ProcfsNs = struct {
    device: u64,
    inode: u64,
};

/// The five canonical task-identity fields, exactly as
/// `bench/collect/actor_health.py::IDENTITY_FIELDS` fixes them. A sixth field
/// would compare unequal to anything the collector builds and is refused by
/// `joins.validate_plan` at arming; this is the consumer side of the same
/// closed set.
const Identity = struct {
    boot_id: []const u8,
    procfs_ns: ProcfsNs,
    tgid: u32,
    tid: u32,
    start_ticks: u64,

    fn eql(self: Identity, other: Identity) bool {
        return std.mem.eql(u8, self.boot_id, other.boot_id) and
            self.procfs_ns.device == other.procfs_ns.device and
            self.procfs_ns.inode == other.procfs_ns.inode and
            self.tgid == other.tgid and self.tid == other.tid and
            self.start_ticks == other.start_ticks;
    }
};

const Assignment = struct {
    thread_id: []const u8,
    actor_id: []const u8,
    component_id: []const u8,
    identity: Identity,
    cpus: []const u32,
    role: []const u8,
    wire_id: ?[]const u8,

    fn assigned(self: Assignment, cpu: u32) bool {
        for (self.cpus) |c| if (c == cpu) return true;
        return false;
    }
};

/// The one producer a component's kind may name as the authority on its
/// health, the source it publishes into, and the precommitted responsiveness
/// bound it is judged against. Declared before the row and read here; the
/// plan gate in `bench/collect/joins.py::validate_plan` is what enforces the
/// kind-to-producer binding, and this verifier checks the values it depends on
/// rather than restating that table.
const HealthDecl = struct {
    producer: []const u8,
    source: []const u8,
    deadline_ns: u64,
    /// The cadence a wire producer is handed. The collector alone has none:
    /// its sampler keeps its own period (ADR-0027, ADR-0028).
    period_ns: ?u64,
};

const ComponentDecl = struct {
    component_id: []const u8,
    component: []const u8,
    actor_id: []const u8,
    threads: []const []const u8,
    health: HealthDecl,
};

const RowPlan = struct {
    begin_ns: u64,
    end_ns: u64,
    assignments: []const Assignment,
    components: []const ComponentDecl,
};

// ---------------------------------------------------------------------------
// the joined interval records
// ---------------------------------------------------------------------------

/// A CPU interval as `bench/collect/intervals.py::_cpu_intervals` emits it.
///
/// `ignore_unknown_fields` is on for both record types below, and only for
/// them. The rosters above are parsed closed, because a field the plan does
/// not declare is a plan defect. A record, by contrast, carries per-producer
/// diagnostic fields that are no part of the coverage judgment -- a health
/// statement's `reason`, `producer_flags` and raw publication pair among them
/// -- and the two health decoders do not carry the same ones. Every field this
/// verifier judges on is named here and is required; nothing unnamed is read.
const CpuRow = struct {
    kind: []const u8,
    begin_ns: u64,
    end_ns: u64,
    /// Null on an off-CPU interval: a bounded sleeping or runnable state
    /// covers scheduling and implies no CPU assignment while running.
    cpu: ?u32,
    state: []const u8,
    tid: u32,
    /// Null when the lifetime could not be resolved. Such a record attributes
    /// to no declared thread and covers nothing.
    identity: ?Identity,
    thread_id: ?[]const u8,
    outside_assignment: ?bool,
    migration: bool = false,
    source_refs: []const std.json.Value,
};

/// A health statement as `bench/collect/intervals.py::health_intervals`
/// normalizes it. `begin_ns`/`end_ns` are the admitted extent; the raw pair is
/// the two publications it was derived from, and punctuality is judged on the
/// raw pair so that an interval clipped by the row boundary cannot earn a
/// positive claim by having been cut short.
const HealthRow = struct {
    kind: []const u8,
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
    deadline_ns: ?u64,
    source_refs: []const std.json.Value,
};

fn parseLine(comptime T: type, scratch: []u8, line: []const u8) Error!T {
    var fba = std.heap.FixedBufferAllocator.init(scratch);
    return std.json.parseFromSliceLeaky(T, fba.allocator(), line, .{ .ignore_unknown_fields = true }) catch return error.Malformed;
}

// ---------------------------------------------------------------------------
// bounded coverage
// ---------------------------------------------------------------------------

/// One declared thread's running-state cursor over the row.
///
/// The tiling is a single forward pass because `cpu_intervals` sorts its whole
/// output by `begin_ns` before writing it, and this verifier requires that
/// ordering: a journal that is not non-decreasing is `malformed` rather than
/// judged under an assumption it does not meet.
const ThreadCover = struct {
    assignment: Assignment,
    cursor: u64,
    /// Spans of the declared row no record of this thread covers.
    uncovered: u64 = 0,
    /// Records placing the thread on a CPU outside its assignment, or
    /// migrating between CPUs inside the row.
    violations: u64 = 0,
};

const Extent = struct { begin: u64, end: u64 };

/// One declared component's merged health coverage.
///
/// `health_intervals` preserves its input order and does not sort, and the two
/// decoders write into one file, so no ordering may be assumed here. The
/// extents are merged on insert instead, under a stated bound.
const ComponentCover = struct {
    decl: ComponentDecl,
    extents: []Extent,
    len: usize = 0,
    /// Intervals across which the producer observed an unexpected error.
    unhealthy: u64 = 0,

    fn add(self: *ComponentCover, begin: u64, end: u64) HealthError!void {
        var lo = begin;
        var hi = end;
        var i: usize = 0;
        while (i < self.len) {
            const item = self.extents[i];
            if (item.end < lo or item.begin > hi) {
                i += 1;
                continue;
            }
            lo = @min(lo, item.begin);
            hi = @max(hi, item.end);
            self.extents[i] = self.extents[self.len - 1];
            self.len -= 1;
        }
        if (self.len == self.extents.len) return error.UnboundedExtents;
        self.extents[self.len] = .{ .begin = lo, .end = hi };
        self.len += 1;
    }

    /// Spans of `[begin, end)` no merged extent covers.
    fn uncovered(self: ComponentCover, begin: u64, end: u64) u64 {
        var cursor = begin;
        var missing: u64 = 0;
        while (cursor < end) {
            var next: ?Extent = null;
            for (self.extents[0..self.len]) |item| {
                if (item.end <= cursor) continue;
                if (next == null or item.begin < next.?.begin) next = item;
            }
            const item = next orelse {
                missing += 1;
                break;
            };
            if (item.begin > cursor) missing += 1;
            cursor = @max(cursor, item.end);
        }
        return missing;
    }
};

// ---------------------------------------------------------------------------
// provenance
// ---------------------------------------------------------------------------

/// The arming record's entry for `actor_id`, or null.
fn actor(arming: m.Arming, actor_id: []const u8) ?m.Actor {
    var found: ?m.Actor = null;
    for (arming.actors) |a| if (std.mem.eql(u8, a.actor_id, actor_id)) {
        if (found != null) return null;
        found = a;
    };
    return found;
}

/// A source named by the descriptor: the collector's own record, retained
/// without claiming any key. Only the descriptor claims a key, exactly as A3's
/// descriptor does over the two FIN exports and A6's over the archive.
fn sourceRole(ref: m.ArtifactRef, producer: []const u8, domain: m.ClockDomain) bool {
    return ref.clock_domain == domain and ref.role == .evidence and
        ref.evidence_keys.len == 0 and ref.subject_actor_ids.len == 1 and
        std.mem.eql(u8, ref.subject_actor_ids[0], "collector") and
        std.mem.eql(u8, ref.producer_actor_id, producer);
}

/// The kernel-style CPU list `bench/collect/attempt_store.py::affinity_text`
/// writes -- sorted ranges joined by commas -- read back as a set and compared
/// with a declared assignment. True only on exact set equality, so neither a
/// widened nor a narrowed declaration passes for the affinity that was
/// actually enforced. `cpus` is required to be duplicate-free by `checkPlan`,
/// which is what makes counting sufficient for equality.
fn affinityMatches(text: []const u8, cpus: []const u32) bool {
    var listed: usize = 0;
    var items = std.mem.splitScalar(u8, text, ',');
    while (items.next()) |item| {
        if (item.len == 0) return false;
        const dash = std.mem.indexOfScalar(u8, item, '-');
        const low = std.fmt.parseInt(u32, if (dash) |d| item[0..d] else item, 10) catch return false;
        const high = std.fmt.parseInt(u32, if (dash) |d| item[d + 1 ..] else item, 10) catch return false;
        if (low > high) return false;
        var cpu = low;
        while (true) : (cpu += 1) {
            var found = false;
            for (cpus) |c| found = found or c == cpu;
            // Counted before the membership verdict is returned, so a range
            // wider than the declaration exits here rather than walking it.
            listed += 1;
            if (!found or listed > cpus.len) return false;
            if (cpu == high) break;
        }
    }
    return listed == cpus.len;
}

/// Every declared task identity was read on this host's boot, through one
/// procfs view, and names a thread the subject actor actually had at arming;
/// and every thread it had is declared. Both directions are required: a
/// roster that drops a thread drops the obligation that thread owed. Each
/// declared CPU assignment must be the affinity the collector recorded off
/// that actor's own live process, so the set a row violation is judged
/// against is not read off the artifact being judged.
fn bindRoster(arming: m.Arming, subject: m.Actor, plan: RowPlan) bool {
    const pid = subject.pid orelse return false;
    const affinity = subject.affinity_effective orelse return false;
    var view: ?ProcfsNs = null;
    var declared: u64 = 0;
    for (plan.assignments) |assignment| {
        if (!std.mem.eql(u8, assignment.actor_id, subject.actor_id)) continue;
        declared += 1;
        if (!affinityMatches(affinity, assignment.cpus)) return false;
        if (!std.mem.eql(u8, assignment.identity.boot_id, arming.host.boot_id)) return false;
        if (assignment.identity.tgid != pid) return false;
        var owned = false;
        for (subject.tids) |tid| owned = owned or tid == assignment.identity.tid;
        if (!owned) return false;
        if (view) |seen| {
            if (seen.device != assignment.identity.procfs_ns.device or
                seen.inode != assignment.identity.procfs_ns.inode) return false;
        } else view = assignment.identity.procfs_ns;
    }
    if (declared != subject.tids.len) return false;
    // Every thread the actor had must be declared exactly once. The count
    // above establishes that only together with this: two assignments naming
    // one tid would otherwise balance a thread that was never declared.
    for (subject.tids) |tid| {
        var seen: u64 = 0;
        for (plan.assignments) |assignment| {
            if (!std.mem.eql(u8, assignment.actor_id, subject.actor_id)) continue;
            if (assignment.identity.tid == tid) seen += 1;
        }
        if (seen != 1) return false;
    }
    return declared != 0;
}

/// Every declared component names an actor the arming record carries, owns
/// only declared threads, and agrees with the thread roster about which
/// component owns each thread. The plan gate checked this at arming; it is
/// re-derived here rather than assumed, because the plan is an input to this
/// verifier and not a trusted conclusion of it.
fn checkPlan(plan: RowPlan) bool {
    if (plan.begin_ns >= plan.end_ns) return false;
    for (plan.assignments, 0..) |assignment, i| {
        if (assignment.cpus.len == 0) return false;
        // Duplicate-free, which is what lets `affinityMatches` decide set
        // equality by counting.
        for (assignment.cpus, 0..) |cpu, k| {
            for (assignment.cpus[0..k]) |prior| if (prior == cpu) return false;
        }
        if (!std.mem.eql(u8, assignment.identity.boot_id, plan.assignments[0].identity.boot_id)) return false;
        for (plan.assignments[0..i]) |prior| {
            if (std.mem.eql(u8, prior.thread_id, assignment.thread_id)) return false;
            if (prior.identity.eql(assignment.identity)) return false;
        }
        var owner: u64 = 0;
        for (plan.components) |component| {
            for (component.threads) |thread| if (std.mem.eql(u8, thread, assignment.thread_id)) {
                owner += 1;
                if (!std.mem.eql(u8, component.component_id, assignment.component_id)) return false;
            };
        }
        if (owner != 1) return false;
    }
    for (plan.components, 0..) |component, i| {
        if (component.threads.len == 0 or component.health.deadline_ns == 0) return false;
        // The bound a component is judged against must be shorter than the
        // row: one at or above it lets a single pair of publications span the
        // whole row and read punctual.
        if (component.health.deadline_ns >= plan.end_ns - plan.begin_ns) return false;
        if (component.health.period_ns) |period| {
            if (period == 0 or period > component.health.deadline_ns) return false;
        }
        for (plan.components[0..i]) |prior| {
            if (std.mem.eql(u8, prior.component_id, component.component_id)) return false;
        }
        for (component.threads, 0..) |thread, j| {
            for (component.threads[0..j]) |prior| if (std.mem.eql(u8, prior, thread)) return false;
            var found = false;
            for (plan.assignments) |assignment| {
                if (std.mem.eql(u8, assignment.thread_id, thread)) found = true;
            }
            if (!found) return false;
        }
    }
    return true;
}

// ---------------------------------------------------------------------------
// admission
// ---------------------------------------------------------------------------

const Opened = struct {
    bundle: Bundle,
    plan: RowPlan,
    subject: m.Actor,
};

/// Resolve the descriptor, its three sources and the declared row, and bind
/// the subject actor. Shared by both keys: neither inherits the other's
/// admission, but both stand on exactly the same provenance.
fn open(input: m.VerifyInput, arena: std.mem.Allocator) union(enum) { refused: m.VerifyOutcome, opened: Opened } {
    const context = input.context orelse return .{ .refused = .{ .state = .unverifiable, .admission_gap = m.context_gap } };
    var reader = input.artifact.open() catch return .{ .refused = .{ .state = .malformed } };
    var buffer: [descriptor_limit]u8 = undefined;
    const bytes = blk: {
        defer reader.close() catch {};
        break :blk m.artifact_reader.bounded(&reader, &buffer) catch return .{ .refused = .{ .state = .malformed } };
    };
    const bundle = m.parseStrictLeaky(Bundle, arena, bytes, schema) catch return .{ .refused = .{ .state = .malformed } };
    if (!bundle.attempt.eql(context.manifest.attempt)) return .{ .refused = .{ .state = .mismatched } };

    const subject = actor(context.arming, input.subject_actor_id) orelse return .{ .refused = .{ .state = .mismatched } };
    // The descriptor is the collector's; a producer under test does not write
    // the file that pairs its own evidence.
    const collector = actor(context.arming, input.artifact.ref.producer_actor_id) orelse return .{ .refused = .{ .state = .mismatched } };
    if (!std.mem.eql(u8, collector.role, "collector")) return .{ .refused = .{ .state = .mismatched } };
    const refs = [_]m.ArtifactRef{ bundle.join_plan, bundle.cpu_intervals, bundle.health_intervals };
    // The declared row carries no timestamps of its own beyond the window it
    // fixes, and is collected with no clock domain; the two journals are
    // CLOCK_MONOTONIC records joined over it.
    const domains = [_]m.ClockDomain{ .none, .monotonic, .monotonic };
    for (refs, domains, 0..) |ref, domain, i| {
        if (!sourceRole(ref, collector.actor_id, domain)) return .{ .refused = .{ .state = .mismatched } };
        if (std.mem.eql(u8, ref.path, input.artifact.ref.path)) return .{ .refused = .{ .state = .mismatched } };
        for (refs[0..i]) |prior| if (std.mem.eql(u8, prior.path, ref.path)) return .{ .refused = .{ .state = .mismatched } };
    }

    // What actually executed, for every subject that runs a cohort binary.
    // The collector's own process is not a cohort binary and carries none, so
    // the binding is required exactly where the arming record states one.
    if (subject.executable != null) {
        _ = m.resolveExecutable(context.arming, subject) orelse
            return .{ .refused = .{ .state = .unverifiable, .admission_gap = binary_binding_gap } };
    }

    const plan_input = context.resolve(bundle.join_plan) catch return .{ .refused = .{ .state = .mismatched } };
    var plan_reader = plan_input.open() catch return .{ .refused = .{ .state = .malformed } };
    const plan_buffer = arena.alloc(u8, plan_limit) catch return .{ .refused = .{ .state = .malformed } };
    const plan_bytes = blk: {
        defer plan_reader.close() catch {};
        break :blk m.artifact_reader.bounded(&plan_reader, plan_buffer) catch return .{ .refused = .{ .state = .malformed } };
    };
    const plan = std.json.parseFromSliceLeaky(RowPlan, arena, plan_bytes, .{}) catch return .{ .refused = .{ .state = .malformed } };
    if (!checkPlan(plan)) return .{ .refused = .{ .state = .malformed } };
    if (!bindRoster(context.arming, subject, plan)) return .{ .refused = .{ .state = .mismatched } };
    return .{ .opened = .{ .bundle = bundle, .plan = plan, .subject = subject } };
}

/// Tile the declared row from the subject's own scheduling records.
fn coverCpu(arena: std.mem.Allocator, source: m.ArtifactInput, plan: RowPlan, subject: []const u8) CpuError!struct { uncovered: u64, violations: u64 } {
    var threads: std.ArrayList(ThreadCover) = .empty;
    for (plan.assignments) |assignment| {
        if (!std.mem.eql(u8, assignment.actor_id, subject)) continue;
        if (threads.items.len == thread_table) return error.UnboundedThreads;
        threads.append(arena, .{ .assignment = assignment, .cursor = plan.begin_ns }) catch return error.Malformed;
    }
    var reader = source.open() catch return error.Malformed;
    // Closed explicitly on the way out, never only by `defer`: the reader's
    // own final identity check runs at close, so a journal that changed under
    // the verifier is reported there and nowhere else.
    errdefer reader.close() catch {};
    var lines: m.artifact_reader.Lines = .{ .reader = &reader };
    var buffer: [line_limit]u8 = undefined;
    var scratch: [parse_scratch]u8 = undefined;
    var previous: u64 = 0;
    while (lines.next(&buffer) catch return error.Malformed) |line| {
        if (line.len == 0) continue;
        const row = try parseLine(CpuRow, &scratch, line);
        if (!std.mem.eql(u8, row.kind, cpu_kind)) return error.Malformed;
        if (row.begin_ns >= row.end_ns) return error.Malformed;
        // Every record was clipped to the declared row when it was written; one
        // outside it is the journal and the plan contradicting each other.
        if (row.begin_ns < plan.begin_ns or row.end_ns > plan.end_ns) return error.Malformed;
        if (row.begin_ns < previous) return error.Malformed;
        previous = row.begin_ns;
        const identity = row.identity orelse continue;
        if (identity.tid != row.tid) return error.Malformed;
        for (threads.items) |*thread| {
            if (!identity.eql(thread.assignment.identity)) continue;
            // The record's own thread label, where it carries one, must be the
            // label the plan gives the identity it resolved to.
            if (row.thread_id) |label| {
                if (!std.mem.eql(u8, label, thread.assignment.thread_id)) return error.Malformed;
            } else return error.Malformed;
            if (row.source_refs.len == 0) return error.Malformed;
            // Running on a CPU the thread was not assigned, or migrating
            // between CPUs inside the row, invalidates the row (§2/B3). The
            // judgment is re-derived from the record's own CPU against the
            // plan's assignment rather than taken from the flag the producer
            // wrote beside it; the flag must then agree.
            if (row.cpu) |cpu| {
                const outside = !thread.assignment.assigned(cpu);
                if (row.outside_assignment) |stated| {
                    if (stated != outside) return error.Malformed;
                } else return error.Malformed;
                if (outside or row.migration) thread.violations += 1;
            } else if (row.migration) thread.violations += 1;
            if (row.begin_ns > thread.cursor) thread.uncovered += 1;
            thread.cursor = @max(thread.cursor, row.end_ns);
        }
    }
    reader.close() catch return error.Malformed;
    var uncovered: u64 = 0;
    var violations: u64 = 0;
    for (threads.items) |thread| {
        uncovered += thread.uncovered + @as(u64, if (thread.cursor < plan.end_ns) 1 else 0);
        violations += thread.violations;
    }
    return .{ .uncovered = uncovered, .violations = violations };
}

/// Tile the declared row from each declared component's health statements.
fn coverHealth(arena: std.mem.Allocator, source: m.ArtifactInput, plan: RowPlan, subject: []const u8) HealthError!struct { uncovered: u64, unhealthy: u64, components: u64 } {
    var components: std.ArrayList(ComponentCover) = .empty;
    for (plan.components) |decl| {
        if (!std.mem.eql(u8, decl.actor_id, subject)) continue;
        if (components.items.len == component_table) return error.UnboundedComponents;
        const extents = arena.alloc(Extent, extent_table) catch return error.Malformed;
        components.append(arena, .{ .decl = decl, .extents = extents }) catch return error.Malformed;
    }
    if (components.items.len == 0) return .{ .uncovered = 0, .unhealthy = 0, .components = 0 };
    var reader = source.open() catch return error.Malformed;
    // As in `coverCpu`: the close is a check, not only a release.
    errdefer reader.close() catch {};
    var lines: m.artifact_reader.Lines = .{ .reader = &reader };
    var buffer: [line_limit]u8 = undefined;
    var scratch: [parse_scratch]u8 = undefined;
    var unhealthy: u64 = 0;
    while (lines.next(&buffer) catch return error.Malformed) |line| {
        if (line.len == 0) continue;
        const row = try parseLine(HealthRow, &scratch, line);
        if (!std.mem.eql(u8, row.kind, health_kind)) return error.Malformed;
        if (row.begin_ns >= row.end_ns or row.source_refs.len == 0) return error.Malformed;
        if (row.begin_ns < plan.begin_ns or row.end_ns > plan.end_ns) return error.Malformed;
        // The admitted extent must lie inside the publication pair it was
        // derived from.
        if (row.raw_begin_ns > row.begin_ns or row.raw_end_ns < row.end_ns) return error.Malformed;
        const healthy = std.mem.eql(u8, row.state, "healthy");
        const bad = std.mem.eql(u8, row.state, "unhealthy");
        if (!healthy and !bad and !std.mem.eql(u8, row.state, "unknown")) return error.Malformed;
        // A statement must name a component the plan declared and a thread
        // that component owns, with the identity the plan assigned that
        // thread. An unrecognised statement is a fault, never an ignored one:
        // dropping it would leave the component uncovered and the fact of the
        // statement unrecorded.
        var decl: ?ComponentDecl = null;
        for (plan.components) |candidate| {
            if (std.mem.eql(u8, candidate.component_id, row.component_id)) decl = candidate;
        }
        const declared = decl orelse return error.Malformed;
        if (!std.mem.eql(u8, declared.component, row.component)) return error.Malformed;
        if (!std.mem.eql(u8, declared.actor_id, row.actor_id)) return error.Malformed;
        var owns = false;
        for (declared.threads) |thread| owns = owns or std.mem.eql(u8, thread, row.thread_id);
        if (!owns) return error.Malformed;
        var bound = false;
        for (plan.assignments) |assignment| {
            if (!std.mem.eql(u8, assignment.thread_id, row.thread_id)) continue;
            if (!assignment.identity.eql(row.identity)) return error.Malformed;
            bound = true;
        }
        if (!bound) return error.Malformed;
        // A positive claim is an observation that the producer returned to its
        // publication point inside the bound the plan precommitted, measured
        // on the raw pair. The deadline it names must be that bound, applied
        // to the raw span it actually observed -- not a number the statement
        // chose for itself.
        if (healthy) {
            const deadline = row.deadline_ns orelse return error.Malformed;
            if (deadline != row.raw_begin_ns + declared.health.deadline_ns) return error.Malformed;
            if (row.raw_end_ns > deadline) return error.Malformed;
        }
        for (components.items) |*component| {
            if (!std.mem.eql(u8, component.decl.component_id, row.component_id)) continue;
            if (bad) {
                component.unhealthy += 1;
                unhealthy += 1;
            }
            try component.add(row.begin_ns, row.end_ns);
        }
    }
    reader.close() catch return error.Malformed;
    var uncovered: u64 = 0;
    for (components.items) |component| uncovered += component.uncovered(plan.begin_ns, plan.end_ns);
    return .{ .uncovered = uncovered, .unhealthy = unhealthy, .components = components.items.len };
}

/// §2: the actual running CPU of every actor thread, for the whole row.
pub fn verifyCpuAttribution(input: m.VerifyInput) m.VerifyOutcome {
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    const opened = switch (open(input, arena.allocator())) {
        .refused => |outcome| return outcome,
        .opened => |value| value,
    };
    const source = input.context.?.resolve(opened.bundle.cpu_intervals) catch return .{ .state = .mismatched };
    const seen = coverCpu(arena.allocator(), source, opened.plan, opened.subject.actor_id) catch |err| switch (err) {
        error.UnboundedThreads => return .{ .state = .unverifiable, .admission_gap = thread_bound_gap },
        error.Malformed => return .{ .state = .malformed },
    };
    // Both are complete negatives: the records are there, they tile what they
    // tile, and they say the row's attribution fell short. §8 classes an
    // incomplete per-thread attribution and a migration `invalid`, so they are
    // admitted with their counts rather than withheld.
    return .{ .state = .present, .cpu_uncovered = seen.uncovered, .cpu_violations = seen.violations };
}

/// §5: component health covering the declared row.
pub fn verifyComponentHealth(input: m.VerifyInput) m.VerifyOutcome {
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    const opened = switch (open(input, arena.allocator())) {
        .refused => |outcome| return outcome,
        .opened => |value| value,
    };
    const source = input.context.?.resolve(opened.bundle.health_intervals) catch return .{ .state = .mismatched };
    const seen = coverHealth(arena.allocator(), source, opened.plan, opened.subject.actor_id) catch |err| switch (err) {
        error.UnboundedComponents => return .{ .state = .unverifiable, .admission_gap = component_bound_gap },
        error.UnboundedExtents => return .{ .state = .unverifiable, .admission_gap = extent_bound_gap },
        error.Malformed => return .{ .state = .malformed },
    };
    // A subject with no declared component owes no health stream and cannot
    // discharge one either: the roster, not this verifier, decides which
    // actors are components, and a silent pass would be an admission over an
    // obligation nobody stated.
    if (seen.components == 0) return .{ .state = .unverifiable, .admission_gap = no_component_gap };
    // Missing component-health evidence stays unestablished (ADR-0027); an
    // observed error is a complete negative and stays invalid.
    if (seen.uncovered != 0) return .{ .state = .unverifiable, .admission_gap = health_uncovered_gap };
    return .{ .state = .present, .health_unhealthy = seen.unhealthy };
}

test {
    _ = @import("validation_a5_test.zig");
}
