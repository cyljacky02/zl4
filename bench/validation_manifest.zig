//! Issue 77 validation foundation (Step 2B, A7): canonical identities,
//! immutable artifact schemas, the versioned reason registry and the
//! per-attempt classifier.
//!
//! This module is portable and allocation-explicit. It knows nothing about
//! files; `validation_store.zig` owns durability. It records attempts and
//! their supersession provenance only: it never chooses an effective attempt,
//! computes a median or a comparison, and it cannot express a product
//! decision. Only A8 payload verification has a production verifier here;
//! every other required-evidence key is reserved and can only be absent or
//! unverifiable until a typed verifier lands with its producer.

const std = @import("std");
const builtin = @import("builtin");

pub const SCHEMA_RUN = "zl4-validation-run";
pub const SCHEMA_MANIFEST = "zl4-validation-attempt-manifest";
pub const SCHEMA_ARMING = "zl4-validation-attempt-arming";
pub const SCHEMA_MILESTONE = "zl4-validation-attempt-milestone";
pub const SCHEMA_RESULT = "zl4-validation-attempt-result";
pub const SCHEMA_VERSION: u32 = 1;
pub const REASON_REGISTRY_VERSION: u32 = 1;
/// Domain separator of the authoritative row-spec digest. Readers recompute
/// `SHA-256(ROW_SPEC_DOMAIN || canonical_json(row_spec))`.
pub const ROW_SPEC_DOMAIN = "zl4.issue77.row-spec.v1\x00";
/// The only value the result artifact can carry. A7 derives no product verdict.
pub const PRODUCT_DECISION = "not-derived-by-a7";
pub const SCOPE = [_][]const u8{ "local", "loopback" };
pub const ANALYZER_NAME = "zl4-validation-classifier";
pub const ANALYZER_VERSION: u32 = 1;

// ---------------------------------------------------------------------------
// fixed-width lowercase hex text
// ---------------------------------------------------------------------------

fn isLowerHex(text: []const u8) bool {
    for (text) |c| switch (c) {
        '0'...'9', 'a'...'f' => {},
        else => return false,
    };
    return true;
}

/// Exactly `n` lowercase hexadecimal digits, serialized as a JSON string.
pub fn Hex(comptime n: usize) type {
    return struct {
        bytes: [n]u8,
        const Self = @This();
        pub fn parse(text: []const u8) !Self {
            if (text.len != n or !isLowerHex(text)) return error.InvalidHex;
            var self: Self = undefined;
            @memcpy(&self.bytes, text);
            return self;
        }
        pub fn fromBytes(raw: *const [n / 2]u8) Self {
            var self: Self = undefined;
            const digits = "0123456789abcdef";
            for (raw, 0..) |b, i| {
                self.bytes[2 * i] = digits[b >> 4];
                self.bytes[2 * i + 1] = digits[b & 0xf];
            }
            return self;
        }
        pub fn slice(self: *const Self) []const u8 {
            return &self.bytes;
        }
        pub fn eql(a: Self, b: Self) bool {
            return std.mem.eql(u8, &a.bytes, &b.bytes);
        }
        pub fn jsonStringify(self: Self, jws: anytype) !void {
            try jws.write(@as([]const u8, &self.bytes));
        }
        pub fn jsonParse(allocator: std.mem.Allocator, source: anytype, options: std.json.ParseOptions) !Self {
            const text = try std.json.innerParse([]const u8, allocator, source, options);
            return parse(text) catch error.UnexpectedToken;
        }
    };
}

pub const RunIdHex = Hex(32);
pub const Sha256Hex = Hex(64);
pub const CommitHex = Hex(40);

pub fn sha256Hex(bytes: []const u8) Sha256Hex {
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(bytes, &digest, .{});
    return Sha256Hex.fromBytes(&digest);
}

// ---------------------------------------------------------------------------
// canonical row specification and identities
// ---------------------------------------------------------------------------

pub const Family = enum { safety, memlock, perf, teardown, rollback };
/// Why the row exists. Two rows that differ only here are not interchangeable.
pub const Comparison = enum { none, slot_three_way, off_layout_two_way, zc_effect, memlock_matrix, safety_rounds };
pub const Role = enum { standalone, candidate, baseline, bracket_first, bracket_last };
pub const Workload = enum { rr64, rr16k, rr32k, rr64k, rr128k, paced, mixed, churn, bulk, fin, rst, timeout, exhaustion, silent_peer, rollback };
pub const Contender = enum {
    off4,
    off8,
    zc4,
    zc8,
    /// The compiled slot layout: the only precommitted compile-time
    /// difference between contender binaries of one run cohort.
    pub fn slots(self: Contender) u8 {
        return switch (self) {
            .off4, .zc4 => 4,
            .off8, .zc8 => 8,
        };
    }
    pub fn zerocopy(self: Contender) bool {
        return switch (self) {
            .off4, .off8 => false,
            .zc4, .zc8 => true,
        };
    }
};
pub const ThresholdSemantics = enum { not_applicable, shape_declared, control_keeps_label, variant_32k };
pub const ZcOpcode = enum { none, send_zc, sendmsg_zc };
pub const MemlockCase = enum { none, constrained, provisioned, calibration };

/// Runtime configuration. Zero-copy enablement and threshold are runtime
/// row/config semantics reconciled against the captured effective config,
/// never a binary-cohort exception.
pub const Config = struct {
    workers: u32,
    buffers: u32,
    buffer_size: u32,
    recv_high: u32,
    zerocopy: bool,
    zerocopy_min: u32,
    recv_bundle: bool,
    drain_timeout_ms: u32,
    idle_timeout_s: u32,
    sq_entries: u32,
    so_sndbuf: ?u32,
    so_rcvbuf: ?u32,
};

pub const Placement = struct { proxy_cpu: u8, backend_cpu: u8, generator_cpu: u8, collector_cpu: u8 };

pub const Memlock = struct {
    case: MemlockCase,
    soft_bytes: ?u64,
    hard_bytes: ?u64,
    expect_positive_refusal: bool,
    opcode: ZcOpcode,
};

pub const Schedule = struct {
    round_index: u8,
    round_order: []const Contender,
    lead_allocation: []const u8,
    position_in_round: u8,
};

pub const Shape = struct {
    workload: Workload,
    size_bytes: u32,
    connections: u32,
    slow_readers: u32,
    victims: u32,
    victim_generators: u32,
    backend_listeners: u32,
    warmup_s: u32,
    duration_s: u32,
    victim_window_s: ?u32,
    min_first_exchanges: u32,
    min_steady_exchanges: u32,
    rotation_rule: []const u8,
};

pub const ToolConstraint = struct { role: []const u8, name: []const u8, version_constraint: []const u8 };

/// Required-evidence keys. Only `a8_payload_verification` has a production
/// verifier in this slice; the others are reserved.
pub const EvidenceKey = enum {
    a8_payload_verification,
    a1_opcode_identity,
    a2_charged_pages,
    a4_transition_refcount,
    a5_cpu_attribution,
    a5_component_health,
    a6_hardstop_history,
    b6_creator_attestation,
    b7_kernel_source_identity,

    /// Keys whose evidence is a timeline that must join on CLOCK_MONOTONIC.
    pub fn timingDependent(self: EvidenceKey) bool {
        return switch (self) {
            .a2_charged_pages, .a4_transition_refcount, .a5_cpu_attribution, .a5_component_health, .a6_hardstop_history => true,
            .a8_payload_verification, .a1_opcode_identity, .b6_creator_attestation, .b7_kernel_source_identity => false,
        };
    }
};

/// Everything that forbids reusing one measurement for another row. The
/// digest over its canonical serialization is the row's authority.
pub const RowSpec = struct {
    family: Family,
    comparison: Comparison,
    comparison_set: u16,
    role: Role,
    shape: Shape,
    contender: Contender,
    threshold_semantics: ThresholdSemantics,
    config: Config,
    placement: Placement,
    memlock: Memlock,
    kernel_cell: []const u8,
    schedule: Schedule,
    required_evidence: []const EvidenceKey,
    required_tools: []const ToolConstraint,
};

/// Canonical JSON: declared field order, no whitespace, enums as tag
/// strings, exact integers, `null` for absent optionals.
pub fn canonicalJson(value: anytype, buffer: []u8) ![]const u8 {
    var writer = std.Io.Writer.fixed(buffer);
    std.json.Stringify.value(value, .{}, &writer) catch |err| switch (err) {
        error.WriteFailed => return error.CanonicalBufferTooSmall,
    };
    return writer.buffered();
}

pub fn rowSpecDigest(spec: RowSpec) !Sha256Hex {
    var buffer: [16384]u8 = undefined;
    const json = try canonicalJson(spec, &buffer);
    var hasher = std.crypto.hash.sha2.Sha256.init(.{});
    hasher.update(ROW_SPEC_DOMAIN);
    hasher.update(json);
    var digest: [32]u8 = undefined;
    hasher.final(&digest);
    return Sha256Hex.fromBytes(&digest);
}

/// `r<6-digit ordinal>-<16 hex of digest>`: authoritative, filesystem-safe.
pub const RowId = struct {
    bytes: [24]u8,
    pub fn make(row_ordinal: u32, digest: Sha256Hex) !RowId {
        if (row_ordinal > 999_999) return error.RowOrdinalTooLarge;
        var id: RowId = undefined;
        _ = try std.fmt.bufPrint(&id.bytes, "r{d:0>6}-{s}", .{ row_ordinal, digest.bytes[0..16] });
        return id;
    }
    pub fn parse(text: []const u8) !RowId {
        if (text.len != 24 or text[0] != 'r' or text[7] != '-') return error.InvalidRowId;
        for (text[1..7]) |c| if (c < '0' or c > '9') return error.InvalidRowId;
        if (!isLowerHex(text[8..])) return error.InvalidRowId;
        var id: RowId = undefined;
        @memcpy(&id.bytes, text);
        return id;
    }
    pub fn ordinal(self: RowId) u32 {
        return std.fmt.parseInt(u32, self.bytes[1..7], 10) catch unreachable;
    }
    pub fn slice(self: *const RowId) []const u8 {
        return &self.bytes;
    }
    pub fn eql(a: RowId, b: RowId) bool {
        return std.mem.eql(u8, &a.bytes, &b.bytes);
    }
    pub fn jsonStringify(self: RowId, jws: anytype) !void {
        try jws.write(@as([]const u8, &self.bytes));
    }
    pub fn jsonParse(allocator: std.mem.Allocator, source: anytype, options: std.json.ParseOptions) !RowId {
        const text = try std.json.innerParse([]const u8, allocator, source, options);
        return parse(text) catch error.UnexpectedToken;
    }
};

/// Diagnostic only. Never parsed, never a key; collisions are irrelevant.
pub fn rowSlug(spec: RowSpec, buffer: []u8) []const u8 {
    return std.fmt.bufPrint(buffer, "{s}.{s}.{s}.{s}.r{d}", .{
        @tagName(spec.family), @tagName(spec.shape.workload), @tagName(spec.contender), spec.kernel_cell, spec.schedule.round_index,
    }) catch buffer[0..0];
}

pub const AttemptId = struct {
    run_id: RunIdHex,
    row_id: RowId,
    attempt_no: u32,
    pub fn eql(a: AttemptId, b: AttemptId) bool {
        return a.run_id.eql(b.run_id) and a.row_id.eql(b.row_id) and a.attempt_no == b.attempt_no;
    }
    /// `<run_id>/<row_id>/<attempt_no>` for humans and paths.
    pub fn render(self: AttemptId, buffer: []u8) ![]const u8 {
        return std.fmt.bufPrint(buffer, "{s}/{s}/{d}", .{ self.run_id.slice(), self.row_id.slice(), self.attempt_no });
    }
};

// ---------------------------------------------------------------------------
// run declaration and cohort
// ---------------------------------------------------------------------------

/// One run binds one source/toolchain/build cohort. Every binary in every
/// attempt reconciles to it except for `experimental_zc_slots`, which must
/// equal the row's contender layout.
pub const Cohort = struct {
    source_commit: CommitHex,
    dirty: bool,
    zig_version: []const u8,
    /// Evidence build capacity is a cohort setting, identical across contenders.
    evidence_events: u32,
    /// Name of the single allowed compile-time contender delta. Fixed.
    contender_build_delta: []const u8 = CONTENDER_BUILD_DELTA,
};
pub const CONTENDER_BUILD_DELTA = "experimental_zc_slots";

pub const KernelCell = struct {
    key: []const u8,
    declared_upstream_tag: []const u8,
    expected_sendmsg_zc_charged: bool,
};

pub const RowEntry = struct {
    row_ordinal: u32,
    row_id: RowId,
    row_spec_sha256: Sha256Hex,
    row_slug: []const u8,
    row_spec: RowSpec,
};

pub const Run = struct {
    schema: []const u8 = SCHEMA_RUN,
    schema_version: u32 = SCHEMA_VERSION,
    reason_registry_version: u32 = REASON_REGISTRY_VERSION,
    run_id: RunIdHex,
    cohort: Cohort,
    kernel_cells: []const KernelCell,
    rows: []const RowEntry,
};

/// Derive the authoritative row entries for a plan. Ordinals are dense and
/// follow the plan order; duplicate specifications are refused.
pub fn declareRows(allocator: std.mem.Allocator, specs: []const RowSpec, slug_storage: []u8) ![]RowEntry {
    const rows = try allocator.alloc(RowEntry, specs.len);
    errdefer allocator.free(rows);
    var slug_used: usize = 0;
    for (specs, 0..) |spec, i| {
        const digest = try rowSpecDigest(spec);
        for (rows[0..i]) |prior| if (prior.row_spec_sha256.eql(digest)) return error.DuplicateRowSpec;
        const slug = rowSlug(spec, slug_storage[slug_used..]);
        slug_used += slug.len;
        rows[i] = .{
            .row_ordinal = @intCast(i),
            .row_id = try RowId.make(@intCast(i), digest),
            .row_spec_sha256 = digest,
            .row_slug = slug,
            .row_spec = spec,
        };
    }
    return rows;
}

/// A reader recomputes every digest; a run whose rows do not match their
/// own specification is rejected.
pub fn verifyRun(run: Run) !void {
    if (!std.mem.eql(u8, run.schema, SCHEMA_RUN)) return error.WrongSchema;
    if (run.schema_version != SCHEMA_VERSION) return error.UnsupportedSchemaVersion;
    if (run.reason_registry_version != REASON_REGISTRY_VERSION) return error.UnsupportedReasonRegistry;
    if (!std.mem.eql(u8, run.cohort.contender_build_delta, CONTENDER_BUILD_DELTA)) return error.UnknownContenderBuildDelta;
    for (run.rows, 0..) |row, i| {
        if (row.row_ordinal != i) return error.RowOrdinalNotDense;
        const digest = try rowSpecDigest(row.row_spec);
        if (!digest.eql(row.row_spec_sha256)) return error.RowSpecDigestMismatch;
        if (!row.row_id.eql(try RowId.make(row.row_ordinal, digest))) return error.RowIdMismatch;
        var known = false;
        for (run.kernel_cells) |cell| known = known or std.mem.eql(u8, cell.key, row.row_spec.kernel_cell);
        if (!known) return error.UnknownKernelCell;
        if (row.row_spec.config.zerocopy != row.row_spec.contender.zerocopy()) return error.ContenderConfigInconsistent;
    }
}

// ---------------------------------------------------------------------------
// attempt manifest, arming, milestones
// ---------------------------------------------------------------------------

pub const IdentityKind = enum { payload_run_id, proxy_process_run_id, collector_instance };
pub const IdentityOrigin = enum { assigned, observed };

/// An actor's invocation identity. Assigned identities (A8 `payload-run-id`)
/// are known before start and live in the manifest; observed identities
/// (proxy `process.json` `run_id`) exist only after spawn.
pub const ActorIdentity = struct {
    actor_id: []const u8,
    role: []const u8,
    kind: IdentityKind,
    origin: IdentityOrigin,
    value: []const u8,
};

pub const Manifest = struct {
    schema: []const u8 = SCHEMA_MANIFEST,
    schema_version: u32 = SCHEMA_VERSION,
    reason_registry_version: u32 = REASON_REGISTRY_VERSION,
    attempt: AttemptId,
    row_ordinal: u32,
    row_spec_sha256: Sha256Hex,
    row_spec: RowSpec,
    supersedes_attempt_no: ?u32,
    supersession_reason: ?ReasonCode,
    /// Only `origin == .assigned` entries may appear here.
    assigned_identities: []const ActorIdentity,
};

pub fn verifyManifest(manifest: Manifest, run: Run) !void {
    if (!std.mem.eql(u8, manifest.schema, SCHEMA_MANIFEST)) return error.WrongSchema;
    if (manifest.schema_version != SCHEMA_VERSION) return error.UnsupportedSchemaVersion;
    if (!manifest.attempt.run_id.eql(run.run_id)) return error.RunIdMismatch;
    if (manifest.attempt.attempt_no == 0) return error.AttemptNumberZero;
    if (manifest.row_ordinal >= run.rows.len) return error.UnknownRow;
    const row = run.rows[manifest.row_ordinal];
    const digest = try rowSpecDigest(manifest.row_spec);
    if (!digest.eql(manifest.row_spec_sha256) or !digest.eql(row.row_spec_sha256)) return error.RowSpecDigestMismatch;
    if (!manifest.attempt.row_id.eql(row.row_id)) return error.RowIdMismatch;
    if ((manifest.supersedes_attempt_no == null) != (manifest.supersession_reason == null)) return error.SupersessionIncomplete;
    if (manifest.supersedes_attempt_no) |prior| {
        if (prior + 1 != manifest.attempt.attempt_no) return error.SupersessionNotAdjacent;
    } else if (manifest.attempt.attempt_no != 1) return error.SupersessionIncomplete;
    for (manifest.assigned_identities) |identity| if (identity.origin != .assigned) return error.ObservedIdentityInManifest;
}

pub const ObservedBinary = struct {
    role: []const u8,
    sha256: Sha256Hex,
    source_commit: CommitHex,
    dirty: bool,
    zig_version: []const u8,
    experimental_zc_slots: u8,
    evidence_events: u32,
};

pub const Host = struct {
    hostname: []const u8,
    boot_id: []const u8,
    nproc: u32,
    cpu_model: []const u8,
    online_cpus: []const u8,
    irq_housekeeping_placement: ?[]const u8,
    isolation_flags: ?[]const u8,
};

pub const Actor = struct {
    actor_id: []const u8,
    role: []const u8,
    pid: ?u32,
    tids: []const u32,
    affinity_effective: ?[]const u8,
    argv: []const []const u8,
    identity: ?ActorIdentity,
};

/// Realtime and boottime are recorded for provenance only; monotonic on one
/// boot is the join domain and the two are not interchangeable.
pub const ClockAnchor = struct { realtime_ns: u64, monotonic_ns: u64, boottime_ns: u64 };

pub const Arming = struct {
    schema: []const u8 = SCHEMA_ARMING,
    schema_version: u32 = SCHEMA_VERSION,
    attempt: AttemptId,
    binaries: []const ObservedBinary,
    host: Host,
    actors: []const Actor,
    effective_config: Config,
    warmup_byte_verified: bool,
    settle_s: u32,
    clock: ClockAnchor,
};

pub const MilestoneKind = enum { declared, armed, started, stopped, collected, aborted };
pub const ClockDomain = enum { monotonic, boottime, realtime, none };

/// A raw artifact as hashed at `collected`. Immutable from then on.
pub const ArtifactRef = struct {
    path: []const u8,
    bytes: u64,
    sha256: Sha256Hex,
    producer_actor_id: []const u8,
    clock_domain: ClockDomain,
    evidence_key: ?EvidenceKey,
};

pub const Milestone = struct {
    schema: []const u8 = SCHEMA_MILESTONE,
    schema_version: u32 = SCHEMA_VERSION,
    attempt: AttemptId,
    milestone: MilestoneKind,
    seq: u32,
    monotonic_ns: u64,
    realtime_ns: u64,
    detail: ?[]const u8,
    /// Present only on `collected`.
    raw_artifacts: ?[]const ArtifactRef,
};

/// The lifecycle ends at `collected` or `aborted`; classification is the
/// existence of a result artifact, not a milestone.
pub fn verifyMilestones(attempt: AttemptId, milestones: []const Milestone) !void {
    if (milestones.len == 0) return error.NoMilestones;
    const order = [_]MilestoneKind{ .declared, .armed, .started, .stopped, .collected };
    var next: usize = 0;
    for (milestones, 0..) |m, i| {
        if (!m.attempt.eql(attempt)) return error.ForeignMilestone;
        if (m.seq != i) return error.MilestoneSequence;
        if (i > 0 and m.monotonic_ns < milestones[i - 1].monotonic_ns) return error.MilestoneClockRegression;
        if ((m.raw_artifacts != null) != (m.milestone == .collected)) return error.MilestoneArtifactsMisplaced;
        if (m.milestone == .aborted) {
            if (i + 1 != milestones.len) return error.MilestoneAfterTerminal;
            return;
        }
        if (next == order.len or m.milestone != order[next]) return error.MilestoneSequence;
        next += 1;
    }
}

pub fn milestonesTerminal(milestones: []const Milestone) ?MilestoneKind {
    if (milestones.len == 0) return null;
    const last = milestones[milestones.len - 1].milestone;
    return if (last == .collected or last == .aborted) last else null;
}

// ---------------------------------------------------------------------------
// reason registry
// ---------------------------------------------------------------------------

pub const StatusClass = enum { invalid, unestablished, failed, note };
pub const Classification = enum { pass, failed, invalid, unestablished };

/// Fixed, finite, versioned. Codes are never renamed or reused; detail
/// values never create a new code identity. Comparison-level conditions
/// (clean-round counts, ratio gates, drift brackets) are not attempt reasons.
pub const ReasonCode = enum {
    provenance_missing_field,
    provenance_kernel_source_identity_unavailable,
    provenance_creator_attestation_unavailable,
    arming_probe_unavailable,
    arming_no_positive_refusal_constrained_cell,
    arming_no_charge_by_design_v612_sendmsg_zc,
    evidence_no_typed_verifier,
    provenance_actor_identity_mismatch,
    provenance_cohort_mismatch,
    provenance_row_spec_digest_mismatch,
    provenance_artifact_hash_mismatch,
    provenance_clock_domain_mismatch,
    provenance_boot_id_mismatch,
    evidence_malformed,
    evidence_dropped_samples,
    evidence_clipped_sample,
    evidence_cpu_attribution_missing,
    evidence_cpu_migration,
    evidence_health_counter_failure,
    evidence_generator_failure,
    harness_required_config_wrong,
    harness_verifier_not_armed,
    harness_collector_not_armed,
    harness_evidence_not_armed,
    harness_affinity_failed,
    harness_insufficient_exclusive_cpus,
    harness_milestone_sequence,
    harness_arming_missing,
    harness_attempt_aborted,
    harness_manifest_or_arming_mutated,
    harness_wide_stall,
    gate_corrupt_bytes,
    gate_stale_completion,
    gate_io_errors,
    gate_bundle_desync,
    gate_cq_overflow,
    gate_sq_full,
    gate_headroom_exceeded,
    gate_refusal_in_provisioned_cell,
    gate_cleanup_5s,
    gate_exit_5s,
    gate_hardstop_15s,
    gate_replacement_30s,
    gate_rollback_not_byte_verified,
    gate_slow_reader_reaped_non_intentional,
    gate_attributed_proxy_stall,
    gate_fin_streams_not_byte_perfect,
    gate_rr64_budget_violation,
    gate_severe_cluster,
    note_loopback_profile_only,
    note_cleanup_is_test_tolerance,
    note_vendor_kernel_audited,
    supersession_prior_not_valid,

    pub fn text(self: ReasonCode) []const u8 {
        return registry[@intFromEnum(self)].text;
    }
    pub fn statusClass(self: ReasonCode) StatusClass {
        return registry[@intFromEnum(self)].class;
    }
    pub fn parse(code_text: []const u8) ?ReasonCode {
        for (registry, 0..) |e, i| if (std.mem.eql(u8, e.text, code_text)) return @enumFromInt(i);
        return null;
    }
    pub fn jsonStringify(self: ReasonCode, jws: anytype) !void {
        try jws.write(self.text());
    }
    pub fn jsonParse(allocator: std.mem.Allocator, source: anytype, options: std.json.ParseOptions) !ReasonCode {
        const code_text = try std.json.innerParse([]const u8, allocator, source, options);
        return parse(code_text) orelse error.UnexpectedToken;
    }
};

pub const RegistryEntry = struct { code: ReasonCode, text: []const u8, class: StatusClass, contract: []const u8 };

const P = "zl4.issue77.";
fn entry(code: ReasonCode, comptime text: []const u8, class: StatusClass, contract: []const u8) RegistryEntry {
    return .{ .code = code, .text = P ++ text, .class = class, .contract = contract };
}

/// Registry version 1. Order follows the enum; checked at comptime.
pub const registry = [_]RegistryEntry{
    entry(.provenance_missing_field, "provenance.missing_field", .unestablished, "§2 missing provenance field (detail.path)"),
    entry(.provenance_kernel_source_identity_unavailable, "provenance.kernel_source_identity_unavailable", .unestablished, "B7"),
    entry(.provenance_creator_attestation_unavailable, "provenance.creator_attestation_unavailable", .unestablished, "B6 chain cannot be established"),
    entry(.arming_probe_unavailable, "arming.probe_unavailable", .unestablished, "§3/A2 required environment probe unavailable"),
    entry(.arming_no_positive_refusal_constrained_cell, "arming.no_positive_refusal_constrained_cell", .unestablished, "§6"),
    entry(.arming_no_charge_by_design_v612_sendmsg_zc, "arming.no_charge_by_design_v612_sendmsg_zc", .unestablished, "§8 refusal gate only"),
    entry(.evidence_no_typed_verifier, "evidence.no_typed_verifier", .unestablished, "A7: artifact referenced for a reserved key (detail.evidence_key)"),
    entry(.provenance_actor_identity_mismatch, "provenance.actor_identity_mismatch", .invalid, "contradictory identity (detail.actor_id)"),
    entry(.provenance_cohort_mismatch, "provenance.cohort_mismatch", .invalid, "A7 one run, one cohort (detail.field)"),
    entry(.provenance_row_spec_digest_mismatch, "provenance.row_spec_digest_mismatch", .invalid, "A7 row identity"),
    entry(.provenance_artifact_hash_mismatch, "provenance.artifact_hash_mismatch", .invalid, "A7 raw immutable after collected (detail.artifact)"),
    entry(.provenance_clock_domain_mismatch, "provenance.clock_domain_mismatch", .invalid, "A7 CLOCK_MONOTONIC join domain (detail.evidence_key)"),
    entry(.provenance_boot_id_mismatch, "provenance.boot_id_mismatch", .invalid, "A7 same boot (detail.artifact)"),
    entry(.evidence_malformed, "evidence.malformed", .invalid, "§8 defective evidence (detail.evidence_key)"),
    entry(.evidence_dropped_samples, "evidence.dropped_samples", .invalid, "§8"),
    entry(.evidence_clipped_sample, "evidence.clipped_sample", .invalid, "§8"),
    entry(.evidence_cpu_attribution_missing, "evidence.cpu_attribution_missing", .invalid, "§2/§8"),
    entry(.evidence_cpu_migration, "evidence.cpu_migration", .invalid, "§2/B3"),
    entry(.evidence_health_counter_failure, "evidence.health_counter_failure", .invalid, "§8"),
    entry(.evidence_generator_failure, "evidence.generator_failure", .invalid, "§8"),
    entry(.harness_required_config_wrong, "harness.required_config_wrong", .invalid, "§2 config, B4 idle_timeout (detail.field)"),
    entry(.harness_verifier_not_armed, "harness.verifier_not_armed", .invalid, "B5/A8 harness-controlled verifier (detail.evidence_key)"),
    entry(.harness_collector_not_armed, "harness.collector_not_armed", .invalid, "A5/A6 harness-controlled collector (detail.collector)"),
    entry(.harness_evidence_not_armed, "harness.evidence_not_armed", .invalid, "A1/A4 evidence-build fixture (detail.evidence_key)"),
    entry(.harness_affinity_failed, "harness.affinity_failed", .invalid, "§2/B3"),
    entry(.harness_insufficient_exclusive_cpus, "harness.insufficient_exclusive_cpus", .invalid, "§2/B3"),
    entry(.harness_milestone_sequence, "harness.milestone_sequence", .invalid, "A7 lifecycle"),
    entry(.harness_arming_missing, "harness.arming_missing", .invalid, "A7 lifecycle"),
    entry(.harness_attempt_aborted, "harness.attempt_aborted", .invalid, "A7 lifecycle"),
    entry(.harness_manifest_or_arming_mutated, "harness.manifest_or_arming_mutated", .invalid, "A7 immutability"),
    entry(.harness_wide_stall, "harness.wide_stall", .invalid, "§8"),
    entry(.gate_corrupt_bytes, "gate.corrupt_bytes", .failed, "§8 safety"),
    entry(.gate_stale_completion, "gate.stale_completion", .failed, "§8 safety"),
    entry(.gate_io_errors, "gate.io_errors", .failed, "§8 safety"),
    entry(.gate_bundle_desync, "gate.bundle_desync", .failed, "§8 safety"),
    entry(.gate_cq_overflow, "gate.cq_overflow", .failed, "§8 safety"),
    entry(.gate_sq_full, "gate.sq_full", .failed, "§8 safety"),
    entry(.gate_headroom_exceeded, "gate.headroom_exceeded", .failed, "§2 arena headroom"),
    entry(.gate_refusal_in_provisioned_cell, "gate.refusal_in_provisioned_cell", .failed, "§8 unprivileged"),
    entry(.gate_cleanup_5s, "gate.cleanup_5s", .failed, "§8 teardown (test tolerance, B8)"),
    entry(.gate_exit_5s, "gate.exit_5s", .failed, "§8 teardown"),
    entry(.gate_hardstop_15s, "gate.hardstop_15s", .failed, "§4/§8 silent peer"),
    entry(.gate_replacement_30s, "gate.replacement_30s", .failed, "§4/§8 silent peer"),
    entry(.gate_rollback_not_byte_verified, "gate.rollback_not_byte_verified", .failed, "§8 rollback"),
    entry(.gate_slow_reader_reaped_non_intentional, "gate.slow_reader_reaped_non_intentional", .failed, "B4 explicit override"),
    entry(.gate_attributed_proxy_stall, "gate.attributed_proxy_stall", .failed, "§8"),
    entry(.gate_fin_streams_not_byte_perfect, "gate.fin_streams_not_byte_perfect", .failed, "§8 FIN"),
    entry(.gate_rr64_budget_violation, "gate.rr64_budget_violation", .failed, "§5/§8 64-byte absolute rule"),
    entry(.gate_severe_cluster, "gate.severe_cluster", .failed, "§5/§8 severe-cluster rule"),
    entry(.note_loopback_profile_only, "note.loopback_profile_only", .note, "B8/D2"),
    entry(.note_cleanup_is_test_tolerance, "note.cleanup_is_test_tolerance", .note, "B8/D1"),
    entry(.note_vendor_kernel_audited, "note.vendor_kernel_audited", .note, "B7"),
    entry(.supersession_prior_not_valid, "supersession.prior_not_valid", .note, "A7 same-run retry of an invalid/unestablished/aborted attempt"),
};

comptime {
    const fields = @typeInfo(ReasonCode).@"enum".fields;
    if (fields.len != registry.len) @compileError("reason registry must cover every code exactly once");
    for (registry, 0..) |e, i| {
        if (@intFromEnum(e.code) != i) @compileError("reason registry order must follow the enum");
    }
}

/// Structured detail. Fields are fixed; values never mint a new code.
pub const ReasonDetail = struct {
    path: ?[]const u8 = null,
    evidence_key: ?EvidenceKey = null,
    field: ?[]const u8 = null,
    collector: ?[]const u8 = null,
    actor_id: ?[]const u8 = null,
    artifact: ?[]const u8 = null,
    expected: ?[]const u8 = null,
    actual: ?[]const u8 = null,
    count: ?u64 = null,
};

pub const Reason = struct { code: ReasonCode, status_class: StatusClass, detail: ReasonDetail = .{} };

pub fn reason(code: ReasonCode, detail: ReasonDetail) Reason {
    return .{ .code = code, .status_class = code.statusClass(), .detail = detail };
}

fn rank(class: StatusClass) u8 {
    return switch (class) {
        .invalid => 3,
        .unestablished => 2,
        .failed => 1,
        .note => 0,
    };
}

/// `invalid > unestablished > failed > pass`; notes never affect status.
/// The class is read from the registry, never from the stored field.
pub fn classify(reasons: []const Reason) Classification {
    var worst: StatusClass = .note;
    for (reasons) |r| if (rank(r.code.statusClass()) > rank(worst)) {
        worst = r.code.statusClass();
    };
    return switch (worst) {
        .invalid => .invalid,
        .unestablished => .unestablished,
        .failed => .failed,
        .note => .pass,
    };
}

// ---------------------------------------------------------------------------
// supersession
// ---------------------------------------------------------------------------

pub const PriorAttemptState = union(enum) {
    none,
    unclassified,
    aborted,
    classified: Classification,
};

/// Same-run retries are only for invalid, unestablished or aborted prior
/// attempts. A valid `failed` or `pass` is never superseded inside the run; a
/// correction that changes code or build is a new run cohort.
pub fn checkDeclaration(attempt_no: u32, prior: PriorAttemptState, supersession_reason: ?ReasonCode) !void {
    if (attempt_no == 0) return error.AttemptNumberZero;
    if (attempt_no == 1) {
        if (prior != .none) return error.FirstAttemptHasPrior;
        if (supersession_reason != null) return error.SupersessionOnFirstAttempt;
        return;
    }
    switch (prior) {
        .none => return error.PriorAttemptMissing,
        .unclassified => return error.PriorAttemptUnclassified,
        .aborted => {},
        .classified => |c| switch (c) {
            .invalid, .unestablished => {},
            .failed, .pass => return error.ValidAttemptNotSupersedable,
        },
    }
    if (supersession_reason == null) return error.SupersessionReasonRequired;
}

// ---------------------------------------------------------------------------
// evidence verifiers and completeness
// ---------------------------------------------------------------------------

pub const EvidenceState = enum { present, absent, malformed, mismatched, unverifiable };

pub const EvidenceEntry = struct {
    key: EvidenceKey,
    state: EvidenceState,
    verifier: ?[]const u8,
    verifier_version: ?u32,
    artifact: ?[]const u8,
};

/// A raw artifact plus its collected content, offered to the classifier.
pub const ArtifactInput = struct {
    ref: ArtifactRef,
    content: []const u8,
    /// Boot identity the producer wrote into the artifact, when it does.
    boot_id: ?[]const u8 = null,
};

pub const VerifyInput = struct {
    key: EvidenceKey,
    artifact: ArtifactInput,
    /// The identity the manifest assigned to the producing actor, if any.
    assigned_identity: ?[]const u8,
};

pub const VerifyOutcome = struct {
    state: EvidenceState,
    /// A8 only: the exact `integrity-failures` count read from the footer.
    integrity_failures: ?u64 = null,
};

/// A typed verifier is the only thing that can mark a key `present`.
pub const Verifier = struct {
    key: EvidenceKey,
    name: []const u8,
    version: u32,
    verify: *const fn (VerifyInput) VerifyOutcome,
};

fn tokenValue(line: []const u8, key: []const u8) ?[]const u8 {
    var it = std.mem.tokenizeScalar(u8, line, ' ');
    while (it.next()) |tok| {
        if (tok.len > key.len and std.mem.startsWith(u8, tok, key) and tok[key.len] == ':') return tok[key.len + 1 ..];
    }
    return null;
}

/// A8: `rr-request-evidence version:3` with an armed header whose
/// `payload-run-id` equals the assigned actor identity and an armed footer
/// carrying an exact `integrity-failures` count. Version 2 output is `absent`
/// (nothing was verified); anything structurally off is `malformed`.
pub fn verifyA8(input: VerifyInput) VerifyOutcome {
    const text = input.artifact.content;
    const header_end = std.mem.indexOfScalar(u8, text, '\n') orelse return .{ .state = .malformed };
    const header = text[0..header_end];
    if (!std.mem.startsWith(u8, header, "rr-request-evidence version:")) return .{ .state = .malformed };
    const version = tokenValue(header, "version") orelse return .{ .state = .malformed };
    if (std.mem.eql(u8, version, "2")) return .{ .state = .absent };
    if (!std.mem.eql(u8, version, "3")) return .{ .state = .malformed };
    const armed = tokenValue(header, "verification-armed") orelse return .{ .state = .absent };
    if (!std.mem.eql(u8, armed, "1")) return .{ .state = .malformed };
    const scheme = tokenValue(header, "payload-scheme") orelse return .{ .state = .malformed };
    if (!std.mem.eql(u8, scheme, "rr-identity-v1")) return .{ .state = .malformed };
    const rule = tokenValue(header, "completion-rule") orelse return .{ .state = .malformed };
    if (!std.mem.eql(u8, rule, "full-response-byte-verified")) return .{ .state = .malformed };
    const run_id = tokenValue(header, "payload-run-id") orelse return .{ .state = .malformed };
    if (run_id.len != 32 or !isLowerHex(run_id)) return .{ .state = .malformed };
    const assigned = input.assigned_identity orelse return .{ .state = .mismatched };
    if (!std.mem.eql(u8, run_id, assigned)) return .{ .state = .mismatched };
    const footer_at = std.mem.lastIndexOf(u8, text, "rr-request-summary ") orelse return .{ .state = .malformed };
    if (footer_at != 0 and text[footer_at - 1] != '\n') return .{ .state = .malformed };
    const footer_line = text[footer_at..];
    const footer_end = std.mem.indexOfScalar(u8, footer_line, '\n') orelse return .{ .state = .malformed };
    if (footer_end + 1 != footer_line.len) return .{ .state = .malformed };
    const footer = footer_line[0..footer_end];
    const footer_armed = tokenValue(footer, "verification-armed") orelse return .{ .state = .malformed };
    if (!std.mem.eql(u8, footer_armed, "1")) return .{ .state = .malformed };
    const failures_text = tokenValue(footer, "integrity-failures") orelse return .{ .state = .malformed };
    const failures = std.fmt.parseInt(u64, failures_text, 10) catch return .{ .state = .malformed };
    return .{ .state = .present, .integrity_failures = failures };
}

/// Production registry: exactly A8. Reserved keys have no verifier here and
/// therefore can never become `present` in production classification.
pub const production_verifiers = [_]Verifier{
    .{ .key = .a8_payload_verification, .name = "a8.payload_verification", .version = 1, .verify = &verifyA8 },
};

comptime {
    for (production_verifiers) |v| if (v.key != .a8_payload_verification) @compileError("only A8 has a production verifier in this slice");
}

fn findVerifier(verifiers: []const Verifier, key: EvidenceKey) ?Verifier {
    for (verifiers) |v| if (v.key == key) return v;
    return null;
}

fn absentReason(key: EvidenceKey) Reason {
    return switch (key) {
        .a8_payload_verification => reason(.harness_verifier_not_armed, .{ .evidence_key = key }),
        .a5_cpu_attribution => reason(.harness_collector_not_armed, .{ .collector = "a5.attributed_collector", .evidence_key = key }),
        .a5_component_health => reason(.harness_collector_not_armed, .{ .collector = "a5.component_health", .evidence_key = key }),
        .a6_hardstop_history => reason(.harness_collector_not_armed, .{ .collector = "a6.live_capture", .evidence_key = key }),
        .a1_opcode_identity, .a4_transition_refcount => reason(.harness_evidence_not_armed, .{ .evidence_key = key }),
        .a2_charged_pages => reason(.arming_probe_unavailable, .{ .evidence_key = key }),
        .b6_creator_attestation => reason(.provenance_creator_attestation_unavailable, .{ .evidence_key = key }),
        .b7_kernel_source_identity => reason(.provenance_kernel_source_identity_unavailable, .{ .evidence_key = key }),
    };
}

pub const Completeness = struct {
    entries: []EvidenceEntry,
    reasons: []Reason,
    pub fn deinit(self: Completeness, allocator: std.mem.Allocator) void {
        allocator.free(self.entries);
        allocator.free(self.reasons);
    }
};

fn assignedFor(manifest: Manifest, actor_id: []const u8) ?[]const u8 {
    for (manifest.assigned_identities) |id| if (std.mem.eql(u8, id.actor_id, actor_id)) return id.value;
    return null;
}

fn assessWith(
    allocator: std.mem.Allocator,
    manifest: Manifest,
    artifacts: []const ArtifactInput,
    verifiers: []const Verifier,
) !Completeness {
    var entries: std.ArrayList(EvidenceEntry) = .empty;
    errdefer entries.deinit(allocator);
    var reasons: std.ArrayList(Reason) = .empty;
    errdefer reasons.deinit(allocator);
    for (manifest.row_spec.required_evidence) |key| {
        var candidate: ?ArtifactInput = null;
        for (artifacts) |a| if (a.ref.evidence_key == key) {
            candidate = a;
            break;
        };
        const artifact = candidate orelse {
            try entries.append(allocator, .{ .key = key, .state = .absent, .verifier = null, .verifier_version = null, .artifact = null });
            try reasons.append(allocator, absentReason(key));
            continue;
        };
        if (key.timingDependent() and artifact.ref.clock_domain != .monotonic) {
            try entries.append(allocator, .{ .key = key, .state = .unverifiable, .verifier = null, .verifier_version = null, .artifact = artifact.ref.path });
            try reasons.append(allocator, reason(.provenance_clock_domain_mismatch, .{ .evidence_key = key, .artifact = artifact.ref.path, .actual = @tagName(artifact.ref.clock_domain) }));
            continue;
        }
        const verifier = findVerifier(verifiers, key) orelse {
            try entries.append(allocator, .{ .key = key, .state = .unverifiable, .verifier = null, .verifier_version = null, .artifact = artifact.ref.path });
            try reasons.append(allocator, reason(.evidence_no_typed_verifier, .{ .evidence_key = key, .artifact = artifact.ref.path }));
            continue;
        };
        const outcome = verifier.verify(.{ .key = key, .artifact = artifact, .assigned_identity = assignedFor(manifest, artifact.ref.producer_actor_id) });
        try entries.append(allocator, .{ .key = key, .state = outcome.state, .verifier = verifier.name, .verifier_version = verifier.version, .artifact = artifact.ref.path });
        switch (outcome.state) {
            .present => if (outcome.integrity_failures) |n| if (n != 0) try reasons.append(allocator, reason(.gate_corrupt_bytes, .{ .evidence_key = key, .artifact = artifact.ref.path, .count = n })),
            .absent => try reasons.append(allocator, absentReason(key)),
            .malformed => try reasons.append(allocator, reason(.evidence_malformed, .{ .evidence_key = key, .artifact = artifact.ref.path })),
            .mismatched => try reasons.append(allocator, reason(.provenance_actor_identity_mismatch, .{ .evidence_key = key, .actor_id = artifact.ref.producer_actor_id, .artifact = artifact.ref.path })),
            .unverifiable => try reasons.append(allocator, reason(.evidence_no_typed_verifier, .{ .evidence_key = key, .artifact = artifact.ref.path })),
        }
    }
    return .{ .entries = try entries.toOwnedSlice(allocator), .reasons = try reasons.toOwnedSlice(allocator) };
}

/// Production completeness: the fixed `production_verifiers` only.
pub fn assess(allocator: std.mem.Allocator, manifest: Manifest, artifacts: []const ArtifactInput) !Completeness {
    return assessWith(allocator, manifest, artifacts, &production_verifiers);
}

/// Test-only injection of mock verifiers to exercise the generic machinery
/// for reserved keys. Referencing it outside a test build is a compile error.
pub fn assessForTest(allocator: std.mem.Allocator, manifest: Manifest, artifacts: []const ArtifactInput, verifiers: []const Verifier) !Completeness {
    comptime if (!builtin.is_test) @compileError("assessForTest is test-only");
    return assessWith(allocator, manifest, artifacts, verifiers);
}

// ---------------------------------------------------------------------------
// result artifact and classifier
// ---------------------------------------------------------------------------

pub const Analyzer = struct { name: []const u8, version: u32, source_commit: CommitHex };

pub const ResultInputs = struct {
    manifest_sha256: Sha256Hex,
    arming_sha256: ?Sha256Hex,
    milestones_sha256: Sha256Hex,
    raw_artifacts: []const ArtifactRef,
};

/// The classification commit marker. Its atomically published existence is
/// what makes an attempt classified; there is no `classified` milestone.
pub const Result = struct {
    schema: []const u8 = SCHEMA_RESULT,
    schema_version: u32 = SCHEMA_VERSION,
    reason_registry_version: u32 = REASON_REGISTRY_VERSION,
    attempt: AttemptId,
    analyzer: Analyzer,
    classified_realtime_ns: u64,
    classified_monotonic_ns: u64,
    inputs: ResultInputs,
    evidence: []const EvidenceEntry,
    reasons: []const Reason,
    classification: Classification,
    scope: []const []const u8 = &SCOPE,
    product_decision: []const u8 = PRODUCT_DECISION,
    /// Set when a newer analyzer re-derives an existing attempt (`result.<k>.json`).
    supersedes_result: ?u32,
};

pub fn verifyResult(result: Result) !void {
    if (!std.mem.eql(u8, result.schema, SCHEMA_RESULT)) return error.WrongSchema;
    if (result.schema_version != SCHEMA_VERSION) return error.UnsupportedSchemaVersion;
    if (result.reason_registry_version != REASON_REGISTRY_VERSION) return error.UnsupportedReasonRegistry;
    if (!std.mem.eql(u8, result.product_decision, PRODUCT_DECISION)) return error.ProductDecisionForbidden;
    if (result.scope.len != SCOPE.len) return error.ScopeMismatch;
    for (result.scope, SCOPE) |a, b| if (!std.mem.eql(u8, a, b)) return error.ScopeMismatch;
    for (result.reasons) |r| if (r.status_class != r.code.statusClass()) return error.ReasonClassForged;
    if (result.classification != classify(result.reasons)) return error.ClassificationInconsistent;
    for (result.evidence) |e| if (e.state == .present and e.verifier == null) return error.PresentWithoutVerifier;
}

pub const ClassifyInput = struct {
    run: Run,
    manifest: Manifest,
    manifest_bytes: []const u8,
    arming: ?Arming,
    arming_bytes: ?[]const u8,
    milestones: []const Milestone,
    milestones_bytes: []const u8,
    artifacts: []const ArtifactInput,
    classified: ClockAnchor,
    analyzer_source_commit: CommitHex,
    supersedes_result: ?u32 = null,
};

pub const Classified = struct {
    result: Result,
    completeness: Completeness,
    extra: []Reason,
    pub fn deinit(self: Classified, allocator: std.mem.Allocator) void {
        self.completeness.deinit(allocator);
        allocator.free(self.extra);
        allocator.free(self.result.reasons);
    }
};

fn appendCohortChecks(allocator: std.mem.Allocator, reasons: *std.ArrayList(Reason), run: Run, manifest: Manifest, arming: Arming) !void {
    for (arming.binaries) |b| {
        if (!b.source_commit.eql(run.cohort.source_commit)) try reasons.append(allocator, reason(.provenance_cohort_mismatch, .{ .field = "source_commit", .actor_id = b.role }));
        if (b.dirty != run.cohort.dirty) try reasons.append(allocator, reason(.provenance_cohort_mismatch, .{ .field = "dirty", .actor_id = b.role }));
        if (!std.mem.eql(u8, b.zig_version, run.cohort.zig_version)) try reasons.append(allocator, reason(.provenance_cohort_mismatch, .{ .field = "zig_version", .actor_id = b.role }));
        if (b.evidence_events != run.cohort.evidence_events) try reasons.append(allocator, reason(.provenance_cohort_mismatch, .{ .field = "evidence_events", .actor_id = b.role }));
        if (b.experimental_zc_slots != manifest.row_spec.contender.slots()) try reasons.append(allocator, reason(.provenance_cohort_mismatch, .{ .field = CONTENDER_BUILD_DELTA, .actor_id = b.role }));
    }
    inline for (@typeInfo(Config).@"struct".fields) |f| {
        if (!std.meta.eql(@field(arming.effective_config, f.name), @field(manifest.row_spec.config, f.name)))
            try reasons.append(allocator, reason(.harness_required_config_wrong, .{ .field = f.name }));
    }
    for (manifest.assigned_identities) |assigned| {
        var matched = false;
        for (arming.actors) |actor| if (std.mem.eql(u8, actor.actor_id, assigned.actor_id)) {
            if (actor.identity) |observed| matched = observed.kind == assigned.kind and std.mem.eql(u8, observed.value, assigned.value);
        };
        if (!matched) try reasons.append(allocator, reason(.provenance_actor_identity_mismatch, .{ .actor_id = assigned.actor_id }));
    }
    for (arming.actors) |actor| if (actor.identity) |identity| {
        if (!std.mem.eql(u8, identity.actor_id, actor.actor_id)) try reasons.append(allocator, reason(.provenance_actor_identity_mismatch, .{ .actor_id = actor.actor_id }));
    };
}

fn appendArtifactChecks(allocator: std.mem.Allocator, reasons: *std.ArrayList(Reason), input: ClassifyInput, collected: []const ArtifactRef) !void {
    for (input.artifacts) |a| {
        var listed: ?ArtifactRef = null;
        for (collected) |ref| if (std.mem.eql(u8, ref.path, a.ref.path)) {
            listed = ref;
            break;
        };
        const ref = listed orelse {
            try reasons.append(allocator, reason(.provenance_artifact_hash_mismatch, .{ .artifact = a.ref.path, .actual = "not listed at collected" }));
            continue;
        };
        const actual = sha256Hex(a.content);
        if (!actual.eql(ref.sha256) or !actual.eql(a.ref.sha256) or a.content.len != ref.bytes)
            try reasons.append(allocator, reason(.provenance_artifact_hash_mismatch, .{ .artifact = a.ref.path }));
        if (input.arming) |arming| {
            if (a.boot_id) |boot| if (!std.mem.eql(u8, boot, arming.host.boot_id))
                try reasons.append(allocator, reason(.provenance_boot_id_mismatch, .{ .artifact = a.ref.path }));
            var known_actor = false;
            for (arming.actors) |actor| known_actor = known_actor or std.mem.eql(u8, actor.actor_id, a.ref.producer_actor_id);
            if (!known_actor) try reasons.append(allocator, reason(.provenance_actor_identity_mismatch, .{ .actor_id = a.ref.producer_actor_id, .artifact = a.ref.path }));
        }
    }
    for (collected) |ref| {
        var offered = false;
        for (input.artifacts) |a| offered = offered or std.mem.eql(u8, a.ref.path, ref.path);
        if (!offered) try reasons.append(allocator, reason(.provenance_artifact_hash_mismatch, .{ .artifact = ref.path, .actual = "collected artifact unavailable" }));
    }
}

/// Classify one terminal attempt. Refuses attempts that have not reached
/// `collected` or `aborted`; the caller publishes the returned result
/// atomically as the classification commit.
pub fn classifyAttempt(allocator: std.mem.Allocator, input: ClassifyInput) !Classified {
    const terminal = milestonesTerminal(input.milestones) orelse return error.AttemptNotTerminal;
    var extra: std.ArrayList(Reason) = .empty;
    errdefer extra.deinit(allocator);

    verifyManifest(input.manifest, input.run) catch |err| switch (err) {
        error.RowSpecDigestMismatch, error.RowIdMismatch => try extra.append(allocator, reason(.provenance_row_spec_digest_mismatch, .{})),
        else => return err,
    };
    verifyMilestones(input.manifest.attempt, input.milestones) catch {
        try extra.append(allocator, reason(.harness_milestone_sequence, .{}));
    };
    if (terminal == .aborted) try extra.append(allocator, reason(.harness_attempt_aborted, .{ .path = input.milestones[input.milestones.len - 1].detail }));
    if (input.manifest.supersedes_attempt_no) |prior| try extra.append(allocator, reason(.supersession_prior_not_valid, .{ .count = prior }));

    var reached_armed = false;
    for (input.milestones) |m| reached_armed = reached_armed or m.milestone == .armed;
    if (input.arming) |arming| {
        if (!arming.attempt.eql(input.manifest.attempt)) try extra.append(allocator, reason(.provenance_actor_identity_mismatch, .{ .field = "arming.attempt" }));
        try appendCohortChecks(allocator, &extra, input.run, input.manifest, arming);
    } else if (reached_armed) try extra.append(allocator, reason(.harness_arming_missing, .{}));

    const collected: []const ArtifactRef = if (terminal == .collected) (input.milestones[input.milestones.len - 1].raw_artifacts orelse &.{}) else &.{};
    try appendArtifactChecks(allocator, &extra, input, collected);

    var completeness: Completeness = .{ .entries = &.{}, .reasons = &.{} };
    if (terminal == .collected) {
        completeness = try assess(allocator, input.manifest, input.artifacts);
    } else {
        completeness.entries = try allocator.alloc(EvidenceEntry, 0);
        completeness.reasons = try allocator.alloc(Reason, 0);
    }
    errdefer completeness.deinit(allocator);

    const extra_slice = try extra.toOwnedSlice(allocator);
    errdefer allocator.free(extra_slice);
    const all = try allocator.alloc(Reason, extra_slice.len + completeness.reasons.len);
    @memcpy(all[0..extra_slice.len], extra_slice);
    @memcpy(all[extra_slice.len..], completeness.reasons);

    const result: Result = .{
        .attempt = input.manifest.attempt,
        .analyzer = .{ .name = ANALYZER_NAME, .version = ANALYZER_VERSION, .source_commit = input.analyzer_source_commit },
        .classified_realtime_ns = input.classified.realtime_ns,
        .classified_monotonic_ns = input.classified.monotonic_ns,
        .inputs = .{
            .manifest_sha256 = sha256Hex(input.manifest_bytes),
            .arming_sha256 = if (input.arming_bytes) |b| sha256Hex(b) else null,
            .milestones_sha256 = sha256Hex(input.milestones_bytes),
            .raw_artifacts = collected,
        },
        .evidence = completeness.entries,
        .reasons = all,
        .classification = classify(all),
        .supersedes_result = input.supersedes_result,
    };
    return .{ .result = result, .completeness = completeness, .extra = extra_slice };
}

// ---------------------------------------------------------------------------
// strict JSON codec
// ---------------------------------------------------------------------------

const Envelope = struct { schema: []const u8, schema_version: u32 };

/// Strict known-schema parse: the schema name and version are checked first,
/// then every field must be known (unknown fields in a known version are
/// rejected). Allocations come from `arena`, which owns the result.
pub fn parseStrictLeaky(comptime T: type, arena: std.mem.Allocator, bytes: []const u8, schema: []const u8) !T {
    const envelope = std.json.parseFromSliceLeaky(Envelope, arena, bytes, .{ .ignore_unknown_fields = true }) catch return error.MalformedArtifact;
    if (!std.mem.eql(u8, envelope.schema, schema)) return error.WrongSchema;
    if (envelope.schema_version != SCHEMA_VERSION) return error.UnsupportedSchemaVersion;
    return std.json.parseFromSliceLeaky(T, arena, bytes, .{}) catch return error.MalformedArtifact;
}

pub fn parseRunLeaky(arena: std.mem.Allocator, bytes: []const u8) !Run {
    const run = try parseStrictLeaky(Run, arena, bytes, SCHEMA_RUN);
    try verifyRun(run);
    return run;
}

pub fn parseManifestLeaky(arena: std.mem.Allocator, bytes: []const u8, run: Run) !Manifest {
    const manifest = try parseStrictLeaky(Manifest, arena, bytes, SCHEMA_MANIFEST);
    try verifyManifest(manifest, run);
    return manifest;
}

pub fn parseArmingLeaky(arena: std.mem.Allocator, bytes: []const u8) !Arming {
    return parseStrictLeaky(Arming, arena, bytes, SCHEMA_ARMING);
}

pub fn parseResultLeaky(arena: std.mem.Allocator, bytes: []const u8) !Result {
    const result = try parseStrictLeaky(Result, arena, bytes, SCHEMA_RESULT);
    try verifyResult(result);
    return result;
}

/// One JSON object per line; a trailing partial line is malformed.
pub fn parseMilestonesLeaky(arena: std.mem.Allocator, bytes: []const u8) ![]Milestone {
    var list: std.ArrayList(Milestone) = .empty;
    var it = std.mem.splitScalar(u8, bytes, '\n');
    while (it.next()) |line| {
        if (line.len == 0) {
            if (it.rest().len == 0) break;
            return error.MalformedArtifact;
        }
        if (it.rest().len == 0 and bytes[bytes.len - 1] != '\n') return error.MalformedArtifact;
        try list.append(arena, try parseStrictLeaky(Milestone, arena, line, SCHEMA_MILESTONE));
    }
    return list.toOwnedSlice(arena);
}

/// Serialize one artifact object followed by a newline.
pub fn writeJson(value: anytype, writer: *std.Io.Writer) !void {
    try std.json.Stringify.value(value, .{}, writer);
    try writer.writeByte('\n');
}

// ---------------------------------------------------------------------------
// test fixtures
// ---------------------------------------------------------------------------

pub const fixtures = struct {
    pub const run_id = RunIdHex{ .bytes = "0123456789abcdef0123456789abcdef".* };
    pub const commit = CommitHex{ .bytes = "0ec60cace7729bf49dee97026b9da101f8fcf40f".* };
    pub const other_commit = CommitHex{ .bytes = "283f4890ac0d776ef9364296771c295218e1db69".* };
    pub const payload_run_id = "deadbeef000102030405060708090a0b";
    pub const boot_id = "5f1b6c2e-0000-4000-8000-000000000001";
    pub const order = [_]Contender{ .zc4, .zc8, .off4 };
    pub const required_a8 = [_]EvidenceKey{.a8_payload_verification};
    pub const tools = [_]ToolConstraint{.{ .role = "tracer", .name = "bpftrace", .version_constraint = ">=0.20" }};

    pub const config: Config = .{
        .workers = 1,
        .buffers = 8192,
        .buffer_size = 32768,
        .recv_high = 64,
        .zerocopy = true,
        .zerocopy_min = 16384,
        .recv_bundle = false,
        .drain_timeout_ms = 5000,
        .idle_timeout_s = 60,
        .sq_entries = 4096,
        .so_sndbuf = null,
        .so_rcvbuf = null,
    };

    pub fn spec(contender: Contender, round: u8) RowSpec {
        var c = config;
        c.zerocopy = contender.zerocopy();
        return .{
            .family = .perf,
            .comparison = .slot_three_way,
            .comparison_set = 1,
            .role = .candidate,
            .shape = .{
                .workload = .rr16k,
                .size_bytes = 16384,
                .connections = 64,
                .slow_readers = 0,
                .victims = 0,
                .victim_generators = 0,
                .backend_listeners = 1,
                .warmup_s = 5,
                .duration_s = 30,
                .victim_window_s = null,
                .min_first_exchanges = 1,
                .min_steady_exchanges = 1000,
                .rotation_rule = "partial",
            },
            .contender = contender,
            .threshold_semantics = .shape_declared,
            .config = c,
            .placement = .{ .proxy_cpu = 0, .backend_cpu = 1, .generator_cpu = 2, .collector_cpu = 3 },
            .memlock = .{ .case = .provisioned, .soft_bytes = null, .hard_bytes = null, .expect_positive_refusal = false, .opcode = .send_zc },
            .kernel_cell = "v6.17",
            .schedule = .{ .round_index = round, .round_order = &order, .lead_allocation = "first", .position_in_round = 0 },
            .required_evidence = &required_a8,
            .required_tools = &tools,
        };
    }

    pub const cells = [_]KernelCell{
        .{ .key = "v6.12", .declared_upstream_tag = "v6.12", .expected_sendmsg_zc_charged = false },
        .{ .key = "v6.17", .declared_upstream_tag = "v6.17", .expected_sendmsg_zc_charged = true },
    };

    pub fn run(rows: []const RowEntry) Run {
        return .{
            .run_id = run_id,
            .cohort = .{ .source_commit = commit, .dirty = false, .zig_version = "0.16.0", .evidence_events = 65536 },
            .kernel_cells = &cells,
            .rows = rows,
        };
    }

    pub const assigned = [_]ActorIdentity{.{ .actor_id = "gen0", .role = "generator", .kind = .payload_run_id, .origin = .assigned, .value = payload_run_id }};

    pub fn manifest(row: RowEntry) Manifest {
        return .{
            .attempt = .{ .run_id = run_id, .row_id = row.row_id, .attempt_no = 1 },
            .row_ordinal = row.row_ordinal,
            .row_spec_sha256 = row.row_spec_sha256,
            .row_spec = row.row_spec,
            .supersedes_attempt_no = null,
            .supersession_reason = null,
            .assigned_identities = &assigned,
        };
    }

    pub const argv = [_][]const u8{"zl4"};
    pub const proxy_identity: ActorIdentity = .{ .actor_id = "proxy", .role = "proxy", .kind = .proxy_process_run_id, .origin = .observed, .value = "00112233445566778899aabbccddeeff" };
    pub const actors = [_]Actor{
        .{ .actor_id = "proxy", .role = "proxy", .pid = 100, .tids = &.{ 100, 101 }, .affinity_effective = "0", .argv = &argv, .identity = proxy_identity },
        .{ .actor_id = "gen0", .role = "generator", .pid = 200, .tids = &.{200}, .affinity_effective = "2", .argv = &argv, .identity = assigned[0] },
    };

    pub fn binaries(slots: u8) [1]ObservedBinary {
        return .{.{ .role = "proxy", .sha256 = sha256Hex("binary"), .source_commit = commit, .dirty = false, .zig_version = "0.16.0", .experimental_zc_slots = slots, .evidence_events = 65536 }};
    }

    pub fn arming(m: Manifest, bins: []const ObservedBinary) Arming {
        return .{
            .attempt = m.attempt,
            .binaries = bins,
            .host = .{ .hostname = "bench", .boot_id = boot_id, .nproc = 8, .cpu_model = "x", .online_cpus = "0-7", .irq_housekeeping_placement = "4-7", .isolation_flags = null },
            .actors = &actors,
            .effective_config = m.row_spec.config,
            .warmup_byte_verified = true,
            .settle_s = 2,
            .clock = .{ .realtime_ns = 1_700_000_000_000_000_000, .monotonic_ns = 1_000, .boottime_ns = 2_000 },
        };
    }

    pub fn milestone(attempt: AttemptId, kind: MilestoneKind, seq: u32, raw: ?[]const ArtifactRef) Milestone {
        return .{ .attempt = attempt, .milestone = kind, .seq = seq, .monotonic_ns = 1_000 + @as(u64, seq), .realtime_ns = 1_700_000_000_000_000_000 + @as(u64, seq), .detail = null, .raw_artifacts = raw };
    }

    pub fn lifecycle(attempt: AttemptId, raw: []const ArtifactRef) [5]Milestone {
        return .{
            milestone(attempt, .declared, 0, null),
            milestone(attempt, .armed, 1, null),
            milestone(attempt, .started, 2, null),
            milestone(attempt, .stopped, 3, null),
            milestone(attempt, .collected, 4, raw),
        };
    }

    pub const HEALTH = "generator-health:unobserved proxy-health:unobserved backend-health:unobserved collector-health:unobserved";
    pub fn a8Text(comptime failures: []const u8) []const u8 {
        return "rr-request-evidence version:3 generator:0 backend:0 pid:1 listed:1 dropped:0 size:16384 request-budget:1 run-cutoff:1 cpu-unknown:-1 first-start:handshake-readiness-observed deadline-policy:per-request " ++ HEALTH ++
            " verification-armed:1 payload-scheme:rr-identity-v1 payload-run-id:" ++ payload_run_id ++ " completion-rule:full-response-byte-verified stream-completeness:not-claimed\n" ++
            "0 1 0 1 1 ...\n" ++
            "rr-request-summary started:1 recorded:1 dropped:0 completed:1 failed:0 outstanding:0 active:0 setup-attempted:1 setup-ready:1 setup-failed:0 setup-outstanding:0 loss-free:1 deadline-incomplete:0 deadline-drain:complete generator-health:unobserved verification-armed:1 verified:1 integrity-failures:" ++ failures ++ " mismatch:0 truncated:0 excess:0\n";
    }
    pub const a8_v2 = "rr-request-evidence version:2 generator:0 backend:0 pid:1 listed:1 dropped:0 size:64 request-budget:1 run-cutoff:1 cpu-unknown:-1 first-start:handshake-readiness-observed deadline-policy:per-request " ++ HEALTH ++ "\nrr-request-summary started:1 recorded:1 dropped:0 completed:1 failed:0 outstanding:0 active:0 setup-attempted:1 setup-ready:1 setup-failed:0 setup-outstanding:0 loss-free:1 deadline-incomplete:0 deadline-drain:complete generator-health:unobserved\n";

    pub fn artifact(content: []const u8, key: ?EvidenceKey, domain: ClockDomain) ArtifactInput {
        return .{ .ref = .{ .path = "raw/gen0.rr", .bytes = content.len, .sha256 = sha256Hex(content), .producer_actor_id = "gen0", .clock_domain = domain, .evidence_key = key }, .content = content };
    }
};

const t = std.testing;

test "canonical json is byte-stable and the digest is domain-separated" {
    const s = fixtures.spec(.zc4, 0);
    var a: [16384]u8 = undefined;
    var b: [16384]u8 = undefined;
    const ja = try canonicalJson(s, &a);
    const jb = try canonicalJson(s, &b);
    try t.expectEqualStrings(ja, jb);
    try t.expect(std.mem.indexOfScalar(u8, ja, ' ') == null);
    try t.expect(std.mem.startsWith(u8, ja, "{\"family\":\"perf\",\"comparison\":\"slot_three_way\",\"comparison_set\":1,"));
    try t.expect(std.mem.indexOf(u8, ja, "\"victim_window_s\":null") != null);
    const digest = try rowSpecDigest(s);
    var plain: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(ja, &plain, .{});
    try t.expect(!digest.eql(Sha256Hex.fromBytes(&plain)));
    var h = std.crypto.hash.sha2.Sha256.init(.{});
    h.update("zl4.issue77.row-spec.v1");
    h.update(&[_]u8{0});
    h.update(ja);
    var expected: [32]u8 = undefined;
    h.final(&expected);
    try t.expect(digest.eql(Sha256Hex.fromBytes(&expected)));
}

test "row identity is injective over purpose, concurrency, threshold, kernel cell, round and order" {
    const base = fixtures.spec(.zc4, 0);
    var variants: [8]RowSpec = .{ base, base, base, base, base, base, base, base };
    variants[1].comparison = .zc_effect;
    variants[2].shape.connections = 65;
    variants[3].threshold_semantics = .variant_32k;
    variants[4].kernel_cell = "v6.12";
    variants[5].schedule.round_index = 1;
    const other = [_]Contender{ .off4, .zc4, .zc8 };
    variants[6].schedule.round_order = &other;
    variants[7].config.idle_timeout_s = 61;
    var digests: [8]Sha256Hex = undefined;
    for (variants, 0..) |v, i| digests[i] = try rowSpecDigest(v);
    for (digests, 0..) |d, i| for (digests[i + 1 ..]) |e| try t.expect(!d.eql(e));
    var slug_a: [128]u8 = undefined;
    var slug_b: [128]u8 = undefined;
    try t.expectEqualStrings(rowSlug(variants[0], &slug_a), rowSlug(variants[2], &slug_b));
    const id0 = try RowId.make(0, digests[0]);
    const id2 = try RowId.make(0, digests[2]);
    try t.expect(!id0.eql(id2));
    try t.expectEqual(@as(u32, 0), id0.ordinal());
    try t.expectEqualStrings("r000000-", id0.bytes[0..8]);
    try t.expectEqualStrings(digests[0].bytes[0..16], id0.bytes[8..]);
    try t.expectError(error.RowOrdinalTooLarge, RowId.make(1_000_000, digests[0]));
    try t.expectError(error.InvalidRowId, RowId.parse("r00000-0123456789abcdef0"));
    try t.expectError(error.InvalidRowId, RowId.parse("r000000-0123456789ABCDEF"));
}

test "declareRows assigns dense ordinals, refuses duplicates, and verifyRun recomputes digests" {
    const specs = [_]RowSpec{ fixtures.spec(.zc4, 0), fixtures.spec(.zc8, 0), fixtures.spec(.off4, 0) };
    var slugs: [512]u8 = undefined;
    const rows = try declareRows(t.allocator, &specs, &slugs);
    defer t.allocator.free(rows);
    try t.expectEqual(@as(u32, 2), rows[2].row_ordinal);
    try t.expectEqualStrings("perf.rr16k.zc8.v6.17.r0", rows[1].row_slug);
    const run = fixtures.run(rows);
    try verifyRun(run);
    const dup = [_]RowSpec{ specs[0], specs[0] };
    try t.expectError(error.DuplicateRowSpec, declareRows(t.allocator, &dup, &slugs));
    var forged = rows[1];
    forged.row_spec.shape.connections = 1;
    const forged_rows = [_]RowEntry{ rows[0], forged, rows[2] };
    var bad = run;
    bad.rows = &forged_rows;
    try t.expectError(error.RowSpecDigestMismatch, verifyRun(bad));
    var inconsistent = fixtures.spec(.off4, 0);
    inconsistent.config.zerocopy = true;
    const inc = [_]RowSpec{inconsistent};
    const inc_rows = try declareRows(t.allocator, &inc, &slugs);
    defer t.allocator.free(inc_rows);
    try t.expectError(error.ContenderConfigInconsistent, verifyRun(fixtures.run(inc_rows)));
}

test "reason registry: fixed class per code, namespace, precedence, no comparison-level codes" {
    try t.expectEqualStrings("zl4.issue77.harness.required_config_wrong", ReasonCode.harness_required_config_wrong.text());
    try t.expectEqual(StatusClass.invalid, ReasonCode.harness_required_config_wrong.statusClass());
    try t.expectEqual(StatusClass.unestablished, ReasonCode.provenance_missing_field.statusClass());
    try t.expectEqual(StatusClass.failed, ReasonCode.gate_slow_reader_reaped_non_intentional.statusClass());
    try t.expectEqual(StatusClass.note, ReasonCode.note_loopback_profile_only.statusClass());
    for (registry) |e| {
        try t.expect(std.mem.startsWith(u8, e.text, "zl4.issue77."));
        try t.expectEqual(e.code, ReasonCode.parse(e.text).?);
        try t.expect(std.mem.indexOf(u8, e.text, "fewer_than_three") == null);
        try t.expect(std.mem.indexOf(u8, e.text, "p99_ratio") == null);
        try t.expect(std.mem.indexOf(u8, e.text, "drift") == null);
        try t.expect(std.mem.indexOf(u8, e.text, "<") == null);
    }
    try t.expect(ReasonCode.parse("zl4.issue77.provenance.missing_field.idle_timeout") == null);
    try t.expectEqual(Classification.pass, classify(&.{}));
    try t.expectEqual(Classification.pass, classify(&.{reason(.note_loopback_profile_only, .{})}));
    try t.expectEqual(Classification.failed, classify(&.{ reason(.note_loopback_profile_only, .{}), reason(.gate_corrupt_bytes, .{}) }));
    try t.expectEqual(Classification.unestablished, classify(&.{ reason(.gate_corrupt_bytes, .{}), reason(.provenance_missing_field, .{ .path = "host.boot_id" }) }));
    try t.expectEqual(Classification.invalid, classify(&.{ reason(.provenance_missing_field, .{}), reason(.gate_corrupt_bytes, .{}), reason(.evidence_malformed, .{}) }));
    // a forged stored class is ignored; the registry decides
    const forged = Reason{ .code = .gate_corrupt_bytes, .status_class = .invalid };
    try t.expectEqual(Classification.failed, classify(&.{forged}));
}

test "B4 override: wrong idle_timeout is invalid, correct timeout with a reaped slow reader is failed" {
    try t.expectEqual(Classification.invalid, classify(&.{ reason(.harness_required_config_wrong, .{ .field = "idle_timeout_s" }), reason(.gate_slow_reader_reaped_non_intentional, .{}) }));
    try t.expectEqual(Classification.failed, classify(&.{reason(.gate_slow_reader_reaped_non_intentional, .{})}));
}

test "supersession: retries only over invalid/unestablished/aborted, never over failed/pass" {
    try checkDeclaration(1, .none, null);
    try t.expectError(error.FirstAttemptHasPrior, checkDeclaration(1, .unclassified, null));
    try t.expectError(error.SupersessionOnFirstAttempt, checkDeclaration(1, .none, .supersession_prior_not_valid));
    try t.expectError(error.PriorAttemptMissing, checkDeclaration(2, .none, .supersession_prior_not_valid));
    try t.expectError(error.PriorAttemptUnclassified, checkDeclaration(2, .unclassified, .supersession_prior_not_valid));
    try checkDeclaration(2, .aborted, .supersession_prior_not_valid);
    try checkDeclaration(2, .{ .classified = .invalid }, .supersession_prior_not_valid);
    try checkDeclaration(3, .{ .classified = .unestablished }, .supersession_prior_not_valid);
    try t.expectError(error.SupersessionReasonRequired, checkDeclaration(2, .{ .classified = .invalid }, null));
    try t.expectError(error.ValidAttemptNotSupersedable, checkDeclaration(2, .{ .classified = .failed }, .supersession_prior_not_valid));
    try t.expectError(error.ValidAttemptNotSupersedable, checkDeclaration(2, .{ .classified = .pass }, .supersession_prior_not_valid));
}

test "manifest verification binds run, row digest and supersession shape" {
    const specs = [_]RowSpec{fixtures.spec(.zc4, 0)};
    var slugs: [128]u8 = undefined;
    const rows = try declareRows(t.allocator, &specs, &slugs);
    defer t.allocator.free(rows);
    const run = fixtures.run(rows);
    const m = fixtures.manifest(rows[0]);
    try verifyManifest(m, run);
    var bad = m;
    bad.row_spec.config.zerocopy_min = 32768;
    try t.expectError(error.RowSpecDigestMismatch, verifyManifest(bad, run));
    bad = m;
    bad.attempt.attempt_no = 2;
    try t.expectError(error.SupersessionIncomplete, verifyManifest(bad, run));
    bad.supersedes_attempt_no = 1;
    bad.supersession_reason = .supersession_prior_not_valid;
    try verifyManifest(bad, run);
    bad.attempt.attempt_no = 3;
    try t.expectError(error.SupersessionNotAdjacent, verifyManifest(bad, run));
    bad = m;
    const observed = [_]ActorIdentity{fixtures.proxy_identity};
    bad.assigned_identities = &observed;
    try t.expectError(error.ObservedIdentityInManifest, verifyManifest(bad, run));
}

test "milestones: strict sequence ending at collected or aborted" {
    const attempt: AttemptId = .{ .run_id = fixtures.run_id, .row_id = try RowId.parse("r000000-0123456789abcdef"), .attempt_no = 1 };
    const raw = [_]ArtifactRef{};
    const ok = fixtures.lifecycle(attempt, &raw);
    try verifyMilestones(attempt, &ok);
    try t.expectEqual(MilestoneKind.collected, milestonesTerminal(&ok).?);
    try t.expect(milestonesTerminal(ok[0..4]) == null);
    var skipped = ok;
    skipped[2] = fixtures.milestone(attempt, .stopped, 2, null);
    try t.expectError(error.MilestoneSequence, verifyMilestones(attempt, &skipped));
    var reseq = ok;
    reseq[3].seq = 7;
    try t.expectError(error.MilestoneSequence, verifyMilestones(attempt, &reseq));
    var regress = ok;
    regress[3].monotonic_ns = 0;
    try t.expectError(error.MilestoneClockRegression, verifyMilestones(attempt, &regress));
    var misplaced = ok;
    misplaced[1].raw_artifacts = &raw;
    try t.expectError(error.MilestoneArtifactsMisplaced, verifyMilestones(attempt, &misplaced));
    const aborted = [_]Milestone{ ok[0], ok[1], fixtures.milestone(attempt, .aborted, 2, null) };
    try verifyMilestones(attempt, &aborted);
    const after = [_]Milestone{ ok[0], fixtures.milestone(attempt, .aborted, 1, null), fixtures.milestone(attempt, .started, 2, null) };
    try t.expectError(error.MilestoneAfterTerminal, verifyMilestones(attempt, &after));
    const foreign_attempt: AttemptId = .{ .run_id = fixtures.run_id, .row_id = attempt.row_id, .attempt_no = 2 };
    try t.expectError(error.ForeignMilestone, verifyMilestones(foreign_attempt, &ok));
}

test "A8 verifier: v3 armed output is present, v2 absent, wrong identity mismatched, structural defects malformed" {
    const assigned: ?[]const u8 = fixtures.payload_run_id;
    const good = fixtures.a8Text("0");
    const ok = verifyA8(.{ .key = .a8_payload_verification, .artifact = fixtures.artifact(good, .a8_payload_verification, .monotonic), .assigned_identity = assigned });
    try t.expectEqual(EvidenceState.present, ok.state);
    try t.expectEqual(@as(u64, 0), ok.integrity_failures.?);
    const corrupt = verifyA8(.{ .key = .a8_payload_verification, .artifact = fixtures.artifact(fixtures.a8Text("4"), .a8_payload_verification, .monotonic), .assigned_identity = assigned });
    try t.expectEqual(EvidenceState.present, corrupt.state);
    try t.expectEqual(@as(u64, 4), corrupt.integrity_failures.?);
    try t.expectEqual(EvidenceState.absent, verifyA8(.{ .key = .a8_payload_verification, .artifact = fixtures.artifact(fixtures.a8_v2, .a8_payload_verification, .monotonic), .assigned_identity = assigned }).state);
    try t.expectEqual(EvidenceState.mismatched, verifyA8(.{ .key = .a8_payload_verification, .artifact = fixtures.artifact(good, .a8_payload_verification, .monotonic), .assigned_identity = "deadbeef000102030405060708090a0c" }).state);
    try t.expectEqual(EvidenceState.mismatched, verifyA8(.{ .key = .a8_payload_verification, .artifact = fixtures.artifact(good, .a8_payload_verification, .monotonic), .assigned_identity = null }).state);
    // header only, no footer
    const header_end = std.mem.indexOfScalar(u8, good, '\n').?;
    try t.expectEqual(EvidenceState.malformed, verifyA8(.{ .key = .a8_payload_verification, .artifact = fixtures.artifact(good[0 .. header_end + 1], .a8_payload_verification, .monotonic), .assigned_identity = assigned }).state);
    // truncated footer (no trailing newline)
    try t.expectEqual(EvidenceState.malformed, verifyA8(.{ .key = .a8_payload_verification, .artifact = fixtures.artifact(good[0 .. good.len - 1], .a8_payload_verification, .monotonic), .assigned_identity = assigned }).state);
    // v3 without an armed header: nothing verified
    const unarmed_v3 = "rr-request-evidence version:3 generator:0 backend:0 " ++ fixtures.HEALTH ++ "\nrr-request-summary started:0 generator-health:unobserved\n";
    try t.expectEqual(EvidenceState.absent, verifyA8(.{ .key = .a8_payload_verification, .artifact = fixtures.artifact(unarmed_v3, .a8_payload_verification, .monotonic), .assigned_identity = assigned }).state);
    try t.expectEqual(EvidenceState.malformed, verifyA8(.{ .key = .a8_payload_verification, .artifact = fixtures.artifact("garbage\n", .a8_payload_verification, .monotonic), .assigned_identity = assigned }).state);
    try t.expectEqual(EvidenceState.malformed, verifyA8(.{ .key = .a8_payload_verification, .artifact = fixtures.artifact("", .a8_payload_verification, .monotonic), .assigned_identity = assigned }).state);
}

fn singleRow(allocator: std.mem.Allocator, contender: Contender, slugs: []u8) ![]RowEntry {
    const specs = [_]RowSpec{fixtures.spec(contender, 0)};
    return declareRows(allocator, &specs, slugs);
}

test "completeness: reserved keys can never be present in production, only via a test-only mock" {
    var slugs: [128]u8 = undefined;
    const rows = try singleRow(t.allocator, .zc4, &slugs);
    defer t.allocator.free(rows);
    var m = fixtures.manifest(rows[0]);
    const reserved = [_]EvidenceKey{ .a1_opcode_identity, .a2_charged_pages, .a4_transition_refcount, .a5_cpu_attribution, .a5_component_health, .a6_hardstop_history, .b6_creator_attestation, .b7_kernel_source_identity };
    m.row_spec.required_evidence = &reserved;
    // no artifacts: every reserved key is absent with its fixed code
    const none = try assess(t.allocator, m, &.{});
    defer none.deinit(t.allocator);
    try t.expectEqual(reserved.len, none.entries.len);
    for (none.entries) |e| try t.expectEqual(EvidenceState.absent, e.state);
    try t.expectEqual(ReasonCode.harness_evidence_not_armed, none.reasons[0].code);
    try t.expectEqual(ReasonCode.arming_probe_unavailable, none.reasons[1].code);
    try t.expectEqual(ReasonCode.harness_collector_not_armed, none.reasons[3].code);
    try t.expectEqualStrings("a5.attributed_collector", none.reasons[3].detail.collector.?);
    try t.expectEqual(ReasonCode.provenance_creator_attestation_unavailable, none.reasons[6].code);
    try t.expectEqual(ReasonCode.provenance_kernel_source_identity_unavailable, none.reasons[7].code);
    try t.expectEqual(Classification.invalid, classify(none.reasons));
    // a hand-authored file claiming presence under a reserved key is unverifiable, never present
    const marker = "present: true\n";
    var a = fixtures.artifact(marker, .b7_kernel_source_identity, .none);
    a.ref.path = "raw/kernel.txt";
    const with_file = try assess(t.allocator, m, &.{a});
    defer with_file.deinit(t.allocator);
    for (with_file.entries) |e| {
        try t.expect(e.state != .present);
        if (e.key == .b7_kernel_source_identity) {
            try t.expectEqual(EvidenceState.unverifiable, e.state);
            try t.expect(e.verifier == null);
        }
    }
    try t.expectEqual(ReasonCode.evidence_no_typed_verifier, with_file.reasons[7].code);
    // timing-dependent key with a non-monotonic producer is unverifiable and invalid
    var timed = fixtures.artifact(marker, .a5_cpu_attribution, .boottime);
    timed.ref.path = "raw/cpu.jsonl";
    const wrong_clock = try assess(t.allocator, m, &.{timed});
    defer wrong_clock.deinit(t.allocator);
    try t.expectEqual(EvidenceState.unverifiable, wrong_clock.entries[3].state);
    try t.expectEqual(ReasonCode.provenance_clock_domain_mismatch, wrong_clock.reasons[3].code);
    try t.expectEqualStrings("boottime", wrong_clock.reasons[3].detail.actual.?);
    // the generic machinery accepts a typed verifier when tests inject one
    const Mock = struct {
        fn verify(input: VerifyInput) VerifyOutcome {
            return .{ .state = if (std.mem.eql(u8, input.artifact.content, "present: true\n")) .present else .malformed };
        }
    };
    const mock = [_]Verifier{.{ .key = .b7_kernel_source_identity, .name = "test.mock_b7", .version = 0, .verify = &Mock.verify }};
    const mocked = try assessForTest(t.allocator, m, &.{a}, &mock);
    defer mocked.deinit(t.allocator);
    try t.expectEqual(EvidenceState.present, mocked.entries[7].state);
    try t.expectEqualStrings("test.mock_b7", mocked.entries[7].verifier.?);
    try t.expectEqual(reserved.len - 1, mocked.reasons.len);
    var bad = a;
    bad.content = "nope\n";
    const mocked_bad = try assessForTest(t.allocator, m, &.{bad}, &mock);
    defer mocked_bad.deinit(t.allocator);
    try t.expectEqual(EvidenceState.malformed, mocked_bad.entries[7].state);
    try t.expectEqual(ReasonCode.evidence_malformed, mocked_bad.reasons[7].code);
    try t.expectEqual(EvidenceKey.b7_kernel_source_identity, mocked_bad.reasons[7].detail.evidence_key.?);
}

const Scenario = struct {
    rows: []RowEntry,
    run: Run,
    manifest: Manifest,
    manifest_bytes: []const u8,
    arming: Arming,
    arming_bytes: []const u8,
    milestones: [5]Milestone,
    milestones_bytes: []const u8,
    artifact: ArtifactInput,
    buffers: *Buffers,
    const Buffers = struct { refs: [1]ArtifactRef, artifacts: [1]ArtifactInput, manifest: [32768]u8, arming: [8192]u8, milestones: [8192]u8 };

    fn init(allocator: std.mem.Allocator, slugs: []u8, bins: []const ObservedBinary, content: []const u8) !Scenario {
        var s: Scenario = undefined;
        s.buffers = try allocator.create(Buffers);
        s.rows = try singleRow(allocator, .zc4, slugs);
        s.run = fixtures.run(s.rows);
        s.manifest = fixtures.manifest(s.rows[0]);
        s.arming = fixtures.arming(s.manifest, bins);
        s.artifact = fixtures.artifact(content, .a8_payload_verification, .monotonic);
        s.buffers.refs = .{s.artifact.ref};
        s.buffers.artifacts = .{s.artifact};
        s.milestones = fixtures.lifecycle(s.manifest.attempt, &s.buffers.refs);
        var w = std.Io.Writer.fixed(&s.buffers.manifest);
        try writeJson(s.manifest, &w);
        s.manifest_bytes = w.buffered();
        w = std.Io.Writer.fixed(&s.buffers.arming);
        try writeJson(s.arming, &w);
        s.arming_bytes = w.buffered();
        w = std.Io.Writer.fixed(&s.buffers.milestones);
        for (s.milestones) |m| try writeJson(m, &w);
        s.milestones_bytes = w.buffered();
        return s;
    }
    fn deinit(self: Scenario, allocator: std.mem.Allocator) void {
        allocator.free(self.rows);
        allocator.destroy(self.buffers);
    }
    fn input(self: *const Scenario) ClassifyInput {
        return .{
            .run = self.run,
            .manifest = self.manifest,
            .manifest_bytes = self.manifest_bytes,
            .arming = self.arming,
            .arming_bytes = self.arming_bytes,
            .milestones = &self.milestones,
            .milestones_bytes = self.milestones_bytes,
            .artifacts = &self.buffers.artifacts,
            .classified = .{ .realtime_ns = 1, .monotonic_ns = 2, .boottime_ns = 3 },
            .analyzer_source_commit = fixtures.commit,
        };
    }
};

fn hasCode(reasons: []const Reason, code: ReasonCode) bool {
    for (reasons) |r| if (r.code == code) return true;
    return false;
}

test "classifier: a complete, armed, byte-verified attempt passes and the result round-trips strictly" {
    var slugs: [128]u8 = undefined;
    const bins = fixtures.binaries(4);
    var s = try Scenario.init(t.allocator, &slugs, &bins, fixtures.a8Text("0"));
    defer s.deinit(t.allocator);
    const c = try classifyAttempt(t.allocator, s.input());
    defer c.deinit(t.allocator);
    try t.expectEqual(Classification.pass, c.result.classification);
    try t.expectEqual(@as(usize, 0), c.result.reasons.len);
    try t.expectEqual(EvidenceState.present, c.result.evidence[0].state);
    try t.expectEqualStrings(PRODUCT_DECISION, c.result.product_decision);
    try t.expect(c.result.inputs.manifest_sha256.eql(sha256Hex(s.manifest_bytes)));
    try verifyResult(c.result);

    var buffer: [32768]u8 = undefined;
    var w = std.Io.Writer.fixed(&buffer);
    try writeJson(c.result, &w);
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const parsed = try parseResultLeaky(arena.allocator(), w.buffered());
    try t.expectEqual(Classification.pass, parsed.classification);
    try t.expect(parsed.attempt.eql(s.manifest.attempt));
    try t.expect(std.mem.indexOf(u8, w.buffered(), "\"product_decision\":\"not-derived-by-a7\"") != null);
    try t.expect(std.mem.indexOf(u8, w.buffered(), "\"scope\":[\"local\",\"loopback\"]") != null);

    // unknown field in a known version is rejected; a foreign product decision is rejected
    const json = w.buffered();
    const with_extra = try std.fmt.allocPrint(t.allocator, "{s},\"winner\":\"zc8\"}}\n", .{json[0 .. json.len - 2]});
    defer t.allocator.free(with_extra);
    try t.expectError(error.MalformedArtifact, parseResultLeaky(arena.allocator(), with_extra));
    const forged = try std.mem.replaceOwned(u8, t.allocator, json, "not-derived-by-a7", "adopt-8-slots");
    defer t.allocator.free(forged);
    try t.expectError(error.ProductDecisionForbidden, parseResultLeaky(arena.allocator(), forged));
    const other_schema = try std.mem.replaceOwned(u8, t.allocator, json, SCHEMA_RESULT, SCHEMA_ARMING);
    defer t.allocator.free(other_schema);
    try t.expectError(error.WrongSchema, parseResultLeaky(arena.allocator(), other_schema));
    const v2 = try std.mem.replaceOwned(u8, t.allocator, json, "\"schema_version\":1", "\"schema_version\":2");
    defer t.allocator.free(v2);
    try t.expectError(error.UnsupportedSchemaVersion, parseResultLeaky(arena.allocator(), v2));

    // run / manifest / arming / milestones round-trip through the strict codec
    var rb: [32768]u8 = undefined;
    w = std.Io.Writer.fixed(&rb);
    try writeJson(s.run, &w);
    const run = try parseRunLeaky(arena.allocator(), w.buffered());
    const manifest = try parseManifestLeaky(arena.allocator(), s.manifest_bytes, run);
    try t.expect(manifest.attempt.eql(s.manifest.attempt));
    const arming = try parseArmingLeaky(arena.allocator(), s.arming_bytes);
    try t.expectEqualStrings(fixtures.boot_id, arming.host.boot_id);
    const milestones = try parseMilestonesLeaky(arena.allocator(), s.milestones_bytes);
    try verifyMilestones(manifest.attempt, milestones);
    try t.expectEqual(@as(usize, 1), milestones[4].raw_artifacts.?.len);
    try t.expectError(error.MalformedArtifact, parseMilestonesLeaky(arena.allocator(), s.milestones_bytes[0 .. s.milestones_bytes.len - 1]));
}

test "classifier: corrupt bytes fail, cohort and config drift invalidate, mutated raw artifacts invalidate" {
    var slugs: [128]u8 = undefined;
    const bins4 = fixtures.binaries(4);
    var s = try Scenario.init(t.allocator, &slugs, &bins4, fixtures.a8Text("3"));
    defer s.deinit(t.allocator);
    const failed = try classifyAttempt(t.allocator, s.input());
    defer failed.deinit(t.allocator);
    try t.expectEqual(Classification.failed, failed.result.classification);
    try t.expect(hasCode(failed.result.reasons, .gate_corrupt_bytes));
    try t.expectEqual(@as(u64, 3), failed.result.reasons[0].detail.count.?);

    // wrong slot layout for the contender and a foreign commit are cohort mismatches
    var bad_bins = fixtures.binaries(8);
    var drift = s.input();
    var arming = s.arming;
    arming.binaries = &bad_bins;
    drift.arming = arming;
    const c1 = try classifyAttempt(t.allocator, drift);
    defer c1.deinit(t.allocator);
    try t.expectEqual(Classification.invalid, c1.result.classification);
    try t.expect(hasCode(c1.result.reasons, .provenance_cohort_mismatch));
    try t.expectEqualStrings(CONTENDER_BUILD_DELTA, c1.result.reasons[0].detail.field.?);
    bad_bins[0].experimental_zc_slots = 4;
    bad_bins[0].source_commit = fixtures.other_commit;
    const c2 = try classifyAttempt(t.allocator, drift);
    defer c2.deinit(t.allocator);
    try t.expectEqualStrings("source_commit", c2.result.reasons[0].detail.field.?);
    bad_bins[0].source_commit = fixtures.commit;
    bad_bins[0].evidence_events = 1024;
    const c3 = try classifyAttempt(t.allocator, drift);
    defer c3.deinit(t.allocator);
    try t.expectEqualStrings("evidence_events", c3.result.reasons[0].detail.field.?);

    // effective config drift (zerocopy threshold and B4 idle timeout) is invalid
    arming = s.arming;
    arming.effective_config.zerocopy_min = 32768;
    arming.effective_config.idle_timeout_s = 0;
    drift = s.input();
    drift.arming = arming;
    const c4 = try classifyAttempt(t.allocator, drift);
    defer c4.deinit(t.allocator);
    try t.expectEqual(Classification.invalid, c4.result.classification);
    try t.expectEqualStrings("zerocopy_min", c4.result.reasons[0].detail.field.?);
    try t.expectEqualStrings("idle_timeout_s", c4.result.reasons[1].detail.field.?);

    // raw artifact modified after collected: recomputed hash diverges
    var mutated = s.input();
    var changed = s.artifact;
    changed.content = fixtures.a8Text("0");
    mutated.artifacts = &.{changed};
    const c5 = try classifyAttempt(t.allocator, mutated);
    defer c5.deinit(t.allocator);
    try t.expectEqual(Classification.invalid, c5.result.classification);
    try t.expect(hasCode(c5.result.reasons, .provenance_artifact_hash_mismatch));

    // producer from another boot
    var foreign = s.input();
    var other_boot = s.artifact;
    other_boot.boot_id = "00000000-0000-4000-8000-00000000dead";
    foreign.artifacts = &.{other_boot};
    const c6 = try classifyAttempt(t.allocator, foreign);
    defer c6.deinit(t.allocator);
    try t.expect(hasCode(c6.result.reasons, .provenance_boot_id_mismatch));

    // arming reached but arming.json missing; identity assigned but not observed
    var missing = s.input();
    missing.arming = null;
    missing.arming_bytes = null;
    const c7 = try classifyAttempt(t.allocator, missing);
    defer c7.deinit(t.allocator);
    try t.expect(hasCode(c7.result.reasons, .harness_arming_missing));
    try t.expect(c7.result.inputs.arming_sha256 == null);
    arming = s.arming;
    const proxy_only = [_]Actor{fixtures.actors[0]};
    arming.actors = &proxy_only;
    var unobserved = s.input();
    unobserved.arming = arming;
    const c8 = try classifyAttempt(t.allocator, unobserved);
    defer c8.deinit(t.allocator);
    try t.expect(hasCode(c8.result.reasons, .provenance_actor_identity_mismatch));
}

test "classifier: unarmed A8 output is invalid, aborted attempts are invalid, unfinished attempts are refused" {
    var slugs: [128]u8 = undefined;
    const bins = fixtures.binaries(4);
    var s = try Scenario.init(t.allocator, &slugs, &bins, fixtures.a8_v2);
    defer s.deinit(t.allocator);
    const unarmed = try classifyAttempt(t.allocator, s.input());
    defer unarmed.deinit(t.allocator);
    try t.expectEqual(Classification.invalid, unarmed.result.classification);
    try t.expectEqual(EvidenceState.absent, unarmed.result.evidence[0].state);
    try t.expect(hasCode(unarmed.result.reasons, .harness_verifier_not_armed));

    var partial = s.input();
    partial.milestones = s.milestones[0..3];
    try t.expectError(error.AttemptNotTerminal, classifyAttempt(t.allocator, partial));

    var aborted_ms = [_]Milestone{ s.milestones[0], s.milestones[1], fixtures.milestone(s.manifest.attempt, .aborted, 2, null) };
    aborted_ms[2].detail = "preflight: affinity refused";
    var aborted = s.input();
    aborted.milestones = &aborted_ms;
    aborted.artifacts = &.{};
    const c = try classifyAttempt(t.allocator, aborted);
    defer c.deinit(t.allocator);
    try t.expectEqual(Classification.invalid, c.result.classification);
    try t.expect(hasCode(c.result.reasons, .harness_attempt_aborted));
    try t.expectEqualStrings("preflight: affinity refused", c.result.reasons[0].detail.path.?);
    try t.expectEqual(@as(usize, 0), c.result.evidence.len);
    try t.expectEqual(@as(usize, 0), c.result.inputs.raw_artifacts.len);

    // a retry records its supersession as a note only
    var retry = s.input();
    var m2 = s.manifest;
    m2.attempt.attempt_no = 2;
    m2.supersedes_attempt_no = 1;
    m2.supersession_reason = .supersession_prior_not_valid;
    retry.manifest = m2;
    var ms2 = fixtures.lifecycle(m2.attempt, &s.buffers.refs);
    retry.milestones = &ms2;
    var a2 = s.arming;
    a2.attempt = m2.attempt;
    retry.arming = a2;
    const r = try classifyAttempt(t.allocator, retry);
    defer r.deinit(t.allocator);
    try t.expect(hasCode(r.result.reasons, .supersession_prior_not_valid));
    try t.expectEqual(@as(u64, 1), r.result.reasons[0].detail.count.?);
    try t.expectEqual(Classification.invalid, r.result.classification); // still v2 output: unarmed
}
